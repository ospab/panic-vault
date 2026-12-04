//! Канал между приложением и помощником (Windows).
//!
//! Раньше приложение клало запрос (вместе с паролем) в `%LOCALAPPDATA%\PanicVault\op.json`, а
//! помощник читал его оттуда. У этого две проблемы: пароль на мгновение оказывался на диске (на
//! SSD удалённый файл можно восстановить), а подложить свой `op.json` и запустить задачу мог
//! любой процесс пользователя — и помощник с правами администратора выполнил бы его команду.
//!
//! Теперь запрос идёт через именованный канал, только в памяти:
//!
//! 1. Задача планировщика запускает `pv-mount elevated`. Помощник создаёт канал
//!    `\\.\pipe\PanicVault.Helper.<сеанс>` с флагом «первый экземпляр» (если имя уже занято
//!    чужим процессом, помощник не запускается) и одним экземпляром.
//! 2. Подключившийся клиент проверяется: тот же сеанс и исполняемый файл `pv-app.exe` из папки
//!    самого помощника. Установщик закрывает эту папку на запись для всех, кроме
//!    администраторов, поэтому подменить там приложение без прав администратора нельзя.
//!    Чужой клиент отключается, помощник ждёт дальше, но не дольше [`ACCEPT_TIMEOUT`].
//! 3. Приложение со своей стороны проверяет, что сервер канала — `pv-mount.exe` из папки
//!    приложения, и только тогда отправляет запрос.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

/// Сколько помощник ждёт подключения приложения.
pub const ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Исполняемый файл приложения, которому помощник отвечает.
pub const APP_EXE: &str = "pv-app.exe";

/// Доступ к каналу: SYSTEM и администраторы — полный; интерактивные пользователи — чтение и
/// запись данных (0x12019B = FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_EA |
/// FILE_WRITE_ATTRIBUTES), но без FILE_CREATE_PIPE_INSTANCE: создать свой экземпляр канала с
/// тем же именем и перехватить следующий запрос они не могут.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Сеанс Windows, в котором работает процесс.
pub fn session_of(pid: u32) -> Option<u32> {
    let mut s = 0u32;
    (unsafe { ProcessIdToSessionId(pid, &mut s) } != 0).then_some(s)
}

/// Имя канала для текущего сеанса: у каждого вошедшего пользователя свой.
pub fn pipe_name() -> String {
    format!(r"\\.\pipe\PanicVault.Helper.{}", session_of(std::process::id()).unwrap_or(0))
}

/// Полный путь к исполняемому файлу процесса.
pub fn process_image(pid: u32) -> Option<PathBuf> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(h);
        ok.then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }
}

/// Один и тот же файл (без учёта регистра и формы пути).
pub fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()).to_string_lossy().to_lowercase();
    norm(a) == norm(b)
}

/// Процесс `pid` запущен из файла `name` в папке помощника.
pub fn is_sibling_exe(pid: u32, name: &str) -> bool {
    let (Some(img), Ok(me)) = (process_image(pid), std::env::current_exe()) else { return false };
    let Some(dir) = me.parent() else { return false };
    same_path(&img, &dir.join(name))
}

static CONNECTED: AtomicBool = AtomicBool::new(false);

/// Создать канал и дождаться подключения настоящего приложения.
pub fn accept() -> Result<File, String> {
    // Сторож: если приложение так и не подключилось, помощник не висит в памяти.
    std::thread::spawn(|| {
        std::thread::sleep(ACCEPT_TIMEOUT);
        if !CONNECTED.load(Ordering::SeqCst) {
            std::process::exit(3);
        }
    });

    let my_session = session_of(std::process::id()).ok_or("cannot determine the session")?;
    let name = wide(&pipe_name());
    let sddl = wide(PIPE_SDDL);
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
        return Err(format!("pipe security descriptor: error {}", unsafe { GetLastError() }));
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0, // дочерние процессы (pv-nbd-serve) канал не наследуют
    };
    let h = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        )
    };
    unsafe { LocalFree(sd as _) };
    if h == INVALID_HANDLE_VALUE {
        return Err(format!("cannot create the helper pipe (error {}): it may be taken by another process", unsafe { GetLastError() }));
    }

    loop {
        let ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if ok {
            let mut pid = 0u32;
            let trusted = unsafe { GetNamedPipeClientProcessId(h, &mut pid) } != 0
                && session_of(pid) == Some(my_session)
                && is_sibling_exe(pid, APP_EXE);
            if trusted {
                CONNECTED.store(true, Ordering::SeqCst);
                use std::os::windows::io::FromRawHandle;
                return Ok(unsafe { File::from_raw_handle(h as _) });
            }
        } else {
            std::thread::sleep(Duration::from_millis(50));
        }
        unsafe { DisconnectNamedPipe(h) };
    }
}
