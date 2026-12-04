//! Связь с elevated-хелпером `pv-mount.exe` (Windows).
//!
//! GUI работает без прав администратора. Операции с дисками (WNBD, diskpart, сырые флешки)
//! выполняет `pv-mount.exe elevated op.json`, запущенный задачей планировщика
//! «Panic Vault Elevated Helper» (создаётся установщиком — без UAC-запроса при каждом
//! использовании). Если задачи нет (dev-сборка), хелпер запускается через UAC (runas).
//!
//! Протокол: приложение запускает помощника, подключается к его именованному каналу
//! `\\.\pipe\PanicVault.Helper.<сеанс>`, проверяет, что сервер канала — `pv-mount.exe` из папки
//! приложения, и отправляет запрос строкой JSON. В ответ идут строки прогресса и одна строка с
//! результатом. Пароль передаётся только в памяти и на диск не попадает; помощник со своей
//! стороны отвечает только `pv-app.exe` из своей папки (см. `pv-mount/src/ipc.rs`).
//! Вызовы сериализуются мьютексом.
//! Активные подключения хелпер хранит в `%LOCALAPPDATA%\PanicVault\mounts\<L>.json` —
//! поэтому список дисков переживает перезапуск приложения.

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MountInfo {
    pub letter: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub header: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub since: u64,
    #[serde(default)]
    pub alive: bool,
}

#[cfg(windows)]
mod imp {
    use super::MountInfo;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const TASK: &str = "Panic Vault Elevated Helper";
    static LOCK: Mutex<()> = Mutex::new(());

    fn state_dir() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let d = base.join("PanicVault");
        let _ = std::fs::create_dir_all(&d);
        d
    }

    pub fn hidden_cmd(program: &str) -> std::process::Command {
        use std::os::windows::process::CommandExt;
        let mut c = std::process::Command::new(program);
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        c.stdin(std::process::Stdio::null());
        c
    }

    /// Путь к pv-mount.exe: рядом с приложением, в resources/ или в target/ (dev).
    fn helper_exe() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        [dir.join("pv-mount.exe"), dir.join("resources").join("pv-mount.exe")]
            .into_iter()
            .find(|p| p.exists())
    }

    /// Путь к pv-mount.exe, который запускает задача планировщика (None — задачи нет).
    fn task_command() -> Option<PathBuf> {
        let out = hidden_cmd("schtasks").args(["/Query", "/TN", TASK, "/XML"]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        // Вывод schtasks /XML — UTF-16LE или ANSI в зависимости от версии; берём оба варианта.
        let raw = &out.stdout;
        let text = if raw.len() > 2 && raw[1] == 0 {
            String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        let a = text.find("<Command>")? + "<Command>".len();
        let b = a + text[a..].find("</Command>")?;
        Some(PathBuf::from(text[a..b].trim().trim_matches('"')))
    }

    fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
        match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        }
    }

    /// Задача установлена и запускает ИМЕННО наш хелпер (а не, например, старую установленную
    /// версию — иначе dev-сборка общалась бы с устаревшим pv-mount.exe).
    pub fn installed() -> bool {
        use std::sync::OnceLock;
        static OK: OnceLock<bool> = OnceLock::new();
        *OK.get_or_init(|| match (task_command(), helper_exe()) {
            (Some(task), Some(ours)) => same_file(&task, &ours),
            _ => false,
        })
    }

    /// Драйвер WNBD установлен: есть служба `wnbd` (ключ реестра читается без прав админа).
    pub fn wnbd_installed() -> bool {
        hidden_cmd("reg")
            .args(["query", r"HKLM\SYSTEM\CurrentControlSet\Services\wnbd"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn session_of(pid: u32) -> u32 {
        let mut s = 0u32;
        unsafe { windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(pid, &mut s) };
        s
    }

    fn pipe_name() -> String {
        format!(r"\\.\pipe\PanicVault.Helper.{}", session_of(std::process::id()))
    }

    fn process_image(pid: u32) -> Option<PathBuf> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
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

    /// Подключиться к каналу помощника и убедиться, что на другом конце именно наш
    /// `pv-mount.exe`, а не процесс, занявший имя канала раньше него.
    fn connect(deadline: Instant) -> Result<std::fs::File, String> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_GENERIC_READ, FILE_WRITE_DATA, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        };
        use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
        let name: Vec<u16> = pipe_name().encode_utf16().chain(std::iter::once(0)).collect();
        let h = loop {
            // Без FILE_APPEND_DATA (он же FILE_CREATE_PIPE_INSTANCE): канал разрешает
            // пользователям только чтение и запись данных.
            let h = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    FILE_GENERIC_READ | FILE_WRITE_DATA,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    0,
                )
            };
            if h != INVALID_HANDLE_VALUE {
                break h;
            }
            let e = unsafe { GetLastError() };
            if Instant::now() > deadline {
                return Err(format!("The helper did not start (pipe error {e})"));
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let mut pid = 0u32;
        let ours = helper_exe();
        let trusted = unsafe { GetNamedPipeServerProcessId(h, &mut pid) } != 0
            && match (process_image(pid), ours) {
                (Some(img), Some(ours)) => same_file(&img, &ours),
                _ => false,
            };
        if !trusted {
            unsafe { CloseHandle(h) };
            return Err("The helper channel is held by an unknown program; the request was not sent".into());
        }
        Ok(unsafe { std::fs::File::from_raw_handle(h as _) })
    }

    /// Файлы обмена версий до 0.2.6: в них мог остаться запрос с паролем.
    fn remove_legacy_files(dir: &std::path::Path) {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            for f in ["op.json", "result.json", "result.tmp", "progress.json", "progress.ptmp"] {
                let p = dir.join(f);
                if let Ok(m) = std::fs::metadata(&p) {
                    let mut junk = vec![0u8; m.len() as usize];
                    let _ = getrandom::getrandom(&mut junk);
                    let _ = std::fs::write(&p, &junk);
                    let _ = std::fs::remove_file(&p);
                }
            }
        });
    }

    fn new_id() -> String {
        let mut b = [0u8; 12];
        let _ = getrandom::getrandom(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Запустить хелпер: задачей планировщика или, если её нет, через UAC.
    fn launch() -> Result<(), String> {
        if installed() {
            let ok = hidden_cmd("schtasks")
                .args(["/Run", "/TN", TASK])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                return Ok(());
            }
        }
        let exe = helper_exe().ok_or("pv-mount.exe not found next to the application")?;
        runas(&exe, "elevated")
    }

    fn runas(exe: &std::path::Path, args: &str) -> Result<(), String> {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        fn w(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }
        let verb = w("runas");
        let file = w(&exe.to_string_lossy());
        let params = w(args);
        // SW_HIDE = 0: хелпер собран как GUI-приложение и окон не создаёт.
        let r = unsafe {
            ShellExecuteW(0, verb.as_ptr(), file.as_ptr(), params.as_ptr(), std::ptr::null(), 0)
        };
        if (r as isize) <= 32 {
            return Err("Administrator rights are required (the request was declined)".into());
        }
        Ok(())
    }

    /// Выполнить операцию помощника. Строки прогресса передаются в `on_progress`. `timeout`
    /// отсчитывается от последнего сообщения: долгая, но живая операция (разметка большой
    /// флешки) не обрывается.
    pub fn call(
        mut op: serde_json::Value,
        timeout: Duration,
        on_progress: &mut dyn FnMut(&serde_json::Value),
    ) -> Result<serde_json::Value, String> {
        use std::io::{BufRead, Write};
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        remove_legacy_files(&state_dir());
        let id = new_id();
        op["id"] = serde_json::json!(id);
        let mut request = zeroize::Zeroizing::new(serde_json::to_vec(&op).map_err(|e| e.to_string())?);
        if let Some(serde_json::Value::String(s)) = op.get_mut("password") {
            zeroize::Zeroize::zeroize(s);
        }
        request.push(b'\n');

        launch()?;
        // UAC-запрос (если задачи нет) может ждать пользователя — даём на подключение столько же,
        // сколько на саму операцию.
        let mut pipe = connect(Instant::now() + timeout.max(Duration::from_secs(30)))?;
        pipe.write_all(&request).map_err(|e| format!("send to helper: {e}"))?;
        drop(request);

        let reader = pipe.try_clone().map_err(|e| e.to_string())?;
        let (tx, rx) = std::sync::mpsc::channel::<serde_json::Value>();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(reader).split(b'\n') {
                let Ok(line) = line else { break };
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&line) {
                    if tx.send(v).is_err() {
                        break;
                    }
                }
            }
        });
        loop {
            match rx.recv_timeout(timeout) {
                Ok(v) if v["type"] == "progress" => on_progress(&v),
                Ok(v) if v["type"] == "result" => {
                    if v["ok"].as_bool() == Some(true) {
                        return Ok(v);
                    }
                    return Err(v["error"].as_str().unwrap_or("helper error").to_string());
                }
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return Err("The helper did not respond in time".into()),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("The helper exited without a result".into())
                }
            }
        }
    }

    fn drive_exists(letter: &str) -> bool {
        std::path::Path::new(&format!("{letter}:\\")).exists()
    }

    pub fn mounts() -> Vec<MountInfo> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(state_dir().join("mounts")) {
            for e in rd.flatten() {
                if let Ok(b) = std::fs::read(e.path()) {
                    if let Ok(mut m) = serde_json::from_slice::<MountInfo>(&b) {
                        m.alive = drive_exists(&m.letter);
                        out.push(m);
                    }
                }
            }
        }
        out.sort_by(|a, b| a.letter.cmp(&b.letter));
        out
    }
}

#[cfg(windows)]
pub use imp::{installed, wnbd_installed};

#[cfg(windows)]
pub fn mounts() -> Vec<MountInfo> {
    imp::mounts()
}

#[cfg(windows)]
pub fn mount(
    device: &str,
    header: &str,
    keyfile: &str,
    password: &str,
    drive: &str,
    read_only: bool,
    on_progress: &mut dyn FnMut(&serde_json::Value),
) -> Result<String, String> {
    let v = imp::call(
        serde_json::json!({
            "op": "nbd-mount", "device": device, "header": header, "keyfile": keyfile,
            "password": password, "drive": drive, "read_only": read_only,
        }),
        std::time::Duration::from_secs(120),
        on_progress,
    )?;
    Ok(v["drive"].as_str().unwrap_or(drive).to_string())
}

#[cfg(windows)]
pub fn unmount(drive: &str, hard: bool) -> Result<(), String> {
    imp::call(serde_json::json!({ "op": "nbd-umount", "drive": drive, "hard": hard }), std::time::Duration::from_secs(90), &mut |_| {})
        .map(|_| ())
}

#[cfg(windows)]
pub fn unmount_all(hard: bool) -> Result<(), String> {
    imp::call(serde_json::json!({ "op": "nbd-umount-all", "hard": hard }), std::time::Duration::from_secs(120), &mut |_| {}).map(|_| ())
}

#[cfg(windows)]
pub fn list_drives() -> Result<Vec<serde_json::Value>, String> {
    let v = imp::call(serde_json::json!({ "op": "list" }), std::time::Duration::from_secs(60), &mut |_| {})?;
    Ok(v["drives"].as_array().cloned().unwrap_or_default())
}

/// Попросить помощника отдать зашифрованные секторы флешки; возвращает порт на 127.0.0.1.
#[cfg(windows)]
pub fn raw_open(device: &str, token: &str) -> Result<u16, String> {
    let v = imp::call(serde_json::json!({ "op": "raw-open", "device": device, "token": token }), std::time::Duration::from_secs(60), &mut |_| {})?;
    v["port"].as_u64().map(|p| p as u16).ok_or_else(|| "The helper did not return a port".to_string())
}

#[cfg(windows)]
pub fn create_raw(
    device: &str,
    header: &str,
    keyfile: &str,
    password: &str,
    kdf: &str,
    on_progress: &mut dyn FnMut(&serde_json::Value),
) -> Result<(), String> {
    imp::call(
        serde_json::json!({
            "op": "create", "device": device, "header": header, "keyfile": keyfile,
            "password": password, "kdf": kdf,
        }),
        std::time::Duration::from_secs(120),
        on_progress,
    )
    .map(|_| ())
}

// ─── Не-Windows: подключение дисков недоступно ──────────────────────────────────

#[cfg(not(windows))]
const NA: &str = "Mounting as a drive is available on Windows only";

#[cfg(not(windows))]
pub fn installed() -> bool {
    false
}
#[cfg(not(windows))]
pub fn wnbd_installed() -> bool {
    false
}
#[cfg(not(windows))]
pub fn mounts() -> Vec<MountInfo> {
    Vec::new()
}
#[cfg(not(windows))]
pub fn mount(_: &str, _: &str, _: &str, _: &str, _: &str, _: bool, _: &mut dyn FnMut(&serde_json::Value)) -> Result<String, String> {
    Err(NA.into())
}
#[cfg(not(windows))]
pub fn unmount(_: &str, _: bool) -> Result<(), String> {
    Err(NA.into())
}
#[cfg(not(windows))]
pub fn unmount_all(_: bool) -> Result<(), String> {
    Ok(())
}
#[cfg(not(windows))]
pub fn list_drives() -> Result<Vec<serde_json::Value>, String> {
    Err(NA.into())
}
#[cfg(not(windows))]
pub fn create_raw(_: &str, _: &str, _: &str, _: &str, _: &str, _: &mut dyn FnMut(&serde_json::Value)) -> Result<(), String> {
    Err(NA.into())
}
