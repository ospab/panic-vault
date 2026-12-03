//! RAW-backend: прямой I/O на физическое блочное устройство Windows.
//!
//! Открывает `\\.\PhysicalDriveX` минуя файловую систему. Для ОС флешка выглядит
//! неразмеченной (RAW) — дамп = высокоэнтропийный поток байт, ФС-метаданных нет.
//!
//! Требует прав администратора и монопольного доступа (lock volume).
//! Сектор выровнен по физическому размеру (512 или 4096 байт по IDENTIFY DEVICE),
//! но мы работаем блоками кратными 512 — это всегда допустимо.

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;

use crate::error::{Error, Result};
use crate::volume::BlockBackend;

// FILE_FLAG_NO_BUFFERING НЕ используем намеренно: он требует выравнивания адреса буфера по
// физическому сектору, а `Vec<u8>` этого не гарантирует → ERROR_INVALID_PARAMETER на записи
// (именно это ломало raw-запись). Наши смещения/длины кратны 4096, что удовлетворяет
// требованию выравнивания устройства и без NO_BUFFERING; WRITE_THROUGH даёт долговечность.
const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
// Для RAW-доступа нужен share mode = 0 (exclusive). Но сначала нужно снять lock через
// FSCTL_LOCK_VOLUME / FSCTL_DISMOUNT_VOLUME. Мы открываем без share (эксклюзивно).
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;

/// Backend поверх физического блочного устройства (флешки, диска).
///
/// Все операции I/O идут напрямую на `\\.\PhysicalDriveX`, минуя любую ФС.
pub struct RawBackend {
    file: File,
    sector_size: usize,
    sector_count: u64,
}

impl RawBackend {
    /// Открыть существующее устройство для чтения/записи.
    ///
    /// `device_path` — например `"\\\\.\\\\ PhysicalDrive1"`.
    /// `sector_size` — XTS data unit (должен совпадать с тем, что записан в header).
    pub fn open(device_path: &str, sector_size: usize) -> Result<Self> {
        check_sector_size(sector_size)?;
        let file = open_raw_device(device_path, true)?;
        let device_bytes = query_device_size(&file)?;
        if device_bytes < sector_size as u64 {
            return Err(Error::Invalid("device too small"));
        }
        let sector_count = device_bytes / sector_size as u64;
        Ok(Self { file, sector_size, sector_count })
    }

    /// Открыть устройство **только для чтения** — для безопасного сканирования (поиск нужной
    /// флешки по содержимому не должен иметь возможности что-то испортить на чужих дисках).
    pub fn open_readonly(device_path: &str, sector_size: usize) -> Result<Self> {
        check_sector_size(sector_size)?;
        let file = open_raw_device(device_path, false)?;
        let device_bytes = query_device_size(&file)?;
        if device_bytes < sector_size as u64 {
            return Err(Error::Invalid("device too small"));
        }
        Ok(Self { file, sector_size, sector_count: device_bytes / sector_size as u64 })
    }

    /// Инициализировать устройство под хранилище: dismount ФС (если была), вернуть backend.
    ///
    /// **Данные на устройстве будут уничтожены** — ФС перезаписывается шифртекстом.
    /// Вызывающий код обязан получить подтверждение пользователя до вызова этой функции.
    pub fn init_device(device_path: &str, sector_size: usize) -> Result<Self> {
        check_sector_size(sector_size)?;
        
        // В Windows 7+ ОС блокирует прямую запись (Error 5) в сектора физического диска,
        // если они принадлежат смонтированной файловой системе (даже при запущенном от админа приложении).
        // Чтобы обойти это, мы используем PowerShell Clear-Disk для полного уничтожения таблицы разделов (MBR/GPT)
        // и отмонтирования всех томов, что превращает диск в неинициализированный RAW.
        if let Some(num_str) = device_path.strip_prefix("\\\\.\\PhysicalDrive") {
            if let Ok(num) = num_str.parse::<u32>() {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x08000000;
                // Вызываем PowerShell; скрываем окно консоли
                let _ = std::process::Command::new("powershell")
                    .creation_flags(CREATE_NO_WINDOW)
                    .args([
                        "-WindowStyle", "Hidden",
                        "-NoProfile",
                        "-Command",
                        &format!("Clear-Disk -Number {} -RemoveData -Confirm:$false", num)
                    ])
                    .status();
            }
        }

        let file = open_raw_device(device_path, true)?;
        dismount_volumes(&file)?;
        let device_bytes = query_device_size(&file)?;
        if device_bytes < sector_size as u64 {
            return Err(Error::Invalid("device too small for even one sector"));
        }
        let sector_count = device_bytes / sector_size as u64;
        Ok(Self { file, sector_size, sector_count })
    }

    /// Физический размер устройства в байтах.
    pub fn device_bytes(&self) -> u64 {
        self.sector_count * self.sector_size as u64
    }
}

impl BlockBackend for RawBackend {
    fn sector_size(&self) -> usize {
        self.sector_size
    }
    fn sector_count(&self) -> u64 {
        self.sector_count
    }
    fn read_sector(&self, index: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() != self.sector_size {
            return Err(Error::Invalid("buffer must equal sector size"));
        }
        let offset = index
            .checked_mul(self.sector_size as u64)
            .ok_or(Error::Invalid("sector offset overflow"))?;
        read_exact_at(&self.file, buf, offset)
    }
    fn write_sector(&mut self, index: u64, buf: &[u8]) -> Result<()> {
        if buf.len() != self.sector_size {
            return Err(Error::Invalid("buffer must equal sector size"));
        }
        let offset = index
            .checked_mul(self.sector_size as u64)
            .ok_or(Error::Invalid("sector offset overflow"))?;
        write_all_at(&self.file, buf, offset)
    }
    fn write_sectors(&mut self, first: u64, buf: &[u8]) -> Result<()> {
        let n = (buf.len() / self.sector_size) as u64;
        if buf.len() % self.sector_size != 0 || first.checked_add(n).map_or(true, |e| e > self.sector_count) {
            return Err(Error::Invalid("sector range out of bounds"));
        }
        write_all_at(&self.file, buf, first * self.sector_size as u64)
    }
    fn flush(&mut self) -> Result<()> {
        self.file.sync_all().map_err(Error::Io)
    }
}

// --- Windows-specific helpers ---

fn check_sector_size(ss: usize) -> Result<()> {
    if ss < 512 || ss % 512 != 0 {
        return Err(Error::Invalid("raw backend sector size must be a multiple of 512"));
    }
    Ok(())
}

fn open_raw_device(path: &str, write: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    let mut flags = 0u32;
    if write {
        opts.write(true);
        flags |= FILE_FLAG_WRITE_THROUGH;
    }
    // FILE_SHARE_READ|WRITE нужен для первого открытия чтобы выполнить dismount;
    // после lock volume можно работать монопольно. Упрощение MVP: открываем с share.
    opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    opts.custom_flags(flags);
    opts.open(path).map_err(|e| {
        if e.raw_os_error() == Some(5) {
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "administrator privileges required to access raw device",
            ))
        } else {
            Error::Io(e)
        }
    })
}

fn query_device_size(file: &File) -> Result<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

    let handle = file.as_raw_handle();
    if handle == INVALID_HANDLE_VALUE as _ {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }

    // IOCTL_DISK_GET_LENGTH_INFO
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007405C;
    let mut disk_size: i64 = 0;
    let mut returned: u32 = 0;

    let ok = unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            handle as _,
            IOCTL_DISK_GET_LENGTH_INFO,
            std::ptr::null(),
            0,
            &mut disk_size as *mut _ as *mut _,
            std::mem::size_of::<i64>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };

    if ok == 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(disk_size as u64)
}

fn dismount_volumes(file: &File) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_LOCK_VOLUME, FSCTL_DISMOUNT_VOLUME,
    };

    let handle = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut returned: u32 = 0;

    // Пытаемся заблокировать и dismount. Игнорируем ошибки — устройство может быть
    // уже RAW (нет ФС для dismount), в этом случае запись всё равно работает.
    unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            handle,
            FSCTL_LOCK_VOLUME,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        );
        windows_sys::Win32::System::IO::DeviceIoControl(
            handle,
            FSCTL_DISMOUNT_VOLUME,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        );
    }
    Ok(())
}

fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected eof reading raw device",
                )))
            }
            Ok(n) => {
                let tmp = buf;
                buf = &mut tmp[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_write(buf, offset) {
            Ok(0) => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write returned zero on raw device",
                )))
            }
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}
