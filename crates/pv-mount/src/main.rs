//! CLI для Panic Vault: создать том и смонтировать его как диск через WinFsp или WNBD.
//!
//! Использование:
//!   pv-mount create     <vault.bin> <header> <password> <size_mb>
//!   pv-mount mount      <vault.bin> <header> <password> <mountpoint> [seconds]
//!   pv-mount elevated   <op.json>
//!
//! `elevated` — запускается Scheduled Task с правами администратора. Поддерживаемые операции
//! в op.json: list, create, mount (WinFsp), nbd-mount (WNBD+NBD), unmount, nbd-umount.

use std::io::Read;

use pv_core::{create_volume, Credential, FileBackend, KdfParams, VaultStore};
use serde::Deserialize;

const SECTOR_SIZE: usize = 4096;

/// Запрос, который GUI кладёт в op.json перед запуском Scheduled Task.
///
/// Файл **немедленно затирается** хелпером до выполнения операции — пароль не остаётся на
/// диске дольше одной операции чтения. (Оговорка: это всё же транзитная запись на диск в
/// каталоге под ACL пользователя; более строгий вариант — передача секрета через named pipe.)
#[derive(Deserialize)]
struct ElevatedOp {
    op: String,
    #[serde(default)]
    device: String,
    #[serde(default)]
    header: String,
    #[serde(default)]
    drive: String,
    #[serde(default)]
    password: String,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    match cmd {
        "elevated" => {
            // Запускается Scheduled Task с правами администратора. Аргумент — путь к op.json.
            let path = args.get(2).cloned().unwrap_or_default();
            if let Err(e) = run_elevated(&path) {
                eprintln!("ERROR: {e}");
                std::process::exit(1);
            }
        }
        "create" => {
            if args.len() < 6 {
                eprintln!("usage: pv-mount create <vault.bin> <header> <password> <size_mb>");
                std::process::exit(2);
            }
            let fast = args.get(6).map(String::as_str) == Some("fast");
            if let Err(e) = create(&args[2], &args[3], &args[4], &args[5], fast) {
                eprintln!("ERROR: {e}");
                std::process::exit(1);
            }
        }
        "mount" => {
            if args.len() < 6 {
                eprintln!("usage: pv-mount mount <vault.bin> <header> <password> <mountpoint> [seconds]");
                std::process::exit(2);
            }
            match pv_mount::mount_vault(&args[2], &args[3], &args[4], &args[5]) {
                Ok(mut host) => {
                    println!("MOUNTED at {}", args[5]);
                    if let Some(secs) = args.get(6).and_then(|s| s.parse::<u64>().ok()) {
                        std::thread::sleep(std::time::Duration::from_secs(secs));
                    } else {
                        println!("press Enter to unmount...");
                        let _ = std::io::stdin().read(&mut [0u8; 1]);
                    }
                    host.unmount();
                    host.stop();
                    println!("UNMOUNTED");
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            eprintln!("usage:");
            eprintln!("  pv-mount create <vault.bin> <header> <password> <size_mb>");
            eprintln!("  pv-mount mount  <vault.bin> <header> <password> <mountpoint> [seconds]");
            std::process::exit(2);
        }
    }
}

fn create(
    vault_path: &str,
    header_path: &str,
    password: &str,
    size_mb: &str,
    fast: bool,
) -> Result<(), String> {
    let creds = [Credential::password_only(password.as_bytes().to_vec())];
    // `fast` — слабый KDF ТОЛЬКО для тестов/отладки (быстрое открытие в debug-сборке).
    let kdf = if fast { KdfParams::fast_for_tests() } else { KdfParams::strong() };

    // RAW-устройство: инициализируем флешку (Clear-Disk + dismount) и пишем на неё. size_mb
    // игнорируется — ёмкость задаёт само устройство. Требует прав администратора.
    if vault_path.starts_with("\\\\.\\PhysicalDrive") {
        #[cfg(windows)]
        {
            let backend = pv_core::RawBackend::init_device(vault_path, SECTOR_SIZE)
                .map_err(|e| format!("init device: {e}"))?;
            let (header_bytes, mut volume) =
                create_volume(&creds, kdf, backend).map_err(|e| e.to_string())?;
            VaultStore::empty().save(&mut volume).map_err(|e| e.to_string())?;
            std::fs::write(header_path, &header_bytes).map_err(|e| e.to_string())?;
            println!("CREATED raw vault on {vault_path} (+ header {header_path})");
            return Ok(());
        }
        #[cfg(not(windows))]
        return Err("raw device access is only supported on Windows".into());
    }

    // Файл-контейнер.
    let size_mb: u64 = size_mb.parse().map_err(|_| "bad size_mb".to_string())?;
    if size_mb == 0 {
        return Err("size must be > 0".into());
    }
    let sector_count = size_mb * 1024 * 1024 / SECTOR_SIZE as u64;
    let backend =
        FileBackend::create(vault_path, SECTOR_SIZE, sector_count).map_err(|e| e.to_string())?;
    let (header_bytes, mut volume) =
        create_volume(&creds, kdf, backend).map_err(|e| e.to_string())?;
    VaultStore::empty().save(&mut volume).map_err(|e| e.to_string())?;
    std::fs::write(header_path, &header_bytes).map_err(|e| e.to_string())?;

    println!("CREATED {vault_path} (+ header {header_path}), {size_mb} MB");
    Ok(())
}

// --- Elevated helper (запускается Scheduled Task с правами администратора) ---

fn run_elevated(args_path: &str) -> Result<(), String> {
    if args_path.is_empty() {
        return Err("no op file path".into());
    }
    // 1. Прочитать запрос.
    let raw = std::fs::read(args_path).map_err(|e| format!("read op: {e}"))?;
    // 2. НЕМЕДЛЕННО затереть файл: пароль не должен пережить одну операцию чтения.
    shred_file(args_path);
    // 3. Разобрать и выполнить.
    let op: ElevatedOp = serde_json::from_slice(&raw).map_err(|e| format!("bad op json: {e}"))?;

    match op.op.as_str() {
        // Перечислить физические диски (нужен админ) и вернуть их в result.json.
        "list" => {
            let drives = enumerate_drives();
            write_result(true, "", Some(&drives));
            Ok(())
        }
        "create" => {
            let r = (|| -> Result<(), String> {
                let backend = pv_core::RawBackend::init_device(&op.device, SECTOR_SIZE)
                    .map_err(|e| format!("init device: {e}"))?;
                let creds = [Credential::password_only(op.password.clone().into_bytes())];
                let (header_bytes, mut volume) =
                    create_volume(&creds, KdfParams::strong(), backend).map_err(|e| e.to_string())?;
                VaultStore::empty().save(&mut volume).map_err(|e| e.to_string())?;
                std::fs::write(&op.header, &header_bytes).map_err(|e| e.to_string())?;
                Ok(())
            })();
            write_result(r.is_ok(), r.as_ref().err().map_or("", String::as_str), None);
            r
        }
        "mount" => match pv_mount::mount_vault(&op.device, &op.header, &op.password, &op.drive) {
            Ok(_host) => {
                let _ = write_pidfile(&op.drive);
                write_result(true, "", None); // сообщаем GUI об успехе ДО блокировки
                println!("MOUNTED at {}", op.drive);
                // Держим том смонтированным, пока процесс не убьёт операция unmount.
                loop {
                    std::thread::park();
                }
            }
            Err(e) => {
                write_result(false, &e, None);
                Err(e)
            }
        },
        "unmount" => {
            let r = (|| -> Result<(), String> {
                let pid = read_pidfile(&op.drive)?;
                // Оба процесса elevated → можем завершить mount-процесс; WinFsp размонтирует.
                let _ = std::process::Command::new("taskkill")
                    .args(["/PID", &pid.to_string(), "/F"])
                    .status();
                let _ = std::fs::remove_file(pidfile_path(&op.drive));
                Ok(())
            })();
            write_result(r.is_ok(), r.as_ref().err().map_or("", String::as_str), None);
            r
        }
        // --- WNBD + NBD путь ---
        "nbd-mount" => {
            let r = nbd_mount(&op);
            write_result(r.is_ok(), r.as_ref().err().map_or("", String::as_str), None);
            r
        }
        "nbd-umount" => {
            let r = nbd_umount(&op.drive);
            write_result(r.is_ok(), r.as_ref().err().map_or("", String::as_str), None);
            r
        }
        other => {
            write_result(false, &format!("unknown op: {other}"), None);
            Err(format!("unknown op: {other}"))
        }
    }
}

/// Записать результат операции в result.json (GUI его читает после запуска задачи).
fn write_result(ok: bool, error: &str, drives: Option<&[DriveInfo]>) {
    let v = serde_json::json!({ "ok": ok, "error": error, "drives": drives });
    let _ = std::fs::write(state_dir().join("result.json"), serde_json::to_vec(&v).unwrap_or_default());
}

// --- Перечисление физических дисков (нужен админ; выполняется в elevated-хелпере) ---

#[derive(serde::Serialize)]
struct DriveInfo {
    path: String,
    label: String,
    size_bytes: u64,
    fs_type: String,
    is_removable: bool,
}

#[cfg(windows)]
fn enumerate_drives() -> Vec<DriveInfo> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;

    let mut out = Vec::new();
    for idx in 0..=31u32 {
        let path = format!("\\\\.\\PhysicalDrive{idx}");
        // read-only, БЕЗ NO_BUFFERING (иначе Vec-буферы не выровнены → ошибки чтения).
        let file = match OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&path)
        {
            Ok(f) => f,
            Err(_) => continue,
        };
        let Some((size_bytes, is_removable)) = query_drive_info(&file) else { continue };
        let fs_type = detect_fs_type(&file);
        let gb = size_bytes as f64 / 1_073_741_824.0;
        let label = match query_drive_model(&file) {
            Some(m) => format!("{m} ({gb:.1} GB)"),
            None => format!("Disk {idx} ({gb:.1} GB)"),
        };
        out.push(DriveInfo { path, label, size_bytes, fs_type, is_removable });
    }
    out
}

#[cfg(windows)]
fn query_drive_info(file: &std::fs::File) -> Option<(u64, bool)> {
    use std::os::windows::io::AsRawHandle;

    let handle = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut returned: u32 = 0;
    const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
    #[repr(C)]
    struct DiskGeometry {
        cylinders: i64,
        media_type: u32,
        tracks_per_cylinder: u32,
        sectors_per_track: u32,
        bytes_per_sector: u32,
    }
    #[repr(C)]
    struct DiskGeometryEx {
        geometry: DiskGeometry,
        disk_size: i64,
        data: [u8; 1],
    }
    let mut geom: DiskGeometryEx = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            std::ptr::null(),
            0,
            (&mut geom as *mut DiskGeometryEx).cast(),
            std::mem::size_of::<DiskGeometryEx>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let is_removable = geom.geometry.media_type != 12; // 12 = FixedMedia
    Some((geom.disk_size as u64, is_removable))
}

/// Модель устройства («Kingston DataTraveler 3.0») через IOCTL_STORAGE_QUERY_PROPERTY.
#[cfg(windows)]
fn query_drive_model(file: &std::fs::File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;

    #[repr(C)]
    struct StoragePropertyQuery {
        property_id: u32, // StorageDeviceProperty = 0
        query_type: u32,  // PropertyStandardQuery = 0
        additional: [u8; 1],
    }
    let query = StoragePropertyQuery { property_id: 0, query_type: 0, additional: [0] };
    let mut buf = vec![0u8; 1024];
    let mut returned: u32 = 0;
    let handle = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let ok = unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const StoragePropertyQuery).cast(),
            std::mem::size_of::<StoragePropertyQuery>() as u32,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    // STORAGE_DEVICE_DESCRIPTOR: VendorIdOffset(u32)@12, ProductIdOffset(u32)@16 — оффсеты
    // ASCIIZ-строк внутри того же буфера.
    if ok == 0 || (returned as usize) < 20 {
        return None;
    }
    let read_at = |off: usize| -> String {
        if off == 0 || off >= buf.len() {
            return String::new();
        }
        let end = buf[off..].iter().position(|&b| b == 0).map_or(buf.len(), |p| off + p);
        String::from_utf8_lossy(&buf[off..end]).trim().to_string()
    };
    let vendor = read_at(u32::from_le_bytes(buf[12..16].try_into().ok()?) as usize);
    let product = read_at(u32::from_le_bytes(buf[16..20].try_into().ok()?) as usize);
    let name = format!("{vendor} {product}").split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() { None } else { Some(name) }
}

#[cfg(windows)]
fn detect_fs_type(file: &std::fs::File) -> String {
    use std::os::windows::fs::FileExt;
    let mut s0 = vec![0u8; 512];
    if file.seek_read(&mut s0, 0).unwrap_or(0) < 512 {
        return "unknown".into();
    }
    let oem = &s0[3..11];
    if oem == b"FAT32   " {
        return "FAT32".into();
    }
    if oem == b"EXFAT   " {
        return "exFAT".into();
    }
    if oem == b"NTFS    " {
        return "NTFS".into();
    }
    if oem == b"FAT     " || oem == b"MSDOS5.0" {
        return "FAT".into();
    }
    if s0[510] == 0x55 && s0[511] == 0xAA {
        let part_type = s0[446 + 4];
        return match part_type {
            0x0B | 0x0C => "FAT32".into(),
            0x06 | 0x0E => "FAT16".into(),
            0x07 => "NTFS/exFAT".into(),
            0x00 => "RAW".into(),
            0xEE => "GPT".into(),
            _ => format!("part 0x{part_type:02X}"),
        };
    }
    "RAW".into() // ни VBR, ни MBR — сырое устройство (в т.ч. под PanicVault)
}

/// Перезаписать файл случайными байтами и удалить (best-effort; на флеше FTL не гарантирует).
fn shred_file(path: &str) {
    if let Ok(meta) = std::fs::metadata(path) {
        let mut junk = vec![0u8; meta.len() as usize];
        let _ = getrandom::getrandom(&mut junk);
        let _ = std::fs::write(path, &junk);
    }
    let _ = std::fs::remove_file(path);
}

fn state_dir() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("PanicVault");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn pidfile_path(drive: &str) -> std::path::PathBuf {
    let letter: String = drive.chars().take_while(char::is_ascii_alphabetic).collect();
    state_dir().join(format!("mount-{}.pid", letter.to_uppercase()))
}

fn write_pidfile(drive: &str) -> Result<(), String> {
    std::fs::write(pidfile_path(drive), std::process::id().to_string())
        .map_err(|e| format!("write pidfile: {e}"))
}

fn read_pidfile(drive: &str) -> Result<u32, String> {
    let s = std::fs::read_to_string(pidfile_path(drive))
        .map_err(|e| format!("read pidfile: {e}"))?;
    s.trim().parse::<u32>().map_err(|_| "bad pidfile".to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// WNBD + NBD монтирование (Стадия 2)
// ─────────────────────────────────────────────────────────────────────────────

/// Путь к pv-nbd-serve — лежит рядом с нашим exe.
fn nbd_serve_exe() -> std::path::PathBuf {
    let mut p = std::env::current_exe().unwrap_or_default();
    p.set_file_name("pv-nbd-serve.exe");
    p
}

/// Путь к PID-файлу NBD-serve (отдельно от WinFsp-pid, чтобы не перемешивать).
fn nbd_pidfile_path(drive: &str) -> std::path::PathBuf {
    let letter: String = drive.chars().take_while(char::is_ascii_alphabetic).collect();
    state_dir().join(format!("nbd-{}.pid", letter.to_uppercase()))
}

/// Путь к ready-файлу (создаётся pv-nbd-serve когда TCP-сокет открыт).
fn nbd_ready_path(port: u16) -> std::path::PathBuf {
    state_dir().join(format!("nbd-ready-{port}.tmp"))
}

/// Буква диска из mountpoint «Z:» или «Z:\» → «Z»
fn drive_letter(drive: &str) -> String {
    drive.chars().take_while(|c| c.is_ascii_alphabetic()).collect::<String>().to_uppercase()
}

/// Убедиться, что `wnbd-client` доступен в PATH.
///
/// `-v` / `--version` возвращает exit code 1 без elevation (нет WNBD-адаптера),
/// поэтому проверяем только факт успешного запуска, а не exit code.
fn check_wnbd_client() -> Result<(), String> {
    match std::process::Command::new("wnbd-client")
        .arg("-v")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(mut child) => { let _ = child.wait(); Ok(()) }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(
            "wnbd-client not found in PATH — install WNBD driver from \
             github.com/cloudbase/wnbd and ensure wnbd-client.exe is in PATH"
                .to_string(),
        ),
        Err(e) => Err(format!("wnbd-client check failed: {e}")),
    }
}

/// Выбрать свободный TCP-порт в диапазоне 49200–49400.
fn free_loopback_port() -> Result<u16, String> {
    use std::net::TcpListener;
    for port in 49200u16..=49400 {
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    Err("no free loopback port in range 49200–49400".into())
}

/// Дождаться появления ready-файла (максимум `timeout_secs` секунд).
fn wait_ready(path: &std::path::Path, timeout_secs: u64) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        if path.exists() {
            let _ = std::fs::remove_file(path); // убрать за собой
            return Ok(());
        }
        if std::time::Instant::now() > deadline {
            return Err(format!(
                "pv-nbd-serve did not signal ready within {timeout_secs}s"
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Проверить, нужно ли форматировать диск: смотрим на VBR расшифрованного тома.
///
/// Если первые 512 байт плейнтекста — сплошные нули, это новый том без NTFS.
/// После форматирования Windows пишет туда NTFS VBR, поэтому повторный check даёт false.
fn needs_format(vault_path: &str, header_path: &str, password: &str) -> bool {
    let Ok(header_bytes) = std::fs::read(header_path) else { return false };
    if vault_path.starts_with("\\\\.\\PhysicalDrive") {
        needs_format_raw(vault_path, &header_bytes, password)
    } else {
        needs_format_file(vault_path, &header_bytes, password)
    }
}

fn needs_format_file(vault_path: &str, header_bytes: &[u8], password: &str) -> bool {
    let Ok(backend) = pv_core::FileBackend::open(vault_path, SECTOR_SIZE) else { return false };
    let Ok(vol) = pv_core::open_volume(header_bytes, password.as_bytes(), None, backend) else {
        return false;
    };
    let mut first = vec![0u8; 512];
    vol.read_bytes(0, &mut first).map(|_| first.iter().all(|&b| b == 0)).unwrap_or(false)
}

#[cfg(windows)]
fn needs_format_raw(vault_path: &str, header_bytes: &[u8], password: &str) -> bool {
    let Ok(backend) = pv_core::RawBackend::open_readonly(vault_path, SECTOR_SIZE) else {
        return false;
    };
    let Ok(vol) = pv_core::open_volume(header_bytes, password.as_bytes(), None, backend) else {
        return false;
    };
    let mut first = vec![0u8; 512];
    vol.read_bytes(0, &mut first).map(|_| first.iter().all(|&b| b == 0)).unwrap_or(false)
}

#[cfg(not(windows))]
fn needs_format_raw(_vault_path: &str, _header_bytes: &[u8], _password: &str) -> bool {
    false
}

/// WNBD монтирование:
///   1. Запустить pv-nbd-serve на loopback-порту.
///   2. Дождаться ready-сигнала.
///   3. `wnbd-client map <disk_id> 127.0.0.1 <port>` — Windows видит диск.
///   4. Назначить букву через diskpart (assign letter=Z).
///   5. Если том новый → `format /fs:ntfs /q /v:PanicVault <drive>`.
///   6. Записать PID-файл для умонтирования.
fn nbd_mount(op: &ElevatedOp) -> Result<(), String> {
    check_wnbd_client()?;

    let port = free_loopback_port()?;
    let ready_path = nbd_ready_path(port);
    let letter = drive_letter(&op.drive);
    // disk_id — уникальный строковый идентификатор WNBD (должен быть ≤64 символов, ASCII).
    let disk_id = format!("pv-{letter}");

    // 1. Запустить pv-nbd-serve.
    let serve_exe = nbd_serve_exe();
    if !serve_exe.exists() {
        return Err(format!("pv-nbd-serve.exe not found at {}", serve_exe.display()));
    }
    let child = std::process::Command::new(&serve_exe)
        .args([
            &op.device,
            &op.header,
            &op.password,
            &port.to_string(),
            &ready_path.to_string_lossy().to_string(),
        ])
        .spawn()
        .map_err(|e| format!("spawn pv-nbd-serve: {e}"))?;
    let serve_pid = child.id();

    // Записываем PID сразу — даже если следующий шаг упадёт, можно будет убить процесс.
    let _ = std::fs::write(
        nbd_pidfile_path(&op.drive),
        format!("{serve_pid}\n{disk_id}"),
    );

    // 2. Ждём ready (Argon2id может занять 2–3 с; даём 30 с).
    if let Err(e) = wait_ready(&ready_path, 30) {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &serve_pid.to_string(), "/F"])
            .status();
        let _ = std::fs::remove_file(nbd_pidfile_path(&op.drive));
        return Err(e);
    }

    // 3. wnbd-client map <disk_id> 127.0.0.1 --port <port>   (синтаксис v0.7.0)
    let map_status = std::process::Command::new("wnbd-client")
        .args(["map", &disk_id, "127.0.0.1", "--port", &port.to_string()])
        .status()
        .map_err(|e| format!("wnbd-client map: {e}"))?;
    if !map_status.success() {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &serve_pid.to_string(), "/F"])
            .status();
        let _ = std::fs::remove_file(nbd_pidfile_path(&op.drive));
        return Err(format!("wnbd-client map failed: {}", map_status));
    }

    // 4. Небольшая пауза — Windows должна зарегистрировать устройство в диспетчере дисков.
    std::thread::sleep(std::time::Duration::from_secs(3));

    // 5. Назначить букву через diskpart.
    assign_drive_letter(&disk_id, &letter)?;

    // 6. Форматировать NTFS, если том новый (первые 512 байт плейнтекста = нули).
    let is_new = needs_format(&op.device, &op.header, &op.password);
    if is_new {
        eprintln!("nbd-mount: new volume detected, formatting NTFS...");
        let fmt_status = std::process::Command::new("format")
            .args([
                &format!("{letter}:"),
                "/fs:ntfs",
                "/q",
                "/v:PanicVault",
                "/y", // не спрашивать подтверждения
            ])
            .status()
            .map_err(|e| format!("format: {e}"))?;
        if !fmt_status.success() {
            // Форматирование не критично для первого запуска — Windows сама предложит.
            eprintln!("nbd-mount: WARNING — format returned {}", fmt_status);
        }
    }

    write_result(true, "", None);
    eprintln!("nbd-mount: MOUNTED at {letter}:");
    Ok(())
}

/// Размонтировать WNBD-диск и убить pv-nbd-serve.
fn nbd_umount(drive: &str) -> Result<(), String> {
    let pid_path = nbd_pidfile_path(drive);
    let content = std::fs::read_to_string(&pid_path)
        .map_err(|e| format!("read nbd pidfile: {e}"))?;
    let mut lines = content.lines();
    let pid: u32 = lines
        .next()
        .and_then(|s| s.trim().parse().ok())
        .ok_or("bad nbd pidfile (pid)")?;
    let disk_id = lines.next().unwrap_or("").trim().to_string();

    // 1. wnbd-client unmap <disk_id>
    if !disk_id.is_empty() {
        let _ = std::process::Command::new("wnbd-client")
            .args(["unmap", &disk_id])
            .status();
    }

    // 2. Убить pv-nbd-serve.
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .status();

    let _ = std::fs::remove_file(&pid_path);
    eprintln!("nbd-umount: UNMOUNTED {drive}");
    Ok(())
}

/// Назначить букву диска через diskpart.
///
/// Ищем диск по имени WNBD virtual disk (WNBD создаёт диск с серийником из disk_id).
/// Стратегия: выбираем последний добавленный диск без буквы и назначаем ему письмо.
fn assign_drive_letter(disk_id: &str, letter: &str) -> Result<(), String> {
    // Ищем физический номер диска, созданного WNBD с этим disk_id.
    // wnbd-client list выдаёт таблицу; парсим нужную строку.
    let list_out = std::process::Command::new("wnbd-client")
        .args(["list"])
        .output()
        .map_err(|e| format!("wnbd-client list: {e}"))?;
    let list_str = String::from_utf8_lossy(&list_out.stdout);

    // Формат строки: "pv-Z    ...   disk_number=X ..."
    // Ищем disk_number рядом с нашим disk_id.
    let disk_number = find_wnbd_disk_number(&list_str, disk_id)?;

    // diskpart-скрипт: выбрать диск → выбрать том 0 → assign letter=X.
    let script = format!(
        "select disk {disk_number}\r\nselect partition 1\r\nassign letter={letter}\r\n"
    );
    let script_path = state_dir().join(format!("diskpart-{letter}.txt"));
    std::fs::write(&script_path, script.as_bytes())
        .map_err(|e| format!("write diskpart script: {e}"))?;
    let dp_status = std::process::Command::new("diskpart")
        .args(["/s", &script_path.to_string_lossy()])
        .status()
        .map_err(|e| format!("diskpart: {e}"))?;
    let _ = std::fs::remove_file(&script_path);
    if !dp_status.success() {
        return Err(format!("diskpart assign letter={letter} failed: {dp_status}"));
    }
    Ok(())
}

/// Разобрать вывод `wnbd-client list` и найти номер диска для данного disk_id (InstanceName).
///
/// Реальный формат v0.7.0:
///   Pid         DiskNumber  Nbd    Owner            InstanceName
///   1234        2           true   system           pv-Z
///
/// InstanceName — последняя колонка, DiskNumber — вторая.
fn find_wnbd_disk_number(list_output: &str, disk_id: &str) -> Result<u32, String> {
    let mut lines = list_output.lines();

    // Первая строка — заголовки; находим колонки по char-offset.
    let header_line = lines.next().unwrap_or("");
    // InstanceName — последняя колонка.
    let instance_col = match header_line.find("InstanceName") {
        Some(c) => c,
        None => return Err("wnbd-client list: no InstanceName column".into()),
    };
    // DiskNumber — вторая колонка.
    let disk_col = match header_line.find("DiskNumber") {
        Some(c) => c,
        None => return Err("wnbd-client list: no DiskNumber column".into()),
    };

    for line in lines {
        if line.len() <= instance_col {
            continue;
        }
        // InstanceName — слово начиная с instance_col (последнее поле в строке).
        let row_name = line[instance_col..].split_whitespace().next().unwrap_or("").trim();
        if row_name != disk_id {
            continue;
        }
        // DiskNumber — слово начиная с disk_col.
        if disk_col < line.len() {
            let num_str = line[disk_col..].split_whitespace().next().unwrap_or("");
            if let Ok(n) = num_str.parse::<u32>() {
                return Ok(n);
            }
        }
    }
    Err(format!("disk_id '{disk_id}' not found in wnbd-client list output;\nlist output:\n{list_output}"))
}
