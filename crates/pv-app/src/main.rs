//! Panic Vault — Tauri MVP.
//!
//! Тонкий бэкенд: держит одну открытую сессию тома (ключи в Rust-стороне, не в webview) и
//! отдаёт фронтенду команды. Форма payload — файл `vault.bin` (см. pv-core `FileBackend`).
//! Монтирование диска `Z:` (WinSpd) в MVP не входит — это следующий milestone; здесь
//! приложение само управляет файлами внутри тома.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::process::{Child, Command, Stdio};

use serde::{Deserialize, Serialize};
use tauri::State;

use pv_core::{
    create_volume, open_volume, Credential, EncryptedVolume, FileBackend, Header, KdfParams,
    VaultStore, BlockBackend,
};
#[cfg(windows)]
use pv_core::RawBackend;

/// Размер XTS-сектора тома (совпадает с типичным кластером NTFS).
const SECTOR_SIZE: usize = 4096;

enum AppBackend {
    File(FileBackend),
    #[cfg(windows)]
    Raw(RawBackend),
}

impl BlockBackend for AppBackend {
    fn sector_size(&self) -> usize {
        match self {
            AppBackend::File(b) => b.sector_size(),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.sector_size(),
        }
    }
    fn sector_count(&self) -> u64 {
        match self {
            AppBackend::File(b) => b.sector_count(),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.sector_count(),
        }
    }
    fn read_sector(&self, index: u64, buf: &mut [u8]) -> Result<(), pv_core::Error> {
        match self {
            AppBackend::File(b) => b.read_sector(index, buf),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.read_sector(index, buf),
        }
    }
    fn write_sector(&mut self, index: u64, buf: &[u8]) -> Result<(), pv_core::Error> {
        match self {
            AppBackend::File(b) => b.write_sector(index, buf),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.write_sector(index, buf),
        }
    }
}

/// Открытая сессия тома. Дроп зануляет ключевой материал (zeroize в pv-core).
struct VaultSession {
    volume: EncryptedVolume<AppBackend>,
    store: VaultStore,
    vault_path: PathBuf,
    header_path: PathBuf,
}

#[derive(Default)]
struct AppState {
    session: Mutex<Option<VaultSession>>,
    mount: Mutex<Option<Child>>,
    /// Буква диска активного RAW-монтирования (живёт в elevated-хелпере, не как дочерний
    /// процесс) — чтобы `unmount_drive` знал, что размонтировать надо через задачу.
    raw_mount: Mutex<Option<String>>,
}

#[derive(Serialize)]
struct FileInfo {
    name: String,
    size: u64,
}

#[derive(Serialize)]
struct Status {
    open: bool,
    vault_path: String,
    header_path: String,
    file_count: usize,
}

fn err<T: std::fmt::Display>(x: T) -> String {
    x.to_string()
}

// --- Лицензирование ---
//
// Политика (осознанная): пробный период и лицензия ограничивают ТОЛЬКО создание новых
// хранилищ и монтирование диска. Открытие существующего тома, чтение и извлечение файлов
// доступны ВСЕГДА — пользователя нельзя отрезать от его собственных данных из-за срока
// лицензии. Иначе истёкший триал = потеря доступа к данным, что для vault недопустимо.

/// Проверка платной функции; отдаёт понятную фронтенду ошибку.
fn require_paid(action: &str) -> Result<(), String> {
    let st = pv_license::status();
    if st.allows_paid_features() {
        return Ok(());
    }
    let reason = match st {
        pv_license::Status::Expired { reason } => reason,
        _ => "Invalid license".into(),
    };
    Err(format!(
        "{reason}. {action} is available with a paid license; opening existing vaults and \
         extracting files remains free."
    ))
}

#[tauri::command]
fn license_status() -> pv_license::Status {
    pv_license::status()
}

#[tauri::command]
fn license_machine_id() -> String {
    pv_license::machine_id()
}

#[tauri::command]
fn license_activate(key: String) -> Result<pv_license::Status, String> {
    pv_license::activate(&key)?;
    Ok(pv_license::status())
}

#[tauri::command]
fn license_deactivate() -> Result<pv_license::Status, String> {
    pv_license::deactivate()?;
    Ok(pv_license::status())
}

// --- Нативные диалоги выбора пути (rfd, из Rust) ---

#[tauri::command]
fn pick_save_vault() -> Option<String> {
    rfd::FileDialog::new()
        .set_title("Where to save vault.bin")
        .set_file_name("vault.bin")
        .add_filter("Vault", &["bin"])
        .save_file()
        .map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
fn pick_save_header() -> Option<String> {
    rfd::FileDialog::new()
        .set_title("Where to save header (ON A DIFFERENT DRIVE)")
        .set_file_name("vault.hdr")
        .save_file()
        .map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
fn pick_open_file(title: String) -> Option<String> {
    rfd::FileDialog::new().set_title(&title).pick_file().map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
fn pick_files() -> Option<Vec<String>> {
    rfd::FileDialog::new()
        .set_title("Files to add to the vault")
        .pick_files()
        .map(|v| v.into_iter().map(|p| p.to_string_lossy().into_owned()).collect())
}

#[tauri::command]
fn pick_dest_dir() -> Option<String> {
    rfd::FileDialog::new()
        .set_title("Where to extract the file")
        .pick_folder()
        .map(|p| p.to_string_lossy().into_owned())
}

// --- Жизненный цикл тома ---

#[tauri::command]
fn create_vault(
    state: State<'_, AppState>,
    vault_path: String,
    header_path: String,
    password: String,
    size_mb: u64,
) -> Result<(), String> {
    require_paid("Creating a new vault")?;
    if password.is_empty() {
        return Err("Password cannot be empty".into());
    }
    if vault_path.is_empty() || header_path.is_empty() {
        return Err("Paths to vault.bin and header must be provided".into());
    }
    if vault_path == header_path {
        return Err("Header and vault.bin cannot be the same file".into());
    }
    if size_mb == 0 {
        return Err("Size must be greater than 0".into());
    }
    let vault_path = PathBuf::from(vault_path);
    let header_path = PathBuf::from(header_path);
    let sector_count = (size_mb * 1024 * 1024) / SECTOR_SIZE as u64;
    if sector_count == 0 {
        return Err("Size is too small".into());
    }

    let backend = FileBackend::create(&vault_path, SECTOR_SIZE, sector_count).map_err(err)?;
    let creds = [Credential::password_only(password.into_bytes())];
    let (header_bytes, mut volume) =
        create_volume(&creds, KdfParams::strong(), AppBackend::File(backend)).map_err(err)?;

    let store = VaultStore::empty();
    store.save(&mut volume).map_err(err)?;
    fs::write(&header_path, &header_bytes).map_err(err)?;

    *state.session.lock().unwrap() =
        Some(VaultSession { volume, store, vault_path, header_path });
    Ok(())
}

#[tauri::command]
fn open_vault(
    state: State<'_, AppState>,
    vault_path: String,
    header_path: String,
    password: String,
) -> Result<(), String> {
    if vault_path.is_empty() || header_path.is_empty() {
        return Err("Paths to vault.bin and header must be provided".into());
    }
    let vault_path = PathBuf::from(vault_path);
    let header_path = PathBuf::from(header_path);

    let header_bytes = fs::read(&header_path).map_err(err)?;
    let header = Header::decode(&header_bytes).map_err(err)?;
    
    let vault_path_str = vault_path.to_string_lossy();
    let is_raw = vault_path_str.starts_with("\\\\.\\PhysicalDrive");
    
    let backend = if is_raw {
        #[cfg(windows)]
        {
            AppBackend::Raw(RawBackend::open(&vault_path_str, header.sector_size as usize).map_err(err)?)
        }
        #[cfg(not(windows))]
        {
            return Err("Raw backend not supported on this platform".into());
        }
    } else {
        AppBackend::File(FileBackend::open(&vault_path, header.sector_size as usize).map_err(err)?)
    };

    let volume = open_volume(&header_bytes, password.as_bytes(), None, backend)
        .map_err(|_| "Invalid password or corrupted data".to_string())?;
    let store = VaultStore::load(&volume).map_err(err)?;

    *state.session.lock().unwrap() =
        Some(VaultSession { volume, store, vault_path, header_path });
    Ok(())
}

#[tauri::command]
fn lock_vault(state: State<'_, AppState>) -> Result<(), String> {
    // Дроп сессии → зануление ключей.
    *state.session.lock().unwrap() = None;
    Ok(())
}

#[tauri::command]
fn panic_burn(state: State<'_, AppState>) -> Result<(), String> {
    let mut guard = state.session.lock().unwrap();
    if let Some(s) = guard.take() {
        // «Сжечь»: перезаписать заголовок случайным мусором той же длины, затем убить сессию.
        // (Оговорка: перезапись на флеш-носителе не гарантирована из-за FTL — см. DESIGN.md.)
        if let Ok(meta) = fs::metadata(&s.header_path) {
            let mut junk = vec![0u8; meta.len() as usize];
            let _ = getrandom::getrandom(&mut junk);
            let _ = fs::write(&s.header_path, &junk);
        }
        // s (volume/store/ключи) дропается здесь → zeroize.
    }
    Ok(())
}

// --- Файлы внутри тома ---

#[tauri::command]
fn list_files(state: State<'_, AppState>) -> Result<Vec<FileInfo>, String> {
    let guard = state.session.lock().unwrap();
    let s = guard.as_ref().ok_or("Vault is closed")?;
    Ok(s.store.list().into_iter().map(|(name, size)| FileInfo { name, size }).collect())
}

#[tauri::command]
fn add_files(state: State<'_, AppState>, paths: Vec<String>) -> Result<(), String> {
    let mut guard = state.session.lock().unwrap();
    let s = guard.as_mut().ok_or("Vault is closed")?;
    for p in paths {
        let pb = PathBuf::from(&p);
        let name = pb
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or("Invalid file name")?;
        let data = fs::read(&pb).map_err(err)?;
        s.store.put(name, data);
    }
    s.store.save(&mut s.volume).map_err(err)?;
    Ok(())
}

#[tauri::command]
fn extract_file(
    state: State<'_, AppState>,
    name: String,
    dest_dir: String,
) -> Result<String, String> {
    let guard = state.session.lock().unwrap();
    let s = guard.as_ref().ok_or("Vault is closed")?;
    let data = s.store.get(&name).ok_or("File not found")?;
    // Из имени берём только последний компонент — защита от записи вне каталога.
    let fname = PathBuf::from(&name).file_name().map(|n| n.to_os_string()).ok_or("Invalid name")?;
    let mut out = PathBuf::from(dest_dir);
    out.push(fname);
    fs::write(&out, data).map_err(err)?;
    Ok(out.to_string_lossy().into_owned())
}

#[tauri::command]
fn remove_file(state: State<'_, AppState>, name: String) -> Result<(), String> {
    let mut guard = state.session.lock().unwrap();
    let s = guard.as_mut().ok_or("Vault is closed")?;
    if !s.store.remove(&name) {
        return Err("File not found".into());
    }
    s.store.save(&mut s.volume).map_err(err)?;
    Ok(())
}

#[tauri::command]
fn status(state: State<'_, AppState>) -> Status {
    let guard = state.session.lock().unwrap();
    match guard.as_ref() {
        Some(s) => Status {
            open: true,
            vault_path: s.vault_path.to_string_lossy().into_owned(),
            header_path: s.header_path.to_string_lossy().into_owned(),
            file_count: s.store.len(),
        },
        None => Status {
            open: false,
            vault_path: String::new(),
            header_path: String::new(),
            file_count: 0,
        },
    }
}

#[tauri::command]
fn mount_drive(
    state: State<'_, AppState>,
    vault_path: String, header_path: String, password: String, drive: String,
) -> Result<(), String> {
    require_paid("Mounting the drive")?;
    *state.session.lock().unwrap() = None;

    // RAW-устройство (или "auto") требует админа → монтируем в elevated-хелпере через задачу.
    #[cfg(windows)]
    {
        let is_raw = vault_path.starts_with("\\\\.\\PhysicalDrive") || vault_path == "auto";
        if is_raw && raw_helper_installed() {
            helper_call(
                serde_json::json!({
                    "op": "mount", "device": vault_path, "header": header_path,
                    "drive": drive, "password": password,
                }),
                40,
            )?;
            *state.raw_mount.lock().unwrap() = Some(drive);
            return Ok(());
        }
    }

    // Файл-контейнер → обычный дочерний pv-mount (без админа).
    let exe = std::env::current_exe().map_err(|e| e.to_string())?
        .with_file_name("pv-mount.exe");

    let mut cmd = Command::new(&exe);
    cmd.args(["mount", &vault_path, &header_path, &password, &drive])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }

    let mut child = cmd.spawn().map_err(|e| format!("cannot start pv-mount: {e}"))?;

    std::thread::sleep(std::time::Duration::from_millis(1500));
    if let Ok(Some(code)) = child.try_wait() {
        let mut err = String::new();
        if let Some(mut se) = child.stderr.take() {
            use std::io::Read; let _ = se.read_to_string(&mut err);
        }
        return Err(if err.is_empty() { format!("mount failed ({code})") } else { err.trim().into() });
    }
    *state.mount.lock().unwrap() = Some(child);
    Ok(())
}

#[tauri::command]
fn unmount_drive(state: State<'_, AppState>) -> Result<(), String> {
    // RAW-маунт живёт в elevated-хелпере — размонтируем через задачу, а не kill дочернего.
    #[cfg(windows)]
    {
        let raw = state.raw_mount.lock().unwrap().take();
        if let Some(drive) = raw {
            let _ = helper_call(serde_json::json!({ "op": "unmount", "drive": drive }), 15);
            return Ok(());
        }
    }
    if let Some(mut c) = state.mount.lock().unwrap().take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    Ok(())
}

#[tauri::command]
fn is_mounted(state: State<'_, AppState>) -> bool {
    // RAW-маунт живёт в elevated-хелпере (не дочерний процесс) — учитываем и его.
    if state.raw_mount.lock().unwrap().is_some() {
        return true;
    }
    let mut g = state.mount.lock().unwrap();
    g.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)))
}

#[tauri::command]
fn open_explorer(drive: String) -> Result<(), String> {
    Command::new("explorer")
        .arg(&drive)
        .spawn()
        .map_err(|e| format!("failed to open explorer: {}", e))?;
    Ok(())
}

#[tauri::command]
fn panic_burn_mounted(state: State<'_, AppState>, header_path: String) -> Result<(), String> {
    if let Some(mut c) = state.mount.lock().unwrap().take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Ok(meta) = fs::metadata(&header_path) {
        let mut junk = vec![0u8; meta.len() as usize];
        if getrandom::getrandom(&mut junk).is_ok() {
            let _ = fs::write(&header_path, &junk);
        }
    }
    Ok(())
}

#[tauri::command]
fn settings_change(
    state: State<'_, AppState>,
    vault_path: String,
    header_path: String,
    old_pw: String,
    new_pw: String,
    new_size_mb: u64,
) -> Result<(), String> {
    if old_pw.is_empty() {
        return Err("Current password cannot be empty".into());
    }
    if new_pw.is_empty() {
        return Err("New password cannot be empty".into());
    }

    let header_path_pb = PathBuf::from(&header_path);
    let vault_path_pb  = PathBuf::from(&vault_path);

    // 1. Прочитать и разобрать заголовок
    let header_bytes = fs::read(&header_path_pb).map_err(err)?;
    let header = Header::decode(&header_bytes).map_err(err)?;

    // 2. Открыть мастер-ключ старым паролем (проверяем, что пароль верный)
    let master_key = header.open(old_pw.as_bytes(), None)
        .map_err(|_| "Current password is incorrect".to_string())?;

    // 3. Перезапечатать мастер-ключ с новым паролем (rekey)
    let new_creds = [Credential::password_only(new_pw.into_bytes())];
    let new_header_bytes = header.rekey(&master_key, &new_creds, KdfParams::strong())
        .map_err(err)?;

    // 4. Если запрошен ресайз — расширить файл-контейнер
    if new_size_mb > 0 {
        let new_sector_count = (new_size_mb * 1024 * 1024) / SECTOR_SIZE as u64;
        if new_sector_count == 0 {
            return Err("New size is too small".into());
        }
        // Открываем backend для ресайза
        let mut backend = FileBackend::open(&vault_path_pb, SECTOR_SIZE).map_err(err)?;
        backend.grow_to(new_sector_count).map_err(err)?;
    }

    // 5. Сохранить новый заголовок (атомарно: сначала temp-файл, потом rename)
    let tmp_path = header_path_pb.with_extension("hdr.tmp");
    fs::write(&tmp_path, &new_header_bytes).map_err(err)?;
    fs::rename(&tmp_path, &header_path_pb).map_err(err)?;

    // 6. Закрыть текущую сессию (ключи могли измениться)
    *state.session.lock().unwrap() = None;

    Ok(())
}

// --- USB drive enumeration (Windows only) ---

#[derive(Serialize, Deserialize)]
struct DriveInfo {
    /// Путь к физическому устройству: `\\\\.\\PhysicalDrive1`
    path: String,
    /// Человекочитаемое описание (модель)
    label: String,
    /// Полный размер устройства в байтах
    size_bytes: u64,
    /// Тип файловой системы на первом разделе: "RAW", "FAT32", "NTFS", "exFAT", "unknown"
    fs_type: String,
    /// Является ли устройство съёмным
    is_removable: bool,
}

#[tauri::command]
fn list_usb_drives() -> Result<Vec<DriveInfo>, String> {
    // Перечисление физдисков требует админа. Если установлена elevated-задача — делаем это в
    // ней (без запроса прав). Иначе (dev / нет установки) — пробуем в процессе.
    #[cfg(windows)]
    {
        if raw_helper_installed() {
            let v = helper_call(serde_json::json!({ "op": "list" }), 20)?;
            let drives = v
                .get("drives")
                .and_then(|d| d.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| serde_json::from_value::<DriveInfo>(x.clone()).ok())
                        .collect()
                })
                .unwrap_or_default();
            return Ok(drives);
        }
    }
    enumerate_drives()
}

#[cfg(windows)]
fn enumerate_drives() -> Result<Vec<DriveInfo>, String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::fs::OpenOptions;

    const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;

    let mut result = Vec::new();
    let mut access_denied_count = 0;

    for idx in 0..=15u32 {
        let path = format!("\\\\.\\PhysicalDrive{idx}");

        // Открываем устройство в read-only без буферизации
        let file = match OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_NO_BUFFERING)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    access_denied_count += 1;
                }
                continue; // устройство не существует или нет доступа
            }
        };

        // Получаем геометрию и размер
        let (size_bytes, is_removable) = match query_drive_info(&file) {
            Some(info) => info,
            None => continue,
        };

        // Определяем тип ФС по первым 512 байт (BPB / PBR / MBR)
        let fs_type = detect_fs_type(&file);

        result.push(DriveInfo {
            path: path.clone(),
            label: format!("Drive {} ({:.1} GB)", idx, size_bytes as f64 / 1_073_741_824.0),
            size_bytes,
            fs_type,
            is_removable,
        });
    }

    if result.is_empty() && access_denied_count > 0 {
        return Err("Administrator privileges required. Please restart Panic Vault as Administrator to access Raw Flash Drives.".to_string());
    }

    Ok(result)
}

#[cfg(not(windows))]
fn enumerate_drives() -> Result<Vec<DriveInfo>, String> {
    Ok(Vec::new())
}

#[cfg(windows)]
fn query_drive_info(file: &std::fs::File) -> Option<(u64, bool)> {
    use std::os::windows::io::AsRawHandle;

    let handle = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut returned: u32 = 0;

    // IOCTL_DISK_GET_DRIVE_GEOMETRY_EX (0x000700A0)
    const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x000700A0;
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
            &mut geom as *mut _ as *mut _,
            std::mem::size_of::<DiskGeometryEx>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 { return None; }

    let size = geom.disk_size as u64;
    // media_type == 11 (RemovableMedia) или 14 (FixedMedia).
    // Съёмный = не FixedMedia (14).
    let is_removable = geom.geometry.media_type != 12; // 12 = FixedMedia

    Some((size, is_removable))
}

#[cfg(windows)]
fn detect_fs_type(file: &std::fs::File) -> String {
    use std::os::windows::fs::FileExt;

    // LBA 0: читаем сектор-0 (512 байт)
    let mut s0 = vec![0u8; 512];
    if file.seek_read(&mut s0, 0).unwrap_or(0) < 512 {
        return "unknown".into();
    }

    // ─── VBR/PBR: прямо с LBA 0 (флешки без MBR, отформатированные «в лоб») ───
    let oem = &s0[3..11];
    if oem == b"FAT32   " {
        return "FAT32".into();
    }
    if oem == b"FAT     " || oem == b"MSDOS5.0" {
        // Различаем FAT16/FAT12 по полю offset 54
        let fs16 = &s0[54..62];
        if fs16.starts_with(b"FAT16") { return "FAT16".into(); }
        if fs16.starts_with(b"FAT12") { return "FAT12".into(); }
        return "FAT".into();
    }
    if oem == b"EXFAT   " {
        return "exFAT".into();
    }
    if oem == b"NTFS    " {
        return "NTFS".into();
    }

    // ─── MBR / GPT protective MBR ───────────────────────────────────────────
    if s0[510] == 0x55 && s0[511] == 0xAA {
        // Проверяем GPT: protective MBR содержит раздел типа 0xEE
        // (partition table entries: offset 446, 462, 478, 494; каждые 16 байт)
        let is_gpt = [446usize, 462, 478, 494]
            .iter()
            .any(|&o| s0[o + 4] == 0xEE);

        if is_gpt {
            // Читаем GPT header на LBA 1 (offset 512)
            let mut gpt = vec![0u8; 512];
            if file.seek_read(&mut gpt, 512).unwrap_or(0) >= 92
                && &gpt[0..8] == b"EFI PART"
            {
                // Читаем первый GPT partition entry (LBA 2, offset 1024)
                // и смотрим GUID типа первого раздела.
                // Вместо разбора GUID читаем VBR первого раздела.
                // LBA начала раздела — bytes 32..40 в первой записи (LBA 1024+)
                let mut entry = vec![0u8; 128];
                if file.seek_read(&mut entry, 1024).unwrap_or(0) >= 56 {
                    let start_lba = u64::from_le_bytes(
                        entry[32..40].try_into().unwrap_or([0;8])
                    );
                    if start_lba > 0 {
                        let mut vbr = vec![0u8; 512];
                        let off = start_lba * 512;
                        if file.seek_read(&mut vbr, off).unwrap_or(0) >= 11 {
                            let vbr_oem = &vbr[3..11];
                            if vbr_oem == b"FAT32   " { return "GPT+FAT32".into(); }
                            if vbr_oem == b"FAT     " { return "GPT+FAT16".into(); }
                            if vbr_oem == b"EXFAT   " { return "GPT+exFAT".into(); }
                            if vbr_oem == b"NTFS    " { return "GPT+NTFS".into(); }
                        }
                    }
                }
                return "GPT".into(); // GPT есть, но ФС не опознана
            }
        }

        // Обычный MBR: тип первого раздела
        let part_type = s0[446 + 4];
        return match part_type {
            0x0B | 0x0C => "FAT32".into(),
            0x06 | 0x0E => "FAT16".into(),
            0x07 => {
                // 0x07 — может быть и NTFS и exFAT; читаем VBR раздела
                let lba_start = u32::from_le_bytes(
                    s0[446+8..446+12].try_into().unwrap_or([0;4])
                ) as u64;
                if lba_start > 0 {
                    let mut vbr = vec![0u8; 512];
                    if file.seek_read(&mut vbr, lba_start * 512).unwrap_or(0) >= 11 {
                        if &vbr[3..11] == b"EXFAT   " { return "exFAT".into(); }
                        if &vbr[3..11] == b"NTFS    " { return "NTFS".into();  }
                    }
                }
                "NTFS/exFAT".into()
            }
            0x01 | 0x04 => "FAT12".into(),
            0x00 => "RAW".into(),
            0xEE => "GPT".into(),
            _ => format!("unknown(0x{:02X})", part_type),
        };
    }

    // Нет ни VBR ни MBR подписи — сырое устройство или уже под PanicVault
    "RAW".into()
}

// --- Raw vault creation (Windows only) ---

#[tauri::command]
fn create_raw_vault(
    state: State<'_, AppState>,
    device_path: String,
    header_path: String,
    password: String,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        require_paid("Creating a raw vault")?;
        if password.is_empty() {
            return Err("Password cannot be empty".into());
        }
        if device_path.is_empty() || header_path.is_empty() {
            return Err("Device path and header path must be provided".into());
        }

        // Создание на сыром устройстве требует админа → делаем в elevated-хелпере (без UAC).
        // Сессию в приложении при этом НЕ открываем: RAW-том используется через монтирование
        // (диск Z:), а не через встроенный файловый менеджер.
        if raw_helper_installed() {
            helper_call(
                serde_json::json!({
                    "op": "create", "device": device_path,
                    "header": header_path, "password": password,
                }),
                120,
            )?;
            return Ok(());
        }

        let header_path_pb = PathBuf::from(&header_path);

        // Fallback (без установленной задачи, напр. dev): инициализируем backend в процессе —
        // требует запуска приложения с правами администратора.
        let backend = RawBackend::init_device(&device_path, SECTOR_SIZE)
            .map_err(|e| format!("Failed to access device: {e}"))?;

        let creds = [Credential::password_only(password.into_bytes())];
        let (header_bytes, mut volume) =
            create_volume(&creds, KdfParams::strong(), AppBackend::Raw(backend)).map_err(err)?;

        let store = VaultStore::empty();
        store.save(&mut volume).map_err(err)?;
        fs::write(&header_path_pb, &header_bytes).map_err(err)?;

        let vault_path_pb = PathBuf::from(&device_path);
        *state.session.lock().unwrap() =
            Some(VaultSession { volume, store, vault_path: vault_path_pb, header_path: header_path_pb });

        Ok(())
    }
    #[cfg(not(windows))]
    Err("Raw device access is only supported on Windows".into())
}

#[tauri::command]
fn open_raw_vault(
    _state: State<'_, AppState>,
    device_path: String,
    header_path: String,
    password: String,
) -> Result<(), String> {
    // RAW-хранилище монтируется через pv-mount.exe, который принимает путь устройства
    // как vault_path. Это команда-прокси для единообразия UI.
    // pv-mount уже умеет принимать любой путь как vault_path.
    let _ = (device_path, header_path, password);
    Err("Open raw vault via mount_drive with device_path as vault_path".into())
}

// --- Elevated helper (Scheduled Task) integration ---
//
// Приложение работает БЕЗ прав администратора. Операции с сырым устройством
// (\\.\PhysicalDriveX) требуют админа, поэтому их выполняет pv-mount.exe, запускаемый через
// Scheduled Task, которую установщик зарегистрировал один раз (см. windows/hooks.nsh).
// Так UAC спрашивается только при установке, а не при каждом монтировании.

const HELPER_TASK: &str = "Panic Vault Elevated Helper";

fn op_json_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join("PanicVault").join("op.json")
}

/// Выполнить операцию в elevated-хелпере через Scheduled Task и дождаться результата.
///
/// Пишет запрос в op.json (хелпер его затирает), запускает задачу (`schtasks /run` — без UAC,
/// т.к. права на запуск выданы установщиком), затем опрашивает result.json, куда хелпер кладёт
/// `{ok, error, drives?}`. Возвращает разобранный результат или ошибку хелпера.
#[cfg(windows)]
fn helper_call(req: serde_json::Value, timeout_secs: u64) -> Result<serde_json::Value, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let op_path = op_json_path();
    let dir = op_path.parent().ok_or("no state dir")?.to_path_buf();
    let _ = fs::create_dir_all(&dir);
    let result_path = dir.join("result.json");
    let _ = fs::remove_file(&result_path);
    fs::write(&op_path, serde_json::to_vec(&req).map_err(err)?).map_err(err)?;

    let started = Command::new("schtasks")
        .args(["/run", "/tn", HELPER_TASK])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !started {
        let _ = fs::remove_file(&op_path); // не оставляем пароль на диске
        return Err(
            "Elevated helper task not found. Reinstall Panic Vault to enable raw-flash support."
                .into(),
        );
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        if let Ok(bytes) = fs::read(&result_path) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                let _ = fs::remove_file(&result_path);
                if v.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false) {
                    return Ok(v);
                }
                let e = v.get("error").and_then(|e| e.as_str()).unwrap_or("helper operation failed");
                return Err(e.to_string());
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err("Elevated helper did not respond in time".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// Установлена ли задача elevated-хелпера (т.е. поддержка сырых флешек без UAC).
#[tauri::command]
fn raw_helper_installed() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("schtasks")
            .args(["/query", "/tn", HELPER_TASK])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Запросить у elevated-хелпера операцию с сырым устройством: `op` ∈ {"create","mount","unmount"}.
///
/// Пишет запрос (с паролем) в op.json и запускает задачу; хелпер немедленно затирает файл.
/// `schtasks /run` сообщает лишь, стартовала ли задача, но не её результат — успех монтирования
/// фронтенд проверяет через `drive_ready`.
#[tauri::command]
fn raw_helper_run(
    op: String,
    device: String,
    header: String,
    drive: String,
    password: String,
    size_mb: u64,
) -> Result<(), String> {
    require_paid("Raw-flash operations")?;
    let req = serde_json::json!({
        "op": op, "device": device, "header": header,
        "drive": drive, "password": password, "size_mb": size_mb,
    });
    let path = op_json_path();
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    fs::write(&path, serde_json::to_vec(&req).map_err(err)?).map_err(err)?;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ok = Command::new("schtasks")
            .args(["/run", "/tn", HELPER_TASK])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            let _ = fs::remove_file(&path); // не оставляем пароль на диске
            return Err(
                "Elevated helper task not found. Reinstall Panic Vault to enable raw-flash support."
                    .into(),
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = fs::remove_file(&path);
        return Err("Raw device access is only supported on Windows".into());
    }
    Ok(())
}

/// Появился ли смонтированный диск (буква вида `Z:`).
#[tauri::command]
fn drive_ready(drive: String) -> bool {
    let root = format!("{}\\", drive.trim_end_matches(['\\', '/']));
    std::path::Path::new(&root).exists()
}

fn main() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            pick_save_vault,
            pick_save_header,
            pick_open_file,
            pick_files,
            pick_dest_dir,
            create_vault,
            open_vault,
            lock_vault,
            panic_burn,
            list_files,
            add_files,
            extract_file,
            remove_file,
            status,
            mount_drive,
            unmount_drive,
            is_mounted,
            open_explorer,
            panic_burn_mounted,
            settings_change,
            list_usb_drives,
            create_raw_vault,
            open_raw_vault,
            raw_helper_installed,
            raw_helper_run,
            drive_ready,
            license_status,
            license_machine_id,
            license_activate,
            license_deactivate
        ])
        .run(tauri::generate_context!())
        .expect("error while running Panic Vault");
}
