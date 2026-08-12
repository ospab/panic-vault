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

use serde::Serialize;
use tauri::State;

use pv_core::{
    create_volume, open_volume, Credential, EncryptedVolume, FileBackend, Header, KdfParams,
    VaultStore,
};

/// Размер XTS-сектора тома (совпадает с типичным кластером NTFS).
const SECTOR_SIZE: usize = 4096;

/// Открытая сессия тома. Дроп зануляет ключевой материал (zeroize в pv-core).
struct VaultSession {
    volume: EncryptedVolume<FileBackend>,
    store: VaultStore,
    vault_path: PathBuf,
    header_path: PathBuf,
}

#[derive(Default)]
struct AppState {
    session: Mutex<Option<VaultSession>>,
    mount: Mutex<Option<Child>>,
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
        _ => "Лицензия недействительна".into(),
    };
    Err(format!(
        "{reason}. {action} доступно по лицензии; открытие существующих хранилищ и \
         извлечение файлов остаются бесплатными."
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
        .set_title("Куда сохранить vault.bin")
        .set_file_name("vault.bin")
        .add_filter("Vault", &["bin"])
        .save_file()
        .map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
fn pick_save_header() -> Option<String> {
    rfd::FileDialog::new()
        .set_title("Куда сохранить заголовок (на ДРУГОМ носителе)")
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
        .set_title("Файлы для добавления в хранилище")
        .pick_files()
        .map(|v| v.into_iter().map(|p| p.to_string_lossy().into_owned()).collect())
}

#[tauri::command]
fn pick_dest_dir() -> Option<String> {
    rfd::FileDialog::new()
        .set_title("Куда извлечь файл")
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
    require_paid("Создание нового хранилища")?;
    if password.is_empty() {
        return Err("Пустой пароль".into());
    }
    if vault_path.is_empty() || header_path.is_empty() {
        return Err("Укажите пути к vault.bin и заголовку".into());
    }
    if vault_path == header_path {
        return Err("Заголовок и vault.bin не могут быть одним файлом".into());
    }
    if size_mb == 0 {
        return Err("Размер должен быть больше 0".into());
    }
    let vault_path = PathBuf::from(vault_path);
    let header_path = PathBuf::from(header_path);
    let sector_count = (size_mb * 1024 * 1024) / SECTOR_SIZE as u64;
    if sector_count == 0 {
        return Err("Слишком маленький размер".into());
    }

    let backend = FileBackend::create(&vault_path, SECTOR_SIZE, sector_count).map_err(err)?;
    let creds = [Credential::password_only(password.into_bytes())];
    let (header_bytes, mut volume) =
        create_volume(&creds, KdfParams::strong(), backend).map_err(err)?;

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
        return Err("Укажите пути к vault.bin и заголовку".into());
    }
    let vault_path = PathBuf::from(vault_path);
    let header_path = PathBuf::from(header_path);

    let header_bytes = fs::read(&header_path).map_err(err)?;
    let header = Header::decode(&header_bytes).map_err(err)?;
    let backend = FileBackend::open(&vault_path, header.sector_size as usize).map_err(err)?;
    let volume = open_volume(&header_bytes, password.as_bytes(), None, backend)
        .map_err(|_| "Неверный пароль или повреждённые данные".to_string())?;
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
    let s = guard.as_ref().ok_or("Хранилище закрыто")?;
    Ok(s.store.list().into_iter().map(|(name, size)| FileInfo { name, size }).collect())
}

#[tauri::command]
fn add_files(state: State<'_, AppState>, paths: Vec<String>) -> Result<(), String> {
    let mut guard = state.session.lock().unwrap();
    let s = guard.as_mut().ok_or("Хранилище закрыто")?;
    for p in paths {
        let pb = PathBuf::from(&p);
        let name = pb
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or("Некорректное имя файла")?;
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
    let s = guard.as_ref().ok_or("Хранилище закрыто")?;
    let data = s.store.get(&name).ok_or("Файл не найден")?;
    // Из имени берём только последний компонент — защита от записи вне каталога.
    let fname = PathBuf::from(&name).file_name().map(|n| n.to_os_string()).ok_or("Некорректное имя")?;
    let mut out = PathBuf::from(dest_dir);
    out.push(fname);
    fs::write(&out, data).map_err(err)?;
    Ok(out.to_string_lossy().into_owned())
}

#[tauri::command]
fn remove_file(state: State<'_, AppState>, name: String) -> Result<(), String> {
    let mut guard = state.session.lock().unwrap();
    let s = guard.as_mut().ok_or("Хранилище закрыто")?;
    if !s.store.remove(&name) {
        return Err("Файл не найден".into());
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
    require_paid("Монтирование диска")?;
    *state.session.lock().unwrap() = None;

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
    if let Some(mut c) = state.mount.lock().unwrap().take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    Ok(())
}

#[tauri::command]
fn is_mounted(state: State<'_, AppState>) -> bool {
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
    // This is a stub backend implementation.
    // Changing credentials requires exposing `Header::change_credentials` in `pv-core`.
    // Resizing requires truncating/extending the underlying file in `pv-core`.
    return Err("Backend Error: Vault settings (changing password/resizing) are not yet implemented in pv-core.".to_string());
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
            license_status,
            license_machine_id,
            license_activate,
            license_deactivate
        ])
        .run(tauri::generate_context!())
        .expect("error while running Panic Vault");
}
