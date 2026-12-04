//! Panic Vault — бэкенд приложения (Windows и Android, Tauri 2).
//!
//! Держит одну открытую сессию тома (ключи только на стороне Rust, не в webview), даёт
//! фронтенду файловый менеджер внутри тома (FAT, см. `pv_core::vaultfs`), подключение тома
//! как диска Windows через elevated-хелпер, настройки и режим «Паника».

mod guard;
mod helper;
mod platform;
mod progress;
mod settings;

use std::path::PathBuf;
use std::sync::Mutex;

use serde::Serialize;
use tauri::{Manager, State};

use pv_core::vaultfs::{self, Layout, VaultFs};
use pv_core::{create_volume, open_volume, BlockBackend, Credential, EncryptedVolume, FileBackend, Header, KdfParams};
#[cfg(windows)]
use pv_core::RawBackend;

pub use settings::Settings;
use progress::{CountRead, CountWrite, Progress};

/// Размер XTS-сектора тома.
const SECTOR_SIZE: usize = 4096;

pub(crate) enum AppBackend {
    File(FileBackend),
    #[cfg(windows)]
    Raw(RawBackend),
    /// RAW-флешка через помощника: он отдаёт зашифрованные секторы по 127.0.0.1, а
    /// расшифровка — здесь. Нужен, когда приложение запущено без прав администратора.
    #[cfg(windows)]
    Remote(pv_nbd::NbdClient),
}

impl BlockBackend for AppBackend {
    fn sector_size(&self) -> usize {
        match self {
            AppBackend::File(b) => b.sector_size(),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.sector_size(),
            #[cfg(windows)]
            AppBackend::Remote(b) => b.sector_size(),
        }
    }
    fn sector_count(&self) -> u64 {
        match self {
            AppBackend::File(b) => b.sector_count(),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.sector_count(),
            #[cfg(windows)]
            AppBackend::Remote(b) => b.sector_count(),
        }
    }
    fn read_sector(&self, index: u64, buf: &mut [u8]) -> Result<(), pv_core::Error> {
        match self {
            AppBackend::File(b) => b.read_sector(index, buf),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.read_sector(index, buf),
            #[cfg(windows)]
            AppBackend::Remote(b) => b.read_sector(index, buf),
        }
    }
    fn write_sector(&mut self, index: u64, buf: &[u8]) -> Result<(), pv_core::Error> {
        match self {
            AppBackend::File(b) => b.write_sector(index, buf),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.write_sector(index, buf),
            #[cfg(windows)]
            AppBackend::Remote(b) => b.write_sector(index, buf),
        }
    }
    fn write_sectors(&mut self, first: u64, buf: &[u8]) -> Result<(), pv_core::Error> {
        match self {
            AppBackend::File(b) => b.write_sectors(first, buf),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.write_sectors(first, buf),
            #[cfg(windows)]
            AppBackend::Remote(b) => b.write_sectors(first, buf),
        }
    }
    fn flush(&mut self) -> Result<(), pv_core::Error> {
        match self {
            AppBackend::File(b) => b.flush(),
            #[cfg(windows)]
            AppBackend::Raw(b) => b.flush(),
            #[cfg(windows)]
            AppBackend::Remote(b) => b.flush(),
        }
    }
}

/// Открытая сессия тома. Drop зануляет ключевой материал (zeroize в pv-core).
struct VaultSession {
    volume: EncryptedVolume<AppBackend>,
    layout: Layout,
    vault_path: String,
    header_path: String,
    keyfile_path: String,
    /// Кэш (всего, свободно): подсчёт свободного места читает и расшифровывает всю FAT,
    /// поэтому пересчитываем только после изменений, а не на каждый запрос статуса.
    stats: (u64, u64),
}

impl VaultSession {
    fn new(volume: EncryptedVolume<AppBackend>, layout: Layout, vault_path: String, header_path: String, keyfile_path: String) -> Self {
        let mut s = VaultSession { volume, layout, vault_path, header_path, keyfile_path, stats: (0, 0) };
        s.refresh_stats();
        s
    }

    fn refresh_stats(&mut self) {
        self.stats = if self.layout == Layout::Fat {
            VaultFs::open(&mut self.volume)
                .and_then(|fs| {
                    let st = fs.stats()?;
                    fs.close()?;
                    Ok((st.total_bytes, st.free_bytes))
                })
                .unwrap_or((0, 0))
        } else {
            (0, 0)
        };
    }
}

#[derive(Default)]
pub struct AppState {
    session: Mutex<Option<VaultSession>>,
    settings: Mutex<Settings>,
}

pub(crate) type CmdResult<T> = Result<T, String>;


pub(crate) fn err<T: std::fmt::Display>(x: T) -> String {
    x.to_string()
}

fn is_raw_path(p: &str) -> bool {
    p.starts_with(r"\\.\PhysicalDrive")
}

// ─── Информация и настройки ─────────────────────────────────────────────────────

#[derive(Serialize)]
struct AppInfo {
    platform: &'static str,
    version: &'static str,
    helper_installed: bool,
    wnbd_installed: bool,
    data_dir: String,
}

#[tauri::command]
async fn app_info(app: tauri::AppHandle) -> AppInfo {
    AppInfo {
        platform: platform::NAME,
        version: env!("CARGO_PKG_VERSION"),
        helper_installed: helper::installed(),
        wnbd_installed: helper::wnbd_installed(),
        data_dir: platform::vaults_dir(&app).to_string_lossy().into_owned(),
    }
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Settings {
    public(&state.settings.lock().unwrap())
}

/// Настройки для фронтенда: без соли и хэша пароля-ловушки (только признак «задан»).
fn public(s: &Settings) -> Settings {
    let mut p = s.clone();
    p.duress_salt.clear();
    if !p.duress_hash.is_empty() {
        p.duress_hash = "set".into();
    }
    p
}

#[tauri::command]
fn save_settings(app: tauri::AppHandle, state: State<'_, AppState>, settings: Settings) -> CmdResult<Settings> {
    let mut s = settings;
    {
        // Поля, которые ведёт только бэкенд, фронтенд не перезаписывает.
        let cur = state.settings.lock().unwrap();
        s.duress_salt = cur.duress_salt.clone();
        s.duress_hash = cur.duress_hash.clone();
        s.last_checkin = cur.last_checkin;
        // Включение таймера (или смена срока) отсчитывается от текущего момента.
        if s.deadman_days != cur.deadman_days && s.deadman_days > 0 {
            s.last_checkin = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
        }
    }
    if !s.remember_recent {
        s.recent.clear();
    }
    s.save(&app)?;
    *state.settings.lock().unwrap() = s.clone();
    platform::apply_hotkey(&app, &s.panic_hotkey);
    platform::apply_background(&app, s.background);
    guard::write_deadman_file(&app, &s);
    Ok(public(&s))
}

/// Задать или снять (пустой строкой) пароль-ловушку.
#[tauri::command]
async fn set_duress_password(app: tauri::AppHandle, state: State<'_, AppState>, password: String) -> CmdResult<Settings> {
    let mut s = state.settings.lock().unwrap().clone();
    guard::set_duress(&mut s, &password)?;
    s.save(&app)?;
    *state.settings.lock().unwrap() = s.clone();
    Ok(public(&s))
}

fn push_recent(app: &tauri::AppHandle, state: &AppState, r: settings::Recent) {
    let mut s = state.settings.lock().unwrap();
    if !s.remember_recent {
        return;
    }
    s.recent.retain(|x| x.vault != r.vault);
    s.recent.insert(0, r);
    s.recent.truncate(10);
    let _ = s.save(app);
}

#[tauri::command]
fn recent_remove(app: tauri::AppHandle, state: State<'_, AppState>, vault: String) -> CmdResult<Settings> {
    let mut s = state.settings.lock().unwrap();
    s.recent.retain(|x| x.vault != vault);
    s.save(&app)?;
    Ok(s.clone())
}

// ─── Лицензирование ─────────────────────────────────────────────────────────────
//
// Политика: лицензия ограничивает только создание новых хранилищ и подключение диска.
// Открытие существующих томов, чтение и извлечение файлов доступны ВСЕГДА.

fn require_paid(action: &str) -> CmdResult<()> {
    let st = pv_license::status();
    if st.allows_paid_features() {
        return Ok(());
    }
    let reason = match st {
        pv_license::Status::Expired { reason } => reason,
        _ => "Invalid license".into(),
    };
    Err(format!("{reason}. {action} requires a license; opening existing vaults stays free."))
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
fn license_activate(key: String) -> CmdResult<pv_license::Status> {
    pv_license::activate(&key)?;
    Ok(pv_license::status())
}

#[tauri::command]
fn license_deactivate() -> CmdResult<pv_license::Status> {
    pv_license::deactivate()?;
    Ok(pv_license::status())
}

// ─── Выбор файлов ───────────────────────────────────────────────────────────────

#[tauri::command]
async fn pick_open(app: tauri::AppHandle, title: String) -> Option<String> {
    platform::pick_open(&app, &title)
}

#[tauri::command]
async fn pick_save(app: tauri::AppHandle, title: String, name: String) -> Option<String> {
    platform::pick_save(&app, &title, &name)
}

#[tauri::command]
async fn pick_files(app: tauri::AppHandle) -> Option<Vec<String>> {
    platform::pick_files(&app)
}

#[tauri::command]
async fn pick_folder(app: tauri::AppHandle, title: String) -> Option<String> {
    platform::pick_folder(&app, &title)
}

/// Предложить путь для нового тома во внутреннем хранилище приложения (Android).
#[tauri::command]
fn suggest_vault_path(app: tauri::AppHandle, name: String) -> CmdResult<String> {
    let clean: String = name.chars().filter(|c| c.is_alphanumeric() || "-_ ".contains(*c)).collect();
    let clean = if clean.trim().is_empty() { "vault".to_string() } else { clean.trim().to_string() };
    let dir = platform::vaults_dir(&app);
    std::fs::create_dir_all(&dir).map_err(err)?;
    Ok(dir.join(format!("{clean}.pv")).to_string_lossy().into_owned())
}

/// Тома, лежащие во внутреннем хранилище приложения (на Android — единственное место).
#[tauri::command]
fn list_local_vaults(app: tauri::AppHandle) -> Vec<serde_json::Value> {
    let dir = platform::vaults_dir(&app);
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("pv") {
                continue;
            }
            let hdr = p.with_extension("pvh");
            out.push(serde_json::json!({
                "name": p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
                "vault": p.to_string_lossy(),
                "header": if hdr.exists() { hdr.to_string_lossy().into_owned() } else { String::new() },
                "size": e.metadata().map(|m| m.len()).unwrap_or(0),
            }));
        }
    }
    out
}

/// Скопировать том и заголовок (пути или content:// URI) во внутреннее хранилище приложения.
#[tauri::command]
async fn import_vault(app: tauri::AppHandle, name: String, vault_src: String, header_src: String) -> CmdResult<String> {
    if vault_src.is_empty() || header_src.is_empty() {
        return Err("Choose the vault and its header".into());
    }
    let hdr = platform::read_any(&app, &header_src).map_err(|e| format!("Cannot read the header: {e}"))?;
    Header::decode(&hdr).map_err(|_| "This file is not a Panic Vault header".to_string())?;
    let dest = PathBuf::from(suggest_vault_path(app.clone(), name)?);
    if dest.exists() {
        return Err("A file with this name already exists — choose another name".into());
    }
    let mut pr = Progress::new(&app, 0);
    pr.stage("copy", std::fs::metadata(&vault_src).map(|m| m.len()).unwrap_or(0));
    if let Err(e) = platform::copy_in(&app, &vault_src, &dest, &mut pr) {
        let _ = std::fs::remove_file(&dest);
        return Err(e);
    }
    std::fs::write(dest.with_extension("pvh"), &hdr).map_err(err)?;
    Ok(dest.to_string_lossy().into_owned())
}

#[tauri::command]
fn delete_local_vault(app: tauri::AppHandle, state: State<'_, AppState>, vault: String) -> CmdResult<()> {
    let p = PathBuf::from(&vault);
    if !p.starts_with(platform::vaults_dir(&app)) {
        return Err("Only vaults in the app storage can be deleted here".into());
    }
    if state.session.lock().unwrap().as_ref().is_some_and(|s| s.vault_path == vault) {
        *state.session.lock().unwrap() = None;
    }
    let _ = platform::shred(&p.with_extension("pvh").to_string_lossy());
    std::fs::remove_file(&p).map_err(err)
}

// ─── Ключевой файл ──────────────────────────────────────────────────────────────

/// Сгенерировать ключевой файл (64 случайных байта) и записать его по пути/URI.
#[tauri::command]
async fn create_keyfile(app: tauri::AppHandle, dest: String) -> CmdResult<()> {
    let mut k = vec![0u8; 64];
    getrandom::getrandom(&mut k).map_err(err)?;
    platform::write_any(&app, &dest, &k)
}

fn read_keyfile(app: &tauri::AppHandle, path: &str) -> CmdResult<Option<Vec<u8>>> {
    if path.trim().is_empty() {
        return Ok(None);
    }
    platform::read_any(app, path).map(Some).map_err(|e| format!("Cannot read the key file: {e}"))
}

// ─── Жизненный цикл тома ────────────────────────────────────────────────────────

#[derive(Serialize)]
struct VaultStatus {
    open: bool,
    vault_path: String,
    header_path: String,
    keyfile_path: String,
    layout: &'static str,
    total_bytes: u64,
    free_bytes: u64,
    container_bytes: u64,
}

fn status_of(s: &mut VaultSession) -> VaultStatus {
    let (total, free) = s.stats;
    VaultStatus {
        open: true,
        vault_path: s.vault_path.clone(),
        header_path: s.header_path.clone(),
        keyfile_path: s.keyfile_path.clone(),
        layout: s.layout.as_str(),
        total_bytes: total,
        free_bytes: free,
        container_bytes: s.volume.total_bytes(),
    }
}

#[tauri::command]
async fn vault_status(state: State<'_, AppState>) -> CmdResult<VaultStatus> {
    let mut g = state.session.lock().unwrap();
    Ok(match g.as_mut() {
        Some(s) => status_of(s),
        None => VaultStatus {
            open: false,
            vault_path: String::new(),
            header_path: String::new(),
            keyfile_path: String::new(),
            layout: "",
            total_bytes: 0,
            free_bytes: 0,
            container_bytes: 0,
        },
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn create_vault(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    vault_path: String,
    header_path: String,
    keyfile_path: String,
    password: String,
    size_mb: u64,
    name: String,
) -> CmdResult<VaultStatus> {
    require_paid("Creating a vault")?;
    if password.is_empty() {
        return Err("Password cannot be empty".into());
    }
    if vault_path.is_empty() || header_path.is_empty() {
        return Err("Choose where to store the vault and its header".into());
    }
    if vault_path == header_path {
        return Err("The header and the vault cannot be the same file".into());
    }
    if size_mb < 16 {
        return Err("The vault must be at least 16 MB".into());
    }
    if PathBuf::from(&vault_path).exists() {
        return Err("A file with this name already exists — choose another name".into());
    }
    let keyfile = read_keyfile(&app, &keyfile_path)?;
    let kdf = KdfParams::by_name(&state.settings.lock().unwrap().kdf);

    let sector_count = size_mb * 1024 * 1024 / SECTOR_SIZE as u64;
    let mut pr = Progress::new(&app, 3);
    pr.stage("kdf", 0);
    let backend = FileBackend::create(&vault_path, SECTOR_SIZE, sector_count).map_err(err)?;
    let cred = match keyfile {
        Some(k) => Credential::with_keyfile(password.into_bytes(), k),
        None => Credential::password_only(password.into_bytes()),
    };
    let result = (|| -> CmdResult<(Vec<u8>, EncryptedVolume<AppBackend>)> {
        let (hdr, mut vol) = create_volume(&[cred], kdf, AppBackend::File(backend)).map_err(err)?;
        pr.stage("format", 0);
        vaultfs::format_with_progress(&mut vol, &name, &mut |d, t| pr.set(d, t)).map_err(err)?;
        Ok((hdr, vol))
    })();
    let (header_bytes, volume) = match result {
        Ok(x) => x,
        Err(e) => {
            let _ = std::fs::remove_file(&vault_path);
            return Err(e);
        }
    };
    if let Err(e) = platform::write_any(&app, &header_path, &header_bytes) {
        let _ = std::fs::remove_file(&vault_path);
        return Err(format!("Cannot write the header: {e}"));
    }

    guard::checkin(&app);
    push_recent(&app, &state, settings::Recent::new("file", &vault_path, &header_path, &keyfile_path, &name));
    pr.stage("scan", 0);
    let mut s = VaultSession::new(volume, Layout::Fat, vault_path, header_path, keyfile_path);
    let st = status_of(&mut s);
    *state.session.lock().unwrap() = Some(s);
    Ok(st)
}

/// Открыть RAW-флешку через помощника (см. [`AppBackend::Remote`]).
#[cfg(windows)]
fn open_raw_via_helper(device: &str, sector_size: usize) -> CmdResult<pv_nbd::NbdClient> {
    if !helper::installed() {
        return Err("Opening a flash drive needs the helper installed with the app".into());
    }
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(err)?;
    let token: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let port = helper::raw_open(device, &token)?;
    pv_nbd::NbdClient::connect(("127.0.0.1", port), &token, sector_size).map_err(|e| format!("Cannot connect to the flash drive: {e}"))
}

#[tauri::command]
async fn open_vault(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    vault_path: String,
    header_path: String,
    keyfile_path: String,
    password: String,
) -> CmdResult<VaultStatus> {
    if vault_path.is_empty() || header_path.is_empty() {
        return Err("Choose the vault and its header".into());
    }
    let duress = guard::Duress::check(&app, &password);
    if let Some(m) = helper::mounts().into_iter().find(|m| m.device.eq_ignore_ascii_case(&vault_path)) {
        return Err(format!("This vault is mounted as drive {}: — unmount it first", m.letter));
    }
    let header_bytes = platform::read_any(&app, &header_path).map_err(|e| format!("Cannot read the header: {e}"))?;
    let header = Header::decode(&header_bytes).map_err(|_| "This file is not a Panic Vault header".to_string())?;
    let keyfile = read_keyfile(&app, &keyfile_path)?;

    let backend = if is_raw_path(&vault_path) {
        #[cfg(windows)]
        {
            match RawBackend::open(&vault_path, header.sector_size as usize) {
                Ok(b) => AppBackend::Raw(b), // приложение запущено с правами администратора
                Err(_) => AppBackend::Remote(open_raw_via_helper(&vault_path, header.sector_size as usize)?),
            }
        }
        #[cfg(not(windows))]
        return Err("Raw devices are supported on Windows only".into());
    } else {
        AppBackend::File(FileBackend::open(&vault_path, header.sector_size as usize).map_err(err)?)
    };

    let mut pr = Progress::new(&app, 0);
    pr.stage("kdf", 0);
    let volume = open_volume(&header_bytes, password.as_bytes(), keyfile.as_deref(), backend)
        .map_err(|_| "Wrong password, key file or header".to_string())?;
    if duress.armed() {
        return Err("Wrong password, key file or header".into());
    }
    let layout = vaultfs::detect_layout(&volume);

    guard::checkin(&app);
    let kind = if is_raw_path(&vault_path) { "flash" } else { "file" };
    push_recent(&app, &state, settings::Recent::new(kind, &vault_path, &header_path, &keyfile_path, ""));
    let mut volume = volume;
    let mut layout = layout;
    if layout == Layout::Empty {
        pr.stage("format", 0);
        vaultfs::format_with_progress(&mut volume, "PANICVAULT", &mut |d, t| pr.set(d, t)).map_err(err)?;
        layout = Layout::Fat;
    }
    pr.stage("scan", 0);
    let mut s = VaultSession::new(volume, layout, vault_path, header_path, keyfile_path);
    let st = status_of(&mut s);
    *state.session.lock().unwrap() = Some(s);
    Ok(st)
}

/// Перенести том старого формата (VaultStore) в FAT.
#[tauri::command]
async fn migrate_vault(app: tauri::AppHandle, state: State<'_, AppState>) -> CmdResult<usize> {
    let mut pr = Progress::new(&app, 0);
    pr.stage("migrate", 0);
    let mut g = state.session.lock().unwrap();
    let s = g.as_mut().ok_or("The vault is locked")?;
    if s.layout != Layout::Legacy {
        return Err("Nothing to migrate".into());
    }
    let n = vaultfs::migrate_legacy(&mut s.volume).map_err(err)?;
    s.layout = Layout::Fat;
    s.refresh_stats();
    Ok(n)
}

#[tauri::command]
fn lock_vault(state: State<'_, AppState>) {
    *state.session.lock().unwrap() = None; // drop → zeroize ключей
}

/// Закрыть сессию и отключить все диски (автоблокировка, выход).
#[tauri::command]
async fn lock_all(app: tauri::AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    *state.session.lock().unwrap() = None;
    if !helper::mounts().is_empty() {
        let mut pr = Progress::new(&app, 0);
        pr.stage("unmount", 0);
        helper::unmount_all(false)?;
    }
    Ok(())
}

#[tauri::command]
async fn change_password(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    header_path: String,
    old_password: String,
    old_keyfile: String,
    new_password: String,
    new_keyfile: String,
) -> CmdResult<()> {
    if new_password.is_empty() {
        return Err("The new password cannot be empty".into());
    }
    let duress = guard::Duress::check(&app, &old_password);
    let header_bytes = platform::read_any(&app, &header_path).map_err(err)?;
    let header = Header::decode(&header_bytes).map_err(err)?;
    let old_k = read_keyfile(&app, &old_keyfile)?;
    let mut pr = Progress::new(&app, 2);
    pr.stage("kdf", 0);
    let master = header
        .open(old_password.as_bytes(), old_k.as_deref())
        .map_err(|_| "The current password or key file is wrong".to_string())?;
    if duress.armed() {
        return Err("The current password or key file is wrong".into());
    }
    let new_k = read_keyfile(&app, &new_keyfile)?;
    let cred = match new_k {
        Some(k) => Credential::with_keyfile(new_password.into_bytes(), k),
        None => Credential::password_only(new_password.into_bytes()),
    };
    let kdf = KdfParams::by_name(&state.settings.lock().unwrap().kdf);
    pr.stage("kdf", 0);
    let new_header = header.rekey(&master, &[cred], kdf).map_err(err)?;
    platform::write_any(&app, &header_path, &new_header)?;
    let mut g = state.session.lock().unwrap();
    if let Some(s) = g.as_mut() {
        if s.header_path == header_path {
            s.keyfile_path = new_keyfile;
        }
    }
    Ok(())
}

/// Изменить размер открытого файлового хранилища (увеличить или уменьшить).
///
/// FAT нельзя растянуть на месте — размер таблиц задаётся при разметке. Поэтому создаётся
/// контейнер нового размера с тем же мастер-ключом (заголовок от размера не зависит и
/// остаётся прежним), в него переписываются все файлы, после чего он заменяет старый.
/// При любой ошибке старый контейнер остаётся нетронутым.
#[tauri::command]
async fn resize_vault(app: tauri::AppHandle, state: State<'_, AppState>, password: String, size_mb: u64) -> CmdResult<VaultStatus> {
    // Объявлен до блокировки сессии: сжигание при выходе идёт уже после её освобождения.
    let duress = guard::Duress::check(&app, &password);
    let mut g = state.session.lock().unwrap();
    let s = g.as_mut().ok_or("The vault is locked")?;
    if is_raw_path(&s.vault_path) {
        return Err("The size of a flash drive vault is fixed".into());
    }
    if s.layout != Layout::Fat {
        return Err("The vault has an unknown format".into());
    }
    let (total, free) = s.stats;
    let used = total.saturating_sub(free);
    let new_bytes = size_mb * 1024 * 1024;
    if size_mb < 16 {
        return Err("The vault must be at least 16 MB".into());
    }
    // Запас на служебные структуры FAT и кластерное округление.
    if new_bytes < used + used / 20 + 8 * 1024 * 1024 {
        return Err("The files do not fit into the new size".into());
    }
    if helper::mounts().iter().any(|m| m.device.eq_ignore_ascii_case(&s.vault_path)) {
        return Err("Unmount the drive first".into());
    }

    let mut pr = Progress::new(&app, 3);
    pr.stage("kdf", 0);
    let header_bytes = platform::read_any(&app, &s.header_path).map_err(err)?;
    let header = Header::decode(&header_bytes).map_err(err)?;
    let keyfile = read_keyfile(&app, &s.keyfile_path)?;
    let master = header
        .open(password.as_bytes(), keyfile.as_deref())
        .map_err(|_| "Wrong password, key file or header".to_string())?;
    if duress.armed() {
        return Err("Wrong password, key file or header".into());
    }

    let path = PathBuf::from(&s.vault_path);
    let tmp = path.with_extension("pv-resize");
    let ss = header.sector_size as usize;
    let build = |pr: &mut Progress, s: &mut VaultSession| -> CmdResult<()> {
        let backend = FileBackend::create(&tmp, ss, new_bytes / ss as u64).map_err(err)?;
        let mut vol = EncryptedVolume::new(AppBackend::File(backend), &master).map_err(err)?;
        pr.stage("format", 0);
        vaultfs::format_with_progress(&mut vol, "PANICVAULT", &mut |d, t| pr.set(d, t)).map_err(err)?;
        pr.stage("resize", used);
        let src = VaultFs::open(&mut s.volume).map_err(err)?;
        {
            let dst = VaultFs::open(&mut vol).map_err(err)?;
            for (rel, _) in src.walk("").map_err(err)? {
                if let Some(dir) = rel.strip_suffix('/') {
                    dst.mkdir_all(dir).map_err(err)?;
                } else {
                    pr.item(&rel);
                    src.with_reader(&rel, |r| dst.write_file(&rel, &mut CountRead { inner: r, progress: &mut *pr }))
                        .map_err(|e| format!("{rel}: {e}"))?;
                }
            }
            dst.close().map_err(err)?;
        }
        src.close().map_err(err)?;
        vol.flush().map_err(err)
    };
    if let Err(e) = build(&mut pr, s) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    // Подмена: старый контейнер закрываем и заменяем новым.
    let old = g.take().expect("checked above");
    let (vault_path, header_path, keyfile_path) = (old.vault_path.clone(), old.header_path.clone(), old.keyfile_path.clone());
    drop(old);
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("Cannot replace the container: {e}")
    })?;
    let backend = FileBackend::open(&path, ss).map_err(err)?;
    let volume = EncryptedVolume::new(AppBackend::File(backend), &master).map_err(err)?;
    pr.stage("scan", 0);
    let mut s = VaultSession::new(volume, Layout::Fat, vault_path, header_path, keyfile_path);
    let st = status_of(&mut s);
    *g = Some(s);
    Ok(st)
}

/// Переименовать хранилище в списке (отображаемое имя).
#[tauri::command]
fn rename_vault(app: tauri::AppHandle, state: State<'_, AppState>, vault: String, name: String) -> CmdResult<Settings> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("The name cannot be empty".into());
    }
    let mut st = state.settings.lock().unwrap();
    match st.recent.iter_mut().find(|r| r.vault == vault) {
        Some(r) => r.name = name,
        None => return Err("The vault is not in the list".into()),
    }
    st.save(&app)?;
    Ok(st.clone())
}

/// Сохранить копию заголовка (резервная копия на отдельный носитель).
#[tauri::command]
async fn backup_header(app: tauri::AppHandle, header_path: String, dest: String) -> CmdResult<()> {
    let b = platform::read_any(&app, &header_path).map_err(err)?;
    Header::decode(&b).map_err(|_| "Not a Panic Vault header".to_string())?;
    platform::write_any(&app, &dest, &b)
}

// ─── Файлы внутри тома ──────────────────────────────────────────────────────────

#[derive(Serialize)]
struct EntryDto {
    name: String,
    is_dir: bool,
    size: u64,
    modified: String,
}

/// Как `with_fs`, но после операции пересчитывает свободное место (операция что-то меняла).
fn with_fs_mut<T>(state: &AppState, f: impl FnOnce(&VaultFs<'_, AppBackend>) -> CmdResult<T>) -> CmdResult<T> {
    let r = with_fs(state, f);
    if let Some(s) = state.session.lock().unwrap().as_mut() {
        s.refresh_stats();
    }
    r
}

fn with_fs<T>(state: &AppState, f: impl FnOnce(&VaultFs<'_, AppBackend>) -> CmdResult<T>) -> CmdResult<T> {
    let mut g = state.session.lock().unwrap();
    let s = g.as_mut().ok_or("The vault is locked")?;
    match s.layout {
        Layout::Fat => {}
        Layout::Legacy => return Err("legacy".into()),
        Layout::Ntfs => return Err("ntfs".into()),
        _ => return Err("The vault has an unknown format".into()),
    }
    let fs = VaultFs::open(&mut s.volume).map_err(err)?;
    let r = f(&fs);
    fs.close().map_err(err)?;
    r
}

fn join(dir: &str, name: &str) -> String {
    let d = dir.trim_matches('/');
    if d.is_empty() { name.to_string() } else { format!("{d}/{name}") }
}

#[tauri::command]
async fn fs_list(state: State<'_, AppState>, path: String) -> CmdResult<Vec<EntryDto>> {
    with_fs(&state, |fs| {
        Ok(fs
            .list(&path)
            .map_err(err)?
            .into_iter()
            .map(|e| EntryDto { name: e.name, is_dir: e.is_dir, size: e.size, modified: e.modified })
            .collect::<Vec<_>>())
    })

}

#[tauri::command]
async fn fs_mkdir(state: State<'_, AppState>, path: String) -> CmdResult<()> {
    with_fs_mut(&state, |fs| {
        if fs.exists(&path) {
            return Err("A file or folder with this name already exists".into());
        }
        fs.mkdir(&path).map_err(err)
    })
}

#[tauri::command]
async fn fs_remove(state: State<'_, AppState>, paths: Vec<String>) -> CmdResult<()> {
    with_fs_mut(&state, |fs| {
        for p in &paths {
            fs.remove(p).map_err(err)?;
        }
        Ok(())
    })
}

#[tauri::command]
async fn fs_rename(state: State<'_, AppState>, from: String, to: String) -> CmdResult<()> {
    with_fs_mut(&state, |fs| {
        if fs.exists(&to) {
            return Err("A file or folder with this name already exists".into());
        }
        fs.rename(&from, &to).map_err(err)
    })
}

/// Добавить файлы/папки (пути ОС или content:// URI на Android) в каталог `dir` тома.
#[tauri::command]
async fn fs_add(app: tauri::AppHandle, state: State<'_, AppState>, dir: String, sources: Vec<String>) -> CmdResult<usize> {
    let mut count = 0usize;
    let mut pr = Progress::new(&app, 0);
    pr.stage("add", sources.iter().map(|s| platform::source_size(s)).sum());
    with_fs_mut(&state, |fs| {
        for src in &sources {
            count += platform::add_source(&app, fs, &dir, src, &mut pr)?;
        }
        Ok(())
    })?;
    Ok(count)
}

/// Добавить файл из байтов (перетаскивание в окно на Android/из браузера).
#[tauri::command]
async fn fs_add_bytes(state: State<'_, AppState>, dir: String, name: String, data: Vec<u8>) -> CmdResult<()> {
    with_fs_mut(&state, |fs| fs.write_file(&join(&dir, &name), &mut &data[..]).map(|_| ()).map_err(err))
}

/// Извлечь файлы/папки тома в каталог ОС (Windows).
#[tauri::command]
async fn fs_extract(app: tauri::AppHandle, state: State<'_, AppState>, paths: Vec<String>, dest_dir: String) -> CmdResult<usize> {
    let dest = PathBuf::from(&dest_dir);
    let mut pr = Progress::new(&app, 0);
    with_fs(&state, |fs| {
        let total = paths.iter().map(|p| entry_size(fs, p)).sum();
        pr.stage("extract", total);
        let mut n = 0;
        for p in &paths {
            let name = p.rsplit('/').next().unwrap_or(p).to_string();
            if fs.is_dir(p) {
                let base = dest.join(&name);
                std::fs::create_dir_all(&base).map_err(err)?;
                for (rel, _) in fs.walk(p).map_err(err)? {
                    let target = base.join(rel.trim_end_matches('/'));
                    if rel.ends_with('/') {
                        std::fs::create_dir_all(&target).map_err(err)?;
                    } else {
                        pr.item(&rel);
                        let f = std::fs::File::create(&target).map_err(err)?;
                        fs.read_file(&join(p, &rel), &mut CountWrite { inner: f, progress: &mut pr }).map_err(err)?;
                        n += 1;
                    }
                }
            } else {
                pr.item(&name);
                let f = std::fs::File::create(dest.join(&name)).map_err(err)?;
                fs.read_file(p, &mut CountWrite { inner: f, progress: &mut pr }).map_err(err)?;
                n += 1;
            }
        }
        Ok(n)
    })
}

/// Размер файла или папки (рекурсивно) внутри тома — для полосы прогресса.
fn entry_size(fs: &VaultFs<'_, AppBackend>, path: &str) -> u64 {
    if fs.is_dir(path) {
        return fs.walk(path).map(|v| v.iter().map(|(_, s)| *s).sum()).unwrap_or(0);
    }
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    fs.list(parent).ok().and_then(|v| v.into_iter().find(|e| e.name == name)).map(|e| e.size).unwrap_or(0)
}

/// Сохранить один файл тома по пути/URI (Android: «Сохранить как…»).
#[tauri::command]
async fn fs_export(app: tauri::AppHandle, state: State<'_, AppState>, path: String, dest: String) -> CmdResult<()> {
    let mut buf = Vec::new();
    let mut pr = Progress::new(&app, 0);
    with_fs(&state, |fs| {
        pr.stage("extract", entry_size(fs, &path));
        fs.read_file(&path, &mut CountWrite { inner: &mut buf, progress: &mut pr }).map(|_| ()).map_err(err)
    })?;
    platform::write_any(&app, &dest, &buf)
}

/// Прочитать файл для предпросмотра (до 8 МиБ) — сырые байты, без JSON-массива.
#[tauri::command]
async fn fs_read(state: State<'_, AppState>, path: String) -> CmdResult<tauri::ipc::Response> {
    let mut buf = Vec::new();
    with_fs(&state, |fs| {
        let e = fs
            .list(path.rsplit_once('/').map(|x| x.0).unwrap_or(""))
            .map_err(err)?
            .into_iter()
            .find(|e| Some(e.name.as_str()) == path.rsplit('/').next());
        if e.map(|e| e.size).unwrap_or(0) > 8 * 1024 * 1024 {
            return Err("The file is too large for preview".into());
        }
        fs.read_file(&path, &mut buf).map(|_| ()).map_err(err)
    })?;
    Ok(tauri::ipc::Response::new(buf))
}

// ─── Паника ─────────────────────────────────────────────────────────────────────

#[derive(Serialize, Default, Clone)]
pub struct PanicReport {
    burned_headers: Vec<String>,
    failed: Vec<String>,
    unmounted: usize,
}

/// Перезаписать заголовок случайными байтами той же длины.
fn burn_header(app: &tauri::AppHandle, path: &str) -> CmdResult<()> {
    let len = platform::read_any(app, path).map(|b| b.len()).unwrap_or(1024).max(512);
    let mut junk = vec![0u8; len];
    getrandom::getrandom(&mut junk).map_err(err)?;
    platform::write_any(app, path, &junk)?;
    if !path.starts_with("content://") {
        let _ = std::fs::remove_file(path);
    }
    Ok(())
}

/// Заголовки всех известных хранилищ: список недавних и тома во внутренней памяти.
pub(crate) fn known_headers(app: &tauri::AppHandle, s: &Settings) -> Vec<String> {
    let mut out: Vec<String> = s.recent.iter().map(|r| r.header.clone()).filter(|h| !h.is_empty()).collect();
    if let Ok(rd) = std::fs::read_dir(platform::vaults_dir(app)) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) == Some("pvh") {
                out.push(p.to_string_lossy().into_owned());
            }
        }
    }
    out.dedup();
    out
}

/// Сжечь всё: закрыть сессию, отключить диски, уничтожить заголовки всех известных
/// хранилищ (ловушка, таймер бездействия).
pub(crate) fn burn_everything(app: &tauri::AppHandle, clear_recent: bool) -> PanicReport {
    panic_impl(app, true, true, clear_recent)
}

/// Выполнить панику. `burn` — уничтожить заголовки (необратимо), иначе только «замок».
pub(crate) fn do_panic(app: &tauri::AppHandle, burn: bool) -> PanicReport {
    let (all, clear) = {
        let st = app.state::<AppState>();
        let s = st.settings.lock().unwrap();
        (s.panic_burn_all, s.panic_clear_recent)
    };
    panic_impl(app, burn, all, clear)
}

fn panic_impl(app: &tauri::AppHandle, burn: bool, all: bool, clear_recent: bool) -> PanicReport {
    let state = app.state::<AppState>();
    let settings = state.settings.lock().unwrap().clone();
    let mut rep = PanicReport::default();

    // 1. Ключи — первыми. try_lock: сессию может держать идущая операция — тогда её ключи
    // остаются до конца операции, но заголовки всё равно сгорят ниже.
    let session = state.session.try_lock().ok().and_then(|mut g| g.take());
    let mounts = helper::mounts();
    // 2. Диски — жёстко, без ожидания.
    if !mounts.is_empty() {
        rep.unmounted = mounts.len();
        if let Err(e) = helper::unmount_all(true) {
            rep.failed.push(format!("unmount: {e}"));
        }
    }
    if burn {
        let mut headers: Vec<(String, String)> = mounts.iter().map(|m| (m.header.clone(), String::new())).collect();
        if let Some(s) = &session {
            headers.push((s.header_path.clone(), s.keyfile_path.clone()));
        }
        if all {
            for r in &settings.recent {
                headers.push((r.header.clone(), r.keyfile.clone()));
            }
            for h in known_headers(app, &settings) {
                headers.push((h, String::new()));
            }
        }
        for (h, k) in headers {
            if h.is_empty() || rep.burned_headers.contains(&h) {
                continue;
            }
            match burn_header(app, &h) {
                Ok(()) => rep.burned_headers.push(h),
                Err(e) => rep.failed.push(format!("{h}: {e}")),
            }
            if settings.panic_delete_keyfile && !k.is_empty() {
                let _ = burn_header(app, &k);
            }
        }
        if clear_recent {
            let mut s = state.settings.lock().unwrap();
            s.recent.clear();
            let _ = s.save(app);
        }
    }
    drop(session);
    rep
}

#[tauri::command]
async fn panic(app: tauri::AppHandle, burn: bool) -> PanicReport {
    let rep = do_panic(&app, burn);
    let close = app.state::<AppState>().settings.lock().unwrap().panic_close_app;
    if close {
        app.exit(0);
    }
    rep
}

// ─── Подключение как диск (Windows) ─────────────────────────────────────────────

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn mount_vault(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    vault_path: String,
    header_path: String,
    keyfile_path: String,
    password: String,
    drive: String,
    read_only: bool,
) -> CmdResult<String> {
    let duress = guard::Duress::check(&app, &password);
    require_paid("Mounting as a drive")?;
    // Сессия этого же тома держит файл — закрываем её.
    {
        let mut g = state.session.lock().unwrap();
        if g.as_ref().is_some_and(|s| s.vault_path == vault_path) {
            *g = None;
        }
    }
    let mut pr = Progress::new(&app, 0);
    let letter = helper::mount(&vault_path, &header_path, &keyfile_path, &password, &drive, read_only, &mut |v| pr.relay(v))?;
    if duress.armed() {
        // Пароль-ловушка совпал с настоящим: диск снимет сама «паника» при выходе.
        return Err("Wrong password, key file or header".into());
    }
    guard::checkin(&app);
    platform::notify_drive(&letter, true);
    let kind = if is_raw_path(&vault_path) || vault_path == "auto" { "flash" } else { "file" };
    push_recent(&app, &state, settings::Recent::new(kind, &vault_path, &header_path, &keyfile_path, ""));
    if state.settings.lock().unwrap().open_explorer_on_mount {
        platform::open_path(&format!("{letter}\\"));
    }
    Ok(letter)
}

#[tauri::command]
async fn unmount_drive(app: tauri::AppHandle, drive: String, hard: bool) -> CmdResult<()> {
    let mut pr = Progress::new(&app, 0);
    pr.stage("unmount", 0);
    helper::unmount(&drive, hard)?;
    platform::notify_drive(&drive, false);
    Ok(())
}

#[tauri::command]
fn list_mounts() -> Vec<helper::MountInfo> {
    helper::mounts()
}

#[tauri::command]
fn free_letters() -> Vec<String> {
    platform::free_letters()
}

#[tauri::command]
fn open_path(path: String) {
    platform::open_path(&path);
}

#[tauri::command]
async fn list_usb_drives() -> CmdResult<Vec<serde_json::Value>> {
    helper::list_drives()
}

#[tauri::command]
async fn create_raw_vault(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    device_path: String,
    header_path: String,
    keyfile_path: String,
    password: String,
) -> CmdResult<()> {
    require_paid("Creating a vault")?;
    if password.is_empty() || device_path.is_empty() || header_path.is_empty() {
        return Err("Choose the device and the header location and set a password".into());
    }
    let kdf = state.settings.lock().unwrap().kdf.clone();
    let mut pr = Progress::new(&app, 0);
    helper::create_raw(&device_path, &header_path, &keyfile_path, &password, &kdf, &mut |v| pr.relay(v))?;
    guard::checkin(&app);
    push_recent(&app, &state, settings::Recent::new("flash", &device_path, &header_path, &keyfile_path, ""));
    Ok(())
}

/// Закрыть приложение, не дожидаясь идущей операции (пользователь подтвердил).
#[tauri::command]
fn force_close(app: tauri::AppHandle) {
    FORCE_CLOSE.store(true, std::sync::atomic::Ordering::SeqCst);
    app.exit(0);
}

static FORCE_CLOSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Выход из трея: если идёт операция — показать окно и спросить, иначе выйти.
pub(crate) fn request_quit(app: &tauri::AppHandle) {
    use tauri::Emitter;
    if let Some(p) = progress::active() {
        platform::show_main(app);
        let _ = app.emit("close-blocked", p);
        return;
    }
    FORCE_CLOSE.store(true, std::sync::atomic::Ordering::SeqCst);
    app.exit(0);
}

// ─── Запуск ─────────────────────────────────────────────────────────────────────

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Помощник с правами администратора доверяет pv-app.exe по пути к файлу. Через эти
    // переменные окружения посторонний мог бы запустить настоящее приложение с открытым
    // портом отладки WebView2 и управлять им извне — поэтому они игнорируются.
    #[cfg(windows)]
    for var in [
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
        "WEBVIEW2_USER_DATA_FOLDER",
        "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
        "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
    ] {
        std::env::remove_var(var);
    }
    let builder = tauri::Builder::default();
    let builder = platform::plugins(builder);
    builder
        .manage(AppState::default())
        .setup(|app| {
            let handle = app.handle().clone();
            let s = Settings::load(&handle);
            platform::apply_hotkey(&handle, &s.panic_hotkey);
            let background = s.background;
            guard::write_deadman_file(&handle, &s);
            *app.state::<AppState>().settings.lock().unwrap() = s;
            // Таймер бездействия проверяется до того, как пользователь что-либо увидит.
            guard::check_deadman(&handle);
            guard::start_watchdog(&handle);
            platform::setup_background(&handle, background);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            get_settings,
            save_settings,
            recent_remove,
            resize_vault,
            rename_vault,
            license_status,
            license_machine_id,
            license_activate,
            license_deactivate,
            pick_open,
            pick_save,
            pick_files,
            pick_folder,
            suggest_vault_path,
            list_local_vaults,
            delete_local_vault,
            import_vault,
            create_keyfile,
            vault_status,
            create_vault,
            open_vault,
            migrate_vault,
            lock_vault,
            lock_all,
            change_password,
            backup_header,
            fs_list,
            fs_mkdir,
            fs_remove,
            fs_rename,
            fs_add,
            fs_add_bytes,
            fs_extract,
            fs_export,
            fs_read,
            panic,
            mount_vault,
            unmount_drive,
            list_mounts,
            free_letters,
            open_path,
            list_usb_drives,
            create_raw_vault,
            force_close,
            set_duress_password,
        ])
        // Закрытие окна во время долгой операции (шифрование флешки, разметка, перенос файлов)
        // оборвало бы её на середине — спрашиваем фронтенд, а он — пользователя.
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let background = cfg!(desktop)
                    && window.app_handle().state::<AppState>().settings.lock().unwrap().background;
                if background && !FORCE_CLOSE.load(std::sync::atomic::Ordering::SeqCst) {
                    // Работа в фоне: крестик прячет окно в трей, паника и таймер продолжают работать.
                    api.prevent_close();
                    let _ = window.hide();
                } else if !FORCE_CLOSE.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Some(p) = progress::active() {
                        api.prevent_close();
                        use tauri::Emitter;
                        let _ = window.emit("close-blocked", p);
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building Panic Vault")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { .. } = event {
                let st = app.state::<AppState>();
                // try_lock: при принудительном закрытии сессию может держать идущая операция —
                // ждать её нельзя; ключи всё равно исчезнут вместе с процессом.
                if let Ok(mut s) = st.session.try_lock() {
                    *s = None;
                }
                let unmount = st.settings.lock().unwrap().unmount_on_exit;
                // Во время операции хелпера (подключение) отключение встало бы в очередь за ней.
                if unmount && progress::active().is_none() && !helper::mounts().is_empty() {
                    let _ = helper::unmount_all(false);
                }
            }
        });
}
