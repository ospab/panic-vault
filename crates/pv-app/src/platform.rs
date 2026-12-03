//! Платформенный слой: диалоги выбора файлов, чтение/запись по пути или content:// URI,
//! глобальная горячая клавиша паники, уведомления Проводника.

use std::path::PathBuf;

use pv_core::vaultfs::VaultFs;
use tauri::Manager;

use crate::progress::{CountRead, Progress};
use crate::{err, AppBackend, CmdResult};

#[cfg(target_os = "android")]
pub const NAME: &str = "android";
#[cfg(windows)]
pub const NAME: &str = "windows";
#[cfg(not(any(windows, target_os = "android")))]
pub const NAME: &str = "desktop";

/// Каталог томов внутри данных приложения.
pub fn vaults_dir(app: &tauri::AppHandle) -> PathBuf {
    app.path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("PanicVault"))
        .join("vaults")
}

fn is_uri(p: &str) -> bool {
    p.starts_with("content://") || p.starts_with("file://")
}

// ─── Плагины ────────────────────────────────────────────────────────────────────

#[cfg(desktop)]
pub fn plugins(b: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    use tauri_plugin_global_shortcut::ShortcutState;
    // Один экземпляр: приложение может уже работать в трее — повторный запуск открывает его окно.
    b.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
    .plugin(
        tauri_plugin_global_shortcut::Builder::new()
            .with_handler(|app, _shortcut, event| {
                if event.state() == ShortcutState::Pressed {
                    hotkey_panic(app.clone());
                }
            })
            .build(),
    )
}

#[cfg(mobile)]
pub fn plugins(b: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    b.plugin(tauri_plugin_dialog::init()).plugin(tauri_plugin_fs::init())
}

/// Паника по горячей клавише — без подтверждения, режим из настроек.
#[cfg(desktop)]
fn hotkey_panic(app: tauri::AppHandle) {
    use tauri::Emitter;
    std::thread::spawn(move || {
        let st = app.state::<crate::AppState>();
        let (burn, close) = {
            let s = st.settings.lock().unwrap();
            (s.panic_mode == "burn", s.panic_close_app)
        };
        let _ = app.emit("panic-started", ());
        let rep = crate::do_panic(&app, burn);
        if close {
            app.exit(0);
        } else {
            let _ = app.emit("panic-done", rep);
        }
    });
}

#[cfg(desktop)]
pub fn apply_hotkey(app: &tauri::AppHandle, hotkey: &str) {
    use tauri_plugin_global_shortcut::GlobalShortcutExt;
    let gs = app.global_shortcut();
    let _ = gs.unregister_all();
    if !hotkey.trim().is_empty() {
        if let Err(e) = gs.register(hotkey.trim()) {
            eprintln!("panic hotkey {hotkey}: {e}");
        }
    }
}

#[cfg(mobile)]
pub fn apply_hotkey(_: &tauri::AppHandle, _: &str) {}

// ─── Работа в фоне (Windows): трей, автозапуск ───────────────────────────────────
//
// Глобальную комбинацию Windows доставляет только процессу в сеансе пользователя, поэтому
// «демон» — само приложение без окна: запускается при входе с ключом `--background`, живёт
// в трее, закрытие окна его прячет. Горячая клавиша паники и таймер бездействия работают,
// пока процесс жив.

#[cfg(desktop)]
pub fn show_main(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

#[cfg(desktop)]
pub fn setup_background(app: &tauri::AppHandle, enabled: bool) {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let hidden_start = std::env::args().any(|a| a == "--background");
    if !(hidden_start && enabled) {
        show_main(app);
    }
    let build = || -> tauri::Result<()> {
        let open = MenuItem::with_id(app, "open", "Открыть Panic Vault", true, None::<&str>)?;
        let panic = MenuItem::with_id(app, "panic", "Паника", true, None::<&str>)?;
        let quit = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
        let sep = PredefinedMenuItem::separator(app)?;
        let menu = Menu::with_items(app, &[&open, &panic, &sep, &quit])?;
        let mut tb = TrayIconBuilder::with_id("main")
            .tooltip("Panic Vault")
            .menu(&menu)
            .show_menu_on_left_click(false)
            .on_menu_event(|app, e| match e.id().as_ref() {
                "open" => show_main(app),
                "panic" => hotkey_panic(app.clone()),
                "quit" => crate::request_quit(app),
                _ => {}
            })
            .on_tray_icon_event(|tray, e| {
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                    show_main(tray.app_handle());
                }
            });
        if let Some(icon) = app.default_window_icon() {
            tb = tb.icon(icon.clone());
        }
        tb.build(app)?;
        Ok(())
    };
    if let Err(e) = build() {
        eprintln!("tray: {e}");
    }
    apply_background(app, enabled);
}

#[cfg(desktop)]
pub fn apply_background(app: &tauri::AppHandle, enabled: bool) {
    if let Some(t) = app.tray_by_id("main") {
        let _ = t.set_visible(enabled);
    }
    set_autostart(enabled);
}

#[cfg(windows)]
fn set_autostart(enabled: bool) {
    use std::os::windows::process::CommandExt;
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let mut c = std::process::Command::new("reg");
    c.creation_flags(0x0800_0000).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    if enabled {
        let Ok(exe) = std::env::current_exe() else { return };
        let cmd = format!("\"{}\" --background", exe.display());
        c.args(["add", KEY, "/v", "Panic Vault", "/t", "REG_SZ", "/d", &cmd, "/f"]);
    } else {
        c.args(["delete", KEY, "/v", "Panic Vault", "/f"]);
    }
    let _ = c.status();
}

#[cfg(all(desktop, not(windows)))]
fn set_autostart(_: bool) {}

#[cfg(mobile)]
pub fn show_main(_: &tauri::AppHandle) {}
#[cfg(mobile)]
pub fn setup_background(_: &tauri::AppHandle, _: bool) {}
#[cfg(mobile)]
pub fn apply_background(_: &tauri::AppHandle, _: bool) {}

// ─── Диалоги ────────────────────────────────────────────────────────────────────

#[cfg(desktop)]
pub fn pick_open(_: &tauri::AppHandle, title: &str) -> Option<String> {
    rfd::FileDialog::new().set_title(title).pick_file().map(|p| p.to_string_lossy().into_owned())
}

#[cfg(desktop)]
pub fn pick_save(_: &tauri::AppHandle, title: &str, name: &str) -> Option<String> {
    rfd::FileDialog::new()
        .set_title(title)
        .set_file_name(name)
        .save_file()
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(desktop)]
pub fn pick_files(_: &tauri::AppHandle) -> Option<Vec<String>> {
    rfd::FileDialog::new()
        .pick_files()
        .map(|v| v.into_iter().map(|p| p.to_string_lossy().into_owned()).collect())
}

#[cfg(desktop)]
pub fn pick_folder(_: &tauri::AppHandle, title: &str) -> Option<String> {
    rfd::FileDialog::new().set_title(title).pick_folder().map(|p| p.to_string_lossy().into_owned())
}

#[cfg(mobile)]
pub fn pick_open(app: &tauri::AppHandle, title: &str) -> Option<String> {
    use tauri_plugin_dialog::DialogExt;
    app.dialog().file().set_title(title).blocking_pick_file().map(|p| p.to_string())
}

#[cfg(mobile)]
pub fn pick_save(app: &tauri::AppHandle, title: &str, name: &str) -> Option<String> {
    use tauri_plugin_dialog::DialogExt;
    app.dialog().file().set_title(title).set_file_name(name).blocking_save_file().map(|p| p.to_string())
}

#[cfg(mobile)]
pub fn pick_files(_: &tauri::AppHandle) -> Option<Vec<String>> {
    None // на Android файлы добавляются через <input type=file> → fs_add_bytes
}

#[cfg(mobile)]
pub fn pick_folder(_: &tauri::AppHandle, _: &str) -> Option<String> {
    None
}

// ─── Чтение/запись по пути или URI ──────────────────────────────────────────────

#[cfg(mobile)]
fn uri_path(p: &str) -> CmdResult<tauri_plugin_fs::FilePath> {
    p.parse::<tauri_plugin_fs::FilePath>().map_err(|e| format!("{e:?}"))
}

pub fn read_any(app: &tauri::AppHandle, path: &str) -> CmdResult<Vec<u8>> {
    if is_uri(path) {
        #[cfg(mobile)]
        {
            use std::io::Read;
            use tauri_plugin_fs::FsExt;
            let mut opts = tauri_plugin_fs::OpenOptions::new();
            opts.read(true);
            let mut f = app.fs().open(uri_path(path)?, opts).map_err(err)?;
            let mut v = Vec::new();
            f.read_to_end(&mut v).map_err(err)?;
            return Ok(v);
        }
    }
    let _ = app;
    std::fs::read(path).map_err(err)
}

pub fn write_any(app: &tauri::AppHandle, path: &str, data: &[u8]) -> CmdResult<()> {
    if is_uri(path) {
        #[cfg(mobile)]
        {
            use std::io::Write;
            use tauri_plugin_fs::FsExt;
            let mut opts = tauri_plugin_fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            let mut f = app.fs().open(uri_path(path)?, opts).map_err(err)?;
            f.write_all(data).map_err(err)?;
            return f.sync_all().map_err(err);
        }
    }
    let _ = app;
    let p = std::path::Path::new(path);
    if let Some(d) = p.parent() {
        if !d.as_os_str().is_empty() {
            std::fs::create_dir_all(d).map_err(err)?;
        }
    }
    // Запись через временный файл: обрыв не оставит полузаписанный заголовок.
    let tmp = p.with_extension("pvtmp");
    std::fs::write(&tmp, data).map_err(err)?;
    std::fs::rename(&tmp, p).map_err(err)
}

/// Потоково скопировать файл (путь или URI) в `dest` — без загрузки целиком в память.
pub fn copy_in(app: &tauri::AppHandle, src: &str, dest: &std::path::Path, pr: &mut Progress) -> CmdResult<()> {
    if let Some(d) = dest.parent() {
        std::fs::create_dir_all(d).map_err(err)?;
    }
    let mut out = std::fs::File::create(dest).map_err(err)?;
    if is_uri(src) {
        #[cfg(mobile)]
        {
            use tauri_plugin_fs::FsExt;
            let mut opts = tauri_plugin_fs::OpenOptions::new();
            opts.read(true);
            let f = app.fs().open(uri_path(src)?, opts).map_err(err)?;
            std::io::copy(&mut CountRead { inner: f, progress: pr }, &mut out).map_err(err)?;
            return out.sync_all().map_err(err);
        }
    }
    let _ = app;
    let f = std::fs::File::open(src).map_err(err)?;
    std::io::copy(&mut CountRead { inner: f, progress: pr }, &mut out).map_err(err)?;
    out.sync_all().map_err(err)
}

/// Затереть файл случайными байтами и удалить.
pub fn shred(path: &str) -> CmdResult<()> {
    let len = std::fs::metadata(path).map_err(err)?.len() as usize;
    let mut junk = vec![0u8; len.min(16 * 1024 * 1024)];
    getrandom::getrandom(&mut junk).map_err(err)?;
    std::fs::write(path, &junk).map_err(err)?;
    std::fs::remove_file(path).map_err(err)
}

/// Объём файла или (рекурсивно) папки ОС; для content:// URI — 0 (неизвестен заранее).
pub fn source_size(src: &str) -> u64 {
    if is_uri(src) {
        return 0;
    }
    fn walk(p: &std::path::Path) -> u64 {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() => std::fs::read_dir(p).map(|rd| rd.flatten().map(|e| walk(&e.path())).sum()).unwrap_or(0),
            Ok(m) => m.len(),
            Err(_) => 0,
        }
    }
    walk(std::path::Path::new(src))
}

/// Добавить в каталог `dir` тома файл или (рекурсивно) папку ОС. Возвращает число файлов.
pub fn add_source(app: &tauri::AppHandle, fs: &VaultFs<'_, AppBackend>, dir: &str, src: &str, pr: &mut Progress) -> CmdResult<usize> {
    if is_uri(src) {
        let data = read_any(app, src)?;
        let name = src.rsplit(['/', '%']).next().unwrap_or("file").to_string();
        pr.item(&name);
        fs.write_file(&crate::join(dir, &name), &mut CountRead { inner: &data[..], progress: pr }).map_err(err)?;
        return Ok(1);
    }
    let p = PathBuf::from(src);
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or("bad path")?;
    let target = crate::join(dir, &name);
    if p.is_dir() {
        fs.mkdir_all(&target).map_err(err)?;
        let mut n = 0;
        for e in std::fs::read_dir(&p).map_err(err)?.flatten() {
            n += add_source(app, fs, &target, &e.path().to_string_lossy(), pr)?;
        }
        Ok(n)
    } else {
        let f = std::fs::File::open(&p).map_err(err)?;
        pr.item(&name);
        fs.write_file(&target, &mut CountRead { inner: f, progress: pr }).map_err(|e| format!("{name}: {e}"))?;
        Ok(1)
    }
}

// ─── Проводник и буквы дисков (Windows) ─────────────────────────────────────────

#[cfg(windows)]
pub fn notify_drive(letter: &str, added: bool) {
    use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_DRIVEADD, SHCNE_DRIVEREMOVED, SHCNF_PATHW};
    let l: String = letter.chars().take(1).collect();
    let path: Vec<u16> = format!("{l}:\\").encode_utf16().chain(std::iter::once(0)).collect();
    let ev = if added { SHCNE_DRIVEADD } else { SHCNE_DRIVEREMOVED };
    unsafe { SHChangeNotify(ev as i32, SHCNF_PATHW, path.as_ptr().cast(), std::ptr::null()) };
}

#[cfg(not(windows))]
pub fn notify_drive(_: &str, _: bool) {}

#[cfg(windows)]
pub fn free_letters() -> Vec<String> {
    let mask = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
    (b'D'..=b'Z')
        .rev()
        .filter(|c| mask & (1 << (c - b'A')) == 0)
        .map(|c| format!("{}:", c as char))
        .collect()
}

#[cfg(not(windows))]
pub fn free_letters() -> Vec<String> {
    Vec::new()
}

pub fn open_path(path: &str) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer").arg(path).spawn();
    }
    #[cfg(all(desktop, not(windows)))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(mobile)]
    {
        let _ = path;
    }
}
