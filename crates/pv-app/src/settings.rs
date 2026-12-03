//! Настройки приложения: JSON в каталоге конфигурации приложения.

use serde::{Deserialize, Serialize};
use tauri::Manager;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Recent {
    /// "file" — файл-контейнер, "flash" — сырая флешка.
    pub kind: String,
    pub vault: String,
    pub header: String,
    pub keyfile: String,
    pub name: String,
    pub used: u64,
}

impl Recent {
    pub fn new(kind: &str, vault: &str, header: &str, keyfile: &str, name: &str) -> Self {
        let name = if name.is_empty() {
            vault.rsplit(['\\', '/']).next().unwrap_or(vault).trim_end_matches(".pv").to_string()
        } else {
            name.to_string()
        };
        Recent {
            kind: kind.into(),
            vault: vault.into(),
            header: header.into(),
            keyfile: keyfile.into(),
            name,
            used: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Settings {
    /// "ru" | "en"
    pub language: String,
    /// "system" | "dark" | "light"
    pub theme: String,
    /// Профиль Argon2id для новых томов и смены пароля: "standard" | "strong" | "paranoid".
    pub kdf: String,
    /// Буква по умолчанию ("" — первая свободная с конца алфавита).
    pub default_drive: String,
    pub read_only_mount: bool,
    pub open_explorer_on_mount: bool,
    /// 0 — не блокировать автоматически.
    pub auto_lock_minutes: u32,
    pub lock_on_minimize: bool,
    pub unmount_on_exit: bool,
    /// Глобальное сочетание клавиш («Ctrl+Alt+Shift+P»), "" — выключено.
    pub panic_hotkey: String,
    /// "lock" — закрыть всё; "burn" — дополнительно уничтожить заголовки.
    pub panic_mode: String,
    pub panic_delete_keyfile: bool,
    pub panic_close_app: bool,
    pub panic_clear_recent: bool,
    pub confirm_panic: bool,
    pub remember_recent: bool,
    pub show_hidden: bool,
    /// Паника в режиме «сжечь» уничтожает заголовки всех известных хранилищ (список недавних
    /// и тома во внутренней памяти), а не только открытых и подключённых.
    pub panic_burn_all: bool,
    /// Работать в фоне (Windows): запуск при входе, значок в трее, закрытие окна прячет его.
    /// Так горячая клавиша паники и таймер работают, даже когда окно закрыто.
    pub background: bool,
    /// Таймер бездействия: через столько дней без входа (успешного ввода пароля) заголовки
    /// сгорают. 0 — выключен.
    pub deadman_days: u32,
    /// Время последнего входа (unix, с). Ведёт только бэкенд.
    pub last_checkin: u64,
    /// Пароль-ловушка: соль и Argon2id-хэш (hex). Ведёт только бэкенд; во фронтенд уходит
    /// лишь признак «задан».
    pub duress_salt: String,
    pub duress_hash: String,
    /// Первый запуск пройден (экран приветствия и лицензии).
    pub onboarded: bool,
    pub recent: Vec<Recent>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            language: "ru".into(),
            theme: "system".into(),
            kdf: "strong".into(),
            default_drive: String::new(),
            read_only_mount: false,
            open_explorer_on_mount: true,
            auto_lock_minutes: 10,
            lock_on_minimize: false,
            unmount_on_exit: true,
            panic_hotkey: if cfg!(target_os = "android") { String::new() } else { "Ctrl+Alt+Shift+P".into() },
            panic_mode: "lock".into(),
            panic_delete_keyfile: false,
            panic_close_app: true,
            panic_clear_recent: true,
            confirm_panic: true,
            remember_recent: true,
            show_hidden: false,
            panic_burn_all: true,
            background: cfg!(windows),
            deadman_days: 0,
            last_checkin: 0,
            duress_salt: String::new(),
            duress_hash: String::new(),
            onboarded: false,
            recent: Vec::new(),
        }
    }
}

impl Settings {
    fn path(app: &tauri::AppHandle) -> Option<std::path::PathBuf> {
        app.path().app_config_dir().ok().map(|d| d.join("settings.json"))
    }

    pub fn load(app: &tauri::AppHandle) -> Settings {
        Self::path(app)
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, app: &tauri::AppHandle) -> Result<(), String> {
        let p = Self::path(app).ok_or("no config dir")?;
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &p).map_err(|e| e.to_string())
    }
}
