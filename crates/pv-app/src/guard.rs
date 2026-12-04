//! Защита на случай изъятия устройства.
//!
//! * **Пароль-ловушка.** Если вместо настоящего пароля ввести особый пароль, приложение молча
//!   сжигает заголовки всех известных хранилищ и отвечает обычным «Неверный пароль».
//!   Хранится только соль и Argon2id-хэш; во фронтенд уходит лишь признак «задан».
//! * **Таймер бездействия.** Если N дней не было входа — успешного ввода пароля хранилища, —
//!   заголовки сгорают. Простой запуск приложения входом не считается: иначе посторонний мог
//!   бы «продлить» таймер. Срок проверяется при запуске, раз в несколько минут, пока
//!   приложение работает (в т.ч. в фоне), а на Android — ещё и фоновой задачей системы
//!   (`DeadmanWorker.kt`), которая читает `deadman.json`.

use std::time::Duration;

use tauri::{Emitter, Manager};

use crate::{AppState, Settings};

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn duress_digest(salt_hex: &str, password: &str) -> Option<String> {
    let salt: Vec<u8> = (0..salt_hex.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(salt_hex.get(i..i + 2)?, 16).ok())
        .collect();
    if salt.len() < 16 {
        return None;
    }
    let k = pv_core::derive_password_key(pv_core::KdfParams::by_name("standard"), password.as_bytes(), &salt).ok()?;
    Some(hex(&k[..]))
}

/// Задать (или снять — пустой строкой) пароль-ловушку.
pub fn set_duress(s: &mut Settings, password: &str) -> Result<(), String> {
    if password.is_empty() {
        s.duress_salt.clear();
        s.duress_hash.clear();
        return Ok(());
    }
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|e| e.to_string())?;
    s.duress_salt = hex(&salt);
    s.duress_hash = duress_digest(&s.duress_salt, password).ok_or("argon2 failed")?;
    Ok(())
}

/// Совпадает ли введённый пароль с паролем-ловушкой.
pub fn is_duress(app: &tauri::AppHandle, password: &str) -> bool {
    let (salt, hash) = {
        let s = app.state::<AppState>().settings.lock().unwrap().clone();
        (s.duress_salt, s.duress_hash)
    };
    if hash.is_empty() || password.is_empty() {
        return false;
    }
    match duress_digest(&salt, password) {
        // Сравнение без раннего выхода.
        Some(d) => d.len() == hash.len() && d.bytes().zip(hash.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0,
        None => false,
    }
}

/// Сработала ловушка: сжечь всё, не выдав этого ни словом. Список недавних не трогаем —
/// пустой список сразу после «неверного пароля» выглядел бы подозрительно.
pub fn trigger_duress(app: &tauri::AppHandle) {
    let _ = crate::burn_everything(app, false);
}

/// Проверка пароля-ловушки, не заметная по времени ответа.
///
/// Если сразу ответить «неверный пароль», ответ придёт заметно быстрее обычного: при обычной
/// ошибке выполняется ещё и Argon2 с параметрами заголовка (а при подключении — весь вызов
/// помощника). Поэтому команда с паролем-ловушкой проходит тот же путь, что и с неверным
/// паролем, а заголовки сгорают при выходе из команды (`Drop`), до того как ответ уйдёт в
/// интерфейс. Если пароль-ловушка случайно совпал с настоящим, команда всё равно обязана
/// вернуть ошибку: для этого после успешной проверки пароля вызывается [`Duress::armed`].
pub struct Duress<'a> {
    app: &'a tauri::AppHandle,
    armed: bool,
}

impl<'a> Duress<'a> {
    pub fn check(app: &'a tauri::AppHandle, password: &str) -> Self {
        Duress { app, armed: is_duress(app, password) }
    }

    pub fn armed(&self) -> bool {
        self.armed
    }
}

impl Drop for Duress<'_> {
    fn drop(&mut self) {
        if self.armed {
            trigger_duress(self.app);
        }
    }
}

/// Отметить вход (успешный ввод пароля) — таймер бездействия начинается заново.
pub fn checkin(app: &tauri::AppHandle) {
    let st = app.state::<AppState>();
    let mut s = st.settings.lock().unwrap();
    s.last_checkin = now();
    let _ = s.save(app);
    write_deadman_file(app, &s);
}

/// Срок таймера (unix, с) или None, если таймер выключен.
pub fn deadline(s: &Settings) -> Option<u64> {
    (s.deadman_days > 0).then(|| s.last_checkin.max(1) + s.deadman_days as u64 * 86_400)
}

/// Проверить таймер; если срок вышел — сжечь заголовки. Возвращает true, если сработал.
pub fn check_deadman(app: &tauri::AppHandle) -> bool {
    let expired = {
        let st = app.state::<AppState>();
        let s = st.settings.lock().unwrap();
        deadline(&s).is_some_and(|d| now() >= d)
    };
    if !expired {
        return false;
    }
    let _ = crate::burn_everything(app, true);
    // Таймер одноразовый: заголовков больше нет, повторять нечего.
    let st = app.state::<AppState>();
    let mut s = st.settings.lock().unwrap();
    s.deadman_days = 0;
    let _ = s.save(app);
    write_deadman_file(app, &s);
    drop(s);
    let _ = app.emit("deadman-fired", ());
    true
}

/// Фоновая проверка, пока процесс жив (в том числе свёрнутым в трей).
pub fn start_watchdog(app: &tauri::AppHandle) {
    let app = app.clone();
    std::thread::spawn(move || loop {
        check_deadman(&app);
        std::thread::sleep(Duration::from_secs(300));
    });
}

/// Для фоновой задачи Android: срок и пути заголовков (сам Kotlin-код Rust не вызывает).
pub fn write_deadman_file(app: &tauri::AppHandle, s: &Settings) {
    if !cfg!(target_os = "android") {
        return;
    }
    let Ok(dir) = app.path().app_data_dir() else { return };
    let path = dir.join("deadman.json");
    let Some(deadline) = deadline(s) else {
        let _ = std::fs::remove_file(&path);
        return;
    };
    let headers = crate::known_headers(app, s);
    let v = serde_json::json!({ "deadline": deadline, "headers": headers });
    let _ = std::fs::create_dir_all(&dir);
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, serde_json::to_vec(&v).unwrap_or_default()).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}
