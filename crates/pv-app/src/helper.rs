//! Связь с elevated-хелпером `pv-mount.exe` (Windows).
//!
//! GUI работает без прав администратора. Операции с дисками (WNBD, diskpart, сырые флешки)
//! выполняет `pv-mount.exe elevated op.json`, запущенный задачей планировщика
//! «Panic Vault Elevated Helper» (создаётся установщиком — без UAC-запроса при каждом
//! использовании). Если задачи нет (dev-сборка), хелпер запускается через UAC (runas).
//!
//! Протокол: GUI пишет `%LOCALAPPDATA%\PanicVault\op.json` с уникальным `id`, запускает
//! хелпер и ждёт `result.json` с тем же `id`. Вызовы сериализуются мьютексом.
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

    fn new_id() -> String {
        let mut b = [0u8; 12];
        let _ = getrandom::getrandom(&mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Запустить хелпер: задачей планировщика или, если её нет, через UAC.
    fn launch(op_path: &std::path::Path) -> Result<(), String> {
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
        runas(&exe, &format!("elevated \"{}\"", op_path.display()))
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

    /// Выполнить операцию хелпера. Пока она идёт, прогресс из `progress.json` (хелпер пишет
    /// его с тем же `id`) передаётся в `on_progress`. `timeout` отсчитывается от последнего
    /// сообщения о прогрессе: долгая, но живая операция (разметка большой флешки) не обрывается.
    pub fn call(
        mut op: serde_json::Value,
        timeout: Duration,
        on_progress: &mut dyn FnMut(&serde_json::Value),
    ) -> Result<serde_json::Value, String> {
        let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = state_dir();
        let op_path = dir.join("op.json");
        let res_path = dir.join("result.json");
        let prog_path = dir.join("progress.json");
        let _ = std::fs::remove_file(&res_path);
        let _ = std::fs::remove_file(&prog_path);
        let id = new_id();
        op["id"] = serde_json::json!(id);
        std::fs::write(&op_path, serde_json::to_vec(&op).map_err(|e| e.to_string())?)
            .map_err(|e| format!("write op: {e}"))?;
        if let Err(e) = launch(&op_path) {
            let _ = std::fs::remove_file(&op_path);
            return Err(e);
        }
        let mut deadline = Instant::now() + timeout;
        let mut last_prog = Vec::new();
        loop {
            if let Ok(b) = std::fs::read(&prog_path) {
                if b != last_prog {
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b) {
                        if v["id"].as_str() == Some(id.as_str()) {
                            on_progress(&v);
                            deadline = Instant::now() + timeout;
                        }
                    }
                    last_prog = b;
                }
            }
            if let Ok(b) = std::fs::read(&res_path) {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b) {
                    if v["id"].as_str() == Some(id.as_str()) {
                        let _ = std::fs::remove_file(&res_path);
                        let _ = std::fs::remove_file(&prog_path);
                        if v["ok"].as_bool() == Some(true) {
                            return Ok(v);
                        }
                        return Err(v["error"].as_str().unwrap_or("helper error").to_string());
                    }
                }
            }
            if Instant::now() > deadline {
                // Пароль не должен остаться на диске, если хелпер так и не стартовал.
                let _ = std::fs::remove_file(&op_path);
                return Err("The helper did not respond in time".into());
            }
            std::thread::sleep(Duration::from_millis(150));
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
