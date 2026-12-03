//! Офлайн-лицензирование Panic Vault: подписанные ключи (Ed25519) + пробный период.
//!
//! # Что это даёт и чего НЕ даёт
//!
//! Лицензионный ключ подписан приватным ключом издателя; приложение проверяет подпись
//! встроенным публичным ключом. Подделать ключ без приватного ключа нельзя — это надёжно.
//!
//! **Но проверка выполняется на машине пользователя**, а значит её можно обойти патчем
//! бинарника: любой клиентский DRM в конечном счёте обходится. Цель этого модуля —
//! честная монетизация (удобно купить, невозможно случайно «нагенерить» ключей), а не
//! неломаемая защита. Пробный период хранится в нескольких местах и подписан меткой от
//! идентификатора машины: это ловит случайную правку файла, но не целенаправленную чистку.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Длительность пробного периода.
pub const TRIAL_DAYS: u64 = 3;

const SECS_PER_DAY: u64 = 86_400;
const TOKEN_PREFIX: &str = "PV1.";
const TRIAL_MAGIC: &str = "PVTRIAL1";
/// Константа для метки целостности пробного периода (обфускация, не секрет).
const PEPPER: &[u8] = b"panic-vault/trial/v1";

/// Публичный ключ издателя (hex, 32 байта). Задаётся при сборке через
/// `PV_LICENSE_PUBKEY`; иначе используется ключ по умолчанию из репозитория.
const DEFAULT_PUBKEY_HEX: &str =
    "2cf7db15afa3fcd2eaa0ec27c04ed87bb4fa4a0e5e3320286c0224576b383cd9";

/// Данные лицензии (полезная нагрузка подписанного ключа).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct License {
    /// Продукт, для которого выдан ключ.
    #[serde(rename = "p")]
    pub product: String,
    /// Редакция/тариф.
    #[serde(rename = "e", default)]
    pub edition: String,
    /// Кому выдана (имя или e-mail).
    #[serde(rename = "n", default)]
    pub licensee: String,
    /// Когда выдана (unix-время).
    #[serde(rename = "i", default)]
    pub issued: u64,
    /// Когда истекает (unix-время); `None` — бессрочная.
    #[serde(rename = "x", default)]
    pub expires: Option<u64>,
    /// Привязка к машине: `machine_id()`; `None` — без привязки.
    #[serde(rename = "m", default)]
    pub machine: Option<String>,
}

/// Текущее состояние лицензирования.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Status {
    /// Активирована действующая лицензия.
    Licensed { licensee: String, edition: String, expires: Option<u64> },
    /// Идёт пробный период.
    Trial { days_left: u64, hours_left: u64 },
    /// Пробный период закончился (или лицензия истекла).
    Expired { reason: String },
}

impl Status {
    /// Разрешены ли платные действия (создание томов, монтирование диска).
    pub fn allows_paid_features(&self) -> bool {
        !matches!(self, Status::Expired { .. })
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn public_key() -> Option<VerifyingKey> {
    let hex = option_env!("PV_LICENSE_PUBKEY").unwrap_or(DEFAULT_PUBKEY_HEX);
    let bytes = hex_decode(hex)?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Стабильный идентификатор машины (хеш от Windows MachineGuid).
///
/// Используется для привязки лицензий и для метки пробного периода. Возвращает
/// `"unknown"`, если MachineGuid недоступен.
pub fn machine_id() -> String {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::ERROR_SUCCESS;
        use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

        let mut buf = [0u16; 128];
        let mut size = std::mem::size_of_val(&buf) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                windows::core::w!("SOFTWARE\\Microsoft\\Cryptography"),
                windows::core::w!("MachineGuid"),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr() as *mut std::ffi::c_void),
                Some(&mut size),
            )
        };
        if status != ERROR_SUCCESS {
            return "unknown".into();
        }
        let chars = (size as usize / 2).saturating_sub(1);
        let guid = String::from_utf16_lossy(&buf[..chars]);

        let mut h = Sha256::new();
        h.update(b"panic-vault/machine/v1");
        h.update(guid.as_bytes());
        hex_encode(&h.finalize()[..16])
    }

    #[cfg(not(windows))]
    {
        // Для MVP на Android пока возвращаем статичный ID
        "android_mvp_device_id".into()
    }
}

/// Каталог состояния приложения (создаётся при необходимости).
fn state_dir(env_var: &str) -> Option<PathBuf> {
    #[cfg(target_os = "android")]
    {
        let dir = PathBuf::from("/data/user/0/org.ospab.panicvault/files/PanicVault_License");
        std::fs::create_dir_all(&dir).ok()?;
        return Some(dir);
    }
    let base = std::env::var_os(env_var)?;
    let dir = PathBuf::from(base).join("PanicVault");
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// Файл с активированной лицензией.
fn license_path() -> Option<PathBuf> {
    Some(state_dir("LOCALAPPDATA")?.join("license.key"))
}

/// Места хранения записи о пробном периоде (избыточность против случайного удаления).
fn trial_paths() -> Vec<PathBuf> {
    ["LOCALAPPDATA", "APPDATA"]
        .iter()
        .filter_map(|v| state_dir(v).map(|d| d.join("state.dat")))
        .collect()
}

// --- Проверка лицензионного ключа ---

/// Разобрать и проверить подпись ключа. Не обращается к диску и сети.
pub fn verify_token(token: &str) -> Result<License, String> {
    let body = token.trim().strip_prefix(TOKEN_PREFIX).ok_or("Unknown license key format")?;
    let (payload_b64, sig_b64) = body.split_once('.').ok_or("License key is malformed")?;

    let payload = B64.decode(payload_b64.trim()).map_err(|_| "License key is malformed")?;
    let sig_bytes = B64.decode(sig_b64.trim()).map_err(|_| "License key is malformed")?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| "License key is malformed")?;

    let vk = public_key().ok_or("No valid public key embedded in this build")?;
    vk.verify(&payload, &Signature::from_bytes(&sig_arr))
        .map_err(|_| "Invalid key signature")?;

    let license: License =
        serde_json::from_slice(&payload).map_err(|_| "Failed to parse license data")?;

    if license.product != "panic-vault" {
        return Err("This key was issued for a different product".into());
    }
    if let Some(exp) = license.expires {
        if now() > exp {
            return Err("This license key has expired".into());
        }
    }
    if let Some(m) = &license.machine {
        if *m != machine_id() {
            return Err("This key is bound to a different machine".into());
        }
    }
    Ok(license)
}

/// Проверить ключ и сохранить его как активированный.
pub fn activate(token: &str) -> Result<License, String> {
    let license = verify_token(token)?;
    let path = license_path().ok_or("Cannot access application data directory")?;
    std::fs::write(&path, token.trim().as_bytes()).map_err(|e| format!("Failed to save license: {e}"))?;
    Ok(license)
}

/// Удалить активированную лицензию с этой машины.
pub fn deactivate() -> Result<(), String> {
    if let Some(p) = license_path() {
        if p.exists() {
            std::fs::remove_file(&p).map_err(|e| format!("Failed to remove license: {e}"))?;
        }
    }
    Ok(())
}

/// Загрузить сохранённую лицензию, если она есть и действительна.
pub fn stored_license() -> Option<License> {
    let token = std::fs::read_to_string(license_path()?).ok()?;
    verify_token(&token).ok()
}

// --- Пробный период ---

struct TrialRecord {
    first_run: u64,
    last_seen: u64,
}

fn trial_tag(first: u64, last: u64) -> String {
    let mut h = Sha256::new();
    h.update(PEPPER);
    h.update(machine_id().as_bytes());
    h.update(first.to_le_bytes());
    h.update(last.to_le_bytes());
    hex_encode(&h.finalize()[..16])
}

fn parse_trial(text: &str) -> Option<TrialRecord> {
    let mut parts = text.trim().split('|');
    if parts.next()? != TRIAL_MAGIC {
        return None;
    }
    let first: u64 = parts.next()?.parse().ok()?;
    let last: u64 = parts.next()?.parse().ok()?;
    let tag = parts.next()?;
    if tag != trial_tag(first, last) {
        return None; // запись правили вручную
    }
    Some(TrialRecord { first_run: first, last_seen: last })
}

fn write_trial(rec: &TrialRecord) {
    let line = format!(
        "{TRIAL_MAGIC}|{}|{}|{}",
        rec.first_run,
        rec.last_seen,
        trial_tag(rec.first_run, rec.last_seen)
    );
    for p in trial_paths() {
        let _ = std::fs::write(p, line.as_bytes());
    }
}

/// Прочитать запись пробного периода: берём **самый ранний** first_run и **самый поздний**
/// last_seen из всех копий, чтобы удаление одной копии не продлевало триал.
fn read_trial() -> Option<TrialRecord> {
    let mut best: Option<TrialRecord> = None;
    for p in trial_paths() {
        let Ok(text) = std::fs::read_to_string(&p) else { continue };
        let Some(rec) = parse_trial(&text) else { continue };
        best = Some(match best {
            None => rec,
            Some(b) => TrialRecord {
                first_run: b.first_run.min(rec.first_run),
                last_seen: b.last_seen.max(rec.last_seen),
            },
        });
    }
    best
}

/// Текущее состояние лицензирования. Первый вызов запускает пробный период.
pub fn status() -> Status {
    if let Some(lic) = stored_license() {
        return Status::Licensed {
            licensee: lic.licensee,
            edition: if lic.edition.is_empty() { "pro".into() } else { lic.edition },
            expires: lic.expires,
        };
    }

    let n = now();
    let rec = match read_trial() {
        Some(r) => r,
        None => {
            // Первый запуск на этой машине — начинаем отсчёт.
            let r = TrialRecord { first_run: n, last_seen: n };
            write_trial(&r);
            r
        }
    };

    // Откат системных часов назад — не продлевает пробный период.
    if n + 60 < rec.last_seen {
        return Status::Expired { reason: "Обнаружен перевод системных часов назад".into() };
    }

    let updated = TrialRecord { first_run: rec.first_run, last_seen: n.max(rec.last_seen) };
    write_trial(&updated);

    let deadline = rec.first_run + TRIAL_DAYS * SECS_PER_DAY;
    if n >= deadline {
        return Status::Expired { reason: format!("Пробный период ({TRIAL_DAYS} дн.) закончился") };
    }
    let left = deadline - n;
    Status::Trial { days_left: left / SECS_PER_DAY, hours_left: (left % SECS_PER_DAY) / 3600 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage_tokens() {
        assert!(verify_token("").is_err());
        assert!(verify_token("PV1.not-base64!!.sig").is_err());
        assert!(verify_token("XX1.abc.def").is_err());
    }

    #[test]
    fn rejects_unsigned_payload() {
        // Корректный по форме, но подписан не тем ключом (все нули).
        let payload = br#"{"p":"panic-vault","n":"eve"}"#;
        let token =
            format!("{TOKEN_PREFIX}{}.{}", B64.encode(payload), B64.encode([0u8; 64]));
        assert!(verify_token(&token).is_err());
    }

    #[test]
    fn trial_tag_detects_tampering() {
        let rec = TrialRecord { first_run: 1000, last_seen: 2000 };
        let good = format!("{TRIAL_MAGIC}|1000|2000|{}", trial_tag(1000, 2000));
        assert!(parse_trial(&good).is_some());
        // Подмена даты старта без пересчёта метки не проходит.
        let bad = format!("{TRIAL_MAGIC}|999999|2000|{}", trial_tag(rec.first_run, rec.last_seen));
        assert!(parse_trial(&bad).is_none());
    }

    #[test]
    fn machine_id_is_stable_and_nonempty() {
        let a = machine_id();
        assert_eq!(a, machine_id());
        assert!(!a.is_empty());
    }
}
