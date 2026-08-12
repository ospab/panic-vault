//! Инструмент издателя: создать пару ключей и выпускать лицензии.
//!
//! ```text
//! pv-keygen genkey [dir]
//!     Создаёт signing.key (ПРИВАТНЫЙ, хранить в тайне) и pubkey.hex (встраивается в сборку).
//!
//! pv-keygen issue <signing.key> <кому> [--days N] [--edition NAME] [--machine ID]
//!     Печатает лицензионный ключ. Без --days лицензия бессрочная.
//!     --machine привязывает ключ к конкретному компьютеру (значение берётся из приложения).
//! ```
//!
//! Приватный ключ **не должен** попадать в репозиторий или в дистрибутив приложения.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("genkey") => genkey(args.get(2).map(PathBuf::from)),
        Some("issue") => issue(&args[2..]),
        Some("verify") => verify(args.get(2).map(String::as_str).unwrap_or("")),
        Some("status") => show_status(),
        _ => {
            eprintln!("usage:");
            eprintln!("  pv-keygen genkey [dir]");
            eprintln!("  pv-keygen issue <signing.key> <licensee> [--days N] [--edition NAME] [--machine ID]");
            eprintln!("  pv-keygen verify <token>     — проверить ключ этой сборкой");
            eprintln!("  pv-keygen status             — состояние лицензии/триала на этой машине");
            std::process::exit(2);
        }
    }
}

fn verify(token: &str) {
    match pv_license::verify_token(token) {
        Ok(l) => {
            println!("VALID");
            println!("  продукт:  {}", l.product);
            println!("  редакция: {}", l.edition);
            println!("  кому:     {}", l.licensee);
            println!("  выдана:   {}", l.issued);
            match l.expires {
                Some(x) => println!("  истекает: {x}"),
                None => println!("  истекает: бессрочная"),
            }
            match l.machine {
                Some(m) => println!("  машина:   {m}"),
                None => println!("  машина:   не привязана"),
            }
        }
        Err(e) => {
            println!("INVALID: {e}");
            std::process::exit(1);
        }
    }
}

fn show_status() {
    println!("machine id: {}", pv_license::machine_id());
    match pv_license::status() {
        pv_license::Status::Licensed { licensee, edition, expires } => {
            println!("LICENSED  кому={licensee} редакция={edition} истекает={expires:?}");
        }
        pv_license::Status::Trial { days_left, hours_left } => {
            println!("TRIAL     осталось {days_left} дн. {hours_left} ч.");
        }
        pv_license::Status::Expired { reason } => println!("EXPIRED   {reason}"),
    }
}

fn genkey(dir: Option<PathBuf>) {
    let dir = dir.unwrap_or_else(|| PathBuf::from("."));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
    let mut seed = [0u8; 32];
    if getrandom::getrandom(&mut seed).is_err() {
        eprintln!("ERROR: нет источника случайности");
        std::process::exit(1);
    }
    let sk = SigningKey::from_bytes(&seed);
    let pk_hex = hex_encode(sk.verifying_key().as_bytes());

    let sk_path = dir.join("signing.key");
    let pk_path = dir.join("pubkey.hex");
    std::fs::write(&sk_path, hex_encode(&seed)).expect("write signing key");
    std::fs::write(&pk_path, &pk_hex).expect("write public key");

    println!("PRIVATE key -> {}   (ХРАНИТЬ В ТАЙНЕ, не коммитить)", sk_path.display());
    println!("PUBLIC  key -> {}", pk_path.display());
    println!("\nПубличный ключ: {pk_hex}");
    println!("Соберите приложение с ним:");
    println!("  set PV_LICENSE_PUBKEY={pk_hex}");
    println!("  cargo build --release -p pv-app");
}

fn issue(args: &[String]) {
    if args.len() < 2 {
        eprintln!("usage: pv-keygen issue <signing.key> <licensee> [--days N] [--edition NAME] [--machine ID]");
        std::process::exit(2);
    }
    let key_text = match std::fs::read_to_string(&args[0]) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ERROR: не прочитать ключ: {e}");
            std::process::exit(1);
        }
    };
    let seed: [u8; 32] = match hex_decode(&key_text).and_then(|v| v.try_into().ok()) {
        Some(s) => s,
        None => {
            eprintln!("ERROR: файл ключа повреждён");
            std::process::exit(1);
        }
    };
    let sk = SigningKey::from_bytes(&seed);
    let licensee = args[1].clone();

    let mut days: Option<u64> = None;
    let mut edition = "pro".to_string();
    let mut machine: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--days" => {
                days = args.get(i + 1).and_then(|v| v.parse().ok());
                i += 2;
            }
            "--edition" => {
                edition = args.get(i + 1).cloned().unwrap_or(edition);
                i += 2;
            }
            "--machine" => {
                machine = args.get(i + 1).cloned();
                i += 2;
            }
            other => {
                eprintln!("ERROR: неизвестный аргумент {other}");
                std::process::exit(2);
            }
        }
    }

    let issued = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let expires = days.map(|d| issued + d * 86_400);

    // Поля должны совпадать с serde-именами в pv_license::License.
    let mut payload = serde_json::json!({
        "p": "panic-vault",
        "e": edition,
        "n": licensee,
        "i": issued,
    });
    if let Some(x) = expires {
        payload["x"] = serde_json::json!(x);
    }
    if let Some(m) = &machine {
        payload["m"] = serde_json::json!(m);
    }

    let bytes = serde_json::to_vec(&payload).expect("serialize payload");
    let sig = sk.sign(&bytes);
    println!("PV1.{}.{}", B64.encode(&bytes), B64.encode(sig.to_bytes()));
}
