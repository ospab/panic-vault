//! CLI для Panic Vault: создать том и смонтировать его как диск через WinFsp.
//!
//! Использование:
//!   pv-mount create <vault.bin> <header> <password> <size_mb>
//!   pv-mount mount  <vault.bin> <header> <password> <mountpoint> [seconds]
//!
//! Пример:
//!   pv-mount create D:\vault.bin C:\vault.hdr mypass 64
//!   pv-mount mount  D:\vault.bin C:\vault.hdr mypass Z:
//!
//! Без [seconds] `mount` держит диск примонтированным до нажатия Enter; с [seconds] —
//! автоматически размонтирует через указанное число секунд (удобно для тестов/скриптов).

use std::io::Read;

use pv_core::{create_volume, Credential, FileBackend, KdfParams, VaultStore};

const SECTOR_SIZE: usize = 4096;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    match cmd {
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
    let size_mb: u64 = size_mb.parse().map_err(|_| "bad size_mb".to_string())?;
    if size_mb == 0 {
        return Err("size must be > 0".into());
    }
    let sector_count = size_mb * 1024 * 1024 / SECTOR_SIZE as u64;

    let backend =
        FileBackend::create(vault_path, SECTOR_SIZE, sector_count).map_err(|e| e.to_string())?;
    let creds = [Credential::password_only(password.as_bytes().to_vec())];
    // `fast` — слабый KDF ТОЛЬКО для тестов/отладки (быстрое открытие в debug-сборке).
    let kdf = if fast { KdfParams::fast_for_tests() } else { KdfParams::strong() };
    let (header_bytes, mut volume) =
        create_volume(&creds, kdf, backend).map_err(|e| e.to_string())?;
    VaultStore::empty().save(&mut volume).map_err(|e| e.to_string())?;
    std::fs::write(header_path, &header_bytes).map_err(|e| e.to_string())?;

    println!("CREATED {vault_path} (+ header {header_path}), {size_mb} MB");
    Ok(())
}
