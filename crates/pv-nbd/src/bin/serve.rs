//! `pv-nbd-serve` — однократный NBD-сервер, запускаемый elevated-хелпером.
//!
//! Использование (вызывается хелпером автоматически):
//!   pv-nbd-serve <vault> <header> <password> <port> [ready_file]
//!
//! Алгоритм:
//!   1. Открыть том (Argon2id → мастер-ключ → EncryptedVolume).
//!   2. Слушать TCP 127.0.0.1:<port>.
//!   3. Если передан ready_file — создать его (сигнал «порт открыт») после bind.
//!   4. Принять ровно одно подключение (WNBD-драйвер) и обслуживать его до DISC.
//!   5. Завершиться.
//!
//! Процесс живёт всё время жизни диска. Хелпер убивает его при unmount.

#![forbid(unsafe_code)]

use std::net::TcpListener;
use pv_core::{open_volume, BlockBackend, EncryptedVolume, FileBackend};

const SECTOR_SIZE: usize = 4096;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: pv-nbd-serve <vault> <header> <password> <port> [ready_file]");
        std::process::exit(2);
    }
    let vault_path = &args[1];
    let header_path = &args[2];
    let password = &args[3];
    let port: u16 = args[4].parse().unwrap_or_else(|_| {
        eprintln!("ERROR: bad port");
        std::process::exit(2);
    });
    let ready_file = args.get(5).cloned();

    if let Err(e) = run(vault_path, header_path, password, port, ready_file) {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

/// Открыть том с файловым backend и запустить NBD-сервер.
///
/// Физические устройства (`\\.\PhysicalDriveX`) поддерживаются только на Windows, но
/// реализованы в pv-mount (RawBackend там требует unsafe). Здесь мы используем
/// только FileBackend (safe), которого для file-vault достаточно.
/// Для raw-устройств pv-nbd-serve вызывается через pv-mount elevated,
/// который передаёт vault_path как временный файл-копию или ссылку —
/// либо в будущем можно добавить raw-ветку здесь через отдельный не-#[forbid] модуль.
fn run(
    vault_path: &str,
    header_path: &str,
    password: &str,
    port: u16,
    ready_file: Option<String>,
) -> Result<(), String> {
    // 1. Прочитать заголовок и открыть том.
    let header_bytes = std::fs::read(header_path).map_err(|e| format!("read header: {e}"))?;

    serve_with_file_backend(vault_path, &header_bytes, password, port, ready_file)
}

fn serve_with_file_backend(
    vault_path: &str,
    header_bytes: &[u8],
    password: &str,
    port: u16,
    ready_file: Option<String>,
) -> Result<(), String> {
    // WRITE_THROUGH: под NBD/WNBD долговечность критична (журнал NTFS) и убирает риск
    // дедлока из-за двойного кэша Windows.
    let backend = FileBackend::open_synced(vault_path, SECTOR_SIZE)
        .map_err(|e| format!("open vault: {e}"))?;
    let volume = open_volume(header_bytes, password.as_bytes(), None, backend)
        .map_err(|_| "wrong password or corrupt header".to_string())?;
    serve_volume(volume, port, ready_file)
}

fn serve_volume<B: BlockBackend>(
    volume: EncryptedVolume<B>,
    port: u16,
    ready_file: Option<String>,
) -> Result<(), String> {
    // 2. Слушать на loopback. После bind() сразу сигналим готовность.
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("bind 127.0.0.1:{port}: {e}"))?;
    eprintln!("pv-nbd-serve: listening on 127.0.0.1:{port}");

    // 3. Сигнал «порт открыт» — создаём ready-файл, хелпер его ждёт перед wnbd-client map.
    if let Some(ref path) = ready_file {
        std::fs::write(path, b"ready").map_err(|e| format!("write ready file: {e}"))?;
    }

    // 4. Принять ровно одно подключение (WNBD-драйвер) и обслуживать до DISC.
    let (stream, peer) = listener.accept().map_err(|e| format!("accept: {e}"))?;
    eprintln!("pv-nbd-serve: client connected from {peer}");
    pv_nbd::serve_stream(stream, volume).map_err(|e| format!("serve: {e}"))?;
    eprintln!("pv-nbd-serve: client disconnected, exiting");
    Ok(())
}
