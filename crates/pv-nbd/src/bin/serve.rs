//! `pv-nbd-serve` — однократный NBD-сервер, запускаемый elevated-хелпером.
//!
//! Использование (вызывается хелпером автоматически):
//!   pv-nbd-serve <vault|\\.\PhysicalDriveN> <header> <port> <ready_file> [keyfile]
//!   pv-nbd-serve --raw <\\.\PhysicalDriveN> <port> <ready_file>   (токен в stdin)
//!
//! Режим `--raw` отдаёт зашифрованные секторы устройства как есть — для приложения, которое
//! открывает RAW-флешку без прав администратора и расшифровывает её само. Ключей здесь нет.
//!
//! Пароль и одноразовый токен экспорта передаются **через stdin** (две строки), а не в
//! аргументах: командная строка процесса видна любому пользователю системы. Токен
//! WNBD-драйвер присылает как имя экспорта; соединения с другим именем отвергаются.
//!
//! Алгоритм:
//!   1. Прочитать пароль из stdin, открыть том (Argon2id → мастер-ключ → EncryptedVolume).
//!   2. Слушать TCP 127.0.0.1:<port>, после bind создать ready-файл.
//!   3. Принять ровно одно подключение (WNBD-драйвер) и обслуживать его до DISC.
//!   4. Завершиться (ключи зануляются при drop тома).

#![forbid(unsafe_code)]

use std::io::BufRead;
use std::net::TcpListener;

use pv_core::{open_volume, BlockBackend, EncryptedVolume, FileBackend, Header};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--raw") {
        if let Err(e) = run_raw(&args) {
            eprintln!("ERROR: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() < 5 {
        eprintln!("usage: pv-nbd-serve <vault> <header> <port> <ready_file> [keyfile]  (password on stdin)");
        std::process::exit(2);
    }
    let port: u16 = args[3].parse().unwrap_or_else(|_| {
        eprintln!("ERROR: bad port");
        std::process::exit(2);
    });
    let mut password = String::new();
    if std::io::stdin().lock().read_line(&mut password).is_err() {
        eprintln!("ERROR: no password on stdin");
        std::process::exit(2);
    }
    let password = password.trim_end_matches(['\r', '\n']).to_string();
    let mut token = String::new();
    let _ = std::io::stdin().lock().read_line(&mut token);
    let token = token.trim().to_string();
    let keyfile = args.get(5).filter(|s| !s.is_empty()).cloned();

    if let Err(e) = run(&args[1], &args[2], &password, keyfile.as_deref(), port, &args[4], &token) {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

fn run(
    vault_path: &str,
    header_path: &str,
    password: &str,
    keyfile: Option<&str>,
    port: u16,
    ready_file: &str,
    token: &str,
) -> Result<(), String> {
    let header_bytes = std::fs::read(header_path).map_err(|e| format!("read header: {e}"))?;
    let header = Header::decode(&header_bytes).map_err(|e| format!("header: {e}"))?;
    let key = match keyfile {
        Some(p) => Some(std::fs::read(p).map_err(|e| format!("read keyfile: {e}"))?),
        None => None,
    };
    let sector = header.sector_size as usize;

    if vault_path.starts_with(r"\\.\PhysicalDrive") {
        #[cfg(windows)]
        {
            let backend = pv_core::RawBackend::open(vault_path, sector)
                .map_err(|e| format!("open device: {e}"))?;
            let vol = open_volume(&header_bytes, password.as_bytes(), key.as_deref(), backend)
                .map_err(|_| "wrong password, key file or header".to_string())?;
            return serve_volume(vol, port, ready_file, token);
        }
        #[cfg(not(windows))]
        return Err("raw devices are supported on Windows only".into());
    }

    // WRITE_THROUGH: под WNBD долговечность критична, и нет риска двойного кэша Windows.
    let backend = FileBackend::open_synced(vault_path, sector).map_err(|e| format!("open vault: {e}"))?;
    let vol = open_volume(&header_bytes, password.as_bytes(), key.as_deref(), backend)
        .map_err(|_| "wrong password, key file or header".to_string())?;
    serve_volume(vol, port, ready_file, token)
}

fn serve_volume<B: BlockBackend>(
    mut volume: EncryptedVolume<B>,
    port: u16,
    ready_file: &str,
    token: &str,
) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("bind 127.0.0.1:{port}: {e}"))?;
    std::fs::write(ready_file, b"ready").map_err(|e| format!("write ready file: {e}"))?;

    let expected = if token.is_empty() { None } else { Some(token) };
    // Принимаем подключения, пока не придёт клиент с верным токеном; после его отключения
    // (DISC при размонтировании) — выходим.
    for _ in 0..16 {
        let (stream, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
        match pv_nbd::serve_stream_named(stream, &mut volume, expected) {
            Ok(true) => return Ok(()),
            Ok(false) => continue,
            Err(e) => return Err(format!("serve: {e}")),
        }
    }
    Err("too many rejected connections".into())
}

/// `--raw <device> <port> <ready_file>`: отдать сырые секторы одному клиенту с верным токеном.
fn run_raw(args: &[String]) -> Result<(), String> {
    if args.len() < 5 {
        return Err("usage: pv-nbd-serve --raw <device> <port> <ready_file>  (token on stdin)".into());
    }
    let device = &args[2];
    let port: u16 = args[3].parse().map_err(|_| "bad port".to_string())?;
    let mut token = String::new();
    let _ = std::io::stdin().lock().read_line(&mut token);
    let token = token.trim().to_string();
    if token.is_empty() {
        return Err("no token on stdin".into());
    }
    if !device.starts_with(r"\\.\PhysicalDrive") {
        return Err("not a physical drive".into());
    }
    #[cfg(windows)]
    {
        let backend = pv_core::RawBackend::open(device, pv_core::DEFAULT_SECTOR_SIZE).map_err(|e| format!("open device: {e}"))?;
        let mut export = pv_nbd::RawExport(backend);
        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("bind 127.0.0.1:{port}: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        std::fs::write(&args[4], b"ready").map_err(|e| format!("write ready file: {e}"))?;
        // Если приложение не подключилось за минуту — не держать устройство открытым.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).map_err(|e| e.to_string())?;
                    match pv_nbd::serve_stream_named(stream, &mut export, Some(&token)) {
                        Ok(true) => return Ok(()),
                        Ok(false) => {}
                        Err(e) => return Err(format!("serve: {e}")),
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() > deadline {
                        return Err("no client connected".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => return Err(format!("accept: {e}")),
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = port;
        Err("raw devices are supported on Windows only".into())
    }
}
