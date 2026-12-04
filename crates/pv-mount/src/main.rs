//! Помощник Panic Vault с правами администратора: сырые флешки и подключение тома как диска.
//!
//! Использование:
//!   pv-mount elevated                — запуск из задачи планировщика (без UAC); запрос
//!                                      приходит по именованному каналу, см. `ipc.rs`
//!   pv-mount list                    — перечислить физические диски (нужен админ)
//!   pv-mount mounts                  — активные подключения
//!   pv-mount umount <Z:> [hard]      — отключить диск
//!
//! Собран как GUI-приложение (`windows_subsystem = "windows"`): при запуске из задачи
//! планировщика не появляется чёрное окно консоли. При запуске из терминала процесс
//! подключается к консоли родителя, и вывод виден как обычно.
//!
//! Подключение (`nbd-mount`): том открывается здесь же для проверки пароля и разметки,
//! затем запускается `pv-nbd-serve` (пароль и одноразовый токен — через stdin), драйвер
//! WNBD подключается к нему (`--export-name <токен>`), а `diskpart` назначает букву
//! разделу FAT. Каждое подключение записывается в `%LOCALAPPDATA%\PanicVault\mounts\Z.json`,
//! чтобы приложение видело его и после перезапуска.
//!
//! Отключение (`nbd-umount`): сброс кэша → блокировка и снятие тома → удаление буквы →
//! `wnbd-client unmap` → ожидание завершения сервера → `mountvol /r`. Именно снятие тома
//! до unmap не даёт «мёртвой» букве висеть в Проводнике до перезагрузки: раньше Проводник
//! держал дескрипторы, мягкое отключение 30 с ждало и падало в жёсткое, и том оставался
//! «осиротевшим».

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod ipc;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use pv_core::{vaultfs, Credential, EncryptedVolume, Header, KdfParams};
use serde::{Deserialize, Serialize};

const SECTOR_SIZE: usize = 4096;

/// Запрос приложения. Приходит по именованному каналу и на диск не попадает.
#[derive(Deserialize, Default)]
#[serde(default)]
struct ElevatedOp {
    id: String,
    op: String,
    device: String,
    header: String,
    keyfile: String,
    drive: String,
    password: String,
    kdf: String,
    read_only: bool,
    hard: bool,
    /// Одноразовый токен экспорта для `raw-open` (генерирует приложение).
    token: String,
}

/// Запись об активном подключении.
#[derive(Serialize, Deserialize, Clone)]
struct MountRecord {
    letter: String,
    disk_id: String,
    serve_pid: u32,
    map_pid: u32,
    device: String,
    header: String,
    read_only: bool,
    since: u64,
}

fn main() {
    attach_parent_console();
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let r = match cmd {
        // Аргумент после `elevated` (путь к op.json у версий до 0.2.6) игнорируется.
        "elevated" => run_elevated(),
        "list" => {
            println!("{}", serde_json::to_string_pretty(&enumerate_drives()).unwrap_or_default());
            Ok(())
        }
        "mounts" => {
            println!("{}", serde_json::to_string_pretty(&read_records()).unwrap_or_default());
            Ok(())
        }
        "umount" => nbd_umount(args.get(2).map(String::as_str).unwrap_or(""), args.get(3).map(String::as_str) == Some("hard")),
        _ => {
            eprintln!("usage: pv-mount elevated | list | mounts | umount <Z:> [hard]");
            std::process::exit(2);
        }
    };
    if let Err(e) = r {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

/// Подключиться к консоли родительского процесса (если она есть) — для CLI-режима.
fn attach_parent_console() {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Console::AttachConsole(windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS);
    }
}

// ─── Канал к приложению ─────────────────────────────────────────────────────────
//
// Ответы — строки JSON: `{"type":"progress", ...}` (этап — ключ перевода, номер шага и, где
// объём измерим, записанные байты; не чаще 10 раз/с) и один `{"type":"result", ...}` в конце.

static OUT: std::sync::Mutex<Option<std::fs::File>> = std::sync::Mutex::new(None);

fn send(v: &serde_json::Value) {
    use std::io::Write;
    if let Some(f) = OUT.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
        let mut line = serde_json::to_vec(v).unwrap_or_default();
        line.push(b'\n');
        let _ = f.write_all(&line);
        let _ = f.flush();
    }
}

struct Prog {
    id: String,
    stage: String,
    step: u32,
    steps: u32,
    done: u64,
    total: u64,
    last: Instant,
}

static PROG: std::sync::Mutex<Option<Prog>> = std::sync::Mutex::new(None);

fn prog_begin(id: &str, steps: u32) {
    *PROG.lock().unwrap_or_else(|p| p.into_inner()) =
        Some(Prog { id: id.into(), stage: String::new(), step: 0, steps, done: 0, total: 0, last: Instant::now() });
}

fn prog_write(p: &mut Prog) {
    p.last = Instant::now();
    send(&serde_json::json!({
        "type": "progress", "id": p.id, "stage": p.stage, "step": p.step, "steps": p.steps, "done": p.done, "total": p.total,
    }));
}

/// Следующий шаг операции.
fn prog_stage(stage: &str) {
    if let Some(p) = PROG.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
        p.step = (p.step + 1).min(p.steps.max(1));
        p.stage = stage.into();
        p.done = 0;
        p.total = 0;
        prog_write(p);
    }
}

fn prog_bytes(done: u64, total: u64) {
    if let Some(p) = PROG.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
        p.done = done;
        p.total = total;
        if p.last.elapsed() >= Duration::from_millis(100) || done >= total {
            prog_write(p);
        }
    }
}

/// Прочитать один запрос из канала (строка JSON, не больше 1 МиБ).
#[cfg(windows)]
fn receive_op() -> Result<ElevatedOp, String> {
    use std::io::{BufRead, Read};
    let pipe = ipc::accept()?;
    let reader = pipe.try_clone().map_err(|e| e.to_string())?;
    *OUT.lock().unwrap_or_else(|p| p.into_inner()) = Some(pipe);
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    std::io::BufReader::new(reader.take(1 << 20)).read_until(b'\n', &mut raw).map_err(|e| format!("read request: {e}"))?;
    serde_json::from_slice(&raw).map_err(|e| format!("bad request: {e}"))
}

#[cfg(not(windows))]
fn receive_op() -> Result<ElevatedOp, String> {
    Err("the helper runs on Windows only".into())
}

fn run_elevated() -> Result<(), String> {
    let mut op = receive_op()?;
    match op.op.as_str() {
        "create" => prog_begin(&op.id, 4),
        "nbd-mount" => prog_begin(&op.id, 5),
        _ => {}
    }

    let res: Result<serde_json::Value, String> = match op.op.as_str() {
        "list" => Ok(serde_json::json!({ "drives": enumerate_drives() })),
        "create" => create_raw(&op).map(|_| serde_json::json!({})),
        "nbd-mount" => nbd_mount(&op).map(|letter| serde_json::json!({ "drive": letter })),
        "raw-open" => raw_open(&op).map(|port| serde_json::json!({ "port": port })),
        "nbd-umount" => nbd_umount(&op.drive, op.hard).map(|_| serde_json::json!({})),
        "nbd-umount-all" => {
            let mut errs = Vec::new();
            for r in read_records() {
                if let Err(e) = nbd_umount(&r.letter, op.hard) {
                    errs.push(format!("{}: {e}", r.letter));
                }
            }
            if errs.is_empty() { Ok(serde_json::json!({})) } else { Err(errs.join("; ")) }
        }
        other => Err(format!("unknown op: {other}")),
    };
    write_result(&op.id, &res);
    zeroize::Zeroize::zeroize(&mut op.password);
    res.map(|_| ())
}

fn write_result(id: &str, res: &Result<serde_json::Value, String>) {
    let mut v = match res {
        Ok(v) => v.clone(),
        Err(_) => serde_json::json!({}),
    };
    v["id"] = serde_json::json!(id);
    v["ok"] = serde_json::json!(res.is_ok());
    v["error"] = serde_json::json!(res.as_ref().err().cloned().unwrap_or_default());
    v["type"] = serde_json::json!("result");
    send(&v);
}

fn read_keyfile(path: &str) -> Result<Option<Vec<u8>>, String> {
    if path.is_empty() {
        return Ok(None);
    }
    std::fs::read(path).map(Some).map_err(|e| format!("read key file: {e}"))
}

// ─── Создание тома на сырой флешке ──────────────────────────────────────────────

fn create_raw(op: &ElevatedOp) -> Result<(), String> {
    #[cfg(windows)]
    {
        let Some(idx) = op.device.strip_prefix(r"\\.\PhysicalDrive").and_then(|n| n.parse::<u32>().ok()) else {
            return Err("not a physical drive".into());
        };
        // Если системный диск не удалось определить — отказываем, а не рискуем.
        let system = system_disks();
        if system.is_empty() || system.contains(&idx) {
            return Err("This is the system disk; it cannot be encrypted".into());
        }
        let keyfile = read_keyfile(&op.keyfile)?;
        prog_stage("wipe");
        let backend = pv_core::RawBackend::init_device(&op.device, SECTOR_SIZE).map_err(|e| format!("init device: {e}"))?;
        let cred = match keyfile {
            Some(k) => Credential::with_keyfile(op.password.clone().into_bytes(), k),
            None => Credential::password_only(op.password.clone().into_bytes()),
        };
        prog_stage("kdf");
        let (header_bytes, mut volume) =
            pv_core::create_volume(&[cred], KdfParams::by_name(&op.kdf), backend).map_err(|e| e.to_string())?;
        prog_stage("format");
        vaultfs::format_with_progress(&mut volume, "PANICVAULT", &mut prog_bytes).map_err(|e| e.to_string())?;
        prog_stage("header");
        std::fs::write(&op.header, &header_bytes).map_err(|e| format!("write header: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = op;
        Err("raw devices are supported on Windows only".into())
    }
}

// ─── Состояние на диске ─────────────────────────────────────────────────────────

fn state_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let dir = base.join("PanicVault");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn mounts_dir() -> PathBuf {
    let d = state_dir().join("mounts");
    let _ = std::fs::create_dir_all(&d);
    d
}

fn drive_letter(drive: &str) -> String {
    drive.chars().take_while(|c| c.is_ascii_alphabetic()).take(1).collect::<String>().to_uppercase()
}

fn record_path(letter: &str) -> PathBuf {
    mounts_dir().join(format!("{letter}.json"))
}

fn read_records() -> Vec<MountRecord> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(mounts_dir()) {
        for e in rd.flatten() {
            if let Ok(b) = std::fs::read(e.path()) {
                if let Ok(r) = serde_json::from_slice::<MountRecord>(&b) {
                    out.push(r);
                }
            }
        }
    }
    out
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn drive_exists(letter: &str) -> bool {
    std::path::Path::new(&format!("{letter}:\\")).exists()
}

// ─── Внешние команды без окон ───────────────────────────────────────────────────

/// Как `Command::new`, но без всплывающего окна консоли (CREATE_NO_WINDOW).
fn hidden_cmd<S: AsRef<std::ffi::OsStr>>(program: S) -> std::process::Command {
    let mut c = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c.stdin(std::process::Stdio::null());
    c
}

/// wnbd-client: из комплекта установщика (`<папка приложения>\wnbd\`), иначе из PATH.
fn wnbd_client() -> PathBuf {
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) {
        for p in [dir.join("wnbd").join("wnbd-client.exe"), dir.join("resources").join("wnbd").join("wnbd-client.exe")] {
            if p.exists() {
                return p;
            }
        }
    }
    PathBuf::from("wnbd-client")
}

fn check_wnbd_client() -> Result<(), String> {
    match hidden_cmd(wnbd_client()).arg("-v").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status() {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(
            "WNBD driver is not installed (wnbd-client not found). Reinstall Panic Vault — the installer includes the driver.".into(),
        ),
        Err(e) => Err(format!("wnbd-client: {e}")),
    }
}

/// Процесс `pid` запущен из файла с именем `name` (без учёта регистра).
fn is_our_process(pid: u32, name: &str) -> bool {
    #[cfg(windows)]
    {
        ipc::process_image(pid)
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case(name)))
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, name);
        false
    }
}

fn kill_pid(pid: u32) {
    if pid != 0 {
        let _ = hidden_cmd("taskkill").args(["/PID", &pid.to_string(), "/F"]).stdout(std::process::Stdio::null()).status();
    }
}

/// Ждать завершения процесса до `timeout`. true — процесс завершился (или его не было).
fn wait_pid_exit(pid: u32, timeout: Duration) -> bool {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if h == 0 {
            return true;
        }
        let r = WaitForSingleObject(h, timeout.as_millis() as u32);
        CloseHandle(h);
        r == WAIT_OBJECT_0
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, timeout);
        true
    }
}

fn random_token() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::getrandom(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn free_loopback_port() -> Result<u16, String> {
    for port in 49200u16..=49400 {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    Err("no free loopback port in range 49200–49400".into())
}

// ─── Подключение ────────────────────────────────────────────────────────────────

fn nbd_mount(op: &ElevatedOp) -> Result<String, String> {
    check_wnbd_client()?;
    let letter = drive_letter(&op.drive);
    if letter.is_empty() {
        return Err("no drive letter".into());
    }
    if drive_exists(&letter) || record_path(&letter).exists() {
        return Err(format!("drive {letter}: is already in use"));
    }
    let header_bytes = std::fs::read(&op.header).map_err(|e| format!("read header: {e}"))?;
    let header = Header::decode(&header_bytes).map_err(|e| format!("header: {e}"))?;
    let keyfile = read_keyfile(&op.keyfile)?;
    prog_stage("kdf");
    let master = header
        .open(op.password.as_bytes(), keyfile.as_deref())
        .map_err(|_| "Wrong password, key file or header".to_string())?;

    let device = if op.device.is_empty() || op.device == "auto" {
        auto_find_device(&master, header.sector_size as usize)?
    } else {
        op.device.clone()
    };

    // Проверить разметку; новый том разметить в FAT, старый формат — перенести.
    prog_stage("check");
    prepare_layout(&device, &master, header.sector_size as usize)?;
    drop(master);

    prog_stage("server");
    let port = free_loopback_port()?;
    let token = random_token();
    let ready = state_dir().join(format!("nbd-ready-{port}.tmp"));
    let _ = std::fs::remove_file(&ready);
    let disk_id = format!("pv-{letter}");

    let serve_exe = std::env::current_exe().unwrap_or_default().with_file_name("pv-nbd-serve.exe");
    if !serve_exe.exists() {
        return Err(format!("pv-nbd-serve.exe not found at {}", serve_exe.display()));
    }
    let mut serve = hidden_cmd(&serve_exe)
        .args([device.as_str(), op.header.as_str(), &port.to_string(), &ready.to_string_lossy(), op.keyfile.as_str()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("start pv-nbd-serve: {e}"))?;
    {
        use std::io::Write;
        let mut stdin = serve.stdin.take().ok_or("no stdin")?;
        let _ = writeln!(stdin, "{}", op.password);
        let _ = writeln!(stdin, "{token}");
    }
    let serve_pid = serve.id();
    let fail = |pids: &[u32], e: String| -> String {
        for &p in pids {
            kill_pid(p);
        }
        e
    };

    let deadline = Instant::now() + Duration::from_secs(60);
    while !ready.exists() {
        if let Ok(Some(st)) = serve.try_wait() {
            return Err(format!("pv-nbd-serve exited early ({st})"));
        }
        if Instant::now() > deadline {
            return Err(fail(&[serve_pid], "NBD server did not start in time".into()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = std::fs::remove_file(&ready);

    prog_stage("attach");
    let mut map_args = vec!["map".to_string(), disk_id.clone(), "127.0.0.1".into(), "--port".into(), port.to_string(), "--export-name".into(), token];
    if op.read_only {
        map_args.push("--read-only".into());
    }
    let map = hidden_cmd(wnbd_client())
        .args(&map_args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| fail(&[serve_pid], format!("start wnbd-client: {e}")))?;
    let map_pid = map.id();

    let rec = MountRecord {
        letter: letter.clone(),
        disk_id: disk_id.clone(),
        serve_pid,
        map_pid,
        device: device.clone(),
        header: op.header.clone(),
        read_only: op.read_only,
        since: now_secs(),
    };
    let _ = std::fs::write(record_path(&letter), serde_json::to_vec_pretty(&rec).unwrap_or_default());

    let cleanup = |e: String| -> String {
        let _ = hidden_cmd(wnbd_client()).args(["unmap", &disk_id, "--hard-disconnect"]).status();
        kill_pid(map_pid);
        kill_pid(serve_pid);
        let _ = std::fs::remove_file(record_path(&letter));
        e
    };

    let disk_number = wait_disk_mapped(&disk_id, 20).map_err(cleanup)?;
    prog_stage("letter");
    assign_letter(disk_number, &letter, op.read_only).map_err(cleanup)?;

    let deadline = Instant::now() + Duration::from_secs(15);
    while !drive_exists(&letter) {
        if Instant::now() > deadline {
            return Err(cleanup(format!("drive {letter}: did not appear")));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(format!("{letter}:"))
}

// ─── Доступ приложения к RAW-флешке ─────────────────────────────────────────────

/// Запустить `pv-nbd-serve --raw`: он отдаёт приложению **зашифрованные** секторы флешки по
/// 127.0.0.1 с одноразовым токеном. Пароль и ключи сюда не передаются — расшифровывает само
/// приложение. Системный диск не отдаётся.
fn raw_open(op: &ElevatedOp) -> Result<u16, String> {
    let Some(idx) = op.device.strip_prefix(r"\\.\PhysicalDrive").and_then(|n| n.parse::<u32>().ok()) else {
        return Err("not a physical drive".into());
    };
    #[cfg(windows)]
    {
        let system = system_disks();
        if system.is_empty() || system.contains(&idx) {
            return Err("This is the system disk".into());
        }
    }
    #[cfg(not(windows))]
    let _ = idx;
    if op.token.len() < 16 {
        return Err("missing token".into());
    }
    if read_records().iter().any(|r| r.device.eq_ignore_ascii_case(&op.device)) {
        return Err("This flash drive is mounted as a drive — unmount it first".into());
    }
    let serve_exe = std::env::current_exe().unwrap_or_default().with_file_name("pv-nbd-serve.exe");
    if !serve_exe.exists() {
        return Err(format!("pv-nbd-serve.exe not found at {}", serve_exe.display()));
    }
    let port = free_loopback_port()?;
    let ready = state_dir().join(format!("raw-ready-{port}.tmp"));
    let _ = std::fs::remove_file(&ready);
    let mut serve = hidden_cmd(&serve_exe)
        .args(["--raw", op.device.as_str(), &port.to_string(), &ready.to_string_lossy()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("start pv-nbd-serve: {e}"))?;
    {
        use std::io::Write;
        let mut stdin = serve.stdin.take().ok_or("no stdin")?;
        let _ = writeln!(stdin, "{}", op.token);
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready.exists() {
        if let Ok(Some(_)) = serve.try_wait() {
            return Err("Cannot open the flash drive (is it plugged in and not in use?)".into());
        }
        if Instant::now() > deadline {
            kill_pid(serve.id());
            return Err("The flash drive server did not start in time".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = std::fs::remove_file(&ready);
    Ok(port)
}

/// Подготовить разметку тома перед подключением.
fn prepare_layout(device: &str, master: &[u8], sector: usize) -> Result<(), String> {
    fn go<B: pv_core::BlockBackend>(mut vol: EncryptedVolume<B>) -> Result<(), String> {
        match vaultfs::detect_layout(&vol) {
            vaultfs::Layout::Fat | vaultfs::Layout::Ntfs => Ok(()),
            vaultfs::Layout::Empty => {
                vaultfs::format_with_progress(&mut vol, "PANICVAULT", &mut prog_bytes).map_err(|e| e.to_string())
            }
            vaultfs::Layout::Legacy => vaultfs::migrate_legacy(&mut vol).map(|_| ()).map_err(|e| e.to_string()),
            vaultfs::Layout::Unknown => Err("The vault contains an unknown file system".into()),
        }
    }
    if device.starts_with(r"\\.\PhysicalDrive") {
        #[cfg(windows)]
        {
            let b = pv_core::RawBackend::open(device, sector).map_err(|e| format!("open device: {e}"))?;
            return go(EncryptedVolume::new(b, master).map_err(|e| e.to_string())?);
        }
        #[cfg(not(windows))]
        return Err("raw devices are supported on Windows only".into());
    }
    let b = pv_core::FileBackend::open(device, sector).map_err(|e| format!("open vault: {e}"))?;
    go(EncryptedVolume::new(b, master).map_err(|e| e.to_string())?)
}

/// Найти флешку с томом по содержимому: расшифровать её первый сектор мастер-ключом и
/// проверить, что получилась наша разметка. На чужом устройстве выйдет шум.
fn auto_find_device(master: &[u8], sector: usize) -> Result<String, String> {
    #[cfg(windows)]
    {
        for d in enumerate_drives() {
            if !d.is_removable || d.fs_type != "RAW" {
                continue;
            }
            let Ok(b) = pv_core::RawBackend::open_readonly(&d.path, sector) else { continue };
            let Ok(vol) = EncryptedVolume::new(b, master) else { continue };
            if vaultfs::detect_layout(&vol) != vaultfs::Layout::Unknown {
                return Ok(d.path);
            }
        }
        Err("No USB flash drive with this vault was found. Is it plugged in?".into())
    }
    #[cfg(not(windows))]
    {
        let _ = (master, sector);
        Err("raw devices are supported on Windows only".into())
    }
}

fn wait_disk_mapped(disk_id: &str, timeout_secs: u64) -> Result<u32, String> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        if let Some(n) = wnbd_disk_number(disk_id) {
            return Ok(n);
        }
        if Instant::now() > deadline {
            return Err(format!("disk {disk_id} did not appear within {timeout_secs}s"));
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn wnbd_disk_number(disk_id: &str) -> Option<u32> {
    let out = hidden_cmd(wnbd_client()).arg("list").output().ok()?;
    find_wnbd_disk_number(&String::from_utf8_lossy(&out.stdout), disk_id).ok()
}

fn run_diskpart(script: &str, tag: &str) -> Result<(), String> {
    let path = state_dir().join(format!("diskpart-{tag}.txt"));
    std::fs::write(&path, script).map_err(|e| format!("write diskpart script: {e}"))?;
    let st = hidden_cmd("diskpart")
        .args(["/s", &path.to_string_lossy()])
        .stdout(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("diskpart: {e}"));
    let _ = std::fs::remove_file(&path);
    match st? {
        s if s.success() => Ok(()),
        s => Err(format!("diskpart failed ({s})")),
    }
}

fn assign_letter(disk: u32, letter: &str, read_only: bool) -> Result<(), String> {
    let ro = if read_only { "" } else { "attributes disk clear readonly noerr\r\n" };
    run_diskpart(
        &format!("select disk {disk}\r\nonline disk noerr\r\n{ro}select partition 1\r\nassign letter={letter}\r\n"),
        letter,
    )
}

// ─── Отключение ─────────────────────────────────────────────────────────────────

fn nbd_umount(drive: &str, hard: bool) -> Result<(), String> {
    let letter = drive_letter(drive);
    let path = record_path(&letter);
    let rec: Option<MountRecord> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let disk_id = rec.as_ref().map(|r| r.disk_id.clone()).unwrap_or_else(|| format!("pv-{letter}"));

    // 1. Сбросить кэш и снять том, удалить букву — Проводник отпускает диск сразу.
    if drive_exists(&letter) {
        dismount_volume(&letter, hard);
    }

    // 2. Отключить диск в драйвере.
    if wnbd_disk_number(&disk_id).is_some() {
        let mut a = vec!["unmap", disk_id.as_str()];
        if hard {
            a.push("--hard-disconnect");
        } else {
            a.extend(["--soft-disconnect-timeout", "8"]);
        }
        let _ = hidden_cmd(wnbd_client()).args(&a).stdout(std::process::Stdio::null()).status();
    }

    // 3. Сервер завершается сам после DISC; если нет — добиваем.
    // Запись лежит в папке пользователя, и подменить в ней PID может кто угодно, поэтому
    // завершаем процесс, только если это действительно наш сервер или wnbd-client.
    if let Some(r) = &rec {
        if is_our_process(r.serve_pid, "pv-nbd-serve.exe")
            && !wait_pid_exit(r.serve_pid, Duration::from_secs(if hard { 1 } else { 5 }))
        {
            kill_pid(r.serve_pid);
        }
        if is_our_process(r.map_pid, "wnbd-client.exe") && !wait_pid_exit(r.map_pid, Duration::from_secs(1)) {
            kill_pid(r.map_pid);
        }
    }
    let _ = std::fs::remove_file(&path);

    // 4. Убрать устаревшие точки подключения из реестра (чтобы буква не «залипала»).
    let _ = hidden_cmd("mountvol").arg("/r").stdout(std::process::Stdio::null()).status();
    Ok(())
}

/// Сбросить буферы тома, заблокировать и снять его, затем удалить точку подключения.
/// В режиме `hard` (паника) не ждём блокировки — снимаем принудительно.
fn dismount_volume(letter: &str, hard: bool) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, DeleteVolumeMountPointW, FlushFileBuffers, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        use windows_sys::Win32::System::Ioctl::{FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME};
        use windows_sys::Win32::System::IO::DeviceIoControl;

        let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
        let vol = wide(&format!(r"\\.\{letter}:"));
        let h = CreateFileW(
            vol.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            0,
        );
        if h != INVALID_HANDLE_VALUE {
            let mut ret = 0u32;
            if !hard {
                FlushFileBuffers(h);
                // Блокировка не удастся, если файлы открыты, — тогда снимаем принудительно.
                for _ in 0..5 {
                    if DeviceIoControl(h, FSCTL_LOCK_VOLUME, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut ret, std::ptr::null_mut()) != 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut ret, std::ptr::null_mut());
            CloseHandle(h);
        }
        let mp = wide(&format!("{letter}:\\"));
        DeleteVolumeMountPointW(mp.as_ptr());
    }
    #[cfg(not(windows))]
    let _ = (letter, hard);
}

/// Разобрать вывод `wnbd-client list` (v0.7):
///   Pid  DiskNumber  Nbd   Owner   InstanceName
fn find_wnbd_disk_number(list_output: &str, disk_id: &str) -> Result<u32, String> {
    let mut lines = list_output.lines();
    let header_line = lines.next().unwrap_or("");
    let instance_col = header_line.find("InstanceName").ok_or("no InstanceName column")?;
    let disk_col = header_line.find("DiskNumber").ok_or("no DiskNumber column")?;
    for line in lines {
        if line.len() <= instance_col {
            continue;
        }
        if line[instance_col..].split_whitespace().next().unwrap_or("") != disk_id {
            continue;
        }
        if let Some(Ok(n)) = line.get(disk_col..).and_then(|s| s.split_whitespace().next()).map(str::parse::<u32>) {
            return Ok(n);
        }
    }
    Err(format!("{disk_id} not found"))
}

// ─── Перечисление физических дисков ─────────────────────────────────────────────

#[derive(Serialize)]
struct DriveInfo {
    path: String,
    label: String,
    size_bytes: u64,
    fs_type: String,
    is_removable: bool,
}

#[cfg(not(windows))]
fn enumerate_drives() -> Vec<DriveInfo> {
    Vec::new()
}

/// Номера физических дисков, на которых лежит Windows (системный и загрузочный тома).
/// Такие диски нельзя ни показывать для шифрования, ни принимать в запросе — задачу хелпера
/// может запустить любой пользователь компьютера.
#[cfg(windows)]
fn system_disks() -> Vec<u32> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct DeviceNumber {
        device_type: u32,
        device_number: u32,
        partition_number: u32,
    }
    let mut letters: Vec<char> = Vec::new();
    for var in ["SystemDrive", "windir"] {
        if let Some(c) = std::env::var(var).ok().and_then(|v| v.chars().next()) {
            let c = c.to_ascii_uppercase();
            if !letters.contains(&c) {
                letters.push(c);
            }
        }
    }
    if letters.is_empty() {
        letters.push('C');
    }
    let mut out = Vec::new();
    for l in letters {
        // Доступ 0: только IOCTL, без чтения тома.
        let Ok(f) = std::fs::OpenOptions::new().access_mode(0).share_mode(0x3).open(format!(r"\\.\{l}:")) else {
            continue;
        };
        let mut dn = DeviceNumber::default();
        let mut ret = 0u32;
        let ok = unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(
                f.as_raw_handle() as _,
                0x002D_1080, // IOCTL_STORAGE_GET_DEVICE_NUMBER
                std::ptr::null(),
                0,
                (&mut dn as *mut DeviceNumber).cast(),
                std::mem::size_of::<DeviceNumber>() as u32,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 && !out.contains(&dn.device_number) {
            out.push(dn.device_number);
        }
    }
    out
}

#[cfg(windows)]
fn enumerate_drives() -> Vec<DriveInfo> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    let mut out = Vec::new();
    let system = system_disks();
    for idx in 0..=31u32 {
        if system.contains(&idx) {
            continue;
        }
        let path = format!(r"\\.\PhysicalDrive{idx}");
        let Ok(file) = OpenOptions::new().read(true).share_mode(0x3).open(&path) else { continue };
        let Some((size_bytes, is_removable)) = query_drive_info(&file) else { continue };
        let fs_type = detect_fs_type(&file);
        let gb = size_bytes as f64 / 1_073_741_824.0;
        let label = match query_drive_model(&file) {
            Some(m) => format!("{m} ({gb:.1} GB)"),
            None => format!("Disk {idx} ({gb:.1} GB)"),
        };
        out.push(DriveInfo { path, label, size_bytes, fs_type, is_removable });
    }
    out
}

#[cfg(windows)]
fn query_drive_info(file: &std::fs::File) -> Option<(u64, bool)> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct DiskGeometry {
        cylinders: i64,
        media_type: u32,
        tracks_per_cylinder: u32,
        sectors_per_track: u32,
        bytes_per_sector: u32,
    }
    #[repr(C)]
    struct DiskGeometryEx {
        geometry: DiskGeometry,
        disk_size: i64,
        data: [u8; 1],
    }
    let mut geom: DiskGeometryEx = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    let ok = unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            file.as_raw_handle() as _,
            0x0007_00A0, // IOCTL_DISK_GET_DRIVE_GEOMETRY_EX
            std::ptr::null(),
            0,
            (&mut geom as *mut DiskGeometryEx).cast(),
            std::mem::size_of::<DiskGeometryEx>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    Some((geom.disk_size as u64, geom.geometry.media_type != 12)) // 12 = FixedMedia
}

#[cfg(windows)]
fn query_drive_model(file: &std::fs::File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct StoragePropertyQuery {
        property_id: u32,
        query_type: u32,
        additional: [u8; 1],
    }
    let query = StoragePropertyQuery { property_id: 0, query_type: 0, additional: [0] };
    let mut buf = vec![0u8; 1024];
    let mut returned = 0u32;
    let ok = unsafe {
        windows_sys::Win32::System::IO::DeviceIoControl(
            file.as_raw_handle() as _,
            0x002D_1400, // IOCTL_STORAGE_QUERY_PROPERTY
            (&query as *const StoragePropertyQuery).cast(),
            std::mem::size_of::<StoragePropertyQuery>() as u32,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < 20 {
        return None;
    }
    let read_at = |off: usize| -> String {
        if off == 0 || off >= buf.len() {
            return String::new();
        }
        let end = buf[off..].iter().position(|&b| b == 0).map_or(buf.len(), |p| off + p);
        String::from_utf8_lossy(&buf[off..end]).trim().to_string()
    };
    let vendor = read_at(u32::from_le_bytes(buf[12..16].try_into().ok()?) as usize);
    let product = read_at(u32::from_le_bytes(buf[16..20].try_into().ok()?) as usize);
    let name = format!("{vendor} {product}").split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() { None } else { Some(name) }
}

#[cfg(windows)]
fn detect_fs_type(file: &std::fs::File) -> String {
    use std::os::windows::fs::FileExt;
    let mut s0 = vec![0u8; 512];
    if file.seek_read(&mut s0, 0).unwrap_or(0) < 512 {
        return "unknown".into();
    }
    match &s0[3..11] {
        b"FAT32   " => return "FAT32".into(),
        b"EXFAT   " => return "exFAT".into(),
        b"NTFS    " => return "NTFS".into(),
        b"FAT     " | b"MSDOS5.0" => return "FAT".into(),
        _ => {}
    }
    if s0[510] == 0x55 && s0[511] == 0xAA {
        return match s0[446 + 4] {
            0x0B | 0x0C => "FAT32".into(),
            0x06 | 0x0E => "FAT16".into(),
            0x07 => "NTFS/exFAT".into(),
            0x00 => "RAW".into(),
            0xEE => "GPT".into(),
            t => format!("part 0x{t:02X}"),
        };
    }
    "RAW".into() // ни VBR, ни MBR — сырое устройство (в т.ч. под Panic Vault)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wnbd_list() {
        let out = "Pid         DiskNumber  Nbd    Owner            InstanceName\n1234        2           true   system           pv-Z\n";
        assert_eq!(find_wnbd_disk_number(out, "pv-Z").unwrap(), 2);
        assert!(find_wnbd_disk_number(out, "pv-Y").is_err());
    }

    #[test]
    fn letters() {
        assert_eq!(drive_letter("z:\\"), "Z");
        assert_eq!(drive_letter("Y:"), "Y");
    }
}

#[cfg(all(test, windows))]
mod tests_windows {
    #[test]
    fn system_disk_is_detected() {
        // Без прав администратора: IOCTL_STORAGE_GET_DEVICE_NUMBER на томе C: доступен всем.
        let d = super::system_disks();
        assert!(!d.is_empty(), "system disk must be detected, otherwise raw creation is refused");
        println!("system disks: {d:?}");
    }
}
