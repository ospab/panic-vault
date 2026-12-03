//! Чистый Rust NBD-сервер, отдающий `EncryptedVolume` как блочное устройство.
//!
//! Драйвер WNBD (Windows Network Block Device) подключается сюда по TCP как NBD-клиент и
//! показывает поток секторов Windows как обычный диск, на который Windows ставит NTFS. Так
//! `Z:` становится нативной по скорости NTFS поверх XTS-шифрования, а весь файловый журнал
//! (`$LogFile`/`$UsnJrnl`/`$MFT`) остаётся ВНУТРИ зашифрованного тома.
//!
//! Здесь нет `unsafe` и нет FFI — только протокол по сокету. Файловую систему делает Windows,
//! поэтому риск повредить данные из-за этого слоя минимален.
//!
//! Реализован «fixed newstyle» handshake (опции `EXPORT_NAME`, `INFO`, `GO`, `LIST`, `ABORT`)
//! и фаза передачи (`READ`/`WRITE`/`FLUSH`/`TRIM`/`DISC`) с простыми ответами.
//!
//! Второй режим — [`RawExport`]: сервер отдаёт **зашифрованные** секторы устройства как есть,
//! без ключей. Так помощник с правами администратора даёт приложению доступ к RAW-флешке, а
//! расшифровывает её само приложение через [`NbdClient`]: пароль и ключи помощнику не нужны.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};

use std::sync::Mutex;

use pv_core::{BlockBackend, EncryptedVolume};

/// То, что сервер отдаёт клиенту: расшифрованный том или сырые секторы устройства.
pub trait Export {
    fn size(&self) -> u64;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> pv_core::Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> pv_core::Result<()>;
    fn flush(&mut self) -> pv_core::Result<()>;
}

impl<B: BlockBackend> Export for EncryptedVolume<B> {
    fn size(&self) -> u64 {
        self.total_bytes()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> pv_core::Result<()> {
        self.read_bytes(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> pv_core::Result<()> {
        self.write_bytes(offset, data)
    }
    fn flush(&mut self) -> pv_core::Result<()> {
        EncryptedVolume::flush(self)
    }
}

/// Сырые (зашифрованные) секторы backend'а. Принимаются только запросы, выровненные по сектору.
pub struct RawExport<B: BlockBackend>(pub B);

impl<B: BlockBackend> RawExport<B> {
    fn aligned(&self, offset: u64, len: usize) -> pv_core::Result<u64> {
        let ss = self.0.sector_size() as u64;
        if offset % ss != 0 || len as u64 % ss != 0 || offset + len as u64 > self.size() {
            return Err(pv_core::Error::Invalid("unaligned or out-of-range request"));
        }
        Ok(offset / ss)
    }
}

impl<B: BlockBackend> Export for RawExport<B> {
    fn size(&self) -> u64 {
        self.0.sector_count() * self.0.sector_size() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> pv_core::Result<()> {
        let first = self.aligned(offset, buf.len())?;
        let ss = self.0.sector_size();
        for (i, chunk) in buf.chunks_mut(ss).enumerate() {
            self.0.read_sector(first + i as u64, chunk)?;
        }
        Ok(())
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> pv_core::Result<()> {
        let first = self.aligned(offset, data.len())?;
        self.0.write_sectors(first, data)
    }
    fn flush(&mut self) -> pv_core::Result<()> {
        self.0.flush()
    }
}

// --- Константы протокола NBD ---
const NBDMAGIC: u64 = 0x4e42_444d_4147_4943; // "NBDMAGIC"
const IHAVEOPT: u64 = 0x4948_4156_454f_5054; // "IHAVEOPT"
const REP_MAGIC: u64 = 0x0003_e889_0455_65a9;
const REQUEST_MAGIC: u32 = 0x2560_9513;
const SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;

const HS_FLAG_FIXED_NEWSTYLE: u16 = 1;
// HAS_FLAGS(1) | SEND_FLUSH(4)
const TRANSMISSION_FLAGS: u16 = 1 | 4;

const OPT_EXPORT_NAME: u32 = 1;
const OPT_ABORT: u32 = 2;
const OPT_LIST: u32 = 3;
const OPT_INFO: u32 = 6;
const OPT_GO: u32 = 7;

const REP_ACK: u32 = 1;
const REP_SERVER: u32 = 2;
const REP_INFO: u32 = 3;
const REP_ERR_UNSUP: u32 = 0x8000_0001;
const REP_ERR_UNKNOWN: u32 = 0x8000_0006;

const NBD_INFO_EXPORT: u16 = 0;

const CMD_READ: u16 = 0;
const CMD_WRITE: u16 = 1;
const CMD_DISC: u16 = 2;
const CMD_FLUSH: u16 = 3;
const CMD_TRIM: u16 = 4;

const EIO: u32 = 5;
const EINVAL: u32 = 22;

// --- Мелкие big-endian хелперы ---
fn rd_u16(s: &mut impl Read) -> io::Result<u16> { let mut b = [0; 2]; s.read_exact(&mut b)?; Ok(u16::from_be_bytes(b)) }
fn rd_u32(s: &mut impl Read) -> io::Result<u32> { let mut b = [0; 4]; s.read_exact(&mut b)?; Ok(u32::from_be_bytes(b)) }
fn rd_u64(s: &mut impl Read) -> io::Result<u64> { let mut b = [0; 8]; s.read_exact(&mut b)?; Ok(u64::from_be_bytes(b)) }
fn wr_u16(s: &mut impl Write, v: u16) -> io::Result<()> { s.write_all(&v.to_be_bytes()) }
fn wr_u32(s: &mut impl Write, v: u32) -> io::Result<()> { s.write_all(&v.to_be_bytes()) }
fn wr_u64(s: &mut impl Write, v: u64) -> io::Result<()> { s.write_all(&v.to_be_bytes()) }

/// Забиндить адрес, принять ОДНО подключение и обслужить его до отключения клиента.
pub fn serve<A: ToSocketAddrs, B: BlockBackend>(
    addr: A,
    volume: EncryptedVolume<B>,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    let (stream, _) = listener.accept()?;
    serve_stream(stream, volume)
}

/// Обслужить уже принятое соединение.
pub fn serve_stream<B: BlockBackend>(
    stream: TcpStream,
    mut volume: EncryptedVolume<B>,
) -> io::Result<()> {
    serve_stream_named(stream, &mut volume, None).map(|_| ())
}

/// Обслужить соединение, требуя от клиента точное имя экспорта `expected`.
///
/// Имя экспорта — одноразовый случайный токен, который хелпер передаёт и серверу, и
/// `wnbd-client map --export-name`. Так посторонний локальный процесс, успевший
/// подключиться к порту раньше драйвера, не получит расшифрованные блоки.
/// Возвращает `Ok(false)`, если клиент отвергнут (неверное имя) или прислал ABORT.
pub fn serve_stream_named<E: Export>(
    mut stream: TcpStream,
    volume: &mut E,
    expected: Option<&str>,
) -> io::Result<bool> {
    stream.set_nodelay(true).ok();
    if handshake(&mut stream, volume.size(), expected)? {
        transmission(&mut stream, volume)?;
        return Ok(true);
    }
    Ok(false)
}

/// Имя экспорта из данных OPT_GO/OPT_INFO: u32 длина + имя + …
fn go_export_name(data: &[u8]) -> &[u8] {
    if data.len() < 4 {
        return &[];
    }
    let n = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    data.get(4..4 + n).unwrap_or(&[])
}

fn name_ok(expected: Option<&str>, got: &[u8]) -> bool {
    match expected {
        None => true,
        Some(e) => {
            // Сравнение без раннего выхода.
            let e = e.as_bytes();
            e.len() == got.len() && e.iter().zip(got).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
        }
    }
}

/// Fixed-newstyle handshake. Возвращает `true`, если пора переходить к передаче данных,
/// `false` — если клиент прислал ABORT.
fn handshake(s: &mut TcpStream, export_size: u64, expected: Option<&str>) -> io::Result<bool> {
    wr_u64(s, NBDMAGIC)?;
    wr_u64(s, IHAVEOPT)?;
    wr_u16(s, HS_FLAG_FIXED_NEWSTYLE)?;
    s.flush()?;

    let _client_flags = rd_u32(s)?;

    loop {
        let magic = rd_u64(s)?;
        if magic != IHAVEOPT {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad option magic"));
        }
        let opt = rd_u32(s)?;
        let len = rd_u32(s)? as usize;
        let mut data = vec![0u8; len];
        s.read_exact(&mut data)?;

        match opt {
            OPT_EXPORT_NAME => {
                if !name_ok(expected, &data) {
                    return Ok(false); // старый стиль не умеет сообщать ошибку — просто рвём
                }
                // Ответ: размер(8) + transmission flags(2) + 124 нуля → сразу передача.
                wr_u64(s, export_size)?;
                wr_u16(s, TRANSMISSION_FLAGS)?;
                s.write_all(&[0u8; 124])?;
                s.flush()?;
                return Ok(true);
            }
            OPT_GO | OPT_INFO => {
                if !name_ok(expected, go_export_name(&data)) {
                    reply(s, opt, REP_ERR_UNKNOWN, &[])?;
                    return Ok(false);
                }
                send_export_info(s, opt, export_size)?;
                if opt == OPT_GO {
                    return Ok(true);
                }
                // OPT_INFO — остаёмся в согласовании.
            }
            OPT_ABORT => {
                reply(s, opt, REP_ACK, &[])?;
                return Ok(false);
            }
            OPT_LIST => {
                // Один экспорт с пустым именем, затем ACK.
                reply(s, opt, REP_SERVER, &0u32.to_be_bytes())?;
                reply(s, opt, REP_ACK, &[])?;
            }
            _ => reply(s, opt, REP_ERR_UNSUP, &[])?,
        }
    }
}

fn send_export_info(s: &mut TcpStream, opt: u32, size: u64) -> io::Result<()> {
    let mut payload = Vec::with_capacity(12);
    payload.extend_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
    payload.extend_from_slice(&size.to_be_bytes());
    payload.extend_from_slice(&TRANSMISSION_FLAGS.to_be_bytes());
    reply(s, opt, REP_INFO, &payload)?;
    reply(s, opt, REP_ACK, &[])
}

fn reply(s: &mut TcpStream, opt: u32, rep_type: u32, data: &[u8]) -> io::Result<()> {
    wr_u64(s, REP_MAGIC)?;
    wr_u32(s, opt)?;
    wr_u32(s, rep_type)?;
    wr_u32(s, data.len() as u32)?;
    s.write_all(data)?;
    s.flush()
}

fn transmission<E: Export>(s: &mut TcpStream, vol: &mut E) -> io::Result<()> {
    loop {
        // Начало запроса; чистое отключение клиента здесь — не ошибка.
        let mut m = [0u8; 4];
        match s.read_exact(&mut m) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        if u32::from_be_bytes(m) != REQUEST_MAGIC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad request magic"));
        }
        let flags = rd_u16(s)?;
        let cmd = rd_u16(s)?;
        let handle = rd_u64(s)?;
        let offset = rd_u64(s)?;
        let length = rd_u32(s)? as usize;

        match cmd {
            CMD_READ => {
                let mut buf = vec![0u8; length];
                match vol.read_at(offset, &mut buf) {
                    Ok(()) => {
                        simple_reply(s, 0, handle)?;
                        s.write_all(&buf)?;
                        s.flush()?;
                    }
                    Err(_) => {
                        simple_reply(s, EIO, handle)?;
                        s.flush()?;
                    }
                }
            }
            CMD_WRITE => {
                let mut buf = vec![0u8; length];
                s.read_exact(&mut buf)?;
                let mut ok = vol.write_at(offset, &buf).is_ok();
                // FUA (бит 0 флагов): гарантировать долговечность именно этой записи.
                if ok && flags & 1 != 0 {
                    ok = vol.flush().is_ok();
                }
                simple_reply(s, if ok { 0 } else { EIO }, handle)?;
                s.flush()?;
            }
            CMD_FLUSH => {
                // Реальный сброс backend'а на носитель — журнал NTFS должен быть долговечен,
                // иначе крах/паника посреди записи повредит ФС тома.
                let err = if vol.flush().is_ok() { 0 } else { EIO };
                simple_reply(s, err, handle)?;
                s.flush()?;
            }
            CMD_TRIM => {
                simple_reply(s, 0, handle)?;
                s.flush()?;
            }
            CMD_DISC => return Ok(()),
            _ => {
                simple_reply(s, EINVAL, handle)?;
                s.flush()?;
            }
        }
    }
}

fn simple_reply(s: &mut TcpStream, error: u32, handle: u64) -> io::Result<()> {
    wr_u32(s, SIMPLE_REPLY_MAGIC)?;
    wr_u32(s, error)?;
    wr_u64(s, handle)
}

// --- Клиент ---

/// NBD-клиент как [`BlockBackend`]: секторы читаются и пишутся по TCP.
///
/// Приложение открывает через него RAW-флешку, которую отдаёт помощник ([`RawExport`]):
/// по сети идут только зашифрованные секторы, расшифровка — в `EncryptedVolume` приложения.
pub struct NbdClient {
    inner: Mutex<ClientInner>,
    sector_size: usize,
    sector_count: u64,
}

/// Секторов в одном блоке кэша: читаем с устройства крупно, а не по сектору.
const CACHE_BLOCK_SECTORS: u64 = 64;
/// Сколько блоков держать (при секторе 4 КиБ — 64 МиБ шифртекста).
const CACHE_MAX_BLOCKS: usize = 256;

/// Соединение и кэш **зашифрованных** блоков.
///
/// Библиотека FAT читает таблицу по 4 байта, и без кэша каждое чтение превращалось в запрос
/// целого сектора по сети к флешке: подсчёт свободного места на томе 1 ГиБ читал устройство
/// целиком. Устройство открыто только этим клиентом (помощник не отдаёт смонтированную
/// флешку), поэтому кэш со сквозной записью остаётся согласованным.
struct ClientInner {
    stream: TcpStream,
    blocks: std::collections::HashMap<u64, Vec<u8>>,
    order: std::collections::VecDeque<u64>,
}

impl NbdClient {
    /// Подключиться к экспорту `export` (одноразовый токен) и согласовать размер.
    pub fn connect<A: ToSocketAddrs>(addr: A, export: &str, sector_size: usize) -> io::Result<Self> {
        let mut s = TcpStream::connect(addr)?;
        s.set_nodelay(true).ok();
        if rd_u64(&mut s)? != NBDMAGIC || rd_u64(&mut s)? != IHAVEOPT {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not an NBD server"));
        }
        let _hs_flags = rd_u16(&mut s)?;
        wr_u32(&mut s, HS_FLAG_FIXED_NEWSTYLE as u32)?;
        // OPT_GO: длина имени + имя + число info-запросов (0).
        let name = export.as_bytes();
        wr_u64(&mut s, IHAVEOPT)?;
        wr_u32(&mut s, OPT_GO)?;
        wr_u32(&mut s, (4 + name.len() + 2) as u32)?;
        wr_u32(&mut s, name.len() as u32)?;
        s.write_all(name)?;
        wr_u16(&mut s, 0)?;
        s.flush()?;
        let mut size = None;
        loop {
            if rd_u64(&mut s)? != REP_MAGIC {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad reply magic"));
            }
            let _opt = rd_u32(&mut s)?;
            let rep = rd_u32(&mut s)?;
            let len = rd_u32(&mut s)? as usize;
            let mut data = vec![0u8; len];
            s.read_exact(&mut data)?;
            match rep {
                REP_INFO if len >= 10 && data[0..2] == NBD_INFO_EXPORT.to_be_bytes() => {
                    size = Some(u64::from_be_bytes(data[2..10].try_into().unwrap_or_default()));
                }
                REP_ACK => break,
                r if r & 0x8000_0000 != 0 => {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "export refused"));
                }
                _ => {}
            }
        }
        let size = size.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no export size"))?;
        if sector_size == 0 || size % sector_size as u64 != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "export size is not a multiple of the sector"));
        }
        let inner = ClientInner { stream: s, blocks: Default::default(), order: Default::default() };
        Ok(Self { inner: Mutex::new(inner), sector_size, sector_count: size / sector_size as u64 })
    }

    fn request(s: &mut TcpStream, cmd: u16, offset: u64, len: usize, data: Option<&[u8]>) -> io::Result<()> {
        let mut head = Vec::with_capacity(28);
        head.extend_from_slice(&REQUEST_MAGIC.to_be_bytes());
        head.extend_from_slice(&0u16.to_be_bytes());
        head.extend_from_slice(&cmd.to_be_bytes());
        head.extend_from_slice(&1u64.to_be_bytes()); // запросы строго по одному — handle не нужен
        head.extend_from_slice(&offset.to_be_bytes());
        head.extend_from_slice(&(len as u32).to_be_bytes());
        s.write_all(&head)?;
        if let Some(d) = data {
            s.write_all(d)?;
        }
        s.flush()?;
        if rd_u32(s)? != SIMPLE_REPLY_MAGIC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad reply magic"));
        }
        let err = rd_u32(s)?;
        let _handle = rd_u64(s)?;
        if err != 0 {
            return Err(io::Error::other(format!("NBD error {err}")));
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ClientInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Блок `block` из кэша, при промахе — одним запросом с устройства.
    fn block<'a>(&self, g: &'a mut ClientInner, block: u64) -> io::Result<&'a [u8]> {
        if !g.blocks.contains_key(&block) {
            let first = block * CACHE_BLOCK_SECTORS;
            let n = CACHE_BLOCK_SECTORS.min(self.sector_count - first) as usize;
            let mut buf = vec![0u8; n * self.sector_size];
            Self::request(&mut g.stream, CMD_READ, first * self.sector_size as u64, buf.len(), None)?;
            g.stream.read_exact(&mut buf)?;
            if g.order.len() >= CACHE_MAX_BLOCKS {
                if let Some(old) = g.order.pop_front() {
                    g.blocks.remove(&old);
                }
            }
            g.order.push_back(block);
            g.blocks.insert(block, buf);
        }
        Ok(&g.blocks[&block])
    }
}

impl BlockBackend for NbdClient {
    fn sector_size(&self) -> usize {
        self.sector_size
    }
    fn sector_count(&self) -> u64 {
        self.sector_count
    }
    fn read_sector(&self, index: u64, buf: &mut [u8]) -> pv_core::Result<()> {
        if buf.len() != self.sector_size || index >= self.sector_count {
            return Err(pv_core::Error::Invalid("bad sector read"));
        }
        let mut g = self.lock();
        let data = self.block(&mut g, index / CACHE_BLOCK_SECTORS)?;
        let off = (index % CACHE_BLOCK_SECTORS) as usize * self.sector_size;
        buf.copy_from_slice(&data[off..off + self.sector_size]);
        Ok(())
    }
    fn write_sector(&mut self, index: u64, buf: &[u8]) -> pv_core::Result<()> {
        self.write_sectors(index, buf)
    }
    fn write_sectors(&mut self, first: u64, buf: &[u8]) -> pv_core::Result<()> {
        let ss = self.sector_size;
        if buf.len() % ss != 0 || first + (buf.len() / ss) as u64 > self.sector_count {
            return Err(pv_core::Error::Invalid("bad sector write"));
        }
        let mut g = self.lock();
        Self::request(&mut g.stream, CMD_WRITE, first * ss as u64, buf.len(), Some(buf))?;
        // Сквозная запись: обновить закэшированные копии записанных секторов.
        for (i, chunk) in buf.chunks(ss).enumerate() {
            let idx = first + i as u64;
            if let Some(b) = g.blocks.get_mut(&(idx / CACHE_BLOCK_SECTORS)) {
                let off = (idx % CACHE_BLOCK_SECTORS) as usize * ss;
                b[off..off + ss].copy_from_slice(chunk);
            }
        }
        Ok(())
    }
    fn flush(&mut self) -> pv_core::Result<()> {
        let mut g = self.lock();
        Self::request(&mut g.stream, CMD_FLUSH, 0, 0, None)?;
        Ok(())
    }
}

impl Drop for NbdClient {
    fn drop(&mut self) {
        // Вежливое отключение: сервер помощника завершится и освободит устройство.
        let mut g = self.lock();
        let s = &mut g.stream;
        let mut head = Vec::with_capacity(28);
        head.extend_from_slice(&REQUEST_MAGIC.to_be_bytes());
        head.extend_from_slice(&0u16.to_be_bytes());
        head.extend_from_slice(&CMD_DISC.to_be_bytes());
        head.extend_from_slice(&[0u8; 20]);
        let _ = s.write_all(&head);
        let _ = s.flush();
        let _ = s.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pv_core::InMemoryBackend;
    use std::thread;

    fn key(seed: u8) -> [u8; 64] {
        let mut k = [0u8; 64];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_mul(23).wrapping_add(9);
        }
        k
    }
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + 1) as u8).collect()
    }

    fn spawn_server(export_via_go: bool) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
        // 256 KiB том (64 × 4096).
        let vol = EncryptedVolume::new(InMemoryBackend::new(4096, 64), &key(1)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            serve_stream(stream, vol).unwrap();
        });
        let _ = export_via_go;
        (addr, h)
    }

    // --- Минимальный NBD-клиент для теста ---
    fn client_handshake_export_name(c: &mut TcpStream) -> u64 {
        assert_eq!(rd_u64(c).unwrap(), NBDMAGIC);
        assert_eq!(rd_u64(c).unwrap(), IHAVEOPT);
        assert_eq!(rd_u16(c).unwrap(), HS_FLAG_FIXED_NEWSTYLE);
        wr_u32(c, 1).unwrap(); // client flags: fixed newstyle
        wr_u64(c, IHAVEOPT).unwrap();
        wr_u32(c, OPT_EXPORT_NAME).unwrap();
        wr_u32(c, 0).unwrap(); // пустое имя экспорта
        c.flush().unwrap();
        let size = rd_u64(c).unwrap();
        let _tflags = rd_u16(c).unwrap();
        let mut z = [0u8; 124];
        c.read_exact(&mut z).unwrap();
        size
    }

    fn client_handshake_go(c: &mut TcpStream) -> u64 {
        assert_eq!(rd_u64(c).unwrap(), NBDMAGIC);
        assert_eq!(rd_u64(c).unwrap(), IHAVEOPT);
        assert_eq!(rd_u16(c).unwrap(), HS_FLAG_FIXED_NEWSTYLE);
        wr_u32(c, 1).unwrap();
        // OPT_GO: u32 name_len=0 + u16 nrequests=0
        wr_u64(c, IHAVEOPT).unwrap();
        wr_u32(c, OPT_GO).unwrap();
        wr_u32(c, 6).unwrap(); // len = 4 + 2
        wr_u32(c, 0).unwrap(); // name len
        wr_u16(c, 0).unwrap(); // n info requests
        c.flush().unwrap();
        // REP_INFO
        assert_eq!(rd_u64(c).unwrap(), REP_MAGIC);
        assert_eq!(rd_u32(c).unwrap(), OPT_GO);
        assert_eq!(rd_u32(c).unwrap(), REP_INFO);
        let ilen = rd_u32(c).unwrap() as usize;
        let mut info = vec![0u8; ilen];
        c.read_exact(&mut info).unwrap();
        let size = u64::from_be_bytes(info[2..10].try_into().unwrap());
        // REP_ACK
        assert_eq!(rd_u64(c).unwrap(), REP_MAGIC);
        assert_eq!(rd_u32(c).unwrap(), OPT_GO);
        assert_eq!(rd_u32(c).unwrap(), REP_ACK);
        assert_eq!(rd_u32(c).unwrap(), 0);
        size
    }

    fn request(c: &mut TcpStream, cmd: u16, handle: u64, offset: u64, length: u32) {
        wr_u32(c, REQUEST_MAGIC).unwrap();
        wr_u16(c, 0).unwrap();
        wr_u16(c, cmd).unwrap();
        wr_u64(c, handle).unwrap();
        wr_u64(c, offset).unwrap();
        wr_u32(c, length).unwrap();
    }
    fn read_reply(c: &mut TcpStream) -> (u32, u64) {
        assert_eq!(rd_u32(c).unwrap(), SIMPLE_REPLY_MAGIC);
        (rd_u32(c).unwrap(), rd_u64(c).unwrap())
    }

    fn run_rw(handshake: fn(&mut TcpStream) -> u64) {
        let (addr, h) = spawn_server(false);
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_nodelay(true).ok();

        let size = handshake(&mut c);
        assert_eq!(size, 4096 * 64);

        // WRITE неровным диапазоном через границу сектора.
        let data = pattern(1000);
        request(&mut c, CMD_WRITE, 1, 5000, data.len() as u32);
        c.write_all(&data).unwrap();
        c.flush().unwrap();
        assert_eq!(read_reply(&mut c), (0, 1));

        // READ обратно.
        request(&mut c, CMD_READ, 2, 5000, 1000);
        c.flush().unwrap();
        let (err, handle) = read_reply(&mut c);
        assert_eq!((err, handle), (0, 2));
        let mut got = vec![0u8; 1000];
        c.read_exact(&mut got).unwrap();
        assert_eq!(got, data, "данные обязаны совпасть через шифр-слой");

        // FLUSH и корректный DISC.
        request(&mut c, CMD_FLUSH, 3, 0, 0);
        c.flush().unwrap();
        assert_eq!(read_reply(&mut c), (0, 3));
        request(&mut c, CMD_DISC, 4, 0, 0);
        c.flush().unwrap();
        drop(c);
        h.join().unwrap();
    }

    #[test]
    fn nbd_roundtrip_export_name() {
        run_rw(client_handshake_export_name);
    }

    #[test]
    fn nbd_roundtrip_opt_go() {
        run_rw(client_handshake_go);
    }

    /// Клиент поверх RawExport: секторы идут зашифрованными, том расшифровывается у клиента.
    #[test]
    fn client_over_raw_export() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let mut exp = RawExport(InMemoryBackend::new(4096, 64));
            // Неверный токен отвергается, верный — обслуживается.
            let (bad, _) = listener.accept().unwrap();
            assert!(!serve_stream_named(bad, &mut exp, Some("secret")).unwrap());
            let (good, _) = listener.accept().unwrap();
            assert!(serve_stream_named(good, &mut exp, Some("secret")).unwrap());
            exp.0
        });
        assert!(NbdClient::connect(addr, "wrong", 4096).is_err());
        let client = NbdClient::connect(addr, "secret", 4096).unwrap();
        assert_eq!(client.sector_count(), 64);
        let mut vol = EncryptedVolume::new(client, &key(3)).unwrap();
        let data = pattern(9000);
        vol.write_bytes(4096 * 5 + 100, &data).unwrap();
        vol.flush().unwrap();
        let mut got = vec![0u8; data.len()];
        vol.read_bytes(4096 * 5 + 100, &mut got).unwrap();
        assert_eq!(got, data);
        drop(vol); // DISC → сервер завершается
        let raw = h.join().unwrap();
        // На «устройстве» — шифртекст, а не открытый текст.
        let mut sector = vec![0u8; 4096];
        raw.read_sector(5, &mut sector).unwrap();
        assert_ne!(&sector[100..200], &data[..100]);
    }
}

#[cfg(test)]
mod perf {
    use super::*;
    use pv_core::{vaultfs, InMemoryBackend};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;

    struct Counting<B: BlockBackend>(B, Arc<AtomicU64>);
    impl<B: BlockBackend> BlockBackend for Counting<B> {
        fn sector_size(&self) -> usize { self.0.sector_size() }
        fn sector_count(&self) -> u64 { self.0.sector_count() }
        fn read_sector(&self, i: u64, b: &mut [u8]) -> pv_core::Result<()> { self.1.fetch_add(1, Ordering::Relaxed); self.0.read_sector(i, b) }
        fn write_sector(&mut self, i: u64, b: &[u8]) -> pv_core::Result<()> { self.0.write_sector(i, b) }
        fn write_sectors(&mut self, f: u64, b: &[u8]) -> pv_core::Result<()> { self.0.write_sectors(f, b) }
    }

    /// Открытие FAT-тома и подсчёт свободного места через NBD не должны читать всё
    /// устройство: раньше на томе 1 ГиБ это было 256 тыс. запросов к флешке («зависание»).
    #[test]
    fn open_stats_over_nbd_reads_little() {
        let key = [7u8; 64];
        let sectors = 256 * 256; // 256 МиБ по 4 КиБ
        let mut vol = EncryptedVolume::new(InMemoryBackend::new(4096, sectors), &key).unwrap();
        vaultfs::format(&mut vol, "T").unwrap();
        let reads = Arc::new(AtomicU64::new(0));
        let mut exp = RawExport(Counting(vol.into_backend(), reads.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            serve_stream_named(s, &mut exp, Some("t")).unwrap();
        });
        let t0 = std::time::Instant::now();
        let client = NbdClient::connect(addr, "t", 4096).unwrap();
        let mut v = EncryptedVolume::new(client, &key).unwrap();
        let layout = vaultfs::detect_layout(&v);
        let t1 = t0.elapsed();
        let fs = vaultfs::VaultFs::open(&mut v).unwrap();
        let st = fs.stats().unwrap();
        fs.close().unwrap();
        let t2 = t0.elapsed();
        println!("layout {layout:?} in {t1:?}; stats total={} free={} in {t2:?}; device sector reads={}", st.total_bytes, st.free_bytes, reads.load(Ordering::Relaxed));
        assert!(reads.load(Ordering::Relaxed) < 1000, "too many device reads");
        drop(v);
        h.join().unwrap();
    }
}
