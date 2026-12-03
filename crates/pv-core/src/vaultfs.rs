//! Файловая система внутри тома — единый формат для всех клиентов.
//!
//! Расшифрованный том размечается как обычный диск: MBR с одним разделом, начинающимся с
//! 1 МиБ, внутри — FAT (FAT32 для томов от 512 МиБ, иначе FAT16/FAT12 — выбирает `fatfs`).
//! Благодаря этому один и тот же том:
//!
//! * открывается встроенным файловым менеджером приложения (через `fatfs`, без прав админа);
//! * подключается в Windows как обычный диск (WNBD отдаёт блоки, Windows сама читает FAT);
//! * открывается на Android тем же кодом.
//!
//! Раньше приложение хранило файлы в собственном формате (`VaultStore`), а монтирование
//! форматировало том в NTFS — два несовместимых представления одного тома. Модуль
//! распознаёт старые форматы (`Layout::Legacy`, `Layout::Ntfs`) и умеет переносить данные
//! из `VaultStore` (см. `migrate_legacy`).

use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::volume::{BlockBackend, EncryptedVolume};
use crate::{Error, Result, VaultStore};

/// Начало раздела: 1 МиБ (выравнивание, как у современных разметчиков).
pub const PART_START: u64 = 1024 * 1024;
/// Минимальный размер тома с файловой системой.
pub const MIN_FS_BYTES: u64 = 8 * 1024 * 1024;
const LBA: u64 = 512;

/// Что лежит в расшифрованном томе.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// MBR + раздел FAT — текущий формат.
    Fat,
    /// Старый формат приложения (`VaultStore`, магия PVSTORE).
    Legacy,
    /// Том ещё не размечен (первый сектор — нули).
    Empty,
    /// Раздел NTFS (том форматировался старой версией при монтировании).
    Ntfs,
    /// Что-то другое (или неверный ключ — тогда первый сектор выглядит как шум).
    Unknown,
}

impl Layout {
    pub fn as_str(self) -> &'static str {
        match self {
            Layout::Fat => "fat",
            Layout::Legacy => "legacy",
            Layout::Empty => "empty",
            Layout::Ntfs => "ntfs",
            Layout::Unknown => "unknown",
        }
    }
}

fn io_err(e: io::Error) -> Error {
    Error::Io(e)
}

fn msg(m: impl Into<String>) -> Error {
    Error::Io(io::Error::new(io::ErrorKind::Other, m.into()))
}

/// Определить разметку тома по первому сектору.
pub fn detect_layout<B: BlockBackend>(vol: &EncryptedVolume<B>) -> Layout {
    let mut s0 = vec![0u8; 512];
    if vol.read_bytes(0, &mut s0).is_err() {
        return Layout::Unknown;
    }
    if &s0[8..16] == b"PVSTORE1" || &s0[8..16] == b"PVSTORE2" {
        return Layout::Legacy;
    }
    if s0.iter().all(|&b| b == 0) {
        return Layout::Empty;
    }
    if s0[510] == 0x55 && s0[511] == 0xAA {
        match s0[446 + 4] {
            0x01 | 0x04 | 0x06 | 0x0B | 0x0C | 0x0E => return Layout::Fat,
            0x07 => return Layout::Ntfs,
            _ => {}
        }
    }
    Layout::Unknown
}

/// Окно в расшифрованный том — байты одного раздела как `Read + Write + Seek` для `fatfs`.
pub struct PartIo<'a, B: BlockBackend> {
    vol: &'a mut EncryptedVolume<B>,
    start: u64,
    len: u64,
    pos: u64,
    /// Последний расшифрованный сектор. `fatfs` читает таблицу FAT по 4 байта; без этого
    /// каждое такое чтение заново расшифровывало целый сектор XTS.
    last: Option<(u64, zeroize::Zeroizing<Vec<u8>>)>,
}

impl<'a, B: BlockBackend> PartIo<'a, B> {
    pub fn new(vol: &'a mut EncryptedVolume<B>, start: u64, len: u64) -> Self {
        Self { vol, start, len, pos: 0, last: None }
    }
}

impl<B: BlockBackend> Read for PartIo<'_, B> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let n = (self.len - self.pos).min(buf.len() as u64) as usize;
        let ss = self.vol.sector_size() as u64;
        let abs = self.start + self.pos;
        let (idx, within) = (abs / ss, (abs % ss) as usize);
        if within + n <= ss as usize && n < ss as usize {
            // Короткое чтение внутри одного сектора — из кэша последнего сектора.
            if self.last.as_ref().map(|(i, _)| *i) != Some(idx) {
                let mut sector = zeroize::Zeroizing::new(vec![0u8; ss as usize]);
                self.vol
                    .read_plain_sector(idx, &mut sector)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                self.last = Some((idx, sector));
            }
            let (_, sector) = self.last.as_ref().expect("cached above");
            buf[..n].copy_from_slice(&sector[within..within + n]);
        } else {
            self.vol
                .read_bytes(abs, &mut buf[..n])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl<B: BlockBackend> Write for PartIo<'_, B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "end of partition"));
        }
        let n = (self.len - self.pos).min(buf.len() as u64) as usize;
        self.last = None; // запись могла изменить закэшированный сектор
        self.vol
            .write_bytes(self.start + self.pos, &buf[..n])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        self.pos += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.vol.flush().map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }
}

impl<B: BlockBackend> Seek for PartIo<'_, B> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let p = match pos {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::End(d) => self.len as i128 + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if p < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
        }
        self.pos = p as u64;
        Ok(self.pos)
    }
}

/// Границы первого раздела из MBR (в байтах).
fn partition_bounds<B: BlockBackend>(vol: &EncryptedVolume<B>) -> Result<(u64, u64)> {
    let mut s0 = vec![0u8; 512];
    vol.read_bytes(0, &mut s0)?;
    if s0[510] != 0x55 || s0[511] != 0xAA {
        return Err(msg("volume has no partition table"));
    }
    let e = &s0[446..462];
    let start = u32::from_le_bytes(e[8..12].try_into().unwrap()) as u64 * LBA;
    let len = u32::from_le_bytes(e[12..16].try_into().unwrap()) as u64 * LBA;
    if start == 0 || len == 0 || start + len > vol.total_bytes() {
        return Err(msg("bad partition entry"));
    }
    Ok((start, len))
}

/// Разметить том: MBR + один раздел + FAT. **Уничтожает содержимое тома.**
pub fn format<B: BlockBackend>(vol: &mut EncryptedVolume<B>, label: &str) -> Result<()> {
    format_with_progress(vol, label, &mut |_, _| {})
}

/// Как [`format`], но сообщает прогресс `(записано, всего)` в байтах.
///
/// `fatfs` пишет служебные структуры кусками по 512 байт; напрямую это дало бы на каждый
/// 4-КиБ сектор тома по восемь циклов «прочитать — расшифровать — зашифровать — записать»,
/// и на флешке с write-through разметка тянулась бы минутами. Поэтому разметка сначала
/// собирается в памяти (только изменённые секторы), затем пишется на носитель один раз,
/// подряд идущими блоками до 1 МиБ. Прогресс — доля реально записанных на носитель байтов.
pub fn format_with_progress<B: BlockBackend>(
    vol: &mut EncryptedVolume<B>,
    label: &str,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<()> {
    let total = vol.total_bytes();
    if total < MIN_FS_BYTES {
        return Err(msg(format!("volume too small: need at least {} MiB", MIN_FS_BYTES >> 20)));
    }
    // Длина раздела кратна 4 КиБ, чтобы кластеры ложились на сектора тома.
    let part_len = (total - PART_START) / 4096 * 4096;

    let mut lab = [b' '; 11];
    for (i, c) in label.bytes().filter(u8::is_ascii_graphic).take(11).enumerate() {
        lab[i] = c.to_ascii_uppercase();
    }
    let mut serial = [0u8; 4];
    crate::random::fill_random(&mut serial)?;

    let mut cache = SectorCache::new(vol);
    // Первый мегабайт — нули (старый MBR / PVSTORE / следы NTFS), раздел — FAT.
    cache.seek(SeekFrom::Start(0)).map_err(io_err)?;
    cache.write_all(&vec![0u8; PART_START as usize]).map_err(io_err)?;
    let fat_type = {
        let mut part = Window { inner: &mut cache, start: PART_START, len: part_len, pos: 0 };
        let opts = fatfs::FormatVolumeOptions::new().volume_label(lab).volume_id(u32::from_le_bytes(serial));
        fatfs::format_volume(&mut part, opts).map_err(io_err)?;
        part.pos = 0;
        let fs = fatfs::FileSystem::new(&mut part, fatfs::FsOptions::new()).map_err(io_err)?;
        let t = fs.fat_type();
        drop(fs);
        t
    };
    let ptype: u8 = match fat_type {
        fatfs::FatType::Fat12 => 0x01,
        fatfs::FatType::Fat16 => 0x0E,
        fatfs::FatType::Fat32 => 0x0C,
    };

    let mut mbr = vec![0u8; 512];
    mbr[440..444].copy_from_slice(&serial);
    let e = &mut mbr[446..462];
    e[0] = 0x00;
    e[1..4].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    e[4] = ptype;
    e[5..8].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    e[8..12].copy_from_slice(&((PART_START / LBA) as u32).to_le_bytes());
    e[12..16].copy_from_slice(&((part_len / LBA) as u32).to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    cache.seek(SeekFrom::Start(0)).map_err(io_err)?;
    cache.write_all(&mbr).map_err(io_err)?;

    cache.commit(progress)?;
    vol.flush()?;
    Ok(())
}

/// Кэш изменённых секторов тома (плейнтекст) для пакетной записи.
struct SectorCache<'a, B: BlockBackend> {
    vol: &'a mut EncryptedVolume<B>,
    dirty: std::collections::BTreeMap<u64, Vec<u8>>,
    pos: u64,
}

impl<'a, B: BlockBackend> SectorCache<'a, B> {
    fn new(vol: &'a mut EncryptedVolume<B>) -> Self {
        SectorCache { vol, dirty: Default::default(), pos: 0 }
    }

    fn ss(&self) -> u64 {
        self.vol.sector_size() as u64
    }

    /// Сектор для изменения: из кэша, иначе прочитанный с тома.
    fn sector_mut(&mut self, idx: u64) -> io::Result<&mut Vec<u8>> {
        if !self.dirty.contains_key(&idx) {
            let mut buf = vec![0u8; self.ss() as usize];
            self.vol.read_plain_sector(idx, &mut buf).map_err(to_io)?;
            self.dirty.insert(idx, buf);
        }
        Ok(self.dirty.get_mut(&idx).expect("inserted above"))
    }

    /// Записать накопленное подряд идущими блоками до 1 МиБ.
    fn commit(self, progress: &mut dyn FnMut(u64, u64)) -> Result<()> {
        let ss = self.ss();
        let total = self.dirty.len() as u64 * ss;
        let max_run = ((1 << 20) / ss).max(1);
        let mut done = 0u64;
        progress(0, total);
        let mut run: Vec<u8> = Vec::new();
        let mut first = 0u64;
        let mut next = 0u64;
        for (idx, data) in self.dirty {
            if !run.is_empty() && (idx != next || run.len() as u64 / ss >= max_run) {
                self.vol.write_plain_sectors(first, &run)?;
                done += run.len() as u64;
                progress(done, total);
                run.clear();
            }
            if run.is_empty() {
                first = idx;
            }
            run.extend_from_slice(&data);
            next = idx + 1;
        }
        if !run.is_empty() {
            self.vol.write_plain_sectors(first, &run)?;
            done += run.len() as u64;
        }
        progress(done, total);
        Ok(())
    }
}

fn to_io(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::Other, e.to_string())
}

impl<B: BlockBackend> Read for SectorCache<'_, B> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (ss, total) = (self.ss(), self.vol.total_bytes());
        if self.pos >= total {
            return Ok(0);
        }
        let idx = self.pos / ss;
        let within = (self.pos % ss) as usize;
        let n = buf.len().min(ss as usize - within).min((total - self.pos) as usize);
        match self.dirty.get(&idx) {
            Some(s) => buf[..n].copy_from_slice(&s[within..within + n]),
            None => {
                let mut s = vec![0u8; ss as usize];
                self.vol.read_plain_sector(idx, &mut s).map_err(to_io)?;
                buf[..n].copy_from_slice(&s[within..within + n]);
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl<B: BlockBackend> Write for SectorCache<'_, B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (ss, total) = (self.ss(), self.vol.total_bytes());
        if self.pos >= total {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "end of volume"));
        }
        let idx = self.pos / ss;
        let within = (self.pos % ss) as usize;
        let n = buf.len().min(ss as usize - within).min((total - self.pos) as usize);
        if within == 0 && n == ss as usize {
            self.dirty.insert(idx, buf[..n].to_vec()); // целый сектор — без чтения
        } else {
            self.sector_mut(idx)?[within..within + n].copy_from_slice(&buf[..n]);
        }
        self.pos += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<B: BlockBackend> Seek for SectorCache<'_, B> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = seek_to(pos, self.pos, self.vol.total_bytes())?;
        Ok(self.pos)
    }
}

/// Окно `[start, start+len)` в потоке — раздел внутри тома.
struct Window<'w, T> {
    inner: &'w mut T,
    start: u64,
    len: u64,
    pos: u64,
}

impl<T: Read + Seek> Read for Window<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.len.saturating_sub(self.pos).min(buf.len() as u64) as usize;
        self.inner.seek(SeekFrom::Start(self.start + self.pos))?;
        let n = self.inner.read(&mut buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<T: Write + Seek> Write for Window<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "end of partition"));
        }
        let n = (self.len - self.pos).min(buf.len() as u64) as usize;
        self.inner.seek(SeekFrom::Start(self.start + self.pos))?;
        let n = self.inner.write(&buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<T> Seek for Window<'_, T> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = seek_to(pos, self.pos, self.len)?;
        Ok(self.pos)
    }
}

fn seek_to(pos: SeekFrom, cur: u64, len: u64) -> io::Result<u64> {
    let p = match pos {
        SeekFrom::Start(p) => p as i128,
        SeekFrom::End(d) => len as i128 + d as i128,
        SeekFrom::Current(d) => cur as i128 + d as i128,
    };
    if p < 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
    }
    Ok(p as u64)
}

/// Элемент каталога.
#[derive(Debug, Clone)]
pub struct FsEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Время изменения `YYYY-MM-DD HH:MM`.
    pub modified: String,
}

/// Сводка по тому.
#[derive(Debug, Clone, Copy)]
pub struct FsStats {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

type Fs<'a, B> = fatfs::FileSystem<PartIo<'a, B>>;

fn norm(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name == ".." || name.chars().any(|c| "<>:\"|?*".contains(c) || (c as u32) < 32) {
        return Err(msg(format!("invalid name: {name}")));
    }
    Ok(())
}

/// Открытая файловая система тома. Живёт столько же, сколько заимствование тома.
pub struct VaultFs<'a, B: BlockBackend> {
    fs: Fs<'a, B>,
}

impl<'a, B: BlockBackend> VaultFs<'a, B> {
    pub fn open(vol: &'a mut EncryptedVolume<B>) -> Result<Self> {
        let (start, len) = partition_bounds(vol)?;
        let io = PartIo::new(vol, start, len);
        let fs = fatfs::FileSystem::new(io, fatfs::FsOptions::new().update_accessed_date(false))
            .map_err(io_err)?;
        Ok(Self { fs })
    }

    fn dir(&self, path: &str) -> Result<fatfs::Dir<'_, PartIo<'a, B>>> {
        let p = norm(path);
        if p.is_empty() {
            Ok(self.fs.root_dir())
        } else {
            self.fs.root_dir().open_dir(&p).map_err(io_err)
        }
    }

    pub fn stats(&self) -> Result<FsStats> {
        let s = self.fs.stats().map_err(io_err)?;
        let cs = s.cluster_size() as u64;
        Ok(FsStats { total_bytes: s.total_clusters() as u64 * cs, free_bytes: s.free_clusters() as u64 * cs })
    }

    pub fn list(&self, path: &str) -> Result<Vec<FsEntry>> {
        let mut out = Vec::new();
        for e in self.dir(path)?.iter() {
            let e = e.map_err(io_err)?;
            let name = e.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let m = e.modified();
            out.push(FsEntry {
                name,
                is_dir: e.is_dir(),
                size: if e.is_dir() { 0 } else { e.len() },
                modified: format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}",
                    m.date.year, m.date.month, m.date.day, m.time.hour, m.time.min
                ),
            });
        }
        out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        Ok(out)
    }

    pub fn exists(&self, path: &str) -> bool {
        let p = norm(path);
        if p.is_empty() {
            return true;
        }
        let (parent, name) = split(&p);
        match self.dir(parent) {
            Ok(d) => d.iter().flatten().any(|e| e.file_name().eq_ignore_ascii_case(name)),
            Err(_) => false,
        }
    }

    pub fn is_dir(&self, path: &str) -> bool {
        norm(path).is_empty() || self.dir(path).is_ok()
    }

    /// Записать файл (перезаписывает существующий). Каталог-родитель должен существовать.
    pub fn write_file(&self, path: &str, src: &mut dyn Read) -> Result<u64> {
        let p = norm(path);
        let (_, name) = split(&p);
        check_name(name)?;
        let mut f = self.fs.root_dir().create_file(&p).map_err(io_err)?;
        f.truncate().map_err(io_err)?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            let n = src.read(&mut buf).map_err(io_err)?;
            if n == 0 {
                break;
            }
            f.write_all(&buf[..n]).map_err(io_err)?;
            total += n as u64;
        }
        f.flush().map_err(io_err)?;
        Ok(total)
    }

    /// Дать `f` поток чтения файла тома (например, чтобы переписать его в другой том без
    /// загрузки целиком в память).
    pub fn with_reader<T>(&self, path: &str, f: impl FnOnce(&mut dyn Read) -> Result<T>) -> Result<T> {
        let mut file = self.fs.root_dir().open_file(&norm(path)).map_err(io_err)?;
        f(&mut file)
    }

    pub fn read_file(&self, path: &str, dst: &mut dyn Write) -> Result<u64> {
        let mut f = self.fs.root_dir().open_file(&norm(path)).map_err(io_err)?;
        io::copy(&mut f, dst).map_err(io_err)
    }

    pub fn mkdir(&self, path: &str) -> Result<()> {
        let p = norm(path);
        let (_, name) = split(&p);
        check_name(name)?;
        self.fs.root_dir().create_dir(&p).map_err(io_err)?;
        Ok(())
    }

    /// Создать каталог и всех родителей (как `mkdir -p`).
    pub fn mkdir_all(&self, path: &str) -> Result<()> {
        let p = norm(path);
        let mut cur = String::new();
        for part in p.split('/').filter(|s| !s.is_empty()) {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(part);
            if !self.is_dir(&cur) {
                self.mkdir(&cur)?;
            }
        }
        Ok(())
    }

    /// Удалить файл или каталог (рекурсивно).
    pub fn remove(&self, path: &str) -> Result<()> {
        let p = norm(path);
        if p.is_empty() {
            return Err(msg("cannot remove root"));
        }
        if self.is_dir(&p) {
            for e in self.list(&p)? {
                self.remove(&format!("{p}/{}", e.name))?;
            }
        }
        self.fs.root_dir().remove(&p).map_err(io_err)
    }

    /// Переименовать/переместить (`dst` — полный новый путь).
    pub fn rename(&self, src: &str, dst: &str) -> Result<()> {
        let s = norm(src);
        let d = norm(dst);
        let (dparent, dname) = split(&d);
        check_name(dname)?;
        let root = self.fs.root_dir();
        let target_dir = self.dir(dparent)?;
        root.rename(&s, &target_dir, dname).map_err(io_err)
    }

    /// Все файлы под `path` рекурсивно: (относительный путь, размер).
    pub fn walk(&self, path: &str) -> Result<Vec<(String, u64)>> {
        let mut out = Vec::new();
        self.walk_into(&norm(path), "", &mut out)?;
        Ok(out)
    }

    fn walk_into(&self, abs: &str, rel: &str, out: &mut Vec<(String, u64)>) -> Result<()> {
        for e in self.list(abs)? {
            let a = if abs.is_empty() { e.name.clone() } else { format!("{abs}/{}", e.name) };
            let r = if rel.is_empty() { e.name.clone() } else { format!("{rel}/{}", e.name) };
            if e.is_dir {
                out.push((format!("{r}/"), 0));
                self.walk_into(&a, &r, out)?;
            } else {
                out.push((r, e.size));
            }
        }
        Ok(())
    }

    /// Корректно закрыть ФС (сбросить FSInfo и флаг «грязного» тома).
    pub fn close(self) -> Result<()> {
        self.fs.unmount().map_err(io_err)
    }
}

fn split(p: &str) -> (&str, &str) {
    match p.rfind('/') {
        Some(i) => (&p[..i], &p[i + 1..]),
        None => ("", p),
    }
}

/// Перенести данные из старого формата `VaultStore` в FAT. Все файлы сначала читаются в
/// память (старый формат и так держал каталог целиком в памяти), затем том размечается.
pub fn migrate_legacy<B: BlockBackend>(vol: &mut EncryptedVolume<B>) -> Result<usize> {
    let store = VaultStore::load(vol)?;
    let mut dirs = store.dirs();
    let files: Vec<(String, Vec<u8>)> = store
        .list()
        .into_iter()
        .map(|(p, _)| {
            let data = store.get(&p).unwrap_or_default().to_vec();
            (p, data)
        })
        .collect();
    format(vol, "PANICVAULT")?;
    let fs = VaultFs::open(vol)?;
    dirs.sort();
    for d in &dirs {
        fs.mkdir_all(d)?;
    }
    for (p, data) in &files {
        let (parent, _) = split(p);
        fs.mkdir_all(parent)?;
        fs.write_file(p, &mut &data[..])?;
    }
    fs.close()?;
    Ok(files.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::InMemoryBackend;

    fn vol(mb: u64) -> EncryptedVolume<InMemoryBackend> {
        let key = [7u8; 64];
        EncryptedVolume::new(InMemoryBackend::new(4096, mb * 256), &key).unwrap()
    }

    #[test]
    fn fresh_volume_is_empty_layout() {
        // Сырой бэкенд расшифровывается в шум; новый том приложение зануляет в плейнтексте.
        let mut v = vol(16);
        assert_eq!(detect_layout(&v), Layout::Unknown);
        v.write_bytes(0, &[0u8; 4096]).unwrap();
        assert_eq!(detect_layout(&v), Layout::Empty);
    }

    #[test]
    fn format_then_files_and_dirs() {
        let mut v = vol(16);
        format(&mut v, "test").unwrap();
        assert_eq!(detect_layout(&v), Layout::Fat);
        {
            let fs = VaultFs::open(&mut v).unwrap();
            fs.mkdir_all("Документы/2026").unwrap();
            let data = vec![42u8; 300_000];
            fs.write_file("Документы/2026/отчёт.pdf", &mut &data[..]).unwrap();
            fs.write_file("readme.txt", &mut &b"hello"[..]).unwrap();
            fs.close().unwrap();
        }
        let fs = VaultFs::open(&mut v).unwrap();
        let root = fs.list("").unwrap();
        assert_eq!(root[0].name, "Документы");
        assert!(root[0].is_dir);
        let mut out = Vec::new();
        fs.read_file("Документы/2026/отчёт.pdf", &mut out).unwrap();
        assert_eq!(out.len(), 300_000);
        assert!(out.iter().all(|&b| b == 42));
        assert_eq!(fs.walk("").unwrap().len(), 4);
        fs.rename("readme.txt", "Документы/readme.txt").unwrap();
        assert!(fs.exists("Документы/readme.txt"));
        fs.remove("Документы").unwrap();
        assert!(fs.list("").unwrap().is_empty());
        assert!(fs.stats().unwrap().free_bytes > 0);
    }

    #[test]
    fn plaintext_never_reaches_backend() {
        let mut v = vol(16);
        format(&mut v, "x").unwrap();
        {
            let fs = VaultFs::open(&mut v).unwrap();
            fs.write_file("secret.txt", &mut &b"TOP-SECRET-MARKER"[..]).unwrap();
            fs.close().unwrap();
        }
        let raw = v.backend().raw();
        assert!(!raw.windows(17).any(|w| w == b"TOP-SECRET-MARKER"));
    }

    #[test]
    fn rejects_bad_names_and_tiny_volumes() {
        let mut small = vol(4);
        assert!(format(&mut small, "x").is_err());
        let mut v = vol(16);
        format(&mut v, "x").unwrap();
        let fs = VaultFs::open(&mut v).unwrap();
        assert!(fs.write_file("a?b", &mut &b""[..]).is_err());
    }

    #[test]
    fn format_progress_counts_real_writes() {
        struct Counting(InMemoryBackend, u64, u64);
        impl BlockBackend for Counting {
            fn sector_size(&self) -> usize { self.0.sector_size() }
            fn sector_count(&self) -> u64 { self.0.sector_count() }
            fn read_sector(&self, i: u64, b: &mut [u8]) -> crate::Result<()> { self.0.read_sector(i, b) }
            fn write_sector(&mut self, i: u64, b: &[u8]) -> crate::Result<()> { self.1 += 1; self.0.write_sector(i, b) }
            fn write_sectors(&mut self, f: u64, b: &[u8]) -> crate::Result<()> { self.2 += 1; self.0.write_sectors(f, b) }
        }
        let mut v = EncryptedVolume::new(Counting(InMemoryBackend::new(4096, 64 * 256), 0, 0), &[7u8; 64]).unwrap();
        let mut seen: Vec<(u64, u64)> = Vec::new();
        format_with_progress(&mut v, "p", &mut |d, t| {
            assert!(d <= t, "progress stays within total");
            assert!(seen.last().map_or(true, |l| d >= l.0), "progress only grows");
            seen.push((d, t));
        })
        .unwrap();
        let (d, t) = *seen.last().unwrap();
        assert_eq!(d, t);
        // Посекторных записей нет — только пакетные.
        assert_eq!(v.backend().1, 0);
        let batches = v.backend().2;
        assert!(batches > 0 && batches < 64, "writes are batched: {batches}");
        assert_eq!(t % 4096, 0);
        assert_eq!(detect_layout(&v), Layout::Fat);
        let fs = VaultFs::open(&mut v).unwrap();
        fs.write_file("a.txt", &mut &b"ok"[..]).unwrap();
        let mut out = Vec::new();
        fs.read_file("a.txt", &mut out).unwrap();
        assert_eq!(out, b"ok");
    }

    /// То же, что делает «изменение размера» в приложении: новый том с тем же ключом,
    /// разметка, потоковое копирование всех файлов и папок.
    #[test]
    fn copy_into_resized_volume() {
        let mut small = vol(32);
        format(&mut small, "a").unwrap();
        let big = vec![9u8; 3_000_000];
        {
            let fs = VaultFs::open(&mut small).unwrap();
            fs.mkdir_all("Папка/вложенная").unwrap();
            fs.write_file("Папка/вложенная/big.bin", &mut &big[..]).unwrap();
            fs.write_file("readme.txt", &mut &b"hi"[..]).unwrap();
            fs.close().unwrap();
        }
        let mut bigger = vol(96);
        format(&mut bigger, "a").unwrap();
        {
            let src = VaultFs::open(&mut small).unwrap();
            let dst = VaultFs::open(&mut bigger).unwrap();
            for (rel, _) in src.walk("").unwrap() {
                if let Some(d) = rel.strip_suffix('/') {
                    dst.mkdir_all(d).unwrap();
                } else {
                    src.with_reader(&rel, |r| dst.write_file(&rel, r)).unwrap();
                }
            }
            dst.close().unwrap();
            src.close().unwrap();
        }
        let fs = VaultFs::open(&mut bigger).unwrap();
        let mut out = Vec::new();
        fs.read_file("Папка/вложенная/big.bin", &mut out).unwrap();
        assert_eq!(out, big);
        assert!(fs.stats().unwrap().total_bytes > 90 * 1024 * 1024);
    }

    /// Замер форматирования большого тома: `cargo test -p pv-core --release -- --ignored bench_format --nocapture`.
    #[test]
    #[ignore]
    fn bench_format() {
        struct Counting(crate::FileBackend, std::cell::Cell<u64>, u64);
        impl BlockBackend for Counting {
            fn sector_size(&self) -> usize { self.0.sector_size() }
            fn sector_count(&self) -> u64 { self.0.sector_count() }
            fn read_sector(&self, i: u64, b: &mut [u8]) -> crate::Result<()> { self.1.set(self.1.get() + 1); self.0.read_sector(i, b) }
            fn write_sector(&mut self, i: u64, b: &[u8]) -> crate::Result<()> { self.2 += 1; self.0.write_sector(i, b) }
            fn write_sectors(&mut self, f: u64, b: &[u8]) -> crate::Result<()> { self.2 += (b.len() / 4096) as u64; self.0.write_sectors(f, b) }
            fn flush(&mut self) -> crate::Result<()> { self.0.flush() }
        }
        let gb: u64 = std::env::var("PV_BENCH_GB").ok().and_then(|s| s.parse().ok()).unwrap_or(8);
        let path = std::env::temp_dir().join("pv-bench-format.bin");
        let be = crate::FileBackend::create(&path, 4096, gb * 262_144).unwrap();
        let mut v = EncryptedVolume::new(Counting(be, Default::default(), 0), &[7u8; 64]).unwrap();
        let t = std::time::Instant::now();
        format(&mut v, "bench").unwrap();
        let b = v.backend();
        println!("format {gb} GiB: {:?}, sector reads {}, writes {} ({} MiB)", t.elapsed(), b.1.get(), b.2, b.2 * 4096 >> 20);
        drop(v);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn migrates_legacy_store() {
        let mut v = vol(16);
        let mut st = VaultStore::empty();
        st.put("a.txt".into(), b"one".to_vec());
        st.save(&mut v).unwrap();
        assert_eq!(detect_layout(&v), Layout::Legacy);
        assert_eq!(migrate_legacy(&mut v).unwrap(), 1);
        assert_eq!(detect_layout(&v), Layout::Fat);
        let fs = VaultFs::open(&mut v).unwrap();
        let mut out = Vec::new();
        fs.read_file("a.txt", &mut out).unwrap();
        assert_eq!(out, b"one");
    }
}
