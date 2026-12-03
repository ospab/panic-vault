//! Файловый backend: контейнер `vault.bin` как обычный файл на любой ФС.
//!
//! Позволяет размещать payload не только как «сырое» устройство, но и файлом — на внутреннем
//! диске **или** на USB-носителе. Выбор расположения делает приложение; ядру всё равно.
//! Реализация портируемая (`std::fs` + позиционный I/O на `&self`), без `unsafe`.
//!
//! ВНИМАНИЕ (модель угроз): файловый контейнер удобнее, но слабее «сырого» устройства — он
//! живёт в ФС хоста (теневые копии, журнал ФС, дефрагментация, temp) и очевиднее как
//! шифроконтейнер. Главное: **заголовок и `vault.bin` должны лежать на РАЗНЫХ носителях**,
//! иначе теряется весь смысл разделения (см. DESIGN.md §1.1). Размещение на внутреннем диске
//! допустимо, но это осознанный даунгрейд.

use std::fs::{File, OpenOptions};
use std::path::Path;

use crate::error::{Error, Result};
use crate::volume::BlockBackend;

/// Backend поверх файла-контейнера фиксированного размера сектора.
pub struct FileBackend {
    file: File,
    sector_size: usize,
    sector_count: u64,
}

impl FileBackend {
    /// Создать новый контейнер размера `sector_size * sector_count` байт.
    pub fn create(path: impl AsRef<Path>, sector_size: usize, sector_count: u64) -> Result<Self> {
        check_sector_size(sector_size)?;
        let file =
            OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path)?;
        let len = (sector_size as u64)
            .checked_mul(sector_count)
            .ok_or(Error::Invalid("container size overflow"))?;
        file.set_len(len)?;
        Ok(Self { file, sector_size, sector_count })
    }

    /// Открыть существующий контейнер. Размер файла обязан быть кратен `sector_size`.
    pub fn open(path: impl AsRef<Path>, sector_size: usize) -> Result<Self> {
        check_sector_size(sector_size)?;
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let len = file.metadata()?.len();
        if len % sector_size as u64 != 0 {
            return Err(Error::Invalid("container size is not a multiple of sector size"));
        }
        Ok(Self { file, sector_size, sector_count: len / sector_size as u64 })
    }

    /// Открыть контейнер с WRITE_THROUGH — каждая запись сразу идёт на носитель.
    /// Для монтирования через NBD/WNBD: долговечность (журнал NTFS переживает крах/панику) и
    /// снятие риска дедлока из-за двойного кэша Windows (наш кэш + кэш WNBD-диска).
    pub fn open_synced(path: impl AsRef<Path>, sector_size: usize) -> Result<Self> {
        check_sector_size(sector_size)?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
            opts.custom_flags(FILE_FLAG_WRITE_THROUGH);
        }
        let file = opts.open(path)?;
        let len = file.metadata()?.len();
        if len % sector_size as u64 != 0 {
            return Err(Error::Invalid("container size is not a multiple of sector size"));
        }
        Ok(Self { file, sector_size, sector_count: len / sector_size as u64 })
    }

    /// Увеличить контейнер до `new_sector_count` секторов (только рост, не усечение).
    pub fn grow_to(&mut self, new_sector_count: u64) -> Result<()> {
        if new_sector_count < self.sector_count {
            return Err(Error::Invalid("cannot shrink container"));
        }
        let new_len = (self.sector_size as u64)
            .checked_mul(new_sector_count)
            .ok_or(Error::Invalid("container size overflow"))?;
        self.file.set_len(new_len)?;
        self.sector_count = new_sector_count;
        Ok(())
    }

    fn offset(&self, index: u64) -> Result<u64> {
        if index >= self.sector_count {
            return Err(Error::Invalid("sector index out of range"));
        }
        index.checked_mul(self.sector_size as u64).ok_or(Error::Invalid("sector offset overflow"))
    }
}

impl BlockBackend for FileBackend {
    fn sector_size(&self) -> usize {
        self.sector_size
    }
    fn sector_count(&self) -> u64 {
        self.sector_count
    }
    fn read_sector(&self, index: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() != self.sector_size {
            return Err(Error::Invalid("buffer must equal sector size"));
        }
        let off = self.offset(index)?;
        read_exact_at(&self.file, buf, off)
    }
    fn write_sector(&mut self, index: u64, buf: &[u8]) -> Result<()> {
        if buf.len() != self.sector_size {
            return Err(Error::Invalid("buffer must equal sector size"));
        }
        let off = self.offset(index)?;
        write_all_at(&self.file, buf, off)
    }
    fn write_sectors(&mut self, first: u64, buf: &[u8]) -> Result<()> {
        let n = (buf.len() / self.sector_size) as u64;
        if buf.len() % self.sector_size != 0 || first.checked_add(n).map_or(true, |e| e > self.sector_count) {
            return Err(Error::Invalid("sector range out of bounds"));
        }
        write_all_at(&self.file, buf, self.offset(first)?)
    }
    fn flush(&mut self) -> Result<()> {
        self.file.sync_all().map_err(Error::Io)
    }
}

fn check_sector_size(ss: usize) -> Result<()> {
    if ss < 16 || ss % 16 != 0 {
        return Err(Error::Invalid("sector size must be a multiple of 16"));
    }
    Ok(())
}

// --- Позиционный I/O с `&self` (курсор файла не трогаем) ---

#[cfg(windows)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected eof",
                )))
            }
            Ok(n) => {
                let tmp = buf;
                buf = &mut tmp[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_write(buf, offset) {
            Ok(0) => {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write returned zero",
                )))
            }
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset).map_err(Error::Io)
}

#[cfg(unix)]
fn write_all_at(file: &File, buf: &[u8], offset: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset).map_err(Error::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::Credential;
    use crate::kdf::KdfParams;
    use crate::vault::{create_volume, open_volume};

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("pv_filebackend_{}_{}.bin", std::process::id(), tag));
        p
    }

    #[test]
    fn full_stack_roundtrip_across_reopen() {
        let path = temp_path("rt");
        let _ = std::fs::remove_file(&path);
        let ss = 512usize;

        // Создать vault.bin и записать сектор.
        let creds = [Credential::password_only("pw")];
        let backend = FileBackend::create(&path, ss, 32).unwrap();
        let (header_bytes, mut vol) =
            create_volume(&creds, KdfParams::fast_for_tests(), backend).unwrap();
        let plain: Vec<u8> = (0..ss).map(|i| (i * 3 + 1) as u8).collect();
        vol.write_plain_sector(7, &plain).unwrap();
        drop(vol); // закрыли файл: заголовок «на SSD», vault.bin «на диске/USB»

        // Заново открыть из файла по сохранённому заголовку.
        let backend = FileBackend::open(&path, ss).unwrap();
        let vol2 = open_volume(&header_bytes, b"pw", None, backend).unwrap();
        let mut out = vec![0u8; ss];
        vol2.read_plain_sector(7, &mut out).unwrap();
        assert_eq!(out, plain, "данные обязаны пережить закрытие файла");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn open_rejects_size_not_multiple_of_sector() {
        let path = temp_path("badsize");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, vec![0u8; 513]).unwrap();
        assert!(FileBackend::open(&path, 512).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
