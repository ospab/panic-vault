use std::io::{self, Read, Seek, SeekFrom, Write};
use crate::volume::{BlockBackend, EncryptedVolume};

/// Адаптер, превращающий EncryptedVolume в стандартный std::io::Read + Write + Seek.
/// Необходим для работы библиотеки fatfs внутри нашего криптоконтейнера.
pub struct OwnedFatIo<B: BlockBackend> {
    volume: EncryptedVolume<B>,
    pos: u64,
}

impl<B: BlockBackend> OwnedFatIo<B> {
    pub fn new(volume: EncryptedVolume<B>) -> Self {
        Self { volume, pos: 0 }
    }
    
    pub fn into_inner(self) -> EncryptedVolume<B> {
        self.volume
    }
}

impl<B: BlockBackend> Read for OwnedFatIo<B> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let total = self.volume.total_bytes();
        if self.pos >= total {
            return Ok(0);
        }
        let max_read = (total - self.pos).min(buf.len() as u64) as usize;
        self.volume
            .read_bytes(self.pos, &mut buf[..max_read])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        self.pos += max_read as u64;
        Ok(max_read)
    }
}

impl<B: BlockBackend> Write for OwnedFatIo<B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let total = self.volume.total_bytes();
        if self.pos >= total {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "End of volume"));
        }
        let max_write = (total - self.pos).min(buf.len() as u64) as usize;
        self.volume
            .write_bytes(self.pos, &buf[..max_write])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        self.pos += max_write as u64;
        Ok(max_write)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.volume.flush().map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }
}

impl<B: BlockBackend> Seek for OwnedFatIo<B> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_pos = match pos {
            SeekFrom::Start(p) => p as i64,
            SeekFrom::End(p) => self.volume.total_bytes() as i64 + p,
            SeekFrom::Current(p) => self.pos as i64 + p,
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid seek to a negative position",
            ));
        }
        self.pos = new_pos as u64;
        Ok(self.pos)
    }
}

pub struct FatIo<'a, B: BlockBackend> {
    volume: &'a mut EncryptedVolume<B>,
    pos: u64,
}

impl<'a, B: BlockBackend> FatIo<'a, B> {
    pub fn new(volume: &'a mut EncryptedVolume<B>) -> Self {
        Self { volume, pos: 0 }
    }
}

impl<'a, B: BlockBackend> Read for FatIo<'a, B> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let total = self.volume.total_bytes();
        if self.pos >= total {
            return Ok(0);
        }
        let max_read = (total - self.pos).min(buf.len() as u64) as usize;
        self.volume
            .read_bytes(self.pos, &mut buf[..max_read])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        self.pos += max_read as u64;
        Ok(max_read)
    }
}

impl<'a, B: BlockBackend> Write for FatIo<'a, B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let total = self.volume.total_bytes();
        if self.pos >= total {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "End of volume"));
        }
        let max_write = (total - self.pos).min(buf.len() as u64) as usize;
        self.volume
            .write_bytes(self.pos, &buf[..max_write])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        self.pos += max_write as u64;
        Ok(max_write)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.volume.flush().map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
    }
}

impl<'a, B: BlockBackend> Seek for FatIo<'a, B> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_pos = match pos {
            SeekFrom::Start(p) => p as i64,
            SeekFrom::End(p) => self.volume.total_bytes() as i64 + p,
            SeekFrom::Current(p) => self.pos as i64 + p,
        };
        if new_pos < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid seek to a negative position",
            ));
        }
        self.pos = new_pos as u64;
        Ok(self.pos)
    }
}

/// Форматирует расшифрованный том как FAT32.
pub fn format_fat32<B: BlockBackend>(volume: &mut EncryptedVolume<B>) -> io::Result<()> {
    let mut io = FatIo::new(volume);
    let options = fatfs::FormatVolumeOptions::new().fat_type(fatfs::FatType::Fat32);
    fatfs::format_volume(&mut io, options)
}
