//! Абстракция блочного устройства payload и «расшифрованный вид» тома.
//!
//! [`BlockBackend`] — сырое блочное устройство: в проде это `\\.\PhysicalDriveX`, в тестах —
//! in-memory. [`EncryptedVolume`] даёт поверх него **плейнтекст-секторное** I/O: чтение
//! расшифровывает, запись шифрует (XTS). Именно этот слой слой монтирования (WinSpd) будет
//! отдавать наружу как виртуальный диск, поверх которого Windows поставит NTFS.

use crate::error::{Error, Result};
use crate::xts::PayloadCipher;

/// Сырое блочное устройство фиксированного размера сектора.
pub trait BlockBackend {
    fn sector_size(&self) -> usize;
    fn sector_count(&self) -> u64;
    /// Прочитать сектор `index` в `buf` (длина `buf` == размеру сектора).
    fn read_sector(&self, index: u64, buf: &mut [u8]) -> Result<()>;
    /// Записать сектор `index` из `buf` (длина `buf` == размеру сектора).
    fn write_sector(&mut self, index: u64, buf: &[u8]) -> Result<()>;
    /// Записать подряд несколько секторов, начиная с `first` (длина `buf` кратна сектору).
    /// Файловый и «сырой» backend'ы делают это одной операцией — на флешке с write-through
    /// это в десятки раз быстрее, чем по сектору.
    fn write_sectors(&mut self, first: u64, buf: &[u8]) -> Result<()> {
        let ss = self.sector_size();
        if buf.len() % ss != 0 {
            return Err(Error::Invalid("buffer must be a multiple of sector size"));
        }
        for (i, chunk) in buf.chunks(ss).enumerate() {
            self.write_sector(first + i as u64, chunk)?;
        }
        Ok(())
    }
    /// Сбросить незаписанные данные на носитель. Вызывается по NBD FLUSH/FUA, чтобы журнал
    /// вышестоящей ФС (NTFS) был долговечен и переживал крах/панику. По умолчанию — no-op.
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// In-memory backend для тестов и разработки (не персистентный).
pub struct InMemoryBackend {
    sector_size: usize,
    data: Vec<u8>,
}

impl InMemoryBackend {
    pub fn new(sector_size: usize, sector_count: u64) -> Self {
        Self { sector_size, data: vec![0u8; sector_size * sector_count as usize] }
    }

    /// Сырой доступ к «диску» — для тестов (проверить, что на диске шифртекст, не плейнтекст).
    pub fn raw(&self) -> &[u8] {
        &self.data
    }

    fn range(&self, index: u64) -> Result<core::ops::Range<usize>> {
        let start = (index as usize)
            .checked_mul(self.sector_size)
            .ok_or(Error::Invalid("sector index overflow"))?;
        let end = start
            .checked_add(self.sector_size)
            .ok_or(Error::Invalid("sector index overflow"))?;
        if end > self.data.len() {
            return Err(Error::Invalid("sector index out of range"));
        }
        Ok(start..end)
    }
}

impl BlockBackend for InMemoryBackend {
    fn sector_size(&self) -> usize {
        self.sector_size
    }
    fn sector_count(&self) -> u64 {
        (self.data.len() / self.sector_size) as u64
    }
    fn read_sector(&self, index: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() != self.sector_size {
            return Err(Error::Invalid("buffer must equal sector size"));
        }
        let r = self.range(index)?;
        buf.copy_from_slice(&self.data[r]);
        Ok(())
    }
    fn write_sector(&mut self, index: u64, buf: &[u8]) -> Result<()> {
        if buf.len() != self.sector_size {
            return Err(Error::Invalid("buffer must equal sector size"));
        }
        let r = self.range(index)?;
        self.data[r].copy_from_slice(buf);
        Ok(())
    }
}

/// Расшифрованный вид тома: плейнтекст-секторное I/O поверх зашифрованного backend'а.
pub struct EncryptedVolume<B: BlockBackend> {
    backend: B,
    cipher: PayloadCipher,
}

impl<B: BlockBackend> EncryptedVolume<B> {
    /// Собрать том над backend'ом с данным мастер-ключом (64 байта).
    pub fn new(backend: B, master_key: &[u8]) -> Result<Self> {
        let cipher = PayloadCipher::new(master_key, backend.sector_size())?;
        Ok(Self { backend, cipher })
    }

    pub fn sector_size(&self) -> usize {
        self.cipher.sector_size()
    }
    pub fn sector_count(&self) -> u64 {
        self.backend.sector_count()
    }

    /// Прочитать сектор и расшифровать в `out`.
    pub fn read_plain_sector(&self, index: u64, out: &mut [u8]) -> Result<()> {
        if out.len() != self.sector_size() {
            return Err(Error::Invalid("buffer must equal sector size"));
        }
        self.backend.read_sector(index, out)?;
        self.cipher.decrypt_sector(index, out)?;
        Ok(())
    }

    /// Зашифровать `data` и записать в сектор. Плейнтекст не покидает временный буфер.
    pub fn write_plain_sector(&mut self, index: u64, data: &[u8]) -> Result<()> {
        let ss = self.sector_size();
        if data.len() != ss {
            return Err(Error::Invalid("buffer must equal sector size"));
        }
        let mut tmp = vec![0u8; ss];
        tmp.copy_from_slice(data);
        self.cipher.encrypt_sector(index, &mut tmp)?;
        self.backend.write_sector(index, &tmp)?;
        Ok(())
    }

    /// Зашифровать и записать подряд идущие секторы `[first, first + data.len()/ss)` одной
    /// операцией backend'а.
    pub fn write_plain_sectors(&mut self, first: u64, data: &[u8]) -> Result<()> {
        let ss = self.sector_size();
        if data.len() % ss != 0 {
            return Err(Error::Invalid("buffer must be a multiple of sector size"));
        }
        let mut tmp = data.to_vec();
        for (i, chunk) in tmp.chunks_mut(ss).enumerate() {
            self.cipher.encrypt_sector(first + i as u64, chunk)?;
        }
        self.backend.write_sectors(first, &tmp)
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }
    /// Сбросить backend на носитель (долговечность записей).
    pub fn flush(&mut self) -> Result<()> {
        self.backend.flush()
    }

    /// Полный размер тома в байтах (для блочного/NBD-доступа).
    pub fn total_bytes(&self) -> u64 {
        self.sector_count() * self.sector_size() as u64
    }

    /// Прочитать произвольный байтовый диапазон `[offset, offset+buf.len())`.
    ///
    /// Блочный слой (NBD/WNBD → NTFS) обращается к тому произвольными диапазонами; здесь мы
    /// раскладываем их на XTS-секторы. Чтение — по секторам, вырезаем нужные подотрезки.
    pub fn read_bytes(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let ss = self.sector_size() as u64;
        let mut sector = vec![0u8; ss as usize];
        let (mut pos, mut done) = (offset, 0usize);
        while done < buf.len() {
            let idx = pos / ss;
            let within = (pos % ss) as usize;
            self.read_plain_sector(idx, &mut sector)?;
            let n = core::cmp::min(buf.len() - done, ss as usize - within);
            buf[done..done + n].copy_from_slice(&sector[within..within + n]);
            done += n;
            pos += n as u64;
        }
        Ok(())
    }

    /// Записать произвольный байтовый диапазон. Частичные секторы — read-modify-write.
    pub fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        let ss = self.sector_size() as u64;
        let mut sector = vec![0u8; ss as usize];
        let (mut pos, mut done) = (offset, 0usize);
        while done < data.len() {
            let idx = pos / ss;
            let within = (pos % ss) as usize;
            let n = core::cmp::min(data.len() - done, ss as usize - within);
            if within == 0 && n == ss as usize {
                sector.copy_from_slice(&data[done..done + n]); // целый сектор — пишем напрямую
            } else {
                self.read_plain_sector(idx, &mut sector)?; // частичный — RMW
                sector[within..within + n].copy_from_slice(&data[done..done + n]);
            }
            self.write_plain_sector(idx, &sector)?;
            done += n;
            pos += n as u64;
        }
        Ok(())
    }
    pub fn into_backend(self) -> B {
        self.backend
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SS: usize = 512;

    fn key(seed: u8) -> [u8; 64] {
        let mut k = [0u8; 64];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_mul(29).wrapping_add(5);
        }
        k
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 13 + 1) as u8).collect()
    }

    #[test]
    fn byte_range_roundtrip_unaligned() {
        let mut vol = EncryptedVolume::new(InMemoryBackend::new(SS, 32), &key(7)).unwrap();
        assert_eq!(vol.total_bytes(), (SS * 32) as u64);

        // Неровный диапазон, пересекающий границы секторов.
        let data = pattern(1500);
        vol.write_bytes(300, &data).unwrap();
        let mut out = vec![0u8; 1500];
        vol.read_bytes(300, &mut out).unwrap();
        assert_eq!(out, data);

        // Частичная перезапись внутри (RMW) не портит соседние байты.
        vol.write_bytes(800, &[0xAB; 40]).unwrap();
        let mut out2 = vec![0u8; 1500];
        vol.read_bytes(300, &mut out2).unwrap();
        assert_eq!(&out2[..500], &data[..500]);
        assert_eq!(&out2[500..540], &[0xAB; 40][..]); // 800 - 300 = 500
        assert_eq!(&out2[540..], &data[540..]);
    }

    #[test]
    fn write_then_read_roundtrip() {
        let mut vol = EncryptedVolume::new(InMemoryBackend::new(SS, 16), &key(1)).unwrap();
        let plain = pattern(SS);
        vol.write_plain_sector(3, &plain).unwrap();
        let mut out = vec![0u8; SS];
        vol.read_plain_sector(3, &mut out).unwrap();
        assert_eq!(out, plain);
    }

    #[test]
    fn disk_holds_ciphertext_not_plaintext() {
        let mut vol = EncryptedVolume::new(InMemoryBackend::new(SS, 16), &key(2)).unwrap();
        let plain = pattern(SS);
        vol.write_plain_sector(0, &plain).unwrap();
        let on_disk = &vol.backend().raw()[0..SS];
        assert_ne!(on_disk, &plain[..], "на диске обязан лежать шифртекст");
    }

    #[test]
    fn identical_plaintext_differs_on_disk_per_sector() {
        let mut vol = EncryptedVolume::new(InMemoryBackend::new(SS, 16), &key(3)).unwrap();
        let plain = pattern(SS);
        vol.write_plain_sector(0, &plain).unwrap();
        vol.write_plain_sector(1, &plain).unwrap();
        let raw = vol.backend().raw();
        assert_ne!(&raw[0..SS], &raw[SS..2 * SS], "tweak должен разводить одинаковые секторы");
    }

    #[test]
    fn wrong_master_key_cannot_read() {
        let mut vol = EncryptedVolume::new(InMemoryBackend::new(SS, 16), &key(4)).unwrap();
        let plain = pattern(SS);
        vol.write_plain_sector(5, &plain).unwrap();

        // тот же backend, другой мастер-ключ
        let backend = vol.into_backend();
        let other = EncryptedVolume::new(backend, &key(200)).unwrap();
        let mut out = vec![0u8; SS];
        other.read_plain_sector(5, &mut out).unwrap();
        assert_ne!(out, plain, "чужой ключ не должен восстанавливать данные");
    }
}
