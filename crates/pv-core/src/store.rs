//! MVP-хранилище файлов внутри тома.
//!
//! Простой каталог `имя → байты`, который сериализуется и пишется в том **целиком** (с
//! сектора 0). Для MVP этого достаточно; продовый random-access к большим данным придёт
//! вместе с монтированием WinSpd + NTFS (тогда этот слой не нужен — файлы живёт в настоящей
//! ФС поверх расшифрованного блочного устройства).
//!
//! Формат тела: `MAGIC(8) | u32 count | [ u16 name_len, name, u64 data_len, data ]*`.
//! На томе: `u64 body_len | body`, дополненный нулями до целого числа секторов, с сектора 0.

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::volume::{BlockBackend, EncryptedVolume};

const STORE_MAGIC: [u8; 8] = *b"PVSTORE1";

/// Каталог файлов тома (полностью в памяти во время открытой сессии).
#[derive(Default, Clone)]
pub struct VaultStore {
    files: BTreeMap<String, Vec<u8>>,
}

impl VaultStore {
    pub fn empty() -> Self {
        Self { files: BTreeMap::new() }
    }

    /// Список `(имя, размер)`, отсортированный по имени.
    pub fn list(&self) -> Vec<(String, u64)> {
        self.files.iter().map(|(k, v)| (k.clone(), v.len() as u64)).collect()
    }

    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.files.get(name).map(Vec::as_slice)
    }

    pub fn put(&mut self, name: String, data: Vec<u8>) {
        self.files.insert(name, data);
    }

    pub fn remove(&mut self, name: &str) -> bool {
        self.files.remove(name).is_some()
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    fn serialize(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&STORE_MAGIC);
        b.extend_from_slice(&(self.files.len() as u32).to_le_bytes());
        for (name, data) in &self.files {
            let nb = name.as_bytes();
            b.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            b.extend_from_slice(nb);
            b.extend_from_slice(&(data.len() as u64).to_le_bytes());
            b.extend_from_slice(data);
        }
        b
    }

    fn deserialize(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader { b: bytes, p: 0 };
        if r.take(8)? != STORE_MAGIC {
            return Err(Error::MalformedHeader("store magic"));
        }
        let count = r.u32()?;
        let mut files = BTreeMap::new();
        for _ in 0..count {
            let nlen = r.u16()? as usize;
            let name = core::str::from_utf8(r.take(nlen)?)
                .map_err(|_| Error::MalformedHeader("store name utf8"))?
                .to_owned();
            let dlen = r.u64()? as usize;
            let data = r.take(dlen)?.to_vec();
            files.insert(name, data);
        }
        Ok(Self { files })
    }

    /// Записать каталог в том (с сектора 0). Ошибка, если каталог не помещается.
    pub fn save<B: BlockBackend>(&self, vol: &mut EncryptedVolume<B>) -> Result<()> {
        let body = self.serialize();
        let ss = vol.sector_size();
        let total = 8usize
            .checked_add(body.len())
            .ok_or(Error::Invalid("store too large"))?;
        let needed = total.div_ceil(ss);
        let cap = (vol.sector_count() as usize).saturating_mul(ss);
        if total > cap {
            return Err(Error::Invalid("vault too small for content"));
        }

        let mut buf = Vec::with_capacity(needed * ss);
        buf.extend_from_slice(&(body.len() as u64).to_le_bytes());
        buf.extend_from_slice(&body);
        buf.resize(needed * ss, 0);

        for i in 0..needed {
            let s = i * ss;
            vol.write_plain_sector(i as u64, &buf[s..s + ss])?;
        }
        Ok(())
    }

    /// Прочитать каталог из тома. Требует, чтобы том был предварительно сохранён (`save`);
    /// на свежем (нулевом) томе вернёт ошибку формата.
    pub fn load<B: BlockBackend>(vol: &EncryptedVolume<B>) -> Result<Self> {
        let ss = vol.sector_size();
        let mut first = vec![0u8; ss];
        vol.read_plain_sector(0, &mut first)?;

        let body_len = u64::from_le_bytes(first[0..8].try_into().unwrap()) as usize;
        let total = 8usize.saturating_add(body_len);
        let cap = (vol.sector_count() as usize).saturating_mul(ss);
        if total > cap {
            return Err(Error::MalformedHeader("store length out of range"));
        }
        let needed = total.div_ceil(ss);

        let mut buf = Vec::with_capacity(needed * ss);
        buf.extend_from_slice(&first);
        let mut sector = vec![0u8; ss];
        for i in 1..needed {
            vol.read_plain_sector(i as u64, &mut sector)?;
            buf.extend_from_slice(&sector);
        }
        Self::deserialize(&buf[8..8 + body_len])
    }
}

/// Курсор чтения с проверкой границ.
struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or(Error::MalformedHeader("store overflow"))?;
        if end > self.b.len() {
            return Err(Error::MalformedHeader("store truncated"));
        }
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::InMemoryBackend;

    fn key(seed: u8) -> [u8; 64] {
        let mut k = [0u8; 64];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_mul(17).wrapping_add(3);
        }
        k
    }

    #[test]
    fn empty_store_roundtrip() {
        let mut vol = EncryptedVolume::new(InMemoryBackend::new(512, 64), &key(1)).unwrap();
        VaultStore::empty().save(&mut vol).unwrap();
        let loaded = VaultStore::load(&vol).unwrap();
        assert!(loaded.is_empty());
    }

    #[test]
    fn put_save_reload() {
        let mut vol = EncryptedVolume::new(InMemoryBackend::new(512, 64), &key(2)).unwrap();
        let mut store = VaultStore::empty();
        store.put("a.txt".into(), b"hello".to_vec());
        store.put("dir/b.bin".into(), vec![7u8; 1000]);
        store.save(&mut vol).unwrap();

        let loaded = VaultStore::load(&vol).unwrap();
        assert_eq!(loaded.get("a.txt"), Some(&b"hello"[..]));
        assert_eq!(loaded.get("dir/b.bin").unwrap().len(), 1000);
        let mut names: Vec<_> = loaded.list().into_iter().map(|(n, _)| n).collect();
        names.sort();
        assert_eq!(names, vec!["a.txt".to_string(), "dir/b.bin".to_string()]);
    }

    #[test]
    fn too_small_vault_errors() {
        let mut small = EncryptedVolume::new(InMemoryBackend::new(512, 2), &key(3)).unwrap();
        let mut store = VaultStore::empty();
        store.put("big".into(), vec![0u8; 5000]);
        assert!(store.save(&mut small).is_err());
    }

    #[test]
    fn load_on_fresh_volume_fails_cleanly() {
        // Свежий (нулевой) том без save → ошибка формата, не паника.
        let vol = EncryptedVolume::new(InMemoryBackend::new(512, 8), &key(4)).unwrap();
        assert!(VaultStore::load(&vol).is_err());
    }
}
