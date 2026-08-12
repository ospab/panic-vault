//! XTS-AES-256 — посекторное шифрование payload.
//!
//! XTS — стандарт секторного/полнодискового шифрования (IEEE 1619; BitLocker/VeraCrypt/
//! LUKS): length-preserving, tweak = номер сектора, произвольный доступ, рваная запись
//! портит один сектор. Мастер-ключ (64 байта) = два 256-битных ключа AES: первый шифрует
//! данные, второй — tweak.
//!
//! Конформность к IEEE 1619 обеспечивает крейт `xts-mode` (его апстрим-тесты гоняют
//! официальные векторы). Здесь мы проверяем свойства корректности поверх нашей обёртки
//! (round-trip, зависимость от позиции сектора, согласованность sector/area). Байт-точный
//! KAT против IEEE-1619 — отдельный TODO: нужны **сверенные** векторы, выдумывать байты
//! эталона мы не будем.

use aes::cipher::KeyInit;
use aes::Aes256;
use xts_mode::{get_tweak_default, Xts128};

use crate::error::{Error, Result};
use crate::keyslot::MASTER_KEY_LEN;

/// Размер сектора по умолчанию (совпадает с типичным кластером NTFS сверху).
pub const DEFAULT_SECTOR_SIZE: usize = 4096;

/// XTS-AES-256 шифратор payload. При drop ключевые расписания AES обнуляются
/// (feature `zeroize` крейта `aes`).
pub struct PayloadCipher {
    xts: Xts128<Aes256>,
    sector_size: usize,
}

impl PayloadCipher {
    /// `master_key` — 64 байта (data-ключ ‖ tweak-ключ). `sector_size` — кратен 16.
    pub fn new(master_key: &[u8], sector_size: usize) -> Result<Self> {
        if master_key.len() != MASTER_KEY_LEN {
            return Err(Error::Invalid("master key must be 64 bytes"));
        }
        if sector_size < 16 || sector_size % 16 != 0 {
            return Err(Error::Invalid("sector size must be a multiple of 16"));
        }
        let c1 = Aes256::new_from_slice(&master_key[..32])
            .map_err(|_| Error::Invalid("bad AES data key"))?;
        let c2 = Aes256::new_from_slice(&master_key[32..])
            .map_err(|_| Error::Invalid("bad AES tweak key"))?;
        Ok(Self { xts: Xts128::new(c1, c2), sector_size })
    }

    pub fn sector_size(&self) -> usize {
        self.sector_size
    }

    /// Зашифровать один сектор на месте. `sector_index` — абсолютный номер (входит в tweak).
    pub fn encrypt_sector(&self, sector_index: u64, buf: &mut [u8]) -> Result<()> {
        self.check_sector(buf.len())?;
        self.xts.encrypt_sector(buf, get_tweak_default(sector_index as u128));
        Ok(())
    }

    /// Расшифровать один сектор на месте.
    pub fn decrypt_sector(&self, sector_index: u64, buf: &mut [u8]) -> Result<()> {
        self.check_sector(buf.len())?;
        self.xts.decrypt_sector(buf, get_tweak_default(sector_index as u128));
        Ok(())
    }

    /// Зашифровать непрерывную область из целого числа секторов на месте.
    pub fn encrypt_area(&self, first_sector_index: u64, buf: &mut [u8]) -> Result<()> {
        self.check_area(buf.len())?;
        self.xts
            .encrypt_area(buf, self.sector_size, first_sector_index as u128, get_tweak_default);
        Ok(())
    }

    /// Расшифровать непрерывную область из целого числа секторов на месте.
    pub fn decrypt_area(&self, first_sector_index: u64, buf: &mut [u8]) -> Result<()> {
        self.check_area(buf.len())?;
        self.xts
            .decrypt_area(buf, self.sector_size, first_sector_index as u128, get_tweak_default);
        Ok(())
    }

    fn check_sector(&self, n: usize) -> Result<()> {
        if n != self.sector_size {
            return Err(Error::Invalid("buffer must equal sector size"));
        }
        Ok(())
    }

    fn check_area(&self, n: usize) -> Result<()> {
        if n == 0 || n % self.sector_size != 0 {
            return Err(Error::Invalid("buffer must be a whole number of sectors"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> [u8; MASTER_KEY_LEN] {
        let mut k = [0u8; MASTER_KEY_LEN];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_mul(31).wrapping_add(7);
        }
        k
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + 3) as u8).collect()
    }

    #[test]
    fn roundtrip_single_sector() {
        let c = PayloadCipher::new(&key(1), 512).unwrap();
        let plain = pattern(512);
        let mut buf = plain.clone();
        c.encrypt_sector(42, &mut buf).unwrap();
        assert_ne!(buf, plain, "шифртекст обязан отличаться от плейнтекста");
        c.decrypt_sector(42, &mut buf).unwrap();
        assert_eq!(buf, plain);
    }

    #[test]
    fn roundtrip_area_multi_sector() {
        let c = PayloadCipher::new(&key(2), 512).unwrap();
        let plain = pattern(512 * 8);
        let mut buf = plain.clone();
        c.encrypt_area(100, &mut buf).unwrap();
        assert_ne!(buf, plain);
        c.decrypt_area(100, &mut buf).unwrap();
        assert_eq!(buf, plain);
    }

    #[test]
    fn tweak_makes_position_matter() {
        // Одинаковый плейнтекст в разных секторах → разный шифртекст (работает tweak).
        let c = PayloadCipher::new(&key(3), 512).unwrap();
        let plain = pattern(512);
        let mut a = plain.clone();
        let mut b = plain.clone();
        c.encrypt_sector(0, &mut a).unwrap();
        c.encrypt_sector(1, &mut b).unwrap();
        assert_ne!(a, b, "разные секторы должны давать разный шифртекст");
    }

    #[test]
    fn area_matches_per_sector() {
        // encrypt_area обязан совпадать с посекторным encrypt_sector при том же first_index.
        let c = PayloadCipher::new(&key(4), 512).unwrap();
        let plain = pattern(512 * 4);
        let first = 77u64;

        let mut via_area = plain.clone();
        c.encrypt_area(first, &mut via_area).unwrap();

        let mut via_sectors = plain.clone();
        for i in 0..4u64 {
            let s = (i as usize) * 512;
            c.encrypt_sector(first + i, &mut via_sectors[s..s + 512]).unwrap();
        }
        assert_eq!(via_area, via_sectors);
    }

    #[test]
    fn wrong_key_does_not_recover() {
        let enc = PayloadCipher::new(&key(5), 512).unwrap();
        let dec = PayloadCipher::new(&key(6), 512).unwrap();
        let plain = pattern(512);
        let mut buf = plain.clone();
        enc.encrypt_sector(9, &mut buf).unwrap();
        dec.decrypt_sector(9, &mut buf).unwrap();
        assert_ne!(buf, plain, "чужой ключ не должен восстанавливать плейнтекст");
    }

    #[test]
    fn rejects_bad_sizes() {
        assert!(PayloadCipher::new(&[0u8; 32], 512).is_err()); // короткий ключ
        assert!(PayloadCipher::new(&key(7), 500).is_err()); // сектор не кратен 16
        let c = PayloadCipher::new(&key(8), 512).unwrap();
        assert!(c.encrypt_sector(0, &mut [0u8; 500]).is_err()); // не тот размер буфера
        assert!(c.encrypt_area(0, &mut [0u8; 768]).is_err()); // не целое число секторов
    }
}
