//! Заголовок тома: набор keyslot'ов + бинарная (де)сериализация.
//!
//! Заголовок хранится **отдельно** от payload (на SSD хоста). Он не содержит мастер-ключ в
//! открытом виде — только завёрнутый внутри keyslot'ов. Парсер обязан быть устойчив к
//! произвольному (в т.ч. подделанному) вводу: любые нарушения длины/формата → ошибка, а не
//! паника.

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kdf::KdfParams;
use crate::keyslot::{
    AadContext, KeySlot, MASTER_KEY_LEN, NONCE_LEN, SALT_LEN, SLOT_AEAD_ALGO, SLOT_KDF_ALGO,
    WRAPPED_LEN,
};
use crate::random::fill_random;

/// Сигнатура формата.
pub const MAGIC: [u8; 8] = *b"PANICVLT";
/// Версия бинарного формата заголовка.
pub const FORMAT_VERSION: u16 = 1;
/// Разумный потолок числа слотов (защита от DoS при разборе).
const MAX_SLOTS: u16 = 64;

/// Набор факторов для создания одного keyslot'а.
pub struct Credential {
    pub password: Vec<u8>,
    /// Опциональный второй фактор (keyfile/erase-key). `None` → слот только под пароль.
    pub keyfile: Option<Vec<u8>>,
}

impl Credential {
    pub fn password_only(password: impl Into<Vec<u8>>) -> Self {
        Self { password: password.into(), keyfile: None }
    }
    pub fn with_keyfile(password: impl Into<Vec<u8>>, keyfile: impl Into<Vec<u8>>) -> Self {
        Self { password: password.into(), keyfile: Some(keyfile.into()) }
    }
}

/// Заголовок тома.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Размер XTS-сектора (data unit) тома. Backend при открытии обязан совпадать.
    pub sector_size: u32,
    pub slots: Vec<KeySlot>,
}

impl Header {
    fn ctx() -> AadContext {
        AadContext { magic: MAGIC, format_version: FORMAT_VERSION }
    }

    /// Создать новый том: сгенерировать случайный мастер-ключ и запечатать его в keyslot
    /// под каждый набор факторов. Возвращает заголовок и сам мастер-ключ (обнуляемый).
    ///
    /// Мастер-ключ нужен вызывающему для инициализации XTS-слоя payload; хранить его на
    /// диске в открытом виде нельзя.
    pub fn create(
        credentials: &[Credential],
        kdf: KdfParams,
        sector_size: u32,
    ) -> Result<(Header, Zeroizing<Vec<u8>>)> {
        if credentials.is_empty() {
            return Err(Error::Invalid("need at least one credential"));
        }
        if credentials.len() > MAX_SLOTS as usize {
            return Err(Error::Invalid("too many credentials"));
        }
        if sector_size < 16 || sector_size % 16 != 0 {
            return Err(Error::Invalid("sector size must be a multiple of 16"));
        }

        let mut master_key = Zeroizing::new(vec![0u8; MASTER_KEY_LEN]);
        fill_random(&mut master_key)?;

        let ctx = Self::ctx();
        let mut slots = Vec::with_capacity(credentials.len());
        for c in credentials {
            slots.push(KeySlot::seal(
                &master_key,
                &c.password,
                c.keyfile.as_deref(),
                kdf,
                &ctx,
            )?);
        }
        Ok((Header { sector_size, slots }, master_key))
    }

    /// Запечатать **существующий** мастер-ключ под новый набор факторов.
    ///
    /// Используется при смене пароля: мастер-ключ тома не меняется (payload не нужно
    /// перешифровывать), меняется только его обёртка в keyslot'ах.
    pub fn reseal(
        master_key: &[u8],
        credentials: &[Credential],
        kdf: KdfParams,
        sector_size: u32,
    ) -> Result<Header> {
        if credentials.is_empty() {
            return Err(Error::Invalid("need at least one credential"));
        }
        if credentials.len() > MAX_SLOTS as usize {
            return Err(Error::Invalid("too many credentials"));
        }
        if master_key.len() != MASTER_KEY_LEN {
            return Err(Error::Invalid("master key must be 64 bytes"));
        }
        if sector_size < 16 || sector_size % 16 != 0 {
            return Err(Error::Invalid("sector size must be a multiple of 16"));
        }
        let ctx = Self::ctx();
        let mut slots = Vec::with_capacity(credentials.len());
        for c in credentials {
            slots.push(KeySlot::seal(master_key, &c.password, c.keyfile.as_deref(), kdf, &ctx)?);
        }
        Ok(Header { sector_size, slots })
    }

    /// Попытаться открыть том: перебрать слоты, вернуть мастер-ключ по первому успеху.
    pub fn open(&self, password: &[u8], keyfile: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
        let ctx = Self::ctx();
        for slot in &self.slots {
            if let Ok(mk) = slot.open(password, keyfile, &ctx) {
                return Ok(mk);
            }
        }
        Err(Error::InvalidCredentialsOrCorrupt)
    }

    /// Создать новый header с теми же данными тома (сектор, мастер-ключ), но новыми учётными
    /// данными. Используется для смены пароля без перешифровки всего payload.
    ///
    /// `master_key` — результат `Header::open()` на старом пароле.
    /// Возвращает байты нового header — их нужно сохранить поверх старого файла.
    pub fn rekey(
        &self,
        master_key: &Zeroizing<Vec<u8>>,
        new_credentials: &[Credential],
        new_kdf: KdfParams,
    ) -> Result<Vec<u8>> {
        if new_credentials.is_empty() {
            return Err(Error::Invalid("need at least one credential"));
        }
        if new_credentials.len() > 64 {
            return Err(Error::Invalid("too many credentials"));
        }
        let ctx = Self::ctx();
        let mut slots = Vec::with_capacity(new_credentials.len());
        for c in new_credentials {
            slots.push(KeySlot::seal(
                master_key,
                &c.password,
                c.keyfile.as_deref(),
                new_kdf,
                &ctx,
            )?);
        }
        let new_header = Header { sector_size: self.sector_size, slots };
        Ok(new_header.encode())
    }


    /// Сериализовать заголовок в байты (см. формат в DESIGN.md §5).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend_from_slice(&MAGIC);
        w.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        w.extend_from_slice(&self.sector_size.to_le_bytes());
        w.extend_from_slice(&(self.slots.len() as u16).to_le_bytes());
        for s in &self.slots {
            w.push(SLOT_KDF_ALGO);
            w.extend_from_slice(&s.kdf.m_cost_kib.to_le_bytes());
            w.extend_from_slice(&s.kdf.t_cost.to_le_bytes());
            w.extend_from_slice(&s.kdf.p_cost.to_le_bytes());
            w.push(s.requires_keyfile as u8);
            w.push(SLOT_AEAD_ALGO);
            w.extend_from_slice(&s.salt);
            w.extend_from_slice(&s.nonce);
            w.extend_from_slice(&(s.wrapped.len() as u16).to_le_bytes());
            w.extend_from_slice(&s.wrapped);
        }
        w
    }

    /// Разобрать заголовок из байт. Устойчив к подделке/обрезке — только ошибки.
    pub fn decode(bytes: &[u8]) -> Result<Header> {
        let mut r = Reader::new(bytes);

        if r.take(8)? != MAGIC {
            return Err(Error::MalformedHeader("bad magic"));
        }
        let version = r.u16()?;
        if version != FORMAT_VERSION {
            return Err(Error::Unsupported("header format version"));
        }
        let sector_size = r.u32()?;
        if sector_size < 16 || sector_size % 16 != 0 {
            return Err(Error::MalformedHeader("sector size"));
        }
        let slot_count = r.u16()?;
        if slot_count == 0 || slot_count > MAX_SLOTS {
            return Err(Error::MalformedHeader("slot count out of range"));
        }

        let mut slots = Vec::with_capacity(slot_count as usize);
        for _ in 0..slot_count {
            let kdf_algo = r.u8()?;
            if kdf_algo != SLOT_KDF_ALGO {
                return Err(Error::Unsupported("kdf algorithm"));
            }
            let kdf = KdfParams { m_cost_kib: r.u32()?, t_cost: r.u32()?, p_cost: r.u32()? };
            let requires_keyfile = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::MalformedHeader("requires_keyfile flag")),
            };
            let aead_algo = r.u8()?;
            if aead_algo != SLOT_AEAD_ALGO {
                return Err(Error::Unsupported("aead algorithm"));
            }
            let mut salt = [0u8; SALT_LEN];
            salt.copy_from_slice(r.take(SALT_LEN)?);
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(r.take(NONCE_LEN)?);
            let wrapped_len = r.u16()? as usize;
            if wrapped_len != WRAPPED_LEN {
                return Err(Error::MalformedHeader("wrapped length"));
            }
            let wrapped = r.take(wrapped_len)?.to_vec();

            slots.push(KeySlot { kdf, requires_keyfile, salt, nonce, wrapped });
        }

        if !r.is_empty() {
            return Err(Error::MalformedHeader("trailing bytes"));
        }
        Ok(Header { sector_size, slots })
    }
}

/// Курсор чтения с проверкой границ — ни одно поле не читается без bounds-check.
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::MalformedHeader("length overflow"))?;
        if end > self.b.len() {
            return Err(Error::MalformedHeader("truncated"));
        }
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn is_empty(&self) -> bool {
        self.pos == self.b.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_open_roundtrip() {
        let creds = [Credential::password_only("hunter2")];
        let (header, mk) = Header::create(&creds, KdfParams::fast_for_tests(), 512).unwrap();
        let opened = header.open(b"hunter2", None).unwrap();
        assert_eq!(&opened[..], &mk[..]);
    }

    #[test]
    fn two_slots_same_master_key() {
        let creds = [
            Credential::password_only("primary"),
            Credential::with_keyfile("backup", b"token-bytes".to_vec()),
        ];
        let (header, mk) = Header::create(&creds, KdfParams::fast_for_tests(), 512).unwrap();

        // оба набора факторов открывают один и тот же мастер-ключ
        assert_eq!(&header.open(b"primary", None).unwrap()[..], &mk[..]);
        assert_eq!(&header.open(b"backup", Some(b"token-bytes")).unwrap()[..], &mk[..]);
        // неверные факторы — отказ
        assert!(header.open(b"nope", None).is_err());
        assert!(header.open(b"backup", None).is_err());
    }

    #[test]
    fn encode_decode_roundtrip_then_open() {
        let creds = [
            Credential::password_only("p1"),
            Credential::with_keyfile("p2", b"kf".to_vec()),
        ];
        let (header, mk) = Header::create(&creds, KdfParams::fast_for_tests(), 512).unwrap();

        let bytes = header.encode();
        let restored = Header::decode(&bytes).unwrap();
        assert_eq!(header, restored);

        // открытие переживает сериализацию
        assert_eq!(&restored.open(b"p1", None).unwrap()[..], &mk[..]);
        assert_eq!(&restored.open(b"p2", Some(b"kf")).unwrap()[..], &mk[..]);
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(Header::decode(&[]).is_err());
        assert!(Header::decode(b"not-a-header-at-all").is_err());
        // корректный заголовок с обрезанным хвостом
        let creds = [Credential::password_only("x")];
        let (header, _) = Header::create(&creds, KdfParams::fast_for_tests(), 512).unwrap();
        let bytes = header.encode();
        assert!(Header::decode(&bytes[..bytes.len() - 1]).is_err());
        // лишний байт в конце
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(Header::decode(&extra).is_err());
    }

    #[test]
    fn decode_rejects_bad_wrapped_len() {
        let creds = [Credential::password_only("x")];
        let (header, _) = Header::create(&creds, KdfParams::fast_for_tests(), 512).unwrap();
        let mut bytes = header.encode();
        // последние 2 байта длины wrapped идут прямо перед 80-байтным блоком в конце
        let wl_pos = bytes.len() - WRAPPED_LEN - 2;
        bytes[wl_pos] = 0xFF;
        bytes[wl_pos + 1] = 0xFF;
        assert!(matches!(Header::decode(&bytes), Err(Error::MalformedHeader(_))));
    }
}
