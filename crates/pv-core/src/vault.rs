//! Высокоуровневый флоу тома: связывает заголовок (на SSD) и payload-устройство (на USB).
//!
//! - [`create_volume`] — новый том: генерирует мастер-ключ, печатает его в keyslot'ы и
//!   возвращает **байты заголовка для сохранения на SSD** плюс готовый [`EncryptedVolume`].
//! - [`open_volume`] — открыть существующий: разобрать заголовок, развернуть мастер-ключ по
//!   факторам, собрать том над backend'ом.
//!
//! Мастер-ключ существует только внутри вызова (в `Zeroizing`) и наружу не отдаётся — им
//! владеет `EncryptedVolume`.

use crate::error::{Error, Result};
use crate::header::{Credential, Header};
use crate::kdf::KdfParams;
use crate::volume::{BlockBackend, EncryptedVolume};

/// Создать новый том над `backend`. Размер XTS-сектора берётся из `backend.sector_size()` и
/// фиксируется в заголовке. Возвращает `(байты заголовка, том)`.
pub fn create_volume<B: BlockBackend>(
    credentials: &[Credential],
    kdf: KdfParams,
    backend: B,
) -> Result<(Vec<u8>, EncryptedVolume<B>)> {
    let sector_size = backend.sector_size() as u32;
    let (header, master_key) = Header::create(credentials, kdf, sector_size)?;
    let volume = EncryptedVolume::new(backend, &master_key)?;
    Ok((header.encode(), volume))
}

/// Открыть существующий том по сохранённому заголовку, факторам и backend'у.
///
/// Размер сектора backend'а сверяется с записанным в заголовке — рассинхрон отсекается
/// **до** разворота ключа, чтобы не расшифровывать чужими tweak'ами.
pub fn open_volume<B: BlockBackend>(
    header_bytes: &[u8],
    password: &[u8],
    keyfile: Option<&[u8]>,
    backend: B,
) -> Result<EncryptedVolume<B>> {
    let header = Header::decode(header_bytes)?;
    if header.sector_size as usize != backend.sector_size() {
        return Err(Error::Invalid("backend sector size does not match header"));
    }
    let master_key = header.open(password, keyfile)?;
    EncryptedVolume::new(backend, &master_key)
}

/// Сменить учётные данные заголовка, не трогая payload.
///
/// Открывает заголовок старыми факторами (это же и авторизация), затем перезапечатывает тот
/// же мастер-ключ под `new_credentials`. Возвращает новые байты заголовка для записи на диск.
pub fn rekey_header(
    header_bytes: &[u8],
    old_password: &[u8],
    old_keyfile: Option<&[u8]>,
    new_credentials: &[Credential],
    kdf: KdfParams,
) -> Result<Vec<u8>> {
    let header = Header::decode(header_bytes)?;
    let master_key = header.open(old_password, old_keyfile)?;
    let new_header = Header::reseal(&master_key, new_credentials, kdf, header.sector_size)?;
    Ok(new_header.encode())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::InMemoryBackend;

    const SS: usize = 512;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 5 + 2) as u8).collect()
    }

    #[test]
    fn end_to_end_create_persist_reopen() {
        let creds = [Credential::with_keyfile("pw", b"kf".to_vec())];
        let (header_bytes, mut vol) =
            create_volume(&creds, KdfParams::fast_for_tests(), InMemoryBackend::new(SS, 64))
                .unwrap();

        let plain = pattern(SS);
        vol.write_plain_sector(10, &plain).unwrap();

        // Симулируем перезапуск: заголовок хранился на SSD (`header_bytes`), payload — на USB
        // (`backend`). Собираем том заново из сохранённого.
        let backend = vol.into_backend();
        let vol2 = open_volume(&header_bytes, b"pw", Some(b"kf"), backend).unwrap();
        let mut out = vec![0u8; SS];
        vol2.read_plain_sector(10, &mut out).unwrap();
        assert_eq!(out, plain, "данные обязаны пережить перезапуск");

        // Неверные факторы — том не открыть.
        let backend = vol2.into_backend();
        assert!(open_volume(&header_bytes, b"wrong", Some(b"kf"), backend).is_err());
    }

    #[test]
    fn rejects_sector_size_mismatch() {
        let creds = [Credential::password_only("pw")];
        let (header_bytes, vol) =
            create_volume(&creds, KdfParams::fast_for_tests(), InMemoryBackend::new(SS, 8))
                .unwrap();
        drop(vol);
        // backend с другим размером сектора → отказ ещё до разворота ключа.
        let other = InMemoryBackend::new(4096, 8);
        assert!(open_volume(&header_bytes, b"pw", None, other).is_err());
    }
}
