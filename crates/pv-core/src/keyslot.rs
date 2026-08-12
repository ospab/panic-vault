//! Keyslot — одна «учётка» доступа к мастер-ключу тома.
//!
//! Каждый keyslot оборачивает **один и тот же** мастер-ключ тома под KEK, выведенным из
//! набора факторов (пароль [+ опциональный keyfile/erase-key]). Это модель LUKS: несколько
//! keyslot'ов = несколько независимых наборов факторов на один том.
//!
//! Иерархия:
//! ```text
//! pw_key = Argon2id(password, salt)
//! KEK    = HKDF-SHA256(salt, ikm = pw_key ‖ keyfile?)
//! wrapped = AES-256-GCM(KEK, nonce, master_key, AAD = метаданные слота)
//! ```

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kdf::{derive_password_key, KdfParams, KDF_ARGON2ID, PW_KEY_LEN};
use crate::random::fill_random;

/// Идентификатор AEAD в бинарном формате.
pub const AEAD_AES256GCM: u8 = 1;

/// Длина соли Argon2id.
pub const SALT_LEN: usize = 16;
/// Длина nonce AES-256-GCM.
pub const NONCE_LEN: usize = 12;
/// Длина мастер-ключа тома: два 256-битных ключа для XTS-AES-256.
pub const MASTER_KEY_LEN: usize = 64;
/// Длина тега GCM.
const TAG_LEN: usize = 16;
/// Длина завёрнутого мастер-ключа = ключ + тег.
pub const WRAPPED_LEN: usize = MASTER_KEY_LEN + TAG_LEN;

/// Контекст для AAD — привязывает обёртку к magic и версии формата всего заголовка.
#[derive(Clone, Copy)]
pub struct AadContext {
    pub magic: [u8; 8],
    pub format_version: u16,
}

impl AadContext {
    /// Собрать AAD: подделка солей/параметров/флагов провалит аутентификацию GCM.
    fn build(
        &self,
        kdf: KdfParams,
        salt: &[u8],
        nonce: &[u8],
        requires_keyfile: bool,
    ) -> Vec<u8> {
        let mut a = Vec::with_capacity(8 + 2 + 12 + SALT_LEN + NONCE_LEN + 1);
        a.extend_from_slice(&self.magic);
        a.extend_from_slice(&self.format_version.to_le_bytes());
        a.extend_from_slice(&kdf.m_cost_kib.to_le_bytes());
        a.extend_from_slice(&kdf.t_cost.to_le_bytes());
        a.extend_from_slice(&kdf.p_cost.to_le_bytes());
        a.extend_from_slice(salt);
        a.extend_from_slice(nonce);
        a.push(requires_keyfile as u8);
        a
    }
}

/// Вывести KEK из факторов. `keyfile` подмешивается в IKM, если присутствует.
fn derive_kek(
    pw_key: &[u8; PW_KEY_LEN],
    keyfile: Option<&[u8]>,
    salt: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(PW_KEY_LEN + keyfile.map_or(0, |k| k.len())));
    ikm.extend_from_slice(pw_key);
    if let Some(k) = keyfile {
        ikm.extend_from_slice(k);
    }
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(b"panic-vault/kek/v1", &mut kek[..])
        .expect("hkdf expand into 32 bytes is always valid");
    kek
}

/// Один keyslot заголовка.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySlot {
    pub kdf: KdfParams,
    pub requires_keyfile: bool,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    /// Завёрнутый мастер-ключ (WRAPPED_LEN байт).
    pub wrapped: Vec<u8>,
}

impl KeySlot {
    /// Запечатать `master_key` под набор факторов. Соль и nonce генерируются свежими.
    pub fn seal(
        master_key: &[u8],
        password: &[u8],
        keyfile: Option<&[u8]>,
        kdf: KdfParams,
        ctx: &AadContext,
    ) -> Result<KeySlot> {
        if master_key.len() != MASTER_KEY_LEN {
            return Err(Error::Invalid("master key must be 64 bytes"));
        }
        let mut salt = [0u8; SALT_LEN];
        fill_random(&mut salt)?;
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce)?;

        let requires_keyfile = keyfile.is_some();
        let pw_key = derive_password_key(kdf, password, &salt)?;
        let kek = derive_kek(&pw_key, keyfile, &salt);

        let aad = ctx.build(kdf, &salt, &nonce, requires_keyfile);
        let cipher =
            Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| Error::Invalid("bad KEK length"))?;
        let wrapped = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: master_key, aad: &aad })
            .map_err(|_| Error::Invalid("aead encryption failed"))?;

        debug_assert_eq!(wrapped.len(), WRAPPED_LEN);
        Ok(KeySlot { kdf, requires_keyfile, salt, nonce, wrapped })
    }

    /// Развернуть мастер-ключ из этого слота. Ошибка неразличима для неверных факторов и
    /// подделки.
    pub fn open(
        &self,
        password: &[u8],
        keyfile: Option<&[u8]>,
        ctx: &AadContext,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if self.wrapped.len() != WRAPPED_LEN {
            return Err(Error::MalformedHeader("wrapped key has wrong length"));
        }
        // Keyfile подмешиваем ровно тогда, когда слот его требует.
        let kf = if self.requires_keyfile { keyfile } else { None };
        if self.requires_keyfile && kf.is_none() {
            return Err(Error::InvalidCredentialsOrCorrupt);
        }

        let pw_key = derive_password_key(self.kdf, password, &self.salt)?;
        let kek = derive_kek(&pw_key, kf, &self.salt);

        let aad = ctx.build(self.kdf, &self.salt, &self.nonce, self.requires_keyfile);
        let cipher =
            Aes256Gcm::new_from_slice(&kek[..]).map_err(|_| Error::Invalid("bad KEK length"))?;
        let master_key = cipher
            .decrypt(Nonce::from_slice(&self.nonce), Payload { msg: &self.wrapped, aad: &aad })
            .map_err(|_| Error::InvalidCredentialsOrCorrupt)?;

        Ok(Zeroizing::new(master_key))
    }
}

// Идентификаторы алгоритмов слота — для сериализации и валидации.
pub(crate) const SLOT_KDF_ALGO: u8 = KDF_ARGON2ID;
pub(crate) const SLOT_AEAD_ALGO: u8 = AEAD_AES256GCM;

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> AadContext {
        AadContext { magic: *b"PANICVLT", format_version: 1 }
    }

    fn make_master() -> Vec<u8> {
        let mut mk = vec![0u8; MASTER_KEY_LEN];
        fill_random(&mut mk).unwrap();
        mk
    }

    #[test]
    fn seal_open_password_only() {
        let mk = make_master();
        let slot =
            KeySlot::seal(&mk, b"correct horse", None, KdfParams::fast_for_tests(), &ctx()).unwrap();
        let out = slot.open(b"correct horse", None, &ctx()).unwrap();
        assert_eq!(&out[..], &mk[..]);
    }

    #[test]
    fn wrong_password_fails() {
        let mk = make_master();
        let slot = KeySlot::seal(&mk, b"right", None, KdfParams::fast_for_tests(), &ctx()).unwrap();
        assert!(matches!(
            slot.open(b"wrong", None, &ctx()),
            Err(Error::InvalidCredentialsOrCorrupt)
        ));
    }

    #[test]
    fn keyfile_is_required_when_set() {
        let mk = make_master();
        let kf = b"second-factor-bytes";
        let slot =
            KeySlot::seal(&mk, b"pw", Some(kf), KdfParams::fast_for_tests(), &ctx()).unwrap();

        // верные пароль + keyfile
        assert_eq!(&slot.open(b"pw", Some(kf), &ctx()).unwrap()[..], &mk[..]);
        // тот же пароль, но без keyfile — отказ
        assert!(slot.open(b"pw", None, &ctx()).is_err());
        // тот же пароль, но неверный keyfile — отказ
        assert!(slot.open(b"pw", Some(b"nope"), &ctx()).is_err());
    }

    #[test]
    fn tamper_with_wrapped_fails() {
        let mk = make_master();
        let mut slot =
            KeySlot::seal(&mk, b"pw", None, KdfParams::fast_for_tests(), &ctx()).unwrap();
        slot.wrapped[0] ^= 0x01;
        assert!(slot.open(b"pw", None, &ctx()).is_err());
    }

    #[test]
    fn tamper_with_salt_fails_via_aad() {
        let mk = make_master();
        let mut slot =
            KeySlot::seal(&mk, b"pw", None, KdfParams::fast_for_tests(), &ctx()).unwrap();
        slot.salt[0] ^= 0x01; // меняет и KEK, и AAD → аутентификация не проходит
        assert!(slot.open(b"pw", None, &ctx()).is_err());
    }
}
