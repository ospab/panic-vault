//! `pv-core` — чистое крипто-ядро Anti-Forensic Vault («Panic Button»).
//!
//! Ядро **не знает** об ОС, TPM, монтировании и панике — только формат заголовка и
//! иерархия ключей (см. `DESIGN.md`). Внешние факторы (erase-key из TPM/токена/удалённого
//! share) подаются в ядро как байты `keyfile`; их «дом» и уничтожение — забота вышестоящих
//! слоёв.
//!
//! Текущий срез: заголовок + keyslot'ы (запечатывание/разворот мастер-ключа под
//! многофакторные учётки). Следующий срез — XTS-AES-256 слой payload.

// unsafe запрещён во всём ядре, КРОМЕ rawbackend (Windows DeviceIoControl) — там точечно
// разрешён ниже. Так гарантируем, что вся крипта и парсинг остаются без unsafe.
#![deny(unsafe_code)]

mod error;
mod filebackend;
mod header;
mod kdf;
mod keyslot;
mod random;
mod store;
mod vault;
mod volume;
mod xts;
pub mod fat;
pub mod vaultfs;
#[cfg(windows)]
#[allow(unsafe_code)] // прямой I/O на физическое устройство через DeviceIoControl
mod rawbackend;


pub use error::{Error, Result};
pub use filebackend::FileBackend;
pub use header::{Credential, Header, FORMAT_VERSION, MAGIC};
pub use kdf::{derive_password_key, KdfParams, KDF_ARGON2ID, PW_KEY_LEN};
pub use store::{file_name_of, normalize_path, parent_of, Entry, VaultStore};
pub use keyslot::{
    AadContext, KeySlot, AEAD_AES256GCM, MASTER_KEY_LEN, NONCE_LEN, SALT_LEN, WRAPPED_LEN,
};
pub use vault::{create_volume, open_volume, rekey_header};
pub use volume::{BlockBackend, EncryptedVolume, InMemoryBackend};
pub use fat::{FatIo, OwnedFatIo};
pub use xts::{PayloadCipher, DEFAULT_SECTOR_SIZE};
#[cfg(windows)]
pub use rawbackend::RawBackend;
