//! Единственная точка получения криптографической случайности — от ОС (`getrandom`).
//!
//! Соль, nonce и мастер-ключ берутся отсюда. Никаких пользовательских/детерминированных
//! ГПСЧ в ядре.

use crate::error::{Error, Result};

/// Заполнить буфер криптослучайными байтами от ОС.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|_| Error::Random)
}
