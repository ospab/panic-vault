//! Функция вывода ключа из пароля — Argon2id.
//!
//! Argon2id устойчив к перебору на GPU/ASIC (memory-hard) и гибриден. Параметры
//! стоимости хранятся в заголовке рядом с солью, чтобы том можно было открыть на другой
//! машине.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Идентификатор алгоритма KDF в бинарном формате заголовка.
pub const KDF_ARGON2ID: u8 = 1;

/// Длина выходного ключа пароля.
pub const PW_KEY_LEN: usize = 32;

/// Параметры стоимости Argon2id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Память в КиБ.
    pub m_cost_kib: u32,
    /// Число итераций (time cost).
    pub t_cost: u32,
    /// Степень параллелизма.
    pub p_cost: u32,
}

impl KdfParams {
    /// Боевой профиль: ~256 МиБ, 4 прохода. Заметная задержка на открытие — это цель.
    pub const fn strong() -> Self {
        Self { m_cost_kib: 256 * 1024, t_cost: 4, p_cost: 1 }
    }

    /// Сбалансированный профиль: 64 МиБ, 3 прохода — для слабых устройств и телефонов.
    pub const fn standard() -> Self {
        Self { m_cost_kib: 64 * 1024, t_cost: 3, p_cost: 1 }
    }

    /// Параноидальный профиль: 1 ГиБ, 6 проходов — открытие занимает несколько секунд.
    pub const fn paranoid() -> Self {
        Self { m_cost_kib: 1024 * 1024, t_cost: 6, p_cost: 1 }
    }

    /// Профиль по имени из настроек: "standard" | "strong" | "paranoid".
    pub fn by_name(name: &str) -> Self {
        match name {
            "standard" => Self::standard(),
            "paranoid" => Self::paranoid(),
            _ => Self::strong(),
        }
    }

    /// Быстрый профиль **только для тестов** — не использовать в проде.
    pub const fn fast_for_tests() -> Self {
        Self { m_cost_kib: 8 * 1024, t_cost: 1, p_cost: 1 }
    }
}

/// Вывести 32-байтный ключ пароля через Argon2id. Результат обнуляется при drop.
pub fn derive_password_key(
    params: KdfParams,
    password: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; PW_KEY_LEN]>> {
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(PW_KEY_LEN))
        .map_err(|_| Error::Kdf("invalid argon2 parameters"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);

    let mut out = Zeroizing::new([0u8; PW_KEY_LEN]);
    argon
        .hash_password_into(password, salt, &mut out[..])
        .map_err(|_| Error::Kdf("argon2 hashing failed"))?;
    Ok(out)
}
