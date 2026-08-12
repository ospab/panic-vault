//! Ошибки крипто-ядра.
//!
//! Важный принцип безопасности: при развороте ключа мы **не различаем** «неверный
//! пароль» и «повреждённый/подделанный заголовок» — обе ситуации дают одну ошибку
//! [`Error::InvalidCredentialsOrCorrupt`], чтобы не давать атакующему оракула.

use core::fmt;

/// Ошибка операции крипто-ядра.
#[derive(Debug)]
pub enum Error {
    /// Заголовок повреждён/обрезан или его поля не проходят валидацию длины.
    MalformedHeader(&'static str),
    /// Версия формата или идентификатор алгоритма не поддерживаются.
    Unsupported(&'static str),
    /// Не удалось развернуть мастер-ключ: неверные факторы (пароль/keyfile) **или**
    /// подделка. Намеренно неразличимо.
    InvalidCredentialsOrCorrupt,
    /// Сбой KDF (некорректные параметры Argon2id и т.п.).
    Kdf(&'static str),
    /// Не удалось получить случайные байты от ОС.
    Random,
    /// Некорректное использование API (например, мастер-ключ неверной длины).
    Invalid(&'static str),
    /// Ошибка ввода-вывода backend'а (файл `vault.bin` / устройство).
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::MalformedHeader(m) => write!(f, "malformed header: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Error::InvalidCredentialsOrCorrupt => {
                write!(f, "invalid credentials or corrupt header")
            }
            Error::Kdf(m) => write!(f, "kdf error: {m}"),
            Error::Random => write!(f, "failed to obtain OS randomness"),
            Error::Invalid(m) => write!(f, "invalid usage: {m}"),
            Error::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// Короткий алиас результата ядра.
pub type Result<T> = core::result::Result<T, Error>;
