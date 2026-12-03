# Security policy / Политика безопасности

## English

Please report vulnerabilities privately through GitHub: **Security → Report a
vulnerability** on this repository. Do not open public issues for them.

Useful to include: affected version, platform, steps to reproduce, and impact.

Only the latest release is supported. The threat model and known limits are described in
[DESIGN.md](DESIGN.md).

Scope: the crypto core (`pv-core`), the header format, the elevated helper (`pv-mount`),
the NBD server and client (`pv-nbd`), the app's handling of passwords, keys, the duress
password and the inactivity timer. Attacks that need the full set of factors at once (a
running computer, every storage device, the password and the key file) are out of scope by
design.

## Русский

Об уязвимостях сообщайте закрыто через GitHub: **Security → Report a vulnerability** в этом
репозитории. Не создавайте для них публичные issue.

Полезно указать: версию, платформу, шаги воспроизведения и последствия.

Поддерживается только последний выпуск. Модель угроз и известные ограничения описаны в
[DESIGN.ru.md](DESIGN.ru.md).

Область: криптоядро (`pv-core`), формат заголовка, помощник с правами администратора
(`pv-mount`), NBD-сервер и клиент (`pv-nbd`), обращение приложения с паролями, ключами,
паролем-ловушкой и таймером бездействия. Атаки, которым нужен полный набор факторов сразу
(работающий компьютер, все носители, пароль и ключевой файл), по замыслу вне области защиты.
