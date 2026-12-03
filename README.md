# Panic Vault

Encrypted storage for the case when your laptop, phone or USB stick ends up in someone
else's hands. The encrypted data and the small header needed to decrypt it live on
**different devices**, and a **panic button** destroys the header in milliseconds.

Русская версия: [README.ru.md](README.ru.md) · by **ospab foundation**

> Status: **beta, 0.2.x**. Windows 10/11 and Android 7+.

![Vault list](docs/vsosh/img/vaults.png)

## Why

Common disk encryption keeps everything an attacker needs on the same device as the data,
and protects it with a single password. Whoever takes the device can guess passwords
offline for as long as they like, and the owner has no quick way to revoke access.
Panic Vault changes three things:

- **Split key and data.** The payload (a `*.pv` file or a whole USB stick) is useless
  without the header (`*.pvh`, under 1 KB) kept somewhere else. Without the header there
  is not even anything to brute-force: no salt, no parameters, no check values.
- **Crypto-erase.** *Panic* wipes keys from memory, unmounts drives and can overwrite the
  headers with random bytes. Gigabytes of data become permanently unreadable, including
  for you.
- **When you cannot press the button.** A *duress password* that silently burns the
  headers and answers "Wrong password", and an *inactivity timer* that burns them if the
  password has not been entered for N days.

## Features

- XTS-AES-256 for data; Argon2id → HKDF-SHA256 → AES-256-GCM for the key (three KDF
  profiles, default 256 MiB / 4 passes). Optional key file as a second factor.
- A vault is a regular disk inside (MBR + FAT): browse it in the built-in file manager or
  **mount it as a drive letter** on Windows and use it from any program.
- **Whole USB stick in RAW mode**: an image of the stick is indistinguishable from noise.
  Open it right in the app, or mount it as a drive. The system disk is never offered.
- Background mode with a tray icon and a **global panic hotkey** (`Ctrl+Alt+Shift+P` by
  default) that works while you are in another program.
- Duress password (stored only as a salted Argon2id hash, compared in constant time).
- Inactivity timer, 1–30 days; on Android it is checked by the system even when the app is
  closed.
- Progress bars tied to bytes actually written; resize, rename, change password, header
  backup; RU/EN interface, light and dark themes.

Limits are listed honestly in [DESIGN.md](DESIGN.md#limits).

## Download

Installers are attached to [Releases](../../releases):

- `PanicVault-windows-setup.exe`: Windows 10/11 x64. Asks for administrator rights once,
  during installation.
- `PanicVault-android.apk`: Android 7+ (arm64, armv7, x86_64).

## Documentation

| | English | Русский |
|---|---|---|
| User guide | [docs/user-guide.md](docs/user-guide.md) | [docs/user-guide.ru.md](docs/user-guide.ru.md) |
| Design, threat model, limits | [DESIGN.md](DESIGN.md) | [DESIGN.ru.md](DESIGN.ru.md) |
| Reporting vulnerabilities | [SECURITY.md](SECURITY.md) | [SECURITY.md](SECURITY.md) |

## Repository layout

| Path | What |
|---|---|
| `crates/pv-core` | Crypto core: header, key slots, KDF, XTS, file and raw backends, FAT volume |
| `crates/pv-app` | Tauri 2 app for Windows and Android; UI in `dist/` |
| `crates/pv-mount` | Elevated helper: RAW sticks, drive mounting, system-disk guard |
| `crates/pv-nbd` | NBD server and client: drive mounting via WNBD, RAW access for the app |
| `crates/pv-license` | Offline license keys (Ed25519) |
| `third_party/wnbd` | WNBD 0.7.0 driver binaries (LGPL-2.1), see `NOTICE.md` |
| `docs/vsosh` | Materials of the school olympiad project (in Russian) |

## Build

Requirements: Rust stable, Node.js (for the Tauri CLI), Windows 10/11.

```bash
cargo test -p pv-core -p pv-license -p pv-mount -p pv-nbd
cargo run -p pv-app          # development run; the UI is static and embedded
```

Windows installer (bundles the helper, the NBD server and the WNBD driver):

```powershell
npm install -g @tauri-apps/cli@2
./build-installer.ps1
```

Android APK: see the `android` job in [.github/workflows/build.yml](.github/workflows/build.yml)
(NDK 28, `tauri android build --apk`). Pushing a `v*` tag builds both and publishes a
release.

## Licensing of the product

The code is GPL-3.0-or-later. Official builds check an offline license key (Ed25519);
without one the app runs a 3-day trial. A license is needed to create vaults and mount
drives. **Opening existing vaults and extracting files always works**, so nobody is locked
out of their data. Anyone may build the code without the check: the license is a way to
support the project, not DRM.

The public key is embedded at build time (`PV_LICENSE_PUBKEY`); the private key stays with
the publisher and is never committed.

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). WNBD is LGPL-2.1 (`third_party/wnbd/NOTICE.md`).

© 2026 ospab foundation
