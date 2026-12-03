# Panic Vault

Encrypted storage with a **split key/data** layout and a **panic button**, built for the
physical-seizure threat model. Russian version: [README.ru.md](README.ru.md).

> Status: **beta (0.2)**. Windows desktop app and Android app. Design notes and honest
> limits: [DESIGN.md](DESIGN.md).

## Concept

- **Payload** — the encrypted data: a file container (`*.pv`) on any filesystem, or a whole
  USB stick written raw (the OS sees it as unformatted).
- **Header** (`*.pvh`) — a small file with the KDF parameters, salt and the wrapped master key,
  kept **separately** from the payload. Without the header the payload cannot be decrypted;
  the header alone contains no data.
- Optional **key file** as a second factor next to the password.
- **Panic** — locks everything at once: unmounts drives, wipes keys from memory and, in the
  "burn" mode, overwrites the headers with random bytes, which makes the data unrecoverable.

## Features

- XTS-AES-256 payload, Argon2id → HKDF → AES-256-GCM key wrapping (three KDF profiles).
- Inside the vault — an ordinary FAT volume (MBR + FAT at 1 MiB): it can be browsed in the
  app or **mounted as a drive letter** on Windows and used by any program.
- Mounting goes through the bundled [WNBD](https://github.com/cloudbase/wnbd) driver; the
  installer sets it up, nothing has to be downloaded separately. Drives are detached cleanly
  on unmount, panic or app exit.
- Disk operations run in a small elevated helper (`pv-mount.exe`) started by a scheduled task
  that the installer registers — no UAC prompt and no console window on every mount.
- Global panic hotkey, auto-lock, read-only mounting, RU/EN interface, light/dark themes.
- Android: create and open file vaults, import/export files.

FAT32 limits apply inside the vault: a single file can be at most 4 GiB.

## Download

Installers are attached to [Releases](../../releases):

- `PanicVault-windows-setup.exe` — Windows 10/11 x64 (WebView2 is part of Windows 11).
- `PanicVault-android.apk` — Android 7+ (arm64, armv7, x86_64).

## Repository layout

| Path | What |
|---|---|
| `crates/pv-core` | Crypto core: header format, keyslots, XTS payload, file/raw backends, FAT volume |
| `crates/pv-app` | Tauri 2 app (Windows + Android); UI in `dist/` |
| `crates/pv-mount` | Elevated helper: raw USB sticks, WNBD mount/unmount |
| `crates/pv-nbd` | NBD server that exposes an open vault to the WNBD driver |
| `crates/pv-license` | Offline Ed25519 license keys |
| `third_party/wnbd` | WNBD 0.7.0 driver binaries (LGPL-2.1), see its `NOTICE.md` |

## Build

Requirements: Rust stable, Node.js (for the Tauri CLI), Windows 10/11.

```bash
cargo test -p pv-core -p pv-license -p pv-nbd -p pv-mount
cargo run -p pv-app                    # dev run; the UI is static and embedded
```

Windows installer (bundles the helper, the NBD server and the WNBD driver):

```powershell
npm install -g @tauri-apps/cli@2
./build-installer.ps1
```

Android APK: see the `android` job in [.github/workflows/build.yml](.github/workflows/build.yml)
(NDK 28, `tauri android build --apk`). Pushing a `v*` tag builds both and publishes a release.

## Licensing of the product

Keys are verified offline (Ed25519); without a key the app runs a 3-day trial. A license is
needed to create vaults and mount drives — **opening existing vaults and extracting files
always works**, so nobody is locked out of their data.

```bash
cargo run -p pv-license --bin pv-keygen -- genkey .keys
cargo run -p pv-license --bin pv-keygen -- issue .keys/signing.key "name" --edition pro
```

The public key is embedded at build time (`PV_LICENSE_PUBKEY`); the private key stays with the
publisher and is git-ignored. Since the code is GPL, anyone may build it without the check —
the license is a way to support the project, not DRM.

## Not done yet

TPM-sealed keys, hidden (decoy) volumes, a remote dead-man switch. Flash memory wear-levelling
may keep old copies of a header; see DESIGN.md for what panic can and cannot guarantee.

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). WNBD is LGPL-2.1 (`third_party/wnbd/NOTICE.md`).
