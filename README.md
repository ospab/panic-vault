# Panic Vault

Anti-forensic encrypted storage built on **split key/data** architecture with a **panic
button**. Designed for the physical-seizure threat model (activists, journalists, Tor users).

> Status: **alpha / MVP**. The cryptographic core is implemented and tested; the desktop app
> is a working encrypted file locker. Drive mounting, TPM binding, hidden volumes and the full
> panic daemon are on the roadmap — see [DESIGN.md](DESIGN.md). Russian README:
> [README.ru.md](README.ru.md).

## Concept

- **Payload** — the encrypted data. Either a raw block device (an unformatted USB stick, RAW
  to the OS) or a file container `vault.bin` on any filesystem.
- **Header** — a tiny structure (KDF params, salt, wrapped master key) stored **separately**
  from the payload. Without the header the payload is cryptographically inaccessible; without
  the payload the header is useless.

The whole anti-forensic value comes from keeping the two halves apart and from making the
password **insufficient on its own** (multi-factor key derivation, and — on the roadmap —
hidden volumes for deniability). Honest limits (including the rubber-hose wall) are documented
in [DESIGN.md](DESIGN.md).

## Repository layout

- `crates/pv-core` — pure crypto core (Rust, `#![forbid(unsafe_code)]`, no OS dependencies):
  header format, multi-factor keyslots (Argon2id → HKDF KEK → AES-256-GCM wrap), XTS-AES-256
  payload cipher, file/RAW block backends, and the in-vault file catalog.
- `crates/pv-app` — Tauri desktop app (MVP): encrypted file locker with a `vault.bin` location
  chooser, an in-vault file manager and a panic button.

## Requirements

- Rust (stable, MSVC target); tested on 1.93.
- Windows 10/11 with WebView2 (present by default on Windows 11).

## Build, test, run

Run the core tests:

```bash
cargo test -p pv-core
```

Build the app:

```bash
cargo build -p pv-app
```

Launch the app (GUI):

```bash
cargo run -p pv-app
```

> `cargo-tauri` is **not** required: the frontend is static (`crates/pv-app/dist`) and is
> embedded into the binary, so a plain `cargo run` opens the window.

## What the MVP does

- Create a `vault.bin` container (XTS-AES-256); the header is stored as a separate file. The
  app warns (in red) if both land on the same drive, which defeats the split.
- Open a vault by password.
- Add / extract / delete files inside the vault — encrypted on the fly; keys live only on the
  Rust side, never in the webview.
- **Panic**: overwrite the header with random bytes and zeroize keys in RAM (with the honest
  flash/FTL caveat noted in DESIGN.md).
- **Mount the volume as a drive** (e.g. `Z:`) through WinFsp: real folders, Explorer copy,
  rename/move, and any application can work straight off the drive. Requires
  [WinFsp](https://winfsp.dev) to be installed.

```bash
cargo run -p pv-mount -- create D:\vault.bin C:\vault.hdr PASSWORD 512
cargo run -p pv-mount -- mount  D:\vault.bin C:\vault.hdr PASSWORD Z:
```

## Product licensing

Offline key verification (Ed25519) with a **3-day** trial.

```bash
cargo run -p pv-license --bin pv-keygen -- genkey .keys
cargo run -p pv-license --bin pv-keygen -- issue .keys\signing.key "buyer@example.com" --edition pro
cargo run -p pv-license --bin pv-keygen -- verify PV1....
cargo run -p pv-license --bin pv-keygen -- status
```

The public key is embedded at build time (`PV_LICENSE_PUBKEY`); the private key
(`.keys/signing.key`) never leaves the publisher's machine and is git-ignored. Keys can be
bound to a machine (`--machine <Device ID>`) and/or time-limited (`--days N`).

**What the license gates:** creating new vaults and mounting the drive. Opening existing
vaults, reading and extracting files always work — a user must never be locked out of their
own data because a license lapsed.

**Honest caveat:** verification runs on the user's machine, so any client-side DRM can
ultimately be patched out; forging a key without the private key cannot. Also, this
repository's GPL-3.0 license explicitly grants users the right to modify and redistribute the
code, including removing checks — selling a closed product would require relicensing (you own
the copyright) — see DESIGN.md §14.

## Not in the MVP yet (roadmap)

TPM-sealed erase-key, a remote Tor canary, hidden/decoy volumes (deniability), and the full
panic daemon with a dead-man switch. The mounted filesystem also has no journaling yet and
does not preserve file timestamps.

## License

GPL-3.0-or-later.
