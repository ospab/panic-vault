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

## Not in the MVP yet (roadmap)

Mounting the decrypted volume as a drive letter (`Z:`), TPM-sealed erase-key, a remote Tor
canary, hidden/decoy volumes (deniability), and the full panic daemon with a dead-man switch.
Drive mounting requires a kernel-mode user-space-filesystem runtime (WinFsp/WinSpd) installed
on the system — see [DESIGN.md](DESIGN.md) §9.

## License

GPL-3.0-or-later.
