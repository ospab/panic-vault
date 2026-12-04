# Panic Vault: design

Русская версия: [DESIGN.ru.md](DESIGN.ru.md). Applies to version 0.2.x.

## 1. Threat model

| # | Scenario | Attacker has | Protection |
|---|---|---|---|
| T1 | Lost or stolen device, powered off | the payload, unlimited time and compute | XTS-AES-256; header on another device; slow KDF |
| T2 | Laptop and stick seized together | payload + header | password + key file; Argon2id |
| T3 | Forced to reveal the password | the password | password alone is not enough with a key file; duress password burns the headers |
| T4 | Running computer with an open vault taken | RAM, the open vault | Panic by button or global hotkey: keys zeroized, header destroyed in milliseconds |
| T5 | Header tampered with or corrupted | ability to change header bytes | AES-256-GCM with associated data: any change is rejected |
| T6 | Device inspected for encryption | a dump of the device | RAW mode: the stick is not partitioned, its image looks like noise |
| T7 | Device seized, owner cannot act | long-term possession | inactivity timer: after N days without a password the headers burn |

Out of scope: an attacker who has a running computer, every storage device, the real
password and the key file at once; traces Windows keeps about attached USB devices;
plaintext held in the memory of other programs; an attacker who images the devices before
doing anything else (see [Limits](#limits)).

## 2. Principles

1. **Split key and data.** Without the header the payload is indistinguishable from random
   bytes; without the payload the header is useless.
2. **Defence in depth.** No single layer (password, key file, device) opens a vault on its
   own.
3. **Crypto-erase instead of overwrite.** Destroying a header under 1 KB is faster and more
   reliable than overwriting gigabytes on flash memory.
4. **Open design.** Security rests on standard algorithms and open code, not on obscurity.
   No home-made cryptography: RustCrypto implementations only.

## 3. Key hierarchy

```
password ──Argon2id(salt, memory, passes)──► pw_key (256 bit)
                                                │
key file (optional) ────────────────────────────┤
                                                ▼
                 HKDF-SHA256(salt, pw_key ‖ key file) ──► KEK (256 bit)
                                                │
                 AES-256-GCM(KEK, nonce, AAD = slot metadata)
                                                │ unwraps
                                                ▼
                         master key (512 bit = 2 × 256)
                                                │
                         XTS-AES-256 (tweak = sector number)
                                                ▼
                                payload sectors (4 KiB)
```

- **Argon2id** (RFC 9106): memory-hard, so GPUs and ASICs gain little. Profiles:
  standard 64 MiB / 3 passes, strong 256 MiB / 4 passes (default), paranoid 1 GiB / 6
  passes.
- **HKDF-SHA256** (RFC 5869) binds the key file in: without any factor the KEK cannot be
  computed.
- **AES-256-GCM** (NIST SP 800-38D) wraps the master key; slot metadata (KDF parameters,
  salt, nonce) is authenticated as AAD, so substituting it is detected.
- **XTS-AES-256** (IEEE 1619, NIST SP 800-38E) is the standard for sector encryption, as in
  BitLocker, VeraCrypt and LUKS: same length, random access, equal plaintext blocks differ
  per sector. It gives confidentiality, not integrity.

Changing the password re-wraps the master key; the data is not re-encrypted. Several slots
can open one master key with different factor sets, as in LUKS.

## 4. Header format (v1)

| Field | Bytes | Purpose |
|---|---|---|
| magic | 8 | `PANICVLT` |
| format_version | 2 | = 1 |
| sector_size | 4 | XTS sector size |
| slot_count | 2 | number of key slots |
| slots | slot_count × ~100 | key slots |
| *slot:* kdf_algo, m_cost, t_cost, p_cost | 1 + 4 + 4 + 4 | Argon2id parameters |
| requires_keyfile | 1 | key file required |
| aead_algo | 1 | AES-256-GCM |
| salt, nonce | 16 + 12 | KDF salt, GCM nonce |
| wrapped_len, wrapped | 2 + 80 | wrapped master key (64) + tag (16) |

The parser returns an error on any malformed input and never panics.

## 5. Volume layout

The decrypted volume is an ordinary disk: an MBR and one FAT partition starting at 1 MiB.
The same vault can therefore be opened in three ways without conversion: by the built-in
file manager, by Windows as a mounted drive, and by the Android app. FAT32 limits a single
file to 4 GiB.

Formatting goes through an in-memory sector cache and is written in blocks of up to 1 MiB:
fatfs writes 512-byte pieces, and writing each of them into a 4 KiB XTS sector on a USB
stick was many times slower.

## 6. Panic and seizure protection

Two levels:

- **Lock**: zeroize the master key and derived keys (the `zeroize` crate) and unmount.
  Reversible.
- **Burn**: the same plus overwriting the headers with random bytes. Irreversible.

Order: block I/O → zeroize keys → unmount → destroy headers. By default *burn* covers every
vault the app knows about (recent list, local folder), not only the open ones.

On Windows the app runs in the background: starts at sign-in, lives in the tray and
registers a global hotkey, so panic works while the window is closed. A second launch
focuses the running instance.

**Duress password.** Only a random salt and an Argon2id hash are stored. Every password
entry (open, mount, change password, resize) is first compared with it, without an early
exit. On a match the command does **not** return at once: it goes down exactly the same path
as a wrong password (the Argon2id of the header, the helper call when mounting) and the
headers of all known vaults are destroyed on the way out, before the usual "Wrong password,
key file or header" reaches the UI. So the answer takes as long as for a typo; an immediate
answer would be about twice as fast and would give the trap away. The recent list is kept
for the same reason.

**Inactivity timer.** With a period of N days (1–30), if no password is entered successfully
for N days, the headers are destroyed. Merely launching the app does not count, otherwise
anyone holding the device could postpone it. Checked at start and every 5 minutes while the
app runs; on Android also by WorkManager about once an hour, even when the app is closed.

## 7. Components

```
 pv-app (Tauri 2): UI, commands, panic,      pv-core: header · keyslot · kdf · xts
 tray, hotkey, timer ─────── direct calls ──► volume · file/raw backend · vaultfs (FAT)
      │ named pipe (request, progress, result)
      ▼
 pv-mount (elevated, scheduled task) ──► pv-nbd-serve ──► WNBD ──► drive Z:
                                    └──► pv-nbd-serve --raw ──► (encrypted sectors) ──► pv-app
```

- **pv-core** has no OS dependencies and no `unsafe` except the raw Windows device module.
  Keys exist only on the Rust side and never reach the web UI.
- **pv-mount** is the only elevated part. The installer registers it as a scheduled task,
  so UAC is asked once at installation. The helper refuses the system disk: it finds the
  physical disk that holds the Windows folder and never lists or accepts it.
- **App ↔ helper channel.** The task starts `pv-mount elevated`, which opens the named pipe
  `\\.\pipe\PanicVault.Helper.<session>`; the request (with the password, when mounting)
  travels only in memory and never touches the disk. Both ends check each other:
  - the helper creates the pipe as its first and only instance, so it refuses to start if
    another process already holds the name, and lets ordinary users read and write data
    but not create instances of their own;
  - the helper answers only `pv-app.exe` from its own folder in the same Windows session;
    anyone else is disconnected, and the helper exits if the app does not connect within
    30 s;
  - the app sends the request only after checking that the pipe server is `pv-mount.exe`
    from the app's folder.

  This holds because the installer gives the installation folder its own ACL: full
  control for Administrators and SYSTEM, read and execute for Users. Without that, a folder
  outside Program Files (say `D:\Panic Vault`) would inherit write access for all users,
  and anyone could replace the helper the task runs elevated. Mount records live in the
  user's folder, so before terminating a process listed there the helper checks that it
  really is `pv-nbd-serve.exe` or `wnbd-client.exe`. The app ignores the WebView2
  environment variables that could open a debugging port on the genuine app.
- **Mounting as a drive:** the helper opens the vault, starts `pv-nbd-serve` (password and a
  one-time export token over stdin), and the WNBD driver connects with that token; Windows
  reads the FAT itself. NBD FLUSH/FUA are honoured, the file is opened write-through.
- **Opening a RAW stick in the app** (no admin rights in the app): the helper starts
  `pv-nbd-serve --raw`, which serves the **encrypted** sectors over 127.0.0.1 to one client
  with a one-time token. The app connects with `NbdClient` (a cache of 256 KiB ciphertext
  blocks, write-through) and decrypts itself. The password and keys never reach the helper.
  The server exits when the app disconnects (lock, panic, exit) or if no one connects
  within a minute.
- **Android:** the same app and core built by Tauri 2. Vaults live in the app's private
  folder; `DeadmanWorker` (Kotlin, WorkManager) runs the inactivity timer.

## 8. Limits

- Overwriting a header on flash memory does not guarantee the old blocks are physically
  erased (wear levelling, FTL). Keep the header on a device you can physically destroy, or
  use a key file: destroying it is equivalent to panic.
- XTS provides confidentiality, not integrity of the data (as in BitLocker and VeraCrypt).
- The duress password and the inactivity timer only work against someone who uses the
  device itself. A forensic examiner images the devices first and works on the copy;
  against that, protection rests on the split devices, the password and the key file.
- On a computer the timer is checked only while the app runs (it starts with Windows); if
  the computer is off, the check happens at the next start. Android may delay background
  work in power-saving modes.
- While a vault is open its key is in RAM, as with every disk encryption tool. Turn the
  computer off rather than sleeping when travelling, and disable hibernation.
- Windows logs that a USB device was attached; the app hides the contents, not the fact of
  use.
- Code already running as the same user can still drive the app itself or read its
  memory: no user-mode program can defend against that (Microsoft does not treat UAC as a
  security boundary either). The channel checks above remove the cheap route, a forged
  request to the elevated helper, not this one.
- Hidden volumes and keeping the key file in a TPM are not implemented yet.

## 9. Tests

`cargo test -p pv-core -p pv-license -p pv-mount -p pv-nbd` runs 55 tests, also on every push
in GitHub Actions. They check, among others: a wrong password or a missing key file does
not open a vault; a changed wrapped key or salt is detected; malformed headers are rejected
without panics; the device holds ciphertext, not plaintext; equal plaintext differs per
sector; data survives reopening and resizing; the system disk is detected; the NBD client
over a raw export works and does not read the whole device.
