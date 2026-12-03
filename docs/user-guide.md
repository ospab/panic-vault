# Panic Vault user guide

Version 0.2.x for Windows 10/11 and Android 7+. Русская версия: [user-guide.ru.md](user-guide.ru.md).

## 1. What it is and what it protects against

Panic Vault is encrypted storage for your files. It protects them if your laptop, phone or
USB stick is **lost, stolen or seized**. The main idea: the encrypted data and a small
header file are kept **on different devices**. While they are apart, the data cannot be
decrypted, even by someone who knows the password.

The **Panic** button destroys the header in a fraction of a second, after which the data
is permanently random noise. **This cannot be undone, by you either.** If you cannot press
the button yourself, the **duress password** or the **inactivity timer** destroys the
headers (section 7).

## 2. Installation

**Windows.** Download `PanicVault-windows-setup.exe` from [Releases](../../../releases)
and run it. Windows asks for permission (UAC) once; the installer sets up the app, a helper
service and the WNBD driver used to mount vaults as drives. There are no further UAC
prompts while you work.

**Android.** Download `PanicVault-android.apk` and install it, allowing installs from that
source.

## 3. Creating a vault

The **Vaults** tab offers three ways:

- **Create vault**: a container file on the computer's disk or on a USB stick.
- **Encrypt a flash drive**: the whole stick in RAW mode. To Windows and to anyone who examines
  it, it looks like a device full of random data. **Everything on the stick is erased.**
  The computer's system disk is never listed, so it cannot be encrypted by mistake.
  External hard drives are listed as "fixed"; check that you picked the right device.
- **Import**: add an existing vault, for example one moved from another device.

Then:

1. Choose where to store the **header**, and make it **a different device**. If you pick
   the same disk, the app shows a red warning: protection then rests on the password alone.
2. Set a password: at least 12 characters, or a phrase of 5–6 random words. Optionally add
   a **key file**: without it the vault will not open even with the password.
3. Enter a name and size and press **Create**. A progress bar shows the steps.

Recommended setups:

| Situation | Data | Header |
|---|---|---|
| I carry data on a USB stick | the stick (RAW) | the laptop |
| Data on the laptop | a vault on the laptop | a USB stick I carry with me |
| Data on the phone | a vault in the app | a separate memory card, or a header backup kept somewhere safe |

## 4. Everyday use

- **Open**: pick a vault in *Recent*, or press *Open vault*, choose the data and the header
  and enter the password. For a RAW stick, tick **The vault is on a flash drive (RAW mode)**: the file
  field turns into a list of devices.
- **In the app or as a drive** (Windows): the tabs in the open dialog. *In the app* opens the
  built-in file manager; *As a drive* mounts the vault in Explorer (for example `Z:`) so any
  program can use it. Mounted drives are listed on the *Drives* tab.
- **Add files and folders**: the *Add* and *Folder* buttons on the *Files* tab, or drag and
  drop into the window. Files are encrypted right away.
- **Extract, rename, delete**: the buttons next to the selected files.
- **Lock**: keys are removed from memory. Lock the vault whenever you leave the computer.

Long operations show a progress bar. If you try to close the window during one, the app
warns you that interrupting it may damage the vault.

## 5. Vault properties

The *Properties* button of an open vault:

- **name**: how the vault is called in the list (the file itself is not renamed);
- **details**: where the data and header are, size, used space;
- **resize**: needs the password; data is moved into a new container with the same master
  key. A RAW stick cannot be resized;
- **change password or key file**: the data is not re-encrypted, only the header changes;
- **header backup**: keep it somewhere safe. Any copy of the header also allows password
  guessing.

## 6. Panic

Press the red **Panic** button or the hotkey (`Ctrl+Alt+Shift+P` by default, change it in
*Settings → Panic*). Depending on the *Action* setting the app will:

- **Lock everything**: remove keys from memory and unmount drives. Reversible: the vaults
  open again with the password.
- **Destroy headers**: also overwrite the headers with random data. With *Burn the headers of all
  known vaults* on, it destroys the headers of every vault in the list, not only the open
  ones.

After its header is destroyed, a vault **cannot be opened by anyone**, including you.

**Background mode (Windows).** *Settings → Panic → Run in background*. The app starts when
you sign in to Windows and lives as an icon next to the clock. Closing the window only hides
it, and the panic hotkey works from any program. The icon menu opens the window, triggers
panic or quits.

## 7. Seizure protection

*Settings → Seizure protection*.

**Duress password.** Press *Set…* and choose a second password you could give under
pressure; it must differ from the real one. If it is entered in any password prompt, the app
silently destroys the headers of all known vaults and shows the usual "Wrong password"
error. To an observer it looks like a typo.

**Inactivity timer.** Choose a period: 1, 3, 7, 14 or 30 days. If no vault password is
entered during that time, the headers of all known vaults are burned. The trigger date is
shown under the setting; every successful password entry moves it forward. Merely launching
the app does **not** extend it. On Android the system checks the timer about once an hour,
even with the app closed; on a computer it is checked while the app runs.

A limit to know about: a trained examiner images the devices first and works on the copy.
Against that, the duress password and the timer do not help, and protection comes from
keeping the devices apart, the password and the key file.

## 8. Safety rules

- Never keep the header and the data together: in one bag, on one disk.
- Use a long unique password and do not write it down next to the devices.
- When travelling, shut the computer down instead of putting it to sleep, so keys do not
  stay in memory.
- Disable Windows hibernation (`powercfg /h off` as administrator): the hibernation file
  stores memory contents on disk.
- Windows records that a USB device was attached: the app hides the **contents**, not the
  fact of use.

## 9. FAQ

**I forgot the password. Can the data be recovered?** No. That is the point of the
protection, not a flaw.

**I lost the header.** Without the header or its backup the data cannot be recovered.

**The timer or the duress password fired by mistake.** If you have a header backup, open the
vault with it. If not, the data is gone.

**The RAW stick does not show up in Explorer. Is that normal?** Yes. Windows may offer to
format it. **Do not accept**: that destroys the data.

**Opening a stick in the app uses the helper.** The app runs without administrator rights,
so the raw sectors of the stick are read by the helper installed with the program. It passes
only encrypted data; the password and keys stay in the app.
