# Собирает установщик Panic Vault с вложенным elevated-хелпером (pv-mount.exe).
#
# Требуется Tauri CLI:  cargo install tauri-cli --locked   (даёт `cargo tauri`)
#
# Шаги: собрать хелпер в release → положить рядом с конфигом как ресурс → собрать установщик.
# Установщик ставится per-machine (запросит UAC один раз); его NSIS-хук зарегистрирует
# Scheduled Task и включит EnableLinkedConnections — после этого монтирование сырых флешек
# работает без повторных запросов прав.

$ErrorActionPreference = "Stop"
Set-Location "$PSScriptRoot\crates\pv-app"

Write-Host "==> building elevated helper (pv-mount, release)..." -ForegroundColor Cyan
cargo build --release -p pv-mount

Write-Host "==> staging pv-mount.exe next to the app config..." -ForegroundColor Cyan
Copy-Item "..\..\target\release\pv-mount.exe" ".\pv-mount.exe" -Force

Write-Host "==> building the installer (cargo tauri build)..." -ForegroundColor Cyan
cargo tauri build

Write-Host "`nDone. Installer(s) under target\release\bundle\ (nsis / msi)." -ForegroundColor Green
Write-Host "Install it (accept the UAC prompt), then reboot so EnableLinkedConnections takes effect." -ForegroundColor Yellow
