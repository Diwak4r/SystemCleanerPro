# SystemCleanerPro: agent rules

A small, open-source alternative to CCleaner and BleachBit. Safety comes before speed.

## Safety rules
- Keep the `Test-Path` checks and the `try/catch` blocks around `Remove-Item`.
- Use `-ErrorAction Stop` in each `try` block. A locked file must not stop the script.
- Never delete from System32, WinSxS, registry hives, credentials, or boot files.
- Do not change `SystemCleaner.bat` without a request. It does the administrator elevation.

## Facts
- Modes: `-Mode Quick`, `Deep`, or `Full`. PowerShell 5.1 or later.
- `build.ps1` puts the launcher and the cleaner into one file: `dist\SystemCleanerPro.bat`. Do not edit that file. Build again after each change.
- Do not move Prefetch, thumbnail, font, shader, or Defender resets into Quick or Deep. They make Windows slower.
- `Show-HealthReport` is read-only.
- Logs go to `Desktop\CleanerLogs`.
- `-DryRun` shows a preview and deletes nothing. A run without it deletes real files. Do not do that as a test without approval.
- Delete through `Remove-Target`. It obeys `-DryRun` and skips locked items. In steps that cannot have a preview, call `Skip-InDryRun` first.

## Checks
Parse the script without a run:

    powershell -NoProfile -Command "$e=$null; [void][Management.Automation.Language.Parser]::ParseFile((Resolve-Path .\SystemCleaner.ps1),[ref]$null,[ref]$e); $e"

## Backlog (confirm against the code first)
- More browser paths, for example Arc and custom Chrome profiles.
- Faster size measurement in `Get-FolderSize`.

In each pull request, list the new paths and the space that they free.
