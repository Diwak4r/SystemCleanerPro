# Builds dist\SystemCleanerPro.bat: one file with the launcher and the cleaner inside.
# Give this file to other people. They need nothing else.
$ErrorActionPreference = 'Stop'

$launchLine = 'powershell.exe -ExecutionPolicy Bypass -NoProfile -File "%SCRIPT_DIR%SystemCleaner.ps1" %*'
$embedLine  = 'powershell.exe -ExecutionPolicy Bypass -NoProfile -Command "$t=[IO.File]::ReadAllText($env:SCP_SELF); $i=$t.LastIndexOf(''#SCP''+''-BEGIN#''); & ([scriptblock]::Create($t.Substring($i))) %*; exit 0"'

$bat = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'SystemCleaner.bat'))
$ps1 = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'SystemCleaner.ps1'))
if (-not $bat.Contains($launchLine)) { throw 'The launch line in SystemCleaner.bat changed. Update build.ps1.' }
if ($ps1 -match '[^\x00-\x7F]') { throw 'SystemCleaner.ps1 must contain ASCII characters only.' }

$out = $bat.Replace($launchLine, $embedLine).TrimEnd() + "`n`n#SCP-BEGIN#`n" + $ps1
$out = $out -replace "`r?`n", "`r`n"

$dist = Join-Path $PSScriptRoot 'dist'
New-Item -ItemType Directory -Path $dist -Force | Out-Null
$target = Join-Path $dist 'SystemCleanerPro.bat'
[IO.File]::WriteAllText($target, $out, [Text.Encoding]::ASCII)
"Built $target"
