#Requires -RunAsAdministrator
<#
.SYNOPSIS
    System Cleaner Pro - One-click Windows cache & junk cleaner
.DESCRIPTION
    Double-click the shortcut, approve the Administrator prompt, and it cleans
    automatically - no menu, no questions. It shows live progress and a final
    summary, then closes itself. A timestamped log is saved to your Desktop.

    Default (one-click) run = DEEP, safe scope:
      temp / %temp% / system temp, browser caches (Chrome, Edge, Brave, Firefox,
      Arc, Vivaldi, Opera/GX), recent files, DNS, crash dumps, Windows Update
      cache, delivery optimization, recycle bin, dev/AI/CLI caches, app caches,
      print queue, more. It ends with a read-only health report that shows what
      else makes the laptop slow.
    It keeps the small caches that make Windows fast (Prefetch, thumbnails, fonts,
    shaders, Defender scan data). Only -Mode Full resets them.
    It deliberately SKIPS the destructive operations (DISM, event-log wipe,
    Windows.old, restore-point cleanup, SFC). Those remain available only via the
    explicit -Mode Full switch for advanced users running it manually.
    Features:
      - Space measurement before/after with per-category breakdown
      - Timestamped log files for every run
      - Safe: try/catch around every operation, Test-Path before every delete
.PARAMETER Mode
    Advanced override. Quick, Deep, or Full. If omitted, runs Deep automatically
    (the one-click default). The desktop shortcut passes nothing, so it runs Deep.
.PARAMETER DryRun
    Preview only. Shows what the selected mode would delete and the space it would
    free. Deletes nothing and does not stop services. Only the log file is written.
.NOTES
    Author : Diwakar (github.com/Diwak4r)
    Version: 3.1.0
    Safe   : Never touches System32, WinSxS, registry hives, credentials, boot files

    DISCLAIMER: This tool is provided "AS IS", without warranty of any kind. It
    deletes cache/temporary files. You run it at your own risk. The developer is
    NOT responsible or liable for any data loss, damage, or any consequence
    arising from its use. By running it you accept full responsibility.
#>

param(
    [ValidateSet("Quick", "Deep", "Full")]
    [string]$Mode,
    [switch]$DryRun
)

# ============================================================================
# CONFIGURATION
# ============================================================================

$Script:Version          = "3.1.0"
# GetFolderPath also finds a Desktop that OneDrive moved
$Script:DesktopDir       = [Environment]::GetFolderPath('Desktop')
if (-not $Script:DesktopDir) { $Script:DesktopDir = Join-Path $env:USERPROFILE "Desktop" }
$Script:LogDir           = Join-Path $Script:DesktopDir "CleanerLogs"
$Script:Timestamp        = Get-Date -Format "yyyy-MM-dd_HHmmss"
$Script:LogFile          = Join-Path $Script:LogDir "SystemCleaner_$($Script:Timestamp).log"
$Script:TotalBytesFreed  = [long]0
$Script:CategoryResults  = [System.Collections.ArrayList]::new()
$Script:Errors           = [System.Collections.ArrayList]::new()
$Script:StartTime        = Get-Date
$Script:SysDrive         = $env:SystemDrive.TrimEnd(':')
$Script:ServiceFailed    = $false
$Script:DriveFreeBefore  = (Get-PSDrive $Script:SysDrive).Free

# ============================================================================
# LOGGING and OUTPUT HELPERS
# ============================================================================

function Initialize-Log {
    if (-not (Test-Path $Script:LogDir)) {
        New-Item -ItemType Directory -Path $Script:LogDir -Force | Out-Null
    }
    $header = @"
================================================================================
  SYSTEM CLEANER PRO - LOG
  Version : $($Script:Version)
  Date    : $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")
  Computer: $env:COMPUTERNAME
  User    : $env:USERNAME
  OS      : $((Get-CimInstance Win32_OperatingSystem).Caption)
  Mode    : $Mode$(if ($DryRun) { " (PREVIEW - nothing deleted)" })
================================================================================

"@
    Set-Content -Path $Script:LogFile -Value $header -Encoding UTF8
}

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts = Get-Date -Format "HH:mm:ss"
    $line = "[$ts] [$Level] $Message"
    Add-Content -Path $Script:LogFile -Value $line -Encoding UTF8
}

function Write-Status {
    param(
        [string]$Message,
        [string]$Status = "INFO",
        [long]$BytesFreed = 0
    )
    $color = switch ($Status) {
        "OK"   { "Green" }
        "SKIP" { "DarkYellow" }
        "WARN" { "Yellow" }
        "FAIL" { "Red" }
        "INFO" { "Cyan" }
        default { "White" }
    }

    $prefix = switch ($Status) {
        "OK"   { "[OK]  " }
        "SKIP" { "[SKIP]" }
        "WARN" { "[WARN]" }
        "FAIL" { "[FAIL]" }
        "INFO" { "[INFO]" }
        default { "      " }
    }

    $sizeStr = ""
    if ($BytesFreed -gt 0) {
        $sizeStr = "  ($(Format-Size $BytesFreed))"
    }
    if ($DryRun -and $Status -eq "OK") {
        $color = "Magenta"
        $prefix = "[DRY] "
        if ($BytesFreed -gt 0) { $sizeStr = "  (would free $(Format-Size $BytesFreed))" }
    }

    Write-Host "   $prefix " -ForegroundColor $color -NoNewline
    Write-Host "$Message$sizeStr"
    Write-Log "$prefix $Message$sizeStr" $Status
}

function Skip-InDryRun {
    <# For steps that cannot be previewed. Returns $true when the step must not run. #>
    param([string]$Name)
    if (-not $DryRun) { return $false }
    Write-Status "$Name - not run in preview" "SKIP"
    return $true
}

function Test-NativeSuccess {
    <# Checks the exit code of the last native command. Records a failure. #>
    param([string]$Name, [int[]]$OkCodes = @(0))
    $code = $LASTEXITCODE
    if ($OkCodes -contains $code) { return $true }
    [void]$Script:Errors.Add("$Name failed (exit code $code)")
    return $false
}

function Write-SectionHeader {
    param([string]$StepNum, [string]$Title)
    Write-Host ""
    Write-Host "  [$StepNum] $Title" -ForegroundColor White
    Write-Host "  $('-' * ($Title.Length + $StepNum.Length + 4))" -ForegroundColor DarkGray
    Write-Log "--- [$StepNum] $Title ---"
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1GB) { return "{0:N2} GB" -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return "{0:N2} MB" -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return "{0:N2} KB" -f ($Bytes / 1KB) }
    return "$Bytes B"
}

function Format-Duration {
    param([TimeSpan]$Duration)
    $text = "$($Duration.Minutes)m $($Duration.Seconds)s"
    if ($Duration.TotalHours -ge 1) { $text = "$([math]::Floor($Duration.TotalHours))h $text" }
    return $text
}

# ============================================================================
# SPACE MEASUREMENT HELPERS
# ============================================================================

function Get-FolderSize {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return 0 }
    try {
        $size = (Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue |
                 Measure-Object -Property Length -Sum -ErrorAction SilentlyContinue).Sum
        if ($null -eq $size) { return 0 }
        return [long]$size
    } catch {
        return 0
    }
}

function Get-FileSize {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return 0 }
    try {
        return [long](Get-Item $Path -Force -ErrorAction SilentlyContinue).Length
    } catch {
        return 0
    }
}

function Add-CategoryResult {
    param([string]$Category, [long]$BytesFreed, [string]$Status = "OK")
    $Script:TotalBytesFreed += $BytesFreed
    [void]$Script:CategoryResults.Add([PSCustomObject]@{
        Category   = $Category
        BytesFreed = $BytesFreed
        SizeStr    = Format-Size $BytesFreed
        Status     = $Status
    })
}

# ============================================================================
# CLEANING HELPERS
# ============================================================================

function Remove-Target {
    <# Deletes one file or folder. Returns the bytes freed (or, with -DryRun, the
       bytes that a real run would try to free). Locked items are skipped. #>
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return [long]0 }
    $size = [long]0
    $isDir = $false
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        $isDir = $item.PSIsContainer
        $size = if ($isDir) { [long](Get-FolderSize $Path) } else { [long]$item.Length }
        if ($DryRun) { return $size }
        Remove-Item -LiteralPath $Path -Recurse:$isDir -Force -ErrorAction Stop
        return $size
    } catch {
        # Locked or in use. A folder can be partly deleted: count only what is gone.
        if ($isDir) { return [long][math]::Max(0, $size - (Get-FolderSize $Path)) }
        return [long]0
    }
}

function Remove-FolderContents {
    param(
        [string]$Path,
        [string]$Filter = "*",
        [switch]$Recurse
    )
    $freed = [long]0
    if (-not (Test-Path $Path)) { return $freed }
    try {
        $items = Get-ChildItem -Path $Path -Filter $Filter -Recurse:$Recurse -Force -ErrorAction SilentlyContinue
        foreach ($item in $items) {
            $freed += Remove-Target $item.FullName
        }
    } catch {
        # Folder inaccessible - skip
    }
    return $freed
}

function Remove-PathContents {
    <# Deletes all files and subdirectories inside a folder. Returns bytes freed. #>
    param([string]$Path)
    $freed = [long]0
    if (-not (Test-Path -LiteralPath $Path)) { return $freed }
    Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $freed += Remove-Target $_.FullName
    }
    return $freed
}

function Stop-ServiceSafe {
    <# Returns $true when the service was running, so the caller must start it again. #>
    param([string]$Name)
    if ($DryRun) { return $false }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running') { return $false }
    try {
        Stop-Service -Name $Name -Force -ErrorAction Stop
        $timeout = 0
        while ((Get-Service $Name).Status -ne 'Stopped' -and $timeout -lt 15) {
            Start-Sleep -Seconds 1; $timeout++
        }
    } catch {}
    return $true
}

function Start-ServiceSafe {
    param([string]$Name)
    try {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') {
            Start-Service -Name $Name -ErrorAction Stop
        }
    } catch {
        $Script:ServiceFailed = $true
        [void]$Script:Errors.Add("Service $Name did not restart")
    }
}

# ============================================================================
# PROCESS DETECTION
# ============================================================================

function Test-ProcessRunning {
    param([string]$ProcessName)
    return $null -ne (Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)
}

function Get-RunningApps {
    $apps = @()
    $checks = @{
        "chrome"    = "Google Chrome"
        "msedge"    = "Microsoft Edge"
        "brave"     = "Brave Browser"
        "firefox"   = "Mozilla Firefox"
        "discord"   = "Discord"
        "Spotify"   = "Spotify"
        "Teams"     = "Microsoft Teams"
        "Code"      = "VS Code"
    }
    foreach ($proc in $checks.Keys) {
        if (Test-ProcessRunning $proc) {
            $apps += $checks[$proc]
        }
    }
    return $apps
}

# ============================================================================
# BANNER and MENU
# ============================================================================

function Show-Banner {
    Clear-Host
    $os = (Get-CimInstance Win32_OperatingSystem)
    $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name.Trim()
    $ramGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
    $disk = Get-PSDrive $Script:SysDrive
    $diskTotal = [math]::Round(($disk.Used + $disk.Free) / 1GB, 1)
    $diskFree = [math]::Round($disk.Free / 1GB, 1)
    $diskUsedPct = [math]::Round(($disk.Used / ($disk.Used + $disk.Free)) * 100, 1)
    $uptime = (Get-Date) - $os.LastBootUpTime
    $uptimeStr = "{0}d {1}h {2}m" -f $uptime.Days, $uptime.Hours, $uptime.Minutes

    Write-Host ""
    Write-Host "  +==============================================================+" -ForegroundColor Cyan
    Write-Host "  |           " -ForegroundColor Cyan -NoNewline
    Write-Host "SYSTEM CLEANER PRO v$($Script:Version)" -ForegroundColor White -NoNewline
    Write-Host "                        |" -ForegroundColor Cyan
    Write-Host "  |           " -ForegroundColor Cyan -NoNewline
    Write-Host "Professional Windows System Cleaner" -ForegroundColor DarkGray -NoNewline
    Write-Host "              |" -ForegroundColor Cyan
    Write-Host "  +==============================================================+" -ForegroundColor Cyan
    Write-Host "  |  " -ForegroundColor Cyan -NoNewline
    Write-Host "Host   : $($env:COMPUTERNAME.PadRight(50))" -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Cyan
    Write-Host "  |  " -ForegroundColor Cyan -NoNewline
    Write-Host "OS     : $($os.Caption.PadRight(50))" -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Cyan
    Write-Host "  |  " -ForegroundColor Cyan -NoNewline
    Write-Host "CPU    : $($cpu.Substring(0, [Math]::Min($cpu.Length, 50)).PadRight(50))" -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Cyan
    Write-Host "  |  " -ForegroundColor Cyan -NoNewline
    Write-Host "RAM    : $("$ramGB GB".PadRight(50))" -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Cyan
    Write-Host "  |  " -ForegroundColor Cyan -NoNewline
    Write-Host "Disk $($Script:SysDrive) : $("$diskFree GB free / $diskTotal GB ($diskUsedPct% used)".PadRight(50))" -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Cyan
    Write-Host "  |  " -ForegroundColor Cyan -NoNewline
    Write-Host "Uptime : $($uptimeStr.PadRight(50))" -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Cyan
    Write-Host "  +==============================================================+" -ForegroundColor Cyan
    Write-Host ""
}

# ============================================================================
# QUICK MODE CLEANING FUNCTIONS
# ============================================================================

function Clean-UserTemp {
    $path = $env:TEMP
    $sizeBefore = Get-FolderSize $path
    $freed = Remove-PathContents $path
    if ($freed -gt 0) {
        Write-Status "User Temp files cleaned" "OK" $freed
    } else {
        Write-Status "User Temp - already clean" "SKIP"
    }
    Add-CategoryResult "User Temp Files" $freed
}

function Clean-SystemTemp {
    $path = Join-Path $env:SystemRoot "Temp"
    $freed = Remove-PathContents $path
    if ($freed -gt 0) {
        Write-Status "System Temp files cleaned" "OK" $freed
    } else {
        Write-Status "System Temp - already clean" "SKIP"
    }
    Add-CategoryResult "System Temp Files" $freed
}

function Clean-BrowserCaches {
    $totalFreed = [long]0

    # --- Browser definitions ---
    $browsers = @(
        @{
            Name = "Google Chrome"
            Base = Join-Path $env:LOCALAPPDATA "Google\Chrome\User Data"
            Process = "chrome"
        },
        @{
            Name = "Microsoft Edge"
            Base = Join-Path $env:LOCALAPPDATA "Microsoft\Edge\User Data"
            Process = "msedge"
        },
        @{
            Name = "Brave Browser"
            Base = Join-Path $env:LOCALAPPDATA "BraveSoftware\Brave-Browser\User Data"
            Process = "brave"
        },
        @{
            Name = "Arc"
            Base = Join-Path $env:LOCALAPPDATA "Arc\User Data"
            Process = "Arc"
        },
        @{
            Name = "Vivaldi"
            Base = Join-Path $env:LOCALAPPDATA "Vivaldi\User Data"
            Process = "vivaldi"
        }
    )

    $cacheDirs = @("Cache", "Code Cache", "GPUCache", "Service Worker", "Session Storage",
                   "blob_storage", "GrShaderCache", "ShaderCache", "DawnGraphiteCache",
                   "DawnWebGPUCache", "GrShaderCache", "GraphiteDawnCache")

    foreach ($browser in $browsers) {
        $basePath = $browser.Base
        if (-not (Test-Path $basePath)) { continue }

        $browserFreed = [long]0

        # Find all profiles (Default, Profile 1, Profile 2, etc.)
        $profiles = @("Default")
        $profiles += (Get-ChildItem -Path $basePath -Directory -Filter "Profile *" -ErrorAction SilentlyContinue).Name

        foreach ($profile in $profiles) {
            foreach ($cacheDir in $cacheDirs) {
                $cachePath = Join-Path $basePath "$profile\$cacheDir"
                $browserFreed += Remove-PathContents $cachePath
            }
        }

        # Top-level caches (not per-profile)
        foreach ($topCache in @("ShaderCache", "GrShaderCache")) {
            $topPath = Join-Path $basePath $topCache
            $browserFreed += Remove-PathContents $topPath
        }

        if ($browserFreed -gt 0) {
            Write-Status "$($browser.Name) cache cleaned" "OK" $browserFreed
        } else {
            Write-Status "$($browser.Name) - no cache found" "SKIP"
        }
        $totalFreed += $browserFreed
    }

    # --- Firefox (different structure) ---
    $ffProfiles = Join-Path $env:LOCALAPPDATA "Mozilla\Firefox\Profiles"
    if (Test-Path $ffProfiles) {
        $ffFreed = [long]0
        Get-ChildItem -Path $ffProfiles -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            foreach ($subDir in @("cache2", "jumpListCache", "OfflineCache", "startupCache", "thumbnails")) {
                $ffFreed += Remove-PathContents (Join-Path $_.FullName $subDir)
            }
        }
        if ($ffFreed -gt 0) {
            Write-Status "Mozilla Firefox cache cleaned" "OK" $ffFreed
        } else {
            Write-Status "Firefox - no cache found" "SKIP"
        }
        $totalFreed += $ffFreed
    }

    # --- Opera / Opera GX (Chromium engine, but the "Stable" folder IS the profile) ---
    $operaStables = @(
        @{ Name = "Opera";    Path = Join-Path $env:APPDATA "Opera Software\Opera Stable" },
        @{ Name = "Opera GX"; Path = Join-Path $env:APPDATA "Opera Software\Opera GX Stable" }
    )
    foreach ($opera in $operaStables) {
        if (-not (Test-Path $opera.Path)) { continue }
        $opFreed = [long]0
        foreach ($cacheDir in $cacheDirs) {
            $opFreed += Remove-PathContents (Join-Path $opera.Path $cacheDir)
        }
        # Opera keeps a separate on-disk Cache under LOCALAPPDATA too
        $opFreed += Remove-PathContents (Join-Path $env:LOCALAPPDATA "$($opera.Name -replace ' ','') Software\Cache")
        if ($opFreed -gt 0) {
            Write-Status "$($opera.Name) cache cleaned" "OK" $opFreed
        } else {
            Write-Status "$($opera.Name) - no cache found" "SKIP"
        }
        $totalFreed += $opFreed
    }

    Add-CategoryResult "Browser Caches" $totalFreed
}

function Clean-CrashDumps {
    $freed = [long]0
    $paths = @(
        (Join-Path $env:LOCALAPPDATA "CrashDumps"),
        (Join-Path $env:LOCALAPPDATA "Microsoft\Windows\WER"),
        (Join-Path $env:ProgramData "Microsoft\Windows\WER\ReportArchive"),
        (Join-Path $env:ProgramData "Microsoft\Windows\WER\ReportQueue")
    )
    foreach ($p in $paths) {
        $freed += Remove-PathContents $p
    }
    if ($freed -gt 0) {
        Write-Status "Crash dumps and error reports cleaned" "OK" $freed
    } else {
        Write-Status "Crash dumps - already clean" "SKIP"
    }
    Add-CategoryResult "Crash Dumps and Error Reports" $freed
}

function Clean-ThumbnailIconCache {
    $freed = [long]0
    $explorerDir = Join-Path $env:LOCALAPPDATA "Microsoft\Windows\Explorer"
    if (Test-Path $explorerDir) {
        Get-ChildItem -Path $explorerDir -Filter "thumbcache_*" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $freed += Remove-Target $_.FullName
        }
        Get-ChildItem -Path $explorerDir -Filter "iconcache_*" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $freed += Remove-Target $_.FullName
        }
    }
    $iconDb = Join-Path $env:LOCALAPPDATA "IconCache.db"
    if (Test-Path $iconDb) {
        $freed += Remove-Target $iconDb
    }
    if ($freed -gt 0) {
        Write-Status "Thumbnail and icon cache cleared" "OK" $freed
    } else {
        Write-Status "Thumbnail cache - already clean" "SKIP"
    }
    Add-CategoryResult "Thumbnail and Icon Cache" $freed
}

function Clean-DirectXShaderCache {
    $path = Join-Path $env:LOCALAPPDATA "D3DSCache"
    $freed = Remove-PathContents $path
    if ($freed -gt 0) {
        Write-Status "DirectX shader cache cleaned" "OK" $freed
    } else {
        Write-Status "DirectX shader cache - already clean" "SKIP"
    }
    Add-CategoryResult "DirectX Shader Cache" $freed
}

function Clean-GPUShaderCaches {
    # Vendor GPU shader caches. All regenerate automatically on next use.
    $freed = [long]0
    $paths = @(
        # NVIDIA
        (Join-Path $env:LOCALAPPDATA "NVIDIA\DXCache"),
        (Join-Path $env:LOCALAPPDATA "NVIDIA\GLCache"),
        (Join-Path $env:LOCALAPPDATA "NVIDIA Corporation\NV_Cache"),
        (Join-Path $env:ProgramData "NVIDIA Corporation\NV_Cache"),
        # AMD
        (Join-Path $env:LOCALAPPDATA "AMD\DxCache"),
        (Join-Path $env:LOCALAPPDATA "AMD\DxcCache"),
        (Join-Path $env:LOCALAPPDATA "AMD\GLCache"),
        (Join-Path $env:LOCALAPPDATA "AMD\VkCache"),
        # Intel
        (Join-Path $env:LOCALAPPDATA "Intel\ShaderCache")
    )
    foreach ($p in $paths) {
        $freed += Remove-PathContents $p
    }
    if ($freed -gt 0) {
        Write-Status "GPU shader caches cleaned (NVIDIA/AMD/Intel)" "OK" $freed
    } else {
        Write-Status "GPU shader caches - already clean" "SKIP"
    }
    Add-CategoryResult "GPU Shader Caches" $freed
}

function Clean-PrintSpoolerQueue {
    # Clears stuck/queued print jobs only (*.SPL / *.SHD). Never touches drivers.
    # Requires stopping the Spooler service so the files unlock, then restarting it.
    $spoolPath = Join-Path $env:SystemRoot "System32\spool\PRINTERS"
    if (-not (Test-Path $spoolPath)) {
        Write-Status "Print queue - not present" "SKIP"
        Add-CategoryResult "Print Spooler Queue" 0
        return
    }
    $freed = [long]0
    $wasRunning = Stop-ServiceSafe "Spooler"
    try {
        foreach ($ext in @("*.SPL", "*.SHD")) {
            Get-ChildItem -Path $spoolPath -Filter $ext -Force -ErrorAction SilentlyContinue | ForEach-Object {
                $freed += Remove-Target $_.FullName
            }
        }
    } finally {
        # Restart the spooler only if it was running before (restore prior state).
        if ($wasRunning) { Start-ServiceSafe "Spooler" }
    }
    if ($freed -gt 0) {
        Write-Status "Print spooler queue cleared" "OK" $freed
    } else {
        Write-Status "Print queue - already empty" "SKIP"
    }
    Add-CategoryResult "Print Spooler Queue" $freed
}

function Clean-RecentFiles {
    # Shortcuts only. The AutomaticDestinations and CustomDestinations subfolders
    # hold pinned Quick Access folders and pinned jump list items: never delete them.
    $freed = [long]0
    $recent = Join-Path $env:APPDATA "Microsoft\Windows\Recent"
    Get-ChildItem -Path $recent -File -Filter "*.lnk" -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $freed += Remove-Target $_.FullName
    }
    if ($freed -gt 0) {
        Write-Status "Recent files list cleared" "OK" $freed
    } else {
        Write-Status "Recent files - already clean" "SKIP"
    }
    Add-CategoryResult "Recent Files List" $freed
}

function Clean-TempInternetFiles {
    $path = Join-Path $env:LOCALAPPDATA "Microsoft\Windows\INetCache"
    $freed = Remove-PathContents $path
    if ($freed -gt 0) {
        Write-Status "Temp internet files cleaned" "OK" $freed
    } else {
        Write-Status "Temp internet files - already clean" "SKIP"
    }
    Add-CategoryResult "Temp Internet Files" $freed
}

function Clean-DownloadedProgramFiles {
    $path = Join-Path $env:SystemRoot "Downloaded Program Files"
    $freed = Remove-PathContents $path
    if ($freed -gt 0) {
        Write-Status "Downloaded program files cleaned" "OK" $freed
    } else {
        Write-Status "Downloaded program files - already clean" "SKIP"
    }
    Add-CategoryResult "Downloaded Program Files" $freed
}

function Invoke-DNSFlush {
    if (Skip-InDryRun "DNS cache flush") { return }
    try {
        Clear-DnsClientCache -ErrorAction Stop
        Write-Status "DNS cache flushed" "OK"
    } catch {
        ipconfig /flushdns 2>$null | Out-Null
        if (Test-NativeSuccess "DNS flush") {
            Write-Status "DNS cache flushed (ipconfig)" "OK"
        } else {
            Write-Status "DNS flush failed" "FAIL"
        }
    }
    Add-CategoryResult "DNS Cache Flush" 0
}

function Clear-ClipboardData {
    if (Skip-InDryRun "Clipboard clear") { return }
    try {
        Set-Clipboard -Value $null -ErrorAction SilentlyContinue
        Write-Status "Clipboard cleared" "OK"
    } catch {
        Write-Status "Clipboard clear - skipped" "SKIP"
    }
    Add-CategoryResult "Clipboard" 0
}

function Clean-NotificationDB {
    $freed = [long]0
    $notifDir = Join-Path $env:LOCALAPPDATA "Microsoft\Windows\Notifications"
    if (Test-Path $notifDir) {
        foreach ($f in @("wpndatabase.db-wal", "wpndatabase.db-shm")) {
            $fp = Join-Path $notifDir $f
            if (Test-Path $fp) {
                $freed += Remove-Target $fp
            }
        }
    }
    if ($freed -gt 0) {
        Write-Status "Notification DB temp files cleaned" "OK" $freed
    } else {
        Write-Status "Notification DB - already clean" "SKIP"
    }
    Add-CategoryResult "Notification DB" $freed
}

# ============================================================================
# DEEP MODE CLEANING FUNCTIONS (includes Quick + these)
# ============================================================================

function Clean-PrefetchFiles {
    $path = Join-Path $env:SystemRoot "Prefetch"
    $freed = [long]0
    if (Test-Path $path) {
        Get-ChildItem -Path $path -Filter "*.pf" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $freed += Remove-Target $_.FullName
        }
    }
    if ($freed -gt 0) {
        Write-Status "Prefetch files cleaned" "OK" $freed
    } else {
        Write-Status "Prefetch - already clean" "SKIP"
    }
    Add-CategoryResult "Prefetch Files" $freed
}

function Clean-WindowsUpdateCache {
    $path = Join-Path $env:SystemRoot "SoftwareDistribution\Download"
    $wasRunning = Stop-ServiceSafe "wuauserv"
    $bitsWas = Stop-ServiceSafe "bits"

    try {
        $freed = Remove-PathContents $path
    } finally {
        if ($bitsWas) { Start-ServiceSafe "bits" }
        if ($wasRunning) { Start-ServiceSafe "wuauserv" }
    }

    if ($freed -gt 0) {
        Write-Status "Windows Update cache cleaned" "OK" $freed
    } else {
        Write-Status "Windows Update cache - already clean" "SKIP"
    }
    Add-CategoryResult "Windows Update Cache" $freed
}

function Clean-DeliveryOptimization {
    $path = Join-Path $env:SystemRoot "ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"
    $freed = Remove-PathContents $path
    $path2 = Join-Path $env:SystemRoot "ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Downloads"
    $freed += Remove-PathContents $path2
    if ($freed -gt 0) {
        Write-Status "Delivery Optimization cache cleaned" "OK" $freed
    } else {
        Write-Status "Delivery Optimization - already clean" "SKIP"
    }
    Add-CategoryResult "Delivery Optimization" $freed
}

function Clean-WindowsLogs {
    $freed = [long]0
    $logPaths = @(
        (Join-Path $env:SystemRoot "Logs\CBS"),
        (Join-Path $env:SystemRoot "Logs\DISM"),
        (Join-Path $env:SystemRoot "Logs\MeasuredBoot"),
        (Join-Path $env:SystemRoot "Logs\waasmedic")
    )
    foreach ($p in $logPaths) {
        if (Test-Path $p) {
            Get-ChildItem -Path $p -Filter "*.log" -Force -ErrorAction SilentlyContinue | ForEach-Object {
                $freed += Remove-Target $_.FullName
            }
            Get-ChildItem -Path $p -Filter "*.cab" -Force -ErrorAction SilentlyContinue | ForEach-Object {
                $freed += Remove-Target $_.FullName
            }
        }
    }
    # Setup logs in root
    foreach ($f in @("setupact.log", "setuperr.log")) {
        $fp = Join-Path $env:SystemRoot $f
        if (Test-Path $fp) {
            $freed += Remove-Target $fp
        }
    }
    if ($freed -gt 0) {
        Write-Status "Windows log files cleaned" "OK" $freed
    } else {
        Write-Status "Windows logs - already clean" "SKIP"
    }
    Add-CategoryResult "Windows Log Files" $freed
}

function Clean-MemoryDumps {
    $freed = [long]0
    $dmp = Join-Path $env:SystemRoot "MEMORY.DMP"
    if (Test-Path $dmp) {
        $freed += Remove-Target $dmp
    }
    $miniDir = Join-Path $env:SystemRoot "Minidump"
    $freed += Remove-PathContents $miniDir
    $lkr = Join-Path $env:SystemRoot "LiveKernelReports"
    $freed += Remove-PathContents $lkr

    if ($freed -gt 0) {
        Write-Status "Memory dumps cleaned" "OK" $freed
    } else {
        Write-Status "Memory dumps - none found" "SKIP"
    }
    Add-CategoryResult "Memory Dumps" $freed
}

function Clean-RecycleBin {
    if ($DryRun) {
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $size = [long]0
        foreach ($drive in (Get-PSDrive -PSProvider FileSystem)) {
            $size += Get-FolderSize (Join-Path $drive.Root "`$Recycle.Bin\$sid")
        }
        Write-Status "Recycle Bin" "OK" $size
        Add-CategoryResult "Recycle Bin" $size
        return
    }
    try {
        $sizeBefore = (Get-PSDrive $Script:SysDrive).Free
        Clear-RecycleBin -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        $sizeAfter = (Get-PSDrive $Script:SysDrive).Free
        $freed = [math]::Max(0, $sizeAfter - $sizeBefore)
        if ($freed -gt 0) {
            Write-Status "Recycle Bin emptied" "OK" $freed
        } else {
            Write-Status "Recycle Bin - already empty" "SKIP"
        }
        Add-CategoryResult "Recycle Bin" $freed
    } catch {
        Write-Status "Recycle Bin - skipped" "SKIP"
        Add-CategoryResult "Recycle Bin" 0
    }
}

function Clean-FontCache {
    $freed = [long]0
    $fontCachePath = Join-Path $env:SystemRoot "ServiceProfiles\LocalService\AppData\Local\FontCache"
    $wasRunning = Stop-ServiceSafe "FontCache"
    try {
        $freed += Remove-PathContents $fontCachePath
        $fc3 = Join-Path $env:SystemRoot "ServiceProfiles\LocalService\AppData\Local\FontCache-S*"
        Get-ChildItem $fc3 -ErrorAction SilentlyContinue | ForEach-Object {
            $freed += Remove-PathContents $_.FullName
        }
    } finally {
        if ($wasRunning) { Start-ServiceSafe "FontCache" }
    }
    if ($freed -gt 0) {
        Write-Status "Font cache cleaned" "OK" $freed
    } else {
        Write-Status "Font cache - already clean" "SKIP"
    }
    Add-CategoryResult "Font Cache" $freed
}

function Clean-WindowsStoreCache {
    if (Skip-InDryRun "Windows Store cache reset") { return }
    try {
        $sizeBefore = (Get-PSDrive $Script:SysDrive).Free
        Start-Process "wsreset.exe" -WindowStyle Hidden -Wait -ErrorAction Stop
        Start-Sleep -Seconds 2
        $sizeAfter = (Get-PSDrive $Script:SysDrive).Free
        $freed = [math]::Max(0, $sizeAfter - $sizeBefore)
        Write-Status "Windows Store cache reset" "OK" $freed
        Add-CategoryResult "Windows Store Cache" $freed
    } catch {
        Write-Status "Windows Store cache - skipped" "SKIP"
        Add-CategoryResult "Windows Store Cache" 0
    }
}

function Clean-DefenderScanData {
    $freed = [long]0
    $paths = @(
        (Join-Path $env:ProgramData "Microsoft\Windows Defender\Scans\History"),
        (Join-Path $env:ProgramData "Microsoft\Windows Defender\Scans\MetaStore")
    )
    foreach ($p in $paths) {
        $freed += Remove-PathContents $p
    }
    $scanDir = Join-Path $env:ProgramData "Microsoft\Windows Defender\Scans"
    if (Test-Path $scanDir) {
        Get-ChildItem -Path $scanDir -Filter "mpcache-*" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $freed += Remove-Target $_.FullName
        }
    }
    if ($freed -gt 0) {
        Write-Status "Defender old scan data cleaned" "OK" $freed
    } else {
        Write-Status "Defender scan data - already clean" "SKIP"
    }
    Add-CategoryResult "Windows Defender Scan Data" $freed
}

function Clean-BITSCache {
    if (Skip-InDryRun "BITS transfer cache reset") { return }
    try {
        $null = bitsadmin /reset /allusers 2>$null
        if (Test-NativeSuccess "BITS reset") {
            Write-Status "BITS transfer cache reset" "OK"
        } else {
            Write-Status "BITS transfer cache reset failed" "FAIL"
        }
    } catch {
        Write-Status "BITS cache - skipped" "SKIP"
    }
    Add-CategoryResult "BITS Transfer Cache" 0
}

function Invoke-SSDTrim {
    if (Skip-InDryRun "SSD TRIM") { return }
    try {
        Optimize-Volume -DriveLetter $Script:SysDrive -ReTrim -ErrorAction Stop
        Write-Status "SSD TRIM optimization complete" "OK"
    } catch {
        try {
            defrag "$($Script:SysDrive):" /O 2>$null | Out-Null
            if (Test-NativeSuccess "SSD TRIM") {
                Write-Status "SSD TRIM optimization complete (defrag)" "OK"
            } else {
                Write-Status "SSD TRIM failed" "FAIL"
            }
        } catch {
            Write-Status "SSD TRIM - skipped" "SKIP"
        }
    }
    Add-CategoryResult "SSD TRIM" 0
}

# --- Developer Caches ---

function Clean-DeveloperCaches {
    $totalFreed = [long]0

    # npm cache (current default is LOCALAPPDATA; old npm versions used APPDATA)
    foreach ($npmCache in @((Join-Path $env:LOCALAPPDATA "npm-cache"), (Join-Path $env:APPDATA "npm-cache"))) {
        if (Test-Path $npmCache) {
            $freed = Remove-PathContents $npmCache
            if ($freed -gt 0) { Write-Status "npm cache cleaned" "OK" $freed }
            $totalFreed += $freed
        }
    }

    # Electron download caches and Go build cache
    $buildCaches = @(
        @{ Name = "Electron";         Path = (Join-Path $env:LOCALAPPDATA "electron\Cache") },
        @{ Name = "electron-builder"; Path = (Join-Path $env:LOCALAPPDATA "electron-builder\Cache") },
        @{ Name = "Go build";         Path = (Join-Path $env:LOCALAPPDATA "go-build") }
    )
    foreach ($c in $buildCaches) {
        if (Test-Path $c.Path) {
            $freed = Remove-PathContents $c.Path
            if ($freed -gt 0) { Write-Status "$($c.Name) cache cleaned" "OK" $freed }
            $totalFreed += $freed
        }
    }

    # pip cache
    $pipCache = Join-Path $env:LOCALAPPDATA "pip\cache"
    if (Test-Path $pipCache) {
        $freed = Remove-PathContents $pipCache
        if ($freed -gt 0) { Write-Status "pip cache cleaned" "OK" $freed }
        $totalFreed += $freed
    }

    # yarn cache
    $yarnCache = Join-Path $env:LOCALAPPDATA "Yarn\Cache"
    if (Test-Path $yarnCache) {
        $freed = Remove-PathContents $yarnCache
        if ($freed -gt 0) { Write-Status "Yarn cache cleaned" "OK" $freed }
        $totalFreed += $freed
    }

    # NuGet cache
    $nugetCache = Join-Path $env:LOCALAPPDATA "NuGet\v3-cache"
    if (Test-Path $nugetCache) {
        $freed = Remove-PathContents $nugetCache
        if ($freed -gt 0) { Write-Status "NuGet cache cleaned" "OK" $freed }
        $totalFreed += $freed
    }

    # Gradle cache
    $gradleCache = Join-Path $env:USERPROFILE ".gradle\caches"
    if (Test-Path $gradleCache) {
        $freed = Remove-PathContents $gradleCache
        if ($freed -gt 0) { Write-Status "Gradle cache cleaned" "OK" $freed }
        $totalFreed += $freed
    }

    # Maven cache
    $mavenCache = Join-Path $env:USERPROFILE ".m2\repository"
    if (Test-Path $mavenCache) {
        $freed = Remove-PathContents $mavenCache
        if ($freed -gt 0) { Write-Status "Maven cache cleaned" "OK" $freed }
        $totalFreed += $freed
    }

    # Composer cache (PHP)
    $composerCache = Join-Path $env:LOCALAPPDATA "Composer\cache"
    if (Test-Path $composerCache) {
        $freed = Remove-PathContents $composerCache
        if ($freed -gt 0) { Write-Status "Composer cache cleaned" "OK" $freed }
        $totalFreed += $freed
    }

    # pnpm cache
    $pnpmCache = Join-Path $env:LOCALAPPDATA "pnpm-cache"
    if (Test-Path $pnpmCache) {
        $freed = Remove-PathContents $pnpmCache
        if ($freed -gt 0) { Write-Status "pnpm cache cleaned" "OK" $freed }
        $totalFreed += $freed
    }

    if ($totalFreed -eq 0) {
        Write-Status "Developer caches - none found or already clean" "SKIP"
    }
    Add-CategoryResult "Developer Tool Caches" $totalFreed
}

# --- AI & CLI Tool Caches (model weights, inference caches, agent temp data) ---

function Clean-AICliCaches {
    $totalFreed = [long]0

    # Hugging Face caches (safe to re-download). Never clean the parent folder:
    # .cache\huggingface also holds the login files "token" and "stored_tokens".
    $hfPaths = @(
        (Join-Path $env:USERPROFILE ".cache\huggingface\hub"),
        (Join-Path $env:USERPROFILE ".cache\huggingface\datasets"),
        (Join-Path $env:USERPROFILE ".cache\huggingface\xet"),
        (Join-Path $env:USERPROFILE ".cache\huggingface\assets"),
        (Join-Path $env:USERPROFILE ".cache\torch"),
        (Join-Path $env:USERPROFILE ".cache\claude"),
        (Join-Path $env:USERPROFILE ".cache\puppeteer"),
        (Join-Path $env:USERPROFILE ".cache\ms-playwright-graal")
    )
    foreach ($p in $hfPaths) {
        if (Test-Path $p) {
            $freed = Remove-PathContents $p
            if ($freed -gt 0) { Write-Status "Cache cleaned: $(Split-Path -Leaf $p)" "OK" $freed }
            $totalFreed += $freed
        }
    }

    # Ollama blob temp + partial downloads (models dir untouched)
    $ollamaTmp = Join-Path $env:LOCALAPPDATA "Ollama\tests\cachedir"
    if (Test-Path $ollamaTmp) {
        $freed = Remove-PathContents $ollamaTmp
        if ($freed -gt 0) { Write-Status "Ollama test cache cleaned" "OK" $freed }
        $totalFreed += $freed
    }

    # pip tools: uv, ruff, mypy, pytest caches
    $pyToolPaths = @(
        (Join-Path $env:LOCALAPPDATA "uv\cache"),
        (Join-Path $env:LOCALAPPDATA "ruff"),
        (Join-Path $env:LOCALAPPDATA "mypy"),
        (Join-Path $env:LOCALAPPDATA "pytest")
    )
    $pyFreed = [long]0
    foreach ($p in $pyToolPaths) {
        if (Test-Path $p) { $pyFreed += Remove-PathContents $p }
    }
    if ($pyFreed -gt 0) {
        Write-Status "Python tool caches (uv/ruff/mypy/pytest) cleaned" "OK" $pyFreed
        $totalFreed += $pyFreed
    }

    # Playwright browser builds are big; only prune stale marker files, not browsers in use
    $pwCache = Join-Path $env:USERPROFILE "AppData\Local\ms-playwright"
    if (Test-Path $pwCache) {
        $freed = [long]0
        Get-ChildItem $pwCache -Directory -Filter "*.tmp" -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $freed += Remove-PathContents $_.FullName
        }
        if ($freed -gt 0) { Write-Status "Playwright temp builds cleaned" "OK" $freed }
        $totalFreed += $freed
    }

    # Node-based CLI agents: ts-node, eslint, turbo, vitest, jest temp caches
    $jsToolPaths = @(
        (Join-Path $env:LOCALAPPDATA "eslint"),
        (Join-Path $env:LOCALAPPDATA "turbo"),
        (Join-Path $env:USERPROFILE ".ts-node")
    )
    $jsFreed = [long]0
    foreach ($p in $jsToolPaths) {
        if (Test-Path $p) { $jsFreed += Remove-PathContents $p }
    }
    if ($jsFreed -gt 0) {
        Write-Status "JS tool caches (eslint/turbo/ts-node) cleaned" "OK" $jsFreed
        $totalFreed += $jsFreed
    }

    if ($totalFreed -eq 0) {
        Write-Status "AI/CLI caches - none found or already clean" "SKIP"
    }
    Add-CategoryResult "AI and CLI Tool Caches" $totalFreed
}

# --- Application Caches ---

function Clean-ApplicationCaches {
    $totalFreed = [long]0

    # VS Code
    $vscodePaths = @(
        (Join-Path $env:APPDATA "Code\Cache"),
        (Join-Path $env:APPDATA "Code\CachedData"),
        (Join-Path $env:APPDATA "Code\CachedExtensions"),
        (Join-Path $env:APPDATA "Code\CachedExtensionVSIXs"),
        (Join-Path $env:APPDATA "Code\Code Cache"),
        (Join-Path $env:APPDATA "Code\GPUCache"),
        (Join-Path $env:APPDATA "Code\Service Worker\CacheStorage"),
        (Join-Path $env:APPDATA "Code\logs")
    )
    $vscFreed = [long]0
    foreach ($p in $vscodePaths) {
        $vscFreed += Remove-PathContents $p
    }
    if ($vscFreed -gt 0) {
        Write-Status "VS Code cache cleaned" "OK" $vscFreed
        $totalFreed += $vscFreed
    }

    # Discord
    $discordPaths = @(
        (Join-Path $env:APPDATA "discord\Cache"),
        (Join-Path $env:APPDATA "discord\Code Cache"),
        (Join-Path $env:APPDATA "discord\GPUCache")
    )
    $discFreed = [long]0
    foreach ($p in $discordPaths) {
        $discFreed += Remove-PathContents $p
    }
    if ($discFreed -gt 0) {
        Write-Status "Discord cache cleaned" "OK" $discFreed
        $totalFreed += $discFreed
    }

    # Spotify
    $spotifyCache = Join-Path $env:LOCALAPPDATA "Spotify\Storage"
    if (Test-Path $spotifyCache) {
        $freed = Remove-PathContents $spotifyCache
        if ($freed -gt 0) {
            Write-Status "Spotify cache cleaned" "OK" $freed
            $totalFreed += $freed
        }
    }

    # Microsoft Teams (new version). Cache folders only: the rest of LocalCache
    # holds the sign-in and settings.
    $teamsNewFreed = [long]0
    foreach ($d in @("Cache", "Code Cache", "GPUCache")) {
        $teamsNewCache = Join-Path $env:LOCALAPPDATA "Packages\MSTeams_*\LocalCache\Microsoft\MSTeams\EBWebView\*\$d"
        Get-Item $teamsNewCache -ErrorAction SilentlyContinue | ForEach-Object {
            $teamsNewFreed += Remove-PathContents $_.FullName
        }
    }
    if ($teamsNewFreed -gt 0) {
        Write-Status "Teams cache cleaned" "OK" $teamsNewFreed
        $totalFreed += $teamsNewFreed
    }
    # Microsoft Teams (old version)
    $teamsOldPaths = @(
        (Join-Path $env:APPDATA "Microsoft\Teams\Cache"),
        (Join-Path $env:APPDATA "Microsoft\Teams\blob_storage"),
        (Join-Path $env:APPDATA "Microsoft\Teams\GPUCache"),
        (Join-Path $env:APPDATA "Microsoft\Teams\tmp")
    )
    $teamsFreed = [long]0
    foreach ($p in $teamsOldPaths) {
        $teamsFreed += Remove-PathContents $p
    }
    if ($teamsFreed -gt 0) {
        Write-Status "Teams (classic) cache cleaned" "OK" $teamsFreed
        $totalFreed += $teamsFreed
    }

    # Adobe
    $adobeCache = Join-Path $env:LOCALAPPDATA "Adobe"
    if (Test-Path $adobeCache) {
        $adobeFreed = [long]0
        Get-ChildItem $adobeCache -Directory -Recurse -Filter "*Cache*" -ErrorAction SilentlyContinue | ForEach-Object {
            $adobeFreed += Remove-PathContents $_.FullName
        }
        if ($adobeFreed -gt 0) {
            Write-Status "Adobe cache cleaned" "OK" $adobeFreed
            $totalFreed += $adobeFreed
        }
    }

    # Steam (download cache only, not games)
    $steamCache = Join-Path ${env:ProgramFiles(x86)} "Steam\appcache"
    if (Test-Path $steamCache) {
        $freed = Remove-PathContents $steamCache
        if ($freed -gt 0) {
            Write-Status "Steam app cache cleaned" "OK" $freed
            $totalFreed += $freed
        }
    }

    # Java webcache
    $javaCache = Join-Path $env:LOCALAPPDATA "Sun\Java\Deployment\cache"
    if (Test-Path $javaCache) {
        $freed = Remove-PathContents $javaCache
        if ($freed -gt 0) {
            Write-Status "Java cache cleaned" "OK" $freed
            $totalFreed += $freed
        }
    }

    # Electron app caches (Claude, Cursor, Slack, WhatsApp, Postman, Obsidian)
    $electronApps = @(
        @{ Name = "Claude";    Base = (Join-Path $env:APPDATA "Claude");   Dirs = @("Cache", "Code Cache", "GPUCache") },
        @{ Name = "Cursor";    Base = (Join-Path $env:APPDATA "Cursor");   Dirs = @("Cache", "CachedData", "Code Cache", "GPUCache", "logs") },
        @{ Name = "Slack";     Base = (Join-Path $env:APPDATA "Slack");    Dirs = @("Cache", "Code Cache", "GPUCache", "Service Worker\CacheStorage") },
        @{ Name = "WhatsApp";  Base = (Join-Path $env:LOCALAPPDATA "WhatsApp"); Dirs = @("Cache", "Code Cache", "GPUCache") },
        @{ Name = "Postman";   Base = (Join-Path $env:APPDATA "Postman");  Dirs = @("Cache", "Code Cache", "GPUCache", "logs") },
        @{ Name = "Obsidian";  Base = (Join-Path $env:APPDATA "obsidian"); Dirs = @("Cache", "Code Cache", "GPUCache") }
    )
    foreach ($app in $electronApps) {
        $appFreed = [long]0
        foreach ($d in $app.Dirs) {
            $p = Join-Path $app.Base $d
            if (Test-Path $p) { $appFreed += Remove-PathContents $p }
        }
        if ($appFreed -gt 0) {
            Write-Status "$($app.Name) cache cleaned" "OK" $appFreed
            $totalFreed += $appFreed
        }
    }

    if ($totalFreed -eq 0) {
        Write-Status "Application caches - none found or already clean" "SKIP"
    }
    Add-CategoryResult "Application Caches" $totalFreed
}

# ============================================================================
# FULL MODE CLEANING FUNCTIONS (includes Deep + these)
# ============================================================================

function Invoke-DISMCleanup {
    if (Skip-InDryRun "DISM component cleanup") { return }
    Write-Status "Running DISM component cleanup (this may take a few minutes)..." "INFO"
    try {
        $sizeBefore = (Get-PSDrive $Script:SysDrive).Free
        $null = Dism.exe /Online /Cleanup-Image /StartComponentCleanup 2>$null
        # 3010 = success, restart required
        if (-not (Test-NativeSuccess "DISM cleanup" @(0, 3010))) {
            Write-Status "DISM cleanup failed" "FAIL"
            Add-CategoryResult "DISM Component Cleanup" 0 "FAIL"
            return
        }
        $sizeAfter = (Get-PSDrive $Script:SysDrive).Free
        $freed = [math]::Max(0, $sizeAfter - $sizeBefore)
        Write-Status "DISM component cleanup complete" "OK" $freed
        Add-CategoryResult "DISM Component Cleanup" $freed
    } catch {
        Write-Status "DISM cleanup failed: $($_.Exception.Message)" "FAIL"
        [void]$Script:Errors.Add("DISM cleanup failed")
        Add-CategoryResult "DISM Component Cleanup" 0 "FAIL"
    }
}

function Clean-EventLogs {
    if (Skip-InDryRun "Event log clear") { return }
    Write-Host ""
    Write-Host "  [!] Clear ALL Windows event logs?" -ForegroundColor Yellow
    Write-Host "      This removes the full history, including recent and security records." -ForegroundColor DarkYellow
    Write-Host "      [Y] Yes  [N] No: " -ForegroundColor White -NoNewline
    $confirm = Read-Host
    if ($confirm -notin @("Y", "y", "Yes", "yes")) {
        Write-Status "Event logs - skipped by user" "SKIP"
        Add-CategoryResult "Event Logs" 0 "SKIP"
        return
    }

    try {
        $sizeBefore = (Get-PSDrive $Script:SysDrive).Free
        $logs = @(wevtutil el 2>$null)
        if (-not (Test-NativeSuccess "Event log list")) {
            Write-Status "Event log cleanup failed" "FAIL"
            Add-CategoryResult "Event Logs" 0 "FAIL"
            return
        }
        $cleared = 0
        foreach ($log in $logs) {
            wevtutil cl "$log" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $cleared++ }
        }
        $sizeAfter = (Get-PSDrive $Script:SysDrive).Free
        $freed = [math]::Max(0, $sizeAfter - $sizeBefore)
        # Windows protects some logs, so a partial result is normal.
        if ($cleared -gt 0) {
            Write-Status "Event logs cleared: $cleared of $($logs.Count)" "OK" $freed
            Add-CategoryResult "Event Logs" $freed
        } else {
            [void]$Script:Errors.Add("No event log could be cleared")
            Write-Status "Event log cleanup failed" "FAIL"
            Add-CategoryResult "Event Logs" 0 "FAIL"
        }
    } catch {
        Write-Status "Event log cleanup failed" "FAIL"
        Add-CategoryResult "Event Logs" 0 "FAIL"
    }
}

function Clean-WindowsOld {
    $path = Join-Path $env:SystemDrive "Windows.old"
    if (-not (Test-Path $path)) {
        Write-Status "Windows.old - not found (skip)" "SKIP"
        Add-CategoryResult "Windows.old" 0 "SKIP"
        return
    }

    $size = Get-FolderSize $path
    if ($DryRun) {
        Write-Status "Windows.old (a real run asks first)" "OK" $size
        Add-CategoryResult "Windows.old" $size
        return
    }
    Write-Host ""
    Write-Host "  [!] Found Windows.old ($(Format-Size $size)). Remove it?" -ForegroundColor Yellow
    Write-Host "      This removes the ability to roll back to a previous Windows version." -ForegroundColor DarkYellow
    Write-Host "      [Y] Yes  [N] No: " -ForegroundColor White -NoNewline
    $confirm = Read-Host
    if ($confirm -notin @("Y", "y", "Yes", "yes")) {
        Write-Status "Windows.old - skipped by user" "SKIP"
        Add-CategoryResult "Windows.old" 0 "SKIP"
        return
    }

    try {
        takeown /f $path /r /d y 2>$null | Out-Null
        icacls $path /grant "Administrators:F" /t 2>$null | Out-Null
        Remove-Item -Path $path -Recurse -Force -ErrorAction Stop
        Write-Status "Windows.old removed" "OK" $size
        Add-CategoryResult "Windows.old" $size
    } catch {
        Write-Status "Windows.old removal failed (may need Disk Cleanup)" "WARN"
        Add-CategoryResult "Windows.old" 0 "FAIL"
    }
}

function Clean-WindowsUpgradeLeftovers {
    $freed = [long]0
    $paths = @(
        (Join-Path $env:SystemDrive '$Windows.~BT'),
        (Join-Path $env:SystemDrive '$Windows.~WS')
    )
    foreach ($p in $paths) {
        if (Test-Path $p) {
            try {
                $size = Get-FolderSize $p
                if ($DryRun) { $freed += $size; continue }
                takeown /f $p /r /d y 2>$null | Out-Null
                icacls $p /grant "Administrators:F" /t 2>$null | Out-Null
                Remove-Item -Path $p -Recurse -Force -ErrorAction Stop
                $freed += $size
            } catch {}
        }
    }
    if ($freed -gt 0) {
        Write-Status "Windows upgrade leftovers cleaned" "OK" $freed
    } else {
        Write-Status "Upgrade leftovers - none found" "SKIP"
    }
    Add-CategoryResult "Windows Upgrade Leftovers" $freed
}

function Clean-InstallerPatchCache {
    $path = Join-Path $env:SystemRoot 'Installer\$PatchCache$'
    $freed = [long]0
    if (Test-Path $path) {
        $freed = Remove-PathContents $path
    }
    if ($freed -gt 0) {
        Write-Status "Installer patch cache cleaned" "OK" $freed
    } else {
        Write-Status "Installer patch cache - already clean" "SKIP"
    }
    Add-CategoryResult "Installer Patch Cache" $freed
}

function Invoke-CleanmgrAutomated {
    if (Skip-InDryRun "Windows Disk Cleanup") { return }
    Write-Status "Running Windows Disk Cleanup (automated)..." "INFO"
    try {
        $volumeCaches = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches"
        $categories = @(
            "Active Setup Temp Folders",
            "BranchCache",
            "Delivery Optimization Files",
            "Device Driver Packages",
            "Downloaded Program Files",
            "GameNewsFiles",
            "GameStatisticsFiles",
            "GameUpdateFiles",
            "Offline Pages Files",
            "Old ChkDsk Files",
            "Previous Installations",
            "Recycle Bin",
            "RetailDemo Offline Content",
            "Setup Log Files",
            "System error memory dump files",
            "System error minidump files",
            "Temporary Files",
            "Temporary Setup Files",
            "Thumbnail Cache",
            "Update Cleanup",
            "Upgrade Discarded Files",
            "User file versions",
            "Windows Defender",
            "Windows Error Reporting Files",
            "Windows ESD installation files",
            "Windows Upgrade Log Files"
        )

        foreach ($cat in $categories) {
            $regPath = Join-Path $volumeCaches $cat
            if (Test-Path $regPath) {
                Set-ItemProperty -Path $regPath -Name "StateFlags0200" -Value 2 -Type DWord -ErrorAction SilentlyContinue
            }
        }

        $sizeBefore = (Get-PSDrive $Script:SysDrive).Free
        $proc = Start-Process "cleanmgr.exe" -ArgumentList "/sagerun:200" -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop
        if ($proc.ExitCode -ne 0) { throw "cleanmgr exit code $($proc.ExitCode)" }
        Start-Sleep -Seconds 2
        $sizeAfter = (Get-PSDrive $Script:SysDrive).Free
        $freed = [math]::Max(0, $sizeAfter - $sizeBefore)
        Write-Status "Disk Cleanup complete" "OK" $freed
        Add-CategoryResult "Windows Disk Cleanup" $freed
    } catch {
        [void]$Script:Errors.Add("Disk Cleanup failed: $($_.Exception.Message)")
        Write-Status "Disk Cleanup failed" "FAIL"
        Add-CategoryResult "Windows Disk Cleanup" 0 "FAIL"
    }
}

function Clean-OldRestorePoints {
    if (Skip-InDryRun "Old restore point removal") { return }
    try {
        $volume = Get-CimInstance Win32_Volume -Filter "DriveLetter='$($Script:SysDrive):'" -ErrorAction Stop
        $shadows = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop |
                     Where-Object { $_.VolumeName -eq $volume.DeviceID } |
                     Sort-Object InstallDate -Descending)
        # Everything except the latest one
        $old = @($shadows | Select-Object -Skip 1)
        if ($old.Count -eq 0) {
            Write-Status "Restore points - no old ones found" "SKIP"
            Add-CategoryResult "Old Restore Points" 0 "SKIP"
            return
        }

        Write-Host ""
        Write-Host "  [!] Delete $($old.Count) old System Restore point(s) (keeps the latest)?" -ForegroundColor Yellow
        Write-Host "      This saves space but removes rollback options." -ForegroundColor DarkYellow
        Write-Host "      [Y] Yes  [N] No: " -ForegroundColor White -NoNewline
        $confirm = Read-Host
        if ($confirm -notin @("Y", "y", "Yes", "yes")) {
            Write-Status "Restore points - skipped by user" "SKIP"
            Add-CategoryResult "Old Restore Points" 0 "SKIP"
            return
        }

        $sizeBefore = (Get-PSDrive $Script:SysDrive).Free
        $failed = 0
        foreach ($shadow in $old) {
            vssadmin delete shadows "/shadow=$($shadow.ID)" /quiet 2>$null | Out-Null
            if (-not (Test-NativeSuccess "Restore point removal")) { $failed++ }
        }
        $sizeAfter = (Get-PSDrive $Script:SysDrive).Free
        $freed = [math]::Max(0, $sizeAfter - $sizeBefore)
        if ($failed -gt 0) {
            Write-Status "Restore points: $failed of $($old.Count) not removed" "FAIL" $freed
            Add-CategoryResult "Old Restore Points" $freed "FAIL"
        } else {
            Write-Status "Old restore points removed (kept latest)" "OK" $freed
            Add-CategoryResult "Old Restore Points" $freed
        }
    } catch {
        [void]$Script:Errors.Add("Restore point cleanup failed")
        Write-Status "Restore point cleanup - failed" "FAIL"
        Add-CategoryResult "Old Restore Points" 0 "FAIL"
    }
}

function Invoke-SystemFileCheck {
    if (Skip-InDryRun "System File Checker") { return }
    Write-Status "Running System File Checker (sfc /scannow)... this takes a few minutes" "INFO"
    try {
        $result = sfc /scannow 2>$null
        # sfc writes UTF-16, so the captured text contains null characters
        $resultStr = ($result | Out-String) -replace "`0", ""
        if ($resultStr -match "did not find any integrity violations") {
            Write-Status "SFC complete - no integrity issues found" "OK"
        } elseif ($resultStr -match "successfully repaired") {
            Write-Status "SFC complete - repaired corrupted files" "OK"
        } else {
            Write-Status "SFC complete - review log at CBS.log" "WARN"
        }
    } catch {
        Write-Status "SFC failed to run" "FAIL"
    }
    Add-CategoryResult "System File Check" 0
}

function Invoke-ExplorerRestart {
    if (Skip-InDryRun "Explorer restart") { return }
    try {
        Write-Status "Restarting Explorer for cache refresh..." "INFO"
        Stop-Process -Name "explorer" -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        Start-Process "explorer.exe"
        Start-Sleep -Seconds 2
        Write-Status "Explorer restarted" "OK"
    } catch {
        Write-Status "Explorer restart - failed" "WARN"
    }
}

# ============================================================================
# MODE ORCHESTRATORS
# ============================================================================

function Invoke-QuickClean {
    $steps = 9

    Write-Host ""
    Write-Host "  ==========================================================" -ForegroundColor Green
    Write-Host "   QUICK CLEAN -- Daily Safe Cleanup" -ForegroundColor Green
    Write-Host "  ==========================================================" -ForegroundColor Green

    Write-SectionHeader "1/$steps" "User Temp Files"
    Clean-UserTemp

    Write-SectionHeader "2/$steps" "System Temp Files"
    Clean-SystemTemp

    Write-SectionHeader "3/$steps" "Browser Caches (all profiles)"
    Clean-BrowserCaches

    Write-SectionHeader "4/$steps" "Crash Dumps and Error Reports"
    Clean-CrashDumps

    Write-SectionHeader "5/$steps" "Recent Files List"
    Clean-RecentFiles

    Write-SectionHeader "6/$steps" "Temp Internet Files"
    Clean-TempInternetFiles

    Write-SectionHeader "7/$steps" "Downloaded Program Files"
    Clean-DownloadedProgramFiles

    Write-SectionHeader "8/$steps" "DNS Cache Flush"
    Invoke-DNSFlush

    Write-SectionHeader "9/$steps" "Clipboard and Notification DB"
    Clear-ClipboardData; Clean-NotificationDB
}

function Invoke-DeepClean {
    # Run Quick first
    Invoke-QuickClean

    $steps = 12

    Write-Host ""
    Write-Host "  ==========================================================" -ForegroundColor Yellow
    Write-Host "   DEEP CLEAN -- Weekly Thorough Cleanup" -ForegroundColor Yellow
    Write-Host "  ==========================================================" -ForegroundColor Yellow

    Write-SectionHeader "D1/$steps" "Windows Update Cache"
    Clean-WindowsUpdateCache

    Write-SectionHeader "D2/$steps" "Delivery Optimization"
    Clean-DeliveryOptimization

    Write-SectionHeader "D3/$steps" "Windows Log Files"
    Clean-WindowsLogs

    Write-SectionHeader "D4/$steps" "Memory Dumps"
    Clean-MemoryDumps

    Write-SectionHeader "D5/$steps" "Recycle Bin"
    Clean-RecycleBin

    Write-SectionHeader "D6/$steps" "Windows Store Cache"
    Clean-WindowsStoreCache

    Write-SectionHeader "D7/$steps" "BITS Transfer Cache"
    Clean-BITSCache

    Write-SectionHeader "D8/$steps" "Developer Tool Caches"
    Clean-DeveloperCaches

    Write-SectionHeader "D9/$steps" "AI and CLI Tool Caches"
    Clean-AICliCaches

    Write-SectionHeader "D10/$steps" "Application Caches"
    Clean-ApplicationCaches

    Write-SectionHeader "D11/$steps" "Print Spooler Queue"
    Clean-PrintSpoolerQueue

    Write-SectionHeader "D12/$steps" "SSD TRIM Optimization"
    Invoke-SSDTrim
}

function Invoke-FullClean {
    # Run Deep first (which includes Quick)
    Invoke-DeepClean

    $steps = 13

    Write-Host ""
    Write-Host "  ==========================================================" -ForegroundColor Red
    Write-Host "   FULL CLEAN -- Repair and Reset (only when necessary)" -ForegroundColor Red
    Write-Host "  ==========================================================" -ForegroundColor Red

    # Steps F1-F5 reset caches that make Windows fast. Windows rebuilds them, but
    # the first starts after this are slower. Do not move them to Quick or Deep.
    Write-SectionHeader "F1/$steps" "Prefetch Files"
    Clean-PrefetchFiles

    Write-SectionHeader "F2/$steps" "Thumbnail and Icon Cache"
    Clean-ThumbnailIconCache

    Write-SectionHeader "F3/$steps" "Font Cache"
    Clean-FontCache

    Write-SectionHeader "F4/$steps" "DirectX and GPU Shader Caches"
    Clean-DirectXShaderCache; Clean-GPUShaderCaches

    Write-SectionHeader "F5/$steps" "Windows Defender Scan Data"
    Clean-DefenderScanData

    Write-SectionHeader "F6/$steps" "DISM Component Cleanup"
    Invoke-DISMCleanup

    Write-SectionHeader "F7/$steps" "Event Log Cleanup"
    Clean-EventLogs

    Write-SectionHeader "F8/$steps" "Windows.old Folder"
    Clean-WindowsOld

    Write-SectionHeader "F9/$steps" "Windows Upgrade Leftovers"
    Clean-WindowsUpgradeLeftovers

    Write-SectionHeader "F10/$steps" "Installer Patch Cache"
    Clean-InstallerPatchCache

    Write-SectionHeader "F11/$steps" "Windows Disk Cleanup (automated)"
    Invoke-CleanmgrAutomated

    Write-SectionHeader "F12/$steps" "Old Restore Points"
    Clean-OldRestorePoints

    Write-SectionHeader "F13/$steps" "System File Checker"
    Invoke-SystemFileCheck

    # Explorer restart at the very end of Full mode
    Write-Host ""
    Invoke-ExplorerRestart
}

# ============================================================================
# COMPLETION REPORT
# ============================================================================

function Show-CompletionReport {
    $endTime = Get-Date
    $duration = $endTime - $Script:StartTime
    $driveFreeAfter = (Get-PSDrive $Script:SysDrive).Free
    $actualFreed = $driveFreeAfter - $Script:DriveFreeBefore

    # Build the category breakdown
    $breakdown = $Script:CategoryResults | Where-Object { $_.BytesFreed -gt 0 } | Sort-Object BytesFreed -Descending

    Write-Host ""
    Write-Host ""
    Write-Host "  +==============================================================+" -ForegroundColor Green
    if ($DryRun) {
        Write-Host "  |               PREVIEW -- NOTHING WAS DELETED                 |" -ForegroundColor Magenta
    } else {
        Write-Host "  |               CLEANING COMPLETE -- REPORT                    |" -ForegroundColor Green
    }
    Write-Host "  +==============================================================+" -ForegroundColor Green
    Write-Host "  |                                                              |" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host "Mode     : $($Mode.PadRight(48))" -ForegroundColor White -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host "Duration : $("$(Format-Duration $duration)".PadRight(48))" -ForegroundColor White -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host "Started  : $($Script:StartTime.ToString("HH:mm:ss").PadRight(48))" -ForegroundColor White -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host "Finished : $($endTime.ToString("HH:mm:ss").PadRight(48))" -ForegroundColor White -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |                                                              |" -ForegroundColor Green
    Write-Host "  +--------------------------------------------------------------+" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host "DISK SPACE" -ForegroundColor Cyan -NoNewline
    Write-Host "                                                |" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    $freeBeforeStr = Format-Size $Script:DriveFreeBefore
    $freeAfterStr = Format-Size $driveFreeAfter
    Write-Host "Before   : $($freeBeforeStr.PadRight(48))" -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host "After    : $($freeAfterStr.PadRight(48))" -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    $actualStr = Format-Size ([math]::Max(0, $actualFreed))
    $measuredStr = Format-Size $Script:TotalBytesFreed
    $freedLine = if ($DryRun) { "0 B (a real run frees up to $measuredStr)" } else { "$actualStr (measured: $measuredStr)" }
    Write-Host ("Freed    : " + $freedLine.PadRight(48)) -ForegroundColor White -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |                                                              |" -ForegroundColor Green

    if ($breakdown.Count -gt 0) {
        Write-Host "  +--------------------------------------------------------------+" -ForegroundColor Green
        Write-Host "  |  " -ForegroundColor Green -NoNewline
        Write-Host "TOP CATEGORIES" -ForegroundColor Cyan -NoNewline
        Write-Host "                                            |" -ForegroundColor Green

        $topN = $breakdown | Select-Object -First 10
        foreach ($cat in $topN) {
            $catLine = "  {0,-38} {1,10}" -f $cat.Category, $cat.SizeStr
            Write-Host "  |  " -ForegroundColor Green -NoNewline
            Write-Host ($catLine.PadRight(56)) -ForegroundColor Gray -NoNewline
            Write-Host "|" -ForegroundColor Green
        }
        Write-Host "  |                                                              |" -ForegroundColor Green
    }

    if ($Script:Errors.Count -gt 0) {
        Write-Host "  +--------------------------------------------------------------+" -ForegroundColor Green
        Write-Host "  |  " -ForegroundColor Green -NoNewline
        Write-Host "WARNINGS ($($Script:Errors.Count))" -ForegroundColor Yellow -NoNewline
        Write-Host "                                             |" -ForegroundColor Green
        foreach ($err in $Script:Errors) {
            Write-Host "  |  " -ForegroundColor Green -NoNewline
            Write-Host ("  $err".PadRight(56)) -ForegroundColor DarkYellow -NoNewline
            Write-Host "|" -ForegroundColor Green
        }
        Write-Host "  |                                                              |" -ForegroundColor Green
    }

    # Recommendation
    $nextRec = switch ($Mode) {
        "Quick" { "Run Deep once a week" }
        "Deep"  { "Run this once a week" }
        "Full"  { "Full is for problems only. Run Deep once a week" }
    }

    Write-Host "  +--------------------------------------------------------------+" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host "SAFETY GUARANTEE" -ForegroundColor Cyan -NoNewline
    Write-Host "                                          |" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host ("  No system files harmed".PadRight(56)) -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host ("  No passwords or settings deleted".PadRight(56)) -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    $serviceLine = if ($Script:ServiceFailed) { "  A service did not restart - see WARNINGS" } else { "  All services restarted safely" }
    Write-Host ($serviceLine.PadRight(56)) -ForegroundColor Gray -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |                                                              |" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host ("Tip: $nextRec".PadRight(56)) -ForegroundColor DarkCyan -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |  " -ForegroundColor Green -NoNewline
    Write-Host ("Log: $($Script:LogFile)".PadRight(56)) -ForegroundColor DarkGray -NoNewline
    Write-Host "|" -ForegroundColor Green
    Write-Host "  |                                                              |" -ForegroundColor Green
    Write-Host "  +==============================================================+" -ForegroundColor Green
    Write-Host ""

    # Write final summary to log
    Write-Log "============================================"
    Write-Log $(if ($DryRun) { "PREVIEW COMPLETE - NOTHING WAS DELETED" } else { "CLEANING COMPLETE" })
    Write-Log "Mode     : $Mode"
    Write-Log "Duration : $(Format-Duration $duration)"
    Write-Log "Disk Free Before : $freeBeforeStr"
    Write-Log "Disk Free After  : $freeAfterStr"
    Write-Log "Space Freed      : $freedLine"
    Write-Log "============================================"
    Write-Log ""
    Write-Log "Category Breakdown:"
    foreach ($cat in $Script:CategoryResults) {
        Write-Log ("  [{0}] {1}: {2}" -f $cat.Status, $cat.Category, $cat.SizeStr)
    }
    if ($Script:Errors.Count -gt 0) {
        Write-Log ""
        Write-Log "Errors/Warnings:"
        foreach ($err in $Script:Errors) { Write-Log "  $err" "WARN" }
    }
}

# ============================================================================
# HEALTH REPORT (read-only: what else makes this laptop slow)
# ============================================================================

function Get-EnabledStartupApps {
    <# Names of the apps that start with Windows and are not disabled in Task Manager. #>
    $approved = "SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
    $run = "Microsoft\Windows\CurrentVersion\Run"
    $sources = @(
        @{ Run = "HKCU:\SOFTWARE\$run";             Approved = "HKCU:\$approved\Run" },
        @{ Run = "HKLM:\SOFTWARE\$run";             Approved = "HKLM:\$approved\Run" },
        @{ Run = "HKLM:\SOFTWARE\WOW6432Node\$run"; Approved = "HKLM:\$approved\Run32" },
        @{ Dir = [Environment]::GetFolderPath('Startup');       Approved = "HKCU:\$approved\StartupFolder" },
        @{ Dir = [Environment]::GetFolderPath('CommonStartup'); Approved = "HKLM:\$approved\StartupFolder" }
    )
    foreach ($src in $sources) {
        $names = @()
        if ($src.Run) {
            $key = Get-Item $src.Run -ErrorAction SilentlyContinue
            if ($key) { $names = @($key.GetValueNames() | Where-Object { $_ }) }
        } elseif ($src.Dir) {
            $names = @((Get-ChildItem -LiteralPath $src.Dir -File -ErrorAction SilentlyContinue).Name)
        }
        $state = Get-Item $src.Approved -ErrorAction SilentlyContinue
        foreach ($name in $names) {
            if (-not $name) { continue }
            # An odd first byte means that the user disabled the app. No record means enabled.
            $flag = if ($state) { $state.GetValue($name) } else { $null }
            if ($flag -and ($flag[0] -band 1)) { continue }
            [IO.Path]::GetFileNameWithoutExtension($name)
        }
    }
}

function Test-RestartPending {
    return (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") -or
           (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")
}

function Get-SystemDisk {
    $number = (Get-Partition -DriveLetter $Script:SysDrive -ErrorAction Stop).DiskNumber
    return Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.DeviceId -eq "$number" } | Select-Object -First 1
}

function Show-HealthReport {
    Write-SectionHeader "HEALTH" "What else can make this laptop slow (nothing is changed)"
    $tips = 0

    # Free space
    try {
        $disk = Get-PSDrive $Script:SysDrive
        $pct = [math]::Round(100 * $disk.Free / ($disk.Used + $disk.Free))
        if ($pct -lt 15) {
            $tips++
            Write-Status "Drive $($Script:SysDrive) is almost full: $pct% free. Move or delete large files" "WARN"
            $downloads = Get-FolderSize (Join-Path $env:USERPROFILE "Downloads")
            Write-Status "Your Downloads folder uses $(Format-Size $downloads)" "INFO"
            $old = Join-Path $env:SystemDrive "Windows.old"
            if (Test-Path $old) { Write-Status "Windows.old exists. Settings > System > Storage > Temporary files can remove it" "INFO" }
        } else {
            Write-Status "Free space is good: $pct%" "INFO"
        }
    } catch {}

    # Startup apps
    try {
        $apps = @(Get-EnabledStartupApps | Select-Object -Unique)
        if ($apps.Count -gt 5) {
            $tips++
            Write-Status "$($apps.Count) apps start with Windows. Ctrl+Shift+Esc > Startup apps: disable those you do not need" "WARN"
            Write-Status "They are: $($apps -join ', ')" "INFO"
        } else {
            Write-Status "Startup apps are few: $($apps.Count)" "INFO"
        }
    } catch {}

    # Restart
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $days = [math]::Floor(((Get-Date) - $os.LastBootUpTime).TotalDays)
        if (Test-RestartPending) {
            $tips++
            Write-Status "Windows needs a restart to complete an update. Use Start > Power > Restart" "WARN"
        } elseif ($days -ge 7) {
            $tips++
            Write-Status "No restart for $days days. Use Start > Power > Restart (not Shut down)" "WARN"
        } else {
            Write-Status "Last restart was $days day(s) ago" "INFO"
        }

        # Memory
        $ram = [math]::Round(100 - 100 * $os.FreePhysicalMemory / $os.TotalVisibleMemorySize)
        if ($ram -ge 85) {
            $tips++
            $top = Get-Process | Group-Object ProcessName | ForEach-Object {
                [PSCustomObject]@{ Name = $_.Name; Bytes = [long]($_.Group | Measure-Object WorkingSet64 -Sum).Sum }
            } | Sort-Object Bytes -Descending | Select-Object -First 3
            $list = ($top | ForEach-Object { "$($_.Name) $(Format-Size $_.Bytes)" }) -join ', '
            Write-Status "Memory is $ram% full. Largest: $list" "WARN"
        } else {
            Write-Status "Memory use is $ram%" "INFO"
        }
    } catch {}

    # Drive type and health
    try {
        $phys = Get-SystemDisk
        if ($phys.HealthStatus -and $phys.HealthStatus -ne "Healthy") {
            $tips++
            Write-Status "The drive reports '$($phys.HealthStatus)'. Make a backup of your files now" "WARN"
        }
        if ($phys.MediaType -eq "HDD") {
            $tips++
            Write-Status "Windows is on a hard disk. An SSD is the largest speed upgrade for this laptop" "WARN"
        }
    } catch {}

    # Elevation with a different account cleans that account, not the signed-in user
    try {
        $session = (Get-Process -Id $PID).SessionId
        $shell = Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$session" -ErrorAction Stop | Select-Object -First 1
        if ($shell) {
            $owner = (Invoke-CimMethod -InputObject $shell -MethodName GetOwnerSid -ErrorAction Stop).Sid
            $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            if ($owner -and $owner -ne $me) {
                $tips++
                Write-Status "A different administrator account ran this. It did not clean the personal caches of the signed-in user" "WARN"
            }
        }
    } catch {}

    if ($tips -eq 0) { Write-Status "No other cause of slowness found" "INFO" }
}

# ============================================================================
# PROCESS CHECK and WARNING
# ============================================================================

function Show-ProcessWarning {
    $running = Get-RunningApps
    if ($running.Count -gt 0) {
        Write-Host ""
        Write-Host "  +------------------------------------------------------------+" -ForegroundColor Yellow
        Write-Host "  |  " -ForegroundColor Yellow -NoNewline
        Write-Host "The following apps are running:" -ForegroundColor White -NoNewline
        Write-Host "                            |" -ForegroundColor Yellow
        foreach ($app in $running) {
            Write-Host "  |    " -ForegroundColor Yellow -NoNewline
            Write-Host ("* $app".PadRight(54)) -ForegroundColor DarkYellow -NoNewline
            Write-Host "|" -ForegroundColor Yellow
        }
        Write-Host "  |                                                            |" -ForegroundColor Yellow
        Write-Host "  |  " -ForegroundColor Yellow -NoNewline
        Write-Host "Their caches may not fully clean while running." -ForegroundColor DarkGray -NoNewline
        Write-Host "         |" -ForegroundColor Yellow
        Write-Host "  |  " -ForegroundColor Yellow -NoNewline
        Write-Host "Close them later for best results - cleaning anyway." -ForegroundColor DarkGray -NoNewline
        Write-Host "     |" -ForegroundColor Yellow
        Write-Host "  +------------------------------------------------------------+" -ForegroundColor Yellow
        Write-Host ""
    }
}

# ============================================================================
# DISCLAIMER and AUTO-CLOSE
# ============================================================================

function Show-Disclaimer {
    Write-Host "  " -NoNewline
    Write-Host " DISCLAIMER " -ForegroundColor Black -BackgroundColor DarkYellow -NoNewline
    Write-Host "  Provided AS IS. Deletes cache/temp files. Run at your own" -ForegroundColor DarkGray
    Write-Host "               risk - the developer is not responsible for any loss or damage." -ForegroundColor DarkGray
    Write-Host ""
}

function Close-WithCountdown {
    param([int]$Seconds = 60, [bool]$HadError = $false)
    Write-Host ""
    if ($HadError) {
        Write-Host "  Something went wrong above. Press any key to close..." -ForegroundColor Yellow -NoNewline
        try { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") } catch { Start-Sleep -Seconds 10 }
        return
    }
    for ($s = $Seconds; $s -gt 0; $s--) {
        Write-Host "`r  Done. Closing in $s seconds... (press any key to close now)   " -ForegroundColor DarkGray -NoNewline
        for ($t = 0; $t -lt 10; $t++) {
            try { if ($Host.UI.RawUI.KeyAvailable) { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown"); Write-Host ""; return } } catch {}
            Start-Sleep -Milliseconds 100
        }
    }
    Write-Host ""
}

# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

$Script:HadError = $false

try {
    Show-Banner
    Show-Disclaimer

    # One-click default: NO menu, NO questions - run Deep (safe scope) automatically.
    # -Mode is an advanced override only (the desktop shortcut passes nothing).
    if (-not $Mode) { $Mode = "Deep" }

    Initialize-Log

    Write-Host "  Running " -NoNewline
    $modeColor = switch ($Mode) { "Quick" { "Green" } "Deep" { "Yellow" } "Full" { "Red" } }
    Write-Host "$($Mode.ToUpper()) CLEAN$(if ($DryRun) { ' PREVIEW' })" -ForegroundColor $modeColor -NoNewline
    Write-Host " automatically ..." -ForegroundColor DarkGray
    Write-Host "  Log: $Script:LogFile" -ForegroundColor DarkGray

    # Informational only - never blocks. Open apps keep some caches locked.
    Show-ProcessWarning

    switch ($Mode) {
        "Quick" { Invoke-QuickClean }
        "Deep"  { Invoke-DeepClean }
        "Full"  { Invoke-FullClean }
    }

    Show-CompletionReport
    Show-HealthReport

} catch {
    $Script:HadError = $true
    Write-Host ""
    Write-Host "  [CRITICAL ERROR] $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "  Line: $($_.InvocationInfo.ScriptLineNumber)" -ForegroundColor Red
    Write-Log "CRITICAL ERROR: $($_.Exception.Message)" "FAIL"
} finally {
    Close-WithCountdown -HadError $Script:HadError
}
