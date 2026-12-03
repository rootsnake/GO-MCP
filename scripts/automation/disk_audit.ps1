[CmdletBinding()]
param(
    [string[]]$Drives = @(),
    [int]$ThresholdFreePercent = 15,
    [int]$TopFolders = 15,
    [int]$TopExtensions = 15,
    [int]$TopFiles = 25,
    [string[]]$IndexExtensions = @(".mp4", ".mkv", ".mov", ".avi", ".jpg", ".jpeg", ".png", ".zip", ".rar", ".iso", ".7z"),
    [string]$ExportJsonPath = "C:\AUTOM\test-output\all_drives_audit.json"
)

$ErrorActionPreference = "Stop"
$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

$excludedRoots = @(
    "\Windows",
    "\Program Files",
    "\Program Files (x86)",
    "\ProgramData",
    "\$Recycle.Bin",
    "\System Volume Information",
    "\Recovery"
)

function Test-FileLocked {
    param([string]$FilePath)
    try {
        $stream = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $stream.Close()
        $stream.Dispose()
        return $false
    }
    catch {
        return $true
    }
}

try {
    $logicalDisks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Sort-Object DeviceID
    if ($Drives.Count -gt 0) {
        $normalized = $Drives | ForEach-Object { if ($_ -notmatch ':$') { "${_}:" } else { $_.ToUpper() } }
        $logicalDisks = $logicalDisks | Where-Object { $normalized -contains $_.DeviceID.ToUpper() }
    }

    $drivesReport = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($disk in $logicalDisks) {
        $driveLetter = $disk.DeviceID.ToUpper()
        $rootPath = "$driveLetter\"
        $sizeGB = [math]::Round($disk.Size / 1GB, 2)
        $freeGB = [math]::Round($disk.FreeSpace / 1GB, 2)
        $usedGB = [math]::Round(($disk.Size - $disk.FreeSpace) / 1GB, 2)
        $freePercent = if ($disk.Size -gt 0) { [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 2) } else { 0 }
        $isCritical = $freePercent -lt $ThresholdFreePercent

        if ($isCritical) {
            Write-Host "[ALERTA CRITICO] $driveLetter com $freePercent% livre ($freeGB GB de $sizeGB GB)." -ForegroundColor Red
        } else {
            Write-Host "[OK] $driveLetter com $freePercent% livre ($freeGB GB livres)." -ForegroundColor Green
        }

        $allFiles = [System.Collections.Generic.List[PSCustomObject]]::new()
        $indexedFiles = [System.Collections.Generic.List[PSCustomObject]]::new()
        $folderSizes = @{}

        Get-ChildItem -Path $rootPath -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $topDir = $_.FullName
            $relRoot = $topDir.Substring(2)
            if ($excludedRoots -contains $relRoot) { return }

            $dirBytes = 0L
            Get-ChildItem -Path $topDir -File -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
                $dirBytes += $_.Length
                $ext = if ([string]::IsNullOrWhiteSpace($_.Extension)) { "(sem_extensao)" } else { $_.Extension.ToLower() }
                $relDir = if ($_.DirectoryName.Length -gt 3) { $_.DirectoryName.Substring(3) } else { "" }

                $baseObj = [PSCustomObject]@{
                    Name         = $_.Name
                    Extension    = $ext
                    FullPath     = $_.FullName
                    RelativeDir  = $relDir
                    SizeBytes    = $_.Length
                    SizeMB       = [math]::Round($_.Length / 1MB, 2)
                    SizeGB       = [math]::Round($_.Length / 1GB, 3)
                    CreatedAt    = $_.CreationTime.ToString("o")
                    LastModified = $_.LastWriteTime.ToString("o")
                    IsReadOnly   = $_.IsReadOnly
                }

                $allFiles.Add($baseObj)

                if ($IndexExtensions -contains $ext) {
                    $indexedFiles.Add([PSCustomObject]@{
                        Name         = $baseObj.Name
                        Extension    = $baseObj.Extension
                        FullPath     = $baseObj.FullPath
                        RelativeDir  = $baseObj.RelativeDir
                        SizeBytes    = $baseObj.SizeBytes
                        SizeMB       = $baseObj.SizeMB
                        SizeGB       = $baseObj.SizeGB
                        CreatedAt    = $baseObj.CreatedAt
                        LastModified = $baseObj.LastModified
                        IsReadOnly   = $baseObj.IsReadOnly
                        IsLocked     = (Test-FileLocked -FilePath $_.FullName)
                    })
                }
            }
            $folderSizes[$topDir] = $dirBytes
        }

        Get-ChildItem -Path $rootPath -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -notin @("pagefile.sys", "hiberfil.sys", "swapfile.sys")) {
                $ext = if ([string]::IsNullOrWhiteSpace($_.Extension)) { "(sem_extensao)" } else { $_.Extension.ToLower() }
                $baseObj = [PSCustomObject]@{
                    Name         = $_.Name
                    Extension    = $ext
                    FullPath     = $_.FullName
                    RelativeDir  = ""
                    SizeBytes    = $_.Length
                    SizeMB       = [math]::Round($_.Length / 1MB, 2)
                    SizeGB       = [math]::Round($_.Length / 1GB, 3)
                    CreatedAt    = $_.CreationTime.ToString("o")
                    LastModified = $_.LastWriteTime.ToString("o")
                    IsReadOnly   = $_.IsReadOnly
                }
                $allFiles.Add($baseObj)
                if ($IndexExtensions -contains $ext) {
                    $indexedFiles.Add([PSCustomObject]@{
                        Name         = $baseObj.Name
                        Extension    = $baseObj.Extension
                        FullPath     = $baseObj.FullPath
                        RelativeDir  = $baseObj.RelativeDir
                        SizeBytes    = $baseObj.SizeBytes
                        SizeMB       = $baseObj.SizeMB
                        SizeGB       = $baseObj.SizeGB
                        CreatedAt    = $baseObj.CreatedAt
                        LastModified = $baseObj.LastModified
                        IsReadOnly   = $baseObj.IsReadOnly
                        IsLocked     = (Test-FileLocked -FilePath $_.FullName)
                    })
                }
            }
        }

        $heavyFolders = @(
            $folderSizes.GetEnumerator() |
            Sort-Object Value -Descending |
            Select-Object -First $TopFolders |
            ForEach-Object {
                [PSCustomObject]@{
                    Folder = $_.Key
                    SizeGB = [math]::Round($_.Value / 1GB, 2)
                    SizeMB = [math]::Round($_.Value / 1MB, 2)
                }
            }
        )

        $byExtension = @(
            $allFiles |
            Group-Object Extension |
            ForEach-Object {
                $sumBytes = ($_.Group | Measure-Object -Property SizeBytes -Sum).Sum
                [PSCustomObject]@{
                    Extension = $_.Name
                    FileCount = $_.Count
                    TotalGB   = [math]::Round($sumBytes / 1GB, 2)
                    TotalMB   = [math]::Round($sumBytes / 1MB, 2)
                }
            } |
            Sort-Object TotalGB -Descending |
            Select-Object -First $TopExtensions
        )

        $largestFiles = @(
            $allFiles |
            Sort-Object SizeBytes -Descending |
            Select-Object -First $TopFiles
        )

        $drivesReport.Add([PSCustomObject]@{
            Drive          = $driveLetter
            AlertTriggered = $isCritical
            Summary        = [PSCustomObject]@{
                SizeGB      = $sizeGB
                UsedGB      = $usedGB
                FreeGB      = $freeGB
                FreePercent = $freePercent
            }
            HeavyFolders   = $heavyFolders
            ByExtension    = $byExtension
            LargestFiles   = $largestFiles
            IndexedFiles   = @($indexedFiles)
        })
    }

    $stopwatch.Stop()

    $finalReport = [PSCustomObject]@{
        Tool                 = "disk_audit_all"
        Status               = "success"
        Timestamp            = (Get-Date).ToString("o")
        DurationMs           = [math]::Round($stopwatch.Elapsed.TotalMilliseconds, 2)
        Hostname             = $env:COMPUTERNAME
        ThresholdFreePercent = $ThresholdFreePercent
        Drives               = @($drivesReport)
    }

    $json = $finalReport | ConvertTo-Json -Depth 7
    if (-not [string]::IsNullOrWhiteSpace($ExportJsonPath)) {
        $outDir = Split-Path -Path $ExportJsonPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($outDir) -and -not (Test-Path -Path $outDir)) {
            New-Item -Path $outDir -ItemType Directory -Force | Out-Null
        }
        $json | Out-File -FilePath $ExportJsonPath -Encoding UTF8
        Write-Host "JSON salvo em: $ExportJsonPath" -ForegroundColor Cyan
    }
}
catch {
    Write-Error $_
    exit 1
}