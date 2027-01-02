param(
    [string]$OutPath = "C:\AUTOM\test-output\service_health.json",
    [string]$out = "",
    [string[]]$FilterNames = @("com.docker.service", "Docker", "MariaDB", "MySQL", "WinDefend", "W32Time")
)

$ErrorActionPreference = "Stop"
if (-not [string]::IsNullOrWhiteSpace($out)) { $OutPath = $out }

$cimServices = Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue

$procsByPid = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    if (-not $procsByPid.ContainsKey($_.Id)) {
        $procsByPid[$_.Id] = $_
    }
}

$items = foreach ($svc in $cimServices) {
    $matched = $false
    foreach ($pattern in $FilterNames) {
        if ($svc.Name -like "*$pattern*" -or $svc.DisplayName -like "*$pattern*") {
            $matched = $true
            break
        }
    }
    if (-not $matched) { continue }

    $procId = [int]$svc.ProcessId
    $memMb = $null
    if ($procId -gt 0 -and $procsByPid.ContainsKey($procId)) {
        $memMb = [math]::Round($procsByPid[$procId].WorkingSet64 / 1MB, 2)
    }

    [PSCustomObject]@{
        name         = $svc.Name
        display_name = $svc.DisplayName
        state        = $svc.State
        start_mode   = $svc.StartMode
        pid          = $procId
        memory_mb    = $memMb
        path_name    = $svc.PathName
    }
}

$arr = @($items)
$payload = [PSCustomObject]@{
    tool      = "service_health"
    status    = "success"
    timestamp = (Get-Date).ToUniversalTime().ToString("o")
    summary   = [PSCustomObject]@{
        total_matched = $arr.Count
        running_count = @($arr | Where-Object { $_.state -eq "Running" }).Count
        stopped_count = @($arr | Where-Object { $_.state -ne "Running" }).Count
    }
    services = $arr
}

$parentDir = Split-Path -Path $OutPath -Parent
if ($parentDir -and -not (Test-Path -Path $parentDir)) {
    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
}

$payload | ConvertTo-Json -Depth 5 | Set-Content -Path $OutPath -Encoding UTF8
Write-Output "JSON salvo em: $OutPath | Servicos: $($arr.Count)"