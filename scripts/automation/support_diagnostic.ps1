[CmdletBinding()]
param(
    [int]$TopProcessesCount = 10,
    [int]$DiskWarningPercentFree = 15,
    [switch]$Compact
)

$ErrorActionPreference = "Stop"
$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$warnings = [System.Collections.Generic.List[string]]::new()

function Invoke-Safe {
    param(
        [string]$Label,
        [scriptblock]$Action,
        $Fallback = $null
    )
    try {
        return & $Action
    }
    catch {
        $warnings.Add("${Label}: $($_.Exception.Message)")
        return $Fallback
    }
}

try {
    $os = Get-CimInstance Win32_OperatingSystem
    $computer = Get-CimInstance Win32_ComputerSystem

    $cpuAvg = Invoke-Safe -Label "CPU" -Fallback $null -Action {
        (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
    }

    $memoryPercent = if ($os.TotalVisibleMemorySize -gt 0) {
        [math]::Round((1 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize)) * 100, 2)
    } else { $null }

    $uptime = (Get-Date) - $os.LastBootUpTime

    $disks = @(
        Invoke-Safe -Label "Disks" -Fallback @() -Action {
            Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
                $freePercent = if ($_.Size -gt 0) {
                    [math]::Round(($_.FreeSpace / $_.Size) * 100, 2)
                } else { $null }

                $usedPercent = if ($null -ne $freePercent) {
                    [math]::Round(100 - $freePercent, 2)
                } else { $null }

                [PSCustomObject]@{
                    Drive           = $_.DeviceID
                    SizeGB          = [math]::Round($_.Size / 1GB, 2)
                    FreeGB          = [math]::Round($_.FreeSpace / 1GB, 2)
                    FreePercent     = $freePercent
                    UsedPercent     = $usedPercent
                    LowSpaceWarning = ($null -ne $freePercent -and $freePercent -lt $DiskWarningPercentFree)
                }
            }
        }
    )

    $topProcesses = @(
        Invoke-Safe -Label "Processes" -Fallback @() -Action {
            Get-Process -ErrorAction SilentlyContinue |
                Sort-Object @{ Expression = { $_.CPU }; Descending = $true } |
                Select-Object -First $TopProcessesCount |
                ForEach-Object {
                    [PSCustomObject]@{
                        Name           = $_.Name
                        PID            = $_.Id
                        CPUTimeSeconds = if ($null -ne $_.CPU) { [math]::Round($_.CPU, 2) } else { 0 }
                        MemoryMB       = [math]::Round($_.WorkingSet64 / 1MB, 2)
                    }
                }
        }
    )

    $network = @(
        Invoke-Safe -Label "Network" -Fallback @() -Action {
            Get-NetIPConfiguration -ErrorAction SilentlyContinue | ForEach-Object {
                [PSCustomObject]@{
                    Interface = $_.InterfaceAlias
                    IPv4      = @($_.IPv4Address | ForEach-Object { $_.IPAddress } | Where-Object { $_ })
                    Gateway   = @($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop } | Where-Object { $_ })
                    DNS       = @($_.DNSServer | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
                }
            }
        }
    )

    $stopwatch.Stop()

    $result = [PSCustomObject]@{
        Tool              = "support_diagnostic"
        Status            = "success"
        Timestamp         = (Get-Date).ToString("o")
        DurationMs        = [math]::Round($stopwatch.Elapsed.TotalMilliseconds, 2)
        Hostname          = $env:COMPUTERNAME
        User              = $computer.UserName
        OS                = $os.Caption
        OSVersion         = $os.Version
        LastBoot          = $os.LastBootUpTime.ToString("o")
        UptimeHours       = [math]::Round($uptime.TotalHours, 2)
        CPUPercent        = if ($null -ne $cpuAvg) { [math]::Round($cpuAvg, 2) } else { $null }
        MemoryUsedPercent = $memoryPercent
        Disks             = $disks
        TopProcesses      = $topProcesses
        Network           = $network
        Warnings          = @($warnings)
    }

    if ($Compact) {
        $result | ConvertTo-Json -Depth 6 -Compress
    } else {
        $result | ConvertTo-Json -Depth 6
    }
}
catch {
    $stopwatch.Stop()
    [PSCustomObject]@{
        Tool       = "support_diagnostic"
        Status     = "error"
        Timestamp  = (Get-Date).ToString("o")
        DurationMs = [math]::Round($stopwatch.Elapsed.TotalMilliseconds, 2)
        Hostname   = $env:COMPUTERNAME
        Warnings   = @($warnings)
        Error      = $_.Exception.Message
    } | ConvertTo-Json -Depth 4

    exit 1
}