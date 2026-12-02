$ErrorActionPreference = "Stop"

try {
    $os = Get-CimInstance Win32_OperatingSystem
    $computer = Get-CimInstance Win32_ComputerSystem

    $cpu = Get-CimInstance Win32_Processor |
        Measure-Object -Property LoadPercentage -Average

    $memoryPercent = if ($os.TotalVisibleMemorySize -gt 0) {
        [math]::Round(
            (1 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize)) * 100,
            2
        )
    } else { $null }

    $disks = @(
        Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
        ForEach-Object {
            $freePercent = if ($_.Size -gt 0) {
                [math]::Round(
                    ($_.FreeSpace / $_.Size) * 100,
                    2
                )
            } else { $null }

            [PSCustomObject]@{
                Drive = $_.DeviceID
                SizeGB = [math]::Round($_.Size / 1GB, 2)
                FreeGB = [math]::Round($_.FreeSpace / 1GB, 2)
                FreePercent = $freePercent
                UsedPercent = if ($null -ne $freePercent) {
                    [math]::Round(100 - $freePercent, 2)
                } else { $null }
            }
        }
    )

    $topProcesses = @(
        Get-Process |
        Sort-Object CPU -Descending |
        Select-Object -First 10 |
        ForEach-Object {
            [PSCustomObject]@{
                Name = $_.Name
                PID = $_.Id
                CPUTimeSeconds = $_.CPU
                MemoryMB = [math]::Round($_.WorkingSet64 / 1MB, 2)
            }
        }
    )

    $network = @(
        Get-NetIPConfiguration -ErrorAction SilentlyContinue |
        ForEach-Object {
            [PSCustomObject]@{
                Interface = $_.InterfaceAlias
                IPv4 = @($_.IPv4Address | ForEach-Object { $_.IPAddress })
                Gateway = @($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop })
                DNS = @($_.DNSServer | ForEach-Object { $_.ServerAddresses })
            }
        }
    )

    $result = [PSCustomObject]@{
        Tool = "support_diagnostic"
        Status = "success"
        Timestamp = (Get-Date).ToString("o")
        Hostname = $env:COMPUTERNAME
        User = $computer.UserName
        OS = $os.Caption
        OSVersion = $os.Version
        LastBoot = $os.LastBootUpTime
        CPUPercent = $cpu.Average
        MemoryUsedPercent = $memoryPercent
        Disks = $disks
        TopProcesses = $topProcesses
        Network = $network
    }

    $result | ConvertTo-Json -Depth 6
}
catch {
    [PSCustomObject]@{
        Tool = "support_diagnostic"
        Status = "error"
        Timestamp = (Get-Date).ToString("o")
        Hostname = $env:COMPUTERNAME
        Error = $_.Exception.Message
    } | ConvertTo-Json -Depth 4

    exit 1
}