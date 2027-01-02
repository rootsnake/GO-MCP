param(
    [ValidateRange(1,168)]
    [int]$Hours = 24,

    [ValidateRange(1,200)]
    [int]$MaxEvents = 100,

    [string]$OutputPath = ""
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

try {
    $startTime = (Get-Date).AddHours(-$Hours)

    $logDefinitions = @(
        @{
            Name = "Security"
            IDs = @(4625, 4672, 4688)
        },
        @{
            Name = "Microsoft-Windows-Windows Defender/Operational"
            IDs = @(1116, 1117, 5007)
        }
    )

    $allEvents = @()
    $logResults = @()

    foreach ($definition in $logDefinitions) {
        $logName = $definition.Name

        try {
            $events = @(
                Get-WinEvent -FilterHashtable @{
                    LogName = $logName
                    StartTime = $startTime
                    Id = $definition.IDs
                } -MaxEvents $MaxEvents -ErrorAction Stop
            )

            foreach ($event in $events) {
                $allEvents += [PSCustomObject]@{
                    Log = $logName
                    Time = $event.TimeCreated.ToString("o")
                    EventID = $event.Id
                    Provider = $event.ProviderName
                    Level = $event.LevelDisplayName
                    RecordID = $event.RecordId
                    Message = $event.Message
                }
            }

            $logResults += [PSCustomObject]@{
                Log = $logName
                Status = "success"
                EventsFound = $events.Count
                Error = $null
            }
        }
        catch {
            $logResults += [PSCustomObject]@{
                Log = $logName
                Status = "error"
                EventsFound = 0
                Error = $_.Exception.Message
            }
        }
    }

    $sortedEvents = @($allEvents | Sort-Object Time -Descending)
    $countsById = @{}
    foreach ($ev in $sortedEvents) {
        $key = [string]$ev.EventID
        if ($countsById.ContainsKey($key)) {
            $countsById[$key] = [int]$countsById[$key] + 1
        } else {
            $countsById[$key] = 1
        }
    }

    $result = [PSCustomObject]@{
        Tool = "security_events"
        Status = "success"
        Hostname = $env:COMPUTERNAME
        Timestamp = (Get-Date).ToString("o")
        HoursAnalyzed = $Hours
        TotalEvents = $sortedEvents.Count
        EventIDCounts = [PSCustomObject]$countsById
        Logs = $logResults
        Events = $sortedEvents
    }

    $json = $result | ConvertTo-Json -Depth 7

    if ($OutputPath) {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($OutputPath, $json, $utf8NoBom)
    }

    Write-Output $json
}
catch {
    $errorResult = [PSCustomObject]@{
        Tool = "security_events"
        Status = "error"
        Hostname = $env:COMPUTERNAME
        Timestamp = (Get-Date).ToString("o")
        Error = $_.Exception.Message
    }

    $errorResult | ConvertTo-Json -Depth 4

    exit 1
}