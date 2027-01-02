param(
    [ValidateRange(1,168)]
    [int]$Hours = 24,

    [ValidateRange(1,200)]
    [int]$MaxEvents = 50
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

try {
    $startTime = (Get-Date).AddHours(-$Hours)

    $logs = @("System", "Application")
    $allEvents = @()

    foreach ($log in $logs) {
        $events = Get-WinEvent -FilterHashtable @{
            LogName = $log
            StartTime = $startTime
            Level = 2,3
        } -MaxEvents $MaxEvents -ErrorAction SilentlyContinue

        foreach ($event in $events) {
            $allEvents += [PSCustomObject]@{
                Log = $log
                Time = $event.TimeCreated.ToString("o")
                Level = $event.LevelDisplayName
                EventID = $event.Id
                Provider = $event.ProviderName
                Message = $event.Message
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
        Tool = "system_errors"
        Status = "success"
        Hostname = $env:COMPUTERNAME
        Timestamp = (Get-Date).ToString("o")
        HoursAnalyzed = $Hours
        TotalEvents = $sortedEvents.Count
        EventIDCounts = [PSCustomObject]$countsById
        Events = $sortedEvents
    }

    $result | ConvertTo-Json -Depth 6
}
catch {
    [PSCustomObject]@{
        Tool = "system_errors"
        Status = "error"
        Hostname = $env:COMPUTERNAME
        Timestamp = (Get-Date).ToString("o")
        Error = $_.Exception.Message
    } | ConvertTo-Json -Depth 4

    exit 1
}