param(
    [string]$OutPath = "C:\AUTOM\test-output\listen_ports.json",
    [ValidateSet("All", "Listen", "Established")]
    [string]$State = "All",
    [switch]$GridView
)

$ErrorActionPreference = "Stop"

# Mapa rápido PID -> ProcessName para evitar chamar Get-Process repetidamente
$processMap = @{}
Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    if (-not $processMap.ContainsKey($_.Id)) {
        $processMap[$_.Id] = $_.ProcessName
    }
}

$filterStates = switch ($State) {
    "Listen"      { @("Listen") }
    "Established" { @("Established") }
    default       { @("Listen", "Established") }
}

$connections = Get-NetTCPConnection -State $filterStates -ErrorAction SilentlyContinue | ForEach-Object {
    $statusLabel = if ($_.State -eq "Listen") { "Escutando (Listen)" } else { "Estabelecida (Established)" }
    $procName = if ($processMap.ContainsKey($_.OwningProcess)) { $processMap[$_.OwningProcess] } else { "unknown" }

    [PSCustomObject]@{
        local_address = $_.LocalAddress
        local_port    = [int]$_.LocalPort
        remote_address = $_.RemoteAddress
        remote_port   = [int]$_.RemotePort
        state         = $_.State.ToString()
        status_label  = $statusLabel
        process_name  = $procName
        pid           = [int]$_.OwningProcess
    }
} | Sort-Object status_label, local_port, remote_address

$listenCount = ($connections | Where-Object { $_.state -eq "Listen" }).Count
$establishedCount = ($connections | Where-Object { $_.state -eq "Established" }).Count

$payload = [PSCustomObject]@{
    tool      = "listen_ports"
    status    = "success"
    timestamp = (Get-Date).ToUniversalTime().ToString("o")
    summary   = [PSCustomObject]@{
        total_connections = ($connections | Measure-Object).Count
        listen_count      = $listenCount
        established_count = $establishedCount
    }
    connections = @($connections)
}

if ($GridView) {
    $connections | Select-Object LocalAddress=local_address, LocalPort=local_port, RemoteAddress=remote_address, RemotePort=remote_port, Status=status_label, ProcessName=process_name, OwningProcess=pid |
        Out-GridView -Title "Portas - Listen vs Established"
}

$parentDir = Split-Path -Path $OutPath -Parent
if ($parentDir -and -not (Test-Path -Path $parentDir)) {
    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
}

$payload | ConvertTo-Json -Depth 5 | Set-Content -Path $OutPath -Encoding UTF8
Write-Output "JSON salvo em: $OutPath (Total: $($payload.summary.total_connections) | Listen: $listenCount | Established: $establishedCount)"