param(
    [string]$OutPath = "C:\AUTOM\test-output\net_diag.json",
    [string]$out = "",
    [string]$DnsTestHost = "1.1.1.1",
    [string]$DnsQueryName = "google.com"
)

$ErrorActionPreference = "Stop"
if (-not [string]::IsNullOrWhiteSpace($out)) { $OutPath = $out }

$defaultRoutes = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
    Select-Object InterfaceAlias, InterfaceIndex, NextHop, RouteMetric

$gatewayIp = ($defaultRoutes | Select-Object -First 1).NextHop

$gatewayPing = $null
if ($gatewayIp) {
    $gwTest = @(Test-Connection -ComputerName $gatewayIp -Count 2 -ErrorAction SilentlyContinue)
    $latencies = @($gwTest | ForEach-Object {
        if ($null -ne $_.Latency) { [double]$_.Latency }
        elseif ($null -ne $_.ResponseTime) { [double]$_.ResponseTime }
    })

    if ($latencies.Count -gt 0) {
        $avgMs = ($latencies | Measure-Object -Average).Average
        $gatewayPing = [PSCustomObject]@{
            target         = $gatewayIp
            reachable      = $true
            avg_latency_ms = [math]::Round([double]$avgMs, 2)
        }
    } else {
        $gatewayPing = [PSCustomObject]@{
            target         = $gatewayIp
            reachable      = ($gwTest.Count -gt 0)
            avg_latency_ms = $null
        }
    }
}

$dnsResult = $null
try {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $resolved = Resolve-DnsName -Name $DnsQueryName -Server $DnsTestHost -ErrorAction Stop
    $sw.Stop()
    $ips = @($resolved | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress)
    $dnsResult = [PSCustomObject]@{
        query_name = $DnsQueryName
        dns_server = $DnsTestHost
        resolved   = $true
        elapsed_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
        addresses  = $ips
    }
} catch {
    $dnsResult = [PSCustomObject]@{
        query_name = $DnsQueryName
        dns_server = $DnsTestHost
        resolved   = $false
        elapsed_ms = $null
        error      = $_.Exception.Message
    }
}

$payload = [PSCustomObject]@{
    tool      = "net_gateway_dns_latency"
    status    = "success"
    timestamp = (Get-Date).ToUniversalTime().ToString("o")
    gateway   = $gatewayPing
    dns       = $dnsResult
    routes    = @($defaultRoutes)
}

$parentDir = Split-Path -Path $OutPath -Parent
if ($parentDir -and -not (Test-Path -Path $parentDir)) {
    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
}

$payload | ConvertTo-Json -Depth 5 | Set-Content -Path $OutPath -Encoding UTF8
Write-Output "JSON salvo em: $OutPath"