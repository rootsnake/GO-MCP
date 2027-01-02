<#
.SYNOPSIS
    defender_status - Estado do Windows Defender (somente leitura).
.DESCRIPTION
    Protecao em tempo real, idade das assinaturas, ultima varredura e
    ameacas recentes (Get-MpThreatDetection, se disponivel).
    Se o Defender nao estiver disponivel (ex.: antivirus de terceiros),
    retorna warning com defender_available=false, nao erro.
    Nao altera nada. Saida: JSON unico no stdout (envelope padrao v2).
.PARAMETER ThreatDays
    Janela para ameacas recentes em dias (1-90, padrao 30).
.PARAMETER OutPath
    Opcional: tambem grava o JSON neste arquivo. Alias: -out.
.PARAMETER Compact
    JSON em uma linha so.
.EXAMPLE
    .\defender_status.ps1
.EXAMPLE
    .\defender_status.ps1 -ThreatDays 7 -out C:\temp\defender.json
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 90)]
    [int]$ThreatDays = 30,

    [Alias("out")]
    [string]$OutPath = "",

    [switch]$Compact
)

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$OutputEncoding = [System.Text.Encoding]::UTF8

$script:ToolName = "defender_status"
$script:ToolVersion = "2.0.0"
$script:Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$script:Warnings = [System.Collections.Generic.List[string]]::new()

function Write-Envelope {
    param(
        [string]$Status,
        $Summary,
        $Data,
        [bool]$DryRun = $true,
        [string]$ErrorMessage = $null
    )
    $script:Stopwatch.Stop()
    $envelope = [PSCustomObject][ordered]@{
        tool        = $script:ToolName
        version     = $script:ToolVersion
        status      = $Status
        timestamp   = (Get-Date).ToUniversalTime().ToString("o")
        hostname    = $env:COMPUTERNAME
        duration_ms = [math]::Round($script:Stopwatch.Elapsed.TotalMilliseconds, 2)
        dry_run     = $DryRun
        summary     = $Summary
        data        = $Data
        warnings    = @($script:Warnings)
        error       = $ErrorMessage
    }
    if ($Compact) { $json = $envelope | ConvertTo-Json -Depth 8 -Compress }
    else { $json = $envelope | ConvertTo-Json -Depth 8 }
    if (-not [string]::IsNullOrWhiteSpace($OutPath)) {
        $parentDir = Split-Path -Path $OutPath -Parent
        if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }
        Set-Content -LiteralPath $OutPath -Value $json -Encoding UTF8
    }
    Write-Output $json
}

function ConvertTo-IsoUtc {
    param($Value)
    if ($null -eq $Value) { return $null }
    try { return ([datetime]$Value).ToUniversalTime().ToString("o") }
    catch { return [string]$Value }
}

try {
    $mpStatus = $null
    if (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $mpStatus = Get-MpComputerStatus -ErrorAction Stop
        }
        catch {
            $script:Warnings.Add("Get-MpComputerStatus falhou: $($_.Exception.Message)")
        }
    }

    if (-not $mpStatus) {
        $script:Warnings.Add("Windows Defender nao disponivel neste host (antivirus de terceiros ou modulo ausente)")
        $summary = [PSCustomObject][ordered]@{
            defender_available = $false
            warning_count      = $script:Warnings.Count
        }
        $data = [PSCustomObject][ordered]@{ defender_available = $false }
        Write-Envelope -Status "warning" -Summary $summary -Data $data -DryRun $true
        exit 0
    }

    if (-not $mpStatus.AntivirusEnabled) {
        $script:Warnings.Add("Antivirus do Defender esta DESATIVADO")
    }
    if (-not $mpStatus.RealTimeProtectionEnabled) {
        $script:Warnings.Add("Protecao em tempo real esta DESATIVADA")
    }
    if ($null -ne $mpStatus.AntivirusSignatureAge -and [int64]$mpStatus.AntivirusSignatureAge -gt 3 -and [int64]$mpStatus.AntivirusSignatureAge -lt 4294967295) {
        $script:Warnings.Add("Assinaturas com $($mpStatus.AntivirusSignatureAge) dias de idade (atualizar)")
    }
    # QuickScanAge/FullScanAge sao UInt32; 4294967295 (UInt32.MaxValue)
    # e o sentinela de "nunca varreu" — [int] estoura. Usa Int64 e
    # trata sentinela/ausente como null + aviso honesto.
    function ConvertTo-ScanAgeDays {
        param($Value)
        if ($null -eq $Value) { return $null }
        $v = [int64]$Value
        if ($v -ge 4294967295) { return $null }
        return $v
    }
    $quickScanAge = ConvertTo-ScanAgeDays $mpStatus.QuickScanAge
    $fullScanAge = ConvertTo-ScanAgeDays $mpStatus.FullScanAge
    $ages = @($quickScanAge, $fullScanAge) | Where-Object { $null -ne $_ }
    $lastScanAge = $null
    if ($ages.Count -gt 0) { $lastScanAge = ($ages | Measure-Object -Minimum).Minimum }
    if ($null -eq $lastScanAge) {
        $script:Warnings.Add("Nenhuma varredura do Defender registrada (QuickScan/FullScan nunca executaram ou idade indisponivel)")
    }
    elseif ($lastScanAge -gt 14) {
        $script:Warnings.Add("Ultima varredura ha $lastScanAge dias")
    }

    $threats = @()
    if (Get-Command -Name Get-MpThreatDetection -ErrorAction SilentlyContinue) {
        try {
            $since = (Get-Date).AddDays(-$ThreatDays)
            $threats = @(Get-MpThreatDetection -ErrorAction Stop |
                Where-Object { $_.InitialDetectionTime -ge $since } |
                Sort-Object -Property InitialDetectionTime -Descending |
                Select-Object -First 20 |
                ForEach-Object {
                    [PSCustomObject][ordered]@{
                        threat_id          = $_.ThreatID
                        detection_time_utc = ConvertTo-IsoUtc $_.InitialDetectionTime
                        action_success     = $_.ActionSuccess
                        resources          = @($_.Resources)
                    }
                })
        }
        catch {
            $script:Warnings.Add("Get-MpThreatDetection falhou: $($_.Exception.Message)")
        }
    }
    if ($threats.Count -gt 0) {
        $script:Warnings.Add("$($threats.Count) deteccao(oes) de ameaca nos ultimos $ThreatDays dias")
    }

    $summary = [PSCustomObject][ordered]@{
        defender_available       = $true
        antivirus_enabled        = [bool]$mpStatus.AntivirusEnabled
        real_time_protection     = [bool]$mpStatus.RealTimeProtectionEnabled
        signature_age_days       = $mpStatus.AntivirusSignatureAge
        last_scan_age_days       = $lastScanAge
        recent_threats_count     = $threats.Count
        warning_count            = $script:Warnings.Count
    }
    $data = [PSCustomObject][ordered]@{
        defender_available          = $true
        antivirus_enabled           = [bool]$mpStatus.AntivirusEnabled
        real_time_protection        = [bool]$mpStatus.RealTimeProtectionEnabled
        tamper_protection           = if ($mpStatus.PSObject.Properties.Name -contains "IsTamperProtected") { [bool]$mpStatus.IsTamperProtected } else { $null }
        signature_version           = $mpStatus.AntivirusSignatureVersion
        signature_age_days          = $mpStatus.AntivirusSignatureAge
        signature_last_updated_utc  = ConvertTo-IsoUtc $mpStatus.AntivirusSignatureLastUpdated
        quick_scan_age_days         = $quickScanAge
        quick_scan_end_utc          = ConvertTo-IsoUtc $mpStatus.QuickScanEndTime
        full_scan_age_days          = $fullScanAge
        full_scan_end_utc           = ConvertTo-IsoUtc $mpStatus.FullScanEndTime
        recent_threats              = $threats
    }

    $status = if ($script:Warnings.Count -gt 0) { "warning" } else { "success" }
    Write-Envelope -Status $status -Summary $summary -Data $data -DryRun $true
    exit 0
}
catch {
    Write-Envelope -Status "error" -Summary $null -Data $null -DryRun $true -ErrorMessage $_.Exception.Message
    exit 1
}
