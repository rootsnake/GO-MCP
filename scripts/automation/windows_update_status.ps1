<#
.SYNOPSIS
    windows_update_status - Estado do Windows Update (somente leitura).
.DESCRIPTION
    Reboot pendente, servico wuauserv, ultima busca/instalacao com sucesso
    (registro), ultimos hotfixes instalados e, opcionalmente, updates
    pendentes via COM (sem modulo externo). Nao altera nada.
    Saida: JSON unico no stdout (envelope padrao v2).
.PARAMETER CheckPending
    Consulta updates pendentes via COM. Pode demorar e usar rede;
    por isso e opt-in. Sem ele, pending_count vem null.
.PARAMETER OutPath
    Opcional: tambem grava o JSON neste arquivo. Alias: -out.
.PARAMETER Compact
    JSON em uma linha so.
.EXAMPLE
    .\windows_update_status.ps1
.EXAMPLE
    .\windows_update_status.ps1 -CheckPending
#>
[CmdletBinding()]
param(
    [switch]$CheckPending,

    [Alias("out")]
    [string]$OutPath = "",

    [switch]$Compact
)

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$OutputEncoding = [System.Text.Encoding]::UTF8

$script:ToolName = "windows_update_status"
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

function Get-RegistryValue {
    param([string]$Path, [string]$Name)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return $null }
        $props = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
        if ($props.PSObject.Properties.Name -contains $Name) {
            return $props.$Name
        }
        return $null
    }
    catch {
        $script:Warnings.Add("Registro $Path : $($_.Exception.Message)")
        return $null
    }
}

try {
    # --- Reboot pendente (3 sinais classicos) ---
    $rebootReasons = @()
    if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") {
        $rebootReasons += "component_based_servicing"
    }
    if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") {
        $rebootReasons += "windows_update"
    }
    $pendingRename = Get-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name "PendingFileRenameOperations"
    if ($pendingRename) { $rebootReasons += "pending_file_rename" }
    $rebootPending = $rebootReasons.Count -gt 0
    if ($rebootPending) {
        $script:Warnings.Add("Reboot pendente: $($rebootReasons -join ', ')")
    }

    # --- Servico do Windows Update ---
    $wuService = Get-CimInstance -ClassName Win32_Service -Filter "Name='wuauserv'" -ErrorAction SilentlyContinue
    $wuState = if ($wuService) { $wuService.State } else { "NotFound" }
    $wuStartMode = if ($wuService) { $wuService.StartMode } else { $null }
    if ($wuStartMode -eq "Disabled") {
        $script:Warnings.Add("Servico wuauserv esta Disabled: updates nao serao buscados/instalados")
    }

    # --- Ultima busca/instalacao com sucesso (registro) ---
    $resultsBase = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results"
    $lastDetect = Get-RegistryValue -Path "$resultsBase\Detect" -Name "LastSuccessTime"
    $lastInstall = Get-RegistryValue -Path "$resultsBase\Install" -Name "LastSuccessTime"

    # --- Ultimos hotfixes ---
    $hotfixes = @()
    try {
        $hotfixes = @(Get-HotFix -ErrorAction Stop |
            Where-Object { $_.InstalledOn } |
            Sort-Object -Property InstalledOn -Descending |
            Select-Object -First 5 |
            ForEach-Object {
                [PSCustomObject][ordered]@{
                    hotfix_id     = $_.HotFixID
                    description   = $_.Description
                    installed_on  = ([datetime]$_.InstalledOn).ToString("yyyy-MM-dd")
                }
            })
    }
    catch {
        $script:Warnings.Add("Get-HotFix falhou: $($_.Exception.Message)")
    }
    $lastHotfixDate = if ($hotfixes.Count -gt 0) { $hotfixes[0].installed_on } else { $null }
    if ($lastHotfixDate) {
        $daysSince = ((Get-Date) - [datetime]::Parse($lastHotfixDate)).Days
        if ($daysSince -gt 45) {
            $script:Warnings.Add("Ultimo hotfix ha $daysSince dias ($lastHotfixDate): verificar Windows Update")
        }
    }

    # --- Updates pendentes (opt-in, via COM, sem modulo externo) ---
    $pendingCount = $null
    $pendingTitles = @()
    if ($CheckPending) {
        try {
            $session = New-Object -ComObject Microsoft.Update.Session
            $searcher = $session.CreateUpdateSearcher()
            $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
            $pendingCount = $result.Updates.Count
            $titles = @()
            for ($i = 0; $i -lt [math]::Min($pendingCount, 20); $i++) {
                $titles += [string]$result.Updates.Item($i).Title
            }
            $pendingTitles = $titles
            if ($pendingCount -gt 0) {
                $script:Warnings.Add("$pendingCount update(s) pendente(s) de instalacao")
            }
        }
        catch {
            $script:Warnings.Add("Consulta de updates pendentes falhou: $($_.Exception.Message)")
        }
    }

    $summary = [PSCustomObject][ordered]@{
        reboot_pending   = $rebootPending
        wuauserv_state   = $wuState
        last_hotfix_date = $lastHotfixDate
        pending_checked  = [bool]$CheckPending
        pending_count    = $pendingCount
        warning_count    = $script:Warnings.Count
    }
    $data = [PSCustomObject][ordered]@{
        reboot_pending        = $rebootPending
        reboot_reasons        = $rebootReasons
        wuauserv              = [PSCustomObject][ordered]@{ state = $wuState; start_mode = $wuStartMode }
        last_detect_success   = if ($lastDetect) { [string]$lastDetect } else { $null }
        last_install_success  = if ($lastInstall) { [string]$lastInstall } else { $null }
        recent_hotfixes       = $hotfixes
        pending_titles        = $pendingTitles
    }

    $status = if ($script:Warnings.Count -gt 0) { "warning" } else { "success" }
    Write-Envelope -Status $status -Summary $summary -Data $data -DryRun $true
    exit 0
}
catch {
    Write-Envelope -Status "error" -Summary $null -Data $null -DryRun $true -ErrorMessage $_.Exception.Message
    exit 1
}
