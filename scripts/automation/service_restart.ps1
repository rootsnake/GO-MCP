param(
    [Parameter(Mandatory = $true)]
    [string]$ServiceName,
    [string]$OutPath = "C:\AUTOM\test-output\service_restart.json",
    [string]$out = "",
    [string[]]$Allowlist = @("com.docker.service", "MariaDB", "MySQL", "W32Time", "Spooler"),
    [switch]$Apply,
    [switch]$ConfirmAction
)

$ErrorActionPreference = "Stop"
if (-not [string]::IsNullOrWhiteSpace($out)) { $OutPath = $out }

$allowed = $false
foreach ($item in $Allowlist) {
    if ($ServiceName -ieq $item) {
        $allowed = $true
        break
    }
}

$svcBefore = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$beforeState = if ($svcBefore) { $svcBefore.Status.ToString() } else { "NotFound" }

$dryRun = -not ($Apply -and $ConfirmAction)
$actionStatus = "dry_run_planned"
$errorMsg = $null
$afterState = $beforeState

if (-not $allowed) {
    $actionStatus = "blocked_not_in_allowlist"
    $errorMsg = "Servico '$ServiceName' nao esta na allowlist permitida."
} elseif (-not $svcBefore) {
    $actionStatus = "not_found"
    $errorMsg = "Servico '$ServiceName' nao encontrado no host."
} elseif (-not $dryRun) {
    try {
        Restart-Service -Name $ServiceName -Force -ErrorAction Stop
        Start-Sleep -Seconds 2
        $svcAfter = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        $afterState = if ($svcAfter) { $svcAfter.Status.ToString() } else { "Unknown" }
        $actionStatus = if ($afterState -eq "Running") { "restarted_healthy" } else { "restarted_check_required" }
    } catch {
        $actionStatus = "error"
        $errorMsg = $_.Exception.Message
    }
}

$payload = [PSCustomObject]@{
    tool          = "service_restart_safe"
    status        = if ($errorMsg) { "warning_or_error" } else { "success" }
    dry_run       = $dryRun
    timestamp     = (Get-Date).ToUniversalTime().ToString("o")
    target        = $ServiceName
    in_allowlist  = $allowed
    before_state  = $beforeState
    after_state   = $afterState
    action_status = $actionStatus
    error         = $errorMsg
    note          = if ($dryRun) { "Nenhuma alteracao aplicada. Use -Apply -ConfirmAction para executar." } else { "Acao executada." }
}

$parentDir = Split-Path -Path $OutPath -Parent
if ($parentDir -and -not (Test-Path -Path $parentDir)) {
    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
}

$payload | ConvertTo-Json -Depth 5 | Set-Content -Path $OutPath -Encoding UTF8
Write-Output "[$actionStatus] JSON salvo em: $OutPath (Antes: $beforeState | Depois: $afterState)"