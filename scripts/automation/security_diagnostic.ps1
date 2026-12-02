$ErrorActionPreference = "Stop"

try {
    # Microsoft Defender
    $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue

    $defenderData = if ($defender) {
        [PSCustomObject]@{
            AntivirusEnabled = $defender.AntivirusEnabled
            RealTimeProtectionEnabled = $defender.RealTimeProtectionEnabled
            AMServiceEnabled = $defender.AMServiceEnabled
            SignatureAgeDays = $defender.AntivirusSignatureAge
        }
    } else {
        "Unavailable"
    }

    # Firewall
    $firewall = @(
        Get-NetFirewallProfile -ErrorAction SilentlyContinue |
        ForEach-Object {
            [PSCustomObject]@{
                Profile = $_.Name
                Enabled = $_.Enabled
            }
        }
    )

    # Administradores locais
    $admins = @(
        Get-LocalGroupMember -Group "Administrators" `
            -ErrorAction SilentlyContinue |
        ForEach-Object {
            [PSCustomObject]@{
                Name = $_.Name
                ObjectClass = $_.ObjectClass
                PrincipalSource = $_.PrincipalSource
            }
        }
    )

    # Inicialização
    $startup = @(
        Get-CimInstance Win32_StartupCommand `
            -ErrorAction SilentlyContinue |
        ForEach-Object {
            [PSCustomObject]@{
                Name = $_.Name
                Command = $_.Command
                Location = $_.Location
                User = $_.User
            }
        }
    )

    # Processos com assinatura não validada
    $signatureFindings = @()

    $processes = Get-CimInstance Win32_Process `
        -ErrorAction SilentlyContinue

    foreach ($proc in $processes) {
        if (-not $proc.ExecutablePath) {
            continue
        }

        if (-not (Test-Path -LiteralPath $proc.ExecutablePath)) {
            continue
        }

        try {
            $signature = Get-AuthenticodeSignature `
                -FilePath $proc.ExecutablePath `
                -ErrorAction Stop

            if ($signature.Status -ne "Valid") {
                $signatureFindings += [PSCustomObject]@{
                    Name = $proc.Name
                    PID = $proc.ProcessId
                    Path = $proc.ExecutablePath
                    SignatureStatus = [string]$signature.Status
                }
            }
        }
        catch {
            $signatureFindings += [PSCustomObject]@{
                Name = $proc.Name
                PID = $proc.ProcessId
                Path = $proc.ExecutablePath
                SignatureStatus = "CheckFailed"
            }
        }

        # Limite de coleta
        if ($signatureFindings.Count -ge 30) {
            break
        }
    }

    $result = [PSCustomObject]@{
        Tool = "security_diagnostic"
        Status = "success"
        Timestamp = (Get-Date).ToString("o")
        Hostname = $env:COMPUTERNAME
        Defender = $defenderData
        Firewall = $firewall
        LocalAdmins = $admins
        Startup = $startup
        SignatureFindings = $signatureFindings
    }

    $result | ConvertTo-Json -Depth 7
}
catch {
    [PSCustomObject]@{
        Tool = "security_diagnostic"
        Status = "error"
        Timestamp = (Get-Date).ToString("o")
        Hostname = $env:COMPUTERNAME
        Error = $_.Exception.Message
    } | ConvertTo-Json -Depth 4

    exit 1
}