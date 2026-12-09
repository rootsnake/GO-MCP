param(
    [ValidateSet("list", "status", "up", "down", "start_daemon")]
    [string]$Action = "list",

    [string]$Stack,

    [switch]$Force,

    [int]$MaxDepth = 3,

    [string[]]$ExtraRoots = @("C:\SYSTEM99", "C:\mcp"),

    [string[]]$ExcludeTopLevel = @(
        "Windows",
        "Program Files",
        "Program Files (x86)",
        "ProgramData",
        "Users",
        "PerfLogs",
        "Recovery",
        "`$Recycle.Bin",
        "System Volume Information",
        "Boot",
        "MSOCache",
        "Config.Msi",
        "Intel",
        "AMD",
        "Drivers",
        "Documents and Settings",
        "inetpub",
        "M1130MFP_M1210MFP_Full_Solution",
        "MSI",
        "Riot Games",
        "Shotcut",
        "Wemade",
        "`$AV_NLL"
    )
)

$ErrorActionPreference = "Stop"

$ComposeNames = @(
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml"
)

function Test-DockerDaemon {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $null = cmd /c "docker info >nul 2>&1"
        return ($LASTEXITCODE -eq 0)
    }
    catch {
        return $false
    }
    finally {
        $ErrorActionPreference = $prev
    }
}

function Resolve-DockerDesktopExe {
    $candidates = @(
        "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe",
        "${env:ProgramFiles(x86)}\Docker\Docker\Docker Desktop.exe",
        "$env:LocalAppData\Docker\Docker Desktop.exe",
        "$env:LocalAppData\Programs\Docker\Docker\Docker Desktop.exe"
    )

    foreach ($c in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($c) -and (Test-Path -LiteralPath $c)) {
            return $c
        }
    }

    $cmd = Get-Command "Docker Desktop.exe" -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source)) {
        return $cmd.Source
    }

    foreach ($regPath in @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Docker Desktop.exe",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Docker Desktop.exe"
    )) {
        $regItem = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
        if ($regItem -and $regItem.'(default)' -and (Test-Path -LiteralPath $regItem.'(default)')) {
            return $regItem.'(default)'
        }
    }

    foreach ($searchDir in @("$env:ProgramFiles", "$env:LocalAppData")) {
        if ($searchDir -and (Test-Path -LiteralPath $searchDir)) {
            $found = Get-ChildItem -LiteralPath $searchDir -Filter "Docker Desktop.exe" -Recurse -Depth 3 -ErrorAction SilentlyContinue |
                Select-Object -First 1
            if ($found) {
                return $found.FullName
            }
        }
    }

    return $null
}

function Get-ComposeServicesAndPorts {
    param([string]$ComposePath)

    $services = @()
    $declaredPorts = @()
    $hostPorts = @()
    $currentService = $null
    $inServices = $false
    $inPorts = $false
    $servicesIndent = -1
    $serviceIndent = -1
    $portsIndent = -1

    foreach ($line in (Get-Content -LiteralPath $ComposePath -ErrorAction SilentlyContinue)) {
        if ($line -match '^\s*(#|$)') { continue }

        $leadingSpaces = 0
        if ($line -match '^(\s*)') {
            $leadingSpaces = $matches[1].Length
        }

        $trimmed = $line.Trim()

        if ($trimmed -eq "services:") {
            $inServices = $true
            $servicesIndent = $leadingSpaces
            $currentService = $null
            $inPorts = $false
            continue
        }

        if ($inServices -and $leadingSpaces -le $servicesIndent -and $trimmed -notmatch '^-') {
            $inServices = $false
            $currentService = $null
            $inPorts = $false
        }

        if ($inServices) {
            if ($serviceIndent -eq -1 -and $leadingSpaces -gt $servicesIndent -and $trimmed -match '^([a-zA-Z0-9_-]+):') {
                $serviceIndent = $leadingSpaces
                $currentService = $matches[1]
                $services += $currentService
                $inPorts = $false
                continue
            }
            elseif ($serviceIndent -ne -1 -and $leadingSpaces -eq $serviceIndent -and $trimmed -match '^([a-zA-Z0-9_-]+):') {
                $currentService = $matches[1]
                $services += $currentService
                $inPorts = $false
                continue
            }

            if ($currentService -and $trimmed -eq "ports:") {
                $inPorts = $true
                $portsIndent = $leadingSpaces
                continue
            }

            if ($inPorts) {
                if ($leadingSpaces -le $portsIndent -and $trimmed -notmatch '^-') {
                    $inPorts = $false
                }
                elseif ($trimmed -match '^-\s*"?([^"#]+)"?') {
                    $portMapping = $matches[1].Trim().Trim("'").Trim('"')
                    if ($portMapping) {
                        $declaredPorts += $portMapping
                        $cleanMapping = ($portMapping -split '/')[0]
                        $parts = $cleanMapping -split ':'
                        if ($parts.Count -ge 2) {
                            $candidateHostPort = $parts[$parts.Count - 2]
                            if ($candidateHostPort -match '^\d+$') {
                                $hostPorts += [int]$candidateHostPort
                            }
                        }
                    }
                }
            }
        }
    }

    [PSCustomObject]@{
        services       = @($services | Select-Object -Unique)
        declared_ports = @($declaredPorts | Select-Object -Unique)
        host_ports     = @($hostPorts | Select-Object -Unique)
    }
}

function Get-AllContainers {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $list = @()
    try {
        $raw = cmd /c "docker ps -a --format `"{{json .}}`" 2>nul"
        if ($raw) {
            foreach ($line in $raw) {
                if (-not [string]::IsNullOrWhiteSpace($line)) {
                    $obj = $line | ConvertFrom-Json
                    $composeProject = $null
                    if ($obj.Labels -match '(?:^|,)com\.docker\.compose\.project=([^,]+)') {
                        $composeProject = $matches[1].ToLower()
                    }
                    $list += [PSCustomObject]@{
                        name            = $obj.Names
                        state           = $obj.State
                        status          = $obj.Status
                        ports           = $obj.Ports
                        compose_project = $composeProject
                    }
                }
            }
        }
    }
    finally {
        $ErrorActionPreference = $prev
    }
    return @($list)
}

function Get-StackContainers {
    param(
        [string]$StackName,
        [array]$Containers
    )

    $normalized = $StackName.ToLower()
    [object[]]$matched = @()

    foreach ($c in $Containers) {
        if (-not [string]::IsNullOrWhiteSpace($c.compose_project)) {
            if ($c.compose_project -eq $normalized) {
                $matched += [PSCustomObject]@{
                    name   = $c.name
                    state  = $c.state
                    status = $c.status
                    ports  = $c.ports
                }
            }
        }
        else {
            if ($c.name -like "$normalized*") {
                $matched += [PSCustomObject]@{
                    name   = $c.name
                    state  = $c.state
                    status = $c.status
                    ports  = $c.ports
                }
            }
        }
    }

    return ,$matched
}

function Get-PortConflicts {
    param([int[]]$HostPorts)

    if (-not $HostPorts -or $HostPorts.Count -eq 0) {
        return @()
    }

    $listening = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty LocalPort -Unique

    $conflicts = @()
    foreach ($p in $HostPorts) {
        if ($listening -contains $p) {
            $conflicts += $p
        }
    }
    return @($conflicts | Select-Object -Unique)
}

# 1. Raizes de C:\ filtradas + raizes extras
$DriveRoots = @()
if (Test-Path -LiteralPath "C:\") {
    $DriveRoots = Get-ChildItem -LiteralPath "C:\" -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object {
            $dirName = $_.Name
            $matched = $false
            foreach ($ex in $ExcludeTopLevel) {
                if ($dirName -ieq $ex -or $dirName -like "$ex*") {
                    $matched = $true
                    break
                }
            }
            -not $matched
        } |
        Select-Object -ExpandProperty FullName
}

$SearchRoots = @($ExtraRoots + $DriveRoots) |
    Where-Object { $_ -and (Test-Path -LiteralPath $_) } |
    ForEach-Object { $_.TrimEnd("\") } |
    Sort-Object -Unique

# 2. Busca arquivos compose
$ComposeFiles = foreach ($root in $SearchRoots) {
    Get-ChildItem -LiteralPath $root -Recurse -Depth $MaxDepth -File -ErrorAction SilentlyContinue |
        Where-Object {
            $ComposeNames -contains $_.Name -and
            $_.FullName -notmatch "\\(node_modules|\.git|venv|\.venv|__pycache__)\\"
        }
}

# 3. Testa se o daemon Docker esta acessivel sem disparar NativeCommandError
$DaemonRunning = Test-DockerDaemon
$Containers = @()
if ($DaemonRunning) {
    $Containers = Get-AllContainers
}

# 4. Monta inventario das stacks
$Stacks = foreach ($file in ($ComposeFiles | Sort-Object FullName -Unique)) {
    $stackDir  = $file.Directory.FullName
    $stackName = $file.Directory.Name.ToLower()
    $parsed    = Get-ComposeServicesAndPorts -ComposePath $file.FullName

    $matchedContainers = @()
    if ($DaemonRunning) {
        $matchedContainers = Get-StackContainers -StackName $stackName -Containers $Containers
    }

    [PSCustomObject]@{
        stack              = $stackName
        compose_file       = $file.FullName
        stack_dir          = $stackDir
        services           = $parsed.services
        declared_ports     = $parsed.declared_ports
        host_ports         = $parsed.host_ports
        total_containers   = $matchedContainers.Count
        running_containers = @($matchedContainers | Where-Object { $_.state -eq "running" }).Count
        containers         = $matchedContainers
    }
}

# 4.5. Iniciar Docker Desktop quando solicitado
if ($Action -eq "start_daemon") {
    if (-not $DaemonRunning) {
        $svc = Get-Service -Name "com.docker.service" -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne "Running") {
            Start-Service -Name "com.docker.service" -ErrorAction SilentlyContinue
        }

        $dockerDesktopExe = Resolve-DockerDesktopExe
        if (-not $dockerDesktopExe) {
            [PSCustomObject]@{
                ok                 = $false
                action             = "start_daemon"
                dockerDaemonActive = $false
                reason             = "Docker Desktop.exe nao encontrado no sistema."
            } | ConvertTo-Json -Depth 4
            exit 1
        }

        Start-Process -FilePath $dockerDesktopExe | Out-Null

        $deadline = (Get-Date).AddSeconds(65)
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 2
            if (Test-DockerDaemon) {
                $DaemonRunning = $true
                break
            }
        }
    }

    if (-not $DaemonRunning) {
        [PSCustomObject]@{
            ok                 = $false
            action             = "start_daemon"
            dockerDaemonActive = $false
            reason             = "Docker Desktop aberto, mas o motor Linux ainda esta iniciando. Aguarde mais alguns segundos e clique em Listar stacks Docker."
        } | ConvertTo-Json -Depth 4
        exit 1
    }

    [PSCustomObject]@{
        ok                 = $true
        action             = "start_daemon"
        dockerDaemonActive = $true
        stackCount         = @($Stacks).Count
        stacks             = @($Stacks | Select-Object -ExpandProperty stack)
    } | ConvertTo-Json -Depth 4
    exit 0
}

# 5. Acoes unitarias (up / down / status)
if ($Action -in @("up", "down", "status")) {
    if ([string]::IsNullOrWhiteSpace($Stack)) {
        [PSCustomObject]@{
            ok                 = $false
            action             = $Action
            dockerDaemonActive = $DaemonRunning
            reason             = "Informe o nome da stack (ex.: ragnarok)."
        } | ConvertTo-Json -Depth 6
        exit 1
    }

    $targetStack = $Stacks | Where-Object { $_.stack -ieq $Stack } | Select-Object -First 1
    if (-not $targetStack) {
        [PSCustomObject]@{
            ok                 = $false
            action             = $Action
            dockerDaemonActive = $DaemonRunning
            stack              = $Stack
            reason             = "Stack '$Stack' nao encontrada nas pastas monitoradas."
            availableStacks    = @($Stacks | Select-Object -ExpandProperty stack)
        } | ConvertTo-Json -Depth 6
        exit 1
    }

    if (-not $DaemonRunning) {
        [PSCustomObject]@{
            ok                 = $false
            action             = $Action
            dockerDaemonActive = $false
            stack              = $targetStack.stack
            reason             = "Docker daemon nao esta rodando. Clique em 'Ligar Docker Desktop' primeiro."
        } | ConvertTo-Json -Depth 6
        exit 1
    }

    switch ($Action) {
        "up" {
            $prev = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $composeOutput = docker compose -p $targetStack.stack -f $targetStack.compose_file up -d 2>&1
                $upCode = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $prev
            }
            if ($upCode -ne 0) {
                $errText = ($composeOutput | Out-String).Trim()
                [PSCustomObject]@{
                    ok                 = $false
                    action             = "up"
                    dockerDaemonActive = $true
                    stack              = $targetStack.stack
                    compose_file       = $targetStack.compose_file
                    reason             = if ($errText) { $errText } else { "Falha ao executar 'docker compose up -d'." }
                } | ConvertTo-Json -Depth 6
                exit 1
            }
        }
        "down" {
            $prev = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try {
                $composeOutput = docker compose -p $targetStack.stack -f $targetStack.compose_file down --remove-orphans 2>&1
                $downCode = $LASTEXITCODE
            }
            finally {
                $ErrorActionPreference = $prev
            }
            if ($downCode -ne 0) {
                $errText = ($composeOutput | Out-String).Trim()
                [PSCustomObject]@{
                    ok                 = $false
                    action             = "down"
                    dockerDaemonActive = $true
                    stack              = $targetStack.stack
                    compose_file       = $targetStack.compose_file
                    reason             = if ($errText) { $errText } else { "Falha ao executar 'docker compose down'." }
                } | ConvertTo-Json -Depth 6
                exit 1
            }
        }
        "status" {
        }
    }

    $ContainersAfter = Get-AllContainers
    $afterMatched = Get-StackContainers -StackName $targetStack.stack -Containers $ContainersAfter

    [PSCustomObject]@{
        ok                 = $true
        action             = $Action
        dockerDaemonActive = $true
        stack              = $targetStack.stack
        compose_file       = $targetStack.compose_file
        services           = $targetStack.services
        declared_ports     = $targetStack.declared_ports
        host_ports         = $targetStack.host_ports
        total_containers   = $afterMatched.Count
        running_containers = @($afterMatched | Where-Object { $_.state -eq "running" }).Count
        containers         = $afterMatched
    } | ConvertTo-Json -Depth 6
    exit 0
}

[PSCustomObject]@{
    ok                 = $true
    action             = "list"
    dockerDaemonActive = $DaemonRunning
    scannedRoots       = $SearchRoots
    stackCount         = @($Stacks).Count
    stacks             = @($Stacks)
} | ConvertTo-Json -Depth 6