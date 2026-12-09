param(
    [ValidateRange(1,65535)][int]$Port = 8000,
    [switch]$RegisterAtLogon,
    [ipaddress]$FlareAddress,
    [ValidateRange(1,65535)][int]$FlarePort = 8444,
    [ipaddress]$LanAddress,
    [ValidateRange(1,32)][int]$LanPrefixLength = 24,
    [switch]$AutoLan
)

$ErrorActionPreference = 'Stop'
$backend = Join-Path $PSScriptRoot 'backend'
$frontend = Join-Path $PSScriptRoot 'frontend'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$vite = Join-Path $frontend 'node_modules\vite\bin\vite.js'
$node = (Get-Command node -CommandType Application).Source
foreach ($path in @($python, $vite, (Join-Path $backend '.env'))) {
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Missing $path. Complete the localhost setup in README.md first."
    }
}

$configuration = Get-Content -LiteralPath (Join-Path $backend '.env') -Raw
if ($configuration -notmatch '(?m)^\s*DATABASE_URL\s*=\s*mysql\+aiomysql://') {
    throw 'The localhost launcher requires MySQL. Run .\setup-mysql.ps1 from the project root first.'
}

if ($RegisterAtLogon) {
    & (Join-Path $backend 'register-logon.ps1') -TaskName 'MalScope Localhost Portal' -ScriptPath $PSCommandPath -Port $Port
    return
}

$logDir = Join-Path $PSScriptRoot 'logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$env:MALSCOPE_BACKEND_PORT = "$Port"
$env:PORTAL_LAN_INTERFACE = $null
$apiArguments = @('-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', $Port)
if ($AutoLan -and ($LanAddress -or $Port -eq 5173)) { throw 'Automatic LAN detection requires a separate local API port and no fixed LAN address.' }
if ($LanAddress -or $AutoLan) {
    if ($AutoLan) {
        $discover = Join-Path $PSScriptRoot 'Get-PortalLan.ps1'
        $lanState = Join-Path $logDir "portal-lan-$PID.txt"
        $apiArguments = @('-m', 'app.serve_portal', '--port', $Port, '--lan-state', [IO.Path]::GetFileName($lanState))
    } else {
        if ($LanAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $LanAddress.Equals($FlareAddress) -or $Port -eq 5173) {
            throw 'Use a separate LAN IPv4 address and keep API port 5173 available for the LAN portal.'
        }
        $env:PORTAL_LAN_INTERFACE = "$($LanAddress.IPAddressToString)/$LanPrefixLength"
        $apiArguments = @('-m', 'app.serve_portal', '--port', $Port)
    }
    Push-Location -LiteralPath $frontend
    try {
        & $node $vite build --configLoader runner --logLevel error *> (Join-Path $logDir 'frontend-build.log')
        if ($LASTEXITCODE -ne 0) { throw "LAN portal build failed. See $logDir\frontend-build.log." }
    } finally {
        Pop-Location
    }
}
$processes = @()
Push-Location -LiteralPath $backend
try {
    & $python -m alembic upgrade head *> (Join-Path $logDir 'migration.log')
    if ($LASTEXITCODE -ne 0) {
        throw "Database migration failed. See $logDir\migration.log."
    }
    if ($AutoLan) { [IO.File]::WriteAllText($lanState, '') }
    $processes += Start-Process -FilePath $python -ArgumentList $apiArguments -WorkingDirectory $backend -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $logDir 'api.log') -RedirectStandardError (Join-Path $logDir 'api.error.log')
    $processes += Start-Process -FilePath $node -ArgumentList @("`"$vite`"", '--host', '127.0.0.1', '--port', '5173', '--strictPort', '--configLoader', 'runner') -WorkingDirectory $frontend -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $logDir 'frontend.log') -RedirectStandardError (Join-Path $logDir 'frontend.error.log')
    if ($FlareAddress) {
        $listener = Join-Path $PSScriptRoot 'start-flare-listener.ps1'
        $listenerArgs = @('-NoProfile', '-File', "`"$listener`"", '-BindAddress', $FlareAddress.IPAddressToString, '-Port', $FlarePort, '-UseHttp')
        $listenerShell = (Get-Command powershell.exe -CommandType Application).Source
        $processes += Start-Process -FilePath $listenerShell -ArgumentList $listenerArgs -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $logDir 'flare-listener.log') -RedirectStandardError (Join-Path $logDir 'flare-listener.error.log')
        Write-Output "FLARE worker URL http://${FlareAddress}:${FlarePort}"
    }
    Write-Output "Starting MalScope at http://127.0.0.1:5173. Logs are in $logDir."
    if ($LanAddress) { Write-Output "LAN portal and Live Lab http://${LanAddress}:5173" }
    $nextCheck = [datetime]::MinValue
    $previousLan = $null
    while ($true) {
        if ($AutoLan -and [datetime]::UtcNow -ge $nextCheck) {
            $nextCheck = [datetime]::UtcNow.AddSeconds(5)
            $lan = & $discover -ExcludeAddress $FlareAddress
            $cidr = if ($lan) { "$($lan.Address)/$($lan.PrefixLength)" } else { '' }
            if ($cidr -ne $previousLan) {
                [IO.File]::WriteAllText("$lanState.new", $cidr)
                [IO.File]::Replace("$lanState.new", $lanState, [System.Management.Automation.Language.NullString]::Value)
                $previousLan = $cidr
                if ($lan) { Write-Output "Phone and Live Lab URL on this LAN: http://$($lan.Address):5173" }
                else { Write-Output 'Waiting for a private IPv4 Wi-Fi or Ethernet connection. Localhost is available.' }
            }
        }
        foreach ($process in $processes) {
            if ($process.HasExited) {
                throw "A MalScope process stopped with exit code $($process.ExitCode). See $logDir."
            }
        }
        Start-Sleep -Seconds 1
    }
}
finally {
    foreach ($process in $processes) {
        if (-not $process.HasExited) {
            & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /PID $process.Id /T /F *> $null
        }
    }
    if ($AutoLan) { Remove-Item -LiteralPath $lanState,"$lanState.new" -Force -ErrorAction SilentlyContinue }
    Pop-Location
}
