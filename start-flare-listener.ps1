param(
    [Parameter(Mandatory)][ipaddress]$BindAddress,
    [ValidateRange(1,65535)][int]$Port = 8443,
    [string]$TlsDirectory,
    [switch]$UseHttp
)

$ErrorActionPreference = 'Stop'
if ($BindAddress.Equals([ipaddress]::Any) -or $BindAddress.Equals([ipaddress]::IPv6Any)) {
    throw 'Specify the PC address on the FLARE network.'
}
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$listenerArguments = @('-m', 'uvicorn', 'app.flare_api:api', '--host', $BindAddress.IPAddressToString, '--port', $Port, '--no-proxy-headers')
if ($UseHttp) {
    $octets = $BindAddress.GetAddressBytes()
    if ($octets.Length -ne 4 -or -not (
        $octets[0] -in 10,127 -or
        ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or
        ($octets[0] -eq 192 -and $octets[1] -eq 168)
    )) {
        throw 'HTTP requires a private IPv4 address.'
    }
} else {
    $tls = if ($TlsDirectory) { (Resolve-Path -LiteralPath $TlsDirectory).Path } else { Join-Path $PSScriptRoot '.flare-tls' }
    $listenerArguments += @('--ssl-certfile', (Join-Path $tls 'listener.pem'), '--ssl-keyfile', (Join-Path $tls 'listener.key'))
}
Push-Location -LiteralPath (Join-Path $PSScriptRoot 'backend')
try {
    & $python -c "from app.flare_api import worker_enabled; raise SystemExit(0 if worker_enabled() else 1)"
    if ($LASTEXITCODE -ne 0) {
        throw 'Configure FLARE_WORKER_TOKEN in backend/.env first.'
    }
    & $python @listenerArguments
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
