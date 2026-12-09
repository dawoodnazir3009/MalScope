param(
    [ipaddress]$ServerAddress = '192.168.151.1',
    [ValidateRange(1,65535)][int]$Port = 8444
)

$ErrorActionPreference = 'Stop'
$backend = Join-Path $PSScriptRoot 'backend'
$tokenFile = Join-Path $backend 'token.txt'
if (-not (Test-Path -LiteralPath $tokenFile -PathType Leaf)) {
    throw "Save the worker token in $tokenFile before starting FLARE."
}
if ($ServerAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
    throw 'Set ServerAddress to the Windows server IPv4 address on the FLARE network.'
}
$url = "http://${ServerAddress}:${Port}"
Write-Output "Connecting FLARE to $url"
& (Join-Path $backend 'start-flare-worker.ps1') -HostUrl $url -TokenFile $tokenFile
