param(
    [ipaddress]$FlareAddress = '192.168.151.1',
    [ValidateRange(1,65535)][int]$FlarePort = 8444,
    [ipaddress]$LanAddress,
    [ValidateRange(1,32)][int]$LanPrefixLength = 24
)

$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'start-localhost.ps1') -FlareAddress $FlareAddress -FlarePort $FlarePort -LanAddress $LanAddress -LanPrefixLength $LanPrefixLength -AutoLan:(!$LanAddress)
