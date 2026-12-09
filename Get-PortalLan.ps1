param([ipaddress]$ExcludeAddress)

# Windows route.exe lists active IPv4 default routes as five numeric columns,
# including the local source address and the combined routing metric.
$routes = @{}
foreach ($line in (& "$env:SystemRoot\System32\route.exe" print -4)) {
    if ($line -match '^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+[\d.]+\s+([\d.]+)\s+(\d+)\s*$') {
        $ip = $Matches[1]
        $metric = [int]$Matches[2]
        if (!$routes.ContainsKey($ip) -or $metric -lt $routes[$ip]) { $routes[$ip] = $metric }
    }
}
$candidates = foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
    if ($nic.OperationalStatus -ne 'Up' -or $nic.NetworkInterfaceType -notin 'Wireless80211','Ethernet','GigabitEthernet','FastEthernetT','FastEthernetFx') { continue }
    if ("$($nic.Name) $($nic.Description)" -match 'VMware|VirtualBox|vEthernet|Hyper-V|VPN|TAP-Windows|Wintun|WireGuard|Loopback|Wi-Fi Direct') { continue }
    foreach ($item in $nic.GetIPProperties().UnicastAddresses) {
        $address = $item.Address
        if ($address.AddressFamily -ne 'InterNetwork' -or $address.Equals($ExcludeAddress)) { continue }
        $bytes = $address.GetAddressBytes()
        if (!($bytes[0] -eq 10 -or ($bytes[0] -eq 172 -and $bytes[1] -in 16..31) -or ($bytes[0] -eq 192 -and $bytes[1] -eq 168))) { continue }
        $prefix = ($item.IPv4Mask.GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2) }) -join ''
        $length = ($prefix -replace '0','').Length
        if ($length -lt 1 -or $length -ge 32) { continue }
        $ip = $address.IPAddressToString
        [pscustomobject]@{
            Address = $ip
            PrefixLength = $length
            Metric = if ($routes.ContainsKey($ip)) { $routes[$ip] } else { [int]::MaxValue }
            Wireless = $nic.NetworkInterfaceType -eq 'Wireless80211'
        }
    }
}
$candidates | Sort-Object @{Expression='Metric'}, @{Expression='Wireless';Descending=$true}, Address | Select-Object -First 1
