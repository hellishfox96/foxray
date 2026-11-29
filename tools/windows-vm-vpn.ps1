[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $FoxrayConfig,
    [Parameter(Mandatory)] [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$hostAddress = '172.30.253.1'
$guestAddress = '172.30.253.2'
$vmSubnet = '172.30.253.0/30'
$relayPort = 29443
$relayTag = 'foxray-vm-relay'
$dnsTag = 'foxray-vm-doh'
$credential = [guid]::NewGuid().ToString()

$hostConfig = Get-Content -LiteralPath $FoxrayConfig -Raw | ConvertFrom-Json
$hostTun = @($hostConfig.inbounds | Where-Object { $_.type -eq 'tun' -and $_.tag -eq 'tun-in' })
$hostProxy = @($hostConfig.outbounds | Where-Object { $_.tag -eq 'proxy' })
if ($hostTun.Count -ne 1 -or $hostProxy.Count -ne 1 -or $hostProxy[0].type -notin 'vless', 'hysteria2') {
    throw 'Expected a generated Foxray TUN configuration with a VLESS or Hysteria2 proxy.'
}
if ($relayTag -in $hostConfig.inbounds.tag -or $dnsTag -in $hostConfig.dns.servers.tag) {
    throw 'Use the original Foxray configuration as input.'
}

$excluded = @($hostTun[0].route_exclude_address | Where-Object { $_ })
if ($vmSubnet -notin $excluded) { $excluded += $vmSubnet }
$hostTun[0] | Add-Member NoteProperty route_exclude_address $excluded -Force

$hostConfig.inbounds += [pscustomobject] @{
    type = 'vless'; tag = $relayTag; listen = $hostAddress; listen_port = $relayPort
    users = @(@{ uuid = $credential })
}
$hostConfig.dns.servers += [pscustomobject] @{
    type = 'https'; tag = $dnsTag; server = '1.1.1.1'; detour = 'proxy'
}
$hostConfig.route.rules = @(
    @{
        type = 'logical'; mode = 'and'; action = 'reject'
        rules = @(@{ inbound = $relayTag }, @{ source_ip_cidr = "$guestAddress/32"; invert = $true })
    }
    @{ inbound = $relayTag; action = 'resolve'; server = $dnsTag; strategy = 'ipv4_only' }
    @{ inbound = $relayTag; ip_is_private = $true; action = 'reject' }
    @{ inbound = $relayTag; action = 'route'; outbound = 'proxy' }
) + @($hostConfig.route.rules)

$guestConfig = @{
    log = @{ level = 'info'; timestamp = $true }
    dns = @{
        servers = @(@{ type = 'https'; tag = $dnsTag; server = '1.1.1.1'; detour = $relayTag })
        final = $dnsTag; strategy = 'ipv4_only'
    }
    inbounds = @(@{
        type = 'tun'; tag = 'tun-in'; interface_name = 'Foxray VM'; address = @('198.18.0.1/30')
        auto_route = $true; strict_route = $true; stack = 'mixed'
        route_exclude_address = @("$hostAddress/32")
    })
    outbounds = @(@{
        type = 'vless'; tag = $relayTag; server = $hostAddress; server_port = $relayPort
        uuid = $credential; inet4_bind_address = $guestAddress
    })
    route = @{
        rules = @(
            @{ port = 53; action = 'hijack-dns' }
            @{ ip_is_private = $true; action = 'reject' }
        )
        final = $relayTag
    }
}

$directory = (Resolve-Path -LiteralPath $OutputDirectory).ProviderPath
$hostPath = Join-Path $directory 'host.json'
$guestPath = Join-Path $directory 'guest.json'
if ((Test-Path -LiteralPath $hostPath) -or (Test-Path -LiteralPath $guestPath)) {
    throw 'Choose an output directory without host.json or guest.json.'
}
foreach ($config in @(@{ Path = $hostPath; Value = $hostConfig }, @{ Path = $guestPath; Value = $guestConfig })) {
    $json = ConvertTo-Json -InputObject $config.Value -Depth 100
    $output = [System.IO.File]::Open($config.Path, [System.IO.FileMode]::CreateNew)
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
        $output.Write($bytes, 0, $bytes.Length)
    } finally {
        $output.Dispose()
    }
}
Get-Item -LiteralPath $hostPath, $guestPath | Select-Object -ExpandProperty FullName
