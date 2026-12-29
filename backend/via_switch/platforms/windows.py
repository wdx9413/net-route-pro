"""Windows network discovery adapter."""

import ctypes
import socket
import struct

from .common import network_choices as _network_choices


ROUTE_QUERY = r"""
# Discover the provider by its schema, even on split VPNs without a default gateway.
$namespace = 'root/StandardCimv2'
$providers = @(Get-CimClass -Namespace $namespace -ClassName 'MSFT_*' -PropertyName DestinationPrefix -ErrorAction Stop |
  Where-Object { $_.CimClassProperties.Name -contains 'RouteMetric' -and $_.CimClassProperties.Name -contains 'NextHop' })
if ($providers.Count -ne 1) { throw 'Cannot uniquely identify the IP forwarding table' }
$provider = $providers[0]
$ifaces = @{}
Get-NetIPInterface -ErrorAction Stop | Where-Object { $_.ConnectionState -eq 'Connected' } | ForEach-Object {
  $ifaces["$($_.InterfaceIndex)|$([int]$_.AddressFamily)"] = $_
}
$routes = @(Get-CimInstance -Namespace $namespace -ClassName $provider.CimClassName -ErrorAction Stop | ForEach-Object {
  $adapter = $ifaces["$($_.InterfaceIndex)|$([int]$_.AddressFamily)"]
  if (([string]$_.State -eq 'Alive' -or [string]$_.State -eq '2') -and $adapter -and $adapter.InterfaceAlias) {
    [pscustomobject]@{cidr=$_.DestinationPrefix; interface=$adapter.InterfaceAlias; gateway=$_.NextHop; metric=([int]$_.RouteMetric+[int]$adapter.InterfaceMetric)}
  }
})
"""


def best_interface():
    index = ctypes.c_uint32()
    destination = int.from_bytes(socket.inet_aton('1.1.1.1'), 'little')
    error = ctypes.windll.iphlpapi.GetBestInterface(destination, ctypes.byref(index))
    if error:
        raise OSError(error, '无法选择 Windows 出口网卡')
    return index.value


def bind_probe_socket(sock, interface):
    # IP_UNICAST_IF uses a DWORD in network byte order (Winsock IPPROTO_IP options).
    sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack('!I', socket.if_nametoindex(interface)))
    return 'IP_UNICAST_IF'


def probe_commands(interface, core_pid):
    # Static script: no interpolation of configured adapter names into PowerShell.
    script = "@{routes=@(Get-NetIPConfiguration -All | ForEach-Object { $_.IPv4DefaultGateway } | Select-Object InterfaceIndex,NextHop,RouteMetric); adapters=@(Get-NetAdapter | Select-Object Name,ifIndex,Status,LinkSpeed); core=(Get-Process -Id " + str(int(core_pid)) + " -ErrorAction SilentlyContinue | Select-Object Id,WorkingSet64,CPU)} | ConvertTo-Json -Compress -Depth 4"
    return {'network': ['powershell', '-NoProfile', '-NonInteractive', '-Command', script]}


def interfaces():
    from ..native_runtime import powershell

    return powershell(f"$preferred = {best_interface()}\n" + r"""
$physical = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.HardwareInterface -and $_.Status -eq 'Up' })
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred -ErrorAction Stop)
$eligible = @($physical | Where-Object { $addresses.InterfaceIndex -contains $_.ifIndex })
$a = $eligible | Where-Object { $_.ifIndex -eq $preferred } | Select-Object -First 1
if (-not $a) {
  $defaults = @(Get-NetIPConfiguration -All | ForEach-Object { $_.IPv4DefaultGateway } |
    Where-Object { $_ -and ([string]$_.State -eq 'Alive' -or [string]$_.State -eq '2') -and $eligible.ifIndex -contains $_.InterfaceIndex } |
    Sort-Object { [int]$_.RouteMetric + [int]$_.InterfaceMetric })
  if (!$defaults.Count) { throw 'Physical interface required' }
  $a = $eligible | Where-Object { $_.ifIndex -eq $defaults[0].InterfaceIndex } | Select-Object -First 1
}
$d = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex
$ip = $addresses | Where-Object { $_.InterfaceIndex -eq $a.ifIndex }
ConvertTo-Json -Compress -InputObject @(@{name=$a.Name; dns=@($d.ServerAddresses); address=(@($ip.IPAddress) -join ',')})
""")


def network_choices():
    from ..native_runtime import interfaces as host_interfaces
    return _network_choices(host_interfaces(), True)
