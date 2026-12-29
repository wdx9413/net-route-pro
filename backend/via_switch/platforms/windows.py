"""Windows network discovery adapter."""

import socket
import struct

from .common import network_choices as _network_choices


def bind_probe_socket(sock, interface):
    # IP_UNICAST_IF uses a DWORD in network byte order (Winsock IPPROTO_IP options).
    sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack('!I', socket.if_nametoindex(interface)))
    return 'IP_UNICAST_IF'


def probe_commands(interface, core_pid):
    # Static script: no interpolation of configured adapter names into PowerShell.
    script = "@{routes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Select-Object InterfaceIndex,NextHop,RouteMetric); adapters=@(Get-NetAdapter | Select-Object Name,ifIndex,Status,LinkSpeed); core=(Get-Process -Id " + str(int(core_pid)) + " -ErrorAction SilentlyContinue | Select-Object Id,WorkingSet64,CPU)} | ConvertTo-Json -Compress -Depth 4"
    return {'network': ['powershell', '-NoProfile', '-NonInteractive', '-Command', script]}


def interfaces():
    from ..native_runtime import powershell

    return powershell("$r=Find-NetRoute -RemoteIPAddress '1.1.1.1' | Where-Object { $_.PSObject.Properties.Name -contains 'NextHop' } | Select-Object -First 1; "
                      "$a=Get-NetAdapter -InterfaceIndex $r.InterfaceIndex; "
                      "if (-not $a.HardwareInterface) { "
                      "$a=Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | "
                      "ForEach-Object { Get-NetAdapter -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue } | "
                      "Where-Object { $_ -and $_.HardwareInterface } | Select-Object -First 1 }; "
                      "if (-not $a) { throw 'Physical interface required' }; "
                      "$d=Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex; "
                      "$ip=Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4; "
                      "ConvertTo-Json -Compress -InputObject @(@{name=$a.Name; dns=@($d.ServerAddresses); address=(@($ip.IPAddress) -join ',')})")


def network_choices():
    from ..native_runtime import interfaces as host_interfaces
    return _network_choices(host_interfaces(), True)
