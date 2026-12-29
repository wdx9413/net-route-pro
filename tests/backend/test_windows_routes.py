import ctypes
import sys
import unittest
from unittest.mock import patch

from via_switch.platforms import windows


class WindowsRoutes(unittest.TestCase):
    def test_best_interface(self):
        with patch.object(ctypes, 'windll', create=True) as dll:
            def best(address, out):
                self.assertEqual(address, 0x01010101)
                out._obj.value = 11
                return 0
            dll.iphlpapi.GetBestInterface.side_effect = best
            self.assertEqual(windows.best_interface(), 11)
            dll.iphlpapi.GetBestInterface.side_effect = None
            dll.iphlpapi.GetBestInterface.return_value = 1231
            with self.assertRaises(OSError):
                windows.best_interface()

    @unittest.skipUnless(sys.platform == 'win32', '需要 Windows IP Helper')
    def test_real_windows_route_table(self):
        from via_switch.native_runtime import powershell
        rows = powershell(windows.ROUTE_QUERY + 'ConvertTo-Json -InputObject $routes -Compress')
        self.assertTrue(any(row['cidr'] == '0.0.0.0/0' for row in rows))

    @unittest.skipUnless(sys.platform == 'win32', '需要 Windows PowerShell')
    def test_only_connected_alive_routes_survive(self):
        from via_switch.native_runtime import powershell
        fixture = r"""
function Get-CimClass { [pscustomobject]@{CimClassName='test'; CimClassProperties=@(
    [pscustomobject]@{Name='RouteMetric'}, [pscustomobject]@{Name='NextHop'})} }
function Get-NetIPInterface {
    [pscustomobject]@{InterfaceIndex=7; AddressFamily=2; InterfaceAlias='Wi-Fi'; InterfaceMetric=4; ConnectionState='Connected'}
    [pscustomobject]@{InterfaceIndex=8; AddressFamily=2; InterfaceAlias='LAN'; InterfaceMetric=1; ConnectionState='Disconnected'}
}
function Get-CimInstance {
    foreach ($i in 7,8) {
        foreach ($s in 'Dead','Probe','Alive') {
            [pscustomobject]@{InterfaceIndex=$i; AddressFamily=2; State=$s; RouteMetric=$(if ($s -eq 'Alive') {2} else {0}); DestinationPrefix='0.0.0.0/0'; NextHop='10.0.0.1'}
        }
    }
}
"""
        rows = powershell(fixture + windows.ROUTE_QUERY + 'ConvertTo-Json -InputObject $routes -Compress')
        self.assertEqual(rows, [dict(cidr='0.0.0.0/0', interface='Wi-Fi', gateway='10.0.0.1', metric=6)])

    @unittest.skipUnless(sys.platform == 'win32', '需要 Windows PowerShell')
    def test_virtual_preferred_route_falls_back_to_connected_physical_adapter(self):
        from via_switch import native_runtime
        fixture = r"""
function Get-NetAdapter {
    foreach ($i in 1,2,3,4) {
        [pscustomobject]@{Name="nic$i"; ifIndex=$i; HardwareInterface=($i -ne 1); Status=$(if ($i -eq 2) {'Disconnected'} else {'Up'})}
    }
}
function Get-NetIPAddress {
    foreach ($i in 1,2,3,4) { [pscustomobject]@{InterfaceIndex=$i; IPAddress="192.0.2.$i"} }
}
function Get-NetIPConfiguration {
    foreach ($i in 1,2,3,4) {
        [pscustomobject]@{IPv4DefaultGateway=[pscustomobject]@{InterfaceIndex=$i; RouteMetric=$i; InterfaceMetric=$(if ($i -eq 3) {10} else {0}); State='Alive'}}
    }
}
function Get-DnsClientServerAddress { [pscustomobject]@{ServerAddresses=@('192.0.2.53')} }
"""
        run = native_runtime.powershell
        with patch.object(windows, 'best_interface', return_value=1), \
             patch.object(native_runtime, 'powershell', side_effect=lambda script: run(fixture + script)):
            self.assertEqual(windows.interfaces(), [dict(name='nic4', address='192.0.2.4', dns=['192.0.2.53'])])
