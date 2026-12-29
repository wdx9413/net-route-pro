"""macOS networksetup and scoped-DNS discovery adapter."""

import json
import re
import socket

from .. import compiler


def bind_probe_socket(sock, interface):
    # IP_BOUND_IF, from macOS netinet/in.h. Source-address bind alone is insufficient.
    sock.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(interface))
    return 'IP_BOUND_IF'


def probe_commands(interface, core_pid):
    return {'route': ['/sbin/route', '-n', 'get', '1.1.1.1'],
            'physical_route': ['/sbin/route', '-n', 'get', '-ifscope', interface, '1.1.1.1'],
            'interface': ['/sbin/ifconfig', interface],
            'core_process': ['/bin/ps', '-p', str(core_pid), '-o', 'pid=,rss=,pcpu=,etime=']}


def network_choices():
    from ..network_runtime import command

    listing = command('/usr/sbin/networksetup', '-listnetworkserviceorder')
    rows = []
    pattern = r'^\((\d+|\*)\) (.+)\n\(Hardware Port: (.+), Device: (en\d+)\)'
    for enabled, service, hardware, interface in re.findall(pattern, listing, re.MULTILINE):
        if enabled == '*':
            continue
        rows.append({'id': json.dumps([interface, service], ensure_ascii=False),
                     'label': service + ' · ' + interface, 'interface': interface, 'service': service})
        if hardware in ('Wi-Fi', 'AirPort') and not any(row['id'] == 'auto' for row in rows):
            rows.insert(0, {'id': 'auto', 'label': '自动选择 Wi-Fi', 'interface': 'auto', 'service': service})
    rows.append({'id': 'system', 'label': '跟随系统网络（含 VPN）', 'interface': 'system', 'service': 'system'})
    return rows


def discover(config):
    from ..network_runtime import command, dns_setting

    interface = config['network']['interface']
    if interface == 'auto':
        listing = command('/usr/sbin/networksetup', '-listallhardwareports')
        match = re.search(r'Hardware Port: (?:Wi-Fi|AirPort)\s+Device: (en\d+)', listing)
        if not match:
            raise ValueError('无法识别 Wi-Fi 接口，请手动配置 network.interface')
        interface = match.group(1)
    servers = config['dns']['corporate_servers']
    if not servers and config['dns']['discover_from_wifi']:
        discovered = dns_setting(config['network']['service'])
        servers = compiler.usable_dns_servers(discovered)
        if not servers:
            dhcp_servers = command('/usr/sbin/ipconfig', 'getoption', interface, 'domain_name_server').split()
            servers = compiler.usable_dns_servers(dhcp_servers)
        if not servers and discovered:
            raise ValueError('Wi-Fi DNS 仅指向本机或不可用地址，DHCP 也未提供有效上游；请填写 dns.corporate_servers')
    if not servers:
        raise ValueError('未取得公司 DNS，请填写 dns.corporate_servers')
    return interface, servers
