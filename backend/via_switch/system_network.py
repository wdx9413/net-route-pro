"""Snapshot native routes and compile system-network sub-rules."""
import ipaddress
import json
import re
import subprocess
import hashlib
from . import compiler, portable
DEVICE = 'utun198'
WINDOWS_DEVICE = compiler.WINDOWS_TUN_DEVICE
IGNORED_NETWORKS = (
    ipaddress.ip_network('198.18.0.0/15'),
    ipaddress.ip_network('255.255.255.255/32'),
    ipaddress.ip_network('fdfe:dcba:9876::/126'),
)


def _ignored_network(net):
    if net.is_multicast or net.is_link_local or net.is_loopback or net.is_unspecified:
        return True
    return any(net.version == ignored.version and net.subnet_of(ignored)
               for ignored in IGNORED_NETWORKS)


def _ignored_gateway(gateway):
    try:
        addr = ipaddress.ip_address(str(gateway).split('%', 1)[0])
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in IGNORED_NETWORKS)


def _is_physical_host_link(row):
    if row['interface'].startswith('utun'):
        return False
    net = ipaddress.ip_network(row['cidr'], strict=False)
    if net.prefixlen != net.max_prefixlen:
        return False
    gateway = str(row.get('gateway') or '')
    return gateway.startswith('link#') or (net.version == 4 and ':' in gateway)


def changed_sections(previous, current):
    """Compare effective routing and DNS inputs, ignoring volatile gateways."""
    def route_keys(state):
        kept = []
        prefixes = {}
        rows = [(ipaddress.ip_network(r['cidr']), r) for r in state.get('routes', [])]
        for net, row in sorted(rows, key=lambda pair: pair[0].prefixlen):
            scoped = bool(row.get('scoped', False))
            table = prefixes.setdefault((net.version, scoped), {})
            address = int(net.network_address)
            parent = None if scoped else state.get('interface')
            for bits in reversed(table):
                match = table[bits].get(address >> bits)
                if match is not None:
                    parent = match
                    break
            if parent != row['interface']:
                bits = net.max_prefixlen - net.prefixlen
                table.setdefault(bits, {})[address >> bits] = row['interface']
                kept.append((net, row['interface'], scoped))
        return sorted((str(net), nic, scope) for net, nic, scope in kept)

    def resolver_keys(state):
        return sorted((row['domain'], row['interface'], tuple(row['servers']))
                      for row in state.get('resolvers', []))

    changed = []
    if previous.get('interface') != current.get('interface'):
        changed.append('interface')
    if previous.get('servers') != current.get('servers'):
        changed.append('servers')
    if route_keys(previous) != route_keys(current):
        changed.append('routes')
    if resolver_keys(previous) != resolver_keys(current):
        changed.append('resolvers')
    return changed


def equivalent(previous, current):
    return not changed_sections(previous, current)


def diff_summary(previous, current, limit=10):
    """Bounded differences; DNS addresses are represented by a fingerprint."""
    def rows(state, section):
        if section == 'routes':
            return {(r['cidr'], r['interface'], bool(r.get('scoped'))) for r in state.get(section,[])}
        return {(r['domain'], r['interface'], len(r['servers']),
                 hashlib.sha256(json.dumps(r['servers']).encode()).hexdigest()[:12])
                for r in state.get(section,[])}
    result = {}
    for section in ('routes', 'resolvers'):
        old, new = rows(previous, section), rows(current, section)
        result[section] = {'added':sorted(new-old)[:limit], 'removed':sorted(old-new)[:limit],
                           'added_count':len(new-old), 'removed_count':len(old-new)}
    return result


def snapshot(interface, servers):
    from .network_runtime import PreflightError
    try:
        return _snapshot(interface, servers)
    except PreflightError:
        raise
    except (ValueError, OSError, subprocess.TimeoutExpired, TypeError, KeyError, AttributeError):
        raise PreflightError('无法可靠读取系统 VPN 路由或 DNS，已停止操作；请确认网络后重试') from None


def summary(state):
    """Return privacy-bounded route and resolver counts for runtime diagnostics."""
    routes = state.get('routes', [])
    resolvers = state.get('resolvers', [])
    return {
        'interface': state.get('interface', ''),
        'route_count': len(routes),
        'vpn_route_count': sum(row['interface'].startswith('utun') for row in routes),
        'scoped_route_count': sum(bool(row.get('scoped')) for row in routes),
        'route_interfaces': sorted({row['interface'] for row in routes}),
        'resolver_count': len(resolvers),
        'vpn_resolver_count': sum(row['interface'].startswith('utun') for row in resolvers),
        'resolver_interfaces': sorted({row['interface'] for row in resolvers}),
        'resolver_domains': sorted({row['domain'] for row in resolvers if row.get('domain')}),
    }


def _snapshot(interface, servers):
    from .network_runtime import command, PreflightError
    if portable.is_windows():
        return _snapshot_windows(interface, servers)
    if portable.is_linux():
        from .platforms.linux import system_snapshot
        return system_snapshot(interface, servers, command)
    if not portable.is_darwin():
        raise PreflightError('当前系统无法读取 VPN 路由')
    routes = {}
    for family in ('inet', 'inet6'):
        for line in command('/usr/sbin/netstat', '-rn', '-f', family).splitlines():
            fields = line.split()
            if len(fields) < 4 or not re.fullmatch(r'(?:en|utun)\d+', fields[3]):
                continue
            dest, gateway, flags, nic = fields[:4]
            # RTF_IFSCOPE VPN routes apply only to sockets bound to that utun.
            # Capture those routes so our corresponding direct proxy can follow
            # Cisco/VPN split routes. Scoped physical-interface routes are not
            # candidates for replacing the ordinary system route.
            scoped = 'I' in flags
            if nic == DEVICE or 'W' in flags or '%' in dest or _ignored_gateway(gateway) or (scoped and not nic.startswith('utun')):
                continue
            if dest == 'default':
                # Scoped (RTF_IFSCOPE) defaults reach here only for utun: line
                # above drops scoped physical routes. Such a route is a
                # per-interface default -- it is absent from the global table,
                # never decides system egress, and several tunnels may hold one
                # at the same time without competing. Treating them as egress
                # candidates both fabricates a false conflict and emits one
                # IP-CIDR,::/0 rule per tunnel, hijacking all IPv6 traffic to an
                # arbitrary one, so they are not captured.
                if scoped:
                    continue
                if nic.startswith('utun'):
                    cidr = '0.0.0.0/0' if family == 'inet' else '::/0'
                    row = dict(cidr=cidr, interface=nic, gateway=gateway, scoped=scoped)
                    _merge_route(routes, cidr, row)
                    continue
                if nic != interface:
                    raise PreflightError('运行网卡与系统默认出口不一致，请在网络设置中选择当前物理出口')
                continue
            address, sep, prefix = dest.partition('/')
            if family == 'inet':
                parts = address.split('.')
                prefix = prefix if sep else str(len(parts) * 8)
                address = '.'.join(parts + ['0'] * (4 - len(parts)))
            else:
                prefix = prefix if sep else '128'
            net = ipaddress.ip_network(address + '/' + prefix, strict=False)
            if _ignored_network(net):
                continue
            key = str(net)
            row = dict(cidr=key, interface=nic, gateway=gateway, scoped=scoped)
            _merge_route(routes, key, row)
    ordered = sorted(routes.values(), key=lambda r: (-ipaddress.ip_network(r['cidr']).prefixlen, r['cidr']))
    resolvers = []
    dns_text = command('/usr/sbin/scutil', '--dns')
    for block in re.split(r'resolver #\d+', dns_text)[1:]:
        match = re.search(r'if_index\s*:\s*\d+\s+\((utun\d+)\)', block)
        if not match or match[1] == DEVICE:
            continue
        nic = match[1]
        addresses = re.findall(r'nameserver\[\d+\]\s*:\s*(\S+)', block)
        valid = [str(ipaddress.ip_address(a)) for a in addresses]
        if not valid or any(ipaddress.ip_address(a).is_loopback or ipaddress.ip_address(a).is_unspecified or ipaddress.ip_address(a).is_multicast for a in valid):
            raise PreflightError('VPN DNS 缺失或指向本机，无法安全接管')
        if not any(r['interface'] == nic for r in ordered):
            raise PreflightError('VPN DNS 与现有路由不一致，请等待 VPN 连接完成')
        domain = re.search(r'^\s*domain\s*:\s*(\S+)', block, re.M)
        search_domains = re.findall(r'^\s*search domain\[\d+\]\s*:\s*(\S+)', block, re.M)
        scopes = [compiler.domain(domain[1])] if domain else list(dict.fromkeys(
            compiler.domain(item) for item in search_domains))
        for suffix in scopes or ['']:
            row = dict(domain=suffix, interface=nic, servers=valid)
            existing = next((item for item in resolvers
                             if item['domain'] == suffix and item['interface'] == nic), None)
            if existing:
                existing['servers'] = list(dict.fromkeys(existing['servers'] + valid))
            else:
                resolvers.append(row)
    for row in resolvers:
        if any(r['domain'] == row['domain'] and r != row for r in resolvers):
            raise PreflightError('多个 VPN DNS 作用域冲突，无法自动选择')
    return dict(interface=interface, servers=servers, routes=ordered,
                resolvers=sorted(resolvers, key=lambda r: r['domain']))


def _merge_route(routes, cidr, row):
    current = routes.get(cidr)
    if current is None:
        routes[cidr] = row
        return
    if current['interface'] == row['interface']:
        if current.get('scoped', False) and not row.get('scoped', False):
            routes[cidr] = row
        return
    if current.get('scoped', False) != row.get('scoped', False):
        # A scoped VPN route is an explicit split-tunnel decision and wins over
        # the physical interface route. An unscoped utun route stays authoritative.
        if current.get('scoped') and not row.get('scoped') and row['interface'].startswith('utun'):
            routes[cidr] = row
            return
        if row.get('scoped') and row['interface'].startswith('utun') and not current['interface'].startswith('utun'):
            routes[cidr] = row
            return
        if current.get('scoped') and current['interface'].startswith('utun') and not row['interface'].startswith('utun'):
            return
    if current['interface'].startswith('utun') != row['interface'].startswith('utun'):
        physical, tunnel = (row, current) if current['interface'].startswith('utun') else (current, row)
        # Keep direct on-link host routes (such as the Wi-Fi gateway /32) on
        # the physical adapter; otherwise let an explicit VPN route override the
        # physical subnet without failing closed on a false conflict.
        routes[cidr] = physical if _is_physical_host_link(physical) else tunnel
        return
    _route_conflict(cidr, current, row)


def _route_conflict(cidr, left, right):
    from .network_runtime import PreflightError
    raise PreflightError(f'系统存在同网段的多个出口（{cidr}: {left["interface"]} / {right["interface"]}），无法可靠选择；请先检查 VPN 路由')


def _snapshot_windows(interface, servers):
    """Capture Windows active routes, adapter DNS, and effective NRPT policies."""
    from .network_runtime import command, PreflightError
    script = r"""
$ifaces=@{}; Get-NetIPInterface -ErrorAction Stop | ForEach-Object { $ifaces[([string]$_.InterfaceIndex+'|'+[string]$_.AddressFamily)]=$_.InterfaceMetric }
$routes=@(Get-NetRoute -ErrorAction Stop | Where-Object { $_.State -eq 'Alive' -and $_.InterfaceAlias } | ForEach-Object {
  $key=[string]$_.InterfaceIndex+'|'+[string]$_.AddressFamily
  [pscustomobject]@{cidr=$_.DestinationPrefix; interface=$_.InterfaceAlias; gateway=$_.NextHop; metric=([int]$_.RouteMetric+[int]$ifaces[$key])}
})
$dns=@(Get-DnsClientServerAddress -ErrorAction Stop | Where-Object { $_.ServerAddresses -and $_.InterfaceAlias } | ForEach-Object {
  [pscustomobject]@{interface=$_.InterfaceAlias; servers=@($_.ServerAddresses)}
})
$nrpt=@(Get-DnsClientNrptPolicy -Effective -ErrorAction SilentlyContinue | Where-Object { $_.Namespace -and $_.NameServers } | ForEach-Object {
  [pscustomobject]@{names=@($_.Namespace); servers=@($_.NameServers)}
})
[pscustomobject]@{routes=$routes; dns=$dns; nrpt=$nrpt} | ConvertTo-Json -Depth 6 -Compress
"""
    payload = command('powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                      "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new(); " + script)
    data = json.loads(payload)
    routes_by_cidr = {}
    for row in data.get('routes') or []:
        try:
            network = ipaddress.ip_network(row['cidr'], strict=False)
            metric = int(row['metric'])
            nic = str(row['interface'])
            gateway = str(row.get('gateway') or '')
        except (KeyError, TypeError, ValueError):
            raise PreflightError('Windows 返回了无法解析的系统路由；为避免选错 VPN 出口，已停止启动') from None
        if not nic or nic == WINDOWS_DEVICE or _ignored_network(network):
            continue
        candidate = dict(cidr=str(network), interface=nic, gateway=gateway)
        current = routes_by_cidr.get(str(network))
        if current is None or metric < current[0]:
            routes_by_cidr[str(network)] = (metric, candidate)
        elif metric == current[0] and candidate != current[1]:
            raise PreflightError('Windows 存在同优先级的重复路由，无法可靠选择系统/VPN 出口')
    ordered = sorted((item[1] for item in routes_by_cidr.values()),
                     key=lambda row: (-ipaddress.ip_network(row['cidr']).prefixlen, row['cidr']))
    if not ordered:
        raise PreflightError('Windows 未发现可用的活动路由，无法跟随系统网络')

    route_state = {'routes': ordered}
    default_interface = route_interface(route_state, '1.1.1.1') or interface
    dns_by_interface = {}
    for row in data.get('dns') or []:
        nic = str(row.get('interface') or '')
        if nic == WINDOWS_DEVICE:
            continue
        valid = compiler.usable_dns_servers(row.get('servers'))
        # Our Windows DNS takeover points non-tunnel adapters at fake-IP space.
        valid = [s for s in valid if not (ipaddress.ip_address(s).version == 4 and
                 ipaddress.ip_address(s) in ipaddress.ip_network('198.18.0.0/15'))]
        if nic and valid:
            dns_by_interface[nic] = list(dict.fromkeys(dns_by_interface.get(nic, []) + valid))
    default_servers = dns_by_interface.get(default_interface)
    if not default_servers:
        if default_interface != interface:
            raise PreflightError('Windows VPN 当前接管公网路由，但未发现该 VPN 网卡的 DNS；请检查 VPN DNS 配置')
        default_servers = compiler.usable_dns_servers(servers)
    if not default_servers:
        raise PreflightError('Windows 未发现跟随系统路由所需的有效 DNS')
    resolvers = [dict(domain='', interface=default_interface, servers=default_servers)]
    for row in data.get('nrpt') or []:
        addresses = compiler.usable_dns_servers(row.get('servers'))
        if not addresses:
            raise PreflightError('Windows VPN 的 NRPT 规则没有有效 DNS 地址')
        for raw_name in row.get('names') or []:
            name = str(raw_name).strip().strip('.')
            suffix = compiler.domain(name) if name else ''
            servers_by_interface = {}
            for address in addresses:
                nic = route_interface(route_state, address)
                if nic is None:
                    raise PreflightError('Windows VPN DNS 地址没有对应的系统路由，无法安全转发')
                servers_by_interface.setdefault(nic, []).append(address)
            for nic, scoped_servers in servers_by_interface.items():
                resolver = dict(domain=suffix, interface=nic, servers=scoped_servers)
                if resolver not in resolvers:
                    resolvers.append(resolver)
    for resolver in resolvers:
        if any(other['domain'] == resolver['domain'] and other != resolver for other in resolvers):
            raise PreflightError('Windows 存在冲突的 VPN DNS 作用域，无法自动选择')
    return dict(interface=interface, servers=servers, routes=ordered,
                resolvers=sorted(resolvers, key=lambda row: row['domain']))


def dns_for(name, state):
    matches = [r for r in state['resolvers'] if not r['domain'] or name == r['domain'] or name.endswith('.' + r['domain'])]
    row = max(matches, key=lambda r: len(r['domain'])) if matches else dict(interface=state['interface'], servers=state['servers'])
    # VPN 也可能下发 IPv6 DNS，统一走 compiler.upstream 加上方括号和端口。
    return [compiler.upstream(a, row['interface']) for a in row['servers']]


def route_uses_interface(state, address, interface):
    """Return whether the most-specific captured OS route uses this interface."""
    return route_interface(state, address) == interface


def route_interface(state, address):
    """Return the egress of the most-specific captured OS route."""
    destination = ipaddress.ip_address(address)
    matches = []
    for row in state.get('routes', []):
        network = ipaddress.ip_network(row['cidr'], strict=False)
        if destination.version == network.version and destination in network:
            matches.append((network.prefixlen, row['interface']))
    return max(matches)[1] if matches else None


def _system_ipv4_ranges(targets, rules):
    # 共享 IP 可能被核心反查成另一个域名并重新解析。仅将前置的系统私网
    # 规则交还内核，遇到其他出口或端口条件就停止，避免绕过高优先级规则。
    ranges = []
    for rule in rules:
        if rule['kind'] != 'match':
            break
        target = rule.get('target_action', rule.get('target'))
        value = rule['value']
        if target == 'CORPORATE' and value in ('localhost', 'local', '127.0.0.0/8', '::1/128'):
            continue
        if target not in targets or rule['matcher'] == 'DST-PORT':
            break
        if rule['matcher'] == 'IP-CIDR' and value in (
            '10.0.0.0/8', '100.64.0.0/10', '172.16.0.0/12', '192.168.0.0/16'
        ) and value not in ranges:
            ranges.append(value)
    return ranges


def apply(result, state, targets, rules):
    """Rewrite structured routing rules before the Mihomo serializer runs."""
    if portable.is_linux():
        result['tun']['device'] = compiler.WINDOWS_TUN_DEVICE
    if portable.is_darwin():
        result['tun']['device'] = DEVICE
        ranges = _system_ipv4_ranges(targets, rules)
        if ranges:
            result['tun']['route-exclude-address'] = ranges
    nics = sorted({state['interface']} | {r['interface'] for r in state['routes']})
    names = {nic: 'VIA-SWITCH-SYSTEM-' + nic for nic in nics}
    result['proxies'] += [dict(name=names[nic], type='direct', **{'interface-name': nic}) for nic in nics]
    # 无 VPN 时全部路由都指向同一物理网卡，保留 IP-CIDR 只会强迫兜底域名多走一次同步 DNS。
    subrules = (
        [('IP-CIDR6' if ':' in r['cidr'] else 'IP-CIDR') + ',' + r['cidr'] + ',' + names[r['interface']] for r in state['routes']]
        if len(nics) > 1 else []
    )
    result['sub-rules'] = {'VIA-SWITCH-SYSTEM': subrules + ['MATCH,' + names[state['interface']]]}
    for i, rule in enumerate(rules):
        target = rule.get('target_action', rule.get('target'))
        if target not in targets:
            continue
        if rule['kind'] == 'fallback':
            predicate = 'OR,((NETWORK,TCP),(NETWORK,UDP))'
        elif rule['kind'] == 'and':
            parts = []
            for matcher in rule['matchers']:
                value = matcher['matcher'] + ',' + matcher['value']
                if matcher.get('no_resolve'):
                    value += ',no-resolve'
                parts.append('(' + value + ')')
            predicate = 'AND,(' + ','.join(parts) + ')'
        else:
            predicate = rule['matcher'] + ',' + rule['value']
            if rule.get('no_resolve'):
                predicate += ',no-resolve'
        rule.clear()
        rule.update(kind='system-route', predicate=predicate)
        if i == len(rules) - 1 and predicate.startswith('OR,'):
            rules.append(dict(kind='physical-fallback', interface=names[state['interface']]))
