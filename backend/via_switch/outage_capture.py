"""Bounded read-only controls independent of Mihomo forwarding and name lookup."""
import ipaddress
import json
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone

from . import compiler, diagnostics, platforms, portable

# Two independent IPv4 controls. Failures need comparison with their healthy baseline.
TARGETS = (('223.5.5.5', 'dns.alidns.com'), ('1.1.1.1', 'cloudflare-dns.com'))
LAN_NETWORKS = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16')))


def physical_probe(interface, address, hostname, timeout=1.5):
    started = time.monotonic()
    row: dict[str, object] = {
        'address': address, 'host': hostname, 'interface': interface, 'phase': 'bind',
        'started_at': datetime.now(timezone.utc).isoformat(),
    }
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            row['binding'] = platforms.current().bind_probe_socket(sock, interface)
            row['phase'] = 'tcp'
            sock.settimeout(timeout)
            sock.connect((address, 443))
            row['source_address'] = sock.getsockname()[0]
            row['tcp_ms'] = round((time.monotonic()-started)*1000, 2)
            row['phase'] = 'tls'
            context = ssl.create_default_context()
            sock.settimeout(max(.001, timeout-(time.monotonic()-started)))
            with context.wrap_socket(sock, server_hostname=hostname):
                row.update(phase='complete', status='ok')
    except (OSError, ValueError, AttributeError) as exc:
        row.update(status='error', error_type=type(exc).__name__, errno=getattr(exc, 'errno', None))
    row['elapsed_ms'] = round((time.monotonic()-started)*1000, 2)
    return row


def command_snapshot(interface, core_pid):
    rows = {}
    for label, argv in platforms.current().probe_commands(interface, core_pid).items():
        sampled_at = datetime.now(timezone.utc).isoformat()
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=1.5,
                                    encoding='utf-8', errors='replace', check=False, creationflags=portable.NO_WINDOW)
            output = result.stdout + result.stderr
            rows[label] = dict(exit_code=result.returncode, output=diagnostics.clean(output[:3000]),
                               truncated=len(output)>3000)
        except (OSError, subprocess.TimeoutExpired) as exc:
            rows[label] = dict(error_type=type(exc).__name__)
        rows[label]['sampled_at'] = sampled_at
    return rows


def capture(state, core_pid, snapshot, query):
    """Never fall back to an unbound socket when physical binding fails."""
    started = time.monotonic()
    row: dict[str, object] = {
        'started_at': datetime.now(timezone.utc).isoformat(),
        'scope': 'IPv4_interface_bound_controls; VPN_filters_may_still_apply',
    }
    try:
        network = json.loads((state/'network.json').read_text(encoding='utf-8'))
        interface = network['interface']
        if not isinstance(interface, str) or not interface or interface in ('auto', 'system'):
            raise ValueError('Physical interface unavailable')
        # The control must not follow our own TUN by accident.
        if interface.startswith(('utun', 'tun', 'tap')) or interface == 'via-switch-tun':
            raise ValueError('Physical interface unavailable')
        servers = [s for s in compiler.usable_dns_servers(network.get('servers')) if ':' not in s][:2]
        if portable.is_darwin():
            # Optional diagnostics must not contact LAN resolvers behind the user's back.
            automatic = [s for s in servers if not any(ipaddress.IPv4Address(s) in net for net in LAN_NETWORKS)]
            row['lan_dns_skipped'] = len(automatic) != len(servers)
            servers = automatic
        row['interface'] = interface
        row['physical'] = [physical_probe(interface, ip, host) for ip, host in TARGETS]
        row['upstream_dns'] = [dict(server=server, host='www.baidu.com',
                                    sampled_at=datetime.now(timezone.utc).isoformat(),
                                    **query('www.baidu.com', server=server, interface=interface, timeout=.8))
                               for server in servers]
        row['upstream_dns_available'] = bool(servers)
        row['network'] = command_snapshot(interface, core_pid)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        row['network_error'] = type(exc).__name__
    sampled_at = datetime.now(timezone.utc).isoformat()
    try:
        current = snapshot()
        row['core'] = dict(available=True, sampled_at=sampled_at, connections=len(current.get('connections') or []),
                           **{k:current[k] for k in ('memory', 'uploadTotal', 'downloadTotal')
                              if isinstance(current.get(k), (int, float))})
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        row['core'] = {'available': False, 'error_type': type(exc).__name__, 'sampled_at': sampled_at}
    row['duration_ms'] = round((time.monotonic()-started)*1000, 2)
    return row
