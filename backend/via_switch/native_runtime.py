"""Linux/Windows TUN lifecycle using the core-owned virtual adapter and DNS.

Linux leaves physical adapter DNS alone; Windows temporarily points active
adapters at the core-owned TUN resolver and stores a recovery snapshot.
macOS retains its own reversible DNS transaction.
"""
import ctypes
import ipaddress
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from . import policy
from . import portable
from . import diagnostics
def powershell(script):
    from .network_runtime import command
    return json.loads(command('powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                              "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new(); " + script))


def interfaces():
    from .platforms import current
    if portable.is_darwin():
        raise policy.Error('macOS 网卡与 DNS 通过网络服务发现')
    return current().interfaces()


def discover(config):
    from .platforms.common import discover as discover_from_rows
    return discover_from_rows(config, interfaces())


def admin():
    return bool(ctypes.windll.shell32.IsUserAnAdmin()) if portable.is_windows() else portable.uid() == 0


def elevation_needed():
    """Windows has no sudo; the launcher re-runs privileged commands through UAC."""
    return portable.is_windows() and not admin()


def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def relaunch_elevated(argv):
    """Re-run the source launcher script in an elevated console through UAC.

    Powershell keeps the parent waiting, so the calling terminal stays attached
    to the TUN lifecycle. Exit code 1223 is ERROR_CANCELLED from a declined UAC.
    Only the source entry point calls this, so argv[0] is always a Python script.
    """
    entry = Path(argv[0]).resolve()
    executable, arguments = sys.executable, [str(entry), *argv[1:]]
    script = ("$ErrorActionPreference='Stop'; "
              "try { $p=Start-Process -Verb RunAs -Wait -PassThru -FilePath " + ps_quote(executable) +
              " -ArgumentList @(" + ','.join(ps_quote(argument) for argument in arguments) + "); exit $p.ExitCode } "
              "catch { exit 1223 }")
    completed = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                               capture_output=True, text=True)
    if completed.returncode == 1223:
        raise policy.Error('未能提升权限（UAC 被取消），TUN 未启动；也可在管理员终端中直接运行 start')
    return completed.returncode


TUN_ADAPTERS = "wintun|TAP|TUN|WireGuard|Tailscale|Mihomo|Clash|sing-box|Meta"


def tun_adapters():
    """Virtual adapters that look like another proxy's TUN and are currently up."""
    rows = powershell("$a=@(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match '" + TUN_ADAPTERS + "' } | Select-Object -ExpandProperty Name); "
                      "[pscustomobject]@{ adapters=$a } | ConvertTo-Json -Compress")
    return [str(name) for name in rows['adapters']]


def windows_dns_snapshot():
    """Capture DNS and DHCP mode for every active non-tunnel adapter."""
    script = ("$rows=@(); $adapters=Get-NetAdapter -ErrorAction SilentlyContinue | "
              "Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch '" + TUN_ADAPTERS + "' }; "
              "foreach($a in $adapters){ $families=@{}; foreach($af in @('IPv4','IPv6')){ "
              "$dns=Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily $af -ErrorAction SilentlyContinue | Select-Object -First 1; "
              "$guid=([guid]$a.InterfaceGuid).ToString('B'); if($af -eq 'IPv4'){ $key=Get-ItemProperty ('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\'+$guid) -ErrorAction SilentlyContinue } "
              "else { $key=Get-ItemProperty ('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\'+$guid) -ErrorAction SilentlyContinue }; "
              "$mode=if($key -and -not [string]::IsNullOrWhiteSpace([string]$key.NameServer)){'static'}else{'dhcp'}; "
              "if($dns){ $families[$af]=@{mode=$mode;servers=@($dns.ServerAddresses)} } }; "
              "if($families.Count){ $rows+=@{index=[int]$a.ifIndex;name=[string]$a.Name;families=$families} } }; "
              "ConvertTo-Json -Compress -Depth 6 -InputObject @($rows)")
    rows = powershell(script)
    if not isinstance(rows, list) or not rows:
        raise policy.Error('没有可恢复的 Windows DNS 接口配置，未修改系统 DNS')
    return rows


def windows_tun_dns():
    """Read the resolver address published by the active core-owned TUN."""
    script = ("$rows=@(); $adapters=Get-NetAdapter -ErrorAction SilentlyContinue | "
              "Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match '" + TUN_ADAPTERS + "' }; "
              "foreach($a in $adapters){ $dns=Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1; "
              "foreach($server in @($dns.ServerAddresses)){ $rows+=@{name=$a.Name;address=[string]$server} } }; "
              "ConvertTo-Json -Compress -InputObject @($rows)")
    # Mihomo opens its controller before Windows finishes publishing adapter DNS.
    # Retry only absence. An ambiguous adapter must never be picked by ordering.
    deadline = time.monotonic() + 8
    while True:
        valid = _tun_resolvers(powershell(script))
        if len(valid) == 1:
            return valid[0]
        if valid or time.monotonic() >= deadline:
            raise policy.Error('无法唯一识别 via-switch TUN 网卡的 IPv4 DNS 地址，未修改系统 DNS')
        time.sleep(.3)


def _tun_resolvers(rows):
    if isinstance(rows, dict):
        rows = [rows]
    addresses = {str(row.get('address', '')) for row in rows if isinstance(row, dict)}
    valid = []
    for address in addresses:
        try:
            parsed = ipaddress.ip_address(address)
            if parsed.version == 4 and not parsed.is_loopback:
                valid.append(str(parsed))
        except ValueError:
            continue
    return valid


def _windows_dns_script(snapshot, operation, tun_dns=None):
    import base64
    payload = json.dumps(snapshot, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    encoded = base64.b64encode(payload).decode('ascii')
    prefix = ("$rows=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encoded + "')) | ConvertFrom-Json; "
              "foreach($row in @($rows)){ $a=Get-NetAdapter -InterfaceIndex ([int]$row.index) -ErrorAction SilentlyContinue; "
              "if(-not $a -or $a.Name -ne $row.name){ throw 'Network adapter identity changed' }; ")
    if operation == 'apply':
        address = str(ipaddress.IPv4Address(tun_dns))
        body = ("$result=& netsh.exe interface ipv4 set dnsservers name=$($row.name) source=static address=" + address + " validate=no; "
                "if($LASTEXITCODE -ne 0){ throw ('Could not set IPv4 DNS: ' + ($result -join ' ')) }; "
                "$result=& netsh.exe interface ipv6 set dnsservers name=$($row.name) source=static address=none validate=no; "
                "if($LASTEXITCODE -ne 0){ throw ('Could not clear IPv6 DNS: ' + ($result -join ' ')) } }")
    else:
        body = ("foreach($af in $row.families.PSObject.Properties){ $family=$af.Name.ToLower(); $saved=$af.Value; "
                "$servers=@($saved.servers); if($saved.mode -eq 'dhcp'){ $result=& netsh.exe interface $family set dnsservers name=$($row.name) source=dhcp validate=no; "
                "if($LASTEXITCODE -ne 0){ throw ('Could not restore DHCP DNS mode: ' + ($result -join ' ')) } } "
                "elseif(-not $servers.Count){ $result=& netsh.exe interface $family set dnsservers name=$($row.name) source=static address=none validate=no; "
                "if($LASTEXITCODE -ne 0){ throw ('Could not restore empty DNS list: ' + ($result -join ' ')) } } "
                "else { $result=& netsh.exe interface $family set dnsservers name=$($row.name) source=static address=$($servers[0]) validate=no; "
                "if($LASTEXITCODE -ne 0){ throw ('Could not restore DNS server: ' + ($result -join ' ')) }; for($i=1;$i -lt $servers.Count;$i++){ "
                "$result=& netsh.exe interface $family add dnsservers name=$($row.name) address=$($servers[$i]) index=$($i+1) validate=no; "
                "if($LASTEXITCODE -ne 0){ throw ('Could not restore DNS server list: ' + ($result -join ' ')) } } } } }")
    return prefix + body + "; 'null'"


def windows_dns_apply(snapshot, tun_dns):
    powershell(_windows_dns_script(snapshot, 'apply', tun_dns))


def windows_dns_restore(snapshot):
    """Restore a saved snapshot and retain it if any interface cannot be restored."""
    path = Path(snapshot) if isinstance(snapshot, (str, os.PathLike)) else None
    state = json.loads(path.read_text(encoding='utf-8')) if path else snapshot
    powershell(_windows_dns_script(state, 'restore'))
    if path:
        path.unlink()


def recover(directory):
    if not portable.is_windows():
        raise policy.Error('Windows DNS 恢复仅适用于 Windows')
    if not admin():
        raise policy.Error('恢复系统 DNS 需要管理员权限')
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / 'service.lock').open('a') as lock:
        portable.flock(lock, portable.LOCK_EX | portable.LOCK_NB)
        snapshot = directory / 'dns-recovery.json'
        from .network_runtime import restore_link
        restored = restore_link(directory)
        if not snapshot.exists():
            if restored:
                return
            raise policy.Error('没有待恢复的 Windows DNS 记录')
        windows_dns_restore(snapshot)


def system_proxy_enabled():
    rows = powershell("$p=Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'; "
                      "[pscustomobject]@{ enabled=[int]$p.ProxyEnable } | ConvertTo-Json -Compress")
    return bool(rows['enabled'])


def preflight():
    """Refuse to fight an existing TUN or system proxy, for example Clash Verge."""
    from .network_runtime import PreflightError
    adapters = tun_adapters()
    if adapters:
        raise PreflightError('检测到已启用的虚拟网卡（' + '、'.join(adapters) + '），可能是 Clash Verge 等代理的 TUN；请先关闭其 TUN，并清理异常退出残留的虚拟网卡')
    if system_proxy_enabled():
        raise PreflightError('Windows 系统代理已启用；请先关闭 Clash Verge 等软件的系统代理，避免重复转发')


def disable_tun(compiled):
    # Closing the core-owned adapter before terminating also works on Windows,
    # where Popen.terminate is forceful and does not run Go deferred cleanup.
    request = urllib.request.Request('http://' + compiled['external-controller'] + '/configs',
                                     data=b'{"tun":{"enable":false}}', method='PATCH',
                                     headers={'Authorization': 'Bearer ' + compiled['secret'], 'Content-Type': 'application/json'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10):
        pass


def run(config, compiled, directory, on_ready=None, on_system_change=None):
    from .network_runtime import save_private, wait_ready, stop_process, monitor, check_ports
    if not admin():
        raise policy.Error('TUN 需要管理员终端：Linux 使用 sudo，Windows 使用管理员 PowerShell')
    directory = Path(directory).resolve()
    diagnostics.step('创建运行目录', directory.mkdir, parents=True, exist_ok=True, mode=0o700)
    with diagnostics.step('打开运行锁', (directory / 'service.lock').open, 'a') as lock:
        diagnostics.step('获取运行锁', portable.flock, lock, portable.LOCK_EX | portable.LOCK_NB)
        if portable.is_windows():
            snapshot = directory / 'dns-recovery.json'
            if snapshot.exists():
                try:
                    diagnostics.step('恢复遗留系统 DNS', windows_dns_restore, snapshot)
                except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
                    raise policy.Error('发现上次遗留的 Windows DNS 记录，自动恢复未能确认；记录已保留，请检查网络后执行 recover') from None
        signature = diagnostics.step('读取系统网卡', interfaces)
        if signature[0]['name'] != compiled['interface-name']:
            raise policy.Error('出口在启动前变化，请重新检查网络')
        if portable.is_windows():
            if config['mihomo']['dns_port'] != 53:
                raise policy.Error('Windows TUN 系统 DNS 接管要求 dns_port 为 53')
            diagnostics.step('检查 TUN 与系统代理冲突', preflight)
        diagnostics.step('检查监听端口', check_ports, config)
        compiled = dict(compiled, tun=dict(compiled['tun'], **{'strict-route': True}))
        path = directory / 'active.json'
        path.unlink(missing_ok=True)
        from . import geodata
        geodata.prepare_runtime(config, directory)
        diagnostics.step('写入核心配置', save_private, path, compiled)
        checked = diagnostics.step('核心配置校验', subprocess.run,
                                   [config['mihomo']['binary'], '-t', '-d', str(directory), '-f', str(path)],
                                   capture_output=True, timeout=30, creationflags=portable.NO_WINDOW)
        diagnostics.record('core_check', exit_code=checked.returncode)
        if checked.returncode:
            raise policy.Error('核心配置校验失败，未接管网络')
        process = None
        interrupted = False
        previous = signal.getsignal(signal.SIGTERM)

        def terminate(signum, frame):
            if config.get('_desktop_shutdown'):
                config['_desktop_shutdown']()
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, terminate)
        try:
            with os.fdopen(os.open(directory / 'mihomo.log', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), 'a') as log:
                if config.get('_desktop_cancelled') and config['_desktop_cancelled']():
                    raise KeyboardInterrupt
                process = diagnostics.step('创建核心进程', subprocess.Popen,
                                           [config['mihomo']['binary'], '-d', str(directory), '-f', str(path)],
                                           stdout=log, stderr=log, creationflags=portable.NO_WINDOW)
                for port in (config['mihomo']['mixed_port'], config['mihomo']['dns_port'], config['mihomo']['controller_port']):
                    diagnostics.step('等待监听端口 ' + str(port), wait_ready, process, port)
                if portable.is_windows():
                    tun_dns = diagnostics.step('读取 TUN DNS 地址', windows_tun_dns)
                    snapshot = diagnostics.step('读取原系统 DNS', windows_dns_snapshot)
                    diagnostics.step('保存 DNS 恢复记录', save_private, directory / 'dns-recovery.json', snapshot)
                    if config.get('_desktop_cancelled') and config['_desktop_cancelled']():
                        raise KeyboardInterrupt
                    diagnostics.step('接管系统 DNS', windows_dns_apply, snapshot, tun_dns)
                if on_ready:
                    on_ready()
                print('代理核心已启动；Ctrl-C 将关闭虚拟网卡并恢复系统 DNS。', flush=True)
                diagnostics.record('ready')
                from . import dns_watch
                with dns_watch.observe(config, compiled, directory, process.pid):
                    exit_code = diagnostics.step('监控运行状态', monitor, process, config, compiled, directory / 'mihomo.log', None, on_system_change)
                diagnostics.record('core_exit', exit_code=exit_code)
                if exit_code:
                    raise policy.Error('核心异常退出；请检查本地日志和虚拟网卡状态')
        except KeyboardInterrupt:
            interrupted = True
            print('正在关闭虚拟网卡')
        finally:
            signal.signal(signal.SIGTERM, previous)
            try:
                if process is not None:
                    try:
                        if process.poll() is None:
                            try:
                                diagnostics.step('关闭 TUN', disable_tun, compiled)
                            except OSError:
                                # Ctrl-C also reaches the Go child on Windows. Its
                                # controller can disappear before poll sees its exit.
                                if not interrupted:
                                    raise
                                try:
                                    process.wait(timeout=2)
                                except subprocess.TimeoutExpired:
                                    print('核心未及时确认关闭，将终止进程；请检查虚拟网卡状态。')
                    finally:
                        diagnostics.step('停止核心进程', stop_process, process)
            finally:
                snapshot = directory / 'dns-recovery.json'
                if portable.is_windows() and snapshot.exists():
                    diagnostics.step('恢复系统 DNS', windows_dns_restore, snapshot)
