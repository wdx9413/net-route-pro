"""macOS foreground service with a durable DNS recovery record."""

from . import portable as fcntl
from . import portable
from . import native_runtime
from . import policy
from . import system_network
from . import diagnostics
from . import dns_watch
from . import macos_firewall
import ipaddress
import errno
import json
import os
import re
import signal
import socket
import subprocess
import time
from pathlib import Path


class PreflightError(policy.Error):
    """A deterministic conflict which retrying cannot resolve."""


class NetworkInterfaceUnavailable(ValueError):
    """A macOS network service is temporarily unavailable during sleep/wake."""

    def __init__(self, program, exit_code, detail):
        self.program = Path(program).name
        self.exit_code = exit_code
        self.detail = diagnostics.clean(detail)
        reason = f'{self.program} 查询超时' if exit_code is None else f'{self.program} 退出码 {exit_code}'
        if self.detail:
            reason += '：' + self.detail
        super().__init__('macOS 网络接口暂时不可用；' + reason)


def macos_system_stack_notice(config, firewall_enabled):
    binary = config['mihomo']['binary']
    firewall = ('macOS 防火墙已允许 via-switch 接收入站连接。'
                if firewall_enabled else
                'macOS 防火墙当前关闭，无需添加入站放行规则。')
    return f'已启用 macOS system TUN；{firewall}核心为 {binary}。'


def check_ports(config):
    ports = [(config['mihomo']['mixed_port'], socket.SOCK_STREAM)]
    ports += [(config['mihomo']['dns_port'], kind) for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)]
    if 'controller_port' in config['mihomo']:
        ports.append((config['mihomo']['controller_port'], socket.SOCK_STREAM))
    for port, kind in ports:
        protocol = 'TCP' if kind == socket.SOCK_STREAM else 'UDP'
        try:
            with socket.socket(socket.AF_INET, kind) as probe:
                # A just-closed Mihomo controller connection can remain in
                # TIME_WAIT and block a plain bind even when no listener exists.
                # Reuse permits that safe restart case while an active listener
                # still makes bind fail with EADDRINUSE.
                if kind == socket.SOCK_STREAM and not portable.is_windows():
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(('127.0.0.1', port))
        except OSError as exc:
            location = f'127.0.0.1:{port}（{protocol}）'
            if exc.errno == errno.EADDRINUSE:
                inspect = f'可运行 sudo lsof -nP -i{protocol}:{port} 查询占用进程。'
                tip = inspect + ('请停止其他代理的 DNS 监听或核心；仅关闭 Clash Verge 的 TUN/系统代理可能仍占用 DNS 端口。' if port == config['mihomo']['dns_port'] else '请停止占用端口的程序，或修改对应端口配置。')
                raise PreflightError(location + ' 已被占用。' + tip) from None
            if exc.errno in (errno.EACCES, errno.EPERM):
                raise PreflightError(location + ' 无权绑定，请使用管理员终端并检查系统权限。') from None
            raise PreflightError(location + f' 监听检查失败（系统错误码 {exc.errno}），未修改系统网络。') from None


def command(*args):
    program = Path(args[0]).name
    transient_probe = program == 'ipconfig' and args[1:2] in (('getifaddr',), ('getoption',))
    try:
        result = subprocess.run(args, capture_output=True, text=True, encoding='utf-8', timeout=15,
                                env={**os.environ, "LC_ALL": "C"}, check=False, creationflags=portable.NO_WINDOW)
    except subprocess.TimeoutExpired as exc:
        if transient_probe:
            raise NetworkInterfaceUnavailable(args[0], None, f'查询超过 {exc.timeout} 秒') from None
        raise
    if result.returncode or "AuthorizationCreate() failed" in result.stdout + result.stderr:
        if transient_probe and result.returncode:
            raise NetworkInterfaceUnavailable(args[0], result.returncode, result.stderr)
        diagnostics.record('system_command_failed', program=Path(args[0]).name,
                           exit_code=result.returncode, stderr=diagnostics.clean(result.stderr))
        raise ValueError("无法读取或修改系统网络，请在本机终端检查权限")
    return result.stdout.strip()


def validate_existing_tunnel(route, compiled):
    """Allow an existing utun route only when the configured system exit models it."""
    match = re.search(r"interface:\s*(utun\d+)", route)
    if not match:
        return
    state = compiled.get('x-via-switch-system')
    if state and system_network.route_uses_interface(state, '1.1.1.1', match[1]):
        diagnostics.record('system_tunnel_route_followed', interface=match[1], address='1.1.1.1')
        return
    raise PreflightError("公网路由当前经过 utun，但没有已配置的系统路由出口覆盖它；请检查 VPN 或其他 TUN 设置")


def dns_setting(service):
    result = command("/usr/sbin/networksetup", "-getdnsservers", service)
    if "There aren't any DNS Servers set" in result:
        return []
    return [str(ipaddress.ip_address(line.strip())) for line in result.splitlines()]


def network_choices():
    from .platforms import current
    return current().network_choices()


def discover(config):
    if portable.is_darwin():
        from .platforms import current
        return current().discover(config)
    return native_runtime.discover(config)


def save_private(path, data):
    with portable.exclusive(path) as stream:
        json.dump(data, stream, ensure_ascii=False)
        stream.flush()
        os.fsync(stream.fileno())


def flush_dns_cache():
    for args in (("/usr/bin/dscacheutil", "-flushcache"),
                 ("/usr/bin/killall", "-HUP", "mDNSResponder")):
        try:
            command(*args)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            diagnostics.failure('刷新 macOS DNS 缓存：' + Path(args[0]).name, exc)
            print('DNS 缓存刷新未完成，不影响退出；若浏览器仍无法访问，请完全退出并重新打开浏览器。', flush=True)
        else:
            diagnostics.record('dns_cache_flush_succeeded', command=list(args))


def restore_dns(snapshot):
    state = json.loads(snapshot.read_text(encoding='utf-8'))
    current = dns_setting(state["service"])
    if current == state["original"]:
        snapshot.unlink()
        flush_dns_cache()
        return
    if current != ["127.0.0.1"]:
        raise ValueError("DNS 已被其他程序修改，保留恢复记录，请人工核对")
    command("/usr/sbin/networksetup", "-setdnsservers", state["service"], *(state["original"] or ["Empty"]))
    if dns_setting(state["service"]) != state["original"]:
        raise ValueError("DNS 恢复尚未确认，保留恢复记录")
    snapshot.unlink()
    flush_dns_cache()


def wait_ready(process, port):
    for _ in range(100):
        exit_code = process.poll()
        if exit_code is not None:
            diagnostics.record('core_exit', exit_code=exit_code, waiting_port=port)
            raise ValueError("Mihomo 启动失败，请检查本地运行日志")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.1)
    raise ValueError("Mihomo 监听端口未就绪")


def stop_process(process):
    if process.poll() is None:
        started = time.monotonic()
        diagnostics.record('core_stop_requested', core_pid=int(process.pid))
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            diagnostics.record('core_stop_escalated', core_pid=int(process.pid))
            process.kill()
            process.wait(timeout=10)
        diagnostics.record('core_stopped', core_pid=int(process.pid), exit_code=process.returncode,
                           duration_ms=round((time.monotonic()-started)*1000,2))


def _cleanup_orphaned_core_locked(config, directory):
    snapshot = Path(directory) / 'dns-recovery.json'
    try:
        from .platforms.macos_processes import stop_orphaned_core

        def ensure_dns_recoverable():
            if snapshot.exists():
                return
            try:
                current_dns = dns_setting(config['network']['service'])
            except (OSError, ValueError):
                raise RuntimeError('DNS 恢复记录缺失且无法确认当前网卡 DNS；为避免停止后断网，本次不自动清理') from None
            if any(ipaddress.ip_address(address).is_loopback for address in current_dns):
                raise RuntimeError('DNS 恢复记录缺失且网卡 DNS 仍指向本机；请先恢复网卡 DNS，再启动 via-switch')

        stopped = diagnostics.step('清理遗留核心', stop_orphaned_core, directory, ensure_dns_recoverable)
    except RuntimeError as exc:
        raise PreflightError(str(exc)) from None
    if snapshot.exists():
        try:
            restore_dns(snapshot)
        except (ValueError, OSError, KeyError, TypeError):
            raise PreflightError('发现上次遗留的 DNS 恢复记录，自动恢复未能确认；记录已保留，请检查网络后执行 recover') from None
    if stopped:
        diagnostics.record('orphaned_core_stopped')
        print('已停止上次遗留的 via-switch 核心，继续恢复 DNS 并启动。', flush=True)
    return stopped


def cleanup_orphaned_core(config, directory):
    """Clean stale macOS runtime state before network discovery snapshots it."""
    if not portable.is_darwin():
        return False
    directory = Path(directory).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / 'service.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return _cleanup_orphaned_core_locked(config, directory)


def wifi_signature(config, interface):
    values = [command("/usr/sbin/ipconfig", "getifaddr", interface)]
    if not config["dns"]["corporate_servers"]:
        values.append(' '.join(sorted(set(command("/usr/sbin/ipconfig", "getoption", interface, "domain_name_server").split()))))
    return values


def _dns_sections_changed(previous, changed, updated):
    effective = set(changed)
    if updated is not None:
        effective.update(system_network.changed_sections(previous, updated))
    elif previous.get('resolvers'):
        effective.add('resolvers')
    return bool(effective & {'resolvers', 'servers', 'interface'})


def _set_link(interface, up):
    # Only the locally discovered physical interface, never a rule-supplied name.
    if portable.is_windows():
        command('netsh.exe', 'interface', 'set', 'interface', 'name=' + interface,
                'admin=' + ('enabled' if up else 'disabled'))
    elif portable.is_darwin():
        command('/sbin/ifconfig', interface, 'up' if up else 'down')
    else:
        command('ip', 'link', 'set', 'dev', interface, 'up' if up else 'down')


def restore_link(directory):
    path = Path(directory) / 'link-recovery.json'
    if not path.exists():
        return False
    if path.is_symlink() or (not portable.is_windows() and path.stat().st_uid != portable.uid()):
        raise policy.Error('无法确认网卡恢复记录来源，请手动检查网卡')
    name = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(name, str) or not re.fullmatch(r'[\w][\w. :()-]{0,99}', name):
        raise policy.Error('网卡名称无法恢复，请在系统设置中启用网卡')
    _set_link(name, True)
    path.unlink()
    return True


def _hold_link(interface, cancelled, notify, directory):
    if not re.fullmatch(r'[\w][\w. :()-]{0,99}', interface):
        raise policy.Error('网卡名称不适用暂停功能')
    path = directory / 'link-recovery.json'
    save_private(path, interface)
    _set_link(interface, False)
    try:
        diagnostics.record('core_exit_link_paused')
        print('核心意外退出，已请求暂停主网卡。停止代理或按 Ctrl+C 恢复。', flush=True)
        if notify:
            notify()
        while not cancelled or not cancelled():
            time.sleep(.5)
    finally:
        _set_link(interface, True)
        path.unlink()
    raise KeyboardInterrupt


def monitor(process, config, compiled, log_path, signature, on_system_change=None):
    try:
        code = _monitor(process, config, compiled, log_path, signature, on_system_change)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        if not config['mihomo'].get('pause_on_exit') or process.poll() is None:
            raise
        code = process.returncode
    cancelled = config.get('_desktop_cancelled')
    if config['mihomo'].get('pause_on_exit') and not (cancelled and cancelled()):
        _hold_link(compiled['interface-name'], cancelled, config.get('_desktop_paused'), log_path.parent)
    return code


def _monitor(process, config, compiled, log_path, signature, on_system_change):
    interface_unavailable_since = None
    snapshot_unavailable_since = None
    snapshot_failures = 0
    reconcile_failures = 0
    pending_signature = None
    context = Path(config['_state_dir']) / 'network.json' if config.get('_state_dir') else None
    last_stamp = None
    deadline = 0
    cancelled = config.get('_desktop_cancelled')
    while True:
        if cancelled and cancelled():
            raise KeyboardInterrupt
        try:
            return process.wait(timeout=2 if cancelled or compiled.get("x-via-switch-system") else 5)
        except subprocess.TimeoutExpired:
            if config.get('_guard_check'):
                config['_guard_check']()
            if log_path.stat().st_size > 5_000_000:
                with log_path.open("w"):
                    pass
            # Manual applies run in a different process. Follow the atomically
            # published state so enabling/disabling a system exit takes effect.
            if context is not None:
                try:
                    stat = context.stat()
                    stamp = (stat.st_ino, stat.st_mtime_ns)
                    if stamp != last_stamp:
                        recorded = json.loads(context.read_text(encoding='utf-8'))
                        candidate = recorded['system']
                        deadline = int(recorded.get('expires_at', 0))
                        if candidate is not None:
                            if (not isinstance(candidate, dict) or not isinstance(candidate.get('interface'), str)
                                    or not candidate['interface'] or not isinstance(candidate.get('servers'), list)
                                    or not candidate['servers'] or not isinstance(candidate.get('routes'), list)
                                    or not isinstance(candidate.get('resolvers'), list)):
                                raise ValueError('运行网络快照不完整')
                            system_network.changed_sections(candidate, candidate)
                        compiled['x-via-switch-system'] = candidate
                        last_stamp = stamp
                except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
                    diagnostics.record('network_context_unavailable', error_type=type(exc).__name__)
            if deadline and time.time() >= deadline and on_system_change:
                try:
                    on_system_change()
                    deadline = 0
                    diagnostics.record('temporary_rules_expired')
                except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                    deadline = time.time() + 5
                    diagnostics.record('temporary_rule_refresh_failed', error_type=type(exc).__name__)
            state = compiled.get('x-via-switch-system')
            if state:
                current = None
                try:
                    snapshot_started = time.monotonic()
                    current = system_network.snapshot(state['interface'], state['servers'])
                    snapshot_duration_ms = round((time.monotonic() - snapshot_started) * 1000)
                except PreflightError as exc:
                    snapshot_duration_ms = round((time.monotonic() - snapshot_started) * 1000)
                    snapshot_failures += 1
                    if snapshot_unavailable_since is None:
                        snapshot_unavailable_since = time.monotonic()
                    if snapshot_failures == 1 or snapshot_failures % 6 == 0:
                        diagnostics.record('system_network_snapshot_unavailable',
                                           duration_ms=snapshot_duration_ms,
                                           consecutive_failures=snapshot_failures,
                                           error=diagnostics.clean(exc))
                    # Retain the last known-good routing and DNS configuration
                    # while the OS is transitioning; do not tear down TUN for
                    # one failed VPN snapshot.
                if current is not None:
                    if snapshot_failures:
                        diagnostics.record('system_network_snapshot_recovered',
                                           consecutive_failures=snapshot_failures,
                                           unavailable_duration_ms=round((time.monotonic() - snapshot_unavailable_since) * 1000))
                        snapshot_failures = 0
                        snapshot_unavailable_since = None
                    changed = system_network.changed_sections(state, current)
                    if changed:
                        diagnostics.record('system_network_change_detected', sections=changed,
                                           duration_ms=snapshot_duration_ms,
                                           changes=system_network.diff_summary(state, current),
                                           **system_network.summary(current))
                        if on_system_change is None:
                            raise PreflightError('系统 VPN 路由或 DNS 已变化，无法自动更新；已停止接管并恢复 DNS')
                        try:
                            reconcile_started = time.monotonic()
                            # Coalesce the route + resolver burst. The callback
                            # takes a fresh snapshot before compiling.
                            time.sleep(.2)
                            updated = on_system_change()
                        except Exception as exc:
                            duration_ms = round((time.monotonic() - reconcile_started) * 1000)
                            reconcile_failures += 1
                            if reconcile_failures == 1 or reconcile_failures % 6 == 0:
                                diagnostics.record('system_network_reconcile_failed',
                                                   duration_ms=duration_ms,
                                                   consecutive_failures=reconcile_failures,
                                                   error=diagnostics.clean(exc))
                        else:
                            if updated is not None and not isinstance(updated, dict):
                                reconcile_failures += 1
                                if reconcile_failures == 1 or reconcile_failures % 6 == 0:
                                    diagnostics.record('system_network_reconcile_failed',
                                                       duration_ms=0,
                                                       consecutive_failures=reconcile_failures,
                                                       error='更新未返回有效配置')
                            else:
                                compiled['x-via-switch-system'] = updated
                                if reconcile_failures:
                                    diagnostics.record('system_network_reconcile_recovered',
                                                       consecutive_failures=reconcile_failures)
                                    reconcile_failures = 0
                                diagnostics.record('system_network_reconciled', sections=changed,
                                                   duration_ms=round((time.monotonic() - reconcile_started) * 1000),
                                                   **system_network.summary(updated or {}))
                                if _dns_sections_changed(state, changed, updated) and portable.is_darwin():
                                    flush_dns_cache()
                                print('检测到系统 VPN 路由或 DNS 更新，已自动重新应用。', flush=True)
            if signature is not None:
                try:
                    current_signature = wifi_signature(config, compiled["interface-name"])
                except NetworkInterfaceUnavailable as exc:
                    now = time.monotonic()
                    if interface_unavailable_since is None:
                        interface_unavailable_since = now
                        diagnostics.record('network_interface_unavailable',
                                           interface=compiled['interface-name'], program=exc.program,
                                           exit_code=exc.exit_code, error=exc.detail)
                    continue
                if interface_unavailable_since is not None:
                    diagnostics.record('network_interface_available',
                                       interface=compiled['interface-name'],
                                       unavailable_duration_ms=round((time.monotonic() - interface_unavailable_since) * 1000))
                    interface_unavailable_since = None
                if current_signature != signature:
                    if current_signature != pending_signature:
                        pending_signature = current_signature
                        diagnostics.record('network_interface_change_pending', interface=compiled['interface-name'],
                                           address_changed=current_signature[0] != signature[0],
                                           dns_changed=current_signature[1:] != signature[1:])
                        continue
                    if current_signature[0] == signature[0] and on_system_change is not None:
                        try:
                            updated = on_system_change()
                        except Exception as exc:
                            diagnostics.record('network_dns_reconcile_failed', error=diagnostics.clean(exc))
                            continue
                        compiled['x-via-switch-system'] = updated
                        signature = current_signature
                        pending_signature = None
                        diagnostics.record('network_dns_reconciled', interface=compiled['interface-name'])
                        if portable.is_darwin():
                            flush_dns_cache()
                    else:
                        diagnostics.record('network_interface_changed', interface=compiled['interface-name'])
                        raise ValueError("Wi-Fi 地址或 DNS 已变化，需要重新发现网络")
                else:
                    pending_signature = None
            with socket.create_connection(("127.0.0.1", config["mihomo"]["mixed_port"]), timeout=2):
                pass


def run(config, compiled, directory, on_ready=None, on_system_change=None):
    if not portable.is_darwin():
        return native_runtime.run(config, compiled, directory, on_ready, on_system_change=on_system_change)
    if portable.uid() != 0:
        raise ValueError("TUN 和系统 DNS 修改需要管理员权限")
    if config["mihomo"]["dns_port"] != 53:
        raise PreflightError("系统 DNS 接管要求 dns_port 为 53")
    directory = Path(directory).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    snapshot = directory / "dns-recovery.json"
    with (directory / "service.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _cleanup_orphaned_core_locked(config, directory)
        # Follow an existing tunnel only through an explicitly configured system-route exit.
        route = command("/sbin/route", "-n", "get", "1.1.1.1")
        validate_existing_tunnel(route, compiled)
        if compiled.get('x-via-switch-system') and system_network.DEVICE in command('/sbin/ifconfig', '-l').split():
            raise PreflightError('via-switch 预留隧道名称已被使用，请检查其他 TUN 进程')
        state = compiled.get('x-via-switch-system')
        if state:
            diagnostics.record('system_network_initial_snapshot', **system_network.summary(state))
        if state and not system_network.equivalent(system_network.snapshot(state['interface'], state['servers']), state):
            raise PreflightError('准备期间系统 VPN 路由或 DNS 已变化，请重新启动')
        service = config["network"]["service"]
        for option in ("-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy"):
            if "Enabled: Yes" in command("/usr/sbin/networksetup", option, service):
                raise PreflightError("请先关闭当前 Wi-Fi 的系统代理，避免重复转发")
        diagnostics.step('检查监听端口', check_ports, config)
        signature = wifi_signature(config, compiled["interface-name"])
        original = dns_setting(service)
        if any(ipaddress.ip_address(address).is_loopback for address in original):
            raise PreflightError("系统 DNS 仍指向回环地址；请先关闭其他代理的 DNS 覆写，并恢复网卡自动 DNS，再启动 via-switch")
        config_path = directory / "active.json"
        if config_path.exists():
            config_path.unlink()
        binary, core_changed = diagnostics.step(
            '准备 via-switch 防火墙核心', macos_firewall.stage_core,
            config['mihomo']['binary'], directory)
        config['mihomo']['binary'] = str(binary)
        from . import geodata
        geodata.prepare_runtime(config, directory)
        save_private(config_path, compiled)
        check = diagnostics.step('核心配置校验', subprocess.run, [config["mihomo"]["binary"], "-t", "-d", str(directory), "-f", str(config_path)], capture_output=True, timeout=30)
        diagnostics.record('core_check', exit_code=check.returncode)
        if check.returncode:
            raise ValueError("Mihomo 校验失败，未修改系统网络")
        try:
            firewall_enabled, _ = diagnostics.step(
                '配置 macOS 防火墙', macos_firewall.allow,
                config['mihomo']['binary'], refresh=core_changed)
        except macos_firewall.FirewallError as exc:
            print(f'macOS 防火墙自动放行失败：{exc}。via-switch 将继续使用 system 栈。',
                  flush=True)
            opened = macos_firewall.open_settings()
            print('已打开“系统设置 → 网络”。请点击“防火墙”→“选项”，允许 via-switch 接收入站连接。'
                  if opened else
                  '请手动打开“系统设置 → 网络”，点击“防火墙”→“选项”，允许 via-switch 接收入站连接。',
                  flush=True)
        else:
            print(macos_system_stack_notice(config, firewall_enabled), flush=True)
        diagnostics.step('保存 DNS 恢复记录', save_private, snapshot, {"service": service, "original": original})
        process = None
        managed_signals = (signal.SIGTERM, signal.SIGHUP) if hasattr(signal, 'SIGHUP') else (signal.SIGTERM,)
        previous_handlers = {signum: signal.getsignal(signum) for signum in managed_signals}

        def terminate(signum, frame):
            if config.get('_desktop_shutdown'):
                config['_desktop_shutdown']()
            raise KeyboardInterrupt

        for signum in managed_signals:
            signal.signal(signum, terminate)
        try:
            log_fd = os.open(directory / "mihomo.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(log_fd, "a") as log:
                if config.get('_desktop_cancelled') and config['_desktop_cancelled']():
                    raise KeyboardInterrupt
                process = diagnostics.step('创建核心进程', subprocess.Popen, [config["mihomo"]["binary"], "-d", str(directory), "-f", str(config_path)], stdout=log, stderr=log)
                diagnostics.step('等待代理端口', wait_ready, process, config["mihomo"]["mixed_port"])
                diagnostics.step('等待 DNS 端口', wait_ready, process, 53)
                if "controller_port" in config["mihomo"]:
                    diagnostics.step('等待控制端口', wait_ready, process, config["mihomo"]["controller_port"])
                if config.get('_desktop_cancelled') and config['_desktop_cancelled']():
                    raise KeyboardInterrupt
                diagnostics.step('接管系统 DNS', command, "/usr/sbin/networksetup", "-setdnsservers", service, "127.0.0.1")
                if dns_setting(service) != ["127.0.0.1"]:
                    raise ValueError("本机 DNS 切换未生效")
                if on_ready is not None:
                    on_ready()
                print("via-switch 已启动；Ctrl-C 停止并恢复 DNS。")
                diagnostics.record('ready')
                with dns_watch.observe(config, compiled, directory, process.pid):
                    exit_code = diagnostics.step('监控运行状态', monitor, process, config, compiled,
                                                 directory / "mihomo.log", signature, on_system_change)
                diagnostics.record('core_exit', exit_code=exit_code)
                if exit_code:
                    raise ValueError("Mihomo 异常退出，已进入网络恢复流程")
        except KeyboardInterrupt:
            print("正在停止并恢复 DNS")
        finally:
            for signum, handler in previous_handlers.items():
                signal.signal(signum, handler)
            try:
                diagnostics.step('恢复系统 DNS', restore_dns, snapshot)
            finally:
                if process is not None:
                    diagnostics.step('停止核心进程', stop_process, process)


def recover(directory):
    if portable.is_windows():
        return native_runtime.recover(directory)
    if not portable.is_darwin() and not (Path(directory)/'link-recovery.json').exists():
        raise policy.Error('此平台未改物理网卡 DNS。请在运行终端按 Ctrl-C 关闭核心虚拟网卡；异常退出后检查路由和网卡状态。')
    if portable.uid() != 0:
        raise ValueError("恢复系统 DNS 需要管理员权限")
    directory = Path(directory)
    with (directory / "service.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not restore_link(directory) or (directory / "dns-recovery.json").exists():
            restore_dns(directory / "dns-recovery.json")
