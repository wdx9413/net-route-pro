"""Console commands; foreground supervision never abandons DNS recovery."""
import http.client
import json
import os
import time
from pathlib import Path
import subprocess

from . import application as console
from . import core_manager
from . import network_runtime
from . import policy
from . import portable
from . import subscriptions
from . import diagnostics
# Imported for its side effect on the test seam: tests pin the effective uid via
# commands.os.geteuid, which is the shared os module read by portable.uid().
import os


def run(args):
    if args.command == 'start':
        with diagnostics.session(Path(args.config).resolve().parent / 'state' / 'startup.log'):
            return _run(args)
    return _run(args)


def _run(args):
    if args.command == 'web':
        from . import web_server
        web_server.serve(args.config, args.port)
        return 0
    store = diagnostics.step('加载配置与本地状态', console.Store, args.config)
    if args.command == 'status':
        print(json.dumps(store.status(), ensure_ascii=False))
        return 0
    if args.command == 'apply':
        print(store.apply())
        return 0
    c = diagnostics.step('校验配置', store.config)
    if args.command == 'export-mobile':
        from . import mobile_export
        from . import shadowrocket_export
        interface, servers = diagnostics.step('发现当前网络', network_runtime.discover, c)
        if args.output != 'mihomo.json':
            path = diagnostics.step(
                '生成 Clash 配置', mobile_export.write,
                c, store.root, interface, servers,
                Path(args.output).expanduser(),
            )
            print('Clash 配置已生成：' + str(path))
            return 0
        profile = diagnostics.step(
            '编译移动端配置', mobile_export.portable_profile,
            c, store.root, interface, servers,
        )
        # Serialize both formats before creating either file. An unsupported
        # Shadowrocket field must not leave a half-generated export bundle.
        outputs = (
            ('Clash', store.root / 'exports/via-switch-mobile-clash.yaml',
             mobile_export.serialize(profile)),
            ('Shadowrocket',
             store.root / 'exports/via-switch-mobile-shadowrocket.conf',
             shadowrocket_export.serialize(profile)),
        )
        for label, path, body in outputs:
            diagnostics.step(
                '生成 ' + label + ' 配置', subscriptions.atomic_write,
                path, body,
            )
            print(label + ' 配置已生成：' + str(path))
        print('Shadowrocket 导入后请点击“使用配置”，并在首页把“全局路由”切换为“配置”。')
        return 0
    if args.command == 'export-shadowrocket':
        from . import shadowrocket_export
        output = (store.root / 'exports/via-switch-mobile-shadowrocket.conf'
                  if args.output == 'mihomo.json' else Path(args.output).expanduser())
        interface, servers = diagnostics.step('发现当前网络', network_runtime.discover, c)
        path = diagnostics.step(
            '生成 Shadowrocket 配置', shadowrocket_export.write,
            c, store.root, interface, servers, output,
        )
        print('Shadowrocket 配置已生成：' + str(path))
        print('Shadowrocket 导入后请点击“使用配置”，并在首页把“全局路由”切换为“配置”。')
        return 0
    if args.command in ('fetch', 'update'):
        failed = False
        for source in c['subscriptions']:
            if source.get('local'):
                continue
            try:
                print(source['name'] + '：' + store.update(source['id']))
            except (ValueError, OSError, http.client.HTTPException, subprocess.TimeoutExpired):
                failed = True
                print(source['name'] + '：更新失败，保留旧缓存')
        return int(failed)
    if args.command == 'nodes':
        print(json.dumps(store.view()['config']['subscriptions'], ensure_ascii=False, indent=2))
        return 0
    if args.command == 'start':
        if not network_runtime.native_runtime.admin():
            raise policy.Error('请使用管理员终端启动 TUN：macOS/Linux 使用 sudo，Windows 使用管理员 PowerShell')
        if c.get('environment_route', {}).get('mode') in ('country','ip'):
            print('受保护出口会先拒绝新连接。请保持本机管理服务运行以核验和放行。', flush=True)
        attempt = 0
        ever_ready = False
        ready_at = None
        recovery_record = Path(args.runtime_dir) / 'dns-recovery.json'

        def retry_or_raise(exc, allow_startup_retry=False):
            nonlocal attempt, ready_at
            if ever_ready:
                if ready_at is not None and time.monotonic() - ready_at >= 60:
                    attempt = 0
                ready_at = None
                delay = min(2 ** min(attempt, 4), 10)
                attempt += 1
                diagnostics.record('runtime_restart', retry=attempt, delay_seconds=delay,
                                   waiting_for_dns_recovery=recovery_record.exists(),
                                   error=diagnostics.clean(exc))
                print('运行期间发生可恢复错误，正在恢复网络并重试；第 ' + str(attempt) + ' 次重试，等待 ' + str(delay) + ' 秒。', flush=True)
                try:
                    time.sleep(delay)
                except KeyboardInterrupt:
                    print('已取消重试，正在退出。', flush=True)
                    return False
                return True
            if not allow_startup_retry or attempt == args.retries or recovery_record.exists():
                raise exc
            attempt += 1
            diagnostics.record('retry', retry=attempt)
            print('本次启动失败且无待恢复 DNS 记录；准备第 ' + str(attempt) + ' 次重启', flush=True)
            try:
                time.sleep(min(2 ** (attempt - 1), 10))
            except KeyboardInterrupt:
                print('已取消重试，正在退出。', flush=True)
                return False
            return True

        while True:
            try:
                diagnostics.record('attempt', attempt=attempt + 1)
                diagnostics.step('启动前清理遗留核心', network_runtime.cleanup_orphaned_core, c, args.runtime_dir)
                prepared = diagnostics.step('准备配置与发现网络', store.prepare, check=False)
                plan = prepared.plan
                runtime_config = json.loads(json.dumps(plan.config))
                runtime_config['_state_dir'] = str(store.state)
                runtime_config['_guard_check'] = store.expire_environment
                runtime_config['_config_path'] = str(store.path)
                runtime_config['mihomo']['binary'] = diagnostics.step('定位和校验核心文件', core_manager.resolve, plan.config['mihomo']['binary'], store.root)

                def mark_ready():
                    nonlocal ever_ready, ready_at
                    diagnostics.step('保存运行状态', store.record_running, prepared)
                    ever_ready = True
                    ready_at = time.monotonic()

                diagnostics.step('代理生命周期', network_runtime.run, runtime_config, plan.result, args.runtime_dir,
                                 on_ready=mark_ready,
                                 on_system_change=store.reconcile_system_network)
                return 0
            except network_runtime.PreflightError:
                # Deterministic validation or preflight failure (Error is a
                # ValueError); retrying cannot help and would mask its message.
                # Transient VPN snapshots are retried inside the monitor, while
                # transport/runtime failures remain eligible for supervision.
                raise
            except policy.Error:
                raise
            except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
                if not retry_or_raise(exc, allow_startup_retry=True):
                    return 130
    if args.interface:
        c['network']['interface'] = args.interface
    if args.corporate_dns:
        c['dns']['corporate_servers'] = args.corporate_dns
    interface, servers = network_runtime.discover(c)
    if args.command == 'doctor':
        print(json.dumps({'interface': interface, 'corporate_dns': servers}, ensure_ascii=False))
        return 0
    result = policy.compile(c, store.root, interface, servers, store.secret)
    if args.command == 'check':
        store.check(result, c['mihomo']['binary'])
    fd = portable.exclusive(args.output)
    with fd as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print('配置校验通过并已生成' if args.command == 'check' else '配置已生成')
    return 0
