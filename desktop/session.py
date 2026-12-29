"""One authenticated, bounded JSON request per TUN lifetime. No pickle or shell RPC."""
import base64
import copy
import json
from pathlib import Path
import tempfile

from via_switch import application, dns_watch, geodata, network_runtime, policy

MAX_REQUEST = 32 * 1024 * 1024


def snapshot(store):
    with store.transaction():
        config = store.config()
        caches = []
        for item in config['subscriptions']:
            path = policy.cache_path(store.root, item['cache'])
            caches.append(base64.b64encode(path.read_bytes()).decode() if path.is_file() else '')
        body = json.dumps(dict(config=config, caches=caches, secret=store.secret)).encode()
        if len(body) > MAX_REQUEST:
            raise ValueError('订阅缓存过大')
        return body, policy.fingerprint(config, store.root)


def stage(request, folder):
    config = request['config']
    if not isinstance(request['secret'], str) or not 24 <= len(request['secret']) <= 256:
        raise ValueError('控制凭据无效')
    if config['mihomo']['binary'] != 'managed' or any(k.startswith('_') for k in config):
        raise ValueError('桌面模式只使用内置核心')
    # Never use a caller-supplied filesystem path, even for unused subscriptions.
    (folder / 'cache').mkdir()
    for index, (item, raw) in enumerate(zip(config['subscriptions'], request['caches'], strict=True)):
        item['cache'] = f'cache/{index}.yaml'
        if raw:
            (folder / item['cache']).write_bytes(base64.b64decode(raw, validate=True))
    return policy.validate(config, folder)


def run_session(channel, root, binary, stopping):
    if not channel.poll(12):
        return
    request = json.loads(channel.recv_bytes(MAX_REQUEST))
    if request == {'health': True}:
        return
    runtime = root / 'runtime'
    runtime.mkdir(exist_ok=True, mode=0o700)
    if request == {'recover': True}:
        if (runtime / 'dns-recovery.json').exists() or (runtime / 'link-recovery.json').exists():
            network_runtime.recover(runtime)
        return
    with tempfile.TemporaryDirectory(dir=root) as work:
        folder = Path(work)
        config = stage(request, folder)
        geodata.transfer(config['mihomo'], folder / 'state', channel, receiving=True)
        network_runtime.cleanup_orphaned_core(config, runtime)
        interface, servers = network_runtime.discover(config)
        compiled = policy.compile(config, folder, interface, servers, request['secret'])
        active = copy.deepcopy(config)
        active['mihomo']['binary'] = str(binary)
        state = folder / 'state'
        state.mkdir(exist_ok=True)
        active['_state_dir'] = str(state)
        active['_desktop_shutdown'] = stopping.set

        def sync(system, expiry=0):
            application.private_write(state/'network.json', json.dumps({'system': system, 'expires_at': expiry}).encode())

        def receive():
            message = channel.recv_bytes(MAX_REQUEST)
            if message == b'stop':
                raise KeyboardInterrupt
            payload = json.loads(message)
            if not payload.get('reply'):
                sync(payload['system'], payload.get('expires_at', 0))
            return payload

        def cancelled():
            if stopping.is_set():
                return True
            if channel.poll():
                receive()
            return False

        def refresh():
            channel.send_bytes(b'refresh')
            while channel.poll(20):
                payload = receive()
                if payload.get('failed'):
                    raise ValueError('桌面端刷新失败')
                if payload.get('reply'):
                    return payload['system']
            raise ValueError('桌面端未响应')

        sync(compiled.get('x-via-switch-system'), compiled.get('x-via-switch-expiry', 0))
        active['_desktop_cancelled'] = cancelled
        active['_desktop_paused'] = lambda: channel.send_bytes(b'paused')
        active['_desktop_ready'] = lambda pid: channel.send_bytes(json.dumps([interface, servers, pid]).encode())
        if not cancelled():
            network_runtime.run(active, compiled, runtime, on_system_change=refresh)


def record(store, body, fingerprint, response):
    interface, servers, pid = json.loads(response)
    with store.transaction():
        config = json.loads(body)['config']
        if fingerprint != policy.fingerprint(store.config(), store.root):
            raise ValueError('启动期间配置发生变化')
        result = policy.compile(config, store.root, interface, servers, store.secret)
        plan = application.Plan(config, result, interface, servers)
        context = dict(network=config['network'], dns=config['dns'], mihomo=config['mihomo'],
                       interface=interface, servers=servers, system=result.get('x-via-switch-system'))
    store.record_running(application.Prepared(plan, context, fingerprint))
    config['_state_dir'] = str(store.state)
    config['_config_path'] = str(store.path)
    return dns_watch.observe(config, result, store.root/'runtime', pid)
