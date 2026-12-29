"""Desktop integration on loopback. Never install services or change the host network."""
from contextlib import nullcontext
import gzip
import hashlib
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from desktop import channel, control, launch, service, session
from via_switch import application, core_manager, dns_watch, network_runtime


class Desktop(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        with patch.object(launch, 'HERE', ROOT/'product'):
            self.config = launch.initialize(self.root/'profile')
        self.store = application.Store(self.config)

    def test_system_exit_seed_and_upgrade(self):
        profile = self.store.config()
        system, = profile['exits']
        self.assertEqual(system, dict(id='system-network', name='跟随系统网络（含 VPN）',
                                     type='direct', interface='system', service='system',
                                     dns_mode='interface', dns_servers=[]))
        self.assertEqual([r['id'] for r in profile['rules'] if r['target'] == system['id']],
                         ['private-network', 'ssh-22', 'fallback'])
        legacy = dict(profile, exits=[], update_interval_hours=12,
                      rules=[dict(r, target='DIRECT') if r['kind'] == 'fallback' else r
                            for r in profile['rules'] if r['id'] not in ('private-network', 'ssh-22')])
        legacy.pop('pro_defaults')
        self.store.save(legacy)
        with patch.object(control, 'PRO', False):
            launch.launch(self.config, True)
        self.assertEqual(self.store.config(), legacy)
        for asset in ('panel.js', 'panel.css', 'default.json'):
            source = 'product' if asset == 'default.json' else 'desktop'
            (self.root/asset).write_bytes((ROOT/source/asset).read_bytes())
        with patch.object(control, 'PRO', True), patch.object(launch, 'HERE', self.root):
            launch.launch(self.config, True)
        expected = dict(profile, update_interval_hours=12, rules=profile['rules'][:-1] + [legacy['rules'][-1]])
        self.assertEqual(self.store.config(), expected)
        for exits in ([system], [dict(system, id='custom')], [dict(system, interface='auto')],
                      [dict(system, id=f'local-{i}', interface='auto') for i in range(100)]):
            self.store.save(dict(legacy, exits=exits))
            with patch.object(launch, 'HERE', ROOT/'product'):
                launch.ensure_defaults(self.store)
                updated = self.store.config()
                self.assertEqual(updated['exits'], exits)
                special = [r['target'] for r in updated['rules'] if r['id'] in ('ssh-22','private-network')]
                self.assertEqual(special, [exits[0]['id']] * 2 if exits[0]['interface'] == 'system' else [])
                with patch.object(self.store, 'save', side_effect=AssertionError):
                    launch.ensure_defaults(self.store)

    def test_upgrade_only_unchanged_rows_and_never_revive_cleared_categories(self):
        old = self.store.config()
        old.pop('pro_defaults')
        for row in old['rules']:
            row['name'] = launch._PREVIOUS_NAMES.get(row['id'], row['name'])
            for field in ('geosite', 'geoip', 'no_resolve'):
                row.pop(field, None)
        by_id = {row['id']: row for row in old['rules']}
        by_id['apple']['target'] = 'primary'
        by_id['anthropic']['enabled'] = False
        by_id['openai']['domains'].append('personal.test')
        old['rules'].remove(by_id['global'])
        original = [row['id'] for row in old['rules']]
        self.store.save(old)
        with patch.object(launch, 'HERE', ROOT/'product'):
            launch.ensure_defaults(self.store)
            updated = self.store.config()
            self.assertEqual([row['id'] for row in updated['rules']], original)
            indexed = {row['id']:row for row in updated['rules']}
            self.assertEqual(indexed['google']['geosite'], ['google','youtube'])
            self.assertIs(indexed['google']['no_resolve'], True)
            self.assertEqual(indexed['cn']['geoip'], ['cn'])
            self.assertEqual(indexed['cn']['geosite'], ['cn'])
            self.assertEqual(indexed['fallback']['name'], '兜底全局规则')
            self.assertEqual(indexed['google']['name'], 'google')
            for key in ('apple','anthropic','openai'):
                self.assertEqual(indexed[key], by_id[key])
            indexed['cn'].update(geoip=[], geosite=[])
            self.store.save(updated)
            with patch.object(self.store, 'save', side_effect=AssertionError):
                launch.ensure_defaults(self.store)
            self.assertEqual(self.store.config(), updated)

    def test_preserve_user_ssh_and_later_deletions(self):
        c = self.store.config()
        c.pop('pro_defaults')
        c['rules'][2].update(id='my-port', name='custom', target='DIRECT')
        del c['rules'][1]
        self.store.save(c)
        with patch.object(launch, 'HERE', ROOT/'product'):
            launch.ensure_defaults(self.store)
            updated = self.store.config()
            self.assertEqual([r['id'] for r in updated['rules'] if 22 in r.get('ports',[])], ['my-port'])
            self.assertEqual(updated['rules'][1]['id'], 'my-port')
            self.assertEqual(updated['rules'].pop(2)['id'], 'private-network')
            self.store.save(updated)
            launch.ensure_defaults(self.store)
            self.assertEqual(self.store.config(), updated)

    def test_seed_only_once_and_http_smoke(self):
        self.config.write_bytes(self.config.read_bytes() + b' ')
        original = self.config.read_bytes()
        self.assertEqual(launch.initialize(self.config.parent).read_bytes(), original)
        for name in ('panel.js', 'panel.css', 'default.json'):
            folder = 'product' if name == 'default.json' else 'desktop'
            (self.root/name).write_bytes((ROOT/folder/name).read_bytes())
        with patch.object(control, 'PRO', True), patch.object(launch, 'HERE', self.root):
            launch.launch(self.config, True)
            self.assertIn('订阅', launch.page().decode())
            page = launch.page().decode()
            self.assertNotIn('Ctrl+C', page)
            self.assertEqual(page.count('id="desktop"'), 1)
            self.assertIn('id="desktop"', page.split('class="statusbar"')[1].split('</section>')[0])
            self.assertIn('id="toggle-tun"', page)
            self.assertIn('登录时打开', page)
            self.assertNotIn('<!-- desktop:', page)

    def test_browser_access_and_control(self):
        with launch.Server(('127.0.0.1', 0), self.store, launch.Handler) as server:
            server.cookie = 'test'
            server.ticket = 'open'
            server.controller = Mock()
            server.controller.command.return_value = {'phase': 'idle'}
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def request(method, path, headers=None):
                    conn = http.client.HTTPConnection(*server.server_address, timeout=4)
                    conn.request(method, path, headers=headers or {})
                    response = conn.getresponse()
                    response.read()
                    conn.close()
                    return response.status
                for route in ('/api/state', '/api/profile', '/api/status'):
                    self.assertEqual(request('GET', route), 403)
                self.assertEqual(request('GET', '/open/open'), 302)
                self.assertEqual(request('GET', '/open/open'), 403)
                headers = {'Origin':f'http://127.0.0.1:{server.server_port}', 'X-Desktop':'control'}
                self.assertEqual(request('POST','/desktop/start', headers), 403)
                self.assertEqual(request('POST', '/desktop/quit', headers), 403)
                headers['Cookie'] = f'viaswitch_{server.server_port}=test'
                self.assertEqual(request('POST', '/desktop/quit', headers), 503)
                with patch.object(launch.control, 'PRO', True), patch.object(launch.webbrowser, 'open_new_tab') as browser:
                    self.assertEqual(request('POST','/desktop/register/other',headers),404)
                    browser.assert_not_called()
                    self.assertEqual(launch.REGISTRATION['nanocloud'], 'https://cloud.360buyimg.men/auth/register?code=OmWt31WP')
                    for name, url in launch.REGISTRATION.items():
                        self.assertEqual(request('POST','/desktop/register/'+name,headers),200)
                        browser.assert_called_with(url)
                    browser.return_value = False
                    self.assertEqual(request('POST','/desktop/register/kitty',headers),503)
                hidden = threading.Event()
                server.hide_window = hidden.set
                self.assertEqual(request('POST','/desktop/hide',headers),200)
                self.assertTrue(hidden.wait(1))
                server.controller.command.assert_not_called()
                quit_event = threading.Event()
                server.quit_app = quit_event.set
                self.assertEqual(request('POST', '/desktop/quit', {**headers, 'Origin': 'https://example.invalid'}), 403)
                self.assertFalse(quit_event.is_set())
                self.assertEqual(request('POST', '/desktop/quit', headers), 200)
                self.assertTrue(quit_event.wait(1))
                self.assertEqual(request('POST','/desktop/start', headers), 200)
                server.controller.command.assert_called_once_with('start')
                server.controller.command.side_effect=OSError
                self.assertEqual(request('POST','/desktop/login',headers),500)
                headers['Origin'] = 'https://example.invalid'
                self.assertEqual(request('POST','/desktop/stop', headers), 403)
                self.assertEqual(request('POST','/api/action', headers), 403)
            finally:
                server.shutdown()
                thread.join(2)

    def test_profile_renders_without_waiting_for_the_core(self):
        with launch.Server(('127.0.0.1', 0), self.store, launch.Handler) as server:
            server.cookie = 'test'
            server.ticket = ''
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            def read(path):
                client = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=4)
                try:
                    client.request('GET', path, headers={'Cookie': f'viaswitch_{server.server_port}=test'})
                    response = client.getresponse()
                    self.assertEqual(response.status, 200)
                    return json.loads(response.read())
                finally:
                    client.close()
            try:
                with patch.object(self.store.mihomo, 'request', side_effect=ConnectionRefusedError) as core:
                    profile = read('/api/profile')
                    core.assert_not_called()
                    self.assertEqual(profile['csrf'], server.token)
                    self.assertNotIn('status', profile)
                    self.assertEqual(profile['revision'], self.store.revision())
                    self.assertNotIn('nodes', self.store.config()['subscriptions'][0])
                    status = read('/api/status')
                    self.assertEqual(status, {'running': False, 'pending': False})
                    core.assert_called_once()
                    self.assertEqual(read('/api/state'), {**profile, 'status': status})
                    self.assertEqual(read('/api/logs?view=events&page=1')['items'], [])
                    self.assertEqual(read('/api/performance')['rows'], [])
            finally:
                server.shutdown()
                thread.join(2)

    def test_check_runs_without_a_console(self):
        with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as call:
            self.store.check({}, 'test-core')
        self.assertEqual(call.call_args.args[0][:2], ['test-core', '-t'])
        self.assertEqual(call.call_args.kwargs['creationflags'], getattr(subprocess, 'CREATE_NO_WINDOW', 0))

    def test_core_verification(self):
        data = b'fixture'
        receipt = dict(binary_sha256=hashlib.sha256(data).hexdigest(),
                       archive_sha256=core_manager.MANIFEST['assets'][core_manager.target()]['sha256'])
        with patch.object(launch, 'HERE', self.root):
            (self.root/'receipt.json').write_text(json.dumps(receipt))
            (self.root/'core.gz').write_bytes(gzip.compress(data))
            core = launch.ensure_core(self.root)
            self.assertEqual(core.read_bytes(), data)
            self.assertEqual(launch.ensure_core(self.root), core)
            core.write_bytes(b'broken')
            (self.root/'core.gz').write_bytes(gzip.compress(b'corrupt'))
            with self.assertRaises(ValueError):
                launch.ensure_core(self.root)
            (self.root/'receipt.json').write_text('{"archive_sha256":"other"}')
            with self.assertRaises(ValueError):
                launch.ensure_core(self.root)

    def test_private_paths_and_commands_rejected(self):
        body, _ = session.snapshot(self.store)
        request = json.loads(body)
        request['config']['subscriptions'][0]['cache'] = '/tmp/not-a-cache'
        request['caches'][0] = 'YQ=='
        c = session.stage(request, self.root)
        self.assertEqual(c['subscriptions'][0]['cache'], 'cache/0.yaml')
        self.assertEqual((self.root/'cache/0.yaml').read_bytes(), b'a')
        for key in ('_state_dir', '_desktop_ready'):
            modified = json.loads(body)
            modified['config'][key] = 'x'
            with self.assertRaises(ValueError):
                session.stage(modified, self.root)
        request['config']['mihomo']['binary'] = '/bad'
        with self.assertRaises(ValueError):
            session.stage(request, self.root)
        with patch.object(session, 'MAX_REQUEST', 2), self.assertRaises(ValueError):
            session.snapshot(self.store)

    def test_channel_limits_and_auth(self):
        with socket.create_server(('127.0.0.1',0)) as listener:
            errors = []
            def serve():
                try:
                    with channel.authenticate(listener.accept()[0], b'key', True) as server:
                        server.send_bytes(server.recv_bytes(42))
                except Exception as exc:
                    errors.append(exc)
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            with channel.connect(listener.getsockname(), b'key') as client:
                client.send_bytes(b'test')
                self.assertTrue(client.poll(2))
                self.assertEqual(client.recv_bytes(4), b'test')
            thread.join(2)
            self.assertFalse(errors)
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            with self.assertRaises(channel.ipc.AuthenticationError):
                channel.connect(listener.getsockname(), b'wrong')
            thread.join(2)
            self.assertIsInstance(errors[0], channel.ipc.AuthenticationError)
        left, right = socket.socketpair()
        with channel.Channel(left) as a, channel.Channel(right) as b:
            with self.assertRaises(TimeoutError):
                a.read(4, 0)
            a.send_bytes(b'oversize')
            with self.assertRaises(ValueError):
                b.recv_bytes(3)
        stream, peer = socket.socketpair()
        peer.close()
        with stream, self.assertRaises(EOFError):
            channel.Channel(stream).recv_bytes(5)

    @patch('via_switch.system_network.snapshot', return_value={
        'interface': 'en0', 'servers': ['1.1.1.1'], 'routes': [], 'resolvers': []})
    def test_start_sync_refresh_stop(self, _snapshot):
        left, right = socket.socketpair()
        client, worker = channel.Channel(left), channel.Channel(right)
        c = self.store.config()
        c['subscriptions'][0]['target'] = 'node'
        (self.store.root / 'cache').mkdir()
        (self.store.root / c['subscriptions'][0]['cache']).write_text(
            '{"proxies":[{"type":"socks5","name":"node","server":"127.0.0.1","port":19999}]}')
        self.config.write_text(json.dumps(c))
        controller = control.Control(self.store)
        reached = threading.Event()
        def run(active, compiled, runtime, on_system_change):
            self.assertEqual(active['mihomo']['binary'], 'fixed')
            with dns_watch.observe(active, compiled, runtime, 1):
                with self.assertRaisesRegex(ValueError,'桌面端刷新失败'):
                    on_system_change()
                on_system_change()
                reached.set()
                while not active['_desktop_cancelled']():
                    time.sleep(.01)
        with patch.object(control, 'private_connection', return_value=client), patch.object(control, 'PRO', False), \
             patch.object(control, 'login', return_value=False), patch.object(self.store, 'status', return_value={'running':False}), \
             patch.object(network_runtime, 'discover', return_value=('en0', ['1.1.1.1'])), patch.object(network_runtime, 'cleanup_orphaned_core'), \
             patch.object(network_runtime, 'run', run), patch.object(self.store,'reconcile_system_network',side_effect=[ValueError('busy'),None]), \
             patch.object(session, 'dns_watch', Mock(observe=Mock(return_value=nullcontext()))):
            thread = threading.Thread(target=service.serve_one, args=(worker,self.root,'fixed',threading.Event()),daemon=True)
            thread.start()
            self.assertEqual(controller.command('start')['phase'], 'starting')
            self.assertTrue(reached.wait(5), controller.error)
            self.assertEqual(controller.command('status')['phase'], 'running')
            self.assertTrue((self.store.state/'network.json').is_file())
            controller.command('stop')
            controller.close()
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(controller.phase, 'idle')
            self.assertFalse(controller.error)

    def test_guard_and_recovery(self):
        c = control.Control(self.store)
        with patch.object(control, 'PRO', True), patch.object(service, 'connect') as connect, \
             patch.object(self.store, 'status', return_value={'running':False}) as status:
            c.run('start')
            self.assertIn('订阅', c.error)
            connect.assert_not_called()
            status.return_value = {'running': True}
            c.run('recover')
            self.assertIn('其他进程', c.error)
            status.return_value = {'running':False}
            connect.side_effect = PermissionError
            c.run('recover')
            self.assertIn('授权', c.error)
        wire = Mock()
        wire.poll.return_value = False
        session.run_session(wire,self.root,'fixed',threading.Event())
        wire.poll.return_value = True
        wire.recv_bytes.return_value = b'{"recover":true}'
        with patch.object(network_runtime,'recover') as recover:
            session.run_session(wire,self.root,'fixed',threading.Event())
            recover.assert_not_called()
            (self.root/'runtime/dns-recovery.json').touch()
            session.run_session(wire,self.root,'fixed',threading.Event())
            recover.assert_called_once()
        with self.assertRaises(KeyboardInterrupt):
            network_runtime.monitor(Mock(), {'_desktop_cancelled': lambda:True}, {}, None, None)

    def test_login_and_quit(self):
        with patch.object(service,'MAC', True), patch.object(Path,'home',return_value=self.root):
            self.assertTrue(control.login(True))
            self.assertTrue(control.login())
            self.assertFalse(control.login(False))
            with patch.object(control, 'PRO',True):
                self.assertTrue(control.Control(self.store).command('login')['login'])
                self.assertFalse(control.Control(self.store).command('logout')['login'])
