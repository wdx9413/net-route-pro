"""Unprivileged desktop entry point. Only the frozen distribution uses Pro defaults."""
import gzip
import hashlib
import json
import logging
from collections.abc import Callable
from pathlib import Path
import re
import secrets
import sys
import threading
import webbrowser
from typing import cast

from via_switch import application, core_manager, paths, policy, portable, web_server
from desktop import control, service

HERE = Path(__file__).resolve().parent
NAME = 'ViaSwitch Pro'
REGISTRATION = {
    'mojie': 'https://74.82.196.10:8000/register?aff=XmBuRh8J',
    'linkcube': 'https://linkcube.org/aff.php?aff=7305',
    'peiqian': 'https://xn--mes358aby2apfg.com/register?code=gUuh5Pq1&cover=sfw',
    'kitty': 'https://kitty.fo/register?invite=NXGF9ZJR',
    'nanocloud': 'https://cloud.360buyimg.men/auth/register?code=OmWt31WP',
}

PANEL = '''<div id="desktop">
<button type="button" id="toggle-tun" class="primary" disabled>正在连接…</button>
<output role="status"></output>
<div class="desktop-tools">
  <label title="只打开应用，不自动开启代理"><input type="checkbox" disabled>登录时打开</label>
  <button type="button" id="hide-app">收起窗口</button>
  <button type="button" id="repair" disabled>恢复网络</button>
  <button type="button" id="quit-app" title="完全退出应用，停止本窗口启动的 TUN">
    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3v8M6 6a9 9 0 1 0 12 0"/></svg>完全退出
  </button>
</div>
<small id="close-hint">关窗后仍在后台运行，完全退出会停止本应用启动的代理。</small></div>'''


def initialize(root):
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    config = root / 'config.json'
    if not config.exists():
        seed = (HERE/'default.json').read_bytes()
        try:
            with portable.exclusive(config) as f:
                f.write(seed.decode())
        except FileExistsError:
            pass
    return config


def ensure_core(root):
    if control.LINUX_PRO:
        return Path(core_manager.resolve('managed', root))
    path = core_manager.location(root)
    receipt = (HERE/'receipt.json').read_bytes()
    expected = json.loads(receipt)
    if expected['archive_sha256'] != core_manager.MANIFEST['assets'][core_manager.target()]['sha256']:
        raise ValueError('核心清单不匹配')
    if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != expected['binary_sha256']:
        data = gzip.decompress((HERE/'core.gz').read_bytes())
        if hashlib.sha256(data).hexdigest() != expected['binary_sha256']:
            raise ValueError('核心校验失败')
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        application.private_write(path, data)
        path.chmod(0o700)
    if not path.with_suffix('.receipt.json').exists() or path.with_suffix('.receipt.json').read_bytes() != receipt:
        application.private_write(path.with_suffix('.receipt.json'), receipt)
    return path


def page():
    html = paths.static_file('index.html').decode()
    html = html.replace('<!-- desktop:head -->', '<link rel="stylesheet" href="/panel.css"><script src="/panel.js" defer></script>')
    html = html.replace('<!-- desktop:controls -->', PANEL)
    launcher = '程序坞或菜单栏' if service.MAC else '托盘'
    help_text = f'关闭窗口后，可从{launcher}重新打开。完全退出会停止本应用启动的 TUN。'
    html = html.replace('收起窗口', '收起到菜单栏' if service.MAC else '收起到托盘')
    if control.LINUX_PRO:
        html = html.replace('id="hide-app"', 'id="hide-app" hidden')
        html = html.replace('关窗后仍在后台运行，完全退出会停止本应用启动的代理。', '关闭窗口即退出，并停止本应用启动的代理。')
        help_text = '关闭窗口会停止本应用启动的 TUN。Linux 不改写物理网卡 DNS。'
    if control.PRO:
        html = html.replace('id="desktop"', 'id="desktop" data-pro')
        help_text = '首次使用请到「外部订阅」导入 Clash 订阅。' + help_text
    return re.sub(r'<p id="host-help">.*?</p>', '<p id="host-help">' + help_text + '</p>', html, flags=re.DOTALL).encode()


class Server(web_server.Server):
    ticket: str
    cookie: str
    controller: control.Control
    show_window: Callable[[], None] | None = None
    quit_app: Callable[[], None] | None = None

    hide_window: Callable[[], None] | None = None
    sync_menu: Callable[[], None] | None = None

    def service_actions(self) -> None:
        # Reuse the HTTP server's idle loop, including when the WebView is hidden.
        sync = self.sync_menu
        if sync:
            try:
                sync()
            except Exception:
                self.sync_menu = None
                logging.exception("菜单栏刷新已暂停")
        show = self.show_window
        if show is None:
            return
        try:
            (self.store.root / '.desktop-reopen').unlink()
        except (FileNotFoundError, PermissionError):
            return
        show()


class Handler(web_server.Handler):
    def allowed(self):
        cookie = 'viaswitch_' + str(self.server.server_port) + '=' + self.server.cookie
        return super().allowed() and cookie in self.headers.get('Cookie', '').split('; ')

    def do_GET(self):
        if self.path == '/open/' + self.server.ticket and self.server.ticket and super().allowed():
            self.server.ticket = ''
            self.send_response(302)
            self.send_header('Set-Cookie', f'viaswitch_{self.server.server_port}={self.server.cookie}; HttpOnly; SameSite=Strict; Path=/')
            self.send_header('Location', '/')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.end_headers()
        elif self.allowed() and self.path == '/':
            self.send(200, page(), 'text/html; charset=utf-8')
        elif self.allowed() and self.path in ('/panel.js', '/panel.css'):
            self.send(200, (HERE/self.path[1:]).read_bytes(),
                      'text/javascript' if self.path.endswith('.js') else 'text/css')
        else:
            super().do_GET()

    def do_POST(self):
        if not self.path.startswith('/desktop/'):
            return super().do_POST()
        origin = 'http://127.0.0.1:' + str(self.server.server_port)
        if not self.allowed() or self.headers.get('Origin') != origin or self.headers.get('X-Desktop') != 'control':
            return self.send(403, {})
        server = cast(Server, self.server)
        if self.path in ('/desktop/quit', '/desktop/hide'):
            action = server.quit_app if self.path == '/desktop/quit' else server.hide_window
            if action is None:
                return self.send(503, {})
            self.send(200, {})
            action()
            return
        try:
            if self.path.startswith('/desktop/register/'):
                url = REGISTRATION.get(self.path.removeprefix('/desktop/register/'))
                if not control.PRO or not url:
                    return self.send(404, {})
                return self.send(200 if webbrowser.open_new_tab(url) else 503, {})
            self.send(200, server.controller.command(self.path[9:]))
        except OSError:
            self.send(500, {})


def icon_image():
    from io import BytesIO
    from PIL import Image
    with Image.open(BytesIO(paths.static_file('logo.png'))) as image:
        return image.convert('RGBA')


def window(server, url):
    import webview
    view = webview.create_window(NAME, url, width=1160, height=780, min_size=(480, 480))
    if view is None:
        raise RuntimeError('无法创建桌面窗口，请检查 WebView 运行环境。')
    if control.LINUX_PRO:
        # Some GNOME desktops have no system tray. Closing the window must exit.
        server.show_window = view.show
        server.quit_app = view.destroy
        try:
            webview.start(gui='gtk', private_mode=True)
        finally:
            server.show_window = server.quit_app = None
        return
    import pystray
    exiting = threading.Event()

    def close():
        if not exiting.is_set():
            view.hide()
            return False

    def quit_app():
        if exiting.is_set():
            return
        exiting.set()
        server.controller.begin_close()
        view.destroy()

    def show_window():
        if service.MAC:
            view.restore()
        view.show()

    view.events.closing += close
    server.show_window = show_window
    server.quit_app = quit_app
    server.hide_window = view.hide
    ctl = server.controller
    phases = {'idle':'代理未开启', 'starting':'正在启动', 'running':'代理运行中',
              'recovering':'正在恢复网络', 'stopping':'正在停止'}
    def status(_):
        return '请打开窗口检查网络' if ctl.error else phases[ctl.phase]

    menu = pystray.Menu(pystray.MenuItem(status, None, enabled=False),
                        pystray.MenuItem('打开 ' + NAME, show_window, default=True),
                        pystray.MenuItem('开启代理', lambda: ctl.command('start'), enabled=lambda _: ctl.phase == 'idle'),
                        pystray.MenuItem(lambda _: '取消启动' if ctl.phase == 'starting' else '停止代理',
                                         lambda: ctl.command('stop'), enabled=lambda _: ctl.phase in ('running','starting')),
                        pystray.Menu.SEPARATOR,
                        pystray.MenuItem('完全退出（停止本应用的代理）', quit_app))
    icon_type = pystray.Icon
    if sys.platform == 'win32':
        # pystray replaces the native menu handle. Only do this on the tray
        # thread, before TrackPopupMenuEx starts using the handle.
        from pystray._util import win32
        class WindowsIcon(pystray.Icon):
            def _on_notify(self, wparam, lparam):
                if lparam == win32.WM_RBUTTONUP:
                    try:
                        self.update_menu()
                    except Exception:
                        logging.exception("托盘菜单刷新失败")
                return super()._on_notify(wparam, lparam)
        icon_type = WindowsIcon
    icon = icon_type('ViaSwitch', icon_image(), NAME, menu)
    if service.MAC:
        from Foundation import NSOperationQueue
        previous = None

        def refresh_menu():
            try:
                if icon.visible:
                    icon.update_menu()
            except Exception:
                server.sync_menu = None
                logging.exception("菜单栏刷新失败")

        def sync_menu():
            nonlocal previous
            current = (ctl.phase, bool(ctl.error))
            if current != previous and icon.visible:
                previous = current
                NSOperationQueue.mainQueue().addOperationWithBlock_(refresh_menu)

        server.sync_menu = sync_menu
        # LaunchServices can send a reopen event without starting a second process.
        from webview.platforms.cocoa import BrowserView

        class ViaSwitchAppDelegate(BrowserView.AppDelegate):
            def applicationShouldHandleReopen_hasVisibleWindows_(self, app, visible):
                show_window()
                return False

            def applicationShouldTerminate_(self, app):
                quit_app()
                return False  # Let WebView unwind and close the controller first.

        BrowserView.AppDelegate = ViaSwitchAppDelegate
        icon.run_detached()
        # Source launches otherwise inherit the Python interpreter's Dock icon.
        if not getattr(sys, 'frozen', False):
            from AppKit import NSApplication, NSImage
            mark = NSImage.alloc().initWithData_(paths.static_file('logo.png'))
            NSApplication.sharedApplication().setApplicationIconImage_(mark)
    else:
        threading.Thread(target=icon.run, daemon=True).start()
    try:
        webview.start(private_mode=True)
    finally:
        server.show_window = server.quit_app = None
        server.hide_window = server.sync_menu = None
        if not service.MAC:
            icon.stop()
        else:
            icon.visible = False


_PREVIOUS_NAMES = {
    'google': 'Google 与 YouTube', 'apple': 'Apple 服务', 'anthropic': 'Claude 与 Anthropic',
    'openai': 'ChatGPT 与 OpenAI', 'global': '通用外网服务', 'domestic': '国内常用服务',
    'cn': '中国域名', 'fallback': '其余流量直连', 'local-machine': '本机',
}


def ensure_defaults(store):
    """Upgrade intact Pro defaults once, leaving user edits and later removals alone."""
    with store.transaction():
        profile = store.config()
        defaults = policy.load(HERE / 'default.json', store.root)
        if profile.get('pro_defaults') == defaults['pro_defaults']:
            return
        exits = profile.setdefault('exits', [])
        rules = profile['rules']
        taken = {r['id'] for r in rules + exits + profile['subscriptions']}
        system = next((e for e in exits if e.get('interface') == 'system'), None)
        if system is None and len(exits) < 100 and 'system-network' not in taken:
            system = next(e for e in defaults['exits'] if e['id'] == 'system-network')
            exits.append(system)
        stock = {r['id']: r for r in defaults['rules']}
        insertion = 1
        for index, row in enumerate(rules):
            key = row['id']
            if key in _PREVIOUS_NAMES:
                prior = {k: v for k, v in stock[key].items() if k not in ('geoip', 'geosite', 'no_resolve')}
                prior['name'] = _PREVIOUS_NAMES[key]
                if key == 'local-machine':
                    prior['target'] = 'DIRECT'
                if row == prior:
                    row.update(stock[key])
            # Retain priority of custom rules over new catch-all private ranges and port 22.
            if row['kind'] == 'domain' and row != stock.get(key):
                insertion = index + 1
        if system:
            for key in ('ssh-22', 'private-network'):
                item = stock[key]
                if len(rules) >= 202 or key in taken or any(r['name'] == item['name'] for r in rules):
                    continue
                if key == 'ssh-22' and any(22 in r.get('ports', []) for r in rules):
                    continue
                rules.insert(insertion, dict(item, target=system['id']))
        profile['pro_defaults'] = defaults['pro_defaults']
        store.save(profile)


def launch(config, smoke=False):
    store = application.Store(config)
    if control.PRO:
        ensure_defaults(store)
    with Server(('127.0.0.1', 0), store, Handler) as server:
        server.ticket = secrets.token_urlsafe()
        server.cookie = secrets.token_urlsafe()
        server.controller = control.Control(store)
        url = f'http://127.0.0.1:{server.server_port}/open/{server.ticket}'
        if control.PRO and not (profile := store.config()).get('setup_done') and not any(s['target'] for s in profile['subscriptions']):
            url += '#subscriptions'
        thread = threading.Thread(target=web_server.run_server, args=(server,), daemon=True)
        thread.start()
        try:
            if smoke:
                import http.cookiejar
                import urllib.request
                client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
                if b'toggle-tun' not in client.open(url, timeout=8).read():
                    raise ValueError('桌面首页加载失败')
                for route in ('app.js', 'style.css', 'panel.js', 'panel.css', 'api/profile', 'api/status'):
                    client.open(f'http://127.0.0.1:{server.server_port}/{route}', timeout=8).read()
            else:
                window(server, url)
        finally:
            server.controller.close()
            server.shutdown()
            thread.join(10)


def main():
    if not (service.MAC or portable.is_windows() or control.LINUX_PRO):
        raise SystemExit('源码桌面端支持 macOS 和 Windows；Ubuntu 请安装 Pro 的 deb 包。')
    if control.PRO:
        args = sys.argv[1:]
        if control.LINUX_PRO and (portable.uid() == 0 or args not in ([], ['--smoke'])):
            raise SystemExit('请以普通用户身份打开 ViaSwitch Pro，启动 TUN 时再授权。')
        if args[:1] == ['--install']:
            return service.install(args[1])
        if args == ['--service']:
            return service.windows_service()
        if args[:1] == ['--daemon']:
            if not service.native_runtime.admin():
                return 1
            return service.daemon(ensure_core(service.BASE))
        if args == ['--service-smoke']:
            with service.connect() as client:
                client.send_bytes(b'{"health":true}')
                return 0 if client.poll(10) and client.recv_bytes(32) == b'done' else 1
        if args == ['--smoke']:
            import tempfile
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                ensure_core(root)
                launch(initialize(root), True)
                return 0
        root = Path.home()/'.via-switch-pro'
        config = initialize(root)
    else:
        config = Path(paths.default_config())
    with (config.parent/'.desktop.lock').open('a') as lock:
        try:
            portable.flock(lock, portable.LOCK_EX | portable.LOCK_NB)
        except (BlockingIOError, PermissionError):
            (config.parent / '.desktop-reopen').touch()
            return 0
        if control.PRO:
            ensure_core(config.parent)
        launch(config)
