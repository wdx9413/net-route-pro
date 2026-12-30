"""Loopback-only HTTP UI with CSRF checks, bounded bodies and no secret file serving."""
import errno
import http.client
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from typing import cast
import time
from urllib.parse import parse_qs, urlsplit
import secrets
from . import policy, performance, http_trace, import_rules
from . import portable, environment
from .paths import static_file
import subprocess
from . import network_runtime
from .application import Conflict, Store, collect, collect_connections, maintain


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # Windows' SO_REUSEADDR lets a second socket silently bind an in-use port,
    # which would hide real conflicts; bind exclusively so the friendly
    # "port already in use" error fires there too.
    allow_reuse_address = not portable.is_windows()

    def __init__(self, address, store, handler=None):
        try:
            super().__init__(address, handler or Handler)
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                raise policy.Error(f'管理页面端口 {address[1]} 已被占用。若已启动 via-switch web，请直接打开 http://127.0.0.1:{address[1]}；否则使用 ./via-switch web --port 17882（或其他空闲端口）。无需启动代理。') from None
            raise
        self.store = store
        self.token = secrets.token_urlsafe(32)
        self.probe_lock = threading.Lock()
        self.environment = environment.Environment(store)

    def server_bind(self) -> None:
        # Skip HTTPServer's reverse lookup for the numeric loopback address.
        TCPServer.server_bind(self)
        self.server_name = str(self.server_address[0])
        self.server_port = self.server_address[1]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(40)

    def send(self, status, body, content_type='application/json; charset=utf-8'):
        data = json.dumps(body, ensure_ascii=False).encode() if isinstance(body, dict) else body
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        try:
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            # 客户端已断开，避免上层误报业务失败并再次发送响应。
            self.close_connection = True

    def allowed(self):
        host = '127.0.0.1:' + str(self.server.server_port)
        return self.headers.get('Host') == host and self.headers.get('Sec-Fetch-Site', 'same-origin') in ('same-origin', 'none')

    def do_GET(self):
        if not self.allowed():
            self.send(403, {'error': '仅允许从本机页面访问，请使用 127.0.0.1 地址'})
            return
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        server = cast(Server, self.server)
        try:
            if url.path == '/api/state':
                self.send(200, {**server.store.view(), 'csrf': server.token})
            elif url.path == '/api/profile':
                self.send(200, {**server.store.profile(), 'csrf': server.token})
            elif url.path == '/api/status':
                self.send(200, server.store.status())
            elif url.path == '/api/performance':
                self.send(200, performance.report(server.store.state))
            elif url.path == '/api/logs':
                server.store.last_view = time.monotonic()
                self.send(200, server.store.logs(query.get('q', [''])[0][:200], int(query.get('page', ['1'])[0]),
                                                query.get('view', ['events'])[0], query.get('order', ['recent'])[0]))
            elif url.path == '/api/network':
                self.send(200, {'choices': network_runtime.network_choices()})
            elif url.path == '/logo.png':
                self.send(200, static_file('logo.png'), 'image/png')
            elif url.path in ('/', '/app.js', '/rules.js', '/logs.js', '/performance.js', '/environment.js', '/style.css'):
                name, mime = {
                    '/': ('index.html', 'text/html'),
                    '/app.js': ('app.js', 'text/javascript'),
                    '/rules.js': ('rules.js', 'text/javascript'),
                    '/performance.js': ('performance.js', 'text/javascript'),
                    '/environment.js': ('environment.js', 'text/javascript'),
                    '/logs.js': ('logs.js', 'text/javascript'),
                    '/style.css': ('style.css', 'text/css'),
                }[url.path]
                self.send(200, static_file(name), mime + '; charset=utf-8')
            else:
                self.send(404, {'error': '页面不存在，请返回首页'})
        except (OSError, http.client.HTTPException, ValueError, KeyError, StopIteration, TypeError):
            self.send(400, {'error': '读取失败，请检查本机配置与缓存。原始错误可能含凭据，未向页面输出。'})

    def do_POST(self):
        host = 'http://127.0.0.1:' + str(self.server.server_port)
        if not self.allowed() or self.headers.get('Origin') != host or not secrets.compare_digest(self.headers.get('X-CSRF-Token', ''), self.server.token):
            self.send(403, {'error': '页面凭证已失效或来源不受信任，请刷新页面'})
            return
        if self.path != '/api/action':
            self.send(404, {'error': '操作不存在'})
            return
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 256000 or self.headers.get('Content-Type') != 'application/json':
                self.send(413, {'error': '请发送不超过 256 KB 的 JSON'})
                return
            payload = json.loads(self.rfile.read(size))
            server = cast(Server, self.server)
            store = server.store
            op = payload['op']
            if isinstance(op,str) and op.startswith('env_'):
                feature = server.environment
                if not feature.lock.acquire(False):
                    raise Conflict('正在检测或调整环境，请稍后重试')
                try:
                    self.send(200, feature.action(payload, hasattr(server, 'controller')))
                finally:
                    feature.lock.release()
                return
            if op == 'backup_rules':
                from . import access
                self.send(200, access.backup(store.config()))
                return
            if op == 'preview_rules':
                from . import access
                c = store.config()
                warnings = access.restore(c, payload['document'], payload['mapping'], store.root)
                self.send(200, {'warnings': warnings,
                                'count':len(c['rules'])-2})
                return
            if op == 'test_rule':
                from . import access
                context = store.state / 'network.json'
                state = json.loads(context.read_text()) if context.exists() else {}
                interfaces = {state.get('interface')}
                interfaces.update(r['interface'] for r in (state.get('system') or {}).get('routes', []))
                c = store.config()
                hits = access.preview(c, payload, portable.system(), interfaces)
                host = payload['host'].strip().rstrip('.').encode('idna').decode()
                observation = store.events.latest(host, payload.get('port') or 443, payload.get('process',''))
                self.send(200, {'hits': hits, 'observation': observation, 'status':store.status(),
                                'scene':access.scene(c, interfaces), 'history': c.get('history_days') != 0,
                                'overdue': 0 < state.get('expires_at', 0) <= time.time(),
                                'snapshot':context.stat().st_mtime if state else None})
                return
            if op == 'probe_once':
                if not server.probe_lock.acquire(blocking=False):
                    raise Conflict('检测正在进行，请稍后再试。')
                try:
                    if not store.status().get('tun'):
                        raise policy.Error('请先开启 TUN，再检测当前网络。')
                    self.send(200, performance.probe_once(store.state))
                except FileNotFoundError as exc:
                    raise policy.Error('未找到 curl，无法进行网络检测。') from exc
                finally:
                    server.probe_lock.release()
                return
            if op == 'update_geo':
                message = store.update_geo(payload['revision'])
            elif op in ('preview_import', 'import'):
                from . import profile_import
                self.send(200, profile_import.run(store, payload))
                return
            elif op == 'update':
                message = store.update(payload['id'])
            elif op in ('favorite','use_node'):
                result = store.node_action(payload)
                if op == 'use_node':
                    result['message'] = store.apply() if store.status()['running'] else '节点已保存，开启代理后生效。'
                self.send(200,result)
                return
            elif op == 'delay':
                self.send(200, store.proxy_delay(payload.get('source_id', ''), payload.get('name', ''), payload.get('kind', 'node'),
                                                 repeat=payload.get('repeat')))
                return
            elif op == 'reuse_delay':
                if not store.status().get('tun'):
                    raise policy.Error('当前出口复用测试需要开启 TUN，节点测速无需开启')
                config = http_trace.probe_config(store.state, store.path)
                try:
                    result = http_trace.reuse_delay(config['mihomo']['mixed_port'])
                except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                    raise policy.Error('当前出口探测失败，请检查核心、curl 和网络连接') from exc
                self.send(200, result)
                return
            elif op == 'apply':
                message = store.apply()
            elif op == 'check':
                plan = store.compile(running=store.status()['running'])
                store.check(plan.result, plan.config['mihomo']['binary'])
                message = '配置校验通过，尚未应用。'
            else:
                message = store.mutate(payload)
            self.send(200, {'message': message})
        except Conflict as exc:
            self.send(409, {'error': str(exc)})
        except (OSError, http.client.HTTPException, subprocess.TimeoutExpired) as exc:
            cause = getattr(exc, 'reason', exc)
            if isinstance(cause, ssl.SSLCertVerificationError):
                message = 'HTTPS 证书验证失败，请检查系统时间和订阅站点证书。'
            elif isinstance(cause, (TimeoutError, subprocess.TimeoutExpired)):
                message = '操作超时，请稍后重试。'
            elif isinstance(cause, PermissionError):
                message = '操作权限不足，请检查文件和网络访问权限。'
            else:
                message = '操作失败，请检查网络连接或本地文件后重试。'
            self.server.store.event('error', message)
            self.send(502, {'error': message})
        except import_rules.InvalidForwardDomain as exc:
            self.send(400, {'error': str(exc), 'can_skip_invalid_domains': True})
        except policy.Error as exc:
            self.send(400, {'error': str(exc)})
        except (ValueError, KeyError, TypeError, StopIteration, AttributeError, RecursionError):
            self.send(400, {'error': '配置或操作无效。请检查必填项、域名、出口、选项和引用；也可能需要先启动代理或重启以应用 DNS 修改。'})


def serve(path, port=17880):
    store = Store(path)
    with Server(('127.0.0.1', port), store) as server:
        print('管理页面：http://127.0.0.1:' + str(server.server_port), flush=True)
        run_server(server)


def run_server(server):
    store = server.store
    stop = threading.Event()
    thread = threading.Thread(target=collect, args=(store, stop), daemon=True)
    thread.start()
    connections = threading.Thread(target=collect_connections, args=(store, stop), daemon=True)
    connections.start()
    threading.Thread(target=store.traffic.run, args=(stop,), daemon=True).start()
    updater = threading.Thread(target=maintain, args=(store, stop), daemon=True)
    updater.start()
    threading.Thread(target=server.environment.watch, args=(stop,), daemon=True).start()
    threading.Thread(target=server.environment.expire, args=(stop,), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        try:
            with server.environment.lock:
                server.environment.suspend()
        except environment.ERRORS:
            pass
        store.probes.close()
        thread.join(timeout=5)
        connections.join(timeout=2)
        updater.join(timeout=1)
        store.events.flush()
