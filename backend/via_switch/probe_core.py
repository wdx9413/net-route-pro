"""Short-lived, loopback-only Mihomo for subscription measurements."""
import http.client
import json
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from functools import partial
from pathlib import Path

from . import compiler, core_manager, policy, portable, subscriptions
from .mihomo_client import MihomoClient

# Only these public hosts are permitted on the isolated test listener.
SERVICES = {
    "Claude": ("claude.ai", "claude.com", "api.anthropic.com", "platform.claude.com", "assets-proxy.anthropic.com"),
    "ChatGPT": ("chatgpt.com", "auth.openai.com", "api.openai.com", "cdn.oaistatic.com", "files.oaiusercontent.com", "ws.chatgpt.com"),
    "Google": ("www.google.com", "accounts.google.com", "gemini.google.com", "generativelanguage.googleapis.com"),
}
# Shared authentication providers and optional features do not define the main service route.
CLAUDE_EXTRA = {
    "hcaptcha.com": "人机验证",
    "challenges.cloudflare.com": "网页验证",
    "sso.claude.com": "企业登录",
    "downloads.claude.ai": "安装和更新",
    "mcp-proxy.anthropic.com": "连接器",
    "bridge.claudeusercontent.com": "浏览器扩展",
    "status.claude.com": "官方服务状态",
}
SITES = frozenset(host for hosts in SERVICES.values() for host in hosts).union(CLAUDE_EXTRA)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def start(stack, root, source_id, data, servers, interface="", *, echo=None):
    # Ignore obsolete routing selections. Keep dialer references, but never
    # schedule health checks or load the provider's rules, listeners or DNS.
    nodes, groups = policy.namespaced(
        {'id':source_id, 'target':data['proxies'][0]['name'], 'selections':{}}, data)
    binary = core_manager.resolve('managed', root)
    folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    secret = secrets.token_urlsafe()
    # Resolve node hosts internally. System DNS can return TUN fake IPs.
    upstreams = [compiler.upstream(server, 'DIRECT') for server in servers]
    config = {
        'external-controller': f'127.0.0.1:{port}', 'secret': secret,
        'unified-delay': False, 'interface-name': interface,
        'allow-lan': False, 'tun': {'enable': False}, 'tcp-concurrent': True,
        'dns': {'enable': True, 'listen': '', 'enhanced-mode': 'redir-host',
                'nameserver': upstreams, 'proxy-server-nameserver': upstreams},
        'proxies': nodes, 'proxy-groups': [subscriptions.passive_group(g) for g in groups],
        'rules': ['MATCH,REJECT'], 'log-level': 'silent',
    }
    if echo is not None:
        # A separate short-lived listener for a single independent node.
        # No subscription rules, arbitrary destinations or unauthenticated use.
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            echo['port'] = sock.getsockname()[1]
        hosts = set(echo.get('hosts', ()))
        if not hosts <= SITES | {'api.ipquery.io', 'api.abuseipdb.com', 'stream.wikimedia.org'}:
            raise policy.Error('未知检测站点')
        echo['password'] = secrets.token_urlsafe()
        config.update({'port': echo['port'], 'bind-address': '127.0.0.1',
                       'authentication': ['probe:' + echo['password']],
                       'rules': ['DOMAIN,' + host + ',' + nodes[0]['name']
                                 for host in sorted(hosts | {'ipwho.is', 'www.cloudflare.com'})] + ['MATCH,REJECT']})
    path = folder / 'config.json'
    with portable.exclusive(path) as stream:
        json.dump(config, stream, ensure_ascii=False)
    process = subprocess.Popen([binary, '-d', str(folder), '-f', str(path)],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, creationflags=portable.NO_WINDOW)
    stack.callback(stop, process)
    request = partial(MihomoClient().request, port, secret)
    deadline = time.monotonic() + 5
    while process.poll() is None and time.monotonic() < deadline:
        try:
            with request('/version', timeout=0.4) as response:
                if json.load(response).get('version'):
                    path.unlink()
                    return request
        except (OSError, http.client.HTTPException):
            time.sleep(0.05)
    raise policy.Error('测速核心启动失败，请检查订阅节点格式和内置核心')


class ProbePool:
    """Only overlapping requests for the same cache snapshot share a process."""

    def __init__(self, root):
        self.root = root
        self.lock = threading.Lock()
        self.active = {}
        self.closed = False

    @contextmanager
    def session(self, source_id, digest, data, servers, interface=""):
        key = source_id, digest, tuple(servers), interface
        with self.lock:
            if self.closed:
                raise policy.Error('测速服务已关闭')
            if key not in self.active:
                if len(self.active) >= 2:
                    raise policy.Error('正在测试其他订阅，请稍后重试')
                with ExitStack() as stack:
                    request = start(stack, self.root, source_id, data, servers, interface)
                    self.active[key] = (request, stack.pop_all(), 0)
            request, resources, users = self.active[key]
            self.active[key] = (request, resources, users + 1)
        try:
            yield request
        finally:
            with self.lock:
                if key in self.active:
                    _, _, users = self.active[key]
                    if users == 1:
                        del self.active[key]
                        resources.close()
                    else:
                        self.active[key] = (request, resources, users - 1)

    def close(self):
        with self.lock:
            self.closed = True
            active, self.active = self.active, {}
        # Attempt every cleanup even if an earlier temporary file is locked.
        with ExitStack() as cleanup:
            for _, resources, _ in active.values():
                cleanup.callback(resources.close)
