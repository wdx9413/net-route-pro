"""Desktop control operations stay off the UI thread and packet path."""
import json
from contextlib import ExitStack
import socket
from desktop.channel import authenticate
import os
from pathlib import Path
import plistlib
import secrets
import subprocess
import sys
import tempfile
import threading

from via_switch import portable
from desktop import service, session

HERE = Path(__file__).resolve().parent
LINUX_PRO = portable.is_linux() and (HERE/'default.json').is_file()
PRO = getattr(sys, 'frozen', False) or LINUX_PRO


def private_connection():
    with tempfile.TemporaryDirectory() as directory:
        key = Path(directory) / 'access'
        key.write_bytes(secrets.token_bytes(32))
        with socket.create_server(('127.0.0.1', 0)) as listener:
            args = [sys.executable, '-I', str(HERE/'private_worker.py'), str(listener.getsockname()[1]), str(key)]
            failed = threading.Event()

            def authorize():
                try:
                    if service.MAC:
                        env = dict(os.environ, SUDO_ASKPASS=str(HERE.parent/'scripts/macos-askpass'))
                        subprocess.run(['/usr/bin/sudo', '-A', *args], env=env, check=True)
                    else:
                        service.elevate(args)
                finally:
                    failed.set()

            threading.Thread(target=authorize, daemon=True).start()
            listener.settimeout(.5)
            while not failed.is_set():
                try:
                    return authenticate(listener.accept()[0], key.read_bytes(), True)
                except TimeoutError:
                    pass
            raise PermissionError


def login(enabled=None):
    if LINUX_PRO:
        from desktop import linux
        return linux.login(enabled)
    label = 'io.viaswitch.pro.login' if PRO else 'io.viaswitch.private.login'
    args = [sys.executable]
    if not PRO:
        args.extend([str(HERE.parent/'scripts/launch.py'), 'desktop'])
    if service.MAC:
        path = Path.home()/'Library/LaunchAgents'/(label + '.plist')
        if enabled:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(plistlib.dumps(dict(Label=label, ProgramArguments=args, RunAtLoad=True)))
        elif enabled is False:
            path.unlink(missing_ok=True)
        return path.is_file()
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Run') as key:
        if enabled:
            winreg.SetValueEx(key, label, 0, winreg.REG_SZ, subprocess.list2cmdline(args))
        try:
            if enabled is False:
                winreg.DeleteValue(key, label)
                return False
            return winreg.QueryValueEx(key, label)[0] == subprocess.list2cmdline(args)
        except FileNotFoundError:
            return False


class Control:
    def __init__(self, store):
        self.store = store
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.closing = False
        self.phase = 'idle'
        self.thread = None
        self.error = ''

    def connection(self):
        if LINUX_PRO:
            from desktop import linux
            return linux.connect(self.stop)
        return service.connect() if PRO else private_connection()

    def command(self, op):
        with self.lock:
            if self.closing:
                return {'phase': 'stopping', 'error': self.error, 'login': login()}
            if op in ('login', 'logout'):
                login(op == 'login')
            elif op == 'stop' and self.phase in ('starting', 'running'):
                self.phase = 'stopping'
                self.stop.set()
            elif op in ('start', 'recover') and self.phase == 'idle':
                self.phase = 'starting' if op == 'start' else 'recovering'
                self.error = ''
                self.stop.clear()
                self.thread = threading.Thread(target=self.run, args=(op,), daemon=True)
                self.thread.start()
            return dict(phase=self.phase, error=self.error, login=login())

    def run(self, op):
        try:
            if self.store.status()['running']:
                self.error = '已有其他进程管理代理，请先从原入口停止。'
                return
            settings = None
            if op == 'start':
                body, fingerprint = session.snapshot(self.store)
                profile = json.loads(body)['config']
                settings = profile['mihomo']
                if PRO and not any(s.get('target') for s in profile['subscriptions']):
                    self.error = '请先在外部订阅中导入节点，或填写地址并更新缓存。'
                    return
            else:
                body, fingerprint = b'{"recover":true}', None
            if self.stop.is_set():
                raise InterruptedError('已取消启动')
            with ExitStack() as observers, self.connection() as channel:
                if self.stop.is_set():
                    return
                channel.send_bytes(body)
                if settings is not None:
                    session.geodata.transfer(settings, self.store.state, channel, receiving=False)
                sent = False
                stamp = None
                context = self.store.state/'network.json'
                while True:
                    if self.stop.is_set() and not sent:
                        channel.send_bytes(b'stop')
                        sent = True
                    if self.phase == 'running' and context.stat().st_mtime_ns != stamp:
                        stamp = context.stat().st_mtime_ns
                        snapshot = json.loads(context.read_bytes())
                        channel.send_bytes(json.dumps({k:snapshot.get(k) for k in ('system','expires_at') if k in snapshot}).encode())
                    if not channel.poll(.5):
                        continue
                    message = channel.recv_bytes(session.MAX_REQUEST)
                    if message == b'done':
                        return
                    if message == b'failed':
                        raise RuntimeError
                    if message == b'paused':
                        self.error = '核心意外退出，已请求暂停主网卡。请停止代理以恢复网络。'
                        continue
                    if message == b'refresh':
                        if not sent:
                            try:
                                reply = dict(system=self.store.reconcile_system_network(), reply=True)
                            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                                reply = dict(reply=True, failed=True)
                            channel.send_bytes(json.dumps(reply).encode())
                    elif not sent:
                        observers.enter_context(session.record(self.store, body, fingerprint, message))
                        with self.lock:
                            if not self.stop.is_set():
                                self.phase = 'running'
        except InterruptedError:
            self.error = '' if self.stop.is_set() else '启动被中断，请重试。'
        except Exception:
            self.error = '操作未完成，请检查系统授权、网络服务、订阅和端口占用。'
        finally:
            with self.lock:
                self.phase = 'idle'

    def begin_close(self) -> None:
        # Serialize with command() so no late startup can clear the stop request.
        with self.lock:
            self.closing = True
            self.stop.set()

    def close(self):
        self.begin_close()
        if self.thread:
            self.thread.join(35)
            if self.thread.is_alive():
                self.store.event('error', '退出等待超时，请检查网络服务和 DNS 恢复状态。')
