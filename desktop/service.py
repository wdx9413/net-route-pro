"""System service installation and lifecycle. No UI or HTTP server runs elevated."""
import socket
from desktop import channel as wire
import multiprocessing.connection as ipc
import os
from pathlib import Path
import plistlib
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time

from via_switch import native_runtime, portable
from desktop.session import run_session

NAME = 'ViaSwitchPro'
LABEL = 'io.viaswitch.pro.network'
PLIST = Path('/Library/LaunchDaemons') / (LABEL + '.plist')
MAC = sys.platform == 'darwin'
BASE = (Path('/Library/Application Support/ViaSwitchProService') if MAC else
        Path(sys.executable).parent / 'NetworkService')
KEY = BASE / 'client' / 'access'
STAMP = BASE / 'installed'
BUILD = Path(__file__).with_name('build-id')
ADDRESS = ('127.0.0.1', 17997)


def user_id():
    if MAC:
        return str(os.getuid())
    import win32security
    import win32api
    import win32con
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    return win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, 1)[0])


def elevate(args):
    if MAC:
        command = shlex.join(args)
        subprocess.run(['/usr/bin/osascript', '-e', 'on run argv', '-e',
                        'do shell script (item 1 of argv) with administrator privileges',
                        '-e', 'end run', command], check=True)
    else:
        quote = native_runtime.ps_quote
        script = ("$ErrorActionPreference='Stop'; $p=Start-Process -Verb RunAs -Wait -PassThru -FilePath "
                  + quote(args[0]) + ' -ArgumentList ' + quote(subprocess.list2cmdline(args[1:]))
                  + '; exit $p.ExitCode')
        subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                       check=True, creationflags=portable.NO_WINDOW)


def install(owner):
    if not native_runtime.admin() or not getattr(sys, 'frozen', False):
        raise PermissionError
    if MAC:
        import pwd
        uid = int(owner)
        if uid < 501 or not pwd.getpwuid(uid):
            raise PermissionError
        source = Path(sys.executable).parents[2]
        if source.parent != Path('/Applications'):
            raise ValueError('请先安装到应用程序目录')
    else:
        import win32security
        win32security.ConvertStringSidToSid(owner)
        if BASE.parent != Path(os.environ['ProgramFiles']) / NAME:
            raise PermissionError
    BASE.mkdir(mode=0o755, exist_ok=True)
    if BASE.is_symlink() or (MAC and (BASE.stat().st_uid or BASE.stat().st_mode & 0o022)):
        raise PermissionError
    if MAC:
        subprocess.run(['/bin/launchctl', 'bootout', 'system/' + LABEL], capture_output=True)
        if (BASE/'workspace/runtime/dns-recovery.json').exists():
            raise RuntimeError('需要先恢复网络')
        target = BASE / source.name
        if target.exists():
            shutil.rmtree(target)
        subprocess.run(['/usr/bin/ditto', '--noacl', '--noextattr', str(source), str(target)], check=True)
        subprocess.run(['/usr/sbin/chown', '-Rh', 'root:wheel', str(target)], check=True)
        subprocess.run(['/bin/chmod', '-R', 'go-w', str(target)], check=True)
        program = target / Path(sys.executable).relative_to(source)
        PLIST.write_bytes(plistlib.dumps(dict(Label=LABEL, ProgramArguments=[str(program), '--daemon'],
                                            KeepAlive=True, ExitTimeOut=45)))
        PLIST.chmod(0o644)
    else:
        import win32serviceutil
        import pywintypes
        try:
            win32serviceutil.InstallService(None, NAME, 'ViaSwitch Pro Network', exeName=sys.executable,
                                            exeArgs='--service', startType=2)
        except pywintypes.error as exc:
            if exc.winerror != 1073:
                raise
            if win32serviceutil.QueryServiceStatus(NAME)[1] != 1:
                win32serviceutil.StopService(NAME)
                win32serviceutil.WaitForServiceStatus(NAME, 1, 45)
    KEY.parent.mkdir(mode=0o755, exist_ok=True)
    if not MAC:
        subprocess.run(['icacls', str(KEY.parent), '/inheritance:r', '/grant:r',
                        '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*' + owner + ':(OI)(CI)RX'],
                       check=True, creationflags=portable.NO_WINDOW)
    KEY.unlink(missing_ok=True)
    with portable.exclusive(KEY) as output:
        output.write(secrets.token_hex(32))
    if MAC:
        os.chown(KEY, uid, -1)
        subprocess.run(['/bin/launchctl', 'bootstrap', 'system', str(PLIST)], check=True)
    else:
        subprocess.run(['icacls', str(KEY), '/inheritance:r', '/grant:r', '*S-1-5-18:F',
                        '*S-1-5-32-544:F', '*' + owner + ':R'], check=True, creationflags=portable.NO_WINDOW)
        win32serviceutil.StartService(NAME)
    STAMP.write_bytes(BUILD.read_bytes())


def connect():
    if not KEY.is_file() or not STAMP.exists() or STAMP.read_bytes() != BUILD.read_bytes():
        elevate([sys.executable, '--install', user_id()])
    key = KEY.read_bytes()
    for _ in range(50):
        try:
            return wire.connect(ADDRESS, key)
        except ConnectionRefusedError:
            time.sleep(.2)
    raise ConnectionError('网络服务未启动')


def serve_one(channel, root, binary, stopping):
    with channel:
        try:
            try:
                run_session(channel, root, binary, stopping)
            except KeyboardInterrupt:
                pass
            channel.send_bytes(b'done')
        except Exception as exc:
            import traceback
            frame = traceback.extract_tb(exc.__traceback__)[-1]
            # Keep service diagnostics independent of payloads and filesystem paths.
            (root / 'last-error.txt').write_text(
                f'{type(exc).__name__} {Path(frame.filename).name}:{frame.lineno}', encoding='utf-8')
            try:
                channel.send_bytes(b'failed')
            except OSError:
                pass


def daemon(binary):
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    root = BASE / 'workspace'
    root.mkdir(mode=0o700, exist_ok=True)
    if not MAC:
        subprocess.run(['icacls', str(root), '/inheritance:r', '/grant:r',
                        '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F'], check=True, creationflags=portable.NO_WINDOW)
        def watch():
            import win32event
            event = win32event.OpenEvent(0x100000, False, sys.argv[2])
            win32event.WaitForSingleObject(event, win32event.INFINITE)
            stop.set()
        threading.Thread(target=watch, daemon=True).start()
    key = KEY.read_bytes()
    with socket.create_server(ADDRESS) as listener:
        listener.settimeout(1)
        while not stop.is_set():
            try:
                channel = wire.authenticate(listener.accept()[0], key, True)
            except (OSError, EOFError, ValueError, ipc.AuthenticationError):
                continue
            serve_one(channel, root, binary, stop)


def windows_service():
    import servicemanager
    import win32service
    import win32serviceutil

    class NetworkService(win32serviceutil.ServiceFramework):
        _svc_name_ = NAME

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=45000)
            self.stop.set()

        def SvcDoRun(self):
            import win32event
            name = 'ViaSwitchProStop' + secrets.token_hex(12)
            event = win32event.CreateEvent(None, True, False, name)
            self.stop = threading.Event()
            with subprocess.Popen([sys.executable, '--daemon', name]) as proc:
                while not self.stop.wait(.5) and proc.poll() is None:
                    pass
                win32event.SetEvent(event)
                proc.wait()

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(NetworkService)
    servicemanager.StartServiceCtrlDispatcher()
