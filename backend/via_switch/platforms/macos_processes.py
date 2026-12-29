"""Safe cleanup of detached Mihomo processes owned by one macOS runtime."""

import os
import shlex
import signal
import subprocess
import time
from pathlib import Path

from .. import macos_firewall


def stop_orphaned_core(runtime_dir, before_stop=None):
    """Stop only a detached Mihomo launched from this runtime directory."""
    runtime = Path(runtime_dir).resolve()
    active_config = runtime / 'active.json'
    core_roots = [
        (runtime.parent / 'cores').resolve(),
        macos_firewall.SYSTEM_CORE_DIR.resolve(),
    ]
    if not active_config.is_file() or not any(root.is_dir() for root in core_roots):
        return False

    try:
        listing = subprocess.run(['/bin/ps', '-axo', 'pid=,command='], capture_output=True,
                                text=True, timeout=10, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError('无法检查上次 via-switch-pro 核心进程；为避免误停其他代理，本次启动已取消') from exc

    owned_pids = []
    for row in listing.stdout.splitlines():
        parts = row.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        try:
            executable = _extract_executable(parts[1], runtime, active_config)
        except (IndexError, OSError, ValueError):
            continue
        if executable is None:
            continue
        if not any(_under_root(executable, root) for root in core_roots):
            continue
        if executable.name != 'via-switch-pro' and not executable.name.startswith('mihomo'):
            continue
        if any(char.isspace() for char in executable.name):
            continue
        owned_pids.append(int(parts[0]))

    if owned_pids and before_stop is not None:
        before_stop()
    elif owned_pids and not (runtime / 'dns-recovery.json').is_file():
        raise RuntimeError('发现上次 via-switch-pro 核心，但 DNS 恢复记录缺失；为避免停止后断网，本次不自动清理')

    for pid in owned_pids:
        try:
            os.kill(pid, signal.SIGINT)
        except ProcessLookupError:
            continue
        except OSError as exc:
            raise RuntimeError('发现上次 via-switch-pro 核心进程，但无法安全停止；请检查系统权限后重试') from exc
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            except OSError as exc:
                raise RuntimeError('无法确认上次 via-switch-pro 核心是否已停止；为避免重复接管网络，本次启动已取消') from exc
            time.sleep(0.1)
        else:
            raise RuntimeError('上次 via-switch-pro 核心未能在 5 秒内停止；请检查运行日志后重试')
    return bool(owned_pids)


def _extract_executable(command_text, runtime, active_config):
    for suffix in (f' -d {runtime} -f {active_config}', f' -f {active_config} -d {runtime}'):
        if command_text.endswith(suffix):
            candidate = command_text[:-len(suffix)]
            if candidate:
                return Path(candidate).resolve()
    argv = shlex.split(command_text)
    if _argument_value(argv, '-d') != str(runtime) or _argument_value(argv, '-f') != str(active_config):
        return None
    return Path(argv[0]).resolve()


def _under_root(path, root):
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _argument_value(argv, name):
    try:
        return argv[argv.index(name) + 1]
    except (ValueError, IndexError):
        return None
