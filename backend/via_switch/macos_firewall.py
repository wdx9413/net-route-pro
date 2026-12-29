"""Register via-switch-pro with the macOS Application Firewall using a stable name."""

import filecmp
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import portable

FIREWALL = '/usr/libexec/ApplicationFirewall/socketfilterfw'
OPEN = '/usr/bin/open'
OSASCRIPT = '/usr/bin/osascript'
SETTINGS_BUNDLE_ID = 'com.apple.systempreferences'
SETTINGS_URL = 'x-apple.systempreferences:com.apple.Network-Settings.extension'
ACTIVATE_SETTINGS = f'tell application id "{SETTINGS_BUNDLE_ID}" to activate'
CORE_NAME = 'via-switch-pro'
SYSTEM_CORE_DIR = Path('/Library/Application Support/via-switch-pro')


class FirewallError(ValueError):
    pass


def core_destination(runtime_dir):
    """Place the firewall-registered core outside TCC-protected user folders when root."""
    if portable.is_darwin() and portable.uid() == 0:
        return SYSTEM_CORE_DIR / CORE_NAME, True
    return Path(runtime_dir).resolve().parent / 'cores' / CORE_NAME, False


def stage_core(source, runtime_dir):
    """Copy the verified core to a stable executable the firewall can address."""
    source = Path(source)
    if not source.is_file():
        raise FirewallError(f'via-switch-pro 核心不存在：{source}')
    destination, system_wide = core_destination(runtime_dir)
    if destination.parent.is_symlink():
        raise FirewallError(f'拒绝使用指向其他位置的 via-switch-pro 核心目录：{destination.parent}')
    if destination.is_symlink():
        raise FirewallError(f'拒绝使用指向其他位置的 via-switch-pro 核心：{destination}')
    if destination.exists() and not destination.is_file():
        raise FirewallError(f'via-switch-pro 核心路径不是普通文件：{destination}')
    mode = 0o755 if system_wide else 0o700
    if destination.is_file() and filecmp.cmp(source, destination, shallow=False):
        if system_wide:
            destination.parent.chmod(0o755)
            destination.chmod(0o755)
        return destination, False

    destination.parent.mkdir(mode=mode, parents=True, exist_ok=True)
    if system_wide:
        destination.parent.chmod(0o755)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        candidate = Path(temporary) / CORE_NAME
        shutil.copyfile(source, candidate)
        candidate.chmod(mode)
        if not system_wide:
            portable.owned(candidate)
        os.replace(candidate, destination)
    if not system_wide:
        portable.owned(destination)
    return destination, True


def _run(*args):
    try:
        result = subprocess.run(
            [FIREWALL, *args],
            capture_output=True,
            text=True,
            encoding='utf-8',
            timeout=15,
            env={**os.environ, 'LC_ALL': 'C'},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise FirewallError(f'无法执行 macOS 防火墙命令：{exc}') from exc
    output = (result.stdout + result.stderr).strip()
    if result.returncode or 'AuthorizationCreate() failed' in output:
        raise FirewallError(f'无法修改 macOS 防火墙：{output or "系统命令执行失败"}')
    return output


def application_state(binary):
    output = _run('--getappblocked', str(binary)).lower()
    if 'is permitted' in output:
        return 'allowed'
    if 'is blocked' in output:
        return 'blocked'
    if 'not part of the firewall' in output:
        return 'absent'
    raise FirewallError('无法识别 macOS 防火墙返回结果')


def allow(binary, refresh=False):
    """Allow incoming connections and return (firewall_enabled, rule_changed)."""
    state = _run('--getglobalstate').lower()
    if 'disabled' in state:
        return False, False
    current = application_state(binary)
    if refresh and current != 'absent':
        _run('--remove', str(binary))
        current = 'absent'
    if current == 'allowed':
        return True, False
    if current == 'absent':
        _run('--add', str(binary))
    _run('--unblockapp', str(binary))
    if application_state(binary) != 'allowed':
        raise FirewallError('via-switch-pro 的防火墙放行规则未生效')
    return True, True


def open_settings():
    """Open and focus Network settings in the logged-in desktop session."""
    commands = [
        [OPEN, '-b', SETTINGS_BUNDLE_ID, SETTINGS_URL],
        [OSASCRIPT, '-e', ACTIVATE_SETTINGS],
    ]
    user = os.environ.get('SUDO_USER')
    if portable.uid() == 0 and user and user != 'root':
        commands = [['/usr/bin/sudo', '-u', user, *command] for command in commands]
    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return False
        if result.returncode:
            return False
    return True
