"""Install pinned official Mihomo assets; never depend on a desktop client."""
import gzip
import hashlib
import http.client
import io
import json
import os
import platform
import subprocess
import tempfile
import urllib.request
import zipfile
from importlib.resources import files
from pathlib import Path

from . import subscriptions as imports
from . import policy, paths, portable
LIMIT = 100 * 1024 * 1024
MANIFEST = json.loads(files('via_switch.assets').joinpath('cores.json').read_text(encoding='utf-8'))


def target():
    system = portable.system().lower()
    arch = {'x86_64': 'amd64', 'amd64': 'amd64', 'arm64': 'arm64', 'aarch64': 'arm64'}.get(platform.machine().lower())
    key = system + '-' + str(arch)
    if key not in MANIFEST['assets']:
        raise policy.Error('核心安装支持 macOS/Linux/Windows 的 x86_64 和 ARM64')
    return key


def location(root):
    key = target()
    return Path(root) / 'cores' / MANIFEST['version'] / key / ('mihomo.exe' if key.startswith('windows-') else 'mihomo')


def bundled_location():
    """Read an installed bundle, or the source checkout's tracked core assets."""
    try:
        root = Path(files('via_switch_cores'))
    except ModuleNotFoundError:
        source = paths.source_root()
        if source is None:
            return None
        root = source / 'data' / 'cores'
    key = target()
    return root / MANIFEST['version'] / key / ('mihomo.exe' if key.startswith('windows-') else 'mihomo')


def resolve(binary, root):
    if binary != 'managed':
        return binary
    path = location(root)
    receipt = path.with_suffix('.receipt.json')
    # Explicitly installed local cores remain authoritative; partial/corrupt ones
    # fail visibly instead of silently selecting another executable.
    if not path.exists() and not receipt.exists():
        bundled = bundled_location()
        if bundled is not None:
            path = bundled
            receipt = path.with_suffix('.receipt.json')
    if not path.is_file() or not receipt.is_file():
        raise policy.Error('内置核心缺失，请重新安装完整 via-switch 包或克隆完整源码')
    expected = json.loads(receipt.read_text(encoding='utf-8'))
    if expected.get('archive_sha256') != MANIFEST['assets'][target()]['sha256'] or hashlib.sha256(path.read_bytes()).hexdigest() != expected.get('binary_sha256'):
        raise policy.Error('核心文件校验失败，请恢复已校验的内置核心或重新安装完整包')
    return str(path.resolve())


def install(root, archive=None):
    key = target()
    asset = MANIFEST['assets'][key]
    if archive:
        with Path(archive).open('rb') as stream:
            body = stream.read(LIMIT + 1)
    else:
        url = 'https://github.com/MetaCubeX/mihomo/releases/download/' + MANIFEST['version'] + '/' + asset['name']
        try:
            with urllib.request.build_opener(imports.HTTPSRedirect()).open(url, timeout=60) as response:
                body = response.read(LIMIT + 1)
        except http.client.HTTPException as exc:
            raise OSError('核心下载中断或格式无效：' + type(exc).__name__) from exc
    if len(body) > LIMIT or hashlib.sha256(body).hexdigest() != asset['sha256']:
        raise policy.Error('核心压缩包 SHA256 不匹配，旧核心未替换；离线文件必须来自固定版本官方发布')
    if asset['name'].endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(body)) as archive_file:
            names = archive_file.namelist()
            if len(names) != 1 or '/' in names[0] or '\\' in names[0] or not names[0].endswith('.exe'):
                raise policy.Error('核心压缩包内容不符合预期')
            with archive_file.open(names[0]) as stream:
                binary = stream.read(LIMIT + 1)
    else:
        with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
            binary = stream.read(LIMIT + 1)
    if not binary or len(binary) > LIMIT:
        raise policy.Error('解压后的核心大小异常')
    path = location(root)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Check executable before replacing anything. Windows locks running executables;
    # replacement then fails visibly and keeps the previous file.
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        candidate = Path(directory) / path.name
        candidate.write_bytes(binary)
        candidate.chmod(0o700)
        tested = subprocess.run([str(candidate), '-v'], capture_output=True, timeout=15)
        if tested.returncode or ('Mihomo Meta ' + MANIFEST['version'] + ' ').encode() not in tested.stdout:
            raise policy.Error('新核心不能在本机运行或版本不符，旧核心未替换')
        os.replace(candidate, path)
    imports.atomic_write(path.with_suffix('.receipt.json'), json.dumps({
        'version': MANIFEST['version'], 'target': key,
        'archive_sha256': asset['sha256'], 'binary_sha256': hashlib.sha256(binary).hexdigest(),
    }).encode())
    return str(path.resolve())
