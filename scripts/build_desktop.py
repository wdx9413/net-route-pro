"""Build a native Pro package only from an isolated, verified staging tree."""
import gzip
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from package_pro import ROOT, prepare, public_defaults, verify

sys.path[:0] = [str(ROOT), str(ROOT/'backend')]
from via_switch import core_manager

from desktop.launch import icon_image

WINDOWS = sys.platform == 'win32'
NAME = 'ViaSwitchPro'


def stage(base):
    prepare(base)
    dest = base/'desktop'
    dest.mkdir()
    for name in ('__init__.py','control.py','channel.py','session.py','launch.py','service.py','panel.css','panel.js'):
        shutil.copyfile(ROOT/'desktop'/name, dest/name)
    shutil.copyfile(ROOT/'desktop/entry.py', base/'entry.py')
    (dest/'default.json').write_bytes(public_defaults())
    core = core_manager.location(ROOT/'data')
    receipt = core.with_suffix('.receipt.json')
    if Path(core_manager.resolve('managed', ROOT/'data')) != core:
        raise ValueError('核心来源错误')
    shutil.copyfile(receipt, dest/'receipt.json')
    for name in ('LICENSE','NOTICE'):
        shutil.copyfile(ROOT/'data/cores'/name, dest/name)
    for path in base.rglob('*'):
        if path.is_file():
            verify(path.name, path.read_bytes())
    # Only the unprivileged UI uses these styles. Keep verifying and shipping them.
    ui_styles = {dest/'panel.css', base/'via_switch_frontend/style.css'}
    digest = hashlib.sha256()
    for path in sorted(base.rglob('*')):
        if path.is_file() and path not in ui_styles:
            digest.update(path.read_bytes())
    (dest/'build-id').write_text(digest.hexdigest())
    (dest/'core.gz').write_bytes(gzip.compress(core.read_bytes(), compresslevel=5, mtime=0))


def save_icon(path):
    with icon_image() as image:
        if path.suffix == '.ico':
            image.save(path, sizes=[(n, n) for n in (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)])
        else:
            image.save(path)


def build():
    output = ROOT/'dist'
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder).resolve()
        stage(base)
        icon = 'icon.ico' if WINDOWS else 'icon.icns'
        save_icon(base/icon)
        command = [sys.executable, '-I', '-m', 'PyInstaller', '--clean', '--onedir', '--windowed',
                   '--name', NAME, '--icon', icon, '--hidden-import', 'via_switch_frontend',
                   '--hidden-import', 'via_switch.assets', '--exclude-module', 'numpy', '--exclude-module', 'tkinter']
        for path in base.rglob('*'):
            if path.is_file() and path.suffix not in ('.py', '.ico', '.icns'):
                command.extend(['--add-data', str(path) + ':' + path.parent.relative_to(base).as_posix()])
        if WINDOWS:
            command += ['--hidden-import', 'pystray._win32', '--hidden-import', 'win32timezone']
        else:
            command += ['--hidden-import', 'pystray._darwin', '--osx-bundle-identifier', 'io.viaswitch.pro']
        env = {k:v for k,v in os.environ.items() if k not in ('PYTHONPATH','PYTHONHOME')}
        subprocess.run(command + ['entry.py'], cwd=base, check=True, env=env)
        bundle = base/'dist'/(NAME if WINDOWS else NAME+'.app')
        app = bundle/(NAME+'.exe' if WINDOWS else 'Contents/MacOS/'+NAME)
        if not WINDOWS:
            subprocess.run(['codesign', '--force', '--deep', '--sign', '-', str(bundle)], check=True)
            subprocess.run(['codesign', '--verify', '--deep', '--strict', str(bundle)], check=True)
        # Smoke-test as a user without a Python installation on PATH.
        smoke_env = {**env, 'PATH': str(app.parent)}
        smoke_env.pop('VIRTUAL_ENV', None)
        subprocess.run([str(app), '--smoke'], cwd=base, env=smoke_env, check=True, timeout=100)
        if WINDOWS:
            result = output/'ViaSwitchPro-Setup.exe'
            compiler = shutil.which('makensis') or r'C:\Program Files (x86)\NSIS\makensis.exe'
            subprocess.run([compiler, '/DSOURCE='+str(bundle), '/DOUTPUT='+str(result),
                            '/DAPP_ICON='+str(base/icon), str(ROOT/'desktop/setup.nsi')], check=True)
        else:
            result = output/('ViaSwitchPro-'+core_manager.target()+'.dmg')
            image = base/'image'
            image.mkdir()
            bundle.rename(image/bundle.name)
            (image/'Applications').symlink_to('/Applications')
            subprocess.run(['hdiutil', 'create', '-ov', '-volname', 'ViaSwitch Pro', '-srcfolder',
                            str(image), '-format', 'UDZO', str(result)], check=True)
            subprocess.run(['hdiutil','verify',str(result)], check=True)
        print(result.name, hashlib.sha256(result.read_bytes()).hexdigest())


if __name__ == '__main__':
    build()
