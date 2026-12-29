"""Bundle dependency copyright and license texts, without build machine paths."""
from pathlib import Path
import subprocess

def go(*args):
    return subprocess.check_output(['go', *args], text=True).strip()

print('ViaSwitch Pro | GPL-3.0\nhttps://github.com/wdx9413/via-switch-pro\n')
goroot = Path(go('env','GOROOT'))
print('Go runtime', next((p/'LICENSE').read_text() for p in (goroot, goroot.parent) if (p/'LICENSE').exists()))
modules = go('list','-mod=readonly','-tags','with_gvisor,cmfa','-deps','-f',
             '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Version}} {{.Module.Dir}}{{end}}{{end}}','./android')
for item in sorted(set(modules.splitlines()) - {''}):
    name, version, folder = item.split(' ', 2)
    root = Path(folder)
    texts = sorted(p for p in root.iterdir() if p.is_file() and
                   p.name.lower().startswith(('license', 'licence', 'copying', 'notice')))
    if not texts:
        texts = sorted(root.glob('*/LICENSE'))
    if not texts:
        raise ValueError('Missing license for '+name)
    print('\n', name, version)
    for path in texts:
        print(path.read_text(encoding='utf-8', errors='replace'))
