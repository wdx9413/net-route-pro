"""Portable installation commands and explicit config-directory selection."""
import json
from pathlib import Path
from importlib.resources import files

from . import core_manager
from . import portable
from .paths import default_config


def run(args):
    path = Path(args.config).expanduser().resolve()
    if args.command == 'init':
        c = json.loads(files('via_switch.assets').joinpath('default.json').read_text(encoding='utf-8'))
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with portable.exclusive(path) as f:
            json.dump(c, f, ensure_ascii=False, indent=2)
        print('配置已创建：' + str(path) + '；核心已随完整包提供，在 web 页面配置订阅后即可启动。')
        return 0
    # Download and validate before migrating the config. No OS network changes.
    binary = core_manager.install(path.parent, args.archive)
    if path.exists():
        from .application import Store
        store = Store(path)
        with store.transaction():
            c = store.config()
            c['mihomo']['binary'] = 'managed'
            store.save(c)
    print('独立核心已安装：' + binary)
    return 0
