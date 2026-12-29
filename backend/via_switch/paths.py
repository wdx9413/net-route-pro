"""Source/package resources and the one mutable data root.

A legacy checkout stays authoritative until an explicit, offline migration.
"""
import os
from contextlib import contextmanager
from . import portable
from pathlib import Path
from importlib.resources import files


def source_root():
    root = Path(__file__).resolve().parents[2]
    return root if (root / 'pyproject.toml').is_file() and (root / 'frontend').is_dir() else None


@contextmanager
def data_lock(root):
    with (root / '.data-migration.lock').open('a') as lock:
        portable.owned(lock.name)
        portable.flock(lock, portable.LOCK_EX)
        yield


def default_config():
    explicit = os.environ.get('VIA_SWITCH_HOME')
    if explicit:
        return str(Path(explicit).expanduser() / 'config.json')
    root = source_root()
    if root:
        # Never split live writers between old and new configuration files.
        with data_lock(root):
            if (root / '.data-migration.json').exists():
                raise ValueError('数据迁移未完成，请执行 ./via-switch migrate-data 恢复迁移')
            return str((root if (root / 'config.json').exists() else root / 'data') / 'config.json')
    return str(Path.home() / '.via-switch' / 'config.json')


def static_file(name):
    root = source_root()
    resource = root / 'frontend' if root else files('via_switch_frontend')
    return resource.joinpath(name).read_bytes()
