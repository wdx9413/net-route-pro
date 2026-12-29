"""Small host compatibility layer for the unprivileged control plane."""
import importlib
import os
import platform
import subprocess
import sys

# A windowed Windows host has no console for background tools to inherit.
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
LOCK_EX = 2
LOCK_NB = 4


def system():
    """Host OS name: 'Darwin', 'Linux' or 'Windows'.

    Platform judgement is centralized here so the TUN seam has one idiom; the
    scattered ``!= 'Darwin'`` checks used to silently bind Linux and Windows.
    """
    return platform.system()


def is_darwin():
    return system() == 'Darwin'


def is_windows():
    return system() == 'Windows'


def is_linux():
    return system() == 'Linux'


def uid():
    return getattr(os, 'geteuid', lambda: -1)()


def owned(path):
    """Hand a file created under sudo back to the invoking user.

    The unprivileged console and the sudo TUN share one data root; without this
    the next unprivileged write fails on a root-owned file.
    """
    if uid() == 0 and 'SUDO_UID' in os.environ:
        os.chown(path, int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID']))


def exclusive(path):
    """Open a new private file, refusing to overwrite or follow a symlink."""
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='utf-8')


def flock(stream, flags):
    # Uses the real interpreter platform, not system(): the lock API that exists
    # at runtime cannot be simulated by tests that fake the TUN host.
    if sys.platform != 'win32':
        importlib.import_module('fcntl').flock(stream, flags)
        return
    native = importlib.import_module('msvcrt')
    stream.seek(0)
    # Python's Windows locking API locks byte ranges, including beyond EOF.
    native.locking(stream.fileno(), native.LK_NBLCK if flags & LOCK_NB else native.LK_LOCK, 1)
