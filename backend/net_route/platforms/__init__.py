"""Host-specific network adapters behind one selection seam."""

from . import macos, windows
from .. import portable
from ..policy import Error


def current():
    """Return the adapter for the running host; adapters share the same interface."""
    if portable.is_darwin():
        return macos
    if portable.is_windows():
        return windows
    raise Error('不支持此系统的 TUN；支持 macOS、Windows 和 Linux')
