"""Bounded, redacted startup diagnostics without changing runtime decisions."""
import json
import os
import re
import subprocess
import sys
import traceback
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path

from . import portable

_current = ContextVar('startup_diagnostics', default=None)
MAX_BYTES = 1_000_000


def clean(message):
    text = re.sub(r'(?i)[a-z][a-z0-9+.-]*://\S+', '[地址已隐藏]', str(message))
    text = re.sub(r'(?i)\bBearer\s+\S+', 'Bearer [已隐藏]', text)
    return re.sub(r'''(?i)(token|password|secret|authorization|uuid)(["']?\s*[:=]\s*|\s+)("[^"]*"|'[^']*'|[^\s,;]+)''',
                  r'\1\2[已隐藏]', text)[:4000]


def exception_info(exc):
    # Subprocess exception strings include the whole command and may expose
    # PowerShell scripts or credentials. Tracebacks contain locations only.
    if isinstance(exc, subprocess.TimeoutExpired):
        message = f'子进程超过 {exc.timeout} 秒未完成'
    elif isinstance(exc, subprocess.CalledProcessError):
        message = f'子进程退出码 {exc.returncode}'
    else:
        message = clean(exc)
    return {'type': type(exc).__name__, 'message': message,
            'errno': getattr(exc, 'errno', None), 'winerror': getattr(exc, 'winerror', None),
            'frames': [{'file': Path(frame.filename).name, 'line': frame.lineno, 'function': frame.name}
                       for frame in traceback.extract_tb(exc.__traceback__)]}


class StartupLog:
    def __init__(self, path, context=None):
        self.path = Path(path)
        self.run_id = uuid.uuid4().hex
        self.warned = False
        self.context = dict(context or {})

    def write(self, event, **fields):
        row = {'time': datetime.now(timezone.utc).isoformat(), 'run_id': self.run_id,
               'event': event, **self.context, **fields}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            portable.owned(self.path.parent)
            if self.path.exists() and self.path.stat().st_size >= MAX_BYTES:
                self.path.replace(self.path.with_suffix('.log.1'))
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, 'a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, ensure_ascii=False) + '\n')
            portable.owned(self.path)
        except OSError:
            if not self.warned:
                print('启动日志写入失败，请保留终端报错。', file=sys.stderr, flush=True)
                self.warned = True


def record(event, **fields):
    log = _current.get()
    if log is not None:
        log.write(event, **fields)


def current_run_id():
    log = _current.get()
    return log.run_id if log is not None else None


def runtime_context(state):
    """Only identifiers cross from runtime state into diagnostic metadata."""
    try:
        row = json.loads((Path(state)/'network.json').read_text(encoding='utf-8'))
        return {key: str(row[key])[:100] for key in ('runtime_id', 'proxy_run_id') if row.get(key)}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return {}


@contextmanager
def span(log, name, **fields):
    started = time.monotonic()
    log.write(name + '_started', **fields)
    try:
        yield
    except Exception as exc:
        log.write(name + '_failed', duration_ms=round((time.monotonic()-started)*1000,2),
                  error=exception_info(exc), **fields)
        raise
    else:
        log.write(name + '_completed', duration_ms=round((time.monotonic()-started)*1000,2), **fields)


def failure(stage, exc):
    detail = exception_info(exc)
    record('failure', stage=stage, error=detail)
    print(f"失败阶段：{stage}；{detail['type']}：{detail['message']}", file=sys.stderr, flush=True)


def step(name, operation, *args, **kwargs):
    if _current.get() is None:
        return operation(*args, **kwargs)
    record('stage', stage=name)
    try:
        return operation(*args, **kwargs)
    except Exception as exc:
        failure(name, exc)
        raise


@contextmanager
def session(path):
    log = StartupLog(path)
    token = _current.set(log)
    try:
        print('启动日志：' + str(log.path), flush=True)
        record('start')
        yield
    except Exception as exc:
        failure('启动或运行终止', exc)
        raise
    else:
        record('stopped')
    finally:
        _current.reset(token)
