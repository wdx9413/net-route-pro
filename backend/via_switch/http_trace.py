"""Bounded HTTP probes against the current network; never change TUN or DNS."""
import argparse
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import time
from urllib.parse import urlsplit

from . import paths, portable
from .diagnostics import StartupLog, clean
from .mihomo_client import MihomoClient

TIMES = ('namelookup', 'connect', 'appconnect', 'pretransfer', 'starttransfer', 'total')
WRITE_OUT = json.dumps({**{f'time_{name}': f'%{{time_{name}}}' for name in TIMES},
                       **{name: f'%{{{name}}}' for name in
                          ('http_code', 'local_port', 'remote_ip', 'http_version', 'size_download')}})


def reuse_delay(port):
    """A fresh curl process with exactly two sequential requests to one origin."""
    url = 'https://www.gstatic.com/generate_204'
    command = ['curl', '-q', '--silent', '--head', '--noproxy', '', '--proxy', f'http://127.0.0.1:{port}',
               '--max-time', '5', '--write-out', '%{http_code} %{num_connects} %{local_port} %{time_total}\n',
               '--output', os.devnull, url, '--output', os.devnull, url]
    output = subprocess.run(command, capture_output=True, text=True, timeout=12, check=False,
                            creationflags=portable.NO_WINDOW)
    first, second = [line.split() for line in output.stdout.splitlines()]
    def elapsed(row):
        status, _, local, total = row
        ms = float(total) * 1000
        if status != '204' or int(local) <= 0 or not math.isfinite(ms) or ms < 0:
            raise ValueError('探测响应无效')
        return round(ms, 1)
    cold, warm = elapsed(first), elapsed(second)
    reused = second[1] == '0' and first[2] == second[2]
    return dict(first=cold, reused=warm if reused else None)


def result_fields(output, code, https):
    """curl timings are cumulative milestones, not individual phase durations."""
    try:
        raw = json.loads(output)
        times = {name: float(raw['time_' + name]) for name in TIMES}
        if not all(math.isfinite(v) and v >= 0 for v in times.values()):
            raise ValueError('invalid timings')
        status, port = int(raw['http_code']), int(raw['local_port'])
        size = int(float(raw['size_download']))
    except (ValueError, KeyError, TypeError, OverflowError):
        return dict(phase='unknown', curl_code=code, timings_ms={}, local_port=0)
    dns, tcp, tls, ready, first, total = (times[k] for k in TIMES)
    if code == 0:
        phase = 'http_error' if status >= 400 else 'complete'
    elif code in (5, 6) or not dns and not tcp:
        phase = 'dns'
    elif code == 7 or not tcp:
        phase = 'tcp'
    elif https and not tls:
        phase = 'tls'
    elif not first:
        phase = 'waiting_response'
    else:
        phase = 'body'
    # Missing milestones stay null: zero does not mean a failed phase was fast.
    delta = lambda end, start: round(max(0, end - start) * 1000, 2) if end else None
    return dict(phase=phase, curl_code=code, http_status=status, local_port=port,
                remote_ip=str(raw.get('remote_ip', '')), http_version=str(raw.get('http_version', '')),
                download_bytes=size,
                milestones_ms={k: round(v * 1000, 2) for k, v in times.items()},
                timings_ms=dict(dns=round(dns * 1000, 2), tcp=delta(tcp, dns),
                                tls=delta(tls, tcp), response_wait=delta(first, ready),
                                response_wait_lower_bound=delta(total, ready) if phase == 'waiting_response' else None,
                                body=delta(total, first) if first else None, total=round(total * 1000, 2)))


def probe(url, mode, mixed_port, timeout, snapshot, head=False):
    host = urlsplit(url).hostname
    proxy = ['--noproxy', '*'] if mode == 'tun' else [
        '--noproxy', '', '--proxy', f'http://127.0.0.1:{mixed_port}']
    command = ['curl', '-q', '--silent', '--show-error', '--globoff', *proxy,
               *(['--head'] if head else []),
               '--connect-timeout', str(min(5, timeout)), '--max-time', str(timeout),
               '--output', os.devnull, '--write-out', WRITE_OUT, '--url', url]
    started = time.monotonic()
    observations, capture_error = {}, ''
    previous = None
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               creationflags=portable.NO_WINDOW)
    try:
        while True:
            try:
                payload = snapshot()
                # Shared snapshots must not refresh the observed time on each curl poll.
                connections = () if payload is previous else payload.get('connections', [])
                previous = payload
                for connection in connections:
                    meta = connection.get('metadata') or {}
                    if (meta.get('host', '').lower() == host and meta.get('network') == 'tcp'
                            and (str(connection['id']) in observations or len(observations) < 128)):
                        observations[str(connection['id'])] = {
                            'id': str(connection['id']), 'source_port': str(meta.get('sourcePort', '')),
                            'observed_after_ms': round((time.monotonic() - started) * 1000, 2),
                            'rule': clean(connection.get('rule', '')),
                            'rule_payload': clean(connection.get('rulePayload', '')),
                            'chains': [clean(n) for n in connection.get('chains', [])],
                            'upload': connection.get('upload', 0), 'download': connection.get('download', 0)}
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                capture_error = type(exc).__name__
            try:
                output, _ = process.communicate(timeout=.25)
                break
            except subprocess.TimeoutExpired:
                if time.monotonic() - started > timeout + 2:
                    process.kill()
                    process.communicate()
                    return dict(phase='probe_timeout', curl_code=None, local_port=0,
                                connection_capture='unavailable', connections=[], capture_error=capture_error)
    except BaseException:
        process.kill()
        process.wait()
        raise
    row = result_fields(output, process.returncode, urlsplit(url).scheme == 'https')
    matches = [c for c in observations.values() if row['local_port'] and
               c['source_port'] == str(row['local_port'])]
    row.update(connections=matches, connection_capture='matched' if matches else
               ('unavailable' if capture_error else 'not_observed'), capture_error=capture_error)
    return row


def probe_config(state, path):
    # Keep probes attached to the ports of the running core even while
    # the saved configuration is pending a restart.
    snapshot = state / 'network.json'
    return json.loads((snapshot if snapshot.is_file() else path).read_text(encoding='utf-8'))


def main(argv=None):
    parser = argparse.ArgumentParser(prog='via-switch trace-http', description='对当前网络做分阶段 HTTP 探测，不修改代理或 DNS')
    parser.add_argument('--config', default=paths.default_config())
    parser.add_argument('--url', default='https://www.google.com/')
    parser.add_argument('--mode', choices=('tun', 'mixed', 'both'), default='both')
    parser.add_argument('--count', type=int, choices=range(1, 61), default=3, metavar='1..60')
    parser.add_argument('--timeout', type=int, choices=range(1, 61), default=12, metavar='1..60秒')
    parser.add_argument('--interval', type=int, choices=range(0, 61), default=2, metavar='0..60秒')
    args = parser.parse_args(argv)
    try:
        target = urlsplit(args.url)
        if target.scheme not in ('http', 'https') or not target.hostname or target.username or target.password:
            raise ValueError('仅支持不含用户名密码的 HTTP/HTTPS 地址')
        port = target.port or (443 if target.scheme == 'https' else 80)
        if not shutil.which('curl'):
            raise ValueError('请先安装 curl（macOS / Windows 通常自带，Linux 可用系统包管理器安装）')
        root = Path(args.config).expanduser().resolve().parent
        state = root / 'state'
        config = probe_config(state, Path(args.config).expanduser())
        log = StartupLog(state / 'http-trace.log')
        client = MihomoClient()

        def snapshot():
            secret = (state / 'controller.secret').read_text(encoding='utf-8')
            with client.request(config['mihomo']['controller_port'], secret, '/connections', timeout=.3) as response:
                return json.load(response)

        print('诊断日志：' + str(log.path), flush=True)
        print('保持当前代理运行；TUN 与 mixed 对比使用独立请求，不代表浏览器/QUIC 性能。', flush=True)
        log.write('trace_start', host=target.hostname, port=port, scheme=target.scheme,
                  mode=args.mode, count=args.count, timeout=args.timeout)
        modes = ('tun', 'mixed') if args.mode == 'both' else (args.mode,)
        failures = 0
        for attempt in range(1, args.count + 1):
            for mode in modes:
                row = probe(args.url, mode, config['mihomo']['mixed_port'], args.timeout, snapshot)
                log.write('http_probe', host=target.hostname, port=port, mode=mode, attempt=attempt, **row)
                failures += row['phase'] != 'complete'
                print(f"{attempt}/{args.count} {mode}: {row['phase']} "
                      f"HTTP={row.get('http_status', 0)} 总耗时={row.get('timings_ms', {}).get('total', '?')}ms "
                      f"出口采样={row['connection_capture']}", flush=True)
            if attempt < args.count:
                time.sleep(args.interval)
        log.write('trace_complete', failed_probes=failures)
        return int(bool(failures))
    except KeyboardInterrupt:
        print('诊断已取消，原代理保持运行。')
        return 130
    except (OSError, ValueError, KeyError) as exc:
        print('诊断失败：' + clean(exc))
        return 1
