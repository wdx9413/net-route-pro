"""Aggregate only numeric observations. Never expose connection or resolver details."""
import json
import math
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import diagnostics, http_trace


def probe_once(state: Path) -> dict[str, int]:
    """One HEAD per fixed host. No retry, node switch, or connection log capture."""
    from .dns_watch import HTTP_HOSTS

    def sample(host: str) -> dict:
        row = http_trace.probe(f'https://{host}/', 'tun', 0, 5, dict, head=True)
        return {'host': host, 'mode': 'tun', 'curl_code': row.get('curl_code'),
                'http_status': row.get('http_status'), 'timings_ms': row['timings_ms']}

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(sample, HTTP_HOSTS))
    diagnostics.StartupLog(state/'performance.log').write('http_sample', samples=results, source='manual')
    failures = sum(r['curl_code'] != 0 or (r['http_status'] or 0) >= 500 for r in results)
    return {'tested': len(results), 'failed': failures}


class Traffic:
    """Single producer and single consumer. Never queue connection details."""
    def __init__(self, log):
        self.log = log
        self.pending = deque(maxlen=1)
        self.previous = None

    def offer(self, runtime_id, payload, count, now):
        self.pending.append((runtime_id, now, time.time(), count, payload.get('memory'),
                             payload.get('downloadTotal'), payload.get('uploadTotal')))

    def run(self, stop):
        while not stop.wait(10):
            self.flush()

    def flush(self):
        if not self.pending:
            return
        run, now, sampled, count, memory, down, up = self.pending.pop()
        previous = self.previous
        self.previous = (run, now, down, up)

        def rate(value, index):
            if previous and run == previous[0] and 0 < now - previous[1] <= 30:
                old = previous[index]
                if type(value) is int and type(old) is int and value >= old:
                    return round((value - old) / (now - previous[1]), 1)

        self.log.write('traffic_sample', sampled_at=sampled, connections=count,
                       memory=memory if type(memory) is int else None,
                       download_bytes_per_second=rate(down, 2), upload_bytes_per_second=rate(up, 3))


def percentile(values, probability):
    if values:
        return round(sorted(values)[math.ceil(len(values) * probability) - 1], 1)


def records(path):
    try:
        with path.open('rb') as stream:
            for line in deque(stream, maxlen=600):
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    yield row
    except FileNotFoundError:
        return


def report(state):
    from .dns_watch import HTTP_HOSTS
    groups = defaultdict(list)
    recent = [r for r in records(state / 'performance.log') if r.get('event') == 'http_sample']
    legacy = not recent
    if legacy:
        recent = list(records(state / 'connectivity-watch.log'))
    for row in recent:
        for sample in row.get('samples', []):
            host = sample.get('host')
            if host not in HTTP_HOSTS:
                continue
            mode = 'TUN' if sample['mode'] == 'tun' else '同步 HTTP' if sample.get('paired') else '异常后重试'
            timing = sample.get('timings_ms', {})
            failed = sample.get('curl_code') != 0 or (sample.get('http_status') or 0) >= 500
            groups[host + ' · ' + mode].append((timing.get('total'), failed, timing.get('tls')))
    for row in records(state / 'dns-samples.log'):
        for sample in row.get('samples', []):
            if sample.get('record_type') != 'A':
                continue
            fake = any(r.get('value', '').startswith('198.18.') for r in sample.get('records', []))
            key = '本地 DNS · 虚拟地址' if fake else '本地 DNS · 普通查询'
            groups[key].append((sample.get('elapsed_ms'), sample.get('status') != 'NOERROR' or not sample.get('answers'), None))
    for row in records(state / 'outage-evidence.log'):
        for sample in row.get('upstream_dns', []):
            groups['物理网卡 DNS 对照'].append((sample.get('elapsed_ms'), sample.get('status') != 'NOERROR' or not sample.get('answers'), None))
    skipped = 0
    for row in records(state / 'network-events.log'):
        skipped += row.get('event') == 'core_reload_skipped'
        for stage, name in [('config_compile', '编译'), ('config_apply', '应用'), ('core_reload', '重载')]:
            if row.get('event') in (stage + '_completed', stage + '_failed'):
                groups['配置 · ' + name].append((row['duration_ms'], row['event'].endswith('_failed'), None))
    rows = []
    for name, samples in groups.items():
        totals = [t for t, failed, _ in samples if t is not None and not failed]
        tls = [t for _, failed, t in samples if t is not None and not failed]
        rows.append(dict(name=name, count=len(samples), failures=sum(f for _, f, _ in samples),
                         p50=percentile(totals, .5), p95=percentile(totals, .95),
                         p99=percentile(totals, .99), tls=percentile(tls, .95)))
    traffic = None
    for entry in records(state / 'traffic.log'):
        if entry.get('event') == 'traffic_sample' and type(entry.get('sampled_at')) in (int, float):
            traffic = {key: entry[key] for key in ('sampled_at', 'connections', 'memory',
                       'download_bytes_per_second', 'upload_bytes_per_second')
                       if type(entry.get(key)) in (int, float)}
    return dict(rows=rows, traffic=traffic, skipped=skipped, legacy=legacy, last=recent[-1]['time'] if recent else None)
