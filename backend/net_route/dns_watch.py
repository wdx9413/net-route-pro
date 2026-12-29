"""Bounded probes and verified recovery within the foreground core only."""
import argparse
import http.client
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import threading
import time
import shutil
from urllib.parse import urlsplit

from . import diagnostics, portable, quality
from . import http_trace, outage_capture, platforms
from .mihomo_client import MihomoClient

HOSTS = ('www.baidu.com', 'mp.weixin.qq.com', 'www.google.com')
INTERVAL = 15
HTTP_HOSTS = ('www.baidu.com', 'mp.weixin.qq.com', 'www.google.com')


def _name(packet, offset):
    labels, visited, end = [], set(), None
    while True:
        if offset >= len(packet) or offset in visited or len(visited) > 128:
            raise ValueError('Invalid DNS name')
        visited.add(offset)
        length = packet[offset]
        if length & 0xc0 == 0xc0:
            if offset+1 >= len(packet):
                raise ValueError('Invalid DNS pointer')
            if end is None:
                end = offset+2
            offset = ((length & 0x3f) << 8) | packet[offset+1]
            continue
        if length & 0xc0 or offset+1+length > len(packet):
            raise ValueError('Invalid DNS label')
        offset += 1
        if not length:
            return '.'.join(labels), end if end is not None else offset
        labels.append(packet[offset:offset+length].decode('ascii'))
        offset += length


def answer_records(packet, count):
    _, offset = _name(packet, 12)
    offset += 4  # Question type and class.
    rows = []
    for _ in range(count):
        name, offset = _name(packet, offset)
        kind, klass, ttl, size = struct.unpack('!HHIH', packet[offset:offset+10])
        offset += 10
        end = offset+size
        if end > len(packet):
            raise ValueError('Invalid DNS record length')
        value = None
        if klass == 1 and kind in (1, 28):
            value = socket.inet_ntop(socket.AF_INET if kind == 1 else socket.AF_INET6, packet[offset:end])
        elif klass == 1 and kind == 5:
            value, name_end = _name(packet, offset)
            if name_end != end:
                raise ValueError('Invalid CNAME length')
        if value is not None and len(rows) < 32:
            rows.append(dict(name=name, type={1:'A',28:'AAAA',5:'CNAME'}[kind], value=value, ttl=ttl))
        offset = end
    return rows


def upstreams(values):
    """Keep resolver identity and route, without URL credentials or parameters."""
    result = []
    for value in ([values] if isinstance(values, str) else values):
        address, _, route = value.partition('#')
        if '://' in address:
            try:
                parsed = urlsplit(address)
                result.append(dict(scheme=parsed.scheme, host=parsed.hostname,
                                   port=parsed.port, via=diagnostics.clean(route.split('&')[0])))
            except ValueError:
                result.append({'invalid_upstream': True})
        else:
            result.append(diagnostics.clean(value))
    return result


def _read(sock, length):
    result = b''
    while len(result) < length:
        chunk = sock.recv(length - len(result))
        if not chunk:
            raise OSError('DNS stream closed')
        result += chunk
    return result


def query(host, server='127.0.0.1', tcp=False, timeout=1.5, record_type='A', interface=None):
    started = time.monotonic()
    ident = secrets.randbelow(65536)
    question = b''.join(bytes([len(part)]) + part.encode('ascii') for part in host.split('.')) + b'\0' + struct.pack('!HH',28 if record_type == 'AAAA' else 1,1)
    packet = struct.pack('!HHHHHH', ident, 0x100, 1, 0, 0, 0) + question
    try:
        family = socket.AF_INET6 if ':' in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
            if interface is not None:
                platforms.current().bind_probe_socket(sock, interface)
            sock.settimeout(timeout)
            sock.connect((server, 53))
            if tcp:
                sock.sendall(struct.pack('!H', len(packet)) + packet)
                length = struct.unpack('!H', _read(sock, 2))[0]
                reply = _read(sock, length)
            else:
                sock.send(packet)
                reply = sock.recv(65535)
        rid, flags, qd, answers, _, _ = struct.unpack('!HHHHHH', reply[:12])
        if rid != ident or not flags & 0x8000 or qd != 1:
            raise ValueError('Invalid DNS reply')
        rcode = flags & 15
        status = 'truncated' if flags & 0x200 else {0:'NOERROR', 2:'SERVFAIL', 3:'NXDOMAIN', 5:'REFUSED'}.get(rcode, 'RCODE_' + str(rcode))
        records = [] if flags & 0x200 else answer_records(reply, answers)
        return dict(status=status, rcode=rcode, answers=answers, records=records,
                    elapsed_ms=round((time.monotonic() - started)*1000, 2))
    except (OSError, ValueError, struct.error) as exc:
        return dict(status='timeout' if isinstance(exc, TimeoutError) else 'query_error',
                    error_type=type(exc).__name__, elapsed_ms=round((time.monotonic()-started)*1000, 2))


class Observer:
    def __init__(self, path, runtime, compiled, core_pid, config_path=None):
        self.log = diagnostics.StartupLog(path, context=diagnostics.runtime_context(Path(path).parent))
        self.state = Path(path).parent
        self.config_path = Path(config_path) if config_path else self.state.parent/'config.json'
        self.samples_log = diagnostics.StartupLog(self.state/'dns-samples.log', context=self.log.context)
        self.http_log = diagnostics.StartupLog(self.state/'connectivity-watch.log', context=self.log.context)
        self.outage_log = diagnostics.StartupLog(self.state/'outage-evidence.log', context=self.log.context)
        self.runtime = Path(runtime)
        self.compiled = compiled
        self.core_pid = core_pid
        self.failed_since = None
        self.last_record = 0
        self.last_heartbeat = 0
        self.http_failed = False
        self.last_http_heartbeat = time.monotonic() - 300
        self.curl_missing = False
        self.core_log_available = None
        self.last_control = None
        self.baseline_evidence_id = None
        self._capture_lock = threading.Lock()
        self._last_failure = {}
        self.metrics = diagnostics.StartupLog(self.state/'performance.log', context=self.log.context)
        self.round = 0
        self.selector = quality.Selector()
        self.next_check = 0
        self.stop = threading.Event()
        self.dns_errors = 0
        self.retry_after = 0
        self.tun_errors = 0

    def _core_snapshot(self, config=None):
        if self.compiled.get('secret') and self.compiled.get('external-controller'):
            with self._request('/connections', timeout=.3) as response:
                return json.load(response)
        loaded = config if config is not None else http_trace.probe_config(self.state, self.config_path)
        secret = (self.state/'controller.secret').read_text(encoding='utf-8')
        with MihomoClient().request(loaded['mihomo']['controller_port'], secret, '/connections', timeout=.3) as response:
            return json.load(response)

    def core_errors(self):
        try:
            with (self.runtime/'mihomo.log').open('rb') as stream:
                stream.seek(max(0, stream.seek(0, 2)-32768))
                tail = stream.read(32768).decode('utf-8',errors='replace')
            self.core_log_available = True
            return [diagnostics.clean(line) for line in tail.splitlines()
                    if any(k in line.lower() for k in ('dns','nxdomain','level=error','level=warning'))][-20:]
        except OSError:
            self.core_log_available = False
            return []

    def _request(self, *args, **kwargs):
        if self.stop.is_set():
            raise OSError('运行实例已停止')
        port = int(self.compiled['external-controller'].rsplit(':', 1)[1])
        return MihomoClient().request(port, self.compiled['secret'], *args, **kwargs)

    def recover(self, now, reason):
        # Sidecars and diagnosis sessions never operate another controller.
        with self._capture_lock:
            if now < self.retry_after or not self.compiled.get('secret'):
                return
            self.retry_after = now + 300
        try:
            with self._request('/cache/dns/flush', method='POST', timeout=2):
                pass
            self.metrics.write('dns_flush_requested', reason=reason)
        except quality.ERRORS as exc:
            self.metrics.write('dns_flush_failed', error_type=type(exc).__name__)

    def sample(self):
        now = time.monotonic()
        samples = [dict(host=h, record_type=t, transport='udp', **query(h, record_type=t))
                   for h in HOSTS for t in ('A','AAAA')]
        for sample in samples:
            sample['synthetic'] = any(r['type'] == 'A' and r['value'].startswith('198.18.')
                                      for r in sample.get('records', []))
        self.samples_log.write('dns_sample', core_pid=self.core_pid, samples=samples)
        failed = [r for r in samples if r['status'] != 'NOERROR' or
                  r['record_type'] == 'A' and r.get('answers', 1) == 0]
        outages = {r['host'] for r in failed if r['record_type'] == 'A'
                   and r['status'] in ('timeout', 'SERVFAIL', 'query_error')}
        self.dns_errors = self.dns_errors + 1 if len(outages) >= 2 else 0
        if self.dns_errors >= 3:
            self.recover(now, 'resolver_failure')
        if failed:
            if self.failed_since is not None and now-self.last_record < 60:
                return
            if self.failed_since is None:
                self.failed_since = now
            self.last_record = now
            samples += [dict(host=r['host'], record_type=r['record_type'], transport='tcp',
                            **query(r['host'], tcp=True, record_type=r['record_type'])) for r in failed]
            # The foreground process holds the actual effective configuration;
            # sidecars read only its persisted, sanitized DNS subset on failure.
            dns = self.compiled.get('dns', {})
            state = self.state
            try:
                dns = json.loads((state/'last-applied.json').read_text(encoding='utf-8'))['dns']
            except (OSError, ValueError, KeyError):
                pass
            policies = {}
            for host in HOSTS:
                matches = [(k,v) for k,v in dns.get('nameserver-policy',{}).items()
                           if host == k or k.startswith('+.') and (host == k[2:] or host.endswith('.'+k[2:]))]
                value = max(matches, key=lambda row:len(row[0]))[1] if matches else dns.get('nameserver',[])
                policies[host] = upstreams(value)
            errors = self.core_errors()
            evidence_id = self.capture_outage('dns_failure', self._core_snapshot)
            self.log.write('dns_failure', core_pid=self.core_pid, samples=samples,
                           evidence_id=evidence_id,
                           dns_policy=policies, core_error_tail=errors, core_log_available=self.core_log_available,
                           resolver_defaults={key:upstreams(dns.get(key,[])) for key in
                                              ('nameserver','proxy-server-nameserver','default-nameserver')},
                           scope='controlled_A_queries_to_local_core; not_browser_requests')
        elif self.failed_since is not None:
            evidence_id = self.capture_outage('dns_recovered', self._core_snapshot)
            self.log.write('dns_recovered', core_pid=self.core_pid, samples=samples,
                           evidence_id=evidence_id,
                           observed_failure_seconds=round(now-self.failed_since,2))
            self.failed_since = None
        elif now-self.last_heartbeat >= 300:
            self.log.write('dns_healthy', core_pid=self.core_pid, samples=samples,
                           scope='local_resolver_only', synthetic=sum(r['synthetic'] for r in samples))
            self.last_heartbeat = now

    def sample_http(self):
        try:
            self._sample_http()
        finally:
            # Node checks use the controller and do not require curl.
            self._check_groups(time.monotonic())

    def _check_groups(self, now):
        if self.compiled.get('secret') and now >= self.next_check:
            self.next_check = now + 120
            active = self.state / 'last-applied.json'
            if not active.is_file() or self.stop.is_set():
                return
            pools = json.loads(active.read_text(encoding='utf-8')).get('proxy-groups', [])
            for group in pools:
                if group['name'].startswith('SUB::managed-'):
                    try:
                        self.selector.select(group['name'], self._request, self.metrics, group['proxies'])
                    except quality.ERRORS as exc:
                        self.metrics.write('node_check_failed', error_type=type(exc).__name__)

    def _sample_http(self):
        if not shutil.which('curl'):
            if not self.curl_missing:
                self.http_log.write('http_watch_unavailable', reason='curl_missing')
                self.curl_missing = True
            return
        self.curl_missing = False
        config = None if self.compiled.get('mixed-port') else http_trace.probe_config(self.state, self.config_path)
        mixed_port = self.compiled.get('mixed-port') or config['mihomo']['mixed_port']
        lock = threading.Lock()
        cached = None
        expires = 0
        unavailable = False

        def snapshot():
            nonlocal cached, expires, unavailable
            with lock:
                if unavailable:
                    raise OSError('本轮控制器快照不可用')
                if cached is None or time.monotonic() >= expires:
                    try:
                        cached = self._core_snapshot(config)
                    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as exc:
                        unavailable = True
                        raise OSError('控制器快照读取失败') from exc
                    expires = time.monotonic() + 1
                return cached

        def probe(job):
            host, mode = job
            return http_trace.probe('https://'+host+'/', mode, mixed_port, 5, snapshot, head=True)

        self.round += 1
        jobs = [(h, 'tun') for h in HTTP_HOSTS]
        # Rotate one simultaneous control, irrespective of whether TUN is slow.
        if self.http_failed:
            jobs.extend((host, 'mixed') for host in HTTP_HOSTS)
        elif self.round % 5 == 0:
            jobs.append((HTTP_HOSTS[self.round % len(HTTP_HOSTS)], 'mixed'))
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            measured = dict(zip(jobs, pool.map(probe, jobs)))
        rows, dns_at_failure, failed = [], [], False
        evidence_id = None
        for host in HTTP_HOSTS:
            row = measured[host, 'tun']
            if row.get('phase') == 'tcp' and any(c.get('download', 0) for c in row.get('connections', [])):
                row['phase'] = 'timeout_after_core_download'
            abnormal = (row.get('curl_code') != 0 or row.get('http_status',0) >= 500 or
                        row.get('timings_ms',{}).get('total',0) >= 3000)
            failed |= abnormal
            rows.append(dict(host=host, mode='tun', **row))
            if abnormal:
                dns_at_failure += [dict(host=host, record_type=t, **query(host, record_type=t)) for t in ('A','AAAA')]
            paired = (host, 'mixed') in measured
            if abnormal or paired:
                other = measured[host, 'mixed'] if paired else probe((host, 'mixed'))
                rows.append(dict(host=host, mode='mixed', paired=paired, **other))
        self.metrics.write('http_sample', samples=[
            {k: r.get(k) for k in ('host','mode','paired','phase','curl_code','http_status','timings_ms')}
            for r in rows])
        recovered_by_proxy = any(r['mode'] == 'mixed' and r.get('paired')
                                 and r.get('curl_code') == 0 and r.get('http_status', 0) < 500
                                 and measured[r['host'], 'tun'].get('curl_code') == 28 for r in rows)
        self.tun_errors = self.tun_errors + 1 if recovered_by_proxy else 0
        if self.tun_errors >= 2:
            self.recover(time.monotonic(), 'tun_timeout')
        if failed:
            evidence_id = self.capture_outage('http_failure', snapshot)
        now = time.monotonic()
        if failed or self.http_failed or now-self.last_http_heartbeat >= 300:
            event = 'http_failure' if failed else ('http_recovered' if self.http_failed else 'http_healthy')
            if not failed and (self.http_failed or self.last_control is None or now-self.last_control >= 300):
                evidence_id = self.capture_outage(event, snapshot)
            self.http_log.write(event, core_pid=self.core_pid, method='HEAD', samples=rows,
                                evidence_id=evidence_id,
                                dns_at_failure=dns_at_failure,
                                core_error_tail=self.core_errors() if failed else [],
                                core_log_available=self.core_log_available)
            self.last_http_heartbeat = now
        self.http_failed = failed

    def capture_outage(self, reason, snapshot):
        if reason.endswith('_failure'):
            previous = self._last_failure.get(reason)
            if previous and time.monotonic() - previous[0] < 60:
                return previous[1]
        else:
            self._last_failure.pop(reason.split('_')[0] + '_failure', None)
        evidence_id = secrets.token_hex(8)
        evidence = outage_capture.capture(self.state, self.core_pid, snapshot, query)
        with self._capture_lock:
            self.outage_log.write('outage_evidence', evidence_id=evidence_id, reason=reason,
                                  baseline_evidence_id=self.baseline_evidence_id,
                                  core_pid=self.core_pid, **evidence)
            if reason.endswith('_failure'):
                self._last_failure[reason] = (time.monotonic(), evidence_id)
            elif (not self.http_failed or reason == 'http_recovered') and (self.failed_since is None or reason == 'dns_recovered'):
                self.baseline_evidence_id = evidence_id
            self.last_control = time.monotonic()
        return evidence_id

    def run(self, stop, parent_pid=None, sampler=None, interval=INTERVAL, log=None):
        sample = sampler or self.sample
        log = log or self.log
        prefix = 'http' if sampler else 'dns'
        failures = 0
        while not stop.wait(min(interval, 15) if sampler and self.http_failed else interval):
            if parent_pid is not None:
                try:
                    os.kill(parent_pid, 0)
                except ProcessLookupError:
                    break
                except PermissionError:
                    pass
            try:
                sample()
            except Exception as exc:
                failures += 1
                if failures == 1 or failures % 20 == 0:
                    log.write(prefix+'_observer_error', error_type=type(exc).__name__, consecutive_failures=failures)
            else:
                if failures:
                    log.write(prefix+'_observer_recovered', consecutive_failures=failures)
                    failures = 0


@contextmanager
def observe(config, compiled, runtime, core_pid):
    """Report desktop readiness without starting active diagnostics."""
    if config.get('_desktop_ready'):
        config['_desktop_ready'](core_pid)
    yield


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--parent-pid', type=int, required=True)
    parser.add_argument('--core-pid', type=int, default=0)
    parser.add_argument('--http-only', action='store_true', help='只附加 HTTP/物理网卡取证，复用前台现有 DNS 观察器')
    args = parser.parse_args(argv)
    # A temporary sidecar attaches to an already-running POSIX foreground proxy;
    # native Windows starts its own lifecycle thread instead.
    if portable.is_windows():
        raise ValueError('Windows 请通过代理生命周期启动观察器')
    state = Path(args.config).resolve().parent/'state'
    observer = Observer(state/'dns-watch.log', state.parent/'runtime', {}, args.core_pid, config_path=args.config)
    observer.log.write('dns_watch_attached', foreground_pid=args.parent_pid,
                       initial_core_pid=args.core_pid, interval_seconds=INTERVAL, hosts=HOSTS,
                       http_only=args.http_only)
    stop = threading.Event()
    if args.http_only:
        observer.sample_http()
        observer.run(stop, args.parent_pid, sampler=observer.sample_http, interval=60, log=observer.http_log)
        return
    http_thread = threading.Thread(target=observer.run, args=(stop,),
        kwargs=dict(sampler=observer.sample_http, interval=60, log=observer.http_log), daemon=True)
    http_thread.start()
    try:
        observer.sample()
        observer.run(stop, args.parent_pid)
    finally:
        stop.set()
        http_thread.join(timeout=.2)


if __name__ == '__main__':
    main()
