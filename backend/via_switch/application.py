"""Local control plane. Secrets and privileged TUN operations stay server-side."""
import copy
from . import access
from . import portable as fcntl
from . import portable
from . import core_manager
import hashlib
import http.client
import ipaddress
import json
import os as os
import re
import secrets
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.error
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

from . import subscriptions as imports
from . import network_runtime
from . import policy
from .event_store import EventStore
from .mihomo_client import MihomoClient
from .probe_core import ProbePool
from .diagnostics import clean
from . import diagnostics, geodata, performance
class Conflict(ValueError):
    pass


HTTP_IO_ERRORS = (OSError, http.client.HTTPException)
MAINTAIN_ERRORS = (*HTTP_IO_ERRORS, ValueError, StopIteration, subprocess.TimeoutExpired)


class Plan(NamedTuple):
    """A compiled policy: the effective config plus its Mihomo form."""
    config: dict
    result: dict
    interface: str
    servers: list


class Prepared(NamedTuple):
    """Everything the running core must remember, captured in one pass."""
    plan: Plan
    context: dict
    fingerprint: str


def private_write(path, data):
    imports.atomic_write(path, data)


def _forget_removed_exit(c, exit_id):
    if 'removed_exits' in c:
        c['removed_exits'] = [eid for eid in c['removed_exits'] if eid != exit_id]


def _general_domain_rule(rule):
    return (rule['kind'] == 'domain' and rule['enabled'] and portable.system() in rule['platforms']
            and rule['domain_match'] in ('exact', 'suffix') and rule['domains']
            and not any(rule.get(k) for k in ('scene', 'interface_when', 'expires_at', 'ports',
                                             'processes', 'transport', 'use_set')))


def _change_domain_rule(rules, payload):
    raw = payload.get('host')
    host = policy.compiler.domain(raw) if isinstance(raw, str) else ''
    if not host or re.fullmatch(r'[0-9.]+', host):
        raise policy.Error('请选择有效域名')
    shared = {r.get('use_set') for r in rules}
    eligible = [r for r in rules if _general_domain_rule(r)]

    def matches(rule):
        return any(host == d or (rule['domain_match'] == 'suffix' and host.endswith('.' + d))
                   for d in rule['domains'])

    current = next(filter(matches, eligible), None)
    target = next((r for r in eligible if r['id'] == payload.get('rule_id')), None)
    if not target or target is current or target['target'] in access.BLOCK or target['id'] in shared:
        raise policy.Error('请选择其他可用的通用域名规则')
    if current:
        if current['target'] in access.BLOCK or current['id'] in shared:
            raise policy.Error('阻断或共享规则请到规则列表调整')
        # An inherited suffix stays in place. Only move an explicit entry.
        if host in current['domains']:
            if not set(current['platforms']).issubset(target['platforms']):
                raise policy.Error('新规则不覆盖原规则的全部平台，请到规则列表调整')
            current['domains'].remove(host)
            if not any(current.get(k) for k in access.ADDRESSES):
                if payload.get('remove_empty') != current['id']:
                    raise policy.Error('请先确认移除空规则')
                rules.remove(current)
    for rule in rules[:rules.index(target)]:
        if not rule['enabled'] or portable.system() not in rule['platforms']:
            continue
        addresses = access.source({'rules': rules}, rule)
        keyword = addresses['domain_match'] == 'keyword'
        if (any(d in host for d in addresses['domains']) if keyword else matches(addresses)):
            raise policy.Error(f"「{rule['name']}」会先匹配这个域名，请选更靠前的规则或创建精确规则")
    if not matches(target):
        target['domains'].append(host)


class Store:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.root = self.path.parent
        self.state = self.root / 'state'
        self.state.mkdir(mode=0o700, exist_ok=True)
        portable.owned(self.state)
        self.lock = threading.RLock()
        self.last_view = time.monotonic()
        self.events = EventStore(self.state / 'events.sqlite3')
        self.traffic = performance.Traffic(diagnostics.StartupLog(self.state / 'traffic.log'))
        self.mihomo = MihomoClient()
        self.probes = ProbePool(self.root)
        with self.transaction():
            key = self.state / 'controller.secret'
            if not key.exists():
                private_write(key, secrets.token_urlsafe(32).encode())
            self.secret = key.read_text(encoding='utf-8')
            c = policy.load(self.path)
            self.events.history(c.get("history_days", -1))
            if json.loads(self.path.read_text(encoding='utf-8')) != c:
                private_write(self.path, json.dumps(c, ensure_ascii=False, indent=2).encode())

    @contextmanager
    def transaction(self):
        with self.lock, (self.state / 'config.lock').open('a') as f:
            portable.owned(f.name)
            fcntl.flock(f, fcntl.LOCK_EX)
            yield

    def config(self):
        # A validated snapshot is reusable until either configuration or one
        # of its referenced caches changes. Return copies to mutation callers.
        def stamp(path):
            try:
                s = path.stat()
                return (s.st_mtime_ns, s.st_ctime_ns, s.st_size, s.st_ino)
            except FileNotFoundError:
                return None
        with self.lock:
            cached = getattr(self, '_config_cache', None)
            sources = cached[1] if cached else []
            for _ in range(4):
                key = (stamp(self.path), tuple(stamp(p) for p in sources))
                if cached is not None and cached[0] == key:
                    return copy.deepcopy(cached[2])
                c = policy.load(self.path)
                new_sources = [policy.cache_path(self.root, s['cache'])
                               for s in c['subscriptions']]
                after = (stamp(self.path), tuple(stamp(p) for p in sources))
                if key == after and sources == new_sources:
                    self._config_cache = (key, sources, c)
                    return copy.deepcopy(c)
                sources, cached = new_sources, None
            raise Conflict('配置或缓存正在变化，请重试')

    def revision(self):
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    def event(self, kind, message, host='', buffered=False):
        self.events.append_event(kind, clean(message), host, time.time(), buffered=buffered)

    def logs(self, query='', page=1, view='events', order='recent'):
        if view in ('fallback', 'fallback-all'):
            exact, suffix = {}, {}
            for index, rule in enumerate(self.config()['rules']):
                if _general_domain_rule(rule):
                    table = exact if rule['domain_match'] == 'exact' else suffix
                    for domain in rule['domains']:
                        table.setdefault(domain, (index, rule['target'], rule['name']))

            def assigned(host):
                # Preserve rule order even if a later rule has a more specific name.
                labels = host.split('.')
                matches = [exact.get(host), *(suffix.get('.'.join(labels[i:])) for i in range(len(labels)))]
                return min(filter(None, matches), default=(None, None, None))[1:]

            result = self.events.fallbacks(query, page, assigned, view == 'fallback-all')
            result.update(sampling=self.connection_health(), disabled=self.events.retention == 0)
            return result
        if view == 'blocked':
            return self.events.events(query, page, blocked=True)
        if view == 'connections':
            result = self.events.connections(query, page, order)
            result.update(sampling=self.connection_health())
            return result
        return self.events.events(query, page)

    def sample_connections(self):
        """Read one active-connection snapshot and persist its observed lifetime."""
        with self.request('/connections', timeout=4) as response:
            payload = json.load(response)
        sampled = time.monotonic()
        rows = payload.get('connections') or []
        if self.events.retention == 0:
            rows_to_store = []
        else:
            rows_to_store = rows
        normalized = []
        for row in rows_to_store:
            try:
                start = row['start']
                from datetime import datetime
                started = datetime.fromisoformat(start.replace('Z', '+00:00')).timestamp()
                normalized.append({**row, 'start_at': started,
                                   'metadata': row.get('metadata') if isinstance(row.get('metadata'), dict) else {}})
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
        runtime_file = self.state / 'network.json'
        try:
            runtime_id = str(json.loads(runtime_file.read_text(encoding='utf-8')).get('runtime_id') or '')
        except (OSError, ValueError):
            runtime_id = ''
        if not runtime_id:
            runtime_id = str(int(runtime_file.stat().st_mtime_ns)) if runtime_file.exists() else 'unknown'
        self.traffic.offer(runtime_id, payload, len(rows), sampled)
        if self.events.retention:
            self.events.sample(runtime_id, normalized, time.time())
        return len(normalized)

    def connection_health(self):
        state = self.state / 'connection-sampling.json'
        try:
            result = json.loads(state.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            result = {'available': False, 'last_sample': None, 'error': ''}
        if result.get('available') and result.get('last_sample') and time.time() - result['last_sample'] > 5:
            result['available'] = False
        return result

    def set_connection_health(self, available, error=''):
        old = self.connection_health()
        result = {'available': bool(available), 'last_sample': time.time() if available else old.get('last_sample'),
                  'error': '' if available else clean(error)[:200]}
        private_write(self.state / 'connection-sampling.json', json.dumps(result).encode())

    def request(self, route, data=None, method=None, timeout=4):
        # A pending settings edit must not redirect the foreground supervisor
        # away from the controller it actually started.
        port = getattr(self, '_runtime_controller_port', None)
        if port is None:
            context = self.state / 'network.json'
            settings = json.loads(context.read_text(encoding='utf-8')) if context.is_file() else self.config()
            port = settings['mihomo']['controller_port']
        if type(port) is not int or not 1 <= port <= 65535:
            raise policy.Error('运行控制端口无效')
        return self.mihomo.request(port, self.secret, route, data, method, timeout)

    def probe_interface(self):
        # A stopped core can leave a stale network snapshot.
        path = self.state / 'network.json'
        if path.is_file():
            try:
                with self.request('/configs', timeout=.4) as response:
                    if json.load(response).get('tun',{}).get('enable'):
                        return json.loads(path.read_bytes())['interface']
            except (*HTTP_IO_ERRORS,ValueError,KeyError):
                pass
        return ''

    def proxy_delay(self, source_id, name, kind='node', *, repeat=None):
        """Measure one cached subscription member without using the routing core."""
        if kind not in ('node', 'group'):
            raise policy.Error('测速对象无效')
        config = self.config()
        source = next((s for s in config['subscriptions'] if s['id'] == source_id), None)
        if source is None:
            raise policy.Error('订阅不存在')
        cache = policy.cache_path(self.root, source['cache'])
        if not cache.is_file():
            raise policy.Error('请先更新此订阅的缓存')
        body = cache.read_bytes()
        data = imports.subscription(body)
        if kind == 'node':
            index = next((i for i, node in enumerate(data['proxies']) if node['name'] == name), None)
            if index is None:
                raise policy.Error('节点不属于此订阅，请刷新后重试')
            proxy_name = source_id + ':n' + str(index) + ' ' + name
        else:
            index = next((i for i, group in enumerate(data['proxy-groups']) if group['name'] == name), None)
            if index is None:
                raise policy.Error('分组不属于此订阅，请刷新后重试')
            proxy_name = source_id + ':g' + str(index) + ' ' + name.removeprefix('SUB::')
        with self.probes.session(source_id, hashlib.sha256(body).digest(), data,
                                 config['dns']['direct_servers'], self.probe_interface()) as request:
            return self._measure(request, proxy_name, repeat)

    @staticmethod
    def _measure(request, proxy_name, repeat, *, url="https://www.gstatic.com/generate_204"):
        try:
            query = urllib.parse.urlencode({'url': url, 'timeout': 5000, 'expected': '204'})
            route = '/proxies/' + urllib.parse.quote(proxy_name, safe='') + '/delay?' + query
            samples = []
            for _ in range(3 if repeat else 1):
                try:
                    with request(route, timeout=8) as response:
                        delay = json.load(response).get('delay')
                    if type(delay) is not int or delay <= 0:
                        raise policy.Error('节点未返回有效延迟，请重试')
                    # The delay endpoint returns elapsed time even on a status mismatch.
                    with request(route.split('/delay?')[0], timeout=2) as response:
                        record = json.load(response).get('extra', {}).get(url, {})
                    history = record.get('history') or [{}]
                    if record.get('alive') is not True or history[-1].get('delay') != delay:
                        if repeat is None:
                            raise policy.Error('测速未确认 HTTP 204，请检查节点')
                        samples.append('failed')
                    else:
                        samples.append(delay)
                except urllib.error.HTTPError as exc:
                    if repeat is None or exc.code not in (408, 503, 504):
                        raise
                    samples.append('failed' if exc.code == 503 else None)
                except (TimeoutError, urllib.error.URLError) as exc:
                    if repeat is None or not isinstance(getattr(exc, 'reason', exc), TimeoutError):
                        raise
                    samples.append(None)
            return {'delay': samples[0]} if repeat is None else {'samples': samples}
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise policy.Error('测速核心未找到此节点或分组，请刷新订阅重试') from None
            if exc.code in (408, 504):
                raise policy.Error('测速超时，目标未在 5 秒内响应') from None
            raise policy.Error('核心暂时无法完成测速，请稍后重试') from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise policy.Error('测速超时，目标未在 5 秒内响应') from None
            raise policy.Error('无法连接测速核心，请稍后重试') from None
        except http.client.HTTPException:
            raise policy.Error('无法连接测速核心，请稍后重试') from None
        except TimeoutError:
            raise policy.Error('测速超时，目标未在 5 秒内响应') from None

    def _applied_metadata(self):
        try:
            data = json.loads((self.state/'applied.json').read_bytes())
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def status(self):
        try:
            with self.request('/version') as response:
                version = json.load(response)['version']
            with self.request('/configs') as response:
                active = json.load(response)
            try:
                pending = self._applied_metadata().get('fingerprint') != policy.fingerprint(self.config(), self.root)
            except (OSError, ValueError, KeyError):
                pending = True
            return {'running': True, 'version': version, 'tun': active.get('tun', {}).get('enable', False),
                    'pending': pending}
        except (*HTTP_IO_ERRORS, ValueError, KeyError):
            return {'running': False, 'pending': False}

    def node_preferences(self):
        path = self.state / 'node-preferences.json'
        return json.loads(path.read_bytes()) if path.exists() else {}

    def node_action(self, payload):
        with self.transaction():
            if payload['revision'] != self.revision():
                raise Conflict('配置已变化，请刷新后重试')
            c = self.config()
            key, name = payload['source_id'], payload['name']
            source = next(s for s in c['subscriptions'] if s['id'] == key)
            data = imports.subscription(policy.cache_path(self.root,source['cache']).read_bytes())
            if not any(n['name']==name for n in data['proxies']):
                raise policy.Error('节点已失效，请刷新订阅')
            saved = self.node_preferences()
            prefs = saved.setdefault(key,{})
            if payload['op'] == 'favorite':
                stars = prefs.setdefault('stars',[])
                if name in stars:
                    stars.remove(name)
                else:
                    stars.append(name)
            else:
                outlet = next((o for o in policy.outlets(c) if o['id']==key),None)
                if not outlet or outlet.get('source') != key or c['mihomo'].get('smart_nodes',{}).get(key):
                    raise policy.Error('请到出口管理修改自定义来源或智能选路')
                target = next((o for o in c.get('exits',[]) if o['id']==key),source)
                target.update(target=name,selections={})
                source.update(target=name,selections={})
                self.save(c)
                prefs['recent'] = [name]+[n for n in prefs.get('recent',[]) if n!=name][:4]
            private_write(self.state/'node-preferences.json',json.dumps(saved).encode())
            return {'preferences':prefs}

    def profile(self) -> dict:
        """Build the editable snapshot without contacting the running core."""
        self.last_view = time.monotonic()
        with self.transaction():
            visible = self.config()
            visible['outlets'] = policy.outlets(visible)
            saved = self.node_preferences()
            for source in visible['subscriptions']:
                path = policy.cache_path(self.root, source['cache'])
                source['cached'] = path.exists()
                source['updated_at'] = path.stat().st_mtime if path.exists() else None
                source['nodes'], source['groups'] = [], []
                if path.exists():
                    data = imports.subscription(path.read_bytes())
                    source['nodes'] = [n['name'] for n in data['proxies']]
                    source['quota'] = imports.usage(data.get('x-via-switch-quota'))
                    source['preferences'] = saved.get(source['id'], {})
                    source['excluded_backups'] = sorted(set(source['nodes']) - policy.independent_nodes(data))
                    for outlet in visible['outlets']:
                        if outlet.get('source') == source['id']:
                            outlet['selected_node'] = policy.selected_node(outlet, data)
                    source['groups'] = [{k: g[k] for k in ('name', 'type', 'proxies')} for g in data['proxy-groups']]
            revision = self.revision()
        visible['recent_apps'] = self.events.recent_apps()
        return {'config': visible, 'revision': revision, 'runtime': {'platform': portable.system()},
                'geo': {'version': geodata.version(visible['mihomo'])}}

    def view(self):
        return {**self.profile(), 'status': self.status()}

    def save(self, c):
        policy.validate(c, self.root)
        private_write(self.state / 'config-previous.json', self.path.read_bytes())
        private_write(self.path, json.dumps(c, ensure_ascii=False, indent=2).encode())
        if c.get('history_days', -1) != self.events.retention:
            self.events.history(c.get('history_days', -1))
        if c.get('history_days') == 0:
            (self.state/'environment-history.json').unlink(missing_ok=True)

    def mutate(self, payload):
        with self.transaction():
            if payload.get('revision') != self.revision():
                raise Conflict('配置已被其他页面修改。请刷新后重新编辑；你的输入仍保留在当前表单。')
            c = self.config()
            op = payload['op']
            restart_required = False
            if op == 'skip_setup':
                c['setup_done'] = True
            elif op == 'scene':
                c.update(scene=payload['scene'], scene_links=payload['scene_links'])
            elif op == 'change_domain_rule':
                _change_domain_rule(c['rules'], payload)
            elif op == 'restore_rules':
                access.restore(c, payload['document'], payload['mapping'], self.root)
            elif op == 'exit':
                item = copy.deepcopy(payload['item'])
                if item['type'] == 'direct':
                    choice = next((row for row in network_runtime.network_choices() if row['id'] == payload['network_choice']), None)
                    if choice is None:
                        raise policy.Error('所选网卡已不可用，请重新选择')
                    item.update({k: choice[k] for k in ('interface', 'service')})
                exits = c.setdefault('exits', [])
                exits[:] = [row for row in exits if row['id'] != item['id']]
                exits.append(item)
                _forget_removed_exit(c, item['id'])
            elif op == 'fallback':
                interface = payload.get('interface', '')
                if interface and not any(row['interface'] == interface and row['id'] not in ('auto', 'system') for row in network_runtime.network_choices()):
                    raise policy.Error('所选兜底网卡已不可用，请重新选择')
                fallback = policy.fallback_rule(c)
                if payload['target'] not in access.BLOCK:
                    fallback.pop('saved_route', None)
                elif fallback['target'] not in access.BLOCK:
                    fallback['saved_route'] = {'target': fallback['target']}
                fallback.update(target=payload['target'], interface=interface)
            elif op == 'settings':
                if 'history_days' in payload:
                    c['history_days'] = payload['history_days']
                if 'pause_on_exit' in payload:
                    restart_required = payload['pause_on_exit'] != c['mihomo'].get('pause_on_exit', False)
                    c['mihomo']['pause_on_exit'] = payload['pause_on_exit']
                if payload.get('network_choice'):
                    selected = next((row for row in network_runtime.network_choices() if row['id'] == payload['network_choice']), None)
                    if selected is None:
                        raise policy.Error('所选网卡已不可用，请重新打开设置并选择')
                    if selected['interface'] == 'system':
                        raise policy.Error('运行网卡必须是物理网卡；请在出口管理选择跟随系统网络')
                    network = {key: selected[key] for key in ('interface', 'service')}
                    restart_required = restart_required or network != c['network']
                    c['network'] = network
                c['update_interval_hours'] = payload.get('update_interval_hours', c['update_interval_hours'])
                if 'default_target' in payload:
                    policy.fallback_rule(c)['target'] = payload['default_target']
                    policy.fallback_rule(c)['interface'] = ''
                c['routing']['corporate_domain_suffixes'] = payload.get('corporate_domains', c['routing']['corporate_domain_suffixes'])
                corporate_servers = [str(ipaddress.ip_address(a)) for a in payload['corporate_dns']]
                restart_required = restart_required or corporate_servers != c['dns']['corporate_servers']
                c['dns']['corporate_servers'] = corporate_servers
                if any(ipaddress.ip_address(a).is_loopback or ipaddress.ip_address(a).is_unspecified for a in c['dns']['corporate_servers']):
                    raise policy.Error('公司 DNS 不能是回环或未指定地址')
            elif op in ('route', 'rule', 'subscription'):
                key = 'subscriptions' if op == 'subscription' else 'rules'
                item = copy.deepcopy(payload['item'])
                old = next((i for i in c[key] if i['id'] == item['id']), None)
                route_kind = item.get('kind', 'domain')
                if key == 'rules':
                    if route_kind not in ('domain', 'local'):
                        raise policy.Error('规则类型无效')
                    item = {**{k: item[k] for k in ('id', 'name', 'domains', 'target', 'enabled')},
                            'kind': route_kind, 'domain_match': item.get('domain_match', 'suffix'),
                            'cidrs': item.get('cidrs', [])}
                    if 'platforms' in payload['item'] or (old and 'platforms' in old):
                        item['platforms'] = (payload['item']['platforms'] if 'platforms' in payload['item']
                                             else old['platforms'])
                    for key_name in ('ports', 'geoip', 'geosite', 'no_resolve', *access.FIELDS):
                        if key_name in payload['item']:
                            item[key_name] = payload['item'][key_name]
                    # Keep this machine's previous outlet only as an editor hint, never as an active route.
                    if old and item['target'] in access.BLOCK:
                        saved = old.get('saved_route') if old['target'] in access.BLOCK else {
                            k: old[k] for k in ('target', 'backup', 'backup_node', 'strict') if k in old}
                        if saved:
                            item['saved_route'] = saved
                    if route_kind == 'local' and (old is None or old['kind'] != 'local'):
                        raise policy.Error('本机规则只能编辑现有项')
                else:
                    fields = ('id', 'name', 'url', 'target', 'selections')
                    item = {k: item[k] for k in fields}
                    item['url'] = policy.https(item['url'] or (old or {}).get('url', ''))
                    digest = hashlib.sha256(item['url'].encode()).hexdigest()[:12]
                    item['cache'] = old['cache'] if old and old['url'] == item['url'] else 'cache/' + policy.identifier(item['id']) + '-' + digest + '.yaml'
                    if old and old['url'] != item['url']:
                        affected = {o['id'] for o in policy.outlets(c) if o.get('source') == item['id']}
                        if any(o.get('backup_node') and o['id'] in affected for o in policy.outlets(c)):
                            raise policy.Error('更换订阅地址前，请先关闭相关出口的备用节点')
                        if any(r.get('backup_node') and r['target'] in affected and r['enabled']
                               and (not r.get('expires_at') or r['expires_at'] > time.time()) for r in c['rules']):
                            raise policy.Error('更换订阅地址前，请先停用相关规则或关闭备用节点，更新后重新选择')
                        item.update(target='', selections={})
                        for outlet in c.get('exits', []):
                            if outlet['type'] == 'proxy' and outlet['source'] == item['id']:
                                outlet.update(target='', selections={})
                    if policy.cache_path(self.root, item['cache']).exists():
                        imports.select_groups(imports.subscription(policy.cache_path(self.root, item['cache']).read_bytes()), item)
                if old:
                    c[key][c[key].index(old)] = item
                elif key == 'rules' and payload.get('before_id'):
                    position = next((i for i, row in enumerate(c[key]) if row['id'] == payload['before_id']), len(c[key]) - 1)
                    c[key].insert(position, item)
                elif key == 'rules':
                    c[key].insert(len(c[key]) - 1, item)
                else:
                    c[key].append(item)
            elif op in ('delete', 'move', 'toggle') and payload.get('collection') == 'exits':
                if op != 'delete':
                    raise policy.Error('出口不支持停用或排序')
                target = next((row for row in policy.outlets(c) if row['id'] == payload['id']), None)
                if target is None:
                    raise policy.Error('出口不存在')
                if policy.protected_exit(target):
                    raise policy.Error('本地默认网络和跟随系统网络（含 VPN）出口不能删除')
                if any(payload['id'] in (row.get('target'), row.get('backup')) for row in c['rules']):
                    raise policy.Error('仍有规则使用此出口，请先修改或删除相关规则')
                c['exits'] = [row for row in c.get('exits', []) if row['id'] != payload['id']]
                if payload['id'] == 'DIRECT' or any(s['id'] == payload['id'] for s in c['subscriptions']):
                    c['removed_exits'] = list(dict.fromkeys([*c.get('removed_exits', []), payload['id']]))
            elif op in ('delete', 'move', 'toggle'):
                key = payload['collection']
                if key not in ('rules', 'subscriptions'):
                    raise policy.Error('集合不存在')
                index = next(i for i, item in enumerate(c[key]) if item['id'] == payload['id'])
                if key == 'rules' and c[key][index]['kind'] == 'fallback':
                    raise policy.Error('兜底规则始终启用，不能删除、移动或停用')
                if key == 'rules' and c[key][index]['kind'] == 'local' and op in ('delete', 'move'):
                    raise policy.Error('本机规则不能移动或删除')
                if op == 'delete':
                    c[key].pop(index)
                    if key == 'subscriptions':
                        c['exits'] = [row for row in c.get('exits', []) if row['id'] != payload['id']]
                        _forget_removed_exit(c, payload['id'])
                elif op == 'toggle':
                    if key == 'subscriptions':
                        raise policy.Error('订阅不支持启停；请修改引用它的规则')
                    c[key][index]['enabled'] = not c[key][index]['enabled']
                else:
                    low, high = (1, len(c[key]) - 2) if key == 'rules' else (0, len(c[key]) - 1)
                    dest = max(low, min(high, index + (1 if payload['direction'] == 'down' else -1)))
                    c[key].insert(dest, c[key].pop(index))
            elif op == 'restore':
                c = policy.load(self.state / 'config-previous.json', self.root)
            else:
                raise policy.Error('操作不存在')
            self.save(c)
        running = self.status()['running']
        if restart_required:
            message = ('网络或 DNS 设置已保存；请停止并重新启动代理。' if running
                       else '网络或 DNS 设置已保存；下次启动直接使用。')
        else:
            message = ('配置已保存；点击“应用”更新运行中的代理。' if running
                       else '配置已保存；下次启动直接使用。')
        self.event('操作', message)
        return message

    def update(self, source_id):
        # Network request does not hold the lock; verify the source again before commit.
        c = self.config()
        source = next((s for s in c['subscriptions'] if s['id'] == source_id), None)
        if source is None:
            raise policy.Error('订阅不存在')
        if source.get('local'):
            raise policy.Error('本地订阅请重新导入文件或文本')
        result, _ = imports.document(imports.download(source['url']))
        body = imports.cache_bytes(result)
        selection = dict(source, target=result['proxies'][0]['name'], selections={})
        imports.select_groups(result, selection)
        nodes, groups = policy.namespaced(selection, result)
        self.check({'proxies': nodes, 'proxy-groups': groups, 'rules': ['MATCH,DIRECT'],
                    'tun': {'enable': False}, 'dns': {'enable': False}}, c['mihomo']['binary'])
        with self.transaction():
            current = self.config()
            actual = next((s for s in current['subscriptions'] if s['id'] == source_id), None)
            if actual != source:
                raise Conflict('下载期间来源配置发生变化，未替换缓存，请重试')
            for outlet in policy.outlets(current):
                if outlet['type'] == 'proxy' and outlet['source'] == source_id:
                    if outlet['target']:
                        imports.select_groups(result, outlet)
                    policy.check_pool(result, current['mihomo'].get('smart_nodes', {}).get(outlet['id'], []))
            if not source.get('target'):
                actual['target'] = selection['target']
            policy.check_backups(current, self.root, {source_id: result})
            private_write(policy.cache_path(self.root, source['cache']), body)
            if not source.get('target'):
                self.save(current)
        self.event('操作', '更新缓存成功：' + source['name'])
        suffix = '点击“应用”更新运行中的代理。' if self.status()['running'] else '下次启动直接使用。'
        return '缓存已更新。' + suffix

    def compile(self, running=False, refresh_network=False, *, applied=None):
        c = applied['routing'] if applied else self.config()
        context = self.state / 'network.json'
        if running:
            if not context.exists():
                raise policy.Error('缺少运行网络记录，请停止后重新启动 via-switch')
            previous = json.loads(context.read_text(encoding='utf-8'))
            if previous['network'] != c['network'] or previous['dns'] != c['dns'] or previous['mihomo'] != c['mihomo']:
                raise policy.Error('网络、DNS 或端口配置已变化，请停止后重新启动以应用')
            interface, servers = previous['interface'], previous['servers']
            if refresh_network:
                if not portable.is_windows():
                    interface, servers = network_runtime.discover(c)
                # Windows physical adapter DNS is currently overwritten by us.
                # Keep its saved upstreams; VPN DNS/NRPT is discovered separately.
        else:
            interface, servers = network_runtime.discover(c)
        active = applied['core'] if applied else None
        result = policy.compile(c, self.root, interface, servers, self.secret, active=active)
        return Plan(c, result, interface, servers)

    def update_geo(self, revision):
        with self.transaction():
            if revision != self.revision():
                raise Conflict('配置已变化，请刷新后更新地理数据库')
            c = self.config()
        selected = geodata.fetch(self.state)
        settings = dict(c['mihomo'], geo=selected)
        self.check(geodata.probe(c), settings['binary'], settings=settings)
        with self.transaction():
            if revision != self.revision():
                raise Conflict('下载期间配置已变化，未切换地理数据库')
            if geodata.pins(c['mihomo']) == selected:
                return '地理数据库已是最新版本。'
            c['mihomo'] = settings
            self.save(c)
        return '地理数据库已校验并保存，下次启动代理时生效。'

    def check(self, result, binary, *, settings=None):
        with tempfile.TemporaryDirectory(dir=self.state) as directory:
            if result.get('geodata-mode'):
                geodata.stage(directory, self.state, settings or self.config()['mihomo'])
            path = Path(directory) / 'candidate.json'
            private_write(path, json.dumps(result, ensure_ascii=False).encode())
            tested = subprocess.run([core_manager.resolve(binary, self.root), '-t', '-d', directory, '-f', str(path)],
                                    capture_output=True, timeout=30, check=False, creationflags=portable.NO_WINDOW)
            if tested.returncode:
                raise policy.Error('Mihomo 校验失败，未应用。请检查节点、规则及 DNS 配置。')

    def apply(self, refresh_network=False, *, expected_fingerprint=None):
        log = diagnostics.StartupLog(self.state/'network-events.log', context={
            **diagnostics.runtime_context(self.state),
            'reason':'network_change' if refresh_network else 'manual_apply'})
        with diagnostics.span(log, 'config_apply'), self.transaction():
            if expected_fingerprint is not None and policy.fingerprint(self.config(),self.root) != expected_fingerprint:
                raise Conflict('环境调整期间配置或订阅有变化，未应用')
            with diagnostics.span(log, 'core_status'):
                status = self.status()
                if not status['running']:
                    raise policy.Error('代理未运行，请先在终端启动 TUN；已保存的配置不会丢失')
            with diagnostics.span(log, 'config_compile'):
                saved = self._applied_metadata()
                previous = self.state / 'last-applied.json'
                raw = previous.read_bytes() if previous.is_file() else None
                confirmed = raw is not None and hashlib.sha256(raw).hexdigest() == saved.get('core_digest')
                old = json.loads(raw) if confirmed else None
                applied = None
                if refresh_network and 'routing' in saved:
                    if not confirmed:
                        raise Conflict('上次应用记录不完整，请手动应用确认后再更新网络')
                    applied = dict(saved, core=old)
                if refresh_network and not applied and status.get('pending'):
                    raise Conflict('缺少已应用规则快照，未自动加载待应用配置')
                plan = self.compile(running=True, refresh_network=refresh_network, applied=applied)
            log.write('config_prepared', config_digest=hashlib.sha256(
                json.dumps(plan.result,sort_keys=True).encode()).hexdigest(),
                rule_count=len(plan.result.get('rules',[])),
                proxy_count=len(plan.result.get('proxies',[])),
                dns_policy_count=len(plan.result.get('dns',{}).get('nameserver-policy',{})),
                interface=plan.interface)
            # Never use an unpaired or partially written snapshot as rollback data.
            same = False
            if confirmed:
                old.pop('x-via-switch-system', None)
                same = old == {k: v for k, v in plan.result.items() if k != 'x-via-switch-system'}
            if same:
                log.write('core_reload_skipped', reason='unchanged')
            else:
                with diagnostics.span(log, 'config_check'):
                    self.check(plan.result, plan.config['mihomo']['binary'], settings=plan.config['mihomo'])
                try:
                    with diagnostics.span(log, 'core_reload'), self.request('/configs?force=true', {'payload': json.dumps(plan.result, ensure_ascii=False)}, 'PUT', timeout=30):
                        pass
                except HTTP_IO_ERRORS:
                    if not confirmed or raw is None:
                        raise policy.Error('应用未确认，无完整快照可回滚，请检查运行状态') from None
                    # A pre-upgrade snapshot can still contain periodic health checks.
                    rollback = json.loads(raw)
                    if 'proxy-groups' in rollback:
                        rollback['proxy-groups'] = [group if group['name'].startswith(('backup-', 'SUB::exit-')) else imports.passive_group(group) for group in rollback['proxy-groups']]
                    with diagnostics.span(log, 'core_rollback'), self.request('/configs?force=true', {'payload': json.dumps(rollback, ensure_ascii=False)}, 'PUT', timeout=30):
                        pass
                    raise policy.Error('应用未确认，已尝试恢复上次配置；请检查运行状态后重试') from None
            context_path = self.state / 'network.json'
            if context_path.exists():
                context = json.loads(context_path.read_text(encoding='utf-8'))
                context['system'] = plan.result.get('x-via-switch-system')
                context.update(interface=plan.interface, servers=plan.servers,
                               expires_at=plan.result.get('x-via-switch-expiry', 0))
                private_write(context_path, json.dumps(context, ensure_ascii=False).encode())
            self.mark_applied(plan.config, plan.result, applied['fingerprint'] if applied else None)
        if same:
            return '配置已应用，核心配置无变化，已跳过重载。'
        self.event('操作', '配置已应用到运行中的代理；已有连接保留，新连接使用新规则')
        return '配置已应用。已有连接保留，新连接使用新规则。'

    def expire_environment(self):
        # An independently launched CLI core may outlive the UI verifier.
        route = self._applied_metadata().get('routing', {}).get('environment_route', {})
        if route.get('mode') not in ('country','ip'):
            return
        from . import environment
        try:
            environment.choose(self,route,{},'',expired_only=True)
        except environment.ERRORS:
            diagnostics.record('environment_guard_unconfirmed')

    def reconcile_system_network(self):
        """Refresh route and DNS policy after the host VPN changes while running."""
        self.apply(refresh_network=True)
        context = json.loads((self.state / 'network.json').read_text(encoding='utf-8'))
        return context.get('system')

    def mark_applied(self, c, result, fingerprint=None):
        payload = json.dumps(result, ensure_ascii=False).encode()
        metadata = {'fingerprint': fingerprint or policy.fingerprint(c, self.root),
                    'core_digest': hashlib.sha256(payload).hexdigest(),
                    'routing': policy.routing_snapshot(c)}
        private_write(self.state / 'last-applied.json', payload)
        private_write(self.state / 'applied.json', json.dumps(metadata, ensure_ascii=False).encode())

    def prepare(self, check=True):
        with self.transaction():
            plan = self.compile()
            if check:
                # The foreground runtime validates once before touching the
                # network; skip it here to avoid a redundant core invocation.
                self.check(plan.result, plan.config['mihomo']['binary'])
            context = {'network': plan.config['network'], 'dns': plan.config['dns'], 'mihomo': plan.config['mihomo'],
                       'interface': plan.interface, 'servers': plan.servers, 'system': plan.result.get('x-via-switch-system')}
            return Prepared(plan, context, policy.fingerprint(plan.config, self.root))

    def record_running(self, prepared):
        self._runtime_controller_port = prepared.plan.config['mihomo']['controller_port']
        context = {**prepared.context, 'expires_at': prepared.plan.result.get('x-via-switch-expiry', 0), 'runtime_id': secrets.token_hex(12),
                   'proxy_run_id': diagnostics.current_run_id()}
        with self.transaction():
            self.mark_applied(prepared.plan.config, prepared.plan.result, prepared.fingerprint)
            private_write(self.state / 'network.json', json.dumps(context).encode())


def collect(store, stop):
    """Persist core events while console is running; reconnect with bounded delay."""
    while not stop.is_set():
        if store.events.retention == 0:
            stop.wait(2)
            continue
        try:
            with store.request('/logs?level=info', timeout=3) as stream:
                while not stop.is_set() and store.events.retention:
                    line = stream.readline(65536)
                    if not line:
                        break
                    event = json.loads(line)
                    message = clean(event['payload'])
                    matches = re.findall(r'(?:--> |\()([a-zA-Z0-9.-]+):\d+', message)
                    host = matches[-1] if matches else ''
                    try:
                        ipaddress.ip_address(host)
                        host = ''
                    except ValueError:
                        pass
                    store.event(event['type'], message, host, buffered=True)
        except (*HTTP_IO_ERRORS, ValueError, KeyError, sqlite3.Error):
            pass
        try:
            store.events.flush()
        except (OSError, sqlite3.Error):
            pass
        stop.wait(2)


def collect_connections(store, stop):
    """Sample Mihomo's active connection list once per second."""
    runtime_id = ''
    failures = 0
    while not stop.is_set():
        try:
            network_file = store.state / 'network.json'
            context = json.loads(network_file.read_text(encoding='utf-8'))
            current_id = str(context.get('runtime_id') or network_file.stat().st_mtime_ns)
            if runtime_id and current_id != runtime_id:
                store.events.interrupt(runtime_id)
            runtime_id = current_id
            store.sample_connections()
            failures = 0
            store.set_connection_health(True)
        except (*HTTP_IO_ERRORS, ValueError, KeyError, TypeError, urllib.error.URLError, sqlite3.Error) as exc:
            failures += 1
            try:
                store.set_connection_health(False, str(exc))
                if failures >= 3 and runtime_id:
                    store.events.interrupt(runtime_id)
            except (OSError, sqlite3.Error):
                pass
        stop.wait(3 if time.monotonic() - store.last_view > 120 else 1)


def maintain(store, stop):
    """Refresh stale caches while the console is alive; apply remains explicit."""
    while not stop.wait(900):
        try:
            c = store.config()
        except (OSError, ValueError):
            continue
        hours = c['update_interval_hours']
        if not hours:
            continue
        for source in c['subscriptions']:
            if source.get('local'):
                continue
            path = policy.cache_path(store.root, source['cache'])
            if path.exists() and time.time() - path.stat().st_mtime < hours * 3600:
                continue
            try:
                store.update(source['id'])
            except MAINTAIN_ERRORS:
                try:
                    store.event('error', '自动更新失败，请在外部订阅中重试：' + source['name'])
                except (OSError, sqlite3.Error):
                    pass
