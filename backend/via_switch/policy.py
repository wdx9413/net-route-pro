"""Versioned, ordered routing policies shared by the CLI and local console."""
import copy
import hashlib
import json
from itertools import groupby
import re
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import subscriptions as imports
from . import access, compiler, portable

PLATFORMS = ('Darwin', 'Windows')
GEO_TAG = re.compile(r'[a-z0-9][a-z0-9._@!-]{0,63}', re.ASCII | re.IGNORECASE)


class Error(ValueError):
    """Safe user-facing validation error; messages never contain supplied secrets."""


def fallback_rule(c):
    return c['rules'][-1]


def _geo_terms(item):
    for key in ('geosite', 'geoip'):
        if key not in item:
            continue
        values = item[key]
        if (not isinstance(values, list) or len(values) > 100 or
                any(not isinstance(v, str) or not GEO_TAG.fullmatch(v) for v in values)):
            raise Error('地理规则每类最多 100 项，请填写有效分类名，如 cn、google')
        item[key] = list(dict.fromkeys(v.lower() for v in values))
    if 'no_resolve' in item and type(item['no_resolve']) is not bool:
        raise Error('跳过 DNS 解析必须是布尔值')


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,39}', value):
        raise Error('标识需以小写字母开头，只含字母、数字、下划线或连字符，最多 40 字符')
    return value


def https(value):
    u = urlsplit(value)
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.fragment:
        raise Error('请填写不含用户名、密码或片段的 HTTPS 地址')
    if not u.hostname.isascii():
        try:
            host = compiler.domain(u.hostname)
            port = u.port
        except ValueError:
            raise Error('请填写不含用户名、密码或片段的 HTTPS 地址') from None
        netloc = host if port is None else f'{host}:{port}'
        return urlunsplit((u.scheme, netloc, u.path, u.query, ''))
    return value


def cache_path(root, value):
    path = (Path(root) / value).resolve()
    if not path.is_relative_to((Path(root) / 'cache').resolve()):
        raise Error('缓存路径必须位于项目 cache 目录内')
    return path


def protected_exit(row):
    return row['id'] == 'CORPORATE' or (row.get('type') == 'direct' and row.get('interface') == 'system')


def outlets(c):
    removed = set(c.get('removed_exits', []))
    rows = [dict(id='DIRECT', name='国内直连', type='direct', interface=c['network']['interface'], service=c['network']['service'], dns_mode='custom', dns_servers=c['dns']['direct_servers']),
            dict(id='CORPORATE', name='本地网络', type='direct', interface=c['network']['interface'], service=c['network']['service'], dns_mode='interface', dns_servers=c['dns']['corporate_servers'])]
    rows += [dict(id=x['id'], name=x['name'], type='proxy', source=x['id'], target=x['target'], selections=x['selections'], dns_mode='custom', dns_servers=c['dns']['public_servers']) for x in c['subscriptions']]
    merged = {row['id']: row for row in rows if row['id'] not in removed}
    merged.update({row['id']: copy.deepcopy(row) for row in c.get('exits', [])})
    return list(merged.values())


def validate_outlets(c, root, reserved, pending=None, reading=False):
    import ipaddress
    removed = c.get('removed_exits', [])
    if not isinstance(removed, list) or any(not isinstance(item, str) or item == 'CORPORATE' for item in removed):
        raise Error('已移除出口配置无效')
    if not isinstance(c.get('exits', []), list) or len(c.get('exits', [])) > 100:
        raise Error('最多配置 100 个自定义出口')
    seen = set()
    sources = {x['id']: x for x in c['subscriptions']}
    for row in c.get('exits', []):
        key = row['id']
        if key not in ('DIRECT', 'CORPORATE'):
            identifier(key)
        if key in seen or (key in reserved and key not in sources) or not isinstance(row['name'], str) or not 1 <= len(row['name'].strip()) <= 100:
            raise Error('出口标识或名称无效')
        seen.add(key)
        if row['type'] not in ('direct', 'proxy') or row['dns_mode'] not in ('interface', 'custom'):
            raise Error('出口类型或 DNS 模式无效')
        if (key in ('DIRECT', 'CORPORATE') and row['type'] != 'direct') or (key in sources and row['type'] != 'proxy'):
            raise Error('现有出口不能变更类型')
        if 'backup_node' in row and (row['type'] != 'proxy' or not isinstance(row['backup_node'], str)
                                     or not row.get('target')):
            raise Error('请先选择代理出口的主线路')
        if row['type'] == 'direct' and row.get('interface') == 'system' and (row['dns_mode'] != 'interface' or row['dns_servers']):
            raise Error('跟随系统网络出口必须使用自动 DNS，地址留空')
        dns = row['dns_servers']
        if not isinstance(dns, list) or len(dns) > 20 or (row['dns_mode'] == 'custom' and not dns):
            raise Error('指定 DNS 时需填写 1 至 20 个地址')
        for index, address in enumerate(dns):
            if address.startswith('https://'):
                dns[index] = https(address)
                if not compiler.valid_doh(dns[index], custom=True):
                    raise Error('DoH 地址无效，请检查主机、端口和路径')
            else:
                ip = ipaddress.ip_address(address)
                if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
                    raise Error('DNS 不能指向本机或组播地址')
        if row['type'] == 'direct':
            iface = row['interface']
            if not isinstance(iface, str) or not 1 <= len(iface) <= 100 or any(ord(ch) < 32 or ch in '#&,' for ch in iface):
                raise Error('网卡名称无效')
            if not isinstance(row['service'], str) or not row['service']:
                raise Error('请选择网卡对应的网络服务')
        else:
            if row['source'] not in sources or row['dns_mode'] != 'custom':
                raise Error('代理出口需要有效订阅和指定 DNS')
            source = sources[row['source']]
            path = cache_path(root, source['cache'])
            if pending and row['source'] in pending:
                imports.select_groups(pending[row['source']], row)
            elif path.exists() and row['target']:
                imports.select_groups(imports.subscription(path.read_bytes()), row)
            elif not reading and not path.exists() and row['target']:
                raise Error('请先更新订阅缓存再选择节点')
    return {r['id'] for r in outlets(c)}


def selected_node(outlet, data):
    groups = {g['name']:g for g in data['proxy-groups']}
    current = outlet['target']
    visited = set()
    while current in groups and current not in visited:
        visited.add(current)
        group = groups[current]
        current = (outlet.get('selections', {}).get(current) if group['type'] == 'select' else None) or (group.get('proxies') or [''])[0]
    return current


def check_backups(c, root, pending=None):
    """Check named nodes before replacing either rules or subscription caches."""
    sources = {s['id']: s for s in c['subscriptions']}
    cached = dict(pending or {})
    now = time.time()
    live = [r for r in c['rules'] if r['enabled'] and (not r.get('expires_at') or r['expires_at'] > now)]
    protected = {key for r in live if r.get('strict') for key in (r['target'], r.get('backup'))}
    for outlet in outlets(c):
        key = outlet.get('source')
        if not key or pending and key not in pending:
            continue
        if pending and outlet['id'] in protected and outlet['target']:
            pool = c['mihomo'].get('smart_nodes', {}).get(outlet['id'])
            if pool:
                check_pool(cached[key], pool)
            else:
                nodes, groups = namespaced(outlet, cached[key])
                access.protect({'proxies': nodes, 'proxy-groups': groups},
                               [dict(strict=True, target='exit-' + outlet['id'])], str)
        names = {r['backup_node'] for r in live if r.get('backup_node') and r['target'] == outlet['id']}
        if outlet.get('backup_node'):
            if outlet['backup_node'] in names:
                raise Error('规则备用节点与出口备用节点重复')
            names.add(outlet['backup_node'])
        if not names:
            continue
        if key not in cached:
            path = cache_path(root, sources[key]['cache'])
            if not path.exists():
                raise Error('请先更新订阅缓存，再设置备用节点')
            cached[key] = imports.subscription(path.read_bytes())
        data = cached[key]
        current = selected_node(outlet, data)
        if current in names or names.intersection(c['mihomo'].get('smart_nodes', {}).get(outlet['id'], [])):
            raise Error('备用节点已被主出口使用，请换一个节点或关闭自动切换')
        if not independent_nodes(data).issuperset(names):
            raise Error('备用节点已失效或依赖其他代理，请重新选择，原配置已保留')


def validate(c, root, *, pending=None, reading=False):
    if type(c.get('update_interval_hours', 6)) is not int or not 0 <= c.get('update_interval_hours', 6) <= 168:
        raise Error('自动更新间隔应为 0 到 168 小时，0 表示关闭')
    ids = set()
    if not isinstance(c.get('subscriptions'), list) or len(c['subscriptions']) > 100:
        raise Error('最多配置 100 个订阅')
    if not isinstance(c.get('rules'), list) or len(c['rules']) > 202:
        raise Error('最多配置 200 条规则')
    for key in ('subscriptions', 'rules'):
        for item in c[key]:
            name = identifier(item['id'])
            if name in ids or not isinstance(item['name'], str) or not item['name'].strip() or len(item['name']) > 100:
                raise Error('标识不可重复，名称必须为 1 至 100 个字符')
            ids.add(name)
            if key == 'subscriptions':
                if item.get('local') is True:
                    if item.get('url') != '':
                        raise Error('本地订阅不使用远程地址')
                else:
                    item['url'] = https(item['url'])
                cache_path(root, item['cache'])
    links = c.get('scene_links', {})
    if (c.get('scene','') not in ('', '自动', *access.SCENES) or not isinstance(links, dict)
            or any(k not in access.SCENES or not isinstance(v,str) or not v.strip() or len(v)>100 for k,v in links.items())
            or len(set(links.values())) != len(links) or c.get('scene') == '自动' and not links):
        raise Error('自动场景需填写网卡名，每张网卡只能对应一个场景')
    if type(c.get('history_days', -1)) is not int or c.get('history_days', -1) not in (-1, 0, 1, 7, 30):
        raise Error('日志保留时间无效')
    if type(c['mihomo'].get('pause_on_exit', False)) is not bool:
        raise Error('主网卡暂停设置无效')
    targets = validate_outlets(c, root, ids, pending, reading)
    pools = c['mihomo'].get('smart_nodes', {})
    if not isinstance(pools, dict) or len(pools) > 4:
        raise Error('智能选路最多支持四个出口')
    proxy_ids = {x['id'] for x in outlets(c) if x['type'] == 'proxy'}
    for key, members in pools.items():
        if (key not in proxy_ids or not isinstance(members, list) or not 2 <= len(members) <= 8
                or not all(isinstance(m, str) for m in members) or len(set(members)) != len(members)):
            raise Error('智能选路须为代理出口指定 2 至 8 个不同节点')
    outlet_by_id = {row['id']: row for row in outlets(c)}
    if not c['rules'] or c['rules'][0].get('kind') != 'local' or c['rules'][-1].get('kind') != 'fallback':
        raise Error('本机规则必须固定在首位，兜底规则必须固定在末尾')
    if sum(row.get('kind') == 'local' for row in c['rules']) != 1 or sum(row.get('kind') == 'fallback' for row in c['rules']) != 1:
        raise Error('本机和兜底规则必须各有一条')
    for index, item in enumerate(c['rules']):
        kind = item.get('kind')
        if kind not in ('local', 'domain', 'fallback'):
            raise Error('规则类型无效')
        target_outlet = outlet_by_id.get(item.get('target'), {})
        default_platforms = (list(PLATFORMS) if kind == 'fallback' else
                             ['Darwin'] if item.get('id') == 'corporate-network' else
                             ['Darwin', 'Windows'] if target_outlet.get('interface') == 'system' else
                             list(PLATFORMS))
        item.setdefault('platforms', default_platforms)
        platforms = item.get('platforms')
        if (not isinstance(platforms, list) or not platforms or len(platforms) > len(PLATFORMS)
                or any(platform not in PLATFORMS for platform in platforms)
                or len(set(platforms)) != len(platforms)):
            raise Error('规则生效平台需从 macOS、Windows 中至少选择一个')
        if kind == 'fallback' and set(platforms) != set(PLATFORMS):
            raise Error('兜底规则必须在 macOS、Windows 全部生效')
        if kind == 'local' and index != 0 or kind == 'fallback' and index != len(c['rules']) - 1:
            raise Error('本机和兜底规则不能移动')
        if kind == 'fallback' and item.get('enabled') is not True:
            raise Error('兜底规则必须保持启用')
        if kind != 'fallback' and type(item.get('enabled')) is not bool:
            raise Error('启用状态必须是布尔值')
        if item.get('target') not in targets and (kind == 'local' or item.get('target') not in access.BLOCK):
            raise Error('规则出口不存在')
        if item.get('backup') == 'DIRECT' and ('DIRECT' not in targets or outlet_by_id['DIRECT']['interface'] == 'system'):
            raise Error('备用直连需指定可用网卡，不能跟随系统，请改选备用节点')
        if kind == 'fallback':
            if item.get('backup_node') or item.get('backup') or item.get('strict'):
                raise Error('兜底规则不支持备用线路或禁止直连')
            fallback_interface = item.get('interface', '')
            if not isinstance(fallback_interface, str) or len(fallback_interface) > 100 or any(ord(ch) < 32 or ch in '#&,' for ch in fallback_interface):
                raise Error('兜底网卡名称无效')
            if fallback_interface and (item['target'] != 'DIRECT' or fallback_interface in ('auto', 'DIRECT', 'CORPORATE', 'REJECT')):
                raise Error('指定兜底网卡时出口必须为直连且网卡必须明确')
            continue
        item.setdefault('domain_match', 'suffix')
        if item['domain_match'] not in DOMAIN_MATCHERS:
            raise Error('域名匹配方式无效')
        ports = item.get('ports', [])
        if not isinstance(ports, list) or len(ports) > 100:
            raise Error('目标端口需为 1 至 65535 的整数，最多 100 项')
        try:
            for port in ports:
                access.port_bounds(port)
        except ValueError as exc:
            raise Error(str(exc)) from None
        if 'ports' in item:
            item['ports'] = list(dict.fromkeys(ports))
        _geo_terms(item)
        access.validate(c, item, proxy_ids, Error)
        if not isinstance(item.get('domains'), list) or not (item['domains'] or item.get('cidrs') or ports or item.get('processes') or item.get('use_set')
                                                          or item.get('geosite') or item.get('geoip')):
            raise Error('每条规则至少填写一个域名、IP 网段、地理分类或目标端口')
        normalize = domain_keyword if item['domain_match'] == 'keyword' else compiler.domain
        item['domains'] = list(dict.fromkeys(normalize(d) for d in item['domains']))
        import ipaddress
        item['cidrs'] = list(dict.fromkeys(str(ipaddress.ip_network(x, strict=False)) for x in item.get('cidrs', [])))
    if 'environment_route' in c:
        route = c['environment_route']
        if (not isinstance(route, dict) or route.get('exit') not in proxy_ids
                or route.get('mode') not in ('notify', 'country', 'ip')
                or not re.fullmatch('[A-Z]{2}', str(route.get('country', '')))
                or not isinstance(route.get('nodes'), list) or not 1 <= len(route['nodes']) <= 4
                or not all(isinstance(n, str) and n for n in route['nodes'])
                or (route['mode'] == 'ip' and not re.fullmatch('[a-f0-9]{64}', str(route.get('pin', ''))))):
            raise Error('环境出口已变更，请先恢复环境设置')
    if not reading:
        check_backups(c, root, pending)
    for key in ('corporate_domain_suffixes', 'loopback_domain_suffixes'):
        c['routing'][key] = [compiler.domain(d) for d in c['routing'][key]]
    if c['routing']['loopback_domain_suffixes'] != ['localhost']:
        raise Error('localhost 必须保留')
    from . import geodata
    geodata.pins(c['mihomo'])
    ports = [c['mihomo'][k] for k in ('mixed_port', 'dns_port', 'controller_port')]
    if any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or len(set(ports)) != 3:
        raise Error('代理、DNS、控制端口必须有效且互不相同')
    return c


def load(path, root=None):
    c = json.loads(Path(path).read_text(encoding='utf-8'))
    c['mihomo'].setdefault('controller_port', 17991)
    c.setdefault('update_interval_hours', 6)
    return validate(c, Path(root) if root is not None else Path(path).parent, reading=True)


def namespaced(source, data):
    selected, groups = imports.select_groups(data, source, preserve_types=True)
    prefix = source['id'] + ':'
    mapping = {n['name']: prefix + 'n' + str(i) + ' ' + n['name'] for i, n in enumerate(data['proxies'])}
    mapping.update({g['name']: prefix + 'g' + str(i) + ' ' + g['name'].removeprefix('SUB::') for i, g in enumerate(groups)})
    nodes = copy.deepcopy(data['proxies'])
    for node in nodes:
        node['name'] = mapping[node['name']]
        if 'dialer-proxy' in node:
            ref = node['dialer-proxy']
            # select_groups already prefixes group references, but not node dialers.
            ref = 'SUB::' + ref if 'SUB::' + ref in mapping else ref
            if ref not in mapping and ref not in ('DIRECT', 'REJECT'):
                raise Error('节点的 dialer-proxy 引用不存在')
            node['dialer-proxy'] = mapping.get(ref, ref)
    for group in groups:
        group['name'] = mapping[group['name']]
        group['proxies'] = [mapping.get(p, p) for p in group['proxies']]
    groups.append({'name': 'exit-' + source['id'], 'type': 'select', 'proxies': [mapping.get(selected, selected)]})
    return nodes, groups


def action(target):
    return target if target in ('DIRECT', 'CORPORATE', *access.BLOCK) else 'SUB::exit-' + target


DOMAIN_MATCHERS = {'exact': 'DOMAIN', 'suffix': 'DOMAIN-SUFFIX', 'keyword': 'DOMAIN-KEYWORD'}


def domain_keyword(text):
    # Keywords may span labels or start with a hyphen. Never accept rule delimiters.
    if not isinstance(text, str) or not re.fullmatch(r'(?=.*[a-zA-Z0-9])[a-zA-Z0-9._-]{1,253}', text):
        raise Error('域名关键词需包含字母或数字，仅支持英文字母、数字、点、下划线和短横线')
    return text.lower()


def predicates_for(item):
    matcher = DOMAIN_MATCHERS[item.get('domain_match', 'suffix')]
    for domain in item['domains']:
        yield {'matcher': matcher, 'value': domain}
    for cidr in item.get('cidrs', []):
        yield {'matcher': 'IP-CIDR6' if ':' in cidr else 'IP-CIDR', 'value': cidr,
               'no_resolve': item.get('no_resolve', True)}
    for site in item.get('geosite', []):
        yield {'matcher': 'GEOSITE', 'value': site}
    for code in item.get('geoip', []):
        if code == 'lan':
            yield from predicates_for({'domains': [], 'cidrs': compiler.PRIVATE_SNIFF_SKIP_CIDRS,
                                       'no_resolve': item.get('no_resolve', False)})
        else:
            yield {'matcher': 'GEOIP', 'value': code, 'no_resolve': item.get('no_resolve', False)}


def domain_rules(c, interfaces=(), now=None):
    from itertools import product
    ordered = []
    current = access.scene(c, interfaces)
    for item in c['rules'][:-1]:
        if not access.enabled(item, portable.system(), interfaces, current, now):
            continue
        predicates = list(predicates_for(access.source(c, item)))
        target = item['target']
        size = max(1, len(predicates)) * max(1, len(item.get('processes', []))) * max(1, len(item.get('ports', [])))
        if size + len(ordered) > 50000:
            raise Error('展开后超过 5 万条，请减少规则集、应用或端口组合')
        for predicate, app, port in product(predicates or [None], item.get('processes') or [None],
                                            item.get('ports') or [None]):
            terms = [predicate] if predicate else []
            if item.get('transport'):
                terms.append(dict(matcher='NETWORK', value=item['transport']))
            if port:
                terms.append(dict(matcher='DST-PORT', value=str(port)))
            if app:
                terms.append(dict(matcher='PROCESS-NAME', value=app))
            rule = dict(kind='match', **terms[0]) if len(terms) == 1 else dict(kind='and', matchers=terms)
            if item.get('backup') or item.get('backup_node'):
                rule.update(backup=item.get('backup'), backup_node=item.get('backup_node'),
                            target_action='backup-' + item['id'])
            ordered.append(dict(rule, target=target))
    ordered.append(dict(kind='fallback', target=fallback_rule(c)['target']))
    return ordered


def serialize_rule(rule):
    """Serialize one validated routing rule at the Mihomo output seam."""
    if rule['kind'] == 'fallback':
        return 'MATCH,' + rule.get('target_action', action(rule['target']))
    if rule['kind'] == 'physical-fallback':
        return 'MATCH,' + rule['interface']
    if rule['kind'] == 'system-route':
        return 'SUB-RULE,(' + rule['predicate'] + '),VIA-SWITCH-SYSTEM'
    if rule['kind'] == 'and':
        predicates = []
        for matcher in rule['matchers']:
            value = matcher['matcher'] + ',' + matcher['value']
            if matcher.get('no_resolve'):
                value += ',no-resolve'
            predicates.append('(' + value + ')')
        return 'AND,(' + ','.join(predicates) + '),' + rule.get('target_action', action(rule['target']))
    value = rule['matcher'] + ',' + rule['value'] + ',' + rule.get('target_action', action(rule['target']))
    if rule.get('no_resolve'):
        value += ',no-resolve'
    return value


def _suffixes(name):
    yield name
    while '.' in name:
        name = name.split('.', 1)[1]
        yield name


def independent_nodes(data):
    return {n['name'] for n in data['proxies']
                   if n['type'] in ('ss', 'ssr', 'vmess', 'vless', 'trojan', 'socks5', 'http',
                                    'hysteria', 'hysteria2', 'mieru', 'tuic', 'wireguard', 'anytls')
                   and not n.get('dialer-proxy')}


def check_pool(data, pool):
    if not independent_nodes(data).issuperset(pool):
        raise Error('智能选路仅允许同一订阅内存在的独立代理节点，已保留原配置')


def _subscriptions(c, root, used):
    nodes, groups = [], []
    loaded_namespaces = set()
    for outlet in outlets(c):
        if outlet['type'] == 'proxy' and outlet['id'] in used:
            source = next(x for x in c['subscriptions'] if x['id'] == outlet['source'])
            data = imports.subscription(cache_path(root, source['cache']).read_bytes())
            ns, gs = namespaced(outlet, data)
            pool = c['mihomo'].get('smart_nodes', {}).get(outlet['id'])
            if pool:
                check_pool(data, pool)
                available = {n['name']: mapped['name'] for n, mapped in zip(data['proxies'], ns)}
                group = 'managed-' + outlet['id']
                gs[-1]['proxies'] = [group]
                gs.append(dict(name=group, type='select', proxies=[available[m] for m in pool]))
            nodes.extend(ns)
            groups.extend(gs)
            loaded_namespaces.add(outlet['id'])
    # Load cached subscription namespaces even when routes do not currently use
    # them. The controller's per-proxy delay API can only test proxies present
    # in its active config; this makes every available subscription testable.
    for source in c['subscriptions']:
        if source['id'] in loaded_namespaces:
            continue
        cached = cache_path(root, source['cache'])
        if not cached.is_file():
            continue
        try:
            data = imports.subscription(cached.read_bytes())
            ns, gs = namespaced(source, data)
        except (OSError, ValueError, KeyError, TypeError):
            # A stale or malformed unused cache must not prevent active routes
            # from applying; update/validate that subscription before testing it.
            continue
        nodes.extend(ns)
        groups.extend(gs)
        loaded_namespaces.add(source['id'])
    return nodes, groups


def routing_snapshot(c):
    # Keep only inputs needed to rebind active rules. No subscription URLs,
    # cache paths or extra copies of provider credentials.
    snapshot = {k: c[k] for k in ('rules', 'routing', 'network', 'dns', 'mihomo',
                                   'exits', 'removed_exits', 'scene', 'scene_links', 'environment_route') if k in c}
    snapshot['subscriptions'] = [dict(id=row['id'], name=row['id'], target='', selections={})
                                 for row in c['subscriptions']]
    return snapshot


def runtime_rules(rules):
    """Index long runs without moving any predicate past another exit."""
    def suffix_exit(rule):
        return rule.rsplit(',', 1)[1] if rule.startswith('DOMAIN-SUFFIX,') else None

    output = []
    providers = {}
    for target, run in groupby(rules, suffix_exit):
        entries = list(run)
        if target is None or len(entries) < 32:
            output.extend(entries)
            continue
        name = f'via-switch-domain-{len(providers)}'
        providers[name] = {'type': 'inline', 'behavior': 'domain',
                           'payload': ['+.' + entry.split(',')[1] for entry in entries]}
        output.append(f'RULE-SET,{name},{target}')
    result = {'rules': output}
    if providers:
        result['rule-providers'] = providers
    return result


def environment_group(result, route):
    """Only the selected outlet is replaced. A guarded group starts closed."""
    key = route['exit']
    group = next((g for g in result['proxy-groups'] if g['name'] == action(key)), None)
    if not group:
        return
    available = independent_nodes(result)
    members = {}
    for name in available:
        match = re.fullmatch(re.escape(key) + r':n[0-9]+ (.+)', name)
        if match:
            members[match[1]] = name
    selected = [members[n] for n in route['nodes'] if n in members]
    if route['mode'] != 'notify' or not selected:
        selected.insert(0, 'REJECT')
    group.clear()
    group.update(name=action(key), type='select', proxies=selected)


def environment_overlay(c, route):
    # Never alter the user's rules, smart pool or backup choices on disk.
    c = copy.deepcopy(c)
    key = route['exit']
    c['mihomo'].get('smart_nodes', {}).pop(key, None)
    for row in c['rules']:
        if row['target'] == key:
            row.pop('backup', None)
            row.pop('backup_node', None)
    for item in c.get('exits', []):
        if item['id'] == key:
            item.pop('backup_node', None)
    return c


def compile(c, root, interface, servers, secret, *, active=None, compact_domains=True, preserve_group_types=False):
    if active is None:
        validate(c, root)
    route = c.get('environment_route')
    if route:
        c = environment_overlay(c, route)
    fallback = fallback_rule(c)
    from . import system_network
    now = time.time()
    available = [r for r in c['rules'] if r['enabled'] and portable.system() in r.get('platforms', PLATFORMS)
                 and (not r.get('expires_at') or r['expires_at'] > now)
                 and (not r.get('scene') or c.get('scene') in (r['scene'], '自动'))]
    scenes = c.get('scene') == '自动' or any(r.get('interface_when') for r in available)
    system_state = system_network.snapshot(interface, servers) if scenes else None
    interfaces = {interface}
    if system_state:
        interfaces.update(r['interface'] for r in system_state['routes'])
    ordered = domain_rules(c, interfaces, now)
    used = {r['target'] for r in ordered}
    for row in available:
        if row.get('interface_when') or row.get('scene'):
            used.add(row['target'])
        if row.get('backup'):
            used.add(row['backup'])
    system_targets = {action(x['id']) for x in outlets(c) if x['type'] == 'direct' and x['interface'] == 'system' and x['id'] in used}
    if system_targets and not system_state:
        system_state = system_network.snapshot(interface, servers)
    nodes, groups = _subscriptions(c, root, used) if active is None else ([], [])
    legacy = copy.deepcopy(c)
    legacy['routing'].update(direct_domain_suffixes=[], proxy_domain_suffixes=[], default='DIRECT')
    legacy['routing']['corporate_domain_suffixes'] = []
    legacy['proxy'] = {'target': 'DIRECT'}
    result = compiler.compile_config(legacy, nodes, interface, servers, groups,
                                     preserve_group_types=preserve_group_types)
    # All traffic routing comes from the ordered model below. The base
    # compiler's built-in localhost rules would otherwise survive when the
    # editable local rule is disabled.
    result['rules'] = []
    deadlines = [r['expires_at'] for r in available if r.get('expires_at')]
    if deadlines:
        result['x-via-switch-expiry'] = min(deadlines)
    group_names = {g['name'] for g in groups}
    for node in result['proxies']:
        if node.get('dialer-proxy') in group_names:
            node['dialer-proxy'] = 'SUB::' + node['dialer-proxy']
    if active is not None:
        # The only provider nodes are namespaced by namespaced(). Direct
        # interfaces, fallback and scoped VPN routes are generated afresh.
        result['proxies'].extend(node for node in active['proxies']
                                 if re.match(r'^[a-z][a-z0-9_-]*:n[0-9]+ ', node['name']))
        result['proxy-groups'] = [imports.passive_group(group) for group in active['proxy-groups']
                                  if not group['name'].startswith('backup-')]
    backups = {r['target_action']: r for r in ordered if 'target_action' in r}
    node_names = {}
    exit_backups = {action(o['id']): (o['id'], o['backup_node']) for o in outlets(c)
                    if o['id'] in used and o.get('backup_node')}
    if exit_backups or any(r['backup_node'] for r in backups.values()):
        for proxy in result['proxies']:
            match = re.match(r'^([a-z][a-z0-9_-]*):n[0-9]+ (.*)$', proxy['name'])
            if match:
                node_names[match.groups()] = proxy['name']
    # Rebuild managed failover after passive subscription normalization, including network refreshes.
    for group in result['proxy-groups']:
        if group['name'] in exit_backups:
            secondary = node_names.get(exit_backups[group['name']])
            if not secondary:
                raise Error('运行配置缺少出口备用节点，请重新应用')
            group.update(type='fallback', interval=300, lazy=True, url='https://www.gstatic.com/generate_204',
                         proxies=[group['proxies'][0], secondary])
    if route:
        environment_group(result, route)
    access.protect(result, available, action)
    # Defer OS process lookups until a process predicate actually needs them.
    result['find-process-mode'] = 'strict'
    fallback_action = action(fallback['target'])
    if fallback.get('interface'):
        fallback_action = 'VIA-SWITCH-FALLBACK'
        result['proxies'].append({'name': fallback_action, 'type': 'direct', 'interface-name': fallback['interface']})
    ordered[-1]['target_action'] = fallback_action
    real_ip_targets = {action(x['id']) for x in outlets(c) if x['type'] == 'direct' and x['id'] != 'DIRECT'}
    real_domains = {}
    domain_modes = {}
    upstreams = {'DIRECT': [compiler.upstream(u, 'DIRECT') for u in c['dns']['direct_servers']],
                 'CORPORATE': [compiler.upstream(u, interface) for u in servers]}
    upstreams.update({action(s['id']): [compiler.upstream(u, action(s['id'])) for u in c['dns']['public_servers']] for s in c['subscriptions']})
    for block in access.BLOCK:
        upstreams[block] = upstreams['DIRECT']
    replacements = {}
    for outlet in c.get('exits', []):
        if outlet['id'] not in used:
            continue
        target = action(outlet['id'])
        if outlet['type'] == 'direct' and outlet['interface'] == 'system':
            upstreams[target] = system_network.dns_for('', system_state) if system_state else []
            continue
        if outlet['type'] == 'proxy':
            upstreams[target] = [compiler.upstream(u, target) for u in outlet['dns_servers']]
            continue
        from . import network_runtime
        settings = copy.deepcopy(c)
        settings['network'] = {k: outlet[k] for k in ('interface', 'service')}
        settings['dns']['corporate_servers'] = outlet['dns_servers'] if outlet['dns_mode'] == 'interface' else servers
        settings['dns']['discover_from_wifi'] = True
        if outlet['interface'] in ('auto', interface) and outlet['service'] in ('default', c['network']['service']) and (outlet['dns_mode'] == 'custom' or not outlet['dns_servers']):
            nic, resolved = interface, servers
        else:
            nic, resolved = network_runtime.discover(settings)
        dns = resolved if outlet['dns_mode'] == 'interface' else outlet['dns_servers']
        upstreams[target] = [compiler.upstream(u, nic) for u in dns]
        if outlet['id'] == 'CORPORATE':
            result['proxies'][0]['interface-name'] = nic
        else:
            name = 'VIA-SWITCH-DIRECT' if outlet['id'] == 'DIRECT' else target
            result['proxies'].append({'name': name, 'type': 'direct', 'interface-name': nic})
            replacements[target] = name
    for name, rule in backups.items():
        if rule['backup_node']:
            secondary = node_names.get((rule['target'], rule['backup_node']))
            if not secondary:
                raise Error('运行配置缺少备用节点，请重新应用')
        else:
            secondary = replacements.get(rule['backup'], action(rule['backup']))
        result['proxy-groups'].append(dict(name=name, type='fallback', interval=300, lazy=True,
            url='https://www.gstatic.com/generate_204', proxies=[action(rule['target']), secondary]))
    # DNS for a failed primary must also be able to reach the second path.
    for name, row in backups.items():
        upstreams[name] = [u.rsplit('#', 1)[0] + '#' + name for u in upstreams[action(row['target'])]]
    policy = result['dns']['nameserver-policy']
    scoped_sites = {}
    prior_suffix = {}
    prior_exact = {}

    def earliest_target(name, include_exact, default_target):
        best = None
        if include_exact and name in prior_exact:
            best = prior_exact[name]
        part = name
        while True:
            hit = prior_suffix.get(part)
            if hit is not None and (best is None or hit[0] < best[0]):
                best = hit
            dot = part.find('.')
            if dot < 0:
                break
            part = part[dot + 1:]
        return best[1] if best is not None else default_target

    for order_index, rule in enumerate(ordered):
        # DNS has no destination port. First applicable domain owns resolution
        # for all ports, while the actual traffic retains its AND predicate.
        target = rule.get('target_action', action(rule['target']))
        if rule['kind'] == 'and':
            rule = dict(rule['matchers'][0], kind='match')
        geo = rule.get('matcher') in ('GEOSITE', 'GEOIP')
        if geo:
            result.update({'geodata-mode': True, 'geo-auto-update': False})
        if target in access.BLOCK:
            continue
        if geo:
            if rule['matcher'] == 'GEOSITE':
                key = 'geosite:' + rule['value']
                if system_state and key not in policy and target in system_targets:
                    # Preserve both first-match category order and longest-suffix VPN DNS scopes.
                    scopes = sorted(system_state['resolvers'], key=lambda r: -len(r['domain']))
                    for resolver in scopes:
                        suffix = resolver['domain']
                        if suffix:
                            provider = 'via-switch-scoped-' + str(len(scoped_sites))
                            clause = f"AND,((GEOSITE,{rule['value']}),(DOMAIN-SUFFIX,{suffix}))"
                            scoped_sites[provider] = {'type': 'inline', 'behavior': 'classical', 'payload': [clause]}
                            policy['rule-set:' + provider] = system_network.dns_for(suffix, system_state)
                policy.setdefault(key, upstreams[target])
                if domain_modes.setdefault(key, target in real_ip_targets):
                    real_domains[key] = None
            continue
        if rule['kind'] != 'match' or rule['matcher'] not in ('DOMAIN', 'DOMAIN-SUFFIX'):
            continue
        kind, name = rule['matcher'], rule['value']
        key = '+.' + name if kind == 'DOMAIN-SUFFIX' else name
        effective = earliest_target(name, kind == 'DOMAIN', target)
        real = (effective in real_ip_targets or (kind == 'DOMAIN' and effective == 'DIRECT')
                or name in ('localhost', 'local'))
        domain_modes.setdefault(key, real)
        if real:
            real_domains[key] = None
        if key not in policy:
            policy[key] = 'rcode://name_error' if name == 'localhost' or name.endswith('.localhost') else (system_network.dns_for(name, system_state) if effective in system_targets else upstreams[effective])
        if kind == 'DOMAIN-SUFFIX':
            prior_suffix.setdefault(name, (order_index, target))
        else:
            prior_exact.setdefault(name, (order_index, target))
    result['dns']['fake-ip-filter'] = list(real_domains)
    result['dns']['nameserver'] = [compiler.upstream(u, fallback['interface']) for u in c['dns']['direct_servers']] if fallback.get('interface') else upstreams[action(fallback['target'])]
    for rule in ordered:
        target = rule.get('target_action', action(rule['target']))
        rule['target_action'] = replacements.get(target, target)
    if system_state:
        from . import diagnostics
        diagnostics.record('system_dns_policy_compiled',
                           default_interface=system_state['interface'],
                           system_domain_rule_count=sum(rule['kind'] == 'match' and
                               rule['matcher'] in ('DOMAIN', 'DOMAIN-SUFFIX') and
                               action(rule['target']) in system_targets for rule in ordered),
                           vpn_resolver_count=sum(row['interface'].startswith('utun')
                                                  for row in system_state['resolvers']),
                           vpn_resolver_domains=sorted({row['domain'] for row in system_state['resolvers']
                                                        if row['interface'].startswith('utun') and row['domain']}))
        fake_ip_filter = result['dns']['fake-ip-filter']
        fake_ip_seen = set(fake_ip_filter)
        for resolver in system_state['resolvers']:
            name = resolver['domain']
            effective = earliest_target(name, False, action(fallback['target']))
            if name and effective in system_targets:
                entry = '+.' + name
                policy[entry] = system_network.dns_for(name, system_state)
                if entry not in fake_ip_seen:
                    fake_ip_filter.append(entry)
                    fake_ip_seen.add(entry)
        if system_targets:
            system_network.apply(result, system_state, system_targets, ordered)
        result['x-via-switch-system'] = system_state
    # A plain blacklist cannot represent a fake-IP exception under a real
    # parent. Use ordered rules only where an overlapping suffix requires it.
    real_keys = set(result['dns']['fake-ip-filter'])
    geo_overlap = (real_keys - {'+.localhost', '+.local'} and any(key.startswith('geosite:') for key in domain_modes))
    if geo_overlap or any(not real and any('+.' + suffix in real_keys for suffix in _suffixes(key.removeprefix('+.')))
                          for key, real in domain_modes.items()):
        filters = []
        for key, real in domain_modes.items():
            matcher = 'DOMAIN-SUFFIX' if key.startswith('+.') else 'DOMAIN'
            if key.startswith('geosite:'):
                matcher = 'GEOSITE'
            filters.append(','.join((matcher, key.removeprefix('+.').removeprefix('geosite:'), 'real-ip' if real else 'fake-ip')))
        filters.extend('DOMAIN-SUFFIX,' + key[2:] + ',real-ip' for key in result['dns']['fake-ip-filter']
                       if key not in domain_modes)
        result['dns'].update({'fake-ip-filter-mode': 'rule', 'fake-ip-filter': filters + ['MATCH,fake-ip']})
    rules = [serialize_rule(rule) for rule in ordered]
    result.update(runtime_rules(rules) if compact_domains else {'rules': rules})
    if scoped_sites:
        result.setdefault('rule-providers', {}).update(scoped_sites)
    result.update({'external-controller': '127.0.0.1:' + str(c['mihomo']['controller_port']), 'secret': secret, 'log-level': 'info', 'profile': {'store-selected': False}})
    return result


def fingerprint(c, root):
    digest = hashlib.sha256(json.dumps(c, sort_keys=True).encode())
    for s in c['subscriptions']:
        path = cache_path(root, s['cache'])
        digest.update(path.read_bytes() if path.exists() else b'missing')
    return digest.hexdigest()
