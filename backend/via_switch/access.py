"""Local policy conditions shared by compilation and offline inspection."""
import ipaddress
import re
import time

BLOCK = ('REJECT', 'REJECT-DROP')
FIELDS = ('transport', 'processes', 'use_set', 'interface_when', 'absent', 'strict', 'backup', 'backup_node', 'scene', 'expires_at')
ADDRESSES = ('domains', 'cidrs', 'geoip', 'geosite')


def source(c, row):
    if not row.get('use_set'):
        return row
    return next((r for r in c['rules'] if r['id'] == row['use_set']), {})


def port_bounds(value):
    if type(value) is int and 1 <= value <= 65535:
        return value, value
    if isinstance(value, str) and re.fullmatch(r'[1-9][0-9]{0,4}-[1-9][0-9]{0,4}', value):
        low, high = map(int, value.split('-'))
        if low < high <= 65535:
            return low, high
    raise ValueError('请填写 1 到 65535 的端口或递增范围，如 8000-9000')


def validate(c, row, proxies, error):
    if row.get('transport','') not in ('','tcp','udp'):
        raise error('传输协议只能选择 TCP 或 UDP')
    expiry = row.get('expires_at', 0)
    if type(expiry) is not int or not 0 <= expiry < 10**11 or row.get('scene', '') not in ('', *SCENES):
        raise error('场景或有效期无效')
    if row['kind'] == 'local' and (expiry or row.get('scene')):
        raise error('本机规则不能限时或限定场景')
    apps = row.get('processes', [])
    if (not isinstance(apps, list) or len(apps) > 32 or
            any(not isinstance(a, str) or not a.strip() or a != a.strip() or
                not re.fullmatch(r'[^,()\x00-\x1f/\\]{1,128}', a) for a in apps)):
        raise error('请按行填写进程名，最多 32 个，不含路径、括号或逗号')
    if any(type(row.get(k, False)) is not bool for k in ('absent', 'strict')):
        raise error('网络条件或出口保护设置无效')
    nic = row.get('interface_when', '')
    if not isinstance(nic, str) or len(nic) > 100 or nic and not nic.strip():
        raise error('网卡名称无效')
    node = row.get('backup_node', '')
    if not isinstance(node, str) or (node and row.get('backup')):
        raise error('只能选择一个备用节点或出口')
    if row.get('strict') or row.get('backup') or node:
        if row['target'] not in proxies:
            raise error('仅代理出口支持保护或备用出口')
        backup = row.get('backup')
        if backup and (backup == row['target'] or backup not in proxies and (backup != 'DIRECT' or row.get('strict'))):
            raise error('请选择不同的备用出口，保护开启时不能回退直连')
    group = source(c, row)
    if row.get('use_set') and (group.get('kind') != 'domain' or group.get('use_set')
            or not any(group.get(k) for k in ADDRESSES) or any(row.get(k) for k in ADDRESSES)):
        raise error('引用的规则集须包含地址且不能嵌套，请清空本条地址或取消引用')


def enabled(row, platform, interfaces, current='', now=None):
    nic = row.get('interface_when')
    return (row['enabled'] and (not row.get('scene') or row['scene'] == current)
            and (not row.get('expires_at') or row['expires_at'] > (time.time() if now is None else now))
            and platform in row.get('platforms', [platform])
            and (not nic or (nic in interfaces) != row.get('absent', False)))


def protect(result, rows, action):
    from .policy import Error
    groups = {g['name']: g['proxies'] for g in result['proxy-groups']}
    direct = {p['name'] for p in result.get('proxies', []) if p.get('type') == 'direct'}
    for row in rows:
        if not row.get('strict'):
            continue
        pending = [action(row['target'])]
        if row.get('backup'):
            pending.append(action(row['backup']))
        seen = set()
        while pending:
            name = pending.pop()
            if name == 'DIRECT' or name in direct:
                raise Error('受保护的代理组包含直连，请改选独立节点或纯代理组')
            if name not in seen:
                seen.add(name)
                pending.extend(groups.get(name, []))


def preview(c, data, platform, interfaces, *, decision=False):
    from . import policy
    host = str(data.get('host', '')).strip()
    try:
        addr = ipaddress.ip_address(host)
        host = ''
    except ValueError:
        host = policy.compiler.domain(host)
        addr = ipaddress.ip_address(data['ip']) if data.get('ip') else None
    port = int(data.get('port') or 443)
    if not 1 <= port <= 65535:
        raise policy.Error('请输入有效的端口')
    labels = {x['id']: x['name'] for x in policy.outlets(c)}
    labels.update({'REJECT': '拒绝访问', 'REJECT-DROP': '静默丢弃'})
    hits = []
    winner = None
    pending_rule = None
    for i, row in enumerate(c['rules'], 1):
        if not enabled(row, platform, interfaces, scene(c, interfaces)):
            continue
        if row.get('transport') and row['transport'] != data.get('transport','tcp'):
            continue
        if row.get('ports') and not any(lo <= port <= hi for lo,hi in map(port_bounds,row['ports'])):
            continue
        missing_process = decision and row.get('processes') and not data.get('process')
        if not missing_process and row.get('processes') and data.get('process') not in row['processes']:
            continue
        terms = [] if row['kind'] == 'fallback' else list(policy.predicates_for(source(c, row)))
        possible = False
        for term in terms:
            kind, value = term['matcher'], term['value']
            if kind.startswith('DOMAIN'):
                if (host == value or kind == 'DOMAIN-SUFFIX' and host.endswith('.' + value)
                        or kind == 'DOMAIN-KEYWORD' and value in host):
                    break
            elif kind.startswith('IP-CIDR'):
                if addr and addr in ipaddress.ip_network(value):
                    break
                possible |= not addr and not term.get('no_resolve', False)
            else:
                possible = True
        else:
            if terms and not possible:
                continue
            value = '分类或解析待确认' if possible else '其他条件'
        if decision:
            if missing_process or value == '分类或解析待确认':
                if row['target'] in BLOCK or missing_process:
                    return {'rule': row['name'], 'label': '待确认'}
                pending_rule = pending_rule or row['name']
                continue
            if pending_rule and row['kind'] == 'fallback':
                return {'rule': pending_rule, 'label': '待确认'}
            return {'rule': row['name'], 'target': row['target'], 'label': labels[row['target']],
                    'pending': pending_rule}
        if winner is not None:
            if row['kind'] == 'fallback':
                break
            status = '重复' if winner == row['target'] else '被前面的规则覆盖'
        elif value == '分类或解析待确认':
            status = '待确认'
        else:
            status = '可能命中' if hits else '命中'
            winner = row['target']
        backup = row.get('backup_node') or labels.get(row.get('backup'))
        suffix = '（备用 · ' + backup + '）' if backup else ''
        hits.append(f"{status} · {i}. {row['name']} · {value} → {labels[row['target']]}{suffix}")
    return {} if decision else hits


SCENES = ('办公', '家庭', '热点')


def scene(c, interfaces):
    mode = c.get('scene', '')
    if mode != '自动':
        return mode
    return next((s for s in SCENES if c.get('scene_links', {}).get(s) in interfaces
                 and c.get('scene_links', {}).get(s)), '')


def conflicts(c, old, incoming):
    """Bounded, conservative warnings. A category may overlap any address."""
    warnings = []
    budget = 100000
    for row in old:
        if not row['enabled']:
            continue
        src = source(c, row)
        for other in incoming:
            if row['target'] == other['target'] and not row.get('strict') and not row.get('backup') and not row.get('backup_node'):
                continue
            if row.get('transport') and other.get('transport') and row['transport'] != other['transport']:
                continue
            if row.get('ports') and other.get('ports') and not any(
                    a <= d and c0 <= b for a,b in map(port_bounds,row['ports'])
                    for c0,d in map(port_bounds,other['ports'])):
                continue
            if row.get('processes') and other.get('processes') and set(row['processes']).isdisjoint(other['processes']):
                continue
            candidate = source(c, other)
            budget -= (1 + len(src.get('domains', [])) + len(candidate.get('domains', []))
                       + (1 + len(src.get('cidrs', []))) * (1 + len(candidate.get('cidrs', []))))
            if 'keyword' in (src.get('domain_match'), candidate.get('domain_match')):
                budget -= len(src.get('domains', [])) * len(candidate.get('domains', []))
            if budget < 0:
                return warnings + ['规则较多，未完成全部冲突检查。请核对阻断和出口顺序']
            if overlap(src, candidate):
                warnings.append(('阻断可能失效' if row['target'] in BLOCK else '原出口可能改变') + ' · ' + row['name'])
                break
    return warnings


def overlap(a, b):
    if any(r.get('geoip') or r.get('geosite') or not (r.get('domains') or r.get('cidrs')) for r in (a,b)):
        return True
    # An arbitrary subdomain can contain a keyword. Only exact names can disprove overlap.
    for keyword, other in ((a,b), (b,a)):
        if keyword.get('domain_match') == 'keyword' and keyword.get('domains'):
            if keyword.get('cidrs') or other.get('domain_match') != 'exact' or other.get('cidrs'):
                return True
            return any(k in name for k in keyword['domains'] for name in other['domains'])
    for left, right in ((a,b), (b,a)):
        if left.get('domains') and right.get('cidrs'):
            return True  # DNS resolution is not performed during preview.
        names = set(left.get('domains', []))
        for domain in right.get('domains', []):
            if domain in names:
                return True
            if left.get('domain_match') != 'exact':
                while '.' in domain:
                    domain = domain.split('.', 1)[1]
                    if domain in names:
                        return True
    nets = [ipaddress.ip_network(n) for n in a.get('cidrs', [])]
    for value in b.get('cidrs', []):
        net = ipaddress.ip_network(value)
        if any(n.version == net.version and n.overlaps(net) for n in nets):
            return True
    return False


def backup(c):
    keys = ('id','name','enabled','target','domains','domain_match','platforms','ports','no_resolve',
            'cidrs','geosite','geoip',*FIELDS)
    rules = [{k:r[k] for k in keys if k in r} for r in c['rules'][1:-1]]
    return {'rules': rules, 'fallback': c['rules'][-1]['target']}


def restore(c, document, mapping, root):
    from . import policy
    if not isinstance(document, dict) or set(document) != {'rules','fallback'} or not isinstance(document['rules'],list):
        raise policy.Error('请选择 ViaSwitch Pro 导出的规则文件')
    # Keep the device-local rules and settings. Never import provider data or paths.
    if not isinstance(mapping, dict) or any(not isinstance(r, dict) for r in document['rules']):
        raise policy.Error('规则或出口映射无效')
    old = backup(c)
    previous_interface = c['rules'][-1].get('interface')
    rows = [dict(r, kind='domain') for r in document['rules']]
    c['rules'] = [c['rules'][0], *rows, dict(c['rules'][-1], target=document['fallback'], interface='')]
    if backup(c) != document:
        raise policy.Error('文件包含不支持的字段，请重新导出')
    for row in c['rules'][1:]:
        for key in ('target','backup'):
            name = row.get(key)
            if not isinstance(row.get(key, ''), str):
                raise policy.Error('规则出口名称无效')
            if name and name not in BLOCK:
                row[key] = mapping.get(name, name)
    policy.validate(c, root)
    policy.domain_rules(c)
    current = backup(c)
    warnings = []
    if previous_interface or old['fallback'] != current['fallback']:
        warnings.append('兜底动作或指定网卡将改变，请核对白名单')
    by_id = {r['id']: r for r in current['rules']}
    for row in old['rules']:
        if row['enabled'] and row['target'] in BLOCK and (row != by_id.get(row['id']) or row.get('use_set')):
            warnings.append('原阻断将被替换，请核对 · ' + row['name'])
    return warnings
