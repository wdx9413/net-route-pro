"""将 Clash 的有序规则转换为尚未分配标识的分流规则和可选兜底出口。"""

import ipaddress
import re

from . import access, compiler, policy

_MATCHERS = {
    'DOMAIN': ('domains', '精确域名'),
    'DOMAIN-KEYWORD': ('domains', '域名关键词'),
    'DOMAIN-SUFFIX': ('domains', '域名后缀'),
    'IP-CIDR': ('cidrs', 'IPv4 网段'),
    'IP-CIDR6': ('cidrs', 'IPv6 网段'),
    'DST-PORT': ('ports', '目标端口'),
    'GEOIP': ('geoip', 'IP 地址集合标签'),
    'GEOSITE': ('geosite', '域名集合标签'),
}
_NETWORKS = {'IP-CIDR', 'IP-CIDR6'}
_DOMAIN_MODES = {matcher: mode for mode, matcher in policy.DOMAIN_MATCHERS.items()}
_GEO_MATCHERS = {'GEOIP', 'GEOSITE'}
_IP_FIELDS = {'cidrs', 'geoip'}
_LIMITED_FIELDS = {'ports', 'geoip', 'geosite'}
_MAX_TERMS_PER_FIELD = 100


class InvalidForwardDomain(policy.Error):
    """A malformed domain with a verified forwarding destination can be skipped on retry."""


def _value(matcher, text):
    if matcher in _NETWORKS:
        # ipaddress 还接受裸地址、接口作用域和点分掩码，Clash 的 CIDR 只接受前缀长度。
        if not re.fullmatch(r'[0-9a-fA-F:.]+/[0-9]{1,3}', text):
            raise ValueError
        network = ipaddress.IPv6Network if matcher == 'IP-CIDR6' or ':' in text else ipaddress.IPv4Network
        return str(network(text, strict=False))
    if matcher == 'DOMAIN-KEYWORD':
        return policy.domain_keyword(text)
    if matcher == 'DST-PORT':
        if '-' in text:
            access.port_bounds(text)
            return text
        if not re.fullmatch(r'[0-9]{1,5}', text):
            raise ValueError
        port = int(text)
        if not 1 <= port <= 65535:
            raise ValueError
        return port
    if matcher in _GEO_MATCHERS:
        if not policy.GEO_TAG.fullmatch(text):
            raise ValueError
        return text.casefold()
    return compiler.domain(text)


def _target(name, targets, number):
    target = targets.get(name) if isinstance(targets, dict) else None
    if not name or not isinstance(target, str) or not target.strip():
        raise policy.Error(f'第 {number} 行的规则出口不存在')
    return target


def translate(lines: object, targets: object, *, warnings=None, skippable=frozenset(), skip_invalid_domains=False) -> tuple[list[dict], str | None]:
    if not isinstance(lines, list) or not lines:
        raise policy.Error('第 1 行缺失，导入规则必须是非空列表')
    rows = []
    previous = None
    adapted = []
    skipped = []
    for number, line in enumerate(lines, 1):
        if not isinstance(line, str) or not line.strip() or '\n' in line or '\r' in line:
            raise policy.Error(f'第 {number} 行格式无效，请填写单行规则')
        matcher, *parts = (part.strip() for part in line.split(',', 3))
        if matcher == 'MATCH':
            if number != len(lines) or len(parts) != 1:
                raise policy.Error(f'第 {number} 行的 MATCH 必须放在末尾且只指定一个出口')
            fallback = _target(parts[0], targets, number)
            break
        if matcher not in _MATCHERS:
            raise policy.Error(f'第 {number} 行的规则类型不支持')
        if len(parts) < 2:
            raise policy.Error(f'第 {number} 行格式无效，需指定匹配值和出口')
        text, name, *options = parts
        field, label = _MATCHERS[matcher]
        if options and (field not in _IP_FIELDS or options != ['no-resolve']):
            raise policy.Error(f'第 {number} 行的选项无效，仅 IP 规则支持 no-resolve')
        target = _target(name, targets, number)
        try:
            value = _value(matcher, text)
        except ValueError:
            if (name in skippable and warnings is not None and matcher in ('DOMAIN', 'DOMAIN-SUFFIX')
                    and target not in access.BLOCK):
                if not skip_invalid_domains:
                    raise InvalidForwardDomain(f'第 {number} 行的{label}无效') from None
                skipped.append(str(number))
                continue
            raise policy.Error(f'第 {number} 行的{label}无效') from None

        if matcher == 'IP-CIDR' and ':' in text:
            matcher = 'IP-CIDR6'
            label = _MATCHERS[matcher][1]
            adapted.append(f'第 {number} 行 {text} → {value}')
        # 仅合并连续同类条件。端口与其他条件放在同一条规则时会被编译为 AND。
        no_resolve = bool(options)
        key = matcher, target, no_resolve
        if key != previous or (field in _LIMITED_FIELDS and len(rows[-1][field]) == _MAX_TERMS_PER_FIELD):
            row = {'name': f'{label}（导入第 {number} 行）', 'kind': 'domain', 'enabled': True,
                       'target': target, 'domains': [], 'cidrs': [], 'domain_match': _DOMAIN_MODES.get(matcher, 'suffix')}
            if field in _IP_FIELDS:
                row['no_resolve'] = no_resolve
            rows.append(row)
            previous = key
        rows[-1].setdefault(field, []).append(value)
    else:
        fallback = None
    if skipped:
        if not rows:
            raise policy.Error('跳过无效域名后没有可导入的匹配规则，请检查订阅')
        warnings.append('已跳过格式无效的放行域名规则，第 ' + '、'.join(skipped) + ' 行。这些地址将继续匹配后续规则。')
    if adapted and warnings is not None:
        warnings.append(f'{len(adapted)} 条 IP-CIDR 含 IPv6，已按 IP-CIDR6 解析，保留原前缀长度。'
                        '请核对实际范围，单个 IPv6 地址应使用 /128。' + '、'.join(adapted[:5]))
    return rows, fallback
