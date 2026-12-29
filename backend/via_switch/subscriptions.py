"""Validated subscription caching."""

import copy
from functools import lru_cache
import http.client
import json
import os
import ssl
import sys
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import yaml

from . import portable

AUTO_GROUP_TYPES = ("url-test", "fallback")
GROUP_PROBE_FIELDS = {"interval", "url", "lazy"}
DEFAULT_HEALTH_CHECK_INTERVAL_SECONDS = 300
DEFAULT_HEALTH_CHECK_URL = "https://www.gstatic.com/generate_204"


class Download(bytes):
    usage = None


def usage(header):
    if not isinstance(header,str) or len(header)>512:
        return None
    values = {}
    for pair in header.split(';'):
        key,_,value = pair.strip().partition('=')
        if key in ('upload','download','total','expire') and value.isascii() and value.isdigit() and len(value)<=16:
            values[key] = int(value)
    return values or None


def subscription(body):
    # Cache exact bytes, never mutable namespaced nodes. Bound retained secrets.
    if len(body) > 1024 * 1024:
        return _parse(body)
    return copy.deepcopy(_cached(bytes(body) if isinstance(body, bytearray) else body))


def _parse(body):
    return document(body)[0]


def document(body):
    try:
        data = yaml.load(bytes(body) if isinstance(body, Download) else body, Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))
    except (yaml.YAMLError, RecursionError):
        raise ValueError("订阅 YAML 无效") from None
    if not isinstance(data, dict) or not isinstance(data.get("proxies"), list) or not data["proxies"]:
        raise ValueError("订阅必须包含非空 proxies 数组")
    nodes = data["proxies"]
    if any(not isinstance(n, dict) or not isinstance(n.get("name"), str) or not isinstance(n.get("type"), str) for n in nodes):
        raise ValueError("订阅节点格式无效")
    names = [n['name'] for n in nodes]
    if len(names) != len(set(names)) or any(not n.strip() or n in ('DIRECT', 'REJECT', 'CORPORATE') for n in names):
        raise ValueError('节点名称重复、空白或使用了保留名称')
    groups = data.get("proxy-groups", [])
    if not isinstance(groups, list):
        raise ValueError("订阅代理组格式无效")
    result = {"proxies": nodes, "proxy-groups": groups}
    quota = getattr(body,'usage',None) or usage(data.get('x-via-switch-quota'))
    if quota:
        result['x-via-switch-quota'] = ';'.join(f'{key}={value}' for key,value in quota.items())
    return result, data.get('rules', [])


def cache_bytes(data):
    # Limit the expanded UTF-8 bytes, including escapes and repeated YAML aliases.
    body = bytearray()
    for piece in json.JSONEncoder(ensure_ascii=False, allow_nan=False).iterencode(data):
        body.extend(piece.encode())
        if len(body) > 5_000_000:
            raise ValueError('展开后的订阅超过 5 MB')
    return bytes(body)


_cached = lru_cache(maxsize=8)(_parse)


def passive_group(group: dict) -> dict:
    # Mihomo v1.19.29 defaults non-select groups to 300s even with interval: 0.
    # Select also accepts a subscription interval, with case-insensitive keys.
    ignored = GROUP_PROBE_FIELDS
    if group["type"] != "select":
        # A previously ignored selector option must not override the first member.
        ignored = ignored | {"default-selected"}
    result = {k: v for k, v in group.items() if str(k).casefold() not in ignored}
    result["type"] = "select"
    return result


def select_groups(data, config, *, preserve_types: bool = False):
    nodes = [n["name"] for n in data["proxies"]]
    groups = data["proxy-groups"]
    by_name = {}
    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("name"), str) or group.get("type") not in ("select", "url-test", "fallback", "load-balance"):
            raise ValueError("代理组类型不支持")
        name = group["name"]
        if name in by_name or name in nodes or name in ("DIRECT", "REJECT", "CORPORATE") or "SUB::" + name in nodes:
            raise ValueError("代理组名称冲突")
        if (not name.strip() or not isinstance(group.get('proxies'), list) or not group['proxies']
                or any(str(k).casefold() == 'use' or (v and str(k).casefold().startswith('include-all'))
                       for k, v in group.items())):
            raise ValueError('仅支持显式成员，不能动态引入其他订阅或 provider')
        normalized = copy.deepcopy(group)
        if preserve_types and normalized["type"] in AUTO_GROUP_TYPES:
            # Preserve the existing defaults for portable profiles.
            interval = normalized.get("interval")
            if type(interval) is not int or interval <= 0:
                normalized["interval"] = DEFAULT_HEALTH_CHECK_INTERVAL_SECONDS
            probe_url = normalized.get("url")
            if not isinstance(probe_url, str) or not probe_url.strip():
                normalized["url"] = DEFAULT_HEALTH_CHECK_URL
        by_name[name] = normalized
    valid = set(nodes) | set(by_name) | {"DIRECT", "REJECT"}
    for group in by_name.values():
        if any(not isinstance(n, str) or n not in valid for n in group["proxies"]):
            raise ValueError("代理组引用不存在")
    depths = {}

    def visit(name, pending):
        if name in pending:
            raise ValueError("代理组存在循环引用")
        if name not in by_name:
            return 0
        if len(pending) >= 64:
            raise ValueError('代理组嵌套不能超过 64 层')
        if name not in depths:
            depths[name] = 1 + max(visit(child, pending | {name}) for child in by_name[name]['proxies'])
        return depths[name]

    for name in by_name:
        if visit(name, set()) > 64:
            raise ValueError('代理组嵌套不能超过 64 层')
    target = config.get("target", config.get("preferred_node"))
    if target not in valid:
        raise ValueError("代理出口不存在，请先执行 nodes 查看完整名称")
    selected = set()

    def choose(name):
        if name not in by_name or name in selected:
            return
        selected.add(name)
        group = by_name[name]
        members = group["proxies"]
        if group["type"] == "select":
            member = config.get("selections", {}).get(name, members[0])
            if member not in members:
                raise ValueError("代理组选项无效，请先执行 nodes 查看组和成员")
            members.remove(member)
            members.insert(0, member)
            choose(member)
        else:
            for member in members:
                choose(member)

    choose(target)
    for group in by_name.values():
        group["name"] = "SUB::" + group["name"]
        group["proxies"] = ["SUB::" + item if item in by_name else item for item in group["proxies"]]
    # Resolve nested selections with the original types before disabling probes.
    groups = list(by_name.values()) if preserve_types else [passive_group(g) for g in by_name.values()]
    return ("SUB::" + target if target in by_name else target), groups


def _ascii_https_url(url):
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValueError("订阅地址必须使用 HTTPS")
    parts = urlsplit(url)
    if parts.hostname and not parts.hostname.isascii():
        host = parts.hostname.rstrip(".。．｡").encode("idna").decode("ascii").lower()
        netloc = host if parts.port is None else f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return url


class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise ValueError("拒绝 HTTPS 降级重定向")
        return super().redirect_request(req, fp, code, msg, headers, _ascii_https_url(newurl))


def download_context():
    context = ssl.create_default_context()
    # The frozen OpenSSL defaults can point into the build machine's Python.
    if portable.is_darwin() and getattr(sys, "frozen", False):
        context.load_verify_locations(cafile="/etc/ssl/cert.pem")
    return context


def download(url, *, limit=5_000_000):
    url = _ascii_https_url(url)
    opener = urllib.request.build_opener(
        HTTPSRedirect(), urllib.request.HTTPSHandler(context=download_context())
    )
    request = urllib.request.Request(url, headers={"User-Agent": "Clash.Meta/via-switch"})
    try:
        with opener.open(request, timeout=30) as response:
            body = Download(response.read(limit + 1))
            body.usage = usage(response.headers.get('Subscription-Userinfo'))
    except http.client.HTTPException as exc:
        raise OSError("远程响应中断或格式无效：" + type(exc).__name__) from exc
    if len(body) > limit:
        raise ValueError(f"远程内容超过 {limit:,} 字节限制")
    return body


def atomic_write(path, body):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".update-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        # Under sudo the caller keeps sharing this data root unprivileged.
        portable.owned(path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def update(source, root):
    body = download(source["url"])
    data = subscription(body)
    select_groups(data, {"target": data["proxies"][0]["name"]})
    atomic_write(root / source["cache"], body)
    return data
