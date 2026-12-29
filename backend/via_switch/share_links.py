"""Convert local proxy share links into a Clash subscription without caching URIs."""

import base64
import ipaddress
import re
from io import StringIO
from unicodedata import normalize
from urllib.parse import unquote
from uuid import UUID

from . import compiler, policy

_MAX_CHARS = 5_000_000
_MAX_LINK_CHARS = 8192
_MAX_NODES = 1000
_RESERVED_NAMES = {"PROXY", "CORPORATE", "DIRECT", "REJECT"}
_PROTOCOLS = {"vless", "trojan", "ss", "hy2", "hysteria2"}
_SS_2022_KEY_BYTES = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32,
                      "2022-blake3-chacha20-poly1305": 32}
_SS_CIPHERS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "rc4-md5", "chacha20", "chacha20-ietf", "salsa20", "xchacha20", *_SS_2022_KEY_BYTES,
}
_SECURITY = {"none", "tls", "reality"}
_FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
_BOOLS = {"1": True, "true": True, "0": False, "false": False}


def _decode(raw: str) -> str:
    if re.search(r"%(?![0-9a-fA-F]{2})", raw):
        raise policy.Error("百分号编码无效")
    value = unquote(raw, errors="strict")
    if not value.isprintable():
        raise policy.Error("节点链接包含不可见字符")
    return value


def _options(query: str) -> dict:
    options = {}
    if query:
        for pair in query.split("&"):
            key, equals, value = pair.partition("=")
            key = _decode(key)
            if not key or not equals or key in options:
                raise policy.Error("节点参数格式无效或重复")
            options[key] = _decode(value)
    return options


def _host(value: str) -> str:
    if len(value) > 254 or re.search(r"[.。．｡]{2}$", value):
        raise policy.Error("节点主机名无效")
    if value.startswith("[") and value.endswith("]") and "%" not in value:
        return str(ipaddress.IPv6Address(value[1:-1]))
    if re.fullmatch(r"[0-9.]+", value):
        return str(ipaddress.IPv4Address(value))
    return compiler.domain(value)


def _endpoint(address: str) -> tuple[str, int]:
    host, colon, port = address.rpartition(":")
    if not colon or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise policy.Error("节点端口无效")
    return _host(host), int(port)


def _boolean(value: str) -> bool:
    if value.lower() not in _BOOLS:
        raise policy.Error("节点开关参数无效")
    return _BOOLS[value.lower()]


def _base64_text(token: str) -> str:
    token = token.replace("-", "+").replace("_", "/")
    raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
    canonical = base64.b64encode(raw).decode()
    if token != canonical and token != canonical.rstrip("="):
        raise policy.Error("节点编码无效")
    return raw.decode("utf-8")


def _shadowsocks(authority: str) -> tuple[str, dict]:
    # SIP002 encodes just the userinfo. Legacy links encode the entire authority,
    # and a password inside that payload can contain literal '@', ':' and '%'.
    user, at, endpoint = authority.partition("@")
    if at:
        raw = user
        user = _decode(raw)
        if ":" not in user:
            user = _base64_text(user)
        elif "/" in raw:
            raise policy.Error("Shadowsocks 身份信息需使用百分号编码")
        endpoint = endpoint.removesuffix("/")
    else:
        user, _, endpoint = _base64_text(_decode(authority)).rpartition("@")
    method, _, password = user.partition(":")
    if method not in _SS_CIPHERS or not password.strip() or not password.isprintable():
        raise policy.Error("Shadowsocks 加密方式或密码无效")
    if method in _SS_2022_KEY_BYTES:
        for key in password.split(":"):
            if len(base64.b64decode(key, validate=True)) != _SS_2022_KEY_BYTES[method]:
                raise policy.Error("Shadowsocks 密钥长度无效")
    return endpoint, {"cipher": method, "password": password}


def _transport(node: dict, options: dict) -> None:
    network = node["network"] = options.pop("type", "tcp")
    if network == "tcp":
        if options.pop("headerType", "none") != "none":
            raise policy.Error("不支持此 TCP 伪装类型")
    elif network == "ws":
        path = options.pop("path", "/")
        if not path.startswith("/") or " " in path or "#" in path:
            raise policy.Error("WebSocket 路径无效")
        node["ws-opts"] = {"path": path}
        if "host" in options:
            host = options.pop("host")
            if ":" in host and not host.endswith("]"):
                _endpoint(host)
            else:
                _host(host)
            node["ws-opts"]["headers"] = {"Host": host}
    elif network == "grpc":
        if options.pop("mode", "gun") != "gun":
            raise policy.Error("不支持此 gRPC 模式")
        if "serviceName" in options:
            service = options.pop("serviceName")
            if not service or " " in service:
                raise policy.Error("gRPC 服务名无效")
            node["grpc-opts"] = {"grpc-service-name": service}
    else:
        raise policy.Error("不支持此传输类型")


def _reality(node: dict, options: dict) -> None:
    key = options.pop("pbk", "")
    short_id = options.pop("sid", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}=?", key) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", short_id):
        raise policy.Error("Reality 公钥或短标识无效")
    if "sni" not in options:
        raise policy.Error("Reality 需要服务器名称")
    node["reality-opts"] = {"public-key": key.rstrip("="), "short-id": short_id}
    options.setdefault("fp", "chrome")


def _secure_transport(node: dict, options: dict) -> None:
    vless = node["type"] == "vless"
    security = options.pop("security", "none" if vless else "tls")
    if vless:
        if security not in _SECURITY or options.pop("encryption", "none") != "none":
            raise policy.Error("不支持此 VLESS 加密方式")
        node["tls"] = security != "none"
        if flow := options.pop("flow", ""):
            if flow != "xtls-rprx-vision" or not node["tls"] or node["network"] != "tcp":
                raise policy.Error("仅 TLS 或 Reality 的 TCP 传输支持 Vision 流控")
            node["flow"] = flow
        if security == "none":
            return
        if security == "reality":
            _reality(node, options)
    elif security != "tls":
        raise policy.Error("Trojan 仅支持 TLS")
    if "sni" in options:
        node["servername" if vless else "sni"] = _host(options.pop("sni"))
    if "fp" in options:
        fingerprint = options.pop("fp")
        if fingerprint not in _FINGERPRINTS:
            raise policy.Error("不支持此客户端指纹")
        node["client-fingerprint"] = fingerprint
    if "alpn" in options:
        protocols = options.pop("alpn").split(",")
        if not all(re.fullmatch(r"[!-~]{1,255}", item) for item in protocols):
            raise policy.Error("ALPN 协议列表无效")
        node["alpn"] = protocols
    if _boolean(options.pop("allowInsecure", "false")):
        raise policy.Error("不支持关闭证书验证")


def _node(link: str, index: int) -> dict:
    scheme, separator, body = link.partition("://")
    kind = scheme.lower()
    if not separator or kind not in _PROTOCOLS:
        raise policy.Error("不支持此节点链接类型")
    address, fragment, tag = body.partition("#")
    name = _decode(tag) if fragment else f"{kind.upper()}-{index}"
    if not name or len(name) > 256 or name != name.strip() or "#" in tag or "://" in name or name in _RESERVED_NAMES:
        raise policy.Error("节点名称无效或与保留名称冲突")
    if not address.isprintable() or " " in address:
        raise policy.Error("节点链接包含非法字符")
    authority, _, query = address.partition("?")
    options = _options(query)
    node = {"name": normalize("NFC", name), "type": kind, "udp": _boolean(options.pop("udp", "true"))}
    if kind == "ss":
        if "plugin" in options:
            raise policy.Error("暂不支持 Shadowsocks 插件")
        endpoint, credentials = _shadowsocks(authority)
        node.update(credentials)
    else:
        user, at, endpoint = authority.partition("@")
        credential = _decode(user)
        if not at or not credential.strip() or "/" in user:
            raise policy.Error("节点身份信息无效")
        endpoint = endpoint.removesuffix("/")
        if kind == "vless":
            if str(UUID(credential)) != credential.lower():
                raise policy.Error("VLESS 节点标识无效")
            node["uuid"] = credential
        else:
            node["password"] = credential
        if kind in ("hy2", "hysteria2"):
            node["type"] = "hysteria2"
            if _boolean(options.pop("insecure", "0")):
                raise policy.Error("不支持关闭证书验证")
            if "sni" in options:
                node["sni"] = _host(options.pop("sni"))
            if options.get("obfs") == "salamander" and options.get("obfs-password"):
                node["obfs"] = options.pop("obfs")
                node["obfs-password"] = options.pop("obfs-password")
        else:
            _transport(node, options)
            _secure_transport(node, options)
    node["server"], node["port"] = _endpoint(endpoint)
    if options:
        raise policy.Error("节点链接包含不支持或不适用的参数")
    return node


def parse(text: object) -> dict:
    """Validate a batch atomically. Never expose a decoder error or link in diagnostics."""
    if not isinstance(text, str) or len(text) > _MAX_CHARS:
        raise policy.Error("节点链接文本无效或过长")
    nodes = []
    names = set()
    for number, raw in enumerate(StringIO(text, newline=None), 1):
        link = raw.strip(" \t\n")
        if not link:
            continue
        if len(link) > _MAX_LINK_CHARS or len(nodes) >= _MAX_NODES:
            raise policy.Error("单条节点链接过长或节点数量过多")
        try:
            node = _node(link, len(nodes) + 1)
        except policy.Error as exc:
            reason = str(exc)
        except ValueError:
            reason = "节点链接格式无效"
        else:
            if node["name"] in names:
                raise policy.Error(f"第 {number} 行节点名称重复")
            names.add(node["name"])
            nodes.append(node)
            continue
        raise policy.Error(f"第 {number} 行{reason}")
    if not nodes:
        raise policy.Error("请提供至少一条节点链接")
    return {"proxies": nodes, "proxy-groups": []}
