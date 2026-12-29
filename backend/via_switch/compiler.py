"""Rules and DNS compilation, independent of CLI parsing."""
import ipaddress
import re
from urllib.parse import urlsplit
from . import portable
from . import subscriptions as imports
WINDOWS_TUN_DEVICE = 'via-switch-tun'
PRIVATE_SNIFF_SKIP_CIDRS = (
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)


def domain(value):
    value = value.lower().rstrip(".。．｡")
    if not value.isascii():
        if any(not label or label.startswith("-") or label.endswith("-") for label in re.split(r"[.。．｡]", value)):
            raise ValueError("域名标签格式错误")
        try:
            value = value.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("域名后缀格式错误，请填写不带星号的域名") from exc
    if len(value) > 253 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value):
        raise ValueError("域名后缀格式错误，请填写不带星号的域名")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in value.split(".")):
        raise ValueError("域名标签格式错误")
    return value


def usable_dns_servers(addresses):
    """Keep usable IP upstreams from automatic OS discovery, excluding local resolvers."""
    servers = []
    for address in addresses or []:
        try:
            parsed = ipaddress.ip_address(address)
        except (TypeError, ValueError):
            continue
        if parsed.is_loopback or parsed.is_unspecified or parsed.is_multicast:
            continue
        normalized = str(parsed)
        if normalized not in servers:
            servers.append(normalized)
    return servers


def upstream(address, interface):
    """Nameserver 条目：IPv6 字面量必须加方括号和端口，Mihomo 会拒绝 "fe80::1#WLAN"（too many colons）。

    IPv4 和 DoH 地址保持原样（Mihomo 对它们默认 53 端口），只有 IPv6 字面量需要补成 [地址]:53。
    """
    try:
        literal = ipaddress.IPv6Address(address)
    except ValueError:
        return address + "#" + interface
    return "[" + str(literal) + "]:53#" + interface


def valid_doh(value, *, custom=False):
    if not isinstance(value, str) or not value.startswith('https://') or any(ch.isspace() for ch in value):
        return False
    if not custom and not re.fullmatch(r"https://[A-Za-z0-9.:-]+/dns-query", value):
        return False
    try:
        url = urlsplit(value)
        if not url.hostname or url.netloc.endswith(':') or url.port == 0 or '@' in url.netloc or '#' in value:
            return False
        if ':' in url.hostname:
            return bool(ipaddress.IPv6Address(url.hostname))
        return bool(domain(url.hostname))
    except ValueError:
        return False


def _valid_direct_dns(value):
    if not isinstance(value, str):
        return False
    if valid_doh(value):
        return True
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)


def compile_config(config, nodes, interface, corporate_dns, groups=None, *, preserve_group_types=False):
    if not isinstance(interface, str) or interface == 'auto' or not 1 <= len(interface) <= 100 or any(ord(c) < 32 for c in interface):
        raise ValueError("请指定有效的物理网卡名称")
    if not corporate_dns:
        raise ValueError("未取得公司 DNS，拒绝生成接管配置")
    servers = []
    for address in corporate_dns:
        ip = ipaddress.ip_address(address)
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            raise ValueError("公司 DNS 必须是可用的上游 IP，不能指向本机")
        servers.append(str(ip))
    routing = config["routing"]
    corporate = [domain(item) for item in routing["corporate_domain_suffixes"]]
    direct = [domain(item) for item in routing["direct_domain_suffixes"]]
    if any(a == b or a.endswith("." + b) or b.endswith("." + a) for a in corporate for b in direct):
        raise ValueError("公司域名与普通直连域名不能重叠")
    local = [domain(item) for item in routing["loopback_domain_suffixes"]]
    if local != ["localhost"]:
        raise ValueError("本机回环域名固定为 localhost")
    proxied = [domain(item) for item in routing["proxy_domain_suffixes"]]
    if any(a == b or a.endswith("." + b) or b.endswith("." + a) for a in corporate + direct + local for b in proxied):
        raise ValueError("直连与代理域名后缀不能重叠")
    if routing["default"] not in ("DIRECT", "PROXY"):
        raise ValueError("默认出口只能为 DIRECT 或 PROXY")
    if config["dns"]["corporate_public_fallback"] is not False:
        raise ValueError("公司域名不允许回退到公共 DNS")
    names = [node["name"] for node in nodes]
    if len(set(names)) != len(names) or any(name in ("PROXY", "CORPORATE", "DIRECT", "REJECT") for name in names):
        raise ValueError("节点名称重复或与保留名称冲突")
    selected, proxy_groups = imports.select_groups(
        {"proxies": nodes, "proxy-groups": groups or []}, config["proxy"], preserve_types=preserve_group_types
    )
    for key in ("mixed_port", "dns_port"):
        port = config["mihomo"][key]
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("端口必须是 1 到 65535 的整数")
    if config["mihomo"]["mixed_port"] == config["mihomo"]["dns_port"]:
        raise ValueError("代理端口和 DNS 端口不能相同")
    public = config["dns"]["public_servers"]
    if not public or any(not valid_doh(item) for item in public):
        raise ValueError("公共 DNS 必须是 HTTPS DNS 查询地址")
    domestic = config["dns"]["direct_servers"]
    if not domestic or any(not _valid_direct_dns(item) for item in domestic):
        raise ValueError("国内 DNS 必须是有效 IP 或 HTTPS DNS 查询地址")
    # Ordered DNS rule sets share exactly the same precedence as traffic routing.
    ordered = ["DOMAIN-SUFFIX,localhost,DIRECT", "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR6,::1/128,DIRECT,no-resolve"]
    ordered += ["DOMAIN-SUFFIX," + item + ",CORPORATE" for item in corporate]
    ordered += ["DOMAIN-SUFFIX," + item + ",DIRECT" for item in direct]
    ordered += ["DOMAIN-SUFFIX," + item + ",PROXY" for item in proxied]
    # Bind corporate DNS directly to the adapter: UDP via a named direct proxy
    # timed out against the real corporate resolver while interface-bound UDP worked.
    policy = {"+." + item: [upstream(address, "DIRECT") for address in domestic] for item in direct}
    policy.update({"+." + item: [upstream(address, interface) for address in servers] for item in corporate})
    policy["+.localhost"] = "rcode://name_error"
    policy.update({"+." + item: [upstream(address, "PROXY") for address in public] for item in proxied})
    rules = ordered + ["MATCH," + routing["default"]]
    # 无 IPv6 环境下默认关闭 ipv6，避免翻倍 AAAA 查询与建连回退延迟；
    # Windows 因 fake-ip 仅生成 IPv4 地址，始终关闭。
    ipv6_option = config["mihomo"].get("ipv6", False)
    if type(ipv6_option) is not bool:
        raise ValueError("mihomo.ipv6 必须是布尔值")
    ipv6 = ipv6_option and not portable.is_windows()
    mtu = config["mihomo"].get("mtu", 1500)
    sniff = config["mihomo"].get("sniffer", True)
    if type(mtu) is not int or not 1280 <= mtu <= 9000 or type(sniff) is not bool:
        raise ValueError("MTU 必须为 1280 到 9000 的整数，sniffer 必须是布尔值")
    return {
        "mode": "rule", "log-level": "warning", "allow-lan": False,
        "bind-address": "127.0.0.1", "mixed-port": config["mihomo"]["mixed_port"],
        "tcp-concurrent": True,
        "ipv6": ipv6, "interface-name": interface,
        "sniffer": {
            "enable": sniff,
            "force-dns-mapping": True,
            "parse-pure-ip": False,
            "override-destination": False,
            "sniff": {
                "HTTP": {"ports": [80, 8080]},
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]},
            },
            "skip-domain": ["Mijia Cloud", "+.push.apple.com"],
            "skip-dst-address": list(PRIVATE_SNIFF_SKIP_CIDRS),
        },
        "tun": {"enable": True, "stack": "system", "mtu": mtu, "auto-route": True,
                **({'device': WINDOWS_TUN_DEVICE} if portable.is_windows() else {}),
                "strict-route": not portable.is_darwin(),
                "auto-detect-interface": False, "dns-hijack": ["any:53", "tcp://any:53"]},
        "dns": {"enable": True, "listen": "127.0.0.1:" + str(config["mihomo"]["dns_port"]),
                "ipv6": ipv6, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
                "fake-ip-filter": ["+." + item for item in corporate + local],
                "nameserver-policy": policy,
                "nameserver": [upstream(address, "DIRECT") for address in domestic] if routing["default"] == "DIRECT" else [upstream(address, "PROXY") for address in public],
                "proxy-server-nameserver": [upstream(address, "DIRECT") for address in domestic]},
        "hosts": {"localhost": ["127.0.0.1", "::1"], "*.localhost": ["127.0.0.1", "::1"]},
        "proxies": [{"name": "CORPORATE", "type": "direct", "interface-name": interface}] + nodes,
        "proxy-groups": [{"name": "PROXY", "type": "select", "proxies": [selected]}] + proxy_groups,
        "rules": rules,
    }
