"""Translate a portable Mihomo profile into Shadowrocket's native config."""

import re
from pathlib import Path

from . import mobile_export
from . import subscriptions


SPECIAL_TARGETS = {
    "DIRECT",
    "PROXY",
    "TAILSCALE",
    "REJECT",
    "REJECT-DICT",
    "REJECT-ARRAY",
    "REJECT-200",
    "REJECT-IMG",
    "REJECT-TINYGIF",
    "REJECT-VIDEO",
    "REJECT-DROP",
    "REJECT-NO-DROP",
}
SUPPORTED_PROXY_TYPES = {"trojan", "vmess"}
SUPPORTED_GROUP_TYPES = {"select", "url-test"}
SUPPORTED_RULE_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "DST-PORT",
}
LOGICAL_RULE_TYPES = {"AND", "NOT", "OR"}


def _clean_name(value):
    """Return a Shadowrocket policy name without delimiter characters."""
    if not isinstance(value, str):
        raise ValueError("Shadowrocket 节点或代理组名称格式无效")
    if "\n" in value or "\r" in value:
        raise ValueError("Shadowrocket 节点或代理组名称不能为空或包含换行")
    name = re.sub(r"[=,:/#;]+", " ", value)
    name = re.sub(r"\s+", " ", name).strip()
    if not name:
        raise ValueError("Shadowrocket 节点或代理组名称不能为空或包含换行")
    # Shadowrocket canonicalizes rule policy targets to uppercase when it
    # imports a .conf file, while preserving proxy and group names. Keeping every
    # generated name uppercase prevents otherwise valid rules from becoming
    # case-mismatched references after the client's round trip.
    return name.upper()


def _option_value(value):
    """Return one unquoted native policy value or reject a structural delimiter."""
    text = str(value)
    if "," in text or "\n" in text or "\r" in text:
        raise ValueError("Shadowrocket 节点字段不能包含逗号或换行")
    return text


def _required(proxy, key):
    value = proxy.get(key)
    if value is None or value == "":
        raise ValueError("Shadowrocket 节点缺少 " + key)
    return value


def _port(proxy):
    value = proxy.get("port")
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("Shadowrocket 节点端口无效")
    return value


def _name_map(profile):
    names = {}
    used = set(SPECIAL_TARGETS)
    rows = list(profile["proxies"]) + list(profile["proxy-groups"])
    for row in rows:
        if row.get("type") == "direct":
            continue
        original = row.get("name")
        cleaned = _clean_name(original)
        if cleaned in SPECIAL_TARGETS:
            cleaned = "VIA-SWITCH " + cleaned
        if cleaned in used:
            raise ValueError("Shadowrocket 节点或代理组名称冲突")
        names[original] = cleaned
        used.add(cleaned)
    return names


def _target(name, names, direct_names):
    if name in direct_names:
        return "DIRECT"
    return names.get(name, name)


def _transport_options(proxy):
    network = proxy.get("network", "tcp")
    if network == "tcp":
        return []
    if network != "ws":
        raise ValueError("Shadowrocket 导出仅支持 TCP 和 WebSocket 传输")

    ws_options = proxy.get("ws-opts") or {}
    path = ws_options.get("path") or proxy.get("ws-path") or "/"
    headers = ws_options.get("headers") or proxy.get("ws-headers") or {}
    host = next(
        (value for key, value in headers.items() if key.lower() == "host"),
        None,
    )
    options = [
        "obfs=websocket",
        "obfs-uri=" + _option_value(path),
    ]
    if host:
        options.append("obfs-host=" + _option_value(host))
    return options


def _trojan(proxy, name):
    options = ["password=" + _option_value(_required(proxy, "password"))]
    if proxy.get("sni"):
        options.append("peer=" + _option_value(proxy["sni"]))
    if proxy.get("skip-cert-verify"):
        options.append("allowInsecure=1")
    options.extend(_transport_options(proxy))
    return (
        name
        + "=trojan,"
        + str(_required(proxy, "server"))
        + ","
        + str(_port(proxy))
        + ","
        + ",".join(options)
    )


def _vmess(proxy, name):
    cipher = proxy.get("cipher") or "auto"
    alter_id = proxy.get("alterId", proxy.get("alter-id", 0))
    tls = bool(proxy.get("tls"))
    options = [
        "password=" + _option_value(_required(proxy, "uuid")),
        "method=" + _option_value(cipher),
        "alterId=" + str(alter_id),
    ]
    if tls:
        options.append("tls=true")
    if tls and proxy.get("sni"):
        options.append("peer=" + _option_value(proxy["sni"]))
    if proxy.get("skip-cert-verify"):
        options.append("allowInsecure=1")
    options.extend(_transport_options(proxy))
    return (
        name
        + "=vmess,"
        + str(_required(proxy, "server"))
        + ","
        + str(_port(proxy))
        + ","
        + ",".join(options)
    )


def _proxy_line(proxy, name):
    proxy_type = proxy.get("type")
    if proxy_type not in SUPPORTED_PROXY_TYPES:
        raise ValueError("Shadowrocket 导出仅支持 Trojan 和 VMess 节点")
    if proxy_type == "trojan":
        return _trojan(proxy, name)
    return _vmess(proxy, name)


def _group_line(group, names, direct_names):
    group_type = group.get("type")
    if group_type not in SUPPORTED_GROUP_TYPES:
        raise ValueError("Shadowrocket 代理组仅支持 select 和 url-test")
    members = [
        _target(member, names, direct_names) for member in group.get("proxies", [])
    ]
    if not members:
        raise ValueError("Shadowrocket 代理组不能为空")
    options = []
    if group_type == "url-test":
        options.append(
            "url="
            + str(group.get("url") or "https://www.gstatic.com/generate_204")
        )
        options.append("interval=" + str(group.get("interval") or 600))
        if group.get("tolerance") is not None:
            options.append("tolerance=" + str(group["tolerance"]))
    return (
        names[group["name"]]
        + " = "
        + group_type
        + ","
        + ",".join(members + options)
    )


def _rule_lines(rules, names, direct_names):
    lines = []
    skipped = 0
    for rule in rules:
        parts = rule.split(",")
        rule_type = parts[0]
        if rule_type == "MATCH" and len(parts) >= 2:
            target = rule.removeprefix("MATCH,")
            lines.append("FINAL," + _target(target, names, direct_names))
        elif rule_type in LOGICAL_RULE_TYPES and "," in rule:
            matcher, target = rule.rsplit(",", 1)
            lines.append(matcher + "," + _target(target, names, direct_names))
        elif rule_type in SUPPORTED_RULE_TYPES and len(parts) >= 3:
            matcher, value, remainder = rule.split(",", 2)
            option = ""
            if remainder.endswith(",no-resolve"):
                remainder = remainder.removesuffix(",no-resolve")
                option = ",no-resolve"
            target = _target(remainder, names, direct_names)
            if matcher == "IP-CIDR6":
                matcher = "IP-CIDR"
            lines.append(matcher + "," + value + "," + target + option)
        else:
            skipped += 1
    if skipped:
        lines.append(
            "# 跳过 "
            + str(skipped)
            + " 条 Shadowrocket 不支持或无法无损转换的规则"
        )
    if not any(line.startswith("FINAL,") for line in lines):
        lines.append("FINAL,DIRECT")
    return lines


def render(profile):
    """Render one portable profile as a Shadowrocket compatible configuration."""
    names = _name_map(profile)
    direct_names = {
        proxy["name"]
        for proxy in profile["proxies"]
        if proxy.get("type") == "direct"
    }
    lines = [
        "# via-switch mobile export for Shadowrocket",
        "[General]",
        "ipv6 = " + str(bool(profile.get("ipv6"))).lower(),
        "dns-server = system",
        "skip-proxy = 192.168.0.0/16,10.0.0.0/8,127.0.0.1,localhost",
        "tun-excluded-routes = 10.0.0.0/8,127.0.0.0/8,"
        "172.16.0.0/12,192.168.0.0/16",
        "",
        "[Proxy]",
    ]
    lines.extend(
        _proxy_line(proxy, names[proxy["name"]])
        for proxy in profile["proxies"]
        if proxy.get("type") != "direct"
    )
    lines.extend(["", "[Proxy Group]"])
    lines.extend(
        _group_line(group, names, direct_names)
        for group in profile["proxy-groups"]
    )
    lines.extend(["", "[Rule]"])
    lines.extend(_rule_lines(profile["rules"], names, direct_names))
    return "\n".join(lines) + "\n"


def serialize(profile):
    """Serialize one portable profile as Shadowrocket configuration bytes."""
    return render(profile).encode("utf-8")


def write_profile(profile, output):
    """Write one private Shadowrocket configuration."""
    output = Path(output).expanduser().resolve()
    subscriptions.atomic_write(output, serialize(profile))
    return output


def write(config, root, interface, corporate_dns, output):
    """Compile and write one private Shadowrocket configuration."""
    return write_profile(
        mobile_export.portable_profile(
            config, root, interface, corporate_dns
        ),
        output,
    )
