"""Compile a portable Mihomo profile for mobile clients."""

import copy
from pathlib import Path

import yaml

from . import policy
from . import subscriptions


DESKTOP_ONLY_KEYS = (
    "bind-address",
    "external-controller",
    "interface-name",
    "profile",
    "secret",
    "sub-rules",
    "tun",
    "x-via-switch-system",
)


def mobile_policy(config):
    """Use the physical network directly where the desktop follows system VPN routes."""
    if any(r.get('processes') or r.get('interface_when') or r.get('scene') or r.get('expires_at') for r in config['rules'] if r['enabled']):
        raise policy.Error('移动端无法保证桌面进程、网卡、场景和有效期条件生效，请停用相关规则后导出')
    mobile = copy.deepcopy(config)
    system_targets = {
        outlet["id"]
        for outlet in mobile.get("exits", [])
        if outlet.get("type") == "direct"
        and outlet.get("interface") == "system"
        and outlet.get("id") != "CORPORATE"
    }
    for rule in mobile["rules"]:
        if rule.get("target") in system_targets:
            rule["target"] = "DIRECT"
    if system_targets and "removed_exits" in mobile:
        mobile["removed_exits"] = [eid for eid in mobile["removed_exits"] if eid != "DIRECT"]
    fallback = next(rule for rule in mobile["rules"] if rule.get("kind") == "fallback")
    fallback["interface"] = ""
    return mobile


def without_interface_binding(value, interface):
    """Remove a desktop network-interface suffix from a Mihomo DNS upstream."""
    if isinstance(value, list):
        return [without_interface_binding(item, interface) for item in value]
    if isinstance(value, str) and value.endswith("#" + interface):
        return value.removesuffix("#" + interface)
    return value


def portable_profile(config, root, interface, corporate_dns):
    """Compile and strip settings owned by the desktop TUN supervisor."""
    if config.get('environment_route'):
        raise policy.Error('环境调整依赖桌面核验，导出手机配置前请在环境检测中恢复原始选路')
    result = policy.compile(
        mobile_policy(config), Path(root), interface, corporate_dns, "mobile-export",
        compact_domains=False, preserve_group_types=True,
    )
    for key in DESKTOP_ONLY_KEYS:
        result.pop(key, None)
    result["proxies"] = [
        {key: value for key, value in proxy.items() if key != "interface-name"}
        for proxy in result["proxies"]
    ]
    dns = result["dns"]
    dns.pop("listen", None)
    dns["nameserver"] = without_interface_binding(dns["nameserver"], interface)
    dns["proxy-server-nameserver"] = without_interface_binding(
        dns["proxy-server-nameserver"], interface
    )
    dns["nameserver-policy"] = {
        name: without_interface_binding(value, interface)
        for name, value in dns["nameserver-policy"].items()
    }
    return result


def serialize(profile):
    """Serialize one portable profile as private-file YAML bytes."""
    return yaml.safe_dump(
        profile,
        allow_unicode=True,
        sort_keys=False,
        width=1000,
    ).encode("utf-8")


def write_profile(profile, output):
    """Write one private YAML profile and return its resolved path."""
    output = Path(output).expanduser().resolve()
    body = serialize(profile)
    subscriptions.atomic_write(output, body)
    return output


def write(config, root, interface, corporate_dns, output):
    """Compile and write one private YAML file."""
    return write_profile(
        portable_profile(config, root, interface, corporate_dns),
        output,
    )
