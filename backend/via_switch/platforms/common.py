"""Shared behavior used by the host network adapters."""

from .. import compiler, policy


def discover(config, rows):
    if not rows:
        raise policy.Error('没有可用的默认网络出口')
    name = config['network']['interface']
    if len(rows) != 1 or (name != 'auto' and name != rows[0]['name']):
        raise policy.Error('请选择当前物理默认出口，或将 network.interface 设为 auto')
    configured = config['dns']['corporate_servers']
    discovered = rows[0].get('dns', []) if config['dns']['discover_from_wifi'] else []
    servers = configured or compiler.usable_dns_servers(discovered)
    if not servers:
        raise policy.Error('未发现可用的上游 DNS，请填写 dns.corporate_servers')
    return rows[0]['name'], servers


def network_choices(rows, supports_system):
    choices = [{'id': 'auto', 'label': '自动选择物理默认出口', 'interface': 'auto', 'service': 'default'}] + [
        {'id': row['name'], 'label': row['name'], 'interface': row['name'], 'service': 'default'} for row in rows]
    if supports_system:
        choices.append({'id': 'system', 'label': '跟随系统网络（含 VPN）', 'interface': 'system', 'service': 'system'})
    return choices
