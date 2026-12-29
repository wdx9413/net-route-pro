"""Preview and commit one bounded subscription snapshot, without importing host settings."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import secrets
import time
from typing import NamedTuple

from . import access, application, geodata, import_rules, policy, share_links, subscriptions


class Pending(NamedTuple):
    digest: str
    expires: float
    signature: bytes
    config: dict
    source: dict
    body: bytes


def _load(kind, text):
    if kind not in ("yaml", "links", "https") or not isinstance(text, str) or not text.strip():
        raise policy.Error("请选择导入方式并填写内容")
    if kind == "links":
        return "", share_links.parse(text), []
    url = policy.https(text.strip()) if kind == "https" else ""
    raw = subscriptions.download(url) if url else text.encode()
    data, rules = subscriptions.document(raw)
    return url, data, rules


def _source(c, payload, url, data, nonce):
    source_id = payload["source_id"]
    if source_id:
        source = next((s for s in c["subscriptions"] if s["id"] == source_id), None)
        if source is None:
            raise policy.Error("待替换的订阅不存在")
    else:
        source = {"id": "sub-" + nonce}
        c["subscriptions"].append(source)
    nodes = [n["name"] for n in data["proxies"]]
    groups = [g["name"] for g in data["proxy-groups"]]
    members = nodes + groups
    if len(set(members)) != len(members) or any(
        not n.strip() or n in ("DIRECT", "REJECT", "CORPORATE") for n in members
    ):
        raise policy.Error("分组或节点重名、空白或使用了保留名称")
    target = source.get("target")
    if target not in members:
        target = "PROXY" if "PROXY" in groups else nodes[0]
    source.update(
        name=payload["name"].strip(),
        local=not url,
        url=url,
        target=target,
        selections=source.get('selections', {}),
        cache=f"cache/import-{nonce}.yaml",
    )
    # An override may select a different group on this same source. Preserve valid choices.
    for outlet in c.get("exits", []):
        if outlet["id"] == source["id"]:
            if outlet["source"] != source["id"]:
                raise policy.Error("同名出口正在使用其他订阅，请先修改出口或新建订阅")
            if outlet["target"] not in members:
                outlet.update(target=target, selections={})
            source["target"] = outlet["target"]
    for outlet in [source, *[e for e in c.get('exits', []) if e.get('source') == source['id']]]:
        try:
            subscriptions.select_groups(data, outlet)
        except ValueError:
            raise policy.Error('分组成员或原出口选择已失效，请检查订阅，或新建订阅后重新选择出口') from None
    return source, members


def _forwarding_members(data):
    # Only explicitly forwarding members qualify. Unknown nodes and mixed reject groups stay strict.
    allowed = policy.independent_nodes(data) | {'DIRECT'}
    while True:
        eligible = {g['name'] for g in data['proxy-groups'] if set(g['proxies']) <= allowed}
        if eligible <= allowed:
            return allowed
        allowed.update(eligible)


def _add_rules(c, source, members, lines, nonce, *, warnings=None, skippable=frozenset(), skip_invalid_domains=False):
    # Match each imported group to a distinct outlet. Never use an unrelated local outlet by name.
    pool = c['mihomo'].get('smart_nodes', {}).get(source['id'])
    destinations = {
        name: (source['id'] if name == source['target'] and not pool else f'out-{nonce}-{i}')
        for i, name in enumerate(members)
    }
    if 'REJECT-DROP' in destinations:
        raise policy.Error('节点或分组与阻断动作 REJECT-DROP 重名，无法导入规则')
    targets = {"DIRECT": "DIRECT", **destinations, "REJECT": "REJECT", "REJECT-DROP": "REJECT-DROP"}
    rows, fallback = import_rules.translate(lines, targets, warnings=warnings, skippable=skippable,
                                             skip_invalid_domains=skip_invalid_domains)
    used = {r["target"] for r in rows} | {fallback}
    for name, target in destinations.items():
        if target in used and target != source["id"]:
            c.setdefault("exits", []).append(
                {
                    "id": target,
                    "name": name,
                    "type": "proxy",
                    "source": source["id"],
                    "target": name,
                    "selections": {},
                    "dns_mode": "custom",
                    "dns_servers": c["dns"]["public_servers"].copy(),
                }
            )
    for index, row in enumerate(rows):
        row["id"] = f"rule-{nonce}-{index}"
    c["rules"][1:1] = rows
    if fallback:
        policy.fallback_rule(c).update(target=fallback, interface="")
    return rows, fallback


def _describe(row):
    key = next(k for k in ("domains", "cidrs", "geosite", "geoip", "ports") if row.get(k))
    label = key.upper() if key in ("geoip", "geosite") else row["name"]
    return label + " · " + "、".join(map(str, row[key])) + (" · no-resolve" if row.get("no_resolve") else "")


def _preview(store, payload, signature, c):
    setup = payload['kind'] in ('setup','setup_test')
    if setup:
        sources = c['subscriptions']
        if (len(sources) != 1 or sources[0]['id'] != 'primary' or payload['source_id'] != 'primary'
                or sources[0]['url'] != 'https://example.invalid/subscription' or sources[0]['target']
                or policy.cache_path(store.root, sources[0]['cache']).exists() or payload['include_rules']
                or any(o.get('source') == 'primary' for o in c.get('exits', []))
                or 'primary' in c.get('removed_exits', [])):
            raise policy.Error('已有订阅或自定义出口，请使用普通导入，避免覆盖原配置')
    url, data, rules = _load('https' if setup else payload["kind"], payload["content"])
    if setup:
        independent = policy.independent_nodes(data)
        candidates = [(i,n['name']) for i,n in enumerate(data['proxies']) if n['name'] in independent
                      and not n.get('skip-cert-verify') and not re.search(r'剩余流量|套餐到期|到期时间|订阅更新|重置时间|流量重置|官网地址|expire|traffic left', n['name'], re.I)][:4]
        if not candidates:
            raise policy.Error('没有适合自动选择的独立节点。请检查 Clash 地址及证书校验设置，或改用其他导入方式')
        sources[0].update(target=candidates[0][1], selections={})
        c['setup_done'] = True
    body = subscriptions.cache_bytes(data)
    nonce = secrets.token_hex(8)
    previous = c['rules'][1:-1]
    old_fallback = c['rules'][-1]['target']
    old_choices = {o['id']:o['target'] for o in policy.outlets(c) if o['type'] == 'proxy'}
    source, members = _source(c, payload, url, data, nonce)
    rows, fallback = [], None
    warnings = []
    if payload["include_rules"] is True:
        rows, fallback = _add_rules(c, source, members, rules, nonce, warnings=warnings,
                                    skippable=_forwarding_members(data),
                                    skip_invalid_domains=payload.get("skip_invalid_domains") is True)
    policy.validate(c, store.root, pending={source["id"]: data})
    outlets = policy.outlets(c)
    names = {x['id']: f"{x['name']}（{'代理' if x['type'] == 'proxy' else '直连'} · {x['id']}）" for x in outlets}
    names.update({'REJECT': '拒绝访问', 'REJECT-DROP': '静默丢弃'})
    for outlet in outlets:
        if outlet.get("source") == source["id"]:
            policy.check_pool(data, c["mihomo"].get("smart_nodes", {}).get(outlet["id"], []))
    nodes, groups = policy.namespaced(source, data)
    test = {
        "proxies": nodes,
        "proxy-groups": [subscriptions.passive_group(g) for g in groups],
        "rules": ["MATCH,DIRECT"],
        "tun": {"enable": False},
        "dns": {"enable": False},
    }
    if any(row.get("geoip") or row.get("geosite") for row in rows):
        test.update(geodata.probe(c))
    store.check(test, c["mihomo"]["binary"])
    measurement = None
    if payload['kind'] == 'setup_test':
        with store.probes.session(source['id'],hashlib.sha256(body).digest(),data,c['dns']['direct_servers'],store.probe_interface()) as request:
            def measure(pair):
                index,name = pair
                samples = store._measure(request,f"primary:n{index} {name}",True)['samples']
                valid = sorted(x for x in samples if type(x) is int)
                if len(valid)==3:
                    return valid[1],valid[-1],index,name
            with ThreadPoolExecutor(max_workers=2) as pool:
                best = min(filter(None,pool.map(measure,candidates)),default=None)
        if not best:
            raise policy.Error('候选节点都未连续成功 3 次，请重试或取消测速后手动选择')
        source['target'] = best[-1]
        policy.validate(c,store.root,pending={source['id']:data})
        measurement = dict(count=len(candidates),median=best[0])
    pending = Pending(secrets.token_hex(24), time.monotonic() + 300, signature, c, source, body)
    warnings.extend(access.conflicts(c, previous, rows))
    if fallback and fallback != old_fallback:
        warnings.insert(0, '原白名单兜底将被替换' if old_fallback in access.BLOCK else '未匹配流量的出口将改变')
    for outlet in outlets:
        if outlet.get('source') == source['id'] and outlet.get('backup_node'):
            warnings.append(f"出口「{outlet['name']}」将沿用新订阅的同名备用节点「{outlet['backup_node']}」，请核实服务商和线路")
        if outlet['id'] in old_choices and old_choices[outlet['id']] and outlet['target'] != old_choices[outlet['id']]:
            warnings.append('原节点或分组失效，将重新选择 · ' + outlet['name'])
    preview = {
        'warnings': warnings,
        'measurement': measurement,
        "nodes": len(nodes),
        "groups": len(data["proxy-groups"]),
        "target": source["target"],
        "digest": pending.digest,
        "rules": [{"match": _describe(row), "target": names[row["target"]]} for row in rows],
        "fallback": names[fallback] if fallback else "",
    }
    with store.lock:
        store.pending_import = pending
    return {"preview": preview}


def run(store, payload):
    fields = ("revision", "name", "source_id", "kind", "content", "include_rules")
    signature = hashlib.sha256(json.dumps([payload[k] for k in fields] + [payload.get("skip_invalid_domains") is True]).encode()).digest()
    with store.transaction():
        if payload["revision"] != store.revision():
            raise application.Conflict("配置已变化，请刷新后重新预览")
        if payload["op"] == "import":
            pending = getattr(store, "pending_import", None)
            if (
                not pending
                or pending.digest != payload.get("digest")
                or pending.signature != signature
                or time.monotonic() >= pending.expires
            ):
                raise application.Conflict("预览已失效或导入内容已变化，请重新预览")
            path = policy.cache_path(store.root, pending.source["cache"])
            subscriptions.atomic_write(path, pending.body)
            try:
                store.save(pending.config)
            except Exception:
                path.unlink(missing_ok=True)
                raise
            store.pending_import = None
            return {"message": "订阅已导入。运行中请点击“应用”，否则下次启动生效。"}
        c = store.config()
    # No lock during remote download or the offline core check. Confirm checks the revision again.
    return _preview(store, payload, signature, c)
