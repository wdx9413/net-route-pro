"""Local environment checks, explicit adjustments and monitored outlet selection."""

import ipaddress
import itertools
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from . import access, egress, policy, portable, subscriptions
from . import environment_host as host
from .application import Conflict
from .egress import ERRORS

location = egress.location
ADJUSTMENTS = (*host.HOST_NAMES, "language", "rtc")
DEFAULT = {
    "country": "",
    "scope": "split",
    "exit": "",
    "mode": "notify",
    "watch": False,
}


def eligible(route, row):
    return bool(
        row
        and row.get("country") == route["country"]
        and (route["mode"] != "ip" or egress.digest(row["ip"]) == route["pin"])
    )


def options(payload, c):
    item = {key: payload.get(key, default) for key, default in DEFAULT.items()}
    exits = [o["id"] for o in policy.outlets(c) if o["type"] == "proxy"]
    if (
        item["scope"] not in ("split", "all")
        or item["mode"] not in ("notify", "ip", "country")
        or type(item["watch"]) is not bool
        or item["country"] not in ("", *host.REGIONS)
        or item["exit"] not in ["", *exits]
    ):
        raise policy.Error("环境选项已失效，请重新选择")
    return item


def network_interfaces(state):
    path = state / "network.json"
    context = json.loads(path.read_bytes()) if path.exists() else {}
    interfaces = {context.get("interface")}
    interfaces.update(r["interface"] for r in (context.get("system") or {}).get("routes", []))
    return interfaces


def service_plan(c, state, custom="", *, extra=False, selected=None):
    interfaces = network_interfaces(state)
    proxies = {o["id"] for o in policy.outlets(c) if o["type"] == "proxy"}
    core = egress.probe_core
    if custom:
        services = {"自定义": [custom]}
    else:
        services = {"Claude": core.CLAUDE_EXTRA} if extra else core.SERVICES
    rows = []
    for name, domains in services.items():
        if selected is not None and name not in selected:
            continue
        for domain in domains:
            hit = access.preview(c, {"host": domain}, portable.system(), interfaces, decision=True)
            key = hit.get("target")
            rows.append(
                {
                    "service": name,
                    "host": domain,
                    "rule": hit.get("rule", ""),
                    "pending": hit.get("pending"),
                    "purpose": core.CLAUDE_EXTRA.get(domain, "") if extra else "",
                    "blocked": not key or key in access.BLOCK,
                    "label": hit.get("label", "待确认"),
                    "exit": key if key in proxies else "",
                }
            )
    return rows


# Country-level reference only. Physical location, organizations, territories and
# subnational exclusions cannot be determined from the proxy IP.
# https://www.anthropic.com/legal/supported-regions (2026-12-30)
_CLAUDE_REGIONS = (
    "AL DZ AD AO AG AR AM AU AT AZ BS BH BD BB BE BZ BJ BT BO BA BW BR BN BG BF BI CV KH "
    "CM CA CF TD CL CO KM CG CD CR CI HR CY CZ DK DJ DM DO EC EG SV GQ ER EE SZ ET FJ FI "
    "FR GA GM GE DE GH GR GD GT GN GW GY HT HN HU IS IN ID IQ IE IL IT JM JP JO KZ KE KI "
    "KW KG LA LV LB LS LR LY LI LT LU MG MW MY MV ML MT MH MR MU MX FM MD MC MN ME MA MZ "
    "NA NR NP NL NZ NI NE NG MK NO OM PK PW PS PA PG PY PE PH PL PT QA RO RW KN LC VC WS "
    "SM ST SA SN RS SC SL SG SK SI SO SB ZA KR SS ES LK SD SR SE CH TW TJ TZ TH TL TG TO "
    "TT TN TR TM TV UG AE GB US UY UZ VU VA VN ZM ZW"
)
LISTED = frozenset(_CLAUDE_REGIONS.split())


def can_probe(row, specified):
    return not row["blocked"] if specified else bool(row["exit"])


def routing_review(c, store, selected):
    """Compare destinations predicted by two rule sets, never claim a live connection."""
    core = egress.probe_core
    hosts = [name for service in selected for name in core.SERVICES[service]]
    if "Claude" in selected:
        hosts.extend(core.CLAUDE_EXTRA)
    interfaces = network_interfaces(store.state)
    platform = portable.system()

    def match(config, name):
        return access.preview(config, {"host": name}, platform, interfaces, decision=True)

    result = {"status": "offline", "differences": {}, "echo": {}}
    status = store.status()
    running = status.get("running")
    applied = store._applied_metadata().get("routing") if running else None
    if running:
        result["status"] = "unknown"
    try:
        if applied:
            uncertain = False
            for name in hosts:
                saved, old = match(c, name), match(applied, name)
                if any(not item.get("target") or item.get("pending") for item in (saved, old)):
                    uncertain = True
                elif saved["target"] != old["target"]:
                    result["differences"][name] = old["label"]
            result["status"] = "changed" if result["differences"] else "unknown" if uncertain else "same"
        if applied:
            result["recent"] = recent_routes(store, c, hosts, lambda domain: match(c, domain))
        if applied and status.get("tun"):
            for family in ("4", "6"):
                route = match(applied, "ipv" + family + ".icanhazip.com")
                if route.get("target") and not route.get("pending"):
                    result["echo"][family] = route["rule"] + " → " + route["label"]
    except (KeyError, ValueError, TypeError, AttributeError):
        return {"status": "unknown", "differences": {}, "echo": {}}
    return result


def device_check(c, store, selected, specified):
    # Explicit full checks only. Do not copy environment values, URLs, DNS answers or credentials.
    domains = {}
    for row in service_plan(c, store.state, selected=selected):
        if can_probe(row, specified) and row["host"] == egress.probe_core.SERVICES[row["service"]][0]:
            domains.setdefault(row["service"], row["host"])
    with ThreadPoolExecutor(max_workers=8) as pool:
        resolver = pool.submit(egress.resolver, store)
        loss = pool.submit(egress.probes.packet_loss)
        system = {str(f): pool.submit(egress.system_sample, f) for f in (4, 6)}
        lookups = {name: pool.submit(egress.dns_probe, domain) for name, domain in domains.items()}
        language = host.preferred_language()
        return {
            "routing": routing_review(c, store, selected),
            "resolver": resolver.result(),
            "loss": loss.result(),
            "system": {f: egress.public(sample.result()) for f, sample in system.items()},
            "dns": {name: probe.result() for name, probe in lookups.items()},
            "language": language,
            "gateway": "Claude" in selected and bool(os.environ.get("ANTHROPIC_BASE_URL")),
            "proxy": any(os.environ.get(k) for k in ("HTTPS_PROXY", "https_proxy")),
            "allProxy": any(os.environ.get(k) for k in ("ALL_PROXY", "all_proxy")),
        }


def exceptions(c, key, state):
    """Report potential public routes, not actual leaks. Keep VPN and local rules intact."""
    interfaces = network_interfaces(state)
    scene = access.scene(c, interfaces)
    return [
        r["name"]
        for r in c["rules"]
        if r["kind"] != "local"
        and access.enabled(r, portable.system(), interfaces, scene)
        and r["target"] not in (key, *access.BLOCK)
        and r.get("geoip") != ["lan"]
    ]


def candidates(data, current, country):
    names = policy.independent_nodes(data)
    hints = {
        "US": ("美国", "美國", "🇺🇸", "USA"),
        "JP": ("日本", "东京", "大阪", "🇯🇵", "JAPAN"),
    }

    def rank(node):
        name = node["name"]
        hinted = country and any(word in name.upper() for word in (country, *hints.get(country, ())))
        return (name != current, not hinted)

    return sorted(
        [n for n in data["proxies"] if n["name"] in names],
        key=rank,
    )[:4]


def ip_family(ip):
    return "6" if ":" in ip else "4"


def grouped(samples):
    groups = {}
    for sample in samples:
        groups.setdefault(ip_family(sample["ip"]), []).append(sample)
    return groups


def source_samples(samples):
    result = {}
    for family, rows in grouped(samples).items():
        sites = result[family] = {}
        for row in rows:
            source = row.get("source", "ipwho.is")
            entry = sites.setdefault(source, {"ips": [], "prefixes": []})
            addr = ipaddress.ip_address(row["ip"])
            entry["ips"].append(egress.digest(str(addr)))
            if family == "6":
                entry["prefixes"].append(egress.digest(str(ipaddress.IPv6Network((addr, 64), strict=False))))
    return result


def history(store, key, observation, now, samples, node):
    path = store.state / "environment-history.json"
    days = store.config().get("history_days", -1)
    if days == 0:
        path.unlink(missing_ok=True)
        return []
    entries = json.loads(path.read_bytes()) if path.is_file() else []
    cutoff = now - min(30, days if days > 0 else 30) * 86400
    entries = [e for e in entries if e["time"] > cutoff]
    signature = egress.digest(node)
    if observation:
        entries.append(
            {
                "key": key,
                "node": signature,
                "time": now,
                "country": observation["country"],
                "ip": egress.masked(observation["ip"]),
                "sites": source_samples(samples),
            }
        )
    entries = entries[-10000:]
    subscriptions.atomic_write(path, json.dumps(entries).encode())
    # Older outlet-only records cannot tell us which node or site was observed.
    return [e for e in entries if e["key"] == key and e.get("node") == signature]


def site_trend(entries, family, source, current, now):
    records = [(e["time"], site) for e in entries if (site := e["sites"].get(family, {}).get(source))]
    windows = []
    for days in (1, 7, 30):
        values = [v for t, v in records if t > now - days * 86400]
        windows.append(
            {
                "count": len(values),
                "unique": len({ip for value in values for ip in value["ips"]}),
                "prefixes": len({p for value in values for p in value["prefixes"]}),
            }
        )
    changes = [set(a["ips"]) != set(b["ips"]) for (_, a), (_, b) in itertools.pairwise(records)]
    return {
        "windows": windows,
        "changes": sum(changes),
        "drift": any(changes[-1:]),
        "samples": len(current["ips"]),
        "unique": len(set(current["ips"])),
        "prefixes": len(set(current["prefixes"])),
    }


def trends(entries, samples, now):
    result = {}
    for f, sources in source_samples(samples).items():
        sites = {source: site_trend(entries, f, source, current, now) for source, current in sources.items()}
        ips = [egress.masked(s["ip"]) for s in samples if ip_family(s["ip"]) == f]
        result[f] = {
            "sites": sites,
            "samples": len(ips),
            "ips": list(dict.fromkeys(ips)),
            "changes": sum(site["changes"] for site in sites.values()),
            "drift": any(site["drift"] for site in sites.values()),
        }
    return result


def recent_routes(store, c, hosts, expected):
    # Never copy arbitrary process names, raw chains, connection IDs or destination addresses.
    if c.get("history_days") == 0 or not store.events.path.is_file():
        return {}
    names = {o["id"]: o["name"] for o in policy.outlets(c)}
    labels = {"SUB::exit-" + key: key for key in names}
    labels.update({"DIRECT": "DIRECT", "CORPORATE": "CORPORATE"})
    result = {}
    try:
        now = time.time()
        cutoff = max(now - 900, (store.state / "applied.json").stat().st_mtime)
        for domain in hosts:
            event = store.events.latest(domain, 443, "")
            if not event or not cutoff <= event["last_seen"] <= now or event["started_at"] < cutoff:
                continue
            target = next((labels[x] for x in reversed(event["chains"]) if x in labels), None)
            if target is None and any(x.startswith("VIA-SWITCH-SYSTEM-") for x in event["chains"]):
                target = "DIRECT"
            if target in names:
                route = expected(domain)
                result[domain] = {
                    "label": names[target],
                    "time": int(event["last_seen"]),
                    "different": bool(
                        route.get("target") and not route.get("pending") and target != route["target"]
                    ),
                }
    except (OSError, sqlite3.Error, ValueError, KeyError, AttributeError, TypeError):
        return {}
    return result


def controller(store, key):
    path = "/proxies/" + quote(policy.action(key), safe="")
    with store.request(path, timeout=2) as response:
        return path, json.load(response)


def choose(store, route, rows, fingerprint, *, expired_only=False):
    """Only activate members of the currently applied guarded selector."""
    with store.transaction():
        if expired_only:
            try:
                age = time.monotonic() - float((store.state / "environment-checked").read_text())
                if 0 <= age < 90:
                    return
            except (ValueError, OSError):
                pass
        key = route["exit"]
        path, group = controller(store, key)
        members = group.get("all", [])
        if group.get("type") != "Selector" or members[:1] != ["REJECT"]:
            raise policy.Error("出口未被当前规则使用或尚未应用环境保护")
        selected = "REJECT"
        applied = store._applied_metadata()
        if applied.get("routing", {}).get("environment_route") != route:
            raise Conflict("运行配置已变化，请重新检测")
        if applied.get("fingerprint") == fingerprint == policy.fingerprint(store.config(), store.root):
            for name in route["nodes"]:
                if eligible(route, rows.get(name)):
                    match = next((m for m in members if m.partition(" ")[2] == name), None)
                    if match:
                        selected = match
                        break
        if group.get("now") != selected:
            with store.request(path, {"name": selected}, "PUT", timeout=3):
                pass
            if controller(store, key)[1].get("now") != selected:
                raise policy.Error("出口切换未确认，请检查运行状态")
        if selected != "REJECT":
            subscriptions.atomic_write(store.state / "environment-checked", str(time.monotonic()).encode())
        return selected.partition(" ")[2]


class Environment:
    def __init__(self, store):
        self.store = store
        self.lock = threading.Lock()
        self.checks = {}
        self.alert = ""
        self.last = 0

    @property
    def prefs(self):
        return self.store.state / "environment-settings.json"

    def settings(self, c):
        saved = json.loads(self.prefs.read_bytes()) if self.prefs.exists() else {}
        exits = [o["id"] for o in policy.outlets(c) if o["type"] == "proxy"]
        if saved.get("exit") not in ["", *exits]:
            saved.update(exit=exits[0] if exits else "", watch=False)
        if not saved.get("exit"):
            saved["watch"] = False
        return options(saved, c)

    @property
    def choices(self):
        return self.store.state / "environment-choices.json"

    def selected_fields(self, preferences):
        if "manualFields" in preferences:
            return preferences["manualFields"]
        # Older clients preselected all adjustments and even added systemLanguage
        # on read. Only keep the prior timezone choice until the user opts in again.
        legacy = preferences.get("fields")
        if legacy is None and self.choices.exists():
            legacy = json.loads(self.choices.read_bytes())
        return ["zone"] if legacy is None or "zone" in legacy else []

    def view(self, desktop):
        c = self.store.config()
        route = c.get("environment_route")
        preferences = json.loads(self.prefs.read_bytes()) if self.prefs.exists() else {}
        abuse = bool(os.environ.get("VIASWITCH_ABUSEIPDB_KEY"))
        choices = self.selected_fields(preferences)
        return {
            "settings": self.settings(c),
            "follow": preferences.get("follow", not self.prefs.exists()),
            "includeRisk": preferences.get("riskSources") == ("ipquery+abuse" if abuse else "ipquery"),
            "plan": service_plan(c, self.store.state),
            "extra": service_plan(c, self.store.state, extra=True),
            "choices": choices,
            "used": list({r["target"] for r in c["rules"] if r["enabled"]}),
            "host": host.host(),
            "desktop": desktop,
            "abuse": bool(os.environ.get("VIASWITCH_ABUSEIPDB_KEY")),
            "recovery": (self.store.state / "environment-recovery.json").is_file(),
            "recoveryFields": host.recovery_fields(self.store.state) if desktop else [],
            "route": {k: route[k] for k in ("exit", "country", "mode", "nodes")} if route else None,
            "alert": self.alert,
        }

    def measure(self, c, prefs, scan=False, guard=None, sites=(), repeat=False):
        store = self.store
        key = prefs["exit"]
        outlet = next((o for o in policy.outlets(c) if o["id"] == key), None)
        data, current, nodes = {}, "", []
        interface = store.probe_interface() if outlet else ""
        if outlet:
            try:
                data = egress.subscription(store, c, outlet)
                current = policy.selected_node(outlet, data)
                route = c.get("environment_route", {})
                if route.get("exit") == key:
                    current = route["nodes"][0]
                if interface:
                    try:
                        member = controller(store, key)[1]["now"]
                        if re.match(re.escape(key) + r":n[0-9]+ ", member):
                            current = member.partition(" ")[2]
                    except egress.ERRORS:
                        pass
                names = guard["nodes"] if guard else [current]
                if scan:
                    nodes = candidates(data, current, prefs["country"])
                else:
                    valid = policy.independent_nodes(data)
                    nodes = [n for n in data["proxies"] if n["name"] in names and n["name"] in valid]
            except (FileNotFoundError, ValueError):
                nodes = []
        with ThreadPoolExecutor(max_workers=4) as pool:
            samples = {
                n["name"]: pool.submit(
                    egress.node_sample,
                    store,
                    c["dns"]["direct_servers"],
                    interface,
                    n,
                    **({"sites": sites} if sites else {}),
                    **({"repeat": True} if repeat else {}),
                )
                for n in nodes[:4]
            }
            system = (
                {}
                if guard or scan or (key and prefs["scope"] != "all")
                else {str(f): pool.submit(egress.system_sample, f) for f in (4, 6)}
            )
            return (
                current,
                {k: v.result() for k, v in samples.items()},
                {k: v.result() for k, v in system.items()},
            )

    def inspect(self, prefs, scan=False, background=False, selected=None, full=False, specified=False):
        store = self.store
        c = store.config()
        fingerprint = policy.fingerprint(c, store.root)
        started = time.time()
        sites = []
        if selected is not None:
            plan = service_plan(c, store.state, selected=selected)
            if full:
                plan.extend(service_plan(c, store.state, extra=True, selected=selected))
            sites = [
                r["host"]
                for r in plan
                if can_probe(r, specified) and (specified or r["exit"] == prefs["exit"])
            ]
            if not sites and not specified:
                raise policy.Error("没有匹配的代理出口，请重新检查规则")
        name, rows, system = self.measure(c, prefs, scan, sites=sites, repeat=full)
        if rows.get(name):
            rows[name] = dict(rows[name])
        node_signature = rows.get(name, {}).pop("node_signature", name)
        traces = rows.get(name, {}).pop("traces", {})
        repeats = rows.get(name, {}).pop("repeat_traces", {})
        quality = rows.get(name, {}).pop("quality", None)
        responses = rows.get(name, {}).pop("sites", {})
        observations = rows.get(name, {}).pop("observations", [])
        if fingerprint != policy.fingerprint(store.config(), store.root):
            raise Conflict("检测期间网络配置已更改，请重新检测")
        main = rows.get(name) or ({} if prefs["exit"] else system.get("4") or system.get("6"))
        if not main or not main.get("country"):
            main = {}
        now = int(time.time())
        if not prefs["exit"]:
            observations = [
                dict(r, source=f"ipv{family}.icanhazip.com") for family, r in system.items() if r.get("ip")
            ]
        samples = list(observations or ([main] if main else []))
        for batch in (traces, repeats):
            for site, trace in batch.items():
                trace["source"] = site
                samples.append(trace)
        reference = main or next((sample for sample in samples if sample.get("country")), None)
        entries = [] if scan else history(store, prefs["exit"], reference, now, samples, node_signature)
        stats = egress.stability(samples)
        for site, trace in traces.items():
            comparable = [
                other["ip"]
                for other in samples
                if other is not trace and ip_family(other["ip"]) == ip_family(trace["ip"])
            ]
            trace_result = responses.get(site, {}).get("checks", {}).get("/cdn-cgi/trace", {})
            trace_result["comparison"] = (
                "缺少同类样本"
                if not comparable
                else "同类地址一致"
                if all(ip == trace["ip"] for ip in comparable)
                else "同类地址不同"
            )
        families = trends(entries, samples, now)
        conflicts = (
            any(s.get("country") and s["country"] != main.get("country") for s in samples) if main else False
        )
        target = prefs["country"] or main.get("country", "")
        verified = [n for n, r in rows.items() if r and r["country"] == target]
        verified.sort(key=lambda n: (n != name, rows[n]["elapsed"]))
        if prefs["mode"] == "ip":
            verified = [name] if name in verified else []
        token = secrets.token_urlsafe()
        browser = None
        if full:
            saved = json.loads(self.prefs.read_bytes()) if self.prefs.exists() else {}
            browser = host.browser_review(target, self.selected_fields(saved))
        if not background:
            self.checks[prefs["exit"]] = {
                "token": token,
                "time": now,
                "prefs": prefs,
                "rows": rows,
                "name": name,
                "verified": verified,
                "main": main,
                "addresses": list(dict.fromkeys(s["ip"] for s in samples)),
                "conflicts": conflicts,
                "multiple": stats["changed"],
                "fingerprint": fingerprint,
                "country": target,
            }
        changes = sum(item["changes"] for item in families.values())
        drift = any(item["drift"] for item in families.values())
        status = store.status()
        dns = resolved = False
        if status.get("tun"):
            try:
                active = json.loads((store.state / "last-applied.json").read_bytes())
                dns = bool(active["tun"]["dns-hijack"] and active["dns"]["enable"])
                if dns and not scan:
                    with store.request("/dns/query?name=ipwho.is&type=A", timeout=3) as response:
                        answer = json.load(response)
                    resolved = answer.get("Status") == 0 and bool(answer.get("Answer"))
            except egress.ERRORS:
                pass
        observed = {}
        if system and status.get("tun") and not scan and c.get("history_days") != 0:
            for family in ("4", "6"):
                sample = store.events.latest("ipv" + family + ".icanhazip.com", 443, "")
                if sample and sample["last_seen"] >= started:
                    observed[family] = " → ".join(sample["chains"])
        return {
            "token": token,
            "time": now,
            "main": egress.public(main),
            "listed": main.get("country") in LISTED,
            "sites": responses,
            "stability": dict(
                egress.stability(observations),
                changed=stats["changed"],
                addresses=stats["addresses"],
                repeats=stats["repeats"],
            )
            if full
            else None,
            "families": families,
            "conflicts": conflicts,
            "quality": quality,
            "browser": browser,
            "hasAddresses": bool(samples),
            "exit": prefs["exit"],
            "name": name,
            "observed": observed,
            "system": {k: egress.public(r) for k, r in system.items()},
            "target": target,
            "verified": verified,
            "tested": len(rows),
            "changes": changes,
            "drift": drift,
            "history": [{k: e[k] for k in ("ip", "time", "country")} for e in entries[-8:]],
            "exceptions": exceptions(c, prefs["exit"], store.state)
            if not full and prefs["scope"] == "all"
            else [],
            "dns": dns,
            "resolved": resolved,
            "tun": bool(status.get("tun")),
            "pending": bool(status.get("pending")),
            "host": host.host(),
            "expected": host.target(target, (rows[verified[0]] if verified else main).get("zone")),
            "alert": self.alert,
        }

    def adjust(self, route, fingerprint):
        store = self.store
        with store.transaction():
            old = store.config()
            if policy.fingerprint(old, store.root) != fingerprint:
                raise Conflict("配置或订阅已变化，请重试")
            status = store.status()
            if status.get("pending") and route:
                raise Conflict("请先处理原有待应用修改，再调整环境")
            updated = dict(old)
            updated.pop("environment_route", None)
            if route:
                if not any(r["enabled"] and r["target"] == route["exit"] for r in old["rules"]):
                    raise policy.Error("此出口还没有启用的规则，请先在规则列表选择该出口")
                updated["environment_route"] = route
            store.save(updated)
            written = store.revision()
            expected = policy.fingerprint(updated, store.root)
        if status["running"] and not status.get("pending"):
            try:
                store.apply(expected_fingerprint=expected)
            except ERRORS:
                with store.transaction():
                    if store.revision() == written:
                        store.save(old)
                raise
        elif status.get("pending"):
            return "已恢复保存的选路，请手动应用待处理修改。"
        return (
            "原选路已恢复。"
            if not route
            else "已应用到新连接。"
            if status["running"]
            else "已保存，开启代理后生效。"
        )

    def action(self, payload, desktop):
        op = payload["op"]
        store = self.store
        c = store.config()
        if op == "env_alert":
            return {"alert": self.alert}
        selected = None
        if op == "env_device" or (op == "env_check" and ("services" in payload or "service" in payload)):
            if payload.get("revision") != store.revision():
                raise Conflict("规则已变更，请刷新后重新检测")
            selected = payload.get("services", [payload.get("service")])
            allowed = egress.probe_core.SERVICES
            if (
                not isinstance(selected, list)
                or not 1 <= len(selected) <= len(allowed)
                or any(not isinstance(name, str) or name not in allowed for name in selected)
                or len(set(selected)) != len(selected)
            ):
                raise policy.Error("请选择要检测的服务")
            if op == "env_device":
                return device_check(c, store, selected, payload.get("specified") is True)
        if op == "env_choices" or (op == "env_settings" and "fields" in payload):
            fields = payload.get("fields")
            if (
                not isinstance(fields, list)
                or len(fields) > len(ADJUSTMENTS)
                or any(k not in ADJUSTMENTS for k in fields)
            ):
                raise policy.Error("无效的调整偏好")
            if op == "env_choices":
                saved = json.loads(self.prefs.read_bytes()) if self.prefs.exists() else {"follow": True}
                saved.pop("fields", None)
                saved["manualFields"] = fields
                subscriptions.atomic_write(self.prefs, json.dumps(saved).encode())
                return {"choices": fields}
        if op == "env_plan":
            domain = payload.get("domain")
            if not isinstance(domain, str) or not domain.strip() or len(domain) > 253:
                raise policy.Error("请输入有效域名")
            return {"plan": service_plan(c, store.state, domain.strip())}
        if op == "env_view":
            return self.view(desktop)
        if op in ("env_restore", "env_settings") and payload.get("revision") != self.store.revision():
            raise Conflict("配置已变化，请刷新后重试")
        if op == "env_restore":
            message = (
                self.adjust(None, policy.fingerprint(c, store.root)) if c.get("environment_route") else ""
            )
            if desktop and (store.state / "environment-recovery.json").exists():
                host.change(store.state)
            self.checks.clear()
            self.alert = ""
            return {"message": message + "已处理恢复请求。"}
        if op in ("env_settings", "env_check", "env_scan"):
            prefs = options(payload["settings"], c)
            if op == "env_settings":
                follow = payload.get("follow") is True
                if (follow or not prefs["exit"]) and prefs["watch"]:
                    raise policy.Error("自动复检需要指定一个出口")
                saved = dict(prefs, follow=follow)
                previous = json.loads(self.prefs.read_bytes()) if self.prefs.exists() else {}
                saved["manualFields"] = (
                    payload["fields"] if "fields" in payload else self.selected_fields(previous)
                )
                if payload.get("includeRisk") is True:
                    abuse = bool(os.environ.get("VIASWITCH_ABUSEIPDB_KEY"))
                    if payload.get("abuse") is not abuse:
                        raise policy.Error("查询来源已变化，请刷新后重试")
                    saved["riskSources"] = "ipquery+abuse" if abuse else "ipquery"
                subscriptions.atomic_write(self.prefs, json.dumps(saved).encode())
                self.checks.clear()
                return {"message": "设置已保存。"}
            if selected is not None:
                if not prefs["exit"]:
                    raise policy.Error("服务检测需要指定代理出口")
                self.checks.pop(prefs["exit"], None)
                full = payload.get("full") is True
                return self.inspect(
                    prefs,
                    selected=selected,
                    full=full,
                    specified=full and payload.get("specified") is True,
                )
            self.checks.clear()
            return self.inspect(prefs, op == "env_scan")
        check = next(
            (v for v in self.checks.values() if v["token"] == payload.get("token")),
            None,
        )
        if (
            not check
            or time.time() - check["time"] > 180
            or policy.fingerprint(c, store.root) != check["fingerprint"]
        ):
            raise Conflict("检测结果已失效，请重新检测")
        if op == "env_rtc" and check["addresses"]:
            addresses = payload["addresses"]
            if not isinstance(addresses, list) or not 1 <= len(addresses) <= 8:
                raise policy.Error("候选地址无效")
            candidates = {egress.address(ip) for ip in addresses}
            known = set(check["addresses"])
            unknown = {ip for ip in candidates if ip_family(ip) not in {ip_family(k) for k in known}}
            return {"same": False if candidates - known - unknown else None if unknown else True}
        if op == "env_reputation" and check["addresses"]:
            if bool(os.environ.get("VIASWITCH_ABUSEIPDB_KEY")) != (payload.get("abuse") is True):
                raise policy.Error("信誉来源已变化，请刷新后重新确认")
            key = check["prefs"]["exit"]
            if not key:
                if len(check["addresses"]) == 1:
                    return egress.reputation(check["addresses"][0])
                return egress.check_addresses(check["addresses"], None)
            outlet = next(o for o in policy.outlets(c) if o["id"] == key)
            data = egress.subscription(store, c, outlet)
            name = check["name"]
            node = next((n for n in data["proxies"] if n["name"] == name), None)
            if node is None:
                raise policy.Error("检测节点已变化，请重试")
            with egress.listener(
                store,
                c["dns"]["direct_servers"],
                store.probe_interface(),
                node,
                ("api.ipquery.io", "api.abuseipdb.com"),
            ) as proxy:
                return egress.check_addresses(check["addresses"] or [check["main"]["ip"]], proxy)
        if op != "env_apply":
            raise policy.Error("请先确认有效出口")
        prefs = check["prefs"]
        keys = payload.get("fields")
        names = check["verified"]
        if not isinstance(keys, list) or not keys or any(k not in ("route", *ADJUSTMENTS) for k in keys):
            raise policy.Error("请选择调整项目")
        if any(k != "route" for k in keys) and not desktop:
            raise policy.Error("本机调整仅限桌面客户端")
        if any(key != "route" for key in keys):
            saved = json.loads(self.prefs.read_bytes()) if self.prefs.exists() else {}
            if set(keys) - {"route"} - set(self.selected_fields(saved)):
                raise policy.Error("请先在选项配置中勾选调整项并应用")
        if check["conflicts"] or ("route" in keys and prefs["mode"] == "ip" and check["multiple"]):
            raise policy.Error("出口地区或锁定地址不一致，请先核对线路。")
        if not check["country"] or not (names or check["main"]):
            raise policy.Error("没有已核验的目标地区，未修改设置")
        main = check["rows"][names[0]] if names else check["main"]
        if main["country"] != check["country"]:
            raise policy.Error("出口地区不符，未修改设置")
        expected = host.target(check["country"], main.get("zone"))
        changes = {k: expected[k] for k in host.HOST_NAMES if k in keys and expected.get(k)}
        message = ""
        self.checks.clear()
        if "route" in keys:
            if not names:
                raise policy.Error("未找到合适的节点")
            mode = prefs["mode"]
            route = {
                "exit": prefs["exit"],
                "country": check["country"],
                "mode": mode,
                "nodes": names if mode == "country" else names[:1],
            }
            if mode == "ip":
                route["pin"] = egress.digest(main["ip"])
            message = self.adjust(route, check["fingerprint"])
            self.last = 0
            self.alert = ""
            if mode != "notify" and store.status().get("tun"):
                self.verify(route)
        warnings = []
        if changes:
            try:
                host.change(store.state, changes)
                message += "、".join(host.HOST_NAMES[k] for k in changes) + "已更新。"
                if "systemLanguage" in changes:
                    message += "部分应用需要重启或重新登录后才会切换语言。"
            except host.FAILURES as error:
                warnings.append(str(error) if isinstance(error, policy.Error) else "请检查系统设置。")
        if "language" in keys or "rtc" in keys:
            try:
                host.browser(
                    store.state,
                    check["country"],
                    "language" in keys,
                    "rtc" in keys,
                    zone=main["zone"] if "zone" in changes else "",
                )
                message += "已请求打开独立浏览器，新窗口会自动核对所选设置。"
            except host.FAILURES as error:
                warnings.append(str(error) if isinstance(error, policy.Error) else "独立浏览器启动失败。")
        return {"message": message + " ".join(warnings), "warning": bool(warnings)}

    def verify(self, route):
        c = self.store.config()
        fingerprint = policy.fingerprint(c, self.store.root)
        _, rows, _ = self.measure(c, {"exit": route["exit"]}, guard=route)
        name = choose(self.store, route, rows, fingerprint)
        self.alert = "" if name else "无法核验受保护出口，已拒绝该出口的新连接。"
        if name and self.settings(c)["scope"] == "all":
            for family in (4, 6):
                country = egress.system_sample(family).get("country")
                if country and country != route["country"]:
                    self.alert = "系统公网样本与目标地区不同，请检查其他分流规则。"
                    break
        self.last = time.monotonic()

    def suspend(self):
        route = self.store._applied_metadata().get("routing", {}).get("environment_route", {})
        if route.get("mode") in ("ip", "country") and self.store.status().get("running"):
            choose(self.store, route, {}, "")

    def expire(self, stop):
        # Do not wait behind a host permissions dialog or a slow external service.
        while not stop.wait(5):
            self.store.expire_environment()

    def watch(self, stop):
        signature = None
        while not stop.wait(5):
            if not self.lock.acquire(False):
                continue
            guarded = False
            try:
                route = self.store._applied_metadata().get("routing", {}).get("environment_route", {})
                guarded = route.get("mode") in ("ip", "country")
                if not guarded and not self.prefs.exists():
                    continue
                prefs = self.settings(self.store.config())
                if not guarded and not prefs["watch"]:
                    continue
                path = self.store.state / "network.json"
                current = (
                    path.stat().st_mtime_ns if path.exists() else None,
                    self.store.revision(),
                )
                if current == signature and time.monotonic() - self.last < (60 if guarded else 300):
                    continue
                signature = current
                self.last = time.monotonic()
                if not self.store.status().get("tun"):
                    signature = None
                    continue
                previous = self.alert
                if guarded:
                    self.verify(route)
                else:
                    info = self.inspect(prefs, background=True)
                    mismatch = prefs["scope"] == "all" and any(
                        r.get("country") and r["country"] != info["target"] for r in info["system"].values()
                    )
                    self.alert = (
                        "未确认公网出口"
                        if not info["main"]
                        else "出口地址或地区发生变化"
                        if mismatch or info["drift"] or info["main"]["country"] != info["target"]
                        else ""
                    )
                if self.alert and previous != self.alert:
                    self.store.event("环境检测", self.alert)
            except (*egress.ERRORS, AttributeError, StopIteration):
                self.alert = "环境复检未完成，请检查运行状态。"
                if guarded:
                    try:
                        choose(self.store, route, {}, "")
                    except ERRORS:
                        self.alert = "无法控制受保护出口，请检查核心和配置。"
            finally:
                self.lock.release()
