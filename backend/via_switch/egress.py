"""Bounded public samples. Never read URLs, addresses or proxy credentials from UI input."""

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from urllib.parse import urlsplit

from . import environment_probes as probes
from . import policy, portable, probe_core, subscriptions

ERRORS = (
    OSError,
    ValueError,
    subprocess.SubprocessError,
    http.client.HTTPException,
    KeyError,
    TypeError,
)
GEO = "https://ipwho.is/"


def address(raw):
    ip = ipaddress.ip_address(str(raw).strip())
    if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, "scope_id", None):
        raise ValueError("非公网地址")
    return str(ip)


def location(data):
    code = data.get("country_code")
    if data.get("success") is not True or not isinstance(code, str) or not re.fullmatch("[A-Z]{2}", code):
        raise ValueError("地区未确认")
    isp = data.get("connection") or {}
    zone = data.get("timezone") or {}
    if not isinstance(isp, dict) or not isinstance(zone, dict):
        raise TypeError("无效网络信息")
    return {
        "ip": address(data["ip"]),
        "country": code,
        "city": str(data.get("city") or "")[:80],
        "zone": str(zone.get("id") or "")[:64],
        "isp": str(isp.get("isp") or isp.get("org") or "")[:80],
        "asn": str(isp.get("asn") or "")[:12],
    }


def fetch(url, *, proxy=None, family=None, head=False):
    args = [
        "curl",
        "-q",
        "--fail",
        "--silent",
        "--max-time",
        "5",
        "--connect-timeout",
        "3",
        "--max-filesize",
        "65536",
        "--proto",
        "=https",
    ]
    if head:
        # Preserve HTTP errors as responses. Never follow redirects or send cookies.
        args.remove("--fail")
        args.extend(["--head", "--output", os.devnull, "--write-out", "%{http_code}"])
    if family:
        args.append("-" + str(family))
    credentials = b""
    if proxy is not None:
        args.extend(
            [
                "--noproxy",
                "",
                "--proxy",
                "http://127.0.0.1:" + str(proxy["port"]),
                "-K",
                "-",
            ]
        )
        credentials = ('proxy-user = "probe:' + proxy["password"] + '"\n').encode()
    else:
        args.extend(["--noproxy", "*"])
    return subprocess.run(
        [*args, "--url", url],
        input=credentials,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
        timeout=7,
        creationflags=portable.NO_WINDOW,
    ).stdout.decode("utf-8")


def record(raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise TypeError("无效回显")
    return data


def system_sample(family):
    try:
        ip = address(fetch(f"https://ipv{family}.icanhazip.com/", family=family))
        if ipaddress.ip_address(ip).version != family:
            return {}
    except ERRORS:
        return {}
    try:
        detail = location(record(fetch(GEO + ip)))
        if detail["ip"] == ip:
            return detail
    except ERRORS:
        pass
    return {"ip": ip}


def subscription(store, c, outlet):
    source = next(s for s in c["subscriptions"] if s["id"] == outlet["source"])
    return subscriptions.subscription(policy.cache_path(store.root, source["cache"]).read_bytes())


@contextmanager
def listener(store, servers, interface, node, hosts):
    with ExitStack() as stack:
        proxy = {"hosts": hosts}
        # Match the user's configured transport. curl still verifies the HTTPS destination.
        isolated = dict(node, name="echo")
        data = {"proxies": [isolated], "proxy-groups": []}
        probe_core.start(stack, store.root, "sample", data, servers, interface, echo=proxy)
        yield proxy


def resolver(store):
    # Synthetic TUN answers, private IPs and geo lookup failures are inconclusive.
    core = False
    try:
        answers = socket.getaddrinfo("whoami.akamai.net", 443, socket.AF_INET, socket.SOCK_STREAM)
        ip = next((a[4][0] for a in answers), None)
        ip = address(ip)
    except ERRORS:
        try:
            if not store.status().get("tun"):
                return {}
            with store.request("/dns/query?name=whoami.akamai.net&type=A", timeout=3) as response:
                data = record(response.read(65536))
            if data.get("Status") != 0:
                return {}
            ip = address(
                next((r["data"] for r in data["Answer"] if isinstance(r, dict) and r.get("type") == 1), None)
            )
            core = True
        except ERRORS:
            return {}
    result = {"ip": masked(ip), "core": core}
    try:
        detail = location(record(fetch(GEO + ip)))
        if detail["ip"] == ip:
            result["country"] = detail["country"]
    except ERRORS:
        pass
    if "country" not in result:
        try:
            data = ipquery(ip)
            details = data.get("location")
            code = details.get("country_code") if isinstance(details, dict) else None
            if isinstance(code, str) and re.fullmatch("[A-Z]{2}", code) and code not in ("XX", "ZZ"):
                result["country"] = code
        except ERRORS:
            pass
    return result


def dns_probe(site):
    if site not in probe_core.SITES:
        raise policy.Error("未知检测站点")
    try:
        return bool(socket.getaddrinfo(site, 443, type=socket.SOCK_STREAM))
    except OSError:
        return False


def claude_status(proxy):
    data = record(fetch("https://status.claude.com/api/v2/summary.json", proxy=proxy))
    names = {
        "claude.ai": "网页",
        "Claude API (api.anthropic.com)": "API",
        "Claude Console (platform.claude.com)": "控制台",
        "Claude Code": "Claude Code",
    }
    statuses = ("operational", "degraded_performance", "partial_outage", "major_outage", "under_maintenance")
    return {
        names[item["name"]]: item["status"]
        for item in data["components"]
        if isinstance(item, dict) and item.get("name") in names and item.get("status") in statuses
    }


# Only fixed read-only GET targets. Never follow a redirect or forward browser credentials.
CLAUDE_PATHS = {
    "claude.ai": ("/", "/login", "/robots.txt", "/cdn-cgi/trace"),
    "api.anthropic.com": ("/v1/models", "/cdn-cgi/trace"),
    "chatgpt.com": ("/", "/cdn-cgi/trace"),
}


def claude_response(proxy, site, path):
    client = probes.tunnel(proxy, site)
    try:
        headers = {"anthropic-version": "2023-06-01"} if path == "/v1/models" else {}
        client.request("GET", path, headers=headers)
        response = client.getresponse()
        code = response.status
        result = {"code": code}
        if response.getheader("cf-mitigated", "").lower() == "challenge":
            result["signal"] = "challenge"
        elif 300 <= code < 400:
            destination = urlsplit(response.getheader("Location", ""))
            region = (
                destination.hostname
                in (None, "www.anthropic.com", "anthropic.com", "claude.ai", "claude.com")
                and destination.path.rstrip("/") == "/app-unavailable-in-region"
            )
            result["signal"] = "region" if region else "redirect"
        elif code == 403:
            result["signal"] = "denied"
        elif path == "/v1/models" and code == 401:
            try:
                data = record(response.read(8192))
                error = data.get("error")
                if isinstance(error, dict) and error.get("type") == "authentication_error":
                    result["signal"] = "auth"
            except ERRORS:
                pass
        elif path == "/cdn-cgi/trace" and code == 200:
            body = response.read(4096).decode("ascii", errors="ignore")
            match = re.search(r"(?m)^loc=([A-Z]{2})\r?$", body)
            if match and match[1] not in ("XX", "ZZ"):
                result["country"] = match[1]
            value = re.search(r"(?m)^ip=([^\s]+)\r?$", body)
            if value:
                try:
                    ip = address(value[1])
                    result["ip"] = masked(ip)
                    if "traces" in proxy:
                        proxy["traces"][site] = {
                            "ip": ip,
                            "country": result.get("country", ""),
                            "source": site,
                        }
                except ValueError:
                    pass
        return result
    finally:
        client.close()


def test_site(proxy, site, *, path=None):
    if site not in probe_core.SITES or (path is not None and path not in CLAUDE_PATHS.get(site, ())):
        raise policy.Error("未知检测站点")
    start = time.monotonic()
    try:
        if path is not None:
            data = claude_response(proxy, site, path)
            return dict(data, ms=round((time.monotonic() - start) * 1000))
        if site == "ws.chatgpt.com":
            return dict(probes.websocket(proxy), ms=round((time.monotonic() - start) * 1000))
        if site == "status.claude.com":
            return {"components": claude_status(proxy)}
        code = int(fetch("https://" + site + "/", proxy=proxy, head=True))
        return {"code": code, "ms": round((time.monotonic() - start) * 1000)}
    except ERRORS as error:
        return {"error": probes.failure(error)} if not isinstance(error, ValueError) else {}


def geo_location(proxy):
    return location(record(fetch(GEO, proxy=proxy)))


def trace_location(proxy):
    trace = fetch("https://www.cloudflare.com/cdn-cgi/trace", proxy=proxy)
    fields = dict(line.split("=", 1) for line in trace.splitlines() if "=" in line)
    country = fields["loc"]
    if not re.fullmatch("[A-Z]{2}", country) or country in ("XX", "ZZ"):
        raise ValueError("地区未确认")
    zone = {
        "JP": "Asia/Tokyo",
        "SG": "Asia/Singapore",
        "HK": "Asia/Hong_Kong",
        "TW": "Asia/Taipei",
        "KR": "Asia/Seoul",
    }.get(country, "")
    return {"country": country, "ip": address(fields["ip"]), "zone": zone, "source": "Cloudflare"}


def probe_location(proxy):
    try:
        return geo_location(proxy)
    except ERRORS:
        return trace_location(proxy)


def repeated_locations(proxy):
    # Separate HTTPS connections, same short-lived proxy and node for both rounds.
    samples = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for _ in range(2):
            tasks = [pool.submit(probe, proxy) for probe in (geo_location, trace_location)]
            for task in tasks:
                try:
                    samples.append(task.result())
                except ERRORS:
                    continue
    return samples


def stability(samples):
    groups = {4: [], 6: []}
    for sample in samples:
        ip = ipaddress.ip_address(sample["ip"])
        groups[ip.version].append(ip)
    return {
        "count": len(samples),
        "sources": len({r.get("source", "ipwho.is") for r in samples}),
        "addresses": sum(len(set(group)) for group in groups.values()),
        "repeats": max(map(len, groups.values())),
        "changed": any(len(set(group)) > 1 for group in groups.values()),
    }


def node_sample(store, servers, interface, node, *, sites=(), repeat=False):
    try:
        with (
            listener(store, servers, interface, node, [*sites, probes.STREAM] if repeat else sites) as proxy,
            ThreadPoolExecutor(max_workers=8) as pool,
        ):
            start = time.monotonic()
            tasks = {}
            proxy["traces"] = {}
            if repeat:
                quality = pool.submit(probes.quality, proxy)
                stream = pool.submit(probes.stream, proxy)
            for site in sites:
                paths = CLAUDE_PATHS.get(site, (None,)) if repeat else (None,)
                tasks[site] = {path: pool.submit(test_site, proxy, site, path=path) for path in paths}
            try:
                if repeat:
                    samples = repeated_locations(proxy)
                    result = dict(samples[0], observations=samples) if samples else {}
                else:
                    result = probe_location(proxy)
                if result:
                    result["elapsed"] = round((time.monotonic() - start) * 1000)
            except ERRORS:
                result = {}
            if tasks:
                result["sites"] = {}
                for site, requests in tasks.items():
                    primary = next(iter(requests))
                    response = dict(requests[primary].result())
                    if primary:
                        response["path"] = primary
                    if len(requests) > 1:
                        response["checks"] = {
                            path: task.result() for path, task in requests.items() if path != primary
                        }
                    result["sites"][site] = response
            if repeat:
                result["traces"] = proxy["traces"]
                # Repeat only the anonymous trace that returned IPv6. Do not replay logins or API calls.
                again = dict(proxy, traces={})
                checks = [
                    pool.submit(test_site, again, site, path="/cdn-cgi/trace")
                    for site, trace in proxy["traces"].items()
                    if ":" in trace["ip"]
                ]
                for task in checks:
                    task.result()
                result["repeat_traces"] = again["traces"]
                result["quality"] = dict(quality.result(), stream=stream.result())
            if result:
                result["node_signature"] = json.dumps(
                    [node.get(k) for k in ("name", "type", "server", "port")]
                )
            return result
    except ERRORS:
        return {}


def digest(ip):
    return hashlib.sha256(ip.encode()).hexdigest()


def masked(ip):
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return str(addr).split(".")[0] + ".*.*." + str(addr).split(".")[-1]
    return ":".join(addr.exploded.split(":")[:2]) + ":…"


def public(row):
    return dict(row, ip=masked(row["ip"])) if row.get("ip") else {}


def ipquery(ip, proxy=None):
    ip = address(ip)
    result = record(fetch("https://api.ipquery.io/" + ip + "?format=json", proxy=proxy))
    if address(result.get("ip")) != ip:
        raise policy.Error("查询服务未确认该地址，请稍后重试")
    return result


def reputation(ip, proxy=None):
    ip = address(ip)
    try:
        row = ipquery(ip, proxy).get("risk")
        if not isinstance(row, dict):
            raise policy.Error("信誉服务未确认该地址，请稍后重试")
    except ERRORS:
        if not os.environ.get("VIASWITCH_ABUSEIPDB_KEY"):
            raise
        row = {}
    labels = {"is_proxy": "代理", "is_vpn": "VPN", "is_tor": "Tor"}
    network = (
        "数据中心" if row.get("is_datacenter") is True else "移动网络" if row.get("is_mobile") is True else ""
    )
    abuse = None
    if os.environ.get("VIASWITCH_ABUSEIPDB_KEY"):
        try:
            abuse = abuse_reports(ip, proxy)
        except ERRORS:
            abuse = "未确认"
    return {
        "flags": [name for key, name in labels.items() if row.get(key) is True],
        "abuse": abuse,
        "checked": sum(type(row.get(key)) is bool for key in labels),
        "network": network,
        "time": int(time.time()),
    }


def check_addresses(addresses, proxy):
    if len(addresses) == 1:
        return reputation(addresses[0], proxy)

    def check(ip):
        try:
            result = reputation(ip, proxy)
        except ERRORS:
            result = {"failed": True}
        return dict(result, ip=masked(ip))

    with ThreadPoolExecutor(max_workers=3) as pool:
        return {"results": list(pool.map(check, addresses))}


def abuse_reports(ip, proxy=None):
    # No redirects, no CLI key, no URLs supplied by the client.
    if proxy is None:
        client = http.client.HTTPSConnection("api.abuseipdb.com", timeout=5)
    else:
        client = http.client.HTTPSConnection("127.0.0.1", proxy["port"], timeout=5)
        auth = base64.b64encode(("probe:" + proxy["password"]).encode()).decode()
        client.set_tunnel("api.abuseipdb.com", 443, headers={"Proxy-Authorization": "Basic " + auth})
    try:
        client.request(
            "GET",
            "/api/v2/check?maxAgeInDays=30&ipAddress=" + address(ip),
            headers={
                "Key": os.environ["VIASWITCH_ABUSEIPDB_KEY"],
                "Accept": "application/json",
            },
        )
        response = client.getresponse()
        if response.status != 200:
            raise ValueError("无法读取举报记录")
        data = record(response.read(65536))["data"]
        if address(data["ipAddress"]) != ip or type(data["totalReports"]) is not int:
            raise ValueError("举报记录不匹配")
        return str(data["totalReports"]) + " 条"
    finally:
        client.close()
