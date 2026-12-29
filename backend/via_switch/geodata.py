"""Fixed Mihomo GeoIP/GeoSite resources. Only explicit updates access the network."""

import hashlib
import json
import re
from pathlib import Path

from . import policy, subscriptions

ASSETS = Path(__file__).with_name("assets")
MANIFEST = json.loads((ASSETS / "geo.json").read_bytes())
BUNDLED = MANIFEST["sha256"]
LIMIT = 24_000_000
UPSTREAM = "MetaCubeX/meta-rules-dat"


def pins(settings):
    selected = settings.get("geo", BUNDLED)
    if (
        not isinstance(selected, dict)
        or selected.keys() != BUNDLED.keys()
        or not all(isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v) for v in selected.values())
    ):
        raise policy.Error("地理数据库版本信息无效")
    return selected


def version(settings):
    selected = pins(settings)
    if selected == BUNDLED:
        return "内置 " + MANIFEST["version"]
    return " / ".join(selected[name][:10] for name in BUNDLED)


def _verified(data, digest):
    if not 0 < len(data) <= LIMIT or hashlib.sha256(data).hexdigest() != digest:
        raise policy.Error("地理数据库校验失败，请重试手动更新或恢复安装包")
    return data


def _cache(state, digest):
    return Path(state) / "geodata" / (digest + ".dat")


def _read(path, digest):
    with path.open("rb") as stream:
        return _verified(stream.read(LIMIT + 1), digest)


def stage(directory, state, settings):
    selected = pins(settings)
    for name, bundled in BUNDLED.items():
        digest = selected[name]
        source = ASSETS / name if digest == bundled else _cache(state, digest)
        target = Path(directory) / name
        if (
            target.is_file()
            and not target.is_symlink()
            and target.stat().st_size <= LIMIT
            and hashlib.sha256(target.read_bytes()).hexdigest() == digest
        ):
            continue
        subscriptions.atomic_write(target, _read(source, digest))


def prepare_runtime(config, directory):
    # Stage before startup so adding a geo rule during a live session never triggers a core download.
    if "_state_dir" in config:
        stage(directory, config["_state_dir"], config["mihomo"])


def transfer(settings, state, channel, *, receiving):
    # Keep binary resources out of the JSON/session cache limit. Never accept paths or file names from a peer.
    selected = pins(settings)
    for name in BUNDLED:
        digest = selected[name]
        if digest != BUNDLED[name]:
            path = _cache(state, digest)
            if receiving:
                subscriptions.atomic_write(path, _verified(channel.recv_bytes(LIMIT), digest))
            else:
                channel.send_bytes(_read(path, digest))


def fetch(state):
    base = f"https://github.com/{UPSTREAM}/releases/download/latest/"
    selected = {}
    for name in BUNDLED:
        filename = name.lower()
        checksum = subscriptions.download(base + filename + '.sha256sum', limit=256).split()
        if len(checksum) != 2 or checksum[1] != filename.encode():
            raise policy.Error('地理数据库校验清单无效，保留原版本')
        selected[name] = checksum[0].decode('ascii')
    pins({'geo': selected})
    if selected == BUNDLED:
        return selected
    # A future app upgrade can change either bundled digest, so retain both members of a pinned pair.
    for name, digest in selected.items():
        if digest == BUNDLED[name]:
            body = _read(ASSETS / name, digest)
        else:
            body = subscriptions.download(base + name.lower(), limit=LIMIT)
        subscriptions.atomic_write(_cache(state, digest), _verified(body, digest))
    return selected


def probe(config):
    # Validate the pair and all referenced categories, even for currently inactive rules.
    rules = ["GEOSITE,cn,DIRECT", "GEOIP,cn,DIRECT"]
    for row in config["rules"][:-1]:
        rules.extend(
            f"{term['matcher']},{term['value']},DIRECT"
            for term in policy.predicates_for(row)
            if term["matcher"] in ("GEOSITE", "GEOIP")
        )
    return {
        "geodata-mode": True,
        "geo-auto-update": False,
        "rules": list(dict.fromkeys(rules)) + ["MATCH,DIRECT"],
    }
