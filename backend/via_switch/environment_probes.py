"""Bounded, anonymous connectivity checks for an explicit desktop diagnostic."""

import base64
import hashlib
import http.client
import itertools
import os
import re
import socket
import ssl
import statistics
import subprocess
import time
from email.utils import parsedate_to_datetime

from . import portable

STREAM = "stream.wikimedia.org"
NETWORK_ERRORS = (
    OSError,
    http.client.HTTPException,
    ValueError,
    KeyError,
    TypeError,
    subprocess.SubprocessError,
)


def failure(error):
    if isinstance(error, subprocess.CalledProcessError):
        return {
            5: "DNS",
            6: "DNS",
            7: "连接失败",
            28: "超时",
            35: "TLS 握手失败",
            51: "证书验证失败",
            60: "证书验证失败",
            56: "连接中断",
        }.get(error.returncode, "请求失败")
    for kind, reason in (
        (ssl.SSLCertVerificationError, "证书验证失败"),
        (ssl.SSLError, "TLS 握手失败"),
        (socket.gaierror, "DNS"),
        ((TimeoutError, subprocess.TimeoutExpired), "超时"),
        (ConnectionRefusedError, "连接被拒绝"),
        (ConnectionError, "连接中断"),
    ):
        if isinstance(error, kind):
            return reason
    return "请求失败"


def tunnel(proxy, site):
    client = http.client.HTTPSConnection("127.0.0.1", proxy["port"], timeout=4)
    auth = base64.b64encode(("probe:" + proxy["password"]).encode()).decode()
    client.set_tunnel(site, 443, headers={"Proxy-Authorization": "Basic " + auth})
    return client


def websocket(proxy):
    client = tunnel(proxy, "ws.chatgpt.com")
    try:
        key = base64.b64encode(os.urandom(16)).decode()
        client.request(
            "GET",
            "/",
            headers={
                "Connection": "Upgrade",
                "Upgrade": "websocket",
                "Sec-WebSocket-Version": "13",
                "Sec-WebSocket-Key": key,
            },
        )
        response = client.getresponse()
        expected = base64.b64encode(
            hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode(), usedforsecurity=False
            ).digest()
        ).decode()
        valid = (
            response.status == 101
            and response.getheader("Upgrade", "").lower() == "websocket"
            and "upgrade"
            in (part.strip() for part in response.getheader("Connection", "").lower().split(","))
            and response.getheader("Sec-WebSocket-Accept") == expected
        )
        return {"code": response.status, "websocket": valid}
    finally:
        client.close()


def stream(proxy):
    """No account data. Require multiple complete SSE frames, separated in time."""
    try:
        client = tunnel(proxy, STREAM)
        try:
            client.request(
                "GET",
                "/v2/stream/recentchange",
                headers={
                    "Accept": "text/event-stream",
                    "User-Agent": "ViaSwitch/diagnostic (network connectivity check)",
                },
            )
            response = client.getresponse()
            if (
                response.status != 200
                or response.getheader("Content-Type", "").split(";")[0].strip() != "text/event-stream"
            ):
                return "未验证"
            start = time.monotonic()
            first = None
            pending = b""
            total = 0
            while total < 262144 and time.monotonic() - start < 6:
                chunk = response.read1(8192)
                if not chunk:
                    break
                total += len(chunk)
                frames = (pending + chunk).replace(b"\r\n", b"\n").split(b"\n\n")
                pending = frames.pop()
                for frame in frames:
                    if re.search(rb"(?m)^data:", frame):
                        now = time.monotonic()
                        if first is None:
                            first = now
                        elif now - first >= 2:
                            return "已连续接收 2 秒以上"
            return "连续性未验证"
        finally:
            client.close()
    except NETWORK_ERRORS as error:
        return failure(error)


def clock_offset(response, started, ended):
    if ended - started > 4 or ended < started or response.getheader("Age", "0") != "0":
        return None
    try:
        date = parsedate_to_datetime(response.getheader("Date", ""))
        if date.tzinfo:
            return round((started + ended) / 2 - date.timestamp())
    except (ValueError, TypeError, OverflowError, OSError):
        pass
    return None


def quality(proxy):
    elapsed = []
    offsets = []
    errors = []
    for _ in range(3):
        before = time.monotonic()
        try:
            client = tunnel(proxy, "www.cloudflare.com")
            try:
                started = time.time()
                client.request("GET", "/cdn-cgi/trace", headers={"Cache-Control": "no-cache"})
                response = client.getresponse()
                if response.status != 200:
                    errors.append("HTTP " + str(response.status))
                    continue
                elapsed.append(round((time.monotonic() - before) * 1000))
                offset = clock_offset(response, started, time.time())
                if offset is not None:
                    offsets.append(offset)
            finally:
                client.close()
        except NETWORK_ERRORS as error:
            errors.append(failure(error))
        if time.monotonic() - before > 3:
            break
    return {
        "success": len(elapsed),
        "total": len(elapsed) + len(errors),
        "errors": list(dict.fromkeys(errors)),
        "median": round(statistics.median(elapsed)) if elapsed else None,
        "jitter": round(statistics.mean(abs(a - b) for a, b in itertools.pairwise(elapsed)))
        if len(elapsed) > 1
        else None,
        "clock": round(statistics.median(offsets)) if len(offsets) >= 2 else None,
    }


def packet_loss():
    # This is ICMP on the OS route, never an HTTP proxy packet-loss measurement.
    options = (
        ["-n", "4", "-w", "1000"]
        if portable.is_windows()
        else ["-n", "-c", "4", "-W", "1000" if portable.is_darwin() else "1"]
    )
    try:
        output = subprocess.run(
            ["ping", *options, "1.1.1.1"],
            capture_output=True,
            check=False,
            timeout=7,
            creationflags=portable.NO_WINDOW,
        ).stdout
        count = len(re.findall(rb"(?i)\bttl[= ]\d+", output))
        return (4 - count) * 25 if 0 < count <= 4 else None
    except NETWORK_ERRORS:
        return None
