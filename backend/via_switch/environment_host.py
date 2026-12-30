"""Only desktop actions can opt into reversible host changes. Never edit managed browsers."""

import json
import locale
import os
import re
import subprocess
import time
from pathlib import Path
from urllib.parse import urlencode

from . import policy, portable, subscriptions

REGIONS = {
    "US": "en-US",
    "JP": "ja-JP",
    "GB": "en-GB",
    "DE": "de-DE",
    "CA": "en-CA",
    "AU": "en-AU",
    "SG": "en-SG",
    "TW": "zh-TW",
    "HK": "zh-HK",
    "FR": "fr-FR",
    "KR": "ko-KR",
}
# Keep the IANA country alongside the Windows name. Different countries can share a Windows zone.
ZONES = {
    "America/Los_Angeles": ("US", "Pacific Standard Time"),
    "America/New_York": ("US", "Eastern Standard Time"),
    "America/Chicago": ("US", "Central Standard Time"),
    "America/Denver": ("US", "Mountain Standard Time"),
    "America/Phoenix": ("US", "US Mountain Standard Time"),
    "America/Anchorage": ("US", "Alaskan Standard Time"),
    "Pacific/Honolulu": ("US", "Hawaiian Standard Time"),
    "Asia/Tokyo": ("JP", "Tokyo Standard Time"),
    "Europe/London": ("GB", "GMT Standard Time"),
    "Europe/Berlin": ("DE", "W. Europe Standard Time"),
    "Europe/Paris": ("FR", "Romance Standard Time"),
    "Asia/Singapore": ("SG", "Singapore Standard Time"),
    "Asia/Taipei": ("TW", "Taipei Standard Time"),
    "Asia/Hong_Kong": ("HK", "China Standard Time"),
    "Asia/Seoul": ("KR", "Korea Standard Time"),
    "America/Toronto": ("CA", "Eastern Standard Time"),
    "America/Vancouver": ("CA", "Pacific Standard Time"),
    "Australia/Sydney": ("AU", "AUS Eastern Standard Time"),
}
FAILURES = (ValueError, OSError, subprocess.SubprocessError)


def run(*args):
    return subprocess.run(
        args, capture_output=True, text=True, timeout=45, check=True, creationflags=portable.NO_WINDOW
    ).stdout.strip()


def powershell(script):
    return run(
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$ErrorActionPreference='Stop'; " + script,
    )


HOST_NAMES = {"zone": "时区", "region": "地区格式", "systemLanguage": "系统首选语言"}


def language_tags(tags):
    if (
        not isinstance(tags, list)
        or not tags
        or any(
            not isinstance(tag, str) or not re.fullmatch(r"[a-zA-Z]{2,8}(?:-[a-zA-Z0-9]{1,8})*", tag)
            for tag in tags
        )
        or len({t.lower() for t in tags}) != len(tags)
    ):
        raise policy.Error("无法确认完整的语言顺序")
    return tags


def read_languages():
    if portable.is_darwin():
        raw = run("/usr/bin/defaults", "read", "-g", "AppleLanguages").strip()
        if not raw.startswith("(") or not raw.endswith(")"):
            raise policy.Error("无法读取系统语言列表")
        return language_tags(
            [
                item.strip()[1:-1]
                if item.strip().startswith('"') and item.strip().endswith('"')
                else item.strip()
                for item in raw[1:-1].split(",")
            ]
        )
    if portable.is_windows():
        return language_tags(powershell("(Get-WinUserLanguageList).LanguageTag -join ','").split(","))
    raise policy.Error("当前系统仅支持检测")


def write_languages(tags):
    language_tags(tags)
    if portable.is_darwin():
        run("/usr/bin/defaults", "write", "-g", "AppleLanguages", "-array", *tags)
    elif portable.is_windows():
        # Keep existing language objects, including their keyboard and handwriting preferences.
        wanted = ",".join("'" + tag + "'" for tag in tags)
        powershell(
            "$list=Get-WinUserLanguageList; $old=@{}; foreach($item in $list){$old[$item.LanguageTag]=$item}; "
            "$list.Clear(); foreach($tag in @(" + wanted + ")){"
            "if($old.ContainsKey($tag)){ $list.Add($old[$tag]) } "
            "else { $list.Add((New-WinUserLanguageList -Language $tag)[0]) }}; "
            "Set-WinUserLanguageList -LanguageList $list -Force"
        )
    else:
        raise policy.Error("当前系统仅支持检测")


def read(key):
    if key == "systemLanguage":
        return read_languages()
    if portable.is_windows():
        return run("tzutil.exe", "/g") if key == "zone" else powershell("(Get-Culture).Name")
    if key == "zone":
        path = str(Path("/etc/localtime").resolve())
        return path.split("/zoneinfo/")[-1] if "/zoneinfo/" in path else ""
    if portable.is_darwin():
        return run("/usr/bin/defaults", "read", "-g", "AppleLocale")
    return locale.getlocale()[0] or ""


def preferred_language():
    try:
        if portable.is_darwin():
            raw = run("/usr/bin/defaults", "read", "-g", "AppleLanguages")
            match = re.search(r"[a-z]{2,3}(?:-[a-zA-Z0-9]{2,8})*", raw)
            return match.group() if match else ""
        if portable.is_windows():
            return powershell("(Get-WinUserLanguageList)[0].LanguageTag")
        return (locale.getlocale()[0] or "").replace("_", "-")
    except FAILURES:
        return ""


def host():
    result = {}
    for key in ("zone", "region"):
        try:
            result[key] = read(key)
        except FAILURES:
            result[key] = ""
    if portable.is_darwin() or portable.is_windows():
        try:
            result["systemLanguage"] = read("systemLanguage")[0]
        except FAILURES:
            result["systemLanguage"] = ""
    return result


def target(country, zone):
    language = REGIONS.get(country, "")
    zone_country, windows_zone = ZONES.get(zone, (None, ""))
    # The exit can establish the locale even if no city-level timezone is available.
    if portable.is_windows():
        return {
            "zone": windows_zone if country == zone_country else "",
            "region": language,
            "language": language,
            "systemLanguage": language,
        }
    if portable.is_darwin():
        return {
            "zone": zone if country == zone_country else "",
            "region": language.replace("-", "_"),
            "language": language,
            "systemLanguage": language,
        }
    return {}


def write(key, value):
    if key == "systemLanguage":
        write_languages(value)
    elif key == "zone":
        if portable.is_windows():
            run("tzutil.exe", "/s", value)
        elif portable.is_darwin() and re.fullmatch(r"[A-Za-z_+-]+(?:/[A-Za-z0-9_+-]+){0,2}", value):
            run(
                "/usr/bin/osascript",
                "-e",
                'do shell script "/usr/sbin/systemsetup -settimezone '
                + value
                + '" with administrator privileges',
            )
        else:
            raise policy.Error("系统时区不可写")
    elif key == "region" and re.fullmatch(r"[a-zA-Z0-9_@=;.-]{2,80}", value):
        if portable.is_windows():
            powershell("Set-Culture -CultureInfo '" + value + "'")
        elif portable.is_darwin():
            run("/usr/bin/defaults", "write", "-g", "AppleLocale", "-string", value)
        else:
            raise policy.Error("当前系统仅支持检测")
    else:
        raise policy.Error("不支持此设置")


def write_and_verify(key, value):
    # systemsetup may return before /etc/localtime changes, or report an error after writing.
    failure = None
    try:
        write(key, value)
    except FAILURES as error:
        failure = error
    for attempt in range(9 if key == "zone" else 1):
        if attempt:
            time.sleep(0.25)
        try:
            if read(key) == value:
                return
        except FAILURES:
            pass
    if failure:
        raise failure
    raise policy.Error("系统仍未切换，请检查自动设置")


def recovery_fields(state):
    """Only expose the setting names, never the user's original values."""
    try:
        saved = json.loads((state / "environment-recovery.json").read_bytes())
    except (OSError, ValueError):
        return []
    return [name for key, name in HOST_NAMES.items() if key in saved] if isinstance(saved, dict) else []


def change(state, changes=None):
    path = state / "environment-recovery.json"
    saved = json.loads(path.read_bytes()) if path.is_file() else {}
    restoring = changes is None
    errors = []
    for key in list(saved if restoring else changes):
        try:
            if key not in HOST_NAMES:
                raise policy.Error("未知恢复项")
            old = read(key)
            if not old:
                raise policy.Error("无法读取原值")
            if key in saved and old not in (
                saved[key]["previous"],
                saved[key]["applied"],
                saved[key].get("pending"),
            ):
                raise policy.Error("设置已被其他程序修改")
            value = saved[key]["previous"] if restoring else changes[key]
            if key == "systemLanguage" and not restoring:
                language_tags([value])
                value = [value] + [tag for tag in old if tag.lower() != value.lower()]
            if not restoring and old == value and key not in saved:
                continue
            if not restoring:
                saved[key] = {
                    "previous": saved.get(key, {}).get("previous", old),
                    "applied": old,
                    "pending": value,
                }
                subscriptions.atomic_write(path, json.dumps(saved).encode())
            if old != value:
                write_and_verify(key, value)
            if not restoring:
                saved[key] = {"previous": saved[key]["previous"], "applied": value}
                subscriptions.atomic_write(path, json.dumps(saved).encode())
            else:
                del saved[key]
                if saved:
                    subscriptions.atomic_write(path, json.dumps(saved).encode())
                else:
                    path.unlink()
        except FAILURES as error:
            reason = str(error) if isinstance(error, policy.Error) else "请确认系统授权后重试"
            errors.append(HOST_NAMES.get(key, "设置") + "未确认，" + reason + "。")
    if errors:
        raise policy.Error("".join(errors))


def browser_folder(country, language, rtc):
    if not re.fullmatch("[A-Z]{2}", country):
        raise ValueError("地区无效")
    base = (
        Path(os.environ["LOCALAPPDATA"])
        if portable.is_windows()
        else Path.home() / "Library/Application Support"
    )
    return base / "ViaSwitch Browser" / ("browser-" + country + "-" + str(int(language)) + str(int(rtc)))


def browser_review(country, fields):
    """Only inspect ViaSwitch's own isolated profile. No extension names or IDs leave this function."""
    if not country or not ({"language", "rtc"} & set(fields)):
        return {"state": "未选择独立窗口或目标地区"}
    try:
        profile = browser_folder(country, "language" in fields, "rtc" in fields) / "Default"
        if not profile.is_dir():
            return {"state": "尚未创建独立窗口"}
        affected = set()
        custom = False
        checked = False
        for filename in ("Preferences", "Secure Preferences"):
            file = profile / filename
            if not file.is_file():
                continue
            if file.resolve() != file or file.stat().st_size > 8388608:
                return {"state": "未验证"}
            prefs = json.loads(file.read_bytes())
            checked = True
            custom |= prefs.get("proxy", {}).get("mode", "system") != "system"
            for key, extension in prefs.get("extensions", {}).get("settings", {}).items():
                if extension.get("state") == 0 or extension.get("disable_reasons"):
                    continue
                permissions = extension.get("active_permissions", {}).get("api", [])
                if {"proxy", "privacy", "webRequestBlocking", "declarativeNetRequest"}.intersection(
                    permissions
                ):
                    affected.add(key)
        if checked:
            return {"state": "已检查独立配置", "proxy": custom, "extensions": len(affected)}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
        pass
    return {"state": "未验证"}


def browser(state, country, language, rtc, *, zone=""):
    # Isolated profile: no changes to an existing user profile or enterprise policies.
    args = []
    language_tag = REGIONS.get(country, "") if language else ""
    if language_tag:
        args.extend(["--lang=" + language_tag, "--accept-lang=" + language_tag])
        if portable.is_darwin():
            args.extend(["-AppleLanguages", "(" + language_tag + ")"])
    if rtc:
        args.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
    if not args:
        raise policy.Error("请选择浏览器选项")
    if portable.is_darwin():
        choices = [
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
        ]
    elif portable.is_windows():
        choices = [
            Path(os.environ[root]) / name
            for root in ("ProgramFiles", "ProgramFiles(x86)")
            if root in os.environ
            for name in ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe")
        ]
    else:
        choices = []
    binary = next((p for p in choices if p.is_file()), None)
    if not binary:
        raise policy.Error("未找到标准安装位置的 Chrome 或 Edge")
    folder = browser_folder(country, language, rtc)
    folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    # The fragment belongs to this launch, so another profile cannot replace its targets.
    page = state.resolve() / "browser-environment.html"
    targets = urlencode({"language": language_tag, "zone": zone, "rtc": int(rtc)})
    subscriptions.atomic_write(
        page,
        """<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';script-src 'unsafe-inline';style-src 'unsafe-inline'">
<title>ViaSwitch · 独立浏览器</title>
<style>body{font:16px/1.7 system-ui;max-width:34em;margin:14vh auto;padding:2em;color:#24344a}
h1{font-size:22px}p{padding:12px 0;border-bottom:1px solid #ddd}b{float:right}small{display:block;color:#59636e}
.ok{color:#177447}.warn{color:#98530b}</style>
<h1>独立浏览器</h1><p>网页读取的语言<b id="language"></b><small></small></p>
<p>网页读取的时区<b id="zone"></b><small></small></p>
<p>WebRTC<b id="rtc">检测中…</b><small>通过 Google STUN 检查。没有样本也不能确认已阻止直连。</small></p>
<small>仅检查当前窗口。日常浏览器和 ViaSwitch 界面语言保持原样。</small>
<script>
const targets = new URLSearchParams(location.hash.slice(1));
function check(key, actual) {
  const value = document.getElementById(key);
  value.textContent = actual || "未确认";
  const expected = targets.get(key);
  if (!expected || !actual) return;
  const match = actual.toLowerCase() === expected.toLowerCase();
  const note = value.nextElementSibling;
  note.className = match ? "ok" : "warn";
  note.textContent = match ? "与目标一致" : "与目标 " + expected + " 不同，请核对设置。";
}
check("language", navigator.language);
check("zone", Intl.DateTimeFormat().resolvedOptions().timeZone);
async function checkRTC(){
  const value=document.getElementById("rtc");
  let pc;
  try {
    pc=new RTCPeerConnection({iceServers:[{urls:"stun:stun.l.google.com:19302"}]});
    const addresses=new Set();
    const done=new Promise(resolve=>{
      const timeout=setTimeout(resolve,4500);
      pc.onicecandidate=({candidate})=>{
        if (!candidate) {clearTimeout(timeout);resolve();}
        else if (candidate.type==="srflx" && candidate.address) addresses.add(candidate.address);
      };
    });
    pc.createDataChannel("check");
    await pc.setLocalDescription(await pc.createOffer());
    await done;
    value.textContent=addresses.size ? "发现 "+addresses.size+" 个公网候选" : "未取得公网候选";
    if (addresses.size) {
      value.className="warn";
      value.nextElementSibling.textContent="当前窗口可能通过 UDP 连接。请检查代理和浏览器设置。";
    }
  } catch {value.textContent="未验证";}
  finally {if(pc) pc.close();}
}
if(targets.get("rtc")==="1")checkRTC();
else document.getElementById("rtc").parentElement.hidden=true;
</script></html>""".encode(),
    )
    subprocess.Popen(
        [
            str(binary),
            "--user-data-dir=" + str(folder),
            "--no-first-run",
            *args,
            page.as_uri() + "#" + targets,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=portable.NO_WINDOW,
    )
