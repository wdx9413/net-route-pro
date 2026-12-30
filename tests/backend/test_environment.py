import json
import unittest
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, Mock, patch

from via_switch import environment as env
from via_switch import policy


class EnvironmentTest(unittest.TestCase):
    def test_address(self):
        result = env.location(
            {
                "success": True,
                "ip": "8.8.8.8",
                "country_code": "US",
                "timezone": {"id": "America/Los_Angeles"},
            }
        )
        self.assertEqual(result["country"], "US")
        for ip in ["127.0.0.1", "192.168.0.1", "198.18.1.2", "bad"]:
            with self.assertRaises(ValueError):
                env.location({"success": True, "ip": ip, "country_code": "US"})

    def test_protection(self):
        route = {
            "exit": "work",
            "nodes": ["a", "b"],
            "mode": "country",
            "country": "US",
        }
        result = {
            "proxy-groups": [
                {
                    "name": policy.action("work"),
                    "type": "fallback",
                    "proxies": ["DIRECT"],
                }
            ],
            "proxies": [
                {"name": "work:n0 a", "type": "ss"},
                {"name": "work:n1 b", "type": "ss"},
            ],
        }
        policy.environment_group(result, route)
        group = result["proxy-groups"][0]
        self.assertEqual(group["proxies"], ["REJECT", "work:n0 a", "work:n1 b"])
        self.assertEqual(group["type"], "select")
        self.assertFalse(env.eligible(route, {"country": "JP"}))
        self.assertTrue(env.eligible(route, {"country": "US"}))

    def test_geo_backup_keeps_same_proxy(self):
        from via_switch import egress

        proxy = {"port": 12345, "password": "local"}
        with patch.object(egress, "fetch", side_effect=[OSError(), "ip=8.8.8.8\nloc=JP\n"]) as fetch:
            result = egress.probe_location(proxy)
            self.assertEqual(result["zone"], "Asia/Tokyo")
            self.assertEqual(result["country"], "JP")
            self.assertTrue(all(c.kwargs["proxy"] is proxy for c in fetch.call_args_list))
        with (
            patch.object(egress, "fetch", side_effect=[OSError(), "ip=8.8.8.8\nloc=XX\n"]),
            self.assertRaises(ValueError),
        ):
            egress.probe_location(proxy)

    def test_egress(self):
        from via_switch import egress

        with patch.object(
            egress,
            "fetch",
            side_effect=[
                "8.8.8.8",
                json.dumps({"success": True, "ip": "8.8.8.8", "country_code": "US"}),
            ],
        ):
            self.assertEqual(egress.system_sample(4)["country"], "US")
        with patch.object(egress, "fetch", side_effect=["8.8.8.8", "{}"]):
            self.assertEqual(egress.system_sample(4), {"ip": "8.8.8.8"})
        with patch.object(egress, "fetch", side_effect=["8.8.8.8", "::1"]):
            self.assertEqual(egress.system_sample(6), {})
            self.assertEqual(egress.system_sample(6), {})
        with self.assertRaises(TypeError):
            egress.record("[]")
        with (
            patch.dict("os.environ", {"VIASWITCH_ABUSEIPDB_KEY": ""}),
            patch.object(
                egress,
                "fetch",
                return_value=json.dumps({"ip": "8.8.8.8", "risk": {"is_vpn": True, "is_mobile": True}}),
            ),
        ):
            self.assertEqual(egress.reputation("8.8.8.8")["flags"], ["VPN"])
            with self.assertRaises(policy.Error):
                egress.reputation("1.1.1.1")
        with patch("subprocess.run", return_value=Mock(stdout=b"{}")) as run:
            self.assertEqual(egress.fetch(egress.GEO, family=4), "{}")
            self.assertIn("-4", run.call_args.args[0])
            with self.assertRaises(KeyError):
                egress.fetch(egress.GEO, proxy={})
            self.assertEqual(run.call_count, 1)
            egress.fetch(egress.GEO, proxy={"port": 9988, "password": "local"})
            self.assertIn("http://127.0.0.1:9988", run.call_args.args[0])
            self.assertNotIn("probe:local", str(run.call_args.args))
        self.assertEqual(egress.masked("2606:4700:4700::1111"), "2606:4700:…")

    def test_host_restore(self):
        from via_switch import environment_host as h

        values = {"zone": "Asia/Shanghai", "region": "zh_CN"}

        def write(k, v):
            if v == "bad":
                raise OSError()
            values[k] = v

        with (
            TemporaryDirectory() as root,
            patch.object(h, "read", side_effect=values.get),
            patch.object(h, "write", side_effect=write),
        ):
            state = Path(root)
            h.change(state, {"zone": "Asia/Tokyo", "region": "ja_JP"})
            self.assertEqual(values["zone"], "Asia/Tokyo")
            with self.assertRaises(policy.Error):
                h.change(state, {"zone": "bad"})
            values["region"] = "fr_FR"
            with self.assertRaises(policy.Error):
                h.change(state)
            self.assertEqual(values, {"zone": "Asia/Shanghai", "region": "fr_FR"})
            values["region"] = "ja_JP"
            h.change(state)
            self.assertEqual(values["region"], "zh_CN")
            self.assertFalse(list(state.iterdir()))

    def test_delayed_zone_confirmation(self):
        from via_switch import environment_host as h

        with (
            TemporaryDirectory() as root,
            patch.object(h, "read", side_effect=["Asia/Shanghai", "Asia/Shanghai", "Asia/Tokyo"]),
            patch.object(h, "write", side_effect=OSError()),
            patch.object(h.time, "sleep"),
        ):
            h.change(Path(root), {"zone": "Asia/Tokyo"})
            record = json.loads((Path(root) / "environment-recovery.json").read_bytes())
            self.assertEqual(record["zone"], {"previous": "Asia/Shanghai", "applied": "Asia/Tokyo"})

    def test_preferred_languages_keep_order_and_recover_after_external_edits(self):
        h = env.host
        previous = ["zh-Hans-CN", "en-CN", "ja-JP"]
        current = previous.copy()

        def defaults(*args):
            if args[1] == "read":
                return "(" + ", ".join(json.dumps(tag) for tag in current) + ")"
            self.assertEqual(args[1:5], ("write", "-g", "AppleLanguages", "-array"))
            current[:] = args[5:]

        with (
            TemporaryDirectory() as tmp,
            patch.object(h.portable, "system", return_value="Darwin"),
            patch.object(h, "run", side_effect=defaults),
        ):
            root = Path(tmp)
            h.change(root, {"systemLanguage": "ja-JP"})
            self.assertEqual(current, ["ja-JP", "zh-Hans-CN", "en-CN"])
            h.change(root, {"systemLanguage": "en-US"})
            self.assertEqual(current[0], "en-US")
            current.append("de-DE")
            with self.assertRaisesRegex(policy.Error, "系统首选语言"):
                h.change(root)
            self.assertIn("de-DE", current)
            current.pop()
            h.change(root)
            self.assertEqual(current, previous)
            self.assertFalse((root / "environment-recovery.json").exists())
            with self.assertRaises(policy.Error):
                h.write("systemLanguage", ["ja-JP", "bad'"])
            with patch.object(h, "run", return_value='("en-US", broken!)'), self.assertRaises(policy.Error):
                h.read("systemLanguage")

    def test_windows_system_language_keeps_input_methods(self):
        with (
            patch.object(env.host.portable, "system", return_value="Windows"),
            patch.object(env.host, "powershell", return_value="zh-CN,en-US") as ps,
        ):
            self.assertEqual(env.host.read("systemLanguage"), ["zh-CN", "en-US"])
            env.host.write("systemLanguage", ["ja-JP", "zh-CN", "en-US"])
            self.assertIn("Set-WinUserLanguageList", ps.call_args.args[0])
            self.assertIn("Get-WinUserLanguageList", ps.call_args.args[0])
            self.assertNotIn("Set-WinUILanguageOverride", ps.call_args.args[0])

    def test_host_adapters(self):
        from via_switch import environment_host as h

        with (
            patch.object(h, "run", return_value="en-US") as run,
            patch.object(h.portable, "system", return_value="Windows"),
        ):
            self.assertEqual(h.target("JP", "Asia/Tokyo")["zone"], "Tokyo Standard Time")
            self.assertEqual(h.host()["region"], "en-US")
            h.write("zone", "Tokyo Standard Time")
            run.assert_called_with("tzutil.exe", "/s", "Tokyo Standard Time")
            h.write("region", "ja-JP")
            self.assertIn("Set-Culture", run.call_args.args[-1])
            with self.assertRaises(policy.Error):
                h.write("region", "bad'")
        with (
            patch.object(h, "run", return_value="en_US") as run,
            patch.object(h.portable, "system", return_value="Darwin"),
        ):
            self.assertEqual(h.target("US", "America/Denver")["region"], "en_US")
            self.assertEqual(h.target("JP", "Asia/Tokyo")["language"], "ja-JP")
            self.assertEqual(h.target("US", "America/Denver")["language"], "en-US")
            self.assertEqual(h.target("US", "")["language"], "en-US")
            self.assertEqual(h.target("US", "Asia/Tokyo")["zone"], "")
            self.assertEqual(h.target("CA", "America/Toronto")["language"], "en-CA")
            self.assertEqual(h.target("XX", "")["language"], "")
            self.assertEqual(h.read("region"), "en_US")
            h.write("zone", "Asia/Tokyo")
            self.assertIn("Asia/Tokyo", run.call_args.args[-1])
            with self.assertRaises(policy.Error):
                h.write("zone", "Asia/Tokyo; echo")
            h.write("region", "ja_JP")
            with (
                patch.object(Path, "is_file", return_value=True),
                patch.object(Path, "mkdir"),
                patch("subprocess.Popen") as launch,
            ):
                with patch.object(h.subscriptions, "atomic_write") as page:
                    h.browser(Path("."), "JP", True, True, zone="Asia/Tokyo")
                self.assertIn(b"navigator.language", page.call_args.args[1])
                self.assertIn("language=ja-JP&zone=Asia%2FTokyo", launch.call_args.args[0][-1])
                self.assertIn("与目标一致", page.call_args.args[1].decode())
                self.assertIn("--lang=ja-JP", launch.call_args.args[0])
        with patch.object(h.portable, "system", return_value="Linux"):
            self.assertEqual(h.target("JP", "Asia/Tokyo"), {})
            with self.assertRaises(policy.Error):
                h.browser(Path("."), "JP", False, True)


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        from via_switch import application, core_manager

        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        project = Path(__file__).resolve().parents[2]
        c = json.loads((project / "product/default.json").read_text(encoding="utf-8"))
        c["mihomo"]["binary"] = str(core_manager.bundled_location())
        c["subscriptions"][0].update(target="JP01", selections={}, local=True, url="")
        c["rules"] = [
            c["rules"][0],
            {
                "kind": "domain",
                "id": "sample",
                "name": "test",
                "domains": ["example.org"],
                "target": "primary",
                "enabled": True,
            },
            c["rules"][-1],
        ]
        c["rules"][0]["target"] = "DIRECT"
        c["rules"][-1].update(target="DIRECT", interface="")
        c["exits"] = []
        self.node = {
            "name": "JP01",
            "type": "socks5",
            "server": "127.0.0.1",
            "port": 19999,
        }
        cache = root / c["subscriptions"][0]["cache"]
        cache.parent.mkdir()
        cache.write_text(json.dumps({"proxies": [self.node]}))
        path = root / "config.json"
        path.write_text(json.dumps(c))
        self.store = application.Store(path)
        self.c = self.store.config()
        self.env = env.Environment(self.store)
        self.prefs = dict(env.DEFAULT, country="JP", exit="primary")
        self.sample = {
            "ip": "1.1.1.1",
            "country": "JP",
            "city": "Tokyo",
            "zone": "Asia/Tokyo",
            "elapsed": 26,
        }
        self.store.probe_interface = lambda: ""
        self.store.status = lambda: {"running": False}
        self.real_system_sample = env.egress.system_sample
        self.real_host = env.host.host
        self.addCleanup(patch.stopall)
        patch.object(env.egress, "resolver", return_value={}).start()
        patch.object(env.egress.probes, "packet_loss", return_value=None).start()
        patch.object(env.host, "browser_review", return_value={}).start()
        self.real_sample = env.egress.node_sample
        self.sampling = patch.object(env.egress, "node_sample", return_value=self.sample).start()
        patch.object(env.egress, "system_sample", return_value={"ip": "8.8.8.8", "country": "US"}).start()
        patch.object(env.host, "host", return_value={"zone": "Asia/Shanghai", "region": "zh_CN"}).start()

    def action(self, op, **kwargs):
        return self.env.action(dict(op="env_" + op, revision=self.store.revision(), **kwargs), False)

    def test_choices_are_independent_of_rules_and_confirmation(self):
        self.assertEqual(self.action("view")["choices"], ["zone"])
        report = self.action("check", settings=self.prefs)
        self.action("choices", fields=["language", "zone"])
        self.assertEqual(env.Environment(self.store).view(True)["choices"], ["language", "zone"])
        with self.assertRaises(policy.Error):
            self.action("choices", fields=["route"])
        self.action("choices", fields=[])
        self.assertFalse(self.action("view")["choices"])
        self.assertFalse(self.action("rtc", token=report["token"], addresses=["8.8.8.8"])["same"])
        self.assertNotIn("environment_route", self.store.config())

    def test_system_language_is_separate_from_browser_and_opt_out_persists(self):
        self.env.choices.parent.mkdir(exist_ok=True)
        self.env.choices.write_text('["zone", "language"]')
        self.assertEqual(self.action("view")["choices"], ["zone"])
        self.action("choices", fields=["language"])
        self.assertEqual(self.action("view")["choices"], ["language"])
        self.action("choices", fields=["systemLanguage"])
        with (
            patch.object(env.host.portable, "system", return_value="Darwin"),
            patch.object(env.host, "change") as change,
            patch.object(env.host, "browser") as browser,
        ):
            report = self.action("check", settings=self.prefs)
            result = self.env.action(
                {"op": "env_apply", "token": report["token"], "fields": ["systemLanguage"]}, True
            )
            change.assert_called_once_with(self.store.state, {"systemLanguage": "ja-JP"})
            browser.assert_not_called()
            self.assertIn("系统首选语言", result["message"])

    def test_diagnostics_compare_selected_rules_and_separate_system_echo(self):
        self.c["rules"][1]["domains"] = [
            "claude.ai",
            "anthropic.com",
            "claude.com",
            "hcaptcha.com",
            "challenges.cloudflare.com",
        ]
        self.store.save(self.c)
        self.store.status = lambda: {"running": True, "tun": True, "pending": True}
        active = policy.routing_snapshot(self.store.config())
        self.store._applied_metadata = lambda: {"routing": active}
        same = self.action("device", service="Claude")["routing"]
        self.assertEqual(same["status"], "same")
        self.assertEqual(same["differences"], {})
        self.assertTrue(same["echo"]["4"])
        active["rules"][1]["domains"].remove("challenges.cloudflare.com")
        diff = self.action("device", service="Claude")["routing"]
        self.assertEqual(diff["status"], "changed")
        self.assertEqual(list(diff["differences"]), ["challenges.cloudflare.com"])
        self.assertEqual(self.action("device", service="Google")["routing"]["differences"], {})
        self.store._applied_metadata = dict
        self.assertEqual(self.action("device", service="Claude")["routing"]["status"], "unknown")
        self.store.status = lambda: {"running": False}
        self.assertEqual(self.action("device", service="Claude")["routing"]["status"], "offline")

    def test_route_settings_and_adjustments_save_together(self):
        self.action("settings", settings=self.prefs, fields=["zone"])
        self.assertEqual(self.action("view")["choices"], ["zone"])
        with self.assertRaises(policy.Error):
            self.action("settings", settings=dict(self.prefs, country="US"), fields=["route"])
        self.assertEqual(self.action("view")["settings"], self.prefs)
        self.action("choices", fields=["rtc"])
        self.assertEqual(self.action("view")["choices"], ["rtc"])
        self.assertEqual(self.action("view")["settings"], self.prefs)

    def test_full_checks_compare_independent_samples_and_query_each_address_once(self):
        from via_switch import egress

        patch.object(egress, "node_sample", self.real_sample).start()
        with (
            patch.object(egress, "listener", return_value=nullcontext({"port": 1234})),
            patch.object(
                egress, "geo_location", side_effect=[dict(self.sample), dict(self.sample, ip="8.8.8.8")]
            ) as geo,
            patch.object(
                egress, "trace_location", side_effect=[OSError(), dict(self.sample, source="Cloudflare")]
            ) as trace,
            patch.object(egress, "test_site", return_value={}),
            patch.object(
                egress, "reputation", side_effect=[OSError(), {"checked": 3, "flags": ["VPN"]}]
            ) as risk,
        ):
            report = self.action("check", service="Claude", specified=True, full=True, settings=self.prefs)
            self.assertEqual((geo.call_count, trace.call_count), (2, 2))
            stats = report["stability"]
            self.assertEqual((stats["count"], stats["sources"], stats["addresses"]), (3, 2, 2))
            self.assertTrue(stats["changed"])
            self.assertNotIn("8.8.8.8", json.dumps(report))
            self.assertNotIn("1.1.1.1", json.dumps(report))
            results = self.action("reputation", token=report["token"])["results"]
            self.assertEqual(risk.call_count, 2)
            self.assertTrue(results[0]["failed"])
            self.assertEqual(results[1]["flags"], ["VPN"])
            self.assertNotIn("8.8.8.8", json.dumps(results))

    def test_dual_stack_is_not_ip_rotation_and_unavailable_is_not_pass(self):
        from via_switch import egress

        rows = [self.sample, dict(self.sample, ip="2606:4700:4700::1111", source="Cloudflare")]
        self.assertFalse(egress.stability(rows)["changed"])
        self.assertEqual(egress.stability(rows)["repeats"], 1)
        self.assertEqual(egress.stability([])["count"], 0)
        self.assertEqual(egress.stability([self.sample, self.sample])["repeats"], 2)

    def test_full_profile_is_explicit_and_checks_service_dependencies(self):
        self.c["rules"][1]["domains"] = ["claude.ai", "anthropic.com", "claude.com"]
        self.store.save(self.c)
        profile = self.action("view")
        self.assertFalse(self.sampling.called)
        hosts = {r["host"]: r for r in profile["extra"]}
        self.assertEqual(hosts["sso.claude.com"]["exit"], "primary")
        self.assertFalse(hosts["hcaptcha.com"]["exit"])
        self.action("check", settings=self.prefs, service="Claude", full=True)
        checked = self.sampling.call_args.kwargs["sites"]
        self.assertIn("status.claude.com", checked)
        self.assertIn("sso.claude.com", checked)
        self.assertNotIn("hcaptcha.com", checked)
        self.assertNotIn("github.com", checked)
        self.action("check", settings=self.prefs, service="Claude")
        self.assertNotIn("status.claude.com", self.sampling.call_args.kwargs["sites"])

    def test_manual_full_respects_denials_and_validates_inputs(self):
        self.c["rules"][1].update(domains=["sso.claude.com"], target="REJECT")
        self.store.save(self.c)
        with self.assertRaises(policy.Error):
            self.action("device", service="invalid")
        with self.assertRaises(policy.Error):
            self.action("check", service="Claude", full=True, specified=True, settings=env.DEFAULT)
        self.action("check", service="Claude", full=True, specified=True, settings=self.prefs)
        sites = self.sampling.call_args.kwargs["sites"]
        self.assertNotIn("sso.claude.com", sites)
        self.assertIn("hcaptcha.com", sites)
        with patch.object(env.egress, "dns_probe", return_value=True) as dns:
            self.assertEqual(self.action("device", service="Claude")["dns"], {})
            dns.assert_not_called()
            self.assertEqual(self.action("device", service="Claude", specified=True)["dns"], {"Claude": True})
            dns.assert_called_once_with("claude.ai")

    def test_dns_and_language_are_best_effort(self):
        with patch.object(env.egress.socket, "getaddrinfo", side_effect=[OSError(), [1]]):
            self.assertFalse(env.egress.dns_probe("claude.ai"))
            self.assertTrue(env.egress.dns_probe("claude.ai"))
            with self.assertRaises(policy.Error):
                env.egress.dns_probe("localhost")
        with (
            patch.object(env.portable, "is_darwin", return_value=True),
            patch.object(env.host, "run", side_effect=['( "zh-Hans-CN", "en" )', OSError()]),
        ):
            self.assertEqual(env.host.preferred_language(), "zh-Hans-CN")
            self.assertEqual(env.host.preferred_language(), "")
        with (
            patch.object(env.portable, "is_darwin", return_value=False),
            patch.object(env.portable, "is_windows", side_effect=[True, False]),
            patch.object(env.host, "powershell", return_value="en-US"),
            patch.object(env.host.locale, "getlocale", return_value=("en_GB", "UTF8")),
        ):
            self.assertEqual(env.host.preferred_language(), "en-US")
            self.assertEqual(env.host.preferred_language(), "en-GB")

    def test_full_device_never_sends_identity_data_to_ui(self):
        with (
            patch.object(env.egress, "system_sample", return_value=self.sample) as sample,
            patch.object(env.egress, "dns_probe", return_value=True),
        ):
            with patch.dict(
                "os.environ",
                {
                    "HTTPS_PROXY": "https://proxy.invalid:8080",
                    "ANTHROPIC_BASE_URL": "https://internal.invalid",
                },
            ):
                result = self.action("device", service="Claude")
            self.assertEqual(sample.call_count, 2)
            self.assertTrue(result["gateway"])
            self.assertNotIn("internal.invalid", json.dumps(result))
            self.assertNotIn("proxy.invalid", json.dumps(result))
            self.assertNotIn(self.sample["ip"], json.dumps(result))

    def test_real_claude_paths_distinguish_challenge_region_and_auth(self):
        from via_switch import egress

        proxy = {"port": 1024, "password": "fixture"}
        with patch("http.client.HTTPSConnection") as client:
            conn = client.return_value
            reply = conn.getresponse.return_value
            reply.status = 401
            reply.read.return_value = (
                b'{"error":{"type":"authentication_error","message":"must-never-leave"}}'
            )
            reply.getheader.return_value = ""
            api = egress.test_site(proxy, "api.anthropic.com", path="/v1/models")
            self.assertEqual(api["signal"], "auth")
            self.assertNotIn("must-never-leave", json.dumps(api))
            self.assertEqual(conn.request.call_args.args[:2], ("GET", "/v1/models"))
            self.assertNotIn("authorization", str(conn.request.call_args).lower())
            self.assertEqual(conn.set_tunnel.call_args.args[:2], ("api.anthropic.com", 443))
            reply.status = 403
            reply.getheader.side_effect = lambda name, *args: (
                "challenge" if name.lower() == "cf-mitigated" else ""
            )
            self.assertEqual(egress.test_site(proxy, "claude.ai", path="/login")["signal"], "challenge")
            reply.getheader.side_effect = None
            reply.getheader.return_value = ""
            self.assertEqual(egress.test_site(proxy, "claude.ai", path="/")["signal"], "denied")
            reply.status = 302
            reply.getheader.return_value = "https://www.anthropic.com/app-unavailable-in-region?unknown=query"
            self.assertEqual(egress.test_site(proxy, "claude.ai", path="/")["signal"], "region")
            reply.getheader.return_value = "https://other.invalid/app-unavailable-in-region"
            self.assertEqual(egress.test_site(proxy, "claude.ai", path="/")["signal"], "redirect")
            reply.status = 200
            reply.read.return_value = b"ip=1.1.1.1\nloc=JP\n"
            result = egress.test_site(proxy, "claude.ai", path="/cdn-cgi/trace")
            self.assertEqual(result["country"], "JP")
            self.assertNotIn("1.1.1.1", json.dumps(result))
            with self.assertRaises(policy.Error):
                egress.test_site(proxy, "claude.ai", path="//other.invalid")
            self.assertEqual(conn.close.call_count, 6)

    def test_claude_extras_only_on_the_matching_route(self):
        from via_switch import egress

        with (
            patch.object(egress, "listener", return_value=nullcontext({})),
            patch.object(egress, "repeated_locations", return_value=[]),
            patch.object(egress, "test_site", return_value={"code": 200}) as probe,
        ):
            sample = self.real_sample(self.store, [], "", self.node, sites=("claude.ai",), repeat=True)
            self.assertEqual(
                set(sample["sites"]["claude.ai"]["checks"]), {"/login", "/robots.txt", "/cdn-cgi/trace"}
            )
            self.assertTrue(all(call.args[1] == "claude.ai" for call in probe.call_args_list))

    def test_public_claude_status_is_separate_from_anonymous_http(self):
        with patch.object(
            env.egress,
            "fetch",
            return_value=json.dumps(
                {
                    "components": [
                        {"name": "claude.ai", "status": "operational"},
                        {"name": "Claude Code", "status": "partial_outage"},
                        {"name": "other", "status": "major_outage"},
                    ]
                }
            ),
        ) as fetch:
            status = env.egress.test_site({"port": 1234}, "status.claude.com")
            self.assertEqual(status["components"], {"网页": "operational", "Claude Code": "partial_outage"})
            self.assertEqual(fetch.call_args.kwargs["proxy"]["port"], 1234)
            self.assertTrue(fetch.call_args.args[0].endswith("/api/v2/summary.json"))

    def test_single_service_and_its_dependencies_are_probed(self):
        view = self.action("view")
        self.assertEqual({r["service"] for r in view["plan"]}, {"Claude", "ChatGPT", "Google"})
        self.assertEqual(env.egress.probe_core.SITES, {r["host"] for r in view["plan"] + view["extra"]})
        for service, first in [
            ("Claude", "claude.ai"),
            ("ChatGPT", "chatgpt.com"),
            ("Google", "www.google.com"),
        ]:
            self.action("check", service=service, settings=self.prefs, full=True, specified=True)
            checked = self.sampling.call_args.kwargs["sites"]
            plan = [r for r in view["plan"] + view["extra"] if r["service"] == service]
            self.assertEqual(set(checked), {r["host"] for r in plan})
            self.assertIn(first, checked)
            with patch.object(env.egress, "dns_probe", return_value=True) as dns:
                self.action("device", service=service, specified=True)
            self.assertEqual([call.args[0] for call in dns.call_args_list], [first])
        for invalid in ("all", "GitHub", "Grok", "Microsoft Copilot"):
            with self.assertRaises(policy.Error):
                self.action("device", service=invalid, specified=True)
            with self.assertRaises(policy.Error):
                self.action("check", settings=self.prefs, service=invalid, full=True)

    def test_combined_checks_are_limited_to_selected_services(self):
        services = ["ChatGPT", "Google"]
        self.action("check", services=services, settings=self.prefs, full=True, specified=True)
        core = env.egress.probe_core
        self.assertEqual(
            set(self.sampling.call_args.kwargs["sites"]),
            set(core.SERVICES["ChatGPT"] + core.SERVICES["Google"]),
        )
        with (
            patch.object(env.egress, "dns_probe", return_value=True),
            patch.dict("os.environ", ANTHROPIC_BASE_URL="private"),
        ):
            device = self.action("device", services=services, specified=True)
            self.assertFalse(device["gateway"])
            self.assertEqual(set(device["dns"]), set(services))
        self.action("check", services=["Claude", "Google"], settings=self.prefs, full=True, specified=True)
        checked = self.sampling.call_args.kwargs["sites"]
        self.assertIn("status.claude.com", checked)
        self.assertIn("gemini.google.com", checked)
        self.assertNotIn("chatgpt.com", checked)
        for invalid in ([], ["Claude", "GitHub"], ["Google", "Google"], "Google", [{}], None):
            with self.assertRaises(policy.Error):
                self.action("check", services=invalid, settings=self.prefs, full=True, specified=True)

    def test_plan_and_services_without_tun(self):
        self.c["rules"][1]["domains"] = ["claude.ai", "anthropic.com"]
        self.store.save(self.c)
        plan = self.action("view")["plan"]
        self.assertFalse(self.sampling.called)
        by_host = {row["host"]: row for row in plan}
        self.assertEqual(by_host["claude.ai"]["exit"], "primary")
        self.assertEqual(by_host["api.anthropic.com"]["rule"], "test")
        self.assertNotIn("github.com", by_host)
        self.assertFalse(by_host["platform.claude.com"]["exit"])
        with self.assertRaises(policy.Error):
            self.action("check", settings=self.prefs, service="GitHub")
        with self.assertRaises(policy.Error):
            self.action("check", settings=self.prefs, service="127.0.0.1")
        with patch.object(env.egress, "system_sample", return_value={}) as system:
            self.action("check", settings=self.prefs, service="Claude")
            self.assertEqual(
                set(self.sampling.call_args.kwargs["sites"]),
                {"claude.ai", "api.anthropic.com", "assets-proxy.anthropic.com"},
            )
            self.action("check", settings=self.prefs)
            system.assert_not_called()
            self.action("check", settings=dict(self.prefs, scope="all"))
            self.assertEqual(system.call_count, 2)

    def test_public_rules_candidates_and_uncertain_denials(self):
        defaults = Path(__file__).resolve().parents[2] / "product/default.json"
        config = json.loads(defaults.read_bytes())
        rows = env.service_plan(config, self.store.state)
        self.assertTrue(all(r["exit"] == "primary" for r in rows))
        self.assertTrue(any(r["pending"] for r in rows))
        config["rules"][4]["target"] = "REJECT"
        rows = env.service_plan(config, self.store.state)
        self.assertFalse(any(r["exit"] for r in rows))

    def test_temporary_probe_preserves_subscription_and_uses_fixed_https_sites(self):
        from via_switch import egress

        patch.stopall()
        node = dict(self.node, **{"skip-cert-verify": True})

        def start(*args, echo):
            self.assertIs(args[3]["proxies"][0]["skip-cert-verify"], True)
            echo.update(port=1024, password="test")

        def fetch(url, *, proxy, head=False):
            self.assertEqual(proxy["port"], 1024)
            if url == egress.GEO or "cloudflare.com" in url:
                raise OSError()
            self.assertTrue(head)
            return "403" if url == "https://claude.ai/" else "bad"

        with (
            patch.object(egress.probe_core, "start", side_effect=start),
            patch.object(egress, "fetch", side_effect=fetch),
        ):
            result = egress.node_sample(self.store, [], "", node, sites=("claude.ai", "chatgpt.com"))
            self.assertEqual(result["sites"]["claude.ai"]["code"], 403)
            self.assertEqual(result["sites"]["chatgpt.com"], {})
            self.assertTrue(node["skip-cert-verify"])
            with self.assertRaises(policy.Error):
                egress.test_site({}, "example.com")
        with patch.object(egress.subprocess, "run", return_value=Mock(stdout=b"403")) as run:
            egress.fetch("https://claude.ai/", proxy={"port": 1024, "password": "test"}, head=True)
            args = run.call_args.args[0]
            self.assertIn("--head", args)
            self.assertNotIn("--insecure", args)
            self.assertNotIn("--location", args)
            self.assertNotIn("--fail", args)

    def test_no_watch_for_system_and_no_unknown_service(self):
        with self.assertRaises(policy.Error):
            self.action("settings", settings=dict(self.prefs, watch=True), follow=True)
        with self.assertRaises(policy.Error):
            self.action("plan", domain="")
        with self.assertRaises(env.Conflict):
            self.env.action(
                {"op": "env_check", "settings": self.prefs, "service": "Claude", "revision": "bad"}, False
            )
        self.assertFalse(self.sampling.called)

    def test_risk_opt_in_tied_to_provider(self):
        with patch.dict("os.environ", {"VIASWITCH_ABUSEIPDB_KEY": ""}):
            self.action("settings", settings=self.prefs, includeRisk=True, abuse=False)
            self.assertTrue(self.action("view")["includeRisk"])
        with patch.dict("os.environ", {"VIASWITCH_ABUSEIPDB_KEY": "local-test"}):
            self.assertFalse(self.action("view")["includeRisk"])
            with self.assertRaises(policy.Error):
                self.action("settings", settings=self.prefs, includeRisk=True, abuse=False)
            self.action("settings", settings=self.prefs)
            self.assertFalse(self.action("view")["includeRisk"])

    def test_recovery_summary_only_lists_host_fields_and_skips_unchanged_settings(self):
        state = self.store.state
        values = {"zone": "Asia/Tokyo", "region": "zh_CN", "systemLanguage": ["zh-Hans-CN", "en-US"]}
        with (
            patch.object(env.host, "read", side_effect=values.get),
            patch.object(env.host, "write", side_effect=values.__setitem__),
        ):
            env.host.change(state, {"zone": "Asia/Tokyo"})
            self.assertFalse(self.env.view(True)["recovery"])
            env.host.change(state, {"region": "ja_JP", "systemLanguage": "ja-JP"})
            self.assertEqual(self.env.view(True)["recoveryFields"], ["地区格式", "系统首选语言"])
            self.assertEqual(self.env.view(False)["recoveryFields"], [])
            self.env.action({"op": "env_restore", "revision": self.store.revision()}, True)
            self.assertFalse(self.env.view(True)["recovery"])
            self.assertEqual(values["systemLanguage"], ["zh-Hans-CN", "en-US"])

    def test_apply_and_restore(self):
        original = self.store.config()
        self.action("settings", settings=self.prefs)
        self.assertEqual(self.action("view")["settings"], self.prefs)
        self.assertFalse(self.sampling.called)
        report = self.action("check", settings=self.prefs)
        self.assertNotIn(self.sample["ip"], json.dumps(report))
        self.assertFalse(report["drift"])
        self.assertEqual(report["verified"], ["JP01"])
        token = report["token"]
        self.assertFalse(self.action("rtc", token=token, addresses=["8.8.8.8"])["same"])
        with self.assertRaises(policy.Error):
            self.action("apply", token=token, fields=["zone"])
        self.action("apply", token=token, fields=["route"])
        self.assertEqual(self.store.config()["environment_route"]["nodes"], ["JP01"])
        with self.assertRaises(env.Conflict):
            self.action("apply", token=token, fields=["route"])
        self.action("restore")
        self.assertEqual(original, self.store.config())
        self.sampling.return_value = dict(self.sample, ip="8.8.8.8")
        self.assertTrue(self.action("check", settings=self.prefs)["drift"])
        self.assertNotIn("8.8.8.8", (self.store.state / "environment-history.json").read_text())
        self.assertTrue(self.action("check", settings=dict(self.prefs, scope="all"))["exceptions"])

    def test_locked_and_pending(self):
        from via_switch import mobile_export

        for mode in ("country", "ip"):
            prefs = dict(self.prefs, mode=mode)
            token = self.action("scan", settings=prefs)["token"]
            self.action("apply", token=token, fields=["route"])
            c = self.store.config()
            with self.assertRaises(policy.Error):
                mobile_export.portable_profile(c, self.store.root, "en0", [])
            self.assertTrue(env.eligible(c["environment_route"], self.sample))
            self.assertEqual(
                env.eligible(c["environment_route"], dict(self.sample, ip="8.8.8.8")),
                mode == "country",
            )
            result = policy.compile(c, self.store.root, "en0", ["192.0.2.1"], "secret")
            self.store.check(result, c["mihomo"]["binary"])
            group = next(g for g in result["proxy-groups"] if g["name"] == policy.action("primary"))
            self.assertEqual(group["proxies"], ["REJECT", "primary:n0 JP01"])
            self.action("restore")
        token = self.action("check", settings=self.prefs)["token"]
        self.store.status = lambda: {"running": True, "pending": True}
        with self.assertRaises(env.Conflict):
            self.action("apply", token=token, fields=["route"])
        self.assertNotIn("environment_route", self.store.config())
        with self.assertRaises(env.Conflict):
            self.store.apply(expected_fingerprint="stale")

    def test_failures(self):
        for field in ("mode", "scope", "country", "exit", "watch"):
            with self.assertRaises(policy.Error):
                self.action("settings", settings=dict(self.prefs, **{field: "bad"}))
        self.sampling.return_value = {}
        check = self.action("check", settings=self.prefs)
        self.assertEqual(check["main"], {})
        self.assertFalse(check["verified"])
        for keys in ([], ["route"], ["other"]):
            with self.assertRaises(policy.Error):
                self.action("apply", token=check["token"], fields=keys)
        self.assertEqual(self.action("check", settings=env.DEFAULT)["main"]["country"], "US")
        with self.assertRaises(env.Conflict):
            self.action("reputation", token=check["token"])

    def test_real_echo_listener(self):
        import socket
        import threading
        from contextlib import ExitStack
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from via_switch import probe_core

        contacts = []

        class Local(BaseHTTPRequestHandler):
            def do_CONNECT(self):
                contacts.append(self.path)
                self.send_error(502)

            def log_message(self, *args):
                pass

        with (
            ThreadingHTTPServer(("127.0.0.1", 0), Local) as proxy,
            ExitStack() as stack,
        ):
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            stack.callback(proxy.shutdown)
            node = dict(self.node, type="http", port=proxy.server_port)
            echo = {}
            probe_core.start(
                stack,
                self.store.root,
                "sample",
                {"proxies": [node], "proxy-groups": []},
                ["127.0.0.1"],
                echo=echo,
            )
            with socket.create_connection(("127.0.0.1", echo["port"]), timeout=2) as client:
                client.sendall(b"CONNECT ipwho.is:443 HTTP/1.1\r\nHost: ipwho.is:443\r\n\r\n")
                self.assertIn(b"407", client.recv(100))
            self.assertFalse(contacts)
            with self.assertRaises(env.egress.subprocess.CalledProcessError):
                env.egress.fetch(env.egress.GEO, proxy=echo)
            self.assertEqual(set(contacts), {"ipwho.is:443"})

    def test_live_selector(self):
        import socket
        import subprocess

        from via_switch import probe_core

        prefs = dict(self.prefs, mode="country")
        token = self.action("scan", settings=prefs)["token"]
        self.action("apply", token=token, fields=["route"])
        c = self.store.config()
        route = c["environment_route"]
        key = route["exit"]
        result = policy.compile(c, self.store.root, "en0", ["192.0.2.1"], self.store.secret)
        selector = next(g for g in result["proxy-groups"] if g["name"] == policy.action(key))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        self.store._runtime_controller_port = port
        self.store.mark_applied(c, result)
        path = self.store.root / "local.json"
        path.write_text(
            json.dumps(
                {
                    "external-controller": "127.0.0.1:" + str(port),
                    "secret": self.store.secret,
                    "proxy-groups": [selector],
                    "rules": ["MATCH,REJECT"],
                    "proxies": [dict(self.node, name=selector["proxies"][1])],
                }
            )
        )
        process = subprocess.Popen(
            [c["mihomo"]["binary"], "-d", str(self.store.root), "-f", str(path)],
            stdout=subprocess.DEVNULL,
        )
        self.addCleanup(probe_core.stop, process)
        for attempt in range(50):
            try:
                self.assertEqual(env.controller(self.store, key)[1]["now"], "REJECT")
                break
            except OSError:
                try:
                    result = process.wait(timeout=0.05)
                except subprocess.TimeoutExpired:
                    continue
                self.fail(f"local controller exited with status {result}")
        else:
            self.fail("local controller did not start")
        self.env.verify(route)
        self.assertEqual(env.controller(self.store, key)[1]["now"], selector["proxies"][1])
        self.store.expire_environment()
        self.assertEqual(env.controller(self.store, key)[1]["now"], selector["proxies"][1])
        (self.store.state / "environment-checked").unlink()
        self.store.expire_environment()
        self.assertEqual(env.controller(self.store, key)[1]["now"], "REJECT")
        self.sampling.return_value = dict(self.sample, country="US")
        self.env.verify(route)
        self.assertTrue(self.env.alert)
        self.assertEqual(env.controller(self.store, key)[1]["now"], "REJECT")
        self.sampling.return_value = self.sample
        self.env.verify(route)
        self.store.status = lambda: {"running": True}
        self.env.suspend()
        self.assertEqual(env.controller(self.store, key)[1]["now"], "REJECT")

    def test_watch(self):
        def cycle(count=1):
            stop = Mock()
            stop.wait.side_effect = [False] * count + [True]
            self.env.last = 0
            self.env.watch(stop)

        cycle()
        self.assertFalse(self.sampling.called)
        self.action("settings", settings=self.prefs)
        cycle()
        self.assertFalse(self.sampling.called)
        self.action("settings", settings=dict(self.prefs, watch=True, scope="all"))
        cycle()
        self.assertFalse(self.sampling.called)
        self.store.status = lambda: {"running": True, "tun": True}
        with self.env.lock:
            cycle()
        self.assertFalse(self.sampling.called)
        self.store.event = Mock()
        cycle(2)
        self.assertEqual(self.sampling.call_count, 1)
        self.assertTrue(self.action("alert")["alert"])
        self.store.event.assert_called_once()
        self.env.verify = Mock(side_effect=OSError())
        self.store._applied_metadata = lambda: {"routing": {"environment_route": {"mode": "country"}}}
        with patch.object(env, "choose", side_effect=OSError()) as suspend:
            cycle()
            suspend.assert_called_once()
            self.assertIn("无法控制", self.env.alert)

    def test_verified_recommendation(self):
        c = self.store.config()
        cache = self.store.root / c["subscriptions"][0]["cache"]
        cache.write_text(
            json.dumps(
                {
                    "proxies": [
                        self.node,
                        dict(self.node, name="US"),
                        dict(self.node, name="JP02"),
                    ]
                }
            )
        )
        self.sampling.side_effect = lambda *a: dict(
            self.sample, country="US" if a[-1]["name"] == "US" else "JP"
        )
        prefs = dict(self.prefs, mode="country")
        self.assertEqual(self.action("scan", settings=prefs)["verified"], ["JP01", "JP02"])
        with patch.object(self.store, "save", wraps=self.store.save) as save:
            self.store.status = lambda: {"running": True, "pending": False, "tun": True}
            self.store.apply = Mock(side_effect=OSError())
            token = self.action("scan", settings=prefs)["token"]
            with self.assertRaises(OSError):
                self.action("apply", token=token, fields=["route"])
            self.assertEqual(save.call_count, 2)
            self.assertNotIn("environment_route", self.store.config())
            self.store.apply = Mock()
            self.env.verify = Mock()
            token = self.action("scan", settings=prefs)["token"]
            self.action("apply", token=token, fields=["route"])
            self.env.verify.assert_called_once()
            self.store.status = lambda: {"running": True, "pending": True}
            self.assertIn("手动应用", self.action("restore")["message"])
            self.store.apply.assert_called_once()
        with self.assertRaises(env.Conflict):
            self.env.adjust(None, "obsolete")

    def test_service_samples_are_private_and_dual_stack(self):
        v6 = "2606:4700:4700::1111"
        self.sampling.return_value = dict(
            self.sample,
            observations=[self.sample],
            traces={"claude.ai": {"ip": v6, "country": "JP"}},
            sites={},
        )
        report = self.action("check", service="Claude", full=True, specified=True, settings=self.prefs)
        self.assertNotIn(v6, json.dumps(report))
        self.assertEqual(set(report["families"]), {"4", "6"})
        self.assertTrue(self.action("rtc", token=report["token"], addresses=[v6])["same"])
        self.assertEqual(self.env.checks["primary"]["addresses"], ["1.1.1.1", v6])
        self.assertNotIn(v6, (self.store.state / "environment-history.json").read_text())
        self.assertFalse(report["stability"]["changed"])

    def test_second_ipv6_trace_is_same_host_and_does_not_repeat_login(self):
        from via_switch import egress

        def probe(proxy, site, *, path):
            if path == "/cdn-cgi/trace":
                proxy["traces"][site] = {"ip": "2606:4700:1234::1", "source": site, "country": "JP"}
            return {"code": 200}

        with (
            patch.object(egress, "listener", return_value=nullcontext({})),
            patch.object(egress, "repeated_locations", return_value=[self.sample]),
            patch.object(egress.probes, "stream", return_value="OK"),
            patch.object(egress.probes, "quality", return_value={}),
            patch.object(egress, "test_site", side_effect=probe) as calls,
        ):
            sample = self.real_sample(self.store, [], "", self.node, sites=("claude.ai",), repeat=True)
        paths = [c.kwargs["path"] for c in calls.call_args_list]
        self.assertEqual(paths.count("/login"), 1)
        self.assertEqual(paths.count("/cdn-cgi/trace"), 2)
        self.sampling.return_value = sample
        report = self.action("check", service="Claude", full=True, specified=True, settings=self.prefs)
        self.assertEqual(report["families"]["6"]["sites"]["claude.ai"]["samples"], 2)
        self.assertNotIn("2606:4700:1234", json.dumps(report))
        self.assertNotIn("node_signature", json.dumps(report))

    def test_system_both_families_have_distinct_reputation_samples(self):
        ips = {4: "8.8.8.8", 6: "2606:4700:4700::1111"}
        with (
            patch.object(
                env.egress, "system_sample", side_effect=lambda family: {"ip": ips[family], "country": "JP"}
            ),
            patch.object(env.egress, "check_addresses", return_value={}) as risk,
        ):
            report = self.action("check", settings=dict(self.prefs, exit="", scope="all"))
            self.action("reputation", token=report["token"])
            risk.assert_called_once_with(list(ips.values()), None)
            self.assertEqual(report["families"]["6"]["samples"], 1)
            self.assertNotIn(ips[6], json.dumps(report))

    def test_conflicting_site_blocks_adjustment_and_unknown_rtc_is_not_a_leak(self):
        self.sampling.return_value = dict(
            self.sample,
            observations=[self.sample],
            traces={"claude.ai": {"ip": "8.8.8.8", "country": "US"}},
            sites={},
        )
        result = self.action("check", service="Claude", specified=True, full=True, settings=self.prefs)
        self.assertTrue(result["conflicts"])
        self.assertIsNone(
            self.action("rtc", token=result["token"], addresses=["2606:4700:4700::1111"])["same"]
        )
        with self.assertRaises(policy.Error):
            self.action("apply", token=result["token"], fields=["route"])
        self.assertNotIn("environment_route", self.store.config())

    def test_history_and_dns(self):
        import io

        store = self.store
        store.status = lambda: {"running": True, "tun": True}
        store.probe_interface = lambda: "en0"
        (store.state / "last-applied.json").write_text(
            '{"tun":{"dns-hijack":["any:53"]},"dns":{"enable":true}}'
        )
        store.request = lambda *a, **k: io.BytesIO(b'{"Status":0,"Answer":[{}]}')
        report = self.action("check", settings=self.prefs)
        self.assertTrue(report["resolved"])
        store.request = lambda *a, **k: io.BytesIO(b'{"now":"primary:n0 JP01"}')
        self.assertFalse(self.action("check", settings=self.prefs)["resolved"])
        c = store.config()
        c["history_days"] = 0
        store.save(c)
        self.assertFalse(self.action("check", settings=self.prefs)["history"])
        self.assertFalse((store.state / "environment-history.json").exists())
        (store.root / c["subscriptions"][0]["cache"]).unlink()
        self.assertFalse(self.action("check", settings=self.prefs)["main"])

    def test_adjustment_choices_require_explicit_opt_in(self):
        self.env.prefs.write_text(json.dumps({"fields": list(env.ADJUSTMENTS)}))
        self.assertEqual(self.action("view")["choices"], ["zone"])
        self.env.prefs.write_text('{"fields":[]}')
        self.assertEqual(self.action("view")["choices"], [])
        self.env.prefs.unlink()
        self.env.choices.write_text('["zone","region","rtc","language"]')
        self.assertEqual(self.action("view")["choices"], ["zone"])
        for platform in ("Darwin", "Windows"):
            with (
                self.subTest(platform=platform),
                patch.object(env.host.portable, "system", return_value=platform),
                patch.object(env.host, "browser") as browser,
                patch.object(env.host, "change") as change,
            ):
                report = self.action("check", settings=self.prefs)
                for key in ["rtc", "language", "systemLanguage", "region"]:
                    with self.assertRaisesRegex(policy.Error, "勾选"):
                        self.env.action(
                            {"op": "env_apply", "token": report["token"], "fields": ["zone", key]}, True
                        )
                change.assert_not_called()
                browser.assert_not_called()
                self.action("choices", fields=["rtc"])
                self.env.action({"op": "env_apply", "token": report["token"], "fields": ["rtc"]}, True)
                browser.assert_called_once_with(self.store.state, "JP", False, True, zone="")
                change.assert_not_called()
                self.action("settings", settings=self.prefs)
                self.assertEqual(env.Environment(self.store).view(True)["choices"], ["rtc"])
                self.action("settings", settings=self.prefs, fields=[])
                self.assertEqual(self.action("view")["choices"], [])

    def test_host_opt_in_and_token(self):
        self.action("choices", fields=["region", "zone", "language", "rtc"])
        with (
            patch.object(
                env.host,
                "target",
                return_value={"zone": "Asia/Tokyo", "region": "ja_JP"},
            ),
            patch.object(env.host, "change") as change,
            patch.object(env.host, "browser") as browser,
        ):
            report = self.action("check", settings=self.prefs)
            with self.assertRaises(policy.Error):
                self.action("rtc", token=report["token"], addresses=[])
            with self.assertRaises(policy.Error):
                self.action("unknown", token=report["token"])
            self.env.action(
                {
                    "op": "env_apply",
                    "token": report["token"],
                    "fields": ["region", "zone", "language", "rtc"],
                },
                True,
            )
            change.assert_called_with(self.store.state, {"zone": "Asia/Tokyo", "region": "ja_JP"})
            browser.assert_called_once()
            (self.store.state / "environment-recovery.json").touch()
            self.env.action({"op": "env_restore", "revision": self.store.revision()}, True)
            change.assert_called_with(self.store.state)
            with self.assertRaises(env.Conflict):
                self.env.action({"op": "env_restore", "revision": "stale"}, True)
        report = self.action("check", settings=dict(self.prefs, country="US"))
        with self.assertRaises(policy.Error):
            self.action("apply", token=report["token"], fields=["route"])
        with patch.dict("os.environ", {"VIASWITCH_ABUSEIPDB_KEY": "fake-local-test"}):
            with self.assertRaises(policy.Error):
                self.action("reputation", token=report["token"])
            with patch.object(env.egress, "reputation", return_value={"checked": 3}):
                self.assertEqual(
                    self.action("reputation", token=report["token"], abuse=True)["checked"],
                    3,
                )

    def test_partial_host_failures_are_visible_and_recoverable(self):
        self.action("choices", fields=["region", "rtc"])
        report = self.action("check", settings=self.prefs)
        with (
            patch.object(env.host, "change", side_effect=OSError()),
            patch.object(env.host, "browser", side_effect=OSError()),
        ):
            warning = self.env.action(
                {"op": "env_apply", "fields": ["region", "rtc"], "token": report["token"]}, True
            )
            self.assertTrue(warning["warning"])
            self.assertIn("检查系统设置", warning["message"])
            self.assertIn("浏览器启动失败", warning["message"])
        with (
            patch.object(env.host, "read", side_effect=[OSError(), "Asia/Tokyo"]),
            patch.object(env.host, "write"),
            patch.object(env.host.time, "sleep"),
        ):
            env.host.write_and_verify("zone", "Asia/Tokyo")

    def test_reputation_only_uses_requested_path(self):
        with patch.dict("os.environ", {"VIASWITCH_ABUSEIPDB_KEY": ""}):
            report = self.action("check", settings=env.DEFAULT)
            with patch.object(env.egress, "reputation") as reputation:
                self.action("reputation", token=report["token"])
                reputation.assert_called_once_with("8.8.8.8")
            report = self.action("check", settings=self.prefs)
            with (
                patch.object(env.egress, "subscription", return_value={"proxies": []}),
                self.assertRaises(policy.Error),
            ):
                self.action("reputation", token=report["token"])

    def test_reputation_reports(self):
        with (
            patch.dict("os.environ", {"VIASWITCH_ABUSEIPDB_KEY": "local-test"}),
            patch("http.client.HTTPSConnection") as client,
            patch.object(
                env.egress,
                "fetch",
                return_value='{"ip":"1.1.1.1","risk":{"is_vpn":false}}',
            ),
        ):
            response = client.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"data":{"ipAddress":"1.1.1.1","totalReports":2}}'
            self.assertEqual(env.egress.reputation("1.1.1.1")["abuse"], "2 条")
            response.read.return_value = b'{"data":{"ipAddress":"8.8.8.8","totalReports":2}}'
            self.assertEqual(env.egress.reputation("1.1.1.1")["abuse"], "未确认")
            response.status = 429
            self.assertEqual(env.egress.reputation("1.1.1.1")["abuse"], "未确认")
            self.assertEqual(client.return_value.close.call_count, 3)
            response.status = 200
            response.read.return_value = b'{"data":{"ipAddress":"1.1.1.1","totalReports":0}}'
            proxy = {"port": 8080, "password": "fixture"}
            self.assertEqual(env.egress.reputation("1.1.1.1", proxy)["abuse"], "0 条")
            client.assert_called_with("127.0.0.1", 8080, timeout=5)
            self.assertEqual(client.return_value.set_tunnel.call_args.args, ("api.abuseipdb.com", 443))

    def test_measurement_no_fallback(self):
        from via_switch import egress

        patch.stopall()
        with (
            patch.object(egress.probe_core, "start") as start,
            patch.object(
                egress,
                "fetch",
                return_value='{"ip":"8.8.8.8","country_code":"US","success":true}',
            ) as fetch,
        ):
            start.side_effect = lambda *args, echo: echo.update(port=1024, password="local")
            self.assertEqual(egress.node_sample(self.store, [], "", self.node)["country"], "US")
            self.assertEqual(fetch.call_args.kwargs["proxy"]["port"], 1024)
            start.side_effect = OSError()
            self.assertFalse(egress.node_sample(self.store, [], "", self.node))
            fetch.assert_called_once()
        with (
            patch.object(egress, "listener", return_value=nullcontext({})),
            patch.object(egress, "probe_location", side_effect=OSError()),
        ):
            self.assertEqual(egress.node_sample(self.store, [], "", self.node), {})

    def test_system_only_persists(self):
        with self.assertRaises(policy.Error):
            self.action("settings", settings=dict(env.DEFAULT, watch=True))
        self.action("settings", settings=env.DEFAULT)
        self.assertEqual(self.action("view")["settings"]["exit"], "")
        report = self.action("check", settings=env.DEFAULT)
        self.assertEqual(report["main"]["country"], "US")
        self.assertFalse(self.sampling.called)

    def test_api_and_csrf(self):
        import http.client
        import threading

        from via_switch import web_server

        with web_server.Server(("127.0.0.1", 0), self.store) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def request(op, csrf, **payload):
                port = server.server_port
                client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    client.request(
                        "POST",
                        "/api/action",
                        json.dumps({"op": op, "settings": self.prefs, "domain": "example.org", **payload}),
                        {
                            "Origin": f"http://127.0.0.1:{port}",
                            "Content-Type": "application/json",
                            "X-CSRF-Token": csrf,
                        },
                    )
                    response = client.getresponse()
                    return response.status, json.loads(response.read())
                finally:
                    client.close()

            try:
                self.assertEqual(request("env_view", "wrong")[0], 403)
                with server.environment.lock:
                    self.assertEqual(request("env_view", server.token)[0], 409)
                self.assertFalse(request("env_view", server.token)[1]["desktop"])
                self.assertEqual(request("env_plan", server.token)[1]["plan"][0]["exit"], "primary")
                self.assertEqual(request("env_check", server.token)[1]["main"]["country"], "JP")
                args = {"revision": self.store.revision(), "service": "Claude", "specified": True}
                status, report = request("env_check", server.token, full=True, **args)
                self.assertEqual(status, 200)
                self.assertIn("status.claude.com", self.sampling.call_args.kwargs["sites"])
                self.assertTrue(report["listed"])
                with patch.object(env.egress, "dns_probe", return_value=True):
                    status, device = request("env_device", server.token, **args)
                self.assertEqual(status, 200)
                self.assertTrue(device["dns"]["Claude"])
                self.assertTrue(
                    request("env_rtc", server.token, token=report["token"], addresses=[self.sample["ip"]])[1][
                        "same"
                    ]
                )
            finally:
                server.shutdown()
                thread.join(timeout=2)

    def test_recheck_stall_and_controller_errors(self):
        from io import BytesIO

        stop = Mock()
        stop.wait.side_effect = [False, True]
        with self.env.lock, patch.object(self.store, "expire_environment") as expire:
            self.env.expire(stop)
            expire.assert_called_once()
        route = {
            "exit": "primary",
            "mode": "country",
            "country": "JP",
            "nodes": ["JP01"],
        }
        group = {
            "all": ["REJECT", "primary:n0 JP01"],
            "now": "primary:n0 JP01",
            "type": "Selector",
        }
        self.store.request = Mock(return_value=BytesIO(b""))
        with (
            patch.object(env, "controller", return_value=("path", {})),
            self.assertRaises(policy.Error),
        ):
            env.choose(self.store, route, {}, "")
        with patch.object(env, "controller", return_value=("path", group)):
            with self.assertRaises(env.Conflict):
                env.choose(self.store, route, {}, "")
            self.store._applied_metadata = lambda: {"routing": {"environment_route": route}}
            with self.assertRaisesRegex(policy.Error, "未确认"):
                env.choose(self.store, route, {}, "")
            self.store.request.side_effect = OSError()
            with patch("via_switch.diagnostics.record") as event:
                self.store.expire_environment()
                event.assert_called_once()
        self.store._applied_metadata = dict
        self.store.expire_environment()

    def test_inconsistent_measurements(self):
        with (
            patch.object(policy, "fingerprint", side_effect=["old", "new"]),
            self.assertRaises(env.Conflict),
        ):
            self.env.inspect(self.prefs)
        with self.assertRaises(policy.Error):
            self.env.adjust(
                {"exit": "unused"},
                policy.fingerprint(self.store.config(), self.store.root),
            )
        with patch.object(
            env.egress,
            "fetch",
            side_effect=[
                "8.8.8.8",
                '{"success":true,"ip":"1.1.1.1","country_code":"JP"}',
            ],
        ):
            self.assertEqual(self.real_system_sample(4), {"ip": "8.8.8.8"})
        with self.assertRaises(TypeError):
            env.location({"success": True, "country_code": "JP", "connection": "bad"})
        route = {
            "exit": "primary",
            "mode": "country",
            "country": "JP",
            "nodes": ["JP01"],
        }
        self.action("settings", settings=dict(self.prefs, scope="all"))
        with patch.object(env, "choose", return_value="JP01"):
            self.env.verify(route)
            self.assertIn("系统公网", self.env.alert)
            with patch.object(env.egress, "system_sample", return_value=self.sample):
                self.env.verify(route)
                self.assertFalse(self.env.alert)
        self.store.probe_interface = lambda: "en0"
        self.store.status = lambda: {"tun": True}
        self.store.events.latest = lambda *a: {"last_seen": 10**12, "chains": ["JP01"]}
        (self.store.state / "last-applied.json").write_text('{"tun":{"dns-hijack":[]},"dns":{"enable":true}}')
        with patch.object(env, "controller", return_value=("", {"now": "REJECT"})):
            output = self.env.inspect(dict(self.prefs, scope="all"))
            self.assertEqual(output["observed"]["4"], "JP01")
            self.assertFalse(output["dns"])
        with self.assertRaises(policy.Error):
            output = self.action("check", settings=env.DEFAULT)
            self.action("apply", fields=["route"], token=output["token"])

    def test_host_failures(self):
        from via_switch import environment_host as h

        with patch.object(h, "read", return_value=""), self.assertRaises(policy.Error):
            h.change(self.store.state, {"region": "en_US"})
        with (
            patch.object(h, "read", return_value="en_US"),
            patch.object(h, "write") as write,
        ):
            with self.assertRaises(policy.Error):
                h.change(self.store.state, {"region": "ja_JP"})
            h.change(self.store.state)
            write.assert_called_once()
        with patch.object(h.portable, "system", return_value="Linux"):
            self.assertIsInstance(h.read("zone"), str)
            self.assertIsInstance(h.read("region"), str)
            with self.assertRaises(policy.Error):
                h.write("region", "en_US")
            with self.assertRaises(policy.Error):
                h.browser(self.store.state, "JP", False, False)
        with (
            patch.object(h.portable, "system", return_value="Windows"),
            patch.dict("os.environ", {"ProgramFiles": "C:/Programs", "LOCALAPPDATA": "C:/User"}),
            patch.object(Path, "is_file", return_value=True),
            patch.object(Path, "mkdir"),
            patch("subprocess.Popen") as launch,
        ):
            h.browser(self.store.state, "JP", True, False)
            self.assertIn("--lang=ja-JP", launch.call_args.args[0])
            h.browser(self.store.state, "US", True, True, zone="America/New_York")
            self.assertIn("--accept-lang=en-US", launch.call_args.args[0])
            self.assertNotIn("ja-JP", launch.call_args.args[0][-1])
            h.browser(self.store.state, "US", False, True)
            self.assertNotIn("--lang=en-US", launch.call_args.args[0])
            self.assertNotIn("language=en-US", launch.call_args.args[0][-1])
        with (
            patch.object(h, "read", side_effect=OSError()),
            patch.object(h.portable, "system", return_value="Darwin"),
        ):
            self.assertEqual(self.real_host(), {"zone": "", "region": "", "systemLanguage": ""})
        with patch("subprocess.run", return_value=Mock(stdout=" JP ")):
            self.assertEqual(h.run("test"), "JP")


class DiagnosticTest(unittest.TestCase):
    def test_history_is_scoped_to_node_site_family_and_prefix(self):
        now = 4000000
        with TemporaryDirectory() as folder:
            store = Mock(state=Path(folder))
            store.config.return_value = {}
            path = store.state / "environment-history.json"
            path.write_text(json.dumps([{"time": now - 30, "key": "jp", "families": {"6": ["old"]}}]))

            def inspect(node, addresses, at=now):
                rows = [{"ip": ip, "country": "JP", "source": site} for site, ip in addresses]
                history = env.history(store, "jp", rows[0], at, rows, node)
                return env.trends(history, rows, at)["6"]

            a = ("claude.ai", "2606:4700:1111:1234::1")
            b = ("api.anthropic.com", "2606:4700:2222:5678::1")
            other = ("claude.ai", "2606:4700:1111:1234::2")
            first = inspect("node-id", [a, b], now - 86421)
            self.assertFalse(first["drift"])
            inspect("different-node", [other], now - 20)
            second = inspect("node-id", [a, b, a], now - 10)
            self.assertFalse(second["drift"])
            by_site = second["sites"]["claude.ai"]
            self.assertEqual([r["count"] for r in by_site["windows"]], [1, 2, 2])
            self.assertEqual(by_site["samples"], 2)
            self.assertEqual(by_site["windows"][0]["unique"], 1)
            inspect("node-id", [b], now - 5)
            changed = inspect("node-id", [other])
            self.assertTrue(changed["drift"])
            day = changed["sites"]["claude.ai"]["windows"][0]
            self.assertEqual((day["unique"], day["prefixes"]), (2, 1))
            rotated = inspect("node-id", [a, ("claude.ai", "2606:4700:1111:1235::2")])
            self.assertEqual(rotated["sites"]["claude.ai"]["prefixes"], 2)
            self.assertEqual(rotated["sites"]["claude.ai"]["windows"][0]["prefixes"], 2)
            self.assertNotIn("2606:4700:1111", path.read_text())
            self.assertNotIn("different-node", path.read_text())
            self.assertIn("old", path.read_text())

    def test_anonymous_protocols(self):
        probes = env.egress.probes
        with patch.object(probes, "tunnel") as tunnel:
            client = tunnel.return_value
            reply = client.getresponse.return_value
            reply.status = 101
            headers = {
                "Connection": "keep-alive, Upgrade",
                "Upgrade": "websocket",
                "Sec-WebSocket-Accept": "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
            }
            reply.getheader.side_effect = headers.get
            with patch.object(probes.os, "urandom", return_value=b"the sample nonce"):
                self.assertTrue(probes.websocket({})["websocket"])
            headers["Sec-WebSocket-Accept"] = "invalid"
            self.assertFalse(probes.websocket({})["websocket"])
            reply.status = 404
            self.assertFalse(probes.websocket({})["websocket"])
            self.assertEqual(probes.stream({}), "未验证")
            reply.status = 200
            headers.update({"Content-Type": "text/event-stream; charset=UTF-8"})
            reply.read1.side_effect = [b"data: secret\r\n\r\n", b"data: more\n\n"]
            with patch.object(probes.time, "monotonic", side_effect=[0, 0, 0, 3, 3]):
                self.assertEqual(probes.stream({}), "已连续接收 2 秒以上")
            reply.read1.side_effect = [b": heartbeat\n\n", b""]
            self.assertEqual(probes.stream({}), "连续性未验证")
            reply.read1.side_effect = TimeoutError()
            self.assertEqual(probes.stream({}), "超时")
            self.assertEqual(client.close.call_count, 7)

    def test_clock_quality_and_failures(self):
        probes = env.egress.probes
        reply = Mock(status=200)
        headers = {"Date": "Thu, 01 Jan 1970 00:00:01 GMT"}
        reply.getheader.side_effect = headers.get
        self.assertEqual(probes.clock_offset(reply, 80, 82), 80)
        self.assertIsNone(probes.clock_offset(reply, 50, 70))
        headers["Age"] = "10"
        self.assertIsNone(probes.clock_offset(reply, 80, 82))
        headers.clear()
        self.assertIsNone(probes.clock_offset(reply, 80, 82))
        with patch.object(probes, "tunnel") as tunnel:
            client = tunnel.return_value
            client.getresponse.side_effect = [reply, Mock(status=404), reply]
            result = probes.quality({})
            self.assertEqual(result["success"], 2)
            self.assertEqual(result["errors"], ["HTTP 404"])
            self.assertIsNone(result["clock"])
            self.assertIsNotNone(result["jitter"])
            tunnel.side_effect = ConnectionResetError("secret")
            self.assertEqual(probes.quality({})["errors"], ["连接中断"])
            self.assertEqual(env.egress.test_site({}, "claude.ai", path="/"), {"error": "连接中断"})
        self.assertEqual(probes.failure(probes.ssl.SSLCertVerificationError()), "证书验证失败")
        self.assertEqual(probes.failure(probes.subprocess.CalledProcessError(28, ["secret"])), "超时")
        self.assertEqual(probes.failure(OSError()), "请求失败")
        with patch.object(
            probes.subprocess,
            "run",
            side_effect=[Mock(stdout=b"TTL=1 ttl=2 ttl=3"), Mock(stdout=b""), OSError()],
        ):
            self.assertEqual(probes.packet_loss(), 25)
            self.assertIsNone(probes.packet_loss())
            self.assertIsNone(probes.packet_loss())

    def test_resolver_core_is_not_an_os_result(self):
        import io

        store = Mock()
        store.status.return_value = {"tun": True}
        store.request.return_value = io.BytesIO(b'{"Status":0,"Answer":[{"type":1,"data":"8.8.8.8"}]}')
        with (
            patch.object(env.egress.socket, "getaddrinfo", return_value=[(0, 0, 0, 0, ("198.18.1.2", 443))]),
            patch.object(env.egress, "fetch", side_effect=OSError()),
        ):
            self.assertEqual(env.egress.resolver(store), {"core": True, "ip": "8.*.*.8"})
            store.status.return_value = {"tun": False}
            self.assertEqual(env.egress.resolver(store), {})
        with (
            patch.object(env.egress.socket, "getaddrinfo", return_value=[(0, 0, 0, 0, ("1.1.1.1", 443))]),
            patch.object(
                env.egress, "fetch", return_value='{"success":true,"country_code":"JP","ip":"1.1.1.1"}'
            ),
        ):
            self.assertEqual(env.egress.resolver(store), {"core": False, "ip": "1.*.*.1", "country": "JP"})

    def test_browser_own_preferences_only(self):
        with (
            TemporaryDirectory() as d,
            patch.object(env.host, "browser_folder", return_value=Path(d).resolve()),
        ):
            review = lambda: env.host.browser_review("JP", ["language", "rtc"])
            self.assertIn("尚未创建", review()["state"])
            profile = Path(d) / "Default"
            profile.mkdir()
            file = profile / "Preferences"
            file.write_text("broken")
            self.assertEqual(review()["state"], "未验证")
            perms = {"active_permissions": {"api": ["proxy"]}}
            prefs = {
                "proxy": {"mode": "pac_script"},
                "extensions": {"settings": {"secret": perms, "disabled": dict(perms, state=0)}},
            }
            file.write_text(json.dumps(prefs))
            (profile / "Secure Preferences").write_text(json.dumps(prefs))
            self.assertEqual(review(), {"state": "已检查独立配置", "proxy": True, "extensions": 1})
            self.assertNotIn("secret", str(review()))
            self.assertIn("未选择", env.host.browser_review("", [])["state"])

    def test_connection_samples_private_and_recent(self):
        store = Mock()
        store.state = MagicMock()
        (store.state.__truediv__.return_value.stat.return_value).st_mtime = 9500
        sample = {
            "last_seen": 9980,
            "started_at": 9960,
            "chains": ["private", "SUB::exit-JP"],
            "process": "secret",
        }
        store.events.latest.side_effect = [
            sample,
            dict(sample, started_at=100),
            dict(sample, chains=["DIRECT"]),
            dict(sample, chains=["unknown"]),
        ]
        names = [{"id": "JP", "name": "日本"}, {"id": "DIRECT", "name": "本机"}]
        with (
            patch.object(env.policy, "outlets", return_value=names),
            patch.object(env.time, "time", return_value=10000),
        ):
            result = env.recent_routes(store, {}, ["a", "b", "c", "d"], lambda domain: {"target": "JP"})
            self.assertEqual(set(result), {"a", "c"})
            self.assertFalse(result["a"]["different"])
            self.assertTrue(result["c"]["different"])
            self.assertNotIn("secret", str(result))
            self.assertNotIn("private", str(result))
            self.assertEqual(env.recent_routes(store, {"history_days": 0}, ["a"], None), {})
