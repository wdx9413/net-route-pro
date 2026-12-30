"""Local logs, no proxy or system changes."""

import json
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from via_switch import application, core_manager, event_store


class FallbackTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "config.json"
        config = json.loads((Path(__file__).resolve().parents[2] / "product/default.json").read_bytes())
        config["mihomo"]["binary"] = str(core_manager.bundled_location())
        config["exits"] = []
        config["subscriptions"] = []
        config["rules"] = [config["rules"][0], config["rules"][-1]]
        config["rules"][0]["target"] = "DIRECT"
        config["rules"][-1].update(target="DIRECT", interface="")
        path.write_text(json.dumps(config))
        self.store = application.Store(path)

    def sample(self, hosts, at=20, rule="Match", chain="DIRECT"):
        self.store.events.sample(
            "runtime",
            [
                {
                    "id": f"{at}-{i}",
                    "start_at": at - 1,
                    "metadata": {"host": host},
                    "rule": rule,
                    "chains": [chain],
                }
                for i, host in enumerate(hosts)
            ],
            at,
        )

    def logs(self, query="", page=1, view="fallback"):
        return self.store.logs(query, page, view)

    def test_normalize_filter_and_review(self):
        self.sample(["ABC.test.", "abc.TEST", "", "127.0.0.1", "2001:db8::1", "a/b", "公司.test"])
        self.sample(["abc.test"], 21, "MATCH", "other")
        self.sample(["unknown.test"], 22, "")
        self.sample(["b.test", "abc.test"], 23, "DomainSuffix")
        results = self.logs()
        self.assertEqual([i["host"] for i in results["items"]], ["abc.test", "xn--55qx5d.test"])
        self.assertEqual(results["items"][0]["chains"], ["other"])
        self.assertEqual(results["items"][0]["last_seen"], 21)
        self.assertEqual(self.logs("ABC")["total"], 1)
        self.assertEqual(self.logs("%")["total"], 0)
        self.assertEqual(self.logs("公司")["total"], 1)
        before = self.store.config()["rules"]
        rule = {
            "id": "assigned",
            "name": "abc",
            "domain_match": "exact",
            "domains": ["abc.test"],
            "target": "CORPORATE",
            "enabled": True,
        }
        self.store.mutate({"op": "rule", "revision": self.store.revision(), "item": rule})
        rules = self.store.config()["rules"]
        self.assertEqual(rules[:-2] + rules[-1:], before)
        self.assertEqual(rules[-2]["domain_match"], "exact")
        self.assertEqual(self.logs("abc")["total"], 0)
        self.assertEqual(self.logs("abc", view="fallback-all")["items"][0]["assigned"], "CORPORATE")
        for change in ({"enabled": False}, {"ports": [443]}, {"domain_match": "keyword"}):
            self.store.mutate({"op": "rule", "revision": self.store.revision(), "item": {**rule, **change}})
            self.assertEqual(self.logs("abc")["total"], 1)

    def test_retention_backfill_and_paging(self):
        self.sample([f"x{i:02}.test" for i in range(54)])
        self.assertEqual(self.logs(page=999)["page"], 2)
        self.assertEqual(len(self.logs(page=2)["items"]), 4)
        with closing(sqlite3.connect(self.store.events.path)) as db:
            db.execute("DROP TABLE fallback_domains")
            db.commit()
        self.store = application.Store(self.store.path)
        self.assertEqual(self.logs()["total"], 54)
        self.sample([f"y{i}.test" for i in range(2001)], 25, "Domain")
        self.store.events.sample("runtime", [], 26)
        self.assertEqual(self.store.events.connections("x00.test")["total"], 0)
        self.assertEqual(self.logs("x00.test")["total"], 1)
        self.store.events.history(1)
        self.assertEqual(self.logs()["total"], 0)
        self.sample(["new.test"], time.time())
        self.assertEqual(self.logs()["total"], 1)
        self.store.events.history(0)
        self.assertEqual(self.logs()["total"], 0)

    def test_invalid_punycode_does_not_break_search(self):
        self.sample(["xn--a.test", "other.test"])
        self.assertEqual(self.logs("中文")["total"], 0)
        self.assertEqual(self.logs("other")["items"][0]["host"], "other.test")

    def test_limit_and_latest(self):
        with patch.object(event_store, "FALLBACK_LIMIT", 2):
            self.sample(["stale.test", "keep.test"])
            self.sample(["keep.test", "last.test"], 25, chain="latest")
            self.assertEqual(self.logs()["total"], 2)
            self.assertEqual(self.logs("keep")["items"][0]["last_seen"], 25)
            self.assertEqual(self.logs("stale")["total"], 0)

    def test_join_suffix_tracks_saved_rule_and_first_match(self):
        self.sample(["api.test", "img.api.test", "notapi.test"])
        rule = {
            "id": "chosen",
            "name": "Web",
            "domain_match": "suffix",
            "domains": ["existing.test"],
            "target": "CORPORATE",
            "enabled": True,
        }

        def save(item):
            self.store.mutate({"op": "rule", "revision": self.store.revision(), "item": item})

        save(rule)
        save(dict(rule, domains=["existing.test", "api.test"]))
        save(dict(rule, id="later", domain_match="exact", domains=["img.api.test"], target="DIRECT"))
        self.assertEqual([i["host"] for i in self.logs()["items"]], ["notapi.test"])
        item = self.logs("img.", view="fallback-all")["items"][0]
        self.assertEqual((item["assigned"], item["assigned_rule"]), ("CORPORATE", "Web"))
        save(rule)
        self.assertEqual(self.logs()["total"], 2)

    def add_rule(self, rid, domains, **kwargs):
        item = {"id": rid, "name": rid, "enabled": True, "target": "DIRECT", "domains": domains, "domain_match": "suffix"}
        self.store.mutate({"op": "rule", "revision": self.store.revision(), "item": {**item, **kwargs}})

    def change_rule(self, host="a.test", rule_id="new", **kwargs):
        self.store.mutate({"op": "change_domain_rule", "revision": self.store.revision(),
                           "host": host, "rule_id": rule_id, **kwargs})

    def test_move_only_one_entry_in_one_save(self):
        self.add_rule("old", ["a.test", "keep.test"])
        self.add_rule("new", ["existing.test"], target="CORPORATE", domain_match="exact")
        before = self.store.path.read_bytes()
        self.change_rule("A.Test.")
        self.assertEqual((self.store.state / "config-previous.json").read_bytes(), before)
        _, old, new, _ = self.store.config()["rules"]
        self.assertEqual(old["domains"], ["keep.test"])
        self.assertEqual(new["domains"], ["existing.test", "a.test"])
        self.assertEqual([old["target"], new["target"]], ["DIRECT", "CORPORATE"])
        with self.assertRaises(application.Conflict):
            self.change_rule("keep.test", revision="stale")

    def test_move_preserves_parent_and_rejects_shadowed_destinations(self):
        self.add_rule("early", ["existing.test"], domain_match="exact")
        self.add_rule("old", ["parent.test", "a.test"])
        self.add_rule("new", ["other.test"])
        before = self.store.revision()
        with self.assertRaisesRegex(ValueError, "先匹配"):
            self.change_rule("img.parent.test")
        self.assertEqual(self.store.revision(), before)
        self.change_rule("img.parent.test", "early")
        self.change_rule("unassigned.test")
        _, early, old, new, _ = self.store.config()["rules"]
        self.assertEqual(early["domains"], ["existing.test", "img.parent.test"])
        self.assertEqual(old["domains"], ["parent.test", "a.test"])
        self.assertEqual(new["domains"], ["other.test", "unassigned.test"])

    def test_empty_rule_requires_explicit_confirmation_and_no_duplicate(self):
        self.add_rule("old", ["a.test"])
        self.add_rule("new", ["a.test"])
        before = self.store.revision()
        with self.assertRaisesRegex(ValueError, "确认"):
            self.change_rule()
        self.assertEqual(self.store.revision(), before)
        self.change_rule(remove_empty="old")
        _, new, _ = self.store.config()["rules"]
        self.assertEqual(new["id"], "new")
        self.assertEqual(new["domains"], ["a.test"])

    def test_special_rules_cannot_be_reassigned(self):
        self.add_rule("old", ["a.test"], target="REJECT")
        self.add_rule("new", ["b.test"])
        self.add_rule("conditional", ["c.test"], ports=[443])
        before = self.store.revision()
        for host, target in [(None, "new"), ("1.2.3.4", "new"), ("a.test", "new"), ("b.test", "new"),
                             ("b.test", "old"), ("b.test", "conditional"), ("a.test", "unknown")]:
            with self.subTest(host=host, target=target), self.assertRaises(ValueError):
                self.change_rule(host, target)
        self.assertEqual(before, self.store.revision())
        self.add_rule("old", ["a.test"])
        self.add_rule("new", ["b.test"], platforms=[application.portable.system()])
        with self.assertRaisesRegex(ValueError, "全部平台"):
            self.change_rule()
        self.add_rule("new", ["b.test"])
        self.add_rule("ref", [], use_set="old")
        with self.assertRaisesRegex(ValueError, "共享"):
            self.change_rule()

    def test_keyword_and_conditional_rules_do_not_silently_shadow_changes(self):
        self.add_rule("inactive", ["a.test"], enabled=False)
        self.add_rule("keyword", ["example"], domain_match="keyword")
        self.add_rule("condition", ["private.test"], ports=[443])
        self.add_rule("new", ["existing.test"])
        before = self.store.revision()
        for domain in ("example.test", "sub.private.test", "localhost"):
            with self.subTest(domain=domain), self.assertRaisesRegex(ValueError, "先匹配"):
                self.change_rule(domain)
        self.assertEqual(self.store.revision(), before)
        self.change_rule()
