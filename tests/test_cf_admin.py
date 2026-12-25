"""Run with: python3 -B -m unittest discover -s tests   (no internet and no token needed)"""
import datetime as dt
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1])]
import cf_admin as cf
from cf_admin import CloudError
from fake_cloudflare import World, serve


class WithCloudflare(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.server = serve(self.world)
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.folder = tempfile.TemporaryDirectory()
        cf.API, cf.HOME = f"http://127.0.0.1:{self.server.server_port}", Path(self.folder.name) / "state"
        cf.TOKEN_FILE = Path(self.folder.name) / ".env"
        self.cloud = cf.Cloud("test")
        self.zone, self.other = cf.load_zones(self.cloud)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.folder.cleanup()

    def change(self, kind, before, after, zone=None):
        zone = zone or self.zone
        return cf.change(self.cloud, zone.id, zone.name, kind, before, after, "test")

    def last(self, back=1):
        return cf.Journal().read()[-back]

    def undo(self, back=1):
        entry = self.last(back)
        note = cf.undo_note(self.cloud, entry)
        cf.undo(self.cloud, entry)
        return note

    def record(self, name, kind="A"):
        return next((r for r in cf.load_records(self.cloud, self.zone) if r["name"] == name and r["type"] == kind), None)

    def everything(self):
        """All content without the numbers, which are new when something comes back."""
        world = {"things": self.world.things, "rules": self.world.rulesets, "settings": self.world.settings}
        text = json.loads(json.dumps(world))
        for zone in text["things"].values():
            for kind, things in zone.items():
                zone[kind] = sorted(json.dumps(cf.essence({"dns": "dns", "access": "access", "pages": "pagerule", "mail": "email"}[kind], t),
                                               sort_keys=True) for t in things)
        for zone in text["rules"].values():
            for phase, rules in zone.items():
                zone[phase] = [cf.essence("rule", rule) for rule in rules["rules"]]
        return text

    def test_reads_everything(self):
        self.assertEqual([self.zone.name, self.zone.plan, self.zone.requests], ["example.com", "Free", 123456])
        self.assertEqual(len(cf.load_records(self.cloud, self.zone)), 10)  # More than one page.
        self.assertNotIn("brotli", cf.load_settings(self.cloud, self.zone))  # The plan does not have it.
        rules, problems = cf.load_rules(self.cloud, self.zone)
        self.assertEqual(([cf.describe(r)[0] for r in rules], problems), (["Page rule", "Worker"], []))
        self.assertEqual(len(cf.load_firewall(self.cloud, self.zone)[0]), 3)
        self.assertEqual(cf.load_email(self.cloud, self.zone), ("off", [], []))
        self.assertEqual(cf.load_email(self.cloud, self.other)[::2], ("ready", ["me@example.net"]))
        self.assertEqual(len(cf.load_days(self.cloud, self.zone)), 30)
        self.assertEqual(cf.load_sites(self.cloud, self.zone)[0][0], "example.com")
        self.assertEqual(len(cf.load_events(self.cloud, self.zone)), 5)

    def test_every_change_can_be_undone(self):
        start = self.everything()
        record = self.record("www.example.com", "CNAME")
        firewall = cf.load_firewall(self.cloud, self.zone)[0]
        page = cf.load_rules(self.cloud, self.zone)[0][0]
        catch_all = cf.load_email(self.cloud, self.other)[1][0]
        redirect = {**cf.redirect_rule("a.example.com", "", "https://example.org", True, 302), "phase": "http_request_dynamic_redirect"}
        changes = [
            ("dns", None, {"type": "A", "name": "new.example.com", "content": "203.0.113.9", "ttl": 1, "proxied": True}, None),
            ("dns", record, {**record, "content": "example.org"}, None), ("dns", self.record("_sip._tcp.example.com", "SRV"), None, None),
            ("setting", {"id": "ssl", "value": "full"}, {"id": "ssl", "value": "strict"}, None),
            ("access", None, {"mode": "block", "configuration": cf.visitor("203.0.113.0/24"), "notes": ""}, None),
            ("rule", firewall[1], None, None), ("rule", firewall[0], {**firewall[0], "enabled": False}, None),
            ("rule", None, redirect, None), ("pagerule", page, {**page, "status": "disabled"}, None),
            ("catch_all", catch_all, {**catch_all, "enabled": True, "actions": [{"type": "forward", "value": ["me@example.net"]}]}, self.other)]
        for kind, before, after, zone in changes:
            self.change(kind, before, after, zone)
        changed = self.everything()
        self.assertNotEqual(start, changed)
        for back in range(1, 2 * len(changes), 2):  # Each undo adds one line to the journal.
            self.assertEqual(self.undo(back), "")
        end = self.everything()
        self.assertEqual(end["rules"]["z1"].pop("http_request_dynamic_redirect"), [])  # The empty list stays.
        self.assertEqual(start, end)
        for back in range(1, 2 * len(changes), 2):  # Undoing the undo brings all changes back.
            self.undo(back)
        self.assertEqual(changed, self.everything())

    def test_old_changes_know_the_new_number(self):
        record = self.record("ssh.example.com")
        self.change("dns", record, {**record, "content": "203.0.113.99"})
        self.change("dns", self.record("ssh.example.com"), None)
        self.undo()
        self.assertNotEqual(self.record("ssh.example.com")["id"], record["id"])
        self.undo(3)
        self.assertEqual(self.record("ssh.example.com")["content"], "203.0.113.10")

    def test_undo_warns_and_refuses(self):
        record = self.record("ssh.example.com")
        self.change("dns", record, {**record, "content": "203.0.113.50"})
        self.world.things["z1"]["dns"][4]["content"] = "203.0.113.51"  # Changed in the Cloudflare website.
        self.assertIn("changed again", cf.undo_note(self.cloud, self.last()))
        self.world.things["z1"]["dns"][4]["content"] = "203.0.113.10"
        self.assertRaisesRegex(CloudError, "nothing to undo", cf.undo_note, self.cloud, self.last())
        del self.world.things["z1"]["dns"][4]
        self.assertRaisesRegex(CloudError, "deleted later", cf.undo_note, self.cloud, self.last())
        self.undo_twice()

    def undo_twice(self):
        self.change("setting", {"id": "http3", "value": "on"}, {"id": "http3", "value": "off"})
        self.undo()
        self.assertRaisesRegex(CloudError, "already undone", cf.undo_note, self.cloud, self.last(2))

    def test_refused_change_is_not_in_the_journal(self):
        same = {"type": "A", "name": "example.com", "content": "203.0.113.10", "ttl": 1}
        self.assertRaisesRegex(CloudError, "identical record", self.change, "dns", None, same)
        self.assertEqual(cf.Journal().read(), [])

    def test_lost_answer_stays_in_the_journal(self):
        record = self.record("ssh.example.com")
        api, cf.API = cf.API, "http://127.0.0.1:1"
        self.assertRaisesRegex(CloudError, "No usable answer", self.change, "dns", record, None)
        cf.API = api
        self.assertEqual((self.last()["state"], self.last()["before"]["content"]), ("started", "203.0.113.10"))

    def test_deleted_rule_returns_to_its_place(self):
        self.change("rule", cf.load_firewall(self.cloud, self.zone)[0][1], None)
        self.undo()
        self.assertEqual([r["description"] for r in cf.load_firewall(self.cloud, self.zone)[0]], ["Rule 1", "Rule 2", "Rule 3"])

    def test_errors_are_clear(self):
        self.world.denied = {"rulesets", "settings"}
        self.assertRaisesRegex(CloudError, "Zone Settings Read", cf.load_settings, self.cloud, self.zone)
        rules, problems = cf.load_firewall(self.cloud, self.zone)
        self.assertIn("Zone WAF Read", problems[0])
        self.assertEqual(len(problems), 1)
        self.assertRaisesRegex(CloudError, "does not accept the token", cf.load_zones, cf.Cloud("wrong"))
        self.assertRaises(CloudError, cf.Cloud, "two words")
        self.world.denied, self.world.busy = set(), 1
        self.assertEqual(len(cf.load_zones(self.cloud)), 2)  # Waits and tries again.

    def test_country_lock(self):
        rules = cf.load_firewall(self.cloud, self.other)[0]
        self.assertEqual([cf.read_country_rule(rule) for rule in rules],
                         [cf.Lock(["NL", "DE", "GB"], True), cf.Lock(["CN", "RU"]), None, None, None])
        self.assertEqual(cf.describe(rules[0])[:3], ("Country", "Allow my countries ", "Block all except NL DE GB"))
        new = cf.Lock(["NL", "FR"], True, "photos.example.org", {"NO": 4102444800})
        self.change("rule", rules[0], {**rules[0], **cf.country_rule(new, "block")}, self.other)
        after = cf.load_firewall(self.cloud, self.other)[0]
        self.assertEqual((cf.read_country_rule(after[0]), after[0]["id"], len(after)), (new, "geo1", 5))
        self.assertTrue(cf.describe(after[0])[2].startswith("Norway until "))
        self.undo()
        self.assertEqual(cf.load_firewall(self.cloud, self.other)[0][0]["expression"], '(not ip.geoip.country in {"NL" "DE" "GB"})')
        self.assertEqual(cf.my_country(), "DE")

    def test_token_only_goes_to_https(self):
        cf.API = "http://api.cloudflare.com/client/v4"
        self.assertRaises(CloudError, cf.Cloud, "test")

    def test_token_file(self):
        os.environ.pop("CLOUDFLARE_API_TOKEN", None)
        cf.TOKEN_FILE.write_text("CLOUDFLARE_API_TOKEN=old\nCLOUDFLARE_EMAIL=a@example.com\n")
        os.chmod(cf.TOKEN_FILE, 0o644)
        cf.save_token("new")
        self.assertEqual(cf.read_token(), "new")
        self.assertIn("CLOUDFLARE_EMAIL=a@example.com", cf.TOKEN_FILE.read_text())
        self.assertEqual(cf.TOKEN_FILE.stat().st_mode & 0o777, 0o600)

    def test_copy(self):
        self.world.denied = {"z1/pagerules"}
        folder, problems = cf.save_copy(self.cloud, [self.zone, self.other])
        saved = json.loads((folder / "example.com.json").read_text())
        self.assertEqual((len(saved["dns"]), len(problems)), (10, 1))
        self.assertEqual((folder / "example.com.json").stat().st_mode & 0o777, 0o600)

    def test_advice(self):
        found, problems = cf.load_advice(self.cloud, [self.zone, self.other])
        texts = {(domain, text) for _, domain, text, _, _ in found}
        self.assertEqual(problems, [])
        for text in ("Your server's certificate is not checked", "Old, unsafe encryption is allowed", "DMARC only watches", "DNSSEC is off",
                     "nas.example.com points to a private address", "ssh.example.com does not go through Cloudflare"):
            self.assertIn(("example.com", text), texts)
        self.assertIn(("example.org", "Others can send mail in your name (no SPF)"), texts)
        self.assertTrue(any("The certificate for" in text for domain, text in texts if domain == "example.org"))
        self.assertNotIn(("example.com", "nas.example.com does not go through Cloudflare"), texts)  # One advice is enough.
        self.assertFalse(any(text.startswith("mail.example.com") for _, text in texts))  # Mail must not use the proxy.
        self.assertEqual([line[0] for line in found], sorted((line[0] for line in found), key=["bad", "warn", "info"].index))

    def test_advice_for_broken_mail(self):
        records = [{"type": "MX", "name": "example.com", "content": "mail.example.com"},
                   {"type": "A", "name": "mail.example.com", "content": "8.8.8.8", "proxied": True},
                   {"type": "MX", "name": "example.com", "content": "gone.example.com"},
                   {"type": "TXT", "name": "example.com", "content": '"v=spf1 a -all"'}, {"type": "TXT", "name": "example.com", "content": "v=spf1 mx -all"}]
        texts = [text for _, text, _, _ in cf.advise(self.zone, records)]
        for text in ("There are two SPF records", "mail.example.com cannot receive mail", "The mail server gone.example.com has no address"):
            self.assertIn(text, texts)


class Checks(unittest.TestCase):
    def test_txt(self):
        long = "v=DKIM1; p=" + "x" * 392
        self.assertEqual(cf.txt_parts(cf.txt_content(long)), long)
        self.assertTrue(all(len(part) <= 255 for part in re.findall(r'"([^"]*)"', cf.txt_content(long))))
        for text in ('say "hi"', "back\\slash", "v=spf1 -all"):
            self.assertEqual(cf.txt_parts(cf.txt_content(text)), text)
        self.assertEqual(cf.txt_content('"already quoted"'), '"already quoted"')
        self.assertRaises(CloudError, cf.txt_content, "ü")

    def test_records(self):
        self.assertEqual([cf.record_name(n, "example.com") for n in ("@", "", "www", "WWW.example.com.", "*", "a.b")],
                         ["example.com", "example.com", "www.example.com", "www.example.com", "*.example.com", "a.b.example.com"])
        self.assertEqual(cf.record_content("A", " 203.0.113.1 "), "203.0.113.1")
        for kind, text in (("A", "2001:db8::1"), ("AAAA", "203.0.113.1"), ("A", "300.1.1.1"), ("CNAME", "a b"), ("MX", "mail"), ("CNAME", "")):
            self.assertRaises(CloudError, cf.record_content, kind, text)

    def test_visitors(self):
        self.assertEqual(cf.visitor("203.0.113.7"), {"target": "ip", "value": "203.0.113.7"})
        self.assertEqual(cf.visitor("203.0.113.7/24"), {"target": "ip_range", "value": "203.0.113.0/24"})
        self.assertEqual(cf.visitor("2001:db8::1")["target"], "ip6")
        self.assertEqual(cf.visitor("as64500"), {"target": "asn", "value": "AS64500"})
        for text in ("203.0.113.0/8", "hello", "", "0.0.0.0/0"):
            self.assertRaises(CloudError, cf.visitor, text)

    def test_country_rules_are_read_back(self):
        known = {"phase": "http_request_firewall_custom", "action": "block"}
        for only in (True, False):
            for host in ("", "photos.example.com"):
                for guests in ({}, {"NO": 1767268800}, {"NO": 1767268800, "US": 1767268860}):
                    lock = cf.Lock(["NL", "T1"], only, host, guests)
                    self.assertEqual(cf.read_country_rule({**cf.country_rule(lock, "managed_challenge"), "phase": known["phase"]}), lock)
        for text, result in (('(ip.src.country eq "NL")', cf.Lock(["NL"])), ('(ip.geoip.country ne "NL")', cf.Lock(["NL"], True)),
                             ('not ip.src.country in {"NL"}', cf.Lock(["NL"], True)),
                             ('(ip.src.country in {"NL"} and http.host eq "a.com")', None), ('(ip.src.country in {"NL"}) or (cf.client.bot)', None),
                             ('(ip.src.country in {"NL"} or ip.src.country in {"DE"})', None), ("(cf.client.bot)", None),
                             ('(ip.src.country in {"NL"} and not (ip.src.country eq "NO" and http.request.timestamp.sec gt 5))', None)):
            self.assertEqual(cf.read_country_rule({**known, "expression": text}), result, text)
        self.assertIsNone(cf.read_country_rule({**known, "action": "skip", "expression": '(ip.src.country eq "NL")'}))

    def test_guests(self):
        only, refuse = cf.Lock(["NL"], True, "", {"NO": 1000}), cf.Lock(["CN", "RU"], False, "", {"CN": 1000})
        self.assertEqual(cf.country_rule(only, "block")["expression"],
                         '(not ip.src.country in {"NL"} and not (ip.src.country eq "NO" and http.request.timestamp.sec lt 1000))')
        for lock, code, now, result in ((only, "NO", 999, False), (only, "NO", 1000, True), (only, "NL", 5000, False), (only, "US", 999, True),
                                        (refuse, "CN", 999, False), (refuse, "CN", 1000, True), (refuse, "RU", 999, True), (refuse, "NL", 999, False)):
            self.assertEqual(lock.refuses(code, now), result, (lock, code, now))
        self.assertEqual((only.tidy(999).guests, only.tidy(1000).guests), ({"NO": 1000}, {}))
        self.assertEqual(cf.Lock(["NL", "NO"], True, "", {"NO": 1000}).tidy(5).guests, {})  # Is always allowed now.

    def test_end_time(self):
        now = dt.datetime(2026, 12, 25, 12, 0)
        for text, when in (("2027-01-05", (2027, 1, 5, 23, 59)), ("5.1.2027 18:00", (2027, 1, 5, 18, 0)), ("5 Jan 2027", (2027, 1, 5, 23, 59)),
                           ("2026-12-25", (2026, 12, 25, 23, 59))):
            self.assertEqual(cf.end_time(text, now), int(dt.datetime(*when).timestamp()))
        for text in ("2026-12-24", "2029-01-01", "tomorrow", "", "2027-02-30"):
            self.assertRaises(CloudError, cf.end_time, text, now)

    def test_countries(self):
        self.assertEqual(cf.countries("nl, de uk"), ["NL", "DE", "GB"])
        self.assertEqual(cf.countries("Netherlands, germany, NL"), ["NL", "DE"])
        for text in ("EN", "", "Neverland", "NL, United"):
            self.assertRaises(CloudError, cf.countries, text)

    def test_rules_have_no_loose_quotes(self):
        self.assertEqual(cf.country_rule(cf.Lock(cf.countries("cn, ru")), "block")["expression"], '(ip.src.country in {"CN" "RU"})')
        for check, text in ((cf.url_path, '/a" or true'), (cf.web_address, 'https://a.com/"x'), (cf.host_name, 'a".com'), (cf.countries, 'NL"'),
                            (cf.web_address, "javascript:alert(1)"), (cf.url_path, "admin")):
            self.assertRaises(CloudError, check, text)

    def test_link_and_redirect_text(self):
        rule = {**cf.redirect_rule("a.example.com", "", "https://b.com/", True, 301), "kind": "rule", "phase": "http_request_dynamic_redirect"}
        self.assertEqual(cf.describe(rule)[2], "Redirect to https://b.com/…")
        link = urllib.parse.urlsplit(cf.token_link())
        keys = json.loads(urllib.parse.parse_qs(link.query)["permissionGroupKeys"][0])
        self.assertEqual((len(keys), len({key["key"] for key in keys})), (16, 16))
        self.assertTrue(all(re.fullmatch("[0-9a-f]{32}", key["key"]) for key in keys))


if __name__ == "__main__":
    unittest.main()
