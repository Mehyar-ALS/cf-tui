"""A small imitation of the Cloudflare API for the tests. Nothing leaves this computer.

Run it alone to try the program: python3 tests/fake_cloudflare.py 8787, then in another terminal
CF_TUI_API=http://127.0.0.1:8787 CLOUDFLARE_API_TOKEN=test CF_TUI_STATE=/tmp/cf-tui-test ./cf-tui.py
"""
import datetime as dt
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count

LISTS = {"dns_records": "dns", "firewall/access_rules/rules": "access", "pagerules": "pages", "email/routing/rules": "mail"}


def day(back):
    return dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=back)


class World:
    def __init__(self):
        self.numbers, self.log, self.denied, self.busy = count(1), [], set(), 0
        self.token, self.country, self.mail_state = "test", "DE", "ready"
        self.zones = {"z1": "example.com", "z2": "example.org"}
        settings = {"ssl": "full", "always_use_https": "on", "min_tls_version": "1.0", "tls_1_3": "on", "security_level": "medium",
                    "browser_check": "on", "cache_level": "aggressive", "browser_cache_ttl": 14400, "development_mode": "off",
                    "http3": "on", "websockets": "on", "challenge_ttl": 1800, "0rtt": "off", "ipv6": "on"}
        self.settings = {zone: dict(settings) for zone in self.zones}
        self.things = {zone: {"dns": [], "access": [], "pages": [], "mail": []} for zone in self.zones}
        self.rulesets = {zone: {} for zone in self.zones}
        for kind, name, content, extra in [
                ("A", "example.com", "203.0.113.10", {"proxied": True}), ("CNAME", "www.example.com", "example.com", {"proxied": True}),
                ("A", "mail.example.com", "203.0.113.10", {}), ("MX", "example.com", "mail.example.com", {"priority": 10}),
                ("A", "ssh.example.com", "203.0.113.10", {}), ("A", "nas.example.com", "192.168.1.5", {}),
                ("TXT", "example.com", '"v=spf1 mx -all"', {}), ("TXT", "_dmarc.example.com", '"v=DMARC1; p=none"', {}),
                ("TXT", "mail._domainkey.example.com", '"v=DKIM1; p=' + "A" * 243 + '" "' + "B" * 100 + '"', {})]:
            self.add("z1", "dns", {"type": kind, "name": name, "content": content, "proxied": False, "ttl": 1, **extra})
        self.add("z1", "dns", {"type": "SRV", "name": "_sip._tcp.example.com", "content": "5 5060 sip.example.com", "priority": 10, "ttl": 1,
                               "data": {"port": 5060, "priority": 10, "target": "sip.example.com", "weight": 5}})
        self.add("z1", "pages", {"targets": [{"target": "url", "constraint": {"operator": "matches", "value": "old.example.com/*"}}],
                                 "actions": [{"id": "forwarding_url", "value": {"url": "https://example.com/$1", "status_code": 301}}],
                                 "priority": 1, "status": "active"})
        self.add("z2", "mail", {"name": "", "enabled": False, "matchers": [{"type": "all"}], "actions": [{"type": "drop"}]})
        self.rulesets["z1"]["http_request_firewall_custom"] = {"id": "rs1", "rules": [
            {"id": f"rule{n}", "action": "block", "expression": f'(http.request.uri.path eq "/{n}")', "description": f"Rule {n}", "enabled": True}
            for n in (1, 2, 3)]}
        self.rulesets["z2"]["http_request_firewall_custom"] = {"id": "rs2", "rules": [
            {"id": "geo1", "action": "block", "expression": '(not ip.geoip.country in {"NL" "DE" "GB"})', "description": "Allow my countries ", "enabled": True},
            {"id": "geo2", "action": "managed_challenge", "expression": '(ip.src.country in {"CN" "RU"})', "description": "Check visitors: CN, RU",
             "enabled": True}, *[{"id": f"full{n}", "action": "block", "expression": "(cf.client.bot)", "description": f"Bots {n}", "enabled": False}
                                 for n in (1, 2, 3)]]}

    def add(self, zone, kind, body):
        thing = {"id": f"id{next(self.numbers)}", **body}
        if kind == "dns":
            thing = {"comment": None, "tags": [], "settings": {}, "proxiable": body["type"] in ("A", "AAAA", "CNAME"), "proxied": False,
                     "modified_on": "2026-12-01T10:00:00Z", **thing}
        self.things[zone][kind].append(thing)
        return thing

    def answer(self, method, path, query, body):
        """(status, result, error text)"""
        self.log.append((method, path, body))
        if any(part in path for part in self.denied):
            return 403, None, "Authentication error"
        if path == "/zones":
            return 200, [{"id": key, "name": name, "status": "active", "paused": False, "plan": {"name": "Free Website"},
                          "account": {"id": "acc"}, "name_servers": ["a.ns.cloudflare.com", "b.ns.cloudflare.com"]}
                         for key, name in self.zones.items()], ""
        if path == "/accounts/acc/email/routing/addresses":
            return 200, [{"email": "me@example.net", "verified": "2026-01-01"}, {"email": "new@example.net", "verified": None}], ""
        if path == "/graphql":
            return 200, self.traffic(body), ""
        zone, rest = re.fullmatch(r"/zones/(\w+)/(.+)", path).groups()
        if rest.startswith("settings/"):
            name = rest.split("/")[1]
            if name not in self.settings[zone]:
                return 400, None, "Undefined zone setting"
            if method == "PATCH":
                self.settings[zone][name] = body["value"]
            return 200, {"id": name, "value": self.settings[zone][name], "editable": True}, ""
        if rest == "dnssec":
            return 200, {"status": "disabled" if zone == "z1" else "active"}, ""
        if rest == "ssl/certificate_packs":
            return 200, [{"hosts": [self.zones[zone]], "certificate_authority": "google", "status": "active",
                          "certificates": [{"expires_on": day(-60 if zone == "z1" else -3).strftime("%Y-%m-%dT%H:%M:%SZ")}]}], ""
        if rest == "purge_cache":
            return 200, {"id": zone}, ""
        if rest == "workers/routes":
            return 200, [{"id": "w1", "pattern": "example.com/api/*", "script": "my-worker"}] if zone == "z1" else [], ""
        if rest == "email/routing":
            return 200, {"enabled": zone == "z2", "status": self.mail_state}, ""
        if rest.startswith("rulesets/"):
            return self.ruleset(method, zone, rest, body)
        for prefix, kind in LISTS.items():
            if rest == prefix or rest.startswith(prefix + "/"):
                return self.thing(method, zone, kind, rest[len(prefix) + 1:], body)
        return 404, None, f"No route for {method} {path}"

    def thing(self, method, zone, kind, number, body):
        things = self.things[zone][kind]
        if not number:
            if method == "GET":
                return 200, things, ""
            if "data" in body:  # Cloudflare writes the content of special types itself.
                body = {**body, "content": "{weight} {port} {target}".format(**body["data"])}
            if kind == "dns" and any((t["type"], t["name"], t["content"]) == (body["type"], body["name"], body.get("content")) for t in things):
                return 400, None, "An identical record already exists."
            return 200, self.add(zone, kind, body), ""
        thing = next((t for t in things if t["id"] == number or number == "catch_all" and t["matchers"][0]["type"] == "all"), None)
        if thing is None:
            return 404, None, "Not found"
        if method == "DELETE":
            things.remove(thing)
            return 200, {"id": number}, ""
        if method == "PUT":  # Replaces everything that can be written.
            for name in [name for name in thing if name not in ("id", "proxiable", "modified_on", "tags", "settings")]:
                del thing[name]
        if method in ("PUT", "PATCH"):
            thing.update(body)
        return 200, thing, ""

    def ruleset(self, method, zone, rest, body):
        sets = self.rulesets[zone]
        phase = re.fullmatch(r"rulesets/phases/(\w+)/entrypoint", rest)
        if phase:
            if method == "PUT":
                sets[phase[1]] = {"id": f"rs{next(self.numbers)}", "rules": [{"id": f"id{next(self.numbers)}", **rule} for rule in body["rules"]]}
            return (200, sets[phase[1]], "") if phase[1] in sets else (404, None, "could not find entrypoint ruleset")
        _, number, _, *rule = rest.split("/")
        found = next((s for s in sets.values() if s["id"] == number), None)
        if found is None:
            return 404, None, "could not find ruleset"
        if method == "POST":
            body = dict(body)
            spot = body.pop("position", {"index": len(found["rules"]) + 1})["index"]
            if not 1 <= spot <= len(found["rules"]) + 1:
                return 400, None, "invalid position"
            found["rules"].insert(spot - 1, {"id": f"id{next(self.numbers)}", **body})
            return 200, found, ""
        spot = next((i for i, r in enumerate(found["rules"]) if r["id"] == rule[0]), None)
        if spot is None:
            return 404, None, "could not find rule"
        if method == "DELETE":
            del found["rules"][spot]
        else:
            found["rules"][spot] = {"id": rule[0], **body}
        return 200, found, ""

    def traffic(self, body):
        query, values = body["query"], body["variables"]
        if "zoneTag_in" in query:
            return {"viewer": {"zones": [{"zoneTag": tag, "httpRequests1dGroups": [{"sum": {"requests": 123456}}]} for tag in values["tags"]]}}
        if "httpRequests1dGroups" in query:
            rows = {"httpRequests1dGroups": [{"dimensions": {"date": str(day(n).date())}, "uniq": {"uniques": 40 + n}, "sum": {
                "requests": 1000 * (n % 7 + 1), "cachedRequests": 400, "bytes": 5_400_000 * (n + 1), "threats": n,
                "countryMap": [{"clientCountryName": "NL", "requests": 20}, {"clientCountryName": "DE", "requests": 900}]}} for n in range(30)]}
        elif "httpRequestsAdaptiveGroups" in query:
            rows = {"httpRequestsAdaptiveGroups": [{"count": 5000 // n, "sum": {"edgeResponseBytes": 10 ** 9 // n, "visits": 900 // n},
                                                    "dimensions": {"clientRequestHTTPHost": f"{name}example.com"}} for n, name in enumerate(["", "www.", "photos."], 1)]}
        else:
            rows = {"firewallEventsAdaptive": [{"datetime": day(n).strftime("%Y-%m-%dT%H:%M:%SZ"), "action": "block" if n % 2 else "managed_challenge",
                "source": "firewallCustom", "clientIP": f"198.51.100.{n}", "clientCountryName": "US", "clientASNDescription": "EXAMPLE-NET",
                "clientRequestHTTPHost": "www.example.com", "clientRequestPath": "/wp-login.php", "userAgent": "curl/8"} for n in range(5)]}
        return {"viewer": {"zones": [rows]}}


def serve(world, port=0):
    class Handler(BaseHTTPRequestHandler):
        def do(self):
            size = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(size)) if size else None
            path, _, query = self.path.partition("?")
            if path == "/cdn-cgi/trace":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(f"ip=203.0.113.10\nloc={world.country}\n".encode())
                return None
            values = dict(part.split("=") for part in query.split("&")) if query else {}
            if world.busy:
                world.busy -= 1
                return self.reply(429, {"success": False, "errors": [{"message": "slow down"}]}, {"Retry-After": "1"})
            if self.headers["Authorization"] != f"Bearer {world.token}":
                return self.reply(403, {"success": False, "errors": [{"code": 9109, "message": "Invalid access token"}], "result": None})
            status, result, error = world.answer(self.command, path, values, body)
            answer = {"success": not error, "errors": [{"code": 10000, "message": error}] if error else [], "result": result}
            if path == "/graphql":
                answer = {"data": result, "errors": [{"message": error}] if error else None}
            elif isinstance(result, list) and "page" in values:
                page, size = int(values["page"]), min(int(values["per_page"]), 4)  # Small pages, to test reading all of them.
                answer.update(result=result[(page - 1) * size:page * size], result_info={"page": page, "total_pages": -(-len(result) // size)})
            return self.reply(status, answer)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do

        def reply(self, status, answer, headers={}):
            data = json.dumps(answer).encode()
            self.send_response(status)
            for name, value in {"Content-Type": "application/json", "Content-Length": len(data), **headers}.items():
                self.send_header(name, str(value))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    server = serve(World(), int(sys.argv[1]) if len(sys.argv) > 1 else 8787)
    print(f"Imitation of Cloudflare on http://127.0.0.1:{server.server_port}, token: test")
    server.serve_forever()
