"""Everything cf-tui does with Cloudflare. No screen code here. Needs only Python 3.10.

Each change is written to a journal first, with the old and the new state, so it can be undone.
"""
import datetime as dt
import ipaddress
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

API = os.environ.get("CF_TUI_API", "https://api.cloudflare.com/client/v4")
TOKEN_FILE = Path(os.environ.get("CF_TUI_TOKEN_FILE", Path(__file__).resolve().with_name(".env")))
HOME = Path(os.environ.get("CF_TUI_STATE", Path.home() / ".local/state/cf-tui"))
KEEP = 500  # changes in the journal

# What the token needs: where, name in the Cloudflare dashboard, access, and the ID that Cloudflare uses in links.
PERMISSIONS = [
    ("Zone", "Zone", "Read", "c8fed203ed3043cba015a93ad1616f1f"),
    ("Zone", "DNS", "Edit", "4755a26eedb94da69e1066d98aa820be"),
    ("Zone", "Zone Settings", "Edit", "3030687196b94b638145a3953da2b699"),
    ("Zone", "Analytics", "Read", "9c88f9c5bce24ce7af9a958ba9c504db"),
    ("Zone", "Firewall Services", "Edit", "43137f8d07884d3198dc0ee77ca6e79b"),
    ("Zone", "Page Rules", "Edit", "ed07f6c337da4195b4e72a1fb2c6bcae"),
    ("Zone", "Cache Purge", "Purge", "e17beae8b8cb423a99b1730f21238bed"),
    ("Zone", "SSL and Certificates", "Read", "7b7216b327b04b8fbc8f524e1f9b7531"),
    ("Zone", "Zone WAF", "Edit", "fb6778dc191143babbfaa57993f1d275"),
    ("Zone", "Single Redirect", "Edit", "74e1036f577a48528b78d2413b40538d"),
    ("Zone", "Cache Rules", "Edit", "9ff81cbbe65c400b97d92c3c1033cab6"),
    ("Zone", "Transform Rules", "Edit", "0ac90a90249747bca6b047d97f0803e9"),
    ("Zone", "Config Rules", "Edit", "06f0526e6e464647bd61b63c54935235"),
    ("Zone", "Workers Routes", "Read", "2072033d694d415a936eaeb94e6405b8"),
    ("Zone", "Email Routing Rules", "Edit", "79b3ec0d10ce4148a8f8bdc0cc5f97f2"),
    ("Account", "Email Routing Addresses", "Read", "5272e56105d04b5897466995b9bd4643"),
]

ON_OFF = {"on": "On", "off": "Off"}
HOURS = {0: "As the website says", 1800: "30 minutes", 3600: "1 hour", 14400: "4 hours", 86400: "1 day", 604800: "1 week",
         2592000: "30 days", 31536000: "1 year"}
# id: (name, explanation, choices)
SETTINGS = {
    "ssl": ("Encryption to your server", "How Cloudflare talks to your server. Strict also checks the server's certificate. "
            "With Off or Flexible, the way to your server is not encrypted. If the server has no valid certificate, "
            "Strict makes the websites fail.",
            {"strict": "Full (strict)", "full": "Full, certificate not checked", "flexible": "Flexible, not encrypted", "off": "Off"}),
    "always_use_https": ("Always use HTTPS", "Sends visitors who open http:// to https://.", ON_OFF),
    "min_tls_version": ("Oldest allowed encryption", "Very old devices and programs cannot open your websites with 1.2 or 1.3. "
                        "1.0 and 1.1 are not safe any more.", {v: f"TLS {v}" for v in ("1.0", "1.1", "1.2", "1.3")}),
    "tls_1_3": ("TLS 1.3", "The newest and fastest encryption.", {"on": "On", "off": "Off", "zrt": "On, with 0-RTT"}),
    "automatic_https_rewrites": ("Fix http links", "Changes http:// links in your pages to https:// where possible.", ON_OFF),
    "opportunistic_encryption": ("Opportunistic encryption", "Lets browsers use encryption even for http:// links.", ON_OFF),
    "tls_client_auth": ("Client certificate to your server", "Cloudflare shows a certificate to your server. This only helps when "
                        "the server also asks for it.", ON_OFF),
    "security_level": ("Security level", "How quickly suspicious visitors get a check. Use \"I'm under attack\" only during an "
                       "attack: every visitor then waits a few seconds, and apps may stop working.",
                       {"essentially_off": "Almost off", "low": "Low", "medium": "Medium", "high": "High",
                        "under_attack": "I'm under attack"}),
    "browser_check": ("Browser check", "Refuses visitors whose browser details look like a bad bot.", ON_OFF),
    "challenge_ttl": ("Check is valid for", "How long a visitor who passed a check is left alone.",
                      {900: "15 minutes", 1800: "30 minutes", 3600: "1 hour", 14400: "4 hours", 86400: "1 day", 604800: "1 week"}),
    "email_obfuscation": ("Hide email addresses", "Hides email addresses in your pages from bots.", ON_OFF),
    "hotlink_protection": ("Protect images", "Other websites cannot show your images. Can break apps that load them.", ON_OFF),
    "cache_level": ("Cache", "What Cloudflare keeps to answer faster. Standard is best for most websites.",
                    {"aggressive": "Standard", "simplified": "Ignore the part after ?", "basic": "Only addresses without ?"}),
    "browser_cache_ttl": ("Browsers keep files for", "After this time the browser asks for a file again.", HOURS),
    "development_mode": ("Development mode", "Switches the cache off for 3 hours, so you see changes at once.", ON_OFF),
    "always_online": ("Always Online", "Shows an old copy from the Internet Archive when your server is down.", ON_OFF),
    "brotli": ("Brotli", "Makes pages smaller, so they load faster.", ON_OFF),
    "early_hints": ("Early Hints", "Browsers start loading styles and images earlier.", ON_OFF),
    "rocket_loader": ("Rocket Loader", "Loads JavaScript later. Can break apps.", ON_OFF),
    "http3": ("HTTP/3", "A faster connection, mostly on mobile networks.", ON_OFF),
    "0rtt": ("0-RTT", "Returning visitors connect faster. Requests could be repeated by an attacker.", ON_OFF),
    "ipv6": ("IPv6", "Visitors can use IPv6, even if your server cannot.", ON_OFF),
    "websockets": ("WebSockets", "Live connections. Many apps need them, for example chats and dashboards.", ON_OFF),
    "ip_geolocation": ("Send the country", "Your server gets the visitor's country in a header.", ON_OFF),
}

# Rulesets by phase: title, permission name in the dashboard
PHASES = {
    "http_request_firewall_custom": ("Firewall rule", "Zone WAF"),
    "http_ratelimit": ("Rate limit", "Zone WAF"),
    "http_request_dynamic_redirect": ("Redirect", "Single Redirect"),
    "http_request_cache_settings": ("Cache rule", "Cache Rules"),
    "http_config_settings": ("Settings rule", "Config Rules"),
    "http_request_transform": ("Address rewrite", "Transform Rules"),
    "http_request_late_transform": ("Request header", "Transform Rules"),
    "http_response_headers_transform": ("Response header", "Transform Rules"),
}
FIREWALL_PHASES = ["http_request_firewall_custom", "http_ratelimit"]
RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS"]
PROXIABLE = ("A", "AAAA", "CNAME")
PRIVATE = [ipaddress.ip_network(text) for text in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
                                                   "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]
ACTIONS = {"block": "Block", "challenge": "Check with a puzzle", "js_challenge": "Check the browser",
           "managed_challenge": "Check visitors", "whitelist": "Always allow", "skip": "Skip checks", "log": "Only log",
           "redirect": "Redirect", "set_cache_settings": "Cache settings", "rewrite": "Rewrite", "set_config": "Settings"}


class CloudError(Exception):
    """A message the user can act on. `status` is the HTTP status, 0 without an answer."""

    def __init__(self, text, status=0):
        super().__init__(text)
        self.status = status


@dataclass
class Zone:
    id: str
    name: str
    status: str = "active"
    paused: bool = False
    plan: str = ""
    account: str = ""
    servers: list = field(default_factory=list)
    requests: int | None = None  # last 7 days


# ---------------------------------------------------------------- token and requests


def read_token():
    if os.environ.get("CLOUDFLARE_API_TOKEN"):
        return os.environ["CLOUDFLARE_API_TOKEN"].strip()
    try:
        found = re.search(r"^CLOUDFLARE_API_TOKEN=(.*)$", TOKEN_FILE.read_text(), re.M)
    except FileNotFoundError:
        return ""
    return found[1].strip().strip("\"'") if found else ""


def save_token(token):
    """Replaces only the token line. The file is readable by the owner only."""
    old = TOKEN_FILE.read_text().splitlines() if TOKEN_FILE.exists() else []
    lines = [line for line in old if not line.startswith("CLOUDFLARE_API_TOKEN=")]
    write_private(TOKEN_FILE, "\n".join([f"CLOUDFLARE_API_TOKEN={token}", *lines]) + "\n")
    os.environ.pop("CLOUDFLARE_API_TOKEN", None)  # Otherwise the old one would still be used.


def write_private(path, text):
    """Writes the whole file or nothing, readable by the owner only."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, draft = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")  # mkstemp uses mode 600
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            file.write(text)
            file.flush()
            os.fsync(file.fileno())
        os.replace(draft, path)
    except BaseException:
        os.unlink(draft)
        raise


def token_link():
    """Opens the form for a token of the account. Only this kind of token accepts IDs, and only with IDs can all permissions be preselected."""
    keys = [{"key": number, "type": level.lower()} for _, _, level, number in PERMISSIONS]
    return ("https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys="
            + urllib.parse.quote(json.dumps(keys, separators=(",", ":"))) + "&name=cf-tui")


class Cloud:
    def __init__(self, token):
        if not (API.startswith("https://") or re.match(r"http://127\.0\.0\.1[:/]", API)):
            raise CloudError("CF_TUI_API must start with https://, because the token is sent there.")
        if not re.fullmatch(r"[\x21-\x7e]+", token):
            raise CloudError("This is not a token: it is empty or has spaces in it.")
        self.token = token

    def send(self, method, path, body=None, need=""):
        """The complete answer. `need` names the permission for the error message."""
        request = urllib.request.Request(API + path, method=method, headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": "application/json", "User-Agent": "cf-tui"},
            data=None if body is None else json.dumps(body).encode())
        for attempt in range(3):
            last = attempt == 2
            try:
                with urllib.request.urlopen(request, timeout=20) as answer:
                    data = json.load(answer) if answer.status != 204 else {}
                    status = answer.status
            except urllib.error.HTTPError as error:
                status = error.code
                # Too many requests are always safe to repeat, other errors only when nothing is changed.
                if not last and (status == 429 or status >= 500 and method == "GET"):
                    error.close()
                    time.sleep(min(int(error.headers.get("Retry-After") or 0) or attempt + 1, 10))
                    continue
                try:
                    data = json.loads(error.read())
                except (OSError, ValueError):
                    data = {}
                finally:
                    error.close()
            except (OSError, ValueError) as error:
                if not last and method == "GET":
                    time.sleep(attempt + 1)
                    continue
                reason = getattr(error, "reason", error)
                raise CloudError(f"No usable answer from Cloudflare: {reason}") from None
            if status < 400 and isinstance(data, dict) and data.get("success", True) and not (path == "/graphql" and data.get("errors")):
                return data
            raise CloudError(explain(status, data.get("errors") if isinstance(data, dict) else None, need), status)

    def get(self, path, need=""):
        return self.send("GET", path, need=need).get("result")

    def all(self, path, need="", size=50):
        """All pages of a list."""
        found, page, sign = [], 1, "&" if "?" in path else "?"
        while True:
            data = self.send("GET", f"{path}{sign}page={page}&per_page={size}", need=need)
            found += data.get("result") or []
            info = data.get("result_info") or {}
            if page >= (info.get("total_pages") or 1):
                return found
            page += 1

    def graphql(self, query, variables):
        data = self.send("POST", "/graphql", {"query": query, "variables": variables}, need="Analytics Read")
        return (data.get("data") or {}).get("viewer", {}).get("zones") or []


def explain(status, errors, need=""):
    errors = [error for error in errors or [] if isinstance(error, dict)]
    codes = {error.get("code") for error in errors}
    details = []
    for error in errors:
        details += [error.get("message", "")] + [part.get("message", "") for part in error.get("error_chain") or []]
    text = ". ".join(dict.fromkeys(part.strip().rstrip(".") for part in details if part))
    if codes & {1000, 6003, 6111} or re.search(r"invalid (api|access) token", text, re.I):
        return "Cloudflare does not accept the token. It is wrong, was deleted, or has expired. Press t on the Domains page to enter a new one."
    if status in (401, 403):  # The same answer is used for a missing permission.
        return f"The token may not do this.{f' It needs the permission {need}.' if need else ''}{f' Cloudflare says: {text}.' if text else ''}"
    if status == 429:
        return "Too many requests. Cloudflare allows about 1200 in 5 minutes. Wait a little and try again."
    return f"Cloudflare says: {text}." if text else f"Cloudflare answered with error {status}."


def together(*jobs):
    """Runs functions at the same time. A CloudError is returned instead of raised, so that one failure does not hide the rest."""
    def safe(job):
        try:
            return job()
        except CloudError as error:
            return error
    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(safe, jobs))


# ---------------------------------------------------------------- reading


def load_zones(cloud):
    zones = [Zone(z["id"], z["name"], z.get("status", ""), bool(z.get("paused")), (z.get("plan") or {}).get("name", "").removesuffix(" Website"),
                  (z.get("account") or {}).get("id", ""), z.get("name_servers") or [])
             for z in cloud.all("/zones", "Zone Read")]
    since = dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=6)
    query = """query($tags: [string!], $since: Date!) { viewer { zones(filter: {zoneTag_in: $tags}) { zoneTag
        httpRequests1dGroups(limit: 10, filter: {date_geq: $since}) { sum { requests } } } } }"""
    try:
        for start in range(0, len(zones), 10):  # Cloudflare allows 10 domains in one question.
            part = zones[start:start + 10]
            totals = {z["zoneTag"]: sum(day["sum"]["requests"] for day in z["httpRequests1dGroups"])
                      for z in cloud.graphql(query, {"tags": [z.id for z in part], "since": str(since)})}
            for zone in part:
                zone.requests = totals.get(zone.id, 0)
    except CloudError:
        pass  # The number is a nice extra, the domains are not.
    return sorted(zones, key=lambda zone: zone.name)


def load_records(cloud, zone):
    records = cloud.all(f"/zones/{zone.id}/dns_records", "DNS Read", 100)
    return sorted(records, key=lambda r: (r["name"] != zone.name, r["name"].split(".")[::-1], r["type"], r.get("content") or ""))


def load_settings(cloud, zone):
    """{id: value}. Settings this plan does not have are left out."""
    found = together(*[lambda name=name: cloud.get(f"/zones/{zone.id}/settings/{name}", "Zone Settings Read") for name in SETTINGS])
    values = {name: result["value"] for name, result in zip(SETTINGS, found) if isinstance(result, dict) and "value" in result}
    if not values:
        raise next(result for result in found if isinstance(result, CloudError))
    return values


def load_dnssec(cloud, zone):
    return cloud.get(f"/zones/{zone.id}/dnssec", "DNS Read") or {}


def load_certificates(cloud, zone):
    """[(names, issuer, end)] of the certificates that visitors see."""
    found = []
    for pack in cloud.all(f"/zones/{zone.id}/ssl/certificate_packs", "SSL and Certificates Read"):
        ends = [cert["expires_on"] for cert in pack.get("certificates") or [] if cert.get("expires_on")]
        found.append((pack.get("hosts") or [], pack.get("certificate_authority") or pack.get("type", ""), min(ends, default=""), pack.get("status", "")))
    return found


def load_phase(cloud, zone, phase):
    """The rules of one kind, each with the place it has in the list."""
    title, permission = PHASES[phase]
    try:
        ruleset = cloud.get(f"/zones/{zone.id}/rulesets/phases/{phase}/entrypoint", f"{permission} Read") or {}
    except CloudError as error:
        if error.status == 404:  # Nobody made a rule of this kind yet.
            return []
        raise
    return [{**rule, "kind": "rule", "phase": phase, "ruleset": ruleset["id"], "place": place}
            for place, rule in enumerate(ruleset.get("rules") or [], 1)]


def load_firewall(cloud, zone):
    """(rules, problems)"""
    access, *phases = together(lambda: cloud.all(f"/zones/{zone.id}/firewall/access_rules/rules", "Firewall Services Read", 100),
                               *[lambda phase=phase: load_phase(cloud, zone, phase) for phase in FIREWALL_PHASES])
    if not isinstance(access, CloudError):
        access = [{**rule, "kind": "access"} for rule in access]
    return gather([access, *phases])


def load_rules(cloud, zone):
    """(rules, problems) for redirects, page rules and everything else that changes a visit."""
    others = [phase for phase in PHASES if phase not in FIREWALL_PHASES]
    pages, workers, *phases = together(
        lambda: cloud.get(f"/zones/{zone.id}/pagerules", "Page Rules Read"),
        lambda: cloud.get(f"/zones/{zone.id}/workers/routes", "Workers Routes Read"),
        *[lambda phase=phase: load_phase(cloud, zone, phase) for phase in others])
    if not isinstance(pages, CloudError):
        pages = [{**rule, "kind": "pagerule"} for rule in pages or []]
    elif "account owned" in str(pages):
        pages = CloudError("Old Page Rules cannot be read with this kind of token. If you have any, use the Cloudflare website for them.")
    if not isinstance(workers, CloudError):
        workers = [{**route, "kind": "worker"} for route in workers or []]
    return gather([*phases, pages, workers])


def gather(parts):
    problems = list(dict.fromkeys(str(part) for part in parts if isinstance(part, CloudError)))
    if len(problems) and all(isinstance(part, CloudError) for part in parts):
        raise parts[0]
    return [item for part in parts if not isinstance(part, CloudError) for item in part], problems


def load_email(cloud, zone):
    """(state, rules, verified addresses). The state is "off", "ready", or something else when the mail goes to another server."""
    state = cloud.get(f"/zones/{zone.id}/email/routing", "Zone Settings Read") or {}
    if not state.get("enabled"):
        return "off", [], []
    rules, addresses = together(
        lambda: cloud.all(f"/zones/{zone.id}/email/routing/rules", "Email Routing Rules Read"),
        lambda: cloud.all(f"/accounts/{zone.account}/email/routing/addresses", "Email Routing Addresses Read (Account)"))
    if isinstance(rules, CloudError):
        raise rules
    rules = [{**rule, "kind": "catch_all" if is_catch_all(rule) else "email"} for rule in rules]
    return state.get("status", "ready"), rules, [] if isinstance(addresses, CloudError) else [a["email"] for a in addresses if a.get("verified")]


def is_catch_all(rule):
    return any(part.get("type") == "all" for part in rule.get("matchers") or [])


def stamp(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def load_days(cloud, zone, days=30):
    """One line per day, newest first."""
    today = dt.datetime.now(dt.timezone.utc).date()
    query = """query($zone: string!, $since: Date!, $until: Date!) { viewer { zones(filter: {zoneTag: $zone}) {
        httpRequests1dGroups(limit: 31, orderBy: [date_DESC], filter: {date_geq: $since, date_leq: $until}) {
        dimensions { date } uniq { uniques } sum { requests cachedRequests bytes threats countryMap { clientCountryName requests } } } } } }"""
    zones = cloud.graphql(query, {"zone": zone.id, "since": str(today - dt.timedelta(days=days - 1)), "until": str(today)})
    return [{"date": day["dimensions"]["date"], "visitors": day["uniq"]["uniques"], "requests": day["sum"]["requests"],
             "cached": day["sum"]["cachedRequests"], "bytes": day["sum"]["bytes"], "threats": day["sum"]["threats"],
             "countries": sorted(((c["clientCountryName"], c["requests"]) for c in day["sum"].get("countryMap") or []),
                                 key=lambda pair: -pair[1])}
            for day in (zones[0]["httpRequests1dGroups"] if zones else [])]


def load_sites(cloud, zone, days=7):
    """(name, requests, visits, bytes) per website, busiest first. Cloudflare estimates these from samples."""
    now = dt.datetime.now(dt.timezone.utc)
    query = """query($zone: string!, $since: Time!, $until: Time!) { viewer { zones(filter: {zoneTag: $zone}) {
        httpRequestsAdaptiveGroups(limit: 100, orderBy: [count_DESC], filter: {datetime_geq: $since, datetime_lt: $until,
        requestSource: "eyeball"}) { count sum { edgeResponseBytes visits } dimensions { clientRequestHTTPHost } } } } }"""
    zones = cloud.graphql(query, {"zone": zone.id, "since": stamp(now - dt.timedelta(days=days)), "until": stamp(now)})
    return [(row["dimensions"]["clientRequestHTTPHost"], row["count"], row["sum"]["visits"], row["sum"]["edgeResponseBytes"])
            for row in (zones[0]["httpRequestsAdaptiveGroups"] if zones else [])]


def load_events(cloud, zone, days=7):
    """The last 200 visitors that Cloudflare blocked or checked."""
    now = dt.datetime.now(dt.timezone.utc)
    query = """query($zone: string!, $since: Time!, $until: Time!) { viewer { zones(filter: {zoneTag: $zone}) {
        firewallEventsAdaptive(limit: 200, orderBy: [datetime_DESC], filter: {datetime_geq: $since, datetime_lt: $until}) {
        datetime action source clientIP clientCountryName clientASNDescription clientRequestHTTPHost clientRequestPath userAgent } } } }"""
    zones = cloud.graphql(query, {"zone": zone.id, "since": stamp(now - dt.timedelta(days=days)), "until": stamp(now)})
    return zones[0]["firewallEventsAdaptive"] if zones else []


# ---------------------------------------------------------------- checking what people type


def plain(text):
    text = text.strip()
    if not text:
        raise CloudError("Write something here.")
    return text


def host_name(text):
    text = plain(text).lower().rstrip(".")
    if len(text) > 253 or not re.fullmatch(r"(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?", text):
        raise CloudError(f'"{text}" is not a valid name.')
    return text


def record_name(text, zone):
    """People may write only the part before the domain, or @ for the domain itself."""
    text = text.strip().lower().rstrip(".")
    if text in ("", "@", zone):
        return zone
    if text == "*":
        return f"*.{zone}"
    return host_name(text if text.endswith("." + zone) else f"{text}.{zone}")


def txt_parts(text):
    """The real text of a TXT record, without quotes and splits."""
    text = text.strip()
    if not re.fullmatch(r'("(?:[^"\\]|\\.)*"\s*)+', text):
        return text
    joined = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', text))
    return re.sub(r"\\(\d{3}|.)", lambda m: chr(int(m[1])) if len(m[1]) == 3 else m[1], joined)


def txt_content(text):
    """Quoted, and split after 255 characters, as DNS wants it. Long DKIM keys need this."""
    text = txt_parts(plain(text))
    if not re.fullmatch(r"[\x20-\x7e]+", text):
        raise CloudError("A TXT record can only have normal letters, numbers and signs.")
    parts = [text[i:i + 255] for i in range(0, len(text), 255)]
    return " ".join('"' + part.replace("\\", "\\\\").replace('"', '\\"') + '"' for part in parts)


def record_content(kind, text):
    text = plain(text)
    if kind in ("A", "AAAA"):
        version = 4 if kind == "A" else 6
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            address = None
        if not address or address.version != version:
            raise CloudError(f'"{text}" is not an IPv{version} address.')
        return str(address)
    if kind == "TXT":
        return txt_content(text)
    name = host_name(text)
    if "." not in name:
        raise CloudError("Write the full name, for example www.example.com.")
    return name


def number(low, high):
    def check(text):
        if not text.strip().isdigit() or not low <= int(text) <= high:
            raise CloudError(f"Write a number from {low} to {high}.")
        return int(text)
    return check


def visitor(text):
    """An access rule target: a computer, a network or an AS number."""
    text = plain(text)
    if re.fullmatch(r"(?i)as\d{1,10}", text):
        return {"target": "asn", "value": text.upper()}
    try:
        if "/" not in text:
            address = ipaddress.ip_address(text)
            return {"target": "ip" if address.version == 4 else "ip6", "value": str(address)}
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise CloudError("Write an address like 203.0.113.7, a network like 203.0.113.0/24, or an AS number like AS64500.") from None
    allowed = (16, 24) if network.version == 4 else (32, 48, 64)
    if network.prefixlen not in allowed:
        raise CloudError(f"Cloudflare only allows networks that end with {' or '.join(f'/{size}' for size in allowed)}.")
    return {"target": "ip_range", "value": str(network)}


def country_names():
    """{code: name} from the list that every Linux has. T1 is what Cloudflare uses for the Tor network."""
    try:
        lines = Path("/usr/share/zoneinfo/iso3166.tab").read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    return {**dict(line.split("\t")[:2] for line in lines if line and line[0] != "#"), "T1": "Tor network"}


def countries(text):
    """Codes or English names. Names need a comma in between."""
    names, codes = country_names(), []
    parts = re.split(r"[\s,]+", text.strip(" ,"))
    if not all(len(part) == 2 for part in parts):
        parts = [part.strip() for part in text.split(",") if part.strip()]
    if not parts:
        raise CloudError("Write at least one country, for example: NL DE, or: Netherlands, Germany")
    for part in parts:
        code = "GB" if part.upper() == "UK" else part.upper()
        if code not in names:
            fits = [key for key, name in names.items() if name.casefold() == part.casefold()] or \
                   [key for key, name in names.items() if name.casefold().startswith(part.casefold())]
            if len(fits) != 1 and (names or not re.fullmatch("[A-Z]{2}", code)):
                raise CloudError(f'"{part}" is not a known country' + (f". Do you mean {' or '.join(names[f] for f in fits[:4])}?" if fits else
                                 ". Use codes like NL DE, or English names with a comma in between."))
            code = fits[0] if fits else code
        codes.append(code)
    return list(dict.fromkeys(codes))


def name_countries(codes):
    names = country_names()
    return ", ".join(names.get(code, code) for code in codes)


def url_path(text):
    text = plain(text)
    if not re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*", text):
        raise CloudError("Write the part after the domain, for example /admin")
    return text


def web_address(text):
    text = plain(text)
    parts = urllib.parse.urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname or re.search(r'[\s"\\]', text):
        raise CloudError("Write a full address, for example https://example.com/page")
    host_name(parts.hostname)
    return text


# ---------------------------------------------------------------- making rules


@dataclass
class Lock:
    """A country lock. `guests` may visit until a time (in seconds since 1970), in both kinds of locks."""
    codes: list
    only: bool = False  # True: only these countries may visit. False: these countries may not.
    host: str = ""      # Empty: all websites of the domain.
    guests: dict = field(default_factory=dict)

    def refuses(self, code, now=None):
        if self.guests.get(code, 0) > (now or time.time()):
            return False
        return (code in self.codes) != self.only

    def tidy(self, now=None):
        """Without guests whose time is over, or who do not need it any more."""
        always = Lock(self.codes, self.only)
        return Lock(self.codes, self.only, self.host,
                    {code: end for code, end in self.guests.items() if end > (now or time.time()) and always.refuses(code)})


def country_rule(lock, action):
    where = f'http.host eq "{lock.host}" and ' if lock.host else ""
    listed = " ".join(json.dumps(code) for code in lock.codes)
    # Cloudflare compares the time itself, so a guest is refused again without any change to the rule.
    guests = "".join(f' and not (ip.src.country eq "{code}" and http.request.timestamp.sec lt {end})' for code, end in sorted(lock.guests.items()))
    title = f"Allow only {', '.join(lock.codes)}" if lock.only and action == "block" else \
        f"{ACTIONS[action]}{' outside' if lock.only else ''}: {', '.join(lock.codes)}"
    return {"action": action, "expression": f"({where}{'not ' if lock.only else ''}ip.src.country in {{{listed}}}{guests})",
            "description": title + (f" on {lock.host}" if lock.host else ""), "enabled": True}


GUEST = r'\s+and\s+not\s+\(\s*ip\.src\.country\s+eq\s+"([A-Z0-9]{2})"\s+and\s+http\.request\.timestamp\.sec\s+lt\s+(\d+)\s*\)'


def read_country_rule(rule):
    """The Lock of a rule that is only about countries, also when it was made in the Cloudflare website. Otherwise None."""
    text = rule.get("expression") or ""
    guests = {code: int(end) for code, end in re.findall(GUEST, text)}
    found = re.fullmatch(r"""\s*\(?\s*(?:http\.host\s+eq\s+"(?P<host>[^"]+)"\s+and\s+)?(?P<no>not\s+)?ip\.(?:geoip|src)\.country\s+
        (?:in\s*\{(?P<codes>[\s"A-Z0-9]+)\}|(?P<sign>eq|ne)\s+"(?P<code>[A-Z0-9]{2})")\s*\)?\s*""", re.sub(GUEST, "", text), re.X)
    if not found or rule.get("phase") != "http_request_firewall_custom" or rule.get("action") not in ("block", "managed_challenge", "js_challenge", "challenge"):
        return None
    codes = re.findall(r'"([A-Z0-9]{2})"', found["codes"]) if found["codes"] else [found["code"]]
    return Lock(codes, bool(found["no"]) != (found["sign"] == "ne"), found["host"] or "", guests)


def end_time(text, now=None):
    """A date, with or without a time. A date alone means until the end of that day."""
    now = now or dt.datetime.now()
    text = " ".join(text.replace(",", " ").split())
    for form in ("%Y-%m-%d", "%d.%m.%Y", "%d %b %Y", "%d %B %Y"):
        for clock in ("", " %H:%M"):
            try:
                when = dt.datetime.strptime(text, form + clock)
            except ValueError:
                continue
            when = when if clock else when.replace(hour=23, minute=59)
            if not now < when < now + dt.timedelta(days=366):
                raise CloudError("The end must be in the future, and within one year.")
            return int(when.timestamp())
    raise CloudError("Write the last day like 2027-01-05, or with a time like 2027-01-05 18:00.")


def until(end):
    return f"{dt.datetime.fromtimestamp(end):%d %b %H:%M}".lstrip("0")


def my_country():
    """The country from which Cloudflare sees this computer, or '' when it is not known."""
    parts = urllib.parse.urlsplit(API)
    try:
        with urllib.request.urlopen(f"{parts.scheme}://{parts.netloc}/cdn-cgi/trace", timeout=5) as answer:
            found = re.search(r"^loc=([A-Z0-9]{2})$", answer.read(5000).decode(errors="replace"), re.M)
    except OSError:
        return ""
    return found[1] if found else ""


def path_rule(host, path, action):
    where = f'http.host eq "{host}" and ' if host else ""
    return {"action": action, "expression": f'({where}starts_with(http.request.uri.path, "{path}"))',
            "description": f"{ACTIONS[action]}: {host}{path}", "enabled": True}


def redirect_rule(host, path, target, keep_path, status):
    where = f'http.host eq "{host}"' + (f' and http.request.uri.path eq "{path}"' if path else "")
    goal = {"expression": f'concat("{target.rstrip("/")}", http.request.uri.path)'} if keep_path else {"value": target}
    return {"action": "redirect", "expression": f"({where})", "description": f"{host}{path} to {target}", "enabled": True,
            "action_parameters": {"from_value": {"target_url": goal, "status_code": status, "preserve_query_string": True}}}


def describe(item):
    """(what, when, what happens, does it work now) for any rule on the Firewall, Rules and Email pages."""
    kind = item["kind"]
    if kind == "access":
        target = item.get("configuration") or {}
        return "Visitor", target.get("value", ""), ACTIONS.get(item.get("mode"), item.get("mode", "")), True
    if kind == "pagerule":
        places = [t["constraint"]["value"] for t in item.get("targets") or [] if t.get("constraint")]
        does = []
        for action in item.get("actions") or []:
            value = action.get("value")
            does.append(f"redirect to {value.get('url')}" if isinstance(value, dict) and value.get("url") else
                        action["id"].replace("_", " ") + (f": {value}" if value not in (None, "on") and not isinstance(value, dict) else ""))
        return "Page rule", ", ".join(places), ", ".join(does), item.get("status") == "active"
    if kind == "worker":
        return "Worker", item.get("pattern", ""), f"Run {item['script']}" if item.get("script") else "Run no worker", True
    if kind in ("email", "catch_all"):
        to = ", ".join(part.get("value", "") for part in item.get("matchers") or [] if part.get("type") == "literal")
        does = [f"Forward to {', '.join(a.get('value') or [])}" if a["type"] == "forward" else "Delete" if a["type"] == "drop" else
                f"Run {', '.join(a.get('value') or [])}" for a in item.get("actions") or []]
        return "Email", "All other addresses" if kind == "catch_all" else to, ", ".join(does), bool(item.get("enabled"))
    does, after = ACTIONS.get(item.get("action"), item.get("action", "")), item.get("action_parameters") or {}
    if item.get("action") == "redirect":
        goal = (after.get("from_value") or {}).get("target_url") or {}
        same_path = re.fullmatch(r'concat\("([^"]+)", http\.request\.uri\.path\)', goal.get("expression") or "")
        does = f"Redirect to {same_path[1] + '/…' if same_path else goal.get('value') or goal.get('expression', '?')}"
    title, lock = PHASES[item["phase"]][0], read_country_rule(item)
    if lock:
        guests = "".join(f"{name_countries([code])} until {until(end)}. " for code, end in lock.tidy().guests.items())
        does = f"{guests}{'Block' if item['action'] == 'block' else 'Check'} {'all except' if lock.only else 'from'} {' '.join(lock.codes)}"
        title, does = "Country", does + (f" on {lock.host}" if lock.host else "")
    return title, item.get("description") or item.get("expression", ""), does, item.get("enabled", True)


# ---------------------------------------------------------------- changing things, and undo

# How to rebuild each kind of object: (list path, method to change it, fields that can be written, permission)
KINDS = {
    "dns": ("/zones/{zone}/dns_records", "PUT", ["type", "name", "content", "data", "ttl", "proxied", "priority", "comment", "tags", "settings"], "DNS Edit"),
    "access": ("/zones/{zone}/firewall/access_rules/rules", "PATCH", ["mode", "configuration", "notes"], "Firewall Services Edit"),
    "rule": ("/zones/{zone}/rulesets/{ruleset}/rules", "PATCH",
             ["action", "action_parameters", "expression", "description", "enabled", "ratelimit", "logging"], ""),
    "pagerule": ("/zones/{zone}/pagerules", "PUT", ["targets", "actions", "priority", "status"], "Page Rules Edit"),
    "email": ("/zones/{zone}/email/routing/rules", "PUT", ["name", "enabled", "matchers", "actions", "priority"], "Email Routing Rules Edit"),
    "catch_all": ("/zones/{zone}/email/routing/rules", "PUT", ["name", "enabled", "matchers", "actions"], "Email Routing Rules Edit"),
    "setting": ("/zones/{zone}/settings", "PATCH", ["value"], "Zone Settings Edit"),
}


def essence(kind, thing):
    """Only the fields that can be written, to send or compare."""
    if thing is None:
        return None
    found = {name: thing[name] for name in KINDS[kind][2] if thing.get(name) not in (None, [], {}) or name == "value"}
    if kind == "dns":
        # Cloudflare builds one from the other. Special types such as SRV can only be written as data.
        found.pop("content" if "data" in found else "data", None)
        if thing.get("type") not in PROXIABLE:
            found.pop("proxied", None)
        if not thing.get("comment"):
            found["comment"] = ""
    return found


def place(kind, zone_id, thing):
    path = KINDS[kind][0].format(zone=zone_id, ruleset=thing.get("ruleset", ""))
    return path, f"{path}/{'catch_all' if kind == 'catch_all' else thing['id']}" if thing.get("id") else path


def permission(kind, thing):
    return f"{PHASES[thing['phase']][1]} Edit" if kind == "rule" else KINDS[kind][3]


class Journal:
    """The list of changes made with this program, oldest first."""

    def __init__(self):
        self.file = HOME / "changes.json"

    def read(self):
        try:
            return json.loads(self.file.read_text())
        except FileNotFoundError:
            return []
        except ValueError:
            raise CloudError(f"The list of changes in {self.file} is damaged. Move the file away to start a new one.") from None

    def write(self, entries):
        write_private(self.file, json.dumps(entries[-KEEP:], indent=1))


def change(cloud, zone_id, zone_name, kind, before, after, text, undoes=None):
    """Creates (before is None), deletes (after is None) or changes one object. Returns the new object."""
    journal = Journal()
    entries = journal.read()
    entry = {"number": max((e["number"] for e in entries), default=0) + 1, "when": dt.datetime.now().isoformat(timespec="seconds"),
             "zone": zone_id, "domain": zone_name, "kind": kind, "text": text, "before": before, "after": after, "state": "started"}
    journal.write(entries + [entry])  # First, so that a deleted thing is never lost.
    need = permission(kind, before or after)
    try:
        if before is None:
            result = create(cloud, zone_id, kind, after, need)
        elif after is None:
            cloud.send("DELETE", place(kind, zone_id, before)[1], need=need)
            result = None
        else:
            result = cloud.send(KINDS[kind][1], place(kind, zone_id, before)[1], essence(kind, after), need).get("result")
            if kind == "rule":  # Cloudflare answers with the whole list.
                result = next((rule for rule in result.get("rules") or [] if rule["id"] == before["id"]), None)
            result = {**after, **(result or {}), "id": before["id"]}
    except CloudError as error:
        if error.status and error.status < 500:
            journal.write([e for e in journal.read() if e["number"] != entry["number"]])  # Refused, so nothing happened.
        raise
    entry.update(state="done", after=result)
    entries = [entry if e["number"] == entry["number"] else e for e in journal.read()]
    if undoes:
        for e in entries:
            if e["number"] == undoes["number"]:
                e["state"] = "undone"
        if before is None and undoes["before"]:  # It came back with a new number, which older changes must know.
            for e in entries:
                for side in (e["before"], e["after"]):
                    if side and e["zone"] == zone_id and side.get("id") == undoes["before"].get("id"):
                        side["id"] = result["id"]
                        side.update({"ruleset": result["ruleset"]} if kind == "rule" else {})
    journal.write(entries)
    return result


def create(cloud, zone_id, kind, thing, need):
    body = essence(kind, thing)
    if kind != "rule":
        return {"kind": kind, **cloud.send("POST", place(kind, zone_id, {**thing, "id": ""})[0], body, need)["result"]}
    phase = thing["phase"]
    try:
        ruleset = cloud.get(f"/zones/{zone_id}/rulesets/phases/{phase}/entrypoint", need)
    except CloudError as error:
        if error.status != 404:
            raise
        ruleset = cloud.send("PUT", f"/zones/{zone_id}/rulesets/phases/{phase}/entrypoint", {"rules": [body]}, need)["result"]
        return {**ruleset["rules"][-1], "kind": "rule", "phase": phase, "ruleset": ruleset["id"], "place": 1}
    known = {rule["id"] for rule in ruleset.get("rules") or []}
    if thing.get("place"):
        body["position"] = {"index": min(thing["place"], len(known) + 1)}
    ruleset = cloud.send("POST", f"/zones/{zone_id}/rulesets/{ruleset['id']}/rules", body, need)["result"]
    spot, rule = next((spot, rule) for spot, rule in enumerate(ruleset["rules"], 1) if rule["id"] not in known)
    return {**rule, "kind": "rule", "phase": phase, "ruleset": ruleset["id"], "place": spot}


def now_there(cloud, entry):
    """The object of a change as it is now, or None."""
    kind, thing = entry["kind"], entry["after"] or entry["before"]
    if kind == "rule":
        rules = load_phase(cloud, Zone(entry["zone"], entry["domain"]), thing["phase"])
        return next((rule for rule in rules if rule["id"] == thing["id"]), None)
    try:
        return cloud.get(place(kind, entry["zone"], thing)[1], permission(kind, thing)) if kind != "access" else next(
            (rule for rule in cloud.all(place(kind, entry["zone"], thing)[0], "Firewall Services Read", 100) if rule["id"] == thing["id"]), None)
    except CloudError as error:
        if error.status == 404:
            return None
        raise


def undo_note(cloud, entry):
    """What to tell the user before undoing: '' when nobody changed it since. Raises when undo makes no sense."""
    if entry["state"] == "undone":
        raise CloudError("This change is already undone.")
    current = now_there(cloud, entry)
    if essence(entry["kind"], current) == essence(entry["kind"], entry["before"]):
        raise CloudError("There is nothing to undo: everything is already as it was before this change.")
    if entry["after"] and current is None:
        raise CloudError("This cannot be undone, because it was deleted later. Undo that deletion first.")
    if essence(entry["kind"], current) != essence(entry["kind"], entry["after"]):
        return "It was changed again after this. Those later changes are lost too."
    return ""


def undo(cloud, entry):
    current = now_there(cloud, entry)
    if current is not None and entry["kind"] in ("rule", "setting"):
        current = {**(entry["after"] or entry["before"]), **current}
    return change(cloud, entry["zone"], entry["domain"], entry["kind"], current, entry["before"], f"Undone: {entry['text']}", undoes=entry)


def purge(cloud, zone, address=""):
    """Empties the cache, or removes one address from it. Nothing to undo: the files come back by themselves."""
    cloud.send("POST", f"/zones/{zone.id}/purge_cache", {"files": [address]} if address else {"purge_everything": True}, "Cache Purge")


def save_copy(cloud, zones):
    """Writes everything that can be read to files. Returns the folder and the problems."""
    folder = HOME / "copies" / dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    problems = []
    for zone in zones:
        names = ["dns", "settings", "dnssec", "firewall", "rules", "email"]
        parts = together(*[lambda load=load: load(cloud, zone) for load in
                           (load_records, load_settings, load_dnssec, load_firewall, load_rules, load_email)])
        problems += [f"{zone.name}, {name}: {part}" for name, part in zip(names, parts) if isinstance(part, CloudError)]
        for name, part in zip(names, parts):
            if name in ("firewall", "rules") and not isinstance(part, CloudError):
                problems += [f"{zone.name}, {name}: {problem}" for problem in part[1]]
        good = {name: part for name, part in zip(names, parts) if not isinstance(part, CloudError)}
        write_private(folder / f"{zone.name}.json", json.dumps(good, indent=1, ensure_ascii=False))
    return folder, problems


# ---------------------------------------------------------------- advice


def mail_hosts(records):
    return {record["content"].lower() for record in records if record["type"] == "MX"}


def used_for(record, records, zone_name):
    """A warning when a record does more than one website."""
    name, kind, text = record["name"], record["type"], txt_parts(record.get("content") or "")
    if kind == "MX" or name in mail_hosts(records):
        return "Mail to this domain needs this record."
    if kind == "TXT" and (text.startswith("v=spf1") or "_domainkey" in name or name.startswith("_dmarc")) or kind == "CNAME" and "_domainkey" in name:
        return "This record proves that your mail is real. Without it, mail can land in spam."
    if name.startswith("*."):
        return "This record is for all names that have no record of their own."
    if name == zone_name and kind in PROXIABLE:
        return "This is the main address of the domain."
    if kind == "NS" and name != zone_name:
        return "This gives a part of the domain to other name servers."
    return ""


def advise(zone, records=None, settings=None, dnssec=None, certificates=None):
    """[(level, short text, explanation, page)] Parts that could not be read are None and give no advice."""
    found = []

    def add(level, text, why, page):
        found.append((level, text, why, page))

    if zone.status != "active":
        add("bad", f"The domain is {zone.status}", f"Cloudflare does not manage it yet. At the company where you bought the domain, "
            f"the name servers must be: {', '.join(zone.servers) or 'see the Cloudflare website'}.", "Domains")
    if zone.paused:
        add("bad", "Cloudflare is paused", "Visitors go directly to your server, without protection.", "Domains")
    if settings:
        ssl = settings.get("ssl")
        if ssl in ("off", "flexible"):
            add("bad", "The way to your server is not encrypted", SETTINGS["ssl"][1], "Settings")
        elif ssl == "full":
            add("warn", "Your server's certificate is not checked", SETTINGS["ssl"][1], "Settings")
        if settings.get("min_tls_version") in ("1.0", "1.1"):
            add("warn", "Old, unsafe encryption is allowed", "Set the oldest allowed encryption to TLS 1.2. Every browser since 2014 can use it.", "Settings")
        if settings.get("always_use_https") == "off":
            add("warn", "Visitors can use http without encryption", "Switch on \"Always use HTTPS\", unless your server already redirects visitors.", "Settings")
        if settings.get("development_mode") == "on":
            add("info", "Development mode is on", "The cache is off. It switches back by itself after 3 hours.", "Settings")
        if settings.get("security_level") == "under_attack":
            add("warn", "\"I'm under attack\" is on", "Every visitor waits for a check, and apps may not work.", "Settings")
    if dnssec is not None and dnssec.get("status") in ("disabled", "error"):
        add("info", "DNSSEC is off", "DNSSEC stops others from faking the addresses of your domain. Switch it on in the Cloudflare website, "
            "because a code must also be entered where you bought the domain.", "Domains")
    if dnssec is not None and dnssec.get("status") == "pending":
        add("warn", "DNSSEC is not finished", "The code (DS record) is still missing at the company where you bought the domain.", "Domains")
    for names, _, end, status in certificates or []:
        if not end or status not in ("active", "expiring"):
            continue
        left = (dt.datetime.fromisoformat(end.replace("Z", "+00:00")) - dt.datetime.now(dt.timezone.utc)).days
        if left < 10:
            add("bad", f"The certificate for {names[0] if names else 'your websites'} ends {'today' if left < 1 else 'tomorrow' if left == 1 else f'in {left} days'}",
                "Cloudflare normally renews it by itself weeks before. Look at SSL/TLS, Edge Certificates in the Cloudflare website.", "Domains")
    if records is not None:
        advise_records(zone, records, add)
    order = {"bad": 0, "warn": 1, "info": 2}
    return sorted(found, key=lambda line: order[line[0]])


def advise_records(zone, records, add):
    mail = mail_hosts(records)
    texts = {}
    for record in records:
        if record["type"] == "TXT":
            texts.setdefault(record["name"], []).append(txt_parts(record["content"]))
    spf = [text for text in texts.get(zone.name, []) if text.lower().startswith("v=spf1")]
    dmarc = [text for text in texts.get(f"_dmarc.{zone.name}", []) if text.lower().startswith("v=dmarc1")]
    delegated = any(r["name"] == f"_dmarc.{zone.name}" and r["type"] in ("CNAME", "NS") for r in records)
    if len(spf) > 1:
        add("bad", "There are two SPF records", "Only one record may start with v=spf1. With two, mail programs ignore both. Join them into one.", "DNS")
    if not spf:
        add("warn", "Others can send mail in your name (no SPF)", "Add a TXT record for @ that lists who may send. If nobody sends mail "
            "from this domain, use: v=spf1 -all", "DNS")
    if not dmarc and not delegated:
        add("warn", "Others can send mail in your name (no DMARC)", "Add a TXT record for _dmarc. If nobody sends mail from this domain, "
            "use: v=DMARC1; p=reject;", "DNS")
    elif any(re.search(r"\bp\s*=\s*none", text, re.I) for text in dmarc):
        add("info", "DMARC only watches", "The record says p=none, so fake mail is still delivered. When your own mail passes, use p=quarantine.", "DNS")
    for record in records:
        kind, name, content = record["type"], record["name"], record.get("content") or ""
        if kind in ("A", "AAAA"):
            address = ipaddress.ip_address(content)
            if any(address in network for network in PRIVATE if network.version == address.version):
                add("info", f"{name} points to a private address", f"{content} only works inside your own network, and everybody can see it.", "DNS")
                continue
        if kind in PROXIABLE and name in mail and record.get("proxied"):
            add("bad", f"{name} cannot receive mail", "Mail does not work through Cloudflare. Switch the proxy off for this name.", "DNS")
        elif kind in PROXIABLE and not record.get("proxied") and record.get("proxiable", True) and name not in mail \
                and "_" not in name and "*" not in name:
            add("info", f"{name} does not go through Cloudflare", "Visitors connect directly and see the real address. That is right for SSH, "
                "games or VPN, but websites are better protected with the proxy on.", "DNS")
    for host in sorted(mail):
        if host.endswith("." + zone.name) and not any(r["name"] == host and r["type"] in PROXIABLE for r in records):
            add("bad", f"The mail server {host} has no address", "The MX record points to a name without an A record.", "DNS")


def load_advice(cloud, zones):
    """[(level, domain, short text, explanation, page)] and the problems."""
    loads = (load_records, load_settings, load_dnssec, load_certificates)
    jobs = [lambda zone=zone, load=load: load(cloud, zone) for zone in zones for load in loads]
    results, found, problems = [], [], []
    for start in range(0, len(jobs), len(loads)):  # One domain after the other, because settings alone need many requests.
        results.append(together(*jobs[start:start + len(loads)]))
    for zone, parts in zip(zones, results):
        problems += [str(part) for part in parts if isinstance(part, CloudError)]
        parts = [None if isinstance(part, CloudError) else part for part in parts]
        found += [(level, zone.name, text, why, page) for level, text, why, page in advise(zone, *parts)]
    order = {"bad": 0, "warn": 1, "info": 2}
    return sorted(found, key=lambda line: order[line[0]]), list(dict.fromkeys(problems))
