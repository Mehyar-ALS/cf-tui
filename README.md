# Cloudflare Manager: `cf-tui`

A terminal program to manage Cloudflare: domains, DNS, settings, firewall, redirects, email forwarding and traffic. It needs only Python 3.10 (nothing to install) and also fits a phone screen. Start it with `cf-tui` (a link in `~/.local/bin` to `cf-tui.py`).

| Page | What it does |
|---|---|
| 1 Domains | State, plan, certificates. `c` empties the cache, `s` saves a copy of everything, `t` enters a new token |
| 2 DNS | Add, edit and delete records, switch the proxy on or off with `x`. Long TXT texts, such as DKIM keys, are split correctly |
| 3 Settings | Encryption, protection and speed, with an explanation for each setting |
| 4 Firewall | Block, check or always allow a computer or network, or protect a part of a website. Country lock: allow only some countries or refuse some, for a domain or one website; `e` edits it, also when it was made in the Cloudflare website. A country can be allowed for a while; the end time is part of the rule, so Cloudflare ends it by itself |
| 5 Rules | Add redirects. Page rules, cache rules and others can be paused and deleted. Workers are only shown |
| 6 Email | Forwarding rules, for domains that use Cloudflare Email Routing |
| 7 Traffic | `v` changes between days, websites and blocked visitors. `b` blocks a visitor |
| 8 Advice | Checks all domains for unsafe or broken settings |
| 9 Changes | Everything changed with this program. `z` undoes one change |

`?` shows help, `/` searches, `o` opens another domain.

## Token

The program asks for a Cloudflare API token at the first start and shows a link that selects the permissions. It makes a token of the account (Manage account, Account API tokens), because only that kind can be filled in completely by a link; a token from your profile works too. According to Cloudflare, tokens of the account do not work for Page Rules. It saves the token in `.env` (not in Git, readable only by the owner). Permissions:

| Scope | Permission |
|---|---|
| Zone, Edit | DNS, Zone Settings, Firewall Services, Page Rules, Zone WAF, Single Redirect, Cache Rules, Transform Rules, Config Rules, Email Routing Rules |
| Zone, Read | Zone, Analytics, SSL and Certificates, Workers Routes |
| Zone, Purge | Cache Purge |
| Account, Read | Email Routing Addresses |

Missing permissions only affect their own page, which then names the permission. Use a separate token for this program, not one that another program uses.

## How it works

- `cf_admin.py` talks to the Cloudflare API, `cf-tui.py` is the screen.
- Every change is first written to `~/.local/state/cf-tui/changes.json` with the old and new state (last 500). Undo reads the present state first and says if something was changed again since. Emptying the cache is not in the list.
- Before a country lock is saved, the program asks Cloudflare from which country this computer visits, and warns when it would be refused too. Country names come from `/usr/share/zoneinfo/iso3166.tab`.
- `s` writes one JSON file per domain to `~/.local/state/cf-tui/copies/`. There is no automatic way to restore a whole copy.
- Numbers per website are estimates by Cloudflare. Visitors are counted per day and must not be added up.

Not included on purpose: pausing or deleting a domain, switching Email Routing on (it replaces the MX records), and switching DNSSEC (it also needs a step at the domain seller). Use the Cloudflare website for these.

## Tests

No internet and no token needed: `python3 -B -m unittest discover -s tests`. To try the program itself without touching Cloudflare, see the top of `tests/fake_cloudflare.py`.
