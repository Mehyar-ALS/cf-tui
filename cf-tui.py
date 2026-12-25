#!/usr/bin/env python3
"""Terminal program to manage Cloudflare: domains, DNS, settings, firewall, rules and traffic. Run it with: ./cf-tui.py

Needs only Python 3.10. The work is done in cf_admin.py.
"""
import curses
import datetime as dt
import getpass
import locale
import re
import sys
import textwrap

sys.dont_write_bytecode = True  # Keep the project folder clean.
import cf_admin as cf  # noqa: E402
from cf_admin import CloudError  # noqa: E402

TABS = ["Domains", "DNS", "Settings", "Firewall", "Rules", "Email", "Traffic", "Advice", "Changes"]
VIEWS = ["Days", "Websites", "Blocked visitors"]
RIGHT = {"Mails", "Records", "Requests", "Visitors", "Visits", "Cached", "Data", "Week", "No."}
HELP = """\
Move: arrow keys or j and k. Page Up, Page Down.
Change page: 1 to 9, Tab, or the left and right arrow keys.
Enter shows details. / searches the page, Esc ends the search. r reads the page again. o opens another domain. q quits.
Esc cancels any question. The other keys of a page are listed at the bottom.

Domains: the selected domain is the one that the other pages show. s saves a copy of everything to files.

DNS: where names point to. "Proxy" means that visitors go through Cloudflare, which protects the website and hides the address of your server. This works for websites only, not for mail or SSH.

Settings: encryption, protection and speed of one domain. Yellow settings are less safe than they could be.

Firewall: who may visit. Rules for one computer or network, for countries, or for a part of a website. A country lock can refuse some countries, or allow only some. e changes the countries, the website and what happens. It can also allow a country for a while, for example during a holiday; Cloudflare ends that by itself. The free plan allows 5 rules per domain. Rules for one computer or network do not count.

Rules: redirects and other rules that change a visit. Only redirects can be added here. All can be paused and deleted.

Email: forwarding by Cloudflare. It is for domains without a mail server of their own.

Traffic: v changes between days, websites and blocked visitors. Cloudflare estimates the numbers per website.

Advice: checks all domains for unsafe or broken settings.

Changes: everything that was changed with this program. z undoes one change. Changes made elsewhere are not listed."""


def human(size):
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1000:
            return f"{size:.0f} {unit}" if unit == "B" or size >= 100 else f"{size:.1f} {unit}"
        size /= 1000
    return f"{size:.1f} TB"


def many(count):
    return f"{count:,}" if count < 100_000 else f"{count / 1000:,.0f}k" if count < 10_000_000 else f"{count / 1_000_000:,.0f}M"


def local(stamp):
    return dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone()


class Cancel(Exception):
    """The user pressed Esc."""


class NewToken(Exception):
    """Leave the screen to ask for a token."""


class App:
    def __init__(self, screen, cloud, zones):
        self.screen, self.cloud, self.zones, self.zone = screen, cloud, zones, zones[0]
        self.tab, self.row, self.top = 0, [0] * len(TABS), [0] * len(TABS)
        self.view, self.search = 0, ""
        self.data = {}  # What was read: {(page, domain id): (items, problems)}
        self.addresses = {}  # Confirmed addresses to forward mail to: {domain id: [address]}
        self.notice = ("", "ok")
        curses.curs_set(0)
        curses.use_default_colors()
        self.colors = {"": 0}
        for index, (name, color) in enumerate({"ok": curses.COLOR_GREEN, "warn": curses.COLOR_YELLOW, "bad": curses.COLOR_RED,
                                               "accent": curses.COLOR_CYAN}.items(), 1):
            curses.init_pair(index, color, -1)
            self.colors[name] = curses.color_pair(index)
        self.colors["info"] = self.colors["accent"]

    # ------------------------------------------------------------ reading

    @property
    def page(self):
        return TABS[self.tab]

    def slot(self):
        if self.page in ("Domains", "Advice", "Changes"):
            return self.page, ""
        return self.page + (VIEWS[self.view] if self.page == "Traffic" else ""), self.zone.id

    def load(self):
        """Reads the page that is open, unless it was read before."""
        if self.page == "Domains":
            return
        if self.page == "Changes":  # A local file, so it is always read again.
            self.data[self.slot()] = (cf.Journal().read()[::-1], [])
            return
        if self.slot() in self.data:
            return
        self.busy("Checking all domains…" if self.page == "Advice" else "Asking Cloudflare…")
        cloud, zone, problems = self.cloud, self.zone, []
        try:
            if self.page == "DNS":
                items = cf.load_records(cloud, zone)
            elif self.page == "Settings":
                items = [(name, value) for name, value in cf.load_settings(cloud, zone).items()]
            elif self.page == "Firewall":
                items, problems = cf.load_firewall(cloud, zone)
            elif self.page == "Rules":
                items, problems = cf.load_rules(cloud, zone)
            elif self.page == "Email":
                state, items, self.addresses[zone.id] = cf.load_email(cloud, zone)
                if state == "off":
                    problems = ["Cloudflare forwards no mail for this domain. That is right when the domain has its own mail server or no mail."]
                elif state != "ready":
                    problems = ["These rules do nothing: forwarding is on, but the MX records send the mail to another server."]
            elif self.page == "Traffic":
                items = [cf.load_days, cf.load_sites, cf.load_events][self.view](cloud, zone)
            else:
                items, problems = cf.load_advice(cloud, self.zones)
        except CloudError as error:
            items, problems = [], [str(error)]
        self.data[self.slot()] = (items, problems)
        self.notice = ("", "ok")

    def forget(self):
        """The current page and the advice are read again when they are opened."""
        self.data.pop(self.slot(), None)
        self.data.pop(("Advice", ""), None)

    def items(self):
        items = self.zones if self.page == "Domains" else self.data.get(self.slot(), ([], []))[0]
        return [item for item in items if self.search in " ".join(map(str, self.cells(item, True)[0])).lower()] if self.search else items

    def problems(self):
        return self.data.get(self.slot(), ([], []))[1]

    # ------------------------------------------------------------ one line of a page

    def columns(self, wide):
        """Titles with widths. 0 = share the rest."""
        page = self.page
        if page == "Domains":
            return [("Domain", 0), ("State", 12), ("Plan", 12), ("Week", 9)] if wide else [("Domain", 0), ("Week", 8)]
        if page == "DNS":
            return [("Type", 6), ("Name", 0), ("Points to", 0), ("Proxy", 5)] if wide else [("Type", 5), ("Name", 0), ("Points to", 0)]
        if page == "Settings":
            return [("Setting", 32 if wide else 22), ("Now", 0)]
        if page in ("Firewall", "Rules"):
            return [("Kind", 16), ("When", 0), ("Do", 0)] if wide else [("When", 0), ("Do", 0)]
        if page == "Email":
            return [("Mail to", 0), ("Do", 0)]
        if page == "Traffic":
            return [[("Day", 11), ("Visitors", 9), ("Requests", 9), ("Cached", 7), ("Data", 9), ("", 0)] if wide else
                    [("Day", 7), ("Visitors", 9), ("Requests", 9), ("Data", 8)],
                    [("Website", 0), ("Requests", 9), ("Visits", 8), ("Data", 9)] if wide else [("Website", 0), ("Requests", 9)],
                    [("Time", 13), ("What", 14), ("Address", 0), ("Land", 4), ("Website", 0)] if wide else
                    [("Time", 6), ("Address", 0), ("Website", 0)]][self.view]
        if page == "Advice":
            return [("Domain", 22), ("What", 0)] if wide else [("What", 0)]
        return [("Time", 13), ("Domain", 20), ("Change", 0)] if wide else [("Time", 6), ("Change", 0)]

    def cells(self, item, wide):
        """The cells of one line and its color."""
        page = self.page
        if page == "Domains":
            state = "paused" if item.paused else item.status
            week = "-" if item.requests is None else many(item.requests)
            return ((item.name, state, item.plan, week) if wide else (item.name, week)), "" if state == "active" else "warn"
        if page == "DNS":
            content, on = cf.txt_parts(item.get("content") or "") if item["type"] == "TXT" else item.get("content") or "", item.get("proxied")
            name = item["name"] if wide else self.short(item["name"])
            if item["type"] == "MX":
                content = f"{item.get('priority', '')} {content}".strip()
            return ((item["type"], name, content, "on" if on else "") if wide else (item["type"], name, content)), "accent" if on else ""
        if page == "Settings":
            return (cf.SETTINGS[item[0]][0], self.setting_text(*item)), "warn" if self.weak(*item) else ""
        if page in ("Firewall", "Rules", "Email"):
            kind, when, does, on = cf.describe(item)
            when = when if on else f"PAUSED {when}"
            return ((kind, when, does) if wide and page != "Email" else (when, does)), "" if on else "warn"
        if page == "Traffic" and self.view == 0:
            day = dt.date.fromisoformat(item["date"])
            most = max(d["requests"] for d in self.data[self.slot()][0]) or 1
            cached = f"{100 * item['cached'] // max(1, item['requests'])} %"
            room = max(0, self.screen.getmaxyx()[1] - 54)
            bar = "█" * round(room * item["requests"] / most)
            return ((f"{day:%a %d %b}", many(item["visitors"]), many(item["requests"]), cached, human(item["bytes"]), bar) if wide else
                    (f"{day:%d %b}", many(item["visitors"]), many(item["requests"]), human(item["bytes"]))), ""
        if page == "Traffic" and self.view == 1:
            name, requests, visits, size = item
            return ((name, many(requests), many(visits), human(size)) if wide else (self.short(name), many(requests))), ""
        if page == "Traffic":
            when, does = local(item["datetime"]), cf.ACTIONS.get(item["action"], item["action"].replace("_", " "))
            site = item.get("clientRequestHTTPHost") or ""
            return ((f"{when:%d %b %H:%M}", does, item["clientIP"], item.get("clientCountryName") or "",
                     site + (item.get("clientRequestPath") or "")) if wide else
                    (f"{when:%d %b}" if when.date() != dt.date.today() else f"{when:%H:%M}", item["clientIP"], self.short(site))), \
                "bad" if item["action"] == "block" else "warn"
        if page == "Advice":
            level, domain, text, _, _ = item
            return ((domain, text) if wide else (f"{text}, {domain}",)), level
        when, state = dt.datetime.fromisoformat(item["when"]), {"undone": "UNDONE ", "started": "UNSURE "}.get(item["state"], "")
        return ((f"{when:%d %b %H:%M}", item["domain"], state + item["text"]) if wide else (f"{when:%d %b}", state + item["text"])), \
            "warn" if state else ""

    def short(self, name):
        """Without the domain, so that names fit on a phone."""
        return "@" if name == self.zone.name else name.removesuffix("." + self.zone.name)

    def setting_text(self, name, value):
        choices = cf.SETTINGS[name][2]
        if value in choices or not isinstance(value, int):
            return choices.get(value, str(value))
        size, unit = next((size, unit) for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute"), (1, "second")) if value % size == 0)
        return f"{value // size} {unit}{'' if value == size else 's'}"

    def weak(self, name, value):
        return value in {"ssl": ("off", "flexible", "full"), "min_tls_version": ("1.0", "1.1"), "always_use_https": ("off",),
                         "tls_1_3": ("off",), "security_level": ("essentially_off", "under_attack"), "development_mode": ("on",),
                         "0rtt": ("on",)}.get(name, ())

    # ------------------------------------------------------------ drawing

    def put(self, y, x, text, style=0, width=None):
        height, columns = self.screen.getmaxyx()
        room = columns - x if width is None else min(width, columns - x)
        if 0 <= y < height and room > 0:
            text = "".join(c if c.isprintable() else "?" for c in str(text))
            if len(text) > room:
                text = text[:room - 1] + "…"
            try:
                self.screen.addstr(y, x, text, style)
            except curses.error:
                pass  # Writing the last cell of the screen always reports an error.

    def draw(self):
        self.screen.erase()
        height, width = self.screen.getmaxyx()
        if height < 10 or width < 30:
            self.put(0, 0, "Make the window larger.")
            self.screen.refresh()
            return
        x, full, wide = 1, width >= sum(len(name) + 4 for name in TABS), width >= 76
        for index, name in enumerate(TABS):
            label = f"{index + 1} {name}" if full or index == self.tab else str(index + 1)
            self.put(0, x, label, self.colors["accent"] | curses.A_BOLD if index == self.tab else curses.A_DIM)
            x += len(label) + 2
        footer = [""]
        for item in [f"{key} {label}" for key, (label, _) in self.actions().items()] + ["/ search", "? help", "q quit"]:
            if footer[-1] and len(footer[-1]) + len(item) + 4 > width:
                footer.append("")
            footer[-1] += ("  " if footer[-1] else "") + item
        where = {"Domains": "All domains", "Advice": "All domains", "Changes": "Made with this program"}.get(self.page, self.zone.name)
        where += f", {VIEWS[self.view].lower()}" if self.page == "Traffic" else ""
        self.put(1, 1, where + (f'   Search: "{self.search}", Esc shows all' if self.search else ""), curses.A_BOLD)
        columns, items = self.columns(wide), self.items()
        fixed = sum(size + 1 for _, size in columns if size)
        flexible = sum(1 for _, size in columns if not size)
        share = max(6, (width - 2 - fixed) // max(1, flexible) - 1)
        widths = [size or share for _, size in columns]
        x = 1
        for (title, _), size in zip(columns, widths):
            self.put(3, x, title.rjust(size) if title in RIGHT else title, curses.A_DIM, size)
            x += size + 1
        # Problems stand below the list. A long one never hides the whole list.
        notes = [line for problem in self.problems() for line in textwrap.wrap(problem, width - 2)][:max(1, (height - 8) // (2 if items else 1))]
        space = max(1, height - 6 - len(footer) - (len(notes) + 1 if notes and items else 0))
        selected = self.row[self.tab] = max(0, min(self.row[self.tab], len(items) - 1))
        top = self.top[self.tab] = max(0, min(max(self.top[self.tab], selected - space + 1), selected))
        for line, index in enumerate(range(top, min(top + space, len(items)))):
            cells, color = self.cells(items[index], wide)
            style = curses.A_REVERSE if index == selected else 0
            if style:
                self.put(4 + line, 0, " " * width, style)
            x = 1
            for spot, (cell, size) in enumerate(zip(cells, widths)):
                cell = str(cell).rjust(size) if columns[spot][0] in RIGHT else cell
                colored = spot == {"Settings": 1, "Advice": len(columns) - 1, "Changes": len(columns) - 1}.get(self.page, 0)
                self.put(4 + line, x, cell, style | (self.colors[color] if colored else 0), size)
                x += size + 1
        if not items:
            if not notes:
                self.put(5, 1, "Nothing found." if self.search else {"Advice": "Everything looks good."}.get(self.page, "Nothing here yet."),
                         curses.A_DIM)
        for line, text in enumerate(notes):
            self.put((5 + min(space, len(items)) if items else 5) + line, 1, text, self.colors["warn"])
        text, level = self.notice
        if not text and len(items) > space:
            text, level = f"{selected + 1} of {len(items)}", ""
        self.put(height - 1 - len(footer), 1, text, self.colors[level] if level else curses.A_DIM)
        for line, keys in enumerate(footer):
            self.put(height - len(footer) + line, 1, keys, curses.A_DIM)
        self.screen.refresh()

    def box(self, title, height, width):
        """A cleared, framed area in the middle. Returns its top left corner."""
        rows, columns = self.screen.getmaxyx()
        height, width = min(height, rows), min(width, columns)
        y, x = (rows - height) // 2, (columns - width) // 2
        edge = self.colors["accent"]
        for line in range(height):
            self.put(y + line, x, " " * width)
            self.put(y + line, x, "│", edge)
            self.put(y + line, x + width - 1, "│", edge)
        self.put(y, x, "╭" + "─" * (width - 2) + "╮", edge)
        self.put(y + height - 1, x, "╰" + "─" * (width - 2) + "╯", edge)
        self.put(y, x + 2, f" {title} ", edge | curses.A_BOLD, width - 4)
        return y, x, height, width

    # ------------------------------------------------------------ questions

    def key(self):
        while True:
            try:
                key = self.screen.get_wch()
            except curses.error:
                continue
            if key == "\x03":
                raise KeyboardInterrupt
            return key

    def dialog_width(self):
        return min(76, self.screen.getmaxyx()[1])

    def wrap(self, text, width):
        return [line for part in text.split("\n") for line in (textwrap.wrap(part, width) or [""])]

    def show(self, title, text):
        top = 0
        while True:
            self.draw()
            lines = self.wrap(text, self.dialog_width() - 4)
            y, x, height, width = self.box(title, len(lines) + 4, self.dialog_width())
            space = height - 4
            top = max(0, min(top, len(lines) - space))
            for line, content in enumerate(lines[top:top + space]):
                self.put(y + 1 + line, x + 2, content)
            self.put(y + height - 2, x + 2, "Esc close" + ("  Up and Down to read on" if len(lines) > space else ""),
                     curses.A_DIM, width - 4)
            self.screen.refresh()
            key = self.key()
            if key in (curses.KEY_DOWN, "j", " ", curses.KEY_NPAGE):
                top += 1 if key in (curses.KEY_DOWN, "j") else space
            elif key in (curses.KEY_UP, "k", curses.KEY_PPAGE):
                top -= 1 if key in (curses.KEY_UP, "k") else space
            elif key != curses.KEY_RESIZE:
                return

    def choose(self, title, options, selected=0, text=""):
        """Returns the index of the chosen option."""
        while True:
            self.draw()
            lines = self.wrap(text, self.dialog_width() - 4) if text else []
            y, x, height, width = self.box(title, len(lines) + len(options) + 4, self.dialog_width())
            if len(lines) > height - 5:  # Always leave room for at least one option.
                lines = lines[:max(0, height - 6)] + ["(make the window larger to read all)"]
            for line, content in enumerate(lines):
                self.put(y + 1 + line, x + 2, content)
            space = max(1, height - 4 - len(lines))
            top = max(0, selected - space + 1)
            for line, option in enumerate(options[top:top + space]):
                chosen = top + line == selected
                self.put(y + 1 + len(lines) + line, x + 2, f" {option} ".ljust(width - 4), curses.A_REVERSE if chosen else 0, width - 4)
            self.put(y + height - 2, x + 2, "Enter choose  Esc cancel", curses.A_DIM, width - 4)
            self.screen.refresh()
            key = self.key()
            if key in (curses.KEY_DOWN, "j", "\t"):
                selected = (selected + 1) % len(options)
            elif key in (curses.KEY_UP, "k", curses.KEY_BTAB):
                selected = (selected - 1) % len(options)
            elif key in ("\n", "\r", curses.KEY_ENTER):
                return selected
            elif key in ("\x1b", "q"):
                raise Cancel

    def confirm(self, title, text, yes):
        """Starts on No, so pressing Enter twice does no harm."""
        if self.choose(title, ["No, go back", yes], text=text) == 0:
            raise Cancel

    def ask(self, title, label, check, value=""):
        """One line of text. `check` returns the cleaned value or raises CloudError."""
        problem, value = "", str(value)
        while True:
            self.draw()
            hint = self.wrap(problem or label, self.dialog_width() - 4)
            y, x, height, width = self.box(title, len(hint) + 5, self.dialog_width())
            for line, content in enumerate(hint):
                self.put(y + 1 + line, x + 2, content, self.colors["bad" if problem else ""])
            self.put(y + 1 + len(hint), x + 2, "> " + value[-(width - 7):] + "_", curses.A_BOLD, width - 4)
            self.put(y + height - 2, x + 2, "Enter next  Esc cancel  Ctrl+U clear", curses.A_DIM, width - 4)
            self.screen.refresh()
            key = self.key()
            if key == "\x1b":
                raise Cancel
            if key in ("\n", "\r", curses.KEY_ENTER):
                try:
                    return check(value)
                except CloudError as error:
                    problem = str(error)
                continue
            if key in (curses.KEY_BACKSPACE, "\x7f", "\b"):
                value = value[:-1]
            elif key == "\x15":
                value = ""
            elif isinstance(key, str) and key.isprintable():
                value += key
            problem = ""

    # ------------------------------------------------------------ doing things

    def busy(self, text):
        self.notice = (text, "accent")
        self.draw()

    def change(self, kind, before, after, text):
        self.busy("Saving…")
        try:
            cf.change(self.cloud, self.zone.id, self.zone.name, kind, before, after, text)
        finally:
            self.forget()  # Also after an error: a lost answer can still mean that it was changed.
        self.load()
        self.notice = (f"{text}. Undo it on the Changes page.", "ok")

    def actions(self):
        return {
            "Domains": {"o": ("open", self.open_zone), "c": ("empty cache", self.purge), "s": ("save a copy", self.save_copy),
                        "t": ("new token", self.new_token)},
            "DNS": {"a": ("add", self.add_record), "e": ("edit", self.edit_record), "x": ("proxy on or off", self.toggle_proxy),
                    "d": ("delete", self.delete_record), "o": ("other domain", self.open_zone)},
            "Settings": {"e": ("change", self.edit_setting), "o": ("other domain", self.open_zone)},
            "Firewall": {"a": ("add", self.add_firewall), "e": ("edit countries", self.edit_countries), "p": ("pause", self.pause), "d": ("delete", self.delete),
                         "o": ("other domain", self.open_zone)},
            "Rules": {"a": ("add redirect", self.add_redirect), "p": ("pause", self.pause), "d": ("delete", self.delete),
                      "o": ("other domain", self.open_zone)},
            "Email": {"a": ("add", self.add_email), "e": ("edit", self.edit_email), "p": ("pause", self.pause), "d": ("delete", self.delete),
                      "o": ("other domain", self.open_zone)},
            "Traffic": {"v": ("change view", self.next_view), **({"b": ("block visitor", self.block_visitor)} if self.view == 2 else {}),
                        "o": ("other domain", self.open_zone)},
            "Advice": {"g": ("go to the page", self.go_to)},
            "Changes": {"z": ("undo", self.undo)},
        }[self.page]

    def pick(self):
        items = self.items()
        if not items:
            raise CloudError("There is nothing to select on this page.")
        return items[min(self.row[self.tab], len(items) - 1)]

    # Domains

    def open_zone(self):
        if self.page == "Domains":
            self.zone = self.pick()
            self.go("DNS")
            return
        self.zone = self.zones[self.choose("Domain", [zone.name for zone in self.zones], self.zones.index(self.zone))]
        self.row[self.tab], self.row[0], self.search = 0, self.zones.index(self.zone), ""

    def go(self, page):
        self.tab, self.search = TABS.index(page), ""
        self.row[self.tab] = 0

    def purge(self):
        zone = self.pick()
        if self.choose("Empty the cache", ["One address", f"Everything of {zone.name}"],
                       text="Use this when visitors still see an old version. Cloudflare then gets the files from your server again.") == 1:
            self.confirm("Empty the cache", f"All websites of {zone.name} are a little slower until the cache is full again.", "Empty it")
            address = ""
        else:
            address = self.ask("One address", "The full address of the file or page:", cf.web_address, f"https://{zone.name}/")
        self.busy("Emptying the cache…")
        cf.purge(self.cloud, zone, address)
        self.notice = (f"The cache is empty for {address or zone.name}.", "ok")

    def save_copy(self):
        self.busy("Reading all domains, this takes a moment…")
        folder, problems = cf.save_copy(self.cloud, self.zones)
        self.notice = ("", "ok")
        self.show("Copy saved", f"One file per domain with all DNS records, settings and rules:\n{folder}"
                  + ("\n\nThese parts are missing:\n" + "\n".join(f"- {problem}" for problem in problems) if problems else ""))

    def new_token(self):
        raise NewToken

    # DNS

    def records(self):
        return self.data.get(("DNS", self.zone.id), ([], []))[0]

    def warning(self, record):
        note = cf.used_for(record, self.records(), self.zone.name)
        return f"\n\nImportant: {note}" if note else ""

    def ask_record(self, old=None):
        old = old or {}
        kind = old.get("type") or cf.RECORD_TYPES[self.choose("New record", [
            "A      a name points to an IPv4 address", "AAAA   a name points to an IPv6 address", "CNAME  a name points to another name",
            "MX     mail server of the domain", "TXT    text, for example for SPF or DKIM", "NS     name server for a part of the domain"])]
        name = self.ask(f"{kind} record", f"Name. Write only the part before {self.zone.name}, or @ for the domain itself:",
                        lambda text: cf.record_name(text, self.zone.name), self.short(old["name"]) if old else "")
        label = {"A": "IPv4 address:", "AAAA": "IPv6 address:", "TXT": "Text. Quotes and splitting of long texts are done for you:"}.get(kind, "Full name it points to:")
        before = cf.txt_parts(old.get("content", "")) if kind == "TXT" else old.get("content", "")
        record = {**old, "type": kind, "name": name, "content": self.ask(f"{kind} record", label, lambda text: cf.record_content(kind, text), before)}
        if kind == "MX":
            record["priority"] = self.ask("MX record", "Priority. The server with the lowest number is used first:", cf.number(0, 65535), old.get("priority", 10))
        if kind in cf.PROXIABLE:
            mail = name in cf.mail_hosts(self.records())
            options = ["Yes, it is a website", "No, visitors connect directly"]
            record["proxied"] = self.choose("Through Cloudflare?", options, 1 if mail or old and not old.get("proxied") else 0,
                                            "This name receives mail, so choose No." if mail else
                                            "Only websites work through Cloudflare. Mail, SSH, VPN and games need No.") == 0
        record["ttl"] = 1 if record.get("proxied") else old.get("ttl", 1)
        return record

    def add_record(self):
        record = self.ask_record()
        same = [r for r in self.records() if r["name"] == record["name"] and r["type"] == record["type"]]
        if same and record["type"] in cf.PROXIABLE:
            self.confirm("The name exists", f"{record['name']} already points to {', '.join(r['content'] for r in same)}. With a second record, "
                         "visitors are sent to one or the other. To change it, go back and press e.", "Add a second one")
        self.change("dns", None, record, f"{record['type']} record {record['name']} added")

    def edit_record(self):
        old = self.pick()
        if old["type"] not in cf.RECORD_TYPES:
            raise CloudError(f"{old['type']} records can be shown and deleted here, but only edited in the Cloudflare website.")
        new = self.ask_record(old)
        if cf.essence("dns", new) == cf.essence("dns", old):
            self.notice = ("Nothing was changed.", "ok")
            return
        lines = [f"{label}: {old.get(key)}  →  {new.get(key)}" for key, label in
                 (("name", "Name"), ("content", "Points to"), ("priority", "Priority"), ("proxied", "Proxy")) if old.get(key) != new.get(key)]
        self.confirm("Change record", "\n".join(lines).replace("True", "on").replace("False", "off") + self.warning(old), "Change it")
        self.change("dns", old, new, f"{new['type']} record {new['name']} changed")

    def toggle_proxy(self):
        old = self.pick()
        if old["type"] not in cf.PROXIABLE or not old.get("proxiable", True):
            raise CloudError("Only A, AAAA and CNAME records with a public address can go through Cloudflare.")
        on = not old.get("proxied")
        if on and old["name"] in cf.mail_hosts(self.records()):
            raise CloudError(f"{old['name']} receives your mail. Mail does not work through Cloudflare, so the proxy must stay off.")
        text = ("Visitors then go through Cloudflare. Websites work, but SSH, mail, VPN and games on this name stop working." if on else
                "Visitors then connect directly and see the real address of your server. If your server accepts only visitors from "
                "Cloudflare, the website stops working.")
        self.confirm(f"Proxy {'on' if on else 'off'}", f"{old['name']}\n\n{text}", f"Switch it {'on' if on else 'off'}")
        self.change("dns", old, {**old, "proxied": on, "ttl": 1}, f"Proxy of {old['name']} switched {'on' if on else 'off'}")

    def delete_record(self):
        old = self.pick()
        content = cf.txt_parts(old.get("content") or "")
        self.confirm("Delete record", f"{old['type']}  {old['name']}\n{content[:200]}{self.warning(old)}", "Delete it")
        self.change("dns", old, None, f"{old['type']} record {old['name']} deleted")

    # Settings

    def edit_setting(self):
        name, value = self.pick()
        title, text, choices = cf.SETTINGS[name]
        values = list(choices) + ([value] if value not in choices else [])
        new = values[self.choose(title, [self.setting_text(name, v) + ("  (now)" if v == value else "") for v in values], values.index(value), text)]
        if new == value:
            self.notice = ("Nothing was changed.", "ok")
            return
        risks = {("ssl", "off"), ("ssl", "flexible"), ("ssl", "strict"), ("security_level", "under_attack"), ("tls_client_auth", "on"),
                 ("hotlink_protection", "on"), ("rocket_loader", "on"), ("websockets", "off"), ("min_tls_version", "1.3")}
        if (name, new) in risks:
            self.confirm("Please check", f"{title}: {self.setting_text(name, new)}\n\n{text}\n\nOpen your websites after this change.", "Change it")
        self.change("setting", {"id": name, "value": value}, {"id": name, "value": new}, f"{title}: {self.setting_text(name, new)}")

    # Firewall, Rules, Email

    def add_firewall(self):
        what = self.choose("New rule", ["Block a computer or network", "Always allow a computer or network", "Check a computer or network",
                                        "Country lock", "Block a part of a website", "Check visitors of a part of a website"])
        if what < 3:
            action = ["block", "whitelist", "managed_challenge"][what]
            target = self.ask(cf.ACTIONS[action], "Address, network or AS number, for example 203.0.113.7 or 203.0.113.0/24:", cf.visitor)
            own = {r["content"] for r in self.records() if r["type"] in ("A", "AAAA")}
            if action != "whitelist" and target["value"] in own:
                self.confirm("Your own server", f"{target['value']} is the address of your server.", f"{cf.ACTIONS[action]} it anyway")
            note = self.ask(cf.ACTIONS[action], "A note for yourself, or leave it empty:", str.strip)
            self.change("access", None, {"mode": action, "configuration": target, "notes": note}, f"{cf.ACTIONS[action]}: {target['value']}")
            return
        # Cloudflare does not say whether paused rules count, so with those it decides itself.
        used = sum(item.get("phase") == "http_request_firewall_custom" and item.get("enabled", True) for item in self.data[self.slot()][0])
        if self.zone.plan == "Free" and used >= 5:
            raise CloudError(f"{self.zone.name} already has {used} of these rules, and the free plan allows 5. "
                             "Change a country rule with e, or delete a rule that you do not need.")
        if what == 3:
            self.save_countries()
            return
        action = "block" if what == 4 else "managed_challenge"
        host = self.ask_host(cf.ACTIONS[action])
        path = self.ask(cf.ACTIONS[action], "Part of the website that starts with:", cf.url_path, "/")
        rule = cf.path_rule(host, path, action)
        text = "This is for you too. Apps cannot pass a check, only browsers can." if action != "block" else "This is for you too."
        self.confirm("New rule", f"{rule['description']}\n\n{text}", "Add the rule")
        self.change("rule", None, {**rule, "phase": "http_request_firewall_custom"}, f"Firewall rule added: {rule['description']}")

    def ask_host(self, title, value=""):
        return self.ask(title, "Website, for example photos. Leave it empty for all websites of the domain:",
                        lambda text: cf.record_name(text, self.zone.name) if text.strip() else "", self.short(value) if value else "")

    def edit_countries(self):
        item = self.pick()
        if not cf.read_country_rule(item):
            raise CloudError("Only rules about countries can be edited here. Pause or delete the others, or edit them in the Cloudflare website.")
        self.save_countries(item)

    def save_countries(self, old=None):
        """Asks for a new country lock, or changes an old one. Starts with an overview, so that one part can be changed alone."""
        title = "Country lock"
        if old:
            lock, action = cf.read_country_rule(old).tidy(), old["action"]
        else:
            lock, action = cf.Lock([], self.choose(title, ["Allow only some countries", "Refuse some countries"]) == 0), "block"
            lock.codes, lock.host = self.ask_countries(lock), self.ask_host(title)
        selected = -1  # Starts on Save.
        while True:
            lines = [("kind", f"Kind: {'allow only these countries' if lock.only else 'refuse these countries'}"),
                     ("codes", f"Countries ({len(lock.codes)}): {' '.join(lock.codes)}")]
            lines += [(code, f"For a while: {cf.name_countries([code])} until {cf.until(end)}") for code, end in lock.guests.items()]
            lines += [("guest", "Allow a country for a while"), ("host", f"Website: {lock.host or 'all of ' + self.zone.name}"),
                      ("action", f"What happens to {'everybody else' if lock.only else 'visitors from there'}: {cf.ACTIONS[action].lower()}"),
                      ("save", "Save")]
            selected = self.choose(title, [text for _, text in lines], selected % len(lines))
            what = lines[selected][0]
            if what == "save":
                break
            try:
                if what == "kind":
                    lock.only = self.choose(title, ["Allow only these countries", "Refuse these countries"], 0 if lock.only else 1) == 0
                elif what == "codes":
                    lock.codes = self.ask_countries(lock)
                elif what == "guest":
                    lock.guests.update(self.ask_guests(lock))
                    selected = -1
                elif what == "host":
                    lock.host = self.ask_host(title, lock.host)
                elif what == "action":
                    action = ["block", "managed_challenge"][self.choose(title, ["Block them", "Let them pass a check first. Browsers can do that, apps cannot"],
                                                                        0 if action == "block" else 1)]
                else:
                    if self.choose(cf.name_countries([what]), ["Change the end", "End it now"]) == 1:
                        del lock.guests[what]
                    else:
                        lock.guests[what] = self.ask_end()
                    selected = -1
            except Cancel:
                pass  # Back to the overview.
            lock = lock.tidy()
        rule = cf.country_rule(lock, action)
        text = f"Country lock added: {rule['description']}"
        if old:
            before = cf.read_country_rule(old)
            same = (set(before.codes), before.only, before.host, old["action"]) == (set(lock.codes), lock.only, lock.host, action)
            if same and before.tidy().guests == lock.guests:
                self.notice = ("Nothing was changed.", "ok")
                return
            automatic = cf.country_rule(before, old["action"])["description"]
            rule = {**old, **rule, "enabled": old.get("enabled", True)}
            if old.get("description") != automatic:  # Keep a name that somebody wrote.
                rule["description"] = old.get("description", "")
            text = f"Country lock changed: {rule['description'].strip() or cf.describe(rule)[2]}"
            if same:
                new = [f"{cf.name_countries([code])} may visit until {cf.until(end)}" for code, end in lock.guests.items() if before.guests.get(code) != end]
                gone = [f"{cf.name_countries([code])} may not visit any more" for code in before.tidy().guests if code not in lock.guests]
                text = ", ".join(new + gone)
        self.busy("Checking from where this computer visits…")
        here = cf.my_country()
        self.notice = ("", "ok")
        parts = [f"{lock.host or 'All websites of ' + self.zone.name}\n{'Allowed' if lock.only else 'Refused'}: {cf.name_countries(lock.codes)}"
                 + "".join(f"\nAllowed until {cf.until(end)}: {cf.name_countries([code])}" for code, end in lock.guests.items())
                 + f"\n{'Everybody else' if lock.only else 'They'}: {cf.ACTIONS[action].lower()}"]
        if here and lock.refuses(here):
            parts.append(f"Important: this computer visits from {cf.name_countries([here])} ({here}), so it is refused too. If it is your server, "
                         "programs on it can no longer open these websites by their public name.")
        if old and not old.get("enabled", True):
            parts.append("This rule is paused, so it does nothing until you press p.")
        if lock.guests:
            parts.append("Cloudflare ends it by itself, also when your server is off.")
        elif lock.only:
            parts.append("Also think of the country where you are, your family and your next holiday.")
        self.confirm(title, "\n\n".join(parts), "Save it")
        self.change("rule", old, rule if old else {**rule, "phase": "http_request_firewall_custom"}, text)

    def ask_countries(self, lock):
        return self.ask("Country lock", "Countries that may visit:" if lock.only else "Countries that may not visit:", cf.countries, " ".join(lock.codes))

    def ask_guests(self, lock):
        """{code: end} for countries that the lock refuses now."""
        def refused(text):
            codes, always = cf.countries(text), cf.Lock(lock.codes, lock.only)
            free = [code for code in codes if not always.refuses(code)]
            if free:
                raise CloudError(f"{cf.name_countries(free)} may already visit.")
            return codes
        codes = self.ask("Allow for a while", "Countries, for example NO or Norway:", refused)
        end = self.ask_end()
        return {code: end for code in codes}

    def ask_end(self):
        days = [1, 7, 14, 30]
        now = dt.datetime.now().replace(second=0, microsecond=0)
        ends = [int((now + dt.timedelta(days=count)).timestamp()) for count in days]
        choice = self.choose("How long?", [f"{name}, until {cf.until(end)}" for name, end in zip(("1 day", "1 week", "2 weeks", "30 days"), ends)]
                             + ["Until a date that I choose"], 1)
        if choice < len(days):
            return ends[choice]
        return self.ask("Last day", "For example 2027-01-05, or with a time: 2027-01-05 18:00", cf.end_time)

    def add_redirect(self):
        source = self.ask("Redirect", "From this address. Write a name for a whole website, or a name with a path for one page:",
                          lambda text: self.split_source(text), self.zone.name)
        host, path = source
        target = self.ask("Redirect", "To this address:", cf.web_address, "https://")
        keep = not path and self.choose("Path", [f"Keep it: {host}/a goes to {target.rstrip('/')}/a", "Everything goes to the same page"]) == 0
        status = [302, 301][self.choose("How long?", ["For now (302)", "Forever (301), browsers remember it"])]
        records = self.records() or cf.load_records(self.cloud, self.zone)
        names = {r["name"] for r in records if r.get("proxied")}
        note = "" if host in names or f"*.{host.split('.', 1)[1]}" in names else \
            f"\n\nImportant: {host} does not go through Cloudflare, so the redirect does not work yet. It needs a DNS record with the proxy on."
        if re.match(rf"https?://{re.escape(host)}(/|$)", target) and not path:
            raise CloudError("This redirect would send visitors in a circle.")
        rule = cf.redirect_rule(host, path, target, keep, status)
        self.confirm("Redirect", f"{host}{path or '/…'}\ngoes to {target}{note}", "Add the redirect")
        self.change("rule", None, {**rule, "phase": "http_request_dynamic_redirect"}, f"Redirect added: {rule['description']}")

    def split_source(self, text):
        text = re.sub(r"^https?://", "", text.strip())
        host, slash, path = text.partition("/")
        return cf.record_name(host, self.zone.name), cf.url_path("/" + path) if slash and path else ""

    def pause(self):
        item = self.pick()
        if item["kind"] in ("access", "worker"):
            raise CloudError("Rules of this kind cannot be paused, only deleted." if item["kind"] == "access" else
                             "Workers are only shown here. Change them in the Cloudflare website.")
        _, when, does, on = cf.describe(item)
        new = {**item, "status": "disabled" if on else "active"} if item["kind"] == "pagerule" else {**item, "enabled": not on}
        self.confirm("Pause" if on else "Switch on", f"{when}\n{does}", "Pause it" if on else "Switch it on")
        self.change(item["kind"], item, new, f"{'Paused' if on else 'Switched on'}: {when}")

    def delete(self):
        item = self.pick()
        if item["kind"] == "worker":
            raise CloudError("Workers are only shown here. Change them in the Cloudflare website.")
        if item["kind"] == "catch_all":
            raise CloudError("The rule for all other addresses always exists. Press p to pause it.")
        _, when, does, _ = cf.describe(item)
        self.confirm("Delete", f"{when}\n{does}", "Delete it")
        self.change(item["kind"], item, None, f"Deleted: {when}")

    def ask_email_action(self, old=None):
        """Where the mail goes. Cloudflare only forwards to addresses that were confirmed before."""
        now = next((a["value"][0] for a in (old or {}).get("actions") or [] if a.get("value")), "")
        known = self.addresses.get(self.zone.id, [])
        options = [f"Forward to {address}" for address in known] + ["Delete the mail"]
        if not known:
            raise CloudError("There is no confirmed address to forward to, or the token may not read them. Add one in the Cloudflare "
                             "website under Email Routing, Destination addresses.")
        choice = self.choose("Do", options, known.index(now) if now in known else 0)
        return [{"type": "forward", "value": [known[choice]]}] if choice < len(known) else [{"type": "drop"}]

    def add_email(self):
        if self.problems():
            raise CloudError(" ".join(self.problems()) + " To use Cloudflare for mail, change it in the Cloudflare website. It then replaces the mail server.")
        address = self.ask("New rule", f"Mail to this address. You can leave out @{self.zone.name}:",
                           lambda text: self.own_address(text))
        rule = {"name": f"Mail to {address}", "enabled": True, "matchers": [{"type": "literal", "field": "to", "value": address}],
                "actions": self.ask_email_action()}
        self.change("email", None, rule, f"Email rule added: {address}")

    def own_address(self, text):
        text = cf.plain(text).lower()
        text = text if "@" in text else f"{text}@{self.zone.name}"
        if not re.fullmatch(r"[a-z0-9._+-]+@" + re.escape(self.zone.name), text):
            raise CloudError(f"Write an address that ends with @{self.zone.name}.")
        return text

    def edit_email(self):
        old = self.pick()
        new = {**old, "actions": self.ask_email_action(old)}
        if new["actions"] == old["actions"]:
            self.notice = ("Nothing was changed.", "ok")
            return
        self.change(old["kind"], old, new, f"Email rule changed: {cf.describe(new)[1]}")

    # Traffic, Advice, Changes

    def next_view(self):
        self.view = (self.view + 1) % len(VIEWS)
        self.row[self.tab], self.search = 0, ""

    def block_visitor(self):
        event = self.pick()
        target = cf.visitor(event["clientIP"])
        self.confirm("Block a visitor", f"{target['value']} may not open any website of {self.zone.name} any more.", "Block it")
        self.change("access", None, {"mode": "block", "configuration": target, "notes": "From the list of blocked visitors"}, f"Block: {target['value']}")
        self.data.pop(("Firewall", self.zone.id), None)

    def go_to(self):
        _, domain, _, _, page = self.pick()
        self.zone = next(zone for zone in self.zones if zone.name == domain)
        self.go(page)
        self.row[0] = self.zones.index(self.zone)

    def undo(self):
        entry = self.pick()
        self.busy("Looking at how it is now…")
        note = cf.undo_note(self.cloud, entry)
        self.notice = ("", "ok")
        does = ("This is deleted again." if not entry["before"] else "This comes back." if not entry["after"] else "The old state comes back.")
        self.confirm("Undo", f"{entry['domain']}\n{entry['text']}\n\n{does}{' ' + note if note else ''}", "Undo it")
        self.busy("Saving…")
        try:
            cf.undo(self.cloud, entry)
        finally:
            self.data = {}
        self.notice = ("Undone.", "ok")

    # Details

    def details(self):
        item, page = self.pick(), self.page
        if page == "Domains":
            self.busy("Asking Cloudflare…")
            certificates, dnssec = cf.together(lambda: cf.load_certificates(self.cloud, item), lambda: cf.load_dnssec(self.cloud, item))
            self.notice = ("", "ok")
            lines = [f"State: {'paused' if item.paused else item.status}", f"Plan: {item.plan}",
                     f"DNSSEC: {dnssec if isinstance(dnssec, CloudError) else dnssec.get('status', 'unknown')}",
                     f"Name servers: {', '.join(item.servers)}", "", "Certificates that visitors see:"]
            if isinstance(certificates, CloudError):
                lines.append(f"  {certificates}")
            else:
                lines += [f"  {', '.join(names)}: {f'until {local(end):%d %B %Y}' if end else status} ({issuer.replace('_', ' ')})"
                          for names, issuer, end, status in certificates] or ["  none"]
            self.show(item.name, "\n".join(lines))
        elif page == "DNS":
            ttl = "automatic" if item.get("ttl") == 1 else f"{item.get('ttl')} seconds"
            changed = f"\nLast changed: {local(item['modified_on']):%d %B %Y}" if item.get("modified_on") else ""
            self.show(f"{item['type']} record", f"{item['name']}\n\n{cf.txt_parts(item.get('content') or '')}\n\nProxy: {'on' if item.get('proxied') else 'off'}\n"
                      f"Kept by others for: {ttl}" + (f"\nPriority: {item['priority']}" if item.get("priority") is not None else "")
                      + (f"\nNote: {item['comment']}" if item.get("comment") else "") + changed + self.warning(item))
        elif page == "Settings":
            title, text, _ = cf.SETTINGS[item[0]]
            self.show(title, f"Now: {self.setting_text(*item)}\n\n{text}")
        elif page in ("Firewall", "Rules", "Email"):
            kind, when, does, on = cf.describe(item)
            lock = cf.read_country_rule(item)
            extra = cf.name_countries(lock.codes) if lock else item.get("expression") or item.get("notes") or ""
            self.show(kind, f"{when}\n\n{does}\n\n{'Works' if on else 'Paused'}" + (f"\n\n{extra}" if extra else ""))
        elif page == "Traffic" and self.view == 0:
            top = "\n".join(f"  {name}: {many(count)}" for name, count in item["countries"][:12])
            self.show(f"{dt.date.fromisoformat(item['date']):%A %d %B}", f"Visitors: {item['visitors']:,}\nRequests: {item['requests']:,}, "
                      f"{item['cached']:,} from the cache\nData: {human(item['bytes'])}\nThreats: {item['threats']:,}\n\nRequests by country:\n{top or '  none'}")
        elif page == "Traffic" and self.view == 1:
            self.show(item[0], f"Last 7 days, estimated by Cloudflare\n\nRequests: {item[1]:,}\nVisits: {item[2]:,}\nData: {human(item[3])}")
        elif page == "Traffic":
            self.show("Blocked visitor", f"{local(item['datetime']):%d %B %Y, %H:%M:%S}\n{cf.ACTIONS.get(item['action'], item['action'])}, by: {item.get('source', '')}\n\n"
                      f"Address: {item['clientIP']} ({item.get('clientCountryName') or '?'}, {item.get('clientASNDescription') or '?'})\n"
                      f"Wanted: {item.get('clientRequestHTTPHost') or ''}{item.get('clientRequestPath') or ''}\nProgram: {item.get('userAgent') or '-'}")
        elif page == "Advice":
            self.show(item[1], f"{item[2]}\n\n{item[3]}")
        else:
            self.show("Change", f"{dt.datetime.fromisoformat(item['when']):%d %B %Y, %H:%M:%S}\n{item['domain']}\n\n{item['text']}"
                      + {"undone": "\n\nThis change was undone.", "started": "\n\nCloudflare did not answer, so it is not sure whether this was done."}.get(item["state"], ""))

    # ------------------------------------------------------------ main loop

    def handle(self, key):
        """Returns False to quit."""
        page = max(1, self.screen.getmaxyx()[0] - 8)
        moves = {curses.KEY_DOWN: 1, "j": 1, curses.KEY_UP: -1, "k": -1, curses.KEY_NPAGE: page, curses.KEY_PPAGE: -page,
                 curses.KEY_HOME: -10**6, curses.KEY_END: 10**6}
        before = self.tab
        if key == "q":
            return False
        if key != curses.KEY_RESIZE:
            self.notice = ("", "ok")
        if key in moves:
            self.row[self.tab] = max(0, min(self.row[self.tab] + moves[key], len(self.items()) - 1))
        elif isinstance(key, str) and key.isdigit() and 1 <= int(key) <= len(TABS):
            self.tab = int(key) - 1
        elif key in ("\t", curses.KEY_RIGHT):
            self.tab = (self.tab + 1) % len(TABS)
        elif key in (curses.KEY_BTAB, curses.KEY_LEFT):
            self.tab = (self.tab - 1) % len(TABS)
        elif key in ("\n", "\r", curses.KEY_ENTER):
            self.details()
        elif key == "\x1b":
            self.search = ""
        elif key == "/":
            self.search = self.ask("Search", "Show only lines with this text:", lambda text: text.strip().lower(), self.search)
            self.row[self.tab] = 0
        elif key == "?":
            self.show("Help", HELP)
        elif key == "r":
            if self.page == "Domains":
                self.busy("Asking Cloudflare…")
                self.set_zones(cf.load_zones(self.cloud))
                self.data = {}
            self.data.pop(self.slot(), None)
        elif key in self.actions():
            self.actions()[key][1]()
        if self.tab != before:
            self.search = ""
        if self.page == "Domains" and self.items():
            self.zone = self.items()[min(self.row[0], len(self.items()) - 1)]
        return True

    def set_zones(self, zones):
        if not zones:
            raise CloudError("The token can no longer see any domain.")
        self.zones = zones
        self.zone = next((zone for zone in zones if zone.id == self.zone.id), zones[0])

    def main(self):
        key = curses.KEY_RESIZE
        while True:
            try:
                if not self.handle(key):
                    return
                self.load()
            except Cancel:
                self.notice = ("Cancelled, nothing was changed.", "ok")
            except CloudError as error:
                self.notice = ("", "ok")
                self.show("That did not work", str(error))
                try:
                    self.load()
                except CloudError:
                    pass  # The same problem was just shown.
            self.draw()
            key = self.key()


def ask_token(problem=""):
    """On the normal screen, because a long link can only be opened or copied there. The token stays invisible."""
    print(f"\n{problem}\n" if problem else "")
    print("cf-tui needs a Cloudflare API token. Open this link, it selects the permissions for you:\n")
    print(cf.token_link())
    print("\nChoose all domains, and check that these permissions are selected:")
    for scope in ("Zone", "Account"):
        for level in ("Read", "Edit", "Purge"):
            names = [name for where, name, access, _ in cf.PERMISSIONS if (where, access) == (scope, level)]
            if names:
                print(textwrap.fill(f"  {scope}, {level}: {', '.join(names)}", 78, subsequent_indent="    "))
    print(f"\nThe token is saved in {cf.TOKEN_FILE}, readable only by you.")
    while True:
        token = getpass.getpass("Paste the token here (it stays invisible), or press Enter to stop: ").strip()
        if not token:
            return False
        try:
            if not cf.load_zones(cf.Cloud(token)):
                raise CloudError("The token works, but it can see no domain. Choose all zones under Zone Resources.")
        except CloudError as error:
            print(f"\n{str(error).replace(' Press t on the Domains page to enter a new one.', '')}\n")
            continue
        cf.save_token(token)
        return True


def run():
    problem = ""
    while True:
        token = cf.read_token()
        try:
            if not token:
                raise CloudError("")
            print("Asking Cloudflare…")
            cloud = cf.Cloud(token)
            zones = cf.load_zones(cloud)
            if not zones:
                raise CloudError("The token works, but it can see no domain.")
        except CloudError as error:
            # Without a connection, or when Cloudflare has a problem itself, a new token would not help.
            if token and ("No usable answer" in str(error) or error.status == 429 or error.status >= 500):
                sys.exit(str(error))
            problem = str(error).replace(" Press t on the Domains page to enter a new one.", "")
            if not ask_token(problem):
                return
            continue
        try:
            curses.wrapper(lambda screen: App(screen, cloud, zones).main())
            return
        except NewToken:
            if not ask_token():
                print("The old token stays.")


if __name__ == "__main__":
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        sys.exit("Run cf-tui in a terminal.")
    locale.setlocale(locale.LC_ALL, "")
    curses.set_escdelay(50)
    try:
        run()
    except (KeyboardInterrupt, EOFError):
        print()
