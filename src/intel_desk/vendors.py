"""What public records say about a company before you work with it, or while you do.

Every record comes from an official or widely used source and is read by code. The level follows
fixed rules. What could not be checked is shown as such, and never counts as a good sign.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import quote

from .evidence import plain
from .lookalikes import DNS, registrable
from .models import Item
from .net import Fetcher, FetchError
from .vulnerabilities import KEV

MAX_VENDORS = 10
RECENT = 730  # days in which an incident counts as recent
YEAR = 365
LEVELS = ("none", "low", "high", "stop")
AREAS = ("registry", "sanctions", "breaches", "filings", "exploited", "mail", "contact")
NEEDED = ("registry", "sanctions", "breaches")  # without these, "nothing found" means little
BREACHES = "https://haveibeenpwned.com/api/v3/breaches?domain="
REGISTRY = "https://api.gleif.org/api/v1/lei-records"
SANCTIONS = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/"
SANCTIONS_PAGE = "https://sanctionssearch.ofac.treas.gov/"
FILINGS = "https://data.sec.gov/submissions/CIK{}.json"
ARCHIVE = "https://www.sec.gov/Archives/edgar/data/{}/{}/{}"
# Items of form 8-K that say something about risk.
EVENTS = {
    "1.03": ("bankruptcy", "stop"),
    "1.05": ("incident", "high"),
    "3.01": ("delisting", "high"),
    "4.02": ("wrong_accounts", "high"),
    "4.01": ("new_auditor", "low"),
}
LEGAL = re.compile(
    r"\b(inc|incorporated|ltd|limited|llc|llp|gmbh|corp|corporation|plc|sa|ag|bv|nv|ab|oy|as|srl|"
    r"spa|sas|pty|pte|co|company)\b"
)
# CISA writes "Progress" for Progress Software.
GENERAL = re.compile(r"\s(software|systems|technologies|technology|solutions|group|networks)$")
LEI = re.compile(r"[A-Z0-9]{18}[0-9]{2}")


@dataclass(frozen=True)
class Vendor:
    name: str
    domain: str
    lei: str = ""  # number of the legal entity
    cik: str = ""  # number at the US stock market authority


@dataclass
class Record:
    """One fact about a company. The labels turn its kind and values into a sentence."""

    area: str
    kind: str
    level: str
    url: str
    values: dict[str, str] = field(default_factory=dict)
    date: str = ""  # YYYY-MM-DD, of the event
    new: bool = False

    @property
    def key(self) -> str:
        return "|".join([self.kind, self.date, *(v for k, v in self.values.items() if k != "n")])


@dataclass
class Check:
    vendor: Vendor
    records: list[Record] = field(default_factory=list)
    unchecked: dict[str, str] = field(default_factory=dict)  # area -> reason, see the labels

    @property
    def level(self) -> str:
        worst = max((r.level for r in self.records), key=LEVELS.index, default="none")
        if worst in {"none", "low"} and any(area in self.unchecked for area in NEEDED):
            return "unclear"
        return worst

    @property
    def news(self) -> list[Record]:
        return [record for record in self.records if record.new]


def parse(text: str) -> list[Vendor]:
    """One company per line: name, domain, and if known its LEI and CIK."""
    found: dict[str, Vendor] = {}
    for line in text.splitlines():
        parts = [part.strip() for part in line.split(" #")[0].split(",") if part.strip()]
        if not parts or parts[0].startswith("#"):
            continue
        if len(parts) < 2:
            raise ValueError(f'"{parts[0][:60]}" needs a website: name, example.com')
        host = re.sub(r"^https?://", "", parts[1].lower()).split("/")[0].removeprefix("www.")
        if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", host):
            raise ValueError(f'"{parts[1][:60]}" is not a website')
        lei = cik = ""
        for part in parts[2:]:
            number = re.sub(r"^(lei|cik)[:\s]*", "", part, flags=re.I).upper()
            if LEI.fullmatch(number):
                lei = number
            elif re.fullmatch(r"\d{1,10}", number):
                cik = number.zfill(10)
            else:
                raise ValueError(f'"{part[:60]}" is neither an LEI nor a CIK number')
        domain = registrable(host)
        found.setdefault(domain, Vendor(parts[0][:80], domain, lei, cik))
    if len(found) > MAX_VENDORS:
        raise ValueError(f"list at most {MAX_VENDORS} companies")
    return list(found.values())


def default_task(vendors: tuple[Vendor, ...] | list[Vendor], language: str) -> str:
    names = ", ".join(vendor.name for vendor in vendors)
    if not names:
        return ""
    if language == "he":
        return f"אילו סיכונים יש בעבודה עם {names}: פריצות, תביעות, בעיות כספיות ורגולציה?"
    return f"What are the risks of working with {names}: breaches, lawsuits, finances, regulators?"


def same(name: str) -> str:
    """The name without its legal form, so that "Acme, Inc." and "ACME" are equal."""
    words = re.sub(r"[^\w\s]", " ", plain(name.replace(".", "")))
    return " ".join(LEGAL.sub(" ", words).split()) or " ".join(words.split())


class Lookup:
    def __init__(
        self,
        fetcher: Fetcher,
        limits: list[str],
        say: Callable[[str], None] = lambda text: None,
    ):
        self.fetcher, self.limits, self.say = fetcher, limits, say
        self.today = dt.datetime.now(dt.UTC).date()
        self._catalogue: list[dict] | None = None
        self._listed: dict[str, tuple[str, str]] | FetchError | None = None

    def find(self, vendors: list[Vendor], known: dict[str, dict] | None = None) -> list[Check]:
        found = []
        for vendor in vendors:
            self.say(f"Checking public records on {vendor.name}")
            check = Check(vendor)
            self.names = [vendor.name]
            for area in AREAS:  # The registry comes first, because it gives the legal name.
                try:
                    getattr(self, f"_{area}")(check)
                except FetchError as error:
                    check.unchecked[area] = "failed"
                    self.limits.append(f"{vendor.name}, {area}: {error}")
                except (KeyError, TypeError, ValueError, AttributeError, IndexError):
                    check.unchecked[area] = "failed"
                    self.limits.append(f"{vendor.name}, {area}: the answer could not be read")
            check.records.sort(key=lambda r: (LEVELS.index(r.level), r.date), reverse=True)
            if known is not None:
                compare(check, known.get(vendor.domain, {}), f"{self.today}")
            found.append(check)
        return found

    def _age(self, day: str) -> int:
        return (self.today - dt.date.fromisoformat(day)).days

    def _registry(self, check: Check) -> None:
        vendor = check.vendor
        if vendor.lei:
            rows = [self.fetcher.json(f"{REGISTRY}/{vendor.lei}")["data"]]
        else:
            wanted = quote(vendor.name)
            address = f"{REGISTRY}?filter%5Bentity.legalName%5D={wanted}&page%5Bsize%5D=50"
            data = self.fetcher.json(address)["data"]
            rows = [
                row
                for row in data
                if same(row["attributes"]["entity"]["legalName"]["name"]) == same(vendor.name)
            ]
        if len(rows) != 1:  # A guess between companies of the same name would be worse than none.
            check.unchecked["registry"] = "several" if rows else "missing"
            if rows:
                listed = "; ".join(
                    f"{row['attributes']['entity']['legalName']['name']} "
                    f"({row['attributes']['entity']['legalAddress']['country']}): {row['id']}"
                    for row in rows[:6]
                )
                self.limits.append(f"{vendor.name}: companies with this name, by LEI: {listed}")
            return
        row = rows[0]["attributes"]
        entity, number = row["entity"], rows[0]["id"]
        legal = entity["legalName"]["name"]
        self.names.append(legal)
        url = f"https://search.gleif.org/#/record/{number}"
        values = {"name": legal, "country": entity["legalAddress"]["country"]}
        active = entity["status"] == "ACTIVE"
        kind = "active" if active else "inactive"
        check.records.append(Record("registry", kind, "none" if active else "stop", url, values))
        if active and row["registration"]["status"] == "LAPSED":
            day = str(row["registration"]["nextRenewalDate"])[:10]
            check.records.append(Record("registry", "lapsed", "low", url, {}, day))

    def _sanctions(self, check: Check) -> None:
        if self._listed is None:
            try:
                self._listed = self._load_sanctions()
            except FetchError as error:
                self._listed = error
        if isinstance(self._listed, FetchError):
            raise self._listed
        hits = {self._listed[same(n)] for n in self.names if same(n) in self._listed}
        for name, programme in sorted(hits):
            values = {"name": name, "programme": programme}
            check.records.append(Record("sanctions", "listed", "stop", SANCTIONS_PAGE, values))
        if not hits:
            values = {"n": str(len(self._listed))}
            check.records.append(Record("sanctions", "not_listed", "none", SANCTIONS_PAGE, values))

    def _load_sanctions(self) -> dict[str, tuple[str, str]]:
        """Organisations on the US list, with their other names. People are left out."""
        listed, numbers = {}, {}
        for row in self._table("SDN.CSV"):
            if len(row) > 3 and row[2].strip() in {"-0-", ""}:
                numbers[row[0]] = (row[1], row[3].strip())
                listed[same(row[1])] = numbers[row[0]]
        if len(listed) < 100:
            raise FetchError("the sanctions list is incomplete")
        for row in self._table("ALT.CSV"):
            if len(row) > 3 and row[0] in numbers:
                listed.setdefault(same(row[3]), numbers[row[0]])
        return listed

    def _table(self, name: str) -> list[list[str]]:
        answer = self.fetcher.get(SANCTIONS + name, robots=False, limit=40_000_000)
        return list(csv.reader(io.StringIO(answer.content.decode("utf-8", "replace"))))

    def _breaches(self, check: Check) -> None:
        rows = self.fetcher.json(BREACHES + quote(check.vendor.domain), shape=list, pause=2.0)
        rows = [r for r in rows if not (r["IsFabricated"] or r["IsSpamList"] or r["IsRetired"])]
        for row in rows:
            day = row["BreachDate"]
            values = {
                "title": row["Title"],
                "n": f"{row['PwnCount']:,}",
                "data": ", ".join(row["DataClasses"][:6]),
            }
            recent = row["IsVerified"] and self._age(day) <= RECENT
            kind = "breach" if row["IsVerified"] else "breach_unverified"
            url = f"https://haveibeenpwned.com/Breach/{quote(row['Name'])}"
            level = "high" if recent else "low"
            check.records.append(Record("breaches", kind, level, url, values, day))
        if not rows:
            url = "https://haveibeenpwned.com/PwnedWebsites"
            check.records.append(Record("breaches", "no_breach", "none", url))

    def _filings(self, check: Check) -> None:
        number = check.vendor.cik
        if not number:
            check.unchecked["filings"] = "no_number"
            return
        data = self.fetcher.json(FILINGS.format(number))
        self.names.append(data["name"])
        rows = data["filings"]["recent"]
        if not any(form.startswith("8-K") for form in rows["form"]):
            check.unchecked["filings"] = "other_forms"  # Foreign companies report in another way.
            return
        columns = ("filingDate", "form", "items", "accessionNumber", "primaryDocument")
        found = []
        for day, form, items, accession, document in zip(
            *(rows[name] for name in columns), strict=True
        ):
            if not form.startswith("8-K") or self._age(day) > RECENT:
                continue
            url = ARCHIVE.format(int(number), accession.replace("-", ""), document)
            for item in items.split(","):
                if item in EVENTS:
                    kind, level = EVENTS[item]
                    found.append(Record("filings", kind, level, url, {"item": item}, day))
        url = f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={number}&type=8-K"
        check.records += found or [Record("filings", "no_event", "none", url)]

    def _exploited(self, check: Check) -> None:
        """Flaws in its products that attackers used. Large makers of software always have some."""
        if self._catalogue is None:
            self._catalogue = self.fetcher.json(KEV)["vulnerabilities"]
        wanted = GENERAL.sub("", same(check.vendor.name))
        rows = [r for r in self._catalogue if GENERAL.sub("", same(r["vendorProject"])) == wanted]
        recent = [r for r in rows if self._age(r["dateAdded"]) <= YEAR]
        url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        if not recent:
            check.records.append(Record("exploited", "not_exploited", "none", url))
            return
        latest = max(recent, key=lambda r: r["dateAdded"])
        values = {"n": str(len(recent)), "latest": latest["cveID"], "product": latest["product"]}
        check.records.append(
            Record("exploited", "exploited", "low", url, values, latest["dateAdded"])
        )

    def _mail(self, check: Check) -> None:
        domain = check.vendor.domain
        answer = self.fetcher.json(f"{DNS}?name=_dmarc.{domain}&type=TXT", pause=0.05)
        if answer.get("Status") not in {0, 3}:
            raise FetchError("the DNS did not answer")
        texts = [str(row["data"]).strip('"') for row in answer.get("Answer") or []]
        policy = next((t for t in texts if t.lower().startswith("v=dmarc1")), "")
        strict = re.search(r"(?:^|;)\s*p\s*=\s*(quarantine|reject)", policy, re.I)
        kind = "mail_protected" if strict else "mail_open"
        url = f"https://dns.google/query?name=_dmarc.{domain}&type=TXT"
        check.records.append(Record("mail", kind, "none" if strict else "low", url))

    def _contact(self, check: Check) -> None:
        url = f"https://{check.vendor.domain}/.well-known/security.txt"
        try:
            text = self.fetcher.get(url).content[:20_000].decode("utf-8", "replace")
        except FetchError as error:
            if "answered 404" not in str(error) and "answered 410" not in str(error):
                raise
            text = ""
        there = re.search(r"^contact:\s*\S", text, re.I | re.M)
        kind = "contact" if there else "no_contact"
        check.records.append(Record("contact", kind, "none" if there else "low", url))


def compare(check: Check, known: dict, today: str) -> None:
    """Mark what the last check did not have. An area that failed then is not full of news now."""
    for record in check.records:
        if record.level == "none" or record.key in known.get("keys", []):
            continue
        record.new = record.area in known.get("areas", []) or (
            bool(record.date) and record.date >= known.get("day", today)
        )


def remember(check: Check, known: dict) -> dict:
    read = [area for area in AREAS if area not in check.unchecked]
    keys = [r.key for r in check.records]
    return {
        "keys": list(dict.fromkeys([*known.get("keys", []), *keys]))[-500:],
        "areas": sorted({*known.get("areas", []), *read}),
        "day": f"{dt.datetime.now(dt.UTC):%Y-%m-%d}",
    }


def sentence(record: Record, t: dict) -> str:
    return t["vendor_kinds"][record.kind].format(**record.values, date=record.date)


def as_items(checks: list[Check], t: dict, update: bool = False) -> list[Item]:
    """One item for each record that says something, so that each keeps its own source."""
    now = dt.datetime.now(dt.UTC)
    items = []
    for check in checks:
        for record in (check.news if update else check.records)[:20]:
            when = now
            if record.date:
                day = dt.datetime.fromisoformat(record.date).replace(hour=12, tzinfo=dt.UTC)
                when = min(day, now)
            name = check.vendor.name
            title = f"{name}: {t['vendor_areas'][record.area]}"
            origin = re.sub(r"^https?://(www\.)?", "", record.url).split("/")[0]
            url = f"{record.url}{'&' if '#' in record.url else '#'}{record.kind}-{record.date}"
            text = f"{name} ({check.vendor.domain}). {sentence(record, t)}"
            item = Item("record", origin, origin, url, title, text, when, "A")
            item.requested = True
            items.append(item)
    return items
