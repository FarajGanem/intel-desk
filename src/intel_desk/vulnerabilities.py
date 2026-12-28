"""Known vulnerabilities in a list of software, ordered by how soon they need attention.

The order follows the table in CISA's directive BOD 26-04, which asks four questions: can the
system be reached from the internet, is the vulnerability already exploited, can an attack be
automated, and does it give full control? No model takes part in this.
"""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from functools import cmp_to_key
from urllib.parse import quote, urlencode

from .models import Item
from .net import Fetcher, FetchError
from .software import (
    Software,
    Verdict,
    combine,
    compare,
    is_about,
    is_similar,
    judge,
    judge_cpe,
    next_version,
)

KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS = "https://api.first.org/data/v1/epss"
OSV = "https://api.osv.dev/v1"
NVD_PAUSE = 6.5  # NVD allows five requests in 30 seconds without a key
NVD_PAGE = 2000
EPSS_BATCH = 100
MAX_ADVISORIES = 150

# BOD 26-04, table 1: exposed, exploited, automatable, total control -> days, forensic triage.
# None means that the fix can wait for the next upgrade.
TIMELINE: dict[tuple[bool, bool, bool, bool], tuple[int | None, bool]] = {
    (True, True, True, True): (3, True),
    (True, True, True, False): (3, False),
    (True, True, False, True): (3, True),
    (True, True, False, False): (14, False),
    (True, False, True, True): (3, False),
    (True, False, True, False): (14, False),
    (True, False, False, True): (14, False),
    (True, False, False, False): (60, False),
    (False, True, True, True): (3, True),
    (False, True, True, False): (14, False),
    (False, True, False, True): (14, False),
    (False, True, False, False): (14, False),
    (False, False, True, True): (60, False),
    (False, False, True, False): (60, False),
    (False, False, False, True): (None, False),
    (False, False, False, False): (None, False),
}


@dataclass
class Vulnerability:
    id: str
    software: str
    version: str
    exposed: bool | None
    status: str  # affected, unknown, or malicious for a package that is itself an attack
    text: str
    published: str = ""  # YYYY-MM-DD
    exploited: str = ""  # the day CISA listed it as exploited
    ransomware: bool = False
    automatable: bool | None = None
    total: bool | None = None  # an attacker gets full control
    estimated: bool = False  # the two answers above come from the CVSS score, not from CISA
    cvss: float | None = None
    epss: float | None = None  # chance of exploitation in the next 30 days
    fixed: str = ""
    news: str = ""  # in a watch: new, exploited or urgent

    @property
    def rated(self) -> bool:
        return self.status == "malicious" or bool(self.exploited) or self.automatable is not None

    @property
    def deadline(self) -> tuple[int | None, bool]:
        """Days to fix, and whether to look for signs of an attack as well."""
        if self.status == "malicious":
            return 0, True
        # What is not known counts as the more dangerous answer.
        answers = (
            self.exposed is not False,
            bool(self.exploited),
            self.automatable is not False,
            self.total is not False,
        )
        return TIMELINE[answers]

    @property
    def urgency(self) -> str:
        days = self.deadline[0]
        if not self.rated:
            return "unrated"
        return {0: "now", 3: "days", 14: "weeks", 60: "months"}.get(days, "upgrade")

    @property
    def url(self) -> str:
        if self.id.startswith("CVE-"):
            return f"https://nvd.nist.gov/vuln/detail/{self.id}"
        return f"https://osv.dev/vulnerability/{quote(self.id)}"

    @property
    def key(self) -> str:
        return f"{self.id} {self.software}"


URGENCY = ["now", "days", "weeks", "months", "upgrade", "unrated"]


def order(found: list[Vulnerability]) -> list[Vulnerability]:
    return sorted(
        found,
        key=lambda v: (
            URGENCY.index(v.urgency),
            not v.deadline[1],
            not v.exploited,
            v.status == "unknown",
            -(v.epss or 0),
            -(v.cvss or 0),
            v.id,
        ),
    )


@dataclass
class Lookup:
    """One round through the databases. Whatever could not be asked ends up in limits."""

    fetcher: Fetcher
    since: dt.date
    limits: list[str]
    say: Callable[[str], None] = lambda text: None

    def find(self, software: list[Software]) -> list[Vulnerability]:
        self.say(f"Looking up vulnerabilities in {len(software)} products")
        self.kev = self._exploited()
        found: dict[str, Vulnerability] = {}
        for one in software:
            if not one.is_package:
                found |= {v.key: v for v in self._product(one)}
        packages = [one for one in software if one.is_package]
        if packages:
            found |= {v.key: v for v in self._packages(packages)}
        self._add_epss(list(found.values()))
        return order(list(found.values()))

    def _exploited(self) -> dict[str, dict]:
        try:
            data = self.fetcher.json(KEV)
            return {entry["cveID"]: entry for entry in data["vulnerabilities"]}
        except (FetchError, KeyError, TypeError) as error:
            self.limits.append(f"CISA's list of exploited vulnerabilities: {_reason(error)}")
            return {}

    # Products by name

    def _product(self, one: Software) -> list[Vulnerability]:
        try:
            records = self._search(one.name)
        except (FetchError, KeyError, TypeError) as error:
            self.limits.append(f"NVD, {one.name}: {_reason(error)}")
            return []
        found, similar, unclear = [], Counter(), 0
        known = set()
        for record in records:
            verdict = self._verdict(one, record, similar)
            if verdict is None:
                continue
            known.add(record["id"])
            made = self._from_nvd(one, record, verdict)
            if verdict.status == "affected" or (verdict.status == "unknown" and self._recent(made)):
                found.append(made)
            unclear += verdict.status == "unknown" and not self._recent(made)
        for cve, entry in self.kev.items():  # CISA lists some before the search can find them.
            if cve not in known and is_about(one.name, entry["vendorProject"], entry["product"]):
                if entry["dateAdded"] >= self.since.isoformat():
                    found.append(self._from_kev(one, entry))
                else:
                    unclear += 1
        if not known and not found:
            names = ", ".join(name for name, _ in similar.most_common(4))
            hint = f" Similar names: {names}" if names else ""
            self.limits.append(f"{one.name}: no record with exactly this product name.{hint}")
        if unclear:
            why = "without a version" if not one.version else "from what the records say"
            self.limits.append(
                f"{one.name}: {unclear} older vulnerabilities could not be checked {why}"
            )
        return found

    def _search(self, name: str) -> list[dict]:
        """Records that mention the name. A long name is tried again without its first word."""
        parts = name.split()
        for words in (parts, parts[1:]):
            if not words:
                break
            query = {"keywordSearch": " ".join(words)}
            data = self._nvd(query)
            total = data["totalResults"]
            if not total:
                continue
            found = data["vulnerabilities"]
            if total > NVD_PAGE:
                # The oldest come first and the newest matter most. A common word such as
                # WordPress also finds everything made for it, so NVD's own product name helps.
                found = self._nvd(query | {"startIndex": total - NVD_PAGE})["vulnerabilities"]
                product = "_".join(re.findall(r"[a-z0-9.]+", " ".join(words).casefold()))
                exact = self._nvd({"virtualMatchString": f"cpe:2.3:*:*:{product}"})
                found = exact["vulnerabilities"] + found
                self.limits.append(
                    f"{name}: {total} records mention it. The newest {NVD_PAGE} were read, and "
                    f"{len(exact['vulnerabilities'])} that NVD filed under this product"
                )
            return list({entry["cve"]["id"]: entry["cve"] for entry in found}.values())
        return []

    def _nvd(self, query: dict) -> dict:
        return self.fetcher.json(f"{NVD}?{urlencode(query)}&noRejected", pause=NVD_PAUSE)

    @staticmethod
    def _verdict(one: Software, record: dict, similar: Counter) -> Verdict | None:
        """None when the record is about something else."""
        by_source: list[Verdict] = []
        entries = [e for s in record.get("affected") or [] for e in s.get("affectedData") or []]
        listed = []
        for entry in entries:
            vendor, product = entry.get("vendor") or "", entry.get("product") or ""
            if is_about(one.name, vendor, product):
                listed.append(judge(one.version, entry))
            elif is_similar(one.name, vendor, product):
                similar[product] += 1
        if listed:
            by_source.append(combine(one.version, listed))
        listed = []
        for part in record.get("configurations") or []:
            for node in part.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    vendor, product = match["criteria"].split(":")[3:5]
                    if match.get("vulnerable") and is_about(one.name, vendor, product):
                        listed.append(judge_cpe(one.version, match))
        if listed:
            by_source.append(combine(one.version, listed))
        if not by_source:
            return None
        clear = [v for v in by_source if v.status != "unknown"]
        return combine(one.version, clear or by_source)

    def _recent(self, found: Vulnerability) -> bool:
        return max(found.published, found.exploited) >= self.since.isoformat()

    def _from_nvd(self, one: Software, record: dict, verdict: Verdict) -> Vulnerability:
        texts = [d["value"] for d in record.get("descriptions", []) if d.get("lang") == "en"]
        found = Vulnerability(
            record["id"],
            one.name,
            one.version,
            one.exposed,
            verdict.status,
            " ".join((texts or [""])[0].split()).removeprefix("Description "),
            record.get("published", "")[:10],
            exploited=record.get("cisaExploitAdd", ""),
            fixed=verdict.fixed,
        )
        self._rate(found, record.get("metrics") or {})
        self._add_kev(found)
        return found

    def _from_kev(self, one: Software, entry: dict) -> Vulnerability:
        found = Vulnerability(
            entry["cveID"], one.name, one.version, one.exposed, "unknown", entry["shortDescription"]
        )
        try:
            (record,) = self._nvd({"cveId": found.id})["vulnerabilities"]
            verdict = self._verdict(one, record["cve"], Counter()) or Verdict("unknown")
            if verdict.status != "not_affected":
                return self._from_nvd(one, record["cve"], verdict)
        except (FetchError, KeyError, TypeError, ValueError):
            pass
        self._add_kev(found)
        return found

    def _add_kev(self, found: Vulnerability) -> None:
        entry = self.kev.get(found.id)
        if entry:
            found.exploited = entry["dateAdded"]
            found.ransomware = entry.get("knownRansomwareCampaignUse") == "Known"

    @staticmethod
    def _rate(found: Vulnerability, metrics: dict) -> None:
        """CISA's answers when it gave them. Otherwise an estimate from the CVSS vector."""
        scores = [
            entry["cvssData"]
            for kind in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")
            for entry in metrics.get(kind) or []
        ]
        found.cvss = max((s["baseScore"] for s in scores), default=None)
        for name, entries in metrics.items():
            for entry in entries if name.startswith("ssvc") else []:
                options = {k: v for o in entry["ssvcData"].get("options", []) for k, v in o.items()}
                if options.get("automatable") in {"yes", "no"}:
                    found.automatable = options["automatable"] == "yes"
                if options.get("technicalImpact") in {"total", "partial"}:
                    found.total = options["technicalImpact"] == "total"
        if scores and (found.automatable is None or found.total is None):
            estimate(found, max(scores, key=lambda s: s["baseScore"])["vectorString"])

    # Packages by address

    def _packages(self, packages: list[Software]) -> list[Vulnerability]:
        queries = [{"package": {"purl": one.name}} for one in packages]
        try:
            results = self.fetcher.json(f"{OSV}/querybatch", {"queries": queries})["results"]
        except (FetchError, KeyError) as error:
            self.limits.append(f"OSV: {_reason(error)}")
            return []
        pairs = [
            (one, entry["id"])
            for one, result in zip(packages, results, strict=False)
            for entry in (result or {}).get("vulns") or []
        ]
        pairs.sort(key=lambda pair: not pair[1].startswith("MAL-"))
        if len(pairs) > MAX_ADVISORIES:
            self.limits.append(f"OSV: {len(pairs) - MAX_ADVISORIES} advisories were not read")
        if any((result or {}).get("next_page_token") for result in results):
            self.limits.append("OSV: some packages have more advisories than one answer holds")
        found: dict[tuple[str, str], Vulnerability] = {}
        records: dict[str, dict] = {}
        for one, name in pairs[:MAX_ADVISORIES]:
            try:
                if name not in records:
                    records[name] = self.fetcher.json(f"{OSV}/vulns/{quote(name)}", pause=0.1)
                made = self._from_osv(one, records[name])
            except (FetchError, KeyError, TypeError) as error:
                self.limits.append(f"OSV, {name}: {_reason(error)}")
                continue
            found.setdefault((made.id, one.name), made)  # Two databases can list one CVE.
        return list(found.values())

    def _from_osv(self, one: Software, record: dict) -> Vulnerability:
        cve = next((a for a in record.get("aliases") or [] if a.startswith("CVE-")), "")
        malicious = record["id"].startswith("MAL-")
        name, _, version = one.name.rpartition("@")
        found = Vulnerability(
            cve if cve and not malicious else record["id"],
            name,
            version,
            one.exposed,
            "malicious" if malicious else "affected",
            " ".join((record.get("summary") or record.get("details") or "").split())[:600],
            (record.get("published") or "")[:10],
        )
        for entry in record.get("severity") or []:
            if str(entry.get("score", "")).startswith("CVSS:"):
                estimate(found, entry["score"])
        fixes = [
            event["fixed"]
            for affected in record.get("affected") or []
            if affected.get("package", {}).get("purl") in {None, name}
            for given in affected.get("ranges") or []
            if given.get("type") != "GIT"
            for event in given.get("events") or []
            if "fixed" in event
        ]
        found.fixed = next_version(version, fixes)
        self._add_kev(found)
        return found

    # Chance of exploitation

    def _add_epss(self, found: list[Vulnerability]) -> None:
        names = sorted({v.id for v in found if v.id.startswith("CVE-")})
        scores: dict[str, float] = {}
        try:
            for start in range(0, len(names), EPSS_BATCH):
                batch = ",".join(names[start : start + EPSS_BATCH])
                data = self.fetcher.json(f"{EPSS}?cve={batch}")["data"]
                scores |= {entry["cve"]: float(entry["epss"]) for entry in data}
        except (FetchError, KeyError, TypeError, ValueError) as error:
            self.limits.append(f"EPSS: {_reason(error)}")
        for one in found:
            one.epss = scores.get(one.id)


def estimate(found: Vulnerability, vector: str) -> None:
    """What the CVSS vector suggests, for records that CISA has not rated."""
    parts = dict(part.split(":", 1) for part in vector.split("/") if ":" in part)
    found.estimated = True
    if found.automatable is None:
        found.automatable = (
            parts.get("AV") == "N"
            and parts.get("AC") == "L"
            and parts.get("AT", "N") == "N"
            and parts.get("PR") == "N"
            and parts.get("UI") == "N"
        )
    if found.total is None:
        found.total = all(parts.get(k, parts.get(f"V{k}")) == "H" for k in "CIA")


@dataclass
class Product:
    """All vulnerabilities of one product in one line."""

    name: str
    version: str
    exposed: bool | None
    counts: Counter
    upgrade: str = ""  # the lowest version that fixes all with a known fix

    @property
    def is_package(self) -> bool:
        return self.name.startswith("pkg:")


def by_product(found: list[Vulnerability], software: list[Software]) -> list[Product]:
    lines = []
    for one in software:
        name, _, version = (
            one.name.rpartition("@") if one.is_package else (one.name, "", one.version)
        )
        mine = [v for v in found if v.software == name]
        fixes = [v.fixed for v in mine if v.fixed]
        highest = max(fixes, key=cmp_to_key(compare), default="")
        if any(v.status == "malicious" for v in mine):
            highest = ""
        lines.append(Product(name, version, one.exposed, Counter(v.urgency for v in mine), highest))
    return lines


def changes(found: list[Vulnerability], known: dict[str, list[str]]) -> list[Vulnerability]:
    """What a repeated check has to report: new entries, and known ones that became worse."""
    news = []
    for one in found:
        urgency, exploited = known.get(one.key, ("", ""))
        if not urgency:
            one.news = "new"
        elif one.exploited and not exploited:
            one.news = "exploited"
        elif URGENCY.index(one.urgency) < URGENCY.index(urgency):
            one.news = "urgent"
        if one.news:
            news.append(one)
    return news


def _reason(error: Exception) -> str:
    return str(error) if isinstance(error, FetchError) else "the answer could not be read"


def as_items(found: list[Vulnerability], limit: int = 12) -> list[Item]:
    """The urgent ones as evidence, so that the analyst can quote the official record.

    The person's versions are left out, because this text goes to the model.
    """
    items: dict[str, Item] = {}
    for one in found:
        if one.urgency not in {"now", "days", "weeks"} or one.id in items or len(items) == limit:
            continue
        lines = [one.text]
        if one.exploited:
            lines.insert(
                0,
                f"CISA added {one.id} to its catalog of known exploited vulnerabilities on "
                f"{one.exploited}.",
            )
        if one.ransomware:
            lines.append("CISA says that it is known to be used in ransomware campaigns.")
        day = max(one.published, one.exploited)
        published = dt.datetime.fromisoformat(day).replace(tzinfo=dt.UTC) if day else None
        source, site = ("NVD", "nvd.nist.gov") if one.id[:4] == "CVE-" else ("OSV", "osv.dev")
        # The day it was exploited is part of the address, so that a watch notices the news.
        url = one.url + (f"#exploited-{one.exploited}" if one.exploited else "")
        name = f"{one.id}: {one.software}"
        item = Item("record", source, site, url, name, "\n".join(lines), published, "A")
        items[one.id] = item
        item.requested = True
    return list(items.values())
