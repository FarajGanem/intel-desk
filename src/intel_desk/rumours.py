"""Follows a claim back to where it started: who said it first, who repeats whom, who denies it.

The model reads what each text does with the claim. Who took it from whom is worked out by code,
from forwarded messages, links, copied text and the source that a text names.

Stances follow the support, deny, query, comment scheme of the RumourEval research task.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from urllib.parse import quote

from .evidence import contains_quote, plain
from .models import Item
from .net import Fetcher, FetchError, clean

ARCHIVE = "https://web.archive.org/cdx/search/cdx"
MAX_FOLLOWED = 8  # pages opened to go one step further back
MAX_ARCHIVE = 3
MAX_KEPT = 300
NOTABLE = {"deny", "question"}
GENERIC = frozenset(
    ("news", "the", "times", "daily", "post", "com", "co", "uk", "org", "net", "www", "online")
    + ("report", "media", "group", "new", "journal")
)
SHORT = {  # papers whose address is not their name
    "new york times": "nytimes",
    "wall street journal": "wsj",
    "financial times": "ft.com",
    "associated press": "apnews",
    "south china morning post": "scmp",
}


@dataclass
class Appearance:
    """One text that takes up the claim."""

    url: str
    source: str
    origin: str
    title: str
    when: str  # ISO time, or only a day, or empty
    stance: str  # support, deny, question, comment, or mention when nothing was assessed
    basis: str = "unclear"  # own, repeats or unclear
    official: bool = False  # by the party concerned, or quoting it
    hedged: bool = False  # passed on with words such as reportedly
    named: str = ""  # whom the text names as its source
    quote: str = ""
    difference: str = ""  # how this version differs from the claim
    reliability: str = "F"
    links: list[str] = field(default_factory=list)
    forwarded: str = ""
    copy_of: str = ""
    parent: str = ""  # address of the text it took the claim from
    via: str = ""  # forward, copy, link or named
    archived: str = ""  # the first day the Internet Archive saw the page
    when_from_text: bool = False  # the page has no date of its own, but its text gives one
    item: int = 0
    new: bool = False

    @property
    def is_root(self) -> bool:
        return self.stance == "support" and not self.parent

    @property
    def outside(self) -> str:
        """A source that the text names and that was not found."""
        unknown = self.named and not self.parent
        return self.named if unknown and self.is_root and self.basis != "own" else ""


@dataclass
class Trail:
    claim: str
    status: str = "not_found"
    before: str = ""  # the status at the last check
    appearances: list[Appearance] = field(default_factory=list)  # oldest first, undated last
    earlier: bool = False  # this check found an earlier appearance than the ones before

    @property
    def dated(self) -> list[Appearance]:
        """Texts that pass the claim on. A date in the text can be that of a later change."""
        told = [a for a in self.appearances if a.stance in {"support", "mention"}]
        return [a for a in told if a.when and not a.when_from_text]

    @property
    def first(self) -> Appearance | None:
        return self.dated[0] if self.dated else None

    @property
    def undated(self) -> int:
        return sum(not a.when for a in self.appearances)

    @property
    def own(self) -> list[Appearance]:
        """Publishers that say how they know, one entry for each."""
        found: dict[str, Appearance] = {}
        for one in self.appearances:
            if one.is_root and one.basis == "own":
                found.setdefault(one.origin, one)
        return list(found.values())

    @property
    def repeats(self) -> int:
        return sum(a.stance == "support" and bool(a.parent or a.outside) for a in self.appearances)

    @property
    def outside(self) -> list[str]:
        """Sources that the trail leads to and that were not found, the most named first."""
        names: dict[str, int] = {}
        for one in sorted(self.appearances, key=lambda a: len(a.outside)):
            if one.outside:  # "VulnCheck KEV" is counted under "VulnCheck".
                same = (name for name in names if set(_words(name)) <= set(_words(one.outside)))
                name = next(same, one.outside)
                names[name] = names.get(name, 0) + 1
        return sorted(names, key=lambda name: -names[name])

    @property
    def tree(self) -> list[tuple[int, Appearance]]:
        """Every text under the one it took the claim from, with its depth."""
        children: dict[str, list[Appearance]] = {}
        for one in self.appearances:
            children.setdefault(one.parent, []).append(one)
        rows: list[tuple[int, Appearance]] = []

        def walk(url: str, depth: int) -> None:
            for one in children.get(url, []):
                rows.append((depth, one))
                walk(one.url, depth + 1)

        walk("", 0)
        return rows

    @property
    def news(self) -> list[Appearance]:
        """New texts that matter. More repeats of the same are not news."""
        return [
            a
            for a in self.appearances
            if a.new and (a.stance in NOTABLE or a.official or (a.is_root and a.basis == "own"))
        ]

    @property
    def changed(self) -> bool:
        return bool(self.before) and self.before != self.status

    @property
    def news_count(self) -> int:
        return len(self.news) + self.changed + self.earlier


def moment(item: Item) -> str:
    """Pages often give the day only. Then no hour is made up."""
    if not item.published:
        return ""
    when = item.published.astimezone(dt.UTC)
    return f"{when:%Y-%m-%d}" if when.time() == dt.time(0) else f"{when:%Y-%m-%dT%H:%M}"


def not_later(one: str, other: str) -> bool:
    """False only when one is certainly after the other."""
    if not one or not other:
        return True
    size = min(len(one), len(other))
    return one[:size] <= other[:size]


def _order(one: Appearance) -> tuple[bool, str]:
    return not one.when, one.when


def appearance(item: Item, raw: dict | None, items: dict[int, Item]) -> Appearance | None:
    """What the model says about a text, if its quote is in it. Without a model, a mention."""
    copied = items.get(item.same_as)
    found = Appearance(
        item.url,
        item.source,
        item.origin,
        item.title,
        moment(item),
        "mention",
        reliability=item.reliability,
        links=item.links,
        forwarded=item.forwarded,
        copy_of=copied.url if copied else "",
        item=item.number,
    )
    if raw is None:
        return found
    if raw["stance"] == "unrelated" or not contains_quote(item, raw["quote"]):
        return None
    named = raw["named"].strip()[:80]
    if named and plain(named) not in plain(f"{item.title}\n{item.text}"):
        named = ""
    found.stance, found.basis, found.official = raw["stance"], raw["basis"], raw["official"]
    found.named, found.quote = named, raw["quote"].strip()
    found.difference, found.hedged = raw["difference"].strip(), raw["hedged"]
    if not found.when and _is_date_in(raw["date"], raw["date_quote"], item):
        found.when, found.when_from_text = raw["date"], True
    return found


def _is_date_in(day: str, words: str, item: Item) -> bool:
    """True when the quote is in the text and has the day and the year of the date."""
    try:
        date = dt.date.fromisoformat(day)
    except ValueError:
        return False
    numbers = {int(n) for n in re.findall(r"\d+", words)}
    inside = plain(words) in plain(f"{item.title}\n{item.text}")
    return inside and {date.day, date.year} <= numbers and date <= dt.datetime.now(dt.UTC).date()


def connect(found: list[Appearance]) -> None:
    """Work out who took the claim from whom. Only an earlier text can be a source."""
    found.sort(key=_order)
    by_url = {one.url: one for one in found}
    for one in found:
        one.parent = one.via = ""
        if one.stance not in {"support", "mention"}:
            continue
        for via, other in _sources(one, found, by_url):
            if (
                other is not one
                and not_later("" if other.when_from_text else other.when, one.when)
                and not _circle(one, other, by_url)
            ):
                one.parent, one.via = other.url, via
                break


def _sources(one: Appearance, found: list[Appearance], by_url: dict[str, Appearance]):
    others = [other for other in found if other.stance in {"support", "mention"}]
    if one.forwarded:
        if one.forwarded in by_url:
            yield "forward", by_url[one.forwarded]
        channel = one.forwarded.split("t.me/")[-1].split("/")[0].casefold()
        yield from (
            ("forward", o)
            for o in others
            if o.url.casefold().startswith(f"https://t.me/{channel}/") and not o.forwarded
        )
    if one.copy_of in by_url:
        yield "copy", by_url[one.copy_of]
    for link in one.links:
        if link in by_url and by_url[link].origin != one.origin:
            yield "link", by_url[link]
    for other in others:
        named = one.named and other.origin != one.origin
        if named and is_named(one.named, other.source, other.origin):
            yield "named", other


def _circle(one: Appearance, other: Appearance, by_url: dict[str, Appearance]) -> bool:
    seen = set()
    while other.parent and other.url not in seen:
        if other.parent == one.url:
            return True
        seen.add(other.url)
        other = by_url.get(other.parent, other)
    return False


def is_named(name: str, *places: str) -> bool:
    """True when "Reuters" stands for reuters.com."""
    where = " ".join(places).casefold()
    if any(long in plain(name) and short in where for long, short in SHORT.items()):
        return True
    words = [w for w in _words(name) if w not in GENERIC and len(w) > 2]
    if words and all(word in where for word in words):
        return True
    # "Cyber Security Agency of Singapore" and "CSA Singapore" both stand for csa.gov.sg.
    parts = {part for part in re.split(r"[^\w-]+", where) if len(part) >= 3 and part not in GENERIC}
    initials = "".join(w[0] for w in _words(name) if w not in {"of", "the", "and", "for"})
    acronyms = {word.casefold() for word in re.findall(r"\b[A-Z]{3,}\b", name)}
    return any(part in initials or part in acronyms for part in parts - {"gov", "edu"})


def _words(name: str) -> list[str]:
    return re.findall(r"\w+", name.casefold())


def status_of(trail: Trail) -> str:
    """What the texts together say. Rules decide this, and none of them says that it is true."""
    texts = trail.appearances
    if not texts:
        return "not_found"
    if all(one.stance == "mention" for one in texts):
        return "not_assessed"
    official = [one for one in texts if one.official]
    # An authority that passes on a report, or says "reportedly", has not confirmed it.
    confirmed = any(o.stance == "support" and o.basis == "own" and not o.hedged for o in official)
    denied = any(one.stance == "deny" for one in official)
    doubted = any(one.stance == "question" for one in official)
    if denied and any(one.official and one.stance == "support" for one in texts):
        return "disputed"
    if denied:
        return "denied"
    if doubted or any(one.stance == "deny" for one in texts):
        return "disputed"
    if confirmed:
        return "confirmed"
    if len(trail.own) >= 2 and any(one.reliability in "AB" for one in trail.own):
        return "corroborated"
    return "unconfirmed" if any(one.stance == "support" for one in texts) else "not_claimed"


def build(claim: str, found: list[Appearance], known: dict | None = None) -> Trail:
    """The whole trail. A repeated check adds what it found to what was known."""
    old = [Appearance(**raw) for raw in (known or {}).get("appearances", [])]
    for one in old:
        one.new, one.item = False, 0
    urls = {one.url for one in old}
    for one in found:
        one.new = known is not None and one.url not in urls
    trail = Trail(claim, appearances=[*old, *(one for one in found if one.url not in urls)])
    connect(trail.appearances)
    trail.status = status_of(trail)
    if known:
        trail.before = known["status"]
        trail.earlier = bool(trail.first and trail.first.new and known.get("first"))
    return trail


def remember(trail: Trail) -> dict:
    return {
        "status": trail.status,
        "first": trail.first.url if trail.first else "",
        "appearances": [asdict(one) for one in trail.appearances[:MAX_KEPT]],
    }


def to_follow(found: list[Appearance]) -> list[str]:
    """Links to a source that a text names and that was not collected, to go one step back."""
    known, wanted = {one.url for one in found}, {}
    for one in found:
        if one.stance != "support" or one.parent:
            continue
        for link in one.links:
            place = link.split("/")[2]
            if link not in known and one.named and is_named(one.named, place):
                wanted[link] = None
    return list(wanted)[:MAX_FOLLOWED]


def date_with_archive(
    fetcher: Fetcher, trail: Trail, limits: list[str], say: Callable[[str], None]
) -> None:
    """When the Internet Archive first saw the earliest pages. It shows a date that is wrong."""
    pages = [one for one in trail.dated if not one.url.startswith("https://t.me/")]
    if pages:
        say("Checking the earliest pages in the Internet Archive")
    for one in pages[:MAX_ARCHIVE]:
        address = f"{ARCHIVE}?url={quote(one.url, safe='')}&output=json&limit=1&fl=timestamp"
        try:
            rows = fetcher.json(address, shape=list, pause=5.0)
        except FetchError as error:
            limits.append(f"Internet Archive, first copies of pages: {error}")
            return
        if len(rows) > 1:
            stamp = rows[1][0]
            one.archived = f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}"


def links_in(addresses: list[str]) -> list[str]:
    found = []
    for address in addresses:
        try:
            if address.startswith(("http://", "https://")):
                found.append(clean(address))
        except ValueError:
            continue
    return list(dict.fromkeys(found))[:40]
