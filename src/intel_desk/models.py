"""The data that moves through a report, from the task to the finished pages."""

from __future__ import annotations

import datetime as dt
import math
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .competitors import Company, Rival
    from .lookalikes import Brand, Impersonation
    from .relations import Network
    from .rumours import Trail
    from .software import Software
    from .vendors import Check, Vendor
    from .vulnerabilities import Vulnerability


@dataclass(frozen=True)
class Task:
    text: str
    language: str = "en"  # language of the report: en or he
    days: int = 30
    keywords: tuple[str, ...] = ()
    urls: tuple[str, ...] = ()
    channels: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()
    use_feeds: bool = True
    use_search: bool = True
    software: tuple[Software, ...] = ()
    companies: tuple[Company, ...] = ()  # competitors whose prices and jobs are compared
    claim: bool = False  # the text is a claim that has to be traced, not a question
    brands: tuple[Brand, ...] = ()  # your domains, to look for others that resemble them
    mapped: bool = False  # draw a map of who is connected to whom
    vendors: tuple[Vendor, ...] = ()  # companies whose public records are checked
    after: dt.datetime | None = None  # a repeated check looks back only to the one before it

    @property
    def since(self) -> dt.datetime:
        return self.after or dt.datetime.now(dt.UTC) - dt.timedelta(days=self.days)

    @property
    def window_days(self) -> int:
        """The period in whole days, for searches that accept nothing finer."""
        return math.ceil((dt.datetime.now(dt.UTC) - self.since) / dt.timedelta(days=1))


@dataclass
class Plan:
    title: str
    questions: list[str]
    keywords: list[str]
    searches: list[str]
    needed: int = 1  # how many different keywords a text must contain
    cyber: bool = False  # about digital threats, so techniques and indicators are listed


@dataclass
class Item:
    """One page, article or message, as it was when it was collected."""

    kind: str  # page, news, telegram, group
    source: str
    origin: str  # who published it: a domain or a Telegram chat
    url: str
    title: str
    text: str
    published: dt.datetime | None
    reliability: str = "F"
    excerpt_only: bool = False
    requested: bool = False  # the person or the search engine pointed at this page
    collected: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))
    sha256: str = ""
    score: float = 0.0
    number: int = 0
    same_as: int = 0  # number of the item whose text this one repeats
    links: list[str] = field(default_factory=list)  # addresses in the text
    forwarded: str = ""  # the Telegram message that this one passes on

    def as_json(self) -> dict:
        data = asdict(self)
        for key in ("published", "collected"):
            data[key] = data[key].isoformat() if data[key] else None
        return data

    @classmethod
    def from_json(cls, data: dict) -> Item:
        dates = {
            key: dt.datetime.fromisoformat(data[key]) if data[key] else None
            for key in ("published", "collected")
        }
        return cls(**(data | dates))


@dataclass(frozen=True)
class Quote:
    item: int
    text: str


@dataclass
class Finding:
    question: int
    statement: str
    kind: str  # fact, judgement or excerpt
    likelihood: str
    confidence: str
    reasoning: str
    evidence: list[Quote]
    against: list[Quote]
    credibility: int = 6
    notes: list[str] = field(default_factory=list)
    number: int = 0
    changed: str = ""  # in a watch: the day this finding last changed

    @classmethod
    def from_json(cls, data: dict) -> Finding:
        quotes = {key: [Quote(**quote) for quote in data[key]] for key in ("evidence", "against")}
        return cls(**(data | quotes))


@dataclass
class Event:
    date: str
    text: str
    quote: Quote


@dataclass
class SummaryPoint:
    text: str
    findings: list[int]
    confidence: str = ""


@dataclass
class Link:
    """A technique or a name that findings mention."""

    kind: str  # technique, malware, tool or actor
    name: str
    findings: list[int]
    id: str = ""  # of a technique
    why: str = ""


@dataclass
class Trace:
    """An address or a file fingerprint that a source names as part of an attack."""

    kind: str  # domain, url, ipv4 or sha256
    value: str
    items: list[int]


@dataclass
class Threats:
    """What a report on digital threats has in addition."""

    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    traces: list[Trace] = field(default_factory=list)


@dataclass
class Report:
    task: Task
    plan: Plan
    engine: str
    items: list[Item]
    findings: list[Finding] = field(default_factory=list)
    summary: list[SummaryPoint] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    alternatives: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    indicators: list[str] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)  # what collection could not reach
    left_out: int = 0
    seen: int = 0
    cost: float = 0.0
    created: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))
    collected: list[Item] = field(default_factory=list)  # everything read, for a watch
    network: Network | None = None
    threats: Threats = field(default_factory=Threats)
    rivals: list[Rival] = field(default_factory=list)
    trail: Trail | None = None
    impersonation: list[Impersonation] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)

    @property
    def assessed(self) -> bool:
        return self.engine != "offline"


@dataclass
class Picture:
    """What a watch knows so far. Findings and items keep their numbers from check to check."""

    plan: Plan
    findings: dict[int, Finding]
    items: dict[int, Item]  # the evidence behind the findings
    indicators: list[str]
    last_item: int = 0
    last_finding: int = 0


@dataclass
class Change:
    kind: str  # new, update, confirmation, contradiction or passage
    importance: str  # major, notable or minor
    text: str  # what is different now
    finding: Finding  # as it stands after this change
    news: list[Quote]  # the new evidence only
    before: str = ""
    confidence_before: str = ""
    indicator: str = ""  # a sign that an earlier report said to watch for
    notes: list[str] = field(default_factory=list)


@dataclass
class Update:
    """What one repeated check found, compared with the picture before it."""

    task: Task
    plan: Plan
    engine: str
    since: dt.datetime  # the check before this one
    items: list[Item]  # new items first, then the older evidence that the changes refer to
    first_item: int = 1  # items from this number on are new
    changes: list[Change] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)
    left_out: int = 0
    seen: int = 0
    cost: float = 0.0
    created: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))
    threats: Threats = field(default_factory=Threats)
    rivals: list[Rival] = field(default_factory=list)
    trail: Trail | None = None
    impersonation: list[Impersonation] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)

    @property
    def assessed(self) -> bool:
        return self.engine != "offline"

    @property
    def count(self) -> int:
        """How many things changed. Zero means that nothing is written or sent."""
        records = len(self.threats.vulnerabilities) + sum(r.news_count for r in self.rivals)
        records += self.trail.news_count if self.trail else 0
        records += sum(len(one.news) for one in self.impersonation)
        records += sum(len(one.news) for one in self.checks)
        return len(self.changes) + records

    @property
    def new_items(self) -> list[Item]:
        return [item for item in self.items if item.number >= self.first_item]
