"""What competitors show in public: prices, open jobs and launches, and what changed in them.

Jobs come from the public interfaces of job boards. Prices are read from the pricing page by the
model, and code keeps only amounts that stand in a quote from that page.
"""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from urllib.parse import quote, unquote, urljoin, urlsplit

from lxml import html

from .collect import web
from .config import Source
from .evidence import plain
from .llm import LLMError
from .models import Item
from .net import Fetcher, FetchError, clean

MAX_COMPANIES = 10
MAX_TEXT = 12_000  # characters of a pricing page that go to the model
MAX_LAUNCHES = 12
MAX_MONTHS = 13  # an older copy of a page is no use for "what changed"
FEW_JOBS = 3  # fewer than this open or close all the time
SIGNS = {"USD": "$", "EUR": "€", "GBP": "£", "ILS": "₪", "JPY": "¥", "INR": "₹", "BRL": "R$"}
ARCHIVE = "https://web.archive.org"
BLOCKS = frozenset(
    (
        "title",
        "body",
        "p",
        "div",
        "section",
        "article",
        "li",
        "ul",
        "ol",
        "dl",
        "dt",
        "dd",
        "table",
        "tr",
        "td",
    )
    + ("th", "h1", "h2", "h3", "h4", "h5", "h6", "br", "hr", "header", "footer", "main", "nav")
    + ("aside", "button", "label", "option", "form")
)
KINDS = {
    "pricing": re.compile(r"/(pricing|prices?|plans|plans-and-pricing|buy)(\.html?)?/?$", re.I),
    "updates": re.compile(
        r"/(changelog|release-notes|releases|whats-?new|what-s-new|product-updates|updates)/?$",
        re.I,
    ),
    "blog": re.compile(r"/(blog|news|newsroom)/?$", re.I),
    "careers": re.compile(
        r"/(careers?|jobs|join-us|join|open-roles|open-positions|work-with-us)(/(jobs|open-roles|"
        r"open-positions|all-jobs|positions))?/?$",
        re.I,
    ),
}
BOARDS = {
    "greenhouse": re.compile(
        r"(?:job-boards|boards|boards-api)(?:\.eu)?\.greenhouse\.io/(?:v1/boards/|"
        r"embed/job_board(?:/js)?\?for=)?([\w-]+)"
    ),
    "lever": re.compile(r"(?:jobs|api)\.lever\.co/(?:v0/postings/)?([\w.-]+)"),
    "lever-eu": re.compile(r"(?:jobs|api)\.eu\.lever\.co/(?:v0/postings/)?([\w.-]+)"),
    "ashby": re.compile(r"(?:jobs|api)\.ashbyhq\.com/(?:posting-api/job-board/)?([\w.%-]+)"),
    "smartrecruiters": re.compile(
        r"(?:careers|jobs|api)\.smartrecruiters\.com/(?:v1/companies/)?([\w-]+)"
    ),
}
NOT_A_BOARD = {"embed", "v1", "api", "static", "assets", "favicon.ico"}
MONEY = re.compile(r"[$€£₪¥₹]\s?\d|\d\s?[$€£₪]|\b(?:USD|EUR|GBP|ILS)\b", re.I)
OFFER = re.compile(r"\bfree\b|contact (?:sales|us)|custom pric|talk to|/mo\b|per month", re.I)


@dataclass(frozen=True)
class Company:
    name: str
    site: str  # domain, without www
    pages: tuple[str, ...] = ()  # addresses the person gave, for what cannot be found


@dataclass
class Price:
    plan: str
    kind: str  # paid, free or contact
    amount: str  # as a plain number, or empty
    currency: str
    period: str  # month, year, once, usage or unknown
    unit: str
    quote: str
    news: str = ""  # changed, new or gone
    before: Price | None = None

    @property
    def key(self) -> tuple[str, str, str]:
        return plain(self.plan), self.period, plain(self.unit)

    @property
    def shown(self) -> str:
        if not self.amount:
            return ""
        sign = SIGNS.get(self.currency)
        return f"{sign}{self.amount}" if sign else f"{self.amount} {self.currency}".strip()


@dataclass
class Job:
    title: str
    department: str
    location: str
    url: str
    opened: str = ""  # YYYY-MM-DD, or empty when the board does not say
    news: str = ""  # new or closed


@dataclass
class Launch:
    title: str
    url: str
    date: str
    text: str = ""


@dataclass
class Rival:
    """Everything found about one company."""

    name: str
    site: str
    price_page: str = ""
    prices: list[Price] = field(default_factory=list)
    compared_with: str = ""  # the day of the older copy of the pricing page
    board: str = ""
    jobs: list[Job] = field(default_factory=list)  # all that are open now
    moves: list[Job] = field(default_factory=list)  # opened or closed since the last look
    launches: list[Launch] = field(default_factory=list)
    price_text: str = ""
    checked: str = ""

    @property
    def price_news(self) -> list[Price]:
        return [price for price in self.prices if price.news]

    @property
    def current(self) -> list[Price]:
        return [price for price in self.prices if price.news != "gone"]

    @property
    def opened(self) -> list[Job]:
        return [job for job in self.moves if job.news == "new"]

    @property
    def closed(self) -> list[Job]:
        return [job for job in self.moves if job.news == "closed"]

    @property
    def departments(self) -> list[tuple[str, int, int]]:
        """Name, open jobs and newly opened jobs, the largest first."""
        total = Counter(job.department for job in self.jobs)
        new = Counter(job.department for job in self.opened)
        return [(name, count, new[name]) for name, count in total.most_common()]

    @property
    def news_count(self) -> int:
        return len(self.price_news) + len(self.launches) + bool(self.moves)


# The list of companies


def parse(text: str) -> list[Company]:
    """One company per line: name, site, and if needed addresses of its pages or job board."""
    found: dict[str, Company] = {}
    for line in text.splitlines():
        parts = [part.strip() for part in line.split(" #")[0].split(",") if part.strip()]
        if not parts or parts[0].startswith("#"):
            continue
        if len(parts) < 2:
            raise ValueError(f'"{parts[0][:60]}" needs a website: name, example.com')
        site = re.sub(r"^https?://", "", parts[1].lower()).split("/")[0].removeprefix("www.")
        if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", site):
            raise ValueError(f'"{parts[1][:60]}" is not a website')
        pages = []
        for page in parts[2:]:
            page = page if "://" in page else f"https://{page}"
            if not urlsplit(page).hostname:
                raise ValueError(f'"{page[:60]}" is not an address')
            pages.append(page)
        found.setdefault(site, Company(parts[0][:80], site, tuple(pages[:6])))
    if len(found) > MAX_COMPANIES:
        raise ValueError(f"list at most {MAX_COMPANIES} companies")
    return list(found.values())


def default_task(companies: tuple[Company, ...] | list[Company], language: str) -> str:
    names = ", ".join(company.name for company in companies)
    if not names:
        return ""
    if language == "he":
        return f"מה עושים המתחרים האלה עכשיו, ולאן הם הולכים: {names}?"
    return f"What are these competitors doing now, and where are they heading: {names}?"


# Pages


def page_text(markup: bytes | str) -> str:
    """The visible text, one line per block, so that "$20" and "/month" stay together."""
    tree = html.fromstring(markup)
    for gone in tree.xpath("//script|//style|//noscript|//template|//svg|//comment()"):
        if gone.getparent() is not None:  # A comment can stand outside the page itself.
            gone.drop_tree()
    for element in tree.iter():  # Line breaks in the source mean nothing. Blocks do.
        edge = "\n" if element.tag in BLOCKS else ""
        element.text = edge + re.sub(r"\s+", " ", element.text or "")
        element.tail = edge + re.sub(r"\s+", " ", element.tail or "")
    lines = (" ".join(line.split()) for line in tree.text_content().splitlines())
    return "\n".join(line for line in lines if line)


def price_lines(text: str, around: int = 6) -> str:
    """The parts of a pricing page that speak of money. Long lists of features are left out."""
    lines = text.splitlines()
    wanted: set[int] = set()
    for number, line in enumerate(lines):
        if MONEY.search(line) or OFFER.search(line):
            wanted.update(range(max(0, number - around), number + 4))
    kept = list(dict.fromkeys(line for n, line in enumerate(lines) if n in wanted))
    return "\n".join(kept)[:MAX_TEXT]


def _links(markup: bytes, base: str) -> list[str]:
    try:
        tree = html.fromstring(markup)
    except (ValueError, html.etree.ParserError):
        return []
    found = []
    for address in tree.xpath("//a/@href"):
        try:
            found.append(urljoin(base, address.strip()).split("#")[0].split("?")[0])
        except ValueError:
            continue
    return list(dict.fromkeys(found))


def _feeds(markup: bytes, base: str) -> list[str]:
    try:
        tree = html.fromstring(markup)
    except (ValueError, html.etree.ParserError):
        return []
    named = tree.xpath('//link[@type="application/rss+xml" or @type="application/atom+xml"]/@href')
    linked = [a for a in tree.xpath("//a/@href") if re.search(r"(rss|atom|feed)(\.xml)?/?$", a)]
    return list(dict.fromkeys(urljoin(base, address) for address in [*named, *linked]))


def find_board(text: str) -> tuple[str, str]:
    """The job board that a page links to: its kind and the company's name there."""
    for kind, pattern in BOARDS.items():
        names = [n for n in pattern.findall(text) if n.lower() not in NOT_A_BOARD]
        if names:
            return kind, unquote(Counter(names).most_common(1)[0][0])
    return "", ""


# Prices


def number(text: str) -> Decimal | None:
    """1,200.50 and 1.200,50 and 0.00005 as numbers."""
    text = text.strip().replace(" ", "").strip(".,")
    if not re.fullmatch(r"\d[\d.,]*", text):
        return None
    last = max(text.rfind("."), text.rfind(","))
    if last >= 0:
        sign, tail = text[last], text[last + 1 :]
        thousands = len(tail) == 3 and text.count(sign) >= 1 and not text.startswith("0")
        if thousands and (sign == "," or text.count(sign) > 1):
            text = re.sub(r"[.,]", "", text)
        else:
            text = re.sub(r"[.,]", "", text[:last]) + "." + tail
    try:
        return Decimal(text)
    except InvalidOperation:
        return None


def checked_price(raw: dict, text: str) -> Price | None:
    """A price as the model read it, if the page really says so."""
    page, words = plain(text), plain(raw["quote"])
    if len(words) < 3 or words not in page or plain(raw["plan"]) not in page:
        return None
    price = Price(
        raw["plan"].strip()[:80],
        raw["kind"],
        "",
        raw["currency"].strip().upper()[:3],
        raw["period"],
        raw["unit"].strip()[:60],
        raw["quote"].strip()[:300],
    )
    if price.kind != "paid":
        price.currency = ""
        return price
    amount = number(raw["amount"])
    if amount is None or amount not in [number(n) for n in re.findall(r"\d[\d.,]*", words)]:
        return None
    sign = SIGNS.get(price.currency, price.currency)
    if plain(sign) not in page and price.currency.casefold() not in page:
        return None
    shown = format(amount, "f")
    price.amount = shown.rstrip("0").rstrip(".") if re.search(r"\.\d*0$|\.0*$", shown) else shown
    if re.fullmatch(r"\d+\.\d", price.amount):
        price.amount += "0"
    return price


def compare_prices(
    now: list[Price], then: list[Price], now_text: str, then_text: str
) -> list[Price]:
    """Mark what changed. A plan is only new or gone if the other page does not name it at all."""
    before = {price.key: price for price in then}
    result = []
    for price in now:
        old = before.get(price.key)
        if old and (old.kind, old.amount, old.currency) != (
            price.kind,
            price.amount,
            price.currency,
        ):
            price.news, price.before = "changed", old
        elif not old and then and not _names(then_text, price.plan):
            price.news = "new"
        result.append(price)
    for old in then if now else []:
        if not _names(now_text, old.plan):
            old.news = "gone"
            result.append(old)
    return result


def _names(text: str, plan: str) -> bool:
    return bool(re.search(rf"(?<!\w){re.escape(plain(plan))}(?!\w)", plain(text)))


# Jobs


def read_board(fetcher: Fetcher, kind: str, name: str) -> tuple[str, list[Job]]:
    """The address of a board for people, and its open jobs."""
    name = quote(name)
    if kind == "greenhouse":
        data = fetcher.json(f"https://boards-api.greenhouse.io/v1/boards/{name}/jobs?content=true")
        return f"https://job-boards.greenhouse.io/{name}", [
            Job(
                raw["title"],
                _first(raw.get("departments"), "name"),
                (raw.get("location") or {}).get("name") or "",
                raw.get("absolute_url") or "",
                (raw.get("first_published") or "")[:10],
            )
            for raw in data.get("jobs", [])
            if raw.get("internal_job_id", True)  # Without one it only collects interest.
        ]
    if kind == "ashby":
        data = fetcher.json(f"https://api.ashbyhq.com/posting-api/job-board/{name}")
        return f"https://jobs.ashbyhq.com/{name}", [
            Job(
                raw["title"],
                raw.get("department") or raw.get("team") or "",
                raw.get("location") or "",
                raw.get("jobUrl") or "",
                (raw.get("publishedAt") or "")[:10],
            )
            for raw in data.get("jobs", [])
            if raw.get("isListed", True)
        ]
    if kind in {"lever", "lever-eu"}:
        host = "eu.lever.co" if kind == "lever-eu" else "lever.co"
        rows = fetcher.json(f"https://api.{host}/v0/postings/{name}?mode=json", shape=list)
        jobs = []
        for raw in rows:
            groups, stamp = raw.get("categories") or {}, raw.get("createdAt")
            day = f"{dt.datetime.fromtimestamp(stamp / 1000, dt.UTC):%Y-%m-%d}" if stamp else ""
            department = groups.get("department") or groups.get("team") or ""
            place, link = groups.get("location") or "", raw.get("hostedUrl") or ""
            jobs.append(Job(raw["text"], department, place, link, day))
        return f"https://jobs.{host}/{name}", jobs
    base = f"https://api.smartrecruiters.com/v1/companies/{name}/postings"
    jobs = []
    for start in range(0, 1000, 100):
        data = fetcher.json(f"{base}?limit=100&offset={start}")
        for raw in data.get("content", []):
            place = raw.get("location") or {}
            where = ", ".join(v for k in ("city", "country") if (v := place.get(k)))
            link = f"https://jobs.smartrecruiters.com/{name}/{raw['id']}"
            department = (raw.get("department") or {}).get("label") or ""
            day = (raw.get("releasedDate") or "")[:10]
            jobs.append(Job(raw["name"], department, where, link, day))
        if start + 100 >= data.get("totalFound", 0):
            break
    return f"https://careers.smartrecruiters.com/{name}", jobs


def _first(rows: list[dict] | None, key: str) -> str:
    return (rows[0].get(key) or "") if rows else ""


def compare_jobs(jobs: list[Job], known: dict[str, list[str]] | None, since: str) -> list[Job]:
    """Jobs that opened or closed since the last look, or since the start of the period."""
    if known is None:
        moves = [job for job in jobs if job.opened and job.opened >= since]
        for job in moves:
            job.news = "new"
        return moves
    now = {job.url: job for job in jobs}
    opened = [job for url, job in now.items() if url not in known]
    closed = [Job(*known[url], url, "", "closed") for url in known if url not in now]
    new_area = {j.department for j in opened} - {row[1] for row in known.values()}
    if len(opened) + len(closed) < FEW_JOBS and not new_area:
        return []
    for job in opened:
        job.news = "new"
    return [*opened, *closed]


# All together


class Lookup:
    def __init__(
        self,
        fetcher: Fetcher,
        since: dt.datetime,
        limits: list[str],
        say: Callable[[str], None] = lambda text: None,
        read_prices: Callable[[str, str, str], tuple[list[dict], list[dict]]] | None = None,
    ):
        self.fetcher, self.since, self.limits, self.say = fetcher, since, limits, say
        self.read_prices = read_prices  # name, text now, text then -> rows now, rows then

    def find(self, companies: list[Company], known: dict[str, dict] | None = None) -> list[Rival]:
        """Look at every company. A repeated check passes what it knew."""
        found = []
        for company in companies:
            self.say(f"Looking at {company.name}: prices, jobs and launches")
            before = None if known is None else known.get(company.site, {})
            found.append(self._one(company, before))
        return found

    def _one(self, company: Company, known: dict | None) -> Rival:
        rival = Rival(company.name, company.site, checked=f"{dt.datetime.now(dt.UTC):%Y-%m-%d}")
        pages, board, feeds = self._discover(company)
        self._prices(rival, pages.get("pricing", ""), known)
        self._jobs(rival, board, known)
        self._launches(rival, feeds, pages, known)
        return rival

    def _note(self, rival: Rival | Company, text: object) -> None:
        self.limits.append(f"{rival.name}: {text}")

    def _open(self, url: str) -> bytes:
        response = self.fetcher.get(url)
        kind = response.headers.get("content-type", "").split(";")[0].strip()
        if kind not in {"text/html", "application/xhtml+xml", ""} or not response.content.strip():
            raise FetchError("not a web page")
        return response.content

    def _discover(self, company: Company) -> tuple[dict[str, str], tuple[str, str], list[str]]:
        """The pages for prices, updates and jobs, and the job board, from links on the site."""
        pages: dict[str, str] = {}
        feeds: list[str] = []
        board = find_board(" ".join(company.pages))
        for url in company.pages:
            kind = next((k for k, p in KINDS.items() if p.search(urlsplit(url).path)), "")
            if kind:
                pages[kind] = url
            elif re.search(r"(rss|atom|feed|\.xml)", url):
                feeds.append(url)
        home = f"https://{company.site}/"
        try:
            markup = self._open(home)
        except FetchError as error:
            if not pages and not board[0]:
                self._note(company, f"the home page: {error}")
            markup = b""
        board = board if board[0] else find_board(markup.decode("utf-8", "replace"))
        inside = [url for url in _links(markup, home) if self._belongs(url, company)]
        for kind, pattern in KINDS.items():
            matches = [url for url in inside if pattern.search(urlsplit(url).path)]
            if matches:
                pages.setdefault(kind, min(matches, key=len))
        pages.setdefault("pricing", f"https://{company.site}/pricing")

        looked, following = set(), [pages["careers"]] if "careers" in pages else []
        while following and not board[0] and len(looked) < 3:
            url = following.pop(0)
            looked.add(url)
            try:
                markup_there = self._open(url)
            except FetchError:
                continue
            board = find_board(markup_there.decode("utf-8", "replace"))
            following += [
                link
                for link in _links(markup_there, url)
                if self._belongs(link, company)
                and KINDS["careers"].search(urlsplit(link).path)
                and link not in looked
            ]
        for kind in ("updates", "blog"):
            if feeds or kind not in pages:
                continue
            try:
                feeds = _feeds(self._open(pages[kind]), pages[kind])
            except FetchError:
                continue
        return pages, board, feeds or _feeds(markup, home)

    @staticmethod
    def _belongs(url: str, company: Company) -> bool:
        host = web.domain_of(url)
        return host == company.site or host.endswith(f".{company.site}")

    def _prices(self, rival: Rival, url: str, known: dict | None) -> None:
        try:
            text = price_lines(page_text(self._open(url)))
        except (FetchError, ValueError, html.etree.ParserError) as error:
            self._note(rival, f"the pricing page {url}: {error}")
            return
        if not MONEY.search(text):
            self._note(rival, f"no prices in the text of {url}")
            return
        rival.price_page, rival.price_text = url, text
        then = ""
        if known is None:
            then, rival.compared_with = self._older(rival, url)
        elif known.get("prices"):
            then, rival.compared_with = known["prices"], known.get("checked", "")
            if plain(then) == plain(text):
                return
        if self.read_prices is None:
            return
        try:
            rows_now, rows_then = self.read_prices(rival.name, text, then)
        except LLMError as error:
            rival.price_text = ""  # Nothing was compared, so the next check looks again.
            self._note(rival, f"prices: {error}")
            return
        now = [price for raw in rows_now if (price := checked_price(raw, text))]
        old = [price for raw in rows_then if (price := checked_price(raw, then))]
        lost = len(rows_now) + len(rows_then) - len(now) - len(old)
        if lost:
            self._note(rival, f"{lost} prices did not match the page and were left out")
        rival.prices = compare_prices(now, old, text, then)

    def _older(self, rival: Rival, url: str) -> tuple[str, str]:
        """The pricing page as the Internet Archive saved it around the start of the period."""
        search = (
            f"{ARCHIVE}/cdx/search/cdx?url={quote(url, safe='')}&output=json&limit=-1"
            f"&fl=timestamp,original&filter=statuscode:200&to={self.since:%Y%m%d}"
        )
        try:
            rows = self.fetcher.json(search, shape=list, pause=5.0)
            if len(rows) < 2:
                raise FetchError("no copy from before this period")
            stamp, original = rows[-1]
            day = dt.datetime.strptime(stamp[:8], "%Y%m%d").replace(tzinfo=dt.UTC)
            if self.since - day > dt.timedelta(days=31 * MAX_MONTHS):
                raise FetchError(f"the newest copy from before this period is from {day:%Y-%m-%d}")
            copy = self.fetcher.get(f"{ARCHIVE}/web/{stamp}id_/{original}", robots=False, pause=5.0)
            text = price_lines(page_text(copy.content))
        except (FetchError, ValueError, html.etree.ParserError) as error:
            self._note(rival, f"older prices from the Internet Archive: {error}")
            return "", ""
        return text, f"{day:%Y-%m-%d}"

    def _jobs(self, rival: Rival, board: tuple[str, str], known: dict | None) -> None:
        if not board[0]:
            self._note(rival, "no job board was found. Add its address to the list")
            return
        try:
            rival.board, rival.jobs = read_board(self.fetcher, *board)
        except (FetchError, KeyError, TypeError, AttributeError) as error:
            reason = error if isinstance(error, FetchError) else "the answer could not be read"
            self._note(rival, f"the job board: {reason}")
            return
        before = None if known is None or "jobs" not in known else known["jobs"]
        rival.moves = compare_jobs(rival.jobs, before, f"{self.since:%Y-%m-%d}")

    def _launches(
        self, rival: Rival, feeds: list[str], pages: dict[str, str], known: dict | None
    ) -> None:
        entries, seen = [], set((known or {}).get("launches", []))
        for url in feeds[:2]:
            try:
                entries = web.read_feed(self.fetcher, Source(rival.name, url))
            except FetchError as error:
                self._note(rival, f"the feed {url}: {error}")
                continue
            break
        if not entries:
            where = pages.get("updates") or pages.get("blog")
            self._note(rival, f"no feed of launches was found{f' on {where}' if where else ''}")
        for entry in entries:
            if entry.published and entry.published >= self.since and entry.url not in seen:
                day = f"{entry.published:%Y-%m-%d}"
                rival.launches.append(Launch(entry.title, clean(entry.url), day, entry.text))
        rival.launches = sorted(rival.launches, key=lambda one: one.date, reverse=True)
        if len(rival.launches) > MAX_LAUNCHES:
            self._note(rival, f"only the newest {MAX_LAUNCHES} announcements are listed")
        rival.launches = rival.launches[:MAX_LAUNCHES]


def remember(rival: Rival, known: dict) -> dict:
    """What the next check compares with. What could not be read this time stays as it was."""
    kept = dict(known)
    if rival.price_text:
        kept |= {"prices": rival.price_text, "checked": rival.checked}
    # A few moves are not reported yet, so they are kept for the next comparison.
    if rival.board and (rival.moves or "jobs" not in known):
        kept["jobs"] = {j.url: [j.title, j.department, j.location] for j in rival.jobs}
    links = [launch.url for launch in rival.launches]
    kept["launches"] = [*known.get("launches", []), *links][-200:]
    return kept


def as_items(rivals: list[Rival], update: bool = False) -> list[Item]:
    """The records as evidence, so that the analyst can quote them.

    A company is the best source for its own prices and jobs, but not for how good a launch is.
    """
    now = dt.datetime.now(dt.UTC)
    items = []

    def add(kind: str, rival: Rival, url: str, title: str, text: str, when, letter: str) -> None:
        item = Item(kind, rival.name, rival.site, url, title, text, when, letter)
        item.requested = True
        items.append(item)

    for rival in rivals:
        news = rival.price_news
        if rival.price_page and (news or not update):
            lines = [_describe(price, rival) for price in news]
            text = "\n".join([*lines, f"The pricing page on {rival.checked}:", rival.price_text])
            url = f"{rival.price_page}#prices-{rival.checked}"
            add("record", rival, url, f"{rival.name}: prices", text, now, "A")
        if rival.jobs and (rival.moves or not update):
            url = f"{rival.board}#jobs-{rival.checked}"
            text = _describe_jobs(rival, update)
            add("record", rival, url, f"{rival.name}: open jobs", text, now, "A")
        for launch in rival.launches[:6]:
            when = dt.datetime.fromisoformat(launch.date).replace(hour=12, tzinfo=dt.UTC)
            text = launch.text or launch.title
            add("record", rival, launch.url, launch.title, text, min(when, now), "B")
    return items


def _describe(price: Price, rival: Rival) -> str:
    if price.news == "changed":
        return (
            f'{price.plan}: the page said "{price.before.quote}" on {rival.compared_with} and '
            f'says "{price.quote}" on {rival.checked}.'
        )
    if price.news == "new":
        return f"{price.plan}: this plan was not on the page on {rival.compared_with}."
    return f"{price.plan}: this plan was on the page on {rival.compared_with} and is gone now."


def _describe_jobs(rival: Rival, update: bool) -> str:
    areas = "; ".join(f"{name or 'no department'}: {n}" for name, n, _ in rival.departments)
    lines = [
        f"{rival.name} has {len(rival.jobs)} open jobs on its job board on {rival.checked}.",
        f"Open jobs by department: {areas}.",
    ]
    word = "since the last check" if update else "in this period"
    for label, jobs in (("Opened", rival.opened), ("Closed", rival.closed)):
        if jobs:
            listed = "\n".join(
                f"- {job.title} ({', '.join(filter(None, (job.department, job.location)))})"
                for job in jobs[:40]
            )
            lines.append(f"{label} {word}: {len(jobs)}\n{listed}")
    return "\n".join(lines)
