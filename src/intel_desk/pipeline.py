"""One report from start to finish: plan, collect, select, assess, write."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import competitors, lookalikes, rumours, vendors
from .analyst import Analyst, OfflineAnalyst, ScopeError
from .collect import telegram_account, telegram_public, web
from .config import Source, Sources
from .evidence import added_text, hits, mark_copies, redact, select
from .labels import LABELS
from .llm import LLMError
from .models import Item, Picture, Plan, Report, Task, Update
from .net import Fetcher, FetchError, clean
from .output import save
from .threats import traces
from .vulnerabilities import Lookup, Vulnerability, as_items, changes

MAX_PAGES = 40
MAX_SEEN = 8000


class RunError(Exception):
    """The report could not be made. The message is shown to the person."""


@dataclass
class Memory:
    """What a watch has already read, so that a check looks at new material only."""

    seen: list[str] = field(default_factory=list)
    pages: dict[str, str] = field(default_factory=dict)  # last text of the pages asked for

    vulnerabilities: dict[str, list[str]] = field(default_factory=dict)  # urgency, exploited

    companies: dict[str, dict] = field(default_factory=dict)  # prices, jobs, launches by site

    trail: dict = field(default_factory=dict)  # what is known about a claim

    lookalikes: dict[str, dict] = field(default_factory=dict)  # level by name, for each domain

    vendors: dict[str, dict] = field(default_factory=dict)  # records by domain

    def add_vendors(self, found: list[vendors.Check]) -> None:
        for one in found:
            known = self.vendors.get(one.vendor.domain, {})
            self.vendors[one.vendor.domain] = vendors.remember(one, known)

    def add_lookalikes(self, found: list[lookalikes.Impersonation]) -> None:
        for one in found:
            known = self.lookalikes.get(one.brand.domain, {})
            self.lookalikes[one.brand.domain] = lookalikes.remember(one, known)

    def add_rivals(self, found: list[competitors.Rival]) -> None:
        for rival in found:
            known = self.companies.get(rival.site, {})
            self.companies[rival.site] = competitors.remember(rival, known)

    def add_vulnerabilities(self, found: list[Vulnerability]) -> None:
        self.vulnerabilities |= {v.key: [v.urgency, v.exploited] for v in found}

    def unseen(self, raw: list[Item]) -> list[Item]:
        seen = set(self.seen)
        found = []
        for item in raw:
            before = self.pages.get(item.url)
            if before is not None:  # A page that is followed counts as new where it changed.
                added = added_text(before, redact(item.text.strip()))
                if added and not item.excerpt_only:
                    found.append(replace(item, text=added, published=item.collected))
            elif item.url.rstrip("/") not in seen:
                found.append(item)
        return found

    def add(self, raw: list[Item], chosen: list[Item], plan: Plan, urls: tuple = ()) -> None:
        """Remember what was read. A match that did not fit in this check stays for the next."""
        taken = {item.url for item in chosen}
        followed = {clean(url) for url in urls} | set(self.pages)
        for item in raw:
            if item.url in followed and not item.excerpt_only:
                self.pages[item.url] = redact(item.text.strip())
            matches = hits(f"{item.title}\n{item.text}", plan.keywords) >= plan.needed
            if item.url in taken or item.same_as or not matches:
                self.seen.append(item.url.rstrip("/"))
        self.seen = list(dict.fromkeys(reversed(self.seen)))[:MAX_SEEN][::-1]


def new_folder(output: Path, task: Task) -> Path:
    """A folder such as 2026-12-27-0930-npm-attacks. The name is safe to use in a web address."""
    words = re.findall(r"[a-z0-9]+", task.text.lower())
    slug = "-".join(words)[:40].strip("-") or "report"
    base = f"{dt.datetime.now():%Y-%m-%d-%H%M}-{slug}"
    for number in range(1, 1000):
        folder = output / (base if number == 1 else f"{base}-{number}")
        try:
            folder.mkdir(parents=True)
        except FileExistsError:
            continue
        return folder
    raise RunError("no free folder name")


class State:
    """Progress in run.json, so that the web page and the control center can follow a report."""

    def __init__(
        self,
        folder: Path,
        task: Task,
        say: Callable[[str], None] = lambda text: None,
        watch: str = "",
    ):
        self.path = folder / "run.json"
        self.say = say
        self.data = {
            "id": folder.name,
            "title": task.text[:120],
            "language": task.language,
            "state": "running",
            "watch": watch,
            "started": dt.datetime.now(dt.UTC).isoformat(),
            "steps": [],
        }
        self._save()

    def step(self, text: str) -> None:
        self.data["steps"].append(text)
        self._save()
        self.say(text)

    def finish(self, state: str, **more) -> None:
        self.data |= {"state": state, "finished": dt.datetime.now(dt.UTC).isoformat(), **more}
        self._save()

    def _save(self) -> None:
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")
        temporary.replace(self.path)


@dataclass
class Desk:
    sources: Sources
    fetcher: Fetcher
    analyst: Analyst | OfflineAnalyst
    session: Path = Path("telegram-session/account")

    def run(self, task: Task, folder: Path, state: State) -> Report:
        report = self._guard(state, lambda: self._report(task, folder, state))
        state.finish(
            "done",
            title=report.plan.title,
            assessed=report.assessed,
            findings=len(report.findings),
            items=len(report.items),
            cost=report.cost,
        )
        return report

    def check(
        self,
        task: Task,
        picture: Picture,
        memory: Memory,
        folder: Path,
        state: State,
        since: dt.datetime,
    ) -> Update:
        """Collect again, and write down only what changed since the last check."""
        update = self._guard(
            state, lambda: self._update(task, picture, memory, folder, state, since)
        )
        state.finish(
            "done",
            title=update.plan.title,
            assessed=update.assessed,
            changes=update.count,
            items=len(update.new_items),
            cost=update.cost,
        )
        return update

    def _guard(self, state: State, work: Callable):
        try:
            return work()
        except (ScopeError, LLMError, RunError) as error:
            state.finish("failed", error=str(error), cost=self.analyst.cost)
            raise RunError(str(error)) from error
        except Exception:
            state.finish("failed", error="Unexpected error. See the program's log.")
            raise

    def _report(self, task: Task, folder: Path, state: State) -> Report:
        state.step("Planning the collection")
        plan = self.analyst.plan(task)
        limits: list[str] = []
        found = self._vulnerabilities(task, limits, state)
        rivals = self._rivals(task, limits, state)
        fakes = self._lookalikes(task, limits, state)
        checks = self._vendors(task, limits, state)
        raw = as_items(found) + competitors.as_items(rivals) + lookalikes.as_items(fakes)
        raw += vendors.as_items(checks, LABELS[task.language])
        raw += self._collect(task, plan, limits, state)
        items = select(raw, task, plan.keywords, needed=plan.needed)
        state.step(f"Collected {len(raw)} items, kept {len(items)} that fit the task")
        undated = sum(item.published is None for item in items)
        if undated:
            limits.append(f"{undated} of {len(items)} items have no date and may be older")
        report = Report(task, plan, self.analyst.name, items, limits=limits, seen=len(raw))
        report.trail = self._trail(task, plan, items, limits, state)
        if items:
            state.step("Writing and checking the assessment")
            self.analyst.assess(report)
        report.threats.vulnerabilities = found
        report.rivals = rivals
        report.impersonation = fakes
        report.checks = checks
        if plan.cyber:
            state.step("Listing techniques and technical traces")
            # Of all the texts that were collected, only those behind a finding are on the subject.
            cited = {q.item for f in report.findings for q in f.evidence}
            report.threats.traces = traces([i for i in items if i.number in cited])
            self.analyst.link(report, [f for f in report.findings if f.kind != "excerpt"])
        if task.mapped and items:
            state.step("Mapping who is connected to whom")
            self.analyst.connect(report)
        report.cost = self.analyst.cost
        report.collected = raw
        save(report, folder)
        return report

    def _update(
        self,
        task: Task,
        picture: Picture,
        memory: Memory,
        folder: Path,
        state: State,
        since: dt.datetime,
    ) -> Update:
        plan, limits = picture.plan, []
        found = self._vulnerabilities(task, limits, state)
        news = changes(found, memory.vulnerabilities)
        rivals = self._rivals(task, limits, state, memory.companies)
        fakes = self._lookalikes(task, limits, state, memory.lookalikes)
        raw = as_items(news) + competitors.as_items(rivals, update=True)
        raw += lookalikes.as_items(fakes, update=True)
        checks = self._vendors(task, limits, state, memory.vendors)
        raw += vendors.as_items(checks, LABELS[task.language], update=True)
        raw += self._collect(task, plan, limits, state)
        looked = any(r.price_page or r.board for r in rivals) or any(f.complete for f in fakes)
        looked = looked or any(check.records for check in checks)
        if not raw and not found and not looked:
            raise RunError("no source could be read: " + "; ".join(limits[:3]))
        known = list(picture.items.values())
        first = picture.last_item + 1
        fresh = memory.unseen(raw)
        items = select(fresh, task, plan.keywords, needed=plan.needed, known=known, first=first)
        state.step(f"Collected {len(raw)} items, {len(items)} are new and fit the task")
        update = Update(
            task, plan, self.analyst.name, since, items, first, limits=limits, seen=len(raw)
        )
        update.trail = self._trail(task, plan, items, limits, state, memory.trail)
        if items:
            state.step("Comparing them with what was known")
            self.analyst.compare(update, picture)
        update.threats.vulnerabilities = news
        update.rivals = [rival for rival in rivals if rival.news_count]
        update.impersonation = [one for one in fakes if one.news]
        update.checks = [one for one in checks if one.news]
        if plan.cyber and update.changes:
            state.step("Listing techniques and technical traces")
            self.analyst.link(update, [c.finding for c in update.changes if c.kind != "passage"])
        memory.add(raw, items, plan, task.urls)
        memory.add_vulnerabilities(found)
        memory.add_rivals(rivals)
        memory.add_lookalikes(fakes)
        memory.add_vendors(checks)
        if update.trail:
            memory.trail = rumours.remember(update.trail)
        update.cost = self.analyst.cost
        if update.count:
            findings = [change.finding for change in update.changes]
            cited = {q.item for f in findings for q in (*f.evidence, *f.against)}
            update.items = items + [item for item in known if item.number in cited]
            if plan.cyber:
                quoted = {q.item for c in update.changes for q in c.news}
                update.threats.traces = traces([i for i in items if i.number in quoted])
            save(update, folder)
        return update

    def _vulnerabilities(self, task: Task, limits: list[str], state: State) -> list[Vulnerability]:
        if not task.software:
            return []
        lookup = Lookup(self.fetcher, task.since.date(), limits, state.step)
        return lookup.find(list(task.software))

    def _trail(
        self,
        task: Task,
        plan: Plan,
        items: list[Item],
        limits: list[str],
        state: State,
        known: dict | None = None,
    ) -> rumours.Trail | None:
        """Who said it first and who repeats whom. Follows named sources one step further back."""
        if not task.claim:
            return None
        found = self._appearances(task, items, limits, state) if items else []
        rumours.connect(found)
        links = rumours.to_follow(found)
        if links and self.analyst.trace:
            state.step(f"Following {len(links)} links to the sources that are named")
            pages = [{"url": url, "requested": True} for url in links]
            more = [i for i in self._open_pages(pages, limits, state) if i.text.strip()]
            more = [i for i in more if hits(f"{i.title}\n{i.text}", plan.keywords)]
            for number, item in enumerate(more, max(i.number for i in items) + 1):
                item.number = number
                item.title, item.text = redact(item.title.strip()), redact(item.text.strip())
                item.sha256 = hashlib.sha256(item.text.encode()).hexdigest()
            if more:
                items += more
                mark_copies(items)
                found += self._appearances(task, more, limits, state)
        trail = rumours.build(task.text, found, known)
        rumours.date_with_archive(self.fetcher, trail, limits, state.step)
        return trail

    def _appearances(
        self, task: Task, items: list[Item], limits: list[str], state: State
    ) -> list[rumours.Appearance]:
        state.step("Tracing the claim through the texts")
        numbered = {item.number: item for item in items}
        raw: dict[int, dict] | None = None
        if self.analyst.trace:
            try:
                raw = self.analyst.trace(task, items)
            except LLMError as error:
                limits.append(f"Tracing the claim: {error}")
        found = []
        for number, item in numbered.items():
            if raw is not None and number not in raw:
                continue
            one = rumours.appearance(item, raw[number] if raw is not None else None, numbered)
            if one:
                found.append(one)
        return found

    def _rivals(
        self, task: Task, limits: list[str], state: State, known: dict | None = None
    ) -> list[competitors.Rival]:
        if not task.companies:
            return []
        lookup = competitors.Lookup(
            self.fetcher, task.since, limits, state.step, self.analyst.prices
        )
        return lookup.find(list(task.companies), known)

    def _lookalikes(
        self, task: Task, limits: list[str], state: State, known: dict | None = None
    ) -> list[lookalikes.Impersonation]:
        if not task.brands:
            return []
        lookup = lookalikes.Lookup(self.fetcher, task.since, limits, state.step)
        return lookup.find(list(task.brands), known)

    def _vendors(
        self, task: Task, limits: list[str], state: State, known: dict | None = None
    ) -> list[vendors.Check]:
        if not task.vendors:
            return []
        return vendors.Lookup(self.fetcher, limits, state.step).find(list(task.vendors), known)

    def _collect(self, task: Task, plan: Plan, limits: list[str], state: State) -> list[Item]:
        items: list[Item] = []
        to_open: list[dict] = [{"url": url, "requested": True} for url in task.urls]

        if task.use_feeds and self.sources.feeds:
            state.step(f"Reading {len(self.sources.feeds)} news feeds")
            for feed in self.sources.feeds:
                try:
                    entries = web.read_feed(self.fetcher, feed)
                except FetchError as error:
                    limits.append(f"{feed.name}: {error}")
                    continue
                for entry in entries:
                    if entry.published and entry.published < task.since:
                        continue
                    items.append(entry)
                    if hits(f"{entry.title}\n{entry.text}", plan.keywords) >= plan.needed:
                        to_open.append(
                            {
                                "url": entry.url,
                                "source": entry.source,
                                "title": entry.title,
                                "published": entry.published,
                                "reliability": entry.reliability,
                            }
                        )
        if task.use_search:
            state.step("Searching the web")
            to_open += self._search(task, plan, limits)
        items += self._open_pages(to_open, limits, state)

        channels = {telegram_name(c.name): c for c in self.sources.channels}
        for name in task.channels:
            channels.setdefault(telegram_name(name), Source(name))
        for channel in channels.values():
            state.step(f"Reading the Telegram channel {channel.name}")
            if task.claim:  # A claim can be older than the messages that are read below.
                items += self._older_messages(channel, plan, limits)
            try:
                found, complete = telegram_public.read_channel(
                    self.fetcher, channel.name, task.since, channel.reliability
                )
                for item in found:  # A publisher's channel and website are one source.
                    if channel.site and item.origin == f"t.me/{telegram_name(channel.name)}":
                        item.origin = channel.site
                items += found
                if not complete:
                    limits.append(f"Telegram, {channel.name}: only the latest messages were read")
                if not found:
                    limits.append(f"Telegram, {channel.name}: no messages in this period")
            except FetchError as error:
                limits.append(f"Telegram, {channel.name}: {error}")

        groups = {telegram_name(g.name): (g.name, g.reliability) for g in self.sources.groups}
        for name in task.groups:
            groups.setdefault(telegram_name(name), (name, "F"))
        if groups:
            state.step(f"Reading {len(groups)} Telegram groups with your account")
            wanted = list(groups.values())
            try:
                found, missing = telegram_account.read_groups(self.session, wanted, task.since)
                items += found
                limits += [f"Telegram, {n}: your account does not belong to it" for n in missing]
            except FetchError as error:
                limits.append(f"Telegram groups: {error}")
        return items

    def _older_messages(self, channel: Source, plan: Plan, limits: list[str]) -> list[Item]:
        found: list[Item] = []
        for words in plan.searches[:3]:
            try:
                found += telegram_public.search_channel(
                    self.fetcher, channel.name, words, channel.reliability
                )
            except FetchError as error:
                limits.append(f"Telegram, search in {channel.name}: {error}")
                break
        return found

    def _search(self, task: Task, plan: Plan, limits: list[str]) -> list[dict]:
        found: list[dict] = []
        if plan.searches:
            try:
                results = self.analyst.search(plan, task)
                found += [{**result, "requested": True} for result in results]
            except LLMError as error:
                limits.append(f"Web search through OpenRouter: {error}")
        for name, search in (
            ("GDELT news search", web.search_gdelt),
            ("Hacker News search", web.search_hacker_news),
        ):
            for query in plan.searches[:3]:
                try:
                    found += search(self.fetcher, query, task.window_days)
                except FetchError as error:
                    limits.append(f"{name}: {error}")
                    break
        return found

    def _open_pages(self, to_open: list[dict], limits: list[str], state: State) -> list[Item]:
        unique: dict[str, dict] = {}
        for page in to_open:
            try:
                page["url"] = clean(page["url"])
            except ValueError:
                continue
            if page["url"]:
                unique.setdefault(page["url"], page)
        if unique:
            state.step(f"Opening {min(len(unique), MAX_PAGES)} pages")
        if len(unique) > MAX_PAGES:
            limits.append(f"{len(unique) - MAX_PAGES} more pages were found but not opened")
        items = []
        failed: dict[str, list[str]] = defaultdict(list)
        for page in list(unique.values())[:MAX_PAGES]:
            known = {key: value for key, value in page.items() if key not in {"url", "excerpt"}}
            try:
                items.append(web.read_page(self.fetcher, page["url"], self.sources, **known))
            except FetchError as error:
                failed[str(error)].append(web.domain_of(page["url"]) or page["url"])
                if page.get("excerpt"):  # The search engine's own extract is better than nothing.
                    items.append(self._from_excerpt(page))
        for reason, places in failed.items():
            names = ", ".join(dict.fromkeys(places))
            pages = "1 page" if len(places) == 1 else f"{len(places)} pages"
            limits.append(f"{pages} not opened, {reason}: {names}")
        return items

    def _from_excerpt(self, page: dict) -> Item:
        domain = web.domain_of(page["url"])
        letter = self.sources.rating_for(domain)
        title, text = page["title"] or page["url"], page["excerpt"]
        item = Item("page", domain, domain, page["url"], title, text, None, letter)
        item.excerpt_only = item.requested = True
        return item


def telegram_name(name: str) -> str:
    return name.strip().rstrip("/").split("/")[-1].removeprefix("@").casefold()
