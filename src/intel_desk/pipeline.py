"""One report from start to finish: plan, collect, select, assess, write."""

from __future__ import annotations

import datetime as dt
import json
import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from .analyst import Analyst, OfflineAnalyst, ScopeError
from .collect import telegram_account, telegram_public, web
from .config import Source, Sources
from .evidence import added_text, hits, redact, select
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
            changes=len(update.changes) + len(update.threats.vulnerabilities),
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
        raw = as_items(found) + self._collect(task, plan, limits, state)
        items = select(raw, task, plan.keywords, needed=plan.needed)
        state.step(f"Collected {len(raw)} items, kept {len(items)} that fit the task")
        undated = sum(item.published is None for item in items)
        if undated:
            limits.append(f"{undated} of {len(items)} items have no date and may be older")
        report = Report(task, plan, self.analyst.name, items, limits=limits, seen=len(raw))
        if items:
            state.step("Writing and checking the assessment")
            self.analyst.assess(report)
        report.threats.vulnerabilities = found
        if plan.cyber:
            state.step("Listing techniques and technical traces")
            # Of all the texts that were collected, only those behind a finding are on the subject.
            cited = {q.item for f in report.findings for q in f.evidence}
            report.threats.traces = traces([i for i in items if i.number in cited])
            self.analyst.link(report, [f for f in report.findings if f.kind != "excerpt"])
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
        raw = as_items(news) + self._collect(task, plan, limits, state)
        if not raw and not found:
            raise RunError("no source could be read: " + "; ".join(limits[:3]))
        known = list(picture.items.values())
        first = picture.last_item + 1
        fresh = memory.unseen(raw)
        items = select(fresh, task, plan.keywords, needed=plan.needed, known=known, first=first)
        state.step(f"Collected {len(raw)} items, {len(items)} are new and fit the task")
        update = Update(
            task, plan, self.analyst.name, since, items, first, limits=limits, seen=len(raw)
        )
        if items:
            state.step("Comparing them with what was known")
            self.analyst.compare(update, picture)
        update.threats.vulnerabilities = news
        if plan.cyber and update.changes:
            state.step("Listing techniques and technical traces")
            self.analyst.link(update, [c.finding for c in update.changes if c.kind != "passage"])
        memory.add(raw, items, plan, task.urls)
        memory.add_vulnerabilities(found)
        update.cost = self.analyst.cost
        if update.changes or news:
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
