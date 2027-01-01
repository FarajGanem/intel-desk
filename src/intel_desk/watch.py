"""Watches: tasks that are repeated, compared with what was known, and reported when they change."""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import secrets
import shutil
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from . import alerts
from .analyst import MAX_CHARS, ScopeError
from .competitors import Company
from .labels import LABELS
from .lookalikes import Brand
from .models import Finding, Item, Picture, Plan, Report, Task, Update
from .pipeline import Desk, Memory, RunError, State, new_folder
from .rumours import remember
from .software import Software
from .vendors import Vendor

log = logging.getLogger(__name__)
HOUR = dt.timedelta(hours=1)
OVERLAP = dt.timedelta(days=2)  # News is often indexed late. What was read before is skipped.
LOCK_LIMIT = 2 * HOUR
RESEND = dt.timedelta(minutes=10)
MAX_FINDINGS = 60
MAX_HISTORY = 100
FAILURES_TO_TELL = 3


class WatchError(Exception):
    """The message is shown to the person."""


@dataclass
class Watch:
    id: str
    task: Task
    hours: int
    title: str
    created: str
    next_check: str
    last_check: str = ""  # the last one that succeeded
    paused: bool = False
    failures: int = 0
    error: str = ""
    assessed: bool = False
    picture: Picture | None = None
    memory: Memory = field(default_factory=Memory)
    history: list[dict] = field(default_factory=list)  # newest first
    outbox: list[str] = field(default_factory=list)  # messages that Telegram did not get yet
    tried: str = ""
    alert_error: str = ""

    def due(self, now: dt.datetime) -> bool:
        return not self.paused and dt.datetime.fromisoformat(self.next_check) <= now

    def as_json(self) -> dict:
        data = asdict(self)
        if self.picture:
            data["picture"]["items"] = [i.as_json() for i in self.picture.items.values()]
            data["picture"]["findings"] = [asdict(f) for f in self.picture.findings.values()]
        return data

    @classmethod
    def from_json(cls, data: dict) -> Watch:
        raw = data["task"]
        lists = ("keywords", "urls", "channels", "groups")
        software = tuple(Software(**one) for one in raw.get("software", []))
        companies = tuple(
            Company(c["name"], c["site"], tuple(c["pages"])) for c in raw.get("companies", [])
        )
        brands = tuple(
            Brand(b["name"], b["domain"], tuple(b["own"])) for b in raw.get("brands", [])
        )
        more = {"software": software, "companies": companies, "brands": brands}
        more["vendors"] = tuple(Vendor(**one) for one in raw.get("vendors", []))
        task = Task(**(raw | {key: tuple(raw[key]) for key in lists} | more))
        picture = data["picture"]
        if picture:
            items = [Item.from_json(i) for i in picture["items"]]
            findings = [Finding.from_json(f) for f in picture["findings"]]
            picture = Picture(
                **picture
                | {
                    "plan": Plan(**picture["plan"]),
                    "items": {i.number: i for i in items},
                    "findings": {f.number: f for f in findings},
                }
            )
        return cls(
            **(data | {"task": task, "picture": picture, "memory": Memory(**data["memory"])})
        )


def interval(text: str) -> int:
    """Hours, from text such as 6h, 1d or 2w."""
    found = re.fullmatch(r"(\d{1,3})([hdw])", text.strip().lower())
    hours = int(found[1]) * {"h": 1, "d": 24, "w": 168}[found[2]] if found else 0
    if not 1 <= hours <= 24 * 30:
        raise ValueError("choose between 1h and 30d, for example 12h, 1d or 2w")
    return hours


def every(hours: int) -> str:
    names = {1: "every hour", 24: "every day", 168: "every week"}
    if hours in names:
        return names[hours]
    return f"every {hours} hours" if hours % 24 else f"every {hours // 24} days"


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


class Watches:
    """All watches of one output folder, each in its own file."""

    def __init__(
        self,
        output: Path,
        telegram: alerts.Telegram | None = None,
        budget: float = 10.0,
        now: Callable[[], dt.datetime] = now_utc,
    ):
        self.output = output
        self.folder = output / "watches"
        self.telegram = telegram
        self.budget = budget
        self.now = now

    # Storage

    def _path(self, name: str) -> Path:
        if not re.fullmatch(r"[a-z0-9-]+", name):
            raise WatchError("There is no such watch")
        return self.folder / f"{name}.json"

    def get(self, name: str) -> Watch:
        try:
            return Watch.from_json(json.loads(self._path(name).read_text(encoding="utf-8")))
        except FileNotFoundError:
            raise WatchError("There is no such watch") from None
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise WatchError(f"The file of the watch {name} is damaged") from error

    def all(self) -> list[Watch]:
        found = []
        for path in sorted(self.folder.glob("*.json")):
            if path.name == "spent.json":
                continue
            try:
                found.append(self.get(path.stem))
            except WatchError as error:
                log.warning("%s", error)
        return found

    def _write(self, path: Path, data: dict) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(f".{secrets.token_hex(4)}.tmp")
        temporary.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        temporary.replace(path)

    def _save(self, watch: Watch) -> None:
        """Save a finished check, unless the watch was deleted or paused in the meantime."""
        try:
            watch.paused = self.get(watch.id).paused
        except WatchError:
            return
        self._write(self._path(watch.id), watch.as_json())

    def add(self, task: Task, hours: int) -> Watch:
        words = "-".join(re.findall(r"[a-z0-9]+", task.text.lower()))[:32].strip("-") or "watch"
        now = self.now().isoformat()
        name = f"{words}-{secrets.token_hex(2)}"
        watch = Watch(name, task, hours, task.text[:120], now, now)
        self._write(self._path(name), watch.as_json())
        return watch

    def remove(self, name: str) -> None:
        self.get(name)
        self._path(name).unlink(missing_ok=True)

    def pause(self, name: str, paused: bool) -> None:
        watch = self.get(name)
        watch.paused = paused
        self._write(self._path(name), watch.as_json())

    # Money

    def spent(self) -> float:
        """What all watches cost this month, deleted ones included."""
        try:
            data = json.loads((self.folder / "spent.json").read_text(encoding="utf-8"))
            return float(data.get(f"{self.now():%Y-%m}", 0))
        except (OSError, ValueError):
            return 0.0

    def _spend(self, amount: float) -> None:
        if amount:
            month = f"{self.now():%Y-%m}"
            self._write(self.folder / "spent.json", {month: round(self.spent() + amount, 4)})

    @property
    def out_of_money(self) -> bool:
        return self.spent() >= self.budget

    # Checks

    def due(self) -> list[Watch]:
        return [watch for watch in self.all() if watch.due(self.now())]

    @contextmanager
    def lock(self):
        """One check at a time, also between the page and a command in another window."""
        self.folder.mkdir(parents=True, exist_ok=True)
        path = self.folder / "lock"
        try:
            age = self.now().timestamp() - path.stat().st_mtime
            if age > LOCK_LIMIT.total_seconds():  # Left behind by a program that was stopped.
                path.unlink(missing_ok=True)
        except FileNotFoundError:
            pass
        try:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL))
        except FileExistsError:
            raise WatchError("Another check is running. Try again when it is done") from None
        try:
            yield
        finally:
            path.unlink(missing_ok=True)

    def check(
        self, name: str, make_desk: Callable[[], Desk], say: Callable[[str], None] = lambda t: None
    ) -> dict:
        """Check one watch now. Returns the new line of its history."""
        with self.lock():
            watch = self.get(name)
            desk = make_desk()
            if desk.analyst.name != "offline" and self.out_of_money:
                raise WatchError(
                    f"The watches used their budget of ${self.budget:.2f} for this month. "
                    "Raise INTEL_WATCH_BUDGET to go on"
                )
            started = self.now()
            planned = dt.datetime.fromisoformat(watch.next_check)
            # If the program is closed during the check, it tries again after an hour.
            watch.next_check = (started + HOUR).isoformat()
            self._save(watch)
            entry = {"at": started.isoformat(), "state": "done", "changes": 0, "items": 0}
            refused = False
            try:
                self._look(watch, desk, started, entry, say)
            except Exception as error:
                refused = isinstance(error.__cause__, ScopeError)
                self._failed(watch, entry, error, started)
                if not isinstance(error, RunError):
                    log.exception("The check of %s failed", name)
            else:
                watch.failures, watch.error = 0, ""
                watch.last_check = started.isoformat()
                every = watch.hours * HOUR
                planned = min(planned, started) + every  # Keeps the time of day.
                watch.next_check = (planned if planned > started else started + every).isoformat()
            entry["cost"] = round(desk.analyst.cost, 4)
            self._spend(desk.analyst.cost)
            watch.history = [entry, *watch.history][:MAX_HISTORY]
            self._save(watch)
            if refused:  # Asking again would get the same answer, and cost money every time.
                self.pause(name, True)
            self.deliver(name)
            return entry

    def _look(self, watch: Watch, desk: Desk, started: dt.datetime, entry: dict, say) -> None:
        assessed = desk.analyst.name != "offline"
        if watch.assessed and not assessed:
            raise RunError("this watch needs the OpenRouter key it was started with")
        if watch.picture is None or assessed != watch.assessed:
            self._first(watch, desk, entry, say)
            watch.assessed = assessed
            return
        after = dt.datetime.fromisoformat(watch.last_check) - OVERLAP
        task = replace(watch.task, after=after)
        folder = new_folder(self.output, task)
        try:
            update = desk.check(
                task,
                watch.picture,
                watch.memory,
                folder,
                State(folder, task, say, watch.id),
                since=dt.datetime.fromisoformat(watch.last_check),
            )
        except Exception:
            shutil.rmtree(folder, ignore_errors=True)  # The history keeps the reason.
            raise
        count = update.count
        entry |= {"changes": count, "items": len(update.new_items)}
        if not count:  # A quiet check leaves a line in the history and nothing else.
            shutil.rmtree(folder, ignore_errors=True)
            return
        entry["report"] = folder.name
        if update.assessed:
            absorb(watch.picture, update)
        else:
            last = [watch.picture.last_item, *(i.number for i in update.items)]
            watch.picture.last_item = max(last)
        told = alerts.count(update)
        entry["alerts"] = told
        if told:
            self._queue(watch, alerts.message(watch.title, update))

    def _first(self, watch: Watch, desk: Desk, entry: dict, say) -> None:
        """The first check is a full report. Later checks are compared with it."""
        folder = new_folder(self.output, watch.task)
        try:
            report = desk.run(watch.task, folder, State(folder, watch.task, say, watch.id))
            if not report.collected:
                raise RunError("no source could be read: " + "; ".join(report.limits[:3]))
        except Exception:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        entry |= {"report": folder.name, "first": True}
        watch.title = report.plan.title
        watch.picture = first_picture(report)
        watch.memory = Memory()
        watch.memory.add(report.collected, report.items, report.plan, watch.task.urls)
        watch.memory.add_vulnerabilities(report.threats.vulnerabilities)
        watch.memory.add_rivals(report.rivals)
        watch.memory.add_lookalikes(report.impersonation)
        watch.memory.add_vendors(report.checks)
        watch.memory.trail = remember(report.trail) if report.trail else {}
        entry |= {"items": len(report.items), "changes": len(report.findings)}
        t = LABELS[watch.task.language]
        text = t["watch_started"].format(n=len(report.findings))
        self._queue(watch, f"<b>{alerts.safe(watch.title, 200)}</b>\n{text}")

    def _failed(self, watch: Watch, entry: dict, error: Exception, started: dt.datetime) -> None:
        watch.failures += 1
        known = isinstance(error, RunError)
        watch.error = str(error) if known else "Unexpected error. See the program's log."
        entry |= {"state": "failed", "error": watch.error}
        wait = min(watch.hours * HOUR, HOUR * 2 ** min(watch.failures - 1, 6))
        watch.next_check = (started + wait).isoformat()
        if watch.failures == FAILURES_TO_TELL:
            t = LABELS[watch.task.language]
            text = t["watch_failing"].format(n=watch.failures)
            title = alerts.safe(watch.title, 200)
            self._queue(watch, f"<b>{title}</b>\n{text}\n{alerts.safe(watch.error, 300)}")

    # Messages

    def _queue(self, watch: Watch, text: str) -> None:
        if self.telegram:
            watch.outbox = [*watch.outbox, text][-20:]

    def deliver(self, name: str) -> None:
        """Send what is waiting. A message that fails stays and is tried again later."""
        watch = self.get(name) if self._path(name).is_file() else None
        if not watch or not watch.outbox or not self.telegram:
            return
        watch.tried, watch.alert_error = self.now().isoformat(), ""
        while watch.outbox:
            try:
                self.telegram.send(watch.outbox[0])
            except alerts.AlertError as error:
                watch.alert_error = str(error)
                break
            watch.outbox.pop(0)
        self._save(watch)

    def deliver_waiting(self) -> None:
        for watch in self.all():
            late = not watch.tried or (
                self.now() - dt.datetime.fromisoformat(watch.tried) >= RESEND
            )
            if watch.outbox and late:
                self.deliver(watch.id)


def first_picture(report: Report) -> Picture:
    if not report.assessed:
        return Picture(report.plan, {}, {}, [], len(report.items))
    findings = {f.number: f for f in report.findings}
    for finding in findings.values():
        finding.changed = f"{report.created:%Y-%m-%d}"
    picture = Picture(
        report.plan, findings, {}, report.indicators, len(report.items), len(findings)
    )
    _keep_evidence(picture, {i.number: i for i in report.items})
    return picture


def absorb(picture: Picture, update: Update) -> None:
    """Bring the picture up to date with a finished check."""
    for change in update.changes:
        finding = change.finding
        picture.findings[finding.number] = finding
        picture.last_finding = max(picture.last_finding, finding.number)
    oldest = sorted(picture.findings.values(), key=lambda f: (f.changed, f.number))
    for finding in oldest[: max(0, len(oldest) - MAX_FINDINGS)]:
        del picture.findings[finding.number]
    picture.last_item = max([picture.last_item, *(i.number for i in update.items)])
    _keep_evidence(picture, picture.items | {i.number: i for i in update.items})


def _keep_evidence(picture: Picture, items: dict[int, Item]) -> None:
    """Only the items that a finding quotes, so that the file of a watch stays small."""
    cited = {q.item for f in picture.findings.values() for q in (*f.evidence, *f.against)}
    picture.items = {n: replace(items[n], text=items[n].text[:MAX_CHARS]) for n in sorted(cited)}
