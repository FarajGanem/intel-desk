import datetime as dt
import json

import httpx
import pytest
from conftest import NOW, make_fetcher, make_llm

from intel_desk import alerts
from intel_desk.analyst import Analyst, OfflineAnalyst
from intel_desk.config import Source, Sources
from intel_desk.models import Task
from intel_desk.pipeline import Desk
from intel_desk.software import Software
from intel_desk.status import runs, summary
from intel_desk.vulnerabilities import OSV
from intel_desk.watch import WatchError, Watches, every, interval

FIRST = "The port closed on Monday after a crane fell across two berths, the harbour master said."
SECOND = "The port will open again on Friday, the shipping company told its customers by letter."
TASK = Task("What closed the port?", use_search=False)


class World:
    """News that can change, a clock that can move and a Telegram that can fail."""

    def __init__(self, output, budget=10.0):
        self.stories = {"1": FIRST}
        self.down = False
        self.clock = NOW
        self.sent = []
        self.telegram_status = 200
        self.answers = None
        self.databases = {}
        client = httpx.Client(transport=httpx.MockTransport(self._telegram))
        telegram = alerts.Telegram("secret-token", "42", client)
        self.watches = Watches(output, telegram, budget, now=lambda: self.clock)

    def _telegram(self, request):
        if self.telegram_status == 200:
            self.sent.append(json.loads(request.content)["text"])
        return httpx.Response(self.telegram_status, json={"ok": True})

    def desk(self):
        entries = "".join(
            f"<item><title>Port news {n}</title><link>https://n.example/{n}</link>"
            f"<description>{text}</description>"
            f"<pubDate>{NOW:%a, %d %b %Y %H:%M:%S} GMT</pubDate></item>"
            for n, text in self.stories.items()
        )
        feed = f'<?xml version="1.0"?><rss version="2.0"><channel>{entries}</channel></rss>'
        pages = {} if self.down else {"https://n.example/rss": (200, "text/xml", feed)}
        pages |= self.databases
        analyst = OfflineAnalyst()
        if self.answers is not None:
            analyst = Analyst(make_llm(self.answers))
        sources = Sources(feeds=[Source("News", "https://n.example/rss", "B")])
        return Desk(sources, make_fetcher(pages), analyst)

    def check(self, name, **later):
        self.clock += dt.timedelta(**later)
        return self.watches.check(name, self.desk)


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def test_first_report_then_silence_then_a_change(world, tmp_path):
    watch = world.watches.add(TASK, 24)
    assert [w.id for w in world.watches.due()] == [watch.id]
    first = world.check(watch.id)
    assert first["first"] and first["changes"] == 1
    assert "started" in world.sent[0] and world.watches.due() == []

    quiet = world.check(watch.id, days=1)
    assert (quiet["changes"], quiet["items"], len(world.sent)) == (0, 0, 1)
    assert len(runs(tmp_path)) == 1  # A quiet check leaves no folder behind.

    world.stories["2"] = SECOND
    changed = world.check(watch.id, days=1)
    assert changed["changes"] == 1 and "open again on Friday" in world.sent[1]
    folder = tmp_path / changed["report"]
    page = (folder / "report.html").read_text()
    assert "Intelligence update" in page and "built-in" not in page
    assert "New matching passages" in page and "crane fell" not in page
    assert (folder / "sources.csv").is_file() and "open again" in (folder / "report.md").read_text()
    assert len(world.watches.get(watch.id).history) == 3
    shown = summary(tmp_path, "offline", world.watches)
    assert shown["attention"][0]["title"].startswith("Changed")


def test_the_model_updates_the_picture(world, tmp_path):
    plan = {
        "scope": "ok",
        "scope_reason": "",
        "title": "Port closure",
        "questions": ["Is the port open?"],
        "keywords": ["port"],
        "searches": [],
        "cyber": False,
    }
    finding = {
        "question": 1,
        "statement": "The port is closed.",
        "kind": "fact",
        "likelihood": "not applicable",
        "confidence": "moderate",
        "reasoning": "",
        "evidence": [{"item": 1, "quote": "The port closed on Monday"}],
        "against": [],
    }
    empty = {k: [] for k in ("summary", "events", "alternatives", "gaps")}
    supported = {
        "finding": 1,
        "verdict": "supported",
        "single_origin": False,
        "separate_parts": False,
        "note": "",
    }
    review = {"verdicts": [supported]}
    report = {"findings": [finding], **empty, "indicators": ["An opening date"]}
    watch = world.watches.add(TASK, 24)
    world.answers = [plan, report, review]
    assert world.check(watch.id)["cost"] == 0.75

    world.answers = []  # Nothing new, so the model is not asked.
    assert world.check(watch.id, days=1)["cost"] == 0

    world.stories["2"] = SECOND
    change = {
        "kind": "update",
        "known": 1,
        "question": 1,
        "statement": "The company says that the port opens on Friday.",
        "change": "There is now an opening date.",
        "importance": "major",
        "event_date": f"{NOW:%Y-%m-%d}",
        "type": "fact",
        "likelihood": "not applicable",
        "confidence": "moderate",
        "reasoning": "",
        "evidence": [{"item": 2, "quote": "The port will open again on Friday"}],
        "indicator": 1,
    }
    world.answers = [{"changes": [change]}, review]
    entry = world.check(watch.id, days=1)
    assert entry["alerts"] == 1 and "opens on Friday" in world.sent[-1]
    kept = world.watches.get(watch.id)
    assert kept.picture.findings[1].statement.endswith("opens on Friday.")
    assert list(kept.picture.items) == [2] and kept.picture.last_item == 2
    page = (tmp_path / entry["report"] / "report.html").read_text()
    assert "Before" in page and "The port is closed." in page and "said to watch for this" in page
    assert world.watches.spent() == 1.25

    world.answers = None  # The key is gone. That must not look like a quiet day.
    assert "needs the OpenRouter key" in world.check(watch.id, days=1)["error"]


def test_a_refused_task_is_paused(world):
    refused = {
        "scope": "private_person",
        "scope_reason": "This is about a private person.",
        "title": "",
        "questions": [],
        "keywords": [],
        "searches": [],
        "cyber": False,
    }
    watch = world.watches.add(TASK, 24)
    world.answers = [refused]
    assert world.check(watch.id)["error"] == "This is about a private person."
    assert world.watches.get(watch.id).paused


def test_failures_wait_longer_and_are_told_once(world, tmp_path):
    watch = world.watches.add(TASK, 24)
    world.check(watch.id)
    world.down = True
    waits = []
    for _ in range(4):
        assert world.check(watch.id, days=1)["state"] == "failed"
        kept = world.watches.get(watch.id)
        waits.append((dt.datetime.fromisoformat(kept.next_check) - world.clock).seconds // 3600)
    assert waits == [1, 2, 4, 8]
    assert sum("checks failed" in text for text in world.sent) == 1
    assert len(runs(tmp_path)) == 1
    assert "Check failed" in summary(tmp_path, "offline", world.watches)["attention"][0]["title"]

    world.down = False
    world.stories["2"] = SECOND  # Published while the checks failed.
    assert world.check(watch.id, hours=8)["changes"] == 1
    assert world.watches.get(watch.id).failures == 0


def test_a_message_that_was_not_sent_is_sent_later(world):
    watch = world.watches.add(TASK, 24)
    world.telegram_status = 403
    world.check(watch.id)
    kept = world.watches.get(watch.id)
    assert len(kept.outbox) == 1 and "/start" in kept.alert_error
    world.telegram_status = 200
    world.watches.deliver_waiting()
    assert world.sent == []  # Too soon.
    world.clock += dt.timedelta(minutes=11)
    world.watches.deliver_waiting()
    kept = world.watches.get(watch.id)
    assert len(world.sent) == 1 and kept.outbox == [] and kept.alert_error == ""


def test_a_followed_page_is_news_only_where_it_changed(world):
    page = "https://shop.example/status"
    texts = {"now": "All systems of the shop work as they should, and no work is planned today."}
    base = world.desk

    def desk():
        made = base()
        body = "".join(f"<p>{line}</p>" for line in texts["now"].splitlines())
        html = f"<html><body><article>{body}</article></body></html>"
        feed = made.fetcher.get("https://n.example/rss").text
        made.fetcher = make_fetcher(
            {
                "https://n.example/rss": (200, "text/xml", feed),
                page: (200, "text/html", html),
            }
        )
        return made

    world.desk = desk
    watch = world.watches.add(Task("What closed the port?", urls=(page,), use_search=False), 24)
    world.check(watch.id)
    assert world.check(watch.id, days=1)["items"] == 0
    texts["now"] += "\nPayments to the port office fail since noon, and the shop looks into it."
    entry = world.check(watch.id, days=1)
    assert entry["items"] == 1
    assert "Payments to the port office" in world.sent[-1] and "All systems" not in world.sent[-1]


def test_budget_lock_and_changes_during_a_check(tmp_path):
    world = World(tmp_path, budget=0)
    watch = world.watches.add(TASK, 24)
    world.answers = []
    with pytest.raises(WatchError, match="INTEL_WATCH_BUDGET"):
        world.check(watch.id)
    world.answers = None
    with world.watches.lock(), pytest.raises(WatchError, match="Another check"):
        world.check(watch.id)

    base = world.desk

    def paused_meanwhile():
        world.watches.pause(watch.id, True)
        return base()

    world.desk = paused_meanwhile
    world.check(watch.id)
    assert world.watches.get(watch.id).paused and world.watches.due() == []

    def deleted_meanwhile():
        world.watches.remove(watch.id)
        return base()

    world.desk = deleted_meanwhile
    world.check(watch.id, days=1)
    assert world.watches.all() == []


def test_names_and_damaged_files(world, tmp_path):
    for name in ("../../etc/passwd", "none"):
        with pytest.raises(WatchError, match="no such watch"):
            world.watches.get(name)
    world.watches.add(TASK, 24)
    (tmp_path / "watches" / "bad.json").write_text("{")
    assert len(world.watches.all()) == 1


def test_intervals():
    assert [interval(t) for t in ("6h", "1d", "2W")] == [6, 24, 336]
    for wrong in ("0h", "31d", "5m", "soon"):
        with pytest.raises(ValueError):
            interval(wrong)
    assert [every(h) for h in (1, 6, 24, 48, 168)] == [
        "every hour",
        "every 6 hours",
        "every day",
        "every 2 days",
        "every week",
    ]


def test_a_new_vulnerability_in_listed_software_is_an_alert(world, tmp_path):
    def answer(content):
        return (200, "application/json", json.dumps(content))

    world.databases[f"{OSV}/querybatch"] = answer({"results": [{}]})
    software = (Software("pkg:npm/a@1.0", exposed=False),)
    watch = world.watches.add(Task("Threats", use_search=False, software=software), 24)
    assert world.watches.get(watch.id).task.software == software  # Kept in the file.
    assert world.check(watch.id)["first"]

    malware = {"id": "MAL-2026-1", "summary": "Malicious code in a", "published": "2026-01-01"}
    world.databases[f"{OSV}/querybatch"] = answer({"results": [{"vulns": [{"id": "MAL-2026-1"}]}]})
    world.databases[f"{OSV}/vulns/MAL-2026-1"] = answer(malware)
    changed = world.check(watch.id, days=1)
    assert changed["changes"] >= 1 and "MAL-2026-1" in world.sent[-1]
    page = (tmp_path / changed["report"] / "report.html").read_text()
    assert "MAL-2026-1" in page

    sent = len(world.sent)
    assert world.check(watch.id, days=1)["changes"] == 0 and len(world.sent) == sent
