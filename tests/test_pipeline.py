import csv
import json

import pytest
from conftest import NOW, make_fetcher, make_item, make_llm

from intel_desk.analyst import Analyst, OfflineAnalyst
from intel_desk.config import ConfigError, Source, Sources, load_sources
from intel_desk.models import Finding, Plan, Quote, Report, SummaryPoint, Task
from intel_desk.output import save
from intel_desk.pipeline import Desk, RunError, State, new_folder
from intel_desk.status import close_interrupted, summary

STORY = "The port closed on Monday after a crane fell across two berths. " * 4


def make_desk(analyst=None):
    feed = f"""<?xml version="1.0"?><rss version="2.0"><channel>
    <item><title>Port closed</title><link>https://n.example/1</link><description>Short</description>
    <pubDate>{NOW:%a, %d %b %Y %H:%M:%S} GMT</pubDate></item></channel></rss>"""
    page = f"<html><body><article><p>{STORY}</p></article></body></html>"
    pages = {
        "https://n.example/rss": (200, "text/xml", feed),
        "https://n.example/1": (200, "text/html", page),
    }
    feeds = [Source("News", "https://n.example/rss", "B"), Source("Gone", "https://x.example/rss")]
    return Desk(Sources(feeds=feeds), make_fetcher(pages), analyst or OfflineAnalyst())


def run(desk, task, output):
    folder = new_folder(output, task)
    return desk.run(task, folder, State(folder, task)), folder


def test_offline_report_from_start_to_finish(tmp_path):
    task = Task("What closed the port?", channels=("portwatch",), urls=("https://n.example/404",))
    report, folder = run(make_desk(), task, tmp_path)
    (item,) = report.items
    assert "crane fell" in item.text and not item.excerpt_only and item.reliability == "B"
    assert (folder / "report.html").is_file() and (folder / "report.md").is_file()
    limits = " | ".join(report.limits)
    for expected in ("Gone", "GDELT", "Hacker News", "portwatch", "n.example"):
        assert expected in limits
    state = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    assert state["state"] == "done" and state["findings"] == 1


def test_channel_and_website_of_one_publisher_are_one_source(tmp_path):
    desk = make_desk()
    page = f"""<div class="tgme_widget_message" data-post="portwatch/5">
    <div class="tgme_widget_message_text">The port closed after a crane fell.</div>
    <a class="tgme_widget_message_date"><time datetime="{NOW.isoformat()}"></time></a></div>"""
    desk.fetcher = make_fetcher({"https://t.me/s/portwatch": (200, "text/html", page)})
    desk.sources = Sources(channels=[Source("portwatch", site="n.example")])
    report, _ = run(desk, Task("port", keywords=("port",)), tmp_path)
    assert [item.origin for item in report.items] == ["n.example"]
    assert "Telegram, portwatch: only the latest messages were read" in report.limits


def test_nothing_found_still_gives_an_honest_report(tmp_path):
    report, folder = run(make_desk(), Task("volcano eruption"), tmp_path)
    assert report.items == []
    assert "Nothing that fits" in (folder / "report.html").read_text(encoding="utf-8")


def test_refused_task_fails_with_the_reason(tmp_path):
    answer = {
        "scope": "private_person",
        "scope_reason": "This is about a private person.",
        "title": "",
        "questions": [],
        "keywords": [],
        "searches": [],
        "cyber": False,
    }
    desk = make_desk(Analyst(make_llm([answer])))
    with pytest.raises(RunError, match="private person"):
        run(desk, Task("Find where someone lives"), tmp_path)
    assert desk.fetcher.calls == []
    found = summary(tmp_path, "ai")
    assert found["attention"][0]["title"].startswith("Report failed")


def test_folder_names_are_unique_and_plain(tmp_path):
    names = {new_folder(tmp_path, Task(text)).name for text in ("../../etc", "../../etc", "נמל")}
    assert len(names) == 3
    assert all("/" not in name and ".." not in name for name in names)


def hostile_report(language="en"):
    bad = '<script>alert(1)</script> https://bad.example/x [x](javascript:alert(1)) | "'
    items = [
        make_item(1, bad + STORY, title=bad, url="javascript:alert(1)", source="=1+1"),
        make_item(2, STORY, reliability="B"),
    ]
    items[1].same_as = 1
    finding = Finding(1, bad, "judgement", "likely", "low", bad, [Quote(1, bad)], [Quote(2, bad)])
    finding.number, finding.notes = 1, ["capped", "partly:" + bad, "single_origin", "not_reviewed"]
    plan = Plan(bad, [bad, "Unanswered?"], [], [])
    report = Report(Task(bad, language), plan, "model", items, [finding])
    report.summary = [SummaryPoint(bad, [1], "low")]
    report.gaps, report.limits, report.left_out = [bad], [bad], 2
    return report


@pytest.mark.parametrize("language", ["en", "he"])
def test_text_from_strangers_cannot_run(tmp_path, language):
    save(hostile_report(language), tmp_path)
    page = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<script" not in page and 'href="javascript' not in page
    assert f'dir="{"rtl" if language == "he" else "ltr"}"' in page
    markdown = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "\\<script" in markdown and "[x](" not in markdown
    assert "https://bad.example" not in markdown and "hxxps://bad.example" in markdown
    with (tmp_path / "sources.csv").open(encoding="utf-8-sig", newline="") as file:
        assert list(csv.reader(file))[1][1] == "'=1+1"


def test_status_and_interrupted_reports(tmp_path):
    assert summary(tmp_path / "missing", "offline")["attention"] == []
    folder = new_folder(tmp_path, Task("half done"))
    State(folder, Task("half done"))
    assert summary(tmp_path, "ai")["counts"][0] == {"label": "running", "value": 1}
    close_interrupted(tmp_path)
    (item,) = summary(tmp_path, "ai")["attention"]
    assert "closed" in item["detail"] and item["page"] == f"/reports/{folder.name}"


def test_sources_file(tmp_path):
    path = tmp_path / "s.toml"
    path.write_text(
        '[[feeds]]\nname="A"\nurl="https://a.example"\nreliability="b"\n[ratings]\n"b.example"="A"\n'
    )
    sources = load_sources(path)
    assert sources.feeds[0].reliability == "B"
    assert sources.rating_for("news.b.example") == "A"
    assert sources.rating_for("notb.example") == "F"
    assert sources.rating_for("a.example") == "B"
    path.write_text('[[feeds]]\nname="A"\nurl="u"\nreliability="Z"\n')
    with pytest.raises(ConfigError, match="A to F"):
        load_sources(path)
    with pytest.raises(ConfigError, match="cannot read"):
        load_sources(tmp_path / "none.toml")
