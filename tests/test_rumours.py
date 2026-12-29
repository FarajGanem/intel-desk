import json

import pytest
from conftest import NOW, make_fetcher, make_item
from test_watch import World

from intel_desk.collect import telegram_public, web
from intel_desk.config import Sources
from intel_desk.models import Task
from intel_desk.rumours import (
    ARCHIVE,
    Appearance,
    Trail,
    appearance,
    build,
    connect,
    date_with_archive,
    is_named,
    not_later,
    remember,
    status_of,
    to_follow,
)

CLAIM = "The harbour will be sold to a foreign fund"


def one(name, when="", stance="support", basis="repeats", **more):
    url = more.pop("url", f"https://{name}.example/a")
    return Appearance(url, f"{name}.example", f"{name}.example", name, when, stance, basis, **more)


def test_who_took_it_from_whom():
    post = one("tg", "2026-12-01T08:00", basis="unclear", url="https://t.me/tg/5")
    post.origin = "t.me/tg"
    forward = one("fw", "2026-12-01T09:00", forwarded="https://t.me/tg/5", url="https://t.me/fw/9")
    linked = one("linked", "2026-12-02", links=["https://t.me/tg/5"])
    named = one("named", "2026-12-03", named="The Linked")
    copied = one("copied", "2026-12-04", copy_of=named.url)
    lost = one("lost", "2026-12-05", named="Reuters")
    denial = one("denial", "2026-12-06", stance="deny", links=[post.url])
    found = [denial, lost, copied, named, linked, forward, post]
    trail = build(CLAIM, found)
    assert [(a.title, a.via) for a in trail.appearances] == [
        ("tg", ""),
        ("fw", "forward"),
        ("linked", "link"),
        ("named", "named"),
        ("copied", "copy"),
        ("lost", ""),
        ("denial", ""),
    ]
    assert [(depth, a.title) for depth, a in trail.tree][:5] == [
        (0, "tg"),
        (1, "fw"),
        (1, "linked"),
        (2, "named"),
        (3, "copied"),
    ]
    assert trail.first.title == "tg" and trail.outside == ["Reuters"]
    assert (trail.repeats, len(trail.own), trail.status) == (5, 0, "disputed")


def test_a_later_text_is_never_the_source():
    early = one("early", "2026-12-01T08:00", links=["https://late.example/a"])
    late = one("late", "2026-12-01T09:00", links=["https://early.example/a"])
    connect([early, late])
    assert (early.parent, late.parent) == ("", early.url)
    # With days only, both orders are possible, but not a circle.
    early.when = late.when = "2026-12-01"
    connect([early, late])
    assert [early.parent, late.parent].count("") == 1
    assert not_later("2026-12-01", "2026-12-01T09:00") and not_later("", "2026-12-01")
    assert not not_later("2026-12-02", "2026-12-01T09:00")


@pytest.mark.parametrize(
    ("name", "place", "same"),
    [
        ("Reuters", "reuters.com", True),
        ("the New York Times", "nytimes.com", True),
        ("Reuters", "bloomberg.com", False),
        ("The Times", "anytimes.example", False),  # Too general to tell.
        ("Cyber Security Agency of Singapore", "csa.gov.sg", True),
        ("CSA Singapore", "csa.gov.sg", True),
        ("Ministry of Defence", "health.gov.uk", False),
    ],
)
def test_names_of_publishers(name, place, same):
    assert is_named(name, place) is same


@pytest.mark.parametrize(
    ("texts", "status"),
    [
        ([], "not_found"),
        ([one("a", basis="own")], "unconfirmed"),
        ([one("a", basis="own"), one("b", basis="own")], "unconfirmed"),  # Nobody knows them.
        ([one("a", basis="own", reliability="B"), one("b", basis="own")], "corroborated"),
        ([one("a", basis="own", official=True)], "confirmed"),
        ([one("a"), one("b", stance="deny", official=True)], "denied"),
        ([one("a", official=True), one("b", stance="deny", official=True)], "disputed"),
        ([one("a"), one("b", stance="deny")], "disputed"),
        ([one("a", basis="own", official=True, hedged=True)], "unconfirmed"),
        ([one("a", official=True)], "unconfirmed"),  # An authority that repeats a report.
        ([one("a"), one("b", stance="question", official=True)], "disputed"),
        ([one("a", stance="question")], "not_claimed"),
        ([one("a", stance="mention")], "not_assessed"),
    ],
)
def test_status(texts, status):
    assert status_of(Trail(CLAIM, appearances=texts)) == status


def raw(number=1, stance="support", **more):
    base = {"item": number, "stance": stance, "basis": "own", "official": False, "named": ""}
    base |= {"hedged": False, "date": "", "date_quote": ""}
    return base | {"quote": CLAIM, "difference": ""} | more


def test_only_quotes_and_names_that_are_in_the_text():
    item = make_item(1, f"{CLAIM}, says a letter that Harbour News has seen.")
    assert appearance(item, raw(quote="It was sold yesterday for sure"), {}) is None
    assert appearance(item, raw(stance="unrelated"), {}) is None
    assert appearance(item, raw(named="Reuters"), {}).named == ""
    assert appearance(item, raw(named="Harbour News"), {}).named == "Harbour News"


def test_named_sources_with_a_link_are_followed():
    links = ["https://www.reuters.com/x", "https://shop.example/y"]
    assert to_follow([one("a", named="Reuters", links=links)]) == ["https://www.reuters.com/x"]
    assert to_follow([one("a", named="Reuters")]) == []


def test_what_is_news_for_a_watch():
    known = remember(build(CLAIM, [one("a", "2026-12-05", basis="own")]))
    assert json.loads(json.dumps(known)) == known
    same = build(CLAIM, [one("a", "2026-12-05", basis="own")], known)
    assert same.news_count == 0
    repeat = one("b", "2026-12-06", links=["https://a.example/a"])
    assert build(CLAIM, [repeat], known).news_count == 0  # Only more of the same.
    denial = one("c", "2026-12-07", stance="deny", official=True)
    trail = build(CLAIM, [denial], known)
    assert (trail.changed, trail.before, trail.status) == (True, "unconfirmed", "denied")
    assert trail.news == [denial]
    assert build(CLAIM, [one("d", "2026-12-01")], known).earlier


def test_first_copy_in_the_archive():
    trail = build(CLAIM, [one("a", "2026-12-05")])
    url = f"{ARCHIVE}?url=https%3A%2F%2Fa.example%2Fa&output=json&limit=1&fl=timestamp"
    answer = json.dumps([["timestamp"], ["20261205101500"]])
    fetcher = make_fetcher({url: (200, "application/json", answer)})
    date_with_archive(fetcher, trail, [], lambda text: None)
    assert trail.first.archived == "2026-12-05"
    limits = []
    date_with_archive(make_fetcher({}), trail, limits, lambda text: None)
    assert "Internet Archive" in limits[0]


def test_pages_give_their_hour_and_their_links():
    text = "The harbour will be sold to a foreign fund, a letter says. " * 4
    page = f"""<html><head><meta property="article:published_time"
    content="2026-12-05T10:15:00+02:00"></head><body><article><p>{text}
    <a href="https://reuters.com/x?utm_source=a">Reuters</a></p></article></body></html>"""
    url = "https://a.example/a"
    item = web.read_page(make_fetcher({url: (200, "text/html", page)}), url, Sources())
    assert item.published.isoformat() == "2026-12-05T10:15:00+02:00"
    assert item.links == ["https://reuters.com/x"]


def test_telegram_forwards_and_search():
    page = f"""<div class="tgme_widget_message" data-post="copycat/5">
    <a class="tgme_widget_message_forwarded_from_name" href="https://t.me/origin/77">Origin</a>
    <div class="tgme_widget_message_text">{CLAIM} <a href="https://a.example/a">more</a></div>
    <a class="tgme_widget_message_date"><time datetime="{NOW.isoformat()}"></time></a></div>"""
    fetcher = make_fetcher({"https://t.me/s/copycat?q=harbour%20sold": (200, "text/html", page)})
    (item,) = telegram_public.search_channel(fetcher, "copycat", "harbour sold")
    assert item.forwarded == "https://t.me/origin/77" and item.links == ["https://a.example/a"]


def test_a_watched_claim_that_is_denied(tmp_path):
    world = World(tmp_path)
    first_text = f"{CLAIM}, according to a letter that this paper has seen, dated last week."
    world.stories = {"1": first_text}
    plan = {
        "scope": "ok",
        "scope_reason": "",
        "title": "Harbour sale",
        "questions": ["Who said it first?"],
        "keywords": ["harbour"],
        "searches": [],
        "cyber": False,
    }
    nothing = {
        k: [] for k in ("findings", "summary", "events", "alternatives", "gaps", "indicators")
    }
    world.answers = [plan, {"appearances": [raw()]}, nothing]
    watch = world.watches.add(Task(CLAIM, use_search=False, claim=True), 24)
    first = world.check(watch.id)
    folder = tmp_path / first["report"]
    page = (folder / "report.html").read_text()
    assert "Not confirmed" in page and "Earliest text found" in page and "own source" in page
    text = (folder / "report.md").read_text()
    assert "**Not confirmed**" in text and "[n.example]" not in text
    assert (folder / "spread.csv").is_file()

    words = "There is no plan to sell the harbour to anybody, the port authority said"
    world.stories["2"] = f"{words} on Friday in a short statement to the press."
    denial = raw(2, "deny", official=True, quote=words)
    world.answers = [{"appearances": [denial]}, {"changes": []}]
    changed = world.check(watch.id, days=1)
    assert changed["changes"] == 2  # the status and the denial
    message = world.sent[-1]
    assert "Denied by the party concerned" in message and "before: Not confirmed" in message
    assert words in message
    page = (tmp_path / changed["report"] / "report.html").read_text()
    assert "Denied by the party concerned" in page and "does not prove" in page
    assert world.watches.get(watch.id).memory.trail["status"] == "denied"


def test_without_a_model_texts_are_only_put_in_order(tmp_path):
    world = World(tmp_path)
    watch = world.watches.add(Task("port closed crane", use_search=False, claim=True), 24)
    first = world.check(watch.id)
    page = (tmp_path / first["report"] / "report.html").read_text()
    assert "Not assessed" in page and "Mentions the subject" in page


def test_a_date_that_only_the_text_gives():
    item = make_item(1, f"{CLAIM}. As of December 11, 2025, nobody confirmed it.")
    item.published = None
    dated = raw(date="2025-12-11", date_quote="As of December 11, 2025")
    found = appearance(item, dated, {})
    assert (found.when, found.when_from_text) == ("2025-12-11", True)
    assert build(CLAIM, [found]).first is None  # It may be the date of a later change.
    for wrong in ({"date": "2025-12-12"}, {"date_quote": "As of December 11 2025, yes"}):
        assert appearance(item, dated | wrong, {}).when == ""


def test_names_of_one_source_are_counted_together():
    names = ["VulnCheck KEV", "VulnCheck", "Reuters", "vulncheck"]
    found = [one(f"a{n}", named=name) for n, name in enumerate(names)]
    assert build(CLAIM, found).outside == ["Reuters", "VulnCheck"][::-1]
