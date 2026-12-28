import asyncio
import datetime as dt
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import NOW, make_fetcher

from intel_desk.collect import telegram_account, telegram_public, web
from intel_desk.config import Source, Sources
from intel_desk.net import FetchError

SINCE = NOW - dt.timedelta(days=30)
PAGE = (Path(__file__).parent / "fixtures" / "channel.html").read_text(encoding="utf-8")


def channel_page(days_ago_1=3, days_ago_2=2):
    page = PAGE
    for mark, days in (("{day1}", days_ago_1), ("{day2}", days_ago_2)):
        page = page.replace(mark, (NOW - dt.timedelta(days=days)).isoformat(timespec="seconds"))
    return page


@pytest.mark.parametrize(
    "text",
    ["portwatch", "@portwatch", "https://t.me/portwatch", "t.me/s/portwatch", "t.me/portwatch/12"],
)
def test_channel_names(text):
    assert telegram_public.channel_name(text) == "portwatch"


@pytest.mark.parametrize("text", ["https://t.me/+AbCdEf", "a b", "../../x", ""])
def test_wrong_channel_names(text):
    with pytest.raises(FetchError):
        telegram_public.channel_name(text)


def test_channel_messages():
    items, lowest = telegram_public.parse_page(channel_page(), "portwatch", "C")
    assert lowest == 101
    assert [i.text for i in items] == [
        "Port closed.\nShips wait outside.",
        "Port open again.",
        "Crane fell at the port.",
    ]
    assert items[0].source == "Port Watch (Telegram)"
    assert items[0].url == "https://t.me/portwatch/101"
    assert [i.origin for i in items] == ["t.me/portwatch", "t.me/portwatch", "t.me/harbournews"]


def test_channel_is_read_back_to_the_start_of_the_period():
    pages = {
        "https://t.me/s/portwatch": (200, "text/html", channel_page()),
        "https://t.me/s/portwatch?before=101": (
            200,
            "text/html",
            channel_page(60, 5).replace("portwatch/10", "portwatch/8"),
        ),
    }
    fetcher = make_fetcher(pages)
    items, complete = telegram_public.read_channel(fetcher, "portwatch", SINCE)
    assert complete
    assert len(items) == 5  # One of the six is older than the period.
    assert not any("before=81" in call for call in fetcher.calls)


def test_group_without_preview_is_reported():
    fetcher = make_fetcher(
        {"https://t.me/s/somegroup": (200, "text/html", "<html><p>x</p></html>")}
    )
    with pytest.raises(FetchError, match="no public preview"):
        telegram_public.read_channel(fetcher, "somegroup", SINCE)


class FakeTelegram:
    """The few calls that the collector may use. Anything else would raise an error."""

    def __init__(self, signed_in=True):
        self.signed_in = signed_in
        self.read = []

    async def connect(self): ...

    async def disconnect(self): ...

    async def is_user_authorized(self):
        return self.signed_in

    async def iter_dialogs(self):
        for name, username, group in (
            ("Dock workers", None, True),
            ("Harbour", "harbour_chat", True),
            ("Other group", None, True),
            ("Dock workers", None, False),
        ):
            entity = SimpleNamespace(id=77, username=username)
            yield SimpleNamespace(name=name, entity=entity, is_group=group, is_channel=False)

    async def iter_messages(self, entity, limit):
        self.read.append(entity.username)
        for number, days, text in (
            (9, 1, "Ask @someone_here about it"),
            (8, 2, ""),
            (7, 90, "Old"),
        ):
            yield SimpleNamespace(id=number, date=NOW - dt.timedelta(days=days), message=text)


def test_only_listed_groups_are_read():
    client = FakeTelegram()
    wanted = [("Dock workers", "D"), ("@harbour_chat", "C"), ("Not a member", "F")]
    items, missing = telegram_account.read_groups(Path("x"), wanted, SINCE, client)
    assert [(i.url, i.text, i.reliability) for i in items] == [
        ("https://t.me/c/77/9", "Ask [user] about it", "D"),
        ("https://t.me/harbour_chat/9", "Ask [user] about it", "C"),
    ]
    assert missing == ["not a member"]
    assert len(client.read) == 2


def test_groups_without_sign_in():
    with pytest.raises(FetchError, match="telegram-login"):
        telegram_account.read_groups(Path("x"), [("a", "F")], SINCE, FakeTelegram(False))
    with pytest.raises(FetchError, match="TELEGRAM_API_ID"):
        telegram_account.read_groups(Path("x"), [("a", "F")], SINCE)


def test_feed():
    feed = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>N</title>
    <item><title>Attack &amp; repair</title><link>https://n.example/1?utm_source=rss</link>
    <description>&lt;p&gt;Two &lt;b&gt;ports&lt;/b&gt; shut&lt;/p&gt;</description>
    <pubDate>{NOW:%a, %d %b %Y %H:%M:%S} GMT</pubDate></item>
    <item><title>No link</title></item></channel></rss>"""
    fetcher = make_fetcher({"https://n.example/rss": (200, "text/xml", feed)})
    (item,) = web.read_feed(fetcher, Source("News", "https://n.example/rss", "B"))
    assert (item.title, item.text) == ("Attack & repair", "Two ports shut")
    assert item.url == "https://n.example/1"
    assert abs(item.published - NOW) < dt.timedelta(seconds=2)


def test_page_text_and_rating():
    body = "<p>" + "The harbour authority closed two terminals after the storm. " * 5 + "</p>"
    page = f"<html><head><title>Storm</title></head><body><article>{body}</article></body></html>"
    fetcher = make_fetcher(
        {
            "https://www.news.example/a": (200, "text/html", page),
            "https://www.news.example/b": (200, "application/pdf", "%PDF"),
            "https://www.news.example/c": (200, "text/html", "<html></html>"),
        }
    )
    sources = Sources(ratings={"news.example": "B"})
    item = web.read_page(fetcher, "https://www.news.example/a", sources)
    assert "closed two terminals" in item.text
    assert (item.origin, item.reliability) == ("news.example", "B")
    with pytest.raises(FetchError, match="not a text page"):
        web.read_page(fetcher, "https://www.news.example/b", sources)
    with pytest.raises(FetchError, match="no readable text"):
        web.read_page(fetcher, "https://www.news.example/c", sources)


def test_gdelt_answers():
    class Fake:
        def __init__(self, text):
            self.text = text

        def get(self, url, **more):
            return SimpleNamespace(text=self.text)

    good = '{"articles":[{"url":"https://a.example","title":"A  b","seendate":"20261220T101500Z"}]}'
    (found,) = web.search_gdelt(Fake(good), "x", 7)
    assert found["title"] == "A b" and found["published"].tzinfo
    assert web.search_gdelt(Fake("{}"), "x", 7) == []
    with pytest.raises(FetchError, match="too short"):
        web.search_gdelt(Fake("The keyword is too short."), "x", 7)


def test_reading_groups_does_not_leave_a_loop_running():
    telegram_account.read_groups(Path("x"), [("a", "F")], SINCE, FakeTelegram())
    with pytest.raises(RuntimeError):
        asyncio.get_running_loop()
