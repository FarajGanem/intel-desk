"""Public Telegram channels, read from the preview page that Telegram shows to everyone.

No account, key or phone number is involved. Groups, and channels whose owner turned the
preview off, are not shown there and are reported as unreadable.
"""

from __future__ import annotations

import datetime as dt
import re
from urllib.parse import quote

from lxml import html

from ..models import Item
from ..net import Fetcher, FetchError
from ..rumours import links_in

NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{3,31}")
MAX_PAGES = 10


def channel_name(text: str) -> str:
    """Accept @name, name and every form of t.me link."""
    text = re.sub(r"^(?:https?://)?(?:www\.)?(?:t|telegram)\.me/(?:s/)?", "", text.strip())
    name = text.removeprefix("@").split("/")[0].split("?")[0]
    if not NAME.fullmatch(name):
        raise FetchError("not a public channel name")
    return name


def _has(name: str) -> str:
    return f"contains(concat(' ', normalize-space(@class), ' '), ' {name} ')"


def _message_text(node) -> str:
    for br in node.xpath(".//br"):
        br.tail = "\n" + (br.tail or "")
    lines = (" ".join(line.split()) for line in node.text_content().splitlines())
    return "\n".join(line for line in lines if line)


def parse_page(markup: str, name: str, reliability: str = "F") -> tuple[list[Item], int]:
    """Messages on one preview page, and the lowest message number for paging back."""
    page = html.fromstring(markup)
    title = "".join(page.xpath(f"(//*[{_has('tgme_channel_info_header_title')}])[1]//text()"))
    items, numbers = [], []
    for block in page.xpath(f"//*[{_has('tgme_widget_message')}][@data-post]"):
        post = block.get("data-post")
        number = post.rsplit("/", 1)[-1]
        if not number.isdigit():
            continue
        numbers.append(int(number))
        # A reply repeats the start of the older message, which must not be mistaken for this one.
        texts = block.xpath(
            f".//*[{_has('tgme_widget_message_text')}]"
            f"[not(ancestor::*[{_has('tgme_widget_message_reply')}])]"
        )
        stamps = block.xpath(f".//*[{_has('tgme_widget_message_date')}]//time/@datetime")
        if not texts or not stamps:
            continue
        text = _message_text(texts[0])
        forwarded = block.xpath(f".//*[{_has('tgme_widget_message_forwarded_from_name')}]//@href")
        origin = f"t.me/{name.lower()}"
        if forwarded and (match := re.search(r"t\.me/([A-Za-z]\w{3,31})", forwarded[0])):
            origin = f"t.me/{match.group(1).lower()}"  # The words belong to the first channel.
        links = texts[0].xpath(".//a/@href")
        items.append(
            Item(
                "telegram",
                f"{title.strip() or name} (Telegram)",
                origin,
                f"https://t.me/{post}",
                text.splitlines()[0][:120] if text else "",
                text,
                dt.datetime.fromisoformat(stamps[0]),
                reliability,
                links=links_in(links),
                forwarded=forwarded[0].split("?")[0] if forwarded else "",
            )
        )
    return items, min(numbers, default=0)


def search_channel(
    fetcher: Fetcher, channel: str, words: str, reliability: str = "F"
) -> list[Item]:
    """The newest messages of a channel that contain the words, however old they are."""
    name = channel_name(channel)
    page = fetcher.get(f"https://t.me/s/{name}?q={quote(words)}")
    return parse_page(page.text, name, reliability)[0]


def read_channel(
    fetcher: Fetcher, channel: str, since: dt.datetime, reliability: str = "F"
) -> tuple[list[Item], bool]:
    """Messages since a date, and whether the whole period was covered."""
    name = channel_name(channel)
    items: list[Item] = []
    before = 0
    complete = False
    for _ in range(MAX_PAGES):
        url = f"https://t.me/s/{name}" + (f"?before={before}" if before else "")
        try:
            response = fetcher.get(url)
        except FetchError:
            if not before:
                raise
            break  # Keep what was read so far.
        found, lowest = parse_page(response.text, name, reliability)
        if not lowest:
            if not before:
                raise FetchError("no public preview: a group, a private channel or a wrong name")
            complete = True
            break
        items += found
        oldest = min((i.published for i in found), default=None)
        if (oldest and oldest < since) or lowest <= 1 or lowest == before:
            complete = True
            break
        before = lowest
    return [i for i in items if i.published >= since], complete
