"""Websites: feeds, two free search services, and the text of single pages."""

from __future__ import annotations

import calendar
import datetime as dt
import json
import re
from urllib.parse import urlencode, urljoin, urlsplit

import feedparser
import trafilatura
from lxml import html

from ..config import Source, Sources
from ..models import Item
from ..net import Fetcher, FetchError, clean
from ..rumours import links_in

GDELT = "https://api.gdeltproject.org/api/v2/doc/doc"
HACKER_NEWS = "https://hn.algolia.com/api/v1/search_by_date"


def domain_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().removeprefix("www.")


def _text_of(markup: str) -> str:
    try:
        return " ".join(html.fromstring(markup).text_content().split()) if markup.strip() else ""
    except (ValueError, html.etree.ParserError):
        return ""


def _date(value: str | None) -> dt.datetime | None:
    try:
        found = dt.datetime.fromisoformat(value or "")
    except ValueError:
        return None
    return found if found.tzinfo else found.replace(tzinfo=dt.UTC)


def _exact_date(tree) -> dt.datetime | None:
    """The hour of publication, which only the page's own data for search engines gives."""
    stamps = tree.xpath(
        '//meta[@property="article:published_time" or @itemprop="datePublished"]/@content'
    )
    for script in tree.xpath('//script[@type="application/ld+json"]/text()'):
        stamps += re.findall(r'"datePublished"\s*:\s*"([^"]+)"', script)
    return next((found for stamp in stamps if (found := _date(stamp))), None)


def read_page(fetcher: Fetcher, url: str, sources: Sources, **known) -> Item:
    """Download one page and keep only the article text."""
    response = fetcher.get(url)
    kind = response.headers.get("content-type", "").split(";")[0].strip()
    if kind == "text/plain":
        text, title, published, links = response.text, "", None, []
    elif kind in {"text/html", "application/xhtml+xml", ""}:
        found = trafilatura.bare_extraction(response.content, url=url, with_metadata=True)
        if not found or not found.text or len(found.text) < 80:
            raise FetchError("no readable text")
        text, title, published = found.text, found.title or "", _date(found.date)
        tree = html.fromstring(response.content)
        exact = _exact_date(tree)
        if exact and (not published or abs(exact - published) < dt.timedelta(days=2)):
            published = exact
        links = links_in([urljoin(url, a.strip()) for a in tree.xpath("//p//a/@href")])
    else:
        raise FetchError(f"not a text page ({kind})")
    domain = domain_of(str(response.request.url))
    return Item(
        kind="page",
        source=known.get("source") or domain,
        origin=domain,
        url=url,
        title=known.get("title") or title or url,
        text=text,
        published=known.get("published") or published,
        reliability=known.get("reliability") or sources.rating_for(domain),
        requested=known.get("requested", False),
        links=links,
    )


def read_feed(fetcher: Fetcher, feed: Source) -> list[Item]:
    """Headlines and summaries. The pages behind them are opened later, if they fit."""
    parsed = feedparser.parse(fetcher.get(feed.url, robots=False).content)
    if not parsed.entries:
        raise FetchError("the feed is empty or not valid")
    items = []
    for entry in parsed.entries:
        try:
            url = clean(entry.get("link", ""))
        except ValueError:
            continue
        if not domain_of(url):
            continue
        stamp = entry.get("published_parsed") or entry.get("updated_parsed")
        when = dt.datetime.fromtimestamp(calendar.timegm(stamp), dt.UTC) if stamp else None
        body = " ".join(part.get("value", "") for part in entry.get("content", []))
        text = max(_text_of(body), _text_of(entry.get("summary", "")), key=len)
        title = _text_of(entry.get("title", ""))
        items.append(
            Item(
                "news",
                feed.name,
                domain_of(url),
                url,
                title,
                text or title,
                when,
                feed.reliability,
                excerpt_only=True,
            )
        )
    return items


def search_gdelt(fetcher: Fetcher, query: str, days: int, limit: int = 15) -> list[dict]:
    """News search over GDELT, a free index of world news. It allows a request every 5 seconds."""
    params = {
        "query": query,
        "mode": "artlist",
        "format": "json",
        "maxrecords": limit,
        "timespan": f"{min(days, 90)}d",
        "sort": "hybridrel",
    }
    url = f"{GDELT}?{urlencode(params)}"
    response = fetcher.get(url, robots=False, pause=6.0)
    try:
        articles = json.loads(response.text, strict=False).get("articles", [])
    except (ValueError, AttributeError) as error:
        raise FetchError(f"the search was refused: {response.text.strip()[:80]}") from error
    found = []
    for article in articles:
        try:
            when = dt.datetime.strptime(article.get("seendate", ""), "%Y%m%dT%H%M%SZ")
        except ValueError:
            continue
        found.append(
            {
                "url": article.get("url", ""),
                "title": " ".join(article.get("title", "").split()),
                "published": when.replace(tzinfo=dt.UTC),
            }
        )
    return found


def search_hacker_news(fetcher: Fetcher, query: str, days: int, limit: int = 10) -> list[dict]:
    """Links that a technical community discussed. Only the linked page is used."""
    since = int((dt.datetime.now(dt.UTC) - dt.timedelta(days=days)).timestamp())
    params = {
        "query": query,
        "tags": "story",
        "numericFilters": f"created_at_i>{since},points>2",
        "hitsPerPage": limit,
        "typoTolerance": "false",  # Otherwise npm also finds NumPy.
    }
    response = fetcher.get(f"{HACKER_NEWS}?{urlencode(params)}", robots=False)
    try:
        hits = response.json()["hits"]
    except (ValueError, KeyError, TypeError) as error:
        raise FetchError("the search gave no usable answer") from error
    return [{"url": h["url"], "title": h.get("title") or ""} for h in hits if h.get("url")]
