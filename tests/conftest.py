import datetime as dt
import json

import httpx
import pytest

from intel_desk.llm import OpenRouter
from intel_desk.models import Item
from intel_desk.net import Fetcher

NOW = dt.datetime.now(dt.UTC)


def make_item(number=1, text="", **more):
    base = {
        "kind": "page",
        "source": f"Site {number}",
        "origin": f"site{number}.example",
        "url": f"https://site{number}.example/a",
        "title": f"Title {number}",
        "text": text or f"Unrelated text number {number} about a registry attack.",
        "published": NOW - dt.timedelta(days=1),
        "number": number,
    }
    return Item(**(base | more))


def make_fetcher(pages, **more):
    """A fetcher over a dict of address to (status, content type, body, headers)."""
    calls = []

    def answer(request):
        calls.append(str(request.url))
        entry = pages.get(str(request.url), (404, "text/plain", "", {}))
        status, kind, body, headers = (*entry, {})[:4]
        return httpx.Response(status, headers={"content-type": kind, **headers}, content=body)

    client = httpx.Client(transport=httpx.MockTransport(answer))
    options = {"check": lambda url: None, "sleep": lambda seconds: None} | more
    fetcher = Fetcher(client, **options)
    fetcher.calls = calls
    return fetcher


def make_llm(answers, **more):
    """An OpenRouter client that gets the given answers in order. Dicts become model output."""
    sent = []
    queue = list(answers)

    def answer(request):
        sent.append(json.loads(request.content))
        given = queue.pop(0)
        if isinstance(given, httpx.Response):
            return given
        choice = {"finish_reason": "stop", "message": {"content": json.dumps(given)}}
        return httpx.Response(200, json={"choices": [choice], "usage": {"cost": 0.25}})

    client = httpx.Client(transport=httpx.MockTransport(answer))
    llm = OpenRouter("test-key", client=client, sleep=lambda seconds: None, **more)
    llm.sent = sent
    return llm


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    for name in (
        "OPENROUTER_API_KEY",
        "TELEGRAM_API_ID",
        "TELEGRAM_API_HASH",
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_CHAT_ID",
    ):
        monkeypatch.delenv(name, raising=False)
