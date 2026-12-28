import httpx
import pytest
from conftest import NOW, make_item

from intel_desk.alerts import AlertError, Telegram, from_environment, message
from intel_desk.models import Change, Finding, Plan, Quote, Task, Update


def make_update(count=1, language="en", text="Ninety packages <b>were</b> removed", **more):
    item = make_item(1, "text", source="News & Co")
    changes = []
    kind = {"kind": "new", "importance": "major"} | more
    for _ in range(count):
        found = Finding(1, text, "fact", "", "moderate", "", [Quote(1, "text")], [])
        changes.append(Change(text=text, finding=found, news=found.evidence, **kind))
    plan = Plan("T", ["Q"], ["k"], [])
    return Update(Task("t", language), plan, "m", NOW, [item], changes=changes)


def test_text_from_strangers_cannot_become_markup_or_a_bad_link():
    text = message("A < B", make_update(text="See http://evil.example <a href='x'>here</a>"))
    assert "A &lt; B" in text and "hxxp://evil.example" in text and "<a href='x'>" not in text
    assert '<a href="https://site1.example/a">News &amp; Co</a>' in text


def test_long_lists_are_cut_and_minor_changes_left_out():
    text = message("T", make_update(20, text="long " * 200))
    assert len(text) < 4096 and "14 more" in text
    assert text.count("<b>") == text.count("</b>")
    assert "What changed: 0" in message("T", make_update(importance="minor"))
    assert "מה השתנה" in message("T", make_update(language="he"))


@pytest.mark.parametrize("status", [400, 401, 403, 500])
def test_errors_do_not_show_the_token(status):
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(status)))
    with pytest.raises(AlertError) as error:
        Telegram("secret-token", "1", client).send("x")
    assert "secret-token" not in str(error.value)

    def broken(request):
        raise httpx.ConnectError(f"no route to {request.url}")

    client = httpx.Client(transport=httpx.MockTransport(broken))
    with pytest.raises(AlertError) as error:
        Telegram("secret-token", "1", client).send("x")
    assert "secret-token" not in str(error.value) and error.value.__suppress_context__


def test_both_settings_are_needed(monkeypatch):
    assert from_environment() is None
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "a")
    assert from_environment() is None
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "b")
    assert from_environment().chat == "b"


def test_the_bot_can_say_which_chats_wrote_to_it():
    updates = [{"message": {"chat": {"id": 42, "first_name": "Me"}}}, {"edited_message": {}}]
    transport = httpx.MockTransport(lambda r: httpx.Response(200, json={"result": updates}))
    assert Telegram("t", "", httpx.Client(transport=transport)).chats() == {"42": "Me"}
