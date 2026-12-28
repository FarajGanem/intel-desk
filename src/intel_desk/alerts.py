"""Short messages about changes, sent by your own Telegram bot."""

from __future__ import annotations

import os
import re
from html import escape

import httpx

from .labels import LABELS
from .models import Change, Update
from .vulnerabilities import Vulnerability

MAX_MESSAGE = 4000  # Telegram allows 4096 characters
MAX_CHANGES = 6


class AlertError(Exception):
    """The message was not sent. The text never contains the bot's token."""


class Telegram:
    def __init__(self, token: str, chat: str, client: httpx.Client | None = None):
        self._token = token
        self.chat = chat
        self.client = client or httpx.Client(timeout=20)

    def send(self, text: str) -> None:
        body = {
            "chat_id": self.chat,
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
        }
        self._call("sendMessage", body)

    def chats(self) -> dict[str, str]:
        """Who wrote to the bot lately: chat ids and names. For the first set-up."""
        found = {}
        for update in self._call("getUpdates", {}).get("result", []):
            chat = (update.get("message") or {}).get("chat") or {}
            if "id" in chat:
                found[str(chat["id"])] = chat.get("title") or chat.get("first_name") or "no name"
        return found

    def _call(self, method: str, body: dict) -> dict:
        url = f"https://api.telegram.org/bot{self._token}/{method}"
        try:
            response = self.client.post(url, json=body)
        except httpx.HTTPError:  # The error would show the address, and with it the token.
            raise AlertError("Telegram could not be reached") from None
        if response.status_code == 200:
            return response.json()
        reasons = {
            400: "Telegram refused the message. Check TELEGRAM_CHAT_ID",
            401: "Telegram rejected the bot token",
            403: "the bot may not write to this chat. Send it /start first",
            404: "Telegram rejected the bot token",
        }
        code = response.status_code
        raise AlertError(reasons.get(code, f"Telegram answered {code}"))


def from_environment() -> Telegram | None:
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    return Telegram(token, chat) if token and chat else None


def worth_telling(update: Update) -> list[Change]:
    return [change for change in update.changes if change.importance != "minor"]


def urgent(update: Update) -> list[Vulnerability]:
    """Attacks that already happen, and whatever CISA's table gives three days or less."""
    return [
        v for v in update.threats.vulnerabilities if v.exploited or v.urgency in {"now", "days"}
    ]


def message(title: str, update: Update) -> str:
    """The changes that matter, most important first, with a link to each source."""
    t = LABELS[update.task.language]
    told = worth_telling(update)
    alarms = urgent(update)
    items = {item.number: item for item in update.items}
    text = f"<b>{safe(title, 200)}</b>\n{t['changes']}: {len(told) + len(alarms)}"
    shown = 0
    for one in alarms[:MAX_CHANGES]:
        link = f'<a href="{escape(one.url, quote=True)}">{escape(one.id)}</a>'
        text += f"\n\n🔴 <b>{t['urgency'][one.urgency]}</b>\n{link}, {safe(one.software, 80)}. "
        text += t["news"][one.news]
        if one.fixed:
            text += f". {t['fixed']}: {safe(one.fixed, 40)}"
        shown += 1
    for change in told[:MAX_CHANGES]:
        links = {}
        for quote in change.news:
            item = items[quote.item]
            name = safe(item.source, 40)
            if item.url.startswith("https://"):
                name = f'<a href="{escape(item.url, quote=True)}">{name}</a>'
            links.setdefault(item.source, name)
        kind = t["new_passage"] if change.kind == "passage" else t["kinds"][change.kind]
        # The statement went through the second check. The comparison with it did not.
        text_now = change.text if change.kind == "contradiction" else change.finding.statement
        mark = "🔴 " if change.importance == "major" else ""
        block = f"\n\n{mark}<b>{kind}</b>\n{safe(text_now, 400)}\n"
        if change.kind != "passage":
            block += f"{t['confidence']}: {t[change.finding.confidence]}. "
        block += ", ".join(list(links.values())[:3])
        if len(text) + len(block) > MAX_MESSAGE - 100:
            break
        text += block
        shown += 1
    if len(told) + len(alarms) > shown:
        left = len(told) + len(alarms) - shown
        text += "\n\n" + t["more_changes"].format(n=left)
    return text


def safe(text: str, limit: int) -> str:
    """Plain text for Telegram, which turns every bare address into a link."""
    line = re.sub(r"\bhttp(s?)://", r"hxxp\1://", " ".join(text.split()))
    return escape(line if len(line) <= limit else line[: limit - 1] + "…", quote=False)
