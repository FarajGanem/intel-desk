"""Short messages about changes, sent by your own Telegram bot."""

from __future__ import annotations

import os
import re
from html import escape

import httpx

from .labels import LABELS
from .models import Change, Update
from .threats import defang
from .vendors import sentence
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


def count(update: Update) -> int:
    return (
        len(worth_telling(update))
        + len(urgent(update))
        + (update.trail.news_count if update.trail else 0)
        + sum(rival.news_count for rival in update.rivals)
        + sum(len(one.news) for one in update.impersonation)
        + sum(len(one.news) for one in update.checks)
    )


def _trail_lines(update: Update, t: dict) -> list[str]:
    trail = update.trail
    if not trail:
        return []
    lines = []
    if trail.changed:
        now, old = t["claim_status"][trail.status], t["claim_status"][trail.before]
        lines.append(f"🔴 <b>{now}</b>\n{t['status_before'].format(status=old)}")
    if trail.earlier:
        one = trail.first
        when = one.when.replace("T", " ")
        lines.append(f"<b>{t['first_seen']}</b>\n{_link(one.url, one.source)}, {when}")
    for one in trail.news:
        who = f", {t['official']}" if one.official else ""
        text = f"<b>{t['stances'][one.stance]}{who}</b>\n{_link(one.url, one.source)}"
        lines.append(text + (f": “{safe(one.quote, 300)}”" if one.quote else ""))
    return lines


def _link(url: str, text: str, limit: int = 80) -> str:
    name = safe(text, limit)
    return f'<a href="{escape(url, quote=True)}">{name}</a>' if url.startswith("https://") else name


def _rival_lines(update: Update, t: dict) -> list[str]:
    """Prices first, because they are what people want to hear about at once."""
    prices, others = [], []

    def price(p) -> str:
        if p.kind != "paid":
            return t["price_kinds"][p.kind]
        return " ".join(filter(None, (safe(p.shown, 40), t["periods"][p.period])))

    for c in update.rivals:
        for p in c.price_news:
            text = f"🔴 <b>{t['price_news'][p.news]}</b>\n{_link(c.price_page, c.name)}, "
            text += f"{safe(p.plan, 80)}: {price(p)}"
            if p.before:
                text += f". {t['before']}: {price(p.before)}"
            prices.append(text)
        if c.moves:
            text = f"<b>{t['hiring']}</b>\n{_link(c.board, c.name)}: "
            text += t["hiring_line"].format(open=len(c.jobs), new=len(c.opened))
            if c.closed:
                text += ", " + t["closed_line"].format(n=len(c.closed))
            others.append(text)
        others += [
            f"<b>{t['announcement']}</b>\n{safe(c.name, 80)}: {_link(x.url, x.title, 200)}"
            for x in c.launches
        ]
    return prices + others


def _vendor_lines(update: Update, t: dict) -> list[str]:
    lines = []
    for check in update.checks:
        for record in check.news:
            mark = "🔴 " if record.level in {"stop", "high"} else ""
            text = f"{mark}<b>{safe(check.vendor.name, 80)}: {t['vendor_areas'][record.area]}</b>"
            lines.append(f"{text}\n{_link(record.url, sentence(record, t), 300)}")
    return lines


def _lookalike_lines(update: Update, t: dict) -> list[str]:
    """Disarmed, because Telegram turns every domain into a link."""
    lines = []
    for one in (one for result in update.impersonation for one in result.news):
        mark = "🔴 " if one.level in {"urgent", "high"} else ""
        text = f"{mark}<b>{t['lookalike_news'][one.news]}</b>\n{safe(defang(one.domain), 200)}"
        text += f" ({safe(defang(one.shown), 200)})" if one.shown else ""
        text += f". {t['lookalike_level']}: {t['lookalike_levels'][one.level]}"
        if one.signs:
            text += ". " + ", ".join(t["lookalike_signs"][sign] for sign in one.signs)
        lines.append(text)
    return lines


def message(title: str, update: Update) -> str:
    """The changes that matter, most important first, with a link to each source."""
    t = LABELS[update.task.language]
    told = worth_telling(update)
    alarms = urgent(update)
    items = {item.number: item for item in update.items}
    text = f"<b>{safe(title, 200)}</b>\n{t['changes']}: {count(update)}"
    shown = 0
    for one in alarms[:MAX_CHANGES]:
        link = f'<a href="{escape(one.url, quote=True)}">{escape(one.id)}</a>'
        text += f"\n\n🔴 <b>{t['urgency'][one.urgency]}</b>\n{link}, {safe(one.software, 80)}. "
        text += t["news"][one.news]
        if one.fixed:
            text += f". {t['fixed']}: {safe(one.fixed, 40)}"
        shown += 1
    kinds = (_trail_lines, _vendor_lines, _lookalike_lines, _rival_lines)
    records = [line for lines in kinds for line in lines(update, t)[:MAX_CHANGES]]
    for line in records:
        if len(text) + len(line) > MAX_MESSAGE - 100:
            break
        text += f"\n\n{line}"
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
    if left := count(update) - shown:
        text += "\n\n" + t["more_changes"].format(n=left)
    return text


def safe(text: str, limit: int) -> str:
    """Plain text for Telegram, which turns every bare address into a link."""
    line = re.sub(r"\bhttp(s?)://", r"hxxp\1://", " ".join(text.split()))
    return escape(line if len(line) <= limit else line[: limit - 1] + "…", quote=False)
