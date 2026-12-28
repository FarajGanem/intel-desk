"""Groups and channels that the person's own Telegram account already belongs to.

This is off until the person signs in. It only reads chats the person listed by name. It never
joins a chat, sends anything, marks messages as read, or collects the names of members.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import re
from pathlib import Path

from ..models import Item
from ..net import FetchError

MAX_MESSAGES = 1000
MENTION = re.compile(r"(?<![\w/])@\w{4,32}")
MISSING = "reading groups needs an extra package: pip install 'intel-desk[groups]'"


def credentials() -> tuple[int, str]:
    number, secret = os.environ.get("TELEGRAM_API_ID", ""), os.environ.get("TELEGRAM_API_HASH", "")
    if not number.isdigit() or not secret:
        raise FetchError("TELEGRAM_API_ID and TELEGRAM_API_HASH are not set")
    return int(number), secret


def make_client(session: Path):
    number, secret = credentials()
    try:
        from telethon import TelegramClient
    except ImportError as error:
        raise FetchError(MISSING) from error
    session.parent.mkdir(parents=True, exist_ok=True)
    return TelegramClient(str(session), number, secret, receive_updates=False)


def login(session: Path) -> str:
    """Interactive sign-in. Telegram sends a code to the person's app."""

    async def run() -> str:
        client = make_client(session)
        await client.start()
        me = await client.get_me()
        await client.disconnect()
        return me.first_name or "your account"

    name = asyncio.run(run())
    for path in session.parent.glob(f"{session.name}*"):
        path.chmod(0o600)  # The file gives full access to the account.
    return name


async def _read(client, wanted: list[tuple[str, str]], since: dt.datetime):
    await client.connect()
    try:
        if not await client.is_user_authorized():
            raise FetchError("not signed in: run intel-desk telegram-login")
        names = {name.strip().removeprefix("@").casefold(): letter for name, letter in wanted}
        items: list[Item] = []
        found = set()
        async for dialog in client.iter_dialogs():
            if not (dialog.is_group or dialog.is_channel):
                continue  # Private conversations are never read.
            username = getattr(dialog.entity, "username", None) or ""
            key = next((k for k in (username.casefold(), dialog.name.casefold()) if k in names), "")
            if not key:
                continue
            found.add(key)
            async for message in client.iter_messages(dialog.entity, limit=MAX_MESSAGES):
                if message.date < since:
                    break
                if not message.message:
                    continue
                if username:
                    url = f"https://t.me/{username}/{message.id}"
                else:
                    url = f"https://t.me/c/{dialog.entity.id}/{message.id}"
                text = MENTION.sub("[user]", message.message)
                items.append(
                    Item(
                        "group",
                        f"{dialog.name} (Telegram)",
                        f"t.me/{username.lower() or dialog.entity.id}",
                        url,
                        text.splitlines()[0][:120],
                        text,
                        message.date,
                        names[key],
                    )
                )
        return items, sorted(set(names) - found)
    finally:
        await client.disconnect()


def read_groups(
    session: Path, wanted: list[tuple[str, str]], since: dt.datetime, client=None
) -> tuple[list[Item], list[str]]:
    """Messages from the listed chats, and the names the account does not belong to."""

    async def run():
        return await _read(client or make_client(session), wanted, since)

    try:
        return asyncio.run(run())
    except FetchError:
        raise
    except Exception as error:  # Telethon has many error types, and none should end the report.
        raise FetchError(f"Telegram refused the request ({type(error).__name__})") from error
