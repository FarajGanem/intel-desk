"""Clean, compare and rank what was collected. All of it is plain code, without AI."""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from collections import Counter

from .models import Item, Task

MAX_PER_ORIGIN = 12
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PHONE = re.compile(
    r"(?<![\w/=.-])(?:\+\d[\d\s().-]{7,15}\d|\(\d{3}\)\s?\d{3}-\d{4}|\d{3}-\d{3}-\d{4}|0\d{1,2}-\d{7})(?!\w)"
)
FILLER = """
    a about above after all also an and any are as at be been before being between but by can
    collect could did do does during each find for from gather give had has have how i if in
    into is it its last latest list main me month more most my new news of on or our out over
    recent report research should so some such summarize than that the their them then there
    these they this those through to under us was we week were what when where which while who
    why will with would year you your days happened happening של על את עם זה זו הוא היא הם הן או
    גם כל מה מי איך איפה מתי למה כי אם לא כן יש אין אני אנחנו האם לגבי בין אחרי לפני דוח תמצא
    תאסוף מידע חודש שבוע שנה ימים האחרון האחרונים האחרונה אחרונים היו היה הייתה להיות
"""
STOPWORDS = set(FILLER.split())


def redact(text: str) -> str:
    """Personal contact details are never needed for a report, so they are not kept."""
    return PHONE.sub("[phone removed]", EMAIL.sub("[email removed]", text))


def plain(text: str) -> str:
    for old, new in (("’", "'"), ("‘", "'"), ("“", '"'), ("”", '"'), ("–", "-"), ("—", "-")):
        text = text.replace(old, new)
    return " ".join(text.casefold().split())


def contains_quote(item: Item, quote: str) -> bool:
    """True when the quote is really in the text. Very short quotes prove nothing."""
    wanted = plain(quote).strip(" .\"'")
    return len(wanted) >= 12 and wanted in plain(f"{item.title}\n{item.text}")


def words_of(task: str) -> list[str]:
    """Search words for offline mode: the task without its filler words."""
    found = re.findall(r"[\w][\w.+-]*[\w]", task.casefold())
    return list(dict.fromkeys(w for w in found if w not in STOPWORDS and not w.isdigit()))[:12]


def hits(text: str, keywords: list[str]) -> int:
    """How many different keywords appear. English words match from their start."""
    text = plain(text)
    count = 0
    for keyword in keywords:
        keyword = plain(keyword)
        if not keyword:
            continue
        if keyword.isascii():
            count += bool(re.search(rf"(?<!\w){re.escape(keyword)}", text))
        else:  # Hebrew and Arabic attach prefixes to the word, so its start is not marked.
            count += keyword in text
    return count


def _shingles(text: str) -> set[tuple[str, ...]]:
    words = re.findall(r"\w+", plain(text))
    return {tuple(words[i : i + 5]) for i in range(max(1, len(words) - 4))}


def mark_copies(items: list[Item]) -> None:
    """Find reposts, so that ten copies of one report never count as ten sources."""
    seen: list[tuple[Item, set]] = []
    for item in items:
        own = _shingles(item.text)
        item.same_as = 0
        for other, theirs in seen:
            smaller = min(len(own), len(theirs))
            if smaller >= 8 and len(own & theirs) / smaller >= 0.6:
                item.same_as = other.number
                break
        else:
            seen.append((item, own))


def select(
    items: list[Item],
    task: Task,
    keywords: list[str],
    limit: int = 40,
    needed: int = 1,
    known: list[Item] | None = None,
    first: int = 1,
) -> list[Item]:
    """Keep what is on topic and inside the period, best first, then number it by date.

    A repeated check passes the items it knows. Reposts of those are not news, so they are dropped.
    """
    now = dt.datetime.now(dt.UTC)
    kept: dict[str, Item] = {}
    for item in items:
        # An old vulnerability can still be open, and a claim can be older than expected.
        old_record = item.kind == "record" or task.claim
        if (
            item.published
            and not old_record
            and not task.since <= item.published <= now + dt.timedelta(days=1)
        ):
            continue
        item.title, item.text = redact(item.title.strip()), redact(item.text.strip())
        if not item.text:
            continue
        found = hits(f"{item.title}\n{item.text}", keywords)
        if found < needed and not item.requested:
            continue
        item.score = found + 2 * hits(item.title, keywords) + (2 if item.requested else 0)
        item.sha256 = hashlib.sha256(item.text.encode()).hexdigest()
        key = item.url.rstrip("/")
        if key not in kept or len(item.text) > len(kept[key].text):
            kept[key] = item
    per_origin: Counter[str] = Counter()
    chosen = []
    for item in sorted(kept.values(), key=lambda i: -i.score):
        if per_origin[item.origin] < MAX_PER_ORIGIN and len(chosen) < limit:
            per_origin[item.origin] += 1
            chosen.append(item)
    oldest = dt.datetime.min.replace(tzinfo=dt.UTC)
    chosen.sort(key=lambda i: (i.published or oldest, i.url))
    for number, item in enumerate(chosen, first):
        item.number = number
    mark_copies([*(known or []), *chosen])
    old = {item.number for item in known or []}
    return [item for item in chosen if item.same_as not in old]


def added_text(before: str, now: str) -> str:
    """The lines of a page that were not there last time."""
    old = {plain(line) for line in before.splitlines()}
    return "\n".join(line for line in now.splitlines() if line.strip() and plain(line) not in old)
