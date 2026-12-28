"""Secrets from .env, and the list of sources from sources.toml."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

LETTERS = "ABCDEF"


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Source:
    name: str
    url: str = ""
    reliability: str = "F"
    site: str = ""  # website of the same publisher, for a Telegram channel


@dataclass
class Sources:
    feeds: list[Source] = field(default_factory=list)
    channels: list[Source] = field(default_factory=list)
    groups: list[Source] = field(default_factory=list)
    ratings: dict[str, str] = field(default_factory=dict)

    def rating_for(self, domain: str) -> str:
        """The rating of a domain or of the site it belongs to."""
        parts = domain.lower().split(".")
        for start in range(len(parts) - 1):
            if letter := self.ratings.get(".".join(parts[start:])):
                return letter
        return "F"


def _letter(value: object, where: str) -> str:
    letter = str(value).strip().upper()
    if len(letter) != 1 or letter not in LETTERS:
        raise ConfigError(f"{where}: reliability must be one letter from A to F")
    return letter


def load_sources(path: Path) -> Sources:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ConfigError(f"cannot read {path}: {error.strerror}") from error
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise ConfigError(f"{path.name} is not valid: {error}") from error

    def read(kind: str, needs_url: bool = False) -> list[Source]:
        found = []
        for entry in data.get(kind, []):
            name = str(entry.get("name", "")).strip()
            url = str(entry.get("url", "")).strip()
            if not name or (needs_url and not url):
                raise ConfigError(f"{path.name}: every entry under {kind} needs a name and url")
            letter = _letter(entry.get("reliability", "F"), f"{path.name}, {name}")
            site = str(entry.get("site", "")).strip().lower().removeprefix("www.")
            found.append(Source(name, url, letter, site))
        return found

    ratings = {
        str(domain).lower().removeprefix("www."): _letter(letter, f"{path.name}, {domain}")
        for domain, letter in data.get("ratings", {}).items()
    }
    feeds = read("feeds", True)
    for feed in feeds:  # Pages of a feed's website that turn up in a search get the same letter.
        host = (urlsplit(feed.url).hostname or "").lower().removeprefix("www.")
        ratings.setdefault(host, feed.reliability)
    return Sources(feeds, read("channels"), read("groups"), ratings)


def load_env_file(path: Path = Path(".env")) -> None:
    """Read KEY=value lines into the environment. Existing variables win."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            value = value.strip().strip("\"'")
            if value:
                os.environ.setdefault(key.strip(), value)
