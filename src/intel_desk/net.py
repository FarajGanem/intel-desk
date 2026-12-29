"""Polite and careful downloads.

Addresses come from search results and feeds, so they are untrusted. Only public web
addresses are opened, robots.txt is respected, and each site gets one request at a time.
"""

from __future__ import annotations

import copy
import ipaddress
import re
import socket
import time
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import getproxies
from urllib.robotparser import RobotFileParser

import httpx

AGENT = "intel-desk"
USER_AGENT = f"{AGENT}/1.0 (research tool; respects robots.txt)"
MAX_BYTES = 5_000_000
MAX_DATA = 40_000_000  # databases send more in one answer than a page
MAX_REDIRECTS = 5
MAX_WAIT = 30
CAMPAIGN = re.compile(r"utm_|at_(medium|campaign)$", re.I)


class FetchError(Exception):
    """A page could not be read. The message is shown in the report."""


def check_public(url: str) -> None:
    """Refuse anything that is not a public web address, such as a router or cloud metadata."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username:
        raise FetchError("not a web address")
    try:
        port = parts.port
    except ValueError as error:
        raise FetchError("not a web address") from error
    if port not in {None, 80, 443}:
        raise FetchError("unusual port")
    try:
        addresses = [ipaddress.ip_address(parts.hostname)]
    except ValueError:
        try:
            found = socket.getaddrinfo(parts.hostname, None, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as error:
            if getproxies().get("https") and "." in parts.hostname:
                return  # Behind a proxy, names may only be resolved by the proxy.
            raise FetchError("the site was not found") from error
        addresses = [ipaddress.ip_address(entry[4][0].split("%")[0]) for entry in found]
    if not all(address.is_global for address in addresses):
        raise FetchError("not a public address")


def clean(url: str) -> str:
    """The address without campaign tags and page position, so that one page has one address."""
    parts = urlsplit(url.strip())
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    kept = [(k, v) for k, v in pairs if not CAMPAIGN.match(k)]
    query = parts.query if len(kept) == len(pairs) else urlencode(kept)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


class Fetcher:
    def __init__(
        self,
        client: httpx.Client | None = None,
        pause: float = 1.0,
        check=check_public,
        sleep=time.sleep,
    ):
        self.client = client or httpx.Client(timeout=20.0, headers={"User-Agent": USER_AGENT})
        self.pause = pause
        self.check = check
        self.sleep = sleep
        self.timeout: float | None = None  # seconds, when shorter than the client's own
        self._last: dict[str, float] = {}
        self._robots: dict[str, RobotFileParser | None] = {}

    def hasty(self, seconds: float) -> Fetcher:
        """The same downloads, but giving up sooner. For many sites that may not answer."""
        other = copy.copy(self)
        other.timeout = seconds
        return other

    def json(self, url: str, body: dict | None = None, *, pause: float = 1.0, shape: type = dict):
        """Ask a public database. These are made for programs, so robots.txt does not apply."""
        if body is None:
            response = self.get(url, robots=False, pause=pause, limit=MAX_DATA)
        else:
            self.check(url)
            response = self._request(url, pause, MAX_DATA, body)
            if response.status_code != 200:
                raise FetchError(f"the site answered {response.status_code}")
        try:
            found = response.json()
        except ValueError as error:
            raise FetchError("the answer could not be read") from error
        if not isinstance(found, shape):
            raise FetchError("the answer could not be read")
        return found

    def get(
        self,
        url: str,
        *,
        robots: bool = True,
        pause: float | None = None,
        limit: int | None = None,
    ) -> httpx.Response:
        """Download a page. Every redirect is checked like a new address."""
        for _ in range(MAX_REDIRECTS + 1):
            self.check(url)
            if robots and not self._allowed(url):
                raise FetchError("robots.txt does not allow it")
            response = self._request(url, self.pause if pause is None else pause, limit)
            if response.status_code == 429:  # Too many requests: wait as asked, then try once more.
                asked = response.headers.get("retry-after", "")
                self.sleep(min(int(asked) if asked.isdigit() else 10, MAX_WAIT))
                response = self._request(url, 0, limit)
            if response.is_redirect:
                url = urljoin(url, response.headers.get("location", ""))
                continue
            if response.status_code != 200:
                raise FetchError(f"the site answered {response.status_code}")
            return response
        raise FetchError("too many redirects")

    def _request(
        self, url: str, pause: float, limit: int | None = None, body: dict | None = None
    ) -> httpx.Response:
        host = urlsplit(url).netloc
        wait = self._last.get(host, float("-inf")) + pause - time.monotonic()
        if wait > 0:
            self.sleep(wait)
        try:
            method = "POST" if body is not None else "GET"
            more = {"timeout": self.timeout} if self.timeout else {}
            with self.client.stream(
                method, url, json=body, follow_redirects=False, **more
            ) as response:
                content = b""
                for chunk in response.iter_bytes():
                    content += chunk
                    if len(content) > (limit or MAX_BYTES):
                        raise FetchError("the page is too large")
        except httpx.HTTPError as error:
            raise FetchError("the site could not be reached") from error
        finally:
            self._last[host] = time.monotonic()
        headers = {
            key: value
            for key, value in response.headers.items()
            if key.lower() not in {"content-encoding", "content-length", "transfer-encoding"}
        }
        return httpx.Response(
            response.status_code, headers=headers, content=content, request=response.request
        )

    def _allowed(self, url: str) -> bool:
        parts = urlsplit(url)
        site = f"{parts.scheme}://{parts.netloc}"
        if site not in self._robots:
            self._robots[site] = self._load_robots(site)
        rules = self._robots[site]
        return rules is None or rules.can_fetch(AGENT, url)

    def _load_robots(self, site: str) -> RobotFileParser | None:
        """None means no rules. A site that fails to answer is left alone, as RFC 9309 asks."""
        rules = RobotFileParser()
        url = f"{site}/robots.txt"
        for _ in range(MAX_REDIRECTS + 1):
            self.check(url)
            response = self._request(url, 0)
            if not response.is_redirect:
                break
            url = urljoin(url, response.headers.get("location", ""))
        if 400 <= response.status_code < 500:
            return None
        if response.status_code != 200:
            rules.disallow_all = True
            return rules
        rules.parse(response.text.splitlines())
        return rules
