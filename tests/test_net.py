import httpx
import pytest
from conftest import make_fetcher

from intel_desk import net
from intel_desk.net import FetchError, check_public, clean

ALLOW_ALL = (200, "text/plain", "User-agent: *\nDisallow: /private\n")


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://[::1]/",
        "http://localhost/",
        "file:///etc/passwd",
        "https://user:pw@example.com/",
        "https://8.8.8.8:8080/",
        "https://8.8.8.8:99999/",
    ],
)
def test_private_and_odd_addresses_are_refused(url):
    with pytest.raises(FetchError):
        check_public(url)


def test_public_address_is_accepted():
    check_public("https://8.8.8.8/")


def test_redirect_to_a_private_address_is_refused():
    pages = {
        "https://8.8.8.8/robots.txt": ALLOW_ALL,
        "https://8.8.8.8/a": (302, "text/html", "", {"location": "http://127.0.0.1/admin"}),
    }
    fetcher = make_fetcher(pages, check=check_public)
    with pytest.raises(FetchError, match="public"):
        fetcher.get("https://8.8.8.8/a")
    assert "http://127.0.0.1/admin" not in fetcher.calls


def test_robots_txt_is_respected_and_read_once():
    pages = {
        "https://a.example/robots.txt": ALLOW_ALL,
        "https://a.example/ok": (200, "text/html", "fine"),
        "https://a.example/private/x": (200, "text/html", "no"),
    }
    fetcher = make_fetcher(pages)
    assert fetcher.get("https://a.example/ok").text == "fine"
    with pytest.raises(FetchError, match=r"robots\.txt"):
        fetcher.get("https://a.example/private/x")
    assert fetcher.calls.count("https://a.example/robots.txt") == 1


def test_a_site_with_broken_robots_is_left_alone():
    pages = {"https://a.example/robots.txt": (500, "text/plain", "")}
    with pytest.raises(FetchError, match=r"robots\.txt"):
        make_fetcher(pages).get("https://a.example/x")


def test_pause_between_requests_to_one_site():
    waits = []
    pages = {f"https://a.example/{n}": (200, "text/html", "x") for n in range(3)}
    fetcher = make_fetcher(pages, sleep=waits.append, pause=5)
    for url in pages:
        fetcher.get(url, robots=False)
    assert len(waits) == 2 and all(4 < wait <= 5 for wait in waits)


def test_too_many_requests_waits_and_tries_once_more():
    waits = []
    pages = {"https://a.example/x": (429, "text/html", "", {"retry-after": "7"})}
    fetcher = make_fetcher(pages, sleep=waits.append)
    with pytest.raises(FetchError, match="429"):
        fetcher.get("https://a.example/x", robots=False)
    assert waits == [7] and len(fetcher.calls) == 2


def test_large_pages_stop_early(monkeypatch):
    monkeypatch.setattr(net, "MAX_BYTES", 100)
    fetcher = make_fetcher({"https://a.example/x": (200, "text/html", "x" * 500)})
    with pytest.raises(FetchError, match="large"):
        fetcher.get("https://a.example/x", robots=False)


def test_connection_problem_becomes_a_plain_message():
    def fail(request):
        raise httpx.ConnectError("boom")

    fetcher = make_fetcher({})
    fetcher.client = httpx.Client(transport=httpx.MockTransport(fail))
    with pytest.raises(FetchError, match="could not be reached"):
        fetcher.get("https://a.example/x", robots=False)


def test_clean_removes_only_campaign_tags():
    assert clean("https://a.example/x?utm_source=r&id=5#top") == "https://a.example/x?id=5"
    assert clean("https://a.example/x?q=a%20b") == "https://a.example/x?q=a%20b"
