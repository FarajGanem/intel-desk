import time

import pytest
from fastapi.testclient import TestClient
from test_pipeline import make_desk

from intel_desk.models import Task
from intel_desk.watch import Watches
from intel_desk.web import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app(make_desk, tmp_path, "offline")
    with TestClient(app, base_url="http://127.0.0.1") as found:
        yield found


def test_from_task_to_report(client):
    form = {"task": "What closed the port?", "days": "30", "language": "en"}
    answer = client.post("/tasks", data=form, follow_redirects=False)
    page = answer.headers["location"]
    assert answer.status_code == 303
    for _ in range(100):
        text = client.get(page).text
        if "<iframe" in text:
            break
        time.sleep(0.05)
    assert "Sources for Excel" in text
    report = client.get(f"{page}/report.html")
    assert "crane fell" in report.text
    assert "default-src 'none'" in report.headers["content-security-policy"]
    assert client.get(f"{page}/sources.csv").status_code == 200
    assert client.get(f"{page}/run.json").status_code == 404
    assert page in client.get("/").text


def test_requests_from_elsewhere_are_refused(client):
    form = {"task": "What closed the port?"}
    hostile = {"sec-fetch-site": "cross-site"}
    assert client.post("/tasks", data=form, headers=hostile).status_code == 403
    assert client.get("/", headers={"host": "evil.example"}).status_code == 400


def test_wrong_input(client):
    assert client.post("/tasks", data={"task": "x"}).status_code == 422
    assert client.post("/tasks", data={"task": "long enough", "days": "0"}).status_code == 422
    assert client.get("/reports/..%2f..%2fetc").status_code == 404
    assert client.get("/reports/none").status_code == 404
    assert client.get("/health").json() == {"status": "ok"}


def wait_for(client, page, wanted):
    for _ in range(100):
        text = client.get(page).text
        if wanted in text:
            return text
        time.sleep(0.05)
    raise AssertionError(f"{wanted!r} did not appear")


def test_a_repeated_task_becomes_a_watch(client):
    form = {"task": "What closed the port?", "repeat": "1d"}
    page = client.post("/tasks", data=form, follow_redirects=False).headers["location"]
    assert page.startswith("/watches/")
    text = wait_for(client, page, "Next check")
    assert "Checked every day" in text and "First report" in text
    assert "Every day" in client.get("/").text

    client.post(f"{page}/check")
    wait_for(client, page, "Nothing new")
    assert "Paused" in client.post(f"{page}/pause").text
    assert "Paused" not in client.post(f"{page}/resume").text
    hostile = {"sec-fetch-site": "cross-site"}
    assert client.post(f"{page}/delete", headers=hostile).status_code == 403
    assert client.post(f"{page}/explode").status_code == 422
    client.post(f"{page}/delete")
    assert client.get(page).status_code == 404
    assert "Reports" in client.get("/").text  # The reports stay.


def test_the_schedule_checks_what_is_due(tmp_path):
    watches = Watches(tmp_path)
    watch = watches.add(Task("What closed the port?"), 24)
    app = create_app(make_desk, tmp_path, "offline", watches, tick=0.05)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        wait_for(client, f"/watches/{watch.id}", "First report")


def test_a_list_of_software_is_enough_for_a_task(client):
    assert client.post("/tasks", data={"software": ""}).status_code == 422
    assert client.post("/tasks", data={"software": "pkg:nonsense"}).status_code == 422
    form = {"software": "pkg:npm/a@1.0"}
    page = client.post("/tasks", data=form, follow_redirects=False).headers["location"]
    text = wait_for(client, page, "<iframe")
    assert "Sources for Excel" in text and "stix.json" not in text  # Nothing was found.
    assert "npm/a" in client.get(f"{page}/report.html").text
