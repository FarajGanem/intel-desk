import httpx
import pytest
from conftest import make_llm
from pydantic import BaseModel, ConfigDict

from intel_desk.llm import LLMError


class Shape(BaseModel):
    model_config = ConfigDict(extra="forbid")
    word: str


def ok(content, reason="stop", cost=0.5):
    choice = {"finish_reason": reason, "message": {"content": content}}
    return httpx.Response(200, json={"choices": [choice], "usage": {"cost": cost}})


def test_answer_and_cost():
    llm = make_llm([ok('{"word": "yes"}')])
    assert llm.ask("s", "c", Shape).word == "yes"
    assert llm.cost == 0.5
    schema = llm.sent[0]["response_format"]["json_schema"]
    assert schema["strict"] and schema["schema"]["additionalProperties"] is False


def test_cost_limit_stops_the_next_request():
    llm = make_llm([ok('{"word": "yes"}', cost=2.0)], max_cost=2.0)
    llm.ask("s", "c", Shape)
    with pytest.raises(LLMError, match="cost limit"):
        llm.ask("s", "c", Shape)
    assert len(llm.sent) == 1


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (httpx.Response(401), "rejected the key"),
        (httpx.Response(402), "no credit"),
        (httpx.Response(200, json={"error": {"message": "overloaded"}}), "overloaded"),
        (httpx.Response(200, text="<html>"), "could not be read"),
        (ok('{"word": "ye', reason="length"), "did not finish"),
        (ok('{"other": 1}'), "wrong format"),
    ],
)
def test_problems_get_a_plain_message(answer, message):
    with pytest.raises(LLMError, match=message):
        make_llm([answer]).ask("s", "c", Shape)


def test_busy_service_is_tried_again():
    llm = make_llm([httpx.Response(503), httpx.Response(429), ok('{"word": "yes"}')])
    assert llm.ask("s", "c", Shape).word == "yes"


def test_search_returns_cited_pages_only():
    cited = {"url": "https://a.example", "title": "A", "content": "Text"}
    message = {
        "content": "See https://invented.example",
        "annotations": [{"type": "url_citation", "url_citation": cited}],
    }
    answer = httpx.Response(200, json={"choices": [{"message": message}], "usage": {}})
    found = make_llm([answer]).search(["one"], "1 December 2026")
    assert found == [{"url": "https://a.example", "title": "A", "excerpt": "Text"}]
