"""A small OpenRouter client: structured answers, web search and a cost limit."""

from __future__ import annotations

import time
from typing import TypeVar

import httpx
from pydantic import BaseModel, ValidationError

BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_MODEL = "anthropic/claude-opus-5.6"
Answer = TypeVar("Answer", bound=BaseModel)


class LLMError(Exception):
    """The model gave no usable answer. The message is shown to the person."""


class OpenRouter:
    def __init__(
        self,
        key: str,
        model: str = DEFAULT_MODEL,
        max_cost: float = 2.0,
        client: httpx.Client | None = None,
        sleep=time.sleep,
    ):
        self.model = model
        self.max_cost = max_cost
        self.cost = 0.0
        self.client = client or httpx.Client(timeout=300.0)
        self.headers = {"Authorization": f"Bearer {key}"}
        self.sleep = sleep

    def ask(self, system: str, content: str, shape: type[Answer]) -> Answer:
        """One question with an answer in the given shape."""
        schema = {"name": shape.__name__, "strict": True, "schema": shape.model_json_schema()}
        body = {
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": content},
            ],
            "max_tokens": 32000,
            "response_format": {"type": "json_schema", "json_schema": schema},
            # Only use providers that really enforce the schema.
            "provider": {"require_parameters": True},
        }
        choice = self._send(body)
        if choice.get("finish_reason") != "stop":
            raise LLMError(f"the model did not finish its answer ({choice.get('finish_reason')})")
        try:
            return shape.model_validate_json(choice["message"]["content"] or "")
        except (ValidationError, KeyError, TypeError) as error:
            raise LLMError("the model's answer had the wrong format") from error

    def search(self, queries: list[str], since: str, results: int = 8) -> list[dict]:
        """Web pages for the queries. Only the links are used, not what the model writes."""
        listed = "\n".join(f"- {query}" for query in queries)
        body = {
            "messages": [
                {
                    "role": "user",
                    "content": f"Run one web search for each line below. Prefer pages published "
                    f"after {since} and original sources. Then list the links you found, "
                    f"citing every one.\n{listed}",
                }
            ],
            "max_tokens": 4000,
            "tools": [
                {
                    "type": "openrouter:web_search",
                    "parameters": {
                        "engine": "exa",
                        "max_results": results,
                        "max_total_results": results * len(queries),
                    },
                }
            ],
        }
        message = self._send(body).get("message") or {}
        found = {}
        for note in message.get("annotations") or []:
            cited = note.get("url_citation") or {}
            if cited.get("url"):
                found[cited["url"]] = {
                    "url": cited["url"],
                    "title": cited.get("title") or "",
                    "excerpt": cited.get("content") or "",
                }
        return list(found.values())

    def _send(self, body: dict) -> dict:
        if self.cost >= self.max_cost:
            raise LLMError(f"the cost limit of ${self.max_cost:.2f} for one report was reached")
        body = {"model": self.model, **body}
        for attempt in range(3):
            try:
                response = self.client.post(
                    f"{BASE_URL}/chat/completions", json=body, headers=self.headers
                )
            except httpx.HTTPError as error:
                raise LLMError("OpenRouter could not be reached") from error
            if response.status_code not in {408, 429, 500, 502, 503} or attempt == 2:
                break
            self.sleep(3 * 2**attempt)
        reasons = {
            401: "OpenRouter rejected the key",
            402: "the OpenRouter account has no credit left",
            404: f"no OpenRouter provider offers {self.model} with structured outputs",
        }
        if response.status_code != 200:
            raise LLMError(
                reasons.get(response.status_code, f"OpenRouter answered {response.status_code}")
            )
        try:
            data = response.json()
            self.cost += float((data.get("usage") or {}).get("cost") or 0)
            if data.get("error"):
                raise LLMError(f"OpenRouter reported: {data['error'].get('message', 'an error')}")
            return data["choices"][0]
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
            raise LLMError("OpenRouter sent an answer that could not be read") from error
