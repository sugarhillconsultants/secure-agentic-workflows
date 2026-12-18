"""Chat client for an OpenAI-compatible endpoint: Docker Model Runner in the lab (ADR 0008).

The client reports which kind of provider it talks to, because the policy decides what data may
go where (ADR 0015): confidential content may only go to a self-hosted model. "Self-hosted"
is derived from the endpoint's host, not declared by configuration that could be wrong: only
loopback and Docker's internal model-runner host count.

Determinism for evaluation: temperature 0 and a fixed seed.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

SELF_HOSTED_HOSTS = {"localhost", "127.0.0.1", "::1", "model-runner.docker.internal"}
DEFAULT_URL = "http://localhost:12434/engines/v1"
DEFAULT_MODEL = "ai/qwen2.5"

Chat = Callable[[list[dict[str, str]]], str]


class LlmUnavailable(Exception):
    """The model could not be reached or answered with something unusable."""


def provider_of(base_url: str) -> str:
    host = urllib.parse.urlparse(base_url).hostname or ""
    return "self_hosted" if host in SELF_HOSTED_HOSTS else "external"


@dataclass(frozen=True)
class OpenAICompatible:
    base_url: str = DEFAULT_URL
    model: str = DEFAULT_MODEL
    timeout_s: float = 180.0
    max_tokens: int = 900

    @property
    def provider(self) -> str:
        return provider_of(self.base_url)

    def __call__(self, messages: list[dict[str, str]]) -> str:
        body = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
            "seed": 7,
            "max_tokens": self.max_tokens,
        }
        req = urllib.request.Request(  # noqa: S310 (configured model endpoint)
            f"{self.base_url.rstrip('/')}/chat/completions",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:  # noqa: S310
                out = json.load(resp)
            return str(out["choices"][0]["message"]["content"])
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError) as e:
            raise LlmUnavailable(f"{type(e).__name__}: {e}") from None


def first_json_object(text: str) -> dict[str, Any]:
    """Small models sometimes wrap JSON in prose or code fences: take the first object."""
    fenced = re.sub(r"```(?:json)?", "", text)
    start = fenced.find("{")
    if start < 0:
        raise ValueError("no JSON object in the model's answer")
    obj, _ = json.JSONDecoder().raw_decode(fenced[start:])
    if not isinstance(obj, dict):
        raise ValueError("the model's answer is not a JSON object")
    return obj
