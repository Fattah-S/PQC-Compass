"""LLM providers for the assistant. All use the OpenAI-style chat + tools message format.

* ``ollama``: local model through Ollama's /api/chat (data never leaves the machine)
* ``openai``: any OpenAI-compatible endpoint (self-hosted vLLM / LM Studio / llama.cpp server,
  or a cloud provider). Configure with PQC_LLM_BASE_URL, PQC_LLM_API_KEY, PQC_LLM_MODEL.
* ``none``: no model; the agent answers with deterministic rule-based routing.
"""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Protocol


class Provider(Protocol):
    name: str

    def chat(self, messages: list[dict], tools: list[dict]) -> dict: ...


def _post(url: str, body: dict, headers: dict, timeout: float) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def _tools_payload(tools: list[dict]) -> list[dict]:
    return [{"type": "function", "function": t} for t in tools]


class OllamaProvider:
    name = "ollama"

    def __init__(self, model: str | None = None, url: str | None = None, timeout: float = 180):
        self.model = model or os.environ.get("PQC_LLM_MODEL", "llama3.1")
        self.url = (url or os.environ.get("PQC_LLM_BASE_URL", "http://localhost:11434")).rstrip("/")
        self.timeout = timeout

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        data = _post(f"{self.url}/api/chat", {"model": self.model, "messages": messages, "tools": _tools_payload(tools),
                                              "stream": False}, {}, self.timeout)
        msg = data.get("message", {})
        calls = [{"id": f"call_{i}", "name": c["function"]["name"], "arguments": c["function"].get("arguments") or {}}
                 for i, c in enumerate(msg.get("tool_calls") or [])]
        return {"content": msg.get("content") or "", "tool_calls": calls}


class OpenAICompatibleProvider:
    name = "openai"

    def __init__(self, model: str | None = None, url: str | None = None, api_key: str | None = None, timeout: float = 120):
        self.model = model or os.environ.get("PQC_LLM_MODEL", "")
        self.url = (url or os.environ.get("PQC_LLM_BASE_URL", "http://localhost:8000/v1")).rstrip("/")
        self.api_key = api_key or os.environ.get("PQC_LLM_API_KEY", "")
        self.timeout = timeout

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        data = _post(f"{self.url}/chat/completions", {"model": self.model, "messages": messages,
                                                      "tools": _tools_payload(tools)}, headers, self.timeout)
        msg = data["choices"][0]["message"]
        calls = []
        for c in msg.get("tool_calls") or []:
            args = c["function"].get("arguments") or "{}"
            calls.append({"id": c.get("id", ""), "name": c["function"]["name"],
                          "arguments": json.loads(args) if isinstance(args, str) else args})
        return {"content": msg.get("content") or "", "tool_calls": calls}


def get_provider(name: str | None = None) -> Provider | None:
    name = (name or os.environ.get("PQC_LLM_PROVIDER", "none")).lower()
    if name == "ollama":
        return OllamaProvider()
    if name in ("openai", "openai-compatible"):
        return OpenAICompatibleProvider()
    return None
