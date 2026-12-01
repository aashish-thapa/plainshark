"""A provider for any OpenAI-compatible chat endpoint (OpenAI, OpenRouter, a
local Ollama / llama.cpp server).

One class, configured by `base_url` + `model` + the name of the env var holding
the API key. The key is read from the environment, never hard-coded; local
endpoints that need no key just leave it empty.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass(frozen=True)
class ProviderConfig:
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    api_key_env: str = "OPENAI_API_KEY"
    temperature: float = 0.0
    timeout: float = 60.0
    # A filter is one line; cap output so the model can't ramble (and stays fast).
    max_tokens: int = 64


class ProviderCallError(RuntimeError):
    """The endpoint could not be reached or returned an error."""


TOOL_LABELS = {
    "wireshark-display-filter": "Wireshark display filter",
}

_SYSTEM_TEMPLATE = (
    "You translate a natural-language request into a single {label} expression. "
    "Output ONLY the expression, on one line: no quotes, no explanation, no code "
    "fences."
)


def system_prompt(tool: str) -> str:
    """The system instruction for a tool. Shared by serving and training so a
    fine-tune sees exactly the prompt it will be served with."""
    return _SYSTEM_TEMPLATE.format(label=TOOL_LABELS.get(tool, tool))


def _extract_filter(content: str) -> str:
    """Pull the bare filter out of a model reply (strip fences, take line one)."""
    text = content.strip()
    if text.startswith("```"):
        text = "\n".join(
            line for line in text.splitlines() if not line.strip().startswith("```")
        ).strip()
    for line in text.splitlines():
        candidate = line.strip().strip("`").strip()
        if candidate:
            return candidate
    return ""


class OpenAICompatibleProvider:
    def __init__(self, config: ProviderConfig):
        self._config = config
        self._api_key = os.environ.get(config.api_key_env, "")
        self.name = f"openai:{config.model}"

    def generate(self, prompt: str, tool: str) -> str:
        body = {
            "model": self._config.model,
            "temperature": self._config.temperature,
            "max_tokens": self._config.max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt(tool)},
                {"role": "user", "content": prompt},
            ],
        }
        request = urllib.request.Request(
            f"{self._config.base_url.rstrip('/')}/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                # Local endpoints ignore this; remote ones need a real key in the env.
                "Authorization": f"Bearer {self._api_key or 'none'}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self._config.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:200]
            raise ProviderCallError(f"{self.name}: HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise ProviderCallError(
                f"{self.name}: cannot reach {self._config.base_url}: {exc.reason}"
            ) from exc

        try:
            content = payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderCallError(
                f"{self.name}: unexpected response shape"
            ) from exc
        return _extract_filter(content)
