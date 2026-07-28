"""Optional language-model providers, behind one interface. Stdlib only (urllib).

Matrix works completely without any of these. The default is `none`, and the assistant
answers from templates over retrieved facts -- which is why no external service is ever
required and no API key is ever needed to use the feature.

When a provider IS configured, its job is narrow: rewrite facts that have already been
retrieved into better prose. It is not given tools, not given database access, and not
asked to decide anything. The system prompt forbids adding events, and the answer is
labelled with which provider produced it so you always know whether prose came from a model.

Keys are read from the environment only, never from config.toml -- a plaintext config file
in %LOCALAPPDATA% is the wrong home for a credential.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

SYSTEM_PROMPT = (
    "You rewrite security findings for a local endpoint monitor called Matrix.\n"
    "You are given FACTS that were retrieved from the user's own machine, and a DRAFT "
    "answer.\n"
    "Rules, in order of importance:\n"
    "1. Never state an event, file, process, host, count or score that is not in FACTS.\n"
    "2. Never speculate about attribution, intent, or what an attacker might do next.\n"
    "3. If FACTS are empty or thin, say so plainly. Do not fill the gap.\n"
    "4. Keep it to a few sentences, plain language, no marketing tone.\n"
    "You are rewording, not analysing. The draft is already correct; make it read better."
)


class Provider:
    name = "none"

    def available(self) -> tuple[bool, str]:
        return False, "no language model configured"

    def complete(self, facts: dict, draft: str) -> str | None:
        return None


class NullProvider(Provider):
    """The default. Answers come from templates over retrieved facts."""

    name = "none"

    def available(self) -> tuple[bool, str]:
        return True, "template renderer (no language model)"

    def complete(self, facts: dict, draft: str) -> str | None:
        return None       # None means "use the draft as-is"


class OllamaProvider(Provider):
    """A local Ollama server. No API key, no internet, nothing leaves the machine.

    Still an HTTP call to localhost, so it is opt-in like everything else here.
    """

    name = "ollama"

    def __init__(self, model="llama3.2", base_url="http://127.0.0.1:11434", timeout=60):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def available(self) -> tuple[bool, str]:
        try:
            with urllib.request.urlopen(f"{self.base_url}/api/tags", timeout=3) as response:
                tags = json.loads(response.read())
            names = [m.get("name", "") for m in tags.get("models", [])]
            if not names:
                return False, f"ollama has no models pulled (try: ollama pull {self.model})"
            if not any(n.split(":")[0] == self.model.split(":")[0] for n in names):
                return False, f"ollama is running but {self.model!r} is not pulled"
            return True, f"ollama {self.model}"
        except Exception as exc:
            return False, f"ollama unreachable at {self.base_url}: {type(exc).__name__}"

    def complete(self, facts: dict, draft: str) -> str | None:
        payload = json.dumps({
            "model": self.model,
            "system": SYSTEM_PROMPT,
            "prompt": f"FACTS:\n{json.dumps(facts, default=str)[:6000]}\n\nDRAFT:\n{draft}\n\n"
                      f"Rewrite the draft.",
            "stream": False,
            "options": {"temperature": 0.2},
        }).encode()
        request = urllib.request.Request(
            f"{self.base_url}/api/generate", data=payload,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return (json.loads(response.read()).get("response") or "").strip() or None
        except Exception:
            return None      # any failure falls back to the deterministic draft


class OpenAICompatibleProvider(Provider):
    """Any OpenAI-compatible chat endpoint. Key comes from the environment, never config."""

    name = "openai"

    def __init__(self, model="gpt-4o-mini", base_url="https://api.openai.com/v1",
                 api_key_env="MATRIX_LLM_API_KEY", timeout=60):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.timeout = timeout

    @property
    def api_key(self) -> str:
        return os.environ.get(self.api_key_env, "")

    def available(self) -> tuple[bool, str]:
        if not self.api_key:
            return False, (f"set {self.api_key_env} in the environment "
                           f"(keys are never written to config.toml)")
        return True, f"{self.base_url} {self.model}"

    def complete(self, facts: dict, draft: str) -> str | None:
        if not self.api_key:
            return None
        payload = json.dumps({
            "model": self.model, "temperature": 0.2,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user",
                 "content": f"FACTS:\n{json.dumps(facts, default=str)[:6000]}\n\n"
                            f"DRAFT:\n{draft}\n\nRewrite the draft."},
            ],
        }).encode()
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions", data=payload,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.api_key}"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read())
            return (body["choices"][0]["message"]["content"] or "").strip() or None
        except Exception:
            return None


def build(cfg: dict) -> Provider:
    """Provider from config. Unknown or unset -> the null provider, which always works."""
    name = str(cfg.get("assistant_provider", "none")).lower()
    if name == "ollama":
        return OllamaProvider(model=cfg.get("assistant_model") or "llama3.2",
                              base_url=cfg.get("assistant_base_url")
                              or "http://127.0.0.1:11434")
    if name in ("openai", "openai-compatible"):
        return OpenAICompatibleProvider(
            model=cfg.get("assistant_model") or "gpt-4o-mini",
            base_url=cfg.get("assistant_base_url") or "https://api.openai.com/v1")
    return NullProvider()
