"""The assistant: question -> tool -> retrieved facts -> answer. Stdlib only.

Flow, and the order matters:

    question
      -> route()        keyword scoring picks a tool (transparent, no model)
      -> fetch()        deterministic query against YOUR database
      -> render()       facts become an answer, by template
      -> provider       OPTIONAL: a model rewords the draft, given only those facts

Retrieval always happens, and it always happens first. A language model cannot change what
was found, only how it reads. If no model is configured -- the default -- the template
answer is what you get, and it is complete.

Every response carries the tool used, the facts retrieved, and the evidence rows, so the
dashboard can show you exactly what the answer was built from.
"""
from __future__ import annotations

from .provider import NullProvider, build
from .tools import TOOLS, route

# Below this the router is guessing. Better to say so and list the options.
MIN_CONFIDENCE = 0.12

SUGGESTIONS = [
    "What happened on my PC in the last hour?",
    "Show me today's high-risk events",
    "Which processes behaved unusually today?",
    "Summarize the latest security incident",
    "What changed compared to yesterday?",
    "Where has my machine been connecting?",
    "Which AI models are active and how did they score?",
    "What did I download today?",
]


class Assistant:
    def __init__(self, store, cfg, ml=None):
        self.store = store
        self.cfg = cfg
        self.ml = ml
        self._provider = None
        self._provider_name = None

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.get("assistant", True))

    @property
    def provider(self):
        """Rebuilt when the configured provider changes, so settings apply live."""
        name = str(self.cfg.get("assistant_provider", "none")).lower()
        if self._provider is None or name != self._provider_name:
            self._provider = build(self.cfg)
            self._provider_name = name
        return self._provider

    def status(self) -> dict:
        provider = self.provider
        usable, reason = provider.available()
        return {
            "enabled": self.enabled,
            "provider": provider.name,
            "provider_available": usable,
            "provider_reason": reason,
            "uses_language_model": not isinstance(provider, NullProvider),
            "tools": [{"name": n, "description": t["description"]}
                      for n, t in sorted(TOOLS.items())],
            "suggestions": SUGGESTIONS,
        }

    def ask(self, question: str) -> dict:
        if not self.enabled:
            return self._plain("The assistant is turned off in settings.", tool=None)

        name, confidence, params = route(question)
        if name is None or confidence < MIN_CONFIDENCE:
            return {
                **self._plain(
                    "I could not match that to anything I can look up, and I will not "
                    "guess at a security answer. Here is what I can retrieve:",
                    tool=None),
                "suggestions": SUGGESTIONS,
                "tools": [{"name": n, "description": t["description"]}
                          for n, t in sorted(TOOLS.items())],
                "confidence": round(confidence, 3),
            }

        tool = TOOLS[name]
        try:
            data = tool["fetch"](self.store, {"ml": self.ml}, params)
        except Exception as exc:
            return self._plain(f"Could not retrieve that: {type(exc).__name__}: {exc}",
                               tool=name)

        facts = data.get("facts", {})
        try:
            lines = tool["render"](facts, data)
        except Exception as exc:
            lines = [f"Retrieved the data but could not phrase it: {type(exc).__name__}: {exc}"]
        draft = "\n".join(lines)

        # Optional rewording. The model sees only the facts already retrieved; if it fails
        # or is not configured, the deterministic draft stands.
        answer, rewritten = draft, False
        provider = self.provider
        if not isinstance(provider, NullProvider) and provider.available()[0]:
            better = provider.complete(facts, draft)
            if better:
                answer, rewritten = better, True

        return {
            "question": question,
            "answer": answer,
            "draft": draft,
            "rewritten_by_model": rewritten,
            "provider": provider.name,
            "tool": name,
            "tool_description": tool["description"],
            "confidence": round(confidence, 3),
            "params": params,
            "facts": facts,
            "rows": data.get("rows", [])[:25],
            "row_count": len(data.get("rows", [])),
        }

    @staticmethod
    def _plain(message: str, tool=None) -> dict:
        return {"answer": message, "draft": message, "rewritten_by_model": False,
                "provider": "none", "tool": tool, "facts": {}, "rows": [], "row_count": 0}
