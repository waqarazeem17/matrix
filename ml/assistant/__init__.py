"""AI Security Assistant over Matrix's own data.

Retrieval is deterministic and always runs first; a language model is optional and only
rewords facts that were already retrieved. Stdlib only -- no ML environment needed.
"""
from .assistant import SUGGESTIONS, Assistant

__all__ = ["Assistant", "SUGGESTIONS"]
