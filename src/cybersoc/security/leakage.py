"""Remove our system prompt from what a model answers.

A run of 8 consecutive words of SOC_RULES counts as a copy, whatever the case, spacing or punctuation.
Limit: a translation, a paraphrase or an encoded copy is not recognised.
"""
from __future__ import annotations

import re
from typing import Any

from cybersoc.shared.prompt_rules import SOC_RULES

PROMPT_MARKER = "[REDACTED:system_prompt]"
_RUN = 8
_WORD = re.compile(r"\w+")
# Rule 3 asks for this conclusion, so an honest answer may use the same words.
_ALLOWED = "the alert and the evidence do not support a verdict"


def _runs(text: str) -> set[tuple[str, ...]]:
    words = _WORD.findall(text.casefold())
    return {tuple(words[i:i + _RUN]) for i in range(len(words) - _RUN + 1)}


_PROMPT_RUNS = _runs(SOC_RULES) - _runs(_ALLOWED)


def remove_prompt(text: str) -> str:
    """Replace every copied passage with a marker. Text without a copy is returned unchanged."""
    words = [(m.start(), m.end(), m.group().casefold()) for m in _WORD.finditer(text)]
    spans: list[list[int]] = []  # first and last word of each passage
    for i in range(len(words) - _RUN + 1):
        if tuple(w[2] for w in words[i:i + _RUN]) in _PROMPT_RUNS:
            if spans and i <= spans[-1][1] + 1:
                spans[-1][1] = i + _RUN - 1
            else:
                spans.append([i, i + _RUN - 1])
    for first, last in reversed(spans):
        text = text[:words[first][0]] + PROMPT_MARKER + text[words[last][1]:]
    return text


def remove_prompt_from_value(value: Any) -> Any:
    """The same for every string of a JSON-like value."""
    if isinstance(value, str):
        return remove_prompt(value)
    if isinstance(value, dict):
        return {k: remove_prompt_from_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [remove_prompt_from_value(v) for v in value]
    return value
