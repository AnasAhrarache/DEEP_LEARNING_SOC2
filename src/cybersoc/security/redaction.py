"""Remove credentials, secrets and personal data from text and from nested payloads."""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

_SECRET_NAME = (r"(?:pass(?:word|wd|phrase)?|pwd|mot_de_passe|secret(?:_?key)?|client_secret|api[_-]?key|"
                r"access[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|"
                r"session[_-]?(?:id|token)|token|credentials?)")
_SECRET_KEY_RE = re.compile(rf"^(?:\w{{1,30}}[_-])?{_SECRET_NAME}$", re.IGNORECASE)


def _luhn(digits: str) -> bool:
    total = 0
    for i, char in enumerate(reversed(digits)):
        n = int(char)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def _card(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    return "[REDACTED:card]" if 13 <= len(digits) <= 19 and _luhn(digits) else match.group(0)


# Order matters: precise formats first, generic "name = value" pairs after.
_RULES: list[tuple[str, re.Pattern[str], str | Callable[[re.Match[str]], str]]] = [
    ("private_key", re.compile(
        r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----.{0,8000}?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|\Z)",
        re.DOTALL), "[REDACTED:private_key]"),
    ("jwt", re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{3,}"), "[REDACTED:jwt]"),
    ("cloud_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED:cloud_key]"),
    ("token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|glpat-[\w-]{15,}|"
                         r"xox[abprs]-[\w-]{10,}|sk-[\w-]{16,}|hf_[A-Za-z0-9]{20,}|AIza[\w-]{30,})"),
     "[REDACTED:token]"),
    ("auth_header", re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
     r"\1 [REDACTED:token]"),
    ("url_credentials", re.compile(r"(\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{0,100}):[^\s@/]{1,200}@",
                                   re.IGNORECASE), r"\1:[REDACTED:password]@"),
    ("secret", re.compile(
        rf"(?<![A-Za-z])({_SECRET_NAME})(\\?[\"']?\s*(?:=|:)\s*)"
        r"(?!\[REDACTED)(\"[^\"\n]{1,300}\"|'[^'\n]{1,300}'|[^\s,;&\"'<>]{1,300})", re.IGNORECASE),
     r"\1\2[REDACTED:secret]"),
    ("secret", re.compile(rf"(\s--?{_SECRET_NAME}\s+)(?!\[REDACTED)[^\s\"'-][^\s]{{0,200}}", re.IGNORECASE),
     r"\1[REDACTED:secret]"),
    ("secret", re.compile(r"(\bnet1?\s+user\s+(?!/)\S{1,64}\s+)(?![/\[])\S{1,128}", re.IGNORECASE),
     r"\1[REDACTED:secret]"),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b"), "[REDACTED:iban]"),
    ("card", re.compile(r"(?<![\w.-])\d(?:[ -]?\d){12,18}(?![\w.-])"), _card),
    ("phone", re.compile(r"(?<![\w+])\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,5}(?!\w)"), "[REDACTED:phone]"),
    # The domain is kept: it is evidence in phishing alerts, the mailbox name is personal data.
    ("email", re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@((?:[\w-]{1,63}\.){1,8}[A-Za-z]{2,24})\b"),
     r"[REDACTED:email]@\1"),
]


def redact_text(text: str) -> tuple[str, list[str]]:
    """Return the redacted text and the sorted kinds of data that were removed."""
    found: set[str] = set()
    for kind, pattern, replacement in _RULES:
        new = pattern.sub(replacement, text)
        if new != text:
            found.add(kind)
            text = new
    return text, sorted(found)


def redact_value(value: Any) -> Any:
    """Redact a JSON-like value, including any value stored under a secret-looking key."""
    if isinstance(value, str):
        return redact_text(value)[0]
    if isinstance(value, dict):
        return {
            redact_text(str(k))[0]:
                "[REDACTED:secret]" if _SECRET_KEY_RE.match(str(k)) and isinstance(v, str) and v
                else redact_value(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        return [redact_value(v) for v in value]
    return value
