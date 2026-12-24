"""Remove credentials, secrets, personal data and confidential fields from text and nested payloads."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from typing import Any

from cybersoc.shared.contracts import Alert

CONFIDENTIAL = "[REDACTED:confidential]"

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


# ---------- confidential fields, named in SecurityPolicy.sensitive_fields ----------
_NEXT_KEY = r"[ \t]{1,5}[\"']?[\w.-]{1,40}="
# "name=value", "name: value", JSON and escaped JSON. "name= other=1" is an empty value, not a match.
_SEPARATOR = (r"\\?[\"']?[ \t]{0,5}(?:=(?:(?![ \t])|[ \t]{1,5}+(?![\w.-]{1,40}=))|:[ \t]{0,5}+)"
              r"(?!\[REDACTED:confidential\])")
# After a complete quoted or bracketed value. If other text follows it, the value goes on.
_END = r"(?=[ \t]{0,5}(?:[,;|&}\]\n]|\\?[\"']|\Z)|" + _NEXT_KEY + ")"
_VALUE = (r"(?:(?:\\\"(?:(?!\\\")[^\n]){0,2000}\\\"|\"(?:[^\"\\\n]|\\.){0,2000}\"|'(?:[^'\\\n]|\\.){0,2000}'|"
          r"\{[^{}]{0,2000}\}|\[[^\[\]]{0,2000}\])" + _END + r"|[{\[][^\n]*|"
          # Free text: up to the next "key=", ", key:", closing brace or end of line. Too much rather than too little.
          r"[^\n]+?(?=" + _NEXT_KEY +
          r"|[ \t]{0,5}[,;|&][ \t]{0,5}\\?[\"']?[\w.-]{1,40}\\?[\"']?[ \t]{0,5}[:=]|[ \t]{0,5}[}\n]|\Z))")


def _name_pattern(name: str) -> str:
    """"internal_note*" also matches "Internal note", "internal-notes" and "internalNote"."""
    parts = {"*": r"[\w.-]{0,40}", "_": "[ _-]?", "-": "[ _-]?", " ": "[ _-]?"}
    return "".join(parts.get(char, re.escape(char)) for char in name)


class Redactor:
    """The built-in rules, plus the value of every field whose name is in `sensitive_fields`."""

    def __init__(self, sensitive_fields: Iterable[str] = ()) -> None:
        names = "|".join(_name_pattern(n) for n in sensitive_fields)
        self._key = re.compile(rf"(?<![\w-])(?:{names})\Z", re.IGNORECASE) if names else None
        self._pair = re.compile(rf"((?<![\w-])(?:{names}){_SEPARATOR}){_VALUE}", re.IGNORECASE) if names else None

    def find(self, text: str) -> tuple[str, list[str]]:
        """Return the redacted text and the sorted kinds of data that were removed."""
        found: set[str] = set()
        if self._pair:
            new = self._pair.sub(rf"\1{CONFIDENTIAL}", text)
            if new != text:
                found.add("confidential")
                text = new
        for kind, pattern, replacement in _RULES:
            new = pattern.sub(replacement, text)
            if new != text:
                found.add(kind)
                text = new
        return text, sorted(found)

    def text(self, text: str) -> str:
        return self.find(text)[0]

    def is_sensitive(self, key: str) -> bool:
        return bool(self._key and self._key.search(key))

    def value(self, value: Any) -> Any:
        """Redact a JSON-like value, including any value stored under a secret or sensitive key."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {self.text(str(k)): self._field(str(k), v) for k, v in value.items()}
        if isinstance(value, (list, tuple, set)):
            return [self.value(v) for v in value]
        return value

    def _field(self, key: str, value: Any) -> Any:
        if self.is_sensitive(key) and value not in (None, "", [], {}):
            return CONFIDENTIAL
        if _SECRET_KEY_RE.match(key) and isinstance(value, str) and value:
            return "[REDACTED:secret]"
        return self.value(value)

    def alert(self, alert: Alert) -> Alert:
        """The alert that the engine may read: confidential fields never reach a model.

        Only structured fields are handled here. Its texts go through the guard, which needs the original.
        """
        def hide(fields: dict[str, Any]) -> dict[str, Any]:
            return {k: CONFIDENTIAL if self.is_sensitive(k) and v not in (None, "", [], {}) else v
                    for k, v in fields.items()}
        return alert.model_copy(update={
            "metadata": hide(alert.metadata),
            "events": [e.model_copy(update={"fields": hide(e.fields)}) for e in alert.events]})


_BUILT_IN = Redactor()


def redact_text(text: str) -> tuple[str, list[str]]:
    """The built-in rules only. The application uses the Redactor of its policy."""
    return _BUILT_IN.find(text)


def redact_value(value: Any) -> Any:
    return _BUILT_IN.value(value)
