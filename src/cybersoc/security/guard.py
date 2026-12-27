"""The real SecurityGuard."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from cybersoc.shared.contracts import (
    KNOWLEDGE_SOURCES,
    PLAYBOOK_IDS,
    ActionCheck,
    Alert,
    GuardResult,
    ProposedAction,
    RetrievedItem,
)

from .policy import SecurityPolicy, check_action
from .redaction import Redactor
from .screening import screen

# Text typed by a person to steer the assistant. Everything else (alerts, logs, documents) is data:
# it is cleaned and flagged, never refused, because an attack in a log is what the SOC must study.
INSTRUCTION_ORIGINS = frozenset({"user", "analyst", "chat", "question", "query"})

_ID_FORMATS = {
    "attack": re.compile(r"attack:(?:TA?|[GSMC])\d{4}(?:\.\d{3})?"),
    "cve": re.compile(r"cve:CVE-\d{4}-\d{4,7}"),
    "cwe": re.compile(r"cwe:CWE-\d{1,5}"),
    "playbook": re.compile("playbook:(?:" + "|".join(PLAYBOOK_IDS) + ")"),
    "threat_intel": re.compile(r"threat_intel:[\w.-]{1,100}"),
}


def item_hash(item: RetrievedItem) -> str:
    return hashlib.sha256(f"{item.title}\n{item.text}".encode()).hexdigest()


class PolicyGuard:
    def __init__(self, policy: SecurityPolicy) -> None:
        self.policy = policy
        self.redactor = Redactor(policy.sensitive_fields)
        self._manifest: dict[str, list[str]] = {}
        if policy.integrity_manifest:
            self._manifest = json.loads(Path(policy.integrity_manifest).read_text(encoding="utf-8"))

    def check_input(self, text: str, *, origin: str) -> GuardResult:
        result = screen(text)
        clean, redacted = self.redactor.find(result.text)
        direct = origin.lower() in INSTRUCTION_ORIGINS
        prefix = "injection" if direct else "indirect_injection"
        flags = [f"{prefix}:{rule}" for rule in result.rules] + result.notes
        flags += [f"redacted:{kind}" for kind in redacted]
        if direct and result.rules:
            return GuardResult(allowed=False, text="", flags=flags)
        return GuardResult(allowed=True, text=clean, flags=flags)

    def _provenance_problem(self, item: RetrievedItem) -> str | None:
        if item.source not in KNOWLEDGE_SOURCES:
            return "unknown source"
        if item.kind in self.policy.kind_sources and item.source not in self.policy.kind_sources[item.kind]:
            return "source cannot publish this kind"
        base_id = item.id.split("#")[0]
        if item.kind in _ID_FORMATS and not _ID_FORMATS[item.kind].fullmatch(base_id):
            return "id does not match its kind"
        accepted = self._manifest.get(item.id) or self._manifest.get(base_id)
        if accepted is not None and item_hash(item) not in accepted:
            return "content changed since it was approved"
        return None

    def filter_context(self, items: list[RetrievedItem]) -> list[RetrievedItem]:
        """Drop items without valid provenance; clean and flag the others."""
        kept = []
        for item in items:
            if self._provenance_problem(item):
                continue
            playbook = item.kind == "playbook"  # its source was checked just above
            title, text = screen(item.title, playbook=playbook), screen(item.text, playbook=playbook)
            flags = [f"suspicious:{rule}" for rule in sorted({*title.rules, *text.rules})]
            clean_title, r1 = self.redactor.find(title.text)
            clean_text, r2 = self.redactor.find(text.text)
            flags += [f"redacted:{kind}" for kind in sorted({*r1, *r2})]
            if self._manifest and item.id not in self._manifest and item.id.split("#")[0] not in self._manifest:
                flags.append("integrity:not_in_manifest")
            kept.append(item.model_copy(update={
                "title": clean_title, "text": clean_text,
                "flags": list(dict.fromkeys([*item.flags, *flags]))}))
        return kept

    def redact(self, text: str) -> str:
        return self.redactor.text(text)

    def validate_action(self, alert: Alert, action: ProposedAction) -> ActionCheck:
        return check_action(self.policy, alert, action)
