"""The document format of the knowledge base, and the names by which a document can be mentioned."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

LABELS = {  # prefix of an ATT&CK id -> node label
    "TA": "Tactic", "T": "Technique", "G": "Group", "S": "Software", "M": "Mitigation"}
KIND_LABELS = {"cve": "Vulnerability", "cwe": "Weakness", "playbook": "Playbook", "threat_intel": "ThreatIntel",
               "log": "Log"}

# Common abbreviations of ATT&CK entries that analysts write in alerts.
ALIASES = {"attack:T1021.001": ("RDP",), "attack:TA0011": ("C2",), "attack:T1021.002": ("SMB",)}
_NOT_IN_LOGS = {"TA0042", "TA0043"}  # resource development and reconnaissance: names too generic


@dataclass
class Document:
    id: str  # contract id, without "#"
    kind: str
    title: str
    text: str
    source: str
    url: str = ""
    relations: list[tuple[str, str]] = field(default_factory=list)  # (type, target id)
    properties: dict[str, str | bool | list[str]] = field(default_factory=dict)

    @property
    def label(self) -> str:
        if self.kind == "attack":
            return LABELS[re.match(r"attack:(TA|[TGSM])", self.id).group(1)]
        return KIND_LABELS[self.kind]


def names_of(doc: Document) -> list[tuple[str, bool]]:
    """Names that identify this document in free text, as (name, case sensitive).

    A generic name is left out, because a wrong link is worse than a missing one.
    """
    names: list[tuple[str, bool]] = [(alias, True) for alias in ALIASES.get(doc.id, ())]
    label = doc.label
    parts = [p.strip() for p in re.split(r"/| or ", doc.title)]
    if label == "Tactic":
        names += [(p, False) for p in parts if " " in p or p == "Exfiltration"]
    elif label == "Technique":
        if _NOT_IN_LOGS.isdisjoint(doc.properties.get("tactics", [])):
            names += [(p, False) for p in parts if len(p) >= 8 and (" " in p or p == doc.title)]
    elif label in ("Software", "Group"):
        distinctive = (len(doc.title) >= 7 or " " in doc.title or any(c.isdigit() for c in doc.title)
                       or any(c.isupper() for c in doc.title[1:]))
        if distinctive and len(doc.title) >= 4 and doc.title[0].isupper():
            names.append((doc.title, True))
    elif label == "Weakness":
        names.append((doc.title, False))
    return names


class Lexicon:
    """Finds the documents that a text names, by id or by name."""

    _IDS = re.compile(r"\b(CVE-\d{4}-\d{4,7}|CWE-\d{1,5}|TA\d{4}|T\d{4}(?:\.\d{3})?|[GSM]\d{4})\b", re.IGNORECASE)

    def __init__(self, names: dict[str, list[tuple[str, bool]]]) -> None:
        self.ids = set(names)
        self._exact: dict[str, set[str]] = {}
        self._folded: dict[str, set[str]] = {}
        for doc_id, entries in names.items():
            for name, sensitive in entries:
                table, key = (self._exact, name) if sensitive else (self._folded, name.lower())
                table.setdefault(key, set()).add(doc_id)
        self._exact_re, self._folded_re = self._pattern(self._exact), self._pattern(self._folded)

    @staticmethod
    def _pattern(table: dict[str, set[str]]) -> re.Pattern[str] | None:
        if not table:
            return None
        longest_first = sorted(table, key=lambda n: (-len(n), n))
        return re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, longest_first)) + r")(?![\w-])")

    def find(self, text: str) -> list[str]:
        found: set[str] = set()
        for match in self._IDS.findall(text):
            value = match.upper()
            prefix = "cve" if value.startswith("CVE") else "cwe" if value.startswith("CWE") else "attack"
            found.add(f"{prefix}:{value}")
        for pattern, table, content in ((self._exact_re, self._exact, text),
                                        (self._folded_re, self._folded, text.lower())):
            if pattern:
                for name in pattern.findall(content):
                    found |= table[name]
        return sorted(found & self.ids)
