"""Local threat-intelligence lookup. It is offline: nothing about an alert leaves this computer."""
from __future__ import annotations

from cybersoc.rag.documents import Document
from cybersoc.shared.contracts import Alert, RetrievedItem


class ThreatIntelIndex:
    def __init__(self, documents: list[Document]) -> None:
        self._by_value: dict[str, list[Document]] = {}
        for doc in documents:
            for value in doc.properties.get("indicators", []):
                self._by_value.setdefault(value.lower(), []).append(doc)

    def lookup(self, alert: Alert) -> tuple[list[RetrievedItem], list[str]]:
        """Compare the entities and the event fields of the alert, value by value, with the known indicators."""
        values = [e.value for e in alert.entities] + [v for e in alert.events for v in e.fields.values()]
        hits, matched = {}, []
        for value in dict.fromkeys(v.strip().lower() for v in values):
            for doc in self._by_value.get(value, []):
                hits[doc.id] = doc
                if value not in matched:
                    matched.append(value)
        items = [RetrievedItem(id=d.id, kind="threat_intel", title=d.title, text=d.text, score=1.0, source=d.source)
                 for _, d in sorted(hits.items())]
        return items, matched
