"""Read the audit log, whichever audit backend is active."""
from __future__ import annotations

from typing import Any

from cybersoc.security.redaction import redact_value


class AuditReader:
    def __init__(self, sink: Any) -> None:
        self._sink = sink
        self.persistent = hasattr(sink, "entries") and hasattr(sink, "verify")

    def entries(self, *, investigation_ids: list[str] | None, event_type: str | None, limit: int,
                before: int | None) -> list[dict[str, Any]]:
        if self.persistent:
            return self._sink.entries(investigation_ids=investigation_ids, event_type=event_type,
                                      limit=limit, before=before)
        # The mock keeps events in memory, without a chain.
        rows = [{"seq": n, "timestamp": None, "hash": None, "prev_hash": None,
                 **redact_value(event.model_dump(mode="json"))}
                for n, event in enumerate(list(getattr(self._sink, "events", [])), 1)]
        return [r for r in reversed(rows)
                if (not investigation_ids or r["investigation_id"] in investigation_ids)
                and (not event_type or r["event_type"] == event_type)
                and (not before or r["seq"] < before)][:limit]

    def verify(self, expected_head: str | None = None) -> dict[str, Any]:
        if self.persistent:
            return self._sink.verify(expected_head)
        return {"valid": None, "entries": len(getattr(self._sink, "events", [])), "head": None,
                "problems": ["The mock audit log has no hash chain. Set AUDIT_BACKEND=real."]}
