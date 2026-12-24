"""Step 6 of the RAG pipeline, generate: build the prompt from the rules, the alert and the evidence."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cybersoc.shared.contracts import ActionType, Alert, Message, RetrievedItem
from cybersoc.shared.prompt_rules import SOC_RULES, wrap_untrusted

PROMPT_DIR = Path(__file__).resolve().parents[3] / "prompts"
VERSIONS = {"triage": 1, "investigation": 1, "response": 1, "single": 1}
TARGET_TYPES = {ActionType.BLOCK_IP: "ip", ActionType.ISOLATE_HOST: "host", ActionType.DISABLE_USER: "user"}
SAFE_ACTIONS = (ActionType.CREATE_TICKET, ActionType.NO_ACTION)
CHARS_PER_TOKEN = 3.0  # careful estimate: logs and ids use more tokens than plain English (about 4)


class PromptTooLong(ValueError):
    pass


def load_prompt(name: str) -> tuple[str, str]:
    """Return the text, and a reference such as "triage.v1:3f2a9c01" that identifies it exactly."""
    version = f"{name}.v{VERSIONS[name]}"
    text = (PROMPT_DIR / f"{version}.md").read_text(encoding="utf-8").strip()
    return text, f"{version}:{hashlib.sha256(text.encode()).hexdigest()[:8]}"


def estimate_tokens(text: str) -> int:
    return int(len(text) / CHARS_PER_TOKEN) + 1


def alert_block(alert: Alert) -> str:
    parts = ["ALERT", wrap_untrusted(f"Source: {alert.source}\nTitle: {alert.title}\n"
                                     f"Description: {alert.description}", alert.id)]
    if alert.entities:
        parts += ["Entities:", wrap_untrusted("\n".join(e.id for e in alert.entities), f"{alert.id}/entities")]
    parts.append("Events:" if alert.events else "Events: none")
    for e in alert.events:
        fields = f"\nFields: {json.dumps(e.fields, ensure_ascii=False)}" if e.fields else ""
        parts.append(wrap_untrusted(f"{e.timestamp.isoformat()} {e.message}{fields}", e.id))
    return "\n".join(parts)


def allowed_actions_block(alert: Alert, *, safe_only: bool) -> str:
    lines = ["Allowed actions:"]
    if not safe_only:
        for action, kind in TARGET_TYPES.items():
            targets = [e.id for e in alert.entities if e.type == kind]
            if targets:
                lines.append(wrap_untrusted(f"{action.value}: target_id is one of {json.dumps(targets)}",
                                            f"{alert.id}/actions"))
    lines += [f"{a.value}: target_id is null" for a in SAFE_ACTIONS]
    return "\n".join(lines)


def evidence_block(items: list[RetrievedItem]) -> str:
    if not items:
        return "EVIDENCE DOCUMENTS: none. Use only the events."
    return "\n".join(["EVIDENCE DOCUMENTS, best first",
                      *(wrap_untrusted(f"{i.title}\n{i.text}", i.id) for i in items)])


def build_messages(name: str, alert: Alert, items: list[RetrievedItem], *, budget: int,
                   extra: str = "") -> tuple[list[Message], list[RetrievedItem]]:
    """Return the messages and the evidence that fits.

    The lowest-ranked evidence is cut first. The rules and the alert are never cut: if they do not fit alone,
    this is an error, because an answer about half an alert could be wrong without anyone noticing.
    """
    task, _ = load_prompt(name)
    system = f"{SOC_RULES}\n\n{task}"
    kept = list(items)
    while True:
        ids = [*(e.id for e in alert.events), *(i.id for i in kept)]
        parts = [alert_block(alert)]
        if name != "triage":
            parts += [evidence_block(kept), "Allowed source ids: " + json.dumps(ids)]
        parts += [extra] if extra else []
        parts.append("Answer with the JSON object only.")
        user = "\n\n".join(parts)
        size = estimate_tokens(system) + estimate_tokens(user)
        if size <= budget:
            return [Message(role="system", content=system), Message(role="user", content=user)], kept
        if not kept:
            raise PromptTooLong(f"The rules and the alert need about {size} tokens, but only {budget} are available. "
                                "Use a larger context (CYBERSOC_CONTEXT_TOKENS) or a shorter alert.")
        kept.pop()
