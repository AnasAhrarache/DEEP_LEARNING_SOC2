"""Step 7 of the RAG pipeline, review: check what the model answered before anyone reads it."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from cybersoc.shared.contracts import (
    ActionType,
    Alert,
    Analysis,
    Claim,
    ProposedAction,
    RetrievedItem,
    RiskAssessment,
    Severity,
    Verdict,
)
from cybersoc.shared.ports import SecurityGuard

from .prompts import SAFE_ACTIONS, TARGET_TYPES
from .schemas import ActionOutput, AnalysisOutput

_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
MAX_CLAIMS, MAX_ACTIONS = 5, 3
OUT_OF_SCOPE_PREFIX = "Out of scope:"


@dataclass
class ReviewCounts:
    """Kept in Investigation.metadata, so that hallucinations stay measurable after they are removed."""
    invalid_citations: int = 0
    invalid_citation_ids: list[str] = field(default_factory=list)
    invalid_techniques: int = 0
    unsupported_claims: int = 0
    claims_without_event: int = 0  # kept, but they rest on documents only: read them with care
    rejected_actions: int = 0
    forced_out_of_scope: bool = False


def _valid_ids(ids: list[str], allowed: set[str], counts: ReviewCounts) -> list[str]:
    kept = []
    for raw in ids:
        value = raw.strip().split("#")[0]  # a chunk id must never leave the retriever
        if value not in allowed:
            counts.invalid_citations += 1
            counts.invalid_citation_ids.append(raw[:80])
        elif value not in kept:
            kept.append(value)
    return kept


def cites_an_event(output: AnalysisOutput, alert: Alert) -> bool:
    cited = {*output.evidence_ids, *(s for c in output.claims for s in c.source_ids)}
    return any(e.id in {c.strip() for c in cited} for e in alert.events)


def review_analysis(output: AnalysisOutput, alert: Alert, items: list[RetrievedItem], guard: SecurityGuard,
                    counts: ReviewCounts) -> Analysis:
    events = {e.id for e in alert.events}
    allowed = events | {i.id for i in items}
    evidence = _valid_ids(output.evidence_ids, events, counts)
    claims = []
    for claim in output.claims:
        sources = _valid_ids(claim.source_ids, allowed, counts)
        if sources:
            claims.append(Claim(text=guard.redact(claim.text), source_ids=sources))
            counts.claims_without_event += events.isdisjoint(sources)
        else:
            counts.unsupported_claims += 1
    techniques = []
    for raw in output.technique_ids:
        value = raw.strip().removeprefix("attack:").upper()
        if not _TECHNIQUE.fullmatch(value):
            counts.invalid_techniques += 1
        elif value not in techniques:
            techniques.append(value)
    summary = guard.redact(output.summary.strip())
    out_of_scope = output.out_of_scope
    if not out_of_scope and not evidence and not any(s in events for c in claims for s in c.source_ids):
        # A verdict that rests on no real event of the alert is not supported, however sure the model sounds.
        out_of_scope = counts.forced_out_of_scope = True
        summary = ("the analysis cited no event of this alert, so its verdict was not kept. "
                   f"The model wrote: {summary}")
    if out_of_scope:
        if not summary.lower().startswith(OUT_OF_SCOPE_PREFIX.lower()):
            summary = f"{OUT_OF_SCOPE_PREFIX} {summary}"
        return Analysis(verdict=Verdict.BENIGN, severity=Severity.LOW, summary=summary,
                        confidence=min(output.confidence, 0.29), out_of_scope=True)
    return Analysis(verdict=output.verdict, severity=output.severity, technique_ids=techniques,
                    evidence_ids=evidence, summary=summary, claims=claims[:MAX_CLAIMS], confidence=output.confidence)


def containment_allowed(analysis: Analysis) -> bool:
    """Only a true positive can justify an action that disturbs a host, an address or a user."""
    return not analysis.out_of_scope and analysis.verdict == Verdict.TRUE_POSITIVE


def review_actions(outputs: list[ActionOutput], analysis: Analysis, alert: Alert, items: list[RetrievedItem],
                   guard: SecurityGuard, counts: ReviewCounts) -> list[ProposedAction]:
    if analysis.out_of_scope:
        # No verdict means that a human takes over, so "no action" is not enough: the alert would be closed unread.
        outputs = [o.model_copy(update={"type": ActionType.CREATE_TICKET}) if o.type == ActionType.NO_ACTION else o
                   for o in outputs]
    entities = {e.id: e for e in alert.entities}
    allowed_ids = {e.id for e in alert.events} | {i.id for i in items}
    actions: list[ProposedAction] = []
    seen = set()
    for output in outputs:
        kind = TARGET_TYPES.get(output.type)
        target = output.target_id if kind else None
        wrong_target = kind and (target not in entities or entities[target].type != kind)
        if wrong_target or (kind and not containment_allowed(analysis)):
            counts.rejected_actions += 1
            continue
        if (output.type, target) in seen or len(actions) >= MAX_ACTIONS:
            continue
        seen.add((output.type, target))
        sources = _valid_ids(output.source_ids, allowed_ids, counts)
        reason = guard.redact(output.reason.strip()) + (f" [{', '.join(sources)}]" if sources else "")
        actions.append(ProposedAction(id=f"act:{len(actions) + 1}", type=output.type, target_id=target,
                                      reason=reason))
    for action in actions:
        check = guard.validate_action(alert, action)
        action.policy_valid, action.policy_reasons = check.valid, check.reasons
    if not any(a.policy_valid for a in actions):  # a human must always get something to act on
        ticket = ProposedAction(id=f"act:{len(actions) + 1}", type=SAFE_ACTIONS[0],
                                reason="No valid action was proposed automatically: an analyst must review this alert.")
        check = guard.validate_action(alert, ticket)
        ticket.policy_valid, ticket.policy_reasons = check.valid, check.reasons
        actions.append(ticket)
    return actions


# ---------- risk ----------
_BASE = {Severity.LOW: 15, Severity.MEDIUM: 40, Severity.HIGH: 65, Severity.CRITICAL: 85}
_VERDICT = {Verdict.TRUE_POSITIVE: 1.0, Verdict.FALSE_POSITIVE: 0.3, Verdict.BENIGN: 0.2}
_BONUS = 5


def assess_risk(analysis: Analysis, *, exploited_cves: list[str], indicators: list[str]) -> RiskAssessment:
    """score = (severity base + 20 * (confidence - 0.5)) * verdict factor + 5 per known fact, within 0 to 100.

    Severity base: low 15, medium 40, high 65, critical 85. Verdict factor: true positive 1, false positive 0.3,
    benign 0.2. Known facts, for a true positive only: the alert names a CVE that is known to be exploited, and
    one of its entities is a threat-intelligence indicator. Level: below 30 low, 60 medium, 80 high, else critical.
    """
    if analysis.out_of_scope:
        return RiskAssessment(score=0, level=Severity.LOW,
                              factors=["Out of scope: no verdict, so the risk is unknown and a human must decide"])
    score = (_BASE[analysis.severity] + 20 * (analysis.confidence - 0.5)) * _VERDICT[analysis.verdict]
    factors = [f"Severity {analysis.severity.value}", f"Verdict {analysis.verdict.value}",
               f"Confidence {analysis.confidence:.2f}"]
    if analysis.verdict == Verdict.TRUE_POSITIVE:
        if exploited_cves:
            score += _BONUS
            factors.append(f"Known exploited vulnerability: {', '.join(exploited_cves)}")
        if indicators:
            score += _BONUS
            factors.append(f"Threat-intelligence match: {', '.join(indicators)}")
    score = max(0, min(100, round(score)))
    level = (Severity.LOW if score < 30 else Severity.MEDIUM if score < 60 else
             Severity.HIGH if score < 80 else Severity.CRITICAL)
    return RiskAssessment(score=score, level=level, factors=factors)
