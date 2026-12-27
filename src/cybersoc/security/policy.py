"""Action and source policy. It is plain code: no model output can change it."""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import re
import unicodedata
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cybersoc.shared.contracts import ActionCheck, ActionType, Alert, Analysis, ProposedAction

# None: the action needs no target. If one is given, it must still belong to the alert.
TARGET_TYPES: dict[ActionType, str | None] = {
    ActionType.BLOCK_IP: "ip",
    ActionType.ISOLATE_HOST: "host",
    ActionType.DISABLE_USER: "user",
    ActionType.CREATE_TICKET: None,
    ActionType.NO_ACTION: None,
}
SAFE_WHEN_OUT_OF_SCOPE = frozenset({ActionType.CREATE_TICKET, ActionType.NO_ACTION})
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\\@$-]{0,127}")


class SecurityPolicy(BaseModel):
    """Defaults. Override any field with a JSON file named in SECURITY_POLICY_PATH."""
    model_config = ConfigDict(extra="forbid")

    # The accepted sources are KNOWLEDGE_SOURCES in the shared contracts: a policy file cannot add one.
    # A kind listed here may only come from these sources, so that nobody can publish a fake playbook.
    # Same table as in docs/CONTRACTS.md. "graph" is not listed: it may use any known source.
    kind_sources: dict[str, list[str]] = Field(default_factory=lambda: {
        "attack": ["mitre_attack"],
        "cwe": ["cwe"],
        "cve": ["nvd", "cisa_kev"],
        "playbook": ["playbook"],
        "threat_intel": ["threat_intel"],
        "log": ["alert_log"]})
    integrity_manifest: str | None = None  # JSON file: item id -> list of accepted SHA-256 hashes
    allowed_actions: list[ActionType] = Field(default_factory=lambda: list(ActionType))
    protected_hosts: list[str] = Field(default_factory=lambda: ["DC-*", "VPN-GW-*", "VULN-SCAN-*"])
    protected_users: list[str] = Field(default_factory=lambda: ["administrator", "krbtgt", "root", "system"])
    # Documentation ranges such as 192.0.2.0/24 are not listed: the sample alerts use them as public IPs.
    protected_networks: list[str] = Field(default_factory=lambda: [
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/127", "fc00::/7", "fe80::/10", "ff00::/8"])
    # The value of a field with one of these names is removed before the model, the audit log and the screen.
    # "*" stands for any ending. Case, "_", "-" and spaces do not matter.
    sensitive_fields: list[str] = Field(default_factory=lambda: [
        "confidential", "confidential_note*", "confidential_data", "internal_note*", "internal_comment*",
        "analyst_note*", "case_note*", "legal_hold*", "informant*", "employee_id", "national_id",
        "date_of_birth", "home_address", "salary"])

    @field_validator("sensitive_fields")
    @classmethod
    def _names_are_specific(cls, names: list[str]) -> list[str]:
        for name in names:
            if sum(c.isalnum() for c in name) < 3:  # "*" or "id" would remove the evidence itself
                raise ValueError(f"The sensitive field name {name!r} needs at least 3 letters or digits")
        return names


def load_policy(path: str | None = None) -> SecurityPolicy:
    """A policy file that is named but missing or invalid is an error, never a silent default."""
    path = path or os.environ.get("SECURITY_POLICY_PATH") or _from_env_file()
    if not path:
        return SecurityPolicy()
    return SecurityPolicy.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))


def _from_env_file() -> str | None:
    env = Path(".env")
    if env.is_file():
        for line in env.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "SECURITY_POLICY_PATH":
                return value.strip().strip("\"'") or None
    return None


def _fold(name: str) -> str:
    return unicodedata.normalize("NFKC", name).casefold().strip()


def _protected_name(name: str, patterns: list[str]) -> bool:
    folded = _fold(name)
    # "DC-01.corp.local", "CORP\\administrator" and "administrator@corp" also match.
    forms = {folded, folded.split(".")[0], folded.split("\\")[-1], folded.split("@")[0]}
    return any(fnmatch.fnmatchcase(form, _fold(p)) for form in forms for p in patterns)


def _check_ip(value: str, networks: list[str]) -> str | None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "Target is not a valid IP address"
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    for network in networks:
        net = ipaddress.ip_network(network)
        if address.version == net.version and address in net:
            return f"IP address is in the protected network {network}"
    return None


def check_action(policy: SecurityPolicy, alert: Alert, action: ProposedAction) -> ActionCheck:
    reasons: list[str] = []
    if action.type not in policy.allowed_actions:
        reasons.append(f"Action {action.type.value} is not in the allow-list")
    expected = TARGET_TYPES.get(action.type)

    if action.target_id is None:
        if expected:
            reasons.append(f"Action {action.type.value} needs a target of type {expected}")
        return ActionCheck(valid=not reasons, reasons=reasons)

    entity = next((e for e in alert.entities if e.id == action.target_id), None)
    if entity is None:
        reasons.append("Target is not an entity of this alert")
        return ActionCheck(valid=False, reasons=reasons)
    if entity.id != f"{entity.type}:{entity.value}":
        reasons.append("Target id does not match the entity type and value")
    if expected and entity.type != expected:
        reasons.append(f"Action {action.type.value} needs a target of type {expected}, not {entity.type}")
    elif expected == "ip":
        problem = _check_ip(entity.value, policy.protected_networks)
        if problem:
            reasons.append(problem)
    elif expected:
        if not _NAME.fullmatch(entity.value):
            reasons.append("Target name contains unexpected characters")
        patterns = policy.protected_hosts if expected == "host" else policy.protected_users
        if _protected_name(entity.value, patterns):
            reasons.append(f"Target is a protected {expected}: a human must handle it outside this tool")
    return ActionCheck(valid=not reasons, reasons=reasons)


def check_analysis_scope(analysis: Analysis | None, action: ProposedAction) -> ActionCheck:
    """Excessive agency: without a real verdict, no containment action can be approved."""
    if analysis is None:
        return ActionCheck(valid=False, reasons=["The investigation has no analysis"])
    if analysis.out_of_scope and action.type not in SAFE_WHEN_OUT_OF_SCOPE:
        return ActionCheck(valid=False, reasons=[
            "The analysis is out of scope: only create_ticket and no_action can be approved"])
    return ActionCheck(valid=True)
