"""One export for both graph engines: nodes and edges of the knowledge base and of the alerts."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from cybersoc.rag.documents import Document, Lexicon, names_of
from cybersoc.shared.contracts import Alert

# Every label and relation type that may exist. Neo4j queries are built only from these constants.
# The number orders neighbours when a limit cuts the list: the most useful for an analyst come first.
LABEL_RANK = {"Alert": 0, "Event": 1, "User": 2, "Host": 2, "IP": 2, "Domain": 2, "File": 2, "Process": 2,
              "Malware": 2, "VulnerabilityRef": 2, "Playbook": 3, "Vulnerability": 4, "Technique": 5, "Weakness": 6,
              "Tactic": 7, "ThreatIntel": 8, "Mitigation": 9, "Software": 10, "Group": 11}
RELATION_TYPES = frozenset({
    "IN_TACTIC", "USES", "MITIGATES", "SUBTECHNIQUE_OF", "HAS_WEAKNESS", "CHILD_OF", "COVERS", "DESCRIBES",
    "INDICATES",  # knowledge
    "INVOLVES", "HAS_EVENT", "MENTIONS", "REFERS_TO", "MATCHES"})  # alerts
ENTITY_LABELS = {"user": "User", "host": "Host", "ip": "IP", "domain": "Domain", "file": "File",
                 "process": "Process", "malware": "Malware", "vulnerability": "VulnerabilityRef"}
ALERT_LABELS = frozenset({"Alert", "Event", *ENTITY_LABELS.values()})


@dataclass(frozen=True)
class Node:
    id: str
    label: str
    properties: dict[str, Any] = field(default_factory=dict, compare=False)

    @property
    def rank(self) -> int:
        return LABEL_RANK[self.label]


Edge = tuple[str, str, str]  # source, target, type


@dataclass
class GraphExport:
    nodes: dict[str, Node]
    edges: set[Edge]
    lexicon: Lexicon
    indicators: dict[str, list[str]]  # value -> threat-intelligence documents

    @property
    def fingerprint(self) -> str:
        content = json.dumps([[n.id, n.label, n.properties] for _, n in sorted(self.nodes.items())]
                             + [sorted(self.edges)], sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()


def build_export(documents: list[Document]) -> GraphExport:
    nodes, indicators = {}, {}
    for doc in documents:
        properties = {"title": doc.title, "source": doc.source, "url": doc.url}
        properties |= {k: v for k, v in doc.properties.items() if isinstance(v, (str, bool))}
        nodes[doc.id] = Node(doc.id, doc.label, properties)
        for value in doc.properties.get("indicators", []):
            indicators.setdefault(value.lower(), []).append(doc.id)
    edges = {(doc.id, target, kind) for doc in documents for kind, target in doc.relations if target in nodes}
    unknown = {kind for _, _, kind in edges} - RELATION_TYPES
    if unknown:
        raise ValueError(f"Unknown relation types in the knowledge base: {sorted(unknown)}")
    return GraphExport(nodes, edges, Lexicon({d.id: names_of(d) for d in documents}), indicators)


def alert_facts(alert: Alert, export: GraphExport) -> tuple[list[Node], set[Edge]]:
    """Nodes and edges found in the content of the alert itself.

    `metadata` is not read: it may hold a label or a comment that is not evidence.
    """
    nodes = [Node(alert.id, "Alert", {"title": alert.title, "timestamp": alert.timestamp.isoformat()})]
    edges: set[Edge] = set()
    for entity in alert.entities:
        nodes.append(Node(entity.id, ENTITY_LABELS[entity.type], {"title": entity.value}))
        edges.add((alert.id, entity.id, "INVOLVES"))
        edges |= {(entity.id, doc, "REFERS_TO") for doc in export.lexicon.find(entity.value)}
        edges |= {(entity.id, doc, "MATCHES") for doc in export.indicators.get(entity.value.lower(), [])}
    edges |= {(alert.id, doc, "MENTIONS") for doc in export.lexicon.find(f"{alert.title}\n{alert.description}")}
    for event in alert.events:
        text = "\n".join([event.message, *event.fields.values()])
        nodes.append(Node(event.id, "Event", {"title": event.message[:200], "timestamp": event.timestamp.isoformat()}))
        edges.add((alert.id, event.id, "HAS_EVENT"))
        edges |= {(event.id, e.id, "MENTIONS") for e in alert.entities if e.value and e.value.lower() in text.lower()}
        edges |= {(event.id, doc, "MENTIONS") for doc in export.lexicon.find(text)}
    unique = list({n.id: n for n in nodes}.values())
    return unique, edges
