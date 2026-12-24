#!/usr/bin/env python3
"""Write questions.jsonl from official relationships. Needs the full import (scripts/knowledge/import_data.py).

The entities are drawn with a fixed seed, before any search is run. Only the ten "description" questions and the
eight "playbook" questions are written by hand. The file is in Git: do not write it again after seeing results.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

from cybersoc.rag.pipeline import ingest

HERE = Path(__file__).parent
MAX_RELEVANT = 5  # with more answers than places, recall@5 could not reach 1

# Paraphrases that do not use the official name. The id is the entry whose official definition matches.
DESCRIPTION = [
    ("How do attackers read Windows passwords from the memory of the process that handles logins?", "attack:T1003.001"),
    ("Trying one or two common passwords against a long list of accounts to avoid lockouts", "attack:T1110.003"),
    ("Encrypting the files of a victim so that systems become unavailable and a payment can be demanded", "attack:T1486"),
    ("Sending an email with a harmful document to a chosen person to get a first foothold", "attack:T1566.001"),
    ("Hiding communication with an attacker's server inside normal web browsing traffic", "attack:T1071.001"),
    ("Logging in with a stolen password hash instead of the clear password", "attack:T1550.002"),
    ("Placing a small script on a web server to keep access to it", "attack:T1505.003"),
    ("Uploading stolen files to an online drive instead of the usual control server", "attack:T1567.002"),
    ("A program builds a database query from user input without filtering it", "cwe:CWE-89"),
    ("A program writes data past the end of the memory reserved for it", "cwe:CWE-787"),
]
PLAYBOOK = [
    ("What should we do when many failed logins are followed by a successful one?", "playbook:brute_force"),
    ("A user opened a macro document from an unknown sender. What are the response steps?", "playbook:phishing"),
    ("How can we tell an authorised vulnerability scan from a real attack?", "playbook:soc_playbook"),
    ("One account opens remote desktop sessions to several servers within minutes. What do we check?",
     "playbook:lateral_movement"),
    ("How do we react to a very large upload of confidential files to an unapproved site?", "playbook:exfiltration"),
    ("What do we do when an implant is found in a system process of a workstation?", "playbook:endpoint_alerts"),
    ("No specific playbook fits and several stages of an attack are visible. How do we proceed?",
     "playbook:incident_response"),
    ("When is it right to take no action on an alert?", "playbook:soc_playbook"),
]


def main() -> None:
    docs = {d.id: d for d in ingest(HERE.parents[1] / "data" / "knowledge")}
    rng = random.Random(42)
    outgoing: dict[tuple[str, str], set[str]] = {}
    incoming: dict[tuple[str, str], set[str]] = {}
    for d in docs.values():
        for kind, target in d.relations:
            if target in docs:
                outgoing.setdefault((kind, d.id), set()).add(target)
                incoming.setdefault((kind, target), set()).add(d.id)

    def draw(table: dict[tuple[str, str], set[str]], kind: str, prefix: str, count: int, least: int = 1) -> list:
        fit = sorted(i for (k, i), v in table.items() if k == kind and i.startswith(prefix)
                     and least <= len(v) <= MAX_RELEVANT)
        return [(docs[i], sorted(table[kind, i])) for i in rng.sample(fit, count)]

    rows: list[tuple[str, str, list[str]]] = []
    rows += [("mitigations", f"Which mitigations does ATT&CK list for {d.title}?", r)
             for d, r in draw(incoming, "MITIGATES", "attack:T", 6, 2)]
    rows += [("tactic", f"Which tactic does the technique {d.title} belong to?", r)
             for d, r in draw(outgoing, "IN_TACTIC", "attack:T", 4)]
    rows += [("software", f"Which techniques does {d.title} use?", r)
             for d, r in draw(outgoing, "USES", "attack:S", 4, 2)]
    rows += [("subtechniques", f"What are the sub-techniques of {d.title}?", r)
             for d, r in draw(incoming, "SUBTECHNIQUE_OF", "attack:T", 4, 2)]
    rows += [("cve_weakness", f"Which weakness is the cause of {d.id.split(':')[1]}?", r)
             for d, r in draw(outgoing, "HAS_WEAKNESS", "cve:", 6)]
    pairs: dict[tuple[str, str], list[str]] = {}
    for (kind, cve), weaknesses in outgoing.items():
        if kind == "HAS_WEAKNESS":
            for w in weaknesses:
                pairs.setdefault((str(docs[cve].properties["product"]), w), []).append(cve)
    fit = sorted(p for p, cves in pairs.items() if 2 <= len(cves) <= MAX_RELEVANT)
    rows += [("product_weakness", f"Which exploited vulnerabilities of {product} are caused by {docs[w].title}?",
              sorted(pairs[product, w])) for product, w in rng.sample(fit, 6)]
    rows += [("description", q, [i]) for q, i in DESCRIPTION]
    rows += [("playbook", q, [i]) for q, i in PLAYBOOK]
    missing = {i for _, _, ids in rows for i in ids} - set(docs)
    if missing:
        raise SystemExit(f"Unknown ids: {sorted(missing)}")
    lines = [json.dumps({"id": f"q{n:02d}", "group": g, "question": q, "relevant_ids": ids}, ensure_ascii=False)
             for n, (g, q, ids) in enumerate(rows, start=1)]
    (HERE / "questions.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(lines)} questions")


if __name__ == "__main__":
    main()
