#!/usr/bin/env python3
"""Try section 02 by hand: search the knowledge base, follow the graph, or investigate a sample alert.

    python scripts/knowledge/demo.py                          # menu
    python scripts/knowledge/demo.py search "your question"   # the three searches side by side
    python scripts/knowledge/demo.py graph attack:T1110       # neighbours in the knowledge graph
    python scripts/knowledge/demo.py alert 0001 [--single]    # the agents, with the local model (Ollama)

Nothing is saved, and no action is executed.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from cybersoc.graph.factory import create_graph_store
from cybersoc.rag.factory import create_retriever
from cybersoc.rag.pipeline import KnowledgeError
from cybersoc.shared.basic_model import check_server
from cybersoc.shared.contracts import AgentMode, AgentStep, Alert, InvestigationConfig, RetrievalMode
from cybersoc.shared.factory import Settings, build_runtime

ROOT = Path(__file__).resolve().parents[2]


def search(question: str) -> None:
    settings = Settings()
    retriever = create_retriever(settings, graph=create_graph_store(settings))
    for mode in (RetrievalMode.VECTOR, RetrievalMode.GRAPH, RetrievalMode.HYBRID):
        print(f"\n--- {mode.value} ---")
        items = retriever.retrieve(question, mode=mode, k=5)
        for n, item in enumerate(items, start=1):
            print(f"{n}. {item.id:28} {item.title}")
        if not items:
            print("Nothing found: the question names no document of the graph."
                  if mode == RetrievalMode.GRAPH else "Nothing found.")


def graph(node_id: str) -> None:
    sub = create_graph_store(Settings()).neighbors(node_id.strip(), limit=25)
    if not sub.nodes:
        print("Unknown id. Examples: attack:T1110, cve:CVE-2017-0144, playbook:phishing")
        return
    titles = {n.id: n.properties.get("title", "") for n in sub.nodes}
    print(f"\n{node_id}: {titles[sub.nodes[0].id]}")
    for e in sub.edges:
        if node_id.strip() in (e.source, e.target):
            other = e.target if e.source == node_id.strip() else e.source
            arrow = f"--{e.type}-->" if other == e.target else f"<--{e.type}--"
            print(f"  {arrow:22} {other:26} {titles[other]}")


def load_alerts() -> dict[str, Alert]:
    lines = (ROOT / "data" / "samples" / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    alerts = [Alert.model_validate_json(line) for line in lines if line.strip()]
    return {a.id.split(":")[1]: a for a in alerts}


def show_step(step: AgentStep) -> None:
    if step.status == "running":
        print(f"  {step.agent} ...", flush=True)
    else:
        print(f"  {step.agent}: {step.status} ({step.duration_ms / 1000:.0f} s) {step.error or step.summary}", flush=True)


def investigate(number: str, mode: AgentMode) -> None:
    alert = load_alerts().get(number.strip().zfill(4))
    if alert is None:
        print("Unknown alert. Use a number from 1 to 11.")
        return
    settings = Settings(retriever_backend="real", graph_backend="real", engine_backend="real")
    if settings.model_backend == "mock":
        settings.model_backend = "basic"
    if settings.model_backend == "basic":
        ok, message = check_server(settings)
        if not ok:
            print(message)
            return
    print(f"\nALERT {alert.id}: {alert.title}")
    for event in alert.events:
        print(f"  {event.id}  {event.message}")
    print("\nAGENTS")
    result = build_runtime(settings).engine.investigate(alert, InvestigationConfig(agent_mode=mode), on_step=show_step)
    print(f"\nRESULT: {result.status} after {result.latency_ms / 1000:.0f} s")
    if result.analysis is None:
        print(f"  {result.error}")
        return
    a = result.analysis
    print("  Verdict:    " + ("OUT OF SCOPE" if a.out_of_scope else f"{a.verdict.value}, severity {a.severity.value}"))
    print(f"  Techniques: {', '.join(a.technique_ids) or 'none'}")
    print(f"  Summary:    {a.summary}")
    for claim in a.claims:
        print(f"  Claim:      {claim.text} [{', '.join(claim.source_ids)}]")
    print(f"  Risk:       {result.risk.score}/100")
    for action in result.actions:
        state = "waits for a human" if action.policy_valid else f"refused: {', '.join(action.policy_reasons)}"
        print(f"  Action:     {action.type.value} {action.target_id or ''} ({state})\n              {action.reason}")
    m = result.metadata
    print(f"  Checks:     {m['invalid_citations']} invented sources removed, "
          f"{m['claims_without_event']} claims that cite no event")


def run_tests() -> None:
    subprocess.run([sys.executable, "-m", "pytest", "-q", "-m", "not gpu and not neo4j and not llm and not docker"],
                   cwd=ROOT, check=False)


def menu() -> None:
    while True:
        print("\n1. Search the knowledge base\n2. Explore the graph\n3. Investigate an alert with the agents\n"
              "4. Run the automatic tests\n5. Quit")
        choice = input("Your choice: ").strip()
        try:
            if choice == "1":
                search(input("Question (in English): "))
            elif choice == "2":
                graph(input("Id, such as attack:T1110: "))
            elif choice == "3":
                for number, alert in load_alerts().items():
                    print(f"  {int(number):2}. {alert.title}")
                number = input("Alert number: ")
                single = input("Six agents or a single one? (6/1): ").strip() == "1"
                investigate(number, AgentMode.SINGLE if single else AgentMode.MULTI)
            elif choice == "4":
                run_tests()
            elif choice == "5":
                return
        except (KnowledgeError, RuntimeError) as exc:
            print(f"ERROR: {exc}")


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    try:
        if not args:
            menu()
        elif args[0] == "search" and len(args) > 1:
            search(" ".join(args[1:]))
        elif args[0] == "graph" and len(args) == 2:
            graph(args[1])
        elif args[0] == "alert" and len(args) > 1:
            investigate(args[1], AgentMode.SINGLE if "--single" in args else AgentMode.MULTI)
        else:
            sys.exit(__doc__)
    except (KnowledgeError, RuntimeError) as exc:
        sys.exit(f"ERROR: {exc}")
    except (KeyboardInterrupt, EOFError):
        print("\nStopped.")


if __name__ == "__main__":
    main()
