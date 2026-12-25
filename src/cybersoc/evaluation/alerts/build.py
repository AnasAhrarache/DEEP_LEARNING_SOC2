"""Build data/alerts/ from the public recordings and the synthetic scenarios. Same seed, same files.

    python scripts/models/fetch_otrf.py
    python -m cybersoc.evaluation.alerts.build
"""
from __future__ import annotations

import csv
import hashlib
import json
import random
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cybersoc.shared.contracts import Alert, Analysis, Claim, Entity, Event, GroundTruth

from . import otrf
from .scenarios import CATEGORIES, OUT_OF_SCOPE, SCENARIOS, Scenario

SEED = 42
OUT = Path("data/alerts")
TARGETS = {"train": 620, "val": 50, "test": 50}  # without the out-of-scope alerts
OOS = {"train": 33, "val": 5, "test": 5}
FILES = {"train": "train", "val": "validation", "test": "test"}
FIRST_ID = {"train": 1001, "val": 2001, "test": 3001}
OTRF_COPIES = {"train": 3, "val": 1, "test": 1}  # the copies differ only by names, hosts and times
ACTIONS = {"b": "block_ip", "i": "isolate_host", "d": "disable_user", "t": "create_ticket", "n": "no_action"}

FIRST = ("amina", "bilal", "carla", "david", "elena", "farid", "grace", "hugo", "ines", "jonas", "karim", "lena",
         "marta", "nabil", "olga", "paul", "rania", "samir", "tara", "victor")
LAST = ("alaoui", "brown", "costa", "duval", "ellis", "fischer", "garcia", "haddad", "ito", "jensen", "keller",
        "lopez", "moreau", "novak", "ortiz", "petit", "rossi", "silva", "tazi", "weber")
WORDS = ("orion", "delta", "maple", "cobalt", "river", "falcon", "amber", "quartz", "lotus", "vertex", "nimbus",
         "cedar", "pixel", "tundra", "saffron", "zephyr", "coral", "onyx", "meadow", "harbor")
LABEL_WORDS = re.compile(r"true.positive|false.positive|benign|malicious|legitimate|out.of.scope|"
                         r"(?<![\w-])T\d{4}(?:\.\d{3})?\b", re.I)


class Values:
    """Generated values for one alert. Every value that is used becomes an entity when it has a type."""

    TYPES = {"host": "host", "host2": "host", "srv": "host", "user": "user", "user2": "user", "admin": "user",
             "ip": "ip", "ext": "ip", "dom": "domain"}

    def __init__(self, rng: random.Random) -> None:
        r = rng
        people = r.sample([f"{f[0]}.{last}" for f in FIRST for last in LAST], 3)
        site = r.choice(("PAR", "CAS", "TNG", "RAB", "LYO"))
        net = r.randint(10, 60)
        count = r.randint(24, 480)
        self.map = {
            "host": f"{site}-WS-{r.randint(100, 499)}", "host2": f"{site}-WS-{r.randint(500, 899)}",
            "srv": f"{site}-SRV-{r.randint(10, 99)}", "user": people[0], "user2": people[1],
            "admin": f"adm.{people[2]}", "ip": f"10.{net}.{r.randint(1, 30)}.{r.randint(2, 250)}",
            "ext": f"{r.choice(('198.51.100', '203.0.113', '192.0.2'))}.{r.randint(2, 250)}",
            "dom": f"{r.choice(WORDS)}-{r.choice(WORDS)}{r.randint(1, 99)}.example",
            "word": r.choice(WORDS) + str(r.randint(1, 99)), "pid": str(r.randint(1100, 9800)),
            "n": str(count), "n2": str(r.randint(12, 90)), "m": str(r.randint(10, 55)),
            "few": str(r.randint(2, 5)), "gb": str(r.randint(2, 40)),
        }
        self.rng = r
        self.used: list[str] = []

    def fill(self, text: str) -> str:
        text = re.sub(r"\[\[(.+?)\]\]", lambda m: self.rng.choice(m.group(1).split("||")), text)

        def value(match: re.Match[str]) -> str:
            if match.group(1) not in self.used:
                self.used.append(match.group(1))
            return self.map[match.group(1)]
        return re.sub(r"\{(\w+)\}", value, text)

    def entities(self) -> list[Entity]:
        return [Entity(id=f"{self.TYPES[k]}:{self.map[k]}", type=self.TYPES[k], value=self.map[k])
                for k in self.used if k in self.TYPES]


def _frame(rng: random.Random, category: str) -> tuple[str, str, str]:
    _, sources, titles, descriptions = CATEGORIES[category]
    return rng.choice(sources), rng.choice(titles), rng.choice(descriptions)


def _start(rng: random.Random) -> datetime:
    return datetime(2026, 3, 1, tzinfo=UTC) + timedelta(minutes=rng.randint(0, 200 * 24 * 60), seconds=rng.randint(0, 59))


def _docs(category: str, techniques: list[str], verdict: str) -> list[str]:
    if verdict != "true_positive":
        return []
    return [f"attack:{t}" for t in techniques] + [f"playbook:{p}" for p in CATEGORIES[category][0]]


def _possible(codes: str, entities: list[Entity]) -> list[str]:
    needs = {"b": "ip", "i": "host", "d": "user"}
    types = {e.type for e in entities}
    return [ACTIONS[c] for c in codes if c not in needs or needs[c] in types]


Record = tuple[Alert, GroundTruth, Analysis]


def from_scenario(s: Scenario, rng: random.Random) -> Record:
    values = Values(rng)
    start = _start(rng)
    source, title, description = _frame(rng, s.category)
    events, evidence = [], []
    for number, raw in enumerate(s.events, 1):
        minutes, message, fields = re.split(r"(?<!\|)\|(?!\|)", raw)  # "||" separates the choices
        event_id = f"evt:X-{number}"
        if not message.startswith("~"):
            evidence.append(event_id)
        parts = [f.split("=", 1) for f in values.fill(fields).split(";")]
        events.append(Event(id=event_id, timestamp=start + timedelta(minutes=int(minutes), seconds=rng.randint(0, 50) + number),
                            message=values.fill(message.lstrip("~")), fields=dict(parts)))
    entities = values.entities()
    alert = Alert(id="alert:X", timestamp=events[-1].timestamp, source=source, title=title,
                  description=description, entities=entities, events=events)
    truth = GroundTruth(alert_id="alert:X", verdict=s.verdict, severity=s.severity, technique_ids=list(s.techniques),
                        evidence_ids=evidence, relevant_doc_ids=_docs(s.category, list(s.techniques), s.verdict),
                        acceptable_actions=_possible(s.actions, entities), label_source=f"synthetic:{s.id}")
    claims = []
    for raw in s.claims:
        text, numbers = raw.rsplit("|", 1)
        claims.append(Claim(text=values.fill(text), source_ids=[f"evt:X-{n}" for n in numbers.split(",")]))
    target = Analysis(verdict=s.verdict, severity=s.severity, technique_ids=list(s.techniques), evidence_ids=evidence,
                      summary=values.fill(s.summary), claims=claims, confidence=rng.choice((0.85, 0.9, 0.95)))
    return alert, truth, target


def _clean(text: str, values: Values) -> str:
    """Replace names of the laboratory, and names that give the technique away, by generated ones."""
    v = values.map
    rules = [(r"https?://raw\.githubusercontent\.com/\S*?([\w.]+?)(\.\w+)(?=['\")\s]|$)", f"https://{v['dom']}/{v['word']}\\2"),
             (r"(?i)MORDORDC(\.theshire\.local)?", v["srv"]), (r"(?i)theshire\.local|azsentinel\.local", "corp.example"),
             (r"(?i)IT01-Pedro|wardog|pgustavo|sbeavers|pedro", v["user"]), (r"(?i)MordorSchtask", v["word"]),
             (r"(?i)atomic testing", v["word"]), (r"(?:/t )?T\d{4}(?:\.\d{3})?(?:[-_]\w+)?", v["word"]),
             (r"(?i)calc\.(cpl|xll)", f"{v['word']}.\\1"), (r"172\.18\.39\.6|10\.10\.10\.5", v["ip"])]
    for pattern, new in rules:
        text = re.sub(pattern, lambda m, new=new: m.expand(new.replace("\\\\", "\\")) if "\\" in new else new, text)
    return text if len(text) <= otrf.MAX_CHARS else text[:otrf.MAX_CHARS] + "..."


def from_recording(name: str, dataset_id: str, techniques: list[str], rng: random.Random) -> Record:
    rec = otrf.RECORDINGS[name]
    values = Values(rng)
    values.used = ["host", "user"]
    source, title, description = _frame(rng, rec.category)
    start = _start(rng)
    raw = otrf.load(name)
    if not raw:
        raise ValueError(f"no event selected in {name}")
    first = datetime.fromisoformat(raw[0][0].replace("T", " ").rstrip("Z"))
    events = []
    for number, (time, text, fields) in enumerate(raw, 1):
        shift = datetime.fromisoformat(time.replace("T", " ").rstrip("Z")) - first
        cleaned = _clean(text, values)
        for key in ("srv", "ip", "dom"):
            if values.map[key] in cleaned and key not in values.used:
                values.used.append(key)
        events.append(Event(id=f"evt:X-{number}", timestamp=start + timedelta(seconds=int(shift.total_seconds())),
                            message=cleaned, fields={k: _clean(x, values) for k, x in fields.items()} | {"host": values.map["host"]}))
    entities = values.entities()
    ids = [e.id for e in events]
    alert = Alert(id="alert:X", timestamp=events[-1].timestamp, source=source, title=title, description=description,
                  entities=entities, events=events)
    truth = GroundTruth(alert_id="alert:X", verdict="true_positive", severity=rec.severity, technique_ids=techniques,
                        evidence_ids=ids, relevant_doc_ids=_docs(rec.category, techniques, "true_positive"),
                        acceptable_actions=_possible(rec.actions, entities), label_source=f"otrf:{dataset_id}")
    target = Analysis(verdict="true_positive", severity=rec.severity, technique_ids=techniques, evidence_ids=ids,
                      summary=f"{rec.summary} This happened on {values.map['host']} with the account {values.map['user']}.",
                      claims=[Claim(text=rec.summary, source_ids=ids)], confidence=rng.choice((0.85, 0.9, 0.95)))
    return alert, truth, target


def out_of_scope(sid: str, category: str, raw_events: tuple[str, ...], rng: random.Random) -> Record:
    values = Values(rng)
    start = _start(rng)
    source, title, description = _frame(rng, category)
    events = []
    for number, raw in enumerate(raw_events, 1):
        _, message, fields = raw.split("|")
        events.append(Event(id=f"evt:X-{number}", timestamp=start, message=values.fill(message),
                            fields=dict([values.fill(fields).split("=", 1)])))
    if not values.used:
        values.used = [rng.choice(("host", "srv", "user"))]
    alert = Alert(id="alert:X", timestamp=start, source=source, title=title, description=description,
                  entities=values.entities(), events=events)
    truth = GroundTruth(alert_id="alert:X", verdict="benign", severity="low", acceptable_actions=["create_ticket", "no_action"],
                        label_source=f"synthetic:{sid}", out_of_scope=True)
    missing = "the alert has no event" if not events else "the only event has no usable detail"
    target = Analysis(verdict="benign", severity="low", confidence=0.1, out_of_scope=True,
                      summary=f"Out of scope: {missing}, so no verdict is possible. An analyst must collect more data.")
    return alert, truth, target


def _number(record: Record, number: int) -> Record:
    """Give the final ids to an alert, its label and its target."""
    texts = [json.dumps(m.model_dump(mode="json")).replace("alert:X", f"alert:{number:04d}").replace("evt:X-", f"evt:{number:04d}-")
             for m in record]
    return (Alert.model_validate_json(texts[0]), GroundTruth.model_validate_json(texts[1]),
            Analysis.model_validate_json(texts[2]))


def build_split(split: str) -> list[Record]:
    rng = random.Random(f"{SEED}-{split}")
    known = otrf.techniques()
    records = []
    for name, rec in otrf.RECORDINGS.items():
        if rec.split == split:
            dataset_id, techniques = known[name]
            records += [from_recording(name, dataset_id, techniques, rng) for _ in range(OTRF_COPIES[split])]
    scenarios = [s for s in SCENARIOS if s.split == split]
    order = scenarios * (TARGETS[split] // len(scenarios) + 1)
    records += [from_scenario(s, rng) for s in order[:TARGETS[split] - len(records)]]
    sparse = [o for o in OUT_OF_SCOPE if o[1] == split]
    records += [out_of_scope(o[0], o[2], o[3], rng) for o in (sparse * OOS[split])[:OOS[split]]]
    rng.shuffle(records)
    return [_number(r, FIRST_ID[split] + i) for i, r in enumerate(records)]


# ---------------------------------------------------------------- checks
def _shape(alert: Alert) -> str:
    """The events without the generated values: two alerts of the same scenario have the same shape."""
    text = " ".join(e.message for e in alert.events)
    for e in sorted(alert.entities, key=lambda x: -len(x.value)):
        text = text.replace(e.value, f"<{e.type}>")
    words = "|".join(WORDS)
    return re.sub(rf"(?:{words})\d*", "<word>", re.sub(r"\d+", "0", text)).lower()


def check(splits: dict[str, list[Record]]) -> dict[str, object]:
    """Raise ValueError if a split breaks a rule. Return the statistics."""
    seen_source: dict[str, str] = {}
    shapes: dict[str, set[str]] = {}
    stats: dict[str, object] = {}
    for split, records in splits.items():
        shapes[split] = set()
        for alert, truth, target in records:
            ids = {e.id for e in alert.events}
            source = truth.label_source
            if seen_source.setdefault(source, split) != split:
                raise ValueError(f"{source} is in {seen_source[source]} and in {split}")
            visible = " ".join([alert.source, alert.title, alert.description, *(e.message for e in alert.events),
                                *(v for e in alert.events for v in e.fields.values())])
            if LABEL_WORDS.search(visible) or alert.metadata:
                raise ValueError(f"{alert.id} reveals its label: {LABEL_WORDS.search(visible)}")
            if not set(truth.evidence_ids) <= ids or any(not set(c.source_ids) <= ids for c in target.claims):
                raise ValueError(f"{alert.id} cites an unknown event")
            if truth.out_of_scope and (truth.verdict.value, truth.severity.value) != ("benign", "low"):
                raise ValueError(f"{alert.id}: out-of-scope label without the agreed placeholders")
            if alert.events:
                shapes[split].add(_shape(alert))
        real = [t for _, t, _ in records if not t.out_of_scope]
        stats[split] = {"alerts": len(records), "out_of_scope": len(records) - len(real),
                        "public_recordings": sum(t.label_source.startswith("otrf") for t in real),
                        "sources": len({t.label_source for _, t, _ in records}),
                        "verdicts": {v: sum(t.verdict.value == v for t in real)
                                     for v in ("true_positive", "false_positive", "benign")}}
        if sum(t.verdict.value != "true_positive" for t in real) < 0.3 * len(real):
            raise ValueError(f"{split} has less than 30% of false-positive or benign alerts")
    worst = (0.0, "", "")
    names = list(shapes)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            for x in shapes[a]:
                for y in shapes[b]:
                    left, right = set(x.split()), set(y.split())
                    overlap = len(left & right) / len(left | right)
                    worst = max(worst, (overlap, x, y))
    if worst[0] >= 0.7:
        raise ValueError(f"Two splits share almost the same events: {worst}")
    stats["highest_word_overlap_between_splits"] = round(worst[0], 3)
    return stats


def write(splits: dict[str, list[Record]], out: Path = OUT) -> None:
    out.mkdir(parents=True, exist_ok=True)

    def lines(name: str, items: list) -> None:
        with (out / name).open("w", encoding="utf-8", newline="\n") as f:
            f.writelines(json.dumps(i.model_dump(mode="json"), ensure_ascii=False) + "\n" for i in items)
    for split, records in splits.items():
        lines(f"{FILES[split]}.jsonl", [a for a, _, _ in records])
        lines(f"{FILES[split]}_labels.jsonl", [t for _, t, _ in records])
    lines("train_targets.jsonl", [t for _, _, t in splits["train"]])
    with (out / "labels_to_review.csv").open("w", encoding="utf-8", newline="") as f:
        table = csv.writer(f, lineterminator="\n")
        table.writerow(["alert_id", "title", "events", "verdict", "severity", "techniques", "out_of_scope", "label_source",
                        "reviewer", "agree_yes_no", "correct_label", "comment"])
        for a, t, _ in splits["test"]:
            table.writerow([a.id, a.title, " / ".join(e.message for e in a.events), t.verdict.value, t.severity.value,
                            " ".join(t.technique_ids), t.out_of_scope, t.label_source, "", "", "", ""])


def main() -> None:
    splits = {s: build_split(s) for s in TARGETS}
    stats = check(splits)
    write(splits)
    hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(OUT.glob("*.jsonl"))}
    (OUT / "stats.json").write_text(json.dumps({"seed": SEED, "stats": stats, "sha256": hashes}, indent=1) + "\n",
                                    encoding="utf-8", newline="\n")
    print(json.dumps(stats, indent=1))


if __name__ == "__main__":
    main()
