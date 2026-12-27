from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "report" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tables, links = _load("fill_tables"), _load("check_links")
README = (ROOT / "README.md").read_text(encoding="utf-8")


def test_every_table_can_be_filled_and_emptied():
    full = tables.fill(README)
    assert tables.fill(full) == full
    assert tables.fill(tables.fill(full, pending=True)) == full
    assert "Waiting for" not in "".join(m.group(0) for m in tables.MARKER.finditer(full))


def test_a_changed_number_or_an_unfinished_line_is_found():
    full = tables.fill(README)
    changed = re.sub(r"(table:models -->.*?)0\.52", r"\g<1>0.99", full, count=1, flags=re.S)
    assert changed != full and any("differ" in p for p in tables.problems(changed))
    assert any("unfinished" in p for p in tables.problems(full + "\nTODO: write this"))


def test_a_missing_or_repeated_table_is_an_error():
    with pytest.raises(ValueError, match="kv_cache"):
        tables.fill(README.replace("table:kv_cache", "table:kv"))


def test_an_experiment_without_result_is_said_to_be_not_run(monkeypatch):
    row = {"experiment_id": "R1", "label": "No retrieval", "status": "not_run", "reason": "No time", "metrics": {}, "n": 0}
    monkeypatch.setattr(tables, "load", lambda path: [row])
    assert tables.experiments(["R1"], tables.PIPELINE) == "**Not run: R1** (No retrieval). No time."


@pytest.mark.parametrize("name", links.FILES)
def test_links_and_paths_exist(name):
    assert links.check(name) == []
