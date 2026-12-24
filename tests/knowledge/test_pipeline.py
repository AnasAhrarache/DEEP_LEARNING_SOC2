from __future__ import annotations

import re

import pytest

from cybersoc.rag import pipeline
from cybersoc.rag.documents import Document, Lexicon, names_of
from cybersoc.rag.embedders import MINILM, HashEmbedder, create_embedder
from cybersoc.rag.factory import create_retriever
from cybersoc.rag.pipeline import (
    KnowledgeError,
    clean_text,
    ingest,
    open_client,
    preprocess,
    split_text,
    store,
)
from cybersoc.shared.contracts import KNOWLEDGE_SOURCES, PLAYBOOK_IDS, ActionType

ID = {"attack": r"attack:(TA?|[GSM])\d{4}(\.\d{3})?", "cve": r"cve:CVE-\d{4}-\d{4,7}", "cwe": r"cwe:CWE-\d+",
      "playbook": r"playbook:\w+", "threat_intel": r"threat_intel:[\w-]+"}
SOURCE = {"attack": {"mitre_attack"}, "cve": {"nvd", "cisa_kev"}, "cwe": {"cwe"}, "playbook": {"playbook"},
          "threat_intel": {"threat_intel"}}


def _doc(text: str, doc_id: str = "attack:T1000") -> Document:
    return Document(id=doc_id, kind="attack", title="Test", text=text, source="mitre_attack")


def test_ids_kinds_and_sources_follow_the_contract(documents):
    for d in documents:
        assert re.fullmatch(ID[d.kind], d.id), d.id
        assert d.source in SOURCE[d.kind] and d.source in KNOWLEDGE_SOURCES
        assert d.title and d.text.strip()


def test_one_playbook_for_each_allowed_id(documents):
    books = {d.id.split(":")[1]: d for d in documents if d.kind == "playbook"}
    assert set(books) == set(PLAYBOOK_IDS)
    known = {d.id for d in documents}
    for book in books.values():
        assert book.relations and all(target in known for _, target in book.relations)
        for part in ("Signs to look for", "Confirm or rule out", "Response steps", "Escalate when", "Sources"):
            assert part in book.text
        actions = set(re.findall(r"`([a-z]+_[a-z]+)`", book.text))
        assert actions and actions <= {a.value for a in ActionType}


def test_every_relation_of_the_subset_stays_inside_it(documents):
    known = {d.id for d in documents}
    assert not [r for d in documents for r in d.relations if r[1] not in known]


def test_unknown_playbook_and_missing_folder_are_errors(tmp_path):
    with pytest.raises(KnowledgeError, match="not found"):
        ingest(tmp_path / "nothing")
    (tmp_path / "playbooks").mkdir()
    with pytest.raises(KnowledgeError, match="import_data"):
        ingest(tmp_path)
    (tmp_path / "playbooks" / "ransomware.md").write_text("---\ntitle: x\nattack: T1486\n---\nx")
    with pytest.raises(KnowledgeError, match="allowed playbooks"):
        ingest(tmp_path)


def test_clean_text_removes_markup_but_keeps_the_words():
    raw = "Use [PsExec](https://attack.mitre.org/software/S0029) with <code>cmd</code>.(Citation: Some One 2020)\n\n Next"
    assert clean_text(raw) == "Use PsExec with cmd.\nNext"


def test_chunks_respect_size_overlap_and_lose_nothing():
    text = " ".join(f"word{i}" for i in range(400))
    chunks = split_text(text, 500, 150)
    assert all(len(c) <= 500 for c in chunks)
    assert {w for c in chunks for w in c.split()} == set(text.split())
    for left, right in zip(chunks, chunks[1:], strict=False):
        shared = set(left.split()) & set(right.split())
        assert 100 <= len(" ".join(shared)) <= 150


def test_split_ends_on_very_long_words_and_rejects_bad_settings():
    assert "".join(split_text("x" * 1200, 500, 0)) == "x" * 1200
    assert split_text("", 500, 150) == []
    with pytest.raises(ValueError):
        split_text("abc", 100, 100)


def test_chunk_ids():
    chunks = preprocess([_doc("a b c " * 200)], chunk_size=500, chunk_overlap=150)
    assert [c.id for c in chunks] == [f"attack:T1000#{n}" for n in range(len(chunks))] and len(chunks) > 1


def test_storing_twice_changes_nothing_and_old_chunks_disappear(tmp_path):
    client, embedder = open_client(str(tmp_path)), HashEmbedder()

    def run(*docs):
        return store(client, "docs", preprocess(docs, chunk_size=100, chunk_overlap=20), embedder)

    long, other = _doc("one two three " * 40), _doc("another text", "attack:T1001")
    first = run(long, other)
    assert first["written"] == first["chunks"] > 5
    assert run(long, other) == {"chunks": first["chunks"], "written": 0, "deleted": 0}
    changed = run(_doc("short now"), other)
    assert changed["written"] == 1 and changed["deleted"] == first["chunks"] - 2
    assert run(other)["deleted"] == 1
    assert client.get_collection("docs", embedding_function=None).get()["ids"] == ["attack:T1001#0"]


def test_missing_index_gives_the_command_that_builds_it(settings, graph):
    settings.embedding_model = MINILM
    with pytest.raises(KnowledgeError, match="build_index.py"):
        create_retriever(settings, graph=graph)


def test_an_interrupted_build_is_not_used(settings, graph, monkeypatch):
    chunks = preprocess([_doc("text")], chunk_size=100, chunk_overlap=20)

    class Broken(HashEmbedder):
        name = MINILM

        def __call__(self, texts):
            raise RuntimeError("no more disk")

    with pytest.raises(RuntimeError):
        store(open_client(settings.chroma_path), settings.collection_name, chunks, Broken())
    settings.embedding_model = MINILM
    with pytest.raises(KnowledgeError, match="incomplete"):
        create_retriever(settings, graph=graph)


def test_unknown_embedder_is_refused():
    with pytest.raises(ValueError, match="EMBEDDING_MODEL"):
        create_embedder("other")


def test_lexicon_finds_ids_and_names_but_not_generic_words(documents):
    lexicon = Lexicon({d.id: names_of(d) for d in documents})
    assert lexicon.find("cve-2021-34527 and T1110") == ["attack:T1110", "cve:CVE-2021-34527"]
    assert "attack:S0154" in lexicon.find("traffic of Cobalt Strike")
    assert "attack:TA0008" in lexicon.find("possible lateral movement")
    assert lexicon.find("The application opened a server in the empire") == []


def test_settings_are_not_hard_coded():
    source = open(pipeline.__file__, encoding="utf-8").read()
    assert not re.search(r"\b(500|150)\b", source)
