"""Steps 1 to 4 of the RAG pipeline: ingest, preprocess, embed, store.

Step 5 (retrieve) is in retriever.py. Steps 6 (generate) and 7 (review) are in cybersoc.agents.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cybersoc.shared.contracts import PLAYBOOK_IDS, RetrievedItem

from .documents import Document, names_of
from .embedders import Embedder

DATA_FILES = ("attack", "cwe", "cve")
IMPORT_COMMAND = "python scripts/knowledge/import_data.py"
BUILD_COMMAND = "python scripts/knowledge/build_index.py"
_BATCH = 256


class KnowledgeError(RuntimeError):
    """The knowledge base is missing or unusable. The message says how to fix it."""


@dataclass
class Chunk:
    id: str  # "<document id>#<number>"
    text: str
    embed_text: str  # title + text: a chunk in the middle of a document still says what it is about
    metadata: dict[str, Any]


# ---------- Step 1: ingest ----------
def ingest(knowledge_path: str | Path) -> list[Document]:
    """Read the Markdown playbooks and the JSON files of the knowledge folder.

    For ATT&CK, CWE and CVE, the full import in full/ is used when it exists, else the small subset in Git.
    """
    root = Path(knowledge_path)
    if not root.is_dir():
        raise KnowledgeError(f"Knowledge folder not found: {root}. Check KNOWLEDGE_PATH.")
    documents = [_read_playbook(p) for p in sorted((root / "playbooks").glob("*.md"))]
    files = [next((f for f in (root / "full" / f"{name}.json", root / "subset" / f"{name}.json") if f.is_file()),
                  None) for name in DATA_FILES]
    files.append(root / "threat_intel.json")
    for file in files:
        if file is None or not file.is_file():
            continue
        for row in json.loads(file.read_text(encoding="utf-8")):
            row["relations"] = [tuple(r) for r in row.get("relations", [])]
            documents.append(Document(**row))
    if not documents:
        raise KnowledgeError(f"No document in {root}. Fix: {IMPORT_COMMAND}")
    ids = [d.id for d in documents]
    if len(ids) != len(set(ids)):
        raise KnowledgeError(f"Duplicate document ids: {sorted({i for i in ids if ids.count(i) > 1})[:5]}")
    return documents


def ingest_logs(knowledge_path: str | Path) -> list[Document]:
    """The logs of past alerts (soc_logs.json). They have their own index: see logs_collection."""
    file = Path(knowledge_path) / "soc_logs.json"
    return [Document(**row) for row in json.loads(file.read_text(encoding="utf-8"))] if file.is_file() else []


def logs_collection(name: str) -> str:
    """Name of the collection of the logs. A separate one, so that a log never takes the place of a document."""
    return f"{name}_logs"


def ingest_samples(path: str | Path) -> list[Document]:
    """The sample items of the foundation, used by the tests."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    items = [RetrievedItem.model_validate_json(line) for line in lines if line.strip()]
    return [Document(id=i.id, kind=i.kind, title=i.title, text=i.text, source=i.source) for i in items]


def _read_playbook(path: Path) -> Document:
    if path.stem not in PLAYBOOK_IDS:
        raise KnowledgeError(f"{path.name} is not one of the allowed playbooks: {', '.join(PLAYBOOK_IDS)}")
    _, header, body = path.read_text(encoding="utf-8").split("---", 2)
    fields = dict(line.split(":", 1) for line in header.strip().splitlines())
    techniques = [t.strip() for t in fields["attack"].split(",") if t.strip()]
    return Document(id=f"playbook:{path.stem}", kind="playbook", title=fields["title"].strip(),
                    text=body.strip(), source="playbook", url=f"playbooks/{path.name}",
                    relations=[("COVERS", f"attack:{t}") for t in techniques])


# ---------- Step 2: preprocess ----------
def clean_text(text: str) -> str:
    text = html.unescape(re.sub(r"</?[a-zA-Z][^>\n]{0,80}>", "", text))
    text = re.sub(r"\(Citation: [^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\((?:https?:|/)[^)]*\)", r"\1", text)  # Markdown link -> its text
    text = re.sub(r"[ \t]+", " ", text.replace("\r\n", "\n"))
    return re.sub(r"\s*\n\s*", "\n", text).strip()


def split_text(text: str, size: int, overlap: int) -> list[str]:
    """Cut into chunks of at most `size` characters. Neighbours share about `overlap` characters."""
    if not 0 <= overlap < size:
        raise ValueError("CHUNK_OVERLAP must be at least 0 and smaller than CHUNK_SIZE")
    chunks, start = [], 0
    while start < len(text):
        end = min(start + size, len(text))
        if end < len(text):  # do not cut a word, unless the "word" is very long
            space = max(text.rfind(" ", start, end), text.rfind("\n", start, end))
            if space > start + max(overlap, size // 2):
                end = space
        chunks.append(text[start:end].strip())
        if end == len(text):
            break
        start = end - overlap
        if text[start - 1:start].strip():  # inside a word: begin at the next one
            space = re.compile(r"\s").search(text, start, end)
            start = space.end() if space else start
    return [c for c in chunks if c]


def preprocess(documents: Iterable[Document], *, chunk_size: int, chunk_overlap: int) -> list[Chunk]:
    chunks = []
    for doc in documents:
        names = json.dumps(names_of(doc))
        for n, part in enumerate(split_text(clean_text(doc.text) or doc.title, chunk_size, chunk_overlap)):
            chunks.append(Chunk(f"{doc.id}#{n}", part, f"{doc.title}\n{part}", {
                "doc_id": doc.id, "kind": doc.kind, "label": doc.label, "title": doc.title,
                "source": doc.source, "url": doc.url, "names": names}))
    return chunks


# ---------- Step 3: embed ----------
def embed(chunks: list[Chunk], embedder: Embedder) -> list[list[float]]:
    return embedder([c.embed_text for c in chunks])


# ---------- Step 4: store ----------
def open_client(chroma_path: str) -> Any:
    import chromadb
    from chromadb.config import Settings as ChromaSettings
    Path(chroma_path).mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=chroma_path, settings=ChromaSettings(anonymized_telemetry=False))


def open_collection(client: Any, name: str) -> Any | None:
    if name not in {c.name for c in client.list_collections()}:
        return None
    return client.get_collection(name, embedding_function=None)


def store(client: Any, name: str, chunks: list[Chunk], embedder: Embedder, *, corpus: str = "knowledge",
          progress: bool = False) -> dict[str, int]:
    """Make the collection equal to `chunks`. Unchanged chunks are not embedded again; old ones are deleted."""
    collection = open_collection(client, name)
    if collection is not None and (collection.metadata or {}).get("embedding_model") != embedder.name:
        client.delete_collection(name)  # vectors of two models cannot be compared
        collection = None
    base = {"embedding_model": embedder.name, "corpus": corpus}
    if collection is None:
        collection = client.create_collection(name, embedding_function=None, metadata={**base, "complete": False},
                                              configuration={"hnsw": {"space": "cosine"}})
    known = _known_hashes(collection)
    wanted = {c.id: _digest(c) for c in chunks}
    todo = [c for c in chunks if known.get(c.id) != wanted[c.id]]
    stale = sorted(set(known) - set(wanted))
    if todo or stale:
        collection.modify(metadata={**base, "complete": False})
        for i in range(0, len(stale), 1000):
            collection.delete(ids=stale[i:i + 1000])
        for i in range(0, len(todo), _BATCH):
            batch = todo[i:i + _BATCH]
            collection.upsert(ids=[c.id for c in batch], documents=[c.text for c in batch],
                              metadatas=[{**c.metadata, "hash": wanted[c.id]} for c in batch],
                              embeddings=embed(batch, embedder))
            if progress:
                print(f"  embedded and stored {min(i + _BATCH, len(todo))}/{len(todo)} chunks", flush=True)
    if todo or stale or not (collection.metadata or {}).get("complete"):
        collection.modify(metadata={**base, "complete": True})
    return {"chunks": len(chunks), "written": len(todo), "deleted": len(stale)}


def _digest(chunk: Chunk) -> str:
    content = json.dumps([chunk.embed_text, chunk.metadata], sort_keys=True)
    return hashlib.sha256(content.encode()).hexdigest()


def _known_hashes(collection: Any) -> dict[str, str]:
    known: dict[str, str] = {}
    while True:
        page = collection.get(include=["metadatas"], limit=2000, offset=len(known))
        if not page["ids"]:
            return known
        known.update({i: m["hash"] for i, m in zip(page["ids"], page["metadatas"], strict=True)})
