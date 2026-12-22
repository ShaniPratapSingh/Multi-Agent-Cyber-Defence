"""
Populate the persistent ChromaDB collection (`cybersecurity_knowledge`)
from `data/mitre/mitre_normalized.json`.

Usage:
    python -m graph.retrieval.build_vector_store
"""

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from graph.retrieval.vector_store import VectorStore

MITRE_FILE = PROJECT_ROOT / "data" / "mitre" / "mitre_normalized.json"


def build_documents(mitre_data: dict):
    ids = []
    documents = []
    metadatas = []

    for item in mitre_data.get("attack_patterns", []):
        stix_id = item.get("stix_id")
        mitre_id = item.get("mitre_id") or ""
        name = item.get("name") or ""
        description = (item.get("description") or "").strip()
        tactics = item.get("tactics") or []

        if not stix_id or not name:
            continue

        tactics_str = ", ".join(tactics) if isinstance(tactics, list) else str(tactics)

        doc_parts = [f"Name: {name}"]
        if mitre_id:
            doc_parts.append(f"MITRE ID: {mitre_id}")
        doc_parts.append("Type: attack-pattern")
        if tactics_str:
            doc_parts.append(f"Tactics: {tactics_str}")
        if description:
            doc_parts.append(f"Description: {description}")

        ids.append(stix_id)
        documents.append("\n".join(doc_parts))
        metadatas.append({
            "name": name,
            "mitre_id": mitre_id,
            "external_id": mitre_id,
            "stix_id": stix_id,
            "type": "attack-pattern",
            "tactics": tactics_str,
            "description": description[:2000],
        })

    return ids, documents, metadatas


def main(batch_size: int = 64):
    if not MITRE_FILE.exists():
        raise FileNotFoundError(f"MITRE data file not found: {MITRE_FILE}")

    print(f"Loading MITRE ATT&CK data from {MITRE_FILE}...")
    with MITRE_FILE.open("r", encoding="utf-8") as f:
        mitre_data = json.load(f)

    ids, documents, metadatas = build_documents(mitre_data)
    print(f"Prepared {len(ids)} MITRE ATT&CK technique documents.")

    store = VectorStore()
    existing = store.collection.count()
    print(f"Existing documents in '{store.collection_name}': {existing}")

    if existing >= len(ids):
        print("Collection is already populated. Skipping re-indexing.")
        return

    total = len(ids)
    for start in range(0, total, batch_size):
        end = min(start + batch_size, total)
        batch_ids = ids[start:end]
        batch_docs = documents[start:end]
        batch_metas = metadatas[start:end]
        embeddings = store.model.encode(batch_docs, show_progress_bar=False).tolist()

        store.collection.upsert(
            ids=batch_ids,
            embeddings=embeddings,
            documents=batch_docs,
            metadatas=batch_metas,
        )
        print(f"  Upserted {end}/{total} documents...")

    print(f"[OK] Collection '{store.collection_name}' now contains {store.collection.count()} documents.")


if __name__ == "__main__":
    main()
