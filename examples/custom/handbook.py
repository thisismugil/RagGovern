"""Small extractive retriever. Use a trusted copy with --allow-runtime."""

import json
from pathlib import Path


def answer(request):
    corpus = json.loads(Path(__file__).with_name("corpus.json").read_text(encoding="utf-8"))
    query = set(request.query.lower().split())
    item = max(corpus, key=lambda d: len(query.intersection(d["keywords"])))
    return {
        "answer": item["text"],
        "documents": [{"id": item["id"], "text": item["text"]}],
        "citations": [item["id"]],
        "model": "handbook-v1",
    }
