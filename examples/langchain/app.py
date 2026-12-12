"""Offline LangChain runnable with a single best matching document."""

import json
from pathlib import Path

from langchain_core.documents import Document
from langchain_core.runnables import RunnableLambda

corpus = json.loads((Path(__file__).parents[1] / "custom/corpus.json").read_text(encoding="utf-8"))


def lookup(inputs):
    words = set(inputs["input"].lower().split())
    row = max(corpus, key=lambda d: len(words.intersection(d["keywords"])))
    doc = Document(page_content=row["text"], metadata={"id": row["id"]})
    return {"answer": doc.page_content, "context": [doc], "citations": [row["id"]]}


chain = RunnableLambda(lookup)
