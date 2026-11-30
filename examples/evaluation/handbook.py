"""Small extractive RAG app over a fictional service handbook. No model or network needed."""
import json
import re
from pathlib import Path
from time import perf_counter

from ragguard.evaluation import Document, Request, Response

PASSAGES = json.loads(Path(__file__).with_name("sources.json").read_text(encoding="utf-8"))
STOPWORDS = {"a","an","the","is","are","for","in","can","i","how","long","which","be"}


def terms(text: str) -> set[str]:
    return set(re.findall(r"\w+", text.casefold())) - STOPWORDS


def answer(request: Request) -> Response:
    started = perf_counter()
    query = terms(request.query)
    ranked = sorted(
        ((len(query & terms(d["text"])), d) for d in PASSAGES),
        key=lambda item: (-item[0], item[1]["id"]),
    )
    score, doc = ranked[0]
    documents = [Document(**doc, score=score)] if score else []
    retrieved = perf_counter()
    answer_text = doc["text"] if documents else "The handbook does not cover that."
    return Response(answer=answer_text, documents=documents, citations=[doc["id"]] if documents else [],
                    model="handbook-extractive-v1", retrieval_ms=(retrieved-started)*1000,
                    generation_ms=(perf_counter()-retrieved)*1000)
