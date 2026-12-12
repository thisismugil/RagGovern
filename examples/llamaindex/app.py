"""Offline query engine returning LlamaIndex source nodes."""

import json
from pathlib import Path

from llama_index.core.base.response.schema import Response
from llama_index.core.schema import NodeWithScore, TextNode


class Handbook:
    def query(self, query):
        corpus = json.loads(
            (Path(__file__).parents[1] / "custom/corpus.json").read_text(encoding="utf-8")
        )
        words = set(query.lower().split())
        row = max(corpus, key=lambda d: len(words.intersection(d["keywords"])))
        node = TextNode(id_=row["id"], text=row["text"])
        return Response(response=row["text"], source_nodes=[NodeWithScore(node=node)])


engine = Handbook()
