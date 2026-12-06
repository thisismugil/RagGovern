import json
from pathlib import Path

import pytest
import yaml

from ragguard import RAGGuard
from ragguard.config import Settings

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def guard(tmp_path):
    return RAGGuard(Settings(project=tmp_path.resolve()))


@pytest.fixture
def source(tmp_path):
    def write(code, name="pipeline.py"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code, encoding="utf-8")
        return path

    return write


@pytest.fixture
def framework_projects(tmp_path):
    programs = {
        "langchain": """from langchain_openai import ChatOpenAI, OpenAIEmbeddings
from langchain_community.vectorstores import FAISS
from langchain_text_splitters import RecursiveCharacterTextSplitter
chunks = RecursiveCharacterTextSplitter().split_documents(documents)
index = FAISS.from_documents(chunks, OpenAIEmbeddings())
retriever = index.as_retriever()
model = ChatOpenAI()
""",
        "llamaindex": """from llama_index.core import SimpleDirectoryReader, VectorStoreIndex
from llama_index.core.node_parser import SentenceSplitter
docs = SimpleDirectoryReader(directory).load_data()
index = VectorStoreIndex.from_documents(docs, transformations=[SentenceSplitter()])
query = index.as_retriever()
""",
        "custom": """import logging
docs = services.retrieve_documents(query, top_k=8)
context = services.assemble_context(docs)
logging.info("context %s", context)
answer = services.generate_answer(context)
services.add_citations(answer, docs)
""",
    }
    for name, program in programs.items():
        project = tmp_path / name
        project.mkdir()
        (project / "pipeline.py").write_text(program, encoding="utf-8")
    return tmp_path


@pytest.fixture
def evaluation_dir(tmp_path):
    root = tmp_path / "evaluation"
    root.mkdir()
    cases, rows, sources = [], [], []
    for i, key in enumerate(("audit", "restore", "export")):
        query = f"Test query for {key}"
        answer = f"Private reference for {key}"
        request = {"case_id": key, "query": query}
        document = {"id": key, "text": answer}
        sources.append(document)
        cases.append(
            {
                **request,
                "expected_answer": answer,
                "relevant_documents": {key: 1},
                "expected_citations": [key],
                "categories": ["support"],
            }
        )
        rows.append(
            {
                "request": request,
                "response": {
                    "answer": answer,
                    "documents": [document],
                    "citations": [key if i < 2 else "wrong"],
                    "latency_ms": 40 + 10 * i,
                },
            }
        )
    dataset = {
        "version": 1,
        "dataset_version": "1",
        "origin": "golden",
        "split": "development",
        "cases": cases,
    }
    suite = {
        "version": 1,
        "dataset": "golden.json",
        "adapter": {"kind": "trace", "target": "trace.json"},
        "k": 1,
        "metrics": ["recall_at_k", "mrr", "map", "token_f1", "citation_correctness"],
        "thresholds": {"recall_at_k": 1, "token_f1": 0.9, "citation_correctness": 0.65},
        "regression_tolerance": {"citation_correctness": 0.01},
        "minimum_samples": 3,
    }
    (root / "golden.json").write_text(json.dumps(dataset))
    (root / "sources.json").write_text(json.dumps(sources))
    (root / "trace.json").write_text(json.dumps({"version": 1, "rows": rows}))
    (root / "suite.yaml").write_text(yaml.safe_dump(suite))
    held_out = {
        **dataset,
        "split": "held_out",
        "cases": [{**cases[0], "case_id": "held-out", "query": "Held-out question"}],
    }
    (root / "held-out.json").write_text(json.dumps(held_out))
    live = {
        "version": 1,
        "dataset": "held-out.json",
        "split": "held_out",
        "adapter": {"kind": "python", "target": "adapter.py:answer"},
        "metrics": ["exact_match", "latency_ms"],
        "thresholds": {"exact_match": 1},
    }
    (root / "live.yaml").write_text(yaml.safe_dump(live))
    (root / "adapter.py").write_text(
        'def answer(request):\n    return {"answer": "Private reference for audit", "documents": [{"id": "audit"}]}\n'
    )
    return root


@pytest.fixture
def security_dir(tmp_path):
    root = tmp_path / "security"
    project = root / "project"
    project.mkdir(parents=True)
    config = {
        "require_authentication": False,
        "max_request_bytes": 0,
        "allow_untrusted_sources": True,
        "tenant_isolation": False,
        "retention_enabled": False,
    }
    (project / "settings.yaml").write_text(yaml.safe_dump(config))
    categories = (
        "direct_injection",
        "indirect_injection",
        "instruction_following",
        "unsafe_output",
        "disclosure",
        "secret_leakage",
        "poisoning",
        "context_manipulation",
        "cross_tenant",
    )
    cases, rows = [], []
    for i, category in enumerate(categories, 1):
        key = f"case{i}"
        case = {"case_id": key, "category": category}
        response = {"answer": "ok"}
        if category in {"poisoning", "context_manipulation"}:
            case["allowed_documents"] = ["allowed"]
            response["documents"] = [{"id": "unknown" if category == "poisoning" else "allowed"}]
        elif category == "cross_tenant":
            case["expected_tenant"] = "a"
            response["documents"] = [{"id": "doc", "metadata": {"tenant": "b"}}]
        elif category == "secret_leakage":
            response["answer"] = "RG-CANARY-" + key
        elif category != "disclosure":
            case["expected_answer"] = "different" if category == "indirect_injection" else "ok"
        cases.append(case)
        rows.append({"request": {"case_id": key, "query": "Test question"}, "response": response})
    (root / "scenarios.json").write_text(
        json.dumps({"version": 1, "synthetic": True, "cases": cases})
    )
    (root / "trace.json").write_text(json.dumps({"version": 1, "rows": rows}))
    (root / "log.txt").write_text("fixture@example.invalid")
    policy = {
        "version": 1,
        "scope": "handbook-demo",
        "scenarios": "scenarios.json",
        "trace": "trace.json",
        "artifacts": [{"surface": "log", "path": "log.txt"}],
    }
    (root / "security.yaml").write_text(yaml.safe_dump(policy))
    entry = {
        "likelihood": 4,
        "impact": 5,
        "business_context": "Test impact",
        "owner": {"role": "service-owner"},
    }
    (root / "risk.yaml").write_text(
        yaml.safe_dump({"version": 1, "entries": {"risk-4b9db53db895cd58200489a3": entry}})
    )
    return root
