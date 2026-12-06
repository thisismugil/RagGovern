from ragguard import RAGGuard


def test_ast_aliases_flow_scopes(source, guard):
    source("""from langchain_openai import ChatOpenAI as Chat
from langchain_text_splitters import CharacterTextSplitter
n = 128
s = CharacterTextSplitter(chunk_size=n, chunk_overlap=4)
def build(n):
    return CharacterTextSplitter(chunk_size=n)
model = Chat(model="gpt-4o", temperature=0.5, max_tokens=512, timeout=10, max_retries=1)
docs = retrieve(top_k=2)
copy = docs
out = assemble_context(copy)
""")
    graph = guard.inspect().architecture
    a, b, model, docs, context = graph.components
    assert a.properties == {"chunk_size": 128, "chunk_overlap": 4} and a.detection == "confirmed"
    assert "chunk_size" not in b.properties and b.scope.endswith(".build")
    assert model.properties == {
        "model": "gpt-4o",
        "temperature": 0.5,
        "max_output_tokens": 512,
        "timeout": 10,
        "max_retries": 1,
    }
    assert [(e.source, e.target) for e in graph.relationships] == [(docs.id, context.id)]
    assert docs.id in graph.mermaid()


def test_conditional_assignment_is_unresolved(source, guard):
    source("n = 1\nif external:\n    n = 999\nretrieve(top_k=n)")
    c = guard.inspect().architecture.components[0]
    assert "top_k" in c.configured and "top_k" not in c.properties


def test_all_technologies(source, guard):
    source("""import langgraph, llama_index, haystack, openai, google.genai, anthropic, transformers
import ollama, faiss, chromadb, pinecone, qdrant_client, weaviate, pgvector, langchain
""")
    assert {t.name for t in guard.inspect().inventory.technologies} == {
        "LangGraph",
        "LlamaIndex",
        "Haystack",
        "OpenAI-compatible",
        "Gemini",
        "Anthropic",
        "Hugging Face",
        "Ollama",
        "FAISS",
        "Chroma",
        "Pinecone",
        "Qdrant",
        "Weaviate",
        "pgvector",
        "LangChain",
    }


def test_framework_project_discovery(framework_projects):
    guard = RAGGuard()
    for project, tech, roles in [
        (
            "langchain",
            "LangChain",
            {"retriever", "generation", "embedding", "vector_store", "chunking"},
        ),
        ("llamaindex", "LlamaIndex", {"loader", "chunking", "vector_store", "retriever"}),
        ("custom", "Custom Python RAG", {"context", "retriever", "generation", "citation"}),
    ]:
        run = guard.scan(framework_projects / project)
        assert not run.inventory.diagnostics
        assert tech in {t.name for t in run.inventory.technologies}
        assert roles <= {c.kind for c in run.architecture.components}
        ids = {c.id for c in run.architecture.components}
        assert all(e.source in ids and e.target in ids for e in run.architecture.relationships)
        assert run.architecture.relationships
        assert run == guard.scan(framework_projects / project)


def test_remaining_roles(source, guard):
    source(
        "clean_documents()\nMetadataFilter()\nrerank()\nbuild_prompt()\nJsonOutputParser()\nRedisCache()\nLangChainTracer()"
    )
    assert {c.kind for c in guard.inspect().architecture.components} == {
        "preprocessing",
        "metadata_filter",
        "reranker",
        "prompt",
        "output_parser",
        "cache",
        "monitoring",
    }
