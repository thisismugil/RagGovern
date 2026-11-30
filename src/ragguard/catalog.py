"""Recognition vocabulary. Exact normalized symbols avoid substring-only attribution."""

import re
from types import MappingProxyType

from .models import Kind

TECH = MappingProxyType(
    {
        "langchain": "LangChain",
        "langgraph": "LangGraph",
        "llama-index": "LlamaIndex",
        "haystack": "Haystack",
        "farm-haystack": "Haystack",
        "openai": "OpenAI-compatible",
        "google-genai": "Gemini",
        "google-generativeai": "Gemini",
        "gemini": "Gemini",
        "anthropic": "Anthropic",
        "huggingface": "Hugging Face",
        "transformers": "Hugging Face",
        "sentence-transformers": "Hugging Face",
        "ollama": "Ollama",
        "faiss": "FAISS",
        "chromadb": "Chroma",
        "chroma": "Chroma",
        "pinecone": "Pinecone",
        "qdrant": "Qdrant",
        "weaviate": "Weaviate",
        "pgvector": "pgvector",
        "google-gen-ai": "Gemini",
    }
)


FRAMEWORKS = frozenset({"LangChain", "LangGraph", "LlamaIndex", "Haystack"})
VECTOR_DATABASES = frozenset({"Chroma", "FAISS", "Pinecone", "Qdrant", "Weaviate", "pgvector"})
MODEL_PROVIDERS = frozenset({"Hugging Face", "Gemini", "OpenAI-compatible", "Anthropic", "Ollama"})


def technologies(symbol: str) -> list[str]:
    normalized = re.sub("[-_.]+", "-", symbol.casefold())
    matches = {
        name
        for prefix, name in TECH.items()
        if normalized == prefix or normalized.startswith(prefix + "-")
    }
    if normalized.startswith(("langchain-", "llama-index-")):
        for prefix, name in TECH.items():
            if "-" + prefix + "-" in "-" + normalized + "-":
                matches.add(name)
    return sorted(matches)


GROUPS: MappingProxyType[Kind, str] = MappingProxyType(
    {
        "loader": "TextLoader PyPDFLoader DirectoryLoader SimpleDirectoryReader load_documents load_data",
        "preprocessing": "DocumentCleaner clean_documents preprocess normalize_text",
        "chunking": "RecursiveCharacterTextSplitter CharacterTextSplitter SentenceSplitter TokenTextSplitter DocumentSplitter chunk_text split_documents",
        "embedding": "OpenAIEmbeddings HuggingFaceEmbeddings OpenAIEmbedding HuggingFaceEmbedding SentenceTransformer OllamaEmbeddings embed_documents embed_text",
        "vector_store": "FAISS Chroma PersistentClient Pinecone PineconeVectorStore QdrantClient QdrantVectorStore WeaviateVectorStore PGVector VectorStoreIndex InMemoryDocumentStore",
        "retriever": "as_retriever VectorIndexRetriever retrieve similarity_search query_points search_documents retrieve_documents InMemoryBM25Retriever get_relevant_documents get_top_n hybrid_search",
        "metadata_filter": "MetadataFilter MetadataFilters FieldCondition Filter filter_metadata",
        "reranker": "CrossEncoderReranker SentenceTransformerRerank TransformersSimilarityRanker rerank",
        "prompt": "PromptTemplate ChatPromptTemplate PromptBuilder build_prompt",
        "context": "assemble_context build_context format_docs",
        "generation": "ChatOpenAI AzureChatOpenAI OpenAI AsyncOpenAI Anthropic AsyncAnthropic ChatAnthropic ChatGoogleGenerativeAI GenerativeModel HuggingFacePipeline ChatOllama Ollama OpenAIGenerator generate_answer",
        "output_parser": "StrOutputParser JsonOutputParser PydanticOutputParser parse_output",
        "citation": "CitationQueryEngine format_citations cite_sources add_citations",
        "cache": "InMemoryCache SQLiteCache RedisCache set_llm_cache",
        "monitoring": "TracingCallbackHandler CallbackManager LangChainTracer trace_request",
    }
)
SYMBOLS: MappingProxyType[str, Kind] = MappingProxyType(
    {word.lower(): kind for kind, words in GROUPS.items() for word in words.split()}
)
PROPERTIES = MappingProxyType(
    {
        "chunk_size": "chunk_size",
        "chunk_overlap": "chunk_overlap",
        "chunk_length": "chunk_size",
        "top_k": "top_k",
        "k": "top_k",
        "n_results": "top_k",
        "similarity_top_k": "top_k",
        "score_threshold": "similarity_threshold",
        "similarity_threshold": "similarity_threshold",
        "model": "model",
        "model_name": "model",
        "model_id": "model",
        "embedding_model": "embedding_model",
        "temperature": "temperature",
        "max_tokens": "max_output_tokens",
        "num_predict": "max_output_tokens",
        "max_output_tokens": "max_output_tokens",
        "max_completion_tokens": "max_output_tokens",
        "request_timeout": "timeout",
        "timeout": "timeout",
        "timeout_s": "timeout",
        "max_retries": "max_retries",
        "retries": "max_retries",
        "context_window": "context_size",
        "context_size": "context_size",
        "max_context_tokens": "context_size",
    }
)
CONFIG_KINDS: MappingProxyType[str, Kind] = MappingProxyType(
    {
        **{str(kind): kind for kind in GROUPS},
        "llm": "generation",
        "generation_model": "generation",
        "embedding_model": "embedding",
        "embeddings": "embedding",
        "retrieval": "retriever",
        "chunker": "chunking",
        "vectorstore": "vector_store",
    }
)
