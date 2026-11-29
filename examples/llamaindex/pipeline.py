from llama_index.core import SimpleDirectoryReader, VectorStoreIndex
from llama_index.core.node_parser import SentenceSplitter


def build(directory):
    documents = SimpleDirectoryReader(directory).load_data()
    splitter = SentenceSplitter(chunk_size=1024, chunk_overlap=32)
    index = VectorStoreIndex.from_documents(documents, transformations=[splitter])
    return index.as_retriever(similarity_top_k=4)
