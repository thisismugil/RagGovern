"""Static fixture. No installation of framework packages is needed to scan it."""
from langchain_openai import ChatOpenAI, OpenAIEmbeddings
from langchain_community.vectorstores import FAISS
from langchain_text_splitters import RecursiveCharacterTextSplitter


def configure(documents):
    splitter = RecursiveCharacterTextSplitter(chunk_size=800, chunk_overlap=80)
    chunks = splitter.split_documents(documents)
    embedding = OpenAIEmbeddings(model="text-embedding-3-small")
    index = FAISS.from_documents(chunks, embedding)
    retriever = index.as_retriever(search_kwargs={"k": 6})
    model = ChatOpenAI(model="gpt-4o-mini", temperature=0, timeout=20, max_retries=2)
    return retriever, model
