"""Deliberately incomplete declaration. Scan only."""

from langchain_openai import ChatOpenAI
from langchain_text_splitters import RecursiveCharacterTextSplitter

splitter = RecursiveCharacterTextSplitter(chunk_size=50, chunk_overlap=80)
generator = ChatOpenAI(model="handbook-v1")
