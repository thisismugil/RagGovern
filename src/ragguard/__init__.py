"""Public entry point for RagGovern."""

from importlib.metadata import version

from .core import RAGGuard

__version__ = version("RagGovern")
__all__ = ["RAGGuard", "__version__"]
