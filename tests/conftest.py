from pathlib import Path

import pytest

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
