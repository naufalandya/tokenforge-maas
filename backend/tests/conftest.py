"""Pytest fixtures for isolated, zero-warning TokenForge tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tokenforge.interfaces.http.app import create_app


@pytest.fixture()
def client(tmp_path: Path) -> Iterator[TestClient]:
    """Fresh FastAPI TestClient backed by in-memory SQLite and temp WORM ledger."""
    application = create_app(
        db_path=":memory:",
        worm_path=str(tmp_path / "worm_audit.jsonl"),
        key_dir=str(tmp_path / "keys"),
        default_data_plane_backend="mock",
    )
    with TestClient(application) as tc:
        yield tc
