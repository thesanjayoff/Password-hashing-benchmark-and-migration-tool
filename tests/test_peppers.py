from __future__ import annotations

import json
from pathlib import Path

import pytest

from kadavuchol.peppers import (
    EnvPepperStore,
    FilePepperStore,
    MemoryPepperStore,
    PepperError,
    create_file_store,
    load_pepper_store,
    rotate_file_store,
)


def test_memory_store_and_missing_pepper() -> None:
    store = MemoryPepperStore({"p1": b"1" * 32}, "p1")
    assert store.get("p1") == b"1" * 32
    assert store.get("nope") is None
    assert "p1" in store.describe()
    assert store.get_current_key() == b"1" * 32
    with pytest.raises(PepperError):
        MemoryPepperStore({"p1": b"x"}, "p2").get_current_key()


def test_env_store_reads_prefixed_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KADAVUCHOL_PEPPER_CURRENT", "p2")
    monkeypatch.setenv("KADAVUCHOL_PEPPER_P1", "hex:" + "11" * 32)
    monkeypatch.setenv("KADAVUCHOL_PEPPER_P2", "hex:" + "22" * 32)
    store = EnvPepperStore()
    assert store.current_id == "p2"
    assert store.get("p1") == bytes.fromhex("11" * 32)
    assert store.get_current_key() == bytes.fromhex("22" * 32)


def test_file_store_roundtrip_and_rotation(tmp_path: Path) -> None:
    path = create_file_store(tmp_path / "peppers.json", "p1")
    assert path.exists()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["current_id"] == "p1"
    assert "p1" in data["peppers"]

    rotate_file_store(path, "p2")
    rotated = FilePepperStore(path)
    assert rotated.current_id == "p2"
    assert rotated.get("p1") is not None
    assert rotated.get("p2") is not None


def test_file_store_refuses_missing_and_overwrite(tmp_path: Path) -> None:
    with pytest.raises(PepperError):
        FilePepperStore(tmp_path / "missing.json")
    path = create_file_store(tmp_path / "peppers.json")
    with pytest.raises(PepperError):
        create_file_store(path)
    with pytest.raises(PepperError):
        rotate_file_store(path, "bad id!")


def test_load_pepper_store_specs(tmp_path: Path) -> None:
    assert load_pepper_store(None) is None
    path = create_file_store(tmp_path / "peppers.json")
    store = load_pepper_store(f"file:{path}")
    assert store is not None and store.current_id == "p1"
    with pytest.raises(PepperError):
        load_pepper_store("carrier-pigeon:peppers")
