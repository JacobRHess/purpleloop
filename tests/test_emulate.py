"""Emulation primitive: docker-exec invocation building and error mapping, faked."""

from __future__ import annotations

from pathlib import Path

import pytest

from purpleloop import emulate as emulate_mod
from purpleloop.emulate import EmulationError, RunWindow, emulate
from purpleloop.models import Detection, Domain, Expect, Technique


def _tech(atomic: str | None) -> Technique:
    return Technique(
        attack="T1087.001",
        atomic=atomic,
        domain=Domain.HOST,
        detection=Detection(name="d", search=Path("x"), expect=Expect.FIRES),
        fixture=Path("y"),
    )


class FakeProc:
    def __init__(self, returncode: int = 0, stderr: str = "") -> None:
        self.returncode = returncode
        self.stderr = stderr
        self.stdout = ""


def test_emulate_builds_docker_exec_and_returns_window(monkeypatch):
    captured: dict[str, list[str]] = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        return FakeProc(returncode=0)

    monkeypatch.setattr(emulate_mod.subprocess, "run", fake_run)
    window = emulate(_tech("T1087.001-1"), container="pl-victim")
    assert isinstance(window, RunWindow)
    assert window.end >= window.start
    assert captured["argv"][:3] == ["docker", "exec", "pl-victim"]
    assert "Invoke-AtomicTest T1087.001 -TestNumbers 1" in captured["argv"]


def test_emulate_without_atomic_raises():
    with pytest.raises(EmulationError, match="no atomic"):
        emulate(_tech(None))


def test_emulate_bad_atomic_id_raises():
    with pytest.raises(EmulationError, match="must look like"):
        emulate(_tech("nonsense"))


def test_emulate_nonzero_exit_raises(monkeypatch):
    monkeypatch.setattr(
        emulate_mod.subprocess, "run", lambda *a, **k: FakeProc(returncode=1, stderr="boom")
    )
    with pytest.raises(EmulationError, match="exited 1"):
        emulate(_tech("T1087.001-1"))


def test_emulate_docker_missing_raises(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError

    monkeypatch.setattr(emulate_mod.subprocess, "run", boom)
    with pytest.raises(EmulationError, match="docker not found"):
        emulate(_tech("T1087.001-1"))
