"""Live emulation: run a technique's Atomic Red Team test on the victim container.

Phase 3. This is the only stage that touches the attacker side. It shells out to
`docker exec` and invokes Invoke-AtomicTest inside the victim, then returns the
wall-clock window the test ran in so the detect stage can scope its Splunk search to
exactly that run. It does not capture telemetry itself: the lab's sensors
(Zeek, Suricata, Sysmon-for-Linux) stream into Splunk on their own during the window.

Running it for real needs the lab up and the victim provisioned with Invoke-Atomic and
the atomics; the orchestration and windowing here are exercised by unit tests with the
subprocess faked.
"""

from __future__ import annotations

import subprocess  # nosec B404
import time
from dataclasses import dataclass

from purpleloop.models import Technique


class EmulationError(RuntimeError):
    """The attack could not be launched, or the atomic exited non-zero."""


@dataclass(frozen=True, slots=True)
class RunWindow:
    start: float
    end: float


def _atomic_invocation(atomic: str) -> list[str]:
    """Turn an atomic id like 'T1087.001-1' into an Invoke-AtomicTest call."""
    technique, _, number = atomic.rpartition("-")
    if not technique or not number.isdigit():
        raise EmulationError(f"atomic id {atomic!r} must look like 'T1234.001-2'")
    return [
        "pwsh",
        "-NoProfile",
        "-Command",
        f"Invoke-AtomicTest {technique} -TestNumbers {number}",
    ]


def emulate(technique: Technique, container: str = "pl-victim", timeout: int = 120) -> RunWindow:
    if technique.atomic is None:
        raise EmulationError(f"{technique.attack}: no atomic id to emulate (live mode needs one)")
    argv = ["docker", "exec", container, *_atomic_invocation(technique.atomic)]

    start = time.time()
    try:
        proc = subprocess.run(  # noqa: S603 - argv list, no shell, ids validated above  # nosec B603
            argv, capture_output=True, text=True, timeout=timeout, check=False
        )
    except FileNotFoundError as exc:
        raise EmulationError("docker not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise EmulationError(f"emulation of {technique.atomic} exceeded {timeout}s") from exc
    if proc.returncode != 0:
        raise EmulationError(
            f"atomic {technique.atomic} exited {proc.returncode}: {proc.stderr.strip()[-300:]}"
        )
    return RunWindow(start=start, end=time.time())
