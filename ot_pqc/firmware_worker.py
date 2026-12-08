"""Trusted worker startup; input parsing happens only after the parent gate."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from .worker_limits import WorkerLimits, apply_child_limits


RESULT_LIMIT = 2_000_000  # Preserve the existing evidence-pack report size boundary.
CONTROL_LIMIT = 65536


def atomic_payload(path, value, *, limit=RESULT_LIMIT):
    data = json.dumps(value, ensure_ascii=False).encode("utf-8")
    if len(data) > limit:
        raise ValueError("Worker response exceeds bounded transport size")
    temporary = path.with_suffix(".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def read_control(path):
    with path.open("rb") as stream:
        data = stream.read(CONTROL_LIMIT + 1)
    if len(data) > CONTROL_LIMIT:
        raise ValueError("Worker control file too large")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("Worker control must be a JSON object")
    return value


def finish(directory, status, observation=None, detail=""):
    atomic_payload(directory / "result.json", {
        "status": status, "observation": observation, "detail": str(detail)[:512]})
    # Remain alive until the supervisor samples OS peak counters. Never trust
    # a child-reported tracemalloc/rusage value as the supervisor's RSS metric.
    deadline = time.monotonic() + 5
    while not (directory / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.01)


def prepare(directory):
    request = read_control(directory / "request.json")
    limits = WorkerLimits(**request["limits"]).validate()
    backend = apply_child_limits(limits)
    atomic_payload(directory / "ready.json", {"ready": True, "backend": backend}, limit=CONTROL_LIMIT)
    deadline = time.monotonic() + min(10, limits.wall_seconds)
    while not (directory / "gate").exists():
        if time.monotonic() >= deadline:
            raise OSError("Supervisor did not release the parser gate")
        time.sleep(0.01)
    return request


def inspect_request(request):
    # Heavy/native parser imports occur only after OS limits and gate release.
    from .firmware import BUFFER_LIMIT, _scan_snapshot
    from .input_snapshot import InputSnapshot, _SnapshotReader
    if sys.platform == "win32":
        import msvcrt
        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
    stream = sys.stdin.buffer
    stream.seek(0)
    size = request["size"]
    if os.fstat(stream.fileno()).st_size != size:
        raise OSError("Transferred snapshot size differs from capture")
    head = stream.read(min(size, BUFFER_LIMIT))
    if len(head) != min(size, BUFFER_LIMIT):
        raise OSError("Private worker snapshot prefix was truncated")
    snapshot = InputSnapshot(_SnapshotReader(stream), head, size, request["sha256"], request["sha512"])
    return _scan_snapshot(snapshot, Path(request["name"]), **request["options"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    directory = parser.parse_args(argv).directory
    parsing = False
    try:
        request = prepare(directory)
        parsing = True
        observation = inspect_request(request)
        finish(directory, "completed", observation)
        return 0
    except MemoryError:
        finish(directory, "memory_limit", detail="Worker allocation failed under configured OS limits")
        return 3
    except Exception as exc:
        if parsing:
            from .scanner import ProbeError
            status = "parser_error" if isinstance(exc, ProbeError) else "protocol_error"
        else:
            status = "setup_failed"
        try:
            finish(directory, status, detail=str(exc))
        except Exception:
            pass  # Missing/invalid output is rejected by the supervisor.
        return 2 if status == "parser_error" else 3


if __name__ == "__main__":
    raise SystemExit(main())
