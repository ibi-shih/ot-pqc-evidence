"""Synthetic trusted child behaviors; never selected by the production CLI."""

import argparse
import json
import os
import sys
import time
from pathlib import Path

from ot_pqc.firmware_worker import RESULT_LIMIT, finish, prepare


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", type=Path, required=True)
    directory = parser.parse_args().directory
    request = prepare(directory)
    behavior = request["fixture_behavior"]
    if behavior == "sleep":
        time.sleep(30)
    elif behavior == "cpu":
        while True:
            sum(range(10000))
    elif behavior == "memory":
        try:
            value = bytearray(256 * 1024 * 1024)
            finish(directory, "protocol_error", detail=f"unexpected allocation: {len(value)}")
        except MemoryError:
            finish(directory, "memory_limit", detail="Synthetic allocation blocked by OS budget")
            return 3
    elif behavior == "crash":
        os._exit(77)
    elif behavior == "runtime_context":
        from importlib.metadata import version
        context = {"pid": os.getpid(), "executable": sys.executable,
                   "prefix": sys.prefix, "base_prefix": sys.base_prefix,
                   "distribution_version": version("ot-pqc-evidence")}
        Path(request["context_path"]).write_text(json.dumps(context), encoding="utf-8")
        finish(directory, "protocol_error", detail="Synthetic runtime context captured")
        return 3
    elif behavior in ("bad_json", "oversized"):
        data = b"{broken" if behavior == "bad_json" else b"x" * (RESULT_LIMIT + 1)
        (directory / "result.json").write_bytes(data)
        deadline = time.monotonic() + 5
        while not (directory / "release").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
    elif behavior == "empty_observation":
        finish(directory, "completed", {"kind": "firmware_file_inspection"})
    elif behavior == "descendant":
        import subprocess
        heartbeat = Path(request["heartbeat"])
        try:
            child = subprocess.Popen([sys.executable, "-c",
                "import pathlib,time; p=pathlib.Path(" + repr(str(heartbeat)) + "); "
                "exec('while True:\\n p.write_text(str(time.time()))\\n time.sleep(0.05)')"])
        except OSError:
            finish(directory, "protocol_error", detail="Child creation blocked by Job Object")
            return 3
        (directory / "descendant.pid").write_text(str(child.pid))
        time.sleep(30)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
