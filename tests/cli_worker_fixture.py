"""Run the real CLI with a deterministic sleeping parser worker for batch tests."""

import sys

import ot_pqc.cli as cli
from ot_pqc.isolated_firmware import scan_firmware_isolated
from ot_pqc.worker_limits import WorkerLimits


def sleeping_worker(path, **options):
    options.update(limits=WorkerLimits(0.5, 3, 128),
                   _worker_module="tests.worker_fixture",
                   _extra_request={"fixture_behavior": "sleep"})
    return scan_firmware_isolated(path, **options)


if __name__ == "__main__":
    cli.scan_firmware_isolated = sleeping_worker
    raise SystemExit(cli.main(sys.argv[1:]))
