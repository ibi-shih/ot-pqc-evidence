# v0.9 private firmware revalidation helper (2026-12-08)

Historical record for helper v09-r01-revalidate-1 / package 0.9.0.dev2. Current
helper v09-r02-revalidate-1 requires 0.9.0.dev3 and records WORKER_INCOMPLETE;
see [round 2 worker validation](V09_ROUND2_VALIDATION.md) for current semantics.

This helper runs the verified `0.9.0.dev2` firmware CLI against a private historical
baseline. It does not change the firmware parser or package version. The operator
reported `Ran 61 tests in 4.064s` / `OK`, followed by an inventory of 54 eligible
firmware files. Those reports do not constitute the 54-file revalidation itself.

## Baseline and comparison

The private baseline contains 54 normalized relative paths, asset labels and full
historical observations from the handoff's final v0.8 report ZIP. Its source ZIP
hash and CSV/JSON firmware hashes were checked. Historical archive coverage is
47 `limit_not_triggered` and 7 `partial_member_limit`. The manifest is supplied to
the operator privately; neither it nor vendor firmware is committed here.

The helper requires the manifest's independently supplied SHA-256 and the exact
54-path inventory before scanning. Equal counts with different names are rejected.
Linked inputs/directories and output inside the firmware directory are rejected.
`--dry-run` checks baseline, paths, inventory and installed/runtime version without
reading firmware payload bytes or creating the report directory.

For each file, the same virtual-environment interpreter runs `python -m ot_pqc
firmware` with the **historical** expected SHA-256. It does not compute a new
operator baseline from current bytes. The report must retain unknown readiness,
the original asset labels, historical SHA-256/SHA-512/size, expected-hash match,
and the new private snapshot consistency fields. The internal asset ID remains
the historical operator label; only output filenames change to `V09-NNN`.

All top-level observation fields are compared with the old observation except
the newly added `input_consistency`. Timestamped report wrappers are not compared.
Any remaining observation differences, including changed archive coverage, become
`REVIEW_REQUIRED`; they are not silently accepted as identical. Different crypto
library versions may legitimately require such review. Differences are reported
as changed field names without declaring device improvements or regressions.

| Row state | Meaning |
| --- | --- |
| `SCAN_OK` | Hashes, snapshot evidence, unknown readiness and historical observation fields match; skipped content is still uninspected |
| `REVIEW_REQUIRED` | Hashes and snapshot checks pass, but observation fields differ |
| `SCAN_ERROR` | CLI, hash, report or consistency checks fail |
| `TIMEOUT` | Direct scanner process exceeds the configured time; report not accepted |

Each run creates a unique new output folder. It checkpoints `summary.csv` and
`summary.json` after each file; `complete` stays false until the loop finishes.
JSON/log files already written remain available if interrupted. On completion,
the helper creates a private result ZIP containing generated JSON/CSV/log files
only, without original firmware. Existing v0.8/v0.9 runs are not overwritten.

The default per-file timeout is 600 seconds. `subprocess.run` terminates and waits
for the direct CLI process on timeout. This is a sequential revalidation helper,
not the future isolated worker or a process-tree/CPU/RSS security boundary. Other
resource budgets, killed-parent recovery, native parser isolation, and protection
from privileged/same-user processes remain out of scope. No active device probe
or firmware execution is requested by this helper.

## Actual synthetic validation

Linux / CPython 3.12.16: helper suite 10 tests, OK in 1.881 s; full suite including
the existing 61 cases: 71 tests, OK in 3.103 s. Tests cover actual CLI subprocesses,
unchanged source bytes, partial member-limit reports, archive contents, dry-run
without scanning, baseline hash mismatch, same-count inventory substitutions,
changed firmware hashes, observation review, unsafe relative paths/IDs, output
placement, an actual direct child timeout, and forged report claims.

These are synthetic fixtures. No original vendor firmware is available to this
environment. The operator's real 54-file rerun and results remain pending.
Hosted Windows/Linux job results must be checked for the helper commit before
claiming cross-platform helper validation. See the coordinating round report for
fixed helper commit, file digest, private manifest digest and completed CI results.

## Operator sequence

1. Download the private `v08_baseline_private.json` into the v0.9 source directory.
2. Download `run_v09_batch.py` from the fixed helper commit and verify its supplied
   SHA-256. Keep the already validated v0.9 core installation.
3. Run the helper with the existing `.venv` interpreter, explicit `--firmware-root`,
   `--baseline`, `--baseline-sha256`, `--output-root`, and `--dry-run`.
4. Only after `BASELINE_OK: 54`, `INVENTORY_OK: 54`, `VERSION_OK: 0.9.0.dev2` and
   `DRY_RUN_OK`, repeat without `--dry-run` for the real scan.
5. Preserve all four final status counts and `RESULT_ZIP`. Share the generated
   result ZIP privately for review; keep firmware on the operator's computer.

No tag, release or merge is created by this helper change. Core v0.9 input bounds,
PQC uncertainty and pending security-worker work remain unchanged.
