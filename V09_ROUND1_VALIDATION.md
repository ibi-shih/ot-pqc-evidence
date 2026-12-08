# v0.9 round 1: input byte consistency (2026-12-08)

Historical round 1 record. Current development is 0.9.0.dev3; see
[round 2 worker validation](V09_ROUND2_VALIDATION.md). The operator later returned
54 dev2 reports, privately audited as baseline-matched 54/54 with 47/7 member-limit
coverage states. Their raw/private evidence is not published here.

Version: `0.9.0.dev2`. Development build, not a tag or release.

## Fixed references and branch review

- Starting point: `develop/v0.8.0`, commit `6fbf4e9107818d14d22c268c8baac7427d192918`.
- Older branch reviewed: `develop/v0.9.0-rc.1`, commit `57af86a5eba090c9a6322e33fb32bfa136ba9c90`.
- New work targets `develop/v0.9.0`. Neither `main` nor either existing development
  branch is overwritten or merged.
- Baseline: 35 blobs; older v0.9: 25 blobs. Twelve baseline files are missing
  from the old branch, six common files differ, and old v0.9 adds `batch.py` and
  `ui.py`. The old firmware scanner lacks BUG-004 partial reports, BUG-005 ZIP
  preflight and current PQC structure/material fields. Its firmware tests also
  retain old `member_over_8_MiB` expectations. No old UI/batch code is imported.
- Baseline local source bytes were checked against Git blob SHA-1 and byte counts,
  35/35. The exact baseline passed 46 unittest cases before modification.

## Implemented behavior

`capture_input` opens the firmware source once read-only. A private temporary file
receives a bounded sequential capture while SHA-256/SHA-512 are computed. The
first 64 MiB remains the bounded in-memory inspection prefix. All later firmware
parsing uses those captured bytes, including ZIP detection, directory preflight
and large-member hashing. The parser gets read/seek/tell methods and no write API.

`lstat`/`fstat` checks reject observable identity, mode, length, mtime and ctime
changes around the copy. Before/after ctime is compared within each API; Windows
ctime is excluded only from cross-API comparisons because its meanings can differ.
Leaf symlinks, Windows reparse points and nonregular
files are rejected. Positive short reads accumulate; premature EOF, source read
errors, incomplete writes, disk errors and snapshot reader errors fail closed.
Snapshot reader errors become `ProbeError`, so ZIP sniffing cannot silently turn
an I/O failure into a successful hash-only result. Handles close on every exit.

The report adds `input_consistency` with mode `private_temporary_snapshot`,
`hash_and_inspection_same_capture: true`, `source_metadata_checks: passed`, and
`source_authenticity: unknown`. Those are tool observations, not signatures or
tamper-proof attestations. Source filename, URL, and version remain operator
labels; pathname contents can change after capture.

The input cap (1 GiB), buffer threshold (64 MiB), member cap (256 MiB), expansion
cap (512 MiB), compression ratio (100:1), total entry cap (128), and central
directory cap (1 MiB) are unchanged. CMS handling, partial member-limit reporting,
and PQC unknown/unverified meanings are retained. No member extraction or source
write is introduced. The entire input is copied to private temporary storage,
requiring up to 1 GiB of additional temporary disk space.

## Actually executed in this round

Host: Linux, CPython 3.12.16, cryptography 50.0.0.

| Check | Observed result |
| --- | --- |
| Fixed v0.8 baseline unittest suite | 46 passed, 1.202 s |
| v0.9 full unittest suite after Windows fix | 61 passed, 1.013 s |
| New snapshot test methods included above | 15 passed (with adversarial subcases) |
| Existing standalone BUG-005 suite | 7 passed, 0.200 s |
| BUG-005 repeated preflight | 30 calls, 0.028 s; Python traced peak 564,942 bytes |
| Actual large ZIP smoke check | 68,157,668-byte synthetic stored ZIP, beyond the real 64 MiB threshold; passed |
| Editable install and version check | Distribution and runtime both `0.9.0.dev2` |

The large ZIP source was replaced after capture, before ZIP detection. Its report
still matched the original full SHA-256, original marker member, and original
large-member inventory/hash-only status. No vendor firmware was used in this test.

The 15 test methods cover post-capture replacement/truncation/deletion/overwrite,
symlink handling and an open-time symlink race where available, replacement between
metadata lookup and open, copy-time truncation/growth/overwrite, restored mtime,
nonregular inputs, positive short reads, premature EOF, source read errors, failed
snapshot writes/reads, expected-hash rejection and cleanup, small/large raw files,
successful CLI reports retaining unknown readiness, repeated rewriting of unchanged
files, and a simulated Windows path/descriptor ctime discrepancy. Most large-branch unit
cases reduce the buffer threshold to keep fixtures small; the separate 65 MiB
smoke check used the production threshold.

Only local synthetic TLS/SSH fixtures are contacted by the inherited suite. No
real equipment is contacted. Traced Python allocation is not process RSS.

The handoff evidence ZIP hashes match 4/4. Existing firmware summary rows match
their JSON-reported SHA-256 values 54/54; statuses remain 47 `limit_not_triggered`
and 7 `partial_member_limit`. This is an audit of existing reports. It is not a
v0.9 firmware rerun, a fresh hash of original firmware, or a recomputation of the
historical 31-report pairing analysis. Private evidence archives are not committed.

## Windows acceptance

The fixed code commit `2fb3658c18d282de637957c44ecbdbe49464e9e4` passed
[Actions run 48013098094](https://github.com/ibi-shih/ot-pqc-evidence/actions/runs/48013098094).
The completed job logs were inspected, rather than inferring success from the
workflow definition.

| Hosted CI environment | Result from job log |
| --- | --- |
| Ubuntu / Python 3.11 | 61 tests, OK, 1.543 s |
| Ubuntu / Python 3.12 | 61 tests, OK, 1.583 s |
| Windows / Python 3.11 | 61 tests, OK, 1.792 s |
| Windows / Python 3.12 | 61 tests, OK, 1.836 s |

No skips were reported; the explicit symlink/open-race test was `ok` in each log.
Hosted Windows CI does not replace operator Windows execution or real firmware
revalidation; those remain pending.
Symlink-specific tests may skip if Windows denies symlink creation; a skip must
not be described as a successful Windows symlink attack test.

Initial Windows 3.12 CI failed because path-based ctime and descriptor-based ctime
were directly compared. A diagnostic run confirmed all compared fields agreed
except ctime after rewriting a file. This agrees with the
[CPython issue and maintainer explanation](https://github.com/python/cpython/issues/157671).
The fix keeps full ctime checks within the path pair and descriptor pair, while
using compatible fields for path/descriptor identity checks. No archive limit or
change-detection test is removed. Temporary diagnostic workflow code was removed.
The observable-write fixture forces a distinct mtime to avoid two rapid Windows
writes sharing a timestamp; separate restored-mtime coverage verifies byte
consistency when metadata does not expose a change.

From a separately downloaded source directory in Windows CMD:

```bat
py -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\python.exe -c "import ot_pqc,importlib.metadata as m; print(ot_pqc.__version__,m.version('ot-pqc-evidence')); assert ot_pqc.__version__==m.version('ot-pqc-evidence')=='0.9.0.dev2'"
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Keep the existing v0.8 installation and private firmware directory for comparison.
Supply the fixed source commit and hash the downloaded source ZIP as described in
the round handoff; no Git installation is required.

## Remaining work and limits

- Input byte consistency does not prove a source file was an atomic vendor
  version. Metadata can be restored or be insufficient on some filesystems;
  the captured stream may reflect concurrent writes. Even then the report hash
  describes that exact captured stream. Use a trusted expected hash to reject
  unexpected bytes. This is not vendor authenticity or signature verification.
- The private snapshot is not an OS-enforced immutable file or an isolated
  worker. No protection against a privileged process or same-user memory access
  is claimed. Temporary files are closed/deleted, not securely erased.
- Parent directory links are not a filesystem sandbox boundary. Rejection applies
  to the leaf input and observable open-time identity changes.
- Scope is firmware input capture. Other file inputs, CLI output hardlink/alias
  handling and output path races need separate review; no blanket TOCTOU claim.
- Next round: isolated workers, Windows process memory/CPU/time limits, timeout
  termination, partial evidence, and fail-closed tests of worker faults. Preserve
  all existing archive and uncertainty boundaries.
- Later: ZIP short-read/layout consistency review, dependency locking/provenance,
  application integrity and real safety-event records; 54 legal firmware reruns
  on the operator's machine. CNSA rules remain provisional. UI remains v1.0 scope.
- `v0.8.0-rc.1` tag/release is still pending; no v0.9 release is created here.
