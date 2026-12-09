# 0.9.03 round 3: locked dependencies and execution provenance

2026-12-08. Runtime stays `0.9.03`; distribution metadata stays `0.9.3`.
Runner revision is `v09-r03-provenance-1`. No merge, tag or release.

## Exported-source test fixture correction (2026-12-09)

The operator's source ZIP run reported 98 tests in 40.132 seconds, one failure
and one symlink-privilege skip. The failing complete-provenance test assumed a
copied revision file always retained the checkout placeholder and asserted
origin=unavailable. A GitHub source ZIP correctly substitutes the commit, so the
production result git_archive_export_subst was valid. This was reproduced from
the actual fixed ZIP before editing the test.

The test now explicitly exercises both unavailable placeholder and substituted
commit cases, including exact commit and unauthenticated-state assertions, while
retaining every dependency/wheel/installed-file assertion. CI runs the complete
98-test suite twice per matrix job: once in the checkout and once from a full
exported source archive with its substituted commit and original locked install
receipt. The prior CI only checked archive revision substitution, not all tests
inside the archive, which missed this fixture assumption.

Only tests, the CI helper/workflow and this validation note change. Runtime
sources, all seven dependency locks, the 27-file source manifest and its external
digest remain unchanged. Operators can update only tests/test_provenance.py in
their existing accepted source/venv, then rerun tests. Existing source provenance
must continue to report the original source commit; the test-patch commit is a
separate reference. The user's log is private and is not committed.

## Scope

Round 2's private Windows validation is retained separately; its raw vendor
inputs/reports are not committed. Round 3 does not modify firmware parser
observations, worker budgets or seven-partial-report semantics. It changes the
dependency baseline and batch provenance. Acceptance of earlier dependencies
does not prove this newly locked environment's operator acceptance.

The checked-in lock was reviewed using exact-version PyPI JSON on 2026-12-08.
`DEPENDENCY_LOCK.json` retains release metadata URLs, approved wheel filenames
and SHA-256 values. `requirements.lock` pins all seven packages and only wheel
hashes (no source archives); the wheel lists include multiple platforms. Tested
installation scope is CPython 3.11/3.12/3.15 on Windows/Linux x86-64. Other
combinations are unvalidated and unsupported wheels must fail, not trigger a
source build or hash bypass.

| Package | Version | Role |
| --- | --- | --- |
| cryptography | 51.0.1 | Runtime certificate/cryptographic parsing |
| cffi | 2.1.1 | Transitive native interface |
| pycparser | 3.12 | Transitive parser dependency |
| setuptools | 84.2.1 | Local build backend |
| wheel | 0.48.0 | Build support |
| packaging | 26.4 | Build support dependency |
| pip | 26.3 | Installer |

Source controls and executable package files are SHA-256 fingerprinted in
`SOURCE_MANIFEST.json`. Its own externally communicated SHA-256 anchors the
manifest against accidental mixed versions or local regeneration. An unanchored
manifest is explicitly `external_anchor=not_supplied`, not authenticated.
`SOURCE_REVISION.txt` contains a Git `export-subst` placeholder in checkouts and
the exact commit in Git archives, avoiding a commit self-reference. Local Git
metadata and source-path dirty status are recorded when available. Unknown is
retained when no revision exists; a folder name is never treated as evidence.
An optional exact expected commit is checked, including clean source state in
Git checkouts. Archive revisions remain observed metadata, not a signature.

`verify_environment.py` verifies all seven installed versions, approved wheel
filenames/hashes in `dependency_install_report.json`, and SHA-256 entries in the
installed dependency RECORD files. Unhashed entries are counted separately.
Missing/partial receipts, wheel drift, version drift and installed-file drift
fail closed. A successful batch records this complete evidence in
`run_info.json.execution_provenance`. Existing observation fields are unchanged.

## Locked installation (one operator step at a time)

Use a new source folder and a new plain venv (no system-site-packages) so the
accepted round 2 folder remains available. Download the fixed commit ZIP linked
in the private delivery. The assistant supplies the final manifest hash/commit
out of band after committing. Do not generate a new manifest on the operator PC.

Windows CMD, from the new program root:

```bat
py -m venv .venv
.venv\Scripts\python.exe -m pip --isolated install --require-hashes --only-binary=:all: --force-reinstall --index-url https://pypi.org/simple --report dependency_install_report.json -r requirements.lock
.venv\Scripts\python.exe -m pip --isolated install --no-deps --no-build-isolation --no-index -e .
.venv\Scripts\python.exe -m pip check
.venv\Scripts\python.exe verify_environment.py --expected-source-sha256 EXTERNALLY_SUPPLIED_MANIFEST_SHA256 --expected-source-commit EXACT_DOWNLOADED_COMMIT --output environment_provenance.json
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The project install is intentionally separate: pip hash mode cannot hash an
editable source directory. Trusted downloaded source is checked against the
external manifest anchor; `--no-deps --no-build-isolation --no-index` prevents
unlocked dependency/build downloads for that stage. Pip itself is the bootstrap
trust boundary before its locked upgrade. Python/OS are not pinned by this lock.
`--force-reinstall` ensures all seven artifact hashes appear in the pip receipt,
even if ensurepip provided one of the same versions. Preserve the receipt.

For Linux replace `.venv\Scripts\python.exe` with `.venv/bin/python`.
CI creates a clean venv and executes this same pipeline in all six jobs.

Batch dry-run accepts the prior private baseline and all earlier flags, plus:

```text
--expected-source-sha256 EXTERNALLY_SUPPLIED_MANIFEST_SHA256
--expected-source-commit EXACT_DOWNLOADED_COMMIT
```

Expected preflight: BASELINE_OK, INVENTORY_OK, VERSION_OK, SOURCE_OK,
DEPENDENCIES_OK and DRY_RUN_OK. A dry-run reads source/dependencies/control
metadata, not firmware contents, and creates no report directory. Source or
dependency failures stop before scan/output creation. Normal batch output ZIP
still contains report/CSV/JSON/log files only, with provenance nested in run_info.

## Actually executed before delivery

Fresh Linux CPython 3.12 venv: seven official wheel dependencies installed using
required SHA-256 checks and a saved pip receipt. Local project installed offline
without dependency/build resolution; `pip check` passed. Full suite: **98 tests,
14.691 seconds, OK**. New cases cover source alteration/removal/addition (including
a native module shadow), rewritten manifest versus an external anchor, unknown
and substituted commits, expected-commit mismatch, missing/unapproved wheel
receipts, installed version drift, actual RECORD file tampering and protected
output refusal. A real offline pip invocation rejects a tampered wheel because
its hash differs from the locked artifact. Batch regressions assert provenance
is retained and bad source/dependency checks cannot start a scan/create outputs.
Existing resource, read-only handle, archive-bound and venv tests remain.

The workflow additionally verifies `git archive` substitutes the exact workflow
commit in SOURCE_REVISION.txt. Completed Windows/Linux matrix evidence is
recorded in the private delivery after actual execution; the local Linux result
does not establish Windows success. Operator installation/tests and any new
54-file result acceptance are pending until returned and checked.

## Limits and maintenance

Hashes, manifests, receipts and RECORD are evidence, not signed publisher
attestations. Their trusted reference and interpreter can be compromised; local
metadata and code are mutable. Hashing source before a batch does not freeze
executed code or protect all Python import/cache/runtime state. The exact native
OpenSSL/OS/Python build is not authenticated. Version pinning is not a security
audit or a promise that packages are vulnerability free. Keep readiness unknown.

Only maintainers deliberately update approved versions/hashes, rerun clean
installation and the full matrix, then run `python tools/update_source_manifest.py`
after source/control edits. Commit that manifest and communicate its new digest
with the fixed commit. Never bypass a failing hash check or silently replace
operator baselines. Preserve prior accepted reports as historical evidence.

Primary references:
- https://pip.pypa.io/en/stable/topics/secure-installs/
- https://pip.pypa.io/en/stable/cli/pip_install/
- https://docs.python.org/3/library/importlib.metadata.html
- https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives
