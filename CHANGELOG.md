# Changelog

## Desktop 1.0.0-preview.5 — 2026-12-10

- Added native, human-reviewed local bulletin transcription and version-2 rules for ordinary security fixes versus PQC support declarations.
- Added open-ended minimum-version comparisons and explicit unknown-hardware findings without invented applicability or upgrade paths.
- Added an offline delivery ZIP with readable report, Excel-compatible CSV, source-linked checks, six evidence stages, related local bulletin copies, and a hash manifest.
- Fixed stale PQC result text after workspace reload; added visible imported-history status and failed-operation receipts with safe file mismatch diagnostics.
- Added role-specific public/private key file filters and synthetic regression/frozen native acceptance cases. Existing preview.4 artifacts and engine baseline remain separate.
- No device upgrade, live network probe, firmware execution, or PQC protocol handshake is added.


## 0.9.03 — 2026-12-08 (development round 2)

- Round 4: prevent overwriting user-selected outputs, publish complete reports
  and ZIPs from exclusive staging files, guard directory ancestors and reject
  linked/changed output objects. Checkpoint updates require this run's owned
  identities; ZIPs use an explicit bounded roster. Add real file/link/race/failure
  regressions while preserving parser, worker and dependency bounds.

- Round 3: pin all seven runtime/transitive/build/installer dependencies and
  approved wheel SHA-256 values. Require hash-checked binary installation with
  an installation receipt; prevent unpinned local-project build downloads.
- Add offline source manifest, archive commit substitution, external source
  digest/commit checks, wheel receipt and installed RECORD verification.
  Record observed evidence in batch run_info.json before scanning. Keep runtime
  0.9.03, all firmware observations/bounds and worker controls unchanged.

- Fix Windows virtual-environment worker startup: invoke the base interpreter
  directly with CPython's venv-path handoff instead of putting a redirector
  inside the single-process Job. Preserve the venv, measured parser PID and all
  resource limits. CI now runs all six OS/Python combinations in actual venvs;
  add a worker PID/prefix/executable/distribution regression.

- User-facing version renamed from development label 0.9.0.dev3 to 0.9.03.
  Python distribution metadata is normalized to 0.9.3; CLI/runtime retain 0.9.03.
  Resource behavior and limits are unchanged by this naming update.

- Gate separate firmware parser processes on confirmed Windows Job Object or
  Linux rlimit setup; pass a read-only handle to the original private capture.
- Default worker wall/CPU budgets 120/60 seconds, 512 MiB OS allocation cap and
  sampled RSS ceiling; actual OS CPU/RSS measurements and parent event records.
- Retain captured hashes on resource/setup/monitor/protocol failure or crash;
  CLI exit 3 and explicit incomplete coverage, never a successful empty result.
- Refuse incomplete worker evidence in CBOM export and firmware comparison.
- Batch helper records WORKER_INCOMPLETE; retain old observation comparison after
  validating and excluding new worker metadata. No parser/archive bounds relaxed.
- Add real OS resource-fault and IPC/gate regressions; CI adds Python 3.15 on both
  Windows and Ubuntu. Operator dev3/54-firmware validation remains pending.

## v0.9.0.dev2 — 2026-12-08 (development round 1)

- Rebased development on verified v0.8 commit 6fbf4e9; older v0.9 RC branch is not merged.
- Private bounded input capture binds firmware SHA-256/SHA-512 to parsed bytes,
  including large ZIP detection, directory preflight and member inspection.
- Reject observable copy-time changes, leaf symlinks/reparse points, nonregular
  sources, premature EOF, failed/short snapshot writes and snapshot read errors.
- Keep v0.8 limits, CMS handling, partial member-limit reports and unknown claims.
- Add adversarial snapshot regression tests and Windows/Linux CI matrix.
- Worker isolation and 54 real-firmware revalidation are pending; no release/tag.

## v0.8.0-rc.1 — 2026-12-08

- Bounded streaming firmware hashes and archive inspection.
- Candidate ML-KEM, ML-DSA, SLH-DSA public-key structures; standalone LMS/HSS, XMSS and XMSSMT parameter recognizers.
- Bounded embedded DER candidate search and provisional CNSA parameter screening.
- Partial evidence on archive member limits; bounded classic ZIP directory preflight and CMS compatibility.
- TLS local test fixture stabilization; production TLS probe unchanged.
- Research candidate only; see RELEASE_VALIDATION.md.
