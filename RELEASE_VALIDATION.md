# Research release candidate validation

This file records the historical v0.8 candidate. The current development version
is 0.9.0.dev3; current results are in [V09_ROUND2_VALIDATION.md](V09_ROUND2_VALIDATION.md),
with round 1 history in [V09_ROUND1_VALIDATION.md](V09_ROUND1_VALIDATION.md).
The v0.8 tag/release remains pending; these notes do not establish publication.

## Operator-reported Windows results (2026-12-08)
- TLS fixture: 30/30 PASS.
- Full regression rounds 15–17: 46 tests each, all OK (138 executions).
- Firmware batch: 54 SCAN_OK, 0 ERROR. This is report generation, not complete inspection.
- BUG-005: 7 tests OK in 0.305 s; 30 preflight calls in 0.012 s; Python traced peak 564630 bytes (criterion 4 MiB).
- Earlier TLS 10053 and CMS regression failures were observed before fixes. No claim of universal TLS reliability.
- These results precede version metadata and documentation edits; exact RC commit requires smoke/regression rerun. Raw logs and vendor firmware are not published. Prior report comparison and hash claims are not independently reverified in this release operation.

## Known limitations
No whole-device PQC readiness, key validity, signature authenticity, malware absence, or regulatory compliance claim. CNSA screening is provisional. Embedded search is bounded and does not cover all archive members. ZIP64 and ambiguous layouts may be deferred. Python traced allocation is not process RSS. No process-level resource isolation, independent security audit, or complete mitigation of path reopening/TOCTOU. Research use only, offline authorized inputs; active probes only in explicitly authorized lab environments.

## v0.9 handoff
Prioritize immutable input snapshots or stable file handles, isolated worker resource budgets and timeouts, fail-closed archive handling, dependency integrity and provenance, and adversarial regression tests. Preserve evidence uncertainty and existing bounds. Do not merge the older v0.9 branch without review.
