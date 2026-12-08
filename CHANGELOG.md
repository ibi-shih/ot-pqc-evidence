# Changelog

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
