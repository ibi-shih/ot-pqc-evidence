# 0.9.03 round 4: safe report publication

2026-12-09. Runtime remains 0.9.03 (distribution 0.9.3). Runner revision is
v09-r04-safe-output-1. No release/tag/merge. Earlier acceptance stays historical.
This round changes output handling, not parser observations or worker limits.

## Problem and behavior

The previous CLI checked resolved paths then wrote directly to the output. Two
paths can be hard links to one inode. A synthetic-only check on the prior source
archive reproduced input truncation: old CLI exited 0 and changed a 28-byte
synthetic input into a 4,275-byte JSON report through a hard link. The new CLI
exits 2 before parsing and preserves all 28 bytes. No vendor input was involved.

CLI/environment JSON and final ZIP filenames must now be new. Existing files,
hard links, symlinks/reparse points and directories are rejected. There is no
force/overwrite option. Use another filename. stdout output is unchanged.

## Implementation and boundaries

- Windows local-drive paths reject UNC/device namespaces, ADS, reserved device
  names and trailing-space/dot aliases. Ancestors are held through no-reparse
  handles without write/delete sharing. Linux uses O_DIRECTORY/O_NOFOLLOW
  descriptors. Linked ancestors are not silently resolved away.
- Outputs are written to exclusive random siblings, flushed and fsynced. New
  publication uses hard-link creation, preserving a destination that appears
  after precheck. Unsupported publication fails without an in-place fallback.
  Staging cleanup checks the writer's original identity.
- Batch checkpoints use owner tokens for file and parent identity. Only this
  run's regular single-link checkpoints can be replaced by atomic entry rename.
  No fixed .tmp path is opened for truncation. CSV/JSON are individually atomic,
  not a multi-file transaction. Streaming logs are exclusive new but may remain
  partial on process failure; completed checkpoints survive ZIP failure.
- ZIPs include only run_info, summary CSV/JSON, expected logs and accepted reports.
  Extra directory files are ignored. Sources are regular no-follow handle reads,
  single-link checked and checked for observed metadata changes. Each entry is
  limited to 8 MiB. The final ZIP is published only after ZipFile closes fully;
  pre-existing ZIPs are preserved. Failed ZIP publication emits no success path.
- run_info adds output_policy. Source fingerprints include the new safe_output
  module. All seven dependency versions/hashes, existing observation fields,
  archive bounds, CPU/memory/time budgets and unknown semantics are retained.

Linux rejects directory movement observed before publication. A rename after
that check still leaves operations bound to the opened directory object, not a
frozen pathname. Windows blocks ordinary rename while guards are held and
releases handles afterward. Same-user/privileged content mutation, publisher
attestation and immutable runtime/filesystems are not covered. No directory-entry
power-loss durability guarantee is made. Crashes/permission changes may leave
staging files. Windows inherits destination ACLs. Worker-private transport files
and older input readers are separate scope.

## Validation before delivery

Locked Linux CPython 3.12: 115 tests (98 existing plus 17 new), OK. The initial
completed full run took 16.726 seconds. Existing resource/gate/read-only/snapshot/
archive/provenance/tampered-wheel tests remain. The selected-member fixture now
uses distinct filenames for its two inspections, matching new output policy.

New cases cover preservation of existing/hard-linked output, real Windows
junction or Linux symlink ancestors, a destination appearing at publication,
staging collisions, injected fsync/producer failure cleanup, owner identity and
hard-link changes, directory rename/handle release, unsupported publication,
CLI refusal before parse/probe, environment-report preservation, read-time
mutation, Windows stream/device aliases, unlisted ZIP entries, raw-input
hard-link injection into a report and preservation of an existing ZIP.

All six Windows/Linux CPython 3.11/3.12/3.15 venv jobs retain locked installation
and run the full suite in both checkout and complete source archive. Actual CI
results and operator acceptance are recorded after execution in the private
handoff. Linux success alone is not Windows acceptance.

Initial Windows CI caught a path-containment regression: the input root was
resolved while output spelling was kept raw, so aliases of one physical path
could bypass the lexical inside-input check. Comparison now resolves both
spellings, while actual guarded creation retains the original output spelling
so links are not silently followed. The existing inside-input regression remains
and logs whether path spelling changes on resolution. Final CI is recorded in
the private delivery after execution.

## Operator workflow

### Locale-independent test fixture correction

The initial 115-case operator run on a Chinese Windows environment reported one
error and one existing symlink capability skip. The junction fixture captured
`cmd.exe mklink` output in text mode. Non-UTF-8 native diagnostic bytes caused a
reader-thread UnicodeDecodeError, leaving stdout unavailable; concatenating it
then raised TypeError before the actual linked-parent protection was exercised.

The fixture now captures raw stdout/stderr bytes, retains the exact diagnostics
in failure messages and still requires exit status zero. The real directory link
must also resolve to the intended target. A new real-subprocess regression emits
CP950 sequences invalid in UTF-8 and verifies exact bytes for both streams, plus
rejection of a nonzero exit. This makes 116 cases; no test is removed or changed
to skip. Full cross-platform validation and operator rerun are recorded in the
private handoff. The runtime source manifest (28 entries), dependency locks and
0.9.03 version are unchanged; an accepted initial installation needs only this
test-file correction, not a runtime or dependency reinstall. Preserve the old
test/log and use a new log filename for the rerun.

Keep the accepted round 3 environment. Use the fixed round 4 commit/manifest
hash supplied with delivery, create a plain venv, install the same seven locked
wheel dependencies and receipt, then install this local project with no deps,
build isolation or index access. Verify to a fresh environment JSON filename,
run all tests and record any capability skip accurately. A repeated output check
needs another filename; no existing report should be removed just to make it pass.

Because parser/worker/dependency behavior is unchanged, the 54 accepted reports
can be reused for a separate packaging check without reading vendor firmware.
That is a derived ZIP/output test, not a new firmware scan. Real new scans retain
independent reports/provenance. Vendor inputs stay private and are not executed.

Primary references:
- https://docs.python.org/3/library/os.html#os.link
- https://docs.python.org/3/library/os.html#os.open
- https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew
