# v0.9 round 2: OS-limited parser workers (2026-12-08)

Version `0.9.03`; development build, no release/tag/merge.

Version naming was confirmed by the operator after worker implementation. The
CLI/runtime display 0.9.03; Python distribution metadata normalizes it to 0.9.3.
The two values are checked explicitly. The earlier development label was
0.9.0.dev3; historical resource test timings below refer to that implementation.
No tag/release is implied by the confirmed version name.

## Windows venv startup correction (2026-12-08)

The operator's Windows/Python 3.15 venv run reported 85 tests, 36 failure
assertions, and one symlink-privilege skip. Worker fixtures exited 101 instead
of reaching parsing (the intentional crash fixture should exit 77). Earlier
green CI used the global interpreter and did not cover the operator's venv.
The private log is not included in this repository.

Windows CPython venv python.exe is a redirector that starts the base interpreter.
Assigning that redirector to the one-active-process Job prevents interpreter
startup and measures the wrong process. The supervisor now starts
sys._base_executable directly, passing __PYVENV_LAUNCHER__=sys.executable as
CPython's redirector does. The parser retains its venv site packages while its
own PID is attached to the Job. The active-process cap stays one; allocation,
CPU, RSS, read-only input and parser-gate restrictions are unchanged.

Primary implementation references:
- https://github.com/python/cpython/blob/main/PC/venvlauncher.c
- https://github.com/python/cpython/blob/main/Modules/getpath.py

The added regression checks the worker's actual PID, sys.executable, sys.prefix,
sys.base_prefix and installed distribution version against its supervising
parent. CI creates a venv and runs the complete suite through that venv's
interpreter on Windows and Ubuntu, Python 3.11/3.12/3.15.
Local Linux/Python 3.12 venv: 86 tests, OK in 13.878 seconds. Windows venv CI and
the operator's rerun are recorded separately after execution; historical global
interpreter CI does not establish this fix's Windows acceptance. A symlink
WinError 1314 skip remains a capability limitation, not a passing symlink test.

Base: `2297a9bedb9fa9db2b027f84a9de3bba099b51ec`, retaining round 1 snapshot and
historical observation/limit behavior. Round 1 operator acceptance was 61 tests
in 4.064 s, OK, followed by 54 dev2 reports privately audited with 54 SCAN_OK,
0 review/errors/timeouts, and baseline-matched SHA-256/SHA-512/snapshot fields.
The 47 non-triggered / 7 partial-member-limit states remain evidence limits.
That does not establish acceptance of this new dev3 build on operator firmware.

## Implementation and boundaries

The CLI captures/hashes the operator input once in the trusted parent, without
loading the inspection prefix there. It verifies supplied expected hashes before
starting a worker. The capture remains open; a separately reduced read-only OS
file handle is transferred as worker stdin. The original pathname is never
reopened for worker parsing. Worker startup imports only trusted setup code;
native/heavy parser imports and byte inspection wait for the parent's gate.

1. Child confirms Linux rlimits, or confirms readiness for parent-managed Windows
   limits. The parent attaches/verifies the Windows Job Object before the gate.
2. Parent checks the ready record and permits parsing only with the expected OS
   backend. Setup failures never fall back to unlimited in-process parsing.
3. Parent polls OS CPU/RSS counters and enforces wall/CPU/RSS budgets, retaining
   parent-side event ordering. The worker waits briefly after publishing output
   for final OS peak sampling; child-reported Python allocations are not used.
4. Child/control JSON is size bounded (64 KiB control, 2,000,000-byte response),
   read without pickle. Malformed/oversized/incorrect-hash observations fail closed.
5. Cleanup terminates the Windows job or ordinary Linux process group, closes
   handles and removes temporary files. Core input hashes survive parser failure.

| Budget | Windows | Linux |
| --- | --- | --- |
| Default wall 120 s | Parent watchdog including trusted startup/gate | Same |
| Default CPU 60 s | Job per-process user time; parent also samples user+kernel CPU | RLIMIT_CPU plus sampled user+kernel CPU |
| Default memory 512 MiB | Job per-process committed-memory allocation cap | RLIMIT_AS virtual address-space cap |
| RSS ceiling 512 MiB | Sampled WorkingSetSize/PeakWorkingSetSize | Sampled VmRSS/VmHWM |
| Descendant handling | One active job process; child creation blocked in tests | Ordinary same-group children killed in tests |

Polling interval is 20 ms; the sampled RSS ceiling is not an instantaneous hard
kernel RSS cap. OS allocation limits and RSS are different quantities. Samples
of OS peak counters can be incomplete on abrupt termination and are labelled
`peak_rss_bytes_observed`. Per-process, not whole-host, metrics are recorded.
The 64 MiB parser buffer threshold is unrelated to the 512 MiB worker budget.
Trusted parent capture/hash time and memory are outside worker budgets.

Flags: `--worker-wall-seconds`, `--worker-cpu-seconds`, `--worker-memory-mib`.
Accepted ranges: wall 0.1..600 s, CPU 1..300 s, memory 64..1024 MiB. All original
1 GiB input / 64 MiB prefix / 256 MiB member / 512 MiB expansion / 100:1 ratio /
128 entries / 1 MiB central-directory bounds remain unchanged. No firmware code
or active probe is executed. Members are not extracted to disk.

This scope is process/resource isolation, not a Windows AppContainer/restricted
token or Linux seccomp/filesystem/network sandbox. Same-user or privileged writers,
Linux descendants escaping sessions/groups, other commands' input/output races,
and parent CPU/memory exhaustion are not covered by these worker budgets. No
universal containment/secure-erasure/absence-of-vulnerabilities claim is made.
Only Windows/Linux backends are supported; unsupported setup yields partial
hash evidence rather than silently parsing without limits. The low-level
`scan_firmware_file` API remains trusted/in-process; CLI uses supervision.

## Evidence and failure semantics

Success adds `worker_execution`: completed status, backend, applied-limit flag,
policy limits/kinds, parent-measured OS counters, PID/exit code and event sequence.
The original inspection fields are retained. Dynamic worker metadata is excluded
from historical comparison only after validating completion and applied limits.

Failure states: `wall_timeout`, `cpu_limit`, `memory_limit`, `crashed`,
`setup_failed`, `protocol_error`, `monitor_failed`. These retain the completed
capture hashes/size and source consistency, with `file_format=uninspected`,
`inspection_mode=hash_only_worker_incomplete`, archive status
`not_inspected_worker_failure`, zero inspected regions and explicit unobserved
empty finding lists. CLI writes the partial report and exits **3**. Ordinary
invalid-input/expected-hash errors still exit **2** without a successful report.
The report's overall PQC readiness stays unknown.

`pack` can retain that partial evidence. CBOM export and firmware comparison
refuse to treat it as completed inspection. Batch helper v09-r02-revalidate-1
requires package dev3 and records `WORKER_INCOMPLETE` separately from SCAN_OK,
review, scanner errors and outer timeout. Existing private baselines still work;
new worker metadata is validated, then excluded from old observation comparison.

## Actually executed

Linux CPython 3.12.16: initial worker suite 12 tests, OK in 4.521 s. After adding
monitor-failure and incomplete-batch coverage, full suite 85 tests, OK in 13.842 s.
These extend 71 prior tests with 13 worker cases and 1 batch partial-result case.
The direct snapshot read-error fixture now tests the in-process wrapper directly,
because supervised CLI transfer uses a new OS file descriptor rather than that
Python read wrapper. No prior bounds/expected-hash tests were relaxed.

Tests use actual gated subprocesses and OS counters: busy-loop CPU termination;
allocation rejection; wall timeout; exit-77 crash; OS read-only descriptor and
Windows WriteFile denial; source replacement after capture; setup/monitor failure
before gate; bounded malformed/oversized/forged replies; partial CLI exit/report;
CBOM rejection; batch incomplete status; Windows child-creation prevention and
ordinary Linux same-group descendant cleanup. No original vendor firmware is used.
The batch incomplete-result case invokes the real CLI with a deliberately sleeping
synthetic worker, rather than assuming normal parsing cannot finish within an
arbitrary tiny timeout on faster machines.

The production code commit `4ba0a00c9f3277b5a92e159ba94d68f941c094b2` passed
[Actions run 48030286041](https://github.com/ibi-shih/ot-pqc-evidence/actions/runs/48030286041).
Each job's completed log was read, including real CPU/memory/read-only tests:

| Hosted environment | Observed result |
| --- | --- |
| Ubuntu / Python 3.11 | 85 tests, OK, 12.522 s |
| Ubuntu / Python 3.12 | 85 tests, OK, 12.500 s |
| Ubuntu / Python 3.15 | 85 tests, OK, 13.135 s |
| Windows / Python 3.11 | 85 tests, OK, 19.718 s |
| Windows / Python 3.12 | 85 tests, OK, 16.186 s |
| Windows / Python 3.15 | 85 tests, OK, 18.941 s |

No skips were reported. Later documentation/probe-output changes require their
own CI status check; this table identifies the exact run, not a future commit.

A separate actual 68,157,685-byte stored ZIP exceeded the production 64 MiB
threshold and passed through the worker at default budgets. Full file hash and
marker member matched; its large member retained hash-only status. Linux OS
observations: peak RSS 97,898,496 bytes, CPU 0.25 s, worker wall 0.3064 s. This
single synthetic sample is not a universal performance/RSS guarantee.

## Primary API references

- [Job Object extended limits](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information)
- [Job basic CPU/process flags](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information)
- [AssignProcessToJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject)
- [OS process memory counters](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters)
- [GetProcessMemoryInfo](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo)

## Next acceptance

Download the fixed full source ZIP into a new directory, retain the dev2
installation/results and original firmware. Verify source hashes, install dev3
in a new virtual environment, check runtime 0.9.03 / distribution 0.9.3, run 85 tests,
then dry-run and rerun the 54-file private baseline with the bundled updated
helper. Keep the fifth `WORKER_INCOMPLETE` count and OS metrics. Do not describe
the previous 54 dev2 reports as validation of this worker build.

Operator dev3 Windows/real-firmware acceptance remains pending. Dependency/source
integrity, broader privilege confinement, output hardlink/race handling and ZIP
layout/short-read review remain subsequent work. Historical v0.8 tag/release is
still pending; this change creates neither a v0.9 release nor a merge.
