# Security and responsible testing

Round 4 publication is new-file-only for CLI/environment JSON and result ZIPs.
It uses an exclusive random sibling, complete write/flush/fsync, then hard-link
publication that cannot replace an existing destination. Unsupported filesystems
fail without a direct-write fallback. Windows local-drive directory ancestors
are held through no-reparse handles without write/delete sharing; Linux walks
ancestors using no-follow directory descriptors. Directory movement observed
before publication is rejected. Linux operations remain bound to the opened
directory even if renamed after that check; this is not an immutable pathname.
UNC/device/ADS/reserved Windows aliases and linked ancestors are unsupported.

Batch JSON/CSV updates may replace only regular single-link identities created
by that in-memory owner. Each file is atomic; the CSV/JSON pair is not a multi-file
transaction. ZIP packaging excludes unlisted files and uses bounded regular
no-follow handle reads with link and metadata checks. ZIP publication follows
successful archive completion. Streaming logs intentionally may remain partial;
completed checkpoints remain on packaging failure, which emits no success ZIP.

This does not authenticate JSON, freeze executing code/directories or prevent
arbitrary same-user/privileged writers. Directory-entry power-loss durability is
not promised. Cleanup targets only the writer's own staging identity; crashes or
permission changes can leave staging files. Windows files inherit directory ACLs.
Worker-private control files and older input-path APIs remain separate scope.

Round 3's supported installation uses seven exact dependency versions, approved
wheel hashes, `--require-hashes --only-binary=:all:` and an install receipt.
Local editable installation disables dependency resolution, build isolation and
index access after the locked build tools are installed. This prevents that
installation path from silently fetching unpinned build/runtime dependencies;
ordinary historical pip commands do not provide this guarantee.

Batch preflight records source-file SHA-256, archive/local-Git commit observations,
external anchors when supplied, actual dependency versions, approved downloaded
wheel hashes and verification against installed RECORD metadata. A mismatch stops
before firmware scan/output creation. Use independently communicated source
manifest/commit anchors: regenerating a manifest after local changes does not
authenticate those changes. Maintainer regeneration is not an operator repair.

This is provenance evidence, not publisher authentication or an immutable runtime.
The source revision file, Git metadata, pip receipt and RECORD are locally mutable;
unhashed RECORD entries/bytecode caches and Python/OS/native-library provenance
are not authenticated. Source checks are before the batch, not a frozen snapshot
of all executing code. Same-user/privileged modification, compromised publishers,
indexes or dependencies and post-install coordinated metadata/code replacement
remain outside this check. Hash pinning does not establish absence of vulnerabilities.
Only recorded source controls/package executables are fingerprinted; docs and
tests are not part of the runtime source manifest. No signed release is implied.

In 0.9.03 the firmware CLI parses a parent-captured private snapshot in a
separate process after resource setup and a parent gate. Windows uses a Job Object
with committed-memory/user-CPU limits, one active process and kill-on-close;
Linux uses per-process address-space/CPU rlimits and ordinary process-group cleanup.
The supervisor measures OS RSS and total CPU, with a sampled RSS/CPU ceiling and
wall timeout. Committed/virtual memory caps are not hard RSS caps; the OS metric
source and limit kind are recorded. Capture/hash work in the parent is outside
the worker budgets. Child output/control files are bounded; no pickled data is
accepted from a parser worker.

This is not an AppContainer, restricted token, seccomp, network deny rule or
filesystem privilege sandbox. It does not protect against arbitrary same-user or
privileged processes; Linux group escape is not prevented. Snapshot temp files
are deleted/closed, not securely erased. The low-level in-process inspector and
other file commands do not gain worker limits. Incomplete worker reports retain
hash provenance and unknown readiness and must not be treated as complete absence
of findings. CLI exit 3 signals this partial evidence; CBOM/comparison reject it.
See V09_ROUND2_VALIDATION.md for tested behavior and remaining work.

This is an experimental observation tool. A single TLS or SSH connection can affect some industrial devices. Use active probing only on an authorized lab target after an operational safety review. The CLI requires `--active-lab` and a separate file of exact allowed IP addresses. It refuses hostnames and globally reachable targets; it connects to the checked literal IP without DNS resolution. The allowlist is an accidental-target safeguard, not authorization or proof that the address is a lab device. Keep the local allowlist and real device evidence out of the public repository.

No telemetry is sent. `probe` makes exactly one requested endpoint connection. The TLS probe intentionally does not validate certificate trust because it observes the presented certificate; it does not claim to secure that connection. JSON results may expose internal identifiers, IP addresses, banners or subjects; review before sharing. Local certificate inputs are read with a size bound. The offline `pack` and `export-cbom` commands do not connect to a device.

`firmware` reads a local file without running its code or making network connections. ZIP members (including one explicitly selected nested ZIP) are read in memory with combined size and expansion bounds; no files are extracted. It recognizes only limited candidate strings, embedded PEM certificates, certificates carried in parseable DER CMS SignedData, and unverified package metadata. Parsing a CMS certificate is **not** verification of a signer, signature, coverage of embedded ZIP bytes, trust, vendor identity, malware absence, or installation on a device. Large, encrypted and opaque members are not inspected. Treat third-party firmware as untrusted input and inspect it in an isolated environment. Check the vendor's download terms; do not publish proprietary firmware, internal reports, or sensitive certificate subjects in this repository. A matching operator-provided hash is not independently authenticated as the vendor's hash.

`compare-firmware` reads two bounded local observation reports and never fetches or executes firmware. It compares reported observations only; it cannot authenticate reports, signatures, device identities, or claims that a finding has been added or removed. Coverage warnings identify skipped and truncated inspection, but zero warnings still do not imply complete coverage. Comparison output can expose filenames, product IDs and certificate subjects; review it before sharing.

The CI workflow uses GitHub-hosted runners, has read-only repository contents permission, does not persist checkout credentials, and pins its Actions to upstream commit SHAs. These measures limit the consequences of untrusted PRs but do not make them trustworthy. Inspect code and dependency changes before merging or running them on a local machine. Dependabot opens update PRs for review; it does not automatically merge them.

Report vulnerabilities in this project through a private GitHub security advisory when available. Report vendor device vulnerabilities to that vendor's own PSIRT or coordinated disclosure channel rather than posting exploitable details here.
