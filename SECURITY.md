# Security and responsible testing

This is an experimental observation tool. A single TLS or SSH connection can affect some industrial devices. Use active probing only on an authorized lab target after an operational safety review. The CLI requires `--active-lab` and a separate file of exact allowed IP addresses. It refuses hostnames and globally reachable targets; it connects to the checked literal IP without DNS resolution. The allowlist is an accidental-target safeguard, not authorization or proof that the address is a lab device. Keep the local allowlist and real device evidence out of the public repository.

No telemetry is sent. `probe` makes exactly one requested endpoint connection. The TLS probe intentionally does not validate certificate trust because it observes the presented certificate; it does not claim to secure that connection. JSON results may expose internal identifiers, IP addresses, banners or subjects; review before sharing. Local certificate inputs are read with a size bound. The offline `pack` and `export-cbom` commands do not connect to a device.

The CI workflow uses GitHub-hosted runners, has read-only repository contents permission, does not persist checkout credentials, and pins its Actions to upstream commit SHAs. These measures limit the consequences of untrusted PRs but do not make them trustworthy. Inspect code and dependency changes before merging or running them on a local machine. Dependabot opens update PRs for review; it does not automatically merge them.

Report vulnerabilities in this project through a private GitHub security advisory when available. Report vendor device vulnerabilities to that vendor's own PSIRT or coordinated disclosure channel rather than posting exploitable details here.
