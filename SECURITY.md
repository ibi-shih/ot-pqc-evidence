# Security and responsible testing

This is an experimental observation tool. A single TLS or SSH connection can affect some industrial devices. Use active probing only on an authorized lab target after an operational safety review. The `--active-lab` flag records a scope decision; it is not an access control mechanism.

No telemetry is sent. `probe` makes exactly one requested endpoint connection. The TLS probe intentionally does not validate certificate trust because it observes the presented certificate; it does not claim to secure that connection. JSON results may expose internal identifiers, banners or subjects; review before sharing.

Report vulnerabilities in this project through a private GitHub security advisory when available. Report vendor device vulnerabilities to that vendor's own PSIRT or coordinated disclosure channel rather than posting exploitable details here.
