# OT PQC Evidence — 量盾 0.9.03

Development round 2: gated parser workers with OS budgets. Not a release or security certification.

Round 4 adds safe report output on Windows/Linux: user-selected CLI and environment
report filenames must be new. JSON/CSV/ZIP content is completed and synced in a
random sibling before publication; existing files are not overwritten. Linked
directory ancestors are rejected. Batch checkpoints can update only identities
created by that run, and ZIP packaging reads an explicit bounded report/log
roster by handle. Choose another filename when an output exists; there is no
overwrite switch. Unsupported publication primitives fail closed. See
[round 4 validation](V09_ROUND4_VALIDATION.md) for scope and platform limits.

Round 3 adds locked dependency installation and offline source/dependency
provenance. Use the current [locked installation instructions](V09_ROUND3_VALIDATION.md)
for Windows/Linux CPython 3.11, 3.12 or 3.15. Install the seven pinned wheel
dependencies with `--require-hashes --only-binary=:all:` and save the installation
receipt; install this local project with `--no-deps --no-build-isolation --no-index`.
The broad historical `pip install -e .` examples below do not establish a locked
environment. `verify_environment.py` verifies the source manifest, supplied
external anchors, wheel receipt and installed files. Batch runner
`v09-r03-provenance-1` records this evidence in `run_info.json` and checks it during
dry-run before allowing firmware scans. Runtime remains **0.9.03**.

The user-facing/runtime version is **0.9.03** (`ot-pqc --version`). Python
distribution metadata normalizes it to **0.9.3**; installer checks compare those
two explicit forms. This is the same version, not a second release.

The `firmware` CLI captures/hashes the input in the parent, then transfers an OS
read-only handle to that private capture. A separate worker parses only after
Windows Job Object or Linux rlimit setup is confirmed. The default worker wall
budget is 120 seconds, CPU budget 60 seconds, and memory budget 512 MiB. Existing
archive/input limits below remain separate and unchanged. Full capture/hashing in
the parent is outside the parser worker's budgets.

| Platform | OS allocation limit | OS memory measurement |
| --- | --- | --- |
| Windows | Per-process committed-memory Job Object cap; one active process; kill-on-job-close | Working set / peak working set from GetProcessMemoryInfo |
| Linux | RLIMIT_AS virtual-address-space cap, RLIMIT_CPU, process-group cleanup | VmRSS / VmHWM from procfs |

An additional sampled RSS ceiling uses 20 ms supervisor polling; this is not a
hard kernel RSS reservation. Windows user CPU has a Job Object limit; total
user+kernel CPU is also sampled. RSS counters come from the OS, not tracemalloc.
These are resource/process boundaries, not a filesystem/network/AppContainer
sandbox. Linux descendants can escape ordinary process groups; no universal
containment claim is made. Unsupported backends fail closed.

Setup/monitor failure, timeout, crash or malformed worker output retains captured
hashes in a report with `inspection_mode=hash_only_worker_incomplete`, an explicit
`worker_execution.status`, and CLI exit code 3. Such reports are not counted as
successful inspections or exported/compared as completed CBOM evidence. Ordinary
invalid-input errors retain exit code 2. Successful inspections retain the old
observation fields and add parent-recorded worker status, limits, metrics and events.
The private batch helper requires version 0.9.03, records `WORKER_INCOMPLETE`
separately, and excludes validated new worker metadata from historical observation
comparison. See [round 2 validation](V09_ROUND2_VALIDATION.md).

The firmware command opens the source once and streams a bounded private temporary
copy. SHA-256/SHA-512 and all inspection use that capture; large ZIP inspection no
longer reopens the operator's path. Observable source changes during copying,
leaf symlinks/reparse points, nonregular files, short captures, and storage errors
are rejected. Short successful reads are accumulated. The private parser view is
read-only and the temporary file is closed on success and failure. Up to 1 GiB of
temporary disk space is required per scan. No archive members are extracted.

Source metadata checks do not establish an atomic source version, vendor identity,
signature authenticity, or protection from privileged local writers. This round
changes only the firmware input path; certificate/report/document inputs and CLI
output path races are outside this protection. Dependency locking and broader
privilege isolation remain pending. Round 1's 54 returned reports were privately
verified against the baseline; this dev3 worker build still needs the operator's
new Windows/firmware rerun. The low-level `scan_firmware_file` API remains a
trusted in-process inspector; resource supervision applies to the firmware CLI
and `scan_firmware_isolated`. See [round 1 history](V09_ROUND1_VALIDATION.md).

v0.8 adds bounded offline firmware hashing and ZIP inspection, candidate PQC public-key structure recognition, bounded embedded DER search, and provisional CNSA parameter screening. Whole-device readiness remains unknown. See [release validation and limitations](RELEASE_VALIDATION.md) and [CHANGELOG](CHANGELOG.md).

The firmware input limit is 1 GiB; the in-memory inspection threshold is 64 MiB, ZIP member limit 256 MiB, total expanded limit 512 MiB, ratio limit 100:1, and entry limit 128. Classic ZIP central-directory preflight is bounded to 1 MiB; unsupported layouts and limits may produce partial evidence. Large members may be hash-only. Embedded DER search is bounded to the first 8 MiB of supplied bytes, not all extracted members. No candidate proves key validity or actual use.

The following legacy usage documentation describes the earlier v0.7 baseline; its
historical size limits do not supersede the limits above. In v0.9 a private copy
of the input is written temporarily; archive members are still never extracted.

# OT PQC Evidence

An early, evidence-first cryptographic inventory for **one operator-identified industrial device and firmware version**. Version 0.7.0 adds an offline comparison of two firmware observation reports for the same operator-identified asset and model. The v0.6 bounded firmware inspection, single-connection lab probes, and partial CycloneDX 1.7 CBOM export remain available. The pack's and comparison's `overall_pqc_readiness` remain `unknown`: package bytes, certificates, TLS handshakes, SSH advertisements, and vendor documents cannot establish whole-device PQC readiness on their own.

This is not a vulnerability scanner, a certification, or a production OT assessment.

| Input | What the observation command records | What remains unknown |
| --- | --- | --- |
| Local PEM/DER X.509 certificate | Leaf public-key family, certificate signature OID, fingerprint | Where used, trust chain, firmware signing |
| One TLS connection | TLS version, cipher name, leaf certificate | Negotiated TLS KEM/group, other device interfaces |
| One SSH connection | Server's advertised KEX and host-key algorithm names | Negotiated KEX, authentication, other configurations |
| One local firmware/update file | File SHA-256/SHA-512, bounded ZIP member inventory, limited string leads, PEM certificates, certificates carried in parseable DER CMS, and unverified JSON metadata claims | Whether it is authentic, installed, executed, malware-free or PQC-ready; firmware signature and update process |

SSH KEX names containing `mlkem`, `ml-kem`, `sntrup`, or `kyber` are reported as *advertised PQC-family names*. This does not prove a completed PQC exchange, a standard-compliant implementation, or a secure device. A missing advertised name only describes the observed handshake.

## Why would an engineer use this?

For a device maker or system integrator beginning a PQC review, this tool creates a small, traceable **starting record**: an observation is labelled with a device model and firmware version, and the raw algorithm names or certificate fingerprint appear in JSON. For example, if Gateway-A v1.2.3 presents an RSA certificate, the report records that certificate's key family and fingerprint. The engineer can then ask the product team which TLS key-exchange group is used, how firmware is signed, and how updates are delivered. This tool cannot answer those questions or decide whether the device is PQC-ready.

The intended workflow has not yet been validated with external industrial-device engineers. We welcome feedback on whether this record is useful in a real lab review.

## Inspect a vendor-supplied firmware file offline (v0.6)

Download a firmware or update package through a source you are permitted to use, check its terms, and keep the original file private. The command below **does not fetch a URL, execute the firmware, connect to a device, or extract files to disk**. The model and version are entered by the operator and are not inferred or verified from the binary.

```sh
ot-pqc firmware ./firmware-inputs/vendor-update.bin \
  --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 \
  --source-url https://vendor.example/firmware-page \
  --output firmware-report.json
```

`vendor.example` and the filename are placeholders. If the vendor publishes a checksum, you can add `--expected-sha256 HEX` or `--expected-sha512 HEX` to reject a local file that does not match the value you supply. The tool does not verify that the URL or checksum really belongs to the vendor. URLs with credentials, query strings or fragments are rejected to avoid putting tokens in reports.

The input is limited to 64 MiB. Ordinary raw/opaque files are searched as bytes; ZIP packages, including a ZIP within a DER CMS SignedData file, are inspected without disk extraction. The combined limit is 128 ZIP entries across both layers, 8 MiB per entry, 64 MiB total expanded data, and a compression ratio no greater than 100:1. Oversized, encrypted, unsupported-compression or high-compression members are reported as skipped. The ZIP inventory lists filenames and declared uncompressed sizes; skipped entries are **not inspected**. JSON `firmwareMetadata`/`dataPackage` version and product IDs are copied as **unverified package claims**, not verified device identity. A readable CMS object can supply X.509 certificates, but their presence does not identify a verified signer or validate the signature, its coverage of a ZIP/payload, the trust chain, or installation.

Nested ZIP files are listed and skipped by default. To inspect **one exact top-level member** when you know it is the device firmware delivery package, run a separate command:

```sh
ot-pqc firmware ./firmware-inputs/vendor-bundle.zip \
  --select-member 'delivery/firmware-package.zip' \
  --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 \
  --output selected-package-report.json
```

The selected member must be one readable ZIP within the limits; only one nested layer is inspected. Desktop updater programs in other nested ZIPs remain uninspected. Other compression formats, DER certificates hidden in arbitrary binaries, firmware signatures and executable code paths are not decoded. Each recognized library/algorithm string is **only a candidate lead**; even an `ml-kem` string does not show that the algorithm is implemented correctly or used by the device. Zero findings can also mean that the package is opaque, encrypted or uses unsupported formats. This is not an antivirus scan.

To combine with other observations for the **same operator-entered asset, model and firmware version**, run:

```sh
ot-pqc pack firmware-report.json --output firmware-pack.json
ot-pqc export-cbom firmware-pack.json --output cbom.json
```

The partial CBOM records the supplied file hashes on the firmware component and marks strings and metadata as unverified leads. Embedded PEM certificates and CMS-carried certificates have distinct unverified roles; they do not prove deployment or signature validity. One pack accepts one firmware file inspection. Older v0.2 packs without firmware inspection remain readable and are treated as **firmware not observed**. Real firmware, allowlists and reports can contain sensitive or proprietary data; keep them out of the public repository.

### Public-file check (2026-12-07)

Two files downloaded from official Schneider Electric pages were inspected locally, without running them or committing the binaries: [Modicon Edge I/O NTS EIP/Modbus firmware](https://www.se.com/uk/en/download/document/NTSNEC1200_FW/) (`edgeio_nts_nim_eipmodbus_1.1.0.667.sedps`, 14,355,723 bytes) and [Link150 firmware update v5.3.7](https://www.se.com/in/en/download/document/FW_v5-3-7/) (`005.003.007.zip`, 10,417,327 bytes). **Correction to v0.5:** the `.sedps` file was not simply opaque. v0.6 recognizes an outer DER CMS SignedData with four carried certificates and a readable ZIP with two JSON metadata entries claiming version `1.1.0.667` and product IDs `NTSNEC1200`/`NTSNEC1200H`. The 14.3 MiB `.img` member exceeds the 8 MiB inspection limit, so its internals are **not inspected**. This finding does **not** verify who signed the file, the CMS signature, whether the ZIP is signed, vendor authenticity, or which cryptography the installed device uses.

The Link150 outer ZIP contains both a firmware delivery ZIP and a desktop mass-upgrade-tool ZIP; nested ZIPs are skipped unless selected. Selecting `005.003.007/Link150_delivery_Package_V005.003.007.zip` inventories five inner files, including `gateway.bin` and `gateway.cms`. The two `.cms` files do not parse as DER CMS SignedData here; their extension alone does not establish their format or any signature claim. There were no recognized crypto-string leads or parseable certificates in this selected package. The operator did not supply a vendor checksum to the command for these checks, so vendor integrity was not verified. The proprietary files and local reports are not in this repository. These public-file checks say nothing about malware absence or device PQC readiness.

## Compare two firmware reports offline (v0.7)

Scan **two versions of the same operator-identified device** separately, assigning the same asset ID/model and the appropriate version labels. Then compare their local reports:

```sh
ot-pqc firmware ./firmware-inputs/gateway-v1.bin \
  --asset-id LAB-01 --model Gateway-A --firmware 1.0 \
  --output gateway-v1-report.json
ot-pqc firmware ./firmware-inputs/gateway-v2.bin \
  --asset-id LAB-01 --model Gateway-A --firmware 1.1 \
  --output gateway-v2-report.json
ot-pqc compare-firmware gateway-v1-report.json gateway-v2-report.json \
  --output comparison.json
```

The comparison requires two distinct v0.1 **firmware** reports with matching operator-entered asset ID and model, and different version labels. It shows the two reported firmware file SHA-256 hashes; crypto-string **names** observed in only one report; embedded certificate DER SHA-256 fingerprints observed in only one; and ZIP member name/declared-size pairs observed in only one. It retains each source report's SHA-256, timestamp, unverified JSON metadata claims, selected nested ZIP and coverage details. A warning appears if the selection or recognized format differs, either scan skipped members or truncated findings, an older ZIP report lacks inventory, or different version labels have an identical reported file hash. This command reads reports only: it does not re-read firmware files, make network connections, or verify the contents of either report. Both input reports and output can contain sensitive subjects, product IDs, and filenames.

**“Observed only in v1” does not mean “removed in v2.”** A string can be hidden in an encrypted, oversized, or otherwise uninspected member; even a string observed in both versions does not prove the device executes that code. Matching report hashes identify supplied report bytes, not vendor authenticity. A changed certificate fingerprint does not establish a changed signing key or a valid signature. The comparison is an engineering review queue, not a security score, verified device upgrade, or PQC readiness verdict. The two public files above are **different products** and must not be compared as versions of one device. No real same-device two-version validation has been completed yet.

## Install and try

Requires Python 3.11+ and the [`cryptography`](https://github.com/pyca/cryptography) package.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e .
ot-pqc cert ./lab-device.pem --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 --output report.json
```

On Windows, activate with `.venv\Scripts\activate`. For **your own authorized lab endpoint only**, make a separate local UTF-8 file named `lab-allowlist.txt` containing the exact lab IP address, one per line (up to 64 entries). This example address is reserved for documentation:

```text
192.0.2.10
```

Then opt in to one connection:

```sh
ot-pqc probe tls 192.0.2.10 --port 443 --active-lab --allowlist lab-allowlist.txt --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 --output tls.json
ot-pqc probe ssh 192.0.2.10 --port 22 --active-lab --allowlist lab-allowlist.txt --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 --output ssh.json
```

Replace `192.0.2.10` **in both places** with your actual lab device IP. The CLI rejects DNS hostnames, globally reachable IPs, CIDR ranges, missing allowlists and unlisted IPs. If TLS requires a virtual host name, add `--sni lab-device.example` to the TLS command; the TCP connection still goes only to the allowed literal IP. The report records the connected IP. This is an accidental-target guard, not proof of lab authorization. There is no subnet scan. Even one connection can affect some controllers. Do not probe production OT devices without separate safety review. The TLS probe does not verify certificate trust or hostname; this is explicit in its output. Reports may contain internal asset IDs, IP addresses, banners and certificate subjects. Keep the real allowlist and reports out of the public repository. Existing `cert`, `pack`, and `export-cbom` inputs remain usable; v0.4 requires the new allowlist only for active `probe` commands.

Run tests: `python -m unittest discover -s tests -v`.

## Combine reports into a v0.2 evidence pack

Create observation reports with the commands above, using the **same** `--asset-id`, `--model`, and `--firmware` for each. Then combine them offline (the `pack` command makes no network connections):

```sh
ot-pqc cert ./lab-device.pem --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 --output cert.json
ot-pqc pack cert.json tls.json ssh.json --output evidence-pack.json
```

The second command assumes `tls.json` and `ssh.json` were already created in the authorized lab. You may also pack just `cert.json`; missing observations are listed as **not observed**, never interpreted as absent device interfaces. Each included report keeps its original observation, limitations, and reported timestamp, plus the input file's name and SHA-256. A hash identifies the bytes supplied to the pack; it does not authenticate the report. Reports with a different asset ID, model, or firmware, duplicate input bytes, malformed JSON, or a non-`unknown` readiness claim are rejected. Existing v0.1 reports remain usable; the new pack has `schema_version: "0.2"`.

Optionally, attach an operator-supplied UTF-8 text file containing a vendor statement and/or reference a vendor document such as a PDF:

```sh
ot-pqc pack cert.json tls.json ssh.json \
  --vendor-statement ./vendor-note.txt \
  --vendor-document ./vendor-manual.pdf \
  --output evidence-pack.json
```

Statement text is copied into the pack under `vendor_statements` with status `unverified`. A vendor document is **not parsed or embedded**: only its filename, size, and SHA-256 appear under `vendor_documents`, with status `not_interpreted`. Neither is promoted to a tool observation or a verified fact. Keep source files separately, and review reports before sharing: asset IDs, hostnames, certificate subjects, banners, and statement text may be sensitive.

## Export a partial CycloneDX CBOM (v0.3)

After creating a v0.2 evidence pack, run this offline command (no connection to the device):

```sh
ot-pqc export-cbom evidence-pack.json --output cbom.json
```

The output uses [CycloneDX 1.7 JSON](https://cyclonedx.org/docs/1.7/json/). It lists the **operator-identified physical device and firmware separately**, and creates cryptographic assets only from the supplied observations: X.509 certificates supplied locally, presented in TLS or parseable in a supplied firmware package; one TLS protocol entry per observed connection; and one SSH protocol entry per observed advertisement. A certificate found in a file is labelled as such: its presence on the device has not been proven. If a firmware file was inspected, its file hashes appear on the firmware component, with an explicit warning that authenticity and deployment are not verified. Candidate crypto strings appear as unverified properties, never as proven cryptographic assets. Identical certificate DER hashes are consolidated. A TLS cipher suite is recorded without claiming a negotiated TLS KEM/group. SSH algorithm names are recorded as **advertised only**, not as negotiated algorithms or verified implementations. The cryptographic asset list is necessarily incomplete. `compare-firmware` writes a separate comparison JSON; it is not a CycloneDX CBOM.

Custom `ot-pqc:*` properties retain observation roles, report filename/hash/timestamp, unknown areas, and the input pack's SHA-256. Vendor statements and documents contribute **unverified source references only**; their contents do not become cryptographic assets or readiness findings. A certificate's full DER SHA-256 is stored as a component hash; CycloneDX's `certificateProperties.fingerprint` is left unset because that field describes a different fingerprint calculation. File hashes do not authenticate supplied reports, model/firmware identity, or vendor claims. Keep the original pack and source files for review. The export can contain internal asset IDs, endpoint names and certificate subjects, so inspect it before sharing. This version does not compare firmware versions, verify vendor identity, or import other scanners' output.

## 繁體中文

**v0.6 韌體檔離線分析**：使用 `ot-pqc firmware ./firmware-inputs/vendor-update.bin --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 --output firmware-report.json`。除了原本的檔案雜湊、字串線索及 PEM 憑證，現在可看出藏在 DER CMS 資料中的 ZIP、CMS 內附憑證與 ZIP 內的版本／產品 ID 欄位；這些欄位都標為**未驗證**。ZIP 中若還有更新包，可用 `--select-member '資料夾/韌體包.zip'` 指定一個內層 ZIP 檢查，不會自動把升級工具混成設備韌體。找到 CMS 憑證不代表已驗證韌體簽章、簽署者或信任鏈；型號和實機版本仍由人填入。加密字串不代表實際使用，掃不到也不代表沒有；不做病毒檢測或 PQC 合格判定。可接續以 `pack` 與 `export-cbom` 建立部分清單，**韌體檔及真實報告勿上傳公開 GitHub**。

這次用兩份設備商公開檔案測試：一份以前誤判為不透明的 `.sedps`，現在可列出 4 張 CMS 內附憑證與兩筆宣稱版本 `1.1.0.667` 的 JSON；內部 `.img` 超過單一檔案大小限制而跳過。另一份 Link150 ZIP 可指定進入韌體交付包，看到 `gateway.bin` 等檔案；`.cms` 副檔名不能單憑名稱當作有效簽章。這些都不是設備已安裝、沒有病毒、或已支援 PQC 的證明。

既有的 `cert` 離線讀取憑證。**v0.4 的安全限制**仍要求主動 `probe` 同時提供 `--active-lab` 與本機 `--allowlist lab-allowlist.txt`，清單每行只能寫一個允許的實驗室 IP；目標必須是清單中的非公開 IP，不能用網域名稱或網段。這能降低打錯目標的機會，不能代替現場授權與安全審查。測試用法見上方英文指令；真實 IP 與輸出報告不要上傳到公開 GitHub。v0.2 的 `pack` 與 v0.3 的 `export-cbom` 仍是離線功能，將證據包轉為 CycloneDX 1.7 JSON 格式的「部分加密物料清單」：

```sh
ot-pqc export-cbom evidence-pack.json --output cbom.json
```

清單分開標示設備與韌體；只依輸入證據記錄憑證、單次 TLS 連線、SSH 公告資訊及韌體檔案本身的指紋與線索。手動提供或在更新包找到的憑證不等於已證實安裝於設備；SSH 公告不等於完成協商；TLS cipher 也不能推定金鑰交換群組。總體 PQC 狀態仍為 `unknown`（未知）。韌體簽章、更新機制、私鑰與專用通訊協定尚未檢查，不能把這份部分清單當成完整 CBOM 或 PQC 認證。

**v0.7 版本差異比對**：先用上方 `firmware` 指令分別產生同一設備的舊版、新版報告，再執行 `ot-pqc compare-firmware 舊版報告.json 新版報告.json --output comparison.json`。設備代號與型號必須相同，版本標籤必須不同。輸出會列出只在其中一份報告看到的加密字串名稱、憑證指紋、ZIP 成員名稱與宣告大小，並提醒哪一次有跳過檔案或截斷結果。**「新版沒看到」不能解讀成「新版已移除」**；比較指令不會重掃原始韌體、驗證廠商簽章或判定 PQC 狀態。目前尚無同一設備兩個真實版本的實測驗證。

可用 `--vendor-statement` 加入 UTF-8 廠商說明文字檔，狀態固定為「未驗證」；`--vendor-document` 只記錄文件檔名、大小與指紋，**不會解析 PDF**。廠商文字與工具觀察分開存放，檔案指紋不能證明文件真實或內容正確。沒有 TLS／SSH 觀察，代表這次未提供觀察資料，不能推論設備不支援該介面。包含實際設備資訊的證據包請勿直接公開。

### 這能幫設備廠做什麼？

如果設備廠或系統整合商剛開始盤點 PQC，這一版可以把**一台測試設備的型號、韌體版本與單次觀察結果**記錄在一起。例如 Gateway-A 的 1.2.3 版韌體呈現 RSA 憑證，報告會留下該憑證的公鑰類型與指紋；工程師就能帶著這項證據，向產品團隊確認 TLS 金鑰交換、韌體簽章及更新方式。工具本身無法回答這些問題，也不能判定設備是否已完成 PQC 升級。目前尚未經外部工業設備工程師驗證這個流程是否實用。

## Scope

The next candidate is importing approved scanner exports and testing version comparisons on two real versions of one product. We will validate the evidence-pack and partial-CBOM workflow with device engineers before making broader readiness claims. This project does not bundle or claim to replace [testssl.sh](https://github.com/testssl/testssl.sh), [ssh-audit](https://github.com/jtesta/ssh-audit), or [pqcutils](https://github.com/anvilsecure/pqcutils).

Security and responsible disclosure: [SECURITY.md](SECURITY.md). License: [MIT](LICENSE).
