# OT PQC Evidence

An early, evidence-first cryptographic inventory for **one industrial device in an authorized lab**. It records model and firmware version with each observation. The output's `overall_pqc_readiness` is always `unknown`: one certificate, TLS handshake, or SSH advertisement cannot establish whole-device PQC readiness.

This is not a vulnerability scanner, a certification, or a production OT assessment.

| Input | What v0.1 observes | What remains unknown |
| --- | --- | --- |
| Local PEM/DER X.509 certificate | Leaf public-key family, certificate signature OID, fingerprint | Where used, trust chain, firmware signing |
| One TLS connection | TLS version, cipher name, leaf certificate | Negotiated TLS KEM/group, other device interfaces |
| One SSH connection | Server's advertised KEX and host-key algorithm names | Negotiated KEX, authentication, other configurations |

SSH KEX names containing `mlkem`, `ml-kem`, `sntrup`, or `kyber` are reported as *advertised PQC-family names*. This does not prove a completed PQC exchange, a standard-compliant implementation, or a secure device. A missing advertised name only describes the observed handshake.

## Why would an engineer use this?

For a device maker or system integrator beginning a PQC review, this tool creates a small, traceable **starting record**: an observation is labelled with a device model and firmware version, and the raw algorithm names or certificate fingerprint appear in JSON. For example, if Gateway-A v1.2.3 presents an RSA certificate, the report records that certificate's key family and fingerprint. The engineer can then ask the product team which TLS key-exchange group is used, how firmware is signed, and how updates are delivered. This tool cannot answer those questions or decide whether the device is PQC-ready.

The intended workflow has not yet been validated with external industrial-device engineers. We welcome feedback on whether this record is useful in a real lab review.

## Install and try

Requires Python 3.11+ and the [`cryptography`](https://github.com/pyca/cryptography) package.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e .
ot-pqc cert ./lab-device.pem --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 --output report.json
```

On Windows, activate with `.venv\Scripts\activate`. For **your own authorized lab endpoint only**, opt in to one connection:

```sh
ot-pqc probe tls 192.0.2.10 --port 443 --active-lab --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 --output tls.json
ot-pqc probe ssh 192.0.2.10 --port 22 --active-lab --asset-id LAB-01 --model Gateway-A --firmware 1.2.3 --output ssh.json
```

`192.0.2.10` is a documentation address; replace it with your lab device. There is no subnet scan. Even one connection can affect some controllers. Do not probe production OT devices without separate safety review. The TLS probe does not verify certificate trust or hostname; this is explicit in its output. Reports may contain internal asset IDs, hostnames, banners and certificate subjects.

Run tests: `python -m unittest discover -s tests -v`.

## 繁體中文

本工具只記錄一台已授權**實驗室設備**的型號、韌體版本與可觀察的加密證據。離線 `cert` 不連網；`probe` 必須明確加上 `--active-lab`。看到 RSA 憑證、TLS 版本或 SSH 宣告的演算法，不代表整台設備通過或未通過 PQC 檢驗。總結固定為 `unknown`（未知）。韌體簽章、更新機制、私鑰與專用通訊協定尚未檢查。

### 這能幫設備廠做什麼？

如果設備廠或系統整合商剛開始盤點 PQC，這一版可以把**一台測試設備的型號、韌體版本與單次觀察結果**記錄在一起。例如 Gateway-A 的 1.2.3 版韌體呈現 RSA 憑證，報告會留下該憑證的公鑰類型與指紋；工程師就能帶著這項證據，向產品團隊確認 TLS 金鑰交換、韌體簽章及更新方式。工具本身無法回答這些問題，也不能判定設備是否已完成 PQC 升級。目前尚未經外部工業設備工程師驗證這個流程是否實用。

## Scope

The next candidate is an offline evidence pack combining approved scanner exports, product documentation and firmware-signing evidence. We will validate that format with device engineers first. This project does not bundle or claim to replace [testssl.sh](https://github.com/testssl/testssl.sh), [ssh-audit](https://github.com/jtesta/ssh-audit), or [pqcutils](https://github.com/anvilsecure/pqcutils).

Security and responsible disclosure: [SECURITY.md](SECURITY.md). License: [MIT](LICENSE).
