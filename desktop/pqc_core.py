"""Real offline PQC operations using cryptography's ML-KEM, ML-DSA and HPKE.

The envelope is a Liangdun application format, not a device firmware format,
TLS protocol, vendor signature, or a certification. Public keys are selected
out of band by the operator; embedded key fingerprints do not establish trust.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import cryptography
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hpke, serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from ot_pqc.input_snapshot import capture_input
from ot_pqc.scanner import ProbeError
from ot_pqc.safe_output import check_new_output, write_new

FILE_LIMIT = 64 * 1024 * 1024
KEY_LIMIT = 64 * 1024
ENVELOPE_LIMIT = ((FILE_LIMIT + 2048) * 4 // 3) + 8192
PUBLIC_SCHEMA = "liangdun.pqc.public-key/1"
ENVELOPE_SCHEMA = "liangdun.pqc.envelope/1"
SIGNATURE_SCHEMA = "liangdun.pqc.signature/1"
PROFILE = "HPKE-MLKEM768-HKDFSHA256-AES256GCM"
ENCRYPT_CONTEXT = b"Liangdun-offline-file-protection-v1\x00"
SIGN_CONTEXT = b"Liangdun-detached-file-signature-v1"
SUITE = hpke.Suite(hpke.KEM.MLKEM768, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


class PQCError(ValueError):
    def __init__(self, message, *, code='operation_failed', details=None):
        super().__init__(message)
        self.code = code
        self.details = details or {}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise PQCError("JSON 含重複欄位")
        out[key] = value
    return out


def _read(path, limit):
    # Use the same private, bounded, same-byte capture as the existing engine.
    try:
        with capture_input(Path(path), file_limit=limit, buffer_limit=0, chunk_size=1024*1024) as snapshot:
            data = snapshot.stream.read(limit + 1)
            if len(data) != snapshot.size or len(data) > limit:
                raise PQCError("輸入快照大小不符")
            return data, snapshot.sha256
    except ProbeError as exc:
        raise PQCError(f"輸入需為非空的一般檔案、未超過 {limit} bytes，且快照完整性需通過") from exc


def _read_json(path, limit):
    raw, digest = _read(path, limit)
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=lambda x: (_ for _ in ()).throw(PQCError("JSON 非有限數值")))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise PQCError("無法讀取有效的 PQC JSON 檔案") from exc
    if not isinstance(data, dict):
        raise PQCError("PQC 檔案需為 JSON 物件")
    return data, digest


def _b64(value):
    return base64.b64encode(value).decode("ascii")


def _unb64(value, maximum):
    if not isinstance(value, str) or len(value) > ((maximum + 2)//3)*4:
        raise PQCError("Base64 大小或型別錯誤")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, UnicodeError) as exc:
        raise PQCError("無效的 Base64 編碼") from exc
    if len(data) > maximum:
        raise PQCError("解碼內容超過上限")
    return data


def _fingerprint(public_key):
    raw = public_key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(raw).hexdigest()


def _password(value):
    if not isinstance(value, str) or len(value) < 12 or len(value.encode("utf-8")) > 1024:
        raise PQCError("私鑰密碼至少 12 個字元，最多 1024 UTF-8 bytes")
    return value.encode("utf-8")


def _public_document(key, algorithm):
    return {"schema": PUBLIC_SCHEMA, "algorithm": algorithm,
            "public_key_spki_der": _b64(key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)),
            "fingerprint_sha256": _fingerprint(key)}


def load_public(path, algorithm):
    if algorithm not in ("ML-KEM-768", "ML-DSA-65"):
        raise PQCError("不支援的公鑰演算法")
    doc, _ = _read_json(path, KEY_LIMIT)
    if set(doc) != {"schema", "algorithm", "public_key_spki_der", "fingerprint_sha256"} or doc.get("schema") != PUBLIC_SCHEMA or doc.get("algorithm") != algorithm:
        expected_name = 'kem.public.json' if algorithm == 'ML-KEM-768' else 'sign.public.json'
        raise PQCError('公鑰格式或演算法不符。此步驟需要 '+expected_name+'（'+algorithm+'）；目前選取：'+Path(path).name+
                       '。簽章 JSON、加密封裝與另一種公鑰不能互換。', code='wrong_public_key_document',
                       details={'selected_name':Path(path).name,'expected_algorithm':algorithm,
                                'document_algorithm':str(doc.get('algorithm','未提供'))[:80],
                                'document_schema':str(doc.get('schema','未提供'))[:80]})
    key = ser.load_der_public_key(_unb64(doc["public_key_spki_der"], 4096))
    expected = mlkem.MLKEM768PublicKey if algorithm == "ML-KEM-768" else mldsa.MLDSA65PublicKey
    if not isinstance(key, expected) or not isinstance(doc["fingerprint_sha256"], str) or not hmac.compare_digest(_fingerprint(key), doc["fingerprint_sha256"]):
        raise PQCError("公鑰類型或指紋不符")
    return key


def load_private(path, password, algorithm):
    if algorithm not in ("ML-KEM-768", "ML-DSA-65"):
        raise PQCError("不支援的私鑰演算法")
    raw, _ = _read(path, KEY_LIMIT)
    if not raw.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        raise PQCError("只接受密碼保護的 PKCS#8 私鑰")
    try:
        key = ser.load_pem_private_key(raw, _password(password))
    except (ValueError, TypeError) as exc:
        raise PQCError("無法解開私鑰，請核對私鑰與密碼") from exc
    expected = mlkem.MLKEM768PrivateKey if algorithm == "ML-KEM-768" else mldsa.MLDSA65PrivateKey
    if not isinstance(key, expected):
        raise PQCError("私鑰演算法與操作不符")
    return key


def _receipt(operation, result, **fields):
    return {"schema": "liangdun.pqc.operation/1", "operation": operation, "result": result,
            "performed_at": datetime.now(timezone.utc).isoformat(),
            "scope": "local_file_pqc_operations", "cryptography_version": cryptography.__version__,
            "key_trust_basis": "operator-selected external public/private key; verify fingerprint out of band",
            **fields}


def failure_receipt(operation, error):
    # No exception traceback, local key bytes, or password is serialized.
    safe_keys = {'selected_name','expected_algorithm','document_algorithm','document_schema',
                 'source_name','signature_name','expected_file_sha256','actual_file_sha256',
                 'expected_file_bytes','actual_file_bytes'}
    details = {k:v for k,v in getattr(error,'details',{}).items() if k in safe_keys}
    return _receipt(operation,'failed',error_code=getattr(error,'code','operation_failed'),error_details=details)


def generate_keyset(parent, password):
    password_bytes = _password(password)
    parent = Path(parent)
    if not parent.is_dir():
        raise PQCError("請選取存在的金鑰保存資料夾")
    folder = parent / ("量盾_PQC金鑰_" + uuid.uuid4().hex[:16])
    folder.mkdir(mode=0o700)
    written = []
    fingerprints = {}
    try:
        keys = [("kem", "ML-KEM-768", mlkem.MLKEM768PrivateKey.generate()),
                ("sign", "ML-DSA-65", mldsa.MLDSA65PrivateKey.generate())]
        for role, algorithm, private in keys:
            secret = private.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(password_bytes))
            path = folder / (role + ".private.pem"); write_new(path, secret); written.append(path)
            public = _public_document(private.public_key(), algorithm)
            path = folder / (role + ".public.json"); write_new(path, _canonical(public)); written.append(path)
            fingerprints[algorithm] = public["fingerprint_sha256"]
        return folder, _receipt("generate_keyset", "completed", algorithms=list(fingerprints), public_key_fingerprints=fingerprints,
                                private_key_storage="password-encrypted PKCS8; private keys are not included in receipts")
    except BaseException:
        for path in written:
            try: path.unlink()
            except OSError: pass
        try: folder.rmdir()
        except OSError: pass
        raise


def seal_file(source, target, recipient_public):
    check_new_output(Path(target))
    key = load_public(recipient_public, "ML-KEM-768")
    raw, digest = _read(source, FILE_LIMIT)
    header = {"schema": ENVELOPE_SCHEMA, "profile": PROFILE, "recipient_fingerprint_sha256": _fingerprint(key)}
    ciphertext = SUITE.encrypt(raw, key, info=ENCRYPT_CONTEXT + _canonical(header))
    envelope = {**header, "ciphertext_b64": _b64(ciphertext)}
    output = _canonical(envelope)
    write_new(Path(target), output)
    return _receipt("pqc_encrypt", "encryption_completed", profile=PROFILE, plaintext_bytes=len(raw),
                    source_name=Path(source).name,
                    source_sha256=digest, envelope_sha256=hashlib.sha256(output).hexdigest(),
                    recipient_fingerprint_sha256=_fingerprint(key), recovery_validation="not_run")


def _decrypt(envelope, key):
    if set(envelope) != {"schema", "profile", "recipient_fingerprint_sha256", "ciphertext_b64"} or envelope.get("schema") != ENVELOPE_SCHEMA or envelope.get("profile") != PROFILE:
        raise PQCError("不支援的 PQC 封裝或保護方案，不接受降級")
    fingerprint = envelope["recipient_fingerprint_sha256"]
    if not isinstance(fingerprint, str) or not hmac.compare_digest(fingerprint, _fingerprint(key.public_key())):
        raise PQCError("收件者私鑰與封裝指紋不符")
    header = {k: envelope[k] for k in ("schema", "profile", "recipient_fingerprint_sha256")}
    ciphertext = _unb64(envelope["ciphertext_b64"], FILE_LIMIT + hpke.KEM.MLKEM768.enc_length() + 16)
    try:
        plaintext = SUITE.decrypt(ciphertext, key, info=ENCRYPT_CONTEXT + _canonical(header))
    except (InvalidTag, ValueError) as exc:
        raise PQCError("PQC 還原認證失敗：內容、金鑰或封裝可能不符") from exc
    if not 0 < len(plaintext) <= FILE_LIMIT:
        raise PQCError("還原內容大小不符")
    return plaintext


def restore_file(source, target, private_path, password, original=None):
    check_new_output(Path(target))
    key = load_private(private_path, password, "ML-KEM-768")
    envelope, envelope_hash = _read_json(source, ENVELOPE_LIMIT)
    plaintext = _decrypt(envelope, key)
    digest = hashlib.sha256(plaintext).hexdigest()
    if original:
        original_bytes, original_hash = _read(original, FILE_LIMIT)
        if not hmac.compare_digest(original_hash, digest) or not hmac.compare_digest(original_bytes, plaintext):
            raise PQCError("還原內容與選取的原始檔不一致；未輸出還原檔")
    write_new(Path(target), plaintext)
    return _receipt("pqc_restore", "migration_verified" if original else "decryption_authenticated",
                    profile=PROFILE, restored_sha256=digest, restored_bytes=len(plaintext),
                    envelope_sha256=envelope_hash, recipient_fingerprint_sha256=_fingerprint(key.public_key()),
                    original_comparison="matched" if original else "not_requested")


def sign_file(source, target, private_path, password):
    check_new_output(Path(target))
    key = load_private(private_path, password, "ML-DSA-65")
    raw, digest = _read(source, FILE_LIMIT)
    statement = {"schema": SIGNATURE_SCHEMA, "algorithm": "ML-DSA-65", "file_sha256": digest,
                 "file_size_bytes": len(raw), "signer_fingerprint_sha256": _fingerprint(key.public_key())}
    signature = key.sign(_canonical(statement), context=SIGN_CONTEXT)
    document = {**statement, "signature_b64": _b64(signature)}
    output = _canonical(document); write_new(Path(target), output)
    return _receipt("pqc_sign", "signature_created", algorithm="ML-DSA-65", file_sha256=digest,
                    source_name=Path(source).name,
                    signer_fingerprint_sha256=statement["signer_fingerprint_sha256"], signature_file_sha256=hashlib.sha256(output).hexdigest())


def verify_file(source, signature_path, trusted_public):
    key = load_public(trusted_public, "ML-DSA-65")
    doc, signature_file_hash = _read_json(signature_path, KEY_LIMIT)
    expected = {"schema", "algorithm", "file_sha256", "file_size_bytes", "signer_fingerprint_sha256", "signature_b64"}
    if set(doc) != expected or doc.get("schema") != SIGNATURE_SCHEMA or doc.get("algorithm") != "ML-DSA-65":
        raise PQCError("不支援的簽章格式或演算法")
    if type(doc["file_size_bytes"]) is not int or not 0 < doc["file_size_bytes"] <= FILE_LIMIT or not isinstance(doc["file_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", doc["file_sha256"]):
        raise PQCError("簽章的檔案大小或雜湊不符")
    if not isinstance(doc["signer_fingerprint_sha256"], str) or not hmac.compare_digest(_fingerprint(key), doc["signer_fingerprint_sha256"]):
        raise PQCError("簽章不符合選取的外部公鑰")
    raw, digest = _read(source, FILE_LIMIT)
    if len(raw) != doc["file_size_bytes"] or not hmac.compare_digest(digest, doc["file_sha256"]):
        details = {'source_name':Path(source).name,'signature_name':Path(signature_path).name,
                   'expected_file_sha256':doc['file_sha256'],'actual_file_sha256':digest,
                   'expected_file_bytes':doc['file_size_bytes'],'actual_file_bytes':len(raw)}
        raise PQCError('原始檔已改變或選取錯誤，簽章不通過。\n檔案：'+Path(source).name+
                       '\n簽章記錄大小：'+str(doc['file_size_bytes'])+' bytes；所選檔案：'+str(len(raw))+' bytes'+
                       '\n預期 SHA-256：'+doc['file_sha256']+'\n實際 SHA-256：'+digest,
                       code='file_content_mismatch',details=details)
    signature = _unb64(doc["signature_b64"], 3309)
    if len(signature) != 3309:
        raise PQCError("ML-DSA-65 簽章長度不符")
    statement = {k: v for k, v in doc.items() if k != "signature_b64"}
    try:
        key.verify(signature, _canonical(statement), context=SIGN_CONTEXT)
    except InvalidSignature as exc:
        raise PQCError("ML-DSA 驗證失敗，簽章或內容不符") from exc
    return _receipt("pqc_verify", "signature_valid", algorithm="ML-DSA-65", file_sha256=digest,
                    source_name=Path(source).name, signature_name=Path(signature_path).name,
                    signer_fingerprint_sha256=_fingerprint(key), signature_file_sha256=signature_file_hash)


def capability_selftest():
    """Real positive/negative crypto checks; fresh in-memory keys, no files."""
    checks = []
    def passed(name, condition=True):
        if not condition: raise PQCError("能力自測失敗：" + name)
        checks.append({"name": name, "result": "passed"})
    def rejects(name, expected, action):
        try: action()
        except expected: passed(name); return
        raise PQCError("錯誤案例未被拒絕：" + name)
    key = mlkem.MLKEM768PrivateKey.generate()
    secret, kem_ct = key.public_key().encapsulate()
    passed("ML-KEM-768 實際封裝／解封裝", hmac.compare_digest(secret, key.decapsulate(kem_ct)))
    passed("ML-KEM 篡改密文不恢復原秘密", not hmac.compare_digest(secret, key.decapsulate(bytes([kem_ct[0]^1])+kem_ct[1:])))
    ciphertext = SUITE.encrypt(b"Liangdun generated selftest data", key.public_key(), info=ENCRYPT_CONTEXT)
    passed("HPKE PQC 加密／認證還原", SUITE.decrypt(ciphertext, key, info=ENCRYPT_CONTEXT) == b"Liangdun generated selftest data")
    passed("重複加密使用新鮮隨機值", SUITE.encrypt(b"Liangdun generated selftest data", key.public_key(), info=ENCRYPT_CONTEXT) != ciphertext)
    rejects("拒絕篡改密文", (InvalidTag, ValueError), lambda: SUITE.decrypt(ciphertext[:-1]+bytes([ciphertext[-1]^1]), key, info=ENCRYPT_CONTEXT))
    rejects("拒絕錯收件者金鑰", (InvalidTag, ValueError), lambda: SUITE.decrypt(ciphertext, mlkem.MLKEM768PrivateKey.generate(), info=ENCRYPT_CONTEXT))
    rejects("拒絕錯誤加密 context", (InvalidTag, ValueError), lambda: SUITE.decrypt(ciphertext, key, info=b"wrong context"))
    signer = mldsa.MLDSA65PrivateKey.generate(); message = b"Liangdun signed selftest data"
    signature = signer.sign(message, context=SIGN_CONTEXT)
    signer.public_key().verify(signature, message, context=SIGN_CONTEXT)
    passed("ML-DSA-65 實際簽章／驗證")
    rejects("拒絕修改簽章內容", InvalidSignature, lambda: signer.public_key().verify(signature, message+b"x", context=SIGN_CONTEXT))
    rejects("拒絕錯簽署公鑰", InvalidSignature, lambda: mldsa.MLDSA65PrivateKey.generate().public_key().verify(signature, message, context=SIGN_CONTEXT))
    rejects("拒絕錯誤簽章 context", InvalidSignature, lambda: signer.public_key().verify(signature, message, context=b"wrong context"))
    password = b"Selftest-only-not-a-user-key-password"
    private = signer.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(password))
    restored = ser.load_pem_private_key(private, password)
    passed("密碼保護的私鑰可還原", _fingerprint(restored.public_key()) == _fingerprint(signer.public_key()))
    rejects("拒絕錯私鑰密碼", ValueError, lambda: ser.load_pem_private_key(private, b"wrong password"))
    return {"schema": "liangdun.pqc.capability/1", "result": "passed", "scope": "local_cryptographic_implementation",
            "performed_at": datetime.now(timezone.utc).isoformat(), "cryptography_version": cryptography.__version__,
            "algorithms": ["ML-KEM-768", "ML-DSA-65", PROFILE], "checks": checks,
            "device_migration_assessed": False, "private_keys_saved": False}
