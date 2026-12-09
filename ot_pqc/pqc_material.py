"""Strict standalone ML-KEM SubjectPublicKeyInfo shape recognition.
No claim of key validity, implementation, use, or PQC readiness.
"""
def _tlv(data, offset, tag):
    if offset + 2 > len(data) or data[offset] != tag:
        raise ValueError("tag")
    n = data[offset+1]
    start = offset+2
    if n & 128:
        count = n & 127
        if not 1 <= count <= 3 or start+count > len(data) or data[start] == 0:
            raise ValueError("length")
        n = int.from_bytes(data[start:start+count], "big")
        start += count
        if n < 128:
            raise ValueError("noncanonical")
    end = start+n
    if end > len(data):
        raise ValueError("truncated")
    return data[start:end], end

def recognize_mlkem_spki(data):
    if not 0 < len(data) <= 2048:
        return None
    try:
        outer, end = _tlv(data, 0, 0x30)
        if end != len(data):
            return None
        alg, pos = _tlv(outer, 0, 0x30)
        oid, end = _tlv(alg, 0, 6)
        if end != len(alg):
            return None
        mapping = {1: ("ML-KEM-512",800), 2: ("ML-KEM-768",1184), 3: ("ML-KEM-1024",1568)}
        if len(oid) != 9 or oid[:-1] != bytes.fromhex("6086480165030404") or oid[-1] not in mapping:
            return None
        name, size = mapping[oid[-1]]
        bits, end = _tlv(outer, pos, 3)
        if end != len(outer) or len(bits) != size+1 or bits[0] != 0:
            return None
        # FIPS 203 modulus check: each packed 12-bit coefficient must be < q.
        packed = bits[1:-32]
        canonical = all((packed[i] | ((packed[i+1] & 15) << 8)) < 3329
                        and ((packed[i+1] >> 4) | (packed[i+2] << 4)) < 3329
                        for i in range(0, len(packed), 3))
        return {"encoding_modulus_check_passed":canonical,
                "algorithm":name,"oid":"2.16.840.1.101.3.4.4."+str(oid[-1]),
                "evidence_role":"standalone_spki_structure_candidate",
                "public_key_bytes":size,"key_validated":False,"runtime_use_verified":False}
    except ValueError:
        return None


def recognize_mldsa_spki(data):
    """Recognize standalone ML-DSA public-key structure, not signature validity."""
    if not 0 < len(data) <= 4096:
        return None
    try:
        outer, end = _tlv(data, 0, 0x30)
        if end != len(data):
            return None
        alg, pos = _tlv(outer, 0, 0x30)
        oid, end = _tlv(alg, 0, 6)
        mapping = {17: ("ML-DSA-44", 1312), 18: ("ML-DSA-65", 1952),
                   19: ("ML-DSA-87", 2592)}
        if end != len(alg) or len(oid) != 9 or oid[:-1] != bytes.fromhex("6086480165030403") or oid[-1] not in mapping:
            return None
        name, size = mapping[oid[-1]]
        bits, end = _tlv(outer, pos, 3)
        if end != len(outer) or len(bits) != size + 1 or bits[0] != 0:
            return None
        return {"algorithm": name, "oid": "2.16.840.1.101.3.4.3." + str(oid[-1]),
                "evidence_role": "standalone_spki_structure_candidate",
                "public_key_bytes": size, "key_validated": False,
                "signature_verified": False, "runtime_use_verified": False}
    except ValueError:
        return None


def recognize_slhdsa_spki(data):
    """Recognize pure SLH-DSA standalone SPKI shape; not key or signature validity."""
    if not 0 < len(data) <= 128:
        return None
    try:
        outer, end = _tlv(data, 0, 0x30)
        if end != len(data):
            return None
        alg, pos = _tlv(outer, 0, 0x30)
        oid, end = _tlv(alg, 0, 6)
        if end != len(alg) or len(oid) != 9 or oid[:-1] != bytes.fromhex("6086480165030403"):
            return None
        variants = ("128s", "128f", "192s", "192f", "256s", "256f")
        index = oid[-1] - 20
        if not 0 <= index < 12:
            return None
        variant = variants[index % 6]
        family = "SHA2" if index < 6 else "SHAKE"
        size = {"128": 32, "192": 48, "256": 64}[variant[:-1]]
        bits, end = _tlv(outer, pos, 3)
        if end != len(outer) or len(bits) != size + 1 or bits[0] != 0:
            return None
        return {"algorithm": "SLH-DSA-" + family + "-" + variant,
                "oid": "2.16.840.1.101.3.4.3." + str(oid[-1]),
                "evidence_role": "standalone_spki_structure_candidate",
                "public_key_bytes": size, "key_validated": False,
                "signature_verified": False, "runtime_use_verified": False}
    except ValueError:
        return None
