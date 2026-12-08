"""RFC 8391 raw public-key candidate parser, section 4.1 and table 7.
XMSS and XMSS-MT identifiers overlap; require trusted external family context.
"""
def recognize_xmss_public_key(data: bytes, *, family: str):
    if family != "XMSS" or len(data) not in (52, 68, 132):
        return None
    code = int.from_bytes(data[:4], "big")
    if not 1 <= code <= 21:
        return None
    group, index = divmod(code - 1, 3)
    hash_name, n = (("SHA2", 32), ("SHA2", 64), ("SHAKE", 32), ("SHAKE", 64), ("SHA2", 24), ("SHAKE256", 32), ("SHAKE256", 24))[group]
    height = (10, 16, 20)[index]
    if len(data) != 4 + 2*n:
        return None
    return {"algorithm": f"XMSS-{hash_name}_{height}_{n*8}",
            "parameter_id": code, "hash_bytes": n, "tree_height": height,
            "evidence_role": "contextual_raw_xmss_public_key_candidate",
            "key_validated": False, "signature_verified": False,
            "runtime_use_verified": False, "cnsa_compliance": "not_assessed"}
