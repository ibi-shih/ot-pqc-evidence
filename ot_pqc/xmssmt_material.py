"""RFC 8391 section 5.4, IANA registry and appendix C.
Raw identifiers overlap with XMSS; caller must establish family independently.
"""
def recognize_xmssmt_public_key(data: bytes, *, family: str):
    if family != "XMSS-MT" or len(data) not in (52, 68, 132):
        return None
    code = int.from_bytes(data[:4], "big")
    if not 1 <= code <= 56:
        return None
    group, index = divmod(code - 1, 8)
    hash_name, n = (("SHA2",32),("SHA2",64),("SHAKE",32),("SHAKE",64),("SHA2",24),("SHAKE256",32),("SHAKE256",24))[group]
    h, d = ((20,2),(20,4),(40,2),(40,4),(40,8),(60,3),(60,6),(60,12))[index]
    if len(data) != 4 + 2*n:
        return None
    return {"algorithm": f"XMSSMT-{hash_name}_{h}/{d}_{n*8}",
            "parameter_id": code, "hash_bytes": n, "tree_height": h,
            "layers": d, "subtree_height": h//d,
            "evidence_role": "contextual_raw_xmssmt_public_key_candidate",
            "key_validated": False, "signature_verified": False,
            "runtime_use_verified": False, "cnsa_compliance": "not_assessed"}
