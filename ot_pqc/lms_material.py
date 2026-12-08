"""RFC 8554 standalone LMS public key candidate recognition.
Raw type codes are not unique magic bytes; matches are weak structural evidence.
Only original SHA256/32 parameter sets are covered here.
"""
def recognize_lms_public_key(data: bytes):
    if len(data) != 56:
        return None
    lms_type = int.from_bytes(data[:4], "big")
    ots_type = int.from_bytes(data[4:8], "big")
    heights = {5: 5, 6: 10, 7: 15, 8: 20, 9: 25}
    widths = {1: 1, 2: 2, 3: 4, 4: 8}
    if lms_type not in heights or ots_type not in widths:
        return None
    return {
        "algorithm": "LMS",
        "lms_type": lms_type,
        "lmots_type": ots_type,
        "hash": "SHA-256",
        "hash_bytes": 32,
        "tree_height": heights[lms_type],
        "winternitz_width": widths[ots_type],
        "evidence_role": "raw_lms_public_key_structure_candidate",
        "key_validated": False,
        "signature_verified": False,
        "runtime_use_verified": False,
        "cnsa_compliance": "not_assessed",
    }
