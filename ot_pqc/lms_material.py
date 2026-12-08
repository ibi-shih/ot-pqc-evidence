"""Bounded raw LMS/HSS public key candidates; RFC 8554 and RFC 9858."""
def recognize_lms_public_key(data: bytes):
    if len(data) not in (48,56):
        return None
    lms, ots = int.from_bytes(data[:4],"big"), int.from_bytes(data[4:8],"big")
    if not 5 <= lms <= 24 or not 1 <= ots <= 16:
        return None
    group, h = divmod(lms-5,5)
    ogroup, w = divmod(ots-1,4)
    name,n = (("SHA-256",32),("SHA-256",24),("SHAKE256",32),("SHAKE256",24))[group]
    if group != ogroup or len(data) != 24+n:
        return None
    return {"algorithm":"LMS","lms_type":lms,"lmots_type":ots,"hash":name,
            "hash_bytes":n,"tree_height":(5,10,15,20,25)[h],
            "winternitz_width":(1,2,4,8)[w],
            "evidence_role":"raw_lms_public_key_structure_candidate",
            "key_validated":False,"signature_verified":False,
            "runtime_use_verified":False,"cnsa_compliance":"not_assessed"}

def recognize_hss_public_key(data: bytes):
    if len(data) not in (52,60):
        return None
    levels = int.from_bytes(data[:4],"big")
    if not 1 <= levels <= 8:
        return None
    root = recognize_lms_public_key(data[4:])
    if root is None:
        return None
    return {"algorithm":"HSS","levels":levels,"root_lms":root,
            "evidence_role":"raw_hss_public_key_structure_candidate",
            "key_validated":False,"signature_verified":False,
            "runtime_use_verified":False,"cnsa_compliance":"not_assessed"}
