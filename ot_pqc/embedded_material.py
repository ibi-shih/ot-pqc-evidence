"""Bounded embedded DER SPKI candidate search. No execution or recursive extraction."""
import hashlib
from .cnsa_policy import screen_cnsa_parameter
from .pqc_material import recognize_mlkem_spki, recognize_mldsa_spki, recognize_slhdsa_spki

def locate_pqc_material(data: bytes):
    limit = 8 * 1024 * 1024
    buf = data[:limit]
    pos = attempts = 0
    hits = []
    while attempts < 100000 and len(hits) < 256:
        start = buf.find(b"\x30", pos)
        if start < 0:
            pos = len(buf)
            break
        pos = start + 1
        attempts += 1
        if start + 2 > len(buf):
            continue
        n = buf[start+1]
        header = 2
        if n & 128:
            count = n & 127
            if not 1 <= count <= 2 or start+2+count > len(buf):
                continue
            n = int.from_bytes(buf[start+2:start+2+count], "big")
            header += count
        end = start + header + n
        if end > len(buf) or header+n > 4096:
            continue
        candidate = buf[start:end]
        evidence = recognize_mlkem_spki(candidate) or recognize_mldsa_spki(candidate) or recognize_slhdsa_spki(candidate)
        if evidence:
            hits.append({"offset":start,"length":len(candidate),"sha256":hashlib.sha256(candidate).hexdigest(),"evidence":evidence,"cnsa_parameter_screen":screen_cnsa_parameter(evidence["algorithm"])})
    return {"candidates":hits,"input_bytes":len(data),"search_window_bytes":len(buf),"searched_through_offset":pos,"complete":pos >= len(data) and attempts < 100000 and len(hits) < 256,"attempts":attempts}
