"""Conservative signature hints, not structural validation."""
def detect_header(data: bytes) -> str:
    signatures = (
        (b"Rar!\x1a\x07\x01\x00", "rar5"),
        (b"Rar!\x1a\x07\x00", "rar4"),
        (b"7z\xbc\xaf\x27\x1c", "7z"),
        (b"\x1f\x8b", "gzip"),
        (b"\xfd7zXZ\x00", "xz"),
        (b"\x7fELF", "elf"),
        (b"MZ", "mz"),
        (b"\x27\x05\x19\x56", "uimage"),
        (b"UBI#", "ubi"),
        (b"hsqs", "squashfs"),
        (b"PK\x03\x04", "zip"),
        (b"PK\x05\x06", "zip"),
    )
    for signature, name in signatures:
        if data.startswith(signature):
            return name
    if data[257:262] == b"ustar":
        return "tar"
    if data[40:44] == b"_FVH":
        return "uefi_fv_candidate"
    line = data.split(b"\n", 1)[0].strip()
    if line.startswith(b":"):
        try:
            record = bytes.fromhex(line[1:].decode("ascii"))
            if len(record) >= 5 and len(record) == record[0] + 5 and sum(record) % 256 == 0:
                return "intel_hex_candidate"
        except (ValueError, UnicodeError):
            pass
    return "unknown"
