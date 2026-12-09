"""Private, bounded byte capture for offline firmware inspection.

The operator's file is opened once and never used by a parser. Only the
private temporary copy is parsed. This is byte consistency, not authenticity,
an OS sandbox, secure erasure, or a defense against a privileged local process.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

from .scanner import ProbeError


_PATH_CTIME_COMPARABLE = os.name != "nt"


class _SnapshotReader:
    """Read-only parser view; do not let ZIP sniffing swallow storage errors."""

    def __init__(self, stream: BinaryIO):
        self.__stream = stream

    def read(self, size: int = -1) -> bytes:
        try:
            return self.__stream.read(size)
        except (OSError, ValueError) as exc:
            raise ProbeError(f"Firmware snapshot read failed: {exc}") from exc

    def seek(self, offset: int, whence: int = 0) -> int:
        try:
            return self.__stream.seek(offset, whence)
        except (OSError, ValueError) as exc:
            raise ProbeError(f"Firmware snapshot seek failed: {exc}") from exc

    def tell(self) -> int:
        try:
            return self.__stream.tell()
        except (OSError, ValueError) as exc:
            raise ProbeError(f"Firmware snapshot position failed: {exc}") from exc

    def seekable(self) -> bool:
        return True

    def _fileno(self) -> int:
        """Trusted supervisor only; parsers receive a separately reduced handle."""
        return self.__stream.fileno()


@dataclass(frozen=True)
class InputSnapshot:
    stream: _SnapshotReader
    head: bytes
    size: int
    sha256: str
    sha512: str


def _fingerprint(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns,
            getattr(info, "st_file_attributes", 0))


def _path_fingerprint(info: os.stat_result) -> tuple:
    # Windows lstat and fstat can give different meanings to ctime. Keep
    # ctime in same-API before/after checks; never equate it across APIs.
    # https://github.com/python/cpython/issues/157671
    values = _fingerprint(info)
    return values if _PATH_CTIME_COMPARABLE else values[:5] + (None,) + values[6:]


def _regular_file(info: os.stat_result) -> bool:
    # Windows junctions/symlinks and other leaf reparse points are excluded.
    return (stat.S_ISREG(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & 0x400)


@contextmanager
def capture_input(
    path: Path, *, file_limit: int, buffer_limit: int, chunk_size: int,
) -> Iterator[InputSnapshot]:
    """Capture once, checking descriptor identity and source metadata.

    Metadata checks reject observable changes while copying; they cannot prove
    that another writer never changed and restored bytes. The hashes always
    describe the captured bytes used for inspection, even in that case.
    Temporary storage can grow to file_limit and is closed on every exit.
    """
    descriptor = None
    try:
        before_path = path.lstat()
        if not _regular_file(before_path):
            raise ProbeError("Firmware input must be a regular file, not a symlink or reparse point")
        flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_CLOEXEC", 0))
        descriptor = os.open(path, flags)
        before = os.fstat(descriptor)
        if not _regular_file(before) or _path_fingerprint(before_path) != _path_fingerprint(before):
            fields = ("device", "inode", "mode", "size", "mtime_ns", "ctime_ns", "attributes")
            changes = [name for name, left, right in
                       zip(fields, _path_fingerprint(before_path), _path_fingerprint(before)) if left != right]
            raise ProbeError("Firmware changed before capture: " + ", ".join(changes))
        if not 0 < before.st_size <= file_limit:
            raise ProbeError("Firmware file must be nonempty and at most 1 GiB")

        with tempfile.TemporaryFile(mode="w+b") as private:
            h256, h512 = hashlib.sha256(), hashlib.sha512()
            size = 0
            head = bytearray()
            while chunk := os.read(descriptor, chunk_size):
                size += len(chunk)
                if size > file_limit or size > before.st_size:
                    raise ProbeError("Firmware grew beyond bounded capture size")
                if private.write(chunk) != len(chunk):
                    raise ProbeError("Firmware snapshot write was incomplete")
                h256.update(chunk)
                h512.update(chunk)
                if len(head) < buffer_limit:
                    head.extend(chunk[:buffer_limit - len(head)])
            after = os.fstat(descriptor)
            after_path = path.lstat()
            if (size != before.st_size or _fingerprint(before) != _fingerprint(after)
                    or _fingerprint(before_path) != _fingerprint(after_path)
                    or _path_fingerprint(after) != _path_fingerprint(after_path)):
                raise ProbeError("Firmware changed during capture")
            private.flush()
            private.seek(0)
            os.close(descriptor)
            descriptor = None
            yield InputSnapshot(_SnapshotReader(private), bytes(head), size,
                                h256.hexdigest(), h512.hexdigest())
    except (OSError, ValueError) as exc:
        raise ProbeError(f"Cannot safely capture or read firmware snapshot: {exc}") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
