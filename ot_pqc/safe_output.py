"""Complete-before-publication outputs; existing user files are never replaced."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path, PureWindowsPath
import secrets
import stat
import sys
from contextlib import contextmanager
from dataclasses import dataclass


class OutputError(ValueError):
    pass


def _identity(info):
    return info.st_dev, info.st_ino


def _regular(info):
    return stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400


def _path(path):
    value = os.fspath(path)
    if not value or not Path(value).name:
        raise OutputError("Output needs an explicit filename")
    # Reject ADS/device/trailing-dot aliases on Windows; do not silently normalize them.
    if sys.platform == "win32":
        windows = PureWindowsPath(value)
        if windows.drive and not windows.root:
            raise OutputError("Drive-relative output paths are unsupported")
        if windows.anchor.startswith("\\\\"):
            raise OutputError("Output supports local drive paths, not UNC/device namespaces")
        reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1,10)),
                    *(f"LPT{i}" for i in range(1,10))}
        for part in windows.parts[1:] if windows.anchor else windows.parts:
            if part not in (".", "..") and (":" in part or part.endswith((" ", "."))
                    or part.split(".")[0].upper() in reserved):
                raise OutputError("Output path contains a Windows stream/device alias")
    return Path(os.path.abspath(value))


class _Windows:
    """Keep directory ancestors open without write/delete sharing while publishing."""
    def __init__(self):
        from ctypes import wintypes as w
        self.w = w
        self.kernel = k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.argtypes = [w.LPCWSTR,w.DWORD,w.DWORD,ctypes.c_void_p,w.DWORD,w.DWORD,w.HANDLE]
        k.CreateFileW.restype = w.HANDLE
        k.GetFileInformationByHandle.argtypes = [w.HANDLE,ctypes.c_void_p]
        k.GetFileInformationByHandle.restype = w.BOOL
        k.CloseHandle.argtypes = [w.HANDLE]
        k.CloseHandle.restype = w.BOOL
        class Info(ctypes.Structure):
            _fields_ = [("attributes",w.DWORD),("created",w.FILETIME),("accessed",w.FILETIME),
                        ("written",w.FILETIME),("volume",w.DWORD),("size_high",w.DWORD),
                        ("size_low",w.DWORD),("links",w.DWORD),("index_high",w.DWORD),("index_low",w.DWORD)]
        self.Info = Info

    def open(self, path, *, directory):
        flags = 0x00200000 | (0x02000000 if directory else 0)  # open reparse point, backup semantics
        handle = self.kernel.CreateFileW(str(path), 0 if directory else 0x80000000,
                                        1, None, 3, flags, None)  # share read only, OPEN_EXISTING
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        info = self.Info()
        if not self.kernel.GetFileInformationByHandle(handle, ctypes.byref(info)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.kernel.CloseHandle(handle)
            raise error
        if bool(info.attributes & 0x10) != directory or info.attributes & 0x400:
            self.kernel.CloseHandle(handle)
            raise OutputError("Output path contains a reparse point or unexpected file type")
        return handle


class _Parent:
    def __init__(self, path, *, create_parents=False):
        self.path = _path(path)
        self.fd = None
        self.handles = []
        self.windows = None
        self.create_parents = create_parents

    def __enter__(self):
        try:
            if sys.platform == "linux":
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                self.fd = os.open(self.path.anchor, flags)
                for part in self.path.parent.parts[1:]:
                    try:
                        child = os.open(part, flags, dir_fd=self.fd)
                    except FileNotFoundError:
                        if not self.create_parents:
                            raise
                        os.mkdir(part,0o700,dir_fd=self.fd)
                        child = os.open(part,flags,dir_fd=self.fd)
                    os.close(self.fd)
                    self.fd = child
                self.parent_identity = _identity(os.fstat(self.fd))
            elif sys.platform == "win32":
                self.windows = _Windows()
                current = Path(self.path.anchor)
                self.handles.append(self.windows.open(current, directory=True))
                for part in self.path.parent.parts[1:]:
                    current = current / part
                    try:
                        handle=self.windows.open(current,directory=True)
                    except FileNotFoundError:
                        if not self.create_parents:
                            raise
                        os.mkdir(current)
                        handle=self.windows.open(current,directory=True)
                    self.handles.append(handle)
                self.parent_identity = _identity(os.stat(self.path.parent, follow_symlinks=False))
            else:
                raise OutputError("Safe output supports Windows and Linux only")
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def __exit__(self, *_):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        for handle in reversed(self.handles):
            self.windows.kernel.CloseHandle(handle)
        self.handles.clear()

    def _name(self, name):
        return self.path.parent / name if self.fd is None else name

    def _kwargs(self):
        return {} if self.fd is None else {"dir_fd":self.fd}

    def current(self):
        info = os.stat(self.path.parent, follow_symlinks=False)
        if (not stat.S_ISDIR(info.st_mode) or getattr(info,"st_file_attributes",0)&0x400
                or _identity(info) != self.parent_identity):
            raise OutputError("Output parent changed during preparation")

    def stat(self, name):
        try:
            return os.stat(self._name(name), follow_symlinks=False, **self._kwargs())
        except FileNotFoundError:
            return None

    def create(self, name):
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_BINARY",0)
        return os.open(self._name(name),flags,0o600,**self._kwargs())

    def link(self, source, target):
        kwargs = {} if self.fd is None else {"src_dir_fd":self.fd,"dst_dir_fd":self.fd}
        try:
            os.link(self._name(source),self._name(target),follow_symlinks=False,**kwargs)
        except (NotImplementedError,AttributeError) as exc:
            raise OutputError("Filesystem cannot atomically publish a new output") from exc

    def replace(self, source, target):
        kwargs = {} if self.fd is None else {"src_dir_fd":self.fd,"dst_dir_fd":self.fd}
        os.replace(self._name(source),self._name(target),**kwargs)

    def unlink_owned(self, name, identity):
        info = self.stat(name)
        if info is not None and _regular(info) and _identity(info)==identity:
            os.unlink(self._name(name),**self._kwargs())

    def open_read(self, name):
        if self.fd is not None:
            return os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=self.fd)
        import msvcrt
        handle = self.windows.open(self._name(name),directory=False)
        try:
            return msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
        except BaseException:
            self.windows.kernel.CloseHandle(handle)
            raise


@dataclass(frozen=True)
class _Owned:
    file_identity: tuple
    parent_identity: tuple


def _check(parent, expected):
    info = parent.stat(parent.path.name)
    if expected is None:
        if info is not None:
            raise OutputError("Output already exists; choose a new filename")
    elif (info is None or not _regular(info) or info.st_nlink != 1
          or _identity(info)!=expected.file_identity or parent.parent_identity!=expected.parent_identity):
        raise OutputError("Managed checkpoint changed or became linked; stopping output update")


def check_new_output(path):
    with _Parent(path) as parent:
        _check(parent,None)


def check_output_directory(path):
    directory=_path(Path(path)/".ot-pqc-directory-check").parent
    current=Path(directory.anchor)
    for part in directory.parts[1:]:
        current=current/part
        try:
            info=current.lstat()
        except FileNotFoundError:
            break
        if not stat.S_ISDIR(info.st_mode) or getattr(info,"st_file_attributes",0)&0x400:
            raise OutputError("Output directory contains a link/reparse point or non-directory")
    return directory


def create_run_directory(path):
    with _Parent(path,create_parents=True) as parent:
        os.mkdir(parent._name(parent.path.name),0o700,**parent._kwargs())


@contextmanager
def new_log(path):
    """Exclusive streaming log; unlike final JSON/ZIP, a failure may retain a partial log."""
    with _Parent(path) as parent:
        descriptor=parent.create(parent.path.name)
        with os.fdopen(descriptor,"wb") as stream:
            yield stream


def _write_all(stream, data):
    view = memoryview(data)
    while view:
        written = stream.write(view)
        if not written or written > len(view):
            raise OutputError("Incomplete output write")
        view = view[written:]


def publish_new(path, producer, *, _expected=None):
    """Write/flush/fsync a random sibling, then publish without replacing user files.

    Internal checkpoint replacement requires an identity created by OutputOwner.
    A filesystem without hard-link support fails closed for new publication.
    """
    with _Parent(path) as parent:
        _check(parent,_expected)
        temporary = ".ot-pqc-"+secrets.token_hex(16)+".tmp"
        descriptor = parent.create(temporary)
        identity = _identity(os.fstat(descriptor))
        try:
            with os.fdopen(descriptor,"w+b") as stream:
                descriptor = None
                producer(stream)
                stream.flush()
                os.fsync(stream.fileno())
                info = os.fstat(stream.fileno())
                if not _regular(info) or info.st_nlink != 1 or _identity(info)!=identity:
                    raise OutputError("Output staging file identity changed")
            # Close before publication so Windows file sharing does not block linking.
            staged = parent.stat(temporary)
            if staged is None or not _regular(staged) or _identity(staged)!=identity or staged.st_nlink != 1:
                raise OutputError("Output staging path changed")
            parent.current()
            _check(parent,_expected)
            if _expected is None:
                parent.link(temporary,parent.path.name)  # Atomic EEXIST, never overwrite.
            else:
                parent.replace(temporary,parent.path.name)  # Replaces the entry, never truncates a link target.
            return _Owned(identity,parent.parent_identity)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            parent.unlink_owned(temporary,identity)


def write_new(path, data):
    return publish_new(path,lambda stream:_write_all(stream,data))


class OutputOwner:
    """Only this run's published JSON/CSV checkpoints may be replaced."""
    def __init__(self):
        self._files = {}

    def write(self, path, data):
        key = _path(path)
        owned = publish_new(key,lambda stream:_write_all(stream,data),_expected=self._files.get(key))
        self._files[key] = owned


@contextmanager
def read_output(path):
    """Open one bounded, regular, unlinked output by handle for result packaging."""
    with _Parent(path) as parent:
        descriptor = parent.open_read(parent.path.name)
        try:
            before = os.fstat(descriptor)
            if not _regular(before) or before.st_nlink != 1:
                raise OutputError("Result packaging rejects linked/nonregular files")
            with os.fdopen(descriptor,"rb") as stream:
                descriptor = None
                yield stream
                after = os.fstat(stream.fileno())
                if (_identity(before),before.st_size,before.st_mtime_ns,before.st_ctime_ns) != (
                        _identity(after),after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                    raise OutputError("Output changed while building result ZIP")
        finally:
            if descriptor is not None:
                os.close(descriptor)
