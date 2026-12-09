"""OS process budgets. These do not restrict filesystem/network privileges."""

from __future__ import annotations

import ctypes
import math
import os
import signal
import sys
from contextlib import contextmanager
from dataclasses import dataclass


@dataclass(frozen=True)
class WorkerLimits:
    wall_seconds: float = 120
    cpu_seconds: int = 60
    memory_mib: int = 512

    def validate(self):
        if (type(self.wall_seconds) not in (int, float) or not math.isfinite(self.wall_seconds)
                or not 0.1 <= self.wall_seconds <= 600
                or type(self.cpu_seconds) is not int or not 1 <= self.cpu_seconds <= 300
                or type(self.memory_mib) is not int or not 64 <= self.memory_mib <= 1024):
            raise ValueError("Worker limits require wall 0.1..600 s, CPU 1..300 s, memory 64..1024 MiB")
        return self

    @property
    def memory_bytes(self):
        return self.memory_mib * 1024 * 1024


@contextmanager
def readonly_snapshot(snapshot):
    """Duplicate the private capture read-only, never reopen the source path."""
    source = snapshot.stream._fileno()
    descriptor = None
    if sys.platform == "win32":
        import msvcrt
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        kernel.DuplicateHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE,
                                          ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
                                          wintypes.BOOL, wintypes.DWORD]
        kernel.DuplicateHandle.restype = wintypes.BOOL
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        current, duplicate = kernel.GetCurrentProcess(), wintypes.HANDLE()
        if not kernel.DuplicateHandle(current, msvcrt.get_osfhandle(source), current,
                                      ctypes.byref(duplicate), 0x120089, False, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            descriptor = msvcrt.open_osfhandle(duplicate.value, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            kernel.CloseHandle(duplicate)
            raise
    elif sys.platform == "linux":
        descriptor = os.open(f"/proc/self/fd/{source}", os.O_RDONLY | os.O_CLOEXEC)
    else:
        raise OSError("Resource-limited firmware workers support Windows and Linux only")
    try:
        original, copied = os.fstat(source), os.fstat(descriptor)
        if (original.st_dev, original.st_ino, original.st_size) != (copied.st_dev, copied.st_ino, copied.st_size):
            raise OSError("Private snapshot handle identity mismatch")
        with os.fdopen(descriptor, "rb", buffering=0) as stream:
            descriptor = None
            stream.seek(0)
            yield stream
    finally:
        if descriptor is not None:
            os.close(descriptor)


def apply_child_limits(limits):
    """Called in trusted child startup before the parser gate opens."""
    if sys.platform == "linux":
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 1))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        return "linux_rlimit"
    if sys.platform == "win32":
        return "windows_job"  # Parent must attach the job before releasing the gate.
    raise OSError("Unsupported worker limit backend")


class LinuxController:
    backend = "linux_rlimit"
    memory_kind = "RLIMIT_AS_virtual_address_space"
    rss_source = "proc_status_VmHWM_and_VmRSS"
    cpu_kind = "RLIMIT_CPU_plus_sampled_user_and_kernel"

    def __init__(self, process, limits):
        self.process = process
        self.ticks = os.sysconf("SC_CLK_TCK")

    def sample(self):
        try:
            with open(f"/proc/{self.process.pid}/stat", encoding="ascii") as handle:
                values = handle.read(8192).rsplit(")", 1)[1].split()
            with open(f"/proc/{self.process.pid}/status", encoding="ascii") as handle:
                fields = {line.split(":", 1)[0]: line.split(":", 1)[1].strip()
                          for line in handle.read(65536).splitlines() if ":" in line}
            rss = int(fields.get("VmRSS", "0 kB").split()[0]) * 1024
            peak = int(fields.get("VmHWM", "0 kB").split()[0]) * 1024
            return (int(values[11]) + int(values[12])) / self.ticks, rss, peak
        except FileNotFoundError:
            if self.process.poll() is not None:
                return None
            raise

    def terminate(self):
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def close(self):
        pass


class WindowsController:
    """Job memory is committed bytes; RSS is measured separately using PSAPI."""
    backend = "windows_job"
    memory_kind = "JobObject_process_committed_memory"
    rss_source = "GetProcessMemoryInfo_WorkingSetSize_and_PeakWorkingSetSize"
    cpu_kind = "JobObject_user_time_plus_sampled_user_and_kernel"

    def __init__(self, process, limits):
        from ctypes import wintypes as w
        self.process, self.job, self.handle = process, None, None
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.psapi = ctypes.WinDLL("psapi", use_last_error=True)

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                        ("PerJobUserTimeLimit", ctypes.c_longlong), ("LimitFlags", w.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", w.DWORD), ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]

        class IO(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in
                        ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                         "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class Extended(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", IO),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

        class Memory(ctypes.Structure):
            _fields_ = [("cb", w.DWORD), ("PageFaultCount", w.DWORD)] + [
                (name, ctypes.c_size_t) for name in
                ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                 "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]

        self.Memory, self.FILETIME = Memory, w.FILETIME
        self.k.CreateJobObjectW.argtypes = [ctypes.c_void_p, w.LPCWSTR]
        self.k.CreateJobObjectW.restype = w.HANDLE
        self.k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
        self.k.OpenProcess.restype = w.HANDLE
        self.k.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
        self.k.QueryInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.c_void_p]
        self.k.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
        self.k.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
        self.k.CloseHandle.argtypes = [w.HANDLE]
        self.k.GetProcessTimes.argtypes = [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4
        self.psapi.GetProcessMemoryInfo.argtypes = [w.HANDLE, ctypes.POINTER(Memory), w.DWORD]
        try:
            self.job = self.k.CreateJobObjectW(None, None)
            self._check(self.job)
            settings = Extended()
            flags = 0x2000 | 0x100 | 0x8 | 0x2  # kill-on-close, process memory/count/time
            settings.BasicLimitInformation.LimitFlags = flags
            settings.BasicLimitInformation.ActiveProcessLimit = 1
            settings.BasicLimitInformation.PerProcessUserTimeLimit = limits.cpu_seconds * 10000000
            settings.ProcessMemoryLimit = limits.memory_bytes
            self._check(self.k.SetInformationJobObject(self.job, 9, ctypes.byref(settings), ctypes.sizeof(settings)))
            self.handle = self.k.OpenProcess(0x100 | 0x1 | 0x400 | 0x10, False, process.pid)
            self._check(self.handle)
            self._check(self.k.AssignProcessToJobObject(self.job, self.handle))
            verified = Extended()
            self._check(self.k.QueryInformationJobObject(self.job, 9, ctypes.byref(verified), ctypes.sizeof(verified), None))
            if (verified.BasicLimitInformation.LimitFlags & flags != flags
                    or verified.ProcessMemoryLimit != limits.memory_bytes
                    or verified.BasicLimitInformation.ActiveProcessLimit != 1):
                raise OSError("Job Object limits were not retained")
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _check(value):
        if not value:
            raise ctypes.WinError(ctypes.get_last_error())

    def sample(self):
        created, ended, kernel, user = (self.FILETIME() for _ in range(4))
        self._check(self.k.GetProcessTimes(self.handle, ctypes.byref(created), ctypes.byref(ended),
                                          ctypes.byref(kernel), ctypes.byref(user)))
        cpu = sum((x.dwHighDateTime << 32) | x.dwLowDateTime for x in (kernel, user)) / 10000000
        memory = self.Memory()
        memory.cb = ctypes.sizeof(memory)
        if not self.psapi.GetProcessMemoryInfo(self.handle, ctypes.byref(memory), memory.cb):
            if self.process.poll() is not None:
                return cpu, 0, 0
            self._check(False)
        return cpu, memory.WorkingSetSize, memory.PeakWorkingSetSize

    def terminate(self):
        if self.job:
            self.k.TerminateJobObject(self.job, 1)

    def close(self):
        if self.job:
            self.k.CloseHandle(self.job)  # KILL_ON_JOB_CLOSE also handles parent shutdown.
            self.job = None
        if self.handle:
            self.k.CloseHandle(self.handle)
            self.handle = None


def controller_for(process, limits):
    if sys.platform == "win32":
        return WindowsController(process, limits)
    if sys.platform == "linux":
        return LinuxController(process, limits)
    raise OSError("No supported OS resource controller")
