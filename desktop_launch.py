"""Native desktop entry; a frozen onedir executable is also the bounded worker."""
import sys


def main():
    # Dispatch before importing Tk or cryptography; parser imports remain behind
    # the existing OS resource-limit gate. Only one fixed worker is accepted.
    if len(sys.argv) > 1 and sys.argv[1] == "-m":
        if sys.argv[2:3] != ["ot_pqc.firmware_worker"]:
            return 2
        if getattr(sys, "frozen", False) and sys.platform == "win32" and sys.stdin is None:
            import ctypes
            import io
            import msvcrt
            import os
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.GetStdHandle.argtypes = [ctypes.c_uint32]
            kernel.GetStdHandle.restype = ctypes.c_void_p
            handle = kernel.GetStdHandle(-10 & 0xFFFFFFFF)
            if not handle or handle == ctypes.c_void_p(-1).value:
                return 3
            descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            sys.stdin = io.TextIOWrapper(os.fdopen(descriptor, "rb", closefd=True))
        from ot_pqc.firmware_worker import main as worker
        return worker(sys.argv[3:])
    if sys.argv[1:] == ["--self-test"]:
        from desktop.smoke import main as smoke
        return smoke()
    if sys.argv[1:]:
        return 2
    from desktop.app import main as desktop
    return desktop()


if __name__ == "__main__":
    raise SystemExit(main())
