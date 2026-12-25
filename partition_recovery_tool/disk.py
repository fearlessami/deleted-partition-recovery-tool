from __future__ import annotations

import os
import platform
import shutil
import struct
from pathlib import Path


def image_size(path: str | os.PathLike[str]) -> int:
    resolved = os.fspath(path)
    errors: list[Exception] = []
    is_windows_raw_disk = os.name == "nt" and resolved.startswith("\\\\.\\")
    is_linux_block_device = platform.system().lower() == "linux" and resolved.startswith("/dev/")

    try:
        stat_size = Path(resolved).stat().st_size
        if stat_size > 0:
            return stat_size
    except OSError as exc:
        errors.append(exc)

    # On raw devices, seek-to-end may block or fail unexpectedly.
    # Try platform-native size ioctls first to avoid UI hangs.
    if is_windows_raw_disk:
        size = _windows_raw_disk_size(resolved)
        if size > 0:
            return size
    elif is_linux_block_device:
        size = _linux_block_device_size(resolved)
        if size > 0:
            return size

    try:
        with open(resolved, "rb", buffering=0) as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
        if size > 0:
            return size
    except OSError as exc:
        errors.append(exc)

    if os.name == "nt" and not is_windows_raw_disk:
        size = _windows_raw_disk_size(resolved)
        if size > 0:
            return size
    elif platform.system().lower() == "linux" and not is_linux_block_device:
        size = _linux_block_device_size(resolved)
        if size > 0:
            return size

    permission_error = next((error for error in errors if isinstance(error, PermissionError)), None)
    if permission_error is not None:
        raise PermissionError(
            f"Permission denied while opening source: {resolved}. "
            "Run with elevated privileges for live-disk analysis."
        ) from permission_error

    not_found_error = next((error for error in errors if isinstance(error, FileNotFoundError)), None)
    if not_found_error is not None:
        raise FileNotFoundError(f"Source not found: {resolved}") from not_found_error

    raise ValueError(f"Could not determine a positive size for source: {resolved}")


def total_sectors(path: str | os.PathLike[str], sector_size: int) -> int:
    size = image_size(path)
    return size // sector_size


def read_sector(handle, lba: int, sector_size: int) -> bytes:
    handle.seek(lba * sector_size)
    return handle.read(sector_size)


def read_at(handle, offset: int, size: int) -> bytes:
    handle.seek(offset)
    return handle.read(size)


def write_at(handle, offset: int, data: bytes) -> None:
    handle.seek(offset)
    handle.write(data)


def copy_image(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def default_live_disk_path(system_name: str | None = None) -> str:
    system = (system_name or platform.system()).lower()
    if system == "windows":
        return r"\\.\PhysicalDrive0"
    if system == "linux":
        return "/dev/sda"
    if system == "darwin":
        return "/dev/disk0"
    raise ValueError(f"Unsupported operating system for default live disk path: {system_name or platform.system()}")


def _windows_raw_disk_size(path: str) -> int:
    if not path.startswith("\\\\.\\"):
        return 0
    try:
        import ctypes
        from ctypes import wintypes
    except Exception:
        return 0

    kernel32 = ctypes.windll.kernel32
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE

    device_io = kernel32.DeviceIoControl
    device_io.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    device_io.restype = wintypes.BOOL

    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL

    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3
    IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    handle = create_file(
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if handle == INVALID_HANDLE_VALUE:
        return 0

    try:
        length = ctypes.c_longlong(0)
        returned = wintypes.DWORD(0)
        ok = device_io(
            handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            None,
            0,
            ctypes.byref(length),
            ctypes.sizeof(length),
            ctypes.byref(returned),
            None,
        )
        return int(length.value) if ok else 0
    finally:
        close_handle(handle)


def _linux_block_device_size(path: str) -> int:
    BLKGETSIZE64 = 0x80081272
    try:
        import fcntl
    except Exception:
        return 0

    try:
        with open(path, "rb", buffering=0) as handle:
            data = fcntl.ioctl(handle.fileno(), BLKGETSIZE64, b"\x00" * 8)
            if len(data) >= 8:
                return int(struct.unpack("<Q", data[:8])[0])
    except OSError:
        return 0
    return 0
