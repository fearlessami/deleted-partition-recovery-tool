from __future__ import annotations

import struct
from pathlib import Path

from partition_recovery_tool.reporting import write_html_report, write_json_report
from partition_recovery_tool.recovery import analyze_image

SECTOR_SIZE = 512
TOTAL_SECTORS = 32768


def generate_demo_assets(output_dir: str) -> None:
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    valid_image = output_path / "sample_valid_mbr.img"
    corrupt_image = output_path / "sample_corrupt_mbr.img"
    _create_valid_mbr_image(valid_image)
    _create_corrupt_mbr_image(corrupt_image)

    for image in (valid_image, corrupt_image):
        analysis = analyze_image(str(image))
        write_json_report(analysis, str(output_path / f"{image.stem}_report.json"))
        write_html_report(analysis, str(output_path / f"{image.stem}_report.html"))


def _create_valid_mbr_image(path: Path) -> None:
    with open(path, "wb") as handle:
        handle.truncate(TOTAL_SECTORS * SECTOR_SIZE)

    ntfs_start = 2048
    fat32_start = 12288
    ntfs_size = 8192
    fat32_size = 8192

    sector0 = bytearray(512)
    _write_partition_entry(sector0, 0, False, 0x07, ntfs_start, ntfs_size)
    _write_partition_entry(sector0, 1, False, 0x0C, fat32_start, fat32_size)
    sector0[510:512] = b"\x55\xaa"

    with open(path, "r+b") as handle:
        handle.seek(0)
        handle.write(sector0)
        _write_ntfs_boot_sector(handle, ntfs_start)
        _write_fat32_boot_sector(handle, fat32_start)


def _create_corrupt_mbr_image(path: Path) -> None:
    with open(path, "wb") as handle:
        handle.truncate(TOTAL_SECTORS * SECTOR_SIZE)

    ntfs_start = 2048
    fat32_start = 12288
    ntfs_size = 8192
    fat32_size = 8192

    sector0 = bytearray(512)
    _write_partition_entry(sector0, 0, False, 0x00, ntfs_start, ntfs_size)
    _write_partition_entry(sector0, 1, False, 0x00, fat32_start, fat32_size)
    sector0[510:512] = b"\x55\xaa"

    with open(path, "r+b") as handle:
        handle.seek(0)
        handle.write(sector0)
        _write_ntfs_boot_sector(handle, ntfs_start)
        _write_fat32_boot_sector(handle, fat32_start)


def _write_partition_entry(sector0: bytearray, index: int, bootable: bool, part_type: int, start_lba: int, size_lba: int) -> None:
    offset = 446 + (index * 16)
    entry = struct.pack(
        "<B3sB3sII",
        0x80 if bootable else 0x00,
        b"\x00\x02\x00",
        part_type,
        b"\x00\x02\x00",
        start_lba,
        size_lba,
    )
    sector0[offset : offset + 16] = entry


def _write_ntfs_boot_sector(handle, start_lba: int) -> None:
    boot = bytearray(512)
    boot[0:3] = b"\xEB\x52\x90"
    boot[3:11] = b"NTFS    "
    boot[11:13] = struct.pack("<H", SECTOR_SIZE)
    boot[40:48] = struct.pack("<Q", 8192)
    boot[510:512] = b"\x55\xaa"
    handle.seek(start_lba * SECTOR_SIZE)
    handle.write(boot)


def _write_fat32_boot_sector(handle, start_lba: int) -> None:
    boot = bytearray(512)
    boot[0:3] = b"\xEB\x58\x90"
    boot[3:11] = b"MSDOS5.0"
    boot[11:13] = struct.pack("<H", SECTOR_SIZE)
    boot[82:90] = b"FAT32   "
    boot[510:512] = b"\x55\xaa"
    handle.seek(start_lba * SECTOR_SIZE)
    handle.write(boot)


if __name__ == "__main__":
    generate_demo_assets("demo_images")
