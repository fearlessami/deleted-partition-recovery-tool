from __future__ import annotations

from partition_recovery_tool.disk import image_size, total_sectors
from partition_recovery_tool.models import PartitionRecord

BOOT_SIGNATURES = [
    ("NTFS", b"NTFS    ", 3, "0x07 HPFS/NTFS/exFAT", 0.96),
    ("exFAT", b"EXFAT   ", 3, "0x07 HPFS/NTFS/exFAT", 0.94),
    ("FAT32", b"FAT32   ", 82, "0x0C FAT32 (LBA)", 0.93),
    ("FAT16", b"FAT16   ", 54, "0x06 FAT16", 0.90),
]


def scan_for_partitions(
    image_path: str,
    sector_size: int,
    *,
    chunk_size: int = 4 * 1024 * 1024,
    alignment_lba: int = 2048,
    scan_limit_bytes: int | None = None,
) -> list[PartitionRecord]:
    disk_sectors = total_sectors(image_path, sector_size)
    source_size = image_size(image_path)
    effective_scan_size = source_size if scan_limit_bytes is None else min(source_size, max(scan_limit_bytes, sector_size))
    effective_scan_sectors = max(effective_scan_size // sector_size, 1)
    candidates: dict[int, PartitionRecord] = {}

    with open(image_path, "rb") as handle:
        overlap = 4096
        offset = 0
        while offset < effective_scan_size:
            handle.seek(offset)
            blob = handle.read(chunk_size + overlap)
            if not blob:
                break
            for filesystem, marker, marker_offset, type_code, confidence in BOOT_SIGNATURES:
                start = 0
                while True:
                    found = blob.find(marker, start)
                    if found == -1:
                        break
                    absolute = offset + found
                    partition_offset = absolute - marker_offset
                    if partition_offset >= 0 and partition_offset % sector_size == 0:
                        start_lba = partition_offset // sector_size
                        if start_lba not in candidates:
                            candidates[start_lba] = PartitionRecord(
                                index=None,
                                start_lba=start_lba,
                                size_lba=0,
                                partition_type=type_code,
                                filesystem=filesystem,
                                source="Signature scan",
                                confidence=confidence,
                                notes=[f"{filesystem} boot record signature found at byte offset {absolute}"],
                            )
                    start = found + 1
            offset += chunk_size

        for start_lba in range(0, effective_scan_sectors, alignment_lba):
            handle.seek(start_lba * sector_size)
            probe = handle.read(max(2048, sector_size))
            if len(probe) >= 1082 and probe[1080:1082] == b"\x53\xef" and start_lba not in candidates:
                candidates[start_lba] = PartitionRecord(
                    index=None,
                    start_lba=start_lba,
                    size_lba=0,
                    partition_type="0x83 Linux",
                    filesystem="EXT",
                    source="Signature scan",
                    confidence=0.80,
                    notes=["EXT-family superblock magic found 1024 bytes from probable partition start"],
                )

    ordered = sorted(candidates.values(), key=lambda item: item.start_lba)
    for index, candidate in enumerate(ordered):
        next_start = ordered[index + 1].start_lba if index + 1 < len(ordered) else min(disk_sectors, effective_scan_sectors)
        gap = max(next_start - candidate.start_lba, 0)
        if candidate.start_lba == 0:
            candidate.notes.append("Starts at LBA 0, so treat this hit with caution")
        candidate.size_lba = gap if gap > 0 else alignment_lba
        if gap == 0:
            candidate.confidence = min(candidate.confidence, 0.70)
            candidate.notes.append("Estimated size fallback was used because no following boundary was found")

    return ordered
