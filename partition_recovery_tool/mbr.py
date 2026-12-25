from __future__ import annotations

import struct
from typing import Iterable

from partition_recovery_tool.models import PartitionRecord, TableInfo

MBR_SIGNATURE = b"\x55\xaa"
PARTITION_ENTRY_OFFSET = 446
PARTITION_ENTRY_SIZE = 16
PARTITION_TABLE_COUNT = 4

MBR_TYPE_NAMES = {
    0x00: "Unused",
    0x01: "FAT12",
    0x04: "FAT16 <32M",
    0x05: "Extended",
    0x06: "FAT16",
    0x07: "HPFS/NTFS/exFAT",
    0x0B: "FAT32",
    0x0C: "FAT32 (LBA)",
    0x0E: "FAT16 (LBA)",
    0x0F: "Extended (LBA)",
    0x82: "Linux swap",
    0x83: "Linux",
    0x8E: "Linux LVM",
    0xA5: "FreeBSD",
    0xAF: "macOS HFS/HFS+",
    0xEE: "GPT Protective",
    0xEF: "EFI System",
}


def parse_mbr(sector0: bytes) -> TableInfo:
    warnings: list[str] = []
    if len(sector0) < 512:
        return TableInfo(
            scheme="MBR",
            is_valid=False,
            source="primary",
            description="Sector 0 is smaller than 512 bytes",
            warnings=["Disk image appears truncated"],
        )

    has_signature = sector0[510:512] == MBR_SIGNATURE
    if not has_signature:
        warnings.append("MBR signature 0x55AA is missing")

    partitions: list[PartitionRecord] = []
    for index in range(PARTITION_TABLE_COUNT):
        offset = PARTITION_ENTRY_OFFSET + (index * PARTITION_ENTRY_SIZE)
        entry = sector0[offset : offset + PARTITION_ENTRY_SIZE]
        boot_flag, _, part_type, _, start_lba, size_lba = struct.unpack("<B3sB3sII", entry)
        if part_type == 0 and start_lba == 0 and size_lba == 0:
            continue
        notes: list[str] = []
        status = "active"
        if part_type == 0 and (start_lba != 0 or size_lba != 0):
            status = "corrupt"
            notes.append("Partition entry has empty type but non-zero addressing fields")
        if size_lba == 0:
            status = "corrupt"
            notes.append("Partition entry has zero size")
        partitions.append(
            PartitionRecord(
                index=index + 1,
                start_lba=start_lba,
                size_lba=size_lba,
                partition_type=f"0x{part_type:02X} {MBR_TYPE_NAMES.get(part_type, 'Unknown')}",
                filesystem="Unknown",
                source="MBR",
                confidence=1.0 if has_signature else 0.7,
                bootable=boot_flag == 0x80,
                status=status,
                notes=notes,
            )
        )

    protective = any(partition.partition_type.startswith("0xEE") for partition in partitions)
    description = "Protective MBR found for a GPT disk" if protective else "Master Boot Record parsed"
    return TableInfo(
        scheme="MBR",
        is_valid=has_signature,
        source="primary",
        description=description,
        partitions=partitions,
        warnings=warnings,
        metadata={"protective_mbr": protective},
    )


def build_mbr_sector(
    original_sector0: bytes,
    partitions: Iterable[PartitionRecord],
    boot_code: bytes | None = None,
) -> bytes:
    sector = bytearray(512)
    source_boot_code = boot_code if boot_code is not None else original_sector0[:446]
    sector[: min(len(source_boot_code), 446)] = source_boot_code[:446]

    for index, partition in enumerate(list(partitions)[:PARTITION_TABLE_COUNT]):
        type_code = _extract_type_code(partition.partition_type)
        boot_flag = 0x80 if partition.bootable else 0x00
        entry = struct.pack(
            "<B3sB3sII",
            boot_flag,
            b"\x00\x02\x00",
            type_code,
            b"\x00\x02\x00",
            partition.start_lba,
            partition.size_lba,
        )
        offset = PARTITION_ENTRY_OFFSET + (index * PARTITION_ENTRY_SIZE)
        sector[offset : offset + PARTITION_ENTRY_SIZE] = entry

    sector[510:512] = MBR_SIGNATURE
    return bytes(sector)


def _extract_type_code(partition_type: str) -> int:
    token = partition_type.split()[0]
    if token.startswith("0x"):
        return int(token, 16)
    return 0x07
