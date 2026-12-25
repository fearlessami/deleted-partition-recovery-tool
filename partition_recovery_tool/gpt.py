from __future__ import annotations

import binascii
import struct
import uuid

from partition_recovery_tool.models import PartitionRecord, TableInfo

GPT_HEADER_SIGNATURE = b"EFI PART"
GPT_MIN_HEADER_SIZE = 92
GPT_MIN_ENTRY_SIZE = 128
GPT_MAX_ENTRY_SIZE = 4096
GPT_MAX_ENTRY_COUNT = 16384
GPT_MAX_ENTRY_BYTES = 16 * 1024 * 1024
GPT_SYSTEM_GUIDS = {
    "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": ("Basic data", "Unknown"),
    "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": ("EFI System", "FAT32"),
    "0FC63DAF-8483-4772-8E79-3D69D8477DE4": ("Linux filesystem", "EXT"),
    "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC": ("Windows recovery", "NTFS"),
}


def parse_gpt(handle, sector_size: int, total_sectors: int, *, use_backup: bool = False) -> TableInfo:
    lba = total_sectors - 1 if use_backup else 1
    source = "backup" if use_backup else "primary"
    handle.seek(lba * sector_size)
    header = handle.read(sector_size)

    if len(header) < GPT_MIN_HEADER_SIZE or header[0:8] != GPT_HEADER_SIGNATURE:
        return TableInfo(
            scheme="GPT",
            is_valid=False,
            source=source,
            description=f"{source.capitalize()} GPT header is missing or invalid",
            warnings=[f"No valid GPT header at LBA {lba}"],
        )

    header_size = struct.unpack_from("<I", header, 12)[0]
    crc_window = min(max(header_size, GPT_MIN_HEADER_SIZE), len(header))
    stored_crc = struct.unpack_from("<I", header, 16)[0]
    header_for_crc = bytearray(header[:crc_window])
    header_for_crc[16:20] = b"\x00\x00\x00\x00"
    computed_crc = binascii.crc32(header_for_crc) & 0xFFFFFFFF

    current_lba = struct.unpack_from("<Q", header, 24)[0]
    backup_lba = struct.unpack_from("<Q", header, 32)[0]
    first_usable_lba = struct.unpack_from("<Q", header, 40)[0]
    last_usable_lba = struct.unpack_from("<Q", header, 48)[0]
    disk_guid = str(uuid.UUID(bytes_le=header[56:72])).upper()
    entries_start_lba = struct.unpack_from("<Q", header, 72)[0]
    num_entries = struct.unpack_from("<I", header, 80)[0]
    entry_size = struct.unpack_from("<I", header, 84)[0]
    entries_crc_stored = struct.unpack_from("<I", header, 88)[0]

    warnings: list[str] = []
    is_valid = True
    if header_size < GPT_MIN_HEADER_SIZE or header_size > sector_size:
        is_valid = False
        warnings.append("GPT header size field is out of expected bounds")
    if entry_size < GPT_MIN_ENTRY_SIZE or entry_size > GPT_MAX_ENTRY_SIZE or entry_size % 8 != 0:
        return TableInfo(
            scheme="GPT",
            is_valid=False,
            source=source,
            description=f"{source.capitalize()} GPT header has invalid partition-entry size",
            warnings=warnings + [f"Invalid GPT partition-entry size: {entry_size}"],
            metadata={
                "current_lba": current_lba,
                "backup_lba": backup_lba,
                "first_usable_lba": first_usable_lba,
                "last_usable_lba": last_usable_lba,
                "disk_guid": disk_guid,
                "entries_start_lba": entries_start_lba,
                "num_entries": num_entries,
                "entry_size": entry_size,
                "parsed_entry_count": 0,
            },
        )

    if num_entries <= 0:
        return TableInfo(
            scheme="GPT",
            is_valid=False,
            source=source,
            description=f"{source.capitalize()} GPT header has invalid partition-entry count",
            warnings=warnings + ["GPT partition-entry count is zero"],
            metadata={
                "current_lba": current_lba,
                "backup_lba": backup_lba,
                "first_usable_lba": first_usable_lba,
                "last_usable_lba": last_usable_lba,
                "disk_guid": disk_guid,
                "entries_start_lba": entries_start_lba,
                "num_entries": num_entries,
                "entry_size": entry_size,
                "parsed_entry_count": 0,
            },
        )

    if num_entries > GPT_MAX_ENTRY_COUNT:
        is_valid = False
        warnings.append(
            f"GPT partition-entry count ({num_entries}) is unusually large; parsing capped at {GPT_MAX_ENTRY_COUNT}"
        )

    parse_entry_count = min(num_entries, GPT_MAX_ENTRY_COUNT)
    requested_entries_bytes = parse_entry_count * entry_size
    if requested_entries_bytes > GPT_MAX_ENTRY_BYTES:
        capped_count = max(GPT_MAX_ENTRY_BYTES // entry_size, 1)
        parse_entry_count = min(parse_entry_count, capped_count)
        requested_entries_bytes = parse_entry_count * entry_size
        is_valid = False
        warnings.append("GPT partition-entry array is very large; parsed only a safe subset")

    total_bytes = total_sectors * sector_size
    entries_offset = entries_start_lba * sector_size
    if entries_offset >= total_bytes:
        return TableInfo(
            scheme="GPT",
            is_valid=False,
            source=source,
            description=f"{source.capitalize()} GPT entry-array location is outside disk bounds",
            warnings=warnings + ["GPT entry-array start LBA is out of bounds"],
            metadata={
                "current_lba": current_lba,
                "backup_lba": backup_lba,
                "first_usable_lba": first_usable_lba,
                "last_usable_lba": last_usable_lba,
                "disk_guid": disk_guid,
                "entries_start_lba": entries_start_lba,
                "num_entries": num_entries,
                "entry_size": entry_size,
                "parsed_entry_count": 0,
            },
        )

    readable_bytes = min(requested_entries_bytes, total_bytes - entries_offset)
    if readable_bytes < requested_entries_bytes:
        is_valid = False
        warnings.append("GPT entry-array extends beyond source bounds; read was truncated")

    handle.seek(entries_offset)
    entries_blob = handle.read(readable_bytes)
    entries_crc_computed = binascii.crc32(entries_blob) & 0xFFFFFFFF

    if computed_crc != stored_crc:
        is_valid = False
        warnings.append("GPT header CRC mismatch")
    if readable_bytes != num_entries * entry_size or entries_crc_computed != entries_crc_stored:
        is_valid = False
        warnings.append("GPT partition-entry array CRC mismatch")

    partitions: list[PartitionRecord] = []
    actual_entry_count = len(entries_blob) // entry_size
    for index in range(actual_entry_count):
        entry = entries_blob[index * entry_size : (index + 1) * entry_size]
        if not entry or entry[0:16] == b"\x00" * 16:
            continue
        type_guid = str(uuid.UUID(bytes_le=entry[0:16])).upper()
        unique_guid = str(uuid.UUID(bytes_le=entry[16:32])).upper()
        first_lba = struct.unpack_from("<Q", entry, 32)[0]
        last_lba = struct.unpack_from("<Q", entry, 40)[0]
        name = entry[56:128].decode("utf-16-le", errors="ignore").rstrip("\x00")
        type_name, filesystem = GPT_SYSTEM_GUIDS.get(type_guid, ("GPT partition", "Unknown"))
        partitions.append(
            PartitionRecord(
                index=index + 1,
                start_lba=first_lba,
                size_lba=(last_lba - first_lba) + 1,
                partition_type=f"{type_guid} {type_name}",
                filesystem=filesystem,
                source=f"GPT {source}",
                confidence=1.0 if is_valid else 0.8,
                name=name or unique_guid,
            )
        )

    description = f"{source.capitalize()} GUID Partition Table parsed"
    return TableInfo(
        scheme="GPT",
        is_valid=is_valid,
        source=source,
        description=description,
        partitions=partitions,
        warnings=warnings,
        metadata={
            "current_lba": current_lba,
            "backup_lba": backup_lba,
            "first_usable_lba": first_usable_lba,
            "last_usable_lba": last_usable_lba,
            "disk_guid": disk_guid,
            "entries_start_lba": entries_start_lba,
            "num_entries": num_entries,
            "entry_size": entry_size,
            "parsed_entry_count": actual_entry_count,
        },
    )


def restore_primary_gpt_from_backup(handle, sector_size: int, total_sectors: int) -> tuple[bytes, bytes]:
    backup = parse_gpt(handle, sector_size, total_sectors, use_backup=True)
    if not backup.is_valid:
        raise ValueError("Backup GPT is not valid; cannot restore primary GPT")

    backup_header_lba = total_sectors - 1
    handle.seek(backup_header_lba * sector_size)
    backup_header = bytearray(handle.read(sector_size))

    entry_array_lba = 2
    num_entries = backup.metadata["num_entries"]
    entry_size = backup.metadata["entry_size"]
    entries_size = num_entries * entry_size

    entries_start_lba_backup = backup.metadata["entries_start_lba"]
    handle.seek(entries_start_lba_backup * sector_size)
    entries_blob = handle.read(entries_size)
    entries_crc = binascii.crc32(entries_blob) & 0xFFFFFFFF

    struct.pack_into("<Q", backup_header, 24, 1)
    struct.pack_into("<Q", backup_header, 32, backup_header_lba)
    struct.pack_into("<Q", backup_header, 72, entry_array_lba)
    struct.pack_into("<I", backup_header, 88, entries_crc)

    header_size = struct.unpack_from("<I", backup_header, 12)[0]
    struct.pack_into("<I", backup_header, 16, 0)
    header_crc = binascii.crc32(backup_header[:header_size]) & 0xFFFFFFFF
    struct.pack_into("<I", backup_header, 16, header_crc)

    return bytes(backup_header), entries_blob
