from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from partition_recovery_tool.disk import copy_image, image_size, total_sectors, write_at
from partition_recovery_tool.gpt import parse_gpt, restore_primary_gpt_from_backup
from partition_recovery_tool.hexview import format_hex_view
from partition_recovery_tool.mbr import build_mbr_sector, parse_mbr
from partition_recovery_tool.models import AnalysisResult, PartitionRecord, TableInfo
from partition_recovery_tool.scanner import scan_for_partitions

LIVE_SCAN_LIMIT_BYTES = 64 * 1024 * 1024
LIVE_SCAN_CHUNK_BYTES = 8 * 1024 * 1024


def analyze_image(
    image_path: str,
    sector_size: int = 512,
    *,
    input_type: str = "image",
    case_info: dict[str, str] | None = None,
) -> AnalysisResult:
    if sector_size <= 0:
        raise ValueError("Sector size must be a positive integer")
    size_bytes = image_size(image_path)
    sectors = total_sectors(image_path, sector_size)
    if sectors <= 0:
        raise ValueError("Source size is smaller than one sector for the selected sector size")
    hex_preview = _collect_hex_preview(image_path, sector_size, sectors)

    with open(image_path, "rb") as handle:
        sector0 = handle.read(sector_size)
        mbr_info = parse_mbr(sector0)
        gpt_primary = parse_gpt(handle, sector_size, sectors, use_backup=False)
        gpt_backup = parse_gpt(handle, sector_size, sectors, use_backup=True)

    primary_table: TableInfo | None = None
    if gpt_primary.is_valid or gpt_backup.is_valid:
        primary_table = gpt_primary if gpt_primary.is_valid else gpt_backup
    elif mbr_info.partitions or mbr_info.is_valid:
        primary_table = mbr_info

    scan_limit = LIVE_SCAN_LIMIT_BYTES if input_type == "live" else None
    scan_candidates = scan_for_partitions(
        image_path,
        sector_size,
        chunk_size=LIVE_SCAN_CHUNK_BYTES if input_type == "live" else 4 * 1024 * 1024,
        scan_limit_bytes=scan_limit,
    )
    recovered_table = suggest_recovery(mbr_info, gpt_primary, gpt_backup, scan_candidates)
    findings, recommendations = generate_assessment(mbr_info, gpt_primary, gpt_backup, scan_candidates, recovered_table)
    if scan_limit is not None and size_bytes > scan_limit:
        findings.append(
            f"Live-disk signature scan was limited to first {scan_limit // (1024 * 1024)} MB for responsiveness."
        )
        recommendations.append("For a full-depth scan, create a forensic image copy and run image-mode analysis.")
    effective_case_info = {
        "analyzed_at_utc": datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": image_path,
        "read_mode": "read-only",
    }
    if case_info:
        effective_case_info.update(case_info)

    return AnalysisResult(
        image_path=image_path,
        input_type=input_type,
        image_size_bytes=size_bytes,
        sector_size=sector_size,
        primary_table=primary_table,
        backup_gpt=gpt_backup if gpt_backup.is_valid else None,
        scan_candidates=scan_candidates,
        recovered_table=recovered_table,
        partition_status=_determine_partition_status(primary_table, recovered_table),
        confidence_score=_estimate_confidence_score(primary_table, recovered_table, scan_candidates),
        recovery_method=_recovery_method_name(recovered_table),
        case_info=effective_case_info,
        hex_preview=hex_preview,
        findings=findings,
        recommendations=recommendations,
    )


def suggest_recovery(
    mbr_info: TableInfo,
    gpt_primary: TableInfo,
    gpt_backup: TableInfo,
    scan_candidates: list[PartitionRecord],
) -> TableInfo | None:
    if gpt_primary.is_valid:
        return None

    if gpt_backup.is_valid:
        return TableInfo(
            scheme="GPT",
            is_valid=True,
            source="backup-derived",
            description="Primary GPT can be restored from the valid backup GPT header and partition array",
            partitions=gpt_backup.partitions,
            warnings=["Write recovery to a copy of the image, never to the original evidence"],
            metadata={"recovery_mode": "restore_primary_from_backup"},
        )

    if mbr_info.is_valid and all(partition.status == "active" for partition in mbr_info.partitions):
        return None

    if not scan_candidates:
        return None

    recovered = _select_mbr_candidates(scan_candidates, mbr_info.partitions)
    return TableInfo(
        scheme="MBR",
        is_valid=True,
        source="heuristic",
        description="Recovered MBR proposal derived from filesystem signature scanning",
        partitions=recovered,
        warnings=[
            "Heuristic reconstruction must be verified before use in a real investigation",
            "Logical/extended partitions are not rebuilt automatically in this version",
        ],
        metadata={"recovery_mode": "rebuild_mbr_from_scan"},
    )


def _select_mbr_candidates(
    candidates: list[PartitionRecord],
    existing_entries: list[PartitionRecord],
) -> list[PartitionRecord]:
    selected: list[PartitionRecord] = []
    used_starts: set[int] = set()

    for existing in sorted(existing_entries, key=lambda item: item.start_lba):
        if existing.start_lba <= 0 or existing.size_lba <= 0:
            continue
        matched = next((candidate for candidate in candidates if candidate.start_lba == existing.start_lba), None)
        if matched is None:
            continue
        selected.append(
            PartitionRecord(
                index=len(selected) + 1,
                start_lba=existing.start_lba,
                size_lba=existing.size_lba,
                partition_type=matched.partition_type,
                filesystem=matched.filesystem,
                source="Recovered MBR",
                confidence=max(existing.confidence, matched.confidence),
                notes=list(existing.notes) + list(matched.notes),
            )
        )
        used_starts.add(existing.start_lba)
        if len(selected) == 4:
            return selected

    for candidate in sorted(candidates, key=lambda item: (-item.confidence, item.start_lba)):
        if candidate.start_lba in used_starts:
            continue
        if candidate.start_lba == 0 or candidate.size_lba <= 0:
            continue
        overlaps = any(not (candidate.end_lba < item.start_lba or candidate.start_lba > item.end_lba) for item in selected)
        if overlaps:
            continue
        selected.append(
            PartitionRecord(
                index=len(selected) + 1,
                start_lba=candidate.start_lba,
                size_lba=candidate.size_lba,
                partition_type=candidate.partition_type,
                filesystem=candidate.filesystem,
                source="Recovered MBR",
                confidence=candidate.confidence,
                notes=list(candidate.notes),
            )
        )
        if len(selected) == 4:
            break
    return sorted(selected, key=lambda item: item.start_lba)


def generate_assessment(
    mbr_info: TableInfo,
    gpt_primary: TableInfo,
    gpt_backup: TableInfo,
    scan_candidates: list[PartitionRecord],
    recovered_table: TableInfo | None,
) -> tuple[list[str], list[str]]:
    findings: list[str] = []
    recommendations: list[str] = []

    if gpt_primary.is_valid:
        findings.append("Valid primary GPT detected.")
    elif gpt_backup.is_valid:
        findings.append("Primary GPT appears damaged but a valid backup GPT exists at the end of the disk.")
        recommendations.append("Restore the primary GPT to a forensic working copy using the backup header and entry array.")

    if mbr_info.is_valid and mbr_info.metadata.get("protective_mbr"):
        findings.append("Protective MBR present, indicating the disk is GPT formatted.")
    elif mbr_info.is_valid:
        findings.append(f"Valid MBR detected with {len(mbr_info.partitions)} populated partition entries.")
    else:
        findings.append("MBR signature is missing or invalid.")
        recommendations.append("Use signature-based scanning to identify probable partition boundaries.")

    corrupt_entries = [partition for partition in mbr_info.partitions if partition.status != "active"]
    if corrupt_entries:
        findings.append(f"{len(corrupt_entries)} MBR partition entry/entries look corrupt or incomplete.")

    if scan_candidates:
        findings.append(f"Signature scan discovered {len(scan_candidates)} probable filesystem start(s).")
    else:
        findings.append("Signature scan did not identify reliable filesystem structures.")
        recommendations.append("Consider testing with smaller scan alignment or a richer filesystem parser.")

    if recovered_table is not None and recovered_table.scheme == "MBR":
        recommendations.append("Validate recovered start/end sectors against a hex view before writing a repaired image.")

    if recovered_table is None:
        recommendations.append("No recovery action is recommended because the active partition table already appears consistent.")

    return findings, recommendations


def export_recovery_plan(analysis: AnalysisResult, output_path: str) -> None:
    payload = analysis.to_dict()
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def apply_recovery(image_path: str, output_image: str, sector_size: int = 512, *, input_type: str = "image") -> str:
    analysis = analyze_image(image_path, sector_size=sector_size, input_type=input_type)
    recovery = analysis.recovered_table
    if recovery is None:
        raise ValueError("No recovery plan is available for this image")

    copy_image(image_path, output_image)

    if recovery.scheme == "GPT" and recovery.metadata.get("recovery_mode") == "restore_primary_from_backup":
        _apply_gpt_backup_restore(output_image, sector_size)
        return "Primary GPT restored from valid backup GPT into copied image."

    if recovery.scheme == "MBR" and recovery.metadata.get("recovery_mode") == "rebuild_mbr_from_scan":
        _apply_mbr_rebuild(output_image, recovery.partitions, sector_size)
        return "Recovered MBR written into copied image using heuristic partition candidates."

    raise ValueError("Unsupported recovery mode")


def extract_partitions(
    image_path: str,
    output_dir: str,
    *,
    sector_size: int = 512,
    input_type: str = "image",
    use_recovered: bool = False,
) -> list[str]:
    analysis = analyze_image(image_path, sector_size=sector_size, input_type=input_type)
    partition_table = analysis.recovered_table if use_recovered and analysis.recovered_table is not None else analysis.primary_table
    if partition_table is None or not partition_table.partitions:
        raise ValueError("No partitions are available to extract")

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    exported: list[str] = []
    with open(image_path, "rb") as source:
        for fallback_index, partition in enumerate(partition_table.partitions, start=1):
            if partition.size_lba <= 0:
                continue
            partition_index = partition.index if partition.index is not None else fallback_index
            filesystem = partition.filesystem.lower().replace("/", "_").replace(" ", "_") or "raw"
            target = output_path / f"partition_{partition_index}_{filesystem}.img"
            _copy_partition_bytes(
                source=source,
                destination=target,
                start_offset=partition.start_lba * sector_size,
                total_bytes=partition.size_lba * sector_size,
            )
            exported.append(str(target.resolve()))

    if not exported:
        raise ValueError("No extractable partitions were found in the selected table")
    return exported


def _apply_mbr_rebuild(image_path: str, partitions: list[PartitionRecord], sector_size: int) -> None:
    with open(image_path, "r+b") as handle:
        sector0 = handle.read(sector_size)
        rebuilt = build_mbr_sector(sector0[:512].ljust(512, b"\x00"), partitions)
        write_at(handle, 0, rebuilt)


def _apply_gpt_backup_restore(image_path: str, sector_size: int) -> None:
    sectors = total_sectors(image_path, sector_size)
    with open(image_path, "r+b") as handle:
        primary_header, entries_blob = restore_primary_gpt_from_backup(handle, sector_size, sectors)
        entries_offset = 2 * sector_size
        write_at(handle, entries_offset, entries_blob)
        write_at(handle, sector_size, primary_header)


def _collect_hex_preview(image_path: str, sector_size: int, total_sector_count: int) -> dict[str, str]:
    preview_bytes = 512
    mbr_annotations = {
        446: "MBR partition entry #1",
        462: "MBR partition entry #2",
        478: "MBR partition entry #3",
        494: "MBR partition entry #4",
        510: "MBR boot signature (55 AA)",
    }
    gpt_annotations = {
        0: "GPT signature (EFI PART)",
        72: "Partition entry array start LBA",
        80: "Partition entry count",
        88: "Partition entry array CRC32",
    }
    result: dict[str, str] = {}

    with open(image_path, "rb") as handle:
        mbr = handle.read(preview_bytes)
        result["mbr"] = format_hex_view(mbr, annotations=mbr_annotations)

        handle.seek(sector_size)
        gpt_primary = handle.read(preview_bytes)
        result["gpt_primary_header"] = format_hex_view(gpt_primary, annotations=gpt_annotations)

        if total_sector_count > 1:
            handle.seek((total_sector_count - 1) * sector_size)
            gpt_backup = handle.read(preview_bytes)
            result["gpt_backup_header"] = format_hex_view(gpt_backup, annotations=gpt_annotations)

    return result


def _determine_partition_status(primary_table: TableInfo | None, recovered_table: TableInfo | None) -> str:
    if recovered_table is not None:
        return "Recovery Proposed"
    if primary_table is not None and primary_table.is_valid:
        return "Healthy"
    return "Needs Attention"


def _estimate_confidence_score(
    primary_table: TableInfo | None,
    recovered_table: TableInfo | None,
    scan_candidates: list[PartitionRecord],
) -> int:
    if recovered_table and recovered_table.partitions:
        values = [item.confidence for item in recovered_table.partitions]
    elif primary_table and primary_table.partitions:
        values = [item.confidence for item in primary_table.partitions]
    elif scan_candidates:
        values = [item.confidence for item in scan_candidates]
    else:
        return 0
    mean = sum(values) / len(values)
    return max(0, min(int(round(mean * 100)), 100))


def _recovery_method_name(recovered_table: TableInfo | None) -> str:
    if recovered_table is None:
        return "No recovery required"
    mode = str(recovered_table.metadata.get("recovery_mode", "unknown"))
    if mode == "restore_primary_from_backup":
        return "Backup GPT restoration"
    if mode == "rebuild_mbr_from_scan":
        return "Signature scanning"
    return mode


def _copy_partition_bytes(source, destination: Path, start_offset: int, total_bytes: int, *, chunk_size: int = 4 * 1024 * 1024) -> None:
    source.seek(start_offset)
    destination.parent.mkdir(parents=True, exist_ok=True)
    remaining = total_bytes
    with destination.open("wb") as target:
        while remaining > 0:
            block = source.read(min(chunk_size, remaining))
            if not block:
                raise ValueError("Source ended before partition copy was complete")
            target.write(block)
            remaining -= len(block)
