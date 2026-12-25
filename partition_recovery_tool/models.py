from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class PartitionRecord:
    index: int | None
    start_lba: int
    size_lba: int
    partition_type: str
    filesystem: str
    source: str
    confidence: float
    bootable: bool = False
    name: str = ""
    status: str = "active"
    notes: list[str] = field(default_factory=list)

    @property
    def end_lba(self) -> int:
        return self.start_lba + max(self.size_lba - 1, 0)

    def to_dict(self, sector_size: int) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "status": self.status,
            "source": self.source,
            "partition_type": self.partition_type,
            "filesystem": self.filesystem,
            "bootable": self.bootable,
            "confidence": round(self.confidence, 3),
            "start_lba": self.start_lba,
            "end_lba": self.end_lba,
            "size_lba": self.size_lba,
            "offset_bytes": self.start_lba * sector_size,
            "size_bytes": self.size_lba * sector_size,
            "notes": self.notes,
        }


@dataclass(slots=True)
class TableInfo:
    scheme: str
    is_valid: bool
    source: str
    description: str
    partitions: list[PartitionRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, sector_size: int) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "is_valid": self.is_valid,
            "source": self.source,
            "description": self.description,
            "warnings": self.warnings,
            "metadata": self.metadata,
            "partitions": [partition.to_dict(sector_size) for partition in self.partitions],
        }


@dataclass(slots=True)
class AnalysisResult:
    image_path: str
    input_type: str
    image_size_bytes: int
    sector_size: int
    primary_table: TableInfo | None
    backup_gpt: TableInfo | None
    scan_candidates: list[PartitionRecord]
    recovered_table: TableInfo | None
    partition_status: str = "Unknown"
    confidence_score: int = 0
    recovery_method: str = "None"
    case_info: dict[str, Any] = field(default_factory=dict)
    hex_preview: dict[str, str] = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "image_path": self.image_path,
            "input_type": self.input_type,
            "image_size_bytes": self.image_size_bytes,
            "sector_size": self.sector_size,
            "case_info": self.case_info,
            "partition_status": self.partition_status,
            "confidence_score": self.confidence_score,
            "recovery_method": self.recovery_method,
            "hex_preview": self.hex_preview,
            "primary_table": None if self.primary_table is None else self.primary_table.to_dict(self.sector_size),
            "backup_gpt": None if self.backup_gpt is None else self.backup_gpt.to_dict(self.sector_size),
            "scan_candidates": [candidate.to_dict(self.sector_size) for candidate in self.scan_candidates],
            "recovered_table": None if self.recovered_table is None else self.recovered_table.to_dict(self.sector_size),
            "findings": self.findings,
            "recommendations": self.recommendations,
        }
