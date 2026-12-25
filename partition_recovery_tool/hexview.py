from __future__ import annotations

from typing import Mapping


def format_hex_view(
    data: bytes,
    *,
    base_offset: int = 0,
    width: int = 16,
    annotations: Mapping[int, str] | None = None,
) -> str:
    lines: list[str] = []
    annotation_map = annotations or {}

    for start in range(0, len(data), width):
        chunk = data[start : start + width]
        hex_bytes = " ".join(f"{byte:02X}" for byte in chunk).ljust((width * 3) - 1)
        ascii_text = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)

        line_notes = sorted(
            {
                text
                for offset, text in annotation_map.items()
                if start <= offset < start + width
            }
        )
        suffix = f"  ; {', '.join(line_notes)}" if line_notes else ""
        lines.append(f"{base_offset + start:08X}  {hex_bytes}  {ascii_text}{suffix}")

    return "\n".join(lines)
