from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from partition_recovery_tool import __version__
from partition_recovery_tool.disk import default_live_disk_path
from partition_recovery_tool.recovery import analyze_image, apply_recovery, export_recovery_plan, extract_partitions
from partition_recovery_tool.reporting import write_html_report, write_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="partition-recovery-tool",
        description="Analyze, recover, and report deleted/corrupted partition tables from forensic disk images.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_parser = subparsers.add_parser("inspect", help="Analyze an image or live disk and print a console summary.")
    _add_common_source_args(inspect_parser)
    inspect_parser.add_argument("--json-report", help="Write a structured JSON report.")
    inspect_parser.add_argument("--html-report", help="Write an HTML report.")
    inspect_parser.add_argument("--recovery-plan", help="Export the suggested recovery plan as JSON.")
    inspect_parser.add_argument("--show-hex", action="store_true", help="Print hex view previews for MBR/GPT headers.")

    recover_parser = subparsers.add_parser("recover", help="Apply the suggested recovery into a copied image.")
    _add_common_source_args(recover_parser)
    recover_parser.add_argument("--output-image", required=True, help="Path for the repaired working copy.")

    extract_parser = subparsers.add_parser(
        "extract",
        help="Export partition byte ranges to standalone .img files so they can be mounted externally.",
    )
    _add_common_source_args(extract_parser)
    extract_parser.add_argument("--output-dir", required=True, help="Directory where extracted partition images will be written.")
    extract_parser.add_argument(
        "--use-recovered",
        action="store_true",
        help="Extract from the recovered-table proposal instead of the currently active table.",
    )

    demo_parser = subparsers.add_parser("demo", help="Generate sample images for testing/demo use.")
    demo_parser.add_argument(
        "--output-dir",
        default="demo_images",
        help="Directory where sample images and reports will be created.",
    )
    demo_scenario_parser = subparsers.add_parser(
        "demo-scenario",
        help="Run the classroom demo flow (before analysis, recovery to copy, after analysis).",
    )
    demo_scenario_parser.add_argument(
        "--output-dir",
        default="demo_images",
        help="Directory where sample images and reports will be created.",
    )
    demo_scenario_parser.add_argument("--sector-size", type=int, default=512, help="Sector size in bytes. Default: 512")

    subparsers.add_parser("gui", help="Launch the friendly desktop GUI.")

    return parser


def _add_common_source_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("image", nargs="?", help="Path to the disk image to analyze.")
    parser.add_argument(
        "--input-type",
        choices=("image", "live"),
        default="image",
        help="Select image file analysis or live physical disk analysis.",
    )
    parser.add_argument(
        "--live-disk",
        help="Live physical disk path. Defaults by OS: Windows=\\\\.\\PhysicalDrive0, Linux=/dev/sda, macOS=/dev/disk0",
    )
    parser.add_argument("--sector-size", type=int, default=512, help="Sector size in bytes. Default: 512")


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.command == "demo":
            from samples.generate_sample_images import generate_demo_assets

            generate_demo_assets(args.output_dir)
            print(f"Demo images created in: {Path(args.output_dir).resolve()}")
            return 0

        if args.command == "demo-scenario":
            return _run_demo_scenario(args.output_dir, sector_size=args.sector_size)

        if args.command == "inspect":
            source_path, input_type = _resolve_source(args)
            _print_read_only_notice(source_path, input_type)
            analysis = analyze_image(
                source_path,
                sector_size=args.sector_size,
                input_type=input_type,
                case_info={"input_type": input_type},
            )
            _print_console_summary(analysis, include_hex=False)
            if args.show_hex:
                _print_hex_preview(analysis)
            if args.json_report:
                write_json_report(analysis, args.json_report)
                print(f"JSON report written to {Path(args.json_report).resolve()}")
            if args.html_report:
                write_html_report(analysis, args.html_report)
                print(f"HTML report written to {Path(args.html_report).resolve()}")
            if args.recovery_plan:
                export_recovery_plan(analysis, args.recovery_plan)
                print(f"Recovery plan written to {Path(args.recovery_plan).resolve()}")
            return 0

        if args.command == "recover":
            source_path, input_type = _resolve_source(args)
            _print_read_only_notice(source_path, input_type)
            if input_type == "live":
                print("Live recovery note: a full-disk copied image will be created first and may take significant time.")
            plan = analyze_image(source_path, sector_size=args.sector_size, input_type=input_type, case_info={"input_type": input_type})
            print(_format_rebuild_output(plan))
            message = apply_recovery(source_path, args.output_image, sector_size=args.sector_size, input_type=input_type)
            print(message)
            print(f"Recovered image saved to {Path(args.output_image).resolve()}")
            return 0

        if args.command == "extract":
            source_path, input_type = _resolve_source(args)
            _print_read_only_notice(source_path, input_type)
            exported = extract_partitions(
                source_path,
                args.output_dir,
                sector_size=args.sector_size,
                input_type=input_type,
                use_recovered=args.use_recovered,
            )
            print(f"Exported {len(exported)} partition image(s):")
            for path in exported:
                print(f"- {path}")
            print("These partition images can be mounted externally for deeper forensic triage.")
            return 0

        if args.command == "gui":
            from partition_recovery_tool.gui import launch_gui

            launch_gui()
            return 0

        parser.print_help()
        return 1
    except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def _print_console_summary(analysis, *, include_hex: bool = False) -> None:
    summary = {
        "case_info": analysis.case_info,
        "input_type": analysis.input_type,
        "image": analysis.image_path,
        "image_size_bytes": analysis.image_size_bytes,
        "sector_size": analysis.sector_size,
        "partition_status": analysis.partition_status,
        "confidence_score": analysis.confidence_score,
        "recovery_method": analysis.recovery_method,
        "hex_preview_available": bool(analysis.hex_preview),
        "hex_sections": list(analysis.hex_preview.keys()),
        "detected_table": None if analysis.primary_table is None else analysis.primary_table.to_dict(analysis.sector_size),
        "backup_gpt": None if analysis.backup_gpt is None else analysis.backup_gpt.to_dict(analysis.sector_size),
        "scan_candidates": [item.to_dict(analysis.sector_size) for item in analysis.scan_candidates],
        "recovered_table": None if analysis.recovered_table is None else analysis.recovered_table.to_dict(analysis.sector_size),
        "findings": analysis.findings,
        "recommendations": analysis.recommendations,
    }
    if include_hex:
        summary["hex_preview"] = analysis.hex_preview
    print(json.dumps(summary, indent=2))


def _resolve_source(args) -> tuple[str, str]:
    if args.input_type == "live":
        if args.image:
            raise ValueError("Do not provide an image path when --input-type live is used")
        return (args.live_disk or default_live_disk_path(), "live")
    if args.live_disk:
        raise ValueError("--live-disk is only valid when --input-type live is selected")
    if not args.image:
        raise ValueError("Image path is required for --input-type image")
    return (args.image, "image")


def _print_read_only_notice(source_path: str, input_type: str) -> None:
    print(f"Input type: {input_type}")
    print(f"Source: {source_path}")
    print("Evidence safety: source is opened read-only. No write operation is performed on the evidence source.")


def _print_hex_preview(analysis) -> None:
    print("\n========== HEX PREVIEW ==========")
    for name, dump in analysis.hex_preview.items():
        print(f"\n[{name}]")
        print(dump)


def _format_rebuild_output(analysis) -> str:
    recovery = analysis.recovered_table
    if recovery is None:
        return "Original partition table appears consistent; no rebuild is required."

    lines = ["Partition Table Rebuild Output:"]
    lines.append(f"Original status: {analysis.partition_status}")
    lines.append(f"Recovery method: {analysis.recovery_method}")
    if not recovery.partitions:
        lines.append("Recovered partitions: none")
        return "\n".join(lines)

    lines.append("Recovered:")
    for partition in recovery.partitions:
        size_mb = (partition.size_lba * analysis.sector_size) / (1024 * 1024)
        lines.append(
            f"Partition {partition.index}: {partition.filesystem} | "
            f"Start: {partition.start_lba} | Size: {size_mb:.2f} MB"
        )
    return "\n".join(lines)


def _run_demo_scenario(output_dir: str, *, sector_size: int = 512) -> int:
    from samples.generate_sample_images import generate_demo_assets

    output = Path(output_dir)
    reports = output / "scenario_reports"
    recovered_dir = output / "scenario_recovered"
    reports.mkdir(parents=True, exist_ok=True)
    recovered_dir.mkdir(parents=True, exist_ok=True)

    generate_demo_assets(output_dir)
    corrupt = output / "sample_corrupt_mbr.img"
    repaired = recovered_dir / "sample_corrupt_mbr_recovered.img"

    before = analyze_image(str(corrupt), sector_size=sector_size, input_type="image")
    write_json_report(before, str(reports / "before_recovery.json"))
    write_html_report(before, str(reports / "before_recovery.html"))

    message = apply_recovery(str(corrupt), str(repaired), sector_size=sector_size, input_type="image")
    after = analyze_image(str(repaired), sector_size=sector_size, input_type="image")
    write_json_report(after, str(reports / "after_recovery.json"))
    write_html_report(after, str(reports / "after_recovery.html"))

    print("Demo scenario complete.")
    print(f"Before image: {corrupt.resolve()}")
    print(f"Recovered copy: {repaired.resolve()}")
    print(message)
    print(f"Scenario reports: {reports.resolve()}")
    return 0
