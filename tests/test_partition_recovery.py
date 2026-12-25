from __future__ import annotations

import tempfile
import unittest
import struct
from pathlib import Path

from partition_recovery_tool.disk import default_live_disk_path
from partition_recovery_tool.recovery import analyze_image, apply_recovery, extract_partitions
from samples.generate_sample_images import generate_demo_assets


class PartitionRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        generate_demo_assets(self.temp_dir.name)
        self.base = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_valid_mbr_image_is_detected(self) -> None:
        image = self.base / "sample_valid_mbr.img"
        analysis = analyze_image(str(image))
        self.assertIsNotNone(analysis.primary_table)
        self.assertEqual(analysis.primary_table.scheme, "MBR")
        self.assertEqual(len(analysis.primary_table.partitions), 2)
        self.assertIsNone(analysis.recovered_table)

    def test_corrupt_mbr_generates_recovery_plan(self) -> None:
        image = self.base / "sample_corrupt_mbr.img"
        analysis = analyze_image(str(image))
        self.assertIsNotNone(analysis.recovered_table)
        self.assertEqual(analysis.recovered_table.scheme, "MBR")
        self.assertEqual(len(analysis.recovered_table.partitions), 2)

    def test_recovery_writes_copied_image(self) -> None:
        image = self.base / "sample_corrupt_mbr.img"
        repaired = self.base / "sample_corrupt_mbr_repaired.img"
        message = apply_recovery(str(image), str(repaired))
        self.assertIn("Recovered MBR written", message)
        repaired_analysis = analyze_image(str(repaired))
        self.assertIsNotNone(repaired_analysis.primary_table)
        self.assertTrue(repaired_analysis.primary_table.is_valid)
        self.assertEqual(len(repaired_analysis.primary_table.partitions), 2)

    def test_analysis_contains_required_report_fields(self) -> None:
        image = self.base / "sample_valid_mbr.img"
        analysis = analyze_image(str(image))
        payload = analysis.to_dict()
        self.assertEqual(payload["input_type"], "image")
        self.assertIn("case_info", payload)
        self.assertIn("partition_status", payload)
        self.assertIn("confidence_score", payload)
        self.assertIn("hex_preview", payload)
        self.assertIn("mbr", payload["hex_preview"])

    def test_extract_partitions_exports_mountable_images(self) -> None:
        image = self.base / "sample_valid_mbr.img"
        output_dir = self.base / "extracted"
        exported = extract_partitions(str(image), str(output_dir))
        self.assertGreaterEqual(len(exported), 2)
        for item in exported:
            self.assertTrue(Path(item).exists())
            self.assertGreater(Path(item).stat().st_size, 0)

    def test_default_live_disk_path_mappings(self) -> None:
        self.assertEqual(default_live_disk_path("Windows"), r"\\.\PhysicalDrive0")
        self.assertEqual(default_live_disk_path("Linux"), "/dev/sda")
        self.assertEqual(default_live_disk_path("Darwin"), "/dev/disk0")

    def test_corrupt_gpt_header_with_bad_entry_size_does_not_hang(self) -> None:
        image = self.base / "bad_gpt.img"
        total_sectors = 4096
        sector_size = 512
        with open(image, "wb") as handle:
            handle.truncate(total_sectors * sector_size)

        header = bytearray(sector_size)
        header[0:8] = b"EFI PART"
        struct.pack_into("<I", header, 12, 92)  # header size
        struct.pack_into("<Q", header, 24, 1)  # current LBA
        struct.pack_into("<Q", header, 32, total_sectors - 1)  # backup LBA
        struct.pack_into("<Q", header, 72, 2)  # entry array start LBA
        struct.pack_into("<I", header, 80, 0xFFFFFFFF)  # absurd entry count
        struct.pack_into("<I", header, 84, 0)  # invalid entry size (could previously stall loops)
        with open(image, "r+b") as handle:
            handle.seek(sector_size)
            handle.write(header)

        analysis = analyze_image(str(image), sector_size=sector_size)
        self.assertIsNone(analysis.primary_table)
        self.assertIsNone(analysis.recovered_table)


if __name__ == "__main__":
    unittest.main()
