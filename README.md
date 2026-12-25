# Deleted Partition Recovery Tool

A digital forensics tool, written in **Python**, that analyses disk images and recovers **deleted partitions** by parsing and repairing **MBR** and **GPT** partition structures.

Built as a group semester project for the Digital Forensics course in my Cyber Security degree.

## Features

- Parses **MBR** and **GPT** partition tables from raw disk images
- Scans for deleted/lost partitions and builds a recovery plan
- Exports recovered partitions as separate images
- **CLI** for scripted analysis and recovery
- **GUI** for interactive inspection, including a hex view of disk structures
- Generates **HTML/JSON forensic reports** for before/after recovery states
- Includes a sample-image generator (valid and corrupted MBR scenarios) so the tool can be tested safely
- Automated tests for the recovery logic

## Tech stack

- **Language:** Python
- **Interfaces:** Command-line interface and desktop GUI
- **Forensics concepts:** MBR/GPT structures, partition scanning, carving/export, evidence reporting

## Skills demonstrated

- Low-level disk structure analysis (MBR/GPT)
- Building a complete forensic workflow: analyse → plan → recover → report
- Defensive handling of corrupted evidence images
- Testing recovery logic against generated sample images

## Team

Group coursework project — built with my Digital Forensics project team.
