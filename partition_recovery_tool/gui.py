from __future__ import annotations

import json
import os
import sys
import threading
import traceback
import webbrowser
from pathlib import Path
from tkinter import BooleanVar, Canvas, Tk, TclError, filedialog, messagebox, scrolledtext, StringVar, Text
from tkinter import ttk

from partition_recovery_tool import __version__
from partition_recovery_tool.disk import default_live_disk_path
from partition_recovery_tool.models import AnalysisResult, PartitionRecord, TableInfo
from partition_recovery_tool.recovery import analyze_image, apply_recovery, export_recovery_plan, extract_partitions
from partition_recovery_tool.reporting import write_html_report, write_json_report
from samples.generate_sample_images import generate_demo_assets


class PartitionRecoveryApp:
    def __init__(self) -> None:
        self.root = Tk()
        self.root.title("Partition Recovery Workbench")
        self.root.geometry("1520x940")
        self.root.minsize(1180, 760)
        self.root.configure(bg="#f2eadf")

        self.input_type_var = StringVar(value="image")
        self.live_disk_var = StringVar(value=default_live_disk_path())
        self.image_path_var = StringVar()
        self.sector_size_var = StringVar(value="512")
        self.use_recovered_extract_var = BooleanVar(value=True)
        self.report_dir_var = StringVar(value=str(Path("reports").resolve()))
        self.recovered_dir_var = StringVar(value=str(Path("recovered").resolve()))
        self.status_var = StringVar(value="Ready. Start with a demo image or browse for your own forensic disk image.")
        self.activity_var = StringVar(value="Idle")
        self.summary_var = StringVar(value="No case analyzed yet.")
        self.hex_section_var = StringVar(value="mbr")
        self.last_html_report: Path | None = None
        self.last_analysis: AnalysisResult | None = None
        self._is_busy = False
        self._controls: list[ttk.Widget] = []
        self.activity_bar: ttk.Progressbar | None = None
        self.hex_sections: dict[str, str] = {}
        self.body_canvas: Canvas | None = None
        self.body_window = None
        self._task_counter = 0
        self._active_task_id: int | None = None

        self._configure_style()
        self._build_layout()
        self._bind_shortcuts()
        self._on_input_type_change()

    def run(self) -> None:
        self.root.mainloop()

    def _configure_style(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")

        bg = "#f2eadf"
        panel = "#fffdf8"
        accent = "#95452f"
        ink = "#17324d"
        soft = "#ecdcc7"
        line = "#ccb79f"

        style.configure(".", background=bg, foreground=ink)
        style.configure("App.TFrame", background=bg)
        style.configure("Panel.TFrame", background=panel, relief="flat")
        style.configure("Header.TFrame", background="#ddccb1")
        style.configure("HeaderTitle.TLabel", background="#ddccb1", foreground=ink, font=("Georgia", 24, "bold"))
        style.configure("HeaderSub.TLabel", background="#ddccb1", foreground="#405368", font=("Segoe UI", 11))
        style.configure("SectionTitle.TLabel", background=panel, foreground=ink, font=("Georgia", 14, "bold"))
        style.configure("Body.TLabel", background=panel, foreground="#506070", font=("Segoe UI", 10))
        style.configure("Strong.TLabel", background=panel, foreground=ink, font=("Segoe UI Semibold", 10))
        style.configure("TCheckbutton", background=panel, foreground=ink, font=("Segoe UI", 9))
        style.configure("TButton", padding=(10, 8), borderwidth=1, relief="flat")

        style.configure("Accent.TButton", background=accent, foreground="#ffffff", padding=(16, 10), font=("Segoe UI Semibold", 10))
        style.map(
            "Accent.TButton",
            background=[("disabled", "#c4aa9f"), ("pressed", "#763626"), ("active", "#a24d35")],
            foreground=[("disabled", "#f2efed"), ("pressed", "#ffffff"), ("active", "#ffffff"), ("!disabled", "#ffffff")],
        )

        style.configure("Soft.TButton", background=soft, foreground=ink, padding=(12, 9), font=("Segoe UI Semibold", 10), bordercolor=line)
        style.map(
            "Soft.TButton",
            background=[("disabled", "#efe8dd"), ("pressed", "#d9c6ac"), ("active", "#e5d3b8"), ("!disabled", soft)],
            foreground=[("disabled", "#8a8e92"), ("pressed", ink), ("active", ink), ("!disabled", ink)],
        )

        style.configure("Ghost.TButton", background=panel, foreground=ink, padding=(10, 8), font=("Segoe UI Semibold", 10), bordercolor=line)
        style.map(
            "Ghost.TButton",
            background=[("disabled", "#fbf8f2"), ("pressed", "#ecdfce"), ("active", "#f3e7d7"), ("!disabled", panel)],
            foreground=[("disabled", "#8a8e92"), ("pressed", ink), ("active", ink), ("!disabled", ink)],
        )

        style.configure("Stat.TLabelframe", background=panel, bordercolor=line, relief="solid")
        style.configure("Stat.TLabelframe.Label", background=panel, foreground=accent, font=("Segoe UI Semibold", 10))
        style.configure("Treeview", background="white", fieldbackground="white", foreground=ink, rowheight=28, bordercolor=line)
        style.configure("Treeview.Heading", background=soft, foreground=ink, font=("Segoe UI Semibold", 10))
        style.map("Treeview", background=[("selected", "#e1c9a8")], foreground=[("selected", ink)])
        style.configure("TNotebook", background=bg, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(16, 8), font=("Segoe UI Semibold", 10), background=soft, foreground=ink)
        style.map(
            "TNotebook.Tab",
            background=[("selected", panel), ("active", "#f3e7d6")],
            foreground=[("selected", accent), ("!selected", ink)],
        )
        style.configure("TEntry", fieldbackground="white", foreground=ink, bordercolor=line, lightcolor=line, darkcolor=line)
        style.map("TEntry", bordercolor=[("focus", accent)], lightcolor=[("focus", accent)], darkcolor=[("focus", accent)])
        style.configure("TCombobox", fieldbackground="white", background="white", foreground=ink, bordercolor=line)
        style.map("TCombobox", fieldbackground=[("readonly", "white")], bordercolor=[("focus", accent)])

    def _build_layout(self) -> None:
        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(1, weight=1)

        header = ttk.Frame(self.root, style="Header.TFrame", padding=(22, 14))
        header.grid(row=0, column=0, sticky="nsew")
        header.grid_columnconfigure(0, weight=1)

        ttk.Label(header, text="Deleted/Corrupted Partition Table Recovery Tool", style="HeaderTitle.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(
            header,
            text="Friendly forensic workbench for demo, analysis, reporting, and safe recovery on copied disk images.",
            style="HeaderSub.TLabel",
        ).grid(row=1, column=0, sticky="w", pady=(4, 0))
        ttk.Label(header, text=f"Version {__version__}", style="HeaderSub.TLabel").grid(row=0, column=1, sticky="e")

        body_host = ttk.Frame(self.root, style="App.TFrame")
        body_host.grid(row=1, column=0, sticky="nsew")
        body_host.grid_columnconfigure(0, weight=1)
        body_host.grid_rowconfigure(0, weight=1)

        self.body_canvas = Canvas(body_host, highlightthickness=0, bg="#f2eadf")
        self.body_canvas.grid(row=0, column=0, sticky="nsew")
        body_scroll = ttk.Scrollbar(body_host, orient="vertical", command=self.body_canvas.yview)
        body_scroll.grid(row=0, column=1, sticky="ns")
        self.body_canvas.configure(yscrollcommand=body_scroll.set)

        body = ttk.Frame(self.body_canvas, style="App.TFrame", padding=(18, 14))
        self.body_window = self.body_canvas.create_window((0, 0), window=body, anchor="nw")
        body.bind("<Configure>", self._on_body_frame_configure)
        self.body_canvas.bind("<Configure>", self._on_body_canvas_configure)

        body.grid_columnconfigure(0, weight=5, minsize=690)
        body.grid_columnconfigure(1, weight=6, minsize=760)
        body.grid_rowconfigure(0, weight=1)

        self._build_center_panel(body)
        self._build_results_panel(body)

        footer = ttk.Frame(self.root, style="Header.TFrame", padding=(18, 8))
        footer.grid(row=2, column=0, sticky="ew")
        footer.grid_columnconfigure(0, weight=1)
        status_block = ttk.Frame(footer, style="Header.TFrame")
        status_block.grid(row=0, column=0, sticky="ew")
        ttk.Label(status_block, textvariable=self.status_var, style="HeaderSub.TLabel").pack(anchor="w")
        ttk.Label(status_block, textvariable=self.activity_var, style="HeaderSub.TLabel").pack(anchor="w", pady=(2, 0))
        self.activity_bar = ttk.Progressbar(footer, mode="indeterminate", length=220)
        self.activity_bar.grid(row=0, column=1, sticky="e", padx=(12, 0))

    def _build_workflow_panel(self, parent) -> None:
        panel = ttk.Frame(parent, style="Panel.TFrame", padding=18)
        panel.grid(row=0, column=0, sticky="nsew", padx=(0, 14))
        panel.grid_columnconfigure(0, weight=1)

        ttk.Label(panel, text="Guided Workflow", style="SectionTitle.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(
            panel,
            text="Use the same order during your class demo so the tool feels easy and professional.",
            style="Body.TLabel",
            wraplength=260,
        ).grid(row=1, column=0, sticky="w", pady=(4, 12))

        steps = [
            ("1. Generate Demo Data", "Create safe sample images for practice and presentation."),
            ("2. Pick an Image", "Browse a raw disk image or instantly load the demo case."),
            ("3. Run Inspection", "See partition tables, findings, scan hits, and reports."),
            ("4. Recover to Copy", "Repair only a copied image to keep evidence handling safe."),
            ("5. Review Output", "Open HTML reports and explain findings clearly in the demo."),
        ]
        for index, (title, text) in enumerate(steps, start=2):
            card = ttk.LabelFrame(panel, text=title, style="Stat.TLabelframe", padding=(12, 10))
            card.grid(row=index, column=0, sticky="ew", pady=(0, 10))
            ttk.Label(card, text=text, style="Body.TLabel", wraplength=240).grid(row=0, column=0, sticky="w")

        quick = ttk.LabelFrame(panel, text="Quick Actions", style="Stat.TLabelframe", padding=(12, 12))
        quick.grid(row=7, column=0, sticky="ew", pady=(8, 0))
        quick.grid_columnconfigure(0, weight=1)
        self.btn_generate_demo = self._register_control(ttk.Button(quick, text="Generate Demo Dataset", style="Accent.TButton", command=self.generate_demo))
        self.btn_generate_demo.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self.btn_load_corrupt = self._register_control(ttk.Button(quick, text="Load Corrupt Demo Case", style="Soft.TButton", command=self.load_corrupt_demo))
        self.btn_load_corrupt.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self.btn_load_valid = self._register_control(ttk.Button(quick, text="Load Healthy Demo Case", style="Soft.TButton", command=self.load_valid_demo))
        self.btn_load_valid.grid(row=2, column=0, sticky="ew")

    def _build_center_panel(self, parent) -> None:
        panel = ttk.Frame(parent, style="Panel.TFrame", padding=18)
        panel.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        panel.grid_columnconfigure(0, minsize=130)
        panel.grid_columnconfigure(1, weight=1)
        panel.grid_columnconfigure(2, minsize=170)
        panel.grid_rowconfigure(9, weight=1)

        ttk.Label(panel, text="Case Setup", style="SectionTitle.TLabel").grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(
            panel,
            text="Pick the image, choose folders for reports/output, then run analysis or recovery with one click.",
            style="Body.TLabel",
            wraplength=520,
        ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(4, 14))

        ttk.Label(panel, text="Input source", style="Strong.TLabel").grid(row=2, column=0, sticky="w", pady=(0, 6))
        self.input_type_combo = self._register_control(
            ttk.Combobox(panel, textvariable=self.input_type_var, values=("image", "live"), state="readonly", width=16)
        )
        self.input_type_combo.grid(row=2, column=1, sticky="w", pady=(0, 6))
        self.input_type_combo.bind("<<ComboboxSelected>>", self._on_input_type_change)
        self.btn_relaunch_admin = self._register_control(
            ttk.Button(panel, text="Run as Administrator", style="Ghost.TButton", command=self.relaunch_as_admin)
        )
        self.btn_relaunch_admin.grid(row=2, column=2, sticky="ew", padx=(10, 0), pady=(0, 6))

        ttk.Label(panel, text="Live disk path", style="Strong.TLabel").grid(row=3, column=0, sticky="w", pady=(0, 6))
        self.live_disk_entry = self._register_control(
            ttk.Entry(panel, textvariable=self.live_disk_var, font=("Segoe UI", 10), width=42)
        )
        self.live_disk_entry.grid(row=3, column=1, sticky="ew", pady=(0, 6))

        ttk.Label(panel, text="Disk image", style="Strong.TLabel").grid(row=4, column=0, sticky="w", pady=(0, 6))
        self.image_entry = self._register_control(ttk.Entry(panel, textvariable=self.image_path_var, font=("Segoe UI", 10), width=42))
        self.image_entry.grid(row=4, column=1, sticky="ew", pady=(0, 6))
        self.btn_browse_image = self._register_control(ttk.Button(panel, text="Browse", style="Ghost.TButton", command=self.browse_image))
        self.btn_browse_image.grid(row=4, column=2, sticky="ew", padx=(10, 0), pady=(0, 6))

        ttk.Label(panel, text="Sector size", style="Strong.TLabel").grid(row=5, column=0, sticky="w", pady=(0, 6))
        self.sector_combo = self._register_control(
            ttk.Combobox(panel, textvariable=self.sector_size_var, values=("512", "1024", "2048", "4096"), state="readonly")
        )
        self.sector_combo.grid(row=5, column=1, sticky="w", pady=(0, 6))

        ttk.Label(panel, text="Reports folder", style="Strong.TLabel").grid(row=6, column=0, sticky="w", pady=(0, 6))
        self.report_entry = self._register_control(ttk.Entry(panel, textvariable=self.report_dir_var, font=("Segoe UI", 10), width=42))
        self.report_entry.grid(row=6, column=1, sticky="ew", pady=(0, 6))
        self.btn_browse_reports = self._register_control(ttk.Button(panel, text="Select", style="Ghost.TButton", command=self.browse_report_dir))
        self.btn_browse_reports.grid(row=6, column=2, sticky="ew", padx=(10, 0), pady=(0, 6))

        ttk.Label(panel, text="Recovered folder", style="Strong.TLabel").grid(row=7, column=0, sticky="w", pady=(0, 6))
        self.recovered_entry = self._register_control(ttk.Entry(panel, textvariable=self.recovered_dir_var, font=("Segoe UI", 10), width=42))
        self.recovered_entry.grid(row=7, column=1, sticky="ew", pady=(0, 6))
        self.btn_browse_recovered = self._register_control(ttk.Button(panel, text="Select", style="Ghost.TButton", command=self.browse_recovered_dir))
        self.btn_browse_recovered.grid(row=7, column=2, sticky="ew", padx=(10, 0), pady=(0, 6))

        self.extract_mode_check = self._register_control(
            ttk.Checkbutton(
                panel,
                text="Use recovered-table proposal when exporting partitions",
                variable=self.use_recovered_extract_var,
                onvalue=True,
                offvalue=False,
            )
        )
        self.extract_mode_check.grid(row=8, column=0, columnspan=3, sticky="w", pady=(0, 8))

        action_bar = ttk.Frame(panel, style="Panel.TFrame")
        action_bar.grid(row=9, column=0, columnspan=3, sticky="new", pady=(8, 10))
        for column in range(2):
            action_bar.grid_columnconfigure(column, weight=1)

        self.btn_inspect = self._register_control(ttk.Button(action_bar, text="Inspect Image", style="Accent.TButton", command=self.inspect_image))
        self.btn_inspect.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.btn_recover = self._register_control(ttk.Button(action_bar, text="Recover to Safe Copy", style="Soft.TButton", command=self.recover_image))
        self.btn_recover.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        self.btn_export_partitions = self._register_control(
            ttk.Button(action_bar, text="Export Partitions", style="Soft.TButton", command=self.export_partitions)
        )
        self.btn_export_partitions.grid(row=1, column=0, sticky="ew", pady=(8, 0), padx=(0, 6))
        self.btn_open_report = self._register_control(ttk.Button(action_bar, text="Open Last HTML Report", style="Ghost.TButton", command=self.open_last_report))
        self.btn_open_report.grid(row=1, column=1, sticky="ew", pady=(8, 0), padx=(6, 0))

        summary_box = ttk.LabelFrame(panel, text="Case Summary", style="Stat.TLabelframe", padding=(14, 12))
        summary_box.grid(row=10, column=0, columnspan=3, sticky="nsew")
        summary_box.grid_columnconfigure(0, weight=1)
        ttk.Label(summary_box, textvariable=self.summary_var, style="Body.TLabel", wraplength=620, justify="left").grid(
            row=0, column=0, sticky="nw"
        )

        utility_bar = ttk.Frame(panel, style="Panel.TFrame")
        utility_bar.grid(row=11, column=0, columnspan=3, sticky="ew", pady=(12, 0))
        for column in range(2):
            utility_bar.grid_columnconfigure(column, weight=1)
        self.btn_open_reports_dir = self._register_control(ttk.Button(utility_bar, text="Open Reports Folder", style="Ghost.TButton", command=self.open_reports_folder))
        self.btn_open_reports_dir.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.btn_open_recovered_dir = self._register_control(ttk.Button(utility_bar, text="Open Recovered Folder", style="Ghost.TButton", command=self.open_recovered_folder))
        self.btn_open_recovered_dir.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        self.btn_clear = self._register_control(ttk.Button(utility_bar, text="Clear Loaded Case", style="Ghost.TButton", command=self.clear_case))
        self.btn_clear.grid(row=1, column=0, sticky="ew", padx=(0, 6), pady=(8, 0))
        self.btn_exit = self._register_control(ttk.Button(utility_bar, text="Exit", style="Ghost.TButton", command=self.root.destroy))
        self.btn_exit.grid(row=1, column=1, sticky="ew", padx=(6, 0), pady=(8, 0))

        quick_bar = ttk.LabelFrame(panel, text="Quick Demo", style="Stat.TLabelframe", padding=(10, 10))
        quick_bar.grid(row=12, column=0, columnspan=3, sticky="ew", pady=(12, 0))
        for column in range(3):
            quick_bar.grid_columnconfigure(column, weight=1)
        self.btn_generate_demo = self._register_control(
            ttk.Button(quick_bar, text="Generate Demo", style="Accent.TButton", command=self.generate_demo)
        )
        self.btn_generate_demo.grid(row=0, column=0, sticky="ew", padx=(0, 5))
        self.btn_load_corrupt = self._register_control(
            ttk.Button(quick_bar, text="Load Corrupt Demo", style="Soft.TButton", command=self.load_corrupt_demo)
        )
        self.btn_load_corrupt.grid(row=0, column=1, sticky="ew", padx=5)
        self.btn_load_valid = self._register_control(
            ttk.Button(quick_bar, text="Load Healthy Demo", style="Soft.TButton", command=self.load_valid_demo)
        )
        self.btn_load_valid.grid(row=0, column=2, sticky="ew", padx=(5, 0))

    def _build_results_panel(self, parent) -> None:
        panel = ttk.Frame(parent, style="Panel.TFrame", padding=18)
        panel.grid(row=0, column=1, sticky="nsew")
        panel.grid_columnconfigure(0, weight=1)
        panel.grid_rowconfigure(1, weight=1)

        ttk.Label(panel, text="Analysis Results", style="SectionTitle.TLabel").grid(row=0, column=0, sticky="w")
        notebook = ttk.Notebook(panel)
        notebook.grid(row=1, column=0, sticky="nsew", pady=(12, 0))

        overview = ttk.Frame(notebook, style="Panel.TFrame", padding=10)
        partitions = ttk.Frame(notebook, style="Panel.TFrame", padding=10)
        raw = ttk.Frame(notebook, style="Panel.TFrame", padding=10)
        hex_tab = ttk.Frame(notebook, style="Panel.TFrame", padding=10)
        notebook.add(overview, text="Overview")
        notebook.add(partitions, text="Partitions")
        notebook.add(raw, text="JSON")
        notebook.add(hex_tab, text="Hex View")

        overview.grid_columnconfigure(0, weight=1)
        overview.grid_rowconfigure(1, weight=1)
        partitions.grid_columnconfigure(0, weight=1)
        partitions.grid_rowconfigure(1, weight=1)
        raw.grid_columnconfigure(0, weight=1)
        raw.grid_rowconfigure(0, weight=1)
        hex_tab.grid_columnconfigure(0, weight=1)
        hex_tab.grid_rowconfigure(1, weight=1)

        ttk.Label(overview, text="Findings", style="Strong.TLabel").grid(row=0, column=0, sticky="w")
        self.findings_text = scrolledtext.ScrolledText(
            overview, wrap="word", font=("Consolas", 10), bg="white", fg="#17324d", insertbackground="#17324d", height=14
        )
        self.findings_text.grid(row=1, column=0, sticky="nsew", pady=(8, 10))

        ttk.Label(overview, text="Recommendations", style="Strong.TLabel").grid(row=2, column=0, sticky="w")
        self.recommendations_text = scrolledtext.ScrolledText(
            overview, wrap="word", font=("Consolas", 10), bg="white", fg="#17324d", insertbackground="#17324d", height=12
        )
        self.recommendations_text.grid(row=3, column=0, sticky="nsew", pady=(8, 0))

        ttk.Label(partitions, text="Detected and Recovered Partitions", style="Strong.TLabel").grid(row=0, column=0, sticky="w")
        columns = ("kind", "index", "start", "end", "size", "type", "filesystem", "source", "confidence")
        self.partition_tree = ttk.Treeview(partitions, columns=columns, show="headings", height=18)
        for column, width in {
            "kind": 110,
            "index": 55,
            "start": 85,
            "end": 85,
            "size": 85,
            "type": 210,
            "filesystem": 95,
            "source": 110,
            "confidence": 90,
        }.items():
            self.partition_tree.heading(column, text=column.title())
            self.partition_tree.column(column, width=width, stretch=column == "type")
        self.partition_tree.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        self.partition_tree.tag_configure("odd", background="#fffdf8")
        self.partition_tree.tag_configure("even", background="#f8f1e6")

        self.json_text = Text(raw, wrap="none", font=("Consolas", 10), bg="white", fg="#17324d", insertbackground="#17324d")
        self.json_text.grid(row=0, column=0, sticky="nsew")
        yscroll = ttk.Scrollbar(raw, orient="vertical", command=self.json_text.yview)
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll = ttk.Scrollbar(raw, orient="horizontal", command=self.json_text.xview)
        xscroll.grid(row=1, column=0, sticky="ew")
        self.json_text.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.json_text.configure(state="disabled")

        hex_top = ttk.Frame(hex_tab, style="Panel.TFrame")
        hex_top.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        hex_top.grid_columnconfigure(1, weight=1)
        ttk.Label(hex_top, text="Hex Section", style="Strong.TLabel").grid(row=0, column=0, sticky="w")
        self.hex_section_combo = self._register_control(
            ttk.Combobox(
                hex_top,
                textvariable=self.hex_section_var,
                values=("mbr", "gpt_primary_header", "gpt_backup_header"),
                state="readonly",
                width=24,
            )
        )
        self.hex_section_combo.grid(row=0, column=1, sticky="w", padx=(10, 0))
        self.hex_section_combo.bind("<<ComboboxSelected>>", self._on_hex_section_change)
        self.btn_copy_hex = self._register_control(ttk.Button(hex_top, text="Copy Hex", style="Ghost.TButton", command=self.copy_current_hex))
        self.btn_copy_hex.grid(row=0, column=2, sticky="e")

        hex_area = ttk.Frame(hex_tab, style="Panel.TFrame")
        hex_area.grid(row=1, column=0, sticky="nsew")
        hex_area.grid_columnconfigure(0, weight=1)
        hex_area.grid_rowconfigure(0, weight=1)
        self.hex_text = Text(
            hex_area,
            wrap="none",
            font=("Consolas", 10),
            bg="white",
            fg="#17324d",
            insertbackground="#17324d",
        )
        self.hex_text.grid(row=0, column=0, sticky="nsew")
        hex_yscroll = ttk.Scrollbar(hex_area, orient="vertical", command=self.hex_text.yview)
        hex_yscroll.grid(row=0, column=1, sticky="ns")
        hex_xscroll = ttk.Scrollbar(hex_area, orient="horizontal", command=self.hex_text.xview)
        hex_xscroll.grid(row=1, column=0, sticky="ew")
        self.hex_text.configure(yscrollcommand=hex_yscroll.set, xscrollcommand=hex_xscroll.set)
        self.hex_text.configure(state="disabled")
        self._set_hex_text("Run inspection to load MBR/GPT hex preview.")

    def browse_image(self) -> None:
        path = filedialog.askopenfilename(
            title="Select disk image",
            filetypes=[("Disk images", "*.img *.dd *.bin"), ("All files", "*.*")],
        )
        if path:
            self.image_path_var.set(path)
            self.status_var.set(f"Selected image: {path}")

    def browse_report_dir(self) -> None:
        path = filedialog.askdirectory(title="Select reports folder")
        if path:
            self.report_dir_var.set(path)

    def browse_recovered_dir(self) -> None:
        path = filedialog.askdirectory(title="Select recovered output folder")
        if path:
            self.recovered_dir_var.set(path)

    def generate_demo(self) -> None:
        demo_dir = Path("demo_images").resolve()
        self._run_task(
            "Generating demo dataset...",
            lambda: self._generate_demo_assets(demo_dir),
            on_success=lambda result: self._after_demo_generated(result),
        )

    def load_corrupt_demo(self) -> None:
        self.input_type_var.set("image")
        self._on_input_type_change()
        self.image_path_var.set(str(Path("demo_images/sample_corrupt_mbr.img").resolve()))
        self.status_var.set("Corrupt demo case loaded. Press 'Inspect Image' to analyze it.")

    def load_valid_demo(self) -> None:
        self.input_type_var.set("image")
        self._on_input_type_change()
        self.image_path_var.set(str(Path("demo_images/sample_valid_mbr.img").resolve()))
        self.status_var.set("Healthy demo case loaded. Press 'Inspect Image' to analyze it.")

    def inspect_image(self) -> None:
        source = self._validated_source()
        if source is None:
            return
        source_path, input_type = source
        task_label = (
            "Inspecting live disk (quick scan mode) and generating reports..."
            if input_type == "live"
            else "Inspecting disk image and generating reports..."
        )
        self._run_task(
            task_label,
            lambda: self._inspect_case(source_path, input_type),
            on_success=self._after_analysis,
            timeout_ms=35000 if input_type == "live" else None,
            timeout_message=(
                "Live inspection is taking longer than expected.\n\n"
                "The disk may be busy/locked by the OS. Try again in Administrator mode, "
                "close other disk-heavy apps, or inspect a forensic image copy."
            ),
        )

    def recover_image(self) -> None:
        source = self._validated_source()
        if source is None:
            return
        source_path, input_type = source
        if input_type == "live":
            proceed = messagebox.askyesno(
                "Live Recovery Warning",
                "Live-disk recovery first creates a full copied image and can take a long time.\n\n"
                "Do you want to continue?",
            )
            if not proceed:
                self.status_var.set("Live recovery cancelled by user.")
                return
        task_label = (
            "Recovering partition table from live disk into a copied image..."
            if input_type == "live"
            else "Recovering partition table into a copied image..."
        )
        self._run_task(
            task_label,
            lambda: self._recover_case(source_path, input_type),
            on_success=self._after_recovery,
        )

    def export_partitions(self) -> None:
        source = self._validated_source()
        if source is None:
            return
        source_path, input_type = source
        self._run_task(
            "Exporting partitions to image files...",
            lambda: self._export_partitions_case(source_path, input_type),
            on_success=self._after_partitions_exported,
        )

    def clear_case(self) -> None:
        self.input_type_var.set("image")
        self.image_path_var.set("")
        self.summary_var.set("No case analyzed yet.")
        self.last_analysis = None
        self.hex_sections = {}
        self.last_html_report = None
        self._fill_text(self.findings_text, "")
        self._fill_text(self.recommendations_text, "")
        self._set_json_text("")
        self._set_hex_text("Run inspection to load MBR/GPT hex preview.")
        for item in self.partition_tree.get_children():
            self.partition_tree.delete(item)
        self._on_input_type_change()
        self.status_var.set("Ready. Select another image whenever you want.")

    def open_last_report(self) -> None:
        if self.last_html_report is None or not self.last_html_report.exists():
            messagebox.showinfo("No report yet", "Run an inspection first so the app can generate an HTML report.")
            return
        webbrowser.open(self.last_html_report.resolve().as_uri())

    def copy_current_hex(self) -> None:
        section = self.hex_section_var.get().strip()
        payload = self.hex_sections.get(section, "")
        if not payload:
            messagebox.showinfo("Hex not available", "Run image inspection first, then select a hex section.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(payload)
        self.status_var.set(f"Copied '{section}' hex data to clipboard.")

    def open_reports_folder(self) -> None:
        self._open_path(Path(self.report_dir_var.get()))

    def open_recovered_folder(self) -> None:
        self._open_path(Path(self.recovered_dir_var.get()))

    def relaunch_as_admin(self, *, show_messages: bool = True) -> bool:
        if os.name != "nt":
            if show_messages:
                messagebox.showinfo("Not supported", "Administrator relaunch shortcut is currently available only on Windows.")
            return False
        if self._is_windows_admin():
            if show_messages:
                messagebox.showinfo("Already elevated", "This app is already running with Administrator privileges.")
            return True
        try:
            import ctypes

            cwd = str(Path.cwd())
            result = ctypes.windll.shell32.ShellExecuteW(  # type: ignore[attr-defined]
                None,
                "runas",
                sys.executable,
                "main.py gui",
                cwd,
                1,
            )
            if int(result) <= 32:
                raise OSError(f"ShellExecute failed with code {result}")
            if show_messages:
                self.status_var.set("Administrator relaunch requested. Accept UAC prompt and continue in elevated window.")
                messagebox.showinfo(
                    "Relaunch Requested",
                    "UAC prompt opened.\n\nClick Yes and continue in the elevated window.",
                )
            return True
        except Exception as exc:
            if show_messages:
                messagebox.showerror("Relaunch failed", f"Could not start elevated app:\n{exc}")
            return False

    def _open_path(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        try:
            os.startfile(path)  # type: ignore[attr-defined]
        except AttributeError:
            webbrowser.open(path.resolve().as_uri())

    def _on_input_type_change(self, _event=None) -> None:
        live_mode = self.input_type_var.get().strip().lower() == "live"
        is_admin = self._is_windows_admin() if os.name == "nt" else True
        if live_mode:
            self.image_entry.state(["disabled"])
            self.btn_browse_image.state(["disabled"])
            self.live_disk_entry.state(["!disabled"])
            if os.name == "nt" and not is_admin:
                self.status_var.set(
                    "Live mode needs Administrator for raw-disk access. Click 'Run as Administrator', then inspect."
                )
                self.btn_relaunch_admin.state(["!disabled"])
            else:
                self.status_var.set("Live-disk mode selected. Source will be opened read-only.")
                self.btn_relaunch_admin.state(["disabled"])
        else:
            self.image_entry.state(["!disabled"])
            self.btn_browse_image.state(["!disabled"])
            self.live_disk_entry.state(["disabled"])
            self.btn_relaunch_admin.state(["disabled"])

    def _on_body_frame_configure(self, _event=None) -> None:
        if self.body_canvas is not None:
            self.body_canvas.configure(scrollregion=self.body_canvas.bbox("all"))

    def _on_body_canvas_configure(self, event) -> None:
        if self.body_canvas is not None and self.body_window is not None:
            self.body_canvas.itemconfigure(self.body_window, width=event.width)

    def _register_control(self, widget: ttk.Widget) -> ttk.Widget:
        if isinstance(widget, ttk.Button):
            widget.configure(cursor="hand2")
        self._controls.append(widget)
        return widget

    def _set_busy(self, busy: bool, status_text: str | None = None) -> None:
        self._is_busy = busy
        if status_text:
            self.status_var.set(status_text)
        self.activity_var.set("Working..." if busy else "Idle")
        if self.activity_bar is not None:
            if busy:
                self.activity_bar.start(10)
            else:
                self.activity_bar.stop()

        for control in self._controls:
            try:
                if busy:
                    control.state(["disabled"])
                else:
                    control.state(["!disabled"])
            except TclError:
                continue

        try:
            self.root.configure(cursor="watch" if busy else "")
        except TclError:
            pass

        if not busy:
            self._on_input_type_change()

    def _bind_shortcuts(self) -> None:
        self.root.bind("<Control-i>", lambda _: self._shortcut(self.inspect_image))
        self.root.bind("<Control-r>", lambda _: self._shortcut(self.recover_image))
        self.root.bind("<Control-e>", lambda _: self._shortcut(self.export_partitions))
        self.root.bind("<Control-g>", lambda _: self._shortcut(self.generate_demo))
        self.root.bind("<Control-o>", lambda _: self._shortcut(self.browse_image))
        self.root.bind("<F5>", lambda _: self._shortcut(self.inspect_image))
        self.image_entry.bind("<Return>", lambda _: self._shortcut(self.inspect_image))

    def _shortcut(self, action) -> str:
        if self._is_busy:
            return "break"
        action()
        return "break"

    def _validated_source(self) -> tuple[Path | str, str] | None:
        input_type = self.input_type_var.get().strip().lower()
        if input_type == "live":
            disk_path = self.live_disk_var.get().strip()
            if not disk_path:
                messagebox.showwarning("Live disk path required", "Please provide a live disk path.")
                return None
            if os.name == "nt" and not self._is_windows_admin():
                relaunch = messagebox.askyesno(
                    "Administrator required",
                    "Live-disk access needs Administrator privileges.\n\n"
                    "Do you want to relaunch this app as Administrator now?",
                )
                if relaunch:
                    if self.relaunch_as_admin(show_messages=False):
                        self.root.after(250, self.root.destroy)
                    else:
                        messagebox.showerror("Relaunch failed", "Could not start elevated app. Please run manually as Administrator.")
                return None
            return (disk_path, "live")

        raw = self.image_path_var.get().strip()
        if not raw:
            messagebox.showwarning("Image required", "Please select a disk image first.")
            return None
        path = Path(raw)
        if not path.exists():
            messagebox.showerror("Image not found", f"The selected image does not exist:\n{path}")
            return None
        return (path, "image")

    def _run_task(self, status_text: str, task, on_success, *, timeout_ms: int | None = None, timeout_message: str | None = None) -> None:
        self._task_counter += 1
        task_id = self._task_counter
        self._active_task_id = task_id
        self._set_busy(True, status_text)

        if timeout_ms is not None:
            self.root.after(timeout_ms, lambda: self._handle_task_timeout(task_id, timeout_message))

        def worker() -> None:
            try:
                result = task()
            except Exception as exc:  # pragma: no cover - GUI-only path
                details = "".join(traceback.format_exception(exc))
                self.root.after(0, lambda: self._handle_error(task_id, exc, details))
                return

            def complete() -> None:
                if self._active_task_id != task_id:
                    return
                self._active_task_id = None
                self._set_busy(False)
                on_success(result)

            self.root.after(0, complete)

        threading.Thread(target=worker, daemon=True).start()

    def _handle_error(self, task_id: int, exc: Exception, details: str) -> None:
        if self._active_task_id != task_id:
            return
        self._active_task_id = None
        self._set_busy(False)
        self.status_var.set("An error occurred. See the dialog for details.")
        messagebox.showerror("Operation failed", f"{exc}\n\nDetails:\n{details}")

    def _handle_task_timeout(self, task_id: int, timeout_message: str | None) -> None:
        if self._active_task_id != task_id:
            return
        self._active_task_id = None
        self._set_busy(False)
        self.status_var.set("Operation timed out. Check warning for details.")
        messagebox.showwarning("Operation timed out", timeout_message or "The operation took too long and was stopped.")

    def _generate_demo_assets(self, demo_dir: Path) -> Path:
        generate_demo_assets(str(demo_dir))
        return demo_dir

    def _after_demo_generated(self, demo_dir: Path) -> None:
        self.input_type_var.set("image")
        self._on_input_type_change()
        self.image_path_var.set(str((demo_dir / "sample_corrupt_mbr.img").resolve()))
        self.status_var.set(f"Demo data generated in {demo_dir}. Corrupt sample loaded automatically.")
        messagebox.showinfo(
            "Demo ready",
            "Demo images and reports were created.\n\nThe corrupt sample has been loaded for you. Press 'Inspect Image' next.",
        )

    def _inspect_case(self, source_path: Path | str, input_type: str) -> dict[str, object]:
        source_str = str(source_path)
        analysis = analyze_image(
            source_str,
            sector_size=int(self.sector_size_var.get()),
            input_type=input_type,
            case_info={"input_type": input_type},
        )
        report_dir = Path(self.report_dir_var.get())
        report_dir.mkdir(parents=True, exist_ok=True)
        stem = Path(source_str).stem if input_type == "image" else "live_disk"
        json_report = report_dir / f"{stem}_analysis.json"
        html_report = report_dir / f"{stem}_analysis.html"
        plan_report = report_dir / f"{stem}_recovery_plan.json"
        write_json_report(analysis, str(json_report))
        write_html_report(analysis, str(html_report))
        export_recovery_plan(analysis, str(plan_report))
        return {
            "analysis": analysis,
            "json_report": json_report,
            "html_report": html_report,
            "plan_report": plan_report,
        }

    def _recover_case(self, source_path: Path | str, input_type: str) -> dict[str, object]:
        source_str = str(source_path)
        recovered_dir = Path(self.recovered_dir_var.get())
        recovered_dir.mkdir(parents=True, exist_ok=True)
        stem = Path(source_str).stem if input_type == "image" else "live_disk"
        suffix = Path(source_str).suffix if input_type == "image" else ".img"
        output_image = recovered_dir / f"{stem}_recovered{suffix or '.img'}"
        message = apply_recovery(source_str, str(output_image), sector_size=int(self.sector_size_var.get()), input_type=input_type)
        post_analysis = analyze_image(str(output_image), sector_size=int(self.sector_size_var.get()), input_type="image")

        report_dir = Path(self.report_dir_var.get())
        report_dir.mkdir(parents=True, exist_ok=True)
        html_report = report_dir / f"{output_image.stem}_analysis.html"
        json_report = report_dir / f"{output_image.stem}_analysis.json"
        write_html_report(post_analysis, str(html_report))
        write_json_report(post_analysis, str(json_report))
        return {
            "message": message,
            "output_image": output_image,
            "analysis": post_analysis,
            "html_report": html_report,
            "json_report": json_report,
        }

    def _export_partitions_case(self, source_path: Path | str, input_type: str) -> dict[str, object]:
        source_str = str(source_path)
        recovered_dir = Path(self.recovered_dir_var.get())
        recovered_dir.mkdir(parents=True, exist_ok=True)
        export_dir = recovered_dir / "exports"
        exported = extract_partitions(
            source_str,
            str(export_dir),
            sector_size=int(self.sector_size_var.get()),
            input_type=input_type,
            use_recovered=self.use_recovered_extract_var.get(),
        )
        return {"exported": exported, "export_dir": export_dir}

    def _after_partitions_exported(self, payload: dict[str, object]) -> None:
        exported = payload["exported"]
        assert isinstance(exported, list)
        export_dir = Path(payload["export_dir"])
        self.status_var.set(f"Exported {len(exported)} partition image(s) to {export_dir}.")
        messagebox.showinfo(
            "Partitions exported",
            f"Exported {len(exported)} partition image(s).\n\nFolder:\n{export_dir.resolve()}",
        )

    def _after_analysis(self, payload: dict[str, object]) -> None:
        analysis = payload["analysis"]
        assert isinstance(analysis, AnalysisResult)
        self.last_analysis = analysis
        self.last_html_report = Path(payload["html_report"])
        self._populate_analysis(analysis)
        self.status_var.set(f"Inspection complete. Reports saved in {self.report_dir_var.get()}.")

    def _after_recovery(self, payload: dict[str, object]) -> None:
        analysis = payload["analysis"]
        assert isinstance(analysis, AnalysisResult)
        self.last_analysis = analysis
        self.last_html_report = Path(payload["html_report"])
        self._populate_analysis(analysis)
        self.input_type_var.set("image")
        self._on_input_type_change()
        self.image_path_var.set(str(Path(payload["output_image"]).resolve()))
        self.status_var.set(f"{payload['message']} Repaired copy loaded into the workspace.")
        messagebox.showinfo(
            "Recovery complete",
            f"{payload['message']}\n\nRecovered image:\n{Path(payload['output_image']).resolve()}",
        )

    def _populate_analysis(self, analysis: AnalysisResult) -> None:
        summary_parts = [
            f"Image: {analysis.image_path}",
            f"Input type: {analysis.input_type}",
            f"Size: {analysis.image_size_bytes:,} bytes",
            f"Sector size: {analysis.sector_size}",
            f"Detected table: {analysis.primary_table.scheme if analysis.primary_table else 'Unknown'}",
            f"Backup GPT: {'Available' if analysis.backup_gpt else 'Not available'}",
            f"Scan candidates: {len(analysis.scan_candidates)}",
            f"Recovery proposed: {analysis.recovered_table.scheme if analysis.recovered_table else 'No'}",
            f"Case status: {analysis.partition_status}",
            f"Confidence score: {analysis.confidence_score}",
            f"Recovery method: {analysis.recovery_method}",
        ]
        self.summary_var.set("\n".join(summary_parts))
        self._fill_text(self.findings_text, self._as_bullet_text(analysis.findings))
        self._fill_text(self.recommendations_text, self._as_bullet_text(analysis.recommendations))
        self._populate_partition_tree(analysis)
        self._set_json_text(json.dumps(analysis.to_dict(), indent=2))
        self._populate_hex_view(analysis)

    def _populate_partition_tree(self, analysis: AnalysisResult) -> None:
        for item in self.partition_tree.get_children():
            self.partition_tree.delete(item)

        def add_group(kind: str, table: TableInfo | None) -> None:
            if table is None:
                return
            for partition in table.partitions:
                self._insert_partition_row(self._partition_values(kind, partition))

        add_group("Detected", analysis.primary_table)
        add_group("Backup GPT", analysis.backup_gpt)
        for partition in analysis.scan_candidates:
            self._insert_partition_row(self._partition_values("Scan Hit", partition))
        add_group("Recovery", analysis.recovered_table)

    def _partition_values(self, kind: str, partition: PartitionRecord) -> tuple[object, ...]:
        return (
            kind,
            partition.index if partition.index is not None else "-",
            partition.start_lba,
            partition.end_lba,
            partition.size_lba,
            partition.partition_type,
            partition.filesystem,
            partition.source,
            round(partition.confidence, 2),
        )

    def _fill_text(self, widget, text: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def _set_json_text(self, text: str) -> None:
        self.json_text.configure(state="normal")
        self.json_text.delete("1.0", "end")
        self.json_text.insert("1.0", text)
        self.json_text.configure(state="disabled")

    def _set_hex_text(self, text: str) -> None:
        self.hex_text.configure(state="normal")
        self.hex_text.delete("1.0", "end")
        self.hex_text.insert("1.0", text)
        self.hex_text.configure(state="disabled")

    def _populate_hex_view(self, analysis: AnalysisResult) -> None:
        self.hex_sections = dict(analysis.hex_preview)
        if not self.hex_sections:
            self.hex_section_combo.configure(values=())
            self.hex_section_var.set("")
            self._set_hex_text("Hex preview is not available for this case.")
            return

        keys = list(self.hex_sections.keys())
        self.hex_section_combo.configure(values=keys)
        current = self.hex_section_var.get()
        self.hex_section_var.set(current if current in self.hex_sections else keys[0])
        self._set_hex_text(self.hex_sections.get(self.hex_section_var.get(), ""))

    def _on_hex_section_change(self, _event=None) -> None:
        section = self.hex_section_var.get()
        self._set_hex_text(self.hex_sections.get(section, "No data for selected section."))

    def _insert_partition_row(self, values: tuple[object, ...]) -> None:
        row_index = len(self.partition_tree.get_children())
        tag = "even" if row_index % 2 == 0 else "odd"
        self.partition_tree.insert("", "end", values=values, tags=(tag,))

    def _is_windows_admin(self) -> bool:
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False

    def _as_bullet_text(self, items: list[str]) -> str:
        if not items:
            return "- None"
        return "\n".join(f"- {item}" for item in items)


def launch_gui() -> None:
    app = PartitionRecoveryApp()
    app.run()
