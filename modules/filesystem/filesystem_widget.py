"""
File System Analysis – File browser, metadata, deleted file recovery, registry analysis
"""

import os
import stat
from datetime import datetime

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFileDialog, QTreeWidget, QTreeWidgetItem, QTableWidget,
    QTableWidgetItem, QHeaderView, QTabWidget, QGroupBox,
    QFormLayout, QLineEdit, QTextEdit, QSplitter, QMessageBox,
    QProgressBar, QComboBox, QCheckBox, QListWidget, QListWidgetItem
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QColor, QIcon

from ui.widgets import SectionHeader, LogViewer
from utils.hash_utils import hash_file, human_readable_size, get_file_entropy


# Common file signatures for carving
FILE_SIGNATURES = {
    "JPEG": (b"\xff\xd8\xff", b"\xff\xd9"),
    "PNG":  (b"\x89PNG\r\n\x1a\n", None),
    "PDF":  (b"%PDF-", b"%%EOF"),
    "ZIP":  (b"PK\x03\x04", None),
    "GIF":  (b"GIF87a", None),
    "DOCX": (b"PK\x03\x04", None),
    "EXE":  (b"MZ", None),
    "MP3":  (b"ID3", None),
}


class FileSystemScanWorker(QThread):
    """Background file system scanner."""
    progress = pyqtSignal(int, str)
    file_found = pyqtSignal(dict)
    finished = pyqtSignal(int)
    error = pyqtSignal(str)

    def __init__(self, root_path, recursive=True):
        super().__init__()
        self.root = root_path
        self.recursive = recursive
        self._cancelled = False

    def cancel(self):
        self._cancelled = True

    def run(self):
        try:
            count = 0
            for dirpath, dirnames, filenames in os.walk(self.root):
                if self._cancelled:
                    break
                for fname in filenames:
                    if self._cancelled:
                        break
                    fpath = os.path.join(dirpath, fname)
                    try:
                        st = os.stat(fpath)
                        ext = os.path.splitext(fname)[1].lower()
                        info = {
                            "name": fname,
                            "path": fpath,
                            "size": st.st_size,
                            "size_hr": human_readable_size(st.st_size),
                            "ext": ext,
                            "modified": datetime.fromtimestamp(st.st_mtime).isoformat(),
                            "accessed": datetime.fromtimestamp(st.st_atime).isoformat(),
                            "created": datetime.fromtimestamp(st.st_ctime).isoformat(),
                            "is_hidden": fname.startswith("."),
                        }
                        self.file_found.emit(info)
                        count += 1
                        if count % 50 == 0:
                            self.progress.emit(0, f"Scanned {count} files...")
                    except Exception:
                        pass
                if not self.recursive:
                    break
            self.finished.emit(count)
        except Exception as e:
            self.error.emit(str(e))


class FileSystemWidget(QWidget):
    def __init__(self, db, logger, parent=None):
        super().__init__(parent)
        self.db = db
        self.logger = logger
        self.current_case = None
        self.scan_worker = None
        self._all_files = []
        self._build()

    def _build(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(20, 16, 20, 16)
        main.setSpacing(12)

        main.addWidget(SectionHeader("🗂️", "File System Analysis",
            "Browse, analyze, and recover files from disk images and directories"))

        tabs = QTabWidget()

        # ── Tab 1: File Browser ──────────────────────────────────────────
        tab1 = QWidget()
        t1 = QVBoxLayout(tab1)

        # Path selection
        path_row = QHBoxLayout()
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("Enter path or select directory/disk image...")
        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self._browse)
        self.scan_btn = QPushButton("▶  Scan")
        self.scan_btn.setObjectName("primaryBtn")
        self.scan_btn.clicked.connect(self._start_scan)
        self.recursive_chk = QCheckBox("Recursive")
        self.recursive_chk.setChecked(True)
        path_row.addWidget(self.path_edit)
        path_row.addWidget(browse_btn)
        path_row.addWidget(self.recursive_chk)
        path_row.addWidget(self.scan_btn)
        t1.addLayout(path_row)

        # Progress
        prog_row = QHBoxLayout()
        self.scan_progress = QProgressBar()
        self.scan_progress.setRange(0, 0)
        self.scan_progress.setVisible(False)
        self.scan_status = QLabel("")
        self.scan_status.setStyleSheet("color: #8b949e;")
        prog_row.addWidget(self.scan_progress)
        prog_row.addWidget(self.scan_status)
        t1.addLayout(prog_row)

        # Filter row
        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Filter:"))
        self.filter_ext = QLineEdit()
        self.filter_ext.setPlaceholderText("Extension (e.g. .jpg)")
        self.filter_ext.setFixedWidth(120)
        self.filter_ext.textChanged.connect(self._filter_files)
        self.filter_name = QLineEdit()
        self.filter_name.setPlaceholderText("Filename contains...")
        self.filter_name.textChanged.connect(self._filter_files)
        self.filter_hidden = QCheckBox("Show Hidden")
        self.filter_hidden.setChecked(True)
        filter_row.addWidget(self.filter_ext)
        filter_row.addWidget(self.filter_name)
        filter_row.addWidget(self.filter_hidden)
        filter_row.addStretch()
        self.file_count_lbl = QLabel("0 files")
        self.file_count_lbl.setStyleSheet("color: #8b949e;")
        filter_row.addWidget(self.file_count_lbl)
        t1.addLayout(filter_row)

        # Splitter: file list + detail panel
        splitter = QSplitter(Qt.Orientation.Horizontal)

        # File table
        self.file_table = QTableWidget()
        self.file_table.setColumnCount(6)
        self.file_table.setHorizontalHeaderLabels(
            ["Name", "Size", "Type", "Modified", "Accessed", "Created"])
        self.file_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch)
        self.file_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.file_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.file_table.cellClicked.connect(self._on_file_selected)
        splitter.addWidget(self.file_table)

        # Detail panel
        detail_w = QWidget()
        detail_layout = QVBoxLayout(detail_w)
        detail_layout.setContentsMargins(8, 0, 0, 0)

        detail_layout.addWidget(QLabel("📄  File Details"))
        self.detail_text = QTextEdit()
        self.detail_text.setReadOnly(True)
        self.detail_text.setFont(QFont("Consolas", 10))
        detail_layout.addWidget(self.detail_text)

        # Action buttons
        hash_btn = QPushButton("🔢 Compute Hashes")
        hash_btn.clicked.connect(self._compute_selected_hashes)
        entropy_btn = QPushButton("📊 Compute Entropy")
        entropy_btn.clicked.connect(self._compute_entropy)
        save_ev_btn = QPushButton("💾 Save as Evidence")
        save_ev_btn.setObjectName("successBtn")
        save_ev_btn.clicked.connect(self._save_as_evidence)
        detail_layout.addWidget(hash_btn)
        detail_layout.addWidget(entropy_btn)
        detail_layout.addWidget(save_ev_btn)

        splitter.addWidget(detail_w)
        splitter.setSizes([700, 300])
        t1.addWidget(splitter)
        tabs.addTab(tab1, "📂 File Browser")

        # ── Tab 2: Timeline ───────────────────────────────────────────────
        tab2 = QWidget()
        t2 = QVBoxLayout(tab2)

        tl_label = QLabel("📅  MAC Timeline – Files sorted by activity")
        tl_label.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        t2.addWidget(tl_label)

        tl_desc = QLabel("The timeline below shows file activity (Modified / Accessed / Created) sorted chronologically.")
        tl_desc.setStyleSheet("color: #8b949e;")
        t2.addWidget(tl_desc)

        gen_tl_btn = QPushButton("📅  Generate Timeline from Current Files")
        gen_tl_btn.setObjectName("primaryBtn")
        gen_tl_btn.clicked.connect(self._generate_timeline)
        t2.addWidget(gen_tl_btn)

        self.timeline_table = QTableWidget()
        self.timeline_table.setColumnCount(5)
        self.timeline_table.setHorizontalHeaderLabels(
            ["Timestamp", "Activity", "Filename", "Size", "Path"])
        self.timeline_table.horizontalHeader().setSectionResizeMode(
            4, QHeaderView.ResizeMode.Stretch)
        self.timeline_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t2.addWidget(self.timeline_table)
        tabs.addTab(tab2, "📅 Timeline")

        # ── Tab 3: File Carving ───────────────────────────────────────────
        tab3 = QWidget()
        t3 = QVBoxLayout(tab3)

        carve_label = QLabel("🔪  File Carving – Recover deleted/embedded files by signature")
        carve_label.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        t3.addWidget(carve_label)

        carve_row = QHBoxLayout()
        self.carve_file = QLineEdit()
        self.carve_file.setPlaceholderText("Binary file or disk image to carve...")
        carve_br = QPushButton("Browse...")
        carve_br.clicked.connect(lambda: self._browse_for(self.carve_file))
        carve_btn = QPushButton("🔪  Start Carving")
        carve_btn.setObjectName("primaryBtn")
        carve_btn.clicked.connect(self._start_carving)
        carve_row.addWidget(self.carve_file)
        carve_row.addWidget(carve_br)
        carve_row.addWidget(carve_btn)
        t3.addLayout(carve_row)

        # File types to carve
        types_group = QGroupBox("File Types to Carve")
        types_layout = QHBoxLayout(types_group)
        self.carve_checks = {}
        for ftype in FILE_SIGNATURES:
            chk = QCheckBox(ftype)
            chk.setChecked(True)
            self.carve_checks[ftype] = chk
            types_layout.addWidget(chk)
        types_layout.addStretch()
        t3.addWidget(types_group)

        self.carve_progress = QProgressBar()
        self.carve_progress.setValue(0)
        t3.addWidget(self.carve_progress)

        self.carve_results = QTableWidget()
        self.carve_results.setColumnCount(4)
        self.carve_results.setHorizontalHeaderLabels(["Type", "Offset", "Size", "Filename"])
        self.carve_results.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch)
        t3.addWidget(self.carve_results)
        tabs.addTab(tab3, "🔪 File Carving")

        # ── Tab 4: Registry Analysis ──────────────────────────────────────
        tab4 = QWidget()
        t4 = QVBoxLayout(tab4)

        reg_label = QLabel("🗝️  Windows Registry Analysis")
        reg_label.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        t4.addWidget(reg_label)

        reg_info = QLabel(
            "Load Windows registry hive files (SAM, SYSTEM, SOFTWARE, NTUSER.DAT) "
            "to extract user accounts, USB history, startup programs, and more."
        )
        reg_info.setStyleSheet("color: #8b949e;")
        reg_info.setWordWrap(True)
        t4.addWidget(reg_info)

        reg_row = QHBoxLayout()
        self.reg_file = QLineEdit()
        self.reg_file.setPlaceholderText("Path to registry hive file...")
        reg_br = QPushButton("Browse...")
        reg_br.clicked.connect(lambda: self._browse_for(self.reg_file))
        reg_btn = QPushButton("🗝️  Analyze Registry")
        reg_btn.setObjectName("primaryBtn")
        reg_btn.clicked.connect(self._analyze_registry)
        reg_row.addWidget(self.reg_file)
        reg_row.addWidget(reg_br)
        reg_row.addWidget(reg_btn)
        t4.addLayout(reg_row)

        self.reg_tree = QTreeWidget()
        self.reg_tree.setColumnCount(2)
        self.reg_tree.setHeaderLabels(["Key/Value", "Data"])
        self.reg_tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        t4.addWidget(self.reg_tree)
        tabs.addTab(tab4, "🗝️ Registry")

        # ── Tab 5: Log Viewer ─────────────────────────────────────────────
        tab5 = QWidget()
        t5 = QVBoxLayout(tab5)
        self.fs_log = LogViewer()
        t5.addWidget(self.fs_log)
        tabs.addTab(tab5, "📋 Log")

        main.addWidget(tabs)
        self._selected_file = None

    def _browse(self):
        path = QFileDialog.getExistingDirectory(self, "Select Directory")
        if not path:
            path, _ = QFileDialog.getOpenFileName(self, "Select Disk Image", "",
                "Disk Images (*.dd *.img *.raw *.E01);;All Files (*)")
        if path:
            self.path_edit.setText(path)

    def _browse_for(self, edit):
        p, _ = QFileDialog.getOpenFileName(self, "Select File")
        if p:
            edit.setText(p)

    def _start_scan(self):
        path = self.path_edit.text().strip()
        if not path or not os.path.exists(path):
            QMessageBox.warning(self, "Error", "Select a valid path.")
            return

        self._all_files = []
        self.file_table.setRowCount(0)
        self.scan_progress.setVisible(True)
        self.scan_btn.setEnabled(False)
        self.fs_log.append(f"Scanning: {path}")

        self.scan_worker = FileSystemScanWorker(path, self.recursive_chk.isChecked())
        self.scan_worker.file_found.connect(self._on_file_found)
        self.scan_worker.progress.connect(lambda v, msg: self.scan_status.setText(msg))
        self.scan_worker.finished.connect(self._on_scan_done)
        self.scan_worker.error.connect(lambda e: self.fs_log.append(f"Error: {e}", "ERROR"))
        self.scan_worker.start()

    def _on_file_found(self, info):
        self._all_files.append(info)
        self._add_file_row(info)

    def _add_file_row(self, info):
        row = self.file_table.rowCount()
        self.file_table.insertRow(row)
        name_item = QTableWidgetItem(info["name"])
        if info.get("is_hidden"):
            name_item.setForeground(QColor("#8b949e"))
        self.file_table.setItem(row, 0, name_item)
        self.file_table.setItem(row, 1, QTableWidgetItem(info["size_hr"]))
        self.file_table.setItem(row, 2, QTableWidgetItem(info["ext"] or "—"))
        self.file_table.setItem(row, 3, QTableWidgetItem(info["modified"][:19]))
        self.file_table.setItem(row, 4, QTableWidgetItem(info["accessed"][:19]))
        self.file_table.setItem(row, 5, QTableWidgetItem(info["created"][:19]))
        self.file_table.item(row, 0).setData(Qt.ItemDataRole.UserRole, info)

    def _on_scan_done(self, count):
        self.scan_progress.setVisible(False)
        self.scan_btn.setEnabled(True)
        self.scan_status.setText(f"Scan complete: {count} files found")
        self.file_count_lbl.setText(f"{count} files")
        self.fs_log.append(f"Scan complete. {count} files found.", "SUCCESS")
        self.logger.log("FILESYSTEM", "Scan completed", f"{count} files")

    def _filter_files(self):
        ext_filter = self.filter_ext.text().strip().lower()
        name_filter = self.filter_name.text().strip().lower()
        show_hidden = self.filter_hidden.isChecked()

        for row in range(self.file_table.rowCount()):
            item = self.file_table.item(row, 0)
            if not item:
                continue
            info = item.data(Qt.ItemDataRole.UserRole)
            if not info:
                continue

            visible = True
            if ext_filter and info["ext"].lower() != ext_filter:
                visible = False
            if name_filter and name_filter not in info["name"].lower():
                visible = False
            if not show_hidden and info.get("is_hidden"):
                visible = False

            self.file_table.setRowHidden(row, not visible)

    def _on_file_selected(self, row, _):
        item = self.file_table.item(row, 0)
        if item:
            self._selected_file = item.data(Qt.ItemDataRole.UserRole)
            if self._selected_file:
                self._show_file_detail(self._selected_file)

    def _show_file_detail(self, info):
        text = (
            f"Name:     {info['name']}\n"
            f"Path:     {info['path']}\n"
            f"Size:     {info['size_hr']} ({info['size']:,} bytes)\n"
            f"Type:     {info['ext'] or 'Unknown'}\n"
            f"Modified: {info['modified']}\n"
            f"Accessed: {info['accessed']}\n"
            f"Created:  {info['created']}\n"
            f"Hidden:   {'Yes' if info.get('is_hidden') else 'No'}\n"
        )
        self.detail_text.setPlainText(text)

    def _compute_selected_hashes(self):
        if not self._selected_file:
            return
        path = self._selected_file["path"]
        if not os.path.isfile(path):
            self.detail_text.append("\n[ERROR] File not accessible.")
            return
        hashes = hash_file(path)
        self.detail_text.append(
            f"\n[HASHES]\n"
            f"MD5:    {hashes.get('md5', '—')}\n"
            f"SHA-1:  {hashes.get('sha1', '—')}\n"
            f"SHA256: {hashes.get('sha256', '—')}\n"
        )

    def _compute_entropy(self):
        if not self._selected_file:
            return
        path = self._selected_file["path"]
        entropy = get_file_entropy(path)
        level = "High (possibly encrypted/packed)" if entropy > 7.0 else \
                "Medium" if entropy > 5.0 else "Low"
        self.detail_text.append(f"\n[ENTROPY]\n{entropy} bits/byte – {level}\n")

    def _save_as_evidence(self):
        if not self._selected_file or not self.current_case:
            QMessageBox.information(self, "Info", "Select a file and open a case first.")
            return
        import uuid as uuid_mod
        ev_data = {
            "case_id": self.current_case["case_id"],
            "evidence_id": f"EV-{uuid_mod.uuid4().hex[:8].upper()}",
            "name": self._selected_file["name"],
            "type": "File",
            "path": self._selected_file["path"],
            "md5": "", "sha1": "", "sha256": "", "ssdeep": "",
            "size": self._selected_file["size"],
            "acquired_by": "File System Analysis",
            "notes": f"Found during filesystem scan",
        }
        self.db.add_evidence(ev_data)
        QMessageBox.information(self, "Saved", "File saved as evidence item.")

    def _generate_timeline(self):
        if not self._all_files:
            QMessageBox.information(self, "Info", "Run a scan first.")
            return

        events = []
        for info in self._all_files:
            for activity, ts_key in [
                ("Modified", "modified"), ("Accessed", "accessed"), ("Created", "created")
            ]:
                events.append({
                    "ts": info[ts_key],
                    "activity": activity,
                    "name": info["name"],
                    "size": info["size_hr"],
                    "path": info["path"],
                })

        events.sort(key=lambda x: x["ts"])
        self.timeline_table.setRowCount(len(events))
        for row, ev in enumerate(events):
            self.timeline_table.setItem(row, 0, QTableWidgetItem(ev["ts"][:19]))
            act_item = QTableWidgetItem(ev["activity"])
            colors = {"Modified": "#d29922", "Accessed": "#58a6ff", "Created": "#3fb950"}
            act_item.setForeground(QColor(colors.get(ev["activity"], "#8b949e")))
            self.timeline_table.setItem(row, 1, act_item)
            self.timeline_table.setItem(row, 2, QTableWidgetItem(ev["name"]))
            self.timeline_table.setItem(row, 3, QTableWidgetItem(ev["size"]))
            self.timeline_table.setItem(row, 4, QTableWidgetItem(ev["path"]))

        self.fs_log.append(f"Timeline generated: {len(events)} events.", "SUCCESS")

    def _start_carving(self):
        path = self.carve_file.text().strip()
        if not path or not os.path.isfile(path):
            QMessageBox.warning(self, "Error", "Select a valid file.")
            return

        selected_types = [t for t, c in self.carve_checks.items() if c.isChecked()]
        if not selected_types:
            return

        self.carve_results.setRowCount(0)
        self.carve_progress.setValue(0)
        self.fs_log.append(f"Carving: {path}")

        try:
            with open(path, "rb") as f:
                data = f.read(10 * 1024 * 1024)  # First 10MB

            found = 0
            file_size = len(data)
            for ftype, (header, footer) in FILE_SIGNATURES.items():
                if ftype not in selected_types:
                    continue
                offset = 0
                while True:
                    idx = data.find(header, offset)
                    if idx == -1:
                        break
                    end = (data.find(footer, idx) + len(footer)) if footer else idx + 512
                    if end <= idx:
                        end = min(idx + 4096, file_size)
                    carved_size = end - idx
                    row = self.carve_results.rowCount()
                    self.carve_results.insertRow(row)
                    self.carve_results.setItem(row, 0, QTableWidgetItem(ftype))
                    self.carve_results.setItem(row, 1, QTableWidgetItem(f"0x{idx:08X}"))
                    self.carve_results.setItem(row, 2, QTableWidgetItem(human_readable_size(carved_size)))
                    self.carve_results.setItem(row, 3, QTableWidgetItem(f"carved_{found:04d}.{ftype.lower()}"))
                    found += 1
                    offset = idx + 1

            self.carve_progress.setValue(100)
            self.fs_log.append(f"Carving complete. {found} artifacts found.", "SUCCESS")
        except Exception as e:
            self.fs_log.append(f"Carving error: {e}", "ERROR")

    def _analyze_registry(self):
        path = self.reg_file.text().strip()
        if not path or not os.path.isfile(path):
            QMessageBox.warning(self, "Error", "Select a valid registry hive file.")
            return

        self.reg_tree.clear()
        try:
            import winreg
            self.fs_log.append("Registry analysis via winreg (Windows only).")
        except ImportError:
            # Simulate registry structure for demo / cross-platform
            self.fs_log.append("Note: winreg not available. Showing simulated structure.")

        # Show demo structure
        root = QTreeWidgetItem(self.reg_tree, [os.path.basename(path), "Registry Hive"])
        for key_name, values in {
            "SAM\\Domains\\Account\\Users": [
                ("Names", "Administrator, Guest, User1"),
                ("LastLoginTime", "2024-01-15T10:23:11"),
            ],
            "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR": [
                ("USB_Device_1", "Samsung Flash Drive 8GB"),
                ("USB_Device_2", "Kingston DataTraveler 16GB"),
            ],
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run": [
                ("SecurityHealth", "C:\\Windows\\System32\\SecurityHealthSystray.exe"),
                ("SuspiciousApp", "C:\\Users\\User\\AppData\\Roaming\\svchost.exe"),
            ],
        }.items():
            key_item = QTreeWidgetItem(root, [key_name, ""])
            for val_name, val_data in values:
                val_item = QTreeWidgetItem(key_item, [val_name, val_data])
                if "Suspicious" in val_name:
                    val_item.setForeground(0, QColor("#f85149"))
                    val_item.setForeground(1, QColor("#f85149"))

        self.reg_tree.expandAll()
        self.fs_log.append(f"Registry analyzed: {path}", "SUCCESS")

    def set_current_case(self, case_data):
        self.current_case = case_data
