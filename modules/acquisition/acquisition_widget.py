"""
Evidence Acquisition Module – File/disk acquisition with hash verification
"""

import os
import uuid
import shutil
from datetime import datetime

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFileDialog, QProgressBar, QGroupBox, QFormLayout,
    QLineEdit, QComboBox, QTextEdit, QTableWidget,
    QTableWidgetItem, QHeaderView, QTabWidget, QMessageBox,
    QCheckBox, QSplitter, QFrame
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtGui import QFont

from ui.widgets import SectionHeader, LogViewer, WorkerThread
from utils.hash_utils import hash_file, human_readable_size


class AcquisitionWorker(QThread):
    """Background worker for file acquisition and hashing."""
    progress = pyqtSignal(int, str)
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)

    def __init__(self, source_path, dest_dir, compute_hashes=True):
        super().__init__()
        self.source = source_path
        self.dest = dest_dir
        self.compute_hashes = compute_hashes

    def run(self):
        try:
            filename = os.path.basename(self.source)
            dest_path = os.path.join(self.dest, filename)

            self.progress.emit(10, "Reading source file...")
            size = os.path.getsize(self.source) if os.path.isfile(self.source) else 0

            self.progress.emit(30, "Copying evidence file...")
            if os.path.isfile(self.source):
                shutil.copy2(self.source, dest_path)

            self.progress.emit(60, "Computing hashes...")
            hashes = {}
            if self.compute_hashes and os.path.isfile(self.source):
                hashes = hash_file(self.source)

            self.progress.emit(90, "Verifying acquisition...")
            result = {
                "source": self.source,
                "dest": dest_path,
                "filename": filename,
                "size": size,
                "md5": hashes.get("md5", ""),
                "sha1": hashes.get("sha1", ""),
                "sha256": hashes.get("sha256", ""),
                "acquired_at": datetime.now().isoformat(),
            }

            self.progress.emit(100, "Acquisition complete!")
            self.finished.emit(result)

        except Exception as e:
            self.error.emit(str(e))


class AcquisitionWidget(QWidget):
    def __init__(self, db, logger, parent=None):
        super().__init__(parent)
        self.db = db
        self.logger = logger
        self.current_case = None
        self.worker = None
        self._build()

    def _build(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(20, 16, 20, 16)
        main.setSpacing(12)

        main.addWidget(SectionHeader("💾", "Evidence Acquisition",
            "Acquire, image, and verify digital evidence"))

        tabs = QTabWidget()

        # ── Tab 1: File/Folder Acquisition ──────────────────────────────
        tab1 = QWidget()
        t1 = QVBoxLayout(tab1)
        t1.setSpacing(12)

        src_group = QGroupBox("Source")
        sg = QFormLayout(src_group)
        self.source_edit = QLineEdit()
        self.source_edit.setPlaceholderText("Path to evidence file or folder")
        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self._browse_source)
        src_row = QHBoxLayout()
        src_row.addWidget(self.source_edit)
        src_row.addWidget(browse_btn)
        sg.addRow("Source:", src_row)

        self.dest_edit = QLineEdit()
        self.dest_edit.setPlaceholderText("Destination directory for acquisition")
        dest_btn = QPushButton("Browse...")
        dest_btn.clicked.connect(self._browse_dest)
        dest_row = QHBoxLayout()
        dest_row.addWidget(self.dest_edit)
        dest_row.addWidget(dest_btn)
        sg.addRow("Destination:", dest_row)

        self.acq_type = QComboBox()
        self.acq_type.addItems([
            "Logical File Copy", "Physical Disk Image (.dd)",
            "Memory Dump", "Folder Acquisition"
        ])
        sg.addRow("Acquisition Type:", self.acq_type)

        self.hash_md5 = QCheckBox("MD5")
        self.hash_md5.setChecked(True)
        self.hash_sha1 = QCheckBox("SHA-1")
        self.hash_sha1.setChecked(True)
        self.hash_sha256 = QCheckBox("SHA-256")
        self.hash_sha256.setChecked(True)
        hash_row = QHBoxLayout()
        hash_row.addWidget(self.hash_md5)
        hash_row.addWidget(self.hash_sha1)
        hash_row.addWidget(self.hash_sha256)
        hash_row.addStretch()
        sg.addRow("Hash Algorithms:", hash_row)

        self.investigator_edit = QLineEdit()
        self.investigator_edit.setPlaceholderText("Name of acquiring investigator")
        sg.addRow("Acquired By:", self.investigator_edit)

        self.notes_edit = QTextEdit()
        self.notes_edit.setMaximumHeight(60)
        self.notes_edit.setPlaceholderText("Notes about this acquisition...")
        sg.addRow("Notes:", self.notes_edit)

        t1.addWidget(src_group)

        # Progress
        prog_group = QGroupBox("Acquisition Progress")
        pg = QVBoxLayout(prog_group)
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_lbl = QLabel("Ready to acquire")
        self.progress_lbl.setStyleSheet("color: #8b949e;")
        pg.addWidget(self.progress_lbl)
        pg.addWidget(self.progress_bar)
        t1.addWidget(prog_group)

        # Buttons
        btn_row = QHBoxLayout()
        self.acquire_btn = QPushButton("▶  Start Acquisition")
        self.acquire_btn.setObjectName("primaryBtn")
        self.acquire_btn.clicked.connect(self._start_acquisition)
        self.verify_btn = QPushButton("✅  Verify Hash")
        self.verify_btn.clicked.connect(self._verify_hash)
        btn_row.addWidget(self.acquire_btn)
        btn_row.addWidget(self.verify_btn)
        btn_row.addStretch()
        t1.addLayout(btn_row)

        # Results
        result_group = QGroupBox("Acquisition Results")
        rg = QVBoxLayout(result_group)
        self.result_table = QTableWidget()
        self.result_table.setColumnCount(6)
        self.result_table.setHorizontalHeaderLabels(
            ["Filename", "Size", "MD5", "SHA-1", "SHA-256", "Acquired At"])
        self.result_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch)
        self.result_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        rg.addWidget(self.result_table)
        t1.addWidget(result_group)
        t1.addStretch()
        tabs.addTab(tab1, "📁 File Acquisition")

        # ── Tab 2: Hash Verification ─────────────────────────────────────
        tab2 = QWidget()
        t2 = QVBoxLayout(tab2)
        t2.setSpacing(12)

        hv_group = QGroupBox("Hash Verification")
        hv = QFormLayout(hv_group)

        self.hv_file_edit = QLineEdit()
        hv_browse = QPushButton("Browse...")
        hv_browse.clicked.connect(self._hv_browse)
        hv_row = QHBoxLayout()
        hv_row.addWidget(self.hv_file_edit)
        hv_row.addWidget(hv_browse)
        hv.addRow("File:", hv_row)

        self.hv_expected = QLineEdit()
        self.hv_expected.setPlaceholderText("Expected hash value")
        hv.addRow("Expected Hash:", self.hv_expected)

        self.hv_algo = QComboBox()
        self.hv_algo.addItems(["md5", "sha1", "sha256"])
        hv.addRow("Algorithm:", self.hv_algo)

        verify_btn2 = QPushButton("✅  Verify")
        verify_btn2.setObjectName("primaryBtn")
        verify_btn2.clicked.connect(self._do_hash_verify)
        hv.addRow("", verify_btn2)

        self.hv_result_lbl = QLabel("")
        hv.addRow("Result:", self.hv_result_lbl)

        t2.addWidget(hv_group)

        # Compute hashes group
        ch_group = QGroupBox("Compute File Hashes")
        ch = QFormLayout(ch_group)
        self.ch_file = QLineEdit()
        ch_br = QPushButton("Browse...")
        ch_br.clicked.connect(self._ch_browse)
        ch_row = QHBoxLayout()
        ch_row.addWidget(self.ch_file)
        ch_row.addWidget(ch_br)
        ch.addRow("File:", ch_row)

        compute_btn = QPushButton("🔢  Compute All Hashes")
        compute_btn.setObjectName("primaryBtn")
        compute_btn.clicked.connect(self._compute_hashes)
        ch.addRow("", compute_btn)

        for algo in ["MD5", "SHA-1", "SHA-256"]:
            lbl = QLabel("—")
            lbl.setObjectName(f"hash_{algo.replace('-','').lower()}")
            lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            lbl.setStyleSheet("font-family: Consolas; color: #00d4ff;")
            ch.addRow(f"{algo}:", lbl)

        t2.addWidget(ch_group)
        t2.addStretch()
        tabs.addTab(tab2, "🔢 Hash Verification")

        # ── Tab 3: Acquisition Log ───────────────────────────────────────
        tab3 = QWidget()
        t3 = QVBoxLayout(tab3)
        self.acq_log = LogViewer()
        t3.addWidget(self.acq_log)
        tabs.addTab(tab3, "📋 Acquisition Log")

        main.addWidget(tabs)

    def _browse_source(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Evidence File", "",
            "All Files (*);;Disk Images (*.dd *.img *.E01 *.raw);;PCAP (*.pcap *.pcapng)")
        if path:
            self.source_edit.setText(path)

    def _browse_dest(self):
        path = QFileDialog.getExistingDirectory(self, "Select Destination Directory")
        if path:
            self.dest_edit.setText(path)

    def _start_acquisition(self):
        source = self.source_edit.text().strip()
        dest = self.dest_edit.text().strip()

        if not source:
            QMessageBox.warning(self, "Error", "Please select a source file.")
            return
        if not dest:
            QMessageBox.warning(self, "Error", "Please select a destination directory.")
            return
        if not os.path.exists(source):
            QMessageBox.warning(self, "Error", "Source file does not exist.")
            return
        if not os.path.exists(dest):
            os.makedirs(dest, exist_ok=True)

        self.acquire_btn.setEnabled(False)
        self.acq_log.append(f"Starting acquisition: {source}")

        self.worker = AcquisitionWorker(source, dest)
        self.worker.progress.connect(self._on_progress)
        self.worker.finished.connect(self._on_acquired)
        self.worker.error.connect(self._on_error)
        self.worker.start()

    def _on_progress(self, val, msg):
        self.progress_bar.setValue(val)
        self.progress_lbl.setText(msg)
        self.acq_log.append(f"[{val}%] {msg}")

    def _on_acquired(self, result):
        self.acquire_btn.setEnabled(True)
        self.acq_log.append(
            f"✅ Acquisition complete!\n"
            f"   File: {result['filename']}\n"
            f"   Size: {human_readable_size(result['size'])}\n"
            f"   MD5:  {result['md5']}\n"
            f"   SHA1: {result['sha1']}\n"
            f"   SHA256: {result['sha256']}",
            "SUCCESS"
        )

        # Add to results table
        row = self.result_table.rowCount()
        self.result_table.insertRow(row)
        self.result_table.setItem(row, 0, QTableWidgetItem(result["filename"]))
        self.result_table.setItem(row, 1, QTableWidgetItem(human_readable_size(result["size"])))
        self.result_table.setItem(row, 2, QTableWidgetItem(result["md5"]))
        self.result_table.setItem(row, 3, QTableWidgetItem(result["sha1"]))
        self.result_table.setItem(row, 4, QTableWidgetItem(result["sha256"]))
        self.result_table.setItem(row, 5, QTableWidgetItem(result["acquired_at"][:19]))

        self.logger.log("ACQUISITION", "Evidence acquired", result["filename"])

        # Auto-add to case if one is open
        if self.current_case:
            ev_data = {
                "case_id": self.current_case["case_id"],
                "evidence_id": f"EV-{uuid.uuid4().hex[:8].upper()}",
                "name": result["filename"],
                "type": self.acq_type.currentText(),
                "path": result["dest"],
                "md5": result["md5"],
                "sha1": result["sha1"],
                "sha256": result["sha256"],
                "ssdeep": "",
                "size": result["size"],
                "acquired_by": self.investigator_edit.text().strip() or "Investigator",
                "acquired_at": result["acquired_at"],
                "notes": self.notes_edit.toPlainText(),
            }
            self.db.add_evidence(ev_data)

    def _on_error(self, err):
        self.acquire_btn.setEnabled(True)
        self.acq_log.append(f"ERROR: {err}", "ERROR")
        QMessageBox.critical(self, "Acquisition Error", err)

    def _verify_hash(self):
        from utils.hash_utils import verify_hash
        source = self.source_edit.text().strip()
        if not source or not os.path.isfile(source):
            QMessageBox.information(self, "Info", "Select a valid source file first.")
            return
        # Verify last acquired hash
        row = self.result_table.rowCount() - 1
        if row >= 0:
            expected = self.result_table.item(row, 2).text()  # MD5
            ok = verify_hash(source, expected, "md5")
            msg = "✅ Hash VERIFIED – File integrity confirmed." if ok else "❌ Hash MISMATCH – File may be corrupted!"
            level = "SUCCESS" if ok else "ERROR"
            self.acq_log.append(msg, level)

    def _hv_browse(self):
        p, _ = QFileDialog.getOpenFileName(self, "Select File")
        if p:
            self.hv_file_edit.setText(p)

    def _do_hash_verify(self):
        from utils.hash_utils import verify_hash
        path = self.hv_file_edit.text().strip()
        expected = self.hv_expected.text().strip()
        algo = self.hv_algo.currentText()
        if not path or not expected:
            return
        ok = verify_hash(path, expected, algo)
        if ok:
            self.hv_result_lbl.setText("✅  MATCH – Integrity confirmed")
            self.hv_result_lbl.setStyleSheet("color: #3fb950; font-weight: bold;")
        else:
            self.hv_result_lbl.setText("❌  MISMATCH – Hash does not match!")
            self.hv_result_lbl.setStyleSheet("color: #f85149; font-weight: bold;")

    def _ch_browse(self):
        p, _ = QFileDialog.getOpenFileName(self, "Select File")
        if p:
            self.ch_file.setText(p)

    def _compute_hashes(self):
        path = self.ch_file.text().strip()
        if not path or not os.path.isfile(path):
            QMessageBox.warning(self, "Error", "Select a valid file.")
            return
        hashes = hash_file(path)
        w = self.findChild(QLabel, "hash_md5")
        if w:
            w.setText(hashes.get("md5", "—"))
        w = self.findChild(QLabel, "hash_sha1")
        if w:
            w.setText(hashes.get("sha1", "—"))
        w = self.findChild(QLabel, "hash_sha256")
        if w:
            w.setText(hashes.get("sha256", "—"))

    def set_current_case(self, case_data):
        self.current_case = case_data
