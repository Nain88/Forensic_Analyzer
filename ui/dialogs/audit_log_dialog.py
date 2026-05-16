"""Audit Log Viewer Dialog"""
from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView, QLineEdit,
    QFileDialog, QMessageBox
)
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtCore import Qt


class AuditLogDialog(QDialog):
    def __init__(self, logger, parent=None):
        super().__init__(parent)
        self.logger = logger
        self.setWindowTitle("Audit Log Viewer")
        self.setMinimumSize(900, 550)
        self._build()
        self._load()

    def _build(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        title = QLabel("📋  Tamper-Evident Audit Log")
        title.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        layout.addWidget(title)

        # Toolbar
        tb = QHBoxLayout()
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("Filter entries...")
        self.filter_edit.textChanged.connect(self._filter)
        verify_btn = QPushButton("✅  Verify Integrity")
        verify_btn.setObjectName("successBtn")
        verify_btn.clicked.connect(self._verify)
        export_btn = QPushButton("📤  Export CSV")
        export_btn.clicked.connect(self._export)
        tb.addWidget(self.filter_edit)
        tb.addWidget(verify_btn)
        tb.addWidget(export_btn)
        layout.addLayout(tb)

        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels(
            ["Timestamp", "Module", "Action", "Details", "User"])
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table)

        self.status_lbl = QLabel("")
        self.status_lbl.setStyleSheet("color: #8b949e; font-size: 11px;")
        layout.addWidget(self.status_lbl)

        close_btn = QPushButton("Close")
        close_btn.clicked.connect(self.accept)
        layout.addWidget(close_btn, alignment=Qt.AlignmentFlag.AlignRight)

        self._all_entries = []

    def _load(self):
        self._all_entries = self.logger.get_entries(1000)
        self._display(self._all_entries)
        self.status_lbl.setText(f"{len(self._all_entries)} log entries")

    def _display(self, entries):
        self.table.setRowCount(len(entries))
        module_colors = {
            "APPLICATION": "#58a6ff",
            "CASE_MANAGEMENT": "#3fb950",
            "ACQUISITION": "#d29922",
            "FILESYSTEM": "#9e6a03",
            "IMAGE_FORENSICS": "#6e40c9",
            "MEMORY_FORENSICS": "#f85149",
            "NETWORK_FORENSICS": "#0969da",
            "MALWARE_ANALYSIS": "#da3633",
            "REPORTING": "#e16f24",
            "SEARCH": "#8b949e",
        }
        for i, entry in enumerate(entries):
            self.table.setItem(i, 0, QTableWidgetItem(str(entry.get("timestamp", ""))[:19]))
            mod = entry.get("module", "")
            mod_item = QTableWidgetItem(mod)
            mod_item.setForeground(QColor(module_colors.get(mod, "#8b949e")))
            self.table.setItem(i, 1, mod_item)
            self.table.setItem(i, 2, QTableWidgetItem(entry.get("action", "")))
            self.table.setItem(i, 3, QTableWidgetItem(entry.get("details", "")))
            self.table.setItem(i, 4, QTableWidgetItem(entry.get("user", "")))

    def _filter(self, text):
        text = text.lower()
        filtered = [e for e in self._all_entries
                    if text in str(e.get("module", "")).lower()
                    or text in str(e.get("action", "")).lower()
                    or text in str(e.get("details", "")).lower()]
        self._display(filtered)
        self.status_lbl.setText(f"Showing {len(filtered)} of {len(self._all_entries)} entries")

    def _verify(self):
        ok, msg = self.logger.verify_integrity()
        if ok:
            QMessageBox.information(self, "Integrity Check", f"✅  {msg}")
        else:
            QMessageBox.warning(self, "Integrity Check", f"❌  {msg}")

    def _export(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Audit Log", "audit_log.csv", "CSV Files (*.csv)")
        if not path:
            return
        import csv
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f,
                fieldnames=["timestamp", "module", "action", "details", "user"])
            writer.writeheader()
            for e in self._all_entries:
                writer.writerow({k: e.get(k, "") for k in
                                  ["timestamp", "module", "action", "details", "user"]})
        QMessageBox.information(self, "Exported", f"Audit log exported to:\n{path}")
