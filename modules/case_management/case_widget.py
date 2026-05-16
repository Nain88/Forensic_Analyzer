"""
Case Management Module – Create, manage, and track forensic cases
"""

import uuid
from datetime import datetime

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QFrame, QDialog, QFormLayout,
    QLineEdit, QTextEdit, QComboBox, QMessageBox,
    QSplitter, QGroupBox, QScrollArea, QTabWidget
)
from PyQt6.QtCore import Qt, pyqtSignal, QSize
from PyQt6.QtGui import QFont, QColor

from ui.widgets import SectionHeader, StatusBadge, InfoCard, LogViewer


class NewCaseDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Create New Case")
        self.setMinimumSize(500, 500)
        self.case_data = {}
        self._build()

    def _build(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(24, 20, 24, 20)

        title = QLabel("📁  New Forensic Case")
        title.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        layout.addWidget(title)

        form = QFormLayout()
        form.setSpacing(10)

        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("e.g., CASE-2024-001: Corporate Data Breach")
        form.addRow("Case Name *:", self.name_edit)

        self.investigator_edit = QLineEdit()
        self.investigator_edit.setPlaceholderText("Lead Investigator Name")
        form.addRow("Investigator *:", self.investigator_edit)

        self.priority_combo = QComboBox()
        self.priority_combo.addItems(["Low", "Medium", "High", "Critical"])
        self.priority_combo.setCurrentText("Medium")
        form.addRow("Priority:", self.priority_combo)

        self.status_combo = QComboBox()
        self.status_combo.addItems(["Open", "In Progress", "On Hold", "Closed"])
        form.addRow("Status:", self.status_combo)

        self.tags_edit = QLineEdit()
        self.tags_edit.setPlaceholderText("e.g., ransomware, network, windows")
        form.addRow("Tags:", self.tags_edit)

        self.desc_edit = QTextEdit()
        self.desc_edit.setPlaceholderText("Describe the case, incident details, scope of investigation...")
        self.desc_edit.setMaximumHeight(100)
        form.addRow("Description:", self.desc_edit)

        self.notes_edit = QTextEdit()
        self.notes_edit.setPlaceholderText("Additional notes...")
        self.notes_edit.setMaximumHeight(80)
        form.addRow("Notes:", self.notes_edit)

        layout.addLayout(form)

        btns = QHBoxLayout()
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        create = QPushButton("Create Case")
        create.setObjectName("primaryBtn")
        create.clicked.connect(self._create)
        btns.addStretch()
        btns.addWidget(cancel)
        btns.addWidget(create)
        layout.addLayout(btns)

    def _create(self):
        name = self.name_edit.text().strip()
        investigator = self.investigator_edit.text().strip()
        if not name:
            QMessageBox.warning(self, "Validation", "Case name is required.")
            return
        if not investigator:
            QMessageBox.warning(self, "Validation", "Investigator name is required.")
            return

        self.case_data = {
            "case_id": f"CASE-{uuid.uuid4().hex[:8].upper()}",
            "name": name,
            "investigator": investigator,
            "priority": self.priority_combo.currentText(),
            "status": self.status_combo.currentText(),
            "tags": self.tags_edit.text().strip(),
            "description": self.desc_edit.toPlainText().strip(),
            "notes": self.notes_edit.toPlainText().strip(),
        }
        self.accept()


class EvidenceDialog(QDialog):
    def __init__(self, case_id, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Add Evidence Item")
        self.setMinimumWidth(480)
        self.case_id = case_id
        self.evidence_data = {}
        self._build()

    def _build(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)

        title = QLabel("📎  Add Evidence Item")
        title.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        layout.addWidget(title)

        form = QFormLayout()
        form.setSpacing(8)

        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("Evidence item name")
        form.addRow("Name *:", self.name_edit)

        self.type_combo = QComboBox()
        self.type_combo.addItems([
            "Disk Image", "Memory Dump", "PCAP File", "Log File",
            "Document", "Database", "Mobile Image", "Other"
        ])
        form.addRow("Type:", self.type_combo)

        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("/path/to/evidence/file")
        form.addRow("Path:", self.path_edit)

        self.md5_edit = QLineEdit()
        self.md5_edit.setPlaceholderText("MD5 hash (auto-computed if path given)")
        form.addRow("MD5:", self.md5_edit)

        self.sha256_edit = QLineEdit()
        self.sha256_edit.setPlaceholderText("SHA-256 hash")
        form.addRow("SHA-256:", self.sha256_edit)

        self.acquired_by_edit = QLineEdit()
        self.acquired_by_edit.setPlaceholderText("Who acquired this evidence")
        form.addRow("Acquired By:", self.acquired_by_edit)

        self.notes_edit = QTextEdit()
        self.notes_edit.setMaximumHeight(70)
        self.notes_edit.setPlaceholderText("Notes about this evidence item")
        form.addRow("Notes:", self.notes_edit)

        layout.addLayout(form)

        btns = QHBoxLayout()
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.reject)
        add = QPushButton("Add Evidence")
        add.setObjectName("successBtn")
        add.clicked.connect(self._add)
        btns.addStretch()
        btns.addWidget(cancel)
        btns.addWidget(add)
        layout.addLayout(btns)

    def _add(self):
        name = self.name_edit.text().strip()
        if not name:
            QMessageBox.warning(self, "Validation", "Evidence name is required.")
            return
        self.evidence_data = {
            "case_id": self.case_id,
            "evidence_id": f"EV-{uuid.uuid4().hex[:8].upper()}",
            "name": name,
            "type": self.type_combo.currentText(),
            "path": self.path_edit.text().strip(),
            "md5": self.md5_edit.text().strip(),
            "sha1": "",
            "sha256": self.sha256_edit.text().strip(),
            "ssdeep": "",
            "size": 0,
            "acquired_by": self.acquired_by_edit.text().strip(),
            "acquired_at": datetime.now().isoformat(),
            "notes": self.notes_edit.toPlainText().strip(),
        }
        self.accept()


class CaseManagementWidget(QWidget):
    case_opened = pyqtSignal(dict)

    def __init__(self, db, logger, parent=None):
        super().__init__(parent)
        self.db = db
        self.logger = logger
        self.current_case = None
        self._build()
        self._load_cases()

    def _build(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(20, 16, 20, 16)
        main.setSpacing(12)

        main.addWidget(SectionHeader("📁", "Case Management",
            "Create, manage, and track digital forensic cases"))

        # Toolbar
        toolbar = QHBoxLayout()
        self.new_btn = QPushButton("➕  New Case")
        self.new_btn.setObjectName("primaryBtn")
        self.new_btn.clicked.connect(self._new_case)

        self.refresh_btn = QPushButton("🔄  Refresh")
        self.refresh_btn.clicked.connect(self._load_cases)

        self.delete_btn = QPushButton("🗑️  Delete")
        self.delete_btn.setObjectName("dangerBtn")
        self.delete_btn.clicked.connect(self._delete_case)

        self.import_btn = QPushButton("📥  Import Case")
        self.import_btn.clicked.connect(self._import_case)

        self.export_btn = QPushButton("📤  Export Case")
        self.export_btn.clicked.connect(self._export_case)

        toolbar.addWidget(self.new_btn)
        toolbar.addWidget(self.refresh_btn)
        toolbar.addWidget(self.delete_btn)
        toolbar.addStretch()
        toolbar.addWidget(self.import_btn)
        toolbar.addWidget(self.export_btn)
        main.addLayout(toolbar)

        # Splitter: left = case list, right = case details
        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Case list
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(8)

        left_layout.addWidget(QLabel("📋  All Cases"))
        self.cases_table = QTableWidget()
        self.cases_table.setColumnCount(5)
        self.cases_table.setHorizontalHeaderLabels(["Case ID", "Name", "Investigator", "Status", "Priority"])
        self.cases_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.cases_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.cases_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.cases_table.cellClicked.connect(self._on_case_selected)
        left_layout.addWidget(self.cases_table)

        splitter.addWidget(left)

        # Case details panel
        right = QWidget()
        self.right_layout = QVBoxLayout(right)
        self.right_layout.setContentsMargins(0, 0, 0, 0)

        self.detail_tabs = QTabWidget()

        # Overview tab
        overview_scroll = QScrollArea()
        overview_scroll.setWidgetResizable(True)
        overview_w = QWidget()
        self.overview_layout = QVBoxLayout(overview_w)
        self.overview_layout.setSpacing(10)
        self._build_detail_cards()
        overview_scroll.setWidget(overview_w)
        self.detail_tabs.addTab(overview_scroll, "📋 Overview")

        # Evidence tab
        ev_w = QWidget()
        ev_layout = QVBoxLayout(ev_w)
        ev_tb = QHBoxLayout()
        self.add_ev_btn = QPushButton("➕  Add Evidence")
        self.add_ev_btn.setObjectName("successBtn")
        self.add_ev_btn.clicked.connect(self._add_evidence)
        ev_tb.addWidget(self.add_ev_btn)
        ev_tb.addStretch()
        ev_layout.addLayout(ev_tb)

        self.evidence_table = QTableWidget()
        self.evidence_table.setColumnCount(6)
        self.evidence_table.setHorizontalHeaderLabels(
            ["ID", "Name", "Type", "MD5", "Acquired By", "Date"])
        self.evidence_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.evidence_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        ev_layout.addWidget(self.evidence_table)
        self.detail_tabs.addTab(ev_w, "🔒 Evidence")

        # CoC tab
        coc_w = QWidget()
        coc_layout = QVBoxLayout(coc_w)
        self.coc_table = QTableWidget()
        self.coc_table.setColumnCount(4)
        self.coc_table.setHorizontalHeaderLabels(["Timestamp", "Action", "By", "Notes"])
        self.coc_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.coc_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        coc_layout.addWidget(QLabel("⛓️  Chain of Custody Log"))
        coc_layout.addWidget(self.coc_table)
        self.detail_tabs.addTab(coc_w, "⛓️ Chain of Custody")

        self.right_layout.addWidget(self.detail_tabs)
        splitter.addWidget(right)
        splitter.setSizes([350, 750])

        main.addWidget(splitter)

    def _build_detail_cards(self):
        for card in [
            ("Case ID", "—"), ("Name", "—"), ("Investigator", "—"),
            ("Status", "—"), ("Priority", "—"), ("Created", "—"),
            ("Tags", "—"), ("Description", "—"),
        ]:
            c = InfoCard(card[0], card[1])
            c.setObjectName(f"card_{card[0]}")
            self.overview_layout.addWidget(c)
        self.overview_layout.addStretch()

    def _load_cases(self):
        cases = self.db.get_all_cases()
        self.cases_table.setRowCount(len(cases))
        status_colors = {
            "Open": "#58a6ff", "In Progress": "#d29922",
            "On Hold": "#8b949e", "Closed": "#3fb950"
        }
        for row, case in enumerate(cases):
            self.cases_table.setItem(row, 0, QTableWidgetItem(case["case_id"]))
            self.cases_table.setItem(row, 1, QTableWidgetItem(case["name"]))
            self.cases_table.setItem(row, 2, QTableWidgetItem(case.get("investigator", "")))

            status = case.get("status", "Open")
            status_item = QTableWidgetItem(status)
            color = status_colors.get(status, "#8b949e")
            status_item.setForeground(QColor(color))
            self.cases_table.setItem(row, 3, status_item)
            self.cases_table.setItem(row, 4, QTableWidgetItem(case.get("priority", "")))

    def _on_case_selected(self, row, _):
        case_id = self.cases_table.item(row, 0).text()
        case = self.db.get_case(case_id)
        if case:
            self.current_case = case
            self._update_details(case)
            self.case_opened.emit(case)
            self._load_evidence(case_id)

    def _update_details(self, case):
        mappings = {
            "Case ID": case.get("case_id", ""),
            "Name": case.get("name", ""),
            "Investigator": case.get("investigator", ""),
            "Status": case.get("status", ""),
            "Priority": case.get("priority", ""),
            "Created": case.get("created_at", "")[:19] if case.get("created_at") else "",
            "Tags": case.get("tags", ""),
            "Description": case.get("description", ""),
        }
        for card_label, value in mappings.items():
            card = self.overview_layout.parentWidget().findChild(InfoCard, f"card_{card_label}")
            if card:
                card.set_value(value)

    def _load_evidence(self, case_id):
        items = self.db.get_case_evidence(case_id)
        self.evidence_table.setRowCount(len(items))
        for row, ev in enumerate(items):
            self.evidence_table.setItem(row, 0, QTableWidgetItem(ev.get("evidence_id", "")))
            self.evidence_table.setItem(row, 1, QTableWidgetItem(ev.get("name", "")))
            self.evidence_table.setItem(row, 2, QTableWidgetItem(ev.get("type", "")))
            md5 = ev.get("md5", "")
            self.evidence_table.setItem(row, 3, QTableWidgetItem(md5[:16] + "..." if len(md5) > 16 else md5))
            self.evidence_table.setItem(row, 4, QTableWidgetItem(ev.get("acquired_by", "")))
            dt = ev.get("acquired_at", "")
            self.evidence_table.setItem(row, 5, QTableWidgetItem(dt[:19] if dt else ""))

    def _new_case(self):
        dlg = NewCaseDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            data = dlg.case_data
            if self.db.create_case(data):
                self.logger.log("CASE_MANAGEMENT", "New case created", data["case_id"])
                self._load_cases()
                QMessageBox.information(self, "Success",
                    f"Case {data['case_id']} created successfully!")
            else:
                QMessageBox.warning(self, "Error", "Failed to create case.")

    def _delete_case(self):
        if not self.current_case:
            QMessageBox.information(self, "Info", "Select a case first.")
            return
        reply = QMessageBox.question(
            self, "Delete Case",
            f"Delete case {self.current_case['case_id']}? This cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.db.delete_case(self.current_case["case_id"])
            self.logger.log("CASE_MANAGEMENT", "Case deleted", self.current_case["case_id"])
            self.current_case = None
            self._load_cases()

    def _add_evidence(self):
        if not self.current_case:
            QMessageBox.information(self, "Info", "Open a case first.")
            return
        dlg = EvidenceDialog(self.current_case["case_id"], self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            if self.db.add_evidence(dlg.evidence_data):
                ev_id = dlg.evidence_data["evidence_id"]
                self.db.add_coc_entry(ev_id, "Added to case",
                    dlg.evidence_data.get("acquired_by", "Unknown"))
                self.logger.log("CASE_MANAGEMENT", "Evidence added", ev_id)
                self._load_evidence(self.current_case["case_id"])

    def _import_case(self):
        """Import a case from a JSON file (e.g. demo_case.json)."""
        import json
        from PyQt6.QtWidgets import QFileDialog
        path, _ = QFileDialog.getOpenFileName(
            self, "Import Case", "", "JSON (*.json)"
        )
        if not path:
            return
        try:
            with open(path, "r") as f:
                data = json.load(f)

            # Support both flat case dict and {"case": {...}, "evidence": [...]}
            if "case" in data:
                case = data["case"]
                evidence_list = data.get("evidence", [])
            else:
                case = data
                evidence_list = data.get("evidence", [])

            # Ensure required fields
            if "case_id" not in case:

                case["case_id"] = f"CASE-{uuid.uuid4().hex[:8].upper()}"
            case.setdefault("name", "Imported Case")
            case.setdefault("investigator", "Unknown")
            case.setdefault("status", "Open")
            case.setdefault("priority", "Medium")
            case.setdefault("description", "")
            case.setdefault("notes", "")
            case.setdefault("tags", "")

            if self.db.create_case(case):
                # Import evidence items if present
                for ev in evidence_list:
                    ev["case_id"] = case["case_id"]
                    ev.setdefault("evidence_id", f"EV-{uuid.uuid4().hex[:8].upper()}")
                    ev.setdefault("name", "Unknown Evidence")
                    ev.setdefault("type", "Other")
                    ev.setdefault("path", "")
                    ev.setdefault("md5", "")
                    ev.setdefault("sha1", "")
                    ev.setdefault("sha256", "")
                    ev.setdefault("ssdeep", "")
                    ev.setdefault("size", 0)
                    ev.setdefault("acquired_by", "Unknown")
                    ev.setdefault("notes", "")
                    self.db.add_evidence(ev)

                self.logger.log("CASE_MANAGEMENT", "Case imported", case["case_id"])
                self._load_cases()
                QMessageBox.information(self, "Imported",
                    f"Case '{case['name']}' imported successfully!\n"
                    f"Case ID: {case['case_id']}\n"
                    f"Evidence items: {len(evidence_list)}")
            else:
                QMessageBox.warning(self, "Error",
                    "Failed to import case. Case ID may already exist.")
        except Exception as e:
            QMessageBox.critical(self, "Import Error", f"Failed to read JSON file:\n{e}")

    def _export_case(self):
        if not self.current_case:
            QMessageBox.information(self, "Info", "Select a case first.")
            return
        import json
        from PyQt6.QtWidgets import QFileDialog
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Case", f"{self.current_case['case_id']}.json", "JSON (*.json)"
        )
        if path:
            case = self.current_case
            evidence = self.db.get_case_evidence(case["case_id"])
            export_data = {"case": case, "evidence": evidence}
            with open(path, "w") as f:
                json.dump(export_data, f, indent=2)
            QMessageBox.information(self, "Exported", f"Case exported to:\n{path}")

    def open_case_dialog(self):
        """Called externally to open the new case dialog."""
        self._new_case()

    def set_current_case(self, case_data):
        self.current_case = case_data
