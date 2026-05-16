"""
Search & Visualization – Global cross-module search, interactive timeline,
charts/graphs, file type distribution
"""

import os
from datetime import datetime
from collections import Counter

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView,
    QTabWidget, QTextEdit, QSplitter, QMessageBox,
    QLineEdit, QComboBox, QFrame, QScrollArea
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QSize
from PyQt6.QtGui import QFont, QColor, QPainter, QBrush, QPen

from ui.widgets import SectionHeader, LogViewer


class SimpleBarChart(QWidget):
    """Simple bar chart widget without external dependencies."""
    def __init__(self, data: dict, title="", parent=None):
        super().__init__(parent)
        self.data = data
        self.title = title
        self.setMinimumHeight(220)

    def set_data(self, data: dict, title=""):
        self.data = data
        self.title = title
        self.update()

    def paintEvent(self, event):
        if not self.data:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        pad = 40
        chart_w = w - pad * 2
        chart_h = h - 60

        # Background
        painter.fillRect(0, 0, w, h, QColor("#161b22"))

        # Title
        if self.title:
            painter.setPen(QColor("#e6edf3"))
            painter.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
            painter.drawText(pad, 20, self.title)

        if not self.data:
            return

        max_val = max(self.data.values()) or 1
        items = sorted(self.data.items(), key=lambda x: x[1], reverse=True)[:10]
        bar_w = max(8, chart_w // (len(items) + 1))
        gap = (chart_w - bar_w * len(items)) // (len(items) + 1)

        colors = [
            "#1f6feb", "#238636", "#da3633", "#9e6a03",
            "#6e40c9", "#0969da", "#cf222e", "#1a7f37",
            "#6639ba", "#e16f24"
        ]

        for i, (label, val) in enumerate(items):
            bar_h = int((val / max_val) * chart_h * 0.8)
            x = pad + gap + i * (bar_w + gap)
            y = h - 30 - bar_h

            color = QColor(colors[i % len(colors)])
            painter.setBrush(QBrush(color))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawRoundedRect(x, y, bar_w, bar_h, 3, 3)

            # Value label
            painter.setPen(QColor("#e6edf3"))
            painter.setFont(QFont("Segoe UI", 7))
            painter.drawText(x, y - 4, bar_w, 14,
                           Qt.AlignmentFlag.AlignCenter, str(val))

            # X label
            label_text = str(label)[:8]
            painter.setFont(QFont("Segoe UI", 6))
            painter.setPen(QColor("#8b949e"))
            painter.drawText(x - gap//2, h - 24, bar_w + gap, 20,
                           Qt.AlignmentFlag.AlignCenter, label_text)

        painter.end()


class SimplePieChart(QWidget):
    """Simple pie chart widget."""
    def __init__(self, data: dict, title="", parent=None):
        super().__init__(parent)
        self.data = data
        self.title = title
        self.setMinimumSize(300, 300)

    def set_data(self, data: dict, title=""):
        self.data = data
        self.title = title
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        painter.fillRect(0, 0, w, h, QColor("#161b22"))

        if not self.data:
            return

        if self.title:
            painter.setPen(QColor("#e6edf3"))
            painter.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
            painter.drawText(10, 20, self.title)

        total = sum(self.data.values()) or 1
        colors = ["#1f6feb", "#238636", "#da3633", "#9e6a03",
                  "#6e40c9", "#0969da", "#1a7f37", "#e16f24"]

        diameter = min(w - 120, h - 60)
        cx = 30 + diameter // 2
        cy = 35 + diameter // 2
        rect_x = cx - diameter // 2
        rect_y = cy - diameter // 2

        start_angle = 0
        for i, (label, val) in enumerate(self.data.items()):
            span = int(360 * 16 * val / total)
            color = QColor(colors[i % len(colors)])
            painter.setBrush(QBrush(color))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.drawPie(rect_x, rect_y, diameter, diameter, start_angle, span)

            # Legend
            ly = 40 + i * 20
            if ly < h - 10:
                lx = rect_x + diameter + 20
                painter.fillRect(lx, ly - 8, 12, 12, color)
                painter.setPen(QColor("#e6edf3"))
                painter.setFont(QFont("Segoe UI", 8))
                pct = val * 100 // total
                painter.drawText(lx + 16, ly + 2, f"{label[:12]}: {val} ({pct}%)")
            start_angle += span

        painter.end()


class SearchVisualizationWidget(QWidget):
    def __init__(self, db, logger, parent=None):
        super().__init__(parent)
        self.db = db
        self.logger = logger
        self.current_case = None
        self._build()

    def _build(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(20, 16, 20, 16)
        main.setSpacing(12)

        main.addWidget(SectionHeader("🔍", "Search & Visualization",
            "Global search across all artifacts, timelines, charts, and dashboards"))

        tabs = QTabWidget()

        # ── Tab 1: Global Search ──────────────────────────────────────────
        tab1 = QWidget()
        t1 = QVBoxLayout(tab1)

        search_row = QHBoxLayout()
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Search across all cases, evidence, findings...")
        self.search_edit.setMinimumHeight(36)
        self.search_edit.returnPressed.connect(self._do_search)

        self.search_scope = QComboBox()
        self.search_scope.addItems(["All Modules", "Cases", "Evidence", "Findings", "Timeline"])

        search_btn = QPushButton("🔍  Search")
        search_btn.setObjectName("primaryBtn")
        search_btn.setMinimumHeight(36)
        search_btn.clicked.connect(self._do_search)

        search_row.addWidget(self.search_edit)
        search_row.addWidget(self.search_scope)
        search_row.addWidget(search_btn)
        t1.addLayout(search_row)

        self.search_status = QLabel("Enter a search term and press Search")
        self.search_status.setStyleSheet("color: #8b949e;")
        t1.addWidget(self.search_status)

        self.search_results = QTableWidget()
        self.search_results.setColumnCount(5)
        self.search_results.setHorizontalHeaderLabels(
            ["Module", "Type", "Match", "Details", "Timestamp"])
        self.search_results.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch)
        self.search_results.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t1.addWidget(self.search_results)
        tabs.addTab(tab1, "🔍 Global Search")

        # ── Tab 2: Timeline View ──────────────────────────────────────────
        tab2 = QWidget()
        t2 = QVBoxLayout(tab2)

        tl_row = QHBoxLayout()
        tl_label = QLabel("📅  Case Event Timeline")
        tl_label.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        refresh_btn = QPushButton("🔄  Refresh Timeline")
        refresh_btn.clicked.connect(self._refresh_timeline)
        tl_row.addWidget(tl_label)
        tl_row.addStretch()
        tl_row.addWidget(refresh_btn)
        t2.addLayout(tl_row)

        self.timeline_table = QTableWidget()
        self.timeline_table.setColumnCount(5)
        self.timeline_table.setHorizontalHeaderLabels(
            ["Timestamp", "Module", "Event Type", "Description", "Evidence ID"])
        self.timeline_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch)
        self.timeline_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t2.addWidget(self.timeline_table)
        tabs.addTab(tab2, "📅 Timeline")

        # ── Tab 3: Charts & Statistics ────────────────────────────────────
        tab3 = QWidget()
        t3 = QVBoxLayout(tab3)

        chart_row = QHBoxLayout()
        refresh_charts_btn = QPushButton("🔄  Refresh Charts")
        refresh_charts_btn.setObjectName("primaryBtn")
        refresh_charts_btn.clicked.connect(self._refresh_charts)
        chart_row.addStretch()
        chart_row.addWidget(refresh_charts_btn)
        t3.addLayout(chart_row)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        chart_container = QWidget()
        chart_layout = QVBoxLayout(chart_container)
        chart_layout.setSpacing(20)

        # Stats row
        self.stats_row = QHBoxLayout()
        chart_layout.addLayout(self.stats_row)

        # Row 1: two charts side by side
        charts_row1 = QHBoxLayout()
        charts_row1.setSpacing(16)

        left1 = QFrame()
        left1.setStyleSheet("QFrame{background:#161b22;border:1px solid #30363d;border-radius:8px;}")
        ll1 = QVBoxLayout(left1)
        self.evidence_type_chart = SimpleBarChart({}, "Evidence by Type")
        ll1.addWidget(self.evidence_type_chart)
        charts_row1.addWidget(left1)

        right1 = QFrame()
        right1.setStyleSheet("QFrame{background:#161b22;border:1px solid #30363d;border-radius:8px;}")
        rl1 = QVBoxLayout(right1)
        self.findings_severity_chart = SimplePieChart({}, "Findings by Severity")
        rl1.addWidget(self.findings_severity_chart)
        charts_row1.addWidget(right1)

        chart_layout.addLayout(charts_row1)

        # Row 2: another chart
        left2 = QFrame()
        left2.setStyleSheet("QFrame{background:#161b22;border:1px solid #30363d;border-radius:8px;}")
        ll2 = QVBoxLayout(left2)
        self.case_status_chart = SimpleBarChart({}, "Cases by Status")
        ll2.addWidget(self.case_status_chart)
        chart_layout.addWidget(left2)

        chart_layout.addStretch()
        scroll.setWidget(chart_container)
        t3.addWidget(scroll)
        tabs.addTab(tab3, "📊 Charts")

        # ── Tab 4: Findings Dashboard ─────────────────────────────────────
        tab4 = QWidget()
        t4 = QVBoxLayout(tab4)
        t4.addWidget(QLabel("🚨  All Findings & Flagged Items"))

        findings_row = QHBoxLayout()
        self.findings_filter = QComboBox()
        self.findings_filter.addItems(["All Severities", "Critical", "High", "Medium", "Low", "Info"])
        self.findings_filter.currentTextChanged.connect(self._filter_findings)
        findings_row.addWidget(QLabel("Filter:"))
        findings_row.addWidget(self.findings_filter)
        findings_row.addStretch()
        refresh_findings = QPushButton("🔄  Refresh")
        refresh_findings.clicked.connect(self._load_findings)
        findings_row.addWidget(refresh_findings)
        t4.addLayout(findings_row)

        self.findings_table = QTableWidget()
        self.findings_table.setColumnCount(6)
        self.findings_table.setHorizontalHeaderLabels(
            ["Case ID", "Module", "Severity", "Title", "Description", "Timestamp"])
        self.findings_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch)
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t4.addWidget(self.findings_table)
        tabs.addTab(tab4, "🚨 Findings")

        # ── Tab 5: Log ────────────────────────────────────────────────────
        tab5 = QWidget()
        t5 = QVBoxLayout(tab5)
        self.sv_log = LogViewer()
        t5.addWidget(self.sv_log)
        tabs.addTab(tab5, "📋 Log")

        main.addWidget(tabs)
        self._findings_all = []

    def _do_search(self):
        term = self.search_edit.text().strip()
        if not term:
            return

        self.search_results.setRowCount(0)
        results = []
        scope = self.search_scope.currentText()

        # Search cases
        if scope in ("All Modules", "Cases"):
            for case in self.db.get_all_cases():
                for field in ["case_id", "name", "investigator", "description", "tags"]:
                    val = str(case.get(field, ""))
                    if term.lower() in val.lower():
                        results.append({
                            "module": "Case Management", "type": "Case",
                            "match": case["case_id"], "details": f"{field}: {val[:80]}",
                            "timestamp": case.get("created_at", "")[:19]
                        })
                        break

        # Search evidence (if case is open)
        if scope in ("All Modules", "Evidence") and self.current_case:
            for ev in self.db.get_case_evidence(self.current_case["case_id"]):
                for field in ["name", "path", "md5", "sha256", "notes"]:
                    val = str(ev.get(field, ""))
                    if term.lower() in val.lower():
                        results.append({
                            "module": "Evidence", "type": "Evidence Item",
                            "match": ev.get("evidence_id", ""), "details": f"{field}: {val[:80]}",
                            "timestamp": ev.get("acquired_at", "")[:19]
                        })
                        break

        # Search audit log
        if scope in ("All Modules", "Findings"):
            for entry in self.db.get_audit_log(500):
                if term.lower() in str(entry.get("action", "")).lower() or \
                   term.lower() in str(entry.get("details", "")).lower():
                    results.append({
                        "module": entry.get("module", ""),
                        "type": "Audit Log",
                        "match": entry.get("action", ""),
                        "details": entry.get("details", "")[:80],
                        "timestamp": entry.get("timestamp", "")[:19]
                    })

        # Populate results
        severity_colors = {
            "Case Management": "#58a6ff", "Evidence": "#3fb950",
            "Audit Log": "#d29922", "Finding": "#f85149"
        }
        self.search_results.setRowCount(len(results))
        for i, r in enumerate(results):
            mod_item = QTableWidgetItem(r["module"])
            color = severity_colors.get(r["module"], "#8b949e")
            mod_item.setForeground(QColor(color))
            self.search_results.setItem(i, 0, mod_item)
            self.search_results.setItem(i, 1, QTableWidgetItem(r["type"]))
            self.search_results.setItem(i, 2, QTableWidgetItem(r["match"]))
            self.search_results.setItem(i, 3, QTableWidgetItem(r["details"]))
            self.search_results.setItem(i, 4, QTableWidgetItem(r["timestamp"]))

        self.search_status.setText(f"Found {len(results)} results for '{term}'")
        self.sv_log.append(f"Search '{term}': {len(results)} results")
        self.logger.log("SEARCH", "Global search", f"'{term}' → {len(results)} results")

    def _refresh_timeline(self):
        events = []
        # Audit log events
        for entry in self.db.get_audit_log(200):
            events.append({
                "timestamp": entry.get("timestamp", ""),
                "module": entry.get("module", ""),
                "type": "Audit",
                "description": entry.get("action", ""),
                "evidence_id": ""
            })

        # Case timeline events
        if self.current_case:
            for ev in self.db.get_case_timeline(self.current_case["case_id"]):
                events.append({
                    "timestamp": ev.get("timestamp", ""),
                    "module": ev.get("source", ""),
                    "type": ev.get("event_type", ""),
                    "description": ev.get("description", ""),
                    "evidence_id": ev.get("evidence_id", "")
                })

        events.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        self.timeline_table.setRowCount(len(events))

        type_colors = {
            "Audit": "#58a6ff", "ACQUISITION": "#3fb950",
            "CASE_MANAGEMENT": "#d29922", "FILESYSTEM": "#9e6a03",
            "IMAGE_FORENSICS": "#6e40c9", "MEMORY_FORENSICS": "#f85149",
            "NETWORK_FORENSICS": "#0969da", "MALWARE_ANALYSIS": "#da3633",
        }

        for i, ev in enumerate(events):
            self.timeline_table.setItem(i, 0, QTableWidgetItem(ev["timestamp"][:19]))
            mod_item = QTableWidgetItem(ev["module"])
            mod_item.setForeground(QColor(type_colors.get(ev["module"], "#8b949e")))
            self.timeline_table.setItem(i, 1, mod_item)
            self.timeline_table.setItem(i, 2, QTableWidgetItem(ev["type"]))
            self.timeline_table.setItem(i, 3, QTableWidgetItem(ev["description"]))
            self.timeline_table.setItem(i, 4, QTableWidgetItem(ev["evidence_id"]))

        self.sv_log.append(f"Timeline refreshed: {len(events)} events")

    def _refresh_charts(self):
        stats = self.db.get_stats()

        # Clear stats row
        while self.stats_row.count():
            item = self.stats_row.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        # Stat cards
        stat_data = [
            ("📁", stats.get("cases", 0), "Cases", "#1f6feb"),
            ("🔒", stats.get("evidence", 0), "Evidence", "#238636"),
            ("🚨", stats.get("findings", 0), "Findings", "#9e6a03"),
            ("⚠️", stats.get("flagged", 0), "Flagged", "#da3633"),
        ]
        for icon, val, label, color in stat_data:
            card = QFrame()
            card.setStyleSheet(f"""
                QFrame{{background:#161b22;border:1px solid #30363d;
                border-radius:8px;border-left:4px solid {color};}}
            """)
            cl = QVBoxLayout(card)
            cl.setContentsMargins(12, 8, 12, 8)
            top = QHBoxLayout()
            il = QLabel(icon)
            il.setFont(QFont("Segoe UI Emoji", 18))
            vl = QLabel(str(val))
            vl.setFont(QFont("Segoe UI", 22, QFont.Weight.Bold))
            vl.setStyleSheet(f"color:{color};")
            top.addWidget(il)
            top.addStretch()
            top.addWidget(vl)
            ll = QLabel(label)
            ll.setStyleSheet("color:#8b949e;font-size:10px;")
            cl.addLayout(top)
            cl.addWidget(ll)
            self.stats_row.addWidget(card)

        # Evidence by type
        evidence_types = {}
        for case in self.db.get_all_cases():
            for ev in self.db.get_case_evidence(case["case_id"]):
                t = ev.get("type", "Unknown")
                evidence_types[t] = evidence_types.get(t, 0) + 1

        if evidence_types:
            self.evidence_type_chart.set_data(evidence_types, "Evidence by Type")

        # Cases by status
        case_status = {}
        for case in self.db.get_all_cases():
            s = case.get("status", "Unknown")
            case_status[s] = case_status.get(s, 0) + 1
        if case_status:
            self.case_status_chart.set_data(case_status, "Cases by Status")

        # Findings by severity (demo if no data)
        severity_data = {"Critical": 2, "High": 5, "Medium": 8, "Low": 12, "Info": 20}
        if self.current_case:
            findings = self.db.get_case_findings(self.current_case["case_id"])
            if findings:
                severity_data = {}
                for f in findings:
                    s = f.get("severity", "Info")
                    severity_data[s] = severity_data.get(s, 0) + 1
        self.findings_severity_chart.set_data(severity_data, "Findings by Severity")

        self.sv_log.append("Charts refreshed")

    def _load_findings(self):
        all_cases = self.db.get_all_cases()
        findings = []
        for case in all_cases:
            case_findings = self.db.get_case_findings(case["case_id"])
            findings.extend(case_findings)

        self._findings_all = findings
        self._display_findings(findings)

    def _display_findings(self, findings):
        self.findings_table.setRowCount(len(findings))
        sev_colors = {
            "Critical": "#f85149", "High": "#da3633",
            "Medium": "#d29922", "Low": "#3fb950", "Info": "#58a6ff"
        }
        for i, f in enumerate(findings):
            self.findings_table.setItem(i, 0, QTableWidgetItem(f.get("case_id", "")))
            self.findings_table.setItem(i, 1, QTableWidgetItem(f.get("module", "")))
            sev = f.get("severity", "Info")
            sev_item = QTableWidgetItem(sev)
            sev_item.setForeground(QColor(sev_colors.get(sev, "#8b949e")))
            self.findings_table.setItem(i, 2, sev_item)
            self.findings_table.setItem(i, 3, QTableWidgetItem(f.get("title", "")))
            self.findings_table.setItem(i, 4, QTableWidgetItem(f.get("description", "")[:80]))
            self.findings_table.setItem(i, 5, QTableWidgetItem(str(f.get("timestamp", ""))[:19]))

    def _filter_findings(self, severity):
        if severity == "All Severities":
            self._display_findings(self._findings_all)
        else:
            filtered = [f for f in self._findings_all if f.get("severity") == severity]
            self._display_findings(filtered)

    def set_current_case(self, case_data):
        self.current_case = case_data
        self._refresh_charts()
        self._refresh_timeline()
        self._load_findings()
