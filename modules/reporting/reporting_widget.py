"""
Reporting Module – Professional PDF & HTML forensic report generation
with executive summary, findings, timelines, evidence inventory
"""

import os
import json
from datetime import datetime

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFileDialog, QTableWidget, QTableWidgetItem, QHeaderView,
    QTabWidget, QGroupBox, QTextEdit, QSplitter, QMessageBox,
    QLineEdit, QComboBox, QCheckBox, QProgressBar, QFormLayout,
    QFrame, QScrollArea
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont

from ui.widgets import SectionHeader, LogViewer


HTML_REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Forensic Analysis Report – {case_id}</title>
<style>
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f6f8fa; color: #1f2328; font-size: 13px; }}
  .header {{ background: linear-gradient(135deg, #0d1117 0%, #1f3a5f 100%); color: white; padding: 40px; }}
  .header h1 {{ font-size: 28px; margin-bottom: 8px; }}
  .header .subtitle {{ color: #8b949e; font-size: 14px; }}
  .badge {{ display:inline-block; background:#1f6feb; color:white; padding:3px 10px;
            border-radius:12px; font-size:11px; margin-left:12px; }}
  .container {{ max-width: 1100px; margin: 30px auto; padding: 0 20px; }}
  .section {{ background: white; border: 1px solid #d0d7de; border-radius: 8px;
              padding: 24px; margin-bottom: 24px; }}
  .section h2 {{ font-size: 18px; color: #1f2328; border-bottom: 2px solid #0969da;
                 padding-bottom: 10px; margin-bottom: 16px; }}
  .section h3 {{ font-size: 14px; color: #57606a; margin: 12px 0 8px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }}
  .meta-card {{ background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 6px; padding: 12px; }}
  .meta-card .label {{ font-size: 10px; color: #57606a; font-weight: 600; text-transform: uppercase; }}
  .meta-card .value {{ font-size: 14px; color: #1f2328; margin-top: 4px; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 12px; }}
  th {{ background: #f6f8fa; color: #57606a; padding: 8px 12px; text-align: left;
        border-bottom: 2px solid #d0d7de; font-weight: 600; }}
  td {{ padding: 7px 12px; border-bottom: 1px solid #eaeef2; }}
  tr:hover td {{ background: #f6f8fa; }}
  .severity-critical {{ color: #cf222e; font-weight: 700; }}
  .severity-high {{ color: #cf222e; }}
  .severity-medium {{ color: #9e6a03; }}
  .severity-low {{ color: #1a7f37; }}
  .severity-info {{ color: #0969da; }}
  .hash-val {{ font-family: Consolas, monospace; font-size: 11px; color: #57606a; }}
  .timeline-event {{ display: flex; gap: 16px; padding: 10px 0; border-bottom: 1px solid #eaeef2; }}
  .timeline-dot {{ width: 10px; height: 10px; border-radius: 50%; background: #0969da;
                   margin-top: 4px; flex-shrink: 0; }}
  .timeline-time {{ color: #57606a; font-size: 11px; min-width: 140px; }}
  .timeline-desc {{ flex: 1; }}
  .footer {{ text-align: center; color: #57606a; font-size: 11px; padding: 20px; }}
  .stat-badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
  .badge-blue {{ background: #ddf4ff; color: #0969da; }}
  .badge-green {{ background: #dafbe1; color: #1a7f37; }}
  .badge-red {{ background: #ffebe9; color: #cf222e; }}
  .badge-yellow {{ background: #fff8c5; color: #9e6a03; }}
</style>
</head>
<body>
<div class="header">
  <h1>🔬 Digital Forensic Analysis Report</h1>
  <div class="subtitle">Case ID: {case_id} &nbsp;|&nbsp; Generated: {generated_at}</div>
  <span class="badge">{status}</span>
  <span class="badge" style="background:#238636">{priority}</span>
</div>

<div class="container">

  <!-- Executive Summary -->
  <div class="section">
    <h2>📋 Executive Summary</h2>
    <div class="meta-grid">
      <div class="meta-card">
        <div class="label">Case Name</div>
        <div class="value">{case_name}</div>
      </div>
      <div class="meta-card">
        <div class="label">Investigator</div>
        <div class="value">{investigator}</div>
      </div>
      <div class="meta-card">
        <div class="label">Case Status</div>
        <div class="value">{status}</div>
      </div>
      <div class="meta-card">
        <div class="label">Created</div>
        <div class="value">{created_at}</div>
      </div>
      <div class="meta-card">
        <div class="label">Evidence Items</div>
        <div class="value">{evidence_count}</div>
      </div>
      <div class="meta-card">
        <div class="label">Findings</div>
        <div class="value">{findings_count}</div>
      </div>
    </div>
    <h3>Description</h3>
    <p style="color:#57606a;line-height:1.6">{description}</p>
  </div>

  <!-- Evidence Inventory -->
  <div class="section">
    <h2>🔒 Evidence Inventory ({evidence_count} items)</h2>
    <table>
      <tr>
        <th>Evidence ID</th><th>Name</th><th>Type</th>
        <th>MD5 Hash</th><th>Acquired By</th><th>Date Acquired</th>
      </tr>
      {evidence_rows}
    </table>
  </div>

  <!-- Findings -->
  <div class="section">
    <h2>🚨 Findings & Observations ({findings_count} items)</h2>
    <table>
      <tr>
        <th>Module</th><th>Severity</th><th>Title</th>
        <th>Description</th><th>Timestamp</th>
      </tr>
      {findings_rows}
    </table>
  </div>

  <!-- Timeline -->
  <div class="section">
    <h2>📅 Investigation Timeline</h2>
    {timeline_entries}
  </div>

  <!-- Chain of Custody -->
  <div class="section">
    <h2>⛓️ Chain of Custody</h2>
    <table>
      <tr><th>Evidence ID</th><th>Action</th><th>Performed By</th><th>Timestamp</th><th>Notes</th></tr>
      {coc_rows}
    </table>
  </div>

  <!-- Notes -->
  <div class="section">
    <h2>📝 Investigator Notes</h2>
    <p style="color:#57606a;line-height:1.8;white-space:pre-wrap">{notes}</p>
  </div>

</div>
<div class="footer">
  Report generated by ForensicAnalyzer v1.0 &nbsp;|&nbsp;
  {generated_at} &nbsp;|&nbsp; Investigator: {investigator}
</div>
</body>
</html>
"""


class ReportGeneratorWorker(QThread):
    progress = pyqtSignal(int, str)
    finished = pyqtSignal(str)
    error = pyqtSignal(str)

    def __init__(self, case_data, evidence, findings, timeline, coc, output_path, fmt):
        super().__init__()
        self.case = case_data
        self.evidence = evidence
        self.findings = findings
        self.timeline = timeline
        self.coc = coc
        self.output_path = output_path
        self.fmt = fmt

    def run(self):
        try:
            self.progress.emit(10, "Collecting data...")
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            # Build evidence rows
            ev_rows = ""
            for ev in self.evidence:
                md5 = ev.get("md5", "")[:32]
                ev_rows += f"""
                <tr>
                  <td class="hash-val">{ev.get('evidence_id','')}</td>
                  <td>{ev.get('name','')}</td>
                  <td><span class="stat-badge badge-blue">{ev.get('type','')}</span></td>
                  <td class="hash-val">{md5[:16]}{'...' if len(md5) > 16 else ''}</td>
                  <td>{ev.get('acquired_by','')}</td>
                  <td>{str(ev.get('acquired_at',''))[:19]}</td>
                </tr>"""

            self.progress.emit(30, "Building findings section...")
            sev_classes = {
                "Critical": "severity-critical", "High": "severity-high",
                "Medium": "severity-medium", "Low": "severity-low", "Info": "severity-info"
            }
            findings_rows = ""
            for f in self.findings:
                sev = f.get("severity", "Info")
                findings_rows += f"""
                <tr>
                  <td>{f.get('module','')}</td>
                  <td class="{sev_classes.get(sev,'')}">{sev}</td>
                  <td><strong>{f.get('title','')}</strong></td>
                  <td>{f.get('description','')[:120]}</td>
                  <td>{str(f.get('timestamp',''))[:19]}</td>
                </tr>"""

            self.progress.emit(50, "Building timeline...")
            timeline_entries = ""
            sorted_tl = sorted(
                self.timeline, key=lambda x: x.get("timestamp", ""), reverse=True
            )[:50]
            for ev in sorted_tl:
                timeline_entries += f"""
                <div class="timeline-event">
                  <div class="timeline-dot"></div>
                  <div class="timeline-time">{str(ev.get('timestamp',''))[:19]}</div>
                  <div class="timeline-desc">
                    <strong>{ev.get('event_type','Event')}</strong> –
                    {ev.get('description','')}
                    <span style="color:#8b949e;font-size:11px"> [{ev.get('source',ev.get('module',''))}]</span>
                  </div>
                </div>"""

            self.progress.emit(65, "Building chain of custody...")
            coc_rows = ""
            for c in self.coc:
                coc_rows += f"""
                <tr>
                  <td class="hash-val">{c.get('evidence_id','')}</td>
                  <td>{c.get('action','')}</td>
                  <td>{c.get('performed_by','')}</td>
                  <td>{str(c.get('timestamp',''))[:19]}</td>
                  <td>{c.get('notes','')}</td>
                </tr>"""

            self.progress.emit(80, f"Generating {self.fmt} report...")

            html = HTML_REPORT_TEMPLATE.format(
                case_id=self.case.get("case_id", ""),
                case_name=self.case.get("name", ""),
                investigator=self.case.get("investigator", ""),
                status=self.case.get("status", ""),
                priority=self.case.get("priority", ""),
                created_at=str(self.case.get("created_at", ""))[:19],
                description=self.case.get("description", "No description provided."),
                notes=self.case.get("notes", "No additional notes."),
                evidence_count=len(self.evidence),
                findings_count=len(self.findings),
                evidence_rows=ev_rows or "<tr><td colspan='6'>No evidence items</td></tr>",
                findings_rows=findings_rows or "<tr><td colspan='5'>No findings recorded</td></tr>",
                timeline_entries=timeline_entries or "<p style='color:#8b949e'>No timeline events</p>",
                coc_rows=coc_rows or "<tr><td colspan='5'>No chain of custody entries</td></tr>",
                generated_at=now,
            )

            if self.fmt == "HTML":
                with open(self.output_path, "w", encoding="utf-8") as f:
                    f.write(html)

            elif self.fmt == "PDF":
                try:
                    from weasyprint import HTML
                    HTML(string=html).write_pdf(self.output_path)
                except ImportError:
                    # Fallback: save as HTML with .pdf extension message
                    html_path = self.output_path.replace(".pdf", ".html")
                    with open(html_path, "w", encoding="utf-8") as f:
                        f.write(html)
                    self.output_path = html_path
                    self.progress.emit(90, "WeasyPrint not installed – saved as HTML instead")

            elif self.fmt == "JSON":
                data = {
                    "case": self.case,
                    "evidence": self.evidence,
                    "findings": self.findings,
                    "timeline": self.timeline,
                    "coc": self.coc,
                    "generated_at": now,
                }
                with open(self.output_path, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2, default=str)

            self.progress.emit(100, "Report complete!")
            self.finished.emit(self.output_path)

        except Exception as e:
            self.error.emit(str(e))


class ReportingWidget(QWidget):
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

        main.addWidget(SectionHeader("📄", "Reporting",
            "Generate professional PDF & HTML forensic reports"))

        tabs = QTabWidget()

        # ── Tab 1: Report Generator ───────────────────────────────────────
        tab1 = QWidget()
        t1 = QVBoxLayout(tab1)

        # Case selector
        case_group = QGroupBox("Case Selection")
        cg = QFormLayout(case_group)
        self.case_combo = QComboBox()
        self.case_combo.currentIndexChanged.connect(self._on_case_selected)
        cg.addRow("Select Case:", self.case_combo)
        t1.addWidget(case_group)

        # Report configuration
        config_group = QGroupBox("Report Configuration")
        cfg = QFormLayout(config_group)

        self.report_title = QLineEdit()
        self.report_title.setPlaceholderText("Forensic Analysis Report")
        cfg.addRow("Report Title:", self.report_title)

        self.author_edit = QLineEdit()
        self.author_edit.setPlaceholderText("Lead Investigator")
        cfg.addRow("Report Author:", self.author_edit)

        self.format_combo = QComboBox()
        self.format_combo.addItems(["HTML", "PDF", "JSON"])
        cfg.addRow("Output Format:", self.format_combo)

        self.output_path_edit = QLineEdit()
        self.output_path_edit.setPlaceholderText("Output file path...")
        browse_out = QPushButton("Browse...")
        browse_out.clicked.connect(self._browse_output)
        out_row = QHBoxLayout()
        out_row.addWidget(self.output_path_edit)
        out_row.addWidget(browse_out)
        cfg.addRow("Output Path:", out_row)

        t1.addWidget(config_group)

        # Sections to include
        sections_group = QGroupBox("Sections to Include")
        sg = QHBoxLayout(sections_group)
        self.inc_summary = QCheckBox("Executive Summary")
        self.inc_summary.setChecked(True)
        self.inc_evidence = QCheckBox("Evidence Inventory")
        self.inc_evidence.setChecked(True)
        self.inc_findings = QCheckBox("Findings")
        self.inc_findings.setChecked(True)
        self.inc_timeline = QCheckBox("Timeline")
        self.inc_timeline.setChecked(True)
        self.inc_coc = QCheckBox("Chain of Custody")
        self.inc_coc.setChecked(True)
        self.inc_notes = QCheckBox("Notes")
        self.inc_notes.setChecked(True)
        for cb in [self.inc_summary, self.inc_evidence, self.inc_findings,
                   self.inc_timeline, self.inc_coc, self.inc_notes]:
            sg.addWidget(cb)
        t1.addWidget(sections_group)

        # Generate button
        gen_row = QHBoxLayout()
        self.generate_btn = QPushButton("📄  Generate Report")
        self.generate_btn.setObjectName("primaryBtn")
        self.generate_btn.setMinimumHeight(40)
        self.generate_btn.clicked.connect(self._generate_report)
        preview_btn = QPushButton("👁️  Preview")
        preview_btn.clicked.connect(self._preview_report)
        gen_row.addWidget(self.generate_btn)
        gen_row.addWidget(preview_btn)
        gen_row.addStretch()
        t1.addLayout(gen_row)

        # Progress
        self.report_progress = QProgressBar()
        self.report_progress.setValue(0)
        self.report_status = QLabel("")
        self.report_status.setStyleSheet("color: #8b949e;")
        t1.addWidget(self.report_progress)
        t1.addWidget(self.report_status)
        t1.addStretch()
        tabs.addTab(tab1, "📄 Generate Report")

        # ── Tab 2: Report Preview ─────────────────────────────────────────
        tab2 = QWidget()
        t2 = QVBoxLayout(tab2)
        t2.addWidget(QLabel("📋  Report Preview (HTML source)"))
        self.preview_text = QTextEdit()
        self.preview_text.setReadOnly(True)
        self.preview_text.setFont(QFont("Consolas", 9))
        t2.addWidget(self.preview_text)
        tabs.addTab(tab2, "👁️ Preview")

        # ── Tab 3: Report History ─────────────────────────────────────────
        tab3 = QWidget()
        t3 = QVBoxLayout(tab3)
        t3.addWidget(QLabel("📚  Generated Reports"))
        self.report_history = QTableWidget()
        self.report_history.setColumnCount(4)
        self.report_history.setHorizontalHeaderLabels(
            ["Case ID", "Format", "Output Path", "Generated At"])
        self.report_history.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch)
        self.report_history.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.report_history.doubleClicked.connect(self._open_report)
        t3.addWidget(self.report_history)
        tabs.addTab(tab3, "📚 History")

        # ── Tab 4: Log ────────────────────────────────────────────────────
        tab4 = QWidget()
        t4 = QVBoxLayout(tab4)
        self.rep_log = LogViewer()
        t4.addWidget(self.rep_log)
        tabs.addTab(tab4, "📋 Log")

        main.addWidget(tabs)
        self._report_history_data = []
        self._load_cases()

    def _load_cases(self):
        self.case_combo.clear()
        self.case_combo.addItem("-- Select Case --", None)
        for case in self.db.get_all_cases():
            self.case_combo.addItem(
                f"{case['case_id']} – {case['name']}", case["case_id"]
            )

    def _on_case_selected(self, idx):
        case_id = self.case_combo.itemData(idx)
        if case_id:
            case = self.db.get_case(case_id)
            if case:
                self.current_case = case
                self.author_edit.setText(case.get("investigator", ""))
                self.report_title.setText(
                    f"Forensic Report – {case['case_id']}"
                )
                # Set default output path
                fname = f"ForensicReport_{case['case_id']}.html"
                self.output_path_edit.setText(
                    os.path.join(os.path.expanduser("~"), "Desktop", fname)
                )

    def _browse_output(self):
        fmt = self.format_combo.currentText()
        ext_map = {"HTML": "HTML Files (*.html)", "PDF": "PDF Files (*.pdf)", "JSON": "JSON Files (*.json)"}
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Report", "", ext_map.get(fmt, "All Files (*)")
        )
        if path:
            self.output_path_edit.setText(path)

    def _generate_report(self):
        if not self.current_case:
            QMessageBox.warning(self, "Error", "Select a case first.")
            return

        output = self.output_path_edit.text().strip()
        if not output:
            QMessageBox.warning(self, "Error", "Specify an output path.")
            return

        # Ensure directory exists
        os.makedirs(os.path.dirname(output) if os.path.dirname(output) else ".", exist_ok=True)

        case_id = self.current_case["case_id"]
        evidence = self.db.get_case_evidence(case_id)
        findings = self.db.get_case_findings(case_id)
        timeline = self.db.get_case_timeline(case_id)

        # Add audit log events to timeline
        audit = self.db.get_audit_log(100)
        for entry in audit:
            timeline.append({
                "timestamp": entry.get("timestamp", ""),
                "event_type": entry.get("action", ""),
                "description": entry.get("details", ""),
                "source": entry.get("module", ""),
                "evidence_id": "",
            })

        # Collect CoC
        coc = []
        for ev in evidence:
            ev_coc = self.db.get_coc(ev.get("evidence_id", ""))
            coc.extend(ev_coc)

        fmt = self.format_combo.currentText()
        self.generate_btn.setEnabled(False)
        self.rep_log.append(f"Generating {fmt} report for {case_id}...")

        worker = ReportGeneratorWorker(
            self.current_case, evidence, findings, timeline, coc, output, fmt
        )
        worker.progress.connect(self._on_progress)
        worker.finished.connect(self._on_report_done)
        worker.error.connect(self._on_report_error)
        worker.start()
        self._report_worker = worker

    def _on_progress(self, val, msg):
        self.report_progress.setValue(val)
        self.report_status.setText(msg)

    def _on_report_done(self, output_path):
        self.generate_btn.setEnabled(True)
        self.rep_log.append(f"✅ Report generated: {output_path}", "SUCCESS")
        self.logger.log("REPORTING", "Report generated", output_path)

        # Add to history
        row = self.report_history.rowCount()
        self.report_history.insertRow(row)
        self.report_history.setItem(row, 0, QTableWidgetItem(
            self.current_case.get("case_id", "")))
        self.report_history.setItem(row, 1, QTableWidgetItem(
            self.format_combo.currentText()))
        self.report_history.setItem(row, 2, QTableWidgetItem(output_path))
        self.report_history.setItem(row, 3, QTableWidgetItem(
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")))

        reply = QMessageBox.question(
            self, "Report Generated",
            f"Report saved to:\n{output_path}\n\nOpen it now?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._open_file(output_path)

    def _on_report_error(self, err):
        self.generate_btn.setEnabled(True)
        self.rep_log.append(f"Report error: {err}", "ERROR")
        QMessageBox.critical(self, "Report Error", str(err))

    def _preview_report(self):
        """Show a text preview of what the report will contain."""
        if not self.current_case:
            QMessageBox.information(self, "Info", "Select a case first.")
            return
        case_id = self.current_case["case_id"]
        evidence = self.db.get_case_evidence(case_id)
        findings = self.db.get_case_findings(case_id)
        preview = (
            f"=== REPORT PREVIEW ===\n\n"
            f"Case:       {self.current_case.get('name', '')}\n"
            f"ID:         {case_id}\n"
            f"Investigator: {self.current_case.get('investigator', '')}\n"
            f"Status:     {self.current_case.get('status', '')}\n\n"
            f"Evidence Items: {len(evidence)}\n"
            f"Findings: {len(findings)}\n\n"
            f"Format: {self.format_combo.currentText()}\n"
            f"Output: {self.output_path_edit.text()}\n\n"
            f"=== EVIDENCE LIST ===\n"
        )
        for ev in evidence:
            preview += f"  [{ev.get('evidence_id','')}] {ev.get('name','')} ({ev.get('type','')})\n"
        preview += f"\n=== FINDINGS ===\n"
        for f in findings:
            preview += f"  [{f.get('severity','')}] {f.get('title','')}\n"

        self.preview_text.setPlainText(preview)

    def _open_report(self, index):
        row = index.row()
        path_item = self.report_history.item(row, 2)
        if path_item:
            self._open_file(path_item.text())

    def _open_file(self, path):
        import subprocess, sys
        try:
            if sys.platform == "win32":
                os.startfile(path)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except Exception as e:
            QMessageBox.information(self, "Open File",
                f"Could not open file automatically.\nPath: {path}\nError: {e}")

    def set_current_case(self, case_data):
        self.current_case = case_data
        self._load_cases()
        # Select the case in combo
        for i in range(self.case_combo.count()):
            if self.case_combo.itemData(i) == case_data.get("case_id"):
                self.case_combo.setCurrentIndex(i)
                break
