"""
Dashboard – Overview with live statistics cards, quick-start guide, and module grid.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QFrame, QGridLayout, QScrollArea, QPushButton
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont


# ── Stat Card ─────────────────────────────────────────────────────────────────

class StatCard(QFrame):
    """Metric card with icon, value, label, and accent colour."""

    def __init__(self, icon: str, value: str, label: str,
                 color: str = "#1f6feb", sublabel: str = "", parent=None):
        super().__init__(parent)
        self._value_lbl = None
        self._color = color

        self.setStyleSheet(f"""
            QFrame {{
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 10px;
                border-left: 4px solid {color};
            }}
            QFrame:hover {{
                border-color: {color};
                background-color: #1c2128;
            }}
        """)
        self.setMinimumHeight(100)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(4)

        # Top row: icon + value
        top = QHBoxLayout()
        icon_lbl = QLabel(icon)
        icon_lbl.setFont(QFont("Segoe UI Emoji", 22))
        icon_lbl.setFixedWidth(36)

        self._value_lbl = QLabel(str(value))
        self._value_lbl.setFont(QFont("Segoe UI", 28, QFont.Weight.Bold))
        self._value_lbl.setStyleSheet(f"color: {color}; background: transparent; border: none;")
        self._value_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        top.addWidget(icon_lbl)
        top.addStretch()
        top.addWidget(self._value_lbl)
        layout.addLayout(top)

        lbl = QLabel(label)
        lbl.setStyleSheet("color: #c9d1d9; font-size: 12px; font-weight: 600; background: transparent; border: none;")
        layout.addWidget(lbl)

        if sublabel:
            sub = QLabel(sublabel)
            sub.setStyleSheet("color: #8b949e; font-size: 10px; background: transparent; border: none;")
            layout.addWidget(sub)

    def set_value(self, value: str):
        if self._value_lbl:
            self._value_lbl.setText(str(value))


# ── Module Info Card ──────────────────────────────────────────────────────────

class ModuleCard(QFrame):
    """Compact module card for the overview grid."""

    def __init__(self, icon: str, name: str, desc: str, color: str = "#1f6feb", parent=None):
        super().__init__(parent)
        self.setStyleSheet(f"""
            QFrame {{
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 8px;
            }}
            QFrame:hover {{
                border-color: {color};
                background-color: #1c2128;
            }}
        """)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(6)

        hdr = QHBoxLayout()
        il = QLabel(icon)
        il.setFont(QFont("Segoe UI Emoji", 18))
        il.setFixedWidth(30)

        nl = QLabel(name)
        nl.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        nl.setStyleSheet(f"color: #e6edf3; background: transparent; border: none;")

        hdr.addWidget(il)
        hdr.addWidget(nl)
        hdr.addStretch()

        dl = QLabel(desc)
        dl.setStyleSheet("color: #8b949e; font-size: 11px; background: transparent; border: none;")
        dl.setWordWrap(True)

        layout.addLayout(hdr)
        layout.addWidget(dl)


# ── Dashboard Widget ──────────────────────────────────────────────────────────

class DashboardWidget(QWidget):
    def __init__(self, db, parent=None):
        super().__init__(parent)
        self.db = db
        self._stat_cards: list[StatCard] = []
        self._build()

    def _build(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        main = QVBoxLayout(container)
        main.setContentsMargins(28, 24, 28, 28)
        main.setSpacing(24)

        # ── Header ────────────────────────────────────────────────────────
        hdr = QLabel("🔬  ForensicAnalyzer Dashboard")
        hdr.setFont(QFont("Segoe UI", 22, QFont.Weight.Bold))
        hdr.setStyleSheet("color: #e6edf3;")
        main.addWidget(hdr)

        sub = QLabel("Integrated Digital Forensics Platform – Overview & Quick Start")
        sub.setStyleSheet("color: #8b949e; font-size: 13px; margin-top: -12px;")
        main.addWidget(sub)

        # ── Stat Cards ────────────────────────────────────────────────────
        stats_data = [
            ("📁", "0", "Total Cases",      "Open investigations",   "#1f6feb"),
            ("🔒", "0", "Evidence Items",   "Acquired evidence",     "#238636"),
            ("🔍", "0", "Findings",         "Analysis results",      "#9e6a03"),
            ("⚠️", "0", "Flagged / High",   "Critical findings",     "#da3633"),
        ]
        grid = QGridLayout()
        grid.setSpacing(16)
        for col, (icon, val, label, sub_label, color) in enumerate(stats_data):
            card = StatCard(icon, val, label, color, sub_label)
            self._stat_cards.append(card)
            grid.addWidget(card, 0, col)
        main.addLayout(grid)

        # Refresh stats
        self._refresh_stats()

        # ── Quick Start Guide ─────────────────────────────────────────────
        guide = QFrame()
        guide.setStyleSheet("""
            QFrame {
                background-color: #161b22;
                border: 1px solid #30363d;
                border-radius: 10px;
            }
        """)
        gl = QVBoxLayout(guide)
        gl.setContentsMargins(22, 18, 22, 18)
        gl.setSpacing(12)

        g_title = QLabel("🚀  Quick Start Guide")
        g_title.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        g_title.setStyleSheet("color: #e6edf3;")
        gl.addWidget(g_title)

        steps = [
            ("1", "#1f6feb", "Create a new case",
             "Case Management → ➕ New Case – fill in case details and investigator name."),
            ("2", "#238636", "Acquire evidence",
             "Evidence Acquisition – browse to a file, choose hash algorithms, click Start."),
            ("3", "#9e6a03", "Analyse",
             "Use File System, Image Forensics, Memory, or Network modules on your evidence."),
            ("4", "#6e40c9", "Search & correlate",
             "Search & Visualize – global keyword search, timeline view, and bar charts."),
            ("5", "#da3633", "Generate report",
             "Reporting – choose HTML or PDF, configure sections, click Generate Report."),
        ]

        for num, color, title, desc in steps:
            row = QHBoxLayout()
            row.setSpacing(12)

            badge = QLabel(num)
            badge.setFixedSize(28, 28)
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge.setStyleSheet(f"""
                background-color: {color};
                color: #ffffff;
                border-radius: 14px;
                font-weight: 700;
                font-size: 12px;
            """)

            text = QLabel(f"<b style='color:#e6edf3'>{title}</b>"
                          f"<span style='color:#8b949e'>  ·  {desc}</span>")
            text.setStyleSheet("background: transparent;")
            text.setWordWrap(True)

            row.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
            row.addWidget(text)
            row.addStretch()
            gl.addLayout(row)

        main.addWidget(guide)

        # ── Modules Overview ──────────────────────────────────────────────
        mod_title = QLabel("📦  Available Modules")
        mod_title.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        mod_title.setStyleSheet("color: #e6edf3;")
        main.addWidget(mod_title)

        modules = [
            ("📁", "Case Management",      "Create & manage forensic cases with full chain of custody.",     "#1f6feb"),
            ("💾", "Evidence Acquisition", "Disk imaging, file copy, hash verification (MD5/SHA/SHA256).",  "#238636"),
            ("🗂️", "File System Analysis", "NTFS/FAT/ext4 browser, deleted-file recovery, registry hives.", "#9e6a03"),
            ("🖼️", "Image Forensics",      "EXIF extraction, GPS mapping, ELA, LSB steganography.",        "#6e40c9"),
            ("🧠", "Memory Forensics",     "Volatility3 integration: ps, net, dll, malfind, string search.","#0969da"),
            ("🌐", "Network Forensics",    "PCAP analysis, browser history/cookies/downloads extraction.",   "#238636"),
            ("🦠", "Malware Analysis",     "PE headers, sections, imports, entropy, strings, YARA scan.",    "#da3633"),
            ("📄", "Reporting",            "Professional PDF & HTML reports with timelines and summaries.",  "#9e6a03"),
        ]

        mod_grid = QGridLayout()
        mod_grid.setSpacing(14)
        for i, (icon, name, desc, color) in enumerate(modules):
            card = ModuleCard(icon, name, desc, color)
            mod_grid.addWidget(card, i // 2, i % 2)

        main.addLayout(mod_grid)

        # ── Footer ────────────────────────────────────────────────────────
        footer = QLabel("ForensicAnalyzer v1.0  ·  Built with Python 3 &amp; PyQt6  ·  SQLite backend")
        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer.setStyleSheet("color: #484f58; font-size: 11px; margin-top: 8px;")
        main.addWidget(footer)

        main.addStretch()

        scroll.setWidget(container)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def _refresh_stats(self):
        """Populate stat cards from database."""
        try:
            stats = self.db.get_stats()
            values = [
                str(stats.get("cases", 0)),
                str(stats.get("evidence", 0)),
                str(stats.get("findings", 0)),
                str(stats.get("flagged", 0)),
            ]
            for card, val in zip(self._stat_cards, values):
                card.set_value(val)
        except Exception:
            pass

    def showEvent(self, event):
        super().showEvent(event)
        self._refresh_stats()
