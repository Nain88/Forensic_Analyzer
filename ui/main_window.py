"""
Main Window – Professional sidebar navigation, module switching,
case selector, and global stylesheet.
"""

import os
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QStackedWidget, QFrame, QStatusBar,
    QMessageBox, QDialog, QApplication, QScrollArea, QSizePolicy
)
from PyQt6.QtCore import Qt, QSize, QTimer
from PyQt6.QtGui import QFont, QIcon, QColor, QPalette, QAction

# ── Modules ───────────────────────────────────────────────────────────────────
from ui.dashboard import DashboardWidget
from modules.case_management.case_widget import CaseManagementWidget
from modules.acquisition.acquisition_widget import AcquisitionWidget
from modules.filesystem.filesystem_widget import FileSystemWidget
from modules.image_forensics.image_widget import ImageForensicsWidget
from modules.malware_analysis.malware_widget import MalwareAnalysisWidget
from modules.memory_forensics.memory_widget import MemoryForensicsWidget
from modules.network_forensics.network_widget import NetworkForensicsWidget
from modules.reporting.reporting_widget import ReportingWidget
from modules.search_visualization.search_widget import SearchVisualizationWidget
from ui.dialogs.audit_log_dialog import AuditLogDialog


# ── Global Stylesheet ─────────────────────────────────────────────────────────

GLOBAL_STYLE = """
/* ─── Base ─────────────────────────────────────────────────── */
QMainWindow, QWidget {
    background-color: #0d1117;
    color: #e6edf3;
    font-family: "Segoe UI", "SF Pro Display", "Ubuntu", sans-serif;
    font-size: 13px;
}

QScrollArea {
    background-color: transparent;
    border: none;
}
QScrollArea > QWidget > QWidget {
    background-color: transparent;
}

/* ─── Sidebar ───────────────────────────────────────────────── */
#sidebar {
    background-color: #010409;
    border-right: 1px solid #21262d;
    min-width: 220px;
    max-width: 220px;
}
#sidebarLogo {
    color: #58a6ff;
    font-size: 16px;
    font-weight: 700;
    padding: 20px 16px 12px 16px;
    letter-spacing: 0.5px;
}
#sidebarVersion {
    color: #484f58;
    font-size: 10px;
    padding: 0 16px 16px 16px;
}
#navBtn {
    background-color: transparent;
    color: #8b949e;
    border: none;
    border-radius: 6px;
    padding: 9px 14px;
    text-align: left;
    font-size: 13px;
    margin: 1px 8px;
}
#navBtn:hover {
    background-color: #1c2128;
    color: #e6edf3;
}
#navBtn[active="true"] {
    background-color: #1f3a5f;
    color: #58a6ff;
    font-weight: 600;
}
#navSeparator {
    background-color: #21262d;
    max-height: 1px;
    margin: 6px 8px;
}
#navSectionLabel {
    color: #484f58;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.8px;
    padding: 10px 16px 4px 16px;
    text-transform: uppercase;
}

/* ─── Top Bar ───────────────────────────────────────────────── */
#topBar {
    background-color: #0d1117;
    border-bottom: 1px solid #21262d;
    min-height: 52px;
    max-height: 52px;
}
#pageTitle {
    color: #e6edf3;
    font-size: 15px;
    font-weight: 600;
}
#caseChip {
    background-color: #1f3a5f;
    color: #58a6ff;
    border: 1px solid #1f6feb55;
    border-radius: 12px;
    padding: 3px 12px;
    font-size: 11px;
    font-weight: 600;
}
#caseChipNone {
    background-color: #1c2128;
    color: #8b949e;
    border: 1px solid #30363d;
    border-radius: 12px;
    padding: 3px 12px;
    font-size: 11px;
}

/* ─── Buttons ───────────────────────────────────────────────── */
QPushButton {
    background-color: #21262d;
    color: #e6edf3;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 6px 14px;
    font-size: 12px;
    font-weight: 500;
    min-height: 28px;
}
QPushButton:hover { background-color: #30363d; border-color: #8b949e; }
QPushButton:pressed { background-color: #161b22; }
QPushButton:disabled { color: #484f58; border-color: #21262d; }

QPushButton#primaryBtn {
    background-color: #1f6feb;
    color: #ffffff;
    border: 1px solid #388bfd;
    font-weight: 600;
}
QPushButton#primaryBtn:hover  { background-color: #388bfd; }
QPushButton#primaryBtn:pressed { background-color: #1158c7; }

QPushButton#successBtn {
    background-color: #238636;
    color: #ffffff;
    border: 1px solid #2ea043;
    font-weight: 600;
}
QPushButton#successBtn:hover  { background-color: #2ea043; }
QPushButton#successBtn:pressed { background-color: #196127; }

QPushButton#dangerBtn {
    background-color: #da3633;
    color: #ffffff;
    border: 1px solid #f85149;
    font-weight: 600;
}
QPushButton#dangerBtn:hover  { background-color: #f85149; }
QPushButton#dangerBtn:pressed { background-color: #b91c1c; }

QPushButton#warningBtn {
    background-color: #9e6a03;
    color: #ffffff;
    border: 1px solid #d29922;
    font-weight: 600;
}
QPushButton#warningBtn:hover  { background-color: #d29922; }

/* ─── Input Fields ──────────────────────────────────────────── */
QLineEdit, QTextEdit, QPlainTextEdit {
    background-color: #0d1117;
    color: #e6edf3;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 13px;
    selection-background-color: #1f6feb;
}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {
    border-color: #58a6ff;
    outline: none;
}
QLineEdit::placeholder { color: #484f58; }

QComboBox {
    background-color: #21262d;
    color: #e6edf3;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 13px;
    min-height: 28px;
}
QComboBox:hover { border-color: #58a6ff; }
QComboBox::drop-down { border: none; width: 24px; }
QComboBox::down-arrow { color: #8b949e; }
QComboBox QAbstractItemView {
    background-color: #161b22;
    color: #e6edf3;
    border: 1px solid #30363d;
    selection-background-color: #1f3a5f;
    outline: none;
}

QSpinBox {
    background-color: #0d1117;
    color: #e6edf3;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 4px 8px;
}

/* ─── Tables ────────────────────────────────────────────────── */
QTableWidget, QTableView {
    background-color: #0d1117;
    color: #e6edf3;
    border: 1px solid #21262d;
    border-radius: 6px;
    gridline-color: #21262d;
    selection-background-color: #1f3a5f;
    selection-color: #e6edf3;
    alternate-background-color: #0d1117;
    font-size: 12px;
}
QTableWidget::item { padding: 4px 8px; border: none; }
QTableWidget::item:hover { background-color: #1c2128; }
QTableWidget::item:selected { background-color: #1f3a5f; color: #e6edf3; }

QHeaderView::section {
    background-color: #161b22;
    color: #8b949e;
    border: none;
    border-bottom: 1px solid #30363d;
    border-right: 1px solid #21262d;
    padding: 6px 10px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.4px;
}
QHeaderView::section:hover { background-color: #1c2128; color: #e6edf3; }

/* ─── Tab Widget ────────────────────────────────────────────── */
QTabWidget::pane {
    background-color: #0d1117;
    border: 1px solid #21262d;
    border-radius: 0 6px 6px 6px;
}
QTabBar::tab {
    background-color: #0d1117;
    color: #8b949e;
    border: 1px solid #21262d;
    border-bottom: none;
    padding: 7px 16px;
    margin-right: 2px;
    border-radius: 6px 6px 0 0;
    font-size: 12px;
    font-weight: 500;
}
QTabBar::tab:selected {
    background-color: #161b22;
    color: #e6edf3;
    border-color: #30363d;
    font-weight: 600;
}
QTabBar::tab:hover:!selected { background-color: #1c2128; color: #c9d1d9; }

/* ─── GroupBox ──────────────────────────────────────────────── */
QGroupBox {
    color: #c9d1d9;
    border: 1px solid #30363d;
    border-radius: 6px;
    margin-top: 12px;
    padding-top: 8px;
    font-weight: 600;
    font-size: 12px;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    top: -7px;
    padding: 0 6px;
    color: #8b949e;
    background-color: #0d1117;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

/* ─── Progress Bar ──────────────────────────────────────────── */
QProgressBar {
    background-color: #21262d;
    border: 1px solid #30363d;
    border-radius: 4px;
    text-align: center;
    color: #e6edf3;
    font-size: 11px;
    min-height: 14px;
    max-height: 14px;
}
QProgressBar::chunk { background-color: #1f6feb; border-radius: 3px; }

/* ─── CheckBox / RadioButton ────────────────────────────────── */
QCheckBox, QRadioButton {
    color: #e6edf3;
    spacing: 6px;
    font-size: 13px;
}
QCheckBox::indicator, QRadioButton::indicator {
    width: 16px; height: 16px;
    border: 1px solid #30363d;
    border-radius: 3px;
    background-color: #21262d;
}
QCheckBox::indicator:checked {
    background-color: #1f6feb;
    border-color: #58a6ff;
}
QRadioButton::indicator { border-radius: 8px; }
QRadioButton::indicator:checked { background-color: #1f6feb; border-color: #58a6ff; }

/* ─── Splitter ──────────────────────────────────────────────── */
QSplitter::handle { background-color: #21262d; }
QSplitter::handle:horizontal { width: 1px; }
QSplitter::handle:vertical { height: 1px; }

/* ─── Tree Widget ───────────────────────────────────────────── */
QTreeWidget {
    background-color: #0d1117;
    color: #e6edf3;
    border: 1px solid #21262d;
    border-radius: 6px;
    alternate-background-color: #0d1117;
}
QTreeWidget::item { padding: 3px 4px; }
QTreeWidget::item:hover { background-color: #1c2128; }
QTreeWidget::item:selected { background-color: #1f3a5f; color: #e6edf3; }
QTreeWidget QHeaderView::section {
    background-color: #161b22;
    color: #8b949e;
    border-bottom: 1px solid #30363d;
    padding: 5px 10px;
    font-size: 11px;
    font-weight: 700;
}

/* ─── List Widget ───────────────────────────────────────────── */
QListWidget {
    background-color: #0d1117;
    color: #e6edf3;
    border: 1px solid #21262d;
    border-radius: 6px;
    padding: 2px;
}
QListWidget::item { padding: 4px 8px; border-radius: 4px; }
QListWidget::item:hover { background-color: #1c2128; }
QListWidget::item:selected { background-color: #1f3a5f; color: #e6edf3; }

/* ─── Dialogs ───────────────────────────────────────────────── */
QDialog {
    background-color: #161b22;
    color: #e6edf3;
}
QMessageBox {
    background-color: #161b22;
    color: #e6edf3;
}
QMessageBox QLabel { color: #e6edf3; font-size: 13px; }
QMessageBox QPushButton { min-width: 80px; }

/* ─── Form Layout Labels ────────────────────────────────────── */
QFormLayout QLabel {
    color: #c9d1d9;
    font-size: 12px;
    font-weight: 500;
}

/* ─── Status Bar ────────────────────────────────────────────── */
QStatusBar {
    background-color: #161b22;
    color: #8b949e;
    border-top: 1px solid #21262d;
    font-size: 11px;
    padding: 0 8px;
}

/* ─── Scroll Bars ───────────────────────────────────────────── */
QScrollBar:vertical {
    background: #0d1117;
    width: 10px;
    border-radius: 5px;
}
QScrollBar::handle:vertical {
    background: #30363d;
    border-radius: 5px;
    min-height: 20px;
}
QScrollBar::handle:vertical:hover { background: #484f58; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }

QScrollBar:horizontal {
    background: #0d1117;
    height: 10px;
    border-radius: 5px;
}
QScrollBar::handle:horizontal {
    background: #30363d;
    border-radius: 5px;
    min-width: 20px;
}
QScrollBar::handle:horizontal:hover { background: #484f58; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }

/* ─── Tooltip ───────────────────────────────────────────────── */
QToolTip {
    background-color: #161b22;
    color: #e6edf3;
    border: 1px solid #30363d;
    border-radius: 4px;
    padding: 4px 8px;
    font-size: 12px;
}

/* ─── Frame Cards ───────────────────────────────────────────── */
QFrame#card {
    background-color: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
}
"""


# ── Nav Button ────────────────────────────────────────────────────────────────

class NavButton(QPushButton):
    """Sidebar navigation button with active state support."""
    def __init__(self, icon: str, text: str, parent=None):
        super().__init__(f"  {icon}  {text}", parent)
        self.setObjectName("navBtn")
        self.setCheckable(False)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setProperty("active", "false")
        self._icon = icon
        self._text = text

    def set_active(self, active: bool):
        self.setProperty("active", "true" if active else "false")
        # Force style refresh
        self.style().unpolish(self)
        self.style().polish(self)


# ── Main Window ───────────────────────────────────────────────────────────────

# Navigation entries: (icon, label, widget_class)
NAV_ITEMS = [
    ("🏠", "Dashboard",          None),           # index 0 → DashboardWidget
    ("────", "FORENSIC MODULES", None),            # separator
    ("📁", "Case Management",    None),
    ("💾", "Evidence Acquisition", None),
    ("🗂️", "File System",         None),
    ("🖼️", "Image Forensics",     None),
    ("🧠", "Memory Forensics",    None),
    ("🌐", "Network Forensics",   None),
    ("🦠", "Malware Analysis",    None),
    ("────", "TOOLS",            None),            # separator
    ("📄", "Reporting",           None),
    ("🔍", "Search & Visualize", None),
]


class MainWindow(QMainWindow):
    def __init__(self, db, logger):
        super().__init__()
        self.db = db
        self.logger = logger
        self.current_case = None
        self._nav_buttons: list[NavButton] = []
        self._page_map: dict[int, int] = {}   # nav_index → stack_index
        self._current_nav_idx = 0

        self.setWindowTitle("ForensicAnalyzer – Integrated Digital Forensics Platform")
        self.setMinimumSize(1200, 750)
        self.resize(1400, 860)

        # Apply global stylesheet
        self.setStyleSheet(GLOBAL_STYLE)

        self._build_ui()
        self._build_menu()
        self._build_statusbar()

        # Navigate to Dashboard
        self._navigate(0)

        # Refresh stats every 30 s
        self._stats_timer = QTimer(self)
        self._stats_timer.timeout.connect(self._refresh_status)
        self._stats_timer.start(30_000)
        self._refresh_status()

    # ── UI Construction ───────────────────────────────────────────────────

    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar
        outer.addWidget(self._build_sidebar())

        # Content area (top bar + stacked pages)
        content_wrapper = QVBoxLayout()
        content_wrapper.setContentsMargins(0, 0, 0, 0)
        content_wrapper.setSpacing(0)
        content_wrapper.addWidget(self._build_topbar())
        content_wrapper.addWidget(self._build_stack())

        content_container = QWidget()
        content_container.setLayout(content_wrapper)
        outer.addWidget(content_container)

    def _build_sidebar(self) -> QWidget:
        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(220)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Logo area
        logo = QLabel("🔬 ForensicAnalyzer")
        logo.setObjectName("sidebarLogo")
        layout.addWidget(logo)

        version = QLabel("v1.0  ·  Digital Forensics Platform")
        version.setObjectName("sidebarVersion")
        layout.addWidget(version)

        # Divider
        div = QFrame()
        div.setObjectName("navSeparator")
        div.setFixedHeight(1)
        layout.addWidget(div)

        # Navigation buttons
        nav_idx = 0
        btn_idx = 0  # index in _nav_buttons
        for icon, label, _ in NAV_ITEMS:
            if icon == "────":
                # Section label
                sec_lbl = QLabel(label)
                sec_lbl.setObjectName("navSectionLabel")
                layout.addWidget(sec_lbl)
            else:
                btn = NavButton(icon, label)
                btn.clicked.connect(lambda checked, i=nav_idx: self._navigate(i))
                self._nav_buttons.append(btn)
                layout.addWidget(btn)
                nav_idx += 1

        layout.addStretch()

        # Bottom actions
        div2 = QFrame()
        div2.setObjectName("navSeparator")
        div2.setFixedHeight(1)
        layout.addWidget(div2)

        audit_btn = QPushButton("  📋  Audit Log")
        audit_btn.setObjectName("navBtn")
        audit_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        audit_btn.clicked.connect(self._show_audit_log)
        layout.addWidget(audit_btn)

        settings_btn = QPushButton("  ⚙️  About")
        settings_btn.setObjectName("navBtn")
        settings_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        settings_btn.clicked.connect(self._show_about)
        layout.addWidget(settings_btn)

        layout.addSpacing(8)
        return sidebar

    def _build_topbar(self) -> QWidget:
        bar = QWidget()
        bar.setObjectName("topBar")
        bar.setFixedHeight(52)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(20, 0, 20, 0)
        layout.setSpacing(12)

        self._page_title_lbl = QLabel("Dashboard")
        self._page_title_lbl.setObjectName("pageTitle")
        layout.addWidget(self._page_title_lbl)

        layout.addStretch()

        # Active case indicator
        self._case_chip = QLabel("No active case")
        self._case_chip.setObjectName("caseChipNone")
        layout.addWidget(self._case_chip)

        # Quick action buttons
        new_case_btn = QPushButton("➕ New Case")
        new_case_btn.setObjectName("primaryBtn")
        new_case_btn.setFixedHeight(30)
        new_case_btn.clicked.connect(self._quick_new_case)
        layout.addWidget(new_case_btn)

        refresh_btn = QPushButton("🔄")
        refresh_btn.setFixedSize(30, 30)
        refresh_btn.setToolTip("Refresh statistics")
        refresh_btn.clicked.connect(self._refresh_status)
        layout.addWidget(refresh_btn)

        return bar

    def _build_stack(self) -> QStackedWidget:
        self.stack = QStackedWidget()
        self.stack.setStyleSheet("QStackedWidget { background-color: #0d1117; }")

        # Instantiate all pages
        self.dashboard = DashboardWidget(self.db)
        self.case_mgmt = CaseManagementWidget(self.db, self.logger)
        self.acquisition = AcquisitionWidget(self.db, self.logger)
        self.filesystem = FileSystemWidget(self.db, self.logger)
        self.image_forensics = ImageForensicsWidget(self.db, self.logger)
        self.memory_forensics = MemoryForensicsWidget(self.db, self.logger)
        self.network_forensics = NetworkForensicsWidget(self.db, self.logger)
        self.malware_analysis = MalwareAnalysisWidget(self.db, self.logger)
        self.reporting = ReportingWidget(self.db, self.logger)
        self.search_viz = SearchVisualizationWidget(self.db, self.logger)

        pages = [
            self.dashboard,       # nav 0 – Dashboard
            self.case_mgmt,       # nav 1 – Case Management  (nav_idx 1 skips sep)
            self.acquisition,     # nav 2
            self.filesystem,      # nav 3
            self.image_forensics, # nav 4
            self.memory_forensics,# nav 5
            self.network_forensics,# nav 6
            self.malware_analysis,# nav 7
            self.reporting,       # nav 8 (skips Tools sep)
            self.search_viz,      # nav 9
        ]

        for i, page in enumerate(pages):
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setWidget(page)
            self.stack.addWidget(scroll)
            self._page_map[i] = i  # nav index == stack index here

        # Connect case_opened signal so all modules know the active case
        self.case_mgmt.case_opened.connect(self._on_case_opened)

        return self.stack

    # ── Navigation ────────────────────────────────────────────────────────

    PAGE_LABELS = [
        "Dashboard",
        "Case Management",
        "Evidence Acquisition",
        "File System Analysis",
        "Image Forensics",
        "Memory Forensics",
        "Network Forensics",
        "Malware Analysis",
        "Reporting",
        "Search & Visualization",
    ]

    def _navigate(self, nav_idx: int):
        # Update button active states
        for i, btn in enumerate(self._nav_buttons):
            btn.set_active(i == nav_idx)

        # Switch stack page
        stack_idx = self._page_map.get(nav_idx, 0)
        self.stack.setCurrentIndex(stack_idx)

        # Update top bar title
        if nav_idx < len(self.PAGE_LABELS):
            self._page_title_lbl.setText(self.PAGE_LABELS[nav_idx])

        self._current_nav_idx = nav_idx

    # ── Case Handling ─────────────────────────────────────────────────────

    def _on_case_opened(self, case_data: dict):
        self.current_case = case_data
        name = case_data.get("name", "Unknown")
        cid = case_data.get("case_id", "")
        display = f"📁  {cid}  ·  {name}"
        if len(display) > 55:
            display = display[:52] + "…"
        self._case_chip.setObjectName("caseChip")
        self._case_chip.setText(display)
        # Refresh chip style
        self._case_chip.style().unpolish(self._case_chip)
        self._case_chip.style().polish(self._case_chip)

        # Propagate to all modules
        for widget in [self.acquisition, self.filesystem, self.image_forensics,
                       self.memory_forensics, self.network_forensics,
                       self.malware_analysis, self.reporting, self.search_viz]:
            if hasattr(widget, "set_current_case"):
                widget.set_current_case(case_data)

        self.statusBar().showMessage(f"Active case: {cid} – {name}", 5000)
        self.logger.log("APPLICATION", "Case opened", cid)

    def _quick_new_case(self):
        """Open new case dialog directly from the top bar."""
        self._navigate(1)  # Go to Case Management
        if hasattr(self.case_mgmt, "open_case_dialog"):
            self.case_mgmt.open_case_dialog()

    # ── Menu Bar ──────────────────────────────────────────────────────────

    def _build_menu(self):
        menubar = self.menuBar()
        menubar.setStyleSheet("""
            QMenuBar {
                background-color: #010409;
                color: #c9d1d9;
                border-bottom: 1px solid #21262d;
                font-size: 13px;
                padding: 2px 0;
            }
            QMenuBar::item { padding: 4px 12px; border-radius: 4px; }
            QMenuBar::item:selected { background-color: #1c2128; color: #e6edf3; }
            QMenu {
                background-color: #161b22;
                color: #e6edf3;
                border: 1px solid #30363d;
                border-radius: 6px;
                padding: 4px;
            }
            QMenu::item { padding: 6px 20px; border-radius: 4px; }
            QMenu::item:selected { background-color: #1f3a5f; color: #e6edf3; }
            QMenu::separator { height: 1px; background: #30363d; margin: 4px 8px; }
        """)

        # File menu
        file_menu = menubar.addMenu("File")
        new_case_action = QAction("New Case…", self)
        new_case_action.setShortcut("Ctrl+N")
        new_case_action.triggered.connect(self._quick_new_case)
        file_menu.addAction(new_case_action)

        file_menu.addSeparator()

        audit_action = QAction("Audit Log…", self)
        audit_action.setShortcut("Ctrl+L")
        audit_action.triggered.connect(self._show_audit_log)
        file_menu.addAction(audit_action)

        file_menu.addSeparator()

        exit_action = QAction("Exit", self)
        exit_action.setShortcut("Ctrl+Q")
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        # View menu
        view_menu = menubar.addMenu("View")
        for i, label in enumerate(self.PAGE_LABELS):
            action = QAction(label, self)
            action.triggered.connect(lambda checked, idx=i: self._navigate(idx))
            view_menu.addAction(action)

        # Help menu
        help_menu = menubar.addMenu("Help")
        about_action = QAction("About ForensicAnalyzer", self)
        about_action.triggered.connect(self._show_about)
        help_menu.addAction(about_action)

    # ── Status Bar ────────────────────────────────────────────────────────

    def _build_statusbar(self):
        sb = QStatusBar()
        self.setStatusBar(sb)
        self._status_cases = QLabel("Cases: 0")
        self._status_evidence = QLabel("Evidence: 0")
        self._status_findings = QLabel("Findings: 0")
        for lbl in [self._status_cases, self._status_evidence, self._status_findings]:
            lbl.setStyleSheet("color: #8b949e; font-size: 11px; padding: 0 6px;")
            sb.addPermanentWidget(lbl)

    def _refresh_status(self):
        try:
            stats = self.db.get_stats()
            self._status_cases.setText(f"Cases: {stats.get('cases', 0)}")
            self._status_evidence.setText(f"Evidence: {stats.get('evidence', 0)}")
            self._status_findings.setText(f"Findings: {stats.get('findings', 0)}")
        except Exception:
            pass

    # ── Dialogs ───────────────────────────────────────────────────────────

    def _show_audit_log(self):
        dlg = AuditLogDialog(self.logger, self)
        dlg.exec()

    def _show_about(self):
        QMessageBox.about(
            self,
            "About ForensicAnalyzer",
            "<b>ForensicAnalyzer v1.0</b><br><br>"
            "Integrated Digital Forensics Platform<br><br>"
            "<b>Modules:</b><br>"
            "• Case Management &amp; Evidence Tracking<br>"
            "• Evidence Acquisition &amp; Hash Verification<br>"
            "• File System Analysis &amp; Carving<br>"
            "• Image Forensics &amp; Steganography<br>"
            "• Memory Forensics (Volatility3)<br>"
            "• Network Forensics &amp; Browser Artifacts<br>"
            "• Malware Analysis &amp; YARA Scanning<br>"
            "• Professional Report Generation<br>"
            "• Search &amp; Timeline Visualization<br><br>"
            "<b>Built with:</b> Python 3 · PyQt6 · SQLite"
        )

    def closeEvent(self, event):
        self.logger.log("APPLICATION", "ForensicAnalyzer closed")
        event.accept()
