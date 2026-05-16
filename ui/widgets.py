"""
Shared UI Widgets – Reusable components used across all modules.
Provides: SectionHeader, StatusBadge, InfoCard, LogViewer, WorkerThread
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QTextEdit, QSizePolicy
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QColor, QTextCursor, QTextCharFormat


# ── Section Header ────────────────────────────────────────────────────────────

class SectionHeader(QWidget):
    """
    Prominent page header with icon, title, and subtitle.
    Used at the top of every module widget.
    """
    def __init__(self, icon: str, title: str, subtitle: str = "", parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 8)
        layout.setSpacing(2)

        # Title row
        row = QHBoxLayout()
        row.setSpacing(10)

        icon_lbl = QLabel(icon)
        icon_lbl.setFont(QFont("Segoe UI Emoji", 20))
        icon_lbl.setFixedWidth(34)
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        title_lbl = QLabel(title)
        title_lbl.setFont(QFont("Segoe UI", 18, QFont.Weight.Bold))
        title_lbl.setStyleSheet("color: #e6edf3;")

        row.addWidget(icon_lbl)
        row.addWidget(title_lbl)
        row.addStretch()
        layout.addLayout(row)

        if subtitle:
            sub_lbl = QLabel(subtitle)
            sub_lbl.setStyleSheet("color: #8b949e; font-size: 12px; padding-left: 44px;")
            sub_lbl.setWordWrap(True)
            layout.addWidget(sub_lbl)

        # Divider line
        line = QFrame()
        line.setFrameShape(QFrame.Shape.HLine)
        line.setStyleSheet("background-color: #30363d; min-height: 1px; max-height: 1px;")
        layout.addWidget(line)


# ── Status Badge ──────────────────────────────────────────────────────────────

class StatusBadge(QLabel):
    """
    Pill-shaped status badge with configurable color.
    Usage: StatusBadge("Open", "#1f6feb")
    """
    def __init__(self, text: str = "", color: str = "#1f6feb", parent=None):
        super().__init__(text, parent)
        self._color = color
        self._update_style()

    def set_status(self, text: str, color: str = None):
        self.setText(text)
        if color:
            self._color = color
        self._update_style()

    def _update_style(self):
        self.setStyleSheet(f"""
            QLabel {{
                background-color: {self._color}33;
                color: {self._color};
                border: 1px solid {self._color}66;
                border-radius: 10px;
                padding: 2px 10px;
                font-size: 11px;
                font-weight: 600;
            }}
        """)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)


# ── Info Card ─────────────────────────────────────────────────────────────────

class InfoCard(QFrame):
    """
    Two-line card showing a label and its value.
    Used in Case Management detail panel.
    """
    def __init__(self, label: str, value: str = "—", parent=None):
        super().__init__(parent)
        self._label_text = label
        self.setObjectName(f"InfoCard_{label.replace(' ', '_')}")
        self.setStyleSheet("""
            QFrame {
                background-color: #1c2128;
                border: 1px solid #30363d;
                border-radius: 6px;
            }
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(2)

        self._label_widget = QLabel(label.upper())
        self._label_widget.setStyleSheet(
            "color: #8b949e; font-size: 10px; font-weight: 600; letter-spacing: 0.5px;"
        )
        layout.addWidget(self._label_widget)

        self._value_widget = QLabel(value)
        self._value_widget.setStyleSheet("color: #e6edf3; font-size: 13px; font-weight: 500;")
        self._value_widget.setWordWrap(True)
        self._value_widget.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        layout.addWidget(self._value_widget)

    def set_value(self, value: str):
        self._value_widget.setText(value or "—")

    def get_label(self) -> str:
        return self._label_text


# ── Log Viewer ────────────────────────────────────────────────────────────────

# Log level colour map
_LOG_COLORS = {
    "INFO":    "#c9d1d9",
    "SUCCESS": "#3fb950",
    "WARNING": "#d29922",
    "ERROR":   "#f85149",
    "CRITICAL":"#ff6b6b",
    "DEBUG":   "#8b949e",
}


class LogViewer(QTextEdit):
    """
    Read-only coloured log viewer with timestamped entries.
    Usage:
        log = LogViewer()
        log.append("Hash computed successfully", "SUCCESS")
        log.append("File not found", "ERROR")
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setFont(QFont("Consolas", 10))
        self.setStyleSheet("""
            QTextEdit {
                background-color: #0d1117;
                color: #c9d1d9;
                border: 1px solid #30363d;
                border-radius: 6px;
                padding: 8px;
            }
        """)
        self.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        self.document().setMaximumBlockCount(2000)

    def append(self, text: str, level: str = "INFO"):
        """Append a coloured log line."""
        from datetime import datetime
        ts = datetime.now().strftime("%H:%M:%S")
        color = _LOG_COLORS.get(level.upper(), "#c9d1d9")

        cursor = self.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)

        # Timestamp (grey)
        fmt = QTextCharFormat()
        fmt.setForeground(QColor("#8b949e"))
        cursor.setCharFormat(fmt)
        cursor.insertText(f"[{ts}] ")

        # Level tag
        fmt.setForeground(QColor(color))
        fmt.setFontWeight(QFont.Weight.Bold if level in ("ERROR", "SUCCESS", "CRITICAL") else QFont.Weight.Normal)
        cursor.setCharFormat(fmt)
        cursor.insertText(f"[{level.upper()}] ")

        # Message
        fmt.setForeground(QColor(color))
        fmt.setFontWeight(QFont.Weight.Normal)
        cursor.setCharFormat(fmt)
        cursor.insertText(f"{text}\n")

        self.setTextCursor(cursor)
        self.ensureCursorVisible()

    def clear_log(self):
        self.clear()


# ── Worker Thread Base ────────────────────────────────────────────────────────

class WorkerThread(QThread):
    """
    Generic base class for background workers.
    Subclass and override run().
    """
    progress = pyqtSignal(int, str)   # (percent, message)
    finished = pyqtSignal(object)     # result object
    error = pyqtSignal(str)           # error message

    def __init__(self, parent=None):
        super().__init__(parent)
        self._cancelled = False

    def cancel(self):
        self._cancelled = True

    def run(self):
        raise NotImplementedError("Subclasses must implement run()")
