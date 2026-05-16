#!/usr/bin/env python3
"""
ForensicAnalyzer – Integrated Digital Forensics Platform
Main entry point.

Run:
    python main.py
"""

import sys
import os

# ── Path setup ────────────────────────────────────────────────────────────────
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

# ── Qt imports ────────────────────────────────────────────────────────────────
from PyQt6.QtWidgets import QApplication, QSplashScreen
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QPixmap, QColor, QPainter, QFont, QLinearGradient, QBrush

from ui.main_window import MainWindow
from database.db_manager import DatabaseManager
from utils.logger import AuditLogger


# ── Splash Screen ──────────────────────────────────────────────────────────────

def create_splash() -> QSplashScreen:
    """Render a professional splash screen in pure Qt (no external assets needed)."""
    W, H = 640, 360
    pixmap = QPixmap(W, H)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    # Background gradient
    grad = QLinearGradient(0, 0, 0, H)
    grad.setColorAt(0.0, QColor("#0d1117"))
    grad.setColorAt(1.0, QColor("#0a0f1a"))
    painter.fillRect(0, 0, W, H, QBrush(grad))

    # Top accent line
    accent_grad = QLinearGradient(0, 0, W, 0)
    accent_grad.setColorAt(0.0, QColor("#1f6feb"))
    accent_grad.setColorAt(0.5, QColor("#58a6ff"))
    accent_grad.setColorAt(1.0, QColor("#1f6feb"))
    painter.fillRect(0, 0, W, 3, QBrush(accent_grad))

    # Icon
    painter.setPen(QColor("#58a6ff"))
    painter.setFont(QFont("Segoe UI Emoji", 48))
    painter.drawText(0, 60, W, 80, Qt.AlignmentFlag.AlignCenter, "🔬")

    # App name
    painter.setPen(QColor("#e6edf3"))
    painter.setFont(QFont("Segoe UI", 30, QFont.Weight.Bold))
    painter.drawText(0, 145, W, 50, Qt.AlignmentFlag.AlignCenter, "ForensicAnalyzer")

    # Tagline
    painter.setPen(QColor("#58a6ff"))
    painter.setFont(QFont("Segoe UI", 12))
    painter.drawText(0, 195, W, 30,
                     Qt.AlignmentFlag.AlignCenter,
                     "Integrated Digital Forensics Platform  ·  v1.0")

    # Decorative separator
    painter.setPen(QColor("#21262d"))
    painter.drawLine(80, 238, W - 80, 238)

    # Loading message
    painter.setPen(QColor("#484f58"))
    painter.setFont(QFont("Segoe UI", 10))
    painter.drawText(0, 250, W, 28,
                     Qt.AlignmentFlag.AlignCenter,
                     "Initialising forensic modules…")

    # Capability badges
    badges = ["Case Management", "File Forensics", "Memory Analysis",
              "Network Analysis", "Malware Detection", "Reporting"]
    painter.setFont(QFont("Segoe UI", 9))
    total_w = 0
    badge_rects = []
    padding = 14
    gap = 8
    for b in badges:
        fm = painter.fontMetrics()
        bw = fm.horizontalAdvance(b) + padding * 2
        total_w += bw + gap
    total_w -= gap

    x = (W - total_w) // 2
    y = 295
    for b in badges:
        fm = painter.fontMetrics()
        bw = fm.horizontalAdvance(b) + padding * 2
        painter.setBrush(QBrush(QColor("#1c2128")))
        painter.setPen(QColor("#30363d"))
        painter.drawRoundedRect(x, y, bw, 20, 4, 4)
        painter.setPen(QColor("#8b949e"))
        painter.drawText(x, y, bw, 20, Qt.AlignmentFlag.AlignCenter, b)
        x += bw + gap

    painter.end()

    splash = QSplashScreen(pixmap)
    splash.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint)
    return splash


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    # Enable HiDPI
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )

    app = QApplication(sys.argv)
    app.setApplicationName("ForensicAnalyzer")
    app.setApplicationVersion("1.0.0")
    app.setOrganizationName("ForensicAnalyzer")

    # Show splash
    splash = create_splash()
    splash.show()
    app.processEvents()

    # Initialise database
    db = DatabaseManager()
    db.initialize()

    # Initialise audit logger (pass db so it can persist there too)
    logger = AuditLogger(db=db)

    # Create main window
    window = MainWindow(db, logger)

    def show_main():
        splash.finish(window)
        window.show()
        logger.log("APPLICATION", "ForensicAnalyzer started successfully")

    QTimer.singleShot(2200, show_main)

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
