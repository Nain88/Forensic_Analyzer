"""
Image Forensics – EXIF metadata, GPS mapping, steganography detection, ELA analysis
"""

import os
import struct
from datetime import datetime

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFileDialog, QTableWidget, QTableWidgetItem, QHeaderView,
    QTabWidget, QGroupBox, QTextEdit, QSplitter, QMessageBox,
    QProgressBar, QScrollArea, QFrame
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QPixmap, QImage, QColor

from ui.widgets import SectionHeader, LogViewer


class ImageAnalysisWorker(QThread):
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)

    def __init__(self, image_path):
        super().__init__()
        self.path = image_path

    def run(self):
        result = {"path": self.path, "exif": {}, "gps": None, "ela": None, "error": None}
        try:
            # Try exifread
            try:
                import exifread
                with open(self.path, "rb") as f:
                    tags = exifread.process_file(f, details=False)
                result["exif"] = {str(k): str(v) for k, v in tags.items()}
            except ImportError:
                result["exif"] = {"Note": "exifread not installed - install with: pip install exifread"}

            # Try PIL for basic metadata
            try:
                from PIL import Image as PILImage
                img = PILImage.open(self.path)
                result["exif"]["PIL_Format"] = str(img.format)
                result["exif"]["PIL_Mode"] = str(img.mode)
                result["exif"]["PIL_Size"] = f"{img.width}x{img.height}"
                result["pil_size"] = (img.width, img.height)
                result["pil_mode"] = img.mode
                result["pil_format"] = img.format
            except ImportError:
                result["exif"]["PIL_Note"] = "Pillow not installed"
            except Exception as e:
                result["exif"]["PIL_Error"] = str(e)

            self.finished.emit(result)
        except Exception as e:
            result["error"] = str(e)
            self.finished.emit(result)


class ELAWorker(QThread):
    finished = pyqtSignal(str)  # path to ELA result image
    error = pyqtSignal(str)

    def __init__(self, image_path, quality=90):
        super().__init__()
        self.path = image_path
        self.quality = quality

    def run(self):
        try:
            from PIL import Image, ImageChops, ImageEnhance
            import tempfile, os

            img = Image.open(self.path).convert("RGB")
            tmp_path = tempfile.mktemp(suffix=".jpg")
            img.save(tmp_path, "JPEG", quality=self.quality)
            compressed = Image.open(tmp_path).convert("RGB")

            ela = ImageChops.difference(img, compressed)
            extrema = ela.getextrema()
            max_diff = max([ex[1] for ex in extrema]) or 1
            scale = 255.0 / max_diff
            ela = ImageEnhance.Brightness(ela).enhance(scale)

            out_path = tempfile.mktemp(suffix=".png")
            ela.save(out_path)
            os.unlink(tmp_path)
            self.finished.emit(out_path)
        except ImportError:
            self.error.emit("Pillow not installed. Install with: pip install Pillow")
        except Exception as e:
            self.error.emit(str(e))


class LSBStegAnalyzer(QThread):
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)

    def __init__(self, image_path):
        super().__init__()
        self.path = image_path

    def run(self):
        result = {"detected": False, "message": "", "confidence": 0}
        try:
            from PIL import Image
            img = Image.open(self.path).convert("RGB")
            pixels = list(img.getdata())
            # Extract LSBs
            lsb_bits = []
            for r, g, b in pixels[:1000]:
                lsb_bits.extend([r & 1, g & 1, b & 1])

            # Compute bit frequency (0s vs 1s) – uniform = steg
            ones = sum(lsb_bits)
            ratio = ones / len(lsb_bits) if lsb_bits else 0
            result["lsb_ones_ratio"] = round(ratio, 4)

            # Try to extract hidden text from LSBs
            all_bits = []
            for r, g, b in pixels:
                all_bits.extend([r & 1, g & 1, b & 1])

            chars = []
            for i in range(0, min(len(all_bits) - 8, 5000), 8):
                byte = 0
                for bit in all_bits[i:i+8]:
                    byte = (byte << 1) | bit
                if byte == 0:
                    break
                if 32 <= byte < 127:
                    chars.append(chr(byte))

            hidden = "".join(chars)
            if len(hidden) > 4:
                result["detected"] = True
                result["message"] = hidden[:200]
                result["confidence"] = 75

            # Check ratio
            if abs(ratio - 0.5) < 0.02:
                result["detected"] = True
                result["confidence"] = max(result["confidence"], 60)
                result["note"] = "LSB ratio near 0.5 (uniform) – possible steganography"

            self.finished.emit(result)
        except ImportError:
            self.error.emit("Pillow not installed.")
        except Exception as e:
            self.error.emit(str(e))


class ImageForensicsWidget(QWidget):
    def __init__(self, db, logger, parent=None):
        super().__init__(parent)
        self.db = db
        self.logger = logger
        self.current_case = None
        self.current_image = None
        self._build()

    def _build(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(20, 16, 20, 16)
        main.setSpacing(12)

        main.addWidget(SectionHeader("🖼️", "Image Forensics",
            "EXIF metadata, GPS mapping, steganography detection, ELA analysis"))

        # File selection
        file_row = QHBoxLayout()
        self.file_edit = QLineEdit() if False else self._make_edit()
        browse_btn = QPushButton("🖼️  Open Image")
        browse_btn.setObjectName("primaryBtn")
        browse_btn.clicked.connect(self._browse_image)
        file_row.addWidget(self.file_edit)
        file_row.addWidget(browse_btn)
        main.addLayout(file_row)

        tabs = QTabWidget()

        # ── Tab 1: Preview + Basic Info ───────────────────────────────────
        tab1 = QWidget()
        t1 = QHBoxLayout(tab1)

        # Image preview
        preview_frame = QFrame()
        preview_frame.setStyleSheet("""
            QFrame { background-color: #161b22; border: 1px solid #30363d; border-radius: 6px; }
        """)
        preview_layout = QVBoxLayout(preview_frame)
        self.preview_label = QLabel("No image loaded")
        self.preview_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview_label.setMinimumSize(400, 350)
        self.preview_label.setStyleSheet("color: #8b949e; font-size: 14px;")
        preview_layout.addWidget(self.preview_label)
        t1.addWidget(preview_frame, 60)

        # Basic info
        info_w = QWidget()
        info_layout = QVBoxLayout(info_w)
        info_layout.addWidget(QLabel("📋  Basic Information"))
        self.basic_info = QTextEdit()
        self.basic_info.setReadOnly(True)
        self.basic_info.setFont(QFont("Consolas", 10))
        info_layout.addWidget(self.basic_info)
        t1.addWidget(info_w, 40)

        tabs.addTab(tab1, "🖼️ Preview")

        # ── Tab 2: EXIF Metadata ──────────────────────────────────────────
        tab2 = QWidget()
        t2 = QVBoxLayout(tab2)
        analyze_btn = QPushButton("🔍  Extract EXIF Metadata")
        analyze_btn.setObjectName("primaryBtn")
        analyze_btn.clicked.connect(self._analyze_exif)
        t2.addWidget(analyze_btn)

        self.exif_table = QTableWidget()
        self.exif_table.setColumnCount(2)
        self.exif_table.setHorizontalHeaderLabels(["Tag", "Value"])
        self.exif_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.exif_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t2.addWidget(self.exif_table)
        tabs.addTab(tab2, "📋 EXIF Metadata")

        # ── Tab 3: GPS / Location ─────────────────────────────────────────
        tab3 = QWidget()
        t3 = QVBoxLayout(tab3)
        gps_label = QLabel("📍  GPS / Location Data")
        gps_label.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        t3.addWidget(gps_label)

        self.gps_text = QTextEdit()
        self.gps_text.setReadOnly(True)
        self.gps_text.setPlaceholderText(
            "GPS coordinates will appear here after EXIF extraction...\n\n"
            "If GPS data is found, coordinates will be shown for manual map lookup."
        )
        t3.addWidget(self.gps_text)

        open_map_btn = QPushButton("🗺️  Open in Maps (copy coordinates)")
        open_map_btn.clicked.connect(self._open_map)
        t3.addWidget(open_map_btn)
        tabs.addTab(tab3, "📍 GPS Location")

        # ── Tab 4: Steganography ──────────────────────────────────────────
        tab4 = QWidget()
        t4 = QVBoxLayout(tab4)

        steg_label = QLabel("🕵️  Steganography Detection")
        steg_label.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        t4.addWidget(steg_label)

        steg_desc = QLabel(
            "Analyzes LSB (Least Significant Bit) patterns to detect hidden data. "
            "Also attempts to extract any hidden text messages."
        )
        steg_desc.setStyleSheet("color: #8b949e;")
        steg_desc.setWordWrap(True)
        t4.addWidget(steg_desc)

        steg_btn = QPushButton("🕵️  Analyze for Steganography")
        steg_btn.setObjectName("primaryBtn")
        steg_btn.clicked.connect(self._analyze_steg)
        t4.addWidget(steg_btn)

        self.steg_result = QTextEdit()
        self.steg_result.setReadOnly(True)
        self.steg_result.setFont(QFont("Consolas", 11))
        t4.addWidget(self.steg_result)
        tabs.addTab(tab4, "🕵️ Steganography")

        # ── Tab 5: ELA ────────────────────────────────────────────────────
        tab5 = QWidget()
        t5 = QVBoxLayout(tab5)

        ela_label = QLabel("🔬  Error Level Analysis (ELA)")
        ela_label.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        t5.addWidget(ela_label)

        ela_desc = QLabel(
            "ELA detects manipulated regions in JPEG images. Areas with different "
            "error levels (bright spots) may indicate tampering or compositing."
        )
        ela_desc.setStyleSheet("color: #8b949e;")
        ela_desc.setWordWrap(True)
        t5.addWidget(ela_desc)

        ela_btn = QPushButton("🔬  Run ELA Analysis")
        ela_btn.setObjectName("primaryBtn")
        ela_btn.clicked.connect(self._run_ela)
        t5.addWidget(ela_btn)

        self.ela_progress = QProgressBar()
        self.ela_progress.setRange(0, 0)
        self.ela_progress.setVisible(False)
        t5.addWidget(self.ela_progress)

        ela_preview_scroll = QScrollArea()
        ela_preview_scroll.setWidgetResizable(True)
        self.ela_label = QLabel("ELA result will appear here")
        self.ela_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.ela_label.setStyleSheet("color: #8b949e; font-size: 14px;")
        ela_preview_scroll.setWidget(self.ela_label)
        t5.addWidget(ela_preview_scroll)
        tabs.addTab(tab5, "🔬 ELA Analysis")

        # ── Tab 6: Log ────────────────────────────────────────────────────
        tab6 = QWidget()
        t6 = QVBoxLayout(tab6)
        self.img_log = LogViewer()
        t6.addWidget(self.img_log)
        tabs.addTab(tab6, "📋 Log")

        main.addWidget(tabs)

    def _make_edit(self):
        from PyQt6.QtWidgets import QLineEdit
        e = QLineEdit()
        e.setPlaceholderText("Image file path...")
        return e

    def _browse_image(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open Image",
            "", "Images (*.jpg *.jpeg *.png *.bmp *.gif *.tiff *.webp);;All Files (*)")
        if path:
            self.file_edit.setText(path)
            self.current_image = path
            self._load_preview(path)
            self.img_log.append(f"Loaded image: {path}")
            self._show_basic_info(path)

    def _load_preview(self, path):
        try:
            pixmap = QPixmap(path)
            if not pixmap.isNull():
                scaled = pixmap.scaled(380, 320, Qt.AspectRatioMode.KeepAspectRatio,
                                       Qt.TransformationMode.SmoothTransformation)
                self.preview_label.setPixmap(scaled)
        except Exception as e:
            self.preview_label.setText(f"Preview error: {e}")

    def _show_basic_info(self, path):
        try:
            size = os.path.getsize(path)
            st = os.stat(path)
            info = (
                f"File: {os.path.basename(path)}\n"
                f"Path: {path}\n"
                f"Size: {size:,} bytes ({size/1024:.1f} KB)\n"
                f"Modified: {datetime.fromtimestamp(st.st_mtime).isoformat()}\n"
                f"Created:  {datetime.fromtimestamp(st.st_ctime).isoformat()}\n"
            )
            try:
                from PIL import Image
                img = Image.open(path)
                info += (
                    f"\nFormat: {img.format}\n"
                    f"Mode:   {img.mode}\n"
                    f"Size:   {img.width} × {img.height} pixels\n"
                )
            except ImportError:
                info += "\nInstall Pillow for more details: pip install Pillow\n"
            except Exception as e:
                info += f"\nPIL error: {e}\n"

            self.basic_info.setPlainText(info)
        except Exception as e:
            self.basic_info.setPlainText(f"Error: {e}")

    def _analyze_exif(self):
        if not self.current_image:
            QMessageBox.information(self, "Info", "Open an image first.")
            return

        self.exif_table.setRowCount(0)
        self.img_log.append("Extracting EXIF metadata...")

        worker = ImageAnalysisWorker(self.current_image)
        worker.finished.connect(self._on_exif_done)
        worker.error.connect(lambda e: self.img_log.append(f"Error: {e}", "ERROR"))
        worker.start()
        self._worker = worker

    def _on_exif_done(self, result):
        exif = result.get("exif", {})
        self.exif_table.setRowCount(len(exif))

        gps_data = []
        for row, (tag, value) in enumerate(exif.items()):
            self.exif_table.setItem(row, 0, QTableWidgetItem(str(tag)))
            val_item = QTableWidgetItem(str(value))
            if "GPS" in tag:
                val_item.setForeground(QColor("#d29922"))
                gps_data.append(f"{tag}: {value}")
            self.exif_table.setItem(row, 1, val_item)

        if gps_data:
            self.gps_text.setPlainText("\n".join(gps_data))
        else:
            self.gps_text.setPlainText("No GPS data found in image EXIF.")

        self.img_log.append(f"EXIF extracted: {len(exif)} tags found.", "SUCCESS")
        self.logger.log("IMAGE_FORENSICS", "EXIF extracted",
                        os.path.basename(self.current_image))

    def _open_map(self):
        text = self.gps_text.toPlainText()
        if not text or "No GPS" in text:
            QMessageBox.information(self, "No GPS", "No GPS coordinates to map.")
            return
        QMessageBox.information(self, "GPS Data",
            f"GPS data found:\n\n{text[:300]}\n\n"
            "Copy the coordinates to use in Google Maps.")

    def _analyze_steg(self):
        if not self.current_image:
            QMessageBox.information(self, "Info", "Open an image first.")
            return
        self.steg_result.setPlainText("Analyzing LSB patterns...")
        worker = LSBStegAnalyzer(self.current_image)
        worker.finished.connect(self._on_steg_done)
        worker.error.connect(lambda e: self.steg_result.setPlainText(f"Error: {e}"))
        worker.start()
        self._steg_worker = worker

    def _on_steg_done(self, result):
        text = f"=== Steganography Analysis Results ===\n\n"
        text += f"LSB Ones Ratio: {result.get('lsb_ones_ratio', 'N/A')}\n"
        text += f"(Ratio near 0.5 = possible steganography)\n\n"

        if result.get("detected"):
            text += f"⚠️  STEGANOGRAPHY POSSIBLY DETECTED\n"
            text += f"Confidence: {result.get('confidence', 0)}%\n"
            if result.get("note"):
                text += f"Note: {result['note']}\n"
            if result.get("message"):
                text += f"\n=== Extracted Hidden Text ===\n{result['message']}\n"
        else:
            text += "✅  No obvious steganography detected\n"

        self.steg_result.setPlainText(text)
        self.img_log.append(
            "Steg detected!" if result.get("detected") else "No steg detected.",
            "WARNING" if result.get("detected") else "SUCCESS"
        )

    def _run_ela(self):
        if not self.current_image:
            QMessageBox.information(self, "Info", "Open a JPEG image first.")
            return
        if not self.current_image.lower().endswith((".jpg", ".jpeg")):
            QMessageBox.warning(self, "ELA", "ELA is most effective on JPEG images.")

        self.ela_progress.setVisible(True)
        worker = ELAWorker(self.current_image)
        worker.finished.connect(self._on_ela_done)
        worker.error.connect(self._on_ela_error)
        worker.start()
        self._ela_worker = worker

    def _on_ela_done(self, result_path):
        self.ela_progress.setVisible(False)
        pixmap = QPixmap(result_path)
        if not pixmap.isNull():
            scaled = pixmap.scaled(700, 500, Qt.AspectRatioMode.KeepAspectRatio,
                                   Qt.TransformationMode.SmoothTransformation)
            self.ela_label.setPixmap(scaled)
        self.img_log.append("ELA analysis complete.", "SUCCESS")

    def _on_ela_error(self, err):
        self.ela_progress.setVisible(False)
        self.ela_label.setText(f"ELA Error: {err}")
        self.img_log.append(f"ELA error: {err}", "ERROR")

    def set_current_case(self, case_data):
        self.current_case = case_data

    # Need to define file_edit before using in _make_edit trick
    def __init_subclass__(cls):
        pass

    # Override to create QLineEdit properly
    def _make_edit(self):
        from PyQt6.QtWidgets import QLineEdit
        self.file_edit = QLineEdit()
        self.file_edit.setPlaceholderText("Image file path...")
        return self.file_edit
