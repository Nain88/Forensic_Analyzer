"""
Network Forensics – PCAP analysis, packet summary, browser artifact extraction
(Chrome, Firefox, Edge: History, Cookies, Downloads, Bookmarks)
"""

import os
import sqlite3
import struct
import json
from datetime import datetime, timedelta

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFileDialog, QTableWidget, QTableWidgetItem, QHeaderView,
    QTabWidget, QGroupBox, QTextEdit, QSplitter, QMessageBox,
    QProgressBar, QLineEdit, QComboBox, QTreeWidget, QTreeWidgetItem,
    QFrame
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QColor

from ui.widgets import SectionHeader, LogViewer


# Chromium epoch starts at Jan 1, 1601
CHROME_EPOCH = datetime(1601, 1, 1)

def chrome_time_to_dt(microseconds):
    try:
        return (CHROME_EPOCH + timedelta(microseconds=int(microseconds))).isoformat()
    except Exception:
        return str(microseconds)


class PCAPWorker(QThread):
    progress = pyqtSignal(str)
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)

    def __init__(self, pcap_path):
        super().__init__()
        self.path = pcap_path

    def run(self):
        result = {"packets": [], "flows": {}, "protocols": {}, "total": 0}
        try:
            try:
                import pyshark
                self.progress.emit("Parsing PCAP with pyshark...")
                cap = pyshark.FileCapture(self.path, keep_packets=False)
                for i, pkt in enumerate(cap):
                    if i > 2000:
                        break
                    try:
                        info = {
                            "num": i + 1,
                            "time": str(pkt.sniff_time),
                            "src": str(pkt.ip.src) if hasattr(pkt, "ip") else "",
                            "dst": str(pkt.ip.dst) if hasattr(pkt, "ip") else "",
                            "proto": pkt.highest_layer,
                            "length": int(pkt.length),
                            "info": str(pkt)[:80],
                        }
                        result["packets"].append(info)
                        result["protocols"][pkt.highest_layer] = result["protocols"].get(pkt.highest_layer, 0) + 1
                    except Exception:
                        pass
                cap.close()
                result["total"] = len(result["packets"])
                self.finished.emit(result)
            except ImportError:
                self.progress.emit("pyshark not installed – parsing PCAP manually...")
                result = self._parse_pcap_manual()
                self.finished.emit(result)
        except Exception as e:
            self.error.emit(str(e))

    def _parse_pcap_manual(self):
        """Basic PCAP parser without dependencies."""
        result = {"packets": [], "flows": {}, "protocols": {}, "total": 0}
        try:
            with open(self.path, "rb") as f:
                # Global header
                magic = f.read(4)
                if magic not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',
                                 b'\x0a\x0d\x0d\x0a'):
                    result["packets"] = [{"num": 1, "info": "Not a valid PCAP file", "proto": "ERROR", "src": "", "dst": "", "length": 0, "time": ""}]
                    return result

                le = magic == b'\xd4\xc3\xb2\xa1'
                end = "<" if le else ">"
                ver_major, ver_minor, tz, sig, snap, link = struct.unpack(f"{end}HHIIII", f.read(20))

                pkt_num = 0
                while True:
                    hdr = f.read(16)
                    if len(hdr) < 16:
                        break
                    ts_sec, ts_usec, cap_len, orig_len = struct.unpack(f"{end}IIII", hdr)
                    data = f.read(cap_len)
                    if len(data) < cap_len:
                        break

                    pkt_num += 1
                    ts = datetime.fromtimestamp(ts_sec).isoformat()

                    # Try to parse Ethernet + IP
                    src, dst, proto_name = "", "", "Unknown"
                    if link == 1 and len(data) >= 34:  # Ethernet
                        eth_type = struct.unpack(">H", data[12:14])[0]
                        if eth_type == 0x0800 and len(data) >= 34:  # IPv4
                            ihl = (data[14] & 0x0F) * 4
                            proto_num = data[23]
                            src = ".".join(str(b) for b in data[26:30])
                            dst = ".".join(str(b) for b in data[30:34])
                            proto_name = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto_num, f"IP/{proto_num}")
                            # Port info
                            if proto_num in (6, 17) and len(data) >= 14 + ihl + 4:
                                sport, dport = struct.unpack(">HH", data[14+ihl:14+ihl+4])
                                if dport in (80, 8080):
                                    proto_name = "HTTP"
                                elif dport == 443:
                                    proto_name = "HTTPS"
                                elif dport == 53:
                                    proto_name = "DNS"
                                elif dport == 21:
                                    proto_name = "FTP"
                                elif dport == 22:
                                    proto_name = "SSH"

                    result["protocols"][proto_name] = result["protocols"].get(proto_name, 0) + 1
                    result["packets"].append({
                        "num": pkt_num,
                        "time": ts,
                        "src": src,
                        "dst": dst,
                        "proto": proto_name,
                        "length": orig_len,
                        "info": f"{src}→{dst} [{proto_name}] {orig_len}B",
                    })
                    if pkt_num >= 5000:
                        break

            result["total"] = pkt_num
        except Exception as e:
            result["error"] = str(e)
        return result


class BrowserForensicsWorker(QThread):
    progress = pyqtSignal(str)
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)

    def __init__(self, browser, data_path):
        super().__init__()
        self.browser = browser
        self.data_path = data_path

    def run(self):
        result = {"history": [], "cookies": [], "downloads": [], "bookmarks": []}
        try:
            self.progress.emit(f"Analyzing {self.browser} artifacts from: {self.data_path}")
            if self.browser in ("Chrome", "Edge", "Brave"):
                result = self._analyze_chromium()
            elif self.browser == "Firefox":
                result = self._analyze_firefox()
            self.finished.emit(result)
        except Exception as e:
            self.error.emit(str(e))

    def _analyze_chromium(self):
        result = {"history": [], "cookies": [], "downloads": [], "bookmarks": []}
        # History
        history_path = os.path.join(self.data_path, "History")
        if os.path.isfile(history_path):
            import shutil, tempfile
            tmp = tempfile.mktemp(suffix=".db")
            shutil.copy2(history_path, tmp)
            try:
                conn = sqlite3.connect(tmp)
                rows = conn.execute(
                    "SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 500"
                ).fetchall()
                for url, title, count, ts in rows:
                    result["history"].append({
                        "url": url, "title": title or "",
                        "visit_count": count,
                        "last_visit": chrome_time_to_dt(ts)
                    })
                # Downloads
                dl_rows = conn.execute(
                    "SELECT current_path, tab_url, total_bytes, state FROM downloads LIMIT 200"
                ).fetchall()
                for path, url, size, state in dl_rows:
                    result["downloads"].append({
                        "path": path, "url": url,
                        "size": size, "state": state
                    })
                conn.close()
            finally:
                try: os.unlink(tmp)
                except: pass

        # Bookmarks
        bm_path = os.path.join(self.data_path, "Bookmarks")
        if os.path.isfile(bm_path):
            try:
                with open(bm_path, "r", encoding="utf-8") as f:
                    bm_data = json.load(f)
                def extract_bm(node, folder=""):
                    if node.get("type") == "url":
                        result["bookmarks"].append({
                            "name": node.get("name", ""), "url": node.get("url", ""), "folder": folder
                        })
                    for child in node.get("children", []):
                        extract_bm(child, node.get("name", folder))
                for root_name, root_node in bm_data.get("roots", {}).items():
                    extract_bm(root_node, root_name)
            except Exception:
                pass

        # Cookies
        cookie_path = os.path.join(self.data_path, "Cookies")
        if os.path.isfile(cookie_path):
            import shutil, tempfile
            tmp = tempfile.mktemp(suffix=".db")
            shutil.copy2(cookie_path, tmp)
            try:
                conn = sqlite3.connect(tmp)
                rows = conn.execute(
                    "SELECT host_key, name, value, creation_utc, expires_utc, is_secure, is_httponly FROM cookies LIMIT 500"
                ).fetchall()
                for host, name, val, created, expires, secure, httponly in rows:
                    result["cookies"].append({
                        "host": host, "name": name, "value": val[:50],
                        "created": chrome_time_to_dt(created),
                        "expires": chrome_time_to_dt(expires),
                        "secure": bool(secure), "httponly": bool(httponly)
                    })
                conn.close()
            except Exception:
                pass
            finally:
                try: os.unlink(tmp)
                except: pass

        return result

    def _analyze_firefox(self):
        result = {"history": [], "cookies": [], "downloads": [], "bookmarks": []}
        places_path = os.path.join(self.data_path, "places.sqlite")
        if os.path.isfile(places_path):
            import shutil, tempfile
            tmp = tempfile.mktemp(suffix=".db")
            shutil.copy2(places_path, tmp)
            try:
                conn = sqlite3.connect(tmp)
                rows = conn.execute(
                    "SELECT p.url, p.title, p.visit_count, h.visit_date "
                    "FROM moz_places p JOIN moz_historyvisits h ON p.id=h.place_id "
                    "ORDER BY h.visit_date DESC LIMIT 500"
                ).fetchall()
                for url, title, count, ts in rows:
                    dt = datetime.fromtimestamp(ts / 1_000_000).isoformat() if ts else ""
                    result["history"].append({"url": url, "title": title or "", "visit_count": count, "last_visit": dt})

                bm_rows = conn.execute(
                    "SELECT p.url, b.title FROM moz_bookmarks b "
                    "JOIN moz_places p ON b.fk=p.id WHERE b.type=1 LIMIT 200"
                ).fetchall()
                for url, title in bm_rows:
                    result["bookmarks"].append({"url": url, "name": title or "", "folder": ""})
                conn.close()
            finally:
                try: os.unlink(tmp)
                except: pass
        return result


class NetworkForensicsWidget(QWidget):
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

        main.addWidget(SectionHeader("🌐", "Network Forensics",
            "PCAP analysis, browser artifact extraction, URL/IP reputation"))

        tabs = QTabWidget()

        # ── Tab 1: PCAP Analysis ──────────────────────────────────────────
        tab1 = QWidget()
        t1 = QVBoxLayout(tab1)

        pcap_row = QHBoxLayout()
        self.pcap_edit = QLineEdit()
        self.pcap_edit.setPlaceholderText("PCAP file path (.pcap, .pcapng)...")
        pcap_browse = QPushButton("Browse...")
        pcap_browse.clicked.connect(self._browse_pcap)
        pcap_btn = QPushButton("🔍  Analyze PCAP")
        pcap_btn.setObjectName("primaryBtn")
        pcap_btn.clicked.connect(self._analyze_pcap)
        pcap_row.addWidget(self.pcap_edit)
        pcap_row.addWidget(pcap_browse)
        pcap_row.addWidget(pcap_btn)
        t1.addLayout(pcap_row)

        self.pcap_progress = QProgressBar()
        self.pcap_progress.setRange(0, 0)
        self.pcap_progress.setVisible(False)
        t1.addWidget(self.pcap_progress)

        # Stats row
        self.pcap_stats = QLabel("")
        self.pcap_stats.setStyleSheet("color: #8b949e;")
        t1.addWidget(self.pcap_stats)

        # Splitter: packet list + protocol summary
        splitter = QSplitter(Qt.Orientation.Horizontal)

        pkt_w = QWidget()
        pkt_layout = QVBoxLayout(pkt_w)
        pkt_layout.addWidget(QLabel("📦  Packets"))
        self.packet_table = QTableWidget()
        self.packet_table.setColumnCount(6)
        self.packet_table.setHorizontalHeaderLabels(
            ["#", "Timestamp", "Source", "Destination", "Protocol", "Length"])
        self.packet_table.horizontalHeader().setSectionResizeMode(
            5, QHeaderView.ResizeMode.Stretch)
        self.packet_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        pkt_layout.addWidget(self.packet_table)
        splitter.addWidget(pkt_w)

        proto_w = QWidget()
        proto_layout = QVBoxLayout(proto_w)
        proto_layout.addWidget(QLabel("📊  Protocol Summary"))
        self.proto_table = QTableWidget()
        self.proto_table.setColumnCount(2)
        self.proto_table.setHorizontalHeaderLabels(["Protocol", "Count"])
        self.proto_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch)
        self.proto_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        proto_layout.addWidget(self.proto_table)
        splitter.addWidget(proto_w)
        splitter.setSizes([700, 280])

        t1.addWidget(splitter)
        tabs.addTab(tab1, "📡 PCAP Analysis")

        # ── Tab 2: Browser Artifacts ──────────────────────────────────────
        tab2 = QWidget()
        t2 = QVBoxLayout(tab2)

        browser_row = QHBoxLayout()
        browser_row.addWidget(QLabel("Browser:"))
        self.browser_combo = QComboBox()
        self.browser_combo.addItems(["Chrome", "Firefox", "Edge", "Brave"])
        browser_row.addWidget(self.browser_combo)

        browser_row.addWidget(QLabel("Profile Path:"))
        self.browser_path = QLineEdit()
        self.browser_path.setPlaceholderText("e.g. C:\\Users\\User\\AppData\\Local\\Google\\Chrome\\User Data\\Default")
        browser_br = QPushButton("Browse...")
        browser_br.clicked.connect(self._browse_browser_path)
        analyze_btn = QPushButton("🔍  Extract Artifacts")
        analyze_btn.setObjectName("primaryBtn")
        analyze_btn.clicked.connect(self._analyze_browser)
        browser_row.addWidget(self.browser_path)
        browser_row.addWidget(browser_br)
        browser_row.addWidget(analyze_btn)
        t2.addLayout(browser_row)

        # Auto-detect button
        auto_btn = QPushButton("🤖  Auto-Detect Browser Profiles")
        auto_btn.clicked.connect(self._auto_detect_browsers)
        t2.addWidget(auto_btn)

        browser_tabs = QTabWidget()

        # History
        hist_w = QWidget()
        hl = QVBoxLayout(hist_w)
        self.history_table = QTableWidget()
        self.history_table.setColumnCount(4)
        self.history_table.setHorizontalHeaderLabels(["URL", "Title", "Visits", "Last Visit"])
        self.history_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        hl.addWidget(self.history_table)
        browser_tabs.addTab(hist_w, "🌐 History")

        # Cookies
        cook_w = QWidget()
        cl = QVBoxLayout(cook_w)
        self.cookies_table = QTableWidget()
        self.cookies_table.setColumnCount(5)
        self.cookies_table.setHorizontalHeaderLabels(["Host", "Name", "Value", "Created", "Expires"])
        self.cookies_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.cookies_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        cl.addWidget(self.cookies_table)
        browser_tabs.addTab(cook_w, "🍪 Cookies")

        # Downloads
        dl_w = QWidget()
        dll = QVBoxLayout(dl_w)
        self.downloads_table = QTableWidget()
        self.downloads_table.setColumnCount(3)
        self.downloads_table.setHorizontalHeaderLabels(["File Path", "Source URL", "Size"])
        self.downloads_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.downloads_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        dll.addWidget(self.downloads_table)
        browser_tabs.addTab(dl_w, "⬇️ Downloads")

        # Bookmarks
        bm_w = QWidget()
        bml = QVBoxLayout(bm_w)
        self.bookmarks_table = QTableWidget()
        self.bookmarks_table.setColumnCount(3)
        self.bookmarks_table.setHorizontalHeaderLabels(["Name", "URL", "Folder"])
        self.bookmarks_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.bookmarks_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        bml.addWidget(self.bookmarks_table)
        browser_tabs.addTab(bm_w, "🔖 Bookmarks")

        t2.addWidget(browser_tabs)
        tabs.addTab(tab2, "🌐 Browser Artifacts")

        # ── Tab 3: IP/URL Reputation ──────────────────────────────────────
        tab3 = QWidget()
        t3 = QVBoxLayout(tab3)
        rep_label = QLabel("🔎  IP / URL Reputation Check")
        rep_label.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))
        t3.addWidget(rep_label)

        rep_row = QHBoxLayout()
        self.rep_input = QLineEdit()
        self.rep_input.setPlaceholderText("Enter IP address or URL...")
        rep_btn = QPushButton("🔍  Check Reputation")
        rep_btn.setObjectName("primaryBtn")
        rep_btn.clicked.connect(self._check_reputation)
        rep_row.addWidget(self.rep_input)
        rep_row.addWidget(rep_btn)
        t3.addLayout(rep_row)

        self.rep_result = QTextEdit()
        self.rep_result.setReadOnly(True)
        self.rep_result.setFont(QFont("Consolas", 10))
        self.rep_result.setPlaceholderText("Reputation results will appear here...")
        t3.addWidget(self.rep_result)
        tabs.addTab(tab3, "🔎 IP/URL Reputation")

        # ── Tab 4: Log ────────────────────────────────────────────────────
        tab4 = QWidget()
        t4 = QVBoxLayout(tab4)
        self.net_log = LogViewer()
        t4.addWidget(self.net_log)
        tabs.addTab(tab4, "📋 Log")

        main.addWidget(tabs)

    def _browse_pcap(self):
        p, _ = QFileDialog.getOpenFileName(self, "Open PCAP",
            "", "PCAP Files (*.pcap *.pcapng *.cap);;All Files (*)")
        if p:
            self.pcap_edit.setText(p)

    def _analyze_pcap(self):
        path = self.pcap_edit.text().strip()
        if not path or not os.path.isfile(path):
            QMessageBox.warning(self, "Error", "Select a valid PCAP file.")
            return

        self.pcap_progress.setVisible(True)
        self.packet_table.setRowCount(0)
        self.net_log.append(f"Analyzing PCAP: {path}")

        worker = PCAPWorker(path)
        worker.progress.connect(lambda m: self.net_log.append(m))
        worker.finished.connect(self._on_pcap_done)
        worker.error.connect(lambda e: self.net_log.append(f"Error: {e}", "ERROR"))
        worker.start()
        self._pcap_worker = worker

    def _on_pcap_done(self, result):
        self.pcap_progress.setVisible(False)
        packets = result.get("packets", [])
        protocols = result.get("protocols", {})

        self.pcap_stats.setText(
            f"Total: {result.get('total', len(packets))} packets  |  "
            f"{len(protocols)} protocol types"
        )

        proto_colors = {
            "HTTP": "#58a6ff", "HTTPS": "#3fb950", "DNS": "#d29922",
            "TCP": "#8b949e", "UDP": "#8b949e", "ICMP": "#a5a5a5"
        }

        self.packet_table.setRowCount(len(packets))
        for i, pkt in enumerate(packets):
            self.packet_table.setItem(i, 0, QTableWidgetItem(str(pkt.get("num", i+1))))
            self.packet_table.setItem(i, 1, QTableWidgetItem(str(pkt.get("time", ""))[:23]))
            self.packet_table.setItem(i, 2, QTableWidgetItem(pkt.get("src", "")))
            self.packet_table.setItem(i, 3, QTableWidgetItem(pkt.get("dst", "")))
            proto = pkt.get("proto", "")
            proto_item = QTableWidgetItem(proto)
            color = proto_colors.get(proto, "#e6edf3")
            proto_item.setForeground(QColor(color))
            self.packet_table.setItem(i, 4, proto_item)
            self.packet_table.setItem(i, 5, QTableWidgetItem(str(pkt.get("length", ""))))

        # Protocol summary
        sorted_protos = sorted(protocols.items(), key=lambda x: x[1], reverse=True)
        self.proto_table.setRowCount(len(sorted_protos))
        for i, (proto, count) in enumerate(sorted_protos):
            self.proto_table.setItem(i, 0, QTableWidgetItem(proto))
            cnt_item = QTableWidgetItem(str(count))
            cnt_item.setForeground(QColor(proto_colors.get(proto, "#e6edf3")))
            self.proto_table.setItem(i, 1, cnt_item)

        self.net_log.append(f"PCAP analysis complete: {len(packets)} packets", "SUCCESS")
        self.logger.log("NETWORK_FORENSICS", "PCAP analyzed", f"{len(packets)} packets")

    def _browse_browser_path(self):
        p = QFileDialog.getExistingDirectory(self, "Select Browser Profile Directory")
        if p:
            self.browser_path.setText(p)

    def _auto_detect_browsers(self):
        """Auto-detect common browser profile paths."""
        detected = []
        home = os.path.expanduser("~")
        paths = {
            "Chrome": [
                os.path.join(home, "AppData", "Local", "Google", "Chrome", "User Data", "Default"),
                os.path.join(home, ".config", "google-chrome", "Default"),
                os.path.join(home, "Library", "Application Support", "Google", "Chrome", "Default"),
            ],
            "Firefox": [
                os.path.join(home, "AppData", "Roaming", "Mozilla", "Firefox", "Profiles"),
                os.path.join(home, ".mozilla", "firefox"),
            ],
            "Edge": [
                os.path.join(home, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default"),
            ],
        }
        for browser, path_list in paths.items():
            for p in path_list:
                if os.path.exists(p):
                    detected.append(f"{browser}: {p}")

        if detected:
            msg = "Detected browser profiles:\n\n" + "\n".join(detected)
            QMessageBox.information(self, "Browser Profiles Found", msg)
            # Set first detected path
            first = detected[0].split(": ", 1)[1]
            self.browser_path.setText(first)
            browser = detected[0].split(":")[0]
            self.browser_combo.setCurrentText(browser)
        else:
            QMessageBox.information(self, "Not Found",
                "No browser profiles found at default locations.\n"
                "Manually specify the profile directory.")

    def _analyze_browser(self):
        path = self.browser_path.text().strip()
        browser = self.browser_combo.currentText()
        if not path:
            QMessageBox.warning(self, "Error", "Specify a browser profile directory.")
            return

        self.net_log.append(f"Extracting {browser} artifacts from: {path}")

        worker = BrowserForensicsWorker(browser, path)
        worker.progress.connect(lambda m: self.net_log.append(m))
        worker.finished.connect(self._on_browser_done)
        worker.error.connect(lambda e: self.net_log.append(f"Error: {e}", "ERROR"))
        worker.start()
        self._browser_worker = worker

    def _on_browser_done(self, result):
        # History
        history = result.get("history", [])
        self.history_table.setRowCount(len(history))
        for i, h in enumerate(history):
            self.history_table.setItem(i, 0, QTableWidgetItem(h.get("url", "")))
            self.history_table.setItem(i, 1, QTableWidgetItem(h.get("title", "")))
            self.history_table.setItem(i, 2, QTableWidgetItem(str(h.get("visit_count", ""))))
            self.history_table.setItem(i, 3, QTableWidgetItem(str(h.get("last_visit", ""))[:19]))

        # Cookies
        cookies = result.get("cookies", [])
        self.cookies_table.setRowCount(len(cookies))
        for i, c in enumerate(cookies):
            self.cookies_table.setItem(i, 0, QTableWidgetItem(c.get("host", "")))
            self.cookies_table.setItem(i, 1, QTableWidgetItem(c.get("name", "")))
            self.cookies_table.setItem(i, 2, QTableWidgetItem(c.get("value", "")))
            self.cookies_table.setItem(i, 3, QTableWidgetItem(str(c.get("created", ""))[:19]))
            self.cookies_table.setItem(i, 4, QTableWidgetItem(str(c.get("expires", ""))[:19]))

        # Downloads
        downloads = result.get("downloads", [])
        self.downloads_table.setRowCount(len(downloads))
        for i, d in enumerate(downloads):
            self.downloads_table.setItem(i, 0, QTableWidgetItem(d.get("path", "")))
            self.downloads_table.setItem(i, 1, QTableWidgetItem(d.get("url", "")))
            self.downloads_table.setItem(i, 2, QTableWidgetItem(str(d.get("size", ""))))

        # Bookmarks
        bookmarks = result.get("bookmarks", [])
        self.bookmarks_table.setRowCount(len(bookmarks))
        for i, b in enumerate(bookmarks):
            self.bookmarks_table.setItem(i, 0, QTableWidgetItem(b.get("name", "")))
            self.bookmarks_table.setItem(i, 1, QTableWidgetItem(b.get("url", "")))
            self.bookmarks_table.setItem(i, 2, QTableWidgetItem(b.get("folder", "")))

        self.net_log.append(
            f"Browser artifacts extracted:\n"
            f"  History: {len(history)}\n  Cookies: {len(cookies)}\n"
            f"  Downloads: {len(downloads)}\n  Bookmarks: {len(bookmarks)}",
            "SUCCESS"
        )

    def _check_reputation(self):
        target = self.rep_input.text().strip()
        if not target:
            return

        self.rep_result.clear()
        self.rep_result.append(f"Checking reputation of: {target}\n")

        # Basic heuristic checks
        report = []
        import re

        # IP checks
        ip_pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
        if re.match(ip_pattern, target):
            parts = [int(p) for p in target.split(".")]
            if parts[0] == 10 or (parts[0] == 172 and 16 <= parts[1] <= 31) or \
               (parts[0] == 192 and parts[1] == 168):
                report.append("ℹ️  Private/LAN IP address")
            elif parts[0] in (127,):
                report.append("ℹ️  Loopback address")
            else:
                report.append("🌐  Public IP address")

            # Known bad IPs (demo)
            known_bad = ["185.220.101.47", "192.42.116.16", "45.142.212.100"]
            if target in known_bad:
                report.append("⚠️  WARNING: IP found in known Tor/malicious list!")
            else:
                report.append("✅  Not found in local threat intelligence")

        # URL checks
        if target.startswith("http"):
            suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz"]
            if any(target.endswith(t) for t in suspicious_tlds):
                report.append("⚠️  Suspicious TLD detected")
            if "login" in target and "paypal" not in target:
                report.append("⚠️  Possible phishing URL pattern")

        report.append(f"\nFor real-time lookup, use:")
        report.append(f"  • VirusTotal: https://www.virustotal.com/gui/search/{target}")
        report.append(f"  • AbuseIPDB: https://www.abuseipdb.com/check/{target}")
        report.append(f"  • Shodan: https://www.shodan.io/host/{target}")

        self.rep_result.append("\n".join(report))

    def set_current_case(self, case_data):
        self.current_case = case_data
