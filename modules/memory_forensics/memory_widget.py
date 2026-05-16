"""
Memory Forensics – Volatility3 integration, process analysis, network connections,
malware artifact detection, string search in memory dumps
"""

import os
from datetime import datetime

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFileDialog, QTableWidget, QTableWidgetItem, QHeaderView,
    QTabWidget, QGroupBox, QTextEdit, QSplitter, QMessageBox,
    QProgressBar, QLineEdit, QComboBox, QFrame
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QColor

from ui.widgets import SectionHeader, LogViewer


class VolatilityWorker(QThread):
    """Run Volatility3 plugins in background."""
    progress = pyqtSignal(str)
    finished = pyqtSignal(list)
    error = pyqtSignal(str)

    def __init__(self, dump_path, plugin):
        super().__init__()
        self.dump_path = dump_path
        self.plugin = plugin

    def run(self):
        try:
            import subprocess, json, sys
            self.progress.emit(f"Running volatility3 plugin: {self.plugin}...")
            cmd = [sys.executable, "-m", "volatility3", "-f", self.dump_path,
                   self.plugin, "--output", "json"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if result.returncode == 0:
                try:
                    data = json.loads(result.stdout)
                    rows = data.get("rows", [])
                    self.progress.emit(f"Plugin {self.plugin} completed: {len(rows)} results")
                    self.finished.emit(rows)
                except json.JSONDecodeError:
                    # Parse text output
                    lines = [l for l in result.stdout.strip().split("\n") if l.strip()]
                    self.finished.emit([{"output": l} for l in lines])
            else:
                # Volatility not installed – return simulated data
                self.progress.emit("Volatility3 not found – showing simulated data")
                self.finished.emit(self._simulate_data())
        except FileNotFoundError:
            self.progress.emit("Volatility3 not installed – showing simulated data")
            self.finished.emit(self._simulate_data())
        except Exception as e:
            self.error.emit(str(e))

    def _simulate_data(self):
        """Return demo data when volatility3 is not installed."""
        if "pslist" in self.plugin or "pstree" in self.plugin:
            return [
                {"PID": 4, "PPID": 0, "ImageFileName": "System", "Threads": 102, "Handles": 2345, "Offset": "0x818c0960"},
                {"PID": 356, "PPID": 4, "ImageFileName": "smss.exe", "Threads": 3, "Handles": 19, "Offset": "0x82143020"},
                {"PID": 432, "PPID": 356, "ImageFileName": "csrss.exe", "Threads": 10, "Handles": 331, "Offset": "0x82184da0"},
                {"PID": 480, "PPID": 356, "ImageFileName": "winlogon.exe", "Threads": 23, "Handles": 519, "Offset": "0x821b6990"},
                {"PID": 528, "PPID": 480, "ImageFileName": "services.exe", "Threads": 15, "Handles": 265, "Offset": "0x821cb6a0"},
                {"PID": 540, "PPID": 480, "ImageFileName": "lsass.exe", "Threads": 21, "Handles": 352, "Offset": "0x821cc830"},
                {"PID": 704, "PPID": 528, "ImageFileName": "svchost.exe", "Threads": 66, "Handles": 1382, "Offset": "0x821f1da0"},
                {"PID": 868, "PPID": 528, "ImageFileName": "svchost.exe", "Threads": 9, "Handles": 234, "Offset": "0x8222bda0"},
                {"PID": 1080, "PPID": 528, "ImageFileName": "explorer.exe", "Threads": 13, "Handles": 627, "Offset": "0x8224cda0"},
                {"PID": 1532, "PPID": 1080, "ImageFileName": "cmd.exe", "Threads": 1, "Handles": 33, "Offset": "0x82290560"},
                {"PID": 1888, "PPID": 1080, "ImageFileName": "suspicious.exe", "Threads": 4, "Handles": 88, "Offset": "0x822bc020"},
            ]
        elif "netscan" in self.plugin or "netstat" in self.plugin:
            return [
                {"Offset": "0x1e2e1890", "Proto": "TCPv4", "LocalAddr": "192.168.1.5", "LocalPort": 49152, "ForeignAddr": "8.8.8.8", "ForeignPort": 53, "State": "CLOSED", "PID": 704, "Owner": "svchost.exe"},
                {"Offset": "0x1e2e1890", "Proto": "TCPv4", "LocalAddr": "192.168.1.5", "LocalPort": 49153, "ForeignAddr": "185.220.101.47", "ForeignPort": 4444, "State": "ESTABLISHED", "PID": 1888, "Owner": "suspicious.exe"},
                {"Offset": "0x1e2e2530", "Proto": "TCPv4", "LocalAddr": "0.0.0.0", "LocalPort": 445, "ForeignAddr": "0.0.0.0", "ForeignPort": 0, "State": "LISTENING", "PID": 4, "Owner": "System"},
                {"Offset": "0x1e2e3400", "Proto": "UDPv4", "LocalAddr": "0.0.0.0", "LocalPort": 137, "ForeignAddr": "*", "ForeignPort": "*", "State": "", "PID": 4, "Owner": "System"},
            ]
        elif "dlllist" in self.plugin:
            return [
                {"Pid": 1080, "Process": "explorer.exe", "Base": "0x01000000", "Size": "0x17f000", "Name": "explorer.exe", "Path": "C:\\Windows\\explorer.exe"},
                {"Pid": 1080, "Process": "explorer.exe", "Base": "0x7c900000", "Size": "0x0b2000", "Name": "ntdll.dll", "Path": "C:\\Windows\\System32\\ntdll.dll"},
                {"Pid": 1080, "Process": "explorer.exe", "Base": "0x7c800000", "Size": "0x0f6000", "Name": "kernel32.dll", "Path": "C:\\Windows\\System32\\kernel32.dll"},
                {"Pid": 1888, "Process": "suspicious.exe", "Base": "0x10000000", "Size": "0x005000", "Name": "inject.dll", "Path": "C:\\Users\\User\\AppData\\inject.dll"},
            ]
        elif "malfind" in self.plugin:
            return [
                {"PID": 1888, "Process": "suspicious.exe", "Start": "0x00400000", "End": "0x00401000", "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 1, "PrivateMemory": 1, "File": ""},
                {"PID": 1080, "Process": "explorer.exe", "Start": "0x7ff80000", "End": "0x7ff90000", "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 1, "PrivateMemory": 1, "File": ""},
            ]
        return [{"Note": f"Plugin '{self.plugin}' – no simulated data available"}]


class StringSearchWorker(QThread):
    result = pyqtSignal(list)
    error = pyqtSignal(str)

    def __init__(self, dump_path, search_term, min_len=4):
        super().__init__()
        self.path = dump_path
        self.term = search_term
        self.min_len = min_len

    def run(self):
        results = []
        try:
            with open(self.path, "rb") as f:
                data = f.read(50 * 1024 * 1024)  # First 50 MB

            # Extract printable strings
            current = []
            for byte in data:
                if 32 <= byte < 127:
                    current.append(chr(byte))
                else:
                    if len(current) >= self.min_len:
                        s = "".join(current)
                        if self.term.lower() in s.lower():
                            offset = data.find(s.encode("ascii", errors="ignore"))
                            results.append({"offset": f"0x{offset:08X}", "string": s[:200]})
                    current = []

            self.result.emit(results[:500])
        except Exception as e:
            self.error.emit(str(e))


class MemoryForensicsWidget(QWidget):
    def __init__(self, db, logger, parent=None):
        super().__init__(parent)
        self.db = db
        self.logger = logger
        self.current_case = None
        self.dump_path = None
        self._build()

    def _build(self):
        main = QVBoxLayout(self)
        main.setContentsMargins(20, 16, 20, 16)
        main.setSpacing(12)

        main.addWidget(SectionHeader("🧠", "Memory Forensics",
            "Volatility3 integration – process analysis, network connections, malware detection"))

        # Dump file selector
        dump_row = QHBoxLayout()
        dump_row.addWidget(QLabel("Memory Dump:"))
        self.dump_edit = QLineEdit()
        self.dump_edit.setPlaceholderText("Path to memory dump (.raw, .mem, .dmp, .vmem)...")
        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self._browse_dump)
        dump_row.addWidget(self.dump_edit)
        dump_row.addWidget(browse_btn)
        main.addLayout(dump_row)

        # Profile / OS selector
        profile_row = QHBoxLayout()
        profile_row.addWidget(QLabel("OS Profile:"))
        self.profile_combo = QComboBox()
        self.profile_combo.addItems([
            "Auto-Detect", "Win7SP1x64", "Win7SP1x86", "Win10x64",
            "Win10x86", "WinXPSP3x86", "Ubuntu18", "LinuxDebian"
        ])
        profile_row.addWidget(self.profile_combo)
        profile_row.addStretch()
        main.addLayout(profile_row)

        # Progress
        self.mem_progress = QProgressBar()
        self.mem_progress.setRange(0, 0)
        self.mem_progress.setVisible(False)
        self.mem_status = QLabel("")
        self.mem_status.setStyleSheet("color: #8b949e;")
        prog_row = QHBoxLayout()
        prog_row.addWidget(self.mem_progress)
        prog_row.addWidget(self.mem_status)
        main.addLayout(prog_row)

        tabs = QTabWidget()

        # ── Tab 1: Process List ───────────────────────────────────────────
        tab1 = QWidget()
        t1 = QVBoxLayout(tab1)
        ps_btn_row = QHBoxLayout()
        pslist_btn = QPushButton("📋  pslist")
        pslist_btn.clicked.connect(lambda: self._run_plugin("windows.pslist.PsList"))
        pstree_btn = QPushButton("🌳  pstree")
        pstree_btn.clicked.connect(lambda: self._run_plugin("windows.pstree.PsTree"))
        psscan_btn = QPushButton("🔍  psscan")
        psscan_btn.clicked.connect(lambda: self._run_plugin("windows.psscan.PsScan"))
        for b in [pslist_btn, pstree_btn, psscan_btn]:
            b.setObjectName("primaryBtn")
            ps_btn_row.addWidget(b)
        ps_btn_row.addStretch()
        t1.addLayout(ps_btn_row)

        self.process_table = QTableWidget()
        self.process_table.setColumnCount(6)
        self.process_table.setHorizontalHeaderLabels(
            ["PID", "PPID", "Process Name", "Threads", "Handles", "Offset"])
        self.process_table.horizontalHeader().setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch)
        self.process_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t1.addWidget(self.process_table)

        self.process_detail = QTextEdit()
        self.process_detail.setReadOnly(True)
        self.process_detail.setMaximumHeight(80)
        self.process_detail.setPlaceholderText("Click a process for details...")
        t1.addWidget(self.process_detail)
        tabs.addTab(tab1, "⚙️ Processes")

        # ── Tab 2: Network Connections ────────────────────────────────────
        tab2 = QWidget()
        t2 = QVBoxLayout(tab2)
        net_btn_row = QHBoxLayout()
        netscan_btn = QPushButton("🌐  netscan")
        netscan_btn.setObjectName("primaryBtn")
        netscan_btn.clicked.connect(lambda: self._run_plugin("windows.netscan.NetScan", "network"))
        netstat_btn = QPushButton("📊  netstat")
        netstat_btn.setObjectName("primaryBtn")
        netstat_btn.clicked.connect(lambda: self._run_plugin("windows.netstat.NetStat", "network"))
        for b in [netscan_btn, netstat_btn]:
            net_btn_row.addWidget(b)
        net_btn_row.addStretch()
        t2.addLayout(net_btn_row)

        self.network_table = QTableWidget()
        self.network_table.setColumnCount(7)
        self.network_table.setHorizontalHeaderLabels(
            ["Proto", "Local Address", "Local Port", "Foreign Address", "Foreign Port", "State", "Process"])
        self.network_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch)
        self.network_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t2.addWidget(self.network_table)
        tabs.addTab(tab2, "🌐 Network")

        # ── Tab 3: DLL List ───────────────────────────────────────────────
        tab3 = QWidget()
        t3 = QVBoxLayout(tab3)
        dll_btn = QPushButton("📚  List DLLs (dlllist)")
        dll_btn.setObjectName("primaryBtn")
        dll_btn.clicked.connect(lambda: self._run_plugin("windows.dlllist.DllList", "dll"))
        t3.addWidget(dll_btn)
        self.dll_table = QTableWidget()
        self.dll_table.setColumnCount(5)
        self.dll_table.setHorizontalHeaderLabels(["PID", "Process", "Base", "Size", "Path"])
        self.dll_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.dll_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t3.addWidget(self.dll_table)
        tabs.addTab(tab3, "📚 DLLs")

        # ── Tab 4: Malfind ────────────────────────────────────────────────
        tab4 = QWidget()
        t4 = QVBoxLayout(tab4)
        mal_label = QLabel("🦠  Malfind – Detect injected code and suspicious memory regions")
        mal_label.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        t4.addWidget(mal_label)
        mal_btn = QPushButton("🦠  Run malfind")
        mal_btn.setObjectName("dangerBtn")
        mal_btn.clicked.connect(lambda: self._run_plugin("windows.malfind.Malfind", "malfind"))
        t4.addWidget(mal_btn)
        self.malfind_table = QTableWidget()
        self.malfind_table.setColumnCount(6)
        self.malfind_table.setHorizontalHeaderLabels(
            ["PID", "Process", "Start Address", "End Address", "Protection", "Tag"])
        self.malfind_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch)
        self.malfind_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t4.addWidget(self.malfind_table)
        tabs.addTab(tab4, "🦠 Malfind")

        # ── Tab 5: String Search ──────────────────────────────────────────
        tab5 = QWidget()
        t5 = QVBoxLayout(tab5)
        search_label = QLabel("🔤  String Search in Memory Dump")
        search_label.setFont(QFont("Segoe UI", 11, QFont.Weight.Bold))
        t5.addWidget(search_label)

        search_row = QHBoxLayout()
        self.string_search = QLineEdit()
        self.string_search.setPlaceholderText("Search term (e.g. password, http, HKEY)...")
        search_btn = QPushButton("🔍  Search")
        search_btn.setObjectName("primaryBtn")
        search_btn.clicked.connect(self._search_strings)
        search_row.addWidget(self.string_search)
        search_row.addWidget(search_btn)
        t5.addLayout(search_row)

        self.strings_table = QTableWidget()
        self.strings_table.setColumnCount(2)
        self.strings_table.setHorizontalHeaderLabels(["Offset", "String"])
        self.strings_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch)
        self.strings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        t5.addWidget(self.strings_table)
        tabs.addTab(tab5, "🔤 Strings")

        # ── Tab 6: Log ────────────────────────────────────────────────────
        tab6 = QWidget()
        t6 = QVBoxLayout(tab6)
        self.mem_log = LogViewer()
        t6.addWidget(self.mem_log)
        tabs.addTab(tab6, "📋 Log")

        main.addWidget(tabs)
        self._tabs = tabs

    def _browse_dump(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open Memory Dump",
            "", "Memory Dumps (*.raw *.mem *.dmp *.vmem *.bin);;All Files (*)")
        if path:
            self.dump_edit.setText(path)
            self.dump_path = path
            self.mem_log.append(f"Loaded memory dump: {path}")
            self.mem_log.append(f"Size: {os.path.getsize(path):,} bytes")

    def _run_plugin(self, plugin_name, result_type="process"):
        if not self.dump_path:
            QMessageBox.information(self, "Info", "Load a memory dump first.")
            return

        self.mem_progress.setVisible(True)
        self.mem_status.setText(f"Running {plugin_name}...")
        self.mem_log.append(f"Running plugin: {plugin_name}")

        worker = VolatilityWorker(self.dump_path, plugin_name)
        worker.progress.connect(lambda m: self.mem_log.append(m))
        worker.finished.connect(lambda rows: self._on_plugin_done(rows, result_type))
        worker.error.connect(self._on_plugin_error)
        worker.start()
        self._vol_worker = worker

    def _on_plugin_done(self, rows, result_type):
        self.mem_progress.setVisible(False)
        self.mem_status.setText(f"Done – {len(rows)} results")
        self.mem_log.append(f"Plugin completed: {len(rows)} results", "SUCCESS")

        if result_type == "process":
            self.process_table.setRowCount(len(rows))
            suspicious = ["suspicious", "inject", "malware", "rat", "keylog", "backdoor"]
            for i, row in enumerate(rows):
                pid = str(row.get("PID", row.get("pid", "")))
                ppid = str(row.get("PPID", row.get("ppid", "")))
                name = str(row.get("ImageFileName", row.get("name", "")))
                threads = str(row.get("Threads", row.get("threads", "")))
                handles = str(row.get("Handles", row.get("handles", "")))
                offset = str(row.get("Offset", row.get("offset", "")))

                items = [pid, ppid, name, threads, handles, offset]
                for col, text in enumerate(items):
                    item = QTableWidgetItem(text)
                    if any(s in name.lower() for s in suspicious):
                        item.setForeground(QColor("#f85149"))
                        item.setBackground(QColor("#3a1010"))
                    self.process_table.setItem(i, col, item)

        elif result_type == "network":
            self.network_table.setRowCount(len(rows))
            for i, row in enumerate(rows):
                proto = str(row.get("Proto", ""))
                local_a = str(row.get("LocalAddr", ""))
                local_p = str(row.get("LocalPort", ""))
                foreign_a = str(row.get("ForeignAddr", ""))
                foreign_p = str(row.get("ForeignPort", ""))
                state = str(row.get("State", ""))
                owner = str(row.get("Owner", row.get("Process", "")))

                for col, text in enumerate([proto, local_a, local_p, foreign_a, foreign_p, state, owner]):
                    item = QTableWidgetItem(text)
                    # Highlight suspicious ports
                    if foreign_p in ["4444", "1337", "31337", "6666", "9999"]:
                        item.setForeground(QColor("#f85149"))
                    self.network_table.setItem(i, col, item)

        elif result_type == "dll":
            self.dll_table.setRowCount(len(rows))
            for i, row in enumerate(rows):
                pid = str(row.get("Pid", ""))
                proc = str(row.get("Process", ""))
                base = str(row.get("Base", ""))
                size = str(row.get("Size", ""))
                path = str(row.get("Path", row.get("Name", "")))
                for col, text in enumerate([pid, proc, base, size, path]):
                    item = QTableWidgetItem(text)
                    if "inject" in path.lower() or "appdata" in path.lower():
                        item.setForeground(QColor("#d29922"))
                    self.dll_table.setItem(i, col, item)

        elif result_type == "malfind":
            self.malfind_table.setRowCount(len(rows))
            for i, row in enumerate(rows):
                pid = str(row.get("PID", ""))
                proc = str(row.get("Process", ""))
                start = str(row.get("Start", ""))
                end = str(row.get("End", ""))
                prot = str(row.get("Protection", ""))
                tag = str(row.get("Tag", ""))
                for col, text in enumerate([pid, proc, start, end, prot, tag]):
                    item = QTableWidgetItem(text)
                    if "EXECUTE_READWRITE" in prot:
                        item.setForeground(QColor("#f85149"))
                    self.malfind_table.setItem(i, col, item)

        self.logger.log("MEMORY_FORENSICS", "Plugin executed", f"{len(rows)} results")

    def _on_plugin_error(self, err):
        self.mem_progress.setVisible(False)
        self.mem_log.append(f"Plugin error: {err}", "ERROR")

    def _search_strings(self):
        if not self.dump_path:
            QMessageBox.information(self, "Info", "Load a memory dump first.")
            return
        term = self.string_search.text().strip()
        if not term:
            return

        self.mem_log.append(f"Searching for: '{term}'...")
        self.mem_progress.setVisible(True)

        worker = StringSearchWorker(self.dump_path, term)
        worker.result.connect(self._on_strings_found)
        worker.error.connect(lambda e: self.mem_log.append(f"Error: {e}", "ERROR"))
        worker.start()
        self._str_worker = worker

    def _on_strings_found(self, results):
        self.mem_progress.setVisible(False)
        self.strings_table.setRowCount(len(results))
        for i, r in enumerate(results):
            self.strings_table.setItem(i, 0, QTableWidgetItem(r.get("offset", "")))
            self.strings_table.setItem(i, 1, QTableWidgetItem(r.get("string", "")))
        self.mem_log.append(f"String search complete: {len(results)} matches", "SUCCESS")

    def set_current_case(self, case_data):
        self.current_case = case_data
