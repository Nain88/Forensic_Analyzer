# 🔬 ForensicAnalyzer

**Integrated Digital Forensics Platform** — v1.0

A professional-grade digital forensics workstation built entirely in Python + PyQt6.

---

## 📋 Features

| Module | Capabilities |
|---|---|
| **Case Management** | Create, track, and export forensic cases with full chain-of-custody |
| **Evidence Acquisition** | File/disk copy, MD5/SHA-1/SHA-256 hash verification |
| **File System Analysis** | Directory browsing, file carving, MAC timeline, Windows Registry parsing |
| **Image Forensics** | EXIF metadata, GPS extraction, ELA tampering detection, LSB steganography |
| **Memory Forensics** | Volatility3 integration (pslist, netscan, dlllist, malfind), string search |
| **Network Forensics** | PCAP analysis, browser history/cookies/downloads (Chrome/Firefox/Edge) |
| **Malware Analysis** | PE header parsing, section entropy, imports/exports, YARA rule scanning |
| **Reporting** | Professional HTML & PDF reports with timelines, findings tables, evidence inventory |
| **Search & Visualize** | Global cross-module keyword search, bar/pie charts, interactive timeline |

---

## 🚀 Installation

### 1. Requirements

- Python 3.10 or later
- pip

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

For optional modules:

```bash
# YARA malware scanning
pip install yara-python

# PCAP analysis (also needs Wireshark/tshark installed on your OS)
pip install pyshark

# Memory forensics
pip install volatility3
```

### 3. Run

```bash
python main.py
```

---

## 🗂️ Project Structure

```
ForensicAnalyzer/
├── main.py                          # Entry point
├── requirements.txt
├── core/
│   └── forensics_engine.py          # Shared analysis logic (hashing, carving, entropy)
├── database/
│   └── db_manager.py                # SQLite backend
├── ui/
│   ├── main_window.py               # Main window, sidebar navigation, global stylesheet
│   ├── dashboard.py                 # Dashboard overview page
│   ├── widgets.py                   # Shared widgets (SectionHeader, LogViewer, InfoCard…)
│   └── dialogs/
│       └── audit_log_dialog.py      # Tamper-evident audit log viewer
├── utils/
│   ├── logger.py                    # HMAC-chained audit logger
│   └── hash_utils.py                # MD5/SHA/entropy/size utilities
├── modules/
│   ├── acquisition/                 # Evidence acquisition + hash verification
│   ├── case_management/             # Case CRUD + evidence + chain of custody
│   ├── filesystem/                  # File browser, carving, timeline, registry
│   ├── image_forensics/             # EXIF, GPS, ELA, steganography
│   ├── malware_analysis/            # PE analysis, strings, YARA
│   ├── memory_forensics/            # Volatility3, string search
│   ├── network_forensics/           # PCAP, browser artifacts
│   ├── reporting/                   # PDF + HTML report generation
│   └── search_visualization/        # Search, charts, timeline
├── plugins/                         # Extensible plugin system
├── logs/                            # Tamper-evident audit log
└── samples/                         # Example evidence files for testing
```

---

## 🎨 UI Design

- **Dark theme** throughout — optimised for long forensic sessions
- Sidebar navigation with active-state highlighting
- All text is clearly visible (WCAG AA contrast ratios)
- Responsive splitter-based layouts
- Colour-coded severity levels (Critical / High / Medium / Low / Info)
- Professional data tables with sortable columns

---

## 🔒 Audit Logging

Every action is recorded in an **HMAC-SHA256 chained** audit log (`logs/audit.log`).
Any tampering breaks the chain and is detected by the integrity verifier
(Audit Log → ✅ Verify Integrity).

---

## 📦 Optional Dependencies

| Package | Purpose | Install |
|---|---|---|
| `yara-python` | YARA rule scanning | `pip install yara-python` |
| `pyshark` | PCAP analysis | `pip install pyshark` + tshark |
| `volatility3` | Memory forensics | `pip install volatility3` |
| `exifread` | Full EXIF tags | `pip install exifread` |
| `Pillow` | Image processing & ELA | `pip install Pillow` |
| `pefile` | Full PE parsing | `pip install pefile` |
| `reportlab` | PDF generation | `pip install reportlab` |

All optional — the platform degrades gracefully if not installed.
