# ForensicAnalyzer – Complete Setup & Run Guide

## ✅ STEP 1 — Install Python (if not installed)
Download Python 3.10+ from https://python.org
**Windows:** During install, tick "Add Python to PATH"

---

## ✅ STEP 2 — Open Terminal / Command Prompt
**Windows:** Press Win+R → type `cmd` → Enter
**Mac/Linux:** Open Terminal

---

## ✅ STEP 3 — Go to project folder
```
cd path\to\ForensicAnalyzer_FIXED
```
Example: `cd C:\Users\Hasnain\Desktop\ForensicAnalyzer_FIXED`

---

## ✅ STEP 4 — Install dependencies
```
pip install PyQt6 Pillow exifread pefile
```
(Only needs to be done ONCE)

---

## ✅ STEP 5 — Run the app!
```
python main.py
```

---

## 🗂️ TEST FILES LOCATION
All test files are in the `samples/` folder inside this project.

| File | Used In Module |
|------|---------------|
| `demo_case.json` | Case Management → Import Case |
| `suspicious_malware.bat` | Malware Analysis (shows 10+ indicators!) |
| `beacon_script.ps1` | Malware Analysis |
| `suspicious_binary.exe` | Malware Analysis (PE Headers) |
| `memory_dump.raw` | Memory Forensics |
| `network_capture.pcap` | Network Forensics |
| `Chrome_History` | Network → Browser Artifacts |
| `gps_photo.jpg` | Image Forensics (GPS metadata) |
| `crime_scene_photo.jpg` | Image Forensics (EXIF) |
| `evidence_photo.png` | Image Forensics (Steganography) |
| `NTUSER.DAT` | File System → Registry tab |
| `forensic_rules.yar` | Malware → YARA (paste contents) |
| `audit_trail.log` | Tools → Audit Log Viewer |

---

## 🐛 BUGS FIXED IN THIS VERSION

### Bug 1 — FOREIGN KEY constraint failed (delete_case)
**What:** Deleting a case crashed with "FOREIGN KEY constraint failed"
**Fix:** `database/db_manager.py` — delete_case() now deletes child rows (chain_of_custody → evidence → findings → timeline_events) before deleting the parent case.

### Bug 2 — database is locked (add_audit)
**What:** Multiple background threads writing audit logs simultaneously caused crashes
**Fix:** `database/db_manager.py` — WAL journal mode enabled + retry logic (3 attempts with 100ms delay)

### Bug 3 — Suspicious indicators = 0 for .bat/.ps1 files
**What:** Script files always showed "0 suspicious indicators" because detection only ran for PE/EXE files
**Fix:** `modules/malware_analysis/malware_widget.py` — New `_check_script_keywords()` method with 40+ keywords at 3 severity levels (CRITICAL/HIGH/MEDIUM)

### Fix 4 — Import Case button added
**What:** There was no way to import demo_case.json from the GUI
**Fix:** `modules/case_management/case_widget.py` — "📥 Import Case" button added to toolbar

---

## ⚡ QUICK DEMO (5 minutes — best for viva)

1. **Run app** → splash screen appears → main window opens
2. **Case Management** → Click "📥 Import Case" → select `samples/demo_case.json`
3. **Evidence Acquisition** → Browse → select `samples/suspicious_malware.bat` → Start Acquisition → see MD5/SHA256 hashes
4. **Malware Analysis** → Browse → select `samples/suspicious_malware.bat` → Analyze → See 10+ red indicators!
5. **Network Forensics** → PCAP tab → Load `samples/network_capture.pcap` → Parse
6. **Image Forensics** → Browse → Load `samples/gps_photo.jpg` → EXIF tab → see GPS + camera metadata
7. **Reports** → Select case → Generate HTML report
8. **Tools → Audit Log Viewer** → Load `samples/audit_trail.log` → Verify Integrity → ✅ chain valid
