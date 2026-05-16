#!/usr/bin/env python3
"""Quick installer – checks Python version, installs requirements."""
import sys, subprocess, os

print("ForensicAnalyzer Installer")
print("=" * 40)

if sys.version_info < (3, 10):
    print(f"ERROR: Python 3.10+ required (found {sys.version})")
    sys.exit(1)

print(f"Python {sys.version.split()[0]} ✓")

req_file = os.path.join(os.path.dirname(__file__), "requirements.txt")
print("Installing requirements...")
result = subprocess.run(
    [sys.executable, "-m", "pip", "install", "-r", req_file],
    capture_output=True, text=True
)
if result.returncode == 0:
    print("Dependencies installed ✓")
    print("\nRun:  python main.py")
else:
    print("Some packages failed to install (optional ones may be skipped).")
    print(result.stderr[-500:] if result.stderr else "")
    print("\nTry running anyway:  python main.py")
