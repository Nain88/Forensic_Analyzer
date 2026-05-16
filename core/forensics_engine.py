"""
Core Forensics Engine – Shared backend logic used across modules
"""

import os
import hashlib
import struct
import string
from datetime import datetime


# ── File Type Detection ────────────────────────────────────────────────────
FILE_MAGIC = {
    b"\xff\xd8\xff":       ("JPEG Image",    ".jpg"),
    b"\x89PNG\r\n\x1a\n": ("PNG Image",     ".png"),
    b"GIF87a":             ("GIF Image",     ".gif"),
    b"GIF89a":             ("GIF Image",     ".gif"),
    b"%PDF":               ("PDF Document",  ".pdf"),
    b"PK\x03\x04":         ("ZIP/Office",    ".zip"),
    b"MZ":                 ("Windows PE",    ".exe"),
    b"\x7fELF":            ("ELF Binary",    ".elf"),
    b"\x1f\x8b":           ("Gzip Archive",  ".gz"),
    b"BZh":                ("Bzip2 Archive", ".bz2"),
    b"Rar!":               ("RAR Archive",   ".rar"),
    b"7z\xbc\xaf":         ("7-Zip Archive", ".7z"),
    b"<!DOCTYPE":          ("HTML Document", ".html"),
    b"<html":              ("HTML Document", ".html"),
    b"OggS":               ("OGG Audio",     ".ogg"),
    b"ID3":                ("MP3 Audio",     ".mp3"),
    b"fLaC":               ("FLAC Audio",    ".flac"),
    b"RIFF":               ("RIFF/WAV",      ".wav"),
    b"\x00\x00\x00\x18":   ("MP4/MOV Video", ".mp4"),
}


def detect_file_type(data: bytes) -> tuple:
    """Returns (type_name, extension) from magic bytes."""
    for magic, (name, ext) in FILE_MAGIC.items():
        if data[:len(magic)] == magic:
            return name, ext
    # Check if text
    try:
        sample = data[:512]
        if all(32 <= b < 127 or b in (9, 10, 13) for b in sample):
            return "Text File", ".txt"
    except Exception:
        pass
    return "Unknown Binary", ".bin"


# ── String Extraction ──────────────────────────────────────────────────────
def extract_strings(data: bytes, min_len: int = 4, max_count: int = 5000) -> list:
    """Extract printable ASCII strings from binary data."""
    strings = []
    current = []
    printable = set(range(32, 127))

    for i, byte in enumerate(data):
        if byte in printable:
            current.append(chr(byte))
        else:
            if len(current) >= min_len:
                strings.append("".join(current))
                if len(strings) >= max_count:
                    break
            current = []

    if current and len(current) >= min_len:
        strings.append("".join(current))

    return strings


def extract_wide_strings(data: bytes, min_len: int = 4) -> list:
    """Extract UTF-16LE (wide) strings from binary data."""
    strings = []
    i = 0
    current = []
    while i < len(data) - 1:
        lo, hi = data[i], data[i + 1]
        if 32 <= lo < 127 and hi == 0:
            current.append(chr(lo))
        else:
            if len(current) >= min_len:
                strings.append("".join(current) + " [WIDE]")
            current = []
        i += 2
    return strings


# ── Entropy ────────────────────────────────────────────────────────────────
def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy of bytes."""
    if not data:
        return 0.0
    import math
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    entropy = 0.0
    for count in freq:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def is_likely_encrypted(data: bytes, threshold: float = 7.2) -> bool:
    return shannon_entropy(data) >= threshold


# ── File Carving ───────────────────────────────────────────────────────────
CARVE_SIGNATURES = {
    "JPEG": {
        "header": b"\xff\xd8\xff",
        "footer": b"\xff\xd9",
        "max_size": 20 * 1024 * 1024,
    },
    "PNG": {
        "header": b"\x89PNG\r\n\x1a\n",
        "footer": b"\x00\x00\x00\x00IEND\xaeB`\x82",
        "max_size": 50 * 1024 * 1024,
    },
    "PDF": {
        "header": b"%PDF-",
        "footer": b"%%EOF",
        "max_size": 100 * 1024 * 1024,
    },
    "ZIP": {
        "header": b"PK\x03\x04",
        "footer": b"PK\x05\x06",
        "max_size": 200 * 1024 * 1024,
    },
    "GIF": {
        "header": b"GIF8",
        "footer": b"\x00\x3b",
        "max_size": 10 * 1024 * 1024,
    },
    "EXE": {
        "header": b"MZ",
        "footer": None,
        "max_size": 50 * 1024 * 1024,
    },
}


def carve_files(data: bytes, file_types: list = None, progress_cb=None) -> list:
    """
    Carve files from raw binary data by magic byte signatures.
    Returns list of dicts: {type, offset, size, data}
    """
    if file_types is None:
        file_types = list(CARVE_SIGNATURES.keys())

    results = []
    total = len(data)

    for ftype in file_types:
        if ftype not in CARVE_SIGNATURES:
            continue
        sig = CARVE_SIGNATURES[ftype]
        header = sig["header"]
        footer = sig.get("footer")
        max_size = sig.get("max_size", 10 * 1024 * 1024)

        offset = 0
        while True:
            idx = data.find(header, offset)
            if idx == -1:
                break

            if footer:
                end_idx = data.find(footer, idx + len(header))
                if end_idx != -1:
                    end_idx += len(footer)
                else:
                    end_idx = min(idx + max_size, total)
            else:
                end_idx = min(idx + max_size, total)

            carved_size = end_idx - idx
            if carved_size > 0:
                results.append({
                    "type": ftype,
                    "offset": idx,
                    "size": carved_size,
                    "offset_hex": f"0x{idx:08X}",
                })

            offset = idx + 1
            if progress_cb:
                progress_cb(int(offset * 100 / total))

    return results


# ── Timeline Builder ───────────────────────────────────────────────────────
def build_mac_timeline(file_list: list) -> list:
    """
    Build a MAC (Modified/Accessed/Created) timeline from a list of
    file dicts with keys: name, path, modified, accessed, created, size_hr
    """
    events = []
    for f in file_list:
        for activity, key in [
            ("Modified", "modified"),
            ("Accessed", "accessed"),
            ("Created",  "created"),
        ]:
            ts = f.get(key, "")
            if ts:
                events.append({
                    "timestamp": ts,
                    "activity":  activity,
                    "filename":  f.get("name", ""),
                    "size":      f.get("size_hr", ""),
                    "path":      f.get("path", ""),
                })
    events.sort(key=lambda x: x["timestamp"])
    return events


# ── PE Helpers ─────────────────────────────────────────────────────────────
SUSPICIOUS_API_CALLS = frozenset([
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect",
    "WriteProcessMemory", "ReadProcessMemory",
    "CreateRemoteThread", "OpenProcess", "NtOpenProcess",
    "SetWindowsHookEx", "GetAsyncKeyState", "GetForegroundWindow",
    "RegSetValueEx", "RegCreateKeyEx",
    "CreateService", "StartService",
    "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW",
    "URLDownloadToFile", "InternetOpenUrl",
    "WinExec", "CreateProcessA", "CreateProcessW",
    "NtSetInformationThread", "ZwSetInformationThread",
])


def flag_suspicious_imports(import_list: list) -> list:
    """Return list of suspicious function names from an imports list."""
    found = []
    for name in import_list:
        if name in SUSPICIOUS_API_CALLS:
            found.append(name)
    return found
