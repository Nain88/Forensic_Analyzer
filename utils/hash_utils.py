"""
Hash Utilities – MD5/SHA-1/SHA-256 hashing, entropy, size formatting.
Used by Acquisition, File System, and Malware Analysis modules.
"""

import hashlib
import math
import os


# ── Hash Computation ──────────────────────────────────────────────────────────

def hash_file(path: str, chunk_size: int = 1024 * 1024) -> dict:
    """
    Compute MD5, SHA-1, and SHA-256 hashes of a file.
    Reads in chunks to handle large files without loading into memory.

    Returns:
        {"md5": str, "sha1": str, "sha256": str}  or empty strings on error.
    """
    result = {"md5": "", "sha1": "", "sha256": ""}
    try:
        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()

        with open(path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)

        result["md5"] = md5.hexdigest()
        result["sha1"] = sha1.hexdigest()
        result["sha256"] = sha256.hexdigest()
    except Exception as e:
        print(f"[hash_utils] hash_file error: {e}")
    return result


def verify_hash(path: str, expected: str, algo: str = "md5") -> bool:
    """
    Verify a file's hash against an expected value.

    Args:
        path:     Path to the file.
        expected: Expected hash string (hex).
        algo:     One of "md5", "sha1", "sha256".

    Returns:
        True if hashes match, False otherwise.
    """
    algo = algo.lower().replace("-", "")
    hashes = hash_file(path)
    actual = hashes.get(algo, "")
    return actual.lower() == expected.lower().strip() if actual else False


def hash_bytes(data: bytes, algo: str = "sha256") -> str:
    """Hash raw bytes with the given algorithm."""
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest()


# ── Entropy ───────────────────────────────────────────────────────────────────

def compute_entropy(data: bytes) -> float:
    """
    Compute Shannon entropy of a byte sequence.
    Returns bits-per-byte in range [0.0, 8.0].
    High values (>7.0) suggest compression, encryption, or packing.
    """
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    entropy = 0.0
    for count in freq:
        if count:
            p = count / n
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def get_file_entropy(path: str, sample_size: int = 256 * 1024) -> float:
    """
    Compute entropy of a file (or first sample_size bytes for large files).
    Returns 0.0 on error.
    """
    try:
        with open(path, "rb") as f:
            data = f.read(sample_size)
        return compute_entropy(data)
    except Exception:
        return 0.0


def entropy_label(entropy: float) -> str:
    """Return a human-readable description of an entropy value."""
    if entropy >= 7.5:
        return "Very High – likely encrypted or packed"
    elif entropy >= 7.0:
        return "High – possibly compressed or obfuscated"
    elif entropy >= 5.0:
        return "Medium – mixed content"
    else:
        return "Low – mostly plaintext or structured data"


# ── Human-Readable Sizes ──────────────────────────────────────────────────────

def human_readable_size(size_bytes: int) -> str:
    """
    Convert a byte count into a human-readable string.
    Examples: 1024 → "1.0 KB", 1048576 → "1.0 MB"
    """
    if size_bytes < 0:
        return "—"
    if size_bytes == 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    i = 0
    size = float(size_bytes)
    while size >= 1024 and i < len(units) - 1:
        size /= 1024
        i += 1
    if i == 0:
        return f"{int(size)} B"
    return f"{size:.1f} {units[i]}"
