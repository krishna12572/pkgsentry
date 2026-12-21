"""Safe, in-memory unpacking of package tarballs.

Nothing from the package is ever written to disk or executed. The archive itself
is treated as hostile: path traversal, links, device files and decompression
bombs are refused and reported as findings rather than followed.
"""

from __future__ import annotations

import io
import os
import posixpath
import re
import tarfile
import zlib
from dataclasses import dataclass, field
from typing import Literal

from .models import Category, Finding, Severity

MAX_FILES = 20_000
MAX_TOTAL_BYTES = 300 * 1024 * 1024  # uncompressed
MAX_FILE_BYTES = 10 * 1024 * 1024  # larger files are listed but not read
GZIP_CHUNK = 64 * 1024


@dataclass
class PackageFiles:
    files: dict[str, bytes] = field(default_factory=dict)  # path -> content
    skipped: list[str] = field(default_factory=list)  # too large to read
    findings: list[Finding] = field(default_factory=list)


class ExtractError(Exception):
    pass


_DRIVE = re.compile(r"^[A-Za-z]:")


def _escapes(path: str) -> bool:
    """Absolute, Windows drive ('C:...') or parent-directory paths."""
    return path.startswith(("/", "../")) or path == ".." or bool(_DRIVE.match(path))


def _clean_path(raw: str) -> str | None:
    """Normalise an archive path and drop the top directory ('package/' in npm).

    The checks run both before and after the top directory is dropped: otherwise
    'package/C:/x' would pass the first check and come out as the drive path 'C:/x'."""
    path = raw.replace("\\", "/")
    if _escapes(path):
        return None
    norm = posixpath.normpath(path)
    if _escapes(norm):
        return None
    parts = norm.split("/", 1)
    clean = parts[1] if len(parts) == 2 else parts[0]
    return None if _escapes(clean) or clean in ("", ".") else clean


def _archive_finding(rule: str, sev: Severity, msg: str, name: str) -> Finding:
    return Finding(rule, Category.ARCHIVE, sev, msg, file=name)


def _gunzip(data: bytes, limit: int) -> tuple[bytes, list[Finding]]:
    """Decompress the whole gzip stream ourselves, so the size cap applies before
    anything is parsed and the CRC trailer is always checked. (tarfile stops reading
    once it has every file, so a cut-off or altered trailer would go unnoticed.)"""
    d = zlib.decompressobj(wbits=31)  # 31 = gzip header and trailer
    out = bytearray()
    findings: list[Finding] = []
    # Feed the input in chunks, with the 8-byte trailer (CRC and size) on its own,
    # so that if the checksum fails, everything decompressed before it is kept.
    body = max(0, len(data) - 8)
    pieces = [data[i:min(i + GZIP_CHUNK, body)] for i in range(0, body, GZIP_CHUNK)] + [data[body:]]
    try:
        for buf in pieces:
            if d.eof:
                break
            while buf and not d.eof:
                out += d.decompress(buf, limit + 1 - len(out))
                if len(out) > limit:
                    findings.append(_archive_finding(
                        "archive-too-large", Severity.MEDIUM,
                        "archive expands to more than 300 MB (possible decompression bomb); "
                        "scan stopped", ""))
                    return bytes(out[:limit]), findings
                buf = d.unconsumed_tail
        if not d.eof:
            findings.append(_archive_finding(
                "archive-corrupt", Severity.MEDIUM,
                "gzip stream is truncated: the end of the archive and its checksum are missing", ""))
        elif d.unused_data:
            findings.append(_archive_finding(
                "archive-trailing-data", Severity.LOW,
                f"{len(d.unused_data)} bytes of extra data after the end of the archive "
                "(npm ignores them, so they are not scanned)", ""))
    except zlib.error as e:
        findings.append(_archive_finding(
            "archive-corrupt", Severity.MEDIUM, f"gzip data is corrupt or fails its checksum: {e}", ""))
    return bytes(out), findings


def read_tarball(data: bytes) -> PackageFiles:
    out = PackageFiles()
    total = 0
    mode: Literal["r:*", "r:"] = "r:*"
    if data[:2] == b"\x1f\x8b":
        data, gz_findings = _gunzip(data, MAX_TOTAL_BYTES)
        out.findings += gz_findings
        mode = "r:"
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode=mode)  # noqa: SIM115 (closed below)
    except tarfile.TarError as e:
        raise ExtractError(f"not a valid tarball: {e}") from None
    with tf:
        try:
            for count, member in enumerate(tf, 1):
                if count > MAX_FILES:
                    out.findings.append(_archive_finding(
                        "archive-too-many-files", Severity.MEDIUM,
                        f"archive has more than {MAX_FILES} entries; the rest were not scanned", ""))
                    break
                name = member.name
                if member.issym() or member.islnk():
                    out.findings.append(_archive_finding(
                        "archive-link", Severity.MEDIUM,
                        f"archive contains a link ({name} -> {member.linkname}); npm ignores these, "
                        "so their presence is unusual", name))
                    continue
                if member.isdir():
                    continue
                if not member.isfile():
                    out.findings.append(_archive_finding(
                        "archive-special-file", Severity.HIGH,
                        f"archive contains a device or FIFO entry: {name}", name))
                    continue
                clean = _clean_path(name)
                if clean is None:
                    out.findings.append(_archive_finding(
                        "archive-path-traversal", Severity.HIGH,
                        f"archive entry escapes the package directory: {name}", name))
                    continue
                total += member.size
                if total > MAX_TOTAL_BYTES:
                    out.findings.append(_archive_finding(
                        "archive-too-large", Severity.MEDIUM,
                        "archive expands to more than 300 MB (possible decompression bomb); "
                        "scan stopped", clean))
                    break
                if member.size > MAX_FILE_BYTES:
                    out.skipped.append(clean)
                    continue
                fh = tf.extractfile(member)
                if fh is not None:
                    out.files[clean] = fh.read(MAX_FILE_BYTES)
        except (tarfile.TarError, EOFError, OSError) as e:
            if not any(f.rule == "archive-corrupt" for f in out.findings):  # gzip may have said it
                out.findings.append(_archive_finding(
                    "archive-corrupt", Severity.MEDIUM, f"archive is truncated or corrupt: {e}", ""))
    return out


def read_directory(root: str) -> PackageFiles:
    """Scan an unpacked package (e.g. node_modules/foo). Symlinks are not followed."""
    out = PackageFiles()
    total = 0
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d != "node_modules"]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if os.path.islink(full):
                out.findings.append(_archive_finding(
                    "archive-link", Severity.LOW, f"package contains a symlink: {rel}", rel))
                continue
            if not os.path.isfile(full):
                continue
            size = os.path.getsize(full)
            total += size
            if len(out.files) >= MAX_FILES or total > MAX_TOTAL_BYTES:
                out.findings.append(_archive_finding(
                    "archive-too-large", Severity.MEDIUM, "directory too large; scan stopped", rel))
                return out
            if size > MAX_FILE_BYTES:
                out.skipped.append(rel)
                continue
            with open(full, "rb") as fh:
                out.files[rel] = fh.read(MAX_FILE_BYTES)
    return out
