"""Compiled executables hidden in a package of JavaScript."""

from __future__ import annotations

import hashlib
import struct

from ..context import ScanContext
from ..models import Category, Finding, Severity

MACHO = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}


def kind(data: bytes) -> str | None:
    if data[:4] == b"\x7fELF":
        return "Linux (ELF)"
    if data[:4] in MACHO:
        return "macOS (Mach-O)"
    if data[:2] == b"MZ" and len(data) > 0x40:
        off = struct.unpack_from("<I", data, 0x3C)[0]
        if off + 4 <= len(data) and data[off:off + 4] == b"PE\x00\x00":
            return "Windows (PE)"
    return None


def analyze(ctx: ScanContext) -> list[Finding]:
    out: list[Finding] = []
    for path, data in ctx.files.items():
        k = kind(data)
        if not k:
            continue
        install = path in ctx.install_files
        if install:
            sev, rule, msg = Severity.HIGH, "install-runs-binary", f"install hook runs a bundled {k} executable"
        elif path.endswith(".node"):
            sev, rule, msg = Severity.LOW, "prebuilt-native-addon", f"ships a prebuilt {k} native addon"
        else:
            sev, rule, msg = Severity.MEDIUM, "bundled-executable", f"ships a compiled {k} executable"
        out.append(Finding(rule, Category.BINARY, sev, msg, file=path, install_time=install,
                           snippet=hashlib.sha256(data).hexdigest()))
    return out
