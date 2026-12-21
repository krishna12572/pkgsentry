"""Scan package code for malicious behaviour and obfuscation.

Hidden payloads are a classic trick: the real code sits in a base64 string and
is decoded at runtime, so a plain text search finds nothing. We decode long
base64 strings ourselves and scan what is inside them too.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import replace

from ..context import ScanContext, is_bundle, is_test_or_example
from ..models import Category, Finding, Severity
from .rules import PRIVATE_IP, RULES, Rule

MAX_HITS_PER_RULE_PER_FILE = 1
MAX_DECODED_BLOBS = 40

# Categories that matter more when the code runs automatically at install time.
ESCALATE_AT_INSTALL = {
    Category.EXEC, Category.NETWORK, Category.EXFIL, Category.CREDENTIALS,
    Category.PERSISTENCE, Category.PROPAGATION, Category.RECON, Category.MINER,
}

OBFUSCATOR_IDS = re.compile(r"\b_0x[0-9a-fA-F]{4,6}\b")
HEX_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){40,}")
CHARCODE_ARRAY = re.compile(r"String\.fromCharCode\(\s*(?:\d{2,3}\s*,\s*){20,}")
ETH_ADDRESS = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
BTC_BECH32 = re.compile(r"\bbc1[ac-hj-np-z02-9]{39,59}\b")
TRON_ADDRESS = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
WALLET_LIST_MIN = 10
WALLET_LIST_HIGH = 25
BASE64_STRING = re.compile(r"""['"`]([A-Za-z0-9+/]{100,}={0,2})['"`]""")


# Strings, comments and regex literals. Strings and regex literals are matched (and
# skipped) so that '//' or '/*' inside them is not taken for a comment.
_TOKENS = re.compile(
    r"""'(?:\\.|[^'\\\n])*'?|"(?:\\.|[^"\\\n])*"?|`(?:\\.|[^`\\])*`?"""
    r"""|(//[^\n]*|/\*.*?(?:\*/|\Z))"""
    # The [...] class inside a regex literal is capped at 64 characters: unbounded, a
    # crafted line like "/[/[/[..." made every "/" rescan the rest of the line (quadratic).
    r"""|(/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n]){0,64}\]|[^/\\\n\[])+/[a-z]*)""",
    re.DOTALL,
)
COMMENT_SCAN_MAX = 1_000_000  # characters

# A "/" starts a regex literal after these characters or keywords; after an
# identifier, number, ")" or "]" it is division. (The same rule JS parsers use.)
_REGEX_AFTER_CHARS = set("(,=:[!&|?{};+-*%~^<>\n")
_REGEX_AFTER_WORD = re.compile(
    r"(?:^|[^\w$])(?:return|typeof|case|do|else|in|of|void|yield|await|delete|throw|new)$")


def _regex_can_start(text: str, pos: int) -> bool:
    j = pos - 1
    while j >= 0 and text[j] in " \t\r":
        j -= 1
    if j < 0 or text[j] in _REGEX_AFTER_CHARS:
        return True
    return bool(_REGEX_AFTER_WORD.search(text, max(0, j - 10), j + 1))


def comment_spans(text: str) -> list[tuple[int, int]]:
    """Spans of // and /* */ comments in JavaScript, skipping string and regex literals.

    Not a full parser, but it decides regex-versus-division the way JavaScript does,
    so a regex such as /https?:\\/\\// cannot hide the code after it."""
    spans: list[tuple[int, int]] = []
    pos = 0
    while (m := _TOKENS.search(text, pos)) is not None:
        if m.group(1) is not None:
            spans.append(m.span(1))
            pos = m.end()
        elif m.group(2) is not None and not _regex_can_start(text, m.start()):
            pos = m.start() + 1  # division, not a regex: carry on after the "/"
        else:
            pos = m.end()  # a string or a regex literal: skip it whole
    return spans


def _in_spans(pos: int, spans: list[tuple[int, int]]) -> bool:
    lo, hi = 0, len(spans)
    while lo < hi:
        mid = (lo + hi) // 2
        a, b = spans[mid]
        if pos < a:
            hi = mid
        elif pos >= b:
            lo = mid + 1
        else:
            return True
    return False


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _evidence(text: str, start: int, end: int, width: int = 70) -> str:
    a = max(0, start - width)
    b = min(len(text), end + width)
    snippet = text[a:b].replace("\n", " ").replace("\r", " ").strip()
    snippet = re.sub(r"\s+", " ", snippet)
    return (("…" if a > 0 else "") + snippet + ("…" if b < len(text) else ""))[:200]


def _severity(rule: Rule, path: str, bundle: bool, install_time: bool) -> Severity:
    sev = rule.severity
    if install_time and rule.category in ESCALATE_AT_INSTALL:
        return sev.bump()
    if rule.weak and (bundle or is_test_or_example(path)):
        return Severity.INFO
    if is_test_or_example(path) and sev > Severity.INFO:
        return Severity(sev - 1)
    return sev


# 'chi' + 'ld_process'  and  ['ch', 'ild_', 'process'].join('')
_LIT = r"""(['"])((?:[^'"\\\n]|\\.)*)\{n}"""
# a whole chain 'a' + 'b' + 'c' in one match, so one pass joins it
CONCAT = re.compile(_LIT.format(n=1) + r"(?:\s*\+\s*" + _LIT.format(n=3) + ")+")
JOIN = re.compile(
    r"""\[\s*((?:(['"])(?:[^'"\\\n]|\\.)*\2\s*,\s*)+(['"])(?:[^'"\\\n]|\\.)*\3)\s*,?\s*\]"""
    r"""\s*\.\s*join\(\s*(?:''|"")\s*\)""")
_JOIN_PART = re.compile(r"""(['"])((?:[^'"\\\n]|\\.)*)\1""")


def fold_strings(text: str) -> str | None:
    """Join string literals split to dodge simple searches. Newlines removed from
    between the pieces are put back after the joined string, so line numbers in
    findings still match the original file. Returns None when nothing was joined."""
    def concat(m: re.Match) -> str:
        whole = m.group(0)
        parts = "".join(p.group(2) for p in _JOIN_PART.finditer(whole))
        return f"{m.group(1)}{parts}{m.group(1)}" + "\n" * whole.count("\n")

    def join(m: re.Match) -> str:
        whole = m.group(0)
        parts = "".join(p.group(2) for p in _JOIN_PART.finditer(m.group(1)))
        return f"'{parts}'" + "\n" * whole.count("\n")

    folded = JOIN.sub(join, text) if ".join(" in text else text
    folded = CONCAT.sub(concat, folded)
    return None if folded == text else folded


# "\x63\x68..." / "\u0063..." runs, String.fromCharCode(99, 104, ...),
# Buffer.from('6368..', 'hex'), Buffer.from('Y2hp..', 'base64'), atob('Y2hp..')
ESCAPE_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){4,}")
CHARCODES = re.compile(
    r"String\.fromCharCode\(\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){3,})\s*\)")
BUFFER_DECODE = re.compile(
    r"""Buffer\.from\(\s*(['"])([A-Za-z0-9+/=]{8,})\1\s*,\s*(['"])(hex|base64)\3\s*\)"""
    r"""(?:\s*\.\s*toString\(\s*(?:(['"])utf-?8\5)?\s*\))?""")
ATOB = re.compile(r"""\batob\(\s*(['"])([A-Za-z0-9+/=]{8,})\1\s*\)""")


def _safe_literal(decoded: str) -> str | None:
    """Quote decoded text so it can stand in for the expression that produced it,
    or None if it isn't plain printable text."""
    if not decoded or any(c in decoded for c in "'\"\\\n\r`") or not decoded.isprintable():
        return None
    return f"'{decoded}'"


def decode_strings(text: str) -> str | None:
    """Replace encoded strings with their decoded text, in place, so rules see
    require('child_process') instead of require('\\x63\\x68...'). None if nothing changed."""
    def escapes(m: re.Match) -> str:
        try:
            decoded = m.group(0).encode().decode("unicode_escape")
        except UnicodeDecodeError:
            return m.group(0)
        bad = any(c in decoded for c in "'\"\\\n\r`") or not decoded.isprintable()
        return m.group(0) if bad else decoded

    def charcodes(m: re.Match) -> str:
        try:
            decoded = "".join(chr(int(n, 0)) for n in re.split(r"\s*,\s*", m.group(1)))
        except (ValueError, OverflowError):
            return m.group(0)
        return _safe_literal(decoded) or m.group(0)

    def buffer(m: re.Match) -> str:
        raw = m.group(2)
        try:
            data = bytes.fromhex(raw) if m.group(4) == "hex" else base64.b64decode(
                raw + "=" * (-len(raw) % 4), validate=True)
            return _safe_literal(data.decode("utf-8")) or m.group(0)
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return m.group(0)

    def atob(m: re.Match) -> str:
        raw = m.group(2)
        try:
            decoded = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return m.group(0)
        return _safe_literal(decoded) or m.group(0)

    out = text
    if "\\x" in out or "\\u" in out:
        out = ESCAPE_RUN.sub(escapes, out)
    if "fromCharCode" in out:
        out = CHARCODES.sub(charcodes, out)
    if "Buffer.from" in out:
        out = BUFFER_DECODE.sub(buffer, out)
    if "atob(" in out:
        out = ATOB.sub(atob, out)
    return None if out == text else out


def _deobfuscated(path: str, text: str, install_time: bool, existing: list[Finding]) -> list[Finding]:
    """Behaviour that only shows up once encoded strings are decoded and split strings
    joined. Hiding a suspicious string is itself a sign of intent, so those findings
    are raised one level and the technique is reported."""
    decoded = decode_strings(text)
    folded = fold_strings(decoded if decoded is not None else text)
    final = folded if folded is not None else decoded
    if final is None:
        return []
    # Only lines that decoding or folding changed can hold new findings. Line numbers
    # are preserved, so the other lines are blanked rather than removed.
    before, after = text.split("\n"), final.split("\n")
    changed = "\n".join(a if i >= len(before) or a != before[i] else ""
                        for i, a in enumerate(after))
    seen = {f.rule for f in existing}
    hits = [f for f in scan_text(path, changed, install_time, fold=False)
            if f.rule not in seen and f.severity > Severity.INFO]
    if not hits:
        return []
    how = " and ".join(t for t, used in (("encoding it", decoded is not None),
                                         ("splitting it into pieces", folded is not None)) if used)
    out = [replace(f, severity=f.severity.bump(), message=f"{f.message} (hidden by {how})")
           for f in hits]
    first = min(hits, key=lambda f: f.line or 0)
    for rule, used, msg in (
        ("encoded-string-evasion", decoded is not None,
         "encodes a suspicious string (hex escapes, char codes or base64) so that simple searches miss it"),
        ("split-string-evasion", folded is not None,
         "splits a suspicious string into pieces so that simple searches miss it"),
    ):
        if used:
            out.append(Finding(rule, Category.OBFUSCATION, Severity.MEDIUM, msg, file=path,
                               line=first.line, evidence=first.evidence,
                               install_time=install_time, snippet=first.snippet))
    return out


def scan_text(path: str, text: str, install_time: bool, hidden: str | None = None,
              fold: bool = True) -> list[Finding]:
    """`hidden` names the encoding when scanning decoded text (e.g. "base64").
    `fold` also scans the text with split strings joined (off when already folded)."""
    findings: list[Finding] = []
    bundle = not hidden and is_bundle(path, text)
    is_js = hidden or path.lower().endswith((".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts"))
    # Comment detection only ever lowers severities, so skipping it on very large
    # files is the safe direction: it bounds the cost of crafted input.
    spans = comment_spans(text) if is_js and len(text) <= COMMENT_SCAN_MAX else []
    lower: str | None = None
    for rule in RULES:
        if rule.keywords:
            if rule.ignorecase:
                lower = lower if lower is not None else text.lower()
                haystack = lower
            else:
                haystack = text
            if not any(k in haystack for k in rule.keywords):
                continue
        hits = 0
        in_comment_hit: re.Match | None = None
        for m in rule.pattern.finditer(text):
            if rule.id == "raw-ip-url" and PRIVATE_IP.match(m.group(1)):
                continue
            if spans and _in_spans(m.start(), spans):
                in_comment_hit = in_comment_hit or m
                continue  # comments never run; prefer a hit in real code
            sev = _severity(rule, path, bundle, install_time)
            message = rule.message
            rule_id = rule.id
            if hidden:
                sev = sev.bump()
                rule_id = f"hidden-{rule.id}"
                message = f"{message} (inside a {hidden}-encoded string)"
            findings.append(Finding(
                rule=rule_id, category=rule.category, severity=sev, message=message,
                file=path, line=None if hidden else _line_of(text, m.start()),
                evidence=_evidence(text, m.start(), m.end()), install_time=install_time,
                snippet=m.group(0)[:200],
            ))
            hits += 1
            if hits >= MAX_HITS_PER_RULE_PER_FILE:
                break
        if not hits and in_comment_hit is not None and rule.severity >= Severity.MEDIUM:
            m = in_comment_hit
            findings.append(Finding(
                rule=rule.id, category=rule.category, severity=Severity.INFO,
                message=f"{rule.message} (only mentioned in a comment)", file=path,
                line=_line_of(text, m.start()), evidence=_evidence(text, m.start(), m.end()),
                snippet=m.group(0)[:200]))
    findings += _wallet_addresses(path, text, install_time)
    if not hidden and fold:
        findings += _obfuscation(path, text, bundle, install_time)
        findings += _deobfuscated(path, text, install_time, findings)
    return findings


def _wallet_addresses(path: str, text: str, install_time: bool) -> list[Finding]:
    """Address-swapping malware ships long lists of the attacker's wallets, one per
    look-alike prefix, and replaces the victim's address with the closest match."""
    found = set(ETH_ADDRESS.findall(text)) | set(BTC_BECH32.findall(text)) | set(TRON_ADDRESS.findall(text))
    if len(found) < WALLET_LIST_MIN:
        return []
    sev = Severity.HIGH if len(found) >= WALLET_LIST_HIGH else Severity.MEDIUM
    first = min((m.start() for rx in (ETH_ADDRESS, BTC_BECH32, TRON_ADDRESS)
                 if (m := rx.search(text))), default=0)
    return [Finding(
        "wallet-address-list", Category.HIJACK, sev,
        f"contains {len(found)} cryptocurrency wallet addresses "
        "(address-swapping malware carries long lists of them)",
        file=path, line=_line_of(text, first), evidence=_evidence(text, first, first + 42),
        install_time=install_time, snippet=f"wallets:{len(found) // 10}",
    )]


def _obfuscation(path: str, text: str, bundle: bool, install_time: bool) -> list[Finding]:
    out: list[Finding] = []

    def add(rule: str, sev: Severity, msg: str, m: re.Match | None, snippet: bool = True):
        if install_time:
            sev = sev.bump()
        out.append(Finding(
            rule, Category.OBFUSCATION, sev, msg, file=path,
            line=_line_of(text, m.start()) if m else None,
            evidence=_evidence(text, m.start(), min(m.end(), m.start() + 60)) if m else None,
            install_time=install_time,
            # obfuscator output changes on every build, so it is matched by file instead
            snippet=m.group(0)[:200] if (m and snippet) else None,
        ))

    ids = OBFUSCATOR_IDS.findall(text)
    if len(set(ids)) >= 20:
        add("obfuscator-identifiers", Severity.MEDIUM,
            f"code is machine-obfuscated ({len(set(ids))} '_0x…' names, typical of javascript-obfuscator)",
            OBFUSCATOR_IDS.search(text), snippet=False)
    m = HEX_ESCAPES.search(text)
    if m and not bundle:
        add("hex-encoded-string", Severity.MEDIUM, "long string hidden as \\x hex escapes", m)
    m = CHARCODE_ARRAY.search(text)
    if m:
        add("charcode-string", Severity.MEDIUM, "text assembled from character codes to hide it", m)

    # Decode long base64 strings and scan the hidden code.
    for i, m in enumerate(BASE64_STRING.finditer(text)):
        if i >= MAX_DECODED_BLOBS:
            break
        blob = m.group(1)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue  # images, fonts, wasm: not hidden source code
        printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in decoded) / max(1, len(decoded))
        if printable < 0.95:
            continue
        inner = scan_text(path, decoded, install_time, hidden="base64")
        if inner:
            add("base64-hidden-code", Severity.MEDIUM,
                "base64 string decodes to code with suspicious behaviour", m)
            out += inner
    return out


def analyze(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for path, text in ctx.text_files():
        findings += scan_text(path, text, install_time=path in ctx.install_files)
    return findings
