"""Fuzz and worst-case tests for the code that reads hostile input.

Property-based tests (Hypothesis) feed random and damaged input to the archive
reader and the text scanners and check rules that must always hold. The
worst-case tests guard against regular expressions that take super-linear time
(ReDoS): a package could use those to make a scan hang until CI times out.

For a longer local run:  PKGSENTRY_FUZZ_EXAMPLES=20000 pytest tests/test_fuzz.py
"""

import io
import os
import re
import tarfile
import time

import pytest
from conftest import make_tarball
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from pkgsentry import extract
from pkgsentry.analyzers import reachability, rules, source
from pkgsentry.analyzers.reachability import entry_files
from pkgsentry.analyzers.source import comment_spans, decode_strings, fold_strings, scan_text
from pkgsentry.extract import ExtractError, read_tarball

EXAMPLES = int(os.environ.get("PKGSENTRY_FUZZ_EXAMPLES", "200"))
FAST = settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=[HealthCheck.too_slow])

GOOD = make_tarball({"package.json": '{"name":"x","version":"1.0.0"}',
                     "index.js": "module.exports = require('./lib');\n" * 50,
                     "lib/a.js": "const x = 'a' + 'b';\n" * 20})


def check_package(out) -> None:
    """What read_tarball must guarantee, whatever the input."""
    for path, data in out.files.items():
        parts = path.split("/")
        assert not path.startswith("/") and ".." not in parts, path
        assert not re.match(r"[A-Za-z]:", path), path  # no Windows drive paths
        assert len(data) <= extract.MAX_FILE_BYTES
    assert len(out.files) <= extract.MAX_FILES


# --- archive reader ---------------------------------------------------------------

@FAST
@given(st.binary(max_size=4096))
def test_random_bytes_never_crash_the_archive_reader(data):
    try:
        out = read_tarball(data)
    except ExtractError:
        return
    check_package(out)


@FAST
@given(st.data())
def test_damaged_archives_never_crash_the_archive_reader(data):
    blob = bytearray(GOOD)
    for _ in range(data.draw(st.integers(1, 8))):
        op = data.draw(st.sampled_from(["flip", "cut", "insert"]))
        pos = data.draw(st.integers(0, max(0, len(blob) - 1)))
        if op == "flip" and blob:
            blob[pos] ^= data.draw(st.integers(1, 255))
        elif op == "cut":
            del blob[pos:pos + data.draw(st.integers(1, 64))]
        else:
            blob[pos:pos] = data.draw(st.binary(min_size=1, max_size=64))
    try:
        out = read_tarball(bytes(blob))
    except ExtractError:
        return
    check_package(out)


@FAST
@given(st.lists(st.tuples(st.text(min_size=1, max_size=40), st.binary(max_size=200)), max_size=8))
def test_any_member_names_stay_inside_the_package(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    try:
        out = read_tarball(buf.getvalue())
    except ExtractError:
        return
    check_package(out)


# --- text scanners -----------------------------------------------------------------

# JavaScript-like fragments, so random text reaches the interesting code paths.
JS_PIECES = st.sampled_from([
    "require(", ")", "'", '"', "`", "${", "}", "+", " + ", "'chi'", "'ld_process'", "/", "//",
    "/*", "*/", "/[", "]", "\\", "\\x63", "\\u0068", "\n", " ", "x", "=", ";", ",", "(", "return ",
    "atob('Y2hpbGRf')", "Buffer.from('6368', 'hex')", "String.fromCharCode(99,104)", ".join('')",
    "['a','b']", "dns.lookup(", "process.env", ".ssh/id_rsa", "_0x1a2b", "eval(", "0x41",
])
JS_TEXT = st.one_of(st.lists(JS_PIECES, max_size=60).map("".join), st.text(max_size=300))


@FAST
@given(JS_TEXT)
def test_comment_spans_are_well_formed(text):
    spans = comment_spans(text)
    previous_end = 0
    for start, end in spans:
        assert previous_end <= start < end <= len(text)
        assert text[start] == "/" and text[start + 1] in "/*"
        previous_end = end


@FAST
@given(JS_TEXT)
def test_folding_and_decoding_keep_line_numbers(text):
    for transform in (fold_strings, decode_strings):
        out = transform(text)
        assert out is None or out.count("\n") == text.count("\n")


@FAST
@given(JS_TEXT, st.booleans())
def test_scanning_never_crashes_and_lines_are_in_range(text, install_time):
    lines = text.count("\n") + 1
    for f in scan_text("x.js", text, install_time):
        assert f.line is None or 1 <= f.line <= lines


# --- worst-case timing (ReDoS regression) ---------------------------------------------

N = 50_000
WORST_CASE_INPUTS = {
    "spaces": " " * N, "quotes": "'" * N, "slashes": "/" * N, "backslashes": "\\" * N,
    "regex-classes": "/[" * (N // 2), "plus-literals": "'a'+" * (N // 4),
    "array-literals": "['a'," * (N // 5), "digits": "1," * (N // 2), "base64": "A" * N,
    "curl-urls": "curl http://x " * (N // 14), "requires": "require(" * (N // 8),
    "dns-lookups": "dns.lookup(" * (N // 11), "escapes": "\\u0041" * (N // 6),
    "templates": "${" * (N // 2), "backticks": "`" * N,
}
PATTERNS = {f"rule {r.id}": r.pattern for r in rules.RULES} | {
    f"{mod.__name__.rsplit('.', 1)[-1]}.{name}": value
    for mod in (source, reachability, rules)
    for name, value in vars(mod).items()
    if isinstance(value, re.Pattern) and name.isupper()
}
LIMIT_SECONDS = 1.0  # linear patterns take milliseconds; the old quadratic ones took tens of seconds


@pytest.mark.parametrize("name", sorted(PATTERNS))
def test_patterns_stay_fast_on_worst_case_input(name):
    pattern = PATTERNS[name]
    for label, text in WORST_CASE_INPUTS.items():
        start = time.perf_counter()
        for _ in pattern.finditer(text):
            pass
        assert time.perf_counter() - start < LIMIT_SECONDS, f"{name} is slow on {label}"


def test_comment_detector_stays_fast_on_worst_case_input():
    start = time.perf_counter()
    comment_spans("/[" * (N // 2))
    assert time.perf_counter() - start < LIMIT_SECONDS


def test_install_hook_with_huge_whitespace_stays_fast():
    start = time.perf_counter()
    entry_files({"scripts": {"postinstall": "node" + " " * 200_000 + "x.js"}}, {"x.js": b""})
    assert time.perf_counter() - start < LIMIT_SECONDS
