"""Evasion techniques: code written so that simple text searches miss it.

Fixtures are inert fragments (see conftest.py) and never executed.
"""

from conftest import manifest

from pkgsentry.analyzers.source import fold_strings
from pkgsentry.models import Severity, Verdict


def rules(report):
    return {f.rule for f in report.findings}


# --- string splitting ----------------------------------------------------------

def test_fold_joins_concatenated_literals_and_keeps_line_numbers():
    text = "a = require('chi' +\n  'ld_' + \"process\");\nb = 1;\n"
    folded = fold_strings(text)
    assert "'child_process'" in folded
    assert folded.count("\n") == text.count("\n")
    assert folded.splitlines()[2] == "b = 1;"


def test_fold_joins_array_join():
    assert fold_strings("p = ['.s', 'sh/', 'conf'].join('');") == "p = '.ssh/conf';"


def test_fold_leaves_real_code_alone():
    assert fold_strings("x = 'a' + name + 'c'; y = ['a', 'b'].join(',');") is None
    assert fold_strings("const s = 'plain';") is None


def test_split_require_is_found_and_flagged(scan):
    r = scan({"package.json": manifest(main="i.js"),
              "i.js": "// INERT FIXTURE\nconst cp = require('child_' + 'process');\n"})
    hit = next(f for f in r.findings if f.rule == "child-process")
    assert hit.line == 2 and hit.severity == Severity.MEDIUM  # LOW, raised for hiding
    assert "split-string-evasion" in rules(r)


def test_split_strings_in_install_hook_are_blocked(scan):
    r = scan({"package.json": manifest(scripts={"postinstall": "node i.js"}),
              "i.js": ("// INERT FIXTURE\n"
                       "const k = read(['.s', 'sh/', 'id_', 'rs', 'a'].join(''));\n"
                       "const u = 'https://disc' + 'ord.com/api/web' + 'hooks/000/FAKE';\n")})
    assert {"credential-path", "exfil-endpoint", "split-string-evasion"} <= rules(r)
    assert r.verdict == Verdict.BLOCK


def test_ordinary_concatenation_is_ok(scan):
    r = scan({"package.json": manifest(main="i.js"),
              "i.js": "module.exports = (n) => 'Hello, ' + n + '!' + ' Welcome' + ' back';\n"})
    assert r.verdict == Verdict.OK and "split-string-evasion" not in rules(r)
