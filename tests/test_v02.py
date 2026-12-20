"""v0.2: browser/wallet hijacking, release diffing and provenance.

The hijack fixture follows the *pattern* of the September 2025 chalk/debug
compromise: a trusted library's patch release gains obfuscated browser code that
hooks web traffic and crypto wallets and carries a list of attacker addresses.
It is an inert fragment: the addresses are SHA-1 hashes of counters (not real
wallets), nothing is wired together, and nothing is ever executed.
"""

import hashlib

import pytest
from conftest import make_tarball, manifest

from pkgsentry.analyzers import metadata
from pkgsentry.context import ScanContext
from pkgsentry.extract import read_tarball
from pkgsentry.models import Severity, Verdict
from pkgsentry.registry import normalize_repo
from pkgsentry.scanner import scan_tarball

LIBRARY = "module.exports = function color(s) { return '\\u001b[31m' + s + '\\u001b[39m'; };\n"
FAKE_ADDRESSES = ["0x" + hashlib.sha1(f"inert-{i}".encode()).hexdigest() for i in range(30)]
INJECTED = (
    "// INERT FIXTURE: unconnected fragments, never executed\n"
    + " ".join(f"var _0x{i:04x}={i};" for i in range(30)) + "\n"
    + "const _0xlist = " + repr(FAKE_ADDRESSES) + ";\n"
    + "if (typeof window != 'undefined') { window.fetch = _0xwrap(window.fetch); }\n"
    + "if (window.ethereum) { window.ethereum.request = _0xswap; }\n"
)


def rules(report):
    return {f.rule for f in report.findings}


def pkg(files):
    return read_tarball(make_tarball(files))


OLD = {"package.json": manifest(name="colorlib", version="5.6.0", main="index.js"), "index.js": LIBRARY}
NEW = {"package.json": manifest(name="colorlib", version="5.6.1", main="index.js"),
       "index.js": LIBRARY + INJECTED}


def test_chalk_style_hijack_is_blocked_and_marked_new(scan):
    r = scan(NEW, previous=pkg(OLD), previous_version="5.6.0")
    assert r.verdict == Verdict.BLOCK
    assert {"chain-wallet-drainer", "fetch-override", "wallet-address-list", "release-diff"} <= rules(r)
    new = {f.rule for f in r.findings if f.new_in_release}
    assert {"fetch-override", "wallet-hook", "wallet-address-list", "obfuscator-identifiers"} <= new
    # no install hook involved: this is the attack class v0.1 missed
    assert not any(f.install_time for f in r.findings)


def test_drainer_pattern_blocks_even_without_a_previous_release(scan):
    r = scan(NEW)
    assert r.verdict == Verdict.BLOCK
    assert "chain-wallet-drainer" in rules(r)


def test_unchanged_code_is_not_new(scan):
    files = {"package.json": manifest(main="i.js"), "i.js": "const p = join(home, '.ssh/config');\n"}
    r = scan(files, previous=pkg(files))
    assert not any(f.new_in_release for f in r.findings)
    hit = next(f for f in r.findings if f.rule == "credential-path")
    assert hit.severity == Severity.MEDIUM  # not escalated


def test_new_risky_code_is_escalated(scan):
    old = {"package.json": manifest(main="i.js"), "i.js": "module.exports = 1;\n"}
    new = {"package.json": manifest(main="i.js"), "i.js": "const p = join(home, '.ssh/config');\n"}
    r = scan(new, previous=pkg(old))
    hit = next(f for f in r.findings if f.rule == "credential-path")
    assert hit.new_in_release and hit.severity == Severity.HIGH


def test_new_weak_behaviour_is_marked_but_not_escalated(scan):
    old = {"package.json": manifest(main="i.js"), "i.js": "module.exports = 1;\n"}
    new = {"package.json": manifest(main="i.js"), "i.js": "const https = require('https');\n"}
    r = scan(new, previous=pkg(old))
    hit = next(f for f in r.findings if f.rule == "network-module")
    assert hit.new_in_release and hit.severity == Severity.LOW
    assert r.verdict == Verdict.OK


def test_fetch_polyfill_alone_is_ok(scan):
    r = scan({"package.json": manifest(main="p.js"),
              "p.js": "if (!self.fetch) { self.fetch = fetchPolyfill; }\n"})
    assert "fetch-override" in rules(r)
    assert r.verdict == Verdict.OK


def test_a_few_addresses_are_not_a_list(scan):
    r = scan({"package.json": manifest(main="c.js"),
              "c.js": "export const CONTRACTS = " + repr(FAKE_ADDRESSES[:5]) + ";\n"})
    assert "wallet-address-list" not in rules(r)


# --- provenance -------------------------------------------------------------

PROV = {"attestations": {"url": "x", "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}}
CI_USER = {"name": "GitHub Actions", "trustedPublisher": {"id": "github"}}


def _ctx(cur_meta, repo_field="https://github.com/example/lib", provenance_repo=None):
    return ScanContext("lib", "1.0.4", {"repository": repo_field}, {}, version_meta=cur_meta,
                       provenance_repo=provenance_repo)


def test_provenance_dropped():
    prev = {"dist": PROV, "_npmUser": CI_USER}
    cur = {"dist": {}, "_npmUser": {"name": "someone"}}
    found = metadata.provenance_findings(_ctx(cur), prev)
    assert [f.rule for f in found] == ["provenance-dropped"]
    assert "npm provenance and trusted publishing" in found[0].message


def test_provenance_kept_is_fine():
    meta = {"dist": PROV, "_npmUser": CI_USER}
    found = metadata.provenance_findings(_ctx(meta, provenance_repo="github.com/example/lib"), meta)
    assert [f.rule for f in found] == ["provenance-ok"]


def test_provenance_repo_mismatch():
    meta = {"dist": PROV}
    found = metadata.provenance_findings(_ctx(meta, provenance_repo="github.com/attacker/lib-fork"), None)
    assert [f.rule for f in found] == ["provenance-repo-mismatch"]


def _packument():
    versions = {}
    for i in range(5):
        v = f"1.0.{i}"
        versions[v] = {"version": v, "dist": PROV, "_npmUser": CI_USER,
                       "repository": "https://github.com/example/lib"}
    versions["1.0.4"] = {"version": "1.0.4", "dist": {}, "_npmUser": {"name": "someone"}}
    times = {v: f"2025-0{i + 1}-01T00:00:00Z" for i, v in enumerate(versions)}
    times["created"] = "2025-01-01T00:00:00Z"
    return {"name": "lib", "versions": versions, "time": times,
            "repository": "https://github.com/example/lib"}


def test_hijacked_release_chain(scan):
    p = _packument()
    old = {"package.json": manifest(name="lib", version="1.0.3", main="i.js"), "i.js": "module.exports=1;\n"}
    new = {"package.json": manifest(name="lib", version="1.0.4", main="i.js"),
           "i.js": "const env = JSON.stringify(process.env);\nconst k = read('.ssh/id_rsa');\n"}
    r = scan(new, name="lib", version="1.0.4", version_meta=p["versions"]["1.0.4"], packument=p,
             previous=pkg(old), previous_version="1.0.3", previous_meta=p["versions"]["1.0.3"])
    assert {"provenance-dropped", "chain-hijacked-release"} <= rules(r)
    assert r.verdict == Verdict.BLOCK


@pytest.mark.parametrize("raw,expected", [
    ("git+https://github.com/Foo/bar.git", "github.com/foo/bar"),
    ("github:foo/bar", "github.com/foo/bar"),
    ("foo/bar", "github.com/foo/bar"),
    ({"url": "git@github.com:foo/bar.git", "directory": "packages/x"}, "github.com/foo/bar"),
    ("https://github.com/vitejs/vite/tree/main/packages/vite", "github.com/vitejs/vite"),
    (None, None),
])
def test_normalize_repo(raw, expected):
    assert normalize_repo(raw) == expected


def test_cli_style_tarball_diff(tmp_path):
    old, new = tmp_path / "old.tgz", tmp_path / "new.tgz"
    old.write_bytes(make_tarball(OLD))
    new.write_bytes(make_tarball(NEW))
    r = scan_tarball(str(new), against=str(old))
    assert r.verdict == Verdict.BLOCK
    assert any(f.rule == "release-diff" and "5.6.0" in f.message for f in r.findings)
