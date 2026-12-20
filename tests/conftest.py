"""Test helpers: build npm-style tarballs in memory.

The "malicious" fixtures in these tests are INERT. They are fragments that
reproduce the *patterns* of real attacks (paths, endpoints, API calls) so the
detectors have something to match, but they are not wired into working programs,
use fake webhook IDs and reserved domains, and are never executed by anything.
"""

from __future__ import annotations

import io
import json
import tarfile

import pytest

from pkgsentry.extract import read_tarball
from pkgsentry.scanner import analyze_files


def make_tarball(files: dict[str, str | bytes], top: str = "package") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path, content in files.items():
            data = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(f"{top}/{path}" if top else path)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def manifest(name: str = "demo-pkg", version: str = "1.0.0", **extra) -> str:
    return json.dumps({"name": name, "version": version, "description": "test fixture",
                       "repository": "https://github.com/example/demo", **extra})


@pytest.fixture
def scan():
    def _scan(files: dict[str, str | bytes], **kwargs):
        return analyze_files(read_tarball(make_tarball(files)), **kwargs)
    return _scan
