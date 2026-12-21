"""The archive unpacker handles hostile input, so every refusal path is tested."""

import io
import os
import tarfile

import pytest
from conftest import make_tarball

from pkgsentry import extract
from pkgsentry.extract import ExtractError, read_directory, read_tarball

GOOD = make_tarball({"package.json": "{}", "index.js": "x" * 50_000, "blob.bin": os.urandom(150_000)})


def rules(out):
    return [f.rule for f in out.findings]


def _tar_with(*members: tuple[tarfile.TarInfo, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for info, data in members:
            tf.addfile(info, io.BytesIO(data) if data else None)
    return buf.getvalue()


def _info(name: str, size: int = 0, type_: bytes = tarfile.REGTYPE, link: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size, info.type, info.linkname = size, type_, link
    return info


# --- gzip layer ---------------------------------------------------------------

def test_intact_archive_has_no_findings():
    out = read_tarball(GOOD)
    assert set(out.files) == {"package.json", "index.js", "blob.bin"}
    assert out.findings == []


@pytest.mark.parametrize("label,damaged", [
    ("cut in half", GOOD[: len(GOOD) // 2]),
    ("trailer cut off", GOOD[:-10]),  # tarfile alone would accept this silently
    ("checksum altered", GOOD[:-8] + b"\0\0\0\0" + GOOD[-4:]),
])
def test_damaged_gzip_is_reported_and_readable_part_scanned(label, damaged):
    out = read_tarball(damaged)
    assert rules(out) == ["archive-corrupt"], label
    assert "package.json" in out.files


def test_data_after_the_archive_is_reported():
    out = read_tarball(GOOD + b"HIDDEN PAYLOAD")
    assert rules(out) == ["archive-trailing-data"]


def test_decompression_bomb_is_cut_off(monkeypatch):
    monkeypatch.setattr(extract, "MAX_TOTAL_BYTES", 100_000)
    bomb = make_tarball({"package.json": "{}", "zeros.js": "\0" * 5_000_000})
    assert len(bomb) < 20_000  # tiny on disk, 5 MB unpacked
    out = read_tarball(bomb)
    assert "archive-too-large" in rules(out)


def test_not_an_archive():
    with pytest.raises(ExtractError):
        read_tarball(b"definitely not gzip")


# --- tar layer ------------------------------------------------------------------

def test_empty_file_is_read():
    out = read_tarball(_tar_with((_info("package/empty.js"), b"")))
    assert out.files == {"empty.js": b""}


def test_device_file_is_refused():
    out = read_tarball(_tar_with((_info("package/dev", type_=tarfile.CHRTYPE), b"")))
    assert not out.files and rules(out) == ["archive-special-file"]


def test_hard_link_is_not_followed():
    out = read_tarball(_tar_with((_info("package/x", type_=tarfile.LNKTYPE, link="/etc/passwd"), b"")))
    assert not out.files and rules(out) == ["archive-link"]


@pytest.mark.parametrize("name", [
    "/etc/cron.d/x", "C:/Windows/x.dll", "package/../../x",
    "package/C:/Windows/x.dll",   # drive path that appeared once 'package/' was dropped
    "x\\C:/Windows/x.dll",        # the same, written with a backslash
    "package//etc/passwd",        # empty segment: normalises to 'package/etc/passwd', which is fine
])
def test_paths_outside_the_package_are_refused(name):
    out = read_tarball(_tar_with((_info(name, 1), b"x")))
    if name == "package//etc/passwd":
        assert set(out.files) == {"etc/passwd"}  # inside the package: allowed
        return
    assert not out.files and rules(out) == ["archive-path-traversal"]


def test_large_files_are_listed_not_read(monkeypatch):
    monkeypatch.setattr(extract, "MAX_FILE_BYTES", 1000)
    out = read_tarball(make_tarball({"package.json": "{}", "huge.js": "y" * 5000}))
    assert "huge.js" not in out.files and out.skipped == ["huge.js"]


def test_too_many_entries(monkeypatch):
    monkeypatch.setattr(extract, "MAX_FILES", 3)
    out = read_tarball(make_tarball({f"f{i}.js": "1" for i in range(10)}))
    assert len(out.files) == 3 and "archive-too-many-files" in rules(out)


# --- unpacked folders ------------------------------------------------------------

def test_directory_scan(tmp_path):
    (tmp_path / "package.json").write_text("{}")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "a.js").write_text("1")
    (tmp_path / "node_modules" / "dep").mkdir(parents=True)
    (tmp_path / "node_modules" / "dep" / "b.js").write_text("2")
    (tmp_path / "link.js").symlink_to(tmp_path / "lib" / "a.js")
    out = read_directory(str(tmp_path))
    assert set(out.files) == {"package.json", "lib/a.js"}  # node_modules skipped
    assert rules(out) == ["archive-link"]  # symlink reported, not followed
