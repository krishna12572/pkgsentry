"""What every analyzer gets to look at."""

from __future__ import annotations

from dataclasses import dataclass, field

JS_EXTS = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts")
SCRIPT_EXTS = (".sh", ".bash", ".ps1", ".bat", ".cmd", ".py")
SKIP_SUFFIXES = (".d.ts", ".map", ".md", ".markdown", ".txt", ".json", ".lock")


@dataclass
class ScanContext:
    name: str
    version: str
    manifest: dict
    files: dict[str, bytes]
    version_meta: dict | None = None  # registry metadata for this version
    packument: dict | None = None  # full registry document (all versions)
    install_files: set[str] = field(default_factory=set)  # run by install hooks
    weekly_downloads: int | None = None
    provenance_repo: str | None = None  # source repo named in the npm provenance attestation

    def text_files(self):
        """Yield (path, text) for files worth reading as code."""
        for path, data in self.files.items():
            lower = path.lower()
            if lower.endswith(SKIP_SUFFIXES):
                continue
            is_code = lower.endswith(JS_EXTS + SCRIPT_EXTS)
            # extension-less files are scanned when they look like scripts (#!)
            looks_like_script = "." not in lower.rsplit("/", 1)[-1] and data.startswith(b"#!")
            if not is_code and path not in self.install_files and not looks_like_script:
                continue
            if b"\x00" in data[:4096]:
                continue  # binary, handled by the binary analyzer
            yield path, data.decode("utf-8", errors="replace")


def is_bundle(path: str, text: str) -> bool:
    """Minified or bundled output: dynamic APIs are normal there, so weak signals count less."""
    lower = path.lower()
    if ".min." in lower or "/dist/" in f"/{lower}" or "bundle" in lower or "/umd/" in f"/{lower}":
        return True
    lines = text.count("\n") + 1
    return len(text) > 20_000 and len(text) / lines > 400


def is_test_or_example(path: str) -> bool:
    p = f"/{path.lower()}"
    return any(seg in p for seg in ("/test/", "/tests/", "/__tests__/", "/spec/", "/example/",
                                    "/examples/", "/docs/", "/benchmark/", "/fixtures/"))
