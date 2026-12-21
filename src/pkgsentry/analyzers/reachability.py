"""Which files run during `npm install`?

Most malware does its work in an install hook, because that runs automatically
on every developer laptop and CI machine that installs the package, before any
code imports it. We follow the hook commands to the files they run, then follow
relative require()/import statements, so code reached at install time can be
weighted more heavily than the same code in a library function nobody calls.
"""

from __future__ import annotations

import posixpath
import re

INSTALL_HOOKS = ("preinstall", "install", "postinstall")
RUNNABLE_EXTS = (".js", ".cjs", ".mjs", ".ts", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".py")

# Split on the operators alone and strip whitespace afterwards: a pattern with \s* on
# both sides rescans a long run of spaces from every position (quadratic time).
_SPLIT = re.compile(r"&&|\|\||;|\|")
_REQUIRE = re.compile(
    r"""(?:require\s*\(\s*|import\s*\(\s*|\bfrom\s+|\bimport\s+)['"](\.{1,2}/[^'"]+)['"]"""
)


def _resolve(base_dir: str, target: str, files: dict[str, bytes]) -> str | None:
    path = posixpath.normpath(posixpath.join(base_dir, target))
    if path.startswith("../"):
        return None
    for cand in (path, *(path + e for e in (".js", ".cjs", ".mjs", ".ts", ".json")),
                 path + "/index.js", path + "/index.cjs", path + "/index.mjs"):
        if cand in files:
            return cand
    return None


def hook_commands(manifest: dict) -> dict[str, str]:
    scripts = manifest.get("scripts")
    if not isinstance(scripts, dict):
        return {}
    return {h: str(scripts[h]) for h in INSTALL_HOOKS if h in scripts and str(scripts[h]).strip()}


def entry_files(manifest: dict, files: dict[str, bytes]) -> set[str]:
    entries: set[str] = set()
    for cmd in hook_commands(manifest).values():
        # inline code such as: node -e "require('./postinstall')"
        for m in _REQUIRE.finditer(cmd):
            hit = _resolve("", m.group(1), files)
            if hit:
                entries.add(hit)
        for part in _SPLIT.split(cmd):
            for tok in part.split():
                tok = tok.strip("'\"`")
                if not tok or tok.startswith("-") or "=" in tok:
                    continue
                hit = _resolve("", tok if tok.startswith(".") else "./" + tok, files)
                if hit and (hit.endswith(RUNNABLE_EXTS) or "." not in hit.rsplit("/", 1)[-1]
                            or files[hit][:4] in (b"\x7fELF",) or files[hit][:2] in (b"MZ", b"#!")):
                    entries.add(hit)
    return entries


def install_reachable(manifest: dict, files: dict[str, bytes], limit: int = 500) -> set[str]:
    seen: set[str] = set()
    queue = list(entry_files(manifest, files))
    while queue and len(seen) < limit:
        path = queue.pop()
        if path in seen:
            continue
        seen.add(path)
        if not path.endswith((".js", ".cjs", ".mjs", ".ts")):
            continue
        text = files[path].decode("utf-8", errors="replace")
        base = posixpath.dirname(path)
        for m in _REQUIRE.finditer(text):
            dep = _resolve(base, m.group(1), files)
            if dep and dep not in seen:
                queue.append(dep)
    return seen
