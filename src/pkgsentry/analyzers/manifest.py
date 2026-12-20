"""Checks on package.json: install hooks, odd dependencies, suspicious versions."""

from __future__ import annotations

import re

from ..context import ScanContext
from ..models import Category, Finding, Severity
from .reachability import hook_commands
from .rules import BENIGN_HOOKS, RULES

INLINE_CODE = re.compile(r"\bnode\s+(?:-e|--eval|-p|--print)\b|\bpython3?\s+-c\b|\bbash\s+-c\b|\bsh\s+-c\b")
NON_REGISTRY_DEP = re.compile(r"^(?:https?:|git(?:\+\w+)?:|github:|gitlab:|bitbucket:|gist:|file:|link:|[\w.-]+/[\w.-]+(?:#.*)?$)")
HOOK_RULES = [r for r in RULES if r.id in (
    "shell-download-exec", "powershell-download", "exfil-endpoint", "raw-ip-url",
    "credential-path", "browser-wallet-data", "env-harvest", "cryptominer", "persistence")]


def analyze(ctx: ScanContext) -> list[Finding]:
    out: list[Finding] = []
    m = ctx.manifest

    for hook, cmd in hook_commands(m).items():
        if BENIGN_HOOKS.match(cmd):
            out.append(Finding("install-hook-native-build", Category.INSTALL, Severity.INFO,
                               f"'{hook}' runs a standard native-build or git-hook tool",
                               file="package.json", evidence=f'"{hook}": "{cmd}"'[:200]))
            continue
        out.append(Finding("install-hook", Category.INSTALL, Severity.MEDIUM,
                           f"'{hook}' script runs automatically on every `npm install`",
                           file="package.json", evidence=f'"{hook}": "{cmd}"'[:200]))
        if INLINE_CODE.search(cmd):
            out.append(Finding("install-hook-inline-code", Category.EXEC, Severity.MEDIUM,
                               f"'{hook}' runs inline code passed on the command line",
                               file="package.json", evidence=cmd[:200], install_time=True))
        for rule in HOOK_RULES:
            if rule.pattern.search(cmd):
                out.append(Finding(f"install-hook-{rule.id}", rule.category,
                                   rule.severity.bump(), f"'{hook}' script {rule.message}",
                                   file="package.json", evidence=cmd[:200], install_time=True))

    if "binding.gyp" in ctx.files and not hook_commands(m):
        out.append(Finding("implicit-native-build", Category.INSTALL, Severity.INFO,
                           "has binding.gyp, so npm compiles native code on install",
                           file="binding.gyp"))

    # npm replaces confirmed malware with a placeholder.
    desc = str(m.get("description") or "")
    if ctx.version.endswith("-security") or "security holding package" in desc.lower():
        out.append(Finding("npm-security-holding", Category.METADATA, Severity.CRITICAL,
                           "npm has already removed this package for security reasons",
                           file="package.json", evidence=desc[:200]))

    major = str(ctx.version).split(".", 1)[0]
    if major.isdigit() and int(major) >= 90 and not ctx.name.startswith("@"):
        out.append(Finding("dependency-confusion-version", Category.METADATA, Severity.MEDIUM,
                           f"version {ctx.version} is unusually high; attackers use versions like "
                           "99.x so their public package beats a company's private one",
                           file="package.json"))

    for field in ("dependencies", "optionalDependencies"):
        deps = m.get(field)
        if not isinstance(deps, dict):
            continue
        for dep, spec in deps.items():
            spec = str(spec)
            if NON_REGISTRY_DEP.match(spec) and not spec.startswith("npm:"):
                out.append(Finding("non-registry-dependency", Category.METADATA, Severity.MEDIUM,
                                   f"dependency '{dep}' comes from outside the npm registry, "
                                   "so it skips registry checks and can change at any time",
                                   file="package.json", evidence=f'"{dep}": "{spec}"'[:200]))
    return out
