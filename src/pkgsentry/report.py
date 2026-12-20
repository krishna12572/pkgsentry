"""Output formats: human-readable text, JSON, and SARIF for GitHub code scanning."""

from __future__ import annotations

import json
import os
import sys

from . import __version__
from .models import Report, Severity, Verdict

COLORS = {Severity.CRITICAL: "\033[1;41;97m", Severity.HIGH: "\033[1;31m",
          Severity.MEDIUM: "\033[33m", Severity.LOW: "\033[36m", Severity.INFO: "\033[2m"}
VERDICT_COLORS = {Verdict.BLOCK: "\033[1;41;97m", Verdict.REVIEW: "\033[1;43;30m",
                  Verdict.OK: "\033[1;42;30m"}
RESET = "\033[0m"


def use_color(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ


def render_text(reports: list[Report], min_severity: Severity = Severity.LOW,
                color: bool = False) -> str:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    lines: list[str] = []
    for r in reports:
        if r.error:
            lines.append(f"{c(VERDICT_COLORS[Verdict.REVIEW], ' ERROR ')} {r.spec}: {r.error}")
            lines.append("")
            continue
        shown = [f for f in r.findings if f.severity >= min_severity]
        badge = c(VERDICT_COLORS[r.verdict], f" {r.verdict.upper()} ")
        lines.append(f"{badge} {r.spec}  risk {r.score}/100  ({len(r.findings)} findings, "
                     f"{len(shown)} shown)")
        for f in shown:
            sev = c(COLORS[f.severity], f"{str(f.severity).upper():8}")
            tag = (" [install-time]" if f.install_time else "") + (
                " [new in this release]" if f.new_in_release else "")
            lines.append(f"  {sev} {f.message}{tag}  ({f.rule})")
            where = f.file or ""
            if f.line:
                where += f":{f.line}"
            if where or f.evidence:
                detail = "  ".join(x for x in (where, f.evidence and f"`{f.evidence}`") if x)
                lines.append(f"           {c(COLORS[Severity.INFO], detail)}")
        lines.append("")
    if len(reports) > 1:
        counts = {v: sum(r.verdict == v and not r.error for r in reports)
                  for v in (Verdict.BLOCK, Verdict.REVIEW, Verdict.OK)}
        errors = sum(bool(r.error) for r in reports)
        lines.append(f"Scanned {len(reports)} packages: {counts[Verdict.BLOCK]} block, "
                     f"{counts[Verdict.REVIEW]} review, {counts[Verdict.OK]} ok"
                     + (f", {errors} errors" if errors else ""))
    return "\n".join(lines).rstrip() + "\n"


def render_json(reports: list[Report]) -> str:
    return json.dumps({"tool": "pkgsentry", "version": __version__,
                       "reports": [r.to_dict() for r in reports]}, indent=2) + "\n"


SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
               Severity.LOW: "note", Severity.INFO: "note"}
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                     Severity.LOW: "3.0", Severity.INFO: "0.0"}


def render_sarif(reports: list[Report], anchor_file: str | None = None,
                 min_severity: Severity = Severity.LOW) -> str:
    """SARIF 2.1.0. `anchor_file` (e.g. package-lock.json) is where GitHub shows alerts,
    since the package's own files are not in your repository."""
    rules: dict[str, dict] = {}
    results = []
    for r in reports:
        for f in r.findings:
            if f.severity < min_severity:
                continue
            rule = rules.setdefault(f.rule, {
                "id": f.rule, "name": f.rule,
                "shortDescription": {"text": f.message[:120]},
                "properties": {"tags": ["security", "supply-chain", f.category],
                               "security-severity": SECURITY_SEVERITY[f.severity]},
            })
            if float(SECURITY_SEVERITY[f.severity]) > float(rule["properties"]["security-severity"]):
                rule["properties"]["security-severity"] = SECURITY_SEVERITY[f.severity]
            where = f" in {f.file}" + (f":{f.line}" if f.line else "") if f.file else ""
            uri = anchor_file or f"npm/{r.name}@{r.version}/{f.file or 'package.json'}"
            location: dict[str, dict] = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
            if not anchor_file and f.line:
                location["physicalLocation"]["region"] = {"startLine": f.line}
            results.append({
                "ruleId": f.rule,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"{r.spec}: {f.message}{where}"
                                    + (f" — `{f.evidence}`" if f.evidence else "")},
                "locations": [location],
                "partialFingerprints": {"pkgsentry/v1": f"{r.spec}|{f.rule}|{f.file}|{f.line}"},
                "properties": {"package": r.name, "version": r.version, "risk_score": r.score,
                               "verdict": r.verdict, "install_time": f.install_time,
                               "new_in_release": f.new_in_release},
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "pkgsentry", "version": __version__,
                                "informationUri": "https://github.com/krishna12572/pkgsentry",
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"


def write(text: str, path: str | None) -> None:
    if path in (None, "-"):
        sys.stdout.write(text)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
