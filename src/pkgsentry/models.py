"""Core data types: severities, findings and scan reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(
                f"unknown severity {value!r} (use one of: {', '.join(str(s) for s in cls)})"
            ) from None

    def bump(self, steps: int = 1) -> Severity:
        return Severity(min(Severity.CRITICAL, self + steps))


class Category:
    """Finding categories. Correlation rules in scoring.py combine them."""

    INSTALL = "install-hook"
    EXEC = "exec"
    NETWORK = "network"
    EXFIL = "exfiltration"
    CREDENTIALS = "credential-access"
    RECON = "reconnaissance"
    PERSISTENCE = "persistence"
    PROPAGATION = "propagation"
    OBFUSCATION = "obfuscation"
    TYPOSQUAT = "typosquat"
    METADATA = "metadata"
    BINARY = "binary"
    ARCHIVE = "archive"
    MINER = "cryptominer"
    HIJACK = "browser-hijack"
    PROVENANCE = "provenance"
    CORRELATION = "correlation"


@dataclass(frozen=True)
class Finding:
    rule: str
    category: str
    severity: Severity
    message: str
    file: str | None = None
    line: int | None = None
    evidence: str | None = None
    install_time: bool = False  # code reachable from an npm install hook
    new_in_release: bool = False  # not present in the previous release
    snippet: str | None = None  # exact matched text: identifies the finding across releases

    def to_dict(self) -> dict:
        d: dict[str, object] = {
            "rule": self.rule,
            "category": self.category,
            "severity": str(self.severity),
            "message": self.message,
        }
        if self.file is not None:
            d["file"] = self.file
        if self.line is not None:
            d["line"] = self.line
        if self.evidence is not None:
            d["evidence"] = self.evidence
        if self.install_time:
            d["install_time"] = True
        if self.new_in_release:
            d["new_in_release"] = True
        return d


class Verdict:
    OK = "ok"
    REVIEW = "review"
    BLOCK = "block"


@dataclass
class Report:
    name: str
    version: str
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    verdict: str = Verdict.OK
    source: str = "registry"  # registry | tarball | directory
    error: str | None = None

    @property
    def max_severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    @property
    def spec(self) -> str:
        return f"{self.name}@{self.version}"

    def to_dict(self) -> dict:
        d = {
            "package": self.name,
            "version": self.version,
            "source": self.source,
            "score": self.score,
            "verdict": self.verdict,
            "max_severity": str(self.max_severity),
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.error:
            d["error"] = self.error
        return d
