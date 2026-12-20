"""Turn findings into one risk score and a verdict.

Single signals are weak: thousands of honest packages use child_process or
https. Malware is a *combination*: it runs at install time, reads credentials
AND talks to the network. Correlation rules look for those combinations and
add a finding that explains the chain, so the report says why, not just what.
"""

from __future__ import annotations

from .models import Category as C
from .models import Finding, Severity, Verdict

# Chance that one finding of this severity means real trouble.
WEIGHT = {Severity.INFO: 0.0, Severity.LOW: 0.04, Severity.MEDIUM: 0.12,
          Severity.HIGH: 0.35, Severity.CRITICAL: 0.9}
BLOCK_SCORE = 70
REVIEW_SCORE = 40


def _has(findings, *cats, min_sev=Severity.LOW, install=None) -> bool:
    return any(f.category in cats and f.severity >= min_sev
               and (install is None or f.install_time == install) for f in findings)


def _units(findings: list[Finding]) -> list[list[Finding]]:
    """Groups of findings that belong to the same running code: each file on its own,
    plus everything that runs at install time together (install code often spreads
    one attack over several files: one reads secrets, another sends them)."""
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        if f.file and f.file != "package.json":
            by_file.setdefault(f.file, []).append(f)
    units = list(by_file.values())
    install = [f for f in findings if f.install_time]
    if install:
        units.append(install)
    return units


def correlate(findings: list[Finding]) -> list[Finding]:
    out: list[Finding] = []
    units = _units(findings)
    install_hook = _has(findings, C.INSTALL, min_sev=Severity.MEDIUM)
    exfil_anywhere = _has(findings, C.EXFIL, min_sev=Severity.HIGH)
    creds_anywhere = _has(findings, C.CREDENTIALS, min_sev=Severity.MEDIUM)
    rules = {f.rule for f in findings}

    def unit_has(*need) -> bool:
        """Some unit contains every (categories, min_severity) requirement."""
        return any(all(_has(u, *cats, min_sev=sev) for cats, sev in need) for u in units)

    CRED = ((C.CREDENTIALS,), Severity.MEDIUM)
    CRED_ANY = ((C.CREDENTIALS,), Severity.LOW)
    NET = ((C.NETWORK, C.EXFIL), Severity.LOW)

    def add(rule, sev, msg):
        out.append(Finding(rule, C.CORRELATION, sev, msg))

    install_theft = install_hook and (
        any(all(_has(u, *c, min_sev=sv) for c, sv in (CRED, NET)) for u in units
            if u and all(f.install_time for f in u))
        or (exfil_anywhere and creds_anywhere and _has(findings, C.EXEC, C.NETWORK, C.EXFIL,
                                                         C.CREDENTIALS, install=True)))
    if install_theft:
        add("chain-install-credential-theft", Severity.CRITICAL,
            "install-time code reads credentials and sends network traffic: "
            "the pattern of credential-stealing malware")
    elif unit_has(CRED, NET) or (exfil_anywhere and creds_anywhere):
        add("chain-credential-exfiltration", Severity.HIGH,
            "the same code reads credentials and can send data over the network")
    if any({"dns-exfil"} <= {f.rule.removeprefix("hidden-") for f in u}
           and _has(u, C.RECON, C.CREDENTIALS) for u in units):
        add("chain-dns-beacon", Severity.HIGH,
            "sends machine, user or secret details out inside DNS lookups: the probe used in "
            "dependency-confusion attacks")
    if unit_has(((C.PROPAGATION,), Severity.LOW), CRED_ANY, NET):
        add("chain-worm", Severity.CRITICAL,
            "the same code steals tokens, talks to the network and publishes packages or "
            "edits CI workflows: self-spreading worm behaviour")
    if unit_has(((C.OBFUSCATION,), Severity.MEDIUM), ((C.EXEC, C.NETWORK, C.EXFIL, C.CREDENTIALS,
                                                       C.HIJACK), Severity.LOW)):
        add("chain-obfuscated-behaviour", Severity.HIGH,
            "obfuscated code that also runs commands, uses the network, reads secrets or hooks the browser")
    def base(rule: str) -> str:
        return rule.removeprefix("hidden-")

    if any({"wallet-address-list"} <= {base(f.rule) for f in u}
           and {base(f.rule) for f in u} & {"fetch-override", "wallet-hook"} for u in units):
        add("chain-wallet-drainer", Severity.CRITICAL,
            "hooks browser traffic or wallets and carries a list of wallet addresses: the pattern of "
            "crypto address-swapping malware")
    new_risky = any(f.new_in_release and f.severity >= Severity.HIGH and f.category in (
        C.CREDENTIALS, C.EXFIL, C.OBFUSCATION, C.HIJACK, C.PERSISTENCE, C.PROPAGATION, C.MINER)
        for f in findings)
    if new_risky and rules & {"provenance-dropped", "new-publisher", "provenance-repo-mismatch"}:
        add("chain-hijacked-release", Severity.CRITICAL,
            "risky code appeared in this release, and it was not published the usual way: "
            "looks like a hijacked maintainer account")
    if "install-hook-added" in rules and "new-publisher" in rules:
        add("chain-account-takeover", Severity.CRITICAL,
            "new install hook published by a first-time account: looks like a hijacked release")
    remote_exec = {"shell-download-exec", "powershell-download", "eval-decoded"}
    if install_hook and any(f.install_time and f.rule.removeprefix("hidden-").removeprefix("install-hook-")
                            in remote_exec for f in findings):
        add("chain-install-remote-exec", Severity.CRITICAL,
            "install hook downloads or decodes code and runs it")
    if _has(findings, C.TYPOSQUAT, min_sev=Severity.MEDIUM) and install_hook:
        add("chain-typosquat-install", Severity.HIGH,
            "imitates a popular name and runs code on install")
    if _has(findings, C.MINER, min_sev=Severity.HIGH) and (install_hook or _has(findings, C.NETWORK)):
        add("chain-cryptojacking", Severity.CRITICAL,
            "mining code that runs on install or connects out")
    return out


def score(findings: list[Finding]) -> int:
    """Noisy-OR over distinct rules, so 50 copies of one weak signal count once."""
    best: dict[str, Severity] = {}
    for f in findings:
        if f.severity > best.get(f.rule, -1):
            best[f.rule] = f.severity
    safe = 1.0
    for sev in best.values():
        safe *= 1 - WEIGHT[sev]
    return round(100 * (1 - safe))


def verdict(findings: list[Finding], value: int) -> str:
    top = max((f.severity for f in findings), default=Severity.INFO)
    if top >= Severity.CRITICAL or value >= BLOCK_SCORE:
        return Verdict.BLOCK
    if top >= Severity.HIGH or value >= REVIEW_SCORE:
        return Verdict.REVIEW
    return Verdict.OK
