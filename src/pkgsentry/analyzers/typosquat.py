"""Names chosen to be mistaken for popular packages (crossenv vs cross-env)."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources

from ..context import ScanContext
from ..models import Category, Finding, Severity

# Real, popular packages whose names sit one edit away from another popular name.
KNOWN_LEGIT = {"preact", "reacts", "chai", "chalk", "ora", "ws", "pg", "mz", "qs", "jsdom",
               "nock", "mocha", "rimraf", "yarn", "npx", "nyc", "got", "ky", "co", "he"}
SUFFIXES = ("js", "-js", ".js", "-node", "node", "-cli")
PREFIXES = ("node-", "js-")


@lru_cache(maxsize=1)
def popular() -> frozenset[str]:
    text = resources.files("pkgsentry.data").joinpath("popular_npm.txt").read_text()
    return frozenset(l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#"))


def _norm(name: str) -> str:
    return name.lower().replace("-", "").replace("_", "").replace(".", "")


def distance(a: str, b: str, cap: int = 2) -> int:
    """Damerau-Levenshtein (optimal string alignment), stopping early past `cap`."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2: list[int] | None = None
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = ca != cb
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]


def candidates(name: str) -> list[tuple[str, str]]:
    """Popular packages this name could be imitating, with the reason."""
    if name.startswith("@"):
        return []  # scoped names belong to an owner; squatting there is a different attack
    pop = popular()
    if name in pop or name in KNOWN_LEGIT:
        return []
    hits: list[tuple[str, str]] = []
    n = _norm(name)
    for target in pop:
        if target.startswith("@"):
            continue
        if _norm(target) == n:
            hits.append((target, "same letters with different punctuation"))
            continue
        for s in SUFFIXES:
            if name == target + s:
                hits.append((target, f"popular name plus '{s}'"))
        for p in PREFIXES:
            if name == p + target:
                hits.append((target, f"popular name with '{p}' added"))
        if len(target) >= 5 and distance(name, target, 1) == 1:
            hits.append((target, "one typo away"))
    return hits


def analyze(ctx: ScanContext) -> list[Finding]:
    out: list[Finding] = []
    for target, why in candidates(ctx.name)[:3]:
        sev = Severity.HIGH if why.startswith("same letters") else Severity.MEDIUM
        if ctx.weekly_downloads is not None and ctx.weekly_downloads > 100_000:
            sev = Severity.INFO  # widely used in its own right
        out.append(Finding("typosquat", Category.TYPOSQUAT, sev,
                           f"name looks like the popular package '{target}' ({why})",
                           evidence=f"{ctx.name} ~ {target}"))
    return out
