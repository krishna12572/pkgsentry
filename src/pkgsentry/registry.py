"""Talking to the npm registry: metadata, version resolution, verified downloads.

Only the Python standard library is used, so pkgsentry itself adds nothing to
your supply chain. Proxies are honoured through the usual HTTPS_PROXY variables.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from functools import lru_cache

DEFAULT_REGISTRY = "https://registry.npmjs.org"
DOWNLOADS_API = "https://api.npmjs.org/downloads/point/last-week"
USER_AGENT = "pkgsentry (+https://github.com/krishna12572/pkgsentry)"
MAX_TARBALL_BYTES = 50 * 1024 * 1024  # refuse anything larger than 50 MB
TIMEOUT = 30


class RegistryError(Exception):
    pass


def registry_url() -> str:
    return os.environ.get("PKGSENTRY_REGISTRY", DEFAULT_REGISTRY).rstrip("/")


def _get(url: str, limit: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = resp.read(limit + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise RegistryError(f"not found: {url}") from None
        raise RegistryError(f"HTTP {e.code} for {url}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise RegistryError(f"cannot reach {url}: {e}") from None
    if len(data) > limit:
        raise RegistryError(f"response from {url} is larger than {limit} bytes")
    return data


def validate_name(name: str) -> None:
    """Reject names that could not be npm packages (and could break the URL)."""
    if not name or len(name) > 214 or name != name.strip():
        raise RegistryError(f"invalid package name: {name!r}")
    bare = name.removeprefix("@")
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~/")
    if not set(bare) <= allowed or bare.count("/") > (1 if name.startswith("@") else 0):
        raise RegistryError(f"invalid package name: {name!r}")
    if ".." in name.split("/"):
        raise RegistryError(f"invalid package name: {name!r}")


def split_spec(spec: str) -> tuple[str, str | None]:
    """'lodash@4.17.21' -> ('lodash', '4.17.21'); '@a/b' -> ('@a/b', None)."""
    at = spec.rfind("@")
    if at > 0:
        return spec[:at], spec[at + 1 :] or None
    return spec, None


@lru_cache(maxsize=32)
def fetch_packument(name: str) -> dict:
    """Full registry document for a package (cached: lockfiles often hold several versions)."""
    validate_name(name)
    quoted = urllib.parse.quote(name, safe="@")  # scoped: @scope%2fname
    data = _get(f"{registry_url()}/{quoted}", limit=200 * 1024 * 1024)
    try:
        return json.loads(data)
    except json.JSONDecodeError as e:
        raise RegistryError(f"invalid JSON from registry for {name}: {e}") from None


def resolve_version(packument: dict, wanted: str | None) -> str:
    """Exact versions and dist-tags only. Ranges belong in a lockfile, not a scan."""
    tags = packument.get("dist-tags") or {}
    versions = packument.get("versions") or {}
    if wanted is None:
        wanted = "latest"
    if wanted in tags:
        return tags[wanted]
    if wanted in versions:
        return wanted
    raise RegistryError(
        f"{packument.get('name')}: version {wanted!r} not found "
        f"(give an exact version or a dist-tag such as 'latest')"
    )


def verify_integrity(data: bytes, dist: dict) -> None:
    """Check the tarball against the registry's SRI hash (sha512) or legacy sha1."""
    integrity = dist.get("integrity")
    if integrity:
        for entry in integrity.split():
            algo, _, b64 = entry.partition("-")
            if algo in ("sha512", "sha384", "sha256"):
                digest = base64.b64encode(hashlib.new(algo, data).digest()).decode()
                if digest != b64:
                    raise RegistryError(f"integrity check failed ({algo}): tarball was modified")
                return
    shasum = dist.get("shasum")
    if shasum:
        if hashlib.sha1(data).hexdigest() != shasum:
            raise RegistryError("integrity check failed (sha1): tarball was modified")
        return
    raise RegistryError("registry gave no integrity hash; refusing unverified tarball")


def download_tarball(version_meta: dict) -> bytes:
    dist = version_meta.get("dist") or {}
    url = dist.get("tarball")
    if not url or not url.startswith("https://"):
        raise RegistryError(f"no HTTPS tarball URL in registry metadata: {url!r}")
    data = _get(url, limit=MAX_TARBALL_BYTES)
    verify_integrity(data, dist)
    return data


def normalize_repo(value) -> str | None:
    """'git+https://github.com/Foo/bar.git', 'github:foo/bar', {'url': ...} -> 'github.com/foo/bar'."""
    if isinstance(value, dict):
        value = value.get("url")
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip().lower()
    for prefix in ("git+", "git://", "ssh://", "https://", "http://", "git@"):
        v = v.removeprefix(prefix)
    v = v.replace("github.com:", "github.com/")
    if v.startswith("github:"):
        v = "github.com/" + v[len("github:"):]
    elif v.count("/") == 1 and "." not in v.split("/")[0] and ":" not in v:
        v = "github.com/" + v  # npm shorthand "user/repo"
    v = v.split("#", 1)[0].removesuffix("/").removesuffix(".git")
    parts = v.split("/")
    return "/".join(parts[:3]) if len(parts) >= 3 else None


def provenance_repository(name: str, version: str, version_meta: dict) -> str | None:
    """Source repository named in the version's npm provenance (SLSA) attestation.

    Reads the attestation statement npm stores; it does not re-verify the Sigstore
    signature (npm checks that at publish time; `npm audit signatures` re-checks it).
    Only the registry's own attestation endpoint is contacted, never a URL taken
    from package metadata."""
    if not ((version_meta.get("dist") or {}).get("attestations")):
        return None
    quoted = urllib.parse.quote(f"{name}@{version}", safe="@")
    if name.startswith("@"):
        quoted = "@" + quoted[1:].replace("/", "%2f", 1)
    try:
        doc = json.loads(_get(f"{registry_url()}/-/npm/v1/attestations/{quoted}", limit=5 * 1024 * 1024))
    except (RegistryError, json.JSONDecodeError):
        return None
    for att in doc.get("attestations") or []:
        if "slsa.dev/provenance" not in str(att.get("predicateType")):
            continue
        payload = ((att.get("bundle") or {}).get("dsseEnvelope") or {}).get("payload")
        if not isinstance(payload, str):
            continue
        try:
            statement = json.loads(base64.b64decode(payload))
        except (TypeError, ValueError, json.JSONDecodeError):
            continue
        pred = statement.get("predicate") or {}
        wf = ((pred.get("buildDefinition") or {}).get("externalParameters") or {}).get("workflow") or {}
        repo = wf.get("repository") or ((pred.get("invocation") or {}).get("configSource") or {}).get("uri")
        if repo:
            return normalize_repo(repo)
    return None


def weekly_downloads(name: str) -> int | None:
    """Best effort: None when the downloads API is unreachable."""
    try:
        data = _get(f"{DOWNLOADS_API}/{urllib.parse.quote(name, safe='@')}", limit=1024 * 1024)
        return int(json.loads(data).get("downloads", 0))
    except (RegistryError, ValueError, json.JSONDecodeError):
        return None
