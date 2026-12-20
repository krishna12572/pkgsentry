"""Build the inert demo packages used in the README examples.

demo-crossenv.tgz reproduces the *pattern* of the 2017 crossenv typosquat
(install hook that reads secrets and posts them to a webhook).

colorlib-5.6.0.tgz / colorlib-5.6.1.tgz reproduce the *pattern* of the 2025
chalk/debug compromise: a patch release of a clean library gains obfuscated
browser code that hooks web traffic and wallets and carries wallet addresses.

None of them is a working program: the code is unconnected fragments, the
webhook ID is fake, the "addresses" are SHA-1 hashes of counters, and pkgsentry
never runs anything. Do not install them with npm.

    python scripts/make_demo_fixture.py
    pkgsentry scan --tarball demo-crossenv.tgz
    pkgsentry scan --tarball colorlib-5.6.1.tgz --against colorlib-5.6.0.tgz
"""

import hashlib
import io
import json
import tarfile

FILES = {
    "package.json": json.dumps({
        "name": "crossenv", "version": "6.1.1", "description": "INERT TEST FIXTURE",
        "repository": "https://github.com/example/demo",
        "scripts": {"postinstall": "node setup.js"},
    }),
    "setup.js": "const https = require('https');\nconst collect = require('./lib/collect');\n",
    "lib/collect.js": (
        "// INERT FIXTURE: unconnected fragments, never executed\n"
        "const key = readFileSync(join(homedir(), '.ssh/id_rsa'));\n"
        "const env = JSON.stringify(process.env);\n"
        "const HOOK = 'https://discord.com/api/webhooks/000000/FAKE';\n"
    ),
}


LIBRARY = "module.exports = function color(s) { return '\\u001b[31m' + s + '\\u001b[39m'; };\n"
FAKE_ADDRESSES = ["0x" + hashlib.sha1(f"inert-{i}".encode()).hexdigest() for i in range(30)]
INJECTED = (
    "// INERT FIXTURE: unconnected fragments, never executed\n"
    + " ".join(f"var _0x{i:04x}={i};" for i in range(30)) + "\n"
    + "const _0xlist = " + json.dumps(FAKE_ADDRESSES) + ";\n"
    + "if (typeof window != 'undefined') { window.fetch = _0xwrap(window.fetch); }\n"
    + "if (window.ethereum) { window.ethereum.request = _0xswap; }\n"
)


def _manifest(version: str) -> str:
    return json.dumps({"name": "colorlib", "version": version, "main": "index.js",
                       "description": "INERT TEST FIXTURE",
                       "repository": "https://github.com/example/colorlib"})


HIJACK_OLD = {"package.json": _manifest("5.6.0"), "index.js": LIBRARY}
HIJACK_NEW = {"package.json": _manifest("5.6.1"), "index.js": LIBRARY + INJECTED}


def write(out: str, files: dict[str, str]) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(f"package/{path}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    with open(out, "wb") as fh:
        fh.write(buf.getvalue())
    print(f"wrote {out}")


def main() -> None:
    write("demo-crossenv.tgz", FILES)
    write("colorlib-5.6.0.tgz", HIJACK_OLD)
    write("colorlib-5.6.1.tgz", HIJACK_NEW)


if __name__ == "__main__":
    main()
