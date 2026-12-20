"""Build the inert demo package used in the README example.

It reproduces the *pattern* of the 2017 crossenv typosquat (install hook that
reads secrets and posts them to a webhook), but it is not a working program:
the code is unconnected fragments with a fake webhook ID, and pkgsentry never
runs it. Do not install it with npm.

    python scripts/make_demo_fixture.py
    pkgsentry scan --tarball demo-crossenv.tgz
"""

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


def main(out: str = "demo-crossenv.tgz") -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path, content in FILES.items():
            data = content.encode()
            info = tarfile.TarInfo(f"package/{path}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    with open(out, "wb") as fh:
        fh.write(buf.getvalue())
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
