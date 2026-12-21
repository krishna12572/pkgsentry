# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability in pkgsentry

pkgsentry reads hostile input (package archives, registry metadata, lockfiles), so bugs in that handling matter. Examples:

- an archive that makes pkgsentry write outside memory, read local files, crash or hang (e.g. a regular expression that takes minutes on crafted input)
- registry or lockfile data that makes pkgsentry contact a host it should not
- a way to make pkgsentry execute anything from a scanned package

**Report these privately** using GitHub's private vulnerability reporting:

- Reporting form: <https://github.com/krishna12572/pkgsentry/security/advisories/new>
- How it works: <https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately>

Please don't open a public issue for them. Include the pkgsentry version, the command you ran, and a minimal input that shows the problem.

## What happens next

pkgsentry has a single maintainer, so these are targets rather than guarantees:

1. A first reply within **7 days**.
2. A fix or a plan within **90 days** of a confirmed report.
3. Once a fixed release is out, a public [GitHub security advisory](https://github.com/krishna12572/pkgsentry/security/advisories) describing the issue, crediting the reporter unless they prefer otherwise.

Please keep the details private until the advisory is published.

## Not a vulnerability: detections

A malicious package that pkgsentry misses, or a safe package it flags, is a detection-quality problem. Please [open an issue](https://github.com/krishna12572/pkgsentry/issues/new/choose) with the "Missed malware" or "False positive" template.

**Never attach live malware** to an issue or report. Give the package name and version instead. If the package is still published on npm, report it to npm first (*Report malware* on the package page) and wait until it is removed before describing how it works in public.
