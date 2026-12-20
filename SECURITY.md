# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability in pkgsentry

pkgsentry reads hostile input (package archives, registry metadata, lockfiles), so bugs in that handling matter. Examples:

- an archive that makes pkgsentry write outside memory, read local files, crash or hang (e.g. a regular expression that takes minutes on crafted input)
- registry or lockfile data that makes pkgsentry contact a host it should not
- a way to make pkgsentry execute anything from a scanned package

Please report these **privately** through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Don't open a public issue for them.

Include the pkgsentry version, the command you ran, and a minimal input that shows the problem. I'm a single maintainer and aim to reply within a week.

## Not a vulnerability: detections

A malicious package that pkgsentry misses, or a safe package it flags, is a detection-quality problem. Please open a normal issue with the "Missed malware" or "False positive" template.

**Never attach live malware** to an issue or report. Give the package name and version instead. If the package is still published on npm, report it to npm first (*Report malware* on the package page) and wait until it is removed before describing how it works in public.
