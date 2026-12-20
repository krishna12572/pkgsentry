# pkgsentry

**Catch malicious npm packages before `npm install` runs them.**

![CI](https://github.com/krishna12572/pkgsentry/actions/workflows/ci.yml/badge.svg)

> **For defensive use.** pkgsentry is a detection tool for protecting your own projects and CI. It contains no malware: the "malicious" test packages are inert fragments with fake endpoints that are never executed. Test it only on systems you own.

Attackers increasingly ship malware *inside* open-source packages: typosquats like `crossenv`, hijacked releases of trusted libraries (`ua-parser-js` in 2021; `chalk` and `debug` in 2025), and self-spreading worms like Shai-Hulud. Many of them do their damage in an **install hook**, which runs automatically on every developer laptop and CI machine the moment the package is installed, before anyone has looked at the code.

pkgsentry downloads a package, verifies it, unpacks it **in memory without running anything**, and looks for the behaviour that separates malware from ordinary code. It runs as a CLI and as a GitHub Action that checks every pull request that changes your lockfile.

```text
$ pkgsentry scan --tarball suspicious.tgz
 BLOCK  crossenv@6.1.1  risk 100/100  (8 findings, 8 shown)
  CRITICAL install-time code reads credentials and sends network traffic: the pattern of credential-stealing malware  (chain-install-credential-theft)
  CRITICAL sends data to a service commonly used to collect stolen data [install-time]  (exfil-endpoint)
           lib/collect.js:4  `… const HOOK = 'https://discord.com/api/webhooks/000000/FAKE';`
  HIGH     imitates a popular name and runs code on install  (chain-typosquat-install)
  HIGH     reads files that hold SSH keys, tokens or passwords [install-time]  (credential-path)
           lib/collect.js:2  `… const key = readFileSync(join(homedir(), '.ssh/id_rsa')); …`
  HIGH     packs up every environment variable (where CI secrets live) [install-time]  (env-harvest)
  HIGH     name looks like the popular package 'cross-env' (same letters with different punctuation)  (typosquat)
  MEDIUM   'postinstall' script runs automatically on every `npm install`  (install-hook)
  MEDIUM   opens network connections [install-time]  (network-module)
```

*(Output for an inert fixture that reproduces the crossenv attack pattern. Reproduce it with `python scripts/make_demo_fixture.py` then `pkgsentry scan --tarball demo-crossenv.tgz`.)*

## Quick start

```bash
pip install git+https://github.com/krishna12572/pkgsentry

pkgsentry scan lodash express@4.21.2          # from the npm registry
pkgsentry scan --tarball ./some-pkg-1.0.0.tgz  # a local `npm pack` file
pkgsentry scan --dir node_modules/left-pad     # an unpacked package
pkgsentry lockfile package-lock.json           # everything your project installs
pkgsentry lockfile package-lock.json --base old-lock.json   # only what a PR changed
pkgsentry lockfile package-lock.json -f sarif -o results.sarif
```

Exit code `0` = clean, `1` = a package reached `--fail-on` (default `block`), `2` = error. Python 3.10+, **no dependencies**.

### In GitHub pull requests

```yaml
# .github/workflows/pkgsentry.yml
on:
  pull_request:
    paths: ["package-lock.json"]
permissions:
  contents: read
  security-events: write
jobs:
  pkgsentry:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: krishna12572/pkgsentry@v0.1.0
```

Only packages the PR adds or changes are scanned. Findings appear in the **Security** tab (SARIF) and in the job summary, and the check fails on a `block` verdict.

## How it works

```
 package name / tarball / lockfile
            │
            ▼
 1. Fetch      registry metadata + tarball, SHA-512 integrity verified
            │
            ▼
 2. Unpack     in memory only; path traversal, links, device files and
               decompression bombs refused (and reported)
            │
            ▼
 3. Reach      follow install hooks → the files they run → their require()s
               = the code that runs automatically on `npm install`
            │
            ▼
 4. Analyze    manifest · source behaviour · obfuscation (decodes hidden
               base64 payloads and rescans them) · binaries · typosquatting
               · release history
            │
            ▼
 5. Correlate  combine signals in the same code into attack chains
            │
            ▼
 6. Score      0–100 risk, verdict ok / review / block → text, JSON, SARIF
```

### What it detects

| Area | Examples |
|---|---|
| **Install hooks** | `preinstall`/`install`/`postinstall` scripts, inline `node -e` code, `curl … \| sh`, hidden PowerShell. Native-build hooks (`node-gyp`, `prebuild-install`) are recognised as normal |
| **Credential theft** | SSH keys, `.npmrc`, AWS/Docker/Kube configs, shell history, `/etc/passwd`, bulk `process.env` dumps, browser password and cookie stores, Discord tokens, crypto wallets, cloud metadata endpoints |
| **Exfiltration** | Discord/Telegram webhooks, OAST and request-bin services, ngrok-style tunnels, hard-coded IP addresses, DNS channels |
| **Obfuscation** | `javascript-obfuscator` output, long hex/char-code strings, and **base64 payloads, which are decoded and scanned as code** |
| **Persistence and spreading** | Shell profile and startup edits, systemd/LaunchAgents, `npm publish` and workflow edits (worm behaviour), cryptominers |
| **Name attacks** | Typosquats (one typo, punctuation tricks like `crossenv`, `-js`/`node-` affixes), dependency-confusion versions such as `99.0.0` |
| **Release history** | An install hook *added* in a new release, published by a first-time account: the signature of a hijacked maintainer account |
| **Packaging tricks** | Tarball vs registry `package.json` mismatch (manifest confusion), compiled executables, dependencies fetched from URLs |
| **Lockfile tampering** | `resolved` URLs pointing off-registry or over HTTP (lockfile injection), integrity hashes that don't match the registry |

## Design decisions

- **Never execute, never write to disk.** The tarball is read in memory and treated as hostile input. Static analysis cannot be infected by the thing it analyses.
- **Combinations, not keywords.** `child_process` or `https` alone mean nothing: half of npm uses them. Correlation rules fire only when the *same code* (one file, or everything that runs at install time) reads secrets **and** talks to the network, or spreads, or hides itself. The report names the chain, so a reviewer sees *why*.
- **Install-time reachability.** A finding in code that runs automatically on `npm install` is escalated, because no one gets a chance to review it first.
- **Trust the registry's manifest.** npm runs the install scripts from the registry metadata, not from the tarball's `package.json`. pkgsentry analyses the registry's copy and flags any difference.
- **Score by distinct behaviour.** A noisy-OR over unique rules: fifty `require('http')` calls count once; one Discord webhook in an install script counts a lot.
- **Zero dependencies.** A supply-chain scanner should not bring its own supply chain.

## Evaluation

**False positives** were measured against **288 widely used npm packages** (the list in `src/pkgsentry/data/popular_npm.txt`, latest versions on 20 December 2026). Reproduce with `python scripts/eval_false_positives.py`. Results change as new versions are published.

| Verdict | Packages |
|---|---|
| ok | 287 |
| review | 1 (`pm2`: installs system services, reads `/etc/passwd`, runs `npm publish`. A human glance is reasonable) |
| block | **0** |

Earlier versions of the rules flagged several well-known packages. Each was investigated and fixed at the root cause, not by allow-listing: comment-aware matching (aws-sdk documents `~/.aws/credentials`), same-file correlation (SDK credential providers vs. HTTP clients in other files), semver-based release comparison (argon2), and tighter patterns (`requestbin` matched TypeScript's `apiRequestBinary`).

**Detection** is covered by the test suite (`pytest -q`, 44 tests), including inert fixtures modelled on real attack patterns: install-time credential stealers, hidden base64 payloads, `curl | sh` hooks, typosquats, dependency-confusion probes, obfuscated network code, worms, cryptominers, account takeovers, manifest confusion, path traversal and lockfile injection.

## Threat model and limits

**In scope:** a package that tries to run code on install or import in order to steal credentials, open a backdoor, persist, mine or spread; and attackers who disguise packages through names, versions, release history, archives or lockfiles.

**Known limits.** Being honest about these matters more than the feature list:

- **Static analysis can be evaded** by an attacker who studies the rules, e.g. by building strings at runtime in ways the decoder doesn't follow, or by downloading a second stage that is never in the package. That is why the next step is a sandbox (below).
- **Time bombs and targeted payloads** that only act on specific dates, hosts or CI providers may show little static signal.
- The JavaScript comment detector is not a full parser. A `//` inside a regex literal can hide the rest of that line from matching. An AST-based parser is on the roadmap.
- Typosquat detection uses a local list of popular names. The npm downloads API is used when reachable to down-rank widely used look-alikes.
- npm only for now.

## Roadmap

- **Dynamic sandbox**: run `npm install` inside gVisor with no credentials and a fake home directory, and record file, network and process activity with eBPF. That catches second-stage downloads and runtime-built strings.
- **Registry watcher**: follow npm's change feed and scan new releases within minutes of publication
- AST analysis with tree-sitter; data-flow from secret sources to network sinks
- PyPI support
- Cross-check against the OpenSSF malicious-packages dataset (OSV)

## Responsible use and disclosure

pkgsentry is for defending your own projects. Use it on code you are allowed to analyse, and never install a package it flags.

If pkgsentry flags a live package, report it to npm (`npm` → *Report malware* on the package page, or security@npmjs.com) and wait for removal before publishing details.

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests
```

```
scripts/
├── eval_false_positives.py   reproduces the Evaluation numbers
└── make_demo_fixture.py      builds the inert demo package
src/pkgsentry/
├── cli.py            command line
├── registry.py       npm metadata, verified downloads
├── extract.py        hostile-archive-safe, in-memory unpacking
├── context.py        what analyzers see
├── analyzers/
│   ├── reachability.py   which files run at install time
│   ├── rules.py          behaviour rules (exec, network, credentials, …)
│   ├── source.py         code scanning, comments, obfuscation, base64 decoding
│   ├── manifest.py       package.json checks
│   ├── binaries.py       ELF / PE / Mach-O
│   ├── typosquat.py      name similarity
│   └── metadata.py       release history, account takeover
├── scoring.py        correlation chains, risk score, verdict
├── lockfile.py       package-lock.json v1–v3, lockfile injection
└── report.py         text, JSON, SARIF 2.1.0
```

## License

MIT
