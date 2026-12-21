# pkgsentry

**Catch malicious npm packages before `npm install` runs them.**

![CI](https://github.com/krishna12572/pkgsentry/actions/workflows/ci.yml/badge.svg)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/krishna12572/pkgsentry/badge)](https://scorecard.dev/viewer/?uri=github.com/krishna12572/pkgsentry)

> **For defensive use.** pkgsentry is a detection tool for protecting your own projects and CI. It contains no malware: the "malicious" test packages are inert fragments with fake endpoints that are never executed. Test it only on systems you own.

Attackers increasingly ship malware *inside* open-source packages: typosquats like `crossenv`, hijacked releases of trusted libraries (`ua-parser-js` in 2021; `chalk` and `debug` in 2025), and self-spreading worms like Shai-Hulud. Some do their damage in an **install hook**, which runs on every machine that installs the package. Others, like the 2025 chalk/debug compromise, hide code in the library itself that hijacks web traffic and crypto wallets in the user's browser.

pkgsentry downloads a package, verifies it, unpacks it **in memory without running anything**, compares it with the release before it, and looks for the behaviour that separates malware from ordinary code. It runs as a CLI and as a GitHub Action that checks every pull request that changes your lockfile.

```text
$ pkgsentry scan --tarball colorlib-5.6.1.tgz --against colorlib-5.6.0.tgz
 BLOCK  colorlib@5.6.1  risk 100/100  (7 findings, 6 shown)
  CRITICAL contains 30 cryptocurrency wallet addresses (address-swapping malware carries long lists of them) [new in this release]  (wallet-address-list)
  CRITICAL hooks browser traffic or wallets and carries a list of wallet addresses: the pattern of crypto address-swapping malware  (chain-wallet-drainer)
  HIGH     replaces the browser's fetch/XMLHttpRequest, so it can read or change all web traffic [new in this release]  (fetch-override)
  HIGH     obfuscated code that also runs commands, uses the network, reads secrets or hooks the browser  (chain-obfuscated-behaviour)
  HIGH     code is machine-obfuscated (30 '_0x…' names, typical of javascript-obfuscator) [new in this release]  (obfuscator-identifiers)
  MEDIUM   talks to a crypto wallet in the browser (window.ethereum, Solana, Tron) [new in this release]  (wallet-hook)
```

*(Shortened output for an inert fixture that follows the chalk/debug pattern: a patch release of a clean library gains obfuscated wallet-hijacking code. There is no install hook involved. Reproduce it with `python scripts/make_demo_fixture.py`, which also builds `demo-crossenv.tgz`, an install-time credential stealer in the style of crossenv.)*

## Quick start

```bash
pip install git+https://github.com/krishna12572/pkgsentry

pkgsentry scan lodash express@4.21.2          # from the npm registry (compared with the previous release)
pkgsentry scan --tarball ./some-pkg-1.0.1.tgz --against ./some-pkg-1.0.0.tgz   # two local releases
pkgsentry scan --dir node_modules/left-pad     # an unpacked package
pkgsentry lockfile package-lock.json           # everything your project installs
pkgsentry lockfile package-lock.json --base old-lock.json   # only what a PR changed
pkgsentry lockfile package-lock.json -f sarif -o results.sarif
```

Exit code `0` = clean, `1` = a package reached `--fail-on` (default `block`), `2` = error. `--no-diff` skips downloading the previous release. Python 3.11+, **no dependencies**.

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
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - uses: krishna12572/pkgsentry@3748dc81a2303708fcba5f431870c9aede87df6e # v0.2.0
```

Pin actions to a full commit hash as above, not a tag: a tag can be moved to different code, a commit hash cannot. Only packages the PR adds or changes are scanned. Findings appear in the **Security** tab (SARIF) and in the job summary, and the check fails on a `block` verdict.

## How it works

```
 package name / tarball / lockfile
            │
            ▼
 1. Fetch      registry metadata + tarball, SHA-512 integrity verified,
               plus the previous release and the provenance attestation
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
 4. Analyze    manifest · source behaviour · browser hijacking · obfuscation
               (decodes hidden base64 payloads and rescans them) · binaries
               · typosquatting · release history · provenance
            │
            ▼
 5. Diff       mark behaviour that is new since the previous release
            │
            ▼
 6. Correlate  combine signals in the same code into attack chains
            │
            ▼
 7. Score      0–100 risk, verdict ok / review / block → text, JSON, SARIF
```

### What it detects

| Area | Examples |
|---|---|
| **Install hooks** | `preinstall`/`install`/`postinstall` scripts, inline `node -e` code, `curl … \| sh`, hidden PowerShell. Native-build hooks (`node-gyp`, `prebuild-install`) are recognised as normal |
| **Credential theft** | SSH keys, `.npmrc`, AWS/Docker/Kube configs, shell history, `/etc/passwd`, bulk `process.env` dumps, browser password and cookie stores, Discord tokens, crypto wallets, cloud metadata endpoints |
| **Browser hijacking** | Overriding `fetch`/`XMLHttpRequest`, hooking `window.ethereum` and other wallets, long lists of wallet addresses (address-swapping malware) |
| **Hidden imports** | `require()` of a name decoded at runtime (`require(atob(…))`), of a computed name, or through Node's internal loader (`module.constructor._load`) |
| **Exfiltration** | Discord/Telegram webhooks, OAST and request-bin services, ngrok-style tunnels, hard-coded IP addresses, and data packed into DNS hostnames (`` dns.lookup(`${data}.attacker.example`) ``), the channel dependency-confusion probes use |
| **Obfuscation** | `javascript-obfuscator` output, long hex/char-code strings, **base64 payloads, which are decoded and scanned as code**, and strings hidden by splitting (`'child_' + 'process'`, `[...].join('')`) or encoding (hex and unicode escapes, `String.fromCharCode`, `Buffer.from(…, 'hex' / 'base64')`, `atob`), which are decoded and joined back **in place** so rules see them in context |
| **Persistence and spreading** | Shell profile and startup edits, systemd/LaunchAgents, `npm publish` and workflow edits (worm behaviour), cryptominers |
| **Release diffing** | Risky behaviour that is *new* since the previous release is marked and, in established packages, raised one severity level |
| **Provenance** | A package that was published from CI with npm provenance or trusted publishing and suddenly isn't (the shape of a stolen-token release); a provenance attestation naming a different source repository than the package claims |
| **Name attacks** | Typosquats (one typo, punctuation tricks like `crossenv`, `-js`/`node-` affixes), dependency-confusion versions such as `99.0.0` |
| **Release history** | An install hook *added* in a new release, published by a first-time account |
| **Packaging tricks** | Tarball vs registry `package.json` mismatch (manifest confusion), compiled executables, dependencies fetched from URLs |
| **Lockfile tampering** | `resolved` URLs pointing off-registry or over HTTP (lockfile injection), integrity hashes that don't match the registry |

## Design decisions

- **Never execute, never write to disk.** The tarball is read in memory and treated as hostile input. Static analysis cannot be infected by the thing it analyses.
- **Combinations, not keywords.** `child_process` or `https` alone mean nothing: half of npm uses them. Correlation rules fire only when the *same code* (one file, or everything that runs at install time) reads secrets **and** talks to the network, or spreads, or hides itself. The report names the chain, so a reviewer sees *why*.
- **What changed matters.** Hijacked releases rarely look strange on their own; what gives them away is code that *appeared* in a patch release. Findings are matched across releases by the exact text that matched, not by line numbers or file names, which change between builds.
- **Install-time reachability.** A finding in code that runs automatically on `npm install` is escalated, because no one gets a chance to review it first.
- **Trust the registry's manifest.** npm runs the install scripts from the registry metadata, not from the tarball's `package.json`. pkgsentry analyses the registry's copy and flags any difference.
- **Score by distinct behaviour.** A noisy-OR over unique rules: fifty `require('http')` calls count once; one Discord webhook in an install script counts a lot.
- **Fast without cutting corners.** Each rule lists keywords that every match must contain, so most files skip most regexes. `scripts/check_prefilter_equivalence.py` checks on real packages that this changes no result.
- **Hardened against its own input.** Archives, metadata and code are all attacker-controlled, so the readers are fuzz-tested (random and damaged archives, random code) and every regular expression is tested against worst-case input, so a crafted package cannot make a scan hang.
- **Zero dependencies.** A supply-chain scanner should not bring its own supply chain. CI's own tools are installed from a hash-locked file.

## Evaluation

**False positives** were measured against **288 widely used npm packages** (the list in `src/pkgsentry/data/popular_npm.txt`, latest versions on 20 December 2026, each compared with its previous release). Reproduce with `python scripts/eval_false_positives.py`. Results change as new versions are published.

| Verdict | Packages |
|---|---|
| ok | 287 |
| review | 1 (`pm2`: installs system services, reads `/etc/passwd`, runs `npm publish`. A human glance is reasonable) |
| block | **0** |

Earlier versions of the rules flagged several well-known packages. Each was investigated and fixed at the root cause, not by allow-listing: comment-aware matching (aws-sdk documents `~/.aws/credentials`), same-file correlation (SDK credential providers vs. HTTP clients in other files), semver-based release comparison (argon2), and tighter patterns (`requestbin` matched TypeScript's `apiRequestBinary`).

**Detection** is covered by the test suite (`pytest -q`, 168 tests), including inert fixtures modelled on real attack patterns: install-time credential stealers, hidden base64 payloads, `curl | sh` hooks, typosquats, dependency-confusion probes and DNS beacons, obfuscated network code, worms, cryptominers, browser wallet drainers, hijacked releases, account takeovers, manifest confusion, path traversal, damaged archives and lockfile injection, plus the evasion techniques of split, encoded and dynamically required strings and code hidden behind regex literals. These fixtures reproduce attack *patterns*; pkgsentry has not yet been benchmarked against a dataset of real malicious packages (see Roadmap).

## Threat model and limits

**In scope:** a package that tries to run code on install or import in order to steal credentials, hijack browser traffic or wallets, open a backdoor, persist, mine or spread; and attackers who disguise packages through names, versions, release history, publishing, archives or lockfiles.

**Known limits.** Being honest about these matters more than the feature list:

- **Static analysis can be evaded** by an attacker who studies the rules, e.g. by building strings at runtime in ways the decoder doesn't follow, or by downloading a second stage that is never in the package. That is why the next step is a sandbox (below).
- **Release diffing needs a previous release.** A brand-new malicious package has nothing to compare with; the other checks still apply.
- **Provenance only helps packages that use it.** chalk and debug, for example, have never published with provenance, so the provenance check would not have flagged their 2025 compromise; release diffing and the browser rules are what cover that pattern. pkgsentry reads the attestation npm stores but does not re-verify its Sigstore signature (`npm audit signatures` does).
- **Time bombs and targeted payloads** that only act on specific dates, hosts or CI providers may show little static signal.
- Code is matched as text, not parsed. Strings, comments and regex literals are told apart the way JavaScript does it, but deeper tricks (computing strings in loops, reading them from files at runtime) are out of reach without real parsing and data-flow analysis, which is on the roadmap.
- Typosquat detection uses a local list of popular names. The npm downloads API is used when reachable to down-rank widely used look-alikes.
- npm only for now.

## Roadmap

- **Benchmark on real malware**: measure detection against a public dataset of known malicious npm packages, run in a disposable VM, with samples never committed
- **Dynamic sandbox**: run `npm install` inside gVisor with no credentials, a fake home directory with honeytoken credentials, and a network sinkhole. That catches second-stage downloads and runtime-built strings.
- **Registry watcher**: follow npm's change feed and scan new releases within minutes of publication
- AST analysis with tree-sitter; data-flow from secret sources to network sinks
- PyPI support

## Responsible use and disclosure

pkgsentry is for defending your own projects. Use it on code you are allowed to analyse, and never install a package it flags.

If pkgsentry flags a live package, report it to npm (`npm` → *Report malware* on the package page, or security@npmjs.com) and wait for removal before publishing details.

## Development

```bash
pip install -e ".[dev]"
pytest -q --cov        # tests with a coverage report
PKGSENTRY_FUZZ_EXAMPLES=20000 pytest tests/test_fuzz.py   # longer fuzzing run
ruff check src tests scripts
mypy                   # type checking
```

```
scripts/
├── eval_false_positives.py          reproduces the Evaluation numbers
├── check_prefilter_equivalence.py   proves the speed-up changes no result
└── make_demo_fixture.py             builds the inert demo packages
src/pkgsentry/
├── cli.py            command line
├── registry.py       npm metadata, verified downloads, provenance
├── extract.py        hostile-archive-safe, in-memory unpacking
├── context.py        what analyzers see
├── diff.py           what's new since the previous release
├── analyzers/
│   ├── reachability.py   which files run at install time
│   ├── rules.py          behaviour rules (exec, network, credentials, browser, …)
│   ├── source.py         code scanning, comments, obfuscation, base64, wallet lists
│   ├── manifest.py       package.json checks
│   ├── binaries.py       ELF / PE / Mach-O
│   ├── typosquat.py      name similarity
│   └── metadata.py       release history, account takeover, provenance
├── scoring.py        correlation chains, risk score, verdict
├── lockfile.py       package-lock.json v1–v3, lockfile injection
└── report.py         text, JSON, SARIF 2.1.0
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to write a rule and an inert test fixture.

## License

MIT
