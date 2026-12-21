# Contributing

Thanks for helping. False-positive reports, missed detections and new rules are all welcome.

## Setup

```bash
git clone https://github.com/krishna12572/pkgsentry
cd pkgsentry
pip install -e ".[dev]"
```

CI installs its tools from `requirements/ci.txt`, which pins every package to an exact version and SHA-256 hash (`pip install --require-hashes`). If you change the `dev` dependencies in `pyproject.toml`, regenerate it with the command at the top of that file.

Before opening a pull request, run the same checks as CI:

```bash
ruff check src tests scripts
mypy
pytest -q --cov
```

## Ground rules

- **No real malware in the repository, ever.** Test packages are inert fragments (see below).
- **Every number in the README must be reproducible** from a script or test in the repository.
- **No new runtime dependencies.** pkgsentry uses only the Python standard library on purpose.
- Commit messages use a type prefix (`feat:`, `fix:`, `test:`, `docs:`, `ci:`, `perf:`, `refactor:`) and say *why*, not only what.

## Writing a detection rule

Rules live in `src/pkgsentry/analyzers/rules.py`. A rule is a regular expression for something malware does, plus metadata:

```python
Rule("exfil-endpoint", C.EXFIL, S.HIGH,
     _r(r"""discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|..."""),
     "sends data to a service commonly used to collect stolen data",
     keywords=("webhook", "telegram", ...)),
```

1. **Pick the category and severity honestly.** Something thousands of normal packages do (`child_process`, `https`) is `LOW` with `weak=True`. A single rule should rarely decide a verdict: correlation rules in `scoring.py` combine signals into attack chains.
2. **Set `keywords`.** Every possible match of the pattern must contain at least one keyword. Files without any keyword skip the regex, which is what keeps scans fast. For case-insensitive patterns (`re.I`), write keywords in lowercase.
3. **Add a sample** to `RULE_SAMPLES` in `tests/test_units.py`: a string the rule must match. The test fails if the keywords would skip it.
4. **Add a detection test** in `tests/` using an inert fixture.
5. **Check false positives** on real packages:

   ```bash
   python scripts/eval_false_positives.py           # verdicts for ~290 popular packages
   python scripts/check_prefilter_equivalence.py    # keywords change no result
   ```

   A rule that moves a popular package from `ok` to `review` or `block` needs a very good reason. Fix the pattern, not the package list.

## Inert fixtures

A fixture reproduces the **pattern** of an attack so a detector has something to match, without being a working program:

- Use fake endpoints (`000000/FAKE` webhook IDs, `.example.invalid` domains, documentation IP ranges such as `198.51.100.0/24`).
- Write unconnected fragments: variables that are never wired together, functions that don't exist.
- Mark it `// INERT FIXTURE` and never execute it, including with `npm install`.

See `tests/test_detection.py` and `tests/test_v02.py` for examples.

## Reporting problems

- Safe package flagged, or malicious package missed: open an issue with the matching template.
- A vulnerability in pkgsentry itself: see [SECURITY.md](SECURITY.md).
