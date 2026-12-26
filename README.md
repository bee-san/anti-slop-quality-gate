<div align="center">

# 🧹 Anti-Slop Quality Gate

**A fail-closed local gate that makes generated code prove it works.**

[![Tests](https://github.com/bee-san/anti-slop-quality-gate/actions/workflows/tests.yml/badge.svg)](https://github.com/bee-san/anti-slop-quality-gate/actions/workflows/tests.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE) [![Discord](https://img.shields.io/discord/754001738184392704?logo=discord&label=Discord)](https://characterdictionary.tokyo/discord)

[Install](#install) · [What it checks](#what-it-checks) · [CI usage](#ci-usage) · [Contributing](CONTRIBUTING.md)

</div>

## The problem

Code-generation tools are good at producing plausible diffs. Plausible is not verified.

Anti-Slop inspects the repository, discovers project-native checks, runs them, scans changed code for high-signal hazards, and refuses to pass production changes when no tests were detected.

It is intentionally small, dependency-free at runtime, and easy to put in front of a commit or pull request.

## Install

With `pipx`:

```bash
pipx install git+https://github.com/bee-san/anti-slop-quality-gate.git
anti-slop .
```

Or run the single file directly:

```bash
python3 antislop_quality_gate.py /path/to/repository
```

## What it checks

### Project-native commands

The gate detects and runs available checks for:

- Python: Ruff, mypy, Bandit, pytest
- JavaScript/TypeScript: package scripts, ESLint, TypeScript
- Go: `go vet`, `go test`
- Rust: Clippy, `cargo test`
- Java/Kotlin: Maven or Gradle tests
- Git: `git diff --check`

It does not auto-install project tools during a run.

### Changed-code hazards

The built-in scan looks for high-signal patterns such as:

- hard-coded credentials
- shell execution hazards
- `eval`/`exec`
- unsafe deserialisation
- likely SQL string formatting
- path-traversal-sensitive file access
- XSS sinks
- debug leftovers and placeholder markers

This is a quality gate, not a replacement for a full security scanner.

### Fail-closed verification

When production code changed, the default policy requires:

1. static analysis to run, and
2. tests to be detected and run.

If your project genuinely has no test suite yet, you can temporarily opt out:

```bash
anti-slop . --no-fail-on-missing-tests
```

Use that as a migration aid, not the permanent default.

## Usage

```text
anti-slop [PATH] [--full] [--json]
          [--no-fail-on-missing-tests]
          [--timeout SECONDS]
```

Examples:

```bash
# Check changed and untracked files
anti-slop .

# Scan all source files
anti-slop . --full

# Machine-readable report
anti-slop . --json > anti-slop-report.json
```

## CI usage

```yaml
- name: Anti-Slop gate
  run: |
    pip install git+https://github.com/bee-san/anti-slop-quality-gate.git
    anti-slop . --full
```

For pull requests, ensure the checkout contains enough Git history for your intended diff scope.

## Exit codes

- `0`: gate passed
- `1`: findings, failed checks, or missing verification

Individual timed-out commands are recorded with exit code `124` in the JSON report.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile antislop_quality_gate.py
```

## Licence

MIT. See [LICENSE](LICENSE).
