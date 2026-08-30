---
name: anti-slop-quality-gate
description: Use when generated or human-written repository changes need a fail-closed local gate that discovers native static checks and tests before accepting production code.
version: 0.1.0
author: Autumn (Bee) Skerritt and Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [quality-gate, testing, static-analysis, code-generation]
    related_skills: []
---

# Anti-Slop Quality Gate

## Overview

Use `anti-slop` or `antislop_quality_gate.py` to inspect changed repository files, scan for high-signal hazards, discover project-native checks, run them, and fail when production changes lack meaningful verification.

## When to Use

- Reviewing AI-generated code before commit or push.
- Adding a local or CI gate to a mixed-language repository.
- Requiring tests for production-code changes.
- Producing a JSON verification report for another tool.

Do not treat this as a full SAST platform or a substitute for project-specific review.

## Run

```bash
anti-slop .
anti-slop . --full
anti-slop . --json
```

The gate detects common Python, JavaScript/TypeScript, Go, Rust, Maven, and Gradle checks without auto-installing tools.

## Fail-Closed Contract

For changed production code, the default requires:

1. static analysis to run,
2. tests to be detected and run,
3. all executed checks to pass,
4. no critical or major built-in findings.

`--no-fail-on-missing-tests` is a temporary migration escape hatch.

## Common Pitfalls

- Running in a shallow checkout without the intended diff context.
- Assuming skipped optional tools count as verification.
- Adding broad regexes that create unactionable false positives.
- Using the missing-tests override permanently.

## Verification

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile antislop_quality_gate.py
anti-slop --help
```

- [ ] Passing fixture has changed production code and a real passing test.
- [ ] Missing-test fixture fails closed.
- [ ] JSON output parses and includes fail reasons.
- [ ] Package console entry point works.
