#!/usr/bin/env python3
"""SonarQube-style local quality gate for Hermes Anti-Slop Coder.

Runs deterministic, project-native checks when available. It is intentionally
fail-closed for changed production code: if code changed but no meaningful tests
or static checks can be run, the gate fails instead of pretending the work is
verified.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable

EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".nuxt", "dist", "build",
    "target", "coverage", ".coverage", ".tox", ".idea", ".vscode", ".cache",
}
CODE_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java",
    ".kt", ".kts", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".swift",
}
TEST_HINTS = ("test", "tests", "spec", "__tests__", ".test.", ".spec.")

STATIC_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    ("critical", "possible_hardcoded_secret", "Hardcoded secret/token/password-like assignment", re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
    ("critical", "shell_injection", "Shell execution with string interpolation or shell=True", re.compile(r"(os\.system\(|subprocess\.[^(]+\([^\n]*shell\s*=\s*True|child_process\.exec\()")),
    ("critical", "dangerous_eval_exec", "Dangerous eval/exec usage", re.compile(r"\b(eval|exec)\s*\(")),
    ("critical", "unsafe_deserialization", "Unsafe deserialization", re.compile(r"\bpickle\.loads?\s*\(|yaml\.load\s*\([^\n]*(Loader\s*=\s*yaml\.Loader)?")),
    ("critical", "sql_string_formatting", "Likely SQL query string formatting", re.compile(r"execute\s*\(\s*f['\"]|\.format\([^\n]*(SELECT|INSERT|UPDATE|DELETE)|\+\s*[^\n]*(SELECT|INSERT|UPDATE|DELETE)")),
    ("critical", "path_traversal_smell", "Path traversal-sensitive input without obvious validation", re.compile(r"(send_file|send_from_directory|open|readFile|writeFile)\s*\([^\n]*(request\.|req\.|params|query|body)")),
    ("major", "xss_smell", "Potential DOM/XSS sink", re.compile(r"(innerHTML\s*=|dangerouslySetInnerHTML|v-html=)")),
    ("major", "debug_leftover", "Debug/logging leftover in changed code", re.compile(r"\b(console\.log|debugger;|pdb\.set_trace\(|breakpoint\(\)|print\([^\n]*(debug|trace|TODO|FIXME))", re.IGNORECASE)),
    ("major", "slop_marker", "TODO/FIXME/HACK or obvious dummy marker", re.compile(r"(?i)\b(TODO|FIXME|HACK|XXX|lorem ipsum|dummy implementation|not implemented yet|temporary workaround)\b")),
]

@dataclass
class Check:
    name: str
    command: list[str] | None
    status: str  # pass | fail | skip
    exit_code: int | None = None
    duration_s: float | None = None
    output_tail: str = ""
    reason: str = ""

@dataclass
class Finding:
    severity: str
    rule: str
    path: str
    line: int
    message: str
    sample: str


def run(cmd: list[str], cwd: Path, timeout: int = 600) -> Check:
    import time
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, cwd=str(cwd), text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=timeout, env=os.environ.copy()
        )
        out = proc.stdout or ""
        tail = "\n".join(out.splitlines()[-40:])
        return Check(
            name=" ".join(cmd), command=cmd, status="pass" if proc.returncode == 0 else "fail",
            exit_code=proc.returncode, duration_s=round(time.monotonic() - start, 2), output_tail=tail
        )
    except subprocess.TimeoutExpired as e:
        out = e.stdout if isinstance(e.stdout, str) else ""
        return Check(name=" ".join(cmd), command=cmd, status="fail", exit_code=124,
                     duration_s=round(time.monotonic() - start, 2), output_tail="\n".join(out.splitlines()[-40:]),
                     reason=f"timed out after {timeout}s")
    except FileNotFoundError:
        return Check(name=" ".join(cmd), command=cmd, status="skip", reason=f"{cmd[0]} not installed")


def git_root(path: Path) -> Path:
    try:
        proc = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=str(path), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
        if proc.returncode == 0 and proc.stdout.strip():
            return Path(proc.stdout.strip()).resolve()
    except Exception:
        pass
    return path.resolve()


def is_git_repo(root: Path) -> bool:
    return (root / ".git").exists() or run(["git", "rev-parse", "--is-inside-work-tree"], root, 10).status == "pass"


def changed_files(root: Path) -> list[Path]:
    if not is_git_repo(root):
        return []
    paths: set[str] = set()
    commands = [
        ["git", "diff", "--name-only", "--diff-filter=ACMR", "HEAD"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    ]
    for cmd in commands:
        proc = subprocess.run(cmd, cwd=str(root), text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if proc.returncode == 0:
            paths.update(x.strip() for x in proc.stdout.splitlines() if x.strip())
    return [root / p for p in sorted(paths) if (root / p).exists()]


def walk_code_files(root: Path, limit: int = 5000) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() in CODE_SUFFIXES:
                files.append(p)
                if len(files) >= limit:
                    return files
    return files


def is_test_file(path: Path) -> bool:
    s = str(path).lower()
    return any(h in s for h in TEST_HINTS)


def production_code_changed(files: Iterable[Path]) -> bool:
    return any(p.suffix.lower() in CODE_SUFFIXES and not is_test_file(p) for p in files)


def read_text(path: Path) -> str:
    try:
        if path.stat().st_size > 1_000_000:
            return ""
        return path.read_text(errors="ignore")
    except Exception:
        return ""


def added_lines_by_file(root: Path) -> dict[Path, list[tuple[int, str]]]:
    """Return added lines from git diff. Fallback caller scans whole files."""
    if not is_git_repo(root):
        return {}
    proc = subprocess.run(["git", "diff", "--unified=0", "--no-ext-diff", "HEAD"], cwd=str(root), text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    if proc.returncode != 0 or not proc.stdout:
        return {}
    result: dict[Path, list[tuple[int, str]]] = {}
    current: Path | None = None
    new_line_no = 0
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current = root / line[6:]
            result.setdefault(current, [])
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            new_line_no = int(m.group(1)) if m else 0
        elif current is not None:
            if line.startswith("+") and not line.startswith("+++"):
                result.setdefault(current, []).append((new_line_no, line[1:]))
                new_line_no += 1
            elif not line.startswith("-"):
                new_line_no += 1
    return result


def static_scan(root: Path, scope_files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    added = added_lines_by_file(root)
    if added:
        items = [(p, lines) for p, lines in added.items() if p.exists() and p.suffix.lower() in CODE_SUFFIXES]
    else:
        files = [p for p in scope_files if p.suffix.lower() in CODE_SUFFIXES]
        items = []
        for p in files[:1000]:
            text = read_text(p)
            if text:
                items.append((p, list(enumerate(text.splitlines(), start=1))))
    for path, lines in items:
        rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
        for line_no, line in lines:
            if len(line) > 4000:
                continue
            for severity, rule, msg, pattern in STATIC_PATTERNS:
                if pattern.search(line):
                    findings.append(Finding(severity, rule, rel, line_no, msg, line.strip()[:300]))
    return findings


def has_file(root: Path, *names: str) -> bool:
    return any((root / n).exists() for n in names)


def command_exists(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def package_manager(root: Path) -> str:
    try:
        pkg = json.loads((root / "package.json").read_text()) if (root / "package.json").exists() else {}
        pm = str(pkg.get("packageManager", ""))
        if pm.startswith("pnpm") and command_exists("pnpm"):
            return "pnpm"
        if pm.startswith("yarn") and command_exists("yarn"):
            return "yarn"
    except Exception:
        pass
    if (root / "pnpm-lock.yaml").exists() and command_exists("pnpm"):
        return "pnpm"
    if (root / "yarn.lock").exists() and command_exists("yarn"):
        return "yarn"
    return "npm"


def package_scripts(root: Path) -> dict[str, str]:
    try:
        return json.loads((root / "package.json").read_text()).get("scripts", {})
    except Exception:
        return {}


def detect_checks(root: Path, scope_files: list[Path], full: bool) -> tuple[list[list[str]], list[list[str]], list[list[str]]]:
    static_cmds: list[list[str]] = []
    test_cmds: list[list[str]] = []
    info_cmds: list[list[str]] = []

    if is_git_repo(root):
        static_cmds.append(["git", "diff", "--check"])

    # CodeGraph status is informational but useful for Sonar-like impact context.
    if command_exists("codegraph"):
        info_cmds.append(["codegraph", "status", str(root)])

    suffixes = {p.suffix.lower() for p in (scope_files or walk_code_files(root, 1000))}

    if ".py" in suffixes or has_file(root, "pyproject.toml", "pytest.ini", "setup.cfg", "setup.py"):
        if command_exists("ruff"):
            static_cmds.append(["ruff", "check", "."])
        elif command_exists("uv") and (root / "uv.lock").exists():
            static_cmds.append(["uv", "run", "ruff", "check", "."])
        if command_exists("mypy"):
            static_cmds.append(["mypy", ".", "--ignore-missing-imports"])
        if command_exists("bandit"):
            static_cmds.append(["bandit", "-q", "-r", "."])
        if (root / "tests").exists() or any(is_test_file(p) and p.suffix == ".py" for p in scope_files):
            if command_exists("uv") and (root / "uv.lock").exists():
                test_cmds.append(["uv", "run", "pytest", "--tb=short", "-q"])
            else:
                test_cmds.append([sys.executable, "-m", "pytest", "--tb=short", "-q"])

    if has_file(root, "package.json"):
        pm = package_manager(root)
        scripts = package_scripts(root)
        runner = [pm, "run"] if pm in {"npm", "pnpm", "yarn"} else ["npm", "run"]
        for name in ("lint", "typecheck", "check"):
            if name in scripts:
                static_cmds.append(runner + [name])
        if "test" in scripts:
            if pm == "npm":
                test_cmds.append(["npm", "test", "--", "--runInBand"] if "jest" in scripts.get("test", "") else ["npm", "test"])
            else:
                test_cmds.append([pm, "test"])
        if command_exists("npx") and not any("lint" in c for c in scripts):
            # Only if eslint config is present; avoid expensive auto-installs.
            if any((root / n).exists() for n in ["eslint.config.js", ".eslintrc", ".eslintrc.js", ".eslintrc.json"]):
                static_cmds.append(["npx", "--no-install", "eslint", "."])
        if command_exists("npx") and has_file(root, "tsconfig.json") and "typecheck" not in scripts:
            static_cmds.append(["npx", "--no-install", "tsc", "--noEmit"])

    if has_file(root, "go.mod"):
        static_cmds.append(["go", "vet", "./..."])
        test_cmds.append(["go", "test", "./..."])

    if has_file(root, "Cargo.toml"):
        static_cmds.append(["cargo", "clippy", "--", "-D", "warnings"])
        test_cmds.append(["cargo", "test"])

    if has_file(root, "pom.xml") and command_exists("mvn"):
        test_cmds.append(["mvn", "test"])
    if has_file(root, "build.gradle", "build.gradle.kts") and (root / "gradlew").exists():
        test_cmds.append(["./gradlew", "test"])

    # De-duplicate while preserving order.
    def dedupe(cmds: list[list[str]]) -> list[list[str]]:
        seen = set(); out = []
        for c in cmds:
            key = tuple(c)
            if key not in seen:
                seen.add(key); out.append(c)
        return out
    return dedupe(info_cmds), dedupe(static_cmds), dedupe(test_cmds)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run Anti-Slop Coder quality gate")
    ap.add_argument("path", nargs="?", default=".", help="repository/project path")
    ap.add_argument("--full", action="store_true", help="scan all code files, not just changed files")
    ap.add_argument("--json", action="store_true", help="emit JSON only")
    ap.add_argument("--no-fail-on-missing-tests", action="store_true", help="do not fail when code changed but no tests are detected")
    ap.add_argument("--timeout", type=int, default=600, help="per-command timeout seconds")
    args = ap.parse_args()

    start = Path(args.path).resolve()
    root = git_root(start)
    changed = changed_files(root)
    scope = walk_code_files(root) if args.full or not changed else changed
    prod_changed = production_code_changed(changed if changed else scope)

    findings = static_scan(root, scope)
    info_cmds, static_cmds, test_cmds = detect_checks(root, scope, args.full)

    checks: list[Check] = []
    for cmd in info_cmds:
        c = run(cmd, root, min(args.timeout, 120))
        # Info checks do not fail the gate. CodeGraph exits 0 even when a path is
        # not initialized, so surface that as skipped instead of a false pass.
        if cmd[:2] == ["codegraph", "status"] and "Not initialized" in c.output_tail:
            c.status = "skip"
            c.reason = "codegraph not initialized for this path"
        elif c.status == "fail":
            c.status = "skip"
            c.reason = c.reason or "informational check unavailable/not initialized"
        checks.append(c)
    for cmd in static_cmds:
        checks.append(run(cmd, root, args.timeout))
    for cmd in test_cmds:
        checks.append(run(cmd, root, args.timeout))

    critical_findings = [f for f in findings if f.severity == "critical"]
    major_findings = [f for f in findings if f.severity == "major"]
    failed_checks = [c for c in checks if c.status == "fail"]
    built_in_static_ran = any(p.suffix.lower() in CODE_SUFFIXES for p in scope)
    ran_static = built_in_static_ran or any(c.status in {"pass", "fail"} for c in checks if c.command in static_cmds)
    ran_tests = any(c.status in {"pass", "fail"} for c in checks if c.command in test_cmds)

    gate_fail_reasons: list[str] = []
    if critical_findings:
        gate_fail_reasons.append(f"critical static findings: {len(critical_findings)}")
    if major_findings:
        gate_fail_reasons.append(f"major slop/static findings: {len(major_findings)}")
    if failed_checks:
        gate_fail_reasons.append(f"failed commands: {len(failed_checks)}")
    if prod_changed and not ran_static:
        gate_fail_reasons.append("production code changed but no project-native static analysis ran")
    if prod_changed and not ran_tests and not args.no_fail_on_missing_tests:
        gate_fail_reasons.append("production code changed but no tests were detected/run")

    passed = not gate_fail_reasons
    report = {
        "gate": "PASS" if passed else "FAIL",
        "root": str(root),
        "changed_files": [str(p.relative_to(root)) if p.is_relative_to(root) else str(p) for p in changed],
        "production_code_changed": prod_changed,
        "summary": {
            "findings": len(findings),
            "critical_findings": len(critical_findings),
            "major_findings": len(major_findings),
            "checks": len(checks),
            "failed_checks": len(failed_checks),
            "ran_static": ran_static,
            "ran_tests": ran_tests,
        },
        "fail_reasons": gate_fail_reasons,
        "findings": [asdict(f) for f in findings[:200]],
        "checks": [asdict(c) for c in checks],
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Anti-Slop Quality Gate: {report['gate']}")
        print(f"Root: {root}")
        print(f"Changed files: {len(changed)} | production_code_changed={prod_changed}")
        print(f"Static findings: {len(findings)} (critical={len(critical_findings)}, major={len(major_findings)})")
        print(f"Checks run: {len(checks)} | failed={len(failed_checks)} | ran_static={ran_static} | ran_tests={ran_tests}")
        if gate_fail_reasons:
            print("\nFail reasons:")
            for r in gate_fail_reasons:
                print(f"- {r}")
        if findings:
            print("\nFindings:")
            for f in findings[:50]:
                print(f"- [{f.severity}] {f.rule} {f.path}:{f.line}: {f.message} :: {f.sample}")
        if checks:
            print("\nChecks:")
            for c in checks:
                status = c.status.upper()
                print(f"- {status}: {c.name}" + (f" ({c.reason})" if c.reason else ""))
                if c.status == "fail" and c.output_tail:
                    print("  tail:")
                    for line in c.output_tail.splitlines()[-12:]:
                        print(f"    {line}")
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
