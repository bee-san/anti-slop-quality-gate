# Contributing

Anti-Slop should stay small, deterministic, and explainable.

1. Fork the repository and create a branch.
2. Add a regression test for every new detector or project check.
3. Avoid rules that create broad, unactionable false positives.
4. Do not auto-install project tools during a gate run.
5. Run `python3 -m unittest discover -s tests -v`.
6. Open a focused pull request with before-and-after examples.

Security findings can be reported privately through GitHub's security-advisory flow.
