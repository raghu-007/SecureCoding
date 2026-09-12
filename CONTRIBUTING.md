# Contributing to SecureCoding

Contribute a focused lesson or a demonstrated correction with an explanation and
regression test. Use Python 3.11+ or Node.js 22+ and keep the default exercises local
and dependency-free where practical.

## Before submitting

1. Explain the input contract, protected operation and assumptions.
2. Clearly label deliberately vulnerable functions and keep their demonstrations
   isolated from production systems and real credentials.
3. Include valid input, the misuse case, and important boundary/error behavior.
4. Distinguish runnable code from illustrative integration snippets. Do not mark an
   entire OWASP category implemented because one helper relates to it.
5. Update the README coverage table and documentation when an API or behavior changes.
6. Run the verification commands from the repository root:

```bash
python -m unittest discover -s tests -v
node --disallow-code-generation-from-strings --test tests/security.test.cjs
```

Use descriptive names, explicit error behavior, docstrings/JSDoc and readable code.
There is no configured Black or ESLint requirement; do not claim checks were run
when their configuration and dependencies are absent.

Open a pull request with the problem, resulting behavior, verification evidence and
remaining limitations. For unintended security defects, follow [SECURITY.md](SECURITY.md).
