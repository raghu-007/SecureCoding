# 🔐 SecureCoding

Practical Python and JavaScript lessons for understanding unsafe patterns, their
defenses, and the limits of those defenses.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Start here

Use a supported **Python 3.11+** and **Node.js 22+** release. All executable lessons
and tests use their language's standard library; there is nothing to install with
pip or npm. This repository is a collection of lessons, with no web server to deploy.

Clone into your normal projects directory, then run from the repository root:

```bash
git clone https://github.com/raghu-007/SecureCoding.git
cd SecureCoding
python python/examples/input_validation.py
python python/examples/secure_auth.py
node javascript/examples/input_validation.js
```

On Windows, use `py` instead of `python` if that is your configured launcher.
Choose a user-owned directory such as Documents, and run without administrator rights.

## Runnable lessons and actual coverage

| Lesson | Source | What it demonstrates |
| --- | --- | --- |
| Python input validation | [input_validation.py](python/examples/input_validation.py) | Whole-input validation, exact decimal amounts, passphrase policy and HTML text encoding |
| Authentication building blocks | [secure_auth.py](python/examples/secure_auth.py) | Salted PBKDF2, opaque tokens, bounded sessions and atomic rate limiting |
| File containment | [file_handling.py](python/examples/file_handling.py) | Portable names and resolved directory containment under an administrator-owned root |
| SQL injection comparison | [sql_injection_demo.py](python/vulnerable/sql_injection_demo.py) | Local SQLite attacks, bound queries, literal LIKE searches and password verification |
| JavaScript input validation | [input_validation.js](javascript/examples/input_validation.js) | Safe integers, browser-link validation, bounded JSON and strict flat-record schemas |
| XSS and arithmetic comparison | [xss_demo.js](javascript/vulnerable/xss_demo.js) | Text-only DOM rendering and a bounded arithmetic parser |

The [OWASP guide](docs/OWASP_TOP_10.md) covers the **2025 awareness categories**.
It distinguishes executable lessons from documentation-only topics. This repository
does not implement every OWASP category in both languages or certify an application.

## Compare the deliberately unsafe examples

```bash
python python/vulnerable/sql_injection_demo.py
node javascript/vulnerable/xss_demo.js
```

The SQL lesson uses a disposable in-memory database. The Node XSS demo prints
payloads and encoded text; it does not open a browser or execute those payloads.
Functions marked vulnerable remain deliberately unsafe for comparison. Do not expose
them through an application endpoint.

## Verify the lessons

```bash
python -m unittest discover -s tests -v
node --disallow-code-generation-from-strings --test tests/security.test.cjs
```

Regression tests cover malformed inputs, precision/coercion errors, inherited fields,
SQL injection, file-path escapes, expiry boundaries, and concurrent rate-limit
attempts. Node runs with string-based code generation disabled. DOM tests use a
small test adapter; they are not real-browser XSS or layout tests.

[GitHub Actions](.github/workflows/checks.yml) runs these checks on Python 3.11/3.14,
Node 22/24, and Linux/Windows combinations. Actions are pinned to reviewed commit
references with read-only permissions. Check the actual run results before merging.

## Learn the boundaries

- [Best practices](docs/BEST_PRACTICES.md): contracts, context and integration requirements.
- [Cheatsheet](docs/CHEATSHEET.md): concise defensive patterns.
- [OWASP 2025 map](docs/OWASP_TOP_10.md): current categories and remaining coverage.
- [Review and compatibility notes](docs/REVIEW_NOTES.md): corrected patterns and changed helper APIs.
- [Security policy](SECURITY.md): intended use and reporting unintended vulnerabilities.
- [Resources](resources/README.md) and [contribution guide](CONTRIBUTING.md).

The authentication helpers are in-memory demonstrations, not a complete login system.
The email policy accepts a conservative ASCII subset. The password blocklist is a
tiny fixture. Browser URL validation is not SSRF protection. File containment assumes
an attacker cannot modify the storage directory between validation and file access.

Created by Raghu S. Licensed under the [MIT License](LICENSE).
