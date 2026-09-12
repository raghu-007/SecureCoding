# Security policy

## Intended scope

SecureCoding is an educational collection with deliberately vulnerable examples.
It is not a production authentication library, a deployed web application, or an
assurance that downstream applications are secure.

Run lessons with an ordinary user account, local test data and no production
credentials. The SQL demo uses in-memory SQLite; the Node XSS command prints examples.
Do not expose vulnerable functions through a service.

## Known boundaries

- In-memory sessions and rate limits do not coordinate across processes. Session
  IP/user-agent fields are metadata, not authentication checks.
- Email/password validation uses example policies; the tiny password blocklist is
  not a comprehensive breached-password dataset.
- HTML text encoding does not sanitize rich HTML or protect other output contexts.
- Browser-link validation does not enforce an outbound network/SSRF policy.
- File-path validation assumes the storage directory cannot be modified by an
  attacker between checking and opening. It does not implement race-free file I/O.
- Regression tests check specific properties. DOM tests use an adapter; a real
  browser and complete application still require their own security testing.
- The runnable lessons have no third-party packages. CI actions and runtimes still
  require maintenance and security updates.

## Reporting unintended vulnerabilities

Use GitHub's private vulnerability reporting if it is enabled for this repository.
Otherwise, open an issue requesting a private contact route without posting
credentials, personal data or a live exploit against another system.

Include the affected file/function, local reproduction, expected behavior and a
suggested fix when possible. Deliberately unsafe functions are teaching examples;
unexpected weaknesses in a defensive counterpart or misleading guidance are valid
reports.

If a real credential was exposed, revoke or rotate it with its issuer. Removing it
from a branch does not remove it from history or make it unusable.
