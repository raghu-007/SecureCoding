# Review and compatibility notes

Reviewed on 2026-09-12 against upstream commit
`dc54c6a55dd47c505152233c278ba0f5ced0b6e3`.

## Corrections

- Python email/username checks previously accepted a trailing newline, and age
  parsing coerced booleans. The validators now enforce explicit full-input contracts.
- JavaScript integer parsing previously accepted suffixes and truncated fractions.
  It now requires complete decimal input and safe-integer bounds.
- JavaScript record validation accepted inherited fields and extra keys. It now
  checks plain records, rejects accessors/unknown keys, handles non-finite numbers,
  and avoids stateful regular-expression results.
- The arithmetic helper labeled secure previously constructed a JavaScript function
  after deleting input characters. It now parses a bounded arithmetic grammar.
- Removed regex tag stripping, the pretend DOMPurify integration and dynamically
  injected CSP advice from the defensive examples.
- Replaced the documented string-prefix file-path check with a tested
  directory-component containment helper, including a symlink-to-sibling regression.
- SQL password verification now derives a salted hash from the submitted password.
  Bound LIKE queries escape wildcards when performing literal substring searches.
- Session records are immutable, exact expiry is enforced, and session/rate-limit
  storage is bounded. Rate admission is atomic within one process.
- Authentication demos no longer print token values or plaintext passwords.
- Replaced obsolete password-composition and X-XSS-Protection advice, incomplete
  SSRF sample code, and unsupported full-coverage claims. The awareness map uses
  OWASP 2025 terminology.

## Helper API changes

| Previous usage | Current behavior |
| --- | --- |
| validate_amount returned a float | Returns Decimal; accepts a bounded decimal string |
| sanitize_html stripped markup | Compatibility alias for escape_html_text; preserves and encodes text |
| stripHtmlTags / sanitizeWithDOMPurify | Removed; use textContent/text encoding or integrate a real rich-HTML sanitizer |
| RateLimiter.is_allowed plus record_attempt | Use try_acquire for one atomic check-and-consume operation |
| SQL secure_login / secure_insert_user accepted stored hashes | Accept a supplied password and derive its hash server-side |
| Password character-class rules | Example 15–128 code-point passphrase policy with a tiny demonstration blocklist |

## Verification scope

The tests exercise local input rejection, SQL behavior, KDF verification, path
containment, expiry, resource capacity and concurrent admission. The JavaScript suite
runs with dynamic string code generation disabled.

No real infrastructure is scanned or modified. This review does not certify an
application, provide full repository-history secret scanning, or replace testing
an actual browser/framework integration. Consult the PR and CI run for the exact
runtime versions and observed results.
