# Secure coding cheatsheet

| Task | Preferred pattern | Important boundary |
| --- | --- | --- |
| Validate an integer | Whole-input syntax check plus safe range | Avoid partial parsing and boolean coercion |
| Parse money | Decimal strings and exact decimal arithmetic | Define scale, rounding and currency |
| Render ordinary text | DOM textContent or HTML text encoding | Encoding depends on the output context |
| Render rich HTML | Maintained sanitizer with an explicit policy | Regex stripping is not sanitization |
| Query SQL | Bound parameters | Allowlist dynamic identifiers separately |
| Store passwords | Maintained password KDF with random salt | Store cost/algorithm and support upgrades |
| Authenticate | Fetch the record, verify the supplied password | Never accept a stored hash as a credential |
| Limit attempts | Atomic check-and-consume | In-memory limits apply to one process |
| Manage sessions | Opaque tokens, expiry, logout and rotation | Helpers here do not implement a full auth service |
| Access uploaded files | Generated names and directory containment | Consider symlinks, races and overwrite behavior |
| Make outbound requests | Destination/egress policy and redirect checks | Browser-link validation is not an SSRF defense |
| Protect cookie mutations | Server-validated CSRF controls | SameSite alone does not cover every scenario |
| Log events | Structured, bounded, redacted records | Exclude passwords, token values and personal data |

## Run the local checks

From the repository root:

```bash
python -m unittest discover -s tests -v
node --disallow-code-generation-from-strings --test tests/security.test.cjs
```

The runnable examples have no third-party packages. If you add dependencies, lock
and review them and use tools such as pip-audit or npm audit for advisories. Passing
those tools does not cover application logic or deliberately vulnerable lessons.

Read [the full guidance](BEST_PRACTICES.md) before adapting a pattern, and use the
[current OWASP category map](OWASP_TOP_10.md) to find coverage gaps.
