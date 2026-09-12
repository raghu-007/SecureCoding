# Secure coding best practices

Every helper needs a defined input contract and a stated threat model. Validate
server-side, authorize the requested operation, use APIs that keep data separate
from instructions, and encode at the point of output.

## Validate complete inputs

Reject wrong types rather than coercing them. A number parser accepting the beginning
of `12abc` has not validated the input. Python's examples use whole-string matching;
the JavaScript integer helper also requires a safe integer.

Currency uses Python `Decimal`; this lesson accepts nonnegative ASCII decimal
strings with at most two fractional digits. It rejects exponents, whitespace and
non-finite values. Applications must separately specify currency, rounding and limits.

The email helpers check a deliberately limited ASCII format. They do not prove that
a mailbox exists or belongs to a user. The JavaScript record helper is a flat schema
example that rejects extra fields; complex nested input needs a maintained schema
validator and request-body limits before parsing.

## Keep HTML text, rich HTML and other contexts distinct

Use `element.textContent = value` for ordinary browser text. Python's
`escape_html_text` and JavaScript's `escapeHtml` encode plain HTML text.
They do not preserve rich markup or provide JavaScript, CSS or URL escaping.

Regex tag stripping is not a sanitizer. If a feature truly needs rich HTML, integrate
a maintained sanitizer such as DOMPurify with a narrow element/attribute policy,
and test it in the actual browser environment. This repository does not bundle that
integration. Deliver CSP through HTTP response headers; dynamically adding a meta
tag is not a substitute. [OWASP XSS guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html).

## Passwords and authentication

Allow long passphrases and Unicode without mandatory character-class mixtures. The
example uses 15–128 code points for a single-factor scenario, does not silently trim
or truncate, and demonstrates a small blocklist. Real registration needs a maintained
compromised-password check, appropriate MFA and recovery controls.
[OWASP authentication guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html).

Prefer Argon2id through a maintained implementation for new applications. The
dependency-free PBKDF2 lesson uses SHA-256, 600,000 iterations and a fresh salt.
Benchmark KDF cost, bound password input, and persist the algorithm, cost, salt and
digest together to support migration. Raw SHA-256 is not a password KDF; bcrypt
requires attention to its 72-byte input limit.
[OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

The SQL lesson fetches a stored hash with a bound username and verifies the submitted
password. A stored hash must never become an accepted login credential. Real login
flows also need authorization, throttling, generic errors, session rotation and
secure transport.

SessionManager is bounded and thread-safe within one process, with absolute expiry
and explicit logout. It has no shared persistent store or idle expiry. IP and
user-agent fields are descriptive metadata, not identity proof. Retain such data
only when needed. RateLimiter.try_acquire checks and consumes a slot atomically;
multiple processes require a shared atomic store and an explicit trusted-proxy policy.

## Bind SQL values

```python
row = connection.execute(
    "SELECT id, username FROM users WHERE username = ?", (username,)
).fetchone()
```

Parameters bind values, not table/column identifiers. Choose dynamic identifiers from
a fixed allowlist. The SQL lesson also escapes LIKE wildcards when the intended
operation is a literal substring search. ORMs can still be misused through raw SQL.
[OWASP SQL injection guidance](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html).

## Constrain file access

Use the tested helper from the repository root:

```python
from python.examples.file_handling import safe_file_path

destination = safe_file_path("/app/uploads", "server-generated-id.json")
```

The base directory must already exist. The helper rejects path components and
reserved names, resolves existing symlinks, and checks directory components rather
than string prefixes. A path under `uploads-private` is not inside `uploads`.

This validation cannot prevent a symlink being changed before the file is opened.
The storage directory must be controlled by the application administrator. Where
attackers can alter it, use appropriate OS-level directory-relative/no-follow
operations. For uploads, generate storage names, enforce size/content rules, prevent
unintended overwrites and keep files outside the served web root. A sanitized display
filename alone does not provide these protections.

## Treat browser links and server requests differently

validateUrl checks an absolute HTTP(S) browser link and rejects credentials and
control characters. It intentionally accepts localhost links; do not use it as an
SSRF filter.

For outbound server requests, prefer fixed service destinations. When dynamic
destinations are essential, constrain scheme/port/host, enforce resolved-address and
network egress policy, prevent DNS rebinding, and reject or revalidate redirects.
Apply connect/read timeouts and response-size limits. A hostname check followed by
an unrestricted redirect-following request is incomplete.
[OWASP SSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

## Web integration and logging

These lessons do not implement a web framework. When integrating them:

- Enforce server-side authorization for every object and action.
- Use framework CSRF protection for cookie-authenticated mutations. Sending a token
  is useful only when the server verifies it; SameSite is an additional layer.
- Configure Secure, HttpOnly and suitable SameSite cookies, plus server-side expiry
  and rotation.
- Set CSP and other response headers for the actual application. Enable HSTS only
  with the necessary HTTPS/subdomain deployment guarantees. Avoid obsolete
  X-XSS-Protection filtering.
- Log structured event identifiers and outcomes, not arbitrary request bodies,
  passwords, bearer tokens, raw database errors or unredacted personal data.
- Keep secrets outside source control, grant minimum permissions and revoke exposed
  credentials; deleting a file does not revoke its contents.

See the [OWASP HTTP header guide](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
and [security policy](../SECURITY.md). Adding a library or header alone does not prove
the surrounding application is secure.
