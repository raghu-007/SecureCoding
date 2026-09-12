# OWASP Top 10:2025 — learning and coverage map

This is an awareness guide, not proof of complete implementation or compliance.
Category IDs below refer to the [official 2025 release](https://top10.owasp.org/2025/).
The older 2021 list has different numbering; SSRF is now included within A01.

| 2025 category | Practical question | Repository coverage |
| --- | --- | --- |
| A01 — Broken Access Control | Is this actor permitted to access this object and destination? | File containment lesson only; application authorization and SSRF discussed in best practices |
| A02 — Security Misconfiguration | Are deployment settings and defaults appropriate? | Guidance only |
| A03 — Software Supply Chain Failures | Can dependencies, build inputs and delivery be trusted? | Pinned CI actions and dependency guidance; no supply-chain attack lab |
| A04 — Cryptographic Failures | Are secrets protected with suitable cryptographic primitives? | Python salted password-KDF lesson; no encryption lab |
| A05 — Injection | Can input become instructions? | SQLite injection comparison, JavaScript XSS examples and bounded arithmetic parser |
| A06 — Insecure Design | Do workflows handle misuse and resource limits? | Bounded helper examples; threat modeling and business-logic labs remain |
| A07 — Authentication Failures | Are credentials and sessions verified correctly? | Python hashing, session and rate-limit lessons; no complete login/MFA service |
| A08 — Software or Data Integrity Failures | Is modified or untrusted code/data rejected? | Guidance only; signature/serialization lessons remain |
| A09 — Security Logging and Alerting Failures | Can meaningful events be investigated without leaking sensitive data? | Redaction guidance; no alerting pipeline |
| A10 — Mishandling of Exceptional Conditions | Do errors and resource exhaustion fail safely? | Input rejection, capacity limits and boundary tests; broader failure scenarios remain |

The category names above follow OWASP's terminology. The examples are authored for
this repository and do not imply OWASP endorsement.

## Suggested learning order

1. Run the input validators and inspect the rejected cases in tests.
2. Compare the SQLite injection functions with their parameterized equivalents.
3. Read the XSS lesson: text insertion, rich HTML sanitization, URL validation and
   arithmetic parsing have different responsibilities.
4. Inspect expiry and concurrent-attempt tests in the authentication lesson.
5. Review [best practices](BEST_PRACTICES.md) for deployment controls not implemented
   by these isolated functions.

## Useful next lessons

Add tested object-level authorization, CSRF request verification, outbound-request
policy enforcement, signed-data verification and structured security-event handling.
Each lesson should include a realistic misuse case, a positive case, and limitations.
A checkmark in a table is not a substitute for runnable evidence.

References: [OWASP Top 10 project](https://owasp.org/www-project-top-ten/) and
[OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/).
