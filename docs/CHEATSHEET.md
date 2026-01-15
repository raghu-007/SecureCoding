# 🔐 Secure Coding Cheatsheet

> Quick reference for common security patterns

## Input Validation

| Language | Secure Pattern |
|----------|---------------|
| Python | `pydantic`, `marshmallow`, regex validation |
| JavaScript | `joi`, `yup`, `validator.js` |

## SQL Injection Prevention

```python
# Python - Parameterized queries
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
```

```javascript
// JavaScript - Prepared statements
db.query('SELECT * FROM users WHERE id = $1', [userId]);
```

## Password Hashing

| ✅ Use | ❌ Avoid |
|--------|---------|
| bcrypt | MD5 |
| argon2 | SHA1 |
| scrypt | Plain SHA256 |

```python
# Python
import bcrypt
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(12))
```

```javascript
// JavaScript
const bcrypt = require('bcrypt');
const hashed = await bcrypt.hash(password, 12);
```

## XSS Prevention

```javascript
// Escape HTML
element.textContent = userInput; // ✅ Safe
element.innerHTML = userInput;   // ❌ Dangerous

// CSP Header
Content-Security-Policy: default-src 'self';
```

## CSRF Protection

```html
<!-- Include token in forms -->
<input type="hidden" name="csrf_token" value="{{ csrf_token }}">
```

```javascript
// Include in AJAX requests
headers: { 'X-CSRF-Token': csrfToken }
```

## Secure Headers

```
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 1; mode=block
Content-Security-Policy: default-src 'self'
```

## Secrets Management

| ✅ Do | ❌ Don't |
|-------|---------|
| Use environment variables | Hardcode in source |
| Use secrets manager | Commit .env files |
| Rotate keys regularly | Share via chat/email |

## Session Security

```javascript
// Secure cookie settings
{
    httpOnly: true,    // No JS access
    secure: true,      // HTTPS only
    sameSite: 'strict' // CSRF protection
}
```

## File Upload Security

1. Validate file type (check magic bytes, not just extension)
2. Limit file size
3. Generate random filenames
4. Store outside web root
5. Scan for malware

## API Security

- Use HTTPS only
- Implement rate limiting
- Validate all inputs
- Use API keys/OAuth
- Log all requests
- Version your API

## Logging Security

### ✅ Log These
- Authentication events
- Access control failures
- Input validation failures
- Exceptions

### ❌ Never Log
- Passwords
- Credit card numbers
- Personal data (PII)
- API keys/tokens

## Quick Command Reference

```bash
# Check Python dependencies for vulnerabilities
pip install pip-audit
pip-audit

# Check npm packages
npm audit

# Check for secrets in code
pip install detect-secrets
detect-secrets scan
```

---

**Bookmark this page for quick reference! 🚀**
