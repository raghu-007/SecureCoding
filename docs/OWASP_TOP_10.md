# OWASP Top 10 (2021) Guide

> Understanding the most critical web application security risks

## Overview

The OWASP Top 10 is a standard awareness document representing a broad consensus about the most critical security risks to web applications.

---

## A01:2021 - Broken Access Control

**Risk**: Users can act outside their intended permissions.

### Common Vulnerabilities
- Bypassing access control checks by modifying URLs
- Viewing or editing someone else's account
- Privilege escalation (acting as admin when logged in as user)
- Missing access control for POST, PUT, DELETE

### Prevention
```python
# ❌ Vulnerable - No access check
def get_user_data(user_id):
    return database.get_user(user_id)

# ✅ Secure - Verify ownership
def get_user_data(user_id, current_user):
    if current_user.id != user_id and not current_user.is_admin:
        raise PermissionError("Access denied")
    return database.get_user(user_id)
```

---

## A02:2021 - Cryptographic Failures

**Risk**: Failure to protect sensitive data with proper encryption.

### Common Vulnerabilities
- Transmitting data in clear text (HTTP, FTP)
- Using weak/deprecated cryptographic algorithms (MD5, SHA1)
- Using default or weak encryption keys
- Not enforcing encryption

### Prevention
```python
# ❌ Vulnerable - Weak hashing
import hashlib
password_hash = hashlib.md5(password.encode()).hexdigest()

# ✅ Secure - Strong password hashing
import bcrypt
password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
```

---

## A03:2021 - Injection

**Risk**: Untrusted data sent to an interpreter as part of a command or query.

### Common Types
- SQL Injection
- NoSQL Injection
- OS Command Injection
- LDAP Injection

### Prevention
```python
# ❌ Vulnerable - SQL Injection
query = f"SELECT * FROM users WHERE username = '{username}'"

# ✅ Secure - Parameterized query
query = "SELECT * FROM users WHERE username = ?"
cursor.execute(query, (username,))
```

---

## A04:2021 - Insecure Design

**Risk**: Flaws in the design and architecture of the application.

### Prevention
- Use threat modeling during design
- Establish secure development lifecycle
- Use secure design patterns
- Limit resource consumption

---

## A05:2021 - Security Misconfiguration

**Risk**: Missing or incorrect security configurations.

### Common Issues
- Default credentials not changed
- Unnecessary features enabled
- Error messages exposing sensitive info
- Missing security headers

### Prevention
```javascript
// ✅ Secure Express.js setup
const helmet = require('helmet');
app.use(helmet()); // Adds security headers

// Disable detailed error messages in production
if (process.env.NODE_ENV === 'production') {
    app.use((err, req, res, next) => {
        res.status(500).send('Something went wrong');
    });
}
```

---

## A06:2021 - Vulnerable and Outdated Components

**Risk**: Using components with known vulnerabilities.

### Prevention
- Regularly update dependencies
- Monitor for vulnerabilities (npm audit, pip-audit)
- Remove unused dependencies
- Use only trusted sources

---

## A07:2021 - Identification and Authentication Failures

**Risk**: Weaknesses in authentication mechanisms.

### Common Issues
- Permitting weak passwords
- Using default credentials
- Missing MFA
- Session tokens in URL

### Prevention
```python
# ✅ Secure password validation
import re

def validate_password(password):
    if len(password) < 12:
        return False, "Password must be at least 12 characters"
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain uppercase"
    if not re.search(r'[a-z]', password):
        return False, "Password must contain lowercase"
    if not re.search(r'\d', password):
        return False, "Password must contain a digit"
    if not re.search(r'[!@#$%^&*]', password):
        return False, "Password must contain a special character"
    return True, "Password is strong"
```

---

## A08:2021 - Software and Data Integrity Failures

**Risk**: Code or data that lacks integrity verification.

### Prevention
- Verify digital signatures
- Use trusted repositories
- Implement CI/CD security checks
- Verify dependency integrity

---

## A09:2021 - Security Logging and Monitoring Failures

**Risk**: Insufficient logging, detection, and response capabilities.

### What to Log
- Authentication successes and failures
- Access control failures
- Input validation failures
- High-value transactions

```python
# ✅ Secure logging
import logging

logger = logging.getLogger('security')

def login(username, password):
    if authenticate(username, password):
        logger.info(f"Successful login for user: {username}")
        return True
    else:
        logger.warning(f"Failed login attempt for user: {username}")
        return False
```

---

## A10:2021 - Server-Side Request Forgery (SSRF)

**Risk**: Application fetches a remote resource without validating the user-supplied URL.

### Prevention
```python
# ❌ Vulnerable - No URL validation
import requests

def fetch_url(url):
    return requests.get(url).text

# ✅ Secure - URL validation
from urllib.parse import urlparse

ALLOWED_HOSTS = ['api.example.com', 'cdn.example.com']

def fetch_url(url):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("URL not allowed")
    if parsed.scheme not in ['http', 'https']:
        raise ValueError("Invalid scheme")
    return requests.get(url).text
```

---

## 📚 Resources

- [OWASP Top 10 Official](https://owasp.org/www-project-top-ten/)
- [OWASP Cheat Sheets](https://cheatsheetseries.owasp.org/)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
