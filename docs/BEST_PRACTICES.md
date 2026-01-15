# Secure Coding Best Practices

> Essential guidelines for writing secure code in any language

## 🔑 Core Principles

### 1. Defense in Depth
Never rely on a single security control. Layer multiple defenses.

### 2. Principle of Least Privilege
Give users and processes only the minimum permissions needed.

### 3. Fail Securely
When errors occur, fail in a way that doesn't expose vulnerabilities.

### 4. Don't Trust Input
Validate, sanitize, and encode all input from external sources.

---

## 🐍 Python Security Best Practices

### Input Validation
```python
# ✅ Use strict type checking and validation
from pydantic import BaseModel, EmailStr, validator

class UserInput(BaseModel):
    email: EmailStr
    age: int
    
    @validator('age')
    def validate_age(cls, v):
        if v < 0 or v > 150:
            raise ValueError('Invalid age')
        return v
```

### Secure Password Handling
```python
# ✅ Use bcrypt or argon2 for passwords
import bcrypt

def hash_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))

def verify_password(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode(), hashed)
```

### SQL Injection Prevention
```python
# ✅ Always use parameterized queries
import sqlite3

def get_user(username: str):
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cursor.fetchone()
```

### Secure File Handling
```python
# ✅ Validate file paths to prevent path traversal
import os
from pathlib import Path

UPLOAD_DIR = Path('/app/uploads').resolve()

def safe_file_path(filename: str) -> Path:
    # Remove any path components
    safe_name = os.path.basename(filename)
    full_path = (UPLOAD_DIR / safe_name).resolve()
    
    # Ensure path is within upload directory
    if not str(full_path).startswith(str(UPLOAD_DIR)):
        raise ValueError("Invalid file path")
    
    return full_path
```

---

## 🟨 JavaScript Security Best Practices

### XSS Prevention
```javascript
// ✅ Sanitize HTML output
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// ✅ Use textContent instead of innerHTML
element.textContent = userInput; // Safe
// element.innerHTML = userInput; // Dangerous!
```

### CSRF Protection
```javascript
// ✅ Include CSRF tokens in requests
async function securePost(url, data) {
    const csrfToken = document.querySelector('meta[name="csrf-token"]').content;
    
    return fetch(url, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrfToken
        },
        body: JSON.stringify(data)
    });
}
```

### Secure Cookie Configuration
```javascript
// ✅ Set secure cookie attributes (Express.js)
app.use(session({
    secret: process.env.SESSION_SECRET,
    cookie: {
        httpOnly: true,   // Prevents JavaScript access
        secure: true,     // HTTPS only
        sameSite: 'strict', // CSRF protection
        maxAge: 3600000   // 1 hour expiry
    }
}));
```

### Content Security Policy
```javascript
// ✅ Set CSP headers (Express.js with Helmet)
const helmet = require('helmet');

app.use(helmet.contentSecurityPolicy({
    directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", "data:", "https:"],
        connectSrc: ["'self'"],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        upgradeInsecureRequests: []
    }
}));
```

---

## 🔒 General Security Guidelines

### Environment Variables
```bash
# ✅ Store secrets in environment variables
DATABASE_URL=postgresql://user:pass@host/db
API_KEY=your-secret-key
JWT_SECRET=your-jwt-secret
```

```python
# ✅ Access secrets safely
import os

database_url = os.environ.get('DATABASE_URL')
if not database_url:
    raise ValueError("DATABASE_URL not configured")
```

### Error Handling
```python
# ✅ Don't expose internal errors to users
try:
    result = dangerous_operation()
except Exception as e:
    # Log the full error internally
    logger.error(f"Operation failed: {e}", exc_info=True)
    # Return generic message to user
    raise HTTPException(status_code=500, detail="An error occurred")
```

### Rate Limiting
```javascript
// ✅ Implement rate limiting (Express.js)
const rateLimit = require('express-rate-limit');

const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // limit each IP to 100 requests per window
    message: 'Too many requests, please try again later'
});

app.use('/api/', limiter);
```

---

## 📋 Security Checklist

### Before Deployment
- [ ] All dependencies are up to date
- [ ] No hardcoded secrets in code
- [ ] Input validation on all endpoints
- [ ] Authentication and authorization tested
- [ ] HTTPS enforced
- [ ] Security headers configured
- [ ] Error messages don't leak info
- [ ] Logging configured properly
- [ ] Rate limiting implemented
- [ ] CSRF protection enabled

---

## 📚 Further Reading

- [OWASP Secure Coding Practices](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/)
- [Python Security Best Practices](https://python.org/dev/security/)
- [Node.js Security Best Practices](https://nodejs.org/en/docs/guides/security/)
