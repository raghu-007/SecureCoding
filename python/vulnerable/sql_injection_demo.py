"""
SQL Injection Examples
======================
Demonstrating VULNERABLE vs SECURE database query patterns.

⚠️ WARNING: The vulnerable examples in this file are for educational 
purposes only. NEVER use these patterns in production code!
"""

import hashlib
import hmac
import secrets
import sqlite3
from typing import Optional, List, Dict, Any


# =============================================================================
# Database Setup (for demonstration)
# =============================================================================

def setup_demo_database() -> sqlite3.Connection:
    """Create an in-memory database with sample data."""
    conn = sqlite3.connect(':memory:')
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            email TEXT,
            password_hash BLOB,
            salt BLOB,
            is_admin INTEGER DEFAULT 0
        )
    ''')
    
    # These passwords are public, local test fixtures, never real credentials.
    users = []
    for user_id, username, email, is_admin in [
        (1, "admin", "admin@example.com", 1),
        (2, "john_doe", "john@example.com", 0),
        (3, "jane_smith", "jane@example.com", 0),
    ]:
        salt = secrets.token_bytes(32)
        digest = hashlib.pbkdf2_hmac(
            "sha256", ("demo passphrase for " + username).encode(), salt, 600_000
        )
        users.append((user_id, username, email, digest, salt, is_admin))
    cursor.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)", users)

    conn.commit()
    return conn


# =============================================================================
# ❌ VULNERABLE Examples - DO NOT USE!
# =============================================================================

def vulnerable_get_user(conn: sqlite3.Connection, username: str) -> Optional[Dict]:
    """
    ❌ VULNERABLE: SQL Injection possible!
    
    An attacker could input: ' OR '1'='1
    This removes the username filter; this helper returns only the first row.
    SQLite execute() rejects stacked statements, but single-statement injection remains.
    """
    cursor = conn.cursor()
    
    # ❌ NEVER do this - string concatenation with user input
    query = f"SELECT * FROM users WHERE username = '{username}'"
    
    print(f"  [VULNERABLE] Executing: {query}")
    cursor.execute(query)
    
    row = cursor.fetchone()
    if row:
        return {'id': row[0], 'username': row[1], 'email': row[2]}
    return None


def vulnerable_search_users(conn: sqlite3.Connection, search_term: str) -> List[Dict]:
    """
    ❌ VULNERABLE: SQL Injection in LIKE clause!
    
    An attacker could input: %' OR '1'='1
    """
    cursor = conn.cursor()
    
    # ❌ NEVER do this
    query = f"SELECT * FROM users WHERE username LIKE '%{search_term}%'"
    
    print(f"  [VULNERABLE] Executing: {query}")
    cursor.execute(query)
    
    return [{'id': r[0], 'username': r[1], 'email': r[2]} for r in cursor.fetchall()]


def vulnerable_login(conn: sqlite3.Connection, username: str, password: str) -> bool:
    """
    ❌ VULNERABLE: Classic authentication bypass!
    
    An attacker could input:
    - username: admin' --
    - password: anything
    
    This comments out the password check!
    """
    cursor = conn.cursor()
    
    # ❌ NEVER do this
    query = f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{password}'"
    
    print(f"  [VULNERABLE] Executing: {query}")
    cursor.execute(query)
    
    return cursor.fetchone() is not None


# =============================================================================
# ✅ SECURE Examples - Use These Patterns!
# =============================================================================

def secure_get_user(conn: sqlite3.Connection, username: str) -> Optional[Dict]:
    """
    ✅ SECURE: Using parameterized queries.
    
    The driver binds the value as data rather than interpolating SQL syntax.
    Dynamic identifiers and authorization still require separate controls.
    """
    cursor = conn.cursor()
    
    # ✅ Always use parameterized queries
    query = "SELECT * FROM users WHERE username = ?"
    
    cursor.execute(query, (username,))
    
    row = cursor.fetchone()
    if row:
        return {'id': row[0], 'username': row[1], 'email': row[2]}
    return None


def secure_search_users(conn: sqlite3.Connection, search_term: str) -> List[Dict]:
    """
    ✅ SECURE: Parameterized LIKE query.
    
    Values are bound; user-supplied LIKE wildcards are escaped for literal matching.
    """
    cursor = conn.cursor()
    
    # Bind values and escape LIKE metacharacters for a literal substring search.
    query = "SELECT * FROM users WHERE username LIKE ? ESCAPE '\\'"
    escaped = search_term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    cursor.execute(query, ("%" + escaped + "%",))

    return [{'id': r[0], 'username': r[1], 'email': r[2]} for r in cursor.fetchall()]


def secure_login(conn: sqlite3.Connection, username: str, password: str) -> bool:
    """Bind the username, then verify the supplied password against its salted hash.

    This local SQL lesson has no HTTP endpoint, authorization or login throttling.
    Never accept a stored password hash as a login credential. Missing users also
    perform the KDF; this reduces a simple timing discrepancy, not all side channels.
    """
    if (not isinstance(username, str) or len(username) > 100
            or not isinstance(password, str) or not 1 <= len(password) <= 128):
        return False
    try:
        password_bytes = password.encode("utf-8")
        username.encode("utf-8")
    except UnicodeError:
        return False
    row = conn.execute(
        "SELECT password_hash, salt FROM users WHERE username = ?", (username,)
    ).fetchone()
    stored_hash, salt = row if row else (bytes(32), bytes(32))
    candidate = hashlib.pbkdf2_hmac("sha256", password_bytes, salt, 600_000)
    matches = hmac.compare_digest(candidate, stored_hash)
    return row is not None and matches


def secure_get_user_by_id(conn: sqlite3.Connection, user_id: int) -> Optional[Dict]:
    """
    ✅ SECURE: Even for numeric values, use parameters.
    
    This also validates that user_id is actually an integer.
    """
    cursor = conn.cursor()
    
    # Validate input type first
    if type(user_id) is not int or user_id <= 0:
        raise ValueError("user_id must be a positive integer")
    
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
    
    row = cursor.fetchone()
    if row:
        return {'id': row[0], 'username': row[1], 'email': row[2]}
    return None


def secure_insert_user(
    conn: sqlite3.Connection, username: str, email: str, password: str
) -> int:
    """Hash on the server and insert using bound values. Registration policy is separate."""
    if not isinstance(password, str) or not 1 <= len(password) <= 128:
        raise ValueError("Password must contain 1–128 characters")
    salt = secrets.token_bytes(32)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)
    cursor = conn.execute(
        "INSERT INTO users (username, email, password_hash, salt) VALUES (?, ?, ?, ?)",
        (username, email, digest, salt),
    )
    conn.commit()
    return cursor.lastrowid


# =============================================================================
# Demo: Attack Simulation
# =============================================================================

def demonstrate_attack():
    """Show how SQL injection attacks work and how to prevent them."""
    
    print("=" * 70)
    print("SQL Injection Demonstration")
    print("=" * 70)
    
    conn = setup_demo_database()
    
    # Normal usage
    print("\n📌 Normal Query (username='john_doe'):")
    print("-" * 50)
    print("  VULNERABLE:", vulnerable_get_user(conn, "john_doe"))
    print("  SECURE:", secure_get_user(conn, "john_doe"))
    
    # SQL Injection Attack #1: Bypass the username filter
    print("\n🚨 Attack #1: Bypass the username filter (username=\"' OR '1'='1\"):")
    print("-" * 50)
    malicious_input = "' OR '1'='1"
    print("  VULNERABLE:", vulnerable_get_user(conn, malicious_input))
    print("  SECURE:", secure_get_user(conn, malicious_input))
    
    # SQL Injection Attack #2: Authentication bypass
    print("\n🚨 Attack #2: Authentication bypass (username=\"admin' --\"):")
    print("-" * 50)
    malicious_username = "admin' --"
    print("  VULNERABLE login success:", vulnerable_login(conn, malicious_username, "anything"))
    print("  SECURE login success:", secure_login(conn, malicious_username, "anything"))
    
    # SQL Injection Attack #3: LIKE clause injection
    print("\n🚨 Attack #3: LIKE clause injection (search=\"%' OR '1'='1\"):")
    print("-" * 50)
    malicious_search = "%' OR '1'='1"
    print("  VULNERABLE results:", len(vulnerable_search_users(conn, malicious_search)), "users")
    print("  SECURE results:", len(secure_search_users(conn, malicious_search)), "users")
    
    conn.close()
    
    print("\n" + "=" * 70)
    print("Key Takeaways:")
    print("  1. ALWAYS use parameterized queries (? placeholders)")
    print("  2. NEVER concatenate user input into SQL strings")
    print("  3. Use an ORM (SQLAlchemy, Django ORM) for additional safety")
    print("  4. Apply input validation as an additional layer")
    print("=" * 70)


if __name__ == "__main__":
    demonstrate_attack()
