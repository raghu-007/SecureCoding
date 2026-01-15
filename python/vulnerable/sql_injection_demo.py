"""
SQL Injection Examples
======================
Demonstrating VULNERABLE vs SECURE database query patterns.

⚠️ WARNING: The vulnerable examples in this file are for educational 
purposes only. NEVER use these patterns in production code!
"""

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
            password_hash TEXT,
            is_admin INTEGER DEFAULT 0
        )
    ''')
    
    # Insert sample data
    users = [
        (1, 'admin', 'admin@example.com', 'hashed_password_1', 1),
        (2, 'john_doe', 'john@example.com', 'hashed_password_2', 0),
        (3, 'jane_smith', 'jane@example.com', 'hashed_password_3', 0),
    ]
    cursor.executemany('INSERT INTO users VALUES (?, ?, ?, ?, ?)', users)
    
    conn.commit()
    return conn


# =============================================================================
# ❌ VULNERABLE Examples - DO NOT USE!
# =============================================================================

def vulnerable_get_user(conn: sqlite3.Connection, username: str) -> Optional[Dict]:
    """
    ❌ VULNERABLE: SQL Injection possible!
    
    An attacker could input: ' OR '1'='1
    This would return all users!
    
    Or even worse: '; DROP TABLE users; --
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
    
    The database driver properly escapes the parameter,
    making SQL injection impossible.
    """
    cursor = conn.cursor()
    
    # ✅ Always use parameterized queries
    query = "SELECT * FROM users WHERE username = ?"
    
    print(f"  [SECURE] Executing: {query} with params: ({username},)")
    cursor.execute(query, (username,))
    
    row = cursor.fetchone()
    if row:
        return {'id': row[0], 'username': row[1], 'email': row[2]}
    return None


def secure_search_users(conn: sqlite3.Connection, search_term: str) -> List[Dict]:
    """
    ✅ SECURE: Parameterized LIKE query.
    
    The % wildcards are added in Python, not in the SQL string.
    """
    cursor = conn.cursor()
    
    # ✅ Add wildcards in parameter, not in query
    query = "SELECT * FROM users WHERE username LIKE ?"
    search_pattern = f"%{search_term}%"
    
    print(f"  [SECURE] Executing: {query} with params: ({search_pattern},)")
    cursor.execute(query, (search_pattern,))
    
    return [{'id': r[0], 'username': r[1], 'email': r[2]} for r in cursor.fetchall()]


def secure_login(conn: sqlite3.Connection, username: str, password_hash: str) -> bool:
    """
    ✅ SECURE: Parameterized authentication query.
    
    Both parameters are properly escaped.
    """
    cursor = conn.cursor()
    
    # ✅ Use parameters for all user input
    query = "SELECT * FROM users WHERE username = ? AND password_hash = ?"
    
    print(f"  [SECURE] Executing with parameterized query")
    cursor.execute(query, (username, password_hash))
    
    return cursor.fetchone() is not None


def secure_get_user_by_id(conn: sqlite3.Connection, user_id: int) -> Optional[Dict]:
    """
    ✅ SECURE: Even for numeric values, use parameters.
    
    This also validates that user_id is actually an integer.
    """
    cursor = conn.cursor()
    
    # Validate input type first
    if not isinstance(user_id, int):
        raise ValueError("user_id must be an integer")
    
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
    
    row = cursor.fetchone()
    if row:
        return {'id': row[0], 'username': row[1], 'email': row[2]}
    return None


def secure_insert_user(
    conn: sqlite3.Connection, 
    username: str, 
    email: str, 
    password_hash: str
) -> int:
    """
    ✅ SECURE: Parameterized INSERT statement.
    """
    cursor = conn.cursor()
    
    query = "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)"
    cursor.execute(query, (username, email, password_hash))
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
    
    # SQL Injection Attack #1: Return all users
    print("\n🚨 Attack #1: Return all users (username=\"' OR '1'='1\"):")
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
