"""
Secure Authentication Examples
==============================
Demonstrating secure password hashing and authentication patterns.
"""

import hashlib
import secrets
import hmac
import base64
from typing import Tuple, Optional
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


# =============================================================================
# Password Hashing (Using hashlib - for demo purposes)
# In production, use bcrypt or argon2!
# =============================================================================

def hash_password_pbkdf2(password: str, salt: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """
    Hash a password using PBKDF2-HMAC-SHA256.
    
    This is a demonstration. In production, use:
    - bcrypt: pip install bcrypt
    - argon2: pip install argon2-cffi
    
    Args:
        password: Plain text password
        salt: Optional salt (generated if not provided)
        
    Returns:
        Tuple of (hash, salt)
    """
    if salt is None:
        salt = secrets.token_bytes(32)
    
    # Use 600,000 iterations as recommended by OWASP 2023
    password_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        iterations=600000
    )
    
    return password_hash, salt


def verify_password_pbkdf2(password: str, stored_hash: bytes, salt: bytes) -> bool:
    """
    Verify a password against a stored hash.
    
    Uses constant-time comparison to prevent timing attacks.
    
    Args:
        password: Password to verify
        stored_hash: Previously stored hash
        salt: Salt used during hashing
        
    Returns:
        True if password matches
    """
    new_hash, _ = hash_password_pbkdf2(password, salt)
    
    # Use constant-time comparison to prevent timing attacks
    return hmac.compare_digest(new_hash, stored_hash)


# =============================================================================
# Token Generation
# =============================================================================

def generate_secure_token(length: int = 32) -> str:
    """
    Generate a cryptographically secure random token.
    
    Args:
        length: Desired token length in bytes
        
    Returns:
        URL-safe base64 encoded token
    """
    return secrets.token_urlsafe(length)


def generate_session_id() -> str:
    """
    Generate a secure session ID.
    
    Returns:
        Secure session identifier
    """
    return secrets.token_hex(32)


def generate_api_key() -> str:
    """
    Generate a secure API key.
    
    Returns:
        API key with prefix for easy identification
    """
    key = secrets.token_urlsafe(32)
    return f"sk_{key}"


# =============================================================================
# Session Management
# =============================================================================

@dataclass
class Session:
    """Represents a user session."""
    session_id: str
    user_id: int
    created_at: datetime
    expires_at: datetime
    ip_address: str
    user_agent: str


class SessionManager:
    """
    Secure session management.
    
    Note: This is a simplified in-memory implementation.
    In production, use Redis or database-backed sessions.
    """
    
    def __init__(self, session_duration_hours: int = 24):
        self._sessions: dict[str, Session] = {}
        self._session_duration = timedelta(hours=session_duration_hours)
    
    def create_session(
        self, 
        user_id: int, 
        ip_address: str, 
        user_agent: str
    ) -> str:
        """
        Create a new session for a user.
        
        Args:
            user_id: User's identifier
            ip_address: Client's IP address
            user_agent: Client's user agent string
            
        Returns:
            Session ID
        """
        session_id = generate_session_id()
        now = datetime.now(timezone.utc)
        
        session = Session(
            session_id=session_id,
            user_id=user_id,
            created_at=now,
            expires_at=now + self._session_duration,
            ip_address=ip_address,
            user_agent=user_agent
        )
        
        self._sessions[session_id] = session
        return session_id
    
    def validate_session(
        self, 
        session_id: str, 
        ip_address: str
    ) -> Optional[Session]:
        """
        Validate a session.
        
        Args:
            session_id: Session ID to validate
            ip_address: Current client IP (for validation)
            
        Returns:
            Session if valid, None otherwise
        """
        session = self._sessions.get(session_id)
        
        if not session:
            return None
        
        # Check expiration
        if datetime.now(timezone.utc) > session.expires_at:
            self.destroy_session(session_id)
            return None
        
        # Optional: Check IP consistency (may cause issues with mobile users)
        # if session.ip_address != ip_address:
        #     self.destroy_session(session_id)
        #     return None
        
        return session
    
    def destroy_session(self, session_id: str) -> bool:
        """
        Destroy a session (logout).
        
        Args:
            session_id: Session ID to destroy
            
        Returns:
            True if session was destroyed
        """
        if session_id in self._sessions:
            del self._sessions[session_id]
            return True
        return False
    
    def cleanup_expired(self) -> int:
        """
        Remove all expired sessions.
        
        Returns:
            Number of sessions removed
        """
        now = datetime.now(timezone.utc)
        expired = [
            sid for sid, session in self._sessions.items()
            if session.expires_at < now
        ]
        
        for sid in expired:
            del self._sessions[sid]
        
        return len(expired)


# =============================================================================
# Rate Limiting (Simple Implementation)
# =============================================================================

class RateLimiter:
    """
    Simple in-memory rate limiter.
    
    In production, use Redis-based rate limiting.
    """
    
    def __init__(self, max_attempts: int = 5, window_seconds: int = 300):
        self._attempts: dict[str, list[datetime]] = {}
        self._max_attempts = max_attempts
        self._window = timedelta(seconds=window_seconds)
    
    def is_allowed(self, identifier: str) -> Tuple[bool, int]:
        """
        Check if an action is allowed for the given identifier.
        
        Args:
            identifier: Unique identifier (IP, user ID, etc.)
            
        Returns:
            Tuple of (is_allowed, remaining_attempts)
        """
        now = datetime.now(timezone.utc)
        window_start = now - self._window
        
        # Get attempts within window
        if identifier not in self._attempts:
            self._attempts[identifier] = []
        
        # Clean old attempts
        self._attempts[identifier] = [
            attempt for attempt in self._attempts[identifier]
            if attempt > window_start
        ]
        
        attempts = len(self._attempts[identifier])
        remaining = max(0, self._max_attempts - attempts)
        
        return attempts < self._max_attempts, remaining
    
    def record_attempt(self, identifier: str) -> None:
        """Record an attempt for the identifier."""
        if identifier not in self._attempts:
            self._attempts[identifier] = []
        self._attempts[identifier].append(datetime.now(timezone.utc))


# =============================================================================
# Demo Usage
# =============================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("Secure Authentication Demo")
    print("=" * 60)
    
    # Password hashing
    print("\n🔐 Password Hashing (PBKDF2):")
    password = "MySecureP@ssw0rd!"
    hash_value, salt = hash_password_pbkdf2(password)
    print(f"  Password: {password}")
    print(f"  Salt: {salt.hex()[:32]}...")
    print(f"  Hash: {hash_value.hex()[:32]}...")
    
    # Verification
    print("\n✅ Password Verification:")
    print(f"  Correct password: {verify_password_pbkdf2(password, hash_value, salt)}")
    print(f"  Wrong password: {verify_password_pbkdf2('wrong', hash_value, salt)}")
    
    # Token generation
    print("\n🎫 Token Generation:")
    print(f"  Session ID: {generate_session_id()}")
    print(f"  API Key: {generate_api_key()}")
    print(f"  Secure Token: {generate_secure_token()}")
    
    # Session management
    print("\n📋 Session Management:")
    sm = SessionManager(session_duration_hours=1)
    session_id = sm.create_session(user_id=123, ip_address="192.168.1.1", user_agent="Mozilla/5.0")
    print(f"  Created session: {session_id[:16]}...")
    session = sm.validate_session(session_id, "192.168.1.1")
    print(f"  Session valid: {session is not None}")
    print(f"  User ID: {session.user_id if session else 'N/A'}")
    
    # Rate limiting
    print("\n⏱️ Rate Limiting:")
    rl = RateLimiter(max_attempts=3, window_seconds=60)
    for i in range(5):
        allowed, remaining = rl.is_allowed("user123")
        print(f"  Attempt {i+1}: {'✅ Allowed' if allowed else '❌ Blocked'} (remaining: {remaining})")
        rl.record_attempt("user123")
    
    print("\n" + "=" * 60)
    print("Demo complete!")
