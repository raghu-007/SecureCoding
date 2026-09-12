"""Authentication building blocks for local lessons, not a deployable login service.

No HTTP server, cookies, authorization, MFA, persistence or distributed coordination
is implemented. See docs/BEST_PRACTICES.md and SECURITY.md before adapting examples.
"""

import hashlib
import hmac
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from threading import Lock


PBKDF2_ITERATIONS = 600_000


def hash_password_pbkdf2(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """PBKDF2-HMAC-SHA256 with random salt; registration policy is separate.

    Persist the algorithm, iteration count, salt and hash together in a real system.
    The tuple is an example format, not a versioned password database. For new
    applications, prefer a maintained Argon2id password-hashing implementation.
    """
    if not isinstance(password, str) or not 1 <= len(password) <= 128:
        raise ValueError("Password must contain 1–128 characters; never truncate")
    if salt is None:
        salt = secrets.token_bytes(32)
    if not isinstance(salt, bytes) or not 16 <= len(salt) <= 64:
        raise ValueError("Salt must contain 16–64 bytes")
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32
    )
    return digest, salt


def verify_password_pbkdf2(password: str, stored_hash: bytes, salt: bytes) -> bool:
    """Compare derived hashes in constant time; malformed input fails closed."""
    if not isinstance(stored_hash, bytes) or len(stored_hash) != 32:
        return False
    try:
        candidate, _ = hash_password_pbkdf2(password, salt)
    except (ValueError, TypeError, UnicodeError):
        return False
    return hmac.compare_digest(candidate, stored_hash)


def generate_secure_token(length: int = 32) -> str:
    """Return an opaque token from 32–128 random bytes, not that many characters."""
    if type(length) is not int or not 32 <= length <= 128:
        raise ValueError("Token entropy must be 32–128 bytes")
    return secrets.token_urlsafe(length)


def generate_session_id() -> str:
    return secrets.token_hex(32)


def generate_api_key() -> str:
    """Example opaque key only; a real API also needs scopes, storage and revocation."""
    return "demo_" + generate_secure_token()


@dataclass(frozen=True)
class Session:
    session_id: str = field(repr=False)
    user_id: int
    created_at: datetime
    expires_at: datetime
    ip_address: str = field(repr=False)
    user_agent: str = field(repr=False)


class SessionManager:
    """Bounded, thread-safe, in-memory session lesson with absolute expiry.

    Metadata is descriptive; IP/user-agent are not authentication factors. Returned
    records are immutable. Restarting loses sessions. Real deployments need a
    framework/store, token rotation, CSRF controls and secure transport/cookies.
    """

    def __init__(self, session_duration_hours: int = 24, max_sessions: int = 1024, *, clock=None):
        if type(session_duration_hours) is not int or not 1 <= session_duration_hours <= 168:
            raise ValueError("Session duration must be 1–168 whole hours")
        if type(max_sessions) is not int or not 1 <= max_sessions <= 10000:
            raise ValueError("Session capacity must be 1–10000")
        self._sessions: dict[str, Session] = {}
        self._duration = timedelta(hours=session_duration_hours)
        self._max_sessions = max_sessions
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = Lock()

    def _prune(self, now: datetime) -> int:
        expired = [sid for sid, record in self._sessions.items() if now >= record.expires_at]
        for sid in expired:
            del self._sessions[sid]
        return len(expired)

    def create_session(self, user_id: int, ip_address: str, user_agent: str) -> str:
        if type(user_id) is not int or user_id <= 0:
            raise ValueError("User ID must be a positive integer")
        if (not isinstance(ip_address, str) or len(ip_address) > 64
                or not isinstance(user_agent, str) or len(user_agent) > 512):
            raise ValueError("Session metadata exceeds the example's bounds")
        with self._lock:
            now = self._clock()
            self._prune(now)
            if len(self._sessions) >= self._max_sessions:
                raise RuntimeError("Session capacity reached")
            session_id = generate_session_id()
            self._sessions[session_id] = Session(
                session_id, user_id, now, now + self._duration, ip_address, user_agent
            )
            return session_id

    def validate_session(self, session_id: str, ip_address: str = "") -> Session | None:
        """The compatibility IP parameter is metadata only and is not checked."""
        if not isinstance(session_id, str) or len(session_id) != 64:
            return None
        with self._lock:
            self._prune(self._clock())
            return self._sessions.get(session_id)

    def destroy_session(self, session_id: str) -> bool:
        if not isinstance(session_id, str):
            return False
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def cleanup_expired(self) -> int:
        with self._lock:
            return self._prune(self._clock())


class RateLimiter:
    """Bounded sliding-window lesson for one process; use try_acquire atomically.

    Counts admitted attempts. Denials do not extend the window or grow its queues.
    A full identifier table denies new identifiers instead of evicting active limits.
    This is not a distributed or proxy-aware login abuse prevention system.
    """

    def __init__(
        self, max_attempts: int = 5, window_seconds: int = 300,
        max_identifiers: int = 1024, *, clock=None
    ):
        for value, maximum in (
            (max_attempts, 10000), (window_seconds, 86400), (max_identifiers, 10000)
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("Rate-limit configuration is out of bounds")
        self._attempts: dict[str, deque[float]] = {}
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._max_identifiers = max_identifiers
        self._clock = clock or time.monotonic
        self._lock = Lock()

    def _prune(self, now: float) -> None:
        cutoff = now - self._window_seconds
        empty = []
        for identifier, attempts in self._attempts.items():
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()
            if not attempts:
                empty.append(identifier)
        for identifier in empty:
            del self._attempts[identifier]

    def try_acquire(self, identifier: str) -> tuple[bool, int]:
        """Check and consume one slot; return (admitted, slots_remaining)."""
        if not isinstance(identifier, str) or not 1 <= len(identifier) <= 256:
            raise ValueError("Identifier must contain 1–256 characters")
        with self._lock:
            now = self._clock()
            self._prune(now)
            if identifier not in self._attempts:
                if len(self._attempts) >= self._max_identifiers:
                    return False, 0
                self._attempts[identifier] = deque()
            attempts = self._attempts[identifier]
            if len(attempts) >= self._max_attempts:
                return False, 0
            attempts.append(now)
            return True, self._max_attempts - len(attempts)


if __name__ == "__main__":
    print("Authentication building blocks — local demonstration only")
    example_password = "a long example passphrase"
    digest, salt = hash_password_pbkdf2(example_password)
    print("Correct password verified:", verify_password_pbkdf2(example_password, digest, salt))
    print("Wrong password verified:", verify_password_pbkdf2("wrong", digest, salt))
    print("Generated token character length:", len(generate_secure_token()))
    manager = SessionManager(session_duration_hours=1)
    sid = manager.create_session(123, "127.0.0.1", "local-example")
    print("Session valid:", manager.validate_session(sid) is not None)
    print("Logout:", manager.destroy_session(sid))
    limiter = RateLimiter(max_attempts=3, window_seconds=60)
    print("Five attempts:", [limiter.try_acquire("example-user") for _ in range(5)])
    print("Passwords, token values and session IDs are not printed.")
