"""Password hashing (argon2id) and password policy.

* ``verify`` never raises on bad input (wrong password, malformed or legacy hash):
  it returns False, so callers cannot accidentally turn hash errors into 500s.
* ``dummy_verify`` burns the same CPU/memory as a real check. Login calls it when
  the account does not exist, so response timing does not reveal valid usernames.
"""

from __future__ import annotations

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from core.config import Settings

MIN_PASSWORD_LENGTH = 12
#: Upper bound keeps hashing cost predictable (argon2 DoS via huge inputs).
MAX_PASSWORD_LENGTH = 128

# Small embedded deny-list of the most common passwords. A production deployment
# should also check a breached-password corpus (e.g. k-anonymity range API).
_COMMON_PASSWORDS = frozenset(
    {
        "123456789012",
        "password1234",
        "password12345",
        "passwordpassword",
        "qwertyuiop12",
        "qwerty123456",
        "letmein12345",
        "welcome12345",
        "iloveyou1234",
        "administrator",
        "changeme1234",
        "admin1234567",
        "111111111111",
        "abc123456789",
        "football1234",
        "monkey123456",
        "sunshine1234",
        "trustno11234",
        "p@ssw0rd1234",
        "correcthorsebatterystaple",
    }
)


class PasswordPolicyError(ValueError):
    """New password rejected by policy. The message is safe to show to the user."""


def validate_new_password(password: str, *, username: str, email: str) -> None:
    """NIST 800-63B style policy: length, deny-list, no identity reuse. No composition rules."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(f"password must be at most {MAX_PASSWORD_LENGTH} characters")
    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS or len(set(lowered)) < 4:
        raise PasswordPolicyError("password is too common or too repetitive")
    local_part = email.split("@", 1)[0].lower()
    for identity in {username.lower(), local_part}:
        if len(identity) >= 3 and identity in lowered:
            raise PasswordPolicyError("password must not contain the username or email")


class PasswordHasherService:
    def __init__(self, *, time_cost: int, memory_kib: int, parallelism: int) -> None:
        self._hasher = PasswordHasher(
            time_cost=time_cost, memory_cost=memory_kib, parallelism=parallelism
        )
        # Hash of a random secret with the same parameters, for the miss path.
        self._dummy_hash = self._hasher.hash(secrets.token_urlsafe(32))

    @classmethod
    def from_settings(cls, settings: Settings) -> PasswordHasherService:
        return cls(
            time_cost=settings.password_hash_time_cost,
            memory_kib=settings.password_hash_memory_kib,
            parallelism=settings.password_hash_parallelism,
        )

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, password_hash: str, password: str) -> bool:
        try:
            return self._hasher.verify(password_hash, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def dummy_verify(self, password: str) -> None:
        self.verify(self._dummy_hash, password)

    def needs_rehash(self, password_hash: str) -> bool:
        try:
            return self._hasher.check_needs_rehash(password_hash)
        except InvalidHashError:
            return False
