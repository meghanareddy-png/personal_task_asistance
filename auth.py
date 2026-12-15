"""
auth.py
Authentication, Argon2 password hashing, secure server-side sessions,
and Role-Based Access Control (RBAC) for Personal Task Assistance.
"""

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import re
import secrets
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

import database

SESSION_TTL_HOURS = 12
USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {
        "tasks:read",
        "tasks:write",
        "calendar:read",
        "calendar:write",
        "ai:use",
        "settings:write",
        "security:audit_all",
        "users:manage",
    },
    "user": {
        "tasks:read",
        "tasks:write",
        "calendar:read",
        "calendar:write",
        "ai:use",
        "settings:write",
    },
    "viewer": {
        "tasks:read",
        "calendar:read",
        "settings:write",
    },
}

_PASSWORD_HASHER = PasswordHasher()


class AuthError(Exception):
    """Raised when registration, login, or password change fails validation."""


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2 hash."""
    try:
        return bool(_PASSWORD_HASHER.verify(password_hash, plain_password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def validate_username(username: str) -> str:
    """Validate and normalize a username."""
    cleaned = (username or "").strip().lower()
    if not USERNAME_PATTERN.match(cleaned):
        raise AuthError(
            "Username must be 3–32 characters using letters, numbers, '.', '_', or '-'."
        )
    return cleaned


def validate_password_strength(password: str) -> None:
    """Enforce baseline password complexity rules."""
    if not password or len(password) < 8:
        raise AuthError("Password must be at least 8 characters long.")
    if not any(ch.isalpha() for ch in password) or not any(ch.isdigit() for ch in password):
        raise AuthError("Password must contain at least one letter and one number.")


def _hash_session_token(raw_token: str) -> str:
    """Return SHA-256 hex digest of an opaque session token for safe DB lookup."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def has_permission(user: dict[str, Any] | None, permission: str) -> bool:
    """Return True if the authenticated user's role grants `permission`."""
    if not user:
        return False
    role = user.get("role", "")
    return permission in ROLE_PERMISSIONS.get(role, set())


def require_permission(user: dict[str, Any] | None, permission: str) -> None:
    """Enforce authentication and RBAC authorization on backend operations."""
    if not user:
        raise PermissionError("Authentication required. Please sign in first.")
    if not has_permission(user, permission):
        raise PermissionError(
            f"Access denied for role '{user.get('role')}': missing permission '{permission}'."
        )


def register_user(
    username: str,
    password: str,
    display_name: str = "",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Create a new user with Argon2 password hashing. First user becomes admin."""
    clean_username = validate_username(username)
    validate_password_strength(password)

    if database.fetch_user_by_username(clean_username, db_path=db_path) is not None:
        raise AuthError(f"Username '{clean_username}' is already taken.")

    clean_display = (display_name or clean_username).strip()
    assigned_role = "admin" if database.count_users(db_path=db_path) == 0 else "user"
    pw_hash = hash_password(password)

    user_id = database.insert_user(
        username=clean_username,
        display_name=clean_display,
        password_hash=pw_hash,
        role=assigned_role,
        db_path=db_path,
    )
    user = database.fetch_user_by_id(user_id, db_path=db_path)
    if user is None:
        raise AuthError("Account was created but could not be loaded.")
    return user


def login_user(
    username: str,
    password: str,
    db_path: Path | None = None,
) -> tuple[str, dict[str, Any]]:
    """Authenticate credentials and issue an opaque server-backed session token."""
    clean_username = (username or "").strip().lower()
    if not clean_username or not password:
        raise AuthError("Username and password are required.")

    user_row = database.fetch_user_by_username(clean_username, db_path=db_path)
    if user_row is None or not user_row.get("is_active"):
        raise AuthError("Invalid username or password.")

    if not verify_password(password, user_row["password_hash"]):
        raise AuthError("Invalid username or password.")

    if _PASSWORD_HASHER.check_needs_rehash(user_row["password_hash"]):
        database.update_user_password(
            user_row["id"],
            hash_password(password),
            db_path=db_path,
        )

    raw_token = secrets.token_urlsafe(32)
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)
    ).strftime("%Y-%m-%d %H:%M:%S")
    database.insert_session(
        token_hash=_hash_session_token(raw_token),
        user_id=user_row["id"],
        expires_at=expires_at,
        db_path=db_path,
    )

    public_user = database.fetch_user_by_id(user_row["id"], db_path=db_path)
    if public_user is None:
        raise AuthError("Unable to load authenticated profile.")
    return raw_token, public_user


def validate_session(
    raw_token: str | None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Validate an opaque session token against SQLite; return safe user dict or None."""
    if not raw_token:
        return None

    token_hash = _hash_session_token(raw_token)
    session = database.fetch_session_by_token_hash(token_hash, db_path=db_path)
    if session is None:
        return None
    if session.get("is_revoked") or not session.get("is_active"):
        return None

    try:
        expires_dt = datetime.strptime(session["expires_at"], "%Y-%m-%d %H:%M:%S").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return None

    if expires_dt <= datetime.now(timezone.utc):
        database.revoke_session(token_hash, db_path=db_path)
        return None

    return {
        "id": session["user_id"],
        "username": session["username"],
        "display_name": session["display_name"],
        "role": session["role"],
        "expires_at": session["expires_at"],
    }


def logout_session(raw_token: str | None, db_path: Path | None = None) -> None:
    """Invalidate the current server-side session token."""
    if raw_token:
        database.revoke_session(_hash_session_token(raw_token), db_path=db_path)


def change_user_password(
    user_id: int,
    current_password: str,
    new_password: str,
    db_path: Path | None = None,
) -> None:
    """Verify current password, hash new password with Argon2, and rotate sessions."""
    public_user = database.fetch_user_by_id(user_id, db_path=db_path)
    if public_user is None:
        raise AuthError("User account not found.")

    full_user = database.fetch_user_by_username(public_user["username"], db_path=db_path)
    if full_user is None or not verify_password(current_password, full_user["password_hash"]):
        raise AuthError("Current password is incorrect.")

    validate_password_strength(new_password)
    database.update_user_password(user_id, hash_password(new_password), db_path=db_path)
    database.revoke_all_user_sessions(user_id, db_path=db_path)


def update_member_role(
    acting_user: dict[str, Any] | None,
    target_user_id: int,
    new_role: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Allow an admin to update another user's RBAC role safely."""
    require_permission(acting_user, "users:manage")

    if new_role not in ROLE_PERMISSIONS:
        raise AuthError(f"Invalid role '{new_role}'.")

    target = database.fetch_user_by_id(target_user_id, db_path=db_path)
    if target is None:
        raise AuthError(f"User ID #{target_user_id} was not found.")

    if target["role"] == "admin" and new_role != "admin":
        admins = [u for u in database.fetch_all_users(db_path=db_path) if u["role"] == "admin"]
        if len(admins) <= 1:
            raise AuthError("Cannot demote the last remaining administrator.")

    database.update_user_role(target_user_id, new_role, db_path=db_path)
    updated = database.fetch_user_by_id(target_user_id, db_path=db_path)
    if updated is None:
        raise AuthError("Failed to reload updated user.")
    return updated


def update_profile(
    user_id: int,
    display_name: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Validate and update a user's display name."""
    clean_name = (display_name or "").strip()
    if len(clean_name) < 2 or len(clean_name) > 60:
        raise AuthError("Display name must be between 2 and 60 characters.")
    if not database.update_user_display_name(user_id, clean_name, db_path=db_path):
        raise AuthError("User account not found.")
    updated = database.fetch_user_by_id(user_id, db_path=db_path)
    if updated is None:
        raise AuthError("Failed to reload updated profile.")
    return updated
