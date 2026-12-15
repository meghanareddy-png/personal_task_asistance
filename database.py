"""
database.py
SQLite database integration for Personal Task Assistance.
Supports users (Argon2 password hashes + RBAC roles), secure server-side sessions,
user preferences, and user-scoped tasks and action audit logs.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator

import config

ALLOWED_TASK_COLUMNS = {
    "title",
    "description",
    "priority",
    "deadline",
    "status",
    "calendar_event_id",
}


def utc_now_iso() -> str:
    """Return the current UTC timestamp as a clean ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def get_connection(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection, commit on success, rollback on error, and always close."""
    target_path = Path(db_path) if db_path is not None else config.DATABASE_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(target_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    """Safely add a column to an existing table if upgrading an older database file."""
    cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db(db_path: Path | None = None) -> None:
    """Create required database tables and migrate existing schemas safely."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user'
                    CHECK (role IN ('admin', 'user', 'viewer')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT UNIQUE NOT NULL,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                is_revoked INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_preferences (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                theme TEXT NOT NULL DEFAULT 'dark'
                    CHECK (theme IN ('light', 'dark')),
                reminder_hours INTEGER NOT NULL DEFAULT 24,
                timezone TEXT NOT NULL DEFAULT 'UTC',
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL DEFAULT 1,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                priority TEXT NOT NULL DEFAULT 'Medium'
                    CHECK (priority IN ('High', 'Medium', 'Low')),
                deadline TEXT,
                status TEXT NOT NULL DEFAULT 'Pending'
                    CHECK (status IN ('Pending', 'Completed')),
                calendar_event_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS action_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL DEFAULT 1,
                action_id TEXT UNIQUE NOT NULL,
                action_type TEXT NOT NULL,
                summary TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK (status IN ('Executed', 'Cancelled', 'Failed', 'Blocked', 'Expired')),
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_actions (
                action_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL DEFAULT 1,
                action_type TEXT NOT NULL,
                summary TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                details_json TEXT NOT NULL,
                warnings_json TEXT NOT NULL DEFAULT '[]',
                payload_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'confirmed', 'cancelled', 'executed', 'failed', 'expired')),
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                result_message TEXT
            )
            """
        )
        _ensure_column(conn, "tasks", "user_id", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "action_logs", "user_id", "INTEGER NOT NULL DEFAULT 1")


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    """Convert a sqlite3.Row object into a plain Python dictionary."""
    return dict(row) if row is not None else None


# ---------------------------------------------------------------------------
# User, Session, and Preference Helpers
# ---------------------------------------------------------------------------


def count_users(db_path: Path | None = None) -> int:
    """Return total number of registered user accounts."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
    return int(row["cnt"]) if row else 0


def insert_user(
    username: str,
    display_name: str,
    password_hash: str,
    role: str = "user",
    db_path: Path | None = None,
) -> int:
    """Insert a new user record and initialize default preferences."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO users (username, display_name, password_hash, role, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (username, display_name, password_hash, role, now, now),
        )
        user_id = int(cursor.lastrowid)
        conn.execute(
            """
            INSERT OR IGNORE INTO user_preferences (user_id, theme, reminder_hours, timezone, updated_at)
            VALUES (?, 'dark', 24, ?, ?)
            """,
            (user_id, config.DEFAULT_TIMEZONE or "UTC", now),
        )
        return user_id


def fetch_user_by_username(
    username: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a user row (including password_hash for backend auth only) by username."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username.strip().lower(),),
        ).fetchone()
    return _row_to_dict(row)


def fetch_user_by_id(
    user_id: int,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a safe public user profile (no password_hash) by ID."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, display_name, role, is_active, created_at, updated_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return _row_to_dict(row)


def fetch_all_users(db_path: Path | None = None) -> list[dict[str, Any]]:
    """Fetch all public user profiles (never includes password hashes)."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT id, username, display_name, role, is_active, created_at, updated_at FROM users ORDER BY id ASC"
        ).fetchall()
    return [dict(r) for r in rows]


def update_user_password(
    user_id: int,
    new_password_hash: str,
    db_path: Path | None = None,
) -> bool:
    """Update a user's stored Argon2 password hash."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
            (new_password_hash, utc_now_iso(), user_id),
        )
        return cursor.rowcount > 0


def update_user_role(
    user_id: int,
    new_role: str,
    db_path: Path | None = None,
) -> bool:
    """Update a user's RBAC role ('admin', 'user', or 'viewer')."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "UPDATE users SET role = ?, updated_at = ? WHERE id = ?",
            (new_role, utc_now_iso(), user_id),
        )
        return cursor.rowcount > 0


def update_user_display_name(
    user_id: int,
    display_name: str,
    db_path: Path | None = None,
) -> bool:
    """Update a user's display name safely."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?",
            (display_name.strip(), utc_now_iso(), user_id),
        )
        return cursor.rowcount > 0


def insert_session(
    token_hash: str,
    user_id: int,
    expires_at: str,
    db_path: Path | None = None,
) -> None:
    """Persist a hashed session token with an expiration timestamp."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, created_at, expires_at, is_revoked)
            VALUES (?, ?, ?, ?, 0)
            """,
            (token_hash, user_id, utc_now_iso(), expires_at),
        )


def fetch_session_by_token_hash(
    token_hash: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Lookup an active session record joined with its public user details."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT s.id AS session_id, s.user_id, s.expires_at, s.is_revoked,
                   u.username, u.display_name, u.role, u.is_active
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
    return _row_to_dict(row)


def revoke_session(
    token_hash: str,
    db_path: Path | None = None,
) -> bool:
    """Revoke a session token so it can no longer be used."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "UPDATE sessions SET is_revoked = 1 WHERE token_hash = ?",
            (token_hash,),
        )
        return cursor.rowcount > 0


def revoke_all_user_sessions(
    user_id: int,
    db_path: Path | None = None,
) -> int:
    """Revoke every active session belonging to a user."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "UPDATE sessions SET is_revoked = 1 WHERE user_id = ? AND is_revoked = 0",
            (user_id,),
        )
        return cursor.rowcount


def fetch_user_preferences(
    user_id: int,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Fetch theme, reminder window, and timezone settings for a user."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM user_preferences WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if row is not None:
            return dict(row)
        now = utc_now_iso()
        conn.execute(
            """
            INSERT OR IGNORE INTO user_preferences (user_id, theme, reminder_hours, timezone, updated_at)
            VALUES (?, 'dark', 24, ?, ?)
            """,
            (user_id, config.DEFAULT_TIMEZONE or "UTC", now),
        )
        return {
            "user_id": user_id,
            "theme": "dark",
            "reminder_hours": 24,
            "timezone": config.DEFAULT_TIMEZONE or "UTC",
            "updated_at": now,
        }


def update_user_preferences(
    user_id: int,
    theme: str | None = None,
    reminder_hours: int | None = None,
    timezone_name: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Update a user's saved UI and notification preferences."""
    current = fetch_user_preferences(user_id, db_path=db_path)
    new_theme = theme if theme in ("light", "dark") else current["theme"]
    new_hours = int(reminder_hours) if reminder_hours is not None else int(current["reminder_hours"])
    new_tz = timezone_name.strip() if timezone_name else current["timezone"]
    now = utc_now_iso()

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO user_preferences (user_id, theme, reminder_hours, timezone, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                theme = excluded.theme,
                reminder_hours = excluded.reminder_hours,
                timezone = excluded.timezone,
                updated_at = excluded.updated_at
            """,
            (user_id, new_theme, new_hours, new_tz, now),
        )
    return fetch_user_preferences(user_id, db_path=db_path)


# ---------------------------------------------------------------------------
# User-Scoped Task & Audit Log Queries
# ---------------------------------------------------------------------------


def insert_task(
    title: str,
    description: str = "",
    priority: str = "Medium",
    deadline: str | None = None,
    status: str = "Pending",
    calendar_event_id: str | None = None,
    user_id: int = 1,
    db_path: Path | None = None,
) -> int:
    """Insert a new task row scoped to `user_id` and return its ID."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO tasks (
                user_id, title, description, priority, deadline, status,
                calendar_event_id, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, title, description, priority, deadline, status, calendar_event_id, now, now),
        )
        return int(cursor.lastrowid)


def fetch_tasks(
    status: str | None = None,
    user_id: int | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch tasks optionally filtered by `user_id` and `status`."""
    clauses: list[str] = []
    params: list[Any] = []

    if user_id is not None:
        clauses.append("user_id = ?")
        params.append(user_id)
    if status is not None:
        clauses.append("status = ?")
        params.append(status)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = (
        f"SELECT * FROM tasks {where_sql} "
        "ORDER BY CASE WHEN deadline IS NULL THEN 1 ELSE 0 END, deadline ASC, id DESC"
    )

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def fetch_task_by_id(
    task_id: int,
    user_id: int | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a single task by ID (and enforce user ownership when `user_id` is provided)."""
    with get_connection(db_path) as conn:
        if user_id is not None:
            row = conn.execute(
                "SELECT * FROM tasks WHERE id = ? AND user_id = ?",
                (task_id, user_id),
            ).fetchone()
        else:
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    return _row_to_dict(row)


def find_duplicate_task(
    title: str,
    deadline: str | None = None,
    user_id: int = 1,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Check whether a Pending task with the same title and deadline exists for `user_id`."""
    normalized_title = title.strip().lower()
    with get_connection(db_path) as conn:
        if deadline is None:
            row = conn.execute(
                """
                SELECT * FROM tasks
                WHERE user_id = ? AND LOWER(TRIM(title)) = ? AND deadline IS NULL AND status = 'Pending'
                LIMIT 1
                """,
                (user_id, normalized_title),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT * FROM tasks
                WHERE user_id = ? AND LOWER(TRIM(title)) = ? AND deadline = ? AND status = 'Pending'
                LIMIT 1
                """,
                (user_id, normalized_title, deadline),
            ).fetchone()
    return _row_to_dict(row)


def update_task_record(
    task_id: int,
    fields: dict[str, Any],
    user_id: int | None = None,
    db_path: Path | None = None,
) -> bool:
    """Update allowed columns on an existing task owned by `user_id`."""
    clean_fields = {k: v for k, v in fields.items() if k in ALLOWED_TASK_COLUMNS}
    if not clean_fields:
        return False

    clean_fields["updated_at"] = utc_now_iso()
    assignments = ", ".join(f"{column} = ?" for column in clean_fields)
    values = list(clean_fields.values()) + [task_id]

    where_sql = "id = ?"
    if user_id is not None:
        where_sql += " AND user_id = ?"
        values.append(user_id)

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            f"UPDATE tasks SET {assignments} WHERE {where_sql}",
            values,
        )
        return cursor.rowcount > 0


def delete_task_record(
    task_id: int,
    user_id: int | None = None,
    db_path: Path | None = None,
) -> bool:
    """Delete a task row by ID (enforcing user ownership when `user_id` is given)."""
    with get_connection(db_path) as conn:
        if user_id is not None:
            cursor = conn.execute(
                "DELETE FROM tasks WHERE id = ? AND user_id = ?",
                (task_id, user_id),
            )
        else:
            cursor = conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
        return cursor.rowcount > 0


def insert_action_log(
    action_id: str,
    action_type: str,
    summary: str,
    status: str,
    user_id: int = 1,
    db_path: Path | None = None,
) -> bool:
    """Record an executed, cancelled, failed, or blocked action."""
    try:
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO action_logs (user_id, action_id, action_type, summary, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (user_id, action_id, action_type, summary, status, utc_now_iso()),
            )
        return True
    except sqlite3.IntegrityError:
        return False


def fetch_action_logs(
    limit: int = 20,
    user_id: int | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch recent action confirmation logs, optionally filtered by `user_id`."""
    with get_connection(db_path) as conn:
        if user_id is not None:
            rows = conn.execute(
                "SELECT * FROM action_logs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM action_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Persistent Pending Action Store (Confirmation Queue)
# ---------------------------------------------------------------------------


def save_pending_action(
    action_id: str,
    user_id: int,
    action_type: str,
    summary: str,
    payload: dict[str, Any],
    details: dict[str, str],
    warnings: list[str],
    payload_hash: str,
    status: str,
    created_at: str,
    expires_at: str,
    result_message: str | None = None,
    db_path: Path | None = None,
) -> None:
    """Persist a ProposedAction in SQLite so approvals survive reruns/restarts."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO pending_actions (
                action_id, user_id, action_type, summary, payload_json, details_json,
                warnings_json, payload_hash, status, created_at, expires_at, result_message
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(action_id) DO UPDATE SET
                warnings_json = excluded.warnings_json,
                status = excluded.status,
                result_message = excluded.result_message
            """,
            (
                action_id,
                user_id,
                action_type,
                summary,
                json.dumps(payload, sort_keys=True),
                json.dumps(details),
                json.dumps(warnings),
                payload_hash,
                status,
                created_at,
                expires_at,
                result_message,
            ),
        )


def _decode_pending_row(row: sqlite3.Row) -> dict[str, Any]:
    """Decode JSON fields on a pending_actions row."""
    item = dict(row)
    item["payload"] = json.loads(item.pop("payload_json"))
    item["details"] = json.loads(item.pop("details_json"))
    item["warnings"] = json.loads(item.pop("warnings_json"))
    return item


def fetch_pending_actions(
    user_id: int | None = None,
    status: str | None = "pending",
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Fetch stored confirmation proposals filtered by `user_id` and `status`."""
    clauses: list[str] = []
    params: list[Any] = []
    if user_id is not None:
        clauses.append("user_id = ?")
        params.append(user_id)
    if status is not None:
        clauses.append("status = ?")
        params.append(status)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order = "ASC" if status == "pending" else "DESC"
    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM pending_actions {where_sql} ORDER BY created_at {order}",
            params,
        ).fetchall()
    return [_decode_pending_row(r) for r in rows]


def fetch_pending_action_by_id(
    action_id: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fetch a single stored pending action by ID."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM pending_actions WHERE action_id = ?",
            (action_id,),
        ).fetchone()
    return _decode_pending_row(row) if row is not None else None


def update_pending_action_status(
    action_id: str,
    status: str,
    result_message: str | None = None,
    warnings: list[str] | None = None,
    db_path: Path | None = None,
) -> bool:
    """Update status, result message, and optional warnings on a stored action."""
    with get_connection(db_path) as conn:
        if warnings is not None:
            cursor = conn.execute(
                """
                UPDATE pending_actions
                SET status = ?, result_message = ?, warnings_json = ?
                WHERE action_id = ?
                """,
                (status, result_message, json.dumps(warnings), action_id),
            )
        else:
            cursor = conn.execute(
                """
                UPDATE pending_actions
                SET status = ?, result_message = ?
                WHERE action_id = ?
                """,
                (status, result_message, action_id),
            )
        return cursor.rowcount > 0
