"""
confirmation.py
Mandatory User Confirmation Gate with Persistent Storage, Expiration,
Payload Integrity Hashing, RBAC, and Ownership Enforcement.
Ensures NO task or calendar mutation runs without explicit, unexpired user approval.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

import auth
import calendar_manager
import database
import task_manager

APPROVAL_TTL_MINUTES = 15

ACTION_PERMISSIONS: dict[str, str] = {
    "create_task": "tasks:write",
    "update_task": "tasks:write",
    "complete_task": "tasks:write",
    "delete_task": "tasks:write",
    "create_event": "calendar:write",
    "update_event": "calendar:write",
    "delete_event": "calendar:write",
}


def compute_payload_hash(user_id: int, action_type: str, payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest binding a proposal to its user, type, and payload."""
    canonical = json.dumps(
        {"user_id": user_id, "action_type": action_type, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ProposedAction(BaseModel):
    """Represents a planned mutation waiting for explicit user approval."""

    action_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    user_id: int = 1
    action_type: Literal[
        "create_task",
        "update_task",
        "complete_task",
        "delete_task",
        "create_event",
        "update_event",
        "delete_event",
    ]
    summary: str
    payload: dict[str, Any]
    details: dict[str, str]
    warnings: list[str] = Field(default_factory=list)
    payload_hash: str = ""
    status: Literal["pending", "confirmed", "cancelled", "executed", "failed", "expired"] = "pending"
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    )
    expires_at: str = Field(
        default_factory=lambda: (
            datetime.now(timezone.utc) + timedelta(minutes=APPROVAL_TTL_MINUTES)
        ).strftime("%Y-%m-%d %H:%M:%S")
    )
    approval_token: str | None = None
    result_message: str | None = None


def is_action_expired(action: ProposedAction, now: datetime | None = None) -> bool:
    """Return True if the proposal's approval window has elapsed."""
    ref = now or datetime.now(timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    try:
        exp = datetime.strptime(action.expires_at, "%Y-%m-%d %H:%M:%S").replace(
            tzinfo=timezone.utc
        )
    except ValueError:
        return True
    return exp <= ref


class ConfirmationManager:
    """Persists proposed actions in SQLite and enforces single-use Confirm / Cancel execution."""

    def __init__(self, db_path: Path | None = None) -> None:
        self._db_path = db_path
        self._actions: dict[str, ProposedAction] = {}

    def _effective_db(self, db_path: Path | None) -> Path | None:
        return db_path if db_path is not None else self._db_path

    def _save_to_db(self, action: ProposedAction, db_path: Path | None = None) -> None:
        database.save_pending_action(
            action_id=action.action_id,
            user_id=action.user_id,
            action_type=action.action_type,
            summary=action.summary,
            payload=action.payload,
            details=action.details,
            warnings=action.warnings,
            payload_hash=action.payload_hash,
            status=action.status,
            created_at=action.created_at,
            expires_at=action.expires_at,
            result_message=action.result_message,
            db_path=self._effective_db(db_path),
        )

    def _load_action(self, action_id: str, db_path: Path | None = None) -> ProposedAction | None:
        if action_id in self._actions:
            return self._actions[action_id]
        row = database.fetch_pending_action_by_id(action_id, db_path=self._effective_db(db_path))
        if row is None:
            return None
        action = ProposedAction(**row)
        self._actions[action.action_id] = action
        return action

    def propose_action(
        self,
        action_type: str,
        summary: str,
        payload: dict[str, Any],
        details: dict[str, str],
        warnings: list[str] | None = None,
        user_id: int = 1,
        current_user: dict[str, Any] | None = None,
        ttl_minutes: int = APPROVAL_TTL_MINUTES,
        db_path: Path | None = None,
    ) -> ProposedAction:
        """Create and persist a pending ProposedAction without executing it."""
        if action_type not in ACTION_PERMISSIONS:
            raise ValueError(f"Unsupported action type: {action_type}")

        effective_user_id = current_user["id"] if current_user is not None else user_id
        if current_user is not None:
            auth.require_permission(current_user, ACTION_PERMISSIONS[action_type])

        now_utc = datetime.now(timezone.utc)
        expires_utc = now_utc + timedelta(minutes=ttl_minutes)
        digest = compute_payload_hash(effective_user_id, action_type, payload)

        action = ProposedAction(
            user_id=effective_user_id,
            action_type=action_type,  # type: ignore[arg-type]
            summary=summary,
            payload=payload,
            details=details,
            warnings=list(warnings or []),
            payload_hash=digest,
            created_at=now_utc.strftime("%Y-%m-%d %H:%M:%S"),
            expires_at=expires_utc.strftime("%Y-%m-%d %H:%M:%S"),
        )
        self._actions[action.action_id] = action
        self._save_to_db(action, db_path=db_path)
        return action

    def get_action(self, action_id: str, db_path: Path | None = None) -> ProposedAction | None:
        """Return an action by ID (loading from SQLite if needed)."""
        return self._load_action(action_id, db_path=db_path)

    def get_pending_actions(
        self,
        user_id: int | None = None,
        now: datetime | None = None,
        db_path: Path | None = None,
    ) -> list[ProposedAction]:
        """Return active, non-expired pending actions for `user_id` from SQLite."""
        target_db = self._effective_db(db_path)
        rows = database.fetch_pending_actions(user_id=user_id, status="pending", db_path=target_db)
        active: list[ProposedAction] = []
        for row in rows:
            action = self._actions.get(row["action_id"]) or ProposedAction(**row)
            if is_action_expired(action, now=now):
                action.status = "expired"
                action.result_message = "Approval expired before confirmation."
                database.update_pending_action_status(
                    action.action_id,
                    "expired",
                    action.result_message,
                    db_path=target_db,
                )
                self._actions[action.action_id] = action
                continue
            self._actions[action.action_id] = action
            active.append(action)
        return active

    def get_history(
        self,
        user_id: int | None = None,
        limit: int = 20,
        db_path: Path | None = None,
    ) -> list[ProposedAction]:
        """Return resolved actions newest first, backed by SQLite."""
        target_db = self._effective_db(db_path)
        all_rows = database.fetch_pending_actions(user_id=user_id, status=None, db_path=target_db)
        resolved = [
            ProposedAction(**row)
            for row in reversed(all_rows)
            if row["status"] != "pending"
        ]
        return resolved[:limit]

    def cancel_action(
        self,
        action_id: str,
        current_user: dict[str, Any] | None = None,
        db_path: Path | None = None,
    ) -> ProposedAction:
        """Reject a pending action without modifying tasks or Google Calendar."""
        target_db = self._effective_db(db_path)
        action = self._load_action(action_id, db_path=target_db)
        if action is None:
            raise ValueError(f"Action '{action_id}' was not found.")
        if current_user is not None and action.user_id != current_user["id"]:
            raise PermissionError("Unauthorized: cannot cancel another user's action.")
        if action.status != "pending":
            raise PermissionError(
                f"Action '{action_id}' cannot be cancelled because its status is '{action.status}'."
            )

        action.status = "cancelled"
        action.result_message = "Cancelled by user. No changes were made."
        database.update_pending_action_status(
            action.action_id,
            "cancelled",
            action.result_message,
            db_path=target_db,
        )
        database.insert_action_log(
            action_id=action.action_id,
            action_type=action.action_type,
            summary=action.summary,
            status="Cancelled",
            user_id=action.user_id,
            db_path=target_db,
        )
        return action

    def revalidate_action(
        self,
        action: ProposedAction,
        now: datetime | None = None,
        db_path: Path | None = None,
        calendar_service: Any = None,
    ) -> list[str]:
        """Re-verify integrity hash, expiration, validity, ownership, duplicates, and conflicts."""
        expected_hash = compute_payload_hash(action.user_id, action.action_type, action.payload)
        if not action.payload_hash or action.payload_hash != expected_hash:
            raise PermissionError(
                "Proposal payload changed after creation; fresh confirmation is required."
            )
        if is_action_expired(action, now=now):
            raise PermissionError("Pending approval has expired; please propose the action again.")

        payload = action.payload
        fresh_warnings: list[str] = []

        if action.action_type == "create_task":
            title = (payload.get("title") or "").strip()
            if not title:
                raise ValueError("Task title cannot be empty.")
            task_manager.normalize_priority(payload.get("priority"))
            clean_deadline = task_manager.validate_deadline(payload.get("deadline"))
            if not payload.get("allow_duplicate", False):
                dup = database.find_duplicate_task(
                    title,
                    clean_deadline,
                    user_id=action.user_id,
                    db_path=db_path,
                )
                if dup is not None:
                    raise ValueError(
                        f"Duplicate pending task already exists: '{dup['title']}' (ID #{dup['id']})."
                    )

        elif action.action_type in {"update_task", "complete_task", "delete_task"}:
            task_id = payload.get("task_id")
            if task_id is None:
                raise ValueError("Missing task_id for task action.")
            existing = task_manager.get_task(
                int(task_id),
                user_id=action.user_id,
                db_path=db_path,
            )
            if existing is None:
                raise ValueError(f"Task ID #{task_id} was not found for this account.")

        elif action.action_type == "create_event":
            title = (payload.get("title") or "").strip()
            if not title:
                raise ValueError("Event title cannot be empty.")
            start_dt, end_dt = calendar_manager.parse_event_datetimes(
                event_date=payload["event_date"],
                start_time=payload["start_time"],
                duration_minutes=int(payload.get("duration_minutes", 60)),
                timezone_name=payload.get("timezone_name"),
            )
            if calendar_service is not None or calendar_manager.is_authenticated():
                conflicts = calendar_manager.check_conflicts(
                    start_dt,
                    end_dt,
                    service=calendar_service,
                )
                for conflict in conflicts:
                    fresh_warnings.append(
                        f"Overlaps with '{conflict['title']}' ({conflict['start']} – {conflict['end']})."
                    )

        elif action.action_type == "update_event":
            if not (payload.get("event_id") or "").strip():
                raise ValueError("Missing event_id for calendar update.")
            if payload.get("event_date") and payload.get("start_time"):
                start_dt, end_dt = calendar_manager.parse_event_datetimes(
                    event_date=payload["event_date"],
                    start_time=payload["start_time"],
                    duration_minutes=int(payload.get("duration_minutes", 60)),
                    timezone_name=payload.get("timezone_name"),
                )
                if calendar_service is not None or calendar_manager.is_authenticated():
                    conflicts = calendar_manager.check_conflicts(
                        start_dt,
                        end_dt,
                        ignore_event_id=payload["event_id"],
                        service=calendar_service,
                    )
                    for conflict in conflicts:
                        fresh_warnings.append(
                            f"Overlaps with '{conflict['title']}' ({conflict['start']} – {conflict['end']})."
                        )

        elif action.action_type == "delete_event":
            if not (payload.get("event_id") or "").strip():
                raise ValueError("Missing event_id for calendar deletion.")

        return fresh_warnings

    def execute_action(
        self,
        action_id: str,
        user_confirmed: bool,
        current_user: dict[str, Any] | None = None,
        now: datetime | None = None,
        db_path: Path | None = None,
        calendar_service: Any = None,
    ) -> dict[str, Any]:
        """Validate explicit approval, RBAC, ownership, expiration, and execute once."""
        if user_confirmed is not True:
            raise PermissionError(
                "Unauthorized action blocked: explicit user confirmation is required."
            )

        target_db = self._effective_db(db_path)
        action = self._load_action(action_id, db_path=target_db)
        if action is None:
            raise ValueError(f"Action '{action_id}' was not found.")

        if current_user is not None:
            if action.user_id != current_user["id"]:
                database.insert_action_log(
                    action_id=f"blk_{uuid4().hex[:8]}",
                    action_type=action.action_type,
                    summary=f"Cross-user attempt blocked for {action.summary}",
                    status="Blocked",
                    user_id=current_user["id"],
                    db_path=target_db,
                )
                raise PermissionError("Unauthorized: action belongs to another user.")
            auth.require_permission(current_user, ACTION_PERMISSIONS[action.action_type])

        if action.status != "pending":
            raise PermissionError(
                f"Duplicate or invalid execution blocked: action '{action_id}' is '{action.status}'."
            )

        if is_action_expired(action, now=now):
            action.status = "expired"
            action.result_message = "Approval expired; please submit a fresh confirmation."
            database.update_pending_action_status(
                action.action_id,
                "expired",
                action.result_message,
                db_path=target_db,
            )
            database.insert_action_log(
                action_id=action.action_id,
                action_type=action.action_type,
                summary=f"Expired approval blocked: {action.summary}",
                status="Blocked",
                user_id=action.user_id,
                db_path=target_db,
            )
            raise PermissionError(action.result_message)

        action.status = "confirmed"
        action.approval_token = uuid4().hex

        try:
            fresh_warnings = self.revalidate_action(
                action,
                now=now,
                db_path=target_db,
                calendar_service=calendar_service,
            )
            if fresh_warnings:
                action.warnings = list(dict.fromkeys(action.warnings + fresh_warnings))

            result = _dispatch_confirmed_action(
                action,
                db_path=target_db,
                calendar_service=calendar_service,
            )
            logged = database.insert_action_log(
                action_id=action.action_id,
                action_type=action.action_type,
                summary=action.summary,
                status="Executed",
                user_id=action.user_id,
                db_path=target_db,
            )
            if not logged:
                raise RuntimeError(f"Action '{action.action_id}' was already logged.")

            action.status = "executed"
            action.result_message = result["message"]
            database.update_pending_action_status(
                action.action_id,
                "executed",
                action.result_message,
                warnings=action.warnings,
                db_path=target_db,
            )
            return result
        except Exception as exc:
            action.status = "failed"
            action.result_message = str(exc)
            database.update_pending_action_status(
                action.action_id,
                "failed",
                action.result_message,
                warnings=action.warnings,
                db_path=target_db,
            )
            database.insert_action_log(
                action_id=action.action_id,
                action_type=action.action_type,
                summary=action.summary,
                status="Failed",
                user_id=action.user_id,
                db_path=target_db,
            )
            raise


def _dispatch_confirmed_action(
    action: ProposedAction,
    db_path: Path | None = None,
    calendar_service: Any = None,
) -> dict[str, Any]:
    """Execute a backend-confirmed action. Never call directly without approval_token."""
    if action.status != "confirmed" or not action.approval_token:
        raise PermissionError("Cannot execute an action without a valid confirmation token.")

    p = action.payload
    uid = action.user_id

    if action.action_type == "create_task":
        created = task_manager.create_task(
            title=p["title"],
            description=p.get("description", ""),
            priority=p.get("priority", "Medium"),
            deadline=p.get("deadline"),
            calendar_event_id=p.get("calendar_event_id"),
            allow_duplicate=p.get("allow_duplicate", False),
            user_id=uid,
            db_path=db_path,
        )
        return {"message": f"Task created: '{created['title']}' (ID #{created['id']}).", "data": created}

    if action.action_type == "update_task":
        updated = task_manager.update_task(
            task_id=int(p["task_id"]),
            title=p.get("title"),
            description=p.get("description"),
            priority=p.get("priority"),
            deadline=p.get("deadline"),
            status=p.get("status"),
            calendar_event_id=p.get("calendar_event_id"),
            clear_deadline=p.get("clear_deadline", False),
            user_id=uid,
            db_path=db_path,
        )
        return {"message": f"Task #{updated['id']} updated: '{updated['title']}'.", "data": updated}

    if action.action_type == "complete_task":
        completed = task_manager.mark_task_completed(int(p["task_id"]), user_id=uid, db_path=db_path)
        return {"message": f"Task #{completed['id']} marked Completed: '{completed['title']}'.", "data": completed}

    if action.action_type == "delete_task":
        deleted = task_manager.delete_task(int(p["task_id"]), user_id=uid, db_path=db_path)
        return {"message": f"Task #{deleted['id']} deleted: '{deleted['title']}'.", "data": deleted}

    if action.action_type == "create_event":
        start_dt, end_dt = calendar_manager.parse_event_datetimes(
            event_date=p["event_date"],
            start_time=p["start_time"],
            duration_minutes=int(p.get("duration_minutes", 60)),
            timezone_name=p.get("timezone_name"),
        )
        created_event = calendar_manager.create_event(
            title=p["title"],
            start_dt=start_dt,
            end_dt=end_dt,
            description=p.get("description", ""),
            location=p.get("location", ""),
            timezone_name=p.get("timezone_name"),
            service=calendar_service,
        )
        linked_task_id = p.get("linked_task_id")
        if linked_task_id is not None:
            task_manager.update_task(
                task_id=int(linked_task_id),
                calendar_event_id=created_event["id"],
                user_id=uid,
                db_path=db_path,
            )
        return {
            "message": f"Calendar event scheduled: '{created_event['title']}' ({created_event['start']}).",
            "data": created_event,
        }

    if action.action_type == "update_event":
        start_dt = end_dt = None
        if p.get("event_date") and p.get("start_time"):
            start_dt, end_dt = calendar_manager.parse_event_datetimes(
                event_date=p["event_date"],
                start_time=p["start_time"],
                duration_minutes=int(p.get("duration_minutes", 60)),
                timezone_name=p.get("timezone_name"),
            )
        updated_event = calendar_manager.update_event(
            event_id=p["event_id"],
            title=p.get("title"),
            start_dt=start_dt,
            end_dt=end_dt,
            description=p.get("description"),
            location=p.get("location"),
            timezone_name=p.get("timezone_name"),
            service=calendar_service,
        )
        return {
            "message": f"Calendar event updated: '{updated_event['title']}'.",
            "data": updated_event,
        }

    if action.action_type == "delete_event":
        calendar_manager.delete_event(p["event_id"], service=calendar_service)
        return {"message": f"Calendar event '{p.get('title', p['event_id'])}' deleted.", "data": {"id": p["event_id"]}}

    raise ValueError(f"Unhandled action type: {action.action_type}")
