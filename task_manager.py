"""
task_manager.py
Task management business logic, Dashboard schedule/priority helpers, and reminders.
Validates inputs, prevents duplicate pending tasks, and scopes all queries by user_id.
"""

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import database

VALID_PRIORITIES = ("High", "Medium", "Low")
VALID_STATUSES = ("Pending", "Completed")


def normalize_priority(priority: str | None) -> str:
    """Validate and normalize a task priority ('High', 'Medium', 'Low')."""
    if not priority or not priority.strip():
        return "Medium"
    cleaned = priority.strip().capitalize()
    if cleaned not in VALID_PRIORITIES:
        raise ValueError(f"Invalid priority '{priority}'. Choose High, Medium, or Low.")
    return cleaned


def normalize_status(status: str | None) -> str:
    """Validate and normalize a task status ('Pending' or 'Completed')."""
    if not status or not status.strip():
        return "Pending"
    cleaned = status.strip().capitalize()
    if cleaned not in VALID_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Choose Pending or Completed.")
    return cleaned


def validate_deadline(deadline: str | None) -> str | None:
    """Validate and normalize deadline strings to 'YYYY-MM-DD HH:MM' format."""
    if deadline is None or not str(deadline).strip():
        return None

    text = str(deadline).strip()
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed.strftime("%Y-%m-%d %H:%M")
        except ValueError:
            continue

    try:
        parsed_date = datetime.strptime(text, "%Y-%m-%d")
        return parsed_date.strftime("%Y-%m-%d 23:59")
    except ValueError as exc:
        raise ValueError(
            f"Invalid deadline '{deadline}'. Use 'YYYY-MM-DD HH:MM' or 'YYYY-MM-DD'."
        ) from exc


def create_task(
    title: str,
    description: str = "",
    priority: str = "Medium",
    deadline: str | None = None,
    calendar_event_id: str | None = None,
    allow_duplicate: bool = False,
    user_id: int = 1,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Create and persist a validated task scoped to `user_id`."""
    clean_title = (title or "").strip()
    if not clean_title:
        raise ValueError("Task title cannot be empty.")

    clean_priority = normalize_priority(priority)
    clean_deadline = validate_deadline(deadline)
    clean_description = (description or "").strip()

    if not allow_duplicate:
        existing = database.find_duplicate_task(
            clean_title,
            clean_deadline,
            user_id=user_id,
            db_path=db_path,
        )
        if existing is not None:
            raise ValueError(
                f"A pending task titled '{existing['title']}' with the same deadline already exists (ID #{existing['id']})."
            )

    task_id = database.insert_task(
        title=clean_title,
        description=clean_description,
        priority=clean_priority,
        deadline=clean_deadline,
        status="Pending",
        calendar_event_id=calendar_event_id,
        user_id=user_id,
        db_path=db_path,
    )
    created = database.fetch_task_by_id(task_id, user_id=user_id, db_path=db_path)
    if created is None:
        raise RuntimeError("Task was inserted but could not be reloaded.")
    return created


def list_tasks(
    status: str | None = None,
    priority: str | None = None,
    user_id: int = 1,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """List tasks belonging to `user_id`, optionally filtered by status and priority."""
    clean_status = normalize_status(status) if status is not None else None
    tasks = database.fetch_tasks(status=clean_status, user_id=user_id, db_path=db_path)
    if priority is not None:
        clean_priority = normalize_priority(priority)
        tasks = [task for task in tasks if task["priority"] == clean_priority]
    return tasks


def get_task(
    task_id: int,
    user_id: int = 1,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Return a task owned by `user_id`, or None if missing or unauthorized."""
    return database.fetch_task_by_id(task_id, user_id=user_id, db_path=db_path)


def update_task(
    task_id: int,
    title: str | None = None,
    description: str | None = None,
    priority: str | None = None,
    deadline: str | None = None,
    status: str | None = None,
    calendar_event_id: str | None = None,
    clear_deadline: bool = False,
    user_id: int = 1,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Validate and update fields on an existing task owned by `user_id`."""
    existing = database.fetch_task_by_id(task_id, user_id=user_id, db_path=db_path)
    if existing is None:
        raise ValueError(f"Task ID #{task_id} was not found for this account.")

    updates: dict[str, Any] = {}
    if title is not None:
        clean_title = title.strip()
        if not clean_title:
            raise ValueError("Task title cannot be empty.")
        updates["title"] = clean_title
    if description is not None:
        updates["description"] = description.strip()
    if priority is not None:
        updates["priority"] = normalize_priority(priority)
    if clear_deadline:
        updates["deadline"] = None
    elif deadline is not None:
        updates["deadline"] = validate_deadline(deadline)
    if status is not None:
        updates["status"] = normalize_status(status)
    if calendar_event_id is not None:
        updates["calendar_event_id"] = calendar_event_id

    if not updates:
        raise ValueError("No valid fields provided to update.")

    database.update_task_record(task_id, updates, user_id=user_id, db_path=db_path)
    updated = database.fetch_task_by_id(task_id, user_id=user_id, db_path=db_path)
    if updated is None:
        raise RuntimeError(f"Failed to reload updated task ID #{task_id}.")
    return updated


def mark_task_completed(
    task_id: int,
    user_id: int = 1,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Mark an existing task owned by `user_id` as Completed."""
    return update_task(task_id, status="Completed", user_id=user_id, db_path=db_path)


def mark_task_pending(
    task_id: int,
    user_id: int = 1,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Re-open a completed task owned by `user_id` as Pending."""
    return update_task(task_id, status="Pending", user_id=user_id, db_path=db_path)


def delete_task(
    task_id: int,
    user_id: int = 1,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Delete an existing task owned by `user_id` and return its snapshot."""
    existing = database.fetch_task_by_id(task_id, user_id=user_id, db_path=db_path)
    if existing is None:
        raise ValueError(f"Task ID #{task_id} was not found for this account.")

    deleted = database.delete_task_record(task_id, user_id=user_id, db_path=db_path)
    if not deleted:
        raise RuntimeError(f"Could not delete task ID #{task_id}.")
    return existing


def get_task_reminders(
    within_hours: int = 24,
    now: datetime | None = None,
    user_id: int = 1,
    db_path: Path | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Return overdue tasks and tasks due within `within_hours` for `user_id`."""
    reference = now or datetime.now()
    cutoff = reference + timedelta(hours=within_hours)

    overdue: list[dict[str, Any]] = []
    upcoming: list[dict[str, Any]] = []

    for task in list_tasks(status="Pending", user_id=user_id, db_path=db_path):
        deadline_str = task.get("deadline")
        if not deadline_str:
            continue
        try:
            due_dt = datetime.strptime(deadline_str, "%Y-%m-%d %H:%M")
        except ValueError:
            continue

        if due_dt < reference:
            overdue.append(task)
        elif due_dt <= cutoff:
            upcoming.append(task)

    return {"overdue": overdue, "upcoming": upcoming}


def get_today_tasks(
    now: datetime | None = None,
    user_id: int = 1,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Return pending tasks scheduled for today's date."""
    today_prefix = (now or datetime.now()).strftime("%Y-%m-%d")
    return [
        t
        for t in list_tasks(status="Pending", user_id=user_id, db_path=db_path)
        if (t.get("deadline") or "").startswith(today_prefix)
    ]


def get_priority_tasks(
    user_id: int = 1,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Return pending tasks sorted by High -> Medium -> Low priority."""
    rank = {"High": 0, "Medium": 1, "Low": 2}
    pending = list_tasks(status="Pending", user_id=user_id, db_path=db_path)
    return sorted(pending, key=lambda t: (rank.get(t["priority"], 3), t["deadline"] or "9999"))


def get_task_summary(
    within_hours: int = 24,
    now: datetime | None = None,
    user_id: int = 1,
    db_path: Path | None = None,
) -> dict[str, int]:
    """Compute dashboard counts for total, pending, completed, high-priority, and reminder tasks."""
    all_tasks = list_tasks(user_id=user_id, db_path=db_path)
    pending = [t for t in all_tasks if t["status"] == "Pending"]
    completed = [t for t in all_tasks if t["status"] == "Completed"]
    high_priority = [t for t in pending if t["priority"] == "High"]
    reminders = get_task_reminders(within_hours=within_hours, now=now, user_id=user_id, db_path=db_path)

    return {
        "total": len(all_tasks),
        "pending": len(pending),
        "completed": len(completed),
        "high_priority": len(high_priority),
        "overdue": len(reminders["overdue"]),
        "due_soon": len(reminders["upcoming"]),
    }
