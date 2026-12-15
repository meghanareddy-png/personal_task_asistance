"""
ai_assistant.py
Gemini API + LangChain Natural-Language Understanding & Agentic Planner.
Recognizes user intent, extracts structured task/event fields, asks for missing details,
and prepares ProposedActions for ConfirmationManager (never executes or authorizes mutations).
"""

from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from google import genai
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_core.tools import tool
from langchain_google_genai import ChatGoogleGenerativeAI
from pydantic import BaseModel, Field

import auth
import calendar_manager
import config
from confirmation import ACTION_PERMISSIONS, ConfirmationManager, ProposedAction
import database
import task_manager

MUTATING_INTENTS = {
    "create_task",
    "update_task",
    "complete_task",
    "delete_task",
    "create_event",
    "update_event",
    "delete_event",
}


class AIAssistantError(Exception):
    """Raised when Gemini API configuration or inference fails."""


class AssistantPlan(BaseModel):
    """Structured NLU output produced by Gemini for a user request."""

    intent: Literal[
        "create_task",
        "update_task",
        "complete_task",
        "delete_task",
        "list_tasks",
        "create_event",
        "update_event",
        "delete_event",
        "list_events",
        "general_chat",
    ]
    needs_clarification: bool = False
    clarification_question: str | None = None
    assistant_message: str = Field(
        description="Helpful natural-language reply explaining the response or proposed action."
    )

    # Task fields
    task_id: int | None = None
    title: str | None = None
    description: str | None = None
    priority: Literal["High", "Medium", "Low"] | None = None
    deadline: str | None = Field(
        default=None,
        description="Normalized task deadline in 'YYYY-MM-DD HH:MM' 24-hour format.",
    )

    # Calendar event fields
    event_id: str | None = None
    event_date: str | None = Field(
        default=None,
        description="Event date in 'YYYY-MM-DD' format.",
    )
    start_time: str | None = Field(
        default=None,
        description="Event start time in 'HH:MM' 24-hour format.",
    )
    duration_minutes: int | None = Field(
        default=None,
        description="Event duration in minutes (default 60 if unspecified and date/time are clear).",
    )
    location: str | None = None


def is_gemini_configured() -> bool:
    """Return True if a non-placeholder GEMINI_API_KEY is configured."""
    key = (config.GEMINI_API_KEY or "").strip()
    return bool(key and key != "your_gemini_api_key_here")


def test_gemini_connection() -> str:
    """Verify the configured Gemini API key with a lightweight model metadata call."""
    if not is_gemini_configured():
        raise AIAssistantError("GEMINI_API_KEY is missing. Add it to your .env file first.")
    try:
        client = genai.Client(api_key=config.GEMINI_API_KEY)
        model_info = client.models.get(model=config.GEMINI_MODEL)
        return f"Connected to Gemini model: {model_info.name}"
    except Exception as exc:
        raise AIAssistantError(f"Gemini API connection failed: {exc}") from exc


def get_structured_planner(
    api_key: str | None = None,
    model: str | None = None,
) -> Any:
    """Create a LangChain ChatGoogleGenerativeAI runnable returning AssistantPlan."""
    key = (api_key or config.GEMINI_API_KEY or "").strip()
    if not key or key == "your_gemini_api_key_here":
        raise AIAssistantError(
            "Gemini API key is not configured. Add GEMINI_API_KEY to your .env file."
        )

    llm = ChatGoogleGenerativeAI(
        model=model or config.GEMINI_MODEL,
        google_api_key=key,
        temperature=0.1,
    )
    return llm.with_structured_output(AssistantPlan)


def build_assistant_tools(
    user_id: int = 1,
    db_path: Path | None = None,
    calendar_service: Any = None,
) -> list[Any]:
    """Build read-only LangChain tools so the agent can inspect tasks and check conflicts safely."""

    @tool
    def retrieve_user_tasks(status: str = "Pending") -> list[dict[str, Any]]:
        """Retrieve the authenticated user's tasks filtered by Pending or Completed."""
        clean = status if status in ("Pending", "Completed") else None
        return task_manager.list_tasks(status=clean, user_id=user_id, db_path=db_path)

    @tool
    def retrieve_task_reminders(within_hours: int = 24) -> dict[str, list[dict[str, Any]]]:
        """Retrieve overdue tasks and tasks due within the specified hours."""
        return task_manager.get_task_reminders(
            within_hours=within_hours,
            user_id=user_id,
            db_path=db_path,
        )

    @tool
    def check_schedule_conflicts(
        event_date: str,
        start_time: str,
        duration_minutes: int = 60,
    ) -> list[dict[str, Any]]:
        """Check Google Calendar for scheduling conflicts at the requested date and time."""
        start_dt, end_dt = calendar_manager.parse_event_datetimes(
            event_date=event_date,
            start_time=start_time,
            duration_minutes=duration_minutes,
        )
        if calendar_service is None and not calendar_manager.is_authenticated():
            return []
        return calendar_manager.check_conflicts(start_dt, end_dt, service=calendar_service)

    return [retrieve_user_tasks, retrieve_task_reminders, check_schedule_conflicts]


def build_system_prompt(
    now: datetime,
    tasks: list[dict[str, Any]],
    events: list[dict[str, Any]],
    timezone_name: str,
) -> str:
    """Construct the grounding prompt with current time, tasks, and calendar events."""
    task_lines = [
        f"- ID #{t['id']}: {t['title']} | Status: {t['status']} | Priority: {t['priority']} | Deadline: {t['deadline'] or 'None'}"
        for t in tasks[:25]
    ] or ["- (No tasks currently stored)"]

    event_lines = [
        f"- Event ID '{e['id']}': {e['title']} | Start: {e['start']} | End: {e['end']}"
        for e in events[:20]
    ] or ["- (No upcoming calendar events loaded)"]

    return (
        "You are Personal Task Assistance, an accurate, safety-first AI executive assistant.\n"
        f"Current local date/time: {now.strftime('%Y-%m-%d %H:%M')} ({now.strftime('%A')})\n"
        f"Configured timezone: {timezone_name}\n\n"
        "Current user tasks:\n"
        + "\n".join(task_lines)
        + "\n\nUpcoming calendar events:\n"
        + "\n".join(event_lines)
        + "\n\nRules:\n"
        "1. Identify the user's intent accurately.\n"
        "2. Resolve relative dates like 'today', 'tomorrow', or 'next Monday' into exact 'YYYY-MM-DD' and 'HH:MM' values.\n"
        "3. If required details are missing or ambiguous (e.g., scheduling a meeting without a date or time, "
        "or updating/deleting a task when no matching task_id is clear), set needs_clarification=True and ask a concise question.\n"
        "4. For task creation: extract title, optional description, priority ('High', 'Medium', 'Low'), and optional deadline ('YYYY-MM-DD HH:MM').\n"
        "5. For calendar events: extract title, event_date ('YYYY-MM-DD'), start_time ('HH:MM'), and duration_minutes (default 60 if date/time are clear).\n"
        "6. NEVER claim an action was already executed or saved; explain that a confirmation request is prepared for approval."
    )


def _validate_missing_fields(plan: AssistantPlan) -> str | None:
    """Return a follow-up question if a mutating plan is missing essential fields."""
    if plan.needs_clarification:
        return plan.clarification_question or plan.assistant_message

    if plan.intent == "create_task" and not (plan.title or "").strip():
        return "What should the task title be?"

    if plan.intent in {"update_task", "complete_task", "delete_task"} and plan.task_id is None:
        return "Which task would you like to modify? Please specify the task ID or exact title."

    if plan.intent == "create_event":
        missing = []
        if not (plan.title or "").strip():
            missing.append("event title")
        if not plan.event_date:
            missing.append("date (YYYY-MM-DD)")
        if not plan.start_time:
            missing.append("start time")
        if missing:
            return f"To schedule this event, please provide the {', '.join(missing)}."

    if plan.intent in {"update_event", "delete_event"} and not (plan.event_id or "").strip():
        return "Which calendar event should I modify? Please share the event title or ID."

    return None


def prepare_action_from_plan(
    plan: AssistantPlan,
    confirmation_manager: ConfirmationManager,
    user_id: int = 1,
    current_user: dict[str, Any] | None = None,
    timezone_name: str | None = None,
    db_path: Path | None = None,
    calendar_service: Any = None,
) -> ProposedAction:
    """Convert a validated AssistantPlan into a pending ProposedAction."""
    effective_user_id = current_user["id"] if current_user is not None else user_id
    effective_tz = timezone_name or config.DEFAULT_TIMEZONE
    warnings: list[str] = []

    if plan.intent == "create_task":
        title = (plan.title or "").strip()
        priority = task_manager.normalize_priority(plan.priority)
        deadline = task_manager.validate_deadline(plan.deadline)
        dup = database.find_duplicate_task(
            title,
            deadline,
            user_id=effective_user_id,
            db_path=db_path,
        )
        if dup is not None:
            warnings.append(
                f"A pending task titled '{dup['title']}' with the same deadline already exists (ID #{dup['id']})."
            )
        return confirmation_manager.propose_action(
            action_type="create_task",
            summary=f"Create task '{title}'",
            payload={
                "title": title,
                "description": (plan.description or "").strip(),
                "priority": priority,
                "deadline": deadline,
            },
            details={
                "Action": "Create Task",
                "Title": title,
                "Priority": priority,
                "Deadline": deadline or "None",
                "Description": (plan.description or "").strip() or "—",
            },
            warnings=warnings,
            user_id=effective_user_id,
            current_user=current_user,
            db_path=db_path,
        )

    if plan.intent == "update_task":
        existing = task_manager.get_task(
            int(plan.task_id),  # type: ignore[arg-type]
            user_id=effective_user_id,
            db_path=db_path,
        )
        if existing is None:
            raise ValueError(f"Task ID #{plan.task_id} was not found for this account.")
        payload: dict[str, Any] = {"task_id": existing["id"]}
        details: dict[str, str] = {"Action": "Update Task", "Task": f"#{existing['id']} — {existing['title']}"}
        if plan.title:
            payload["title"] = plan.title.strip()
            details["New Title"] = payload["title"]
        if plan.description is not None:
            payload["description"] = plan.description.strip()
            details["New Description"] = payload["description"] or "—"
        if plan.priority:
            payload["priority"] = task_manager.normalize_priority(plan.priority)
            details["New Priority"] = payload["priority"]
        if plan.deadline:
            payload["deadline"] = task_manager.validate_deadline(plan.deadline)
            details["New Deadline"] = payload["deadline"] or "None"
        return confirmation_manager.propose_action(
            action_type="update_task",
            summary=f"Update task #{existing['id']} ('{existing['title']}')",
            payload=payload,
            details=details,
            user_id=effective_user_id,
            current_user=current_user,
            db_path=db_path,
        )

    if plan.intent == "complete_task":
        existing = task_manager.get_task(
            int(plan.task_id),  # type: ignore[arg-type]
            user_id=effective_user_id,
            db_path=db_path,
        )
        if existing is None:
            raise ValueError(f"Task ID #{plan.task_id} was not found for this account.")
        return confirmation_manager.propose_action(
            action_type="complete_task",
            summary=f"Mark task #{existing['id']} ('{existing['title']}') as Completed",
            payload={"task_id": existing["id"]},
            details={
                "Action": "Complete Task",
                "Task": f"#{existing['id']} — {existing['title']}",
                "Current Status": existing["status"],
                "New Status": "Completed",
            },
            user_id=effective_user_id,
            current_user=current_user,
            db_path=db_path,
        )

    if plan.intent == "delete_task":
        existing = task_manager.get_task(
            int(plan.task_id),  # type: ignore[arg-type]
            user_id=effective_user_id,
            db_path=db_path,
        )
        if existing is None:
            raise ValueError(f"Task ID #{plan.task_id} was not found for this account.")
        return confirmation_manager.propose_action(
            action_type="delete_task",
            summary=f"Delete task #{existing['id']} ('{existing['title']}')",
            payload={"task_id": existing["id"]},
            details={
                "Action": "Delete Task",
                "Task": f"#{existing['id']} — {existing['title']}",
                "Priority": existing["priority"],
                "Deadline": existing["deadline"] or "None",
            },
            warnings=["Deleting a task permanently removes it from your database."],
            user_id=effective_user_id,
            current_user=current_user,
            db_path=db_path,
        )

    if plan.intent == "create_event":
        title = (plan.title or "").strip()
        duration = int(plan.duration_minutes or 60)
        start_dt, end_dt = calendar_manager.parse_event_datetimes(
            event_date=plan.event_date or "",
            start_time=plan.start_time or "",
            duration_minutes=duration,
            timezone_name=effective_tz,
        )
        if calendar_service is not None or calendar_manager.is_authenticated():
            try:
                conflicts = calendar_manager.check_conflicts(
                    start_dt, end_dt, service=calendar_service
                )
                for conflict in conflicts:
                    warnings.append(
                        f"Scheduling conflict with '{conflict['title']}' ({conflict['start']} – {conflict['end']})."
                    )
            except calendar_manager.CalendarError as exc:
                warnings.append(f"Could not check calendar conflicts: {exc}")
        elif not calendar_manager.is_credentials_configured():
            warnings.append("Google Calendar is not connected yet; connecting is required before confirming.")

        return confirmation_manager.propose_action(
            action_type="create_event",
            summary=f"Schedule event '{title}' on {plan.event_date} at {plan.start_time}",
            payload={
                "title": title,
                "event_date": plan.event_date,
                "start_time": plan.start_time,
                "duration_minutes": duration,
                "description": (plan.description or "").strip(),
                "location": (plan.location or "").strip(),
                "timezone_name": effective_tz,
            },
            details={
                "Action": "Schedule Calendar Event",
                "Title": title,
                "Date": str(plan.event_date),
                "Start Time": str(plan.start_time),
                "Duration": f"{duration} minutes",
                "Location": (plan.location or "").strip() or "—",
            },
            warnings=warnings,
            user_id=effective_user_id,
            current_user=current_user,
            db_path=db_path,
        )

    if plan.intent == "update_event":
        payload = {"event_id": plan.event_id, "timezone_name": effective_tz}
        details = {"Action": "Update Calendar Event", "Event ID": str(plan.event_id)}
        if plan.title:
            payload["title"] = plan.title.strip()
            details["New Title"] = payload["title"]
        if plan.event_date and plan.start_time:
            duration = int(plan.duration_minutes or 60)
            start_dt, end_dt = calendar_manager.parse_event_datetimes(
                event_date=plan.event_date,
                start_time=plan.start_time,
                duration_minutes=duration,
                timezone_name=effective_tz,
            )
            payload["event_date"] = plan.event_date
            payload["start_time"] = plan.start_time
            payload["duration_minutes"] = duration
            details["New Date/Time"] = f"{plan.event_date} {plan.start_time} ({duration}m)"
            if calendar_service is not None or calendar_manager.is_authenticated():
                conflicts = calendar_manager.check_conflicts(
                    start_dt, end_dt, ignore_event_id=plan.event_id, service=calendar_service
                )
                for conflict in conflicts:
                    warnings.append(f"Scheduling conflict with '{conflict['title']}'.")
        if plan.description is not None:
            payload["description"] = plan.description.strip()
        if plan.location is not None:
            payload["location"] = plan.location.strip()
        return confirmation_manager.propose_action(
            action_type="update_event",
            summary=f"Update calendar event '{plan.title or plan.event_id}'",
            payload=payload,
            details=details,
            warnings=warnings,
            user_id=effective_user_id,
            current_user=current_user,
            db_path=db_path,
        )

    if plan.intent == "delete_event":
        return confirmation_manager.propose_action(
            action_type="delete_event",
            summary=f"Delete calendar event '{plan.title or plan.event_id}'",
            payload={"event_id": plan.event_id, "title": plan.title or plan.event_id},
            details={
                "Action": "Delete Calendar Event",
                "Event": str(plan.title or plan.event_id),
                "Event ID": str(plan.event_id),
            },
            warnings=["This permanently removes the event from Google Calendar."],
            user_id=effective_user_id,
            current_user=current_user,
            db_path=db_path,
        )

    raise ValueError(f"Intent '{plan.intent}' does not produce a mutating action.")


def _format_read_only_reply(
    plan: AssistantPlan,
    tasks: list[dict[str, Any]],
    events: list[dict[str, Any]],
) -> str:
    """Format clear task or event summaries for read-only list intents."""
    if plan.intent == "list_tasks":
        pending = [t for t in tasks if t["status"] == "Pending"]
        if not pending:
            return "You currently have no pending tasks."
        lines = ["Here are your current pending tasks:"]
        for t in pending:
            lines.append(
                f"- **#{t['id']} {t['title']}** ({t['priority']} priority, due: {t['deadline'] or 'No deadline'})"
            )
        return "\n".join(lines)

    if plan.intent == "list_events":
        if not events:
            return "No upcoming Google Calendar events were found (or Google Calendar is not connected yet)."
        lines = ["Here are your upcoming calendar events:"]
        for e in events:
            lines.append(f"- **{e['title']}** ({e['start']} → {e['end']})")
        return "\n".join(lines)

    return plan.assistant_message


def process_user_message(
    user_message: str,
    confirmation_manager: ConfirmationManager,
    chat_history: list[dict[str, str]] | None = None,
    now: datetime | None = None,
    user_id: int = 1,
    current_user: dict[str, Any] | None = None,
    timezone_name: str | None = None,
    db_path: Path | None = None,
    calendar_service: Any = None,
    structured_llm: Any = None,
) -> dict[str, Any]:
    """Run NLU -> Planner -> Permission Check -> Confirmation Preparation pipeline."""
    clean_input = (user_message or "").strip()
    if not clean_input:
        return {"reply": "Please enter a request or question.", "plan": None, "proposed_action": None}

    if current_user is not None:
        auth.require_permission(current_user, "ai:use")

    effective_user_id = current_user["id"] if current_user is not None else user_id
    effective_tz = timezone_name or config.DEFAULT_TIMEZONE
    current_time = now or datetime.now()
    tasks = task_manager.list_tasks(user_id=effective_user_id, db_path=db_path)

    events: list[dict[str, Any]] = []
    if calendar_service is not None or calendar_manager.is_authenticated():
        try:
            events = calendar_manager.list_events(service=calendar_service)
        except calendar_manager.CalendarError:
            events = []

    planner = structured_llm if structured_llm is not None else get_structured_planner()
    system_prompt = build_system_prompt(
        now=current_time,
        tasks=tasks,
        events=events,
        timezone_name=effective_tz,
    )

    messages: list[Any] = [SystemMessage(content=system_prompt)]
    for msg in (chat_history or [])[-8:]:
        role = msg.get("role")
        content = msg.get("content", "")
        if role == "user":
            messages.append(HumanMessage(content=content))
        elif role == "assistant":
            messages.append(AIMessage(content=content))
    messages.append(HumanMessage(content=clean_input))

    try:
        plan: AssistantPlan = planner.invoke(messages)
    except Exception as exc:
        raise AIAssistantError(f"AI Assistant could not process your request: {exc}") from exc

    follow_up = _validate_missing_fields(plan)
    if follow_up is not None:
        return {"reply": follow_up, "plan": plan, "proposed_action": None}

    if plan.intent in MUTATING_INTENTS:
        if current_user is not None:
            needed_perm = ACTION_PERMISSIONS[plan.intent]
            if not auth.has_permission(current_user, needed_perm):
                return {
                    "reply": f"Blocked: your role ('{current_user['role']}') does not have '{needed_perm}' permission.",
                    "plan": plan,
                    "proposed_action": None,
                }
        try:
            proposed = prepare_action_from_plan(
                plan=plan,
                confirmation_manager=confirmation_manager,
                user_id=effective_user_id,
                current_user=current_user,
                timezone_name=effective_tz,
                db_path=db_path,
                calendar_service=calendar_service,
            )
        except (ValueError, PermissionError) as exc:
            return {"reply": str(exc), "plan": plan, "proposed_action": None}

        reply = (
            f"{plan.assistant_message}\n\n"
            "Please review the **Pending Confirmation** preview below and click **Confirm** or **Cancel**."
        )
        return {"reply": reply, "plan": plan, "proposed_action": proposed}

    reply = _format_read_only_reply(plan, tasks, events)
    return {"reply": reply, "plan": plan, "proposed_action": None}
