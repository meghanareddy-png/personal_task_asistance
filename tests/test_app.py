"""
tests/test_app.py
Comprehensive automated test suite covering:
- Task management lifecycle & reminders
- Mandatory Confirmation Gate & anti-replay
- Google Calendar scheduling & conflict detection
- Gemini/LangChain AI Assistant NLU & missing-info handling
- Argon2 password hashing, session expiry/revocation, RBAC, cross-user isolation, and XSS escaping
- Full 7-page Streamlit UI navigation via AppTest
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from streamlit.testing.v1 import AppTest

import ai_assistant
from ai_assistant import AIAssistantError, AssistantPlan
import auth
from auth import AuthError
import calendar_manager
from calendar_manager import CalendarError
from confirmation import ConfirmationManager, ProposedAction, _dispatch_confirmed_action
import database
import task_manager
import ui_theme


@pytest.fixture()
def temp_db(tmp_path: Path) -> Path:
    """Create an isolated temporary SQLite database for each test."""
    db_file = tmp_path / "test_tasks.db"
    database.init_db(db_file)
    return db_file


class FakeCalendarService:
    """Minimal in-memory mock mimicking the Google Calendar v3 API client."""

    def __init__(self, initial_events: list[dict] | None = None, fail_with: Exception | None = None):
        self._events = list(initial_events or [])
        self._fail_with = fail_with
        self._next_id = 100

    def events(self):
        return self

    def list(self, **kwargs):
        self._op = ("list", kwargs)
        return self

    def insert(self, calendarId: str, body: dict):
        self._op = ("insert", body)
        return self

    def patch(self, calendarId: str, eventId: str, body: dict):
        self._op = ("patch", eventId, body)
        return self

    def delete(self, calendarId: str, eventId: str):
        self._op = ("delete", eventId)
        return self

    def execute(self):
        if self._fail_with is not None:
            raise self._fail_with

        op_name = self._op[0]
        if op_name == "list":
            return {"items": list(self._events)}

        if op_name == "insert":
            body = self._op[1]
            self._next_id += 1
            created = {
                "id": f"evt_{self._next_id}",
                "summary": body.get("summary", ""),
                "description": body.get("description", ""),
                "location": body.get("location", ""),
                "start": body["start"],
                "end": body["end"],
            }
            self._events.append(created)
            return created

        if op_name == "patch":
            event_id, body = self._op[1], self._op[2]
            for event in self._events:
                if event["id"] == event_id:
                    event.update(body)
                    return event
            raise RuntimeError("Event not found")

        if op_name == "delete":
            event_id = self._op[1]
            self._events = [e for e in self._events if e["id"] != event_id]
            return {}

        raise RuntimeError(f"Unsupported op {op_name}")


class FakeStructuredLLM:
    """Deterministic fake LangChain structured planner for offline NLU workflow tests."""

    def __init__(self, plan: AssistantPlan | None = None, error: Exception | None = None):
        self._plan = plan
        self._error = error

    def invoke(self, messages):
        if self._error is not None:
            raise self._error
        return self._plan


# ---------------------------------------------------------------------------
# 1. Authentication, Argon2 Hashing, Sessions, & RBAC Tests
# ---------------------------------------------------------------------------


def test_argon2_registration_login_and_sessions(temp_db: Path):
    """Verify Argon2id password hashing, first-user admin assignment, session validation, and logout."""
    admin = auth.register_user("alice", "SecurePass123", "Alice Admin", db_path=temp_db)
    member = auth.register_user("bob", "SecurePass456", "Bob User", db_path=temp_db)

    assert admin["role"] == "admin"
    assert member["role"] == "user"

    stored_alice = database.fetch_user_by_username("alice", db_path=temp_db)
    assert stored_alice is not None
    assert stored_alice["password_hash"].startswith("$argon2")
    assert "SecurePass123" not in stored_alice["password_hash"]

    # Wrong password rejected
    with pytest.raises(AuthError):
        auth.login_user("alice", "WrongPass99", db_path=temp_db)

    # Valid login returns opaque token + validated session
    token, logged_in = auth.login_user("alice", "SecurePass123", db_path=temp_db)
    assert logged_in["username"] == "alice"
    validated = auth.validate_session(token, db_path=temp_db)
    assert validated is not None
    assert validated["id"] == admin["id"]

    # Logout revokes session
    auth.logout_session(token, db_path=temp_db)
    assert auth.validate_session(token, db_path=temp_db) is None

    # Profile update works safely
    updated_prof = auth.update_profile(admin["id"], "Alice Updated", db_path=temp_db)
    assert updated_prof["display_name"] == "Alice Updated"


def test_rbac_and_cross_user_isolation(temp_db: Path):
    """Verify RBAC blocks read-only viewer writes and prevents cross-user task/action access."""
    admin = auth.register_user("admin1", "AdminPass123", "Admin", db_path=temp_db)
    bob = auth.register_user("bob1", "BobPass1234", "Bob", db_path=temp_db)

    # Demote bob to read-only viewer via admin
    viewer = auth.update_member_role(admin, bob["id"], "viewer", db_path=temp_db)
    assert viewer["role"] == "viewer"

    # Viewer cannot propose or execute write actions
    cm = ConfirmationManager(db_path=temp_db)
    with pytest.raises(PermissionError):
        cm.propose_action(
            action_type="create_task",
            summary="Viewer attempt",
            payload={"title": "Blocked"},
            details={"Title": "Blocked"},
            current_user=viewer,
        )

    # Viewer cannot use AI assistant mutating/chat endpoints
    with pytest.raises(PermissionError):
        ai_assistant.process_user_message(
            "Add task",
            confirmation_manager=cm,
            current_user=viewer,
            db_path=temp_db,
        )

    # Admin creates a task; Bob (even if promoted back to user) cannot access/modify Admin's task
    user_bob = auth.update_member_role(admin, bob["id"], "user", db_path=temp_db)
    act = cm.propose_action(
        action_type="create_task",
        summary="Admin private task",
        payload={"title": "Private audit"},
        details={"Title": "Private audit"},
        current_user=admin,
    )
    res = cm.execute_action(act.action_id, user_confirmed=True, current_user=admin, db_path=temp_db)
    admin_task_id = res["data"]["id"]

    assert task_manager.get_task(admin_task_id, user_id=user_bob["id"], db_path=temp_db) is None

    # Cross-user confirmation attempt is blocked
    act2 = cm.propose_action(
        action_type="delete_task",
        summary="Delete admin task",
        payload={"task_id": admin_task_id},
        details={"Task": str(admin_task_id)},
        current_user=admin,
    )
    with pytest.raises(PermissionError, match="another user"):
        cm.execute_action(act2.action_id, user_confirmed=True, current_user=user_bob, db_path=temp_db)


def test_xss_escaping_in_task_cards():
    """Ensure HTML/script tags in task titles/descriptions are escaped before rendering."""
    malicious_task = {
        "id": 9,
        "title": "<script>alert('xss')</script>",
        "description": "<img src=x onerror=alert(1)>",
        "priority": "High",
        "status": "Pending",
        "deadline": "2026-12-20 12:00",
    }
    rendered = ui_theme.render_task_card_html(malicious_task)
    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered
    assert "<img" not in rendered


# ---------------------------------------------------------------------------
# 2. Task Management & Confirmation Tests
# ---------------------------------------------------------------------------


def test_task_lifecycle_via_confirmation(temp_db: Path):
    """Test creating, viewing pending, updating, completing, and deleting tasks through ConfirmationManager."""
    user = auth.register_user("taskuser", "TaskPass123", "Task User", db_path=temp_db)
    cm = ConfirmationManager(db_path=temp_db)

    create_act = cm.propose_action(
        action_type="create_task",
        summary="Create 'Finish report'",
        payload={"title": "Finish report", "description": "Q4 summary", "priority": "High", "deadline": "2026-12-20 17:00"},
        details={"Title": "Finish report"},
        current_user=user,
    )
    res_create = cm.execute_action(create_act.action_id, user_confirmed=True, current_user=user, db_path=temp_db)
    task_id = res_create["data"]["id"]

    pending = task_manager.list_tasks(status="Pending", user_id=user["id"], db_path=temp_db)
    assert len(pending) == 1
    assert pending[0]["title"] == "Finish report"

    upd_act = cm.propose_action(
        action_type="update_task",
        summary="Update report priority",
        payload={"task_id": task_id, "priority": "Low", "title": "Finish Q4 report"},
        details={"New Title": "Finish Q4 report"},
        current_user=user,
    )
    cm.execute_action(upd_act.action_id, user_confirmed=True, current_user=user, db_path=temp_db)
    updated = task_manager.get_task(task_id, user_id=user["id"], db_path=temp_db)
    assert updated is not None
    assert updated["title"] == "Finish Q4 report"
    assert updated["priority"] == "Low"

    comp_act = cm.propose_action(
        action_type="complete_task",
        summary="Complete report",
        payload={"task_id": task_id},
        details={"Task": str(task_id)},
        current_user=user,
    )
    cm.execute_action(comp_act.action_id, user_confirmed=True, current_user=user, db_path=temp_db)
    assert len(task_manager.list_tasks(status="Pending", user_id=user["id"], db_path=temp_db)) == 0
    assert len(task_manager.list_tasks(status="Completed", user_id=user["id"], db_path=temp_db)) == 1

    del_act = cm.propose_action(
        action_type="delete_task",
        summary="Delete report",
        payload={"task_id": task_id},
        details={"Task": str(task_id)},
        current_user=user,
    )
    cm.execute_action(del_act.action_id, user_confirmed=True, current_user=user, db_path=temp_db)
    assert task_manager.get_task(task_id, user_id=user["id"], db_path=temp_db) is None


# ---------------------------------------------------------------------------
# 3. Calendar, AI Assistant, Conflict Detection, & Security Gate Tests
# ---------------------------------------------------------------------------


def test_schedule_and_cancel_calendar_event(temp_db: Path):
    """Test scheduling an event when confirmed and leaving calendar untouched when cancelled."""
    user = auth.register_user("caluser", "CalPass1234", "Cal User", db_path=temp_db)
    cm = ConfirmationManager(db_path=temp_db)
    fake_cal = FakeCalendarService()

    cancelled_act = cm.propose_action(
        action_type="create_event",
        summary="Cancel me",
        payload={"title": "Cancelled Sync", "event_date": "2026-12-20", "start_time": "10:00", "duration_minutes": 30},
        details={"Title": "Cancelled Sync"},
        current_user=user,
    )
    cm.cancel_action(cancelled_act.action_id, current_user=user, db_path=temp_db)
    assert len(fake_cal._events) == 0

    confirmed_act = cm.propose_action(
        action_type="create_event",
        summary="Team Sync",
        payload={"title": "Team Sync", "event_date": "2026-12-20", "start_time": "14:00", "duration_minutes": 60},
        details={"Title": "Team Sync"},
        current_user=user,
    )
    result = cm.execute_action(
        confirmed_act.action_id,
        user_confirmed=True,
        current_user=user,
        db_path=temp_db,
        calendar_service=fake_cal,
    )
    assert "Team Sync" in result["message"]
    assert len(fake_cal._events) == 1
    event_id = result["data"]["id"]

    # Retrieve events
    fetched_events = calendar_manager.list_events(
        start_dt=datetime(2026, 12, 19, 0, 0, tzinfo=timezone.utc),
        end_dt=datetime(2026, 12, 22, 0, 0, tzinfo=timezone.utc),
        service=fake_cal,
    )
    assert len(fetched_events) == 1

    # Update event via confirmation
    upd_ev_act = cm.propose_action(
        action_type="update_event",
        summary="Rename event",
        payload={"event_id": event_id, "title": "Team Sync v2"},
        details={"New Title": "Team Sync v2"},
        current_user=user,
    )
    cm.execute_action(
        upd_ev_act.action_id,
        user_confirmed=True,
        current_user=user,
        db_path=temp_db,
        calendar_service=fake_cal,
    )
    assert fake_cal._events[0]["summary"] == "Team Sync v2"

    # Delete event via confirmation
    del_ev_act = cm.propose_action(
        action_type="delete_event",
        summary="Delete event",
        payload={"event_id": event_id, "title": "Team Sync v2"},
        details={"Event": "Team Sync v2"},
        current_user=user,
    )
    cm.execute_action(
        del_ev_act.action_id,
        user_confirmed=True,
        current_user=user,
        db_path=temp_db,
        calendar_service=fake_cal,
    )
    assert len(fake_cal._events) == 0


def test_task_calendar_reference_and_ai_tools(temp_db: Path):
    """Verify tasks store calendar_event_id references and AI LangChain tools retrieve live data."""
    user = auth.register_user("linkuser", "LinkPass123", "Link User", db_path=temp_db)
    task = task_manager.create_task("Demo prep", deadline="2026-12-20 15:00", user_id=user["id"], db_path=temp_db)
    fake_cal = FakeCalendarService()
    cm = ConfirmationManager(db_path=temp_db)

    link_act = cm.propose_action(
        action_type="create_event",
        summary="Schedule Demo prep",
        payload={
            "title": "Demo prep",
            "event_date": "2026-12-20",
            "start_time": "15:00",
            "duration_minutes": 60,
            "linked_task_id": task["id"],
        },
        details={"Title": "Demo prep"},
        current_user=user,
    )
    res = cm.execute_action(link_act.action_id, user_confirmed=True, current_user=user, calendar_service=fake_cal)
    reloaded = task_manager.get_task(task["id"], user_id=user["id"], db_path=temp_db)
    assert reloaded is not None
    assert reloaded["calendar_event_id"] == res["data"]["id"]

    tools = ai_assistant.build_assistant_tools(user_id=user["id"], db_path=temp_db, calendar_service=fake_cal)
    pending_list = tools[0].invoke({"status": "Pending"})
    assert len(pending_list) == 1
    assert pending_list[0]["title"] == "Demo prep"


def test_pending_persistence_expiration_and_tamper_protection(temp_db: Path):
    """Verify pending actions persist across instances, expire after TTL, and reject payload edits."""
    user = auth.register_user("expuser", "ExpPass1234", "Exp User", db_path=temp_db)
    cm1 = ConfirmationManager(db_path=temp_db)
    act = cm1.propose_action(
        action_type="create_task",
        summary="Persistent task",
        payload={"title": "Survive reload", "priority": "Medium"},
        details={"Title": "Survive reload"},
        current_user=user,
        ttl_minutes=10,
    )

    # New ConfirmationManager instance reloads pending action from SQLite
    cm2 = ConfirmationManager(db_path=temp_db)
    loaded = cm2.get_pending_actions(user_id=user["id"])
    assert len(loaded) == 1
    assert loaded[0].action_id == act.action_id

    # Tampering with payload without re-proposing fails hash verification
    loaded[0].payload["title"] = "Tampered title"
    with pytest.raises(PermissionError, match="fresh confirmation"):
        cm2.execute_action(act.action_id, user_confirmed=True, current_user=user)

    # Expired proposal cannot be executed
    act_exp = cm2.propose_action(
        action_type="create_task",
        summary="Expiring task",
        payload={"title": "Will expire", "priority": "Low"},
        details={"Title": "Will expire"},
        current_user=user,
        ttl_minutes=1,
    )
    future_time = datetime.now(timezone.utc) + timedelta(minutes=5)
    with pytest.raises(PermissionError, match="expired"):
        cm2.execute_action(act_exp.action_id, user_confirmed=True, current_user=user, now=future_time)


def test_ai_assistant_asks_for_missing_information(temp_db: Path):
    """Ensure missing event date/time triggers a follow-up question instead of proposing an action."""
    user = auth.register_user("aiuser", "AiPass12345", "AI User", db_path=temp_db)
    cm = ConfirmationManager(db_path=temp_db)
    incomplete_plan = AssistantPlan(
        intent="create_event",
        needs_clarification=False,
        assistant_message="Sure, I can schedule a meeting.",
        title="Project Sync",
        event_date=None,
        start_time=None,
    )
    fake_llm = FakeStructuredLLM(plan=incomplete_plan)

    response = ai_assistant.process_user_message(
        user_message="Schedule a Project Sync",
        confirmation_manager=cm,
        current_user=user,
        db_path=temp_db,
        structured_llm=fake_llm,
    )
    assert response["proposed_action"] is None
    assert "date" in response["reply"].lower()
    assert len(cm.get_pending_actions(user_id=user["id"])) == 0


def test_detects_scheduling_conflicts(temp_db: Path):
    """Detect overlapping events and attach a conflict warning on ProposedAction."""
    user = auth.register_user("confuser", "ConfPass123", "Conflict User", db_path=temp_db)
    cm = ConfirmationManager(db_path=temp_db)
    existing = [
        {
            "id": "evt_1",
            "summary": "Existing Standup",
            "start": {"dateTime": "2026-12-20T10:00:00+00:00"},
            "end": {"dateTime": "2026-12-20T11:00:00+00:00"},
        }
    ]
    fake_cal = FakeCalendarService(initial_events=existing)
    plan = AssistantPlan(
        intent="create_event",
        assistant_message="Prepared event proposal.",
        title="Design Review",
        event_date="2026-12-20",
        start_time="10:30",
        duration_minutes=60,
    )
    fake_llm = FakeStructuredLLM(plan=plan)

    response = ai_assistant.process_user_message(
        user_message="Schedule Design Review on 2026-12-20 at 10:30",
        confirmation_manager=cm,
        current_user=user,
        db_path=temp_db,
        calendar_service=fake_cal,
        structured_llm=fake_llm,
    )
    proposed = response["proposed_action"]
    assert proposed is not None
    assert any("Existing Standup" in w for w in proposed.warnings)


def test_prevents_unauthorized_and_duplicate_execution(temp_db: Path):
    """Block unconfirmed execution, direct dispatch without token, replay, and duplicate tasks."""
    user = auth.register_user("secuser", "SecPass1234", "Security User", db_path=temp_db)
    cm = ConfirmationManager(db_path=temp_db)
    action = cm.propose_action(
        action_type="create_task",
        summary="Sensitive task",
        payload={"title": "Pay rent", "priority": "High"},
        details={"Title": "Pay rent"},
        current_user=user,
    )

    with pytest.raises(PermissionError):
        cm.execute_action(action.action_id, user_confirmed=False, current_user=user, db_path=temp_db)
    assert task_manager.list_tasks(user_id=user["id"], db_path=temp_db) == []

    rogue_action = ProposedAction(
        user_id=user["id"],
        action_type="create_task",
        summary="Rogue",
        payload={"title": "Rogue"},
        details={"Title": "Rogue"},
    )
    with pytest.raises(PermissionError):
        _dispatch_confirmed_action(rogue_action, db_path=temp_db)

    cm.execute_action(action.action_id, user_confirmed=True, current_user=user, db_path=temp_db)

    with pytest.raises(PermissionError):
        cm.execute_action(action.action_id, user_confirmed=True, current_user=user, db_path=temp_db)

    dup_action = cm.propose_action(
        action_type="create_task",
        summary="Duplicate task",
        payload={"title": "Pay rent", "priority": "High"},
        details={"Title": "Pay rent"},
        current_user=user,
    )
    with pytest.raises(ValueError, match="Duplicate"):
        cm.execute_action(dup_action.action_id, user_confirmed=True, current_user=user, db_path=temp_db)


def test_api_error_handling(temp_db: Path):
    """Wrap Gemini and Google Calendar failures in clean application exceptions."""
    user = auth.register_user("erruser", "ErrPass1234", "Err User", db_path=temp_db)
    cm = ConfirmationManager(db_path=temp_db)
    failing_llm = FakeStructuredLLM(error=RuntimeError("Quota exceeded"))
    with pytest.raises(AIAssistantError, match="Quota exceeded"):
        ai_assistant.process_user_message(
            user_message="Add a task",
            confirmation_manager=cm,
            current_user=user,
            db_path=temp_db,
            structured_llm=failing_llm,
        )

    failing_cal = FakeCalendarService(fail_with=RuntimeError("Network timeout"))
    with pytest.raises(CalendarError, match="Network timeout"):
        calendar_manager.list_events(service=failing_cal)


def test_task_reminders_overdue_and_upcoming(temp_db: Path):
    """Verify overdue and next-24h reminders classify tasks accurately."""
    user = auth.register_user("remuser", "RemPass1234", "Rem User", db_path=temp_db)
    task_manager.create_task("Overdue task", deadline="2026-12-10 09:00", user_id=user["id"], db_path=temp_db)
    task_manager.create_task("Due soon task", deadline="2026-12-15 10:00", user_id=user["id"], db_path=temp_db)
    task_manager.create_task("Later task", deadline="2026-12-25 10:00", user_id=user["id"], db_path=temp_db)

    now = datetime(2026, 12, 14, 18, 0)
    reminders = task_manager.get_task_reminders(within_hours=24, now=now, user_id=user["id"], db_path=temp_db)
    assert [t["title"] for t in reminders["overdue"]] == ["Overdue task"]
    assert [t["title"] for t in reminders["upcoming"]] == ["Due soon task"]


# ---------------------------------------------------------------------------
# 4. Full 7-Page Authenticated Streamlit UI Test
# ---------------------------------------------------------------------------


def test_streamlit_auth_and_all_seven_pages(monkeypatch, temp_db: Path):
    """Verify Auth Gate + authenticated navigation across all 7 pages and Dark Mode toggle."""
    import config

    monkeypatch.setattr(config, "DATABASE_PATH", temp_db)
    user = auth.register_user("uiuser", "UiPass12345", "UI Tester", db_path=temp_db)
    token, _ = auth.login_user("uiuser", "UiPass12345", db_path=temp_db)

    app_file = Path(__file__).resolve().parent.parent / "app.py"
    at = AppTest.from_file(str(app_file), default_timeout=25)

    # First verify unauthenticated gate renders cleanly
    at.run()
    assert not at.exception
    assert len(at.tabs) == 2  # Sign In / Create Account

    # Inject valid session token and navigate all 7 pages
    at.session_state["session_token"] = token
    at.run()
    assert not at.exception

    for page_name in [
        "Dashboard",
        "My Tasks",
        "Calendar",
        "AI Assistant",
        "Notifications",
        "User Profile",
        "Settings",
        "Security",
    ]:
        at.sidebar.radio[0].set_value(page_name).run()
        assert not at.exception

    # Verify preferences update works
    prefs = database.update_user_preferences(user["id"], theme="dark", db_path=temp_db)
    assert prefs["theme"] == "dark"
