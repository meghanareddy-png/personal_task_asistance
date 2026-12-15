"""
app.py
Main Streamlit frontend for Personal Task Assistance.
Features Argon2 authentication, RBAC, Light/Dark themes, interactive calendar,
AI Assistant, Notifications, Settings, Security dashboard, and mandatory Confirmation Gate.
"""

import calendar as py_calendar
from datetime import date, datetime, time, timedelta
import streamlit as st

import ai_assistant
import auth
import calendar_manager
import config
from confirmation import ConfirmationManager, ProposedAction
import database
import task_manager
import ui_theme

NAV_PAGES = [
    "Dashboard",
    "My Tasks",
    "Calendar",
    "AI Assistant",
    "Notifications",
    "User Profile",
    "Settings",
    "Security",
]


def configure_page() -> None:
    """Configure Streamlit page metadata and wide layout."""
    st.set_page_config(
        page_title=config.APP_NAME,
        page_icon="🗓️",
        layout="wide",
        initial_sidebar_state="expanded",
    )


def init_app_state() -> None:
    """Initialize SQLite schema and Streamlit session state safely."""
    database.init_db()

    defaults = {
        "session_token": None,
        "theme_preview": "dark",
        "confirmation_manager": ConfirmationManager(),
        "chat_history": [
            {
                "role": "assistant",
                "content": (
                    "Hello! I am your **Personal Task Assistant**. Ask me to add, update, "
                    "complete, or schedule anything—nothing runs until you click **Confirm**."
                ),
            }
        ],
        "editing_task_id": None,
        "editing_event": None,
        "selected_cal_date": date.today(),
        "feedback_banner": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def set_feedback(kind: str, message: str) -> None:
    """Queue a feedback banner across a Streamlit rerun."""
    st.session_state.feedback_banner = (kind, message)


def show_feedback_banner() -> None:
    """Render and clear any queued feedback message."""
    banner = st.session_state.get("feedback_banner")
    if not banner:
        return
    kind, message = banner
    if kind == "success":
        st.success(message)
    elif kind == "warning":
        st.warning(message)
    elif kind == "error":
        st.error(message)
    else:
        st.info(message)
    st.session_state.feedback_banner = None


# ---------------------------------------------------------------------------
# Authentication View
# ---------------------------------------------------------------------------


def render_auth_gate() -> None:
    """Render secure Sign In / Create Account interface for unauthenticated visitors."""
    ui_theme.apply_theme("dark")
    _, center_col, _ = st.columns([1, 2, 1])

    with center_col:
        st.title(f"🗓️ {config.APP_NAME}")
        st.markdown(
            '<div class="pta-auth-banner">'
            "<strong>Protected Workspace:</strong> Sign in with your account to access "
            "tasks, calendar events, and AI planning. Passwords are protected with Argon2."
            "</div>",
            unsafe_allow_html=True,
        )
        show_feedback_banner()

        has_users = database.count_users() > 0
        tab_login, tab_register = st.tabs(["🔐 Sign In", "🆕 Create Account"])

        with tab_login:
            with st.form("login_form"):
                username = st.text_input("Username", placeholder="Enter your username")
                password = st.text_input("Password", type="password", placeholder="Enter password")
                login_submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)

            if login_submitted:
                try:
                    token, user = auth.login_user(username, password)
                    st.session_state.session_token = token
                    st.session_state.editing_task_id = None
                    st.session_state.editing_event = None
                    set_feedback("success", f"Welcome back, {user['display_name']} ({user['role']})!")
                    st.rerun()
                except auth.AuthError as exc:
                    st.error(str(exc))

        with tab_register:
            if not has_users:
                st.info("No accounts exist yet. The first account created becomes the workspace **admin**.")
            with st.form("register_form"):
                new_username = st.text_input("Username", placeholder="3–32 chars (letters, numbers, ., _, -)")
                display_name = st.text_input("Display Name", placeholder="Your full name")
                new_password = st.text_input("Password", type="password", placeholder="Min 8 chars, letters + numbers")
                confirm_pw = st.text_input("Confirm Password", type="password", placeholder="Re-enter password")
                reg_submitted = st.form_submit_button("Create Account", type="primary", use_container_width=True)

            if reg_submitted:
                if new_password != confirm_pw:
                    st.error("Passwords do not match.")
                else:
                    try:
                        created = auth.register_user(new_username, new_password, display_name)
                        token, _ = auth.login_user(new_username, new_password)
                        st.session_state.session_token = token
                        set_feedback(
                            "success",
                            f"Account '{created['username']}' created with role '{created['role']}'.",
                        )
                        st.rerun()
                    except auth.AuthError as exc:
                        st.error(str(exc))


# ---------------------------------------------------------------------------
# Notifications & Confirmation Shared Components
# ---------------------------------------------------------------------------


def collect_notifications(user_id: int, within_hours: int) -> dict[str, list]:
    """Gather overdue tasks, tasks due within `within_hours`, and upcoming events."""
    task_alerts = task_manager.get_task_reminders(within_hours=within_hours, user_id=user_id)
    upcoming_events: list[dict] = []
    if calendar_manager.is_authenticated():
        try:
            upcoming_events = calendar_manager.get_upcoming_event_reminders(within_hours=within_hours)
        except calendar_manager.CalendarError:
            upcoming_events = []

    return {
        "overdue_tasks": task_alerts["overdue"],
        "upcoming_tasks": task_alerts["upcoming"],
        "upcoming_events": upcoming_events,
    }


def render_confirmation_card(
    action: ProposedAction,
    cm: ConfirmationManager,
    current_user: dict,
    key_prefix: str,
) -> None:
    """Render a pending action preview with explicit Confirm and Cancel buttons."""
    with st.container(border=True):
        st.markdown(f"#### ⚠️ Confirm Action: {action.summary}")
        st.caption(f"Approval ID: `{action.action_id}` • Expires (UTC): `{action.expires_at}`")
        for label, value in action.details.items():
            st.write(f"- **{label}:** {value}")

        for warning in action.warnings:
            st.warning(warning)

        col_confirm, col_cancel = st.columns(2)
        with col_confirm:
            if st.button(
                "✅ Confirm",
                key=f"{key_prefix}_confirm_{action.action_id}",
                type="primary",
                use_container_width=True,
            ):
                try:
                    with st.spinner("Executing confirmed action..."):
                        result = cm.execute_action(
                            action.action_id,
                            user_confirmed=True,
                            current_user=current_user,
                        )
                    set_feedback("success", result["message"])
                except (PermissionError, ValueError, calendar_manager.CalendarError, RuntimeError) as exc:
                    set_feedback("error", f"Blocked / Failed: {exc}")
                st.rerun()

        with col_cancel:
            if st.button(
                "❌ Cancel",
                key=f"{key_prefix}_cancel_{action.action_id}",
                use_container_width=True,
            ):
                try:
                    cm.cancel_action(action.action_id, current_user=current_user)
                    set_feedback("info", f"Cancelled: {action.summary}. No changes were made.")
                except (PermissionError, ValueError) as exc:
                    set_feedback("error", str(exc))
                st.rerun()


def render_confirmation_queue(current_user: dict, key_prefix: str) -> None:
    """Render all pending confirmations belonging to `current_user`."""
    cm: ConfirmationManager = st.session_state.confirmation_manager
    pending_actions = cm.get_pending_actions(user_id=current_user["id"])
    if not pending_actions:
        return

    st.subheader(f"🛡️ Pending Confirmations ({len(pending_actions)})")
    st.caption("Nothing is saved or changed until you click Confirm.")
    for action in pending_actions:
        render_confirmation_card(action, cm, current_user=current_user, key_prefix=key_prefix)
    st.divider()


def render_sidebar(current_user: dict, prefs: dict, notifications: dict[str, list]) -> str:
    """Render sidebar navigation, theme toggle, alert counts, and Sign Out."""
    cm: ConfirmationManager = st.session_state.confirmation_manager
    pending_confirms = len(cm.get_pending_actions(user_id=current_user["id"]))
    alert_count = (
        len(notifications["overdue_tasks"])
        + len(notifications["upcoming_tasks"])
        + len(notifications["upcoming_events"])
    )

    with st.sidebar:
        st.title(f"🗓️ {config.APP_NAME}")
        st.caption(f"Signed in as **{current_user['display_name']}** (`{current_user['role']}`)")
        st.caption("🌙 Theme: Dark Green Mode")

        st.divider()
        page = st.radio("Navigation", options=NAV_PAGES, index=0)

        st.divider()
        st.write(f"🛡️ Pending Approvals: **{pending_confirms}**")
        st.write(f"🔔 Alerts ({prefs['reminder_hours']}h): **{alert_count}**")

        st.divider()
        if st.button("🚪 Sign Out", use_container_width=True):
            auth.logout_session(st.session_state.session_token)
            st.session_state.session_token = None
            set_feedback("info", "You have been signed out safely.")
            st.rerun()

    return page


# ---------------------------------------------------------------------------
# 1. Dashboard Page
# ---------------------------------------------------------------------------


def render_dashboard(current_user: dict, notifications: dict[str, list]) -> None:
    """Render Dashboard with totals, upcoming events, today's schedule, and priority tasks."""
    st.header("📊 Dashboard")
    st.caption(f"Welcome, {current_user['display_name']}. Here is your daily productivity overview.")

    render_confirmation_queue(current_user, key_prefix="dash")

    summary = task_manager.get_task_summary(user_id=current_user["id"])
    upcoming_events = notifications["upcoming_events"]

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Tasks", summary["total"])
    c2.metric("Pending Tasks", summary["pending"])
    c3.metric("Completed Tasks", summary["completed"])
    c4.metric("High Priority", summary["high_priority"])
    c5.metric("Upcoming Events", len(upcoming_events))

    st.divider()
    col_today, col_priority = st.columns(2)

    with col_today:
        st.subheader("📅 Today's Schedule")
        today_tasks = task_manager.get_today_tasks(user_id=current_user["id"])
        today_str = date.today().strftime("%Y-%m-%d")
        today_events = [e for e in upcoming_events if str(e.get("start", "")).startswith(today_str)]

        if not today_tasks and not today_events:
            st.info("No tasks or events scheduled for today.")
        for task in today_tasks:
            st.markdown(ui_theme.render_task_card_html(task), unsafe_allow_html=True)
        for event in today_events:
            with st.container(border=True):
                st.markdown(f"**📆 {event['title']}**")
                st.caption(f"{event['start']} → {event['end']}")

    with col_priority:
        st.subheader("🔥 Priority Tasks")
        priority_tasks = task_manager.get_priority_tasks(user_id=current_user["id"])
        if not priority_tasks:
            st.info("No pending tasks. Add one in **My Tasks** or **AI Assistant**.")
        for task in priority_tasks[:5]:
            st.markdown(ui_theme.render_task_card_html(task), unsafe_allow_html=True)

    st.divider()
    st.subheader("🗓️ Upcoming Events")
    if not calendar_manager.is_authenticated():
        st.info("Connect Google Calendar on the **Calendar** page to display live events here.")
    elif not upcoming_events:
        st.info("No upcoming events in your reminder window.")
    else:
        for ev in upcoming_events[:5]:
            with st.container(border=True):
                st.markdown(f"**{ev['title']}**")
                st.caption(f"{ev['start']} → {ev['end']}")


# ---------------------------------------------------------------------------
# 2. My Tasks Page
# ---------------------------------------------------------------------------


def _render_task_card_with_actions(
    task: dict,
    cm: ConfirmationManager,
    current_user: dict,
    can_write: bool,
    is_pending: bool,
) -> None:
    """Render an attractive task card with accessible Confirm-gated action buttons."""
    col_card, col_btns = st.columns([5, 2])
    with col_card:
        st.markdown(ui_theme.render_task_card_html(task), unsafe_allow_html=True)

    with col_btns:
        if not can_write:
            st.caption("Read-only role")
        else:
            b1, b2, b3, b4 = st.columns(4)
            with b1:
                if is_pending:
                    if st.button("✅", help="Complete task", key=f"comp_{task['id']}", use_container_width=True):
                        cm.propose_action(
                            action_type="complete_task",
                            summary=f"Complete task #{task['id']} ('{task['title']}')",
                            payload={"task_id": task["id"]},
                            details={"Action": "Mark Completed", "Task": f"#{task['id']} — {task['title']}"},
                            current_user=current_user,
                        )
                        st.rerun()
                else:
                    if st.button("↩️", help="Reopen task", key=f"reopen_{task['id']}", use_container_width=True):
                        cm.propose_action(
                            action_type="update_task",
                            summary=f"Reopen task #{task['id']} ('{task['title']}')",
                            payload={"task_id": task["id"], "status": "Pending"},
                            details={"Action": "Reopen Task", "Task": f"#{task['id']} — {task['title']}"},
                            current_user=current_user,
                        )
                        st.rerun()
            with b2:
                if st.button("✏️", help="Edit task", key=f"edit_{task['id']}", use_container_width=True):
                    st.session_state.editing_task_id = task["id"]
                    st.rerun()
            with b3:
                if is_pending and auth.has_permission(current_user, "calendar:write"):
                    if st.button("📅", help="Schedule on Google Calendar", key=f"cal_link_{task['id']}", use_container_width=True):
                        dl = task.get("deadline") or ""
                        ev_date = dl[:10] if len(dl) >= 10 else date.today().strftime("%Y-%m-%d")
                        ev_time = dl[11:16] if len(dl) >= 16 else "10:00"
                        warnings: list[str] = []
                        if not calendar_manager.is_authenticated():
                            warnings.append("Google Calendar is not connected yet; connect before confirming.")
                        cm.propose_action(
                            action_type="create_event",
                            summary=f"Schedule task #{task['id']} ('{task['title']}') on Calendar",
                            payload={
                                "title": task["title"],
                                "event_date": ev_date,
                                "start_time": ev_time,
                                "duration_minutes": 60,
                                "description": task.get("description") or "",
                                "linked_task_id": task["id"],
                                "timezone_name": config.DEFAULT_TIMEZONE,
                            },
                            details={
                                "Action": "Link Task to Google Calendar",
                                "Task": f"#{task['id']} — {task['title']}",
                                "Date": ev_date,
                                "Start Time": ev_time,
                                "Duration": "60 minutes",
                            },
                            warnings=warnings,
                            current_user=current_user,
                        )
                        st.rerun()
            with b4:
                if st.button("🗑️", help="Delete task", key=f"del_{task['id']}", use_container_width=True):
                    cm.propose_action(
                        action_type="delete_task",
                        summary=f"Delete task #{task['id']} ('{task['title']}')",
                        payload={"task_id": task["id"]},
                        details={"Action": "Delete Task", "Task": f"#{task['id']} — {task['title']}"},
                        warnings=["Deleting permanently removes this task."],
                        current_user=current_user,
                    )
                    st.rerun()

    if can_write and st.session_state.editing_task_id == task["id"]:
        _render_inline_task_editor(task, cm, current_user)


def _render_inline_task_editor(task: dict, cm: ConfirmationManager, current_user: dict) -> None:
    """Render an inline editor proposing a task update."""
    default_dt = datetime.now()
    has_deadline = bool(task.get("deadline"))
    if has_deadline:
        try:
            default_dt = datetime.strptime(task["deadline"], "%Y-%m-%d %H:%M")
        except ValueError:
            has_deadline = False

    with st.form(f"edit_task_form_{task['id']}"):
        new_title = st.text_input("Task Title", value=task["title"])
        new_desc = st.text_area("Description", value=task["description"])
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            prio_idx = task_manager.VALID_PRIORITIES.index(task["priority"])
            new_prio = st.selectbox("Priority", options=list(task_manager.VALID_PRIORITIES), index=prio_idx)
        with c2:
            include_dl = st.checkbox("Has Deadline", value=has_deadline)
        with c3:
            new_date = st.date_input("Deadline Date", value=default_dt.date())
        with c4:
            new_time = st.time_input("Deadline Time", value=default_dt.time())

        b_save, b_close = st.columns(2)
        with b_save:
            save_clicked = st.form_submit_button("Preview Update", type="primary")
        with b_close:
            close_clicked = st.form_submit_button("Cancel Edit")

    if close_clicked:
        st.session_state.editing_task_id = None
        st.rerun()

    if save_clicked:
        if not new_title.strip():
            st.warning("Task title cannot be empty.")
            return
        deadline_val = f"{new_date} {new_time.strftime('%H:%M')}" if include_dl else None
        cm.propose_action(
            action_type="update_task",
            summary=f"Update task #{task['id']} ('{new_title.strip()}')",
            payload={
                "task_id": task["id"],
                "title": new_title.strip(),
                "description": new_desc.strip(),
                "priority": new_prio,
                "deadline": deadline_val,
                "clear_deadline": not include_dl,
            },
            details={
                "Action": "Update Task",
                "Task ID": f"#{task['id']}",
                "New Title": new_title.strip(),
                "New Priority": new_prio,
                "New Deadline": deadline_val or "None",
            },
            current_user=current_user,
        )
        st.session_state.editing_task_id = None
        set_feedback("info", "Update preview ready. Click Confirm above to apply.")
        st.rerun()


def render_tasks_page(current_user: dict) -> None:
    """Render My Tasks page with creation form, search/priority filters, and task cards."""
    st.header("✅ My Tasks")
    cm: ConfirmationManager = st.session_state.confirmation_manager
    can_write = auth.has_permission(current_user, "tasks:write")

    render_confirmation_queue(current_user, key_prefix="tasks")

    if not can_write:
        st.info("Your role (`viewer`) has read-only access. Contact an administrator to request write access.")
    else:
        with st.expander("➕ Create New Task (Requires Confirmation)", expanded=True):
            with st.form("new_task_form"):
                title = st.text_input("Task Title", placeholder="e.g., Prepare sprint demo")
                description = st.text_area("Description", placeholder="Optional notes...")
                c1, c2, c3, c4 = st.columns(4)
                with c1:
                    priority = st.selectbox("Priority", options=["High", "Medium", "Low"], index=1)
                with c2:
                    set_deadline = st.checkbox("Set Deadline", value=True)
                with c3:
                    due_date = st.date_input("Deadline Date", value=date.today())
                with c4:
                    due_time = st.time_input("Deadline Time", value=time(17, 0))
                submitted = st.form_submit_button("Preview Task Creation", type="primary")

            if submitted:
                clean_title = title.strip()
                if not clean_title:
                    st.warning("Please enter a task title.")
                else:
                    deadline_str = f"{due_date} {due_time.strftime('%H:%M')}" if set_deadline else None
                    warnings: list[str] = []
                    dup = database.find_duplicate_task(clean_title, deadline_str, user_id=current_user["id"])
                    if dup is not None:
                        warnings.append(
                            f"A pending task titled '{dup['title']}' with this deadline already exists (ID #{dup['id']})."
                        )
                    cm.propose_action(
                        action_type="create_task",
                        summary=f"Create task '{clean_title}'",
                        payload={
                            "title": clean_title,
                            "description": description.strip(),
                            "priority": priority,
                            "deadline": deadline_str,
                        },
                        details={
                            "Action": "Create Task",
                            "Title": clean_title,
                            "Priority": priority,
                            "Deadline": deadline_str or "None",
                            "Description": description.strip() or "—",
                        },
                        warnings=warnings,
                        current_user=current_user,
                    )
                    set_feedback("info", f"Confirmation card prepared for '{clean_title}'.")
                    st.rerun()

    st.divider()
    f1, f2 = st.columns([2, 1])
    with f1:
        search_query = st.text_input("Search Tasks", placeholder="Filter by title or description...")
    with f2:
        prio_filter = st.selectbox("Filter by Priority", options=["All", "High", "Medium", "Low"])

    chosen_prio = None if prio_filter == "All" else prio_filter

    def filter_list(items: list[dict]) -> list[dict]:
        q = search_query.strip().lower()
        if not q:
            return items
        return [t for t in items if q in t["title"].lower() or q in (t.get("description") or "").lower()]

    tab_pending, tab_completed = st.tabs(["⏳ Pending Tasks", "✅ Completed Tasks"])
    with tab_pending:
        pending = filter_list(task_manager.list_tasks(status="Pending", priority=chosen_prio, user_id=current_user["id"]))
        if not pending:
            st.info("No pending tasks match your filters.")
        for task in pending:
            _render_task_card_with_actions(task, cm, current_user, can_write, is_pending=True)

    with tab_completed:
        completed = filter_list(task_manager.list_tasks(status="Completed", priority=chosen_prio, user_id=current_user["id"]))
        if not completed:
            st.info("No completed tasks match your filters.")
        for task in completed:
            _render_task_card_with_actions(task, cm, current_user, can_write, is_pending=False)


# ---------------------------------------------------------------------------
# 3. Interactive Calendar Page
# ---------------------------------------------------------------------------


def _render_interactive_month_grid(selected_day: date, tasks: list[dict], events: list[dict]) -> None:
    """Render an interactive monthly calendar grid where clicking any day selects it."""
    st.subheader(f"🗓️ {selected_day.strftime('%B %Y')}")
    nav1, nav2, nav3 = st.columns([1, 1, 4])
    with nav1:
        if st.button("◀ Prev Month", use_container_width=True):
            first = selected_day.replace(day=1)
            prev_last = first - timedelta(days=1)
            st.session_state.selected_cal_date = prev_last.replace(day=min(selected_day.day, prev_last.day))
            st.rerun()
    with nav2:
        if st.button("Next Month ▶", use_container_width=True):
            days_in_m = py_calendar.monthrange(selected_day.year, selected_day.month)[1]
            next_first = selected_day.replace(day=days_in_m) + timedelta(days=1)
            next_days = py_calendar.monthrange(next_first.year, next_first.month)[1]
            st.session_state.selected_cal_date = next_first.replace(day=min(selected_day.day, next_days))
            st.rerun()
    with nav3:
        if st.button("Jump to Today"):
            st.session_state.selected_cal_date = date.today()
            st.rerun()

    task_days = {
        t["deadline"][:10]
        for t in tasks
        if t.get("deadline") and len(t["deadline"]) >= 10
    }
    event_days = {
        str(e.get("start", ""))[:10]
        for e in events
        if e.get("start")
    }

    headers = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    h_cols = st.columns(7)
    for idx, label in enumerate(headers):
        h_cols[idx].markdown(f"**{label}**")

    month_matrix = py_calendar.monthcalendar(selected_day.year, selected_day.month)
    for week in month_matrix:
        w_cols = st.columns(7)
        for idx, day_num in enumerate(week):
            if day_num == 0:
                w_cols[idx].write("")
                continue
            cell_date = date(selected_day.year, selected_day.month, day_num)
            cell_iso = cell_date.strftime("%Y-%m-%d")
            marker = ""
            if cell_iso in event_days:
                marker += "•"
            if cell_iso in task_days:
                marker += "★"
            label = f"{day_num} {marker}".strip()
            btn_type = "primary" if cell_date == selected_day else "secondary"
            if w_cols[idx].button(label, key=f"cal_day_{cell_iso}", type=btn_type, use_container_width=True):
                st.session_state.selected_cal_date = cell_date
                st.rerun()
    st.caption("Legend: `•` = Calendar Event, `★` = Task Deadline")


def render_calendar_page(current_user: dict, prefs: dict) -> None:
    """Render interactive Calendar, OAuth connect, Daily/Weekly view, and event proposals."""
    st.header("📅 Calendar")
    cm: ConfirmationManager = st.session_state.confirmation_manager
    can_write = auth.has_permission(current_user, "calendar:write")

    render_confirmation_queue(current_user, key_prefix="cal")

    if not calendar_manager.is_authenticated():
        if calendar_manager.is_credentials_configured():
            st.info("`credentials.json` detected. Connect Google Calendar via OAuth 2.0:")
            if st.button("🔐 Connect Google Calendar", type="primary"):
                try:
                    with st.spinner("Opening Google OAuth login..."):
                        calendar_manager.get_calendar_service(interactive_auth=True)
                    set_feedback("success", "Google Calendar connected!")
                    st.rerun()
                except calendar_manager.CalendarError as exc:
                    st.error(str(exc))
        else:
            st.warning(
                f"Add OAuth Desktop credentials at `{config.GOOGLE_CREDENTIALS_FILE}` to sync Google Calendar."
            )

    selected_day: date = st.session_state.selected_cal_date
    user_tasks = task_manager.list_tasks(status="Pending", user_id=current_user["id"])

    month_events: list[dict] = []
    if calendar_manager.is_authenticated():
        tz = calendar_manager.get_timezone(prefs["timezone"])
        m_start = datetime(selected_day.year, selected_day.month, 1, 0, 0, tzinfo=tz)
        days_in_m = py_calendar.monthrange(selected_day.year, selected_day.month)[1]
        m_end = m_start + timedelta(days=days_in_m)
        try:
            with st.spinner("Loading Google Calendar events..."):
                month_events = calendar_manager.list_events(start_dt=m_start, end_dt=m_end, max_results=100)
        except calendar_manager.CalendarError as exc:
            st.error(str(exc))

    _render_interactive_month_grid(selected_day, user_tasks, month_events)
    st.divider()

    c1, c2 = st.columns([2, 1])
    with c1:
        view_mode = st.radio("Schedule View", options=["Daily View", "Weekly View"], horizontal=True)
    with c2:
        picked = st.date_input("Selected Date", value=selected_day)
        if picked != selected_day:
            st.session_state.selected_cal_date = picked
            st.rerun()

    # Show tasks & events for selected date / week
    span = 1 if view_mode == "Daily View" else 7
    date_set = {(selected_day + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(span)}

    day_tasks = [t for t in user_tasks if (t.get("deadline") or "")[:10] in date_set]
    day_events = [e for e in month_events if str(e.get("start", ""))[:10] in date_set]

    st.subheader(f"Schedule ({view_mode} from {selected_day})")
    if not day_tasks and not day_events:
        st.info("No tasks or events scheduled in this window.")

    for t in day_tasks:
        st.markdown(ui_theme.render_task_card_html(t), unsafe_allow_html=True)

    for event in day_events:
        with st.container(border=True):
            ev_info, ev_btns = st.columns([4, 2])
            with ev_info:
                st.markdown(f"**📆 {event['title']}**")
                st.caption(f"{event['start']} → {event['end']}")
                if event["description"]:
                    st.write(event["description"])
            with ev_btns:
                if can_write:
                    b1, b2 = st.columns(2)
                    with b1:
                        if st.button("Edit", key=f"edit_ev_{event['id']}", use_container_width=True):
                            st.session_state.editing_event = event
                            st.rerun()
                    with b2:
                        if st.button("Delete", key=f"del_ev_{event['id']}", use_container_width=True):
                            cm.propose_action(
                                action_type="delete_event",
                                summary=f"Delete calendar event '{event['title']}'",
                                payload={"event_id": event["id"], "title": event["title"]},
                                details={"Action": "Delete Event", "Title": event["title"]},
                                warnings=["This permanently removes the event from Google Calendar."],
                                current_user=current_user,
                            )
                            st.rerun()

    if can_write and st.session_state.editing_event:
        _render_event_editor(st.session_state.editing_event, cm, current_user, prefs)

    if can_write:
        st.divider()
        with st.expander("📆 Propose New Calendar Event (Requires Confirmation)", expanded=False):
            with st.form("new_event_form"):
                ev_title = st.text_input("Event Title", placeholder="e.g., Architecture Review")
                ca, cb = st.columns(2)
                with ca:
                    ev_date = st.date_input("Event Date", value=selected_day, key="new_ev_date")
                    ev_start = st.time_input("Start Time", value=time(10, 0))
                with cb:
                    ev_dur = st.number_input("Duration (minutes)", min_value=15, max_value=480, value=60, step=15)
                    ev_loc = st.text_input("Location (optional)", placeholder="Google Meet / Room B")
                ev_desc = st.text_area("Description (optional)")
                ev_sub = st.form_submit_button("Preview Calendar Event", type="primary")

            if ev_sub:
                if not ev_title.strip():
                    st.warning("Please enter an event title.")
                else:
                    warnings: list[str] = []
                    start_dt, end_dt = calendar_manager.parse_event_datetimes(
                        event_date=str(ev_date),
                        start_time=ev_start.strftime("%H:%M"),
                        duration_minutes=int(ev_dur),
                        timezone_name=prefs["timezone"],
                    )
                    if calendar_manager.is_authenticated():
                        try:
                            for c in calendar_manager.check_conflicts(start_dt, end_dt):
                                warnings.append(f"Scheduling conflict with '{c['title']}' ({c['start']}).")
                        except calendar_manager.CalendarError as exc:
                            warnings.append(f"Could not check conflicts: {exc}")
                    else:
                        warnings.append("Google Calendar is not connected yet.")

                    cm.propose_action(
                        action_type="create_event",
                        summary=f"Schedule event '{ev_title.strip()}' on {ev_date} at {ev_start.strftime('%H:%M')}",
                        payload={
                            "title": ev_title.strip(),
                            "event_date": str(ev_date),
                            "start_time": ev_start.strftime("%H:%M"),
                            "duration_minutes": int(ev_dur),
                            "description": ev_desc.strip(),
                            "location": ev_loc.strip(),
                            "timezone_name": prefs["timezone"],
                        },
                        details={
                            "Action": "Schedule Calendar Event",
                            "Title": ev_title.strip(),
                            "Date": str(ev_date),
                            "Start Time": ev_start.strftime("%H:%M"),
                            "Duration": f"{int(ev_dur)} minutes",
                            "Location": ev_loc.strip() or "—",
                        },
                        warnings=warnings,
                        current_user=current_user,
                    )
                    set_feedback("info", f"Confirmation preview prepared for '{ev_title.strip()}'.")
                    st.rerun()


def _render_event_editor(event: dict, cm: ConfirmationManager, current_user: dict, prefs: dict) -> None:
    """Render inline event edit form."""
    with st.container(border=True):
        st.subheader(f"✏️ Edit Event: {event['title']}")
        with st.form("edit_event_form"):
            new_title = st.text_input("Event Title", value=event["title"])
            c1, c2, c3 = st.columns(3)
            with c1:
                new_date = st.date_input("New Date", value=st.session_state.selected_cal_date)
            with c2:
                new_time = st.time_input("New Start Time", value=time(10, 0))
            with c3:
                new_dur = st.number_input("Duration (minutes)", min_value=15, max_value=480, value=60, step=15)
            new_desc = st.text_area("Description", value=event.get("description", ""))
            bs, bc = st.columns(2)
            with bs:
                save_ok = st.form_submit_button("Preview Update", type="primary")
            with bc:
                close_ok = st.form_submit_button("Close")

        if close_ok:
            st.session_state.editing_event = None
            st.rerun()
        if save_ok and new_title.strip():
            warnings: list[str] = []
            start_dt, end_dt = calendar_manager.parse_event_datetimes(
                event_date=str(new_date),
                start_time=new_time.strftime("%H:%M"),
                duration_minutes=int(new_dur),
                timezone_name=prefs["timezone"],
            )
            if calendar_manager.is_authenticated():
                for c in calendar_manager.check_conflicts(start_dt, end_dt, ignore_event_id=event["id"]):
                    warnings.append(f"Scheduling conflict with '{c['title']}'.")
            cm.propose_action(
                action_type="update_event",
                summary=f"Update event '{new_title.strip()}'",
                payload={
                    "event_id": event["id"],
                    "title": new_title.strip(),
                    "event_date": str(new_date),
                    "start_time": new_time.strftime("%H:%M"),
                    "duration_minutes": int(new_dur),
                    "description": new_desc.strip(),
                    "timezone_name": prefs["timezone"],
                },
                details={
                    "Action": "Update Calendar Event",
                    "New Title": new_title.strip(),
                    "New Time": f"{new_date} {new_time.strftime('%H:%M')} ({int(new_dur)}m)",
                },
                warnings=warnings,
                current_user=current_user,
            )
            st.session_state.editing_event = None
            set_feedback("info", "Event update preview prepared.")
            st.rerun()


# ---------------------------------------------------------------------------
# 4. AI Assistant Page
# ---------------------------------------------------------------------------


def render_ai_assistant_page(current_user: dict, prefs: dict) -> None:
    """Render conversational AI Assistant with structured action previews and status."""
    st.header("🤖 AI Assistant")
    st.caption("AI parses your natural-language requests into structured previews. Only YOU can authorize execution.")

    cm: ConfirmationManager = st.session_state.confirmation_manager
    if not auth.has_permission(current_user, "ai:use"):
        st.warning(f"Your role (`{current_user['role']}`) cannot invoke AI Assistant actions.")
        return

    if not ai_assistant.is_gemini_configured():
        st.warning("Gemini API key is not configured in `.env`. Add `GEMINI_API_KEY` on the server to enable AI chat.")

    for message in st.session_state.chat_history:
        with st.chat_message(message["role"]):
            st.markdown(message["content"])

    render_confirmation_queue(current_user, key_prefix="ai")

    history = cm.get_history(user_id=current_user["id"])
    if history:
        with st.expander("Recent AI / Action Execution Status", expanded=False):
            for item in history[:5]:
                st.write(f"- **{item.status.upper()}**: {item.summary} — {item.result_message or ''}")

    user_prompt = st.chat_input("Example: 'Add a high priority task to review security checklist tomorrow at 4 PM'")
    if user_prompt:
        st.session_state.chat_history.append({"role": "user", "content": user_prompt})
        try:
            with st.spinner("Analyzing request and preparing action preview..."):
                response = ai_assistant.process_user_message(
                    user_message=user_prompt,
                    confirmation_manager=cm,
                    chat_history=st.session_state.chat_history[:-1],
                    current_user=current_user,
                    timezone_name=prefs["timezone"],
                )
            reply = response["reply"]
        except (ai_assistant.AIAssistantError, PermissionError) as exc:
            reply = f"⚠️ {exc}"

        st.session_state.chat_history.append({"role": "assistant", "content": reply})
        st.rerun()


# ---------------------------------------------------------------------------
# 5. Notifications Page
# ---------------------------------------------------------------------------


def render_notifications_page(prefs: dict, notifications: dict[str, list]) -> None:
    """Render dedicated Notifications center for deadlines and upcoming events."""
    st.header("🔔 Notifications")
    st.caption(f"Showing overdue tasks and reminders within the next **{prefs['reminder_hours']} hours**.")

    overdue = notifications["overdue_tasks"]
    upcoming_tasks = notifications["upcoming_tasks"]
    upcoming_events = notifications["upcoming_events"]

    c1, c2, c3 = st.columns(3)
    c1.metric("Overdue Tasks", len(overdue))
    c2.metric("Due Soon", len(upcoming_tasks))
    c3.metric("Upcoming Events", len(upcoming_events))

    st.divider()
    if not overdue and not upcoming_tasks and not upcoming_events:
        st.success("No urgent reminders right now—everything is on track!")
        return

    if overdue:
        st.subheader("🚨 Overdue Tasks")
        for task in overdue:
            st.error(f"**#{task['id']} {task['title']}** ({task['priority']} priority) • Due: `{task['deadline']}`")

    if upcoming_tasks:
        st.subheader("⏰ Upcoming Task Deadlines")
        for task in upcoming_tasks:
            st.warning(f"**#{task['id']} {task['title']}** ({task['priority']} priority) • Due: `{task['deadline']}`")

    if upcoming_events:
        st.subheader("📆 Upcoming Calendar Events")
        for ev in upcoming_events:
            st.info(f"**{ev['title']}** • {ev['start']} → {ev['end']}")


# ---------------------------------------------------------------------------
# 6. Settings Page
# ---------------------------------------------------------------------------


def render_settings_page(current_user: dict, prefs: dict) -> None:
    """Render appearance, reminder, and masked integration settings (never leaks secrets)."""
    st.header("⚙️ Settings")
    st.caption("Customize theme, reminder window, and timezone. API keys and tokens remain hidden on the server.")

    with st.form("settings_form"):
        st.info("🌙 Appearance Theme: **Dark Green Mode** (project-wide)")
        reminder_hours = st.slider(
            "Reminder Window (hours ahead)",
            min_value=1,
            max_value=168,
            value=int(prefs["reminder_hours"]),
        )
        tz_options = ["UTC", "Asia/Kolkata", "America/New_York", "America/Los_Angeles", "Europe/London"]
        current_tz = prefs["timezone"] if prefs["timezone"] in tz_options else "UTC"
        timezone_choice = st.selectbox("Default Timezone", options=tz_options, index=tz_options.index(current_tz))

        saved = st.form_submit_button("Save Settings", type="primary")

    if saved:
        database.update_user_preferences(
            current_user["id"],
            theme="dark",
            reminder_hours=reminder_hours,
            timezone_name=timezone_choice,
        )
        set_feedback("success", "Your settings have been saved.")
        st.rerun()

    st.divider()
    st.subheader("🔌 Integration Status (Masked)")
    st.write(
        "- **Google Gemini API Key:**",
        "Configured (`••••••••••••`)" if ai_assistant.is_gemini_configured() else "Not Configured (set `GEMINI_API_KEY` in `.env`)",
    )
    st.write(f"- **Gemini Model:** `{config.GEMINI_MODEL}`")
    st.write(
        "- **Google Calendar OAuth:**",
        "Connected (Token stored securely on server)"
        if calendar_manager.is_authenticated()
        else "Not Connected",
    )
    if st.button("🧪 Test Gemini Connection"):
        try:
            with st.spinner("Verifying Gemini API connection..."):
                msg = ai_assistant.test_gemini_connection()
            st.success(msg)
        except ai_assistant.AIAssistantError as exc:
            st.error(str(exc))


# ---------------------------------------------------------------------------
# 6b. User Profile Page
# ---------------------------------------------------------------------------


def render_profile_page(current_user: dict, prefs: dict) -> None:
    """Render User Profile management and account summary."""
    st.header("👤 User Profile")
    st.caption("View your account details, activity metrics, and manage active sessions.")

    profile = database.fetch_user_by_id(current_user["id"]) or current_user
    summary = task_manager.get_task_summary(user_id=current_user["id"])

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Username", f"@{profile['username']}")
    c2.metric("Role", profile["role"].upper())
    c3.metric("Total Tasks", summary["total"])
    c4.metric("Completed Tasks", summary["completed"])

    st.write(f"**Member Since (UTC):** `{profile.get('created_at', 'N/A')}`")
    st.write(f"**Preferred Theme:** `{prefs['theme']}` • **Timezone:** `{prefs['timezone']}`")
    st.divider()

    col_edit, col_sess = st.columns(2)
    with col_edit:
        st.subheader("✏️ Update Profile")
        with st.form("profile_form"):
            new_display = st.text_input("Display Name", value=profile["display_name"])
            prof_sub = st.form_submit_button("Save Profile", type="primary")

        if prof_sub:
            try:
                updated = auth.update_profile(current_user["id"], new_display)
                set_feedback("success", f"Display name updated to '{updated['display_name']}'.")
                st.rerun()
            except auth.AuthError as exc:
                st.error(str(exc))

    with col_sess:
        st.subheader("🖥️ Session Management")
        st.write(f"Current session expires (UTC): `{current_user['expires_at']}`")
        if st.button("🔒 Sign Out From All Devices", use_container_width=True):
            database.revoke_all_user_sessions(current_user["id"])
            st.session_state.session_token = None
            set_feedback("info", "All active sessions have been revoked. Please sign in again.")
            st.rerun()


# ---------------------------------------------------------------------------
# 7. Security Page
# ---------------------------------------------------------------------------


def render_security_page(current_user: dict) -> None:
    """Render Security controls: session info, RBAC permissions, password change, role admin, audit log."""
    st.header("🛡️ Security")
    st.caption("Authentication, Argon2 password protection, RBAC permissions, and action audit log.")

    c1, c2, c3 = st.columns(3)
    c1.metric("Signed-In User", current_user["username"])
    c2.metric("Assigned Role", current_user["role"].upper())
    c3.metric("Session Expires (UTC)", current_user["expires_at"])

    st.divider()
    col_perms, col_pw = st.columns(2)

    with col_perms:
        st.subheader("🔑 Active Role Permissions (RBAC)")
        perms = sorted(auth.ROLE_PERMISSIONS.get(current_user["role"], set()))
        for perm in perms:
            st.write(f"- ✅ `{perm}`")
        st.info(
            "Backend Protection Active: Every database mutation requires an authenticated session, "
            "role authorization, ownership verification, and explicit Confirm button approval."
        )

    with col_pw:
        st.subheader("🔒 Change Password (Argon2)")
        with st.form("change_password_form"):
            cur_pw = st.text_input("Current Password", type="password")
            new_pw = st.text_input("New Password", type="password", placeholder="Min 8 chars, letters + numbers")
            conf_pw = st.text_input("Confirm New Password", type="password")
            pw_sub = st.form_submit_button("Update Password", type="primary")

        if pw_sub:
            if new_pw != conf_pw:
                st.error("New passwords do not match.")
            else:
                try:
                    auth.change_user_password(current_user["id"], cur_pw, new_pw)
                    st.session_state.session_token = None
                    set_feedback("success", "Password updated and old sessions revoked. Please sign in again.")
                    st.rerun()
                except auth.AuthError as exc:
                    st.error(str(exc))

    if auth.has_permission(current_user, "users:manage"):
        st.divider()
        st.subheader("👥 User Role Management (Admin)")
        users = database.fetch_all_users()
        for member in users:
            u_col1, u_col2, u_col3 = st.columns([3, 2, 2])
            with u_col1:
                st.write(f"**#{member['id']} {member['display_name']}** (`@{member['username']}`)")
            with u_col2:
                new_role = st.selectbox(
                    "Role",
                    options=list(auth.ROLE_PERMISSIONS.keys()),
                    index=list(auth.ROLE_PERMISSIONS.keys()).index(member["role"]),
                    key=f"role_sel_{member['id']}",
                    label_visibility="collapsed",
                )
            with u_col3:
                if st.button("Apply Role", key=f"role_btn_{member['id']}", use_container_width=True):
                    try:
                        auth.update_member_role(current_user, member["id"], new_role)
                        set_feedback("success", f"Updated '{member['username']}' to role '{new_role}'.")
                        st.rerun()
                    except (auth.AuthError, PermissionError) as exc:
                        st.error(str(exc))

    st.divider()
    st.subheader("📜 Security & Confirmation Audit Log")
    view_all = auth.has_permission(current_user, "security:audit_all")
    logs = database.fetch_action_logs(
        limit=25,
        user_id=None if view_all else current_user["id"],
    )
    if not logs:
        st.info("No confirmed, cancelled, failed, or blocked actions logged yet.")
    else:
        for log in logs:
            st.write(
                f"- `{log['created_at']}` | User #{log['user_id']} | **{log['status']}** | "
                f"`{log['action_type']}` — {log['summary']}"
            )


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------


def main() -> None:
    """Application entry point enforcing authentication before rendering workspace pages."""
    configure_page()
    init_app_state()

    current_user = auth.validate_session(st.session_state.get("session_token"))
    if current_user is None:
        st.session_state.session_token = None
        render_auth_gate()
        return

    prefs = database.fetch_user_preferences(current_user["id"])
    ui_theme.apply_theme("dark")

    notifications = collect_notifications(
        user_id=current_user["id"],
        within_hours=int(prefs["reminder_hours"]),
    )
    selected_page = render_sidebar(current_user, prefs, notifications)
    show_feedback_banner()

    if selected_page == "Dashboard":
        render_dashboard(current_user, notifications)
    elif selected_page == "My Tasks":
        render_tasks_page(current_user)
    elif selected_page == "Calendar":
        render_calendar_page(current_user, prefs)
    elif selected_page == "AI Assistant":
        render_ai_assistant_page(current_user, prefs)
    elif selected_page == "Notifications":
        render_notifications_page(prefs, notifications)
    elif selected_page == "User Profile":
        render_profile_page(current_user, prefs)
    elif selected_page == "Settings":
        render_settings_page(current_user, prefs)
    elif selected_page == "Security":
        render_security_page(current_user)


if __name__ == "__main__":
    main()
