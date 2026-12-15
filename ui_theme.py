"""
ui_theme.py
Responsive Light/Dark theme CSS and XSS-safe card renderers for Personal Task Assistance.
"""

import html
import streamlit as st


def apply_theme(theme: str = "dark") -> None:
    """Inject consistent typography, responsive layout, and dark-green Dark Mode CSS variables."""
    bg_main = "#061a14"
    bg_sidebar = "#09241b"
    bg_card = "#0d3024"
    text_primary = "#ecfdf5"
    text_muted = "#a7f3d0"
    border_color = "#1b4d3e"
    accent = "#15803d"
    accent_hover = "#16a34a"

    st.markdown(
        f"""
        <style>
        .stApp {{
            background-color: {bg_main};
            color: {text_primary};
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        }}
        [data-testid="stHeader"] {{
            background-color: {bg_main};
        }}
        [data-testid="stSidebar"] {{
            background-color: {bg_sidebar};
            border-right: 1px solid {border_color};
        }}
        .stButton > button[kind="primary"] {{
            background-color: {accent};
            border-color: {accent};
            color: #ffffff;
        }}
        .stButton > button[kind="primary"]:hover {{
            background-color: {accent_hover};
            border-color: {accent_hover};
            color: #ffffff;
        }}
        .pta-card {{
            background-color: {bg_card};
            border: 1px solid {border_color};
            border-radius: 12px;
            padding: 14px 16px;
            margin-bottom: 10px;
            box-shadow: 0 1px 3px rgba(6, 26, 20, 0.08);
        }}
        .pta-card-title {{
            font-size: 1rem;
            font-weight: 600;
            color: {text_primary};
            margin-bottom: 4px;
        }}
        .pta-card-desc {{
            font-size: 0.88rem;
            color: {text_muted};
            margin-bottom: 8px;
        }}
        .pta-badge {{
            display: inline-block;
            padding: 2px 10px;
            border-radius: 999px;
            font-size: 0.75rem;
            font-weight: 600;
            margin-right: 6px;
        }}
        .pta-prio-high {{ background-color: #fee2e2; color: #991b1b; }}
        .pta-prio-medium {{ background-color: #fef3c7; color: #92400e; }}
        .pta-prio-low {{ background-color: #dcfce7; color: #166534; }}
        .pta-status-pending {{ background-color: #d1fae5; color: #065f46; }}
        .pta-status-completed {{ background-color: #bbf7d0; color: #14532d; }}
        .pta-meta {{
            font-size: 0.8rem;
            color: {text_muted};
        }}
        .pta-auth-banner {{
            border-left: 4px solid {accent};
            background-color: {bg_card};
            padding: 12px 16px;
            border-radius: 8px;
            border: 1px solid {border_color};
            margin-bottom: 16px;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_task_card_html(task: dict) -> str:
    """Return an XSS-escaped HTML card string for a task dictionary."""
    safe_title = html.escape(str(task.get("title", "")))
    safe_desc = html.escape(str(task.get("description") or "No description provided."))
    priority = str(task.get("priority", "Medium"))
    status = str(task.get("status", "Pending"))
    deadline = html.escape(str(task.get("deadline") or "No deadline"))
    task_id = int(task.get("id", 0))

    prio_cls = {
        "High": "pta-prio-high",
        "Medium": "pta-prio-medium",
        "Low": "pta-prio-low",
    }.get(priority, "pta-prio-medium")
    status_cls = "pta-status-completed" if status == "Completed" else "pta-status-pending"
    cal_badge = (
        '<span class="pta-badge pta-status-completed">Calendar Linked</span>'
        if task.get("calendar_event_id")
        else ""
    )

    return (
        f'<div class="pta-card">'
        f'  <div class="pta-card-title">#{task_id} {safe_title}</div>'
        f'  <div class="pta-card-desc">{safe_desc}</div>'
        f'  <div>'
        f'    <span class="pta-badge {prio_cls}">{html.escape(priority)} Priority</span>'
        f'    <span class="pta-badge {status_cls}">{html.escape(status)}</span>'
        f'    {cal_badge}'
        f'    <span class="pta-meta">Due: {deadline}</span>'
        f'  </div>'
        f'</div>'
    )
