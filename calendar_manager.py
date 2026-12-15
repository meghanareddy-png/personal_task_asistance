"""
calendar_manager.py
Phase 9 & 11: Google Calendar API integration, conflict detection, and event reminders.
Uses least-privilege OAuth scopes and safe error handling.
"""

from datetime import datetime, time, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

import config


class CalendarError(Exception):
    """Raised when Google Calendar configuration, auth, or API calls fail."""


def get_timezone(timezone_name: str | None = None) -> ZoneInfo | timezone:
    """Return a ZoneInfo object for the configured timezone, falling back to UTC."""
    tz_name = (timezone_name or config.DEFAULT_TIMEZONE or "UTC").strip()
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        return timezone.utc


def parse_event_datetimes(
    event_date: str,
    start_time: str,
    duration_minutes: int = 60,
    timezone_name: str | None = None,
) -> tuple[datetime, datetime]:
    """Parse date ('YYYY-MM-DD') and time ('HH:MM') strings into timezone-aware datetimes."""
    if duration_minutes <= 0:
        raise ValueError("Event duration must be greater than 0 minutes.")

    try:
        parsed_date = datetime.strptime(event_date.strip(), "%Y-%m-%d").date()
    except ValueError as exc:
        raise ValueError(f"Invalid event date '{event_date}'. Use YYYY-MM-DD.") from exc

    parsed_time: time | None = None
    for fmt in ("%H:%M", "%H:%M:%S"):
        try:
            parsed_time = datetime.strptime(start_time.strip(), fmt).time()
            break
        except ValueError:
            continue
    if parsed_time is None:
        raise ValueError(f"Invalid start time '{start_time}'. Use HH:MM (24-hour).")

    tz = get_timezone(timezone_name)
    start_dt = datetime.combine(parsed_date, parsed_time, tzinfo=tz)
    end_dt = start_dt + timedelta(minutes=int(duration_minutes))
    return start_dt, end_dt


def _parse_iso_datetime(raw_value: str, fallback_tz: ZoneInfo | timezone) -> datetime | None:
    """Parse a Google Calendar RFC3339 dateTime or YYYY-MM-DD date string."""
    if not raw_value:
        return None
    normalized = raw_value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=fallback_tz)
        return dt
    except ValueError:
        try:
            d = datetime.strptime(raw_value, "%Y-%m-%d").date()
            return datetime.combine(d, time(0, 0), tzinfo=fallback_tz)
        except ValueError:
            return None


def events_overlap(
    start_a: datetime,
    end_a: datetime,
    start_b: datetime,
    end_b: datetime,
) -> bool:
    """Return True if two half-open intervals [start, end) overlap."""
    return start_a < end_b and end_a > start_b


def format_event_summary(raw_event: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw Google Calendar event dictionary into a UI-friendly dict."""
    start_info = raw_event.get("start", {})
    end_info = raw_event.get("end", {})
    return {
        "id": raw_event.get("id", ""),
        "title": raw_event.get("summary", "(No Title)"),
        "start": start_info.get("dateTime") or start_info.get("date") or "",
        "end": end_info.get("dateTime") or end_info.get("date") or "",
        "description": raw_event.get("description", ""),
        "location": raw_event.get("location", ""),
        "html_link": raw_event.get("htmlLink", ""),
    }


def find_conflicts(
    proposed_start: datetime,
    proposed_end: datetime,
    existing_events: list[dict[str, Any]],
    ignore_event_id: str | None = None,
) -> list[dict[str, Any]]:
    """Return formatted events from `existing_events` that overlap [proposed_start, proposed_end)."""
    tz = proposed_start.tzinfo or timezone.utc
    conflicts: list[dict[str, Any]] = []

    for event in existing_events:
        event_id = event.get("id")
        if ignore_event_id and event_id == ignore_event_id:
            continue

        start_raw = event.get("start")
        end_raw = event.get("end")
        if isinstance(start_raw, dict):
            start_raw = start_raw.get("dateTime") or start_raw.get("date")
        if isinstance(end_raw, dict):
            end_raw = end_raw.get("dateTime") or end_raw.get("date")

        existing_start = _parse_iso_datetime(str(start_raw or ""), tz)
        existing_end = _parse_iso_datetime(str(end_raw or ""), tz)
        if existing_start is None or existing_end is None:
            continue

        if events_overlap(proposed_start, proposed_end, existing_start, existing_end):
            if "summary" in event:
                conflicts.append(format_event_summary(event))
            else:
                conflicts.append(event)

    return conflicts


def is_credentials_configured() -> bool:
    """Return True if the Google OAuth client secrets file exists."""
    return config.GOOGLE_CREDENTIALS_FILE.exists()


def is_authenticated() -> bool:
    """Return True if a valid or refreshable Google OAuth token exists."""
    if not config.GOOGLE_TOKEN_FILE.exists():
        return False
    try:
        creds = Credentials.from_authorized_user_file(
            str(config.GOOGLE_TOKEN_FILE),
            config.GOOGLE_CALENDAR_SCOPES,
        )
        return bool(creds and (creds.valid or (creds.expired and creds.refresh_token)))
    except Exception:
        return False


def get_calendar_service(interactive_auth: bool = False) -> Any:
    """Authenticate with Google OAuth and return a Google Calendar v3 service client."""
    creds: Credentials | None = None

    if config.GOOGLE_TOKEN_FILE.exists():
        try:
            creds = Credentials.from_authorized_user_file(
                str(config.GOOGLE_TOKEN_FILE),
                config.GOOGLE_CALENDAR_SCOPES,
            )
        except Exception as exc:
            raise CalendarError(f"Saved OAuth token is invalid: {exc}") from exc

    if creds and creds.expired and creds.refresh_token:
        try:
            creds.refresh(Request())
            config.GOOGLE_TOKEN_FILE.write_text(creds.to_json(), encoding="utf-8")
        except Exception as exc:
            creds = None
            if not interactive_auth:
                raise CalendarError(
                    f"Google Calendar token expired and refresh failed: {exc}"
                ) from exc

    if not creds or not creds.valid:
        if not is_credentials_configured():
            raise CalendarError(
                f"Missing OAuth client file at '{config.GOOGLE_CREDENTIALS_FILE}'. "
                "Download credentials.json from Google Cloud Console first."
            )
        if not interactive_auth:
            raise CalendarError(
                "Google Calendar is not connected yet. Click 'Connect Google Calendar' first."
            )
        try:
            flow = InstalledAppFlow.from_client_secrets_file(
                str(config.GOOGLE_CREDENTIALS_FILE),
                config.GOOGLE_CALENDAR_SCOPES,
            )
            creds = flow.run_local_server(port=0)
            config.GOOGLE_TOKEN_FILE.write_text(creds.to_json(), encoding="utf-8")
        except Exception as exc:
            raise CalendarError(f"Google OAuth login failed: {exc}") from exc

    return build("calendar", "v3", credentials=creds)


def list_events(
    start_dt: datetime | None = None,
    end_dt: datetime | None = None,
    max_results: int = 25,
    service: Any = None,
) -> list[dict[str, Any]]:
    """Fetch upcoming or range-bounded events from the user's primary calendar."""
    client = service if service is not None else get_calendar_service(interactive_auth=False)
    tz = get_timezone()
    time_min = start_dt or datetime.now(tz)
    time_max = end_dt or (time_min + timedelta(days=7))

    try:
        response = (
            client.events()
            .list(
                calendarId="primary",
                timeMin=time_min.isoformat(),
                timeMax=time_max.isoformat(),
                maxResults=max_results,
                singleEvents=True,
                orderBy="startTime",
            )
            .execute()
        )
    except HttpError as exc:
        raise CalendarError(f"Google Calendar API error while listing events: {exc}") from exc
    except Exception as exc:
        raise CalendarError(f"Unexpected error while listing events: {exc}") from exc

    return [format_event_summary(item) for item in response.get("items", [])]


def check_conflicts(
    start_dt: datetime,
    end_dt: datetime,
    ignore_event_id: str | None = None,
    service: Any = None,
) -> list[dict[str, Any]]:
    """Query events around [start_dt, end_dt) and return any conflicting events."""
    window_start = start_dt - timedelta(hours=12)
    window_end = end_dt + timedelta(hours=12)
    existing = list_events(
        start_dt=window_start,
        end_dt=window_end,
        max_results=50,
        service=service,
    )
    return find_conflicts(start_dt, end_dt, existing, ignore_event_id=ignore_event_id)


def create_event(
    title: str,
    start_dt: datetime,
    end_dt: datetime,
    description: str = "",
    location: str = "",
    timezone_name: str | None = None,
    service: Any = None,
) -> dict[str, Any]:
    """Create a calendar event on the user's primary Google Calendar."""
    clean_title = (title or "").strip()
    if not clean_title:
        raise ValueError("Event title cannot be empty.")
    if end_dt <= start_dt:
        raise ValueError("Event end time must be after start time.")

    client = service if service is not None else get_calendar_service(interactive_auth=False)
    tz_label = timezone_name or config.DEFAULT_TIMEZONE or "UTC"
    body = {
        "summary": clean_title,
        "description": (description or "").strip(),
        "location": (location or "").strip(),
        "start": {"dateTime": start_dt.isoformat(), "timeZone": tz_label},
        "end": {"dateTime": end_dt.isoformat(), "timeZone": tz_label},
    }

    try:
        created = client.events().insert(calendarId="primary", body=body).execute()
    except HttpError as exc:
        raise CalendarError(f"Google Calendar API error while creating event: {exc}") from exc
    except Exception as exc:
        raise CalendarError(f"Unexpected error while creating event: {exc}") from exc

    return format_event_summary(created)


def update_event(
    event_id: str,
    title: str | None = None,
    start_dt: datetime | None = None,
    end_dt: datetime | None = None,
    description: str | None = None,
    location: str | None = None,
    timezone_name: str | None = None,
    service: Any = None,
) -> dict[str, Any]:
    """Update an existing Google Calendar event using a patch update."""
    if not event_id or not event_id.strip():
        raise ValueError("Event ID is required to update an event.")

    client = service if service is not None else get_calendar_service(interactive_auth=False)
    tz_label = timezone_name or config.DEFAULT_TIMEZONE or "UTC"
    patch_body: dict[str, Any] = {}

    if title is not None:
        clean_title = title.strip()
        if not clean_title:
            raise ValueError("Event title cannot be empty.")
        patch_body["summary"] = clean_title
    if description is not None:
        patch_body["description"] = description.strip()
    if location is not None:
        patch_body["location"] = location.strip()
    if start_dt is not None and end_dt is not None:
        if end_dt <= start_dt:
            raise ValueError("Event end time must be after start time.")
        patch_body["start"] = {"dateTime": start_dt.isoformat(), "timeZone": tz_label}
        patch_body["end"] = {"dateTime": end_dt.isoformat(), "timeZone": tz_label}

    if not patch_body:
        raise ValueError("No fields provided to update the event.")

    try:
        updated = (
            client.events()
            .patch(calendarId="primary", eventId=event_id.strip(), body=patch_body)
            .execute()
        )
    except HttpError as exc:
        raise CalendarError(f"Google Calendar API error while updating event: {exc}") from exc
    except Exception as exc:
        raise CalendarError(f"Unexpected error while updating event: {exc}") from exc

    return format_event_summary(updated)


def delete_event(event_id: str, service: Any = None) -> bool:
    """Delete a Google Calendar event by ID."""
    if not event_id or not event_id.strip():
        raise ValueError("Event ID is required to delete an event.")

    client = service if service is not None else get_calendar_service(interactive_auth=False)
    try:
        client.events().delete(calendarId="primary", eventId=event_id.strip()).execute()
        return True
    except HttpError as exc:
        raise CalendarError(f"Google Calendar API error while deleting event: {exc}") from exc
    except Exception as exc:
        raise CalendarError(f"Unexpected error while deleting event: {exc}") from exc


def get_upcoming_event_reminders(
    within_hours: int = 24,
    now: datetime | None = None,
    service: Any = None,
) -> list[dict[str, Any]]:
    """Return Google Calendar events starting within the next `within_hours` hours."""
    tz = get_timezone()
    reference = now or datetime.now(tz)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=tz)
    end_window = reference + timedelta(hours=within_hours)
    return list_events(start_dt=reference, end_dt=end_window, max_results=20, service=service)
