# Personal Task Assistance

**Live App:** [Open Personal Task Assistance](https://personaltaskasistance-hd5ffm7efetmgnbk8tzixp.streamlit.app/)

An AI-powered, security-first personal productivity web application built with **Python**, **Streamlit**, **SQLite**, **Argon2**, **Google Gemini API**, **LangChain**, and **Google Calendar API**.

**Core Safety Principle:** Every task or calendar creation, update, or deletion requires **explicit, unexpired user confirmation** (`Confirm` or `Cancel`) backed by SQLite persistence, payload integrity hashing, RBAC authorization, and user data isolation.

---

## Architecture Workflow

```text
User Input (UI Form or Natural Language)
   ↓
Streamlit Interface (app.py + ui_theme.py)
   ↓
Authentication & RBAC Guard (auth.py — Argon2id + Server-Side Sessions)
   ↓
AI Assistant & LangChain Tools (ai_assistant.py — Gemini Structured Output)
   ↓
Backend Validation, Duplicate Check & Calendar Conflict Check
   ↓
Persistent Confirmation Gate (confirmation.py — 15-min TTL + Payload Hash)
   ↓  (Only when user clicks Confirm & backend revalidates)
Action Execution
   ├── SQLite Database (database.py / task_manager.py)
   └── Google Calendar API (calendar_manager.py — OAuth 2.0)
   ↓
Success Notification & Security Audit Log
```

---

## Project Folder Structure

```text
Personal Task Asistance/
├── app.py                    # Main Streamlit frontend (Auth Gate + 8 authenticated pages)
├── auth.py                   # Argon2id password hashing, sessions, RBAC, profile management
├── ai_assistant.py           # Gemini + LangChain NLU, read-only @tool helpers, action planner
├── task_manager.py           # User-scoped task validation, CRUD, priority & reminder logic
├── calendar_manager.py       # Google Calendar OAuth 2.0, CRUD events, conflict detection
├── confirmation.py           # Persistent Confirm/Cancel gate, expiration, hash verification
├── database.py               # SQLite schema, migrations, parameterized user-scoped queries
├── ui_theme.py               # Light & Dark Green themes + XSS-escaped task card HTML
├── config.py                 # Central configuration loader using python-dotenv
├── requirements.txt          # Python dependencies
├── .env.example              # Safe environment variable template
├── .gitignore                # Excludes .env, .venv/, credentials.json, token.json, *.db
├── .streamlit/
│   └── config.toml           # Streamlit dark-green primary accent configuration
├── README.md                 # Installation, configuration, testing, and deployment guide
├── data/
│   └── tasks.db              # Local SQLite database (auto-initialized on startup)
└── tests/
    └── test_app.py           # End-to-end automated pytest suite
```

---

## Installation Instructions

1. **Open the project folder in VS Code** and open a PowerShell terminal.
2. **Create and activate the virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   *(If PowerShell blocks script execution, run once: `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser`)*
3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
4. **Configure environment variables:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Edit `.env` with your values:
   - `GEMINI_API_KEY`: Your Google Gemini API key from Google AI Studio.
   - `GEMINI_MODEL`: Defaults to `gemini-2.5-flash`.
   - `DEFAULT_TIMEZONE`: Your IANA timezone (e.g., `Asia/Kolkata`, `America/New_York`, or `UTC`).

---

## Database Initialization

SQLite tables (`users`, `sessions`, `user_preferences`, `tasks`, `action_logs`, `pending_actions`) are created automatically when running `app.py` or manually via:

```powershell
python -c "import database; database.init_db(); print('Database initialized.')"
```

---

## Google Calendar OAuth 2.0 Setup

1. Open [Google Cloud Console](https://console.cloud.google.com/) and enable the **Google Calendar API**.
2. Configure **OAuth consent screen** and add your Google account under **Test users**.
3. Create **Credentials → OAuth client ID → Desktop app** and download the JSON file.
4. Save it as `credentials.json` in the project root (`Personal Task Asistance/credentials.json`).
5. Sign in to the app, open **Calendar**, and click **Connect Google Calendar**.
   - Requests only the least-privilege scope: `https://www.googleapis.com/auth/calendar.events`.

---

## Running Locally

With `(.venv)` active:

```powershell
streamlit run app.py
```

Open `http://localhost:8501` in your browser. The first account registered through **Create Account** is assigned the `admin` role.

---

## Testing Instructions

Run the complete automated test suite:

```powershell
pytest -v
```

`tests/test_app.py` verifies user registration, Argon2 password hashing, login/logout, RBAC (`admin`, `user`, `viewer`), cross-user isolation, XSS escaping, full task lifecycle, calendar CRUD & conflict detection, task-to-calendar event linking, AI NLU missing-info handling, persistent pending approvals, 15-minute expiration, payload tamper detection, anti-replay, API failure wrapping, reminders, and `AppTest` navigation across all pages.

---

## Deployment Instructions (Production)

1. **HTTPS & Secrets:** Deploy behind an HTTPS reverse proxy (e.g., Nginx/Caddy/Cloudflare) or Streamlit Community Cloud so authentication cookies/tokens and OAuth redirects are encrypted in transit.
2. **Environment Variables:** Inject `GEMINI_API_KEY`, `DEFAULT_TIMEZONE`, and `DATABASE_PATH` via your platform's secret manager—never commit `.env`, `credentials.json`, or `token.json`.
3. **Persistent Storage:** Mount a persistent volume for `data/tasks.db` (or migrate `database.py` connection strings to PostgreSQL for multi-instance scaling).
4. **Launch Command:**
   ```bash
   streamlit run app.py --server.port 8501 --server.address 0.0.0.0 --server.headless true
   ```
