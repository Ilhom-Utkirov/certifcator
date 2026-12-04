#!/usr/bin/env python3
"""Read LMS progress or complete a course and request its certificate.

Read-only progress check:
    python3 certificate_taker.py COURSE_ID

Write operations (activities, quiz, certificate):
    python3 certificate_taker.py COURSE_ID --automate --token-file token.txt --yes

Local browser setup:
    python3 certificate_taker.py --init-admin
    python3 certificate_taker.py --web
"""
import argparse
import base64
import contextlib
from datetime import datetime, timezone
import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import hmac
import io
import json
from pathlib import Path
import queue
import re
import secrets
import sqlite3
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


LMS_API_URL = "https://edu.bsa.uz/api/LMS"
COURSE_PROGRESS_PATH = "/CourseProgress/UserCourseProgress"
COURSE_TREE_PATH = "/Mobile/GetCourseContentTree"
DEFAULT_WEB_PORT = 8765
DEFAULT_WEB_BIND_HOST = "127.0.0.1"
WEB_BIND_HOST = DEFAULT_WEB_BIND_HOST
WEB_PORT = DEFAULT_WEB_PORT
WEB_HOST = f"{WEB_BIND_HOST}:{WEB_PORT}"
WEB_ORIGIN = f"http://{WEB_HOST}"
AUTOMATION_JOBS = {}
AUTOMATION_JOBS_LOCK = threading.Lock()
AUTOMATION_QUEUE = queue.Queue()
QUEUE_WORKERS_STARTED = False
QUEUE_WORKERS_LOCK = threading.Lock()
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
AUTH_DB_PATH = Path(__file__).resolve().parent / "certificate_taker_auth.sqlite3"
SESSION_TTL_SECONDS = 8 * 60 * 60
PASSWORD_ITERATIONS = 240_000


def auth_db():
    connection = sqlite3.connect(AUTH_DB_PATH, timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            enabled INTEGER NOT NULL DEFAULT 1,
            last_login_at TEXT,
            password_changed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    user_columns = {row[1] for row in connection.execute("PRAGMA table_info(users)")}
    if "enabled" not in user_columns:
        connection.execute("ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")
    if "last_login_at" not in user_columns:
        connection.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT")
    if "password_changed_at" not in user_columns:
        connection.execute("ALTER TABLE users ADD COLUMN password_changed_at TEXT")
        connection.execute(
            "UPDATE users SET password_changed_at = COALESCE(password_changed_at, CURRENT_TIMESTAMP)"
        )
    connection.execute("""
        CREATE TABLE IF NOT EXISTS shared_courses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            course_id TEXT NOT NULL,
            name TEXT NOT NULL,
            url TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            use_count INTEGER NOT NULL DEFAULT 0,
            last_used_at TEXT,
            UNIQUE(course_id, url)
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS course_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            course_id TEXT NOT NULL,
            course_name TEXT NOT NULL DEFAULT '',
            course_url TEXT NOT NULL DEFAULT '',
            action TEXT NOT NULL,
            job_id TEXT,
            details TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS automation_jobs (
            job_id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            owner TEXT NOT NULL,
            course_id TEXT NOT NULL,
            course_name TEXT NOT NULL DEFAULT '',
            course_url TEXT NOT NULL DEFAULT '',
            token_present INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            output TEXT NOT NULL DEFAULT '',
            error TEXT,
            certificate_path TEXT
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL DEFAULT '',
            details TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        )
    """)
    connection.execute("CREATE INDEX IF NOT EXISTS idx_jobs_status_created ON automation_jobs(status, created_at)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_activity_created ON course_activity(created_at)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at)")
    connection.commit()
    return connection


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def json_text(value) -> str:
    try:
        return json.dumps(value if value is not None else {}, ensure_ascii=False)
    except (TypeError, ValueError):
        return "{}"


def record_audit(actor: str, action: str, target: str = "", details=None):
    connection = auth_db()
    try:
        connection.execute(
            "INSERT INTO audit_log (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)",
            (actor, action, target, json_text(details), utc_now()),
        )
        connection.commit()
    finally:
        connection.close()


def record_course_event(username: str, course_id, action: str, *, course_name: str = "",
                        course_url: str = "", job_id: str | None = None, details=None):
    connection = auth_db()
    try:
        connection.execute(
            """INSERT INTO course_activity
               (username, course_id, course_name, course_url, action, job_id, details, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (username, str(course_id), course_name[:200], course_url[:2000], action, job_id,
             json_text(details), utc_now()),
        )
        connection.commit()
    finally:
        connection.close()


def normalise_username(username: str) -> str:
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9_.-]{3,64}", username):
        raise ValueError("Username must be 3–64 characters: letters, numbers, ., _, or -.")
    return username


def password_hash(password: str, salt: bytes | None = None) -> str:
    if not isinstance(password, str) or len(password) < 10:
        raise ValueError("Password must contain at least 10 characters.")
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        PASSWORD_ITERATIONS,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(derived).decode("ascii"),
    )


def password_matches(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_text, digest_text = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_text.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def create_account(username: str, password: str, role: str = "user"):
    username = normalise_username(username)
    if role not in {"user", "admin"}:
        raise ValueError("Role must be user or admin.")
    connection = auth_db()
    try:
        connection.execute(
            """INSERT INTO users
               (username, password_hash, role, enabled, password_changed_at)
               VALUES (?, ?, ?, 1, ?)""",
            (username, password_hash(password), role, utc_now()),
        )
        connection.commit()
    except sqlite3.IntegrityError as error:
        raise ValueError(f"Username already exists: {username}") from error
    finally:
        connection.close()


def list_users() -> list[dict]:
    connection = auth_db()
    try:
        rows = connection.execute(
            """SELECT username, role, enabled, created_at, last_login_at, password_changed_at
               FROM users ORDER BY username"""
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def reset_user_password(username: str, password: str, actor: str):
    username = normalise_username(username)
    encoded = password_hash(password)
    connection = auth_db()
    try:
        cursor = connection.execute(
            "UPDATE users SET password_hash = ?, password_changed_at = ? WHERE username = ?",
            (encoded, utc_now(), username),
        )
        if cursor.rowcount != 1:
            raise ValueError(f"User not found: {username}")
        connection.commit()
    finally:
        connection.close()
    revoke_user_sessions(username)
    record_audit(actor, "user_password_reset", username)


def set_user_enabled(username: str, enabled: bool, actor: str):
    username = normalise_username(username)
    connection = auth_db()
    try:
        cursor = connection.execute(
            "UPDATE users SET enabled = ? WHERE username = ?",
            (1 if enabled else 0, username),
        )
        if cursor.rowcount != 1:
            raise ValueError(f"User not found: {username}")
        connection.commit()
    finally:
        connection.close()
    if not enabled:
        revoke_user_sessions(username)
    record_audit(actor, "user_enabled" if enabled else "user_disabled", username)


def revoke_user_sessions(username: str):
    with SESSIONS_LOCK:
        for token, account in list(SESSIONS.items()):
            if account.get("username") == username:
                SESSIONS.pop(token, None)


def authenticate(username: str, password: str):
    try:
        username = normalise_username(username)
    except ValueError:
        return None
    connection = auth_db()
    try:
        row = connection.execute(
            "SELECT username, password_hash, role, enabled FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        connection.close()
    if row and row["enabled"] and password_matches(password, row["password_hash"]):
        connection = auth_db()
        try:
            connection.execute(
                "UPDATE users SET last_login_at = ? WHERE username = ?",
                (utc_now(), row["username"]),
            )
            connection.commit()
        finally:
            connection.close()
        record_audit(row["username"], "login", row["username"])
        return {"username": row["username"], "role": row["role"]}
    return None


def issue_session(account: dict) -> str:
    token = secrets.token_urlsafe(32)
    with SESSIONS_LOCK:
        SESSIONS[token] = {
            **account,
            "expires": time.time() + SESSION_TTL_SECONDS,
        }
    return token


def session_account(token: str | None):
    if not token:
        return None
    with SESSIONS_LOCK:
        account = SESSIONS.get(token)
        if account and account["expires"] > time.time():
            return dict(account)
        if account:
            SESSIONS.pop(token, None)
    return None


def cookie_session(headers) -> str | None:
    cookies = headers.get("Cookie", "")
    for item in cookies.split(";"):
        name, separator, value = item.strip().partition("=")
        if separator and name == "session":
            return value
    return None


def account_count() -> int:
    connection = auth_db()
    try:
        return connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    finally:
        connection.close()


def save_shared_course(username: str, course_id, name: str, url: str) -> dict:
    course_id = str(course_id).strip()
    name = str(name).strip() or f"Course {course_id}"
    url = str(url).strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", course_id):
        raise ValueError("Course ID must use letters, numbers, hyphens, or underscores.")
    if len(name) > 200 or len(url) > 2000:
        raise ValueError("Course name or link is too long.")
    now = utc_now()
    connection = auth_db()
    try:
        row = connection.execute(
            "SELECT id, use_count FROM shared_courses WHERE course_id = ? AND url = ?",
            (course_id, url),
        ).fetchone()
        if row:
            connection.execute(
                """UPDATE shared_courses
                   SET name = ?, updated_at = ?, use_count = use_count + 1, last_used_at = ?
                   WHERE id = ?""",
                (name, now, now, row["id"]),
            )
            course_key = row["id"]
        else:
            cursor = connection.execute(
                """INSERT INTO shared_courses
                   (course_id, name, url, created_by, created_at, updated_at, use_count, last_used_at)
                   VALUES (?, ?, ?, ?, ?, ?, 1, ?)""",
                (course_id, name, url, username, now, now, now),
            )
            course_key = cursor.lastrowid
        connection.commit()
        saved = connection.execute(
            """SELECT id, course_id, name, url, created_by, created_at, updated_at,
                      use_count, last_used_at
               FROM shared_courses WHERE id = ?""",
            (course_key,),
        ).fetchone()
    finally:
        connection.close()
    record_course_event(username, course_id, "shared_link_saved", course_name=name, course_url=url)
    return dict(saved)


def shared_courses() -> list[dict]:
    connection = auth_db()
    try:
        rows = connection.execute(
            """SELECT id, course_id, name, url, created_by, created_at, updated_at,
                      use_count, last_used_at
               FROM shared_courses ORDER BY updated_at DESC, id DESC"""
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def mark_shared_course_used(username: str, course_id, name: str = "", url: str = ""):
    course_id = str(course_id).strip()
    url = str(url).strip()
    now = utc_now()
    connection = auth_db()
    try:
        if url:
            row = connection.execute(
                "SELECT id FROM shared_courses WHERE course_id = ? AND url = ?",
                (course_id, url),
            ).fetchone()
        else:
            row = connection.execute(
                "SELECT id FROM shared_courses WHERE course_id = ? ORDER BY updated_at DESC, id DESC LIMIT 1",
                (course_id,),
            ).fetchone()
        if row:
            connection.execute(
                "UPDATE shared_courses SET use_count = use_count + 1, last_used_at = ? WHERE id = ?",
                (now, row["id"]),
            )
            connection.commit()
    finally:
        connection.close()
    record_course_event(username, course_id, "shared_course_used", course_name=name, course_url=url)


def activity_log(limit: int = 200) -> list[dict]:
    connection = auth_db()
    try:
        rows = connection.execute(
            """SELECT id, username, course_id, course_name, course_url, action,
                      job_id, details, created_at
               FROM course_activity ORDER BY id DESC LIMIT ?""",
            (max(1, min(limit, 500)),),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def admin_audit_log(limit: int = 100) -> list[dict]:
    connection = auth_db()
    try:
        rows = connection.execute(
            """SELECT id, actor, action, target, details, created_at
               FROM audit_log ORDER BY id DESC LIMIT ?""",
            (max(1, min(limit, 500)),),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        connection.close()


def persist_job(job_id: str, *, status: str | None = None, started_at: str | None = None,
                finished_at: str | None = None, output: str | None = None,
                error: str | None = None, certificate_path: str | None = None):
    updates = {
        "status": status,
        "started_at": started_at,
        "finished_at": finished_at,
        "output": output,
        "error": error,
        "certificate_path": certificate_path,
    }
    updates = {key: value for key, value in updates.items() if value is not None}
    if not updates:
        return
    connection = auth_db()
    try:
        assignments = ", ".join(f"{key} = ?" for key in updates)
        connection.execute(
            f"UPDATE automation_jobs SET {assignments} WHERE job_id = ?",
            (*updates.values(), job_id),
        )
        connection.commit()
    finally:
        connection.close()


def admin_jobs() -> list[dict]:
    connection = auth_db()
    try:
        rows = connection.execute(
            """SELECT job_id, status, owner, course_id, course_name, course_url,
                      token_present, created_at, started_at, finished_at,
                      output, error, certificate_path
               FROM automation_jobs ORDER BY created_at ASC, job_id ASC"""
        ).fetchall()
        jobs = [dict(row) for row in rows]
    finally:
        connection.close()
    position = 0
    for job in jobs:
        job["queuePosition"] = 0
        if job["status"] == "queued":
            position += 1
            job["queuePosition"] = position
        job["jobId"] = job.pop("job_id")
        job["token_present"] = bool(job["token_present"])
    return jobs


def recover_interrupted_jobs():
    now = utc_now()
    connection = auth_db()
    try:
        connection.execute(
            """UPDATE automation_jobs
               SET status = 'interrupted', finished_at = ?,
                   error = 'The service restarted before this job finished.'
               WHERE status IN ('queued', 'running')""",
            (now,),
        )
        connection.commit()
    finally:
        connection.close()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ApiClient:
    def __init__(
        self, base_url: str, token: str, retries: int = 3, backoff: float = 1.0, *, opener=None
    ):
        self.base_url = base_url.rstrip("/")
        self.token = token.strip()
        self.retries = retries
        self.backoff = backoff
        self.open = opener.open if opener is not None else urllib.request.urlopen

    def request(self, path: str, method: str = "GET", body: dict | None = None,
                timeout: int = 30, accept: str = "application/json"):
        url = f"{self.base_url}/{path.lstrip('/')}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": accept,
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif method.upper() == "POST":
            headers["Content-Length"] = "0"

        for attempt in range(1, self.retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
            try:
                with self.open(req, timeout=timeout) as resp:
                    raw = resp.read()
                    return resp.status, raw
            except urllib.error.HTTPError as exc:
                # Retry on server errors (5xx) or rate limits (429); fail fast on 4xx client errors
                if exc.code in (429, 500, 502, 503, 504) and attempt < self.retries:
                    time.sleep(self.backoff * attempt)
                    continue
                return exc.code, exc.read()
            except (urllib.error.URLError, TimeoutError):
                if attempt < self.retries:
                    time.sleep(self.backoff * attempt)
                    continue
                raise


class AutomationError(RuntimeError):
    """Raised when the LMS cannot complete an automation step."""


def query_path(path: str, **params) -> str:
    """Append URL-encoded query parameters to an API path."""
    encoded = urllib.parse.urlencode({key: value for key, value in params.items()
                                      if value is not None})
    return f"{path}?{encoded}" if encoded else path


def json_response(client: ApiClient, path: str, method: str = "GET", body: dict | None = None,
                  *, timeout: int = 30):
    """Make an API request and decode its JSON response."""
    status, raw = client.request(path, method=method, body=body, timeout=timeout)
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        value = raw
    return status, value


def require_success(status: int, value, action: str):
    if not 200 <= status < 300:
        if isinstance(value, bytes):
            detail = value.decode("utf-8", errors="replace")
        elif isinstance(value, str):
            detail = value
        else:
            detail = json.dumps(value, ensure_ascii=False)
        raise AutomationError(f"{action} failed with HTTP {status}: {detail[:300]}")
    return value


def result_value(value):
    """Return the common LMS result wrapper's value when present."""
    if isinstance(value, dict) and "result" in value:
        return value["result"]
    return value


def content_leaves(node: dict, module_id=None):
    """Yield (module ID, general-progress ID, lesson key, label) for leaves."""
    if not isinstance(node, dict):
        return
    if node.get("datatype") == 1:
        module_id = node.get("key")
    children = node.get("children") or []
    if not children:
        yield module_id, node.get("gpmId"), node.get("key"), node.get("label")
        return
    for child in children:
        yield from content_leaves(child, module_id)


def quiz_list(value):
    value = result_value(value)
    if isinstance(value, dict):
        for key in ("items", "quizzes", "data"):
            if isinstance(value.get(key), list):
                return value[key]
        return []
    return value if isinstance(value, list) else []


def question_ids(value):
    """Extract question IDs from the LMS's level/category/question response."""
    value = result_value(value)
    if not isinstance(value, list):
        return []
    ids = []
    for level in value:
        if not isinstance(level, dict):
            continue
        categories = level.get("quizQuestionCategories") or []
        for category in categories:
            if not isinstance(category, dict):
                continue
            for question in category.get("quizQuestions") or []:
                if isinstance(question, dict) and question.get("id") is not None:
                    ids.append(question["id"])
    return ids


def submit_quiz(client: ApiClient, course_id: int, quiz: dict, number: int) -> bool:
    """Submit all known-correct answers for one LMS quiz and return its pass state."""
    if not isinstance(quiz, dict):
        raise AutomationError(f"quiz {number} was not an object")
    quiz_id = quiz.get("id") or quiz.get("quizId")
    if quiz_id is None:
        raise AutomationError(f"quiz {number} has no ID")

    questions_status, questions_value = json_response(
        client, query_path("/Mobile/GetAllQuestionsByQuizId",
                           courseId=course_id, quizId=quiz_id)
    )
    require_success(questions_status, questions_value, f"reading quiz {quiz_id} questions")
    variant_status, variant_value = json_response(
        client, query_path("/QuizLevelQuestion/GetAllQuestionsByQuizId",
                           courseId=course_id, quizId=quiz_id)
    )
    require_success(variant_status, variant_value, f"reading quiz {quiz_id} variant")
    variant_value = result_value(variant_value)
    variant_id = variant_value.get("item2") if isinstance(variant_value, dict) else None
    if variant_id is None:
        raise AutomationError(f"quiz {quiz_id} response has no variant ID")

    question_payload = []
    for question_id in question_ids(questions_value):
        question_status, question_value = json_response(
            client, query_path("/QuizQuestion/GetQuestionById", questionId=question_id)
        )
        question = result_value(question_value)
        require_success(question_status, question, f"reading quiz question {question_id}")
        if not isinstance(question, dict):
            raise AutomationError(f"quiz question {question_id} was not an object")
        answers = []
        for answer in question.get("quizQuestionAnswers") or []:
            if not isinstance(answer, dict) or answer.get("id") is None:
                continue
            answers.append({
                "answerId": answer["id"],
                "state": bool(answer.get("isRight")),
                "answerMatchId": answer.get("answerMatchId"),
            })
        question_payload.append({"quizQuestionId": question_id, "answers": answers})

    if not question_payload:
        raise AutomationError(f"quiz {quiz_id} contained no questions")

    save_payload = {"quizId": quiz_id, "quizQuestions": question_payload}
    save_status, save_value = json_response(
        client, query_path("/QuizResult/QuizResultSaveJson", variantId=variant_id),
        method="POST", body=save_payload
    )
    require_success(save_status, save_value, f"saving quiz {quiz_id} answers")
    print(f"Quiz {number} ({quiz_id}) answers submitted: {len(question_payload)} questions")

    solved_status, solved_value = json_response(
        client, query_path("/QuizResult/CheckQuizSolvedByUser", quizId=quiz_id,
                           courseId=course_id, variantId=variant_id),
        method="POST"
    )
    require_success(solved_status, solved_value, f"checking quiz {quiz_id} result")
    result_status, result_value_data = json_response(
        client, query_path("/QuizResult/GetQuizDataQuizResults", quizId=quiz_id)
    )
    require_success(result_status, result_value_data, f"reading quiz {quiz_id} result")
    result_data = result_value(result_value_data)
    passed = result_data.get("isPassed") if isinstance(result_data, dict) else None
    print(f"Quiz {number} passed: {passed}")
    return passed is True


def automate_course(course_id: int, token: str, output_dir: Path = Path(".")) -> int:
    """Complete course activities, submit every listed quiz, and request its certificate."""
    client = ApiClient(LMS_API_URL, token=token, opener=build_lms_opener())
    tree_status, tree_value = json_response(
        client, query_path(COURSE_TREE_PATH, courseId=course_id), timeout=30
    )
    tree = result_value(tree_value)
    if not 200 <= tree_status < 300 or not isinstance(tree, dict):
        raise AutomationError(f"course content tree failed with HTTP {tree_status}")

    print(f"Course: {(tree.get('label') or '').strip() or course_id}")
    print(f"Certificate enabled: {tree.get('isCertificate')}")

    start_status, start_value = json_response(
        client, query_path("/CourseProgress/StartCourse", courseId=course_id), method="POST"
    )
    require_success(start_status, start_value, "starting the course")

    leaves = list(content_leaves(tree))
    completed = 0
    for module_id, gpm_id, lesson_id, label in leaves:
        if module_id is None or gpm_id is None:
            print(f"Skipping activity without required IDs: {label or lesson_id or 'unnamed'}")
            continue
        params = {"courseId": course_id, "moduleId": module_id, "gpmId": gpm_id}
        activity_start_status, activity_start_value = json_response(
            client, query_path("/CourseProgress/StartGeneralTask", **params), method="POST"
        )
        require_success(activity_start_status, activity_start_value,
                        f"starting activity {label or lesson_id or gpm_id}")
        activity_finish_status, activity_finish_value = json_response(
            client, query_path("/CourseProgress/FinishGeneralTask", **params), method="POST"
        )
        require_success(activity_finish_status, activity_finish_value,
                        f"finishing activity {label or lesson_id or gpm_id}")
        completed += 1
    print(f"Activities finished: {completed}/{len(leaves)}")

    progress_status, progress = json_response(
        client, query_path(COURSE_PROGRESS_PATH, courseId=course_id), timeout=30
    )
    require_success(progress_status, progress, "reading course progress")
    print("Progress:", json.dumps(progress, ensure_ascii=False))

    quiz_status, quiz_value = json_response(
        client, query_path("/StudyProgramExam/GetCourseQuizList", courseId=course_id)
    )
    require_success(quiz_status, quiz_value, "reading the course quiz list")
    quizzes = quiz_list(quiz_value)
    if quizzes:
        passed_count = 0
        for number, quiz in enumerate(quizzes, start=1):
            if submit_quiz(client, course_id, quiz, number):
                passed_count += 1
        print(f"Quizzes passed: {passed_count}/{len(quizzes)}")
    else:
        print("No final quiz found for this course.")

    certificate_status, certificate = client.request(
        query_path("/Certificate/CreateOrGetCertificate", courseId=course_id),
        method="POST", timeout=30, accept="application/octet-stream"
    )
    if 200 <= certificate_status < 300 and certificate[:4] == b"%PDF":
        output_dir.mkdir(parents=True, exist_ok=True)
        certificate_path = output_dir / f"sertifikat_{course_id}.pdf"
        certificate_path.write_bytes(certificate)
        print(f"Certificate saved: {certificate_path} ({len(certificate)} bytes)")
    else:
        detail = certificate[:300].decode("utf-8", errors="replace")
        print(f"Certificate not issued yet: HTTP {certificate_status} {detail}")

    cert_status, cert_value = json_response(
        client, "/Certificate/GetCertificatesByUserId"
    )
    require_success(cert_status, cert_value, "reading certificates")
    certificates = result_value(cert_value)
    for certificate_info in certificates if isinstance(certificates, list) else []:
        if certificate_info.get("courseId") == course_id:
            print("Certificate record:", json.dumps(certificate_info, ensure_ascii=False))
    return 0


def automation_worker():
    while True:
        job_id, course_id, token = AUTOMATION_QUEUE.get()
        output = io.StringIO()
        started_at = utc_now()
        with AUTOMATION_JOBS_LOCK:
            AUTOMATION_JOBS[job_id]["status"] = "running"
            AUTOMATION_JOBS[job_id]["startedAt"] = started_at
        persist_job(job_id, status="running", started_at=started_at)
        current_job = AUTOMATION_JOBS.get(job_id, {})
        record_course_event(
            current_job.get("owner", "local"), course_id, "automation_started",
            course_name=current_job.get("courseName", ""),
            course_url=current_job.get("courseUrl", ""), job_id=job_id,
        )
        try:
            with contextlib.redirect_stdout(output):
                automate_course(course_id, token, Path(__file__).resolve().parent)
        except Exception as error:
            state = {"status": "failed", "error": str(error), "output": output.getvalue()}
        else:
            state = {"status": "completed", "output": output.getvalue()}
            certificate_path = Path(__file__).resolve().parent / f"sertifikat_{course_id}.pdf"
            if certificate_path.is_file():
                state["certificateUrl"] = f"/api/certificate?courseId={course_id}"
                state["certificatePath"] = str(certificate_path)
        with AUTOMATION_JOBS_LOCK:
            old_state = AUTOMATION_JOBS.get(job_id, {})
            state.update({key: old_state[key] for key in
                          ("owner", "courseId", "courseName", "courseUrl", "createdAt", "startedAt")
                          if key in old_state})
            AUTOMATION_JOBS[job_id] = state
        finished_at = utc_now()
        persist_job(
            job_id,
            status=state["status"],
            finished_at=finished_at,
            output=state.get("output", ""),
            error=state.get("error"),
            certificate_path=state.get("certificatePath"),
        )
        record_course_event(
            state.get("owner", "local"), course_id,
            "automation_completed" if state["status"] == "completed" else "automation_failed",
            course_name=state.get("courseName", ""), course_url=state.get("courseUrl", ""),
            job_id=job_id, details={"error": state.get("error")} if state.get("error") else None,
        )
        record_audit(
            state.get("owner", "local"), f"automation_{state['status']}", job_id,
            {"courseId": course_id},
        )
        AUTOMATION_QUEUE.task_done()


def start_queue_workers():
    global QUEUE_WORKERS_STARTED
    with QUEUE_WORKERS_LOCK:
        if QUEUE_WORKERS_STARTED:
            return
        thread = threading.Thread(target=automation_worker, name="automation-queue", daemon=True)
        thread.start()
        QUEUE_WORKERS_STARTED = True


def start_automation_job(course_id: int, token: str, owner: str = "local",
                         course_name: str = "", course_url: str = "") -> str:
    """Queue browser automation and return its local job ID."""
    job_id = secrets.token_urlsafe(18)
    with AUTOMATION_JOBS_LOCK:
        AUTOMATION_JOBS[job_id] = {
            "status": "queued",
            "output": "",
            "owner": owner,
            "courseId": course_id,
            "courseName": course_name,
            "courseUrl": course_url,
            "createdAt": int(time.time()),
        }
    created_at = utc_now()
    connection = auth_db()
    try:
        connection.execute(
            """INSERT INTO automation_jobs
               (job_id, status, owner, course_id, course_name, course_url, token_present, created_at)
               VALUES (?, 'queued', ?, ?, ?, ?, 1, ?)""",
            (job_id, owner, str(course_id), course_name[:200], course_url[:2000], created_at),
        )
        connection.commit()
    finally:
        connection.close()
    record_course_event(
        owner, course_id, "automation_queued", course_name=course_name,
        course_url=course_url, job_id=job_id,
    )
    record_audit(owner, "automation_queued", job_id, {"courseId": course_id})
    start_queue_workers()
    AUTOMATION_QUEUE.put((job_id, course_id, token))
    return job_id


def prompt_bearer_token() -> str:
    token = getpass.getpass("Enter Bearer token: ").strip()
    if not token:
        raise ValueError("Bearer token cannot be empty.")
    return token


def fetch_course_progress(course_id: int, token: str) -> tuple[int, bytes]:
    opener = build_lms_opener()
    client = ApiClient(LMS_API_URL, token=token, retries=1, opener=opener)
    return client.request(f"{COURSE_PROGRESS_PATH}?courseId={course_id}", timeout=15)


def build_lms_opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def lms_connection_error(error: urllib.error.URLError | TimeoutError) -> str:
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, ssl.SSLCertVerificationError):
        return f"Python could not verify the LMS TLS certificate: {reason.verify_message}."
    if isinstance(reason, ssl.SSLError):
        return "Python could not establish a secure TLS connection to the LMS."
    if isinstance(reason, socket.gaierror):
        return "Python could not resolve edu.bsa.uz (DNS lookup failed)."
    if isinstance(reason, TimeoutError):
        return "The LMS connection timed out."
    if isinstance(reason, OSError) and reason.strerror:
        return f"Python could not reach the LMS: {reason.strerror}."
    return "Python could not reach the LMS."


class CourseProgressHandler(BaseHTTPRequestHandler):
    timeout = 8

    def request_host_allowed(self) -> bool:
        host = self.headers.get("Host", "")
        if WEB_BIND_HOST in {"0.0.0.0", "::"}:
            return host.endswith(f":{WEB_PORT}")
        return host == WEB_HOST

    def reply(self, status: int, body: bytes, content_type: str, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        for name, value in extra_headers or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def reply_json(self, status: int, data, extra_headers=None):
        self.reply(status, json.dumps(data).encode(), "application/json", extra_headers)

    def redirect(self, location: str):
        self.reply(303, b"", "text/plain", [("Location", location)])

    def account(self):
        return session_account(cookie_session(self.headers))

    def require_account(self, role: str | None = None):
        account = self.account()
        if not account or (role and account["role"] != role):
            self.reply_json(401 if not account else 403,
                            {"error": "Login required." if not account else "Admin access required."})
            return None
        return account

    def do_GET(self):
        if not self.request_host_allowed():
            self.reply_json(404, {"error": "Page not found."})
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/login":
            page = Path(__file__).resolve().parent / "site" / "login.html"
            self.reply(200, page.read_bytes(), "text/html; charset=utf-8")
            return
        if parsed.path == "/admin":
            account = self.account()
            if not account:
                self.redirect("/login")
                return
            if account["role"] != "admin":
                self.redirect("/")
                return
            page = Path(__file__).resolve().parent / "site" / "admin.html"
            self.reply(200, page.read_bytes(), "text/html; charset=utf-8")
            return
        if parsed.path == "/api/auth/me":
            account = self.account()
            if not account:
                self.reply_json(401, {"error": "Login required."})
                return
            self.reply_json(200, {"username": account["username"], "role": account["role"]})
            return
        if parsed.path == "/api/admin/jobs":
            if not self.require_account("admin"):
                return
            jobs = admin_jobs()
            self.reply_json(200, {
                "queued": sum(job["status"] == "queued" for job in jobs),
                "running": sum(job["status"] == "running" for job in jobs),
                "workerCount": 1,
                "jobs": list(reversed(jobs)),
            })
            return
        if parsed.path == "/api/admin/users":
            if not self.require_account("admin"):
                return
            self.reply_json(200, {"users": list_users()})
            return
        if parsed.path == "/api/admin/courses":
            if not self.require_account("admin"):
                return
            self.reply_json(200, {"courses": shared_courses()})
            return
        if parsed.path == "/api/admin/activity":
            if not self.require_account("admin"):
                return
            self.reply_json(200, {
                "courseActivity": activity_log(),
                "adminActivity": admin_audit_log(),
            })
            return
        if parsed.path == "/api/courses":
            if not self.require_account():
                return
            self.reply_json(200, {"courses": shared_courses()})
            return
        if parsed.path == "/":
            if not self.account():
                self.redirect("/login")
                return
            page = Path(__file__).resolve().parent / "site" / "index.html"
            self.reply(200, page.read_bytes(), "text/html; charset=utf-8")
            return
        if parsed.path == "/api/automation-status":
            values = urllib.parse.parse_qs(parsed.query).get("jobId", [])
            if len(values) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]+", values[0]):
                self.reply_json(400, {"error": "Choose a valid automation job."})
                return
            with AUTOMATION_JOBS_LOCK:
                job = AUTOMATION_JOBS.get(values[0])
            if job is None:
                self.reply_json(404, {"error": "Automation job not found."})
                return
            account = self.require_account()
            if not account:
                return
            if account["role"] != "admin" and job.get("owner") != account["username"]:
                self.reply_json(403, {"error": "You cannot view this job."})
                return
            self.reply_json(200, job)
            return
        if parsed.path == "/api/certificate":
            if not self.require_account():
                return
            values = urllib.parse.parse_qs(parsed.query).get("courseId", [])
            if len(values) != 1 or not values[0].isdigit() or int(values[0]) < 1:
                self.reply_json(400, {"error": "Choose a valid course ID."})
                return
            certificate_path = Path(__file__).resolve().parent / f"sertifikat_{int(values[0])}.pdf"
            if not certificate_path.is_file():
                self.reply_json(404, {"error": "Certificate PDF not found."})
                return
            self.reply(200, certificate_path.read_bytes(), "application/pdf")
            return
        self.reply_json(404, {"error": "Page not found."})

    def do_POST(self):
        if self.path not in {
            "/api/auth/login", "/api/auth/logout", "/api/admin/users",
            "/api/admin/users/reset-password", "/api/admin/users/set-status", "/api/courses",
            "/api/courses/use",
            "/api/course-progress", "/api/automate-course",
        }:
            self.reply_json(404, {"error": "Page not found."})
            return
        request_host = self.headers.get("Host", "")
        request_origin = self.headers.get("Origin", "")
        if not self.request_host_allowed() or request_origin != f"http://{request_host}":
            self.reply_json(403, {"error": "Open the HTML from the local Python server."})
            return

        if self.path == "/api/auth/logout":
            account = self.account()
            token = cookie_session(self.headers)
            with SESSIONS_LOCK:
                SESSIONS.pop(token, None)
            if account:
                record_audit(account["username"], "logout", account["username"])
            self.reply_json(200, {"message": "Logged out."}, [
                ("Set-Cookie", "session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"),
            ])
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096 or self.headers.get_content_type() != "application/json":
                raise ValueError
            request_data = json.loads(self.rfile.read(length))
            if not isinstance(request_data, dict):
                raise ValueError
        except (ValueError, TypeError, json.JSONDecodeError):
            self.reply_json(400, {"error": "Send a valid JSON request."})
            return

        if self.path == "/api/auth/login":
            account = authenticate(request_data.get("username", ""), request_data.get("password", ""))
            if not account:
                self.reply_json(401, {"error": "Invalid username or password."})
                return
            session = issue_session(account)
            self.reply_json(200, account, [
                ("Set-Cookie", f"session={session}; Max-Age={SESSION_TTL_SECONDS}; HttpOnly; SameSite=Strict; Path=/"),
            ])
            return

        if self.path == "/api/admin/users":
            admin = self.require_account("admin")
            if not admin:
                return
            try:
                create_account(request_data.get("username", ""), request_data.get("password", ""), "user")
            except ValueError as error:
                self.reply_json(400, {"error": str(error)})
                return
            record_audit(admin["username"], "user_created", request_data.get("username", ""))
            self.reply_json(201, {"message": "User account created."})
            return

        if self.path == "/api/admin/users/reset-password":
            admin = self.require_account("admin")
            if not admin:
                return
            try:
                reset_user_password(
                    request_data.get("username", ""), request_data.get("password", ""),
                    admin["username"],
                )
            except ValueError as error:
                self.reply_json(400, {"error": str(error)})
                return
            self.reply_json(200, {"message": "Password reset. The password is never displayed or stored in plain text."})
            return

        if self.path == "/api/admin/users/set-status":
            admin = self.require_account("admin")
            if not admin:
                return
            try:
                username = request_data.get("username", "")
                enabled = request_data["enabled"]
                if not isinstance(enabled, bool):
                    raise ValueError("enabled must be true or false")
                if username.strip().lower() == admin["username"] and not enabled:
                    raise ValueError("You cannot disable your own admin account.")
                set_user_enabled(username, enabled, admin["username"])
            except (ValueError, KeyError) as error:
                self.reply_json(400, {"error": str(error)})
                return
            self.reply_json(200, {"message": "User status updated."})
            return

        if self.path == "/api/courses":
            account = self.require_account()
            if not account:
                return
            try:
                saved = save_shared_course(
                    account["username"], request_data.get("courseId", ""),
                    request_data.get("name", ""), request_data.get("url", ""),
                )
            except ValueError as error:
                self.reply_json(400, {"error": str(error)})
                return
            self.reply_json(201, saved)
            return

        if self.path == "/api/courses/use":
            account = self.require_account()
            if not account:
                return
            mark_shared_course_used(
                account["username"], request_data.get("courseId", ""),
                str(request_data.get("name") or ""), str(request_data.get("url") or ""),
            )
            self.reply_json(200, {"message": "Course use recorded."})
            return

        bearer = re.fullmatch(r"Bearer ([A-Za-z0-9._~+/-]+=*)", self.headers.get("Authorization", ""))
        if not bearer:
            self.reply_json(400, {"error": "Enter a valid bearer token."})
            return
        account = self.require_account()
        if not account:
            return
        try:
            course_id = request_data["courseId"]
            if type(course_id) is not int or course_id < 1:
                raise ValueError
            if self.path == "/api/automate-course" and request_data.get("confirm") is not True:
                self.reply_json(400, {"error": "Confirm the course automation in the browser first."})
                return
        except (ValueError, KeyError, TypeError):
            self.reply_json(400, {"error": "Choose a valid course ID."})
            return

        if self.path == "/api/automate-course":
            course_name = str(request_data.get("courseName") or f"Course {course_id}")
            course_url = str(request_data.get("courseUrl") or "")
            record_course_event(
                account["username"], course_id, "automation_requested",
                course_name=course_name, course_url=course_url,
            )
            job_id = start_automation_job(
                course_id, bearer[1], account["username"], course_name, course_url,
            )
            self.reply_json(202, {
                "message": "Course automation started.",
                "jobId": job_id,
            })
            return

        try:
            course_name = str(request_data.get("courseName") or f"Course {course_id}")
            course_url = str(request_data.get("courseUrl") or "")
            record_course_event(
                account["username"], course_id, "progress_requested",
                course_name=course_name, course_url=course_url,
            )
            status, payload = fetch_course_progress(course_id, bearer[1])
        except (urllib.error.URLError, TimeoutError) as error:
            self.reply_json(502, {"error": lms_connection_error(error)})
            return
        if not 200 <= status < 300:
            messages = {401: "The LMS rejected the bearer token.", 403: "The LMS denied access to this course."}
            message = messages.get(status, f"The LMS returned HTTP {status}.")
            self.reply_json(status if status in messages else 502, {"error": message})
            return
        try:
            progress = json.loads(payload)
        except ValueError:
            self.reply_json(502, {"error": "The LMS did not return course progress as JSON."})
            return
        record_course_event(
            account["username"], course_id, "progress_loaded",
            course_name=course_name, course_url=course_url,
        )
        self.reply_json(200, progress)

    def log_message(self, format, *args):
        pass


def serve() -> int:
    auth_db()
    recover_interrupted_jobs()
    with ThreadingHTTPServer((WEB_BIND_HOST, WEB_PORT), CourseProgressHandler) as server:
        print(f"Open {WEB_ORIGIN} in your browser.", flush=True)
        if account_count() == 0:
            print("No accounts exist. Stop the server and run --init-admin first.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read LMS course progress or complete a course and request its certificate."
    )
    parser.add_argument("course_id", type=int, nargs="?")
    parser.add_argument("--web", action="store_true", help="Open the form through a local Python server")
    parser.add_argument(
        "--port", type=int, default=DEFAULT_WEB_PORT,
        help=f"Local web-server port (default: {DEFAULT_WEB_PORT})",
    )
    parser.add_argument(
        "--host", default=DEFAULT_WEB_BIND_HOST,
        help=f"Web-server bind host (default: {DEFAULT_WEB_BIND_HOST})",
    )
    parser.add_argument("--init-admin", action="store_true", help="Create the first local admin account")
    parser.add_argument(
        "--automate", action="store_true",
        help="finish activities, submit the quiz, and request a certificate",
    )
    parser.add_argument("--token", help="Bearer token (prefer --token-file or the prompt)")
    parser.add_argument("--token-file", type=Path, help="Read the bearer token from a local file")
    parser.add_argument("--out", type=Path, default=Path("."), help="Directory for the certificate PDF")
    parser.add_argument(
        "--yes", action="store_true",
        help="confirm the write operations without an interactive prompt",
    )
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.init_admin:
        if args.course_id is not None or args.web:
            parser.error("--init-admin cannot be combined with a course ID or --web")
        username = input("Admin username: ").strip()
        password = getpass.getpass("Admin password (10+ characters): ")
        confirmation = getpass.getpass("Repeat admin password: ")
        if password != confirmation:
            parser.exit(1, "Passwords do not match.\n")
        try:
            create_account(username, password, "admin")
        except ValueError as error:
            parser.exit(1, f"Could not create admin: {error}\n")
        print(f"Admin account created: {normalise_username(username)}")
        return 0
    if args.web:
        if args.course_id is not None or args.automate:
            parser.error("--web cannot be combined with a course ID or --automate")
        global WEB_BIND_HOST, WEB_PORT, WEB_HOST, WEB_ORIGIN
        WEB_BIND_HOST = args.host
        WEB_PORT = args.port
        WEB_HOST = f"{WEB_BIND_HOST}:{WEB_PORT}"
        WEB_ORIGIN = f"http://{WEB_HOST}"
        return serve()
    if args.course_id is None:
        parser.error("supply a course_id or use --web")
    if args.course_id < 1:
        parser.error("course_id must be a positive integer")

    if args.automate:
        if not args.yes:
            answer = input(
                "This will modify course progress, submit quiz answers, and request a certificate. "
                "Continue? [y/N] "
            ).strip().lower()
            if answer not in {"y", "yes"}:
                print("Cancelled.")
                return 0
        try:
            if args.token and args.token_file:
                parser.error("choose --token or --token-file, not both")
            if args.token:
                token = args.token.strip()
            elif args.token_file:
                token = args.token_file.read_text(encoding="utf-8").strip()
            else:
                token = prompt_bearer_token()
            if not token:
                raise ValueError("Bearer token cannot be empty.")
            return automate_course(args.course_id, token, args.out)
        except (OSError, ValueError, AutomationError, urllib.error.URLError, TimeoutError) as error:
            parser.exit(1, f"Automation failed: {error}\n")

    try:
        token = args.token.strip() if args.token else prompt_bearer_token()
    except ValueError as error:
        parser.exit(1, f"{error}\n")

    try:
        status, payload = fetch_course_progress(args.course_id, token)
    except (urllib.error.URLError, TimeoutError) as error:
        parser.exit(1, f"{lms_connection_error(error)}\n")

    print(f"HTTP {status}")
    if status == 401:
        parser.exit(1, "The LMS rejected the token. Try a fresh token from your account.\n")
    if status == 403:
        parser.exit(1, "The LMS denied access to this course.\n")
    if not 200 <= status < 300:
        return 1

    try:
        progress = json.loads(payload)
    except (ValueError, UnicodeError):
        parser.exit(1, "The LMS did not return course progress as JSON.\n")
    print(json.dumps(progress, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
