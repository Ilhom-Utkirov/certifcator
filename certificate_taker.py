#!/usr/bin/env python3
"""Read LMS progress or complete a course and request its certificate.

Read-only progress check:
    python3 certificate_taker.py COURSE_ID

Write operations (activities, quiz, certificate):
    python3 certificate_taker.py COURSE_ID --automate --token-file token.txt --yes
"""
import argparse
import contextlib
import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import secrets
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
WEB_PORT = 8765
WEB_HOST = f"127.0.0.1:{WEB_PORT}"
WEB_ORIGIN = f"http://{WEB_HOST}"
AUTOMATION_JOBS = {}
AUTOMATION_JOBS_LOCK = threading.Lock()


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


def start_automation_job(course_id: int, token: str) -> str:
    """Start browser automation in a background thread and return its local job ID."""
    job_id = secrets.token_urlsafe(18)
    with AUTOMATION_JOBS_LOCK:
        AUTOMATION_JOBS[job_id] = {"status": "queued", "output": ""}

    def worker():
        output = io.StringIO()
        with AUTOMATION_JOBS_LOCK:
            AUTOMATION_JOBS[job_id]["status"] = "running"
        try:
            with contextlib.redirect_stdout(output):
                automate_course(course_id, token, Path(__file__).resolve().parent)
        except (OSError, AutomationError, urllib.error.URLError, TimeoutError) as error:
            state = {"status": "failed", "error": str(error), "output": output.getvalue()}
        else:
            state = {"status": "completed", "output": output.getvalue()}
            certificate_path = Path(__file__).resolve().parent / f"sertifikat_{course_id}.pdf"
            if certificate_path.is_file():
                state["certificateUrl"] = f"/api/certificate?courseId={course_id}"
        with AUTOMATION_JOBS_LOCK:
            AUTOMATION_JOBS[job_id] = state

    threading.Thread(target=worker, name=f"automation-{job_id}", daemon=True).start()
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

    def reply(self, status: int, body: bytes, content_type: str):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def reply_json(self, status: int, data):
        self.reply(status, json.dumps(data).encode(), "application/json")

    def do_GET(self):
        if self.headers.get("Host") != WEB_HOST:
            self.reply_json(404, {"error": "Page not found."})
            return
        parsed = urllib.parse.urlsplit(self.path)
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
            self.reply_json(200, job)
            return
        if parsed.path == "/api/certificate":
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
        if parsed.path != "/":
            self.reply_json(404, {"error": "Page not found."})
            return
        page = Path(__file__).resolve().parent / "site" / "index.html"
        self.reply(200, page.read_bytes(), "text/html; charset=utf-8")

    def do_POST(self):
        if self.path not in {"/api/course-progress", "/api/automate-course"}:
            self.reply_json(404, {"error": "Page not found."})
            return
        if self.headers.get("Host") != WEB_HOST or self.headers.get("Origin") != WEB_ORIGIN:
            self.reply_json(403, {"error": "Open the HTML from the local Python server."})
            return

        bearer = re.fullmatch(r"Bearer ([A-Za-z0-9._~+/-]+=*)", self.headers.get("Authorization", ""))
        if not bearer:
            self.reply_json(400, {"error": "Enter a valid bearer token."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096 or self.headers.get_content_type() != "application/json":
                raise ValueError
            request_data = json.loads(self.rfile.read(length))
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
            job_id = start_automation_job(course_id, bearer[1])
            self.reply_json(202, {
                "message": "Course automation started.",
                "jobId": job_id,
            })
            return

        try:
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
        self.reply_json(200, progress)

    def log_message(self, format, *args):
        pass


def serve() -> int:
    with ThreadingHTTPServer(("127.0.0.1", WEB_PORT), CourseProgressHandler) as server:
        print(f"Open {WEB_ORIGIN} in your browser.", flush=True)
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
    if args.web:
        if args.course_id is not None or args.automate:
            parser.error("--web cannot be combined with a course ID or --automate")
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
