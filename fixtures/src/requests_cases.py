"""عميل API تجريبي كامل يستخدم requests ضد خادم HTTP محلي حتمي.

A complete, realistic requests-based API client exercised against a local
in-process HTTP server.  No external network is touched and every printed
line is deterministic: no ports, dates or timings appear in the output.
"""

import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import requests
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import HTTPError, MissingSchema, Timeout

# --------------------------------------------------------------------------
# ثوابت التطبيق / Application constants
# --------------------------------------------------------------------------

APP_NAME_AR = "عميل واجهة البرمجة التجريبي"
APP_NAME_EN = "Requests Fixture API Client"
APP_VERSION = "1.4.2"
BUILD_CHANNEL = "stable"
DEFAULT_LANGUAGE = "ar"
SUPPORTED_LANGUAGES = ("ar", "en", "fr")
DEFAULT_TIMEOUT_SECONDS = 5.0
CONNECT_TIMEOUT_SECONDS = 2.0
READ_TIMEOUT_SECONDS = 4.0
MAX_RETRIES = 3
RETRY_BACKOFF_FACTOR = 0.5
PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
API_KEY = "fixture-api-key-12345"
SESSION_COOKIE_NAME = "session_id"
SESSION_COOKIE_VALUE = "sess-abc-98765"
AUTH_TOKEN = "token-xyz-456"
USER_AGENT = "RequestsFixture/1.4.2 (Python; local-test)"
ACCEPT_HEADER = "application/json"
CONTENT_TYPE_JSON = "application/json; charset=utf-8"
CONTENT_TYPE_TEXT = "text/plain; charset=utf-8"
CUSTOM_HEADER_NAME = "X-Fixture-Client"
CUSTOM_HEADER_VALUE = "nuitka-fixture"
REQUEST_ID_HEADER = "X-Request-Id"
REQUEST_ID_VALUE = "req-0001-fixture"

ENDPOINTS = {
    "status": "/api/status",
    "users": "/api/users",
    "login": "/api/login",
    "profile": "/api/profile",
    "text": "/api/text",
    "headers": "/api/headers",
    "echo_form": "/api/echo-form",
    "redirect": "/api/redirect",
    "missing": "/api/missing-resource",
    "broken": "/api/broken",
}

STATUS_LABELS_AR = {
    200: "ناجح",
    201: "تم الإنشاء",
    302: "إعادة توجيه",
    400: "طلب غير صالح",
    401: "غير مصرّح",
    403: "ممنوع",
    404: "غير موجود",
    500: "خطأ داخلي في الخادم",
    503: "الخدمة غير متاحة",
}

STATUS_LABELS_EN = {
    200: "OK",
    201: "Created",
    302: "Found",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    500: "Internal Server Error",
    503: "Service Unavailable",
}

MESSAGES = {
    "ar": {
        "welcome": "مرحباً بك في عميل واجهة البرمجة",
        "starting": "جارٍ بدء الاتصال بالخادم المحلي",
        "connected": "تم الاتصال بالخادم بنجاح",
        "fetching_users": "جارٍ جلب قائمة المستخدمين",
        "users_loaded": "تم تحميل المستخدمين",
        "creating_user": "جارٍ إنشاء مستخدم جديد",
        "user_created": "تم إنشاء المستخدم بنجاح",
        "logging_in": "جارٍ تسجيل الدخول",
        "login_ok": "تم تسجيل الدخول بنجاح",
        "profile_loaded": "تم تحميل الملف الشخصي",
        "goodbye": "انتهت الجلسة، إلى اللقاء",
        "error_prefix": "حدث خطأ",
        "retry_hint": "يمكنك إعادة المحاولة لاحقاً",
        "empty_result": "لا توجد نتائج مطابقة",
        "search_hint": "جرّب كلمات بحث مختلفة",
    },
    "en": {
        "welcome": "Welcome to the API client",
        "starting": "Starting connection to the local server",
        "connected": "Connected to the server successfully",
        "fetching_users": "Fetching the user list",
        "users_loaded": "Users loaded",
        "creating_user": "Creating a new user",
        "user_created": "User created successfully",
        "logging_in": "Logging in",
        "login_ok": "Logged in successfully",
        "profile_loaded": "Profile loaded",
        "goodbye": "Session finished, goodbye",
        "error_prefix": "An error occurred",
        "retry_hint": "You can retry later",
        "empty_result": "No matching results",
        "search_hint": "Try different search terms",
    },
}

ERROR_MESSAGES_AR = {
    "unauthorized": "بيانات الاعتماد غير صحيحة أو منتهية",
    "not_found": "المورد المطلوب غير موجود على الخادم",
    "server_error": "واجه الخادم مشكلة داخلية غير متوقعة",
    "connection_failed": "تعذّر الاتصال بالخادم، تحقق من الشبكة",
    "timeout": "انتهت مهلة الانتظار دون استجابة",
    "invalid_url": "عنوان الرابط غير صالح",
    "invalid_json": "استجابة الخادم ليست JSON صالحاً",
    "unknown": "خطأ غير معروف، راجع السجلات",
}

ERROR_MESSAGES_EN = {
    "unauthorized": "Credentials are invalid or expired",
    "not_found": "The requested resource does not exist",
    "server_error": "The server hit an unexpected internal problem",
    "connection_failed": "Could not connect to the server",
    "timeout": "The request timed out waiting for a response",
    "invalid_url": "The URL is invalid",
    "invalid_json": "The server response is not valid JSON",
    "unknown": "Unknown error, check the logs",
}

SAMPLE_USERS = [
    {"id": 1, "name_ar": "أحمد الحراني", "name_en": "Ahmed Alharrani",
     "email": "ahmed@example.com", "role": "admin", "active": True},
    {"id": 2, "name_ar": "سارة العتيبي", "name_en": "Sara Alotaibi",
     "email": "sara@example.com", "role": "editor", "active": True},
    {"id": 3, "name_ar": "خالد المنصور", "name_en": "Khaled Almansour",
     "email": "khaled@example.com", "role": "viewer", "active": False},
    {"id": 4, "name_ar": "نورة القحطاني", "name_en": "Noura Alqahtani",
     "email": "noura@example.com", "role": "editor", "active": True},
]

FEATURE_FLAGS = {
    "enable_cookies": True,
    "enable_redirects": True,
    "verify_tls": False,
    "log_requests": False,
    "cache_responses": False,
}

DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": ACCEPT_HEADER,
    "Accept-Language": "ar,en;q=0.8",
    CUSTOM_HEADER_NAME: CUSTOM_HEADER_VALUE,
    REQUEST_ID_HEADER: REQUEST_ID_VALUE,
}

ROLES_AR = {"admin": "مدير النظام", "editor": "محرر", "viewer": "مشاهد"}
ROLES_EN = {"admin": "Administrator", "editor": "Editor", "viewer": "Viewer"}
GREETING_TEXT = "أهلاً وسهلاً بكم في الخادم المحلي التجريبي"
PLAIN_TEXT_BODY = "هذا نص عادي من الخادم\nSecond line in English\nسطر ثالث بالعربية"
SERVER_BANNER = "LocalFixtureServer/2.0"
JSON_KEYS = ("id", "name_ar", "name_en", "email", "role", "active")
RETRYABLE_STATUS_CODES = (429, 500, 502, 503, 504)
MAGIC_NUMBERS = [3, 7, 11, 13, 17, 19, 23]
RATIOS = (0.25, 0.5, 0.75, 1.0)
RAW_MARKER = b"\x00\x01fixture-marker\xff"


# --------------------------------------------------------------------------
# الاستثناءات / Exceptions
# --------------------------------------------------------------------------

class ApiError(Exception):
    """خطأ عام من واجهة البرمجة / Generic API error."""

    error_key = "unknown"

    def __init__(self, status_code, detail_ar="", detail_en=""):
        self.status_code = status_code
        self.detail_ar = detail_ar or ERROR_MESSAGES_AR[self.error_key]
        self.detail_en = detail_en or ERROR_MESSAGES_EN[self.error_key]
        super().__init__(self.detail_en)

    def describe(self, language="ar"):
        if language == "ar":
            return "خطأ %s: %s" % (self.status_code, self.detail_ar)
        return "Error %s: %s" % (self.status_code, self.detail_en)

    def __str__(self):
        return "%s [%s] %s" % (type(self).__name__, self.status_code, self.detail_en)


class AuthError(ApiError):
    """خطأ مصادقة / Authentication failure."""

    error_key = "unauthorized"


class NotFoundError(ApiError):
    """المورد غير موجود / Resource not found."""

    error_key = "not_found"


class ServerError(ApiError):
    """خطأ من جهة الخادم / Server-side failure."""

    error_key = "server_error"


class ConnectionFailedError(ApiError):
    """فشل الاتصال / Connection failure."""

    error_key = "connection_failed"

    def __init__(self, detail_ar="", detail_en=""):
        super().__init__(0, detail_ar, detail_en)


# --------------------------------------------------------------------------
# الإعدادات والسجلات / Configuration and records
# --------------------------------------------------------------------------

@dataclass
class ClientConfig:
    """إعدادات عميل API / API client configuration."""

    base_url: str
    language: str = DEFAULT_LANGUAGE
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    max_retries: int = MAX_RETRIES
    api_key: str = API_KEY
    user_agent: str = USER_AGENT
    extra_headers: dict = field(default_factory=dict)

    def headers(self):
        merged = dict(DEFAULT_HEADERS)
        merged["User-Agent"] = self.user_agent
        merged["X-Api-Key"] = self.api_key
        merged.update(self.extra_headers)
        return merged

    def describe(self):
        return "config(lang=%s, timeout=%s, retries=%s)" % (
            self.language, self.timeout, self.max_retries)


@dataclass
class UserRecord:
    """سجل مستخدم واحد / One user record."""

    user_id: int
    name_ar: str
    name_en: str
    email: str
    role: str
    active: bool

    @classmethod
    def from_dict(cls, data):
        return cls(
            user_id=int(data["id"]),
            name_ar=data["name_ar"],
            name_en=data["name_en"],
            email=data["email"],
            role=data["role"],
            active=bool(data["active"]),
        )

    @property
    def display_name(self):
        return "%s / %s" % (self.name_ar, self.name_en)

    @property
    def is_admin(self):
        return self.role == "admin"

    def role_label(self, language="ar"):
        table = ROLES_AR if language == "ar" else ROLES_EN
        return table.get(self.role, self.role)

    def summary(self, language="ar"):
        state = "نشط" if self.active else "موقوف"
        if language != "ar":
            state = "active" if self.active else "disabled"
        return "#%s %s <%s> [%s/%s]" % (
            self.user_id, self.display_name, self.email,
            self.role_label(language), state)


class RetryPolicy:
    """سياسة إعادة المحاولة / Retry policy with deterministic delays."""

    def __init__(self, max_retries=MAX_RETRIES, backoff=RETRY_BACKOFF_FACTOR):
        self.max_retries = max_retries
        self.backoff = backoff

    def should_retry(self, status_code, attempt):
        if attempt >= self.max_retries:
            return False
        return status_code in RETRYABLE_STATUS_CODES

    def delay_for(self, attempt):
        return round(self.backoff * (2 ** attempt), 3)

    def describe(self, language="ar"):
        if language == "ar":
            return "إعادة محاولة حتى %s مرات بعامل تراجع %s" % (
                self.max_retries, self.backoff)
        return "retry up to %s times with backoff %s" % (
            self.max_retries, self.backoff)


class MessageCatalog:
    """كتالوج رسائل الواجهة / UI message catalog."""

    def __init__(self, messages=None):
        self.messages = messages or MESSAGES

    def get(self, language, key):
        table = self.messages.get(language) or self.messages["en"]
        return table.get(key, key)

    def languages(self):
        return sorted(self.messages.keys())

    def keys(self, language="ar"):
        return sorted(self.messages.get(language, {}).keys())


# --------------------------------------------------------------------------
# الخادم المحلي / Local fixture server
# --------------------------------------------------------------------------

class FixtureHandler(BaseHTTPRequestHandler):
    """معالج طلبات الخادم المحلي / Local fixture request handler."""

    server_version = SERVER_BANNER
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", CONTENT_TYPE_JSON)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Fixture", "requests-cases")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, status, text):
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", CONTENT_TYPE_TEXT)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Fixture", "requests-cases")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    def _read_form(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8") if length else ""
        parsed = parse_qs(raw)
        return {key: values[0] for key, values in parsed.items()}

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        if path == ENDPOINTS["status"]:
            self._send_json(200, {
                "status": "ok",
                "message_ar": "الخادم يعمل بشكل طبيعي",
                "message_en": "Server is healthy",
                "version": APP_VERSION,
                "channel": BUILD_CHANNEL,
                "users_count": len(SAMPLE_USERS),
            })
        elif path == ENDPOINTS["users"]:
            language = params.get("lang", "ar")
            page = int(params.get("page", "1"))
            active_only = params.get("active", "0") == "1"
            users = [u for u in SAMPLE_USERS if u["active"] or not active_only]
            self._send_json(200, {
                "lang": language,
                "page": page,
                "page_size": PAGE_SIZE,
                "total": len(users),
                "users": users,
                "label_ar": "قائمة المستخدمين",
                "label_en": "User list",
            })
        elif path == ENDPOINTS["profile"]:
            cookie = self.headers.get("Cookie", "")
            api_key = self.headers.get("X-Api-Key", "")
            if SESSION_COOKIE_VALUE in cookie and api_key == API_KEY:
                self._send_json(200, {
                    "id": 1,
                    "name_ar": "أحمد الحراني",
                    "name_en": "Ahmed Alharrani",
                    "email": "ahmed@example.com",
                    "role": "admin",
                    "active": True,
                    "greeting_ar": GREETING_TEXT,
                    "greeting_en": "Welcome to your profile",
                })
            else:
                self._send_json(401, {
                    "error": "unauthorized",
                    "message_ar": ERROR_MESSAGES_AR["unauthorized"],
                    "message_en": ERROR_MESSAGES_EN["unauthorized"],
                })
        elif path == ENDPOINTS["text"]:
            self._send_text(200, PLAIN_TEXT_BODY)
        elif path == ENDPOINTS["headers"]:
            self._send_json(200, {
                "user_agent": self.headers.get("User-Agent", ""),
                "accept_language": self.headers.get("Accept-Language", ""),
                "custom": self.headers.get(CUSTOM_HEADER_NAME, ""),
                "request_id": self.headers.get(REQUEST_ID_HEADER, ""),
                "echo_label_ar": "ترويسات الطلب المستلمة",
                "echo_label_en": "Received request headers",
            })
        elif path == ENDPOINTS["redirect"]:
            self.send_response(302)
            self.send_header("Location", ENDPOINTS["status"])
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == ENDPOINTS["missing"]:
            self._send_json(404, {
                "error": "not_found",
                "message_ar": ERROR_MESSAGES_AR["not_found"],
                "message_en": ERROR_MESSAGES_EN["not_found"],
                "path": path,
            })
        elif path == ENDPOINTS["broken"]:
            self._send_json(500, {
                "error": "server_error",
                "message_ar": ERROR_MESSAGES_AR["server_error"],
                "message_en": ERROR_MESSAGES_EN["server_error"],
                "trace_id": "trace-fixture-001",
            })
        else:
            self._send_json(404, {"error": "unknown_route", "path": path})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == ENDPOINTS["users"]:
            data = self._read_json()
            created = {
                "id": 101,
                "name_ar": data.get("name_ar", "بدون اسم"),
                "name_en": data.get("name_en", "Unnamed"),
                "email": data.get("email", ""),
                "role": data.get("role", "viewer"),
                "active": True,
                "message_ar": MESSAGES["ar"]["user_created"],
                "message_en": MESSAGES["en"]["user_created"],
            }
            self._send_json(201, created)
        elif path == ENDPOINTS["login"]:
            data = self._read_json()
            if data.get("username") == "ahmed" and data.get("password") == "secret-123":
                cookie = "%s=%s; Path=/; HttpOnly" % (
                    SESSION_COOKIE_NAME, SESSION_COOKIE_VALUE)
                self._send_json(200, {
                    "token": AUTH_TOKEN,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "message_ar": MESSAGES["ar"]["login_ok"],
                    "message_en": MESSAGES["en"]["login_ok"],
                }, extra_headers={"Set-Cookie": cookie})
            else:
                self._send_json(401, {
                    "error": "unauthorized",
                    "message_ar": "اسم المستخدم أو كلمة المرور غير صحيحة",
                    "message_en": "Wrong username or password",
                })
        elif path == ENDPOINTS["echo_form"]:
            form = self._read_form()
            self._send_json(200, {
                "received": form,
                "label_ar": "بيانات النموذج المستلمة",
                "label_en": "Received form data",
            })
        else:
            self._send_json(404, {"error": "unknown_route", "path": path})


def start_fixture_server():
    """بدء خادم محلي على منفذ حر / Start the local server on a free port."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    return server, "http://%s:%s" % (host, port)


# --------------------------------------------------------------------------
# عميل API الرئيسي / Main API client
# --------------------------------------------------------------------------

class ApiClient:
    """عميل واجهة البرمجة الرئيسي / Main API client built on requests.Session."""

    def __init__(self, config):
        self.config = config
        self.session = requests.Session()
        self.session.headers.update(config.headers())
        self.retry_policy = RetryPolicy(max_retries=config.max_retries)
        self.catalog = MessageCatalog()
        self.request_count = 0
        self.last_status = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def __repr__(self):
        return "ApiClient(lang=%s, requests=%s)" % (
            self.config.language, self.request_count)

    def close(self):
        self.session.close()

    def _url(self, endpoint_key):
        return self.config.base_url + ENDPOINTS[endpoint_key]

    def _raise_for_status(self, response):
        self.last_status = response.status_code
        if response.status_code < 400:
            return
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        detail_ar = payload.get("message_ar", "")
        detail_en = payload.get("message_en", "")
        if response.status_code == 401:
            raise AuthError(response.status_code, detail_ar, detail_en)
        if response.status_code == 404:
            raise NotFoundError(response.status_code, detail_ar, detail_en)
        if response.status_code >= 500:
            raise ServerError(response.status_code, detail_ar, detail_en)
        raise ApiError(response.status_code, detail_ar, detail_en)

    def _request(self, method, endpoint_key, **kwargs):
        kwargs.setdefault("timeout", self.config.timeout)
        self.request_count += 1
        try:
            response = self.session.request(method, self._url(endpoint_key), **kwargs)
        except RequestsConnectionError:
            raise ConnectionFailedError()
        except Timeout:
            raise ConnectionFailedError(
                ERROR_MESSAGES_AR["timeout"], ERROR_MESSAGES_EN["timeout"])
        self._raise_for_status(response)
        return response

    def get_status(self):
        response = self._request("GET", "status")
        return response.status_code, response.json()

    def list_users(self, language="ar", page=1, active_only=False):
        params = {"lang": language, "page": page,
                  "active": "1" if active_only else "0"}
        response = self._request("GET", "users", params=params)
        payload = response.json()
        users = [UserRecord.from_dict(item) for item in payload["users"]]
        return payload, users

    def create_user(self, name_ar, name_en, email, role="viewer"):
        body = {"name_ar": name_ar, "name_en": name_en,
                "email": email, "role": role}
        response = self._request("POST", "users", json=body)
        return response.status_code, response.json()

    def login(self, username, password):
        body = {"username": username, "password": password}
        response = self._request("POST", "login", json=body)
        return response.json()

    def get_profile(self):
        response = self._request("GET", "profile")
        return UserRecord.from_dict(response.json()), response.json()

    def get_plain_text(self):
        response = self._request("GET", "text")
        return response.headers.get("Content-Type", ""), response.text

    def echo_headers(self):
        response = self._request("GET", "headers")
        return response.json()

    def submit_form(self, fields):
        response = self._request("POST", "echo_form", data=fields)
        return response.json()

    def follow_redirect(self):
        response = self._request("GET", "redirect", allow_redirects=True)
        return response.status_code, len(response.history), response.json()

    def fetch_missing(self):
        return self._request("GET", "missing")

    def fetch_broken(self):
        return self._request("GET", "broken")

    def session_cookie(self):
        return self.session.cookies.get(SESSION_COOKIE_NAME)


# --------------------------------------------------------------------------
# دوال مساعدة / Helper functions
# --------------------------------------------------------------------------

def classify_status(status_code, language="ar"):
    table = STATUS_LABELS_AR if language == "ar" else STATUS_LABELS_EN
    label = table.get(status_code, "حالة غير معروفة" if language == "ar"
                      else "Unknown status")
    return "%s %s" % (status_code, label)


def mask_token(token, visible=4):
    if len(token) <= visible:
        return "*" * len(token)
    return token[:visible] + "*" * (len(token) - visible)


def format_user_line(user, language="ar"):
    return user.summary(language)


def summarize_users(users, language="ar"):
    active = [u for u in users if u.active]
    admins = [u for u in users if u.is_admin]
    if language == "ar":
        return "المجموع %s، النشطون %s، المديرون %s" % (
            len(users), len(active), len(admins))
    return "total %s, active %s, admins %s" % (
        len(users), len(active), len(admins))


def build_query_label(language, page, active_only):
    state_ar = "النشطون فقط" if active_only else "الكل"
    state_en = "active only" if active_only else "all"
    return "lang=%s page=%s filter=%s/%s" % (language, page, state_ar, state_en)


def validate_email(email):
    if "@" not in email or "." not in email.split("@")[-1]:
        return False, "بريد إلكتروني غير صالح / invalid email"
    return True, "بريد إلكتروني صالح / valid email"


def dump_json(payload):
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def closed_port_url():
    """عنوان منفذ مغلق لاختبار فشل الاتصال / URL of a closed local port."""
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return "http://127.0.0.1:%s" % port


# --------------------------------------------------------------------------
# نقطة الدخول / Entry point
# --------------------------------------------------------------------------

def main():
    catalog = MessageCatalog()
    print(APP_NAME_AR)
    print(APP_NAME_EN)
    print("الإصدار / version:", APP_VERSION, BUILD_CHANNEL)
    print(catalog.get("ar", "welcome"))
    print(catalog.get("en", "welcome"))
    print("لغات الكتالوج / catalog languages:", ",".join(catalog.languages()))

    server, base_url = start_fixture_server()
    try:
        config = ClientConfig(base_url=base_url, language="ar")
        print(config.describe())
        with ApiClient(config) as client:
            print(catalog.get("ar", "starting"))
            status_code, status = client.get_status()
            print(catalog.get("ar", "connected"))
            print("status:", classify_status(status_code, "ar"),
                  "|", classify_status(status_code, "en"))
            print("server message:", status["message_ar"], "/", status["message_en"])
            print("users_count:", status["users_count"])

            print(catalog.get("ar", "fetching_users"))
            payload, users = client.list_users(language="ar", page=1, active_only=True)
            print(build_query_label("ar", 1, True))
            print(catalog.get("ar", "users_loaded") + ":", payload["total"],
                  payload["label_ar"], "/", payload["label_en"])
            for user in users:
                print("user:", format_user_line(user, "ar"))
            print(summarize_users(users, "ar"))
            print(summarize_users(users, "en"))

            print(catalog.get("ar", "creating_user"))
            created_code, created = client.create_user(
                "ليان الشمري", "Layan Alshammari", "layan@example.com", role="editor")
            print("created:", classify_status(created_code, "ar"),
                  created["id"], created["name_ar"], "/", created["name_en"],
                  created["message_ar"])
            ok, note = validate_email(created["email"])
            print("email check:", ok, note)

            print(catalog.get("ar", "logging_in"))
            login = client.login("ahmed", "secret-123")
            print(catalog.get("ar", "login_ok") + ":", login["message_en"],
                  "token:", mask_token(login["token"]),
                  "type:", login["token_type"], "expires:", login["expires_in"])
            print("cookie:", SESSION_COOKIE_NAME, "=", client.session_cookie())

            profile, profile_raw = client.get_profile()
            print(catalog.get("ar", "profile_loaded") + ":", profile.summary("ar"))
            print("greeting:", profile_raw["greeting_ar"], "/", profile_raw["greeting_en"])

            content_type, text = client.get_plain_text()
            print("text content-type:", content_type)
            for line in text.splitlines():
                print("text line:", line)

            headers = client.echo_headers()
            print("headers label:", headers["echo_label_ar"], "/", headers["echo_label_en"])
            print("echoed user-agent:", headers["user_agent"])
            print("echoed custom:", headers["custom"],
                  "request-id:", headers["request_id"],
                  "accept-language:", headers["accept_language"])

            form = client.submit_form({
                "title_ar": "عنوان تجريبي",
                "title_en": "Fixture title",
                "category": "تقارير",
                "priority": "high",
            })
            print("form label:", form["label_ar"], "/", form["label_en"])
            print("form received:", dump_json(form["received"]))

            final_code, hops, redirected = client.follow_redirect()
            print("redirect:", classify_status(final_code, "en"),
                  "hops:", hops, "status:", redirected["status"])

            try:
                client.fetch_missing()
            except NotFoundError as exc:
                print("caught:", exc.describe("ar"))
                print("caught:", exc.describe("en"))
            try:
                client.fetch_broken()
            except ServerError as exc:
                print("caught:", str(exc))
                print("retryable:", client.retry_policy.should_retry(500, 0),
                      "delay:", client.retry_policy.delay_for(1))
            print(client.retry_policy.describe("ar"))
            print(client.retry_policy.describe("en"))
            print(repr(client))

        bad_config = ClientConfig(base_url=closed_port_url(), timeout=2.0)
        dead_client = ApiClient(bad_config)
        try:
            dead_client.get_status()
        except ConnectionFailedError as exc:
            print("connection error:", exc.describe("ar"))
            print("connection error:", exc.describe("en"))
        finally:
            dead_client.close()

        try:
            requests.get("example.invalid/path", timeout=2.0)
        except MissingSchema:
            print("invalid url:", ERROR_MESSAGES_AR["invalid_url"],
                  "/", ERROR_MESSAGES_EN["invalid_url"])
        except HTTPError:
            print("http error:", ERROR_MESSAGES_EN["unknown"])

        print("features:", dump_json(FEATURE_FLAGS))
        print("magic:", MAGIC_NUMBERS, "ratios:", RATIOS)
        print(catalog.get("ar", "goodbye"))
        print(catalog.get("en", "goodbye"))
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
