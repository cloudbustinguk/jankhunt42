#!/usr/bin/env python3
"""`jankhunt42 app`: a self-hosted GitHub App that reviews every pull request (standard library only).

Each organisation registers its own App and runs it on its own machine. On every pull request, and every push to
one, it fetches the base and head commits, runs `jankhunt42 review --base <merge-base> --json` on them, and writes
back a check run on the head commit (with annotations on the lines the pull request adds) and one summary comment
that it edits in place.

What it never does: run anything from the repository (nothing is checked out; the review reads git objects), put a
token in a URL, an argument list or a log, follow a redirect with a token, or contact a host other than the
configured API and its git host. Every string that comes from GitHub or the repository is data: it is escaped before
it reaches markdown, passed to programs as one argument never through a shell, and checked before it names a path.
"""
from __future__ import annotations

import base64
import calendar
import contextlib
import hashlib
import hmac
import html
import http.client
import http.server
import json
import os
import queue
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

try:
    import fcntl
except ImportError:                     # no POSIX file locks: one process per App folder there
    fcntl = None  # type: ignore[assignment]

import jh_core
from jh_core import SEV_RANK, SEVERITIES, VERSION, run_git, sev_at_least
from jh_render import stopped_text

HERE = os.path.dirname(os.path.realpath(__file__))
CLI = os.path.join(HERE, "jankhunt42")

USER_AGENT = "jankhunt42-app/%s" % VERSION
API_VERSION = "2022-11-28"
CHECK_NAME = "jankhunt42"
MARKER = "<!-- jankhunt42:summary -->"
PERMISSIONS = {"checks": "write", "pull_requests": "write", "contents": "read", "metadata": "read"}
EVENTS = ["pull_request", "pull_request_review", "check_run", "check_suite"]
PR_ACTIONS = ("opened", "synchronize", "reopened", "ready_for_review")
REVIEW_ACTIONS = ("submitted", "edited", "dismissed")   # a review that may accept findings, or no longer does
ANNOTATIONS_PER_REQUEST = 50              # the Checks API takes at most 50 annotations in one request
TEXT_LIMIT = 65535                        # check run summary and issue comment, counted here in UTF-8 bytes (never
                                          # more than the characters GitHub counts)
WEBHOOK_BODY_LIMIT = 2 * 1024 * 1024      # a pull request event is far smaller; anything larger is refused unread
API_BODY_LIMIT = 32 * 1024 * 1024
MAX_PAGES = 100
MAX_WAIT = 3600                           # the longest back-off honoured for one request, in seconds
ERROR_ATTEMPTS = 3                        # a head whose review could not run is tried this many times, then left
LOGO_URL = "https://raw.githubusercontent.com/cloudbustinguk/jankhunt42/v%s/assets/jankhunt42.png" % VERSION
DEFAULT_WEB = "https://github.com"
CONFIG_FILE = "app.json"
KEY_FILE = "private-key.pem"
SECRET_FILE = "webhook-secret"
USE_CRYPTOGRAPHY = True                   # tests switch this off to exercise the openssl signer

_REPO_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}", re.ASCII)
_OWNER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", re.ASCII)
_SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", re.ASCII)
_LOGIN_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", re.ASCII)
_FINGERPRINT_RE = re.compile(r"[0-9a-f]{16}", re.ASCII)
# a line of its own in a review's text: `jankhunt42 accept` and the names of the findings it accepts (a quoted line,
# starting with >, is not one)
_ACCEPT_LINE_RE = re.compile(r"(?im)^[ \t]*/?jankhunt42[ \t]+accept((?:[ \t]+[0-9a-f]{16})+)[ \t]*$", re.ASCII)
ACCEPT_FROM = ("write", "admin", "none")
AUTHOR_BYPASS = ("admin", "none")
_DELIVERY_RE = re.compile(r"[0-9A-Za-z-]{8,72}", re.ASCII)
_CODE_RE = re.compile(r"[A-Za-z0-9_-]{1,200}", re.ASCII)
_RULE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9/_.-]{0,79}", re.ASCII)

REVIEW_DEFAULTS: Dict[str, Any] = {
    "fail_on": "major", "min_severity": "minor", "include_unverified": False, "include_explained": False,
    "include_withdrawn": False, "ignore_rules": [], "rulesets": [], "exclude": [], "review_timeout": 900,
    "fetch_timeout": 600, "max_annotations": 1000, "images": True, "logo_url": "",
    "honour_ignore_comments": False, "accept_from": "write", "author_bypass": "admin", "max_repo_mb": 2048, "max_changed_files": 3000, "max_added_lines": 200000,
}
NO_INLINE_IGNORE = "--no-inline-ignore"


class AppError(Exception):
    pass


class ApiError(AppError):
    def __init__(self, status: int, message: str):
        super().__init__("GitHub API %s: %s" % (status or "unreachable", message))
        self.status = status


class ReviewFailed(AppError):
    """The review could not run: the check run is completed as neutral, with this reason."""


class TooLarge(ReviewFailed):
    """Over one of the operator's size limits: refused before anything is fetched, and not tried again for that head."""

    def __init__(self, reason: str, limit: str):
        super().__init__(reason)
        self.limit = limit


# ---------------------------------------------------------------------------------------------------------------
# Log: one line per event, secrets replaced before anything is written
# ---------------------------------------------------------------------------------------------------------------

class Log:
    def __init__(self, stream: Any = None):
        self.stream = stream if stream is not None else sys.stderr
        self._secrets: List[str] = []
        self._lock = threading.Lock()

    def secret(self, value: str) -> None:
        """Remember a secret so no log line, and no text sent to GitHub, can carry it."""
        if not value or len(value) < 8:
            return
        with self._lock:
            for form in (value, base64.b64encode(("x-access-token:%s" % value).encode()).decode("ascii")):
                if form not in self._secrets:
                    self._secrets.append(form)
            del self._secrets[:-128]

    def scrub(self, text: object) -> str:
        text = str(text)
        for value in list(self._secrets):
            text = text.replace(value, "[redacted]")
        return text

    def __call__(self, message: object) -> None:
        line = "jankhunt42 app: %s\n" % jh_core.safe_text(self.scrub(message))
        with self._lock:
            try:
                self.stream.write(line)
                self.stream.flush()
            except (OSError, ValueError):
                pass


# ---------------------------------------------------------------------------------------------------------------
# Configuration: one folder, private files
# ---------------------------------------------------------------------------------------------------------------

def default_config_dir() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "jankhunt42-app")


def _loopback(host: Optional[str]) -> bool:
    return host in ("127.0.0.1", "::1", "localhost")


def check_url(url: str, what: str) -> str:
    """An https base URL (plain http only on this machine), without credentials, query or fragment."""
    parts = urllib.parse.urlsplit(str(url or ""))
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password \
            or parts.query or parts.fragment or any(c in str(url) for c in " \"'<>\\"):
        raise AppError("%s is not a plain https address: %s" % (what, jh_core.safe_text(url)))
    if parts.scheme == "http" and not _loopback(parts.hostname):
        raise AppError("%s must use https (plain http is accepted only on this machine)" % what)
    return str(url).rstrip("/")


def api_url_for(web_url: str) -> str:
    """The REST API base of a GitHub host: api.github.com for github.com, /api/v3 on a GitHub Enterprise Server."""
    host = urllib.parse.urlsplit(web_url).hostname
    return "https://api.github.com" if host == "github.com" else web_url + "/api/v3"


def _private_ok(path: str) -> Optional[str]:
    """Why a secret file is not private to this account, or None."""
    try:
        st = os.stat(path)
    except OSError as exc:
        return "cannot be read (%s)" % (exc.strerror or exc)
    if not stat.S_ISREG(st.st_mode):
        return "is not a regular file"
    if os.name != "nt":
        if st.st_mode & 0o077:
            return "can be read by other accounts (mode %o): chmod 600 it" % (st.st_mode & 0o777)
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return "belongs to another account"
    return None


def write_private(path: str, data: bytes, exclusive: bool = False) -> None:
    """Write a file only this account can read (0600), replacing it in one step unless `exclusive`."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    if exclusive:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return
    tmp = os.path.join(folder, ".%s.%d.%s.tmp" % (os.path.basename(path), os.getpid(), secrets.token_hex(4)))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Config:
    def __init__(self, folder: str, data: Dict[str, Any]):
        self.folder = folder
        self.data = data
        self.web_url = check_url(data.get("web_url") or DEFAULT_WEB, "web_url")
        self.api_url = check_url(data.get("api_url") or api_url_for(self.web_url), "api_url")
        self.git_url = self.web_url                  # a repository is fetched from <web_url>/<owner>/<name>.git
        app_id = data.get("app_id")
        self.app_id = app_id if type(app_id) is int and app_id > 0 else None
        slug = data.get("slug")
        self.slug = slug if isinstance(slug, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", slug) else None
        self.key_path = os.path.join(folder, KEY_FILE)
        self.secret_path = os.path.join(folder, SECRET_FILE)
        self.state_dir = os.path.join(folder, "state")
        self.review = review_options(data.get("review") or {})

    @classmethod
    def load(cls, folder: str, need_key: bool = True) -> "Config":
        path = os.path.join(folder, CONFIG_FILE)
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            raise AppError("no App configured in %s: run `jankhunt42 app register` first" % folder)
        except (OSError, ValueError) as exc:
            raise AppError("cannot read %s: %s" % (path, exc))
        if not isinstance(data, dict):
            raise AppError("%s does not hold a JSON object" % path)
        config = cls(folder, data)
        if need_key:
            if config.app_id is None:
                raise AppError("%s has no app_id: finish `jankhunt42 app register --code CODE`" % path)
            why = _private_ok(config.key_path)
            if why:
                raise AppError("the App's private key %s %s" % (config.key_path, why))
            if not signer_available():
                raise AppError("no RSA signer: install the Python cryptography package or the openssl command")
        return config

    def webhook_secret(self) -> bytes:
        why = _private_ok(self.secret_path)
        if why:
            raise AppError("the webhook secret %s %s; serve needs one (set the same value in the App's settings)"
                           % (self.secret_path, why))
        with open(self.secret_path, "rb") as fh:
            value = fh.read().strip()
        if len(value) < 16:
            raise AppError("the webhook secret in %s is shorter than 16 characters" % self.secret_path)
        return value


def review_options(given: Dict[str, Any], overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The operator's review settings, checked: any value of the wrong kind stops the App with a reason."""
    out = dict(REVIEW_DEFAULTS)
    for key, value in list((given or {}).items()) + list((overrides or {}).items()):
        if value is None:
            continue
        if key not in REVIEW_DEFAULTS:
            raise AppError("unknown review setting %r" % key)
        out[key] = value
    for key in ("fail_on", "min_severity"):
        if out[key] not in SEVERITIES:
            raise AppError("review setting %s must be one of %s" % (key, ", ".join(SEVERITIES)))
    for key in ("include_unverified", "include_explained", "include_withdrawn", "images", "honour_ignore_comments"):
        if not isinstance(out[key], bool):
            raise AppError("review setting %s must be true or false" % key)
    if out["accept_from"] not in ACCEPT_FROM:
        raise AppError("review setting accept_from must be one of %s" % ", ".join(ACCEPT_FROM))
    if out["author_bypass"] not in AUTHOR_BYPASS:
        raise AppError("review setting author_bypass must be one of %s" % ", ".join(AUTHOR_BYPASS))
    for key in ("review_timeout", "fetch_timeout", "max_annotations", "max_repo_mb", "max_changed_files",
                "max_added_lines"):
        if type(out[key]) is not int or out[key] < 1:
            raise AppError("review setting %s must be a whole number above 0" % key)
    for key in ("ignore_rules", "rulesets", "exclude"):
        if not isinstance(out[key], list) or not all(isinstance(v, str) and v for v in out[key]):
            raise AppError("review setting %s must be a list of strings" % key)
    for rule in out["ignore_rules"]:
        if not _RULE_RE.fullmatch(rule):
            raise AppError("ignore_rules holds an odd rule id: %s" % jh_core.safe_text(rule))
    for path in out["rulesets"]:
        if not os.path.isabs(path) or not os.path.isfile(path):
            raise AppError("a ruleset must be an absolute path to a file on this machine: %s" % jh_core.safe_text(path))
    if out["logo_url"]:
        out["logo_url"] = check_logo(out["logo_url"])
    return out


def check_logo(url: str) -> str:
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::\d{1,5})?/[A-Za-z0-9._~/%+-]{0,400}", str(url), re.ASCII):
        raise AppError("--logo-url must be a plain https address of an image")
    return str(url)


# ---------------------------------------------------------------------------------------------------------------
# The App's JWT (RS256): the cryptography package when present, otherwise `openssl dgst -sign`; never hand-made RSA
# ---------------------------------------------------------------------------------------------------------------

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _cryptography() -> Optional[Tuple[Any, Any, Any]]:
    if not USE_CRYPTOGRAPHY:
        return None
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except Exception:                    # absent, or broken: the openssl command signs instead
        return None
    return hashes, serialization, padding


def signer_available() -> bool:
    return _cryptography() is not None or shutil.which("openssl") is not None


def sign_rs256(key_path: str, data: bytes) -> bytes:
    lib = _cryptography()
    if lib is not None:
        hashes, serialization, padding = lib
        with open(key_path, "rb") as fh:
            key = serialization.load_pem_private_key(fh.read(), password=None)
        if not hasattr(key, "sign") or getattr(key, "key_size", 0) < 2048:
            raise AppError("the App's private key is not an RSA key of 2048 bits or more")
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    openssl = shutil.which("openssl")
    if not openssl:
        raise AppError("no RSA signer: install the Python cryptography package or the openssl command")
    # the key's path is an argument; the key itself and the signed text never are
    proc = subprocess.run([openssl, "dgst", "-sha256", "-sign", key_path], input=data, capture_output=True,
                          timeout=30)
    if proc.returncode != 0 or not proc.stdout:
        raise AppError("openssl could not sign with the App's private key")
    return proc.stdout


def make_jwt(app_id: int, key_path: str, now: Optional[float] = None) -> str:
    """A JWT for the App: issued a minute in the past (clock drift), valid for ten minutes in all."""
    now = int(time.time() if now is None else now)
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64url(json.dumps({"iat": now - 60, "exp": now + 540, "iss": app_id}, separators=(",", ":")).encode())
    signing_input = header + "." + payload
    return signing_input + "." + b64url(sign_rs256(key_path, signing_input.encode("ascii")))


# ---------------------------------------------------------------------------------------------------------------
# GitHub REST client
# ---------------------------------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):   # noqa: D401
        return None                       # a redirect is an error: a token never follows one anywhere


def _read_capped(resp: Any, limit: int = API_BODY_LIMIT) -> bytes:
    raw = resp.read(limit + 1)
    if len(raw) > limit:
        raise ApiError(0, "a response larger than %d bytes was refused" % limit)
    return raw


def _next_link(link: str) -> Optional[str]:
    for part in (link or "").split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
        if m:
            return m.group(1)
    return None


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


class GitHub:
    MAX_ATTEMPTS = 4

    def __init__(self, config: Config, log: Log, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time, timeout: int = 30):
        self.api = config.api_url
        self.app_id = config.app_id
        self.key_path = config.key_path
        self.log = log
        self.sleep = sleep
        self.clock = clock
        self.timeout = timeout
        self.opener = urllib.request.build_opener(_NoRedirect)
        self._jwt: Tuple[str, float] = ("", 0.0)
        self._tokens: Dict[int, Tuple[str, float]] = {}
        self._etags: Dict[str, Tuple[str, Any, str]] = {}
        self._lock = threading.RLock()

    # -- credentials (memory only) ----------------------------------------------------------------------------
    def jwt(self) -> str:
        with self._lock:
            token, made = self._jwt
            now = self.clock()
            if token and now - made < 300:
                return token
            if self.app_id is None:
                raise AppError("no app_id configured")
            token = make_jwt(self.app_id, self.key_path, now)
            self.log.secret(token)
            self._jwt = (token, now)
            return token

    def installation_token(self, installation: int) -> str:
        """An installation token, kept in memory and replaced five minutes before it expires."""
        with self._lock:
            cached = self._tokens.get(installation)
            if cached and cached[1] - self.clock() > 300:
                return cached[0]
            value, _ = self.call("POST", "/app/installations/%d/access_tokens" % installation, "app")
            token = value.get("token") if isinstance(value, dict) else None
            if not isinstance(token, str) or not re.fullmatch(r"[\x21-\x7e]{8,1024}", token):
                raise ApiError(0, "the installation token response held no usable token")
            self.log.secret(token)
            try:
                expires = calendar.timegm(time.strptime(str(value.get("expires_at")), "%Y-%m-%dT%H:%M:%SZ"))
            except (TypeError, ValueError):
                expires = self.clock() + 3000
            self._tokens[installation] = (token, float(expires))
            return token

    # -- requests ---------------------------------------------------------------------------------------------
    def _url(self, path: str) -> str:
        if path.startswith(self.api + "/"):
            return path
        if not path.startswith("/"):
            raise AppError("an API path must start with /")
        return self.api + path

    def _shown(self, url: str) -> str:
        return url[len(self.api):] if url.startswith(self.api) else url

    def _send(self, req: urllib.request.Request) -> Tuple[int, Any, bytes]:
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                return resp.status, resp.headers, _read_capped(resp)
        except urllib.error.HTTPError as exc:
            try:
                raw = _read_capped(exc)
            except (ApiError, OSError, http.client.HTTPException):
                raw = b""
            finally:
                exc.close()
            return exc.code, exc.headers, raw
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
            reason = getattr(exc, "reason", exc)
            raise ApiError(0, "cannot reach %s: %s" % (urllib.parse.urlsplit(self.api).netloc, reason))

    def _wait_for(self, status: int, headers: Any, raw: bytes) -> Optional[int]:
        """Seconds to wait before trying again when GitHub asks for it; None for any other answer."""
        if status not in (403, 429) or headers is None:
            return None
        retry = (headers.get("Retry-After") or "").strip()
        if retry.isdigit():
            return min(max(int(retry), 1), MAX_WAIT)
        reset = (headers.get("X-RateLimit-Reset") or "").strip()
        if (headers.get("X-RateLimit-Remaining") or "").strip() == "0" and reset.isdigit():
            return min(max(int(reset) - int(self.clock()) + 1, 1), MAX_WAIT)
        if status == 429 or b"secondary rate limit" in raw.lower():
            return 60                     # no header to go by: wait a minute, as GitHub's guidance asks
        return None

    @staticmethod
    def _message(raw: bytes) -> str:
        try:
            value = json.loads(raw)
            message = value.get("message") if isinstance(value, dict) else None
        except ValueError:
            message = None
        return jh_core.trim(jh_core.safe_text(message or raw[:200].decode("utf-8", "replace") or "no message"), 200)

    def call(self, method: str, path: str, auth: Optional[str], installation: Optional[int] = None,
             body: Any = None, conditional: bool = False) -> Tuple[Any, Dict[str, str]]:
        url = self._url(path)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        cached = self._etags.get(url) if conditional and method == "GET" else None
        for attempt in range(self.MAX_ATTEMPTS):
            headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT,
                       "X-GitHub-Api-Version": API_VERSION}
            if auth == "app":
                headers["Authorization"] = "Bearer " + self.jwt()
            elif auth == "installation":
                if installation is None:
                    raise AppError("an installation call needs an installation id")
                headers["Authorization"] = "token " + self.installation_token(installation)
            if data is not None:
                headers["Content-Type"] = "application/json"
            if cached:
                headers["If-None-Match"] = cached[0]
            status, response_headers, raw = self._send(urllib.request.Request(url, data=data, method=method,
                                                                              headers=headers))
            if status == 304 and cached:
                return cached[1], {"Link": cached[2], "status": "304"}
            wait = self._wait_for(status, response_headers, raw)
            if wait is not None:
                if attempt + 1 >= self.MAX_ATTEMPTS:
                    raise ApiError(status, "still rate limited after %d attempts; gave up" % self.MAX_ATTEMPTS)
                self.log("GitHub asked to slow down (%d) on %s %s: waiting %d s"
                         % (status, method, self._shown(url).split("?")[0], wait))
                self.sleep(wait)
                continue
            if not 200 <= status < 300:
                raise ApiError(status, self._message(raw))
            try:
                value = json.loads(raw) if raw.strip() else None
            except ValueError:
                raise ApiError(status, "the response was not JSON")
            link = (response_headers.get("Link") if response_headers is not None else "") or ""
            etag = response_headers.get("ETag") if response_headers is not None else None
            if conditional and method == "GET" and etag:
                self._etags[url] = (etag, value, link)
            return value, {"Link": link, "status": str(status)}
        raise ApiError(0, "no attempt made")

    def pages(self, path: str, auth: Optional[str], installation: Optional[int] = None, key: Optional[str] = None,
              conditional: bool = False) -> List[Dict[str, Any]]:
        """Every item of a listing, following its next links, which must stay on the API."""
        out: List[Dict[str, Any]] = []
        url = path
        for _ in range(MAX_PAGES):
            value, meta = self.call("GET", url, auth, installation, conditional=conditional)
            items = value.get(key) if key and isinstance(value, dict) else value
            if not isinstance(items, list):
                raise ApiError(0, "a listing was not a list")
            out.extend(item for item in items if isinstance(item, dict))
            nxt = _next_link(meta.get("Link", ""))
            if not nxt:
                return out
            if not nxt.startswith(self.api + "/"):
                raise ApiError(0, "a next page outside the API was refused")
            url = nxt
        self.log("listing %s stopped after %d pages" % (self._shown(self._url(path)).split("?")[0], MAX_PAGES))
        return out


# ---------------------------------------------------------------------------------------------------------------
# State: heads reviewed and webhook deliveries seen, kept across restarts
# ---------------------------------------------------------------------------------------------------------------

class State:
    """Kept in one file that `poll`, `serve` and `review-once` may share: each read and each change re-reads it under
    a lock on state.lock, so one process never writes back an older copy over another's change."""
    KEEP_DELIVERIES = 5000

    def __init__(self, folder: str):
        self.folder = folder
        self.path = os.path.join(folder, "state.json")
        self.lock_path = os.path.join(folder, "state.lock")
        self._lock = threading.Lock()
        os.makedirs(folder, mode=0o700, exist_ok=True)
        self.reviewed: Dict[str, Dict[str, Any]] = {}
        self.deliveries: List[str] = []
        self._seen: set = set()
        with self._locked():
            pass

    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            data = {}
        reviewed = data.get("reviewed") if isinstance(data, dict) else None
        deliveries = data.get("deliveries") if isinstance(data, dict) else None
        self.reviewed = reviewed if isinstance(reviewed, dict) else {}
        self.deliveries = [d for d in deliveries if isinstance(d, str)] if isinstance(deliveries, list) else []
        self._seen = set(self.deliveries)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        with self._lock:
            fd = None
            if fcntl is not None:
                fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                self._load()
                yield
            finally:
                if fd is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    os.close(fd)

    def _save(self) -> None:
        write_private(self.path, json.dumps({"reviewed": self.reviewed, "deliveries": self.deliveries},
                                            sort_keys=True).encode("utf-8"))

    def done(self, key: str, head: str) -> bool:
        """Whether this head needs no more review: reviewed, or tried as often as allowed."""
        with self._locked():
            entry = self.reviewed.get(key)
            if not isinstance(entry, dict) or entry.get("head") != head:
                return False
            return bool(entry.get("done")) or int(entry.get("attempts") or 0) >= ERROR_ATTEMPTS

    def mark(self, key: str, head: str, done: bool, accept: Optional[Dict[str, Any]] = None) -> None:
        """`accept`, when given, keeps whether findings could still be accepted in a review and a digest of the
        acceptances the review saw, so a later poll can tell when they change."""
        with self._locked():
            entry = self.reviewed.get(key) if isinstance(self.reviewed.get(key), dict) else {}
            attempts = int(entry.get("attempts") or 0) + 1 if entry.get("head") == head else 1
            self.reviewed[key] = {"head": head, "done": done, "attempts": attempts}
            if accept:
                self.reviewed[key]["accept"] = accept
            self._save()

    def accept_state(self, key: str, head: str) -> Dict[str, Any]:
        """What mark kept about acceptances for this head, or {}."""
        with self._locked():
            entry = self.reviewed.get(key)
            if not isinstance(entry, dict) or entry.get("head") != head or not isinstance(entry.get("accept"), dict):
                return {}
            return dict(entry["accept"])

    def seen(self, delivery: str) -> bool:
        """True when this delivery came before; otherwise remember it."""
        with self._locked():
            if delivery in self._seen:
                return True
            self._seen.add(delivery)
            self.deliveries.append(delivery)
            if len(self.deliveries) > self.KEEP_DELIVERIES:
                for old in self.deliveries[:-self.KEEP_DELIVERIES]:
                    self._seen.discard(old)
                del self.deliveries[:-self.KEEP_DELIVERIES]
            self._save()
            return False


# ---------------------------------------------------------------------------------------------------------------
# Fetch and review: git through the scanner's guard, the review as its own process
# ---------------------------------------------------------------------------------------------------------------

_KEEP_GIT_ENV = {"GIT_OPTIONAL_LOCKS", "GIT_TERMINAL_PROMPT", "GIT_PAGER", "GIT_NO_LAZY_FETCH", "GIT_ALLOW_PROTOCOL",
                 "GIT_CONFIG_COUNT"}


def _git_env(extra: Sequence[Tuple[str, str]] = ()) -> Dict[str, str]:
    """The guard's environment (jh_core.git_env) with every other GIT_* variable dropped (no traces that print
    headers, no inherited GIT_DIR) and the machine's and account's git settings left unread."""
    env = {k: v for k, v in jh_core.git_env(extra).items()
           if not k.startswith("GIT_") or k in _KEEP_GIT_ENV or k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TRACE_REDACT="1")
    return env


def _git_options(scheme: Optional[str] = None) -> List[str]:
    """The guard's command-line settings; a fetch allows one transport and follows no redirect."""
    opts: List[str] = []
    for kv in jh_core._GIT_SAFE_CONFIG:
        if not kv.startswith("protocol.allow="):
            opts += ["-c", kv]
    opts += ["-c", "protocol.allow=never"]
    if scheme:
        opts += ["-c", "protocol.%s.allow=always" % scheme, "-c", "http.followRedirects=false",
                 "-c", "http.sslVerify=true"]
    return opts


def _review_env() -> Dict[str, str]:
    """The review process gets a small environment: no token, no GitHub variable, nothing it does not need."""
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "USERPROFILE")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update(PYTHONDONTWRITEBYTECODE="1", NO_COLOR="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    return env


def _git_fresh(args: List[str], env: Dict[str, str], timeout: int) -> "subprocess.CompletedProcess[str]":
    """git on the folder the App has just made, for the two commands jh_core.run_git cannot run: `init`, before there
    is a repository, and the `fetch`, which needs a transport and the token in its environment (run_git allows no
    transport and takes no environment). The folder holds no configuration but what `git init` wrote, nothing is
    checked out, and the caller passes the same safe settings (_git_options) and the cleaned environment (_git_env).
    Every other git command on it goes through run_git."""
    return subprocess.run(["git"] + args, env=env, capture_output=True, text=True, errors="replace", timeout=timeout,
                          stdin=subprocess.DEVNULL)


def _first_line(text: str, log: Log) -> str:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return jh_core.trim(jh_core.safe_text(log.scrub(lines[-1] if lines else "no message")), 300)


_REVIEW_TAKES: Dict[str, bool] = {}


def review_takes(flag: str) -> bool:
    """Whether the review this App runs takes a switch: read once from its help, so an App beside an older release
    still runs, and says what it could not do."""
    if flag not in _REVIEW_TAKES:
        try:
            proc = subprocess.run([sys.executable, "-I", "-B", CLI, "review", "--help"], env=_review_env(),
                                  capture_output=True, text=True, errors="replace", timeout=60,
                                  stdin=subprocess.DEVNULL)
            _REVIEW_TAKES[flag] = proc.returncode == 0 and bool(
                re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(flag), proc.stdout))
        except (OSError, subprocess.TimeoutExpired):
            _REVIEW_TAKES[flag] = False
    return _REVIEW_TAKES[flag]


class Fetcher:
    def __init__(self, config: Config, options: Dict[str, Any], log: Log):
        self.git_url = config.git_url
        self.options = options
        self.log = log

    def repo_url(self, repo: str) -> str:
        if not _REPO_RE.fullmatch(repo) or repo.split("/")[1] in (".", ".."):
            raise ReviewFailed("an odd repository name was refused")
        return "%s/%s.git" % (self.git_url, repo)

    def review(self, repo: str, base: str, head: str, token: str, size_bytes: int = 0) -> Tuple[Dict[str, Any], str]:
        """(the review's JSON report, the merge base) for head against base; raises ReviewFailed. size_bytes is the
        repository's size as GitHub states it: the work folder must have twice that free before anything is fetched."""
        if not (_SHA_RE.fullmatch(base) and _SHA_RE.fullmatch(head)):
            raise ReviewFailed("an odd commit id was refused")
        work = tempfile.mkdtemp(prefix="jh-app-")
        try:
            free = shutil.disk_usage(work).free
            if free < 2 * size_bytes:
                raise ReviewFailed("the work folder has %s MB free; fetching this repository (%s MB) needs at least "
                                   "twice its size, %s MB" % (_mb(free), _mb(size_bytes), _mb(2 * size_bytes)))
            repo_dir = os.path.join(work, "repo")
            self._init(repo_dir, head)
            self._fetch(repo_dir, repo, base, head, token)
            # nothing is checked out: HEAD names the head commit and the review reads files from git objects, so no
            # file of the pull request is ever written to disk
            proc = run_git(["git", "-C", repo_dir, "update-ref", "--no-deref", "HEAD", head], capture_output=True,
                           text=True, errors="replace", timeout=60)
            if proc.returncode != 0:
                raise ReviewFailed("the head commit could not be named: %s" % _first_line(proc.stderr, self.log))
            merge_base = self._merge_base(repo_dir, base, head)
            return self._run_review(work, repo_dir, merge_base), merge_base
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _init(self, repo_dir: str, head: str) -> None:
        fmt = ["--object-format=sha256"] if len(head) == 64 else []
        try:
            proc = _git_fresh(_git_options() + ["init", "-q"] + fmt + [repo_dir], _git_env(), 60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ReviewFailed("git init failed: %s" % jh_core.safe_text(exc))
        if proc.returncode != 0:
            raise ReviewFailed("git init failed: %s" % _first_line(proc.stderr, self.log))

    def _fetch(self, repo_dir: str, repo: str, base: str, head: str, token: str) -> None:
        url = self.repo_url(repo)
        scheme = urllib.parse.urlsplit(url).scheme
        auth = base64.b64encode(("x-access-token:%s" % token).encode("utf-8")).decode("ascii")
        header = ("http.%s.extraHeader" % url, "Authorization: Basic " + auth)
        opts = _git_options(scheme)
        env = _git_env([header])          # the token travels in the environment, never in argv
        env["GIT_ALLOW_PROTOCOL"] = scheme
        args = ["-C", repo_dir] + opts + ["fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", url,
                                          "+%s:refs/jankhunt42/base" % base, "+%s:refs/jankhunt42/head" % head]
        timeout = self.options["fetch_timeout"]
        try:
            proc = _git_fresh(args, env, timeout)
        except subprocess.TimeoutExpired:
            raise ReviewFailed("fetching the commits took longer than %d s" % timeout)
        except OSError as exc:
            raise ReviewFailed("git could not be started: %s" % exc)
        if proc.returncode != 0:
            raise ReviewFailed("the pull request's commits could not be fetched: %s" % _first_line(proc.stderr, self.log))

    def _merge_base(self, repo_dir: str, base: str, head: str) -> str:
        proc = run_git(["git", "-C", repo_dir, "merge-base", base, head], capture_output=True, text=True,
                       errors="replace", timeout=120)
        value = proc.stdout.strip()
        if proc.returncode == 1 and not value:
            raise ReviewFailed("the pull request has no commit in common with its base branch")
        if proc.returncode != 0 or not _SHA_RE.fullmatch(value):
            raise ReviewFailed("the merge base could not be found: %s" % _first_line(proc.stderr, self.log))
        return value

    def review_command(self, repo_dir: str, merge_base: str) -> List[str]:
        o = self.options
        cmd = [sys.executable, "-I", "-B", CLI, "review", repo_dir, "--base", merge_base, "--json", "--no-progress",
               "--fail-on", o["fail_on"], "--min-severity", o["min_severity"]]
        cmd += ["--ignore-rule=" + r for r in o["ignore_rules"]]
        cmd += ["--ruleset=" + p for p in o["rulesets"]]
        cmd += ["--exclude=" + g for g in o["exclude"]]
        if o["include_unverified"]:
            cmd.append("--include-unverified")
        if o["include_explained"]:
            cmd.append("--include-explained")
        if review_takes(NO_INLINE_IGNORE):
            cmd.append(NO_INLINE_IGNORE)          # ignore comments the pull request adds are listed, never obeyed here
        return cmd

    def _run_review(self, work: str, repo_dir: str, merge_base: str) -> Dict[str, Any]:
        timeout = self.options["review_timeout"]
        try:
            proc = subprocess.run(self.review_command(repo_dir, merge_base), env=_review_env(), cwd=work,
                                  capture_output=True, text=True, errors="replace", timeout=timeout,
                                  stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise ReviewFailed("the review took longer than %d s" % timeout)
        except OSError as exc:
            raise ReviewFailed("the review could not be started: %s" % exc)
        if proc.returncode not in (0, 1):
            raise ReviewFailed("the review stopped (exit %d): %s" % (proc.returncode, _first_line(proc.stderr, self.log)))
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            raise ReviewFailed("the review's report could not be read")
        if not isinstance(data, dict) or not isinstance(data.get("review"), dict):
            raise ReviewFailed("the review's report is not in the expected form")
        return data


# ---------------------------------------------------------------------------------------------------------------
# The gate: the same --fail-on rule as the Action; withdrawn readings never decide it unless asked; caps still do
# ---------------------------------------------------------------------------------------------------------------

def _mapping(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _withdrawn(receipt: Dict[str, Any]) -> bool:
    return bool(receipt.get("withdrawn") or _mapping(receipt.get("extra")).get("withdrawn"))


def ignore_comment_line(receipt: Dict[str, Any]) -> Optional[int]:
    """The line of the `jankhunt42: ignore` comment that would hide this finding (0 when the report names no usable
    line), or None when no comment would."""
    mark = _mapping(receipt.get("extra")).get("ignore_comment")
    if not isinstance(mark, dict):
        return None
    line = mark.get("line")
    return line if type(line) is int and 0 < line < 2 ** 31 else 0


ORIGIN_NOTE = {"moved": ", from the base branch with the same code, moved or re-indented by this pull request",
               "changed": ", from the base branch, over code this pull request changes",
               "added": ", added or rewritten by this pull request", "unplaced": ", not placed by the review"}


def ignore_comment_fingerprint(receipt: Dict[str, Any]) -> str:
    """The name the review gives a finding an ignore comment would hide, for accepting it in a pull request; "" when
    there is none or it is not one the review makes (16 lowercase hex digits)."""
    value = _mapping(_mapping(receipt.get("extra")).get("ignore_comment")).get("fingerprint")
    return value if isinstance(value, str) and _FINGERPRINT_RE.fullmatch(value) else ""


class Acceptance(NamedTuple):
    """Who accepted a finding in a review of the pull request. `bypass`: the pull request's own author, whom GitHub
    reports as an admin of the repository, with the operator's author_bypass on; otherwise someone else whom
    accept_from allows."""
    login: str
    bypass: bool = False


def can_accept(options: Dict[str, Any]) -> bool:
    """Whether anyone may accept, in a review, a finding an ignore comment would hide."""
    return options.get("accept_from", "none") != "none" or options.get("author_bypass", "none") != "none"


def accepted_by(receipt: Dict[str, Any], accepted: Optional[Dict[str, Acceptance]]) -> Optional[Acceptance]:
    """Who accepted this finding in the pull request, or None: only a finding an ignore comment would hide, with the
    comment's line placed by the review."""
    name = ignore_comment_fingerprint(receipt)
    if not name or not accepted or not ignore_comment_line(receipt):
        return None
    return accepted.get(name)


def accept_names(text: Any) -> List[str]:
    """The finding names a review's text accepts, in order, each once."""
    out: List[str] = []
    for m in _ACCEPT_LINE_RE.finditer(text if isinstance(text, str) else ""):
        out += [n for n in m.group(1).split() if n not in out]
    return out


def ignore_comment_origin(receipt: Dict[str, Any]) -> str:
    """Where the ignore comment that would hide this finding comes from, as the review marks it:
    "moved"     the base had the same finding, on the same code, under the same comment (`same_on_base`): the pull
                request moved or re-indented it;
    "changed"   the comment's line is not one the pull request adds, but the code under it is new or changed;
    "added"     the pull request adds or rewrites the comment's line;
    "unplaced"  no line, or no word either way (a release whose review does not say).
    None of them silences the gate by itself on a line the pull request adds: a moved line may sit among code that
    feeds it differently, so only the operator's option or an acceptance in a review keeps the finding out."""
    mark = _mapping(receipt.get("extra")).get("ignore_comment")
    if not isinstance(mark, dict) or not ignore_comment_line(receipt):
        return "unplaced"
    if mark.get("same_on_base") is True:
        return "moved"
    added = mark.get("added")
    if added is True:
        return "added"
    return "changed" if added is False and mark.get("same_on_base") is False else "unplaced"


def _mb(size: int) -> str:
    return "{:,}".format(-(-int(size) // (1024 * 1024)))


def new_findings(data: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The review's findings on the lines the pull request adds, most severe first."""
    review = _mapping(_mapping(data).get("review"))
    items = review.get("findings") if isinstance(review.get("findings"), list) else []
    found = [f for f in items if isinstance(f, dict) and f.get("scope") == "new"]
    return sorted(found, key=lambda f: (SEV_RANK.get(str(f.get("severity")), -1), str(f.get("path")),
                                        f.get("line") if type(f.get("line")) is int else 0))


def gate_verdict(data: Dict[str, Any], options: Dict[str, Any],
                 accepted: Optional[Dict[str, Acceptance]] = None) -> Dict[str, Any]:
    """`accepted` maps the names of findings accepted in the pull request (see Reviewer.acceptances) to who did."""
    fail_on = options["fail_on"]
    review = _mapping(data.get("review"))
    counted: List[Dict[str, Any]] = []
    held = Counter()
    for receipt in new_findings(data):
        if not sev_at_least(str(receipt.get("severity")), fail_on):
            continue
        if _withdrawn(receipt) and not options["include_withdrawn"]:
            held["withdrawn"] += 1
            continue
        who = accepted_by(receipt, accepted)     # accepted in the pull request by someone the operator allows
        if who:
            held["ignore_comment_bypassed" if who.bypass else "ignore_comment_accepted"] += 1
            continue
        if ignore_comment_line(receipt) is not None and options["honour_ignore_comments"]:
            held["ignore_comment"] += 1
            continue
        if receipt.get("verification") == "unverified" and not options["include_unverified"]:
            held["unverified"] += 1
            continue
        if receipt.get("author_says") and not options["include_explained"]:
            held["explained"] += 1
            continue
        counted.append(receipt)
    reasons: List[str] = []
    if counted:
        reasons.append("%s on changed lines" % severity_phrase(counted))
    capped = (_mapping(review.get("summary")).get("capped_worst") or _mapping(review.get("set_aside")).get("capped_worst"))
    if isinstance(capped, str) and capped in SEV_RANK and sev_at_least(capped, fail_on):
        reasons.append("findings held back by the review's limits include one at %s" % capped)
    stopped = _mapping(_mapping(review.get("set_aside")).get("checks_failed"))
    if stopped:                              # as review --fail-on: a change that stops a check must not pass by it
        reasons.append(stopped_text(stopped))
    gate = _mapping(review.get("gate"))
    if gate.get("coverage_result") == "fail":
        text = _mapping(_mapping(review.get("coverage")).get("gate")).get("text")
        reasons.append(str(text) if isinstance(text, str) else "coverage of added lines is under the minimum")
    return {"result": "fail" if reasons else "pass", "fail_on": fail_on, "reasons": reasons, "counted": counted,
            "held": dict(held)}


# ---------------------------------------------------------------------------------------------------------------
# Escaping: report and pull-request text reaches markdown only through esc() (the Action's rules)
# ---------------------------------------------------------------------------------------------------------------

UNKNOWN = "❔"
SEVERITY_ICONS = {"blocker": "⛔", "critical": "🔴", "major": "🟠", "minor": "🟡", "info": "🔵"}
LEVELS = {"blocker": "failure", "critical": "failure", "major": "warning", "minor": "notice", "info": "notice"}
_PUNCTUATION = str.maketrans({c: "&#%d;" % ord(c) for c in r"\|`[]*_~!@.:#$"})
_PUNCTUATION.update({ord(c): html.escape(c) for c in "&<>\"'"})
_PUNCTUATION[0x200B] = "&#8203;"
# GitHub rewrites text after it has decoded the entities: @names become mentions, #numbers and GH-numbers links,
# :names: emoji and $...$ maths. A zero-width space in each of those places leaves the rewrite nothing to match.
_REWRITES = re.compile(r"(?<=@)(?=\w)|(?<=#)(?=\d)|(?<=GH-)(?=\d)|(?<=:)(?=[\w+-]+:)|(?=\$)|(?<=\$)", re.I)


def _plain(char: str) -> bool:
    """Printable and not a pictograph: markers come from the App, never from a report or a pull request."""
    return char.isprintable() and not (ord(char) > 0xFF and unicodedata.category(char) in ("So", "Sk"))


def clean(value: Any, limit: int) -> str:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return "—"
    text = str(value)
    clipped = len(text) > limit
    text = " ".join(text[:limit].split())
    text = "".join(c if _plain(c) else "\ufffd" for c in text)
    return (text or "—") + ("…" if clipped else "")


def esc(value: Any, limit: int = 180) -> str:
    return _REWRITES.sub("\u200b", clean(value, limit)).translate(_PUNCTUATION)


def _plain_text(value: Any, limit: int) -> str:
    """Annotation text, which GitHub shows as plain text: control and invisible characters made visible, cut."""
    text = jh_core.safe_text(str(value if value is not None else ""))
    return text if len(text) <= limit else text[:limit - 1] + "…"


def plural(number: int, one: str, many: Optional[str] = None) -> str:
    return "%d %s" % (number, one if number == 1 else many or one + "s")


def severity_counts(findings: Sequence[Dict[str, Any]]) -> Counter:
    return Counter(str(f.get("severity")) if f.get("severity") in SEV_RANK else "unknown" for f in findings)


def severity_phrase(findings: Sequence[Dict[str, Any]]) -> str:
    counts = severity_counts(findings)
    parts = ["%d %s" % (counts[s], s) for s in SEVERITIES if counts[s]]
    if counts["unknown"]:
        parts.append("%d of unknown severity" % counts["unknown"])
    return ", ".join(parts)


def _size(text: str) -> int:
    return len(text.encode("utf-8"))


def _hard_cut(text: str, limit: int) -> str:
    if _size(text) <= limit:
        return text
    note = "\n\n_Cut at GitHub's limit of 65,535 characters for this text._"
    head = text.encode("utf-8")[:limit - _size(note)].decode("utf-8", "ignore")
    return head.rsplit("\n", 1)[0] + note


# ---------------------------------------------------------------------------------------------------------------
# What is posted: one context, three states (pass, fail, error)
# ---------------------------------------------------------------------------------------------------------------

class Context:
    """The pull request and the settings a rendering needs. Every field from GitHub is escaped where it is used."""

    def __init__(self, repo: str, pr: Dict[str, Any], options: Dict[str, Any], web_url: str):
        self.repo = repo
        self.number = int(pr.get("number") or 0)
        self.title = pr.get("title")
        head, base = _mapping(pr.get("head")), _mapping(pr.get("base"))
        self.head_sha = str(head.get("sha") or "")
        self.base_sha = str(base.get("sha") or "")
        self.head_label = head.get("label") or head.get("ref")
        self.base_ref = base.get("ref")
        self.fork = _mapping(head.get("repo")).get("full_name") not in (None, repo)
        self.options = options
        self.web_url = web_url
        self.logo = (options.get("logo_url") or LOGO_URL) if options.get("images", True) else ""
        self.check_url = ""
        self.merge_base = ""
        self.hidden_listed = True        # the review listed what ignore comments would hide (--no-inline-ignore)
        self.accepted: Dict[str, Acceptance] = {}   # finding names accepted in the pull request's reviews, by whom

    def link_ok(self) -> bool:
        return bool(_REPO_RE.fullmatch(self.repo) and _SHA_RE.fullmatch(self.head_sha)
                    and re.fullmatch(r"https?://[A-Za-z0-9.:\[\]-]+(?:/[A-Za-z0-9._~/-]*)?", self.web_url))


def where(ctx: Context, path: Any, line: Any, label: Optional[str] = None) -> str:
    """file:line (or label, already escaped), linked to the file at the head commit when every part checks out."""
    label = label or esc("%s:%s" % (clean(path, 160), clean(line, 10)), 200)
    if not (ctx.link_ok() and isinstance(path, str) and 0 < len(path) <= 512 and path.isprintable()
            and "\\" not in path and not path.startswith("/") and not {"", ".", ".."} & set(path.split("/"))
            and type(line) is int and 0 < line < 2 ** 31):
        return label
    return "[%s](%s/%s/blob/%s/%s#L%d)" % (label, ctx.web_url, ctx.repo, ctx.head_sha,
                                           urllib.parse.quote(path, safe="/"), line)


ASIDE_WORDS = {
    "inline_ignore": "Findings hidden by ignore comments in the code",
    "below_floor": "Findings under the severity floor",
    "capped": "Findings over a per-file or per-rule limit",
    "ignored_rules": "Rules set aside by the operator (not run)",
    "selection": "Review limited to chosen rules or categories",
    "files_excluded": "Files excluded by the operator",
    "files_not_parsed": "Files that could not be parsed",
    "files_by_name": "Files set aside by name (lockfiles, minified, generated)",
    "files_not_read": "Files not read as text (unreadable, binary or empty)",
    "files_too_large": "Files over the size limit",
    "withdrawn": "Withdrawn readings (switched off for noise), counted only",
    "checks_failed": "Files that a check did not read in full (the gate fails on these)",
    "files_read_in_brief": "Files read with narrower limits (the gate passes on these)",
    "files_partly_unreadable": "Files with lines that are no code of their language",
    "files_not_checked_as_code": "Files in a language that no rule reads as code",
    "secrets_called_examples": "Values with a token's shape that are made up of plain words or repeated signs",
}
_NOT_COUNTS = ("limit_bytes", "floor", "source")


def _held(value: Any, depth: int = 0) -> Optional[int]:
    """How many items one set-aside entry holds back, or None when the report gives no number."""
    if type(value) is int:
        return value if value >= 0 else None
    if isinstance(value, (list, tuple)):
        return len(value)
    if isinstance(value, dict) and depth < 3:
        if type(value.get("count")) is int:
            return value["count"]
        known = [n for n in (_held(v, depth + 1) for k, v in list(value.items())[:40] if k not in _NOT_COUNTS)
                 if n is not None]
        return sum(known) if known else None
    return None


def aside_rows(outcome: Dict[str, Any]) -> List[Tuple[str, str]]:
    """(what, how many or why) for everything the review held back, and what the gate did not count."""
    data = outcome.get("data") or {}
    review = _mapping(data.get("review"))
    rows: List[Tuple[str, str]] = []
    for key, value in _mapping(review.get("set_aside")).items():
        if not value or key == "capped_worst":
            continue
        number = _held(value)
        rows.append((esc(ASIDE_WORDS.get(key, key), 90), "not counted" if number is None else str(number)))
    skipped = _mapping(review.get("scope")).get("skipped_files")
    for item in (skipped if isinstance(skipped, list) else [])[:10]:
        item = _mapping(item)
        rows.append(("Changed file skipped: %s" % esc(item.get("path"), 120), esc(item.get("reason"), 100)))
    if isinstance(skipped, list) and len(skipped) > 10:
        rows.append(("More changed files skipped", str(len(skipped) - 10)))
    summary = _mapping(review.get("summary"))
    if type(summary.get("contextual_findings")) is int and summary["contextual_findings"]:
        rows.append(("Findings in the changed hunks but not on added lines (not gated)",
                     str(summary["contextual_findings"])))
    if type(summary.get("unchanged_findings")) is int and summary["unchanged_findings"]:
        rows.append(("Findings on lines this pull request did not change (not shown)",
                     str(summary["unchanged_findings"])))
    verdict = outcome.get("verdict") or {}
    fail_on = esc(verdict.get("fail_on"), 12)
    words = {"unverified": "Unverified leads at or above %s, not counted by the gate (`--include-unverified` "
                           "counts them)" % fail_on,
             "explained": "Findings beside a comment calling them deliberate, not counted by the gate (the comment "
                          "was not checked; `--include-explained` counts them)",
             "withdrawn": "Withdrawn readings at or above %s, not counted by the gate (`--include-withdrawn` "
                          "counts them)" % fail_on,
             "ignore_comment": "Findings at or above %s that an ignore comment would hide on a line this pull request "
                               "adds, not counted because the operator honours such comments (listed under 🙈)"
                               % fail_on,
             "ignore_comment_accepted": "Findings at or above %s hidden by an ignore comment and accepted in a review "
                                        "of this pull request by someone other than its author whom the operator "
                                        "allows, not counted by the gate (listed under 🙈)" % fail_on,
             "ignore_comment_bypassed": "Findings at or above %s hidden by an ignore comment and accepted in a review "
                                        "by the pull request's own author, an admin of the repository: a bypass, not "
                                        "counted by the gate (listed under 🙈)" % fail_on}
    for key, number in sorted(_mapping(verdict.get("held")).items()):
        rows.append((words.get(key, esc(key, 40)), str(number)))
    notes = outcome.get("annotations") or {}
    unsent = int(notes.get("total", 0)) - int(notes.get("sent", 0))
    if unsent > 0:
        rows.append(("Findings not sent as annotations (listed in the findings table and the review's report)",
                     str(unsent)))
    return rows


HIDDEN = "🙈 Hidden by an ignore comment"


def hidden_findings(findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [f for f in findings if ignore_comment_line(f) is not None]


def key_rows(outcome: Dict[str, Any], ctx: Optional[Context] = None) -> List[Tuple[str, str]]:
    if outcome["state"] == "error":
        return [("🔍 findings on changed lines", UNKNOWN + " unavailable: the review did not run")]
    findings = new_findings(outcome.get("data"))
    counts = severity_counts(findings)
    rows = [("%s %s" % (SEVERITY_ICONS[s], s), "%s on changed lines" % plural(counts[s], "finding"))
            for s in SEVERITIES if counts[s]]
    if counts["unknown"]:
        rows.append((UNKNOWN + " unknown severity", "%s on changed lines" % plural(counts["unknown"], "finding")))
    if not findings:
        rows.append(("🔍 findings on changed lines", "none reported by the rules that ran"))
    hidden = hidden_findings(findings)
    honour = bool(ctx and ctx.options.get("honour_ignore_comments"))
    accepted = ctx.accepted if ctx is not None else {}
    by_origin = {o: [f for f in hidden if ignore_comment_origin(f) == o and not accepted_by(f, accepted)]
                 for o in ("moved", "changed", "added", "unplaced")}
    for bypass, label, how in ((False, "🙈 accepted in a review of this pull request", "accepted by %s"),
                               (True, "🙈 bypassed by the author, an admin", "accepted by the pull request's own "
                                "author %s as an admin of the repository")):
        taken = [w for w in (accepted_by(f, accepted) for f in hidden) if w and w.bypass is bypass]
        if taken:
            who = ", ".join("`%s`" % w for w in sorted({w.login for w in taken}))
            rows.append((label, "%s on changed lines; %s, so not counted by the gate"
                         % (plural(len(taken), "finding"), how % who)))
    for origin, label, why in (("moved", "🙈 moved or re-indented under a comment from the base branch",
                                "because the code around it may have changed"),
                               ("changed", "🙈 new code under a comment from the base branch",
                                "because the comment was written for the code that was there before"),
                               ("added", "🙈 hidden by a comment this pull request adds",
                                "because comments a pull request adds do not silence the gate"),
                               ("unplaced", "🙈 hidden by a comment the review cannot place",
                                "because the review cannot say where the comment comes from")):
        if by_origin[origin]:
            rows.append((label, "%s on changed lines; %s" % (
                plural(len(by_origin[origin]), "finding"),
                "not counted by the gate, because the operator honours these comments" if honour else
                "counted like any other, " + why)))
    if not hidden and ctx is not None and not ctx.hidden_listed:
        rows.append(("🙈 hidden by an ignore comment", UNKNOWN + " not listed: this release's review obeys ignore "
                                                             "comments, so findings they hide are only counted "
                                                             "under set aside"))
    review = _mapping(_mapping(outcome.get("data")).get("review"))
    coverage = _mapping(review.get("coverage"))
    if coverage:
        if coverage.get("measured") and type(coverage.get("covered")) is int and type(coverage.get("executable")) is int:
            text = "%d of %d executable added lines ran" % (coverage["covered"], coverage["executable"])
        else:
            text = "nothing to measure"
        rows.append(("📈 coverage of added lines", text))
    imports = review.get("imports")
    if isinstance(imports, list) and imports:
        taken = sum(1 for f in findings if f.get("import"))
        rows.append(("🧩 imported findings", "%s on changed lines, from %s" % (plural(taken, "finding"),
                                                                             plural(len(imports), "file"))))
    aside = aside_rows(outcome)
    rows.append(("🗂️ set aside", "%s, listed below" % plural(len(aside), "entry", "entries") if aside
                 else "none listed by the review"))
    judge = review.get("judge")
    if isinstance(judge, dict):
        rows.append(("🤖 model readings", "a model's reading of the change: not a gate, not evidence"))
    return rows


def header(ctx: Context, outcome: Dict[str, Any]) -> str:
    verdict = {"pass": "✅ gate passed", "fail": "❌ gate failed", "error": "⚠️ review could not run"}[outcome["state"]]
    context = ["pull request #%d" % ctx.number]
    if ctx.title is not None:
        context.append("<b>%s</b>" % esc(ctx.title, 120))
    context.append("%s → %s%s" % (esc(ctx.head_label, 80), esc(ctx.base_ref, 80), " (from a fork)" if ctx.fork else ""))
    if _SHA_RE.fullmatch(ctx.head_sha):
        context.append("commit <code>%s</code>" % ctx.head_sha[:7])
    logo = ('<td width="48"><img src="%s" alt="jankhunt42 logo" width="40" height="40"></td>'
            % html.escape(ctx.logo, quote=True)) if ctx.logo else ""
    return ("<table><tr>%s<td><b>jankhunt42 review</b> · %s<br><sub>%s</sub></td></tr></table>"
            % (logo, verdict, " · ".join(context)))


def _until_accepted(options: Dict[str, Any], it: str) -> str:
    """How a finding an ignore comment would hide can still stay out of the gate, as a clause, or ""."""
    others = options.get("accept_from", "none") != "none"
    own = options.get("author_bypass", "none") != "none"
    if others and own:
        return (" until someone other than the author accepts %s in a review, or the author does as an admin of the "
                "repository (a bypass)" % it)
    if others:
        return " until someone other than the author accepts %s in a review" % it
    if own:
        return " until the author accepts %s in a review as an admin of the repository (a bypass)" % it
    return ""


def banner(outcome: Dict[str, Any], ctx: Optional[Context] = None) -> List[str]:
    if outcome["state"] == "error":
        return ["> [!WARNING]", "> ⚠️ **Review could not run:** %s." % esc(outcome.get("reason"), 300),
                "> The gate has no result for this commit."]
    verdict = outcome["verdict"]
    fail_on = esc(verdict["fail_on"], 12)
    if verdict["result"] == "fail":
        lines = ["> [!CAUTION]", "> ❌ **Gate failed** (fail on %s): %s." % (fail_on, esc(verdict["reasons"][0], 300))]
        lines += ["> Also: %s." % esc(reason, 300) for reason in verdict["reasons"][1:]]
    else:
        lines = ["> [!NOTE]",
                 "> ✅ **Gate passed** (fail on %s): no findings at or above %s on the changed lines in the rules "
                 "that ran." % (fail_on, fail_on)]
    held = _mapping(verdict.get("held"))
    if held:
        lines.append("> Not counted by the gate: %s (listed under set aside)." % ", ".join(
            "%s %s" % (n, {"unverified": "unverified", "explained": "explained", "withdrawn": "withdrawn",
                           "ignore_comment": "hidden by an ignore comment the operator honours",
                           "ignore_comment_accepted": "accepted in a review of this pull request",
                           "ignore_comment_bypassed": "accepted by the pull request's author as an admin (a bypass)"}
            .get(k, k))
            for k, n in sorted(held.items())))
    obeyed = [f for f in verdict.get("counted") or [] if ignore_comment_line(f) is not None]
    if obeyed:
        lines.append("> 🙈 %s an ignore comment on a line this pull request adds, where a comment silences nothing by "
                     "itself, so %s%s (listed under %s)."
                     % ("1 of these findings carries" if len(obeyed) == 1 else
                        "%d of these findings carry" % len(obeyed), "it counts" if len(obeyed) == 1 else "they count",
                        _until_accepted(ctx.options if ctx is not None else {}, "it" if len(obeyed) == 1 else "them"),
                        HIDDEN))
    if verdict["result"] == "pass":
        lines.append("> The review reads the lines this pull request adds with static rules. It runs nothing, so it "
                     "cannot show that the change works or holds no fault.")
    return lines


def _rest_note(outcome: Dict[str, Any], rest: int) -> str:
    """Where the findings a table leaves out can be found, as far as they really are there."""
    notes = outcome.get("annotations") or {}
    total, sent = int(notes.get("total", 0)), int(notes.get("sent", 0))
    if total and sent >= total:
        return "| ➕ | %d more | on their lines | each is annotated on its line; the check run's summary lists them too |" % rest
    return ("| ➕ | %d more | in the check run | its summary lists them as far as it fits; %d of the %d findings are "
            "annotated; the review's report holds every one |" % (rest, sent, total))


def annotation_line(outcome: Dict[str, Any], ctx: Context) -> List[str]:
    notes = outcome.get("annotations") or {}
    total, planned, sent = (int(notes.get(k, 0)) for k in ("total", "planned", "sent"))
    problem = notes.get("problem") or ""
    if outcome["state"] == "error" or not total:
        return []
    rerun = ("`jankhunt42 review . --base %s --json` at commit %s" % (ctx.merge_base, ctx.head_sha[:12])
             if _SHA_RE.fullmatch(ctx.merge_base or "") and _SHA_RE.fullmatch(ctx.head_sha) else "the review's report")
    if problem:
        return ["📍 **Annotations:** %d of %d sent; %s. The rest are listed in the findings table, as far as it fits, "
                "and every one is in %s." % (sent, planned, esc(problem, 200), rerun)]
    if planned < total:
        return ["📍 **Annotations:** %d of %d findings, most severe first (the limit is %d a review). The other %d "
                "are listed in the findings table, as far as it fits, and every one is in %s."
                % (sent, total, ctx.options["max_annotations"], total - planned, rerun)]
    return ["📍 **Annotations:** %s, each on its line in the pull request's files." % plural(sent, "finding")]


def _level(f: Dict[str, Any]) -> str:
    sev = f.get("severity")
    return "%s %s" % (SEVERITY_ICONS[sev], sev) if sev in SEVERITY_ICONS else UNKNOWN + " unknown"


def finding_rows(ctx: Context, findings: Sequence[Dict[str, Any]]) -> List[str]:
    rows = []
    for f in findings:
        title = esc(f.get("title"), 140)
        line = ignore_comment_line(f)
        if line is not None:
            who = accepted_by(f, ctx.accepted)
            title += " · 🙈 ignore comment%s%s%s" % (
                " on line %d" % line if line else "", ORIGIN_NOTE[ignore_comment_origin(f)],
                "" if not who else "; accepted by its author `%s`, an admin, as a bypass" % who.login if who.bypass
                else "; accepted by `%s` in a review" % who.login)
        rows.append("| %s | %s | %s | %s |" % (_level(f), esc(f.get("rule"), 40), where(ctx, f.get("path"), f.get("line")),
                                            title))
    return rows


def hidden_section(ctx: Context, outcome: Dict[str, Any], shown: int = 50) -> List[str]:
    """The findings an ignore comment would hide, each with that comment's line linked and where it comes from."""
    if outcome["state"] == "error":
        return []
    hidden = hidden_findings(new_findings(outcome.get("data")))
    if not hidden:
        return []
    base = "`%s`" % esc(ctx.base_ref, 80) if ctx.base_ref else "the base branch"
    intro = ("`jankhunt42: ignore` comments would hide these findings, each on a line this pull request adds. There "
             "a comment silences nothing by itself: one the pull request adds or rewrites could silence its own review, "
             "an old one over new or changed code was written for other code, and an old one whose line was only moved "
             "or re-indented may now sit among code that feeds it differently. Comments over lines the pull request "
             "does not change are obeyed as before. ")
    honour = ctx.options.get("honour_ignore_comments")
    accept_from = ctx.options.get("accept_from", "none")
    own = ctx.options.get("author_bypass", "none") != "none"
    if honour:
        intro += "The operator honours these comments, so none of these findings counted toward the gate."
    else:
        intro += "So these findings count like any other"
        intro += (", unless someone the operator allows accepts them in a review." if can_accept(ctx.options)
                  else ".")
    rows = ["| Level | Rule | Where | Ignore comment | Comment from | Name |", "|:--|:--|:--|:--|:--|:--|"]
    open_names: List[str] = []
    for f in hidden[:shown]:
        line = ignore_comment_line(f)
        comment = where(ctx, f.get("path"), line, "line %d" % line) if line else "line not stated"
        origin, who, name = ignore_comment_origin(f), accepted_by(f, ctx.accepted), ignore_comment_fingerprint(f)
        source = {"moved": "from %s, same code, moved" % base, "changed": "from %s, over changed code" % base,
                  "added": "this pull request"}.get(origin, "not placed by the review")
        if who and who.bypass:
            state = "%s: accepted by its author `%s`, an admin, as a bypass; not counted" % (source, who.login)
        elif who:
            state = "%s: accepted by `%s` in a review, not counted" % (source, who.login)
        else:
            state = "%s: %s" % (source, "honoured, not counted" if honour else "counted")
            if name and not honour and can_accept(ctx.options) and origin != "unplaced":
                open_names.append(name)
        rows.append("| %s | %s | %s | %s | %s | %s |" % (
            _level(f), esc(f.get("rule"), 40), where(ctx, f.get("path"), f.get("line")), comment, state,
            "`%s`" % name if name else ""))
    if len(hidden) > shown:
        rows.append("| ➕ | %d more | | each is in the findings table, marked 🙈 | | |" % (len(hidden) - shown))
    after: List[str] = []
    if open_names:
        these = "this finding" if len(open_names) == 1 else "these findings"
        if accept_from != "none":
            how = ("To accept %s, someone other than the author of this pull request, with %s access to the "
                   "repository, can submit a review of it (a comment or an approval) holding this line:"
                   % (these, "admin" if accept_from == "admin" else "write"))
        else:
            how = ("To accept %s, the author of this pull request, if an admin of the repository, can submit a review "
                   "of it holding this line, which is recorded as a bypass:" % these)
        after = ["", how, "", "```", "jankhunt42 accept " + " ".join(open_names), "```", ""]
        if accept_from != "none" and own:
            after += ["The author can do the same if they are an admin of the repository (GitHub lets an author "
                      "leave a comment review on their own pull request): that is recorded as a bypass.", ""]
        after += ["A name stands for the finding's rule and level, its code and its comment: an acceptance does not "
                  "reach a finding whose code or comment changes later."]
    return (["<details><summary><b>%s</b> (%d)</summary>" % (HIDDEN, len(hidden)), "", intro, ""] + rows + after
            + ["", "</details>", ""])


FINDINGS_HEAD = ["| Level | Rule | Where | Finding |", "|:--|:--|:--|:--|"]


def about_rows(ctx: Context, outcome: Dict[str, Any]) -> List[str]:
    o = ctx.options
    data = outcome.get("data") or {}
    review = _mapping(data.get("review"))
    if not ctx.hidden_listed:
        comments = "obeyed by this release's review: findings they hide are not listed, only counted under set aside"
    elif o.get("honour_ignore_comments"):
        comments = ("obeyed on lines this pull request does not change, and on lines it adds by the operator's choice: "
                    "findings they would hide are listed and not counted")
    else:
        comments = ("obeyed on lines this pull request does not change; on a line it adds, not obeyed by themselves "
                    "(comments it adds or rewrites, old ones over new or changed code, old ones moved or re-indented): "
                    "findings they would hide are listed and counted like any other%s"
                    % (", unless accepted in a review" if can_accept(o) else ""))
    own = o.get("author_bypass", "none") != "none"
    accepting = {"write": "in a review of the pull request, by someone with write access (maintain and admin "
                          "included) other than its author",
                 "admin": "in a review of the pull request, by someone with admin access other than its author"}.get(
        o.get("accept_from"), "")
    if accepting:
        accepting += ("; by its author only as an admin, recorded as a bypass" if own else "; never by its author")
    elif own:
        accepting = "in a review of the pull request, only by its author as an admin, recorded as a bypass"
    else:
        accepting = "off: findings ignore comments would hide cannot be accepted in the pull request"
    counted = ["unverified leads %s" % ("counted" if o["include_unverified"] else "not counted"),
               "explained findings %s" % ("counted" if o["include_explained"] else "not counted"),
               "withdrawn readings %s" % ("counted" if o["include_withdrawn"] else "not counted")]
    rows = [("Version", "jankhunt42 %s" % (VERSION if data.get("version") in (None, VERSION) else esc(data.get("version"), 20))),
            ("Gate", "fail on %s; %s" % (esc(o["fail_on"], 12), "; ".join(counted))),
            ("Severity floor", esc(o["min_severity"], 12)),
            ("Ignore comments in the code", comments),
            ("Accepting a finding an ignore comment would hide", accepting),
            ("Size limits", "repository %s MB, %s changed files, %s added lines"
             % ("{:,}".format(o["max_repo_mb"]), "{:,}".format(o["max_changed_files"]),
                "{:,}".format(o["max_added_lines"]))),
            ("Rules set aside by the operator", esc(", ".join(o["ignore_rules"]), 400) if o["ignore_rules"] else "none"),
            ("Operator rulesets", "; ".join("%s (sha256 %s)" % (esc(r.get("name"), 60), esc(str(r.get("sha256"))[:12], 12))
                                            for r in data.get("rulesets") or [] if isinstance(r, dict)) or "none"),
            ("Files excluded by the operator", esc(", ".join(o["exclude"]), 300) if o["exclude"] else "none")]
    if _SHA_RE.fullmatch(ctx.merge_base or ""):
        rows.append(("Base", "merge base <code>%s</code> with %s at <code>%s</code>"
                     % (ctx.merge_base, esc(ctx.base_ref, 80), ctx.base_sha if _SHA_RE.fullmatch(ctx.base_sha) else "—")))
    elif _SHA_RE.fullmatch(ctx.base_sha):
        rows.append(("Base", "%s at <code>%s</code>" % (esc(ctx.base_ref, 80), ctx.base_sha)))
    if _SHA_RE.fullmatch(ctx.head_sha):
        rows.append(("Head", "<code>%s</code>" % ctx.head_sha))
    scope = _mapping(review.get("scope"))
    if type(scope.get("files_reviewed")) is int and type(scope.get("files_changed")) is int:
        rows.append(("Reviewed", "%d of %s, %s" % (scope["files_reviewed"], plural(scope["files_changed"], "changed file"),
                                                   plural(int(scope.get("changed_lines") or 0), "added line"))))
    if isinstance(review.get("rulepack_hash"), str):
        rows.append(("Rules digest", "<code>%s</code>" % esc(review["rulepack_hash"][:16], 16)))
    rows.append(("What it does not do", "runs no code, tests or build; reads only the lines the pull request adds"))
    return ["| Setting | On this review |", "|:--|:--|"] + ["| %s | %s |" % row for row in rows]


def footer(ctx: Context) -> str:
    bits = ["jankhunt42 %s" % VERSION]
    if _SHA_RE.fullmatch(ctx.head_sha):
        bits.append("head <code>%s</code>" % ctx.head_sha[:7])
    if ctx.check_url:
        bits.append('<a href="%s">check run</a>' % html.escape(ctx.check_url, quote=True))
    bits.append("reads the code, runs none of it")
    return "<sub>%s</sub>" % " · ".join(bits)


def _details(summary: str, body: List[str], opened: bool = False) -> List[str]:
    return ["<details%s><summary><b>%s</b></summary>" % (" open" if opened else "", summary), ""] + body + ["", "</details>", ""]


def _key_table(outcome: Dict[str, Any], ctx: Optional[Context] = None) -> List[str]:
    return (["| Key figure | On this pull request |", "|:--|:--|"] + ["| %s | %s |" % r for r in key_rows(outcome, ctx)]
            + [""])


def _aside_table(outcome: Dict[str, Any]) -> List[str]:
    rows = aside_rows(outcome)
    if not rows:
        return ["None listed by the review." if outcome["state"] != "error" else UNKNOWN + " unavailable: the review did not run."]
    return ["| What | How many, or why |", "|:--|:--|"] + ["| %s | %s |" % r for r in rows]


def _assemble(before: List[str], rows: List[str], after: List[str], more: Callable[[int], str],
              limit: int = TEXT_LIMIT) -> str:
    """before, then as many rows as fit, a row counting the rest, then after: all within limit bytes."""
    used = _size("\n".join(before + after)) + 1024
    kept: List[str] = []
    for row in rows:
        n = _size(row) + 1
        if used + n > limit:
            break
        kept.append(row)
        used += n
    if len(kept) < len(rows):
        kept.append(more(len(rows) - len(kept)))
    return _hard_cut("\n".join(before + kept + after), limit)


def render_comment(ctx: Context, outcome: Dict[str, Any]) -> str:
    """The pull request's one summary comment, found again by MARKER and edited in place."""
    before = [MARKER, header(ctx, outcome), ""] + banner(outcome, ctx) + [""] + _key_table(outcome, ctx)
    before += annotation_line(outcome, ctx) + ([""] if annotation_line(outcome, ctx) else [])
    findings = new_findings(outcome.get("data")) if outcome["state"] != "error" else []
    shown = 50
    rows = finding_rows(ctx, findings[:shown])
    rest = len(findings) - len(rows)
    tail_row = [_rest_note(outcome, rest)] if rest > 0 else []
    after = []
    if findings:
        before += ["<details><summary><b>Findings on changed lines</b> (%d)</summary>" % len(findings), ""] + FINDINGS_HEAD
        after = tail_row + ["", "</details>", ""]
    after += hidden_section(ctx, outcome)
    after += _details("Set aside, and why", _aside_table(outcome))
    after += _details("About this review", about_rows(ctx, outcome))
    after += [footer(ctx)]
    return _assemble(before, rows, after, lambda left: "| ➕ | %d more | not shown | GitHub limits a comment to "
                                                        "65,535 characters; the check run lists them |" % (left + rest))


def render_check_summary(ctx: Context, outcome: Dict[str, Any]) -> str:
    """The check run's summary: the comment's structure in compact form, with every finding that fits."""
    before = [header(ctx, outcome), ""] + banner(outcome, ctx) + [""] + _key_table(outcome, ctx)
    note = annotation_line(outcome, ctx)
    before += note + ([""] if note else [])
    findings = new_findings(outcome.get("data")) if outcome["state"] != "error" else []
    rows = finding_rows(ctx, findings)
    after: List[str] = []
    if findings:
        before += ["**Findings on changed lines**", ""] + FINDINGS_HEAD
        after = [""]
    after += hidden_section(ctx, outcome)
    after += _details("Set aside, and why", _aside_table(outcome))
    after += _details("About this review", about_rows(ctx, outcome))
    after += [footer(ctx)]

    def more(left: int) -> str:
        where_rest = ("on the annotations" if (outcome.get("annotations") or {}).get("sent") == len(findings)
                      else "in the review's report (the About section names the commits)")
        return ("| ➕ | %d more | not shown | cut at GitHub's limit of 65,535 characters for this summary; every one "
                "is %s |" % (left, where_rest))
    return _assemble(before, rows, after, more)


def check_title(outcome: Dict[str, Any]) -> str:
    if outcome["state"] == "error":
        return "Review could not run: over the %s limit" % outcome["limit"] if outcome.get("limit") else \
            "Review could not run"
    verdict = outcome["verdict"]
    if verdict["result"] == "fail":
        return _plain_text("Gate failed: %s" % verdict["reasons"][0], 200)
    return "Gate passed at %s" % verdict["fail_on"]


def check_images(ctx: Context) -> List[Dict[str, str]]:
    if not ctx.logo:
        return []
    return [{"alt": "jankhunt42 logo", "image_url": ctx.logo, "caption": "jankhunt42 review"}]


def annotations_for(findings: Sequence[Dict[str, Any]], honour: bool = False,
                    accepted: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
    """One annotation per finding on an added line, most severe first. GitHub shows annotation text as plain text."""
    out = []
    for f in findings:
        path, line = f.get("path"), f.get("line")
        if not isinstance(path, str) or not path or type(line) is not int or line < 1:
            continue
        end = f.get("end_line") if type(f.get("end_line")) is int and f.get("end_line") >= line else line
        sev = str(f.get("severity"))
        level = LEVELS.get(sev, "warning")
        message = str(f.get("message") or f.get("title") or "")
        if f.get("fix"):
            message += "\n\nFix direction: %s" % f.get("fix")
        title = "%s %s: %s" % (f.get("rule"), sev, f.get("title"))
        comment = ignore_comment_line(f)
        if comment is not None:
            origin = ignore_comment_origin(f)
            said = "An ignore comment%s" % (" on line %d" % comment if comment else "")
            said += {"moved": ", from the base branch,", "changed": ", from the base branch,", "added": ", added or "
                     "rewritten by this pull request,", "unplaced": ", which the review cannot place,"}[origin]
            who = accepted_by(f, accepted)
            if who and who.bypass:
                level = "notice"
                message = ("%s would hide this finding. %s, the author of this pull request and an admin of the "
                           "repository, accepted it in a review as a bypass, so it did not count toward the gate.\n\n"
                           % (said, who.login)) + message
            elif who:
                level = "notice"
                message = ("%s would hide this finding. %s accepted it in a review of this pull request, so it did not "
                           "count toward the gate.\n\n" % (said, who.login)) + message
            elif honour:
                level = "notice"
                message = ("%s would hide this finding. The operator honours such comments, so it did not count toward "
                           "the gate.\n\n" % said) + message
            elif origin == "moved":
                message = ("%s would hide this finding. The base branch had the same finding under the same comment, but "
                           "this pull request moves or re-indents it, and the code around it may have changed, so it "
                           "counts.\n\n" % said) + message
            elif origin == "changed":
                message = ("%s would hide this finding, but the code under it is new in this pull request: the comment "
                           "was written for the code that was there before, so the finding counts.\n\n" % said) + message
            else:
                message = ("%s would hide this finding. On a line this pull request adds a comment silences nothing by "
                           "itself, so it counts.\n\n" % said) + message
            title += " (ignore comment%s)" % (" on line %d" % comment if comment else "")
        out.append({"path": path, "start_line": line, "end_line": end, "annotation_level": level,
                    "title": _plain_text(title, 255), "message": _plain_text(message, 4000) or "finding"})
    return out


# ---------------------------------------------------------------------------------------------------------------
# The reviewer: one pull request at a time
# ---------------------------------------------------------------------------------------------------------------

def _pr_fields(pr: Dict[str, Any]) -> Tuple[int, str, str]:
    number = pr.get("number")
    head = _mapping(pr.get("head")).get("sha")
    base = _mapping(pr.get("base")).get("sha")
    if type(number) is not int or number < 1 or not isinstance(head, str) or not isinstance(base, str) \
            or not _SHA_RE.fullmatch(head) or not _SHA_RE.fullmatch(base):
        raise AppError("a pull request with an odd number or commit id was skipped")
    return number, head, base


class Reviewer:
    def __init__(self, config: Config, gh: GitHub, log: Log, state: State, options: Dict[str, Any],
                 fetcher: Optional[Fetcher] = None, out: Any = None):
        self.config = config
        self.gh = gh
        self.log = log
        self.state = state
        self.options = options
        self.fetcher = fetcher or Fetcher(config, options, log)
        self.out = out if out is not None else sys.stdout
        self._bot = ""
        self._lock = threading.Lock()

    def bot_login(self) -> str:
        if not self._bot:
            value, _ = self.gh.call("GET", "/app", "app")
            slug = _mapping(value).get("slug")
            if not isinstance(slug, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", slug):
                raise ApiError(0, "the App's slug could not be read")
            self._bot = slug + "[bot]"
        return self._bot

    # -- entry points -----------------------------------------------------------------------------------------
    def review_number(self, installation: int, repo: str, number: int, force: bool = False,
                      dry_run: bool = False) -> str:
        pr, _ = self.gh.call("GET", "/repos/%s/pulls/%d" % (repo, number), "installation", installation)
        return self.review_pull(installation, repo, _mapping(pr), force=force, dry_run=dry_run)

    def review_head(self, installation: int, repo: str, head: str) -> List[str]:
        """A re-run asked for a head commit: review every open pull request whose head it is, again."""
        out = []
        for pr in self.gh.pages("/repos/%s/pulls?state=open&per_page=100" % repo, "installation", installation):
            if _mapping(pr.get("head")).get("sha") == head:
                out.append(self.review_pull(installation, repo, pr, force=True))
        if not out:
            self.log("re-run for %s at %s: no open pull request has that head" % (repo, head[:12]))
        return out

    def review_pull(self, installation: int, repo: str, pr: Dict[str, Any], force: bool = False,
                    dry_run: bool = False) -> str:
        with self._lock:
            return self._review_pull(installation, repo, pr, force, dry_run)

    def _review_pull(self, installation: int, repo: str, pr: Dict[str, Any], force: bool, dry_run: bool) -> str:
        if not _REPO_RE.fullmatch(repo):
            raise AppError("an odd repository name was skipped")
        number, head, base = _pr_fields(pr)
        key = "%s#%d" % (repo, number)
        if pr.get("state", "open") != "open":
            self.log("%s is not open: skipped" % key)
            return "closed"
        if pr.get("draft") is True and not force and not dry_run:
            self.log("%s is a draft: skipped until it is marked ready for review" % key)
            return "draft"
        requests: Optional[List[Tuple[str, List[str]]]] = None
        if not force and not dry_run and self.state.done(key, head):
            kept = self.state.accept_state(key, head)
            if not kept.get("open") or not can_accept(self.options):
                return "seen"
            requests = self.accept_requests(installation, repo, pr)   # a review since may accept findings, or no more
            if requests is None or _digest(requests) == kept.get("digest"):
                return "seen"
            self.log("%s: acceptances in its reviews changed" % key)
        self.log("reviewing %s at %s" % (key, head[:12]))
        ctx = Context(repo, pr, self.options, self.config.web_url)
        ctx.hidden_listed = review_takes(NO_INLINE_IGNORE)
        if requests is None and can_accept(self.options):
            requests = self.accept_requests(installation, repo, pr)
        ctx.accepted = self.allowed(installation, repo, requests or [], _mapping(pr.get("user")).get("login"))
        run_id = None
        if not dry_run:
            run, _ = self.gh.call("POST", "/repos/%s/check-runs" % repo, "installation", installation, body={
                "name": CHECK_NAME, "head_sha": head, "status": "in_progress", "started_at": _iso(self.gh.clock()),
                "output": {"title": "Review in progress",
                           "summary": "jankhunt42 is reviewing the lines this pull request adds."}})
            run_id = _mapping(run).get("id")
            if type(run_id) is not int:
                raise ApiError(0, "the check run was created without an id")
            url = _mapping(run).get("html_url")
            if isinstance(url, str) and url.startswith(self.config.web_url + "/") and re.fullmatch(r"[\x21-\x7e]{1,500}", url):
                ctx.check_url = url
        outcome = self._outcome(installation, repo, key, number, pr, base, head, ctx.accepted)
        ctx.merge_base = outcome.get("merge_base", "")
        findings = new_findings(outcome.get("data")) if outcome["state"] != "error" else []
        annotations = annotations_for(findings, self.options["honour_ignore_comments"], ctx.accepted)
        planned = annotations[:self.options["max_annotations"]]
        outcome["annotations"] = {"total": len(annotations), "planned": len(planned), "sent": len(planned),
                                  "problem": ""}
        if dry_run:
            self.out.write(render_comment(ctx, outcome) + "\n")
            return outcome["state"]
        conclusion = {"pass": "success", "fail": "failure", "error": "neutral"}[outcome["state"]]
        self.finish_check(installation, repo, run_id, conclusion, ctx, outcome, planned)
        self.post_comment(installation, repo, number, render_comment(ctx, outcome))
        open_ = can_accept(self.options) and not self.options["honour_ignore_comments"] and any(
            ignore_comment_fingerprint(f) and ignore_comment_line(f) for f in findings)                       # a finding a review could accept, or has
        # reviews that could not be listed count as none: the next poll lists them again and sees any acceptance
        self.state.mark(key, head, done=outcome["state"] != "error" or bool(outcome.get("limit")),
                        accept={"open": True, "digest": _digest(requests or [])} if open_ else None)
        self.log("%s at %s: %s" % (key, head[:12], {"pass": "gate passed", "fail": "gate failed",
                                                     "error": "review could not run"}[outcome["state"]]))
        return outcome["state"]

    def check_limits(self, installation: int, repo: str, number: int, pr: Dict[str, Any]) -> int:
        """Refuse, before anything is fetched, a repository or pull request over the operator's size limits; return
        the repository's size in bytes as GitHub states it."""
        o = self.options
        if type(pr.get("changed_files")) is not int or type(pr.get("additions")) is not int:
            value, _ = self.gh.call("GET", "/repos/%s/pulls/%d" % (repo, number), "installation", installation)
            pr = _mapping(value)               # a list of pull requests leaves these out; the pull request holds them
        value, _ = self.gh.call("GET", "/repos/%s" % repo, "installation", installation)
        numbers = (("the repository's size", _mapping(value).get("size")),
                   ("the number of changed files", pr.get("changed_files")),
                   ("the number of added lines", pr.get("additions")))
        missing = [what for what, n in numbers if type(n) is not int or n < 0]
        if missing:
            raise ReviewFailed("GitHub did not state %s, so the size limits could not be checked" % " or ".join(missing))
        size_kb, files, added = (n for _, n in numbers)
        if size_kb > o["max_repo_mb"] * 1024:
            raise TooLarge("the repository is %s MB, over the limit of %s MB (--max-repo-mb); nothing was fetched"
                           % (_mb(size_kb * 1024), "{:,}".format(o["max_repo_mb"])), "repository size")
        if files > o["max_changed_files"]:
            raise TooLarge("the pull request changes %s files, over the limit of %s (--max-changed-files); nothing "
                           "was fetched" % ("{:,}".format(files), "{:,}".format(o["max_changed_files"])),
                           "changed files")
        if added > o["max_added_lines"]:
            raise TooLarge("the pull request adds %s lines, over the limit of %s (--max-added-lines); nothing was "
                           "fetched" % ("{:,}".format(added), "{:,}".format(o["max_added_lines"])), "added lines")
        return size_kb * 1024

    def _outcome(self, installation: int, repo: str, key: str, number: int, pr: Dict[str, Any], base: str,
                 head: str, accepted: Optional[Dict[str, Acceptance]] = None) -> Dict[str, Any]:
        try:
            token = self.gh.installation_token(installation)
            size = self.check_limits(installation, repo, number, pr)
            data, merge_base = self.fetcher.review(repo, base, head, token, size)
            verdict = gate_verdict(data, self.options, accepted)
            return {"state": verdict["result"], "data": data, "verdict": verdict, "merge_base": merge_base}
        except TooLarge as exc:
            return {"state": "error", "reason": self.log.scrub(exc), "limit": exc.limit}
        except ReviewFailed as exc:
            return {"state": "error", "reason": self.log.scrub(exc)}
        except ApiError as exc:
            return {"state": "error", "reason": "GitHub refused a request about this pull request (%s)"
                    % (exc.status or "unreachable")}
        except Exception as exc:          # never leave a check run in progress: say it stopped, keep detail local
            self.log("review of %s stopped: %s: %s" % (key, type(exc).__name__, exc))
            return {"state": "error", "reason": "the review stopped on an internal error; the operator's log has the detail"}

    def finish_check(self, installation: int, repo: str, run_id: int, conclusion: str, ctx: Context,
                     outcome: Dict[str, Any], annotations: List[Dict[str, Any]]) -> None:
        """Complete the check run, sending the annotations 50 at a time; the summary says how many went."""
        title = check_title(outcome)
        images = check_images(ctx)
        path = "/repos/%s/check-runs/%d" % (repo, run_id)
        batches = [annotations[i:i + ANNOTATIONS_PER_REQUEST] for i in range(0, len(annotations), ANNOTATIONS_PER_REQUEST)] or [[]]
        summary = render_check_summary(ctx, outcome)
        sent = 0
        for n, batch in enumerate(batches):
            last = n == len(batches) - 1
            output: Dict[str, Any] = {"title": title, "summary": summary, "annotations": batch}
            body: Dict[str, Any] = {"output": output}
            if last:
                if images:
                    output["images"] = images
                body.update(status="completed", conclusion=conclusion, completed_at=_iso(self.gh.clock()))
            try:
                self.gh.call("PATCH", path, "installation", installation, body=body)
            except ApiError as exc:
                outcome["annotations"].update(sent=sent, problem="GitHub refused annotations %d to %d (%s)"
                                              % (sent + 1, sent + len(batch), exc.status or "unreachable"))
                break
            sent += len(batch)
        if outcome["annotations"]["problem"]:
            self.log("%s: %s" % (repo, outcome["annotations"]["problem"]))
            output = {"title": title, "summary": render_check_summary(ctx, outcome)}
            if images:
                output["images"] = images
            self.gh.call("PATCH", path, "installation", installation, body={
                "status": "completed", "conclusion": conclusion, "completed_at": _iso(self.gh.clock()), "output": output})

    def accept_requests(self, installation: int, repo: str, pr: Dict[str, Any]) -> Optional[List[Tuple[str, List[str]]]]:
        """The `jankhunt42 accept` lines in the pull request's submitted reviews, as (login, names): from people who
        are not its author, and from the author too when the operator's author_bypass is on (`allowed` decides who
        may); None when GitHub would not list the reviews (nothing is accepted then)."""
        number = int(pr.get("number") or 0)
        author = _mapping(pr.get("user")).get("login")
        try:
            reviews = self.gh.pages("/repos/%s/pulls/%d/reviews?per_page=100" % (repo, number), "installation",
                                    installation, conditional=True)
        except ApiError as exc:
            self.log("%s#%d: its reviews could not be listed (%s), so nothing in them is accepted"
                     % (repo, number, exc.status or "unreachable"))
            return None
        out: List[Tuple[str, List[str]]] = []
        for r in reviews:
            user = _mapping(r.get("user"))
            login = user.get("login")
            if (r.get("state") in ("PENDING", "DISMISSED") or user.get("type") != "User" or not isinstance(login, str)
                    or not _LOGIN_RE.fullmatch(login) or not isinstance(author, str)
                    or (login.lower() == author.lower() and self.options["author_bypass"] == "none")):
                continue
            names = accept_names(r.get("body"))
            if names:
                out.append((login, names))
        return sorted(out)

    def allowed(self, installation: int, repo: str, requests: Sequence[Tuple[str, List[str]]],
                author: Any) -> Dict[str, Acceptance]:
        """The names accepted by people the operator allows, each with who accepted it: someone other than the author
        whom accept_from allows, or, when author_bypass is on, the author as an admin of the repository (a bypass).
        Another person's acceptance of a name comes before the author's own. Each person's access is asked of GitHub
        at every review: one who has lost it accepts nothing."""
        level, own = self.options["accept_from"], self.options["author_bypass"]
        if not requests or not isinstance(author, str):
            return {}
        may: Dict[str, bool] = {}
        out: Dict[str, Acceptance] = {}
        for login, names in sorted(requests, key=lambda r: (r[0].lower() == author.lower(), r[0])):
            mine = login.lower() == author.lower()
            if (mine and own == "none") or (not mine and level == "none"):
                continue
            if login not in may:
                try:
                    value, _ = self.gh.call("GET", "/repos/%s/collaborators/%s/permission" % (repo, login),
                                            "installation", installation)
                    permission = _mapping(value).get("permission")
                except ApiError as exc:
                    self.log("%s: the access of a reviewer could not be read (%s), so their acceptance is not used"
                             % (repo, exc.status or "unreachable"))
                    permission = None
                # GitHub reports maintain as write and triage as read
                may[login] = permission == "admin" or (not mine and permission == "write" and level == "write")
            if may[login]:
                for name in names:
                    out.setdefault(name, Acceptance(login, mine))
        return out

    def is_mine(self, comment: Dict[str, Any]) -> bool:
        user = _mapping(comment.get("user"))
        body = comment.get("body")
        return (isinstance(body, str) and body.startswith(MARKER) and user.get("type") == "Bot"
                and user.get("login") == self.bot_login())

    def post_comment(self, installation: int, repo: str, number: int, body: str) -> str:
        """Edit the App's own summary comment in place; create it only when there is none."""
        comments = self.gh.pages("/repos/%s/issues/%d/comments?per_page=100" % (repo, number), "installation",
                                 installation)
        mine = next((c for c in comments if self.is_mine(c)), None)
        if mine is not None and type(mine.get("id")) is int:
            self.gh.call("PATCH", "/repos/%s/issues/comments/%d" % (repo, mine["id"]), "installation", installation,
                         body={"body": body})
            return "edited"
        self.gh.call("POST", "/repos/%s/issues/%d/comments" % (repo, number), "installation", installation,
                     body={"body": body})
        return "created"


# ---------------------------------------------------------------------------------------------------------------
# Poll mode
# ---------------------------------------------------------------------------------------------------------------

def poll_once(reviewer: Reviewer) -> Counter:
    gh, log = reviewer.gh, reviewer.log
    counts: Counter = Counter()
    for inst in gh.pages("/app/installations?per_page=100", "app", conditional=True):
        installation = inst.get("id")
        if type(installation) is not int:
            continue
        if inst.get("suspended_at"):
            counts["suspended"] += 1
            continue
        for repo in gh.pages("/installation/repositories?per_page=100", "installation", installation,
                             key="repositories", conditional=True):
            full = repo.get("full_name")
            if not isinstance(full, str) or not _REPO_RE.fullmatch(full):
                log("a repository with an odd name was skipped")
                continue
            if repo.get("archived"):
                continue
            for pr in gh.pages("/repos/%s/pulls?state=open&per_page=100" % full, "installation", installation,
                               conditional=True):
                try:
                    counts[reviewer.review_pull(installation, full, pr)] += 1
                except AppError as exc:
                    counts["stopped"] += 1
                    log("%s: %s" % (full, exc))
    return counts


def poll(reviewer: Reviewer, interval: float, once: bool = False) -> int:
    while True:
        try:
            counts = poll_once(reviewer)
            reviewed = sum(counts[k] for k in ("pass", "fail", "error"))
            if reviewed:
                reviewer.log("poll: %s" % ", ".join("%s %d" % kv for kv in sorted(counts.items())))
        except AppError as exc:
            reviewer.log("poll pass stopped: %s" % exc)
            if once:
                return 1
        if once:
            return 0
        reviewer.gh.sleep(interval)


# ---------------------------------------------------------------------------------------------------------------
# Serve mode: a webhook receiver
# ---------------------------------------------------------------------------------------------------------------

def verify_signature(secret: bytes, body: bytes, header: Optional[str]) -> bool:
    """X-Hub-Signature-256 against the raw body, compared in constant time, before the body is parsed."""
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode("ascii"), header.encode("utf-8", "surrogateescape"))


class Job:
    def __init__(self, installation: int, repo: str, number: Optional[int] = None, head: Optional[str] = None):
        self.installation = installation
        self.repo = repo
        self.number = number
        self.head = head

    def __repr__(self) -> str:
        return "%s %s" % (self.repo, "#%d" % self.number if self.number else "at %s" % (self.head or "")[:12])


def _digest(requests: Sequence[Tuple[str, List[str]]]) -> str:
    return hashlib.sha256(json.dumps(sorted([login, list(names)] for login, names in requests)).encode("utf-8")
                          ).hexdigest()


def job_for(event: str, payload: Dict[str, Any], app_id: Optional[int]) -> Tuple[Optional[Job], str]:
    """The review a delivery asks for, or None with the reason it is ignored."""
    installation = _mapping(payload.get("installation")).get("id")
    repo = _mapping(payload.get("repository")).get("full_name")
    action = payload.get("action")
    if event == "ping":
        return None, "ping received"
    if event not in EVENTS:
        return None, "event %s ignored" % jh_core.trim(jh_core.safe_text(event or "(none)"), 60)
    if type(installation) is not int or not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
        return None, "%s event without a usable installation or repository ignored" % event
    if event == "pull_request":
        number = payload.get("number", _mapping(payload.get("pull_request")).get("number"))
        if action not in PR_ACTIONS:
            return None, "pull_request %s ignored" % jh_core.trim(jh_core.safe_text(action), 40)
        if type(number) is not int or number < 1:
            return None, "pull_request event without a number ignored"
        return Job(installation, repo, number=number), ""
    if event == "pull_request_review":
        number = _mapping(payload.get("pull_request")).get("number")
        if action not in REVIEW_ACTIONS:
            return None, "pull_request_review %s ignored" % jh_core.trim(jh_core.safe_text(action), 40)
        if type(number) is not int or number < 1:
            return None, "pull_request_review event without a number ignored"
        return Job(installation, repo, number=number), ""
    if action != "rerequested":
        return None, "%s %s ignored" % (event, jh_core.trim(jh_core.safe_text(action), 40))
    item = _mapping(payload.get(event))
    if event == "check_run":
        owner = _mapping(item.get("app")).get("id")
        if item.get("name") != CHECK_NAME or (app_id is not None and owner is not None and owner != app_id):
            return None, "re-run of another check ignored"
    head = item.get("head_sha")
    if not isinstance(head, str) or not _SHA_RE.fullmatch(head):
        return None, "%s re-run without a usable head commit ignored" % event
    return Job(installation, repo, head=head), ""


class WebhookApp:
    def __init__(self, reviewer: Any, secret: bytes, state: State, log: Log, path: str = "/webhook",
                 app_id: Optional[int] = None, max_queue: int = 100):
        if not secret:
            raise AppError("serve needs a webhook secret")
        self.reviewer = reviewer
        self.secret = secret
        self.state = state
        self.log = log
        self.path = path
        self.app_id = app_id
        self.queue: "queue.Queue[Job]" = queue.Queue(max_queue)

    def handle(self, path: str, headers: Any, body: bytes) -> Tuple[int, str]:
        """(status, text) for one delivery; the body has already been read within the size cap."""
        if urllib.parse.urlsplit(path).path != self.path:
            return 404, "not found"
        if not verify_signature(self.secret, body, headers.get("X-Hub-Signature-256")):
            self.log("a delivery with a missing or wrong signature was dropped")
            return 401, "signature missing or wrong"
        delivery = headers.get("X-GitHub-Delivery") or ""
        if not _DELIVERY_RE.fullmatch(delivery):
            return 400, "no delivery id"
        if self.state.seen(delivery):
            self.log("delivery %s came before: dropped" % delivery)
            return 200, "delivery seen before; dropped"
        if (headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return 415, "send application/json"
        try:
            payload = json.loads(body)
        except (ValueError, RecursionError):
            return 400, "body is not JSON"
        if not isinstance(payload, dict):
            return 400, "body is not a JSON object"
        event = headers.get("X-GitHub-Event") or ""
        job, why = job_for(event, payload, self.app_id)
        if job is None:
            self.log(why)
            return 202, why
        try:
            self.queue.put_nowait(job)
        except queue.Full:
            self.log("the review queue is full: %r dropped" % job)
            return 503, "queue full"
        return 202, "queued"

    def run_job(self, job: Job) -> None:
        try:
            if job.number is not None:
                self.reviewer.review_number(job.installation, job.repo, job.number)
            elif job.head:
                self.reviewer.review_head(job.installation, job.repo, job.head)
        except Exception as exc:          # one delivery's failure never stops the worker
            self.log("%r stopped: %s" % (job, exc))

    def worker(self) -> None:
        while True:
            job = self.queue.get()
            try:
                if job is None:
                    return
                self.run_job(job)
            finally:
                self.queue.task_done()


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "jankhunt42-app"
    sys_version = ""

    def _reply(self, status: int, text: str) -> None:
        data = (text + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:  # noqa: N802
        app: WebhookApp = self.server.app        # type: ignore[attr-defined]
        length = self.headers.get("Content-Length") or ""
        if not length.isdigit():
            self.close_connection = True
            return self._reply(411, "Content-Length required")
        if int(length) > WEBHOOK_BODY_LIMIT:
            self.close_connection = True         # the body is left unread
            app.log("a delivery of %s bytes was refused unread" % length)
            return self._reply(413, "body too large")
        body = self.rfile.read(int(length))
        status, text = app.handle(self.path, self.headers, body)
        self._reply(status, text)

    def do_GET(self) -> None:  # noqa: N802
        self._reply(404, "not found")

    def log_message(self, fmt: str, *args: Any) -> None:
        self.server.app.log("%s %s" % (self.address_string(), fmt % args))   # type: ignore[attr-defined]


def make_server(app: WebhookApp, host: str, port: int) -> http.server.ThreadingHTTPServer:
    server = http.server.ThreadingHTTPServer((host, port), _Handler)
    server.app = app                              # type: ignore[attr-defined]
    server.daemon_threads = True
    return server


# ---------------------------------------------------------------------------------------------------------------
# Registration from a manifest
# ---------------------------------------------------------------------------------------------------------------

def manifest(name: str, webhook_url: Optional[str], redirect_url: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "name": name,
        "url": "https://github.com/cloudbustinguk/jankhunt42",
        "description": "jankhunt42 reviews each pull request: a check run, annotations on changed lines, one comment.",
        "public": False,
        "redirect_url": redirect_url,
        "default_permissions": dict(PERMISSIONS),
    }
    if webhook_url:
        out["hook_attributes"] = {"url": webhook_url, "active": True}
        out["default_events"] = list(EVENTS)
    return out


_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register the jankhunt42 GitHub App</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; form-action {form_origin}">
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:44rem;margin:3rem auto;padding:0 1rem}}
code{{background:#f3f4f6;padding:0 .2rem}}button{{font-size:1rem;padding:.5rem 1rem}}</style></head>
<body><h1>Register the jankhunt42 GitHub App</h1>
<p>This page sends GitHub a manifest for a private App named <code>{name}</code>{owner}. It asks for these
permissions and nothing else: {permissions}.{events}</p>
<form action="{action}" method="post">
<input type="hidden" name="manifest" value="{manifest}">
<button type="submit">Create the App on GitHub</button>
</form>
<p>After you approve it, GitHub sends your browser to <code>{redirect}</code> with <code>?code=...</code> in the
address. Nothing needs to listen there: copy the code from the address bar and run, within the hour,</p>
<pre>jankhunt42 app register --code CODE{dir_arg}</pre>
<p>That stores the App's id, private key and webhook secret in <code>{folder}</code>, readable by your account
only.</p></body></html>
"""


def register_page(folder: str, org: Optional[str], name: Optional[str], web_url: str, webhook_url: Optional[str],
                  redirect_url: str, folder_given: bool) -> str:
    web_url = check_url(web_url, "--github-url")
    if org is not None and not _OWNER_RE.fullmatch(org):
        raise AppError("--org must be an organisation login")
    if webhook_url:
        check_url(webhook_url, "--webhook-url")
    redirect_url = check_url(redirect_url, "--redirect-url")
    name = name or ("jankhunt42-%s" % org if org else "jankhunt42-%s" % secrets.token_hex(3))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,33}", name):
        raise AppError("--name must be 1 to 34 letters, digits, spaces, dots, dashes or underscores")
    state = secrets.token_urlsafe(16)
    path = "/organizations/%s/settings/apps/new" % org if org else "/settings/apps/new"
    action = "%s%s?state=%s" % (web_url, path, state)
    doc = manifest(name, webhook_url, redirect_url)
    page = _PAGE.format(
        form_origin=html.escape(web_url, quote=True), name=html.escape(name), action=html.escape(action, quote=True),
        owner=" for the organisation <code>%s</code>" % html.escape(org) if org else " for your own account",
        permissions=", ".join("%s %s" % (k.replace("_", " "), v) for k, v in PERMISSIONS.items()),
        events=(" Events: %s, sent to <code>%s</code>." % (", ".join(EVENTS), html.escape(webhook_url))
                if webhook_url else " No webhook: run <code>jankhunt42 app poll</code>."),
        manifest=html.escape(json.dumps(doc, sort_keys=True), quote=True), redirect=html.escape(redirect_url),
        dir_arg=(" --config-dir %s" % html.escape(folder)) if folder_given else "", folder=html.escape(folder))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    config_path = os.path.join(folder, CONFIG_FILE)
    existing: Dict[str, Any] = {}
    if os.path.exists(config_path):
        try:
            with open(config_path, encoding="utf-8") as fh:
                existing = _mapping(json.load(fh))
        except (OSError, ValueError):
            existing = {}
    if existing.get("app_id"):
        raise AppError("%s already holds a registered App; use another --config-dir" % folder)
    existing.update(web_url=web_url)
    write_private(config_path, (json.dumps(existing, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    out = os.path.join(folder, "register.html")
    write_private(out, page.encode("utf-8"))
    return out


def register_code(folder: str, code: str, log: Log, opener: Any = None) -> Dict[str, Any]:
    if not _CODE_RE.fullmatch(code or ""):
        raise AppError("--code holds characters a GitHub code never has")
    config_path = os.path.join(folder, CONFIG_FILE)
    try:
        with open(config_path, encoding="utf-8") as fh:
            data = _mapping(json.load(fh))
    except FileNotFoundError:
        data = {}
    except (OSError, ValueError) as exc:
        raise AppError("cannot read %s: %s" % (config_path, exc))
    if data.get("app_id"):
        raise AppError("%s already holds a registered App; use another --config-dir" % folder)
    key_path = os.path.join(folder, KEY_FILE)
    if os.path.lexists(key_path):
        raise AppError("%s already exists; use another --config-dir" % key_path)
    web_url = check_url(data.get("web_url") or DEFAULT_WEB, "web_url")
    api = check_url(data.get("api_url") or api_url_for(web_url), "api_url")
    opener = opener or urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request("%s/app-manifests/%s/conversions" % (api, code), data=b"", method="POST",
                                 headers={"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT,
                                          "X-GitHub-Api-Version": API_VERSION})
    try:
        with opener.open(req, timeout=30) as resp:
            status, raw = resp.status, _read_capped(resp, 1024 * 1024)
    except urllib.error.HTTPError as exc:
        with exc:
            raise ApiError(exc.code, GitHub._message(_read_capped(exc, 65536)))
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        raise ApiError(0, "cannot reach %s: %s" % (urllib.parse.urlsplit(api).netloc, getattr(exc, "reason", exc)))
    try:
        value = _mapping(json.loads(raw))
    except ValueError:
        raise ApiError(status, "the conversion response was not JSON")
    app_id, slug, pem = value.get("id"), value.get("slug"), value.get("pem")
    if type(app_id) is not int or not isinstance(slug, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", slug) \
            or not isinstance(pem, str) or "PRIVATE KEY-----" not in pem:
        raise ApiError(status, "the conversion response lacked the App's id, slug or private key")
    log.secret(pem)
    secret = value.get("webhook_secret")
    write_private(key_path, pem.encode("utf-8"), exclusive=True)
    if isinstance(secret, str) and secret:
        log.secret(secret)
        write_private(os.path.join(folder, SECRET_FILE), secret.encode("utf-8") + b"\n")
    html_url = value.get("html_url")
    data.update(app_id=app_id, slug=slug, name=jh_core.trim(jh_core.safe_text(value.get("name") or slug), 100),
                web_url=web_url, owner=jh_core.safe_text(_mapping(value.get("owner")).get("login") or ""))
    write_private(config_path, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    install = (html_url + "/installations/new") if isinstance(html_url, str) and html_url.startswith(web_url + "/") \
        else "%s/apps/%s/installations/new" % (web_url, slug)
    # the client secret is not kept: the App never signs users in
    return {"app_id": app_id, "slug": slug, "install_url": install, "webhook_secret": bool(secret)}


# ---------------------------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------------------------

def _options(config: Config, args: Any) -> Dict[str, Any]:
    overrides: Dict[str, Any] = {"fail_on": getattr(args, "fail_on", None),
                                 "include_withdrawn": True if getattr(args, "include_withdrawn", None) else None}
    if getattr(args, "logo_url", None):
        overrides["logo_url"] = args.logo_url
    if getattr(args, "no_images", False):
        overrides["images"] = False
    if getattr(args, "honour_ignore_comments", None):
        overrides["honour_ignore_comments"] = True
    if getattr(args, "accept_from", None):
        overrides["accept_from"] = args.accept_from
    if getattr(args, "author_bypass", None):
        overrides["author_bypass"] = args.author_bypass
    for key in ("max_repo_mb", "max_changed_files", "max_added_lines"):
        overrides[key] = getattr(args, key, None)
    return review_options(config.data.get("review") or {}, overrides)


def build(args: Any, log: Log) -> Reviewer:
    folder = os.path.abspath(args.config_dir or default_config_dir())
    config = Config.load(folder)
    options = _options(config, args)
    gh = GitHub(config, log)
    return Reviewer(config, gh, log, State(config.state_dir), options)


def main(args: Any) -> int:
    log = Log()
    try:
        return _main(args, log)
    except AppError as exc:
        log(exc)
        return 2


def _main(args: Any, log: Log) -> int:
    command = args.app_command
    folder = os.path.abspath(args.config_dir or default_config_dir())
    if command == "register":
        if args.code:
            done = register_code(folder, args.code, log)
            print("Registered the App %s (id %d). Install it on the repositories to review: %s"
                  % (done["slug"], done["app_id"], done["install_url"]))
            if not done["webhook_secret"]:
                print("No webhook secret came back: `app serve` needs one in %s (mode 600); `app poll` does not."
                      % os.path.join(folder, SECRET_FILE))
            return 0
        page = register_page(folder, args.org, args.name, args.github_url, args.webhook_url, args.redirect_url,
                             bool(args.config_dir))
        print("Open %s in your browser and approve the App on GitHub, then run "
              "`jankhunt42 app register --code CODE`." % page)
        return 0
    if command == "review-once":
        if not _REPO_RE.fullmatch(args.repo) or args.pr < 1:
            raise AppError("--repo must be OWNER/NAME and --pr a pull request number")
        reviewer = build(args, log)
        value, _ = reviewer.gh.call("GET", "/repos/%s/installation" % args.repo, "app")
        installation = _mapping(value).get("id")
        if type(installation) is not int:
            raise AppError("the App is not installed on %s" % args.repo)
        state = reviewer.review_number(installation, args.repo, args.pr, force=True, dry_run=args.dry_run)
        return {"pass": 0, "fail": 1}.get(state, 2 if state == "error" else 0)
    if command == "poll":
        if not 0.5 <= args.interval <= 1440:
            raise AppError("--interval must be between 0.5 and 1440 minutes")
        reviewer = build(args, log)
        log("polling every %g minute(s)" % args.interval)
        return poll(reviewer, args.interval * 60, once=args.once)
    if command == "serve":
        reviewer = build(args, log)
        if not args.path.startswith("/"):
            raise AppError("--path must start with /")
        app = WebhookApp(reviewer, reviewer.config.webhook_secret(), reviewer.state, log, args.path,
                         reviewer.config.app_id)
        server = make_server(app, args.host, args.port)
        threading.Thread(target=app.worker, daemon=True).start()
        log("listening on %s:%d%s" % (args.host, server.server_address[1], args.path))
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    raise AppError("unknown action")
