"""`jankhunt42 app` against a local stand-in for the GitHub REST API (http.server on 127.0.0.1) and a git remote
served from a local bare repository by `git http-backend`. Nothing here reaches the network.

The stand-in records every call, checks every credential the way GitHub does (the App's JWT against its public
key, installation tokens against the installation, git requests against an Authorization header) and refuses what
GitHub refuses (more than 50 annotations in a request, a summary over 65,535 characters, editing another account's
comment)."""
import base64
import hashlib
import hmac
import http.server
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from unittest import mock

import _util
import jh_app
import jh_core

OPENSSL = shutil.which("openssl")
GIT = shutil.which("git")
GIT_ENV = {"GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
APP_ID = 4242
SLUG = "jankhunt42-test"
INSTALLATION = 77
REPO = "acme/widget"
SECRET_LINE = 'password = "hunter2hunter2"\n'          # JH101 (critical) on an added line
HOSTILE_TITLE = ("<img src=x onerror=alert(1)> @everyone [click](https://evil.example) | `rm -rf` "
                 "<!-- jankhunt42:summary --> #1 $x$ :smile: \u202egnp.exe \U0001F389")
HOSTILE_REF = "evil/<script>alert(1)</script>@admin"
HOSTILE_PATH = "src/<b>bold</b>|@admin`[x](y).py"


def have_cryptography():
    try:
        import cryptography  # noqa: F401
        return True
    except Exception:
        return False


def git_http_backend():
    if not GIT:
        return False
    proc = subprocess.run([GIT, "--exec-path"], capture_output=True, text=True)
    return proc.returncode == 0 and os.path.exists(os.path.join(proc.stdout.strip(), "git-http-backend"))


def git(cwd, *args):
    proc = subprocess.run([GIT, "-C", cwd] + list(args), env=dict(os.environ, **GIT_ENV), capture_output=True,
                          text=True, timeout=120)
    if proc.returncode:
        raise AssertionError("git %s failed: %s" % (" ".join(args), proc.stderr))
    return proc.stdout.strip()


def b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


KEYS = {}


def setUpModule():
    if not OPENSSL:
        return
    KEYS["dir"] = tempfile.mkdtemp(prefix="jh-app-keys-")
    KEYS["private"] = os.path.join(KEYS["dir"], "key.pem")
    KEYS["public"] = os.path.join(KEYS["dir"], "public.pem")
    subprocess.run([OPENSSL, "genrsa", "-traditional", "-out", KEYS["private"], "2048"], check=True,
                   capture_output=True, timeout=120)
    os.chmod(KEYS["private"], 0o600)
    subprocess.run([OPENSSL, "rsa", "-in", KEYS["private"], "-pubout", "-out", KEYS["public"]], check=True,
                   capture_output=True, timeout=60)


def tearDownModule():
    if KEYS.get("dir"):
        shutil.rmtree(KEYS["dir"], ignore_errors=True)


def verify_with_openssl(public, signing_input, signature, folder):
    data, sig = os.path.join(folder, "jwt.data"), os.path.join(folder, "jwt.sig")
    with open(data, "wb") as fh:
        fh.write(signing_input)
    with open(sig, "wb") as fh:
        fh.write(signature)
    proc = subprocess.run([OPENSSL, "dgst", "-sha256", "-verify", public, "-signature", sig, data],
                          capture_output=True, timeout=30)
    return proc.returncode == 0


# ---------------------------------------------------------------------------------------------------------------
# The stand-in
# ---------------------------------------------------------------------------------------------------------------

class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.stand_in.dispatch(self, "GET")

    def do_POST(self):
        self.server.stand_in.dispatch(self, "POST")

    def do_PATCH(self):
        self.server.stand_in.dispatch(self, "PATCH")


def _read_chunked(rfile):
    out = b""
    while True:
        size = int(rfile.readline().split(b";")[0].strip() or b"0", 16)
        if size == 0:
            rfile.readline()
            return out
        out += rfile.read(size)
        rfile.readline()


class StandIn:
    """GitHub's REST API under /api/v3 (the Enterprise Server layout) and git under /<owner>/<name>.git."""

    def __init__(self, root):
        self.root = root
        self.git_root = os.path.join(root, "git")
        os.makedirs(self.git_root)
        self.lock = threading.Lock()
        self.app = {"id": APP_ID, "slug": SLUG, "name": "jankhunt42 test"}
        self.installations = [{"id": INSTALLATION, "account": {"login": "acme"}, "suspended_at": None}]
        self.repos = {INSTALLATION: [{"id": 1, "full_name": REPO, "name": "widget", "owner": {"login": "acme"},
                                      "private": True, "archived": False, "size": 120}]}
        self.pulls = {}
        self.comments = {}
        self.reviews = {}
        self.permissions = {}
        self.check_runs = {}
        self.tokens = {}
        self.calls = []
        self.git_requests = []
        self.faults = []
        self.conversions = {}
        self.verified = set()
        self.not_modified = 0
        self.next_id = 1000
        self.git_fail = False
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.stand_in = self
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    # -- helpers for tests ------------------------------------------------------------------------------------
    def api_calls(self, method=None, pattern=None):
        return [c for c in self.calls if (method is None or c["method"] == method)
                and (pattern is None or re.search(pattern, c["path"]))]

    def new_id(self):
        with self.lock:
            self.next_id += 1
            return self.next_id

    def fault(self, method, pattern, status, headers=None, body=None, times=1):
        self.faults.append({"method": method, "pattern": pattern, "status": status, "headers": headers or {},
                            "body": body if body is not None else {"message": "stand-in fault"}, "times": times})

    def add_comment(self, repo, number, body, login, kind="User"):
        comment = {"id": self.new_id(), "body": body, "user": {"login": login, "type": kind}}
        self.comments.setdefault((repo, number), []).append(comment)
        return comment

    def add_review(self, repo, number, body, login, state="COMMENTED", kind="User"):
        review = {"id": self.new_id(), "body": body, "state": state, "user": {"login": login, "type": kind},
                  "commit_id": "0" * 40}
        self.reviews.setdefault((repo, number), []).append(review)
        return review

    def bot_comments(self, repo, number):
        return [c for c in self.comments.get((repo, number), []) if c["user"]["login"] == SLUG + "[bot]"]

    # -- plumbing ---------------------------------------------------------------------------------------------
    def _send(self, handler, status, value=None, headers=None, raw=None):
        data = raw if raw is not None else (json.dumps(value).encode() if value is not None else b"")
        handler.send_response(status)
        for k, v in (headers or {}).items():
            handler.send_header(k, v)
        if raw is None:
            handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(data)))
        handler.end_headers()
        handler.wfile.write(data)

    def _verify_jwt(self, token):
        if token in self.verified:
            return True
        parts = token.split(".")
        if len(parts) != 3:
            return False
        try:
            header = json.loads(b64url_decode(parts[0]))
            payload = json.loads(b64url_decode(parts[1]))
        except ValueError:
            return False
        now = time.time()
        if header.get("alg") != "RS256" or payload.get("iss") != APP_ID or not payload["iat"] <= now < payload["exp"] \
                or payload["exp"] - payload["iat"] > 600:
            return False
        folder = tempfile.mkdtemp(dir=self.root)
        ok = verify_with_openssl(KEYS["public"], ("%s.%s" % (parts[0], parts[1])).encode(), b64url_decode(parts[2]),
                                 folder)
        if ok:
            self.verified.add(token)
        return ok

    def _installation(self, handler):
        auth = handler.headers.get("Authorization", "")
        if auth.startswith("token "):
            entry = self.tokens.get(auth[6:])
            if entry and entry[1] > time.time():
                return entry[0]
        return None

    def _etag(self, handler, value):
        etag = '"%s"' % hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:20]
        if handler.headers.get("If-None-Match") == etag:
            self.not_modified += 1
            self._send(handler, 304, headers={"ETag": etag})
            return True
        return etag

    def dispatch(self, handler, method):
        parsed = urllib.parse.urlsplit(handler.path)
        if handler.headers.get("Transfer-Encoding", "").lower() == "chunked":
            body = _read_chunked(handler.rfile)
        else:
            length = int(handler.headers.get("Content-Length") or 0)
            body = handler.rfile.read(length) if length else b""
        if not parsed.path.startswith("/api/v3/"):
            return self.git(handler, method, parsed.path, parsed.query, body)
        path = parsed.path[len("/api/v3"):]
        try:
            value = json.loads(body) if body else None
        except ValueError:
            value = None
        call = {"method": method, "path": path, "query": parsed.query, "headers": dict(handler.headers),
                "body": value}
        with self.lock:
            self.calls.append(call)
        for f in self.faults:
            if f["times"] and f["method"] == method and re.search(f["pattern"], path):
                f["times"] -= 1
                return self._send(handler, f["status"], f["body"], f["headers"])
        try:
            return self.route(handler, method, path, urllib.parse.parse_qs(parsed.query), value)
        except Exception as exc:                 # a stand-in bug shows as a 500 the test will see
            return self._send(handler, 500, {"message": "stand-in error: %r" % exc})

    def route(self, handler, method, path, query, body):
        bad = lambda: self._send(handler, 401, {"message": "Bad credentials"})
        auth = handler.headers.get("Authorization", "")
        m = re.fullmatch(r"/app-manifests/([^/]+)/conversions", path)
        if m and method == "POST":
            if m.group(1) not in self.conversions:
                return self._send(handler, 404, {"message": "Not Found"})
            return self._send(handler, 201, self.conversions.pop(m.group(1)))
        if path.startswith("/app") or re.fullmatch(r"/repos/[^/]+/[^/]+/installation", path):
            if not (auth.startswith("Bearer ") and self._verify_jwt(auth[7:])):
                return bad()
            if path == "/app" and method == "GET":
                return self._send(handler, 200, self.app)
            if path == "/app/installations" and method == "GET":
                etag = self._etag(handler, self.installations)
                return None if etag is True else self._send(handler, 200, self.installations, {"ETag": etag})
            m = re.fullmatch(r"/app/installations/(\d+)/access_tokens", path)
            if m and method == "POST":
                token = "ghs_" + secrets.token_hex(18)
                self.tokens[token] = (int(m.group(1)), time.time() + 3600)
                return self._send(handler, 201, {"token": token, "expires_at": jh_app._iso(time.time() + 3600)})
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/installation", path)
            if m:
                for iid, repos in self.repos.items():
                    if any(r["full_name"] == m.group(1) for r in repos):
                        return self._send(handler, 200, {"id": iid})
                return self._send(handler, 404, {"message": "Not Found"})
            return self._send(handler, 404, {"message": "Not Found"})
        installation = self._installation(handler)
        if installation is None:
            return bad()
        if path == "/installation/repositories":
            value = {"total_count": len(self.repos.get(installation, [])), "repositories": self.repos.get(installation, [])}
            etag = self._etag(handler, value)
            return None if etag is True else self._send(handler, 200, value, {"ETag": etag})
        m = re.fullmatch(r"/repos/([^/]+/[^/]+)(/.*)?", path)
        if not m or not any(r["full_name"] == m.group(1) for r in self.repos.get(installation, [])):
            return self._send(handler, 404, {"message": "Not Found"})
        repo, rest = m.group(1), m.group(2) or ""
        if rest == "" and method == "GET":
            return self._send(handler, 200, next(r for r in self.repos[installation] if r["full_name"] == repo))
        if rest == "/pulls" and method == "GET":
            # as GitHub does, the list leaves out the counts a single pull request carries
            value = [{k: v for k, v in p.items() if k not in ("changed_files", "additions", "deletions")}
                     for p in self.pulls.get(repo, {}).values() if p["state"] == "open"]
            etag = self._etag(handler, value)
            return None if etag is True else self._send(handler, 200, value, {"ETag": etag})
        m = re.fullmatch(r"/pulls/(\d+)", rest)
        if m and method == "GET":
            pr = self.pulls.get(repo, {}).get(int(m.group(1)))
            return self._send(handler, 200, pr) if pr else self._send(handler, 404, {"message": "Not Found"})
        if rest == "/check-runs" and method == "POST":
            run_id = self.new_id()
            run = {"id": run_id, "repo": repo, "name": body["name"], "head_sha": body["head_sha"],
                   "status": body.get("status", "queued"), "conclusion": None, "output": body.get("output"),
                   "annotations": [], "patches": [], "images": None,
                   "html_url": "%s/%s/runs/%d" % (self.url, repo, run_id)}
            self.check_runs[run_id] = run
            return self._send(handler, 201, {k: run[k] for k in ("id", "name", "head_sha", "status", "html_url")})
        m = re.fullmatch(r"/check-runs/(\d+)", rest)
        if m and method == "PATCH":
            run = self.check_runs.get(int(m.group(1)))
            if not run:
                return self._send(handler, 404, {"message": "Not Found"})
            output = body.get("output") or {}
            annotations = output.get("annotations") or []
            if len(annotations) > 50:
                return self._send(handler, 422, {"message": "Only 50 annotations are allowed per request"})
            if output and (not output.get("title") or not output.get("summary")):
                return self._send(handler, 422, {"message": "title and summary are required"})
            if len(output.get("summary") or "") > 65535:
                return self._send(handler, 422, {"message": "summary is too long"})
            for a in annotations:
                if not (a.get("path") and a.get("start_line") and a.get("end_line") and a.get("message")
                        and a.get("annotation_level") in ("notice", "warning", "failure")):
                    return self._send(handler, 422, {"message": "bad annotation"})
            run["patches"].append(body)
            run["annotations"] += annotations
            if output:
                run["output"] = {k: v for k, v in output.items() if k != "annotations"}
            if output.get("images"):
                run["images"] = output["images"]
            if body.get("conclusion"):
                run["status"], run["conclusion"] = "completed", body["conclusion"]
            elif body.get("status"):
                run["status"] = body["status"]
            return self._send(handler, 200, {"id": run["id"]})
        m = re.fullmatch(r"/issues/(\d+)/comments", rest)
        if m and method == "GET":
            items = self.comments.get((repo, int(m.group(1))), [])
            per_page = int((query.get("per_page") or ["30"])[0])
            page = int((query.get("page") or ["1"])[0])
            chunk = items[(page - 1) * per_page: page * per_page]
            headers = {}
            if page * per_page < len(items):
                headers["Link"] = '<%s/api/v3/repos/%s/issues/%s/comments?per_page=%d&page=%d>; rel="next"' % (
                    self.url, repo, m.group(1), per_page, page + 1)
            return self._send(handler, 200, chunk, headers)
        if m and method == "POST":
            if len(body["body"]) > 65536:
                return self._send(handler, 422, {"message": "body is too long"})
            comment = self.add_comment(repo, int(m.group(1)), body["body"], SLUG + "[bot]", "Bot")
            return self._send(handler, 201, comment)
        m = re.fullmatch(r"/pulls/(\d+)/reviews", rest)
        if m and method == "GET":
            value = self.reviews.get((repo, int(m.group(1))), [])
            etag = self._etag(handler, value)
            return None if etag is True else self._send(handler, 200, value, {"ETag": etag})
        m = re.fullmatch(r"/collaborators/([^/]+)/permission", rest)
        if m and method == "GET":
            permission = self.permissions.get(m.group(1))
            if permission is None:
                return self._send(handler, 404, {"message": "Not Found"})
            return self._send(handler, 200, {"permission": permission, "role_name": permission,
                                             "user": {"login": m.group(1)}})
        m = re.fullmatch(r"/issues/comments/(\d+)", rest)
        if m and method == "PATCH":
            for items in self.comments.values():
                for c in items:
                    if c["id"] == int(m.group(1)):
                        if c["user"]["login"] != SLUG + "[bot]":
                            return self._send(handler, 403, {"message": "Resource not accessible by integration"})
                        c["body"] = body["body"]
                        return self._send(handler, 200, c)
            return self._send(handler, 404, {"message": "Not Found"})
        return self._send(handler, 404, {"message": "Not Found"})

    def git(self, handler, method, path, query, body):
        auth = handler.headers.get("Authorization", "")
        with self.lock:
            self.git_requests.append((method, path, auth))
        token = None
        if auth.startswith("Basic "):
            try:
                user, _, password = base64.b64decode(auth[6:]).decode().partition(":")
            except ValueError:
                user, password = "", ""
            if user == "x-access-token" and password in self.tokens:
                token = password
        if token is None:
            return self._send(handler, 401, raw=b"auth required\n", headers={"WWW-Authenticate": 'Basic realm="x"'})
        m = re.match(r"/([^/]+/[^/]+)\.git/", path)
        if self.git_fail or not m:
            return self._send(handler, 500, raw=b"stand-in git failure\n")
        if not any(r["full_name"] == m.group(1) for r in self.repos.get(self.tokens[token][0], [])):
            return self._send(handler, 404, raw=b"not found\n")
        env = {"GIT_PROJECT_ROOT": self.git_root, "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path,
               "QUERY_STRING": query, "REQUEST_METHOD": method, "CONTENT_TYPE": handler.headers.get("Content-Type", ""),
               "CONTENT_LENGTH": str(len(body)), "REMOTE_ADDR": "127.0.0.1", "PATH": os.environ.get("PATH", ""),
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "HOME": self.root}
        if handler.headers.get("Git-Protocol"):
            env["GIT_PROTOCOL"] = handler.headers["Git-Protocol"]
        if handler.headers.get("Content-Encoding"):
            env["HTTP_CONTENT_ENCODING"] = handler.headers["Content-Encoding"]
        proc = subprocess.run([GIT, "http-backend"], input=body, env=env, capture_output=True, timeout=120)
        head, sep, payload = proc.stdout.partition(b"\r\n\r\n")
        if not sep:
            head, sep, payload = proc.stdout.partition(b"\n\n")
        status, headers = 200, {}
        for line in head.decode("latin-1").splitlines():
            key, _, value = line.partition(":")
            if key.lower() == "status":
                status = int(value.split()[0])
            elif key:
                headers[key] = value.strip()
        self._send(handler, status, raw=payload, headers=headers)


class Repo:
    """A repository on the stand-in: a bare remote and a working copy that commits to it."""

    def __init__(self, stand_in, full=REPO):
        self.stand_in = stand_in
        self.full = full
        self.bare = os.path.join(stand_in.git_root, full + ".git")
        os.makedirs(os.path.dirname(self.bare), exist_ok=True)
        subprocess.run([GIT, "init", "-q", "--bare", self.bare], check=True, env=dict(os.environ, **GIT_ENV))
        git(self.bare, "config", "uploadpack.allowAnySHA1InWant", "true")
        self.work = os.path.join(stand_in.root, "src-" + full.replace("/", "-"))
        subprocess.run([GIT, "init", "-q", "-b", "main", self.work], check=True, env=dict(os.environ, **GIT_ENV))
        self.base = self.commit({"README.md": "widget\n", "app.py": "def add(a, b):\n    return a + b\n"}, "base")
        git(self.work, "push", "-q", self.bare, "main")

    def commit(self, files, message, branch=None):
        if branch:
            git(self.work, "checkout", "-q", "-B", branch)
        for name, text in files.items():
            path = os.path.join(self.work, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", message)
        sha = git(self.work, "rev-parse", "HEAD")
        if branch:
            git(self.work, "checkout", "-q", "main")
        return sha

    def push(self, sha, ref):
        git(self.work, "push", "-q", "-f", self.bare, "%s:%s" % (sha, ref))

    def pull(self, number, head, title="Add a feature", head_ref="feature", draft=False, fork=None, base=None,
             push=True, changed_files=1, additions=10):
        if push:
            self.push(head, "refs/pull/%d/head" % number)
            if not fork:
                self.push(head, "refs/heads/%s" % head_ref)
        owner = (fork or self.full).split("/")[0]
        pr = {"number": number, "state": "open", "draft": draft, "title": title, "user": {"login": "dev"},
              "head": {"sha": head, "ref": head_ref, "label": "%s:%s" % (owner, head_ref),
                       "repo": {"full_name": fork or self.full}},
              "base": {"sha": base or self.base, "ref": "main", "label": "acme:main", "repo": {"full_name": self.full}},
              "changed_files": changed_files, "additions": additions, "deletions": 0}
        self.stand_in.pulls.setdefault(self.full, {})[number] = pr
        return pr


class Recorder:
    """Every subprocess started while active: its argument list and its environment."""

    def __init__(self):
        self.calls = []
        real = subprocess.Popen
        recorder = self

        class RecordingPopen(real):
            def __init__(self, args, *a, **kw):
                argv = [str(x) for x in (args if isinstance(args, (list, tuple)) else [args])]
                recorder.calls.append((argv, dict(kw.get("env") or {})))
                super().__init__(args, *a, **kw)
        self.patch = mock.patch("subprocess.Popen", RecordingPopen)

    def __enter__(self):
        self.patch.start()
        return self

    def __exit__(self, *exc):
        self.patch.stop()


def make_config(folder, stand_in, review=None, secret=None):
    os.makedirs(folder, mode=0o700, exist_ok=True)
    with open(os.path.join(folder, jh_app.CONFIG_FILE), "w", encoding="utf-8") as fh:
        json.dump({"app_id": APP_ID, "slug": SLUG, "web_url": stand_in.url, "review": review or {}}, fh)
    shutil.copy(KEYS["private"], os.path.join(folder, jh_app.KEY_FILE))
    os.chmod(os.path.join(folder, jh_app.KEY_FILE), 0o600)
    if secret is not None:
        jh_app.write_private(os.path.join(folder, jh_app.SECRET_FILE), secret)
    return folder


def needs_stand_in(cls):
    if not OPENSSL:
        return unittest.skip("needs the openssl command to make a throwaway RSA key")(cls)
    if not git_http_backend():
        return unittest.skip("needs git and its http-backend to serve the local bare repository")(cls)
    return cls


class StandInCase(unittest.TestCase):
    review = None

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jh-app-test-")
        self.stand_in = StandIn(os.path.join(self.tmp, "github"))
        self.addCleanup(self.stand_in.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.folder = make_config(os.path.join(self.tmp, "config"), self.stand_in, review=self.review,
                                  secret=b"a webhook secret for the tests")
        self.logs = io.StringIO()
        self.sleeps = []

    def reviewer(self, overrides=None, clock=time.time):
        config = jh_app.Config.load(self.folder)
        log = jh_app.Log(self.logs)
        options = jh_app.review_options(config.data.get("review") or {}, overrides)
        gh = jh_app.GitHub(config, log, sleep=self.sleeps.append, clock=clock)
        return jh_app.Reviewer(config, gh, log, jh_app.State(config.state_dir), options, out=io.StringIO())

    def last_run(self):
        return self.stand_in.check_runs[max(self.stand_in.check_runs)]


# ---------------------------------------------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------------------------------------------

@unittest.skipUnless(OPENSSL, "needs the openssl command to make a throwaway RSA key")
class Jwt(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jh-app-jwt-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def check(self, token, now):
        head, payload, sig = token.split(".")
        self.assertEqual(json.loads(b64url_decode(head)), {"alg": "RS256", "typ": "JWT"})
        claims = json.loads(b64url_decode(payload))
        self.assertEqual(claims, {"iat": now - 60, "exp": now + 540, "iss": APP_ID})
        self.assertLessEqual(claims["exp"] - claims["iat"], 600)
        self.assertTrue(verify_with_openssl(KEYS["public"], ("%s.%s" % (head, payload)).encode(), b64url_decode(sig),
                                            self.tmp))
        tampered = b64url_decode(sig)[:-1] + bytes([b64url_decode(sig)[-1] ^ 1])
        self.assertFalse(verify_with_openssl(KEYS["public"], ("%s.%s" % (head, payload)).encode(), tampered, self.tmp))

    def test_the_openssl_signer_makes_a_jwt_the_public_key_verifies(self):
        with mock.patch.object(jh_app, "USE_CRYPTOGRAPHY", False), Recorder() as rec:
            token = jh_app.make_jwt(APP_ID, KEYS["private"], now=1_800_000_000)
        self.check(token, 1_800_000_000)
        signer = [argv for argv, _ in rec.calls if "dgst" in argv]
        self.assertEqual(len(signer), 1)
        self.assertIn(KEYS["private"], signer[0])               # the key's path, never its text
        self.assertFalse(any("PRIVATE KEY" in a for argv, _ in rec.calls for a in argv))

    @unittest.skipUnless(have_cryptography(), "needs the cryptography package, which is not installed")
    def test_the_cryptography_signer_makes_the_same_jwt(self):
        with Recorder() as rec:
            token = jh_app.make_jwt(APP_ID, KEYS["private"], now=1_800_000_000)
        self.assertEqual(rec.calls, [])                          # no process started
        self.check(token, 1_800_000_000)
        with mock.patch.object(jh_app, "USE_CRYPTOGRAPHY", False):
            self.assertEqual(jh_app.make_jwt(APP_ID, KEYS["private"], now=1_800_000_000), token)   # PKCS#1 v1.5

    @unittest.skipUnless(have_cryptography(), "needs the cryptography package, which is not installed")
    def test_the_cryptography_public_key_verifies_it(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        token = jh_app.make_jwt(APP_ID, KEYS["private"])
        head, payload, sig = token.split(".")
        with open(KEYS["public"], "rb") as fh:
            public = serialization.load_pem_public_key(fh.read())
        public.verify(b64url_decode(sig), ("%s.%s" % (head, payload)).encode(), padding.PKCS1v15(), hashes.SHA256())

    def test_a_key_others_can_read_is_refused(self):
        folder = os.path.join(self.tmp, "config")
        os.makedirs(folder)
        with open(os.path.join(folder, jh_app.CONFIG_FILE), "w") as fh:
            json.dump({"app_id": APP_ID, "slug": SLUG}, fh)
        shutil.copy(KEYS["private"], os.path.join(folder, jh_app.KEY_FILE))
        os.chmod(os.path.join(folder, jh_app.KEY_FILE), 0o644)
        with self.assertRaises(jh_app.AppError) as caught:
            jh_app.Config.load(folder)
        self.assertIn("chmod 600", str(caught.exception))
        os.chmod(os.path.join(folder, jh_app.KEY_FILE), 0o600)
        self.assertEqual(jh_app.Config.load(folder).app_id, APP_ID)

    def test_with_no_signer_the_app_refuses_to_start(self):
        folder = make_config(os.path.join(self.tmp, "config"), mock.Mock(url="https://github.com"))
        with mock.patch.object(jh_app, "USE_CRYPTOGRAPHY", False), mock.patch("shutil.which", return_value=None):
            with self.assertRaises(jh_app.AppError) as caught:
                jh_app.Config.load(folder)
            self.assertIn("no RSA signer", str(caught.exception))
            with self.assertRaises(jh_app.AppError):
                jh_app.make_jwt(APP_ID, KEYS["private"])


# ---------------------------------------------------------------------------------------------------------------
# Webhooks
# ---------------------------------------------------------------------------------------------------------------

class StubReviewer:
    def __init__(self):
        self.done = []

    def review_number(self, installation, repo, number, force=False, dry_run=False):
        self.done.append(("number", installation, repo, number))

    def review_head(self, installation, repo, head):
        self.done.append(("head", installation, repo, head))


SECRET = b"a webhook secret for the tests"


def sign(body, secret=SECRET):
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()


def pr_event(action="opened", number=3, repo=REPO):
    return {"action": action, "number": number, "pull_request": {"number": number},
            "repository": {"full_name": repo}, "installation": {"id": INSTALLATION}}


class Webhooks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jh-app-hook-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.logs = io.StringIO()
        self.state = jh_app.State(os.path.join(self.tmp, "state"))
        self.stub = StubReviewer()
        self.app = jh_app.WebhookApp(self.stub, SECRET, self.state, jh_app.Log(self.logs), "/webhook", APP_ID)
        self.server = jh_app.make_server(self.app, "127.0.0.1", 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = "http://127.0.0.1:%d/webhook" % self.server.server_address[1]

    def post(self, payload, event="pull_request", signature="good", delivery=None, raw=None, url=None,
             content_type="application/json"):
        body = raw if raw is not None else json.dumps(payload).encode()
        headers = {"Content-Type": content_type, "X-GitHub-Event": event,
                   "X-GitHub-Delivery": delivery or "d-%s" % secrets.token_hex(8)}
        if signature == "good":
            headers["X-Hub-Signature-256"] = sign(body)
        elif signature:
            headers["X-Hub-Signature-256"] = signature
        req = urllib.request.Request(url or self.url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, exc.read().decode()

    def jobs(self):
        out = []
        while not self.app.queue.empty():
            out.append(self.app.queue.get_nowait())
        return out

    def test_a_good_signature_queues_the_review(self):
        status, _ = self.post(pr_event("synchronize", 3))
        self.assertEqual(status, 202)
        jobs = self.jobs()
        self.assertEqual([(j.installation, j.repo, j.number) for j in jobs], [(INSTALLATION, REPO, 3)])
        self.app.run_job(jobs[0])
        self.assertEqual(self.stub.done, [("number", INSTALLATION, REPO, 3)])

    def test_a_review_submitted_edited_or_dismissed_reviews_the_pull_request_again(self):
        for action in ("submitted", "edited", "dismissed"):
            payload = {"action": action, "installation": {"id": INSTALLATION}, "repository": {"full_name": REPO},
                       "pull_request": {"number": 7}, "review": {"id": 1}}
            self.assertEqual(self.post(payload, event="pull_request_review")[0], 202, action)
            self.assertEqual([(j.repo, j.number) for j in self.jobs()], [(REPO, 7)], action)
        payload = {"action": "deleted", "installation": {"id": INSTALLATION}, "repository": {"full_name": REPO},
                   "pull_request": {"number": 7}}
        self.post(payload, event="pull_request_review")
        self.assertEqual(self.jobs(), [])

    def test_a_wrong_or_missing_signature_is_refused(self):
        for signature in ("sha256=" + "0" * 64, None, "sha1=" + "0" * 40, sign(b"another body"),
                          sign(json.dumps(pr_event()).encode(), b"another secret")):
            status, _ = self.post(pr_event(), signature=signature)
            self.assertEqual(status, 401, signature)
        self.assertEqual(self.jobs(), [])
        self.assertIn("missing or wrong signature", self.logs.getvalue())

    def test_the_signature_is_checked_before_the_body_is_parsed(self):
        self.assertEqual(self.post(None, raw=b"{not json", signature="sha256=" + "1" * 64)[0], 401)
        self.assertEqual(self.post(None, raw=b"{not json")[0], 400)

    def test_a_replayed_delivery_is_dropped_even_after_a_restart(self):
        self.assertEqual(self.post(pr_event(), delivery="1111-2222-3333")[0], 202)
        self.assertEqual(self.post(pr_event(), delivery="1111-2222-3333")[0], 200)
        restarted = jh_app.WebhookApp(StubReviewer(), SECRET, jh_app.State(os.path.join(self.tmp, "state")),
                                      jh_app.Log(self.logs), "/webhook", APP_ID)
        body = json.dumps(pr_event()).encode()
        status, _ = restarted.handle("/webhook", {"X-Hub-Signature-256": sign(body), "X-GitHub-Delivery":
                                                  "1111-2222-3333", "X-GitHub-Event": "pull_request",
                                                  "Content-Type": "application/json"}, body)
        self.assertEqual(status, 200)
        self.assertEqual(len(self.jobs()), 1)
        self.assertTrue(restarted.queue.empty())
        self.assertIn("came before", self.logs.getvalue())

    def test_two_processes_on_one_folder_share_what_they_have_seen(self):
        folder = os.path.join(self.tmp, "shared")
        first, second = jh_app.State(folder), jh_app.State(folder)
        self.assertFalse(first.seen("1234-5678-90ab"))
        self.assertTrue(second.seen("1234-5678-90ab"))        # a replay sent to the other process
        first.mark("acme/widget#1", "a" * 40, True)
        self.assertFalse(second.seen("abcd-ef01-2345"))     # saving here must not lose the other's mark
        self.assertTrue(first.done("acme/widget#1", "a" * 40))
        self.assertTrue(jh_app.State(folder).seen("abcd-ef01-2345"))
        self.assertTrue(jh_app.State(folder).done("acme/widget#1", "a" * 40))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(folder, "state.json")).st_mode), 0o600)

    def test_an_unsigned_delivery_does_not_use_up_its_id(self):
        self.assertEqual(self.post(pr_event(), delivery="aaaa-bbbb-cccc", signature=None)[0], 401)
        self.assertEqual(self.post(pr_event(), delivery="aaaa-bbbb-cccc")[0], 202)
        self.assertEqual(len(self.jobs()), 1)

    def test_a_body_over_the_cap_is_refused_unread(self):
        # only the headers are sent: the answer must come before any of the body is read
        conn = __import__("http.client").client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        self.addCleanup(conn.close)
        conn.putrequest("POST", "/webhook")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("X-Hub-Signature-256", sign(b"x"))
        conn.putheader("Content-Length", str(jh_app.WEBHOOK_BODY_LIMIT + 1))
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 413)
        self.assertIn("refused unread", self.logs.getvalue())
        self.assertEqual(self.jobs(), [])

    def test_unknown_events_and_actions_are_ignored_with_a_log_line(self):
        self.assertEqual(self.post({"zen": "x"}, event="ping")[0], 202)
        self.assertEqual(self.post(pr_event(), event="issues")[0], 202)
        self.assertEqual(self.post(pr_event("closed"))[0], 202)
        self.assertEqual(self.post(pr_event("labeled"))[0], 202)
        self.assertEqual(self.post(pr_event(repo="../../etc"))[0], 202)
        self.assertEqual(self.jobs(), [])
        log = self.logs.getvalue()
        for line in ("ping received", "event issues ignored", "pull_request closed ignored",
                     "without a usable installation or repository"):
            self.assertIn(line, log)

    def test_every_pull_request_action_that_changes_the_head_or_readiness_queues(self):
        for action in ("opened", "synchronize", "reopened", "ready_for_review"):
            self.assertEqual(self.post(pr_event(action))[0], 202)
        self.assertEqual(len(self.jobs()), 4)

    def test_re_runs_of_this_check_queue_a_review_of_the_head(self):
        head = "a" * 40
        run = {"action": "rerequested", "check_run": {"name": "jankhunt42", "head_sha": head, "app": {"id": APP_ID}},
               "repository": {"full_name": REPO}, "installation": {"id": INSTALLATION}}
        suite = {"action": "rerequested", "check_suite": {"head_sha": head}, "repository": {"full_name": REPO},
                 "installation": {"id": INSTALLATION}}
        other = json.loads(json.dumps(run))
        other["check_run"]["app"]["id"] = 9
        self.assertEqual(self.post(run, event="check_run")[0], 202)
        self.assertEqual(self.post(suite, event="check_suite")[0], 202)
        self.assertEqual(self.post(other, event="check_run")[0], 202)
        self.assertEqual([(j.repo, j.head) for j in self.jobs()], [(REPO, head), (REPO, head)])

    def test_only_json_on_the_configured_path(self):
        self.assertEqual(self.post(pr_event(), url=self.url.replace("/webhook", "/other"))[0], 404)
        self.assertEqual(self.post(pr_event(), content_type="application/x-www-form-urlencoded")[0], 415)

    def test_serve_needs_a_secret(self):
        with self.assertRaises(jh_app.AppError):
            jh_app.WebhookApp(self.stub, b"", self.state, jh_app.Log(self.logs))
        if not OPENSSL:
            return
        folder = make_config(os.path.join(self.tmp, "config"), mock.Mock(url="https://github.com"))
        with self.assertRaises(jh_app.AppError) as caught:
            jh_app.Config.load(folder).webhook_secret()
        self.assertIn("serve needs one", str(caught.exception))


# ---------------------------------------------------------------------------------------------------------------
# End to end: the stand-in, a real fetch and the real review
# ---------------------------------------------------------------------------------------------------------------

@needs_stand_in
class EndToEnd(StandInCase):
    def setUp(self):
        super().setUp()
        self.repo = Repo(self.stand_in)

    def test_the_check_run_goes_in_progress_then_success_with_a_comment(self):
        head = self.repo.commit({"lib.py": "def sub(a, b):\n    return a - b\n"}, "clean", branch="feature")
        self.repo.pull(1, head)
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 1), "pass")
        created = self.stand_in.api_calls("POST", r"/check-runs$")
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0]["body"]["status"], "in_progress")
        self.assertEqual(created[0]["body"]["head_sha"], head)
        self.assertEqual(created[0]["body"]["name"], "jankhunt42")
        run = self.last_run()
        self.assertEqual((run["status"], run["conclusion"]), ("completed", "success"))
        self.assertEqual(run["annotations"], [])
        self.assertIn("Gate passed", run["output"]["summary"])
        self.assertIn("no findings at or above major on the changed lines in the rules that ran", run["output"]["summary"])
        comments = self.stand_in.bot_comments(REPO, 1)
        self.assertEqual(len(comments), 1)
        self.assertTrue(comments[0]["body"].startswith(jh_app.MARKER))
        self.assertIn("✅ gate passed", comments[0]["body"])
        self.assertIn(run["html_url"], comments[0]["body"])
        self.assertIn("/acme/widget/runs/", comments[0]["body"])
        user_agents = {c["headers"].get("User-Agent") for c in self.stand_in.calls}
        self.assertEqual(user_agents, {"jankhunt42-app/%s" % jh_core.VERSION})

    def test_a_gate_failure_annotates_the_added_line(self):
        head = self.repo.commit({"config.py": "import os\n" + SECRET_LINE}, "secret", branch="feature")
        self.repo.pull(2, head)
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 2), "fail")
        run = self.last_run()
        self.assertEqual(run["conclusion"], "failure")
        self.assertTrue(run["output"]["title"].startswith("Gate failed: 1 critical"))
        jh101 = [a for a in run["annotations"] if a["title"].startswith("JH101")]
        self.assertEqual(len(jh101), 1)
        self.assertEqual((jh101[0]["path"], jh101[0]["start_line"], jh101[0]["annotation_level"]),
                         ("config.py", 2, "failure"))
        body = self.stand_in.bot_comments(REPO, 2)[0]["body"]
        self.assertIn("❌ **Gate failed** (fail on major): 1 critical on changed lines", body)
        self.assertIn("🔴 critical", body)
        self.assertIn("%s/acme/widget/blob/%s/config.py#L2" % (self.stand_in.url, head), body)

    def test_the_comment_is_created_once_then_edited_in_place(self):
        first = self.repo.commit({"lib.py": "x = 1\n"}, "first", branch="feature")
        self.repo.pull(3, first)
        self.stand_in.add_comment(REPO, 3, "looks fine to me", "reviewer")
        reviewer = self.reviewer()
        reviewer.review_number(INSTALLATION, REPO, 3)
        second = self.repo.commit({"lib.py": "x = 1\n" + SECRET_LINE}, "second", branch="feature")
        self.repo.pull(3, second)
        reviewer.review_number(INSTALLATION, REPO, 3)
        third = self.repo.commit({"lib.py": "x = 2\n"}, "third", branch="feature")
        self.repo.pull(3, third)
        reviewer.review_number(INSTALLATION, REPO, 3)
        mine = self.stand_in.bot_comments(REPO, 3)
        self.assertEqual(len(mine), 1)
        self.assertEqual(len(self.stand_in.api_calls("POST", r"/issues/3/comments$")), 1)
        self.assertEqual(len(self.stand_in.api_calls("PATCH", r"/issues/comments/")), 2)
        self.assertIn(third[:7], mine[0]["body"])
        self.assertEqual(len(self.stand_in.comments[(REPO, 3)]), 2)
        self.assertEqual(self.stand_in.comments[(REPO, 3)][0]["body"], "looks fine to me")

    def test_a_comment_carrying_the_marker_from_someone_else_is_never_taken_over(self):
        head = self.repo.commit({"lib.py": "x = 1\n"}, "c", branch="feature")
        self.repo.pull(4, head)
        planted = self.stand_in.add_comment(REPO, 4, jh_app.MARKER + "\nfake verdict", SLUG)   # a user, not the bot
        self.stand_in.add_comment(REPO, 4, jh_app.MARKER + "\nfake verdict", "mallory[bot]", "Bot")
        self.reviewer().review_number(INSTALLATION, REPO, 4)
        self.assertEqual(planted["body"], jh_app.MARKER + "\nfake verdict")
        self.assertEqual(len(self.stand_in.bot_comments(REPO, 4)), 1)
        self.assertEqual(self.stand_in.api_calls("PATCH", r"/issues/comments/"), [])

    def test_the_comment_is_found_on_a_later_page(self):
        head = self.repo.commit({"lib.py": "x = 1\n"}, "c", branch="feature")
        self.repo.pull(5, head)
        for n in range(150):
            self.stand_in.add_comment(REPO, 5, "comment %d" % n, "dev")
        reviewer = self.reviewer()
        reviewer.review_number(INSTALLATION, REPO, 5)          # its comment is the 151st: on the second page
        reviewer.review_number(INSTALLATION, REPO, 5, force=True)
        self.assertEqual(len(self.stand_in.bot_comments(REPO, 5)), 1)
        pages = self.stand_in.api_calls("GET", r"/issues/5/comments$")
        self.assertEqual(len(pages), 4)
        self.assertEqual(len(self.stand_in.api_calls("PATCH", r"/issues/comments/")), 1)

    def test_a_review_that_cannot_run_is_neutral_with_the_reason(self):
        head = self.repo.commit({"lib.py": "x = 1\n"}, "c", branch="feature")
        self.repo.pull(6, head, base="b" * 40)                  # a base commit the remote does not have
        reviewer = self.reviewer()
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 6), "error")
        run = self.last_run()
        self.assertEqual((run["status"], run["conclusion"]), ("completed", "neutral"))
        self.assertEqual(run["output"]["title"], "Review could not run")
        self.assertIn("could not be fetched", run["output"]["summary"])
        body = self.stand_in.bot_comments(REPO, 6)[0]["body"]
        self.assertIn("⚠️ **Review could not run:**", body)
        self.assertIn("The gate has no result for this commit", body)
        # tried again on the next passes, then left until the next push
        for _ in range(4):
            jh_app.poll_once(reviewer)
        self.assertEqual(len(self.stand_in.api_calls("POST", r"/check-runs$")), jh_app.ERROR_ATTEMPTS)

    def test_a_git_failure_is_neutral_too(self):
        head = self.repo.commit({"lib.py": "x = 1\n"}, "c", branch="feature")
        self.repo.pull(7, head)
        self.stand_in.git_fail = True
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 7), "error")
        self.assertEqual(self.last_run()["conclusion"], "neutral")

    def test_a_pull_request_from_a_fork_is_fetched_from_the_base_repository(self):
        head = self.repo.commit({"lib.py": "import os\n" + SECRET_LINE}, "from a fork", branch="fork-work")
        self.repo.push(head, "refs/pull/8/head")                # GitHub keeps a fork's head in the base repository
        self.repo.pull(8, head, head_ref="patch-1", fork="forker/widget", push=False)
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 8), "fail")
        self.assertEqual({path.split(".git/")[0] for _, path, _ in self.stand_in.git_requests}, {"/acme/widget"})
        body = self.stand_in.bot_comments(REPO, 8)[0]["body"]
        self.assertIn("(from a fork)", body)
        self.assertIn("forker:patch-1", body.replace("&#58;", ":"))

    def test_a_draft_is_skipped_until_it_is_ready(self):
        head = self.repo.commit({"lib.py": "x = 1\n"}, "c", branch="feature")
        pr = self.repo.pull(9, head, draft=True)
        reviewer = self.reviewer()
        jh_app.poll_once(reviewer)
        self.assertEqual(self.stand_in.api_calls("POST", r"/check-runs$"), [])
        self.assertIn("draft: skipped until it is marked ready", self.logs.getvalue())
        pr["draft"] = False
        jh_app.poll_once(reviewer)
        self.assertEqual(len(self.stand_in.api_calls("POST", r"/check-runs$")), 1)

    def test_poll_skips_a_head_already_reviewed_and_asks_with_etags(self):
        head = self.repo.commit({"lib.py": "x = 1\n"}, "c", branch="feature")
        self.repo.pull(10, head)
        reviewer = self.reviewer()
        with Recorder() as rec:
            first = jh_app.poll_once(reviewer)
            reviews_after_first = sum(1 for argv, _ in rec.calls if "review" in argv and "--json" in argv)
            second = jh_app.poll_once(reviewer)
        self.assertEqual((first["pass"], second["seen"]), (1, 1))
        self.assertEqual(reviews_after_first, 1)
        self.assertEqual(sum(1 for argv, _ in rec.calls if "review" in argv and "--json" in argv), 1)
        self.assertEqual(len(self.stand_in.api_calls("POST", r"/check-runs$")), 1)
        self.assertGreaterEqual(self.stand_in.not_modified, 3)   # installations, repositories, pulls
        # a restart keeps what was reviewed
        self.assertEqual(jh_app.poll_once(self.reviewer())["seen"], 1)

    def test_the_token_never_reaches_an_argument_list_or_the_log(self):
        head = self.repo.commit({"config.py": SECRET_LINE}, "c", branch="feature")
        self.repo.pull(11, head)
        with Recorder() as rec:
            self.reviewer().review_number(INSTALLATION, REPO, 11)
        tokens = list(self.stand_in.tokens)
        self.assertEqual(len(tokens), 1)
        token = tokens[0]
        basic = base64.b64encode(("x-access-token:%s" % token).encode()).decode()
        argv_text = "\n".join(" ".join(argv) for argv, _ in rec.calls)
        for secret in (token, basic):
            self.assertNotIn(secret, argv_text)
            self.assertNotIn(secret, self.logs.getvalue())
        fetches = [(argv, env) for argv, env in rec.calls if "fetch" in argv]
        self.assertEqual(len(fetches), 1)
        argv, env = fetches[0]
        self.assertIn("Authorization: Basic " + basic, env.values())       # carried by the environment
        self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "http")
        self.assertIn("http.followRedirects=false", argv)
        reviews = [(a, e) for a, e in rec.calls if "review" in a and "--json" in a]
        self.assertEqual(len(reviews), 1)
        self.assertFalse(any(token in v or basic in v for v in reviews[0][1].values()))
        self.assertEqual({k for k in reviews[0][1] if k.startswith(("GIT", "GH_"))},
                         {"GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"})      # no token, and no git configuration
        self.assertIn("-I", reviews[0][0])
        authorised = {auth for _, _, auth in self.stand_in.git_requests if auth}
        self.assertEqual(authorised, {"Basic " + basic})
        for c in self.stand_in.calls:                       # no token in any API URL either
            self.assertNotIn(token, c["path"] + c["query"])
        posted = json.dumps([c["body"] for c in self.stand_in.calls])
        self.assertNotIn(token, posted)

    def test_hostile_titles_branch_names_and_paths_are_escaped(self):
        head = self.repo.commit({HOSTILE_PATH: SECRET_LINE}, "hostile", branch="feature")
        self.repo.pull(12, head, title=HOSTILE_TITLE, head_ref="feature")
        self.stand_in.pulls[REPO][12]["head"]["label"] = HOSTILE_REF
        self.stand_in.pulls[REPO][12]["base"]["ref"] = "main`|<i>x</i>"
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 12), "fail")
        body = self.stand_in.bot_comments(REPO, 12)[0]["body"]
        summary = self.last_run()["output"]["summary"]
        for text in (body, summary):
            assert_escaped(self, text)
        self.assertTrue(body.startswith(jh_app.MARKER))
        self.assertEqual(body.count("jankhunt42:summary"), 1)
        paths = {a["path"] for a in self.last_run()["annotations"]}
        self.assertIn(HOSTILE_PATH, paths)                  # data for GitHub, as the file is named

    def test_a_re_run_reviews_the_head_again(self):
        head = self.repo.commit({"lib.py": "x = 1\n"}, "c", branch="feature")
        self.repo.pull(13, head)
        reviewer = self.reviewer()
        reviewer.review_number(INSTALLATION, REPO, 13)
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 13), "seen")
        self.assertEqual(reviewer.review_head(INSTALLATION, REPO, head), ["pass"])
        self.assertEqual(len(self.stand_in.api_calls("POST", r"/check-runs$")), 2)

    def test_a_signed_webhook_drives_a_review_end_to_end(self):
        head = self.repo.commit({"config.py": SECRET_LINE}, "c", branch="feature")
        self.repo.pull(14, head)
        reviewer = self.reviewer()
        app = jh_app.WebhookApp(reviewer, SECRET, reviewer.state, reviewer.log, "/webhook", APP_ID)
        body = json.dumps(pr_event("opened", 14)).encode()
        status, _ = app.handle("/webhook", {"X-Hub-Signature-256": sign(body), "X-GitHub-Delivery": "e2e-0001",
                                            "X-GitHub-Event": "pull_request", "Content-Type": "application/json"}, body)
        self.assertEqual(status, 202)
        app.queue.put(None)
        app.worker()
        self.assertEqual(self.last_run()["conclusion"], "failure")
        self.assertEqual(len(self.stand_in.bot_comments(REPO, 14)), 1)


def assert_escaped(case, text):
    """No raw markup from the hostile fixtures survives into posted markdown."""
    for raw in ("<img src=x", "<script>", "<b>bold", "<i>x", "@everyone", "@admin", "[click]", "](https://evil",
                "`rm -rf`", "|@admin", "[x](y)", "\u202e", "\U0001F389", "$x$", ":smile:", "#1 "):
        case.assertNotIn(raw, text, raw)
    case.assertNotIn("<!-- jankhunt42:summary --> #1", text)


# ---------------------------------------------------------------------------------------------------------------
# Annotations, batching and the size limit (synthetic review reports, the real check-run calls)
# ---------------------------------------------------------------------------------------------------------------

def finding(n, severity="major", path="src/app.py", rule="JH103"):
    return {"rule": rule, "title": "Command built from input %d" % n, "severity": severity, "path": path,
            "line": n + 1, "end_line": n + 1, "scope": "new", "verification": "supported",
            "message": "a shell command is built from text a caller controls", "fix": "pass an argument list"}


def report(findings, **extra):
    review = {"findings": findings, "gate": {"result": "fail" if findings else "pass", "fail_on": "major"},
              "scope": {"files_changed": 2, "files_reviewed": 2, "changed_lines": 40, "skipped_files": []},
              "summary": {"contextual_findings": 0, "unchanged_findings": 0}, "set_aside": {},
              "rulepack_hash": "f" * 64}
    review.update(extra)
    return {"version": jh_core.VERSION, "review": review}


class FakeFetcher:
    def __init__(self, data):
        self.data = data

    def review(self, repo, base, head, token, size_bytes=0):
        if isinstance(self.data, Exception):
            raise self.data
        return self.data, "c" * 40


def fake_pr(number=20, title="Tidy the parser", head="d" * 40):
    return {"number": number, "state": "open", "draft": False, "title": title,
            "head": {"sha": head, "ref": "tidy", "label": "acme:tidy", "repo": {"full_name": REPO}},
            "base": {"sha": "e" * 40, "ref": "main", "repo": {"full_name": REPO}}, "changed_files": 2, "additions": 40}


@unittest.skipUnless(OPENSSL, "needs the openssl command to make a throwaway RSA key")
class Batching(StandInCase):
    def run_with(self, data, overrides=None, number=20):
        reviewer = self.reviewer(overrides)
        reviewer.fetcher = FakeFetcher(data)
        state = reviewer.review_pull(INSTALLATION, REPO, fake_pr(number), force=True)
        return state, self.last_run()

    def test_annotations_go_fifty_at_a_time_and_none_is_dropped(self):
        for n in (0, 50, 51, 120):
            with self.subTest(findings=n):
                findings = [finding(i) for i in range(n)]
                state, run = self.run_with(report(findings), number=20 + n)
                sizes = [len(p["output"].get("annotations") or []) for p in run["patches"]]
                self.assertEqual(sum(sizes), n)
                self.assertEqual(len(sizes), max(1, -(-n // 50)))
                self.assertTrue(all(s <= 50 for s in sizes))
                self.assertEqual(run["patches"][-1]["conclusion"], "failure" if n else "success")
                self.assertTrue(all("conclusion" not in p for p in run["patches"][:-1]))
                self.assertEqual(sorted(a["start_line"] for a in run["annotations"]), list(range(1, n + 1)))
                if n:
                    self.assertIn("**Annotations:** %d findings, each on its line" % n, run["output"]["summary"])

    def test_past_the_limit_the_summary_says_how_many_went_and_where_the_rest_are(self):
        findings = [finding(i, "critical" if i < 10 else "minor") for i in range(120)]
        state, run = self.run_with(report(findings), {"max_annotations": 60})
        self.assertEqual(len(run["annotations"]), 60)
        self.assertEqual(sum(1 for a in run["annotations"] if a["annotation_level"] == "failure"), 10)  # most severe first
        summary = run["output"]["summary"]
        self.assertIn("**Annotations:** 60 of 120 findings, most severe first (the limit is 60 a review). The other "
                      "60 are listed in the findings table", summary)
        self.assertIn("`jankhunt42 review . --base %s --json` at commit %s" % ("c" * 40, "d" * 12), summary)
        body = self.stand_in.bot_comments(REPO, 20)[0]["body"]
        self.assertIn("60 of 120", body)
        self.assertIn("Findings not sent as annotations", body)

    def test_a_refused_batch_still_completes_the_run_and_says_so(self):
        self.stand_in.fault("PATCH", r"/check-runs/\d+$", 422)
        findings = [finding(i) for i in range(120)]
        state, run = self.run_with(report(findings))
        self.assertEqual(run["conclusion"], "failure")
        self.assertEqual(run["annotations"], [])
        self.assertIn("0 of 120 sent; GitHub refused annotations 1 to 50 (422)", run["output"]["summary"])

    def test_a_refused_later_batch_counts_what_went(self):
        findings = [finding(i) for i in range(120)]
        reviewer = self.reviewer()
        reviewer.fetcher = FakeFetcher(report(findings))
        calls = {"n": 0}
        real = reviewer.gh.call

        def flaky(method, path, *a, **kw):
            if method == "PATCH" and "/check-runs/" in path:
                calls["n"] += 1
                if calls["n"] == 2:
                    raise jh_app.ApiError(502, "bad gateway")
            return real(method, path, *a, **kw)
        reviewer.gh.call = flaky
        reviewer.review_pull(INSTALLATION, REPO, fake_pr(), force=True)
        run = self.last_run()
        self.assertEqual(len(run["annotations"]), 50)
        self.assertEqual(run["conclusion"], "failure")
        self.assertIn("50 of 120 sent; GitHub refused annotations 51 to 100 (502)", run["output"]["summary"])

    def test_the_logo_goes_in_the_check_run_images_unless_images_are_off(self):
        self.run_with(report([finding(1)]))
        images = self.last_run()["images"]
        self.assertEqual(images, [{"alt": "jankhunt42 logo", "image_url": jh_app.LOGO_URL,
                                   "caption": "jankhunt42 review"}])
        self.run_with(report([finding(1)]), {"images": False}, number=21)
        self.assertIsNone(self.last_run()["images"])
        self.assertNotIn("<img", self.last_run()["output"]["summary"])
        self.assertNotIn("<img", self.stand_in.bot_comments(REPO, 21)[0]["body"])

    def test_dry_run_posts_nothing(self):
        reviewer = self.reviewer()
        reviewer.fetcher = FakeFetcher(report([finding(1)]))
        self.assertEqual(reviewer.review_pull(INSTALLATION, REPO, fake_pr(), dry_run=True), "fail")
        self.assertTrue(reviewer.out.getvalue().startswith(jh_app.MARKER))
        self.assertEqual([c for c in self.stand_in.calls if c["method"] != "GET" and "access_tokens" not in c["path"]], [])


# ---------------------------------------------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------------------------------------------

def outcome_for(data, options, state=None, reason=None, annotations=None):
    if state == "error":
        out = {"state": "error", "reason": reason or "the pull request's commits could not be fetched"}
    else:
        verdict = jh_app.gate_verdict(data, options)
        out = {"state": verdict["result"], "data": data, "verdict": verdict, "merge_base": "c" * 40}
    n = len(jh_app.new_findings(out.get("data")))
    out["annotations"] = annotations or {"total": n, "planned": n, "sent": n, "problem": ""}
    return out


def context(options=None, title="Tidy the parser", pr=None):
    options = options or jh_app.review_options({})
    ctx = jh_app.Context(REPO, pr or fake_pr(title=title), options, "https://github.com")
    ctx.merge_base = "c" * 40
    ctx.check_url = "https://github.com/acme/widget/runs/1"
    return ctx


class Rendering(unittest.TestCase):
    def setUp(self):
        self.options = jh_app.review_options({})

    def test_esc_leaves_github_nothing_to_rewrite(self):
        text = jh_app.esc("<img src=x> @admin #12 GH-3 :smile: $x$ [a](b) | `c` *d* _e_ \u202e \U0001F389\nnext")
        for raw in ("<", "@", "[", "]", "|", "`", "*", "_", "\u202e", "\U0001F389", "\n"):
            self.assertNotIn(raw, text)
        decoded = __import__("html").unescape(text)      # GitHub's rewrites run on the decoded text
        for rewritten in ("@admin", "#12", "GH-3", ":smile:", "$x$"):
            self.assertNotIn(rewritten, decoded)
        self.assertIn("@\u200badmin", decoded)
        self.assertIn("#\u200b12", decoded)
        self.assertEqual(jh_app.esc("x" * 300, 10), "x" * 10 + "…")
        self.assertEqual(jh_app.esc(None), "—")

    def test_the_logo_is_pinned_to_this_release_with_alt_text(self):
        self.assertEqual(jh_app.LOGO_URL, "https://raw.githubusercontent.com/cloudbustinguk/jankhunt42/v%s/assets/"
                                          "jankhunt42.png" % jh_core.VERSION)
        for render in (jh_app.render_comment, jh_app.render_check_summary):
            text = render(context(), outcome_for(report([]), self.options))
            self.assertIn('<img src="%s" alt="jankhunt42 logo" width="40" height="40">' % jh_app.LOGO_URL, text)
        self.assertEqual(jh_app.check_images(context()), [{"alt": "jankhunt42 logo", "image_url": jh_app.LOGO_URL,
                                                           "caption": "jankhunt42 review"}])

    def test_logo_url_and_no_images(self):
        own = jh_app.review_options({}, {"logo_url": "https://ghe.example.com/static/jankhunt42.png"})
        text = jh_app.render_comment(context(own), outcome_for(report([]), own))
        self.assertIn('<img src="https://ghe.example.com/static/jankhunt42.png" alt="jankhunt42 logo"', text)
        self.assertNotIn("raw.githubusercontent.com", text)
        off = jh_app.review_options({}, {"images": False, "logo_url": "https://ghe.example.com/x.png"})
        for render in (jh_app.render_comment, jh_app.render_check_summary):
            text = render(context(off), outcome_for(report([finding(1)]), off))
            self.assertNotIn("<img", text)
            self.assertNotIn(".png", text)
        self.assertEqual(jh_app.check_images(context(off)), [])
        for bad in ("http://example.com/x.png", "javascript:alert(1)", 'https://x.example/"onerror="a',
                    "https://x.example/a b.png"):
            with self.assertRaises(jh_app.AppError, msg=bad):
                jh_app.review_options({}, {"logo_url": bad})

    def test_the_cli_takes_logo_url_and_no_images(self):
        folder = tempfile.mkdtemp(prefix="jh-app-cli-")
        self.addCleanup(shutil.rmtree, folder, True)
        proc = _util.run_cli("app", "poll", "--logo-url", "https://ghe.example.com/l.png", "--no-images", "--once",
                             "--config-dir", folder)
        self.assertEqual(proc.returncode, 2)                 # parsed, then stopped: no App configured there
        self.assertIn("no App configured", proc.stderr)

    def test_the_three_states_and_their_banners(self):
        passed = jh_app.render_comment(context(), outcome_for(report([finding(1, "minor")]), self.options))
        self.assertIn("✅ gate passed", passed)
        self.assertIn("> [!NOTE]", passed)
        self.assertIn("🟡 minor | 1 finding on changed lines", passed)
        failed = jh_app.render_comment(context(), outcome_for(report(
            [finding(1, "critical"), finding(2, "critical"), finding(3, "major")]), self.options))
        self.assertIn("> [!CAUTION]", failed)
        self.assertIn("❌ **Gate failed** (fail on major): 2 critical, 1 major on changed lines.", failed)
        self.assertIn("<details><summary><b>Findings on changed lines</b> (3)</summary>", failed)
        error = jh_app.render_comment(context(), outcome_for(None, self.options, "error", "the merge base could not be found"))
        self.assertIn("> [!WARNING]", error)
        self.assertIn("⚠️ **Review could not run:** the merge base could not be found.", error)
        self.assertIn("❔ unavailable", error)
        for text in (passed, failed, error):
            self.assertTrue(text.startswith(jh_app.MARKER))
            self.assertIn("<details><summary><b>Set aside, and why</b></summary>", text)
            self.assertIn("<details><summary><b>About this review</b></summary>", text)
            self.assertIn('<a href="https://github.com/acme/widget/runs/1">check run</a>', text)
            self.assertIn("jankhunt42 %s · head <code>ddddddd</code>" % jh_core.VERSION, text)

    def test_nothing_reads_as_reassurance(self):
        states = [outcome_for(report([]), self.options), outcome_for(report([finding(1, "info")]), self.options),
                  outcome_for(report([finding(1, "critical")]), self.options),
                  outcome_for(None, self.options, "error")]
        for out in states:
            for render in (jh_app.render_comment, jh_app.render_check_summary):
                text = render(context(), out)
                low = text.lower()
                for word in ("safe", "all clear", "no issues", "🎉", "audit", "independent", "secure", "clean"):
                    self.assertNotIn(word, low, word)
                self.assertNotRegex(text, r"\| 0 |\b0 findings?\b|: 0\b")
                self.assertNotIn("Jank Score", text)
        empty = jh_app.render_comment(context(), states[0])
        self.assertIn("none reported by the rules that ran", empty)
        self.assertIn("none listed by the review", empty)

    def test_the_rest_of_the_key_figures_appear_only_when_the_report_has_them(self):
        data = report([finding(1)], coverage={"measured": True, "covered": 6, "executable": 10},
                      imports=[{"file": "ruff.sarif"}], judge={"signals": {}},
                      set_aside={"inline_ignore": 2, "below_floor": {"count": 3}})
        data["review"]["findings"][0]["import"] = {"tool": "ruff"}
        text = jh_app.render_comment(context(), outcome_for(data, self.options))
        for row in ("📈 coverage of added lines | 6 of 10 executable added lines ran",
                    "🧩 imported findings | 1 finding on changed lines, from 1 file",
                    "🗂️ set aside | 2 entries, listed below", "🤖 model readings",
                    "Findings hidden by ignore comments in the code | 2", "Findings under the severity floor | 3"):
            self.assertIn(row, text)
        plain = jh_app.render_comment(context(), outcome_for(report([finding(1)]), self.options))
        for word in ("📈", "🧩", "🤖"):
            self.assertNotIn(word, plain)

    def test_the_summary_is_cut_at_the_limit_with_a_note(self):
        findings = [finding(i, path="src/module_%04d/handlers.py" % i) for i in range(3000)]
        data = report(findings)
        text = jh_app.render_check_summary(context(), outcome_for(data, self.options))
        self.assertLessEqual(len(text.encode("utf-8")), jh_app.TEXT_LIMIT)
        shown = text.count("Command built from input")
        self.assertGreater(shown, 50)
        self.assertLess(shown, 3000)
        self.assertIn("| ➕ | %d more | not shown | cut at GitHub's limit of 65,535 characters for this summary; "
                      "every one is on the annotations |" % (3000 - shown), text)
        self.assertTrue(text.rstrip().endswith("</sub>"))      # the sections after the table survive the cut
        comment = jh_app.render_comment(context(), outcome_for(data, self.options))
        self.assertLessEqual(len(comment.encode("utf-8")), jh_app.TEXT_LIMIT)
        self.assertEqual(comment.count("Command built from input"), 50)
        self.assertIn("| ➕ | 2950 more | on their lines | each is annotated on its line;", comment)
        capped = outcome_for(data, self.options, annotations={"total": 3000, "planned": 1000, "sent": 1000, "problem": ""})
        self.assertIn("| ➕ | 2950 more | in the check run | its summary lists them as far as it fits; 1000 of the 3000 "
                      "findings are annotated; the review's report holds every one |",
                      jh_app.render_comment(context(), capped))

    def test_long_hostile_text_is_cut_and_still_escaped(self):
        title = (HOSTILE_TITLE + " ") * 500
        findings = [dict(finding(i), title=HOSTILE_TITLE * 3, path=HOSTILE_PATH) for i in range(400)]
        out = outcome_for(report(findings), self.options)
        for render in (jh_app.render_comment, jh_app.render_check_summary):
            text = render(context(title=title), out)
            self.assertLessEqual(len(text.encode("utf-8")), jh_app.TEXT_LIMIT)
            assert_escaped(self, text)

    def test_hostile_text_preview_stays_escaped(self):
        pr = fake_pr(title=HOSTILE_TITLE)
        pr["head"]["label"] = HOSTILE_REF
        pr["base"]["ref"] = "main`|<i>x</i>"
        findings = [dict(finding(1, "critical", path=HOSTILE_PATH), title="<b>x</b> @team", message="@team",
                         rule="JH101<i>")]
        data = report(findings, scope={"files_changed": 1, "files_reviewed": 0, "changed_lines": 1,
                                       "skipped_files": [{"path": "<img src=x>@admin", "reason": "[r](javascript:x)"}]})
        out = outcome_for(data, self.options)
        for render in (jh_app.render_comment, jh_app.render_check_summary):
            assert_escaped(self, render(context(pr=pr), out))
        error = outcome_for(None, self.options, "error", reason="fetch failed for <img src=x> @admin [click](https://evil.example)")
        assert_escaped(self, jh_app.render_comment(context(pr=pr), error))

    def test_links_point_at_the_head_commit_and_odd_paths_are_not_linked(self):
        ctx = context()
        self.assertEqual(jh_app.where(ctx, "src/a b(1).py", 7),
                         "[src/a b(1)&#46;py&#58;7](https://github.com/acme/widget/blob/%s/src/a%%20b%%281%%29.py#L7)"
                         % ("d" * 40))
        for path in ("../etc/passwd", "/abs.py", "a\\b.py", "a//b.py", "x\u202e.py", 7):
            self.assertNotIn("](", jh_app.where(ctx, path, 3), path)


class Gate(unittest.TestCase):
    def verdict(self, findings, **options):
        return jh_app.gate_verdict(report(findings), jh_app.review_options({}, options))

    def test_at_or_above_the_threshold_fails(self):
        self.assertEqual(self.verdict([finding(1, "major")])["result"], "fail")
        self.assertEqual(self.verdict([finding(1, "minor")])["result"], "pass")
        self.assertEqual(self.verdict([finding(1, "minor")], fail_on="minor")["result"], "fail")
        self.assertEqual(self.verdict([dict(finding(1, "critical"), scope="contextual")])["result"], "pass")

    def test_withdrawn_readings_never_fail_it_unless_asked(self):
        withdrawn = dict(finding(1, "critical"), extra={"withdrawn": True})
        verdict = self.verdict([withdrawn])
        self.assertEqual((verdict["result"], verdict["held"]), ("pass", {"withdrawn": 1}))
        self.assertEqual(self.verdict([withdrawn], include_withdrawn=True)["result"], "fail")
        text = jh_app.render_comment(context(), outcome_for(report([withdrawn]), jh_app.review_options({})))
        self.assertIn("Not counted by the gate: 1 withdrawn", text)
        self.assertIn("Withdrawn readings at or above major, not counted by the gate", text)

    def test_a_finding_an_ignore_comment_would_hide_counts_unless_the_operator_honours_them(self):
        hidden = dict(finding(1, "critical"), extra={"ignore_comment": {"line": 1}})
        self.assertEqual(self.verdict([hidden])["result"], "fail")
        verdict = self.verdict([hidden], honour_ignore_comments=True)
        self.assertEqual((verdict["result"], verdict["held"]), ("pass", {"ignore_comment": 1}))
        odd = dict(finding(1, "critical"), extra={"ignore_comment": {"line": "two"}})
        self.assertEqual(jh_app.ignore_comment_line(odd), 0)
        self.assertEqual(self.verdict([odd], honour_ignore_comments=True)["result"], "pass")
        self.assertIsNone(jh_app.ignore_comment_line(finding(1)))
        text = jh_app.render_comment(context(), outcome_for(report([odd]), jh_app.review_options({})))
        self.assertIn("| line not stated | not placed by the review: counted |", text)
        self.assertIn("🙈 ignore comment, not placed by the review |", text)

    def test_a_comment_the_review_cannot_place_is_said_to_be_so_and_counts(self):
        unplaced = [dict(finding(1, "critical"), extra={"ignore_comment": {"line": 2}}),
                    dict(finding(2, "critical"), extra={"ignore_comment": {"line": "two", "added": False}})]
        self.assertEqual([jh_app.ignore_comment_origin(f) for f in unplaced], ["unplaced", "unplaced"])
        self.assertEqual(self.verdict(unplaced)["counted"], unplaced)
        notes = {a["start_line"]: a for a in jh_app.annotations_for(unplaced)}
        self.assertEqual({n["annotation_level"] for n in notes.values()}, {"failure"})
        self.assertTrue(notes[2]["message"].startswith(
            "An ignore comment on line 2, which the review cannot place, would hide this finding. On a line this pull "
            "request adds a comment silences nothing by itself, so it counts."),
            notes[2]["message"])
        self.assertTrue(notes[3]["message"].startswith(
            "An ignore comment, which the review cannot place, would hide"),
            notes[3]["message"])
        honoured = jh_app.annotations_for(unplaced[:1], honour=True)[0]
        self.assertEqual(honoured["annotation_level"], "notice")
        self.assertIn("The operator honours such comments, so it did not count toward the gate.", honoured["message"])
        text = jh_app.render_comment(context(), outcome_for(report(unplaced), jh_app.review_options({})))
        self.assertIn("| 🙈 hidden by a comment the review cannot place | 2 findings on changed lines; counted like any "
                      "other, because the review cannot say where the comment comes from |", text)
        self.assertNotIn("hidden by a comment this pull request adds", text)
        self.assertIn("| not placed by the review: counted |", text)

    def test_an_accepted_name_keeps_only_its_own_finding_out_of_the_gate(self):
        name, other = "0123456789abcdef", "fedcba9876543210"
        lead = jh_app.Acceptance("lead")

        def hidden(mark, **extra):
            return dict(finding(1, "critical"), extra={"ignore_comment": dict({"line": 1}, **mark)}, **extra)
        changed = hidden({"added": False, "same_on_base": False, "fingerprint": name})
        verdict = jh_app.gate_verdict(report([changed]), jh_app.review_options({}), {name: lead})
        self.assertEqual((verdict["result"], verdict["held"]), ("pass", {"ignore_comment_accepted": 1}))
        self.assertEqual(jh_app.accepted_by(changed, {name: lead}), ("lead", False))
        bypass = jh_app.gate_verdict(report([changed]), jh_app.review_options({}),
                                     {name: jh_app.Acceptance("dev", bypass=True)})
        self.assertEqual((bypass["result"], bypass["held"]), ("pass", {"ignore_comment_bypassed": 1}))
        for f, accepted in ((changed, {other: lead}),                                       # another name
                            (changed, {}), (changed, None),
                            (hidden({"added": True, "same_on_base": False}), {name: lead}),  # no name at all
                            (hidden({"added": True, "fingerprint": name.upper()}), {name.upper(): lead}),
                            (hidden({"added": True, "fingerprint": name + "0"}), {name + "0": lead}),
                            (dict(hidden({"added": True, "fingerprint": name}), extra={"ignore_comment": {
                                "line": 0, "added": True, "fingerprint": name}}), {name: lead}),  # line unplaced
                            (dict(finding(1, "critical"), extra={"fingerprint": name}), {name: lead})):
            self.assertEqual(jh_app.gate_verdict(report([f]), jh_app.review_options({}), accepted)["result"], "fail",
                             (f.get("extra"), accepted))
        moved = hidden({"added": True, "same_on_base": True, "fingerprint": name})
        self.assertEqual(jh_app.gate_verdict(report([moved]), jh_app.review_options({}))["result"], "fail")
        self.assertEqual(jh_app.gate_verdict(report([moved]), jh_app.review_options({}), {name: lead})["held"],
                         {"ignore_comment_accepted": 1})           # a moved finding needs an acceptance too

    def test_accept_lines_are_whole_lines_of_names(self):
        a, b = "0123456789abcdef", "fedcba9876543210"
        self.assertEqual(jh_app.accept_names("Looks fine.\njankhunt42 accept %s %s\n/jankhunt42 accept %s" % (a, b, a)),
                         [a, b])
        for text in ("> jankhunt42 accept %s" % a,                   # a quoted line
                     "please jankhunt42 accept %s" % a,              # not a line of its own
                     "jankhunt42 accept %s, %s" % (a, b),            # anything else on the line
                     "jankhunt42 accept %s0" % a, "jankhunt42 accept", "jankhunt42 accept all", None, 42):
            self.assertEqual(jh_app.accept_names(text), [], text)

    def test_author_bypass_takes_two_values(self):
        self.assertEqual(jh_app.review_options({})["author_bypass"], "admin")
        self.assertEqual(jh_app.review_options({"author_bypass": "none"})["author_bypass"], "none")
        for value in ("write", "maintain", True, ""):
            with self.assertRaises(jh_app.AppError):
                jh_app.review_options({"author_bypass": value})
        self.assertFalse(jh_app.can_accept({"accept_from": "none", "author_bypass": "none"}))
        for accept_from, bypass in (("write", "none"), ("none", "admin"), ("admin", "admin")):
            self.assertTrue(jh_app.can_accept({"accept_from": accept_from, "author_bypass": bypass}))

    def test_accept_from_takes_three_values(self):
        self.assertEqual(jh_app.review_options({})["accept_from"], "write")
        for value in ("admin", "none"):
            self.assertEqual(jh_app.review_options({"accept_from": value})["accept_from"], value)
        for value in ("maintain", "read", True, None and 1):
            if value is not None:
                with self.assertRaises(jh_app.AppError):
                    jh_app.review_options({"accept_from": value})

    def test_no_comment_silences_a_line_the_pull_request_adds_by_itself(self):
        for mark, origin in (({"line": 1, "added": False, "same_on_base": True}, "moved"),   # same code, same comment
                             ({"line": 1, "added": True, "same_on_base": True}, "moved"),    # moved together
                             ({"line": 1, "added": False, "same_on_base": False}, "changed"),
                             ({"line": 1, "added": True, "same_on_base": False}, "added"),
                             ({"line": 1, "added": True}, "added"),
                             ({"line": 1, "added": False}, "unplaced"),
                             ({"line": 1}, "unplaced"),
                             ({"line": 0, "added": False, "same_on_base": True}, "unplaced"),
                             ({"line": "two", "added": False, "same_on_base": True}, "unplaced"),
                             ({"line": 1, "added": False, "same_on_base": 1}, "unplaced"),
                             ({"line": 1, "added": 0, "same_on_base": False}, "unplaced")):
            counted = dict(finding(1, "critical"), extra={"ignore_comment": mark})
            self.assertEqual(jh_app.ignore_comment_origin(counted), origin, mark)
            self.assertEqual(self.verdict([counted])["result"], "fail", mark)
            self.assertEqual(self.verdict([counted], honour_ignore_comments=True)["held"], {"ignore_comment": 1}, mark)

    def test_findings_held_back_by_caps_still_fail_it(self):
        data = report([finding(1, "minor")])
        data["review"]["summary"]["capped_worst"] = "critical"
        verdict = jh_app.gate_verdict(data, jh_app.review_options({}))
        self.assertEqual(verdict["result"], "fail")
        self.assertIn("held back by the review's limits", verdict["reasons"][0])

    def test_unverified_and_explained_follow_the_review_flags(self):
        unverified = dict(finding(1, "major"), verification="unverified")
        explained = dict(finding(2, "major"), author_says="deliberate")
        verdict = self.verdict([unverified, explained])
        self.assertEqual((verdict["result"], verdict["held"]), ("pass", {"unverified": 1, "explained": 1}))
        self.assertEqual(self.verdict([unverified], include_unverified=True)["result"], "fail")
        self.assertEqual(self.verdict([explained], include_explained=True)["result"], "fail")

    def test_a_coverage_gate_failure_fails_it(self):
        data = report([], gate={"result": "fail", "coverage_result": "fail"},
                      coverage={"gate": {"text": "--min-new-coverage 80: 2 of 4 executable added lines ran"}})
        verdict = jh_app.gate_verdict(data, jh_app.review_options({}))
        self.assertEqual(verdict["reasons"], ["--min-new-coverage 80: 2 of 4 executable added lines ran"])


class LogScrub(unittest.TestCase):
    def test_a_known_secret_never_reaches_the_log(self):
        stream = io.StringIO()
        log = jh_app.Log(stream)
        token = "ghs_" + secrets.token_hex(18)
        log.secret(token)
        log("fetch failed for https://x-access-token:%s@example.invalid/a.git" % token)
        log("header %s" % base64.b64encode(("x-access-token:%s" % token).encode()).decode())
        self.assertNotIn(token, stream.getvalue())
        self.assertNotIn(base64.b64encode(("x-access-token:%s" % token).encode()).decode(), stream.getvalue())
        self.assertEqual(stream.getvalue().count("[redacted]"), 2)
        self.assertEqual(log.scrub("a %s b" % token), "a [redacted] b")


# ---------------------------------------------------------------------------------------------------------------
# Rate limits and redirects
# ---------------------------------------------------------------------------------------------------------------

@unittest.skipUnless(OPENSSL, "needs the openssl command to make a throwaway RSA key")
class RateLimits(StandInCase):
    def test_retry_after_is_honoured(self):
        self.stand_in.fault("GET", r"^/app$", 429, {"Retry-After": "7"})
        value, _ = self.reviewer().gh.call("GET", "/app", "app")
        self.assertEqual(value["slug"], SLUG)
        self.assertEqual(self.sleeps, [7])
        self.assertIn("GitHub asked to slow down (429) on GET /app: waiting 7 s", self.logs.getvalue())

    def test_an_exhausted_limit_waits_for_its_reset(self):
        now = time.time()
        self.stand_in.fault("GET", r"^/app$", 403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(now) + 30)})
        self.reviewer(clock=lambda: now).gh.call("GET", "/app", "app")
        self.assertEqual(self.sleeps, [31])

    def test_a_secondary_limit_waits_a_minute(self):
        self.stand_in.fault("GET", r"^/app$", 403, body={"message": "You have exceeded a secondary rate limit."})
        self.reviewer().gh.call("GET", "/app", "app")
        self.assertEqual(self.sleeps, [60])

    def test_it_backs_off_and_gives_up_rather_than_spin(self):
        self.stand_in.fault("GET", r"^/app$", 429, {"Retry-After": "0"}, times=10)
        with self.assertRaises(jh_app.ApiError) as caught:
            self.reviewer().gh.call("GET", "/app", "app")
        self.assertEqual(caught.exception.status, 429)
        self.assertEqual(self.sleeps, [1, 1, 1])                # never under a second, never more than 4 tries
        self.assertEqual(len(self.stand_in.api_calls("GET", r"^/app$")), 4)
        self.stand_in.faults.clear()
        self.stand_in.fault("GET", r"^/app$", 429, {"Retry-After": "999999"})
        self.reviewer().gh.call("GET", "/app", "app")
        self.assertEqual(self.sleeps[-1], jh_app.MAX_WAIT)

    def test_a_plain_refusal_is_not_retried(self):
        self.stand_in.fault("GET", r"^/app$", 403, body={"message": "Resource not accessible by integration"})
        with self.assertRaises(jh_app.ApiError) as caught:
            self.reviewer().gh.call("GET", "/app", "app")
        self.assertEqual(caught.exception.status, 403)
        self.assertEqual(self.sleeps, [])

    def test_a_redirect_is_never_followed_with_the_token(self):
        self.stand_in.fault("GET", r"^/app$", 302, {"Location": self.stand_in.url + "/api/v3/elsewhere"})
        with self.assertRaises(jh_app.ApiError) as caught:
            self.reviewer().gh.call("GET", "/app", "app")
        self.assertEqual(caught.exception.status, 302)
        self.assertEqual(self.stand_in.api_calls(pattern="elsewhere"), [])

    def test_a_next_page_off_the_api_is_refused(self):
        self.stand_in.add_comment(REPO, 30, "x", "dev")
        self.stand_in.fault("GET", r"/issues/30/comments$", 200, {"Link": '<https://evil.example/x>; rel="next"'},
                            body=[])
        reviewer = self.reviewer()
        with self.assertRaises(jh_app.ApiError) as caught:
            reviewer.gh.pages("/repos/%s/issues/30/comments" % REPO, "installation", INSTALLATION)
        self.assertIn("outside the API", str(caught.exception))


# ---------------------------------------------------------------------------------------------------------------
# Registration and the command line
# ---------------------------------------------------------------------------------------------------------------

class Registration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="jh-app-reg-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def page(self, **kw):
        args = dict(org="acme", name=None, web_url="https://github.com", webhook_url=None,
                    redirect_url="http://127.0.0.1/jankhunt42-app-registered", folder_given=True)
        args.update(kw)
        path = jh_app.register_page(os.path.join(self.tmp, "config"), **args)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        manifest = json.loads(__import__("html").unescape(re.search(r'name="manifest" value="([^"]*)"', text).group(1)))
        return path, text, manifest

    def test_the_page_asks_for_exactly_the_four_permissions(self):
        path, text, manifest = self.page()
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(manifest["default_permissions"], {"checks": "write", "pull_requests": "write",
                                                           "contents": "read", "metadata": "read"})
        self.assertNotIn("default_events", manifest)                # poll mode: no webhook, no events
        self.assertNotIn("hook_attributes", manifest)
        self.assertFalse(manifest["public"])
        self.assertEqual(manifest["name"], "jankhunt42-acme")
        self.assertRegex(text, r'action="https://github\.com/organizations/acme/settings/apps/new\?state=[\w-]{16,}"')
        self.assertIn("form-action https://github.com", text)

    def test_with_a_webhook_it_subscribes_to_the_four_events(self):
        _, text, manifest = self.page(org=None, webhook_url="https://hooks.example.com/webhook")
        self.assertEqual(manifest["hook_attributes"], {"url": "https://hooks.example.com/webhook", "active": True})
        self.assertEqual(manifest["default_events"], ["pull_request", "pull_request_review", "check_run", "check_suite"])
        self.assertIn('action="https://github.com/settings/apps/new?state=', text)

    def test_odd_input_is_refused(self):
        for kw in ({"org": "ac me"}, {"org": "<x>"}, {"name": "a" * 40}, {"web_url": "http://github.com"},
                   {"webhook_url": "http://hooks.example.com/"}, {"web_url": "https://u:p@github.com"}):
            with self.assertRaises(jh_app.AppError, msg=kw):
                self.page(**kw)


@needs_stand_in
class CommandLine(StandInCase):
    def test_register_with_the_code_stores_private_files(self):
        folder = os.path.join(self.tmp, "fresh")
        proc = _util.run_cli("app", "register", "--config-dir", folder, "--github-url", self.stand_in.url)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(KEYS["private"]) as fh:
            pem = fh.read()
        self.stand_in.conversions["code123"] = {
            "id": 999, "slug": "jankhunt42-acme", "name": "jankhunt42-acme", "pem": pem,
            "webhook_secret": "s3cret-value-for-hooks", "client_id": "Iv1.x", "client_secret": "never-kept",
            "owner": {"login": "acme"}, "html_url": self.stand_in.url + "/apps/jankhunt42-acme"}
        proc = _util.run_cli("app", "register", "--config-dir", folder, "--code", "code123")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("/apps/jankhunt42-acme/installations/new", proc.stdout)
        for name in (jh_app.KEY_FILE, jh_app.SECRET_FILE, jh_app.CONFIG_FILE):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(folder, name)).st_mode), 0o600, name)
        with open(os.path.join(folder, jh_app.KEY_FILE)) as fh:
            self.assertEqual(fh.read(), pem)
        with open(os.path.join(folder, jh_app.CONFIG_FILE)) as fh:
            config = json.load(fh)
        self.assertEqual((config["app_id"], config["slug"], config["web_url"]), (999, "jankhunt42-acme", self.stand_in.url))
        self.assertNotIn("never-kept", json.dumps(config))
        for text in (proc.stdout, proc.stderr):
            self.assertNotIn("PRIVATE KEY", text)
            self.assertNotIn("s3cret", text)
        self.assertEqual(self.stand_in.api_calls("POST", r"/app-manifests/code123/conversions$")[0]["headers"].get(
            "Authorization"), None)
        again = _util.run_cli("app", "register", "--config-dir", folder, "--code", "code123")
        self.assertEqual(again.returncode, 2)
        self.assertIn("already holds a registered App", again.stderr)

    def test_review_once_posts_and_exits_with_the_gate(self):
        repo = Repo(self.stand_in)
        head = repo.commit({"config.py": SECRET_LINE}, "c", branch="feature")
        repo.pull(40, head)
        dry = _util.run_cli("app", "review-once", "--config-dir", self.folder, "--repo", REPO, "--pr", "40",
                            "--dry-run")
        self.assertEqual(dry.returncode, 1, dry.stderr)
        self.assertTrue(dry.stdout.startswith(jh_app.MARKER))
        self.assertEqual(self.stand_in.check_runs, {})
        proc = _util.run_cli("app", "review-once", "--config-dir", self.folder, "--repo", REPO, "--pr", "40",
                             "--fail-on", "blocker", "--no-images")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        run = self.last_run()
        self.assertEqual(run["conclusion"], "success")             # nothing at blocker
        self.assertIsNone(run["images"])
        self.assertNotIn("ghs_", proc.stderr + proc.stdout)

    def test_poll_once_from_the_command_line(self):
        repo = Repo(self.stand_in)
        head = repo.commit({"lib.py": "x = 1\n"}, "c", branch="feature")
        repo.pull(41, head)
        proc = _util.run_cli("app", "poll", "--config-dir", self.folder, "--once")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.last_run()["conclusion"], "success")
        self.assertIn("poll: pass 1", proc.stderr)

    def test_actions_and_arguments_are_required(self):
        self.assertEqual(_util.run_cli("app").returncode, 2)
        self.assertEqual(_util.run_cli("app", "review-once", "--pr", "1").returncode, 2)
        proc = _util.run_cli("app", "review-once", "--config-dir", self.folder, "--repo", "../x", "--pr", "1")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--repo must be OWNER/NAME", proc.stderr)


# ---------------------------------------------------------------------------------------------------------------
# Ignore comments a pull request adds never silence the gate unless the operator says so
# ---------------------------------------------------------------------------------------------------------------

IGNORED_SECRET = "import os\n# jankhunt42: ignore JH101\n" + SECRET_LINE       # the comment on line 2, the finding on 3
INDENTED_SECRET = ("import os\n\n\ndef settings():\n    # jankhunt42: ignore JH101\n    " + SECRET_LINE +
                   "    return password\n")                          # the same comment and code, moved: lines 5 and 6


@needs_stand_in
class IgnoreComments(StandInCase):
    def setUp(self):
        super().setUp()
        self.repo = Repo(self.stand_in)
        self.head = self.repo.commit({"config.py": IGNORED_SECRET}, "hide it", branch="feature")
        self.repo.pull(50, self.head)
        self.comment_link = "[line 2](%s/acme/widget/blob/%s/config.py#L2)" % (self.stand_in.url, self.head)

    def posted(self):
        return [self.stand_in.bot_comments(REPO, 50)[0]["body"], self.last_run()["output"]["summary"]]

    def jh101(self):
        return [a for a in self.last_run()["annotations"] if a["title"].startswith("JH101")][0]

    def test_an_added_ignore_comment_fails_the_gate_by_default(self):
        with Recorder() as rec:
            self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 50), "fail")
        review = [argv for argv, _ in rec.calls if "review" in argv and "--json" in argv]
        self.assertEqual(len(review), 1)
        self.assertIn("--no-inline-ignore", review[0])
        self.assertEqual(self.last_run()["conclusion"], "failure")
        note = self.jh101()
        self.assertEqual((note["start_line"], note["annotation_level"]), (3, "failure"))
        self.assertIn("(ignore comment on line 2)", note["title"])
        self.assertIn("An ignore comment on line 2, added or rewritten by this pull request, would hide this finding. "
                      "On a line this pull request adds a comment silences nothing by itself, so it counts.",
                      note["message"])
        for text in self.posted():
            self.assertIn("❌ **Gate failed** (fail on major): 1 critical on changed lines.", text)
            self.assertIn("> 🙈 1 of these findings carries an ignore comment on a line this pull request adds, where a "
                          "comment silences nothing by itself, so it counts until someone other than the author accepts "
                          "it in a review, or the author does as an admin of the repository (a bypass) (listed under 🙈 "
                          "Hidden by an ignore comment).", text)
            self.assertIn("| 🙈 hidden by a comment this pull request adds | 1 finding on changed lines; counted like "
                          "any other, because comments a pull request adds do not silence the gate |", text)
            self.assertIn("<details><summary><b>🙈 Hidden by an ignore comment</b> (1)</summary>", text)
            self.assertIn("`jankhunt42: ignore` comments would hide these findings, each on a line this pull request "
                          "adds. There a comment silences nothing by itself", text)
            self.assertIn("Comments over lines the pull request does not change are obeyed as before. So these findings "
                          "count like any other, unless someone the operator allows accepts them in a review.", text)
            self.assertIn("| %s | this pull request: counted |" % self.comment_link, text)
            self.assertIn("Hardcoded secret · 🙈 ignore comment on line 2, added or rewritten by this pull request", text)
            self.assertIn("| Ignore comments in the code | obeyed on lines this pull request does not change; on a line "
                          "it adds, not obeyed by themselves (comments it adds or rewrites, old ones over new or changed "
                          "code, old ones moved or re-indented): findings they would hide are listed and counted like "
                          "any other, unless accepted in a review |", text)

    def test_with_the_operator_option_it_passes_and_the_finding_is_listed_as_hidden(self):
        self.assertEqual(self.reviewer({"honour_ignore_comments": True}).review_number(INSTALLATION, REPO, 50), "pass")
        self.assertEqual(self.last_run()["conclusion"], "success")
        note = self.jh101()
        self.assertEqual(note["annotation_level"], "notice")
        self.assertIn("The operator honours such comments, so it did not count toward the gate.", note["message"])
        for text in self.posted():
            self.assertIn("✅ **Gate passed** (fail on major)", text)
            self.assertIn("> Not counted by the gate: 1 hidden by an ignore comment the operator honours", text)
            self.assertIn("| 🙈 hidden by a comment this pull request adds | 1 finding on changed lines; not counted by "
                          "the gate, because the operator honours these comments |", text)
            self.assertIn("<details><summary><b>🙈 Hidden by an ignore comment</b> (1)</summary>", text)
            self.assertIn("The operator honours these comments, so none of these findings counted toward the gate.", text)
            self.assertIn("| %s | this pull request: honoured, not counted |" % self.comment_link, text)
            self.assertIn("obeyed on lines this pull request does not change, and on lines it adds by the operator's "
                          "choice: findings they would hide are listed and not counted", text)
            self.assertNotIn("> 🙈", text)

    def on_main(self, base_files, head_files):
        """Pull request 51: main gets `base_files` first, then the pull request changes them to `head_files`."""
        base = self.repo.commit(base_files, "main as it was")
        self.repo.push(base, "refs/heads/main")
        head = self.repo.commit(head_files, "the change", branch="kept")
        self.repo.pull(51, head, head_ref="kept", base=base)
        return head

    def texts(self):
        return [self.stand_in.bot_comments(REPO, 51)[0]["body"], self.last_run()["output"]["summary"]]

    def jh101_notes(self):
        return [a for a in self.last_run()["annotations"] if a["title"].startswith("JH101")]

    def test_a_finding_moved_with_its_comment_counts_until_a_reviewer_accepts_it(self):
        head = self.on_main({"config.py": IGNORED_SECRET}, {"config.py": INDENTED_SECRET})
        reviewer = self.reviewer()
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "fail")
        note = self.jh101_notes()[0]
        self.assertEqual((note["start_line"], note["annotation_level"]), (6, "failure"))
        self.assertIn("An ignore comment on line 5, from the base branch, would hide this finding. The base branch had "
                      "the same finding under the same comment, but this pull request moves or re-indents it, and the "
                      "code around it may have changed, so it counts.", note["message"])
        link = "[line 5](%s/acme/widget/blob/%s/config.py#L5)" % (self.stand_in.url, head)
        for text in self.texts():
            self.assertIn("❌ **Gate failed** (fail on major): 1 critical on changed lines.", text)
            self.assertIn("| 🙈 moved or re-indented under a comment from the base branch | 1 finding on changed lines; "
                          "counted like any other, because the code around it may have changed |", text)
            self.assertIn("| %s | from `main`, same code, moved: counted |" % link, text)
            self.assertIn("Hardcoded secret · 🙈 ignore comment on line 5, from the base branch with the same code, moved "
                          "or re-indented by this pull request", text)
            self.assertNotIn("Not counted by the gate", text)
        name = self.last_run()["output"]["summary"].split("jankhunt42 accept ")[1].split()[0]
        self.stand_in.permissions["lead"] = "write"
        self.stand_in.add_review(REPO, 51, "Only re-indented.\njankhunt42 accept %s" % name, "lead")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "pass")
        for text in self.texts():
            self.assertIn("| %s | from `main`, same code, moved: accepted by `lead` in a review, not counted |" % link, text)

    def test_new_code_under_a_line_above_comment_from_main_counts(self):
        head = self.on_main({"config.py": "import os\n# jankhunt42: ignore JH101\nTIMEOUT = 5\n"},
                            {"config.py": IGNORED_SECRET})
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 51), "fail")
        note = self.jh101_notes()[0]
        self.assertEqual((note["start_line"], note["annotation_level"]), (3, "failure"))
        self.assertIn("An ignore comment on line 2, from the base branch, would hide this finding, but the code under it "
                      "is new in this pull request: the comment was written for the code that was there before, so the "
                      "finding counts.", note["message"])
        link = "[line 2](%s/acme/widget/blob/%s/config.py#L2)" % (self.stand_in.url, head)
        for text in self.texts():
            self.assertIn("❌ **Gate failed** (fail on major): 1 critical on changed lines.", text)
            self.assertIn("> 🙈 1 of these findings carries an ignore comment on a line this pull request adds, where a "
                          "comment silences nothing by itself, so it counts until someone other than the author accepts "
                          "it in a review", text)
            self.assertIn("| 🙈 new code under a comment from the base branch | 1 finding on changed lines; counted like "
                          "any other, because the comment was written for the code that was there before |", text)
            self.assertIn("| %s | from `main`, over changed code: counted |" % link, text)
            self.assertIn("Hardcoded secret · 🙈 ignore comment on line 2, from the base branch, over code this pull "
                          "request changes", text)
            self.assertNotIn("🙈 moved or re-indented", text)

    def test_a_changed_value_under_a_comment_from_main_counts(self):
        self.on_main({"config.py": IGNORED_SECRET}, {"config.py": IGNORED_SECRET.replace("hunter2", "hunter9")})
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 51), "fail")
        for text in self.texts():
            self.assertIn("| 🙈 new code under a comment from the base branch | 1 finding on changed lines;", text)

    def test_an_ignore_file_comment_from_main_does_not_cover_new_code(self):
        self.on_main({"config.py": "import os\n# jankhunt42: ignore-file JH101\n\nTIMEOUT = 5\n"},
                     {"config.py": "import os\n# jankhunt42: ignore-file JH101\n\nTIMEOUT = 5\n" + SECRET_LINE})
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 51), "fail")
        self.assertEqual(self.jh101_notes()[0]["annotation_level"], "failure")
        for text in self.texts():
            self.assertIn("| 🙈 new code under a comment from the base branch | 1 finding on changed lines;", text)

    def test_a_comment_the_pull_request_rewrites_counts(self):
        self.on_main({"config.py": "import os\n# jankhunt42: ignore JH101\nTIMEOUT = 5\n"},
                     {"config.py": IGNORED_SECRET.replace("ignore JH101", "ignore JH101 (test data)")})
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 51), "fail")
        for text in self.texts():
            self.assertIn("| 🙈 hidden by a comment this pull request adds | 1 finding on changed lines;", text)
            self.assertNotIn("🙈 moved or re-indented", text)

    def test_a_copy_of_an_accepted_line_counts(self):
        self.on_main({"config.py": IGNORED_SECRET}, {"config.py": IGNORED_SECRET + "\n# jankhunt42: ignore JH101\n" +
                                                     SECRET_LINE})
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 51), "fail")
        self.assertEqual([(a["start_line"], a["annotation_level"]) for a in self.jh101_notes()], [(6, "failure")])
        for text in self.texts():
            self.assertIn("❌ **Gate failed** (fail on major): 1 critical on changed lines.", text)
            self.assertNotIn("🙈 moved or re-indented", text)

    def test_a_moved_finding_beside_an_added_one(self):
        self.on_main({"config.py": IGNORED_SECRET}, {"config.py": INDENTED_SECRET, "settings.py": IGNORED_SECRET})
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 51), "fail")
        for text in self.texts():
            self.assertIn("| 🙈 moved or re-indented under a comment from the base branch | 1 finding on changed lines;",
                          text)
            self.assertIn("| 🙈 hidden by a comment this pull request adds | 1 finding on changed lines; counted like "
                          "any other, because comments a pull request adds do not silence the gate |", text)
            self.assertIn("❌ **Gate failed** (fail on major): 2 critical on changed lines.", text)

    def changed_under_main(self, overrides=None):
        """Pull request 51 changes the value under a comment kept on main: it fails until someone accepts it."""
        self.on_main({"config.py": IGNORED_SECRET}, {"config.py": IGNORED_SECRET.replace("hunter2", "hunter9")})
        reviewer = self.reviewer(overrides)
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "fail")
        name = self.last_run()["output"]["summary"].split("jankhunt42 accept ")[1].split()[0]
        self.assertRegex(name, r"^[0-9a-f]{16}$")
        return reviewer, name

    def test_a_reviewer_with_write_access_accepts_a_finding_and_the_next_poll_passes(self):
        reviewer, name = self.changed_under_main()
        for text in self.texts():
            self.assertIn("To accept this finding, someone other than the author of this pull request, with write "
                          "access to the repository, can submit a review of it (a comment or an approval) holding "
                          "this line:\n\n```\njankhunt42 accept %s\n```" % name, text)
            self.assertIn("| from `main`, over changed code: counted | `%s` |" % name, text)
        self.stand_in.permissions["lead"] = "write"
        self.stand_in.add_review(REPO, 51, "Rotated already.\njankhunt42 accept %s" % name, "lead")
        runs = len(self.stand_in.check_runs)
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "pass")    # same head: the review changed
        self.assertEqual(len(self.stand_in.check_runs), runs + 1)
        note = self.jh101_notes()[0]
        self.assertEqual(note["annotation_level"], "notice")
        self.assertIn("An ignore comment on line 2, from the base branch, would hide this finding. lead accepted it in "
                      "a review of this pull request, so it did not count toward the gate.", note["message"])
        for text in self.texts():
            self.assertIn("✅ **Gate passed** (fail on major)", text)
            self.assertIn("| 🙈 accepted in a review of this pull request | 1 finding on changed lines; accepted by "
                          "`lead`, so not counted by the gate |", text)
            self.assertIn("> Not counted by the gate: 1 accepted in a review of this pull request", text)
            self.assertIn("| from `main`, over changed code: accepted by `lead` in a review, not counted | `%s` |" % name,
                          text)
            self.assertNotIn("To accept this finding", text)
            self.assertNotIn("@lead", text)
            self.assertIn("Hardcoded secret · 🙈 ignore comment on line 2, from the base branch, over code this pull "
                          "request changes; accepted by `lead` in a review |", text)
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "seen")    # nothing changed since
        self.assertEqual(len(self.stand_in.check_runs), runs + 1)

    def test_the_author_a_reader_a_bot_and_a_dismissed_review_accept_nothing(self):
        reviewer, name = self.changed_under_main({"author_bypass": "none"})
        self.stand_in.permissions.update({"dev": "admin", "reader": "read", "helper[bot]": "admin", "gone": "write",
                                          "builder": "admin"})
        line = "jankhunt42 accept %s" % name
        self.stand_in.add_review(REPO, 51, line, "dev")                       # the pull request's author
        self.stand_in.add_review(REPO, 51, line, "DEV")                       # the same login, other case
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "seen")   # nothing a reviewer could use
        self.stand_in.add_review(REPO, 51, line, "reader")
        self.stand_in.add_review(REPO, 51, line, "helper[bot]", kind="Bot")
        self.stand_in.add_review(REPO, 51, line, "builder", kind="Bot")          # a bot account with a plain login
        self.stand_in.add_review(REPO, 51, line, "gone", state="DISMISSED")
        self.stand_in.add_review(REPO, 51, line, "stranger")                  # no access: GitHub says 404
        self.stand_in.add_review(REPO, 51, "> " + line, "lead")              # quoting the line is not accepting
        self.stand_in.permissions["lead"] = "write"
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "fail")
        for text in self.texts():
            self.assertNotIn("accepted by", text)
            self.assertNotIn("The author can do the same", text)
            self.assertIn("| Accepting a finding an ignore comment would hide | in a review of the pull request, by "
                          "someone with write access (maintain and admin included) other than its author; never by its "
                          "author |", text)

    def test_an_admin_author_accepts_their_own_finding_as_a_bypass(self):
        reviewer, name = self.changed_under_main()
        for text in self.texts():
            self.assertIn("so it counts until someone other than the author accepts it in a review, or the author does "
                          "as an admin of the repository (a bypass) (listed under", text)
            self.assertIn("The author can do the same if they are an admin of the repository (GitHub lets an author "
                          "leave a comment review on their own pull request): that is recorded as a bypass.", text)
            self.assertIn("other than its author; by its author only as an admin, recorded as a bypass |", text)
        self.stand_in.permissions["dev"] = "write"                              # the author, without admin access
        self.stand_in.add_review(REPO, 51, "jankhunt42 accept %s" % name, "dev")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "fail")
        self.assertNotIn("accepted by", self.last_run()["output"]["summary"])
        self.stand_in.permissions["dev"] = "admin"
        self.stand_in.add_review(REPO, 51, "Solo repository.\njankhunt42 accept %s" % name, "dev", state="APPROVED")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "pass")
        note = self.jh101_notes()[0]
        self.assertEqual(note["annotation_level"], "notice")
        self.assertIn("An ignore comment on line 2, from the base branch, would hide this finding. dev, the author of "
                      "this pull request and an admin of the repository, accepted it in a review as a bypass, so it did "
                      "not count toward the gate.", note["message"])
        for text in self.texts():
            self.assertIn("✅ **Gate passed** (fail on major)", text)
            self.assertIn("> Not counted by the gate: 1 accepted by the pull request's author as an admin (a bypass)",
                          text)
            self.assertIn("| 🙈 bypassed by the author, an admin | 1 finding on changed lines; accepted by the pull "
                          "request's own author `dev` as an admin of the repository, so not counted by the gate |", text)
            self.assertNotIn("🙈 accepted in a review of this pull request", text)
            self.assertIn("| from `main`, over changed code: accepted by its author `dev`, an admin, as a bypass; not "
                          "counted | `%s` |" % name, text)
            self.assertIn("request changes; accepted by its author `dev`, an admin, as a bypass |", text)
            self.assertIn("| Findings at or above major hidden by an ignore comment and accepted in a review by the pull "
                          "request's own author, an admin of the repository: a bypass, not counted by the gate (listed "
                          "under 🙈) | 1 |", text)
        self.stand_in.permissions["dev"] = "write"                              # access lost: the bypass goes with it
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51, force=True), "fail")

    def test_the_authors_own_review_counts_only_with_the_bypass_on(self):
        name = "0123456789abcdef"
        self.stand_in.permissions.update({"dev": "admin", "lead": "write"})
        requests = [("DEV", [name]), ("lead", ["fedcba9876543210"])]
        self.stand_in.permissions["DEV"] = "admin"
        self.assertEqual(self.reviewer().allowed(INSTALLATION, REPO, requests, "dev"),
                         {name: ("DEV", True), "fedcba9876543210": ("lead", False)})
        self.assertEqual(self.reviewer({"author_bypass": "none"}).allowed(INSTALLATION, REPO, requests, "dev"),
                         {"fedcba9876543210": ("lead", False)})
        self.assertEqual(self.reviewer({"accept_from": "none"}).allowed(INSTALLATION, REPO, requests, "dev"),
                         {name: ("DEV", True)})
        self.assertEqual(self.reviewer().allowed(INSTALLATION, REPO, requests, None), {})   # author unknown

    def test_a_reviewers_acceptance_comes_before_the_authors_bypass(self):
        reviewer, name = self.changed_under_main()
        self.stand_in.permissions.update({"dev": "admin", "lead": "write"})
        self.stand_in.add_review(REPO, 51, "jankhunt42 accept %s" % name, "dev")
        self.stand_in.add_review(REPO, 51, "jankhunt42 accept %s" % name, "lead")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "pass")
        for text in self.texts():
            self.assertIn("accepted by `lead` in a review, not counted", text)
            self.assertNotIn("bypass;", text)
            self.assertNotIn("🙈 bypassed by the author", text)

    def test_with_accept_from_none_only_the_admin_author_accepts(self):
        reviewer, name = self.changed_under_main({"accept_from": "none"})
        for text in self.texts():
            self.assertIn("To accept this finding, the author of this pull request, if an admin of the repository, can "
                          "submit a review of it holding this line, which is recorded as a bypass:", text)
            self.assertIn("| Accepting a finding an ignore comment would hide | in a review of the pull request, only "
                          "by its author as an admin, recorded as a bypass |", text)
            self.assertIn("so it counts until the author accepts it in a review as an admin of the repository (a "
                          "bypass)", text)
        self.stand_in.permissions.update({"dev": "admin", "lead": "admin"})
        self.stand_in.add_review(REPO, 51, "jankhunt42 accept %s" % name, "lead")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "fail")       # nobody else, not even an admin
        self.stand_in.add_review(REPO, 51, "jankhunt42 accept %s" % name, "dev")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "pass")
        self.assertIn("accepted by its author `dev`, an admin, as a bypass", self.last_run()["output"]["summary"])

    def test_an_acceptance_does_not_reach_code_changed_after_it(self):
        reviewer, name = self.changed_under_main()
        self.stand_in.permissions["lead"] = "write"
        self.stand_in.add_review(REPO, 51, "jankhunt42 accept %s" % name, "lead")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "pass")
        head = self.repo.commit({"config.py": IGNORED_SECRET.replace("hunter2", "hunter7")}, "again", branch="kept")
        self.repo.pull(51, head, head_ref="kept", base=self.stand_in.pulls[REPO][51]["base"]["sha"])
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "fail")
        summary = self.last_run()["output"]["summary"]
        self.assertNotIn("accepted by", summary)
        self.assertNotIn(name, summary)

    def test_admin_only_and_nobody(self):
        reviewer, name = self.changed_under_main({"accept_from": "admin"})
        self.stand_in.permissions.update({"lead": "write", "owner": "admin"})
        self.stand_in.add_review(REPO, 51, "jankhunt42 accept %s" % name, "lead")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "fail")
        self.assertIn("with admin access to the repository", self.last_run()["output"]["summary"])
        self.stand_in.add_review(REPO, 51, "jankhunt42 accept %s" % name, "owner")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "pass")
        self.assertIn("accepted by `owner`", self.last_run()["output"]["summary"])

        before = len(self.stand_in.api_calls("GET", r"/reviews"))
        nobody = self.reviewer({"accept_from": "none", "author_bypass": "none"})
        self.assertEqual(nobody.review_number(INSTALLATION, REPO, 51, force=True), "fail")
        self.assertEqual(len(self.stand_in.api_calls("GET", r"/reviews")), before)   # reviews not even read
        for text in self.texts():
            self.assertNotIn("jankhunt42 accept", text)
            self.assertIn("| Accepting a finding an ignore comment would hide | off: findings ignore comments would "
                          "hide cannot be accepted in the pull request |", text)

    def test_reviews_that_cannot_be_listed_accept_nothing_and_are_asked_again(self):
        self.on_main({"config.py": IGNORED_SECRET}, {"config.py": IGNORED_SECRET.replace("hunter2", "hunter9")})
        self.stand_in.fault("GET", r"/pulls/51/reviews", 502)
        reviewer = self.reviewer()
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "fail")
        self.assertIn("its reviews could not be listed (502), so nothing in them is accepted", self.logs.getvalue())
        name = self.last_run()["output"]["summary"].split("jankhunt42 accept ")[1].split()[0]
        self.stand_in.permissions["lead"] = "write"
        self.stand_in.add_review(REPO, 51, "jankhunt42 accept %s" % name, "lead")
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, 51), "pass")

    def test_the_command_line_switch(self):
        args = ["app", "review-once", "--config-dir", self.folder, "--repo", REPO, "--pr", "50"]
        self.assertEqual(_util.run_cli(*args).returncode, 1)
        self.assertEqual(self.last_run()["conclusion"], "failure")
        proc = _util.run_cli(*(args + ["--honour-ignore-comments"]))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.last_run()["conclusion"], "success")

    def test_the_command_line_says_who_may_accept(self):
        args = ["app", "review-once", "--config-dir", self.folder, "--repo", REPO, "--pr", "50"]
        self.assertEqual(_util.run_cli(*(args + ["--author-bypass", "none"])).returncode, 1)
        self.assertIn("(maintain and admin included) other than its author; never by its author |",
                      self.last_run()["output"]["summary"])
        self.assertEqual(_util.run_cli(*(args + ["--accept-from", "none", "--author-bypass", "none"])).returncode, 1)
        self.assertIn("| Accepting a finding an ignore comment would hide | off: findings ignore comments would hide "
                      "cannot be accepted in the pull request |", self.last_run()["output"]["summary"])

    def test_an_app_beside_a_review_that_cannot_list_them_says_so(self):
        with mock.patch.object(jh_app, "review_takes", return_value=False), Recorder() as rec:
            self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 50), "pass")
        review = [argv for argv, _ in rec.calls if "review" in argv and "--json" in argv]
        self.assertNotIn("--no-inline-ignore", review[0])
        for text in self.posted():
            self.assertIn("| 🙈 hidden by an ignore comment | ❔ not listed: this release's review obeys ignore "
                          "comments, so findings they hide are only counted under set aside |", text)
            self.assertIn("| Findings hidden by ignore comments in the code | 1 |", text)
            self.assertIn("obeyed by this release's review: findings they hide are not listed", text)


# ---------------------------------------------------------------------------------------------------------------
# Size limits, checked before anything is fetched
# ---------------------------------------------------------------------------------------------------------------

@needs_stand_in
class SizeLimits(StandInCase):
    def setUp(self):
        super().setUp()
        self.repo = Repo(self.stand_in)
        self.head = self.repo.commit({"lib.py": "x = 1\n"}, "c", branch="feature")

    def refused(self, number, text, limit, overrides=None):
        reviewer = self.reviewer(overrides)
        self.assertEqual(reviewer.review_number(INSTALLATION, REPO, number), "error")
        run = self.last_run()
        self.assertEqual((run["status"], run["conclusion"]), ("completed", "neutral"))
        self.assertEqual(run["output"]["title"], "Review could not run: over the %s limit" % limit)
        self.assertIn(text, run["output"]["summary"])
        self.assertIn(text, self.stand_in.bot_comments(REPO, number)[0]["body"])
        self.assertEqual(self.stand_in.git_requests, [])           # nothing was fetched
        jh_app.poll_once(reviewer)                                  # and it is not tried again for this head
        self.assertEqual(len(self.stand_in.api_calls("POST", r"/check-runs$")), 1)

    def test_a_repository_over_the_size_limit(self):
        self.stand_in.repos[INSTALLATION][0]["size"] = 3 * 1024 * 1024          # in KB, as GitHub states it
        self.repo.pull(60, self.head)
        self.refused(60, "the repository is 3,072 MB, over the limit of 2,048 MB (--max-repo-mb); nothing was "
                         "fetched", "repository size")

    def test_a_pull_request_changing_too_many_files(self):
        self.repo.pull(61, self.head, changed_files=3001)
        self.refused(61, "the pull request changes 3,001 files, over the limit of 3,000 (--max-changed-files)",
                     "changed files")

    def test_a_pull_request_adding_too_many_lines(self):
        self.repo.pull(62, self.head, additions=200001)
        self.refused(62, "the pull request adds 200,001 lines, over the limit of 200,000 (--max-added-lines)",
                     "added lines")

    def test_the_operator_sets_the_limits(self):
        self.repo.pull(63, self.head, additions=10, changed_files=1)
        self.refused(63, "the pull request adds 10 lines, over the limit of 5 (--max-added-lines)", "added lines",
                     {"max_added_lines": 5})
        proc = _util.run_cli("app", "review-once", "--config-dir", self.folder, "--repo", REPO, "--pr", "63",
                             "--max-changed-files", "1", "--max-repo-mb", "1", "--max-added-lines", "10")
        self.assertEqual(proc.returncode, 0, proc.stderr)          # at each limit, not over it
        self.assertEqual(self.last_run()["conclusion"], "success")

    def test_a_poll_reads_the_counts_from_the_pull_request_itself(self):
        self.repo.pull(64, self.head, additions=200001)
        jh_app.poll_once(self.reviewer())
        self.assertEqual(len(self.stand_in.api_calls("GET", r"/pulls/64$")), 1)   # the list leaves them out
        self.assertEqual(self.last_run()["conclusion"], "neutral")
        self.assertEqual(self.stand_in.git_requests, [])

    def test_too_little_disk_space_for_twice_the_repository(self):
        self.stand_in.repos[INSTALLATION][0]["size"] = 600 * 1024
        self.repo.pull(65, self.head)
        usage = __import__("collections").namedtuple("usage", "total used free")
        with mock.patch.object(jh_app.shutil, "disk_usage", return_value=usage(10 ** 12, 0, 1000 * 1024 * 1024)):
            self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 65), "error")
        self.assertIn("the work folder has 1,000 MB free; fetching this repository (600 MB) needs at least twice its "
                      "size, 1,200 MB", self.last_run()["output"]["summary"])
        self.assertEqual(self.last_run()["output"]["title"], "Review could not run")
        self.assertEqual(self.stand_in.git_requests, [])
        with mock.patch.object(jh_app.shutil, "disk_usage", return_value=usage(10 ** 12, 0, 1200 * 1024 * 1024)):
            self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 65), "pass")   # tried again: enough now

    def test_without_the_counts_nothing_is_fetched(self):
        del self.stand_in.repos[INSTALLATION][0]["size"]
        self.repo.pull(66, self.head)
        self.assertEqual(self.reviewer().review_number(INSTALLATION, REPO, 66), "error")
        self.assertIn("GitHub did not state the repository&#x27;s size, so the size limits could not be checked",
                      self.last_run()["output"]["summary"])
        self.assertEqual(self.stand_in.git_requests, [])


# ---------------------------------------------------------------------------------------------------------------
# Where requests go: github.com and a GitHub Enterprise Server (URLs built, nothing sent)
# ---------------------------------------------------------------------------------------------------------------

class Urls(unittest.TestCase):
    def built(self, web_url):
        config = jh_app.Config(tempfile.gettempdir(), {"web_url": web_url} if web_url else {})
        sent = []

        def capture(req):
            sent.append(req.full_url)
            return 200, {}, b"{}"
        gh = jh_app.GitHub(config, jh_app.Log(io.StringIO()))
        gh._send = capture
        gh.call("GET", "/repos/acme/widget", None)
        fetcher = jh_app.Fetcher(config, jh_app.review_options({}), jh_app.Log(io.StringIO()))
        return config.api_url, sent[0], fetcher.repo_url(REPO)

    def test_github_com_uses_api_github_com_and_github_com_for_git(self):
        for web in (None, "https://github.com", "https://github.com/"):
            self.assertEqual(self.built(web), ("https://api.github.com", "https://api.github.com/repos/acme/widget",
                                               "https://github.com/acme/widget.git"), web)

    def test_an_enterprise_server_gets_api_v3(self):
        self.assertEqual(self.built("https://ghe.example.com"),
                         ("https://ghe.example.com/api/v3", "https://ghe.example.com/api/v3/repos/acme/widget",
                          "https://ghe.example.com/acme/widget.git"))

    def test_the_code_exchange_goes_to_the_same_api(self):
        for web, api in (("https://github.com", "https://api.github.com"),
                         ("https://ghe.example.com", "https://ghe.example.com/api/v3")):
            folder = tempfile.mkdtemp(prefix="jh-app-url-")
            self.addCleanup(shutil.rmtree, folder, True)
            with open(os.path.join(folder, jh_app.CONFIG_FILE), "w") as fh:
                json.dump({"web_url": web}, fh)
            seen = []

            class Opener:
                def open(self, req, timeout=None):
                    seen.append(req.full_url)
                    raise urllib.error.URLError("not sent in a test")
            with self.assertRaises(jh_app.ApiError):
                jh_app.register_code(folder, "abc123", jh_app.Log(io.StringIO()), opener=Opener())
            self.assertEqual(seen, ["%s/app-manifests/abc123/conversions" % api])


if __name__ == "__main__":
    unittest.main()
