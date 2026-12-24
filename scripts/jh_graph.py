#!/usr/bin/env python3
"""Typed connectivity graph, endpoint sanitizing, CIA reachability, and
exposure classification for `jankhunt42 map` and `jankhunt42 passport`.

The graph is a *static* picture: every edge records how it was learned
(`verification`) and what it may allow (`capability`). Nothing here proves
runtime access. A connection string is not a grant, an SDK import is not a
data flow, and an unknown capability is never treated as read-only.

Direction convention (fixed, tested by an independent oracle in tests/):
an edge `A -> B` means "A acts on B" (A connects to, reads, writes, calls,
authenticates as, or depends on B). Blast radius walks edges forward from a
principal (an application or workload). Availability additionally reports
the principals that depend on anything the principal could disrupt.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import urllib.parse
from collections import deque
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

MAP_SCHEMA = "jankhunt.map.v1"
EXPOSURE_MODEL = "jankhunt.exposure.v2"

NODE_KINDS = ("application", "workload", "identity", "database", "api", "storage",
              "queue", "external", "unknown")
PRINCIPAL_KINDS = ("application", "workload")
ASSET_KINDS = ("database", "api", "storage", "queue", "external", "unknown", "workload", "application")
EDGE_KINDS = ("connects", "authenticates-as", "reads", "writes", "deletes", "administers",
              "calls", "publishes", "exports", "depends-on")
CAPABILITIES = ("none", "read", "write", "delete", "admin", "unknown")
CAP_RANK = {"none": 0, "read": 1, "write": 2, "delete": 3, "admin": 4, "unknown": -1}
VERIFICATIONS = ("provider-verified", "observed", "declared", "inferred", "unknown", "refuted")
VER_RANK = {"refuted": -1, "unknown": 0, "inferred": 1, "declared": 2, "observed": 2,
            "provider-verified": 3}
CONFIDENCES = ("low", "medium", "high")
CONF_RANK = {"low": 0, "medium": 1, "high": 2}
SENSITIVITIES = ("public", "internal", "confidential", "restricted", "unknown")
CRITICALITIES = ("low", "medium", "high", "critical", "unknown")
ENVIRONMENTS = ("production", "non-production", "unknown")
TRUST_DOMAINS = ("local", "internal", "external", "unknown")

# Evidence tiers for paths: a path is only as strong as its weakest edge.
TIER_NAMES = {3: "verified", 2: "supported", 1: "inferred", 0: "unknown"}
TIER_BY_NAME = {v: k for k, v in TIER_NAMES.items()}
IMPACTS = ("confidentiality", "integrity", "availability")
EXPOSURE_CLASSES = ("Unknown", "Low", "Moderate", "High", "Critical")
EXPOSURE_RANK = {"Low": 1, "Moderate": 2, "High": 3, "Critical": 4, "Unknown": 0}

MAX_NODES = 5000
MAX_EDGES = 20000
MAX_EVIDENCE = 50000
DEFAULT_DEPTH = 4
MAX_DEPTH = 8


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(text: str, n: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:n]


# ---------------------------------------------------------------------------
# Sanitizing: applied before hashing, display, logging, or persistence.
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"(?<![A-Za-z])([a-zA-Z][a-zA-Z0-9+.\-]{0,30})://([^\s'\"`<>(){},;\\]+)")
# a URL whose slashes are escaped as JSON may write them (mysql:\/\/user:pass@host\/db), also with the backslash
# doubled in a source literal (mysql:\\/\\/...) or in JSON inside JSON (mysql:\\\/\\\/...): for masking only, the
# map reads its endpoints from the JSON value itself
_ESCAPED_URL_RE = re.compile(r"(?<![A-Za-z])([a-zA-Z][a-zA-Z0-9+.\-]{0,30}):\\{1,3}/\\{1,3}/"
                             r"((?:[^\s'\"`<>(){},;\\]|\\{1,3}/)+)")
_ESCAPED_SLASH_RE = re.compile(r"\\{1,3}/")
# names whose value is a credential or a user name: password=..., "user id" = ..., token: ...
_KV_SECRET_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"accountkey|sharedaccesskey|sharedaccesssignature|sig|client[_-]?secret|"
    r"user\s*id|uid|username|user)\s*[=:]\s*")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)
_JWT_RE = re.compile(r"\beyJ(?:[A-Za-z0-9_\-]{8,2000}|(?:(?!\beyJ)[A-Za-z0-9_\-]){8,})\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
_LONG_SECRETISH_RE = re.compile(r"(?<![A-Za-z0-9/+_\-])[A-Za-z0-9+/_\-]{40,}={0,2}(?![A-Za-z0-9/+_\-])")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


_URL_AUTHORITY_END_RE = re.compile(r"[/?#]")


def _strip_url(match: "re.Match[str]") -> str:
    scheme, rest = match.group(1), match.group(2)
    authority = _URL_AUTHORITY_END_RE.split(rest, 1)[0]
    if "***REDACTED" in authority and "@" not in authority:
        # a mask took the rest of the authority, its '@' included (user:${DB_PASS:-...}@host read to the end of
        # the line): what stands before the mask is a user name or a host, and nothing here says which
        return "%s://<redacted>" % scheme
    try:
        parts = urllib.parse.urlsplit("%s://%s" % (scheme, rest))
        host = parts.hostname or ""
        port = ""
        try:
            if parts.port:
                port = ":%d" % parts.port
        except ValueError:
            port = ""
        # Drop the path entirely: path segments routinely carry tokens
        # (webhook URLs, signed paths, embedded credentials). The host is
        # the evidence; the receipt's path:line points at the rest.
        path = "/…" if [x for x in (parts.path or "").split("/") if x] else ""
    except ValueError:
        return "%s://<redacted>" % scheme
    if "@" in rest.split("/")[0] and not host:
        return "%s://<redacted>" % scheme
    out = "%s://%s%s%s" % (scheme.lower(), host, port, path)
    if parts.query:
        out += "?<redacted>"
    return out


def _strip_escaped_url(match: "re.Match[str]") -> str:
    """_strip_url for a URL whose slashes are escaped (_ESCAPED_URL_RE), read as the URL it stands for, when it
    carries user information; any other such URL stays as it is written."""
    rest = _ESCAPED_SLASH_RE.sub("/", match.group(2))
    url = "%s://%s" % (match.group(1), rest)
    if "@" not in _URL_AUTHORITY_END_RE.split(rest, 1)[0]:
        return match.group(0)
    return _strip_url(_URL_RE.match(url))


# the user name of a credential whose password redact_secrets has already masked: Go's user:***@tcp( and Oracle's
# jdbc:oracle:thin:user/***@
_MASKED_DSN_USER_RE = re.compile(r"(?<![^\s\"'`=(,;])[^\s\"'`:@/=(,;]{1,64}(?=:\*\*\*REDACTED\*\*\*@(?:tcp|unix)\()|"
                                 r"(?i:(?<=jdbc:oracle:thin:)|(?<=jdbc:oracle:oci:))[^\s\"'`/@]{1,64}"
                                 r"(?=/\*\*\*REDACTED\*\*\*@)")


def _mask_named_values(text: str) -> str:
    """text with the value after each credential or user name masked. Where a value ends is read the way
    redact_secrets reads a connection string's password (quoted to its closing quote, unquoted by what separates
    the settings around it); a value that is already a mask stays as it is."""
    from jh_core import _value_spans
    out, pos = [], 0
    for start, end in sorted(_value_spans(text, _KV_SECRET_RE, ('\\"', '""', "''", '"', "'"), True, 1, False)):
        if start < pos or text.startswith(("***REDACTED", "<redacted"), start):
            continue
        out += [text[pos:start], "<redacted>"]
        pos = end
    return "".join(out) + text[pos:]


# an email address from its '@' on, and the characters its part before the '@' is made of
_EMAIL_FROM_AT_RE = re.compile(r"@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_EMAIL_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")


def _mask_emails(text: str) -> str:
    """text with each email address (_EMAIL_RE) replaced. An address is found from its '@' and its name is then read
    backwards, so a long line of dotted words with no '@' in it is read once: _EMAIL_RE.sub reads such a line
    again from every character."""
    out, pos = [], 0
    for m in _EMAIL_FROM_AT_RE.finditer(text):
        start = m.start()
        while start > pos and text[start - 1] in _EMAIL_NAME_CHARS:
            start -= 1
        if start < m.start():
            out += [text[pos:start], "<redacted-email>"]
            pos = m.end()
    return "".join(out) + text[pos:]


@lru_cache(maxsize=16)                          # one line of a minified file can be the evidence of hundreds of findings
def sanitize_text(text: str, limit: int = 200, source_line: bool = False, data: bool = False) -> str:
    """Redact credentials from free text (an evidence line, a config value).

    URLs lose userinfo, query, and fragment; key=value credentials lose their
    value; private keys, JWTs, long opaque tokens, and email addresses go too.
    The result is also stripped of control characters and length-capped.

    source_line says the text is a line of the repository (a snippet): the value beside any name that marks a
    secret is then masked too, as in scan evidence, and data says the line comes from a data file. A label or a
    name the tool composed itself ("credential: deploy-key-2") is not read that way: what follows its colon is
    what the thing is called.
    """
    from jh_core import redact_secrets, safe_text
    out = _PRIVATE_KEY_RE.sub("<redacted-private-key>", safe_text(text))
    # first, on the text as written: each pattern below would cut a value at a quote, ';' or '@' it cannot read
    out = redact_secrets(out, data, source_line)
    out = _URL_RE.sub(_strip_url, out)
    out = _ESCAPED_URL_RE.sub(_strip_escaped_url, out)
    out = _mask_named_values(out)
    out = _MASKED_DSN_USER_RE.sub("<redacted>", out)
    out = _JWT_RE.sub("<redacted-token>", out)
    out = _LONG_SECRETISH_RE.sub("<redacted-token>", out)
    out = _mask_emails(out)
    out = " ".join(safe_text(out).split())
    if len(out) > limit:
        out = out[: limit - 1] + "…"
    return out


DB_SCHEMES = {
    "postgres": "postgresql", "postgresql": "postgresql", "postgresql+psycopg2": "postgresql",
    "postgresql+psycopg": "postgresql", "postgresql+asyncpg": "postgresql",
    "mysql": "mysql", "mysql+pymysql": "mysql", "mariadb": "mysql",
    "mssql": "sqlserver", "sqlserver": "sqlserver", "mssql+pyodbc": "sqlserver",
    "mongodb": "mongodb", "mongodb+srv": "mongodb",
    "redis": "redis", "rediss": "redis",
    "sqlite": "sqlite", "sqlite3": "sqlite",
    "cassandra": "cassandra", "neo4j": "neo4j", "bolt": "neo4j",
    "clickhouse": "clickhouse", "snowflake": "snowflake", "databricks": "databricks",
    "oracle": "oracle", "oracle+cx_oracle": "oracle", "cockroachdb": "postgresql",
}
QUEUE_SCHEMES = {"amqp": "amqp", "amqps": "amqp", "kafka": "kafka", "nats": "nats",
                 "mqtt": "mqtt", "sb": "servicebus"}
STORAGE_SCHEMES = {"s3": "s3", "gs": "gcs", "abfs": "azure-blob", "abfss": "azure-blob",
                   "wasb": "azure-blob", "wasbs": "azure-blob", "ftp": "ftp", "sftp": "sftp"}
HTTP_SCHEMES = {"http", "https", "ws", "wss"}
DEFAULT_PORTS = {"postgresql": 5432, "mysql": 3306, "sqlserver": 1433, "mongodb": 27017,
                 "redis": 6379, "amqp": 5672, "kafka": 9092, "http": 80, "https": 443}

_SCHEME_ONLY_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.\-]{1,30})://(\S*)")
_PLACEHOLDER_RE = re.compile(r"\$\{|\{\{|%\(|<[A-Za-z_]|\$[A-Z_]|%[A-Z_]+%|__[A-Z_]+__")
MAX_HOST_LEN = 253      # the longest DNS name
MAX_NAME_LEN = 128      # a database, bucket or path name kept on a node
_PLAIN_HOST_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_.\-]*[a-z0-9_])?\.?")
_PLAIN_NAME_RE = re.compile(r"(?:[\w$.\-]|%[0-9A-Fa-f]{2})+(?: (?:[\w$.\-]|%[0-9A-Fa-f]{2})+)*")
_HOST_PORT_SERVICE_RE = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[^:/\s\[\]]+)(?::\d{1,5})?(?:/[\w$.\-]{0,128})?")


def plain_host(value: Any) -> str:
    """value as a host, lower case, when it is a plain DNS name or IP address of at most 253 characters; else "".

    Text with spaces, '=', ';', quotes, '%', braces, a path, or control and bidi characters is never a host: it can be
    other settings or a credential read in the wrong place. Callers report such a target as unresolved."""
    if not isinstance(value, str) or not value or len(value) > MAX_HOST_LEN + 2 or not value.isascii():
        return ""
    host = value.lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if ":" in host:
        if not re.fullmatch(r"[0-9a-f:.]+", host):
            return ""
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return ""
        return host
    return host if len(host) <= MAX_HOST_LEN and ".." not in host and _PLAIN_HOST_RE.fullmatch(host) else ""


def plain_name(value: Any) -> str:
    """value as a database, bucket or path name when it is at most 128 letters, digits, '_', '$', '.', '-', %XX
    escapes and single spaces; else "" (it can be other settings or a credential read in the wrong place)."""
    if not isinstance(value, str) or not value or len(value) > MAX_NAME_LEN:
        return ""
    return value if _PLAIN_NAME_RE.fullmatch(value) else ""


KNOWN_EXTERNAL = {
    "api.openai.com": ("external", "openai"),
    "api.anthropic.com": ("external", "anthropic"),
    "generativelanguage.googleapis.com": ("external", "google-ai"),
    "api.stripe.com": ("external", "stripe"),
    "api.github.com": ("api", "github"),
    "hooks.slack.com": ("external", "slack"),
    "api.sendgrid.com": ("external", "sendgrid"),
    "api.twilio.com": ("external", "twilio"),
}
# Hosted data services reached over HTTPS: an app builder's database is
# often just a URL.
HOST_SUFFIX_FAMILIES = (
    (".supabase.co", ("database", "supabase")),
    (".firebaseio.com", ("database", "firebase-rtdb")),
    (".firebasedatabase.app", ("database", "firebase-rtdb")),
    ("firestore.googleapis.com", ("database", "firestore")),
    ("firebasestorage.googleapis.com", ("storage", "firebase-storage")),
    (".neon.tech", ("database", "postgresql")),
    (".upstash.io", ("database", "redis")),
    (".turso.io", ("database", "sqlite")),
    ("api.airtable.com", ("database", "airtable")),
    ("sheets.googleapis.com", ("database", "google-sheets")),
    # Azure data, messaging, secrets and AI services
    (".postgres.database.azure.com", ("database", "postgresql")),
    (".mysql.database.azure.com", ("database", "mysql")),
    (".database.windows.net", ("database", "sqlserver")),
    (".sql.azuresynapse.net", ("database", "synapse")),
    (".documents.azure.com", ("database", "cosmos")),
    (".table.core.windows.net", ("database", "azure-table")),
    (".blob.core.windows.net", ("storage", "azure-blob")),
    (".dfs.core.windows.net", ("storage", "azure-blob")),
    (".file.core.windows.net", ("storage", "azure-files")),
    (".queue.core.windows.net", ("queue", "azure-queue")),
    (".servicebus.windows.net", ("queue", "servicebus")),
    (".redis.cache.windows.net", ("database", "redis")),
    (".vault.azure.net", ("storage", "azure-keyvault")),
    (".azuredatabricks.net", ("database", "databricks")),
    (".search.windows.net", ("database", "azure-search")),
    (".kusto.windows.net", ("database", "kusto")),
    ("onelake.dfs.fabric.microsoft.com", ("storage", "onelake")),
    (".datawarehouse.fabric.microsoft.com", ("database", "fabric-warehouse")),
    (".openai.azure.com", ("external", "azure-openai")),
    (".cognitiveservices.azure.com", ("external", "azure-ai")),
    # AWS, Google Cloud and hosted warehouses
    (".rds.amazonaws.com", ("database", "sql")),
    (".redshift.amazonaws.com", ("database", "redshift")),
    (".redshift-serverless.amazonaws.com", ("database", "redshift")),
    (".s3.amazonaws.com", ("storage", "s3")),
    ("bigquery.googleapis.com", ("database", "bigquery")),
    ("storage.googleapis.com", ("storage", "gcs")),
    (".snowflakecomputing.com", ("database", "snowflake")),
    (".cloud.databricks.com", ("database", "databricks")),
    (".gcp.databricks.com", ("database", "databricks")),
    (".mongodb.net", ("database", "mongodb")),
    (".cockroachlabs.cloud", ("database", "postgresql")),
)


def hosted_family(host: str, tenant_only: bool = False) -> Optional[Tuple[str, str]]:
    """The (kind, engine) of a cloud data or AI service host, if known.

    tenant_only: match only per-tenant hosts under a service suffix
    (<account>.blob.core.windows.net), not shared global endpoints, which
    code and lookup tables name without connecting to them."""
    host = host.lower().rstrip(".")
    return next((fam for suffix, fam in HOST_SUFFIX_FAMILIES
                 if (host == suffix.lstrip(".") and not tenant_only)
                 or (suffix.startswith(".") and host.endswith(suffix))), None)
_PROD_TOKENS = ("prod", "production", "prd", "live")
_NONPROD_TOKENS = ("dev", "develop", "development", "test", "testing", "staging", "stage",
                   "stg", "qa", "uat", "sandbox", "local", "preview")


def infer_environment(*hints: str) -> str:
    tokens: Set[str] = set()
    for hint in hints:
        if hint:
            tokens.update(t for t in re.split(r"[^a-z0-9]+", hint.lower()) if t)
    if tokens & set(_PROD_TOKENS):
        return "production"
    if tokens & set(_NONPROD_TOKENS):
        return "non-production"
    return "unknown"


def trust_domain_for_host(host: str, engine: str = "") -> str:
    if engine == "sqlite":
        return "local"
    if not host:
        return "unknown"
    host = host.strip("[]").lower()
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
        return "local"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return "local"
        if ip.is_private or ip.is_link_local:
            return "internal"
        return "external"
    except ValueError:
        ip = None  # not an IP literal: classify it as a hostname below
    if "." not in host:
        return "internal"
    if re.search(r"\.(local|internal|intranet|lan|corp|home|svc|cluster\.local|consul)$", host) \
            or ".svc." in host:
        return "internal"
    if host.endswith((".example", ".test", ".invalid")) or host.endswith(".example.com") \
            or host == "example.com":
        return "external"
    return "external"


def parse_endpoint(raw: str) -> Optional[Dict[str, Any]]:
    """Parse a URL or .NET-style connection string into a sanitized endpoint.

    Returns None when nothing endpoint-like is present. Never returns
    credentials, query strings, or fragments. A value with a template
    placeholder in the host is reported as unresolved (no invented host).
    A host that reads as one but is not plain_host() makes the endpoint
    unresolved, and a name that is not plain_name() is left out; either adds
    "unreadable": "host" or "name", so the map can count what it refused to show.
    """
    raw = raw.strip().strip("\"'`")
    if not raw:
        return None
    sm = _SCHEME_ONLY_RE.search(raw)
    if sm and _PLACEHOLDER_RE.match(sm.group(2)):
        scheme = sm.group(1).lower()
        fam = (("database", DB_SCHEMES[scheme]) if scheme in DB_SCHEMES else
               ("queue", QUEUE_SCHEMES[scheme]) if scheme in QUEUE_SCHEMES else
               ("storage", STORAGE_SCHEMES[scheme]) if scheme in STORAGE_SCHEMES else
               ("api", "https") if scheme in HTTP_SCHEMES else None)
        if fam:
            return {"kind": fam[0], "engine": fam[1], "host": "", "port": None, "path": "",
                    "resolved": False, "scheme": scheme}
    m = _URL_RE.search(raw)
    if m:
        scheme = m.group(1).lower()
        engine = DB_SCHEMES.get(scheme)
        kind = "database" if engine else None
        if not kind and scheme in QUEUE_SCHEMES:
            kind, engine = "queue", QUEUE_SCHEMES[scheme]
        if not kind and scheme in STORAGE_SCHEMES:
            kind, engine = "storage", STORAGE_SCHEMES[scheme]
        if not kind and scheme in HTTP_SCHEMES:
            kind, engine = "api", scheme.replace("wss", "https").replace("ws", "http")
        if not kind:
            return None
        rest = m.group(2)
        tail = raw[m.start(2):].split()[0] if raw[m.start(2):].split() else ""
        if raw[:m.start(1)].lower().endswith("jdbc:"):
            # JDBC: properties follow the authority after ';'
            tail = tail.split(";")[0]
        # the user information ends where jh_core's reading of the URL says (a password can hold '@', and '/', '?'
        # or '#' written unescaped); the host is what follows, up to the next '/', '?' or '#'
        from jh_core import url_user_info_end
        at = url_user_info_end(tail, 0, len(tail), scheme)
        hostpart = re.split(r"[/?#]", tail[at + 1:], maxsplit=1)[0]
        authority = tail[:at + 1] + hostpart
        if _PLACEHOLDER_RE.search(hostpart) or not re.match(r"^\[?[A-Za-z0-9._\-:\]]+$", hostpart or "x"):
            # a placeholder, a wildcard, a list of hosts or a URL that runs into the text after it: never shown as
            # a host, and a plain unresolved target as before (on 1,840 repositories none of these held a credential)
            return {"kind": kind, "engine": engine, "host": "", "port": None, "path": "",
                    "resolved": False, "scheme": scheme}
        if "@" in authority:
            # Userinfo is dropped anyway; a ${PASSWORD} placeholder in it must
            # not hide a concrete host.
            rest = re.split(r"[\s'\"`<>(){},;\\]", tail[len(authority.rsplit("@", 1)[0]) + 1:], maxsplit=1)[0]
        try:
            parts = urllib.parse.urlsplit("%s://%s" % (scheme, rest))
            host = (parts.hostname or "").lower()
            port = parts.port
        except ValueError:
            host, port = "", None
            parts = None
        if host and not plain_host(host):
            return {"kind": kind, "engine": engine, "host": "", "port": None, "path": "",
                    "resolved": False, "scheme": scheme, "unreadable": "host"}
        path = ""
        if parts is not None and parts.path and engine != "sqlite":
            seg = [p for p in parts.path.split("/") if p]
            path = seg[0] if seg else ""
            if _PLACEHOLDER_RE.search(path):
                path = ""
        if engine == "sqlite":
            return {"kind": "database", "engine": "sqlite", "host": "", "port": None,
                    "path": "local file", "resolved": True, "scheme": scheme}
        if port and DEFAULT_PORTS.get(engine) == port:
            port = None
        if kind == "api":
            known = KNOWN_EXTERNAL.get(host)
            hosted = hosted_family(host)
            if known:
                kind, engine = known
            elif hosted:
                kind, engine = hosted
                path = ""
            elif trust_domain_for_host(host) == "external":
                kind = "external"
        path = path if kind in ("database", "storage", "queue") else ""
        return {"kind": kind, "engine": engine, "host": host, "port": port,
                "path": plain_name(path),
                "resolved": bool(host), "scheme": scheme,
                **({"unreadable": "name"} if path and not plain_name(path) else {})}
    # .NET / ODBC connection strings: Server=...;Database=...;Password=...
    if ";" in raw and "=" in raw:
        fields: Dict[str, str] = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                fields[k.strip().lower()] = v.strip()
        host = fields.get("server") or fields.get("data source") or fields.get("host") \
            or fields.get("address") or fields.get("addr")
        account = fields.get("accountname")
        endpoint = fields.get("endpoint")
        if account or "defaultendpointsprotocol" in fields:
            unreadable = bool(account) and not plain_host(account) and not _PLACEHOLDER_RE.search(account)
            account = account if plain_host(account) else ""
            return {"kind": "storage", "engine": "azure-storage",
                    "host": ("%s.blob" % account.lower()) if account else "", "port": None,
                    "path": "", "resolved": bool(account), "scheme": "azure-storage",
                    **({"unreadable": "host"} if unreadable else {})}
        if endpoint and "sharedaccesskeyname" in fields:
            ep = parse_endpoint(endpoint) or {}
            return {"kind": "queue", "engine": "servicebus", "host": ep.get("host", ""),
                    "port": None, "path": "", "resolved": bool(ep.get("host")),
                    "scheme": "servicebus", **({"unreadable": "host"} if ep.get("unreadable") == "host" else {})}
        if host:
            host = host.split(",")[0]
            if host.lower().startswith("tcp:"):
                host = host[4:]
            engine = "postgresql" if "host" in fields and "server" not in fields else "sqlserver"
            if "data source" in fields and fields["data source"].lower().endswith(".db"):
                engine = "sqlite"
            if _PLACEHOLDER_RE.search(host):
                return {"kind": "database", "engine": engine, "host": "", "port": None,
                        "path": "", "resolved": False, "scheme": engine}
            db = fields.get("database") or fields.get("initial catalog") or ""
            if _PLACEHOLDER_RE.search(db):
                db = ""
            if engine == "sqlite":
                return {"kind": "database", "engine": "sqlite", "host": "", "port": None,
                        "path": "local file", "resolved": True, "scheme": "sqlite"}
            # SQL Server: an instance name follows a backslash; ".", "(local)" and "(localdb)" are this machine.
            # host:port and Oracle's host:port/service keep the host. Anything else that is not a plain host
            # (libpq text with spaces, '=' or a password) is unreadable.
            host = host.split("\\")[0].strip()
            easy = _HOST_PORT_SERVICE_RE.fullmatch(host)
            host = easy.group(1) if easy else host
            host = "localhost" if host.lower() in (".", "(local)", "(localdb)") else plain_host(host)
            if not host:
                return {"kind": "database", "engine": engine, "host": "", "port": None,
                        "path": "", "resolved": False, "scheme": engine, "unreadable": "host"}
            return {"kind": "database", "engine": engine, "host": host.lower().strip("[]"),
                    "port": None, "path": plain_name(db), "resolved": True, "scheme": engine,
                    **({"unreadable": "name"} if db and not plain_name(db) else {})}
    return None


def endpoint_label(ep: Dict[str, Any]) -> str:
    if not ep.get("resolved"):
        return "%s (unresolved target)" % ep.get("engine", "endpoint")
    if ep.get("engine") == "sqlite":
        return "sqlite (local file)"
    host = ep.get("host", "")
    if ep.get("port"):
        host += ":%s" % ep["port"]
    label = "%s %s" % (ep.get("engine", ep.get("kind")), host)
    if ep.get("path"):
        label += "/" + ep["path"]
    return sanitize_text(label, 120)


# ---------------------------------------------------------------------------
# Graph container
# ---------------------------------------------------------------------------

class Graph:
    """Typed directed multigraph with merged, deduplicated evidence.

    Adding the same logical node or edge twice merges evidence references;
    it never creates a second asset or inflates any count.
    """

    def __init__(self, snapshot: str = "working-tree") -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: Dict[str, Dict[str, Any]] = {}
        self.evidence: Dict[str, Dict[str, Any]] = {}
        self.snapshot = snapshot
        self.truncated: List[str] = []

    # -- evidence ----------------------------------------------------------
    def add_evidence(self, path: str, line: int, adapter: str, snippet: str, state: str,
                     assumptions: Sequence[str] = (), counterevidence: Sequence[str] = (), *, json_pointer: Optional[str] = None,
                     code_line: Optional[int] = None) -> Optional[str]:
        from jh_core import DATA_LANGS, detect_lang, safe_text
        clean = sanitize_text(snippet, 160, True, detect_lang(path) in DATA_LANGS)
        # the platform's own separator becomes "/"; on POSIX a backslash is part of a file name and stays
        path = safe_text(path).replace(os.sep, "/") if os.sep != "/" else safe_text(path)
        location = {}
        if json_pointer is not None or code_line is not None:
            if (not isinstance(json_pointer, str) or not re.fullmatch(
                    r'/(?:[0-9]+/)?nodes/[0-9]+/parameters/(?:jsCode|functionCode)', json_pointer)
                    or type(code_line) is not int or code_line < 1):
                raise ValueError('invalid embedded source location')
            location = dict(json_pointer=json_pointer, code_line=code_line)
        key = canonical_json([path, int(line), adapter, clean] + ([location] if location else []))
        eid = "ev:" + sha(key)
        if eid in self.evidence:
            return eid
        if len(self.evidence) >= MAX_EVIDENCE:
            self._truncate("evidence limit %d reached" % MAX_EVIDENCE)
            return None
        self.evidence[eid] = {
            "id": eid,
            "path": path,
            "line": int(line),
            "adapter": adapter,
            "snippet": clean,
            "hash": hashlib.sha256(key.encode("utf-8")).hexdigest(),
            "state": state,
            "source_snapshot": self.snapshot,
            "assumptions": sorted(set(assumptions)),
            "counterevidence": sorted(set(counterevidence)),
            **location,
        }
        return eid

    def _truncate(self, reason: str) -> None:
        if reason not in self.truncated:
            self.truncated.append(reason)

    # -- nodes -------------------------------------------------------------
    def add_node(self, kind: str, key: Sequence[Any], label: str, *,
                 trust_domain: str = "unknown", environment: str = "unknown",
                 sensitivity: str = "unknown", criticality: str = "unknown",
                 attributes: Optional[Dict[str, Any]] = None,
                 evidence: Optional[str] = None) -> Optional[str]:
        if kind not in NODE_KINDS:
            raise ValueError("unknown node kind %r" % kind)
        nid = "%s:%s" % (kind, sha(canonical_json([kind] + [str(k) for k in key])))
        node = self.nodes.get(nid)
        if node is None:
            if len(self.nodes) >= MAX_NODES:
                self._truncate("node limit %d reached" % MAX_NODES)
                return None
            node = {
                "id": nid, "kind": kind, "display_label": sanitize_text(label, 120),
                "trust_domain": trust_domain, "environment": environment,
                "sensitivity": sensitivity, "criticality": criticality,
                "attributes": {}, "evidence_refs": [],
                "classification_source": "default-unknown",
            }
            self.nodes[nid] = node
        for k, v in _stored_attributes(attributes or {}).items():
            if isinstance(v, list):
                merged = sorted(set(node["attributes"].get(k, [])) | set(v))
                node["attributes"][k] = merged[:50]
            elif k not in node["attributes"]:
                node["attributes"][k] = v
        if node["environment"] == "unknown" and environment != "unknown":
            node["environment"] = environment
        if node["trust_domain"] == "unknown" and trust_domain != "unknown":
            node["trust_domain"] = trust_domain
        if evidence and evidence not in node["evidence_refs"]:
            node["evidence_refs"].append(evidence)
        return nid

    # -- edges -------------------------------------------------------------
    def add_edge(self, source: Optional[str], target: Optional[str], kind: str, capability: str,
                 verification: str, confidence: str, *, evidence: Optional[str] = None,
                 identity: Optional[str] = None, source_trust: str = "repository",
                 assumptions: Sequence[str] = ()) -> Optional[str]:
        if not source or not target:
            return None
        if kind not in EDGE_KINDS or capability not in CAPABILITIES or verification not in VERIFICATIONS:
            raise ValueError("invalid edge %r/%r/%r" % (kind, capability, verification))
        eid = "e:" + sha(canonical_json([source, target, kind, capability, identity or ""]))
        edge = self.edges.get(eid)
        if edge is None:
            if len(self.edges) >= MAX_EDGES:
                self._truncate("edge limit %d reached" % MAX_EDGES)
                return None
            edge = {
                "id": eid, "source": source, "target": target, "kind": kind,
                "capability": capability, "identity_ref": identity,
                "verification": verification, "confidence": confidence,
                "source_trust": source_trust, "evidence_refs": [],
                "assumptions": [],
            }
            self.edges[eid] = edge
        else:
            # Strongest claim wins; refuted only replaces when nothing else supports it.
            if VER_RANK[verification] > VER_RANK[edge["verification"]]:
                edge["verification"] = verification
                edge["source_trust"] = source_trust
            if CONF_RANK[confidence] > CONF_RANK[edge["confidence"]]:
                edge["confidence"] = confidence
        if evidence and evidence not in edge["evidence_refs"]:
            edge["evidence_refs"].append(evidence)
        for a in assumptions:
            if a not in edge["assumptions"]:
                edge["assumptions"].append(a)
        return eid

    # -- output ------------------------------------------------------------
    def finalize(self) -> None:
        """Annotate trust-boundary crossings and sort every list."""
        annotate_boundaries(self.nodes, self.edges.values())
        for edge in self.edges.values():
            edge["evidence_refs"].sort()
            edge["assumptions"].sort()
        for node in self.nodes.values():
            node["evidence_refs"].sort()

    def node_list(self) -> List[Dict[str, Any]]:
        return [self.nodes[k] for k in sorted(self.nodes)]

    def edge_list(self) -> List[Dict[str, Any]]:
        return [self.edges[k] for k in sorted(self.edges)]

    def evidence_list(self) -> List[Dict[str, Any]]:
        return [self.evidence[k] for k in sorted(self.evidence)]


def _stored_attributes(attributes: Dict[str, Any]) -> Dict[str, Any]:
    """Node attributes as stored. A host that plain_host() refuses is left out and listed under "unreadable" (the map
    makes such a target unresolved before it gets here); other text loses control and bidi characters."""
    from jh_core import safe_text
    out: Dict[str, Any] = {}
    for k, v in attributes.items():
        if k == "host" and isinstance(v, str) and v and not plain_host(v):
            out["unreadable"] = sorted(set(out.get("unreadable", [])) | {"host"})
        elif isinstance(v, str):
            out[k] = safe_text(v)
        elif isinstance(v, list):
            items = [safe_text(x) if isinstance(x, str) else x for x in v]
            out[k] = sorted(set(out.get(k, [])) | set(items)) if k == "unreadable" else items
        else:
            out[k] = v
    return out


def annotate_boundaries(nodes: Dict[str, Dict[str, Any]], edges: Iterable[Dict[str, Any]]) -> None:
    """Mark each edge whose endpoints sit in different known trust domains
    or environments. Unknown on either side is never called a crossing."""
    for edge in edges:
        s = nodes[edge["source"]]
        t = nodes[edge["target"]]
        crossing = None
        if s["trust_domain"] != t["trust_domain"] and "unknown" not in (s["trust_domain"], t["trust_domain"]):
            crossing = "%s->%s" % (s["trust_domain"], t["trust_domain"])
        env = None
        if s["environment"] != t["environment"] and "unknown" not in (s["environment"], t["environment"]):
            env = "%s->%s" % (s["environment"], t["environment"])
        edge["trust_boundary"] = {"domain": crossing, "environment": env}


# ---------------------------------------------------------------------------
# Reachability
# ---------------------------------------------------------------------------

def edge_tier(edge: Dict[str, Any], impact: str) -> Optional[int]:
    """Tier at which `edge` is admissible for `impact`, or None.

    The table is deliberately small and explicit. Generic `connects`/`calls`
    with unknown capability is admissible for every impact, but only as a
    potential (at most `inferred`) step: unknown is never read-only and never
    verified write authority.
    """
    ver = edge.get("verification", "unknown")
    if ver == "refuted":
        return None
    base = VER_RANK.get(ver, 0)
    kind = edge.get("kind")
    cap = edge.get("capability", "unknown")
    if kind == "authenticates-as":
        return base
    if kind == "depends-on":
        return None  # availability dependents only; never authority
    if cap == "unknown":
        if kind in ("connects", "calls"):
            return min(base, 1)
        if impact == "confidentiality" and kind in ("exports", "publishes"):
            return min(base, 1)
        return None
    if impact == "confidentiality":
        # A call carries data both ways; a write-capable call is a possible egress.
        if cap in ("read", "admin") or kind in ("exports", "publishes", "calls"):
            return base
        return None
    if impact == "integrity":
        return base if cap in ("write", "delete", "admin") else None
    if impact == "availability":
        return base if cap in ("delete", "admin") else None
    return None


def _adjacency(edges: Iterable[Dict[str, Any]], impact: str) -> Dict[str, List[Tuple[str, str, int]]]:
    adj: Dict[str, List[Tuple[str, str, int]]] = {}
    for e in edges:
        t = edge_tier(e, impact)
        if t is None:
            continue
        adj.setdefault(e["source"], []).append((e["target"], e["id"], t))
    for k in adj:
        adj[k].sort(key=lambda x: (x[0], x[1]))
    return adj


def reach(edges: Sequence[Dict[str, Any]], source: str, impact: str,
          max_depth: int = DEFAULT_DEPTH,
          adj: Optional[Dict[str, List[Tuple[str, str, int]]]] = None) -> Tuple[Dict[str, Dict[str, Any]], bool]:
    """Bounded reachability from `source` for one impact.

    Returns ({node_id: {"tier": int, "path": [edge ids], "depth": n}}, truncated).
    A node's tier is the best (max over paths) of the weakest edge on the
    path (min over edges), within max_depth hops. Each node appears once,
    however many routes reach it. Cycles terminate because each tier pass is
    a plain BFS with a visited set. `adj` is _adjacency(edges, impact),
    for callers that walk from many sources over one graph.
    """
    if adj is None:
        adj = _adjacency(edges, impact)
    result: Dict[str, Dict[str, Any]] = {}
    truncated = False
    for tier in (3, 2, 1, 0):
        seen = {source: []}
        q = deque([(source, 0)])
        while q:
            node, depth = q.popleft()
            for tgt, eid, t in adj.get(node, ()):
                if t < tier or tgt in seen:
                    continue
                if depth >= max_depth:
                    truncated = True
                    continue
                seen[tgt] = seen[node] + [eid]
                q.append((tgt, depth + 1))
        for nid, path in seen.items():
            if nid == source or nid in result:
                continue
            result[nid] = {"tier": tier, "path": path, "depth": len(path)}
    return result, truncated


def strongest(edges: Sequence[Dict[str, Any]], source: str, impact: str,
              max_depth: int = DEFAULT_DEPTH) -> Dict[str, Dict[str, Any]]:
    """Heuristic path strength: the maximum product of edge attenuations
    a in [0, 1] over admissible paths of at most max_depth hops.

    Exact bounded dynamic programming (one relaxation round per hop) rather
    than Dijkstra, so the depth bound matches reach(). An edge without an
    attenuation counts as 1.0; a = 0 removes the edge. Because every a <= 1,
    a cycle never increases a product, and ties prefer fewer hops and then
    the lexicographically smallest edge-ID sequence, so the witness is a
    simple path and deterministic. This orders presentation only: it is not
    a probability and never feeds the exposure class or any policy rule.
    """
    adj: Dict[str, List[Tuple[str, str, float]]] = {}
    for e in edges:
        if edge_tier(e, impact) is None:
            continue
        a = e.get("attenuation", 1.0)
        try:
            a = float(a)
        except (TypeError, ValueError, OverflowError):
            a = 1.0
        if not a > 0.0:
            continue
        adj.setdefault(e["source"], []).append((e["target"], e["id"], min(1.0, a)))
    best: Dict[str, Tuple[float, List[str]]] = {source: (1.0, [])}

    def better(cand: Tuple[float, List[str]], cur: Optional[Tuple[float, List[str]]]) -> bool:
        if cur is None:
            return True
        if abs(cand[0] - cur[0]) > 1e-12:
            return cand[0] > cur[0]
        return (len(cand[1]), cand[1]) < (len(cur[1]), cur[1])

    for _ in range(max_depth):
        nxt = dict(best)
        for u in sorted(best):
            su, pu = best[u]
            for v, eid, a in adj.get(u, ()):
                if v == source or eid in pu:
                    continue
                cand = (su * a, pu + [eid])
                if better(cand, nxt.get(v)):
                    nxt[v] = cand
        if nxt == best:
            break
        best = nxt
    return {v: {"strength": round(sv, 6), "path": pv} for v, (sv, pv) in sorted(best.items()) if v != source}


def dependents(edges: Sequence[Dict[str, Any]], targets: Set[str], exclude: str) -> Dict[str, Dict[str, Any]]:
    """Principals or services that directly use any node in `targets`
    (one reverse hop). They lose availability if those targets are disrupted."""
    out: Dict[str, Dict[str, Any]] = {}
    for e in sorted(edges, key=lambda x: x["id"]):
        if e["target"] in targets and e["source"] != exclude and e.get("verification") != "refuted" \
                and e["kind"] != "authenticates-as":
            prev = out.get(e["source"])
            t = VER_RANK.get(e["verification"], 0)
            if prev is None or t > prev["tier"]:
                out[e["source"]] = {"tier": t, "via": e["id"], "target": e["target"]}
    return out


def blast_radius(graph_nodes: Dict[str, Dict[str, Any]], edges: Sequence[Dict[str, Any]],
                 principal: str, max_depth: int = DEFAULT_DEPTH) -> Dict[str, Any]:
    impacts: Dict[str, Any] = {}
    truncated = False
    for impact in IMPACTS:
        r, trunc = reach(edges, principal, impact, max_depth)
        truncated = truncated or trunc
        impacts[impact] = {nid: info for nid, info in sorted(r.items())}
    if any("attenuation" in e for e in edges):
        for impact in IMPACTS:
            strong = strongest(edges, principal, impact, max_depth)
            for nid, info in impacts[impact].items():
                if nid in strong:
                    info["strength"] = strong[nid]["strength"]
                    info["strength_path"] = strong[nid]["path"]
    disrupted = {nid for nid in impacts["availability"]}
    deps = dependents(edges, disrupted, principal) if disrupted else {}
    crossings: Set[str] = set()
    domains: Set[str] = set()
    edge_by_id = {e["id"]: e for e in edges}
    for impact in IMPACTS:
        for info in impacts[impact].values():
            for eid in info["path"]:
                tb = edge_by_id[eid].get("trust_boundary") or {}
                if tb.get("domain"):
                    crossings.add(tb["domain"])
                if tb.get("environment"):
                    crossings.add("env:" + tb["environment"])
    for impact in IMPACTS:
        for nid in impacts[impact]:
            node = graph_nodes.get(nid, {})
            if node.get("kind") not in ("identity",) and node.get("trust_domain") not in (None, "unknown"):
                domains.add("%s/%s" % (node["trust_domain"], node.get("environment", "unknown")))
    return {
        "principal": principal,
        "max_depth": max_depth,
        "truncated": truncated,
        "impacts": impacts,
        "availability_dependents": {k: deps[k] for k in sorted(deps)},
        "trust_boundary_crossings": sorted(crossings),
        "distinct_trust_domains": sorted(domains),
    }


def breadth_indicator(n: int, alpha: float = 0.5, tau: float = 4.0) -> float:
    """Saturating complexity indicator 1 + alpha*(1 - exp(-max(0, n-1)/tau)).

    Informational only: shown next to the exposure class, never used to
    block a release and never able to lower a class.
    """
    return round(1.0 + alpha * (1.0 - math.exp(-max(0, n - 1) / tau)), 3)


# ---------------------------------------------------------------------------
# Exposure classification (qualitative, monotone by construction)
# ---------------------------------------------------------------------------

def _sens_high(node: Dict[str, Any]) -> bool:
    return node.get("sensitivity") in ("confidential", "restricted")


def _crit_high(node: Dict[str, Any]) -> bool:
    return node.get("criticality") in ("high", "critical") or node.get("environment") == "production"


def _crit_top(node: Dict[str, Any]) -> bool:
    return node.get("criticality") == "critical" or node.get("sensitivity") == "restricted"


ENTRY_TIER = {"declared": 2, "observed": 2, "provider-verified": 3, "inferred": 1}   # unknown, refuted: 0


def _verified_prefixes(adj: Dict[str, List[Tuple[str, str, int]]], source: str, avoid: str,
                       max_hops: int) -> Dict[str, List[str]]:
    """Shortest paths of verified (tier 3) edges from `source` within `max_hops` that never visit `avoid`, as
    {node: edge ids}. Breadth-first over sorted adjacency, so the result is deterministic."""
    seen: Dict[str, List[str]] = {source: []}
    q = deque([(source, 0)])
    while q:
        node, depth = q.popleft()
        for tgt, eid, t in adj.get(node, ()):
            if t < 3 or tgt in seen or tgt == avoid or depth >= max_hops:
                continue
            seen[tgt] = seen[node] + [eid]
            q.append((tgt, depth + 1))
    return seen


def classify_principal(nodes: Dict[str, Dict[str, Any]], br: Dict[str, Any],
                       edges_by_id: Dict[str, Dict[str, Any]]) -> Tuple[str, List[Dict[str, Any]]]:
    """Return (class, drivers) for one principal's blast radius.

    Every condition is upward-closed in tier, capability, sensitivity,
    criticality, and reach, so adding evidence or authority can never lower
    the class. Unknown sensitivity or capability is never treated as safe:
    it lands in Moderate, not Low.

    jankhunt.exposure.v2 adds toxic combinations beside the v1 conditions,
    each the minimum of its ingredients' tiers, firing above unknown:
    K1 open destruction and K2 open sensitive read (anyone can start the
    principal: its `entry` attribute), K3 and K4 the Agents Rule of Two (its
    `rule_of_two` attribute, from jh_rule2). v1's conditions stay drivers, so
    the class never falls below v1's.
    """
    drivers: List[Dict[str, Any]] = []
    level = 1

    def bump(new_level: int, rule: str, nid: str, info: Dict[str, Any], impact: str, why: str) -> None:
        nonlocal level
        drivers.append({"level": EXPOSURE_CLASSES[new_level], "rule": rule, "node": nid,
                        "impact": impact, "tier": TIER_NAMES[info["tier"]],
                        "path": list(info["path"]), "why": why})
        level = max(level, new_level)

    imp = br["impacts"]
    for impact in ("integrity", "availability"):
        for nid, info in imp[impact].items():
            node = nodes[nid]
            if node["kind"] == "identity":
                continue
            if info["tier"] == 3 and _crit_top(node):
                bump(4, "X-CRIT-AUTH", nid, info, impact,
                     "verified mutating/destructive authority over a critical or restricted asset")
            elif _crit_high(node) or _sens_high(node):
                bump(3, "X-HIGH-AUTH", nid, info, impact,
                     "possible mutating/destructive authority over a production, critical, or sensitive asset")
            elif node["trust_domain"] != "local":
                bump(2, "X-MOD-AUTH", nid, info, impact,
                     "possible mutating authority over a non-local asset (capability or classification not established)")
    sensitive_c = {nid: info for nid, info in imp["confidentiality"].items()
                   if _sens_high(nodes[nid]) and nodes[nid]["kind"] != "identity"}
    external_c = {nid: info for nid, info in imp["confidentiality"].items()
                  if nodes[nid]["trust_domain"] == "external" and nodes[nid]["kind"] != "identity"}
    for nid, info in imp["confidentiality"].items():
        node = nodes[nid]
        if node["kind"] == "identity":
            continue
        if node.get("sensitivity") == "restricted" and info["tier"] >= 2:
            bump(3, "X-HIGH-READ", nid, info, "confidentiality",
                 "supported read reach to restricted data")
        elif node["trust_domain"] != "local":
            bump(2, "X-MOD-REACH", nid, info, "confidentiality",
                 "possible read or data-transfer reach to a non-local system")
    if sensitive_c and external_c:
        # the driver needs both ends, so its evidence is the weaker of the two; report the best-evidenced pair
        s_id = max(sorted(sensitive_c), key=lambda n: sensitive_c[n]["tier"])
        x_id = max(sorted(external_c), key=lambda n: external_c[n]["tier"])
        both = dict(sensitive_c[s_id], tier=min(sensitive_c[s_id]["tier"], external_c[x_id]["tier"]))
        bump(3, "X-HIGH-EGRESS", s_id, both, "confidentiality",
             "sensitive source and external destination are reachable from the same principal "
             "(possible egress path; no data-flow evidence implied)")
        drivers[-1]["external"] = x_id
    # Verified export of sensitive data to an external destination: some verified simple path ends in a
    # verified export of confidential or restricted data. Any qualifying path counts, not only the one stored as
    # the witness: adding an edge can change which path is stored, but never removes a qualifying one. A simple
    # path ending at X has a prefix that avoids X, so the prefix is searched with X excluded; the stored path is
    # used when it already avoids X, since it is then a shortest such prefix.
    conf = imp["confidentiality"]
    depth_cap = br.get("max_depth", DEFAULT_DEPTH)
    principal = br["principal"]
    conf_adj: Optional[Dict[str, List[Tuple[str, str, int]]]] = None
    avoiding: Dict[str, Dict[str, List[str]]] = {}  # destination -> shortest verified prefixes that avoid it
    egress: Dict[str, Tuple[int, str, List[str]]] = {}
    for eid in sorted(edges_by_id):
        e = edges_by_id[eid]
        nid, src = e.get("target"), e.get("source")
        if e.get("kind") != "exports" or nid not in conf or nid == principal or src == nid \
                or nodes[nid]["trust_domain"] != "external" \
                or e.get("data_sensitivity") not in ("confidential", "restricted") \
                or edge_tier(e, "confidentiality") != 3 or depth_cap < 1:
            continue
        if src == principal:
            head: Optional[List[str]] = []
        elif src not in conf or conf[src]["tier"] != 3 or conf[src]["depth"] >= depth_cap:
            continue  # no verified route to the source within the budget; excluding X cannot create one
        elif nid not in {edges_by_id[x]["target"] for x in conf[src]["path"]}:
            head = list(conf[src]["path"])
        else:
            if conf_adj is None:
                conf_adj = _adjacency(edges_by_id.values(), "confidentiality")
            if nid not in avoiding:
                avoiding[nid] = _verified_prefixes(conf_adj, principal, nid, depth_cap - 1)
            head = avoiding[nid].get(src)
        if head is None:
            continue
        cand = (len(head) + 1, eid, head + [eid])
        if nid not in egress or cand[:2] < egress[nid][:2]:
            egress[nid] = cand
    for nid in sorted(egress):
        bump(4, "X-CRIT-EGRESS", nid, dict(conf[nid], tier=3, path=egress[nid][2]), "confidentiality",
             "verified export of sensitive data to an external destination")
    # jankhunt.exposure.v2: toxic combinations on this principal
    attrs = nodes.get(br["principal"], {}).get("attributes") or {}

    def combo(new_level: int, rule: str, nid: str, tier: int, impact: str, why: str, path: List[str],
              ingredients: List[Dict[str, Any]]) -> None:
        nonlocal level
        drivers.append({"level": EXPOSURE_CLASSES[new_level], "rule": rule, "node": nid, "impact": impact,
                        "tier": TIER_NAMES[tier], "path": list(path), "why": why, "ingredients": ingredients})
        level = max(level, new_level)

    entry = attrs.get("entry") if isinstance(attrs.get("entry"), dict) else {}
    if entry.get("level") == "anyone":
        e_tier = ENTRY_TIER.get(entry.get("verification"), 0)
        e_part = {"name": "entry", "value": "anyone", "tier": TIER_NAMES[e_tier],
                  "via": sanitize_text(str(entry.get("trigger", "")), 60)}
        for impact in ("integrity", "availability"):
            for nid, info in imp[impact].items():
                node = nodes[nid]
                t = min(e_tier, info["tier"])
                if node["kind"] != "identity" and t > 0 and (_crit_high(node) or _sens_high(node)):
                    combo(4, "K1-OPEN-DESTRUCTION", nid, t, impact,
                          "anyone can start it, and it can change or delete a production, critical or sensitive asset",
                          info["path"], [e_part, {"name": "authority", "tier": TIER_NAMES[info["tier"]]}])
        for nid, info in imp["confidentiality"].items():
            node = nodes[nid]
            t = min(e_tier, info["tier"])
            if node["kind"] != "identity" and t > 0 and _sens_high(node):
                combo(3, "K2-OPEN-READ", nid, t, "confidentiality",
                      "anyone can start it, and it can read confidential or restricted data",
                      info["path"], [e_part, {"name": "read", "tier": TIER_NAMES[info["tier"]]}])
    r2 = attrs.get("rule_of_two") if isinstance(attrs.get("rule_of_two"), dict) else {}
    if r2.get("verdict") == "K3" or (r2.get("verdict") == "K4" and r2.get("certain")):
        t = 2 if r2.get("certain") else 1
        parts = [{"name": k, "sources": sanitize_text(str(r2.get(k, "")), 200)}
                 for k in ("untrusted_input", "sensitive_data", "acts")]
        if r2["verdict"] == "K3":
            combo(4, "K3-TRIFECTA", br["principal"], t, "confidentiality",
                  "an AI agent with untrusted input, sensitive data and a way to act, with nothing approving the "
                  "step that acts", [], parts + [{"name": "unsupervised", "sources": "; ".join(
                      sanitize_text(str(u), 160) for u in r2.get("unapproved", [])[:3])}])
        else:
            combo(3, "K4-TRIFECTA-SUPERVISED", br["principal"], t, "confidentiality",
                  "an AI agent that reads text anyone can write, reaches private data and can act; a person approving "
                  "each action is all that stands between a prompt injection and the data",
                  [], parts)
    drivers.sort(key=lambda d: (-EXPOSURE_RANK[d["level"]], d["rule"], d["node"]))
    return EXPOSURE_CLASSES[level], drivers


_SENS_NAME_RE = re.compile(
    r"(?i)(?:^|[^a-z])(customer|patient|payment|payroll|salar(?:y|ies)|hr|pii|ledger|billing|invoice|card|"
    r"ssn|medical|healthcare|clinical|employee|tax|bank|finance|kyc|gdpr|phi|passport|credit)(?:s)?(?=$|[^a-z])")


def sensitivity_hints(*names: str) -> List[str]:
    """Words in an asset's names that suggest personal, health or financial
    data. A hint only: it never sets or raises the declared sensitivity."""
    found: Set[str] = set()
    for name in names:
        for m in _SENS_NAME_RE.finditer((name or "").replace("_", "-")):
            found.add(m.group(1).lower())
    return sorted(found)


def credential_radius(graph_nodes: Dict[str, Dict[str, Any]], edges: Sequence[Dict[str, Any]],
                      max_depth: int = DEFAULT_DEPTH) -> Dict[str, Any]:
    """What each identity or credential unlocks if it is misused or leaks,
    and which principals share it.

    This is the blast radius seen from the credential rather than the code:
    a key held by three services, or a managed identity with a subscription
    role, matters whichever workload holds it. It is informational and never
    changes the exposure class, which stays monotone over principals.
    """
    live = [e for e in edges if e["verification"] != "refuted"]
    adjs = {impact: _adjacency(live, impact) for impact in IMPACTS}
    held_by: Dict[str, Set[str]] = {}
    for e in live:
        if e["kind"] == "authenticates-as":
            held_by.setdefault(e["target"], set()).add(e["source"])
    out: List[Dict[str, Any]] = []
    for nid in sorted(n for n, node in graph_nodes.items() if node["kind"] == "identity"):
        node = graph_nodes[nid]
        holders = sorted(held_by.get(nid, ()))
        unlocked: Dict[str, Dict[str, Any]] = {}
        truncated = False
        for impact in IMPACTS:
            r, trunc = reach(live, nid, impact, max_depth, adjs[impact])
            truncated = truncated or trunc
            for tid, info in r.items():
                if graph_nodes[tid]["kind"] == "identity":
                    continue
                cur = unlocked.setdefault(tid, {"impacts": [], "tier": TIER_NAMES[info["tier"]], "path": info["path"]})
                cur["impacts"].append(impact)
                if info["tier"] > TIER_BY_NAME[cur["tier"]]:
                    cur["tier"], cur["path"] = TIER_NAMES[info["tier"]], info["path"]
        if not unlocked and len(holders) < 2:
            continue
        mutating = sorted(t for t, u in unlocked.items() if set(u["impacts"]) & {"integrity", "availability"})
        flags: List[str] = []
        if len(holders) >= 2 and mutating:
            flags.append("shared")              # one leak or misuse reaches every holder's authority
        if any(graph_nodes[t].get("classification_source") == "resource-type: credentials"
               and "confidentiality" in unlocked[t]["impacts"] for t in unlocked):
            flags.append("secret-store-pivot")  # secrets it can read may unlock systems not in this graph
        if any(graph_nodes[t].get("attributes", {}).get("scope") == "broad" for t in unlocked):
            flags.append("broad-scope")         # a subscription or resource-group role covers more than is mapped
        if not holders:
            flags.append("holder-not-visible")
        out.append({
            "identity": nid,
            "label": node["display_label"],
            "secretless": bool(node.get("attributes", {}).get("secretless")),
            "holders": holders,
            "unlocks": {k: unlocked[k] for k in sorted(unlocked)},
            "mutating": mutating,
            "flags": flags,
            "truncated": truncated,
        })
    out.sort(key=lambda r: (-len(r["mutating"]), -len(r["unlocks"]), -len(r["holders"]), r["identity"]))
    return {
        "basis": ("reach from each identity or credential over the same edges as the principal blast radius; "
                  "informational, it does not change the exposure class"),
        "identities": out,
    }


def assess(graph: Dict[str, Any], files_inspected: int, max_depth: int = DEFAULT_DEPTH) -> Dict[str, Any]:
    """Blast radius for every principal plus the overall exposure class."""
    nodes = {n["id"]: n for n in graph["nodes"]}
    edges = graph["edges"]
    edges_by_id = {e["id"]: e for e in edges}
    principals = sorted(n["id"] for n in graph["nodes"] if n["kind"] in PRINCIPAL_KINDS)
    radii: Dict[str, Any] = {}
    per: Dict[str, Any] = {}
    overall = "Low"
    truncated = False
    all_domains: Set[str] = set()
    for p in principals:
        br = blast_radius(nodes, edges, p, max_depth)
        cls, drivers = classify_principal(nodes, br, edges_by_id)
        br["exposure"] = cls
        br["drivers"] = drivers[:25]
        radii[p] = br
        truncated = truncated or br["truncated"]
        all_domains.update(br["distinct_trust_domains"])
        per[p] = cls
        if EXPOSURE_RANK[cls] > EXPOSURE_RANK[overall]:
            overall = cls
    if files_inspected <= 0:
        overall = "Unknown"
    tiers: Dict[str, int] = {name: 0 for name in TIER_NAMES.values()}
    for e in edges:
        tiers[TIER_NAMES[max(0, VER_RANK.get(e["verification"], 0))]] += 0 if e["verification"] == "refuted" else 1
    unknown_caps = sum(1 for e in edges if e["capability"] == "unknown" and e["kind"] in ("connects", "calls"))
    return {
        "model": EXPOSURE_MODEL,
        "exposure": {
            "class": overall,
            "per_principal": per,
            "basis": ("qualitative rules over static evidence; a path is a possibility, "
                      "not proof of access or exploitability"),
        },
        "evidence_tiers": tiers,
        "unknown_capability_edges": unknown_caps,
        "breadth": {"distinct_trust_domains": len(all_domains),
                    "indicator": breadth_indicator(len(all_domains)),
                    "note": "saturating complexity indicator; informational, never blocks"},
        "truncated_reachability": truncated,
        "blast_radius": radii,
        "credential_blast_radius": credential_radius(nodes, edges, max_depth),
    }


# ---------------------------------------------------------------------------
# Graph diff
# ---------------------------------------------------------------------------

def _perm_key(e: Dict[str, Any]) -> Tuple[str, str, str]:
    return (e["source"], e["target"], e.get("identity_ref") or "")


def diff(base: Dict[str, Any], head: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two map reports (graph + assessment) by stable IDs."""
    bn = {n["id"]: n for n in base["graph"]["nodes"]}
    hn = {n["id"]: n for n in head["graph"]["nodes"]}
    be = {e["id"]: e for e in base["graph"]["edges"]}
    he = {e["id"]: e for e in head["graph"]["edges"]}
    head_paths = set(head.get("coverage", {}).get("inspected_paths", []))
    base_ev = {ev["id"]: ev for ev in base.get("evidence", [])}

    def removal_state(refs: Sequence[str]) -> str:
        paths = {base_ev[r]["path"] for r in refs if r in base_ev}
        if paths and not (paths & head_paths) and any(p in head.get("coverage", {}).get("skipped_paths", []) for p in paths):
            return "not-observed"
        return "removed"

    added_nodes = sorted(set(hn) - set(bn))
    removed_nodes = [{"id": n, "state": removal_state(bn[n]["evidence_refs"])} for n in sorted(set(bn) - set(hn))]
    added_edges = sorted(set(he) - set(be))
    removed_edges = [{"id": e, "state": removal_state(be[e]["evidence_refs"])} for e in sorted(set(be) - set(he))]

    def caps(edges: Dict[str, Dict[str, Any]]) -> Dict[Tuple[str, str, str], Dict[str, str]]:
        out: Dict[Tuple[str, str, str], Dict[str, str]] = {}
        for e in edges.values():
            if e["verification"] == "refuted":
                continue
            out.setdefault(_perm_key(e), {})[e["capability"]] = e["verification"]
        return out

    bc, hc = caps(be), caps(he)
    escalations = []
    reductions = []
    became_unknown = []                 # possibly anything now: its own list, not hidden among escalations
    for key in sorted(set(bc) | set(hc)):
        before = bc.get(key, {})
        after = hc.get(key, {})
        if not before:
            continue
        # Unknown capability is possibly anything, never "less than read": a
        # change to unknown is a possible escalation, never a reduction, and a
        # capability becoming known is compared with what was known before.
        bmax = max((CAP_RANK[c] for c in before if c != "unknown"), default=-2)
        amax = max((CAP_RANK[c] for c in after if c != "unknown"), default=-2)
        to_unknown = "unknown" in after and "unknown" not in before and bmax < CAP_RANK["admin"]
        entry = {"source": key[0], "target": key[1], "identity_ref": key[2] or None,
                 "before": sorted(before), "after": sorted(after)}
        if amax > bmax:
            escalations.append(dict(entry, was_unknown=True) if "unknown" in before and bmax < 0 else entry)
        elif to_unknown:
            became_unknown.append(dict(entry, possible=True))
        elif after and amax < bmax and "unknown" not in after:
            reductions.append(entry)
    # Newly reachable assets per principal and impact.
    newly: List[Dict[str, Any]] = []
    br_b = base.get("assessment", {}).get("blast_radius", {})
    br_h = head.get("assessment", {}).get("blast_radius", {})
    for p in sorted(br_h):
        for impact in IMPACTS:
            hset = br_h[p]["impacts"][impact]
            bset = br_b.get(p, {}).get("impacts", {}).get(impact, {})
            for nid in sorted(set(hset) - set(bset)):
                node = hn.get(nid, {})
                newly.append({"principal": p, "impact": impact, "node": nid,
                              "tier": TIER_NAMES[hset[nid]["tier"]], "path": hset[nid]["path"],
                              "sensitive": _sens_high(node) or _crit_high(node)})
            for nid in sorted(set(bset) & set(hset)):
                if hset[nid]["tier"] > bset[nid]["tier"]:
                    newly.append({"principal": p, "impact": impact, "node": nid,
                                  "tier": TIER_NAMES[hset[nid]["tier"]], "path": hset[nid]["path"],
                                  "sensitive": _sens_high(hn.get(nid, {})) or _crit_high(hn.get(nid, {})),
                                  "change": "stronger evidence"})

    def crossings(rep: Dict[str, Any]) -> Set[str]:
        out = set()
        for e in rep["graph"]["edges"]:
            tb = e.get("trust_boundary") or {}
            if tb.get("domain"):
                out.add(tb["domain"])
            if tb.get("environment"):
                out.add("env:" + tb["environment"])
        return out

    bx, hx = crossings(base), crossings(head)
    b_cls = base.get("assessment", {}).get("exposure", {}).get("class", "Unknown")
    h_cls = head.get("assessment", {}).get("exposure", {}).get("class", "Unknown")
    b_cov = base.get("coverage", {}).get("files_inspected", 0)
    h_cov = head.get("coverage", {}).get("files_inspected", 0)
    return {
        "base": base.get("scope", {}).get("snapshot"),
        "head": head.get("scope", {}).get("snapshot"),
        "nodes": {"added": added_nodes, "removed": removed_nodes},
        "edges": {"added": added_edges, "removed": removed_edges},
        "permission_escalations": escalations,
        "authority_became_unknown": became_unknown,
        "permission_reductions": reductions,
        "newly_reachable": newly,
        "newly_reachable_sensitive": [n for n in newly if n["sensitive"]],
        "trust_boundaries": {"added": sorted(hx - bx), "removed": sorted(bx - hx)},
        "exposure": {"base": b_cls, "head": h_cls,
                     "changed": b_cls != h_cls},
        "coverage": {"base_files_inspected": b_cov, "head_files_inspected": h_cov,
                     "regressed": h_cov < b_cov},
        "note": "a removed edge is 'not-observed' when its evidence file was skipped on the head side, "
                "which is not the same as the connection having been removed",
    }


# ---------------------------------------------------------------------------
# Shareable redaction
# ---------------------------------------------------------------------------

def pseudonymize(report: Dict[str, Any]) -> Dict[str, Any]:
    """Return a deep-copied report safe to share outside the team.

    Node and edge IDs become ordinal aliases, labels lose hostnames and
    database names, evidence keeps only path/line/adapter (no snippets), and
    attributes that could reveal topology are dropped. The mapping is
    deterministic for a given graph.
    """
    rep = json.loads(json.dumps(report))
    if rep.get('triggers'):
        from jh_n8n import trigger_counts
        rep['triggers'] = trigger_counts(rep['triggers'])
    nodes = rep["graph"]["nodes"]
    counters: Dict[str, int] = {}
    alias: Dict[str, str] = {}
    for n in sorted(nodes, key=lambda x: x["id"]):
        counters[n["kind"]] = counters.get(n["kind"], 0) + 1
        alias[n["id"]] = "%s-%d" % (n["kind"], counters[n["kind"]])
    edge_alias = {e["id"]: "edge-%d" % i for i, e in enumerate(sorted(rep["graph"]["edges"], key=lambda x: x["id"]), 1)}
    ev_alias = {ev["id"]: "evidence-%d" % i for i, ev in enumerate(sorted(rep.get("evidence", []), key=lambda x: x["id"]), 1)}

    def sub(value: Any) -> Any:
        if isinstance(value, str):
            return alias.get(value) or edge_alias.get(value) or ev_alias.get(value) or value
        if isinstance(value, list):
            return [sub(v) for v in value]
        if isinstance(value, dict):
            return {alias.get(k, edge_alias.get(k, k)): sub(v) for k, v in value.items()}
        return value

    for n in nodes:
        engine = n.get("attributes", {}).get("engine", "")
        n["display_label"] = "%s %s" % (engine or n["kind"], alias[n["id"]].split("-")[-1])
        n["attributes"] = {k: v for k, v in n.get("attributes", {}).items() if k in ("engine",)}
    for ev in rep.get("evidence", []):
        ev["snippet"] = ""
        ev["hash"] = ""
    rep = sub(rep)
    eg = rep.get("egress")
    if isinstance(eg, dict) and isinstance(eg.get("boundaries"), list):
        # hostnames and allowlist entries are topology: keep only the counts
        rep["egress"] = {"state": eg.get("state", "unknown"), "boundaries": len(eg.get("boundaries", [])),
                         "outside": len(eg.get("outside", [])), "unused": len(eg.get("unused", [])),
                         "wildcards": len(eg.get("wildcards", [])), "contexts": len(eg.get("contexts", [])),
                         "unassessed": len(eg.get("unassessed", [])), "note": "counts only in the shareable copy"}
    labels = {n["id"]: n["display_label"] for n in rep["graph"]["nodes"]}
    for r in (rep.get("assessment", {}).get("credential_blast_radius") or {}).get("identities", []):
        r["label"] = labels.get(r["identity"], r["identity"])
    for br in (rep.get("assessment", {}).get("blast_radius") or {}).values():
        for d in br.get("drivers", []) if isinstance(br, dict) else []:
            for part in d.get("ingredients") or []:
                # a combination's ingredients name triggers, servers and tools: topology, not for sharing
                for key in ("via", "sources"):
                    if key in part:
                        part[key] = "withheld from the shareable copy"
    rep["scope"]["redaction"] = "share"
    rep["scope"]["root"] = "."
    rep["scope"]["name"] = "application"
    if rep.get("warnings"):
        # Warnings can quote declaration patterns, object names, and paths.
        rep["warnings"] = ["%d warning(s) withheld from the shareable copy; see the full local map"
                           % len(rep["warnings"])]
    return rep
