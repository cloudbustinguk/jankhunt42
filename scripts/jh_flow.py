#!/usr/bin/env python3
"""A first semantic reading of one Python file: what a name refers to, what value it holds, and whether a
request's input reaches a dangerous call. Standard library only; the file is parsed, never run.

    analyse_python(source, path="") -> Result

`source` is the file's text, or its bytes: bytes are decoded as Python decodes a source file (a byte-order mark,
the `coding` line), so the reader sees the statements Python would run.

This file is the Python side of the reading and its entry point: jh_pylower lowers the file to the
language-neutral tree of jh_ir (resolving every name to its variable), jh_flowcore reads that tree on a
control-flow graph, and the tables below say what the reading believes about Python's libraries.

Every SQL, command and code sink found gets one verdict:

    request     request input provably reaches the dangerous argument unsanitised
    sanitised   request input (or a number of unknown origin) is in the argument, and every piece of it went
                through a listed conversion or a guard that holds on every path to the call; the trace names
                the step
    fixed       the dangerous argument is provably fixed text
    bound       the value is handed over as a bound parameter, or as an argument list no shell reads
    unknown     anything else; the honest default

Result.builds holds the same judgement for each expression that builds text from parts (an f-string with a
field, + or % with text, .format, join, Template.substitute): the outermost one of a statement, and any inner
one on another line. A build is judged for the kinds of sink it was seen to reach; one that reaches none gets a
verdict only when it is the same for all three kinds. "bound" does not apply to a build.

How "fixed" is proved. It is a proof by allow-list: only what the reading models in full can give it, and a
tree node of a type jh_pylower has no place for (see its KNOWN_NODES) ends every such proof for the file. A
literal is fixed, and so is text built only from fixed parts. A name holds what the text gave it when
  - its scope binds it once and nothing can rebind it from elsewhere, or
  - it is a function's own local, read in the flow that binds it, and no function, class body or stored
    generator inside reads or binds it (then the value on each path to the read is the value read), or
  - an inner function reads it and every binding of it comes before that function's `def`, which is not in a loop
    (then it holds what it held at the `def`); any other name read from an inner scope holds the join of
    everything ever bound to it.
A module's or a class's names lose the first proof when the file names globals(), locals(), vars(), setattr,
delattr, __dict__, __builtins__, builtins, a frame, a star import, or assigns an attribute of that name on any
object; a function's locals only when the file reaches for a frame. eval and exec are sinks: called at module
or class level on text that is not fixed, or on fixed text that binds or deletes a name, or named anywhere
without being called, they end the proofs for the module's names. An eval or exec inside a function is taken
not to rebind the module's names while the reading runs (EVAL_IN_FUNCTION_REBINDS); when the readings have
settled, a file in which such a call runs text that is not known, or text the request writes, keeps no proof
that rests on a name, a function or an object (it may say `global`): only request input stays proved.
What a call hands back is fixed only for a plain function called by the one name its `def` gave it, or for a
method called on an object whose class is known, with every base in this file, the name bound once in the class
body and found as that same method by every class under it; a bound method kept in a name proves nothing.

Containers. Each list, dict and set is one object from the place that makes it. The value of each element is
trusted only for a container that one name owns: bound by plain assignments, and never handed to anything that
could keep or change it (a second name, a call that is not known to only read, a closure, an attribute). Such
a container follows the order of the text, appends and all. Any other container holds the join of everything
ever stored into it through any name, whatever the order, and what is made from it (sorted, reversed, a slice,
.get, a starred argument) carries that join. Generators, lambdas and inner functions are read against the join.
An attribute holds the join of every value stored to an attribute of that name in the file: under the class
when the object's class is known and closed, under the bare name otherwise.

Command lists. An argument list is "bound" only while no element is read as code by the program it starts: see
PROGRAMS. A shell or an interpreter with its code option, `cmd /c`, ssh, a wrapper (env, sudo, nice ...) around
one of them, `executable=` naming one, awk and sed (their first plain argument is a program): the element that
is read as code is judged as shell text. A program that is request input is "request".

How "request" is proved. A source is an attribute of a framework's request object that was reached through an
import (the tables below), or a parameter of a function registered as a route handler. The value is followed
forward over each function's control-flow graph; where paths meet the states are joined (a value is request
input after a branch if it is on either side, and clean only if it is clean on both), loops run to a fixed
point, an exception handler is entered with whatever the `try` body may have assigned at any point, and calls
to functions defined in this file use summaries. Code no path reaches is not judged: a sink there is
"unknown", and its trace starts at the line that keeps it from running. A parameter that reaches a sink is
followed back through the calls of its function. A name proves nothing, and neither does a comment.

How "sanitised" is proved. The conversions are SANITISERS (int, float, bool, UUID, Decimal; shlex.quote for
commands only; psycopg's Identifier and Literal inside a composed query only), a number's format (%d, {:d}),
len and its kin. The guards: membership in a fixed collection, equality with a literal, str.isdigit and its
kin, isinstance of a number, re.fullmatch with a fixed pattern whose alphabet is safe for the kind, a route
converter, and a lookup in a fixed table by a request key. A guard counts only where it holds on every path to
the call: the other branch must leave (return, raise, the framework's abort, continue, break). A guard on
another name, after the use, on one branch, an unanchored pattern, a conversion whose failure is swallowed, an
unknown context manager around the conversion, membership in a collection that is not fixed: none of these
count. Text cut up after it was quoted (a slice, replace, strip) is no longer quoted.

shlex.quote makes a word only where a shell reads words. In a file that names shlex or pipes, fixed text is
read for what it does to a shell's reading state (see shell_ctx): a quoted value inside quotes, after a `#`
that starts a comment, as the code of `sh -c`, `eval`, ssh or an interpreter's code option is "request"; after
a backquote, a here-document, or where the state is not known, "unknown". Option injection (a quoted value
that begins with `-`) is not looked for.

A verdict that rests on the callers seen in this file has confidence "medium": a parameter of a function (or
of a method) is fixed or sanitised when every call of it in the file hands over such a value, the function is
reached only through calls that were read (its name is bound once and every use of the name is a direct call;
for a method: its class and subclasses are all here, no other class here has a member of that name, every
attribute of that name in the file is a call that resolved to it, and no instance was handed to a call that is
not read). What that leaves out is another file calling it.

What every proof leaves out: another module assigning to this module's names or calling its functions.

Bounds: 1 MB of text, 200,000 tree nodes, a nesting depth and a work budget; over any of them the file is not
analysed and the reason says which. Nothing here raises: an internal error becomes analysed=False with a reason
starting "internal:".

For inspection only (not wired into the scanner):

    python3 -I -B scripts/jh_flow.py FILE...
"""
from __future__ import annotations

import ast
import gc
import json
import re
import os
import sys
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:                   # so this file runs alone under `-I`
    sys.path.insert(0, _HERE)

import jh_flowcore  # noqa: E402
import jh_ir  # noqa: E402
import jh_jslower  # noqa: E402
import jh_cslower  # noqa: E402
import jh_pylower  # noqa: E402
from jh_flowcore import (  # noqa: E402,F401  (the results and the shell-text reading, for callers and tests)
    ALL, KINDS, NONE, SQL_CMD, CTX_QUOTED, SHELL_TEXT_MAX, Build, Result, Sink, ctx_then, shell_ctx)
from jh_pylower import MAX_BYTES, MAX_DEPTH, MAX_NODES  # noqa: E402,F401

MAX_WORK = 6_000_000         # steps of the analysis, whatever the file's shape

# ---------------------------------------------------------------------------------------------------------------
# Tables. Everything the reading believes about a Python library is here, so it can be reviewed. The command
# tables (which programs read an argument as code) are facts about programs, not about Python: see jh_flowcore.
# ---------------------------------------------------------------------------------------------------------------

# One dotted name for a thing importable under several.
ALIASES = {
    "flask.globals.request": "flask.request", "quart.globals.request": "quart.request",
    "sqlalchemy.sql.text": "sqlalchemy.text", "sqlalchemy.sql.expression.text": "sqlalchemy.text",
    "sqlalchemy.sql.literal_column": "sqlalchemy.literal_column",
    "sqlalchemy.sql.expression.literal_column": "sqlalchemy.literal_column",
    "sqlalchemy.schema.DDL": "sqlalchemy.DDL", "sqlalchemy.sql.ddl.DDL": "sqlalchemy.DDL",
    "sqlalchemy.engine.create_engine": "sqlalchemy.create_engine",
    "sqlalchemy.orm.session.Session": "sqlalchemy.orm.Session",
    "sqlalchemy.orm.session.sessionmaker": "sqlalchemy.orm.sessionmaker",
    "sqlalchemy.engine.base.Connection": "sqlalchemy.engine.Connection",
    "sqlalchemy.engine.base.Engine": "sqlalchemy.engine.Engine",
    "sqlalchemy.Connection": "sqlalchemy.engine.Connection", "sqlalchemy.Engine": "sqlalchemy.engine.Engine",
    "aiohttp.web_request.Request": "aiohttp.web.Request", "aiohttp.web.BaseRequest": "aiohttp.web.Request",
    "fastapi.Request": "starlette.requests.Request", "fastapi.requests.Request": "starlette.requests.Request",
    "django.http.request.HttpRequest": "django.http.HttpRequest",
    "django.core.handlers.wsgi.WSGIRequest": "django.http.HttpRequest",
    "django.db.models.RawSQL": "django.db.models.expressions.RawSQL",
    "pandas.io.sql.read_sql": "pandas.read_sql", "pandas.io.sql.read_sql_query": "pandas.read_sql_query",
    "pipes.quote": "shlex.quote", "asyncio.subprocess.create_subprocess_shell": "asyncio.create_subprocess_shell",
    "asyncio.subprocess.create_subprocess_exec": "asyncio.create_subprocess_exec",
    "asyncpg.pool.Pool": "asyncpg.Pool", "asyncpg.connection.Connection": "asyncpg.Connection",
    "werkzeug.exceptions.abort": "flask.abort", "quart.abort": "flask.abort",
    "psycopg2.extensions.connection": "psycopg2.connection", "psycopg2.extensions.cursor": "psycopg2.cursor",
    "flask.app.Flask": "flask.Flask", "flask.blueprints.Blueprint": "flask.Blueprint",
    "fastapi.applications.FastAPI": "fastapi.FastAPI", "fastapi.routing.APIRouter": "fastapi.APIRouter",
    "starlette.applications.Starlette": "starlette.Starlette",
    "django.views.generic.View": "django.views.View", "django.views.generic.base.View": "django.views.View",
    "builtins.exit": "sys.exit", "builtins.quit": "sys.exit",
}

# Imported objects that are an instance of a type the engine knows.
OBJECT_TYPES = {
    "flask.request": "req.flask", "quart.request": "req.flask", "bottle.request": "req.bottle",
    "django.db.connection": "dbapi.conn", "flask.g": "ctx.flask", "quart.g": "ctx.flask",
}
OBJECT_SUBSCRIPT_TYPES = {"django.db.connections": "dbapi.conn"}
# (fault 1) Attributes of a request object whose values nothing can store into (text, bytes, frozen mappings): a
# place under one holds the same value after any call.
SEALED_ATTRS = {"req.flask": frozenset((
    "args", "form", "values", "headers", "cookies", "files", "data", "query_string", "url", "base_url",
    "full_path", "path", "referrer"))}

# SOURCES. Reading one of these attributes (or calling it) on an object of the type gives request input.
SOURCE_ATTRS = {
    "req.flask": frozenset((
        "args", "form", "values", "json", "data", "cookies", "headers", "files", "view_args", "get_json",
        "get_data", "query_string", "stream", "url", "base_url", "full_path", "path", "referrer", "user_agent",
        "authorization", "environ", "host", "host_url", "url_root")),
    "req.bottle": frozenset((
        "query", "forms", "params", "json", "cookies", "headers", "files", "body", "GET", "POST", "query_string",
        "url", "path", "get_cookie", "get_header")),
    "req.django": frozenset((
        "GET", "POST", "body", "COOKIES", "META", "headers", "FILES", "data", "query_params", "path",
        "path_info", "get_full_path", "read", "build_absolute_uri", "get_full_path_info")),
    # the first parameter of a function known as a Django view only because it returns a Django response:
    # only the attributes no other object spells this way
    "req.djangoweak": frozenset(("GET", "POST", "COOKIES", "META", "FILES")),
    # the same when nothing in the file calls the function: a view, and what a view reads most
    "req.djangoview": frozenset(("GET", "POST", "COOKIES", "META", "FILES", "body", "headers")),
    "req.sanic": frozenset((
        "args", "form", "json", "body", "headers", "cookies", "files", "query_args", "query_string", "raw_args",
        "match_info", "path", "url", "token", "get_args", "get_form")),
    "req.pyramid": frozenset((
        "params", "GET", "POST", "matchdict", "json_body", "json", "body", "text", "headers", "cookies", "path",
        "url", "query_string", "path_qs", "subpath")),
    "ws.starlette": frozenset((
        "receive_text", "receive_json", "receive_bytes", "receive", "iter_text", "iter_json", "iter_bytes",
        "query_params", "path_params", "headers", "cookies", "url")),
    "view.aiohttp": frozenset(),
    "reqparser": frozenset(("parse_args",)),
    "form.wtf": frozenset(("data",)), "field.wtf": frozenset(("data", "raw_data")),
    "req.starlette": frozenset((
        "query_params", "path_params", "headers", "cookies", "url", "body", "json", "form", "stream")),
    "req.aiohttp": frozenset((
        "query", "match_info", "rel_url", "headers", "cookies", "post", "json", "text", "read", "content",
        "query_string", "path", "url", "multipart")),
    "req.tornado": frozenset((
        "arguments", "query_arguments", "body_arguments", "body", "query", "uri", "path", "headers", "cookies",
        "files", "full_url")),
    "handler.tornado": frozenset((
        "get_argument", "get_arguments", "get_query_argument", "get_query_arguments", "get_body_argument",
        "get_body_arguments", "get_cookie", "decode_argument", "path_args", "path_kwargs")),
    "view.django": frozenset(("kwargs", "args")),
}

# Types named in a parameter's annotation (resolved through the file's imports).
ANNOTATION_TYPES = {
    "starlette.requests.Request": "req.starlette", "aiohttp.web.Request": "req.aiohttp",
    "django.http.HttpRequest": "req.django", "rest_framework.request.Request": "req.django",
    "fastapi.WebSocket": "ws.starlette", "starlette.websockets.WebSocket": "ws.starlette",
    "sanic.request.Request": "req.sanic", "sanic.Request": "req.sanic", "pyramid.request.Request": "req.pyramid",
    "sqlalchemy.orm.Session": "sa.session", "sqlalchemy.ext.asyncio.AsyncSession": "sa.session",
    "sqlalchemy.engine.Connection": "sa.conn", "sqlalchemy.ext.asyncio.AsyncConnection": "sa.conn",
    "sqlalchemy.engine.Engine": "sa.engine", "sqlalchemy.ext.asyncio.AsyncEngine": "sa.engine",
    "sqlite3.Connection": "dbapi.conn", "sqlite3.Cursor": "dbapi.cur",
    "psycopg2.connection": "dbapi.conn", "psycopg2.cursor": "dbapi.cur",
    "psycopg.Connection": "dbapi.conn", "psycopg.AsyncConnection": "dbapi.conn",
    "psycopg.Cursor": "dbapi.cur", "psycopg.AsyncCursor": "dbapi.cur",
    "aiosqlite.Connection": "dbapi.conn", "aiosqlite.Cursor": "dbapi.cur",
    "asyncpg.Connection": "asyncpg.conn", "asyncpg.Pool": "asyncpg.conn",
}
# A FastAPI parameter annotated with one of these is converted by the framework before the handler sees it.
SAFE_ANNOTATIONS = frozenset((
    "builtins.int", "builtins.float", "builtins.bool", "uuid.UUID", "decimal.Decimal", "datetime.date",
    "datetime.datetime", "datetime.time", "datetime.timedelta", "typing.Literal", "typing_extensions.Literal"))
# A FastAPI parameter annotated with one of these, or defaulting to one of the calls, is handed in by the
# framework and is not request text. Every other parameter of a FastAPI handler is read from the request.
FASTAPI_INJECTED = frozenset((
    "fastapi.Response", "starlette.responses.Response", "fastapi.BackgroundTasks",
    "starlette.background.BackgroundTasks", "fastapi.WebSocket", "starlette.websockets.WebSocket",
    "fastapi.security.SecurityScopes"))
FASTAPI_INJECTED_DEFAULTS = frozenset(("fastapi.Depends", "fastapi.Security", "fastapi.params.Depends"))
ANNOTATION_WRAPPERS = frozenset(("typing.Optional", "typing.Annotated", "typing_extensions.Annotated"))
ANNOTATED_REFS = frozenset(("typing.Annotated", "typing_extensions.Annotated"))
ANNOTATED_META_SAFE = frozenset((
    "pydantic.Field", "pydantic.fields.Field", "fastapi.Query", "fastapi.Path", "fastapi.Body", "fastapi.Header",
    "fastapi.Cookie", "fastapi.Form", "fastapi.File", "fastapi.Depends", "fastapi.Security", "pydantic.Strict",
    "typing_extensions.Doc", "sqlmodel.Field"))
ANNOTATED_META_PREFIXES = ("annotated_types.", "fastapi.params.")
# The FastAPI parameter calls that take a `pattern=` (or the older `regex=`) the framework checks the text against
# before the handler runs, refusing the request where it does not match.
# pydantic's own `StringConstraints(pattern=)` and `Field(pattern=)`, written in the parameter's `Annotated[...]`, are
# checked the same way (FastAPI hands the parameter's metadata to pydantic).
FASTAPI_PATTERN_PARAMS = frozenset(_p + _n for _p in ("fastapi.", "fastapi.params.")
                                   for _n in ("Query", "Path", "Form", "Header", "Cookie")) | frozenset((
    "pydantic.StringConstraints", "pydantic.types.StringConstraints", "pydantic.Field", "pydantic.fields.Field"))
ANNOTATION_CONTAINERS = frozenset((
    "builtins.list", "builtins.set", "builtins.frozenset", "typing.List", "typing.Set", "typing.FrozenSet",
    "typing.Sequence", "collections.abc.Sequence"))

# Calls that build an object of a known type.
CONSTRUCTORS = {
    "configparser.ConfigParser": "configparser", "configparser.RawConfigParser": "configparser",
    "configparser.SafeConfigParser": "configparser",
    "flask.Flask": "app.flask", "flask.Blueprint": "app.flask", "quart.Quart": "app.flask",
    "quart.Blueprint": "app.flask", "bottle.Bottle": "app.bottle",
    "fastapi.FastAPI": "app.fastapi", "fastapi.APIRouter": "app.fastapi",
    "starlette.Starlette": "app.starlette", "starlette.applications.Starlette": "app.starlette",
    "aiohttp.web.RouteTableDef": "app.aiohttp", "aiohttp.web.Application": "app.aiohttpapp",
    "sqlite3.connect": "dbapi.conn", "psycopg2.connect": "dbapi.conn", "psycopg.connect": "dbapi.conn",
    "psycopg.Connection.connect": "dbapi.conn", "psycopg.AsyncConnection.connect": "dbapi.conn",
    "pymysql.connect": "dbapi.conn", "MySQLdb.connect": "dbapi.conn", "mysql.connector.connect": "dbapi.conn",
    "mariadb.connect": "dbapi.conn", "pyodbc.connect": "dbapi.conn", "cx_Oracle.connect": "dbapi.conn",
    "oracledb.connect": "dbapi.conn", "pymssql.connect": "dbapi.conn", "aiosqlite.connect": "dbapi.conn",
    "aiomysql.connect": "dbapi.conn", "aiopg.connect": "dbapi.conn", "duckdb.connect": "dbapi.conn",
    "snowflake.connector.connect": "dbapi.conn", "pymysql.connections.Connection": "dbapi.conn",
    "sqlalchemy.create_engine": "sa.engine", "sqlalchemy.ext.asyncio.create_async_engine": "sa.engine",
    "sqlalchemy.orm.Session": "sa.session", "sqlalchemy.ext.asyncio.AsyncSession": "sa.session",
    "sqlalchemy.orm.sessionmaker": "sa.sessionmaker", "sqlalchemy.orm.scoped_session": "sa.sessionmaker",
    "sqlalchemy.ext.asyncio.async_sessionmaker": "sa.sessionmaker",
    "flask_sqlalchemy.SQLAlchemy": "fsa.db",
    "asyncpg.connect": "asyncpg.conn", "asyncpg.create_pool": "asyncpg.conn",
    "databases.Database": "databases.db",
    "sanic.Sanic": "app.sanic", "sanic.Blueprint": "app.sanic", "pyramid.config.Configurator": "app.pyramid",
    "flask_restful.reqparse.RequestParser": "reqparser", "flask_restx.reqparse.RequestParser": "reqparser",
    "fastapi.security.OAuth2PasswordBearer": "fastapi.scheme", "fastapi.security.HTTPBearer": "fastapi.scheme",
    "fastapi.security.HTTPBasic": "fastapi.scheme", "fastapi.security.APIKeyHeader": "fastapi.scheme",
    "fastapi.security.APIKeyQuery": "fastapi.scheme", "fastapi.security.APIKeyCookie": "fastapi.scheme",
    "fastapi.security.OAuth2AuthorizationCodeBearer": "fastapi.scheme",
}
# Attributes of a typed object that are themselves typed objects.
TYPE_ATTRS = {
    ("fsa.db", "session"): "sa.session", ("fsa.db", "engine"): "sa.engine",
    ("handler.tornado", "request"): "req.tornado", ("view.django", "request"): "req.django",
    ("view.aiohttp", "request"): "req.aiohttp",
    ("app.aiohttpapp", "router"): "app.aiohttprouter",
}
# Methods of a typed object whose result is a typed object.
TYPE_CALLS = {
    ("dbapi.conn", "cursor"): "dbapi.cur", ("dbapi.conn", "execute"): "dbapi.cur",
    ("dbapi.cur", "execute"): "dbapi.cur",
    ("sa.engine", "connect"): "sa.conn", ("sa.engine", "begin"): "sa.conn",
    ("sa.engine", "raw_connection"): "dbapi.conn", ("sa.session", "connection"): "sa.conn",
    ("sa.session", "begin"): "sa.session", ("sa.sessionmaker", "begin"): "sa.session",
    ("sa.conn", "connection"): "dbapi.conn",
    ("asyncpg.conn", "acquire"): "asyncpg.conn",
}
CALLABLE_TYPES = {"sa.sessionmaker": "sa.session"}       # calling the object gives this type
# `with X as y` and `await X` hand on X itself for every type above; that is true of each of them.

# SINKS. arg: position of the dangerous argument; names: its keyword names; params: True when any further
# argument binds values (then fixed text is "bound"); mode says how a command sink reads its argument.
_SQL_NAMES = ("sql", "query", "operation", "statement", "command", "sql_script", "text", "stmt", "raw_query")
DBAPI_SPEC = {"kind": "sql", "arg": 0, "names": _SQL_NAMES, "params": True}
_SA = {"kind": "sql", "arg": 0, "names": _SQL_NAMES, "params": True, "skip_clause": True}
MEDIUM_SQL_SPEC = _SA           # a receiver known only by its name may be either kind of connection
SINK_METHODS = {}
for _t in ("dbapi.conn", "dbapi.cur"):
    for _m in ("execute", "executemany", "executescript"):
        SINK_METHODS[(_t, _m)] = DBAPI_SPEC
for _t in ("sa.conn", "sa.session", "sa.engine", "sa.sessionmaker"):
    for _m in ("execute", "scalar", "scalars", "exec_driver_sql", "stream"):
        SINK_METHODS[(_t, _m)] = _SA
for _m in ("fetch", "fetchrow", "fetchval", "execute", "executemany", "cursor", "prepare"):
    SINK_METHODS[("asyncpg.conn", _m)] = DBAPI_SPEC
for _m in ("fetch_all", "fetch_one", "fetch_val", "execute", "execute_many", "iterate"):
    SINK_METHODS[("databases.db", _m)] = _SA
SINK_METHODS[("dbapi.cur", "copy_expert")] = {"kind": "sql", "arg": 0, "names": ("sql",), "params": False}
SINK_METHODS[("dbapi.cur", "callproc")] = {"kind": "sql", "arg": 0, "names": ("procname",), "params": True}
TYPE_NAMES = {"dbapi.conn": "connection", "dbapi.cur": "cursor", "sa.conn": "sqlalchemy.engine.Connection",
              "sa.session": "sqlalchemy.orm.Session", "sa.engine": "sqlalchemy.engine.Engine",
              "sa.sessionmaker": "sqlalchemy.orm.sessionmaker", "asyncpg.conn": "asyncpg.Connection",
              "databases.db": "databases.Database", "fsa.db": "flask_sqlalchemy.SQLAlchemy"}

SINK_FUNCS = {
    "sqlalchemy.text": {"kind": "sql", "arg": 0, "names": ("text",), "params": False, "named": True,
                        "makes": "sql.text"},
    # the other constructs that take SQL as text (everything else SQLAlchemy builds binds its values)
    "sqlalchemy.literal_column": {"kind": "sql", "arg": 0, "names": ("text",), "params": False,
                                  "makes": "sql.clause"},
    "sqlalchemy.DDL": {"kind": "sql", "arg": 0, "names": ("statement",), "params": False, "makes": "sql.text"},
    "pandas.read_sql": {"kind": "sql", "arg": 0, "names": ("sql",), "params": False, "param_names": ("params",)},
    "pandas.read_sql_query": {"kind": "sql", "arg": 0, "names": ("sql",), "params": False,
                              "param_names": ("params",)},
    "django.db.models.expressions.RawSQL": {"kind": "sql", "arg": 0, "names": ("sql",), "params": True},
    "os.system": {"kind": "command", "arg": 0, "names": ("command",), "mode": "shell"},
    "os.popen": {"kind": "command", "arg": 0, "names": ("cmd",), "mode": "shell"},
    "subprocess.getoutput": {"kind": "command", "arg": 0, "names": ("cmd",), "mode": "shell"},
    "subprocess.getstatusoutput": {"kind": "command", "arg": 0, "names": ("cmd",), "mode": "shell"},
    "commands.getoutput": {"kind": "command", "arg": 0, "names": ("cmd",), "mode": "shell"},
    "commands.getstatusoutput": {"kind": "command", "arg": 0, "names": ("cmd",), "mode": "shell"},
    "asyncio.create_subprocess_shell": {"kind": "command", "arg": 0, "names": ("cmd",), "mode": "shell"},
    "subprocess.run": {"kind": "command", "arg": 0, "names": ("args",), "mode": "subprocess"},
    "subprocess.call": {"kind": "command", "arg": 0, "names": ("args",), "mode": "subprocess"},
    "subprocess.check_call": {"kind": "command", "arg": 0, "names": ("args",), "mode": "subprocess"},
    "subprocess.check_output": {"kind": "command", "arg": 0, "names": ("args",), "mode": "subprocess"},
    "subprocess.Popen": {"kind": "command", "arg": 0, "names": ("args",), "mode": "subprocess"},
    "asyncio.create_subprocess_exec": {"kind": "command", "arg": 0, "names": ("program",), "mode": "argv"},
    "peewee.SQL": {"kind": "sql", "arg": 0, "names": ("sql",), "params": True},
    "psycopg2.extras.execute_values": {"kind": "sql", "arg": 1, "names": ("sql",), "params": False},
    "psycopg2.extras.execute_batch": {"kind": "sql", "arg": 1, "names": ("sql",), "params": False},
    "builtins.eval": {"kind": "code", "arg": 0, "names": ("source",)},
    "builtins.exec": {"kind": "code", "arg": 0, "names": ("source",)},
}
# The exec and spawn families: no shell; the program at "prog", then its arguments one by one, or as one list.
for _n in ("execl", "execle", "execlp", "execlpe"):
    SINK_FUNCS["os." + _n] = {"kind": "command", "arg": 0, "names": (), "mode": "exec", "prog": 0}
for _n in ("execv", "execve", "execvp", "execvpe"):
    SINK_FUNCS["os." + _n] = {"kind": "command", "arg": 0, "names": (), "mode": "exec", "prog": 0, "list": True}
for _n in ("spawnl", "spawnle", "spawnlp", "spawnlpe"):
    SINK_FUNCS["os." + _n] = {"kind": "command", "arg": 1, "names": (), "mode": "exec", "prog": 1}
for _n in ("spawnv", "spawnve", "spawnvp", "spawnvpe"):
    SINK_FUNCS["os." + _n] = {"kind": "command", "arg": 1, "names": (), "mode": "exec", "prog": 1, "list": True}
SINK_FUNCS["os.posix_spawn"] = SINK_FUNCS["os.posix_spawnp"] = SINK_FUNCS["os.execv"]
# Calls that touch a file or a folder by its path. "one_file": the call opens, reads, writes, deletes or sends one
# file, so a path's last name (os.path.basename) is clean for it ("..": a folder, which it cannot read as a file);
# "also": the call's other path (a copy's target); "confined": a name the call keeps inside its folder itself.
for _r, _names, _more in (
        ("builtins.open", ("file",), {"one_file": True}), ("io.open", ("file",), {"one_file": True}),
        ("codecs.open", ("filename",), {"one_file": True}), ("os.open", ("path",), {"one_file": True}),
        ("os.remove", ("path",), {"one_file": True}), ("os.unlink", ("path",), {"one_file": True}),
        ("os.rmdir", ("path",), {}), ("os.mkdir", ("path",), {}), ("os.makedirs", ("name",), {}),
        ("os.listdir", ("path",), {}), ("os.scandir", ("path",), {}), ("os.walk", ("top",), {}),
        ("os.rename", ("src",), {"also": ((1, "dst"),)}), ("os.replace", ("src",), {"also": ((1, "dst"),)}),
        ("glob.glob", ("pathname",), {}), ("glob.iglob", ("pathname",), {}),
        ("shutil.copy", ("src",), {"also": ((1, "dst"),)}), ("shutil.copyfile", ("src",), {"also": ((1, "dst"),)}),
        ("shutil.copy2", ("src",), {"also": ((1, "dst"),)}), ("shutil.copytree", ("src",), {"also": ((1, "dst"),)}),
        ("shutil.move", ("src",), {"also": ((1, "dst"),)}), ("shutil.rmtree", ("path",), {}),
        ("tarfile.open", ("name",), {}), ("zipfile.ZipFile", ("file",), {}),
        ("flask.send_file", ("path_or_file", "filename_or_fp"), {"one_file": True}),
        ("flask.helpers.send_file", ("path_or_file", "filename_or_fp"), {"one_file": True}),
        ("flask.send_from_directory", ("directory",), {"confined": ((1, "path"), (1, "filename"))}),
        ("flask.helpers.send_from_directory", ("directory",), {"confined": ((1, "path"), (1, "filename"))}),
        # (FileResponse sends a regular file only: a folder is refused when the response is sent)
        ("starlette.responses.FileResponse", ("path",), {"one_file": True}),
        ("fastapi.responses.FileResponse", ("path",), {"one_file": True})):
    SINK_FUNCS[_r] = dict({"kind": "path", "arg": 0, "names": _names}, **_more)
SINK_FUNCS["urllib.request.urlretrieve"] = {"kind": "path", "arg": 1, "names": ("filename",)}
# Calls that tell whether a file is there, or how big: they read no file, but answer for any path asked about.
for _r in ("os.path.exists", "os.path.isfile", "os.path.getsize", "os.path.getmtime", "os.path.lexists",
           "os.stat", "os.lstat", "os.access"):
    SINK_FUNCS[_r] = {"kind": "path", "arg": 0, "names": ("path",), "one_file": True}
SINK_FUNCS["os.path.isdir"] = {"kind": "path", "arg": 0, "names": ("s", "path")}
# The path calls a finding of path traversal names (jh_flowwire, JH113): those that open, read, write, delete,
# list, move or send a file or a folder. Not those that only ask whether a path is there or how big it is (os.stat,
# Path.exists ...), nor those that change what a file is without reading or writing it (Path.chmod, symlink_to):
# the reading follows those too, but their findings have not been measured.
PATH_FINDING_CALLS = frozenset([
    "builtins.open", "io.open", "os.open", "os.remove", "os.unlink", "os.rmdir", "os.mkdir", "os.makedirs",
    "os.listdir", "os.scandir", "os.walk", "os.rename", "os.replace", "glob.glob", "glob.iglob", "shutil.copy",
    "shutil.copyfile", "shutil.copy2", "shutil.copytree", "shutil.move", "shutil.rmtree", "tarfile.open",
    "zipfile.ZipFile", "urllib.request.urlretrieve", "flask.send_file", "flask.helpers.send_file",
    "flask.send_from_directory", "flask.helpers.send_from_directory", "fastapi.responses.FileResponse",
    "starlette.responses.FileResponse"]
    + ["pathlib.Path." + _m for _m in ("open", "read_text", "read_bytes", "write_text", "write_bytes", "touch",
                                       "unlink", "rmdir", "mkdir", "iterdir", "glob", "rglob", "rename", "replace")])
# Calls that make a temporary file or folder and name it themselves: the arguments that shape its name, as (keyword,
# position). Its name (`.name`) is made of nothing else, whatever is written into the file.
_TEMP_SHAPE = (("suffix", 4), ("prefix", 5), ("dir", 6))
TEMP_FILES = {"tempfile.NamedTemporaryFile": _TEMP_SHAPE, "tempfile.TemporaryFile": _TEMP_SHAPE,
              "tempfile.SpooledTemporaryFile": (("suffix", 5), ("prefix", 6), ("dir", 7)),
              "tempfile.TemporaryDirectory": (("suffix", 0), ("prefix", 1), ("dir", 2))}
# Calls that make a path of the paths handed to them (jh_flowcore._Engine.path_join). expanduser is not here: it
# reads the environment.
PATH_FUNCS = frozenset(m + "." + f for m in ("os.path", "posixpath", "ntpath")
                       for f in ("join", "normpath", "abspath", "realpath", "dirname", "normcase"))
# ... of those, the ones that take every `..` out of the path they are handed (but one at its start, where it is
# not absolute: a test that it starts with a folder of the program's sees that)
PATH_NORMS = frozenset(m + "." + f for m in ("os.path", "posixpath", "ntpath")
                       for f in ("normpath", "abspath", "realpath"))
# ... and the ones that read the working folder or follow links: what they give is never fixed text
PATH_READS = frozenset(m + "." + f for m in ("os.path", "posixpath", "ntpath") for f in ("abspath", "realpath"))
# werkzeug's safe_join: None where a name would leave the folder
SAFE_JOINS = frozenset(("werkzeug.utils.safe_join", "werkzeug.security.safe_join", "flask.helpers.safe_join",
                        "flask.safe_join"))
# pathlib: the classes that make a path object, its methods and its attributes
PATH_OBJECTS = frozenset("pathlib." + c for c in ("Path", "PurePath", "PosixPath", "PurePosixPath", "WindowsPath",
                                                  "PureWindowsPath"))
_PS1 = {"kind": "path", "arg": "recv", "names": (), "one_file": True}
_PSD = {"kind": "path", "arg": "recv", "names": ()}
PATH_METHODS = {
    "read_text": _PS1, "read_bytes": _PS1, "write_text": _PS1, "write_bytes": _PS1, "open": _PS1,
    "unlink": _PS1, "touch": _PS1, "stat": _PS1, "lstat": _PS1,
    "exists": dict(_PS1, truth=True), "is_file": dict(_PS1, truth=True), "is_dir": dict(_PSD, truth=True),
    "rmdir": _PSD, "mkdir": _PSD, "iterdir": _PSD, "chmod": _PSD, "walk": _PSD,
    "glob": dict(_PSD, also=((0, "pattern"),)), "rglob": dict(_PSD, also=((0, "pattern"),)),
    "rename": dict(_PSD, also=((0, "target"),)), "replace": dict(_PSD, also=((0, "target"),)),
    "symlink_to": dict(_PSD, also=((0, "target"),)), "hardlink_to": dict(_PSD, also=((0, "target"),)),
    "resolve": "norm", "absolute": "read", "expanduser": "read", "joinpath": "path", "with_name": "path",
    "with_suffix": "path", "with_stem": "path", "relative_to": "path",
    "as_posix": "text", "__str__": "text", "__fspath__": "text", "as_uri": "text",
    "is_relative_to": "truth", "is_absolute": "truth", "match": "truth", "full_match": "truth",
    "samefile": "truth",
}
COMMON_PATHS = frozenset(("os.path.commonpath", "posixpath.commonpath", "ntpath.commonpath"))
# (root, ext) of a path: ext is what follows the last dot of the last name, with no separator and no other dot in
# it (PATH_ATTRS "ext"). Not posixpath's: on Windows the backslash it leaves in is a separator.
SPLIT_EXTS = frozenset(("os.path.splitext", "ntpath.splitext"))
# Parses that raise on text they do not take (see SANITISERS): what they take holds no path separator and is never
# `..`, so past a call the text handed to it is clean for a path, whatever is done with the result.
RAISING_PARSES = frozenset(("builtins.int", "builtins.float", "uuid.UUID", "decimal.Decimal"))
# A path's folder as text (a test that it is a folder of the program's: see jh_flowcore's same_folder_test).
DIRNAMES = frozenset(("os.path.dirname", "posixpath.dirname", "ntpath.dirname"))
# Path classes whose `.name` splits at every separator of the system the program runs on (not PurePosixPath's or
# PosixPath's: on Windows a backslash is a separator they leave in the name).
NAME_PATHS = frozenset(("pathlib.Path", "pathlib.PurePath", "pathlib.WindowsPath", "pathlib.PureWindowsPath"))
SEP_REFS = frozenset(("os.sep", "os.path.sep", "posixpath.sep", "ntpath.sep"))
# ("ext": what follows the last dot of the last name, which holds no other dot and no separator, so it is never
# `..` either: clean for any path call)
PATH_ATTRS = {"name": "name", "stem": "name", "suffix": "ext", "parent": "path", "parents": "list",
              "parts": "list", "suffixes": "list", "anchor": "text", "root": "text", "drive": "text"}
PROPERTY_DECORATORS = frozenset(("builtins.property", "functools.cached_property",
                                 "django.utils.functional.cached_property", "werkzeug.utils.cached_property"))
# Objects every function of the file shares: what one stores on them another reads.
SHARED_OBJECTS = frozenset(("ctx.flask",))
# Objects that gather text piece by piece.
BUFFERS = frozenset(("io.StringIO", "io.BytesIO"))
# Calls that keep a function and some of its arguments for later, and calls that call what they are handed.
PARTIALS = frozenset(("functools.partial",))
CALLBACK_FUNCS = {
    "builtins.map": ("each", 0), "threading.Thread": ("target", 1), "multiprocessing.Process": ("target", 1),
    "threading.Timer": ("pos", 1), "asyncio.to_thread": ("pos", 0), "_thread.start_new_thread": ("pos", 0),
    "atexit.register": ("pos", 0),
}
# Built-in functions that call one of the functions they are handed with what the others hold.
CALLS_BACK = frozenset(("builtins.map", "builtins.filter", "builtins.sorted", "builtins.min", "builtins.max"))
# ... of those, the ones that hand back what the function returns (awaited, for to_thread)
CALLBACK_RESULTS = frozenset(("asyncio.to_thread",))
# The same by the method's name, on whatever object: the position of the function, its arguments after it. (A
# function of this file handed over there is the sign; nothing is made of any other call of these names.)
CALLBACK_METHODS = {"submit": 0, "run_in_executor": 1, "call_soon": 0, "call_soon_threadsafe": 0,
                    "apply_async": 0, "add_done_callback": 0, "add_task": 0}
# Methods of an SQLAlchemy construct that take a condition: handed text instead, the text is SQL.
TEXT_CLAUSE_METHODS = frozenset(("where", "filter", "having", "order_by", "group_by"))
# Sinks known only by the method's name and the receiver's naming: confidence "medium".
MEDIUM_SQL_METHODS = frozenset((
    "execute", "executemany", "executescript", "fetch", "fetchrow", "fetchval", "fetch_all", "fetch_one",
    "exec_driver_sql"))
DB_NAME_TOKENS = frozenset((
    "cur", "cursor", "curs", "conn", "connection", "db", "database", "session", "engine", "tx", "txn",
    "transaction", "pool", "sql", "pg", "postgres", "psql", "mysql", "sqlite", "dbh", "dbapi"))
DJANGO_MANAGER_ATTRS = frozenset(("objects", "_default_manager", "_base_manager"))
DJANGO_MANAGER_SINKS = frozenset(("raw", "extra"))
DJANGO_EXTRA_ARGS = ("select", "where", "params", "tables", "order_by", "select_params")
DJANGO_EXTRA_TEXT = frozenset(("select", "where", "tables", "order_by"))

# SANITISERS, by the sink kinds each one makes a value safe for. When in doubt it is not here.
SANITISERS = {
    "builtins.int": ALL, "builtins.float": ALL, "builtins.bool": ALL, "uuid.UUID": ALL, "decimal.Decimal": ALL,
    "shlex.quote": frozenset(("command",)), "shlex.join": frozenset(("command",)),
    "pipes.quote": frozenset(("command",)),
    # a file name made safe: no separator, no leading dot, nothing but letters, digits, `_`, `-` and `.`
    "werkzeug.utils.secure_filename": jh_flowcore.PATH_ONLY, "werkzeug.secure_filename": jh_flowcore.PATH_ONLY,
    # a path's last name: no separator, but it may be `..` (see jh_flowcore.BASENAME)
    # (not posixpath.basename: on Windows it leaves a backslash, which is a separator there)
    "os.path.basename": jh_flowcore.BASENAME, "ntpath.basename": jh_flowcore.BASENAME,
    "psycopg2.sql.Identifier": frozenset(("sql",)), "psycopg2.sql.Literal": frozenset(("sql",)),
    "psycopg.sql.Identifier": frozenset(("sql",)), "psycopg.sql.Literal": frozenset(("sql",)),
}
# A guard `if x.METHOD():` makes x safe for these kinds on the branch where it holds.
# A test for letters and digits of any script (isalnum, isalpha, \w in a pattern) lets no quote, space or
# operator through, so the value is "sanitised" for SQL too, but at confidence "medium": it holds for letters a
# database may fold to a quote, and where a table or a column is named any word is the request's choice of one.
LETTER_KINDS = jh_flowcore.WORDS | jh_flowcore.LETTERS
LETTER_MEDIUM = frozenset(("sql",))
GUARD_METHODS = {"isdigit": ALL, "isdecimal": ALL, "isnumeric": ALL, "isalnum": LETTER_KINDS,
                 "isalpha": LETTER_KINDS}
QUOTE_JOINS = frozenset(("shlex.join",))
GUARD_ISINSTANCE = frozenset(("builtins.int", "builtins.float", "builtins.bool"))
REGEX_FULLMATCH = frozenset(("re.fullmatch", "regex.fullmatch"))
REGEX_COMPILE = frozenset(("re.compile", "regex.compile"))
# Calls whose result is a number or a truth value, never the caller's text.
CLEAN_RESULT = frozenset((
    "builtins.len", "builtins.range", "builtins.isinstance", "builtins.issubclass", "builtins.hash",
    "builtins.id", "builtins.ord", "builtins.callable", "builtins.abs", "builtins.round", "builtins.hasattr",
    "time.time", "os.getpid",
    # dates and times: written out they are digits and a few fixed marks
    "datetime.datetime.strptime", "datetime.datetime.fromisoformat", "datetime.date.fromisoformat",
    "datetime.datetime.now", "datetime.datetime.utcnow", "datetime.datetime.today", "datetime.date.today",
    "datetime.datetime.fromtimestamp", "datetime.timedelta"))
PREDICATE_METHODS = frozenset((
    "startswith", "endswith", "isdigit", "isdecimal", "isnumeric", "isalnum", "isalpha", "isidentifier",
    "isspace", "islower", "isupper", "istitle", "isascii", "isprintable"))
# Methods of text whose result is a number.
STR_NUMBER_METHODS = frozenset(("count", "find", "rfind", "index", "rindex"))
# Methods of a typed object whose result is clean text: (kinds it is clean for, position of an argument that is
# text all the same, or None). The driver's own quoting of a value; a digest written in hexadecimal.
# A driver's quoting of a value brings its own quotes: clean only where the value stands whole in the statement
# (jh_flowcore.WHOLE_SQL), and only in that driver's dialect (MySQL: the DB-API connections that have `escape`).
_QUOTED = frozenset(("sql",)) | jh_flowcore.WHOLE_SQL
_MY_QUOTED = _QUOTED | frozenset(("my",))
_PG_QUOTED = _QUOTED | frozenset(("pg",))
CLEAN_METHODS = {
    ("dbapi.conn", "escape"): (_MY_QUOTED, None), ("dbapi.conn", "literal"): (_MY_QUOTED, None),
    ("dbapi.cur", "mogrify"): (frozenset(("sql",)), 0),
    ("hash", "hexdigest"): (ALL, None),
}
# Constants of the standard library that are fixed text.
TEXT_CONSTANTS = {
    "string.digits": "0123456789", "string.ascii_lowercase": "abcdefghijklmnopqrstuvwxyz",
    "string.ascii_uppercase": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "string.ascii_letters": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "string.hexdigits": "0123456789abcdefABCDEF", "string.octdigits": "01234567",
}
# Calls that look for a pattern in text: how they anchor it.
REGEX_SEARCH = {"re.search": "search", "re.match": "match", "re.fullmatch": "full", "regex.search": "search",
                "regex.match": "match", "regex.fullmatch": "full"}
REGEX_SUB = frozenset(("re.sub", "regex.sub"))
# Calls that never return.
NORETURN = frozenset(("flask.abort", "bottle.abort", "sys.exit", "os._exit", "os.abort", "flask_restful.abort",
                      "flask_restx.abort", "flask_smorest.abort", "werkzeug.exceptions.abort", "builtins.exit",
                      "builtins.quit"))
# What a method raises to say that a class deriving from its own must supply it.
PLACEHOLDER_RAISES = frozenset(("NotImplementedError", "NotImplemented"))
# Calls that hand their first argument on unchanged (text stays text, fixed stays fixed).
PASSTHROUGH = {
    "builtins.str": "str", "builtins.repr": "str", "builtins.format": "str", "textwrap.dedent": "str",
    "builtins.list": "list", "builtins.tuple": "tuple", "builtins.set": "set", "builtins.frozenset": "tuple",
    "builtins.sorted": "list", "builtins.dict": "dict", "contextlib.closing": None, "builtins.iter": None,
    "builtins.next": None, "builtins.reversed": None,
}
# str methods that only reshape text: fixed text in, fixed text out.
PURE_STR_METHODS = frozenset((
    "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "casefold", "swapcase", "replace",
    "split", "rsplit", "splitlines", "partition", "rpartition", "removeprefix", "removesuffix", "zfill",
    "center", "ljust", "rjust", "expandtabs", "encode", "decode"))
# Methods that change the container they are called on: by adding what they are given, or by moving or
# removing what it holds.
ADDERS = frozenset(("append", "extend", "insert", "add", "update", "setdefault", "appendleft", "extendleft",
                    "write", "writelines"))
SHUFFLERS = frozenset(("sort", "reverse", "pop", "popleft", "popitem", "remove", "discard", "clear", "rotate"))
OWN_MUTATORS = ADDERS | SHUFFLERS
READONLY_METHODS = frozenset(("get", "keys", "values", "items", "index", "count", "copy"))
# Built-in functions that only read the collection handed to them and keep no hold on it (counted when the
# file never rebinds the name).
READONLY_BUILTINS = frozenset(("len", "sorted", "tuple", "list", "set", "frozenset", "min", "max", "any", "all",
                               "repr", "str", "print", "sum"))
# ... of those, the ones that hand back one of the things they are given, from this position on, when there are several.
HANDS_BACK = {"min": 0, "max": 0, "sum": 1}
# Methods of a dict that show what it holds when they are gone through, not when they are called.
LIVE_VIEWS = frozenset(("keys", "values", "items"))
# Built-in functions that hand back the variables of a scope, by name (called with nothing).
SCOPE_DICTS = frozenset(("builtins.locals", "builtins.vars"))
# Built-in functions whose result reads the collection later, when it is asked for a value: a read only where
# a loop consumes it on the spot.
LAZY_BUILTINS = frozenset(("enumerate", "reversed", "iter", "zip"))
MAPPING_BUILTINS = frozenset(("map", "filter"))     # the same, from their second argument on
# Names (as a name or as an attribute) whose presence anywhere in a file ends every proof that a module-level
# or class-level name holds what its one binding gave it.
DYNAMIC_NAMES = frozenset(("globals", "locals", "vars", "setattr", "delattr", "__builtins__", "builtins",
                           "__builtin__", "__setattr__", "__delattr__"))
DYNAMIC_ATTRS = frozenset(("__dict__", "__globals__", "__builtins__", "f_globals", "f_locals", "f_back",
                           "__code__", "__defaults__", "__kwdefaults__", "__class__", "__bases__", "__closure__",
                           "__wrapped__"))
# ... and those that can change what a function, a class or a built-in is: with one in the file no call's
# result is fixed and no built-in is taken to be itself.
REFLECT_NAMES = frozenset(("builtins", "__builtins__", "__builtin__", "setattr", "__setattr__", "__code__",
                           "__defaults__", "__kwdefaults__", "__class__", "__bases__", "__closure__",
                           "__globals__", "__dict__", "__wrapped__", "__subclasses__", "__mro__", "mro"))
# ... and those that read an attribute under a name that is worked out: with one in the file no function is
# known to be reached only by the calls that are read.
BY_NAME_NAMES = frozenset(("attrgetter", "methodcaller", "__getattribute__", "__getattr__", "getattr_static"))
# ... and those that reach a running frame: with one in the file not even a function's own names are proved.
FRAME_NAMES = frozenset(("_getframe", "currentframe", "f_back", "f_locals", "f_globals", "tb_frame", "gi_frame",
                         "cr_frame", "settrace", "setprofile"))
# Importing one of these is the same as naming all of the above.
DYNAMIC_MODULES = frozenset(("builtins", "__builtin__", "gc", "ctypes"))
# eval and exec are sinks; see _Engine.eval_seen for what one does to the proofs of a file.
EVAL_NAMES = frozenset(("eval", "exec"))
# Code run from fixed text that reaches these may read any name, module or object of the program: what it
# reads is resolved where it can be (`locals()['x']` is x, `getattr(o, 'a')` is o.a, `__import__('m')` is m), else
# not known (see _Engine.text_reads). A dunder attribute other than the plain ones, or a frame's, likewise.
TEXT_REFLECT_NAMES = frozenset(("locals", "vars", "globals", "__import__", "getattr", "__builtins__", "breakpoint",
                                "__loader__", "__spec__"))
TEXT_REFLECT_MODULES = frozenset(("sys", "inspect", "gc", "ctypes", "builtins", "importlib", "__main__", "operator",
                                  "functools", "pickle", "marshal", "types", "code", "codeop", "runpy"))
TEXT_PLAIN_DUNDERS = frozenset(("__name__", "__qualname__", "__doc__", "__module__", "__len__", "__str__",
                                "__repr__", "__version__", "__file__"))
TEXT_REFLECT_ATTRS = frozenset(("f_locals", "f_globals", "f_back", "f_builtins", "gi_frame", "cr_frame",
                                "ag_frame", "tb_frame", "tb_next", "func_globals"))
# Is the text an eval or exec inside a function runs (text that is not a literal) taken to be able to rebind
# this module's names while the file is read? It would have to say `global` or reach for globals() itself. The
# call is reported as a sink either way. False: it is assumed not to, and said so in the module text. The proofs
# of a file where such text is not known, or is the request's, are taken back at the end (_Engine.results).
EVAL_IN_FUNCTION_REBINDS = False
BUILTIN_NAMES = frozenset((
    "int", "float", "bool", "str", "repr", "format", "bytes", "list", "tuple", "set", "frozenset", "sorted",
    "dict", "iter", "next", "reversed", "len", "range", "isinstance", "issubclass", "hash", "id", "ord",
    "callable", "abs", "round", "hasattr", "eval", "exec", "compile", "getattr", "enumerate", "zip", "chr",
    "__import__", "exit", "quit", "staticmethod", "classmethod", "property", "open", "input", "print", "map",
    "filter", "min", "max", "sum", "any", "all", "type", "object", "super"))

# ROUTES. A method of an application object that registers the function under it as a request handler.
ROUTE_METHODS = frozenset((
    "route", "get", "post", "put", "delete", "patch", "head", "options", "websocket", "api_route", "trace",
    "view"))
APP_HANDLERS = {"app.flask": "flask", "app.bottle": "flask", "app.fastapi": "fastapi",
                "app.starlette": "starlette", "app.aiohttp": "aiohttp", "app.sanic": "sanic"}
ROUTE_FUNCS = {"bottle.route": "flask", "bottle.get": "flask", "bottle.post": "flask", "bottle.put": "flask",
               "bottle.delete": "flask", "bottle.patch": "flask", "pyramid.view.view_config": "pyramid"}
# Decorators that hand the function request input as arguments of their own.
ARG_DECORATORS = frozenset((
    "webargs.flaskparser.use_args", "webargs.flaskparser.use_kwargs", "webargs.djangoparser.use_args",
    "webargs.djangoparser.use_kwargs", "webargs.aiohttpparser.use_args", "webargs.aiohttpparser.use_kwargs",
    "flask_pydantic.validate"))
# Objects a FastAPI dependency may be that read a header, a cookie or the query and hand over its text.
REQUEST_READERS = frozenset(("fastapi.scheme",))
# A declared member of a class of the kind is a field of this type on an instance.
FIELD_TYPES = {"wtform": "field.wtf"}
# Calls that register a function passed as an argument: (handler kind, positions, keyword names).
REGISTER_FUNCS = {
    "starlette.routing.Route": ("starlette", (1,), ("endpoint",)),
    "starlette.routing.WebSocketRoute": ("starlette", (1,), ("endpoint",)),
    "aiohttp.web.get": ("aiohttp", (1,), ("handler",)), "aiohttp.web.post": ("aiohttp", (1,), ("handler",)),
    "aiohttp.web.put": ("aiohttp", (1,), ("handler",)), "aiohttp.web.delete": ("aiohttp", (1,), ("handler",)),
    "aiohttp.web.patch": ("aiohttp", (1,), ("handler",)), "aiohttp.web.head": ("aiohttp", (1,), ("handler",)),
    "aiohttp.web.view": ("aiohttp", (1,), ("handler",)), "aiohttp.web.route": ("aiohttp", (2,), ("handler",)),
    "django.urls.path": ("django", (1,), ("view",), "path"),
    "django.urls.re_path": ("django", (1,), ("view",), "re"),
    "django.conf.urls.url": ("django", (1,), ("view",), "re"),
}
REGISTER_METHODS = {
    ("app.flask", "add_url_rule"): ("flask", (2,), ("view_func",), "path"),
    ("app.pyramid", "add_view"): ("pyramid", (0,), ("view",)),
    ("app.sanic", "add_route"): ("sanic", (0,), ("handler",)),
    ("app.fastapi", "add_api_route"): ("fastapi", (1,), ("endpoint",)),
    ("app.starlette", "add_route"): ("starlette", (1,), ("route", "endpoint")),
    ("app.aiohttprouter", "add_get"): ("aiohttp", (1,), ("handler",)),
    ("app.aiohttprouter", "add_post"): ("aiohttp", (1,), ("handler",)),
    ("app.aiohttprouter", "add_put"): ("aiohttp", (1,), ("handler",)),
    ("app.aiohttprouter", "add_delete"): ("aiohttp", (1,), ("handler",)),
    ("app.aiohttprouter", "add_patch"): ("aiohttp", (1,), ("handler",)),
    ("app.aiohttprouter", "add_route"): ("aiohttp", (2,), ("handler",)),
}
# Calls handed a table of (pattern, handler class) pairs.
ROUTE_TABLES = frozenset(("tornado.web.Application",))
# Route converters that turn a path variable into a number or a UUID before the handler sees it.
SAFE_CONVERTERS = frozenset(("int", "float", "uuid"))
# What a FastAPI annotation or a route's converter makes a number of, when it keeps its sign: "int" (never -0.0),
# "num", "delta" (written out with blanks as well, `-1 day, 23:00:00`). See path_converter for "route:".
SIGNED_NUMBERS = {"builtins.int": "int", "builtins.float": "num", "decimal.Decimal": "num",
                  "datetime.timedelta": "delta", "route:int": "int", "route:float": "num"}
# Of SAFE_ANNOTATIONS, those whose text has nothing a shell reads specially.
NUMBER_ANNOTATIONS = frozenset((
    "builtins.int", "builtins.float", "builtins.bool", "uuid.UUID", "decimal.Decimal", "datetime.date",
    "datetime.datetime", "datetime.time", "datetime.timedelta"))
# Decorators that leave a function callable as itself (so a call to its name is a call to its body).
TRANSPARENT_DECORATORS = frozenset((
    "functools.wraps", "functools.lru_cache", "functools.cache", "builtins.staticmethod", "builtins.classmethod",
    "typing.no_type_check", "typing.final", "typing.override", "abc.abstractmethod"))
# A function under one of these decorators is a Django view: its first parameter is the request. One that only
# returns one of the responses is taken for a view too, but its first parameter is read as a request only through
# GET, POST, COOKIES, META and FILES (the "req.djangoweak" row of SOURCE_ATTRS).
DJANGO_VIEW_DECORATORS = (
    "django.views.decorators.", "django.contrib.auth.decorators.", "rest_framework.decorators.",
    "django.contrib.admin.views.decorators.")
DJANGO_RESPONSES = ("django.http.", "django.shortcuts.", "django.template.response.",
                    "rest_framework.response.Response")
# Base classes (resolved through imports) and what a class under one is.
CLASS_BASES = {
    "tornado.web.RequestHandler": "tornado", "tornado.websocket.WebSocketHandler": "tornado",
    "django.views.View": "django", "rest_framework.views.APIView": "django",
    "flask.views.MethodView": "flaskview", "flask.views.View": "flaskview",
    "enum.Enum": "enum", "enum.IntEnum": "enum", "enum.StrEnum": "enum", "enum.Flag": "enum",
    "enum.IntFlag": "enum", "django.db.models.Model": "djmodel",
    "aiohttp.web.View": "aiohttpview", "starlette.endpoints.HTTPEndpoint": "starletteendpoint",
    "django.contrib.admin.ModelAdmin": "djangoadmin", "sanic.views.HTTPMethodView": "sanicview",
    "flask_restful.Resource": "flaskview", "flask_restx.Resource": "flaskview",
    "flask_restplus.Resource": "flaskview",
    "flask_wtf.FlaskForm": "wtform", "flask_wtf.Form": "wtform", "wtforms.Form": "wtform",
    # models that convert each field to its declared type when they are built
    "pydantic.BaseModel": "model", "pydantic.main.BaseModel": "model", "pydantic.v1.BaseModel": "model",
    "sqlmodel.SQLModel": "model", "pydantic_settings.BaseSettings": "model",
    "django.db.models.TextChoices": "enum", "django.db.models.IntegerChoices": "enum",
}
ENUM_STANDARD_BASES = frozenset((
    "builtins.str", "builtins.int", "builtins.float", "builtins.bytes", "builtins.object", "enum.Enum",
    "enum.IntEnum", "enum.StrEnum", "enum.Flag", "enum.IntFlag", "django.db.models.TextChoices",
    "django.db.models.IntegerChoices"))
CLASS_BASE_PREFIXES = (("django.views.generic.", "django"), ("rest_framework.viewsets.", "django"),
                       ("rest_framework.generics.", "django"))
SELF_TAGS = {"django": "view.django", "tornado": "handler.tornado", "aiohttpview": "view.aiohttp",
             "djangoadmin": "view.django", "wtform": "form.wtf"}
# Functions that are handed, after the request, what the URL's pattern cut out of the path.
URL_PARAM_HANDLERS = frozenset(("django", "djangoweak", "sanic"))
# Methods a framework calls on a class of the kind: (their names or None for the kind's own rule, the type of
# the first argument after self, are the other arguments text of the request?).
CLASS_ENTRY = {
    "starletteendpoint": (frozenset(("get", "post", "put", "patch", "delete", "head", "options")),
                          "req.starlette", False),
    "djangoadmin": (frozenset((
        "get_search_results", "get_queryset", "changelist_view", "change_view", "add_view", "delete_view",
        "save_model", "response_change", "response_add", "has_change_permission", "get_form")),
        "req.django", True),
    "sanicview": (frozenset(("get", "post", "put", "patch", "delete", "head", "options")), "req.sanic", True),
}
HTTP_VERBS = frozenset(("get", "post", "put", "patch", "delete", "head", "options"))
DJANGO_VIEW_METHODS = HTTP_VERBS | frozenset((
    "list", "create", "retrieve", "update", "partial_update", "destroy", "dispatch"))


PROGRAM_REFS = {"sys.executable": "python"}

# MORE DATABASE CLIENTS, known by the import that builds them. `kwparams`: keyword arguments bind values.
_Q = {"kind": "sql", "arg": 0, "names": ("query", "sql", "statement", "sqlQuery", "cmd", "stmt"), "params": True}
_QK = {"kind": "sql", "arg": 0, "names": ("query", "sql", "statement"), "params": True, "kwparams": True}
for _n in ("trino.dbapi.connect", "prestodb.dbapi.connect", "pyhive.hive.connect", "pyhive.presto.connect",
           "impala.dbapi.connect", "vertica_python.connect", "redshift_connector.connect",
           "databricks.sql.connect", "pyathena.connect", "pg8000.connect", "pg8000.dbapi.connect",
           "ibm_db_dbi.connect", "teradatasql.connect", "phoenixdb.connect", "apsw.Connection",
           "sqlcipher3.connect", "psycopg2.pool.SimpleConnectionPool.getconn", "MySQLdb.Connection",
           "MySQLdb.Connect", "pymysql.Connect"):
    CONSTRUCTORS[_n] = "dbapi.conn"
CONSTRUCTORS.update({
    "hashlib.md5": "hash", "hashlib.sha1": "hash", "hashlib.sha224": "hash", "hashlib.sha256": "hash",
    "hashlib.sha384": "hash", "hashlib.sha512": "hash", "hashlib.blake2b": "hash", "hashlib.blake2s": "hash",
    "hashlib.sha3_256": "hash", "hashlib.sha3_512": "hash", "hashlib.new": "hash",
    "duckdb.connect": "duckdb.conn",
    "google.cloud.bigquery.Client": "bq.client", "google.cloud.bigquery.client.Client": "bq.client",
    "clickhouse_driver.Client": "ch.client", "clickhouse_driver.client.Client": "ch.client",
    "clickhouse_connect.get_client": "ch.client", "clickhouse_connect.create_client": "ch.client",
    "influxdb.InfluxDBClient": "influx.client", "influxdb.DataFrameClient": "influx.client",
    "records.Database": "records.db", "pg8000.native.Connection": "records.db",
    "peewee.SqliteDatabase": "peewee.db", "peewee.PostgresqlDatabase": "peewee.db",
    "peewee.MySQLDatabase": "peewee.db", "playhouse.pool.PooledPostgresqlDatabase": "peewee.db",
    "playhouse.pool.PooledMySQLDatabase": "peewee.db", "playhouse.sqlite_ext.SqliteExtDatabase": "peewee.db",
    "cassandra.cluster.Cluster": "cass.cluster",
    "pyspark.sql.SQLContext": "spark.session", "pyspark.sql.HiveContext": "spark.session",
    "pyspark.sql.SparkSession": "spark.session", "pyspark.sql.SparkSession.getActiveSession": "spark.session",
    "google.cloud.spanner.Client": "spanner.client", "google.cloud.spanner_v1.Client": "spanner.client",
    "sqlmodel.Session": "sa.session", "sqlmodel.create_engine": "sa.engine",
    "logging.getLogger": "log",
})
OBJECT_TYPES.update({
    "pyspark.sql.SparkSession.builder": "spark.builder", "pyspark.sql.session.SparkSession.builder": "spark.builder",
    "snowflake.snowpark.Session.builder": "spark.builder",
    "snowflake.snowpark.session.Session.builder": "spark.builder",
})
for _m in ("appName", "master", "config", "configs", "enableHiveSupport", "remote"):
    TYPE_CALLS[("spark.builder", _m)] = "spark.builder"
TYPE_CALLS.update({
    ("spark.builder", "getOrCreate"): "spark.session", ("spark.builder", "create"): "spark.session",
    ("spark.session", "newSession"): "spark.session",
    ("cass.cluster", "connect"): "cass.session",
    ("spanner.client", "instance"): "spanner.instance", ("spanner.instance", "database"): "spanner.db",
    ("spanner.db", "snapshot"): "spanner.db", ("spanner.db", "batch"): "spanner.db",
    ("duckdb.conn", "cursor"): "duckdb.conn", ("duckdb.conn", "execute"): "duckdb.conn",
    ("peewee.db", "cursor"): "dbapi.cur", ("peewee.db", "connection"): "dbapi.conn",
})
SINK_METHODS[("dbapi.conn", "query")] = DBAPI_SPEC
SINK_METHODS[("sa.session", "exec")] = _SA
for _m in ("execute", "executemany", "sql", "query"):
    SINK_METHODS[("duckdb.conn", _m)] = _Q
for _m in ("query", "query_and_wait"):
    SINK_METHODS[("bq.client", _m)] = _Q
for _m in ("execute", "execute_iter", "execute_with_progress", "query_dataframe", "query", "command", "query_df",
           "query_np", "query_arrow", "raw_query", "raw_stream", "query_df_stream", "query_row_block_stream"):
    SINK_METHODS[("ch.client", _m)] = _Q
SINK_METHODS[("influx.client", "query")] = _Q
for _m in ("query", "run", "bulk_query"):
    SINK_METHODS[("records.db", _m)] = _QK
SINK_METHODS[("peewee.db", "execute_sql")] = _Q
for _m in ("execute", "execute_async", "prepare"):
    SINK_METHODS[("cass.session", _m)] = _Q
SINK_METHODS[("spark.session", "sql")] = _Q
for _m in ("execute_sql", "execute_update", "execute_partitioned_dml"):
    SINK_METHODS[("spanner.db", _m)] = _Q
for _n in ("duckdb.sql", "duckdb.query", "duckdb.execute", "pandas.read_gbq", "pandas_gbq.read_gbq",
           "pandasql.sqldf", "polars.read_database", "polars.read_database_uri"):
    SINK_FUNCS[_n] = {"kind": "sql", "arg": 0, "names": ("query", "sql", "query_or_table"), "params": False,
                      "param_names": ("params", "parameters", "execute_options")}
TYPE_NAMES.update({
    "duckdb.conn": "duckdb.connect()", "bq.client": "google.cloud.bigquery.Client",
    "ch.client": "clickhouse.Client", "influx.client": "influxdb.InfluxDBClient", "records.db": "Database",
    "peewee.db": "peewee.Database", "cass.session": "cassandra.Session", "spark.session": "SparkSession",
    "spanner.db": "spanner.Database", "log": "logger"})
# Keyword names under which a sink's further arguments bind values.
PARAM_KEYWORDS = ("params", "parameters", "args", "vars", "values", "seq_of_parameters", "job_config",
                  "bind_params", "param_types")

# Methods that give a list when called on request input (a framework's multi-valued mapping).
REQUEST_LIST_METHODS = frozenset(("getlist", "getall", "get_all", "poplist"))
# psycopg's composable SQL: SQL(text) takes its text as SQL (Identifier and Literal are in SANITISERS).
SQL_COMPOSERS = frozenset(("psycopg2.sql.SQL", "psycopg.sql.SQL"))
# Wrappers for a parameter that tell the driver to put the value into the statement as it stands.
TEXT_PARAMS = frozenset(("psycopg2.extensions.AsIs",))
# Methods of a statement builder (SQLAlchemy Core and ORM) whose keyword arguments are column values: on a
# receiver nothing is known about, those keywords do not make the result request text. A string handed to
# `.where()`, `.filter()` or `.order_by()` is text as before.
VALUE_KEYWORD_METHODS = frozenset(("values", "filter_by"))
# Drivers that never fill a `%s` in themselves: to them a quoted '%s' is a literal, and the call fails on the
# number of parameters. Every other receiver may be a driver that does.
NO_FORMAT_DRIVERS = frozenset(("sqlite3", "aiosqlite", "asyncpg", "pyodbc", "cx_Oracle", "oracledb", "duckdb"))
# Methods of a logger (reached through `logging`): they read what they are given.
LOG_METHODS = frozenset(("debug", "info", "warning", "warn", "error", "exception", "critical", "log"))
# Calls that hand back one of their arguments.
PICK_FUNCS = frozenset(("builtins.min", "builtins.max"))
# Decorators that leave a class the class it was written as.
CLASS_DECORATORS = frozenset((
    "dataclasses.dataclass", "functools.total_ordering", "typing.final", "enum.unique",
    "typing.runtime_checkable"))
# Constructors a decorator or a base writes: each declared field, by position in the order declared
# or by name. What was handed over is what the field holds, never its default (see _Engine.ctor_spec).
RECORD_DECORATORS = frozenset(("dataclasses.dataclass",))
RECORD_BASES = frozenset(("typing.NamedTuple", "typing_extensions.NamedTuple"))
FIELD_CALLS = frozenset(("dataclasses.field",))
NOT_FIELDS = frozenset(("typing.ClassVar", "typing_extensions.ClassVar"))
KW_ONLY_MARKS = frozenset(("dataclasses.KW_ONLY",))
# SQLModel's `table=True`: the model's constructor validates nothing (sqlmodel_table_construct)
RAW_INIT_KEYWORDS = frozenset(("table",))

# Context managers that let an exception raised in their block through (objects of the table types do too),
# and those that swallow one: after the block, the block may have stopped at any point.
PLAIN_MANAGERS = frozenset((
    "builtins.open", "io.open", "threading.Lock", "threading.RLock", "contextlib.closing",
    "contextlib.nullcontext", "tempfile.TemporaryDirectory", "tempfile.NamedTemporaryFile",
    "tempfile.TemporaryFile", "os.scandir", "zipfile.ZipFile", "tarfile.open", "gzip.open"))
SUPPRESSORS = frozenset(("contextlib.suppress",))
# managers that may swallow an exception of their block: whatever is pushed onto them may (see i_with)
SWALLOWERS = frozenset(("contextlib.ExitStack", "contextlib.AsyncExitStack"))
MANAGER_DECORATORS = frozenset(("contextlib.contextmanager", "contextlib.asynccontextmanager"))
EXIT_METHODS = ("__exit__", "__aexit__")
TEXT_OBJECT_READS = True
SHELL_EXPANDS = True
TEXT_FUNCTIONS = True
# Names in the path of a module's or a builtin's member that read from outside the program, where its other code
# (a handler the request reaches) may have written: code run from fixed text that takes what one of them hands
# back reads what is not known.
TEXT_CHANNEL_WORDS = frozenset(("environ", "environb", "getenv", "getenvb", "open", "fdopen", "input", "stdin",
                                "session", "sessions", "cache", "caches", "cookies", "COOKIES", "shelve",
                                "read_text", "read_bytes", "urlopen", "dbm", "expandvars", "expanduser"))
TEXT_PURE_MODULES = frozenset(("math", "cmath", "string", "json", "re", "os.path", "posixpath", "ntpath", "datetime",
                               "time", "random", "shlex", "html", "urllib.parse", "base64", "binascii", "hashlib",
                               "hmac", "textwrap", "decimal", "fractions", "statistics", "itertools", "collections",
                               "uuid", "unicodedata", "builtins"))
MANAGER_ARG_WORDS = ("factory", "cls", "class", "klass")

# Text that an eval or exec of a fixed string must not hold if the names of this file are to stay as written.
_REBINDS = (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.FunctionDef, ast.AsyncFunctionDef,
            ast.ClassDef, ast.Delete)


def EVAL_REBINDS(text, own):
    """May running this fixed Python text rebind the file's names? `own`: it runs in the module's own names."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return True
    for n in ast.walk(tree):
        T = type(n)
        if T in _REBINDS:
            return True
        if T is ast.Name:
            if n.id in DYNAMIC_NAMES or n.id in EVAL_NAMES or n.id in FRAME_NAMES or n.id == "__import__":
                return True
            if own and type(n.ctx) is not ast.Load:
                return True
        elif T is ast.Attribute:
            if n.attr in DYNAMIC_NAMES or n.attr in DYNAMIC_ATTRS or n.attr in FRAME_NAMES:
                return True
            if type(n.ctx) is not ast.Load:
                return True
    return False


def PARSE_EXPR(text):
    """An annotation written as a string, as a tree; None when it is not one expression."""
    return jh_pylower.lower_expr(text)


def PARSE_TEXT(text):
    """Fixed text run as Python code (an eval, an exec), lowered as a file of its own; None when it does not
    parse."""
    try:
        module = jh_pylower.lower(text, "")
    except Exception:                       # noqa: BLE001  (any failure: not read, so not inert)
        return None
    return module if module.analysed else None


# words and prefixes of Python written after 3.9 (soft keywords, `except*`, f-strings read anew, template strings):
# text that holds one may parse where the program runs and not here
_NEWER_PYTHON = re.compile(r"\b(?:match|case|type|lazy)\b|except\s*\*|(?<![A-Za-z0-9_])[fFtT][rR]?['\"]"
                           r"|(?<![A-Za-z0-9_])[rR][fFtT]['\"]")


def NO_CODE(text):
    """Is `text` no Python at all: it does not parse (and holds nothing a later Python may read)? Run, it raises
    before anything of it runs."""
    if _NEWER_PYTHON.search(text):
        return False
    try:
        compile(text, "<text>", "exec", ast.PyCF_ONLY_AST, dont_inherit=True)
    except SyntaxError:
        return True
    except ValueError:                      # (a NUL character: not run either)
        return True
    except Exception:                       # noqa: BLE001  (too deep, too long: not known)
        return False
    return False


PERCENT_FORMATS = True       # "text %s" % value builds text
STAR_REPEATS = True          # "?" * n repeats the text
MEMBER_IS_ITEM = False
PLUS_COERCES = False         # text + number raises: where the sum is reached, both were numbers or both text
ARITHMETIC_IS_NUMERIC = False
FOLDING = "python"           # a test of fixed values is worked out by Python's rules (see jh_flowcore.decide)
# (fault 4) configparser: values by (section, option), an option's name folded to lower case unless
# `optionxform` is assigned; an option a section lacks is read from DEFAULT (unless `default_section` is
# assigned); a value holding % or $ may pull in another option's value when read (interpolation).
SECTION_STORES = {"configparser": {
    "store": "set", "load": "get", "number": ("getint", "getfloat", "getboolean"),
    "quiet": ("add_section", "has_section", "has_option", "remove_option", "remove_section"),
    "names": ("sections", "options", "items", "defaults", "keys", "values"),
    "default": "DEFAULT", "fold": True, "marks": "%$",
    "attrs": ("optionxform", "default_section", "_interpolation", "_defaults", "_sections", "_proxies")}}
# the functions of the language itself that the reading knows by what they do
ROLES = {
    "builtins.sorted": "sorted", "builtins.str": "text", "builtins.compile": "compile",
    "builtins.getattr": "member", "builtins.__import__": "import", "importlib.import_module": "import",
    "builtins.map": "map", "builtins.filter": "filter", "builtins.enumerate": "enumerate", "builtins.zip": "zip",
    "builtins.isinstance": "isinstance", "builtins.all": "all", "builtins.any": "any",
    "builtins.staticmethod": "static", "builtins.classmethod": "classmethod",
    "builtins.bool": "truth",
}
TEXT_METHOD_PREFIX = "builtins.str."
KIND_ROLES = {"flask": "path", "fastapi": "typed", "djangoweak": "presumed", ("class", "django"): "view",
              ("class", "tornado"): "methods", ("class", "flaskview"): "methods", "model": "record",
              "djmodel": "stored"}
VIEW_KINDS = ("django", "djangoweak")
VIEW_REQUEST_TYPE = "req.django"
PRESUMED_TYPE = "req.djangoview"
DEPENDENCY_KIND = "fastapi"
CLASS_VIEW_METHODS = frozenset(("as_view",))
GET_ALL_METHODS = frozenset(("getlist",))

# A call that gives its first argument a member: the one named ("name"), or any ("all").
REPLACERS = {"builtins.setattr": "name", "builtins.object.__setattr__": "name"}
REPLACER_NAMES = {"setattr": "name"}

# What another service sends back over the network (q01): not the request's input, whatever was sent with it.
_HTTP_VERBS = ("get", "post", "put", "patch", "delete", "head", "options", "request")
FOREIGN_RESULTS = frozenset(["urllib.request.urlopen"] + ["%s.%s" % (m, v) for m in ("requests", "httpx")
                                                          for v in _HTTP_VERBS])

# (URLS) urllib.parse: what it makes of an address or a query is the text it was made from, with nothing proved
# of it: the parts of an address (a tuple that has them as attributes too), a mapping of names to lists of
# values, a list of (name, value) pairs; or text (decoded, encoded, joined)
URL_MAKERS = dict(
    [("%s.%s" % (_m, _f), "piece") for _m in ("urllib.parse", "urlparse")
     for _f in ("urlparse", "urlsplit", "parse_qs", "parse_qsl", "urldefrag")]
    + [("%s.%s" % (_m, _f), "text") for _m in ("urllib.parse", "urlparse", "urllib")
       for _f in ("unquote", "unquote_plus", "quote", "quote_plus", "urljoin", "urlunparse", "urlunsplit",
                  "urlencode")])

# The calls that keep text whole, or hand back elements of a list whole (see _Engine.keeps_whole):
WHOLE_REFS = frozenset(("builtins.str",))
ITER_REFS = frozenset("builtins." + _f for _f in ("list", "tuple", "set", "frozenset", "sorted", "iter", "next",
                                                  "reversed", "dict", "filter", "map", "enumerate", "zip", "min",
                                                  "max"))
WHOLE_METHODS = frozenset(("get", "pop", "values", "items", "keys", "copy", "setdefault", "popitem", "getlist"))
PAD_METHODS = {"ljust": 1, "rjust": 1, "center": 1}

# `d.get(k)` of a dict: what the dict holds under the key, or None (q06: found, k is one of its keys).
KEY_LOOKUP_METHODS = frozenset(("get",))

# A module of the same package: imported by a relative name (J-032).
LOCAL_MODULES = (".",)

# Any name at the top of a module can be imported by another (a leading underscore says it is not meant to be).
TOP_LEVEL_EXPORTED = True


# ---------------------------------------------------------------------------------------------------------------
# Code run from fixed text, written where it runs (see jh_flowcore._Engine.splice_pass)
# ---------------------------------------------------------------------------------------------------------------

def _splice_build(text, edits):
    """The file `text` (line ends already "\n") with `edits` made: each (start, end, new text, region, line of
    the call) replaces text[start:end]; an edit with start == end inserts. Returns (new text, the line of `text`
    each new line comes from, the region whose code fills each new line wholly or -1), indexed by line from 1.
    (A line that holds any of the file's own text is in no region.)"""
    starts = _line_starts(text)
    out = []
    olds = [0, None]
    spans = []
    cur = 1
    pos = 0
    size = 0
    for a, b, new, r, anchor in sorted(edits, key=lambda e: (e[0], e[1])):
        if a < pos:
            return None
        if a > pos:
            out.append(text[pos:a])
            size += a - pos
            line = _line_of(starts, pos)
            if olds[cur] is None:
                olds[cur] = line
            for i in range(text.count("\n", pos, a)):
                cur += 1
                olds.append(line + i + 1)
        out.append(new)
        if new:
            spans.append((size, size + len(new), r))
            size += len(new)
            if olds[cur] is None:
                olds[cur] = anchor
            k = new.count("\n")
            for i in range(k):
                cur += 1
                olds.append(None if i == k - 1 and new.endswith("\n") else anchor)
        pos = b
    if pos < len(text):
        out.append(text[pos:])
        line = _line_of(starts, pos)
        if olds[cur] is None:
            olds[cur] = line
        for i in range(text.count("\n", pos)):
            cur += 1
            olds.append(line + i + 1)
    for i in range(1, len(olds)):
        if olds[i] is None:
            olds[i] = olds[i - 1] or 1
    joined = "".join(out)
    nstarts = _line_starts(joined)
    regs = [-1] * len(olds)
    for sa, sb, r in spans:
        i = _line_of(nstarts, sa)
        while i < len(regs) and nstarts[i - 1] < sb:
            ls = nstarts[i - 1]
            le = nstarts[i] - 1 if i < len(nstarts) else len(joined)
            if ls >= sa and le <= sb:
                regs[i] = r
            i += 1
    return joined, olds, regs


def _offset(lines, starts, line, col, as_bytes):
    """The place in the text of `line`:`col` (`col` counts bytes of UTF-8 where `as_bytes`)."""
    if not 0 < line <= len(lines):
        return None
    if as_bytes:
        col = len(lines[line - 1].encode("utf-8")[:col].decode("utf-8", "ignore"))
    return starts[line - 1] + col


def _line_starts(text):
    starts = [0]
    i = text.find("\n")
    while i >= 0:
        starts.append(i + 1)
        i = text.find("\n", i + 1)
    return starts


_SPLICE_NAME = "__jh_run_text_%d"
_PY_KEYWORDS = frozenset((
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue", "def", "del",
    "elif", "else", "except", "finally", "for", "from", "global", "if", "import", "in", "is", "lambda",
    "nonlocal", "not", "or", "pass", "raise", "return", "try", "while", "with", "yield"))


def _line_of(starts, pos):
    """The line (from 1) of the place `pos`, given where each line starts."""
    lo, hi = 0, len(starts)
    while lo < hi:
        mid = (lo + hi) // 2
        if starts[mid] <= pos:
            lo = mid + 1
        else:
            hi = mid
    return lo


def SPLICE(source, items, path=""):
    """Python: the file with the text each item runs written where it runs (see jh_flowcore SPLICE): an eval's
    text in brackets in place of the call; an exec's text as the body of a function defined just before the
    statement that holds the call, and called in its place (it reads the names there and binds its own); text
    given names of its own as the body of a function at the top of the file, called with those names. The
    items that cannot be written so are left out, and their places are the fourth part of what it returns."""
    text = source.replace("\r\n", "\n").replace("\r", "\n")
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    lines = text.split("\n")
    starts = _line_starts(text)
    calls = {}
    parents = {}
    for node in ast.walk(tree):
        for ch in ast.iter_child_nodes(node):
            parents[ch] = node
        if isinstance(node, ast.Call):
            calls[(node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)] = node
    top = 0                                 # where a function of the file's own top level may go
    for st in tree.body:
        if (isinstance(st, ast.ImportFrom) and st.module == "__future__") or (
                st is tree.body[0] and isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant)
                and isinstance(st.value.value, str)):
            top = st.end_lineno
            continue
        break
    edits = []
    bad = set()
    for r, it in enumerate(items):
        node = calls.get((it["line"], it["col"], it["end_line"], it["end_col"]))
        if node is None:
            bad.add(r)
            continue
        a = _offset(lines, starts, node.lineno, node.col_offset, True)
        b = _offset(lines, starts, node.end_lineno, node.end_col_offset, True)
        body = it["text"]
        name = _SPLICE_NAME % r
        mode = it["mode"]
        expr = it["callee"] == "builtins.eval"
        try:
            got = ast.parse(body.strip() if expr else body, mode="eval" if expr else "exec")
        except (SyntaxError, ValueError):
            bad.add(r)
            continue
        if any(isinstance(x, (ast.Yield, ast.YieldFrom, ast.Await)) for x in ast.walk(got)):
            bad.add(r)                      # (it would make the function a generator, or a coroutine)
            continue
        if expr:
            inner = "(\n" + body.strip() + "\n)"       # (on lines of its own: see _splice_build)
        else:
            inner = "\n".join("    " + ln for ln in body.replace("\r\n", "\n").replace("\r", "\n").split("\n"))
            inner += "\n    pass"
        if mode[0] == "inline":
            if expr:
                edits.append((a, b, inner, r, it["line"]))
                continue
            st = node
            while st in parents and not isinstance(st, ast.stmt):
                if isinstance(st, (ast.Lambda, ast.comprehension, ast.ListComp, ast.SetComp, ast.DictComp,
                                   ast.GeneratorExp)):
                    break
                st = parents[st]
            if not isinstance(st, ast.stmt):
                bad.add(r)                  # (inside a lambda or a comprehension: not a place for a statement)
                continue
            first = lines[st.lineno - 1]
            ind = first[:len(first) - len(first.lstrip(" \t"))]
            if len(ind.encode("utf-8")) != st.col_offset:
                bad.add(r)                  # (the statement does not begin its line)
                continue
            at = starts[st.lineno - 1]
            fn = ind + "def " + name + "():\n" + "\n".join(ind + ln for ln in inner.split("\n")) + "\n"
            edits.append((at, at, fn, r, it["line"]))
            edits.append((a, b, name + "()", r, it["line"]))
            continue
        params = []
        args = []
        for key, vnode in mode[1]:
            if not key.isidentifier() or key in _PY_KEYWORDS or key in params:
                continue
            va = _offset(lines, starts, vnode.line, vnode.col, True)
            vb = _offset(lines, starts, vnode.end_line, vnode.end_col, True)
            if va is None or vb is None or vb < va:
                break
            params.append(key)
            args.append("%s=(%s)" % (key, text[va:vb]))
        else:
            va = 0
        if va is None:
            bad.add(r)
            continue
        if expr:
            inner = "    return " + inner.replace("\n", "\n    ")
        at = starts[top] if top < len(starts) else len(text)
        fn = "def " + name + "(" + ", ".join(params) + "):\n" + inner + "\n"
        edits.append((at, at, fn, r, it["line"]))
        edits.append((a, b, name + "(" + ", ".join(args) + ")", r, it["line"]))
    got = _splice_build(text, edits)
    return None if got is None else got + (bad,)


def LOWER_FILE(text, path):
    """A whole Python file, lowered; None when it does not read."""
    try:
        module = jh_pylower.lower(text, path)
    except Exception:                       # noqa: BLE001
        return None
    return module if module.analysed else None


# calls that may call a function handed to them and hand back none of what it returns (see jh_flowcore
# CALLBACK_NO_RESULT): ordering and choosing by a key, registering a function to be called later, wrapping one
CALLBACK_NO_RESULT = frozenset(["builtins." + _f for _f in (
    "sorted", "min", "max", "filter", "staticmethod", "classmethod", "property", "callable", "isinstance",
    "setattr", "id", "hash", "print")] + [
    "functools.partial", "functools.wraps", "functools.lru_cache", "functools.cache", "functools.cached_property",
    "functools.total_ordering", "functools.singledispatch", "functools.update_wrapper", "threading.Thread",
    "threading.Timer", "atexit.register", "signal.signal", "heapq.nsmallest", "heapq.nlargest",
    "contextlib.contextmanager", "dataclasses.dataclass", "typing.overload", "abc.abstractmethod"])
CALLBACK_NO_RESULT_METHODS = frozenset((
    "sort", "route", "get", "post", "put", "patch", "delete", "add_url_rule", "register", "connect",
    "add_api_route", "api_route", "websocket", "before_request", "after_request", "errorhandler", "on",
    "add_listener", "add_done_callback", "submit", "apply_async", "map_async", "start", "callback", "command",
    "task", "add_job", "listens_for", "teardown_request", "context_processor", "template_filter"))

# the process's environment (see jh_flowcore ENV_OBJECTS)
ENV_OBJECTS = frozenset(("os.environ", "os.environb"))
ENV_SETTERS = frozenset(("os.putenv",))
ENV_GETTERS = frozenset(("os.getenv", "os.getenvb"))
# writes that another reading of what they wrote may meet (see jh_flowcore STORE_WRITES)
STORE_WRITES = frozenset((
    "write", "writelines", "write_text", "write_bytes", "dump", "to_csv", "to_json", "to_parquet", "to_pickle",
    "to_excel", "to_sql", "to_feather", "savetxt", "save", "savez", "tofile", "set", "hset", "hmset", "mset",
    "setex", "setnx", "lpush", "rpush", "sadd", "zadd", "xadd", "publish", "execute", "executemany",
    "executescript", "insert", "insert_one", "insert_many", "update_one", "update_many", "replace_one", "put",
    "put_item", "put_object", "upload_file", "upload_fileobj", "setxattr", "symlink", "link", "rename", "replace",
    "makedirs", "mkdir", "touch", "mknod", "mkfifo", "writestr", "copy", "copyfile", "copy2", "move", "open",
    "add_section", "set_value", "send", "sendall", "sendto", "add", "append_line"))
FILE_WRITES = frozenset((
    "write", "writelines", "write_text", "write_bytes", "dump", "to_csv", "to_json", "to_parquet", "to_pickle",
    "to_excel", "to_feather", "savetxt", "save", "savez", "tofile", "setxattr", "symlink", "link", "rename",
    "replace", "writestr", "copy", "copyfile", "copy2", "move", "append_line"))


def _lower_lang(lang, text, path=""):
    """Code in Python ("py") or JavaScript ("js") a program is handed in shell text, lowered as a file of its
    own (see jh_flowcore LOWER_LANG); None for another language."""
    if lang == "py":
        return LOWER_FILE(text, path)
    if lang == "js":
        return _js_lower_file(text, path)
    return None


LOWER_LANG = _lower_lang

jh_flowcore.register("python", {_name: globals()[_name] for _name in jh_flowcore.TABLE_DEFAULTS
                                if _name in globals()})

# ---------------------------------------------------------------------------------------------------------------
# JavaScript and TypeScript. The same table names, in one mapping (the names above are Python's).
# A module is known by the name it is imported under; `node:x` is `x`; the default import of a module, and
# `require` of it, stand for the module itself. Names the file does not bind are under `globalThis`.
# ---------------------------------------------------------------------------------------------------------------

_G = "globalThis."
# Fixed text handed to eval that may give a name of the file another value: a declaration, an assignment, an
# update, a delete or a call (which may do any of them).
_JS_REBINDS = re.compile(r"\b(?:var|let|const|function|class|delete|import|eval|Function)\b|\+\+|--|(?<![=!<>])=(?![=>])|\(")
_SQLJ = {"kind": "sql", "arg": 0, "names": (), "params": True}                  # text, then values to bind
_SQLT = {"kind": "sql", "arg": 0, "names": (), "params": False}                 # text; values come later
_SQLC = dict(_SQLJ, client=True)        # text, then values the driver itself puts into the text (mysql `query`)
# pg-promise: its own formatting fills `$1:raw`, `$1^`, `${name:value}`, `$1#` with the value as it comes (J-057)
_SQLP = dict(_SQLJ, rawmarks=True)
_RAW = {"kind": "sql", "arg": 0, "names": (), "params": False, "makes": "sql.raw"}
_SHELL = {"kind": "command", "arg": 0, "names": (), "mode": "shell"}
_SPAWN = {"kind": "command", "arg": 0, "names": (), "mode": "spawn"}
_CODE = {"kind": "code", "arg": 0, "names": ()}
_JS_HTTP = ("get", "post", "put", "patch", "delete", "del", "all", "use", "options", "head")
_NEST = "@nestjs/common."

JS_TABLES = {
    "BUILTINS": "globalThis", "INIT_METHOD": "constructor", "DEFAULT_IMPORT": "default",
    "PLUS_COERCES": True, "ARITHMETIC_IS_NUMERIC": True, "UPDATE_IS_NUMERIC": True,
    "FOLDING": "js",
    "ROLES": {_G + "Boolean": "truth"},
    "CHOOSING_AUGS": frozenset(("&&", "||", "??")),
    # child_process options: `execPath` is run in place of node, `execArgv` are node's own options (-e code)
    "SPAWN_OPTIONS": {"execPath": "prog", "execArgv": "node"}, "MEMBER_IS_ITEM": True, "SWITCH_BREAKS": True, "RECEIVER_FORMS": True,
    "ASYNC_VALUE": True, "CONSTANT_NAMES": {"undefined": None, "NaN": 0, "Infinity": 0},
    "TEXT_OPS": {"typeof": "object", "void": None},
    "NUMBER_ATTRS": frozenset(("length", "size", "byteLength")),
    "BUILTIN_NAMES": frozenset((
        "eval", "Function", "Number", "parseInt", "parseFloat", "String", "Boolean", "Array", "Object", "JSON",
        "Math", "Promise", "Set", "Map", "RegExp", "isNaN", "isFinite", "BigInt", "Symbol", "Date", "URL",
        "URLSearchParams", "Buffer", "process", "console", "setTimeout", "setImmediate", "setInterval",
        "queueMicrotask", "structuredClone", "encodeURIComponent", "encodeURI", "decodeURIComponent",
        "decodeURI", "Error", "TypeError", "RangeError", "Request", "Response", "Headers", "FormData",
        "globalThis", "require", "Reflect", "Bun", "Deno", "fetch")),
    "MODULE_ALIASES": {
        "node:child_process": "child_process", "node:vm": "vm", "node:util": "util", "node:sqlite": "sqlite",
        "node:fs": "fs", "node:fs/promises": "fs/promises", "node:os": "os", "node:path": "path",
        "node:process": "process", "node:module": "module", "node:worker_threads": "worker_threads",
        "mysql2/promise": "mysql2", "mysql": "mysql2", "koa-router": "@koa/router", "pg-pool": "pg.Pool",
        "hono/tiny": "hono", "hono/quick": "hono", "next/server": "next", "execa": "execa",
        "node:assert": "assert", "node:assert/strict": "assert/strict", "assert.strict": "assert/strict"},
    "ALIASES": {
        "express.Router": "express.Router", "fastify.fastify": "fastify", "fastify.default": "fastify",
        "knex.knex": "knex", "knex.default": "knex", "postgres.default": "postgres",
        "sequelize": "sequelize.Sequelize", "sequelize.Sequelize.Sequelize": "sequelize.Sequelize",
        "better-sqlite3.default": "better-sqlite3",
        "globalThis.Number.parseInt": "globalThis.parseInt", "globalThis.Number.parseFloat": "globalThis.parseFloat",
        "globalThis.globalThis.eval": "globalThis.eval", "globalThis.process.exit": "process.exit",
        "@prisma/client.Prisma.raw": "prisma.raw", "@prisma/client.Prisma.sql": "prisma.sql",
        "@prisma/client.Prisma.join": "prisma.join", "@prisma/client.Prisma.empty": "prisma.empty",
        "@prisma/client/runtime/library.raw": "prisma.raw", "@prisma/client/runtime/library.sql": "prisma.sql",
        "sqlite3.verbose.Database": "sqlite3.Database",
        "util.promisify": "util.promisify", "koa.default": "koa",
    },
    # ---- what things are
    "CONSTRUCTORS": {
        "express": "app.express", "express.Router": "app.express", "koa": "app.koa", "@koa/router": "app.koa",
        "fastify": "app.fastify", "hono.Hono": "app.hono", "@hono/hono.Hono": "app.hono",
        "pg.Pool": "pg.pool", "pg.Client": "pg.pool",
        "mysql2.createPool": "mysql.conn", "mysql2.createConnection": "mysql.conn",
        "mysql2.createPoolCluster": "mysql.conn",
        "sequelize.Sequelize": "sequelize", "knex": "knex", "@prisma/client.PrismaClient": "prisma",
        "postgres": "pgjs.sql", "better-sqlite3": "sqlite.db", "sqlite.DatabaseSync": "sqlite.db",
        "sqlite3.Database": "sqlite3.db", "typeorm.DataSource": "typeorm.ds",
        "typeorm.getConnection": "typeorm.ds", "typeorm.getManager": "typeorm.ds",
        "typeorm.createConnection": "typeorm.ds", "typeorm.getRepository": "typeorm.ds",
        # J-057: mssql's pool and request, pg-promise's database
        "mssql.connect": "mssql.pool", "mssql.ConnectionPool": "mssql.pool", "mssql.Request": "mssql.req",
        "pg-promise": "pgp.init",
        "globalThis.RegExp": "pattern*",
    },
    "ANNOTATION_TYPES": {
        "pg.Pool": "pg.pool", "pg.Client": "pg.pool", "pg.PoolClient": "pg.pool",
        "mysql2.Pool": "mysql.conn", "mysql2.Connection": "mysql.conn", "mysql2.PoolConnection": "mysql.conn",
        "sequelize.Sequelize": "sequelize", "knex.Knex": "knex", "@prisma/client.PrismaClient": "prisma",
        "typeorm.DataSource": "typeorm.ds", "typeorm.EntityManager": "typeorm.ds",
        "typeorm.Repository": "typeorm.ds", "typeorm.QueryRunner": "typeorm.ds", "typeorm.Connection": "typeorm.ds",
        "better-sqlite3.Database": "sqlite.db", "sqlite3.Database": "sqlite3.db",
        "express.Request": "req.express", "fastify.FastifyRequest": "req.fastify", "koa.Context": "req.koa",
        "@koa/router.RouterContext": "req.koa", "hono.Context": "req.hono", "next.NextApiRequest": "req.nextapi",
        "next.NextRequest": "req.fetch", "globalThis.Request": "req.fetch", "Request": "req.named",
        _NEST + "Req": "req.express", _NEST + "Request": "req.express",
    },
    # a type the file names without importing it as a value (`import type`, or a global)
    "ANNOTATION_NAMES": {
        "NextApiRequest": "next.NextApiRequest", "NextRequest": "next.NextRequest",
        "FastifyRequest": "fastify.FastifyRequest", "RouterContext": "@koa/router.RouterContext",
        "ParameterizedContext": "koa.Context", "PrismaClient": "@prisma/client.PrismaClient",
        "DataSource": "typeorm.DataSource", "EntityManager": "typeorm.EntityManager", "Pool": "pg.Pool",
        "PoolClient": "pg.PoolClient", "Sequelize": "sequelize.Sequelize", "Knex": "knex.Knex",
        "Request": "Request",           # the platform's, or a framework's of the same name
    },
    "TYPE_ATTRS": {
        ("req.koa", "request"): "req.koareq", ("req.hono", "req"): "req.honoreq",
        ("req.any", "request"): "req.koareq", ("req.any", "req"): "req.honoreq",
        ("req.fetch", "nextUrl"): "req.url", ("req.url", "searchParams"): "req.url",
        ("typeorm.ds", "manager"): "typeorm.ds", ("knex", "schema"): "knex.schema",
    },
    "TYPE_CALLS": {
        ("pg.pool", "connect"): "pg.pool", ("mysql.conn", "getConnection"): "mysql.conn",
        ("mysql.conn", "promise"): "mysql.conn",
        ("typeorm.ds", "createQueryRunner"): "typeorm.ds", ("typeorm.ds", "getRepository"): "typeorm.ds",
        ("typeorm.ds", "createQueryBuilder"): "typeorm.qb", ("typeorm.ds", "initialize"): "typeorm.ds",
        ("app.express", "route"): "app.express", ("knex", "transaction"): "knex",
        ("mssql.pool", "request"): "mssql.req", ("mssql.pool", "connect"): "mssql.pool",
        ("knex", "select"): "knex.qb", ("knex", "table"): "knex.qb", ("knex", "with"): "knex.qb",
        ("knex", "from"): "knex.qb", ("knex", "queryBuilder"): "knex.qb",
    },
    "CALLABLE_TYPES": {"knex": "knex.qb", "pgp.init": "pgp.db"},
    "CHAIN_TYPES": frozenset(("knex.qb", "typeorm.qb")),
    # a wrapper that hands back its first argument to be called the same way, but for how the result arrives
    "PARTIALS": frozenset(("util.promisify", "node:util.promisify")),
    "PIECE_JOINS": frozenset(("prisma.join",)),
    "REPLACERS": {_G + "Object.assign": "all", _G + "Object.defineProperty": "name",
                  _G + "Object.defineProperties": "all", _G + "Object.setPrototypeOf": "all",
                  _G + "Reflect.set": "name", _G + "Reflect.defineProperty": "name",
                  _G + "Reflect.setPrototypeOf": "all"},
    "PROTOTYPE_MEMBER": "prototype",
    "PLAIN_ANNOTATIONS": frozenset(("string", "number", "boolean", "bigint", "Date", "String", "Number",
                                    "Boolean", "symbol")),
    "TYPE_NAMES": {
        "pg.pool": "pg", "mysql.conn": "mysql2", "sequelize": "sequelize", "knex": "knex", "knex.qb": "knex",
        "prisma": "prisma", "pgjs.sql": "postgres", "sqlite.db": "better-sqlite3", "sqlite3.db": "sqlite3",
        "typeorm.ds": "typeorm", "typeorm.qb": "typeorm.QueryBuilder", "mssql.pool": "mssql", "mssql.req": "mssql",
        "pgp.db": "pg-promise", "knex.schema": "knex.schema"},
    # ---- where the request comes in
    "SOURCE_ATTRS": {
        "req.express": frozenset((
            "query", "params", "body", "headers", "cookies", "signedCookies", "get", "header", "param",
            "originalUrl", "url", "path", "hostname", "files", "file", "rawBody", "rawHeaders")),
        "req.fastify": frozenset(("query", "params", "body", "headers", "cookies", "url", "originalUrl",
                                  "hostname", "raw")),
        "req.koa": frozenset(("query", "querystring", "params", "headers", "header", "get", "cookies", "url",
                              "originalUrl", "path", "href", "host", "hostname", "search", "req")),
        "req.koareq": frozenset(("body", "query", "querystring", "headers", "header", "get", "url",
                                 "originalUrl", "path", "href", "search", "files", "rawBody", "params")),
        "req.hono": frozenset(),
        "req.honoreq": frozenset(("query", "queries", "param", "header", "json", "text", "formData", "parseBody",
                                  "arrayBuffer", "blob", "url", "path", "raw", "valid")),
        "req.fetch": frozenset(("url", "json", "text", "formData", "headers", "cookies", "body", "arrayBuffer",
                                "blob")),
        "req.url": frozenset(("searchParams", "get", "getAll", "pathname", "search", "href", "entries", "values",
                              "toString")),
        "req.nextapi": frozenset(("query", "body", "cookies", "headers", "url")),
        # a parameter declared `Request` with nothing to say whose: what either kind of request holds
        "req.named": frozenset(("query", "params", "body", "headers", "cookies", "url", "json", "text",
                                "formData", "originalUrl")),
        # a handler seen only by where it was handed over (a path, then functions): whichever framework it is
        "req.any": frozenset(("query", "params", "body", "headers", "cookies", "querystring")),
        # a function the file exports that answers through its second parameter (see EVIDENCE_HANDLER)
        "req.node": frozenset(("query", "params", "body", "headers", "cookies", "url", "originalUrl",
                               "rawHeaders", "rawBody", "read")),
        # what Node's own server hands over: the address, the headers, and the body as a stream
        "req.nodehttp": frozenset(("url", "headers", "rawHeaders", "read", "headersDistinct", "trailers")),
    },
    "APP_HANDLERS": {},
    "HANDLER_TYPES": {"nextroute": "req.fetch"},
    "EVIDENCE_HANDLER": "node",
    "MAIN_EXPORT_NAMES": frozenset(("*default*", "*export=*")),
    "EXPORT_OBJECTS": ("module.exports", "exports"),
    "RESPONSE_METHODS": frozenset(("status", "json", "send", "end", "setHeader", "redirect", "writeHead",
                                   "sendStatus", "write", "render")),
    "REGISTER_FUNCS": dict([(_m + ".createServer", ("nodehttp", "rest", ()))
                            for _m in ("http", "https", "http2", "node:http", "node:https", "node:http2")]
                           + [(_m + ".default.createServer", ("nodehttp", "rest", ()))
                              for _m in ("http", "https", "http2")]),
    "EVENT_SOURCES": dict([((_t, "on"), frozenset(("data",))) for _t in ("req.node", "req.nodehttp", "req.express")]),
    "ITER_SOURCES": frozenset(("req.node", "req.nodehttp")),
    "ERROR_FIRST": {"express": 4},
    "URL_PARAM_HANDLERS": frozenset(("nextroute",)),
    "EXPORT_HANDLERS": {"GET": "nextroute", "POST": "nextroute", "PUT": "nextroute", "PATCH": "nextroute",
                        "DELETE": "nextroute", "HEAD": "nextroute", "OPTIONS": "nextroute"},
    "REGISTER_METHODS": dict(
        [((_t, _m), (_h, "rest", ())) for _t, _h in (("app.express", "express"), ("app.koa", "koa"),
                                                      ("app.fastify", "fastify"), ("app.hono", "hono"))
         for _m in _JS_HTTP + ("route", "on")]),
    "NAMED_REGISTER": dict([(_m, ("any", "rest", ())) for _m in ("get", "post", "put", "patch", "delete")]),
    "PARAM_SOURCES": frozenset((_NEST + "Query", _NEST + "Param", _NEST + "Body", _NEST + "Headers",
                                _NEST + "Cookies", _NEST + "HostParam", _NEST + "UploadedFile",
                                _NEST + "RawBody")),
    "PARAM_CONVERTERS": frozenset((_NEST + "ParseIntPipe", _NEST + "ParseFloatPipe", _NEST + "ParseBoolPipe",
                                   _NEST + "ParseUUIDPipe", _NEST + "ParseEnumPipe", _NEST + "ParseDatePipe")),
    "SIGNED_NUMBERS": {_NEST + "ParseIntPipe": "num", _NEST + "ParseFloatPipe": "num"},     # `-5` passes
    "TRANSPARENT_PREFIXES": ("@nestjs/", "class-validator.", "class-transformer.", "typeorm."),
    # ---- sinks
    "SINK_FUNCS": {
        "child_process.exec": _SHELL, "child_process.execSync": _SHELL,
        "child_process.spawn": _SPAWN, "child_process.spawnSync": _SPAWN, "child_process.execFile": _SPAWN,
        "child_process.execFileSync": _SPAWN, "child_process.fork": _SPAWN,
        "execa.execaCommand": _SHELL, "execa.execaCommandSync": _SHELL, "shelljs.exec": _SHELL,
        # J-062: the same argument lists as spawn's
        "cross-spawn": _SPAWN, "cross-spawn.sync": _SPAWN, "cross-spawn.spawn": _SPAWN,
        "execa": _SPAWN, "execa.execa": _SPAWN, "execa.execaSync": _SPAWN, "execa.sync": _SPAWN,
        "sequelize.Sequelize.literal": dict(_SQLJ, makes="sql.raw"), "mssql.query": _SQLJ, "mssql.batch": _SQLJ,
        "globalThis.eval": _CODE, "globalThis.Function": dict(_CODE, every=True),
        "vm.runInContext": _CODE, "vm.runInNewContext": _CODE, "vm.runInThisContext": _CODE,
        "vm.Script": _CODE, "vm.compileFunction": _CODE, "vm.SourceTextModule": _CODE,
        "prisma.raw": _RAW,
        "globalThis.setTimeout": dict(_CODE, text_only=True), "globalThis.setInterval": dict(_CODE, text_only=True),
    },
    "SINK_METHODS": dict(
        [(("pg.pool", "query"), _SQLJ), (("mysql.conn", "query"), _SQLC), (("mysql.conn", "execute"), _SQLJ),
         (("sequelize", "query"), _SQLJ), (("knex", "raw"), _SQLJ),
         (("prisma", "$queryRawUnsafe"), _SQLJ), (("prisma", "$executeRawUnsafe"), _SQLJ),
         (("prisma", "$queryRaw"), _SQLJ), (("prisma", "$executeRaw"), _SQLJ),
         (("pgjs.sql", "unsafe"), dict(_SQLJ, makes="sql.raw")),
         (("sqlite.db", "prepare"), _SQLT), (("sqlite.db", "exec"), _SQLT),
         (("typeorm.ds", "query"), _SQLJ),
         # J-057, J-058, J-059
         (("mssql.req", "query"), _SQLJ), (("mssql.req", "batch"), _SQLJ), (("mssql.pool", "query"), _SQLJ),
         (("mssql.pool", "batch"), _SQLJ), (("knex.schema", "raw"), _SQLJ),
         (("sequelize", "literal"), dict(_SQLJ, makes="sql.raw"))]
        + [(("pgp.db", _m), _SQLP) for _m in ("query", "none", "one", "many", "oneOrNone", "manyOrNone", "any",
                                              "result", "multi", "multiResult", "each", "map", "stream", "func",
                                              "proc")]
        + [(("sqlite3.db", _m), _SQLJ) for _m in ("all", "get", "run", "each", "exec", "prepare")]
        + [((_t, _m), _SQLJ) for _t in ("knex", "knex.qb")
           for _m in ("whereRaw", "orWhereRaw", "andWhereRaw", "havingRaw", "orHavingRaw", "orderByRaw",
                      "groupByRaw", "joinRaw", "fromRaw", "raw")]
        + [(("typeorm.qb", _m), _SQLJ) for _m in ("where", "andWhere", "orWhere", "having", "andHaving",
                                                    "orHaving", "orderBy", "addOrderBy", "groupBy", "addGroupBy",
                                                    "select", "addSelect")]),
    # known by the method's name: (how it reads its arguments, a word the receiver's name must hold or None,
    # the type of what it hands back)
    "NAMED_SINK_METHODS": dict(
        [(_m, (_SQLJ, None, None)) for _m in ("$queryRawUnsafe", "$executeRawUnsafe", "whereRaw", "orWhereRaw",
                                              "andWhereRaw", "havingRaw", "orderByRaw", "groupByRaw", "joinRaw",
                                              "fromRaw")]
        + [(_m, (_SQLJ, frozenset((
            "db", "pool", "conn", "connection", "client", "knex", "sequelize", "prisma", "sql", "database", "pg",
            "mysql", "sqlite", "datasource", "manager", "repository", "repo", "runner", "tx", "trx", "orm",
            "postgres", "source", "ds")), None)) for _m in ("query", "execute", "raw", "unsafe")]
        + [(_m, (_SQLT, frozenset(("db", "database", "sqlite", "conn", "connection")), None))
           for _m in ("prepare", "exec")]
        + [("createQueryBuilder", (None, None, "typeorm.qb"))]),
    "NAMED_TAGS": {"$queryRaw": ("prisma.$queryRaw", None, True), "$executeRaw": ("prisma.$executeRaw", None, True)},
    # J-031: tags that hand the values over apart from the text (sql-template-strings, drizzle's sql)
    "TAGS": {"globalThis.String.raw": "text", "prisma.sql": ("Prisma.sql", "sql.frag", False),
             "sql-template-strings": ("sql-template-strings", "sql.frag", False),
             "sql-template-strings.SQL": ("sql-template-strings", "sql.frag", False),
             "drizzle-orm.sql": ("drizzle-orm.sql", "sql.frag", False),
             "dedent": "text", "common-tags.stripIndent": "text", "common-tags.oneLine": "text"},
    "TAG_TYPES": {"pgjs.sql": ("postgres.sql", "sql.frag", True),
                  ("prisma", "$queryRaw"): ("prisma.$queryRaw", None, True),
                  ("prisma", "$executeRaw"): ("prisma.$executeRaw", None, True)},
    "TEXT_KEYS": ("text", "sql", "query"),
    "PARAM_KEYWORDS": (),
    # ---- what makes a value safe, and what proves it is
    "SANITISERS": dict(
        [(_G + _n, ALL) for _n in ("Number", "parseInt", "parseFloat", "BigInt", "Boolean", "Math.floor",
                                   "Math.ceil", "Math.round", "Math.trunc", "Math.abs", "Math.max", "Math.min",
                                   "Math.sign", "Date.now", "Date.parse", "Number.isInteger", "isNaN")]
        # a driver's quoting of a value: clean only where the value stands whole, in that driver's dialect
        + [("mysql2.escape", _MY_QUOTED), ("mysql2.escapeId", _MY_QUOTED),
           ("sqlstring.escape", _MY_QUOTED), ("sqlstring.escapeId", _MY_QUOTED),
           ("pg.escapeLiteral", _PG_QUOTED), ("pg.escapeIdentifier", _PG_QUOTED),
           ("shell-quote.quote", frozenset(("command",))), ("shell-escape", frozenset(("command",))),
           # written out as a literal of the language, which JSON is: code only where it stands whole
           (_G + "JSON.stringify", frozenset(("code",)) | jh_flowcore.WHOLE_SQL)]),
    "CLEAN_METHODS": {
        ("pg.pool", "escapeLiteral"): (_PG_QUOTED, None),
        ("pg.pool", "escapeIdentifier"): (_PG_QUOTED, None),
        ("mysql.conn", "escape"): (_MY_QUOTED, None), ("mysql.conn", "escapeId"): (_MY_QUOTED, None),
        ("sequelize", "escape"): (_QUOTED, None),
    },
    "CLEAN_RESULT": frozenset((_G + "Date.now", _G + "Math.random", _G + "Array.isArray", _G + "isFinite",
                               _G + "URL.canParse",
                               _G + "Number.isFinite", _G + "Number.isNaN", _G + "Number.isSafeInteger",
                               _G + "Object.hasOwn", _G + "Object.prototype.hasOwnProperty",
                               _G + "Object.prototype.hasOwnProperty.call")),
    "TRUE_GUARDS": {_G + "Number.isInteger": ALL, _G + "Number.isFinite": ALL, _G + "Number.isSafeInteger": ALL,
                    _G + "isFinite": ALL},
    "FALSE_GUARDS": {_G + "isNaN": ALL, _G + "Number.isNaN": frozenset()},
    "COERCING_GUARDS": frozenset((_G + "isNaN", _G + "isFinite")),
    "TEXT_OBJECT_READS": True,
    "SHELL_EXPANDS": True,
    "TEXT_FUNCTIONS": True,
    "TEXT_CHANNEL_WORDS": frozenset(("env", "readFileSync", "readFile", "promises", "createReadStream", "open",
                                     "localStorage", "sessionStorage", "cookie", "cookies", "session", "cache",
                                     "caches", "indexedDB", "stdin", "prompt", "fetch", "XMLHttpRequest")),
    "TEXT_PURE_MODULES": frozenset(("globalThis.Math", "globalThis.JSON", "globalThis.Object", "globalThis.Reflect",
                                    "globalThis.Array", "globalThis.Number", "globalThis.String", "globalThis.Date",
                                    "path", "url", "querystring", "node:path", "node:url", "node:querystring")),
    "OWN_KEY_CHECKS": frozenset((_G + "Object.hasOwn", "hasOwnProperty")),
    "INCLUDES_METHODS": frozenset(("includes", "has", "hasOwnProperty")),
    "REGEX_TEST_METHODS": frozenset(("test",)),
    # \w in a pattern here is the ASCII letters, digits and underscore: no letter of another script a database may
    # fold to a quote; but letters can name things in an eval, so not "code" 
    "LETTER_KINDS": frozenset(("sql", "command")),
    "REGEX_FLAVOR": "js",
    "PREDICATE_METHODS": frozenset(("startsWith", "endsWith", "includes", "has", "test", "some", "every",
                                    "hasOwnProperty", "isArray")),
    "STR_NUMBER_METHODS": frozenset(("indexOf", "lastIndexOf", "search", "charCodeAt", "codePointAt",
                                     "localeCompare", "findIndex")),
    # ---- how values travel
    # assert.fail() throws whatever it is handed
    "NORETURN": frozenset(("process.exit", _G + "process.exit", _G + "process.abort", "assert.fail",
                           "assert/strict.fail")),
    "NORETURN_METHODS": frozenset((("req.koa", "throw"), ("req.any", "throw"))),
    "PLACEHOLDER_RAISES": frozenset(),
    # the calls that keep text whole, or hand back elements of a list whole (_Engine.keeps_whole)
    "WHOLE_REFS": frozenset((_G + "String", _G + "Promise.resolve", _G + "structuredClone", _G + "Object.freeze",
                             _G + "Array.of")),
    "ITER_REFS": frozenset(_G + _f for _f in ("Array.from", "Set", "Map", "Object.values", "Object.keys",
                                             "Object.entries", "Object.fromEntries")),
    "WHOLE_METHODS": frozenset(("toString", "valueOf", "join", "map", "filter", "flatMap", "flat", "find",
                                "findLast", "concat", "reduce", "reduceRight", "pop", "shift", "sort", "reverse",
                                "toSorted", "toReversed", "get", "match")),
    "PAD_METHODS": {"padStart": 1, "padEnd": 1},
    "REPEAT_METHODS": frozenset(("repeat",)),
    "PASSTHROUGH": {_G + "String": "str", _G + "Array.from": "list", _G + "Set": "set", _G + "Object.freeze": None,
                    _G + "Promise.resolve": None, _G + "structuredClone": None, _G + "Object.values": "list",
                    _G + "Object.keys": "list", _G + "Array.of": None},
    # What each method does to the places of a list (a name ending in * is one the reading does not model:
    # it is there so the Python method of that spelling is not read into JS):
    #   push(a, b)       "append"   one argument: a new last place; more: the old places stay, the rest is open
    #   unshift(a, b)    "prepend"  new first places, the old ones move up by as many; unplaced: any place, any value
    #   splice(i, n, a)  "splice"   any place may hold any old element or a (the two numbers are not stored)
    #   fill(a, i, j)    "fill"     any place may hold a or what it held
    #   shift(), pop()   "pop"      an element leaves: the rest are any of the old ones, anywhere
    #   sort(), reverse(), copyWithin()     the same elements, anywhere
    #   xs.length = n    (SIZE_STORES)      places cut off or added: any of the old ones, anywhere
    #   add(a), set(k, a)                   a Set or a Map now also holds a
    # sort, reverse, fill and copyWithin hand back the list itself; push and unshift its new length; splice a
    # list of what it took out.
    "METHOD_NAMES": {
        "push": "append", "unshift": "prepend", "add": "add", "join": "join*", "format": "format*",
        "copy": "copy*", "items": "items*", "update": "update*", "extend": "extend*", "insert": "insert*",
        "trim": "strip", "trimStart": "strip", "trimEnd": "strip", "toLowerCase": "lower",
        "toUpperCase": "upper", "replace": "replace", "replaceAll": "replace", "split": "split",
        "slice": "strip", "substring": "strip", "substr": "strip", "padStart": "zfill", "padEnd": "zfill",
        "toString": "strip", "normalize": "strip", "concat": "replace", "at": "strip", "charAt": "strip",
        "repeat": "strip", "shift": "pop", "splice": "splice", "sort": "sort", "reverse": "reverse",
        "get": "get", "keys": "keys*", "values": "values*", "index": "index*", "count": "count*",
        "remove": "remove*", "clear": "clear*", "write": "write*", "setdefault": "setdefault*",
        "getlist": "getlist*", "popitem": "popitem*", "discard": "discard*", "rotate": "rotate*",
        "append": "append*", "prepend": "prepend*",
    },
    "PURE_STR_METHODS": frozenset(("strip", "lower", "upper", "replace", "split", "zfill")),
    "ADDERS": frozenset(("append", "add", "set", "prepend", "splice", "fill")),
    "SHUFFLERS": frozenset(("sort", "reverse", "pop", "copyWithin")),
    "OWN_MUTATORS": frozenset(("append", "add", "set", "sort", "reverse", "pop", "fill", "copyWithin",
                               "push", "unshift", "shift", "splice", "prepend")),
    "SELF_RETURNING": frozenset(("sort", "reverse", "fill", "copyWithin")),
    "COUNT_RETURNING": frozenset(("append", "prepend")),
    "SIZE_STORES": frozenset(("length",)),
    "READONLY_METHODS": frozenset(("get", "keys", "values", "entries", "indexOf", "includes", "has", "slice",
                                   "hasOwnProperty",
                                   "map", "filter", "join", "forEach", "find", "some", "every", "concat",
                                   "flat", "flatMap", "reduce", "at",
                                   "getAll", "toString", "toJSON")),     # (URLS) and of a query, an address
    "THEN_METHODS": {"then": "value", "catch": "none", "finally": "none", "map": "map", "flatMap": "map",
                     "forEach": "each", "filter": "keep", "find": "one", "findLast": "one", "some": "test",
                     "every": "test", "reduce": "fold", "reduceRight": "fold"},
    "LOG_METHODS": frozenset(),
    "BIND_METHODS": frozenset(("bind",)),
    "THIS_CALLS": {"call": "call", "apply": "apply", "bind": "bind"},
    "OBJECT_VALUES": True, "ARGUMENTS_NAME": "arguments",
    "MERGE_FUNCS": frozenset((_G + "Object.assign",)),
    # merges that may reach a prototype through their target (see jh_flowcore.merge_trips), by the names
    # the file calls them by (a module's own name, `node:` dropped, `/` as `.`, lodash-es and underscore as lodash)
    "MERGE_SHALLOW": frozenset(("Object.assign", "util._extend", "lodash.assign", "lodash.assignIn",
                                "lodash.extend", "lodash.assignWith", "lodash.assignInWith", "lodash.extendWith",
                                "lodash.defaults", "lodash.extendOwn", "angular.extend", "object-assign",
                                "xtend.mutable", "Object.defineProperties", "Reflect.set")),
    "MERGE_DEEP": frozenset(("lodash.merge", "lodash.mergeWith", "lodash.defaultsDeep", "angular.merge",
                             "deep-extend", "merge-deep", "mixin-deep", "defaults-deep", "jquery.extend", "extend",
                             "lodash.set", "lodash.setWith", "lodash.zipObjectDeep", "set-value", "dot-prop.set",
                             "object-path.set", "dset", "just-extend", "node-extend")),
    "MERGE_FLAGGED": frozenset(("jquery.extend", "extend", "just-extend", "node-extend")),
    "MERGE_PATHS": frozenset(("lodash.set", "lodash.setWith", "set-value", "dot-prop.set", "object-path.set",
                              "dset")),
    "FIELD_WRITERS": {_G + "Object.assign": 1, _G + "Reflect.set": 1, _G + "Object.defineProperty": 1,
                      _G + "Object.defineProperties": 1, _G + "Reflect.defineProperty": 1,
                      _G + "Object.setPrototypeOf": 1, _G + "Reflect.setPrototypeOf": 1, "lodash.assign": 1, "lodash.merge": 1, "lodash.set": 1,
                      "lodash.extend": 1, "lodash.defaults": 1, "lodash.defaultsDeep": 1, "lodash.mergeWith": 1},
    "EVAL_NAMES": frozenset(("eval",)),
    # a direct eval runs in the names of the function it is in, and can assign them
    "EVAL_IN_FUNCTION_REBINDS": True,
    # ... and only a direct one: `globalThis.eval`, `new Function`, `vm.run...` run in the global names or their own
    "EVAL_DIRECT_ONLY": True,
    # the caller's arguments, the global object (see _Engine.text_reads)
    "TEXT_REFLECT_NAMES": frozenset(("arguments", "globalThis", "global", "window", "self", "frames", "parent",
                                     "top")),
    "TEXT_REFLECT_THIS": True,
    # J-032: a module of the same project: a relative path, or a path alias of the common bundlers
    "LOCAL_MODULES": (".", "/", "@/", "~/", "#"),
    # q07: Node's assertions throw unless the check holds (`assert`, `node:assert`, `assert/strict`)
    # J-031: mysql's format(text, values) quotes each value into its `?`; pg-format quotes %L and %I
    "REF_RETURNING": {"sqlite3.verbose": "sqlite3"},
    "REGISTER_CHAINS": True,            # J-043
    "HANDLER_WRAPPERS": frozenset(("express-async-handler", "express-async-wrap")),   # J-042
    # J-060: the callback forms of taking a connection from a pool
    "CALLBACK_TYPES": {("mysql.conn", "getConnection"): (1, "mysql.conn"), ("pg.pool", "connect"): (1, "pg.pool"),
                       ("typeorm.ds", "transaction"): (0, "typeorm.ds"), ("pgp.db", "task"): (0, "pgp.db"),
                       ("pgp.db", "tx"): (0, "pgp.db")},      # J-041: sqlite3's documented `.verbose()` form
    "SQL_FORMATS": {"mysql2.format": ("qmark", _MY_QUOTED), "sqlstring.format": ("qmark", _MY_QUOTED),
                    "pg-format": ("percent", _PG_QUOTED), "pg-format.format": ("percent", _PG_QUOTED)},
    "ASSERTS": dict([(_m + _f, "truthy") for _m in ("assert", "assert/strict") for _f in ("", ".ok")]
                    + [(_m + "." + _f, "equal") for _m in ("assert", "assert/strict")
                       for _f in ("equal", "strictEqual", "deepEqual", "deepStrictEqual")]
                    + [(_m + ".match", "match") for _m in ("assert", "assert/strict")]),
    # q01: the answer of another service ("axios", "got", "ky": any function of the module, and the module called)
    "FOREIGN_RESULTS": frozenset(("globalThis.fetch", "node-fetch", "axios", "got", "ky", "undici.fetch",
                                  "undici.request", "cross-fetch", "isomorphic-fetch")),
    "DYNAMIC_NAMES": frozenset(), "REFLECT_NAMES": frozenset(),
    "EVAL_REBINDS": lambda text, own: bool(_JS_REBINDS.search(text)),
    "PARSE_TEXT": lambda text: _js_text(text),
    # (URLS) the WHATWG address and query objects, Node's url.parse and querystring, and the decoders: what
    # they make is the text they were made from, with nothing proved of it
    "URL_MAKERS": dict(
        [(_n, "url") for _n in (_G + "URL", _G + "URL.parse", "url.URL")]
        + [(_n, "params") for _n in (_G + "URLSearchParams", "url.URLSearchParams")]
        + [("url.parse", "legacy")]
        + [(_n, "piece") for _n in ("querystring.parse", "querystring.decode")]
        + [(_n, "text") for _n in (_G + "decodeURIComponent", _G + "decodeURI", _G + "encodeURIComponent",
                                   _G + "encodeURI", _G + "unescape", _G + "escape", "querystring.unescape",
                                   "querystring.escape", "querystring.stringify", "querystring.encode",
                                   "url.format")]),
    "URL_TYPES": frozenset(("url.obj", "url.params", "url.legacy", "url.legacyq")),
    "URL_ATTRS": dict(
        [(("url.obj", _a), "text") for _a in ("href", "origin", "protocol", "username", "password", "host",
                                              "hostname", "port", "pathname", "search", "hash")]
        + [(("url.obj", "searchParams"), "url.params"), (("url.params", "size"), "num")]
        + [((_t, _a), "text") for _t in ("url.legacy", "url.legacyq")
           for _a in ("protocol", "slashes", "auth", "host", "port", "hostname", "hash", "search", "pathname",
                      "path", "href")]
        + [((_t, "query"), "query") for _t in ("url.legacy", "url.legacyq")]),
    "URL_METHODS": dict(
        [(("url.obj", _m), "text") for _m in ("toString", "toJSON")]
        + [(("url.params", _m), _how) for _m, _how in (
            ("get", "text"), ("toString", "text"), ("getAll", "texts"), ("keys", "texts"), ("values", "texts"),
            ("entries", "pairs"), ("has", "truth"), ("forEach", "each"), ("set", "store"), ("append", "store"),
            ("delete", "change"), ("sort", "change"))]
        + [((_t, "format"), "text") for _t in ("url.legacy", "url.legacyq")]),
}
for _name in list(JS_TABLES["SINK_FUNCS"]):
    if _name.startswith("child_process."):
        JS_TABLES["SINK_FUNCS"]["child_process.default." + _name[14:]] = JS_TABLES["SINK_FUNCS"][_name]
jh_flowcore.register("js", JS_TABLES)
jh_flowcore.register("ts", JS_TABLES)
JS_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")

# ---------------------------------------------------------------------------------------------------------------
# C#. The front end (jh_cslower) decides what C# means by the resolver's bindings and types and hands the reading
# calls these tables name: library members by their full symbol (`System.Diagnostics.Process.Start`), and what
# it proved itself by names under "cs#" (a number's text, the request object, a handler's parameter). Text and
# collections are lowered to the operations the reading knows by Python's names (strip, join, append, add, get).
# ---------------------------------------------------------------------------------------------------------------
_CS = "cs."
_CS_SQL = {"kind": "sql", "arg": 0, "names": (), "params": True}
_CS_SQL1 = {"kind": "sql", "arg": 1, "names": (), "params": True}
_CS_SHELL = {"kind": "command", "arg": 0, "names": (), "mode": "shell"}
_CS_ARGV = {"kind": "command", "arg": 0, "names": (), "mode": "subprocess"}    # [program, *arguments], no shell
_CS_SINKS = {}
for _t in jh_cslower.COMMAND_TYPES:
    _CS_SINKS[_t] = _CS_SQL
    _CS_SINKS[_t + ".CommandText"] = _CS_SQL
for _t in jh_cslower.DATASOURCE_COMMANDS | jh_cslower.NPGSQL_COPY:
    _CS_SINKS[_t] = _CS_SQL
_CS_CODE = {"kind": "code", "arg": 0, "names": ()}
for _ref in jh_cslower.NAMED_SINK_SYMBOLS:
    _CS_SINKS[_ref] = _CS_CODE if ".Scripting." in _ref else _CS_SHELL
for _t in jh_cslower.ADAPTER_TYPES:
    _CS_SINKS[_t + "#text"] = _CS_SQL       # (its constructor with the select command's text: see create)
for _m in ("Query", "QueryAsync", "QueryFirst", "QueryFirstAsync", "QueryFirstOrDefault", "QueryFirstOrDefaultAsync",
           "QuerySingle", "QuerySingleAsync", "QuerySingleOrDefault", "QuerySingleOrDefaultAsync", "QueryMultiple",
           "QueryMultipleAsync", "QueryUnbufferedAsync", "Execute", "ExecuteAsync", "ExecuteScalar",
           "ExecuteScalarAsync", "ExecuteReader", "ExecuteReaderAsync"):
    _CS_SINKS[jh_cslower.DAPPER + _m] = _CS_SQL1
for _r in sorted(jh_cslower.EF_RAW | jh_cslower.EF_INTERPOLATED):
    _CS_SINKS[_r] = _CS_SQL1
for _r in ("ExecuteSqlCommand", "ExecuteSqlCommandAsync"):
    _CS_SINKS["Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions." + _r] = _CS_SQL1
_CS_SINKS.update({
    jh_cslower.PROCESS + ".Start": _CS_SHELL, jh_cslower.PROCESS + ".Start#argv": _CS_ARGV,
    jh_cslower.PSI: _CS_SHELL, jh_cslower.PSI + "#argv": _CS_ARGV,
    jh_cslower.PSI + ".FileName": _CS_SHELL, jh_cslower.PSI + ".Arguments": _CS_SHELL,
    jh_cslower.PSI + ".ArgumentList.Add#argv": _CS_ARGV,
})
# A true TryParse proves the text a number's (Enum.TryParse: or any integer's): it may begin with a minus, so it is
# clean neither for a command nor for SQL right after a dash (NEG and SIGN: the same as a number the request chose)
_CS_NUM_NEG = (ALL - frozenset(("command",))) | jh_flowcore.NEG | jh_flowcore.SIGN
_CS_GUARDS = dict((_t + ".TryParse", _CS_NUM_NEG) for _t in jh_cslower.GUARD_PARSE_TYPES)
_CS_GUARDS["System.Guid.TryParse"] = ALL - frozenset(("command",))     # (hex digits and dashes, never a leading one)
_CS_GUARDS["System.Enum.TryParse"] = _CS_NUM_NEG
CS_TABLES = {
    "BUILTINS": "cs", "INIT_METHOD": "$init", "RECEIVER_FORMS": True,
    "PLUS_COERCES": True, "ARITHMETIC_IS_NUMERIC": True, "UPDATE_IS_NUMERIC": True, "ASYNC_VALUE": True,
    "CHOOSING_AUGS": frozenset(("??",)), "REGEX_FLAVOR": "py",
    "BUILTIN_NAMES": frozenset(jh_cslower.SYNTHETIC),
    # what the front end proved: a number's text (signed), the text of a value that is never negative (an
    # unsigned number, a bool, a Guid, a date), the request object, a parameter the framework fills
    "SANITISERS": {_CS + jh_cslower.NUM: ALL},
    "CLEAN_RESULT": frozenset((_CS + jh_cslower.UNUM, _CS + jh_cslower.LIM)),
    "NORETURN": frozenset((_CS + jh_cslower.THROW,)),
    "CONSTRUCTORS": {_CS + jh_cslower.REQ: "req.cs"},
    "SOURCE_ATTRS": {"req.cs": frozenset((
        "Query", "Form", "Headers", "Cookies", "RouteValues", "Path", "PathBase", "QueryString", "Body",
        "BodyReader", "ReadFromJsonAsync", "ReadFormAsync", "Host", "ContentType", "Method", "Protocol", "Scheme",
        "Params", "Item", "RawUrl", "Url", "UserAgent", "Files"))},
    "PARAM_SOURCES": frozenset((_CS + jh_cslower.SRC,)),
    "PARAM_CONVERTERS": frozenset((_CS + jh_cslower.CONV, _CS + jh_cslower.CONVU)),
    # a method code outside the file may call: its parameters never read as only what the file's calls hand it
    "OPEN_MARK": jh_cslower.OPEN,
    "TEXT_RUNS": (_CS + jh_cslower.RUNS, jh_cslower.runs_judge),
    "SIGNED_NUMBERS": {_CS + jh_cslower.CONV: "num"},
    "TRANSPARENT_PREFIXES": (_CS,),
    "TRUE_GUARDS": _CS_GUARDS,
    "REGEX_SEARCH": {_CS + jh_cslower.ISMATCH: "search"},
    "REGEX_COMPILE": frozenset((_CS + jh_cslower.COMPILE,)),
    "INCLUDES_METHODS": frozenset(("Contains",)),
    "KEY_LOOKUP_METHODS": KEY_LOOKUP_METHODS,
    "TEXT_CONSTANTS": {},
    "SINK_FUNCS": _CS_SINKS,
    # text and collections, by the names they are lowered to
    "PURE_STR_METHODS": PURE_STR_METHODS, "ADDERS": ADDERS, "SHUFFLERS": SHUFFLERS, "OWN_MUTATORS": OWN_MUTATORS,
    "READONLY_METHODS": READONLY_METHODS | frozenset(("Contains",)), "WHOLE_METHODS": WHOLE_METHODS,
    "PAD_METHODS": PAD_METHODS, "STR_NUMBER_METHODS": STR_NUMBER_METHODS, "PREDICATE_METHODS": PREDICATE_METHODS,
}
jh_flowcore.register("cs", CS_TABLES)
CS_EXTENSIONS = (".cs",)

# ---------------------------------------------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------------------------------------------


def _analyse(source, path, kinds=None):
    if isinstance(source, bytearray):
        source = bytes(source)
    if not isinstance(source, (str, bytes)):
        return Result(False, "not text")
    if len(source) > MAX_BYTES:
        return Result(False, "over a limit: more than %d bytes" % MAX_BYTES)
    try:
        text = jh_pylower.decode(source)
    except (SyntaxError, LookupError, UnicodeError, ValueError):
        return Result(False, "syntax error: not text Python can decode")
    module = jh_pylower.lower(text, path)
    if not module.analysed:
        return Result(False, module.reason)
    return jh_flowcore.analyse(module, text, MAX_WORK, _eval_depth(), kinds=kinds)


# Nesting of the tree read from JavaScript, the left spine of a chain not counted. The parser stops first, at
# its own depth (see DEEP_RECURSION: about 150 functions handed to calls inside each other, 200 blocks inside
# blocks, 400 brackets inside brackets), so this bound is met only by a tree the parser's bound does not cover.
MAX_JS_DEPTH = 800
_JS_WORD = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*\Z").match
_JS_SPINE = {"Call": "func", "Member": "obj", "Index": "obj", "BinOp": "left", "BoolOp": "values",
             "TaggedTemplate": "tag", "If": "orelse"}


def _js_text(text):
    """Fixed text run as JavaScript (an eval, the body of a `new Function`), lowered as a file of its own; a body
    with a `return` is read inside a function. None when it does not parse."""
    for src in (text, "(function () {\n" + text + "\n});"):
        try:
            module = jh_jslower.lower(src, "", direct_eval=False)
        except Exception:                   # noqa: BLE001
            return None
        if module.analysed:
            return module
    return None


_JS_DIRECTIVE = re.compile(r"""\s*(['"])use strict\1\s*;?\s*$""").match


def _js_expression(text, path):
    """Does `text` read as one JavaScript expression?"""
    try:
        module = jh_jslower.lower("(" + text + "\n);", path, direct_eval=False)
    except Exception:                       # noqa: BLE001
        return False
    return module.analysed and len(module.body) == 1 and module.body[0].kind == "Expr"


def _js_statement_at(text, a, b):
    """Does the call text[a:b] stand alone as a statement (between `;`, `{`, `}` or the ends of the file, and
    the end of its line)?"""
    i = a - 1
    while i >= 0 and text[i] in " \t\r\n":
        i -= 1
    if i >= 0 and text[i] not in ";{}":
        return False
    j = b
    while j < len(text) and text[j] in " \t":
        j += 1
    return j >= len(text) or text[j] in ";}\n"


def _js_splice(source, items, path=""):
    """JavaScript: the file with the text each item runs written where it runs (see jh_flowcore SPLICE): a
    direct eval's text in brackets in place of the call when it is one expression, else as a block where the
    call is a statement, else as the body of an arrow function called there; text run in the top-level names
    (an indirect eval, a context of its own written out) as a function at the top of the file, called with
    those names; the function `Function` makes as a function at the top of the file, in place of the call.
    The items that cannot be written so are left out (see SPLICE)."""
    text = source.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    starts = _line_starts(text)
    edits = []
    tail = []
    bad = set()
    for r, it in enumerate(items):
        a = _offset(lines, starts, it["line"], it["col"], False)
        b = _offset(lines, starts, it["end_line"], it["end_col"], False)
        if a is None or b is None or b <= a or "(" not in text[a:b]:
            bad.add(r)
            continue
        body = it["text"]
        name = _SPLICE_NAME % r
        mode = it["mode"]
        if mode[0] == "function":
            head = "(function anonymous("
            if body.startswith(head) and body.endswith("})"):
                fn = "function " + name + "(" + body[len(head):-1]
            else:
                fn = "function " + name + "() {\n" + body + "\n}"
            tail.append(("\n" + fn + "\n", r, it["line"]))
            edits.append((a, b, "(" + name + ")", r, it["line"]))
            continue
        expr = _js_expression(body, path if isinstance(path, str) else "")
        if mode[0] == "inline":
            if expr:
                new = "(\n" + body + "\n)"
            elif _js_statement_at(text, a, b):
                new = "{\n" + body + "\n}"
            else:
                new = "(() => {\n" + body + "\n})()"
            edits.append((a, b, new, r, it["line"]))
            continue
        params = []
        args = []
        for key, vnode in mode[1]:
            if not _JS_WORD(key) or key in params:
                continue
            va = _offset(lines, starts, vnode.line, vnode.col, False)
            vb = _offset(lines, starts, vnode.end_line, vnode.end_col, False)
            if va is None or vb is None or vb < va:
                break
            params.append(key)
            args.append("(" + text[va:vb] + ")")
        else:
            va = 0
        if va is None:
            bad.add(r)
            continue
        fn = "function " + name + "(" + ", ".join(params) + ") {\n" + (
            "return (\n" + body + "\n);" if expr else body) + "\n}"
        tail.append(("\n" + fn + "\n", r, it["line"]))
        edits.append((a, b, name + "(" + ", ".join(args) + ")", r, it["line"]))
    head = 0                                # (after a `#!` line and the directives that open the file)
    for i, ln in enumerate(lines):
        if (i == 0 and ln.startswith("#!")) or _JS_DIRECTIVE(ln) or not ln.strip():
            head = starts[i + 1] if i + 1 < len(starts) else len(text)
            continue
        break
    for fn, r, line in tail:
        edits.append((head, head, fn.lstrip("\n"), r, line))
    got = _splice_build(text, edits)
    return None if got is None else got + (bad,)


def _js_lower_file(text, path):
    try:
        module = jh_jslower.lower(text, path if isinstance(path, str) else "", direct_eval=False)
    except Exception:                       # noqa: BLE001
        return None
    return module if module.analysed else None


JS_TABLES.update({
    "SPLICE": _js_splice, "LOWER_FILE": _js_lower_file,
    "SPLICE_INLINE": frozenset((_G + "eval",)),
    "SPLICE_GLOBAL": frozenset(("vm.runInThisContext", _G + "setTimeout", _G + "setInterval")),
    "ENV_OBJECTS": frozenset((_G + "process.env", "process.env")),
    "ENV_MERGERS": frozenset((_G + "Object.assign",)),
    "FILE_WRITES": frozenset((
        "writeFileSync", "writeFile", "appendFileSync", "appendFile", "writeSync", "symlinkSync", "symlink",
        "linkSync", "link", "renameSync", "rename", "copyFileSync", "copyFile", "cpSync", "cp")),
    "LOWER_LANG": _lower_lang,
    "STORE_WRITES": frozenset((
        "writeFileSync", "writeFile", "appendFileSync", "appendFile", "write", "writeSync", "symlinkSync",
        "symlink", "linkSync", "link", "mkdirSync", "mkdir", "renameSync", "rename", "copyFileSync", "copyFile",
        "cpSync", "cp", "run", "exec", "set", "hset", "hSet", "setex", "setEx", "lpush", "lPush", "rpush",
        "rPush", "sadd", "sAdd", "zadd", "zAdd", "setItem", "insertOne", "insertMany", "updateOne", "updateMany",
        "replaceOne", "insert", "put", "putObject", "upload", "query", "execute", "send", "createWriteStream",
        "openSync", "open", "utimesSync", "setxattr")),
    "CALLBACK_NO_RESULT": frozenset(_G + _f for _f in (
        "setTimeout", "setInterval", "setImmediate", "queueMicrotask", "Promise", "addEventListener")),
    "CALLBACK_NO_RESULT_METHODS": frozenset((
        "sort", "toSorted", "filter", "find", "findLast", "findIndex", "findLastIndex", "some", "every",
        "forEach", "on", "once", "addListener", "prependListener", "addEventListener", "use", "get", "post",
        "put", "patch", "delete", "all", "head", "options", "route", "listen", "nextTick", "catch", "finally",
        "setTimeout", "setInterval", "setImmediate", "subscribe", "handle", "register", "addHook", "hook",
        "decorate", "createServer", "command", "action")),
})
jh_flowcore.register("js", JS_TABLES)
jh_flowcore.register("ts", JS_TABLES)


def _analyse_js(source, path, kinds=None):
    if isinstance(source, (bytes, bytearray)):
        if len(source) > MAX_BYTES:
            return Result(False, "over a limit: more than %d bytes" % MAX_BYTES)
        try:
            source = bytes(source).decode("utf-8-sig")
        except UnicodeError:
            return Result(False, "syntax error: not UTF-8 text")
    if not isinstance(source, str):
        return Result(False, "not text")
    if len(source) > MAX_BYTES:
        return Result(False, "over a limit: more than %d bytes" % MAX_BYTES)
    # (names are asked for as written even beside a direct eval: the text handed to an eval is itself judged,
    # and a file whose eval may rebind names is read with that in mind)
    module = jh_jslower.lower(source, path if isinstance(path, str) else "", direct_eval=False)
    if not module.analysed:
        if module.reason.startswith("over a limit"):
            return Result(False, module.reason)
        return Result(False, "syntax error: %s" % (module.reason or "not read")[:200])
    notes = module.reason.split(", ")
    for why in (jh_jslower.DEEP_REASON, jh_jslower.RAN_OFF_REASON):
        if why in notes:
            # the parser stopped at its depth limit, or the text ended inside something left open (what follows
            # was read as part of it): a file read only in part is not read at all
            return Result(False, why)
    # The same bounds as for Python, on the tree the reading walks. As there, nesting does not count the left
    # spine of a chain: `a.b().c()` however long, `a && b && c`, `a + b + c`, `else if` after `else if`. (What
    # a chain costs the reading is bounded where it is read.)
    count = unread = 0
    todo = [(st, 1) for st in module.body]
    pop, push = todo.pop, todo.append
    node = jh_ir.Node
    spine_of = _JS_SPINE
    while todo:
        n, depth = pop()
        count += 1
        if depth > MAX_JS_DEPTH:
            return Result(False, "over a limit: nested deeper than %d" % MAX_JS_DEPTH)
        d1 = depth + 1
        f = n.__dict__
        if n.kind == "Index":
            # `a["b"]` is `a.b`: a member reached by a name written out as fixed text is that member
            key = f["key"]
            if key.kind == "Concat" and len(key.f["parts"]) == 1:
                key = key.f["parts"][0]
            if key.kind == "Const" and type(key.f["value"]) is str and _JS_WORD(key.f["value"]):
                n.kind = "Member"
                f = n.f = {"obj": f["obj"], "name": key.f["value"], "optional": f["optional"]}
        if "why" in f and n.kind != "Derived":
            if "nesting limit" in f["why"]:
                # the parser stops at its own depth and leaves the rest of that statement unread: a file cut
                # short like that is refused, not read as though the rest were not there
                return Result(False, "over a limit: nested deeper than the parser reads")
            unread += 1
        sp = spine_of.get(n.kind)
        if sp is None:
            for x in f.values():
                if type(x) is list:
                    for y in x:
                        if isinstance(y, node):
                            push((y, d1))
                elif isinstance(x, node):
                    push((x, d1))
            continue
        spine = f[sp]
        if type(spine) is list:         # the first of the values; a lone `if` under `else`
            spine = spine[0] if spine and (sp != "orelse" or (len(spine) == 1 and spine[0].kind == "If")) else None
        for x in f.values():
            if type(x) is list:
                for y in x:
                    if isinstance(y, node):
                        push((y, depth if y is spine else d1))
            elif isinstance(x, node):
                push((x, depth if x is spine else d1))
    if count > MAX_NODES:
        return Result(False, "over a limit: more than %d nodes" % MAX_NODES)
    res = jh_flowcore.analyse(module, source, MAX_WORK, _eval_depth(), kinds=kinds)
    res.unread = unread
    return res


class CsSink(Sink):
    """A sink of a C# file: `branch` names the `#if` branch its verdict comes from, when that is not the branch
    the file reads by default."""
    __slots__ = ("branch",)

    def as_dict(self):
        d = Sink.as_dict(self)
        if self.branch:
            d["branch"] = self.branch
        return d


class CsResult(Result):
    """The reading of a C# file: every `#if` branch read, each sink once at its place with the worst verdict
    any branch gives it. `set_aside` lists the code that was not read, with why: a file with any is never one
    with nothing found without saying so (its reason says it)."""
    __slots__ = ("set_aside", "branches")

    def as_dict(self):
        d = Result.as_dict(self)
        d["set_aside"] = [{"line": ln, "end_line": el, "why": why} for ln, el, why in self.set_aside]
        d["branches"] = self.branches
        return d


_CS_ORDER = {"request": 0, None: 1, "unknown": 1, "sanitised": 2, "bound": 3, "fixed": 4}
CS_SYMBOLS_MAX = 6          # conditional symbols whose every combination is read (each defined or not)
CS_READINGS_MAX = 64        # readings of one file in all (the parser's own bound on its branch readings)
_CS_IF = re.compile(r"\s*#\s*(?:el)?if\b")


def _cs_symbol_variants(full, trees):
    """More readings of a C# file beside the parser's (which take each `#if` branch once): one for each
    combination of the symbols its `#if`s test, defined or not, so that a lone `#if X` is also read with its code
    left out (and `#if !X` with it in), and two symbols are read in every combination. Within CS_SYMBOLS_MAX
    symbols and CS_READINGS_MAX readings; the offsets of the `#if` lines whose combinations are not all read are
    given back (set aside)."""
    first = trees[0][1]
    syms = []
    where = {}
    for d in getattr(first, "trivia", ()) or ():
        if d.kind not in ("IfDirectiveTrivia", "ElifDirectiveTrivia"):
            continue
        eol = full.find("\n", d.start)
        text = full[d.start:eol if eol >= 0 else len(full)].split("//", 1)[0]
        m = _CS_IF.match(text)
        # (the symbols as the parser's own lexer reads them: any identifier, Unicode and escapes included)
        for tm in jh_cslower.cs._PP_TOKEN.finditer(text, m.end() if m else len(text)):
            tok = jh_cslower.cs.Token("", tm.start(), tm.end(), 1, 1, tm.group(0))
            t = tok.value
            if not t or t in ("true", "false") or t in ("&&", "||", "==", "!=", "!", "(", ")") or t[0].isdigit():
                continue
            if t not in where:
                syms.append(t)
            where.setdefault(t, []).append(d.start)
    if not syms:
        return trees, []
    out = list(trees)
    seen = set(frozenset((c or {}).items()) for c, _t in trees)
    use = syms[:CS_SYMBOLS_MAX]
    full_read = True
    for mask in range(1, 1 << len(use)):
        tree = jh_cslower.cs.parse(full, defines=[x for i, x in enumerate(use) if mask >> i & 1])
        key = frozenset((tree.choice or {}).items())
        if key in seen:
            continue
        if len(out) >= CS_READINGS_MAX:
            full_read = False
            break
        seen.add(key)
        out.append((tree.choice, tree))
    aside = sorted(set(o for x in (syms if not full_read else syms[CS_SYMBOLS_MAX:]) for o in where[x]))
    return out, aside


_cs_line_of = jh_cslower.line_of


def _analyse_cs(source, path, kinds=None):
    if isinstance(source, (bytes, bytearray)):
        if len(source) > MAX_BYTES:
            return Result(False, "over a limit: more than %d bytes" % MAX_BYTES)
        try:
            source = bytes(source).decode("utf-8-sig")
        except UnicodeError:
            return Result(False, "syntax error: not UTF-8 text")
    if not isinstance(source, str):
        return Result(False, "not text")
    if len(source) > MAX_BYTES:
        return Result(False, "over a limit: more than %d bytes" % MAX_BYTES)
    if source.startswith("\ufeff"):
        source = source[1:]
    facts = jh_cslower.library_facts()
    shift = len(jh_cslower.PREFIX)
    full = jh_cslower.PREFIX + source
    trees = jh_cslower.cs.variants(full)
    trees, combos_aside = _cs_symbol_variants(full, trees)
    starts = [0] + [m.end() for m in jh_cslower._EOL.finditer(source)]
    groups = jh_cslower.cs._groups(trees[0][1]) if len(trees) > 1 else {}
    default = trees[0][0] or {}
    merged = {}
    set_aside = {}
    branches = len(trees)
    for o in combos_aside:
        if o >= shift:
            la = _cs_line_of(starts, o - shift)
            set_aside[(la, la, "an #if combination not read")] = True
    passes = 0
    settled = True
    for i, (choice, tree) in enumerate(trees):
        for a, b, why in jh_cslower.cs.unread(tree):
            if b <= shift:
                continue
            la = _cs_line_of(starts, max(0, a - shift))
            lb = _cs_line_of(starts, max(0, b - shift - 1)) if b > a else la
            set_aside[(la, lb, why if why != "branches" else "an #if branch not read")] = True
        module, unread = jh_cslower.lower_tree(tree, full, path if isinstance(path, str) else "", facts, shift)
        if not module.analysed:
            return Result(False, module.reason)
        for ln, why in unread:
            set_aside[(ln, ln, "not lowered: " + why)] = True
        count = 0
        for _n in jh_ir.walk(module):
            count += 1
        if count > MAX_NODES:
            return Result(False, "over a limit: more than %d nodes" % MAX_NODES)
        res = jh_flowcore.analyse(module, source, MAX_WORK, _eval_depth(), kinds=kinds)
        if not res.analysed:
            return res
        passes += res.passes
        settled = settled and bool(res.settled)
        name = None
        if i > 0:
            diff = []
            for key, arm in sorted((choice or {}).items()):
                if default.get(key, 0) != arm and key in groups:
                    offs = groups[key][1]
                    if 0 <= arm < len(offs) or arm == -1:
                        o = offs[arm] if arm >= 0 else offs[0]
                        ln = _cs_line_of(starts, max(0, o - shift))
                        text = full[o:full.find("\n", o) if full.find("\n", o) >= 0 else len(full)].strip()
                        diff.append("%s (line %d)%s" % (text[:60], ln, " left out" if arm == -1 else ""))
            name = ", ".join(diff) or "another #if branch"
        for sk in res.sinks:
            key = (sk.kind, sk.line, sk.col)
            old = merged.get(key)
            if old is None or _CS_ORDER.get(sk.verdict, 1) < _CS_ORDER.get(old[0].verdict, 1):
                merged[key] = (sk, name if (old is not None or i > 0) else None)
    sinks = []
    for key in sorted(merged):
        sk, branch = merged[key]
        callee = sk.callee.split("#", 1)[0] if isinstance(sk.callee, str) else sk.callee
        because = sk.because
        if because:
            # (a method's name in the reading carries a mark for an overload or a static method: the name the
            # file writes is shown)
            because = tuple(dict(e, **dict((k, e[k].split("`", 1)[0]) for k in ("function", "callee")
                                           if isinstance(e.get(k), str) and "`" in e[k]))
                            if isinstance(e, dict) else e for e in because)
        out = CsSink(sk.kind, sk.line, sk.col, sk.end_line, callee, sk.verdict, sk.trace, sk.confidence,
                     sk.text_line, sk.text_end_line, sk.end_col, sk.text_col, sk.text_end_col, sk.why, because)
        out.branch = branch
        sinks.append(out)
    aside = sorted(set_aside)
    reason = ""
    if aside:
        reason = "read in part: %d place%s set aside" % (len(aside), "" if len(aside) == 1 else "s")
    out = CsResult(True, reason, sinks, [], settled, passes)
    out.set_aside = aside
    out.branches = branches
    out.unread = len(aside)
    return out


def analyse_cs(source, path="", kinds=None):
    """Read one C# file (its text, or its bytes): every `#if` branch of it. Never raises and never runs the
    file. `kinds`: the kinds of sink to record (jh_flowcore.READ_KINDS when None)."""
    return _guarded(_analyse_cs, source, path, kinds)


def analyse_js(source, path="", kinds=None):
    """Read one JavaScript or TypeScript file (its text, or its bytes); the language is chosen by the
    extension of `path`. Never raises and never runs the file. `kinds`: as for analyse_cs."""
    return _guarded(_analyse_js, source, path, kinds)


def analyse(source, path="", kinds=None):
    """Read one file in the language its extension names (Python when it names none of the others)."""
    if isinstance(path, str) and path.lower().endswith(JS_EXTENSIONS):
        return analyse_js(source, path, kinds)
    if isinstance(path, str) and path.lower().endswith(CS_EXTENSIONS):
        return analyse_cs(source, path, kinds)
    return analyse_python(source, path, kinds)


def analyse_python(source, path="", kinds=None):
    """Read one Python file (its text, or its bytes). Never raises and never runs the file. `kinds`: the kinds
    of sink to record (jh_flowcore.READ_KINDS when None: a "path" sink only where asked for)."""
    return _guarded(_analyse, source, path, kinds)


# DEEP FILES. The parser and the reading recurse on nesting, and how deep each goes follows the recursion limit
# in force (jh_jsparse: about a quarter of it; the reading: jh_flowcore.eval_depth), so that nesting is refused
# with a reason before Python's own limit is met. A file is read first as it comes, in the caller's thread; one
# refused only for its depth is read once more in a thread of its own, with a stack of DEEP_STACK bytes and a
# recursion limit of DEEP_RECURSION, so that what an ordinary file has (sixty functions handed to calls inside
# each other, a chain of some hundreds of calls) is read whatever the caller's thread is like, and a hostile
# depth meets the larger limits, again as a reason, in bounded time. (The recursion limit is the process's: it
# is raised for as long as such a thread runs, while the caller's thread waits for it.)
DEEP_STACK = 256 << 20
DEEP_RECURSION = 8000
_DEPTH_REASONS = frozenset((jh_jslower.DEEP_REASON, "over a limit: nested too deep to evaluate",
                            "over a limit: nested too deep (recursion)"))
MAX_EVAL_DEPTH = 1000        # nested evaluation in that thread (a chain of some 500 calls)


def _eval_depth():
    """How deep the reading's evaluation may nest under the recursion limit in force: a level takes a few frames
    and the reading of a function summarised at a call some more, so a quarter of the limit less a margin; that
    is jh_flowcore's own 200 at the default limit of a thousand."""
    return min(MAX_EVAL_DEPTH, max(jh_flowcore.MAX_EVAL_DEPTH, (sys.getrecursionlimit() - 200) // 4))


_deep_lock = threading.Lock()
_deep_users = [0, 0]            # threads reading a deep file now, and the recursion limit to put back after them


def _guarded(fn, source, path, kinds=None):
    # The reading makes a great many small objects that live until it ends, and the cycle collector would
    # look through them again and again to free nothing (a seventh of the time, measured). It is paused for
    # the one file, whose size the limits bound, and put back as it was.
    paused = gc.isenabled()
    if paused:
        gc.disable()
    try:
        res = _once(fn, source, path, kinds)
        if not res.analysed and res.reason in _DEPTH_REASONS:
            res = _deep(fn, source, path, res, kinds)
        return res
    finally:
        if paused:
            gc.enable()


def _deep(fn, source, path, first, kinds=None):
    """Read the file again in a thread with room for deeper nesting; `first` when that cannot be had."""
    out = []
    try:
        old_size = threading.stack_size()
        threading.stack_size(DEEP_STACK)
    except (ValueError, RuntimeError):         # the platform does not let a thread's stack be chosen
        return first
    try:
        reader = threading.Thread(target=lambda: out.append(_once(fn, source, path, kinds)), name="jh_flow-deep",
                                  daemon=True)
    finally:
        threading.stack_size(old_size)
    with _deep_lock:
        if _deep_users[0] == 0:
            _deep_users[1] = sys.getrecursionlimit()
            sys.setrecursionlimit(max(_deep_users[1], DEEP_RECURSION))
        _deep_users[0] += 1
    try:
        reader.start()
        reader.join()
    finally:
        with _deep_lock:
            _deep_users[0] -= 1
            if _deep_users[0] == 0:
                sys.setrecursionlimit(_deep_users[1])
    return out[0] if out else first


def _once(fn, source, path, kinds=None):
    try:
        return fn(source, path, kinds)
    except jh_flowcore._Limit as e:
        return Result(False, str(e))
    except RecursionError:
        return Result(False, "over a limit: nested too deep (recursion)")
    except MemoryError:
        return Result(False, "over a limit: memory")
    except Exception as e:      # noqa: BLE001  (the contract: an internal error is a reason, never a raise)
        return Result(False, "internal: %s: %s" % (type(e).__name__, str(e)[:200]))


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        sys.stderr.write("usage: python3 -I -B scripts/jh_flow.py FILE...\n")
        return 2
    for path in argv:
        try:
            with open(path, "rb") as fh:
                data = fh.read(MAX_BYTES + 1)
        except OSError as e:
            res = Result(False, "cannot read: %s" % (e.strerror or type(e).__name__))
        else:
            res = analyse(data, path)
        out = {"path": path}
        out.update(res.as_dict())
        sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
