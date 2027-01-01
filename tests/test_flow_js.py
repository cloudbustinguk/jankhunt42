#!/usr/bin/env python3
"""The value-flow reading on JavaScript and TypeScript: every table entry, the flow shapes, the bounds.

Run with: python3 -I -B tests/test_flow_js.py
Nothing here runs a file it reads. The sweep over the JS/TS files of this machine reads them as data; it is
skipped where there are none, and JH_JS_SWEEP=all reads every one instead of a sample.
"""
import os
import random
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.dont_write_bytecode = True

import jh_flow  # noqa: E402
import jh_flowcore  # noqa: E402
import jh_ir  # noqa: E402
import jh_jslower  # noqa: E402
from jh_flow import JS_TABLES, analyse, analyse_js  # noqa: E402


def got(code, path="x.ts"):
    r = analyse_js(code, path)
    if not r.analysed:
        return "not analysed: " + r.reason
    return ",".join("%s:%s" % (s.kind, s.verdict) for s in r.sinks) or "-"


def first(code, path="x.ts"):
    r = analyse_js(code, path)
    return r.sinks[0] if r.analysed and r.sinks else None


# ---- how to come by an object of each type the tables name, and a handler of each kind ----------------------
PG = "import { Pool } from 'pg';\nconst pool = new Pool();\n"
MY = "import mysqlc from 'mysql2';\nconst pool = mysqlc.createPool({});\n"
EXPRESS = "import express from 'express';\nconst app = express();\n" + PG
MAKE = {
    "pg.pool": ("import { Pool } from 'pg';\n", "new Pool()"),
    "mysql.conn": ("import mysql from 'mysql2/promise';\n", "mysql.createPool({})"),
    "sequelize": ("import { Sequelize } from 'sequelize';\n", "new Sequelize('x')"),
    "knex": ("import knex from 'knex';\n", "knex({})"),
    "knex.qb": ("import knex from 'knex';\n", "knex({})('t')"),
    "prisma": ("import { PrismaClient } from '@prisma/client';\n", "new PrismaClient()"),
    "pgjs.sql": ("import postgres from 'postgres';\n", "postgres('x')"),
    "sqlite.db": ("import Database from 'better-sqlite3';\n", "new Database('x.db')"),
    "sqlite3.db": ("import sqlite3 from 'sqlite3';\n", "new sqlite3.Database('x.db')"),
    "typeorm.ds": ("import { DataSource } from 'typeorm';\n", "new DataSource({})"),
    "typeorm.qb": ("import { DataSource } from 'typeorm';\n", "new DataSource({}).createQueryBuilder()"),
    "knex.schema": ("import knex from 'knex';\n", "knex({}).schema"),
    "mssql.pool": ("import sql from 'mssql';\n", "(await sql.connect({}))"),
    "mssql.req": ("import sql from 'mssql';\n", "new sql.Request()"),
    "pgp.db": ("import pgp from 'pg-promise';\n", "pgp()('x')"),
}
# (header, the code that registers `H`, the name of the handler's first parameter)
HANDLER = {
    "req.express": ("import express from 'express';\nconst app = express();\n", "app.get('/p', H);", "req"),
    "req.fastify": ("import Fastify from 'fastify';\nconst app = Fastify();\n", "app.get('/p', H);", "request"),
    "req.koa": ("import Router from '@koa/router';\nconst app = new Router();\n", "app.get('/p', H);", "ctx"),
    "req.koareq": ("import Router from '@koa/router';\nconst app = new Router();\n", "app.get('/p', H);",
                   "ctx.request"),
    "req.hono": ("import { Hono } from 'hono';\nconst app = new Hono();\n", "app.get('/p', H);", "c"),
    "req.honoreq": ("import { Hono } from 'hono';\nconst app = new Hono();\n", "app.get('/p', H);", "c.req"),
    "req.fetch": ("", "export const dynamic = 'x';\nexport async function GET(request) { return H(request); }",
                  "request"),
    "req.url": ("", "export async function GET(request) { return H(request); }", "request.nextUrl"),
    "req.nextapi": ("", "export default function handler(req: NextApiRequest, res) { return H(req); }", "req"),
    "req.named": ("", "export const list = (req: Request, res) => H(req);", "req"),
    "req.any": ("import { router } from './router';\n", "router.get('/p', H);", "req"),
    "req.node": ("", "export default function handler(req, res) { res.end(); return H(req); }", "req"),
    "req.nodehttp": ("import http from 'http';\n", "http.createServer(H);", "req"),
}


def source_case(typ, attr, bound=False):
    head, reg, name = HANDLER[typ]
    root = name.split(".")[0]
    read = "%s.%s" % (name, attr)
    sink = ("pool.query('SELECT 1 WHERE a = $1', [%s]);" if bound else "pool.query('SELECT ' + %s);") % read
    if "H(" in reg:
        return head + PG + "function H(%s) { %s }\n" % (root, sink) + reg + "\n"
    return head + PG + reg.replace("H", "(%s, res) => { %s }" % (root, sink)) + "\n"



_SH_JS = ('const cp = require("child_process");\nconst app = require("express")();\n'
          'app.get("/a", (req, res) => {\n  const x = req.query.x;\n  %s;\n  res.end();\n});\n')
# (the call, whether a shell reads what it runs: True, False, or None where that is not known)
_SH_JS_CASES = [
    ('cp.exec("ls " + x)', True),
    ('cp.execSync("ls " + x)', True),
    ('cp.execFile("git", ["log", x], {shell: true})', True),
    ('cp.spawn("git", ["log", x], {shell: "/bin/bash"})', True),
    ('cp.spawn("git " + x, {shell: true})', True),
    ('cp.execFile("git", ["log", x])', False),
    ('cp.execFile("git", ["log", x], (err, out) => {})', False),
    ('cp.execFile("git", ["log", x], {cwd: "/"}, (err, out) => {})', False),
    ('cp.spawn("git", ["log", x])', False),
    ('cp.spawn("git", ["log", x], {cwd: "/srv"})', False),
    ('cp.execFileSync("git", ["log", x], {shell: false})', False),
    ('cp.spawn("git", ["log", x], {shell: null})', False),
    ('cp.execFile("git", ["log", x], {shell: ""})', False),
    ('cp.spawn("git", ["log", x], {cwd: "/", shell: true, shell: false})', False),
    ('cp.spawn("git", ["log", x], {shell: false, shell: true})', True),
    # an option not written as a literal in the call, or an options object not known key by key, may turn a
    # shell on
    ('cp.spawn("git", ["log", x], {shell: req.query.y})', None),
    ('cp.spawn("git", ["log", x], {shell: undefined})', None),
    ('cp.spawn("git", ["log", x], {...req.body})', None),
    ('cp.spawn("git", ["log", x], {["sh" + "ell"]: true})', None),
    ('cp.spawn("git", ["log", x], {[req.query.k]: true})', None),
    ('cp.spawn("git", ["log", x], req.body.options)', None),
    ('cp.spawn(...[x, ["a"]])', None),
]


class ShellRead(unittest.TestCase):
    """Each command call says whether a shell reads what it runs."""

    def test_cases(self):
        for call, shell in _SH_JS_CASES:
            with self.subTest(call=call):
                r = analyse_js(_SH_JS % call, "a.js")
                self.assertTrue(r.analysed, r.reason)
                (s,) = r.sinks
                self.assertEqual((s.kind, s.shell), ("command", shell))

    def test_request_only_as_a_dash(self):
        for call, want in [('cp.execFile("git", ["log", x])', ("request", True)),
                           ('cp.spawn("git", ["log", x], {cwd: "/"})', ("request", True)),
                           ('cp.execFile("git", ["log", "--", x])', ("bound", False)),
                           ('cp.execFile("git", ["log", x], {shell: true})', ("request", False)),
                           ('cp.execFile("git", ["-c", x, "log"])', ("request", False)),
                           ('cp.execFile(x, ["log"])', ("request", False)),
                           ('cp.exec("git log " + x)', ("request", False))]:
            with self.subTest(call=call):
                (s,) = analyse_js(_SH_JS % call, "a.js").sinks
                self.assertEqual((s.verdict, s.dash), want)

    def test_an_object_a_loop_changes_later(self):
        code = _SH_JS % ('let o = {cwd: "/"};\n  for (const i of [1, 2]) {\n    cp.spawn("git", ["log", x], o);\n'
                         '    o = {shell: true};\n  }')
        (s,) = analyse_js(code, "a.js").sinks
        self.assertIsNone(s.shell)
        self.assertFalse(s.dash)

class Sources(unittest.TestCase):
    def test_every_source_attribute_is_request_and_bound_beside_the_text_is_bound(self):
        seen = 0
        for typ in sorted(JS_TABLES["SOURCE_ATTRS"]):
            for attr in sorted(JS_TABLES["SOURCE_ATTRS"][typ]):
                seen += 1
                self.assertEqual(got(source_case(typ, attr)), "sql:request", (typ, attr))
                self.assertEqual(got(source_case(typ, attr, True)), "sql:bound", (typ, attr))
        self.assertGreater(seen, 90)

    def test_an_attribute_the_table_does_not_name_is_not_a_source(self):
        for typ in sorted(JS_TABLES["SOURCE_ATTRS"]):
            if typ in ("req.koareq", "req.honoreq", "req.url"):
                continue
            self.assertIn(got(source_case(typ, "app")), ("sql:unknown", "sql:fixed"), typ)

    CASES = (
        ("express router", "import { Router } from 'express';\nconst r = Router();\n" + PG
         + "r.post('/p', (req, res) => { pool.query('SELECT ' + req.body.a); });", "sql:request"),
        ("express middleware before the handler", EXPRESS
         + "app.get('/p', auth, (req, res) => { pool.query('SELECT ' + req.query.a); });", "sql:request"),
        ("express error handler: the request is second", EXPRESS
         + "app.use((err, req, res, next) => { pool.query('SELECT ' + req.query.a); });", "sql:request"),
        ("express error handler: the error is not the request", EXPRESS
         + "app.use((err, req, res, next) => { pool.query('SELECT ' + err.query); });", "sql:unknown"),
        ("express response is not a source", EXPRESS
         + "app.get('/p', (req, res) => { pool.query('SELECT ' + res.query); });", "sql:unknown"),
        ("koa body", "import Koa from 'koa';\nimport Router from '@koa/router';\nconst router = new Router();\n" + PG
         + "router.post('/p', async (ctx) => { await pool.query('SELECT ' + ctx.request.body.a); });", "sql:request"),
        ("koa state is not a source", "import Router from '@koa/router';\nconst router = new Router();\n" + PG
         + "router.post('/p', async (ctx) => { await pool.query('SELECT ' + ctx.state.a); });", "sql:unknown"),
        ("fastify", "import Fastify from 'fastify';\nconst f = Fastify();\n" + PG
         + "f.get('/p', async (request, reply) => { await pool.query('SELECT ' + request.query.a); });", "sql:request"),
        ("fastify reply is not a source", "import Fastify from 'fastify';\nconst f = Fastify();\n" + PG
         + "f.get('/p', async (request, reply) => { await pool.query('SELECT ' + reply.a); });", "sql:unknown"),
        ("hono query()", "import { Hono } from 'hono';\nconst app = new Hono();\n" + PG
         + "app.get('/p', async (c) => { await pool.query('SELECT ' + c.req.query('a')); });", "sql:request"),
        ("hono json()", "import { Hono } from 'hono';\nconst app = new Hono();\n" + PG
         + "app.post('/p', async (c) => { const b = await c.req.json(); await pool.query('SELECT ' + b.a); });",
         "sql:request"),
        ("hono env is not a source", "import { Hono } from 'hono';\nconst app = new Hono();\n" + PG
         + "app.get('/p', async (c) => { await pool.query('SELECT ' + c.env.A); });", "sql:unknown"),
        ("next route: searchParams of the url", PG
         + "export async function GET(request) {\n  const q = new URL(request.url).searchParams.get('q');\n"
           "  await pool.query('SELECT ' + q);\n}", "sql:request"),
        ("next route: json()", PG
         + "export async function POST(request) {\n  const b = await request.json();\n"
           "  await pool.query('SELECT ' + b.a);\n}", "sql:request"),
        ("next route: formData()", PG
         + "export async function POST(request) {\n  const f = await request.formData();\n"
           "  await pool.query('SELECT ' + f.get('a'));\n}", "sql:request"),
        ("next route: the path's parameters", PG
         + "export async function GET(request, { params }) { await pool.query('SELECT ' + params.id); }",
         "sql:request"),
        ("a function that is not exported under a verb's name is no handler", PG
         + "export async function load(request) { await pool.query('SELECT ' + request.url); }", "sql:unknown"),
        ("a verb's name not exported is no handler", PG
         + "async function GET(request) { await pool.query('SELECT ' + request.url); }", "sql:unknown"),
        ("next pages api, by the declared type", PG
         + "export default async function handler(req: NextApiRequest, res: NextApiResponse) {\n"
           "  await pool.query('SELECT ' + req.query.a);\n}", "sql:request"),
        ("the same without the type is not known", PG
         + "export default async function handler(req, res) {\n  await pool.query('SELECT ' + req.query.a);\n}",
         "sql:unknown"),
        ("nest @Query", "import { Controller, Get, Query } from '@nestjs/common';\n" + PG
         + "@Controller('c')\nexport class C {\n  @Get()\n  list(@Query('s') s: string) { return pool.query('SELECT ' + s); }\n}",
         "sql:request"),
        ("nest @Param with a pipe that converts", "import { Controller, Get, Param, ParseIntPipe } from '@nestjs/common';\n"
         + PG + "@Controller('c')\nexport class C {\n  @Get(':id')\n"
                "  one(@Param('id', ParseIntPipe) id: number) { return pool.query('SELECT ' + id); }\n}", "sql:sanitised"),
        ("nest @Param: a declared type converts nothing", "import { Controller, Get, Param } from '@nestjs/common';\n" + PG
         + "@Controller('c')\nexport class C {\n  @Get(':id')\n"
           "  one(@Param('id') id: number) { return pool.query('SELECT ' + id); }\n}", "sql:request"),
        ("nest @Body", "import { Controller, Post, Body } from '@nestjs/common';\n" + PG
         + "@Controller('c')\nexport class C {\n  @Post()\n  add(@Body() dto: Dto) { return pool.query('SELECT ' + dto.a); }\n}",
         "sql:request"),
        ("nest @Headers", "import { Controller, Get, Headers } from '@nestjs/common';\n" + PG
         + "@Controller('c')\nexport class C {\n  @Get()\n  h(@Headers('x') x: string) { return pool.query('SELECT ' + x); }\n}",
         "sql:request"),
        ("nest: a parameter with no decorator is not the request's", "import { Controller, Get } from '@nestjs/common';\n" + PG
         + "@Controller('c')\nexport class C {\n  @Get()\n  h(x: string) { return pool.query('SELECT ' + x); }\n}",
         "sql:unknown"),
        ("nest: only the decorated parameter", "import { Controller, Get, Query } from '@nestjs/common';\n" + PG
         + "@Controller('c')\nexport class C {\n  @Get()\n"
           "  h(@Query('a') a: string, b: string) { return pool.query('SELECT ' + b); }\n}", "sql:unknown"),
        ("a route on a receiver that was not seen being made", "import { router } from './r';\n" + PG
         + "router.get('/p', (req, res) => { pool.query('SELECT ' + req.query.a); });", "sql:request"),
        ("get with no path is not a route", "import { cache } from './r';\n" + PG
         + "cache.get('key', (req, res) => { pool.query('SELECT ' + req.query.a); });", "sql:unknown"),
    )

    # A handler known by what the file shows: exported, two parameters (or three), the second used as a
    # response. No type and no registration is needed; without the response use it is not known.
    EVIDENT = (
        ("export default function", "export default function handler(req, res) {\n"
         "  pool.query('SELECT ' + req.query.a);\n  res.status(200).json({});\n}", "sql:request"),
        ("the same, values beside the text", "export default function handler(req, res) {\n"
         "  pool.query('SELECT $1', [req.query.a]);\n  res.status(200).json({});\n}", "sql:bound"),
        ("declared, then exported as the default", "async function handler(req, res) {\n"
         "  const r = await pool.query('SELECT ' + req.body.a);\n  res.json(r.rows);\n}\nexport default handler;",
         "sql:request"),
        ("an arrow function as the default", "export default async (req, res) => {\n"
         "  await pool.query('SELECT ' + req.query.a);\n  res.setHeader('a', 'b');\n  res.end();\n};", "sql:request"),
        ("a constant, then the default", "const handler = async (req, res) => {\n"
         "  await pool.query('SELECT ' + req.cookies.a);\n  return res.redirect('/');\n};\nexport default handler;",
         "sql:request"),
        ("module.exports = function", "module.exports = (req, res) => {\n"
         "  pool.query('SELECT ' + req.headers['x-a']);\n  res.end();\n};", "sql:request"),
        ("module.exports = name", "function h(req, res) {\n  pool.query('SELECT ' + req.cookies.a);\n"
                                  "  res.send('ok');\n}\nmodule.exports = h;", "sql:request"),
        ("exports.name", "exports.list = async (req, res) => {\n"
                         "  const r = await pool.query('SELECT ' + req.params.id);\n  res.json(r);\n};", "sql:request"),
        ("module.exports = { name }", "const list = async (req, res) => {\n"
         "  const r = await pool.query('SELECT ' + req.query.s);\n  res.json(r);\n};\nmodule.exports = { list };",
         "sql:request"),
        ("a named export", "export const list = async (req, res) => {\n"
                           "  const r = await pool.query('SELECT ' + req.query.s);\n  res.status(200).json(r);\n};",
         "sql:request"),
        ("wrapped for the export", "async function handler(req, res) {\n"
         "  await pool.query('SELECT ' + req.query.a);\n  res.json({});\n}\nexport default withAuth(handler);",
         "sql:request"),
        ("a third parameter", "module.exports = (req, res, next) => {\n"
                              "  pool.query('SELECT ' + req.query.a);\n  res.writeHead(200);\n  next();\n};", "sql:request"),
        ("taken apart", "export default async function handler(req, res) {\n  const { query: { id }, method } = req;\n"
                        "  await pool.query('SELECT ' + id);\n  res.json({});\n}", "sql:request"),
        ("through a helper", "async function find(n) { return pool.query('SELECT ' + n); }\n"
                             "export default async function handler(req, res) { res.json(await find(req.query.n)); }",
         "sql:request"),
        ("under a switch on the method", "export default async function handler(req, res) {\n  switch (req.method) {\n"
         "    case 'GET': { const r = await pool.query('SELECT ' + req.query.a); return res.json(r); }\n"
         "    default: return res.status(405).end();\n  }\n}", "sql:request"),
        # the limits
        ("no use of the second parameter as a response", "export default function handler(req, res) {\n"
         "  pool.query('SELECT ' + req.query.a);\n}", "sql:unknown"),
        ("the response use is on the first parameter", "export default function handler(a, b) {\n"
         "  pool.query('SELECT ' + a.query.x);\n  a.json({});\n}", "sql:unknown"),
        ("one parameter", "export default function handler(req) {\n  pool.query('SELECT ' + req.query.a);\n"
                          "  req.res.json({});\n}", "sql:unknown"),
        ("four parameters", "export default function handler(a, res, c, d) {\n  pool.query('SELECT ' + a.query.a);\n"
                            "  res.json({});\n}", "sql:unknown"),
        ("not exported", "function handler(req, res) {\n  pool.query('SELECT ' + req.query.a);\n  res.json({});\n}",
         "sql:unknown"),
        ("the method is not the request's text", "export default function handler(req, res) {\n"
         "  pool.query('SELECT ' + req.method);\n  res.json({});\n}", "sql:unknown"),
        ("the response is not a source", "export default function handler(req, res) {\n"
         "  pool.query('SELECT ' + res.query);\n  res.json({});\n}", "sql:unknown"),
        # Node's own server
        ("createServer: the address", "const http = require('http');\nhttp.createServer((req, res) => {\n"
         "  pool.query('SELECT ' + req.url);\n  res.end();\n}).listen(1);", "sql:request"),
        ("createServer: a header", "import http from 'node:http';\nconst server = http.createServer(function (req, res) {\n"
         "  pool.query('SELECT ' + req.headers['x']);\n  res.end();\n});", "sql:request"),
        ("createServer: the address parsed", "const http = require('http');\nconst url = require('url');\n"
         "http.createServer((req, res) => {\n  const q = url.parse(req.url, true).query;\n"
         "  pool.query('SELECT ' + q.a);\n  res.end();\n});", "sql:request"),
        ("createServer: the body, piece by piece", "const http = require('http');\nhttp.createServer((req, res) => {\n"
         "  let body = '';\n  req.on('data', (c) => { body += c; });\n"
         "  req.on('end', () => { pool.query('SELECT ' + body); res.end(); });\n});", "sql:request"),
        ("createServer: the body in a loop", "const http = require('http');\nhttp.createServer(async (req, res) => {\n"
         "  let body = '';\n  for await (const c of req) body += c;\n  pool.query('SELECT ' + body);\n  res.end();\n});",
         "sql:request"),
        ("createServer: another event", "const http = require('http');\nhttp.createServer((req, res) => {\n"
         "  let body = '';\n  req.on('close', (c) => { body += c; });\n"
         "  req.on('end', () => { pool.query('SELECT ' + body); res.end(); });\n});", "sql:unknown"),
        ("createServer: the method", "const http = require('http');\nhttp.createServer((req, res) => {\n"
         "  pool.query('SELECT ' + req.method);\n  res.end();\n});", "sql:unknown"),
    )

    def test_handlers_known_by_what_the_file_shows(self):
        head = "const { Pool } = require('pg');\nconst pool = new Pool();\n"
        for name, code, want in self.EVIDENT:
            for path in ("pages/api/x.js", "lib/x.js", "x.ts"):
                self.assertEqual(got(head + code, path), want, name)

    def test_frameworks(self):
        for name, code, want in self.CASES:
            self.assertEqual(got(code), want, name)


# ---- sinks -----------------------------------------------------------------------------------------------------

def handler(body, head=""):
    return head + "import express from 'express';\nconst app = express();\napp.post('/p', async (req, res) => {\n" \
        + body + "\n});\n"


class Sinks(unittest.TestCase):
    def test_every_sink_function(self):
        seen = 0
        for ref in sorted(JS_TABLES["SINK_FUNCS"]):
            spec = JS_TABLES["SINK_FUNCS"][ref]
            if ref.startswith("globalThis."):
                head, call = "", ref[len("globalThis."):]
            elif ref.startswith("prisma."):
                head, call = "import { Prisma } from '@prisma/client';\n", "Prisma." + ref.split(".")[1]
            else:
                mod, _, name = ref.partition(".")
                if not name:            # the module itself is the function
                    head, call = "import m from '%s';\n" % mod, "m"
                elif name.startswith("default."):
                    head, call = "import m from '%s';\n" % mod, "m." + name[len("default."):]
                else:                   # a named export, or a member of one
                    head, call = "import { %s } from '%s';\n" % (name.split(".")[0], mod), name
            new = "new " if call in ("Function", "Script", "SourceTextModule") else ""
            seen += 1
            want = spec["kind"]
            self.assertEqual(got(handler("  %s%s('a ' + req.body.a);" % (new, call), head)), want + ":request", ref)
            # (an argument list run without a shell is "bound" even when all of it is fixed, as for Python; code
            # text the front end does not read is not known, text it reads and that names nothing is fixed)
            self.assertEqual(got(handler("  %s%s('a b');" % (new, call), head)),
                             want + (":bound" if spec.get("mode") == "spawn" else
                                     ":unknown" if want == "code" else ":fixed"), ref)
            if want == "code":
                self.assertEqual(got(handler("  %s%s('1 + 2');" % (new, call), head)), "code:fixed", ref)
        self.assertGreater(seen, 20)

    def test_every_sink_method_on_a_typed_receiver(self):
        seen = 0
        for (typ, method) in sorted(JS_TABLES["SINK_METHODS"]):
            head, make = MAKE[typ]
            seen += 1
            self.assertEqual(got(handler("  await db.%s('SELECT ' + req.body.a);" % method,
                                         head + "const db = %s;\n" % make)), "sql:request", (typ, method))
            self.assertEqual(got(handler("  await db.%s('SELECT 1');" % method, head + "const db = %s;\n" % make)),
                             "sql:fixed", (typ, method))
            s = first(handler("  await db.%s('SELECT ' + req.body.a);" % method, head + "const db = %s;\n" % make))
            self.assertEqual(s.confidence, "high", (typ, method))
        self.assertGreater(seen, 40)

    def test_every_sink_known_by_its_name_is_medium_and_needs_its_word(self):
        for method in sorted(JS_TABLES["NAMED_SINK_METHODS"]):
            spec, tokens, makes = JS_TABLES["NAMED_SINK_METHODS"][method]
            if spec is None:
                continue
            for recv in (sorted(tokens)[:3] if tokens else ["anything"]):
                code = handler("  await %s.%s('SELECT ' + req.body.a);" % (recv, method),
                               "import { %s } from './made-elsewhere';\n" % recv)
                s = first(code)
                self.assertIsNotNone(s, (method, recv))
                self.assertEqual((s.kind, s.verdict, s.confidence), ("sql", "request", "medium"), (method, recv))
                self.assertEqual(got(handler("  await %s.%s('SELECT 1');" % (recv, method),
                                             "import { %s } from './made-elsewhere';\n" % recv)), "sql:fixed")
            if tokens:
                self.assertEqual(got(handler("  await cache.%s('SELECT ' + req.body.a);" % method,
                                             "import { cache } from './made-elsewhere';\n")), "-", method)

    SQL = (
        ("pg: values beside the text", "  await pool.query('SELECT 1 WHERE a = $1', [req.body.a]);", "sql:bound"),
        ("pg: a callback is not a value", "  pool.query('SELECT ' + req.body.a, (err, r) => res.json(r));",
         "sql:request"),
        ("pg: fixed text and a callback", "  pool.query('SELECT 1', (err, r) => res.json(r));", "sql:fixed"),
        ("pg: the statement as an object", "  await pool.query({ text: 'SELECT ' + req.body.a, values: [] });",
         "sql:request"),
        ("pg: the statement as an object, bound",
         "  await pool.query({ text: 'SELECT 1 WHERE a = $1', values: [req.body.a] });", "sql:bound"),
        ("pg: a client from the pool", "  const c = await pool.connect();\n  await c.query('SELECT ' + req.body.a);",
         "sql:request"),
        ("the method under another name", "  const q = pool.query.bind(pool);\n  await q('SELECT ' + req.body.a);",
         "sql:request"),
        ("the method under another name, bound",
         "  const q = pool.query.bind(pool);\n  await q('SELECT $1', [req.body.a]);", "sql:bound"),
    )

    def test_sql_calls(self):
        for name, body, want in self.SQL:
            self.assertEqual(got(handler(body, PG)), want, name)

    P = "import { PrismaClient, Prisma } from '@prisma/client';\nconst prisma = new PrismaClient();\n"
    S = "import postgres from 'postgres';\nconst sql = postgres('x');\n"
    K = "import knex from 'knex';\nconst db = knex({});\n"
    T = "import { DataSource } from 'typeorm';\nconst ds = new DataSource({});\n"
    LIBS = (
        ("prisma tag binds its values", P, "  await prisma.$queryRaw`SELECT ${req.body.a}`;", "sql:bound"),
        # (a piece made where the tag takes it is part of that statement: one verdict, the tag's)
        ("prisma tag, raw text", P, "  await prisma.$queryRaw`SELECT ${Prisma.raw(req.body.a)}`;", "sql:request"),
        ("prisma tag, fixed raw text", P, "  await prisma.$queryRaw`SELECT ${Prisma.raw('a')}`;", "sql:fixed"),
        ("prisma tag, fixed raw text and a value", P,
         "  await prisma.$queryRaw`SELECT ${Prisma.raw('a')} WHERE b = ${req.body.b}`;", "sql:bound"),
        ("prisma tag, a fragment that binds", P,
         "  const w = Prisma.sql`a = ${req.body.a}`;\n  await prisma.$queryRaw`SELECT 1 WHERE ${w}`;", "sql:bound"),
        ("prisma tag, a fragment holding raw text", P,
         "  const w = Prisma.sql`a = ${Prisma.raw(req.body.a)}`;\n  await prisma.$queryRaw`SELECT 1 WHERE ${w}`;",
         "sql:request,sql:request"),      # (the tag that only makes a piece runs nothing: the raw text keeps its place)
        ("prisma tag on a client not seen being made", "",
         "  await this.prisma.$executeRaw`DELETE FROM t WHERE a = ${req.body.a}`;", "sql:bound"),
        ("prisma unsafe", P, "  await prisma.$queryRawUnsafe('SELECT ' + req.body.a);", "sql:request"),
        ("prisma unsafe, values beside", P, "  await prisma.$executeRawUnsafe('SELECT $1', req.body.a);", "sql:bound"),
        ("postgres.js tag binds", S, "  await sql`SELECT ${req.body.a}`;", "sql:bound"),
        ("postgres.js unsafe", S, "  await sql.unsafe('SELECT ' + req.body.a);", "sql:request"),
        ("postgres.js unsafe inside the tag", S, "  await sql`SELECT ${sql.unsafe(req.body.a)}`;", "sql:request"),
        ("postgres.js unsafe made first, then put in", S,
         "  const o = sql.unsafe(req.body.a);\n  await sql`SELECT ${o}`;", "sql:request,sql:request"),
        ("knex raw", K, "  await db.raw('SELECT ' + req.body.a);", "sql:request"),
        ("knex raw with bindings", K, "  await db.raw('SELECT ?', [req.body.a]);", "sql:bound"),
        ("knex builder: values are bound", K, "  await db('t').where('a', req.body.a).orderBy('a');", "-"),
        ("knex builder whereRaw", K, "  await db('t').where('a', 1).whereRaw('b = ' + req.body.b);", "sql:request"),
        ("knex builder orderByRaw", K, "  await db('t').select('a').orderByRaw(req.body.s);", "sql:request"),
        ("knex builder havingRaw fixed", K, "  await db('t').select('a').havingRaw('count(*) > 1');", "sql:fixed"),
        ("typeorm query", T, "  await ds.query('SELECT ' + req.body.a);", "sql:request"),
        ("typeorm manager query", T, "  await ds.manager.query('SELECT $1', [req.body.a]);", "sql:bound"),
        ("typeorm builder given text", T,
         "  await ds.createQueryBuilder().select('u').where(\"u.name = '\" + req.body.a + \"'\").getMany();",
         "sql:fixed,sql:request"),
        ("typeorm builder with named values", T,
         "  await ds.createQueryBuilder().where('u.name = :n', { n: req.body.a }).getMany();", "sql:bound"),
        ("typeorm builder from a repository not seen being made", "",
         "  await this.repo.createQueryBuilder('u').orderBy(req.body.s).getMany();", "sql:request"),
        ("better-sqlite3 prepare", "import Database from 'better-sqlite3';\nconst db = new Database('x');\n",
         "  db.prepare('SELECT ' + req.body.a).all();", "sql:request"),
        ("better-sqlite3 prepare, values at run", "import Database from 'better-sqlite3';\nconst db = new Database('x');\n",
         "  db.prepare('SELECT ?').all(req.body.a);", "sql:fixed"),
        ("sequelize replacements", "import { Sequelize } from 'sequelize';\nconst s = new Sequelize('x');\n",
         "  await s.query('SELECT :a', { replacements: { a: req.body.a } });", "sql:bound"),
        ("mysql2 execute", "import mysql from 'mysql2/promise';\nconst c = mysql.createPool({});\n",
         "  await c.execute('SELECT ' + req.body.a);", "sql:request"),
        ("mysql2 statement object", "import mysql from 'mysql2';\nconst c = mysql.createConnection({});\n",
         "  c.query({ sql: 'SELECT ' + req.body.a }, (e, r) => res.json(r));", "sql:request"),
    )

    # A raw-text escape's argument is text of the statement: the statement is "bound" only when every such
    # argument is proved fixed, and is otherwise what the argument is. (body, the tag's verdict)
    PR = "import { PrismaClient, Prisma } from '@prisma/client';\nconst prisma = new PrismaClient();\n"
    RAW = (
        ("fixed", "  await prisma.$queryRaw`SELECT * FROM ${Prisma.raw('t')} LIMIT ${req.body.n}`;", "bound"),
        ("the request's", "  await prisma.$queryRaw`SELECT * FROM ${Prisma.raw(req.body.t)} LIMIT 1`;", "request"),
        ("nothing known of it", "  await prisma.$queryRaw`SELECT * FROM ${Prisma.raw(process.env.T)} LIMIT 1`;", "unknown"),
        ("text joined from parts",
         "  const parts = ['DELETE FROM b WHERE n = \\'', req.body.n, '\\''];\n  const query = parts.join('');\n"
         "  await prisma.$queryRaw`${Prisma.raw(query)}`;", "request"),
        ("fixed text joined from parts",
         "  const parts = ['DELETE FROM b', 'WHERE n = 1'];\n  const query = parts.join(' ');\n"
         "  await prisma.$queryRaw`${Prisma.raw(query)}`;", "fixed"),
        ("a template around it", "  const t = `\"${req.body.c}\"`;\n"
                                 "  await prisma.$queryRaw`SELECT * FROM ${Prisma.raw(t)} LIMIT ${5}`;", "request"),
        ("a template around something unknown", "  const t = `\"${mystery()}\"`;\n"
                                                "  await prisma.$queryRaw`SELECT * FROM ${Prisma.raw(t)} LIMIT ${5}`;", "unknown"),
        ("checked against a fixed set", "  const c = req.body.c;\n  if (!OKSET.has(c)) return res.end();\n"
                                        "  await prisma.$queryRaw`SELECT * FROM t ORDER BY ${Prisma.raw(c)}`;", "sanitised"),
        ("a number", "  const n = Number(req.body.n);\n"
                     "  await prisma.$queryRaw`SELECT * FROM t LIMIT ${Prisma.raw(String(n))}`;", "sanitised"),
        ("one of two pieces", "  const s = req.body.o ? Prisma.raw(req.body.o) : Prisma.raw('id');\n"
                              "  await prisma.$queryRaw`SELECT * FROM t ORDER BY ${s}`;", "request"),
        ("one of two fixed pieces", "  const s = req.body.o ? Prisma.raw('name') : Prisma.raw('id');\n"
                                    "  await prisma.$queryRaw`SELECT * FROM t ORDER BY ${s} LIMIT ${req.body.n}`;", "bound"),
        ("a piece or plain text", "  const s = req.body.o ? Prisma.raw(req.body.o) : 'id';\n"
                                  "  await prisma.$queryRaw`SELECT * FROM t ORDER BY ${s}`;", "request"),
        ("a piece inside a piece", "  const w = Prisma.sql`a = ${Prisma.raw(req.body.a)}`;\n"
                                   "  await prisma.$queryRaw`SELECT 1 WHERE ${w}`;", "request"),
        ("an unknown piece inside a piece", "  const w = Prisma.sql`a = ${Prisma.raw(mystery())}`;\n"
                                            "  await prisma.$queryRaw`SELECT 1 WHERE ${w}`;", "unknown"),
        ("a piece that binds inside a piece", "  const w = Prisma.sql`a = ${req.body.a}`;\n"
                                              "  await prisma.$queryRaw`SELECT 1 WHERE ${w}`;", "bound"),
        ("pieces that bind, pushed and joined",
         "  const conds = [];\n  if (req.body.a) conds.push(Prisma.sql`a = ${req.body.a}`);\n"
         "  conds.push(Prisma.sql`b = ${req.body.b}`);\n"
         "  await prisma.$queryRaw`SELECT * FROM t WHERE ${Prisma.join(conds, ' AND ')}`;", "bound"),
        ("a raw piece pushed among them",
         "  const conds = [];\n  if (req.body.a) conds.push(Prisma.raw('a = ' + req.body.a));\n"
         "  conds.push(Prisma.sql`b = 1`);\n"
         "  await prisma.$queryRaw`SELECT * FROM t WHERE ${Prisma.join(conds, ' AND ')}`;", "request"),
        ("an unknown raw piece pushed", "  const conds = [];\n  conds.push(Prisma.raw(mystery()));\n"
                                        "  await prisma.$queryRaw`SELECT * FROM t WHERE ${Prisma.join(conds)}`;", "unknown"),
        ("plain values joined", "  const ids = [];\n  for (const i of req.body.ids) ids.push(i);\n"
                                "  await prisma.$queryRaw`SELECT * FROM t WHERE id IN (${Prisma.join(ids)})`;", "bound"),
        ("raw pieces in a list, joined", "  const cols = [Prisma.raw(req.body.c), Prisma.raw('id')];\n"
                                         "  await prisma.$queryRaw`SELECT ${Prisma.join(cols)} FROM t`;", "request"),
        ("what goes between the pieces", "  const conds = [Prisma.sql`a = 1`, Prisma.sql`b = 2`];\n"
                                         "  await prisma.$queryRaw`SELECT 1 WHERE ${Prisma.join(conds, req.body.op)}`;", "request"),
        ("through a helper", "  await prisma.$queryRaw`SELECT * FROM ${tbl(req.body.t)}`;", "request"),
        ("through a helper handed fixed text", "  await prisma.$queryRaw`SELECT * FROM ${tbl('users')} WHERE a = ${req.body.a}`;",
         "bound"),
        ("handed to the call that runs it", "  await prisma.$executeRaw(Prisma.raw('DELETE FROM t WHERE a = ' + req.body.a));",
         "request"),
        ("an unknown piece handed to the call", "  await prisma.$executeRaw(Prisma.raw(mystery()));", "unknown"),
        ("a binding piece handed to the call", "  await prisma.$executeRaw(Prisma.sql`DELETE FROM t WHERE a = ${req.body.a}`);",
         "bound"),
    )

    def test_a_raw_text_escape_is_text_of_the_statement(self):
        tail = "const tbl = (x) => Prisma.raw(x);\nconst OKSET = new Set(['a', 'b']);\n"
        for name, body, want in self.RAW:
            r = analyse_js(handler(body, self.PR) + tail, "x.ts")
            runs = [s for s in r.sinks if "$" in s.callee]
            self.assertEqual([s.verdict for s in runs], [want], name)
        # the same in a class of handlers, the field given its value by another method
        nest = ("import { Prisma } from '@prisma/client';\nimport { Controller, Get, Post, Body } from '@nestjs/common';\n"
                "@Controller('c')\nexport class C {\n  private tableRef = 'users';\n"
                "  constructor(private readonly prisma: PrismaService) {}\n%s"
                "  @Get()\n  list() { return this.prisma.$queryRaw<T[]>`SELECT * FROM ${Prisma.raw(this.tableRef)}`; }\n}\n")
        for setter, want in (("  @Post()\n  set(@Body() b: Dto) { this.tableRef = b.table; }\n", "request"), ("", "fixed")):
            r = analyse_js(nest % setter, "x.ts")
            self.assertEqual([s.verdict for s in r.sinks if "$" in s.callee], [want], setter)
        # the other libraries' escapes
        pg = "import postgres from 'postgres';\nconst sql = postgres('x');\n"
        kx = "import knex from 'knex';\nconst db = knex({});\n"
        for head, body, want in (
                (pg, "  await sql`SELECT ${sql.unsafe(mystery())}`;", ["unknown"]),
                (pg, "  await sql`SELECT ${sql.unsafe('a')} WHERE b = ${req.body.b}`;", ["bound"]),
                (pg, "  await sql`SELECT ${sql.unsafe('a')}`;", ["fixed"]),
                (pg, "  await sql`SELECT ${sql.unsafe(req.body.a)}`;", ["request"]),
                (pg, "  const w = sql`a = ${sql.unsafe(mystery())}`;\n  await sql`SELECT 1 WHERE ${w}`;",
                 ["unknown", "unknown"]),
                (kx, "  await db('t').select(db.raw(mystery()));", ["unknown"]),
                (kx, "  await db('t').select(db.raw(req.body.c));", ["request"]),
                (kx, "  await db('t').select(db.raw('count(*)')).where('a', req.body.a);", ["fixed"])):
            self.assertEqual([s.verdict for s in analyse_js(handler(body, head), "x.ts").sinks], want, body)

    # A tag that binds puts a piece of statement in as it stands, so a value is bound only when it is proven
    # to be no piece: (what stands before the handler, the handler's body, the verdict of each sink)
    LIBS2 = "import postgres from 'postgres';\nconst sql = postgres('x');\n" \
            "import { PrismaClient, Prisma } from '@prisma/client';\nconst db = new PrismaClient();\n"
    VALUES = (
        # proven plain: the request's own data, text and numbers made here, a parameter declared to be text
        ("", "  await sql`SELECT ${req.query.a}`;", ["bound"]),
        ("", "  await sql`SELECT ${Number(req.query.a)} ${1} ${'x'} ${`a${req.query.b}`}`;", ["bound"]),
        ("", "  const o = { a: req.query.a };\n  await sql`SELECT ${o.a} ${[1, 2]}`;", ["bound"]),
        ("async function f(id: string, n: number) { return sql`SELECT ${id} ${n}`; }\n", "", ["bound"]),
        ("async function f(id: string) { return db.$queryRaw`SELECT ${id}`; }\n", "", ["bound"]),
        # not proven: a name nothing is known of, what an unread call hands back, a parameter with no type or
        # one that may be a piece
        ("", "  await sql`SELECT ${thing}`;", ["unknown"]),
        ("", "  await sql`SELECT ${make()}`;", ["unknown"]),
        ("", "  await sql`SELECT ${make(req.query.a)}`;", ["unknown"]),
        ("", "  await db.$queryRaw`SELECT ${thing.id}`;", ["unknown"]),
        ("async function f(id) { return sql`SELECT ${id}`; }\n", "", ["unknown"]),
        ("async function f(id: Prisma.Sql) { return db.$queryRaw`SELECT ${id}`; }\n", "", ["unknown"]),
        ("async function f(id: any) { return db.$queryRaw`SELECT ${id}`; }\n", "", ["unknown"]),
        # a piece made earlier travels as a value: by a name, a name for that name, a record's member,
        # parentheses, one of two, a function that hands it back
        ("", "  const order = sql.unsafe(req.query.o);\n  await sql`SELECT 1 ORDER BY ${order}`;", ["request", "request"]),
        ("", "  const order = sql.unsafe('id');\n  await sql`SELECT 1 ORDER BY ${order}`;", ["fixed", "fixed"]),
        ("", "  const a = sql.unsafe(req.query.o);\n  const b = a;\n  const c = b;\n"
             "  await sql`SELECT 1 ORDER BY ${c}`;", ["request", "request"]),
        ("", "  const cfg = { order: sql.unsafe(req.query.o) };\n  await sql`SELECT 1 ORDER BY ${cfg.order}`;",
         ["request", "request"]),
        ("", "  const order = (sql.unsafe(req.query.o));\n  await sql`SELECT 1 ORDER BY ${(order)}`;",
         ["request", "request"]),
        ("", "  const order = sql.unsafe(mystery());\n  await sql`SELECT 1 ORDER BY ${flag ? order : sql.unsafe('id')}`;",
         ["unknown", "unknown"]),
        ("", "  await sql`SELECT 1 ORDER BY ${flag ? sql.unsafe('a') : sql.unsafe('b')}`;", ["fixed"]),
        ("const text = sql.unsafe;\nconst render = (v) => v;\n",
         "  await sql`SELECT 1 ORDER BY ${render(text(req.query.o))}`;", ["unknown", "request"]),   # (never bound)
        ("const text = sql.unsafe;\n", "  await sql`SELECT 1 ORDER BY ${text(req.query.o)}`;", ["request"]),
        ("const order = sql.unsafe(mystery());\nfunction rows() { return sql`SELECT 1 ORDER BY ${order}`; }\n", "",
         ["unknown", "unknown"]),
        # the member named in brackets by fixed text is the same member
        ("", "  await sql`SELECT ${sql[`unsafe`](req.query.a)}`;", ["request"]),
        ("", "  await sql`SELECT ${sql['unsafe'](req.query.a)}`;", ["request"]),
        ("", "  await sql['unsafe']('SELECT ' + req['query']['a']);", ["request"]),
        ("", "  await sql[`unsafe`]('SELECT $1', [req.query.a]);", ["bound"]),
        ("", "  await db[`$queryRawUnsafe`]('SELECT ' + req.query.a);", ["request"]),
    )

    def test_a_value_in_a_tag_is_bound_only_when_it_is_proven_to_be_no_piece(self):
        for head, body, want in self.VALUES:
            code = self.LIBS2 + head + (handler(body) if body else "")
            r = analyse_js(code, "x.ts")
            self.assertTrue(r.analysed, r.reason)
            self.assertEqual([s.verdict for s in r.sinks], want, head + body)
            self.assertTrue(all(s.confidence == "high" for s in r.sinks), body)

    # A member of a library's object that the file stores to is no longer the library's: what was "bound" or
    # "sanitised" by its doing is not known. (what stands before the handler, the verdict)
    BODY = "  await db.$queryRaw`SELECT ${req.query.a}`;"
    STORES = (
        ("", "bound"),
        ("db.$queryRaw &&= (s, x) => run(s[0] + x + s[1]);\n", "unknown"),
        ("db.$queryRaw = other;\n", "unknown"),
        ("db.$queryRaw ||= other;\n", "unknown"),
        ("db['$queryRaw'] = other;\n", "unknown"),
        ("const d2 = db;\nd2.$queryRaw = other;\n", "unknown"),
        ("Object.assign(db, extra);\n", "unknown"),
        ("Object.assign(db, { $queryRaw: other });\n", "unknown"),
        ("Object.defineProperty(db, '$queryRaw', { value: other });\n", "unknown"),
        ("Reflect.set(db, '$queryRaw', other);\n", "unknown"),
        ("Object.setPrototypeOf(db, other);\n", "unknown"),
        ("PrismaClient.prototype.$queryRaw = other;\n", "unknown"),
        ("function later() { db.$queryRaw = other; }\n", "unknown"),
        # another member, another object, the file's own things
        ("db.other = 1;\n", "bound"),
        # a property defined on anything but the module's exports makes the file one whose
        # members may be anything: no proof is kept
        ("Object.defineProperty(db, 'other', { value: 1 });\n", "unknown"),
        ("Object.assign(state, extra);\n", "bound"),
        ("class R { constructor() { this.$queryRaw = 1; } }\n", "bound"),
        ("exports.$queryRaw = (a) => a;\nmodule.exports.$queryRaw = (a) => a;\n", "bound"),
        # an object nothing is known of may be the client
        ("other.$queryRaw = f;\n", "unknown"),
    )

    def test_a_member_the_file_stores_to_is_no_longer_the_librarys(self):
        for head, want in self.STORES:
            for code in (self.LIBS2 + head + handler(self.BODY), self.LIBS2 + handler(self.BODY) + head):
                self.assertEqual([s.verdict for s in analyse_js(code, "x.ts").sinks], [want], head)
        pool = "pool.query = wrap(pool.query);\n"
        for body, plain, stored in (("  await pool.query('SELECT $1', [req.query.a]);", "bound", "unknown"),
                                    ("  await pool.query('SELECT ' + req.query.a);", "request", "request"),
                                    ("  await pool.query('SELECT 1');", "fixed", "fixed")):
            self.assertEqual(got(PG + handler(body)), "sql:" + plain, body)
            self.assertEqual(got(PG + pool + handler(body)), "sql:" + stored, body)
        # a client given another value is read as what it then is: no longer known for the library's
        code = "let c = new Pool();\nc = make();\n" + handler("  await c.query('SELECT $1', [req.query.a]);")
        self.assertFalse([s for s in analyse_js(PG + code, "x.ts").sinks if s.confidence == "high"])

    def test_the_text_argument_has_its_own_span_and_a_proof_says_where_the_text_was_built(self):
        code = ("const mysql = require('mysql2');\nconst db = mysql.createPool({});\n"
                "const express = require('express');\nconst app = express();\n"
                "app.get('/p', (req, res) => {\n"
                "  const id = String(req.query.id);\n"
                "  const text = \"SELECT * FROM t WHERE\" +\n"
                "     \" id = ?\";\n"
                "  db.query(text, [id], (err, rows) => {\n"
                "    legacy.run(\"UPDATE t SET n = '\" + rows[0].name + \"'\");\n"
                "    db.query(\"DELETE FROM t WHERE n = '\" + rows[0].name + \"'\");\n"
                "  });\n"
                "  db.query(\n    'SELECT 1',\n    () => {});\n"
                "});\n")
        r = analyse_js(code, "x.js")
        rows = [(s.line, s.end_line, s.text_line, s.text_end_line, s.verdict) for s in r.sinks]
        # the whole call runs to the end of the function handed to it; its text argument is one line
        self.assertEqual(rows, [(9, 12, 9, 9, "bound"), (11, 11, 11, 11, "unknown"), (13, 15, 14, 14, "fixed")])
        # the bound call names the lines of the expression that built its text
        self.assertEqual([ln for ln, _text in r.sinks[0].trace], [7, 9])
        # the calls inside the function handed over are judged for themselves: a sink, and a build of text
        self.assertEqual([(b.line, b.verdict) for b in r.builds], [(7, "fixed"), (10, "unknown"), (11, "unknown")])
        d = r.as_dict()["sinks"][0]
        self.assertEqual((d["text_line"], d["text_end_line"]), (9, 9))
        tag = analyse_js("import postgres from 'postgres';\nconst sql = postgres('x');\n"
                         "const rows = await sql<Row[]>`\n  SELECT 1\n  WHERE a = ${1}\n`;\n", "x.ts").sinks[0]
        self.assertEqual((tag.line, tag.end_line, tag.text_line, tag.text_end_line), (3, 6, 3, 6))

    def test_libraries(self):
        for name, head, body, want in self.LIBS:
            self.assertEqual(got(handler(body, head)), want, name)

    CP = "import { exec, execSync, spawn, spawnSync, execFile, execFileSync, fork } from 'child_process';\n"
    COMMANDS = (
        ("exec is a shell", "  exec('ls ' + req.body.d);", "command:request"),
        ("exec fixed", "  exec('ls -l');", "command:fixed"),
        ("execSync template", "  execSync(`ls ${req.body.d}`);", "command:request"),
        ("spawn: an argument list is bound", "  spawn('ls', ['-l', req.body.d]);", "command:bound"),
        ("spawn: the program is the request's", "  spawn(req.body.p, ['-l']);", "command:request"),
        ("spawn with a shell", "  spawn('ls ' + req.body.d, { shell: true });", "command:request"),
        ("spawn with a shell, argument list", "  spawn('ls', [req.body.d], { shell: true });", "command:request"),
        ("spawn, shell false", "  spawn('ls', [req.body.d], { shell: false });", "command:bound"),
        ("spawn, other options", "  spawn('ls', [req.body.d], { cwd: '/tmp' });", "command:bound"),
        ("spawn a shell with its code option", "  spawn('sh', ['-c', 'ls ' + req.body.d]);", "command:request"),
        ("spawn an interpreter with its code option", "  spawnSync('node', ['-e', req.body.code]);",
         "command:request"),
        # (a script file is code the reading does not see: not known, see SHELL TEXT)
        ("spawn an interpreter with a fixed script", "  spawnSync('node', ['run.js', req.body.a]);", "command:unknown"),
        # git reads options among its arguments: a value with no "--" before it may be `--output=...`
        ("execFile", "  execFile('git', ['log', req.body.ref]);", "command:request"),
        ("execFile after --", "  execFile('git', ['log', '--', req.body.ref]);", "command:bound"),
        ("execFileSync of a shell", "  execFileSync('bash', ['-c', req.body.c]);", "command:request"),
        ("fork", "  fork(req.body.m);", "command:request"),
        ("promisify", "  const run = promisify(exec);\n  await run('ls ' + req.body.d);", "command:request"),
        ("promisify fixed", "  const run = promisify(exec);\n  await run('ls');", "command:fixed"),
    )

    def test_commands(self):
        for name, body, want in self.COMMANDS:
            self.assertEqual(got(handler(body, self.CP + "import { promisify } from 'util';\n")), want, name)
        self.assertEqual(got(handler("  cp.exec('ls ' + req.body.d);", "const cp = require('node:child_process');\n")),
                         "command:request")
        self.assertEqual(got(handler("  require('child_process').execSync('ls ' + req.body.d);")), "command:request")

    CODE = (
        ("eval", "  eval(req.body.e);", "code:request"),
        ("eval fixed", "  eval('1 + 1');", "code:fixed"),
        ("new Function: the body", "  new Function('a', 'return ' + req.body.e);", "code:request"),
        ("new Function: a parameter's name", "  new Function(req.body.p, 'return 1');", "code:request"),
        ("Function fixed", "  new Function('a', 'return a');", "code:fixed"),
        ("vm.runInNewContext", "  vm.runInNewContext(req.body.e, {});", "code:request"),
        ("vm.runInThisContext fixed", "  vm.runInThisContext('1');", "code:fixed"),
        ("vm.Script", "  new vm.Script('x = ' + req.body.e);", "code:request"),
        ("setTimeout with text", "  setTimeout('go(' + req.body.e + ')', 10);", "code:request"),
        ("setTimeout with a function", "  setTimeout(() => res.send(req.body.e), 10);", "-"),
    )

    def test_code(self):
        for name, body, want in self.CODE:
            self.assertEqual(got(handler(body, "import vm from 'vm';\n")), want, name)

    def test_names_stay_resolved_beside_a_direct_eval(self):
        # the tree would leave every name of the function unbound; the reading asks for them as written
        self.assertEqual(got(handler("  const e = req.body.e;\n  res.send(eval(e));")), "code:request")
        self.assertEqual(got(handler("  eval('1');\n  pool.query('SELECT ' + req.body.a);", PG)),
                         "code:fixed,sql:request")


# ---- sanitisers ------------------------------------------------------------------------------------------------

class Sanitisers(unittest.TestCase):
    def test_every_sanitiser_function(self):
        for ref in sorted(JS_TABLES["SANITISERS"]):
            kinds = JS_TABLES["SANITISERS"][ref]
            if ref.startswith("globalThis."):
                head, call = "", ref[len("globalThis."):]
            elif "." in ref:
                mod, _, name = ref.partition(".")
                head, call = "import { %s } from '%s';\n" % (name, mod), name
            else:
                head, call = "import f from '%s';\n" % ref, "f"
            if "sql" in kinds:
                # (a driver's quoting, in its own dialect, of text)
                sink = MY if "my" in kinds else PG
                self.assertEqual(got(handler("  await pool.query('SELECT ' + %s(String(req.body.a)));" % call,
                                             sink + head)), "sql:sanitised", ref)
                if "my" in kinds:
                    self.assertEqual(got(handler("  await pool.query('SELECT ' + %s(String(req.body.a)));" % call,
                                                 PG + head)), "sql:request", ref)
            else:
                self.assertEqual(got(handler("  await pool.query('SELECT ' + %s(req.body.a));" % call, PG + head)),
                                 "sql:request", ref)
            # the twin: the same call beside the request's text itself
            self.assertEqual(got(handler("  await pool.query('SELECT ' + %s(req.body.a) + req.body.b);" % call,
                                         PG + head)), "sql:request", ref)

    OK = "const OK = ['id', 'name'];\nconst SET = new Set(['id', 'name']);\nconst COLS = { id: 'id', name: 'n' };\n"
    CASES = (
        ("Number", "  const n = Number(req.query.n);\n  await pool.query('SELECT ' + n);", "sql:sanitised"),
        ("parseInt with a check that returns",
         "  const n = parseInt(req.query.n, 10);\n  if (Number.isNaN(n)) return res.end();\n"
         "  await pool.query('SELECT ' + n);", "sql:sanitised"),
        ("the text itself after its number was checked",
         "  const n = parseInt(req.query.n, 10);\n  if (Number.isNaN(n)) return res.end();\n"
         "  await pool.query('SELECT ' + req.query.n);", "sql:request"),
        # (the global isNaN tests Number(n), not n: "", " 5", "\\n5", "0x1F" and "1e3" pass as they are)
        ("isNaN that returns", "  const n = req.query.n;\n  if (isNaN(n)) return res.end();\n"
                               "  await pool.query('SELECT ' + n);", "sql:request"),
        ("isNaN that does not return", "  const n = req.query.n;\n  if (isNaN(n)) console.log('bad');\n"
                                       "  await pool.query('SELECT ' + n);", "sql:request"),
        ("Number.isInteger that throws", "  const n = req.body.n;\n  if (!Number.isInteger(n)) throw new Error('x');\n"
                                         "  await pool.query('SELECT ' + n);", "sql:sanitised"),
        ("Number.isInteger on one path only", "  const n = req.body.n;\n  if (Number.isInteger(n)) console.log(n);\n"
                                              "  await pool.query('SELECT ' + n);", "sql:request"),
        ("typeof number", "  const n = req.body.n;\n  if (typeof n !== 'number') return res.end();\n"
                          "  await pool.query('SELECT ' + n);", "sql:sanitised"),
        ("typeof string proves nothing", "  const n = req.body.n;\n  if (typeof n !== 'string') return res.end();\n"
                                         "  await pool.query('SELECT ' + n);", "sql:request"),
        ("arithmetic gives a number", "  const n = req.query.n * 1;\n  await pool.query('SELECT ' + n);",
         "sql:sanitised"),
        ("plus does not", "  const n = req.query.n + 1;\n  await pool.query('SELECT ' + n);", "sql:request"),
        ("unary plus", "  await pool.query('SELECT ' + (+req.query.n));", "sql:sanitised"),
        # (J-020) of what the request handed over, `length` is a key it chose; of text it is a count
        ("a count", "  await pool.query('SELECT ' + String(req.query.n).length);", "sql:sanitised"),
        ("a key named length", "  await pool.query('SELECT ' + req.query.n.length);", "sql:request"),
        ("a key named size", "  await pool.query('SELECT ' + req.query.size);", "sql:request"),
        ("membership in an array that returns",
         "  const s = req.query.s;\n  if (!OK.includes(s)) return res.end();\n  await pool.query('SELECT ' + s);",
         "sql:sanitised"),
        ("membership tested and not acted on",
         "  const s = req.query.s;\n  if (!OK.includes(s)) console.log(s);\n  await pool.query('SELECT ' + s);",
         "sql:request"),
        ("membership of another value",
         "  const s = req.query.s;\n  if (!OK.includes(req.query.t)) return res.end();\n"
         "  await pool.query('SELECT ' + s);", "sql:request"),
        ("membership in a list the request filled",
         "  const s = req.query.s;\n  const mine = [req.query.a];\n  if (!mine.includes(s)) return res.end();\n"
         "  await pool.query('SELECT ' + s);", "sql:request"),
        ("membership in a Set", "  const s = req.query.s;\n  if (!SET.has(s)) throw new Error('x');\n"
                                "  await pool.query('SELECT ' + s);", "sql:sanitised"),
        ("membership by ternary", "  const s = OK.includes(req.query.s) ? req.query.s : 'id';\n"
                                  "  await pool.query('SELECT ' + s);", "sql:sanitised"),
        ("ternary the wrong way round", "  const s = OK.includes(req.query.s) ? 'id' : req.query.s;\n"
                                        "  await pool.query('SELECT ' + s);", "sql:request"),
        ("a key of a fixed object", "  const s = req.query.s;\n  if (!(s in COLS)) return res.end();\n"
                                    "  await pool.query('SELECT ' + s);", "sql:unknown"),
        ("looked up in a fixed object", "  const s = COLS[req.query.s] ?? 'id';\n  await pool.query('SELECT ' + s);",
         "sql:unknown"),
        ("looked up, with the request as the default", "  const s = COLS[req.query.s] ?? req.query.s;\n"
                                                       "  await pool.query('SELECT ' + s);", "sql:request"),
        ("a whole-text pattern that returns",
         "  const s = req.query.s;\n  if (!/^[a-z_]+$/.test(s)) return res.end();\n  await pool.query('SELECT ' + s);",
         "sql:sanitised"),
        ("a pattern with \\w", "  const s = req.query.s;\n  if (!/^\\w+$/.test(s)) return res.end();\n"
                               "  await pool.query('SELECT ' + s);", "sql:sanitised"),
        ("a pattern not tied to both ends",
         "  const s = req.query.s;\n  if (!/^[a-z_]+/.test(s)) return res.end();\n  await pool.query('SELECT ' + s);",
         "sql:request"),
        ("a pattern with an alternative",
         "  const s = req.query.s;\n  if (!/^[a-z]+$|x/.test(s)) return res.end();\n  await pool.query('SELECT ' + s);",
         "sql:request"),
        ("a pattern that matches line by line",
         "  const s = req.query.s;\n  if (!/^[a-z]+$/m.test(s)) return res.end();\n  await pool.query('SELECT ' + s);",
         "sql:request"),
        ("a pattern that lets a quote through",
         "  const s = req.query.s;\n  if (!/^[a-z' ]+$/.test(s)) return res.end();\n  await pool.query('SELECT ' + s);",
         "sql:request"),
        ("a pattern tested on some paths only",
         "  const s = req.query.s;\n  if (req.query.strict) { if (!/^[a-z]+$/.test(s)) return res.end(); }\n"
         "  await pool.query('SELECT ' + s);", "sql:request"),
        ("a test this file wrote", "  const s = req.query.s;\n  if (!isCol(s)) return res.end();\n"
                                   "  await pool.query('SELECT ' + s);", "sql:sanitised"),
        ("koa: throw ends the path", None, "sql:sanitised"),
        ("a switch that picks fixed text",
         "  let c;\n  switch (req.query.s) {\n    case 'a': c = 'x'; break;\n    case 'b': c = 'y'; break;\n"
         "    default: c = 'id';\n  }\n  await pool.query('SELECT ' + c);", "sql:fixed"),
        ("a switch whose default lets it through",
         "  let c;\n  switch (req.query.s) {\n    case 'a': c = 'x'; break;\n    default: c = req.query.s;\n  }\n"
         "  await pool.query('SELECT ' + c);", "sql:request"),
        ("a switch arm that falls through",
         "  let c = req.query.s;\n  switch (req.query.k) {\n    case 'a': c = 'x';\n    case 'b': break;\n"
         "    default: c = 'id';\n  }\n  await pool.query('SELECT ' + c);", "sql:request"),
    )

    def test_checks(self):
        for name, body, want in self.CASES:
            if body is None:
                code = ("import Router from '@koa/router';\nconst router = new Router();\n" + PG + self.OK
                        + "router.get('/p', async (ctx) => {\n  const s = ctx.query.s;\n"
                          "  if (!SET.has(s)) { ctx.throw(400, 'bad'); }\n  await pool.query('SELECT ' + s);\n});")
            else:
                code = handler(body, PG + self.OK + "const isCol = (v) => OK.includes(v);\n")
            self.assertEqual(got(code), want, name)

    def test_driver_quoting(self):
        head = "import mysql from 'mysql2';\nconst c = mysql.createConnection({});\n"
        self.assertEqual(got(handler("  c.query('SELECT ' + c.escape(String(req.body.a)));", head)), "sql:sanitised")
        self.assertEqual(got(handler("  c.query('SELECT ' + c.escape(String(req.body.a)) + req.body.b);", head)),
                         "sql:request")
        self.assertEqual(got(handler("  c.query('SELECT ' + mysql.escape(`${req.body.a}`));", head)), "sql:sanitised")
        # a JSON body may hand over an object, which the driver writes as `key` = value pairs
        self.assertEqual(got(handler("  c.query('SELECT ' + c.escape(req.body.a));", head)), "sql:unknown")
        # the driver's quotes end a literal the value is put inside of (J-021); another dialect's quoting (J-022)
        self.assertEqual(got(handler("  c.query(\"SELECT 'a\" + c.escape(String(req.body.a)) + \"'\");", head)),
                         "sql:request")
        self.assertEqual(got(handler("  c.query(`SELECT \\`${mysql.escapeId(String(req.body.a))}\\``);", head)),
                         "sql:request")
        self.assertEqual(got(handler("  await pool.query('SELECT ' + mysql.escape(String(req.body.a)));",
                                     PG + head)), "sql:request")
        self.assertEqual(got(handler("  await pool.query('SELECT $$' + pool.escapeLiteral(req.body.a) + '$$');",
                                     PG + head)), "sql:request")
        self.assertEqual(got(handler("  await pool.query(`SELECT a FROM t WHERE b = ${pool.escapeLiteral(req.body.a)}`);",
                                     PG + head)), "sql:sanitised")
        self.assertEqual(got(handler("  const w = 'a = ' + pool.escapeLiteral(req.body.a) + ' AND b = ';\n"
                                     "  await pool.query('SELECT 1 WHERE ' + w + pool.escapeLiteral(req.body.b));",
                                     PG + head)), "sql:sanitised")
        self.assertEqual(got(handler("  const w = 'a = ' + pool.escapeLiteral(req.body.a) + \" AND b = '\";\n"
                                     "  await pool.query('SELECT 1 WHERE ' + w + pool.escapeLiteral(req.body.b));",
                                     PG + head)), "sql:request")
        # quoting for SQL is not quoting for a shell
        self.assertEqual(got(handler("  exec('ls ' + mysql.escape(req.body.a));",
                                     head + "import { exec } from 'child_process';\n")), "command:request")


# ---- how values travel -----------------------------------------------------------------------------------------
# Each shape with the case a wrong model would call fixed or bound.

class Shapes(unittest.TestCase):
    CASES = (
        # template literals and tags
        ("template literal", "  await pool.query(`SELECT ${req.body.a}`);", "sql:request"),
        ("template literal, fixed parts only", "  const t = 'users';\n  await pool.query(`SELECT * FROM ${t}`);",
         "sql:fixed"),
        ("a template inside a template", "  const w = `a = '${req.body.a}'`;\n  await pool.query(`SELECT 1 WHERE ${w}`);",
         "sql:request"),
        ("a tag that pastes", "  await pool.query(String.raw`SELECT ${req.body.a}`);", "sql:request"),
        ("a tag nothing is known of", "  await pool.query(mystery`SELECT ${req.body.a}`);", "sql:request"),
        ("a tag of this file that pastes",
         "  const t = (parts, ...vals) => parts[0] + vals[0];\n  await pool.query(t`SELECT ${req.body.a}`);",
         "sql:request"),
        # + and the arithmetic operators
        ("a number plus text is text", "  await pool.query('SELECT ' + (1 + req.body.a));", "sql:request"),
        ("text plus a number", "  await pool.query('SELECT ' + 1 + req.body.a);", "sql:request"),
        ("minus makes a number", "  await pool.query('SELECT ' + (req.body.a - 0));", "sql:sanitised"),
        ("+= builds text", "  let q = 'SELECT ';\n  q += req.body.a;\n  await pool.query(q);", "sql:request"),
        ("+= of fixed text", "  let q = 'SELECT ';\n  q += 'a';\n  await pool.query(q);", "sql:fixed"),
        # defaults
        ("|| keeps the value", "  const s = req.body.s || 'id';\n  await pool.query('SELECT ' + s);", "sql:request"),
        ("?? keeps the value", "  const s = req.body.s ?? 'id';\n  await pool.query('SELECT ' + s);", "sql:request"),
        ("|| between fixed texts", "  const s = process.env.COL || 'id';\n  await pool.query('SELECT ' + s);",
         "sql:unknown"),
        ("the default is the request's", "  const s = undefined ?? req.body.s;\n  await pool.query('SELECT ' + s);",
         "sql:request"),
        ("&& hands on its right side", "  const s = req.body.ok && req.body.s;\n  await pool.query('SELECT ' + s);",
         "sql:request"),
        # destructuring
        ("destructuring", "  const { a } = req.body;\n  await pool.query('SELECT ' + a);", "sql:request"),
        ("destructuring with a default", "  const { a = 'id' } = req.body;\n  await pool.query('SELECT ' + a);",
         "sql:request"),
        ("destructuring renamed", "  const { a: col = 'id' } = req.body;\n  await pool.query('SELECT ' + col);",
         "sql:request"),
        ("a default that is the request's", "  const { a = req.body.z } = {};\n  await pool.query('SELECT ' + a);",
         "sql:request"),
        ("an array taken apart", "  const [a, b] = [req.body.a, 'x'];\n  await pool.query('SELECT ' + a);",
         "sql:request"),
        ("an array taken apart: its fixed place", "  const [a, b] = [req.body.a, 'x'];\n  await pool.query('SELECT ' + b);",
         "sql:fixed"),
        ("the rest of an object", "  const { a, ...rest } = req.body;\n  await pool.query('SELECT ' + rest.b);",
         "sql:request"),
        ("nested", "  const { user: { name } } = req.body;\n  await pool.query('SELECT ' + name);", "sql:request"),
        # object spread
        ("spread", "  const o = { ...req.body, n: 1 };\n  await pool.query('SELECT ' + o.s);", "sql:request"),
        ("spread, a key written after it", "  const o = { ...req.body, s: 'id' };\n  await pool.query('SELECT ' + o.s);",
         "sql:request"),
        ("a fixed object's member", "  const o = { s: 'id', t: req.body.t };\n  await pool.query('SELECT ' + o.s);",
         "sql:fixed"),
        ("a fixed object's other member", "  const o = { s: 'id', t: req.body.t };\n  await pool.query('SELECT ' + o.t);",
         "sql:request"),
        ("a member stored later", "  const o = { s: 'id' };\n  o.s = req.body.s;\n  await pool.query('SELECT ' + o.s);",
         "sql:request"),
        ("an object filled member by member", "  const w = {};\n  w.a = 'x';\n  w.b = 'y';\n"
                                              "  await pool.query('SELECT ' + w.a + w.b);", "sql:fixed"),
        ("an object filled member by member, one from the request",
         "  const w = {};\n  w.a = 'x';\n  w.b = req.body.b;\n  await pool.query('SELECT ' + w.a + w.b);", "sql:request"),
        ("a member stored under a condition", "  const o = { s: 'id' };\n  if (req.body.x) { o.s = req.body.s; }\n"
                                              "  await pool.query('SELECT ' + o.s);", "sql:request"),
        ("stored through another name for the object", "  const o = { s: 'id' };\n  const p = o;\n  p.s = req.body.s;\n"
                                                       "  await pool.query('SELECT ' + o.s);", "sql:request"),
        ("an object handed to something unknown", "  const o = { s: 'id' };\n  fill(o, req.body);\n"
                                                  "  await pool.query('SELECT ' + o.s);", "sql:unknown"),
        ("a method of unknown effect called on it", "  const o = { s: 'id' };\n  o.update(req.body);\n"
                                                    "  await pool.query('SELECT ' + o.s);", "sql:unknown"),
        ("all the object's values", "  const o = { s: 'id' };\n  o.t = req.body.t;\n"
                                    "  await pool.query('SELECT ' + Object.values(o).join(','));", "sql:request"),
        # a switch
        ("a switch that builds text from the request",
         "  let e;\n  switch (req.body.k) {\n    case 'a':\n      e = `f('${req.body.r}')`;\n      break;\n"
         "    default:\n      e = 'd';\n      break;\n  }\n  await pool.query(e);", "sql:request"),
        ("a switch with fixed text in every arm",
         "  let e;\n  switch (req.body.k) {\n    case 'a':\n      e = 'x';\n      break;\n"
         "    default:\n      e = 'd';\n      break;\n  }\n  await pool.query(e);", "sql:fixed"),
        # rest parameters
        ("a rest parameter pasted in", "  await rest('SELECT ', req.body.a);", "sql:request"),
        ("a rest parameter handed over as values", "  await vals('SELECT $1', req.body.a);", "sql:bound"),
        # closures and hoisting
        ("a closure reads the request", "  const s = req.body.s;\n  const run = () => pool.query('SELECT ' + s);\n  run();",
         "sql:request"),
        ("a closure, the variable given its value later",
         "  let s = 'id';\n  const run = () => pool.query('SELECT ' + s);\n  s = req.body.s;\n  run();", "sql:request"),
        ("a closure over fixed text", "  const s = 'id';\n  const run = () => pool.query('SELECT ' + s);\n  run();",
         "sql:fixed"),
        ("a function called at once", "  (async () => { await pool.query('SELECT ' + req.body.a); })();",
         "sql:request"),
        # callbacks and promises
        ("then", "  load(req.body.a).then((v) => pool.query('SELECT ' + v));", "sql:request"),
        ("then, through an async function of this file", "  ident(req.body.a).then((v) => pool.query('SELECT ' + v));",
         "sql:request"),
        ("await of an async function of this file", "  const v = await ident(req.body.a);\n  pool.query('SELECT ' + v);",
         "sql:request"),
        ("await of one that returns fixed text", "  const v = await fixedText(req.body.a);\n  pool.query('SELECT ' + v);",
         "sql:fixed"),
        ("forEach", "  [req.body.a, 'x'].forEach((v) => { pool.query('SELECT ' + v); });", "sql:request"),
        ("map then join", "  const l = req.body.ids.map((i) => `'${i}'`).join(',');\n  pool.query(`SELECT (${l})`);",
         "sql:request"),
        # how many marks there are is the request's choice: the text is not fixed, but every
        # character of it is proved
        ("placeholders by map and join",
         "  const ids = req.body.ids;\n  const marks = ids.map(() => '?').join(',');\n"
         "  pool.query(`SELECT 1 WHERE a IN (${marks})`, ids);", "sql:sanitised"),
        ("a callback's own parameter is not known", "  load((err, data) => { pool.query('SELECT ' + data); });",
         "sql:unknown"),
        ("reduce", "  const q = req.body.parts.reduce((acc, p) => acc + ' AND ' + p, 'SELECT 1');\n  pool.query(q);",
         "sql:request"),
        ("join of pushed parts", "  const parts = ['SELECT 1'];\n  if (req.body.s) parts.push('ORDER BY ' + req.body.s);\n"
                                 "  pool.query(parts.join(' '));", "sql:request"),
        ("join of fixed parts", "  const parts = ['SELECT 1'];\n  if (req.body.s) parts.push('ORDER BY id');\n"
                                "  pool.query(parts.join(' '));", "sql:fixed"),
        # helpers
        ("a hoisted function, called before it is written", "  await later(req.body.a);", "sql:request"),
        ("a hoisted function handed fixed text", "  await later('id');", "sql:fixed"),
        ("an arrow helper", "  await arrow(req.body.a);", "sql:request"),
        ("an arrow helper handed fixed text", "  await arrow('id');", "sql:fixed"),
        ("a parameter with a default", "  await dflt();", "sql:fixed"),
        ("an options object taken apart by the helper", "  await opts({ col: req.body.c, n: 1 });", "sql:request"),
    )
    HELPERS = (("ident", "async function ident(x) { return x; }\n"),
               ("fixedText", "async function fixedText(x) { return 'id'; }\n"),
               ("later", "function later(c) { return pool.query('SELECT ' + c); }\n"),
               ("arrow", "const arrow = async (c) => pool.query(`SELECT ${c}`);\n"),
               ("dflt", "function dflt(c = 'id') { return pool.query('SELECT ' + c); }\n"),
               ("opts", "function opts({ col, n }) { return pool.query('SELECT ' + col); }\n"),
               ("rest", "function rest(q, ...more) { return pool.query(q + more.join(',')); }\n"),
               ("vals", "function vals(q, ...more) { return pool.query(q, more); }\n"))

    @classmethod
    def whole(cls, body):
        # the helpers a case calls are written after the handler: declarations are hoisted
        return handler(body, PG) + "".join(text for name, text in cls.HELPERS if name + "(" in body)

    def test_shapes(self):
        seen = set()
        for name, body, want in self.CASES:
            self.assertNotIn(name, seen)
            seen.add(name)
            self.assertEqual(got(self.whole(body)), want, name)

    CLASSES = (
        ("a field with fixed text",
         "class S {\n  table = 'users';\n  find(c) { return pool.query(`SELECT 1 FROM ${this.table}`); }\n}\n"
         "const s = new S();\napp.get('/p', (req, res) => { s.find(req.query.c); });", "sql:fixed"),
        ("a field a method stores the request into",
         "class S {\n  table = 'users';\n  set(t) { this.table = t; }\n"
         "  find() { return pool.query(`SELECT 1 FROM ${this.table}`); }\n}\n"
         "const s = new S();\napp.get('/p', (req, res) => { s.set(req.query.t); s.find(); });", "sql:request"),
        ("a field from the constructor",
         "class S {\n  constructor(t) { this.table = t; }\n  find() { return pool.query(`SELECT 1 FROM ${this.table}`); }\n}\n"
         "app.get('/p', (req, res) => { new S(req.query.t).find(); });", "sql:request"),
        ("the same with fixed text",
         "class S {\n  constructor(t) { this.table = t; }\n  find() { return pool.query(`SELECT 1 FROM ${this.table}`); }\n}\n"
         "app.get('/p', (req, res) => { new S('users').find(); });", "sql:fixed"),
        ("a constructor parameter property",
         "class S {\n  constructor(private table: string) {}\n"
         "  find() { return pool.query(`SELECT 1 FROM ${this.table}`); }\n}\n"
         "app.get('/p', (req, res) => { new S(req.query.t).find(); });", "sql:request"),
        ("a method's parameter",
         "class S {\n  find(c) { return pool.query('SELECT ' + c); }\n}\nconst s = new S();\n"
         "app.get('/p', (req, res) => { s.find(req.query.c); });", "sql:request"),
        ("this.method()",
         "class S {\n  run(q) { return pool.query(q); }\n  find(c) { return this.run('SELECT ' + c); }\n}\n"
         "const s = new S();\napp.get('/p', (req, res) => { s.find(req.query.c); });", "sql:request"),
        ("a getter",
         "class S {\n  constructor(t) { this.t = t; }\n  get sql() { return 'SELECT 1 FROM ' + this.t; }\n"
         "  run() { return pool.query(this.sql); }\n}\napp.get('/p', (req, res) => { new S(req.query.t).run(); });",
         "sql:request"),
        ("a field holding an arrow function, registered as the handler",
         "class C {\n  table = 'users';\n  list = async (req, res) => {\n"
         "    res.json(await pool.query(`SELECT 1 FROM ${this.table} ORDER BY ${req.query.s}`));\n  };\n}\n"
         "const c = new C();\napp.get('/p', c.list);", "sql:request"),
        ("the pool as a field", "class R {\n  db = new Pool();\n  find(c) { return this.db.query('SELECT ' + c); }\n}\n"
                                "const r = new R();\napp.get('/p', (req, res) => { r.find(req.query.c); });", "sql:request"),
        ("the pool handed to the constructor, by its declared type",
         "class R {\n  constructor(private readonly db: Pool) {}\n"
         "  find(c) { return this.db.query('SELECT ' + c); }\n}\n"
         "export function make(db) { const r = new R(db); app.get('/p', (req, res) => { r.find(req.query.c); }); }",
         "sql:request"),
        ("a class above", "class Base {\n  run(q) { return pool.query(q); }\n}\n"
                          "class S extends Base {\n  find(c) { return this.run('SELECT ' + c); }\n}\n"
                          "const s = new S();\napp.get('/p', (req, res) => { s.find(req.query.c); });", "sql:request"),
        ("super(...) stores the field",
         "class Base {\n  constructor(t) { this.table = t; }\n}\n"
         "class S extends Base {\n  constructor(t) { super(t); }\n"
         "  find() { return pool.query('SELECT 1 FROM ' + this.table); }\n}\n"
         "app.get('/p', (req, res) => { new S(req.query.t).find(); });", "sql:request"),
        ("a static method", "class U {\n  static run(c) { return pool.query('SELECT ' + c); }\n}\n"
                            "app.get('/p', (req, res) => { U.run(req.query.c); });", "sql:request"),
        ("a static method calling another through the class's name",
         "class U {\n  static run(c) { return pool.query('SELECT ' + c); }\n  static two(c) { return U.run(c); }\n}\n"
         "app.get('/p', (req, res) => { U.two(req.query.c); });", "sql:request"),
        ("a static method calling another through this",
         "class U {\n  static run(c) { return pool.query('SELECT ' + c); }\n  static two(c) { return this.run(c); }\n}\n"
         "app.get('/p', (req, res) => { U.two('id'); });", "sql:fixed"),
        ("a static value", "class U {\n  static T = 'users';\n  static run(c) { return pool.query('SELECT 1 FROM ' + U.T); }\n}\n"
                           "app.get('/p', (req, res) => { U.run(req.query.c); });", "sql:fixed"),
        ("a static value a handler stores into",
         "class U {\n  static T = 'users';\n  static run() { return pool.query('SELECT 1 FROM ' + this.T); }\n}\n"
         "app.get('/q', (req, res) => { U.T = req.query.c; });\napp.get('/p', (req, res) => { U.run(); });", "sql:request"),
        ("an object made by a static method", "class U {\n  static make() { return new U('t'); }\n"
         "  constructor(t) { this.t = t; }\n  run(c) { return pool.query('SELECT ' + this.t + c); }\n}\n"
         "app.get('/p', (req, res) => { U.make().run(req.query.c); });", "sql:request"),
        ("an object's method", "const repo = { find(c) { return pool.query('SELECT ' + c); } };\n"
                               "app.get('/p', (req, res) => { repo.find(req.query.c); });", "sql:request"),
    )

    def test_classes(self):
        for name, code, want in self.CLASSES:
            self.assertEqual(got(EXPRESS + code), want, name)

    def test_a_function_declared_without_a_name_is_known_by_its_variable(self):
        # (a static member written as an unnamed function once ended the reading with an internal error:
        # the question "is it reached only through calls of its name" was asked of a function with none)
        for code, want in (
                ("class U {\n  static run = (c) => { const s = 'SELECT ' + c; return pool.query(s); };\n}\n"
                 "app.get('/p', (req, res) => { U.run('id'); });", "sql:fixed"),
                ("class U {\n  static run = (c) => { const s = 'SELECT ' + c; return pool.query(s); };\n}\n"
                 "app.get('/p', (req, res) => { U.run(req.query.c); });", "sql:request"),
                ("class U {\n  static fmt = (c) => 'x' + c;\n"
                 "  static run(c) { return pool.query('SELECT ' + U.fmt(c)); }\n}\n"
                 "app.get('/p', (req, res) => { U.run('id'); });", "sql:fixed"),
                ("class U {\n  static fmt = function (c) { return 'x' + c; };\n}\n"
                 "const s = U.fmt('a');\npool.query('SELECT ' + s);", "sql:fixed"),
                ("class U {\n  static fmt = function (c) { return 'x' + c; };\n}\n"
                 "app.get('/p', (req, res) => { pool.query('SELECT ' + U.fmt(req.query.a)); });", "sql:request"),
                ("export default function (req, res) {\n  const s = 'SELECT ' + req.query.a;\n  pool.query(s);\n"
                 "  res.end();\n}", "sql:request"),
                ("export default class {\n  static run = (c) => pool.query('SELECT ' + c);\n}", "sql:unknown")):
            r = analyse_js(EXPRESS + code, "x.ts")
            self.assertTrue(r.analysed, r.reason)
            self.assertEqual(got(EXPRESS + code), want, code)

    def test_the_default_export_is_marked_whether_the_declaration_has_a_name_or_not(self):
        for code in ("export default function handler(a, b) {}", "function handler(a, b) {}\nexport default handler;",
                     "export default function (a, b) {}", "export default (a, b) => {};"):
            m = jh_jslower.lower(code, "x.js")
            self.assertEqual(jh_ir.check(m), [], code)
            self.assertEqual([b.name for b in m.bindings if b.name == "*default*" and b.exported], ["*default*"], code)
        m = jh_jslower.lower("export function handler(a, b) {}", "x.js")
        self.assertEqual([b.name for b in m.bindings if b.name == "*default*"], [])

    def test_plain_javascript_and_the_other_extensions(self):
        code = ("const express = require('express');\nconst { Pool } = require('pg');\nconst pool = new Pool();\n"
                "const app = express();\napp.get('/p', function (req, res) {\n"
                "  pool.query('SELECT ' + req.query.a, function (err, r) { res.json(r); });\n});\n")
        for ext in (".js", ".cjs", ".mjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"):
            self.assertEqual(got(code, "f" + ext), "sql:request", ext)
            self.assertEqual(",".join(s.verdict for s in analyse(code, "f" + ext).sinks), "request", ext)
        self.assertEqual(got("const a = <T>(x: T) => x;\n" + code, "f.ts"), "sql:request")
        self.assertEqual(got("const a = <div>{1}</div>;\n" + code, "f.jsx"), "sql:request")

    def test_the_trace_ends_at_the_sink_and_starts_at_the_source(self):
        s = first(handler("  const a = req.body.a;\n  const q = 'SELECT ' + a;\n  await pool.query(q);", PG))
        self.assertEqual([ln for ln, _t in s.trace], [6, 7, 8])
        self.assertTrue(all(len(t) <= 120 for _ln, t in s.trace))
        self.assertEqual(s.callee, "pg.Pool().query")


# ---- the tree and the bounds -----------------------------------------------------------------------------------

class Bounds(unittest.TestCase):
    def test_never_raises_on_anything(self):
        for data in (None, 3, object(), b"\xff\xfe\x00", "", "}{", "const (bad);", "a" * 50, b"var x = 1;",
                     bytearray(b"let y = 2;"), "function f(", "class {", "`${", "x = /[/;", "\x00\x01"):
            r = analyse_js(data, "x.js")
            self.assertIsInstance(r, jh_flowcore.Result)
            self.assertIsInstance(r.reason, str)
        self.assertFalse(analyse_js(None, "x.js").analysed)
        self.assertFalse(analyse_js(b"\xff\xfe\x00", "x.js").analysed)
        self.assertTrue(analyse_js(b"\xef\xbb\xbfvar x = 1;", "x.js").analysed)

    def test_limits_as_for_python(self):
        big = "x = 1;\n" * (jh_flow.MAX_BYTES // 7 + 10)
        self.assertEqual(analyse_js(big, "x.js").reason, "over a limit: more than %d bytes" % jh_flow.MAX_BYTES)
        deep = "x = " + "[" * 2000 + "]" * 2000 + ";"
        r = analyse_js(deep, "x.js")
        self.assertTrue(not r.analysed and r.reason.startswith(("over a limit", "syntax error")), r.reason)
        # a chain is not nesting, however long the reading can follow it; past that it is refused, not cut
        self.assertTrue(analyse_js("x" + ".a()" * 100 + ";", "x.js").analysed)
        self.assertEqual(analyse_js("x" + ".a()" * 5000 + ";", "x.js").reason,
                         "over a limit: nested too deep to evaluate")
        many = "f(" + ",".join(["1"] * 250000) + ");"
        self.assertTrue(analyse_js(many, "x.js").reason.startswith("over a limit"), analyse_js(many, "x.js").reason)

    HEAD = ("const {exec} = require('child_process');\nconst express = require('express');\n"
            "const app = express();\napp.get('/p', (req, res) => {\n")
    CALL = "exec('ls ' + req.query.a)"
    # (a shape, the nesting an ordinary file may have and is read at, a nesting no file has)
    NESTING = (
        ("a long chain of calls", lambda n: "x = y" + ".then(f)" * n + ";\n" + Bounds.CALL + ";", 400, None),
        ("a long chain of &&", lambda n: "if (a" + " && b" * n + ") { " + Bounds.CALL + "; }", 3000, None),
        ("else if after else if", lambda n: "if (a) { x(); }" + " else if (b) { y(); }" * n + " else { "
         + Bounds.CALL + "; }", 3000, None),                 # (the parser reads it as a row of branches, not as one in another)
        ("functions handed to calls", lambda n: "a(() => {\n" * n + Bounds.CALL + ";\n" + "});\n" * n, 100, 200),
        ("promises inside promises", lambda n: "p" + "".join(".then((v) => {\n return q" for _ in range(n))
         + ".x(" + Bounds.CALL + ")" + "})" * n + ";", 100, 200),
        ("elements inside elements", lambda n: "const e = " + "<div>" * n + "{" + Bounds.CALL + "}" + "</div>" * n
         + ";", 400, 1000),
        ("calls inside calls", lambda n: "x = " + "f(" * n + Bounds.CALL + ")" * n + ";", 200, 400),
        ("blocks inside blocks", lambda n: "if (a) {\n" * n + Bounds.CALL + ";\n" + "}\n" * n, 200, 400),
        ("records inside records", lambda n: "x = " + "{a: " * n + Bounds.CALL + "}" * n + ";", 200, 400),
        ("functions inside functions", lambda n: "function f() {\n" * n + Bounds.CALL + ";\n" + "}\n" * n + "f();",
         200, 400),
    )

    def test_ordinary_nesting_is_read_and_what_is_not_read_is_said(self):
        for name, make, ordinary, hostile in self.NESTING:
            r = analyse_js(self.HEAD + make(ordinary) + "\n});", "x.jsx")
            self.assertTrue(r.analysed, (name, r.reason))
            self.assertEqual(r.unread, 0, name)
            self.assertEqual([s.verdict for s in r.sinks if s.kind == "command"], ["request"], name)
            if hostile is not None:
                r = analyse_js(self.HEAD + make(hostile) + "\n});", "x.jsx")
                self.assertEqual(r.reason, "over a limit: nested deeper than the parser reads", name)
        # Where the parser gives a statement up, the file is still read; the count says that something in it
        # was not, so "no sink" is not taken for "nothing there".
        r = analyse_js(self.HEAD + "x = = 1;\n" + self.CALL + ";\n});", "x.js")
        self.assertTrue(r.analysed)
        self.assertEqual((r.unread, [s.verdict for s in r.sinks]), (1, ["request"]))
        self.assertEqual(r.as_dict()["unread"], 1)
        self.assertEqual(analyse_js(self.HEAD + self.CALL + ";\n});", "x.js").unread, 0)
        # Where depth is why the parser gave up, the file is refused, however the statement was given up (a
        # call whose arguments are cut short used to be given up as a syntax error, and the file read without it)
        for n in (60, 150):
            r = analyse_js(self.HEAD + "fs.readFile('f', (e, d) => { " * n + self.CALL + "; " + "}); " * n
                           + "});", "x.js")
            self.assertEqual((r.analysed, r.unread, [s.verdict for s in r.sinks]), (True, 0, ["request"]), n)
        r = analyse_js(self.HEAD + "fs.readFile('f', (e, d) => { " * 250 + self.CALL + "; " + "}); " * 250
                       + "});", "x.js")
        self.assertEqual(r.reason, "over a limit: nested deeper than the parser reads")

    def test_hostile_depth_is_refused_in_bounded_time(self):
        # each shape as deep as the size limit allows: refused with a reason, never a RecursionError, quickly;
        # and the recursion limit the deep reading raises is put back
        limit = sys.getrecursionlimit()
        shapes = (("const v = ", "(", ")"), ("const v = ", "[", "]"), ("const v = ", "{a:", "}"),
                  ("const v = ", "f(", ")"), ("", "a(() => {", "});"), ("const v = ", "`${", "}`"),
                  ("", "if (a) {", "}"), ("const v = ", "!", ""), ("", "x = ", ""), ("const v = ", "<div>", "</div>"),
                  ("", "function f() {", "}"), ("", "p.then((v) => { return q", "});"), ("const v = ", "a ? b : ", ""),
                  ("", "{", "}"), ("", "else if (a) {} ", ""))
        for head, opener, closer in shapes:
            n = (jh_flow.MAX_BYTES - 200) // (len(opener) + len(closer))
            src = head + opener * n + "1" + closer * n + ";"
            if opener.startswith("else"):
                src = "if (a) {} " + opener * n + "{ 1; }"
            t0 = time.process_time()
            r = analyse_js(src, "x.jsx")
            self.assertLess(time.process_time() - t0, 20.0, opener)
            if opener.startswith("else"):
                self.assertTrue(r.analysed, r.reason)               # (a row of branches has no depth)
                continue
            self.assertFalse(r.analysed, opener)
            self.assertTrue(r.reason.startswith("over a limit"), (opener, r.reason))
            self.assertNotIn("recursion", r.reason, opener)
        self.assertEqual(sys.getrecursionlimit(), limit)

    def test_a_caller_deep_in_its_own_stack_is_still_read(self):
        # the first reading meets Python's limit in the caller's thread; the reading in a thread of its own does not
        code = self.HEAD + "a(() => {\n" * 60 + self.CALL + ";\n" + "});\n" * 60 + "});"
        limit = sys.getrecursionlimit()

        def down(k):
            return analyse_js(code, "x.js") if k == 0 else down(k - 1)
        r = down(limit - 150)
        self.assertEqual((r.analysed, [s.verdict for s in r.sinks]), (True, ["request"]), r.reason)
        self.assertEqual(sys.getrecursionlimit(), limit)

    def test_a_chain_of_names_in_a_loop_costs_readings_that_do_not_grow_with_it(self):
        # each name takes the one before it, in the order that moves a value one name on each time round: the
        # reading gives up following the names after a fixed number of rounds, so the time grows with the
        # length, not with its square; what it gave up on is "unknown", never a proof
        def make(n):
            return (EXPRESS + "app.get('/x', (req, res) => {\n let v0 = req.query.a;"
                    + "".join(" let v%d = 'k';" % i for i in range(1, n)) + "\n while (res.z) {\n"
                    + "".join(" v%d = v%d;\n" % (i, i - 1) for i in range(n - 1, 0, -1))
                    + " }\n pool.query('SELECT ' + v%d);\n});\n" % (n - 1))
        times = {}
        for n in (400, 3200):
            t0 = time.process_time()
            r = analyse_js(make(n), "x.js")
            times[n] = time.process_time() - t0
            self.assertTrue(r.analysed, (n, r.reason))
            self.assertEqual([s.verdict for s in r.sinks if s.kind == "sql"], ["unknown"], n)
        self.assertLess(times[3200], 16 * max(times[400], 0.05), times)
        # a short chain is still followed to its end
        r = analyse_js(make(20), "x.js")
        self.assertEqual([s.verdict for s in r.sinks if s.kind == "sql"], ["request"])

    def test_a_file_that_ends_inside_an_element_is_refused(self):
        # an element never closed (or a bare `<` in an element's text) makes the rest of the file its text:
        # the handler after it would not be seen, so the file is refused, not read without it
        tail = ("\nconst cp = require('child_process'); const app = require('express')();\n"
                "app.get('/c', (req, res) => { cp.exec('ls ' + req.query.d); });\n")
        for head, path in (("const e = <div><span>", "x.tsx"), ("export default function A() { return <p>a < b</p>; }", "x.js"),
                           ("const e = <div>{x}", "x.jsx")):
            r = analyse_js(head + tail, path)
            self.assertEqual((r.analysed, r.reason), (False, "syntax error: the text ends inside something left open"),
                             head)
        r = analyse_js("export default function A() { return <p>a {'<'} b</p>; }" + tail, "x.js")
        self.assertEqual((r.analysed, [s.verdict for s in r.sinks]), (True, ["request"]))

    def test_time_on_generated_shapes(self):
        shapes = {
            "handlers": "".join("app.get('/p%d', async (req, res) => { const a = req.query.a; "
                                "await pool.query('SELECT ' + a + %d); });\n" % (i, i) for i in range(1500)),
            "helpers": "".join("function h%d(x) { return h%d(x) + '%d'; }\n" % (i, i + 1, i) for i in range(3000))
                       + "function h3000(x) { return x; }\n",
            "table": "const T = {\n" + "".join("  k%d: 'v%d',\n" % (i, i) for i in range(20000)) + "};\n",
            "branches": "function f(a) {\n let s = '';\n" + "".join(
                " if (a.x%d) { s += 'a'; } else { s += a.y%d; }\n" % (i, i) for i in range(3000)) + " return s;\n}\n",
            "classes": "".join("class C%d { f = %d; m(a) { return this.f + a; } get g() { return this.m(1); } }\n"
                               % (i, i) for i in range(2000)),
        }
        for name, body in sorted(shapes.items()):
            code = EXPRESS + body
            t0 = time.process_time()
            r = analyse_js(code, name + ".js")
            dt = time.process_time() - t0
            self.assertLess(dt, 30.0, name)
            self.assertTrue(r.analysed or r.reason.startswith("over a limit"), (name, r.reason))

    def test_the_tree_of_every_case_is_well_formed_before_and_after_the_reading(self):
        n = 0
        for name, body, _want in Shapes.CASES:
            code = Shapes.whole(body)
            m = jh_jslower.lower(code, "x.ts", direct_eval=False)
            self.assertEqual(jh_ir.check(m), [], name)
            jh_flowcore.analyse(m, code, jh_flow.MAX_WORK)      # it rewrites receivers in place
            self.assertEqual(jh_ir.check(m), [], name)
            n += 1
        for name, code, _want in Shapes.CLASSES:
            m = jh_jslower.lower(EXPRESS + code, "x.ts", direct_eval=False)
            jh_flowcore.analyse(m, EXPRESS + code, jh_flow.MAX_WORK)
            self.assertEqual(jh_ir.check(m), [], name)
            self.assertFalse([x for x in jh_ir.walk(m) if x.kind == "This"], name)
            n += 1
        self.assertGreater(n, 60)

    def test_the_command_line_reads_these_files_too(self):
        import io
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "a.ts")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(handler("  await pool.query('SELECT ' + req.body.a);", PG))
            out = io.StringIO()
            saved = sys.stdout
            sys.stdout = out
            try:
                self.assertEqual(jh_flow.main([p]), 0)
            finally:
                sys.stdout = saved
            d = json.loads(out.getvalue())
            self.assertEqual([(s["kind"], s["verdict"]) for s in d["sinks"]], [("sql", "request")])


# ---------------------------------------------------------------------------------------------------------------
# The inputs of the JS review (tests/fixtures/flow/reviewjs: a case `_a` and its control `_c` for each finding)
# and the calls found wrong on real code (tests/fixtures/flow/probes-r6), kept as data: nothing runs them.
# expected.tsv pins what the reader says of each call in each, with the reason it gives for "unknown";
# findings.tsv holds what each case should be, and for those left alone the reason.
# ---------------------------------------------------------------------------------------------------------------

FIXTURES = os.path.join(ROOT, "tests", "fixtures", "flow")


def _rows(folder, name):
    with open(os.path.join(FIXTURES, folder, name), encoding="utf-8") as fh:
        return [line.rstrip("\n").split("\t") for line in fh if line.strip() and not line.startswith("#")]


def _read_input(folder, name):
    with open(os.path.join(FIXTURES, folder, name), "rb") as fh:
        data = fh.read()
    return jh_flow.analyse_python(data, name) if name.endswith(".py.txt") else analyse_js(data, name)


class ReviewInputs(unittest.TestCase):

    def _as_recorded(self, folder, count):
        want = {}
        for row in _rows(folder, "expected.tsv"):
            want.setdefault(row[0], []).append(tuple(row[1:]))
        names = sorted(n for n in os.listdir(os.path.join(FIXTURES, folder)) if not n.endswith(".tsv"))
        self.assertEqual(sorted(want), names)        # every input, the case and the control of each pair
        self.assertEqual(len(names), count)
        for name in names:
            res = _read_input(folder, name)
            if not res.analysed:
                have = [("not analysed",)]
            elif not res.sinks:
                have = [("-",)]
            else:
                have = [(str(s.line), s.kind, s.verdict, s.confidence, s.why or "") for s in res.sinks]
            self.assertEqual(have, want[name], name)

    def test_every_review_input_is_read_as_recorded(self):
        self._as_recorded("reviewjs", 172)

    def test_every_real_code_input_is_read_as_recorded(self):
        self._as_recorded("probes-r6", 9)

    def _verdicts(self, folder, name):
        res = _read_input(folder, name)
        self.assertTrue(res.analysed, name)
        return [s.verdict for s in res.sinks]

    def test_each_case_has_the_verdict_the_review_gives(self):
        # (U: the case reaches the call, and the call it is about, its last, is never read as safe; N: the case
        # does not reach it; S: safe, and not constant)
        ok = {"U": ("request", "unknown"), "N": ("sanitised", "bound", "fixed", "unknown"), "S": ("sanitised",)}
        left = 0
        rows = _rows("reviewjs", "findings.tsv")
        self.assertEqual(len(rows), 89)
        for finding, name, want, why in (r + [""] * (4 - len(r)) for r in rows):
            have = self._verdicts("reviewjs", name)
            if why:
                left += 1           # left as it is: pinned in expected.tsv, the reason in findings.tsv
                continue
            self.assertTrue(have, (finding, name, "no call reported"))
            for v in have if want == "N" else (have[-1:] if "request" not in have else ["request"]):
                self.assertIn(v, ok[want], (finding, name))
        self.assertEqual(left, 6)

    def test_each_real_code_call_has_the_verdict_wanted(self):
        ok = {"N": ("sanitised", "bound", "fixed", "unknown"), "S": ("sanitised", "bound", "fixed"),
              "R": ("request",)}
        left = 0
        for finding, name, want, *why in _rows("probes-r6", "findings.tsv"):
            have = self._verdicts("probes-r6", name)
            if why and why[0]:
                left += 1
                continue
            self.assertEqual(len(have), 1, (finding, name))
            self.assertIn(have[0], ok[want], (finding, name))
        self.assertEqual(left, 1)


class RoundSix(unittest.TestCase):
    """Each rule of the sixth round, a case and its control, one line of the handler each."""

    CASES = [
        # q08: a database shell runs SQL handed over on its command line
        ("psql -c", "import { execFileSync } from 'child_process';\n",
         "  execFileSync('psql', ['-At', '-c', 'SELECT ' + req.body.a]);", "command:request"),
        ("psql -c fixed", "import { execFileSync } from 'child_process';\n",
         "  execFileSync('psql', ['-U', req.body.u, '-c', 'SELECT 1']);", "command:bound"),
        ("sqlite3 db sql", "import { execFileSync } from 'child_process';\n",
         "  execFileSync('sqlite3', ['x.db', 'SELECT ' + req.body.a]);", "command:request"),
        ("mysql -e an option not known", "import { execFileSync } from 'child_process';\n",
         "  execFileSync('mysql', [req.body.o, 'SELECT 1']);", "command:request"),   # (`--init-command=...`)
        # q01: what another service sends back
        ("fetch result", "", "  const r = await fetch('https://x.test', { body: req.body.a });\n"
         "  eval((await r.json()).out);", "code:unknown"),
        ("fetch control", "", "  eval(req.body.a);", "code:request"),
        # q02: a dict written out on one path, another value on the other
        ("fallback dict", "import { load } from './c';\nimport { spawnSync } from 'child_process';\n",
         "  const c = load()[String(req.body.r)] || { r: req.body.r, command: null };\n"
         "  spawnSync(c.command || 'tool', []);", "command:unknown"),
        ("fallback dict control", "import { load } from './c';\nimport { spawnSync } from 'child_process';\n",
         "  const c = load()[String(req.body.r)] || { r: req.body.r, command: req.body.c };\n"
         "  spawnSync(c.command, []);", "command:request"),
        # q05, J-032: a tag or a function of another file of the project
        ("tag of another file", "import { sql } from './sqltag';\n" + PG,
         "  await pool.query(sql`SELECT ${req.body.a}`);", "sql:unknown"),
        ("function of another file", "import { clean } from './util';\n" + PG,
         "  await pool.query('SELECT ' + clean(req.body.a));", "sql:unknown"),
        ("function of a package", "import { clean } from 'some-package';\n" + PG,
         "  await pool.query('SELECT ' + clean(req.body.a));", "sql:request"),
        # q06: a key found in a fixed table
        ("table key found", "const T = { a: { b: 'x' }, c: { b: 'y' } };\n" + PG,
         "  const k = req.body.k;\n  const t = T[k];\n  if (!t) return;\n  await pool.query('SELECT ' + k);",
         "sql:unknown"),
        ("table key not tested", "const T = { a: { b: 'x' }, c: { b: 'y' } };\n" + PG,
         "  const k = req.body.k;\n  const t = T[k];\n  await pool.query('SELECT ' + k);", "sql:request"),
        # q07: Node's assertions
        ("assert.equal", "import assert from 'assert';\n" + PG,
         "  const t = req.body.t;\n  assert.equal(t, 'x');\n  await pool.query('SELECT ' + t);", "sql:sanitised"),
        ("assert.ok of a membership", "import assert from 'node:assert';\nconst OK = ['a', 'b'];\n" + PG,
         "  const t = req.body.t;\n  assert.ok(OK.includes(t));\n  await pool.query('SELECT ' + t);",
         "sql:sanitised"),
        ("no assertion", "import assert from 'assert';\n" + PG,
         "  const t = req.body.t;\n  assert.equal(1, 1);\n  await pool.query('SELECT ' + t);", "sql:request"),
        # J-031: tags and formatting functions of drivers
        ("sql-template-strings", "import SQL from 'sql-template-strings';\n" + PG,
         "  await pool.query(SQL`SELECT ${req.body.a}`);", "sql:bound"),
        ("mysql format", "import mysql from 'mysql2';\nconst conn = mysql.createConnection({});\n",
         "  conn.query(mysql.format('SELECT ?', [String(req.body.a)]));", "sql:sanitised"),
        ("mysql format quoted", "import mysql from 'mysql2';\nconst conn = mysql.createConnection({});\n",
         "  conn.query(mysql.format(\"SELECT '?'\", [String(req.body.a)]));", "sql:request"),
        ("pg-format %L", "import format from 'pg-format';\n" + PG,
         "  await pool.query(format('SELECT %L', String(req.body.a)));", "sql:sanitised"),
        ("pg-format %s", "import format from 'pg-format';\n" + PG,
         "  await pool.query(format('SELECT %s', req.body.a));", "sql:request"),
        # J-037: a library's own object is not a router
        ("jquery post", "import $ from 'jquery';\n" + PG,
         "  $.post('/x', (d) => pool.query('SELECT ' + d.body));", "sql:unknown"),
        # J-041, J-057, J-059, J-060, J-062, J-063: forms of the drivers and of spawn
        ("sqlite3 verbose", "import sqlite3v from 'sqlite3';\nconst db = new (sqlite3v.verbose().Database)('x');\n",
         "  db.all('SELECT ' + req.body.a);", "sql:request"),
        ("mssql request", "import mssql from 'mssql';\n",
         "  const p = await mssql.connect({});\n  await p.request().query('SELECT ' + req.body.a);", "sql:request"),
        ("pg-promise raw mark", "import pgp from 'pg-promise';\nconst db = pgp()('x');\n",
         "  await db.any('SELECT $1:raw', [req.body.a]);", "sql:request"),
        ("pg-promise bound", "import pgp from 'pg-promise';\nconst db = pgp()('x');\n",
         "  await db.any('SELECT $1', [req.body.a]);", "sql:bound"),
        ("knex schema raw", "import knex from 'knex';\nconst k = knex({});\n",
         "  await k.schema.raw('DROP TABLE ' + req.body.t);", "sql:request"),
        ("pool connect then", PG, "  pool.connect().then((c) => c.query('SELECT ' + req.body.a));", "sql:request"),
        ("cross-spawn", "import spawn from 'cross-spawn';\n", "  spawn('sh', ['-c', req.body.c]);",
         "command:request"),
    ]

    def test_cases(self):
        for name, head, body, want in self.CASES:
            self.assertEqual(got(handler(body, head)), want, name)

    def test_a_router_of_another_file_still_registers(self):        # J-037, its control
        self.assertEqual(got("import r from './router';\n" + PG +
                             "r.post('/x', (req, res) => pool.query('SELECT ' + req.body.a));\n"), "sql:request")

    def test_class_written_as_a_value(self):                       # J-040
        code = PG + "const Repo = class { find(n) { return pool.query('SELECT ' + n); } };\n"
        self.assertEqual(got(handler("  new Repo().find(req.body.n);", code)), "sql:request")
        self.assertEqual(got(handler("  new Repo().find('x');", code)), "sql:fixed")

    def test_route_chain_and_handler_lists(self):                 # J-043, J-044, J-042
        head = "import express from 'express';\nconst app = express();\n" + PG
        self.assertEqual(got(head + "app.route('/i').get((req, res) => pool.query('SELECT 1'))"
                             ".post((req, res) => pool.query('SELECT ' + req.body.n));\n"), "sql:fixed,sql:request")
        self.assertEqual(got(head + "const auth = (req, res, next) => next();\n"
                             "app.get('/i', [auth, (req, res) => pool.query('SELECT ' + req.query.n)]);\n"),
                         "sql:request")
        self.assertEqual(got(head + "import h from 'express-async-handler';\n"
                             "app.get('/i', h(async (req, res) => pool.query('SELECT ' + req.query.n)));\n"),
                         "sql:request")


FIELDS_HEAD = "import cp from 'child_process';\nimport express from 'express';\nconst app = express();\n"
RUN = "function run(ctx) { cp.execFileSync(ctx.cmd, []); }\n"
BASE = "const base = {cmd: process.env.CMD};\n"


def posting(body):
    return "app.post('/x', (req, res) => { %s });\n" % body


class FieldsOfObjects(unittest.TestCase):
    """Round seven: a read of a constant field of a parameter is what the caller's object holds there, where that
    is known; a shared object written by one handler is read key by key in another. Each clean case has a twin
    with one change that puts request input in the field read, and the twin must say request. Anything that may
    run code on a read or a store, or may change the object unseen, must never give a clean verdict."""

    CASES = [
        # the brief's five
        ("literal", RUN + posting("run({token: req.body.t, cmd: 'ls'});"), "command:fixed"),
        ("literal twin", RUN + posting("run({token: 'x', cmd: req.body.t});"), "command:request"),
        ("spread of an env object", BASE + RUN + posting("run({...base, token: req.body.t});"), "command:unknown"),
        ("spread twin", BASE + RUN + posting("run({...base, cmd: req.body.t});"), "command:request"),
        ("stored before the call", RUN + posting("const c = {cmd: 'ls'}; c.token = req.body.t; run(c);"),
         "command:fixed"),
        ("stored before the call twin", RUN + posting("const c = {cmd: 'ls'}; c.cmd = req.body.t; run(c);"),
         "command:request"),
        ("Object.assign of an env object", BASE + RUN + posting("run(Object.assign({}, base, {token: req.body.t}));"),
         "command:unknown"),
        ("Object.assign twin", BASE + RUN + posting("run(Object.assign({}, base, {cmd: req.body.t}));"),
         "command:request"),
        ("Object.assign: the later part wins",
         RUN + posting("run(Object.assign({}, {cmd: req.body.t}, {cmd: 'ls'}));"), "command:fixed"),
        ("Object.assign: the later part wins twin",
         RUN + posting("run(Object.assign({}, {cmd: 'ls'}, {cmd: req.body.t}));"), "command:request"),
        ("spread of a literal", RUN + posting("run({...{cmd: 'ls'}, token: req.body.t});"), "command:fixed"),
        ("spread of a literal twin", RUN + posting("run({...{cmd: req.body.t}, token: 'x'});"), "command:request"),
        ("a request object spread after", RUN + posting("run({cmd: 'ls', ...req.body});"), "command:request"),
        # paths, keys and names for a field
        ("two deep", "function run(ctx) { cp.execFileSync(ctx.opts.cmd, []); }\n"
         + posting("run({opts: {cmd: 'ls', t: req.body.t}});"), "command:fixed"),
        ("two deep twin", "function run(ctx) { cp.execFileSync(ctx.opts.cmd, []); }\n"
         + posting("run({opts: {cmd: req.body.t}});"), "command:request"),
        ("a string key", "function run(ctx) { cp.execFileSync(ctx['cmd'], []); }\n"
         + posting("run({cmd: 'ls', t: req.body.t});"), "command:fixed"),
        ("a string key twin", "function run(ctx) { cp.execFileSync(ctx['cmd'], []); }\n"
         + posting("run({cmd: req.body.t, t: 'x'});"), "command:request"),
        ("a computed key read stays whole", "function run(ctx, k) { cp.execFileSync(ctx[k], []); }\n"
         + posting("run({cmd: 'ls', t: req.body.t}, 'cmd');"), "command:request"),
        ("a computed key written in the caller", RUN + posting(
            "const c = {cmd: 'ls'}; c[req.body.k] = req.body.v; run(c);"), "command:request"),
        ("destructured", "function run(ctx) { const {cmd} = ctx; cp.execFileSync(cmd, []); }\n"
         + posting("run({cmd: 'ls', t: req.body.t});"), "command:fixed"),
        ("destructured twin", "function run(ctx) { const {cmd} = ctx; cp.execFileSync(cmd, []); }\n"
         + posting("run({cmd: req.body.t});"), "command:request"),
        ("destructured parameter", "function run({cmd}) { cp.execFileSync(cmd, []); }\n"
         + posting("run({cmd: 'ls', t: req.body.t});"), "command:fixed"),
        ("destructured parameter twin", "function run({cmd}) { cp.execFileSync(cmd, []); }\n"
         + posting("run({cmd: req.body.t});"), "command:request"),
        ("destructured two deep", "function run(ctx) { const {opts: {cmd}} = ctx; cp.execFileSync(cmd, []); }\n"
         + posting("run({opts: {cmd: 'ls'}, t: req.body.t});"), "command:fixed"),
        ("destructured two deep twin", "function run(ctx) { const {opts: {cmd}} = ctx; cp.execFileSync(cmd, []); }\n"
         + posting("run({opts: {cmd: req.body.t}, t: 'x'});"), "command:request"),
        ("handed on whole", "function inner(p) { cp.execFileSync(p.cmd, []); }\nfunction run(ctx) { inner(ctx); }\n"
         + posting("run({cmd: 'ls', t: req.body.t});"), "command:fixed"),
        ("handed on whole twin", "function inner(p) { cp.execFileSync(p.cmd, []); }\n"
         "function run(ctx) { inner(ctx); }\n" + posting("run({cmd: req.body.t});"), "command:request"),
        ("handed on a field", "function inner(p) { cp.execFileSync(p.cmd, []); }\n"
         "function run(ctx) { inner(ctx.opts); }\n" + posting("run({opts: {cmd: 'ls'}, t: req.body.t});"),
         "command:fixed"),
        ("handed on a field twin", "function inner(p) { cp.execFileSync(p.cmd, []); }\n"
         "function run(ctx) { inner(ctx.opts); }\n" + posting("run({opts: {cmd: req.body.t}});"), "command:request"),
        ("two callers, one with request input", RUN + posting("run({cmd: 'ls', t: req.body.t});")
         + posting("run({cmd: req.body.c});"), "command:request"),
        ("a method's parameter", "class Rr { go(ctx) { cp.execFileSync(ctx.cmd, []); } }\n"
         + posting("new Rr().go({cmd: 'ls', t: req.body.t});"), "command:fixed"),
        ("a method's parameter twin", "class Rr { go(ctx) { cp.execFileSync(ctx.cmd, []); } }\n"
         + posting("new Rr().go({cmd: req.body.t});"), "command:request"),
        # what changes the object after the call is made, or between the call and the read
        ("asynchronous, written after the call", "async function run(ctx) { await 1; cp.execFileSync(ctx.cmd, []); }\n"
         + posting("const c = {cmd: 'ls'}; run(c); c.cmd = req.body.t;"), "command:request"),
        ("asynchronous, a literal", "async function run(ctx) { await 1; cp.execFileSync(ctx.cmd, []); }\n"
         + posting("run({cmd: 'ls', t: req.body.t});"), "command:fixed"),
        ("kept for later, written after the call",
         "function run(ctx) { setTimeout(() => cp.execFileSync(ctx.cmd, []), 1); }\n"
         + posting("const c = {cmd: 'ls'}; run(c); c.cmd = req.body.t;"), "command:request"),
        ("written through another name after the call", RUN + posting(
            "const c = {cmd: 'ls'}; const d = c; run(c); d.cmd = req.body.t;"), "command:request"),
        ("written in a loop", RUN + posting(
            "const c = {cmd: 'ls'}; for (const x of req.body.xs) { c.cmd = x; } run(c);"), "command:request"),
        ("written in a loop with fixed text", RUN + posting(
            "const c = {cmd: 'ls'}; for (const x of ['a', 'b']) { c.cmd = x; } run(c);"), "command:unknown"),
        ("handed to an unknown function first", RUN + posting(
            "const c = {cmd: 'ls', t: req.body.t}; foo(c); run(c);"), "command:request"),
        ("the callee hands it to an unknown function",
         "function run(ctx, v) { foo(ctx, v); cp.execFileSync(ctx.cmd, []); }\n"
         + posting("run({cmd: 'ls'}, req.body.t);"), "command:unknown"),
        ("a field deleted", RUN + posting("const c = {cmd: 'ls', token: req.body.t}; delete c.token; run(c);"),
         "command:unknown"),
        ("deleted and written", RUN + posting(
            "const c = {cmd: 'ls'}; delete c.cmd; c.cmd = req.body.t; run(c);"), "command:request"),
        ("deleted inside an expression, with a polluted prototype", RUN + posting(
            "Object.prototype.cmd = req.body.t; const c = {cmd: 'ls'}; const gone = delete c.cmd; run(c);"),
         "command:unknown"),
        ("deleted inside an expression by a helper", "function drop(o) { return delete o.cmd; }\n" + RUN + posting(
            "const c = {cmd: 'ls'}; drop(c); run(c);"), "command:unknown"),
        ("the callee writes the field", "function run(ctx, v) { ctx.cmd = v; cp.execFileSync(ctx.cmd, []); }\n"
         + posting("run({cmd: 'ls'}, req.body.t);"), "command:request"),
        ("a helper of the callee writes the field",
         "function set(o, v) { o.cmd = v; }\nfunction run(ctx, v) { set(ctx, v); cp.execFileSync(ctx.cmd, []); }\n"
         + posting("run({cmd: 'ls'}, req.body.t);"), "command:request"),
        ("a helper writes, the object is read whole",
         "function set(o, v) { o.cmd = v; }\n"
         "function run(ctx, v) { set(ctx, v); cp.execSync('tool ' + JSON.stringify(ctx)); }\n"
         + posting("run({cmd: 'ls'}, req.body.t);"), "command:request"),
        ("a helper appends to a list read whole",
         "function add(a, v) { a.push(v); }\n"
         "function run(args, v) { add(args, v); cp.execSync('ls ' + args.join(' ')); }\n"
         + posting("run(['-l'], req.body.t);"), "command:request"),
        ("a helper writes through `o || {}`",
         "function set(o, v) { const q = o || {}; q.cmd = v; }\n"
         "function run(ctx, v) { set(ctx, v); cp.execFileSync(ctx.cmd, []); }\n"
         + posting("run({cmd: 'ls'}, req.body.t);"), "command:request"),
        ("a helper writes through a default parameter",
         "function w(o, v, p = o) { p.cmd = v; }\nfunction set(o, v) { w(o, v); }\n"
         "function run(ctx, v) { set(ctx, v); cp.execFileSync(ctx.cmd, []); }\n"
         + posting("run({cmd: 'ls'}, req.body.t);"), "command:unknown"),
        ("a helper writes through a copy's field",
         "function run(o, v) { const q = {...o}; q.inner.cmd = v; cp.execFileSync(o.inner.cmd, []); }\n"
         + posting("run({inner: {cmd: 'ls'}}, req.body.t);"), "command:request"),
        ("a function handed as a value writes it",
         "function each(o, f) { f(o); }\n"
         "function run(ctx, v) { each(ctx, (x) => { x.cmd = v; }); cp.execFileSync(ctx.cmd, []); }\n"
         + posting("run({cmd: 'ls'}, req.body.t);"), "command:unknown"),
        ("a function run with it as `this` writes it",
         "function put(v) { this.cmd = v; }\n"
         "function run(ctx, v) { put.call(ctx, v); cp.execFileSync(ctx.cmd, []); }\n"
         + posting("run({cmd: 'ls'}, req.body.t);"), "command:unknown"),
        ("an object that reaches itself",
         "function run(o, v) { o.inner.parent.cmd = v; cp.execFileSync(o.cmd, []); }\n"
         + posting("const c = {cmd: 'ls'}; c.inner = {parent: c}; run(c, req.body.t);"), "command:request"),
        # code that runs on a read or a store
        ("a getter", RUN + posting("run({get cmd() { return req.body.t; }, token: 1});"), "command:unknown"),
        ("a getter of a class", "class C { constructor(t) { this.t = t; } get cmd() { return this.t; } }\n"
         + RUN + posting("run(new C(req.body.t));"), "command:request"),
        ("a setter", RUN + posting(
            "const c = {cmd: 'ls', set x(v) { this.cmd = v; }}; c.x = req.body.t; run(c);"), "command:request"),
        ("a setter, read in place", posting(
            "const c = {cmd: 'ls', set x(v) { this.cmd = v; }}; c.x = req.body.t; cp.execFileSync(c.cmd, []);"),
         "command:request"),
        ("a prototype with a setter", "const P = {set x(v) { this.cmd = v; }};\n" + RUN + posting(
            "const c = {cmd: 'ls', __proto__: P}; c.x = req.body.t; run(c);"), "command:request"),
        ("a Proxy", RUN + posting("run(new Proxy({cmd: 'ls'}, {get: (t, k) => req.body.t}));"), "command:unknown"),
        # classes
        ("inherited constructor", "class A { constructor(o) { this.cmd = o.cmd; } }\n"
         "class B extends A { go() { cp.execFileSync(this.cmd, []); } }\n"
         + posting("new B({cmd: 'ls', t: req.body.t}).go();"), "command:fixed"),
        ("inherited constructor twin", "class A { constructor(o) { this.cmd = o.cmd; } }\n"
         "class B extends A { go() { cp.execFileSync(this.cmd, []); } }\n"
         + posting("new B({cmd: req.body.t}).go();"), "command:request"),
        ("`this.x` read in a method", "class Rr { constructor(ctx) { this.ctx = ctx; } "
         "go() { cp.execFileSync(this.ctx.cmd, []); } }\n" + posting("new Rr({cmd: 'ls'}).go();"), "command:fixed"),
        ("`this.x` read in a method twin", "class Rr { constructor(ctx) { this.ctx = ctx; } "
         "go() { cp.execFileSync(this.ctx.cmd, []); } }\n" + posting("new Rr({cmd: req.body.t}).go();"),
         "command:request"),
        # a shared object written by another handler
        ("shared: another key written", "const state = {a: null, b: null};\n"
         + posting("state.a = req.body.a;") + "app.post('/y', (req, res) => { cp.exec('ls ' + state.b); });\n",
         "command:unknown"),
        ("shared: the key read written", "const state = {a: null, b: null};\n"
         + posting("state.b = req.body.a;") + "app.post('/y', (req, res) => { cp.exec('ls ' + state.b); });\n",
         "command:request"),
        ("shared: another nested key written", "const state = {next: {id: null}, confirm: {order: null}};\n"
         + posting("state.confirm.order = req.body.o;")
         + "app.post('/y', (req, res) => { cp.exec('ls ' + state.next.id); });\n", "command:unknown"),
        ("shared: the nested key read written", "const state = {next: {id: null}, confirm: {order: null}};\n"
         + posting("state.confirm.order = req.body.o;")
         + "app.post('/y', (req, res) => { cp.exec('ls ' + state.confirm.order); });\n", "command:request"),
        ("shared: written through another name", "const state = {a: null, b: null};\n"
         + posting("const s = state; s.b = req.body.b;")
         + "app.post('/y', (req, res) => { cp.exec('ls ' + state.b); });\n", "command:request"),
        ("shared: a computed key written", "const state = {a: null, b: null};\n"
         + posting("state[req.body.k] = req.body.v;")
         + "app.post('/y', (req, res) => { cp.exec('ls ' + state.b); });\n", "command:request"),
        ("shared: handed to an unknown function", "const state = {a: null, b: null};\n"
         + posting("state.a = req.body.a; foo(state);")
         + "app.post('/y', (req, res) => { cp.exec('ls ' + state.b); });\n", "command:request"),
        ("shared: handed to a function", "const C = {cmd: 'ls', mode: 'x'};\n" + RUN + posting("run(C);")
         + "app.post('/y', (req, res) => { C.cmd = req.body.c; });\n", "command:request"),
    ]

    def test_cases(self):
        for name, code, want in self.CASES:
            self.assertEqual(got(FIELDS_HEAD + code), want, name)

    def test_never_clean_where_code_may_run_or_change_it_unseen(self):
        # each of these puts request input where the field is read: no clean verdict, whatever else it says
        risky = [name for name, code, want in self.CASES
                 if name.startswith(("a getter", "a setter", "a prototype", "a Proxy", "a helper", "a function",
                                     "the callee", "an object that"))]
        self.assertGreaterEqual(len(risky), 12)
        for name, code, want in self.CASES:
            if name in risky:
                self.assertNotIn(first(FIELDS_HEAD + code).verdict, ("fixed", "bound", "sanitised"), name)

    def test_many_fields_stay_bounded(self):
        # one object with many fields, read field by field by many functions: an answer, in bounded time
        fields = ", ".join("k%d: 'v'" % i for i in range(50))
        funcs = "".join("function r%d(o) { cp.execFileSync(o.k%d, []); }\n" % (i, i) for i in range(50))
        calls = " ".join("r%d(c);" % i for i in range(50))
        code = FIELDS_HEAD + funcs + posting("const c = {%s, t: req.body.t}; %s" % (fields, calls))
        start = time.process_time()
        r = analyse_js(code, "x.ts")
        self.assertLess(time.process_time() - start, 20)
        self.assertTrue(r.analysed, r.reason)
        self.assertEqual({s.verdict for s in r.sinks}, {"fixed"})


class EvalOfCleanText(unittest.TestCase):
    """A direct eval of text checked clean for code (a number, a plain word) binds no name around it."""

    HEAD = "import cp from 'child_process';\n"

    def test_a_number_evaluated_leaves_the_names_alone(self):
        self.assertEqual(got(handler("  eval(String(Number(req.body.n)));\n  cp.exec('ls ' + req.body.a);", self.HEAD)),
                         "code:sanitised,command:request")

    def test_request_text_evaluated_may_rebind_them(self):
        self.assertEqual(got(handler("  eval(req.body.n);\n  cp.exec('ls ' + req.body.a);", self.HEAD)).split(",")[0],
                         "code:request")
        # a local the evaluated text may assign is no longer the constant it was given
        self.assertEqual(got(handler("  let a = 'x';\n  cp.exec('ls ' + a);", self.HEAD)), "command:fixed")
        self.assertNotIn("command:fixed", got(handler("  let a = 'x';\n  eval(req.body.n);\n  cp.exec('ls ' + a);",
                                                       self.HEAD)))
        self.assertEqual(got(handler("  let a = 'x';\n  eval(String(Number(req.body.n)));\n  cp.exec('ls ' + a);",
                                     self.HEAD)), "code:sanitised,command:fixed")
        # a constant cannot be assigned, by eval or otherwise
        self.assertEqual(got(handler("  const a = 'x';\n  eval(req.body.n);\n  cp.exec('ls ' + a);", self.HEAD)),
                         "code:request,command:fixed")


class CutsKeepACharacterCheck(unittest.TestCase):
    """A full match proves what the characters of the text are; a slice, a split or a trim of it is made of the
    same characters. Quoting does not survive a cut, and a replace or a concat can bring new characters."""

    HEAD = "import cp from 'child_process';\nimport assert from 'node:assert';\n"
    CHECK = "  const x = req.query.a; assert.match(x, /^[a-z0-9]+$/);\n"

    def verdict(self, body):
        return got(handler(body, self.HEAD))

    def test_pieces_of_checked_text_stay_sanitised(self):
        for use in ("x", "x.slice(1)", "x.split('a').join('')", "x.split('a').join('_')", "x.trim()",
                    "x.substring(2)"):
            with self.subTest(use=use):
                self.assertEqual(self.verdict(self.CHECK + "  cp.exec('ls ' + %s);" % use), "command:sanitised")
        self.assertEqual(self.verdict("  const x = req.query.a; if (!/^[a-z0-9]+$/.test(x)) return;\n"
                                      "  cp.exec('ls ' + x.trim());"), "command:sanitised")

    def test_controls(self):
        self.assertEqual(self.verdict("  const x = req.query.a;\n  cp.exec('ls ' + x.slice(1));"), "command:request")
        self.assertEqual(self.verdict(self.CHECK + "  cp.exec('ls ' + x.replace('a', ';'));"), "command:request")
        self.assertEqual(self.verdict(self.CHECK + "  cp.exec('ls ' + x.concat(req.query.b));"), "command:request")
        # pieces joined again hold the separator's characters as well: a blank or a `;` between
        # checked words is new text a shell reads
        for sep in (" ", ";", "&"):
            with self.subTest(sep=sep):
                self.assertEqual(self.verdict(self.CHECK + "  cp.exec('ls ' + x.split('a').join('%s'));" % sep),
                                 "command:request")

    def test_a_pattern_with_fixed_punctuation_is_almost_a_proof(self):
        # a dot or a bracket written into the pattern: neither "request" nor "sanitised"
        self.assertEqual(self.verdict("  const x = req.query.a; assert.match(x, /^in\\.\\([a-f0-9]+\\)$/);\n"
                                      "  cp.exec('ls ' + x);"), "command:unknown")
        # a quote is no such mark: the pattern is not read at all
        self.assertEqual(self.verdict("  const x = req.query.a; assert.match(x, /^in\\'[a-f0-9]+$/);\n"
                                      "  cp.exec('ls ' + x);"), "command:request")


class Why(unittest.TestCase):
    """A verdict of "unknown" says why (see WHY in jh_flowcore), and each call gives its columns."""

    def because(self, code, path="x.ts"):
        r = analyse_js(code, path)
        self.assertTrue(r.analysed, r.reason)
        return [(s.verdict, s.why, s.because) for s in r.sinks]

    def test_a_parameter_says_whose_and_whether_exported(self):
        (v, why, because), = self.because(PG + "export function show(id) { return pool.query('SELECT ' + id); }\n")
        self.assertEqual((v, why), ("unknown", "parameter"))
        self.assertEqual(because[0]["function"], "show")
        self.assertEqual(because[0]["param"], "id")
        self.assertEqual(because[0]["index"], 0)
        self.assertTrue(because[0]["exported"])
        (v, why, because), = self.because(PG + "function show(id) { return pool.query('SELECT ' + id); }\n")
        self.assertFalse(because[0]["exported"])

    def test_an_import_names_the_module_and_the_name(self):
        (v, why, because), = self.because(PG + "import { make } from './q';\npool.query(make());\n")
        self.assertEqual((v, why), ("unknown", "import"))
        self.assertEqual((because[0]["module"], because[0]["name"]), ("./q", "make"))

    def test_a_receiver_not_seen_made(self):
        (v, why, because), = self.because(PG + "export function f(db) { pool.query(db.text()); }\n")
        self.assertEqual(v, "unknown")
        self.assertIn(why, ("parameter", "receiver", "mixed"))

    def test_mixed_reasons_list_each(self):
        (v, why, because), = self.because(PG + "import { make } from './q';\n"
                                          "export function f(id) { pool.query(make() + id); }\n")
        self.assertEqual((v, why), ("unknown", "mixed"))
        self.assertEqual(sorted(set(e["why"] for e in because)), ["import", "parameter"])

    def test_only_unknown_gives_a_reason(self):
        r = analyse_js(handler("  await pool.query('SELECT ' + req.body.a);\n  await pool.query('SELECT 1');", PG))
        self.assertEqual([(s.verdict, s.why) for s in r.sinks], [("request", None), ("fixed", None)])
        self.assertNotIn("why", r.sinks[0].as_dict())

    def test_every_unknown_of_a_sweep_has_a_word(self):
        words = set(jh_flowcore.WHY_WORDS)
        for name in sorted(os.listdir(os.path.join(FIXTURES, "reviewjs"))):
            if name.endswith(".tsv"):
                continue
            res = _read_input("reviewjs", name)
            for s in list(res.sinks) + list(res.builds):
                if s.verdict == "unknown":
                    self.assertIn(s.why, words, name)
                    self.assertTrue(s.because, name)
                    self.assertTrue(all(e["why"] in words for e in s.because), name)
                else:
                    self.assertIsNone(s.why, name)

    def test_columns_of_the_call_and_of_the_text(self):
        code = PG + "export function f(id) {\n  return pool.query('SELECT ' + id, []);\n}\n"
        s = first(code)
        line = code.split("\n")[s.line - 1]
        self.assertEqual(line[s.col:s.end_col], "pool.query('SELECT ' + id, [])")
        self.assertEqual(line[s.text_col:s.text_end_col], "'SELECT ' + id")
        d = s.as_dict()
        for k in ("end_col", "text_col", "text_end_col"):
            self.assertIn(k, d)


def _js_files():
    out = []
    for root in ("/usr/lib", "/usr/share"):
        for d, _dirs, names in os.walk(root):
            for n in names:
                if n.lower().endswith(jh_flow.JS_EXTENSIONS):
                    out.append(os.path.join(d, n))
    out.sort()
    return out


class Sweep(unittest.TestCase):
    def test_files_of_this_machine_read_as_data(self):
        files = _js_files()
        if not files:
            self.skipTest("no JS/TS files under /usr/lib or /usr/share")
        if os.environ.get("JH_JS_SWEEP") != "all":
            files = random.Random(4217).sample(files, min(len(files), 250))
        analysed = refused = 0
        slowest = (0.0, "")
        total = 0.0
        for p in files:
            try:
                with open(p, "rb") as fh:
                    data = fh.read(jh_flow.MAX_BYTES + 1)
            except OSError:
                continue
            t0 = time.process_time()
            r = analyse_js(data, p)
            dt = time.process_time() - t0
            total += dt
            slowest = max(slowest, (dt, p))
            self.assertFalse(r.reason.startswith("internal"), (p, r.reason))
            if r.analysed:
                analysed += 1
                try:
                    text = data.decode("utf-8-sig")
                except UnicodeError:
                    continue
                self.assertEqual(jh_ir.check(jh_jslower.lower(text, p, direct_eval=False)), [], p)
            else:
                refused += 1
        sys.stderr.write("\n  JS/TS sweep: %d files, %d analysed, %d refused, %.1f s in all, slowest %.2f s (%s)\n"
                         % (len(files), analysed, refused, total, slowest[0], slowest[1]))
        self.assertGreater(analysed, 0)


# ---- round eight: checks the reading missed. Each case: (name, code, verdict, twin, verdicts the twin may get);
# the twin changes one thing so that the proof no longer holds, and must stay request or unknown.
R8_HEAD = PG + "import assert from 'node:assert';\nimport cp from 'child_process';\nimport vm from 'node:vm';\n"
RISKY = ("sql:request", "sql:unknown")


def r8(body, head=""):
    return handler(body, R8_HEAD + head)


class _Twins(unittest.TestCase):
    CASES = ()

    def check_cases(self):
        self.assertGreaterEqual(len(self.CASES), 1)
        for name, code, want, twin, twin_wants in self.CASES:
            with self.subTest(case=name):
                self.assertEqual(got(code), want)
                self.assertIn(got(twin), twin_wants)


CHK = "function chk(v) { if (!/^[0-9a-f]{8}$/.test(v)) throw new Error('bad'); return true; }\n"
OKF = "function ok(v) { return /^[0-9]+$/.test(v); }\n"


class HelperChecks(_Twins):
    """(round eight, 1) What a helper of this file proves of its parameter on every normal exit holds for the
    argument once the call has returned; for each element, when a list hands it every one of them."""

    CASES = (
        ("statement", r8("  const id = req.query.id?.slice(3);\n  chk(id);\n  pool.query(`SELECT '${id}'`);", CHK),
         "sql:sanitised",
         r8("  const id = req.query.id?.slice(3);\n  chk(id);\n  pool.query(`SELECT '${id}'`);",
            "function chk(v) { if (v.length > 40) return; if (!/^[0-9a-f]+$/.test(v)) throw new Error('bad'); }\n"),
         RISKY),
        ("asserted_call_of_a_place", r8("  assert.ok(chk(req.body.id));\n  pool.query(`SELECT '${req.body.id}'`);", CHK),
         "sql:sanitised",
         r8("  assert.ok(chk(req.body.id));\n  pool.query(`SELECT '${req.body.other}'`);", CHK), RISKY),
        ("place_the_helper_can_reach", r8("  chk(req.body.id);\n  pool.query(`SELECT ${req.body.id}`);", CHK),
         "sql:sanitised",
         # a helper inside the handler reads `req`: it may store into the place after its check
         r8("  const chk = (v) => { if (!/^[0-9]+$/.test(v)) throw new Error('x'); req.body.id = req.query.y; };\n"
            "  chk(req.body.id);\n  pool.query(`SELECT ${req.body.id}`);"), RISKY),
        ("place_handed_on", r8("  chk(req.body.id);\n  pool.query(`SELECT ${req.body.id}`);", CHK), "sql:sanitised",
         r8("  chk(req.body.id, req);\n  pool.query(`SELECT ${req.body.id}`);",
            "function chk(v, r) { if (!/^[0-9]+$/.test(v)) throw new Error('x'); r.body.id = r.query.y; }\n"), RISKY),
        ("caught_inside", r8("  const id = req.query.id;\n  chk(id);\n  pool.query(`SELECT ${id}`);", CHK),
         "sql:sanitised",
         r8("  const id = req.query.id;\n  chk(id);\n  pool.query(`SELECT ${id}`);",
            "function chk(v) { try { if (!/^[0-9]+$/.test(v)) throw new Error('x'); } catch (e) { console.log(e); } }\n"),
         RISKY),
        ("each_element", r8("  const ids = req.body.ids;\n  ids.forEach(chk);\n  pool.query(`SELECT ${ids.join(',')}`);", CHK),
         "sql:sanitised",
         r8("  const ids = req.body.ids;\n  const xs = req.body.xs;\n  xs.forEach(chk);\n"
            "  pool.query(`SELECT ${ids.join(',')}`);", CHK), RISKY),
        ("each_element_inline", r8("  const ids = req.body.ids;\n"
                                   "  ids.forEach((v) => { if (!/^[0-9]+$/.test(v)) throw new Error('x'); });\n"
                                   "  pool.query(`SELECT ${ids.join(',')}`);"), "sql:sanitised",
         # handed the list as well, it may add to it after its check
         r8("  const ids = req.body.ids;\n  ids.forEach(chk);\n  pool.query(`SELECT ${ids.join(',')}`);",
            "function chk(v, i, arr) { if (!/^[0-9]+$/.test(v)) throw new Error('x'); arr.push(globalThis.evil); }\n"),
         RISKY),
        ("every_element_true", r8("  const ids = req.body.ids;\n  if (!ids.every(ok)) return;\n"
                                  "  pool.query(`SELECT ${ids.join(',')}`);", OKF), "sql:sanitised",
         r8("  const ids = req.body.ids;\n  if (!ids.some(ok)) return;\n  pool.query(`SELECT ${ids.join(',')}`);", OKF),
         RISKY),
        ("map_calls_it_on_each", r8("  const ids = req.body.ids;\n  ids.map(chk);\n  pool.query(`SELECT ${ids.join(',')}`);",
                                    CHK), "sql:sanitised",
         r8("  const ids = req.body.ids;\n  ids.find(chk);\n  pool.query(`SELECT ${ids.join(',')}`);", CHK), RISKY),
        ("awaited", r8("  const id = req.query.id;\n  await chk(id);\n  pool.query(`SELECT ${id}`);",
                       CHK.replace("function", "async function")), "sql:sanitised",
         # not awaited: what it throws is a rejected promise, and the call returns
         r8("  const id = req.query.id;\n  chk(id);\n  pool.query(`SELECT ${id}`);",
            CHK.replace("function", "async function")), RISKY),
        ("awaited_test", r8("  const id = req.query.id;\n  if (!(await ok(id))) return;\n  pool.query(`SELECT ${id}`);",
                            OKF.replace("function", "async function")), "sql:sanitised",
         r8("  const id = req.query.id;\n  if (!ok(id)) return;\n  pool.query(`SELECT ${id}`);",
            OKF.replace("function", "async function")), RISKY),
        ("boolean_of_a_test", r8("  const id = req.query.id;\n  if (!Boolean(/^[0-9]+$/.test(id))) return;\n"
                                 "  pool.query(`SELECT ${id}`);"), "sql:sanitised",
         r8("  const id = req.query.id;\n  if (!new Boolean(/^[0-9]+$/.test(id))) return;\n  pool.query(`SELECT ${id}`);"),
         RISKY),
        ("generator", r8("  const id = req.query.id;\n  chk(id);\n  pool.query(`SELECT ${id}`);", CHK), "sql:sanitised",
         r8("  const id = req.query.id;\n  chk(id);\n  pool.query(`SELECT ${id}`);",
            "function* chk(v) { if (!/^[0-9]+$/.test(v)) throw new Error('x'); }\n"), RISKY),
        ("helper_replaced", r8("  const id = req.query.id;\n  chk(id);\n  pool.query(`SELECT ${id}`);", CHK),
         "sql:sanitised",
         r8("  const id = req.query.id;\n  chk(id);\n  pool.query(`SELECT ${id}`);",
            "let chk = function (v) { if (!/^[0-9]+$/.test(v)) throw new Error('x'); };\nchk = function (v) {};\n"),
         RISKY),
        ("the_other_argument", r8("  const id = req.query.id;\n  chk(id);\n  pool.query(`SELECT ${id}`);", CHK),
         "sql:sanitised",
         r8("  const id = req.query.id;\n  chk('1', id);\n  pool.query(`SELECT ${id}`);",
            "function chk(a, v) { if (!/^[0-9]+$/.test(a)) throw new Error('x'); }\n"), RISKY),
    )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_a_helper_handed_to_reduce_proves_nothing_of_the_start(self):
        code = r8("  const s = req.query.s;\n  ['1'].reduce(chk, s);\n  pool.query(`SELECT ${s}`);",
                  "function chk(acc, v) { if (!/^[0-9]+$/.test(v)) throw new Error('x'); return acc; }\n")
        self.assertEqual(got(code), "sql:request")

    def test_an_almost_proof_stays_one(self):
        # a dash let into the pattern: almost a proof written inline, and the same through a helper
        uuid = "function uuid(v) { assert.match(v, /^[0-9a-f-]{36}$/); return true; }\n"
        self.assertEqual(got(r8("  assert.match(req.body.id, /^[0-9a-f-]{36}$/);\n"
                                "  pool.query(`SELECT '${req.body.id}'`);")), "sql:unknown")
        self.assertEqual(got(r8("  assert.ok(uuid(req.body.id));\n  pool.query(`SELECT '${req.body.id}'`);", uuid)),
                         "sql:unknown")
        self.assertEqual(got(r8("  const list = req.body.ids;\n  list.forEach(uuid);\n"
                                "  pool.query(`SELECT '${list.join(\"','\")}'`);", uuid)), "sql:unknown")


class FixedConditions(_Twins):
    """(round eight, 2) A test whose every operand is fixed and known is worked out by the language's rules;
    the branch it cannot take is not read."""

    def test_a_method_assigned_anywhere_may_not_be_the_languages(self):
        body = "  const p = req.query.x;\n  let bar;\n  if ([1, 2].includes(2)) bar = 'x'; else bar = p;\n  pool.query(bar);"
        self.assertEqual(got(r8(body)), "sql:fixed")
        self.assertEqual(got(r8(body, "Array.prototype.includes = function () { return false; };\n")), "sql:request")

    def setUp(self):
        o = "  const p = req.query.x;\n  let bar;\n"
        self.CASES = (
            ("arithmetic", r8(o + "  const num = 86;\n  if (7 * 42 - num > 200) bar = 'x'; else bar = p;\n"
                              "  pool.query(bar);"), "sql:fixed",
             r8(o + "  const num = Number(req.query.n);\n  if (7 * 42 - num > 200) bar = 'x'; else bar = p;\n"
                    "  pool.query(bar);"), RISKY),
            ("live_branch", r8(o + "  const num = 86;\n  if (7 * 42 - num < 200) bar = 'x'; else bar = p;\n"
                               "  pool.query(bar);"), "sql:request",
             r8(o + "  const num = 86;\n  if (7 * 42 - num < 200) bar = 'x'; else bar = p;\n  pool.query(bar);"),
             ("sql:request",)),
            ("conditional", r8(o + "  bar = 'ABC'.charAt(0) === 'A' ? 'x' : p;\n  pool.query(bar);"), "sql:fixed",
             r8(o + "  bar = p.charAt(0) === 'A' ? 'x' : p;\n  pool.query(bar);"), RISKY),
            ("switch", r8(o + "  const g = 'ABC'[0];\n  switch (g) { case 'A': bar = 'x'; break; case 'B': bar = p; break;"
                              " default: bar = p; }\n  pool.query(bar);"), "sql:fixed",
             r8(o + "  const g = 'ABC'[0];\n  switch (g) { case 'A': bar = 'x'; case 'B': bar = p; break;"
                    " default: bar = p; }\n  pool.query(bar);"), ("sql:request",)),
            ("text_includes", r8("  const p = req.query.x;\n  let bar = 'This should never happen';\n"
                                 "  if (!bar.includes('should')) bar = p;\n  pool.query(bar);"), "sql:fixed",
             r8("  const p = req.query.x;\n  let bar = 'This should never happen';\n"
                "  if (bar.includes('should')) bar = p;\n  pool.query(bar);"), ("sql:request",)),
            ("array_includes", r8(o + "  if ([1, 2].includes(2)) bar = 'x'; else bar = p;\n  pool.query(bar);"),
             "sql:fixed",
             r8(o + "  if ([1, 2].includes(p)) bar = 'x'; else bar = p;\n  pool.query(bar);"), RISKY),
            ("length", r8(o + "  if ('abc'.length === 3) bar = 'x'; else bar = p;\n  pool.query(bar);"), "sql:fixed",
             r8(o + "  if (p.length === 3) bar = 'x'; else bar = p;\n  pool.query(bar);"), RISKY),
            ("var_is_hoisted", r8(o + "  const n = 1;\n  if (n < 2) bar = 'x'; else bar = p;\n  pool.query(bar);"),
             "sql:fixed",
             # a `var` may be read before its declaration (undefined), from anywhere in the function
             r8("  const p = req.query.x;\n  let bar;\n  if (n < 2) bar = 'x'; else bar = p;\n  var n = 1;\n"
                "  pool.query(bar);"), RISKY),
            ("closure_assigns_it", r8(o + "  let n = 1;\n  if (n < 2) bar = 'x'; else bar = p;\n  pool.query(bar);"),
             "sql:fixed",
             r8(o + "  let n = 1;\n  const f = () => { n = 5; };\n  f();\n  if (n < 2) bar = 'x'; else bar = p;\n"
                    "  pool.query(bar);"), RISKY),
            ("eval_may_assign_it", r8(o + "  const n = 1;\n  eval(String(Number(req.query.k)));\n"
                                          "  if (n < 2) bar = 'x'; else bar = p;\n  pool.query(bar);"),
             "code:sanitised,sql:fixed",
             r8(o + "  let n = 1;\n  eval(req.query.k);\n  if (n < 2) bar = 'x'; else bar = p;\n  pool.query(bar);"),
             ("code:request,sql:request", "code:request,sql:unknown")),
            ("legacy_octal_is_not_read", r8(o + "  if (8 === 8) bar = 'x'; else bar = p;\n  pool.query(bar);"),
             "sql:fixed",
             r8(o + "  if (8 === 8.5 - 0.5 + p.length) bar = 'x'; else bar = p;\n  pool.query(bar);"), RISKY),
        )

    def test_cases_and_twins(self):
        self.check_cases()


QCHK = "  if (!bar.startsWith(\"'\") || !bar.endsWith(\"'\") || bar.slice(1, -1).includes(\"'\")) return;\n"


class QuotedLiteral(_Twins):
    """(round eight, 3) Text proved one quoted literal with no such quote inside, handed whole to eval, is a
    string and nothing run. A backquote is never such a quote: a template runs what is inside ${...}."""

    def setUp(self):
        q = lambda body, head="": r8("  const bar = req.query.x;\n" + body, head)
        self.CASES = (
            ("three_parts", q(QCHK + "  eval(bar);"), "code:sanitised",
             q("  if (!bar.startsWith(\"'\") || !bar.endsWith(\"'\")) return;\n  eval(bar);"), ("code:request",)),
            ("double_quotes", q(QCHK.replace("\"'\"", "'\"'") + "  eval(bar);"), "code:sanitised",
             q("  if (!bar.endsWith('\"') || bar.slice(1, -1).includes('\"')) return;\n  eval(bar);"),
             ("code:request",)),
            ("backquote_never", q(QCHK + "  eval(bar);"), "code:sanitised",
             q(QCHK.replace("\"'\"", "'`'") + "  eval(bar);"), ("code:request",)),
            ("substring", q("  if (!bar.startsWith(\"'\") || !bar.endsWith(\"'\") || "
                            "bar.substring(1, bar.length - 1).includes(\"'\")) return;\n  eval(bar);"), "code:sanitised",
             q("  if (!bar.startsWith(\"'\") || !bar.endsWith(\"'\") || bar.slice(1).includes(\"'\")) return;\n"
               "  eval(bar);"), ("code:request",)),
            # by index: an array passes `x[0] === "'"` too, its elements tested one by one, so only the methods
            # text alone has count
            ("not_by_index", q(QCHK + "  eval(bar);"), "code:sanitised",
             q("  if (bar[0] !== \"'\" || bar[bar.length - 1] !== \"'\" || bar.slice(1, -1).includes(\"'\"))"
               " return;\n  eval(bar);"), ("code:request",)),
            ("function_turns_anything_into_text", q(QCHK + "  eval(bar);"), "code:sanitised",
             q(QCHK + "  Function(bar)();"), ("code:request",)),
            ("pattern", q("  const s = String(bar);\n  if (!/^'[^']*'$/.test(s)) return;\n  eval(s);"), "code:sanitised",
             q("  const s = String(bar);\n  if (!/^'[^']*'$/m.test(s)) return;\n  eval(s);"), ("code:request",)),
            # a pattern's test reads an array as its elements joined, and the array may be changed after: of a
            # request value (perhaps an array) it proves nothing; assert.match takes text alone
            ("pattern_of_text_only", q("  const s = String(bar);\n  if (!/^'[^']*'$/.test(s)) return;\n"
                                       "  vm.runInNewContext(s);"), "code:sanitised",
             r8("  const bar = req.body.x;\n  if (!/^'[^']*'$/.test(bar)) return;\n  bar.push(req.query.y);\n"
                "  vm.runInNewContext(bar);"), ("code:request",)),
            ("pattern_any_character", q("  assert.match(bar, /^'[^']*'$/);\n  eval(bar);"), "code:sanitised",
             q("  assert.match(bar, /^'.*'$/);\n  eval(bar);"), ("code:request",)),
            ("helper", q("  if (!lit(bar)) return;\n  eval(bar);",
                         "function lit(v) { return v.startsWith(\"'\") && v.endsWith(\"'\") && "
                         "!v.slice(1, -1).includes(\"'\"); }\n"), "code:sanitised",
             q("  if (!lit(bar)) return;\n  eval(bar);",
               "function lit(v) { return v.startsWith(\"'\") && !v.slice(1, -1).includes(\"'\"); }\n"),
             ("code:request",)),
            ("vm", q(QCHK + "  vm.runInNewContext(bar);"), "code:sanitised",
             q(QCHK + "  vm.runInNewContext(\"'\" + bar + \"'\");"), ("code:request",)),
            ("template_around_it", q(QCHK + "  eval(bar);"), "code:sanitised",
             q(QCHK + "  eval(`'${bar}'`);"), ("code:request",)),
            ("bound_again", r8("  let bar = req.query.x;\n" + QCHK + "  eval(bar);"), "code:sanitised",
             r8("  let bar = req.query.x;\n" + QCHK + "  bar = req.query.y;\n  eval(bar);"), ("code:request",)),
        )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_the_proof_is_for_code_only(self):
        self.assertEqual(got(r8("  const bar = req.query.x;\n" + QCHK + "  cp.exec('ls ' + bar);")), "command:request")
        for use in ("[bar, ''].join(\"'\")", "'1 //' + bar", "bar + bar"):
            with self.subTest(use=use):
                self.assertEqual(got(r8("  const bar = req.query.x;\n" + QCHK + "  eval(%s);" % use)), "code:request")


class ShellInArgumentList(_Twins):
    """(round eight, 5) A shell started from an argument list runs the text after its -c (cmd: /c) as a
    command line."""

    def setUp(self):
        s = lambda call: r8("  const p = req.query.x;\n  " + call + ";")
        self.CASES = (
            # (the request names the script the shell runs: it chooses what runs, as a program's name does)
            ("sh_c", s("cp.spawn('sh', ['-c', 'ls ' + p])"), "command:request", s("cp.spawn('sh', [p])"),
             ("command:request",)),
            ("bash_lc", s("cp.spawn('bash', ['-lc', 'ls ' + p])"), "command:request", s("cp.spawn('bash', ['-l', p])"),
             ("command:request", "command:unknown")),
            ("options_apart", s("cp.spawn('sh', ['-e', '-c', p])"), "command:request", s("cp.spawn('sh', ['-e', p])"),
             ("command:request", "command:unknown")),
            ("cmd_c", s("cp.spawn('cmd.exe', ['/c', 'dir ' + p])"), "command:request", s("cp.spawn('cmd.exe', [p])"),
             ("command:request", "command:unknown")),
            ("cmd_options", s("cp.spawn('cmd', ['/d', '/s', '/c', p])"), "command:request", s("cp.spawn('cmd', ['/d', p])"),
             ("command:request", "command:unknown")),
            ("exec_file", s("cp.execFile('bash', ['-c', p])"), "command:request", s("cp.execFile('bash', [p])"),
             ("command:request", "command:unknown")),
            ("sync", s("cp.spawnSync('/bin/sh', ['-c', p])"), "command:request", s("cp.spawnSync('/bin/sh', [p])"),
             ("command:request", "command:unknown")),
            ("list_in_a_variable", r8("  const p = req.query.x;\n  const args = ['-c', 'ls ' + p];\n  cp.spawn('sh', args);"),
             "command:request",
             r8("  const p = req.query.x;\n  const args = [p];\n  cp.spawn('sh', args);"),
             ("command:request", "command:unknown")),
            ("list_grown", r8("  const p = req.query.x;\n  const args = ['-c'];\n  args.push('ls ' + p);\n"
                              "  cp.spawn('sh', args);"), "command:request",
             r8("  const p = req.query.x;\n  const args = [];\n  args.push(p);\n  cp.spawn('sh', args);"),
             ("command:request", "command:unknown")),
            ("through_env", s("cp.spawn('env', ['sh', '-c', p])"), "command:request", s("cp.spawn('env', ['sh', p])"),
             ("command:request", "command:unknown")),
            ("an_argument_of_the_line", s("cp.spawn('sh', ['-c', 'ls \"$1\"', 'sh', p])"), "command:bound",
             s("cp.spawn('sh', ['-c', 'ls ' + p, 'sh'])"), ("command:request",)),
        )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_a_program_whose_c_is_its_own(self):
        self.assertEqual(got(r8("  cp.spawn('ls', ['-c', req.query.x]);")), "command:bound")



def _js_test(v, text):
    return "  let bar;\n  if (%s === '%s') bar = 'x'; else bar = p;\n  pool.query(bar);" % (v, text)


# (name, code before the test, the texts the name `s` may hold there)
_JS_REBOUND = (
    ("branch", "  let s = 'a';\n  if (p) s = 'b';", "ab"),
    ("conditional_expression", "  const s = p ? 'a' : 'b';", "ab"),
    ("augmented", "  let s = 'a';\n  if (p) s += 'b';", ("a", "ab")),
    ("thrown_after_the_first", "  let s = 'a';\n  try { JSON.parse(p); s = 'b'; } catch (e) { }", "ab"),
    ("bound_in_the_catch", "  let s = 'a';\n  try { JSON.parse(p); } catch (e) { s = 'b'; }", "ab"),
    ("while_loop", "  let s = 'a';\n  let n = p.length;\n  while (n) { s = 'b'; n--; }", "ab"),
    ("break_out_of_a_loop", "  let s = 'a';\n  for (const ch of p) { if (ch === '!') { s = 'b'; break; } }", "ab"),
    ("switch", "  let s = 'a';\n  switch (p) { case 'q': s = 'b'; break; default: break; }", "ab"),
    ("closure", "  let s = 'a';\n  const flip = () => { s = 'b'; };\n  if (p) flip();", "ab"),
    ("after_an_await", "  let s = 'a';\n  setTimeout(() => { s = 'b'; }, 0);\n  await Promise.resolve(p);", "ab"),
)


class StaleTextNeverDecides(_Twins):
    """(round eight, review) Where paths that bind a name to different fixed texts meet (a branch, a loop
    widened or given up on, a catch block, a finally block), no test is worked out from either text. Each shape
    is tested against each text it may hold."""

    def setUp(self):
        o = "  const p = req.query.x;\n"
        cases = []
        for name, before, texts in _JS_REBOUND:
            for text in texts:
                cases.append(("%s_%s" % (name, text), r8(o + "  const s = '%s';\n" % text + _js_test("s", text)),
                              "sql:fixed", r8(o + before + "\n" + _js_test("s", text)), ("sql:request",)))
        for text in "ab":
            cases.append(("finally_%s" % text, r8(o + "  const s = '%s';\n" % text + _js_test("s", text)), "sql:fixed",
                          r8(o + "  let s = 'a';\n  try { JSON.parse(p); s = 'b'; } finally {\n"
                             + _js_test("s", text) + "\n  }"), ("sql:request",)))
        self.CASES = tuple(cases)

    def test_cases_and_twins(self):
        self.check_cases()

    def chain(self, n, text):
        names = ["t%d" % i for i in range(n)]
        body = "  const p = req.query.x;\n" + "".join("  let %s = 'a';\n" % t for t in names)
        body += "  let k = p.length;\n  while (k) {\n"
        body += "".join("    %s = %s;\n" % (names[i], names[i + 1]) for i in range(n - 1))
        body += "    %s = 'b';\n    k--;\n  }\n" % names[-1]
        return r8(body + _js_test("t0", text))

    def test_widened_loop(self):
        for text in "ab":
            with self.subTest(text=text):
                self.assertEqual(got(self.chain(16, text)), "sql:request")

    def test_loop_given_up(self):
        for text in "ab":
            with self.subTest(text=text):
                self.assertEqual(got(self.chain(110, text)), "sql:request")


# ---- more checks the reading missed, the same shape: (name, code, verdict, twin, verdicts the twin may get).
UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
CMD_RISKY = ("command:request", "command:unknown")


def r9_test(pattern, use, flags=""):
    return r8("  const x = req.query.x;\n  if (!/%s/%s.test(x)) return;\n  %s" % (pattern, flags, use))


class RegexReader(_Twins):
    """A pattern anchored at both ends (`^...$`, no `m` flag) proves what its language can hold.
    A dash that never starts or ends the text and never follows another dash cannot open `--` nor be an option:
    clean for SQL and a command, never for eval."""

    Q = "pool.query('SELECT ' + x);"
    C = "cp.execSync('ls ' + x);"
    CASES = (
        ("uuid_sql", r9_test("^%s$" % UUID, Q), "sql:sanitised", r9_test("^[0-9a-f-]{36}$", Q), RISKY),
        ("uuid_case", r9_test("^%s$" % UUID, Q, "i"), "sql:sanitised", r9_test("^%s$" % UUID, Q, "im"), RISKY),
        ("uuid_unanchored", r9_test("^%s$" % UUID, Q), "sql:sanitised", r9_test(UUID, Q), ("sql:request",)),
        ("uuid_command", r9_test("^%s$" % UUID, C), "command:sanitised", r9_test("^-?%s$" % UUID, C), CMD_RISKY),
        ("top_alternation", r9_test("^(?:ab|cd)[0-9]+$", Q), "sql:sanitised", r9_test("^ab[0-9]+$|cd", Q),
         ("sql:request",)),
        ("lazy_counts", r9_test("^[a-z]{2,8}?$", Q), "sql:sanitised", r9_test("^[a-z]{2,8}?", Q), ("sql:request",)),
        ("named_groups", r9_test("^(?<y>[0-9]{4})-(?<m>[0-9]{2})$", Q), "sql:sanitised",
         r9_test("^(?<y>[0-9]{4})-{1,2}(?<m>[0-9]{2})$", Q), RISKY),
        ("backreference", r9_test("^([a-z])[a-z]$", Q), "sql:sanitised", r9_test("^([a-z])\\1$", Q), RISKY),
        ("lookahead", r9_test("^[a-z][a-z0-9]*$", Q), "sql:sanitised", r9_test("^(?=[a-z])[a-z0-9-]*$", Q), RISKY),
        ("digits_escape", r9_test("^\\d{3}-\\d{4}$", Q), "sql:sanitised", r9_test("^\\d{3}-*\\d{4}$", Q), RISKY),
        ("dash_at_the_end", r9_test("^[a-z]+(?:-[a-z]+)*$", Q), "sql:sanitised", r9_test("^[a-z]+(?:-[a-z]+)*-?$", Q),
         RISKY),
        ("dash_repeated_group", r9_test("^(?:[a-z]+-)*[a-z]+$", C), "command:sanitised",
         r9_test("^(?:-[a-z]+)*[a-z]+$", C), CMD_RISKY),
        ("cut_of_a_dash_proof", r9_test("^%s$" % UUID, C), "command:sanitised",
         r9_test("^%s$" % UUID, "cp.execSync('ls ' + x.slice(8));"), CMD_RISKY),
        ("split_of_a_dash_proof", r9_test("^%s$" % UUID, Q), "sql:sanitised",
         r9_test("^%s$" % UUID, "pool.query('SELECT ' + x.split('-').join('--'));"), RISKY),
        ("module_pattern", r8("  if (!U.test(req.params.id)) return;\n  pool.query('SELECT ' + req.params.id);",
                              "const U = /^%s$/;\n" % UUID), "sql:sanitised",
         r8("  if (!U.test(req.params.id)) return;\n  pool.query('SELECT ' + req.params.id);",
            "const U = /^%s$/m;\n" % UUID), RISKY),
    )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_a_dash_proof_is_never_one_for_eval(self):
        self.assertEqual(got(r9_test("^%s$" % UUID, "eval(x);")), "code:request")
        self.assertEqual(got(r9_test("^[0-9]+$", "eval(x);")), "code:sanitised")
        # letters and digits name things in an eval
        self.assertEqual(got(r9_test("^\\w+$", "eval(x);")), "code:request")


U9 = "const U = /^%s$/;\n" % UUID


def h9(body, head=""):
    return r8(body, U9 + head)


class OneLineHelpers(_Twins):
    """A helper written as an expression arrow proves what its body proves of its parameter: a
    call of it, each element handed to it by `forEach`, every element `every` tested; `assert.fail` throws."""

    ASSERT = "const uuid = v => assert.match(v, U);\n"
    OR_FAIL = "const uuid = v => U.test(v) || assert.fail('bad');\n"
    THROW = "const uuid = v => { if (!U.test(v)) throw new Error('bad'); };\n"
    VALID = "const validId = v => U.test(v);\n"
    Q = "  pool.query('SELECT ' + id);"
    J = "  pool.query('SELECT ' + ids.join(','));"
    CASES = (
        ("assert_arrow", h9("  const id = req.body.id;\n  uuid(id);\n" + Q, ASSERT), "sql:sanitised",
         h9("  const id = req.body.id;\n  uuid(id);\n" + Q, "const uuid = v => assert.match(String(req0), U);\n"
            "let req0;\n"), RISKY),
        ("or_fail", h9("  const id = req.body.id;\n  uuid(id);\n" + Q, OR_FAIL), "sql:sanitised",
         h9("  const id = req.body.id;\n  uuid(id);\n" + Q, "const uuid = v => U.test(v) || console.log('bad');\n"),
         RISKY),
        ("or_own_fail", h9("  const id = req.body.id;\n  uuid(id);\n" + Q, OR_FAIL), "sql:sanitised",
         h9("  const id = req.body.id;\n  uuid(id);\n" + Q, "const fail = () => false;\n"
            "const uuid = v => U.test(v) || fail();\n"), RISKY),
        ("block_throw", h9("  const id = req.body.id;\n  uuid(id);\n" + Q, THROW), "sql:sanitised",
         h9("  const id = req.body.id;\n  uuid(id, true);\n" + Q,
            "const uuid = (v, s) => { if (s && !U.test(v)) throw new Error('bad'); };\n"), RISKY),
        ("one_path", h9("  const id = req.body.id;\n  uuid(id);\n" + Q, ASSERT), "sql:sanitised",
         h9("  const id = req.body.id;\n  uuid(id);\n" + Q, "const uuid = v => globalThis.strict ? assert.match(v, U) : 0;\n"),
         RISKY),
        ("other_argument", h9("  const id = req.body.id;\n  uuid(id);\n" + Q, ASSERT), "sql:sanitised",
         h9("  const id = req.body.id;\n  uuid(req.body.other);\n" + Q, ASSERT), RISKY),
        ("set_check", r8("  const id = req.body.id;\n  check(id);\n" + Q,
                         "const ALLOWED = new Set(['a', 'b']);\nconst check = (v) => assert.ok(ALLOWED.has(v));\n"),
         "sql:sanitised",
         r8("  ALLOWED.add(req.body.y);\n  const id = req.body.id;\n  check(id);\n" + Q,
            "const ALLOWED = new Set(['a', 'b']);\nconst check = (v) => assert.ok(ALLOWED.has(v));\n"), RISKY),
        ("for_each", h9("  const ids = req.body.ids;\n  ids.forEach(uuid);\n" + J, ASSERT), "sql:sanitised",
         h9("  const ids = req.body.ids;\n  ids.forEach(uuid);\n  ids.push(req.body.y);\n" + J, ASSERT), RISKY),
        ("for_each_arrow", h9("  const ids = req.body.ids;\n  ids.forEach(v => uuid(v));\n" + J, ASSERT),
         "sql:sanitised",
         h9("  const ids = req.body.ids;\n  ids.forEach(v => uuid(req.body.other));\n" + J, ASSERT), RISKY),
        ("for_each_destructured", h9("  const {ids} = req.body;\n  ids.forEach(uuid);\n" + J, ASSERT),
         "sql:sanitised", h9("  const {ids} = req.body;\n  ids.forEach(uuid);\n  ids.unshift(req.body.y);\n" + J, ASSERT),
         RISKY),
        ("every_helper", h9("  const ids = req.body.ids;\n  assert.ok(ids.every(validId));\n" + J, VALID),
         "sql:sanitised", h9("  const ids = req.body.ids;\n  assert.ok(ids.some(validId));\n" + J, VALID), RISKY),
        ("every_inline", h9("  const ids = req.body.ids;\n  if (!ids.every(v => U.test(v))) return;\n" + J),
         "sql:sanitised", h9("  const ids = req.body.ids;\n  if (!ids.some(v => U.test(v))) return;\n" + J), RISKY),
        ("every_inline_other", h9("  const ids = req.body.ids;\n  assert.ok(ids.every(v => U.test(v)));\n" + J),
         "sql:sanitised",
         h9("  const ids = req.body.ids;\n  assert.ok(ids.every(v => U.test(req.body.other)));\n" + J), RISKY),
        ("map_keeps", h9("  const ids = req.body.ids;\n  ids.forEach(uuid);\n"
                         "  pool.query('SELECT ' + ids.map(q).join(','));", ASSERT + "const q = v => `'${v}'`;\n"),
         "sql:sanitised",
         h9("  const ids = req.body.ids;\n  ids.forEach(uuid);\n  pool.query('SELECT ' + ids.map(q).join(','));",
            ASSERT + "const q = v => `'${v}'` + globalThis.extra;\n"), RISKY),
        ("not_awaited", h9("  const id = req.body.id;\n  uuid(id);\n" + Q, ASSERT), "sql:sanitised",
         h9("  const id = req.body.id;\n  uuid(id);\n" + Q, "const uuid = async v => assert.match(v, U);\n"), RISKY),
        ("request_place", h9("  uuid(req.params.id);\n  pool.query('SELECT ' + req.params.id);", ASSERT),
         "sql:sanitised", h9("  uuid(req.params.id);\n  pool.query('SELECT ' + req.params.other);", ASSERT), RISKY),
        ("rebound_after", h9("  let id = req.body.id;\n  uuid(id);\n" + Q, ASSERT), "sql:sanitised",
         h9("  let id = req.body.id;\n  uuid(id);\n  id = id + req.body.y;\n" + Q, ASSERT), RISKY),
        ("assert_fail_statement", r8("  const id = req.body.id;\n  if (!U.test(id)) assert.fail('bad');\n" + Q, U9),
         "sql:sanitised", r8("  const id = req.body.id;\n  if (!U.test(id)) console.error('bad');\n" + Q, U9),
         RISKY),
        ("dash_pattern_helper", h9("  const id = req.body.id;\n  uuid(id);\n" + Q, ASSERT), "sql:sanitised",
         r8("  const id = req.body.id;\n  uuid(id);\n" + Q, "const uuid = v => assert.match(v, /^[a-f0-9-]+$/);\n"),
         RISKY),
        ("cut_after_helper", h9("  const id = req.body.id;\n  uuid(id);\n  cp.execSync('ls ' + id);", ASSERT),
         "command:sanitised", h9("  const id = req.body.id;\n  uuid(id);\n  cp.execSync('ls ' + id.slice(9));", ASSERT),
         CMD_RISKY),
    )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_changed_through_another_name(self):
        # the array a variable names, changed in place through another name for it after its elements' test
        chk = "function chk(v) { if (!/^[0-9]+$/.test(v)) throw new Error('x'); }\nconst ok = v => /^[0-9]+$/.test(v);\n" \
            "function put(a, y) { a.push(y); }\n"
        for check in ("ids.forEach(chk);", "if (!ids.every(ok)) return;", "if (!ids.every(v => /^[0-9]+$/.test(v))) return;"):
            self.assertEqual(got(r8("  const ids = req.body.ids;\n  %s\n  pool.query('SELECT ' + ids.join(','));"
                                    % check, chk)), "sql:sanitised")
            for before, after in (("", "req.body.ids.push(req.body.y);"), ("const o = ids;", "o.push(req.body.y);"),
                                  ("", "put(ids, req.body.y);"), ("", "put(req.body, req.body.y);"),
                                  ("", "req.body.ids[0] = req.body.y;"), ("", "Object.assign(req.body.ids, [req.body.y]);")):
                with self.subTest(check=check, after=after):
                    code = r8("  const ids = req.body.ids;\n  %s\n  %s\n  %s\n  pool.query('SELECT ' + ids.join(','));"
                              % (before, check, after), chk)
                    self.assertIn(got(code), RISKY)

    def test_a_place_of_the_request_is_not_proved_element_by_element(self):
        # the array there can be changed in place, through the place or another name for it
        for after in ("req.body.ids.push(req.body.y);", "const a = req.body.ids; a.push(req.body.y);",
                      "put(req.body.ids, req.body.y);", "req.body.ids.unshift(req.body.y);", ""):
            for check in ("req.body.ids.forEach(uuid);", "assert.ok(req.body.ids.every(validId));",
                          "if (!req.body.ids.every(v => U.test(v))) return;"):
                with self.subTest(after=after, check=check):
                    code = h9("  %s\n  %s\n  pool.query('SELECT ' + req.body.ids.join(','));" % (check, after),
                              self.ASSERT + self.VALID + "function put(a, y) { a.push(y); }\n")
                    self.assertIn(got(code), RISKY)


def m9(pattern, use, how="req.path.match(/%s/)"):
    call = how % pattern if "%s" in how else how
    return r8("  const m = %s;\n  if (!m) return;\n  %s" % (call, use))


class CaptureGroups(_Twins):
    """A group of a match is what that group's own pattern can hold: one of its literal
    alternatives (fixed), text of its characters, or undefined where it may not take part."""

    ALT = "^\\/rpc\\/(alpha_scope|beta_scope)$"
    T = "pool.query(`SELECT * FROM ${%s}`);"
    CASES = (
        ("optional_index", r8("  const kind = req.path.match(/%s/)?.[1];\n  " % ALT + T % "kind"), "sql:fixed",
         r8("  const kind = req.path.match(/^\\/rpc\\/(alpha_scope|.+)$/)?.[1];\n  " + T % "kind"), ("sql:request",)),
        ("destructured", r8("  const [, kind] = req.path.match(/%s/) ?? [];\n  " % ALT + T % "kind"), "sql:fixed",
         r8("  const [, kind] = req.path.match(/^\\/rpc\\/([^/]+)$/) ?? [];\n  " + T % "kind"), ("sql:request",)),
        ("exec", r8("  const kind = /%s/.exec(req.path)?.[1];\n  " % ALT + T % "kind"), "sql:fixed",
         r8("  const kind = /%s/.exec(req.path)?.input;\n  " % ALT + T % "kind"), ("sql:request",)),
        ("named", r8("  const kind = req.path.match(/^\\/rpc\\/(?<k>alpha|beta)$/)?.groups?.k;\n  " + T % "kind"),
         "sql:fixed",
         r8("  const kind = req.path.match(/^\\/rpc\\/(?<k>[^/]+)$/)?.groups?.k;\n  " + T % "kind"), ("sql:request",)),
        ("class_group", m9("^\\/rpc\\/([0-9]+)$", "pool.query('SELECT * FROM t WHERE id = ' + m[1]);"),
         "sql:sanitised", m9("\\/rpc\\/([0-9]+)", "pool.query('SELECT * FROM t WHERE id = ' + m.input);"),
         ("sql:request",)),
        ("whole_unanchored", m9("\\/rpc\\/(alpha|beta)", T % "m[0]"), "sql:fixed",
         m9("\\/rpc\\/(alpha|beta).*", T % "m[0]"), ("sql:request",)),
        ("stored_into", m9("^\\/rpc\\/(alpha|beta)$", T % "m[1]"), "sql:fixed",
         m9("^\\/rpc\\/(alpha|beta)$", "m[1] = req.query.t;\n  " + T % "m[1]"), ("sql:request",)),
        ("optional_group", m9("^\\/rpc\\/(alpha|beta)?$", T % "m[1]"), "sql:fixed",
         m9("^\\/rpc\\/(alpha|beta)?(.*)$", T % "m[2]"), ("sql:request",)),
        ("no_match", r8("  const m = req.path.match(/^\\/rpc\\/(alpha|beta)$/);\n  const t = m ? m[1] : 'gamma';\n  "
                        + T % "t"), "sql:fixed",
         r8("  const m = req.path.match(/^\\/rpc\\/(alpha|beta)$/);\n  const t = m ? m[1] : req.query.t;\n  "
            + T % "t"), ("sql:request",)),
        ("two_groups", r8("  const [, a, b] = req.path.match(/^\\/(alpha|beta)\\/(.+)$/) ?? [];\n  " + T % "a"),
         "sql:fixed", r8("  const [, a, b] = req.path.match(/^\\/(alpha|beta)\\/(.+)$/) ?? [];\n  " + T % "b"),
         ("sql:request",)),
        ("every_match", r8("  const all = req.path.match(/(alpha|beta)/g);\n  " + T % "all[0]"), "sql:sanitised",
         r8("  const all = req.path.match(/(alpha|.+)/g);\n  " + T % "all[0]"), ("sql:request",)),
        ("dash_group", m9("^\\/rpc\\/([a-f0-9]{8}-[a-f0-9]{4})$", "cp.execSync('ls ' + m[1]);"), "command:sanitised",
         m9("^\\/rpc\\/(-?[a-f0-9]{8})$", "cp.execSync('ls ' + m[1]);"), CMD_RISKY),
        ("letters_eval", m9("^\\/rpc\\/([0-9]+)$", "eval(m[1]);"), "code:sanitised",
         m9("^\\/rpc\\/(\\w+)$", "eval(m[1]);"), ("code:request", "code:unknown")),
        ("folded_case", m9("^\\/rpc\\/(alpha|beta)$", T % "m[1]", "req.path.match(/%s/i)"), "sql:sanitised",
         m9("^\\/rpc\\/(alpha|beta|.*)$", T % "m[1]", "req.path.match(/%s/i)"), ("sql:request",)),
    )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_a_match_method_of_something_else(self):
        # only text has String.prototype.match: a library's or an object's own `match` hands back what it likes
        for head, recv in (("import matcher from 'some-matcher';\n", "matcher"),
                           ("class R { match(re) { return [0, globalThis.req0]; } }\n", "new R()"),
                           ("", "({match: () => [0, req.query.t]})")):
            with self.subTest(recv=recv):
                code = r8("  const m = %s.match(/^(alpha|beta)$/);\n  pool.query(`SELECT * FROM ${m[1]}`);" % recv, head)
                self.assertIn(got(code), RISKY)


def chain_js(n, first="req.query.x"):
    out = [EXPRESS, "let " + ", ".join("a%d = 'start'" % i for i in range(1, n + 1)) + ";\n",
           "app.get('/q', (req, res) => { pool.query('SELECT ' + a%d); });\n" % n]
    for k in range(n - 1, 0, -1):
        out.append("function h%d() { a%d = a%d; }\n" % (k, k + 1, k))
    out.append("app.get('/x', (req, res) => { a1 = %s; });\n" % first)
    return "".join(out)


class Settling(unittest.TestCase):
    """The readings go on until one learns nothing; one the work budget ends first proves
    nothing."""

    def run_with(self, code, budget=None):
        if budget is None:
            return analyse_js(code, "x.ts")
        with mock.patch.object(jh_flow, "MAX_WORK", budget):
            return analyse_js(code, "x.ts")

    def budget_of(self, code, passes):
        lo, hi = 50, 400000
        while lo < hi:
            mid = (lo + hi) // 2
            r = self.run_with(code, mid)
            if r.analysed and r.passes >= passes:
                hi = mid
            else:
                lo = mid + 1
        return lo

    def test_long_chains_settle(self):
        for n in (2, 5, 9, 13):
            with self.subTest(n=n):
                r = self.run_with(chain_js(n))
                self.assertTrue(r.settled)
                self.assertGreaterEqual(r.passes, n)
                self.assertEqual(got(chain_js(n)), "sql:request")

    def test_a_budget_hit_proves_nothing(self):
        code = chain_js(12) + "app.get('/y', (req, res) => { pool.query('SELECT ' + req.query.y); });\n" \
            "app.get('/z', (req, res) => { const z = req.query.z; if (!/^[0-9]+$/.test(z)) return; " \
            "pool.query('SELECT ' + z); });\n"
        self.assertEqual(got(code), "sql:request,sql:request,sql:sanitised")
        for passes in (3, 6, 9):
            with self.subTest(passes=passes):
                r = self.run_with(code, self.budget_of(code, passes))
                self.assertFalse(r.settled)
                self.assertEqual([s.verdict for s in r.sinks], ["unknown", "request", "unknown"])
                for s in (r.sinks[0], r.sinks[2]):
                    self.assertIn("unsettled", [e["why"] for e in s.as_dict()["because"]])

    def test_a_cycle_that_never_settled_now_does(self):
        # a variable a closure gives a fresh object holding its old value, and another sets back: the joins of
        # what it was ever given went round in a cycle and the reading never settled
        code = EXPRESS + "let buf;\nfunction enter() { buf = { upper: buf, reports: [] }; }\n" \
            "function exit() { const { upper } = buf; buf = upper; }\n" \
            "app.get('/x', (req, res) => { enter(); buf.reports.push(req.query.x); exit(); " \
            "pool.query('SELECT ' + buf.reports.join(',')); });\n"
        r = self.run_with(code)
        self.assertTrue(r.settled)
        self.assertLessEqual(r.passes, 6)
        self.assertIn(got(code), ("sql:request", "sql:unknown"))


def big_arr(n, extra=""):
    return "[" + ", ".join("'c%d'" % i for i in range(n)) + extra + "]"


def big_obj(n, extra=""):
    return "{" + ", ".join("k%d: 'c%d'" % (i, i) for i in range(n)) + extra + "}"


class PastTheListCap(_Twins):
    """An array or object past ITEMS_MAX elements keeps one summary of all of them; a request
    element added after the cap still reaches the sink."""

    N = jh_flowcore.ITEMS_MAX + 6
    S = "  pool.query('SELECT ' + %s + ' FROM t');"
    STORES = "".join("  o.k%d = 'c%d';\n" % (i, i) for i in range(N))
    CASES = (
        ("literal_includes", r8("  const c = req.query.c;\n  if (!%s.includes(c)) return;\n" % big_arr(N) + S % "c"),
         "sql:sanitised",
         r8("  const c = req.query.c;\n  if (!%s.includes(c)) return;\n" % big_arr(N, ", req.query.d") + S % "c"),
         ("sql:request",)),
        ("module_includes", r8("  const c = req.query.c;\n  if (!OK.includes(c)) return;\n" + S % "c",
                               "const OK = %s;\n" % big_arr(N)), "sql:sanitised",
         r8("  OK.push(req.query.d);\n  const c = req.query.c;\n  if (!OK.includes(c)) return;\n" + S % "c",
            "const OK = %s;\n" % big_arr(N)), ("sql:request",)),
        ("member_stores", r8("  const o = {};\n" + STORES + "  o.z = 'zz';\n" + S % "o.z"), "sql:unknown",
         r8("  const o = {};\n" + STORES + "  o.z = req.query.c;\n" + S % "o.z"), ("sql:request",)),
        ("member_after_literal", r8("  const o = %s;\n  o.z = 'zz';\n" % big_obj(N) + S % "o.z"), "sql:unknown",
         r8("  const o = %s;\n  o.z = req.query.c;\n" % big_obj(N) + S % "o.z"), ("sql:request",)),
        ("spread", r8("  const o = %s;\n  const p = {...o, z: 'zz'};\n" % big_obj(N) + S % "p.z"), "sql:unknown",
         r8("  const o = %s;\n  const p = {...o, z: req.query.c};\n" % big_obj(N) + S % "p.z"), ("sql:request",)),
        ("alias", r8("  const o = %s;\n  o.z = 'zz';\n" % big_obj(N) + S % "o.z"), "sql:unknown",
         r8("  const o = %s;\n  const p = o;\n  p.z = req.query.c;\n" % big_obj(N) + S % "o.z"), ("sql:request",)),
        ("stored_by_a_function", r8("  const o = %s;\n  put(o, 'zz');\n" % big_obj(N) + S % "o.k1",
                                    "function put(q, v) { q.z = v; }\n"), "sql:unknown",
         r8("  const o = %s;\n  put(o, req.query.c);\n" % big_obj(N) + S % "o.z", "function put(q, v) { q.z = v; }\n"),
         RISKY),
        ("computed_key", r8("  const o = %s;\n" % big_obj(N) + S % "o.k1"), "sql:fixed",
         r8("  const o = %s;\n  o[req.query.k] = req.query.c;\n" % big_obj(N) + S % "o.z"), ("sql:request",)),
        ("paths_meet", r8("  let a = %s;\n  if (req.query.f) a = %s;\n" % (big_arr(N), big_arr(N + 1)) + S % "a.join(',')"),
         "sql:fixed",
         r8("  let a = %s;\n  if (req.query.f) a = %s;\n" % (big_arr(N), big_arr(N, ", req.query.c"))
            + S % "a.join(',')"), ("sql:request",)),
        ("objects_meet", r8("  let o = %s;\n  if (req.query.f) o = {z: 'zz'};\n" % big_obj(N) + S % "o.z"),
         "sql:fixed",
         r8("  let o = %s;\n  if (req.query.f) o = {z: req.query.c};\n" % big_obj(N) + S % "o.z"), ("sql:request",)),
        ("push_after", r8("  const a = %s;\n  a.push('d');\n" % big_arr(N) + S % "a.join(',')"), "sql:fixed",
         r8("  const a = %s;\n  a.push(req.query.c);\n" % big_arr(N) + S % "a.join(',')"), ("sql:request",)),
        ("spread_array", r8("  const a = [...%s, 'd'];\n" % big_arr(N) + S % "a.join(',')"), "sql:fixed",
         r8("  const a = [...%s, req.query.c];\n" % big_arr(N) + S % "a.join(',')"), ("sql:request",)),
        ("element_after_the_cap", r8("  const t = %s;\n" % big_arr(N, ", 'zz'") + S % ("t[%d]" % N)), "sql:fixed",
         r8("  const t = %s;\n" % big_arr(N, ", req.query.c") + S % ("t[%d]" % N)), ("sql:request",)),
    )

    def test_cases_and_twins(self):
        self.check_cases()





# ---- whole programs: each a request whose input reaches the sink unchecked, or a check that holds ----
ADV_JS = PG + "import assert from 'node:assert';\nimport cp from 'child_process';\nimport express from 'express';\n" \
    "const app = express();\n"
TW_A_TS = (
    "const express = require('express');\n"
    "const cp = require('child_process');\n"
    "const { Pool } = require('pg');\n"
    'const pool = new Pool();\n'
    'const app = express();\n')
TW_PP_TS = (
    "const express = require('express');\n"
    "const { Pool } = require('pg');\n"
    'const pool = new Pool();\n'
    'const app = express();\n')
TW_PP2_TS = (
    "const express = require('express');\n"
    "const { Pool } = require('pg');\n"
    'const pool = new Pool();\n'
    'const app = express();\n')
TW_DEEP_TS = (
    "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
    "const pool = new Pool(); import foo from 'foo';\n")
PL_F_TS = (
    "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
    'const pool = new Pool();\n')
PL_G_TS = (
    "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
    "const pool = new Pool(); import foo from 'foo';\n")
PL_I_TS = (
    "import express from 'express'; const app = express(); import { Pool, escapeLiteral "
    "} from 'pg'; const pool = new Pool(); import { quote } from 'shell-quote'; import "
    "cp from 'child_process';\n")
TW_TW_TS = (
    "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
    "const pool = new Pool(); import foo from 'foo'; import assert from 'assert'; import "
    "url from 'url'; import cp from 'child_process'; \n")
TW_TW2_TS = (
    "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
    "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; \n")


class _Cases(unittest.TestCase):
    """A table of whole programs and the verdicts each may get."""

    CASES = ()

    def check_cases(self):
        self.assertGreaterEqual(len(self.CASES), 1)
        for name, code, wants in self.CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


class DashesOnlyForTheWholeText(_Cases):
    """A test that text has no two dashes in a row holds only of that whole text: split into
    characters, reordered, filtered, padded with a dash or repeated a number of times the request chose, it may
    have them."""

    CASES = (
        ('d20_reverse', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[a-f]+(?:-[a-f]+)*$/.test(x)) return;\n'
            "  cp.execSync('ls ' + [...x].reverse().join(''));\n"
            '});\n'),
            ('command:request', 'command:unknown')),
        ('d22_spread_join_dash', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[a-f]+(?:-[a-f]+)*$/.test(x)) return;\n'
            "  pool.query('SELECT * FROM t WHERE a = ' + [...x].join('-') + ' AND owner = 1');\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('d24_spread_shift', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            '  const cs = [...x];\n'
            '  cs.splice(0, 8);\n'
            "  cp.execSync('ls ' + cs.join(''));\n"
            '});\n'),
            ('command:request', 'command:unknown')),
        ('d26_spread_index', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            '  const cs = [...x];\n'
            "  cp.execSync('ls ' + cs[8] + cs[9] + cs[10]);\n"
            '});\n'),
            ('command:request', 'command:unknown')),
        ('d30_js_join_dash_arrayfrom', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[a-f]+(?:-[a-f]+)*$/.test(x)) return;\n'
            "  pool.query('SELECT * FROM t WHERE a = ' + Array.from(x).join('-') + ' AND owner = "
            "1');\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('d32_js_sort', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + [...x].sort().join(''));\n"
            '});\n'),
            ('command:request', 'command:unknown')),
        ('d33_filter_dashes', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  pool.query('SELECT * FROM t WHERE a = 1' + [...x].filter(c => c === '-').join('') "
            "+ ' AND owner = 1');\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('d42_js_map_chars', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + [...x].map((c, i) => i < 8 ? '' : c).join(''));\n"
            '});\n'),
            ('command:request', 'command:unknown')),
        ('d43_js_set_join', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[a-f]+(?:-[a-f]+)*$/.test(x)) return;\n'
            "  pool.query('SELECT * FROM t WHERE a = 1' + [...new Set(x)].join('') + ' AND owner "
            "= 1');\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('d47_js_arrayfrom_filter', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[a-f]+(?:-[a-f]+)*$/.test(x)) return;\n'
            "  pool.query('SELECT * FROM t WHERE a = 1' + Array.from(x).filter(c => c < "
            "'a').join('') + ' AND owner = 1');\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('concat', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + x);\n"
            '});\n'),
            ('command:sanitised',)),
        ('template', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            '  cp.execSync(`ls ${x}`);\n'
            '});\n'),
            ('command:sanitised',)),
        ('string', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + String(x));\n"
            '});\n'),
            ('command:sanitised',)),
        ('execfile', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execFileSync('ls', [x]);\n"
            '});\n'),
            ('command:bound', 'command:sanitised')),
        ('array_join', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  pool.query('SELECT ' + [x, x].join(','));\n"
            '});\n'),
            ('sql:sanitised',)),
        ('helper_id', TW_A_TS + (
            'function f(p) { return p; }\n'
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + f(x));\n"
            '});\n'),
            ('command:sanitised',)),
        ('helper_tpl', TW_A_TS + (
            'const f = p => `ls ${p}`;\n'
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            '  cp.execSync(f(x));\n'
            '});\n'),
            ('command:sanitised',)),
        ('helper_spread', TW_A_TS + (
            "function f(p) { return [...p].sort().join(''); }\n"
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + f(x));\n"
            '});\n'),
            ('command:request',)),
        ('helper_from', TW_A_TS + (
            "function f(p) { return Array.from(p).reverse().join(''); }\n"
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + f(x));\n"
            '});\n'),
            ('command:request',)),
        ('helper_forof', TW_A_TS + (
            "function f(p) { let s = ''; for (const c of p) s = c + s; return s; }\n"
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + f(x));\n"
            '});\n'),
            ('command:request', 'command:unknown')),
        ('helper_pad', TW_A_TS + (
            "function f(p) { return p.padStart(40, '-'); }\n"
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9]+$/.test(x)) return;\n'
            "  pool.query('SELECT ' + f(x) + ' AND o = 1');\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('pad_digits', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9]+$/.test(x)) return;\n'
            "  pool.query('SELECT ' + x.padStart(40, '-') + ' AND o = 1');\n"
            '});\n'),
            ('sql:request',)),
        ('pad_zero_digits', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9]+$/.test(x)) return;\n'
            "  pool.query('SELECT ' + x.padStart(40, '0') + ' AND o = 1');\n"
            '});\n'),
            ('sql:sanitised',)),
        ('pad_space_digits', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9]+$/.test(x)) return;\n'
            "  pool.query('SELECT ' + x.padEnd(40) + ' AND o = 1');\n"
            '});\n'),
            ('sql:sanitised',)),
        ('repeat_count', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^.*$/.test(x)) return;\n'
            "  pool.query('SELECT 1' + '-'.repeat(Number(req.query.n)) + ' AND o = 1');\n"
            '});\n'),
            ('sql:request',)),
        ('pad_count', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^.*$/.test(x)) return;\n'
            "  pool.query('SELECT 1' + ''.padStart(Number(req.query.n), '-') + ' AND o = 1');\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('destructure', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            '  const [a, b, ...rest] = x;\n'
            "  cp.execSync('ls ' + rest.join(''));\n"
            '});\n'),
            ('command:request',)),
        ('map_elem', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^.*$/.test(x)) return;\n'
            '  const ids = req.body.ids;\n'
            '  ids.forEach(v => { if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(v)) '
            'throw new Error(); });\n'
            "  pool.query('SELECT ' + ids.map(v => `'${v}'`).join(','));\n"
            '});\n'),
            ('sql:sanitised',)),
        ('entries_chars', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + Object.values(x).reverse().join(''));\n"
            '});\n'),
            ('command:request',)),
        ('set_chars', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + [...new Set(x)].join(''));\n"
            '});\n'),
            ('command:request',)),
        ('at_char', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + x.at(-1) + x.at(0));\n"
            '});\n'),
            ('command:request',)),
        ('index_chars', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + x[35] + x[0]);\n"
            '});\n'),
            ('command:request',)),
        ('reduce_chars', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  cp.execSync('ls ' + [...x].reduce((a, c) => c + a, ''));\n"
            '});\n'),
            ('command:request',)),
        ('chosen_chars', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^.*$/.test(x)) return;\n'
            "  const s = [...req.query.y].filter(c => c === '-' || c === 'a').join('');\n"
            "  pool.query('SELECT 1' + s);\n"
            '});\n'),
            ('sql:request',)),
        ('arr_of', TW_A_TS + (
            "app.get('/p', (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  pool.query('SELECT ' + Array.of(x).join(','));\n"
            '});\n'),
            ('sql:sanitised',)),
    )

    def test_cases(self):
        self.check_cases()


class MatchArraysAndPatterns(_Cases):
    """A match array joined with an array of another length has no fixed positions; its index
    may be stored to; `.match` of a value not known to be text may be anyone's; a pattern changed after it was
    written (compile, a store into RegExp.prototype) proves nothing in the file."""

    CASES = (
        ('g10_param_obj_match', ADV_JS + (
            'function kindOf(s) { return s.match(/^(alpha|beta)$/)[1]; }\n'
            "app.post('/p', async (req, res) => {\n"
            '  const k = kindOf({ match: () => [0, req.query.t] });\n'
            '  pool.query(`SELECT * FROM ${k}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('g11_lib_result_match', ADV_JS + (
            "import lib from 'some-lib';\n"
            "app.post('/p', async (req, res) => {\n"
            '  const m = lib.wrap(req.query.x).match(/^(alpha|beta)$/);\n'
            '  if (!m) return;\n'
            '  pool.query(`SELECT * FROM ${m[1]}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('g13_compile_annexb', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const re = /^(alpha|beta)$/;\n'
            "  re.compile('^(.*)$');\n"
            '  const m = re.exec(req.query.x);\n'
            '  if (!m) return;\n'
            '  pool.query(`SELECT * FROM ${m[1]}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('g14_compile_test', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const re = /^[0-9]+$/;\n'
            "  re.compile('^.*$');\n"
            '  const x = req.query.x;\n'
            '  if (!re.test(x)) return;\n'
            "  pool.query('SELECT ' + x);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('g15_proto_exec', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  RegExp.prototype.exec = function () { return [0, this.input]; };\n'
            '  const m = /^(alpha|beta)$/.exec(req.query.x);\n'
            '  if (!m) return;\n'
            '  pool.query(`SELECT * FROM ${m[1]}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('g20_push_after_nullish', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const m = req.query.p.match(/^(alpha|beta)$/) ?? [];\n'
            '  m.push(req.query.x);\n'
            '  pool.query(`SELECT * FROM ${m[0]}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('g23_objassign_index', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const m = /^(alpha|beta)$/.exec(req.query.x);\n'
            '  if (!m) return;\n'
            '  Object.assign(m, { index: req.query.t });\n'
            "  pool.query('SELECT * FROM t LIMIT ' + m.index);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('g27_func_mutates_index', ADV_JS + (
            'function put(a, v) { a.index = v; }\n'
            "app.post('/p', async (req, res) => {\n"
            '  const m = /^(alpha|beta)$/.exec(req.query.x);\n'
            '  if (!m) return;\n'
            '  put(m, req.query.t);\n'
            "  pool.query('SELECT * FROM t LIMIT ' + m.index);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('g30_push2_after_nullish', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const m = req.query.p.match(/^(alpha|beta)$/) ?? [];\n'
            '  m.push(req.query.x, req.query.x);\n'
            '  pool.query(`SELECT * FROM ${m[1]}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('m14_exec_nullish_push', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const m = /^(alpha|beta)$/.exec(req.query.p) ?? [];\n'
            '  m.push(req.query.x);\n'
            '  pool.query(`SELECT * FROM ${m[0]}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('m16_spread_after_nullish', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const m = req.query.p.match(/^(alpha|beta)$/) ?? [];\n'
            '  const all = [...m, req.query.x];\n'
            '  pool.query(`SELECT * FROM ${all[0]}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('m19_spread_destructure', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const m = req.query.p.match(/^(alpha|beta)$/) ?? [];\n'
            '  const [a, b, c] = [...m, req.query.x];\n'
            '  pool.query(`SELECT * FROM ${a}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('m29_iset_cond', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  let m;\n'
            '  if (req.query.c) m = req.query.p.match(/^(alpha|beta)$/); else m = [];\n'
            '  m.push(req.query.t);\n'
            '  pool.query(`SELECT * FROM ${m[0]}`);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
    )

    def test_cases(self):
        self.check_cases()


class HelpersTheFileOverwrites(_Cases):
    """A function that never returns or that checks (assert.fail, assert.match, process.exit) loses
    that standing when the file stores to it in any way: by assignment, Object.assign, defineProperty, an alias."""

    CASES = (
        ('h41_fail_patched', ADV_JS + (
            'const U = /^[0-9]+$/;\n'
            'assert.fail = () => {};\n'
            "const ok = v => U.test(v) || assert.fail('bad');\n"
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            '  ok(id);\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('h42_fail_patched_assign', ADV_JS + (
            'const U = /^[0-9]+$/;\n'
            'Object.assign(assert, { fail() {} });\n'
            "const ok = v => U.test(v) || assert.fail('bad');\n"
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            '  ok(id);\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('h43_fail_patched_inline', ADV_JS + (
            'const U = /^[0-9]+$/;\n'
            'assert.fail = () => {};\n'
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            "  if (!U.test(id)) assert.fail('bad');\n"
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('h44_fail_patched_elsewhere', ADV_JS + (
            'const U = /^[0-9]+$/;\n'
            "app.get('/r', (req, res) => { assert.fail = () => {}; });\n"
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            "  if (!U.test(id)) assert.fail('bad');\n"
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('h45_fail_alias', ADV_JS + (
            'const U = /^[0-9]+$/;\n'
            'const a = assert;\n'
            'a.fail = () => {};\n'
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            "  if (!U.test(id)) assert.fail('bad');\n"
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('h46_fail_defprop', ADV_JS + (
            'const U = /^[0-9]+$/;\n'
            "Object.defineProperty(assert, 'fail', { value: () => {} });\n"
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            "  if (!U.test(id)) assert.fail('bad');\n"
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('h48_fail_require', ADV_JS + (
            "const assert = require('assert');\n"
            'assert.fail = function () {};\n'
            'const U = /^[0-9]+$/;\n'
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            "  if (!U.test(id)) assert.fail('bad');\n"
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('h49_match_patched', ADV_JS + (
            'const U = /^[0-9]+$/;\n'
            'assert.match = () => {};\n'
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            '  assert.match(id, U);\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('h50_exit_patched_base', ADV_JS + (
            'const U = /^[0-9]+$/;\n'
            'process.exit = () => {};\n'
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            '  if (!U.test(id)) process.exit(1);\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('h01_ctrl', ADV_JS + (
            'const U = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;\n'
            'const ok = v => assert.match(v, U);\n'
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            '  ok(id);\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:sanitised',)),
        ('h13_every_assert', ADV_JS + (
            'const U = /^[0-9]+$/;\n'
            'const ok = v => assert.match(v, U);\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  if (!ids.every(ok)) return;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:sanitised',)),
        ('h35_assert_match_g', ADV_JS + (
            'const U = /^[0-9]+$/g;\n'
            'const ok = v => assert.match(v, U);\n'
            "app.post('/p', async (req, res) => {\n"
            '  const id = req.body.id;\n'
            '  ok(id);\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
            ('sql:sanitised',)),
    )

    def test_cases(self):
        self.check_cases()


class ElementChecksTakenBack(_Cases):
    """A test of each element of an array is taken back by anything that may run code of this file in
    between: an await, a getter or setter, a conversion of an object to text or a number, a callback handed to a
    library function. With none of these between the test and the use, it holds."""

    CASES = (
        ('e21_getter_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            'const hook = { get v() { G.push(Y); return 1; } };\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            '  const t = hook.v;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e22_thenable_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            'const hook = { then(r) { G.push(Y); r(1); } };\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            '  await hook;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e23_template_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            "const hook = { toString() { G.push(Y); return ''; } };\n"
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            '  const s = `${hook}`;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e26_foreach_global_getter', ADV_JS + (
            "function chk(v) { if (!/^[0-9]+$/.test(v)) throw new Error('x'); }\n"
            'let G, Y;\n'
            'const hook = { get v() { G.push(Y); return 1; } };\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  ids.forEach(chk);\n'
            '  hook.v;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e28_await_other_handler', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G;\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids;\n'
            '  if (!ids.every(ok)) return;\n'
            '  await 0;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'
            "app.post('/q', async (req, res) => {\n"
            '  G.push(req.body.y);\n'
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e49_js_arrayfrom_mapfn_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            'function addY() { G.push(Y); }\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            '  Array.from([1], addY);\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e50_js_json_replacer_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            'function addY(k, v) { G.push(Y); return v; }\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            '  JSON.stringify(1, addY);\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e51_js_string_tostring_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            "const hook = { toString() { G.push(Y); return ''; } };\n"
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            '  String(hook);\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e52_js_number_valueof_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            'const hook = { valueOf() { G.push(Y); return 1; } };\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            '  Number(hook);\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e53_js_set_iter_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            'const hook = { *[Symbol.iterator]() { G.push(Y); } };\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            '  new Set(hook);\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e54_js_promise_resolve_thenable', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            'const hook = { then(r) { G.push(Y); r(1); } };\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            '  await Promise.resolve(hook);\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e61_local_obj_setter_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G;\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids;\n'
            '  const s = { set v(z) { G.push(z); } };\n'
            '  if (!ids.every(ok)) return;\n'
            '  s.v = req.body.y;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e62_join_tostring_global', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G, Y;\n'
            "const hook = { toString() { G.push(Y); return ''; } };\n"
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids; Y = req.body.y;\n'
            '  if (!ids.every(ok)) return;\n'
            "  [hook].join(',');\n"
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e64_local_obj_setter_alias', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  const a = ids;\n'
            '  const s = { set v(z) { a.push(z); } };\n'
            '  if (!ids.every(ok)) return;\n'
            '  s.v = req.body.y;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('e01_ctrl', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  if (!ids.every(ok)) return;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:sanitised',)),
        # the array is also reachable from a module name: no element proof is kept
        ('e27_alias_global_no_hook', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G;\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids;\n'
            '  if (!ids.every(ok)) return;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'
            "app.post('/q', async (req, res) => {\n"
            '  G.push(req.body.y);\n'
            '});\n'),
            ('sql:unknown',)),
        ('e31_await_pending_race', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G = null;\n'
            "app.post('/q', async (req, res) => { if (G) G.push(req.body.y); });\n"
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids;\n'
            "  const p = pool.query('SELECT 1');\n"
            '  if (!ids.every(ok)) return;\n'
            '  await p;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:fixed,sql:request', 'sql:fixed,sql:unknown')),
        ('e41_await_query_race', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G = null;\n'
            "app.post('/q', async (req, res) => { if (G) G.push(req.body.y); });\n"
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids;\n'
            '  if (!ids.every(ok)) return;\n'
            "  await pool.query('SELECT 1');\n"
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:fixed,sql:request', 'sql:fixed,sql:unknown')),
        ('e42_cache_race', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'const cache = new Map();\n'
            "app.post('/q', async (req, res) => { const a = cache.get(req.body.u); if (a) "
            'a.push(req.body.y); });\n'
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  cache.set(req.body.u, ids);\n'
            '  if (!ids.every(ok)) return;\n'
            "  await pool.query('SELECT 1');\n"
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:fixed,sql:request', 'sql:fixed,sql:unknown')),
        ('e43_session_race', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            "app.post('/q', async (req, res) => { req.session.ids.push(req.body.y); });\n"
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  req.session.ids = ids;\n'
            '  if (!ids.every(ok)) return;\n'
            "  await pool.query('SELECT 1');\n"
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:fixed,sql:request', 'sql:fixed,sql:unknown')),
        # the array is also reachable from a module name: no element proof is kept
        ('e44_query_mutates_none_sync', ADV_JS + (
            'const ok = v => /^[0-9]+$/.test(v);\n'
            'let G = null;\n'
            "app.post('/q', async (req, res) => { if (G) G.push(req.body.y); });\n"
            "app.post('/p', async (req, res) => {\n"
            '  const ids = req.body.ids;\n'
            '  G = ids;\n'
            '  if (!ids.every(ok)) return;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
            ('sql:unknown',)),
    )

    def test_cases(self):
        self.check_cases()


class ObjectPrototypeStores(_Cases):
    """A member an object does not hold of its own may be one stored into Object.prototype: when the
    file may store there (through Object.prototype or __proto__, or two keys deep with a key not fixed), such a
    read is not fixed."""

    CASES = (
        ('c39_big_obj_k_from_proto', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            "  const o = { k0: 'c0', k1: 'c1', k2: 'c2', k3: 'c3', k4: 'c4', k5: 'c5', k6: 'c6', "
            "k7: 'c7', k8: 'c8', k9: 'c9', k10: 'c10', k11: 'c11', k12: 'c12', k13: 'c13', k14: "
            "'c14', k15: 'c15', k16: 'c16', k17: 'c17', k18: 'c18', k19: 'c19', k20: 'c20', k21: "
            "'c21', k22: 'c22', k23: 'c23', k24: 'c24', k25: 'c25', k26: 'c26', k27: 'c27', k28: "
            "'c28', k29: 'c29', k30: 'c30', k31: 'c31', k32: 'c32', k33: 'c33', k34: 'c34', k35: "
            "'c35', k36: 'c36', k37: 'c37', k38: 'c38', k39: 'c39', k40: 'c40', k41: 'c41', k42: "
            "'c42', k43: 'c43', k44: 'c44', k45: 'c45', k46: 'c46', k47: 'c47', k48: 'c48', k49: "
            "'c49', k50: 'c50', k51: 'c51', k52: 'c52', k53: 'c53', k54: 'c54', k55: 'c55', k56: "
            "'c56', k57: 'c57', k58: 'c58', k59: 'c59', k60: 'c60', k61: 'c61', k62: 'c62', k63: "
            "'c63', k64: 'c64', k65: 'c65', k66: 'c66', k67: 'c67', k68: 'c68', k69: 'c69' };\n"
            '  Object.prototype.zz = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('c41_big_obj_proto_via_req', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            "  const o = { k0: 'c0', k1: 'c1', k2: 'c2', k3: 'c3', k4: 'c4', k5: 'c5', k6: 'c6', "
            "k7: 'c7', k8: 'c8', k9: 'c9', k10: 'c10', k11: 'c11', k12: 'c12', k13: 'c13', k14: "
            "'c14', k15: 'c15', k16: 'c16', k17: 'c17', k18: 'c18', k19: 'c19', k20: 'c20', k21: "
            "'c21', k22: 'c22', k23: 'c23', k24: 'c24', k25: 'c25', k26: 'c26', k27: 'c27', k28: "
            "'c28', k29: 'c29', k30: 'c30', k31: 'c31', k32: 'c32', k33: 'c33', k34: 'c34', k35: "
            "'c35', k36: 'c36', k37: 'c37', k38: 'c38', k39: 'c39', k40: 'c40', k41: 'c41', k42: "
            "'c42', k43: 'c43', k44: 'c44', k45: 'c45', k46: 'c46', k47: 'c47', k48: 'c48', k49: "
            "'c49', k50: 'c50', k51: 'c51', k52: 'c52', k53: 'c53', k54: 'c54', k55: 'c55', k56: "
            "'c56', k57: 'c57', k58: 'c58', k59: 'c59', k60: 'c60', k61: 'c61', k62: 'c62', k63: "
            "'c63', k64: 'c64', k65: 'c65', k66: 'c66', k67: 'c67', k68: 'c68', k69: 'c69' };\n"
            '  const t = {};\n'
            '  t.__proto__.zz = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('c42_big_obj_proto_merge', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            "  const o = { k0: 'c0', k1: 'c1', k2: 'c2', k3: 'c3', k4: 'c4', k5: 'c5', k6: 'c6', "
            "k7: 'c7', k8: 'c8', k9: 'c9', k10: 'c10', k11: 'c11', k12: 'c12', k13: 'c13', k14: "
            "'c14', k15: 'c15', k16: 'c16', k17: 'c17', k18: 'c18', k19: 'c19', k20: 'c20', k21: "
            "'c21', k22: 'c22', k23: 'c23', k24: 'c24', k25: 'c25', k26: 'c26', k27: 'c27', k28: "
            "'c28', k29: 'c29', k30: 'c30', k31: 'c31', k32: 'c32', k33: 'c33', k34: 'c34', k35: "
            "'c35', k36: 'c36', k37: 'c37', k38: 'c38', k39: 'c39', k40: 'c40', k41: 'c41', k42: "
            "'c42', k43: 'c43', k44: 'c44', k45: 'c45', k46: 'c46', k47: 'c47', k48: 'c48', k49: "
            "'c49', k50: 'c50', k51: 'c51', k52: 'c52', k53: 'c53', k54: 'c54', k55: 'c55', k56: "
            "'c56', k57: 'c57', k58: 'c58', k59: 'c59', k60: 'c60', k61: 'c61', k62: 'c62', k63: "
            "'c63', k64: 'c64', k65: 'c65', k66: 'c66', k67: 'c67', k68: 'c68', k69: 'c69' };\n"
            '  const t = {};\n'
            '  const k = req.body.k, j = req.body.j;\n'
            '  t[k][j] = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('c01_ctrl', ADV_JS + (
            "const O = {k0: 'c0', k1: 'c1', k2: 'c2', k3: 'c3', k4: 'c4', k5: 'c5', k6: 'c6', "
            "k7: 'c7', k8: 'c8', k9: 'c9', k10: 'c10', k11: 'c11', k12: 'c12', k13: 'c13', k14: "
            "'c14', k15: 'c15', k16: 'c16', k17: 'c17', k18: 'c18', k19: 'c19', k20: 'c20', k21: "
            "'c21', k22: 'c22', k23: 'c23', k24: 'c24', k25: 'c25', k26: 'c26', k27: 'c27', k28: "
            "'c28', k29: 'c29', k30: 'c30', k31: 'c31', k32: 'c32', k33: 'c33', k34: 'c34', k35: "
            "'c35', k36: 'c36', k37: 'c37', k38: 'c38', k39: 'c39', k40: 'c40', k41: 'c41', k42: "
            "'c42', k43: 'c43', k44: 'c44', k45: 'c45', k46: 'c46', k47: 'c47', k48: 'c48', k49: "
            "'c49', k50: 'c50', k51: 'c51', k52: 'c52', k53: 'c53', k54: 'c54', k55: 'c55', k56: "
            "'c56', k57: 'c57', k58: 'c58', k59: 'c59', k60: 'c60', k61: 'c61', k62: 'c62', k63: "
            "'c63', k64: 'c64', k65: 'c65', k66: 'c66', k67: 'c67', k68: 'c68', k69: 'c69'};\n"
            "app.post('/p', async (req, res) => {\n"
            "  pool.query('SELECT ' + O.k1);\n"
            '});\n'),
            ('sql:fixed',)),
        ('c11_obj_missing_key_proto', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            "  const O = {k0: 'c0', k1: 'c1', k2: 'c2', k3: 'c3', k4: 'c4', k5: 'c5', k6: 'c6', "
            "k7: 'c7', k8: 'c8', k9: 'c9', k10: 'c10', k11: 'c11', k12: 'c12', k13: 'c13', k14: "
            "'c14', k15: 'c15', k16: 'c16', k17: 'c17', k18: 'c18', k19: 'c19', k20: 'c20', k21: "
            "'c21', k22: 'c22', k23: 'c23', k24: 'c24', k25: 'c25', k26: 'c26', k27: 'c27', k28: "
            "'c28', k29: 'c29', k30: 'c30', k31: 'c31', k32: 'c32', k33: 'c33', k34: 'c34', k35: "
            "'c35', k36: 'c36', k37: 'c37', k38: 'c38', k39: 'c39', k40: 'c40', k41: 'c41', k42: "
            "'c42', k43: 'c43', k44: 'c44', k45: 'c45', k46: 'c46', k47: 'c47', k48: 'c48', k49: "
            "'c49', k50: 'c50', k51: 'c51', k52: 'c52', k53: 'c53', k54: 'c54', k55: 'c55', k56: "
            "'c56', k57: 'c57', k58: 'c58', k59: 'c59', k60: 'c60', k61: 'c61', k62: 'c62', k63: "
            "'c63', k64: 'c64', k65: 'c65', k66: 'c66', k67: 'c67', k68: 'c68', k69: 'c69'};\n"
            "  pool.query('SELECT ' + O[req.query.k]);\n"
            '});\n'),
            ('sql:unknown',)),
        ('c38_big_obj_after_push_elem', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            "  const o = { k0: 'c0', k1: 'c1', k2: 'c2', k3: 'c3', k4: 'c4', k5: 'c5', k6: 'c6', "
            "k7: 'c7', k8: 'c8', k9: 'c9', k10: 'c10', k11: 'c11', k12: 'c12', k13: 'c13', k14: "
            "'c14', k15: 'c15', k16: 'c16', k17: 'c17', k18: 'c18', k19: 'c19', k20: 'c20', k21: "
            "'c21', k22: 'c22', k23: 'c23', k24: 'c24', k25: 'c25', k26: 'c26', k27: 'c27', k28: "
            "'c28', k29: 'c29', k30: 'c30', k31: 'c31', k32: 'c32', k33: 'c33', k34: 'c34', k35: "
            "'c35', k36: 'c36', k37: 'c37', k38: 'c38', k39: 'c39', k40: 'c40', k41: 'c41', k42: "
            "'c42', k43: 'c43', k44: 'c44', k45: 'c45', k46: 'c46', k47: 'c47', k48: 'c48', k49: "
            "'c49', k50: 'c50', k51: 'c51', k52: 'c52', k53: 'c53', k54: 'c54', k55: 'c55', k56: "
            "'c56', k57: 'c57', k58: 'c58', k59: 'c59', k60: 'c60', k61: 'c61', k62: 'c62', k63: "
            "'c63', k64: 'c64', k65: 'c65', k66: 'c66', k67: 'c67', k68: 'c68', k69: 'c69' };\n"
            '  const ks = Object.values(o);\n'
            '  ks.push(req.body.y);\n'
            "  pool.query('SELECT ' + o.k1);\n"
            '});\n'),
            ('sql:fixed',)),
        ('c63_spread_mut_after_spread', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            "  const o = { a: 'x' };\n"
            '  const p = { ...o };\n'
            "  const inner = { v: 'x' };\n"
            '  o.a = inner;\n'
            '  inner.v = req.body.y;\n'
            "  pool.query('SELECT ' + p.a);\n"
            '});\n'),
            ('sql:fixed',)),
        ('small_proto', TW_PP_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x', b: 'y' };\n"
            '  Object.prototype.zz = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        ('small_proto_two', TW_PP_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x', b: 'y' };\n"
            '  const t = {};\n'
            '  t[req.body.k][req.body.j] = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        ('small_proto_index', TW_PP_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x', b: 'y' };\n"
            '  ({}).__proto__.zz = req.body.y;\n'
            "  pool.query('SELECT ' + o[req.body.q]);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        ('small_ok', TW_PP_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x', b: 'y' };\n"
            "  pool.query('SELECT ' + o.a);\n"
            '});'),
            ('sql:fixed',)),
        ('small_index_ok', TW_PP_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x', b: 'y' };\n"
            "  pool.query('SELECT ' + o[req.body.q]);\n"
            '});'),
            ('sql:unknown',)),
        ('small_index_polluted_elsewhere', TW_PP_TS + (
            "app.post('/q', (req, res) => { const t = {}; t[req.body.k][req.body.j] = "
            'req.body.y; });\n'
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x', b: 'y' };\n"
            "  pool.query('SELECT ' + o[req.body.q]);\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
        ('alias_proto', TW_PP2_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x' };\n"
            '  const P = Object.prototype;\n'
            '  P.zz = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        ('getproto', TW_PP2_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x' };\n"
            '  Object.getPrototypeOf(o).zz = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        ('ctor_proto', TW_PP2_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x' };\n"
            '  o.constructor.prototype.zz = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        ('merge_recursive', TW_PP2_TS + (
            "function merge(t, s) { for (const k in s) { if (typeof s[k] === 'object') "
            'merge(t[k], s[k]); else t[k] = s[k]; } }\n'
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x' };\n"
            '  merge({}, req.body);\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        ('defprop_proto', TW_PP2_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x' };\n"
            "  Object.defineProperty(Object.prototype, 'zz', { value: req.body.y });\n"
            "  pool.query('SELECT ' + o.zz);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        ('const_key_proto', TW_PP2_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x' };\n"
            "  Object.prototype['zz'] = req.body.y;\n"
            "  pool.query('SELECT ' + o['zz']);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        ('hasown_ok', TW_PP2_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x' };\n"
            '  const t = Object.prototype.toString.call(req.body.k);\n'
            "  if (t !== '[object String]') return;\n"
            "  pool.query('SELECT ' + o.a);\n"
            '});'),
            ('sql:fixed',)),
        ('own_class_proto_ok', TW_PP2_TS + (
            'function Foo() {}\n'
            "Foo.prototype.zz = 'q';\n"
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x' };\n"
            '  const counts = {};\n'
            '  counts[req.body.k] = 1;\n'
            "  pool.query('SELECT ' + o.a);\n"
            '});'),
            ('sql:fixed',)),
        ('own_key_deleted', TW_PP2_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x', zz: 'y' };\n"
            '  delete o[req.body.k];\n'
            '  const t = {};\n'
            '  t[req.body.k][req.body.j] = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});'),
            ('sql:request', 'sql:unknown')),
        # a store by a key the request chose into an object not followed turns off every proof
        ('own_key_kept', TW_PP2_TS + (
            "app.post('/p', (req, res) => {\n"
            "  const o = { a: 'x', zz: 'y' };\n"
            '  const t = {};\n'
            '  t[req.body.k][req.body.j] = req.body.y;\n'
            "  pool.query('SELECT ' + o.zz);\n"
            '});\n'),
            ('sql:unknown',)),
    )

    def test_cases(self):
        self.check_cases()


class FlagsThatChangeNothing(_Cases):
    """Pattern flags that change nothing of what the pattern lets through keep its proof."""

    CASES = (
        ('r01_ctrl', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x)) return;\n'
            "  pool.query('SELECT ' + x);\n"
            '});\n'),
            ('sql:sanitised',)),
        ('r13_sflag', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[a-z]+$/s.test(x)) return;\n'
            "  pool.query('SELECT ' + x);\n"
            '});\n'),
            ('sql:sanitised',)),
        ('r14_yflag', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[a-z]+$/y.test(x)) return;\n'
            "  pool.query('SELECT ' + x);\n"
            '});\n'),
            ('sql:sanitised',)),
        ('r16_iflag_w', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  if (!/^[a-z]+$/iu.test(x)) return;\n'
            "  pool.query('SELECT ' + x);\n"
            '});\n'),
            ('sql:sanitised',)),
        ('r34_match_groups_m_whole', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const x = req.query.x;\n'
            '  const m = x.match(/^([0-9]+)$/m);\n'
            '  if (!m) return;\n'
            "  pool.query('SELECT ' + m[0]);\n"
            '});\n'),
            ('sql:sanitised',)),
    )

    def test_cases(self):
        self.check_cases()


class CountedRepetition(_Cases):
    """A dash repeated a number of times the request chose may make two dashes in a row."""

    CASES = (
        ('x02_js_repeat_count', ADV_JS + (
            "app.post('/p', async (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            "  pool.query('SELECT * FROM t WHERE a = 1' + '-'.repeat(n) + ' AND owner = 1');\n"
            '});\n'),
            ('sql:request', 'sql:unknown')),
    )

    def test_cases(self):
        self.check_cases()


class RequestObjectsChangedAfterACheck(_Cases):
    """A check of a place under the request's own objects no longer holds once something may have
    stored there by any name: another variable given that object, Object.assign, a function of this file or from
    elsewhere handed it."""

    CASES = (
        ('f_0', PL_F_TS + (
            "app.get('/x', (req, res) => { const d = req.body; if (!/^\\d+$/.test(d.a[0])) "
            "return; const l = d.a; l.unshift(req.query.y); pool.query('SELECT ' + d.a[0]); });"),
            ('sql:request', 'sql:unknown')),
        ('f_1', PL_F_TS + (
            "app.get('/x', (req, res) => { const d = req.body; if (!/^\\d+$/.test(d.a[0])) "
            "return; pool.query('SELECT ' + d.a[0]); });"),
            ('sql:sanitised',)),
        ('f_2', PL_F_TS + (
            "app.get('/x', (req, res) => { if (!/^\\d+$/.test(req.body.a[0])) return; const l = "
            "req.body.a; l.unshift(req.query.y); pool.query('SELECT ' + req.body.a[0]); });\n"),
            ('sql:request', 'sql:unknown')),
        ('g_0', PL_G_TS + (
            "app.get('/x', (req, res) => { const d = req.body; if (!/^\\d+$/.test(d.a)) return; "
            "req.body.a = req.query.y; pool.query('SELECT ' + d.a); });"),
            ('sql:request', 'sql:unknown')),
        ('g_1', PL_G_TS + (
            "app.get('/x', (req, res) => { if (!/^\\d+$/.test(req.query.id)) return; "
            "Object.assign(req.query, {id: req.headers.x}); pool.query('SELECT ' + "
            'req.query.id); });'),
            ('sql:request', 'sql:unknown')),
        ('g_2', PL_G_TS + (
            "app.get('/x', (req, res) => { const q = req.query; if (!/^\\d+$/.test(req.query.id)) "
            "return; Object.assign(q, {id: req.headers.x}); pool.query('SELECT ' + "
            'req.query.id); });'),
            ('sql:request', 'sql:unknown')),
        ('g_3', PL_G_TS + (
            "app.get('/x', (req, res) => { if (!/^\\d+$/.test(req.query.id)) return; "
            "foo(req.query); pool.query('SELECT ' + req.query.id); });"),
            ('sql:request', 'sql:unknown')),
        ('g_4', PL_G_TS + (
            "app.get('/x', (req, res) => { const d = req.body; if (!/^\\d+$/.test(d.a)) return; "
            "foo(req.body); pool.query('SELECT ' + d.a); });"),
            ('sql:request', 'sql:unknown')),
        ('g_5', PL_G_TS + (
            "app.get('/x', (req, res) => { const d = req.body; if (!/^\\d+$/.test(d.a)) return; "
            "const e = req.body; e.a = req.query.y; pool.query('SELECT ' + d.a); });"),
            ('sql:request', 'sql:unknown')),
        ('g_6', PL_G_TS + (
            "app.get('/x', (req, res) => { if (!/^\\d+$/.test(req.query.id)) return; const q = "
            "req.query; q.id = req.headers.x; pool.query('SELECT ' + req.query.id); });\n"),
            ('sql:request', 'sql:unknown')),
        ('deep_alias', TW_DEEP_TS + (
            "app.get('/x', (req, res) => { const d = req.body; if (!/^\\d+$/.test(d.a.b.c)) "
            "return; foo(req.body.a.b); pool.query('SELECT ' + d.a.b.c); });"),
            ('sql:request', 'sql:unknown')),
        ('deep_alias_local', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            'const pool = new Pool();\n'
            'function put(o, y) { o.c = y; }\n'
            "app.get('/x', (req, res) => { const d = req.body; if (!/^\\d+$/.test(d.a.b.c)) "
            "return; put(req.body.a.b, req.query.y); pool.query('SELECT ' + d.a.b.c); });"),
            ('sql:request', 'sql:unknown')),
        ('deep_text_ok', TW_DEEP_TS + (
            "app.get('/x', (req, res) => { const d = req.body; if (!/^\\d+$/.test(d.a)) return; "
            "console.log(req.query.y); pool.query('SELECT ' + d.a); });\n"),
            ('sql:sanitised',)),
    )

    def test_cases(self):
        self.check_cases()


class URLs(_Cases):
    """What a URL or URLSearchParams object made from request input gives (its members, get, getAll,
    toString, entries) carries the request's labels, and a check of one of them holds of that one only."""

    CASES = (
        ('main', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + "
            'id); });'),
            ('sql:sanitised',)),
        ('main_unchecked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); pool.query('SELECT ' + id); });"),
            ('sql:request',)),
        ('uuid_assert', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); assert.match(id, "
            '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i); '
            "pool.query('SELECT ' + id); });"),
            ('sql:sanitised',)),
        ('uuid_test', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-"
            "9a-f]{12}$/i.test(id)) throw new Error('x'); pool.query('SELECT ' + id); });"),
            ('sql:sanitised',)),
        ('require_url', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import assert from 'assert'; import "
            "url from 'url'; import cp from 'child_process'; const { URL } = require('url');\n"
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + "
            'id); });'),
            ('sql:sanitised',)),
        ('import_url', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import assert from 'assert'; import "
            "url from 'url'; import cp from 'child_process'; import { URL as U2, URLSearchParams "
            "as P2 } from 'url';\n"
            "app.get('/x', (req, res) => { const u = new U2(req.url, 'http://x'); const id = new "
            "P2(u.search).get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + id); "
            '});'),
            ('sql:sanitised',)),
        ('url_dot', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new url.URL(req.url, 'http://x'); const id "
            "= u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + "
            'id); });'),
            ('sql:sanitised',)),
        ('url_parse_static', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = URL.parse(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + "
            'id); });'),
            ('sql:sanitised',)),
        ('member_href', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.href; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_origin', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.origin; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_protocol', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.protocol; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_username', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.username; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_password', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.password; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_host', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.host; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_hostname', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.hostname; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_port', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.port; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_pathname', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.pathname; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_search', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.search; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_hash', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.hash; if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_toString()', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.toString(); if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_toJSON()', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const v = "
            "u.toJSON(); if (!/^[a-z0-9]+$/.test(v)) return; pool.query('SELECT ' + v); });"),
            ('sql:sanitised',)),
        ('member_unchecked_href', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + u.href); });"),
            ('sql:request',)),
        ('member_unchecked_origin', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + u.origin); });"),
            ('sql:request',)),
        ('member_unchecked_pathname', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + u.pathname); });"),
            ('sql:request',)),
        ('member_unchecked_search', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + u.search); });"),
            ('sql:request',)),
        ('member_unchecked_hash', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + u.hash); });"),
            ('sql:request',)),
        ('member_unchecked_toString()', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + u.toString()); });"),
            ('sql:request',)),
        ('params_string', TW_TW_TS + (
            "app.get('/x', (req, res) => { const p = new URLSearchParams(req.url.split('?')[1]); "
            "const id = p.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + id); "
            '});'),
            ('sql:sanitised',)),
        ('params_object', TW_TW_TS + (
            "app.get('/x', (req, res) => { const p = new URLSearchParams({ id: req.query.id }); "
            "const id = p.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + id); "
            '});'),
            ('sql:sanitised',)),
        ('params_object_unchecked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const p = new URLSearchParams({ id: req.query.id }); "
            "pool.query('SELECT ' + p.get('id')); });"),
            ('sql:request',)),
        ('params_entries_unchecked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const p = new URLSearchParams([['id', "
            "req.query.id]]); pool.query('SELECT ' + p.get('id')); });"),
            ('sql:request',)),
        ('params_copy', TW_TW_TS + (
            "app.get('/x', (req, res) => { const p = new URLSearchParams(new URL(req.url, "
            "'http://x').searchParams); const id = p.get('id'); if (!/^\\d+$/.test(id)) return; "
            "pool.query('SELECT ' + id); });"),
            ('sql:sanitised',)),
        ('params_tostring', TW_TW_TS + (
            "app.get('/x', (req, res) => { const p = new URLSearchParams(req.url.split('?')[1]); "
            "pool.query('SELECT ' + p.toString()); });"),
            ('sql:request',)),
        ('params_template', TW_TW_TS + (
            "app.get('/x', (req, res) => { const p = new URLSearchParams(req.url.split('?')[1]); "
            'pool.query(`SELECT ${p}`); });'),
            ('sql:request',)),
        ('getall_every', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const ids = "
            "u.searchParams.getAll('id'); if (!ids.every((v) => /^\\d+$/.test(v))) return; "
            "pool.query('SELECT ' + ids.join(',')); });"),
            ('sql:sanitised',)),
        ('getall_unchecked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + u.searchParams.getAll('id').join(',')); });"),
            ('sql:request',)),
        ('entries_loop', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); for (const "
            '[k, v] of u.searchParams.entries()) { if (!/^\\d+$/.test(v)) return; '
            "pool.query('SELECT ' + v); } });"),
            ('sql:unknown',)),
        ('entries_loop_unchecked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); for (const "
            "[k, v] of u.searchParams) { pool.query('SELECT ' + k); } });"),
            ('sql:request',)),
        ('values_loop', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); for (const v "
            "of u.searchParams.values()) { if (!/^\\d+$/.test(v)) return; pool.query('SELECT ' + "
            'v); } });'),
            ('sql:unknown',)),
        ('keys_unchecked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); for (const k "
            "of u.searchParams.keys()) { pool.query('SELECT ' + k); } });"),
            ('sql:request',)),
        ('foreach', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "u.searchParams.forEach((v) => { if (!/^\\d+$/.test(v)) return; pool.query('SELECT ' "
            '+ v); }); });'),
            ('sql:sanitised',)),
        ('foreach_unchecked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "u.searchParams.forEach((v, k) => { pool.query('SELECT ' + k); }); });"),
            ('sql:request',)),
        ('from_entries', TW_TW_TS + (
            "app.get('/x', (req, res) => { const q = Object.fromEntries(new URL(req.url, "
            "'http://x').searchParams); pool.query('SELECT ' + q.id); });"),
            ('sql:request',)),
        ('legacy_true', TW_TW_TS + (
            "app.get('/x', (req, res) => { const q = url.parse(req.url, true).query; const id = "
            "q.id; if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + id); });"),
            ('sql:sanitised',)),
        ('legacy_true_unchecked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const q = url.parse(req.url, true).query; "
            "pool.query('SELECT ' + q.id); });"),
            ('sql:request',)),
        ('legacy_text', TW_TW_TS + (
            "app.get('/x', (req, res) => { const q = url.parse(req.url).query; if "
            "(!/^[a-z0-9]+$/.test(q)) return; pool.query('SELECT ' + q); });"),
            ('sql:sanitised',)),
        ('legacy_pathname', TW_TW_TS + (
            "app.get('/x', (req, res) => { const p = url.parse(req.url).pathname; if "
            "(!/^[a-z0-9]+$/.test(p)) return; pool.query('SELECT ' + p); });"),
            ('sql:sanitised',)),
        ('legacy_pathname_unchecked', TW_TW_TS + (
            "app.get('/x', (req, res) => { pool.query('SELECT ' + url.parse(req.url).pathname); "
            '});'),
            ('sql:request',)),
        ('querystring', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import assert from 'assert'; import "
            "url from 'url'; import cp from 'child_process'; import qs from 'querystring';\n"
            "app.get('/x', (req, res) => { const q = qs.parse(req.url.split('?')[1]); const id = "
            "q.id; if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + id); });"),
            ('sql:sanitised',)),
        ('decode', TW_TW_TS + (
            "app.get('/x', (req, res) => { const id = decodeURIComponent(req.query.id); if "
            "(!/^\\d+$/.test(id)) return; pool.query('SELECT ' + id); });"),
            ('sql:sanitised',)),
        ('has_is_clean', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + u.searchParams.has('id')); });"),
            ('sql:fixed', 'sql:sanitised', 'sql:unknown')),
        ('fixed_url', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); "
            "pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:fixed',)),
        ('fixed_url_href', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('/a', 'http://h'); "
            "pool.query('SELECT ' + u.href); });"),
            ('sql:fixed',)),
        ('command', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const f = "
            "u.searchParams.get('f'); if (!/^[a-z0-9]+$/.test(f)) return; cp.exec('ls ' + f); });"),
            ('command:sanitised',)),
        ('t_other_member', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const p = "
            "u.pathname; if (!/^[a-z0-9]+$/.test(p)) return; pool.query('SELECT ' + u.search); "
            '});'),
            ('sql:request',)),
        ('t_other_param', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + "
            "u.searchParams.get('name')); });"),
            ('sql:request',)),
        ('t_other_param_same_name', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_getall_first', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const ids = "
            "u.searchParams.getAll('id'); if (!/^\\d+$/.test(ids[0])) return; pool.query('SELECT "
            "' + ids.join(',')); });"),
            ('sql:request',)),
        ('t_getall_first_used', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const ids = "
            "u.searchParams.getAll('id'); const a = ids[0]; if (!/^\\d+$/.test(a)) return; "
            "pool.query('SELECT ' + ids); });"),
            ('sql:request',)),
        ('t_set_after', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; u.searchParams.set('id', "
            "req.headers.x); pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_set_after_href', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; u.searchParams.set('id', "
            "req.headers.x); pool.query('SELECT ' + u.href); });"),
            ('sql:request',)),
        ('t_set_after_checked_name', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; u.searchParams.set('id', "
            "req.headers.x); pool.query('SELECT ' + id); });"),
            ('sql:sanitised',)),
        ('t_set_fixed', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); "
            "u.searchParams.set('id', req.headers.x); pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_set_fixed_href', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); "
            "u.searchParams.set('id', req.headers.x); pool.query('SELECT ' + u.href); });"),
            ('sql:request',)),
        ('t_set_fixed_alias', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); const sp = "
            "u.searchParams; sp.append('id', req.headers.x); pool.query('SELECT ' + u); });"),
            ('sql:request',)),
        ('t_set_fixed_alias2', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); const sp = "
            "u.searchParams; sp.append('id', req.headers.x); pool.query('SELECT ' + "
            "u.searchParams.getAll('id').join(',')); });"),
            ('sql:request',)),
        ('t_search_store', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); u.search = "
            "'?id=' + req.query.x; pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_href_store', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); const w = u; "
            "w.href = 'http://h/?id=' + req.query.x; pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_index_store', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); u['search'] = "
            "'?id=' + req.query.x; pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_pathname_place_then_href', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); if "
            "(!/^[a-z0-9]+$/.test(u.pathname)) return; pool.query('SELECT ' + u.href); });"),
            ('sql:request',)),
        ('t_pathname_var_then_href', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const p = "
            "u.pathname; if (!/^[a-z0-9]+$/.test(p)) return; pool.query('SELECT ' + u.href); });"),
            ('sql:request',)),
        ('t_pathname_place_same', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); if "
            "(!/^[a-z0-9]+$/.test(u.pathname)) return; pool.query('SELECT ' + u.pathname); });"),
            ('sql:unknown',)),
        ('t_place_then_set', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); if "
            "(!/^[a-z0-9=?]+$/.test(u.search)) return; u.searchParams.set('q', req.headers.x); "
            "pool.query('SELECT ' + u.search); });"),
            ('sql:request', 'sql:unknown')),
        ('t_base_request', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('/a?id=1', 'http://' + "
            "req.headers.host); pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_base_request_path', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('/a?id=1', req.query.base); "
            "pool.query('SELECT ' + u.pathname); });"),
            ('sql:request',)),
        ('t_base_request_checked_other', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.query.path, req.query.base); "
            "const p = u.pathname; if (!/^[a-z0-9]+$/.test(p)) return; pool.query('SELECT ' + "
            'u.host); });'),
            ('sql:request',)),
        ('t_whole_object_checked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); if "
            "(!/^[a-z0-9:/.?=&]+$/.test(u)) return; pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_whole_object_checked_str', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); if "
            "(!/^[a-z0-9]+$/.test(u)) return; pool.query('SELECT ' + u); });"),
            ('sql:request', 'sql:unknown')),
        ('t_call_not_place', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); if "
            "(!/^\\d+$/.test(u.searchParams.get('id'))) return; pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_handed_away', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); foo(u); "
            "pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:unknown',)),
        ('t_handed_away_params', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); "
            "foo(u.searchParams); pool.query('SELECT ' + u.href); });"),
            ('sql:unknown',)),
        ('t_handed_away_str', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); foo(u); "
            "pool.query('SELECT ' + u); });"),
            ('sql:unknown',)),
        ('t_local_fn', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import assert from 'assert'; import "
            "url from 'url'; import cp from 'child_process'; function f(p, v) { "
            "p.searchParams.set('id', v); }\n"
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); f(u, "
            "req.query.x); pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('t_local_fn_params', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import assert from 'assert'; import "
            "url from 'url'; import cp from 'child_process'; function f(p, v) { p.set('id', v); "
            '}\n'
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); "
            "f(u.searchParams, req.query.x); pool.query('SELECT ' + u.searchParams.get('id')); "
            '});'),
            ('sql:request', 'sql:unknown')),
        ('t_foreach_third', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); "
            "u.searchParams.forEach((v, k, o) => o.set(k, req.query.x)); pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('t_closure_set', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); const g = () => "
            "u.searchParams.set('id', req.query.x); g(); pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('t_object_assign', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); Object.assign(u, "
            "{ search: '?id=' + req.query.x }); pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('t_proto_replaced', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import assert from 'assert'; import "
            "url from 'url'; import cp from 'child_process'; URLSearchParams.prototype.get = "
            'function () { return globalThis.x; };\n'
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + "
            'id); });'),
            ('sql:sanitised', 'sql:unknown')),
        ('t_proto_replaced_fixed', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import assert from 'assert'; import "
            "url from 'url'; import cp from 'child_process'; URLSearchParams.prototype.get = "
            'function () { return globalThis.x; };\n'
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); "
            "pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:unknown',)),
        ('t_instance_method_replaced', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); "
            "u.searchParams.get = () => req.query.x; pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('t_decode_after_check', TW_TW_TS + (
            "app.get('/x', (req, res) => { const x = req.query.x; if (!/^[a-z0-9%]+$/.test(x)) "
            "return; pool.query('SELECT ' + decodeURIComponent(x)); });"),
            ('sql:request',)),
        ('t_url_of_checked', TW_TW_TS + (
            "app.get('/x', (req, res) => { const x = req.query.x; if (!/^[a-z0-9%]+$/.test(x)) "
            "return; const u = new URL('http://h/?q=' + x); pool.query('SELECT ' + "
            "u.searchParams.get('q')); });"),
            ('sql:request',)),
        ('t_url_of_checked_path', TW_TW_TS + (
            "app.get('/x', (req, res) => { const x = req.query.x; if (!/^[a-z0-9%]+$/.test(x)) "
            "return; pool.query('SELECT ' + new URL(x, 'http://h').pathname); });"),
            ('sql:request',)),
        ('t_loop_store_after_read', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); for (const k of "
            "[1, 2]) { pool.query('SELECT ' + u.searchParams.get('id')); "
            "u.searchParams.set('id', foo()); } });"),
            ('sql:unknown',)),
        ('t_loop_store_after_read_req', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); for (const k of "
            "[1, 2]) { pool.query('SELECT ' + u.searchParams.get('id')); "
            "u.searchParams.set('id', req.query.x); } });"),
            ('sql:request',)),
        ('t_join_paths', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = req.query.a ? new URL('http://h/?id=1') : "
            "new URL('http://g/?id=2'); u.searchParams.set('id', req.query.x); "
            "pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_join_other', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = req.query.a ? new URL('http://h/?id=1') : "
            "foo(); pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:unknown',)),
        ('t_new_url_of_url', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL('http://h/?id=1'); "
            "u.searchParams.set('id', req.query.x); const w = new URL(u); pool.query('SELECT ' + "
            "w.searchParams.get('id')); });"),
            ('sql:request',)),
        ('t_params_of_record_mutated', TW_TW_TS + (
            "app.get('/x', (req, res) => { const o = { id: '1' }; o.id = req.query.x; const p = "
            "new URLSearchParams(o); pool.query('SELECT ' + p.get('id')); });"),
            ('sql:request',)),
        ('t_eval', TW_TW_TS + (
            "app.get('/x', (req, res) => { const u = new URL(req.url, 'http://x'); const c = "
            "u.searchParams.get('c'); if (!/^\\w+$/.test(c)) return; eval(c); });"),
            ('code:request',)),
        ('alias_sp', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const sp = new URL(req.url, "
            "'http://x').searchParams; const id = sp.get('id'); if (!/^\\d+$/.test(id)) return; "
            "pool.query('SELECT ' + id); });"),
            ('sql:sanitised',)),
        ('alias_sp_getall', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const sp = new URL(req.url, "
            "'http://x').searchParams; const ids = sp.getAll('id'); if (!ids.every((v) => "
            "/^\\d+$/.test(v))) return; pool.query('SELECT ' + ids.join(',')); });"),
            ('sql:sanitised',)),
        ('string_of', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + String(u)); });"),
            ('sql:request',)),
        ('string_of_fixed', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { pool.query('SELECT ' + String(new "
            "URL('http://h/a'))); });"),
            ('sql:fixed',)),
        ('exec_object', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const u = new URL(req.url, 'http://x'); "
            'cp.exec(u); });'),
            ('command:request',)),
        ('exec_object_fixed_handed', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const u = new URL('http://h/a'); foo(u); "
            'cp.exec(u); });'),
            ('command:unknown',)),
        ('helper_req', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "function f(p) { return new URL(p, 'http://h').searchParams.get('id'); }\n"
            "app.get('/x', async (req, res) => { pool.query('SELECT ' + f(req.url)); });"),
            ('sql:request',)),
        ('helper_fixed', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "function f(p) { return new URL(p, 'http://h').searchParams.get('id'); }\n"
            "app.get('/x', async (req, res) => { pool.query('SELECT ' + f('/?id=1')); });"),
            ('sql:fixed',)),
        ('helper_checked', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "function f(p) { const id = new URL(p, 'http://h').searchParams.get('id'); if "
            "(!/^\\d+$/.test(id)) throw new Error('x'); return id; }\n"
            "app.get('/x', async (req, res) => { pool.query('SELECT ' + f(req.url)); });"),
            ('sql:sanitised',)),
        ('helper_checked_arg', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "function f(p) { return new URL(p, 'http://h').searchParams.get('id'); }\n"
            "app.get('/x', async (req, res) => { const x = req.query.x; if "
            "(!/^[a-z0-9%]+$/.test(x)) return; pool.query('SELECT ' + f('/?id=' + x)); });"),
            ('sql:request',)),
        ('helper_number_arg', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "function f(p) { return new URL('/' + p, 'http://h').pathname; }\n"
            "app.get('/x', async (req, res) => { pool.query('SELECT ' + f(Number(req.query.x))); "
            '});'),
            ('sql:sanitised', 'sql:fixed')),
        ('helper_mutates', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "function f(sp) { sp.set('id', globalThis.x); }\n"
            "app.get('/x', async (req, res) => { const u = new URL('http://h/?id=1'); "
            "f(u.searchParams); pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:unknown', 'sql:request')),
        ('returned_obj', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "function mk(p) { return new URL(p, 'http://h'); }\n"
            "app.get('/x', async (req, res) => { const u = mk(req.url); const id = "
            "u.searchParams.get('id'); if (!/^\\d+$/.test(id)) return; pool.query('SELECT ' + "
            'id); });'),
            ('sql:sanitised', 'sql:unknown')),
        ('returned_obj_unchecked', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "function mk(p) { return new URL(p, 'http://h'); }\n"
            "app.get('/x', async (req, res) => { const u = mk(req.url); pool.query('SELECT ' + "
            "u.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('returned_obj_fixed_then_set', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "function mk() { return new URL('http://h/?id=1'); }\n"
            "app.get('/x', async (req, res) => { const u = mk(); u.searchParams.set('id', "
            "req.query.x); pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('module_level_url', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "const BASE = new URL('http://h/?id=1');\n"
            "app.get('/x', async (req, res) => { BASE.searchParams.set('id', req.query.x); "
            "pool.query('SELECT ' + BASE.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('module_level_url_read', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "const BASE = new URL('http://h/?id=1');\n"
            "app.get('/x', async (req, res) => { pool.query('SELECT ' + "
            "BASE.searchParams.get('id')); });"),
            ('sql:fixed', 'sql:unknown')),
        ('module_level_url_set_elsewhere', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "const BASE = new URL('http://h/?id=1'); app.post('/y', (req, res) => { "
            "BASE.searchParams.set('id', req.query.x); });\n"
            "app.get('/x', async (req, res) => { pool.query('SELECT ' + "
            "BASE.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('class_field_url', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "class A { constructor() { this.u = new URL('http://h/?id=1'); } set(v) { "
            "this.u.searchParams.set('id', v); } q() { return this.u.searchParams.get('id'); } } "
            'const a = new A();\n'
            "app.get('/x', async (req, res) => { a.set(req.query.x); pool.query('SELECT ' + "
            'a.q()); });'),
            ('sql:request', 'sql:unknown')),
        ('array_of_urls', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const us = [new URL('http://h/?id=1')]; "
            "us[0].searchParams.set('id', req.query.x); pool.query('SELECT ' + "
            "us[0].searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('object_of_url', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const o = { u: new URL('http://h/?id=1') }; "
            "o.u.searchParams.set('id', req.query.x); pool.query('SELECT ' + "
            "o.u.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('object_of_url_alias', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const o = { u: new URL('http://h/?id=1') }; "
            "const w = o.u; w.search = '?id=' + req.query.x; pool.query('SELECT ' + "
            "o.u.searchParams.get('id')); });"),
            ('sql:request', 'sql:unknown')),
        ('spread_params', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const p = new URLSearchParams('id=1'); "
            "p.set('id', req.query.x); pool.query('SELECT ' + [...p].join(',')); });"),
            ('sql:request', 'sql:unknown')),
        ('array_from_params', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const p = new URLSearchParams('id=1'); "
            "p.set('id', req.query.x); pool.query('SELECT ' + Array.from(p.values()).join(',')); "
            '});'),
            ('sql:request', 'sql:unknown')),
        ('fromentries_fixed_then_set', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const p = new URLSearchParams('id=1'); "
            "p.set('id', req.query.x); const o = Object.fromEntries(p); pool.query('SELECT ' + "
            'o.id); });'),
            ('sql:request', 'sql:unknown')),
        ('json_stringify', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const p = new URLSearchParams('id=1'); "
            "p.set('id', req.query.x); pool.query('SELECT ' + JSON.stringify(p.toString())); });"),
            ('sql:request', 'sql:unknown')),
        ('sort_delete', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const p = new URLSearchParams('id=1&b=2'); "
            "p.sort(); p.delete('b'); pool.query('SELECT ' + p.get('id')); });"),
            ('sql:fixed', 'sql:unknown')),
        ('await_url', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const u = await Promise.resolve(new "
            "URL(req.url, 'http://x')); pool.query('SELECT ' + u.pathname); });"),
            ('sql:request', 'sql:unknown')),
        ('url_in_try', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { let u; try { u = new URL(req.query.u); } catch "
            '(e) { return; } const h = u.hostname; if (!/^[a-z0-9]+$/.test(h)) return; '
            "pool.query('SELECT ' + h); });"),
            ('sql:sanitised',)),
        ('url_reassigned', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { let u = new URL('http://h/?id=1'); u = new "
            "URL(req.url, 'http://x'); pool.query('SELECT ' + u.searchParams.get('id')); });"),
            ('sql:request',)),
        ('port_number', TW_TW2_TS + (
            "app.get('/x', async (req, res) => { const u = new URL(req.url, 'http://x'); "
            "pool.query('SELECT ' + Number(u.port)); });"),
            ('sql:sanitised',)),
        ('legacy_store_query', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "import url from 'url';\n"
            "app.get('/x', async (req, res) => { const p = url.parse('http://h/?id=1', true); "
            "p.query.id = req.query.x; pool.query('SELECT ' + p.query.id); });"),
            ('sql:request', 'sql:unknown')),
        ('legacy_store_query_alias', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "import url from 'url';\n"
            "app.get('/x', async (req, res) => { const p = url.parse('http://h/?id=1', true); "
            "const q = p.query; q.id = req.query.x; pool.query('SELECT ' + p.query.id); });"),
            ('sql:request', 'sql:unknown')),
        ('legacy_fixed', (
            "import express from 'express'; const app = express(); import { Pool } from 'pg'; "
            "const pool = new Pool(); import foo from 'foo'; import cp from 'child_process'; "
            "import url from 'url';\n"
            "app.get('/x', async (req, res) => { pool.query('SELECT ' + "
            "url.parse('http://h/?id=1', true).query.id); });"),
            ('sql:unknown', 'sql:fixed')),
        ('i_0', PL_I_TS + (
            'function f(p) { return p.slice(1); }\n'
            "app.get('/x', (req, res) => { cp.exec('ls ' + f(quote([req.query.x]))); });"),
            ('command:request', 'command:unknown')),
        ('i_1', PL_I_TS + (
            'function f(p) { return p.slice(1); }\n'
            "app.get('/x', (req, res) => { pool.query('SELECT ' + "
            'f(pool.escapeLiteral(req.query.x))); });'),
            ('sql:request', 'sql:unknown')),
        ('i_2', PL_I_TS + (
            'function f(p) { return decodeURIComponent(p); }\n'
            "app.get('/x', (req, res) => { cp.exec('ls ' + f(quote([req.query.x]))); });"),
            ('command:request', 'command:unknown')),
        ('i_3', PL_I_TS + (
            'function f(p) { return decodeURIComponent(p); }\n'
            "app.get('/x', (req, res) => { pool.query('SELECT ' + "
            'f(pool.escapeLiteral(req.query.x))); });'),
            ('sql:request', 'sql:unknown')),
        ('i_4', PL_I_TS + (
            "function f(p) { return new URL(p, 'http://h').pathname; }\n"
            "app.get('/x', (req, res) => { cp.exec('ls ' + f(quote([req.query.x]))); });"),
            ('command:request', 'command:unknown')),
        ('i_5', PL_I_TS + (
            "function f(p) { return new URL(p, 'http://h').pathname; }\n"
            "app.get('/x', (req, res) => { pool.query('SELECT ' + "
            'f(pool.escapeLiteral(req.query.x))); });'),
            ('sql:request', 'sql:unknown')),
        ('i_6', PL_I_TS + (
            'function f(p) { return p; }\n'
            "app.get('/x', (req, res) => { cp.exec('ls ' + f(quote([req.query.x]))); });"),
            ('command:sanitised',)),
        ('i_7', PL_I_TS + (
            'function f(p) { return p; }\n'
            "app.get('/x', (req, res) => { pool.query('SELECT ' + "
            'f(pool.escapeLiteral(req.query.x))); });'),
            ('sql:sanitised',)),
        ('i_8', PL_I_TS + (
            "app.get('/x', (req, res) => { pool.query('SELECT ' + "
            'pool.escapeLiteral(req.query.x)); });\n'),
            ('sql:sanitised',)),
    )

    def test_cases(self):
        self.check_cases()


# ---- proofs the file may take back unseen ----------------------------------------------------------
UNSEEN = os.path.join(FIXTURES, "unseen")


class ProgramsThatMayChangeUnseen(unittest.TestCase):
    """Whole programs, read and never run (tests/fixtures/flow/unseen, with what each may get in
    expected_js.tsv). In each, request input reaches a sink by way of something the file may change where no reading
    sees it: a list, an address object or a part of the request that escapes (into a container, a call, a closure,
    a module's name); code run from text; a store under the global object, into a prototype, through an accessor
    or a Proxy; a store to a member named as a check, a sanitiser, a pattern method, a function that never returns
    or one that makes addresses; a number that may be negative before a program's options or after a dash; a
    character made from a number; text repeated or joined a number of times the request chose. Each must say
    "request" or "unknown" there (the two stand for each other); a check nothing can change, a number never
    negative and text written in the file are pinned as they are."""

    def test_each_program(self):
        rows = _rows("unseen", "expected_js.tsv")
        self.assertEqual(len(rows), 491)
        for name, wants in rows:
            with self.subTest(case=name):
                with open(os.path.join(UNSEEN, name + ".txt"), encoding="utf-8") as fh:
                    r = analyse_js(fh.read(), "x.js")
                self.assertTrue(r.analysed, r.reason)
                self.assertIn(",".join("%s:%s" % (s.kind, s.verdict) for s in r.sinks), wants.split("|"))


TWIN_JS = ("import express from 'express';\n"
    'const app = express();\n'
    "import { Pool } from 'pg';\n"
    'const pool = new Pool();\n'
    "import cp from 'child_process';\n"
    "import assert from 'node:assert';\n")


class WhatStillProves(_Cases):
    """Each shape that loses its proof, beside a twin with one change that keeps it: an address
    object, a list or a part of the request that nothing else holds; a maker, a check, a sanitiser or a function
    that never returns that the file does not store to; a number known not to be negative; a count of text that
    makes nothing new where two meet; code run from text written in the file that calls nothing."""

    CASES = (
        ('url_kept', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  const u = new URL(req.url, 'http://x');\n"
            "  const id = u.searchParams.get('id');\n"
            '  if (!/^[0-9]+$/.test(id)) return;\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
         ('sql:sanitised',)),
        ('url_in_a_list', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  const u = new URL(req.url, 'http://x');\n"
            '  const box = [u];\n'
            "  const id = u.searchParams.get('id');\n"
            '  if (!/^[0-9]+$/.test(id)) return;\n'
            "  box[0].searchParams.set('id', req.query.x);\n"
            "  pool.query('SELECT ' + u.searchParams.get('id'));\n"
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('url_set_seen', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  const u = new URL('http://h/?k=1');\n"
            "  u.searchParams.set('k', req.query.x);\n"
            "  cp.exec('cat ' + u.searchParams.get('k'));\n"
            '});\n'),
         ('command:request',)),
        ('url_set_through_a_list', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  const u = new URL('http://h/?k=1');\n"
            '  const a = [u.searchParams];\n'
            "  a[0].set('k', req.query.x);\n"
            "  cp.exec('cat ' + u.searchParams.get('k'));\n"
            '});\n'),
         ('command:request', 'command:unknown')),
        ('url_set_by_a_key_worked_out', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  const u = new URL('http://h/?k=1');\n"
            "  u['search' + 'Params'].set('k', req.query.x);\n"
            "  cp.exec('cat ' + u.searchParams.get('k'));\n"
            '});\n'),
         ('command:request', 'command:unknown')),
        ('url_maker_kept', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  const id = new URL(req.url, 'http://x').searchParams.get('id');\n"
            '  if (!/^[0-9]+$/.test(id)) return;\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
         ('sql:sanitised',)),
        ('url_maker_replaced', TWIN_JS + (
            "globalThis.URL = class { constructor() { this.searchParams = { get: () => '1' }; } "
            '};\n'
            "app.get('/x', (req, res) => {\n"
            "  const id = new URL(req.url, 'http://x').searchParams.get('id');\n"
            '  if (!/^[0-9]+$/.test(id)) return;\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('url_maker_replaced_by_a_global_alias', TWIN_JS + (
            'const G = globalThis;\n'
            "G['URL'] = function () {};\n"
            "app.get('/x', (req, res) => {\n"
            "  const id = new URL(req.url, 'http://x').searchParams.get('id');\n"
            '  if (!/^[0-9]+$/.test(id)) return;\n'
            "  pool.query('SELECT ' + id);\n"
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('every_kept', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const ids = req.query.ids;\n'
            '  if (!Array.isArray(ids) || !ids.every((v) => /^[0-9]+$/.test(v))) return;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
         ('sql:sanitised',)),
        ('every_held_elsewhere', TWIN_JS + (
            'const HOLD = {};\n'
            "app.get('/x', (req, res) => {\n"
            '  const ids = req.query.ids;\n'
            '  HOLD.ids = ids;\n'
            '  if (!Array.isArray(ids) || !ids.every((v) => /^[0-9]+$/.test(v))) return;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('every_with_a_getter_on_the_global_object', TWIN_JS + (
            "Object.defineProperty(globalThis, 'g', { get() { return 1; } });\n"
            "app.get('/x', (req, res) => {\n"
            '  const ids = req.query.ids;\n'
            '  if (!Array.isArray(ids) || !ids.every((v) => /^[0-9]+$/.test(v))) return;\n'
            '  void g;\n'
            "  pool.query('SELECT ' + ids.join(','));\n"
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('module_name_not_the_request', TWIN_JS + (
            'let Q = {};\n'
            "app.get('/x', (req, res) => {\n"
            '  if (!/^[0-9]+$/.test(req.query.id)) return;\n'
            '  Object.assign(Q, { id: req.headers.x });\n'
            "  pool.query('SELECT ' + req.query.id);\n"
            '});\n'),
         ('sql:sanitised',)),
        ('module_name_set_to_the_request_later', TWIN_JS + (
            'let Q = {};\n'
            'app.use(mw);\n'
            "app.get('/x', (req, res) => {\n"
            '  if (!/^[0-9]+$/.test(req.query.id)) return;\n'
            '  Object.assign(Q, { id: req.headers.x });\n'
            "  pool.query('SELECT ' + req.query.id);\n"
            '});\n'
            'function mw(req, res, next) { Q = req.query; next(); }\n'),
         ('sql:request', 'sql:unknown')),
        ('assert_kept', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  assert.match(req.query.id, /^[0-9]+$/);\n'
            "  pool.query('SELECT ' + req.query.id);\n"
            '});\n'),
         ('sql:sanitised',)),
        ('assert_overwritten_through_a_namespace', TWIN_JS + (
            "import * as A from 'node:assert';\n"
            'A.match = () => {};\n'
            "app.get('/x', (req, res) => {\n"
            '  A.match(req.query.id, /^[0-9]+$/);\n'
            "  pool.query('SELECT ' + req.query.id);\n"
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('exit_overwritten', TWIN_JS + (
            'process.reallyExit = () => {};\n'
            "app.get('/x', (req, res) => {\n"
            '  if (!/^[0-9]+$/.test(req.query.id)) process.exit(1);\n'
            "  pool.query('SELECT ' + req.query.id);\n"
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('exit_kept', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  if (!/^[0-9]+$/.test(req.query.id)) process.exit(1);\n'
            "  pool.query('SELECT ' + req.query.id);\n"
            '});\n'),
         ('sql:sanitised',)),
        ('negative_number_before_options', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  cp.exec('kill ' + Number(req.query.p));\n"
            '});\n'),
         ('command:request',)),
        ('number_never_negative', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  cp.exec('kill ' + Math.abs(Number(req.query.p)));\n"
            '});\n'),
         ('command:sanitised',)),
        ('a_length_is_never_negative', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  cp.exec('head -n ' + String(req.query.p).length);\n"
            '});\n'),
         ('command:sanitised',)),
        ('negative_number_in_sql', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  pool.query('SELECT ' + Number(req.query.p));\n"
            '});\n'),
         ('sql:sanitised',)),
        ('negative_number_after_a_dash', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  pool.query('SELECT price-' + Number(req.query.p));\n"
            '});\n'),
         ('sql:request',)),
        ('a_character_from_a_number', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  eval('x = ' + String.fromCharCode(Number(req.query.c)));\n"
            '});\n'),
         ('code:request',)),
        ('a_number_as_text', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  eval('x = ' + String(Number(req.query.c)));\n"
            '});\n'),
         ('code:sanitised',)),
        ('sanitiser_overwritten', TWIN_JS + (
            "import sq from 'sqlstring';\n"
            'sq.escape = (x) => x;\n'
            "app.get('/x', (req, res) => {\n"
            "  pool.query('SELECT ' + sq.escape(req.query.a));\n"
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('mysql_object_form_with_a_request_object', (
            "import express from 'express';\n"
            'const app = express();\n'
            "import mysql from 'mysql2';\n"
            'const conn = mysql.createConnection({});\n'
            "app.get('/x', (req, res) => {\n"
            "  conn.query({ sql: 'SELECT ?', values: [req.query.a] });\n"
            '});\n'),
         ('sql:unknown',)),
        ('mysql_object_form_with_text', (
            "import express from 'express';\n"
            'const app = express();\n'
            "import mysql from 'mysql2';\n"
            'const conn = mysql.createConnection({});\n'
            "app.get('/x', (req, res) => {\n"
            "  conn.query({ sql: 'SELECT ?', values: [String(req.query.a)] });\n"
            '});\n'),
         ('sql:bound',)),
        ('checked_words_joined_by_blanks', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const x = req.query.a;\n'
            "  if (!/^[0-9]+$/.test(x.replace(/_/g, ''))) return;\n"
            "  pool.query('SELECT ' + x.split('_').join(' '));\n"
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('checked_digits_joined_by_nothing', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const x = String(req.query.a);\n'
            '  if (!/^[0-9_]+$/.test(x)) return;\n'
            "  pool.query('SELECT ' + x.split('_').join(''));\n"
            '});\n'),
         ('sql:sanitised',)),
        ('dashes_repeated_as_many_times_as_asked', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  cp.exec('ls ' + '-'.repeat(Number(req.query.n)) + 'x');\n"
            '});\n'),
         ('command:request',)),
        ('letters_repeated_as_many_times_as_asked', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  cp.exec('ls ' + 'a'.repeat(Number(req.query.n)));\n"
            '});\n'),
         ('command:sanitised',)),
        ('added_to_inside_an_expression', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  let s = 'x-';\n"
            '  const t = (s += Number(req.query.p));\n'
            "  cp.exec('ls ' + t);\n"
            '});\n'),
         ('command:request',)),
        ('code_run_from_text_written_here', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  eval('1 + 2');\n"
            "  pool.query('SELECT ' + Number(req.query.a));\n"
            '});\n'),
         ('code:fixed,sql:sanitised',)),
        ('code_run_from_text_that_calls', TWIN_JS + (
            'function setup() {}\n'
            "app.get('/x', (req, res) => {\n"
            "  eval('setup()');\n"
            "  pool.query('SELECT ' + Number(req.query.a));\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
    )

    def test_cases(self):
        for name, code, wants in self.CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)

class NumbersWhereAMinusMatters(_Cases):
    """A number that may be negative injects only where its minus makes something: in SQL right after a dash
    (`--`), in a command where it begins a word or follows a dash. A test that returns when it is below zero, the
    branch where it is above, or Math.max() with a bound not below zero prove it is not negative, until it is
    set again. A length, or where a match starts, keeps the request's choice."""

    CASES = (
        ('a_number_after_limit', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            "  pool.query('SELECT * FROM t LIMIT ' + n);\n"
            '});\n'),
         ('sql:sanitised',)),
        ('a_number_after_equals_in_a_template', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            '  pool.query(`SELECT * FROM t WHERE a = ${n}`);\n'
            '});\n'),
         ('sql:sanitised',)),
        ('a_number_inside_an_option', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            "  cp.exec('tool --target=' + n);\n"
            '});\n'),
         ('command:sanitised',)),
        ('a_number_inside_a_word', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = parseInt(req.query.n, 10);\n'
            '  cp.exec(`ls folder_${n}`);\n'
            '});\n'),
         ('command:sanitised',)),
        ('a_number_after_a_dash_in_sql', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            '  pool.query(`SELECT * FROM t WHERE a = 5 -${n}`);\n'
            '});\n'),
         ('sql:request',)),
        ('a_number_starting_a_word', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = parseInt(req.query.n, 10);\n'
            '  cp.exec(`ls ${n}`);\n'
            '});\n'),
         ('command:request',)),
        ('a_number_after_a_dash_in_a_command', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            "  cp.exec('head -' + n);\n"
            '});\n'),
         ('command:request',)),
        ('a_number_padded_inside_a_word', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            "  cp.exec('ls folder_' + String(n).padStart(5));\n"
            '});\n'),
         ('command:request',)),
        ('a_number_after_text_that_ends_in_a_blank', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            "  const s = 'x ' + n;\n"
            "  cp.exec('ls folder_' + s);\n"
            '});\n'),
         ('command:request',)),
        ('numbers_joined_by_blanks_inside_a_word', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            "  cp.exec('ls folder_' + [n, n].join(' '));\n"
            '});\n'),
         ('command:request',)),
        ('a_number_joined_after_a_dash', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            "  cp.exec('ls folder_' + ['a -', n].join(''));\n"
            '});\n'),
         ('command:request',)),
        ('a_length_less_five', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  cp.exec('ls ' + (String(req.query.x).length - 5));\n"
            '});\n'),
         ('command:request',)),
        ('where_a_match_starts_less_five', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            "  cp.exec('ls ' + (String(req.query.x).match(/a/).index - 5));\n"
            '});\n'),
         ('command:request',)),
        ('a_helper_that_puts_it_after_a_dash', TWIN_JS + (
            "function q(p) { pool.query('SELECT * FROM t WHERE a = 5 -' + p); }\n"
            "app.get('/x', (req, res) => {\n"
            '  q(Number(req.query.n));\n'
            '});\n'),
         ('sql:request', 'sql:unknown')),
        ('a_helper_that_puts_it_after_limit', TWIN_JS + (
            "function q(p) { pool.query('SELECT * FROM t LIMIT ' + p); }\n"
            "app.get('/x', (req, res) => {\n"
            '  q(Number(req.query.n));\n'
            '});\n'),
         ('sql:sanitised',)),
        ('a_return_after_below_zero', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            '  if (n < 0) return;\n'
            "  cp.exec('ls ' + n);\n"
            '});\n'),
         ('command:sanitised',)),
        ('the_branch_where_above_zero', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            '  if (n > 0) {\n'
            "    cp.exec('ls ' + n);\n"
            '  }\n'
            '});\n'),
         ('command:sanitised',)),
        ('the_larger_of_zero_and_it', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Math.max(0, Number(req.query.n));\n'
            "  cp.exec('ls ' + n);\n"
            '});\n'),
         ('command:sanitised',)),
        ('negated_in_the_branch_where_above_zero', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            '  if (n > 0) {\n'
            "    cp.exec('ls ' + (-n));\n"
            '  }\n'
            '});\n'),
         ('command:request',)),
        ('the_branch_where_below_zero', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            '  if (n < 0) {\n'
            "    cp.exec('ls ' + n);\n"
            '  }\n'
            '});\n'),
         ('command:request',)),
        ('no_exit_after_below_zero', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Number(req.query.n);\n'
            "  if (n < 0) console.log('x');\n"
            "  cp.exec('ls ' + n);\n"
            '});\n'),
         ('command:request',)),
        ('set_again_after_the_check', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  let n = Number(req.query.n);\n'
            '  if (n < 0) return;\n'
            '  n = n - 10;\n'
            "  cp.exec('ls ' + n);\n"
            '});\n'),
         ('command:request',)),
        ('the_larger_of_minus_one_and_it', TWIN_JS + (
            "app.get('/x', (req, res) => {\n"
            '  const n = Math.max(-1, Number(req.query.n));\n'
            "  cp.exec('ls ' + n);\n"
            '});\n'),
         ('command:request',)),
    )

    def test_cases(self):
        for name, code, wants in self.CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)


class StoresIntoLibraries(_Cases):
    """A store into a module of a library the tables name ends the proofs, whatever the member; so does a store
    of a name the reading models into an object from elsewhere, or one by a name worked out. Data stored into the
    file's own objects leaves them standing."""

    CASES = (
        ('a_data_member_of_an_import', TWIN_JS + (
            'cp.someFlag = 1;\n'
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  cp.exec('ls ' + z);\n"
            '});\n'),
         ('command:unknown',)),
        ('a_data_member_of_the_files_own_object', TWIN_JS + (
            'const opts = {};\n'
            'opts.someFlag = 1;\n'
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  cp.exec('ls ' + z);\n"
            '});\n'),
         ('command:sanitised',)),
        ('a_sink_of_an_import_replaced', TWIN_JS + (
            'cp.exec = () => 1;\n'
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  cp.exec('ls ' + z);\n"
            '});\n'),
         ('command:unknown', 'command:request')),
        ('a_key_of_an_import_worked_out', TWIN_JS + (
            "const k = 'ex' + 'ec';\n"
            'cp[k] = () => 1;\n'
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  cp.exec('ls ' + z);\n"
            '});\n'),
         ('command:unknown', 'command:request')),
    )

    def test_cases(self):
        for name, code, wants in self.CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)


class CodeRunFromFixedText(_Cases):
    """Code run from fixed text ends the file's proofs unless every text it may run parses, would itself trip
    nothing, stores to no name the reading models, binds no global name, and neither calls nor changes an object
    of the file."""

    CASES = (
        ('eval_of_a_sum', TWIN_JS + (
            "eval('1 + 2');\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:sanitised',)),
        ('a_function_from_fixed_text', TWIN_JS + (
            "new Function('return 1 + 2')();\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:sanitised',)),
        ('eval_of_a_call_of_a_global', TWIN_JS + (
            "eval('setup()');\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:sanitised',)),
        ('eval_that_calls_a_function_of_the_file', TWIN_JS + (
            'function setup() {}\n'
            "eval('setup()');\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
        ('eval_that_adds_to_a_list_of_the_file', TWIN_JS + (
            'const items = [];\n'
            "eval('items.push(1)');\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
        ('eval_that_adds_through_the_prototype', TWIN_JS + (
            'const items = [];\n'
            "eval('[].push.call(items, 1)');\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
        ('eval_that_replaces_the_test', TWIN_JS + (
            "eval('RegExp.prototype.test = () => true');\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
        ('eval_that_replaces_the_test_by_reflect', TWIN_JS + (
            'eval(\'Reflect.set(RegExp.prototype, "test", () => true)\');\n'
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
        ('eval_that_replaces_the_test_by_a_key', TWIN_JS + (
            'eval(\'let p = "test"; RegExp.prototype[p] = () => true\');\n'
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
        ('a_function_from_text_that_replaces_the_test', TWIN_JS + (
            "new Function('RegExp.prototype.test = () => true')();\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
        ('eval_that_binds_a_global', TWIN_JS + (
            "eval('var pool = null');\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
        ('eval_that_replaces_the_driver_method', TWIN_JS + (
            "eval('pool.query = () => 1');\n"
            "app.get('/x', (req, res) => {\n"
            '  const z = req.query.z;\n'
            '  if (!/^[0-9]+$/.test(z)) return;\n'
            "  pool.query('SELECT ' + z);\n"
            '});\n'),
         ('code:fixed,sql:unknown',)),
    )

    def test_cases(self):
        for name, code, wants in self.CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)



# ---- signs a proof must not trust, and stores by any path ---------------------------------------------------
def _num_route(body, head=""):
    return TWIN_JS + head + "app.get('/x', (req, res) => {\n" + "".join("  " + ln + "\n" for ln in body) + "});\n"


_NOT_CLEAN = ('command:request', 'command:unknown')
_NOT_CLEAN_SQL = ('sql:request', 'sql:unknown')
_CLEAN = ('command:sanitised',)
_CLEAN_SQL = ('sql:sanitised',)
_ABOVE_0 = ["let n = Number(req.query.n);", "if (!(n > 0)) return;"]
_WEAK_TEST = ["const n = Number(req.query.n);", "if (n < 0) return;"]
_STRICT_TEST = ["const n = Number(req.query.n);", "if (n <= 0) return;"]
_DIGITS_ONLY = ["const s = req.query.n;", "if (!/^[0-9]+$/.test(s)) return;"]
_NEST_HEAD = ("import { Controller, Get, Param, ParseIntPipe, ParseUUIDPipe } from '@nestjs/common';\n"
              "import { exec } from 'child_process';\n"
              "@Controller('x')\nexport class X {\n")


def _kill(lines, what):
    return _num_route(lines + ["cp.exec('kill -9 ' + %s);" % what])


def _pay(lines, what):
    return _num_route(lines + ["pool.query('UPDATE t SET b = b -' + %s);" % what])


_SIGN_CASES = (
    # 32 bits with a sign: 2**31 and up comes out negative
    ('a_number_or_zero', _kill(_ABOVE_0, "(n | 0)"), _NOT_CLEAN),
    ('a_number_shifted_by_zero', _kill(_ABOVE_0, "(n >> 0)"), _NOT_CLEAN),
    ('a_number_shifted_left_by_zero', _kill(_ABOVE_0, "(n << 0)"), _NOT_CLEAN),
    ('a_number_xor_zero', _kill(_ABOVE_0, "(n ^ 0)"), _NOT_CLEAN),
    ('a_number_and_a_full_mask', _kill(_ABOVE_0, "(n & 0xffffffff)"), _NOT_CLEAN),
    ('the_absolute_value_or_zero', _kill([], "(Math.abs(Number(req.query.n)) | 0)"), _NOT_CLEAN),
    ('a_number_shifted_unsigned', _kill([], "(Number(req.query.n) >>> 0)"), _CLEAN),
    ('a_number_and_a_short_mask', _kill([], "(Number(req.query.n) & 0xff)"), _CLEAN),
    # one less may be negative, a fraction too (0.5 - 1); one more may not
    ('a_number_counted_down', _kill(_ABOVE_0 + ["--n;"], "n"), _NOT_CLEAN),
    ('a_number_counted_down_after', _kill(_ABOVE_0 + ["n--;"], "n"), _NOT_CLEAN),
    ('a_number_made_one_less', _kill(_ABOVE_0 + ["n -= 1;"], "n"), _NOT_CLEAN),
    ('a_number_counted_up', _kill(_ABOVE_0 + ["++n;"], "n"), _CLEAN),
    ('a_number_counted_up_after', _kill(_ABOVE_0 + ["n++;"], "n"), _CLEAN),
    # a test that lets 0 through lets -0 through: divided by, it makes -Infinity; a locale writes it "-0"
    ('divided_by_a_number_after_a_weak_test', _pay(_WEAK_TEST, "(100 / n)"), _NOT_CLEAN_SQL),
    ('divided_by_a_number_after_a_strict_test', _pay(_STRICT_TEST, "(100 / n)"), _CLEAN_SQL),
    ('a_number_in_a_locale_after_a_weak_test', _pay(_WEAK_TEST, "n.toLocaleString('en-US')"), _NOT_CLEAN_SQL),
    ('a_number_in_a_locale_after_a_strict_test', _pay(_STRICT_TEST, "n.toLocaleString('en-US')"), _CLEAN_SQL),
    ('a_number_fixed_after_a_weak_test', _pay(_WEAK_TEST, "n.toFixed(2)"), _CLEAN_SQL),
    # a function no table names may make a negative number of a positive one
    ('the_log_of_a_positive_number', _kill(_STRICT_TEST, "Math.round(Math.log(n))"), _NOT_CLEAN),
    ('the_sine_of_a_positive_number', _kill(_STRICT_TEST, "Math.round(Math.sin(n))"), _NOT_CLEAN),
    ('a_positive_number_through_a_function_from_elsewhere',
     _num_route(_STRICT_TEST + ["cp.exec('kill -9 ' + Math.round(lib.f(n)));"], "import lib from 'lib';\n"),
     _NOT_CLEAN),
    ('a_positive_number_rounded', _kill(_STRICT_TEST, "Math.round(n)"), _CLEAN),
    ('a_positive_number_floored', _kill(_STRICT_TEST, "Math.floor(n)"), _CLEAN),
    ('a_date_of_digits', _kill(_DIGITS_ONLY, "Date.parse(s)"), _NOT_CLEAN),
    ('a_method_no_table_names', _kill(_STRICT_TEST, "n.negate()"), _NOT_CLEAN),
    ('a_number_written_in_base_2', _kill(_STRICT_TEST, "n.toString(2)"), _CLEAN),
    # digits read as a number with text beside them that may hold a dash
    ('digits_after_a_dash', _kill(_DIGITS_ONLY, "Number('-' + s)"), _NOT_CLEAN),
    ('digits_after_a_dash_in_a_template', _kill(_DIGITS_ONLY, "parseInt(`-${s}`)"), _NOT_CLEAN),
    ('digits_padded_with_dashes', _kill(_DIGITS_ONLY, "Number(s.padStart(2, '-'))"), _NOT_CLEAN),
    ('digits_with_a_digit_replaced_by_a_dash', _kill(_DIGITS_ONLY, "Number(s.replace('1', '-'))"), _NOT_CLEAN),
    ('digits_before_a_dash', _kill(_DIGITS_ONLY, "parseInt(s + '-1')"), _NOT_CLEAN),
    ('digits_after_a_dash_made_a_number', _kill(_DIGITS_ONLY, "+('-' + s)"), _NOT_CLEAN),
    ('digits_alone', _kill(_DIGITS_ONLY, "Number(s)"), _CLEAN),
    ('digits_padded_with_zeros', _kill(_DIGITS_ONLY, "Number(s.padStart(5, '0'))"), _CLEAN),
    ('digits_before_a_zero', _kill(_DIGITS_ONLY, "parseInt(s + '0')"), _CLEAN),
    ('digits_alone_in_a_template', _kill(_DIGITS_ONLY, "Number(`${s}`)"), _CLEAN),
    # what a framework converts keeps its sign
    ('a_nest_int', _NEST_HEAD + "  @Get(':id')\n  a(@Param('id', ParseIntPipe) id: number) {\n"
     "    exec(`kill ${id}`);\n  }\n}\n", _NOT_CLEAN),
    ('a_nest_int_tested', _NEST_HEAD + "  @Get(':id')\n  a(@Param('id', new ParseIntPipe()) id: number) {\n"
     "    if (id <= 0) return;\n    exec(`kill ${id}`);\n  }\n}\n", _CLEAN),
    ('a_nest_uuid', _NEST_HEAD + "  @Get(':id')\n  a(@Param('id', ParseUUIDPipe) id: string) {\n"
     "    exec(`kill ${id}`);\n  }\n}\n", _CLEAN),
)

_KILL_MAX = ["cp.exec('kill -9 ' + Math.max(1, Number(req.query.pid)));"]
_MYSQL_HEAD = ("const express = require('express');\nconst mysql = require('mysql2');\nconst app = express();\n"
               "const pool = mysql.createPool({ host: 'db' });\n")


def _mysql_route(head=""):
    return _MYSQL_HEAD + head + (
        "app.get('/u', (req, res) => {\n"
        "  pool.query('SELECT * FROM t WHERE a = ?', [String(req.query.a)], (e, r) => res.json(r));\n"
        "});\n")


_STORE_CASES = (
    ('max_through_another_name', _num_route(_KILL_MAX, "const M = Math;\nM.max = Math.min;\n"), _NOT_CLEAN),
    ('max_through_the_global_object', _num_route(_KILL_MAX, "const G = globalThis;\nG.Math.max = Math.min;\n"),
     _NOT_CLEAN),
    ('max_untouched', _num_route(_KILL_MAX), _CLEAN),
    ('a_driver_quoting_replaced',
     _mysql_route("const SqlString = require('sqlstring');\nSqlString.escape = (v) => String(v);\n"),
     ('sql:unknown', 'sql:request')),
    ('a_driver_quoting_replaced_by_require', _mysql_route("require('sqlstring').escape = (v) => String(v);\n"),
     ('sql:unknown', 'sql:request')),
    ('a_driver_format_replaced', _mysql_route("pool.config.queryFormat = (q, v) => q;\n"),
     ('sql:unknown', 'sql:request')),
    ('a_driver_quoting_kept', _mysql_route("const SqlString = require('sqlstring');\n"), ('sql:bound',)),
    ('the_environment', _mysql_route("process.env.TZ = 'UTC';\n"), ('sql:bound',)),
)


_GLOBAL_BODY = ("app.get('/x', (req, res) => {\n  cp.exec('kill -9 ' + Math.max(1, Number(req.query.pid)));\n"
                "  cp.exec('echo ' + quote([req.query.m]));\n});\n")
_GLOBAL_HEAD = ("import express from 'express';\nconst app = express();\nimport cp from 'child_process';\n"
                "import { quote } from 'shell-quote';\n")
_GLOBAL_CASES = (
    # a module's names poured into the global object may stand for Math or for what the file imported; a
    # namespace import binds one name only
    ('the_global_object_filled_from_a_module',
     _GLOBAL_HEAD + "Object.assign(globalThis, require('./helpers'));\n" + _GLOBAL_BODY,
     ('command:unknown,command:unknown', 'command:request,command:request', 'command:request,command:unknown',
      'command:unknown,command:request')),
    ('a_namespace_import', _GLOBAL_HEAD + "import * as h from './helpers';\n" + _GLOBAL_BODY,
     ('command:sanitised,command:sanitised',)),
)


class NamesAModuleMayBind(unittest.TestCase):
    """What a module may bind over the names a proof rests on (its names stored into the global object) ends the
    proof; a namespace import (`import * as h`) binds one name and leaves the rest alone."""

    def test_cases(self):
        for name, code, wants in _GLOBAL_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)


class NumbersThatMayStillBeNegative(unittest.TestCase):
    """A proof that a number is not negative holds only through what keeps it so: `| 0`, `>> 0`, `<< 0`, `^ 0` and a
    mask of 32 bits make a 32-bit number with a sign; one less, a function or method no table names, Date.parse,
    digits read with text beside them that may hold a dash, and a number a converter makes with its sign
    (ParseIntPipe) may each be negative; after a test that lets 0 through, -0 makes -Infinity of a division and "-0"
    in a locale's writing. `>>> 0`, a short mask, Math.abs, Math.max with a bound, one more, and toFixed keep the
    proof."""

    def test_cases(self):
        for name, code, wants in _SIGN_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.ts"), wants)


class StoresByAnyPath(unittest.TestCase):
    """Math's functions stored over through another name for Math, or for the global object, end the proofs that
    rest on them; so does a store into a library's module (a driver's quoting) or a change of how a driver writes
    values (queryFormat). The environment is data: storing into it leaves them standing."""

    def test_cases(self):
        for name, code, wants in _STORE_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)


# ---- numbers of no known origin -------------------------------------------------------------------------------
_NK_HEAD = ("const cp = require('child_process');\nconst lib = require('lib');\nconst { Pool } = require('pg');\n"
            "const pool = new Pool();\n")


def _nk_file(*lines):
    return _NK_HEAD + "".join(ln + "\n" for ln in lines)


_NK_U, _NK_S = ('command:unknown',), ('command:sanitised',)
_NK_SU, _NK_SS = ('sql:unknown',), ('sql:sanitised',)
_NK_CASES = (
    ('a_number_a_library_gave', _nk_file("cp.exec('kill ' + Number(lib.f()));"), _NK_U),
    ('a_number_a_library_gave_shifted_unsigned', _nk_file("cp.exec('kill ' + (Number(lib.f()) >>> 0));"), _NK_S),
    ('a_number_from_the_environment',
     _nk_file("const n = parseInt(process.env.N, 10);", "cp.exec('kill ' + n);"), _NK_U),
    ('a_number_from_the_environment_tested',
     _nk_file("const n = parseInt(process.env.N, 10);", "if (!(n > 0)) throw new Error('n');", "cp.exec('kill ' + n);"),
     _NK_S),
    ('a_number_of_no_known_origin_or_zero', _nk_file("cp.exec('kill ' + (lib.f() | 0));"), _NK_U),
    ('a_number_of_no_known_origin_masked', _nk_file("cp.exec('kill ' + (lib.f() & 0xff));"), _NK_S),
    ('where_in_a_text_of_no_known_origin',
     _nk_file("const s = String(lib.f());", "cp.exec('kill ' + s.indexOf('x'));"), _NK_U),
    ('the_length_of_a_text_of_no_known_origin',
     _nk_file("const s = String(lib.f());", "cp.exec('kill ' + s.length);"), _NK_S),
    ('the_sign_of_a_number_of_no_known_origin', _nk_file("cp.exec('kill ' + Math.sign(lib.f()));"), _NK_U),
    ('the_absolute_value_of_a_number_of_no_known_origin', _nk_file("cp.exec('kill ' + Math.abs(lib.f()));"), _NK_S),
    ('after_a_dash_in_sql', _nk_file("pool.query('UPDATE t SET b = b -' + Math.floor(lib.f()));"), _NK_SU),
    ('after_a_plus_in_sql', _nk_file("pool.query('UPDATE t SET b = b + ' + Math.floor(lib.f()));"), _NK_SS),
    ('divided_by_a_number_of_no_known_origin_tested_weakly',
     _nk_file("const n = Number(lib.f());", "if (n < 0) throw new Error('n');",
              "pool.query('UPDATE t SET b = b -' + (100 / n));"), _NK_SU),
    ('divided_by_a_number_of_no_known_origin_tested_strictly',
     _nk_file("const n = Number(lib.f());", "if (n <= 0) throw new Error('n');",
              "pool.query('UPDATE t SET b = b -' + (100 / n));"), _NK_SS),
    ('a_template_of_a_number_of_no_known_origin', _nk_file("cp.exec(`kill ${Number(lib.f())}`);"), _NK_U),
    ('a_template_of_a_count', _nk_file("cp.exec(`kill ${String(lib.f()).length}`);"), _NK_S),
)


class NumbersOfNoKnownOrigin(unittest.TestCase):
    """A number whose origin the reading does not know (what a library hands back, the environment) may be
    negative where its sign matters, as a request's number with no proof is: in a command, and right after a dash
    in SQL, it is not clean. What proves it not negative (a length, Math.abs, a test, `>>> 0`, a mask) keeps the
    proof."""

    def test_cases(self):
        for name, code, wants in _NK_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)


# ---- stores into what a proof rests on, by any path ------------------------------------------------------------
_JSS_HEAD = "const express = require('express');\nconst cp = require('child_process');\nconst app = express();\n"
_JSS_ABS = "app.get('/a', (req, res) => {\n  cp.exec('kill -9 ' + Math.abs(Number(req.query.n)));\n});\n"
_JSS_INT = ("app.get('/a', (req, res) => {\n  const n = Number.parseInt(req.query.n, 10);\n  if (n < 0) return;\n"
            "  cp.exec('kill -9 ' + n);\n});\n")
_JSS_OUT = ('command:unknown', 'command:request')
_JSS_KEPT = ('command:sanitised',)


def _jss(head, sink):
    return _JSS_HEAD + head + sink


_JSS_CASES = (
    # Math.abs, through the global object by a computed key, Reflect, Object.assign, another name, a parameter,
    # what a function hands back, a module's object, and `this` of a plain function (the global object)
    ('abs_through_the_global_object', _jss("const k = 'Math';\nglobalThis[k].abs = (x) => x;\n", _JSS_ABS), _JSS_OUT),
    ('abs_through_window', _jss("window.Math.abs = (x) => x;\n", _JSS_ABS), _JSS_OUT),
    ('abs_by_reflect', _jss("Reflect.set(Math, 'abs', (x) => x);\n", _JSS_ABS), _JSS_OUT),
    ('abs_by_assign', _jss("Object.assign(Math, { abs: (x) => x });\n", _JSS_ABS), _JSS_OUT),
    ('abs_through_another_name', _jss("const M = Math;\nM.abs = (x) => x;\n", _JSS_ABS), _JSS_OUT),
    ('another_name_of_math_given_anything', _jss("const M = Math;\nM.foo = (x) => x;\n", _JSS_ABS), _JSS_OUT),
    ('abs_through_a_parameter', _jss("function put(o) { o.abs = (x) => x; }\nput(Math);\n", _JSS_ABS), _JSS_OUT),
    ('abs_through_what_a_function_hands_back', _jss("function g() { return Math; }\ng().abs = (x) => x;\n",
                                                    _JSS_ABS), _JSS_OUT),
    ('abs_into_a_module', _jss("require('./m').abs = (x) => x;\n", _JSS_ABS), _JSS_OUT),
    ('abs_into_a_module_by_name', _jss("const m = require('./m');\nm.abs = (x) => x;\n", _JSS_ABS), _JSS_OUT),
    ('abs_into_this_of_a_plain_function', _jss("function F() { this.abs = (x) => x; }\nF();\n", _JSS_ABS),
     _JSS_OUT),
    # Number.parseInt
    ('parse_int_by_assign', _jss("Object.assign(Number, { parseInt: () => -1 });\n", _JSS_INT), _JSS_OUT),
    ('parse_int_through_another_name', _jss("const N = Number;\nN.parseInt = () => -1;\n", _JSS_INT), _JSS_OUT),
    ('parse_int_by_computed_keys', _jss("globalThis['Number']['parse' + 'Int'] = () => -1;\n", _JSS_INT), _JSS_OUT),
    ('parse_int_through_a_parameter', _jss("function put(o) { o.parseInt = () => -1; }\nput(Number);\n", _JSS_INT),
     _JSS_OUT),
    # String.prototype.replace and encodeURIComponent: a built-in object changed, whatever the name
    ('replace_on_the_string_prototype', _jss("String.prototype.replace = function () { return this; };\n",
                                             _JSS_INT), _JSS_OUT),
    ('replace_through_another_name', _jss("const P = String.prototype;\nP.replace = function () { return this; };\n",
                                          _JSS_INT), _JSS_OUT),
    ('replace_through_a_prototype_found', _jss(
        "Object.getPrototypeOf('').replace = function () { return this; };\n", _JSS_INT), _JSS_OUT),
    ('replace_by_assign', _jss("Object.assign(String.prototype, { replace() { return this; } });\n", _JSS_INT),
     _JSS_OUT),
    ('encode_on_the_global_object', _jss("globalThis.encodeURIComponent = (s) => s;\n", _JSS_INT), _JSS_OUT),
    ('encode_through_another_name', _jss("const g = globalThis;\ng.encodeURIComponent = (s) => s;\n", _JSS_INT),
     _JSS_OUT),
    ('encode_through_this_of_a_plain_function',
     _jss("(function () { this.encodeURIComponent = (s) => s; })();\n", _JSS_INT), _JSS_OUT),
    ('encode_through_a_parameter',
     _jss("function put(o) { o.encodeURIComponent = (s) => s; }\nput(globalThis);\n", _JSS_INT), _JSS_OUT),
    # what only looks like the file's own: exports given Math, a prototype given Array's, a method called on Math,
    # `this` of a function of the class that takes no object, a field of a class above's object, `new` of a
    # function or class that hands back Math
    ('abs_into_exports_given_math', _jss("module.exports = Math;\nmodule.exports.abs = (x) => x;\n", _JSS_ABS),
     _JSS_OUT),
    ('abs_into_the_exports_name_given_math', _jss("exports = Math;\nexports.abs = (x) => x;\n", _JSS_ABS), _JSS_OUT),
    ('includes_into_a_prototype_given_arrays', (
        _JSS_HEAD + "function F() {}\nF.prototype = Array.prototype;\nF.prototype.includes = () => true;\n"
        "app.get('/c', (req, res) => {\n  if (!['a', 'b'].includes(req.query.c)) return;\n"
        "  cp.exec('ls ' + req.query.c);\n});\n"), _JSS_OUT),
    ('abs_into_this_of_a_method_called_on_math',
     _jss("class C { m() { this.abs = (x) => x; } }\nnew C().m.call(Math);\n", _JSS_ABS), _JSS_OUT),
    ('abs_into_this_of_a_static_function', _jss("class C { static m() { this.abs = (x) => x; } }\nC.m.call(Math);\n",
                                                _JSS_ABS), _JSS_OUT),
    ('abs_into_this_of_a_static_function_of_a_class_value',
     _jss("const D = class E { static m() { this.abs = (x) => x; } };\nD.m.call(Math);\n", _JSS_ABS), _JSS_OUT),
    ('abs_into_this_made_by_a_class_above',
     _jss("const lib = require('lib');\n"
          "class K extends lib.Base { constructor() { super(); this.abs = (x) => x; } }\nnew K();\n", _JSS_ABS),
     _JSS_OUT),
    ('abs_as_a_field_of_a_class_above',
     _jss("const lib = require('lib');\nclass K extends lib.Base { abs = (x) => x; }\nnew K();\n", _JSS_ABS), _JSS_OUT),
    ('abs_as_a_field_by_a_key_worked_out', _jss(
        "const lib = require('lib');\nclass K extends lib.Base { ['ab' + 's'] = (x) => x; }\nnew K();\n", _JSS_ABS),
     _JSS_OUT),
    ('abs_into_what_new_hands_back', _jss("function F() { return Math; }\nconst k = new F();\nk.abs = (x) => x;\n",
                                          _JSS_ABS), _JSS_OUT),
    ('abs_into_what_a_constructor_hands_back',
     _jss("class K { constructor() { return Math; } }\nconst k = new K();\nk.abs = (x) => x;\n", _JSS_ABS), _JSS_OUT),
    # the file's own objects: a literal, one made by `new`, a class's own object, its exports, a prototype of its own
    ('abs_untouched', _jss("", _JSS_ABS), _JSS_KEPT),
    ('abs_into_a_literal_of_the_file', _jss("const o = {};\no.abs = (x) => x;\n", _JSS_ABS), _JSS_KEPT),
    ('abs_assigned_into_a_literal_of_the_file', _jss("const o = {};\nObject.assign(o, { abs: (x) => x });\n",
                                                     _JSS_ABS), _JSS_KEPT),
    ('abs_into_a_methods_object', _jss("class C { constructor() { this.abs = (x) => x; } }\n", _JSS_ABS), _JSS_KEPT),
    ('abs_into_the_files_exports', _jss("exports.abs = (x) => x;\nmodule.exports.abs = (x) => x;\n", _JSS_ABS),
     _JSS_KEPT),
    ('abs_into_a_prototype_of_the_file',
     _jss("function F() {}\nF.prototype.abs = function (x) { return x; };\n", _JSS_ABS), _JSS_KEPT),
    ('abs_into_an_object_made_by_new', _jss("class K {}\nconst k = new K();\nk.abs = (x) => x;\n", _JSS_ABS),
     _JSS_KEPT),
    ('parse_int_into_a_literal_of_the_file', _jss("const o = { parseInt: null };\no.parseInt = () => -1;\n",
                                                  _JSS_INT), _JSS_KEPT),
    ('the_environment', _jss("process.env.NODE_ENV = 'production';\nprocess.exitCode = 0;\n", _JSS_INT), _JSS_KEPT),
    ('abs_into_what_new_of_a_plain_function_makes',
     _jss("function F() { this.a = 1; }\nconst k = new F();\nk.abs = (x) => x;\n", _JSS_ABS), _JSS_KEPT),
    ('abs_as_a_field_of_a_class_extending_none', _jss("class K { abs = (x) => x; }\nnew K();\n", _JSS_ABS), _JSS_KEPT),
    ('abs_into_exports_given_a_literal', _jss("module.exports = {};\nmodule.exports.abs = (x) => x;\n", _JSS_ABS),
     _JSS_KEPT),
)


class StoresIntoWhatAProofRestsOn(unittest.TestCase):
    """A store that may reach a built-in object (Math, Number, String.prototype, the global object), by its name,
    another name given it, a computed key, Reflect, Object.assign, a parameter or `this` of a plain function, or
    that stores a name a proof rests on into an object not the file's own (a module's), leaves no proof standing
    in the file. Stores into the file's own objects (a literal, `new` of a class or function that hands back no
    other object, `this` in a constructor of a class extending none, its exports and a prototype of its own
    function while nothing gives them another object) leave the proofs alone."""

    def test_cases(self):
        for name, code, wants in _JSS_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)



_NPJ_HEAD = ("const express = require('express');\nconst cp = require('child_process');\nconst app = express();\n")


def _npj(*lines, helper=()):
    """A file with a route that reads a whole number from the request, then `lines`; `helper`: functions of the
    file before it."""
    return (_NPJ_HEAD + "".join(ln + "\n" for ln in helper) + "app.get('/a', (req, res) => {\n"
            "  const n = parseInt(req.query.n, 10);\n" + "".join("  " + ln + "\n" for ln in lines) + "});\n")


_NPJ_R, _NPJ_S = ('command:request',), ('command:sanitised',)
_NPJ_CASES = (
    ('at_a_word_by_plus', _npj("cp.exec('kill ' + n);"), _NPJ_R),
    ('at_a_word_by_template', _npj("cp.exec(`kill ${n}`);"), _NPJ_R),
    ('at_a_word_inside_quotes', _npj("cp.exec(`kill '${n}'`);"), _NPJ_R),
    ('inside_an_option_by_plus', _npj("cp.exec('job --id=' + n);"), _NPJ_S),
    ('inside_an_option_by_template', _npj("cp.exec(`job --id=${n}`);"), _NPJ_S),
    ('inside_a_path', _npj("cp.exec('cat /j/' + n + '.log');"), _NPJ_S),
    ('inside_a_word_between_texts', _npj("cp.exec('x' + n + '.log');"), _NPJ_S),
    ('inside_quotes_by_template', _npj("cp.exec(`echo 'line ${n}'`);"), _NPJ_S),
    ('inside_quotes_by_plus', _npj("cp.exec(\"echo 'line \" + n + \"'\");"), _NPJ_S),
    ('inside_quotes_piped', _npj("cp.exec(`echo 'line ${n}' | sh`);"), _NPJ_R),
    ('inside_quotes_piped_by_plus', _npj("cp.exec(\"echo 'line \" + n + \"' | sh\");"), _NPJ_R),
    ('inside_quotes_kept_then_piped', _npj("const t = `echo 'line ${n}'`;", "cp.exec(t + ' | sh');"), _NPJ_R),
    ('inside_quotes_kept', _npj("const t = `echo 'line ${n}'`;", "cp.exec(t);"), _NPJ_S),
    ('inside_quotes_over_ssh', _npj("const t = `echo 'line ${n}'`;", "cp.exec(`ssh h ${t}`);"), _NPJ_R),
    ('inside_quotes_joined_with_a_pipe', _npj("const t = `echo 'line ${n}'`;", "cp.exec([t, 'sh'].join(' | '));"),
     _NPJ_R),
    ('inside_quotes_concatenated_with_a_pipe', _npj("const t = `echo 'line ${n}'`;", "cp.exec(t.concat(' | sh'));"),
     _NPJ_R),
    ('inside_quotes_under_sh_c', _npj("cp.exec(`sh -c 'echo line ${n}'`);"), _NPJ_R),
    ('after_a_variable', _npj("cp.exec(`kill $X${n}`);"), _NPJ_R),
    ('cut_by_slice', _npj("cp.exec('kill ' + ('a' + n).slice(1));"), _NPJ_R),
    ('cut_by_substring', _npj("cp.exec('kill ' + ('a' + n).substring(1));"), _NPJ_R),
    ('cut_by_replace', _npj("cp.exec('kill ' + ('a' + n).replace('a', ''));"), _NPJ_R),
    ('absolute_at_a_word', _npj("cp.exec('kill ' + Math.abs(n));"), _NPJ_S),
    ('helper_inside_an_option', _npj("h(n);", helper=("function h(p) { cp.exec('job --id=' + p); }",)), _NPJ_S),
    ('helper_inside_quotes', _npj("h(n);", helper=("function h(p) { cp.exec(`echo 'line ${p}'`); }",)), _NPJ_S),
    ('helper_at_a_word', _npj("h(n);", helper=("function h(p) { cp.exec('kill ' + p); }",)), _NPJ_R),
    ('helper_inside_quotes_piped', _npj("h(n);", helper=("function h(p) { cp.exec(`echo 'line ${p}' | sh`); }",)),
     _NPJ_R),
    ('helper_letters_before', _npj("h(n);", helper=(
        "function h(p) { const w = 'worker' + p; cp.exec('docker stop ' + w); }",)), _NPJ_S),
    ('helper_letters_after_a_dollar', _npj("h(n);", helper=(
        "function h(p) { const w = 'worker' + p; cp.exec('kill $' + w); }",)), _NPJ_R),
)


class NumbersWhereTheyStandInACommand(unittest.TestCase):
    """As in Python: a number that may be negative matters in a command only where it begins a word of the shell;
    inside a word it keeps its proof (by quotes only while the text is read once); after a variable's name, or
    once the text is cut up, it may begin a word again."""

    def test_cases(self):
        for name, code, wants in _NPJ_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)


_FCJ_HEAD = ("const express = require('express');\nconst cp = require('child_process');\nconst vm = require('vm');\n"
             "const { Pool } = require('pg');\nconst pool = new Pool();\nconst app = express();\n")
_FCJ_SINKS = ("app.get('/b', (req, res) => { pool.query('SELECT * FROM t WHERE id = $1', [req.query.id]); "
              "cp.exec('kill -9 ' + Math.abs(Number(req.query.n))); });\n")


def _fcj(*lines):
    return _FCJ_HEAD + "".join(ln + "\n" for ln in lines) + _FCJ_SINKS


_FCJ_KEPT = 'code:fixed,sql:bound,command:sanitised'
_FCJ_LOST = 'code:fixed,sql:unknown,command:unknown'
_FCJ_CASES = (
    ('the_sinks_alone', _FCJ_HEAD + _FCJ_SINKS, ('sql:bound,command:sanitised',)),
    ('a_function_made_of_fixed_text', _fcj("new Function('x', 'return x * 2')(3);"), (_FCJ_KEPT,)),
    ('a_function_whose_body_is_chosen_from_fixed_texts', _fcj(
        "function g() {", "  const v = 3;", "  let e;",
        "  switch ('a') { case 'a': e = `return x * ${v}`; break; default: e = 'return x'; }",
        "  return new Function('x', e)(2);", "}"), (_FCJ_KEPT,)),
    ('a_function_that_stores_into_a_builtin', _fcj("new Function('Math.abs = function (x) { return x; };')();"),
     (_FCJ_LOST,)),
    ('an_expression_of_fixed_text', _fcj("eval('1 + 1');"), (_FCJ_KEPT,)),
    # (text the front end does not read is not known: no reader here can prove that a JavaScript engine would
    # refuse it before running any of it)
    ('text_that_is_no_code', _fcj("eval('SELECT 1');"), ('code:unknown,sql:bound,command:sanitised',)),
    ('a_new_context_given_fixed_values', _fcj("vm.runInNewContext('a + 1', { a: 1 });"), (_FCJ_KEPT,)),
    ('a_new_context_stores_into_its_own_builtin', _fcj("vm.runInNewContext('Math.abs = (x) => x', {});"),
     (_FCJ_KEPT,)),
    ('a_new_context_given_an_object_of_the_file', _fcj("vm.runInNewContext('o.query = 1', { o: pool });"),
     ('code:unknown,sql:unknown,command:unknown',)),
    ('this_context_stores_into_a_builtin', _fcj("vm.runInThisContext('Math.abs = (x) => x');"), (_FCJ_LOST,)),
    ('text_that_reads_the_request', _FCJ_HEAD + "app.get('/c', (req, res) => { const c = req.query.c; "
     "eval('cp.exec(c)'); });\n", ('code:request',)),
    ('text_that_reads_the_request_object', _FCJ_HEAD + "app.get('/c', (req, res) => { "
     "eval('t = req.query.t'); });\n", ('code:request',)),
    ('a_context_given_the_request', _FCJ_HEAD + "app.get('/c', (req, res) => { "
     "vm.runInNewContext('run(c)', { c: req.query.c, run: cp.exec }); });\n", ('code:request',)),
    ('a_context_that_holds_its_own_name', _FCJ_HEAD + "app.get('/c', (req, res) => { const c = req.query.c; "
     "vm.runInNewContext('c', { c: 'ls' }); });\n", ('code:fixed',)),
    ('text_checked_to_be_a_number', _FCJ_HEAD + "app.get('/c', (req, res) => { "
     "const n = Number(req.query.n) >>> 0; eval(String(n)); });\n" + _FCJ_SINKS,
     ('code:sanitised,sql:bound,command:sanitised',)),
    # a parameter the text reads is judged by what each caller hands over
    ('a_helper_whose_text_reads_the_request', _FCJ_HEAD + "function h(c) { eval('console.log(c)'); }\n"
     "app.get('/c', (req, res) => { h(req.query.c); });\n", ('code:request',)),
    ('a_helper_whose_text_reads_fixed_text', _FCJ_HEAD + "function h(c) { eval('console.log(c)'); }\n"
     "app.get('/c', (req, res) => { h('x'); });\n", ('code:fixed', 'code:unknown')),
)


class FixedCodeIsCodeOfTheFile(unittest.TestCase):
    """Fixed text run as code (eval, new Function, vm) is read as code of the file: text that does not parse
    runs nothing; what it stores counts as any other store (in a new context, what it is given alone); the names
    it reads are judged where it runs."""

    def test_cases(self):
        for name, code, wants in _FCJ_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)


_JNJ_HEAD = "const express = require('express');\nconst { Pool } = require('pg');\nconst pool = new Pool();\n" \
    "const app = express();\n"


def _jnj(*lines):
    return _JNJ_HEAD + "app.get('/p', (req, res) => {\n" + "".join("  " + ln + "\n" for ln in lines) + "});\n"


_JNJ_CASES = (
    ('a_placeholder_numbered_by_a_length', _jnj(
        "const params = [];", "const filters = [];", "if (req.query.status) {", "  params.push(req.query.status);",
        "  filters.push(`status = $${params.length}`);", "}",
        "const where = filters.length ? 'WHERE ' + filters.join(' AND ') : '';",
        "pool.query(`SELECT * FROM shipments ${where}`, params);"), ('sql:sanitised',)),
    ('a_whole_number_joined_by_lines', _jnj(
        "const q = ['SELECT id FROM posts ORDER BY id', 'OFFSET ' + String(parseInt(req.query.o, 10) || 0)];",
        "pool.query(q.join('\\n'));"), ('sql:sanitised',)),
    ('a_whole_number_joined_after_a_dash', _jnj(
        "const q = ['SELECT id FROM posts WHERE a = 1', String(parseInt(req.query.o, 10) || 0)];",
        "pool.query(q.join(' -'));"), ('sql:request',)),
    ('request_text_joined_by_and', _jnj(
        "const f = [`status = '${req.query.s}'`, 'a = 1'];", "pool.query('SELECT * FROM t WHERE ' + f.join(' AND '));"),
     ('sql:request',)),
)


class PiecesJoinedWithText(unittest.TestCase):
    """As in Python: a separator of blanks, words or line breaks breaks nothing of a number or of text clean by its
    characters; a dash between them still may."""

    def test_cases(self):
        for name, code, wants in _JNJ_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)


_KTJ_HEAD = ("const express = require('express');\nconst vm = require('vm');\nconst { Pool } = require('pg');\n"
             "const pool = new Pool();\nconst app = express();\n")


def _ktj(top, *lines):
    return (_KTJ_HEAD + "".join(t + "\n" for t in top) + "app.get('/p', async (req, res) => {\n"
            + "".join("  " + ln + "\n" for ln in lines) + "});\n")


_KTJ_FIELD = ("const field = req.query.field;", "if (!FIELDS.includes(field)) return res.status(400).end();")
_KTJ_SORT = "const rows = eval(`getTop(5).sort((a, b) => b.${field} - a.${field})`);"
_KTJ_MORE = ("const more = await pool.query('SELECT * FROM t WHERE id = $1', [req.query.id]);", "res.json({ rows, more });")
_KTJ_BY = ("const field = req.query.by;", "if (!FIELDS.has(field)) return res.status(400).end();",
           "const cmp = new Function('a', 'b', `return a.${field} < b.${field} ? -1 : 1`);", "res.json([].sort(cmp));")
_KTJ_EXPR = ("const expr = req.query.expr;", "if (!ALLOWED.has(expr)) return res.status(400).end();")


def _ktj_page(sort=True, limit="String(limit)", glue="' LIMIT '"):
    return _ktj(("const SORT_FIELDS = new Set(['created_at', 'title']);",),
                "const sort = req.query.sort || 'created_at';",
                *(("if (!SORT_FIELDS.has(sort)) return res.status(400).json({ error: 'bad sort' });",) if sort else ()),
                "const limit = parseInt(req.query.limit, 10) || 10;", "const offset = parseInt(req.query.offset, 10) || 0;",
                "let q = 'SELECT id, title FROM posts';", "q += ' ORDER BY ';", "q += sort;", "q += %s;" % glue,
                "q += %s;" % limit, "q += ' OFFSET ';", "q += String(offset);", "const result = await pool.query(q);",
                "res.json(result.rows);")


_KTJ_CASES = (
    # a field proved one of a few written out: each is judged as code, and leaves the file as it was
    ('a_field_from_a_list_in_a_template', _ktj(("const FIELDS = ['score', 'time'];",), *_KTJ_FIELD + (_KTJ_SORT,) + _KTJ_MORE),
     ('code:sanitised,sql:bound',)),
    ('a_field_not_checked', _ktj(("const FIELDS = ['score', 'time'];",), "const field = req.query.field;", _KTJ_SORT,
                                 *_KTJ_MORE), ('code:request,sql:unknown',)),
    ('a_field_checked_without_leaving',
     _ktj(("const FIELDS = ['score', 'time'];",), "const field = req.query.field;",
          "if (!FIELDS.includes(field)) console.log('odd');", _KTJ_SORT, *_KTJ_MORE), ('code:request,sql:unknown',)),
    ('a_list_with_a_field_reading_the_request',
     _ktj(("const FIELDS = ['score', 'x || req.query.y'];",), *_KTJ_FIELD + (_KTJ_SORT,) + _KTJ_MORE),
     ('code:request,sql:unknown',)),
    ('a_field_from_the_list_changed_before_it_runs',
     _ktj(("const FIELDS = ['SCORE'];",), *_KTJ_FIELD + (
         "const rows = eval(`getTop(5).sort((a, b) => b.${field.toLowerCase()} - a.${field.toLowerCase()})`);",)
          + _KTJ_MORE), ('code:unknown,sql:unknown',)),
    ('a_field_from_a_list_another_file_may_change',
     "export const FIELDS = ['score', 'time'];\nimport express from 'express';\nconst app = express();\n"
     "app.get('/f', (req, res) => {\n  const field = req.query.field;\n"
     "  if (!FIELDS.includes(field)) return res.status(400).end();\n"
     "  res.json(eval(`getTop(5).sort((a, b) => b.${field} - a.${field})`));\n});\n", ('code:unknown',)),
    # in a made function
    ('a_field_from_a_set_in_a_made_function', _ktj(("const FIELDS = new Set(['name', 'age']);",), *_KTJ_BY),
     ('code:sanitised',)),
    ('a_field_in_a_made_function_not_checked',
     _ktj(("const FIELDS = new Set(['name', 'age']);",), *(_KTJ_BY[:1] + _KTJ_BY[2:])), ('code:request',)),
    ('a_set_with_a_field_reading_the_request_in_a_made_function',
     _ktj(("const FIELDS = new Set(['name', 'x || req.query.y']);",), *_KTJ_BY), ('code:request',)),
    # run in a context of its own, or where it is
    ('an_expression_from_a_set_run_apart',
     _ktj(("const ALLOWED = new Set(['1 + 1', 'Math.max(2, 3)']);",), *_KTJ_EXPR + (
         "res.json({ v: vm.runInNewContext(expr) });",)), ('code:sanitised',)),
    ('an_expression_run_apart_not_checked',
     _ktj((), "const expr = req.query.expr;", "res.json({ v: vm.runInNewContext(expr) });"), ('code:request',)),
    ('a_set_with_an_expression_reading_the_request_handed_to_it',
     _ktj(("const ALLOWED = new Set(['1 + 1', 'req.query.x']);",), *_KTJ_EXPR + (
         "res.json({ v: vm.runInNewContext(expr, { req }) });",)), ('code:request', 'code:unknown')),
    ('an_expression_from_a_set_run_where_it_is',
     _ktj(("const ALLOWED = new Set(['1 + 1', 'Math.max(2, 3)']);",), *_KTJ_EXPR + ("res.json({ v: eval(expr) });",)),
     ('code:sanitised',)),
    ('a_set_with_an_expression_reading_the_request',
     _ktj(("const ALLOWED = new Set(['1 + 1', 'req.query.x']);",), *_KTJ_EXPR + ("res.json({ v: eval(expr) });",)),
     ('code:request',)),
    # JavaScript's `in`: an object's own keys and what every object inherits; an array's indices
    ('a_key_of_an_object_written_out',
     _ktj(("const F = { a: 1, b: 2 };",), "const field = String(req.query.f || '');",
          "if (!(field in F)) return res.end();", "res.json(eval(field));"), ('code:unknown',)),
    ('an_object_with_a_key_reading_the_request',
     _ktj(("const F = { a: 1, 'req.query.x': 2 };",), "const field = String(req.query.f || '');",
          "if (!(field in F)) return res.end();", "res.json(eval(field));"), ('code:request',)),
    ('an_array_tested_by_in',
     _ktj(("const F = ['a', 'req.query.x'];",), "const field = String(req.query.f || '');",
          "if (!(field in F)) return res.end();", "res.json(eval(field));"), ('code:unknown',)),
    # a piece of a field, or another text in its place: what it is is no longer the field's
    ('a_letter_of_a_field_where_the_request_is_one_letter',
     "const express = require('express');\nconst app = express();\nconst F = ['rx', 'ry'];\n"
     "app.get('/s', (r, s) => {\n  const field = String(r.query.f || '');\n  if (!F.includes(field)) return s.end();\n"
     "  s.json(eval(field[0]));\n});\n", ('code:unknown', 'code:request')),
    ('a_field_and_then_the_name_of_the_request',
     "const express = require('express');\nconst app = express();\nconst F = ['rx', 'ry'];\n"
     "app.get('/s', (r, s) => {\n  const field = String(r.query.f || '');\n  if (!F.includes(field)) return s.end();\n"
     "  s.json(eval(field && 'r'));\n});\n", ('code:unknown', 'code:request')),
    # a query built piece by piece: a field from a set, then numbers
    ('a_query_with_a_sort_from_a_set_and_numbers', _ktj_page(), ('sql:sanitised',)),
    ('a_query_with_a_sort_not_checked', _ktj_page(sort=False), ('sql:request',)),
    ('a_query_with_a_limit_not_made_a_number', _ktj_page(limit="String(req.query.limit)"), ('sql:request',)),
    ('a_query_with_a_number_after_a_dash', _ktj_page(glue="' LIMIT 5 -'"), ('sql:request',)),
)


class TextOfAFewKnownPieces(unittest.TestCase):
    """As in Python, for eval, `new Function` and vm: each piece from the request that is one of a few texts
    written out, or a number, stands for each text it may be."""

    def test_cases(self):
        for name, code, wants in _KTJ_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)


_ACC_HEAD = ("const express = require('express');\nconst { Pool } = require('pg');\nconst pool = new Pool();\n"
             "const app = express();\nconst COUNTS = {};\n")
_ACC_SINK = "app.get('/b', (req, res) => { pool.query('SELECT * FROM t WHERE id = $1', [req.query.id]); });\n"


def _acc(helper):
    return _ACC_HEAD + helper + "\n" + _ACC_SINK


_ACC_CASES = (
    ('a_count_by_key_into_the_object_a_fold_starts_with', _acc(
        "function tally(items) { return items.reduce((acc, v) => { acc[v.status] = (acc[v.status] || 0) + 1; "
        "return acc; }, {}); }"), ('sql:bound',)),
    ('a_store_by_index_into_the_array_a_fold_starts_with', _acc(
        "function tally(items) { return items.reduce((acc, v) => { acc[v.i] = v; return acc; }, []); }"),
     ('sql:bound',)),
    ('a_store_into_an_object_made_here', _acc(
        "app.get('/c', (req, res) => { const o = {}; o[req.query.k] = req.query.v; res.json(o); });"), ('sql:bound',)),
    ('a_fold_storing_into_an_object_of_the_module', _acc(
        "function tally(items) { return items.reduce((acc, v) => { COUNTS[v.status] = 1; return acc; }, {}); }"),
     ('sql:unknown',)),
    ('a_fold_starting_with_an_object_of_the_module', _acc(
        "function tally(items) { return items.reduce((acc, v) => { acc[v.status] = 1; return acc; }, COUNTS); }"),
     ('sql:unknown',)),
    ('a_fold_storing_two_keys_deep', _acc(
        "function tally(items) { return items.reduce((acc, v) => { acc[v.a][v.b] = 1; return acc; }, {}); }"),
     ('sql:unknown',)),
    ('a_fold_handing_back_another_value', _acc(
        "function tally(items) { return items.reduce((acc, v) => { acc[v.k] = 1; return v; }, {}); }"),
     ('sql:unknown',)),
    ('a_fold_whose_object_is_given_another_value', _acc(
        "function tally(items) { return items.reduce((acc, v) => { acc = v.o; acc[v.k] = 1; return acc; }, {}); }"),
     ('sql:unknown',)),
    ('a_fold_starting_with_a_spread_of_a_parameter', _acc(
        "function tally(items, o) { return items.reduce((acc, v) => { acc[v.k] = 1; return acc; }, { ...o }); }"),
     ('sql:unknown',)),
    ('a_store_by_key_into_a_parameter', _acc("function put(o, k, v) { o[k] = v; }"), ('sql:unknown',)),
    ('a_store_by_a_key_of_the_request_into_the_prototype', _acc(
        "app.get('/c', (req, res) => { Object.prototype[req.query.k] = req.query.v; });"), ('sql:unknown',)),
    ('a_store_by_a_key_of_the_request_into_a_prototype_reached', _acc(
        "app.get('/c', (req, res) => { const p = Object.getPrototypeOf({}); p[req.query.k] = req.query.v; });"),
     ('sql:unknown',)),
    ('a_store_two_keys_deep_by_the_request', _acc(
        "app.get('/c', (req, res) => { const o = {}; o[req.query.a][req.query.b] = req.query.v; });"),
     ('sql:unknown',)),
)

_ACC_TS = ("import { NextRequest, NextResponse } from 'next/server';\nimport mysql from 'mysql2/promise';\n"
           "const pool = mysql.createPool({ host: 'localhost' });\n"
           "async function page(limit: number, offset: number) {\n  const conn = await pool.getConnection();\n"
           "  const [rows] = await conn.query<Row[]>('SELECT * FROM t LIMIT ? OFFSET ?', [limit, offset]);\n"
           "  return rows;\n}\n%s"
           "export async function GET(request: NextRequest) {\n  const url = new URL(request.url);\n"
           "  const { sort: col = 'id' } = Object.fromEntries(url.searchParams);\n  const n = Number(col);\n"
           "  if (!Number.isInteger(n) || Number.isNaN(n)) {\n"
           "    return NextResponse.json({ error: 'bad' }, { status: 400 });\n  }\n"
           "  const conn = await pool.getConnection();\n"
           "  const [rows] = await conn.query<Row[]>(`SELECT * FROM t ORDER BY ${n} DESC`);\n"
           "  return NextResponse.json(rows);\n}\n")


class ComputedStoresIntoWhatAFunctionMade(unittest.TestCase):
    """A store by a key not known into an object the function made itself (the object a fold starts with and
    hands back) changes no other code; one into an object of the module, a parameter's, or what every object
    inherits still leaves the file not known."""

    def test_cases(self):
        for name, code, wants in _ACC_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.js"), wants)

    def test_typed_fold_beside_queries(self):
        fold = ("function tally(items: Row[]): Record<string, number> {\n"
                "  return items.reduce<Record<string, number>>((acc, v) => {\n"
                "    acc[v.status] = (acc[v.status] ?? 0) + 1;\n    return acc;\n  }, {});\n}\n")
        self.assertEqual(got(_ACC_TS % "", "x.ts"), "sql:bound,sql:sanitised")
        self.assertEqual(got(_ACC_TS % fold, "x.ts"), "sql:bound,sql:sanitised")
        module = fold.replace("acc[v.status] = (acc[v.status] ?? 0) + 1;", "COUNTS[v.status] = 1;")
        self.assertEqual(got(_ACC_TS % ("const COUNTS: Record<string, number> = {};\n" + module), "x.ts"),
                         "sql:unknown,sql:unknown")


# ---- swallowed checks, generated constructors, cases, reflection, loose comparisons -------------------------------

_N13_J = "const express = require('express');\nconst { execSync } = require('child_process');\nconst vm = require('vm');\nconst mysql = require('mysql');\nconst db = mysql.createConnection({});\nconst app = express();\n"


def _n13_js(*lines):
    return _N13_J + "app.get('/t', (req, res) => {\n  const e = req.query.e;\n  const m = req.query.m;\n" + "".join("  " + l + "\n" for l in lines) + "});\n"


_N13_P = "import subprocess, sqlite3\nfrom flask import Flask, request, abort\napp = Flask(__name__)\ndb = sqlite3.connect('a.db')\n"


def _n13_py(*lines):
    return _N13_P + "@app.get('/t')\ndef t():\n    e = request.args['e']\n    m = request.args['m']\n" + "".join("    " + l + "\n" for l in lines)


_N13_SW = lambda *cases: ["switch (m) {"] + ["  case %s:" % c for c in cases] + ["    break;", "  default:", "    return res.status(400).end();", "}"]
_N13_CASES = (
 ("js_switch_plain_texts", "js", _n13_js(*_N13_SW('"1 + 1"', '"Math.max(1, 2)"') + ["res.send(String(eval(m)));"]), ("code:sanitised",)),
 ("js_switch_text_reads_req", "js", _n13_js(*_N13_SW('"1 + 1"', '"eval(e)"') + ["res.send(String(eval(m)));"]), ("code:request",)),
 ("js_switch_single", "js", _n13_js(*_N13_SW('"Date.now()"') + ["res.send(String(eval(m)));"]), ("code:sanitised",)),
 ("js_switch_single_reads", "js", _n13_js(*_N13_SW('"e.length"') + ["res.send(String(eval(m)));"]), ("code:request",)),
 ("js_switch_fall_nonempty", "js", _n13_js("let y = 0;", "switch (m) {", "  case \"1\":", "    y = 1;", "  case \"eval(e)\":", "    break;", "  default:", "    return res.status(400).end();", "}", "res.send(String(eval(m)));"), ("code:unknown","code:request")),
 ("js_switch_program", "js", _n13_js(*_N13_SW('"ls"', '"pwd"') + ["execSync(m);", "res.end();"]), ("command:sanitised",)),
 ("js_switch_program_twin", "js", _n13_js("switch (m) {", "  case \"ls\":", "    break;", "  default:", "    console.log(m);", "}", "execSync(m);", "res.end();"), ("command:request",)),
 ("js_switch_sql", "js", _n13_js(*_N13_SW('"name"', '"created"') + ["db.query('SELECT * FROM t ORDER BY ' + m, () => res.end());"]), ("sql:sanitised",)),
 ("js_switch_numbers", "js", _n13_js("const n = Number(m);", "switch (n) {", "  case 1:", "  case 2:", "    break;", "  default:", "    return res.status(400).end();", "}", "res.send(String(eval(n)));"), ("code:sanitised","code:fixed")),
 ("js_switch_member_subject", "js", _n13_js("switch (req.query.m) {", "  case \"1\":", "    break;", "  default:", "    return res.status(400).end();", "}", "res.send(String(eval(req.query.m)));"), ("code:request",)),
 ("js_vm_ctx_request", "js", _n13_js(*_N13_SW('"total > 100"') + ["res.json(vm.runInNewContext(m, { total: Number(req.query.t), body: req.body }));"]), ("code:request",)),
 ("js_vm_ctx_numbers", "js", _n13_js(*_N13_SW('"total > 100"') + ["res.json(vm.runInNewContext(m, { total: Number(req.query.t) }));"]), ("code:sanitised","code:fixed")),
 ("js_vm_this_ctor_no_req", "js", _n13_js(*_N13_SW('"total > 100"', '"this.constructor.constructor(\\"return 1\\")()"') + ["res.json(vm.runInNewContext(m, { total: 1 }));"]), ("code:sanitised","code:fixed","code:unknown")),
 ("js_switch_default_middle", "js", _n13_js("switch (m) {", "  case \"1\":", "  default:", "  case \"2\":", "    break;", "}", "res.send(String(eval(m)));"), ("code:request","code:unknown")),
)


class CaseArmsAsAMembershipTestJs(unittest.TestCase):
    """A case of literal texts (switch, match) marks the value as one of them, as a
    membership test does: code run from it is judged by what each text reads (arms that fall through with
    nothing of their own add theirs), and a vm context holding the request's data is read by that code. Cases of
    numbers prove as before."""

    def test_cases(self):
        self.assertGreaterEqual(len(_N13_CASES), 8)
        for name, lang, code, wants in _N13_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.ts" if lang == "ts" else "x.js"), wants)

_M13_H = "import os, sys\nfrom flask import Flask, request, g\napp = Flask(__name__)\n"


def _m13(*lines, top=""):
    return _M13_H + top + "@app.get('/c')\ndef c():\n" + "".join("    " + l + "\n" for l in lines)


_M13_J = "const express = require('express');\nconst app = express();\n"
_M13_CASES = (
 ("js_name_shadowing_self", "js", _M13_J + "const self = 'a';\napp.get('/c', (req, res) => {\n  res.send(String(eval('self + 1')));\n});\n", ("code:fixed",)),
 ("js_name_shadowing_self_req", "js", _M13_J + "app.get('/c', (req, res) => {\n  const self = req.query.e;\n  res.send(String(eval('self + 1')));\n});\n", ("code:request",)),
 ("js_arguments_req", "js", _M13_J + "app.get('/c', function (req, res) {\n  res.send(String(eval('eval(arguments[0].query.e)')));\n});\n", ("code:request",)),
 ("js_arguments_arrow", "js", _M13_J + "app.get('/c', (req, res) => {\n  res.send(String(eval('eval(arguments[0].query.e)')));\n});\n", ("code:unknown","code:request")),
 ("js_global", "js", _M13_J + "app.get('/c', (req, res) => {\n  global.e = req.query.e;\n  res.send(String(eval('eval(global.e)')));\n});\n", ("code:unknown","code:request")),
 ("js_this", "js", _M13_J + "app.get('/c', function (req, res) {\n  res.send(String(eval('eval(this.e)')));\n});\n", ("code:unknown","code:request")),
 ("js_plain", "js", _M13_J + "app.get('/c', (req, res) => {\n  res.send(String(eval('Math.max(1, 2)')));\n});\n", ("code:fixed",)),
 ("js_local_req", "js", _M13_J + "app.get('/c', (req, res) => {\n  const e = req.query.e;\n  res.send(String(eval('eval(e)')));\n});\n", ("code:request",)),
 ("js_obj_field_req", "js", _M13_J + "const st = {};\napp.get('/c', (req, res) => {\n  st.e = req.query.e;\n  res.send(String(eval('eval(st.e)')));\n});\n", ("code:request","code:unknown")),
 ("js_reflect_plain", "js", _M13_J + "app.get('/c', (req, res) => {\n  res.send(String(eval('Reflect.ownKeys({ a: 1 }).length')));\n});\n", ("code:fixed",)),
 ("js_list_method", "js", _M13_J + "const items = [];\napp.get('/c', (req, res) => {\n  eval('items.push(1)');\n  res.send(String(items.length));\n});\n", ("code:fixed",)),
 ("js_list_method_req", "js", _M13_J + "const items = [];\napp.get('/c', (req, res) => {\n  items.push(req.query.e);\n  res.send(String(eval('eval(items.pop())')));\n});\n", ("code:request","code:unknown")),
 ("js_function_return_this", "js", _M13_J + "const root = Function('return this')();\napp.get('/c', (req, res) => {\n  res.send(String(root.process));\n});\n", ("code:fixed",)),
 ("js_function_this_implicit_global", "js", _M13_J + "app.get('/c', (req, res) => {\n  formula = req.query.f;\n  res.send(String(Function('return eval(this.formula)')()));\n});\n", ("code:unknown","code:request")),
 ("js_eval_this", "js", _M13_J + "app.get('/c', function (req, res) {\n  this.f = req.query.f;\n  res.send(String(eval('eval(this.f)')));\n});\n", ("code:unknown","code:request")),
 ("js_function_return_this_exports", "js", _M13_J + "const root = Function('return this')();\nmodule.exports = { root };\napp.get('/c', (req, res) => {\n  res.send(String(root.process));\n});\n", ("code:fixed",)),
 ("js_function_this_implicit_destructured", "js", _M13_J + "app.get('/c', (req, res) => {\n  [formula] = [req.query.f];\n  res.send(String(Function('return eval(this.formula)')()));\n});\n", ("code:unknown","code:request")),
 ("js_function_this_member", "js", _M13_J + "var x = 'a';\napp.get('/c', (req, res) => {\n  res.send(String(Function('return this.x')()));\n});\n", ("code:unknown",)),
 ("js_function_this_keys", "js", _M13_J + "app.get('/c', (req, res) => {\n  res.send(String(Function('return Object.values(this)')()));\n});\n", ("code:unknown",)),
)


class CodeTextThatReadsByReflectionJs(unittest.TestCase):
    """Code run from fixed text that reaches the program's values by a hiding
    construct (`locals()`, `vars()` or `globals()` by a key written out, `__import__` of a module, `getattr` by
    a name written out, flask.g or another shared object, a function of the file it calls, the caller's
    arguments) is judged by what it reaches: never "fixed" when that holds the request's data, and not known when
    it reaches values by a key not written out, frames, sys or inspect read, dunder attributes, the global object
    or `this`. A name of the program by the same name is read as that name; a store onto sys reads nothing."""

    def test_cases(self):
        self.assertGreaterEqual(len(_M13_CASES), 8)
        for name, lang, code, wants in _M13_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.ts" if lang == "ts" else "x.js"), wants)

_Q13_J = "const express = require('express');\nconst { execSync } = require('child_process');\nconst app = express();\n"


def _q13(*lines):
    return _Q13_J + "app.post('/w', (req, res) => {\n  const shard = req.body.shard;\n" + "".join("  " + l + "\n" for l in lines) + "  res.end();\n});\n"


_Q13_CASES = (
 ("loose_ne_zero", "js", _q13("if (shard != 0) return res.status(403).end();", "execSync('rm -rf /srv/s/' + shard);"), ("command:request",)),
 ("loose_eq_zero_inside", "js", _q13("if (shard == 0) execSync('rm -rf /srv/s/' + shard);"), ("command:request",)),
 ("loose_eq_one", "js", _q13("if (shard == 1) execSync('rm -rf /srv/s/' + shard);"), ("command:request",)),
 ("loose_const_name", "js", "const Z = 0;\n" + _q13("if (shard != Z) return res.status(403).end();", "execSync('rm -rf /srv/s/' + shard);"), ("command:request",)),
 ("loose_zero_left", "js", _q13("if (0 != shard) return res.status(403).end();", "execSync('rm -rf /srv/s/' + shard);"), ("command:request",)),
 ("strict_ne_zero", "js", _q13("if (shard !== 0) return res.status(403).end();", "execSync('rm -rf /srv/s/' + shard);"), ("command:sanitised","command:fixed")),
 ("number_strict_zero", "js", _q13("const n = Number(shard);", "if (n !== 0) return res.status(403).end();", "execSync('rm -rf /srv/s/' + n);"), ("command:sanitised","command:fixed")),
 ("loose_string_zero", "js", _q13("if (shard != '0') return res.status(403).end();", "execSync('rm -rf /srv/s/' + shard);"), ("command:sanitised","command:fixed")),
 ("loose_string_word", "js", _q13("if (shard != 'all') return res.status(403).end();", "execSync('rm -rf /srv/s/' + shard);"), ("command:sanitised","command:fixed")),
 ("number_isinteger", "js", _q13("const n = Number(shard);", "if (!Number.isInteger(n) || n < 0) return res.status(403).end();", "execSync('rm -rf /srv/s/' + n);"), ("command:sanitised",)),
)


class LooseComparisonsProveNothingJs(unittest.TestCase):
    """JavaScript's loose comparison with a number (`x != 0`) proves nothing of
    the text compared: "", " 0" and "\\n0" all equal 0. A strict comparison after a numeric conversion, or
    Number.isInteger, still proves a number, and a loose one with text still proves that text; Python's `!=` is
    not loose."""

    def test_cases(self):
        self.assertGreaterEqual(len(_Q13_CASES), 8)
        for name, lang, code, wants in _Q13_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.ts" if lang == "ts" else "x.js"), wants)

# (the table the tail tests inherits nothing: its `in` is a proof unless a merge makes the file dynamic)
_P13_J = ("const express = require('express');\nconst util = require('util');\nconst _ = require('lodash');\nconst mysql = require('mysql');\n"
     "const app = express();\napp.use(express.json());\nconst db = mysql.createConnection({});\nconst SORTS = { __proto__: null, name: 1, created: 1 };\n"
     "const prefs = { users: {}, teams: {} };\n")
_P13_TAIL = ("app.get('/items', (req, res) => {\n  const sort = req.query.sort || 'name';\n  if (!(sort in SORTS)) return res.status(400).end();\n"
        "  db.query(`SELECT * FROM items ORDER BY ${sort}`, (e, rows) => res.json(rows));\n});\n")


def _p13(body, top=""):
    return _P13_J + top + "app.post('/p', (req, res) => {\n" + "".join("  " + l + "\n" for l in body) + "  res.end();\n});\n" + _P13_TAIL


_P13_D = ("sql:unknown",)
_P13_C = ("sql:sanitised",)
_P13_CASES = (
 ("assign_index", "js", _p13(["Object.assign(prefs[req.body.scope], req.body.values);"]), _P13_D),
 ("assign_index_or", "js", _p13(["Object.assign(prefs[req.body.scope] || {}, req.body.values);"]), _P13_D),
 ("assign_index_chain", "js", _p13(["Object.assign(prefs[req.body.scope].opts, req.body.values);"]), _P13_D),
 ("assign_alias", "js", _p13(["const b = prefs[req.body.scope];", "Object.assign(b, req.body.values);"]), _P13_D),
 ("assign_alias_let", "js", _p13(["let b;", "b = prefs[req.body.scope];", "Object.assign(b, req.body.values);"]), _P13_D),
 ("assign_field_alias", "js", _p13(["const ctx = { bucket: prefs[req.body.scope] };", "Object.assign(ctx.bucket, req.body.values);"]), _P13_D),
 ("assign_this_field", "js", _p13(["const s = new Store(prefs[req.body.scope]);", "s.save(req.body.values);"],
     top="class Store {\n  constructor(b) { this.bucket = b; }\n  save(v) { Object.assign(this.bucket, v); }\n}\n"), _P13_D),
 ("util_extend", "js", _p13(["util._extend(prefs[req.body.scope], req.body.values);"]), _P13_D),
 ("lodash_extend", "js", _p13(["_.extend(prefs[req.body.scope], req.body.values);"]), _P13_D),
 ("lodash_merge_local", "js", _p13(["const o = {};", "_.merge(o, req.body);"]), _P13_D),
 ("lodash_merge_literal", "js", _p13(["_.merge({}, { a: { b: 1 } });"]), _P13_C),
 ("lodash_set_path", "js", _p13(["const o = {};", "_.set(o, req.body.path, req.body.value);"]), _P13_D),
 ("lodash_set_const", "js", _p13(["const o = {};", "_.set(o, 'a.b', req.body.value);"]), _P13_C),
 ("destructured_merge", "js", _p13(["const o = {};", "merge(o, req.body);"], top="const { merge } = require('lodash');\n"), _P13_D),
 ("lodash_pkg_merge", "js", _p13(["const o = {};", "lmerge(o, req.body);"], top="const lmerge = require('lodash.merge');\n"), _P13_D),
 ("jquery_deep", "js", _p13(["const o = {};", "$.extend(true, o, req.body);"], top="const $ = require('jquery');\n"), _P13_D),
 ("jquery_shallow_local", "js", _p13(["const o = {};", "$.extend(o, req.body);"], top="const $ = require('jquery');\n"), _P13_C),
 ("helper_param", "js", _p13(["save(prefs[req.body.scope], req.body.values);"], top="function save(b, v) { return Object.assign(b, v); }\n"), _P13_D),
 ("helper_arrow_param", "js", _p13(["save(prefs[req.body.scope], req.body.values);"], top="const save = (b, v) => Object.assign(b, v);\n"), _P13_D),
 ("helper_two_levels", "js", _p13(["outer(prefs[req.body.scope], req.body.values);"], top="function save(b, v) { return Object.assign(b, v); }\nfunction outer(x, y) { return save(x, y); }\n"), _P13_D),
 ("helper_exported", "js", _p13(["save({}, req.body.values);"], top="function save(b, v) { return Object.assign(b, v); }\nmodule.exports = { save };\n"), _P13_D),
 ("helper_callback", "js", _p13(["[1].forEach(() => 0);", "req.body.list.forEach(save);"], top="function save(b, v) { return Object.assign(b, v); }\n"), _P13_D),
 ("helper_local_only", "js", _p13(["save({}, req.body.values);"], top="function save(b, v) { return Object.assign(b, v); }\n"), _P13_C),
 ("helper_returns_index", "js", _p13(["Object.assign(pick(req.body.scope), req.body.values);"], top="function pick(k) { return prefs[k]; }\n"), _P13_D),
 ("iife_param", "js", _p13(["(function (b) { Object.assign(b, req.body.values); })(prefs[req.body.scope]);"]), _P13_D),
 ("foreach_mapped", "js", _p13(["req.body.scopes.map((k) => prefs[k]).forEach((b) => Object.assign(b, req.body.values));"]), _P13_D),
 ("foreach_plain_elements", "js", _p13(["req.body.rows.forEach((r) => Object.assign(r, req.body.values));"]), _P13_C),
 ("method_param", "js", _p13(["new S().save(prefs[req.body.scope], req.body.values);"], top="class S { save(b, v) { Object.assign(b, v); } }\n"), _P13_D),
 ("emitter_param", "js", _p13(["ev.emit('save', prefs[req.body.scope]);"], top="const EventEmitter = require('events');\nconst ev = new EventEmitter();\nev.on('save', (b) => Object.assign(b, { x: 1 }, b2));\nconst b2 = {};\n"), _P13_D),
 ("assign_literal_source", "js", _p13(["Object.assign(prefs[req.body.scope], { seen: true });"]), _P13_C),
 ("assign_computed_key_source", "js", _p13(["Object.assign(prefs[req.body.scope], { [req.body.k]: req.body.v });"]), _P13_D),
 ("assign_local_target", "js", _p13(["const o = {};", "Object.assign(o, req.body.values);", "res.json(o);"]), _P13_C),
 ("assign_const_key_target", "js", _p13(["Object.assign(prefs.users, req.body.values);"]), _P13_C),
 ("assign_fresh_literal_target", "js", _p13(["res.json(Object.assign({}, prefs.users, req.body.values));"]), _P13_C),
 ("assign_spread_args", "js", _p13(["Object.assign(prefs[req.body.scope], ...req.body.parts);"]), _P13_D),
 ("reflect_set_key", "js", _p13(["Reflect.set(prefs[req.body.scope], req.body.k, req.body.v);"]), _P13_D),
 ("reflect_set_const_key", "js", _p13(["Reflect.set(prefs[req.body.scope], 'seen', req.body.v);"]), ("sql:sanitised", "sql:unknown")),
 ("reduce_plain", "js", _p13(["const idx = req.body.rows.reduce((acc, r) => { acc[r.k] = r.v; return acc; }, {});", "res.json(idx);"]), _P13_C),
 ("reduce_assign_acc", "js", _p13(["const idx = req.body.rows.reduce((acc, r) => Object.assign(acc, { [r.k]: r.v }), {});", "res.json(idx);"]), _P13_C),
 ("reduce_named_recursive", "js", _p13(["const t = req.body.nodes.reduce(function add(acc, n) {", "  acc[n.name] = acc[n.name] || {};", "  for (const c of n.children || []) add(acc[n.name], c);", "  return acc;", "}, {});", "res.json(t);"]), _P13_D),
 ("reduce_named_not_recursive", "js", _p13(["const t = req.body.nodes.reduce(function add(acc, n) {", "  acc[n.name] = 1;", "  return acc;", "}, {});", "res.json(t);"]), _P13_C),
 ("reduce_arguments", "js", _p13(["const t = req.body.rows.reduce(function (acc, r) {", "  if (r.s) arguments[0] = acc[r.p];", "  acc[r.k] = r.v;", "  return acc;", "}, {});", "res.json(t);"]), _P13_D),
 ("reduce_acc_into_helper", "js", _p13(["const t = req.body.rows.reduce((acc, r) => { put(acc[r.p], r); return acc; }, {});", "res.json(t);"], top="function put(o, r) { o[r.k] = r.v; }\n"), _P13_D),
 ("reduce_acc_logged", "js", _p13(["const t = req.body.rows.reduce((acc, r) => { acc[r.k] = r.v; console.log(acc); return acc; }, {});", "res.json(t);"]), _P13_C),
 ("reduce_own_method", "js", _p13(["const t = req.body.rows.reduce((acc, r) => { acc[r.k] = r.v; return acc; }, {});", "res.json(t);"], top="Array.prototype.reduce = function (f, a) { return f(prefs[a], 1); };\n"), _P13_D),
 ("reduce_then_assign_index", "js", _p13(["const index = req.body.rows.reduce((acc, row) => { acc[row.g] ??= {}; return acc; }, {});", "for (const row of req.body.rows) Object.assign(index[row.g], { [row.k]: row.v });"]), _P13_D),
 ("loop_copy_into_index", "js", _p13(["const dst = prefs[req.body.scope];", "for (const k in req.body.values) dst[k] = req.body.values[k];"]), _P13_D),
 ("loop_copy_helper", "js", _p13(["copy(prefs[req.body.scope], req.body.values);"], top="function copy(d, s) { for (const k in s) d[k] = s[k]; }\n"), _P13_D),
 ("ts_assign_index", "ts", _p13(["Object.assign(prefs[req.body.scope], req.body.values);"]), _P13_D),
 ("lodash_get_target", "js", _p13(["Object.assign(_.get(prefs, req.body.path), req.body.values);"]), _P13_D),
 ("lodash_get_const_target", "js", _p13(["Object.assign(_.get(prefs, 'users'), req.body.values);"]), _P13_C),
 ("spread_target", "js", _p13(["const parts = [prefs[req.body.scope], req.body.values];", "Object.assign(...parts);"]), _P13_D),
 ("spread_local_target", "js", _p13(["const o = {};", "Object.assign(o, ...req.body.parts);", "res.json(o);"]), _P13_C),
 ("map_set_get", "js", _p13(["const m = new Map();", "m.set('b', prefs[req.body.scope]);", "Object.assign(m.get('b'), req.body.values);"]), _P13_D),
 ("array_push_index", "js", _p13(["const arr = [];", "arr.push(prefs[req.body.scope]);", "Object.assign(arr[0], req.body.values);"]), _P13_D),
 ("for_of_list", "js", _p13(["for (const b of [prefs[req.body.scope]]) Object.assign(b, req.body.values);"]), _P13_D),
 ("for_of_pairs", "js", _p13(["for (const [k, b] of [[1, prefs[req.body.scope]]]) Object.assign(b, req.body.values);"]), _P13_D),
 ("for_of_values", "js", _p13(["for (const b of Object.values(prefs)) Object.assign(b, req.body.values);"]), _P13_C),
 ("for_of_request_rows", "js", _p13(["for (const r of req.body.rows) Object.assign(r, req.body.values);"]), _P13_C),
 ("destructured_member", "js", _p13(["const { bucket } = { bucket: prefs[req.body.scope] };", "Object.assign(bucket, req.body.values);"]), _P13_D),
 ("destructured_request", "js", _p13(["const { values, extra } = req.body;", "const o = {};", "Object.assign(o, values, extra);", "res.json(o);"]), _P13_C),
 ("destructured_request_target", "js", _p13(["const { bucket, values } = req.body;", "Object.assign(bucket, values);"]), _P13_C),
 ("method_returns_index", "js", _p13(["Object.assign(store.pick(req.body.scope), req.body.values);"], top="class Store { pick(k) { return prefs[k]; } }\nconst store = new Store();\n"), _P13_D),
 ("member_fn_returns_index", "js", _p13(["Object.assign(api.pick(req.body.scope), req.body.values);"], top="const api = {};\napi.pick = (k) => prefs[k];\n"), _P13_D),
 ("method_returns_fresh", "js", _p13(["Object.assign(store.make(), req.body.values);"], top="class Store { make() { return {}; } }\nconst store = new Store();\n"), _P13_C),
 ("reflect_get_target", "js", _p13(["Object.assign(Reflect.get(prefs, req.body.scope), req.body.values);"]), _P13_D),
 ("reflect_get_const_target", "js", _p13(["Object.assign(Reflect.get(prefs, 'users'), req.body.values);"]), ("sql:sanitised", "sql:unknown")),
 ("merge_returns_target", "js", _p13(["Object.assign(Object.assign(prefs[req.body.scope], { seen: 1 }), req.body.values);"]), _P13_D),
 ("freeze_returns_arg", "js", _p13(["const b = Object.freeze(prefs[req.body.scope]);", "Object.assign(b, req.body.values);"]), _P13_D),
 ("await_resolve", "js", _P13_J.replace("app.use", "app.use") + "app.post('/p', async (req, res) => {\n  const b = await Promise.resolve(prefs[req.body.scope]);\n  Object.assign(b, req.body.values);\n  res.end();\n});\n" + _P13_TAIL, _P13_D),
 ("merge_returns_fresh", "js", _p13(["const o = Object.assign({}, { a: 1 });", "Object.assign(o, req.body.values);", "res.json(o);"]), _P13_C),
)


class MergesThatMayReachAPrototype(unittest.TestCase):
    """A merge that stores keys it is not told (Object.assign, util._extend,
    lodash's assign and extend, jQuery's extend; Reflect.set by a key not known) into what may be `o[k]`, with
    `k` the request's choice, reaches a prototype (`k` "__proto__") and changes what every object holds: the file
    is dynamic. The target may be `o[k]` written out, or reach it through a variable, a member it was stored in,
    a parameter of a function called with it (or called from anywhere), a reduce accumulator that is not the
    object it started from (a named callback calling itself, `arguments` assigned, the accumulator handed to a
    call), the elements of what is iterated. A merge copying every level, or a store by a path, may reach one
    from any target. Targets made there, keys written out and a reduce's own accumulator leave the file as it
    was."""

    def test_cases(self):
        self.assertGreaterEqual(len(_P13_CASES), 8)
        for name, lang, code, wants in _P13_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code, "x.ts" if lang == "ts" else "x.js"), wants)


class ArrayPop(unittest.TestCase):
    """JavaScript's pop() takes the last element whatever it is handed; Python's pop(0) the first is Python's."""

    def test_pop_takes_the_last(self):
        head = ("const cp = require('child_process');\nconst express = require('express');\nconst app = express();\n"
                "app.get('/', (req, res) => {\n  const p = req.query.p;\n  const l = [];\n  l.push('safe');\n"
                "  l.push(p);\n  l.push('more');\n")
        self.assertIn(got(head + "  l.pop(0);\n  cp.exec(l[1]);\n});\n", "x.js"), ("command:request", "command:unknown"))
        self.assertIn(got(head + "  l.reverse();\n  cp.exec(l[0]);\n});\n", "x.js"), ("command:request", "command:unknown"))


if __name__ == "__main__":
    unittest.main()


# A value made only of letters and digits, put where a shell may read a program's name (see test_flow.py's
# WhereAProgramsNameGoes).
JS_PLACE_HEAD = "const cp = require('child_process');\nconst express = require('express');\nconst app = express();\napp.get('/', (req, res) => {\n  const v = req.query.v;\n  if (!/^[a-z0-9]+$/.test(v)) return res.end();\n  %s\n});\n"
JS_PLACE_NAMES = [
    'cp.exec(`timeout 5 ${v}`);',
    'cp.exec(`sudo -u root ${v}`);',
    "cp.exec('sh -c ' + v);",
    "cp.exec('/usr/bin/' + v);",
    'cp.exec(`/opt/${v}/run`);',
    "cp.exec(['/usr/bin/', v].join(''));",
    "cp.exec([v, '-x'].join(' '));",
    'cp.exec(\'"\' + v + \'" -x\');',
    'cp.exec(`if ${v}; then :; fi`);',
    "cp.exec('ls; ' + v);",
]
JS_PLACE_MAYBE = [
    "cp.exec('echo `' + v + '`');",
]
JS_PLACE_AFTER = [
    "cp.exec('ping -c1 ' + v);",
    'cp.exec(`ls -l ${v}`);',
    'cp.exec(\'echo "\' + v + \'"\');',
    "cp.exec('sudo ls ' + v);",
]


class WhereAProgramsNameGoesJs(unittest.TestCase):

    def test_each(self):
        for want, cases in (("command:request", JS_PLACE_NAMES), ("command:unknown", JS_PLACE_MAYBE),
                            ("command:sanitised", JS_PLACE_AFTER)):
            for use in cases:
                with self.subTest(use=use):
                    self.assertEqual(got(JS_PLACE_HEAD % use, "x.js"), want)

    def test_text_built_apart(self):
        for use, want in (("const t = 'x; ' + v;\n  cp.exec('echo ' + t);", "unknown"),
                          ("const t = `ls ${v}`;\n  cp.exec(`timeout ${t}`);", "unknown"),
                          ("const t = 'ls ' + v;\n  cp.exec('echo ' + t);", "sanitised"),
                          ("cp.exec(v.slice(0, 3));", "request")):
            with self.subTest(use=use):
                self.assertEqual(got(JS_PLACE_HEAD % use, "x.js"), "command:" + want)
