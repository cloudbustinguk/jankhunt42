"""jh_flow: the first semantic reading of a Python file (names, values, and request input reaching a sink).

Every case is a few lines of invented Python and the verdict expected for each sink in it, in source order, written
`kind:verdict`. A PAIRS entry is a case whose verdict is "request" and its twin: the same code with one thing changed
so that the claim is no longer provable, and the verdict the twin must get instead. A PROBES entry is the other way
round: code that once got a confident "fixed" or "bound" it had not earned, the verdict it must get (never one of
those two), and a twin without the write or the alias that must keep its proof.
"""
import io
import json
import os
import re
import subprocess
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:                # so this file runs alone, under `-m unittest tests/test_flow.py` and `-I`
    sys.path.insert(0, HERE)

import _util  # noqa: E402,F401  (puts scripts/ on the path)
from _util import ROOT, SCRIPTS  # noqa: E402
import jh_flow  # noqa: E402
import jh_flowcore  # noqa: E402
import jh_ir  # noqa: E402
import jh_pylower  # noqa: E402
from jh_flow import analyse_python  # noqa: E402

FLASK = "from flask import Flask, request, abort\napp = Flask(__name__)\nimport sqlite3, os, subprocess\n" \
        "conn = sqlite3.connect('a.db')\n"


def got(code, kinds=None):
    res = analyse_python(code, kinds=kinds)
    if not res.analysed:
        return "not analysed: " + res.reason
    return ",".join("%s:%s" % (s.kind, s.verdict) for s in res.sinks)


def sinks(code, kinds=None):
    res = analyse_python(code, kinds=kinds)
    assert res.analysed, res.reason
    return res.sinks


# ---------------------------------------------------------------------------------------------------------------
# Request cases and their negative twins: (name, code, twin, verdicts of the twin)
# ---------------------------------------------------------------------------------------------------------------

PAIRS = [
    # -- sources: Flask and Quart ----------------------------------------------------------------------------
    ("flask_args",
     FLASK + "@app.route('/u')\ndef u():\n    q = request.args.get('q')\n    conn.execute('SELECT ' + q)\n",
     FLASK + "request = object()\n@app.route('/u')\ndef u():\n    q = request.args.get('q')\n"
             "    conn.execute('SELECT ' + q)\n", "sql:unknown"),
    ("flask_form",
     FLASK + "def u():\n    conn.execute('SELECT %s' % request.form['q'])\n",
     FLASK + "class FakeThing:\n    form = {}\ndef u():\n    request = FakeThing()\n"
             "    conn.execute('SELECT %s' % request.form['q'])\n", "sql:unknown"),
    ("flask_values",
     FLASK + "def u():\n    os.system('ls ' + request.values.get('d'))\n",
     FLASK + "def u(request):\n    os.system('ls ' + request.values.get('d'))\n", "command:unknown"),
    ("flask_json",
     FLASK + "def u():\n    eval(request.json['expr'])\n",
     FLASK + "def u():\n    eval(request.method)\n", "code:unknown"),
    ("flask_data",
     FLASK + "def u():\n    exec(request.data)\n",
     FLASK + "def u():\n    exec(app.data)\n", "code:unknown"),
    ("flask_cookies",
     FLASK + "def u():\n    conn.execute(f\"SELECT * FROM s WHERE id = '{request.cookies.get('sid')}'\")\n",
     FLASK + "def u():\n    conn.execute(\"SELECT * FROM s WHERE id = ?\", (request.cookies.get('sid'),))\n",
     "sql:bound"),
    ("flask_headers",
     FLASK + "def u():\n    os.popen('logger ' + request.headers['User-Agent'])\n",
     FLASK + "def u():\n    os.popen('logger ' + os.environ['USER'])\n", "command:unknown"),
    ("flask_files",
     FLASK + "def u():\n    f = request.files['up']\n    os.system('file ' + f.filename)\n",
     FLASK + "def u():\n    f = open('up')\n    os.system('file ' + f.name)\n", "command:unknown"),
    ("flask_get_json",
     FLASK + "def u():\n    body = request.get_json()\n    conn.execute('DELETE FROM t WHERE id = ' + body['id'])\n",
     FLASK + "def u():\n    body = request.get_json()\n    conn.execute('DELETE FROM t WHERE id = ?', [body['id']])\n",
     "sql:bound"),
    ("flask_view_args",
     FLASK + "def u():\n    conn.execute('SELECT * FROM ' + request.view_args['table'])\n",
     FLASK + "def u():\n    conn.execute('SELECT * FROM ' + request.endpoint)\n", "sql:unknown"),
    ("flask_import_alias",
     "from flask import request as r\nimport os\ndef u():\n    os.system('ping ' + r.args['h'])\n",
     "from mylib import request as r\nimport os\ndef u():\n    os.system('ping ' + r.args['h'])\n",
     "command:unknown"),
    ("flask_module_attribute",
     "import flask, os\ndef u():\n    os.system('ping ' + flask.request.args['h'])\n",
     "import flask, os\ndef u():\n    os.system('ping ' + flask.config.args['h'])\n", "command:unknown"),
    ("flask_globals_import",
     "from flask.globals import request\nimport os\ndef u():\n    os.system('ping ' + request.args['h'])\n",
     "from flask.helpers import request\nimport os\ndef u():\n    os.system('ping ' + request.args['h'])\n",
     "command:unknown"),
    ("quart_await_form",
     "from quart import Quart, request\nimport os\napp = Quart(__name__)\n@app.route('/x')\nasync def x():\n"
     "    form = await request.form\n    os.system('convert ' + form['name'])\n",
     "from quart import Quart\nimport os\napp = Quart(__name__)\n@app.route('/x')\nasync def x(request):\n"
     "    form = await request.form\n    os.system('convert ' + form['name'])\n", "command:unknown"),
    # -- sources: route handler parameters ---------------------------------------------------------------------
    ("flask_route_param",
     FLASK + "@app.route('/u/<name>')\ndef u(name):\n    conn.execute(\"SELECT * FROM u WHERE n = '%s'\" % name)\n",
     FLASK + "@app.route('/u/<int:name>')\ndef u(name):\n"
             "    conn.execute(\"SELECT * FROM u WHERE n = '%s'\" % name)\n", "sql:sanitised"),
    ("flask_route_param_no_decorator",
     FLASK + "@app.get('/u/<path:p>')\ndef u(p):\n    os.system('cat ' + p)\n",
     FLASK + "def u(p):\n    os.system('cat ' + p)\n", "command:unknown"),
    ("flask_route_decorator_not_a_route",
     FLASK + "@app.post('/u/<p>')\ndef u(p):\n    os.system('cat ' + p)\n",
     FLASK + "from auth import login_required\n@login_required\ndef u(p):\n    os.system('cat ' + p)\n",
     "command:unknown"),
    ("flask_blueprint_route",
     "from flask import Blueprint\nimport os\nbp = Blueprint('b', __name__)\n@bp.route('/d/<d>')\ndef d(d):\n"
     "    os.system('du ' + d)\n",
     "from mylib import Blueprint\nimport os\nbp = Blueprint('b', __name__)\n@bp.route('/d/<d>')\ndef d(d):\n"
     "    os.system('du ' + d)\n", "command:unknown"),
    ("flask_add_url_rule",
     FLASK + "def show(name):\n    os.system('id ' + name)\napp.add_url_rule('/s/<name>', 'show', show)\n",
     FLASK + "def show(name):\n    os.system('id ' + name)\nrules = [('/s/<name>', 'show', show)]\n",
     "command:unknown"),
    ("flask_app_factory",
     "from flask import Flask\nimport os\ndef create_app():\n    app = Flask(__name__)\n"
     "    @app.route('/d/<name>')\n    def d(name):\n        os.system('du ' + name)\n    return app\n",
     "from flask import Flask\nimport os\ndef create_app(app):\n"
     "    @app.route('/d/<name>')\n    def d(name):\n        os.system('du ' + name)\n    return app\n",
     "command:unknown"),
    ("flask_method_view",
     "from flask.views import MethodView\nimport os\nclass V(MethodView):\n    def get(self, name):\n"
     "        os.system('du ' + name)\n",
     "from flask.views import MethodView\nimport os\nclass V(MethodView):\n    def lookup(self, name):\n"
     "        os.system('du ' + name)\n", "command:unknown"),
    ("fastapi_param",
     "from fastapi import FastAPI\nfrom sqlalchemy import text\napp = FastAPI()\n@app.get('/o')\n"
     "def o(sort: str = 'id'):\n    return text(f'SELECT * FROM o ORDER BY {sort}')\n",
     "from fastapi import FastAPI\nfrom sqlalchemy import text\napp = FastAPI()\n@app.get('/o')\n"
     "def o(sort: int = 1):\n    return text(f'SELECT * FROM o ORDER BY {sort}')\n", "sql:sanitised"),
    ("fastapi_router_param_depends",
     "from fastapi import APIRouter, Depends\nimport os\nrouter = APIRouter()\n@router.post('/r')\n"
     "def r(name, db=Depends(lambda: 1)):\n    os.system('touch ' + name)\n",
     "from fastapi import APIRouter, Depends\nimport os\nrouter = APIRouter()\n@router.post('/r')\n"
     "def r(name=Depends(lambda: 1)):\n    os.system('touch ' + name)\n", "command:unknown"),
    ("fastapi_request_object",
     "from fastapi import FastAPI, Request\nimport os\napp = FastAPI()\n@app.get('/r')\n"
     "async def r(request: Request):\n    os.system('ls ' + request.query_params['d'])\n",
     "from fastapi import FastAPI, Request\nimport os\napp = FastAPI()\n@app.get('/r')\n"
     "async def r(request: Request):\n    os.system('ls ' + request.app.state.d)\n", "command:unknown"),
    ("fastapi_enum_annotation_is_clean",
     "from fastapi import FastAPI\nimport os, enum\napp = FastAPI()\nclass Mode:\n    A = 'a'\n@app.get('/m')\n"
     "def m(mode: Mode):\n    os.system('run ' + mode.name)\n",
     "from fastapi import FastAPI\nimport os, enum\napp = FastAPI()\nclass Mode(enum.Enum):\n    A = 'a'\n"
     "@app.get('/m')\ndef m(mode: Mode):\n    os.system('run ' + mode.name)\n", "command:sanitised"),
    ("starlette_route",
     "from starlette.applications import Starlette\nfrom starlette.routing import Route\nimport os\n"
     "async def home(request):\n    os.system('echo ' + request.query_params['m'])\n"
     "app = Starlette(routes=[Route('/', home)])\n",
     "from starlette.applications import Starlette\nimport os\n"
     "async def home(request):\n    os.system('echo ' + request.query_params['m'])\n"
     "app = Starlette(routes=[])\n", "command:unknown"),
    ("starlette_annotation",
     "from starlette.requests import Request\nimport os\nasync def home(req: Request):\n"
     "    body = await req.json()\n    os.system('echo ' + body['m'])\n",
     "import os\nasync def home(req: 'Request'):\n"
     "    body = await req.json()\n    os.system('echo ' + body['m'])\n", "command:unknown"),
    ("aiohttp_route_table",
     "from aiohttp import web\nimport os\nroutes = web.RouteTableDef()\n@routes.get('/p')\nasync def p(request):\n"
     "    os.system('ping ' + request.query['h'])\n",
     "from aiohttp import web\nimport os\nroutes = []\nasync def p(request):\n"
     "    os.system('ping ' + request.query['h'])\n", "command:unknown"),
    ("aiohttp_add_get",
     "from aiohttp import web\nimport os\nasync def p(request):\n    data = await request.post()\n"
     "    os.system('ping ' + data['h'])\napp = web.Application()\napp.router.add_get('/p', p)\n",
     "from aiohttp import web\nimport os\nasync def p(request):\n    data = await request.post()\n"
     "    os.system('ping ' + data['h'])\napp = web.Application()\napp.on_startup.append(p)\n",
     "command:unknown"),
    ("aiohttp_match_info",
     "from aiohttp import web\nimport os\nasync def p(request):\n"
     "    os.system('ping ' + request.match_info['h'])\napp = web.Application()\n"
     "app.add_routes([web.get('/p/{h}', p)])\n",
     "from aiohttp import web\nimport os\nasync def p(request):\n"
     "    os.system('ping ' + request.app['h'])\napp = web.Application()\n"
     "app.add_routes([web.get('/p/{h}', p)])\n", "command:unknown"),
    ("bottle_request",
     "from bottle import route, request\nimport os\n@route('/b')\ndef b():\n"
     "    os.system('ls ' + request.query.d)\n",
     "from bottle import route\nimport os\n@route('/b')\ndef b():\n    request = route\n"
     "    os.system('ls ' + request.query.d)\n", "command:unknown"),
    ("bottle_route_param",
     "from bottle import Bottle\nimport os\napp = Bottle()\n@app.route('/b/<name>')\ndef b(name):\n"
     "    os.system('ls ' + name)\n",
     "from bottle import Bottle\nimport os\napp = Bottle()\n@app.route('/b/<name:int>')\ndef b(name):\n"
     "    if name < 0:\n        return ''\n    os.system('ls ' + str(name))\n", "command:sanitised"),
    # -- sources: Django, DRF, Tornado -------------------------------------------------------------------------
    ("django_get",
     "from django.http import JsonResponse\nfrom django.db import connection\ndef v(request):\n"
     "    with connection.cursor() as cur:\n        cur.execute('SELECT * FROM t WHERE a = ' + request.GET['a'])\n"
     "    return JsonResponse({})\n",
     "from mylib import JsonResponse\nfrom django.db import connection\ndef v(request):\n"
     "    with connection.cursor() as cur:\n        cur.execute('SELECT * FROM t WHERE a = ' + request.GET['a'])\n"
     "    return JsonResponse({})\n", "sql:unknown"),
    ("django_post",
     "from django.shortcuts import render\nimport os\ndef v(request):\n"
     "    os.system('mail ' + request.POST.get('to'))\n    return render(request, 'x.html')\n",
     "from django.shortcuts import render\nimport os\ndef v(request):\n"
     "    os.system('mail ' + request.user.email)\n    return render(request, 'x.html')\n", "command:unknown"),
    ("django_body",
     "from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef v(request):\n    exec(request.body)\n",
     "from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef v(request):\n"
     "    exec(request.session)\n", "code:unknown"),
    ("django_body_needs_more_than_a_returned_response",
     "from django.http import HttpResponse\nfrom django.views.decorators.http import require_POST\n@require_POST\n"
     "def v(request):\n    exec(request.body)\n    return HttpResponse('ok')\n",
     "from django.http import HttpResponse\n"
     "def v(request):\n    exec(request.body)\n    return HttpResponse('ok')\ndef w(thing):\n    return v(thing)\n",
     "code:unknown"),
    ("django_body_by_returned_response",
     "from django.http import HttpResponse\nfrom mylib import require_POST\n@require_POST\n"
     "def v(request):\n    exec(request.body)\n    return HttpResponse('ok')\n",
     "from django.http import HttpResponse\nfrom mylib import require_POST\n@require_POST\n"
     "def v(request):\n    exec(request.session)\n    return HttpResponse('ok')\n", "code:unknown"),
    ("django_cookies_meta_headers",
     "from django.views.decorators.http import require_GET\nimport os\n@require_GET\ndef v(request):\n"
     "    os.system('a ' + request.COOKIES['c'])\n    os.system('b ' + request.META['HTTP_X'])\n"
     "    os.system('c ' + request.headers['X'])\n",
     "from mylib.decorators import require_GET\nimport os\n@require_GET\ndef v(request):\n"
     "    os.system('a ' + request.COOKIES['c'])\n    os.system('b ' + request.META['HTTP_X'])\n"
     "    os.system('c ' + request.headers['X'])\n",
     "command:unknown,command:unknown,command:unknown"),
    ("django_files_cookies_by_returned_response",
     "from django.http import HttpResponse\nimport os\ndef v(request):\n"
     "    os.system('a ' + request.COOKIES['c'])\n    os.system('b ' + request.FILES['f'].name)\n"
     "    return HttpResponse('ok')\n",
     "from django.http import HttpResponse\nimport os\ndef v(request):\n"
     "    os.system('a ' + request.session['c'])\n    os.system('b ' + request.data['f'].name)\n"
     "    return HttpResponse('ok')\n", "command:unknown,command:unknown"),
    ("django_annotation",
     "from django.http import HttpRequest\nimport os\ndef v(req: HttpRequest):\n    os.system('x ' + req.GET['q'])\n",
     "from mylib.http import HttpRequest\nimport os\ndef v(req: HttpRequest):\n    os.system('x ' + req.GET['q'])\n",
     "command:unknown"),
    ("django_decorator",
     "from django.views.decorators.http import require_POST\nimport os\n@require_POST\ndef v(request):\n"
     "    os.system('x ' + request.POST['q'])\n",
     "from mylib.decorators import require_POST\nimport os\n@require_POST\ndef v(request):\n"
     "    os.system('x ' + request.POST['q'])\n", "command:unknown"),
    ("django_urls_path",
     "from django.urls import path\nimport os\ndef v(request):\n    os.system('x ' + request.GET['q'])\n"
     "urlpatterns = [path('v/', v)]\n",
     "import os\ndef path(a, b):\n    return b\ndef v(request):\n    os.system('x ' + request.GET['q'])\n"
     "urlpatterns = [path('v/', v)]\n", "command:unknown"),
    ("django_class_view",
     "from django.views import View\nimport os\nclass V(View):\n    def get(self, request):\n"
     "        os.system('x ' + request.GET['q'])\n",
     "import os\nclass View:\n    pass\nclass V(View):\n    def get(self, request):\n"
     "        os.system('x ' + request.GET['q'])\n", "command:unknown"),
    ("django_class_view_self_request",
     "from django.views.generic import TemplateView\nimport os\nclass V(TemplateView):\n    def helper(self):\n"
     "        os.system('x ' + self.request.GET['q'])\n",
     "from django.views.generic import TemplateView\nimport os\nclass V(TemplateView):\n    def helper(self):\n"
     "        os.system('x ' + self.template_name)\n", "command:unknown"),
    ("drf_api_view_data",
     "from rest_framework.decorators import api_view\nfrom rest_framework.response import Response\nimport os\n"
     "@api_view(['POST'])\ndef v(request):\n    os.system('x ' + request.data['q'])\n    return Response({})\n",
     "from rest_framework.decorators import api_view\nfrom rest_framework.response import Response\nimport os\n"
     "@api_view(['POST'])\ndef v(request):\n    os.system('x ' + request.auth)\n    return Response({})\n",
     "command:unknown"),
    ("drf_viewset_query_params",
     "from rest_framework import viewsets\nimport os\nclass V(viewsets.ViewSet):\n    def list(self, request):\n"
     "        os.system('x ' + request.query_params['q'])\n",
     "from rest_framework import viewsets\nimport os\nclass V(viewsets.ViewSet):\n    def list(self, request):\n"
     "        os.system('x ' + request.version)\n", "command:unknown"),
    ("tornado_get_argument",
     "import tornado.web, os\nclass H(tornado.web.RequestHandler):\n    def get(self):\n"
     "        os.system('x ' + self.get_argument('q'))\n",
     "import os\nclass RequestHandler:\n    def get_argument(self, n):\n        return n\n"
     "class H(RequestHandler):\n    def get(self):\n        os.system('x ' + self.get_argument('q'))\n",
     "command:fixed"),
    ("tornado_get_arguments_and_body",
     "from tornado.web import RequestHandler\nimport os\nclass H(RequestHandler):\n    def post(self):\n"
     "        for a in self.get_arguments('q'):\n            os.system('x ' + a)\n"
     "        os.system('y ' + self.request.body.decode())\n",
     "from tornado.web import RequestHandler\nimport os\nclass H(RequestHandler):\n    def post(self):\n"
     "        for a in self.settings:\n            os.system('x ' + a)\n"
     "        os.system('y ' + self.application.name)\n", "command:unknown,command:unknown"),
    ("tornado_path_argument",
     "from tornado.web import RequestHandler\nimport os\nclass H(RequestHandler):\n    def get(self, slug):\n"
     "        os.system('x ' + slug)\n",
     "from tornado.web import RequestHandler\nimport os\nclass H(RequestHandler):\n    def render_slug(self, slug):\n"
     "        os.system('x ' + slug)\n", "command:unknown"),
]

H = FLASK + "@app.route('/h')\ndef h():\n    q = request.args['q']\n"       # a handler holding request input in q
N = FLASK + "@app.route('/h')\ndef h():\n    q = os.environ['Q']\n"         # the same shape, q not from a request

PAIRS += [
    # -- propagation -------------------------------------------------------------------------------------------
    ("assignment_chain", H + "    a = q\n    b = a\n    c = b\n    conn.execute('SELECT ' + c)\n",
     H + "    a = q\n    b = a\n    c = 'id'\n    conn.execute('SELECT ' + c)\n", "sql:fixed"),
    ("tuple_unpacking", H + "    a, b = q, 'x'\n    conn.execute('SELECT ' + a)\n",
     H + "    a, b = q, 'x'\n    conn.execute('SELECT ' + b)\n", "sql:fixed"),
    ("tuple_unpacking_coarse", H + "    a, b = q.split(',')\n    conn.execute('SELECT ' + b)\n",
     N + "    a, b = q.split(',')\n    conn.execute('SELECT ' + b)\n", "sql:unknown"),
    ("augmented_assignment", H + "    sql = 'SELECT * FROM t WHERE a = '\n    sql += q\n    conn.execute(sql)\n",
     H + "    sql = 'SELECT * FROM t WHERE a = '\n    sql += '1'\n    conn.execute(sql)\n", "sql:fixed"),
    ("walrus", H + "    if (w := q.strip()):\n        conn.execute('SELECT ' + w)\n",
     N + "    if (w := q.strip()):\n        conn.execute('SELECT ' + w)\n", "sql:unknown"),
    ("with_as", H + "    from contextlib import closing\n    with closing(q) as w:\n        conn.execute('SELECT ' + w)\n",
     N + "    from contextlib import closing\n    with closing(q) as w:\n        conn.execute('SELECT ' + w)\n",
     "sql:unknown"),
    ("for_target", H + "    for part in q.split(','):\n        os.system('rm ' + part)\n",
     H + "    for part in ('a', 'b'):\n        os.system('rm ' + part)\n", "command:fixed"),
    ("for_enumerate", H + "    for i, part in enumerate(q.split(',')):\n        os.system('rm ' + part)\n",
     H + "    for i, part in enumerate(q.split(',')):\n        os.system('rm %s' % i)\n", "command:sanitised"),
    ("for_zip", H + "    for a, b in zip(('x', 'y'), q.split(',')):\n        os.system('rm ' + b)\n",
     H + "    for a, b in zip(('x', 'y'), q.split(',')):\n        os.system('rm ' + a)\n", "command:fixed"),
    ("fstring", H + "    conn.execute(f\"SELECT * FROM t WHERE a = '{q}'\")\n",
     H + "    conn.execute(f\"SELECT * FROM t WHERE a = '{len(q)}'\")\n", "sql:sanitised"),
    ("fstring_nested_spec", H + "    conn.execute(f\"SELECT {'x':{q}}\")\n",
     H + "    conn.execute(f\"SELECT {'x':{'>10'}}\")\n", "sql:fixed"),
    ("percent", H + "    conn.execute(\"SELECT * FROM t WHERE a = '%s'\" % q)\n",
     H + "    conn.execute(\"SELECT * FROM t WHERE a = '%s'\", q)\n", "sql:bound"),
    ("percent_tuple", H + "    conn.execute(\"SELECT * FROM t WHERE a = '%s' AND b = %d\" % (q, 3))\n",
     H + "    conn.execute(\"SELECT * FROM t WHERE a = '%s' AND b = %d\" % ('x', 3))\n", "sql:fixed"),
    ("dot_format", H + "    conn.execute(\"SELECT * FROM t WHERE a = '{}'\".format(q))\n",
     H + "    conn.execute(\"SELECT * FROM t WHERE a = '{}'\".format('x'))\n", "sql:fixed"),
    ("dot_format_keyword", H + "    conn.execute(\"SELECT * FROM {t} WHERE a = 1\".format(t=q))\n",
     H + "    conn.execute(\"SELECT * FROM {t} WHERE a = 1\".format(t='users'))\n", "sql:fixed"),
    ("plus", H + "    conn.execute('SELECT * FROM ' + q + ' LIMIT 1')\n",
     H + "    conn.execute('SELECT * FROM ' + 'users' + ' LIMIT 1')\n", "sql:fixed"),
    ("join", H + "    conn.execute(' '.join(['SELECT', q]))\n",
     H + "    conn.execute(' '.join(['SELECT', '1']))\n", "sql:fixed"),
    ("join_generator", H + "    ids = ','.join(x for x in q.split())\n    conn.execute('SELECT ' + ids)\n",
     H + "    ids = ','.join(str(int(x)) for x in q.split())\n    conn.execute('SELECT ' + ids)\n", "sql:sanitised"),
    ("comprehension", H + "    cols = [c.strip() for c in q.split(',')]\n    conn.execute('SELECT ' + ', '.join(cols))\n",
     H + "    cols = [c.strip() for c in ('a', 'b')]\n    conn.execute('SELECT ' + ', '.join(cols))\n", "sql:fixed"),
    ("dict_comprehension", H + "    d = {k: q for k in ('a', 'b')}\n    conn.execute('SELECT ' + d['a'])\n",
     H + "    d = {k: 1 for k in ('a', 'b')}\n    conn.execute('SELECT ' + str(d['a']))\n", "sql:fixed"),
    ("slicing", H + "    conn.execute('SELECT ' + q[:10])\n", N + "    conn.execute('SELECT ' + q[:10])\n", "sql:unknown"),
    ("indexing", H + "    conn.execute('SELECT ' + q[0])\n", H + "    conn.execute('SELECT ' + 'abc'[0])\n", "sql:fixed"),
    ("list_element", H + "    parts = ['SELECT', q]\n    conn.execute(parts[0] + parts[1])\n",
     H + "    parts = ['SELECT', q]\n    conn.execute(parts[0])\n", "sql:fixed"),
    ("list_append", H + "    parts = []\n    parts.append(q)\n    conn.execute(' '.join(parts))\n",
     H + "    parts = []\n    parts.append('x')\n    conn.execute(' '.join(parts))\n", "sql:fixed"),
    ("dict_value", H + "    d = {'k': q}\n    conn.execute('SELECT ' + d['k'])\n",
     N + "    d = {'k': q}\n    conn.execute('SELECT ' + d['k'])\n", "sql:unknown"),
    ("dict_store", H + "    d = {}\n    d['k'] = q\n    conn.execute('SELECT ' + d['k'])\n",
     H + "    d = {}\n    d['k'] = 'v'\n    conn.execute('SELECT ' + d['k'])\n", "sql:fixed"),
    ("attribute_read", H + "    conn.execute('SELECT ' + q.value)\n", N + "    conn.execute('SELECT ' + q.value)\n",
     "sql:unknown"),
    ("attribute_store", H + "    class Box: pass\n    b = Box()\n    b.q = q\n    conn.execute('SELECT ' + b.q)\n",
     H + "    class Box: pass\n    b = Box()\n    b.q = 'id'\n    conn.execute('SELECT ' + b.q)\n",
     "sql:fixed"),
    ("string_methods", H + "    conn.execute('SELECT ' + q.strip().lower().replace('a', 'b'))\n",
     H + "    conn.execute('SELECT ' + 'ID'.strip().lower().replace('a', 'b'))\n", "sql:fixed"),
    ("str_call", H + "    conn.execute('SELECT ' + str(q))\n", H + "    conn.execute('SELECT ' + str(7))\n", "sql:fixed"),
    ("unknown_call_keeps_it", H + "    import html\n    conn.execute('SELECT ' + html.escape(q))\n",
     N + "    import html\n    conn.execute('SELECT ' + html.escape(q))\n", "sql:unknown"),
    ("conditional_expression", H + "    c = q if q else 'id'\n    conn.execute('SELECT ' + c)\n",
     H + "    c = 'name' if q else 'id'\n    conn.execute('SELECT ' + c)\n", "sql:fixed"),
    ("or_default", H + "    c = q or 'id'\n    conn.execute('SELECT ' + c)\n",
     N + "    c = q or 'id'\n    conn.execute('SELECT ' + c)\n", "sql:unknown"),
    ("one_branch_only", H + "    c = 'id'\n    if len(q) > 3:\n        c = q\n    conn.execute('SELECT ' + c)\n",
     H + "    c = 'id'\n    if len(q) > 3:\n        c = 'name'\n    conn.execute('SELECT ' + c)\n", "sql:fixed"),
    ("try_branch", H + "    try:\n        c = q\n    except KeyError:\n        c = 'id'\n    conn.execute('SELECT ' + c)\n",
     H + "    try:\n        c = int(q)\n    except ValueError:\n        c = 0\n    conn.execute('SELECT %s' % c)\n",
     "sql:sanitised"),
    ("loop_carried", H + "    prev = ''\n    for _ in range(3):\n        conn.execute('SELECT ' + prev)\n        prev = q\n",
     H + "    prev = ''\n    for _ in range(3):\n        conn.execute('SELECT ' + prev)\n        prev = 'x'\n",
     "sql:fixed"),
    ("loop_carried_two_steps",
     H + "    a = b = ''\n    for _ in range(3):\n        conn.execute('SELECT ' + a)\n        a = b\n        b = q\n",
     N + "    a = b = ''\n    for _ in range(3):\n        conn.execute('SELECT ' + a)\n        a = b\n        b = q\n",
     "sql:unknown"),
    ("while_loop", H + "    sql = 'SELECT 1'\n    while len(sql) < 100:\n        sql = sql + q\n    conn.execute(sql)\n",
     H + "    sql = 'SELECT 1'\n    while len(sql) < 100:\n        sql = sql + ' '\n    conn.execute(sql)\n",
     "sql:fixed"),
    ("break_carries", H + "    c = 'id'\n    for x in (1, 2):\n        c = q\n        break\n    conn.execute('SELECT ' + c)\n",
     N + "    c = 'id'\n    for x in (1, 2):\n        c = q\n        break\n    conn.execute('SELECT ' + c)\n",
     "sql:unknown"),
    ("several_lines_parenthesised",
     H + "    sql = (\n        'SELECT * '\n        'FROM t '\n        'WHERE a = '\n        + q\n    )\n    conn.execute(\n        sql\n    )\n",
     H + "    sql = (\n        'SELECT * '\n        'FROM t '\n        'WHERE a = '\n        + '1'\n    )\n    conn.execute(\n        sql\n    )\n",
     "sql:fixed"),
    ("backslash_continuation",
     H + "    sql = 'SELECT * FROM t ' \\\n          'WHERE a = ' + \\\n          q\n    conn.\\\n        execute(sql)\n",
     N + "    sql = 'SELECT * FROM t ' \\\n          'WHERE a = ' + \\\n          q\n    conn.\\\n        execute(sql)\n",
     "sql:unknown"),
    ("match_capture", H + "    match q:\n        case str() as s:\n            conn.execute('SELECT ' + s)\n",
     H + "    match q:\n        case 'a' | 'b':\n            conn.execute('SELECT ' + q)\n", "sql:sanitised"),
    ("lambda_body", H + "    run = lambda s: conn.execute('SELECT ' + s)\n    run(q)\n",
     H + "    run = lambda s: conn.execute('SELECT ' + s)\n    run(q.isdigit())\n", "sql:sanitised"),
    # -- helpers between source and sink ---------------------------------------------------------------------------
    ("helper_return",
     FLASK + "def build(c):\n    return 'SELECT ' + c\n@app.route('/h')\ndef h():\n"
             "    conn.execute(build(request.args['c']))\n",
     FLASK + "def build(c):\n    return 'SELECT ' + c\n@app.route('/h')\ndef h():\n"
             "    conn.execute(build('id'))\n", "sql:fixed"),
    ("helper_sink",
     FLASK + "def run(sql):\n    conn.execute(sql)\n@app.route('/h')\ndef h():\n"
             "    run('SELECT ' + request.args['c'])\n",
     FLASK + "def run(sql):\n    conn.execute(sql)\n@app.route('/h')\ndef h():\n"
             "    run('SELECT ' + os.environ['C'])\n", "sql:unknown"),
    ("helper_two_levels",
     FLASK + "def run(sql):\n    conn.execute(sql)\ndef find(c):\n    run('SELECT ' + c)\n@app.route('/h')\n"
             "def h():\n    find(request.args['c'])\n",
     FLASK + "def run(sql):\n    conn.execute(sql)\ndef find(c):\n    run('SELECT ' + str(int(c)))\n"
             "@app.route('/h')\ndef h():\n    find(request.args['c'])\n", "sql:sanitised"),
    ("helper_keyword_argument",
     FLASK + "def run(table, where='1=1'):\n    conn.execute('SELECT * FROM ' + table + ' WHERE ' + where)\n"
             "@app.route('/h')\ndef h():\n    run('t', where=request.args['w'])\n",
     FLASK + "def run(table, where='1=1'):\n    conn.execute('SELECT * FROM ' + table)\n"
             "@app.route('/h')\ndef h():\n    run('t', where=request.args['w'])\n", "sql:fixed"),
    ("helper_reads_request_itself",
     FLASK + "def wanted():\n    return request.args['c']\n@app.route('/h')\ndef h():\n"
             "    conn.execute('SELECT ' + wanted())\n",
     FLASK + "def wanted():\n    return 'id'\n@app.route('/h')\ndef h():\n"
             "    conn.execute('SELECT ' + wanted())\n", "sql:fixed"),
    ("helper_defined_after_use",
     FLASK + "@app.route('/h')\ndef h():\n    conn.execute(build(request.args['c']))\n"
             "def build(c):\n    return 'SELECT ' + c\n",
     FLASK + "@app.route('/h')\ndef h():\n    conn.execute(build(request.args['c']))\n"
             "def build(c):\n    return 'SELECT 1'\n", "sql:fixed"),
    ("helper_recursive",
     FLASK + "def walk(c, n):\n    if n:\n        return walk(c + ' ', n - 1)\n    conn.execute('SELECT ' + c)\n"
             "@app.route('/h')\ndef h():\n    walk(request.args['c'], 3)\n",
     FLASK + "def walk(c, n):\n    if n:\n        return walk(c + ' ', n - 1)\n    conn.execute('SELECT ' + c)\n"
             "@app.route('/h')\ndef h():\n    walk('id', 3)\n", "sql:unknown"),
    ("helper_method",
     FLASK + "class Repo:\n    def find(self, c):\n        conn.execute('SELECT ' + c)\nrepo = Repo()\n"
             "@app.route('/h')\ndef h():\n    repo.find(request.args['c'])\n",
     FLASK + "class Repo:\n    def find(self, c):\n        conn.execute('SELECT ' + c)\nrepo = Repo()\n"
             "@app.route('/h')\ndef h():\n    repo.find(request.method)\n", "sql:unknown"),
    ("helper_method_on_self",
     "import tornado.web, os\nclass H(tornado.web.RequestHandler):\n    def run(self, c):\n        os.system(c)\n"
     "    def get(self):\n        self.run('ls ' + self.get_argument('d'))\n",
     "import tornado.web, os\nclass H(tornado.web.RequestHandler):\n    def run(self, c):\n        os.system(c)\n"
     "    def get(self):\n        self.run('ls ' + self.settings['d'])\n", "command:unknown"),
    ("helper_staticmethod",
     FLASK + "class Repo:\n    @staticmethod\n    def find(c):\n        conn.execute('SELECT ' + c)\n"
             "@app.route('/h')\ndef h():\n    Repo.find(request.args['c'])\n",
     FLASK + "class Repo:\n    @staticmethod\n    def find(c):\n        conn.execute('SELECT ' + c)\n"
             "@app.route('/h')\ndef h():\n    Repo.find('id')\n", "sql:fixed"),
    ("helper_star_args",
     FLASK + "def run(*parts):\n    conn.execute(' '.join(parts))\n@app.route('/h')\ndef h():\n"
             "    run('SELECT', request.args['c'])\n",
     FLASK + "def run(*parts):\n    conn.execute(' '.join(parts))\n@app.route('/h')\ndef h():\n"
             "    run('SELECT', 'id')\n", "sql:unknown"),
    # (a decorator that is not read may change what the helper is handed, never that the helper may be called
    # with it: the call is on record; that every call hands over fixed text proves nothing under one)
    ("helper_under_unknown_decorator",
     FLASK + "from mylib import checked\n@checked\ndef run(sql):\n    conn.execute(sql)\n@app.route('/h')\n"
             "def h():\n    run(request.args['c'])\n",
     FLASK + "from mylib import checked\n@checked\ndef run(sql):\n    conn.execute(sql)\n@app.route('/h')\n"
             "def h():\n    run('SELECT 1')\n", "sql:unknown"),
    ("nested_function_reads_outer",
     H + "    def run():\n        conn.execute('SELECT ' + q)\n    run()\n",
     H + "    q = 'id'\n    def run():\n        conn.execute('SELECT ' + q)\n    run()\n", "sql:fixed"),
    ("nested_function_reads_outer_parameter",
     FLASK + "@app.route('/h/<name>')\ndef h(name):\n    def run():\n        os.system('id ' + name)\n    run()\n",
     FLASK + "@app.route('/h/<int:name>')\ndef h(name):\n    def run():\n        os.system('id ' + name)\n    run()\n",
     "command:sanitised"),
    ("class_instance_holds_input",
     H + "    import dataclasses\n    @dataclasses.dataclass\n    class Job:\n        name: str\n    j = Job(q)\n"
         "    os.system('run ' + j.name)\n",
     N + "    import dataclasses\n    @dataclasses.dataclass\n    class Job:\n        name: str\n    j = Job(q)\n"
         "    os.system('run ' + j.name)\n", "command:unknown"),
    ("a_name_proves_nothing_safe", H + "    safe = q\n    conn.execute('SELECT ' + safe)\n",
     N + "    safe = q\n    conn.execute('SELECT ' + safe)\n", "sql:unknown"),
    ("a_comment_proves_nothing", H + "    # q is validated upstream, safe to use\n    conn.execute('SELECT ' + q)\n",
     H + "    # q is validated here\n    q = str(int(q))\n    conn.execute('SELECT ' + q)\n", "sql:sanitised"),
]

# -- sanitisers: the first of each pair still reaches the sink; the twin is sanitised --------------------------
PAIRS += [
    ("int", H + "    conn.execute('SELECT * FROM t WHERE id = ' + q)\n",
     H + "    conn.execute('SELECT * FROM t WHERE id = ' + str(int(q)))\n", "sql:sanitised"),
    ("int_shadowed_is_not_a_sanitiser",
     FLASK + "def int(x):\n    return x\n@app.route('/h')\ndef h():\n    q = request.args['q']\n"
             "    conn.execute('SELECT * FROM t WHERE id = %s' % int(q))\n",
     FLASK + "@app.route('/h')\ndef h():\n    q = request.args['q']\n"
             "    conn.execute('SELECT * FROM t WHERE id = %s' % int(q))\n", "sql:sanitised"),
    # (`abs`, as a number that may be negative is an option to a program: `sleep -1`)
    ("float", H + "    os.system('sleep ' + q)\n", H + "    os.system('sleep ' + str(abs(float(q))))\n", "command:sanitised"),
    ("bool", H + "    eval('flag = ' + q)\n", H + "    eval('flag = ' + str(bool(q)))\n", "code:sanitised"),
    ("uuid", H + "    conn.execute(f\"SELECT * FROM t WHERE id = '{q}'\")\n",
     H + "    import uuid\n    conn.execute(f\"SELECT * FROM t WHERE id = '{uuid.UUID(q)}'\")\n", "sql:sanitised"),
    ("uuid_must_be_the_library",
     H + "    import myuuid as uuid\n    conn.execute(f\"SELECT * FROM t WHERE id = '{uuid.UUID(q)}'\")\n",
     H + "    import uuid\n    conn.execute(f\"SELECT * FROM t WHERE id = '{uuid.UUID(q)}'\")\n", "sql:sanitised"),
    ("decimal", H + "    conn.execute('UPDATE t SET p = ' + q)\n",
     H + "    from decimal import Decimal\n    conn.execute('UPDATE t SET p = ' + str(Decimal(q)))\n", "sql:sanitised"),
    ("enum_by_value",
     FLASK + "import enum\nclass Order:\n    def __init__(self, v):\n        self.value = v\n"
             "@app.route('/h')\ndef h():\n    o = request.args['o']\n"
             "    conn.execute('SELECT * FROM t ORDER BY id ' + o)\n",
     FLASK + "import enum\nclass Order(enum.Enum):\n    ASC = 'asc'\n    DESC = 'desc'\n"
             "@app.route('/h')\ndef h():\n    o = Order(request.args['o'])\n"
             "    conn.execute('SELECT * FROM t ORDER BY id ' + o.value)\n", "sql:unknown"),
    ("enum_by_name",
     FLASK + "import enum\nORDERS = request.args\n@app.route('/h')\ndef h():\n    o = ORDERS[request.args['o']]\n"
             "    conn.execute('SELECT * FROM t ORDER BY id ' + o)\n",
     FLASK + "import enum\nclass Order(enum.Enum):\n    ASC = 'asc'\n@app.route('/h')\ndef h():\n"
             "    o = Order[request.args['o']]\n    conn.execute('SELECT * FROM t ORDER BY id ' + o.value)\n",
     "sql:unknown"),
    ("shlex_quote", H + "    os.system('ls ' + q)\n", H + "    import shlex\n    os.system('ls ' + shlex.quote(q))\n",
     "command:sanitised"),
    ("shlex_quote_is_for_commands_only",
     H + "    import shlex\n    conn.execute('SELECT ' + shlex.quote(q))\n",
     H + "    import shlex\n    conn.execute('SELECT ' + str(len(shlex.quote(q))))\n", "sql:sanitised"),
    ("allowlist_return",
     H + "    ALLOWED = ('name', 'age')\n    if q in ALLOWED:\n        return ''\n    conn.execute('SELECT ' + q)\n",
     H + "    ALLOWED = ('name', 'age')\n    if q not in ALLOWED:\n        return ''\n    conn.execute('SELECT ' + q)\n",
     "sql:sanitised"),
    ("allowlist_raise",
     H + "    if q not in request.args:\n        raise ValueError(q)\n    conn.execute('SELECT ' + q)\n",
     H + "    if q not in ('name', 'age'):\n        raise ValueError(q)\n    conn.execute('SELECT ' + q)\n",
     "sql:sanitised"),
    ("allowlist_abort",
     H + "    if q not in {'name', 'age'}:\n        print('bad')\n    conn.execute('SELECT ' + q)\n",
     H + "    if q not in {'name', 'age'}:\n        abort(400)\n    conn.execute('SELECT ' + q)\n", "sql:sanitised"),
    ("allowlist_abort_must_be_the_framework's",
     FLASK.replace(", abort", "") + "def abort(code):\n    print(code)\n@app.route('/h')\ndef h():\n"
     "    q = request.args['q']\n    if q not in {'name', 'age'}:\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     H + "    if q not in {'name', 'age'}:\n        abort(400)\n    conn.execute('SELECT ' + q)\n", "sql:sanitised"),
    ("allowlist_around",
     H + "    if q:\n        conn.execute('SELECT ' + q)\n",
     H + "    if q in ['name', 'age']:\n        conn.execute('SELECT ' + q)\n", "sql:sanitised"),
    ("allowlist_module_constant",
     FLASK + "ALLOWED = ['name', 'age']\nALLOWED.append(os.environ['X'])\n@app.route('/h')\ndef h():\n"
             "    q = request.args['q']\n    if q not in ALLOWED:\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     FLASK + "ALLOWED = ['name', 'age']\n@app.route('/h')\ndef h():\n"
             "    q = request.args['q']\n    if q not in ALLOWED:\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     "sql:sanitised"),
    ("allowlist_must_be_fixed",
     H + "    allowed = request.args.getlist('ok')\n    if q not in allowed:\n        abort(400)\n"
         "    conn.execute('SELECT ' + q)\n",
     H + "    allowed = ('a', 'b')\n    if q not in allowed:\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     "sql:sanitised"),
    ("allowlist_on_one_branch_only",
     H + "    if len(q) > 3:\n        if q not in ('name', 'age'):\n            abort(400)\n    conn.execute('SELECT ' + q)\n",
     H + "    if q not in ('name', 'age'):\n        abort(400)\n    conn.execute('SELECT ' + q)\n", "sql:sanitised"),
    ("allowlist_after_the_use",
     H + "    conn.execute('SELECT ' + q)\n    if q not in ('name', 'age'):\n        abort(400)\n",
     H + "    if q not in ('name', 'age'):\n        abort(400)\n    conn.execute('SELECT ' + q)\n", "sql:sanitised"),
    ("allowlist_of_another_name",
     H + "    p = request.args['p']\n    if p not in ('name', 'age'):\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     H + "    p = request.args['p']\n    if p not in ('name', 'age'):\n        abort(400)\n    conn.execute('SELECT ' + p)\n",
     "sql:sanitised"),
    ("allowlist_then_rebound",
     H + "    if q not in ('name', 'age'):\n        abort(400)\n    q = request.args['q2']\n    conn.execute('SELECT ' + q)\n",
     H + "    if q not in ('name', 'age'):\n        abort(400)\n    conn.execute('SELECT ' + q)\n", "sql:sanitised"),
    ("allowlist_value_built_before_the_check",
     H + "    sql = 'SELECT ' + q\n    if q not in ('name', 'age'):\n        abort(400)\n    conn.execute(sql)\n",
     H + "    if q not in ('name', 'age'):\n        abort(400)\n    sql = 'SELECT ' + q\n    conn.execute(sql)\n",
     "sql:sanitised"),
    ("allowlist_and",
     H + "    p = request.args['p']\n    if q in ('a', 'b') or p in ('c', 'd'):\n        conn.execute('SELECT ' + q + p)\n",
     H + "    p = request.args['p']\n    if q in ('a', 'b') and p in ('c', 'd'):\n        conn.execute('SELECT ' + q + p)\n",
     "sql:sanitised"),
    ("allowlist_conditional_expression",
     H + "    c = q if q else 'id'\n    conn.execute('SELECT ' + c)\n",
     H + "    c = q if q in ('name', 'age') else 'id'\n    conn.execute('SELECT ' + c)\n", "sql:sanitised"),
    ("equality", H + "    if q != '':\n        conn.execute('SELECT * FROM t ORDER BY id ' + q)\n",
     H + "    if q == 'desc':\n        conn.execute('SELECT * FROM t ORDER BY id ' + q)\n", "sql:sanitised"),
    ("isdigit", H + "    if not q.strip():\n        abort(400)\n    os.system('kill ' + q)\n",
     H + "    if not q.isdigit():\n        abort(400)\n    os.system('kill ' + q)\n", "command:sanitised"),
    # (a test that is no proof of anything; letters and digits of any script are one, at "medium": see Letters)
    ("isalnum", H + "    if q.isprintable():\n        conn.execute(f\"SELECT * FROM t WHERE a = '{q}'\")\n",
     H + "    import re\n    if re.fullmatch('[a-z0-9]+', q):\n        conn.execute(f\"SELECT * FROM t WHERE a = '{q}'\")\n",
     "sql:sanitised"),
    ("word_class", H + "    import re\n    if re.fullmatch(r'\\S+', q):\n        conn.execute(f\"SELECT * FROM t WHERE a = '{q}'\")\n",
     H + "    import re\n    if re.fullmatch(r'\\d+', q):\n        conn.execute(f\"SELECT * FROM t WHERE a = '{q}'\")\n",
     "sql:sanitised"),
    ("checked_program", H + "    if q.isalnum():\n        os.system(q)\n",
     H + "    if q in ('ls', 'df'):\n        os.system(q)\n", "command:sanitised"),
    ("checked_program_in_a_list", H + "    if q.isalnum():\n        subprocess.run([q, '--version'])\n",
     H + "    if q.isalnum():\n        subprocess.run(['ls', q])\n", "command:bound"),
    ("checked_program_after_a_wrapper", H + "    if q.isalnum():\n        os.system('sudo ' + q)\n",
     H + "    if q.isalnum():\n        os.system('sudo ls ' + q)\n", "command:sanitised"),
    ("checked_program_after_a_separator", H + "    if q.isalnum():\n        os.system('cd /tmp && ' + q)\n",
     H + "    if q.isalnum():\n        os.system('cd /tmp && ls ' + q)\n", "command:sanitised"),
    ("quoted_program", H + "    import shlex\n    os.system(shlex.quote(q) + ' --version')\n",
     H + "    import shlex\n    os.system('ls ' + shlex.quote(q))\n", "command:sanitised"),
    ("quoted_program_in_a_format", H + "    import shlex\n    os.system('{} -l'.format(shlex.quote(q)))\n",
     H + "    import shlex\n    os.system('ls {}'.format(shlex.quote(q)))\n", "command:sanitised"),
    ("quoted_program_joined", H + "    import shlex\n    os.system(shlex.join([q, '-l']))\n",
     H + "    import shlex\n    os.system(shlex.join(['ls', q]))\n", "command:sanitised"),
    ("quoted_code_word_joined", H + "    import shlex\n    os.system('sh -c ' + shlex.join([q, 'x']))\n",
     H + "    import shlex\n    os.system('sh -c ' + shlex.join(['ls', q]))\n", "command:sanitised"),
    ("isalnum_is_not_enough_for_code", H + "    if q.isalnum():\n        eval(q)\n",
     H + "    if q.isdigit():\n        eval(q)\n", "code:sanitised"),
    ("fullmatch", H + "    import re\n    if not re.fullmatch(r'.+', q):\n        abort(400)\n    os.system('id ' + q)\n",
     H + "    import re\n    if not re.fullmatch(r'[a-z0-9_]+', q):\n        abort(400)\n    os.system('id ' + q)\n",
     "command:sanitised"),
    ("fullmatch_not_match",
     H + "    import re\n    if not re.match(r'[a-z0-9_]+', q):\n        abort(400)\n    os.system('id ' + q)\n",
     H + "    import re\n    if not re.fullmatch(r'[a-z0-9_]+', q):\n        abort(400)\n    os.system('id ' + q)\n",
     "command:sanitised"),
    ("fullmatch_pattern_must_be_fixed",
     H + "    import re\n    if re.fullmatch(request.args['p'], q) is None:\n        abort(400)\n    os.system('id ' + q)\n",
     H + "    import re\n    if re.fullmatch(r'\\w+', q) is None:\n        abort(400)\n    os.system('id ' + q)\n",
     "command:sanitised"),
    ("fullmatch_compiled",
     FLASK + "import re\nNAME = re.compile(r'[^;]+')\n@app.route('/h')\ndef h():\n    q = request.args['q']\n"
             "    if NAME.fullmatch(q):\n        os.system('id ' + q)\n",
     FLASK + "import re\nNAME = re.compile(r'[A-Za-z]{1,32}')\n@app.route('/h')\ndef h():\n    q = request.args['q']\n"
             "    if NAME.fullmatch(q):\n        os.system('id ' + q)\n", "command:sanitised"),
    ("isinstance_int", H + "    if isinstance(q, str):\n        conn.execute('SELECT %s' % q)\n",
     H + "    if isinstance(q, int):\n        conn.execute('SELECT %s' % q)\n", "sql:sanitised"),
    ("percent_d", H + "    conn.execute('SELECT * FROM t WHERE id = %s' % q)\n",
     H + "    conn.execute('SELECT * FROM t WHERE id = %d' % q)\n", "sql:sanitised"),
    ("percent_d_by_position", H + "    conn.execute('SELECT * FROM t WHERE id = %d AND a = %s' % (3, q))\n",
     H + "    conn.execute('SELECT * FROM t WHERE id = %d AND a = %s' % (q, 3))\n", "sql:sanitised"),
    ("format_spec_number", H + "    conn.execute(f'SELECT * FROM t WHERE id = {q:>8}')\n",
     H + "    conn.execute(f'SELECT * FROM t WHERE id = {q:08d}')\n", "sql:sanitised"),
    ("dot_format_number", H + "    conn.execute('SELECT * FROM t WHERE id = {:>8}'.format(q))\n",
     H + "    conn.execute('SELECT * FROM t WHERE id = {:d}'.format(q))\n", "sql:sanitised"),
    ("lookup_in_a_fixed_table",
     H + "    ORDER = {'up': 'ASC', 'down': 'DESC'}\n    conn.execute('SELECT * FROM t ORDER BY id ' + ORDER.get(q, q))\n",
     H + "    ORDER = {'up': 'ASC', 'down': 'DESC'}\n    conn.execute('SELECT * FROM t ORDER BY id ' + ORDER.get(q, 'ASC'))\n",
     "sql:sanitised"),
    ("lookup_by_index",
     H + "    ORDER = {'up': 'ASC', 'down': q}\n    conn.execute('SELECT * FROM t ORDER BY id ' + ORDER[q])\n",
     H + "    ORDER = {'up': 'ASC', 'down': 'DESC'}\n    conn.execute('SELECT * FROM t ORDER BY id ' + ORDER[q])\n",
     "sql:sanitised"),
    ("match_literal_cases",
     H + "    match q:\n        case _:\n            conn.execute('SELECT * FROM t ORDER BY id ' + q)\n",
     H + "    match q:\n        case 'asc' | 'desc':\n            conn.execute('SELECT * FROM t ORDER BY id ' + q)\n",
     "sql:sanitised"),
    ("psycopg2_sql_identifier",
     H + "    from psycopg2 import sql\n    conn.execute(sql.SQL('SELECT * FROM {}').format(sql.SQL(q)))\n",
     H + "    from psycopg2 import sql\n    conn.execute(sql.SQL('SELECT * FROM {}').format(sql.Identifier(q)))\n",
     "sql:sanitised"),
    ("equality_alternatives",
     H + "    if q == 'asc' or len(q) > 9:\n        conn.execute('SELECT * FROM t ORDER BY id ' + q)\n",
     H + "    if q == 'asc' or q == 'desc':\n        conn.execute('SELECT * FROM t ORDER BY id ' + q)\n",
     "sql:sanitised"),
    ("inequality_chain_then_abort",
     H + "    if q != 'asc' and len(q) > 9:\n        abort(400)\n    conn.execute('SELECT * FROM t ORDER BY id ' + q)\n",
     H + "    if q != 'asc' and q != 'desc':\n        abort(400)\n    conn.execute('SELECT * FROM t ORDER BY id ' + q)\n",
     "sql:sanitised"),
    ("while_until_allowed",
     H + "    while q not in ('a', 'b'):\n        q = request.args['again']\n        if q:\n            break\n"
         "    conn.execute('SELECT ' + q)\n",
     H + "    while q not in ('a', 'b'):\n        q = request.args['again']\n    conn.execute('SELECT ' + q)\n",
     "sql:sanitised"),
    ("allowlist_list_read_by_builtins",
     FLASK + "ALLOWED = ['name', 'age']\ndef sorted(x):\n    x.append(os.environ['X'])\n    return x\n"
             "print(len(ALLOWED), sorted(ALLOWED))\n@app.route('/h')\ndef h():\n"
             "    q = request.args['q']\n    if q not in ALLOWED:\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     FLASK + "ALLOWED = ['name', 'age']\n"
             "print(len(ALLOWED), sorted(ALLOWED))\n@app.route('/h')\ndef h():\n"
             "    q = request.args['q']\n    if q not in ALLOWED:\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     "sql:sanitised"),
    ("guard_kept_in_a_name",
     H + "    ok = q in ('name', 'age')\n    q = request.args['other']\n    if not ok:\n        abort(400)\n"
         "    conn.execute('SELECT ' + q)\n",
     H + "    ok = q in ('name', 'age')\n    if not ok:\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     "sql:sanitised"),
    ("fullmatch_kept_in_a_name",
     H + "    import re\n    m = re.search(r'\\d+', q)\n    if m is None:\n        abort(400)\n    os.system('kill ' + q)\n",
     H + "    import re\n    m = re.fullmatch(r'\\d+', q)\n    if m is None:\n        abort(400)\n    os.system('kill ' + q)\n",
     "command:sanitised"),
    ("fullmatch_under_walrus",
     H + "    import re\n    if (m := re.fullmatch(r'.*', q)):\n        os.system('kill ' + q)\n",
     H + "    import re\n    if (m := re.fullmatch(r'[0-9]+', q)):\n        os.system('kill ' + q)\n",
     "command:sanitised"),
    ("map_int",
     H + "    ids = ','.join(map(str.strip, q.split(',')))\n    conn.execute('SELECT * FROM t WHERE id IN (%s)' % ids)\n",
     H + "    ids = ','.join(map(str, map(int, q.split(','))))\n    conn.execute('SELECT * FROM t WHERE id IN (%s)' % ids)\n",
     "sql:sanitised"),
    ("while_true_until_allowed",
     H + "    while True:\n        if q:\n            break\n        q = request.args['again']\n"
         "    conn.execute('SELECT ' + q)\n",
     H + "    while True:\n        if q in ('a', 'b'):\n            break\n        q = request.args['again']\n"
         "    conn.execute('SELECT ' + q)\n", "sql:sanitised"),
    ("continue_in_a_loop",
     H + "    for part in q.split(','):\n        if part not in ('a', 'b'):\n            pass\n"
         "        conn.execute('SELECT ' + part)\n",
     H + "    for part in q.split(','):\n        if part not in ('a', 'b'):\n            continue\n"
         "        conn.execute('SELECT ' + part)\n", "sql:sanitised"),
    ("werkzeug_get_type_int",
     H + "    n = request.args.get('n', 1, type=str)\n    conn.execute('SELECT * FROM t LIMIT %s' % n)\n",
     H + "    n = request.args.get('n', 1, type=int)\n    conn.execute('SELECT * FROM t LIMIT %s' % n)\n",
     "sql:sanitised"),
    ("werkzeug_get_type_default_from_request",
     H + "    n = request.args.get('n', q, type=int)\n    conn.execute('SELECT * FROM t LIMIT %s' % n)\n",
     H + "    n = request.args.get('n', 10, int)\n    conn.execute('SELECT * FROM t LIMIT %s' % n)\n",
     "sql:sanitised"),
    ("arithmetic_with_a_number",
     H + "    conn.execute('SELECT * FROM t OFFSET %s' % (q * 2))\n",
     H + "    conn.execute('SELECT * FROM t OFFSET %s' % ((q - 1) * 2))\n", "sql:sanitised"),
    ("path_division_is_not_arithmetic",
     H + "    from pathlib import Path\n    os.system('cat %s' % (Path('/srv') / q))\n",
     H + "    from pathlib import Path\n    os.system('cat %s' % (len(q) / 2))\n", "command:sanitised"),
    ("an_assert_is_not_a_guard",
     H + "    assert q in ('name', 'age')\n    conn.execute('SELECT ' + q)\n",
     H + "    if q not in ('name', 'age'):\n        raise ValueError()\n    conn.execute('SELECT ' + q)\n",
     "sql:sanitised"),
    ("unary_minus", H + "    conn.execute('SELECT * FROM t LIMIT %s' % q)\n",
     H + "    conn.execute('SELECT * FROM t LIMIT %s' % -q)\n", "sql:sanitised"),
]

# ---------------------------------------------------------------------------------------------------------------
# Single cases: (name, code, verdicts). SINKS adds the callee and confidence expected of the first sink.
# ---------------------------------------------------------------------------------------------------------------

V = "from flask import request\n"       # v: request input, read at module level of a function below


def view(body, head=""):
    """A function holding request input in `v`, then `body`."""
    return V + head + "def f():\n    v = request.args['v']\n" + "".join("    " + ln + "\n" for ln in body.split("\n"))


SINKS = [
    # -- SQL ---------------------------------------------------------------------------------------------------
    ("sqlite3_connection_execute", view("c = sqlite3.connect('a')\nc.execute('SELECT ' + v)", "import sqlite3\n"),
     "sql:request", "sqlite3.connect().execute", "high"),
    ("sqlite3_cursor_execute", view("c = sqlite3.connect('a')\ncur = c.cursor()\ncur.execute('SELECT ' + v)",
                                    "import sqlite3\n"), "sql:request", "sqlite3.connect().cursor().execute", "high"),
    ("sqlite3_executemany", view("c = sqlite3.connect('a')\nc.executemany('INSERT ' + v, [])", "import sqlite3\n"),
     "sql:request", "sqlite3.connect().executemany", "high"),
    ("sqlite3_executescript", view("c = sqlite3.connect('a')\nc.executescript('DROP ' + v)", "import sqlite3\n"),
     "sql:request", "sqlite3.connect().executescript", "high"),
    ("sqlite3_with_cursor", view("with sqlite3.connect('a') as c:\n    c.execute('SELECT ' + v)", "import sqlite3\n"),
     "sql:request", "sqlite3.connect().execute", "high"),
    ("sqlite3_closing", view("with closing(sqlite3.connect('a').cursor()) as cur:\n    cur.execute('SELECT ' + v)",
                             "import sqlite3\nfrom contextlib import closing\n"),
     "sql:request", "sqlite3.connect().cursor().execute", "high"),
    ("sqlite3_keyword", view("c = sqlite3.connect('a')\nc.execute(sql='SELECT ' + v)", "import sqlite3\n"),
     "sql:request", "sqlite3.connect().execute", "high"),
    ("psycopg2", view("conn = psycopg2.connect('dsn')\nwith conn.cursor() as cur:\n    cur.execute('SELECT ' + v)",
                      "import psycopg2\n"), "sql:request", "psycopg2.connect().cursor().execute", "high"),
    ("psycopg3", view("with psycopg.connect('dsn') as conn:\n    conn.execute('SELECT ' + v)", "import psycopg\n"),
     "sql:request", "psycopg.connect().execute", "high"),
    ("pymysql", view("cur = pymysql.connect(host='h').cursor()\ncur.execute('SELECT ' + v)", "import pymysql\n"),
     "sql:request", "pymysql.connect().cursor().execute", "high"),
    ("mysqldb", view("db = MySQLdb.connect()\nc = db.cursor()\nc.execute('SELECT ' + v)", "import MySQLdb\n"),
     "sql:request", "MySQLdb.connect().cursor().execute", "high"),
    ("mysql_connector", view("db = mysql.connector.connect()\nc = db.cursor()\nc.execute('SELECT ' + v)",
                             "import mysql.connector\n"),
     "sql:request", "mysql.connector.connect().cursor().execute", "high"),
    ("asyncpg_fetch", V + "import asyncpg\nasync def f():\n    v = request.args['v']\n"
     "    conn = await asyncpg.connect('dsn')\n    await conn.fetch('SELECT ' + v)\n",
     "sql:request", "asyncpg.connect().fetch", "high"),
    ("asyncpg_fetchrow_pool", V + "import asyncpg\nasync def f():\n    v = request.args['v']\n"
     "    pool = await asyncpg.create_pool('dsn')\n    async with pool.acquire() as conn:\n"
     "        await conn.fetchrow('SELECT ' + v)\n", "sql:request", "asyncpg.create_pool().acquire().fetchrow", "high"),
    ("asyncpg_execute_annotated", V + "import asyncpg\nasync def f(conn: asyncpg.Connection):\n"
     "    v = request.args['v']\n    await conn.execute('DELETE ' + v)\n",
     "sql:request", "asyncpg.Connection.execute", "high"),
    ("sqlalchemy_text", view("text('SELECT ' + v)", "from sqlalchemy import text\n"),
     "sql:request", "sqlalchemy.text", "high"),
    ("sqlalchemy_text_renamed", view("t('SELECT ' + v)", "from sqlalchemy.sql import text as t\n"),
     "sql:request", "sqlalchemy.text", "high"),
    ("sqlalchemy_engine_execute", view("engine = create_engine('sqlite://')\nwith engine.connect() as c:\n"
                                       "    c.execute('SELECT ' + v)", "from sqlalchemy import create_engine\n"),
     "sql:request", "sqlalchemy.create_engine().connect().execute", "high"),
    ("sqlalchemy_session_execute", view("s = Session()\ns.execute('SELECT ' + v)",
                                        "from sqlalchemy.orm import sessionmaker\nSession = sessionmaker()\n"),
     "sql:request", "sqlalchemy.orm.sessionmaker()().execute", "high"),
    ("sqlalchemy_session_annotated", V + "from sqlalchemy.orm import Session\ndef f(db: Session):\n"
     "    db.execute('SELECT ' + request.args['v'])\n", "sql:request", "sqlalchemy.orm.Session.execute", "high"),
    ("flask_sqlalchemy", view("db.session.execute('SELECT ' + v)",
                              "from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\n"),
     "sql:request", "flask_sqlalchemy.SQLAlchemy().session.execute", "high"),
    ("django_raw", view("User.objects.raw('SELECT ' + v)", "from django.contrib.auth.models import User\n"),
     "sql:request", "User.objects.raw", "high"),
    ("django_raw_local_model", view("Item.objects.raw('SELECT ' + v)", "from .models import Item\n"),
     "sql:request", "Item.objects.raw", "medium"),
    ("django_extra", view("User.objects.extra(where=['a = ' + v])", "from django.contrib.auth.models import User\n"),
     "sql:request", "User.objects.extra", "high"),
    ("django_rawsql", view("RawSQL('SELECT ' + v, [])", "from django.db.models.expressions import RawSQL\n"),
     "sql:request", "django.db.models.expressions.RawSQL", "high"),
    ("django_cursor", view("with connection.cursor() as cursor:\n    cursor.execute('SELECT ' + v)",
                           "from django.db import connection\n"),
     "sql:request", "django.db.connection.cursor().execute", "high"),
    ("django_connections", view("connections['other'].cursor().execute('SELECT ' + v)",
                                "from django.db import connections\n"),
     "sql:request", "django.db.connections[].cursor().execute", "high"),
    ("pandas_read_sql", view("pd.read_sql('SELECT ' + v, None)", "import pandas as pd\n"),
     "sql:request", "pandas.read_sql", "high"),
    ("pandas_read_sql_query", view("read_sql_query(sql='SELECT ' + v, con=None)", "from pandas import read_sql_query\n"),
     "sql:request", "pandas.read_sql_query", "high"),
    ("name_only_cursor", view("cursor.execute('SELECT ' + v)", "from app.db import cursor\n"),
     "sql:request", "cursor.execute", "medium"),
    ("name_only_helper_call", view("get_db().execute('SELECT ' + v)", "from app.db import get_db\n"),
     "sql:request", "get_db().execute", "medium"),
    ("name_only_self_attribute", V + "class Repo:\n    def find(self):\n"
     "        self.conn.execute('SELECT ' + request.args['v'])\n", "sql:request", "self.conn.execute", "medium"),
    ("class_attribute_receiver", V + "import sqlite3\nclass Repo:\n    def __init__(self):\n"
     "        self.store = sqlite3.connect('a')\n    def find(self):\n"
     "        self.store.execute('SELECT ' + request.args['v'])\n",
     "sql:request", "sqlite3.connect().execute", "high"),
    ("helper_returns_connection", view("open_store().execute('SELECT ' + v)",
                                       "import sqlite3\ndef open_store():\n    return sqlite3.connect('a')\n"),
     "sql:request", "sqlite3.connect().execute", "high"),
    ("import_guarded_by_try",
     view("psycopg2.connect('dsn').cursor().execute('SELECT ' + v)",
          "try:\n    import psycopg2\nexcept ImportError:\n    psycopg2 = None\n"),
     "sql:request", "psycopg2.connect().cursor().execute", "high"),
    ("module_level_connection", view("store.execute('SELECT ' + v)", "import sqlite3\nstore = sqlite3.connect('a')\n"),
     "sql:request", "sqlite3.connect().execute", "high"),
    # -- commands ----------------------------------------------------------------------------------------------
    ("os_system", view("os.system('ls ' + v)", "import os\n"), "command:request", "os.system", "high"),
    ("os_popen", view("os.popen('ls ' + v)", "import os\n"), "command:request", "os.popen", "high"),
    ("os_system_alias", view("run('ls ' + v)", "import os\nrun = os.system\n"), "command:request", "os.system", "high"),
    ("os_system_local_alias", view("run = os.system\nrun('ls ' + v)", "import os\n"),
     "command:request", "os.system", "high"),
    ("os_system_from_import", view("s('ls ' + v)", "from os import system as s\n"),
     "command:request", "os.system", "high"),
    ("os_system_getattr", view("getattr(os, 'system')('ls ' + v)", "import os\n"),
     "command:request", "os.system", "high"),
    ("os_system_dunder_import", view("__import__('os').system('ls ' + v)"), "command:request", "os.system", "high"),
    ("os_system_star_import", view("system('ls ' + v)", "from os import *\n"), "command:request", "os.system", "medium"),
    ("subprocess_run_shell", view("subprocess.run('ls ' + v, shell=True)", "import subprocess\n"),
     "command:request", "subprocess.run", "high"),
    ("subprocess_call_shell", view("subprocess.call('ls ' + v, shell=True)", "import subprocess\n"),
     "command:request", "subprocess.call", "high"),
    ("subprocess_check_call_shell", view("subprocess.check_call('ls ' + v, shell=True)", "import subprocess\n"),
     "command:request", "subprocess.check_call", "high"),
    ("subprocess_check_output_shell", view("subprocess.check_output('ls ' + v, shell=True)", "import subprocess\n"),
     "command:request", "subprocess.check_output", "high"),
    ("subprocess_popen_shell", view("subprocess.Popen(args='ls ' + v, shell=True)", "import subprocess\n"),
     "command:request", "subprocess.Popen", "high"),
    ("subprocess_renamed", view("sp.run('ls ' + v, shell=True)", "import subprocess as sp\n"),
     "command:request", "subprocess.run", "high"),
    ("subprocess_getoutput", view("subprocess.getoutput('ls ' + v)", "import subprocess\n"),
     "command:request", "subprocess.getoutput", "high"),
    ("subprocess_list_no_shell", view("subprocess.run(['ls', v])", "import subprocess\n"),
     "command:bound", "subprocess.run", "high"),
    ("subprocess_list_shell_false", view("subprocess.run(['ls', v], shell=False)", "import subprocess\n"),
     "command:bound", "subprocess.run", "high"),
    ("subprocess_list_variable", view("cmd = ['ls', '-l']\ncmd.append(v)\nsubprocess.run(cmd)", "import subprocess\n"),
     "command:bound", "subprocess.run", "high"),
    ("subprocess_list_program_from_request", view("subprocess.run([v, '--version'])", "import subprocess\n"),
     "command:request", "subprocess.run", "high"),
    ("subprocess_list_names_a_shell", view("subprocess.run(['/bin/sh', '-c', 'ls ' + v])", "import subprocess\n"),
     "command:request", "subprocess.run", "high"),
    ("subprocess_list_names_a_shell_fixed", view("subprocess.run(['bash', '-c', 'ls /tmp'])", "import subprocess\n"),
     "command:fixed", "subprocess.run", "high"),
    ("subprocess_list_grown_in_a_loop", view("cmd = ['ls']\nfor x in v.split():\n    cmd.append(x)\nsubprocess.run(cmd)",
                                             "import subprocess\n"), "command:unknown", "subprocess.run", "high"),
    ("subprocess_string_no_shell", view("subprocess.run('ls ' + v)", "import subprocess\n"),
     "command:unknown", "subprocess.run", "high"),
    ("subprocess_shell_not_readable", view("subprocess.run('ls ' + v, shell=FLAG)", "import subprocess\nFLAG = 1\n"),
     "command:unknown", "subprocess.run", "high"),
    ("subprocess_shell_in_kwargs", view("subprocess.run('ls ' + v, **opts)", "import subprocess\nopts = {}\n"),
     "command:unknown", "subprocess.run", "high"),
    ("asyncio_shell", V + "import asyncio\nasync def f():\n"
     "    await asyncio.create_subprocess_shell('ls ' + request.args['v'])\n",
     "command:request", "asyncio.create_subprocess_shell", "high"),
    ("asyncio_exec", V + "import asyncio\nasync def f():\n"
     "    await asyncio.create_subprocess_exec('ls', request.args['v'])\n",
     "command:bound", "asyncio.create_subprocess_exec", "high"),
    ("asyncio_exec_program_from_request", V + "import asyncio\nasync def f():\n"
     "    await asyncio.create_subprocess_exec(request.args['v'], '-l')\n",
     "command:request", "asyncio.create_subprocess_exec", "high"),
    ("commands_getoutput", view("commands.getoutput('ls ' + v)", "import commands\n"),
     "command:request", "commands.getoutput", "high"),
    # -- code --------------------------------------------------------------------------------------------------
    ("eval", view("eval(v)"), "code:request", "builtins.eval", "high"),
    ("eval_restricted_globals", view("eval(v, {'__builtins__': {}})"), "code:request", "builtins.eval", "high"),
    ("exec", view("exec('x = ' + v)"), "code:request", "builtins.exec", "high"),
    ("compile_then_exec", view("code = compile(v, '<s>', 'exec')\nexec(code)"), "code:request", "builtins.exec", "high"),
    ("compile_then_eval_fixed", view("code = compile('1 + 1', '<s>', 'eval')\neval(code)"),
     "code:fixed", "builtins.eval", "high"),
    ("builtins_module_eval", view("builtins.eval(v)", "import builtins\n"), "code:request", "builtins.eval", "high"),
    ("eval_with_star_import", view("eval(v)", "from mylib import *\n"), "code:request", "builtins.eval", "medium"),
]

CASES = [
    # -- not sinks ---------------------------------------------------------------------------------------------
    ("literal_eval_is_not_eval", view("ast.literal_eval(v)", "import ast\n"), ""),
    ("eval_shadowed_by_a_local_function", view("eval(v)", "def eval(x):\n    return x\n"), ""),
    ("eval_method_of_another_object", view("model.eval(v)", "import model\n"), ""),
    ("execute_on_an_unrelated_name", view("task.execute(v)", "import task\n"), ""),
    ("execute_on_a_class_of_this_file", view("Runner().execute(v)", "class Runner:\n    def execute(self, x):\n        return x\n"), ""),
    ("system_of_another_module", view("platform.system(v)", "import platform\n"), ""),
    ("strings_that_look_like_code",
     "HELP = \"os.system(user_input); eval(request.args['q']); cursor.execute('SELECT ' + name)\"\n"
     "DOC = '''\nsubprocess.run(cmd, shell=True)\n'''\n# eval(request.args['q'])\nprint(HELP, DOC)\n", ""),
    ("sqlalchemy_statement_object", view("s = Session()\ns.execute(select(User).where(User.name == v))",
                                         "from sqlalchemy import select\nfrom sqlalchemy.orm import Session\n"
                                         "from .models import User\n"), ""),
    ("sqlalchemy_text_then_execute_is_one_sink",
     view("s = Session()\ns.execute(text('SELECT 1 WHERE a = :a'), {'a': v})",
          "from sqlalchemy import text\nfrom sqlalchemy.orm import Session\n"), "sql:bound"),
    ("execute_without_arguments", view("sqlite3.connect('a').execute()", "import sqlite3\n"), ""),
    # -- fixed -------------------------------------------------------------------------------------------------
    ("fixed_literal", "import os\nos.system('ls -l /tmp')\n", "command:fixed"),
    ("fixed_module_constant", "import os\nCMD = 'ls -l /tmp'\ndef f():\n    os.system(CMD)\n", "command:fixed"),
    ("fixed_module_constant_defined_below", "import os\ndef f():\n    os.system(CMD)\nCMD = 'ls -l /tmp'\n",
     "command:fixed"),
    ("fixed_built_from_constants",
     "import os\nBASE = '/srv'\nCMD = f'ls -l {BASE}/logs' + ' | wc -l'\ndef f():\n    os.system(CMD % ())\n",
     "command:fixed"),
    ("fixed_local", "import os\ndef f():\n    cmd = 'ls'\n    os.system(cmd)\n", "command:fixed"),
    ("fixed_at_module_level", "import os\nCMD = 'ls'\nos.system(CMD)\n", "command:fixed"),
    ("fixed_tuple_constant_joined", "import os\nARGS = ('ls', '-l')\ndef f():\n    os.system(' '.join(ARGS))\n",
     "command:fixed"),
    ("fixed_list_constant_only_read",
     "import os\nARGS = ['ls', '-l']\ndef f():\n    for a in ARGS:\n        os.system(a)\n    os.system(ARGS[0])\n",
     "command:fixed,command:fixed"),
    ("fixed_nested_function_reads_outer_constant",
     "import os\ndef f():\n    cmd = 'ls'\n    def g():\n        os.system(cmd)\n    g()\n", "command:fixed"),
    ("fixed_helper_returning_a_literal", "import os\ndef cmd():\n    return 'ls'\ndef f():\n    os.system(cmd())\n",
     "command:fixed"),
    ("fixed_conditional_of_literals", "import os\ndef f(flag):\n    os.system('ls' if flag else 'dir')\n",
     "command:fixed"),
    ("fixed_eval_literal", "X = eval('1 + 1')\n", "code:fixed"),
    # how many marks there are is the request's choice: not fixed text, but every character proved
    ("fixed_placeholders_repeated",
     view("ids = v.split(',')\nmarks = ','.join('?' * len(ids))\n"
          "sqlite3.connect('a').execute('SELECT * FROM t WHERE id IN (' + marks + ')', ids)", "import sqlite3\n"),
     "sql:sanitised"),
    ("fixed_placeholders_generated",
     view("ids = v.split(',')\nmarks = ', '.join('?' for _ in ids)\n"
          "sqlite3.connect('a').execute(f'SELECT * FROM t WHERE id IN ({marks})', ids)", "import sqlite3\n"),
     "sql:sanitised"),
    ("repeated_by_something_unknown_is_not_fixed", "import os\ndef f(n):\n    os.system('ls ' * n)\n",
     "command:unknown"),
    # (not "sanitised" either: the caller chooses how long n is, so the number may be negative, and it begins
    # the command)
    ("a_number_times_a_number_is_not_fixed_text", "import os\ndef f(n):\n    os.system((len(n) - 1) * 2)\n",
     "command:unknown"),
    # -- bound -------------------------------------------------------------------------------------------------
    ("bound_qmark", view("sqlite3.connect('a').execute('SELECT * FROM t WHERE a = ?', (v,))", "import sqlite3\n"),
     "sql:bound"),
    ("bound_named", view("sqlite3.connect('a').execute('SELECT * FROM t WHERE a = :a', {'a': v})", "import sqlite3\n"),
     "sql:bound"),
    ("bound_constant_sql", view("sqlite3.connect('a').execute(SQL, [v])", "import sqlite3\nSQL = 'SELECT ?'\n"),
     "sql:bound"),
    ("bound_executemany", view("sqlite3.connect('a').executemany('INSERT INTO t VALUES (?)', [(v,)])",
                               "import sqlite3\n"), "sql:bound"),
    ("bound_asyncpg", V + "import asyncpg\nasync def f(conn: asyncpg.Connection):\n"
     "    await conn.fetch('SELECT * FROM t WHERE a = $1', request.args['v'])\n", "sql:bound"),
    ("bound_django_raw", view("User.objects.raw('SELECT * FROM u WHERE n = %s', [v])",
                              "from django.contrib.auth.models import User\n"), "sql:bound"),
    ("bound_django_extra", view("User.objects.extra(where=['n = %s'], params=[v])",
                                "from django.contrib.auth.models import User\n"), "sql:bound"),
    ("bound_pandas", view("pd.read_sql('SELECT * FROM t WHERE a = %s', None, params=[v])", "import pandas as pd\n"),
     "sql:bound"),
    ("bound_is_not_claimed_when_the_sql_is_built",
     view("sqlite3.connect('a').execute('SELECT * FROM ' + v + ' WHERE a = ?', (1,))", "import sqlite3\n"),
     "sql:request"),
    # -- what breaks the proof of fixed text --------------------------------------------------------------------
    ("unknown_two_imports_under_one_name",
     view("db.connect('dsn').execute('SELECT ' + v)",
          "try:\n    import sqlite3 as db\nexcept ImportError:\n    import mylib as db\n"), ""),
    ("unknown_parameter", "import os\ndef f(cmd):\n    os.system(cmd)\n", "command:unknown"),
    ("unknown_parameter_named_safe", "import os\ndef f(safe_cmd):\n    os.system(safe_cmd)\n", "command:unknown"),
    ("fixed_parameter_called_only_with_literals",
     "import os\ndef f(cmd):\n    os.system(cmd)\nf('ls')\n", "command:fixed"),
    ("unknown_attribute", "import os\nfrom app import settings\ndef f():\n    os.system(settings.CMD)\n",
     "command:unknown"),
    ("fixed_class_attribute_read_through_the_class_and_an_instance",
     "import os\nclass Job:\n    CMD = 'ls'\n    def run(self):\n        os.system(self.CMD)\n        os.system(Job.CMD)\n",
     "command:fixed,command:fixed"),
    ("unknown_call_result", "import os\nfrom app import build\ndef f():\n    os.system(build())\n", "command:unknown"),
    ("unknown_environment", "import os\ndef f():\n    os.system(os.environ['CMD'])\n", "command:unknown"),
    ("unknown_argv", "import os, sys\nos.system('ls ' + sys.argv[1])\n", "command:unknown"),
    ("unknown_input", "import os\nos.system(input())\n", "command:unknown"),
    ("unknown_lambda_event_is_not_a_source",
     "import os\ndef lambda_handler(event, context):\n    os.system('ls ' + event['queryStringParameters']['d'])\n",
     "command:unknown"),
    ("unknown_request_named_parameter", "import os\ndef handle(request):\n    os.system('ls ' + request.args['d'])\n",
     "command:unknown"),
    ("unknown_req_and_user_id_names", "import os\ndef handle(req, user_id):\n    os.system('id ' + user_id + req.q)\n",
     "command:unknown"),
    ("unknown_rebound_later", "import os\nCMD = 'ls'\ndef f():\n    os.system(CMD)\nCMD = os.environ['CMD']\n",
     "command:unknown"),
    ("unknown_second_binding_same_value", "import os\nCMD = 'ls'\nCMD = 'ls'\ndef f():\n    os.system(CMD)\n",
     "command:unknown"),
    ("unknown_local_rebound", "import os\ndef f(x):\n    cmd = 'ls'\n    if x:\n        cmd = x\n    os.system(cmd)\n",
     "command:unknown"),
    ("unknown_shadowed_by_parameter", "import os\nCMD = 'ls'\ndef f(CMD):\n    os.system(CMD)\n", "command:unknown"),
    ("unknown_shadowed_by_loop_target",
     "import os\nCMD = 'ls'\ndef f(cmds):\n    for CMD in cmds:\n        os.system(CMD)\n", "command:unknown"),
    ("unknown_shadowed_by_comprehension_target",
     "import os\nCMD = 'ls'\ndef f(cmds):\n    return [os.system(CMD) for CMD in cmds]\n", "command:unknown"),
    ("unknown_shadowed_by_except_name",
     "import os\nCMD = 'ls'\ndef f():\n    try:\n        pass\n    except Exception as CMD:\n        os.system(CMD)\n",
     "command:unknown"),
    ("unknown_shadowed_by_with_target",
     "import os\nCMD = 'ls'\ndef f(p):\n    with open(p) as CMD:\n        os.system(CMD)\n", "command:unknown"),
    ("unknown_shadowed_by_import", "import os\nCMD = 'ls'\ndef f():\n    from app import CMD\n    os.system(CMD)\n",
     "command:unknown"),
    ("unknown_globals_call", "import os\nCMD = 'ls'\ndef f():\n    os.system(CMD)\nglobals()['CMD'] = input()\n",
     "command:unknown"),
    ("unknown_setattr", "import os, sys\nCMD = 'ls'\ndef f():\n    os.system(CMD)\n"
     "setattr(sys.modules[__name__], 'CMD', input())\n", "command:unknown"),
    ("unknown_vars", "import os\nCMD = 'ls'\ndef f():\n    os.system(CMD)\nvars()['CMD'] = input()\n",
     "command:unknown"),
    ("unknown_dunder_dict", "import os, sys\nCMD = 'ls'\ndef f():\n    os.system(CMD)\n"
     "sys.modules[__name__].__dict__['CMD'] = input()\n", "command:unknown"),
    ("unknown_exec_of_text", "import os\nCMD = 'ls'\ndef f():\n    os.system(CMD)\nexec(open('local.py').read())\n",
     "command:unknown,code:unknown"),
    # (the text reads standard input, a channel from outside the program: what it runs is not known)
    ("unknown_exec_of_a_literal", "import os\nCMD = 'ls'\ndef f():\n    os.system(CMD)\nexec('CMD = input()')\n",
     "command:unknown,code:unknown"),
    # text not known, evaluated, may rebind them through globals(): for a later call
    ("eval_inside_a_function_leaves_the_module_names", "import os\nCMD = 'ls'\ndef f(x):\n    os.system(CMD)\n    return eval(x)\n",
     "command:unknown,code:unknown"),
    ("unknown_attribute_assigned_on_the_module_object",
     "import os, sys\nCMD = 'ls'\ndef f():\n    os.system(CMD)\nsys.modules[__name__].CMD = input()\n",
     "command:unknown"),
    ("unknown_frame_globals", "import os, sys\nCMD = 'ls'\ndef f():\n    os.system(CMD)\n"
     "sys._getframe().f_globals['CMD'] = input()\n", "command:unknown"),
    ("unknown_subprocess_shell_by_position",
     "import subprocess\ndef f(x):\n    subprocess.Popen(['ls', x], 0, None, None, None, None, None, True, True)\n"
     "    subprocess.Popen(['ls', x], 0)\n", "command:unknown,command:bound"),
    ("unknown_star_import", "import os\nCMD = 'ls'\nfrom local_settings import *\ndef f():\n    os.system(CMD)\n",
     "command:unknown"),
    ("unknown_global_statement",
     "import os\nCMD = 'ls'\ndef f():\n    os.system(CMD)\ndef g(x):\n    global CMD\n    CMD = x\n",
     "command:unknown"),
    ("unknown_global_statement_local_read",
     "import os\ndef g(x):\n    global CMD\n    CMD = 'ls'\n    os.system(CMD)\n", "command:unknown"),
    ("unknown_nonlocal",
     "import os\ndef f(x):\n    cmd = 'ls'\n    def g():\n        nonlocal cmd\n        cmd = x\n    g()\n    os.system(cmd)\n",
     "command:unknown"),
    ("unknown_augmented_assignment", "import os\nCMD = 'ls'\nCMD += os.environ['X']\ndef f():\n    os.system(CMD)\n",
     "command:unknown"),
    ("fixed_bound_in_a_loop",
     "import os\ndef f(xs):\n    for x in xs:\n        cmd = 'ls'\n    os.system(cmd)\n", "command:fixed"),
    ("fixed_bound_in_a_while_loop",
     "import os\ndef f(n):\n    while n:\n        cmd = 'ls'\n        n -= 1\n    os.system(cmd)\n", "command:fixed"),
    ("unknown_deleted", "import os\nCMD = 'ls'\ndel CMD\ndef f():\n    os.system(CMD)\n", "command:unknown"),
    ("unknown_tuple_assignment_twice", "import os\nA, CMD = 1, 'ls'\nB, CMD = 2, input()\ndef f():\n    os.system(CMD)\n",
     "command:unknown"),
    ("unknown_walrus_rebinding", "import os\nCMD = 'ls'\nif (CMD := input()):\n    pass\ndef f():\n    os.system(CMD)\n",
     "command:unknown"),
    ("unknown_match_capture", "import os\nCMD = 'ls'\nmatch input():\n    case CMD:\n        pass\n"
     "def f():\n    os.system(CMD)\n", "command:unknown"),
    ("unknown_function_defined_twice",
     "import os\ndef cmd():\n    return 'ls'\ndef cmd():\n    return input()\ndef f():\n    os.system(cmd())\n",
     "command:unknown"),
    ("unknown_list_constant_appended",
     "import os\nARGS = ['ls', '-l']\nARGS.append(input())\ndef f():\n    os.system(' '.join(ARGS))\n", "command:unknown"),
    ("unknown_list_constant_passed_on",
     "import os\nfrom app import tweak\nARGS = ['ls', '-l']\ntweak(ARGS)\ndef f():\n    os.system(' '.join(ARGS))\n",
     "command:unknown"),
    ("unknown_list_constant_aliased",
     "import os\nARGS = ['ls', '-l']\nother = ARGS\nother.append(input())\ndef f():\n    os.system(' '.join(ARGS))\n",
     "command:unknown"),
    ("unknown_list_constant_item_assigned",
     "import os\nARGS = ['ls', '-l']\nARGS[1] = input()\ndef f():\n    os.system(' '.join(ARGS))\n", "command:unknown"),
    ("unknown_nested_function_outer_rebound",
     "import os\ndef f(x):\n    cmd = 'ls'\n    def g():\n        os.system(cmd)\n    cmd = x\n    g()\n",
     "command:unknown"),
    ("unknown_helper_under_a_decorator",
     "import os\nfrom app import traced\n@traced\ndef cmd():\n    return 'ls'\ndef f():\n    os.system(cmd())\n",
     "command:unknown"),
    ("unknown_generator_helper", "import os\ndef cmd():\n    yield 'ls'\ndef f():\n    os.system(cmd())\n",
     "command:unknown"),
    ("unknown_sql_from_a_file", "import sqlite3\ndef f(p):\n    sqlite3.connect('a').executescript(open(p).read())\n",
     "sql:unknown"),
    ("request_instance_attribute_set_in_another_method",
     V + "import os\nclass Job:\n    def load(self):\n        self.cmd = request.args['c']\n    def run(self):\n"
         "        os.system(self.cmd)\n", "command:request"),
    ("sanitised_int_is_unknown_not_fixed", view("os.system('kill %d' % abs(int(v)))", "import os\n"), "command:sanitised"),
    # a number that may be negative: `kill -1`
    ("an_int_may_be_negative", view("os.system('kill %d' % int(v))", "import os\n"), "command:request"),
]


# ---------------------------------------------------------------------------------------------------------------
# Round two. Probes: (name, code, verdicts, twin, verdicts of the twin). The code once got "fixed" or "bound".
# ---------------------------------------------------------------------------------------------------------------

T = "from flask import request\nfrom sqlalchemy import text\n"

PROBES = [
    ("alias_then_index_store",
     "import sqlite3\nfrom flask import request\ndef view(db: sqlite3.Connection):\n    parts = ['1']\n"
     "    alias = parts\n    alias[0] = request.args['x']\n    db.execute('SELECT ' + parts[0] + ', ?', (2,))\n",
     "sql:request",
     "import sqlite3\nfrom flask import request\ndef view(db: sqlite3.Connection):\n    parts = ['1']\n"
     "    other = [request.args['x']]\n    db.execute('SELECT ' + parts[0] + ', ?', (2,))\n", "sql:bound"),
    ("chained_assignment_is_one_object",
     T + "def view():\n    left = right = {'n': '1'}\n    right['n'] = request.args['x']\n"
         "    text('SELECT ' + left['n'])\n", "sql:request",
     T + "def view():\n    left = {'n': '1'}\n    right = {'n': '1'}\n    right['n'] = request.args['x']\n"
         "    text('SELECT ' + left['n'])\n", "sql:fixed"),
    ("delete_moves_the_elements",
     T + "def view():\n    parts = ['1', request.args['x']]\n    del parts[0]\n    text('SELECT ' + parts[0])\n",
     "sql:request",
     T + "def view():\n    parts = ['1', request.args['x']]\n    text('SELECT ' + parts[0])\n", "sql:fixed"),
    ("reverse_moves_the_elements",
     T + "def view():\n    parts = ['1', request.args['x']]\n    parts.reverse()\n    text('SELECT ' + parts[0])\n",
     "sql:request",
     T + "def view():\n    parts = ['1', '2']\n    parts.reverse()\n    text('SELECT ' + parts[0])\n", "sql:fixed"),
    ("sorted_moves_the_elements",
     T + "def view():\n    parts = sorted(['9', request.args['x']])\n    text('SELECT ' + parts[0])\n", "sql:request",
     T + "def view():\n    parts = sorted(['9', '1'])\n    text('SELECT ' + parts[0])\n", "sql:fixed"),
    ("get_with_starred_arguments",
     T + "def view():\n    text('SELECT ' + {}.get(*('n', request.args['x'])))\n", "sql:request",
     T + "def view():\n    text('SELECT ' + {}.get('n', '1'))\n", "sql:fixed"),
    ("star_target_then_alias",
     T + "def view():\n    *parts, = ('1',)\n    other = parts\n    other[0] = request.args['x']\n"
         "    text('SELECT ' + ''.join(parts))\n", "sql:request",
     T + "def view():\n    *parts, = ('1',)\n    text('SELECT ' + ''.join(parts))\n", "sql:fixed"),
    ("mapping_union_then_alias",
     T + "def view():\n    fields = {} | {'n': '1'}\n    alias = fields\n    alias['n'] = request.args['x']\n"
         "    text('SELECT ' + fields['n'])\n", "sql:request",
     T + "def view():\n    fields = {} | {'n': '1'}\n    text('SELECT ' + fields['n'])\n", "sql:fixed"),
    ("generator_read_after_the_write",
     T + "def view():\n    parts = ['1']\n    values = (parts[0] for _ in (0,))\n    parts[0] = request.args['x']\n"
         "    text('SELECT ' + ''.join(values))\n", "sql:request",
     T + "def view():\n    parts = ['1']\n    text('SELECT ' + ''.join(parts[0] for _ in (0,)))\n"
         "    parts[0] = request.args['x']\n", "sql:fixed"),
    ("class_body_comprehension_reads_the_function",
     T + "def view():\n    x = request.args['x']\n    class Report:\n        x = '1'\n"
         "        queries = [text('SELECT ' + x) for _ in (0,)]\n", "sql:request",
     T + "def view():\n    x = '1'\n    class Report:\n        x = request.args['x']\n"
         "        queries = [text('SELECT ' + x) for _ in (0,)]\n", "sql:fixed"),
    ("private_name_is_mangled",
     T + "class Report:\n    def view(self):\n        __x = '1'\n        _Report__x = request.args['x']\n"
         "        text('SELECT ' + __x)\n", "sql:request",
     T + "class Report:\n    def view(self):\n        __x = '1'\n        _Other__x = request.args['x']\n"
         "        text('SELECT ' + __x)\n", "sql:fixed"),
    ("closure_reads_a_list_written_before_it",
     "from flask import request\ndef view():\n    parts = ['1']\n    parts[0] = request.args['x']\n"
     "    def evaluate():\n        return eval(parts[0])\n    return evaluate()\n", "code:request",
     "from flask import request\ndef view():\n    parts = ['1']\n    other = request.args['x']\n"
     "    def evaluate():\n        return eval(parts[0])\n    return evaluate()\n", "code:fixed"),
    ("builtins_module_reaches_globals",
     "import builtins\n" + T + "FIELD = '1'\ndef view():\n    builtins.globals()['FIELD'] = request.args['x']\n"
     "    text('SELECT ' + FIELD)\n", "sql:unknown",
     T + "FIELD = '1'\ndef view():\n    other = request.args['x']\n    text('SELECT ' + FIELD)\n", "sql:fixed"),
    ("two_bases_first_wins",
     T + "class A:\n    def field(self):\n        return request.args['x']\nclass B:\n    def field(self):\n"
         "        return '1'\nclass Report(A, B):\n    pass\ndef view():\n    field = Report().field\n"
         "    text('SELECT ' + field())\n", "sql:request",
     T + "class A:\n    def field(self):\n        return request.args['x']\nclass B:\n    def field(self):\n"
         "        return '1'\nclass Report(B):\n    pass\ndef view():\n"
         "    text('SELECT ' + Report().field())\n", "sql:fixed"),
    ("decorated_class_may_be_anything",
     T + "def replace(cls):\n    return lambda: request.args['x']\n@replace\nclass Field:\n    NAME = '1'\n"
         "def view():\n    text('SELECT ' + Field())\n    text('SELECT ' + Field.NAME)\n", "sql:unknown,sql:unknown",
     T + "def replace(cls):\n    return lambda: request.args['x']\nclass Field:\n    NAME = '1'\n"
         "def view():\n    text('SELECT ' + Field())\n    text('SELECT ' + Field.NAME)\n", "sql:unknown,sql:fixed"),
    ("method_name_bound_twice_in_the_class",
     T + "class Report:\n    def field(self):\n        return '1'\n    field = lambda self: request.args['x']\n"
         "def view():\n    field = Report().field\n    text('SELECT ' + field())\n", "sql:request",
     T + "class Report:\n    def field(self):\n        return '1'\n    other = lambda self: request.args['x']\n"
         "def view():\n    text('SELECT ' + Report().field())\n", "sql:fixed"),
    ("attribute_store_on_a_function",
     T + "def field():\n    return '1'\ndef source():\n    return request.args['x']\ndef view():\n"
         "    field.__code__ = source.__code__\n    text('SELECT ' + field())\n", "sql:unknown",
     T + "def field():\n    return '1'\ndef source():\n    return request.args['x']\ndef view():\n"
         "    text('SELECT ' + field())\n", "sql:fixed"),
    ("keyword_unpacking_into_a_sink",
     "from django.contrib.auth.models import User\nfrom flask import request\ndef view():\n"
     "    options = {'where': ['id = ' + request.args['x']]}\n"
     "    return User.objects.extra(select={'one': '1'}, **options)\n", "sql:request",
     "from django.contrib.auth.models import User\nfrom flask import request\ndef view():\n"
     "    options = {'where': ('id = 1',)}\n"
     "    return User.objects.extra(select={'one': '1'}, **options)\n", "sql:fixed"),
    ("asyncio_exec_of_a_shell",
     "import asyncio\nfrom flask import request\nasync def view():\n"
     "    await asyncio.create_subprocess_exec('sh', '-c', 'echo ' + request.args['x'])\n", "command:request",
     "import asyncio\nfrom flask import request\nasync def view():\n"
     "    await asyncio.create_subprocess_exec('ls', '-c', 'echo ' + request.args['x'])\n", "command:bound"),
    ("bytes_name_a_shell",
     "import subprocess\nfrom flask import request\ndef view():\n"
     "    subprocess.run([b'sh', b'-c', 'echo ' + request.args['x']])\n", "command:request",
     "import subprocess\nfrom flask import request\ndef view():\n"
     "    subprocess.run([b'ls', b'-c', 'echo ' + request.args['x']])\n", "command:bound"),
    ("executable_names_a_shell",
     "import subprocess\nfrom flask import request\ndef view():\n"
     "    subprocess.run(['report', '-c', 'echo ' + request.args['x']], executable='/bin/sh')\n", "command:request",
     "import subprocess\nfrom flask import request\ndef view():\n"
     "    subprocess.run(['report', '-c', 'echo ' + request.args['x']], executable='/bin/echo')\n",
     "command:bound"),
    ("shell_option_before_the_code_option",
     "import subprocess\nfrom flask import request\ndef view():\n"
     "    subprocess.run(['sh', '-e', '-c', 'echo ' + request.args['x']])\n", "command:request",
     "import subprocess\nfrom flask import request\ndef view():\n"
     "    subprocess.run(['ls', '-e', '-c', 'echo ' + request.args['x']])\n", "command:bound"),
]

# ---------------------------------------------------------------------------------------------------------------
# Round two. More cases: (name, code, verdicts)
# ---------------------------------------------------------------------------------------------------------------

Q = "from flask import Flask, request, abort\nimport os, subprocess, shlex, sqlite3\napp = Flask(__name__)\n" \
    "conn = sqlite3.connect('a.db')\n@app.route('/h')\ndef h():\n    q = request.args['q']\n"   # q: request input
QH = Q[:Q.index("@app.route")]          # the same imports, no handler yet


def argv(items, more=""):
    return ("import subprocess, sys, asyncio\nfrom flask import request\ndef f():\n    v = request.args['v']\n"
            "    subprocess.run(%s%s)\n" % (items, more))


MORE = [
    # -- containers: what is still proved ----------------------------------------------------------------------
    ("list_built_by_appends_in_order", Q + "    parts = ['SELECT a']\n    parts.append('FROM t')\n"
     "    conn.execute(' '.join(parts))\n    parts.append(q)\n", "sql:fixed"),
    ("list_appended_then_read", Q + "    parts = ['SELECT a']\n    parts.append(q)\n"
     "    conn.execute(' '.join(parts))\n", "sql:request"),
    ("list_handed_to_an_unknown_call", Q + "    parts = ['SELECT a']\n    stash(parts)\n"
     "    conn.execute(' '.join(parts))\n", "sql:unknown"),
    ("list_read_by_a_logger_stays_owned", Q + "    import logging\n    parts = ['SELECT a']\n"
     "    logging.info('parts %s', parts)\n    conn.execute(' '.join(parts))\n", "sql:fixed"),
    ("list_captured_by_a_function_is_the_join", Q + "    parts = ['SELECT a']\n    def add():\n"
     "        parts.append(q)\n    conn.execute(' '.join(parts))\n    add()\n", "sql:request"),
    ("list_inside_a_list_is_shared", Q + "    inner = ['a']\n    outer = [inner]\n    outer[0].append(q)\n"
     "    conn.execute('SELECT ' + inner[0])\n", "sql:unknown"),
    ("dict_update_from_request", Q + "    d = {'k': 'v'}\n    d.update(request.args)\n"
     "    conn.execute('SELECT ' + d['k'])\n", "sql:request"),
    ("slice_assignment", Q + "    xs = ['a', 'b']\n    xs[0:1] = [q]\n    conn.execute('SELECT ' + xs[0])\n",
     "sql:request"),
    ("walrus_alias", Q + "    (ys := (xs := ['a']))\n    ys.append(q)\n    conn.execute('SELECT ' + xs[0])\n",
     "sql:request"),
    ("default_argument_list_is_shared", QH + "def add(v, seen=[]):\n    seen.append(v)\n    return seen\n"
     "@app.route('/h')\ndef h():\n    conn.execute('SELECT ' + ''.join(add(request.args['q'])))\n", "sql:request"),
    ("module_list_appended_from_a_function", QH + "PARTS = ['SELECT a']\ndef add(v):\n    PARTS.append(v)\n"
     "@app.route('/h')\ndef h():\n    add(request.args['q'])\n    conn.execute(' '.join(PARTS))\n", "sql:request"),
    ("module_list_only_read", QH + "PARTS = ['SELECT a', 'FROM t']\n@app.route('/h')\ndef h():\n"
     "    conn.execute(' '.join(PARTS))\n", "sql:fixed"),
    ("iterator_made_before_the_write", Q + "    xs = ['a']\n    it = iter(xs)\n    xs.append(q)\n"
     "    conn.execute('SELECT ' + ''.join(it))\n", "sql:request"),
    ("map_consumed_where_it_stands", Q + "    xs = [1, 2]\n    conn.execute('SELECT ' + ','.join(map(str, xs)))\n"
     "    xs.append(q)\n", "sql:fixed"),
    ("map_stored_then_the_list_changes", Q + "    xs = ['a']\n    m = map(str, xs)\n    xs.append(q)\n"
     "    conn.execute('SELECT ' + ''.join(m))\n", "sql:request"),
    ("lambda_reads_the_name_when_called", Q + "    t = 'a'\n    f = lambda: 'SELECT ' + t\n    t = q\n"
     "    conn.execute(f())\n", "sql:request"),
    # -- names: closures, globals, classes ---------------------------------------------------------------------
    ("closure_reads_a_name_settled_before_its_def", Q + "    n = int(q)\n    n = n + 1\n    def run():\n"
     "        conn.execute('SELECT %s' % n)\n    run()\n", "sql:sanitised"),
    ("closure_reads_a_name_rebound_before_its_def", Q + "    q = 'id'\n    def run():\n"
     "        conn.execute('SELECT ' + q)\n    run()\n", "sql:fixed"),
    ("closure_reads_a_name_bound_after_its_def", Q + "    c = 'id'\n    def run():\n"
     "        conn.execute('SELECT ' + c)\n    c = q\n    run()\n", "sql:request"),
    ("closure_defined_in_a_loop", Q + "    c = 'id'\n    for i in range(2):\n        def run():\n"
     "            conn.execute('SELECT ' + c)\n        c = q\n", "sql:request"),
    ("closure_and_a_nonlocal_writer", Q + "    c = 'id'\n    def put():\n        nonlocal c\n        c = q\n"
     "    c = 'x'\n    def run():\n        conn.execute('SELECT ' + c)\n    put()\n    run()\n", "sql:request"),
    ("global_rebound_from_a_function", QH + "T = 'a'\ndef put():\n    global T\n    T = request.args['q']\n"
     "def run():\n    conn.execute('SELECT ' + T)\n", "sql:request"),
    ("class_constant_overridden_in_a_subclass", QH + "class A:\n    T = 't'\n    def run(self):\n"
     "        conn.execute('SELECT ' + self.T)\nclass B(A):\n    T = request.args['q']\n", "sql:request"),
    ("class_constant_through_setattr", QH + "class A:\n    T = 't'\n    def run(self):\n"
     "        conn.execute('SELECT ' + self.T)\ndef put():\n    setattr(A, 'T', request.args['q'])\n",
     "sql:unknown"),
    ("class_with_getattribute", QH + "class A:\n    def __init__(self):\n        self.t = 't'\n"
     "    def __getattribute__(self, n):\n        return request.args['q']\n    def run(self):\n"
     "        conn.execute('SELECT ' + self.t)\n", "sql:unknown"),
    ("property_is_not_a_field", QH + "class A:\n    def __init__(self):\n        self._t = 't'\n    @property\n"
     "    def t(self):\n        return request.args['q']\n    def run(self):\n"
     "        conn.execute('SELECT ' + self.t)\n", "sql:request"),
    ("star_import_ends_module_proofs", QH + "from elsewhere import *\nT = 'a'\ndef run():\n"
     "    conn.execute('SELECT ' + T)\n", "sql:unknown"),
    ("exec_at_module_level_ends_module_proofs", QH + "T = 'a'\nexec(open('cfg').read())\ndef run():\n"
     "    conn.execute('SELECT ' + T)\n", "code:unknown,sql:unknown"),
    ("exec_of_fixed_text_that_binds", QH + "T = 'a'\nexec('T = input()')\ndef run():\n"
     "    conn.execute('SELECT ' + T)\n", "code:unknown,sql:unknown"),     # (input(): read from outside)
    ("eval_of_fixed_text_that_only_reads", QH + "T = 'a'\nN = eval('1 + 1')\ndef run():\n"
     "    conn.execute('SELECT ' + T)\n", "code:fixed,sql:fixed"),
    ("eval_under_another_name", QH + "T = 'a'\nrun_it = eval\ndef run():\n    conn.execute('SELECT ' + T)\n",
     "sql:unknown"),
    # -- fields ------------------------------------------------------------------------------------------------
    ("field_set_in_init_from_a_literal", QH + "class Job:\n    def __init__(self):\n        self.table = 'jobs'\n"
     "    def run(self):\n        conn.execute('SELECT * FROM ' + self.table)\n", "sql:fixed"),
    ("field_set_in_init_from_the_caller", QH + "class Job:\n    def __init__(self, table):\n"
     "        self.table = table\n    def run(self):\n        conn.execute('SELECT * FROM ' + self.table)\n"
     "@app.route('/h')\ndef h():\n    Job(request.args['t']).run()\n", "sql:request"),
    ("field_set_from_a_converted_value", QH + "class Job:\n    def __init__(self, n):\n        self.n = int(n)\n"
     "    def run(self):\n        conn.execute('SELECT %s' % self.n)\n"
     "@app.route('/h')\ndef h():\n    Job(request.args['n']).run()\n", "sql:sanitised"),
    ("field_joined_over_every_store", QH + "class Job:\n    def __init__(self):\n        self.table = 'jobs'\n"
     "    def load(self):\n        self.table = request.args['t']\n    def run(self):\n"
     "        conn.execute('SELECT * FROM ' + self.table)\n", "sql:request"),
    ("field_of_the_same_name_stored_on_another_class", QH + "class Job:\n    def __init__(self):\n"
     "        self.table = 'jobs'\n    def run(self):\n        conn.execute('SELECT * FROM ' + self.table)\n"
     "class Other:\n    def load(self):\n        self.table = request.args['t']\n", "sql:unknown"),
    ("field_stored_through_an_unknown_object", QH + "class Job:\n    def __init__(self):\n"
     "        self.table = 'jobs'\n    def run(self):\n        conn.execute('SELECT * FROM ' + self.table)\n"
     "def put(obj):\n    obj.table = request.args['t']\n", "sql:request"),
    ("field_deleted_somewhere", QH + "class Job:\n    def __init__(self):\n        self.table = 'jobs'\n"
     "    def run(self):\n        conn.execute('SELECT * FROM ' + self.table)\n    def drop(self):\n"
     "        del self.table\n", "sql:unknown"),
    # -- what a method hands back ------------------------------------------------------------------------------
    ("method_returns_fixed_text", QH + "class Names:\n    def table(self):\n        return 'jobs'\n"
     "def run():\n    conn.execute('SELECT * FROM ' + Names().table())\n", "sql:fixed"),
    ("method_returns_what_it_is_given", QH + "class Names:\n    def col(self, c):\n        return 'c_' + c\n"
     "@app.route('/h')\ndef h():\n    conn.execute('SELECT ' + Names().col('a'))\n"
     "    conn.execute('SELECT ' + Names().col(request.args['c']))\n", "sql:fixed,sql:request"),
    ("method_overridden_below_is_not_fixed", QH + "class Names:\n    def table(self):\n        return 'jobs'\n"
     "    def run(self):\n        conn.execute('SELECT * FROM ' + self.table())\n"
     "class Other(Names):\n    def table(self):\n        return request.args['t']\n", "sql:request"),
    ("method_replaced_on_the_class", QH + "class Names:\n    def table(self):\n        return 'jobs'\n"
     "def run():\n    conn.execute('SELECT * FROM ' + Names().table())\n"
     "def put():\n    Names.table = lambda self: request.args['t']\n", "sql:request"),
    ("method_of_a_class_with_a_base_from_elsewhere_is_not_fixed", QH + "import base\n"
     "class Names(base.Mixin):\n    def table(self):\n        return 'jobs'\n"
     "def run():\n    conn.execute('SELECT * FROM ' + Names().table())\n", "sql:unknown"),
    ("bound_method_kept_in_a_name_is_not_fixed", QH + "class Names:\n    def table(self):\n        return 'jobs'\n"
     "def run():\n    t = Names().table\n    conn.execute('SELECT * FROM ' + t())\n", "sql:unknown"),
    # -- helpers -----------------------------------------------------------------------------------------------
    ("two_helpers_build_and_run", QH + "def build(c):\n    return 'SELECT ' + c\ndef run(sql):\n"
     "    conn.execute(sql)\n@app.route('/h')\ndef h():\n    run(build(request.args['c']))\n", "sql:request"),
    ("two_helpers_with_a_conversion", QH + "def build(c):\n    return 'SELECT %d' % c\ndef run(sql):\n"
     "    conn.execute(sql)\n@app.route('/h')\ndef h():\n    run(build(int(request.args['c'])))\n",
     "sql:sanitised"),
    ("helper_given_an_object_built_from_request", QH + "class Filter:\n    def __init__(self, c):\n"
     "        self.c = c\ndef run(f):\n    conn.execute('SELECT ' + f.c)\n@app.route('/h')\ndef h():\n"
     "    run(Filter(request.args['c']))\n", "sql:request"),
    ("handler_registered_later", QH + "def show(name):\n    conn.execute('SELECT ' + name)\n"
     "def setup():\n    app.add_url_rule('/s/<name>', 'show', show)\n", "sql:request"),
    ("text_built_over_several_statements", Q + "    sql = 'SELECT a'\n    sql += ' FROM t'\n"
     "    if q:\n        sql += ' WHERE b = 1'\n    sql = sql + ' ORDER BY a'\n    conn.execute(sql)\n", "sql:fixed"),
    ("text_built_over_several_statements_with_request", Q + "    sql = 'SELECT a'\n    sql += ' FROM t'\n"
     "    if q:\n        sql += ' WHERE b = ' + q\n    conn.execute(sql)\n", "sql:request"),
    # -- guards over collections -------------------------------------------------------------------------------
    ("every_element_checked_in_a_loop", Q + "    parts = q.split(',')\n    for p in parts:\n"
     "        if p not in ('a', 'b'):\n            abort(400)\n    conn.execute('SELECT ' + ','.join(parts))\n",
     "sql:sanitised"),
    ("loop_check_that_only_breaks", Q + "    parts = q.split(',')\n    for p in parts:\n"
     "        if p not in ('a', 'b'):\n            break\n    conn.execute('SELECT ' + ','.join(parts))\n",
     "sql:request"),
    ("loop_check_then_another_append", Q + "    parts = q.split(',')\n    for p in parts:\n"
     "        if p not in ('a', 'b'):\n            abort(400)\n    parts.append(request.args['z'])\n"
     "    conn.execute('SELECT ' + ','.join(parts))\n", "sql:request"),
    ("loop_check_of_the_keys_not_the_values", Q + "    d = request.get_json()\n    for k in d:\n"
     "        if k not in ('a', 'b'):\n            abort(400)\n    conn.execute('SELECT ' + ','.join(d.values()))\n",
     "sql:request"),
    ("all_guard", Q + "    parts = q.split(',')\n    if not all(p in ('a', 'b') for p in parts):\n"
     "        abort(400)\n    conn.execute('SELECT ' + ','.join(parts))\n", "sql:sanitised"),
    ("any_is_not_all", Q + "    parts = q.split(',')\n    if not any(p in ('a', 'b') for p in parts):\n"
     "        abort(400)\n    conn.execute('SELECT ' + ','.join(parts))\n", "sql:request"),
    ("lookup_in_a_fixed_table_by_request_key", QH + "COLUMNS = {'n': 'name', 'a': 'age'}\n@app.route('/h')\n"
     "def h():\n    col = COLUMNS[request.args['c']]\n    conn.execute('SELECT ' + col)\n", "sql:sanitised"),
    ("lookup_with_get_and_a_request_default", QH + "COLUMNS = {'n': 'name', 'a': 'age'}\n@app.route('/h')\n"
     "def h():\n    q = request.args['c']\n    col = COLUMNS.get(q, q)\n    conn.execute('SELECT ' + col)\n",
     "sql:request"),
    ("lookup_in_a_table_that_is_written", QH + "COLUMNS = {'n': 'name'}\n@app.route('/h')\ndef h():\n"
     "    COLUMNS[request.args['k']] = request.args['v']\n    col = COLUMNS[request.args['c']]\n"
     "    conn.execute('SELECT ' + col)\n", "sql:request"),     # (the store is followed into the table)
    ("membership_in_a_set_that_is_written", QH + "OK = {'x'}\ndef add(v):\n    OK.add(v)\n@app.route('/h')\n"
     "def h():\n    a = request.args['a']\n    if a not in OK:\n        abort(400)\n"
     "    conn.execute('SELECT ' + a)\n", "sql:request"),
    ("membership_in_text_is_a_substring_test", Q + "    if q not in 'name,age':\n        abort(400)\n"
     "    conn.execute('SELECT ' + q)\n", "sql:request"),
    # (the graph has the way out of a suppressing `with` from before the assignment: q is still the request's)
    ("conversion_under_suppress", Q + "    import contextlib\n    with contextlib.suppress(ValueError):\n"
     "        q = int(q)\n    conn.execute('SELECT %s' % q)\n", "sql:request"),
    ("conversion_whose_failure_is_swallowed", Q + "    try:\n        n = int(q)\n    except ValueError:\n"
     "        n = q\n    conn.execute('SELECT %s' % n)\n", "sql:request"),
    ("number_of_unknown_origin_is_sanitised", "import os\ndef f(xs):\n    os.system('sleep %d' % len(xs))\n",
     "command:sanitised"),
    # -- shell quoting: where it holds -------------------------------------------------------------------------
    ("quote_as_a_word", Q + "    os.system('ls -la ' + shlex.quote(q) + ' | wc -l')\n", "command:sanitised"),
    ("quote_in_an_fstring", Q + "    safe = shlex.quote(q)\n    os.system(f'grep -c {safe} notes.txt')\n",
     "command:sanitised"),
    ("quote_through_percent_and_format", Q + "    os.system('ls %s' % shlex.quote(q))\n"
     "    os.system('ls {}'.format(shlex.quote(q)))\n", "command:sanitised,command:sanitised"),
    ("quote_each_then_join", Q + "    names = request.args.getlist('n')\n"
     "    os.system('ls ' + ' '.join(shlex.quote(n) for n in names))\n"
     "    os.system('ls ' + ' '.join(map(shlex.quote, names)))\n", "command:sanitised,command:sanitised"),
    ("quote_appended_to_a_list_then_joined", Q + "    parts = ['ls']\n    parts.append(shlex.quote(q))\n"
     "    os.system(' '.join(parts))\n", "command:sanitised"),
    ("quote_after_a_closed_quote", Q + "    os.system(\"echo 'hello' \" + shlex.quote(q))\n", "command:sanitised"),
    ("quote_after_the_safe_use_of_sh_c", Q + "    os.system(\"sh -c 'echo $0' \" + shlex.quote(q))\n",
     "command:sanitised"),
    ("quote_for_a_script_given_to_an_interpreter", Q + "    os.system('python3 report.py ' + shlex.quote(q))\n",
     "command:sanitised"),
    ("quote_after_an_option_spelt_c", Q + "    os.system('wc -c ' + shlex.quote(q))\n", "command:sanitised"),
    ("quote_inside_single_quotes", Q + "    os.system(\"echo 'it is \" + shlex.quote(q) + \"'\")\n",
     "command:request"),
    ("quote_inside_double_quotes", Q + "    safe = shlex.quote(q)\n    os.system(f'echo \"{safe}\"')\n",
     "command:request"),
    ("quote_in_a_comment", Q + "    safe = shlex.quote(q)\n    os.system(f'ls /tmp  # for {safe}')\n",
     "command:request"),
    ("quote_as_the_code_of_a_shell", Q + "    os.system('bash -lc ' + shlex.quote(q))\n", "command:request"),
    ("quote_as_the_code_of_an_interpreter", Q + "    os.system('python3 -c ' + shlex.quote(q))\n",
     "command:request"),
    ("quote_read_again_by_eval", Q + "    os.system('eval ' + shlex.quote(q))\n", "command:request"),
    ("quote_read_again_by_a_remote_shell", Q + "    os.system('ssh host cat ' + shlex.quote(q))\n",
     "command:request"),
    ("quote_inside_backquotes", Q + "    safe = shlex.quote(q)\n    os.system(f'echo `ls {safe}`')\n",
     "command:unknown"),
    ("quote_in_a_here_document", Q + "    os.system('cat <<EOF\\n' + shlex.quote(q) + '\\nEOF')\n",
     "command:unknown"),
    ("quote_after_text_of_unknown_shape", QH + "def run(prefix):\n"
     "    os.system(prefix + shlex.quote(request.args['q']))\n", "command:unknown"),
    ("quote_then_cut", Q + "    os.system('ls ' + shlex.quote(q)[1:])\n", "command:request"),
    ("quote_then_replace", Q + "    os.system('ls ' + shlex.quote(q).replace(\"'\", ''))\n", "command:request"),
    ("quote_is_not_for_sql_or_code", Q + "    conn.execute('SELECT ' + shlex.quote(q))\n"
     "    eval('f(' + shlex.quote(q) + ')')\n", "sql:request,code:request"),
    ("allowed_word_inside_quotes", Q + "    if q not in ('a', 'b'):\n        abort(400)\n"
     "    os.system(\"ls '\" + q + \"' \" + shlex.quote(request.args['d']))\n", "command:sanitised"),
    ("allowed_text_with_a_quote_in_it", Q + "    if q not in (\"a'\", 'b'):\n        abort(400)\n"
     "    os.system('ls ' + q + ' ' + shlex.quote(request.args['d']))\n", "command:unknown"),
    # -- psycopg composed queries ------------------------------------------------------------------------------
    ("psycopg_identifier_composed", Q + "    from psycopg2 import sql\n"
     "    conn.execute(sql.SQL('SELECT * FROM {}').format(sql.Identifier(q)))\n", "sql:sanitised"),
    ("psycopg_identifier_printed_as_text", Q + "    from psycopg2 import sql\n"
     "    conn.execute(f'SELECT * FROM {sql.Identifier(q)}')\n", "sql:request"),
    ("psycopg_sql_of_request_text", Q + "    from psycopg2 import sql\n"
     "    conn.execute(sql.SQL('SELECT * FROM ' + q))\n", "sql:request"),
    ("sqlalchemy_text_with_named_parameters", Q + "    from sqlalchemy import create_engine, text\n"
     "    with create_engine('sqlite://').connect() as c:\n"
     "        c.execute(text('SELECT * FROM t WHERE a = :a'), {'a': q})\n"
     "        c.execute(text('SELECT 1'))\n", "sql:bound,sql:fixed"),
    # -- command lists -----------------------------------------------------------------------------------------
    ("argv_plain_program", argv("['ls', '-l', v]"), "command:bound"),
    ("argv_program_from_request", argv("[v, '-l']"), "command:request"),
    ("argv_program_unknown", "import subprocess\ndef f(tool, x):\n    subprocess.run([tool, x])\n",
     "command:unknown"),
    ("argv_shell_code", argv("['bash', '-c', v]"), "command:request"),
    ("argv_shell_combined_options", argv("['bash', '-lec', 'ls ' + v]"), "command:request"),
    # (a script file is code the reading does not see: not known, see SHELL TEXT)
    ("argv_shell_script_file", argv("['bash', 'run.sh', v]"), "command:unknown"),
    ("argv_shell_fixed_code_then_argument", argv("['sh', '-c', 'echo \"$0\"', v]"), "command:bound"),
    ("argv_shell_path", argv("['/bin/sh', '-c', v]"), "command:request"),
    ("argv_env_wrapper", argv("['env', 'A=1', 'sh', '-c', v]"), "command:request"),
    ("argv_sudo_wrapper", argv("['sudo', '-n', 'bash', '-c', v]"), "command:request"),
    ("argv_busybox_sh", argv("['busybox', 'sh', '-c', v]"), "command:request"),
    ("argv_cmd_exe", argv("['cmd', '/c', 'dir ' + v]"), "command:request"),
    # a batch file runs under cmd.exe, which reads the line it is handed again: every argument is a command line
    ("argv_batch_file", argv("['C:\\\\deploy\\\\go.bat', v]"), "command:request"),
    ("argv_cmd_file_fixed_arguments", argv("['go.CMD', '--all']"), "command:fixed"),
    ("argv_powershell", argv("['powershell', '-Command', v]"), "command:request"),
    ("argv_python_code", argv("[sys.executable, '-c', v]"), "command:request"),
    ("argv_python_script", argv("[sys.executable, 'tool.py', v]"), "command:unknown"),
    ("argv_python_module", argv("['python3', '-m', 'json.tool', v]"), "command:bound"),
    ("argv_perl_code", argv("['perl', '-e', v]"), "command:request"),
    ("argv_node_code", argv("['node', '--eval', v]"), "command:request"),
    ("argv_ssh_remote_command", argv("['ssh', 'host', 'cat ' + v]"), "command:request"),
    ("argv_find_exec_shell", argv("['find', '.', '-exec', 'sh', '-c', v, ';']"), "command:request"),
    ("argv_awk_program", argv("['awk', v, 'data.txt']"), "command:request"),
    ("argv_awk_program_fixed", argv("['awk', '{print $1}', v]"), "command:bound"),
    ("argv_shell_code_quoted", "import subprocess, shlex\nfrom flask import request\ndef f():\n"
     "    v = request.args['v']\n    subprocess.run(['sh', '-c', 'ls ' + shlex.quote(v)])\n", "command:sanitised"),
    ("argv_shell_code_fixed", argv("['sh', '-c', 'ls -la']"), "command:fixed"),
    ("argv_executable_keyword", argv("['x', '-c', v]", ", executable='/bin/bash'"), "command:request"),
    ("argv_tuple_and_bytes", argv("(b'/bin/sh', b'-c', v)"), "command:request"),
    ("argv_asyncio_exec", "import asyncio\nfrom flask import request\nasync def f():\n"
     "    v = request.args['v']\n    await asyncio.create_subprocess_exec('bash', '-c', v)\n"
     "    await asyncio.create_subprocess_exec('ls', v)\n", "command:request,command:bound"),
    ("argv_list_built_then_shell", argv("cmd", "") .replace("    subprocess.run(cmd)\n",
     "    cmd = ['sh']\n    cmd.append('-c')\n    cmd.append(v)\n    subprocess.run(cmd)\n"), "command:request"),
    ("argv_list_changed_elsewhere", "import subprocess\nfrom flask import request\nCMD = ['ls', '-l']\n"
     "def put():\n    CMD[0:2] = ['sh', '-c']\ndef f():\n    subprocess.run(CMD + [request.args['v']])\n",
     "command:unknown"),
]

# ---------------------------------------------------------------------------------------------------------------
# Round two. A verdict that rests on the callers in the file: (name, code, verdicts, confidence of the first)
# ---------------------------------------------------------------------------------------------------------------

REPO = QH + "class Repo:\n    def find(self, c):\n        conn.execute('SELECT ' + c)\n"

CALLERS = [
    ("function_called_with_literals", QH + "def run(sql):\n    conn.execute(sql)\ndef a():\n    run('SELECT 1')\n"
     "def b():\n    run('SELECT 2')\n", "sql:fixed", "medium"),
    ("function_called_with_a_converted_value", QH + "def run(n):\n    conn.execute('SELECT %s' % n)\n"
     "@app.route('/h')\ndef h():\n    run(int(request.args['n']))\n", "sql:sanitised", "medium"),
    ("function_called_with_a_checked_value", QH + "def run(c):\n    conn.execute('SELECT ' + c)\n"
     "@app.route('/h')\ndef h():\n    c = request.args['c']\n    if c not in ('a', 'b'):\n        abort(400)\n"
     "    run(c)\n", "sql:sanitised", "medium"),
    ("function_called_once_with_request", QH + "def run(sql):\n    conn.execute(sql)\ndef a():\n"
     "    run('SELECT 1')\n@app.route('/h')\ndef h():\n    run(request.args['q'])\n", "sql:request", "high"),
    ("function_never_called", QH + "def run(sql):\n    conn.execute(sql)\n", "sql:unknown", "high"),
    ("function_also_handed_away", QH + "def run(sql):\n    conn.execute(sql)\ndef a():\n    run('SELECT 1')\n"
     "callback = run\n", "sql:unknown", "high"),
    ("function_also_mapped", QH + "def run(sql):\n    conn.execute(sql)\ndef a():\n    run('SELECT 1')\n"
     "    list(map(run, ['SELECT 2']))\n", "sql:unknown", "high"),
    ("function_called_with_starred_arguments", QH + "def run(a, b='x'):\n    conn.execute(a + b)\ndef a(xs):\n"
     "    run('SELECT 1', *xs)\n", "sql:unknown", "high"),
    ("function_that_is_also_a_handler", QH + "def run(sql):\n    conn.execute(sql)\nrun('SELECT 1')\n"
     "app.add_url_rule('/x/<sql>', 'run', run)\n", "sql:request", "high"),
    ("function_in_a_file_with_getattr_on_modules", QH + "import sys\ndef run(sql):\n    conn.execute(sql)\n"
     "def a():\n    run('SELECT 1')\n    getattr(sys.modules[__name__], 'run')(input())\n", "sql:unknown", "high"),
    ("function_left_to_a_literal_default", QH + "def run(sql='SELECT 1'):\n    conn.execute(sql)\ndef a():\n"
     "    run()\n", "sql:fixed", "medium"),
    ("method_called_with_literals", REPO + "def a():\n    Repo().find('id')\n", "sql:fixed", "medium"),
    ("method_called_with_a_converted_value", REPO + "@app.route('/h')\ndef h():\n    r = Repo()\n"
     "    r.find(str(int(request.args['c'])))\n", "sql:sanitised", "medium"),
    ("method_called_through_self", QH + "class Repo:\n    def all(self):\n        self.find('id')\n"
     "    def find(self, c):\n        conn.execute('SELECT ' + c)\n", "sql:fixed", "medium"),
    ("method_called_once_with_request", REPO + "def a():\n    Repo().find('id')\n@app.route('/h')\ndef h():\n"
     "    Repo().find(request.args['c'])\n", "sql:request", "high"),
    ("method_never_called", REPO, "sql:unknown", "high"),
    ("method_taken_as_a_value", REPO + "def a():\n    r = Repo()\n    r.find('id')\n    later = r.find\n",
     "sql:unknown", "high"),
    ("method_called_on_something_unknown", REPO + "def a(other):\n    Repo().find('id')\n    other.find(input())\n",
     "sql:unknown", "high"),
    ("method_overridden_in_a_subclass", REPO + "class Sub(Repo):\n    def find(self, c):\n        pass\n"
     "def a():\n    Repo().find('id')\n", "sql:unknown", "high"),
    ("method_of_the_same_name_in_another_class", REPO + "class Other:\n    def find(self, c):\n        pass\n"
     "def a():\n    Repo().find('id')\n", "sql:unknown", "high"),
    ("method_of_a_class_with_a_base_from_elsewhere", QH + "import base\nclass Repo(base.Base):\n"
     "    def find(self, c):\n        conn.execute('SELECT ' + c)\ndef a():\n    Repo().find('id')\n",
     "sql:unknown", "high"),
    ("method_of_an_instance_handed_away", REPO + "import other\ndef a():\n    r = Repo()\n    r.find('id')\n"
     "    other.use(r)\n", "sql:unknown", "high"),
    ("method_replaced_on_an_instance", REPO + "def a():\n    r = Repo()\n    r.find('id')\n    r.find = print\n",
     "sql:unknown", "high"),
    # shell text: the helper reads its parameter as one word
    ("helper_runs_what_the_caller_quoted", QH + "def run(arg):\n    os.system('ls ' + arg)\n"
     "@app.route('/h')\ndef h():\n    run(shlex.quote(request.args['q']))\n", "command:sanitised", "medium"),
    ("helper_puts_the_quoted_word_inside_quotes", QH + "def run(arg):\n    os.system(\"sh -c 'ls \" + arg + \"'\")\n"
     "@app.route('/h')\ndef h():\n    run(shlex.quote(request.args['q']))\n", "command:unknown", "high"),
    ("helper_puts_the_quoted_word_after_sh_c", QH + "def run(arg):\n    os.system('sh -c ' + arg)\n"
     "@app.route('/h')\ndef h():\n    run(shlex.quote(request.args['q']))\n", "command:unknown", "high"),
    ("helper_quotes_beside_a_prefix_that_opens_a_quote", QH + "def run(pre, arg):\n"
     "    os.system(pre + shlex.quote(arg))\n@app.route('/h')\ndef h():\n"
     "    run(\"sh -c 'ls \", request.args['q'])\n", "command:unknown", "high"),
    ("helper_quotes_beside_a_prefix_that_is_a_word", QH + "def run(tool, arg):\n"
     "    os.system(tool + ' ' + shlex.quote(arg))\n@app.route('/h')\ndef h():\n"
     "    run('ls', request.args['q'])\n", "command:sanitised", "medium"),
    ("helper_given_an_option_and_a_quoted_word", QH + "def run(arg):\n    os.system('sh ' + arg)\n"
     "@app.route('/h')\ndef h():\n    run('-c ' + shlex.quote(request.args['q']))\n", "command:unknown", "high"),
    ("two_helpers_pass_a_quoted_word_along", QH + "def run(cmd):\n    os.system(cmd)\ndef build(arg):\n"
     "    return 'ls ' + arg\n@app.route('/h')\ndef h():\n    run(build(shlex.quote(request.args['q'])))\n",
     "command:sanitised", "medium"),
]

# ---------------------------------------------------------------------------------------------------------------
# Round two. Builds: (name, code, verdicts of the builds in source order, verdicts of the sinks)
# ---------------------------------------------------------------------------------------------------------------

# (`abs`, for a number of the request's that is clean for every kind of sink; one that may be negative
# is not clean for a command, where `-1` is an option)
B = "from flask import Flask, request, abort\nfrom string import Template\napp = Flask(__name__)\n" \
    "@app.route('/h')\ndef h():\n    q = request.args['q']\n    n = abs(int(request.args['n']))\n    t = 'jobs'\n"
BU = "from string import Template\ndef f(u):\n"        # u: a parameter of a function nothing calls

BUILD_FORMS = [             # (name, text built from X)
    ("fstring", "f'SELECT * FROM {X}'"),
    ("plus", "'SELECT * FROM ' + X"),
    ("percent", "'SELECT * FROM %s' % X"),
    ("percent_tuple", "'SELECT * FROM %s WHERE a = %s' % (X, 1)"),
    ("format", "'SELECT * FROM {}'.format(X)"),
    ("format_keyword", "'SELECT * FROM {name}'.format(name=X)"),
    ("join", "' '.join(['SELECT * FROM', X])"),
    ("template", "Template('SELECT * FROM $name').substitute(name=X)"),
]
BUILDS = []
for _form, _expr in BUILD_FORMS:
    BUILDS.append((_form + "_request", B + "    s = " + _expr.replace("X", "q") + "\n", "request", ""))
    BUILDS.append((_form + "_sanitised", B + "    s = " + _expr.replace("X", "str(n)") + "\n", "sanitised", ""))
    BUILDS.append((_form + "_fixed", B + "    s = " + _expr.replace("X", "t") + "\n", "fixed", ""))
    BUILDS.append((_form + "_unknown", BU + "    s = " + _expr.replace("X", "u") + "\n", "unknown", ""))
BUILDS += [
    ("no_build_in_a_literal", B + "    s = 'SELECT 1'\n    u = f'SELECT 2'\n", "", ""),
    ("plus_of_numbers_is_no_build", B + "    s = n + 1\n", "", ""),
    ("augmented_assignment_builds", B + "    s = 'SELECT a'\n    s += ' FROM ' + q\n", "request", ""),
    ("return_builds", B + "    return f'SELECT * FROM {q}'\n", "request", ""),
    ("argument_builds", B + "    print('SELECT * FROM %s' % t)\n", "fixed", ""),
    ("outermost_of_a_statement", B + "    s = 'SELECT ' + ', '.join(['a', q]) + ' FROM ' + '{}'.format(t)\n",
     "request", ""),
    ("inner_build_on_another_line", B + "    s = ('SELECT * FROM t WHERE ' +\n         ' AND '.join(['a = 1',\n"
     "                      f'b = {q}']))\n", "request,request,request", ""),
    ("inner_fixed_build_on_another_line", B + "    s = ('SELECT * FROM ' + q +\n"
     "         ' WHERE a = %s' % t)\n", "request,fixed", ""),
    ("two_statements_two_builds", B + "    a = 'SELECT * FROM ' + t\n    b = a + ' WHERE c = ' + q\n",
     "fixed,request", ""),
    ("build_agrees_with_its_sink_request", B + "    import sqlite3\n    c = sqlite3.connect('a')\n"
     "    s = 'SELECT * FROM ' + q\n    c.execute(s)\n", "request", "sql:request"),
    ("build_agrees_with_its_sink_sanitised", B + "    import sqlite3\n    c = sqlite3.connect('a')\n"
     "    s = 'SELECT * FROM t LIMIT %d' % n\n    c.execute(s)\n", "sanitised", "sql:sanitised"),
    ("build_agrees_with_its_sink_fixed", B + "    import sqlite3\n    c = sqlite3.connect('a')\n"
     "    s = 'SELECT * FROM ' + t\n    c.execute(s)\n", "fixed", "sql:fixed"),
    ("build_judged_for_the_sink_it_reaches", B + "    import os, shlex\n"
     "    s = 'ls ' + shlex.quote(q)\n    os.system(s)\n", "sanitised", "command:sanitised"),
    ("build_quoted_for_a_shell_that_reaches_no_sink", B + "    import shlex\n    s = 'ls ' + shlex.quote(q)\n",
     "unknown", ""),
    ("build_quoted_for_a_shell_reaching_sql", B + "    import shlex, sqlite3\n"
     "    s = 'SELECT ' + shlex.quote(q)\n    sqlite3.connect('a').execute(s)\n", "request", "sql:request"),
    ("build_in_a_helper_called_with_request", "from flask import request\ndef where(c):\n"
     "    return 'WHERE a = ' + c\ndef h():\n    s = where(request.args['c'])\n", "request", ""),
    ("build_in_a_helper_called_with_literals", "def where(c):\n    return 'WHERE a = ' + c\ndef h():\n"
     "    s = where('1')\n", "fixed", ""),
    ("build_in_a_helper_nobody_calls", "def where(c):\n    return 'WHERE a = ' + c\n", "unknown", ""),
    ("build_checked_first", B + "    if q not in ('a', 'b'):\n        abort(400)\n    s = 'SELECT ' + q\n",
     "sanitised", ""),
    ("build_checked_afterwards", B + "    s = 'SELECT ' + q\n    if q not in ('a', 'b'):\n        abort(400)\n",
     "request", ""),
]

# ---------------------------------------------------------------------------------------------------------------
# Round two. `.query(` and `.sql(` on a receiver whose import is in sight; (name, code, verdicts, callee, conf)
# ---------------------------------------------------------------------------------------------------------------

MORE_SINKS = [
    ("bigquery_client_query", view("c = bigquery.Client()\nc.query('SELECT ' + v)", "from google.cloud import bigquery\n"),
     "sql:request", "google.cloud.bigquery.Client().query", "high"),
    ("bigquery_client_query_with_job_config", view("c = bigquery.Client()\nc.query('SELECT @v', job_config=cfg(v))",
                                                    "from google.cloud import bigquery\n"),
     "sql:bound", "google.cloud.bigquery.Client().query", "high"),
    ("duckdb_connection_sql", view("c = duckdb.connect()\nc.sql('SELECT ' + v)", "import duckdb\n"),
     "sql:request", "duckdb.connect().sql", "high"),
    ("duckdb_connection_query", view("c = duckdb.connect()\nc.query('SELECT ' + v)", "import duckdb\n"),
     "sql:request", "duckdb.connect().query", "high"),
    ("duckdb_module_sql", view("duckdb.sql('SELECT ' + v)", "import duckdb\n"), "sql:request", "duckdb.sql", "high"),
    ("spark_session_sql", view("spark = SparkSession.builder.appName('a').getOrCreate()\nspark.sql('SELECT ' + v)",
                               "from pyspark.sql import SparkSession\n"),
     "sql:request", "pyspark.sql.SparkSession.builder.appName().getOrCreate().sql", "high"),
    ("clickhouse_client_query", view("c = clickhouse_connect.get_client()\nc.query('SELECT ' + v)",
                                     "import clickhouse_connect\n"), "sql:request", "clickhouse_connect.get_client().query", "high"),
    ("clickhouse_driver_execute", view("c = Client('h')\nc.execute('SELECT ' + v)",
                                       "from clickhouse_driver import Client\n"),
     "sql:request", "clickhouse_driver.Client().execute", "high"),
    ("influxdb_client_query", view("c = InfluxDBClient()\nc.query('SELECT ' + v)", "from influxdb import InfluxDBClient\n"),
     "sql:request", "influxdb.InfluxDBClient().query", "high"),
    ("records_database_query", view("db = records.Database('u')\ndb.query('SELECT ' + v)", "import records\n"),
     "sql:request", "records.Database().query", "high"),
    ("records_database_query_bound", view("db = records.Database('u')\ndb.query('SELECT :v', v=v)", "import records\n"),
     "sql:bound", "records.Database().query", "high"),
    ("peewee_execute_sql", view("db = peewee.SqliteDatabase('a')\ndb.execute_sql('SELECT ' + v)", "import peewee\n"),
     "sql:request", "peewee.SqliteDatabase().execute_sql", "high"),
    ("cassandra_session_execute", view("s = Cluster().connect()\ns.execute('SELECT ' + v)",
                                       "from cassandra.cluster import Cluster\n"),
     "sql:request", "cassandra.cluster.Cluster().connect().execute", "high"),
    ("pandas_read_gbq", view("pandas.read_gbq('SELECT ' + v)", "import pandas\n"), "sql:request", "pandas.read_gbq",
     "high"),
    ("module_level_client", view("CLIENT.query(f'SELECT {v}')", "from google.cloud import bigquery\n"
                                 "CLIENT = bigquery.Client()\n"), "sql:request", "google.cloud.bigquery.Client().query",
     "high"),
]

NOT_SINKS = [               # the same method names on a receiver that is not resolved: no sink
    ("query_on_a_parameter", "from flask import request\ndef f(client):\n    client.query('SELECT ' + request.args['v'])\n"),
    ("sql_on_a_parameter", "from flask import request\ndef f(spark):\n    spark.sql('SELECT ' + request.args['v'])\n"),
    ("query_on_an_unknown_import", "from flask import request\nimport mylib\ndef f():\n    c = mylib.Client()\n"
     "    c.query('SELECT ' + request.args['v'])\n"),
    ("query_on_a_name_that_only_sounds_right", "from flask import request\ndef f(bigquery_client, db, session):\n"
     "    bigquery_client.query(request.args['v'])\n    db.query(request.args['v'])\n"
     "    session.sql(request.args['v'])\n"),
    ("query_on_a_class_of_this_file", "from flask import request\nclass Client:\n    def query(self, text):\n"
     "        return text\ndef f():\n    Client().query('SELECT ' + request.args['v'])\n"),
    ("sqlalchemy_orm_query_is_not_text", "from flask import request\nfrom sqlalchemy.orm import Session\n"
     "def f():\n    Session().query(request.args['v'])\n"),
]

# ---------------------------------------------------------------------------------------------------------------
# Round two. Each conversion and each guard: (what, code that is sanitised, the same with the step undone,
# the verdict then)
# ---------------------------------------------------------------------------------------------------------------

S = Q                       # a handler holding request input in q
SANITISED = [
    # a file's name made safe, and a path's last name for a call that touches one file (not a tree, not a folder)
    ("werkzeug.utils.secure_filename", S + "    from werkzeug.utils import secure_filename\n"
     "    open(os.path.join('/srv', secure_filename(q)))\n",
     S + "    from werkzeug.utils import secure_filename\n    open(os.path.join('/srv', secure_filename(q) + q))\n",
     "path:request"),
    ("werkzeug.secure_filename", S + "    from werkzeug import secure_filename\n"
     "    open('/srv/' + secure_filename(q))\n",
     S + "    from werkzeug import secure_filename\n    open('/srv/' + secure_filename('a') + q)\n", "path:request"),
    ("os.path.basename", S + "    open(os.path.join('/srv', os.path.basename(q)))\n",
     S + "    import shutil\n    shutil.rmtree(os.path.join('/srv', os.path.basename(q)))\n", "path:request"),
    ("ntpath.basename", S + "    import ntpath\n    open(os.path.join('/srv', ntpath.basename(q)))\n",
     S + "    import ntpath\n    os.listdir(os.path.join('/srv', ntpath.basename(q)))\n", "path:request"),
    ("builtins.int", S + "    conn.execute('SELECT %s' % int(q))\n",
     S + "    int(q)\n    conn.execute('SELECT %s' % q)\n", "sql:request"),
    ("builtins.float", S + "    conn.execute('SELECT ' + str(float(q)))\n",
     S + "    float = str\n    conn.execute('SELECT ' + str(float(q)))\n", "sql:request"),
    ("builtins.bool", S + "    conn.execute('SELECT %s' % bool(q))\n",
     S + "    conn.execute('SELECT %s' % (bool(q) or q))\n", "sql:request"),
    ("uuid.UUID", S + "    import uuid\n    conn.execute(\"SELECT '%s'\" % uuid.UUID(q))\n",
     S + "    import myuuid as uuid\n    conn.execute(\"SELECT '%s'\" % uuid.UUID(q))\n", "sql:request"),
    ("decimal.Decimal", S + "    from decimal import Decimal\n    conn.execute('SELECT %s' % Decimal(q))\n",
     S + "    from decimal import Decimal\n    conn.execute('SELECT %s' % Decimal(1) + q)\n", "sql:request"),
    ("shlex.quote", S + "    os.system('ls ' + shlex.quote(q))\n",
     S + "    os.system('ls \"' + shlex.quote(q) + '\"')\n", "command:request"),
    ("shlex.join", S + "    os.system(shlex.join(['ls', q]))\n",
     S + "    os.system('sh -c ' + shlex.join(['-c', q]))\n", "command:request"),
    ("pipes.quote", S + "    import pipes\n    os.system('ls ' + pipes.quote(q))\n",
     S + "    import pipes\n    os.system('ls ' + pipes.quote(q)[1:-1])\n", "command:request"),
    ("psycopg2.sql.Identifier", S + "    from psycopg2 import sql\n"
     "    conn.execute(sql.SQL('SELECT {}').format(sql.Identifier(q)))\n",
     S + "    from psycopg2 import sql\n    conn.execute('SELECT %s' % sql.Identifier(q))\n", "sql:request"),
    ("psycopg2.sql.Literal", S + "    from psycopg2 import sql\n"
     "    conn.execute(sql.SQL('SELECT {}').format(sql.Literal(q)))\n",
     S + "    from psycopg2 import sql\n    conn.execute(sql.SQL('SELECT {}').format(sql.SQL(q)))\n", "sql:request"),
    ("psycopg.sql.Identifier", S + "    from psycopg import sql\n"
     "    conn.execute(sql.SQL('SELECT {}').format(sql.Identifier(q)))\n",
     S + "    from psycopg import sql\n    conn.execute(sql.SQL('SELECT ' + q).format(sql.Identifier('a')))\n",
     "sql:request"),
    ("psycopg.sql.Literal", S + "    from psycopg import sql\n"
     "    conn.execute(sql.SQL('SELECT {}').format(sql.Literal(q)))\n",
     S + "    from psycopg import sql\n    conn.execute(str(sql.Literal(q)))\n", "sql:request"),
    ("isdigit", S + "    if not q.isdigit():\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     S + "    if not q.isdigit():\n        print('bad')\n    conn.execute('SELECT ' + q)\n", "sql:request"),
    ("isdecimal", S + "    if q.isdecimal():\n        conn.execute('SELECT ' + q)\n",
     S + "    if q.isdecimal():\n        pass\n    conn.execute('SELECT ' + q)\n", "sql:request"),
    ("isnumeric", S + "    if not q.isnumeric():\n        return 'no'\n    conn.execute('SELECT ' + q)\n",
     S + "    if not request.args['z'].isnumeric():\n        return 'no'\n    conn.execute('SELECT ' + q)\n",
     "sql:request"),
    ("isalnum", S + "    if not q.isalnum():\n        raise ValueError(q)\n    os.system('ls ' + q)\n",
     S + "    if not q.isalnum():\n        raise ValueError(q)\n    eval(q)\n", "code:request"),
    ("isalpha", S + "    if not q.isalpha():\n        abort(400)\n    os.system('ls ' + q)\n",
     S + "    os.system('ls ' + q)\n    if not q.isalpha():\n        abort(400)\n", "command:request"),
    ("letters by pattern", S + "    import re\n    if not re.fullmatch('[A-Za-z]+', q):\n        abort(400)\n"
     "    conn.execute('SELECT ' + q)\n",
     S + "    import re\n    if not re.match('[A-Za-z]+', q):\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     "sql:request"),
    ("membership", S + "    if q not in ('name', 'age'):\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     S + "    allowed = request.args.getlist('ok')\n    if q not in allowed:\n        abort(400)\n"
         "    conn.execute('SELECT ' + q)\n", "sql:request"),
    ("equality", S + "    if q != 'name':\n        abort(400)\n    conn.execute('SELECT ' + q)\n",
     S + "    if q != request.args['z']:\n        abort(400)\n    conn.execute('SELECT ' + q)\n", "sql:request"),
    ("isinstance", S + "    v = request.get_json()['n']\n    if not isinstance(v, int):\n        abort(400)\n"
     "    conn.execute('SELECT %s' % v)\n",
     S + "    v = request.get_json()['n']\n    if not isinstance(v, str):\n        abort(400)\n"
         "    conn.execute('SELECT %s' % v)\n", "sql:request"),
    ("fullmatch", S + "    import re\n    if not re.fullmatch(r'[a-z_]+', q):\n        abort(400)\n"
     "    conn.execute('SELECT ' + q)\n",
     S + "    import re\n    if not re.match(r'[a-z_]+', q):\n        abort(400)\n"
         "    conn.execute('SELECT ' + q)\n", "sql:request"),
    ("fullmatch alphabet", S + "    import re\n    if not re.fullmatch(r'[0-9]{1,4}', q):\n        abort(400)\n"
     "    os.system('head -n ' + q + ' notes.txt')\n",
     S + "    import re\n    if not re.fullmatch(r'[0-9; ]+', q):\n        abort(400)\n"
         "    os.system('head -n ' + q + ' notes.txt')\n", "command:request"),
    ("route converter", QH + "@app.route('/u/<int:n>')\ndef u(n):\n    conn.execute('SELECT %s' % n)\n",
     QH + "@app.route('/u/<path:n>')\ndef u(n):\n    conn.execute('SELECT %s' % n)\n", "sql:request"),
    ("number format", S + "    conn.execute('SELECT %d' % q)\n    conn.execute('SELECT {:d}'.format(q))\n",
     S + "    conn.execute('SELECT %s' % q)\n    conn.execute('SELECT {:>8}'.format(q))\n",
     "sql:request,sql:request"),
    ("len", S + "    conn.execute('SELECT %s' % len(q))\n",
     S + "    len = max\n    conn.execute('SELECT %s' % len(q))\n", "sql:request"),
    ("table lookup", QH + "COLS = {'n': 'name'}\n@app.route('/h')\ndef h():\n"
     "    conn.execute('SELECT ' + COLS[request.args['c']])\n",
     QH + "COLS = {'n': 'name'}\n@app.route('/h')\ndef h():\n"
          "    conn.execute('SELECT ' + COLS.get(request.args['c'], request.args['c']))\n", "sql:request"),
    ("every element checked", S + "    parts = q.split(',')\n    for p in parts:\n        if not p.isdigit():\n"
     "            abort(400)\n    conn.execute('SELECT ' + ','.join(parts))\n",
     S + "    parts = q.split(',')\n    for p in parts:\n        if not p.isdigit():\n"
         "            print(p)\n    conn.execute('SELECT ' + ','.join(parts))\n", "sql:request"),
    # (joined by commas, which a shell reads as part of a word; by blanks, the request would choose
    # how many words the program is given)
    ("every element checked for letters", S + "    parts = q.split(',')\n    for p in parts:\n"
     "        if not p.isalnum():\n            abort(400)\n    os.system('ls ' + ','.join(parts))\n",
     S + "    parts = q.split(',')\n    for p in parts:\n        if not p.isalnum():\n"
         "            abort(400)\n    eval(','.join(parts))\n", "code:request"),
]


def _name(prefix, name):
    return "test_%s_%s" % (prefix, "".join(ch if ch.isalnum() else "_" for ch in name))


class Pairs(unittest.TestCase):
    """Each request case, and its twin with one thing changed so the claim is not provable."""


def _pair(code, twin, twin_expect):
    def test(self):
        first = got(code)
        self.assertIn("request", first, code)
        self.assertNotIn("not analysed", first)
        second = got(twin)
        self.assertEqual(second, twin_expect, twin)
        self.assertNotIn("request", second)
        # the twin changes a verdict; it does not make a sink appear or vanish
        self.assertEqual([p.split(":")[0] for p in first.split(",")], [p.split(":")[0] for p in second.split(",")])
        for s in sinks(code):
            self.assertTrue(s.trace)
            self.assertEqual(s.trace[-1][0], s.line)
            self.assertLessEqual(len(s.trace), 12)
    return test


def _needs(code, test):
    """Skip a case written with a match statement where Python cannot parse one."""
    if "    match " in code or "\nmatch " in code:
        return unittest.skipIf(sys.version_info < (3, 10), "match needs Python 3.10")(test)
    return test


for _n, _code, _twin, _expect in PAIRS:
    assert not hasattr(Pairs, _name("pair", _n)), _n
    setattr(Pairs, _name("pair", _n), _needs(_code + _twin, _pair(_code, _twin, _expect)))


class Sinks(unittest.TestCase):
    """Every sink in the tables: found, named, and given a confidence."""


def _sink(code, expect, callee, conf):
    def test(self):
        self.assertEqual(got(code), expect, code)
        first = sinks(code)[0]
        self.assertEqual((first.callee, first.confidence), (callee, conf))
    return test


for _n, _code, _expect, _callee, _conf in SINKS:
    assert not hasattr(Sinks, _name("sink", _n)), _n
    setattr(Sinks, _name("sink", _n), _sink(_code, _expect, _callee, _conf))


class Cases(unittest.TestCase):
    """Fixed, bound and unknown: what is proved and what breaks the proof."""


def _case(code, expect):
    def test(self):
        self.assertEqual(got(code), expect, code)
    return test


for _n, _code, _expect in CASES:
    assert not hasattr(Cases, _name("case", _n)), _n
    setattr(Cases, _name("case", _n), _needs(_code, _case(_code, _expect)))


class Probes(unittest.TestCase):
    """Code that once got a "fixed" or a "bound" it had not earned, and a twin that keeps its proof."""


def _probe(code, expect, twin, twin_expect):
    def test(self):
        first = got(code)
        self.assertEqual(first, expect, code)
        for part in first.split(","):
            self.assertIn(part.split(":")[1], ("request", "unknown"), code)
        second = got(twin)
        self.assertEqual(second, twin_expect, twin)
        # the engine has not simply given up: without the write or the alias the proof is still made
        self.assertTrue(any(part.split(":")[1] in ("fixed", "bound") for part in second.split(",")), twin)
    return test


for _n, _code, _expect, _twin, _twin_expect in PROBES:
    assert not hasattr(Probes, _name("probe", _n)), _n
    setattr(Probes, _name("probe", _n), _probe(_code, _expect, _twin, _twin_expect))


class More(unittest.TestCase):
    """Round two: containers, names, fields, helpers, guards over collections, shell quoting, command lists."""


for _n, _code, _expect in MORE:
    assert not hasattr(More, _name("more", _n)), _n
    setattr(More, _name("more", _n), _case(_code, _expect))


class Callers(unittest.TestCase):
    """A parameter judged over every call of its function in the file: said with confidence "medium", and not
    said at all when the function can be reached some other way."""


def _caller(code, expect, conf):
    def test(self):
        self.assertEqual(got(code), expect, code)
        first = sinks(code)[0]
        self.assertEqual(first.confidence, conf, code)
        if conf == "medium":
            self.assertIn(first.verdict, ("fixed", "bound", "sanitised"))
    return test


for _n, _code, _expect, _conf in CALLERS:
    assert not hasattr(Callers, _name("callers", _n)), _n
    setattr(Callers, _name("callers", _n), _caller(_code, _expect, _conf))


class Sanitised(unittest.TestCase):
    """Each conversion and each guard gives "sanitised", and does not once the step is undone."""

    def test_the_trace_names_the_step(self):
        s, = sinks(Q + "    n = int(q)\n    conn.execute('SELECT %s' % n)\n")
        self.assertEqual((s.verdict, [ln for ln, _ in s.trace]), ("sanitised", [7, 8, 9]))
        self.assertEqual(s.trace[1][1], "n = int(q)")
        s, = sinks(Q + "    if q not in ('a', 'b'):\n        abort(400)\n    conn.execute('SELECT ' + q)\n")
        self.assertEqual((s.verdict, [ln for ln, _ in s.trace]), ("sanitised", [7, 8, 10]))

    def test_every_listed_conversion_and_guard_method_has_a_case(self):
        have = set(row[0] for row in SANITISED)
        for ref in jh_flow.SANITISERS:
            self.assertIn(ref, have)
        for method in jh_flow.GUARD_METHODS:
            self.assertIn(method, have)


def _sanitised(code, twin, twin_expect):
    kinds = jh_flow.ALL if twin_expect.startswith("path:") else None     # (a path sink only where asked for)

    def test(self):
        first = got(code, kinds)
        self.assertEqual(set(part.split(":")[1] for part in first.split(",")), {"sanitised"}, code)
        for s in sinks(code, kinds):
            self.assertTrue(s.trace, code)
            self.assertEqual(s.trace[-1][0], s.line)
        second = got(twin, kinds)
        self.assertEqual(second, twin_expect, twin)
        self.assertNotIn("sanitised", second, twin)
        self.assertNotIn("fixed", second, twin)
        self.assertNotIn("bound", second, twin)
    return test


for _n, _code, _twin, _expect in SANITISED:
    assert not hasattr(Sanitised, _name("sanitised", _n)), _n
    setattr(Sanitised, _name("sanitised", _n), _sanitised(_code, _twin, _expect))


def builds(code):
    res = analyse_python(code)
    assert res.analysed, res.reason
    return res.builds


class Builds(unittest.TestCase):
    """A verdict for the place where text is built."""

    def test_fields(self):
        code = B + "    s = ('SELECT * FROM ' +\n         q)\n"
        b, = builds(code)
        self.assertEqual((b.line, b.col, b.end_line, b.verdict, b.confidence), (9, 9, 10, "request", "high"))
        self.assertEqual([ln for ln, _ in b.trace], [6, 9])
        self.assertTrue(all(len(text) <= 120 for _ln, text in b.trace))

    def test_verdicts_are_the_four(self):
        seen = set()
        for _n, code, _e, _s in BUILDS:
            for b in builds(code):
                seen.add(b.verdict)
                self.assertIn(b.confidence, ("high", "medium"))
        self.assertEqual(seen, {"request", "sanitised", "fixed", "unknown"})        # "bound" is not for a build

    def test_builds_come_in_source_order_one_per_expression(self):
        code = B + "    for i in range(3):\n        a = 'x' + q\n    b = f'{t}y'\n"
        self.assertEqual([(b.line, b.verdict) for b in builds(code)], [(10, "request"), (11, "fixed")])

    def test_a_build_that_rests_on_callers_says_so(self):
        code = "def where(c):\n    return 'WHERE a = ' + c\ndef h():\n    s = where('1')\n"
        b, = builds(code)
        self.assertEqual((b.verdict, b.confidence), ("fixed", "medium"))

    def test_nothing_is_built_when_the_file_is_refused(self):
        self.assertEqual(analyse_python("def f(:\n").builds, [])

    def test_a_build_costs_no_second_reading(self):
        text = generated("chain", 100)
        with mock.patch.object(jh_flow, "MAX_WORK", jh_flow.MAX_WORK):
            res = analyse_python(text)
        self.assertTrue(res.analysed, res.reason)
        self.assertGreater(len(res.builds), 100)
        self.assertEqual(set(b.verdict for b in res.builds), {"request"})


def _build(code, expect, sink_expect):
    def test(self):
        self.assertEqual(",".join(b.verdict for b in builds(code)), expect, code)
        self.assertEqual(got(code), sink_expect, code)
        if sink_expect and "," not in expect and "," not in sink_expect:
            self.assertEqual(expect, sink_expect.split(":")[1])     # nothing happens in between: they agree
    return test


for _n, _code, _expect, _sink_expect in BUILDS:
    assert not hasattr(Builds, _name("build", _n)), _n
    setattr(Builds, _name("build", _n), _build(_code, _expect, _sink_expect))


class MoreSinks(unittest.TestCase):
    """`.query(` and `.sql(` are sinks on a receiver whose import is in sight, and on nothing else."""


for _n, _code, _expect, _callee, _conf in MORE_SINKS:
    assert not hasattr(MoreSinks, _name("sink", _n)), _n
    setattr(MoreSinks, _name("sink", _n), _sink(_code, _expect, _callee, _conf))
for _n, _code in NOT_SINKS:
    assert not hasattr(MoreSinks, _name("not_a_sink", _n)), _n
    setattr(MoreSinks, _name("not_a_sink", _n), _case(_code, ""))


class ShellText(unittest.TestCase):
    """What fixed text does to a reader of shell text, start state by start state."""

    def ends(self, text, start=0):
        return jh_flow.shell_ctx(text)[0][start]

    def test_plain_text_leaves_a_plain_reader_plain(self):
        # 11: plain words, past the one that names the program
        for text in ("ls -la ", "grep -c ", "echo 'a b' ", 'echo "a b" ', "a#b ", "echo \\' ", "cd /tmp && ls ",
                     "sh -c 'echo $0' ", "wc -c "):
            self.assertEqual(self.ends(text), 11, text)
        self.assertEqual(self.ends("python3 tool.py "), 9)      # the arguments of a script: words all the same

    def test_where_the_name_of_the_program_is_still_to_come(self):
        for text in ("", " ", "cd /tmp && ", "ls; ", "ls | ", "sudo ", "env LANG=C ", "LANG=C ", "ls\n", "( "):
            self.assertEqual(self.ends(text), 0, text)
        for text in ("ls ", "sudo ls ", "LANG=C ls ", "x", "'a b' "):
            self.assertEqual(self.ends(text), 11, text)

    def test_open_quotes_and_comments(self):
        self.assertEqual(self.ends("echo 'it is "), 1)
        self.assertEqual(self.ends('echo "it is '), 2)
        self.assertEqual(self.ends("ls # note "), 3)
        self.assertEqual(self.ends("ls # note\nls "), 11)
        self.assertEqual(self.ends("ls # note\n"), 0)
        self.assertEqual(self.ends("x' ", 1), 11)
        self.assertEqual(self.ends('x" ', 2), 11)

    def test_code_words_and_second_readers(self):
        for text in ("sh -c ", "bash -lc ", "/bin/sh -ec ", "python3 -c ", "perl -e ", "awk ", "sudo sh -c "):
            self.assertEqual(self.ends(text), 4, text)
        for text in ("eval ", "ssh host ", "ssh host cat ", "watch "):
            self.assertEqual(self.ends(text), 5, text)

    def test_what_is_not_modelled_is_lost(self):
        for text in ("echo `ls ", "cat <<EOF\n", "echo $", "ls \\"):
            self.assertEqual(self.ends(text), 6, text)
        self.assertIsNone(jh_flow.shell_ctx("x" * (jh_flow.SHELL_TEXT_MAX + 1)))

    def test_a_quoted_word_holds_only_in_plain_state(self):
        q = jh_flow.CTX_QUOTED
        for text, need in (("ls ", 0), ("echo 'a ", 2), ('echo "a ', 2), ("ls # ", 2), ("sh -c ", 2), ("eval ", 2),
                           ("echo `ls ", 1), ("bash run.sh ", 0)):
            self.assertEqual(jh_flow.ctx_then(jh_flow.shell_ctx(text), q)[1][0], need, text)

    def test_text_is_read_for_its_state_only_in_a_file_that_quotes(self):
        code = "import os\ndef f(a):\n    os.system('echo \"' + a + '\"')\n"
        self.assertEqual(got(code), "command:unknown")
        self.assertEqual(got("import shlex\n" + code), "command:unknown")


class RoundSixPython(unittest.TestCase):
    """The Python side of causes found in the JS review and on real code (each a case and its control)."""

    def verdicts(self, body, head=""):
        r = analyse_python(FLASK + head + "@app.route('/h')\ndef h():\n" + body)
        self.assertTrue(r.analysed, r.reason)
        return [s.verdict for s in r.sinks]

    def test_a_database_shell_runs_its_argument_as_sql(self):       # q09
        q = "    q = \"SELECT * FROM t WHERE a = '%s'\" % request.args['a']\n"
        self.assertEqual(self.verdicts(q + "    subprocess.run(['psql', '-At', '-c', q])\n"), ["request"])
        self.assertEqual(self.verdicts(q + "    subprocess.run(['sqlite3', 'x.db', q])\n"), ["request"])
        self.assertEqual(self.verdicts("    subprocess.run(['psql', '-c', 'SELECT 1'])\n"), ["bound"])
        self.assertEqual(self.verdicts("    subprocess.run(['psql', '-U', request.args['u'], '-c', 'SELECT 1'])\n"),
                         ["bound"])

    def test_what_another_service_sends_back_is_not_request_input(self):     # q01
        body = "    r = requests.post('https://x.test', json={'p': request.args['x']}).json()\n"
        self.assertEqual(self.verdicts(body + "    eval(r['out'])\n", "import requests\n"), ["unknown"])
        self.assertEqual(self.verdicts(body + "    eval(request.args['x'])\n", "import requests\n"), ["request"])

    def test_a_key_found_in_a_fixed_table_is_one_of_its_keys(self):        # q06
        head = "T = {'a': {'b': 'main'}, 'c': {'b': 'v2'}}\n"
        found = "    k = request.args['k']\n    t = T.get(k)\n    if not t:\n        abort(404)\n"
        self.assertEqual(self.verdicts(found + "    os.system('git clone ' + k)\n", head), ["sanitised"])
        self.assertEqual(self.verdicts("    k = request.args['k']\n    t = T.get(k)\n"
                                       "    os.system('git clone ' + k)\n", head), ["request"])

    def test_a_function_of_another_file_of_the_package_is_not_known(self):   # J-032
        self.assertEqual(self.verdicts("    os.system('ls ' + clean(request.args['x']))\n",
                                       "from .util import clean\n"), ["unknown"])
        self.assertEqual(self.verdicts("    os.system('ls ' + clean(request.args['x']))\n",
                                       "from shlex import quote as clean\n"), ["sanitised"])

    def test_a_check_of_a_list_of_words_is_not_a_proof(self):             # q07
        body = "    ids = request.args['ids']\n    if not re.fullmatch(r'[0-9,]+', ids):\n        abort(400)\n"
        self.assertEqual(self.verdicts(body + "    os.system('ls ' + ids)\n", "import re\n"), ["unknown"])
        body = "    ids = request.args['ids']\n    if not re.fullmatch(r'[0-9]+', ids):\n        abort(400)\n"
        self.assertEqual(self.verdicts(body + "    os.system('ls ' + ids)\n", "import re\n"), ["sanitised"])

    def test_why_on_python(self):
        r = analyse_python("import subprocess\nfrom helpers import make\ndef run(cmd):\n"
                           "    subprocess.run(cmd + make(), shell=True)\n")
        s, = r.sinks
        self.assertEqual((s.verdict, s.why), ("unknown", "mixed"))
        self.assertEqual(sorted(e["why"] for e in s.because), ["import", "parameter"])
        self.assertTrue([e for e in s.because if e["why"] == "parameter"][0]["exported"])   # a module's top level


FH = "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
RUND = "def run(ctx):\n    os.system(ctx['cmd'])\n"
RUNA = "def run(ctx):\n    os.system(ctx.cmd)\n"
DC = "from dataclasses import dataclass\n@dataclass\nclass C:\n    cmd: str\n    t: str\n"


def route(body, path="/x", name="h"):
    return "@app.route('%s')\ndef %s():\n" % (path, name) + "".join("    " + x + "\n" for x in body.split("\n"))


class FieldsOfObjectsPython(unittest.TestCase):
    """Round seven on Python: a read of a constant key or attribute of a parameter is what the caller's object
    holds there, where that is known; a module-level dict written by one view is read key by key in another.
    Each clean case has a twin with one change that puts request input in the field read."""

    CASES = [
        ("dict literal", RUND + route("run({'cmd': 'ls', 't': request.args['t']})"), "command:fixed"),
        ("dict literal twin", RUND + route("run({'cmd': request.args['t'], 't': 'x'})"), "command:request"),
        ("dict()", RUND + route("run(dict(cmd='ls', t=request.args['t']))"), "command:fixed"),
        ("dict() twin", RUND + route("run(dict(cmd=request.args['t']))"), "command:request"),
        ("stored before the call", RUND + route("c = {'cmd': 'ls'}\nc['t'] = request.args['t']\nrun(c)"),
         "command:fixed"),
        ("stored before the call twin", RUND + route("c = {'cmd': 'ls'}\nc['cmd'] = request.args['t']\nrun(c)"),
         "command:request"),
        ("** of an env dict", "BASE = {'cmd': os.environ['CMD']}\n" + RUND
         + route("run({**BASE, 't': request.args['t']})"), "command:unknown"),
        ("** twin", "BASE = {'cmd': os.environ['CMD']}\n" + RUND + route("run({**BASE, 'cmd': request.args['t']})"),
         "command:request"),
        ("** of a fixed dict", "BASE = {'cmd': 'ls'}\n" + RUND + route("run({**BASE, 't': request.args['t']})"),
         "command:fixed"),
        ("** of a fixed dict twin", "BASE = {'t': 'x'}\n" + RUND + route("run({**BASE, 'cmd': request.args['t']})"),
         "command:request"),
        ("request input ** after", RUND + route("run({'cmd': 'ls', **request.args})"), "command:request"),
        ("**kwargs", "def run(**kw):\n    os.system(kw['cmd'])\n" + route("run(cmd='ls', t=request.args['t'])"),
         "command:fixed"),
        ("**kwargs twin", "def run(**kw):\n    os.system(kw['cmd'])\n" + route("run(cmd=request.args['t'])"),
         "command:request"),
        ("**kwargs, the key not handed", "def run(**kw):\n    os.system(kw['cmd'])\n"
         + route("run(t=request.args['t'])"), "command:unknown"),
        ("dataclass by keyword", DC + RUNA + route("run(C(cmd='ls', t=request.args['t']))"), "command:fixed"),
        ("dataclass by keyword twin", DC + RUNA + route("run(C(cmd=request.args['t'], t='x'))"), "command:request"),
        ("tuple by position", "def run(ctx):\n    os.system(ctx[0])\n" + route("run(('ls', request.args['t']))"),
         "command:fixed"),
        ("tuple by position twin", "def run(ctx):\n    os.system(ctx[0])\n"
         + route("run((request.args['t'], 'x'))"), "command:request"),
        ("two deep", "def run(ctx):\n    os.system(ctx['opts']['cmd'])\n"
         + route("run({'opts': {'cmd': 'ls'}, 't': request.args['t']})"), "command:fixed"),
        ("two deep twin", "def run(ctx):\n    os.system(ctx['opts']['cmd'])\n"
         + route("run({'opts': {'cmd': request.args['t']}})"), "command:request"),
        ("handed on whole", "def inner(p):\n    os.system(p['cmd'])\ndef run(ctx):\n    inner(ctx)\n"
         + route("run({'cmd': 'ls', 't': request.args['t']})"), "command:fixed"),
        ("handed on whole twin", "def inner(p):\n    os.system(p['cmd'])\ndef run(ctx):\n    inner(ctx)\n"
         + route("run({'cmd': request.args['t']})"), "command:request"),
        ("handed on a field", "def inner(p):\n    os.system(p['cmd'])\ndef run(ctx):\n    inner(ctx['opts'])\n"
         + route("run({'opts': {'cmd': 'ls'}, 't': request.args['t']})"), "command:fixed"),
        ("handed on a field twin", "def inner(p):\n    os.system(p['cmd'])\ndef run(ctx):\n"
         "    inner(ctx['opts'])\n" + route("run({'opts': {'cmd': request.args['t']}})"), "command:request"),
        ("another name in the callee", "def run(ctx):\n    o = ctx\n    os.system(o['cmd'])\n"
         + route("run({'cmd': 'ls', 't': request.args['t']})"), "command:fixed"),
        ("another name in the callee twin", "def run(ctx):\n    o = ctx\n    os.system(o['cmd'])\n"
         + route("run({'cmd': request.args['t'], 't': 'x'})"), "command:request"),
        ("unpacked", "def run(ctx):\n    cmd, t = ctx\n    os.system(cmd)\n" + route("run(('ls', request.args['t']))"),
         "command:fixed"),
        ("unpacked twin", "def run(ctx):\n    cmd, t = ctx\n    os.system(cmd)\n" + route("run((request.args['t'], 'x'))"),
         "command:request"),
        ("a method's parameter", "class R:\n    def go(self, ctx):\n        os.system(ctx['cmd'])\n"
         + route("R().go({'cmd': 'ls', 't': request.args['t']})"), "command:fixed"),
        ("a method's parameter twin", "class R:\n    def go(self, ctx):\n        os.system(ctx['cmd'])\n"
         + route("R().go({'cmd': request.args['t']})"), "command:request"),
        ("a computed key read stays whole", "def run(ctx, k):\n    os.system(ctx[k])\n"
         + route("run({'cmd': 'ls', 't': request.args['t']}, 'cmd')"), "command:request"),
        # what changes the object
        ("written in a loop", RUND + route(
            "c = {'cmd': 'ls'}\nfor x in request.args.getlist('x'):\n    c['cmd'] = x\nrun(c)"), "command:request"),
        ("written through another name", RUND + route(
            "c = {'cmd': 'ls', 't': request.args['t']}\nd = c\nd['cmd'] = request.args['t']\nrun(c)"),
         "command:request"),
        ("a key deleted", RUND + route("c = {'cmd': 'ls', 't': request.args['t']}\ndel c['t']\nrun(c)"),
         "command:unknown"),
        ("update with request input", RUND + route("c = {'cmd': 'ls'}\nc.update({'cmd': request.args['t']})\nrun(c)"),
         "command:request"),
        ("the callee writes the key", "def run(ctx, v):\n    ctx['cmd'] = v\n    os.system(ctx['cmd'])\n"
         + route("run({'cmd': 'ls'}, request.args['t'])"), "command:request"),
        ("a helper of the callee writes the key", "def put(o, v):\n    o['cmd'] = v\n"
         "def run(ctx, v):\n    put(ctx, v)\n    os.system(ctx['cmd'])\n"
         + route("run({'cmd': 'ls'}, request.args['t'])"), "command:request"),
        ("a helper writes, the dict is read whole", "def put(o, v):\n    o['cmd'] = v\n"
         "def run(ctx, v):\n    put(ctx, v)\n    os.system(' '.join(ctx.values()))\n"
         + route("run({'cmd': 'ls'}, request.args['t'])"), "command:request"),
        ("a helper appends to a list read whole", "def add(a, v):\n    a.append(v)\n"
         "def run(args, v):\n    add(args, v)\n    os.system(' '.join(args))\n"
         + route("run(['ls'], request.args['t'])"), "command:request"),
        ("the callee hands it to an unknown function", "def run(ctx, v):\n    foo(ctx, v)\n"
         "    os.system(ctx['cmd'])\n" + route("run({'cmd': 'ls'}, request.args['t'])"), "command:unknown"),
        ("a method run on it as its object", "class K:\n    def put(self, v):\n        self.cmd = v\n"
         "def run(ctx, v):\n    K.put(ctx, v)\n    os.system(ctx['cmd'])\n"
         + route("run({'cmd': 'ls'}, request.args['t'])"), "command:unknown"),
        ("a function handed as a value writes it", "def each(o, f):\n    f(o)\n"
         "def run(ctx, v):\n    def w(x):\n        x['cmd'] = v\n    each(ctx, w)\n    os.system(ctx['cmd'])\n"
         + route("run({'cmd': 'ls'}, request.args['t'])"), "command:unknown"),
        # code that runs on a read
        ("__getattr__", "class G:\n    def __init__(self):\n        self.t = request.args['t']\n"
         "    def __getattr__(self, k):\n        return self.t\n" + RUNA + route("run(G())"), "command:unknown"),
        ("a property", "class G:\n    def __init__(self, t):\n        self.t = t\n    @property\n"
         "    def cmd(self):\n        return self.t\n" + RUNA + route("run(G(request.args['t']))"), "command:request"),
        ("a dict that computes its items", "class D(dict):\n    def __getitem__(self, k):\n"
         "        return request.args['t']\n" + RUND + route("run(D(cmd='ls'))"), "command:unknown"),
        ("a dataclass that rewrites a field", "from dataclasses import dataclass\n@dataclass\nclass C:\n"
         "    cmd: str\n    t: str\n    def __post_init__(self):\n        self.cmd = self.t\n"
         + RUNA + route("run(C(cmd='ls', t=request.args['t']))"), "command:request"),
        # classes
        ("inherited constructor twin", "class A:\n    def __init__(self, o):\n        self.cmd = o['cmd']\n"
         "class B(A):\n    def go(self):\n        os.system(self.cmd)\n"
         + route("B({'cmd': request.args['t']}).go()"), "command:request"),
        ("`self.x` read in a method twin", "class R:\n    def __init__(self, ctx):\n        self.ctx = ctx\n"
         "    def go(self):\n        os.system(self.ctx['cmd'])\n" + route("R({'cmd': request.args['t']}).go()"),
         "command:request"),
        # a module-level dict written by another view
        ("shared: another key written", "STATE = {'a': None, 'b': None}\n"
         + route("STATE['a'] = request.args['a']", "/x", "h1") + route("os.system('ls ' + STATE['b'])", "/y", "h2"),
         "command:unknown"),
        ("shared: the key read written", "STATE = {'a': None, 'b': None}\n"
         + route("STATE['b'] = request.args['a']", "/x", "h1") + route("os.system('ls ' + STATE['b'])", "/y", "h2"),
         "command:request"),
        ("shared: another nested key written", "STATE = {'next': {'id': None}, 'confirm': {'order': None}}\n"
         + route("STATE['confirm']['order'] = request.args['a']", "/x", "h1")
         + route("os.system('ls ' + STATE['next']['id'])", "/y", "h2"), "command:unknown"),
        ("shared: the nested key read written", "STATE = {'next': {'id': None}, 'confirm': {'order': None}}\n"
         + route("STATE['confirm']['order'] = request.args['a']", "/x", "h1")
         + route("os.system('ls ' + STATE['confirm']['order'])", "/y", "h2"), "command:request"),
        ("shared: written through another name", "STATE = {'a': None, 'b': None}\n"
         + route("s = STATE\ns['b'] = request.args['a']", "/x", "h1")
         + route("os.system('ls ' + STATE['b'])", "/y", "h2"), "command:request"),
        ("shared: a computed key written", "STATE = {'a': None, 'b': None}\n"
         + route("STATE[request.args['k']] = request.args['a']", "/x", "h1")
         + route("os.system('ls ' + STATE['b'])", "/y", "h2"), "command:request"),
        ("shared: handed to an unknown function", "STATE = {'a': None, 'b': None}\n"
         + route("STATE['a'] = request.args['a']\nfoo(STATE)", "/x", "h1")
         + route("os.system('ls ' + STATE['b'])", "/y", "h2"), "command:request"),
        ("shared: updated from the request", "STATE = {'a': None, 'b': None}\n"
         + route("STATE.update(request.args)", "/x", "h1") + route("os.system('ls ' + STATE['b'])", "/y", "h2"),
         "command:request"),
        ("shared: each key written in a loop", "STATE = {'a': None, 'b': None}\n"
         + route("for k in STATE:\n    STATE[k] = request.args['a']", "/x", "h1")
         + route("os.system('ls ' + STATE['b'])", "/y", "h2"), "command:request"),
        ("shared: held in another container", "STATE = {'a': None, 'b': None}\nHOLD = {'s': STATE}\n"
         + route("HOLD['s']['b'] = request.args['a']", "/x", "h1")
         + route("os.system('ls ' + STATE['b'])", "/y", "h2"), "command:request"),
    ]

    def test_cases(self):
        for name, code, want in self.CASES:
            self.assertEqual(got(FH + code), want, name)

    def test_never_clean_where_code_may_run_or_change_it_unseen(self):
        risky = [name for name, code, want in self.CASES
                 if name.startswith(("a helper", "the callee", "a method run", "a function handed", "__getattr__",
                                     "a property", "a dict that", "a dataclass that"))]
        self.assertGreaterEqual(len(risky), 10)
        for name, code, want in self.CASES:
            if name in risky:
                for s in sinks(FH + code):
                    self.assertNotIn(s.verdict, ("fixed", "bound", "sanitised"), name)


class Shape(unittest.TestCase):
    """What a result holds."""

    CODE = (FLASK + "@app.route('/h')\ndef h():\n    q = request.args['q']\n    a = q.strip()\n"
            "    sql = 'SELECT * FROM t WHERE a = ' + a\n    conn.execute(\n        sql\n    )\n")

    def test_sink_fields(self):
        s, = sinks(self.CODE)
        self.assertEqual((s.kind, s.verdict, s.confidence, s.callee),
                         ("sql", "request", "high", "sqlite3.connect().execute"))
        self.assertEqual((s.line, s.col, s.end_line), (10, 4, 12))

    def test_trace_runs_from_the_source_to_the_sink(self):
        s, = sinks(self.CODE)
        self.assertEqual([ln for ln, _ in s.trace], [7, 8, 9, 10])
        self.assertEqual(s.trace[0][1], "q = request.args['q']")
        self.assertEqual(s.trace[-1][1], "conn.execute(")

    def test_trace_through_a_helper_names_the_call(self):
        code = (FLASK + "def run(sql):\n    conn.execute(sql)\n@app.route('/h')\ndef h():\n"
                "    q = request.args['q']\n    run('SELECT ' + q)\n")
        s, = sinks(code)
        self.assertEqual(s.verdict, "request")
        self.assertEqual([ln for ln, _ in s.trace], [9, 10, 5, 6])

    def test_trace_is_at_most_twelve_steps_of_bounded_text(self):
        body = "".join("    v%d = v%d + '%s'\n" % (i + 1, i, "x" * 300) for i in range(60))
        code = FLASK + "@app.route('/h')\ndef h():\n    v0 = request.args['q']\n" + body + "    conn.execute(v60)\n"
        s, = sinks(code)
        self.assertEqual(s.verdict, "request")
        self.assertEqual(len(s.trace), 12)
        self.assertEqual(s.trace[0][0], 7)
        self.assertEqual(s.trace[-1][0], s.line)
        self.assertTrue(all(len(text) <= 120 for _ln, text in s.trace))

    def test_a_verdict_other_than_request_has_the_sink_line_only(self):
        s, = sinks("import os\nos.system('ls')\n")
        self.assertEqual(s.trace, [(2, "os.system('ls')")])

    def test_sinks_come_in_source_order(self):
        code = "import os\ndef b():\n    os.system('b')\ndef a():\n    os.system('a'); eval('1')\n"
        self.assertEqual([(s.line, s.kind) for s in sinks(code)], [(3, "command"), (5, "command"), (5, "code")])

    def test_one_sink_per_call_whatever_the_loop_does(self):
        code = "import os\ndef f(xs):\n    c = 'ls'\n    for x in xs:\n        os.system(c)\n        c = c + x\n"
        s, = sinks(code)
        self.assertEqual(s.verdict, "unknown")      # fixed on the first pass, not on the second

    def test_verdicts_are_the_five(self):
        for _n, code, _e, _c, _f in SINKS:
            for s in sinks(code):
                self.assertIn(s.verdict, ("request", "sanitised", "fixed", "bound", "unknown"))
                self.assertIn(s.kind, ("sql", "command", "code"))
                self.assertIn(s.confidence, ("high", "medium"))

    def test_as_dict_is_json(self):
        d = analyse_python(self.CODE).as_dict()
        self.assertEqual(json.loads(json.dumps(d)), json.loads(json.dumps(d)))
        self.assertEqual(sorted(d), ["analysed", "builds", "passes", "reason", "settled", "sinks", "unread"])
        self.assertEqual(d["unread"], 0)
        self.assertIs(d["settled"], True)
        self.assertGreaterEqual(d["passes"], 1)
        # (columns of the call and of the text argument; "why" and "because" only on a verdict of unknown)
        self.assertEqual(sorted(d["sinks"][0]),
                         ["callee", "col", "confidence", "end_col", "end_line", "kind", "line", "text_col",
                          "text_end_col", "text_end_line", "text_line", "trace", "verdict"])
        self.assertEqual(sorted(d["builds"][0]),
                         ["col", "confidence", "end_col", "end_line", "line", "trace", "verdict"])

    def test_tables_are_data(self):
        for kinds in jh_flow.SANITISERS.values():
            self.assertTrue(kinds <= jh_flow.ALL | jh_flowcore.BASENAME)      # (a last name: a mark, see BASENAME)
        for spec in list(jh_flow.SINK_FUNCS.values()) + list(jh_flow.SINK_METHODS.values()):
            self.assertIn(spec["kind"], jh_flow.KINDS)
        for attrs in jh_flow.SOURCE_ATTRS.values():
            self.assertIsInstance(attrs, frozenset)
        self.assertNotIn("event", str(sorted(jh_flow.SOURCE_ATTRS)))


class Syntax(unittest.TestCase):
    """Newer syntax is read when the running Python has it, and nothing names an ast class newer than 3.9."""

    def test_module_names_no_new_ast_class_as_an_attribute(self):
        import ast
        new = {"Match", "MatchAs", "MatchStar", "MatchMapping", "MatchValue", "MatchOr", "MatchSingleton",
               "MatchSequence", "MatchClass", "TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple",
               "TemplateStr", "Interpolation", "match_case", "pattern", "type_param"}
        for name in self.PARTS:
            with open(os.path.join(SCRIPTS, name), encoding="utf-8") as fh:
                text = fh.read()
            used = set(re.findall(r"\bast\.([A-Za-z_]+)", text))
            self.assertEqual(used & new, set(), name)
            tree = ast.parse(text)
            self.assertFalse([n for n in ast.walk(tree) if type(n).__name__ in ("Match", "TryStar", "TypeAlias")],
                             name)

    # "fixed" is a proof by allow-list: a node type the reader has no place for must end it, not slip through.

    # never made by the parser (3.12 and 3.13 also keep the legacy Ellipsis under the private name _ast_Ellipsis)
    LEGACY = {"Num", "Str", "Bytes", "NameConstant", "Ellipsis", "Index", "ExtSlice"}
    PARTS = ("jh_flow.py", "jh_pylower.py", "jh_flowcore.py", "jh_ir.py")             # the files of the reading

    def test_every_ast_node_type_has_a_place(self):
        import ast
        for name in sorted(dir(ast)):
            cls = getattr(ast, name)
            if isinstance(cls, type) and issubclass(cls, ast.AST) and not {name, cls.__name__} & self.LEGACY:
                self.assertIn(name, jh_pylower.KNOWN_NODES,
                              "ast.%s is new to jh_pylower: place it in a table" % name)

    # The fields each node type had when the reader was written (Python 3.9 to 3.14). A field that is not here
    # is a child the reader does not visit: read what it means before adding it.
    FIELDS = (
        "AnnAssign:target,annotation,value,simple Assert:test,msg Assign:targets,value,type_comment "
        "AsyncFor:target,iter,body,orelse,type_comment "
        "AsyncFunctionDef:name,args,body,decorator_list,returns,type_comment,type_params "
        "AsyncWith:items,body,type_comment Attribute:value,attr,ctx AugAssign:target,op,value Await:value "
        "BinOp:left,op,right BoolOp:op,values Call:func,args,keywords "
        "ClassDef:name,bases,keywords,body,decorator_list,type_params Compare:left,ops,comparators "
        "Constant:value,kind Delete:targets Dict:keys,values DictComp:key,value,generators "
        "ExceptHandler:type,name,body Expr:value Expression:body For:target,iter,body,orelse,type_comment "
        "FormattedValue:value,conversion,format_spec "
        "FunctionDef:name,args,body,decorator_list,returns,type_comment,type_params FunctionType:argtypes,returns "
        "GeneratorExp:elt,generators Global:names If:test,body,orelse IfExp:test,body,orelse Import:names "
        "ImportFrom:module,names,level Interactive:body Interpolation:value,str,conversion,format_spec "
        "JoinedStr:values Lambda:args,body List:elts,ctx ListComp:elt,generators Match:subject,cases "
        "MatchAs:pattern,name MatchClass:cls,patterns,kwd_attrs,kwd_patterns MatchMapping:keys,patterns,rest "
        "MatchOr:patterns MatchSequence:patterns MatchSingleton:value MatchStar:name MatchValue:value "
        "Module:body,type_ignores Name:id,ctx NamedExpr:target,value Nonlocal:names ParamSpec:name,default_value "
        "Raise:exc,cause Return:value Set:elts SetComp:elt,generators Slice:lower,upper,step Starred:value,ctx "
        "Subscript:value,slice,ctx TemplateStr:values Try:body,handlers,orelse,finalbody "
        "TryStar:body,handlers,orelse,finalbody Tuple:elts,ctx TypeAlias:name,type_params,value "
        "TypeIgnore:lineno,tag TypeVar:name,bound,default_value TypeVarTuple:name,default_value "
        "UnaryOp:op,operand While:test,body,orelse With:items,body,type_comment Yield:value YieldFrom:value "
        "alias:name,asname arg:arg,annotation,type_comment "
        "arguments:posonlyargs,args,vararg,kwonlyargs,kw_defaults,kwarg,defaults "
        "comprehension:target,iter,ifs,is_async keyword:arg,value match_case:pattern,guard,body "
        "withitem:context_expr,optional_vars "
    )

    def test_no_node_type_has_a_field_the_reader_has_not_seen(self):
        import ast
        known = dict(item.split(":") for item in self.FIELDS.split())
        for name in sorted(dir(ast)):
            cls = getattr(ast, name)
            if isinstance(cls, type) and issubclass(cls, ast.AST) and not {name, cls.__name__} & self.LEGACY:
                have = set(known.get(name, "").split(",")) - {""}
                self.assertEqual(set(getattr(cls, "_fields", ())) - have, set(), "ast.%s" % name)

    def test_every_node_type_this_python_parses_into_has_a_place(self):
        import ast
        seen = set()
        for base, _dirs, files in os.walk(ROOT):
            if ".git" in base.split(os.sep):
                continue
            for f in files:
                if f.endswith(".py"):
                    with open(os.path.join(base, f), encoding="utf-8", errors="replace") as fh:
                        try:
                            tree = ast.parse(fh.read())
                        except (SyntaxError, ValueError):
                            continue
                    seen.update(type(n).__name__ for n in ast.walk(tree))
        self.assertGreater(len(seen), 60)
        self.assertEqual(seen - jh_pylower.KNOWN_NODES, set())

    def test_the_tables_match_what_the_front_end_lowers(self):
        import ast
        low = jh_pylower._Lower()
        here = set(n for n in dir(ast) if isinstance(getattr(ast, n), type))
        self.assertEqual(set(t.__name__ for t in low._e), (jh_pylower.EXPRS | jh_pylower.UNMODELLED) & here)
        self.assertEqual(set(t.__name__ for t in low._s) | (jh_pylower.SILENT & here),
                         (jh_pylower.STMTS | jh_pylower.SILENT) & here)
        tables = (jh_pylower.EXPRS, jh_pylower.STMTS, jh_pylower.SILENT, jh_pylower.UNMODELLED,
                  jh_pylower.STRUCTURAL)
        self.assertEqual(sum(len(t) for t in tables), len(jh_pylower.KNOWN_NODES))    # each name in one table

    def test_every_kind_of_tree_node_has_a_reading(self):
        # the core's side of the same allow-list: each kind of the common tree is read, or is known not to be
        module = jh_pylower.lower("")
        tables = jh_flowcore.Tables("python", {})
        eng = jh_flowcore._Engine(module, jh_flowcore.first_pass(module, tables, 1000), tables, 1000)
        self.assertEqual(set(eng._ev), set(jh_ir.EXPR))
        builder = jh_flowcore._Builder(eng, 0)
        self.assertEqual(set(builder._s), set(jh_ir.STMT))
        made = set()
        with open(os.path.join(SCRIPTS, "jh_flowcore.py"), encoding="utf-8") as fh:
            text = fh.read()
        for name in re.findall(r'self\.emit\(\("(\w+)"', text) + re.findall(r'ins\.append\(\("(\w+)"', text):
            made.add(name)
        self.assertEqual(made - set(eng._x), set())             # every instruction the graph makes is executed

    def test_a_node_type_with_no_place_ends_every_fixed_proof(self):
        import ast
        code = ("import os, sqlite3, subprocess\nconn = sqlite3.connect('a')\ndef f(x):\n    pass\n"
                "    os.system('ls')\n    conn.execute('SELECT ?', (x,))\n    subprocess.run(['ls', x])\n")
        self.assertEqual(got(code), "command:fixed,sql:bound,command:bound")
        for missing in (ast.Pass, ast.Tuple, ast.Expr, ast.List, ast.Attribute, ast.Assign):
            with mock.patch.object(jh_pylower, "_KNOWN_TYPES", jh_pylower._KNOWN_TYPES - {missing}):
                self.assertEqual(got(code), "command:unknown,sql:unknown,command:unknown", missing.__name__)

    def test_a_node_type_with_no_place_does_not_hide_request_input(self):
        import ast
        code = "import os\nfrom flask import request\ndef f():\n    pass\n    os.system('ls ' + request.args['d'])\n"
        with mock.patch.object(jh_pylower, "_KNOWN_TYPES", jh_pylower._KNOWN_TYPES - {ast.Pass}):
            self.assertEqual(got(code), "command:request")

    def test_an_expression_that_is_not_modelled_is_not_fixed(self):
        code = "import os\ndef f():\n    os.system(['ls', '-l'][0:1])\n    os.system(('a', 'b')[::2])\n"
        for part in got(code).split(","):
            self.assertIn(part, ("command:unknown", "command:fixed", "command:bound"))
        if sys.version_info >= (3, 14):
            self.assertEqual(got("import os\ndef f(x):\n    os.system(t'ls {x}')\n"), "command:unknown")

    def test_async_and_await(self):
        code = ("from quart import request\nimport asyncio\nasync def f():\n    async with lock:\n"
                "        async for x in gen():\n            pass\n"
                "    await asyncio.create_subprocess_shell('ls ' + (await request.get_json())['d'])\n")
        self.assertEqual(got(code), "command:request")

    @unittest.skipIf(sys.version_info < (3, 10), "match needs Python 3.10")
    def test_match_statement(self):
        code = ("import os\ndef f(cmd):\n    match cmd:\n        case ['run', *rest]:\n            os.system(rest)\n"
                "        case {'k': v, **more}:\n            os.system(v)\n        case Point(x=1) | Point(x=2):\n"
                "            os.system('ls')\n        case str() as s if s:\n            os.system(s)\n"
                "        case _:\n            pass\n")
        self.assertEqual(got(code), "command:unknown,command:unknown,command:fixed,command:unknown")

    @unittest.skipIf(sys.version_info < (3, 11), "except* needs Python 3.11")
    def test_try_except_star(self):
        code = ("import os\nfrom flask import request\ndef f():\n    try:\n        c = request.args['c']\n"
                "    except* KeyError as e:\n        c = 'ls'\n    os.system(c)\n")
        self.assertEqual(got(code), "command:request")

    @unittest.skipIf(sys.version_info < (3, 12), "type aliases need Python 3.12")
    def test_type_alias_and_type_parameters(self):
        code = ("import os\ntype CMD = str\ndef f[T](x: T) -> T:\n    os.system(CMD)\n    return x\n"
                "class Box[T]:\n    pass\n")
        self.assertEqual(got(code), "command:unknown")

    def test_walrus_in_a_comprehension_binds_outside_it(self):
        code = ("import os\nfrom flask import request\ndef f():\n"
                "    [last := x for x in request.args.getlist('c')]\n    os.system(last)\n")
        self.assertEqual(got(code), "command:request")

    def test_positional_only_and_keyword_only_parameters(self):
        code = (FLASK + "def run(a, /, b, *, c):\n    os.system(c)\n@app.route('/h')\ndef h():\n"
                "    run('x', 'y', c=request.args['c'])\n")
        self.assertEqual(got(code), "command:request")

    def test_decorators_defaults_and_class_bodies_are_read(self):
        code = ("import os\n@os.system('a')\ndef f(x=os.system('b')):\n    pass\n"
                "class C(os.system('c') or object):\n    y = os.system('d')\n    z = [os.system(e) for e in 'e']\n")
        self.assertEqual(got(code), ",".join(["command:fixed"] * 5))

    def test_bytes_and_bom(self):
        self.assertEqual(got("\ufeffimport os\nos.system('ls')\n"), "command:fixed")
        res = analyse_python(b"import os\nos.system('ls')\n")
        self.assertEqual([s.verdict for s in res.sinks], ["fixed"])


# ---------------------------------------------------------------------------------------------------------------
# The graph. For each construct that sends control somewhere else: a body where a path that is easy to lose
# carries the request's value to the call (reading it "fixed" would be the fault), what the reader says of it,
# and a twin where "fixed" is right. (name, body, verdict, twin)
# ---------------------------------------------------------------------------------------------------------------

GH = ("from flask import Flask, request, abort\nimport contextlib, sqlite3\nfrom lib import risky, items, log, manager\n"
      "app = Flask(__name__)\nconn = sqlite3.connect('a.db')\n@app.route('/h')\ndef h():\n"
      "    q = request.args['q']\n")
_E = "    conn.execute('SELECT * FROM ' + t)\n"
GRAPH = [
    ("try_raise_before_the_assignment",
     "    t = q\n    try:\n        risky()\n        t = 'users'\n    except Exception:\n        pass\n" + _E, "request",
     "    t = q\n    try:\n        risky()\n    except Exception:\n        pass\n    t = 'users'\n" + _E),
    ("try_raise_between_two_assignments",
     "    t = 'users'\n    try:\n        t = q\n        risky()\n        t = 'users'\n    except Exception:\n"
     "        pass\n" + _E, "request",
     "    t = 'users'\n    try:\n        risky()\n        t = 'jobs'\n    except Exception:\n        pass\n" + _E),
    ("try_raise_after_the_last_assignment",
     "    t = 'users'\n    try:\n        t = q\n        risky()\n    except Exception:\n        t = t\n" + _E, "request",
     "    t = 'users'\n    try:\n        t = q\n        risky()\n    except Exception:\n        t = 'jobs'\n"
     "    else:\n        t = 'users'\n" + _E),
    ("try_handler_that_falls_through",
     "    t = q\n    try:\n        risky()\n    except Exception:\n        log()\n    else:\n        t = 'jobs'\n" + _E,
     "request",
     "    t = q\n    try:\n        risky()\n    except ValueError:\n        t = 'users'\n    else:\n        t = 'jobs'\n"
     + _E),
    ("try_handler_that_raises_again",
     "    t = q\n    try:\n        risky()\n        t = 'users'\n    except ValueError:\n        log()\n" + _E,
     "request",
     "    t = q\n    try:\n        risky()\n        t = 'users'\n    except ValueError:\n        raise\n" + _E),
    ("try_raise_in_the_handler_caught_outside",
     "    t = 'users'\n    try:\n        try:\n            risky()\n        except ValueError:\n            t = q\n"
     "            risky()\n            t = 'users'\n    except Exception:\n        pass\n" + _E, "request",
     "    t = 'users'\n    try:\n        try:\n            risky()\n        except ValueError:\n            u = q\n"
     "            risky()\n    except Exception:\n        pass\n" + _E),
    ("try_raise_in_else",
     "    t = 'users'\n    try:\n        try:\n            risky()\n        except ValueError:\n            pass\n"
     "        else:\n            t = q\n            risky()\n            t = 'users'\n    except Exception:\n"
     "        pass\n" + _E, "request",
     "    t = 'users'\n    try:\n        try:\n            risky()\n        except ValueError:\n            pass\n"
     "        else:\n            risky()\n            t = 'jobs'\n    except Exception:\n        pass\n" + _E),
    ("finally_on_a_return",
     "    t = q\n    try:\n        if risky():\n            return 'x'\n        t = 'users'\n    finally:\n    " + _E
     + "    return 'y'\n", "request",
     "    t = 'users'\n    try:\n        if risky():\n            return 'x'\n        t = 'jobs'\n    finally:\n    " + _E
     + "    return 'y'\n"),
    ("finally_on_a_raise",
     "    t = 'users'\n    try:\n        t = q\n        risky()\n        t = 'users'\n    finally:\n    " + _E, "request",
     "    t = 'users'\n    try:\n        risky()\n        t = 'jobs'\n    finally:\n    " + _E),
    ("finally_that_assigns_after_any_way_out",
     "    t = q\n    try:\n        risky()\n    finally:\n        log()\n" + _E, "request",
     "    t = q\n    try:\n        risky()\n    finally:\n        t = 'users'\n" + _E),
    ("nested_finally",
     "    t = 'users'\n    try:\n        try:\n            t = q\n            risky()\n            t = 'users'\n"
     "        finally:\n            log()\n    finally:\n    " + _E, "request",
     "    t = 'users'\n    try:\n        try:\n            risky()\n            t = 'jobs'\n"
     "        finally:\n            log()\n    finally:\n    " + _E),
    ("nested_finally_inner_one_repairs",
     "    t = 'users'\n    try:\n        try:\n            t = q\n            risky()\n        finally:\n"
     "            log()\n    finally:\n    " + _E, "request",
     # (a `finally` that puts the value right as its first step is not credited with that: the simple sound
     # form lets the outer body be left from any point of the inner one)
     "    t = 'jobs'\n    try:\n        try:\n            risky()\n        finally:\n"
     "            t = 'users'\n    finally:\n    " + _E),
    ("with_that_may_swallow",
     "    t = q\n    with contextlib.suppress(ValueError):\n        risky()\n        t = 'users'\n" + _E, "request",
     "    t = q\n    with open('f') as fh:\n        risky()\n        t = 'users'\n" + _E),
    ("with_of_an_unknown_manager",
     "    t = q\n    with manager():\n        risky()\n        t = 'users'\n" + _E, "unknown",
     "    t = q\n    with manager():\n        risky()\n    t = 'users'\n" + _E),
    ("loop_else_skipped_by_break",
     "    t = q\n    for x in items():\n        if x:\n            break\n    else:\n        t = 'users'\n" + _E, "request",
     "    t = q\n    for x in items():\n        if x:\n            continue\n    else:\n        t = 'users'\n" + _E),
    ("while_else_skipped_by_break",
     "    t = q\n    while risky():\n        if items():\n            break\n    else:\n        t = 'users'\n" + _E,
     "request",
     "    t = q\n    while risky():\n        items()\n    else:\n        t = 'users'\n" + _E),
    ("loop_body_that_may_not_run",
     "    t = q\n    for x in items():\n        t = 'users'\n" + _E, "request",
     "    t = 'jobs'\n    for x in items():\n        t = 'users'\n" + _E),
    ("break_under_try_finally",
     "    t = 'users'\n    for x in items():\n        try:\n            t = q\n            if x:\n                break\n"
     "            t = 'users'\n        finally:\n            log()\n" + _E, "request",
     "    t = 'users'\n    for x in items():\n        try:\n            if x:\n                break\n"
     "            t = 'jobs'\n        finally:\n            log()\n" + _E),
    ("continue_under_try_finally",
     "    t = 'users'\n    for x in items():\n        t = q\n        try:\n            if x:\n                continue\n"
     "        finally:\n            log()\n        t = 'users'\n" + _E, "request",
     "    t = 'users'\n    for x in items():\n        t = q\n        try:\n            if x:\n                continue\n"
     "        finally:\n            t = 'users'\n" + _E),
    ("break_out_of_a_try_with_a_handler",
     "    t = 'users'\n    for x in items():\n        try:\n            t = q\n            risky()\n            break\n"
     "        except ValueError:\n            t = 'users'\n" + _E, "request",
     "    t = 'users'\n    for x in items():\n        try:\n            t = q\n            risky()\n"
     "        except ValueError:\n            break\n        finally:\n            t = 'users'\n" + _E),
    ("and_with_an_assignment_on_the_right",
     "    t = 'users'\n    risky() and (t := q)\n" + _E, "request",
     "    t = 'users'\n    risky() and (u := q)\n" + _E),
    ("or_with_an_assignment_on_the_left",
     "    t = 'users'\n    (t := q) or risky()\n" + _E, "request",
     "    t = q\n    (t := 'users') or risky()\n" + _E),
    ("or_with_a_call_that_never_returns_on_the_right",
     "    t = q\n    if risky():\n        t = 'users'\n    else:\n        log() or abort(400)\n" + _E, "request",
     "    t = q\n    if risky():\n        t = 'users'\n    else:\n        abort(400)\n" + _E),
    ("or_with_a_call_that_never_returns_on_the_left",
     "    t = q\n    if risky():\n        t = 'users'\n    else:\n        log() and abort(400)\n" + _E, "request",
     "    t = q\n    if risky():\n        t = 'users'\n    else:\n        abort(400) or log()\n" + _E),
    ("conditional_expression",
     "    t = 'users' if risky() else q\n" + _E, "request",
     "    t = 'users' if risky() else 'jobs'\n" + _E),
    ("conditional_expression_with_a_call_that_never_returns",
     "    t = q\n    r = 'x' if risky() else abort(400)\n" + _E, "request",
     "    t = q\n    t = 'users' if risky() else abort(400)\n" + _E),
    ("conditional_expression_with_an_assignment",
     "    t = 'users'\n    r = (t := q) if risky() else 'x'\n" + _E, "request",
     "    t = q\n    r = (t := 'users') if risky() else (t := 'jobs')\n" + _E),
    ("comprehension_filter",
     "    names = [x for x in ('a', q) if x != 'b']\n    conn.execute('SELECT ' + ','.join(names))\n", "request",
     "    names = [x for x in ('a', 'b') if x != q]\n    conn.execute('SELECT ' + ','.join(names))\n"),
    ("comprehension_filter_with_an_assignment",
     "    t = 'users'\n    names = [x for x in ('a', 'b') if (t := q)]\n" + _E, "request",
     "    t = 'users'\n    names = [x for x in ('a', 'b') if (u := q)]\n" + _E),
    ("comprehension_filter_that_may_stop_the_function",
     "    t = q\n    names = [x for x in items() if x or abort(400)]\n" + _E, "request",
     "    t = q\n    names = [x for x in items() if x or abort(400)]\n    t = 'users'\n" + _E),
    ("generator_consumed_later",
     "    t = 'users'\n    g = ('SELECT * FROM ' + t for _ in (1,))\n    t = q\n    for sql in g:\n"
     "        conn.execute(sql)\n", "unknown",
     "    t = 'users'\n    g = ['SELECT * FROM ' + t for _ in (1,)]\n    t = q\n    for sql in g:\n"
     "        conn.execute(sql)\n"),
    ("generator_kept_and_joined_after_the_change",
     "    t = 'users'\n    g = (t for _ in (1,))\n    t = q\n    conn.execute('SELECT * FROM ' + ''.join(g))\n",
     "unknown",
     "    t = 'users'\n    s = ''.join(t for _ in (1,))\n    t = q\n    conn.execute('SELECT * FROM ' + s)\n"),
    ("return_before_the_call",
     "    t = q\n    if risky():\n        t = 'users'\n" + _E, "request",
     "    t = q\n    if not risky():\n        return 'no'\n    t = 'users'\n" + _E),
    ("match_case_that_falls_out",
     "    t = q\n    match risky():\n        case 1:\n            t = 'users'\n        case 2:\n            t = 'jobs'\n" + _E,
     "request",
     "    t = q\n    match risky():\n        case 1:\n            t = 'users'\n        case _:\n            t = 'jobs'\n" + _E),
]


class Graph(unittest.TestCase):
    """Every way control can leave a statement is a path the reader follows."""

    def test_the_constructs_named_in_the_design_each_have_a_case(self):
        names = " ".join(row[0] for row in GRAPH)
        for word in ("try_raise_before", "try_raise_between", "try_raise_after", "handler", "else", "finally",
                     "nested_finally", "with_", "loop_else", "break_under_try", "continue_under_try",
                     "and_with_an_assignment", "or_with_an_assignment", "never_returns_on_the_right",
                     "never_returns_on_the_left", "conditional_expression", "comprehension_filter",
                     "generator"):
            self.assertIn(word, names)

    def test_no_case_is_read_as_fixed_and_no_twin_as_anything_else(self):
        for name, body, want, twin in GRAPH:
            if "    match " in body and sys.version_info < (3, 10):
                continue
            self.assertNotEqual(want, "fixed", name)
            self.assertNotIn(got(GH + body), ("sql:fixed", "sql:bound"), name)
            self.assertEqual(got(GH + twin), "sql:fixed", name)


def _graph(body, want, twin):
    def test(self):
        self.assertEqual(got(GH + body), "sql:" + want, body)
        self.assertEqual(got(GH + twin), "sql:fixed", twin)
    return test


for _n, _body, _want, _twin in GRAPH:
    assert not hasattr(Graph, _name("graph", _n)), _n
    setattr(Graph, _name("graph", _n), _needs(_body + _twin, _graph(_body, _want, _twin)))


# ---------------------------------------------------------------------------------------------------------------
# The inputs of the second review, kept as data under tests/fixtures/flow/review2 (named .txt: nothing imports
# or runs them). expected.tsv pins what the reader says of each call in each; findings.tsv holds the review's
# own verdict for each finding, and for the few left alone on purpose the reason.
# ---------------------------------------------------------------------------------------------------------------

REVIEW2 = os.path.join(ROOT, "tests", "fixtures", "flow", "review2")


def _rows(name):
    with open(os.path.join(REVIEW2, name), encoding="utf-8") as fh:
        return [line.rstrip("\n").split("\t") for line in fh if line.strip() and not line.startswith("#")]


def _review_input(name):
    """(result, readable here?) for one input; an input in syntax this Python does not have is not readable."""
    with open(os.path.join(REVIEW2, name + ".txt"), "rb") as fh:
        res = analyse_python(fh.read(), name)
    return res, res.analysed or not res.reason.startswith("syntax error")


class Review2(unittest.TestCase):

    def test_every_input_is_read_as_recorded(self):
        want = {}
        for row in _rows("expected.tsv"):
            want.setdefault(row[0], []).append(tuple(row[1:]))
        self.assertEqual(len(want), 152)
        seen = 0
        for name in sorted(want):
            res, readable = _review_input(name)
            if not readable:
                continue
            seen += 1
            self.assertFalse(res.reason.startswith("internal:"), name)
            if not res.analysed:
                have = [("not analysed",)]
            elif not res.sinks:
                have = [("-",)]
            else:
                have = [(str(s.line), s.kind, s.verdict, s.confidence) for s in res.sinks]
            self.assertEqual(have, want[name], name)
        self.assertGreater(seen, 100)

    def _verdict(self, cache, name, line):
        if name not in cache:
            cache[name] = _review_input(name)
        res, readable = cache[name]
        if not readable:
            return None
        if not res.analysed:
            return "not analysed"
        here = [s.verdict for s in res.sinks if s.line <= line <= max(s.end_line, s.line)]
        if not here:
            here = [s.verdict for s in res.sinks if abs(s.line - line) <= 1]
        if not here:
            return "none"
        return "request" if "request" in here else here[0]

    def test_each_finding_has_the_verdict_the_review_gives(self):
        ok = {"R": ("request",), "N": ("sanitised", "bound", "fixed", "unknown"), "U": ("request", "unknown"),
              "B": ("request", "unknown", "sanitised"), "L": ("sanitised",)}
        cache = {}
        left = 0
        rows = _rows("findings.tsv")
        self.assertEqual(len(rows), 145)
        for finding, name, line, want, why in rows:
            v = self._verdict(cache, name, int(line))
            if v is None:
                continue
            if why:
                # left alone on purpose: not known, or not reported; never a proof that it is safe
                left += 1
                self.assertIn(v, ("unknown", "none"), (finding, name, line, why))
            else:
                self.assertIn(v, ok[want], (finding, name, line))
        self.assertEqual(left, 9)

    def test_nothing_the_review_calls_request_is_read_as_fixed_or_bound(self):
        cache = {}
        for finding, name, line, want, why in _rows("findings.tsv"):
            if want in ("R", "U", "B", "L"):
                self.assertNotIn(self._verdict(cache, name, int(line)), ("fixed", "bound"), (finding, name, line))

    def test_declared_encodings_are_read_as_python_reads_them(self):
        for name in ("g01_declared_encoding_utf7.py", "g02_declared_encoding_sjis.py"):
            res, _ = _review_input(name)
            self.assertTrue(res.analysed, name)
            self.assertEqual([s.verdict for s in res.sinks], ["request"], name)
        # a byte order mark, a coding line on the second line, and bytes that are not what the line says
        code = "import os\nfrom flask import request\ndef h():\n    os.system('ls ' + request.args['q'])\n"
        for raw in (b"\xef\xbb\xbf" + code.encode(), b"#!/usr/bin/python\n# -*- coding: latin-1 -*-\n" +
                    code.replace("ls ", "l\xe9 ").encode("latin-1"), code.encode("utf-16")):
            res = analyse_python(raw, "x.py")
            self.assertIsInstance(res, jh_flow.Result)
            self.assertFalse(res.reason.startswith("internal:"))
        self.assertEqual([s.verdict for s in analyse_python(b"\xef\xbb\xbf" + code.encode(), "x").sinks], ["request"])
        res = analyse_python(b"# coding: ascii\nx = '\xe9'\n", "x.py")
        self.assertFalse(res.analysed)
        self.assertTrue(res.reason.startswith("syntax error"))


class Shapes(unittest.TestCase):
    """Shapes of ordinary size that a limit or a slow corner used to turn away."""

    HEAD = "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\nconn = sqlite3.connect('a.db')\n"

    def only(self, code, verdict):
        res = analyse_python(code, "x.py")
        self.assertTrue(res.analysed, res.reason)
        self.assertEqual([s.verdict for s in res.sinks if s.verdict == "request"] and "request" or
                         res.sinks[-1].verdict, verdict)
        return res

    def test_a_long_chain_of_method_calls(self):
        chain = "s" + "".join(".replace('%d', 'x')" % i for i in range(60))
        self.only(self.HEAD + "def clean(s):\n    return " + chain + "\n@app.route('/h')\ndef h():\n"
                  "    conn.execute('SELECT ' + request.args['q'])\n", "request")

    def test_a_long_chain_of_helpers(self):
        body = "def f0(s):\n    return conn.execute(s).fetchall()\n"
        body += "".join("def f%d(s):\n    if s:\n        return f%d(s + ' ')\n    return f%d(s)\n"
                        % (i, i - 1, max(i - 2, 0)) for i in range(1, 200))
        self.only(self.HEAD + body + "@app.route('/z')\ndef z():\n    return str(f199('SELECT ' + request.args['q']))\n",
                  "request")

    def test_a_helper_called_from_many_places(self):
        calls = "".join("    run('SELECT %d FROM t WHERE a = ' + str(len(q)))\n" % i for i in range(400))
        self.only(self.HEAD + "def run(sql):\n    return conn.execute(sql).fetchall()\n@app.route('/c')\ndef c():\n"
                  "    q = request.args['q']\n" + calls + "    run('SELECT * FROM t WHERE name = ' + q)\n", "request")

    def test_a_loop_with_many_ways_round(self):
        steps = "".join("        v%d = line + '%d'\n        if v%d.startswith('x'):\n            continue\n" % (i, i, i)
                        for i in range(1000))
        self.only(self.HEAD + "@app.route('/k')\ndef k():\n    for line in request.args.getlist('l'):\n" + steps
                  + "        conn.execute('SELECT ' + line)\n", "request")

    def test_an_object_with_many_attributes(self):
        stores = "".join("        self.w%d = tk.Button(self, text='b%d')\n" % (i, i) for i in range(2000))
        self.only(self.HEAD + "import tkinter as tk\nclass Window(tk.Frame):\n    def build(self):\n" + stores
                  + "@app.route('/h')\ndef h():\n    conn.execute('SELECT ' + request.args['q'])\n", "request")

    def test_a_long_sum_of_text(self):
        import ast
        parts = "".join("           + ' AND c%d = ' + q\n" % i for i in range(4000))
        code = (self.HEAD + "@app.route('/s')\ndef s():\n    q = request.args['q']\n    sql = ('SELECT 1'\n"
                + parts + "           )\n    conn.execute(sql)\n")
        try:
            ast.parse(code)
        except RecursionError:
            # Python 3.11 builds the tree of a long sum by recursion and stops: the reading refuses the file and
            # says why, so the finding stays as the patterns found it
            res = analyse_python(code, "x.py")
            self.assertFalse(res.analysed)
            self.assertEqual(res.reason, "over a limit: too deep for Python's parser")
            return
        self.only(code, "request")

    def test_a_big_table_of_numbers_beside_a_handler(self):
        tail = "\n]\n@app.route('/a')\ndef a():\n    conn.execute('SELECT ' + request.args['q'])\n"
        self.only(self.HEAD + "T = [\n" + ",".join(str(i % 100) for i in range(150000)) + tail, "request")
        res = analyse_python(self.HEAD + "T = [\n" + ",".join(str(i % 100) for i in range(201000)) + tail)
        self.assertEqual((res.analysed, res.reason), (False, "over a limit: more than 200000 tree nodes"))

    def test_many_handlers(self):
        one = ("@app.route('/h%d')\ndef h%d():\n    q = request.args.get('q')\n    if q and q.isdigit():\n"
               "        conn.execute('SELECT * FROM t WHERE id = ' + q)\n"
               "    rows = conn.execute('SELECT * FROM t WHERE name = \\'%%s\\'' %% q).fetchall()\n"
               "    return str(rows)\n")
        res = analyse_python(self.HEAD + "".join(one % (i, i) for i in range(1500)))
        self.assertTrue(res.analysed, res.reason)
        self.assertEqual([s.verdict for s in res.sinks], ["sanitised", "request"] * 1500)

    def test_many_try_statements_in_a_row(self):
        one = ("    try:\n        a%d = int(q)\n        b%d = q + '%d'\n    except ValueError:\n        a%d = 0\n"
               "    except KeyError:\n        b%d = ''\n")
        self.only(self.HEAD + "@app.route('/t')\ndef t():\n    q = request.args['q']\n"
                  + "".join(one % (i, i, i, i, i) for i in range(1500)) + "    conn.execute('SELECT ' + b0)\n", "request")

    @unittest.skipIf(sys.version_info < (3, 8), "needs an assignment expression")
    def test_a_long_chain_of_tests_that_each_bind_a_name(self):
        pats = "".join("P%d = re.compile(r'a%d(.*)')\n" % (i, i) for i in range(1500))
        arms = "".join("    %s (m := P%d.match(s)):\n        conn.execute('SELECT ' + m.group(1))\n"
                       % ("if" if i == 0 else "elif", i) for i in range(1500))
        res = analyse_python(self.HEAD + "import re\n" + pats + "@app.route('/e')\ndef e():\n    s = request.args['s']\n"
                             + arms)
        self.assertTrue(res.analysed, res.reason)
        self.assertEqual([s.verdict for s in res.sinks], ["request"] * 1500)

    def test_nesting_up_to_the_limit_and_past_it(self):
        def ifs(n):
            return (self.HEAD + "@app.route('/d')\ndef d():\n    q = request.args['q']\n"
                    + "".join("    " * (i + 1) + "if q:\n" for i in range(n))
                    + "    " * (n + 1) + "conn.execute('SELECT ' + q)\n")
        self.only(ifs(80), "request")
        res = analyse_python(ifs(95))
        self.assertFalse(res.analysed)
        self.assertTrue(res.reason.startswith("over a limit:"), res.reason)

    def test_a_loop_that_needs_many_readings(self):
        stages = "".join("        v%d = v%d\n" % (i + 1, i) for i in range(8, -1, -1))
        code = (self.HEAD + "@app.route('/h')\ndef h():\n" + "".join("    v%d = 'a'\n" % i for i in range(10))
                + "    for x in range(20):\n" + stages + "        v0 = request.args['q']\n"
                + "    conn.execute('SELECT ' + v9)\n")
        self.only(code, "request")


class Round3(unittest.TestCase):
    """Shapes from real code and the rules the second review added."""

    def test_a_helper_that_returns_text_and_its_values_as_a_pair(self):
        code = (Shapes.HEAD + "def scope_filter(account_id, owner):\n    if owner:\n"
                "        return 'account_id=? AND owner=?', (account_id, owner)\n    return 'account_id=?', (account_id,)\n"
                "@app.route('/m')\ndef m():\n    account_id = request.args['a']\n    owner = request.args.get('o')\n"
                "    ids = request.args.getlist('id')\n    clause, params = scope_filter(account_id, owner)\n"
                "    placeholders = ','.join('?' * len(ids))\n"
                "    conn.execute(f'SELECT * FROM m WHERE folder=? AND {clause} AND uid IN ({placeholders})', params)\n")
        # how many marks there are is the request's choice: not fixed text, every character proved
        self.assertEqual(got(code), "sql:sanitised")
        self.assertEqual(got(code.replace("'?' * len(ids)", "'?' * 3")), "sql:bound")
        # the pair the other way round, or text that is not fixed, is not bound
        self.assertEqual(got(code.replace("clause, params = scope_filter", "params, clause = scope_filter")), "sql:request")
        self.assertEqual(got(code.replace("'account_id=?', (account_id,)", "'account_id=' + account_id, ()")),
                         "sql:request")

    def test_repeated_placeholders_are_proved_however_many(self):
        # how many is the request's choice: the text is not fixed, but every character of it is
        # proved, however many
        head = Shapes.HEAD + "@app.route('/m')\ndef m():\n    ids = request.args.getlist('id')\n"
        for marks in ("','.join('?' * len(ids))", "', '.join(['?'] * len(ids))", "','.join('?' for _ in ids)",
                      "','.join(['%s'] * len(ids))"):
            code = head + "    marks = " + marks + "\n    conn.execute('SELECT * FROM m WHERE uid IN (' + marks + ')', ids)\n"
            self.assertEqual(got(code), "sql:sanitised", marks)
        code = head + "    marks = ','.join(ids)\n    conn.execute('SELECT * FROM m WHERE uid IN (' + marks + ')', ids)\n"
        self.assertEqual(got(code), "sql:request")

    SA = ("from flask import Flask, request\nfrom sqlalchemy import create_engine, Table, MetaData, text, literal_column, DDL\n"
          "app = Flask(__name__)\nengine = create_engine('sqlite://')\ntable = Table('t', MetaData())\n"
          "@app.route('/m')\ndef m():\n    c = request.args['c']\n    with engine.connect() as db:\n")

    def test_values_handed_to_an_sqlalchemy_construct_are_parameters(self):
        for line in ("db.execute(table.insert().values(collection_id=c, name=request.args['n']))",
                     "db.execute(table.select().where(table.c.id == c))",
                     "db.execute(table.update().where(table.c.id == c).values(name=c))",
                     "db.execute(table.select().filter_by(name=c))"):
            self.assertNotIn("request", got(self.SA + "        " + line + "\n"), line)
        # the same on objects known by name only: not known, never the request's text
        code = ("from flask import Flask, request\nfrom models import db, table\napp = Flask(__name__)\n"
                "@app.route('/m')\ndef m():\n    db.execute(table.insert().values(collection_id=request.args['c']))\n")
        self.assertEqual(got(code), "sql:unknown")
        self.assertEqual(sinks(code)[0].confidence, "medium")

    def test_text_handed_to_an_sqlalchemy_construct_is_text(self):
        for line, callee in (("db.execute(table.select().where('id = ' + c))", "where"),
                             ("db.execute(table.select().order_by(text(c)))", "text"),
                             ("db.execute(table.select().where(literal_column(c) == 1))", "literal_column"),
                             ("db.execute(DDL('DROP TABLE ' + c))", "DDL"),
                             ("db.execute(table.select().filter(c))", "filter")):
            found = sinks(self.SA + "        " + line + "\n")
            self.assertEqual([s.verdict for s in found], ["request"], line)
            self.assertTrue(found[0].callee.endswith(callee), found[0].callee)

    def test_a_validator_of_this_file_counts_and_one_that_cannot_be_read_does_not(self):
        head = ("import re, subprocess\nfrom fastapi import FastAPI\nfrom elsewhere import check_host\napp = FastAPI()\n"
                "def validate_name(host):\n    if not re.fullmatch(r'[a-z0-9]+', host):\n"
                "        raise ValueError(host)\n    return host\n"
                "def ping(host):\n    subprocess.run('ping -c 1 ' + host, shell=True)\n"
                "@app.post('/p')\ndef p(host: str):\n")
        self.assertEqual(got(head + "    validate_name(host)\n    ping(host)\n"), "command:sanitised")
        self.assertEqual(got(head + "    ping(validate_name(host))\n"), "command:sanitised")
        self.assertEqual(got(head + "    check_host(host)\n    ping(host)\n"), "command:request")
        self.assertEqual(got(head + "    ping(host)\n    validate_name(host)\n"), "command:request")

    def test_a_placeholder_inside_quotes_is_not_a_bound_value(self):
        head = "import pymysql\nfrom flask import request\nconn = pymysql.connect()\ndef h():\n    cur = conn.cursor()\n"
        self.assertEqual(got(head + "    cur.execute(\"SELECT * FROM t WHERE a = '%s'\", (request.args['q'],))\n"),
                         "sql:request")
        self.assertEqual(got(head + "    cur.execute('SELECT * FROM t WHERE a = %s', (request.args['q'],))\n"),
                         "sql:bound")

    def test_a_wrapper_that_puts_a_value_in_as_text_is_text(self):
        head = ("import psycopg2\nfrom psycopg2.extensions import AsIs\nfrom flask import request\n"
                "conn = psycopg2.connect('')\ndef h():\n    cur = conn.cursor()\n")
        self.assertEqual(got(head + "    cur.execute('SELECT * FROM %s', (AsIs(request.args['t']),))\n"), "sql:request")
        self.assertEqual(got(head + "    cur.execute('SELECT * FROM %s', (AsIs('users'),))\n"), "sql:fixed")

    def test_text_piped_to_an_interpreter_is_code(self):
        head = "import subprocess\nfrom flask import request\ndef h():\n    q = request.args['q']\n"
        self.assertEqual(got(head + "    subprocess.run(['sh'], input=q)\n"), "command:request")
        self.assertEqual(got(head + "    subprocess.run(['psql', 'db'], input='SELECT ' + q)\n"), "command:request")
        self.assertEqual(got(head + "    subprocess.run(['python3', '-c', q])\n"), "command:request")
        self.assertEqual(got(head + "    subprocess.run(['grep', 'x'], input=q)\n"), "command:bound")

    def test_the_program_position_is_the_requests_choice_whatever_was_checked(self):
        head = "import os, subprocess\nfrom flask import request\ndef h():\n    q = request.args['q']\n"
        for line in ("subprocess.run(q)", "subprocess.run(q.split())", "subprocess.Popen([q, '-v'])",
                     "os.execvp(q, [q])", "os.execl('/bin/sh', 'sh', '-c', q)", "os.spawnlp(os.P_WAIT, q, q)"):
            self.assertEqual(got(head + "    " + line + "\n"), "command:request", line)
        for line in ("subprocess.run(['ls', q])", "os.execl('/bin/ls', 'ls', q)",
                     "os.spawnlp(os.P_WAIT, 'ls', 'ls', q)"):
            self.assertEqual(got(head + "    " + line + "\n"), "command:bound", line)
        self.assertEqual(got(head + "    subprocess.run(('ls ' + q).split())\n"), "command:unknown")

    def test_a_shell_flag_given_through_a_constant_a_table_or_beforehand(self):
        head = ("import functools, subprocess\nfrom flask import request\nUSE_SHELL = True\n"
                "OPTS = {'shell': True, 'check': True}\nQUIET = {'check': True}\n"
                "shell_run = functools.partial(subprocess.run, shell=True)\ndef h():\n    x = request.args['x']\n")
        for line in ("subprocess.run('ping ' + x, shell=USE_SHELL)", "subprocess.run('ping ' + x, **OPTS)",
                     "shell_run('ping ' + x)"):
            self.assertEqual(got(head + "    " + line + "\n"), "command:request", line)
        self.assertEqual(got(head + "    subprocess.run(['ping', x], **QUIET)\n"), "command:bound")

    def test_a_test_of_a_place_holds_for_the_next_read_of_it(self):
        head = Shapes.HEAD + "from other import mutate\n@app.route('/p')\ndef page():\n"
        ok = ("    data = request.get_json()\n    if not data['n'].isdigit():\n        return 'bad'\n"
              "    conn.execute('SELECT %s' % data['n'])\n")
        self.assertEqual(got(head + ok), "sql:sanitised")
        self.assertEqual(got(head + "    if not request.args['id'].isdigit():\n        return 'bad'\n"
                             "    conn.execute('SELECT ' + request.args['id'])\n"), "sql:sanitised")
        for between in ("    data['n'] = request.args['x']\n", "    mutate(data)\n", "    data = request.form\n",
                        "    data.update(request.form)\n"):
            code = head + ok.replace("    conn.execute", between + "    conn.execute")
            self.assertEqual(got(code), "sql:request", between)
        self.assertEqual(got(head + "    if not request.args['id'].isdigit():\n        return 'bad'\n"
                             "    conn.execute('SELECT ' + request.args['other'])\n"), "sql:request")
        # another name for the object: not counted on
        self.assertEqual(got(head + ok.replace("    if not", "    d2 = data\n    if not")), "sql:unknown")

    def test_two_names_for_one_text(self):
        head = Shapes.HEAD + "@app.route('/p')\ndef page():\n    raw = name = request.args['name']\n"
        test = "    if name not in ('a', 'b'):\n        return 'bad'\n"
        run = "    conn.execute(\"SELECT '%s'\" % raw)\n"
        self.assertEqual(got(head + test + run), "sql:sanitised")
        self.assertEqual(got(head + test + "    raw = request.args['z']\n" + run), "sql:request")
        self.assertEqual(got(head + "    name = request.args['z']\n" + test + run), "sql:request")

    def test_fields_of_a_table_and_of_an_object_are_kept_apart(self):
        head = Shapes.HEAD + "from dataclasses import dataclass\nfrom other import fill\n@dataclass\nclass S:\n" \
                             "    table: str\n    term: str\n@app.route('/p')\ndef page():\n"
        self.assertEqual(got(head + "    j = {'sql': 'SELECT 1', 'name': request.args['n']}\n    conn.execute(j['sql'])\n"),
                         "sql:fixed")
        # handed to code this reader cannot see, any field may hold what any other did
        self.assertEqual(got(head + "    j = {'sql': 'SELECT 1', 'name': request.args['n']}\n    fill(j)\n"
                             "    conn.execute(j['sql'])\n"), "sql:request")
        self.assertEqual(got(head + "    j = {'sql': 'SELECT 1', 'name': request.args['n']}\n    conn.execute(j['name'])\n"),
                         "sql:request")
        obj = "    s = S(table='users', term=request.args['t'])\n"
        self.assertEqual(got(head + obj + "    conn.execute('SELECT * FROM ' + s.table, (s.term,))\n"), "sql:bound")
        self.assertEqual(got(head + obj + "    conn.execute('SELECT * FROM ' + s.term)\n"), "sql:request")
        self.assertEqual(got(head + obj + "    fill(s)\n    conn.execute('SELECT * FROM ' + s.table)\n"), "sql:request")

    def test_every_route_to_a_handler_counts(self):
        head = Shapes.HEAD
        one = "@app.route('/a/<int:n>')\ndef h(n):\n    conn.execute('SELECT %s' % n)\n"
        self.assertEqual(got(head + one), "sql:sanitised")
        self.assertEqual(got(head + "@app.route('/b/<n>')\n" + one), "sql:request")
        self.assertEqual(got(head + "@app.route('/b/<int:n>')\n" + one), "sql:sanitised")
        late = "def h(n):\n    conn.execute('SELECT %s' % n)\napp.add_url_rule('/a/<int:n>', 'h', h)\n"
        self.assertEqual(got(head + late), "sql:sanitised")
        self.assertEqual(got(head + late.replace("<int:n>", "<n>")), "sql:request")

    def test_what_a_number_method_or_a_digest_hands_back_is_not_the_text(self):
        head = Shapes.HEAD + "import hashlib, re\n@app.route('/p')\ndef page():\n    q = request.args['q']\n"
        for expr in ("q.count('a')", "q.find('a')", "hashlib.sha256(q.encode()).hexdigest()",
                     "re.sub(r'[^0-9]', '', q)", "re.match(r'(\\d+)', q).group(1)"):
            self.assertEqual(got(head + "    conn.execute('SELECT %s' % " + expr + ")\n"), "sql:sanitised", expr)
        for expr in ("q.strip()", "re.sub(r'[0-9]', '', q)", "re.match(r'(.+)', q).group(1)"):
            self.assertEqual(got(head + "    conn.execute('SELECT %s' % " + expr + ")\n"), "sql:request", expr)

    def test_a_match_kept_under_a_name_keeps_what_its_pattern_proves(self):
        head = Shapes.HEAD + "import re\n@app.route('/h')\ndef h():\n    q = request.args['q']\n"
        tail = "    if not m:\n        return 'no'\n"
        for pattern, part, want in ((r"[a-z]+", "m.group(0)", "sanitised"), (r"[a-z]+", "q", "sanitised"),
                                    (r".+", "m.group(0)", "request"), (r"(\d+)", "m.group(1)", "sanitised"),
                                    # (a group is clean when the whole pattern is: groups are not read one by one)
                                    (r"(\d+)-(.*)", "m.group(2)", "request")):
            code = head + "    m = re.fullmatch(r'" + pattern + "', q)\n" + tail + \
                "    conn.execute('SELECT ' + " + part + ")\n"
            self.assertEqual(got(code), "sql:" + want, (pattern, part))
            code = code.replace("m = re.fullmatch(r'" + pattern + "', q)", "m = P.fullmatch(q)").replace(
                "@app.route", "P = re.compile(r'" + pattern + "')\n@app.route")
            self.assertEqual(got(code), "sql:" + want, (pattern, part, "compiled"))

    def test_a_property_whose_function_is_not_read(self):
        head = Shapes.HEAD + "from lib import deco\nclass Q:\n    @property\n"
        tail = "@app.route('/h')\ndef h():\n    conn.execute('SELECT ' + Q().term)\n"
        self.assertEqual(got(head + "    @deco\n    def term(self):\n        return request.args['q']\n" + tail),
                         "sql:unknown")
        self.assertEqual(got(head + "    def term(self):\n        return self.term + request.args['q']\n" + tail),
                         "sql:request")
        # (what a property hands back is never called fixed: the attribute is read off an object)
        self.assertEqual(got(head + "    def term(self):\n        return 'users'\n" + tail), "sql:unknown")

    def test_a_method_written_to_be_overridden_does_not_end_its_callers_path(self):
        head = "import os\nfrom flask import request\nclass Base:\n"
        tail = "    def run(self):\n        q = request.args['q']\n        self.notify('x')\n        os.system('ls ' + q)\n"
        for body in ("        raise NotImplementedError('a class deriving from this one supplies it')\n",
                     "        \'\'\'Tell.\'\'\'\n        raise NotImplementedError\n"):
            self.assertEqual(got(head + "    def notify(self, text):\n" + body + tail), "command:request", body)
        # one that raises on its own account does: what follows the call is not reached
        code = head + "    def notify(self, text):\n        raise ValueError(text)\n" + tail
        self.assertEqual(got(code), "command:unknown")
        self.assertEqual([ln for ln, _text in sinks(code)[0].trace], [8, 9])

    # Where request input comes in and how it travels, one case for each mechanism: (name, verdict, code)
    ENTRY = (
        ('django url parameter', 'request',
         "from django.http import HttpResponse\ndef view(request, name):\n    conn.execute('SELECT ' + name)\n    return HttpResponse('x')\n"),
        ('django class view', 'request',
         "from django.views import View\nclass V(View):\n    def get(self, request, name):\n        conn.execute('SELECT ' + name)\n"),
        ('django class view kwargs', 'request',
         "from django.views.generic import TemplateView\nclass V(TemplateView):\n    def get(self, request, *args, **kwargs):\n        conn.execute('SELECT ' + self.kwargs['name'])\n"),
        ('request passed to a helper', 'request',
         "from flask import Flask, request\napp = Flask(__name__)\ndef helper(req):\n    conn.execute('SELECT ' + req.args['q'])\n@app.route('/h')\ndef h():\n    helper(request)\n"),
        ('mixin', 'request',
         "from django.views import View\nclass Mixin:\n    def run(self):\n        conn.execute('SELECT ' + self.request.GET['q'])\nclass V(Mixin, View):\n    def get(self, request):\n        self.run()\n"),
        ('fastapi depends', 'request',
         "from fastapi import FastAPI, Depends, Request\napp = FastAPI()\nasync def term(request: Request):\n    return request.query_params['q']\n@app.get('/h')\ndef h(q: str = Depends(term)):\n    conn.execute('SELECT ' + q)\n"),
        ('fastapi websocket', 'request',
         "from fastapi import FastAPI, WebSocket\napp = FastAPI()\n@app.websocket('/ws')\nasync def ws(sock: WebSocket):\n    q = await sock.receive_text()\n    conn.execute('SELECT ' + q)\n"),
        ('pyramid', 'request',
         "from pyramid.view import view_config\n@view_config(route_name='h')\ndef h(request):\n    conn.execute('SELECT ' + request.params['q'])\n"),
        ('sanic', 'request',
         "from sanic import Sanic\napp = Sanic('a')\n@app.get('/h')\nasync def h(request):\n    conn.execute('SELECT ' + request.args.get('q'))\n"),
        ('handler registered inside a function', 'request',
         "from flask import Flask, request\ndef make():\n    app = Flask(__name__)\n    @app.route('/h')\n    def h():\n        conn.execute('SELECT ' + request.args['q'])\n    return app\n"),
        ('decorator that supplies arguments', 'request',
         "from flask import Flask\nfrom webargs import fields\nfrom webargs.flaskparser import use_args\napp = Flask(__name__)\n@app.route('/h')\n@use_args({'q': fields.Str()})\ndef h(args):\n    conn.execute('SELECT ' + args['q'])\n"),
        ('helper under an unknown decorator', 'request',
         "from flask import Flask, request\nfrom lib import cached\napp = Flask(__name__)\n@cached\ndef run(sql):\n    conn.execute(sql)\n@app.route('/h')\ndef h():\n    run('SELECT ' + request.args['q'])\n"),
        ('property', 'request',
         "from flask import Flask, request\napp = Flask(__name__)\nclass Q:\n    @property\n    def term(self):\n        return request.args['q']\n@app.route('/h')\ndef h():\n    conn.execute('SELECT ' + Q().term)\n"),
        ('overriding', 'request',
         "from flask import Flask, request\napp = Flask(__name__)\nclass A:\n    def term(self):\n        return 'x'\n    def run(self):\n        conn.execute('SELECT ' + self.term())\nclass B(A):\n    def term(self):\n        return request.args['q']\n@app.route('/h')\ndef h():\n    B().run()\n"),
        ('super', 'request',
         "from flask import Flask, request\napp = Flask(__name__)\nclass A:\n    def run(self, sql):\n        conn.execute(sql)\nclass B(A):\n    def run(self, sql):\n        super().run(sql + ' LIMIT 1')\n@app.route('/h')\ndef h():\n    B().run('SELECT ' + request.args['q'])\n"),
        ('dict()', 'request',
         "from flask import Flask, request\napp = Flask(__name__)\n@app.route('/h')\ndef h():\n    d = dict(q=request.args['q'], t='users')\n    conn.execute('SELECT ' + d['q'])\n"),
        ('dict() other key', 'fixed',
         "from flask import Flask, request\napp = Flask(__name__)\n@app.route('/h')\ndef h():\n    d = dict(q=request.args['q'], t='users')\n    conn.execute('SELECT * FROM ' + d['t'])\n"),
        ('map', 'request',
         "from flask import Flask, request\napp = Flask(__name__)\ndef run(sql):\n    conn.execute(sql)\n@app.route('/h')\ndef h():\n    list(map(run, ['SELECT ' + request.args['q']]))\n"),
        ('thread', 'request',
         "import threading\nfrom flask import Flask, request\napp = Flask(__name__)\ndef run(sql):\n    conn.execute(sql)\n@app.route('/h')\ndef h():\n    threading.Thread(target=run, args=('SELECT ' + request.args['q'],)).start()\n"),
        ('submit', 'request',
         "from concurrent.futures import ThreadPoolExecutor\nfrom flask import Flask, request\napp = Flask(__name__)\npool = ThreadPoolExecutor()\ndef run(sql):\n    conn.execute(sql)\n@app.route('/h')\ndef h():\n    pool.submit(run, 'SELECT ' + request.args['q'])\n"),
        ('partial', 'request',
         "import functools\nfrom flask import Flask, request\napp = Flask(__name__)\ndef run(prefix, sql):\n    conn.execute(prefix + sql)\n@app.route('/h')\ndef h():\n    f = functools.partial(run, 'SELECT ')\n    f(request.args['q'])\n"),
        ('module global', 'request',
         "from flask import Flask, request\napp = Flask(__name__)\nLAST = ''\n@app.route('/a')\ndef a():\n    global LAST\n    LAST = request.args['q']\n    return 'ok'\n@app.route('/b')\ndef b():\n    conn.execute('SELECT ' + LAST)\n"),
        ('flask.g', 'request',
         "from flask import Flask, request, g\napp = Flask(__name__)\n@app.before_request\ndef pre():\n    g.term = request.args['q']\n@app.route('/b')\ndef b():\n    conn.execute('SELECT ' + g.term)\n"),
        ('fixed twin thread', 'unknown',
         "import threading\nfrom flask import Flask, request\napp = Flask(__name__)\ndef run(sql):\n    conn.execute(sql)\n@app.route('/h')\ndef h():\n    threading.Thread(target=run, args=('SELECT 1',)).start()\n"),
        ('flask restful', 'request',
         "from flask import request\nfrom flask_restful import Resource\nclass R(Resource):\n    def get(self, name):\n        conn.execute('SELECT ' + name)\n"),
        ('wtforms', 'request',
         "from flask import Flask\nfrom flask_wtf import FlaskForm\nfrom wtforms import StringField\napp = Flask(__name__)\nclass F(FlaskForm):\n    q = StringField('q')\n@app.route('/h')\ndef h():\n    form = F()\n    conn.execute('SELECT ' + form.q.data)\n"),
        ('aiohttp view', 'request',
         "from aiohttp import web\nclass V(web.View):\n    async def get(self):\n        conn.execute('SELECT ' + self.request.query['q'])\n"),
        ('starlette endpoint', 'request',
         "from starlette.endpoints import HTTPEndpoint\nclass E(HTTPEndpoint):\n    async def get(self, request):\n        conn.execute('SELECT ' + request.query_params['q'])\n"),
        ('local decorator', 'request',
         "from flask import Flask, request\napp = Flask(__name__)\ndef logged(f):\n    def inner(*a, **k):\n        return f(*a, **k)\n    return inner\n@logged\ndef run(sql):\n    conn.execute(sql)\n@app.route('/h')\ndef h():\n    run('SELECT ' + request.args['q'])\n"),
        ('pydantic body field', 'request',
         "from fastapi import FastAPI\nfrom pydantic import BaseModel\napp = FastAPI()\nclass Item(BaseModel):\n    name: str\n    size: int\n@app.post('/i')\ndef i(item: Item):\n    conn.execute('SELECT ' + item.name)\n"),
        ('pydantic number field', 'sanitised',
         "from fastapi import FastAPI\nfrom pydantic import BaseModel\napp = FastAPI()\nclass Item(BaseModel):\n    name: str\n    size: int\n@app.post('/i')\ndef i(item: Item):\n    conn.execute('SELECT %s' % item.size)\n"),
        ('list of numbers', 'sanitised',
         "from typing import List\nfrom fastapi import FastAPI, Query\napp = FastAPI()\n@app.get('/i')\ndef i(ids: List[int] = Query(...)):\n    conn.execute('SELECT ' + ','.join(str(x) for x in ids))\n"),
    )

    def test_sources_and_travel(self):
        seen = set()
        for name, want, code in self.ENTRY:
            self.assertNotIn(name, seen)
            seen.add(name)
            self.assertEqual(got("import sqlite3\nconn = sqlite3.connect('a.db')\n" + code), "sql:" + want, name)

    # A helper that hands back SQL text together with its values, whatever holds the values; and tuples that
    # hold a list. (name, verdict, code)
    PAIRS_HEAD = "import sqlite3\nfrom dataclasses import dataclass\nfrom fastapi import FastAPI\nfrom lib import mutate\napp = FastAPI()\nc = sqlite3.connect('x.db')\n@dataclass\nclass P:\n    owner: str\n"
    PAIRS = (
        ('list', 'bound',
         "def oc(owner):\n    return 'owner=?', [owner]\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, params)\n"),
        ('dict', 'bound',
         "def oc(owner):\n    return 'owner=:o', {'o': owner}\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, params)\n"),
        ('set', 'bound',
         "def oc(owner):\n    return 'owner=?', {owner}\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, list(params))\n"),
        ('object', 'bound',
         "def oc(owner):\n    return 'owner=?', P(owner=owner)\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, p = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, (p.owner,))\n"),
        ('object, its field as text', 'request',
         "def oc(owner):\n    return 'owner=?', P(owner=owner)\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, p = oc(owner)\n    c.execute('SELECT 1 WHERE owner=' + p.owner)\n"),
        ('two levels', 'bound',
         "def inner(owner):\n    return 'owner=?', [owner]\ndef oc(owner):\n    return inner(owner)\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, params)\n"),
        ('two levels, repacked', 'bound',
         "def inner(owner):\n    return 'owner=?', [owner]\ndef oc(owner):\n    a, b = inner(owner)\n    return 'x=1 AND ' + a, b + [1]\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, params)\n"),
        ('triple with dict and list', 'bound',
         "def oc(owner):\n    return 'owner=?', [owner], {'k': owner}\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params, extra = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, params)\n"),
        ('pair inside a pair', 'bound',
         "def oc(owner):\n    return ('owner=?', [owner]), 1\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    (clause, params), n = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, params)\n"),
        ('by index', 'bound',
         "def oc(owner):\n    return 'owner=?', [owner]\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    pair = oc(owner)\n    c.execute('SELECT 1 WHERE ' + pair[0], pair[1])\n"),
        # how many marks there are is the request's choice: not fixed text, every character proved
        ('list length placeholders', 'sanitised',
         "def oc(a, b):\n    xs = [x.strip() for x in (a, b) if x]\n    marks = ','.join('?' * len(xs))\n    return f'owner IN ({marks})', xs\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(folder, owner)\n    c.execute(f'SELECT 1 WHERE {clause}', [folder, *params])\n"),
        ('text built from the value', 'request',
         "def oc(owner):\n    return 'owner=' + owner, [owner]\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, params)\n"),
        ('the list used as the text', 'request',
         "def oc(owner):\n    return 'owner=?', [owner]\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE owner=' + params[0])\n"),
        ('the list joined as text', 'request',
         "def oc(owner):\n    return 'owner=?', [owner]\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE owner IN (' + ','.join(params) + ')')\n"),
        ('swapped', 'request',
         "def oc(owner):\n    return [owner], 'owner=?'\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause[0], params)\n"),
        ('text joined from the list returned beside it', 'request',
         "def oc(owner):\n    parts = ['a=?']\n    parts.append(owner)\n    return ' AND '.join(parts), parts\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, params)\n"),
        ('dict value as text', 'request',
         "def oc(owner):\n    return 'owner=:o', {'o': owner}\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE owner=' + params['o'])\n"),
        ('two levels, text from the value', 'request',
         "def inner(owner):\n    return 'owner=' + owner, [owner]\ndef oc(owner):\n    return inner(owner)\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    clause, params = oc(owner)\n    c.execute('SELECT 1 WHERE ' + clause, params)\n"),
        ('tuple text beside a list that is changed', 'fixed',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    lst = []\n    t = ('SELECT 1', lst)\n    lst.append(owner)\n    c.execute(t[0])\n"),
        ('tuple: the list changed, then read', 'request',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    lst = ['SELECT 1']\n    t = (lst, 'x')\n    lst[0] = owner\n    c.execute(t[0][0])\n"),
        ('tuple: the list changed through the tuple', 'request',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    t = (['SELECT 1'], 'x')\n    t[0].append(owner)\n    c.execute(''.join(t[0]))\n"),
        ('tuple: the list changed through the tuple, by index', 'request',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    t = (['SELECT 1'], 'x')\n    t[0][0] = owner\n    c.execute(t[0][0])\n"),
        ('tuple handed to unread code', 'unknown',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    t = (['SELECT 1'], 'x')\n    mutate(t)\n    c.execute(''.join(t[0]))\n"),
        ('tuple handed to unread code, its text', 'fixed',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    t = (['SELECT 1'], 'SELECT 2')\n    mutate(t)\n    c.execute(t[1])\n"),
        ('tuple unpacked, alias changed', 'request',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    t = (['SELECT 1'], 'x')\n    a, b = t\n    a.append(owner)\n    c.execute(''.join(t[0]))\n"),
        ('tuple of list never changed', 'unknown',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    t = (['SELECT 1'], 'x')\n    c.execute(''.join(t[0]))\n"),
        ('helper returns its argument list', 'unknown',
         "def oc(lst, owner):\n    lst.append(owner)\n    return 'owner=?', lst\n@app.get('/t')\ndef tags(folder: str, owner: str):\n    base = ['SELECT 1']\n    clause, params = oc(base, owner)\n    c.execute(''.join(base))\n"),
        ('len of a request list is a number', 'sanitised',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    ids = owner.split(',')\n    c.execute('SELECT 1 LIMIT ' + str(len(ids)))\n"),
        ('marks from a request list', 'sanitised',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    ids = owner.split(',')\n    c.execute('SELECT 1 WHERE a IN (' + ','.join('?' * len(ids)) + ')', ids)\n"),
        ('marks times the value itself', 'request',
         "@app.get('/t')\ndef tags(folder: str, owner: str):\n    c.execute('SELECT 1 WHERE a IN (' + ','.join(owner * 2) + ')')\n"),
    )

    def test_text_returned_beside_its_values(self):
        seen = set()
        for name, want, code in self.PAIRS:
            self.assertNotIn(name, seen)
            seen.add(name)
            self.assertEqual(got(self.PAIRS_HEAD + code), "sql:" + want, name)

    def test_the_reduced_cases_from_real_code(self):
        folder = os.path.join(ROOT, "tests", "fixtures", "flow", "pairs")
        names = sorted(n for n in os.listdir(folder) if n.endswith(".py.txt"))
        self.assertEqual(len(names), 18)
        for name in names:
            with open(os.path.join(folder, name), "rb") as fh:
                res = analyse_python(fh.read(), name)
            if name.startswith("p15"):          # its indentation is not Python
                self.assertEqual((res.analysed, res.reason), (False, "syntax error: line 14"))
                continue
            # placeholders repeated as many times as the request chose: proved, not fixed
            want = "sanitised" if name[:3] in ("p01", "p02", "p03", "p05", "p11") else "bound"
            self.assertEqual([(s.kind, s.verdict) for s in res.sinks], [("sql", want)], name)

    LETTERS_HEAD = ("import os, re, sqlite3\nfrom flask import Flask, request, abort\napp = Flask(__name__)\n"
                    "conn = sqlite3.connect('a.db')\n@app.route('/p')\ndef page():\n    q = request.args['q']\n")
    # (the check, the sink, verdict, confidence): letters and digits of any script before SQL are "sanitised"
    # at "medium"; a class of ASCII letters, a number or a fixed set stay "high"; no check at all is "request"
    LETTERS = (
        ("    if not q.isalnum():\n        abort(400)\n", "conn.execute('SELECT * FROM ' + q)", "sanitised", "medium"),
        ("    if not q.isalpha():\n        abort(400)\n", "conn.execute('SELECT * FROM ' + q)", "sanitised", "medium"),
        ("    if not re.fullmatch(r'\\w+', q):\n        abort(400)\n", "conn.execute('SELECT * FROM ' + q)",
         "sanitised", "medium"),
        ("    if not re.fullmatch(r'[\\w.]+', q):\n        abort(400)\n", "conn.execute('SELECT * FROM ' + q)",
         "request", "high"),
        ("    if not re.fullmatch('[a-z0-9_]+', q):\n        abort(400)\n", "conn.execute('SELECT * FROM ' + q)",
         "sanitised", "high"),
        ("    if not q.isdigit():\n        abort(400)\n", "conn.execute('SELECT * FROM t LIMIT ' + q)",
         "sanitised", "high"),
        ("    if q not in ('a', 'b'):\n        abort(400)\n", "conn.execute('SELECT * FROM ' + q)", "sanitised", "high"),
        ("    if not q.isalnum():\n        abort(400)\n    q = int(q)\n", "conn.execute('SELECT * FROM t LIMIT %d' % q)",
         "sanitised", "high"),
        ("    if not q.isalnum():\n        print(q)\n", "conn.execute('SELECT * FROM ' + q)", "request", "high"),
        ("    if q.isalnum():\n        pass\n", "conn.execute('SELECT * FROM ' + q)", "request", "high"),
        ("    if not q.isalnum():\n        abort(400)\n", "os.system('ls ' + q)", "sanitised", "high"),
        ("    if not q.isalnum():\n        abort(400)\n", "eval(q)", "request", "high"),
        # one path checked for letters, the other for digits: no better than the weaker of the two
        ("    if request.args['k']:\n        if not q.isalnum():\n            abort(400)\n    else:\n"
         "        if not q.isdigit():\n            abort(400)\n", "conn.execute('SELECT * FROM ' + q)",
         "sanitised", "medium"),
    )

    def test_letters_and_digits_before_sql_are_sanitised_at_medium_and_the_check_is_in_the_trace(self):
        for check, sink, verdict, conf in self.LETTERS:
            res = analyse_python(self.LETTERS_HEAD + check + "    " + sink + "\n", "x.py")
            s = res.sinks[0]
            self.assertEqual((s.verdict, s.confidence), (verdict, conf), check + sink)
            if conf == "medium":
                at = 8 + check[:check.index("isal") if "isal" in check else check.index("fullmatch")].count("\n")
                self.assertIn(at, [ln for ln, _text in s.trace], check)     # the line of the check itself
                self.assertTrue(any("isal" in text or "\\w" in text for _ln, text in s.trace), s.trace)
        # through a helper that does the check, and a helper that is handed the checked value
        code = (self.LETTERS_HEAD.replace("@app.route", "def ok(v):\n    if not v.isalnum():\n        abort(400)\n"
                                          "    return v\ndef run(t):\n    return conn.execute('SELECT * FROM ' + t)\n"
                                          "@app.route") + "    run(ok(q))\n")
        s = analyse_python(code, "x.py").sinks[0]
        self.assertEqual((s.verdict, s.confidence), ("sanitised", "medium"))

    ESCAPES_HEAD = ("import psycopg2\nfrom psycopg2 import sql\nfrom psycopg2.extensions import AsIs\n"
                    "from sqlalchemy import text, select, column, table\nfrom flask import Flask, request\n"
                    "app = Flask(__name__)\nconn = psycopg2.connect('x')\ncur = conn.cursor()\n")
    # A value put into the statement as it stands is text of the statement: never "bound" unless proved fixed.
    ESCAPES = (
        ("@app.route('/p')\ndef h():\n    cur.execute('SELECT * FROM %s WHERE a = %s', (AsIs(request.args['t']), 1))\n",
         ("request",)),
        ("def h(t):\n    cur.execute('SELECT * FROM %s WHERE a = %s', (AsIs(t), 1))\n", ("unknown",)),
        ("def h(x):\n    t = AsIs(x)\n    cur.execute('SELECT * FROM %s WHERE a = %s', (t, 1))\n", ("unknown",)),
        ("def h(x):\n    ps = [AsIs(x), 1]\n    cur.execute('SELECT * FROM %s WHERE a = %s', ps)\n", ("unknown",)),
        ("@app.route('/p')\ndef h():\n"
         "    cur.execute('SELECT * FROM %s WHERE a = %s', (AsIs('users'), request.args['a']))\n", ("fixed", "bound")),
        ("@app.route('/p')\ndef h():\n    cur.execute(sql.SQL('SELECT * FROM {} WHERE a = %s')"
         ".format(sql.SQL(request.args['t'])), (1,))\n", ("request",)),
        ("def h(t):\n    cur.execute(sql.SQL('SELECT * FROM {} WHERE a = %s').format(sql.SQL(t)), (1,))\n", ("unknown",)),
        ("def h(parts):\n    cur.execute(sql.SQL(' AND ').join([sql.SQL(p) for p in parts]), (1,))\n", ("unknown",)),
        ("@app.route('/p')\ndef h():\n    cur.execute(sql.SQL('SELECT * FROM {} WHERE a = %s')"
         ".format(sql.SQL('users')), (request.args['a'],))\n", ("bound",)),
        ("@app.route('/p')\ndef h():\n    conn.execute(select(column('a')).select_from(table('t'))"
         ".where(text('a = ' + request.args['a'])))\n", ("request",)),
        ("def h(w):\n    conn.execute(select(column('a')).select_from(table('t')).where(text(w)))\n", ("unknown",)),
        ("def h(w):\n    stmt = text(w)\n    conn.execute(stmt, {'a': 1})\n", ("unknown",)),
    )

    def test_a_value_put_in_as_it_stands_is_never_bound_unless_fixed(self):
        order = ["request", "unknown", "sanitised", "bound", "fixed"]
        for code, want in self.ESCAPES:
            res = analyse_python(self.ESCAPES_HEAD + code, "x.py")
            worst = min((s.verdict for s in res.sinks), key=order.index)
            self.assertIn(worst, want, code)

    def test_a_member_the_file_stores_to_is_no_longer_the_librarys(self):
        head = ("import sqlite3, subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
                "conn = sqlite3.connect('x')\n")
        route = "@app.route('/p')\ndef h():\n    conn.execute('SELECT ?', (request.args['a'],))\n" \
                "    subprocess.run(['ls', request.args['a']])\n"
        for store, want in (
                ("", ["bound", "bound"]),
                # a sink's name stored into an object not made in the file: no proof of the file stands
                ("conn.execute = wrap(conn.execute)\n", ["unknown", "unknown"]),
                ("setattr(conn, 'execute', wrap)\n", ["unknown", "unknown"]),
                ("def later():\n    conn.execute = other\n", ["unknown", "unknown"]),
                ("other.execute = f\n", ["unknown", "unknown"]),          # an object that may be the connection
                # a store into a module's attribute: what any module holds may be anything
                ("subprocess.run = fake\n", ["unknown", "unknown"]),
                # another member, the file's own object
                ("conn.row_factory = sqlite3.Row\n", ["bound", "bound"]),
                ("setattr(conn, 'row_factory', sqlite3.Row)\n", ["bound", "bound"]),
                ("class R:\n    def __init__(self):\n        self.execute = 1\n", ["bound", "bound"])):
            for code in (head + store + route, head + route + store):
                self.assertEqual([s.verdict for s in analyse_python(code, "x.py").sinks], want, store)
        # text of the request is still that, and fixed text is still fixed, whatever the member now does
        code = head + "conn.execute = wrap\n@app.route('/p')\ndef h():\n" \
                      "    conn.execute('SELECT ' + request.args['a'])\n    conn.execute('SELECT 1')\n"
        self.assertEqual([s.verdict for s in analyse_python(code, "x.py").sinks], ["request", "fixed"])

    def test_the_text_argument_has_its_own_span(self):
        code = (Shapes.HEAD + "@app.route('/p')\ndef page():\n    q2 = 'SELECT * FROM %s' % 't'\n"
                "    conn.execute(\n        q2,\n        ())\n    conn.execute(sql='SELECT 1')\n")
        a, b = sinks(code)
        first = a.line
        self.assertEqual((a.end_line - first, a.text_line - first, a.text_end_line - first), (2, 1, 1))
        self.assertEqual([ln - first for ln, _t in a.trace], [-1, 0])      # where the text was built, then the call
        self.assertEqual((b.text_line, b.text_end_line), (b.line, b.line))

    def test_unreachable_code_is_not_known_and_says_why(self):
        code = Shapes.HEAD + "@app.route('/p')\ndef page():\n    q = request.args['q']\n    return 'x'\n" \
                             "    conn.execute('SELECT ' + q)\n"
        s, = sinks(code)
        self.assertEqual(s.verdict, "unknown")
        self.assertEqual(s.trace[0][0], 8)          # the line that sees to it that the call is not reached


class Lowering(unittest.TestCase):
    """The front end keeps the rules of the common tree (jh_ir): names resolved, nothing guessed."""

    def low(self, src):
        m = jh_pylower.lower(src)
        self.assertTrue(m.analysed, m.reason)
        self.assertEqual(jh_ir.check(m), [])
        return m

    def uses(self, m, ident):
        return [n.binding for n in jh_ir.walk(m) if n.kind == "Name" and n.id == ident]

    def test_every_file_of_this_repository_lowers_to_a_tree_the_checker_accepts(self):
        seen = 0
        for folder in ("scripts", "tests"):
            for base, dirs, files in os.walk(os.path.join(ROOT, folder)):
                dirs.sort()
                for name in sorted(files):
                    if not name.endswith(".py") and name != "jankhunt42":
                        continue
                    with open(os.path.join(base, name), "rb") as fh:
                        m = jh_pylower.lower(fh.read(), name)
                    self.assertFalse(m.reason.startswith("internal"), name)
                    if m.analysed:
                        seen += 1
                        self.assertEqual(jh_ir.check(m), [], name)
        self.assertGreater(seen, 100)

    def test_the_inputs_of_the_review_lower_to_a_tree_the_checker_accepts(self):
        for name in sorted(os.listdir(REVIEW2)):
            if name.endswith(".py.txt"):
                with open(os.path.join(REVIEW2, name), "rb") as fh:
                    m = jh_pylower.lower(fh.read(), name)
                self.assertFalse(m.reason.startswith("internal"), name)
                if m.analysed:
                    self.assertEqual(jh_ir.check(m), [], name)

    def test_imports(self):
        m = self.low("import a.b.c\nimport a.b.c as x\nfrom a.b import c as d\nfrom . import e\n"
                     "from ..p import f\nfrom m import *\n")
        have = [(st.kind, st.f.get("module"), st.f.get("level"),
                 [(i.name, m.bindings[i.binding].name) for i in st.f.get("names", ())]) for st in m.body]
        self.assertEqual(have, [("Import", "a", 0, [("*", "a")]), ("Import", "a.b.c", 0, [("*", "x")]),
                                ("Import", "a.b", 0, [("c", "d")]), ("Import", "", 1, [("e", "e")]),
                                ("Import", "p", 2, [("f", "f")]), ("Import", "m", 0, []),
                                ("UnknownStmt", None, None, [])])

    def test_two_names_share_a_binding_exactly_when_they_are_one_variable(self):
        m = self.low("x = 1\ndef f():\n    x = 2\n    return x\nclass C:\n    x = 3\n    def g(self):\n"
                     "        return x\n    y = [x for x in (1,)]\nprint(x)\n")
        top, f1, f2, cls, in_g, c1, c2, last = self.uses(m, "x")
        self.assertEqual(f1, f2)
        self.assertEqual(c1, c2)
        self.assertEqual(top, last)
        self.assertEqual(in_g, top)                 # a method does not see the class body's names
        self.assertEqual(len({top, f1, cls, c1}), 4)
        kinds = dict((b, m.scopes[m.bindings[b].scope].kind) for b in (top, f1, cls, c1))
        self.assertEqual(kinds, {top: "module", f1: "function", cls: "class", c1: "comprehension"})
        self.assertEqual(self.uses(m, "print"), [None])         # a name the file does not bind

    def test_global_nonlocal_and_assignment_expressions(self):
        m = self.low("g = 0\ndef f():\n    global g\n    g = 1\n    k = 2\n    def h():\n        nonlocal k\n"
                     "        k = 3\n    return [(w := v) for v in (1,)], w\n")
        self.assertEqual(len(set(self.uses(m, "g"))), 1)
        self.assertEqual(len(set(self.uses(m, "k"))), 1)
        w = set(self.uses(m, "w"))
        self.assertEqual(len(w), 1)                 # bound in the function, not in the comprehension
        self.assertEqual(m.scopes[m.bindings[w.pop()].scope].kind, "function")
        self.assertEqual(m.scopes[m.bindings[self.uses(m, "v")[0]].scope].kind, "comprehension")

    def test_handler_with_loop_and_deleted_names(self):
        m = self.low("def f(items):\n    try:\n        pass\n    except E as e:\n        e\n    with o() as fh:\n"
                     "        fh\n    for i in items:\n        i\n    del i\n    return i\n")
        for name in ("e", "fh", "i"):
            ids = set(self.uses(m, name)) - {None}
            self.assertEqual(len(ids), 1, name)
        handler = [n for n in jh_ir.walk(m) if n.kind == "Handler"][0]
        self.assertEqual(m.bindings[handler.binding].name, "e")
        self.assertEqual([n.kind for n in jh_ir.walk(m) if n.kind == "Delete"], ["Delete"])

    def test_private_names_are_mangled(self):
        m = self.low("class C:\n    def f(self):\n        self.__p = 1\n        __q = 2\n"
                     "        return self.__p, __q, __r__\n")
        self.assertEqual([n.name for n in jh_ir.walk(m) if n.kind == "Member"], ["_C__p", "_C__p"])
        self.assertEqual(sorted(set(n.id for n in jh_ir.walk(m) if n.kind == "Name")), ["_C__q", "__r__", "self"])

    def test_assignments(self):
        m = self.low("a = b = v\nc, (d, *e) = v\nx += 1\n")
        chain = m.body[0]
        self.assertEqual([t.id for t in chain.targets], ["a", "b"])     # one statement: both hold the one object
        rest = [(st.targets[0].id, st.value.kind) for st in m.body[1:-1]]
        self.assertEqual([k for _n, k in rest], ["Name", "Index", "Index", "Index", "Slice"])
        self.assertEqual([n for n, _k in rest if not n.startswith("%")], ["c", "d", "e"])
        temps = [b for b in m.bindings if b.kind == "temp"]
        self.assertEqual(len(temps), 2)
        self.assertEqual(m.body[-1].aug, "+")

    def test_an_assert_is_an_evaluation_and_never_a_branch(self):
        m = self.low("def f(q):\n    assert q.isdigit(), 'no'\n    return q\n")
        self.assertEqual([n.kind for n in jh_ir.walk(m) if n.kind in ("If", "Raise")], [])
        self.assertIn("Call", [n.kind for n in jh_ir.walk(m)])
        code = ("import sqlite3\nfrom flask import request\nconn = sqlite3.connect('a')\ndef h():\n"
                "    q = request.args['q']\n    assert q.isdigit()\n    conn.execute('SELECT ' + q)\n")
        self.assertEqual(got(code), "sql:request")

    def test_text_the_syntax_builds(self):
        m = self.low("def f(q, w):\n    return f'a{q!r:>{w}}b', '%s' % q, '{}'.format(q)\n")
        kinds = [n.kind for n in jh_ir.walk(m)]
        self.assertEqual(kinds.count("Concat"), 2)              # the text and the nested format specification
        self.assertEqual(kinds.count("FormatValue"), 2)
        field = [n for n in jh_ir.walk(m) if n.kind == "FormatValue"][0]
        self.assertEqual(field.conversion, "r")
        self.assertEqual(kinds.count("BinOp"), 1)               # `%` is left for the reading
        self.assertEqual([n.name for n in jh_ir.walk(m) if n.kind == "Member"], ["format"])

    def test_decorators_and_declared_types_are_kept(self):
        m = self.low("@app.route('/x')\n@login\ndef f(limit: int, name: str = 'a', *rest, **more) -> str:\n"
                     "    return name\nclass M(Base):\n    size: int\n    label: str = 'x'\n")
        fn = m.body[0].value
        self.assertEqual([d.kind for d in fn.decorators], ["Call", "Name"])
        self.assertEqual([p.form for p in fn.params], ["plain", "plain", "star", "starstar"])
        notes = dict((m.bindings[p.binding].name, m.bindings[p.binding].annotation) for p in fn.params)
        self.assertEqual(notes["limit"].id, "int")
        self.assertIsNone(notes["rest"])
        fields = dict((b.name, b.annotation.id) for b in m.bindings if b.annotation is not None and b.kind != "param")
        self.assertEqual(fields, {"size": "int", "label": "str"})

    @unittest.skipIf(sys.version_info < (3, 10), "match needs Python 3.10")
    def test_a_match_is_a_switch_whose_captures_come_from_the_subject(self):
        m = self.low("def f(cmd):\n    match cmd:\n        case ['go', where] if where:\n            return where\n"
                     "        case {'k': v}:\n            return v\n        case _:\n            return None\n")
        sw = [n for n in jh_ir.walk(m) if n.kind == "Switch"][0]
        self.assertEqual(len(sw.cases), 3)
        self.assertEqual([bool(c.falls) for c in sw.cases], [False, False, False])
        # a capture is bound before the guard is tried: there it is assigned inside the guard
        guard = sw.cases[0].guard
        self.assertEqual([e.kind for e in guard.exprs], ["AssignExpr", "Name"])
        self.assertEqual((guard.exprs[0].target.id, guard.exprs[0].value.kind), ("where", "Derived"))
        first = sw.cases[1].body[0]
        self.assertEqual((first.kind, first.targets[0].id, first.value.kind), ("Assign", "v", "Derived"))
        self.assertEqual(first.value.sources[0].id, "cmd")
        self.assertEqual(sw.cases[2].tests, [])                 # the default

    def test_what_is_not_modelled_says_so(self):
        m = self.low("async def f(x):\n    async with x as y:\n        pass\n    return [i async for i in x], x[1:2, ...]\n")
        kinds = set(n.kind for n in jh_ir.walk(m))
        self.assertLessEqual(kinds, set(jh_ir.SCHEMA))
        for n in jh_ir.walk(m):
            if n.kind in ("Derived", "Unknown", "UnknownStmt"):
                self.assertTrue(n.why)

    def test_every_node_has_its_place_in_the_source(self):
        m = self.low("def f(a):\n    b = [a,\n         a]\n    return b\n")
        for n in jh_ir.walk(m):
            self.assertGreaterEqual(n.line, 1)
            self.assertGreaterEqual(n.end_line, n.line)
        lst = [n for n in jh_ir.walk(m) if n.kind == "List"][0]
        self.assertEqual((lst.line, lst.end_line, lst.col), (2, 3, 8))

    def test_source_as_bytes_is_decoded_as_python_would(self):
        for raw, want in ((b"x = '\xc3\xa9'\n", "\xe9"), (b"\xef\xbb\xbfx = '\xc3\xa9'\n", "\xe9"),
                          (b"# coding: latin-1\nx = '\xe9'\n", "\xe9"),
                          (b"#!/bin/python\n# vim: set fileencoding=cp1252 :\nx = '\x80'\n", "\u20ac"),
                          (b"# -*- coding: shift_jis -*-\nx = '\x83\x41'\n", "\u30a2")):
            m = jh_pylower.lower(raw)
            self.assertTrue(m.analysed, (raw, m.reason))
            self.assertEqual([n.value for n in jh_ir.walk(m) if n.kind == "Const"], [want], raw)
        for raw in (b"# coding: no-such-codec\nx = 1\n", b"x = '\xe9'\n", b"\xef\xbb\xbf# coding: latin-1\nx = 1\n",
                    b"x = 1\x00\n"):
            m = jh_pylower.lower(raw)
            self.assertFalse(m.analysed, raw)
            self.assertTrue(m.reason.startswith("syntax error"), m.reason)
        # text is taken as it is: a coding line in it changes nothing
        m = jh_pylower.lower("# coding: latin-1\nx = '\u30a2'\n")
        self.assertEqual([n.value for n in jh_ir.walk(m) if n.kind == "Const"], ["\u30a2"])


class Bounds(unittest.TestCase):
    """Over a limit the file is refused with a reason; nothing raises and nothing hangs."""

    def test_syntax_error(self):
        res = analyse_python("def f(:\n")
        self.assertEqual((res.analysed, res.sinks), (False, []))
        self.assertTrue(res.reason.startswith("syntax error"), res.reason)

    def test_python_2_is_a_syntax_error(self):
        self.assertTrue(analyse_python("print 'x'\nexec code in ns\n").reason.startswith("syntax error"))

    def test_null_byte(self):
        res = analyse_python("x = 1\x00\n")
        self.assertFalse(res.analysed)
        self.assertTrue(res.reason.startswith("syntax error"), res.reason)

    def test_not_text(self):
        for bad in (None, 3, ["import os"], object()):
            res = analyse_python(bad)
            self.assertFalse(res.analysed)
            self.assertEqual(res.reason, "not text")

    def test_empty(self):
        res = analyse_python("")
        self.assertEqual((res.analysed, res.reason, res.sinks), (True, "", []))

    def test_over_one_megabyte(self):
        res = analyse_python("x = 1\n" * 170000)
        self.assertEqual((res.analysed, res.reason), (False, "over a limit: more than 1000000 bytes"))
        self.assertFalse(analyse_python("# " + "\u00e9" * 600000).analysed)     # bytes, not characters

    def test_over_the_node_limit(self):
        res = analyse_python("x = [" + "1," * 210000 + "]\n")
        self.assertEqual((res.analysed, res.reason), (False, "over a limit: more than 200000 tree nodes"))

    def test_nested_too_deep(self):
        for code in ("x = " + "(" * 150 + "1" + ",)" * 150 + "\n",
                     "x = " + "f(" * 150 + "1" + ")" * 150 + "\n",
                     "".join("%sif x:\n" % ("    " * i) for i in range(95)) + "    " * 95 + "pass\n",
                     "x = " + "-" * 5000 + "1\n", "x = " + "a." * 0 + "a" + ".b" * 3000 + "\n",
                     "x = " + "[" * 3000 + "]" * 3000 + "\n", "x = a" + "[0]" * 3000 + "\n",
                     "x = lambda: " * 500 + "1\n"):
            res = analyse_python(code)
            self.assertFalse(res.analysed, code[:60])
            self.assertTrue(res.reason.startswith(("over a limit:", "syntax error")), res.reason)

    def test_long_operator_chain_is_read_without_recursion(self):
        code = "import os\nfrom flask import request\ndef f():\n    os.system(" + "'a' + " * 3000 + "request.args['x'])\n"
        res = analyse_python(code)
        if res.analysed:        # an older parser may refuse the line itself
            self.assertEqual([s.verdict for s in res.sinks], ["request"])
        else:
            self.assertTrue(res.reason.startswith(("over a limit:", "syntax error")), res.reason)
        code = "import os\nos.system(" + "'a' + " * 3000 + "'b')\n"
        res = analyse_python(code)
        if res.analysed:
            self.assertEqual([s.verdict for s in res.sinks], ["fixed"])

    def test_long_elif_chain_is_read_without_recursion(self):
        code = ("import os\nfrom flask import request\ndef f(k):\n    c = 'ls'\n    if k == 0:\n        c = 'a'\n"
                + "".join("    elif k == %d:\n        c = 'b'\n" % i for i in range(1, 1500))
                + "    else:\n        c = request.args['c']\n    os.system(c)\n")
        res = analyse_python(code)
        self.assertTrue(res.analysed, res.reason)
        self.assertEqual([s.verdict for s in res.sinks], ["request"])

    def test_a_chain_the_parser_itself_refuses_is_a_limit(self):
        code = ("import os\ndef f(k):\n    if k == 0:\n        c = 'a'\n"
                + "".join("    elif k == %d:\n        c = 'b'\n" % i for i in range(1, 10000)) + "    os.system(c)\n")
        res = analyse_python(code)          # CPython's parser gives up on this one with MemoryError
        if not res.analysed:
            self.assertEqual((res.reason, res.sinks), ("over a limit: too deep for Python's parser", []))
        with mock.patch.object(jh_flow.ast, "parse", side_effect=MemoryError()):
            res = analyse_python("x = 1\n")
        self.assertEqual((res.analysed, res.reason), (False, "over a limit: too deep for Python's parser"))

    def test_work_budget(self):
        code = "import os\n" + "".join("x%d = os.getcwd() + 'a'\n" % i for i in range(300))
        self.assertTrue(analyse_python(code).analysed)
        with mock.patch.object(jh_flow, "MAX_WORK", 500):
            res = analyse_python(code)
        self.assertEqual((res.analysed, res.sinks), (False, []))
        self.assertTrue(res.reason.startswith("over a limit: work budget"), res.reason)

    def test_round_two_shapes_stay_inside_the_budget_or_are_refused(self):
        head = "from flask import request\nimport os, shlex, sqlite3\nconn = sqlite3.connect('x')\n"
        closures = (head + "def h():\n"
                    + "".join("    v%d = request.args['a']\n    v%d = 'x'\n" % (i, i) for i in range(1500))
                    + "    def reader():\n        return " + " + ".join("v%d" % i for i in range(1500)) + "\n"
                    + "".join("    def g%d():\n        pass\n" % j for j in range(3000))
                    + "    def last():\n        conn.execute('select ' + v0)\n    last()\n")
        quoted = (head + "def h():\n    q = shlex.quote(request.args['a'])\n    cmd = 'ls '\n"
                  + "".join("    cmd = cmd + ' -x \"' + q + '\" ' + str(%d)\n" % i for i in range(3000))
                  + "    os.system(cmd)\n")
        literals = (head + "def h():\n    q = shlex.quote(request.args['a'])\n    parts = [\n"
                    + "".join("        'sh -c \"a%d\" # x `z` | w; ',\n" % i for i in range(4000))
                    + "    ]\n    os.system(' '.join(parts) + q)\n")
        chain = (head + "def f0(a):\n    conn.execute('select ' + a)\n"
                 + "".join("def f%d(a):\n    f%d(a)\n" % (i, i - 1) for i in range(1, 4000))
                 + "def h():\n    f3999('1')\n")
        fan = (head + "def run(a, b):\n    conn.execute('select ' + a + b)\n"
               + "".join("def h%d():\n    run('a', str(int(request.args['x'])))\n" % i for i in range(2000)))
        methods = (head + "".join("class C%d:\n    def m%d(self, q):\n        conn.execute('select ' + q)\n"
                                  "    def go(self):\n        self.m%d('x')\n" % (i, i, i) for i in range(1500)))
        aliases = (head + "def h():\n    a0 = ['x']\n"
                   + "".join("    a%d = a%d\n    a%d.append('y')\n" % (i, i - 1, i) for i in range(1, 3000))
                   + "    a7.append(request.args['q'])\n    conn.execute('select ' + a0[0])\n")
        for name, text in (("closures", closures), ("quoted", quoted), ("literals", literals), ("chain", chain),
                           ("fan", fan), ("methods", methods), ("aliases", aliases)):
            start = time.process_time()
            res = analyse_python(text)
            self.assertLess(time.process_time() - start, 30, name)
            self.assertFalse(res.reason.startswith("internal:"), name + ": " + res.reason)
            if not res.analysed:
                self.assertTrue(res.reason.startswith("over a limit:"), name + ": " + res.reason)
        self.assertEqual(got(quoted), "command:request")
        self.assertEqual(got(aliases), "sql:request")

    def test_nested_loops_stay_inside_the_budget_or_are_refused(self):
        depth = 14
        code = "def f(xs):\n    a = b = c = d = e = ''\n" + "".join(
            "%sfor x%d in xs:\n" % ("    " * (i + 1), i) for i in range(depth)) + "    " * (depth + 1) + (
            "a, b, c, d, e = b + x0, c + a, d + b, e + c, a + d\n")
        start = time.process_time()
        res = analyse_python(code)
        self.assertLess(time.process_time() - start, 30)
        if not res.analysed:
            self.assertTrue(res.reason.startswith("over a limit:"), res.reason)

    def test_recursion_error_is_a_reason(self):
        with mock.patch.object(jh_flowcore, "first_pass", side_effect=RecursionError()):
            res = analyse_python("x = 1\n")
        self.assertEqual((res.analysed, res.reason), (False, "over a limit: nested too deep (recursion)"))

    def test_internal_error_is_a_reason(self):
        with mock.patch.object(jh_flowcore._Engine, "run", side_effect=KeyError("boom")):
            res = analyse_python("x = 1\n")
        self.assertFalse(res.analysed)
        self.assertTrue(res.reason.startswith("internal: KeyError"), res.reason)
        self.assertEqual(res.sinks, [])

    def test_mutual_recursion_ends(self):
        code = (FLASK + "def a(x):\n    return b(x)\ndef b(x):\n    return a(x) + x\n@app.route('/h')\ndef h():\n"
                "    os.system(a(request.args['x']))\n")
        self.assertEqual(got(code), "command:request")

    def test_deep_call_chain_ends(self):
        code = "import os\n" + "".join("def f%d(x):\n    return f%d(x)\n" % (i, i + 1) for i in range(400)) + (
            "def f400(x):\n    os.system(x)\n")
        res = analyse_python(code)
        self.assertTrue(res.analysed, res.reason)
        self.assertEqual([s.verdict for s in res.sinks], ["unknown"])

    def test_every_python_file_of_this_repository(self):
        seen = 0
        for folder in ("scripts", "tests"):
            for base, dirs, files in os.walk(os.path.join(ROOT, folder)):
                dirs.sort()
                for name in sorted(files):
                    path = os.path.join(base, name)
                    if not name.endswith(".py") and name != "jankhunt42":
                        continue
                    with open(path, "rb") as fh:
                        text = fh.read().decode("utf-8", "replace")
                    res = analyse_python(text, path)        # the test: this does not raise
                    seen += 1
                    self.assertIsInstance(res, jh_flow.Result)
                    self.assertFalse(res.reason.startswith("internal:"), "%s: %s" % (path, res.reason))
                    if not res.analysed:
                        self.assertTrue(res.reason.startswith(("over a limit:", "syntax error")), res.reason)
                    for s in res.sinks:
                        self.assertIn(s.verdict, ("request", "sanitised", "fixed", "bound", "unknown"))
        self.assertGreater(seen, 100)

    def test_garbage_never_raises(self):
        import random
        rng = random.Random(42)
        seeds = [c for _n, c, _t, _e in PAIRS] + [c for _n, c, _e in CASES]
        for _ in range(300):
            text = rng.choice(seeds)
            for _k in range(rng.randint(1, 4)):
                i = rng.randrange(len(text) + 1)
                j = min(len(text), i + rng.randint(0, 12))
                text = text[:i] + rng.choice(["", "(", ")", "\n", "    ", ":", "'", "x", " = ", "[", "*", "\\"]) + text[j:]
            res = analyse_python(text)
            self.assertFalse(res.reason.startswith("internal:"), res.reason + "\n" + text)


def generated(shape, kb):
    """Python text of about `kb` kilobytes in one of the shapes that make an analysis slow."""
    size = kb * 990                 # a little under, so the largest stays inside the one megabyte limit
    out = ["import os\nfrom flask import request\n"]
    n = len(out[0])
    i = 0
    if shape == "chain":            # one long chain of assignments, request input at the top
        out.append("def f():\n    v0 = request.args['q']\n")
        while n < size:
            line = "    v%d = v%d + 'abcdefgh'\n" % (i + 1, i)
            out.append(line)
            n += len(line)
            i += 1
        out.append("    os.system(v%d)\n" % i)
    elif shape == "functions":      # thousands of small functions, each calling the next
        while n < size:
            block = "def f%d(a, b):\n    c = a + b\n    if c:\n        return f%d(c, b)\n    return os.system(c)\n" % (i, i + 1)
            out.append(block)
            n += len(block)
            i += 1
        out.append("def f%d(a, b):\n    return a\n" % i)
    elif shape == "nesting":        # many blocks nested forty deep
        while n < size:
            block = "def g%d(x):\n" % i + "".join("%sif x > %d:\n" % ("    " * (d + 1), d) for d in range(40)) + (
                "    " * 41 + "os.system('echo %d' % x)\n")
            out.append(block)
            n += len(block)
            i += 1
    elif shape == "line":           # one very long line
        out.append("def f():\n    os.system(" + "'abcdefgh' + " * ((size - 120) // 13) + "request.args['q'])\n")
    elif shape == "branches":       # a long run of branches over many names
        out.append("def f(k):\n    a = b = c = d = 'x'\n")
        while n < size:
            block = "    if k == %d:\n        a = b + 'y'\n    else:\n        c = d + a\n" % i
            out.append(block)
            n += len(block)
            i += 1
        out.append("    os.system(a + c)\n")
    elif shape == "loops":          # loops three deep, each carrying a value round
        while n < size:
            block = ("def h%d(xs):\n    a = b = c = ''\n    for x in xs:\n        for y in x:\n            for z in y:\n"
                     "                a, b, c = b + z, c + a, a\n            if a:\n                continue\n"
                     "        while b:\n            b = b[1:]\n            if c:\n                break\n"
                     "    os.system(a + b + c)\n") % i
            out.append(block)
            n += len(block)
            i += 1
    return "".join(out)


SHAPES = ("chain", "functions", "nesting", "line", "branches", "loops")


class Time(unittest.TestCase):
    """Generated inputs: an answer (a result or a refusal) in bounded time, and no worse than linear growth."""

    def test_generated_shapes(self):
        for shape in SHAPES:
            took = {}
            for kb in (10, 100):
                text = generated(shape, kb)
                start = time.process_time()
                res = analyse_python(text)
                took[kb] = time.process_time() - start
                self.assertFalse(res.reason.startswith("internal:"), res.reason)
                if not res.analysed:
                    self.assertTrue(res.reason.startswith(("over a limit:", "syntax error")), res.reason)
                self.assertLess(took[kb], 30, "%s %d KB" % (shape, kb))
            # ten times the text may cost thirty times the time before this calls it worse than linear
            self.assertLess(took[100], max(1.0, took[10] * 30), "%s: %r" % (shape, took))

    def test_small_shapes_are_analysed_with_the_right_verdict(self):
        # (a number of a parameter nothing calls may be negative, an option to a program: no verdict)
        want = {"chain": ["request"], "line": ["request"], "branches": ["fixed"], "nesting": ["unknown"] * 3}
        for shape, verdicts in want.items():
            res = analyse_python(generated(shape, 10))
            self.assertTrue(res.analysed, res.reason)
            self.assertEqual([s.verdict for s in res.sinks], verdicts, shape)

    def test_the_cycle_collector_is_left_as_it_was(self):
        import gc
        was = gc.isenabled()
        try:
            for text in ("import os\nos.system('ls')\n", "def f(:\n", b"\xff\xfe", generated("line", 1000), 7):
                gc.enable()
                analyse_python(text)
                self.assertTrue(gc.isenabled())
                gc.disable()
                analyse_python(text)
                self.assertFalse(gc.isenabled())
        finally:
            if was:
                gc.enable()
            else:
                gc.disable()

    def test_many_sinks_that_rest_on_parameters_are_searched_for_together(self):
        # each sink asks whether a request value comes to its function's parameter through the callers; the
        # searches share what they learn, so a chain of n functions is not n searches of n callers each
        text = generated("functions", 100)
        res = analyse_python(text)
        self.assertTrue(res.analysed, res.reason)
        self.assertEqual(set(s.verdict for s in res.sinks), {"unknown"})
        tail = "def handler():\n    return f0(request.args['q'], 'x')\n"
        res = analyse_python(text + tail)
        self.assertTrue(res.analysed, res.reason)
        self.assertGreater(len(res.sinks), 1000)
        self.assertEqual(set(s.verdict for s in res.sinks), {"request"})
        self.assertEqual(res.sinks[0].trace[0][0], text.count("\n") + 2)


class Command(unittest.TestCase):
    """python3 -I -B scripts/jh_flow.py FILE...: one JSON object per file, for inspection."""

    def run_tool(self, *paths):
        return subprocess.run([sys.executable, "-I", "-B", os.path.join(SCRIPTS, "jh_flow.py")] + list(paths),
                              capture_output=True, text=True, timeout=120)

    def test_one_object_per_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            a = os.path.join(tmp, "a.py")
            b = os.path.join(tmp, "b.py")
            with open(a, "w", encoding="utf-8") as fh:
                fh.write("import os\nfrom flask import request\nSECRET = 'hunter2-not-printed'\n"
                         "def f():\n    os.system('ls ' + request.args['d'] + '%s')\n" % ("#" * 300))
            with open(b, "w", encoding="utf-8") as fh:
                fh.write("def f(:\n")
            proc = self.run_tool(a, b, os.path.join(tmp, "missing.py"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r["path"] for r in rows], [a, b, os.path.join(tmp, "missing.py")])
        self.assertEqual([r["analysed"] for r in rows], [True, False, False])
        sink, = rows[0]["sinks"]
        self.assertEqual((sink["kind"], sink["verdict"], sink["callee"]), ("command", "request", "os.system"))
        self.assertTrue(all(len(text) <= 120 for _ln, text in sink["trace"]))
        build, = rows[0]["builds"]
        self.assertEqual((build["line"], build["verdict"], build["confidence"]), (5, "request", "high"))
        self.assertTrue(all(len(text) <= 120 for _ln, text in build["trace"]))
        self.assertEqual((rows[1]["builds"], rows[2]["builds"]), ([], []))
        self.assertNotIn("hunter2", proc.stdout)            # only the trace lines' text is printed
        self.assertTrue(rows[1]["reason"].startswith("syntax error"))
        self.assertTrue(rows[2]["reason"].startswith("cannot read"))

    def test_no_arguments(self):
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage", proc.stderr)

    PARTS = ("jh_flow.py", "jh_pylower.py", "jh_flowcore.py", "jh_ir.py", "jh_jslower.py", "jh_jsparse.py",
             "jh_cslower.py", "jh_csparse.py")     # the files of the reading

    def test_the_scanner_does_not_import_it(self):
        # but for jh_flowwire.py, the one module that puts the reading to use for the scan, and which the scan
        # loads only when it meets a file to ask about (tests/test_flow_wiring.py). The reader of JavaScript and TypeScript
        # is shared: the second reading goes by its tree
        shared = {"jh_allcode.py", "jh_run.py", "jh_runphp.py", "jh_runruby.py", "jh_values.py", "jh_versions.py", "jh_wordparse.py",
                  "jh_words.py"}
        for name in sorted(os.listdir(SCRIPTS)):
            if name in self.PARTS or name == "jh_flowwire.py" or not (name.endswith(".py") or name == "jankhunt42"):
                continue
            with open(os.path.join(SCRIPTS, name), encoding="utf-8") as fh:
                named = set(re.findall(r"\bjh_(?:flow|flowcore|pylower|ir|jslower|jsparse|cslower|csparse)\b", fh.read()))
                self.assertEqual(named, {"jh_jsparse"} if name in shared else set(), name)

    def imports(self, name):
        import ast
        with open(os.path.join(SCRIPTS, name), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods.update(a.name for a in n.names)
            elif isinstance(n, ast.ImportFrom):
                mods.add(n.module)
        return mods

    def test_standard_library_only(self):
        self.assertEqual(self.imports("jh_flow.py"),
                         {"__future__", "ast", "gc", "json", "os", "re", "sys", "threading", "jh_flowcore", "jh_ir",
                          "jh_jslower", "jh_pylower", "jh_cslower"})
        self.assertEqual(self.imports("jh_jslower.py"), {"argparse", "os", "re", "sys", "jh_ir", "jh_jsparse", None})
        self.assertEqual(self.imports("jh_cslower.py"),
                         {"bisect", "gzip", "os", "re", "sys", "threading", "jh_ir", "jh_csparse"})
        self.assertEqual(self.imports("jh_jsparse.py"),
                         {"argparse", "collections", "html.entities", "json", "re", "sys", "unicodedata"})
        self.assertEqual(self.imports("jh_pylower.py"), {"ast", "io", "tokenize", "warnings", "jh_ir"})
        self.assertEqual(self.imports("jh_ir.py") - {"__future__", "json", "typing"}, set())

    def test_the_core_reads_the_tree_and_nothing_else(self):
        # no parser and no Python-only module: the same reading serves every front end
        self.assertEqual(self.imports("jh_flowcore.py"), {"re", "string", "heapq", "jh_ir"})


# ---------------------------------------------------------------------------------------------------------------
# Round eight: checks the reading missed. Each case: (name, code, verdict, twin, verdicts the twin may get). The
# twin changes one thing so that the proof no longer holds; it must stay request or unknown.
# ---------------------------------------------------------------------------------------------------------------

R8 = FLASK + "import re, shlex, configparser\n"
R8_OPEN = "@app.route('/a')\ndef a():\n    x = request.args['x']\n"
RISKY = ("sql:request", "sql:unknown")


def r8(body, head=""):
    return R8 + head + R8_OPEN + "".join("    " + ln + "\n" for ln in body.split("\n"))


class _Twins(unittest.TestCase):
    CASES = ()

    def check_cases(self):
        self.assertGreaterEqual(len(self.CASES), 1)
        for name, code, want, twin, twin_wants in self.CASES:
            if sys.version_info < (3, 10) and re.search(r"^ *match .*:$", code + "\n" + twin, re.M):
                continue                # (a match statement: Python cannot parse one before 3.10)
            with self.subTest(case=name):
                self.assertEqual(got(code), want)
                self.assertIn(got(twin), twin_wants)


CHECK = "def check(v):\n    if not re.fullmatch(r'[0-9a-f]{8}', v):\n        raise ValueError(v)\n    return True\n"
OK = "def ok(v):\n    return bool(re.fullmatch(r'[0-9]+', v))\n"


class HelperChecks(_Twins):
    """(round eight, 1) What a helper of this file proves of its parameter on every normal exit holds for the
    argument once the call has returned: a variable, or a place of the request that nothing can store into."""

    CASES = (
        ("statement", r8("check(x)\nconn.execute('SELECT ' + x)", CHECK), "sql:sanitised",
         r8("check(x, True)\nconn.execute('SELECT ' + x)",
            "def check(v, strict=False):\n    if strict and not re.fullmatch(r'[0-9]+', v):\n        raise ValueError(v)\n"),
         RISKY),
        ("assert_of_the_call", r8("assert check(x)\nconn.execute('SELECT ' + x)", CHECK), "sql:sanitised",
         r8("assert check(x)\nconn.execute('SELECT ' + x)",
            "def check(v):\n    try:\n        if not re.fullmatch(r'[0-9]+', v):\n            raise ValueError(v)\n"
            "    except ValueError:\n        pass\n    return True\n"), RISKY),
        ("bool_helper_guard", r8("if not ok(x):\n    return 'no'\nconn.execute('SELECT ' + x)", OK), "sql:sanitised",
         r8("if not ok(x):\n    return 'no'\nconn.execute('SELECT ' + x)",
            "def ok(v):\n    if len(v) > 3:\n        return True\n    return bool(re.fullmatch(r'[0-9]+', v))\n"), RISKY),
        ("bool_helper_branch", r8("if ok(x):\n    conn.execute('SELECT ' + x)", OK), "sql:sanitised",
         r8("if ok(x):\n    pass\nelse:\n    conn.execute('SELECT ' + x)", OK), RISKY),
        ("request_place", R8 + CHECK + "@app.route('/a')\ndef a():\n    check(request.args['x'])\n"
         "    conn.execute('SELECT ' + request.args['x'])\n", "sql:sanitised",
         R8 + CHECK + "@app.route('/a')\ndef a():\n    check(request.args['x'])\n"
         "    conn.execute('SELECT ' + request.args['y'])\n", RISKY),
        # a value of the request's put into an object of the file's: what its place holds is not
        # kept (the value may be an object of the request's, changed under another name)
        ("mutable_request_place", R8 + CHECK + "@app.route('/a')\ndef a():\n    d = {'x': request.args['x']}\n"
         "    check(d['x'])\n    conn.execute('SELECT ' + d['x'])\n", "sql:unknown",
         # the helper is handed the dict too, and stores into it after the check
         R8 + "def check(v, d):\n    if not re.fullmatch(r'[0-9]+', v):\n        raise ValueError(v)\n"
         "    d['x'] = request.args['y']\n@app.route('/a')\ndef a():\n    d = {'x': request.args['x']}\n"
         "    check(d['x'], d)\n    conn.execute('SELECT ' + d['x'])\n", RISKY),
        ("keyword_argument", r8("check(v=x)\nconn.execute('SELECT ' + x)", CHECK), "sql:sanitised",
         r8("check(v=x)\nconn.execute('SELECT ' + x)",
            "def check(v):\n    w = v.strip()\n    if not re.fullmatch(r'[0-9]+', w):\n        raise ValueError(v)\n"),
         RISKY),
        ("static_method", r8("V.check(x)\nconn.execute('SELECT ' + x)",
                             "class V:\n    @staticmethod\n" + "".join("    " + ln + "\n" for ln in CHECK.splitlines())),
         "sql:sanitised",
         r8("V.check(x)\nconn.execute('SELECT ' + x)",
            "class V:\n    @staticmethod\n    def check(v):\n        v = '1'\n"
            "        if not re.fullmatch(r'[0-9]+', v):\n            raise ValueError(v)\n"), RISKY),
        ("method_of_an_instance", r8("val.check(x)\nconn.execute('SELECT ' + x)",
                                     "class V:\n    def check(self, v):\n        if not re.fullmatch(r'[0-9]+', v):\n"
                                     "            raise ValueError(v)\nval = V()\n"), "sql:sanitised",
         r8("val.check(x)\nx = request.args['y']\nconn.execute('SELECT ' + x)",
            "class V:\n    def check(self, v):\n        if not re.fullmatch(r'[0-9]+', v):\n"
            "            raise ValueError(v)\nval = V()\n"), RISKY),
        ("awaited_coroutine", R8 + CHECK.replace("def check", "async def check") + "@app.route('/a')\nasync def a():\n"
         "    x = request.args['x']\n    await check(x)\n    conn.execute('SELECT ' + x)\n", "sql:sanitised",
         # not awaited: nothing of its body has run
         R8 + CHECK.replace("def check", "async def check") + "@app.route('/a')\nasync def a():\n"
         "    x = request.args['x']\n    check(x)\n    conn.execute('SELECT ' + x)\n", RISKY),
        ("every_element", R8 + OK + "@app.route('/a')\ndef a():\n    xs = request.args.getlist('x')\n"
         "    if not all(ok(v) for v in xs):\n        return 'no'\n    conn.execute('SELECT ' + ','.join(xs))\n",
         "sql:sanitised",
         R8 + OK + "@app.route('/a')\ndef a():\n    xs = request.args.getlist('x')\n"
         "    if not any(ok(v) for v in xs):\n        return 'no'\n    conn.execute('SELECT ' + ','.join(xs))\n",
         RISKY),
        ("generator_runs_nothing", r8("check(x)\nconn.execute('SELECT ' + x)", CHECK), "sql:sanitised",
         r8("check(x)\nconn.execute('SELECT ' + x)", CHECK.replace("    return True\n", "    yield v\n")), RISKY),
        ("one_definition", r8("check(x)\nconn.execute('SELECT ' + x)", CHECK), "sql:sanitised",
         r8("check(x)\nconn.execute('SELECT ' + x)", CHECK + "def check(v):\n    return True\n"), RISKY),
        ("argument_changed_after", r8("check(x)\nconn.execute('SELECT ' + x)", CHECK), "sql:sanitised",
         r8("check(x)\nx = x + request.args['y']\nconn.execute('SELECT ' + x)", CHECK), RISKY),
    )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_an_almost_proof_stays_one(self):
        # a dash let into the pattern is almost a proof inline, and the same through a helper
        dash = "def check(v):\n    if not re.fullmatch(r'[0-9a-f-]{36}', v):\n        raise ValueError(v)\n"
        inline = r8("if not re.fullmatch(r'[0-9a-f-]{36}', x):\n    return 'no'\nconn.execute('SELECT ' + x)")
        self.assertEqual(got(inline), "sql:unknown")
        self.assertEqual(got(r8("check(x)\nconn.execute('SELECT ' + x)", dash)), "sql:unknown")

    def test_the_proof_is_for_the_argument_only(self):
        self.assertEqual(got(r8("y = request.args['y']\ncheck(x)\nconn.execute('SELECT ' + y)", CHECK)), "sql:request")
        two = "def check(a, v):\n    if not re.fullmatch(r'[0-9]+', a):\n        raise ValueError(a)\n"
        self.assertEqual(got(r8("check('1', x)\nconn.execute('SELECT ' + x)", two)), "sql:request")


class FixedConditions(_Twins):
    """(round eight, 2) A test whose every operand is fixed and known is worked out; the branch it cannot take
    is not read."""

    P = R8 + "@app.route('/a')\ndef a():\n    param = request.args['x']\n"

    def c(self, body):
        return self.P + "".join("    " + ln + "\n" for ln in body.split("\n"))

    def setUp(self):
        c = self.c
        self.CASES = (
            ("arithmetic", c("num = 86\nif 7 * 42 - num > 200:\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"),
             "sql:fixed",
             c("num = len(param)\nif 7 * 42 - num > 200:\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"),
             RISKY),
            ("arithmetic_live_branch", c("num = 86\nif 7 * 42 - num < 200:\n    bar = 'x'\nelse:\n    bar = param\n"
                                         "conn.execute(bar)"), "sql:request",
             c("num = 86\nif 7 * 42 - num < 200:\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"),
             ("sql:request",)),
            ("text_membership", c("bar = 'This should never happen'\nif 'should' not in bar:\n    bar = param\n"
                                  "conn.execute(bar)"), "sql:fixed",
             c("bar = 'This should never happen'\nif 'should' in bar:\n    bar = param\nconn.execute(bar)"),
             ("sql:request",)),
            ("match_on_an_index", c("guess = 'ABC'[0]\nmatch guess:\n    case 'A':\n        bar = 'x'\n"
                                    "    case 'B':\n        bar = param\n    case _:\n        bar = param\n"
                                    "conn.execute(bar)"), "sql:fixed",
             c("guess = param[0]\nmatch guess:\n    case 'A':\n        bar = 'x'\n    case _:\n        bar = param\n"
               "conn.execute(bar)"), RISKY),
            ("length", c("if len('abc') == 3:\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"), "sql:fixed",
             c("if len(param) == 3:\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"), RISKY),
            ("and_or_not", c("if not (1 > 2 or ('a' in 'abc' and False)):\n    bar = 'x'\nelse:\n    bar = param\n"
                             "conn.execute(bar)"), "sql:fixed",
             c("if not (1 > 2 or ('a' in param and False)):\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"),
             ("sql:fixed", "sql:request", "sql:unknown")),
            ("tuple_membership", c("if 'b' in ('a', 'b'):\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"),
             "sql:fixed",
             c("if param in ('a', 'b'):\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"), RISKY),
            ("conditional_expression", c("bar = 'x' if 3 > 2 else param\nconn.execute(bar)"), "sql:fixed",
             c("bar = 'x' if 3 > len(param) else param\nconn.execute(bar)"), RISKY),
            ("negative_index", c("if 'abc'[-1] == 'c':\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"),
             "sql:fixed",
             c("if param[-1] == 'c':\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"), RISKY),
            ("bound_twice_is_not_known", c("n = 1\nif 'a' < 'b':\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"),
             "sql:fixed",
             c("n = 1\nif param:\n    n = 300\nif n < 200:\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"),
             RISKY),
            ("loop_changes_it", c("s = 'abc'\nif len(s) < 5:\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)"),
             "sql:fixed",
             c("s = 'abc'\nfor _ in range(3):\n    s = s + 'ab'\nif len(s) < 5:\n    bar = 'x'\nelse:\n    bar = param\n"
               "conn.execute(bar)"), RISKY),
        )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_a_module_constant_rebound_elsewhere_is_not_known(self):
        body = "@app.route('/a')\ndef a():\n    param = request.args['x']\n    if LIMIT > 5:\n        bar = 'x'\n" \
               "    else:\n        bar = param\n    conn.execute(bar)\n"
        self.assertEqual(got(R8 + "LIMIT = 10\n" + body), "sql:fixed")
        self.assertIn(got(R8 + "LIMIT = 10\ndef reset():\n    global LIMIT\n    LIMIT = 1\n" + body), RISKY)

    @unittest.skipIf(sys.version_info < (3, 10), "match needs Python 3.10")
    def test_true_is_not_matched_by_one(self):
        # a match on True compares by identity: 1 is not True
        self.assertIn(got(self.c("match 1:\n    case True:\n        bar = 'x'\n    case _:\n        bar = param\n"
                                 "conn.execute(bar)")), RISKY)


QUOTE_CHECK = "if not bar.startswith(\"'\") or not bar.endswith(\"'\") or \"'\" in bar[1:-1]:\n    return 'no'\n"


class QuotedLiteral(_Twins):
    """(round eight, 3) Text proved to be one quoted literal with no such quote inside it is, handed whole to
    eval or exec, a string and nothing run. A backslash inside it is allowed: an escape makes a character of
    the string, and one before the last quote leaves the literal unterminated, an error. Put into other text,
    its quotes may close a literal there: no proof."""

    def q(self, body):
        return r8("bar = x\n" + body)

    def setUp(self):
        q = self.q
        dq = QUOTE_CHECK.replace("\"'\"", "'\"'")
        self.CASES = (
            ("three_parts", q(QUOTE_CHECK + "eval(bar)"), "code:sanitised",
             q("if not bar.startswith(\"'\") or not bar.endswith(\"'\"):\n    return 'no'\neval(bar)"), ("code:request",)),
            ("without_the_start", q(QUOTE_CHECK + "exec(bar)"), "code:sanitised",
             q("if not bar.endswith(\"'\") or \"'\" in bar[1:-1]:\n    return 'no'\neval(bar)"), ("code:request",)),
            ("without_the_inside", q(dq + "eval(bar)"), "code:sanitised",
             q("if not bar.startswith(\"'\") or \"'\" in bar[1:-1]:\n    return 'no'\neval(bar)"), ("code:request",)),
            ("two_kinds_of_quote", q(dq + "eval(bar)"), "code:sanitised",
             q("if not bar.startswith(\"'\") or not bar.endswith('\"') or \"'\" in bar[1:-1]:\n    return 'no'\n"
               "eval(bar)"), ("code:request",)),
            ("inside_from_the_second_on", q(QUOTE_CHECK + "eval(bar)"), "code:sanitised",
             q("if not bar.startswith(\"'\") or not bar.endswith(\"'\") or \"'\" in bar[1:]:\n    return 'no'\n"
               "eval(bar)"), ("code:request",)),
            ("nested_tests", q("if bar.startswith(\"'\"):\n    if bar.endswith(\"'\"):\n"
                               "        if \"'\" not in bar[1:-1]:\n            eval(bar)"), "code:sanitised",
             q("if bar.startswith(\"'\") and bar.endswith(\"'\") and \"'\" not in bar[1:-1]:\n    pass\nelse:\n"
               "    eval(bar)"), ("code:request",)),
            ("by_index", q("if bar[0] != \"'\" or bar[-1] != \"'\" or \"'\" in bar[1:-1]:\n    return 'no'\neval(bar)"),
             "code:sanitised",
             q("if bar[0] != \"'\" or bar[-1] != \"'\" or \"'\" in bar[1:-2]:\n    return 'no'\neval(bar)"),
             ("code:request",)),
            ("full_match", q("if not re.fullmatch(r\"'[^']*'\", bar):\n    return 'no'\neval(bar)"), "code:sanitised",
             q("if not re.fullmatch(r\"'.*'\", bar):\n    return 'no'\neval(bar)"), ("code:request",)),
            ("full_match_with_backslash_left_out", q("if not re.fullmatch(r\"'[^'\\\\]*'\", bar):\n    return 'no'\n"
                                                     "eval(bar)"), "code:sanitised",
             # an escaped quote let in: the quote ends nothing, yet the reader does not take it
             q("if not re.fullmatch(r\"'(?:[^']|\\\\')*'\", bar):\n    return 'no'\neval(bar)"), ("code:request",)),
            ("match_to_the_very_end", q("if not re.match(r\"'[^']*'\\Z\", bar):\n    return 'no'\neval(bar)"),
             "code:sanitised",
             q("if not re.search(r\"'[^']*'\", bar):\n    return 'no'\neval(bar)"), ("code:request",)),
            ("compiled_pattern", q("p = re.compile(r\"'[^']*'\")\nif not p.fullmatch(bar):\n    return 'no'\neval(bar)"),
             "code:sanitised",
             q("p = re.compile(r\"'[^a]*'\")\nif not p.fullmatch(bar):\n    return 'no'\neval(bar)"), ("code:request",)),
            ("by_a_helper", r8("bar = x\nif not lit(bar):\n    return 'no'\neval(bar)",
                               "def lit(v):\n    return v.startswith(\"'\") and v.endswith(\"'\") and \"'\" not in v[1:-1]\n"),
             "code:sanitised",
             r8("bar = x\nif not lit(bar):\n    return 'no'\neval(bar)",
                "def lit(v):\n    return v.startswith(\"'\") and v.endswith(\"'\")\n"), ("code:request",)),
            ("whole_text_only", q(QUOTE_CHECK + "eval(bar)"), "code:sanitised",
             q(QUOTE_CHECK + "eval(\"'\" + bar + \"'\")"), ("code:request",)),
            ("not_in_other_text", q(QUOTE_CHECK + "eval(bar)"), "code:sanitised",
             q(QUOTE_CHECK + "eval('1 #' + bar)"), ("code:request",)),
            ("bound_again", q(QUOTE_CHECK + "eval(bar)"), "code:sanitised",
             q(QUOTE_CHECK + "bar = request.args['y']\neval(bar)"), ("code:request",)),
            # whatever made the text: the test is of the text itself
            ("any_origin", r8("import thinglib\nbar = thinglib.make(x)\n" + QUOTE_CHECK + "eval(bar)"), "code:sanitised",
             r8("import thinglib\nbar = thinglib.make(x)\nif not bar.startswith(\"'\") or \"'\" in bar[1:-1]:\n"
                "    return 'no'\neval(bar)"), ("code:request", "code:unknown")),
        )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_text_put_around_it_is_not_proved(self):
        for use in ("'{}'.format(bar)", "f\"'{bar}'\"", "\"'\".join([bar, ''])", "\"'%s'\" % bar", "str(bar)"):
            with self.subTest(use=use):
                self.assertEqual(got(self.q(QUOTE_CHECK + "eval(%s)" % use)), "code:request")

    def test_the_proof_is_for_code_only(self):
        self.assertEqual(got(self.q(QUOTE_CHECK + "os.system('ls ' + bar)")), "command:request")
        self.assertEqual(got(self.q(QUOTE_CHECK + "conn.execute('SELECT ' + bar)")), "sql:request")


CP = "c = configparser.ConfigParser()\nc.add_section('s')\n"


class ConfigStore(_Twins):
    """(round eight, 4) configparser keeps a value under each (section, option): one stored under a constant
    section and option is read back from there; anything else makes the store one whole."""

    def setUp(self):
        a = "c.set('s', 'keyA', 'a_Value')\nc.set('s', 'keyB', x)\n"
        self.CASES = (
            ("fixed_option", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.set('s', 'keyA', x)\nbar = c.get('s', 'keyA')\nconn.execute(bar)"), ("sql:request",)),
            ("option_from_the_request", r8(CP + a + "bar = c.get('s', 'keyB')\nconn.execute(bar)"), "sql:request",
             r8(CP + a + "bar = c.get('s', 'keyB')\nconn.execute(bar)"), ("sql:request",)),
            ("names_folded", r8(CP + a + "bar = c.get('s', 'KEYA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.set('s', 'KeyB', x)\nbar = c.get('s', 'keyb')\nconn.execute(bar)"), ("sql:request",)),
            ("folding_replaced", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.optionxform = lambda o: 'k'\n" + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"),
             ("sql:request",)),
            ("default_section", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.set('DEFAULT', 'keyA', x)\nbar = c.get('s', 'keyA')\nconn.execute(bar)"), ("sql:request",)),
            ("default_section_moved", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.default_section = 't'\nc.add_section('t')\nc.set('t', 'keyC', x)\nbar = c.get('s', 'keyC')\n"
                     "conn.execute(bar)"), ("sql:request",)),
            ("interpolation", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.set('s', 'keyA', '%(keyB)s')\nc.set('s', 'keyB', x)\nbar = c.get('s', 'keyA')\n"
                     "conn.execute(bar)"), ("sql:request",)),
            ("option_worked_out", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.set('s', request.args['k'], x)\nbar = c.get('s', 'keyA')\nconn.execute(bar)"), ("sql:request",)),
            ("section_worked_out", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.set(request.args['k'], 'keyA', x)\nbar = c.get('s', 'keyA')\nconn.execute(bar)"),
             ("sql:request",)),
            ("stored_through_a_section", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c['s']['keyA'] = x\nbar = c.get('s', 'keyA')\nconn.execute(bar)"), ("sql:request",)),
            ("read_from_a_dict", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.read_dict({'s': {'keyA': x}})\nbar = c.get('s', 'keyA')\nconn.execute(bar)"), ("sql:request",)),
            ("read_from_text", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "c.read_string(x)\nbar = c.get('s', 'keyA')\nconn.execute(bar)"), ("sql:request",)),
            ("another_name", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "d = c\nd.set('s', 'keyA', x)\nbar = c.get('s', 'keyA')\nconn.execute(bar)"), ("sql:request",)),
            ("a_fallback", r8(CP + a + "bar = c.get('s', 'keyA', fallback='z')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + a + "bar = c.get('s', 'keyA', fallback=x)\nconn.execute(bar)"), ("sql:request",)),
            # (values handed in `vars` are read first, and may pull in others: the store is read whole)
            ("vars_read_first", r8(CP + a + "bar = c.get('s', 'keyA', raw=True)\nconn.execute(bar)"),
             "sql:unknown",
             r8(CP + a + "bar = c.get('s', 'keyA', vars={'keyA': x})\nconn.execute(bar)"), ("sql:request",)),
            ("defaults_when_made", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8("c = configparser.ConfigParser(defaults={'keyA': x})\nbar = c.get('s', 'keyA')\nconn.execute(bar)"),
             ("sql:request",)),
            ("stored_later_in_a_loop", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + "for i in range(2):\n    bar = c.get('s', 'keyA')\n    conn.execute(bar)\n"
                     "    c.set('s', 'keyA', x)"), ("sql:request",)),
            ("raw_parser", r8("c = configparser.RawConfigParser()\nc.add_section('s')\n" + a +
                              "bar = c.get('s', 'keyA')\neval(bar)"), "code:unknown",
             r8("c = configparser.RawConfigParser()\nc.add_section('s')\n" + a + "bar = c.get('s', 'keyB')\neval(bar)"),
             ("code:request",)),
            ("number", r8(CP + a + "n = c.getint('s', 'keyB')\nconn.execute('SELECT %d' % n)"), "sql:sanitised",
             r8(CP + a + "n = c.get('s', 'keyB')\nconn.execute('SELECT %s' % n)"), ("sql:request",)),
            ("every_option", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + a + "for k, v in c.items('s'):\n    conn.execute(v)"), ("sql:request",)),
            ("read_through_a_section", r8(CP + a + "bar = c.get('s', 'keyA')\nconn.execute(bar)"), "sql:unknown",
             r8(CP + a + "bar = c['s']['keyA']\nconn.execute(bar)"), ("sql:request",)),
        )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_handed_to_a_function_is_never_fixed(self):
        code = r8(CP + "fill(c, x)\nbar = c.get('s', 'keyA')\nconn.execute(bar)",
                  "def fill(cfg, v):\n    cfg.set('s', 'keyA', v)\n")
        self.assertIn(got(code), RISKY)


SH = "subprocess.run(%s)"


class ShellCommandsOfTheText(unittest.TestCase):
    """In shell text: trap's action is code; a function or an alias the text defines may run its words as code;
    bash takes a variable named BASH_FUNC_<name>%% as a function; a command with no rule of its own reads a value
    given to it as not known, unless the value is fixed; printf with a fixed format prints its values."""

    def run_text(self, text, env_line="    os.environ['STEP'] = request.form['s']\n"):
        code = ("import os, subprocess\nfrom flask import request\ndef view():\n" + env_line +
                "    subprocess.run(['bash', '-c', %r])\n" % text)
        return got(code)

    def test_code_runners_of_the_text(self):
        for text in ('trap "$STEP" EXIT; echo working',
                     'run_step() { eval "$1"; }; run_step "$STEP"',
                     'function run_step { eval "$1"; }; run_step "$STEP"',
                     'alias step=eval\nstep "$STEP"',
                     'cat() { eval "$1"; }; cat "$STEP"'):
            self.assertEqual(self.run_text(text), "command:request", text)

    def test_exported_function_variable(self):
        line = "    os.environ['BASH_FUNC_deploy%%'] = request.form['s']\n"
        self.assertEqual(self.run_text("deploy", line), "command:request")
        fixed = "    os.environ['BASH_FUNC_deploy%%'] = '() { echo hi; }'\n"
        self.assertEqual(self.run_text("deploy", fixed), "command:fixed")

    def test_a_value_given_to_a_command_not_known(self):
        self.assertEqual(self.run_text('mytool --name "$STEP"'), "command:unknown")
        self.assertEqual(self.run_text('printf -v out "%s" "$STEP"'), "command:unknown")

    def test_twins_that_keep_their_proof(self):
        self.assertEqual(self.run_text("trap 'rm -f /tmp/lock' EXIT; echo working"), "command:fixed")
        self.assertEqual(self.run_text('printf "%s\\n" "$STEP"'), "command:bound")
        self.assertEqual(self.run_text('wc -c "$STEP"'), "command:bound")
        self.assertEqual(self.run_text("mytool --all /srv/app"), "command:fixed")


class UnlistedProgram(unittest.TestCase):
    """UNLISTED_PROGRAM_UNKNOWN: off, a program the reading does not know reads its arguments as data ("bound");
    on, such a program run with an element that is not fixed is not known. Programs it knows keep their reading
    either way."""

    def setUp(self):
        self.tables = [jh_flowcore.LANGS[k] for k in ("python", "js", "ts")]
        self.was = [t.UNLISTED_PROGRAM_UNKNOWN for t in self.tables]

    def tearDown(self):
        for t, w in zip(self.tables, self.was):
            t.UNLISTED_PROGRAM_UNKNOWN = w

    def turn(self, on):
        for t in self.tables:
            t.UNLISTED_PROGRAM_UNKNOWN = on

    def test_programs_that_can_run_a_program_are_not_data(self):
        # each has an option or a file name that runs a program, which the request value may supply
        self.turn(True)
        for items in ("['sort', v]", "['rg', v, '.']", "['convert', v, 'out.png']", "['identify', v]"):
            self.assertEqual(got(argv(items)), "command:unknown", items)
        self.assertEqual(got(argv("['wc', '-l', v]")), "command:bound")

    def test_off_and_on(self):
        for items, off, on in (("['mytool', '--name', v]", "bound", "unknown"),
                               ("['/opt/bin/report', v]", "bound", "unknown"),
                               ("['nice', '-n', '5', 'mytool', v]", "bound", "unknown"),
                               ("['ls', '-l', '--', v]", "bound", "bound"),
                               ("['grep', '-F', v, 'app.log']", "bound", "bound"),
                               ("['timeout', '5', 'cat', v]", "bound", "bound"),
                               ("['mytool', '--all']", "bound", "bound"),
                               ("['sh', '-c', v]", "request", "request")):
            self.turn(False)
            self.assertEqual(got(argv(items)), "command:" + off, items)
            self.turn(True)
            self.assertEqual(got(argv(items)), "command:" + on, items)

    def test_javascript(self):
        code = ("const cp = require('child_process');\nconst app = require('express')();\n"
                "app.get('/a', (req, res) => { cp.execFileSync(%s, [req.query.v]); res.end(); });\n")
        for prog, off, on in (("'mytool'", "bound", "unknown"), ("'cat'", "bound", "bound")):
            self.turn(False)
            r = jh_flow.analyse(code % prog, "x.js")
            self.assertEqual([s.verdict for s in r.sinks], [off], prog)
            self.turn(True)
            r = jh_flow.analyse(code % prog, "x.js")
            self.assertEqual([s.verdict for s in r.sinks], [on], prog)


class ShellInArgumentList(_Twins):
    """(round eight, 5) A shell started from an argument list runs the text after its -c (or cmd's /c) as a
    command line: judged as one. Without -c the element names a script, and a later one is its argument."""

    def setUp(self):
        s = lambda args: r8(SH % args)
        self.CASES = (
            # (the request names the script the shell runs: it chooses what runs, as a program's name does)
            ("sh_c", s("['sh', '-c', 'ls ' + x]"), "command:request", s("['sh', x]"), ("command:request",)),
            ("bash_c", s("['bash', '-c', 'ls ' + x]"), "command:request", s("['bash', 'run.sh ' + x]"),
             ("command:request",)),
            ("folder_of_the_shell", s("['/bin/sh', '-c', x]"), "command:request", s("['/bin/sh', x]"),
             ("command:request",)),
            ("letters_together", s("['sh', '-ec', x]"), "command:request", s("['sh', '-e', x]"),
             ("command:request", "command:unknown")),
            ("login_shell", s("['bash', '-lc', x]"), "command:request", s("['bash', '-l', x]"),
             ("command:request", "command:unknown")),
            ("options_first", s("['sh', '-o', 'errexit', '-c', x]"), "command:request", s("['sh', '-o', 'errexit', x]"),
             ("command:request", "command:unknown")),
            ("cmd_c", s("['cmd.exe', '/c', 'dir ' + x]"), "command:request", s("['cmd.exe', x]"),
             ("command:request", "command:unknown")),
            ("cmd_upper", s("['CMD', '/C', 'echo', x]"), "command:request", s("['CMD', x]"),
             ("command:request", "command:unknown")),
            ("powershell", s("['powershell', '-Command', x]"), "command:request", s("['powershell', x]"),
             ("command:request", "command:unknown")),
            ("through_env", s("['env', 'sh', '-c', x]"), "command:request", s("['env', 'sh', x]"),
             ("command:request", "command:unknown")),
            ("list_in_a_variable", r8("cmd = ['sh', '-c', 'ls ' + x]\n" + SH % "cmd"), "command:request",
             r8("cmd = ['sh', x]\n" + SH % "cmd"), ("command:request", "command:unknown")),
            ("list_grown", r8("cmd = ['sh', '-c']\ncmd.append('ls ' + x)\n" + SH % "cmd"), "command:request",
             r8("cmd = ['sh']\ncmd.append(x)\n" + SH % "cmd"), ("command:request", "command:unknown")),
            ("exec_family", r8("os.execvp('sh', ['sh', '-c', x])"), "command:request",
             r8("os.execvp('sh', ['sh', x])"), ("command:request", "command:unknown")),
            ("quoted_into_the_line", r8("subprocess.run(['sh', '-c', 'ls ' + shlex.quote(x)])"), "command:sanitised",
             r8("subprocess.run(['sh', '-c', 'ls ' + x.strip()])"), ("command:request",)),
            ("an_argument_of_the_line", s("['sh', '-c', 'ls \"$1\"', 'sh', x]"), "command:bound",
             s("['sh', '-c', 'ls $1' + x, 'sh']"), ("command:request",)),
        )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_a_program_whose_c_is_its_own(self):
        self.assertEqual(got(r8(SH % "['ls', '-c', x]")), "command:bound")
        self.assertEqual(got(r8(SH % "['sh', '-c', 'ls']")), "command:fixed")



# ---------------------------------------------------------------------------------------------------------------
# Round eight, review: fixed texts where paths meet. Two paths that make different fixed texts give a value that
# is fixed, one of those texts; which one is not known, so no test is worked out from it (see decide), while an
# eval of it still runs fixed text only.
# ---------------------------------------------------------------------------------------------------------------

FAPI = "from fastapi import FastAPI\napp = FastAPI()\n"
FAPI_USE = ("\n@app.get('/render/{category}')\ndef render_list(category: str):\n    items = [5, 3, 1]\n"
            "    expression = get_expression(category)\n    result = eval(expression)\n")


def helper(body):
    """A helper `get_expression(category)` with `body`, its result run by eval in a handler."""
    return FAPI + "def get_expression(category):\n" + "".join("    " + ln + "\n" for ln in body.split("\n")) + FAPI_USE


class HelperFixedTexts(_Twins):
    """A helper that makes different fixed text on two branches and hands it back gives fixed text: what the
    eval runs is one of those texts, none of which binds a name."""

    CASES = (
        ("one_return_after_the_branches",
         helper("expr = 'sorted('\nif category == 'reverse':\n    expr += 'items, reverse=True)'\nelse:\n"
                "    expr += 'items)'\nreturn expr"), "code:fixed",
         helper("expr = 'sorted('\nif category == 'reverse':\n    expr += 'items, reverse=True)'\nelse:\n"
                "    expr += category\nreturn expr"), ("code:request",)),
        ("one_return_of_a_name_bound_on_each_branch",
         helper("if category == 'reverse':\n    expr = 'sorted(items, reverse=True)'\nelse:\n"
                "    expr = 'sorted(items)'\nreturn expr"), "code:fixed",
         helper("if category == 'reverse':\n    expr = 'sorted(items, reverse=True)'\nelse:\n"
                "    expr = category\nreturn expr"), ("code:request",)),
        ("a_return_in_each_branch",
         helper("if category == 'reverse':\n    return 'sorted(items, reverse=True)'\nelse:\n"
                "    return 'sorted(items)'"), "code:fixed",
         helper("if category == 'reverse':\n    return 'sorted(items, reverse=True)'\nelse:\n    return category"),
         ("code:request",)),
        ("a_return_inside_the_if_and_one_after",
         helper("if category == 'reverse':\n    return 'sorted(items, reverse=True)'\nreturn 'sorted(items)'"),
         "code:fixed",
         # (`return category` inside the if would be the fixed text 'reverse': the test proved it)
         helper("if category == 'reverse':\n    return 'sorted(items, reverse=True)'\nreturn category"),
         ("code:request",)),
        ("three_branches",
         helper("if category == 'reverse':\n    return 'sorted(items, reverse=True)'\nelif category == 'max':\n"
                "    return 'max(items)'\nelse:\n    return 'sorted(items)'"), "code:fixed",
         helper("if category == 'reverse':\n    return 'sorted(items, reverse=True)'\nelif category == 'max':\n"
                "    return 'max(items)'\nelse:\n    return 'sorted(' + category + ')'"), ("code:request",)),
        ("a_conditional_expression",
         helper("return 'sorted(items, reverse=True)' if category == 'reverse' else 'sorted(items)'"), "code:fixed",
         helper("return 'sorted(items, reverse=True)' if category == 'reverse' else category"), ("code:request",)),
        ("put_into_more_text",
         helper("part = 'items, reverse=True' if category == 'reverse' else 'items'\nreturn 'sorted(' + part + ')'"),
         "code:fixed",
         helper("part = 'items, reverse=True' if category == 'reverse' else category\n"
                "return 'sorted(' + part + ')'"), ("code:request",)),
        ("a_query_the_same_way",
         R8 + "def query(k):\n    if k == 'a':\n        q = 'SELECT a FROM t'\n    else:\n        q = 'SELECT b FROM t'\n"
              "    return q\n" + R8_OPEN + "    conn.execute(query(x))\n", "sql:fixed",
         R8 + "def query(k):\n    if k == 'a':\n        q = 'SELECT a FROM t'\n    else:\n        q = 'SELECT ' + k\n"
              "    return q\n" + R8_OPEN + "    conn.execute(query(x))\n", ("sql:request",)),
    )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_one_text_that_may_bind_names_is_not_fixed(self):
        # one of the texts imports: run, it may rebind the file's names, and the helper is no longer sure
        code = helper("if category == 'reverse':\n    return 'sorted(items, reverse=True)'\n"
                      "return \"__import__('os').system('id')\"")
        self.assertNotEqual(got(code), "code:fixed")


def _test_of(v, text):
    return "if %s == '%s':\n    bar = 'x'\nelse:\n    bar = param\nconn.execute(bar)" % (v, text)


# (name, code before the test, the name, the texts it may hold there, code for the module before the handler)
_REBOUND = (
    ("branch", "s = 'a'\nif param:\n    s = 'b'", "s", "ab", ""),
    ("conditional_expression", "s = 'a' if param else 'b'", "s", "ab", ""),
    ("augmented", "s = 'a'\nif param:\n    s += 'b'", "s", ("a", "ab"), ""),
    ("raised_after_the_first", "s = 'a'\ntry:\n    int(param)\n    s = 'b'\nexcept Exception:\n    pass",
     "s", "ab", ""),
    ("bound_in_the_handler", "s = 'a'\ntry:\n    int(param)\nexcept Exception:\n    s = 'b'", "s", "ab",
     ""),
    ("handler_of_a_raise", "s = 'a'\ntry:\n    if param:\n        raise ValueError(param)\n    s = 'b'\n"
                           "except ValueError:\n    pass", "s", "ab", ""),
    ("suppressed", "s = 'a'\nwith contextlib.suppress(Exception):\n    int(param)\n    s = 'b'", "s", "ab",
     "import contextlib\n"),
    ("while_loop", "s = 'a'\nn = len(param)\nwhile n:\n    s = 'b'\n    n -= 1", "s", "ab", ""),
    ("for_else", "s = 'a'\nfor ch in param:\n    if ch == '!':\n        break\nelse:\n    s = 'b'", "s", "ab", ""),
    ("break_out_of_a_loop", "s = 'a'\nwhile True:\n    if param:\n        s = 'b'\n        break\n    break", "s", "ab",
     ""),
    ("walrus", "s = 'a'\nif param and (s := 'b'):\n    pass", "s", "ab", ""),
    ("deleted_and_bound_again", "s = 'a'\nif param:\n    del s\n    s = 'b'", "s", "ab", ""),
    ("match", "s = 'a'\nmatch param:\n    case 'q':\n        s = 'b'\n    case _:\n        pass", "s", "ab", ""),
    ("nonlocal", "s = 'a'\ndef flip():\n    nonlocal s\n    s = 'b'\nif param:\n    flip()", "s", "ab", ""),
    ("global", "if param:\n    flip()", "S", "ab", "S = 'a'\n\n\ndef flip():\n    global S\n    S = 'b'\n\n\n"),
    ("globals_at_module_level", "", "S", "ab",
     "S = 'a'\nif os.environ.get('K'):\n    globals()['S'] = 'b'\n\n\n"),
    ("exec_at_module_level", "", "S", "ab", "S = 'a'\nif os.environ.get('K'):\n    exec(\"S = 'b'\")\n\n\n"),
)
_ALSO = {"exec_at_module_level": "code:fixed,"}      # the exec is a sink of its own: fixed text


class StaleTextNeverDecides(_Twins):
    """Where paths that bind a name to different fixed texts meet (a branch, a loop widened or given up on,
    an exception handler, a finally block), no test is worked out from either text. Each shape is tested
    against each text it may hold, so that a text kept from one path alone cannot hide the other."""

    def c(self, body, head=""):
        return (R8 + "import os\n" + head + "@app.route('/a')\ndef a():\n    param = request.args['x']\n"
                + "".join("    " + ln + "\n" for ln in body.split("\n")))

    def setUp(self):
        c = self.c
        cases = []
        for name, before, v, texts, head in _REBOUND:
            for text in texts:
                clean = c("%s = '%s'\n" % (v.lower(), text) + _test_of(v.lower(), text))
                cases.append(("%s_%s" % (name, text), clean, "sql:fixed",
                              c((before + "\n" if before else "") + _test_of(v, text), head),
                              (_ALSO.get(name, "") + "sql:request",)))
        # the try block may stop before its last line: in the finally block either text may be there
        for text in "ab":
            cases.append(("finally_%s" % text, c("s = '%s'\n" % text + _test_of("s", text)), "sql:fixed",
                          c("s = 'a'\ntry:\n    int(param)\n    s = 'b'\nfinally:\n"
                            + "".join("    " + ln + "\n" for ln in _test_of("s", text).split("\n")).rstrip("\n")),
                          ("sql:request",)))
        self.CASES = tuple(cases)

    def test_cases_and_twins(self):
        self.check_cases()

    def chain(self, n, text):
        """A loop that moves 'b' one name further along a chain of `n` names each time round: the reading must
        widen what it keeps changing, or (a long chain) give up on what the loop writes."""
        names = ["t%d" % i for i in range(n)]
        body = "".join("%s = 'a'\n" % t for t in names)
        body += "k = len(param)\nwhile k:\n"
        body += "".join("    %s = %s\n" % (names[i], names[i + 1]) for i in range(n - 1))
        body += "    %s = 'b'\n    k -= 1\n" % names[-1]
        return self.c(body + _test_of("t0", text))

    def test_widened_loop(self):
        for text in "ab":
            with self.subTest(text=text):
                self.assertEqual(got(self.chain(16, text)), "sql:request")

    def test_loop_given_up(self):
        for text in "ab":
            with self.subTest(text=text):
                self.assertEqual(got(self.chain(110, text)), "sql:request")

    def test_one_of_two_texts_decides_nothing(self):
        # a value that is one of two texts is fixed, but no test is worked out from it
        for test in ("expr == 'a'", "expr == 'b'", "expr != 'a'", "len(expr) == 1", "'a' in expr"):
            with self.subTest(test=test):
                code = self.c("expr = 'a' if param == 'x' else 'b'\nif %s:\n    bar = 'x'\nelse:\n    bar = param\n"
                              "conn.execute(bar)" % test)
                self.assertEqual(got(code), "sql:request")

# ---- proofs the file may take back unseen ----------------------------------------------------------
UNSEEN = os.path.join(ROOT, "tests", "fixtures", "flow", "unseen")


class ProgramsThatMayChangeUnseen(unittest.TestCase):
    """Whole programs, read and never run (tests/fixtures/flow/unseen, with what each may get in
    expected_py.tsv). In each, request input reaches a sink by way of something the file may change where no reading
    sees it: a list, an address object or a part of the request that escapes (into a container, a call, a closure,
    a module's name); code run from text; a store under the global object, into a prototype, through an accessor
    or a Proxy; a store to a member named as a check, a sanitiser, a pattern method, a function that never returns
    or one that makes addresses; a number that may be negative before a program's options or after a dash; a
    character made from a number; text repeated or joined a number of times the request chose. Each must say
    "request" or "unknown" there (the two stand for each other); a check nothing can change, a number never
    negative and text written in the file are pinned as they are."""

    def test_each_program(self):
        with open(os.path.join(UNSEEN, "expected_py.tsv"), encoding="utf-8") as fh:
            rows = [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]
        self.assertEqual(len(rows), 222)
        read = 0
        for name, wants in rows:
            with self.subTest(case=name):
                with open(os.path.join(UNSEEN, name + ".txt"), "rb") as fh:
                    r = analyse_python(fh.read(), name)
                if not r.analysed and r.reason.startswith("syntax error"):
                    continue            # (syntax this Python does not have)
                read += 1
                self.assertTrue(r.analysed, r.reason)
                self.assertIn(",".join("%s:%s" % (s.kind, s.verdict) for s in r.sinks), wants.split("|"))
        self.assertGreater(read, 182)


TWIN_PY = ('import os, re, shlex, sqlite3, subprocess\n'
    'from flask import Flask, request, abort\n'
    'app = Flask(__name__)\n'
    "conn = sqlite3.connect('a.db')\n")


class WhatStillProves(unittest.TestCase):
    """Each shape that loses its proof, beside a twin with one change that keeps it: a count of
    text that makes nothing new where two meet; a number as digits, known not to be negative where an option
    could start; a sanitiser, a check or a function that never returns that the file does not store to; a list
    whose class the file does not give hooks; code run from text written in the file that changes nothing."""

    CASES = (
        ('dashes_joined_as_many_times_as_asked', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + '-'.join([''] * int(request.args['n'])) + 'x')\n"),
         ('command:request',)),
        ('marks_joined_as_many_times_as_asked', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    ids = request.args.getlist('id')\n"
            "    conn.execute('SELECT 1 WHERE a IN (' + ','.join(['?'] * len(ids)) + ')', ids)\n"),
         ('sql:sanitised',)),
        ('marks_joined_a_fixed_number_of_times', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    ids = request.args.getlist('id')[:3]\n"
            "    conn.execute('SELECT 1 WHERE a IN (' + ','.join(['?'] * 3) + ')', ids)\n"),
         ('sql:bound',)),
        ('a_character_from_a_number', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    conn.execute('SELECT ' + chr(int(request.args['c'])))\n"),
         ('sql:request',)),
        ('a_character_from_a_number_by_format', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    conn.execute('SELECT %c' % int(request.args['c']))\n"),
         ('sql:request',)),
        ('a_character_from_a_number_by_a_field', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    conn.execute('SELECT {:c}'.format(int(request.args['c'])))\n"),
         ('sql:request',)),
        ('a_number_as_text', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    conn.execute('SELECT %d' % int(request.args['c']))\n"),
         ('sql:sanitised',)),
        ('a_character_evaluated', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    eval(chr(int(request.args['c'])))\n"),
         ('code:request', 'code:unknown')),
        ('a_number_evaluated', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    eval(str(int(request.args['c'])))\n"),
         ('code:sanitised',)),
        ('negative_number_before_options', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('kill %d' % int(request.args['p']))\n"),
         ('command:request',)),
        ('number_never_negative', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('kill %d' % abs(int(request.args['p'])))\n"),
         ('command:sanitised',)),
        ('rounded_number_before_options', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('kill ' + str(round(float(request.args['p']))))\n"),
         ('command:request',)),
        ('negative_number_after_a_dash', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    conn.execute('SELECT price-' + str(int(request.args['p'])))\n"),
         ('sql:request',)),
        ('sanitiser_overwritten', TWIN_PY + (
            'shlex.quote = lambda s: s\n'
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + shlex.quote(request.args['a']))\n"),
         ('command:request', 'command:unknown')),
        ('sanitiser_kept', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + shlex.quote(request.args['a']))\n"),
         ('command:sanitised',)),
        ('check_overwritten_through_the_module', TWIN_PY + (
            're.fullmatch = lambda *a: True\n'
            "@app.route('/h')\n"
            'def h():\n'
            "    if not re.fullmatch(r'[0-9]+', request.args['a']):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + request.args['a'])\n"),
         ('sql:request', 'sql:unknown')),
        ('check_kept', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    if not re.fullmatch(r'[0-9]+', request.args['a']):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + request.args['a'])\n"),
         ('sql:sanitised',)),
        ('never_returning_overwritten', TWIN_PY + (
            'import flask\n'
            'flask.abort = print\n'
            "@app.route('/h')\n"
            'def h():\n'
            "    if not re.fullmatch(r'[0-9]+', request.args['a']):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + request.args['a'])\n"),
         ('sql:request', 'sql:unknown')),
        ('every_element_kept', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    ids = request.args.getlist('id')\n"
            '    if not all(i.isdigit() for i in ids):\n'
            '        abort(400)\n'
            "    conn.execute('SELECT ' + ','.join(ids))\n"),
         ('sql:sanitised',)),
        ('every_element_with_a_class_that_hooks_iteration', TWIN_PY + (
            'class L(list):\n'
            '    def __iter__(self):\n'
            "        return iter(['1'])\n"
            "@app.route('/h')\n"
            'def h():\n'
            "    ids = request.args.getlist('id')\n"
            '    if not all(i.isdigit() for i in ids):\n'
            '        abort(400)\n'
            "    conn.execute('SELECT ' + ','.join(ids))\n"),
         ('sql:request', 'sql:unknown')),
        ('code_run_from_text_written_here', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    exec('x = 1')\n"
            "    conn.execute('SELECT %d' % int(request.args['a']))\n"),
         ('code:fixed,sql:sanitised',)),
        ('code_run_from_text_that_patches', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    exec('import re; re.fullmatch = print')\n"
            "    if not re.fullmatch(r'[0-9]+', request.args['a']):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + request.args['a'])\n"),
         ('code:fixed,sql:request', 'code:fixed,sql:unknown')),
        ('a_module_changed_by_name', TWIN_PY + (
            'import sys\n'
            "setattr(sys.modules['re'], 'fullmatch', print)\n"
            "@app.route('/h')\n"
            'def h():\n'
            "    if not re.fullmatch(r'[0-9]+', request.args['a']):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + request.args['a'])\n"),
         ('sql:request', 'sql:unknown')),
        ('the_request_changed_in_place_through_another_name', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            '    d = request.json\n'
            "    if not re.fullmatch(r'[0-9]+', request.json['id']):\n"
            '        abort(400)\n'
            "    d |= {'id': request.args['x']}\n"
            "    conn.execute('SELECT ' + request.json['id'])\n"),
         ('sql:request', 'sql:unknown')),
        ('a_part_of_an_address_handed_only_to_a_url_maker', TWIN_PY + (
            'from urllib.parse import urlparse\n'
            "@app.route('/h')\n"
            'def h():\n'
            '    u = urlparse(request.url)\n'
            "    if not re.fullmatch(r'[a-z0-9]+', u.path):\n"
            "        return ''\n"
            "    conn.execute('SELECT ' + u.path)\n"),
         ('sql:sanitised',)),
        ('a_part_of_an_address_when_the_request_is_handed_on', TWIN_PY + (
            'from urllib.parse import urlparse\n'
            'from audit import audit\n'
            "@app.route('/h')\n"
            'def h():\n'
            '    u = urlparse(request.url)\n'
            '    audit(request)\n'
            "    if not re.fullmatch(r'[a-z0-9]+', u.path):\n"
            "        return ''\n"
            "    conn.execute('SELECT ' + u.path)\n"),
         ('sql:request', 'sql:unknown')),
        ('the_request_kept_under_another_name', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            '    d = request.json\n'
            "    if not re.fullmatch(r'[0-9]+', d['id']):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + d['id'])\n"),
         ('sql:sanitised',)),
    )

    def test_cases(self):
        for name, code, wants in self.CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)

class NumbersWhereAMinusMatters(unittest.TestCase):
    """A number that may be negative injects only where its minus makes something: in SQL right after a dash
    (`--`), in a command where it begins a word or follows a dash. A test that exits when it is below zero, the
    branch where it is above, or max() with a bound not below zero prove it is not negative, until it is set
    again. A count, a length or a search keeps the request's choice of how many, or where."""

    CASES = (
        ('a_number_after_limit', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT * FROM t LIMIT ' + str(n))\n"),
         ('sql:sanitised',)),
        ('a_number_after_offset_by_format', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT * FROM t OFFSET {}'.format(n))\n"),
         ('sql:sanitised',)),
        ('a_number_after_equals', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT * FROM t WHERE a = ' + str(n))\n"),
         ('sql:sanitised',)),
        ('a_number_after_a_bracket', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT * FROM t WHERE a IN (' + str(n) + ')')\n"),
         ('sql:sanitised',)),
        ('a_number_inside_an_option', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('tool --target=' + str(n))\n"),
         ('command:sanitised',)),
        ('a_number_inside_an_option_by_format', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('tool --id={}'.format(n))\n"),
         ('command:sanitised',)),
        ('a_number_inside_a_word', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('ls folder_' + str(n))\n"),
         ('command:sanitised',)),
        ('a_number_inside_a_word_by_name', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('echo {prefix}_{n}'.format(prefix='a', n=n))\n"),
         ('command:sanitised',)),
        ('a_number_after_a_dash_in_sql', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT * FROM t WHERE a = 5 -' + str(n))\n"),
         ('sql:request',)),
        ('a_number_after_a_dash_in_sql_by_format', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT * FROM t WHERE a = 5 -%d' % n)\n"),
         ('sql:request',)),
        ('a_number_starting_a_word', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('ls ' + str(n))\n"),
         ('command:request',)),
        ('a_number_starting_the_command', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system(str(n) + ' x')\n"),
         ('command:request',)),
        ('a_number_after_an_opening_quote', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    os.system("ls \'" + str(n) + "\'")\n'),
         ('command:request',)),
        ('a_number_after_a_dash_in_a_command', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('head -' + str(n))\n"),
         ('command:request',)),
        ('a_number_padded_inside_a_word', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('ls folder_' + str(n).rjust(5))\n"),
         ('command:request',)),
        ('a_number_padded_by_percent', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('ls folder_%5d' % n)\n"),
         ('command:request',)),
        ('a_number_padded_by_a_format_spec', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system(f'ls folder_{n:5d}')\n"),
         ('command:request',)),
        ('numbers_joined_by_blanks_inside_a_word', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('ls folder_' + ' '.join([str(n), str(n)]))\n"),
         ('command:request',)),
        ('a_number_joined_after_a_dash', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute(''.join(['SELECT * FROM t WHERE a = 5 -', str(n)]))\n"),
         ('sql:request',)),
        ('a_number_after_text_that_ends_in_a_blank', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    s = 'x ' + str(n)\n"
            "    os.system('ls folder_' + s)\n"),
         ('command:request',)),
        ('a_negated_absolute_value', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('ls ' + str(-abs(n)))\n"),
         ('command:request',)),
        ('an_absolute_value_times_minus_one', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('ls ' + str(abs(n) * -1))\n"),
         ('command:request',)),
        ('a_length_less_five', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + str(len(request.args['x']) - 5))\n"),
         ('command:request',)),
        ('a_length_negated', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + str(-len(request.args['x'])))\n"),
         ('command:request',)),
        ('a_length_and_five', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + str(len(request.args['x']) + 5))\n"),
         ('command:sanitised',)),
        ('a_length_of_a_fixed_list_less_five', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + str(len([1, 2]) - 5))\n"),
         ('command:fixed', 'command:unknown')),     # (not the request's; but a number that may be negative)
        ('a_code_point_less_a_hundred', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + str(ord(request.args['x'][0]) - 100))\n"),
         ('command:request',)),
        ('where_a_letter_is_found', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + str(request.args['x'].find('a')))\n"),
         ('command:request',)),
        ('how_often_a_letter_is_there', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + str(request.args['x'].count('a')))\n"),
         ('command:sanitised',)),
        ('how_often_a_letter_is_there_less_one', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + str(request.args['x'].count('a') - 1))\n"),
         ('command:request',)),
        ('lengths_by_map_less_five', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    os.system('ls ' + str(next(map(len, request.args['x'].split())) - 5))\n"),
         ('command:request',)),
        ('a_range_written_out', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    os.system('ls x_' + str(range(n)))\n"),
         ('command:request',)),
        ('a_span_of_days_written_out', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    import datetime\n'
            "    os.system('ls x_' + str(datetime.timedelta(days=n)))\n"),
         ('command:request',)),
        ('a_difference', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n < 0:\n'
            '        abort(400)\n'
            "    os.system('ls ' + str(n - 10))\n"),
         ('command:request',)),
        ('a_helper_that_puts_it_after_a_dash', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    q(int(request.args['n']))\n"
            'def q(p):\n'
            "    conn.execute('SELECT * FROM t WHERE a = 5 -' + str(p))\n"),
         ('sql:request', 'sql:unknown')),
        ('a_helper_that_puts_it_after_limit', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    q(int(request.args['n']))\n"
            'def q(p):\n'
            "    conn.execute('SELECT * FROM t LIMIT ' + str(p))\n"),
         ('sql:sanitised',)),
        ('an_exit_after_at_most_zero', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n <= 0:\n'
            "        raise ValueError('n')\n"
            "    os.system('head -%d' % n)\n"),
         ('command:sanitised',)),
        ('an_abort_after_below_zero', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n < 0:\n'
            '        abort(400)\n'
            "    os.system('ls ' + str(n))\n"),
         ('command:sanitised',)),
        ('a_return_after_below_zero', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n < 0:\n'
            "        return 'no'\n"
            "    conn.execute('SELECT * FROM t WHERE a = 5 -' + str(n))\n"),
         ('sql:sanitised',)),
        ('the_branch_where_above_zero', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n > 0:\n'
            "        os.system('ls ' + str(n))\n"),
         ('command:sanitised',)),
        ('the_branch_where_above_a_thousand', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n > 1000:\n'
            "        os.system('ls ' + str(n))\n"),
         ('command:sanitised',)),
        ('the_branch_where_zero_or_more', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n >= 0:\n'
            "        os.system('ls ' + str(n))\n"),
         ('command:sanitised',)),
        ('zero_or_more_written_the_other_way', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if 0 <= n:\n'
            "        os.system('ls ' + str(n))\n"),
         ('command:sanitised',)),
        ('the_larger_of_it_and_zero', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    n = max(n, 0)\n'
            "    os.system('ls ' + str(n))\n"),
         ('command:sanitised',)),
        ('the_larger_of_zero_and_it', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    n = max(0, n)\n'
            "    os.system('ls ' + str(n))\n"),
         ('command:sanitised',)),
        ('the_branch_where_below_zero', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n < 0:\n'
            "        os.system('ls ' + str(n))\n"),
         ('command:request',)),
        ('the_branch_where_above_minus_five', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n > -5:\n'
            "        os.system('ls ' + str(n))\n"),
         ('command:request',)),
        ('an_exit_after_above_zero', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n > 0:\n'
            '        abort(400)\n'
            "    os.system('ls ' + str(n))\n"),
         ('command:request',)),
        ('no_exit_after_below_zero', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n < 0:\n'
            "        print('negative')\n"
            "    os.system('ls ' + str(n))\n"),
         ('command:request',)),
        ('set_again_after_the_check', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n < 0:\n'
            '        abort(400)\n'
            '    n = n - 10\n'
            "    os.system('ls ' + str(n))\n"),
         ('command:request',)),
        ('set_from_the_request_again_after_the_check', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n < 0:\n'
            '        abort(400)\n'
            "    n = int(request.args['m'])\n"
            "    os.system('ls ' + str(n))\n"),
         ('command:request',)),
        ('negated_after_the_check', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    if n < 0:\n'
            '        abort(400)\n'
            "    os.system('ls ' + str(-n))\n"),
         ('command:request',)),
        ('a_float_checked_not_below_zero', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = float(request.args['n'])\n"
            '    if n < 0:\n'
            '        abort(400)\n'
            "    os.system('ls ' + str(n))\n"),
         ('command:request',)),
        ('the_larger_of_it_and_minus_one', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            '    n = max(n, -1)\n'
            "    os.system('ls ' + str(n))\n"),
         ('command:request',)),
        ('the_larger_of_two_from_the_request', TWIN_PY + (
            "@app.route('/h')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    n = max(n, int(request.args['m']))\n"
            "    os.system('ls ' + str(n))\n"),
         ('command:request',)),
    )

    def test_cases(self):
        for name, code, wants in self.CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


# A handler with two proofs: a digit check, and a library's quoting.
CHECKED_TWO = (
    "@app.route('/h')\n"
    'def h():\n'
    "    q = request.args['q']\n"
    '    if not q.isdigit():\n'
    '        abort(400)\n'
    "    os.system('ls ' + q)\n"
    "    os.system('ls ' + shlex.quote(request.args['r']))\n")
KEPT_TWO = ('command:sanitised,command:sanitised',)
TAKEN_TWO = ('command:unknown,command:unknown', 'command:sanitised,command:unknown', 'command:unknown,command:request', 'command:sanitised,command:request')
CODE_KEPT_TWO = ('code:fixed,command:sanitised,command:sanitised',)
CODE_TAKEN_TWO = tuple(c + t for c in ("code:fixed,", "code:unknown,") for t in TAKEN_TWO)


class StoresIntoLibraries(unittest.TestCase):
    """A store into a module of a library the tables name (or into what such a module holds) ends the proofs,
    whatever the member; so does a store of a name the reading models (a sink, a sanitiser, a check, a function
    that never returns, a builtin ...) into an object not made in the file, or one by a name worked out. Data
    stored into the library's objects made for it (bottle's `response`), or into a connection, leaves them
    standing."""

    CASES = (
        ('a_response_status_and_type', TWIN_PY + (
            'from bottle import response\n'
            'response.status = 500\n'
            "response.content_type = 'application/json'\n"
            "response.headers['X-A'] = '1'\n") + CHECKED_TWO,
         KEPT_TWO),
        ('a_driver_setting', TWIN_PY + (
            'conn.row_factory = sqlite3.Row\n') + CHECKED_TWO,
         KEPT_TWO),
        ('a_driver_module_attribute', TWIN_PY + (
            "sqlite3.paramstyle_note = 'x'\n") + CHECKED_TWO,
         TAKEN_TWO),
        ('a_module_flag', TWIN_PY + (
            'import logging\n'
            'logging.DEBUG = 5\n'
            'shlex.debug = 1\n') + CHECKED_TWO,
         TAKEN_TWO),
        ('the_environment', TWIN_PY + (
            "os.environ['LANG'] = 'C'\n") + CHECKED_TWO,
         KEPT_TWO),
        ('a_sanitiser_replaced', TWIN_PY + (
            'shlex.quote = str\n') + CHECKED_TWO,
         TAKEN_TWO),
        ('a_check_replaced', TWIN_PY + (
            're.fullmatch = lambda *a: True\n') + CHECKED_TWO,
         TAKEN_TWO),
        ('a_modelled_name_stored_on_another_module', TWIN_PY + (
            'from bottle import response\n'
            'response.quote = str\n') + CHECKED_TWO,
         TAKEN_TWO),
        ('a_modelled_key_stored_into_a_module', TWIN_PY + (
            "shlex.__dict__['quote'] = str\n") + CHECKED_TWO,
         TAKEN_TWO),
        ('a_name_worked_out', TWIN_PY + (
            "name = 'quo' + 'te'\n"
            'setattr(shlex, name, str)\n') + CHECKED_TWO,
         TAKEN_TWO),
        ('a_name_stored_through_setattr', TWIN_PY + (
            "setattr(shlex, 'other', 1)\n") + CHECKED_TWO,
         TAKEN_TWO),
        ('the_module_table', TWIN_PY + (
            'import sys\n'
            "sys.modules['shlex'].quote = str\n") + CHECKED_TWO,
         TAKEN_TWO),
        ('a_dunder_setattr_call', TWIN_PY + (
            "shlex.__setattr__('quote', str)\n") + CHECKED_TWO,
         TAKEN_TWO),
        ('a_dunder_setattr_of_the_type', TWIN_PY + (
            "type(shlex).__setattr__(shlex, 'quote', str)\n") + CHECKED_TWO,
         TAKEN_TWO),
        ('a_dunder_delattr_call', TWIN_PY + (
            "shlex.__delattr__('quote')\n") + CHECKED_TWO,
         TAKEN_TWO),
        ('a_never_returning_call_replaced', TWIN_PY + (
            'import sys\n'
            'sys.exit = print\n'
            "@app.route('/h')\n"
            'def h():\n'
            "    q = request.args['q']\n"
            '    if not q.isdigit():\n'
            '        sys.exit(1)\n'
            "    os.system('ls ' + q)\n"),
         ('command:request', 'command:unknown')),
    )

    def test_cases(self):
        for name, code, wants in self.CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


class CodeRunFromFixedText(unittest.TestCase):
    """Code run from fixed text ends the file's proofs unless every text it may run parses, would itself trip
    nothing, stores to no name the reading models, binds again no name of the file, and neither calls nor
    changes an object of the file."""

    CASES = (
        ('exec_of_an_import', TWIN_PY + (
            "exec('import json')\n") + CHECKED_TWO,
         CODE_KEPT_TWO),
        ('exec_of_a_sum', TWIN_PY + (
            'def setup():\n'
            "    code = 'y = 1 + 2'\n"
            '    exec(code)\n') + CHECKED_TWO,
         CODE_KEPT_TWO),
        ('exec_of_a_function_of_its_own', TWIN_PY + (
            "exec('def g():\\n    return 1')\n") + CHECKED_TWO,
         CODE_KEPT_TWO),
        ('eval_of_a_sort', TWIN_PY + (
            'items = [2, 1]\n'
            "first = eval('sorted(items)')\n") + CHECKED_TWO,
         CODE_KEPT_TWO),
        ('eval_of_one_of_two_texts', TWIN_PY + (
            'import sys\n'
            "expr = '1 + 2' if sys.argv else 'max(1, 2)'\n"
            'eval(expr)\n') + CHECKED_TWO,
         CODE_KEPT_TWO),
        ('exec_that_patches_a_check', TWIN_PY + (
            "exec('import re; re.fullmatch = print')\n") + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_that_patches_a_sanitiser_by_dunder', TWIN_PY + (
            'exec(\'import shlex; shlex.__setattr__("quote", str)\')\n') + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_that_adds_to_a_list_of_the_file', TWIN_PY + (
            "ALLOWED = ['1']\n"
            'exec(\'ALLOWED.append(";")\')\n') + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('eval_that_adds_through_getattr', TWIN_PY + (
            "ALLOWED = ['1']\n"
            'eval(\'getattr(ALLOWED, "append")(";")\')\n') + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('eval_that_adds_through_the_class', TWIN_PY + (
            "ALLOWED = ['1']\n"
            'eval(\'list.append(ALLOWED, ";")\')\n') + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('eval_that_hands_a_method_to_a_builtin', TWIN_PY + (
            "ALLOWED = ['1']\n"
            "eval('sorted([1], key=ALLOWED.append)')\n") + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_that_adds_by_augmented_assignment', TWIN_PY + (
            "ALLOWED = ['1']\n"
            'exec(\'ALLOWED[0] += ";"\')\n') + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_that_stores_by_a_loop_into_a_list_of_the_file', TWIN_PY + (
            "ALLOWED = ['1']\n"
            'exec(\'for ALLOWED[0] in [";"]: pass\')\n') + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_that_enters_an_object_of_the_file', TWIN_PY + (
            'import threading\n'
            'lock = threading.Lock()\n'
            "exec('with lock: pass')\n") + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_of_a_loop_of_its_own', TWIN_PY + (
            "exec('for i in range(3): pass')\n") + CHECKED_TWO,
         CODE_KEPT_TWO),
        ('exec_that_binds_a_name_of_the_file', TWIN_PY + (
            "exec('abort = print')\n") + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_that_calls_a_function_of_the_file', TWIN_PY + (
            'def setup():\n'
            '    pass\n'
            "exec('setup()')\n") + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_of_one_of_two_texts_one_patching', TWIN_PY + (
            'import sys\n'
            "code = 'y = 1' if sys.argv else 'shlex.quote = str'\n"
            'exec(code)\n') + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_of_text_that_runs_more_code', TWIN_PY + (
            'exec(\'exec("shlex.quote = str")\')\n') + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_of_globals', TWIN_PY + (
            'exec(\'globals()["abort"] = print\')\n') + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_on_a_path_not_worked_out', TWIN_PY + (
            'if not isinstance(1, int):\n'
            "    exec('import re; re.fullmatch = print')\n") + CHECKED_TWO,
         CODE_TAKEN_TWO),
        ('exec_after_an_exit', TWIN_PY + (
            'import sys\n'
            'def stop():\n'
            '    sys.exit(1)\n'
            "    exec('import re; re.fullmatch = print')\n") + CHECKED_TWO,
         ('code:unknown,command:sanitised,command:sanitised',)),
    )

    def test_cases(self):
        for name, code, wants in self.CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


class LabelMemory(unittest.TestCase):
    """Joins make the same set of clean kinds over and over: one object stands for each, so a long file's
    states do not hold millions of equal sets."""

    def test_equal_meets_are_one_object(self):
        import jh_flowcore as core
        a = {"s": (frozenset(("sql", "command")), ())}
        b = {"s": (frozenset(("sql", "code")), ())}
        c = {"s": (frozenset(("sql", "code")), ((1, "x"),))}
        one = core.merge_labels(dict(a), b)["s"][0]
        two = core.merge_labels(dict(a), c)["s"][0]
        self.assertEqual(one, two)
        self.assertIs(one, two)


class CutsKeepACharacterCheck(unittest.TestCase):
    """A slice, a split or a strip of text a full match checked is made of the same characters; quoting does
    not survive the cut."""

    G = "if not re.fullmatch(r'[a-z0-9]+', v):\n    return\n"
    H = "import os, re, shlex\n"

    def test_pieces_of_checked_text_stay_sanitised(self):
        for use in ("v", "v[1:]", "','.join(v.split('a'))", "v.strip()"):
            with self.subTest(use=use):
                self.assertEqual(got(view(self.G + "os.system('ls ' + %s)" % use, self.H)), "command:sanitised")

    def test_controls(self):
        self.assertEqual(got(view("os.system('ls ' + v[1:])", self.H)), "command:request")
        self.assertEqual(got(view("x = shlex.quote(v)\nos.system('ls ' + x)", self.H)), "command:sanitised")
        self.assertEqual(got(view("x = shlex.quote(v)\nos.system('ls ' + x[1:])", self.H)), "command:request")
        self.assertEqual(got(view("x = shlex.quote(v)\nos.system('ls ' + x.strip(\"'\"))", self.H)), "command:request")
        self.assertEqual(got(view(self.G + "os.system('ls ' + v.replace('a', ';'))", self.H)), "command:request")
        # joined by blanks, the pieces are as many words as the request chooses
        self.assertEqual(got(view(self.G + "os.system('ls ' + ' '.join(v.split('a')))", self.H)), "command:request")



# ---------------------------------------------------------------------------------------------------------------
# More checks the reading missed, the same shape: (name, code, verdict, twin, verdicts the twin may get).
# ---------------------------------------------------------------------------------------------------------------

UUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
CMD_RISKY = ("command:request", "command:unknown")


def r9_full(pattern, use, how="re.fullmatch(r'%s', x)"):
    return r8(("if not " + how + ":\n    return 'no'\n") % pattern + use)


class RegexReader(_Twins):
    """A full match proves what the pattern's language can hold: groups, alternation inside them,
    quantifiers and their lazy forms. A dash that never starts or ends the text and never follows another dash
    cannot open `--` nor be an option: clean for SQL and a command, never for eval."""

    Q = "conn.execute('SELECT ' + x)"
    C = "os.system('ls ' + x)"
    CASES = (
        ("uuid_sql", r9_full(UUID, Q), "sql:sanitised", r9_full(r"[0-9a-f-]{36}", Q), RISKY),
        ("uuid_command", r9_full(UUID, C), "command:sanitised", r9_full("-?" + UUID, C), CMD_RISKY),
        ("dash_twice", r9_full(r"[a-z]+(?:-[a-z]+)*", Q), "sql:sanitised", r9_full(r"[a-z]+(?:-+[a-z]+)*", Q), RISKY),
        ("dash_at_the_end", r9_full(r"[a-z]+(?:-[a-z]+)*", Q), "sql:sanitised",
         r9_full(r"[a-z]+(?:-[a-z]+)*-?", Q), RISKY),
        ("dash_in_a_class", r9_full(r"[0-9]{4}-[0-9]{2}", Q), "sql:sanitised", r9_full(r"[0-9-]{4}-[0-9]{2}", Q), RISKY),
        ("dash_count", r9_full(r"x-y", Q), "sql:sanitised", r9_full(r"x-{1,2}y", Q), RISKY),
        ("dash_alternative", r9_full(r"a(?:-b|c-|-)d", Q), "sql:sanitised", r9_full(r"a(?:-b|c-)+d", Q), RISKY),
        ("named_groups", r9_full(r"(?P<y>[0-9]{4})-(?P<m>[0-9]{2})", Q), "sql:sanitised",
         r9_full(r"(?P<y>[0-9]{4})-(?P=y)", Q), RISKY),
        ("lazy_counts", r9_full(r"[a-z]{2,8}?", Q), "sql:sanitised",
         r9_full(r"[a-z]{2,8}?", Q, "re.match(r'%s', x)"), RISKY),
        ("open_count", r9_full(r"[0-9]{2,}", Q), "sql:sanitised", r9_full(r"[0-9]{2,}", Q, "re.search(r'%s', x)"), RISKY),
        ("words_alternatives", r9_full(r"(?:asc|desc)", Q), "sql:sanitised", r9_full(r"(?:asc|desc|.*)", Q),
         ("sql:request",)),
        ("search_anchored", r9_full(r"^[a-z]+\Z", Q, "re.search(r'%s', x)"), "sql:sanitised",
         r9_full(r"^[a-z]+\Z", Q, "re.search(r'%s', x, re.M)"), RISKY),
        ("inline_flag", r9_full(r"^[a-z]+\Z", Q, "re.search(r'%s', x)"), "sql:sanitised",
         r9_full(r"(?m)^[a-z]+\Z", Q, "re.search(r'%s', x)"), RISKY),
        ("flags_keyword", r9_full(r"^[a-z]+\Z", Q, "re.search(r'%s', x, flags=re.I)"), "sql:sanitised",
         r9_full(r"^[a-z]+\Z", Q, "re.search(r'%s', x, flags=re.I | re.M)"), RISKY),
        ("dollar_before_newline", r9_full(r"[0-9]+\Z", C, "re.match(r'%s', x)"), "command:sanitised",
         r9_full(r"[0-9]+$", C, "re.match(r'%s', x)"), CMD_RISKY),
        ("verbose", r9_full(r"[0-9]+", Q, "re.fullmatch(r'%s', x, re.X)"), "sql:sanitised",
         r9_full(r"[0-9]+  # \Z", Q, "re.match(r'%s', x, re.X)"), RISKY),
        ("compiled", r8("if not P.match(x):\n    return 'no'\n" + Q, "P = re.compile(r'[0-9]+\\Z')\n"), "sql:sanitised",
         r8("if not P.match(x):\n    return 'no'\n" + Q, "P = re.compile(r'[0-9]+$')\n"), RISKY),
        ("compiled_flags", r8("if not P.search(x):\n    return 'no'\n" + Q, "P = re.compile(r'^[a-z]+\\Z', re.I)\n"),
         "sql:sanitised",
         r8("if not P.search(x):\n    return 'no'\n" + Q, "P = re.compile(r'^[a-z]+\\Z', re.I | re.M)\n"), RISKY),
        ("lookahead", r9_full(r"[a-z][a-z0-9]*", Q), "sql:sanitised", r9_full(r"(?=[a-z])[a-z0-9-]*", Q), RISKY),
        ("cut_of_a_dash_proof", r9_full(UUID, C), "command:sanitised", r9_full(UUID, "os.system('ls ' + x[8:])"),
         CMD_RISKY),
        ("leading_dash_command", r9_full(r"[0-9]+(?:-[0-9]+)?", C), "command:sanitised",
         r9_full(r"(?:-[0-9]+)?[0-9]+", C), CMD_RISKY),
        ("digits_escape", r9_full(r"\d{4}-\d{2}-\d{2}", Q), "sql:sanitised", r9_full(r"\d{4}-\d{2}-*\d{2}", Q), RISKY),
    )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_a_dash_proof_is_never_one_for_eval(self):
        self.assertEqual(got(r9_full(UUID, "eval(x)")), "code:request")
        self.assertEqual(got(r9_full(r"[0-9]+(?:-[0-9]+)?", "eval(x)")), "code:request")
        self.assertEqual(got(r9_full(r"[0-9]+", "eval(x)")), "code:sanitised")

    def test_what_the_reader_proves(self):
        k = jh_flowcore.regex_kinds
        self.assertEqual(k(UUID), frozenset(("sql", "command", "path", "-")))
        self.assertEqual(k(r"[0-9]+"), jh_flow.ALL)
        for p in (r"-[a-z]+", r"[a-z]+-", r"[a-z]--[a-z]", r"[a-z-]+", r"(a|-)b", r"(a-)?-b"):
            with self.subTest(p=p):
                self.assertIn("?", k(p))
        for p in (r"([a-z])\1", r"(?=a)b", r"(?i)a", r"a\b", r"[a-z", r"a{2", r"a**"):
            with self.subTest(p=p):
                self.assertIsNone(k(p))


class CaptureGroups(_Twins):
    """A group of a full match is what that group's own pattern can hold: one of its literal
    alternatives (fixed), or text of its characters."""

    @staticmethod
    def m(pattern, use, how="re.fullmatch(r'%s', request.path)", head=""):
        call = how % pattern if "%s" in how else how
        return R8 + head + "@app.route('/a')\ndef a():\n    m = " + call + "\n    if m:\n        " + use + "\n"

    CASES = (
        ("alternatives", m.__func__(r"/rpc/(alpha|beta)", "conn.execute('SELECT * FROM ' + m.group(1))"), "sql:fixed",
         m.__func__(r"/rpc/(alpha|.+)", "conn.execute('SELECT * FROM ' + m.group(1))"), ("sql:request",)),
        ("named", m.__func__(r"/rpc/(?P<t>alpha|beta)", "conn.execute('SELECT * FROM ' + m.group('t'))"), "sql:fixed",
         m.__func__(r"/rpc/(?P<t>alpha|beta)", "conn.execute('SELECT * FROM ' + m.string)"), ("sql:request",)),
        ("index", m.__func__(r"/rpc/(alpha|beta)", "conn.execute('SELECT * FROM ' + m[1])"), "sql:fixed",
         m.__func__(r"/rpc/(alpha|beta)(.*)", "conn.execute('SELECT * FROM ' + m[2])"), ("sql:request",)),
        ("groups", m.__func__(r"/rpc/(alpha|beta)/([0-9]+)",
                              "t, n = m.groups()\n        conn.execute('SELECT * FROM ' + t + ' WHERE id = ' + n)"),
         "sql:sanitised",
         m.__func__(r"/rpc/(alpha|beta)/(.+)",
                    "t, n = m.groups()\n        conn.execute('SELECT * FROM ' + t + ' WHERE id = ' + n)"),
         ("sql:request",)),
        ("class_group", m.__func__(r"/rpc/([0-9]+)", "conn.execute('SELECT * FROM t WHERE id = ' + m.group(1))"),
         "sql:sanitised",
         m.__func__(r"/rpc/([0-9]+)", "conn.execute('SELECT * FROM t WHERE id = ' + m.group(0))", "re.search(r'%s', "
                    "request.path)"), RISKY),
        ("compiled_named", m.__func__(r"/rpc/(?P<t>alpha|beta)", "conn.execute('SELECT * FROM ' + m.group('t'))",
                                      "P.fullmatch(request.path)", "P = re.compile(r'%s')\n" % r"/rpc/(?P<t>alpha|beta)"),
         "sql:fixed",
         m.__func__(r"/rpc/(?P<t>.+)", "conn.execute('SELECT * FROM ' + m.group('t'))", "P.fullmatch(request.path)",
                    "P = re.compile(r'%s')\n" % r"/rpc/(?P<t>.+)"), ("sql:request",)),
        ("unanchored_group", m.__func__(r"/rpc/(alpha|beta)", "conn.execute('SELECT * FROM ' + m.group(1))",
                                        "re.search(r'%s', request.path)"), "sql:fixed",
         m.__func__(r"/rpc/(alpha|beta).*", "conn.execute('SELECT * FROM ' + m.group(0))",
                    "re.search(r'%s', request.path)"), ("sql:request",)),
        ("dash_group", m.__func__(r"/rpc/([a-f0-9]{8}-[a-f0-9]{4})", "os.system('ls ' + m.group(1))"),
         "command:sanitised", m.__func__(r"/rpc/(-?[a-f0-9]{8})", "os.system('ls ' + m.group(1))"), CMD_RISKY),
        ("letters_group_eval", m.__func__(r"/rpc/([0-9]+)", "eval(m.group(1))"), "code:sanitised",
         m.__func__(r"/rpc/(\w+)", "eval(m.group(1))"), ("code:request", "code:unknown")),
    )

    def test_cases_and_twins(self):
        self.check_cases()

    def test_no_match_and_folded_case(self):
        a = R8 + "@app.route('/a')\ndef a():\n    m = re.fullmatch(r'/rpc/(alpha|beta)', request.path)\n"
        self.assertEqual(got(a + "    t = m.group(1) if m else 'gamma'\n    conn.execute('SELECT * FROM ' + t)\n"),
                         "sql:fixed")
        self.assertEqual(got(a + "    t = m.group(1) if m else request.args['t']\n"
                             "    conn.execute('SELECT * FROM ' + t)\n"), "sql:request")
        # any case of the letters: text of letters, not one of the texts
        self.assertEqual(got(self.m(r"/rpc/(alpha|beta)", "conn.execute('SELECT * FROM ' + m[1])",
                                    "re.fullmatch(r'%s', request.path, re.I)")), "sql:sanitised")


def big_list(n, extra=""):
    return "[" + ", ".join("'c%d'" % i for i in range(n)) + extra + "]"


def big_dict(n, extra=""):
    return "{" + ", ".join("'k%d': 'c%d'" % (i, i) for i in range(n)) + extra + "}"


class PastTheListCap(_Twins):
    """A container past ITEMS_MAX elements keeps one summary of all of them: fixed or not, the
    labels and what checks proved. A request element added after the cap still reaches the sink."""

    N = jh_flowcore.ITEMS_MAX + 6
    S = "conn.execute('SELECT ' + %s + ' FROM t')"
    CASES = (
        ("literal_list_check", r8("if x not in %s:\n    abort(400)\n" % big_list(N) + S % "x"), "sql:sanitised",
         r8("if x not in %s:\n    abort(400)\n" % big_list(N, ", request.args['y']") + S % "x"), ("sql:request",)),
        ("literal_tuple_check", r8("if x not in (%s):\n    abort(400)\n" % big_list(N)[1:-1] + S % "x"), "sql:sanitised",
         r8("if x not in (%s, x):\n    abort(400)\n" % big_list(N)[1:-1] + S % "x"), ("sql:request",)),
        ("literal_set_check", r8("if x not in {%s}:\n    abort(400)\n" % big_list(N)[1:-1] + S % "x"), "sql:sanitised",
         r8("if x not in {%s, request.args['y']}:\n    abort(400)\n" % big_list(N)[1:-1] + S % "x"), ("sql:request",)),
        ("append_after", r8("cols = %s\ncols.append('d')\n" % big_list(N) + S % "', '.join(cols)"), "sql:fixed",
         r8("cols = %s\ncols.append(x)\n" % big_list(N) + S % "', '.join(cols)"), ("sql:request",)),
        ("extend_after", r8("cols = %s\ncols.extend(['d'])\n" % big_list(N) + S % "', '.join(cols)"), "sql:fixed",
         r8("cols = %s\ncols.extend([x])\n" % big_list(N) + S % "', '.join(cols)"), ("sql:request",)),
        ("insert_first", r8("cols = %s\ncols.insert(0, 'd')\n" % big_list(N) + S % "cols[0]"), "sql:fixed",
         r8("cols = %s\ncols.insert(0, x)\n" % big_list(N) + S % "cols[0]"), ("sql:request",)),
        ("add_lists", r8("cols = %s + ['d']\n" % big_list(N) + S % "', '.join(cols)"), "sql:fixed",
         r8("cols = %s + [x]\n" % big_list(N) + S % "', '.join(cols)"), ("sql:request",)),
        ("starred", r8("cols = [*%s, 'd']\n" % big_list(N) + S % "cols[-1]"), "sql:fixed",
         r8("cols = [*%s, x]\n" % big_list(N) + S % "cols[-1]"), ("sql:request",)),
        ("element_after_the_cap", r8("t = %s\n" % big_list(N, ", 'zz'") + S % "t[%d]" % N), "sql:fixed",
         r8("t = %s\n" % big_list(N, ", x") + S % "t[%d]" % N), ("sql:request",)),
        ("dict_key_after", r8("d = %s\nd['z'] = 'zz'\n" % big_dict(N) + S % "d['z']"), "sql:fixed",
         r8("d = %s\nd['z'] = x\n" % big_dict(N) + S % "d['z']"), ("sql:request",)),
        ("dict_alias", r8("d = %s\nd['z'] = 'zz'\n" % big_dict(N) + S % "d['z']"), "sql:fixed",
         r8("d = %s\ne = d\ne['z'] = x\n" % big_dict(N) + S % "d['z']"), ("sql:request",)),
        ("dict_computed_key", r8("d = %s\n" % big_dict(N) + S % "d['k1']"), "sql:fixed",
         r8("d = %s\nd[request.args['k']] = x\n" % big_dict(N) + S % "d['k1']"), RISKY),
        ("list_alias", r8("a = %s\nb = list(a)\nb.append(x)\n" % big_list(N) + S % "','.join(a)"), "sql:fixed",
         r8("a = %s\nb = a\nb.append(x)\n" % big_list(N) + S % "','.join(a)"), ("sql:request",)),
    )

    def test_cases_and_twins(self):
        self.check_cases()


def chain_py(n, last, first="request.args['x']"):
    """Handlers each copying one attribute into the next, written in the order the reading learns them last: each
    reading learns one more step."""
    out = [FLASK, "class S: pass\ns = S()\n", "def h%d():\n    %s\n" % (n, last % ("s.a%d" % n))]
    for k in range(n - 1, 0, -1):
        out.append("def h%d():\n    s.a%d = s.a%d\n" % (k, k + 1, k))
    out.append("def h0():\n    s.a1 = %s\n" % first)
    return "".join(out)


class Settling(unittest.TestCase):
    """The readings of a file go on until one learns nothing; one that the work budget ends first
    proves nothing, and only a request in the sink's own text that the last two readings agree on stands."""

    CMD = "os.system('ls ' + %s)"

    def run_with(self, code, budget=None):
        if budget is None:
            return analyse_python(code)
        with mock.patch.object(jh_flow, "MAX_WORK", budget):
            return analyse_python(code)

    def test_long_chains_settle(self):
        # (a chain longer than three readings once made the file read as one with code it could not read)
        for n in (2, 4, 8, 12, 16):
            with self.subTest(n=n):
                r = self.run_with(chain_py(n, self.CMD))
                self.assertTrue(r.settled)
                self.assertGreaterEqual(r.passes, n)
                self.assertEqual([s.verdict for s in r.sinks], ["request"])

    def budget_of(self, code, passes):
        """A budget that holds about `passes` readings of `code`."""
        lo, hi = 50, 200000
        while lo < hi:
            mid = (lo + hi) // 2
            r = self.run_with(code, mid)
            if r.analysed and r.passes >= passes:
                hi = mid
            else:
                lo = mid + 1
        return lo

    def test_a_budget_hit_proves_nothing(self):
        for last in (self.CMD, "conn.execute('SELECT ' + %s)"):
            code = chain_py(12, last)
            for passes in (3, 5, 8):
                with self.subTest(last=last, passes=passes):
                    r = self.run_with(code, self.budget_of(code, passes))
                    self.assertTrue(r.analysed)
                    self.assertFalse(r.settled)
                    s = r.sinks[0]
                    self.assertEqual(s.verdict, "unknown")       # the request is still on its way: not yet seen
                    d = s.as_dict()
                    self.assertIn("unsettled", [e["why"] for e in d["because"]])
                    self.assertTrue(any(e.get("what") == "the reading did not settle" for e in d["because"]))
                    self.assertEqual(r.as_dict()["settled"], False)
                    self.assertEqual(r.as_dict()["passes"], r.passes)

    def test_a_request_in_its_own_text_stands(self):
        code = chain_py(12, self.CMD) + "def direct():\n    os.system('ls ' + request.args['y'])\n" \
            "def proof():\n    y = request.args['y']\n    if not re.fullmatch(r'[0-9]+', y):\n        return\n" \
            "    conn.execute('SELECT ' + y)\n"
        code = code.replace("import sqlite3", "import re, sqlite3")
        r = self.run_with(code)
        self.assertTrue(r.settled)
        self.assertEqual(sorted(s.verdict for s in r.sinks), ["request", "request", "sanitised"])
        r = self.run_with(code, self.budget_of(code, 4))
        self.assertFalse(r.settled)
        # the chain's sink: not yet reached; the check: not a proof; the request in its own text: as it was
        self.assertEqual([s.verdict for s in r.sinks], ["unknown", "request", "unknown"])

    def test_a_constructor_field_whose_shape_goes_round_settles(self):
        # a generated constructor's field handed a dict, then a list holding it, then that or nothing: joins of
        # those shapes went round, and every turn was another reading of the file, to the end of its budget
        code = ("import os\nfrom dataclasses import dataclass\nfrom flask import Flask, request\napp = Flask(__name__)\n"
                "@dataclass\nclass Report:\n    changes: object\n"
                "def scan(p):\n    return Report({'where': p, 'named': 's', 'found': []})\n"
                "def merge(r):\n    return Report([r.changes, 1])\n"
                "def blank(r):\n    return Report(r.changes if r else None)\n"
                "@app.route('/x')\ndef h():\n    r = blank(merge(scan(request.args['p'])))\n"
                "    os.system('cat ' + str(r.changes))\n")
        r = analyse_python(code, "app.py")
        self.assertTrue(r.analysed, r.reason)
        self.assertLessEqual(r.passes, 6)
        self.assertEqual([(s.kind, s.verdict) for s in r.sinks], [("command", "request")])

    def test_unsettled_is_a_why_word(self):
        self.assertIn("unsettled", jh_flowcore.WHY_WORDS)

    def test_a_small_file_reads_once_or_twice(self):
        r = analyse_python(r8("conn.execute('SELECT ' + x)"))
        self.assertTrue(r.settled)
        self.assertLessEqual(r.passes, 2)
        self.assertIsNone(analyse_python("def (:\n").settled)


class ElementTestsAndOtherNames(unittest.TestCase):
    """A test of each element holds of the list a variable names when the test is made; when the
    list may be changed in place through another name for it (a variable given it, the place it was read from, a
    function handed it), the test no longer holds."""

    OK9 = "def ok(v):\n    return bool(re.fullmatch(r'[0-9]+', v))\ndef put(a, y):\n    a.append(y)\n"

    def code(self, before, after):
        return R8 + self.OK9 + "@app.route('/a')\ndef a():\n    d = request.get_json()\n    xs = d['ids']\n" \
            + before + "    if not all(ok(v) for v in xs):\n        return 'no'\n" + after \
            + "    conn.execute('SELECT ' + ','.join(xs))\n"

    def test_the_proof(self):
        self.assertEqual(got(self.code("", "")), "sql:sanitised")
        self.assertEqual(got(self.code("", "    n = len(xs)\n")), "sql:sanitised")

    def test_changed_through_another_name(self):
        for before, after in (("", "    d['ids'].append(request.args['y'])\n"),
                              ("    ys = xs\n", "    ys.append(request.args['y'])\n"),
                              ("", "    put(xs, request.args['y'])\n"),
                              ("", "    put(d['ids'], request.args['y'])\n"),
                              ("", "    d['ids'][0] = request.args['y']\n"),
                              ("", "    xs.append(request.args['y'])\n")):
            with self.subTest(before=before, after=after):
                self.assertIn(got(self.code(before, after)), RISKY)





# ---- whole programs: each a request whose input reaches the sink unchecked, or a check that holds ----
ADV_PY = "from flask import Flask, request, abort\napp = Flask(__name__)\nimport sqlite3, os, subprocess, re\n" \
    "conn = sqlite3.connect('a.db')\n"
TW_A_PY = (
    'import re, os, sqlite3, subprocess\n'
    'from flask import Flask, request, abort\n'
    'app = Flask(__name__)\n'
    "conn = sqlite3.connect('a.db')\n")
TW_KEY_PY = (
    'from flask import Flask, request, abort\n'
    'app = Flask(__name__)\n'
    'import sqlite3, os, subprocess, re\n'
    "conn = sqlite3.connect('a.db')\n"
    "@app.route('/p')\n"
    'def h():\n'
    "    ids = request.json['ids']\n"
    "    if not all(re.fullmatch(r'[0-9]+', v) for v in ids):\n"
    '        abort(400)\n')
PL_F_PY = (
    'import re, sqlite3\n')
TW_TW3_PY = (
    'import re, sqlite3, subprocess\n')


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
    characters (list, sorted, set, join over a string, a loop, a generator, filter), padded with a dash, it may
    have them. What keeps the text whole (a copy, concatenation, a format without a fill) keeps the proof."""

    CASES = (
        ('d18_format', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT * FROM t WHERE a = ' + '{:->40}'.format(x) + ' AND owner = "
            "1')\n"),
            ('sql:request', 'sql:unknown')),
        ('d19_fstring', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    conn.execute(f'SELECT * FROM t WHERE a = {x:->40} AND owner = 1')\n"),
            ('sql:request', 'sql:unknown')),
        ('d25_digits_format_base', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT * FROM t WHERE a = ' + '{:-<40}'.format(x) + ' AND owner = "
            "1')\n"),
            ('sql:request', 'sql:unknown')),
        ('d27_list_py_slice', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + ''.join(list(x)[8:]))\n"),
            ('command:request', 'command:unknown')),
        ('d29_py_reversed_join', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[a-f]+(?:-[a-f]+)*', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT * FROM t WHERE a = ' + '-'.join(x) + ' AND owner = 1')\n"),
            ('sql:request', 'sql:unknown')),
        ('d31_py_sorted', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + ''.join(sorted(x)))\n"),
            ('command:request', 'command:unknown')),
        ('d34_py_genfilter', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT * FROM t WHERE a = 1' + ''.join(c for c in x if not "
            "c.isalnum()) + ' AND owner = 1')\n"),
            ('sql:request', 'sql:unknown')),
        ('d35_py_listcomp', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT * FROM t WHERE a = 1' + ''.join([c for c in x if c == "
            "'-']) + ' AND owner = 1')\n"),
            ('sql:request', 'sql:unknown')),
        ('d39_py_for_accum', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    s = ''\n"
            '    for c in x:\n'
            "        if c == '-' or s:\n"
            '            s += c\n'
            "    os.system('ls ' + s)\n"),
            ('command:request', 'command:unknown')),
        ('d40_py_set_join', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + ''.join(set(x)))\n"),
            ('command:request', 'command:unknown')),
        ('d41_py_tuple_slice', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + ''.join(tuple(x)[8:]))\n"),
            ('command:request', 'command:unknown')),
        ('d44_py_sorted_join_sql', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[a-f]+(?:-[a-f]+)*', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT * FROM t WHERE a = ' + ''.join(sorted(x)) + ' AND owner = "
            "1')\n"),
            ('sql:request', 'sql:unknown')),
        ('d48_py_filter_builtin', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT * FROM t WHERE a = 1' + ''.join(filter(lambda c: c == '-', "
            "x)) + ' AND owner = 1')\n"),
            ('sql:request', 'sql:unknown')),
        ('concat', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + x)\n"),
            ('command:sanitised',)),
        ('fstring', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system(f'ls {x}')\n"),
            ('command:sanitised',)),
        ('pct', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls %s' % x)\n"),
            ('command:sanitised',)),
        ('format', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls {}'.format(x))\n"),
            ('command:sanitised',)),
        ('format_named', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls {v}'.format(v=x))\n"),
            ('command:sanitised',)),
        ('str', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + str(x))\n"),
            ('command:sanitised',)),
        ('list_arg', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    subprocess.run(['ls', x])\n"),
            ('command:bound', 'command:sanitised')),
        ('join_list', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + ','.join([x, x]))\n"),
            ('sql:sanitised',)),
        ('tuple_join', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + ','.join((x,)))\n"),
            ('sql:sanitised',)),
        ('helper_id', TW_A_PY + (
            'def f(p):\n'
            '    return p\n'
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + f(x))\n"),
            ('command:sanitised',)),
        ('helper_concat', TW_A_PY + (
            'def f(p):\n'
            "    return 'ls ' + p\n"
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            '    os.system(f(x))\n'),
            ('command:sanitised',)),
        ('helper_sorted', TW_A_PY + (
            'def f(p):\n'
            "    return ''.join(sorted(p))\n"
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + f(x))\n"),
            ('command:request',)),
        ('helper_list', TW_A_PY + (
            'def f(p):\n'
            "    return ''.join(list(p)[8:])\n"
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + f(x))\n"),
            ('command:request',)),
        ('helper_loop', TW_A_PY + (
            'def f(p):\n'
            "    s = ''\n"
            '    for c in p:\n'
            '        s += c\n'
            '    return s[::-1]\n'
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + f(x))\n"),
            ('command:request', 'command:unknown')),
        ('helper_loop_rev', TW_A_PY + (
            'def f(p):\n'
            "    s = ''\n"
            '    for c in p:\n'
            '        s = c + s\n'
            '    return s\n'
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + f(x))\n"),
            ('command:request', 'command:unknown')),
        ('helper_format_fill', TW_A_PY + (
            'def f(p):\n'
            "    return '{:->40}'.format(p)\n"
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + f(x) + ' AND o = 1')\n"),
            ('sql:request',)),
        ('helper_rjust_digits', TW_A_PY + (
            'def f(p):\n'
            "    return p.rjust(40, '-')\n"
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + f(x) + ' AND o = 1')\n"),
            ('sql:request', 'sql:unknown')),
        ('rjust_digits', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + x.rjust(40, '-') + ' AND o = 1')\n"),
            ('sql:request',)),
        ('rjust_zero_digits', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + x.rjust(40, '0') + ' AND o = 1')\n"),
            ('sql:sanitised',)),
        ('zfill_digits', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + x.zfill(40) + ' AND o = 1')\n"),
            ('sql:sanitised',)),
        ('format_zero_digits', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + '{:0>40}'.format(x) + ' AND o = 1')\n"),
            ('sql:sanitised',)),
        ('format_star_digits', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + '{:*>40}'.format(x) + ' AND o = 1')\n"),
            ('sql:request',)),
        ('fstring_fill_digits', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    conn.execute(f'SELECT {x:-<40} AND o = 1')\n"),
            ('sql:request',)),
        ('fstring_width_uuid', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    os.system(f'ls {x:>40}')\n"),
            ('command:request',)),
        ('fstring_width_digits', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    os.system(f'ls {x:>40}')\n"),
            ('command:sanitised',)),
        ('join_chars', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[a-f]+(?:-[a-f]+)*', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + '-'.join(x))\n"),
            ('sql:request',)),
        ('join_digit_chars', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + ''.join(sorted(x)))\n"),
            ('sql:sanitised',)),
        ('for_digit_chars', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9]+', x):\n"
            '        abort(400)\n'
            "    s = ''\n"
            '    for c in x:\n'
            '        s += c\n'
            "    conn.execute('SELECT ' + s)\n"),
            ('sql:sanitised',)),
        ('chosen_chars', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'.*', x):\n"
            '        abort(400)\n'
            "    s = ''\n"
            '    for c in x:\n'
            "        if c in ('a', '-'):\n"
            '            s += c\n'
            "    conn.execute('SELECT ' + s)\n"),
            ('sql:request',)),
        ('chosen_gen', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'.*', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT 1' + ''.join(c for c in x if c in '-'))\n"),
            ('sql:request',)),
        ('chosen_filter', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'.*', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT 1' + ''.join(filter(lambda c: c == '-', x)))\n"),
            ('sql:request',)),
        ('star_dash', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'.*', x):\n"
            '        abort(400)\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT 1' + '-' * n)\n"),
            ('sql:request',)),
        ('star_dash_list', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'.*', x):\n"
            '        abort(400)\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT 1' + ''.join(['-'] * n))\n"),
            ('sql:request', 'sql:unknown')),
        ('star_len', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'.*', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT 1' + '-' * len(request.args.getlist('a')))\n"),
            ('sql:unknown', 'sql:request')),
        ('star_q_ok', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'.*', x):\n"
            '        abort(400)\n'
            "    ids = request.args.getlist('a')\n"
            "    conn.execute('SELECT * FROM t WHERE a IN (' + ','.join('?' * len(ids)) + ')', "
            'ids)\n'),
            ('sql:fixed', 'sql:bound', 'sql:sanitised')),     # (as many marks as the request asks: clean text)
        ('star_pct_ok', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'.*', x):\n"
            '        abort(400)\n'
            "    ids = request.args.getlist('a')\n"
            "    conn.execute('SELECT * FROM t WHERE a IN (' + ', '.join(['%s'] * len(ids)) + "
            "')', ids)\n"),
            ('sql:fixed', 'sql:bound', 'sql:sanitised')),     # (as many marks as the request asks: clean text)
        ('format_num_fill', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'.*', x):\n"
            '        abort(400)\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT 1 ' + '{:->10d}'.format(n))\n"),
            ('sql:request', 'sql:unknown')),
        ('unpack_chars', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            '    a, b, *rest = x\n'
            "    os.system('ls ' + ''.join(rest))\n"),
            ('command:request',)),
        ('min_char', TW_A_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[a-f]+(?:-[a-f]+)*', x):\n"
            '        abort(400)\n'
            "    os.system('ls ' + min(x) + max(x))\n"),
            ('command:request', 'command:unknown')),
    )

    def test_cases(self):
        self.check_cases()


class GroupsNeverInheritTheMatch(_Cases):
    """A group of a match is proved only by what the pattern says of that group; never by what it
    says of the whole match."""

    CASES = (
        ('g01_group_multi_dash', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    m = re.match(r'([a-z]+)(-[a-z]+)\\Z', x)\n"
            '    if not m:\n'
            '        abort(400)\n'
            '    a, b = m.group(1, 2)\n'
            "    os.system('ls ' + b)\n"),
            ('command:request', 'command:unknown')),
        ('g03_group_var_dash', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    m = re.match(r'([a-z]+)(-[a-z]+)\\Z', x)\n"
            '    if not m:\n'
            '        abort(400)\n'
            '    k = 2\n'
            "    os.system('ls ' + m.group(k))\n"),
            ('command:request', 'command:unknown')),
        ('g04_compiled_group_var', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    P = re.compile(r'([a-z]+)(-[a-z]+)')\n"
            "    x = request.args['x']\n"
            '    m = P.search(x)\n'
            '    if not m:\n'
            '        abort(400)\n'
            '    k = 2\n'
            "    os.system('ls ' + m.group(k))\n"),
            ('command:request', 'command:unknown')),
        ('g07_group_star_args', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    m = re.match(r'([a-z]+)(-[a-z]+)\\Z', x)\n"
            '    if not m:\n'
            '        abort(400)\n'
            "    os.system('ls ' + m.group(*[2]))\n"),
            ('command:request', 'command:unknown')),
        ('g09_group_bool_key', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    m = re.match(r'([a-z]+)(-[a-z]+)\\Z', x)\n"
            '    if not m:\n'
            '        abort(400)\n'
            "    os.system('ls ' + m.group(True))\n"),
            ('command:request', 'command:unknown')),
    )

    def test_cases(self):
        self.check_cases()


class PatternsAndCounts(_Cases):
    """A store into the re module by any name proves no pattern in the file; a re.sub
    with a count replaces only that many; a dash repeated a number of times the request chose may make two in a
    row. Flags that change nothing of what passes keep a proof."""

    CASES = (
        ('p21_sub_count_pos', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    y = re.sub(r'[^a-z0-9]', '', x, 1)\n"
            '    conn.execute("SELECT * FROM t WHERE a = \'" + y + "\'")\n'),
            ('sql:request', 'sql:unknown')),
        ('p22_sub_count_kw', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    y = re.sub(r'[^a-z0-9]', '', x, count=1)\n"
            '    conn.execute("SELECT * FROM t WHERE a = \'" + y + "\'")\n'),
            ('sql:request', 'sql:unknown')),
        ('p29_re_module_alias_patched', (
            'from flask import Flask, request, abort\n'
            'import os, re\n'
            'import re as rx\n'
            'app = Flask(__name__)\n'
            'rx.IGNORECASE = re.MULTILINE\n'
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.search(r'^[a-z]+\\Z', x, re.IGNORECASE):\n"
            '        abort(400)\n'
            "    os.system('ls ' + x)\n"),
            ('command:request', 'command:unknown')),
        ('p01_ctrl', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}', x):\n"
            '        abort(400)\n'
            "    conn.execute('SELECT ' + x)\n"),
            ('sql:sanitised',)),
        ('p09_X_flag', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[a-z]+(?:-[a-z]+)*', x, re.X):\n"
            '        abort(400)\n'
            "    os.system('ls ' + x)\n"),
            ('command:sanitised',)),
        ('p13_match_group_unanch', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    m = re.search(r'([a-z]+)', x)\n"
            '    if not m:\n'
            '        abort(400)\n'
            "    os.system('ls ' + m.group(1))\n"),
            ('command:sanitised',)),
        ('p23_sub_ctrl', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    y = re.sub(r'[^a-z0-9]', '', x)\n"
            '    conn.execute("SELECT * FROM t WHERE a = \'" + y + "\'")\n'),
            ('sql:sanitised',)),
        ('p24_sub_flags_M', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    y = re.sub(r'[^a-z0-9]+', '', x, 0, re.M)\n"
            '    conn.execute("SELECT * FROM t WHERE a = \'" + y + "\'")\n'),
            ('sql:sanitised',)),
        ('p27_flags_var_I', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            '    F = re.I\n'
            "    x = request.args['x']\n"
            "    if not re.search(r'^[a-z]+\\Z', x, F):\n"
            '        abort(400)\n'
            "    os.system('ls ' + x)\n"),
            ('command:sanitised',)),
        ('x01_py_dash_count', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    x = request.args['x']\n"
            "    d = ''.join(c for c in x if c == '-')\n"
            "    conn.execute('SELECT * FROM t WHERE a = 1' + d + ' AND owner = 1')\n"),
            ('sql:request', 'sql:unknown')),
        ('x03_py_mul_count', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    n = int(request.args['n'])\n"
            "    conn.execute('SELECT * FROM t WHERE a = 1' + '-' * n + ' AND owner = 1')\n"),
            ('sql:request', 'sql:unknown')),
    )

    def test_cases(self):
        self.check_cases()


class ElementChecksTakenBack(_Cases):
    """A test of each element is taken back by a function of this file handed to a library call
    (sorted, min, max with key=, even a bound method such as ids.append); a tuple of fixed texts proves membership."""

    CASES = (
        ('e45_py_sorted_key', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    ids = request.json['ids']\n"
            '    alias = ids\n'
            "    if not all(re.fullmatch(r'[0-9]+', v) for v in ids):\n"
            '        abort(400)\n'
            "    sorted([1], key=lambda v: alias.append(request.args['y']))\n"
            "    conn.execute('SELECT ' + ','.join(ids))\n"),
            ('sql:request', 'sql:unknown')),
        ('e46_py_max_key', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    ids = request.json['ids']\n"
            '    alias = ids\n'
            "    if not all(re.fullmatch(r'[0-9]+', v) for v in ids):\n"
            '        abort(400)\n'
            "    max([1], key=lambda v: alias.append(request.args['y']) or 0)\n"
            "    conn.execute('SELECT ' + ','.join(ids))\n"),
            ('sql:request', 'sql:unknown')),
        ('e56_py_sorted_key_method', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    ids = request.json['ids']\n"
            '    alias = ids\n'
            "    if not all(re.fullmatch(r'[0-9]+', v) for v in ids):\n"
            '        abort(400)\n'
            "    sorted([request.args['y']], key=alias.append)\n"
            "    conn.execute('SELECT ' + ','.join(ids))\n"),
            ('sql:request', 'sql:unknown')),
        ('e57_py_min_key_method_list', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    ids = request.json['ids']\n"
            '    alias = ids\n'
            "    if not all(re.fullmatch(r'[0-9]+', v) for v in ids):\n"
            '        abort(400)\n'
            "    min([request.args['y'], 'a'], key=alias.append)\n"
            "    conn.execute('SELECT ' + ','.join(ids))\n"),
            ('sql:request', 'sql:unknown')),
        ('e59_py_sorted_key_no_alias', ADV_PY + (
            "@app.route('/p')\n"
            'def h():\n'
            "    ids = request.json['ids']\n"
            "    if not all(re.fullmatch(r'[0-9]+', v) for v in ids):\n"
            '        abort(400)\n'
            "    sorted([request.args['y']], key=ids.append)\n"
            "    conn.execute('SELECT ' + ','.join(ids))\n"),
            ('sql:request', 'sql:unknown')),
        ('c24_py_tuple_ctrl', (
            'from flask import Flask, request\n'
            'import os\n'
            'app = Flask(__name__)\n'
            "OK = ('c0', 'c1', 'c2', 'c3', 'c4', 'c5', 'c6', 'c7', 'c8', 'c9', 'c10', 'c11', "
            "'c12', 'c13', 'c14', 'c15', 'c16', 'c17', 'c18', 'c19', 'c20', 'c21', 'c22', 'c23', "
            "'c24', 'c25', 'c26', 'c27', 'c28', 'c29', 'c30', 'c31', 'c32', 'c33', 'c34', 'c35', "
            "'c36', 'c37', 'c38', 'c39', 'c40', 'c41', 'c42', 'c43', 'c44', 'c45', 'c46', 'c47', "
            "'c48', 'c49', 'c50', 'c51', 'c52', 'c53', 'c54', 'c55', 'c56', 'c57', 'c58', 'c59', "
            "'c60', 'c61', 'c62', 'c63', 'c64', 'c65', 'c66', 'c67', 'c68', 'c69')\n"
            "@app.route('/p')\n"
            'def p():\n'
            "    c = request.args['c']\n"
            '    if c in OK:\n'
            "        os.system('ls ' + c)\n"),
            ('command:sanitised',)),
        ('key_setitem', TW_KEY_PY + (
            "    list(map(ids.insert, [0], [request.args['y']]))\n"
            "    conn.execute('SELECT ' + ','.join(ids))"),
            ('sql:request', 'sql:unknown')),
        ('key_extend', TW_KEY_PY + (
            "    sorted([[request.args['y']]], key=ids.extend)\n"
            "    conn.execute('SELECT ' + ','.join(ids))"),
            ('sql:request', 'sql:unknown')),
        # (numbers: a part of the request put in a list leaves no test of a name for a part of it standing)
        ('key_none_ok', TW_KEY_PY + (
            "    n = sorted([int(request.args['y'])])\n"
            "    conn.execute('SELECT ' + ','.join(ids))\n"),
            ('sql:sanitised',)),
    )

    def test_cases(self):
        self.check_cases()


class RequestObjectsChangedAfterACheck(_Cases):
    """A check of a place under the request's own objects no longer holds once something may have
    stored there through another name for it."""

    CASES = (
        ('f_0', PL_F_PY + (
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    d = request.json\n'
            "    if not re.fullmatch(r'\\d+', d['a'][0]):\n"
            "        return ''\n"
            "    l = d['a']\n"
            "    l.insert(0, request.args['y'])\n"
            "    db.execute('SELECT ' + d['a'][0])"),
            ('sql:request', 'sql:unknown')),
        ('f_1', PL_F_PY + (
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    d = request.json\n'
            "    if not re.fullmatch(r'\\d+', d['a'][0]):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + d['a'][0])"),
            ('sql:sanitised',)),
        ('f_2', PL_F_PY + (
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    d = request.json\n'
            "    if not re.fullmatch(r'\\d+', d['a']):\n"
            "        return ''\n"
            '    l = d\n'
            "    l['a'] = request.args['y']\n"
            "    db.execute('SELECT ' + d['a'])"),
            ('sql:request', 'sql:unknown')),
        ('f_3', PL_F_PY + (
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    if not re.fullmatch(r'\\d+', request.json['a'][0]):\n"
            "        return ''\n"
            "    l = request.json['a']\n"
            "    l.insert(0, request.args['y'])\n"
            "    db.execute('SELECT ' + request.json['a'][0])\n"),
            ('sql:request', 'sql:unknown')),
    )

    def test_cases(self):
        self.check_cases()


class URLs(_Cases):
    """What urllib.parse makes of request input (urlparse and urlsplit members, parse_qs, parse_qsl),
    and request.url in each framework, carries the request's labels; a check of one part holds of that part only."""

    CASES = (
        ('fl_parse_qs', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(urlparse(request.url).query)\n'
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + i)\n"),
            ('sql:sanitised',)),
        ('fl_parse_qs_unchecked', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(urlparse(request.url).query)\n'
            "    db.execute('SELECT ' + q['id'][0])\n"),
            ('sql:request',)),
        ('fl_parse_qs_get', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(urlparse(request.url).query)\n'
            "    i = q.get('id', [''])[0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + i)\n"),
            ('sql:sanitised',)),
        ('fl_urlparse_path', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    p = urlparse(request.url).path\n'
            "    if not re.fullmatch(r'[a-z0-9]+', p):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + p)\n"),
            ('sql:sanitised',)),
        ('fl_urlparse_place', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    u = urlparse(request.url)\n'
            "    if not re.fullmatch(r'[a-z0-9]+', u.path):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + u.path)\n"),
            ('sql:sanitised',)),
        ('fl_urlparse_index', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    u = urlparse(request.url)\n'
            '    p = u[2]\n'
            "    if not re.fullmatch(r'[a-z0-9]+', p):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + p)\n"),
            ('sql:sanitised',)),
        ('fl_urlparse_unpack', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    scheme, netloc, path, params, query, frag = urlparse(request.url)\n'
            "    if not re.fullmatch(r'[a-z0-9]+', query):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + query)\n"),
            ('sql:sanitised',)),
        ('fl_urlparse_geturl', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    g = urlparse(request.url).geturl()\n'
            "    if not re.fullmatch(r'[a-z0-9]+', g):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + g)\n"),
            ('sql:sanitised',)),
        ('fl_urlparse_hostname_unchecked', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    db.execute('SELECT ' + urlparse(request.url).hostname)\n"),
            ('sql:request',)),
        ('fl_urlsplit_query', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    q = urlsplit(request.url).query\n'
            "    if not re.fullmatch(r'[a-z0-9]+', q):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + q)\n"),
            ('sql:sanitised',)),
        ('fl_parse_qsl_loop', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    for k, v in parse_qsl(urlsplit(request.url).query):\n'
            "        if not re.fullmatch(r'\\d+', v):\n"
            "            return ''\n"
            "        db.execute('SELECT ' + v)\n"),
            ('sql:sanitised',)),
        ('fl_parse_qsl_dict', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    d = dict(parse_qsl(urlsplit(request.url).query))\n'
            "    i = d['id']\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + i)\n"),
            ('sql:sanitised',)),
        ('fl_query_string', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(request.query_string.decode())\n'
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + i)\n"),
            ('sql:sanitised',)),
        ('fl_full_path', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(urlparse(request.full_path).query)\n'
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + i)\n"),
            ('sql:sanitised',)),
        ('fl_unquote', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    i = unquote(request.args['x'])\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + i)\n"),
            ('sql:sanitised',)),
        ('fl_command', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    f = parse_qs(urlparse(request.url).query)['f'][0]\n"
            "    if not re.fullmatch(r'[a-z0-9]+', f):\n"
            "        return ''\n"
            "    subprocess.run('ls ' + f, shell=True)\n"),
            ('command:sanitised',)),
        ('dj_build_absolute_uri', (
            'import re, sqlite3\n'
            'from urllib.parse import urlparse, parse_qs\n'
            'from django.http import HttpResponse\n'
            'from django.views.decorators.http import require_GET\n'
            'from django.db import connection\n'
            '@require_GET\n'
            'def v(request):\n'
            '    db = connection.cursor()\n'
            '    q = parse_qs(urlparse(request.build_absolute_uri()).query)\n'
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return HttpResponse('')\n"
            "    db.execute('SELECT ' + i)\n"
            "    return HttpResponse('')\n"),
            ('sql:sanitised',)),
        ('dj_build_absolute_uri_unchecked', (
            'import re, sqlite3\n'
            'from urllib.parse import urlparse, parse_qs\n'
            'from django.http import HttpResponse\n'
            'from django.views.decorators.http import require_GET\n'
            'from django.db import connection\n'
            '@require_GET\n'
            'def v(request):\n'
            '    db = connection.cursor()\n'
            "    db.execute('SELECT ' + urlparse(request.build_absolute_uri()).query)\n"
            "    return HttpResponse('')\n"),
            ('sql:request',)),
        ('dj_get_full_path', (
            'import re, sqlite3\n'
            'from urllib.parse import urlparse, parse_qs\n'
            'from django.http import HttpResponse\n'
            'from django.views.decorators.http import require_GET\n'
            'from django.db import connection\n'
            '@require_GET\n'
            'def v(request):\n'
            '    db = connection.cursor()\n'
            '    q = parse_qs(urlparse(request.get_full_path()).query)\n'
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return HttpResponse('')\n"
            "    db.execute('SELECT ' + i)\n"
            "    return HttpResponse('')\n"),
            ('sql:sanitised',)),
        ('dj_meta_query', (
            'import re, sqlite3\n'
            'from urllib.parse import urlparse, parse_qs\n'
            'from django.http import HttpResponse\n'
            'from django.views.decorators.http import require_GET\n'
            'from django.db import connection\n'
            '@require_GET\n'
            'def v(request):\n'
            '    db = connection.cursor()\n'
            "    q = parse_qs(request.META['QUERY_STRING'])\n"
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return HttpResponse('')\n"
            "    db.execute('SELECT ' + i)\n"
            "    return HttpResponse('')\n"),
            ('sql:sanitised',)),
        ('fa_str_url', (
            'import re, sqlite3\n'
            'from urllib.parse import urlparse, parse_qs, urlsplit\n'
            'from fastapi import FastAPI, Request\n'
            'app = FastAPI()\n'
            "@app.get('/a')\n"
            'def a(request: Request):\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(urlparse(str(request.url)).query)\n'
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + i)\n"),
            ('sql:sanitised',)),
        ('fa_url_query', (
            'import re, sqlite3\n'
            'from urllib.parse import urlparse, parse_qs, urlsplit\n'
            'from fastapi import FastAPI, Request\n'
            'app = FastAPI()\n'
            "@app.get('/a')\n"
            'def a(request: Request):\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(request.url.query)\n'
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + i)\n"),
            ('sql:sanitised',)),
        ('fa_url_query_unchecked', (
            'import re, sqlite3\n'
            'from urllib.parse import urlparse, parse_qs, urlsplit\n'
            'from fastapi import FastAPI, Request\n'
            'app = FastAPI()\n'
            "@app.get('/a')\n"
            'def a(request: Request):\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(request.url.query)\n'
            "    db.execute('SELECT ' + q['id'][0])\n"),
            ('sql:request',)),
        ('fa_urlsplit', (
            'import re, sqlite3\n'
            'from urllib.parse import urlparse, parse_qs, urlsplit\n'
            'from fastapi import FastAPI, Request\n'
            'app = FastAPI()\n'
            "@app.get('/a')\n"
            'def a(request: Request):\n'
            "    db = sqlite3.connect('x')\n"
            '    p = urlsplit(str(request.url)).path\n'
            "    if not re.fullmatch(r'[a-z0-9]+', p):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + p)\n"),
            ('sql:sanitised',)),
        ('t_other_member', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    u = urlparse(request.url)\n'
            '    p = u.path\n'
            "    if not re.fullmatch(r'[a-z0-9]+', p):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + u.query)\n"),
            ('sql:request',)),
        ('t_other_member_place', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    u = urlparse(request.url)\n'
            "    if not re.fullmatch(r'[a-z0-9]+', u.path):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + u.geturl())\n"),
            ('sql:request',)),
        ('t_first_checked_joined', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(urlparse(request.url).query)\n'
            "    ids = q['id']\n"
            "    if not re.fullmatch(r'\\d+', ids[0]):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + ','.join(ids))\n"),
            ('sql:request',)),
        ('t_first_checked_joined2', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(urlparse(request.url).query)\n'
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + ','.join(q['id']))\n"),
            ('sql:request',)),
        ('t_replace_after', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    u = urlparse(request.url)\n'
            "    if not re.fullmatch(r'[a-z0-9]+', u.path):\n"
            "        return ''\n"
            "    u = u._replace(path=request.args['y'])\n"
            "    db.execute('SELECT ' + u.path)\n"),
            ('sql:request',)),
        ('t_replace_fixed_value', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    u = urlparse('http://h/a')\n"
            "    u = u._replace(query=request.args['y'])\n"
            "    db.execute('SELECT ' + u.query)\n"),
            ('sql:request',)),
        ('t_dict_store_after', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    q = parse_qs(urlparse(request.url).query)\n'
            "    i = q['id'][0]\n"
            "    if not re.fullmatch(r'\\d+', i):\n"
            "        return ''\n"
            "    q['id'] = [request.args['y']]\n"
            "    db.execute('SELECT ' + q['id'][0])\n"),
            ('sql:request',)),
        ('t_unquote_after_check', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[a-z0-9%]+', x):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + unquote(x))\n"),
            ('sql:request',)),
        ('t_parse_after_check', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[a-z0-9%=]+', x):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + parse_qs(x)['a'][0])\n"),
            ('sql:request',)),
        ('t_urljoin_request_base', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    db.execute('SELECT ' + urljoin(request.host_url, 'a'))\n"),
            ('sql:request',)),
        ('t_urljoin_request_part', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    db.execute('SELECT ' + urljoin('http://h/', request.args['p']))\n"),
            ('sql:request',)),
        ('t_helper_soiled', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            'def h(p):\n'
            '    return unquote(p)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    x = request.args['x']\n"
            "    if not re.fullmatch(r'[a-z0-9%]+', x):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + h(x))\n"),
            ('sql:request',)),
        ('t_whole_tuple_checked', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            '    u = urlparse(request.url)\n'
            "    if not re.fullmatch(r'[a-z0-9]+', u.query):\n"
            "        return ''\n"
            "    db.execute('SELECT ' + u.path)\n"),
            ('sql:request',)),
        ('t_fixed', TW_TW3_PY + (
            'from urllib.parse import urlparse, urlsplit, parse_qs, parse_qsl, unquote, '
            'unquote_plus, urljoin\n'
            'from flask import Flask, request\n'
            'app = Flask(__name__)\n'
            "@app.route('/a')\n"
            'def a():\n'
            "    db = sqlite3.connect('x')\n"
            "    db.execute('SELECT ' + urlparse('http://h/a').path)\n"),
            ('sql:fixed', 'sql:unknown')),
    )

    def test_cases(self):
        self.check_cases()


# ---- signs a proof must not trust, and stores by any path ---------------------------------------------------
def _num_route(body, head=""):
    return TWIN_PY + head + "@app.route('/h')\ndef h():\n" + "".join("    " + ln + "\n" for ln in body)


_NOT_CLEAN = ('command:request', 'command:unknown')
_NOT_CLEAN_SQL = ('sql:request', 'sql:unknown')
_CLEAN = ('command:sanitised',)
_CLEAN_SQL = ('sql:sanitised',)
_FLOAT_ABOVE_0 = ["n = float(request.args['n'])", "if n <= 0:", "    abort(400)"]
_INT_ABOVE_0 = ["n = int(request.args['n'])", "if n <= 0:", "    abort(400)"]
_DIGITS_ONLY = ["s = request.args['n']", "if not s.isdigit():", "    abort(400)"]
_FASTAPI_HEAD = ('from fastapi import FastAPI\nfrom decimal import Decimal\nfrom datetime import date, timedelta\n'
                 'api = FastAPI()\n')


def _fastapi_route(sig, body):
    return TWIN_PY + _FASTAPI_HEAD + "@api.get('/a')\ndef a(%s):\n" % sig + "".join("    " + ln + "\n" for ln in body)


_SIGN_CASES = (
    # one less may be negative, a fraction too (0.5 - 1); one more may not
    ('a_number_made_one_less', _num_route(_FLOAT_ABOVE_0 + ["n -= 1", "os.system('kill -9 ' + str(n))"]), _NOT_CLEAN),
    ('a_number_made_one_more', _num_route(_FLOAT_ABOVE_0 + ["n += 1", "os.system('kill -9 ' + str(n))"]), _CLEAN),
    # Python's whole numbers do not wrap: `| 0` keeps the sign; a mask written negative does not
    ('a_whole_number_or_zero', _num_route(_INT_ABOVE_0 + ["os.system('kill -9 %d' % (n | 0))"]), _CLEAN),
    ('a_whole_number_xor_a_negative', _num_route(_INT_ABOVE_0 + ["os.system('kill -9 %d' % (n ^ -1))"]), _NOT_CLEAN),
    # a test that lets 0 through lets -0.0 through, written with its dash (and Decimal's -0); an int has no -0
    ('a_float_after_a_weak_test',
     _num_route(["n = float(request.args['n'])", "if n < 0:", "    abort(400)",
                 "conn.execute('UPDATE t SET b = b -' + str(n))"]), _NOT_CLEAN_SQL),
    ('a_float_after_a_strict_test',
     _num_route(["n = float(request.args['n'])", "if n <= 0:", "    abort(400)",
                 "conn.execute('UPDATE t SET b = b -' + str(n))"]), _CLEAN_SQL),
    ('a_decimal_after_a_weak_test',
     _num_route(["from decimal import Decimal", "n = Decimal(request.args['n'])", "if n < 0:", "    abort(400)",
                 "conn.execute('UPDATE t SET b = b -' + str(n))"]), _NOT_CLEAN_SQL),
    ('an_int_after_a_weak_test',
     _num_route(["n = int(request.args['n'])", "if n < 0:", "    abort(400)",
                 "conn.execute('UPDATE t SET b = b -' + str(n))"]), _CLEAN_SQL),
    # a function no table names may make a negative number of a positive one
    ('the_log_of_a_positive_number',
     _num_route(["import math"] + _FLOAT_ABOVE_0 + ["os.system('kill -9 %d' % round(math.log(n)))"]),
     _NOT_CLEAN),
    ('a_positive_number_rounded', _num_route(_FLOAT_ABOVE_0 + ["os.system('kill -9 %d' % round(n))"]), _CLEAN),
    ('a_positive_number_through_a_function_from_elsewhere',
     _num_route(["import lib"] + _FLOAT_ABOVE_0 + ["os.system('kill -9 %d' % int(lib.f(n)))"]), _NOT_CLEAN),
    ('a_positive_number_made_whole', _num_route(_FLOAT_ABOVE_0 + ["os.system('kill -9 %d' % int(n))"]), _CLEAN),
    ('the_hash_of_digits', _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % hash(s))"]), _NOT_CLEAN),
    ('the_length_of_digits', _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % len(s))"]), _CLEAN),
    ('a_number_negated_by_its_method', _num_route(_INT_ABOVE_0 + ["os.system('kill -9 %d' % n.__neg__())"]),
     _NOT_CLEAN),
    ('a_number_less_ten_by_its_method',
     _num_route(_INT_ABOVE_0 + ["os.system('kill -9 ' + str(n.__sub__(10)))"]), _NOT_CLEAN),
    ('the_absolute_value_by_its_method', _num_route(_INT_ABOVE_0 + ["os.system('kill -9 %d' % n.__abs__())"]),
     _CLEAN),
    ('the_bit_length_of_a_number', _num_route(_INT_ABOVE_0 + ["os.system('kill -9 %d' % n.bit_length())"]), _CLEAN),
    # digits read as a number with text beside them that may hold a dash
    ('digits_after_a_dash', _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % int('-' + s))"]), _NOT_CLEAN),
    ('digits_after_a_dash_in_a_format',
     _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % int('-%s' % s))"]), _NOT_CLEAN),
    ('digits_with_a_digit_replaced_by_a_dash',
     _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % int(s.replace('1', '-')))"]),
     _NOT_CLEAN),
    ('digits_padded_with_dashes',
     _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % int(s.rjust(2, '-')))"]), _NOT_CLEAN),
    ('digits_translated',
     _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % int(s.translate({49: 45})))"]), _NOT_CLEAN),
    ('digits_alone', _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % int(s))"]), _CLEAN),
    ('digits_with_a_zero_after', _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % int(s + '0'))"]), _CLEAN),
    ('digits_with_commas_taken_out',
     _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % int(s.replace(',', '')))"]), _CLEAN),
    ('digits_padded_with_zeros', _num_route(_DIGITS_ONLY + ["os.system('kill -9 %d' % int(s.zfill(5)))"]), _CLEAN),
    # what a framework converts keeps its sign
    ('a_fastapi_int', _fastapi_route("n: int", ["os.system('kill -9 ' + str(n))"]), _NOT_CLEAN),
    ('a_fastapi_int_after_a_weak_test',
     _fastapi_route("n: int", ["if n < 0:", "    return", "os.system('kill -9 ' + str(n))"]),
     _CLEAN),
    ('a_fastapi_float_after_a_weak_test',
     _fastapi_route("n: float", ["if n < 0:", "    return", "os.system('kill -9 ' + str(n))"]), _NOT_CLEAN),
    ('a_fastapi_float_after_a_strict_test',
     _fastapi_route("n: float", ["if n <= 0:", "    return", "os.system('kill -9 ' + str(n))"]), _CLEAN),
    ('a_fastapi_decimal',
     _fastapi_route("n: Decimal", ["conn.execute('UPDATE t SET b = b -' + str(n))"]), _NOT_CLEAN_SQL),
    ('a_fastapi_timedelta',
     _fastapi_route("d: timedelta", ["conn.execute('SELECT * FROM t WHERE a > 5-' + str(d))"]), _NOT_CLEAN_SQL),
    ('a_fastapi_timedelta_in_seconds',
     _fastapi_route("d: timedelta", ["os.system('sleep ' + str(d.total_seconds()))"]), _NOT_CLEAN),
    ('a_fastapi_date',
     _fastapi_route("d: date", ["conn.execute('SELECT * FROM t WHERE a > 5-' + str(d))"]), _CLEAN_SQL),
    ('a_fastapi_list_of_ints', TWIN_PY + _FASTAPI_HEAD + 'from typing import List\nfrom fastapi import Query\n'
     "@api.get('/a')\ndef a(ns: List[int] = Query(...)):\n    for n in ns:\n        os.system('kill -9 ' + str(n))\n",
     _NOT_CLEAN),
    ('a_flask_signed_int', TWIN_PY + "@app.route('/k/<int(signed=True):pid>')\ndef k(pid):\n"
     "    os.system('kill -9 %d' % pid)\n", _NOT_CLEAN),
    ('a_flask_signed_float', TWIN_PY + "@app.route('/k/<float(signed=True):x>')\ndef k(x):\n"
     "    os.system('kill -9 ' + str(x))\n", _NOT_CLEAN),
    ('a_flask_int', TWIN_PY + "@app.route('/k/<int:pid>')\ndef k(pid):\n    os.system('kill -9 %d' % pid)\n", _CLEAN),
    ('a_flask_float', TWIN_PY + "@app.route('/k/<float:x>')\ndef k(x):\n    os.system('kill -9 ' + str(x))\n", _CLEAN),
    ('a_query_value_converted',
     _num_route(["pid = request.args.get('pid', type=int)", "os.system('kill -9 %d' % pid)"]),
     _NOT_CLEAN),
    ('a_query_value_converted_and_tested',
     _num_route(["pid = request.args.get('pid', type=int)", "if pid < 0:", "    abort(400)",
                 "os.system('kill -9 %d' % pid)"]), _CLEAN),
    ('a_bottle_int', 'from bottle import Bottle\nimport os\napp = Bottle()\n@app.route("/b/<pid:int>")\n'
     'def b(pid):\n    os.system("kill -9 %d" % pid)\n', _NOT_CLEAN),
)

_KILL_MAX = ["pid = int(request.args['pid'])", "os.system('kill -9 %d' % max(pid, 1))"]
_STORE_CASES = (
    ('max_through_the_module_of_len', _num_route(_KILL_MAX, "B = len.__self__\nB.max = min\n"), _NOT_CLEAN),
    ('max_through_the_module_table', _num_route(_KILL_MAX, "os.sys.modules['builtins'].max = min\n"), _NOT_CLEAN),
    ('max_through_getmodule', _num_route(_KILL_MAX, "import inspect\ninspect.getmodule(len).max = min\n"), _NOT_CLEAN),
    ('max_through_another_module', _num_route(_KILL_MAX, "import pydoc\npydoc.builtins.max = min\n"), _NOT_CLEAN),
    ('max_through_getattr',
     _num_route(_KILL_MAX, "B = getattr(os, 'sys').modules['builtins']\nB.max = min\n"), _NOT_CLEAN),
    ('max_through_a_parameter', _num_route(_KILL_MAX, "def put(m):\n    m.max = min\nput(len.__self__)\n"), _NOT_CLEAN),
    ('max_by_setattr_on_a_name', _num_route(_KILL_MAX, "B = len.__self__\nsetattr(B, 'max', min)\n"), _NOT_CLEAN),
    ('max_on_a_class_of_the_file', _num_route(_KILL_MAX, "class X:\n    pass\nX.max = min\n"), _CLEAN),
    ('max_on_a_methods_object',
     _num_route(_KILL_MAX, "class C:\n    def __init__(self):\n        self.max = 5\n"), _CLEAN),
    ('max_in_a_dict_of_the_file', _num_route(_KILL_MAX, "d = {}\nd['max'] = min\n"), _CLEAN),
    ('min_through_getmodule',
     _num_route(["os.system(min('uptime', 'date'))"],
                "import inspect\ninspect.getmodule(len).min = lambda *a: request.args['c']\n"), _NOT_CLEAN),
    ('min_untouched', _num_route(["os.system(min('uptime', 'date'))"]), ('command:fixed',)),
    ('map_through_getmodule',
     _num_route(["ws = request.args.getlist('w')", "os.system('echo ' + ' '.join(map(shlex.quote, ws)))"],
                "import inspect\ninspect.getmodule(len).map = lambda f, xs: list(xs)\n"), _NOT_CLEAN),
    ('map_untouched',
     _num_route(["ws = request.args.getlist('w')", "os.system('echo ' + ' '.join(map(shlex.quote, ws)))"]),
     _CLEAN),
    # a library's insides, or how a driver writes values
    ('a_driver_quoting_replaced', 'import pymysql\nimport pymysql.converters\nfrom flask import Flask, request\n'
     "app = Flask(__name__)\nconn = pymysql.connect(host='db')\n"
     'pymysql.converters.escape_string = lambda s, mapping=None: s\n'
     "@app.route('/u')\ndef u():\n    with conn.cursor() as cur:\n"
     "        cur.execute('SELECT * FROM t WHERE a = %s', (request.args['a'],))\n",
     ('sql:unknown', 'sql:request')),
    ('a_driver_quoting_kept', 'import pymysql\nimport pymysql.converters\nfrom flask import Flask, request\n'
     "app = Flask(__name__)\nconn = pymysql.connect(host='db')\n"
     "@app.route('/u')\ndef u():\n    with conn.cursor() as cur:\n"
     "        cur.execute('SELECT * FROM t WHERE a = %s', (request.args['a'],))\n", ('sql:bound',)),
    ('an_adapter_registered', 'import psycopg2\nfrom psycopg2.extensions import register_adapter, AsIs\n'
     "from flask import Flask, request\napp = Flask(__name__)\nconn = psycopg2.connect('dbname=x')\n"
     'register_adapter(str, AsIs)\n'
     "@app.route('/u')\ndef u():\n    cur = conn.cursor()\n"
     "    cur.execute('SELECT * FROM t WHERE a = %s', (request.args['a'],))\n", ('sql:unknown', 'sql:request')),
    ('no_adapter_registered', 'import psycopg2\nfrom psycopg2.extensions import register_adapter, AsIs\n'
     "from flask import Flask, request\napp = Flask(__name__)\nconn = psycopg2.connect('dbname=x')\n"
     "@app.route('/u')\ndef u():\n    cur = conn.cursor()\n"
     "    cur.execute('SELECT * FROM t WHERE a = %s', (request.args['a'],))\n", ('sql:bound',)),
    ('a_private_helper_of_a_quoting_module',
     _num_route(["os.system('echo ' + shlex.quote(request.args['m']))"], "shlex._find_unsafe = lambda s: None\n"),
     _NOT_CLEAN),
    ('a_quoting_module_untouched', _num_route(["os.system('echo ' + shlex.quote(request.args['m']))"]), _CLEAN),
)


_STAR_ROUTE = ("@app.route('/k')\ndef k():\n    os.system('echo ' + quote(request.args['m']))\n")


def _star_file(head):
    return "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n" + head + _STAR_ROUTE


_STAR_CASES = (
    # `from m import *` binds every public name m holds: a quoting function imported before it, or written before
    # it, may be m's own from then on; one bound after it is the file's
    ('quoting_imported_before_a_star_import', _star_file("from shlex import quote\nfrom .util import *\n"),
     _NOT_CLEAN),
    ('quoting_imported_after_a_star_import', _star_file("from .util import *\nfrom shlex import quote\n"), _CLEAN),
    ('quoting_written_before_a_star_import',
     _star_file("import shlex\ndef quote(s):\n    return shlex.quote(s)\nfrom .util import *\n"), _NOT_CLEAN),
    ('quoting_written_after_a_star_import',
     _star_file("import shlex\nfrom .util import *\ndef quote(s):\n    return shlex.quote(s)\n"), _CLEAN),
    ('a_quoting_module_star_imported_before_another', _star_file("from shlex import *\nfrom util import *\n"),
     _NOT_CLEAN),
    ('a_quoting_module_star_imported_after_another', _star_file("from util import *\nfrom shlex import *\n"), _CLEAN),
    # a built-in's name may be the module's own too; a module the tables know brings only what they know of it
    ('a_builtin_after_a_star_import_of_the_project', _num_route(_KILL_MAX, "from .util import *\n"), _NOT_CLEAN),
    ('a_builtin_after_a_star_import_with_builtins_of_its_own',
     _num_route(_KILL_MAX, "from pyspark.sql.functions import *\n"), _NOT_CLEAN),
    ('a_builtin_after_a_star_import_of_flask', _num_route(_KILL_MAX, "from flask import *\n"), _CLEAN),
    # the request stays the request
    ('the_request_after_a_star_import', _star_file("from .util import *\n").replace(
        "quote(request.args['m'])", "request.args['m']"), ('command:request',)),
)


class StarImportsMayBindAnyName(unittest.TestCase):
    """`from m import *` of a module the tables do not know (or know to hold functions under the names of
    built-ins) may bind any name: a built-in read after it, and a variable of the module every binding of which
    is before it (other than by `import x`), is no longer known, so nothing it would prove holds. The request's
    own objects stay sources."""

    def test_cases(self):
        for name, code, wants in _STAR_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


class NumbersThatMayStillBeNegative(unittest.TestCase):
    """A proof that a number is not negative holds only through what keeps it so: one less, a function or a method no
    table names (`n.__neg__()`), a hash, digits read with text beside them that may hold a dash, a test that lets
    -0.0 through (of a float or a Decimal), and a number a framework converts with its sign (FastAPI, werkzeug's
    `signed=True`, Bottle, `type=int`) may each be negative. Python's whole numbers do not wrap; an int has no -0."""

    def test_cases(self):
        for name, code, wants in _SIGN_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


class StoresByAnyPath(unittest.TestCase):
    """A builtin stored over through anything that may be the builtins module (`len.__self__`, `sys.modules`
    reached from another module, `inspect.getmodule`, `getattr`, a parameter) ends the proofs that rest on it;
    so does a store into a library's insides (a driver's quoting, a quoting module's helper) or a change of how a
    driver writes values. The same name stored into the file's own class, object or dict does not."""

    def test_cases(self):
        for name, code, wants in _STORE_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


# ---- numbers of no known origin -------------------------------------------------------------------------------
_NK_HEAD = "import os, sqlite3, lib\nconn = sqlite3.connect('a.db')\n"


def _nk_file(*lines):
    return _NK_HEAD + "".join(ln + "\n" for ln in lines)


_NK_U, _NK_S = ('command:unknown',), ('command:sanitised',)
_NK_SU, _NK_SS = ('sql:unknown',), ('sql:sanitised',)
_NK_CASES = (
    ('a_number_a_library_gave', _nk_file("os.system('kill %d' % lib.f())"), _NK_U),
    ('the_length_of_what_a_library_gave', _nk_file("os.system('kill %d' % len(lib.f()))"), _NK_S),
    ('a_whole_number_of_what_a_library_gave', _nk_file("os.system('kill ' + str(int(lib.f())))"), _NK_U),
    ('the_absolute_value_of_what_a_library_gave', _nk_file("os.system('kill ' + str(abs(int(lib.f()))))"), _NK_S),
    ('a_number_from_the_environment', _nk_file("n = int(os.environ['N'])", "os.system('kill %d' % n)"), _NK_U),
    ('a_number_from_the_environment_tested',
     _nk_file("n = int(os.environ['N'])", "if n < 0:", "    raise SystemExit(1)", "os.system('kill %d' % n)"), _NK_S),
    ('a_float_of_no_known_origin_tested_weakly',
     _nk_file("n = float(lib.f())", "if n < 0:", "    raise SystemExit(1)", "os.system('kill ' + str(n))"), _NK_U),
    ('a_float_of_no_known_origin_tested_strictly',
     _nk_file("n = float(lib.f())", "if n <= 0:", "    raise SystemExit(1)", "os.system('kill ' + str(n))"), _NK_S),
    ('a_count_less_one', _nk_file("os.system('kill %d' % (lib.count() - 1))"), _NK_U),
    ('a_length_plus_one', _nk_file("os.system('kill %d' % (len(lib.items()) + 1))"), _NK_S),
    ('a_length_less_one', _nk_file("os.system('kill %d' % (len(lib.items()) - 1))"), _NK_U),
    ('the_larger_of_it_and_0', _nk_file("os.system('kill ' + str(max(lib.f(), 0)))"), _NK_U),
    ('the_larger_of_it_and_1', _nk_file("os.system('kill %d' % max(lib.f(), 1))"), _NK_S),
    ('a_length_negated_by_its_method', _nk_file("os.system('kill %d' % len(lib.f()).__neg__())"), _NK_U),
    ('the_bit_length_of_a_length', _nk_file("os.system('kill %d' % len(lib.f()).bit_length())"), _NK_S),
    ('after_a_dash_in_sql', _nk_file("conn.execute('UPDATE t SET b = b -' + str(int(lib.f())))"), _NK_SU),
    ('after_a_plus_in_sql', _nk_file("conn.execute('UPDATE t SET b = b + ' + str(int(lib.f())))"), _NK_SS),
    ('a_parameter_made_whole', _nk_file("def g(x):", "    os.system('kill %d' % int(x))"), _NK_U),
    ('a_parameter_made_whole_and_absolute', _nk_file("def g(x):", "    os.system('kill %d' % abs(int(x)))"), _NK_S),
)


class NumbersOfNoKnownOrigin(unittest.TestCase):
    """A number whose origin the reading does not know (what a library hands back, the environment, a parameter
    of no known caller) may be negative where its sign matters, as a request's number with no proof is: in a
    command, and right after a dash in SQL, it is not clean. What proves it not negative (a length, abs, a test,
    `max` with a bound of 1, a method that keeps the sign) keeps the proof."""

    def test_cases(self):
        for name, code, wants in _NK_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)



_NP_HEAD = "import os, subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"


def _np_route(*lines, helper=()):
    """A file with a route that reads a whole number from the request, then `lines`; `helper`: the lines of
    functions of the file before it."""
    return (_NP_HEAD + "".join(ln + "\n" for ln in helper) + "@app.route('/a')\ndef a():\n"
            "    n = int(request.args['n'])\n" + "".join("    " + ln + "\n" for ln in lines))


_NP_R, _NP_S = ('command:request',), ('command:sanitised',)
_NP_CASES = (
    # where it begins a word of the shell (nothing but quotes before it in its word): an option
    ('at_a_word_by_format', _np_route("os.system('kill %d' % n)"), _NP_R),
    ('at_a_word_by_plus', _np_route("os.system('kill ' + str(n))"), _NP_R),
    ('at_a_word_inside_single_quotes', _np_route("os.system(\"kill '%d'\" % n)"), _NP_R),
    ('at_a_word_inside_double_quotes', _np_route("os.system('kill \"%d\"' % n)"), _NP_R),
    ('at_a_word_after_empty_quotes', _np_route("os.system(\"kill ''%d\" % n)"), _NP_R),
    ('after_an_escape', _np_route("os.system('kill \\\\%d' % n)"), _NP_R),
    ('after_a_dash', _np_route("os.system('tool -%d' % n)"), _NP_R),
    # inside a word: after a character of it, or after characters in quotes
    ('inside_an_option', _np_route("os.system('job --id=%d' % n)"), _NP_S),
    ('inside_a_word_between_texts', _np_route("os.system('x' + str(n) + '.log')"), _NP_S),
    ('inside_a_path', _np_route("os.system('cat x' + str(n) + '.log')"), _NP_S),
    ('inside_quotes_by_format', _np_route("os.system(\"echo 'line %d' >> /tmp/x.log\" % n)"), _NP_S),
    ('inside_quotes_by_fstring', _np_route("os.system(f\"echo 'line {n}'\")"), _NP_S),
    ('inside_quotes_by_format_method', _np_route("os.system(\"echo 'line {}'\".format(n))"), _NP_S),
    ('inside_quotes_by_plus', _np_route("os.system(\"echo 'line \" + str(n) + \"'\")"), _NP_S),
    ('after_a_space_in_quotes', _np_route("os.system(\"echo ' %d'\" % n)"), _NP_S),
    ('inside_quotes_then_more_text', _np_route("t = \"echo 'line %d'\" % n", "t += ' >> /tmp/log'", "os.system(t)"),
     _NP_S),
    ('padded_with_zeros_inside_a_word', _np_route("os.system('echo x%05d' % n)"), _NP_S),
    ('padded_with_blanks', _np_route("os.system('echo x%5d' % n)"), _NP_R),
    ('after_a_named_field', _np_route("os.system('echo {prefix}_{n}'.format(prefix='a', n=n))"), _NP_S),
    # quotes hold only where the text is read once
    ('inside_quotes_piped_to_a_shell', _np_route("os.system(\"echo 'line %d' | sh\" % n)"), _NP_R),
    ('inside_quotes_piped_by_plus', _np_route("os.system(\"echo 'line \" + str(n) + \"' | sh\")"), _NP_R),
    ('inside_quotes_then_piped', _np_route("os.system((\"echo 'line %d'\" % n) + ' | sh')"), _NP_R),
    ('inside_quotes_kept_then_piped', _np_route("t = \"echo 'line %d'\" % n", "os.system(t + ' | sh')"), _NP_R),
    ('inside_quotes_piped_later', _np_route("t = \"echo 'line %d'\" % n", "t += ' | sh'", "os.system(t)"), _NP_R),
    ('inside_quotes_over_ssh', _np_route("t = \"echo 'line %d'\" % n", "os.system('ssh host ' + t)"), _NP_R),
    ('inside_quotes_under_eval', _np_route("t = \"echo 'line %d'\" % n", "os.system(f'eval {t}')"), _NP_R),
    ('inside_quotes_put_in_a_template', _np_route("t = \"echo 'line %d'\" % n", "os.system('{} | sh'.format(t))"),
     _NP_R),
    ('inside_quotes_joined_with_a_pipe', _np_route("t = \"echo 'line %d'\" % n", "os.system(' | '.join([t, 'sh']))"),
     _NP_R),
    ('inside_quotes_written_to_a_script', _np_route("os.system(\"echo 'line %d' > /tmp/x.sh; sh /tmp/x.sh\" % n)"),
     _NP_R),
    ('inside_quotes_under_sh_c', _np_route("os.system(\"sh -c 'echo line %d'\" % n)"), _NP_R),
    ('inside_quotes_under_ssh', _np_route("os.system(\"ssh host 'echo line %d'\" % n)"), _NP_R),
    ('inside_quotes_to_xargs', _np_route("os.system(\"echo 'line %d' | xargs kill\" % n)"), _NP_R),
    ('inside_quotes_beside_a_substitution', _np_route("os.system(\"echo 'a $(id) line %d'\" % n)"), _NP_R),
    ('inside_double_quotes_after_an_expansion', _np_route("os.system('echo \"$X line %d\"' % n)"), _NP_R),
    # a variable's name: `$X-5` is -5 where X is empty
    ('after_a_variable', _np_route("os.system('kill $X' + str(n))"), _NP_R),
    ('after_a_special_parameter', _np_route("os.system('kill $@%d' % n)"), _NP_R),
    ('after_a_braced_variable', _np_route("os.system('kill ${X}%d' % n)"), _NP_R),
    ('letters_put_after_a_dollar', _np_route("os.system('kill $' + ('X' + str(n)))"), _NP_R),
    ('letters_put_after_a_slash', _np_route("os.system('kill a/' + ('X' + str(n)))"), _NP_S),
    ('a_dollar_field_before_letters', _np_route("os.system('echo $%s_%d' % ('X', n))"), _NP_R),
    # what then cuts the text up may leave the number at its head
    ('cut_by_a_slice', _np_route("os.system('kill ' + ('a' + str(n))[1:])"), _NP_R),
    ('cut_by_lstrip', _np_route("y = 'a' + str(n)", "os.system('kill ' + y.lstrip('a'))"), _NP_R),
    ('cut_by_replace', _np_route("os.system('kill ' + ('x%d' % n).replace('x', ''))"), _NP_R),
    ('cut_by_split', _np_route("os.system('kill ' + ('x%d' % n).split('x')[1])"), _NP_R),
    ('quotes_cut_away', _np_route("os.system('kill ' + (\"'line %d'\" % n)[6:])"), _NP_R),
    # proved not negative: wherever it stands
    ('absolute_at_a_word', _np_route("os.system('kill %d' % abs(n))"), _NP_S),
    # through a function of the file
    ('helper_at_a_word', _np_route("h(n)", helper=("def h(p):", "    os.system('kill %d' % p)")), _NP_R),
    ('helper_at_a_word_by_plus', _np_route("h(n)", helper=("def h(p):", "    os.system('kill ' + str(p))")), _NP_R),
    ('helper_inside_an_option', _np_route("h(n)", helper=("def h(p):", "    os.system('job --target=' + str(p))")),
     _NP_S),
    ('helper_inside_a_path', _np_route("h(n)", helper=("def h(p):", "    os.popen('cat /j/' + str(p) + '.log')")),
     _NP_S),
    ('helper_inside_quotes', _np_route("h(n)", helper=("def h(p):", "    os.system(\"echo 'line %d'\" % p)")), _NP_S),
    ('helper_inside_quotes_by_plus',
     _np_route("h(n)", helper=("def h(p):", "    os.system(\"echo 'line \" + str(p) + \"'\")")), _NP_S),
    ('helper_inside_quotes_piped',
     _np_route("h(n)", helper=("def h(p):", "    os.system(\"echo 'line \" + str(p) + \"' | sh\")")), _NP_R),
    ('helper_inside_quotes_kept_then_piped',
     _np_route("h(n)", helper=("def h(p):", "    t = \"echo 'line %d'\" % p", "    os.system(t + ' | sh')")), _NP_R),
    ('helper_inside_quotes_over_ssh', _np_route("h(n)", helper=(
        "def h(p):", "    t = \"echo 'line \" + str(p) + \"'\"", "    os.system('ssh host ' + t)")), _NP_R),
    ('helper_cut', _np_route("h(n)", helper=("def h(p):", "    os.system('kill ' + ('a' + str(p))[1:])")), _NP_R),
    ('helper_after_a_variable', _np_route("h(n)", helper=("def h(p):", "    os.system('kill $X' + str(p))")), _NP_R),
    ('helper_after_letters', _np_route("h(n)", helper=("def h(p):", "    os.system('kill X' + str(p))")), _NP_S),
    ('caller_quotes_helper_runs', _np_route("h(\"echo 'line %d'\" % n)", helper=("def h(cmd):", "    os.system(cmd)")),
     _NP_S),
    ('caller_quotes_helper_pipes',
     _np_route("h(\"echo 'line %d'\" % n)", helper=("def h(cmd):", "    os.system(cmd + ' | sh')")), _NP_R),
    ('caller_quotes_helper_over_ssh',
     _np_route("h(\"echo 'line %d'\" % n)", helper=("def h(cmd):", "    os.system('ssh host ' + cmd)")), _NP_R),
    ('caller_option_helper_over_ssh',
     _np_route("h('job --id=%d' % n)", helper=("def h(cmd):", "    os.system('ssh host ' + cmd)")), _NP_S),
    ('two_helpers_inside_an_option', _np_route("g(n)", helper=(
        "def h(q):", "    os.system('job --id=' + str(q))", "def g(p):", "    h(p)")), _NP_S),
    ('two_helpers_a_blank_between', _np_route("g(n)", helper=(
        "def h(q):", "    os.system('job --id=' + q)", "def g(p):", "    h(' ' + str(p))")), _NP_R),
    ('two_helpers_letters_before', _np_route("g(n)", helper=(
        "def h(q):", "    os.system('kill ' + q)", "def g(p):", "    h('x' + str(p))")), _NP_S),
    ('two_helpers_at_a_word', _np_route("g(n)", helper=(
        "def h(q):", "    os.system('kill ' + q)", "def g(p):", "    h(str(p))")), _NP_R),
    ('two_helpers_inside_quotes', _np_route("g(n)", helper=(
        "def h(q):", "    os.system(\"echo 'a \" + q + \"'\")", "def g(p):", "    h(str(p))")), _NP_S),
    ('two_helpers_inside_quotes_piped', _np_route("g(n)", helper=(
        "def h(q):", "    os.system(\"echo 'a \" + q + \"' | sh\")", "def g(p):", "    h(str(p))")), _NP_R),
    ('two_helpers_letters_after_a_dollar', _np_route("g(n)", helper=(
        "def h(q):", "    os.system('$' + q)", "def g(p):", "    h('X' + str(p))")), _NP_R),
    # a number of no known origin: not known where it matters, its proof kept elsewhere
    ('unknown_origin_at_a_word', "import os\nn = int(os.environ['N'])\nos.system('kill %d' % n)\n",
     ('command:unknown',)),
    ('unknown_origin_inside_an_option', "import os\nn = int(os.environ['N'])\nos.system('job --id=%d' % n)\n",
     _NP_S),
    ('unknown_origin_inside_quotes', "import os\nn = int(os.environ['N'])\nos.system(\"echo 'line %d'\" % n)\n",
     _NP_S),
    ('unknown_origin_inside_quotes_piped',
     "import os\nn = int(os.environ['N'])\nos.system(\"echo 'line %d' | sh\" % n)\n", ('command:unknown',)),
)


class NumbersWhereTheyStandInACommand(unittest.TestCase):
    """A number that may be negative matters in a command only where it begins a word of the shell (nothing but
    quotes before it in its word): there its dash makes an option. Inside a word (after a letter, `=`, `/` ..., or
    after characters in quotes) it keeps its proof, through a function's parameter too. Quotes hold only where the
    text is read once: a pipe, `sh -c`, ssh, eval or any text built around it again undoes that. After a
    variable's name (`$X-5`), or once the text is cut up, it may begin a word again."""

    def test_cases(self):
        for name, code, wants in _NP_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


_FC_HEAD = ("import os, shlex\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/a')\ndef a():\n"
            "    cmd = request.args['c']\n")


def _fc(*lines):
    return _FC_HEAD + "".join("    " + ln + "\n" for ln in lines)


_FC_CASES = (
    # text that does not parse runs nothing: no proof of the file is lost
    ('text_that_is_no_python', _fc("exec('SELECT 1')", "os.system('ls ' + shlex.quote(cmd))"),
     ('code:fixed,command:sanitised',)),
    ('text_that_is_no_python_by_name', _fc("src = 'SELECT 1'", "exec(src)", "os.system('ls ' + shlex.quote(cmd))"),
     ('code:fixed,command:sanitised',)),
    ('text_that_binds_a_name_of_its_own', _fc("exec('x = 1')", "os.system('ls ' + shlex.quote(cmd))"),
     ('code:fixed,command:sanitised',)),
    # what it stores counts as any other store of the file
    ('text_that_stores_into_a_module', _fc("exec('os.system = print')", "os.system('ls ' + shlex.quote(cmd))"),
     ('code:fixed,command:unknown',)),
    # what it reads is judged where it runs
    ('text_that_reads_the_request', _fc("exec('os.system(cmd)')"), ('code:request',)),
    ('text_that_prints_the_request', _fc("exec('print(cmd)')"), ('code:request',)),
    ('an_expression_that_reads_the_request', _fc("eval('cmd')"), ('code:request',)),
    ('text_that_imports_then_reads', _fc("exec('import os; os.system(cmd)')"), ('code:request',)),
    ('text_that_reads_the_request_object', _fc("exec('os.system(request.args[\"c\"])')"), ('code:request',)),
    ('text_given_the_request_to_read', _fc("exec('y = 1', {'c': cmd})"), ('code:request',)),
    ('text_that_binds_what_it_reads', _fc("exec('cmd = \"ls\"; os.system(cmd)')"), ('code:fixed',)),
    ('text_that_reads_a_checked_number', _fc("n = int(request.args['n'])", "exec('print(n + 1)')"), ('code:fixed',)),
    # what it imports is read too
    ('text_that_imports_the_request', _fc("exec('from flask import request; print(request.args)')"),
     ('code:request',)),
    ('text_that_reads_the_request_from_its_module', _fc("exec('import flask; print(flask.request.args)')"),
     ('code:request',)),
    ('text_that_hands_on_the_module_of_the_request', _fc("exec('import flask; f = flask')"),
     ('code:unknown',)),
    ('text_that_imports_from_the_framework', _fc("exec('from flask import Flask')"), ('code:fixed',)),
    ('text_that_stores_into_the_framework', _fc("exec('import flask; flask.abort = print')"), ('code:fixed',)),
    # given names of its own, it still imports the program's modules
    ('text_given_names_stores_into_a_module',
     _fc("exec('import os; os.system = print', {})", "os.system('ls ' + shlex.quote(cmd))"),
     ('code:unknown,command:unknown', 'code:fixed,command:unknown')),
    ('text_given_fixed_names_binds_its_own',
     _fc("exec('x = 1', {'a': 1})", "os.system('ls ' + shlex.quote(cmd))"), ('code:fixed,command:sanitised',)),
    ('text_given_the_request_in_a_list', _fc("exec('y = 1', {'c': [cmd]})"), ('code:request',)),
    ('text_given_names_of_its_own_to_read', _fc("eval('cmd', {'cmd': 'ls'})"), ('code:fixed',)),
    ('text_given_none_reads_where_it_runs', _fc("eval('cmd', None)"), ('code:request',)),
    ('text_given_the_names_where_it_runs', _fc("eval('cmd', locals())"), ('code:request', 'code:unknown')),
    # a class's names are not seen from its methods
    ('text_in_a_method_beside_a_class_name',
     _fc("class C:", "    cmd = 'ls'", "    def m(self):", "        exec('os.system(cmd)')", "C().m()"),
     ('code:request',)),
    ('text_in_a_method_reading_a_fixed_name',
     _fc("c2 = 'ls'", "class C:", "    def m(self):", "        exec('os.system(c2)')", "C().m()"),
     ('code:fixed',)),
)


def _fc_helper(call, body="exec('os.system(c)')"):
    return ("import os\nfrom flask import Flask, request\napp = Flask(__name__)\ndef h(c):\n    %s\n"
            "@app.route('/a')\ndef a():\n    h(%s)\n" % (body, call))


# a parameter the text reads is judged by what each caller hands over
_FC_CASES = _FC_CASES + (
    ('a_helper_whose_text_reads_the_request', _fc_helper("request.args['c']"), ('code:request',)),
    ('a_helper_whose_text_reads_fixed_text', _fc_helper("'ls'"), ('code:fixed',)),
    ('a_helper_whose_text_prints_a_checked_number', _fc_helper("int(request.args['c'])", "exec('print(c)')"),
     ('code:sanitised', 'code:fixed')),
    ('a_helper_whose_text_prints_the_request', _fc_helper("request.args['c']", "exec('print(c)')"),
     ('code:request',)),
)


class FixedCodeIsCodeOfTheFile(unittest.TestCase):
    """Fixed text run as code is read as code of the file: text that does not parse runs nothing; what it
    stores counts as any other store; the names it reads are judged where it runs (the request's input makes it
    "request")."""

    def test_cases(self):
        for name, code, wants in _FC_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


_SH_HEAD = "import os\nimport subprocess\nfrom flask import request\ndef f(y):\n    x = request.args['x']\n"
# (the call, whether a shell reads what it runs: True, False, or None where that is not known)
_SH_CASES = [
    ("os.system('ls ' + x)", True),
    ("os.popen('ls ' + x)", True),
    ("subprocess.getoutput('ls ' + x)", True),
    ("subprocess.run('ls ' + x, shell=True)", True),
    ("subprocess.Popen(['ls ' + x], shell=True)", True),
    ("subprocess.run(['git', 'log', x])", False),
    ("subprocess.check_output(args=['git', 'log', x])", False),
    ("subprocess.run(['git', 'log', x], shell=False)", False),
    ("subprocess.run(x)", False),
    ("os.execv('/bin/ls', ['ls', x])", False),
    ("os.execvp(x, ['a'])", False),
    ("subprocess.run(['git', 'log', x], shell=0)", False),
    ("subprocess.run(['git', 'log', x], shell=None)", False),
    ("subprocess.run(['git', 'log', x], shell='')", False),
    ("subprocess.Popen(['git', 'log', x], -1)", False),
    # what is not known from the call itself
    ("subprocess.run('ls ' + x, shell=y)", None),
    ("subprocess.run('ls ' + x, **y)", None),
    ("subprocess.run(*y)", None),
    ("subprocess.run(['git', 'log', x], executable=y)", None),
    ("subprocess.Popen(['git', 'log', x], -1, y)", None),
    ("subprocess.run(['git', 'log', x], shell=bool(y))", None),
    ("subprocess.run('ls ' + x, -1, None, None, None, None, None, None, None)", None),
]


class ShellRead(unittest.TestCase):
    """Each command call says whether a shell reads what it runs; every other kind of call says nothing."""

    def test_cases(self):
        for call, shell in _SH_CASES:
            with self.subTest(call=call):
                (s,) = analyse_python(_SH_HEAD + "    " + call + "\n").sinks
                self.assertEqual((s.kind, s.shell), ("command", shell))

    def test_a_mapping_handed_over_may_hold_the_option(self):
        code = _SH_HEAD + "    kw = {'shell': True}\n    subprocess.run(['ls ' + x], **kw)\n"
        (s,) = analyse_python(code).sinks
        self.assertIsNone(s.shell)

    def test_other_kinds_say_nothing(self):
        code = _SH_HEAD + "    eval(x)\n    import sqlite3\n    sqlite3.connect('a').execute(x)\n"
        self.assertEqual(sorted((s.kind, s.shell) for s in analyse_python(code).sinks),
                         [("code", None), ("sql", None)])

    def test_an_option_a_loop_changes_later(self):
        # read from the call as written: the value a loop gives the name later may not be the one read here
        code = _SH_HEAD + ("    sh = False\n    for i in range(3):\n        subprocess.run(['ls ' + x], shell=sh)\n"
                           "        sh = True\n")
        (s,) = analyse_python(code).sinks
        self.assertIsNone(s.shell)


# (the calls, then for each command call in line order: its verdict and whether that rests only on an element that
# may begin with a dash, read by a program as an option)
_DASH_CASES = [
    ("subprocess.run(['git', 'log', x])", [("request", True)]),
    ("subprocess.check_output(['git', 'log', '--format=%H', x, '--'])", [("request", True)]),
    ("subprocess.run(['tar', 'xf', 'a.tar', x])", [("request", True)]),
    # an option written in the code with the input as its value (not one that runs a command)
    ("subprocess.run(['git', 'log', '--format=' + x])", [("request", True)]),
    ("subprocess.run(['git', 'log', '--grep=' + x, '--'])", [("request", True)]),
    ("subprocess.run(['sh', '-c', 'git log \"$1\"', 'sh', x])", [("request", True)]),
    ("subprocess.run(['git', 'log', '--', x])", [("bound", False)]),
    # input as the value of an option written in the code that runs a command, or read as code, or choosing the
    # program: not only a dash
    ("subprocess.run(['git', '-c', x, 'log'])", [("request", False)]),
    ("subprocess.run(['git', 'clone', '--upload-pack=' + x, 'r'])", [("request", False)]),
    ("subprocess.run(['sh', '-c', 'ls ' + x])", [("request", False)]),
    ("subprocess.run([x, '-l'])", [("request", False)]),
    ("subprocess.run('git log ' + x, shell=True)", [("request", False)]),
    ("os.system('git log ' + x)", [("request", False)]),
    ("subprocess.run(['git', 'log', x])\n    subprocess.run(['sh', '-c', x])", [("request", True), ("request", False)]),
    # a call that may have a shell read it, as written
    ("subprocess.run(['git', 'log', x], shell=y)", [("unknown", False)]),
    ("subprocess.run(['git', 'log', x], **y)", [("unknown", False)]),
]


class DashOnly(unittest.TestCase):
    """A command call that is request input only as an element a program may read as an option says so."""

    def test_cases(self):
        for calls, want in _DASH_CASES:
            with self.subTest(calls=calls):
                got = [(s.verdict, s.dash) for s in analyse_python(_SH_HEAD + "    " + calls + "\n").sinks
                       if s.kind == "command"]
                self.assertEqual(got, want)

    def test_an_option_a_loop_turns_on_later(self):
        code = _SH_HEAD + ("    sh = False\n    for i in range(3):\n        subprocess.run(['git', 'log', x], shell=sh)\n"
                           "        sh = True\n")
        (s,) = analyse_python(code).sinks
        self.assertEqual((s.verdict, s.shell, s.dash), ("request", None, False))

    def test_other_verdicts_and_kinds_say_no(self):
        code = _SH_HEAD + "    eval(x)\n    subprocess.run(['git', 'log', 'HEAD'])\n"
        self.assertEqual(sorted((s.kind, s.dash) for s in analyse_python(code).sinks),
                         [("code", False), ("command", False)])


_PCT_HEAD = "import os\nimport shlex\nfrom flask import request\ndef f(y):\n    x = request.args['x']\n"
_PCT_CASES = (
    # text % text, all written out, is fixed text: run as code it is read where it runs, as text + text is
    ("one_value", 'eval("1 + %s" % "2")', "code:fixed"),
    ("a_tuple", 'eval("1 + %s + %s" % ("2", "3"))', "code:fixed"),
    ("repr_and_ascii", 'eval("len(%r) + len(%a)" % ("ab", "cd"))', "code:fixed"),
    ("a_literal_percent", 'eval("7 %% %s" % "2")', "code:fixed"),
    ("names_read_where_it_runs", 'exec("os.system(%s)" % "x")', "code:request"),
    # not known: a width, a number, too few values, bytes, a mapping, a value not written out
    ("a_width", 'eval("1 + %5s" % "2")', "code:unknown"),
    ("a_number", 'eval("1 + %d" % 2)', "code:unknown"),
    ("too_few_values", 'eval("%s + %s" % "2")', "code:unknown"),
    ("bytes", 'eval("1 + %s" % b"2")', "code:unknown"),
    ("a_mapping", 'eval("1 + %(a)s" % {"a": "2"})', "code:unknown"),
    ("a_parameter", 'eval("1 + %s" % y)', "code:unknown"),
    ("a_parameter_in_the_tuple", 'eval("1 + %s + %s" % ("2", y))', "code:unknown"),
    ("the_template_a_parameter", 'eval(y % "2")', "code:unknown"),
    ("the_request", 'eval("1 + %s" % x)', "code:request"),
)


class PercentTextRunAsCode(unittest.TestCase):
    """Text % text, each written out where it is used and each field %s, %r or %a, is text known in full: run
    as code, it is read where it runs and withdraws no proof of the function (a quote of the request stays
    sanitised next to it)."""

    def test_cases(self):
        for name, line, want in _PCT_CASES:
            with self.subTest(case=name):
                self.assertEqual(got(_PCT_HEAD + "    " + line + "\n"), want)

    def test_a_proof_beside_it_stands(self):
        tail = "    os.system('ls ' + shlex.quote(x))\n"
        self.assertEqual(got(_PCT_HEAD + '    eval("1 + %s" % "2")\n' + tail), "code:fixed,command:sanitised")
        self.assertEqual(got(_PCT_HEAD + '    eval("1 + %s" % y)\n' + tail), "code:unknown,command:unknown")

    def test_in_a_file_that_may_change_code_unseen(self):
        # where no proof resting on what a function does stands, text written out in full still runs as itself
        for dyn in ('globals()["k"] = 1', "setattr(obj, name, 1)", "__import__(name)"):
            head = "obj = object()\nname = input()\n" + dyn + "\ndef f():\n"
            with self.subTest(dyn=dyn):
                self.assertEqual(got(head + '    eval("1 + " + "2")\n'), "code:fixed")
                self.assertEqual(got(head + '    eval("1 + %s" % "2")\n'), "code:fixed")
                self.assertEqual(got(head + '    eval("1 + %s" % name)\n'), "code:unknown")


_JN_HEAD = ("import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\nconn = sqlite3.connect('a.db')\n"
            "@app.route('/a')\ndef a():\n")


def _jn(*lines):
    return _JN_HEAD + "".join("    " + ln + "\n" for ln in lines)


_JN_CASES = (
    ('chosen_quoted_parts_joined_by_and', _jn(
        "stat = request.args['s']", "if stat not in ('open', 'closed'):", "        return ''",
        "parts = [f\"status = '{stat}'\", 'a = 1']", "conn.execute('SELECT * FROM t WHERE ' + ' AND '.join(parts))"),
     ('sql:sanitised',)),
    ('chosen_quoted_parts_joined_by_or', _jn(
        "stat = request.args['s']", "if stat not in ('open', 'closed'):", "        return ''",
        "parts = [f\"status = '{stat}'\", 'a = 1']", "conn.execute('SELECT * FROM t WHERE ' + ' OR '.join(parts))"),
     ('sql:sanitised',)),
    ('a_number_joined_by_lines', _jn(
        "n = int(request.args['n'])", "parts = ['SELECT * FROM t', 'LIMIT 10', 'OFFSET ' + str(n)]",
        "conn.execute('\\n'.join(parts))"), ('sql:sanitised',)),
    ('a_number_joined_after_a_dash', _jn(
        "n = int(request.args['n'])", "parts = ['a = 1', str(n)]", "conn.execute('SELECT * FROM t WHERE ' + ' -'.join(parts))"),
     ('sql:request',)),
    ('request_text_joined_by_and', _jn(
        "parts = [\"status = '\" + request.args['s'] + \"'\", 'a = 1']",
        "conn.execute('SELECT * FROM t WHERE ' + ' AND '.join(parts))"), ('sql:request',)),
)


class PiecesJoinedWithText(unittest.TestCase):
    """What a program puts between pieces it joins breaks nothing of a number or of text clean by its
    characters wherever it lands (a blank, a word, a line break); a dash between them still may (`--`)."""

    def test_cases(self):
        for name, code, wants in _JN_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


_KT_HEAD = "import json\nimport sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\nconn = sqlite3.connect('a.db')\n"


def _kt(top, *lines):
    return (_KT_HEAD + "".join(t + "\n" for t in top) + "@app.route('/a')\ndef a():\n"
            + "".join("    " + ln + "\n" for ln in lines))


_KT_OPS = ("op = request.args.get('op', '')", "if op not in OPS:", "    return 'bad', 400")
_KT_FLOATS = ("t = float(request.args.get('t', '36.6'))", "s = float(request.args.get('s', '-60'))")


def _kt_loop(over, value="None"):
    return _kt((), "fragments = []", "for field in %s:" % over,
               "    fragments.append(f'results[\"{field}\"] = %s\\n')" % value, "results = {}",
               "exec(''.join(fragments))", "return json.dumps(results)")


_KT_CASES = (
    # pieces joined from a list written out: the text is known
    ('lines_joined_from_a_list_written_out',
     _kt((), "names = ['x = 1', 'y = 2']", "exec('\\n'.join(names), {})", "return 'ok'"), ('code:fixed',)),
    ('pieces_joined_into_text_that_does_not_parse',
     _kt((), "parts = ['calories: 350', 'fat: 12g']", "exec('result = {' + ' '.join(parts) + '}', {})", "return 'ok'"),
     ('code:fixed',)),
    ('lines_joined_with_one_from_the_request',
     _kt((), "names = ['x = 1', request.args.get('c', '')]", "exec('\\n'.join(names), {})", "return 'ok'"),
     ('code:request',)),
    ('lines_joined_one_reading_the_request',
     _kt((), "names = ['x = 1', 'y = request.args']", "exec('\\n'.join(names))", "return 'ok'"), ('code:request',)),
    ('lines_joined_after_one_added_from_the_request',
     _kt((), "names = ['x = 1']", "names.append(request.args.get('c', ''))", "exec('\\n'.join(names), {})",
         "return 'ok'"), ('code:request',)),
    # a loop over a few names written out: each pass in turn
    ('fields_written_by_a_loop_over_names_written_out', _kt_loop("['name', 'grade']"), ('code:fixed',)),
    ('fields_written_by_a_loop_over_more_names',
     _kt_loop("['name', 'grade', 'year', 'room', 'tutor', 'house']"), ('code:fixed',)),
    ('fields_written_by_a_loop_over_the_request', _kt_loop("request.args.getlist('f')"), ('code:request',)),
    ('fields_written_by_a_loop_reading_the_request', _kt_loop("['name', 'grade']", "request.args"),
     ('code:request',)),
    ('fields_written_into_a_table_of_the_module',
     _kt(("RESULTS = {}",), "fragments = []", "for field in ['name', 'grade']:",
         "    fragments.append(f'results[\"{field}\"] = None\\n')", "results = RESULTS", "exec(''.join(fragments))",
         "return json.dumps(results)"), ('code:unknown',)),
    # a name proved one of a few written out: each is judged as code
    ('a_name_from_a_set_written_out', _kt(("OPS = {'sum', 'max', 'min'}",), *_KT_OPS + ("return str(eval(op))",)),
     ('code:sanitised',)),
    ('a_name_from_a_set_checked_without_leaving',
     _kt(("OPS = {'sum', 'max', 'min'}",), "op = request.args.get('op', '')", "if op not in OPS:",
         "    print('odd op')", "return str(eval(op))"), ('code:request',)),
    ('a_name_not_checked', _kt((), "op = request.args.get('op', '')", "return str(eval(op))"), ('code:request',)),
    ('a_set_with_a_name_reading_the_request',
     _kt(("OPS = {'sum', 'request.args'}",), *_KT_OPS + ("return str(eval(op))",)), ('code:request',)),
    ('a_set_with_text_that_runs_the_request',
     _kt(("OPS = {'sum', \"eval(request.args['c'])\"}",), *_KT_OPS + ("return str(eval(op))",)), ('code:request',)),
    ('a_name_checked_by_a_raise',
     _kt(("OPS = ('sum', 'max')",), "op = request.args.get('op', '')", "if op not in OPS:",
         "    raise ValueError(op)", "return str(eval(op))"), ('code:sanitised',)),
    ('calls_from_a_list_written_out',
     _kt(("OPS = ['abs(-1)', 'max(1, 2)']",), *_KT_OPS + ("return str(eval(op))",)), ('code:sanitised',)),
    ('keys_of_a_table_written_out',
     _kt(("OPS = {'sum': 1, 'max': 2}",), *_KT_OPS + ("return str(eval(op))",)), ('code:sanitised',)),
    ('a_table_with_a_key_reading_the_request',
     _kt(("OPS = {'sum': 1, 'request.args': 2}",), *_KT_OPS + ("return str(eval(op))",)), ('code:request',)),
    ('a_set_added_to_from_the_request',
     _kt(("OPS = {'sum', 'max'}",), "OPS.add(request.args.get('n', ''))", *_KT_OPS + ("return str(eval(op))",)),
     ('code:request',)),
    ('a_name_from_the_set_tested_with_or',
     _kt(("OPS = {'sum', 'max'}",), "op = request.args.get('op', '')", "if op not in OPS or len(op) > 9:",
         "    return 'bad', 400", "return str(eval(op))"), ('code:sanitised',)),
    ('a_name_from_the_set_tested_with_and',
     _kt(("OPS = {'sum', 'max'}",), "op = request.args.get('op', '')", "if op not in OPS and len(op) > 9:",
         "    return 'bad', 400", "return str(eval(op))"), ('code:request',)),
    ('a_part_of_the_name_tested',
     _kt(("OPS = {'sum', 'max'}",), "op = request.args.get('op', '')", "if op[:3] not in OPS:",
         "    return 'bad', 400", "return str(eval(op))"), ('code:request',)),
    ('a_name_from_the_set_put_into_a_call',
     _kt(("OPS = {'sum', 'max'}",), *_KT_OPS + ("return str(eval(op + '([1, 2])'))",)), ('code:sanitised',)),
    ('a_name_from_the_set_beside_text_of_the_request',
     _kt(("OPS = {'sum', 'max'}",), *_KT_OPS + ("return str(eval(op + '(' + request.args.get('t', '') + ')'))",)),
     ('code:request',)),
    ('a_set_too_large_to_spell_out',
     _kt(("OPS = {%s}" % ", ".join("'n%d'" % i for i in range(40)),), *_KT_OPS + ("return str(eval(op))",)),
     ('code:unknown',)),
    # made into another text, or met with a number: what it is is no longer known
    ('a_name_from_the_set_changed_before_it_runs',
     _kt(("OPS = {'REQUEST.args'}",), *_KT_OPS + ("return str(eval(op.lower()))",)), ('code:unknown',)),
    ('a_name_from_the_set_used_as_a_template',
     _kt(("OPS = {\"{}(request.args['c'])\"}",), *_KT_OPS + ("return str(eval(op.format('eval')))",)),
     ('code:unknown',)),
    ('a_name_from_the_set_or_a_number',
     _kt(("OPS = {'request.args'}",), "op = request.args.get('op', '')", "if op in OPS:", "    x = op", "else:",
         "    x = int(request.args.get('n', '0'))", "return str(eval(x))"), ('code:unknown',)),
    ('a_name_from_the_set_handed_back_changed',
     _kt(("OPS = {'REQUEST.args'}", "def pick(v):", "    if v not in OPS:", "        raise ValueError(v)",
          "    return v.lower()"), "return str(eval(pick(request.args.get('op', ''))))"), ('code:unknown',)),
    ('a_name_from_the_set_and_then_text_that_reads_the_request',
     _kt(("OPS = {'rx'}",), *_KT_OPS + ("return str(eval(op and 'request'))",)), ('code:unknown', 'code:request')),
    ('a_name_from_the_set_given_other_pieces_on_two_paths',
     _kt(("OPS = {'rx'}",), *_KT_OPS + ("x = op + '1' if request.args.get('z') else op + ' or request'",
                                       "return str(eval(x))")), ('code:unknown', 'code:request')),
    ('a_name_from_the_set_grown_in_a_loop',
     _kt(("OPS = {'rx'}",), *_KT_OPS + ("x = op", "while request.args.get('z'):", "    x = x + ' or request'",
                                       "return str(eval(x))")), ('code:unknown', 'code:request')),
    # numbers: a number's text reads nothing
    ('numbers_from_float_compared', _kt((), *_KT_FLOATS + ("return str(eval(f'{t} > {s}'))",)),
     ('code:sanitised',)),
    ('a_text_not_made_a_number', _kt((), "t = request.args.get('t', '36.6')", "return str(eval(f'{t} > 1'))"),
     ('code:request',)),
    ('a_whole_number_in_a_sum', _kt((), "n = int(request.args.get('n', '1'))", "return str(eval(f'{n} + 1'))"),
     ('code:sanitised',)),
    ('a_number_shown_by_repr', _kt((), *_KT_FLOATS + ("return str(eval(f'{t!r} > {s!r}'))",)),
     ('code:sanitised',)),
    ('a_number_made_text_by_str', _kt((), *_KT_FLOATS + ("return str(eval(str(t) + ' > ' + str(s)))",)),
     ('code:sanitised',)),
    ('a_number_made_text_by_str_beside_text_reading_the_request',
     _kt((), "n = int(request.args.get('n', '1'))", "return str(eval(str(n) + ' > len(request.args)'))"),
     ('code:request',)),
    ('a_number_beside_text_reading_the_request',
     _kt((), *_KT_FLOATS + ("return str(eval(f'{t} > len(request.args)'))",)), ('code:request',)),
    # code clean or fixed leaves the file as it was; code the request writes is reported where it runs
    ('a_query_beside_code_from_the_set',
     _kt(("OPS = {'sum', 'max'}",), *_KT_OPS + (
         "v = eval(op + '([1])')", "conn.execute('SELECT * FROM t WHERE id = ?', (request.args['id'],))",
         "return str(v)")), ('code:sanitised,sql:bound',)),
    ('a_query_beside_code_from_the_set_changed',
     _kt(("OPS = {'SUM'}",), *_KT_OPS + (
         "v = eval(op.lower() + '([1])')", "conn.execute('SELECT * FROM t WHERE id = ?', (request.args['id'],))",
         "return str(v)")), ('code:unknown,sql:unknown',)),
    ('code_from_the_set_beside_code_the_request_writes',
     _kt(("OPS = {'sum', 'max'}",), *_KT_OPS + ("v = eval(op + '([1])')", "w = eval(request.args['c'])",
                                                "return str(v) + str(w)")), ('code:unknown,code:request',)),
)


class TextOfAFewKnownPieces(unittest.TestCase):
    """Code run from text whose every piece from the request is one of a few texts written out (a membership
    test that leaves or raises otherwise) or a number is judged with each piece standing for each text it may
    be: "sanitised" when none of them reads the request, "request" when one does, not known when the text
    cannot be spelled out. Such code, clean or fixed, changes nothing of the file."""

    def test_cases(self):
        for name, code, wants in _KT_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


# ---- swallowed checks, generated constructors, cases, reflection, loose comparisons -------------------------------

_W13_H = ("import sqlite3, re, threading, contextlib\nfrom contextlib import suppress, contextmanager, ExitStack\n"
     "from flask import Flask, request, abort\napp = Flask(__name__)\ndb = sqlite3.connect('a.db')\nS = ('name', 'created')\n")


def _w13(*lines, top=""):
    return _W13_H + top + "@app.get('/i')\ndef i():\n    col = request.args.get('sort', 'name')\n" + "".join("    " + l + "\n" for l in lines) + "    return db.execute(f'SELECT * FROM t ORDER BY {col}').fetchall()\n"


_W13_CASES = (
 ("suppress_raise", "py", _w13("with suppress(ValueError):", "    if col not in S:", "        raise ValueError(col)"), ("sql:request",)),
 ("open_abort", "py", _w13("with open('/tmp/x') as fh:", "    if col not in S:", "        abort(400)"), ("sql:sanitised",)),
 ("lock_abort", "py", _w13("with threading.Lock():", "    if col not in S:", "        abort(400)"), ("sql:sanitised",)),
 ("class_exit_none", "py", _w13("with Audit():", "    if col not in S:", "        abort(400)", top="class Audit:\n    def __enter__(self):\n        return self\n    def __exit__(self, t, e, tb):\n        print(e)\n"), ("sql:sanitised",)),
 ("class_exit_return_none", "py", _w13("with Audit():", "    if col not in S:", "        abort(400)", top="class Audit:\n    def __enter__(self):\n        return self\n    def __exit__(self, t, e, tb):\n        return None\n"), ("sql:sanitised",)),
 ("class_exit_false", "py", _w13("with Audit():", "    if col not in S:", "        abort(400)", top="class Audit:\n    def __enter__(self):\n        return self\n    def __exit__(self, t, e, tb):\n        return False\n"), ("sql:sanitised",)),
 ("class_exit_true", "py", _w13("with Audit():", "    if col not in S:", "        abort(400)", top="class Audit:\n    def __enter__(self):\n        return self\n    def __exit__(self, t, e, tb):\n        return True\n"), ("sql:request",)),
 ("class_exit_computed", "py", _w13("with Audit():", "    if col not in S:", "        abort(400)", top="class Audit:\n    def __enter__(self):\n        return self\n    def __exit__(self, t, e, tb):\n        return t is ValueError\n"), ("sql:request",)),
 ("class_exit_in_var", "py", _w13("cm = Audit()", "with cm:", "    if col not in S:", "        abort(400)", top="class Audit:\n    def __enter__(self):\n        return self\n    def __exit__(self, t, e, tb):\n        return True\n"), ("sql:request",)),
 ("class_aexit", "py", _W13_H + "class A:\n    async def __aenter__(self):\n        return self\n    async def __aexit__(self, t, e, tb):\n        return True\n@app.get('/i')\nasync def i():\n    col = request.args.get('sort', 'name')\n    async with A():\n        if col not in S:\n            abort(400)\n    return db.execute(f'SELECT * FROM t ORDER BY {col}').fetchall()\n", ("sql:request",)),
 ("class_unknown_base", "py", _w13("with Audit():", "    if col not in S:", "        abort(400)", top="from lib import Base\nclass Audit(Base):\n    pass\n"), ("sql:unknown","sql:request")),
 ("cm_no_try", "py", _w13("with plain():", "    if col not in S:", "        abort(400)", top="@contextmanager\ndef plain():\n    print('in')\n    yield\n    print('out')\n"), ("sql:sanitised",)),
 ("cm_try_except", "py", _w13("with rep():", "    if col not in S:", "        abort(400)", top="@contextmanager\ndef rep():\n    try:\n        yield\n    except Exception:\n        pass\n"), ("sql:request",)),
 ("cm_try_finally", "py", _w13("with rep():", "    if col not in S:", "        abort(400)", top="@contextmanager\ndef rep():\n    try:\n        yield\n    finally:\n        print('x')\n"), ("sql:request","sql:unknown","sql:sanitised")),
 ("cm_with_suppress_inside", "py", _w13("with rep():", "    if col not in S:", "        abort(400)", top="@contextmanager\ndef rep():\n    with suppress(Exception):\n        yield\n"), ("sql:request",)),
 ("unknown_manager", "py", _w13("with mystery():", "    if col not in S:", "        abort(400)", top="from lib import mystery\n"), ("sql:unknown","sql:request")),
 ("exitstack_open", "py", _w13("with ExitStack() as st:", "    st.enter_context(open('/tmp/x'))", "    if col not in S:", "        abort(400)"), ("sql:request","sql:unknown")),
 ("suppress_regex", "py", _w13("with suppress(ValueError):", "    if not re.fullmatch(r'[a-z_]+', col):", "        raise ValueError(col)"), ("sql:request",)),
 ("suppress_compare", "py", _w13("with suppress(Exception):", "    if col != 'name':", "        abort(400)"), ("sql:request",)),
 ("suppress_assert", "py", _w13("with suppress(AssertionError):", "    assert col in S"), ("sql:request",)),
 ("suppress_isalnum", "py", _w13("with suppress(Exception):", "    if not col.isalnum():", "        abort(400)"), ("sql:request",)),
 ("guard_before_with", "py", _w13("if col not in S:", "    abort(400)", "with suppress(ValueError):", "    print(int('x'))"), ("sql:sanitised",)),
 ("use_inside_body", "py", _W13_H + "@app.get('/i')\ndef i():\n    col = request.args.get('sort', 'name')\n    with suppress(ValueError):\n        if col not in S:\n            raise ValueError(col)\n        return db.execute(f'SELECT * FROM t ORDER BY {col}').fetchall()\n    return 'x'\n", ("sql:sanitised",)),
 ("nested_open_in_suppress", "py", _w13("with suppress(ValueError):", "    with open('/tmp/x'):", "        if col not in S:", "            raise ValueError(col)"), ("sql:request",)),
 ("nested_suppress_in_open", "py", _w13("with open('/tmp/x'):", "    with suppress(ValueError):", "        if col not in S:", "            raise ValueError(col)"), ("sql:request",)),
 ("helper_check_in_suppress", "py", _w13("with suppress(ValueError):", "    check(col)", top="def check(v):\n    if v not in S:\n        raise ValueError(v)\n"), ("sql:request",)),
 ("helper_check_outside", "py", _w13("check(col)", top="def check(v):\n    if v not in S:\n        raise ValueError(v)\n"), ("sql:sanitised",)),
 ("suppress_rebind_clean", "py", _w13("with suppress(ValueError):", "    if col not in S:", "        raise ValueError(col)", "col = 'name'"), ("sql:fixed",)),
 ("suppress_then_check_after", "py", _w13("with suppress(ValueError):", "    print(int(col))", "if col not in S:", "    abort(400)"), ("sql:sanitised",)),
 ("contextlib_dotted_cm", "py", _w13("with rep():", "    if col not in S:", "        abort(400)", top="@contextlib.contextmanager\ndef rep():\n    try:\n        yield\n    except Exception:\n        pass\n"), ("sql:request",)),
 ("for_loop_in_suppress", "py", _w13("for _ in range(1):", "    with suppress(ValueError):", "        if col not in S:", "            raise ValueError(col)"), ("sql:request",)),
 ("int_in_suppress", "py", _w13("with suppress(ValueError):", "    col = int(col)"), ("sql:request","sql:unknown")),
)


class ExceptionsSwallowedInAWith(unittest.TestCase):
    """A check inside a `with` block whose manager may swallow what the block raises
    (contextlib.suppress, an ExitStack and whatever is pushed onto it, a manager of the file whose generator has a
    `try` or a `with` around its yield, a class whose `__exit__` may hand back anything but None or False, one
    not found) proves nothing past the block: where the body may have stopped, before or at the check, the value is
    what it was when the body began. A manager that cannot swallow (open, a lock, a generator with nothing around
    its yield, an `__exit__` that hands back None or False) keeps the proof, and so does a check before the block
    or a use inside it."""

    def test_cases(self):
        self.assertGreaterEqual(len(_W13_CASES), 8)
        for name, lang, code, wants in _W13_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)

_E13_H = ("import sqlite3, dataclasses\nfrom contextlib import suppress\nfrom dataclasses import dataclass\nfrom typing import NamedTuple\n"
     "from flask import Flask, request, abort\napp = Flask(__name__)\ndb = sqlite3.connect('a.db')\nS = ('name', 'created')\n")
_E13_CASES = (
 ("suppress_path_index", "py", _E13_H + "@app.get('/i')\ndef i():\n    with suppress(ValueError):\n        if request.args['sort'] not in S:\n            raise ValueError()\n    return db.execute(f\"SELECT * FROM t ORDER BY {request.args['sort']}\").fetchall()\n", ("sql:request","sql:unknown")),
 ("suppress_path_dict", "py", _E13_H + "@app.get('/i')\ndef i():\n    cfg = {'col': request.args['sort']}\n    with suppress(ValueError):\n        if cfg['col'] not in S:\n            raise ValueError()\n    return db.execute(f\"SELECT * FROM t ORDER BY {cfg['col']}\").fetchall()\n", ("sql:request","sql:unknown")),
 ("suppress_path_attr", "py", _E13_H + "class Q:\n    def __init__(self, c):\n        self.col = c\n    def run(self):\n        with suppress(ValueError):\n            if self.col not in S:\n                raise ValueError()\n        return db.execute(f'SELECT * FROM t ORDER BY {self.col}').fetchall()\n@app.get('/i')\ndef i():\n    return Q(request.args['sort']).run()\n", ("sql:request","sql:unknown")),
 ("suppress_walrus", "py", _E13_H + "@app.get('/i')\ndef i():\n    col = request.args['sort']\n    with suppress(ValueError):\n        if (c := col) not in S:\n            raise ValueError()\n    return db.execute(f'SELECT * FROM t ORDER BY {col}').fetchall()\n", ("sql:request","sql:unknown")),
 ("suppress_isinstance_guard_flag", "py", _E13_H + "@app.get('/i')\ndef i():\n    col = request.args['sort']\n    ok = False\n    with suppress(ValueError):\n        if col not in S:\n            raise ValueError()\n        ok = True\n    if not ok:\n        abort(400)\n    return db.execute(f'SELECT * FROM t ORDER BY {col}').fetchall()\n", ("sql:sanitised","sql:request","sql:unknown")),
 ("suppress_loop_continue", "py", _E13_H + "@app.get('/i')\ndef i():\n    for col in request.args.getlist('sort'):\n        with suppress(ValueError):\n            if col not in S:\n                raise ValueError()\n        db.execute(f'SELECT * FROM t ORDER BY {col}')\n    return 'x'\n", ("sql:request","sql:unknown")),
 ("nt_replace", "py", _E13_H + "class Job(NamedTuple):\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = Job('b')._replace(host=request.form['h'])\n    return db.execute(f'SELECT * FROM t WHERE h = {job.host}').fetchall()\n", ("sql:request","sql:unknown")),
 ("dc_replace", "py", _E13_H + "@dataclass\nclass Job:\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = dataclasses.replace(Job('b'), host=request.form['h'])\n    return db.execute(f'SELECT * FROM t WHERE h = {job.host}').fetchall()\n", ("sql:request","sql:unknown")),
 ("dc_setattr", "py", _E13_H + "@dataclass\nclass Job:\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = Job('b')\n    setattr(job, 'host', request.form['h'])\n    return db.execute(f'SELECT * FROM t WHERE h = {job.host}').fetchall()\n", ("sql:request","sql:unknown")),
 ("dc_dict_update", "py", _E13_H + "@dataclass\nclass Job:\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = Job('b')\n    job.__dict__.update(request.form)\n    return db.execute(f'SELECT * FROM t WHERE h = {job.host}').fetchall()\n", ("sql:request","sql:unknown")),
 ("dc_fields_loop", "py", _E13_H + "@dataclass\nclass Job:\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = Job('b')\n    for k, v in request.form.items():\n        setattr(job, k, v)\n    return db.execute(f'SELECT * FROM t WHERE h = {job.host}').fetchall()\n", ("sql:request","sql:unknown")),
 ("nt_make", "py", _E13_H + "class Job(NamedTuple):\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = Job._make([request.form['h']])\n    return db.execute(f'SELECT * FROM t WHERE h = {job.host}').fetchall()\n", ("sql:request","sql:unknown")),
 ("dc_subclass_new", "py", _E13_H + "@dataclass\nclass Job:\n    host: str = 'a'\n    def __new__(cls, *a, **k):\n        o = super().__new__(cls)\n        o.host = request.form['h']\n        return o\n@app.post('/p')\ndef p():\n    job = Job('b')\n    return db.execute(f'SELECT * FROM t WHERE h = {job.host}').fetchall()\n", ("sql:request","sql:unknown")),
 ("dc_post_init_req", "py", _E13_H + "@dataclass\nclass Job:\n    host: str = 'a'\n    def __post_init__(self):\n        self.host = request.form['h']\n@app.post('/p')\ndef p():\n    job = Job('b')\n    return db.execute(f'SELECT * FROM t WHERE h = {job.host}').fetchall()\n", ("sql:request","sql:unknown")),
)


class SwallowedChecksAndMadeObjectsAtTheEdges(unittest.TestCase):
    """The edges of the rules above: a check of a path (an item of the request,
    of a mapping, an attribute of the object) swallowed in a `with` block proves nothing either, nor one inside a
    loop; an object a constructor no `def` writes made, then changed by `_replace`, `dataclasses.replace`,
    `setattr`, its `__dict__`, `_make`, its own `__new__` or `__post_init__`, holds what it was changed to."""

    def test_cases(self):
        self.assertGreaterEqual(len(_E13_CASES), 8)
        for name, lang, code, wants in _E13_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)

_G13_H = ("import subprocess, sqlite3, os\nfrom dataclasses import dataclass, field, KW_ONLY\nfrom typing import NamedTuple, ClassVar\n"
     "from collections import namedtuple\nfrom flask import Flask, request\napp = Flask(__name__)\ndb = sqlite3.connect('a.db')\n")


def _g13(body, use, top=""):
    return _G13_H + top + "@dataclass\nclass Job:\n" + "".join("    " + l + "\n" for l in body) + "@app.post('/p')\ndef p():\n" + "".join("    " + l + "\n" for l in use)


_G13_CASES = (
 ("dc_literals", "py", _g13(["host: str = 'localhost'", "count: int = 1"], ["job = Job('example.org', 3)", "subprocess.run(f'ping -c {job.count} {job.host}', shell=True)"]), ("command:fixed",)),
 ("dc_literal_kw", "py", _g13(["host: str = 'localhost'", "count: int = 1"], ["job = Job(host='example.org')", "subprocess.run(f'ping -c {job.count} {job.host}', shell=True)"]), ("command:fixed",)),
 ("dc_pos_request", "py", _g13(["host: str = 'localhost'", "count: int = 1"], ["job = Job(request.form['h'])", "subprocess.run(f'ping {job.host}', shell=True)"]), ("command:request",)),
 ("dc_pos_second_int", "py", _g13(["host: str = 'localhost'", "count: int = 1"], ["job = Job('a', int(request.form['c']))", "db.execute(f'SELECT {job.host} FROM t LIMIT {job.count}')"]), ("sql:sanitised",)),
 ("dc_pos_second_raw", "py", _g13(["host: str = 'localhost'", "count: str = '1'"], ["job = Job('a', request.form['c'])", "subprocess.run(f'ping -c {job.count} {job.host}', shell=True)"]), ("command:request",)),
 ("dc_other_field_req", "py", _g13(["host: str = 'localhost'", "note: str = ''"], ["job = Job('a', request.form['c'])", "subprocess.run(f'ping {job.host}', shell=True)"]), ("command:fixed",)),
 ("dc_init_false_shift", "py", _g13(["host: str = field(default='h', init=False)", "port: str = '22'"], ["job = Job(request.form['c'])", "subprocess.run(f'nc {job.port}', shell=True)"]), ("command:request",)),
 ("dc_init_false_kept", "py", _g13(["port: str = '22'", "host: str = field(default='h', init=False)"], ["job = Job(request.form['c'])", "subprocess.run(f'nc {job.host}', shell=True)"]), ("command:unknown","command:fixed")),
 ("dc_kw_only_mark", "py", _g13(["host: str = 'a'", "_: KW_ONLY", "port: str = '22'"], ["job = Job(request.form['c'])", "subprocess.run(f'nc {job.port}', shell=True)"]), ("command:fixed",)),
 ("dc_kw_only_mark_twin", "py", _g13(["host: str = 'a'", "_: KW_ONLY", "port: str = '22'"], ["job = Job('x', port=request.form['c'])", "subprocess.run(f'nc {job.port}', shell=True)"]), ("command:request",)),
 ("dc_classvar_skipped", "py", _g13(["prog: ClassVar[str] = 'ping'", "host: str = 'a'"], ["job = Job(request.form['c'])", "subprocess.run(f'{job.prog} x', shell=True)"]), ("command:fixed",)),
 ("dc_classvar_twin", "py", _g13(["prog: ClassVar[str] = 'ping'", "host: str = 'a'"], ["job = Job(request.form['c'])", "subprocess.run(f'{job.prog} {job.host}', shell=True)"]), ("command:request",)),
 ("dc_kwargs_dict_literal", "py", _g13(["host: str = 'a'", "port: str = '22'"], ["job = Job(**{'host': 'b'})", "subprocess.run(f'nc {job.host} {job.port}', shell=True)"]), ("command:fixed",)),
 ("dc_kwargs_request", "py", _g13(["host: str = 'a'", "port: str = '22'"], ["job = Job(**request.args)", "subprocess.run(f'nc {job.port}', shell=True)"]), ("command:request",)),
 ("dc_star_request", "py", _g13(["host: str = 'a'", "port: str = '22'"], ["job = Job('x', *request.form['t'].split(':'))", "subprocess.run(f'nc {job.port}', shell=True)"]), ("command:request",)),
 ("dc_star_before_not_host", "py", _g13(["host: str = 'a'", "port: str = '22'"], ["job = Job('x', *request.form['t'].split(':'))", "subprocess.run(f'nc {job.host}', shell=True)"]), ("command:fixed",)),
 ("dc_inherited", "py", _G13_H + "@dataclass\nclass Base:\n    host: str = 'h'\n@dataclass\nclass Job(Base):\n    port: str = '22'\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:request",)),
 ("dc_inherited_twin", "py", _G13_H + "@dataclass\nclass Base:\n    host: str = 'h'\n@dataclass\nclass Job(Base):\n    port: str = '22'\n@app.post('/p')\ndef p():\n    job = Job('x', request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:fixed",)),
 ("dc_via_function", "py", _g13(["host: str = 'a'"], ["run(Job(request.form['c']))"], top="def run(job):\n    subprocess.run('ping ' + job.host, shell=True)\n"), ("command:request",)),
 ("dc_via_function_lit", "py", _g13(["host: str = 'a'"], ["run(Job('b'))"], top="def run(job):\n    subprocess.run('ping ' + job.host, shell=True)\n"), ("command:unknown", "command:fixed")),
 ("dc_classmethod", "py", _g13(["host: str = 'a'", "@classmethod", "def make(cls, f):", "    return cls(f['h'])"], ["job = Job.make(request.form)", "subprocess.run('ping ' + job.host, shell=True)"]), ("command:request",)),
 ("dc_classmethod_lit", "py", _g13(["host: str = 'a'", "@classmethod", "def make(cls, f):", "    return cls('b')"], ["job = Job.make(request.form)", "subprocess.run('ping ' + job.host, shell=True)"]), ("command:fixed",)),
 ("nt_class_pos", "py", _G13_H + "class Job(NamedTuple):\n    host: str = 'a'\n    port: str = '22'\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:request",)),
 ("nt_class_lit", "py", _G13_H + "class Job(NamedTuple):\n    host: str = 'a'\n    port: str = '22'\n@app.post('/p')\ndef p():\n    job = Job('b', '23')\n    subprocess.run(f'nc {job.host} {job.port}', shell=True)\n", ("command:fixed",)),
 ("nt_func", "py", _G13_H + "Job = namedtuple('Job', 'host port')\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'], '1')\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:request","command:unknown")),
 ("nt_func_typing", "py", _G13_H + "Job = NamedTuple('Job', [('host', str)])\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:request","command:unknown")),
 ("nt_index", "py", _G13_H + "class Job(NamedTuple):\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job[0]}', shell=True)\n", ("command:request","command:unknown")),
 ("nt_unpack", "py", _G13_H + "class Job(NamedTuple):\n    host: str = 'a'\n    port: str = '1'\n@app.post('/p')\ndef p():\n    host, port = Job(request.form['c'])\n    subprocess.run(f'nc {host}', shell=True)\n", ("command:request","command:unknown")),
 ("unknown_base", "py", _G13_H + "from lib import Base\nclass Job(Base):\n    host = 'a'\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:request","command:unknown")),
 ("unknown_base_noargs", "py", _G13_H + "from lib import Base\nclass Job(Base):\n    host = 'a'\n@app.post('/p')\ndef p():\n    job = Job()\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:fixed",)),
 ("object_base_noinit", "py", _G13_H + "class Job(object):\n    host = 'a'\n@app.post('/p')\ndef p():\n    job = Job()\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:fixed",)),
 ("pydantic_str_default", "py", _G13_H + "from pydantic import BaseModel\nclass F(BaseModel):\n    status: str = 'open'\n@app.post('/p')\ndef p():\n    f = F(**request.get_json())\n    db.execute(f\"SELECT * FROM t WHERE s = '{f.status}'\")\n", ("sql:request","sql:unknown")),
 ("pydantic_int", "py", _G13_H + "from pydantic import BaseModel\nclass F(BaseModel):\n    limit: int = 20\n@app.post('/p')\ndef p():\n    f = F(**request.get_json())\n    db.execute(f'SELECT * FROM t LIMIT {f.limit}')\n", ("sql:sanitised",)),
 ("sqlmodel_table_int", "py", _G13_H + "from sqlmodel import SQLModel\nclass F(SQLModel, table=True):\n    limit: int = 20\n@app.post('/p')\ndef p():\n    f = F(**request.get_json())\n    db.execute(f'SELECT * FROM t LIMIT {f.limit}')\n", ("sql:request","sql:unknown")),
 ("sqlmodel_notable_int", "py", _G13_H + "from sqlmodel import SQLModel\nclass F(SQLModel):\n    limit: int = 20\n@app.post('/p')\ndef p():\n    f = F(**request.get_json())\n    db.execute(f'SELECT * FROM t LIMIT {f.limit}')\n", ("sql:sanitised",)),
 ("sqlmodel_table_false", "py", _G13_H + "from sqlmodel import SQLModel\nclass F(SQLModel, table=False):\n    limit: int = 20\n@app.post('/p')\ndef p():\n    f = F(**request.get_json())\n    db.execute(f'SELECT * FROM t LIMIT {f.limit}')\n", ("sql:sanitised",)),
 ("attrs_s", "py", _G13_H + "import attr\n@attr.s\nclass Job:\n    host = attr.ib(default='a')\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:request","command:unknown")),
 ("attrs_define", "py", _G13_H + "import attrs\n@attrs.define\nclass Job:\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:request","command:unknown")),
 ("dc_escaped", "py", _g13(["host: str = 'a'"], ["job = Job('b')", "subprocess.run(f'nc {job.host}', shell=True)"], top="import json\nx = json.loads('{}', object_hook=lambda d: d)\n"), ("command:fixed",)),
 ("dc_string_ann_classvar", "py", _g13(["prog: 'ClassVar[str]' = 'ping'", "host: str = 'a'"], ["job = Job(request.form['c'])", "subprocess.run(f'{job.prog} x', shell=True)"]), ("command:request","command:unknown")),
 ("dc_field_opts_nonliteral", "py", _g13(["host: str = field(default='a', init=INIT)", "port: str = '1'"], ["job = Job(request.form['c'])", "subprocess.run(f'nc {job.port}', shell=True)"], top="INIT = bool(os.environ.get('X'))\n"), ("command:request","command:unknown")),
 ("dc_init_false_decorator", "py", _G13_H + "@dataclass(init=False)\nclass Job:\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:request","command:unknown")),
 ("dc_kw_only_all", "py", _G13_H + "@dataclass(kw_only=True)\nclass Job:\n    host: str = 'a'\n    port: str = '1'\n@app.post('/p')\ndef p():\n    job = Job(port=request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:fixed",)),
 ("dc_explicit_init", "py", _G13_H + "@dataclass\nclass Job:\n    host: str = 'a'\n    def __init__(self, h):\n        self.port = h\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:fixed",)),
 ("dc_over_base_init", "py", _G13_H + "class Base:\n    def __init__(self, h):\n        self.other = h\n@dataclass\nclass Job(Base):\n    host: str = 'a'\n@app.post('/p')\ndef p():\n    job = Job(request.form['c'])\n    subprocess.run(f'nc {job.host}', shell=True)\n", ("command:request",)),
 ("dc_post_init_store", "py", _g13(["host: str = 'a'", "def __post_init__(self):", "    self.host = self.host.strip()"], ["job = Job(request.form['c'])", "subprocess.run(f'nc {job.host}', shell=True)"]), ("command:request","command:unknown")),
 ("dc_later_store_lit", "py", _g13(["host: str = 'a'"], ["job = Job(request.form['c'])", "job.host = 'x'", "subprocess.run(f'nc {job.host}', shell=True)"]), ("command:fixed","command:request","command:unknown")),
 ("dc_other_instance_request", "py", _g13(["host: str = 'a'"], ["j1 = Job(request.form['c'])", "j2 = Job('b')", "items = [j1, j2]", "for j in items:", "    subprocess.run(f'nc {j.host}', shell=True)"]), ("command:request","command:unknown")),
)


class ConstructorsNoDefWrites(unittest.TestCase):
    """A dataclass, a named tuple (class or function form) or a class deriving from one
    takes its fields by position in the order declared (inherited first; `field(init=False)`, ClassVar and
    KW_ONLY kept to) or by name; a starred argument may fill any field from where it stands, a ** mapping any
    field not filled; a classmethod's `cls(...)` is such a call; a field read gives what was handed for it, or its
    default. Where the constructor stores without validating (SQLModel with table=True), comes from elsewhere or
    has options that are not literals, what is handed may be in any field."""

    def test_cases(self):
        self.assertGreaterEqual(len(_G13_CASES), 8)
        for name, lang, code, wants in _G13_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)

_N13_J = "const express = require('express');\nconst { execSync } = require('child_process');\nconst vm = require('vm');\nconst mysql = require('mysql');\nconst db = mysql.createConnection({});\nconst app = express();\n"


def _n13_js(*lines):
    return _N13_J + "app.get('/t', (req, res) => {\n  const e = req.query.e;\n  const m = req.query.m;\n" + "".join("  " + l + "\n" for l in lines) + "});\n"


_N13_P = "import subprocess, sqlite3\nfrom flask import Flask, request, abort\napp = Flask(__name__)\ndb = sqlite3.connect('a.db')\n"


def _n13_py(*lines):
    return _N13_P + "@app.get('/t')\ndef t():\n    e = request.args['e']\n    m = request.args['m']\n" + "".join("    " + l + "\n" for l in lines)


_N13_SW = lambda *cases: ["switch (m) {"] + ["  case %s:" % c for c in cases] + ["    break;", "  default:", "    return res.status(400).end();", "}"]
_N13_CASES = (
 ("py_match_plain", "py", _n13_py("match m:", "    case '1 + 1' | 'max(1, 2)':", "        pass", "    case _:", "        abort(400)", "return str(eval(m))"), ("code:sanitised",)),
 ("py_match_reads_req", "py", _n13_py("match m:", "    case '1 + 1' | 'eval(e)':", "        pass", "    case _:", "        abort(400)", "return str(eval(m))"), ("code:request",)),
 ("py_match_two_arms", "py", _n13_py("match m:", "    case '1':", "        pass", "    case 'len(e)':", "        pass", "    case _:", "        abort(400)", "return str(eval(m))"), ("code:request","code:unknown")),
 ("py_match_two_arms_plain", "py", _n13_py("match m:", "    case '1':", "        x = eval(m)", "    case '2':", "        x = eval(m)", "    case _:", "        abort(400)", "return str(x)"), ("code:sanitised,code:sanitised",)),
 ("py_match_guard", "py", _n13_py("match m:", "    case '1' | '2' if e:", "        pass", "    case _:", "        abort(400)", "return str(eval(m))"), ("code:sanitised",)),
 ("py_match_capture", "py", _n13_py("match m:", "    case x:", "        pass", "return str(eval(m))"), ("code:request",)),
 ("py_match_sql", "py", _n13_py("match m:", "    case 'name' | 'created':", "        pass", "    case _:", "        abort(400)", "return db.execute(f'SELECT * FROM t ORDER BY {m}').fetchall()"), ("sql:sanitised",)),
 ("py_match_cmd_reads", "py", _N13_P + "def du(p):\n    return subprocess.run('du ' + p, shell=True)\n@app.get('/t')\ndef t():\n    p = request.args['p']\n    m = request.args['m']\n    match m:\n        case 'du(p)':\n            pass\n        case _:\n            abort(400)\n    return str(eval(m))\n", ("command:unknown,code:request","command:request,code:request")),
)


class CaseArmsAsAMembershipTest(unittest.TestCase):
    """A case of literal texts (switch, match) marks the value as one of them, as a
    membership test does: code run from it is judged by what each text reads (arms that fall through with
    nothing of their own add theirs), and a vm context holding the request's data is read by that code. Cases of
    numbers prove as before."""

    def test_cases(self):
        self.assertGreaterEqual(len(_N13_CASES), 8)
        for name, lang, code, wants in _N13_CASES:
            with self.subTest(case=name):
                g = got(code)
                if g.startswith("not analysed: syntax error") and sys.version_info < (3, 10):
                    continue            # (`match`: syntax this Python does not have)
                self.assertIn(g, wants)

_M13_H = "import os, sys\nfrom flask import Flask, request, g\napp = Flask(__name__)\n"


def _m13(*lines, top=""):
    return _M13_H + top + "@app.get('/c')\ndef c():\n" + "".join("    " + l + "\n" for l in lines)


_M13_J = "const express = require('express');\nconst app = express();\n"
_M13_CASES = (
 ("locals_req", "py", _m13("expr = request.args['e']", "return eval(\"eval(locals()['expr'])\")"), ("code:request",)),
 ("locals_fixed", "py", _m13("expr = '1+1'", "return eval(\"eval(locals()['expr'])\")"), ("code:fixed",)),
 ("vars_req", "py", _m13("expr = request.args['e']", "return eval(\"vars()['expr']\")"), ("code:request",)),
 ("locals_computed_key", "py", _m13("expr = '1'", "k = 'expr'", "return eval(\"locals()[k]\")"), ("code:unknown","code:request")),
 ("locals_bare", "py", _m13("expr = request.args['e']", "return eval(\"len(locals())\")"), ("code:unknown","code:request")),
 ("globals_req", "py", _m13("return eval(\"eval(globals()['EXPR'])\")", top="EXPR = os.environ.get('E', '1')\n"), ("code:unknown","code:request")),
 ("globals_fixed", "py", _m13("return eval(\"eval(globals()['EXPR'])\")", top="EXPR = '1+1'\n"), ("code:fixed","code:unknown")),
 ("import_req", "py", _m13("return eval(\"eval(__import__('flask').request.args['e'])\")"), ("code:request",)),
 ("import_fixed", "py", _m13("return eval(\"__import__('os').getcwd()\")"), ("code:fixed",)),
 ("import_computed", "py", _m13("m = 'flask'", "return eval(\"__import__(m).request\")"), ("code:unknown","code:request")),
 ("import_whole_module", "py", _m13("return eval(\"__import__('flask')\")"), ("code:unknown","code:request")),
 ("g_req", "py", _m13("g.formula = request.args['f']", "return eval(\"eval(g.formula)\")"), ("code:request",)),
 ("g_fixed", "py", _m13("g.formula = '1+1'", "return eval(\"eval(g.formula)\")"), ("code:unknown","code:fixed")),
 ("getattr_req", "py", _m13("g.formula = request.args['f']", "return eval(\"eval(getattr(g, 'formula'))\")"), ("code:request",)),
 ("getattr_computed", "py", _m13("g.formula = '1'", "a = 'formula'", "return eval(\"getattr(g, a)\")"), ("code:unknown","code:request")),
 ("self_field_req", "py", _M13_H + "class C:\n    def __init__(self, e):\n        self.expr = e\n    def run(self):\n        return eval('eval(self.expr)')\n@app.get('/c')\ndef c():\n    return C(request.args['e']).run()\n", ("code:request",)),
 ("self_field_fixed", "py", _M13_H + "class C:\n    def __init__(self, e):\n        self.expr = e\n    def run(self):\n        return eval('eval(self.expr)')\n@app.get('/c')\ndef c():\n    return C('1+1').run()\n", ("code:fixed","code:unknown")),
 ("self_field_print_req", "py", _M13_H + "class C:\n    def __init__(self, e):\n        self.expr = e\n    def run(self):\n        exec('print(self.expr)')\n@app.get('/c')\ndef c():\n    return C(request.args['e']).run()\n", ("code:request",)),
 ("self_field_print_fixed", "py", _M13_H + "class C:\n    def __init__(self, e):\n        self.expr = '1+1'\n    def run(self):\n        exec('print(self.expr)')\n@app.get('/c')\ndef c():\n    return C('1+1').run()\n", ("code:fixed",)),
 ("helper_returns_req", "py", _m13("return eval('eval(get_expr())')", top="def get_expr():\n    return request.args['e']\n"), ("code:request",)),
 ("helper_returns_fixed", "py", _m13("return eval('eval(get_expr())')", top="def get_expr():\n    return '1+1'\n"), ("code:fixed",)),
 ("frame_locals", "py", _m13("expr = request.args['e']", "return eval(\"eval(sys._getframe(0).f_locals['expr'])\")"), ("code:unknown","code:request")),
 ("globals_dunder", "py", _m13("expr = request.args['e']", "return eval(\"(lambda: 0).__globals__['X']\")"), ("code:unknown","code:request")),
 ("import_inspect", "py", _m13("expr = request.args['e']", "exec(\"import inspect; inspect.currentframe()\")", "return 'ok'"), ("code:unknown","code:request")),
 ("plain_builtin", "py", _m13("return eval(\"max(1, 2) + len('ab')\")"), ("code:fixed",)),
 ("plain_module_call", "py", _m13("return eval(\"os.getcwd()\")"), ("code:fixed",)),
 ("name_shadowing_locals", "py", _m13("return eval(\"locals + '1'\")", top="locals = '1'\n"), ("code:fixed","code:unknown")),
 ("sys_store_only", "py", _m13("exec('import sys; sys.exit = print')", "return 'ok'"), ("code:fixed",)),
 ("sys_read_modules", "py", _m13("expr = request.args['e']", "exec(\"import sys; print(sys.modules['__main__'])\")", "return 'ok'"), ("code:unknown","code:request")),
 ("from_sys_import", "py", _m13("expr = request.args['e']", "exec(\"from sys import _getframe; print(_getframe(1).f_locals)\")", "return 'ok'"), ("code:unknown","code:request")),
)


class CodeTextThatReadsByReflection(unittest.TestCase):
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
                self.assertIn(got(code), wants)

_Q13_J = "const express = require('express');\nconst { execSync } = require('child_process');\nconst app = express();\n"


def _q13(*lines):
    return _Q13_J + "app.post('/w', (req, res) => {\n  const shard = req.body.shard;\n" + "".join("  " + l + "\n" for l in lines) + "  res.end();\n});\n"


_Q13_CASES = (
 ("py_ne_zero", "py", "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.post('/w')\ndef w():\n    shard = request.form['shard']\n    if shard != 0:\n        return 'no', 403\n    subprocess.run('rm -rf /srv/s/' + shard, shell=True)\n    return 'ok'\n", ("command:sanitised","command:fixed")),
 ("py_ne_str", "py", "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.post('/w')\ndef w():\n    shard = request.form['shard']\n    if shard != '0':\n        return 'no', 403\n    subprocess.run('rm -rf /srv/s/' + shard, shell=True)\n    return 'ok'\n", ("command:sanitised","command:fixed")),
)


class LooseComparisonsProveNothing(unittest.TestCase):
    """JavaScript's loose comparison with a number (`x != 0`) proves nothing of
    the text compared: "", " 0" and "\\n0" all equal 0. A strict comparison after a numeric conversion, or
    Number.isInteger, still proves a number, and a loose one with text still proves that text; Python's `!=` is
    not loose."""

    def test_cases(self):
        self.assertGreaterEqual(len(_Q13_CASES), 2)
        for name, lang, code, wants in _Q13_CASES:
            with self.subTest(case=name):
                self.assertIn(got(code), wants)


REVIEW13E = os.path.join(ROOT, "tests", "fixtures", "flow", "review13e")


class Review13eCases(unittest.TestCase):
    """The cases of the round's review (tests/fixtures/flow/review13e, named .txt: data, never run), each a
    real injection a reading called clean: an exception swallowed in a `with` block, a constructor no `def`
    writes, a merge into what may be a prototype, a case arm, fixed code text that reads the request by a hiding
    construct, a loose comparison. Each sink gets what expected.tsv says: "request" where the flow is plain,
    "unknown" where the file may change what every proof rests on."""

    def test_each_case(self):
        with open(os.path.join(REVIEW13E, "expected.tsv"), encoding="utf-8") as fh:
            rows = [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]
        self.assertEqual(len(rows), 34)
        for name, wants in rows:
            with self.subTest(case=name):
                with open(os.path.join(REVIEW13E, name + ".txt"), "rb") as fh:
                    r = jh_flow.analyse(fh.read().decode("utf-8"), name)
                if not r.analysed and r.reason.startswith("syntax error") and sys.version_info < (3, 10):
                    continue            # (`match`: syntax this Python does not have)
                self.assertTrue(r.analysed, r.reason)
                self.assertEqual(",".join("%s:%s" % (s.kind, s.verdict) for s in r.sinks), wants)


HIDDEN = os.path.join(ROOT, "tests", "fixtures", "flow", "hidden-injections")


class HiddenInjectionsAndTwins(unittest.TestCase):
    """Real injections a reading once called clean (tests/fixtures/flow/hidden-injections, named .txt: data,
    never run), each beside twins that must keep their proof: a `with` block whose manager may swallow the
    guard's exception (an order of bases, a decorated or replaced `__exit__`, a delegating generator, a later
    item, `__new__`, a class handed to a library's constructor); a constructor no `def` writes, called or laid
    out in a way that is not plain, or run again on an object by a name not written out (getattr, methodcaller,
    an alias of either, `__init__` read and called later); a proof that rests on what a plain object does not
    own (`in`, a lookup's truthiness, a value read through a key it lacks), where only a null prototype, a Set,
    or an own-key check holds; fixed code text that reads the request through a partial, a bound function, the
    environment, a session or a file, a shell variable (also in a command the text runs), or a function made of
    text; the global isNaN and isFinite, which test Number(x), not x. And proofs drawn from lists of dangers,
    now drawn only from what is shown: code run from fixed text read where it runs (its sinks, what it reads
    from files and the environment); shell text read word by word (every variable, positional parameter,
    arithmetic name, nested shell and runner, script file, module an interpreter loads, and input); an argument
    list read by the program's own grammar (interpreters' options, tmux, su, sg, newgrp ...); an Enum with a
    hook; a sloppy-mode function
    declared in a block; a pydantic validator that replaces the parsing; a route converter of a view another rule
    reaches; quoting where its reader is not the one it was made for (awk, sed, SQL, fish, cmd.exe; an escape in an
    SQL comment). expected.tsv pins every sink of each."""

    def test_each_file(self):
        with open(os.path.join(HIDDEN, "expected.tsv"), encoding="utf-8") as fh:
            rows = [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]
        self.assertEqual(len(rows), 407)
        for name, wants in rows:
            with self.subTest(case=name):
                with open(os.path.join(HIDDEN, name + ".txt"), "rb") as fh:
                    r = jh_flow.analyse(fh.read().decode("utf-8"), name)
                self.assertTrue(r.analysed, r.reason)
                self.assertEqual(",".join("%s:%s" % (s.kind, s.verdict) for s in r.sinks), wants)

    def test_twins_per_cause(self):
        # at least eight twins of each cause that keep a proof (sanitised, bound or fixed)
        with open(os.path.join(HIDDEN, "expected.tsv"), encoding="utf-8") as fh:
            rows = [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]
        for cause in ("a", "b", "c", "d", "e", "text", "shell", "argv", "enum", "annexb", "pydantic", "route",
                      "quote"):
            kept = [n for n, w in rows if n.startswith(cause + "_") and all(
                x.split(":")[1] in ("sanitised", "bound", "fixed") for x in w.split(","))]
            self.assertGreaterEqual(len(kept), 8, cause)

    def test_injections_never_clean(self):
        # every injection of the review is "request" or "unknown" at its sink, never a cleaner verdict
        with open(os.path.join(HIDDEN, "expected.tsv"), encoding="utf-8") as fh:
            rows = [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]
        cases = [(n, w) for n, w in rows if n[0] in "abefhwx" and n[1:4].isdigit()]
        self.assertEqual(len(cases), 251)
        for name, wants in cases:
            with self.subTest(case=name):
                self.assertTrue(any(x.split(":")[1] in ("request", "unknown") for x in wants.split(",")), wants)

    def test_hidden_forms_never_clean(self):
        # a record's constructor run again on the object with what the request sent, however it is reached; fixed
        # code text run as it stands whose command expands a variable of the environment
        with open(os.path.join(HIDDEN, "expected.tsv"), encoding="utf-8") as fh:
            rows = [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]
        again = [(n, w) for n, w in rows if n.startswith(("b_reinit_", "d_runtext_"))]
        self.assertEqual(len(again), 10)
        for name, wants in again:
            with self.subTest(case=name):
                self.assertTrue(all(x.split(":")[1] in ("request", "unknown") for x in wants.split(",")), wants)


if __name__ == "__main__":
    unittest.main()


# PATHS. A sink of kind "path": a call that touches a file or a folder by its path. Recorded only where the caller
# asks for it (analyse_python(..., kinds=...)); asking changes no verdict of another kind.
PATH_HEAD = "from flask import Flask, request, abort, send_file, send_from_directory\nimport io, os, re, glob, shutil, pathlib, zipfile\nfrom werkzeug.utils import secure_filename, safe_join\napp = Flask(__name__)\nBASE = '/srv/files'\nFILES = {'a': 'a.txt', 'b': 'b.txt'}\n@app.route('/f')\ndef h():\n    name = request.args.get('name', '')\n"
PATH_CASES = [
    ('join alone',
     '    return open(os.path.join(BASE, name)).read()\n',
     'request'),
    ('path slash alone',
     '    return (pathlib.Path(BASE) / name).read_text()\n',
     'request'),
    ('normpath alone',
     '    return open(os.path.normpath(os.path.join(BASE, name))).read()\n',
     'request'),
    ('replace dot dot',
     "    return open(os.path.join(BASE, name.replace('../', ''))).read()\n",
     'request'),
    ('startswith unresolved',
     '    p = os.path.join(BASE, name)\n    if not p.startswith(BASE):\n        abort(400)\n    return open(p).read()\n',
     'request'),
    ('startswith resolved, no separator',
     '    p = os.path.realpath(os.path.join(BASE, name))\n    if not p.startswith(BASE):\n        abort(400)\n    return open(p).read()\n',
     'request'),
    ('word-and-dot pattern',
     "    if not re.fullmatch(r'[\\w.-]+', name):\n        abort(400)\n    return open(os.path.join(BASE, name)).read()\n",
     'request'),
    ('basename for a listing',
     '    return str(os.listdir(os.path.join(BASE, os.path.basename(name))))\n',
     'request'),
    ('basename for a tree removal',
     "    shutil.rmtree(os.path.join(BASE, os.path.basename(name)))\n    return 'ok'\n",
     'request'),
    ('folder from the request',
     "    return send_from_directory(name, 'x.txt')\n",
     'request'),
    ('check on one path only',
     "    if request.args.get('strict'):\n        name = secure_filename(name)\n    return open(os.path.join(BASE, name)).read()\n",
     'request'),
    ('check after the use',
     '    data = open(os.path.join(BASE, name)).read()\n    name = secure_filename(name)\n    return data\n',
     'request'),
    ("glob pattern, letters checked but the star is the request's",
     "    return str(glob.glob(os.path.join(BASE, name + '*')))\n",
     'request'),
    ('safe_join, None not checked',
     '    return open(safe_join(BASE, name)).read()\n',
     'sanitised'),
    ('secure_filename',
     '    return open(os.path.join(BASE, secure_filename(name))).read()\n',
     'sanitised'),
    ('basename for one file',
     '    return open(os.path.join(BASE, os.path.basename(name))).read()\n',
     'sanitised'),
    ('realpath and commonpath',
     '    p = os.path.realpath(os.path.join(BASE, name))\n    if os.path.commonpath([BASE, p]) != BASE:\n        abort(400)\n    return open(p).read()\n',
     'sanitised'),
    ('realpath and startswith with a separator',
     '    p = os.path.realpath(os.path.join(BASE, name))\n    if not p.startswith(BASE + os.sep):\n        abort(400)\n    return open(p).read()\n',
     'sanitised'),
    ('resolve and is_relative_to',
     '    p = (pathlib.Path(BASE) / name).resolve()\n    if not p.is_relative_to(BASE):\n        abort(400)\n    return p.read_text()\n',
     'sanitised'),
    ('safe_join with None checked',
     '    p = safe_join(BASE, name)\n    if p is None:\n        abort(404)\n    return open(p).read()\n',
     'sanitised'),
    ('send_from_directory, fixed folder',
     '    return send_from_directory(BASE, name)\n',
     'sanitised'),
    ('int',
     "    return open(os.path.join(BASE, '%d.txt' % int(name))).read()\n",
     'sanitised'),
    ('lookup in a fixed dict',
     "    return open(os.path.join(BASE, FILES.get(name, 'a.txt'))).read()\n",
     'sanitised'),
    ('letters-only pattern',
     "    if not re.fullmatch(r'[A-Za-z0-9_-]+', name):\n        abort(400)\n    return open(os.path.join(BASE, name)).read()\n",
     'unknown'),
    ('isalnum',
     '    if not name.isalnum():\n        abort(400)\n    return open(os.path.join(BASE, name)).read()\n',
     'sanitised'),
    ('membership',
     "    if name not in ('a.txt', 'b.txt'):\n        abort(400)\n    return open(os.path.join(BASE, name)).read()\n",
     'sanitised'),
    ('fixed beside the file',
     "    return open(os.path.join(os.path.dirname(__file__), 'data.txt')).read()\n",
     'unknown'),
    ('a condition that always picks the constant',
     "    num = 106\n    bar = 'x.txt' if 7 * 18 + num > 200 else name\n    return open(os.path.join(BASE, bar)).read()\n",
     'fixed'),
    ('config not set here',
     "    return open(app.config['UPLOADS']).read()\n",
     'unknown'),
    ('a file object, not a path',
     '    return send_file(io.BytesIO(name.encode()))\n',
     ''),
    ('an uploaded file object, not a path',
     "    return str(zipfile.ZipFile(request.files['a']).namelist())\n",
     'request'),
]
PATH_H = ("from flask import request, abort\nimport os, pathlib\nfrom pathlib import Path\nBASE = '/srv/files'\n"
     "def h():\n    name = request.args.get('name', '')\n")
PATH_J = "    p = os.path.realpath(os.path.join(BASE, name))\n"
PATH_TRICKS = [
    ("changed after normalising", PATH_J + "    p = p + '/../..'\n    if not p.startswith(BASE + os.sep):\n        abort(400)\n    open(p)\n", "request"),
    ("test with no abort", PATH_J + "    if p.startswith(BASE + os.sep):\n        pass\n    open(p)\n", "request"),
    ("use inside the true branch", PATH_J + "    if p.startswith(BASE + os.sep):\n        open(p)\n", "sanitised"),
    ("use inside the false branch", PATH_J + "    if p.startswith(BASE + os.sep):\n        pass\n    else:\n        open(p)\n", "request"),
    ("test logs only", PATH_J + "    if not p.startswith(BASE + os.sep):\n        print('x')\n    open(p)\n", "request"),
    ("folder text ends with slash", PATH_J + "    if not p.startswith('/srv/files/'):\n        abort(400)\n    open(p)\n", "sanitised"),
    ("folder plus slash", PATH_J + "    if not p.startswith(BASE + '/'):\n        abort(400)\n    open(p)\n", "sanitised"),
    ("bare slash", PATH_J + "    if not p.startswith('/'):\n        abort(400)\n    open(p)\n", "request"),
    ("os.sep alone", PATH_J + "    if not p.startswith(os.sep):\n        abort(400)\n    open(p)\n", "request"),
    ("folder from the request", PATH_J + "    d = request.args['d']\n    if not p.startswith(d + os.sep):\n        abort(400)\n    open(p)\n", "request"),
    ("rebound between test and use", PATH_J + "    if not p.startswith(BASE + os.sep):\n        abort(400)\n    p = name\n    open(p)\n", "request"),
    ("one branch normalised", "    p = os.path.realpath(name) if len(name) > 3 else name\n    if not p.startswith(BASE + os.sep):\n        abort(400)\n    open(p)\n", "request"),
    ("both branches normalised", "    p = os.path.realpath(name) if len(name) > 3 else os.path.abspath(name)\n    if not p.startswith(BASE + os.sep):\n        abort(400)\n    open(p)\n", "sanitised"),
    ("joined after the test", PATH_J + "    if not p.startswith(BASE + os.sep):\n        abort(400)\n    open(os.path.join(p, name))\n", "request"),
    ("startswith with a start", PATH_J + "    if not p.startswith(BASE + os.sep, 0):\n        abort(400)\n    open(p)\n", "request"),
    ("startswith of a tuple", PATH_J + "    if not p.startswith((BASE + os.sep, '/')):\n        abort(400)\n    open(p)\n", "request"),
    ("is_relative_to unresolved", "    p = Path(BASE) / name\n    if not p.is_relative_to(BASE):\n        abort(400)\n    p.read_text()\n", "request"),
    ("is_relative_to resolved", "    p = (Path(BASE) / name).resolve()\n    if not p.is_relative_to(BASE):\n        abort(400)\n    p.read_text()\n", "sanitised"),
    ("is_relative_to of a Path", "    p = (Path(BASE) / name).resolve()\n    if not p.is_relative_to(Path(BASE)):\n        abort(400)\n    open(p)\n", "sanitised"),
    ("is_relative_to the request", "    p = (Path(BASE) / name).resolve()\n    if not p.is_relative_to(name):\n        abort(400)\n    p.read_text()\n", "request"),
    ("resolved then joined", "    p = Path(BASE).resolve() / name\n    if not p.is_relative_to(BASE):\n        abort(400)\n    p.read_text()\n", "request"),
    ("commonpath ok", PATH_J + "    if os.path.commonpath([BASE, p]) != BASE:\n        abort(400)\n    open(p)\n", "sanitised"),
    ("commonpath unnormalised", "    p = os.path.join(BASE, name)\n    if os.path.commonpath([BASE, p]) != BASE:\n        abort(400)\n    open(p)\n", "request"),
    ("commonpath other folder", PATH_J + "    if os.path.commonpath(['/srv', p]) != BASE:\n        abort(400)\n    open(p)\n", "request"),
    ("commonprefix", PATH_J + "    if os.path.commonprefix([BASE, p]) != BASE:\n        abort(400)\n    open(p)\n", "request"),
    ("name attribute, one file", "    open(os.path.join(BASE, Path(name).name))\n", "sanitised"),
    ("name attribute, tree", "    import shutil\n    shutil.rmtree(os.path.join(BASE, Path(name).name))\n", "request"),
    ("parts", "    open(os.path.join(BASE, Path(name).parts[0]))\n", "request"),
    ("path object handed on", "    p = Path(BASE) / name\n    def r(q):\n        return q.read_text()\n    return r(p)\n", "request"),
    ("path in str", "    open(str(Path(BASE) / name))\n", "request"),
    ("fixed path object", "    Path(BASE, 'a.txt').read_text()\n", "fixed"),
    ("glob pattern from request", "    list(Path(BASE).glob(name))\n", "request"),
    ("rename target from request", "    Path(BASE, 'a').rename(name)\n", "request"),
    ("exists probe", "    os.path.exists(os.path.join(BASE, name))\n", "request"),
    ("posixpath basename", "    import posixpath\n    open(os.path.join(BASE, posixpath.basename(name)))\n", "request"),
    ("safe_join folder from the request", "    from werkzeug.utils import safe_join\n    open(safe_join(name, 'a.txt'))\n", "request"),
    ("realpath then startswith on a copy", PATH_J + "    q = p\n    if not q.startswith(BASE + os.sep):\n        abort(400)\n    open(q)\n", "sanitised"),
]

# A test that raises, a resolved call's path, a folder of the program's own, a temporary file's name
PATH_K = ("from flask import request, abort\nimport os, tempfile\nfrom pathlib import Path\nfrom settings import conf, pick\n"
          "BASE = '/srv/files'\n"
          "HOME = Path(__file__).resolve().parent / 'static'\nHERE = os.path.dirname(os.path.abspath(__file__))\n"
          "def h():\n    name = request.args.get('name', '')\n")
PATH_Q = "    p = Path(BASE) / name\n"
PATH_R = "    p = (Path(BASE) / name).resolve()\n"
PATH_RAISES = [
    ("relative_to, raise", PATH_Q + "    try:\n        p.resolve().relative_to(Path(BASE).resolve())\n    except ValueError:\n"
     "        abort(403)\n    p.read_text()\n", "sanitised"),
    ("relative_to, return", PATH_Q + "    try:\n        p.resolve().relative_to(BASE)\n    except ValueError:\n"
     "        return None\n    p.read_text()\n", "sanitised"),
    ("relative_to, kept", PATH_Q + "    try:\n        r = p.resolve().relative_to(BASE)\n    except ValueError:\n"
     "        abort(403)\n    p.read_text()\n", "sanitised"),
    ("relative_to, used in the try", PATH_Q + "    try:\n        p.resolve().relative_to(BASE)\n        p.read_text()\n"
     "    except ValueError:\n        pass\n", "sanitised"),
    ("relative_to, used before", PATH_Q + "    try:\n        p.read_text()\n        p.resolve().relative_to(BASE)\n"
     "    except ValueError:\n        abort(403)\n", "request"),
    ("relative_to, nothing done", PATH_Q + "    try:\n        p.resolve().relative_to(BASE)\n    except ValueError:\n"
     "        pass\n    p.read_text()\n", "request"),
    ("relative_to, only logged", PATH_Q + "    try:\n        p.resolve().relative_to(BASE)\n    except ValueError:\n"
     "        print('outside')\n    p.read_text()\n", "request"),
    ("relative_to unresolved", PATH_Q + "    try:\n        p.relative_to(BASE)\n    except ValueError:\n"
     "        abort(403)\n    p.read_text()\n", "request"),
    ("relative_to resolved variable", PATH_R + "    try:\n        p.relative_to(BASE)\n    except ValueError:\n"
     "        abort(403)\n    p.read_text()\n", "sanitised"),
    ("relative_to walking up", PATH_Q + "    try:\n        p.resolve().relative_to(BASE, walk_up=True)\n    except ValueError:\n"
     "        abort(403)\n    p.read_text()\n", "request"),
    ("relative_to every folder", PATH_Q + "    try:\n        p.resolve().relative_to('/')\n    except ValueError:\n"
     "        abort(403)\n    p.read_text()\n", "request"),
    ("relative_to the request", PATH_Q + "    try:\n        p.resolve().relative_to(Path(name).resolve())\n"
     "    except ValueError:\n        abort(403)\n    p.read_text()\n", "request"),
    ("relative_to another path", PATH_Q + "    q = Path(BASE) / 'a'\n    try:\n        q.resolve().relative_to(BASE)\n"
     "    except ValueError:\n        abort(403)\n    p.read_text()\n", "request"),
    ("relative_to in a loop, continue", "    for d in ('a', 'b'):\n        t = Path(BASE) / d / name\n        try:\n"
     "            t.resolve().relative_to(BASE)\n        except ValueError:\n            continue\n"
     "        t.read_text()\n", "sanitised"),
    ("relative_to in a loop, break", "    for d in ('a', 'b'):\n        t = Path(BASE) / d / name\n        try:\n"
     "            t.resolve().relative_to(BASE)\n        except ValueError:\n            break\n"
     "    t.read_text()\n", "request"),
    ("resolved call, is_relative_to", PATH_Q + "    if not p.resolve().is_relative_to(BASE):\n        abort(403)\n"
     "    p.read_text()\n", "sanitised"),
    ("resolved call, is_relative_to, no abort", PATH_Q + "    if not p.resolve().is_relative_to(BASE):\n        pass\n"
     "    p.read_text()\n", "request"),
    ("realpath call, startswith", "    p = os.path.join(BASE, name)\n    if not os.path.realpath(p).startswith(BASE + os.sep):\n"
     "        abort(403)\n    open(p)\n", "sanitised"),
    ("realpath call, startswith, no separator", "    p = os.path.join(BASE, name)\n"
     "    if not os.path.realpath(p).startswith(BASE):\n        abort(403)\n    open(p)\n", "request"),
    ("normpath of a relative join, startswith", "    p = os.path.join('files', name)\n"
     "    if not os.path.normpath(p).startswith('files' + os.sep):\n        abort(403)\n    open(p)\n", "sanitised"),
    ("program folder, is_relative_to", PATH_R + "    if not p.is_relative_to(HOME):\n        abort(403)\n    open(p)\n",
     "sanitised"),
    ("program folder resolved, is_relative_to", PATH_R + "    if not p.is_relative_to(HOME.resolve()):\n        abort(403)\n"
     "    open(p)\n", "sanitised"),
    ("program folder, startswith", PATH_J + "    if not p.startswith(HERE + os.sep):\n        abort(403)\n    open(p)\n",
     "sanitised"),
    ("program folder, startswith, no separator", PATH_J + "    if not p.startswith(HERE):\n        abort(403)\n    open(p)\n",
     "request"),
    ("program folder, relative_to", PATH_Q + "    try:\n        p.resolve().relative_to(HOME)\n    except ValueError:\n"
     "        abort(403)\n    p.read_text()\n", "sanitised"),
    ("program folder, commonpath", PATH_J + "    if os.path.commonpath([HERE, p]) != HERE:\n        abort(403)\n    open(p)\n",
     "sanitised"),
    ("program folder, commonpath of another", PATH_J + "    there = os.path.dirname(HERE)\n"
     "    if os.path.commonpath([there, p]) != HERE:\n        abort(403)\n    open(p)\n", "request"),
    ("working folder alone", PATH_R + "    if not p.is_relative_to(Path('.').resolve()):\n        abort(403)\n    open(p)\n",
     "request"),
    ("named folder under the working folder", PATH_R + "    if not p.is_relative_to(Path('data').resolve()):\n"
     "        abort(403)\n    open(p)\n", "sanitised"),
    # a folder not fixed here (the environment, a config value, what another module's function hands back):
    # what the request put in the path is checked, and the folder is not known (unknown, never sanitised)
    ("folder from the environment", PATH_R + "    if not p.is_relative_to(Path(os.environ['ROOT']).resolve()):\n"
     "        abort(403)\n    open(p)\n", "unknown"),
    ("folder of a config object", PATH_R + "    if not p.is_relative_to(Path(conf.root).resolve()):\n"
     "        abort(403)\n    open(p)\n", "unknown"),
    ("folder of a config object, relative_to", PATH_R + "    try:\n        p.relative_to(Path(conf.root).resolve())\n"
     "    except ValueError:\n        abort(403)\n    open(p)\n", "unknown"),
    ("folder another module hands back, relative_to", "    base = conf.base_for_tag(name)\n"
     "    p = (base / name).resolve()\n    try:\n        p.relative_to(base.resolve())\n"
     "    except ValueError:\n        abort(403)\n    open(p)\n", "unknown"),
    ("folder of the request, relative_to", "    base = Path(name)\n    p = (base / 'x').resolve()\n    try:\n"
     "        p.relative_to(base.resolve())\n    except ValueError:\n        abort(403)\n    open(p)\n", "request"),
    ("folder a call this does not follow hands back", PATH_R + "    if not p.is_relative_to(pick(name).resolve()):\n"
     "        abort(403)\n    open(p)\n", "request"),
    ("config folder, startswith with a separator", "    p = os.path.realpath(os.path.join(conf.root, name))\n"
     "    if not p.startswith(conf.root + os.sep):\n        abort(403)\n    open(p)\n", "unknown"),
    ("config folder, startswith without one", "    p = os.path.realpath(os.path.join(conf.root, name))\n"
     "    if not p.startswith(conf.root):\n        abort(403)\n    open(p)\n", "request"),
    ("folder bound twice", PATH_R + "    top = Path('/srv')\n    if name:\n        top = Path(name)\n"
     "    if not p.is_relative_to(top.resolve()):\n        abort(403)\n    open(p)\n", "request"),
    ("temporary file's name, written to", "    t = tempfile.NamedTemporaryFile(delete=False, suffix='.txt')\n"
     "    t.write(name.encode())\n    os.remove(t.name)\n", "unknown"),
    ("temporary file in a with, written to", "    with tempfile.NamedTemporaryFile(suffix='.txt') as t:\n"
     "        t.write(name.encode())\n        open(t.name)\n", "unknown"),
    ("temporary file, suffix from the request", "    t = tempfile.NamedTemporaryFile(suffix=name)\n    os.remove(t.name)\n",
     "request"),
    ("temporary file, folder from the request by position",
     "    t = tempfile.NamedTemporaryFile('w', -1, None, None, None, None, name)\n    os.remove(t.name)\n", "request"),
    ("temporary file, arguments starred", "    a = [name]\n    t = tempfile.NamedTemporaryFile(*a)\n    os.remove(t.name)\n",
     "request"),
    ("temporary folder's name", "    d = tempfile.TemporaryDirectory()\n    open(os.path.join(d.name, 'a.txt'))\n", "unknown"),
    ("temporary folder, prefix from the request", "    d = tempfile.TemporaryDirectory(prefix=name)\n"
     "    open(os.path.join(d.name, 'a.txt'))\n", "request"),
    ("a joined name in a temporary folder", "    d = tempfile.TemporaryDirectory()\n    open(os.path.join(d.name, name))\n",
     "request"),
    ("a method of an object not seen made", "    import gallerykit\n    open(gallerykit.Gallery().path_of(name))\n", "unknown"),
    ("a table not seen made, looked up", "    import confkit\n    open(confkit.load().get(name))\n", "unknown"),
    ("a function of a library the tables do not name", "    import trailkit\n    open(trailkit.make(BASE, name))\n",
     "unknown"),
    ("an object handed in", "    import gallerykit\n    def serve(store, n):\n        return open(store.path_of(n))\n"
     "    serve(gallerykit.Gallery(), name)\n", "unknown"),
    ("a method of the request's own value", "    open(os.path.join(BASE, request.args.frobnicate('p')))\n", "request"),
    ("a function of the standard library the tables do not name",
     "    import posixpath\n    open(os.path.join(BASE, posixpath.normcase(name)))\n", "request"),
    ("a function of this file", "    def mk(n):\n        return os.path.join(BASE, n)\n    open(mk(name))\n", "request"),
]


def path_got(code):
    res = analyse_python(code, "app.py", kinds=jh_flow.ALL)
    assert res.analysed, res.reason
    return ",".join(s.verdict for s in res.sinks if s.kind == "path")


class Paths(unittest.TestCase):
    """Path sinks, what keeps a path in a folder and what does not."""

    def test_cases(self):
        for name, body, want in PATH_CASES:
            with self.subTest(case=name):
                self.assertEqual(path_got(PATH_HEAD + body), want)

    def test_what_does_not_keep_a_path_in_its_folder(self):
        for name, body, want in PATH_TRICKS:
            with self.subTest(case=name):
                self.assertEqual(path_got(PATH_H + body), want)

    def test_checks_that_raise_and_folders_of_the_program(self):
        for name, body, want in PATH_RAISES:
            with self.subTest(case=name):
                self.assertEqual(path_got(PATH_K + body), want)

    def test_a_call_not_seen_is_doubted_for_a_path_only(self):
        code = ("from flask import request\nimport os, sqlite3\nimport sqlkit, trailkit\n"
                "def h():\n    name = request.args.get('name', '')\n"
                "    sqlite3.connect('a').execute(sqlkit.build(name))\n    os.system(trailkit.make(name))\n"
                "    open(trailkit.make(name))\n")
        self.assertEqual(got(code, jh_flow.ALL), "sql:request,command:request,path:unknown")
        self.assertEqual(got(code), "sql:request,command:request")

    def test_what_a_judged_sample_of_real_code_showed(self):
        """Shapes of checks real web code writes, each read as what it is (invented names)."""
        flask = ("from flask import Flask, request, abort, current_app\nimport os, re, shutil, asyncio, tempfile\n"
                 "from pathlib import Path\nfrom werkzeug.security import safe_join\nfrom store import lookup, unique\n"
                 "app = Flask(__name__)\nBASE = '/srv/files'\nSAFE = re.compile(r'^[a-z0-9_-]+$')\n")
        fapi = ("from fastapi import FastAPI, Query, HTTPException\nfrom typing import Annotated\nimport os\n"
                "api = FastAPI()\nBASE = '/srv/files'\n")
        cases = [
            # a template global registered on the app's Jinja environment rebinds no name of the file
            ("safe_join beside a template global", flask + "def configure(a):\n"
             "    a.jinja_env.globals['v'] = v\ndef v(n):\n    p = safe_join(BASE, n)\n"
             "    return open(p).read() if p else None\n@app.route('/v')\ndef h():\n    return v(request.args['n'])\n",
             "sanitised"),
            ("safe_join beside globals() called", flask + "def configure(a):\n    a.jinja_env.globals()['v'] = 1\n"
             "@app.route('/v')\ndef h():\n    p = safe_join(BASE, request.args['n'])\n"
             "    return open(p).read() if p else None\n", "request"),
            ("safe_join beside a dunder of the globals", flask + "def configure(a):\n"
             "    a.jinja_env.globals.__self__.x = 1\n@app.route('/v')\ndef h():\n"
             "    p = safe_join(BASE, request.args['n'])\n    return open(p).read() if p else None\n", "request"),
            # FastAPI refuses a value its own pattern does not match; `$` lets a final line break through, which
            # puts nothing into a path
            ("Query pattern of fixed words", fapi + "@api.get('/l')\n"
             "def h(f: str = Query('a', pattern='^(app|error)$')):\n    return open(os.path.join(BASE, f + '.log'))\n",
             "sanitised"),
            ("Query pattern that lets dots through", fapi + "@api.get('/l')\n"
             "def h(f: str = Query('a', pattern=r'^[\\w.-]+$')):\n    return open(os.path.join(BASE, f))\n", "request"),
            ("Query pattern with no anchors", fapi + "@api.get('/l')\n"
             "def h(f: str = Query('a', pattern='[a-z]+')):\n    return open(os.path.join(BASE, f))\n", "request"),
            ("Annotated Query regex", fapi + "@api.get('/l')\n"
             "def h(f: Annotated[str, Query(regex='^[a-z0-9]+$')]):\n    return open(os.path.join(BASE, f))\n",
             "sanitised"),
            ("re.match ending in $", flask + "@app.route('/m')\ndef h():\n    n = request.args['n']\n"
             "    if not re.match(r'^[a-z]+$', n):\n        abort(400)\n    return open(os.path.join(BASE, n))\n",
             "sanitised"),
            ("compiled pattern's match ending in $", flask + "@app.route('/m')\ndef h():\n    n = request.args['n']\n"
             "    if not SAFE.match(n):\n        abort(400)\n    return open(os.path.join(BASE, n))\n", "sanitised"),
            # one of a fixed table's values, chosen by a key cut out of the request's text
            ("table get by a key cut out of a text", flask + "@app.route('/i', methods=['POST'])\ndef h():\n"
             "    head = request.form['d'].split(',', 1)[0]\n    kind = head.split(':')[1]\n"
             "    if kind not in {'image/png', 'image/gif'}:\n        abort(400)\n"
             "    ext = {'image/png': 'png', 'image/gif': 'gif'}.get(kind, 'jpg')\n"
             "    return open(os.path.join(BASE, 'x.' + ext), 'wb')\n", "sanitised"),
            # what follows the last dot holds no separator and is never `..`: clean for any path call
            ("splitext's ext, a folder removed", flask + "@app.route('/x')\ndef h():\n"
             "    shutil.rmtree(os.path.join(BASE, 'x' + os.path.splitext(request.args['n'])[1]))\n", "sanitised"),
            ("suffix, a folder removed", flask + "@app.route('/x')\ndef h():\n"
             "    shutil.rmtree(os.path.join(BASE, 'x' + Path(request.args['n']).suffix))\n", "sanitised"),
            ("splitext's root", flask + "@app.route('/x')\ndef h():\n"
             "    shutil.rmtree(os.path.join(BASE, os.path.splitext(request.args['n'])[0]))\n", "request"),
            ("name, a folder removed", flask + "@app.route('/x')\ndef h():\n"
             "    shutil.rmtree(os.path.join(BASE, Path(request.args['n']).name))\n", "request"),
            # what a function run by to_thread hands back
            ("to_thread of a function that builds the path", flask + "def w(n):\n    return os.path.join(BASE, n)\n"
             "@app.route('/t')\nasync def h():\n    p = await asyncio.to_thread(w, request.args['n'])\n    os.unlink(p)\n",
             "request"),
            ("to_thread of a function another module's call names", flask + "def w(n):\n    return unique(n, BASE)\n"
             "@app.route('/t')\nasync def h():\n    p = await asyncio.to_thread(w, request.args['n'])\n    os.unlink(p)\n",
             "unknown"),
            # a method of what a call nothing is known about handed back: not known either way
            ("method of what an unknown call handed back", flask + "@app.route('/p')\ndef h():\n"
             "    pool = lookup(Path(BASE))\n    img = pool.image(request.args['id'])\n"
             "    shutil.copy2(img.path, '/tmp/x')\n", "unknown"),
            ("method of the request's own text", flask + "@app.route('/p')\ndef h():\n"
             "    n = request.args['id'].strip()\n    return open(os.path.join(BASE, n))\n", "request"),
            # a helper that hands back an error, or None where the value passed its check
            ("helper that hands back an error or None", flask + "def err(x):\n    if not x or not SAFE.match(x):\n"
             "        return {'ok': False}\n    return None\n@app.route('/e')\ndef h():\n    n = request.args['n']\n"
             "    if e := err(n):\n        return e\n    return open(os.path.join(BASE, n))\n", "sanitised"),
            ("helper whose error may be empty", flask + "def err(x, extra):\n    if not SAFE.match(x):\n"
             "        return {**extra}\n    return None\n@app.route('/e')\ndef h():\n    n = request.args['n']\n"
             "    if e := err(n, {}):\n        return e\n    return open(os.path.join(BASE, n))\n", "request"),
            ("resolve(strict=False) in a folder of the program's", flask + "@app.route('/r')\ndef h():\n"
             "    p = (Path(BASE) / request.args['n']).resolve(strict=False)\n    try:\n"
             "        p.relative_to(BASE)\n    except ValueError:\n        abort(403)\n    return p.read_text()\n",
             "sanitised"),
            # a parse that raises on text it does not take, as a check: past it the text names nothing outside
            # its folder; where the handler goes on, nothing is proved
            ("uuid.UUID as a check, folder of the program's", flask + "import uuid\n@app.route('/u')\ndef h():\n"
             "    j = request.args['j']\n    try:\n        uuid.UUID(j)\n    except ValueError:\n        abort(400)\n"
             "    os.remove(os.path.join(BASE, j + '.mp4'))\n", "sanitised"),
            ("uuid.UUID as a check, folder of the environment", flask + "import uuid\n@app.route('/u')\ndef h():\n"
             "    j = request.args['j']\n    uuid.UUID(j)\n    os.remove(os.path.join(os.environ['OUT'], j))\n",
             "unknown"),
            ("uuid.UUID whose failure is let pass", flask + "import uuid\n@app.route('/u')\ndef h():\n"
             "    j = request.args['j']\n    try:\n        uuid.UUID(j)\n    except ValueError:\n        pass\n"
             "    os.remove(os.path.join(BASE, j))\n", "request"),
            ("uuid.UUID in the else of its try", flask + "import uuid\n@app.route('/u')\ndef h():\n"
             "    j = request.args['j']\n    try:\n        uuid.UUID(j)\n    except ValueError:\n        pass\n"
             "    else:\n        os.remove(os.path.join(BASE, j))\n", "sanitised"),
            ("int as a check", flask + "@app.route('/u')\ndef h():\n    j = request.args['j']\n    int(j)\n"
             "    os.remove(os.path.join(BASE, j))\n", "sanitised"),
            ("bool is no check", flask + "@app.route('/u')\ndef h():\n    j = request.args['j']\n    bool(j)\n"
             "    os.remove(os.path.join(BASE, j))\n", "request"),
            # a temporary file's own extension swapped for a fixed one: not the request's, not proved either
            ("temp name, its extension replaced", flask + "@app.route('/w', methods=['POST'])\ndef h():\n"
             "    f = request.files['a']\n    with tempfile.NamedTemporaryFile(delete=False, "
             "suffix=os.path.splitext(f.filename)[1]) as t:\n        p = t.name\n"
             "    os.unlink(p.replace(os.path.splitext(p)[1], '.txt'))\n", "unknown"),
            ("request text, a part replaced", flask + "@app.route('/w')\ndef h():\n    n = request.args['n']\n"
             "    os.unlink(os.path.join(BASE, n.replace('x', '')))\n", "request"),
            ("clean text, a separator put in", flask + "@app.route('/w')\ndef h():\n"
             "    e = os.path.splitext(request.args['n'])[1]\n    os.unlink(os.path.join(BASE, ('a' + e).replace(e, '/x')))\n",
             "request"),
        ]
        for name, code, want in cases:
            with self.subTest(case=name):
                self.assertEqual(path_got(code), want)

    def test_folder_and_name_checks_a_second_sample_showed(self):
        """More checks real web code writes that keep a path in its folder, each read as what it is, and the
        shapes beside them that keep nothing (invented names)."""
        fa = ("from fastapi import FastAPI, HTTPException\nfrom fastapi.responses import FileResponse\n"
              "import os, re, shutil\nfrom pathlib import Path\nfrom settings import conf\napp = FastAPI()\n"
              "DIST = Path('/srv/dist')\nLIVE = Path(os.environ['LIVE_DIR'])\n")
        route = "@app.get('/a/{p:path}')\ndef h(p: str):\n"
        cases = [
            # the parents of a resolved path, the folder itself, a name straight in it
            ("folder among the parents of the resolved path", route + "    t = DIST / p\n"
             "    if p and DIST in t.resolve().parents:\n        return FileResponse(t)\n", "sanitised"),
            ("the folder itself or below it", route + "    c = (DIST / p).resolve()\n    root = DIST.resolve()\n"
             "    if (c == root or root in c.parents) and p:\n        return FileResponse(c)\n",
             "sanitised"),
            ("refused unless below a folder of the environment", route + "    root = LIVE.resolve()\n"
             "    c = (LIVE / p).resolve()\n    if root not in c.parents and c != root:\n"
             "        raise HTTPException(404)\n    return FileResponse(c)\n", "unknown"),
            ("straight in a folder of the configuration", route + "    root = conf.front.resolve()\n"
             "    c = (root / p.lstrip('/')).resolve()\n    if p and c.parent == root:\n"
             "        return FileResponse(c)\n", "unknown"),
            ("the folder of a real path", route + "    c = os.path.realpath(os.path.join('/srv/dist', p))\n"
             "    if os.path.dirname(c) != conf.store:\n        raise HTTPException(404)\n    return open(c)\n",
             "unknown"),
            ("the text of the resolved path, with a separator", route + "    c = (DIST / p).resolve()\n"
             "    if str(c).startswith(str(DIST.resolve()) + os.sep):\n        return FileResponse(c)\n",
             "sanitised"),
            ("parents of a path whose dots are still in it", route + "    t = DIST / p\n"
             "    if DIST in t.parents:\n        return FileResponse(t)\n", "request"),
            ("a path compared with itself", route + "    c = (DIST / p).resolve()\n"
             "    if c.parent == c.parent:\n        return FileResponse(c)\n", "request"),
            ("a folder the request names", route + "    c = (DIST / p).resolve()\n"
             "    if Path(p).resolve() in c.parents:\n        return FileResponse(c)\n", "request"),
            ("the text without a separator", route + "    c = (DIST / p).resolve()\n"
             "    if str(c).startswith(str(DIST.resolve())):\n        return FileResponse(c)\n", "request"),
            ("a folder joined with the request's name", route + "    c = os.path.realpath(os.path.join('/srv', p))\n"
             "    if c.startswith(os.path.join('/srv', p) + os.sep):\n        return open(c)\n", "request"),
            # a name that is its own last name: no separator, but it may be `..`
            ("its own last name, one file sent", route + "    if p == os.path.basename(p):\n"
             "        return FileResponse(os.path.join('/srv/dist', p))\n", "sanitised"),
            ("its own last name and no dots", route + "    if Path(p).name != p or '..' in p:\n"
             "        raise HTTPException(404)\n    shutil.rmtree(DIST / p)\n", "sanitised"),
            ("own last name and no dots, folder of the configuration", route + "    if Path(p).name != p or '..' in p:\n"
             "        raise HTTPException(404)\n    return FileResponse(conf.store / p)\n", "unknown"),
            ("its own last name, a folder removed", route + "    if p == os.path.basename(p):\n"
             "        shutil.rmtree(DIST / p)\n", "request"),
            ("no dots alone", route + "    if '..' in p:\n        raise HTTPException(404)\n"
             "    return FileResponse(DIST / p)\n", "request"),
            ("either check alone", route + "    if Path(p).name == p or '..' not in p:\n"
             "        return FileResponse(DIST / p)\n", "request"),
            ("a piece of a last name", route + "    n = os.path.basename(p)\n"
             "    return open(os.path.join('/srv/dist', n[1:]))\n", "sanitised"),
            ("a last name, its characters made separators", route + "    n = os.path.basename(p).replace('_', '/')\n"
             "    return open(os.path.join('/srv/dist', n))\n", "request"),
            # full-match patterns: a dot in a name that is never `.` or `..` is nothing to a path (here the
            # pattern's dot leaves the other kinds almost proved, and so the path too)
            ("hex and a picture's name", "@app.get('/j/{a}/{n}')\ndef h(a: str, n: str):\n"
             "    if not re.fullmatch(r'[0-9a-f]{16}', a) or not re.fullmatch(r'p\\d{1,4}\\.(png|jpg)', n):\n"
             "        raise HTTPException(404)\n    return FileResponse(DIST / a / n)\n", "unknown"),
            ("a pattern that may be dots alone", "@app.get('/j/{n}')\ndef h(n: str):\n"
             "    if not re.fullmatch(r'[a-z.]+', n):\n        raise HTTPException(404)\n"
             "    return FileResponse(DIST / n)\n", "request"),
        ]
        for name, code, want in cases:
            with self.subTest(case=name):
                self.assertEqual(path_got(fa + code), want)

    def test_what_a_third_sample_showed(self):
        """An upload's extension, a value handed back by an object of another file, and a folder of another file,
        each read as what it is, and the shapes beside them that keep nothing (invented names)."""
        fa = ("import asyncio, os, tempfile\nfrom pathlib import Path\nfrom uuid import uuid4\n"
              "from fastapi import FastAPI, HTTPException, UploadFile\nfrom fastapi.responses import FileResponse\n"
              "from .vault import Shelf, mint_root\nfrom .settings import HOME\napp = FastAPI()\n"
              "DIST = Path('/srv/dist')\nKINDS = {'.pdf': ('pdf', b'%PDF'), '.png': ('png', b'x')}\n"
              "shelf = Shelf()\n")
        up = "@app.post('/u')\nasync def h(f: UploadFile):\n"
        cases = [
            # an extension holds no separator and no `..`, whatever its case
            ("an extension in lower case", up + "    e = Path(f.filename).suffix.lower()\n"
             "    os.makedirs(DIST / ('d' + e))\n", "sanitised"),
            ("the extension splitext gives, in upper case", up + "    e = os.path.splitext(f.filename)[1].upper()\n"
             "    os.makedirs(os.path.join(DIST, 'd' + e))\n", "sanitised"),
            ("an extension with a separator put in", up + "    e = Path(f.filename).suffix\n"
             "    os.makedirs(DIST / e.replace('p', '/'))\n", "request"),
            ("an extension with dots put in, for a folder", up + "    e = Path(f.filename).suffix\n"
             "    os.makedirs(DIST / e.replace('p', '..'))\n", "request"),
            ("a base name with a separator put in", up + "    n = os.path.basename(f.filename)\n"
             "    os.remove(DIST / n.replace('a', '/'))\n", "request"),
            ("the extension beside the whole name", up + "    e = Path(f.filename).suffix.lower()\n"
             "    os.makedirs(DIST / (f.filename + e))\n", "request"),
            # what an object of another file hands back, joined with a name the code chose
            ("a folder handed back, a kind chosen from a table", up + "    n = Path(f.filename).name\n"
             "    e = Path(n).suffix.lower()\n    if e not in KINDS:\n        raise HTTPException(415)\n"
             "    kind, magic = KINDS[e]\n    box = shelf.new(n, kind)\n    open(box.dir / f'in.{kind}', 'wb')\n",
             "unknown"),
            ("a folder handed back, the request's name put in it", up + "    box = shelf.new(f.filename)\n"
             "    open(box.dir / f.filename, 'wb')\n", "request"),
            ("an id handed back, an extension", up + "    who = mint_root(f.filename)\n"
             "    e = Path(f.filename).suffix.lower()\n    (DIST / f'u_{who.id}{e}').write_bytes(b'')\n", "unknown"),
            ("an id handed back, a name alone, for a folder", up + "    who = mint_root(f.filename)\n"
             "    os.makedirs(DIST / f'u_{who.id}' / Path(f.filename).name)\n", "request"),
            ("the folder of an id handed back and an extension", up + "    who = mint_root(f.filename)\n"
             "    p = os.path.join('up', f'{who.id}_{uuid4().hex}' + os.path.splitext(f.filename)[1])\n"
             "    os.makedirs(os.path.dirname(p))\n", "unknown"),
            ("what a function run on a thread hands back", "@app.get('/m')\nasync def h(job: str, src: str):\n"
             "    hit = await asyncio.to_thread(shelf.cached, job, src)\n    return FileResponse(hit[0])\n",
             "unknown"),
            ("what a thread hands back, the request's text put in", "@app.get('/m')\nasync def h(src: str):\n"
             "    hit = await asyncio.to_thread(shelf.cached, src)\n    return FileResponse(hit[0] + src)\n",
             "request"),
            # a folder of another file, joined with more
            ("straight in a folder of another file", "@app.get('/r/{n}')\ndef h(n: str):\n"
             "    p = (HOME / 'data' / n).resolve()\n    if p.parent != (HOME / 'data').resolve():\n"
             "        raise HTTPException(404)\n    return FileResponse(p)\n", "unknown"),
            ("straight in a folder the request names", "@app.get('/r/{n}/{d}')\ndef h(n: str, d: str):\n"
             "    p = (HOME / d / n).resolve()\n    if p.parent != (HOME / d).resolve():\n"
             "        raise HTTPException(404)\n    return FileResponse(p)\n", "request"),
            ("straight in a folder a call hands back", "@app.get('/r/{n}')\ndef h(n: str):\n"
             "    p = (DIST / n).resolve()\n    if p.parent != (mint_root() / 'data').resolve():\n"
             "        raise HTTPException(404)\n    return FileResponse(p)\n", "request"),
        ]
        for name, code, want in cases:
            with self.subTest(case=name):
                self.assertEqual(path_got(fa + code), want)

    def test_what_a_fifth_sample_showed(self):
        """The part of a name before its extension where the file imports ctypes, and a containment test against
        a folder only code in other files sets, beside the shapes that keep nothing (invented names)."""
        fl = ("import os\nfrom flask import Flask, request, send_file\nfrom werkzeug.utils import secure_filename\n"
              "app = Flask(__name__)\nSHELF = '/srv/shelf'\n\ndef native():\n    import ctypes\n"
              "    return ctypes.sizeof(ctypes.c_int)\n\n")
        fa = ("from pathlib import Path\nfrom fastapi import FastAPI, HTTPException\n"
              "from fastapi.responses import FileResponse\napp = FastAPI()\n_conf = None\n\n"
              "def keep_conf(c):\n    global _conf\n    _conf = c\n\n")
        held = ("    root = Path(_conf.store).resolve()\n    target = (root / rel).resolve()\n    try:\n"
                "        target.relative_to(root)\n    except ValueError:\n        raise HTTPException(403)\n"
                "    return FileResponse(target)\n")
        route = "@app.get('/a/{rel:path}')\ndef a(rel: str):\n"
        cases = [
            # the part before the extension of a name with no separator has none: the reflection ctypes allows
            # makes nothing fixed text (so not the folder either: not known), and takes no proof away
            ("the root of a base name", fl, "@app.route('/a')\ndef a():\n"
             "    stem = os.path.splitext(os.path.basename(request.args.get('tune', '')))[0]\n"
             "    return send_file(os.path.join(SHELF, stem + '.pdf'))\n", "unknown"),
            ("the root and extension of a secure name", fl, "@app.route('/c', methods=['POST'])\ndef c():\n"
             "    stem, ext = os.path.splitext(secure_filename(request.files['f'].filename))\n"
             "    os.remove(os.path.join(SHELF, f'{stem}_1{ext}'))\n", "unknown"),
            ("the root of a raw name", fl, "@app.route('/d')\ndef d():\n"
             "    stem = os.path.splitext(request.args.get('tune', ''))[0]\n"
             "    return send_file(os.path.join(SHELF, stem + '.pdf'))\n", "request"),
            # a folder only code in other files sets: the test holds, the folder is not known
            ("in a folder only another file sets", fa, route + held, "unknown"),
            ("in a folder a route of this file sets", fa, "@app.post('/conf')\ndef conf(where: str):\n"
             "    keep_conf(where)\n\n" + route + held, "request"),
            ("in a folder whose setter is a route", fa, "app.add_api_route('/w', keep_conf, methods=['POST'])\n\n"
             + route + held, "request"),
            ("in a folder the caller of an inner function hands in", fa, "def make(folder):\n    def inner(rel):\n"
             + "".join("    " + l + "\n" for l in held.replace("_conf.store", "folder").splitlines())
             + "    return inner\n\n@app.get('/c/{rel:path}')\ndef c(rel: str, base: str):\n"
             "    return make(base)(rel)\n", "request"),
            ("in a folder a helper is handed", fa, "def inside(store, rel):\n"
             + held.replace("_conf.store", "store").replace("    return FileResponse(target)\n",
                                                             "    return target\n")
             + "\n@app.get('/b/{rel:path}')\ndef b(rel: str, base: str):\n"
             "    return FileResponse(inside(base, rel))\n", "request"),
        ]
        for name, head, code, want in cases:
            with self.subTest(case=name):
                self.assertEqual(path_got(head + code), want)

    def test_a_test_the_reading_proves_nothing_of(self):
        """The request's text reaches a path call past a test the reading cannot prove: still "request", and the
        sink says the text was tested (`unproved`). Past a test known to prove nothing, past none, or where one
        way to the call passes none, it does not (invented names)."""
        head = ("import os, re\nfrom pathlib import Path\nfrom flask import Flask, request, abort, send_file\n"
                "from .rules import label_fits, LABEL_RX, LETTERS\nfrom . import shelf\n"
                "app = Flask(__name__)\nDEN = '/srv/den'\nCRATES = shelf.crates()\nKNOWN = shelf.labels()\n\n"
                "@app.route('/a')\ndef a():\n    label = request.args['label']\n")
        send = "    return send_file(os.path.join(DEN, label))\n"
        stop = "        abort(404)\n"
        cases = [
            ("no test", send, "request"),
            # tests the reading cannot prove, with the other side stopped
            ("in a collection filled elsewhere", "    if label not in KNOWN:\n" + stop + send, "request+"),
            ("another file's function says yes", "    if not label_fits(label):\n" + stop + send, "request+"),
            ("another file's pattern matches", "    if not LABEL_RX.match(label):\n" + stop + send, "request+"),
            ("a pattern not written out", "    if not re.fullmatch(shelf.RULE, label):\n" + stop + send,
             "request+"),
            ("letters once dashes are out", "    if not label.replace('-', '').replace('_', '').isalnum():\n"
             + stop + send, "request+"),
            ("each character in a collection", "    if not all(ch in LETTERS for ch in label):\n" + stop + send,
             "request+"),
            ("a lookup found it", "    if CRATES.get(label, {}).get('state') != 'packed':\n" + stop + send,
             "request+"),
            ("a lookup's answer kept, then tested", "    crate = CRATES.get(label)\n    if crate is None:\n"
             + stop + send, "request+"),
            ("an answer kept, then tested", "    row = shelf.find(label)\n    if row is None:\n" + stop + send,
             "request+"),
            ("equal to a value not the request's", "    if label != shelf.current():\n" + stop + send, "request+"),
            ("tested where the call is", "    if label in KNOWN and label_fits(label):\n    " + send + "    abort(404)\n",
             "request+"),
            ("either of two tests", "    if label in KNOWN or label_fits(label):\n    " + send + "    abort(404)\n",
             "request+"),
            # tests known to prove nothing of a path
            ("the file is there", "    if not os.path.isfile(os.path.join(DEN, label)):\n" + stop + send,
             "request,request"),         # (the probe is a path call too)
            ("another file's exists", "    if not shelf.exists(label):\n" + stop + send, "request"),
            ("how it ends", "    if not label.endswith('.txt'):\n" + stop + send, "request"),
            ("how it begins", "    if not label.startswith('crate-'):\n" + stop + send, "request"),
            ("how long it is", "    if len(label) > 40:\n" + stop + send, "request"),
            ("a separator refused", "    if '/' in label:\n" + stop + send, "request"),
            ("a pattern read that lets dots in", "    if not re.fullmatch(r'[a-z./]+', label):\n" + stop + send,
             "request"),
            ("a pattern of a piece", "    if not re.match(r'[a-z]+', label):\n" + stop + send, "request"),
            ("not one fixed text", "    if label == 'index':\n" + stop + send, "request"),
            ("equal to another input", "    if label != request.args['again']:\n" + stop + send, "request"),
            ("its extension in a collection", "    if os.path.splitext(label)[1] not in KNOWN:\n" + stop + send,
             "request"),
            # the test does not stand between the request and the call
            ("both sides go on", "    if label in KNOWN:\n        shelf.note(label)\n" + send, "request"),
            ("another input joined after", "    if label not in KNOWN:\n" + stop
             + "    return send_file(os.path.join(DEN, label, request.args['part']))\n", "request"),
            ("the path built before the test",
             "    full = os.path.join(DEN, label)\n    if label not in KNOWN:\n" + stop
             + "    return send_file(full)\n", "request"),
            # what the reading proves, it still proves
            ("letters and digits", "    if not label.isalnum():\n" + stop + send, "sanitised"),
            ("a base name after the test", "    if label not in KNOWN:\n" + stop
             + "    return send_file(os.path.join(DEN, os.path.basename(label)))\n", "sanitised"),
        ]
        for name, body, want in cases:
            with self.subTest(case=name):
                res = analyse_python(head + body, "app/a.py", kinds=jh_flow.ALL)
                self.assertTrue(res.analysed, res.reason)
                got = ",".join(x.verdict + ("+" if x.unproved else "") for x in res.sinks if x.kind == "path")
                self.assertEqual(got, want)
                self.assertEqual([x.as_dict().get("unproved", False) for x in res.sinks if x.kind == "path"],
                                 [w.endswith("+") for w in want.split(",")])

    def test_a_folder_the_reading_cannot_follow(self):
        """A containment test against a folder handed to the function that makes the routes: the test may hold,
        the folder is not known to the reading (`unproved`). Against a folder that is the request's own text, or
        one a route of this file sets, it is no test at all."""
        head = ("from pathlib import Path\nfrom flask import Flask, request, abort, send_file\n"
                "app = Flask(__name__)\n_den = None\n\n")
        held = ("        full = (Path(DEN) / label).resolve()\n"
                "        if not full.is_relative_to(Path(DEN).resolve()):\n            abort(403)\n"
                "        return send_file(full)\n")
        cases = [
            ("handed to the maker of the routes", "def routes(den):\n    @app.route('/a')\n    def a():\n"
             "        label = request.args['label']\n" + held.replace("DEN", "den") + "    return a\n", "request+"),
            ("the request's own", "def routes():\n    @app.route('/a')\n    def a():\n"
             "        label = request.args['label']\n        den = request.args['den']\n"
             + held.replace("DEN", "den") + "    return a\n", "request"),
            ("set by a route of this file", "def keep(den):\n    global _den\n    _den = den\n\n"
             "@app.route('/k')\ndef k():\n    keep(request.args['den'])\n    return ''\n\n"
             "def routes():\n    @app.route('/a')\n    def a():\n        label = request.args['label']\n"
             + held.replace("DEN", "_den") + "    return a\n", "request"),
            ("without the resolve", "def routes(den):\n    @app.route('/a')\n    def a():\n"
             "        label = request.args['label']\n        full = Path(den) / label\n"
             "        if not str(full).startswith(str(den)):\n            abort(403)\n"
             "        return send_file(full)\n    return a\n", "request"),
        ]
        for name, body, want in cases:
            with self.subTest(case=name):
                res = analyse_python(head + body, "app/a.py", kinds=jh_flow.ALL)
                self.assertTrue(res.analysed, res.reason)
                got = ",".join(x.verdict + ("+" if x.unproved else "") for x in res.sinks if x.kind == "path")
                self.assertEqual(got, want)

    def test_a_pattern_on_a_parameter_by_its_annotation(self):
        """pydantic's `StringConstraints(pattern=)` and `Field(pattern=)` in a FastAPI parameter's annotation: the
        framework refuses text the pattern does not match whole (the folder here is not fixed: unknown)."""
        head = ("from pathlib import Path\nfrom typing import Annotated\nfrom fastapi import FastAPI\n"
                "from fastapi.responses import FileResponse\nfrom pydantic import StringConstraints, Field\n"
                "from .conf import conf\napp = FastAPI()\n\n@app.get('/a/{label}')\n")
        tail = "    return FileResponse(Path(conf().den) / label)\n"
        for name, ann, want in (
                ("anchored at both ends", r"StringConstraints(pattern=r'^[0-9a-f]{64}\.jpg$')", "unknown"),
                ("a field's pattern", r"Field(pattern=r'^[a-z0-9]+$')", "unknown"),
                ("not anchored", r"StringConstraints(pattern=r'[0-9a-f]{64}\.jpg')", "request"),
                ("separators let in", r"StringConstraints(pattern=r'^[\w./]+$')", "request"),
                ("no pattern", "StringConstraints(min_length=3)", "request")):
            with self.subTest(case=name):
                self.assertEqual(path_got(head + "def a(label: Annotated[str, %s]):\n" % ann + tail), want)

    def test_a_pattern_of_one_name_never_all_dots(self):
        for p, want in ((r"p\d{1,4}\.(png|jpg)", True), (r"p[a-z.]*", True), (r"(a|\.)b", True),
                        (r"[a-z]{3}", True), (r"[a-z.]+", False), (r"\.\.", False), (r"[a-z]*\.?", False),
                        (r"x?\.", False), (r"(a|\.)+", False), (r"[a-z/]+\.png", False), (r"[\w.]+", False)):
            with self.subTest(pattern=p):
                rx = jh_flowcore.regex_read(p, "py", 0)
                self.assertEqual("path" in ((rx.kinds() or ()) if rx is not None else ()), want)

    def test_a_pattern_ending_in_dollar_proves_a_path_alone(self):
        code = ("from fastapi import FastAPI, Query\nimport os\napi = FastAPI()\n@api.get('/l')\n"
                "def h(f: str = Query('a', pattern='^[a-z]+$')):\n    os.system('ls ' + f)\n"
                "    return open(os.path.join('/srv', f))\n")
        self.assertEqual(got(code, jh_flow.ALL), "command:request,path:sanitised")

    def test_a_path_sink_only_where_asked_for(self):
        code = PATH_HEAD + "    return open(os.path.join(BASE, name)).read()\n"
        self.assertEqual(got(code), "")
        self.assertEqual(got(code, jh_flow.ALL), "path:request")

    def test_asking_for_paths_changes_no_other_verdict(self):
        for code in (PATH_HEAD + "    os.system('cat ' + os.path.join(BASE, name))\n",
                     PATH_HEAD + "    p = os.path.realpath(os.path.join(BASE, name))\n"
                                 "    if not p.startswith(BASE + os.sep):\n        abort(400)\n"
                                 "    os.system('cat ' + p)\n    return open(p).read()\n",
                     PATH_HEAD + "    p = pathlib.Path(BASE) / secure_filename(name)\n"
                                 "    subprocess = __import__('subprocess')\n"
                                 "    subprocess.run('cat ' + str(p), shell=True)\n"):
            with self.subTest(code=code[-60:]):
                plain = got(code)
                every = ",".join(p for p in got(code, jh_flow.ALL).split(",") if not p.startswith("path:"))
                self.assertEqual(plain, every)
                self.assertTrue(plain)

    def test_what_a_pattern_proves_of_a_path(self):
        k = jh_flowcore.regex_kinds
        self.assertIn("path", k(r"[A-Za-z0-9_]+"))
        self.assertIn("path", k(r"[0-9]+"))
        self.assertIn("path", k(r"[A-Za-z0-9_-]+"))         # a dash anywhere is nothing to a path ...
        self.assertIn("?", k(r"[A-Za-z0-9_-]+"))            # ... but the proof it shares with sql is doubtful
        for p in (r"[A-Za-z0-9_.]+", r"[\w.]+", r"[a-z/]+", r"[0-9.]+", r"[a-z.]+\.[a-z.]+"):
            with self.subTest(p=p):
                self.assertNotIn("path", k(p) or frozenset())
        self.assertIn("path", k(r"[a-z]+\.[a-z]+"))         # a dot in a name never `.` or `..` is nothing to it
        self.assertIn("path", k(r"[0-9,]+"))                # a comma is nothing to a path

    def test_a_normalised_path_stays_so_only_unchanged(self):
        base = PATH_H + PATH_J
        tail = "    if not q.startswith(BASE + os.sep):\n        abort(400)\n    open(q)\n"
        for change, want in (("q = p", "sanitised"), ("q = p.strip()", "request"), ("q = p + ''", "request"),
                             ("q = p.replace('x', '..')", "request"), ("q = os.path.join(p, 'a')", "request"),
                             ("q = os.path.normpath(os.path.join(p, name))", "sanitised")):
            with self.subTest(change=change):
                self.assertEqual(path_got(base + "    " + change + "\n" + tail), want)
        # a call of one path that does not normalise it does not make it so: its `..` stay
        for change in ("q = os.path.dirname(os.path.join(BASE, name))", "q = os.path.join(os.path.join(BASE, name))",
                       "q = os.path.normcase(os.path.join(BASE, name))"):
            with self.subTest(change=change):
                self.assertEqual(path_got(PATH_H + "    " + change + "\n" + tail), "request")

    def test_what_is_fixed_text(self):
        # join, normpath and dirname of fixed text are fixed text, for every kind; abspath reads the working
        # folder, realpath and resolve follow links, expanduser reads a home folder: never fixed, nor request
        head = "import os, sqlite3\nfrom pathlib import Path\nBASE = '/srv'\ndef h():\n"
        for expr, want in (("os.path.join(BASE, 'a')", "fixed"), ("os.path.normpath('a/../b')", "fixed"),
                           ("os.path.dirname(BASE)", "fixed"), ("os.path.abspath('a')", "unknown"),
                           ("os.path.realpath('/a')", "unknown"), ("str(Path(BASE).resolve())", "unknown"),
                           ("str(Path('~').expanduser())", "unknown"), ("str(Path(BASE).absolute())", "unknown")):
            with self.subTest(expr=expr):
                self.assertEqual(got(head + "    os.system('ls ' + %s)\n" % expr), "command:" + want)
                self.assertEqual(got(head + "    sqlite3.connect('a').execute('SELECT ' + %s)\n" % expr),
                                 "sql:" + want)
        for expr, want in (("Path(BASE, 'a')", "fixed"), ("Path(BASE) / 'a'", "fixed"),
                           ("Path(BASE).resolve()", "unknown"), ("os.path.realpath(BASE)", "unknown")):
            with self.subTest(expr=expr):
                self.assertEqual(path_got(head + "    open(%s)\n" % expr), want)


# A dict made empty and filled key by key is read key by key, like one written out with its keys; whatever may
# store into it otherwise (a method, another name for it, a key not known, a function it is handed to) is read.
DICT_H = "import os\nfrom flask import request\ndef g(d):\n    d['a'] = request.args['q']\ndef h(ks):\n    p = request.args['p']\n"
DICT_STORES = [
    ("update", "m.update({'a': p})", "request"),
    ("update kw", "m.update(a=p)", "request"),
    ("alias store", "n = m\n    n['a'] = p", "request"),
    ("key not known", "k = request.args['k']\n    m[k] = p", "request"),
    ("handed to a function", "g(m)", "request"),
    ("setdefault", "m.setdefault('a', p)", "request"),
    ("loop store", "for k in ks:\n        m[k] = p", "request"),
    ("in a list", "l = [m]\n    l[0]['a'] = p", "request"),
    ("other key", "m['b'] = p", "fixed"),
    ("overwritten", "m['a'] = p\n    m['a'] = 'y'", "fixed"),
    ("branch", "if p:\n        m['a'] = p", "request"),
    ("del then store", "del m['a']\n    m['a'] = p", "request"),
    ("pop", "m.pop('a')\n    m['a'] = p", "request"),
    ("setattr dict", "m.__setitem__('a', p)", "request"),
    ("vars", "vars()['m']['a'] = p", "request"),
    ("star", "m = {**m, 'a': p}", "request"),
    ("or-equals", "m |= {'a': p}", "request"),
    ("copy then store", "n = m.copy()\n    n['a'] = p", "fixed"),
]


class DictsFilledByStores(unittest.TestCase):

    def test_each_store(self):
        for start in ("m = {'z': 1}\n    m['a'] = 'x'\n", "m = {}\n    m['a'] = 'x'\n"):
            for name, body, want in DICT_STORES:
                with self.subTest(start=start[:8], case=name):
                    code = DICT_H + "    " + start + "    " + body + "\n    os.system(m['a'])\n"
                    self.assertIn(got(code), ("command:" + want,) + (("command:unknown",) if want == "request" else ()))

    def test_an_empty_dict_read_key_by_key(self):
        self.assertEqual(got(DICT_H + "    m = {}\n    m['a'] = 'x'\n    m['b'] = p\n    os.system(m['a'])\n"),
                         "command:fixed")
        self.assertEqual(got(DICT_H + "    m = {}\n    m['a'] = 'x'\n    m['b'] = p\n    os.system(m['b'])\n"),
                         "command:request")
        # a key it was never given: whatever it holds under any key (it raises, but nothing is taken as proved)
        self.assertEqual(got(DICT_H + "    m = {}\n    m['b'] = p\n    os.system(m['a'])\n"), "command:request")


# Python's list.pop(i), pop(), insert(i, x) and reverse(), with `i` written out, on a list known item by item to
# its end: what each place holds after; a list that may hold more than is known, an index worked out, another
# name for the list, or a function it is handed to leave any place holding any of it.
LIST_H = ("import os\nfrom flask import request\ndef h():\n    p = request.args['p']\n    l = []\n"
          "    l.append('safe')\n    l.append(p)\n    l.append('more')\n")
LIST_OPEN = "    for x in request.args.getlist('x'):\n        l.append(x)\n"
LIST_CHANGES = [
    ("    os.system(l[2])", "fixed"),
    ("    l.pop(0)\n    os.system(l[1])", "fixed"), ("    l.pop(0)\n    os.system(l[0])", "request"),
    ("    l.pop()\n    os.system(l[1])", "request"), ("    l.pop()\n    os.system(l[0])", "fixed"),
    ("    x = l.pop()\n    os.system(x)", "fixed"), ("    x = l.pop(1)\n    os.system(x)", "request"),
    ("    x = l.pop(0)\n    os.system(x)", "fixed"), ("    x = l.pop(-2)\n    os.system(x)", "request"),
    ("    x = l.pop(-1)\n    os.system(x)", "fixed"),
    ("    l.pop(-1)\n    os.system(l[1])", "request"), ("    l.pop(-1)\n    os.system(l[0])", "fixed"),
    ("    l.pop(-3)\n    os.system(l[1])", "fixed"), ("    l.pop(-3)\n    os.system(l[0])", "request"),
    ("    l.insert(0, 'a')\n    os.system(l[3])", "fixed"), ("    l.insert(0, 'a')\n    os.system(l[2])", "request"),
    ("    l.insert(-1, p)\n    os.system(l[2])", "request"), ("    l.insert(-1, p)\n    os.system(l[3])", "fixed"),
    ("    l.insert(99, p)\n    os.system(l[3])", "request"), ("    l.insert(-9, p)\n    os.system(l[0])", "request"),
    ("    l.insert(-9, 'a')\n    os.system(l[1])", "fixed"),
    ("    l.reverse()\n    os.system(l[0])", "fixed"), ("    l.reverse()\n    os.system(l[1])", "request"),
    ("    m = l\n    m.pop(0)\n    os.system(l[0])", "request"), ("    m = l\n    l.pop(0)\n    os.system(m[0])", "request"),
    ("    for i in range(3):\n        l.pop(0)\n    os.system(l[0])", "request"),
    ("    while l:\n        l.pop(0)\n    os.system(l[1])", "request"),
    ("    l.remove('safe')\n    os.system(l[1])", "request"), ("    del l[0]\n    os.system(l[1])", "request"),
    ("    k = int(request.args['k'])\n    l.pop(k)\n    os.system(l[0])", "request"),
    ("    k = int(request.args['k'])\n    l.insert(k, 'a')\n    os.system(l[2])", "request"),
    (LIST_OPEN + "    l.reverse()\n    os.system(l[0])", "request"),
    (LIST_OPEN + "    x = l.pop()\n    os.system(x)", "request"),
    (LIST_OPEN + "    x = l.pop(-1)\n    os.system(x)", "request"),
    (LIST_OPEN + "    l.insert(-1, 'a')\n    os.system(l[2])", "request"),
    ("    l.insert(-4, p)\n    os.system(l[0])", "request"), ("    l.insert(-4, 'a')\n    os.system(l[1])", "fixed"),
    ("    k = int(request.args['k'])\n    l.pop(k)\n    os.system(l[1])", "request"),
    ("    k = int(request.args['k'])\n    l.insert(k, 'a')\n    os.system(l[3])", "request"),
    # a dict's pop takes a key, not a place; a set's any one of what it holds
    ("    d = {'a': 'safe', 0: p}\n    x = d.pop(0)\n    os.system(x)", "request"),
    ("    d = {'a': 'safe', 0: p}\n    d.pop('a')\n    os.system(d[0])", "request"),
    ("    t = {'safe', p}\n    x = t.pop()\n    os.system(x)", "request"),
]


class ListsChangedInPlace(unittest.TestCase):

    def test_each_change(self):
        for body, want in LIST_CHANGES:
            with self.subTest(body=body):
                self.assertIn(got(LIST_H + body + "\n"),
                              ("command:" + want,) + (("command:unknown",) if want == "request" else ()))

    def test_only_of_a_python_list(self):
        # an object of the program's own with a pop method: what it hands back is its own
        code = ("import os\nfrom flask import request\nclass S:\n    def pop(self, i):\n        return request.args['p']\n"
                "def h():\n    s = S()\n    os.system(s.pop(0))\n")
        self.assertEqual(got(code), "command:request")


class StoresFromOtherFunctions(unittest.TestCase):
    """A dict or list of the module, known item by item where it is made, given the request's text by another
    function (or a method, or a function it is handed to): a read anywhere may see it."""

    def test_each(self):
        head = "import os\nfrom flask import request\n"
        for start in ("C = {}\n", "C = {'z': 'y'}\n", "C = {'cmd': 'ls'}\n", "C = dict()\n"):
            for body in ("def init():\n    C['cmd'] = request.args['c']\ndef run():\n    os.system(C['cmd'])\n",
                         "def init():\n    C.update(cmd=request.args['c'])\ndef run():\n    os.system(C['cmd'])\n",
                         "def init(d):\n    d['cmd'] = request.args['c']\ninit(C)\ndef run():\n    os.system(C['cmd'])\n",
                         "class A:\n    def init(self):\n        C['cmd'] = request.args['c']\ndef run():\n    os.system(C['cmd'])\n",
                         "def run():\n    os.system(C['cmd'])\ndef init():\n    C['cmd'] = request.args['c']\n",
                         "def run():\n    C['cmd'] = 'ls'\n    helper()\n    os.system(C['cmd'])\n"
                         "def helper():\n    C['cmd'] = request.args['c']\n"):
                with self.subTest(start=start, body=body):
                    self.assertIn(got(head + start + body), ("command:request", "command:unknown"))
        for start in ("L = ['a', 'b', 'c']\n", "L = []\n"):
            for body in ("def init():\n    L.insert(0, request.args['c'])\ndef run():\n    L.pop()\n    os.system(L[0])\n",
                         "def init():\n    L.append(request.args['c'])\ndef run():\n    L.pop(0)\n    os.system(L[0])\n",
                         "def run():\n    L.reverse()\n    helper()\n    os.system(L[0])\n"
                         "def helper():\n    L.insert(0, request.args['c'])\n",
                         "def run(x):\n    x.pop(0)\n    os.system(L[0])\nrun(L)\nL[1] = request.args['c']\n",
                         "class A:\n    def m(self):\n        L[0] = request.args['c']\ndef run():\n    L.pop(1)\n    os.system(L[0])\n"):
                with self.subTest(start=start, body=body):
                    self.assertIn(got(head + start + body), ("command:request", "command:unknown"))


# `.` `@` `+` `:` in a class, which a shell reads as part of a word: a full match proves a value fit for a command
# (unless it may begin with a dash: an option), never for SQL (a dot picks another schema's table), code or a path.
WORD_H = "import os, re, sqlite3, subprocess\nfrom flask import request, abort\ndef h():\n    v = request.args['v']\n"
WORD_SAFE = "^[A-Za-z0-9][A-Za-z0-9._@+:-]*$"


def wordq(rx, use):
    """wordg in a file that names a module quoting for a shell, where text is read for where it stands."""
    return wordg(rx, use).replace("import os,", "import os, shlex,", 1)


def wordg(rx, use, how="fullmatch"):
    return WORD_H + "    if not re.%s(r'%s', v):\n        abort(400)\n    %s\n" % (how, rx, use)


WORD_CASES = [
    ("word, shell argument", wordg(WORD_SAFE, "os.system('ping -c1 ' + v)"), "command:sanitised"),
    ("word, single-quoted", wordg(WORD_SAFE, "os.system(\"ping -c1 '\" + v + \"'\")"), "command:sanitised"),
    ("word, double-quoted", wordg(WORD_SAFE, "os.system('ping -c1 \"' + v + '\"')"), "command:sanitised"),
    ("no dash, quoted", wordg("^[a-z0-9.@]+$", "os.system(\"ping '\" + v + \"'\")"), "command:sanitised"),
    ("word, the program", wordg(WORD_SAFE, "os.system(v + ' --version')"), "command:request"),
    ("word, SQL", wordg(WORD_SAFE, "sqlite3.connect('a').execute('SELECT * FROM ' + v)"), "sql:request"),
    ("word, code", wordg(WORD_SAFE, "eval('x.' + v)"), "code:request"),
    ("may begin with a dash", wordg("^[A-Za-z0-9._-]+$", "os.system('ping ' + v)"), "command:unknown"),
    ("percent", wordg("^[a-z0-9.%]+$", "os.system('ping ' + v)"), "command:request"),
    ("equals", wordg("^[a-z0-9.=]+$", "os.system('ping ' + v)"), "command:request"),
    ("slash", wordg("^[a-z0-9./]+$", "os.system('ping ' + v)"), "command:request"),
    ("comma beside", wordg("^[a-z0-9.,]+$", "os.system('ping ' + v)"), "command:unknown"),
    ("backslash", wordg(r"^[a-z0-9.\\\\]+$", "os.system('ping ' + v)"), "command:request"),
    ("space", wordg("^[a-z0-9. ]+$", "os.system('ping ' + v)"), "command:request"),
    ("semicolon", wordg("^[a-z0-9.;]+$", "os.system('ping ' + v)"), "command:request"),
    ("not anchored at the end", wordg("^[a-z0-9.]+", "os.system('ping ' + v)", "match"), "command:request"),
    ("search", wordg("[a-z0-9.]+", "os.system('ping ' + v)", "search"), "command:request"),
    ("wide letters", wordg(r"^[\w.]+$", "os.system('ping ' + v)"), "command:request"),
    ("digits and dots", wordg("^[0-9.]+$", "os.system('ping ' + v)"), "command:sanitised"),
    ("then changed", wordg(WORD_SAFE, "v = v + request.args['w']\n    os.system('ping ' + v)"), "command:request"),
    ("fixed text after it", wordg(WORD_SAFE, "v = v + ' -W1'\n    os.system('ping ' + v)"), "command:sanitised"),
    ("a piece of it", wordg(WORD_SAFE, "os.system('ping ' + v[1:])"), "command:request"),
    ("a piece, no dash", wordg("^[a-z0-9.@]+$", "os.system('ping ' + v[1:])"), "command:sanitised"),
    ("list, no shell", wordg(WORD_SAFE, "subprocess.run(['ping', v])"), "command:bound"),
    ("shell=True text", wordg(WORD_SAFE, "subprocess.run('ping ' + v, shell=True)"), "command:sanitised"),
    ("bash -c word", wordg(WORD_SAFE, "subprocess.run(['bash', '-c', 'ping ' + v])"), "command:sanitised"),
]


WORD_CASES += [
    ("quoting read, unquoted", wordq(WORD_SAFE, "os.system('ping -c1 ' + v)"), "command:sanitised"),
    ("quoting read, single-quoted", wordq(WORD_SAFE, "os.system(\"ping -c1 '\" + v + \"'\")"), "command:sanitised"),
    ("quoting read, double-quoted", wordq(WORD_SAFE, "os.system('ping -c1 \"' + v + '\"')"), "command:sanitised"),
    ("quoting read, quoted by shlex", wordq(WORD_SAFE, "os.system('ping -c1 ' + shlex.quote(v))"), "command:sanitised"),
    ("quoting read, the program", wordq(WORD_SAFE, "os.system(v + ' -c1')"), "command:request"),
    ("quoting read, a leading dash", wordq("^[A-Za-z0-9._-]+$", "os.system(\"ping '\" + v + \"'\")"), "command:unknown"),
]


class MarksAShellReadsInAWord(unittest.TestCase):

    def test_each(self):
        for name, code, want in WORD_CASES:
            with self.subTest(case=name):
                self.assertEqual(got(code), want)


# A value made only of letters and digits, put where a shell may read a program's name: there the request chooses what
# runs, whatever its characters are ("request"); where the program's name may be one of the words to come and which one
# is not modelled, nothing is proved ("unknown"); after the program's name, it is an argument ("sanitised").
PLACE_HEAD = ("import os, re, subprocess, io, shlex\nfrom flask import request, abort\ndef h(a, xs):\n"
              "    v = request.args['v']\n    if not re.fullmatch(r'[a-z0-9]+', v):\n        abort(400)\n    %s\n")
PLACE_NAMES = [
    "os.system('sh -c ' + v)",
    "os.system('xargs ' + v)",
    'os.system(\'bash -c "\' + v + \'"\')',
    'os.system("bash -c \'" + v + "\'")',
    "os.system('env ' + v)",
    "os.system('nohup ' + v)",
    "os.system('exec ' + v)",
    "os.system('nice -n 5 ' + v)",
    "os.system('timeout 5 ' + v)",
    "os.system('if ' + v + '; then :; fi')",
    "os.system('! ' + v)",
    "os.system('{ ' + v + '; }')",
    "os.system('x | ' + v)",
    "os.system('echo <(' + v + ')')",
    "os.system('a || ' + v)",
    "os.system('for i in 1; do ' + v + '; done')",
    "os.system('while ' + v + '; do :; done')",
    "os.system('stdbuf -o0 ' + v)",
    "os.system('command ' + v)",
    "os.system('builtin ' + v)",
    "os.system('find . -exec ' + v + ' {} +')",
    "os.system('ls; ' + v)",
    "os.system('/usr/bin/' + v)",
    "os.system('/usr/bin/' + v + ' -x')",
    "os.system('ls' + v)",
    'os.system(\'"\' + v + \'" -x\')',
    'os.system("\'" + v + "\' -x")',
    'os.system(\'"/usr/bin/\' + v + \'"\')',
    "os.system(f'/opt/{v}/run')",
    "os.system(f'{v}')",
    "os.system('cd /x && ./' + v)",
    "os.system('./' + v)",
    "os.system('sudo ' + v)",
    "os.system('sudo -u root ' + v)",
    "os.system('%s -x' % v)",
    "os.system('/opt/%s/run' % v)",
    "os.system('/opt/{}/run'.format(v))",
    "os.system(''.join(['/usr/bin/', v]))",
    "os.system(' '.join([v, '-x']))",
    "c = []\n    c.append(v)\n    os.system(' '.join(c))",
    "os.system('ls' + '/' + v)",
    "os.system('chroot /srv ' + v)",
    "os.system('env -i ' + v)",
    "os.system('time -p ' + v)",
    "os.system('sudo -u root -- ' + v)",
    "os.system('sudo -p x ' + v)",
    "os.system('strace -e trace=open ' + v)",
    "os.system('stdbuf -o 0 ' + v)",
    "subprocess.run(['stdbuf', '-o', '0', v])",
    "os.system('timeout -s KILL 5 ' + v)",
    "os.system('env A=1 ' + v)",
    "os.system('xargs -I {} ' + v)",
    "os.system('sudo -E ' + v)",
]
PLACE_MAYBE = [
    "os.system('eval ' + v)",
    "os.system('ssh host ' + v)",
    "os.system('watch ' + v)",
    "os.system('echo `' + v + '`')",
    'os.system(\'echo "`\' + v + \'`"\')',
    "subprocess.run('echo `' + v + '`', shell=True)",
    "p = 'ls -l ' if a else ''\n    os.system(p + v)",
    "os.system(f'{a}{v}')",
    'os.system(a + v)',
    "os.system('sudo -u ' + v)",
    "os.system('timeout ' + v)",
    "os.system('sudo --user root ' + v)",
    "os.system('sudo -s ' + v)",
    "os.system('timeout -s KILL ' + v)",
    "os.system('sudo -u ' + v + ' ls')",
]
PLACE_AFTER = [
    "os.system('echo ' + v)",
    "os.system('ls -l ' + v)",
    "os.system('ping -c1 ' + v)",
    "os.system('sudo ls ' + v)",
    "os.system('echo hi # ' + v)",
    "os.system('ping ' + v + ' -c1')",
    'os.system(\'echo "\' + v + \'"\')',
    'os.system("echo \'" + v + "\'")',
    "os.system('ls -l %s' % v)",
    "os.system('ls -l {}'.format(v))",
    "os.system(f'ls -l {v}')",
    "os.system('cat /tmp/' + v)",
    "os.system('ls ' + v + ' ' + v)",
    "os.system('git log ' + v)",
    "os.system('echo sudo -u ' + v)",
    "os.system('sudo -n ls ' + v)",
    "os.system('sudo -u root ls ' + v)",
]
PLACE_BOUND = [
    "subprocess.run(['ping', v])",
    "subprocess.run(['stdbuf', '-o', '0', 'ls', v])",
]


class WhereAProgramsNameGoes(unittest.TestCase):

    def test_each(self):
        for want, cases in (("command:request", PLACE_NAMES), ("command:unknown", PLACE_MAYBE),
                            ("command:sanitised", PLACE_AFTER), ("command:bound", PLACE_BOUND)):
            for use in cases:
                with self.subTest(use=use):
                    self.assertEqual(got(PLACE_HEAD % use), want)

    def test_a_wrappers_own_words(self):
        # its options, their values and its operands come before the program's name (as the argument lists read)
        from jh_flowcore import shell_ctx
        for text, end in (("sudo -n ls ", 11), ("sudo -u root ", 0), ("sudo -u ", 12), ("timeout 5 ", 0), ("timeout ", 12),
                          ("nice -n 5 ", 0), ("env A=1 ", 0), ("sudo --user root ", 12), ("echo sudo -u ", 11),
                          ("stdbuf -o0 ", 0), ("sudo timeout 5 ", 0), ("sudo -u 'r' ", 6), ("chroot /srv ", 0)):
            with self.subTest(text=text):
                self.assertEqual(shell_ctx(text)[0][0], end)

    def test_a_value_joined_to_an_option_not_read(self):
        # a long option of a wrapper is not read, so a value joined to it may or may not begin the program's name
        for use in ("os.system('sudo --user' + v)", "os.system('timeout --signal' + v)",
                    "os.system('nice --adjustment' + v)", "os.system('sudo --user' + v + ' ls')"):
            with self.subTest(use=use):
                self.assertEqual(got(PLACE_HEAD % use), "command:unknown")

    def test_text_read_from_a_state_not_known(self):
        # where the text begins is not known, so a wrapper's operand may be the program's name, a shell among them
        from jh_flowcore import _rereads
        for text, want in (("timeout sh", True), ("sudo -u sh", True), ("nice -n bash", True), ("echo sh", True),
                           ("timeout 5 ls", False), ("sudo -u root ls", False)):
            with self.subTest(text=text):
                self.assertIs(_rereads(text, True), want)


# Text built apart, then put after other text: where a value in it stands depends on where the other text leaves a
# shell's reader, not only on where its own text begins.
APART_HEAD = ("import os, re, subprocess, shlex\nfrom flask import request, abort\ndef h(a, xs):\n"
              "    v = request.args['v']\n    if not re.fullmatch(r'[a-z0-9]+', v):\n        abort(400)\n"
              "    names = request.args.getlist('n')\n    %s\n")
APART_CASES = [
    # (code, verdict): "unknown" where the program's name may be the value's and which word is not modelled
    ("t = 'x; ' + v\n    os.system('echo ' + t)", "unknown"),
    ("t = f'x; {v}'\n    os.system(f'echo {t}')", "unknown"),
    ("t = 'x && ' + v\n    os.system('echo %s' % t)", "unknown"),
    ("t = '\\n' + v\n    os.system('echo ' + t)", "unknown"),
    ("t = 'x\\n' + v\n    os.system('ls # ' + t)", "unknown"),
    ("t = 'ls ' + v\n    os.system('timeout ' + t)", "unknown"),
    ("t = \"'; \" + v\n    os.system(\"echo '\" + t)", "unknown"),
    ("t = \"a '; \" + v\n    os.system(\"echo '\" + t)", "unknown"),
    ("t = '; {}'.format(v)\n    os.system('echo ' + t)", "unknown"),
    ("t = '-exec ' + v\n    os.system('find . ' + t)", "unknown"),
    ("t = 'ls ' + v\n    os.system(\"'\" + t + \"'\")", "unknown"),
    ("t = shlex.join(['ls', v])\n    os.system('timeout ' + t)", "unknown"),
    ("def f(p):\n        return 'x; ' + p\n    os.system('echo ' + f(v))", "unknown"),
    ("def f(p):\n        os.system('echo ' + p)\n    f('x; ' + v)", "unknown"),
    ("os.system('timeout ' + ' '.join(map(shlex.quote, names)))", "unknown"),
    ("t = '#' + v\n    os.system('sh -c x' + t)", "unknown"),
    ("t = 'ls ' + v\n    os.system(\"x'\" + t + \"'\")", "unknown"),
    ("def f(p):\n        os.system(\"echo '\" + p + \"' \" + p)\n    f(\"x'; \" + v)", "unknown"),
    ("u = 'echo ' + v\n    t = '' + u\n    os.system(\"'\" + t)", "unknown"),
    ("u = 'echo ' + v\n    t = f'{u} -x'\n    os.system(\"'\" + t)", "unknown"),
    ("def f(p):\n        return 'echo ' + p\n    os.system(f('x; ' + v))", "unknown"),
    ("def f(p):\n        return \"echo '\" + p + \"'\"\n    os.system(f(\"x'; \" + v))", "unknown"),
    ("def f(p):\n        return 'ls # ' + p\n    os.system(f('\\n' + v))", "unknown"),
    ("def f(p):\n        os.system('echo ' + p)\n    def g(q):\n        f('x; ' + q)\n    g(v)", "unknown"),
    ("def f(p):\n        os.system('ls # ' + p)\n    def g(q):\n        f('\\n' + q)\n    g(v)", "unknown"),
    ("os.system('{:{}}'.format(v, 3))", "unknown"),
    ("os.system('echo {:>{}}'.format(v, 3))", "unknown"),
    ("os.system(' '.join(shlex.quote(n) for n in names))", "request"),
    ("os.system('ls ' + '; '.join(map(shlex.quote, names)))", "request"),
    ("os.system(v[:3])", "request"),
    ("os.system(v.strip() + ' -x')", "request"),
    ("os.system(v.split('a')[0])", "request"),
    ("t = 'ls ' + v\n    os.system(t[3:])", "request"),
    ("subprocess.run(v[1:])", "request"),
    ("ys = ['ls']\n    ys += [shlex.quote(n) for n in names]\n    ys.sort()\n    os.system(' '.join(ys))", "request"),
    ("def f(p):\n        os.system('echo ' + p)\n    f(v)", "sanitised"),
    ("t = shlex.quote(v) + ' ' + shlex.quote(v)\n    os.system('ls ' + t)", "sanitised"),
    ("t = 'ls ' + v\n    os.system('echo ' + t)", "sanitised"),
    ("t = 'ls ' + v\n    os.system('cd /x && ' + t)", "sanitised"),
    ("t = 'ls ' + v\n    os.system(\"echo '\" + t + \"'\")", "sanitised"),
    ("t = shlex.join(['ls', v])\n    os.system('echo ' + t)", "sanitised"),
    ("t = shlex.join(['ls', v])\n    os.system('sh -c ' + t)", "sanitised"),
    ("t = '{} -x'.format(v)\n    os.system('echo ' + t)", "sanitised"),
    ("def f(p):\n        os.system('ls ' + p)\n    f(shlex.quote(v) + ' ' + shlex.quote(v))", "sanitised"),
    ("def f(p):\n        return 'ls ' + p\n    os.system('echo ' + f(v))", "sanitised"),
    ("os.system('ls ' + ','.join(map(shlex.quote, names)))", "sanitised"),
    ("os.system('ls ' + v[:3])", "sanitised"),
    ("t = '#' + v\n    os.system('echo ' + t)", "sanitised"),
    ("t = '#' + v\n    os.system('echo x' + t)", "sanitised"),
    ("def f(p):\n        os.system(\"echo '\" + p + \"' \" + p)\n    f(v)", "sanitised"),
    ("def f(p):\n        return 'echo ' + p\n    os.system(f(v))", "sanitised"),
    ("def f(p):\n        os.system('echo ' + p)\n    def g(q):\n        f('x ' + q)\n    g(v)", "sanitised"),
    ("os.system('echo {}'.format(v))", "sanitised"),
    ("u = 'echo ' + v\n    t = '' + u\n    os.system(\"echo '\" + t + \"'\")", "sanitised"),
]


class TextBuiltApart(unittest.TestCase):

    def test_each(self):
        for code, want in APART_CASES:
            with self.subTest(code=code):
                self.assertEqual(got(APART_HEAD % code), "command:" + want)

    def test_a_place_a_programs_name_may_go(self):
        # read from where which word is the program's is not modelled (5, 6, 12), and nowhere else, the value
        # still may stand where a program's name goes
        from jh_flowcore import _flags, NAMESW
        self.assertEqual(_flags(lambda st: (1 if st in (5, 6, 12) else 0, False)), (0, NAMESW))

    def test_a_separator_that_begins_a_command(self):
        # after a program's arguments `(` begins a command line again, so an element after it names a program
        from jh_flowcore import joined_names, shell_ctx, NAMES, NAMESX
        self.assertTrue(NAMESX <= joined_names({"s": (NAMES, ())}, shell_ctx("("))["s"][0])
