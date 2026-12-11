"""JH109 in the forms frameworks write a cross-origin policy in: settings written as data, library defaults that allow
every origin, and the request's own Origin sent back. Beside each, the nearest shape that must not be reported:
a named origin, a list, an echo only after the origin is checked. Invented text only."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_core import source_from_text
from jh_rules import CORS_REFLECT_MESSAGE, CORS_REFLECT_MINOR, ScanOptions, scan_sources


def switched_on(name, module="jh_rules"):
    """A withdrawn reading (a False switch) turned on for one test, so its code stays tested."""
    import contextlib
    import importlib

    @contextlib.contextmanager
    def on():
        mod = importlib.import_module(module)
        was = getattr(mod, name)
        setattr(mod, name, True)
        try:
            yield
        finally:
            setattr(mod, name, was)
    return on()


def scan(name, text):
    sf = source_from_text(name, "/fixture/" + name, text)
    return scan_sources([sf], ScanOptions(rule_ids={"JH109"})).findings


def found(name, text):
    """(line, severity) of each JH109 finding on one invented file."""
    return sorted((f.line, f.severity) for f in scan(name, text))


class SettingsAsData(unittest.TestCase):

    def test_django_both_names_alike(self):
        self.assertEqual(found("config/settings.py", "CORS_ALLOW_ALL_ORIGINS = True\n"), [(1, "major")])
        self.assertEqual(found("config/settings.py", "CORS_ORIGIN_ALLOW_ALL = True\n"), [(1, "major")])
        self.assertEqual(found("config/settings.py", "CORS_ALLOW_ALL_ORIGINS = False\n"), [])

    def test_laravel(self):
        self.assertEqual(found("config/cors.php", "<?php\nreturn [\n    'allowed_origins' => ['*'],\n];\n"),
                         [(3, "minor")])
        self.assertEqual(found("config/cors.php", "<?php\nreturn [\n    'allowed_origins' => ['*'],\n"
                               "    'supports_credentials' => true,\n];\n"), [(3, "major")])
        self.assertEqual(found("config/cors.php", "<?php\nreturn [\n    'allowed_origins' => ['https://app.corp.internal'],"
                               "\n];\n"), [])

    def test_rack_cors(self):
        self.assertEqual(found("config/initializers/cors.rb", "allow do\n  origins '*'\nend\n"), [(2, "minor")])
        self.assertEqual(found("config/application.rb", "allow do\n  origins(/.*/)\n  resource '*', credentials: true\n"
                               "end\n"), [(2, "major")])
        self.assertEqual(found("config/initializers/cors.rb", "allow do\n  origins 'https://app.corp.internal'\nend\n"), [])

    def test_go_packages(self):
        with switched_on("GO_SETTINGS_JH109"):
            self.assertEqual(found("cmd/api/main.go", "c := cors.New(cors.Options{\n\tAllowedOrigins: []string{\"*\"},\n})\n"),
                             [(2, "minor")])
            self.assertEqual(found("cmd/api/main.go", "config.AllowAllOrigins = true\n"), [(1, "minor")])
            self.assertEqual(found("cmd/api/main.go", "r.Use(cors.Default())\n"), [(1, "minor")])
            self.assertEqual(found("cmd/api/main.go", "e.Use(middleware.CORS())\n"), [(1, "minor")])
            self.assertEqual(found("cmd/api/main.go", "AllowedOrigins: []string{\"https://*\", \"http://*\"},\n"),
                             [(1, "minor")])
            self.assertEqual(found("cmd/api/main.go", "AllowedOrigins: []string{\"https://*.corp.internal\"},\n"), [])

    def test_spring(self):
        with switched_on("CROSS_ORIGIN_JH109"):
            self.assertEqual(found("src/main/java/a/Api.java", "@CrossOrigin(origins = \"*\")\npublic class Api {}\n"),
                             [(1, "minor")])
            self.assertEqual(found("src/main/kotlin/a/Web.kt", "@CrossOrigin(origins = [\"*\"])\nclass Web\n"),
                             [(1, "minor")])
            # a named origin is not every origin (with the reading on, so the check is tested)
            self.assertEqual(found("src/main/java/a/Api.java", "@CrossOrigin(origins = \"https://app.corp.internal\")\n"),
                             [])
        self.assertEqual(found("src/main/java/a/Web.java", "registry.addMapping(\"/**\").allowedOrigins(\"*\");\n"),
                         [(1, "minor")])
        self.assertEqual(found("src/main/java/a/Sec.java", "config.setAllowedOriginPatterns(List.of(\"*\"));\n"
                               "config.setAllowCredentials(true);\n"), [(1, "major")])
        self.assertEqual(found("src/main/kotlin/a/Cors.kt", "config.addAllowedOrigin(\"*\")\n"), [(1, "minor")])

    def test_cross_origin_is_withdrawn(self):
        """Withdrawn on 10 December: a global filter allowing only named origins often runs before the annotation."""
        self.assertEqual(found("src/main/java/a/Api.java", "@CrossOrigin(origins = \"*\")\npublic class Api {}\n"), [])
        self.assertEqual(found("src/main/java/a/Api.java", "@CrossOrigin(\"*\")\npublic class Api {}\n"), [])

    def test_ktor_vapor_aspnet(self):
        self.assertEqual(found("src/main/kotlin/a/Http.kt", "install(CORS) {\n    anyHost()\n}\n"), [(2, "minor")])
        self.assertEqual(found("Sources/App/configure.swift", "let c = CORSMiddleware.Configuration(\n"
                               "    allowedOrigin: .all,\n)\n"), [(2, "minor")])
        self.assertEqual(found("Sources/App/configure.swift", "allowedOrigin: .any([\"https://app.corp.internal\"]),\n"), [])
        with switched_on("CSHARP_ENABLE_CORS_JH109"):
            self.assertEqual(found("src/Api/Controllers/A.cs", "[EnableCors(origins: \"*\", headers: \"*\", methods: \"*\")]\n"),
                             [(1, "minor")])
            self.assertEqual(found("src/Api/WebApiConfig.cs", "var cors = new EnableCorsAttribute(\"*\", \"*\", \"*\");\n"),
                             [(1, "minor")])
            self.assertEqual(found("src/Api/Controllers/A.cs", "[EnableCors(\"FrontendPolicy\")]\n"), [])
        self.assertEqual(found("src/Api/Program.cs", "p.WithOrigins(\"*\");\n"), [(1, "minor")])

    def test_header_strings(self):
        self.assertEqual(found("public/api.php", "<?php\nheader('Access-Control-Allow-Origin: *');\n"), [(2, "minor")])
        for name, line in (("app.py", 'response.headers["Access-Control-Allow-Origin"] = "*"'),
                           ("app.rb", "headers['Access-Control-Allow-Origin'] = '*'"),
                           ("app.js", "res.headers['Access-Control-Allow-Origin'] = '*';"),
                           ("Cors.cs", 'context.Response.Headers["Access-Control-Allow-Origin"] = "*";'),
                           ("cors.go", 'w.Header()["Access-Control-Allow-Origin"] = []string{"*"}')):
            self.assertEqual(found(name, line + "\n"), [(1, "minor")], line)
        self.assertEqual(found("check.py", 'if response.headers["Access-Control-Allow-Origin"] == "*":\n    pass\n'), [])
        self.assertEqual(found("app.rb", "headers \"Access-Control-Allow-Origin\" => \"*\"\n"), [(1, "minor")])
        self.assertEqual(found("next.config.js", "{ key: \"Access-Control-Allow-Origin\", value: \"*\" },\n"), [(1, "minor")])
        self.assertEqual(found("Sources/App/M.swift", "response.headers[.accessControlAllowOrigin] = \"*\"\n"),
                         [(1, "minor")])
        self.assertEqual(found("public/api.php", "<?php\nheader('Access-Control-Allow-Origin: https://app.corp.internal');\n"),
                         [])


class WithdrawnFromGoAndCsharp(unittest.TestCase):
    """11 December: Go's new forms and C#'s EnableCors attribute are not read as shipped; other languages keep them."""

    def test_go_settings_and_one_string_are_not_read(self):
        for line in ("c := cors.New(cors.Options{AllowedOrigins: []string{\"*\"}})",
                     "config.AllowAllOrigins = true", "r.Use(cors.Default())", "e.Use(middleware.CORS())",
                     "AllowOrigins: []string{\"*\"},",
                     "AllowOriginFunc: func(origin string) bool { return true },",
                     "raw := \"X-A: 1\\n Access-Control-Allow-Origin: *\""):
            self.assertEqual(found("cmd/api/main.go", line + "\n"), [], line)

    def test_go_header_set_is_still_read(self):
        self.assertEqual(found("cmd/api/main.go", 'w.Header().Set("Access-Control-Allow-Origin", "*")\n'), [(1, "minor")])
        self.assertEqual(found("cmd/api/main.go", 'w.Header()["Access-Control-Allow-Origin"] = []string{"*"}\n'),
                         [(1, "minor")])

    def test_one_string_is_still_read_elsewhere(self):
        self.assertEqual(found("public/api.php", "<?php\nheader('Access-Control-Allow-Origin: *');\n"), [(2, "minor")])

    def test_csharp_enable_cors_is_not_read(self):
        self.assertEqual(found("src/Api/Controllers/A.cs", "[EnableCors(origins: \"*\", headers: \"*\", methods: \"*\")]\n"),
                         [])
        self.assertEqual(found("src/Api/WebApiConfig.cs", "var cors = new EnableCorsAttribute(\"*\", \"*\", \"*\");\n"), [])
        self.assertEqual(found("src/Api/Program.cs", "p.WithOrigins(\"*\");\n"), [(1, "minor")])


class LibraryDefaults(unittest.TestCase):

    def test_cors_package_default(self):
        self.assertEqual(found("src/server.js", "const cors = require('cors');\napp.use(cors());\n"), [(2, "minor")])
        self.assertEqual(found("src/server.ts", "import cors from '@koa/cors';\napp.use(cors());\n"), [(2, "minor")])

    def test_a_function_named_cors_elsewhere_is_not_read(self):
        self.assertEqual(found("src/server.js", "const { cors } = require('./policy');\napp.use(cors());\n"), [])

    def test_nest_and_fastify(self):
        self.assertEqual(found("src/main.ts", "app.enableCors();\n"), [(1, "minor")])
        self.assertEqual(found("src/main.ts", "app.enableCors({ origin: ['https://app.corp.internal'] });\n"), [])
        text = "await app.register(cors, {\n  origin: true,\n  credentials: true,\n});\n"
        self.assertEqual(found("src/server.ts", text), [(2, "major")])
        self.assertEqual([f.message for f in scan("src/server.ts", text)], [CORS_REFLECT_MESSAGE])
        self.assertEqual(found("src/build.ts", "const opts = { origin: true, sourcemap: false };\n"), [])

    def test_origin_callbacks(self):
        self.assertEqual(found("src/app.ts", "const o = {\n  origin: (origin, callback) => callback(null, true),\n};\n"),
                         [(2, "minor")])
        self.assertEqual(found("src/app.ts", "const o = {\n  origin: (origin, cb) => cb(null, allowed.includes(origin)),\n"
                               "};\n"), [])
        self.assertEqual(found("src/server.mjs", "app.use(cors({\n  origin: (ctx) => ctx.get(\"Origin\"),\n"
                               "  credentials: true,\n}));\n"), [(2, "major")])

    def test_mirroring_builders(self):
        mirror = "let cors = CorsLayer::new()\n    .allow_origin(AllowOrigin::mirror_request())\n"
        self.assertEqual(found("src/app.rs", mirror), [(2, "minor")])
        self.assertEqual([f.message for f in scan("src/app.rs", mirror)], [CORS_REFLECT_MINOR])
        self.assertEqual(found("src/main.rs", "allowed_origins: AllowedOrigins::all(),\nallow_credentials: true,\n"),
                         [(1, "major")])
        self.assertEqual(found("Sources/App/C.swift", "allowedOrigin: .originBased,\nallowCredentials: true,\n"),
                         [(1, "major")])
        self.assertEqual(found("bin/server.dart", "import 'package:shelf_cors_headers/shelf_cors_headers.dart';\n"
                               "final h = Pipeline().addMiddleware(corsHeaders());\n"), [(2, "minor")])
        self.assertEqual(found("bin/server.dart", "final h = Pipeline().addMiddleware(corsHeaders());\n"), [])

    def test_aiohttp(self):
        self.assertEqual(found("src/app.py", "cors = aiohttp_cors.setup(app, defaults={\n"
                               "    \"*\": aiohttp_cors.ResourceOptions(allow_credentials=True),\n})\n"), [(2, "major")])


class OriginSentBack(unittest.TestCase):
    """Withdrawn on 10 December (CORS_REFLECT_JH109): these tests switch the reading on, so its code stays tested."""

    def setUp(self):
        self.reading = switched_on("CORS_REFLECT_JH109")
        self.reading.__enter__()
        self.addCleanup(self.reading.__exit__, None, None, None)

    def test_through_a_variable(self):
        go = ("origin := r.Header.Get(\"Origin\")\nif origin != \"\" {\n"
              "\tw.Header().Set(\"Access-Control-Allow-Origin\", origin)\n"
              "\tw.Header().Set(\"Access-Control-Allow-Credentials\", \"true\")\n}\n")
        self.assertEqual(found("internal/cors.go", go), [(3, "major")])
        self.assertEqual([f.message for f in scan("internal/cors.go", go)], [CORS_REFLECT_MESSAGE])

    def test_without_credentials_it_is_minor(self):
        py = "origin = request.headers.get(\"Origin\")\nresponse.headers[\"Access-Control-Allow-Origin\"] = origin\n"
        self.assertEqual(found("app/cors.py", py), [(2, "minor")])
        self.assertEqual([f.message for f in scan("app/cors.py", py)], [CORS_REFLECT_MINOR])

    def test_read_on_the_same_line(self):
        self.assertEqual(found("app/controllers/application_controller.rb",
                               "response.headers[\"Access-Control-Allow-Origin\"] = request.headers[\"Origin\"]\n"),
                         [(1, "minor")])
        self.assertEqual(found("src/server.js", "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n"),
                         [(1, "minor")])

    def test_an_emptiness_test_is_not_a_check(self):
        cs = ("var origin = context.Request.Headers[\"Origin\"].ToString();\nif (!string.IsNullOrEmpty(origin))\n{\n"
              "    context.Response.Headers[\"Access-Control-Allow-Origin\"] = origin;\n}\n")
        self.assertEqual(found("src/Gw/Cors.cs", cs), [(4, "minor")])

    def test_php_and_constant_names(self):
        self.assertEqual(found("src/Api.php", "<?php\n$origin = $request->headers->get('Origin');\n"
                               "$response->headers->set('Access-Control-Allow-Origin', $origin);\n"), [(3, "minor")])
        self.assertEqual(found("src/main/kotlin/a/Cors.kt", "val origin = call.request.header(HttpHeaders.Origin) ?: return\n"
                               "call.response.header(HttpHeaders.AccessControlAllowOrigin, origin)\n"
                               "call.response.header(HttpHeaders.AccessControlAllowCredentials, \"true\")\n"),
                         [(2, "major")])
        self.assertEqual(found("Sources/App/S.swift", "let origin = req.headers.first(name: .origin) ?? \"*\"\n"
                               "response.headers.replaceOrAdd(name: .accessControlAllowOrigin, value: origin)\n"),
                         [(2, "minor")])

    def test_checked_against_a_list_is_not_reported(self):
        checks = [
            "if (allowed.includes(origin)) {",
            "if (ALLOWED.has(origin)) {",
            "if _allowedOrigins.Contains(origin) {",
            "if origin in ALLOWED_ORIGINS:",
            "if ALLOWED_ORIGINS.include?(origin)",
            "if _, ok := allowed[origin]; ok {",
            "if (in_array(origin, $allowed, true)) {",
            "if origin == config.FrontendOrigin {",
            "if (origin === 'https://app.corp.internal') {",
            "if (origin.endsWith('.corp.internal')) {",
            "if (isAllowedOrigin(origin)) {",
        ]
        for check in checks:
            text = ("origin = request.headers.get(\"Origin\")\n" + check + "\n"
                    "    response.headers[\"Access-Control-Allow-Origin\"] = origin\n")
            self.assertEqual(found("app/cors.py", text), [], check)

    def test_checked_before_it_was_copied(self):
        self.assertEqual(found("src/cors.js", "const allowedOrigin = allowlist.includes(req.headers.origin) ? "
                               "req.headers.origin : '';\nres.setHeader('Access-Control-Allow-Origin', allowedOrigin);\n"),
                         [])
        self.assertEqual(found("src/cors.js", "const allowedOrigin = req.headers.origin;\n"
                               "res.setHeader('Access-Control-Allow-Origin', allowedOrigin);\n"), [(2, "minor")])

    def test_a_value_from_elsewhere_is_not_reported(self):
        self.assertEqual(found("app/cors.py", "origin = settings.FRONTEND_ORIGIN\n"
                               "response.headers[\"Access-Control-Allow-Origin\"] = origin\n"), [])
        self.assertEqual(found("app/cors.py", "response.headers[\"Access-Control-Allow-Origin\"] = FRONTEND_ORIGIN\n"), [])
        self.assertEqual(found("app/cors.py", "origin = request.headers.get(\"Origin\")\norigin = settings.FRONTEND_ORIGIN\n"
                               "response.headers[\"Access-Control-Allow-Origin\"] = origin\n"), [])

    def test_reading_or_testing_the_header_is_not_setting_it(self):
        self.assertEqual(found("src/check.js", "const v = res.getHeader('Access-Control-Allow-Origin');\n"), [])
        self.assertEqual(found("src/check.js", "if (headers['Access-Control-Allow-Origin'] == origin) {}\n"), [])
        self.assertEqual(found("src/check.js", "if (res.headers['Access-Control-Allow-Origin'] == req.headers.origin) {}\n"),
                         [])

    def test_read_and_checked_on_the_header_line_or_above(self):
        self.assertEqual(found("src/server.js", "if (allowed.includes(req.headers.origin)) {\n"
                               "  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n}\n"), [])


class OriginSentBackWithdrawn(unittest.TestCase):

    def test_not_read_as_shipped(self):
        go = ("origin := r.Header.Get(\"Origin\")\nif origin != \"\" {\n"
              "\tw.Header().Set(\"Access-Control-Allow-Origin\", origin)\n"
              "\tw.Header().Set(\"Access-Control-Allow-Credentials\", \"true\")\n}\n")
        self.assertEqual(found("internal/cors.go", go), [])
        self.assertEqual(found("api/cors.py", "response.headers['Access-Control-Allow-Origin'] = request.headers['Origin']\n"),
                         [])

    def test_library_settings_that_mirror_every_origin_are_still_read(self):
        js = "import cors from 'cors'\napp.use(cors({ origin: true, credentials: true }))\n"
        self.assertEqual(found("src/server.js", js), [(2, "major")])
        self.assertEqual(found("src/main.rs", "let cors = CorsLayer::new().allow_origin(AllowOrigin::mirror_request());\n"),
                         [(1, "minor")])


class Credentials(unittest.TestCase):

    def test_spellings_that_allow_credentials(self):
        for line in ("'supports_credentials' => true,", "allow_credentials: true,", "SupportsCredentials = true;",
                     "\"Access-Control-Allow-Credentials\" => \"true\"",
                     "{ key: \"Access-Control-Allow-Credentials\", value: \"true\" },",
                     "headers.replaceOrAdd(name: \"Access-Control-Allow-Credentials\", value: \"true\")",
                     "call.response.header(HttpHeaders.AccessControlAllowCredentials, \"true\")"):
            self.assertEqual(found("src/main/java/a/Web.java", "registry.addMapping(\"/**\").allowedOrigins(\"*\");\n"
                                   + line + "\n"), [(1, "major")], line)


if __name__ == "__main__":
    unittest.main()
