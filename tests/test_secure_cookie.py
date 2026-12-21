"""JH164: a cookie sent without the Secure flag (CWE-614). A set_cookie or set_signed_cookie call given the constant
secure=False, or a framework's Secure setting for a cookie (SESSION_, CSRF_, REMEMBER_ or LANGUAGE_COOKIE_SECURE) given
the constant False, as an assignment, a dictionary entry or a keyword. A variable, an expression, secure=True, a
function's own default parameter and a name inside a string or comment are not reported."""
import json
import os
import shutil
import tempfile
import unittest

from _util import run_cli
from test_precision_422 import scan


class SecureCookie(unittest.TestCase):
    def test_set_cookie_with_secure_false(self):
        for src in ("resp.set_cookie('sid', token, secure=False)",
                    "response.set_signed_cookie('sid', token, salt='s', secure=False, httponly=True)",
                    "resp.set_cookie(\n    key='sid',\n    value=token,\n    httponly=True,\n    secure=False,\n)",
                    "set_cookie(resp, 'sid', token, secure=False)"):
            with self.subTest(src=src):
                f, = scan("JH164", src, "app.py")
                self.assertEqual((f.line, f.column, f.severity), (1, 1, "minor"))       # where the call starts
                self.assertIn("secure=False", f.message)

    def test_framework_settings_turned_off(self):
        # the column is where the assigned target, the dictionary key or the keyword starts
        for src, name, column in (("SESSION_COOKIE_SECURE = False", "SESSION_COOKIE_SECURE", 1),
                                  ("CSRF_COOKIE_SECURE: bool = False", "CSRF_COOKIE_SECURE", 1),
                                  ("app.config['SESSION_COOKIE_SECURE'] = False", "SESSION_COOKIE_SECURE", 1),
                                  ("settings.LANGUAGE_COOKIE_SECURE = False", "LANGUAGE_COOKIE_SECURE", 1),
                                  ("CONFIG = {'DEBUG': True, 'REMEMBER_COOKIE_SECURE': False}", "REMEMBER_COOKIE_SECURE",
                                   26),
                                  ("app.config.update(SESSION_COOKIE_SECURE=False)", "SESSION_COOKIE_SECURE", 19)):
            with self.subTest(src=src):
                f, = scan("JH164", src, "settings.py")
                self.assertEqual((f.line, f.column, f.severity), (1, column, "minor"))
                self.assertIn(name, f.message)

    def test_what_is_not_reported(self):
        for src in ("resp.set_cookie('sid', token, secure=True)",
                    "resp.set_cookie('sid', token, secure=settings.HTTPS)",
                    "resp.set_cookie('sid', token, secure=not DEBUG)",
                    "resp.set_cookie('sid', token)",
                    "resp.set_cookie('sid', token, secure=0)",
                    "def set_cookie(self, key, value='', secure=False, httponly=False):\n    pass",
                    "def set_cookie(self, token: str, secure=False):\n    self.token = token",
                    "client.connect(host, secure=False)",
                    "SESSION_COOKIE_SECURE = True",
                    "SESSION_COOKIE_SECURE = not DEBUG",
                    "SESSION_COOKIE_SECURE = 0",              # only the constant False, as for the keyword above
                    "SESSION_COOKIE_SECURE = os.environ.get('HTTPS') == '1'",
                    "SESSION_COOKIE_HTTPONLY = False",
                    "MY_SESSION_COOKIE_SECURE_NOTE = False",
                    "note = 'SESSION_COOKIE_SECURE = False'",
                    "# resp.set_cookie('sid', token, secure=False)",
                    "CONFIG = {'SESSION_COOKIE_SECURE': True}",
                    "app.config.update(SESSION_COOKIE_SECURE=True)"):
            with self.subTest(src=src):
                self.assertEqual(scan("JH164", src, "app.py"), [])

    def test_only_python_and_a_file_that_does_not_parse(self):
        self.assertEqual(scan("JH164", "res.cookie('sid', token, { secure: false })", "app.js"), [])
        self.assertEqual(scan("JH164", "print 'x'\nresp.set_cookie('sid', t, secure=False)", "old.py"), [])

    def test_two_on_one_line_and_a_wide_character_before(self):
        src = "é = (r.set_cookie('a', 1, secure=False), r.set_cookie('b', 2, secure=False))"
        self.assertEqual([(f.line, f.column) for f in scan("JH164", src, "app.py")],
                         [(1, src.index("r.set")+1), (1, src.rindex("r.set") + 1)])

    def test_a_byte_order_mark_is_the_first_character_of_line_one(self):
        src = "\ufeffr.set_cookie('a', 1, secure=False)\nr.set_cookie('b', 2, secure=False)"
        self.assertEqual([(f.line, f.column) for f in scan("JH164", src, "app.py")], [(1, 2), (2, 1)])

    def test_two_on_one_line_are_two_sarif_alerts(self):
        root = tempfile.mkdtemp(prefix="jh-cookie-")
        try:
            with open(os.path.join(root, "a.py"), "w", encoding="utf-8") as fh:
                fh.write("r.set_cookie('a', 1, secure=False); r.set_cookie('b', 2, secure=False)\n")
            run = json.loads(run_cli("scan", root, "--sarif", "--min-severity", "info", "--no-progress",
                                     "--rule", "JH164").stdout)["runs"][0]
            self.assertEqual({r["partialFingerprints"]["jankhunt42"] for r in run["results"]},
                             {"JH164:a.py:1:1", "JH164:a.py:1:37"})
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
