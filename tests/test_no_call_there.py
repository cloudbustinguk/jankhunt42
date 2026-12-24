"""What only looks like a use of the thing a rule names: a table of ciphers, a name put into a text, a Ruby pattern that
says "eval", a PHP method declared under the name of a call. Each comes with the ways to write the real thing next to it, so
that none of the exceptions is a place to hide in."""
import time
import unittest
from unittest import mock

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_core
import jh_rules

TABLE = ('const F = {\n  "one": {\n    say: "Use AES",\n    fix: (l) => l.replace(/DES/g, "AES")\n  },\n'
         '  "ecb-mode": {\n    fix: (l) => l.replace(/ECB/g, "GCM")\n  }\n};\n')
CIPHERS = (
    (False, TABLE),
    (True, "const c = crypto.createCipheriv(\n  'des-ede3-cbc',\n  k, i);\n"),
    (True, "const F = {\n  a: { x: 1 },\n  b: DES.encrypt(\n    t, k),\n  c: { mode: 2 }\n};\n"),
    (True, "f({ a: { b: 1 } }, CryptoJS.DES\n  .encrypt(t, k));\n"),
    (True, "f(CryptoJS.algo\n  .DES, { mode: 1 });\n"),
    (True, "const M = { a: CryptoJS.DES }; M.a.encrypt(t, k);\n"),          # on one line it was always reported
)
VALIDATOR = "Client.DangerousAcceptAnyServerCertificateValidator"
CERTIFICATES = (
    (False, 'class P { const string W = $"Off by {nameof(%s)} here"; }\n'),
    (True, 'class P { void F() { h.Check = %s; } }\n'),
    (True, 'class P { void F() { L($"a {nameof(A)}"); h.Check =\n  %s; } }\n'),
    (True, 'class P { void F() { L($"a {(h.Check = %s)}"); } }\n'),
    (True, 'class P { void F() { L($"a {nameof(A)} {(h.Check = %s)}"); } }\n'),
)
PATTERNS = (
    (False, "assert_match(/Never eval a prompt/, last)\n"),
    (False, "assert_match(/\\A\\d{4}\\/ Never eval a prompt\\z/,\n   last)\n"),
    (False, "x =~ /a/ && y =~ /never eval b/\n"),
    (True, "x = a / b; eval c / d\n"),
    (True, "x = l.reduce(:/); eval b; c = d / e\n"),
    (True, "x = ?/; eval b; c = d / e\n"),
    (True, "x = ?,/ 2; eval b / 3\n"),
    (True, "x = $, / 2; eval b / 3\n"),
    (True, "split $/; eval b; c = 1 / 2\n"),
    (True, "x = (/a #{eval b} c/)\n"),
    (True, "x = [/a/]; eval b; y = [/c/]\n"),
    (True, "x = %r{/}; eval b; y = 1 / 2\n"),
    (True, "y = %r{\n , / }; eval b; c / d\n"),
    (True, "y = /abc (\n , /; eval b; c / d\n"),
    (True, "puts /abc\n;/; eval b; c = 1 / 2\n"),
    (True, "puts /a,/; eval b; c = 1 / 2\n"),
    (True, "x = a.b! / 2; eval b; c = 1 / 2\n"),
    (True, "x = (:== / 1 rescue 0); eval b; y = 2 / 1\n"),
)
METHODS = (
    (False, "class A { public function unserialize($d) { return 1; } }"),
    (False, "class A { function &unserialize($d) { return 1; } }"),
    (True, "class A { function unserialize($d) { return unserialize($d); } }"),
    (True, "$function = unserialize($d);"),
    (True, "$a->function; unserialize($d);"),
    (True, "/* function */ unserialize($d);"),
    (True, "'function' . unserialize($d);"),
)


def found(name, text, rule):
    return [f.line for f in jh_rules.scan_sources([jh_core.source_from_text(name, name, text)]).findings if f.rule == rule]


@mock.patch.dict(jh_rules.SECOND_READING_NAMED_ONLY, clear=True)
class NoCallThere(unittest.TestCase):
    def each(self, table, name, rule, put=lambda text: text):
        for wanted, text in table:
            with self.subTest(text=text):
                self.assertEqual(bool(found(name, put(text), rule)), wanted)

    def test_two_entries_of_a_table_are_no_cipher(self):
        self.each(CIPHERS, "a.js", "JH107")

    def test_a_name_put_into_a_text(self):
        self.each(CERTIFICATES, "a.cs", "JH105", lambda text: text % VALIDATOR)

    def test_a_ruby_pattern_that_says_eval(self):
        self.each(PATTERNS, "a.rb", "JH102")

    def test_a_php_method_of_that_name(self):
        self.each(METHODS, "a.php", "JH106", lambda text: "<?php\n" + text + "\n")

    def test_long_lines_take_no_longer(self):
        for text in ("x = (/a/); eval b; " * 5000, "x = /" + "a eval b " * 10000 + "/\n", "(/a/ " * 20000 + "eval b/ ", "a / " * 30000 + " eval b/"):
            began = time.time()
            found("a.rb", text, "JH102")
            self.assertLess(time.time() - began, 8, text[:30])


if __name__ == "__main__":
    unittest.main()
