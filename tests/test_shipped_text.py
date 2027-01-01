"""What the release check calls an address in a shipped file"""
import unittest

import _util  # noqa: F401  (puts the scripts on the path)
import jh_selftest

AT = "@"            # (written like this no address stands in this file)


class Addresses(unittest.TestCase):
    def test_an_address_is_found_wherever_it_stands(self):
        one = "jo.doe" + AT + "some-company.org"
        for text in (one, "mail " + one + " now", "'x = 1\\n" + one + "'", "\\t" + one, "a\\r\\n" + one + "\\n", "<" + one + ">", "mailto:" + one):
            with self.subTest(text=text.replace(AT, " at ")):
                self.assertEqual(jh_selftest._addresses_in(text), [one])

    def test_what_is_no_address(self):
        for text in ("def f():\\n" + AT + "functools.wraps(g)", "import a\\n" + AT + "app.route('/')", "https://user:pw" + AT + "some-host.org/x", "a" + AT + "corp.example.com",
                     "noreply" + AT + "some-company.org", "npm i left-pad" + AT + "1.3.0"):
            with self.subTest(text=text.replace(AT, " at ")):
                self.assertEqual(jh_selftest._addresses_in(text), [])


if __name__ == "__main__":
    unittest.main()
