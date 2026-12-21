"""The self-test's privacy check finds email addresses in shipped files, and not the letter of an escape before a
decorator in code written as text (`"...\\n@app.route(...)"`, as the value-flow tests write whole files)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import jh_selftest  # noqa: E402

AT = "@"            # (addresses are put together here, so that this file holds none for the check to find)


class EmailsIn(unittest.TestCase):
    def test_an_escape_before_a_decorator_is_not_an_address(self):
        text = 'code = "import flask\\n' + AT + 'app.route(\\"/x\\")\\ndef view():\\n    pass\\n"'
        self.assertEqual(jh_selftest._emails_in(text), [])

    def test_an_address_after_an_escape_is_found_without_its_letter(self):
        text = 'msg = "Contact:\\ndev' + AT + 'corp-mail.test.org"'
        self.assertEqual(jh_selftest._emails_in(text), ["dev" + AT + "corp-mail.test.org"])

    def test_a_plain_address_is_found(self):
        self.assertEqual(jh_selftest._emails_in("owner: ops" + AT + "corp-mail.test.org"),
                         ["ops" + AT + "corp-mail.test.org"])

    def test_allowed_domains_noreply_and_url_userinfo_are_not(self):
        text = "a" + AT + "example.com b" + AT + "sub.example.org noreply" + AT + "corp.test.org " \
               "postgres://user:pw" + AT + "db.internal.test.org/x"
        self.assertEqual(jh_selftest._emails_in(text), [])


if __name__ == "__main__":
    unittest.main()
