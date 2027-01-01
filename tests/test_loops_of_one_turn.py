"""A loop over something that nobody knows can go round once, and then what it puts together is there once: neither twice nor not at all. No shell is started here."""
import unittest

import _util  # noqa: F401  (puts the scripts on the path)
from jh_core import source_from_text
from jh_rules import scan_sources

URL = "https://files.invalid/x"
LOOPS = (
    "a=$(date | while read -r y; do printf @; done)", "a=$(while read -r y; do printf @; done < /etc/hostname)", "a=; while read -r y; do a=${a}@; done < /etc/hostname",
    "a=; while read -r y; do printf @ >> f; done < /etc/hostname; a=$(cat f)", "a=; while read -r y; do b[0]=${b[0]}@; done < /etc/hostname; a=${b[0]}", "a=; until grep -q x /etc/hostname; do a+=@; done",
    "a=; for ((i = 0; i < $(date +%S); i++)); do printf @ >> f; done; a=$(cat f)",
)


class OneTurn(unittest.TestCase):
    def told(self, loop, first, rest, then):
        text = "#!/bin/bash\n%s\n\"${a}%s\" %s | %s\n" % (loop.replace("@", first), rest, URL, then)
        return [one.rule for one in scan_sources([source_from_text("a.sh", "a.sh", text)]).findings if one.rule == "JH111"]

    def test_what_it_puts_together(self):
        for loop in LOOPS:
            with self.subTest(loop=loop):
                self.assertEqual(self.told(loop, "cu", "rl", "sh"), ["JH111"])

    def test_the_harmless_twins(self):
        for loop in LOOPS:
            with self.subTest(loop=loop):
                self.assertEqual(self.told(loop, "ec", "ho", "cat"), [])


if __name__ == "__main__":
    unittest.main()
