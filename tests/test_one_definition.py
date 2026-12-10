"""No module defines the same function or class twice at its top level: the second definition silently replaces the
first for every caller in the module, so a helper added for one rule can change another rule's findings."""
import ast
import os
import unittest
from collections import Counter

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")


class OneDefinition(unittest.TestCase):

    def test_no_function_or_class_defined_twice(self):
        twice = []
        for name in sorted(os.listdir(SCRIPTS)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(SCRIPTS, name), encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), name)
            counts = Counter(n.name for n in tree.body
                             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
            twice += ["%s: %s" % (name, d) for d, c in counts.items() if c > 1]
        self.assertEqual(twice, [])


if __name__ == "__main__":
    unittest.main()
