"""A name defined twice at the top of a module: the later one takes the place of the earlier one everywhere, silently."""
import ast
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def defined_twice(source):
    seen, twice = set(), []
    for node in ast.parse(source).body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        # NAME = f(NAME) builds on the earlier one, and says so
        used = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)} if targets and node.value else set()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
        for name in names:
            if name in seen and name not in used:
                twice.append(name)
            seen.add(name)
    return twice


class OneNameOneMeaning(unittest.TestCase):
    def test_in_every_module(self):
        for path in [*sorted(SCRIPTS.glob("*.py")), SCRIPTS / "jankhunt42"]:
            with self.subTest(module=path.name):
                self.assertEqual(defined_twice(path.read_text(encoding="utf-8")), [])

    def test_it_sees_one(self):
        self.assertEqual(defined_twice("A = 1\ndef f(): pass\nA = 2\n"), ["A"])
        self.assertEqual(defined_twice("def f(): pass\nclass f: pass\n"), ["f"])
        self.assertEqual(defined_twice("A = 1\nA = A + 1\ndef f():\n    b = 1\n    b = 2\n"), [])


if __name__ == "__main__":
    unittest.main()
