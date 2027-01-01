"""No attribute that a method sets on self has the name of a method of the same class, of a class above it or of one below it. Where one does
(self.whole = [...] in a class that has def whole), whoever calls the method afterwards fails - and only on the input that reaches that call."""
import ast
import glob
import os
import unittest

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")


def shadowed(sources):
    """`sources`: the text of every module by its name. The attributes that hide a method: one line for each"""
    classes = {}                                                    # module:name -> the classes above it as written, its methods, what is set on self
    for module, text in sorted(sources.items()):
        for node in ast.walk(ast.parse(text)):
            if not isinstance(node, ast.ClassDef):
                continue
            bases = [(module, b.id if isinstance(b, ast.Name) else b.attr if isinstance(b, ast.Attribute) else "") for b in node.bases]
            methods, attrs = set(), {}
            for item in node.body:
                if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if not any(isinstance(d, ast.Name) and d.id == "property" or isinstance(d, ast.Attribute) and d.attr in ("setter", "getter")
                           for d in item.decorator_list):
                    methods.add(item.name)
                for sub in ast.walk(item):
                    targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target] if isinstance(sub, (ast.AnnAssign, ast.AugAssign)) else []
                    for target in targets:
                        for one in ast.walk(target):
                            if isinstance(one, ast.Attribute) and isinstance(one.value, ast.Name) and one.value.id == "self" and \
                                    isinstance(one.ctx, ast.Store):
                                attrs.setdefault(one.attr, "%s:%d" % (module, one.lineno))
            classes["%s:%s" % (module, node.name)] = (bases, methods, attrs)

    def named(module, base):
        """The class that a base is: one of the same module, or the only one of that name in the others"""
        if "%s:%s" % (module, base) in classes:
            return "%s:%s" % (module, base)
        some = [key for key in classes if key.partition(":")[2] == base]
        return some[0] if len(some) == 1 else None

    def above(name, seen):
        for module, base in classes[name][0]:
            key = named(module, base)
            if key is not None and key not in seen:
                seen.add(key)
                above(key, seen)
        return seen

    family = {name: above(name, {name}) for name in classes}
    found = set()
    for name, (_, _, attrs) in classes.items():
        for other in family[name] | {one for one in classes if name in family[one]}:
            for attr, where in attrs.items():
                if attr in classes[other][1]:
                    found.add("%s.%s is set at %s, and %s has a method of that name" % (name, attr, where, other))
    return sorted(found)


class NoShadowedMethods(unittest.TestCase):

    def test_none_in_the_scripts(self):
        sources = {}
        for path in sorted(glob.glob(os.path.join(SCRIPTS, "jh_*.py"))):
            with open(path, encoding="utf-8") as f:
                sources[os.path.basename(path)] = f.read()
        self.assertGreater(len(sources), 50)
        # jh_flowcore's engine takes the other reading of a name on purpose, where a file has a star import (see its __init__)
        meant = "jh_flowcore.py:_Engine.lookup is set at "
        self.assertEqual([one for one in shadowed(sources) if not one.startswith(meant)], [])

    def test_one_is_seen(self):
        above = "class Base:\n    def whole(self, value):\n        return value\n"
        below = "from a import Base\n\n\nclass Reader(Base):\n    def __init__(self):\n        self.whole = []\n"
        self.assertEqual(len(shadowed({"a.py": above, "b.py": below})), 1)
        self.assertEqual(len(shadowed({"a.py": above + "\n\nclass Reader(Base):\n    def __init__(self):\n        self.whole: list = []\n"})), 1)
        self.assertEqual(shadowed({"a.py": above, "b.py": below.replace("self.whole", "self.all_of_it")}), [])
        self.assertEqual(shadowed({"a.py": above.replace("def whole", "def other"), "b.py": below}), [])

    def test_set_in_the_class_above(self):
        above = "class Base:\n    def __init__(self):\n        self.reads = 0\n"
        below = "from a import Base\n\n\nclass Reader(Base):\n    def reads(self):\n        return 1\n"
        self.assertEqual(len(shadowed({"a.py": above, "b.py": below})), 1)


if __name__ == "__main__":
    unittest.main()
