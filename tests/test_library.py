"""What jh_library says of the functions of a language: whether what they give is made of what they are given and of nothing else.

A wrong yes is a value taken for known that the clock, the machine or a file decides; a wrong no, a hidden text that nobody follows."""
import ast
import unittest

import _util  # noqa: F401  (puts the scripts on the path)
import jh_library as lib
import jh_pytext
import jh_runpy

# question: (these are, these are not)
SAID = {
    "asks_the_clock": (["%A", "%-d", "x%^b", "%Y-%m"], ["", "eval", "100%", "A"]),
    "in_python": (["base64.b64decode", "sqlite3.connect", "json.loads", "random.choice", "os.path.join", "pathlib.PurePath().name", "datetime.date.fromisoformat"],
                  ["os.getenv", "os.listdir", "time.time", "datetime.date.today", "socket.recv", "no_such_module.join"]),
    "is_a_py_constant": (["signal.SIGINT", "os.sep"], ["os.getcwd", "no_such_module.SIGINT"]),
    "tells_who_calls": (["inspect.stack"], ["inspect.cleandoc"]),
    "takes_a_file": (["open", "xml.etree.ElementTree.parse", "configparser.ConfigParser().read"], ["ast.parse", "io.StringIO().read", "base64.b64decode"]),
    "makes_an_empty_one": (["queue.Queue", "collections.defaultdict", "collections.OrderedDict", "Queue"], ["time.time", "os.getcwd", "input"]),
    "in_script": (["Math.max", "String.fromCharCode", "document", "document.createElement", "document.createTextNode", "document.implementation", "path.join", "os.EOL",
                   "url.parse", "crypto.createHash", "crypto", "Date.UTC"],
                  ["Math.random", "Date.now", "document.cookie", "document.creator", "document.title", "path.resolve", "url.pathToFileURL", "os.hostname", "os.userInfo",
                   "crypto.randomUUID", "crypto.getRandomValues", "fs.readFileSync", "location.hash", "nothing.max"]),
    "tells_the_time": (["Date", "DateTimeFormat"], ["Map", "String"]),
}


class Library(unittest.TestCase):
    def test_what_it_says(self):
        for question, (yes, no) in SAID.items():
            for wanted, names in ((True, yes), (False, no)):
                for name in names:
                    with self.subTest(question=question, name=name):
                        self.assertIs(bool(getattr(lib, question)(name)), wanted)

    def test_each_way_to_import(self):
        """Every function of the library that is worked out is found, whichever way its module comes in"""
        class Run(jh_runpy.PyRun):
            def library(self, name, args, named):
                self.asked_for.add(name)
                return super().library(name, args, named)
        asked = 0
        for full in sorted({name for name in (*jh_pytext._FUNCTIONS, *jh_runpy._DOES) if "." in name}):
            module, _, last = full.rpartition(".")
            begin, _, inner = module.rpartition(".")
            for text in ("import %s\n%s('a')\n" % (module, full), "import %s as x\nx.%s('a')\n" % (module, last), "from %s import %s as g\ng('a')\n" % (module, last),
                         "import importlib\nimportlib.import_module(%r).%s('a')\n" % (module, last), "import %s\ngetattr(%s, %r)('a')\n" % (module, module, last),
                         "from %s import %s\n%s.%s('a')\n" % (begin, inner, inner, last) if begin else ""):
                if text:
                    run = Run(ast.parse(text), ["eval"])
                    run.asked_for = set()
                    run.work_out()
                    asked += 1
                    self.assertTrue({full, jh_runpy._SAME.get(full, full)} & run.asked_for, text)
        self.assertGreater(asked, 900)

    def test_the_letters_of_php(self):
        self.assertTrue(lib.asks_the_clock("l", True))
        self.assertTrue(lib.asks_the_clock("Y-m", True))
        self.assertFalse(lib.asks_the_clock("\\e\\v\\a\\l", True))     # (with a sign before it a letter is only a letter)
        self.assertFalse(lib.asks_the_clock("l", False))
        self.assertFalse(lib.asks_the_clock("%q", True))

    def test_the_constants_of_ruby(self):
        for module, name, wanted in (("File", "SEPARATOR", True), ("", "RUBY_VERSION", True), ("Float", "INFINITY", True), ("", "SEPARATOR", False), ("Net", "HTTP", False),
                                     ("File", "Stat", False), ("Mine", "SEPARATOR", False), ("File", "RUBY_VERSION", True), ("Mine", "RUBY_VERSION", False)):
            with self.subTest(module=module, name=name):
                self.assertIs(lib.is_a_ruby_constant(module, name), wanted)

    def test_what_asks_the_world_in_ruby(self):
        for name, bare, path, wanted in (
                ("rand", False, "Random.new", False), ("rand", False, "Random.new_seed", False), ("rand", False, "Random.rand", True), ("rand", False, "Random.net", True),
                ("rand", False, "Mine.new", True), ("read", False, "StringIO.new", False), ("read", False, "File.new", True), ("read", False, "URI.open", True), ("read", False, "", True),
                ("getenv", False, "StringIO.new", True), ("parse", True, "", True), ("parse", False, "", False), ("order!", True, "", True), ("upcase", True, "", False),
                ("upcase", False, "", False), ("mtime", False, "File.stat", True)):
            with self.subTest(name=name, bare=bare, path=path):
                self.assertIs(lib.ruby_asks(name, bare, path), wanted)


if __name__ == "__main__":
    unittest.main()
