"""Runs a small Python program with stand-ins for everything it does not hold itself, and notes what each call is given.

The programs of the value-flow tests name databases, web frameworks and libraries that are not there. Here whatever is not in
the program, nor in one of a few harmless modules of Python, is an Outside: a text from outside the program that can also be
called, looked into, gone through and entered. It may fail, and it may change what it is given, as code nobody has read may.

A World fixes what one run is like: which texts come from outside (some hold MARK, some are words the program itself asks for),
what a library answers, when it fails. Nothing a program does reaches the machine: there is no real `os`, `subprocess`, `open`
or `input` in it, and what it runs with `eval` or `exec` runs in the same place."""
import ast
import asyncio
import builtins
import contextlib
import functools
import importlib
import inspect
import itertools
import math
import pathlib
import posixpath
import random
import sys
import types
import warnings

MARK = "甲"                                                  # a character no program writes
NUMBER = 902107                                             # ... and a number (a text may be repeated that often)
STEPS = 4000                                                # a run that does more is ended
# modules a program may have as they are: they reach nothing outside
PLAIN = ("abc", "ast", "base64", "binascii", "bisect", "calendar", "codecs", "collections", "collections.abc", "contextlib",
         "copy", "csv", "dataclasses", "datetime", "decimal", "difflib", "enum", "fractions", "functools", "hashlib", "heapq",
         "html", "inspect", "io", "ipaddress", "itertools", "json", "keyword", "math", "ntpath", "numbers", "operator",
         "posixpath", "pprint", "random", "re", "reprlib", "secrets", "shlex", "statistics", "string", "string.templatelib",
         "struct", "textwrap", "threading", "time", "types", "typing", "unicodedata", "uuid", "warnings", "weakref", "zlib")
REAL = {}
for _name in PLAIN + ("urllib.parse",):
    with contextlib.suppress(ImportError):                  # (one of a later Python)
        REAL[_name] = importlib.import_module(_name)
# what the classes and functions of these modules hold, to mend them when a program stores into one
WHOLE = dict((held, dict(vars(held))) for module in REAL.values() for held in list(vars(module).values())
             if isinstance(held, (type, types.FunctionType)) and getattr(held, "__module__", None) in REAL)
# ... and the modules a data class looks up by their name, to read an annotation that is written as a text
LOOKED_UP = ("dataclasses", "typing")
# calls that leave what they are given as it was, by the last part of their name
SINKS = frozenset("run call check_call check_output Popen system popen execute executemany executescript exec_driver_sql raw "
                  "extra getoutput getstatusoutput create_subprocess_exec create_subprocess_shell execv execl execvp execlp "
                  "spawnv spawnl".split())
# ... of those, the ones that run all they are given, not only what comes first
RUN_ALL = frozenset("create_subprocess_exec execv execl execvp execlp spawnv spawnl".split())
# keywords of a call that are no part of the text it runs
ASIDE = frozenset("env params parameters cwd input stdin stdout stderr shell check timeout text encoding errors bufsize".split())


class Ended(BaseException):
    """The run did more than STEPS."""


class World(object):
    """What one run is like, by its seed."""

    def __init__(self, seed, program, keeps=(), never=()):
        tree = ast.parse(program)
        self.random = random.Random(seed)
        self.calls = []                                     # (place, did the text it runs hold something from outside?)
        self.steps = 0
        self.decorated = []                                 # functions handed to something from outside
        self.kept = []                                      # whatever else was, where a library holds on to it
        self.modules = {}                                   # Python's own modules, as this run has them
        self.stores = any(isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load) for n in ast.walk(tree)) or any(
            word in program for word in ("setattr", "vars", "__dict__", "delattr"))
        self.fails = self.random.random() < 0.5             # whether a library may fail in this run
        self.keeps = SINKS | frozenset(keeps)               # names of functions that change nothing they are given
        self.never = frozenset(never)                       # names of functions that do not return
        self.words = sorted(set(n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)
                                and isinstance(n.value, str) and 0 < len(n.value) < 40))[:30] + ["1", "a"]
        modules = set((a.asname or a.name).split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names)
        # (what a star import may bind: the engine takes it that it does not put something else under a module's name)
        self.names = sorted(set(n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id[:2] != "__") - modules)
        self.attributes = sorted(set(n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr[:2] != "__"))
        self.asked = set(n.id for n in ast.walk(tree) if isinstance(n, ast.Name)) | set(self.attributes)
        self.places = {}                                    # code -> where each of its instructions stands
        self.texts = [str(NUMBER)] + (["[\"%s\"]" % MARK, "{%s}" % ", ".join(
            "\"%s\": \"%s\"" % (w, MARK) for w in self.words if w.isidentifier())] if "json" in program else [])

    def text(self):
        """The next text from outside."""
        k = self.random.random()
        if k < 0.1:                                         # (what a test that looks at a part of it lets through)
            word = self.random.choice(self.words)
            return self.random.choice((word + MARK, MARK + word, word + " " + MARK, word + "\n" + MARK))
        return (MARK * 4 if k < 0.42 else MARK if k < 0.52 else "" if k < 0.58 else self.random.choice(self.texts) if k < 0.68
                else self.random.choice(self.words))

    def answer(self, given):
        """What a function of a library hands back: a text most often, or nothing, a number, a list; what it was given now,
        or before."""
        k = self.random.random()
        if k < 0.8:
            return Outside()
        if k < 0.86 and given:
            return given[0]
        if k < 0.92 and self.kept:
            return self.random.choice(self.kept)
        return self.random.choice((None, True, False, NUMBER, [Outside()], {"a": Outside()}))

    def tick(self, n=1):
        self.steps += n
        if self.steps > STEPS:
            raise Ended()

    def place(self):
        """(line, column, last line, last column) of the program's call that is being made."""
        frame = sys._getframe(2)
        while frame is not None and frame.f_code.co_filename != "<program>":
            frame = frame.f_back
        if frame is None:
            return None
        code = frame.f_code
        if code not in self.places:
            self.places[code] = [(p[0], p[2], p[1], p[3]) for p in code.co_positions()]
        return self.places[code][frame.f_lasti // 2]


HERE = [None]                                               # the World of the run


def from_outside(thing, depth=0):
    if isinstance(thing, (str, bytes)):
        text = thing if isinstance(thing, str) else thing.decode("utf-8", "replace")
        return MARK in text or str(NUMBER) in text
    if depth < 4 and isinstance(thing, dict):
        return any(from_outside(x, depth + 1) for pair in thing.items() for x in pair)
    return depth < 4 and isinstance(thing, (list, tuple, set)) and any(from_outside(x, depth + 1) for x in thing)


METHODS = (types.FunctionType, classmethod, staticmethod, property)


def _of_program(cls):
    return isinstance(cls, type) and type.__getattribute__(cls, "__module__") == "program"


def _bodies(cls):
    """What the bodies of a class of the program, and of those above it, bind: [(name, what)]"""
    return [(name, held) for c in type.__getattribute__(cls, "__mro__") if _of_program(c)
            for name, held in type.__getattribute__(c, "__dict__").items() if name[:2] != "__"]


def callables(thing, depth=0):
    """The functions, methods and classes of the program in what a library is given: it may call them, now or later."""
    if isinstance(thing, functools.partial):
        thing = thing.func
    if isinstance(thing, (types.FunctionType, types.MethodType, type)):
        return [thing]
    if depth < 3 and type(thing) in (list, tuple, set, dict):
        return [f for x in (thing.values() if type(thing) is dict else list(thing)) for f in callables(x, depth + 1)]
    return []


def keep(thing):
    """`thing` was stored in something of a library, which has it from now on."""
    if type(thing) in (list, dict, set, tuple) or _of_program(thing) or _of_program(type(thing)):
        HERE[0].kept.append(thing)
        change(thing)


def _touch(thing, cls, depth):
    """Code nobody has read has an object of a class of the program (or the class): it stores to its fields, those that only
    stand in the class body too, and calls its methods."""
    pick = HERE[0].random
    bodies = _bodies(cls)
    own = () if thing is cls else getattr(thing, "__dict__", ())
    for name in dict.fromkeys(list(own) + [name for name, held in bodies if not isinstance(held, METHODS + (type,))]):
        if name in own:
            change(own[name], depth + 1)
        if pick.random() < 0.7:
            with contextlib.suppress(Exception):
                setattr(thing, name, Outside())
    methods = [name for name, held in bodies if isinstance(held, METHODS[:3])]
    if thing is not cls and methods and pick.random() < 0.3:
        with contextlib.suppress(Exception):
            method = getattr(thing, pick.choice(methods))
            _quietly(method, *_arguments(method))


def change(thing, depth=0):
    """What code nobody has read may do to what it is given."""
    world = HERE[0]
    pick = world.random
    if depth == 0 and pick.random() < 0.3 and (type(thing) in (list, dict, set) or _of_program(type(thing))):
        world.kept.append(thing)
    if depth > 2 or pick.random() < 0.35:
        return
    if type(thing) in (list, tuple):
        for x in thing:
            change(x, depth + 1)
    if type(thing) is list:
        if not thing or pick.random() < 0.5:
            thing.append(Outside())
        else:
            thing[pick.randrange(len(thing))] = Outside()
    elif type(thing) is dict:
        for key in list(thing):
            change(thing[key], depth + 1)
            if pick.random() < 0.6:
                thing[key] = Outside()
        if pick.random() < 0.3:
            thing[Outside()] = Outside()
    elif type(thing) is set:
        thing.add(Outside())
    elif _of_program(type(thing)) and not isinstance(thing, (type, str)):
        _touch(thing, type(thing), depth)
    elif _of_program(thing):
        _touch(thing, thing, depth)


class Outside(str):
    """A text from outside, and anything else code nobody has read may hand back."""

    def __new__(cls, *_given, **named):
        return str.__new__(cls, named["text"] if "text" in named else HERE[0].text())

    def __init__(self, *_given, **named):
        self.name = named.get("name", "")                   # what it was called where it was taken from
        self.of = named.get("of")                           # the object of the program it was taken from

    def __call__(self, *given, **named):
        world = HERE[0]
        world.tick()
        world.calls.append((world.place(), any(from_outside(x) for x in (given if self.name in RUN_ALL else given[:1]) + tuple(
            v for k, v in named.items() if k not in ASIDE))))
        functions = [f for x in given + tuple(named.values()) for f in callables(x)]
        if self.name not in world.keeps:
            for x in given + tuple(named.values()):
                change(x)
            if world.kept and world.random.random() < 0.3:
                change(world.random.choice(world.kept), 1)
            if self.of is not None:
                change(self.of)
            if not functions and world.random.random() < (0.6 if self.name == "fail" else 0.1 if world.fails else 0):
                raise world.random.choice((ValueError, KeyError, OSError, TypeError))("the library failed")
        if self.name == "open":
            return Outside(name="open")
        if self.name == "text" and len(given) == 1 and type(given[0]) is str:
            return given[0]                                 # (a statement's text, as a query builder takes it)
        for x in functions:
            if (len(given) == 1 and not named) or world.random.random() < 0.5:
                world.decorated.append(x)
        if len(given) == 1 and not named and callables(given[0]) == [given[0]]:
            return given[0]                                 # (a decorator)
        return Outside() if self.name in world.keeps else world.answer(given)

    def __getattr__(self, name):
        if name[:2] == "__" and name[-2:] == "__":
            raise AttributeError(name)
        HERE[0].tick()
        return Outside(name=name)

    def __getitem__(self, key):
        HERE[0].tick()
        return str.__getitem__(self, key) if isinstance(key, slice) else Outside()

    def __setitem__(self, _key, value):
        keep(value)

    def __setattr__(self, name, value):
        str.__setattr__(self, name, value)
        keep(value)

    def __delitem__(self, key):
        pass

    def __iter__(self):
        HERE[0].tick()
        return iter([Outside() for _ in range(HERE[0].random.randint(0, 2))])

    def __enter__(self):
        return Outside()

    def __exit__(self, *_error):
        return self.name != "open" and HERE[0].random.random() < 0.5

    async def __aenter__(self):
        return Outside()

    async def __aexit__(self, *_error):
        return HERE[0].random.random() < 0.5

    def __await__(self):
        return _done().__await__()

    def __aiter__(self):
        return _several()

    def __mro_entries__(self, _bases):
        return (library_class(),)

    def __hash__(self):
        return str.__hash__(self)

    def keys(self, *_given):
        pick = HERE[0].random
        return pick.choice((["a"], ["a", "b"], [w for w in HERE[0].words if w.isidentifier()][:3] or ["a"], []))

    def items(self, *_given):
        return [(Outside(), Outside())]

    def values(self, *_given):
        return [Outside()]


async def _done():
    return Outside()


async def _several():
    for _ in range(HERE[0].random.randint(0, 2)):
        yield Outside()


class _Class(type):
    def __getattr__(cls, name):
        if name[:2] == "__":
            raise AttributeError(name)
        return Outside(name=name)


class _Base(metaclass=_Class):
    def __init__(self, *_given, **_named):
        change(self)                                        # (settings read from the environment, say)

    def __getattr__(self, name):
        if name[:2] == "__":
            raise AttributeError(name)
        return Outside(name=name, of=self)


def library_class():
    """A class of a library: it may have any attribute the program asks for."""
    world = HERE[0]
    return _Class("LibraryClass", (_Base,), dict((n, Outside(name=n)) for n in world.attributes if world.random.random() < 0.8))


class Library(types.ModuleType):
    def __setattr__(self, name, value):
        types.ModuleType.__setattr__(self, name, value)
        keep(value)

    def __getattr__(self, name):
        world = HERE[0]
        if name == "__all__":                               # (what `from lib import *` binds)
            return [n for n in world.names if world.random.random() < 0.5]
        if name[:2] == "__":
            raise AttributeError(name)
        if self.__name__ + "." + name not in world.never:
            return Outside(name=name)

        def ends(*given, **_named):
            world.calls.append((world.place(), any(from_outside(x) for x in given[:1])))
            raise SystemExit(1)
        return ends


class Path(pathlib.PurePosixPath):
    """pathlib.Path: its parts are its own; what it reads, where it stands and what lies in it come from outside."""

    def _outside(self, *_given, **_named):
        return Outside()

    def _within(self, *_given, **_named):
        return [Path(self, str(Outside()) or "x") for _ in range(HERE[0].random.randint(0, 2))]

    def _elsewhere(self, *_given, **_named):
        return Path("/" + (str(Outside()) or "x"), self.name or "x")

    def _maybe(self, *_given, **_named):
        return HERE[0].random.random() < 0.5

    def _nothing(self, *_given, **_named):
        return None

    def open(self, *_given, **_named):
        return Outside(name="open")

    def rename(self, other):
        return Path(other)

    @classmethod
    def cwd(cls):
        return Path("/" + (str(Outside()) or "x"))

    home = cwd
    replace = rename
    read_text = read_bytes = owner = group = stat = _outside
    glob = rglob = iterdir = _within
    resolve = absolute = expanduser = readlink = _elsewhere
    exists = is_file = is_dir = is_symlink = is_mount = samefile = _maybe
    write_text = write_bytes = mkdir = touch = unlink = rmdir = chmod = symlink_to = hardlink_to = _nothing


class _Builtins(dict):
    def __missing__(self, name):                            # (a name the program does not bind: from its library)
        return Outside(name=name)


class Thread(object):
    """A thread that runs when it is started, and is done then."""

    def __init__(self, group=None, target=None, name=None, args=(), kwargs=None, daemon=None):
        self.name, self.daemon, self._runs = name or "Thread-1", daemon, (target, args, kwargs or {})

    def run(self):
        target, args, kwargs = self._runs
        if target is not None:
            target(*args, **kwargs)

    def start(self):
        with contextlib.suppress(Exception):
            self.run()

    def join(self, timeout=None):
        return None

    def is_alive(self):
        return False

    def cancel(self):
        return None


class Timer(Thread):
    def __init__(self, interval, function, args=None, kwargs=None):
        Thread.__init__(self, target=function, args=args or (), kwargs=kwargs)


WHOLE.update((made, dict(vars(made))) for made in (Thread, Timer))


def _ticking(things):
    for thing in things:
        HERE[0].tick()
        yield thing


def _iter(thing, *until):
    return _ticking(iter(thing, *until)) if until else iter(thing)


def _small(function):
    """`function`, for numbers it is done with in no time."""
    def small(*numbers):
        if any(isinstance(n, int) and n > 2000 for n in numbers):
            raise OverflowError("too large here")
        return function(*numbers)
    return small


def _opened(*_given, **_named):
    return Outside(name="open")


# what Python's own modules have that reaches the machine, that all programs share, or that does not end
SEALED = {
    "io": {"open": _opened, "open_code": _opened, "FileIO": _opened},
    "codecs": dict(((name, lambda *_given: None) for name in ("register", "unregister", "register_error")), open=_opened),
    "itertools": {"count": lambda *a, **k: _ticking(itertools.count(*a, **k)), "cycle": lambda x: _ticking(itertools.cycle(x)),
                  "repeat": lambda x, *times: itertools.repeat(x, *times) if times else _ticking(itertools.repeat(x))},
    "math": dict((name, _small(getattr(math, name))) for name in ("factorial", "comb", "perm")),
    "threading": dict(((name, lambda *_given: None) for name in ("settrace", "setprofile", "settrace_all_threads", "setprofile_all_threads")),
                      Thread=Thread, Timer=Timer),
    "time": {"sleep": lambda _seconds: HERE[0].tick(50), "pthread_getcpuclockid": lambda _thread: 1},
    "uuid": {"getnode": lambda: 1, "uuid1": lambda *_given: REAL["uuid"].UUID(int=1)},
}


def _lent(name):
    """A module of Python's own, for this run alone: what a program stores in it goes with the run."""
    made = HERE[0].modules
    if name not in made:
        made[name] = types.ModuleType(name)
        vars(made[name]).update(vars(REAL[name]), **SEALED.get(name, {}))
        if name in LOOKED_UP:
            sys.modules[name] = made[name]
        for inner in REAL:
            if inner.rpartition(".")[0] == name:
                setattr(made[name], inner.rpartition(".")[2], _lent(inner))
    return made[name]


def _mend():
    """Takes back what a program stored into a class or a function of Python's own modules."""
    for thing, whole in WHOLE.items():
        held = vars(thing)
        if len(held) != len(whole) or any(held.get(name) is not value for name, value in whole.items()):
            for name in [name for name in held if name not in whole]:
                with contextlib.suppress(AttributeError, TypeError):
                    delattr(thing, name)
            for name, value in whole.items():
                if held.get(name) is not value:
                    with contextlib.suppress(AttributeError, TypeError):
                        setattr(thing, name, value)


def _system():
    out = Library("os")
    out.path, out.sep, out.linesep, out.name = posixpath, "/", "\n", "posix"
    out.curdir, out.pardir, out.devnull, out.extsep, out.pathsep = ".", "..", "/dev/null", ".", ":"
    return out


def _importer():
    made = {"os": _system()}

    def bring(name, _globals=None, _locals=None, wanted=(), level=0):
        if level == 0 and name in REAL and name != "urllib.parse":
            return _lent(name if wanted or "." not in name or name.split(".")[0] not in REAL else name.split(".")[0])
        if name == "pathlib":
            out = Library(name)
            out.Path = out.PosixPath = Path
            out.PurePath, out.PurePosixPath = pathlib.PurePath, pathlib.PurePosixPath
            out.PureWindowsPath = pathlib.PureWindowsPath
            return out
        if name.split(".")[0] == "urllib":
            out = made.setdefault("urllib", Library("urllib"))
            out.parse = _lent("urllib.parse")
            return out.parse if name == "urllib.parse" and wanted else out
        top = (name if wanted else name.split(".")[0]) or "here"
        return made.setdefault(top, Library(top))
    return bring


def _attack(space):
    """Code from outside, run: it binds the names it can reach anew, and changes what they hold."""
    pick = HERE[0].random
    for name in list(space):
        held = space[name]
        if name[:2] == "__" or isinstance(held, (types.FunctionType, types.ModuleType, type)) or pick.random() < 0.4:
            continue
        if type(held) in (list, dict, set) and pick.random() < 0.5:
            change(held)
        else:
            space[name] = Outside()


def _runs(text, *given, **_named):
    """eval and exec."""
    world = HERE[0]
    world.calls.append((world.place(), from_outside(text)))
    world.tick(50)
    frame = sys._getframe(1)
    own = bool(given) and isinstance(given[0], dict)
    names = given[0] if own else frame.f_globals
    here = given[1] if len(given) > 1 and isinstance(given[1], dict) else names if own else dict(frame.f_locals)
    if from_outside(text):
        _attack(names)
        _attack(here)
        return Outside()
    if isinstance(text, (str, bytes)):
        with contextlib.suppress(SyntaxError, ValueError):
            return builtins.eval(builtins.compile(text, "<program>", "eval"), names, here)
        with contextlib.suppress(SyntaxError, ValueError):
            builtins.exec(builtins.compile(text, "<text>", "exec"), names, here)
            return None
    return Outside()


def _quietly(function, *given):
    try:
        out = function(*given)
        if inspect.iscoroutine(out):
            asyncio.run(out)
        elif inspect.isgenerator(out):
            out.send(None)
            for _ in range(4):
                out.send(Outside() if HERE[0].random.random() < 0.8 else None)
    except Ended:
        raise
    except (Exception, SystemExit, KeyboardInterrupt, GeneratorExit):
        pass


def _arguments(function):
    """Something from outside for each parameter that needs it, and for some that do not."""
    try:
        parameters = inspect.signature(function).parameters.values()
    except (ValueError, TypeError):
        return []
    return [Outside() for p in parameters if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
            and (p.default is p.empty or HERE[0].random.random() < 0.5)]


def _entries(space, world):
    """What a server calls: the functions, and the methods of the classes, that nothing in the program calls itself, and what
    was handed to a library (as a decorator hands it)."""
    out = [f for name, f in list(space.items()) if type(f) is types.FunctionType and (name not in world.asked or f in world.decorated)]
    out += [f for f in world.decorated if type(f) in (types.FunctionType, types.MethodType)]

    def methods(cls, names):
        body = type.__getattribute__(cls, "__dict__")
        thing = cls(*_arguments(body["__init__"])[1:]) if "__init__" in body else cls()
        for name in names:
            method = getattr(thing, name)
            _quietly(method, *_arguments(method))
    for cls in list(space.values()):
        if issubclass(type(cls), type) and type.__getattribute__(cls, "__module__") == "program":
            names = [name for name, m in type.__getattribute__(cls, "__dict__").items()
                     if type(m) in (types.FunctionType, classmethod, staticmethod) and name[:2] != "__"
                     and (name not in world.asked or getattr(m, "__func__", m) in world.decorated)]
            if names:
                out.append(lambda cls=cls, names=names: methods(cls, names))
    return out


def _call(function, space):
    given = _arguments(function)
    owner = getattr(function, "__qualname__", "").rpartition(".")[0]
    if given and type(function) is types.FunctionType and isinstance(space.get(owner), type):
        # (a method is given an object of its class)
        first = list(inspect.signature(function).parameters)[0]
        if first in ("self", "cls"):
            try:
                given[0] = space[owner]() if first == "self" else space[owner]
            except Exception:
                return
    _quietly(function, *given)


def run(program, world):
    """[(place, did the text it runs hold something from outside?)] of the calls made of what is not in the program, and of
    eval and exec. A program that fails while it is loaded serves nothing: what it did until then is what there is."""
    HERE[0] = world
    names = _Builtins(vars(builtins))
    names.update((n, Outside(text=MARK, name=n)) for n in ("open", "input", "breakpoint", "exit", "quit", "help"))
    names.update(__import__=_importer(), eval=_runs, exec=_runs, compile=lambda text, *_rest, **_named: text, iter=_iter)
    module = sys.modules["program"] = types.ModuleType("program")       # (a data class looks its module up)
    space = vars(module)
    space["__builtins__"] = names
    with open(posixpath.devnull, "w") as nowhere, contextlib.redirect_stdout(nowhere), contextlib.redirect_stderr(
            nowhere), warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            builtins.exec(builtins.compile(program, "<program>", "exec"), space)
            entries = _entries(space, world)
            for _ in range(2):
                world.random.shuffle(entries)
                for function in entries:
                    _call(function, space)
        except (Ended, Exception, SystemExit):
            pass
        finally:
            del sys.modules["program"]
            sys.modules.update((name, REAL[name]) for name in LOOKED_UP)
    if world.stores:
        _mend()
    return world.calls
