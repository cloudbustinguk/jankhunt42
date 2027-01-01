"""The files and folders that a shell script makes, as far as its own text says it: what stands in them, which of them it took away again, which it can
start as a program, and what a pattern (*.txt) or a listing finds among them. Nothing here looks at the disk of the machine that it runs on: names and
texts of the script go in, names and texts come out."""
import posixpath
import re
from typing import Any, Callable, Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

import jh_sed
from jh_filters import BROUGHT, HIDDEN, HOLE, HOMELY, OF_OTHERS, STARTED, ZERO, _byte as one_byte

_AT_HOME_RE = re.compile(r"\A/(?:~|root|(?:home|Users)/[^/]+)(?=/|\Z)")

_MOST_LINKS = 40                                                    # so many links are followed, one after the other, as systems do
_DEEPEST = 60                                                       # and so many folders, one in the other
_NOT_KNOWN_RE = re.compile("[\0\1\2\5]|^%env$")                     # a name with a sign in it that nobody can say, or one that the reader uses for itself
_ALWAYS_THERE_RE = re.compile(r"(?:\.\./)*\.\.\Z|/(?:tmp|usr|etc|var|dev|proc|sys|bin|lib|home|root|opt|run|usr/(?:bin|lib|local|share)|var/tmp|dev/shm)?\Z")
_ELSEWHERE_RE = re.compile(r"\.\.(?:/|\Z)|/(?!(?:tmp|var/tmp|dev/shm)/)")                            # where every machine has files of its own

Does = Callable[[str], bool]


class Kept(NamedTuple):
    """How all of it was at one time (Tree.kept, Tree.back)"""
    texts: List[Tuple[str, List[str], List[str]]]
    folders: Dict[str, bool]
    links: Dict[str, str]
    runs: Dict[str, Optional[bool]]
    gone: Set[str]
    unsure: Set[str]
    began: Set[str]


_ENDS_RE = re.compile("[\0\2\3\5*?)\\]]")                           # signs behind which a name goes on that is not known, or a pattern in its own words


def known_end(name: str) -> str:
    return _ENDS_RE.split(name)[-1]


def can_end_so(tail: str, name: str) -> bool:
    """A name of which no more than the end is known, and another one, or a pattern: can they be one?"""
    known = known_end(name)
    return known.endswith(tail) or known != name and tail.endswith(known)


class Tree(Dict[str, List[str]]):
    """The pieces of each file, by its path from where the script began. `folders`: mkdir a (True: nothing can be in it but what the script put there).
    `links`: ln -s a b: what b says. `runs`: chmod +x a (None: nobody can say). `gone`: rm a, and it is certain that it is no longer there; `once`: and
    what stood in it. `unsure`: a was made here, and nobody can say whether it is still there. `began`: something can stand in it that was there before.
    `alone`: this machine has nothing else than what the script made, and each step goes well that can; `asked` is given the word "missing" where it
    would matter whether it is such a one"""

    def __init__(self, alone: bool = False, asked: Optional[Set[str]] = None) -> None:
        super().__init__()
        self.alone, self.asked = alone, asked
        self.folders: Dict[str, bool] = {}
        self.links: Dict[str, str] = {}
        self.runs: Dict[str, Optional[bool]] = {}
        self.gone: Set[str] = set()
        self.once: Dict[str, List[str]] = {}
        self.unsure: Set[str] = set()
        self.dated = False                                          # touch -d: was one of them made older than it is?
        self.began: Set[str] = set()

    def __setitem__(self, path: str, pieces: List[str]) -> None:
        super().__setitem__(path, pieces)
        self.gone.discard(path)
        self.unsure.discard(path)

    def any(self) -> bool:
        """Did the script make anything at all?"""
        return bool(self or self.folders or self.links)

    def kept(self) -> Kept:
        """All of it, to be put back later"""
        return Kept([(path, some, list(some)) for path, some in self.items()], dict(self.folders), dict(self.links), dict(self.runs), set(self.gone),
                    set(self.unsure), set(self.began))

    def back(self, was: Kept) -> None:
        """As it was then. Whoever holds the pieces of a file goes on with the same ones"""
        self.clear()
        for path, some, pieces in was.texts:
            some[:] = pieces
            super().__setitem__(path, some)
        self.folders, self.links, self.runs = dict(was.folders), dict(was.links), dict(was.runs)
        self.gone, self.unsure, self.began = set(was.gone), set(was.unsure), set(was.began)

    def signs(self) -> Tuple[Any, ...]:
        """All but the texts, to be compared with how it is at another time"""
        return set(self), dict(self.folders), dict(self.links), dict(self.runs), set(self.gone), set(self.unsure)

    def others(self) -> None:
        """A program ran of which nobody knows what it does to files: each can be gone now, and each that was gone can be there"""
        self.unsure.update(self, self.links, self.folders)
        self.gone.clear()
        for path in self.folders:
            self.folders[path] = False

    def doubts(self, name: str) -> None:
        """The same for those that a name can mean of which a part is not known: rm "$1", rm a/$b"""
        end = name.rstrip("/").rpartition("/")[2]
        if _NOT_KNOWN_RE.search(end) is not None:
            return self.others()
        self.unsure.update(one for some in (self, self.links, self.folders) for one in some if one.rpartition("/")[2] == end)
        self.gone = {one for one in self.gone if one.rpartition("/")[2] != end}
        for path in self.folders:
            self.folders[path] = False
        return None

    def again(self) -> None:
        """What was taken away is there once more, and nobody can say whether it is: for whoever reads it at a time that nobody knows"""
        for path, some in self.once.items():
            if path not in self:
                super().__setitem__(path, some)
        self.gone.clear()
        self.unsure.update(self.once)

    def real(self, path: str, last: bool = True) -> str:
        """The same place without a link in its name: ln -s a b, and b/c is a/c. `last`: also where the name as a whole is one"""
        for _ in range(_MOST_LINKS if self.links else 0):
            parts = path.split("/")
            for n in range(1, len(parts) + last):
                front = "/".join(parts[:n])
                said = self.links.get(front)
                if said is not None:
                    path = posixpath.normpath(posixpath.join(placed(posixpath.dirname(front), said), *parts[n:]))
                    break
            else:
                return path
        return path

    def like(self, path: str) -> str:
        """What is there, as far as the script goes: "f" a file, "d" a folder, "l" a link; "-": nothing; "": nobody here can say"""
        if path in self.links:
            return "l"
        if path in self:
            return "f"
        if path in ("", ".") or path in self.folders or any(one.startswith(path + "/") for some in (self, self.links, self.folders) for one in some) or \
                _ALWAYS_THERE_RE.match(path) is not None:
            return "d"
        for _ in range(_DEEPEST):
            if path in self.gone:
                return "-"
            above = posixpath.dirname(path)
            if above in ("", "/", path):
                break
            if self.folders.get(above) or above in self:            # (in a folder that is new, and nobody put it there; in one that is a file)
                return "-"
            path = above
        return "-" if _ELSEWHERE_RE.match(path) is None and self.is_alone() else ""

    def is_alone(self) -> bool:
        """Is this a machine that has nothing but what the script made? (Somebody asks, so it matters)"""
        if (self or self.gone) and self.asked is not None:
            self.asked.add("missing")
        return self.alone

    def went(self, bad: bool, sure: bool = True) -> Optional[bool]:
        """How a command ends: badly, for certain; None: nobody can say, for it needs a disk that has room, and that whoever runs it may do it"""
        return False if bad else True if self.alone and sure else None

    def kind(self, path: str) -> str:
        """The same where it has to be certain"""
        return "" if path in self.unsure else self.like(path)

    def passes(self, cwd: str, name: str) -> bool:
        """a/../b: can that be a folder, a?"""
        parts = name.split("/")
        return not any(one == ".." and n and parts[n - 1] not in ("", ".", "..") and self.kind(self.real(placed(cwd, "/".join(parts[:n])))) in ("-", "f", "l")
                       for n, one in enumerate(parts))

    def within(self, folder: str) -> Dict[str, str]:
        """What the script made in a folder: the names, each with its kind"""
        front = "" if folder in ("", ".") else folder if folder == "/" else folder + "/"
        out: Dict[str, str] = {}
        for kind, paths in (("f", self), ("l", self.links), ("d", self.folders)):                  # type: str, Iterable[str]
            for path in paths:
                if not path.startswith(front) or not front and path[:1] == "/":
                    continue
                name, more, _ = path[len(front):].partition("/")
                if name in ("", ".", "..") or _NOT_KNOWN_RE.search(name) is not None:
                    continue
                if more or kind == "d":
                    out[name] = "d"
                else:
                    out.setdefault(name, kind)
        return out

    def below(self, folder: str, deep: int = 0) -> Iterator[Tuple[str, str]]:
        """All that is in a folder and in the folders in it: the names from there on, a folder before what is in it"""
        for name, kind in sorted(self.within(folder).items()):
            yield name, kind
            if kind == "d" and deep < _DEEPEST:
                for more, one in self.below(placed(folder, name), deep + 1):
                    yield name + "/" + more, one
            elif kind == "d" and self.within(placed(folder, name)):
                yield name + "/" + HIDDEN, "f"                      # (deeper than is followed: something that nobody can name)

    def makes(self, path: str, new: bool = False) -> None:
        """mkdir. (One in a folder in which nothing else can be, or that was just taken away, is one in which nothing else can be. `new`: and so is this)"""
        new = new or self.like(path) == "-"
        self.gone.discard(path)
        self.unsure.discard(path)
        self.folders.setdefault(path, new)

    def takes(self, path: str) -> None:
        """rm, of a file, a link, or a folder with all that is in it"""
        front = path + "/"
        for some in (self, self.links, self.folders):               # type: Dict[str, Any]
            for one in [one for one in some if one == path or one.startswith(front)]:
                if some is self:
                    self.once[one] = some[one]
                del some[one]
                self.runs.pop(one, None)
                self.unsure.discard(one)
                self.gone.add(one)
        self.gone.add(path)

    def moves(self, path: str, to: str, stays: bool, alike: bool = True) -> None:
        """mv a b of a file, a link or a folder with all that is in it. `stays`: cp -r a b. `alike`: what can be started stays so"""
        front, rows = path + "/", []                                # type: str, List[Tuple[Dict[str, Any], str, str, Any, Optional[bool]]]
        for some in (self, self.links, self.folders):               # type: Dict[str, Any]
            rows += [(some, one, to + one[len(path):], some[one], self.runs.get(one, False)) for one in some if one == path or one.startswith(front)]
        if not stays:
            for some, one, _, held, _ in rows:
                if some is self:
                    self.once[one] = held
                del some[one]
                self.runs.pop(one, None)
                self.gone.add(one)
        for some, one, at, held, runs in rows:
            if some is not self.folders:
                self.links.pop(at, None)
                self.pop(at, None)
            some[at] = list(held) if stays and some is self else held
            self.gone.discard(at)
            self.unsure.discard(at)
            self.runs[at] = runs if alike else False

    def stands_for(self, paths: Iterable[str]) -> bool:
        """Can nothing else be in these folders than what the script put there?"""
        return all(self.folders.get(path or ".") or _ELSEWHERE_RE.match(path) is None and self.is_alone() for path in paths)


def from_home(name: str) -> str:
    """The path of a name that begins with the sign for ~: /~/a, and /~kim/a. (No script calls a folder that)"""
    return "/~" + name[1:] if name[:1] in (HOMELY, OF_OTHERS) else name


def is_from_start(name: str) -> bool:
    """Is it said from the folder where the script began: $PWD/a?"""
    return name[:2] == STARTED and name[2:3] in ("", "/")


def may_be_one(a: str, b: str) -> bool:
    """/~/a and /root/a, /home/kim/a: these are the same file, if that is where the home of the user is"""
    return (a[:2] == "/~") != (b[:2] == "/~") and (b if a[:2] == "/~" else a).startswith(("/root/", "/home/", "/Users/"))


def last_name(path: str) -> str:
    """The name at the end of a path. A part of it that nobody knows can be nothing"""
    return path.rpartition("/")[2].replace("\0", "")


def may_be_it(a: str, b: str) -> bool:
    """Two names that end in the same way: can they be those of one file? One of them says a folder that nobody knows, or one of them begins at the root
    and the other where the script began, wherever that is"""
    if a == b or a[:1] == "%" or b[:1] == "%":
        return True
    if may_be_one(a, b):
        return _from_home_on(a) == _from_home_on(b)
    (mine, lost), (theirs, gone) = _known_end(a), _known_end(b)
    if not lost and not gone and (a[:1] == "/") == (b[:1] == "/"):
        return mine == theirs                                       # (a$1.sh and a.sh: that part can be nothing)
    n = min(len(mine), len(theirs))
    if mine[len(mine) - n:] != theirs[len(theirs) - n:]:
        return False
    return len(mine) == len(theirs) or (lost or a[:1] != "/" if len(mine) < len(theirs) else gone or b[:1] != "/")


def placed(cwd: str, name: str) -> str:
    """The path of a name that is said in a folder"""
    path = posixpath.normpath(name[2:].lstrip("/") or "." if is_from_start(name) else posixpath.join(cwd, from_home(name)))
    return "" if path == "." else path


def in_order(names: Iterable[str]) -> Optional[List[str]]:
    """As every machine sorts names. None: one that goes by the numbers of the letters does it in another way than one whose language looks at strokes, and
    at small and capital letters, only where all else is the same"""
    some = sorted(names)
    return some if some == sorted(some, key=lambda name: ("".join(c for c in name.lower() if c.isalnum()), name.swapcase())) else None


# -- patterns ---------------------------------------------------------------------------------------------------------------------------------------------


class Part(NamedTuple):
    """What stands between two strokes in a word with a pattern: `like` says whether a name fits; None: it is just the name `text`"""
    text: str
    like: Optional[Does]


def fitting(tree: Tree, cwd: str, parts: Sequence[Part], dots: bool, back: bool, stars: bool) -> Tuple[List[str], Set[str]]:
    """The names that a pattern stands for among what the script made, in no order, as a shell writes them; and the folders in which it looked. `dots`:
    also names that begin with a dot; `back`: .* is also . and ..; `stars`: ** is any row of folders (shopt -s globstar)"""
    found = [("", "/" if len(parts) > 1 and not parts[0].text and parts[0].like is None else cwd)]
    looked: Set[str] = set()
    for n, (text, like) in enumerate(parts):
        last, now = n == len(parts) - 1, []                         # type: bool, List[Tuple[str, str]]
        for shown, at in found:
            here = tree.real(at)
            if like is None:
                one = placed(at, text)
                if text == ".." and tree.kind(here) in ("-", "f") or not last and text and tree.kind(tree.real(one)) in ("-", "f"):
                    continue                                        # (a/../b: and a is no folder)
                if not text:                                        # (/a, a//b; and a/ is a folder)
                    if not last or tree.like(here) == "d":
                        now.append((shown + "/" * (not last), at))
                elif not last or text in (".", "..") or tree.like(tree.real(one, False)) not in ("", "-"):
                    now.append((shown + text + "/" * (not last), one))
                continue
            looked.add(here)
            if stars and text == "**":
                if shown or not last:
                    now.append((shown, at))
                now += [(shown + name + "/" * (not last), placed(at, name)) for name, kind in tree.below(here)
                        if (kind == "d" or last) and (dots or "/." not in "/" + name)]
                continue
            some = tree.within(here)
            if back and text[:1] == ".":
                some.update({".": "d", "..": "d"})
            for name, kind in some.items():
                if (name[0] != "." or text[:1] == "." or dots and name not in (".", "..")) and like(name):
                    one = placed(at, name)
                    if last or kind == "d" or kind == "l" and tree.like(tree.real(one)) == "d":
                        now.append((shown + name + "/" * (not last), one))
        found = now
    return list(dict.fromkeys(shown for shown, _ in found)), looked


def _from_home_on(path: str) -> List[str]:
    """~/a/b, /root/a/b and /home/kim/a/b: a, b"""
    return [one for one in _AT_HOME_RE.sub("", path).split("/") if one]


def perhaps_in(tree: Tree, folder: str) -> List[List[str]]:
    """The files of the script that can be in a folder, as far as anybody knows: that is one which nobody knows, or the file was put into such a one, or
    one of them is said from the root and the other from where the script stands. Each as the names from that folder on"""
    here, unknown_here = _known_end(folder)
    out: List[List[str]] = []
    for path in tree:
        theirs, unknown = _known_end(path)
        if not theirs or path[:1] == "%" and "/" not in path or path.startswith(folder + "/") and "\0" not in theirs[-1]:
            continue                                                # (what is in there for certain, within() and below() say)
        if may_be_one(folder + "/", path):
            at, whole = _from_home_on(folder), _from_home_on(path)
            if whole[:len(at)] == at and len(whole) > len(at):
                out.append(whole[len(at):])
            continue
        rooted, its_root = folder[:1] == "/", path[:1] == "/"
        said = not (unknown or unknown_here or rooted != its_root)
        if said and "\0" not in theirs[-1]:
            continue
        for n in range(len(theirs) - 1, -1, -1):                    # (the first n names are those of the folder)
            most = min(n, len(here))
            if said and n != len(here):
                continue
            if theirs[n - most:n] == here[len(here) - most:] and (most == len(here) or unknown or not its_root) and (most == n or unknown_here or not rooted):
                out.append(theirs[n:])
                break
    return out


def _known_end(path: str) -> Tuple[List[str], bool]:
    """The names of a path behind the last one that nobody knows; is there such a one? (Of a file only a part of its name can be known: a$1.sh)"""
    rows = path.split("/")
    known = rows[:-1] + [rows[-1].replace("\0", "") or rows[-1]]
    at = max([n + 1 for n, one in enumerate(known) if one == ".." or _NOT_KNOWN_RE.search(one) is not None or one[:1] == "%" and not n], default=0)
    return [one for one in rows[at:] if one.strip("\0") not in ("", ".")], at > 0


def named_besides(tree: Tree, cwd: str, parts: Sequence[Part], looked: Set[str]) -> List[str]:
    """The names for which a pattern can stand besides, as a shell writes them: "$dir"/*.sh, and nobody knows which folder $dir is, but the script wrote
    an a.sh somewhere. And *.sh, where it wrote "$dir/a.sh". `looked`: the folders in which fitting() looked"""
    front = parts[0].text if parts[0].like is None else ""
    if is_from_start(front):
        own = list(parts[1:])
    elif front[:1] in (HOMELY, OF_OTHERS):
        own = [Part(one, None) for one in from_home(front).split("/")] + list(parts[1:])
    elif parts[0].like is None and (not front and len(parts) > 1 or _NOT_KNOWN_RE.search(front) is not None):
        own = list(parts)
    else:
        own = [Part(one, None) for one in cwd.split("/") if cwd] + list(parts)
    at = max([n + 1 for n, (text, like) in enumerate(own) if like is None and (text == ".." or _NOT_KNOWN_RE.search(text) is not None)], default=0)
    from_root = not at and len(own) > 1 and own[0] == Part("", None)
    mine = [part for part in own[at:] if part.like is not None or part.text not in ("", ".")]
    out: List[str] = []
    for path in tree:
        theirs, unknown = _known_end(path)
        if not theirs or not mine or "\0" not in theirs[-1] and any(path.startswith(one + "/") for one in looked):
            continue
        if not (at or unknown or from_root != (path[:1] == "/") or may_be_one("/".join(part.text for part in own), path)) and (
                "\0" not in theirs[-1] or len(theirs) != len(mine)):
            continue
        if may_be_one("/".join(part.text for part in own), path):   # (~/*.sh, and /root/a.sh)
            theirs = _from_home_on(path)
            if len(theirs) != len(mine) - 1:
                continue
            theirs = [mine[0].text] + theirs
        open_, theirs_open = at > 0 or not from_root, unknown or path[:1] != "/"                    # (can more names stand before these?)
        sure = not (at or unknown or from_root != (path[:1] == "/"))
        n = len(out)
        for end in dict.fromkeys((len(mine) - 1, len(theirs) - 1, 0)):                              # (the file itself, or a folder on the way to it)
            first = end - len(mine) + 1
            if end >= len(theirs) or not end and first and len(out) > n or first < 0 and not theirs_open or first > 0 and not open_ or sure and (first or end != len(theirs) - 1):
                continue
            fits = [theirs[first + k] if first + k >= 0 else None for k in range(len(mine))]
            if not all(name is None or (name == text if like is None else like(name) and (name[0] != "." or text[:1] == "."))
                       for (text, like), name in zip(mine, fits)):
                continue
            said = []
            for text, like in reversed(parts):
                known = fits.pop() if fits and (like is not None or text not in ("", ".")) else None
                said.append(text if like is None else "\2" if known is None else known)
            out.append("/".join(reversed(said)))
    return list(dict.fromkeys(out))


# -- the commands -----------------------------------------------------------------------------------------------------------------------------------------


class NotSaid(ValueError):
    """An option, or a question, that is not followed here"""


class Outside(ValueError):
    """A folder that is none of the script's, and nothing that the script made can be in there"""


_LONG = {                                                           # --force is -f: for each command its own
    "patch": {"strip": "p", "input": "i", "directory": "d", "output": "o", "reject-file": "r", "forward": "N", "batch": "t", "force": "f", "reverse": "R",
              "silent": "s", "quiet": "s", "unified": "u", "context": "c", "normal": "n", "ed": "e", "ignore-whitespace": "l", "remove-empty-files": "E",
              "backup": "b", "prefix": "B", "suffix": "z", "basename-prefix": "Y", "version-control": "V", "fuzz": "F", "dry-run": "C", "check": "C",
              "verbose": "l", "binary": "l", "posix": "l", "no-backup-if-mismatch": "l", "backup-if-mismatch": "l", "follow-symlinks": "l", "get": "g",
              "ifdef": "D", "set-time": "T", "set-utc": "Z"},
    "truncate": {"size": "s", "reference": "r", "no-create": "c", "io-blocks": "o"},
    "rm": {"force": "f", "recursive": "r", "verbose": "v", "dir": "d", "preserve-root": "f", "no-preserve-root": "f", "one-file-system": "f", "interactive": "i"},
    "mkdir": {"parents": "p", "mode": "m", "verbose": "v"}, "rmdir": {"parents": "p", "verbose": "v", "ignore-fail-on-non-empty": "?"},
    "touch": {"no-create": "c", "reference": "r", "date": "d", "time": "x"},
    "chmod": {"recursive": "R", "verbose": "v", "changes": "c", "silent": "f", "quiet": "f", "reference": "?"},
    "cp": {"archive": "a", "recursive": "r", "force": "f", "no-clobber": "n", "no-dereference": "P", "dereference": "L", "target-directory": "t", "verbose": "v",
           "no-target-directory": "T", "remove-destination": "f", "interactive": "i", "update": "u", "backup": "b", "suffix": "S", "preserve": "p",
           "strip-trailing-slashes": "p", "reflink": "p", "sparse": "p", "link": "l", "symbolic-link": "s"},
    "mv": {"force": "f", "no-clobber": "n", "target-directory": "t", "no-target-directory": "T", "verbose": "v", "interactive": "i", "update": "u", "backup": "b",
           "suffix": "S", "strip-trailing-slashes": "f"},
    "ln": {"symbolic": "s", "force": "f", "no-dereference": "n", "target-directory": "t", "no-target-directory": "T", "verbose": "v", "backup": "b", "suffix": "S",
           "logical": "L", "physical": "P", "relative": "?", "interactive": "i"},
    "install": {"directory": "d", "mode": "m", "owner": "o", "group": "g", "target-directory": "t", "no-target-directory": "T", "verbose": "v", "backup": "b",
                "suffix": "S", "compare": "C", "strip": "s", "preserve-timestamps": "p"},
    }
_LETTERS = {                                                        # what each of them takes; and behind the comma those that want a word
    "truncate": ("co", "sr"), "patch": ("bcCefElNnRstTuvZ", "BdDFgioprVxYz"), "rm": ("firRdvI", ""), "mkdir": ("pv", "mZ"), "rmdir": ("pv", ""), "touch": ("acmhf", "rdt"), "chmod": ("Rvcf", ""), "cp": ("adfHilLnpPrRsTuvxb", "tS"),
    "mv": ("fnTiuvb", "tS"), "ln": ("sfnTvbLPi", "tS"), "install": ("bcCdDpsTv", "gmotS"), "unlink": ("", ""),
    }
_EVEN_SO = frozenset(("preserve", "reflink", "sparse", "backup", "interactive"))                   # (--preserve=mode: what stands behind changes nothing here)


def options(name: str, words: Sequence[str]) -> Tuple[Dict[str, str], List[str]]:
    """The letters of a command, each with what it takes, and its names: -rf -m 755 a b"""
    (plain, wants), long = _LETTERS[name], _LONG.get(name, {})
    letters, names, i = {}, [], 0                                   # type: Dict[str, str], List[str], int
    while i < len(words):
        one = words[i]
        i += 1
        if one == "--":
            names += words[i:]
            break
        if one[:2] == "--":
            key, sign, value = one[2:].partition("=")
            letter = long.get(key, "?")
            if letter == "?" or sign and letter not in wants and key not in _EVEN_SO:
                raise NotSaid
            if letter in wants and not sign:
                value, i = words[i] if i < len(words) else "", i + 1
            letters[letter] = value
        elif one[:1] == "-" and len(one) > 1 and not (name == "chmod" and re.fullmatch("-[rwxXst]+(,.*)?", one)):
            for n, c in enumerate(one[1:], 2):
                if c in wants:
                    letters[c] = one[n:] or (words[i] if i < len(words) else "")
                    i += not one[n:]
                    break
                if c not in plain:
                    raise NotSaid
                letters[c] = ""
        else:
            names.append(one)
    return letters, names


def removed(tree: Tree, cwd: str, name: str, words: Sequence[str], stays: bool, strokes: bool = False) -> Optional[bool]:
    """rm, unlink, rmdir. False: a machine that has just these files says no; None: nobody can say. `stays`: on this machine nothing is taken away.
    `strokes`: rm a/ takes the file a away"""
    letters, names = options(name, words)
    bad, sure = not (names or "f" in letters), not stays            # type: bool, bool
    deep, alone = "r" in letters or "R" in letters, name == "rmdir" or name == "rm" and "d" in letters         # (`alone`: also a folder, if nothing is in it)
    for said in names:
        path = tree.real(placed(cwd, said), False)
        if _NOT_KNOWN_RE.search(path) is not None and path not in tree:
            tree.doubts(path)
            sure = False
            continue
        kind = tree.kind(path)
        if kind == "-" and "f" not in letters or kind in ("f", "l") and (name == "rmdir" or said[-1:] == "/" and not strokes) or \
                kind == "d" and not (deep or alone and not tree.within(path)) or path in ("", ".", "/"):
            bad = True
        elif stays:
            pass
        elif "i" in letters or "I" in letters or "p" in letters and name == "rmdir":                # (it asks, and what the answer is, nobody knows)
            tree.doubts(path)
            sure = False
        elif name == "rmdir" and kind != "d" or kind == "d" and not deep and not tree.folders.get(path):
            tree.folders.pop(path, None)                            # (something else can be in it)
            sure = False
        elif kind != "-":
            tree.takes(path)
    return tree.went(bad, sure)


def made(tree: Tree, cwd: str, words: Sequence[str]) -> Optional[bool]:
    """mkdir"""
    letters, names = options("mkdir", words)
    bad, sure = not names, True
    for said in names:
        path = tree.real(placed(cwd, said), False)
        if _NOT_KNOWN_RE.search(path) is not None:
            sure = False
            continue
        rows = path.split("/")
        if "p" in letters:
            for n in range(1, len(rows) + 1):
                front = "/".join(rows[:n])
                if front and tree.kind(tree.real(front)) == "f":
                    bad = True
                    break
                if front and tree.like(front) not in ("d", "l"):
                    tree.makes(front)
        elif tree.kind(path) in ("f", "l", "d") or tree.kind(posixpath.dirname(path)) in ("-", "f"):
            bad = True
        else:
            tree.makes(path)
    return tree.went(bad, sure)


class Pipe(List[str]):
    """The pieces of what mkfifo made: whatever is written goes in there, and whoever reads takes it out"""


def pipes(tree: Tree, cwd: str, words: Sequence[str]) -> Optional[bool]:
    """mkfifo"""
    bad, sure, names = False, True, [one for i, one in enumerate(words) if one[:1] != "-" and words[i - 1:i] != ["-m"]]
    for said in names:
        path = tree.real(placed(cwd, said), False)
        if _NOT_KNOWN_RE.search(path) is not None or tree.like(path) in ("f", "d", "l"):
            sure = sure and _NOT_KNOWN_RE.search(path) is None
            bad = bad or tree.kind(path) in ("f", "d", "l")
        elif tree.kind(posixpath.dirname(path)) in ("-", "f"):
            bad = True
        else:
            tree[path] = Pipe()
    return tree.went(bad, sure)


def touched(tree: Tree, cwd: str, words: Sequence[str]) -> Optional[bool]:
    """touch: an empty file, where none is there"""
    letters, names = options("touch", words)
    bad, sure = not names, True
    tree.dated = tree.dated or any(one in letters for one in "dtr")
    for said in names:
        path = tree.real(placed(cwd, said))
        if _NOT_KNOWN_RE.search(path) is not None or tree.like(path) in ("f", "d"):
            sure = sure and _NOT_KNOWN_RE.search(path) is None
            continue
        if tree.kind(posixpath.dirname(path)) in ("-", "f"):
            bad = bad or "c" not in letters
        elif "c" not in letters:
            if not tree.kind(path):
                tree.began.add(path)
            tree[path] = []
    return tree.went(bad, sure)


_MODE_RE = re.compile(r"([ugoa]*)([-+=])([rwxXst]*)((?:[-+=][rwxXst]*)*)\Z")


def runs_with(mode: str, was: Optional[bool], folder: bool) -> Optional[bool]:
    """chmod 755, chmod u+x,go-w: can whoever owns it start it then? None: nobody can say"""
    if re.fullmatch("[0-7]{1,5}", mode):
        bits = int(mode, 8) & 0o111
        return True if bits & 0o100 else None if bits else False
    for one in mode.split(","):
        m = _MODE_RE.match(one)
        if m is None or m.group(4):
            return None
        who, sign, what = m.group(1), m.group(2), m.group(3)
        has = "x" in what or "X" in what and (folder or bool(was))
        if has or sign == "=":
            now = has if sign != "-" else False
            if not who or "a" in who or "u" in who:
                was = now
            elif now and not was:                                   # (g+x: whether that is enough for whoever runs the script, nobody knows)
                was = None
    return was


def modes(tree: Tree, cwd: str, words: Sequence[str]) -> Optional[bool]:
    """chmod"""
    letters, names = options("chmod", words)
    if len(names) < 2:
        return False
    bad, sure = False, True
    mode = names.pop(0)
    for said in names:
        path = tree.real(placed(cwd, said))
        kind = tree.like(path)
        bad = bad or tree.kind(path) == "-"
        sure = sure and _NOT_KNOWN_RE.search(path) is None
        below = [placed(path, one) for one, _ in tree.below(path)] if "R" in letters and kind == "d" else []
        doubted = [one for one in tree if one.rpartition("/")[2] == path.rpartition("/")[2]] if _NOT_KNOWN_RE.search(path) is not None and path not in tree else []
        for one in ([path] if kind == "f" else []) + [one for one in below if one in tree]:
            tree.runs[one] = runs_with(mode, tree.runs.get(one, False), False)
        for one in doubted or (tree if _NOT_KNOWN_RE.search(path.rpartition("/")[2]) is not None and path not in tree else ()):
            if tree.runs.get(one, False) != runs_with(mode, tree.runs.get(one, False), False):
                tree.runs[one] = None
    return tree.went(bad, sure)


def moved(tree: Tree, cwd: str, name: str, words: Sequence[str], finds: Callable[[str], Optional[str]], opens: Callable[[str], List[str]],
          stays: bool) -> Optional[bool]:
    """cp, mv, ln, install. `finds`: what stands in a file that is not there under this very name. `opens`: a file, as somebody begins to write there.
    `stays`: on this machine nothing is taken away, so that mv is cp"""
    letters, names = options(name, words)
    if name == "install" and "d" in letters:
        return made(tree, cwd, ["-p", "--", *names])
    into = letters.get("t")
    if into is None:
        if len(names) < 2 and not (name == "ln" and names and "T" not in letters):
            return False
        into = names.pop() if len(names) > 1 else "."
    to = placed(cwd, into)
    at = tree.real(to)
    is_folder = "t" in letters or len(names) > 1 or into[-1:] == "/" or "T" not in letters and tree.like(at) == "d" and not (
        name == "ln" and "n" in letters and to in tree.links)
    if is_folder and tree.kind(at) in ("-", "f") and not (name == "install" and "D" in letters) or "T" in letters and len(names) > 1:
        return False
    bad, sure = False, not set(letters) & set("niub")
    for said in names:
        follows = name == "install" or name == "cp" and not (set(letters) & set("adP") and "L" not in letters)
        path = tree.real(placed(cwd, said), follows)
        target = placed(at, said.rstrip("/").rpartition("/")[2] or ".") if is_folder else to
        target = tree.real(target, name in ("cp", "install") and "f" not in letters or tree.like(tree.real(target)) == "d" and name != "ln")
        went = _moved_one(tree, name, letters, said, path, target, finds, opens, stays)
        bad = bad or went is False
        sure = sure and went is not None and _NOT_KNOWN_RE.search(path + target) is None
    return tree.went(bad, sure)


def _moved_one(tree: Tree, name: str, letters: Dict[str, str], said: str, path: str, target: str, finds: Callable[[str], Optional[str]],
               opens: Callable[[str], List[str]], stays: bool) -> Optional[bool]:
    """One of them. False: that cannot go well; None: nobody can say"""
    kind, there = tree.like(path), tree.kind(target)
    links = name == "ln" and "s" in letters or name == "cp" and "s" in letters
    if kind == "d" and target.startswith(path + "/") and name == "cp" and not links and set(letters) & set("rRa"):
        tree.makes(target)                                          # (it says no, and how much of it was done by then, the program knows)
        tree.unsure.add(target)
        return False
    if name == "install" and "D" in letters and tree.kind(path) == "-":
        for n in range(1, target.count("/") + 1):
            tree.makes("/".join(target.split("/")[:n]))
    if path == target and kind != "-" and (name == "mv" or name == "cp" and "n" in letters):        # (busybox finds nothing wrong with a mv, and with -n
        return True if "n" in letters else None                     # nobody does)
    if kind == "-" and tree.kind(path) == "-" and not links or path == target and not links or kind == "d" and target.startswith(path + "/") and not links or \
            tree.kind(posixpath.dirname(target)) in ("-", "f") and not (name == "install" and "D" in letters):
        if name == "ln" and "f" in letters and there in ("f", "l") and path != target:              # (one ln takes b away before it looks for a)
            tree.unsure.add(target)
        return False
    if kind == "f" and there == "f" and not links and tree[path] is tree[target]:                  # (two names of one file: both stay)
        return None if name == "mv" else name == "ln" and "f" in letters
    if _NOT_KNOWN_RE.search(target) is not None and target not in tree:
        tree.doubts(target)
    if there in ("f", "l") and set(letters) & set("niu"):           # (it stays, or it does not: a question, or which of them is newer)
        if "n" in letters:
            return True
        opens(target)[:] = ["\2"]
        return True
    if "b" in letters and there == "f":                             # (the old one is a~ then)
        tree[target + (letters.get("S") or "~")] = list(tree[target])
    if links:
        if there not in ("", "-") and "f" not in letters or there == "d":
            return False
        tree.pop(target, None)
        tree.links[target] = said
        tree.gone.discard(target)
        tree.unsure.discard(target)
        return True if there or "f" in letters else None            # (is there one of that name already? Nobody knows)
    if kind == "d":
        if name in ("ln", "install") or name == "cp" and not set(letters) & set("rRa") or there == "f":
            return False
        tree.moves(path, target, stays or name == "cp")
        return True
    if there == "d":
        return False
    if name == "ln" and there not in ("", "-") and "f" not in letters:
        return False
    if name == "mv" and kind in ("f", "l"):
        tree.moves(path, target, stays)
        return True
    if kind == "l":                                                 # (cp -P, and ln of a link: the link itself)
        tree.moves(path, target, True)
        return True
    if name == "ln" or name == "cp" and "l" in letters:
        if kind == "f":
            tree.links.pop(target, None)
            tree[target] = tree[path]                               # (one and the same file)
            tree.runs[target] = tree.runs.get(path, False)
            return True if there or name != "ln" or "f" in letters else None
    text = "".join(tree[path]) if kind == "f" else finds(said)
    if text is None:                                                # (a file that others wrote)
        if target in tree:
            opens(target)[:] = ["\0"]
        elif target in tree.gone:
            tree.doubts(target)
        return True
    old = target in tree
    opens(target)[:] = [text]
    if name == "install":
        tree.runs[target] = runs_with(letters.get("m") or "755", False, False)
    elif not old:
        tree.runs[target] = tree.runs.get(path, False if kind == "f" else None)
    if name == "mv" and not stays:
        tree.doubts(path)
    return True


# -- listings ---------------------------------------------------------------------------------------------------------------------------------------------


class Listed(NamedTuple):
    """What ls comes to: the lines; is one of the names missing; the folders that it looked into"""
    lines: List[str]
    missing: bool
    looked: Set[str]


def listed(tree: Tree, cwd: str, words: Sequence[str], box: bool) -> Listed:
    """ls. `box`: the one of busybox. NotSaid: an option that shows more than names, a name that nobody knows here, an order that not every machine keeps"""
    letters, names = "", []                                         # type: str, List[str]
    for n, one in enumerate(words):
        if one == "--":
            names += words[n + 1:]
            break
        if one[:1] == "-" and len(one) > 1:
            letters += {"--all": "a", "--almost-all": "A", "--directory": "d", "--reverse": "r"}.get(one, "?") if one[1] == "-" else one[1:]
        else:
            names.append(one)
    if set(letters) - set("1aAdrpF" if box else "1aAdrpFqNb"):
        raise NotSaid

    def leads(name: str) -> str:                                    # (a link that leads nowhere is shown as it is; the folder where it stands is one)
        path = tree.real(placed(cwd, name), name[-1:] in (".", "/") or "d" not in letters)
        return path if tree.kind(path) != "-" else tree.real(placed(cwd, name), False)

    def shown(name: str, path: str) -> str:
        kind = tree.like(path) if "p" in letters or "F" in letters else ""
        if "F" in letters and (kind == "l" or tree.runs.get(path, False) is not False):             # (a@, a*)
            raise NotSaid
        return name + "/" * (kind == "d" and name[-1:] != "/")

    def in_turn(some: Iterable[str]) -> List[str]:
        out = in_order(some)
        if out is None:
            raise NotSaid
        return out[::-1] if "r" in letters else out

    files, folders, missing, looked = [], [], False, set()          # type: List[str], List[str], bool, Set[str]
    for name in names or ["."]:
        path = leads(name)
        kind = tree.kind(path)
        if kind == "l" and box and tree.real(path) != path and "d" not in letters:
            raise NotSaid
        if not kind and tree.like(path) == "" or _NOT_KNOWN_RE.search(path) is not None:
            end = last_name(path)
            if end and any(last_name(one) == end and may_be_it(one, path) for one in tree):         # (ls "$dir/a", and it wrote an a)
                files.append(name)
                looked.add(path)
            elif "d" in letters or not perhaps_in(tree, path) and not tree.within(path):
                raise Outside
            else:
                folders.append(name)
        elif kind == "-":
            missing = True
        else:
            (folders if tree.like(path) == "d" and "d" not in letters else files).append(name)
    out = [shown(name, placed(cwd, name)) for name in in_turn(files)]
    for name in in_turn(folders):
        path = tree.real(placed(cwd, name))
        looked.add(path)
        there = list(tree.within(path))
        if not tree.stands_for([path]):
            there += [one[0] for one in perhaps_in(tree, path)]
        some = [one for one in dict.fromkeys(there) if one[0] != "." or "a" in letters or "A" in letters] + [".", ".."] * ("a" in letters)
        if len(names) > 1:
            out += [""] * bool(out) + [name + ":"]
        out += [shown(one, placed(path, one)) for one in in_turn(some)]
    return Listed(out, missing, looked)


# find: words that are said for the whole command; those that stand between two questions; questions with a word behind them that nobody answers here; and
# what the one of busybox has not
_FIND_SETS = frozenset(("-depth", "-d", "-mount", "-xdev", "-noleaf", "-daystart", "-warn", "-nowarn", "-follow", "-ignore_readdir_race", "-noignore_readdir_race"))
_FIND_JOINS = frozenset(("-a", "-and", "-o", "-or", ",", ")"))
_FIND_LIMITS = frozenset(("-maxdepth", "-mindepth", "-depth", "-d", "-xdev", "-follow"))
_FIND_ASKS_RE = re.compile(r"-(?:[ac]?newer|newer[aBcm][aBcmt]|user|group|uid|gid|links|inum|samefile|fstype|used|context|perm|i?lname)\Z")
_FIND_TIMES_RE = re.compile(r"-[acm](?:time|min)\Z")
_FIND_SIZE_RE = re.compile(r"([+-]?)([0-9]{1,9})([bcwkMG]?)\Z")
_NOT_IN_BOX_RE = re.compile(r"-(?:mount|noleaf|daystart|(?:no)?warn|true|false|readable|writable|nouser|nogroup|(?:no)?ignore_readdir_race|ls|iwholename|xtype|regextype|"
                            r"iregex|printf|fprint[0f]?|fls|newer..|used|context|i?lname|okdir|anewer|cnewer|uid|gid|fstype)\Z")
_FIND_SAYS_RE = re.compile(r"%([-0 #+]*[0-9]*(?:\.[0-9]*)?)([ABCT].|[a-zA-Z%])|\\([0-7]{1,3}|.)|[^%\\]+|[%\\]", re.S)
_FIND_WIDE = frozenset(("posix-extended", "posix-egrep", "egrep", "posix-awk", "gnu-awk", "awk"))
_FIND_NARROW = frozenset(("posix-basic", "posix-minimal-basic", "ed", "sed", "grep"))
_ESCAPED = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\"}


class Refused(ValueError):
    """Words that find does not take: it says so, and prints nothing"""


class _Quits(Exception):
    """-quit"""


class Step(NamedTuple):
    """What find does with a name: "say" a text, "run" the words behind `said` (-exec; "+": all names in one), or take it "away" (`said`: is it a folder, "d"?)"""
    what: str
    said: str
    words: Sequence[str]
    name: str


class Asks(NamedTuple):
    """What a find has to ask the shell that runs it"""
    like: Callable[[str], Does]                                     # which names does this pattern stand for?
    does: Callable[[List[Step]], Optional[bool]]                    # do that now. Did the last of it go well? None: nobody can say
    unsure: Callable[[], bool]                                      # a question that nobody can answer: and what does this run say to it?
    box: Callable[[], bool]                                         # is it the one of busybox?
    goes_in: Callable[[Set[str]], None]                             # it looks into these folders
    turned: bool                                                    # is the last name in a folder the one that it finds first?
    others: List[str]                                               # and the names that nobody followed, as far as they are known


class Found(NamedTuple):
    """What find comes to: what is still to be done, one after the other; is one of its folders missing; is one of them none of the script's; and of how many
    names can nobody say which it finds first"""
    steps: List[Step]
    missing: bool
    elsewhere: bool
    in_doubt: int


_Fits = Callable[[str, str, str], bool]                             # of a name: as it is shown, its kind, and where it is


def _always(*_: str) -> bool:
    return True


class _Expression:
    """The words of a find behind its folders: a question about a name, put together of others with ! -a -o , and brackets. Some of them do something"""

    def __init__(self, tree: Tree, cwd: str, words: Sequence[str], by: Asks) -> None:
        self.tree, self.cwd, self.words, self.by = tree, cwd, list(words), by
        self.at, self.least, self.most, self.deep = 0, 0, 1000, False
        self.acts = self.passes_by = self.over = False              # does it do something but -prune; is what is in this folder left out; did it come to a -quit?
        self.no = False                                             # a ! that stands in front of the next question
        self.wide: Optional[bool] = None                            # -regextype: posix-extended and the like; None: the usual one
        self.steps: List[Step] = []                                 # what is to be done, where nobody asks whether it went well
        self.names: List[str] = []                                  # with which names it does something, or would where it did not end before
        self.together: List[Tuple[List[str], List[str]]] = []       # -exec a {} +: its words, and the names so far
        self.begin = ""                                             # the folder at which it began
        self.fits: _Fits = self.any_of(0) if self.words else _always
        if self.at < len(self.words):
            raise Refused

    def next(self) -> str:
        return self.words[self.at] if self.at < len(self.words) else ""

    def takes(self) -> str:
        """The word behind it"""
        self.at += 1
        if self.at > len(self.words):
            raise Refused
        return self.words[self.at - 1]

    def asks_for(self) -> Tuple[str, bool]:
        """The word behind a question; and does something in it come from outside? (Then the answer can be a yes. Where nothing does, there is another run)"""
        word = self.takes()
        if HIDDEN in word:
            raise NotSaid
        return word, HOLE in word or BROUGHT in word

    def any_of(self, deep: int) -> _Fits:
        """a -o b; and a , b: both, and what counts is the last"""
        if deep > 40:
            raise NotSaid
        rows: List[List[Optional[_Fits]]] = [[self.all_of(deep)]]
        while self.next() in ("-o", "-or", ","):
            if self.takes() == ",":
                if self.by.box():
                    raise Refused
                rows.append([])
            rows[-1].append(self.all_of(deep))
        if None in rows[0]:                                         # (busybox, and nothing between two -o: there it ends)
            rows[0] = rows[0][:rows[0].index(None)] or [_always]
        some = [[one for one in row if one is not None] for row in rows]
        return some[0][0] if len(some) == 1 and len(some[0]) == 1 else lambda *of: [any(one(*of) for one in row) for row in some][-1]

    def all_of(self, deep: int) -> Optional[_Fits]:
        row: List[_Fits] = []
        while self.at < len(self.words) and self.next() not in ("-o", "-or", ",", ")"):
            if self.next() in ("-a", "-and"):
                self.at += 1
                if (not row or self.at >= len(self.words) or self.next() in _FIND_JOINS) and not self.by.box():
                    raise Refused
            else:
                fits = self.one(deep)
                row += [fits] if fits is not None else []
        if not row and not self.by.box():
            raise Refused
        return None if not row else row[0] if len(row) == 1 else lambda *of: all(one(*of) for one in row)

    def one(self, deep: int) -> Optional[_Fits]:
        """One question, with a ! in front of it or without. None: it is none (to busybox -maxdepth 1 and the like are said of the whole, and a ! in front of
        them, or in front of nothing, goes to the next one that there is)"""
        while self.next() in ("!", "-not"):
            self.at += 1
            self.no = not self.no
        if (self.at >= len(self.words) or self.next() in _FIND_JOINS) and self.by.box():
            return None
        word = self.takes()
        if word in _FIND_JOINS or _NOT_IN_BOX_RE.match(word) is not None and self.by.box():
            raise Refused
        if word in _FIND_LIMITS and self.by.box():
            self.asked(word)
            return None
        no, self.no = self.no, False
        if word == "(" and self.next() == ")" and self.by.box():
            self.at += 1
            fits: _Fits = _always
        elif word == "(":
            fits, self.no = self.any_of(deep + 1), False
            if self.takes() != ")":
                raise Refused
        else:
            fits = self.asked(word)
        return (lambda *of: not fits(*of)) if no else fits

    def asked(self, word: str) -> _Fits:                            # pylint: disable=too-many-return-statements,too-many-branches
        """One question, or one thing to do"""
        if word in _FIND_SETS or word == "-true":
            self.deep = self.deep or word in ("-depth", "-d")
            if word == "-follow" and self.tree.links:
                raise NotSaid
            return _always
        if word in ("-maxdepth", "-mindepth"):
            said, some = self.asks_for()
            if not some and re.fullmatch(r"\+?[0-9]{1,6}", said) is None:
                raise Refused
            if not some:
                self.least, self.most = (self.least, int(said)) if word == "-maxdepth" else (int(said), self.most)
            return _always
        if word in ("-false", "-nouser", "-nogroup"):
            return lambda *_: False
        if word in ("-name", "-iname", "-path", "-wholename", "-ipath", "-iwholename"):
            return self.named(word[1] == "i", word[-4:] == "name" and word[-9:] != "wholename")
        if word in ("-regex", "-iregex", "-regextype"):
            return self.pattern(word)
        if word in ("-type", "-xtype"):
            kinds, some = self.asks_for()
            if some:
                return _always
            if re.fullmatch("[bcdpfls]" + "(?:,[bcdpfls])*" * ("," in kinds and not self.by.box()), kinds) is None:
                raise Refused
            return lambda _shown, kind, path: (self.tree.like(self.tree.real(path)) if word == "-xtype" and kind == "l" else kind) in kinds.split(",")
        if word in ("-empty", "-size"):
            return self.size(*(self.asks_for() if word == "-size" else ("", False)))
        if _FIND_TIMES_RE.match(word) is not None:                  # (what the script made, it made just now)
            said, some = self.asks_for()
            if some or self.tree.dated or re.fullmatch("[+-]?[0-9]{1,6}", said) is None or said[:1] != "+" and said.strip("-0") == "" and word[-3:] == "min":
                return _always if some else lambda *_: self.by.unsure()
            return lambda *_: said[:1] != "+" and (said[:1] == "-") == (said.strip("-0") != "")
        if word in ("-readable", "-writable", "-executable") or _FIND_ASKS_RE.match(word) is not None:
            return self.of_machine(word, *(self.asks_for() if _FIND_ASKS_RE.match(word) is not None else ("", False)))
        return self.done(word)

    def of_machine(self, word: str, said: str, some: bool) -> _Fits:
        """What the machine knows of a file: whose it is, who may do what with it, when it was written"""
        than = self.tree.real(placed(self.cwd, said)) if word[-5:] == "newer" or word == "-samefile" else ""
        if than and not some and self.tree.kind(than) == "-":
            raise Refused
        runs = word == "-executable" or word == "-perm" and re.fullmatch(r"[-/+](?:0*1[01]{0,2}|[ugoa]*\+?[+=]?x)", said) is not None

        def fits(_shown: str, kind: str, path: str) -> bool:
            if some:
                return True
            if runs and (kind == "d" or self.tree.runs.get(path, False) is not None):
                return kind == "d" or bool(self.tree.runs.get(path, False))
            if than and path == than:
                return word == "-samefile"
            if word == "-perm" and re.fullmatch("0*[0246]{1,3}", said) is not None and (kind == "d" or self.tree.runs.get(path, False) is True):
                return False                                        # (644: no folder is so, and nothing that can be started)
            return self.by.unsure()
        return fits

    @staticmethod
    def last(shown: str) -> str:
        return shown.rstrip("/").rpartition("/")[2] or shown[:1]

    def named(self, either: bool, last: bool) -> _Fits:
        """-name, -path. `either`: a and A are the same to it"""
        said, some = self.asks_for()
        said = said.replace(HOLE, "*").replace(BROUGHT, "*") if some else said
        like = self.by.like(said.lower() if either else said)

        def fits(shown: str, _kind: str, _path: str) -> bool:
            name = self.last(shown) if last else shown
            if like(name.lower() if either else name):
                return True
            return HOLE in name or BROUGHT in name or HIDDEN in name and can_end_so(known_end(name), said) and self.by.unsure()    # (the name of a file that nobody knows)
        return fits

    def pattern(self, word: str) -> _Fits:
        said, some = self.asks_for()
        if word == "-regextype":
            if some or said not in _FIND_WIDE and said not in _FIND_NARROW and said not in ("emacs", "findutils-default"):
                raise NotSaid
            self.wide = None if said in ("emacs", "findutils-default") else said in _FIND_WIDE
            return _always
        if some:
            return _always
        if re.search(r"\\[0-9<>`'bBwWsS]", said) is not None or self.wide is None and "{" in said or "\n" in said:
            raise NotSaid
        if self.wide is None and re.search(r"[+?]", said) is not None and not self.by.box():        # (its usual patterns: + and ? as in the wide ones, | behind a stroke)
            said = re.sub(r"(\\.|\[\^?\]?[^\]]*\])|([+?])", lambda m: m.group(1) or "\\" + m.group(2), said)
        try:
            find = jh_sed.Find("^(" + said + ")$" if self.wide else "^\\(" + said + "\\)$", bool(self.wide), True, "i" if word == "-iregex" else "", False)
        except ValueError as e:
            raise NotSaid from e

        def fits(shown: str, _kind: str, _path: str) -> bool:
            try:
                return find.asks(shown) or _NOT_KNOWN_RE.search(shown) is not None and self.by.unsure()    # (a name of which nobody knows a part)
            except ValueError as e:
                raise NotSaid from e
        return fits

    def size(self, said: str, some: bool) -> _Fits:
        """-size 3c; and -empty"""
        m = _FIND_SIZE_RE.match(said)
        if said and m is None and not some:
            raise NotSaid

        def fits(_shown: str, kind: str, path: str) -> bool:
            if some:
                return True
            if kind == "d" and m is None and (any(self.tree.below(path)) or self.tree.folders.get(path)):
                return not any(self.tree.below(path))
            held = self.tree.get(path) if kind == "f" else None
            text = "".join(held or ())
            if held is None or any(mark in text for mark in (HOLE, BROUGHT, HIDDEN)) or path in self.tree.began:
                return self.by.unsure()
            count = len(text.encode("utf-8", "surrogatepass"))
            if m is None:
                return not count
            sign, number, unit = m.groups()
            each = {"": 512, "b": 512, "c": 1, "w": 2, "k": 1024, "M": 1 << 20, "G": 1 << 30}[unit]
            blocks = (count + each - 1) // each
            return blocks > int(number) if sign == "+" else blocks < int(number) if sign == "-" else blocks == int(number)
        return fits

    def done(self, word: str) -> _Fits:
        """What does something with a name"""
        if word == "-prune":
            def passes(*_: str) -> bool:
                self.passes_by = True
                return True
            return passes
        self.acts = True
        if word == "-quit":
            def quits(*_: str) -> bool:
                raise _Quits
            return quits
        if word in ("-print", "-print0", "-ls"):
            end = ZERO if word == "-print0" else "\n"
            return lambda shown, _kind, _path: self.do(Step("say", HIDDEN if word == "-ls" else shown + end, (), shown), True)
        if word == "-printf":
            said = self.takes()
            return lambda shown, kind, _path: self.do(Step("say", self.written(said, shown, kind), (), shown), True)
        if word == "-delete":
            self.deep = True
            return lambda shown, kind, _path: shown == "." or self.do(Step("away", kind, (), shown), False)
        if word in ("-exec", "-execdir", "-ok", "-okdir"):
            row: List[str] = []
            while not row or row[-1] != ";" and row[-2:] != ["{}", "+"]:
                row.append(self.takes())
            if len(row) < 2:
                raise Refused
            if row[-1] == "+":
                if word != "-exec":
                    raise NotSaid
                self.together.append((row[:-2], []))
                return self.gathers(self.together[-1][1])
            later = self.at >= len(self.words) and word[:3] != "-ok"
            return lambda shown, _kind, _path: (word[:3] != "-ok" or self.by.unsure()) and self.do(Step(
                "run", word, [one.replace("{}", "./" + self.last(shown) if word[-3:] == "dir" else shown) for one in row[:-1]], shown), later)
        raise NotSaid

    def gathers(self, names: List[str]) -> _Fits:
        def fits(shown: str, _kind: str, _path: str) -> bool:
            self.names.append(shown)
            if not self.over:
                names.append(shown)
            return True
        return fits

    def do(self, step: Step, later: bool) -> bool:
        """`later`: nobody asks whether it goes well"""
        if step.what != "away":
            self.names.append(step.name)
        if self.over:
            return True
        self.steps.append(step)
        if later:
            return True
        some, self.steps = self.steps, []
        went = self.by.does(some)
        return self.by.unsure() if went is None else went

    def written(self, said: str, shown: str, kind: str) -> str:
        """-printf: %p the name, %f its last part, %h what stands in front of that, %P it without the folder where the find began, %H that one, %d how deep"""
        out: List[str] = []
        for m in _FIND_SAYS_RE.finditer(said):
            how, letter, sign = m.groups()
            if sign is not None:
                if sign == "c":
                    break
                out.append(one_byte(int(sign, 8) & 255) if sign.isdigit() else _ESCAPED.get(sign, "\\" + sign))
            elif letter is None:
                out.append(m.group())
            else:
                inside = shown[len(self.begin):].lstrip("/")
                front = shown.rstrip("/").rpartition("/")[0]
                one = {"p": shown, "f": self.last(shown), "h": front or ("/" if shown[:1] == "/" else "."), "P": inside, "H": self.begin, "y": kind,
                       "d": str(inside.count("/") + 1 if inside else 0), "l": "" if kind != "l" else None, "%": "%"}.get(letter)
                if one is None or re.fullmatch(r"-?(?:[1-9][0-9]{0,2})?(?:\.[0-9]{1,3})?", how) is None:        # (its size, when it was written, whose it is)
                    out.append(HIDDEN)
                else:
                    out.append("%" if letter == "%" else ("%" + how + "s") % one)
        return "".join(out)

    def in_doubt(self, ends: List[str]) -> int:
        """Of how many names can nobody say which comes first? (A folder comes before what is in it. `ends`: the names with a -quit)"""
        names = self.names[::-1] if self.deep else self.names
        if ends and all((one + "/").startswith(ends[0].rstrip("/") + "/") for one in names + ends):
            return 0
        names = names + [one for one in ends if one not in names]
        return len(names) if any(not (b + "/").startswith(a.rstrip("/") + "/") for a, b in zip(names, names[1:])) else 0


def _turned(names: Dict[str, str]) -> Dict[str, str]:
    """The same names, and in every folder the last one first"""
    under: Dict[str, List[str]] = {}
    for name in names:
        above = name.rpartition("/")[0]
        under.setdefault(above if above in names else "", []).append(name)
    out: Dict[str, str] = {}
    todo = list(under.get("", ()))
    while todo:
        name = todo.pop()
        out[name] = names[name]
        todo += under.get(name, ()) if name else ()
    return out


def sought(tree: Tree, cwd: str, words: Sequence[str], by: Asks) -> Found:
    """find a b -name "*.c" -type f: which of the names that the script made, a folder before what is in it; the order in a folder is one that nobody knows.
    NotSaid: a question that is not followed here, or a name that nobody knows"""
    words = list(words)
    while words and (words[0] in ("-H", "-P") or words[0] == "-L" and not tree.links):
        del words[0]
    n = next((i for i, one in enumerate(words) if one[:1] == "-" and one != "-" or one in ("!", "(")), len(words))
    begins: List[Tuple[str, str, List[str]]] = []
    missing = elsewhere = False
    for start in words[:n] or ["."]:
        path = tree.real(placed(cwd, start), start[-1:] in (".", "/"))
        kind = tree.kind(tree.real(path, False))
        besides = ["/".join(one) for one in perhaps_in(tree, path)] if kind != "-" and not tree.stands_for([path]) else []
        if not besides and not any(tree.below(path)) and (not kind and not tree.like(tree.real(path, False)) or _NOT_KNOWN_RE.search(path) is not None):
            elsewhere = True
        elif kind == "-":
            missing = True
        else:
            begins.append((start, path, besides))
    if elsewhere and not begins:
        raise Outside
    whole = _Expression(tree, cwd, words[n:], by)
    kinds = [tree.like(tree.real(path, False)) or "d" for _, path, _ in begins]
    by.goes_in({path for kind, (_, path, _) in zip(kinds, begins) if kind == "d" and whole.most > 0})
    ends: List[str] = []
    for kind, (start, path, besides) in zip(kinds, begins):
        whole.begin = start
        row = [(start, kind, path, 0)]
        if kind == "d" and whole.most > 0:
            front = start if start[-1:] == "/" else start + "/"
            inside = dict(tree.below(path))
            inside.update((one, "f") for one in [*besides, *by.others] if one not in inside)
            row += [(front + name, one, placed(path, name), name.count("/") + 1) for name, one in (_turned(inside) if by.turned else inside).items() if
                    name.count("/") < whole.most]
        left_out: List[str] = []
        for shown, one, at, deep in reversed(row) if whole.deep else row:
            if deep < whole.least or any(shown.startswith(gone) for gone in left_out):
                continue
            whole.passes_by = False
            try:
                if whole.fits(shown, one, at) and not whole.acts:
                    whole.do(Step("say", shown + "\n", (), shown), True)
            except _Quits:
                ends.append(shown)
                whole.over = True
            if whole.passes_by and not whole.deep:
                left_out.append(shown.rstrip("/") + "/")
    steps = whole.steps + [Step("run", "+", [*some, *names], "") for some, names in whole.together if names]
    return Found(steps, missing, elsewhere, whole.in_doubt(ends))


def with_names(words: Sequence[str]) -> Iterator[List[str]]:
    """The commands to which a find hands its names"""
    for i, one in enumerate(words):
        if one in ("-exec", "-execdir", "-ok", "-okdir"):
            row = list(words[i + 1:next((k for k in range(i + 1, len(words)) if words[k] == ";" or words[k] == "+" and words[k - 1] == "{}"), len(words))])
            if row:
                yield row


# ---------------------------------------------------------------------------------------------------------------------------
# what the usual programs do with the files that they are given by name
# ---------------------------------------------------------------------------------------------------------------------------

# the letters that stand for themselves, those that take a word (-n 3, -n3), the long options that do, and what the first word that is no option is: a
# file (""), what is to be done ("1"), or the only file that is read ("2": the one behind it is written)
_OPTIONS_OF: Dict[str, Tuple[str, str, str, str]] = {
    "cat": ("AbeEnstTuv", "", "", ""),
    "rev": ("0", "", "", ""),
    "tac": ("br", "s", "separator", ""),
    "base64": ("diD", "w", "wrap", ""),
    "sed": ("nErsuz", "el", "expression line-length", "1"),
    "cut": ("snz", "bcdf", "bytes characters delimiter fields output-delimiter", ""),
    "head": ("qvz", "nc", "lines bytes", ""),
    "tail": ("fFqrvz", "ncs", "lines bytes sleep-interval pid max-unchanged-stats", ""),
    "awk": ("", "Fv", "assign field-separator", "1"),
    "fold": ("bcs", "w", "width", ""),
    "paste": ("sz", "d", "delimiters", ""),
    "gunzip": ("cdfklnNqtv", "S", "suffix", ""),
    "xxd": ("abeEiprRu", "cglosn", "", "2"),
    "sort": ("bdfgiMhnRrVcCmsuz", "koStT", "key field-separator output buffer-size temporary-directory parallel batch-size compress-program random-source files0-from", ""),
    "uniq": ("cdDuiz", "fsw", "skip-fields skip-chars check-chars", "2"),
    "wc": ("clwmL", "", "files0-from", ""),
    "grep": ("EFGPivwxcLloqsnbHhaIrRzUTVyu", "emABCdD", "regexp max-count after-context before-context context directories devices binary-files include exclude "
             "exclude-dir exclude-from label file", "1"),
    "shuf": ("erz", "ino", "input-range head-count output random-source", ""),
    "iconv": ("cls", "fto", "from-code to-code output", ""),
    "md5sum": ("bctwz", "", "", ""),
    "b2sum": ("bctwz", "l", "length", ""),
    "cksum": ("z", "al", "algorithm length", ""),
    "sum": ("rs", "", "", ""),
    "od": ("bcdfilosxv", "AjNtwS", "address-radix skip-bytes read-bytes format strings", ""),
    "hexdump": ("bcCdovx", "efns", "", ""),
    "nl": ("p", "bdfhilnsvw", "body-numbering section-delimiter footer-numbering header-numbering line-increment join-blank-lines number-format number-separator "
           "starting-line-number number-width", ""),
    "column": ("txeJdLm", "csoNRHTWEOnrpil", "columns separator output-separator output-width table-columns table-right table-hide table-truncate table-wrap "
               "table-order table-name tree tree-parent tree-id", ""),
    "fmt": ("cstu", "wpg", "width prefix goal", ""),
    "expand": ("i", "t", "tabs", ""),
    "unexpand": ("a", "t", "tabs", ""),
    "split": ("dexu", "abClnt", "suffix-length additional-suffix bytes line-bytes lines number separator filter", ""),
    "join": ("iz", "aevojt12", "", ""),
    "comm": ("123z", "", "output-delimiter", ""),
    "diff": ("abBcdeEiInNpqrstTuvwy", "CUDFLSxXW", "label exclude exclude-from width horizon-lines show-function-line starting-file", ""),
    "cmp": ("bls", "in", "bytes ignore-initial", ""),
    "strings": ("afow", "nteTsU", "bytes radix encoding target output-separator", ""),
    "tsort": ("", "", "", ""),
    "file": ("bcCdEhiklLNnprsSvzZ0", "efFmP", "exclude files-from separator magic-file parameter", ""),
    "gzip": ("cdfhklnNqrtvV123456789", "S", "suffix", ""),
    "xz": ("zdtlkfcqvhHVeLs0123456789", "STFCM", "suffix threads format check memlimit", ""),
    "m4": ("EePQsG", "BDdFHILltU", "", ""),
    "jq": ("ncCMSsRrjaehV", "Lf", "", "1"),
}
_ALIKE = {"hd": "hexdump", **dict.fromkeys(("bzip2", "bunzip2", "bzcat", "unxz", "xzcat", "lzma", "unlzma", "lzcat", "zstd", "unzstd", "zstdcat"), "xz"),
          "egrep": "grep", "fgrep": "grep", "gawk": "awk", "mawk": "awk", "nawk": "awk", "zcat": "gunzip", "base32": "base64",
          "sha1sum": "md5sum", "sha224sum": "md5sum", "sha256sum": "md5sum", "sha384sum": "md5sum", "sha512sum": "md5sum"}
_SAID_LONG = {"count": "c", "files-with-matches": "l", "files-without-match": "L", "with-filename": "H", "no-filename": "h", "quiet": "q", "silent": "q",
              "recursive": "r", "dereference-recursive": "R", "serial": "s", "verbose": "v"}
_SETS_IT_RE = re.compile(r"[A-Za-z_]\w*=")


class Words(NamedTuple):
    """`files`: which of the words of a program are files that it reads, - among them. `letters`: the options that it is given. `to`: the file that it
    writes of itself (sort -o a), and `rest`: its words without that"""
    files: List[int]
    letters: str
    to: Optional[str]
    rest: List[str]


def words_of(name: str, args: Sequence[str]) -> Optional[Words]:
    """How the words behind a program part. None: that is not known here"""
    known = _OPTIONS_OF.get(_ALIKE.get(name, name))
    if known is None:
        return None
    alone, taking, long, first = known
    out: List[int] = []
    rest: List[str] = []
    to: Optional[str] = None
    letters, does, ended, i = "", first == "1", False, 0
    while i < len(args):
        one, i = args[i], i + 1
        rest.append(one)
        if ended or one[:1] != "-" or one == "-":
            if not ended and one[:1] == "+" and name in ("tail", "head", "sort", "uniq"):          # (tail +3 a: as it was written once)
                return None
            out.append(i - 1)
            ended = ended or _ALIKE.get(name, name) == "awk"
        elif one == "--":
            ended = True
        elif one[:2] == "--":
            said, sign, value = one[2:].partition("=")
            some = [word for word in long.split() if word.startswith(said)]
            letters += _SAID_LONG.get(said, "")
            if not some:
                continue
            if some[0] in ("file", "files0-from", "exclude-from"):
                return None
            does = does and some[0] not in ("expression", "regexp")
            if not sign:
                value, i = args[i] if i < len(args) else "", i + 1
                rest.append(value)
            if some[0] == "output":
                to, rest = value, rest[:-1 - (not sign)]
        elif one[1:].isdigit() and name in ("head", "tail", "fold", "uniq"):
            if i != 1:
                return None
        else:
            for n, c in enumerate(one[1:], 2):
                if c in taking:
                    value = one[n:]
                    if not value:
                        value, i = args[i] if i < len(args) else "", i + 1
                        rest.append(value)
                    does = does and c != "e"
                    if c == "o" and name in ("sort", "shuf", "iconv"):
                        to = value
                        del rest[-1 - (not one[n:]):]
                        rest += [one[:n - 1]] * (n > 2)
                    break
                if c not in alone:
                    return None
                letters += c
    if does:
        out = out[1:]
    if _ALIKE.get(name, name) == "awk":
        out = [at for at in out if _SETS_IT_RE.match(args[at]) is None]                              # (a=5: it sets that, and goes on with the next one)
    if first == "2" and len(out) == 2:                              # (it takes no third)
        to, out, rest = args[out[1]], out[:1], [one for at, one in enumerate(args) if at not in out[1:]]
    if name == "shuf" and ("e" in letters or any(one[:2] == "-i" or one[:3] == "--i" for one in args)):
        out = []
    return Words(out, letters, to, rest)


_SIZE_RE = re.compile(r"(\d+)([ckKwbM]|kB|MB)?\Z", re.A)
_SIZES = {None: 1, "c": 1, "w": 2, "b": 512, "k": 1024, "K": 1024, "kB": 1000, "M": 1024 * 1024, "MB": 1000 * 1000}


# programs that never look at their input, whatever their words are; some that always take all of it; and options of others that say whether they do
_LEAVES_INPUT = frozenset(
    "echo printf true false test [ ls du df stat date uname id whoami hostname printenv sleep seq yes basename dirname realpath readlink expr nproc ps kill pkill "
    "killall pgrep pidof tty tput clear getent groups users who w uptime free lsof ss netstat ip ifconfig arch locale getconf logname mktemp mkdir mkfifo touch chmod "
    "chown chgrp ln rmdir unlink truncate install which whereis wget".split())
_TAKES_INPUT = frozenset(("tr", "tee", "xargs", "envsubst", "bc"))
# (and where a machine has no such program, nothing is read)
SOMEWHERE = frozenset("gawk mawk fmt join column less more strings tsort diff cmp file tar bsdtar busybox factor numfmt".split())
_NAMES_OF_INPUT = frozenset(("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"))
_RUNS_ONE = frozenset(("-exec", "-execdir", "-ok", "-okdir", "-files0-from"))
_NO_SSH_INPUT_RE = re.compile(r"-[46AaCfGgKkMNnqsTtVvXxYy]*n[46AaCfGgKkMNnqsTtVvXxYy]*\Z")
_TAKES_A_FILE = {"grep": r"-[^-ABCDdefm]*([ABCDdefm])", "sed": r"-[^-efl]*([efl])", "awk": r"-([Ffv])"}
_LISTS_RE = re.compile(r"-[erz]*[ei]|--echo|--input-range")
_QUITS_RE = re.compile(r"([0-9]*)q\Z")
_NO_SSL_INPUT = frozenset("rand version genrsa ciphers list help errstr prime speed genpkey".split())


def _only_begins(program: str) -> Optional[bool]:
    """Has a program of awk no more than what it does before it reads? None: that is not known here"""
    if "getline" in program:
        return None
    deep, i, heads, head = 0, 0, [], ""                             # type: int, int, List[str], str
    while i < len(program):
        c = program[i]
        if c == '"':
            m = re.compile(r'"(?:[^"\\]|\\.)*"', re.S).match(program, i)
            i = m.end() if m is not None else len(program)
            head += '"' * (not deep)
            continue
        if c == "{":
            if not deep:
                heads.append(head.strip(" \t\n;"))
                head = ""
            deep += 1
        elif c == "}":
            deep -= 1
        elif not deep:
            head += c
        i += 1
    return bool(heads) and not head.strip(" \t\n;") and all(one == "BEGIN" or one.startswith(("function ", "func ")) for one in heads)


def _tar_reads(args: Sequence[str]) -> Optional[bool]:
    """tar xf -, tar -tz: whether it reads the archive from its input"""
    does, file, i = "", None, 0                                     # type: str, Optional[str], int
    while i < len(args):
        one, i = args[i], i + 1
        if one[:2] == "--":
            word, sign, value = one[2:].partition("=")
            if word == "file":
                file = value if sign else args[i] if i < len(args) else ""
                i += not sign
            does += {"extract": "x", "get": "x", "list": "t", "create": "c", "append": "c", "update": "c", "diff": "x", "compare": "x"}.get(word, "")
        elif one[:1] == "-" and one != "-" or i == 1:
            letters = one.lstrip("-") if i == 1 or one[:1] == "-" else one
            does += "".join("c" if c in "cru" else "x" for c in letters.partition("f")[0] if c in "xtcru")
            if "f" in letters:
                rest = letters.partition("f")[2]
                if one[:1] == "-" and rest:
                    file = rest
                else:                                               # (tar xfz a: the letters behind it are letters)
                    does += "".join("c" if c in "cru" else "x" for c in rest if c in "xtcru")
                    file = args[i] if i < len(args) else ""
                    i += 1
            elif one[:1] == "-" and letters[-1:] in ("C", "T", "X", "b", "I"):
                i += 1
    if not does:
        return None
    return does[0] == "x" and file in (None, "-")


def programs_in(name: str, args: Sequence[str]) -> List[str]:
    """sed -f a, awk -f a: the files that say what it does"""
    pattern = _TAKES_A_FILE.get(_ALIKE.get(name, name))
    out: List[str] = []
    for n, one in enumerate(args if pattern is not None else ()):
        if one == "--":
            break
        m = re.match(pattern or "", one) if one[:2] != "--" else None
        if m is not None and m.group(1) == "f" or one == "--file":
            out.append(one[m.end():] if m is not None and m.end() < len(one) else args[n + 1] if n + 1 < len(args) else "")
        elif one[:7] == "--file=":
            out.append(one[7:])
    return out


def reads_input(name: str, args: Sequence[str]) -> Optional[bool]:
    """Does a program read what stands on its input, so that nobody finds that there who comes behind it? None: nobody knows, or not every machine has it"""
    out = _reads(name, args)
    return None if out and name in SOMEWHERE else out


def _reads(name: str, args: Sequence[str]) -> Optional[bool]:
    if name in _LEAVES_INPUT:
        return False
    if name in _TAKES_INPUT:
        return True
    if name in ("rm", "cp", "mv"):                                  # (only where it is told to ask: rm -i a)
        return None if any(one[:1] == "-" and ("i" in one if one[1:2] != "-" else one[:4] == "--in") for one in args) else False
    if name == "find":
        return None if _RUNS_ONE.intersection(args) else False
    if name == "ssh":
        return False if any(_NO_SSH_INPUT_RE.match(one) for one in args) else None
    if name == "shuf" and any(_LISTS_RE.match(one) for one in args):
        return False
    if name in ("tar", "bsdtar"):
        return _tar_reads(args)
    bare = [one for one in args if one[:1] != "-" or one == "-"]
    if name == "openssl":
        if "-in" in args or args[:1] and args[0] in _NO_SSL_INPUT:
            return False
        return True if len(bare) == 1 else None
    if name in ("factor", "numfmt", "dc", "uudecode"):
        return not args if name == "dc" else not bare
    if name == "uuencode":
        return len(bare) < 2
    if name in ("jq", "yq") and any(one[:2] == "--" for one in args):
        return None
    words = words_of(name, args)
    if words is None and _ALIKE.get(name, name) in _TAKES_A_FILE:  # grep -f a, sed -f a: what it does stands in there
        rest, i, told = [], 0, False                                # type: List[str], int, bool
        while i < len(args):
            one, i = args[i], i + 1
            if one == "--":
                rest += args[i:]
                break
            if one[:1] != "-" or one == "-":
                rest.append(one)
            elif one[:2] == "--":
                told |= one[:6] == "--file"
                i += one in ("--file", "--regexp", "--expression", "--assign", "--field-separator")
            else:
                m = re.match(_TAKES_A_FILE[_ALIKE.get(name, name)], one)
                told |= m is not None and m.group(1) == "f"
                i += m is not None and m.end() == len(one)
        if told:
            return not rest or not _NAMES_OF_INPUT.isdisjoint(rest)
    if words is None:
        return None if bare else True if name in _OPTIONS_OF or name in _ALIKE else None
    files = [args[at] for at in words.files]
    alike = _ALIKE.get(name, name)
    if alike == "awk":
        program = next((one for n, one in enumerate(args) if (one[:1] != "-" or one == "-") and (not n or args[n - 1] not in ("-F", "-v"))), "")
        if any(one[:2] == "-f" or one[:6] == "--file" for one in args):
            return None if files else True
        only = _only_begins(program)
        if only is not False:
            return False if only else None
    if name == "jq" and "n" in words.letters:
        return False
    if name == "split":
        files = files[:1]
    if not files:
        return name not in ("cmp", "diff", "comm", "join", "file") and not (alike == "grep" and not {"r", "R"}.isdisjoint(words.letters))
    return name == "cmp" and len(files) == 1 or not _NAMES_OF_INPUT.isdisjoint(files)


_COUNTS_OF = {"od": (r"-(?:N|-read-bytes=?)([0-9]*)\Z", ("-N", "--read-bytes")), "hexdump": (r"-n([0-9]*)\Z", ("-n",)), "hd": (r"-n([0-9]*)\Z", ("-n",)),
              "xxd": (r"-l([0-9]*)\Z", ("-l",))}


def left_by(name: str, args: Sequence[str]) -> Optional[Tuple[str, int]]:
    """How much a program takes of its input, so that whoever comes next finds the rest. lines, some: so many lines, or bytes, of an input that is a file, and
    all of others; bytes: also of others, but not in every set of tools; exact: always. ("", 0): of a file nobody follows that. None: all of it"""
    words = words_of(name, args)
    if name in _COUNTS_OF:
        for n, one in enumerate(args):
            m = re.match(_COUNTS_OF[name][0], one)
            if m is not None:
                value = m.group(1) or (args[n + 1] if n + 1 < len(args) and one in _COUNTS_OF[name][1] else "")
                return ("exact" if name == "od" else "some", int(value)) if value.isdigit() and value.isascii() else ("", 0)
        return None
    if name in ("cmp", "diff", "factor"):
        return "", 0
    if name == "head":
        said = None
        for n, one in enumerate(args):
            m = re.match(r"-(?:n|-lines=?|c|-bytes=?)?([0-9]*)\Z", one)
            if m is None or one == "-":
                continue
            value = m.group(1) or (args[n + 1] if n + 1 < len(args) and one in ("-n", "-c", "--lines", "--bytes") else "")
            if not value.isdigit() or not value.isascii():
                return "", 0
            said = "bytes" if one[:2] == "-c" or one[:3] == "--b" else "lines", int(value)
        return said or ("lines", 10)
    if name == "sed":
        bare = [one for one in args if one[:1] != "-" or one == "-"]
        m = _QUITS_RE.match(bare[0]) if len(bare) == 1 and "e" not in "".join(args[:1]) else None
        if m is not None:
            return "lines", int(m.group(1) or 1)
        return ("", 0) if any("q" in one or "Q" in one for one in args) else None
    if _ALIKE.get(name, name) == "grep" and words is not None:
        told = any(re.match(r"-[A-Za-z]*m|--max-count", one) for one in args)
        return ("", 0) if told or not {"q", "l", "L"}.isdisjoint(words.letters) else None
    return None


def _size(said: str) -> int:
    """bs=1k, count=2x3"""
    out = 1
    for part in said.split("x"):
        m = _SIZE_RE.match(part)
        if m is None or len(part) > 9:
            raise ValueError
        out *= int(m.group(1)) * _SIZES[m.group(2)]
    return out


class Copies(NamedTuple):
    """dd if=a of=b bs=1 skip=2 count=3: from where to where, which part of it, and where that goes in b. `cuts`: b ends behind it. `how`: ucase"""
    source: Optional[str]
    target: Optional[str]
    begin: int
    count: Optional[int]
    at: int
    cuts: bool
    how: str
    by_reads: bool

    def of(self, text: str, old: str) -> str:
        """What stands in b then. ValueError: that is not followed"""
        if not text.isascii() or not old.isascii() and (self.at or not self.cuts):
            raise ValueError
        part = text[self.begin:] if self.count is None else text[self.begin:self.begin + self.count]
        if self.by_reads and len(part) != len(text) - self.begin:   # (what comes through a pipe comes in pieces, and count= counts those)
            raise ValueError
        part = part.upper() if self.how == "ucase" else part.lower() if self.how == "lcase" else part
        if self.at > len(old):
            raise ValueError                                        # (zero bytes up to there)
        return old[:self.at] + part + ("" if self.cuts else old[self.at + len(part):])


def copied_by_dd(args: Sequence[str]) -> Copies:
    """ValueError: that is not followed"""
    said: Dict[str, str] = {}
    for one in args:
        key, sign, value = one.partition("=")
        if not sign or key not in ("if", "of", "bs", "ibs", "obs", "count", "skip", "iseek", "seek", "oseek", "conv", "status", "iflag", "oflag"):
            raise ValueError
        said[{"iseek": "skip", "oseek": "seek"}.get(key, key)] = value
    how = [one for one in said.get("conv", "").split(",") if one and one not in ("notrunc", "fsync", "fdatasync", "noerror")]
    flags = [one for word in (said.get("iflag", ""), said.get("oflag", "")) for one in word.split(",") if one and one not in ("fullblock", "sync", "dsync")]
    if len(how) > 1 or how and how[0] not in ("ucase", "lcase") or flags:
        raise ValueError
    reads = _size(said.get("bs", said.get("ibs", "512")))
    writes = _size(said.get("bs", said.get("obs", "512")))
    return Copies(said.get("if"), said.get("of"), _size(said.get("skip", "0")) * reads, _size(said["count"]) * reads if "count" in said else None,
                  _size(said.get("seek", "0")) * writes, "notrunc" not in said.get("conv", "").split(","), how[0] if how else "",
                  "count" in said and reads > 1 and "fullblock" not in said.get("iflag", ""))


# programs that write the files anew that they are given, and what in their words says so
_ANEW: Dict[str, str] = {
    "perl": r"-[^-MmIeE ]*i", "ruby": r"-[^-rIe ]*i", "gawk": r".*inplace", "awk": r".*inplace", "ed": "", "ex": "", "vi": "", "vim": "", "nvim": "",
    "recode": "", "dos2unix": "", "unix2dos": "", "fromdos": "", "todos": "", "sponge": "", "truncate": "", "strip": "", "shfmt": r"-w|--write", "gofmt": r"-w",
    "prettier": r"-w|--write", "black": "", "autopep8": r"-i|--in-place", "clang-format": r"-i", "yq": r"-i|--inplace", "xmlstarlet": r"-L|--inplace", "rustfmt": "",
    "sops": r"-i|--in-place"}
_PACKS = {"gzip": ".gz", "bzip2": ".bz2", "xz": ".xz", "zstd": ".zst", "lzma": ".lzma", "lz4": ".lz4", "compress": ".Z"}
_UNPACKS = {"gunzip": "gzip", "bunzip2": "bzip2", "unxz": "xz", "unzstd": "zstd", "unlzma": "lzma", "unlz4": "lz4", "uncompress": "compress"}
_TAKES_APART = frozenset(("rename", "prename", "perl-rename", "mmv", "7zr", "split", "csplit", "tar", "bsdtar", "cpio", "pax", "ar", "unzip", "uudecode", "7z", "7za", "unrar", "unar", "shar", "unshar"))
_AWK_WRITES_RE = re.compile(r'\bprintf?\b[^;}\n]*?>>?[ \t]*(?:"((?:[^"\\]|\\.)*)"[ \t]*(?=[;}\n]|\Z)|(\S))')
_AWK_PARTS_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"|\\\n|#[^\n]*|[A-Za-z_]\w*|[0-9.]+|>>|[<>=!]=|[ \t]+|/(?:[^/\\\n]|\\.)+/|.', re.S)
_SED_WRITES_RE = re.compile(r"(?:\A|[\n;{}/|,#0-9$!gpIiMme])[ \t]*w[ \t]+([^\n]+)")


class Writes(NamedTuple):
    """What a program does to files beside what it prints. `anew`: what stands in them now is not followed; `gone`: it takes them away; `others`: it can
    write files of names that nobody here knows; `empty`: nothing stands in them now; `reads`: and that is made of what stands in these (None: any of its words)"""
    anew: List[str]
    gone: List[str]
    others: bool
    empty: bool = False
    reads: Optional[List[str]] = None


_HANDS_ON_RE = re.compile(r"(?:.*/)?(?:\w*sh|env|sudo|doas|xargs|busybox|nice|nohup|timeout|time|find|parallel)\Z")


def _of_archive(name: str, args: Sequence[str]) -> Optional[Writes]:
    """tar cf a.tar b: only the archive is written; tar xf a.tar: whatever is in it; tar tf a.tar: nothing. None: it is not said which"""
    words, long = [one for one in args if one[:1] != "-"], [one for one in args if one[:2] == "--"]
    letters = "".join(one[1:] for one in args if one[:1] == "-" and one[:2] != "--")
    nothing = Writes([], [], False)
    if name in ("tar", "bsdtar"):
        old = args[0] if args and args[0][:1] != "-" else ""
        letters = "".join(re.match("-[^bfCgHIKLNTVX]*.?", one).group()[1:] for one in args if one[:1] == "-" and one[:2] != "--")    # type: ignore[union-attr]
        archive = next((one[7:] for one in long if one[:7] == "--file="), None)
        if archive is None and "f" in old:                          # (tar cfC a b: the words behind it, in the order of the letters)
            n = sum(c in "bfCgHIKLNTVX" for c in old[:old.index("f")])
            archive = args[1 + n] if len(args) > 1 + n else None
        for i, one in enumerate(args):
            if archive is None and (one == "--file" or one[:1] == "-" != one[1:2] and "f" in one):
                archive = one[one.index("f") + 1:] if one[:2] != "--" and one[-1:] != "f" else args[i + 1] if i + 1 < len(args) else None
        said = old + letters + "".join(one[2] for one in long if one in ("--create", "--append", "--update", "--extract", "--get", "--list")).replace("e", "x").replace("g", "x").replace("l", "t").replace("a", "r")
        if "x" in said:
            return nothing if "O" in said or "--to-stdout" in long else Writes([], [], True, False, [archive] if archive is not None else [])
        if any(c in said for c in "cru"):
            return Writes([archive] if archive not in (None, "-") else [], [], False, False, [one for one in args if one != archive])
        return nothing if "t" in said else None
    if name == "zip":
        return Writes([words[0] if "." in words[0].rpartition("/")[2] else words[0] + ".zip"] if words and "-" not in args else [], [], False, False, words[1:])
    if name == "unzip":
        return nothing if any(c in letters for c in "pcltvzZ") else Writes([], [], True, False, words[:1])
    if name == "cpio":
        return nothing if any(c in letters for c in "ot") or "--create" in long or "--list" in long or "--to-stdout" in long else Writes([], [], True, False, words)
    if name == "ar" and args:
        return Writes(words[1:2], [], False, False, words[2:]) if any(c in args[0] for c in "rqdms") else nothing if any(c in args[0] for c in "pt") else Writes([], [], True, False, words[1:2])
    if name in ("7z", "7za", "7zr") and args:
        return Writes(words[1:2], [], False, False, words[2:]) if args[0] in ("a", "u", "d", "rn") else nothing if args[0] in ("l", "t", "h", "i") or "-so" in args else Writes([], [], True, False, words[1:2])
    return None


def _written_by_awk(said: str) -> List[Optional[str]]:
    """The names behind print > "a"; None: one that is put together. A > in a text, in a remark and in brackets writes nothing"""
    if _AWK_WRITES_RE.search(said) is None:
        return []
    out: List[Optional[str]] = []
    prints, deep, last, i = False, 0, "", 0
    while i < len(said):
        m = _AWK_PARTS_RE.match(said, i)
        assert m is not None
        one, i = m.group(), m.end()
        if one[0] in " \t#" or one == "\\\n":
            continue
        if one[0] == '"' and len(one) == 1:                         # (a text without an end: nobody knows what is a sign here)
            return [None]
        if one[0] == "/" and len(one) > 1 and (re.match(r"[\w)\]$.\"]", last[-1:]) and last not in ("print", "printf", "return", "in")):              # (it divides)
            one, i = "/", m.start() + 1
        if one in ("print", "printf"):
            prints, deep = True, 0
        elif prints and one in ("(", "["):
            deep += 1
        elif prints and one in (")", "]"):
            deep -= 1
        elif one in (";", "\n", "{", "}"):
            prints = False
        elif prints and one in (">", ">>") and deep <= 0:
            to = re.compile(r'[ \t]*"((?:[^"\\\n]|\\.)*)"[ \t]*(?=[;}\n#]|\Z)').match(said, i)
            out.append(to.group(1) if to is not None else None)
            prints = False
        last = one
    return out


def written_by(name: str, args: Sequence[str]) -> Writes:
    """The files that a program writes of itself, where it is known for that"""
    words = [one for one in args if one[:1] != "-"]
    if name == "truncate":
        try:
            letters, words = options(name, args)
        except NotSaid:
            return Writes(words, [], False)
        return Writes(words, [], False, re.fullmatch("[<%/]?0+[a-zA-Z]*", letters.get("s", "")) is not None)
    if name == "patch":
        try:
            letters, words = options(name, args)
        except NotSaid:
            return Writes(words, [], True)
        if "C" in letters:                                          # (--dry-run)
            return Writes([], [], False)
        to = [letters[one] for one in "or" if letters.get(one, "-") != "-"]
        if "o" in letters:
            return Writes(to, [], False)                            # (and where it reads the patch from: what comes from outside puts nothing of the script's own there)
        return Writes(to + [posixpath.join(letters.get("d", ""), one) for one in words[:1]], [], not words, False, [letters["i"]] if "i" in letters else words[1:2])
    how = _ANEW.get(name)
    if how is not None and (not how or any(re.match(how, one) for one in args)):
        return Writes(words, [], False)
    if name in ("awk", "gawk", "mawk", "nawk"):
        to = [said for one in args for said in _written_by_awk(one)]
        return Writes([said for said in to if said is not None], [], None in to)
    if name == "sed":
        return Writes([m.group(1).strip() for one in args for m in _SED_WRITES_RE.finditer(one) if " " in one or "\n" in one], [], False)
    if name == "find":                                              # (and what the commands do that it hands the names to; a shell: anything)
        some = [Writes([], [], True) if _HANDS_ON_RE.match(row[0]) else written_by(row[0].rpartition("/")[2], row[1:]) for row in with_names(args)]
        return Writes([args[i + 1] for i, one in enumerate(args[:-1]) if one in ("-fprint", "-fprintf", "-fprint0", "-fls")] +
                      [name for one in some for name in one.anew if "{}" not in name], [], any(one.others for one in some))
    if name in ("rsync", "scp", "ditto") and len(words) > 1:
        return Writes([words[-1]] + ["%s/%s" % (words[-1].rstrip("/"), one.rstrip("/").rpartition("/")[2]) for one in words[:-1]], [], False)
    if name in _PACKS or name in _UNPACKS:
        letters = "".join(one[1:] for one in args if one[:1] == "-" and one[:2] != "--")
        if "c" in letters or "t" in letters or "l" in letters or {"--stdout", "--to-stdout", "--test", "--list"} & set(args):
            return Writes([], [], False)
        end = _PACKS[_UNPACKS.get(name, name)]
        opens = name in _UNPACKS or "d" in letters or {"--decompress", "--uncompress"} & set(args)
        gone = [] if "k" in letters or "--keep" in args or name in ("zstd", "unzstd", "lz4", "unlz4") else words
        return Writes([one[:-len(end)] if one.endswith(end) else one for one in words] if opens else [one + end for one in words], list(gone), False)
    return _of_archive(name, args) or Writes([], [], name in _TAKES_APART)
