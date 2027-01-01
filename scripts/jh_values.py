"""What each piece of a program can stand for, worked out in one sweep.

A call can be hidden in layers, and taking one layer off uncovers the next:

    e = getattr(__import__("o" + "s"), "metsys"[::-1])      a name put together, turned round, looked up and kept
    [e][0](given)                                           and called out of a list

Undoing one trick after the other in a fixed order finds each of them alone and misses them together: what the last step
uncovers is not looked at by the steps before it. So nothing is undone here. Every expression of the program has a slot for
all it can stand for: texts, functions, modules, lists. When a slot learns something new, whatever waits for it learns it at
once, and so on until nothing is new, in whatever order the tricks are stacked. That takes one sweep over the program and
work in proportion to what is learned, not one sweep for each layer.

called() then says for each call, and for each function that is handed on, which dangerous function it can be, and the plain
layout (jh_layout) writes that name in its place. Nothing of the program is ever run: the few operations on constant texts
that hide a name (joining, replacing, turning round, decoding) are done here.

A slot can hold more than one value, as a name can be assigned more than once; which of them it is when the program runs is
not decided. A slot that is given more texts than Most.texts stands for any text from then on, so that a crowd of harmless
values does not hide the one that counts."""

from __future__ import annotations

import ast
import bisect
import codecs
import collections
import copy
import functools
import gc
import itertools
import json
import math
import operator
import os.path
import re
import sys
import warnings
from typing import AbstractSet, Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple, Union

import jh_inplace
import jh_jstext
import jh_library
import jh_patterns
import jh_pytext
import jh_versions
from jh_looks import SECRET_NAME_RE, command_in, commands_in, in_one, looks, telling
from jh_shell import NOT_KNOWN, Texts, fetches, joins
from jh_texts import LONGEST, MOST_LETTERS, NOTHING, Either, halves, joined

Atom = Tuple[Any, ...]              # ("s", text) ("n", number) ("f", "os.system") ("l", list) ("o", object) ("r", function) ...
Called = Tuple[int, int, str, bool]  # from, to, the function's full name, and is it handed on (True) or called (False)?



MOST_COPIED = 60000                 # expressions that are read once more, for a call or for an item of a list


class Most(NamedTuple):
    """How much of a file is told apart"""
    steps: int                      # values handed on, more than it takes to go through the file once: the time
    facts: int                      # and values kept: the memory
    slots: int                      # and places for them, with what waits to be done: most of the memory
    texts: int                      # texts in one slot
    names: int                      # and short ones, as a name is
    lists: int                      # lists in one slot
    finals: int                     # and the states of a list that is changed
    alike: int                      # so many things of one kind stand in a slot by themselves
    crowd: int                      # and where it holds so many things already, two of a kind
    different: int                  # so many different ones: behind them stands one for all others that come here
    nested: int                     # q.a.b.c: so deep, what comes from elsewhere is told apart
    things: int                     # so many objects of classes have fields of their own
    methods: int                    # so many methods of them
    at_once: int                    # so many expressions are read once more for the calls of these
    copied: int                     # so many expressions are read once more, for a call or for an item of a list
    all: bool                       # is what is more than that followed as well, all of it as one?
    expressions: int                # a script with more of them than this is not begun: of 924 of real projects none of that size came to its end


# A file is read with the first, and nothing in it is left out. In one where everything is handed to everything (a library whose functions
# take any object and any function, and hand them on) that is too much. It is read once more with the second: a few things of each kind
# at every place, and what is one too many there is left out. Where even that is too much, once more with fewer still. That is always done
# soon, and it is said of the file that it was read like that.
UNKNOWN = NOT_KNOWN                                       # how a part of a command that nobody here knows is written down
MOST_WITH_GAPS = 4                                  # texts with such a part that are looked at, for one place
MOST_GAP_STEPS = 250_000_000                        # bytes of such texts, for one file (a page of 1.4 MB that is put together value by value needs 180 million)
MOST_PIECES = 40_000_000                            # letters and pieces of the long ones, that are put together whole
MOST_LONG_STEPS = 1_000_000                         # steps of the shell reader in all of these; and where they are used up, the report lists the file
_QUOTING_RE = re.compile(r"\\\n|[\\'\"]")
_LINE_RE = re.compile(r"(?:[^\\\n]|\\(?:[\s\S]|\Z))+")
_SEAM_RE = re.compile(r"\w[\w'\"\\]")            # a word that goes on in the next piece: "... | sh" + "x"
_PUTS_RE = re.compile(r"\$['\"({\w@*#?!-]|<\(|`|\beval\b|\balias\b|(?:\||--)\s*[^\s|;&]*[?*\[{]")       # what a shell puts together, and not by quotes alone
_NAMES_RE = re.compile(r"\$\{?[#!]?[\w@*?]|\balias\b")
_FUNCTION = "f", "Function"
PRIVATE = "\x01#"                                  # in front of the name of this.#x: no this[name] comes to it, and no loop over the names
EXACT = Most(steps=2_000_000, facts=250_000, slots=100_000, texts=32, names=96, lists=8, finals=32, alike=8, crowd=24, different=24, nested=3, things=200, methods=2000, at_once=8000,
             copied=MOST_COPIED, all=True, expressions=30_000)
BRIEF = Most(steps=3_000_000, facts=300_000, slots=125_000, texts=12, names=24, lists=4, finals=12, alike=4, crowd=8, different=4, nested=1, things=0, methods=0, at_once=0,
             copied=MOST_COPIED // 4, all=False, expressions=50_000)
LEAST = BRIEF._replace(steps=8_000_000, facts=600_000, slots=800_000, texts=4, names=8, lists=2, finals=4, alike=2, crowd=4, different=2, copied=MOST_COPIED // 8, expressions=1 << 60)

MOST_LISTS = 8                      # so many cases are looked at one by one
MOST_CROWDS = 4                     # so many things that stand for others are kept apart in one place
MOST_WAITING = 24               # places of a list that are told by themselves what is added to it
MOST_NUMBER = 10 ** 4000
MOST_AT_A_CALL = 16                 # and so many functions and things that can stand at a call, where a file is not read exactly
MOST_BESIDE_A_TEXT = 8              # and so many beside a key there
MOST_ORIGINS = 8                        # where a function was fetched is remembered for so many places, in a file that could not be read exactly
MOST_ITEMS = 64                     # and so many items of a list of which the order is not known
MOST_PLACES = 24                    # and so many places in a table for a value of which nobody knows the name
MOST_TOGETHER = 256                 # combinations of what the parts of one expression can be
MOST_STEPS = 10000000                # values handed on in one file: the time
MOST_FACTS = 1500000                # and values kept: the memory
MOST_COPIES = 2000                  # copies of tables and lists, in one file; and three of them one after the other. More: they are what they are copies of
MOST_WRITTEN = 1024                 # items that are kept in the order in which they are written or sorted
MOST_FLAT = 64                      # lists that a list of lists can be when it is laid flat; more: one, in any order
MOST_ROOM = 4_000_000               # letters of the texts that are longer than LONGEST, all of them together,
MOST_LONG = 8                       # and how many of these one name can stand for
SMALL = 80                          # expressions in a function that is read again for each
MOST_BODY = 240                     # and in one with statements, that is read again for each call
ANY: Atom = ("s", None)             # a text, and there were too many to say which; ("s", None, "on", "") is one that begins with "on"
OTHER: Atom = ("s", None, "", "", "other")      # one of too many, and none of them is what a dangerous function is called (put together with
                                    # something else it can be); ("s", None, "on", "", "other") is one of these that begins with "on"
HIDDEN: Atom = ("s", None, "", "")  # a text that is made of constants alone, in a way that is not followed: somebody has hidden it
_NONE: Atom = ("z", None)           # Python's None where a function is given it; ("z", True) is True
NUMBER: Atom = ("#", None)          # a number, likewise: window[i] in a loop is no name that nobody knows

_WHOLE = "%whole"                   # the object that holds every global name: window, builtins, globals()
_TABLE = frozenset(("get", "set", "pop", "setdefault", "__getitem__", "values", "items", "keys", "entries", "has", "update"))     # the methods of a table
_IN_PLACE = frozenset(("push", "append", "unshift", "extend", "insert", "pop", "splice", "fill", "remove", "shift", "reverse", "clear", "sort"))      # they change the list itself
_LIST = frozenset(("pop", "shift", "at", "find", "findLast", "__getitem__", "next", "concat", "slice", "filter", "copy", "values", "flat", "sort", "reverse", "toReversed",
                   "toSorted", "splice", "with", "toSpliced", "map", "forEach", "some", "every", "flatMap", "reduce", "reduceRight", "push", "append", "unshift", "insert", "join"))
_NAMES = "%names"                   # globals(), locals(): the names of the file itself, and nothing dangerous when all of them are gone through



def is_hidden(key: Atom) -> bool:
    """A text made of constants alone, in a way that is not followed. Its begin and its end can be known"""
    return key[0] == "s" and key[1] is None and len(key) == 4


def _can_be(atom: Atom, name: str) -> bool:
    """Can a text of which only the two ends are known be this name?"""
    begin, end = atom[2:4] if len(atom) > 2 else ("", "")
    return len(atom) < 5 and name.startswith(begin) and name.endswith(end) and len(name) >= max(len(begin), len(end))


def _between(parts: Sequence[Atom]) -> Atom:
    """The parts of a text one behind the other, where not all are known: what it begins and what it ends with."""
    ends = []
    for way in (1, -1):
        known = ""
        for part in parts[::way]:
            if part[1] is None:
                known = known or (part[2 if way == 1 else 3] if len(part) > 2 else "")
                break
            known = known + str(part[1]) if way == 1 else str(part[1]) + known
        ends.append(known[:64] if way == 1 else known[-64:])
    return ("s", None, *ends) if any(ends) or all(p == HIDDEN for p in parts if p[1] is None) else ANY


def _rank(text: str) -> Tuple[bool, bool, bool, int, str]:
    """Which of several texts is written out? The one that comes first: what a rule tells of, and of these what is fed to a shell; then what is
    like that (curl ... | zsh, put together out of the wrong pieces); and only then the longest that looks like a key (or a long harmless one
    would stand before a real one)"""
    fed, known, tells = looks(text)
    return not known, not fed, not tells, -len(text), text


_PUT = frozenset(("set", "setItem", "put", "store", "setdefault", "__setitem__", "__setattr__", "offsetSet", "offsetset", "setAttribute", "setProperty", "instance_variable_set", "[]="))
_FETCH = frozenset(("get", "getItem", "fetch", "pop", "setdefault", "__getitem__", "__getattribute__", "offsetGet", "offsetget", "getAttribute", "getPropertyValue",
                    "instance_variable_get", "[]"))                # cache.set("a", "eval"); cache.get("a")


# in place of expressions, for `leads`: Queue(), new Map();  the name of a function of the file;  document.createElement("div"), that says only its own name
EMPTY, SAID, TAG = "%empty", "%said", "%tag"


class _TooMuch(Exception):
    """More to follow than MOST_STEPS."""


class _Object:
    """A table: a slot for each key that is known, one for what stands under any other, and one for all of it."""

    def __init__(self, other: int, keys: int, maker: Tuple[Any, Any]) -> None:
        self.fields: Dict[str, int] = {}
        self.named: Set[str] = set()                                # the names that something was put under
        self.other, self.keys = other, keys
        self.maker = maker                                          # the expression that makes it, and in which reading
        self.all: Optional[int] = None                              # made when somebody asks for it
        self.numbered: Optional[int] = None                         # the same for what stands under a number
        self.written: Optional[List[Tuple[int, int]]] = None        # the names and values, in the order in which they are written out
        self.but_for: Optional[List[Tuple[int, int]]] = None        # the same without those of which nobody knows the name
        self.told: List[Callable[[str], Any]] = []                  # who wants to know when it has one name more
        self.puts: Optional[Dict[Optional[str], int]] = None        # one that stands for several: what is put into it, for each name (None: any)
        self.stands_for: Dict[Atom, None] = {}                      # these
        self.joined: List[Callable[[Atom], Any]] = []               # who wants to know when it is one more
        self.is_class = False                                       # (what it does not have it has from another one)


def _last_lines(text: str, end: int) -> str:
    """The last three lines of what stands before `end`, and of a long one its last letters"""
    return "\n".join(text[max(0, end - LONGEST):end].split("\n")[-3:])


class _Slots:
    """The slots, what flows from one to another, and who waits for what."""
    most, last_step, last_fact = EXACT, MOST_STEPS, MOST_FACTS

    def __init__(self) -> None:
        self.held: List[Dict[Atom, None]] = []
        self.flows: List[Dict[int, Optional[Callable[[Atom], Atom]]]] = []                  # where it goes to, and what each thing becomes there
        self.waits: List[List[Callable[[Atom], None]]] = []
        self.new: List[Tuple[int, Atom]] = []
        self.texts: Dict[int, float] = {}
        self.full: Dict[int, Tuple[str, str, bool]] = {}                       # slots with too many texts: what these begin and end with, and are all known?
        self.facts = 0
        self.pool_at: Dict[Tuple[int, str], Atom] = {}              # a slot -> what stands for the lists there, where there are too many, and for the names in tables
        self.pool_of: Dict[int, Atom] = {}                          # what is in such a list -> the list
        self.pools: Set[Atom] = set()                               # all of these
        self.pooled: Set[Tuple[Atom, Atom]] = set()
        self.tight: Set[int] = set()                                # slots of the names in a table: who goes through more than a few means any
        self.looked_at: Dict[str, bool] = {}                       # does a rule tell of this text?
        self.steps = 0
        self.needs: Dict[int, List[int]] = {}                       # slot -> what is made of it, other than by a flow
        self.open: Set[int] = set()                                 # slots that can also hold what nobody can say
        self.lists: List[List[int]] = []                            # the slots of each list's items
        self.names: Set[str] = set()                                # texts that are kept where there are too many: what the dangerous functions are called, ...
        self.aside: Set[int] = set()                                # what is given to .name anywhere: when nothing is, what holds it still counts
        self.gone_over: Set[int] = set()                            # the lists that a function is called for, one item after the other
        self.other_ways = 0                                         # how often one of these became another, or one of which the order is not known
        self.stirred: Dict[int, Any] = {}                              # lists that are filled in a loop: more items than are seen, or in another order
        self.ordered: Dict[Atom, List[Callable[[], Any]]] = {}      # who is told when it changes
        self.numbers_first = False
        self.units: Optional[Callable[[str], str]] = None           # a text, in the units in which the language counts
        self.one_of_many: Optional[Callable[[int, Atom], Optional[Atom]]] = None        # what a slot learns instead of one more thing; None: nothing
        self.left_out = False                                       # was there one too many somewhere?
        self.drops: Set[Callable[[Atom], Atom]] = {_Language.but_marked, _Script.but_names}         # changes that leave something out
        self.long: Dict[str, None] = {}                             # the texts that are longer than most,
        self.room, self.no_room = MOST_ROOM, False                  # the room that is left for more of them, and was there one without?
        self.derived: Dict[Atom, Dict[Atom, None]] = {}            # a list -> the lists that are made of it
        self.unsure: Set[int] = set()                               # the texts that are made of such a list
        self.loose: Set[int] = set()                                # lists of which the order, or which items they have, is not known
        self.objects: List[_Object] = []
        self.asked: Dict[Atom, List[Callable[[Any], None]]] = {}    # who is told of an item or a row that is added later
        self.any_items: Dict[Atom, int] = {}                        # a list -> a slot for all that it holds
        self.any_added: Dict[Atom, int] = {}                        # ... and one for what is added to it
        self.spread: Dict[int, List[int]] = {}
        self.made: Dict[Any, Atom] = {}                             # the lists that a call gives
        self.given: Dict[Atom, List[int]] = {}                      # and what each was made of last
        self.many: Dict[Any, int] = {}                              # how many, and how often one of them has grown
        self.blank: Dict[int, int] = {}                             # list -> one of its items of which nothing is known
        self.over: Set[int] = set()                                 # the lists that can be too many things
        self.watched: Dict[Atom, Dict[Any, Callable[[], Any]]] = {}
        self.due: "collections.OrderedDict[Any, Callable[[], Any]]" = collections.OrderedDict()        # what to do once, when all that is new has been handed on
        self.functions: List[Tuple[List[Optional[int]], int, Optional[int]]] = []      # slots of the parameters, of the result, of *rest
        self.around: Any = None                                     # the reading that is going on: what is put off is done in it as well
        self.where: Dict[Atom, List[int]] = {}                      # a list -> the slots that hold it
        self.became: Dict[Atom, int] = {}                           # a list that is changed where it stands -> the slot of what became of it
        self.finals: Set[Atom] = set()                              # and all that did
        self.ways: Set[Atom] = set()                                # what the values of a table can be, where nobody knows under which name something was put
        self.back: Optional[Dict[int, Dict[int, None]]] = None      # where what a slot holds flows from, if anyone asks
        self.maker: Tuple[Any, Any] = (None, None)                  # the expression for which something is made just now, and the reading
        self.makers: List[Tuple[Any, Any]] = []                     # that of each list
        self.marks_at: List[int] = [0]                              # the slots from this one on were made for this one
        self.marks: List[Tuple[Any, Any]] = [self.maker]
        self.field_of: Dict[int, int] = {}                          # the slot of a field -> its object
        self.slot()                                                 # so that no slot in use has the number 0

    def slot(self, *atoms: Atom) -> int:
        self.steps += 4                                             # (each needs a place in memory)
        if self.steps > self.last_step or len(self.held) + len(self.due) > self.most.slots:
            raise _TooMuch
        self.held.append({})
        self.flows.append({})
        self.waits.append([])
        at = len(self.held) - 1
        for atom in atoms:
            self.learn(at, atom)
        return at

    def made_for(self, node: Any, reading: Any) -> None:
        """What is made from now on is made for this expression"""
        self.maker = node, reading
        if self.marks_at[-1] == len(self.held):
            self.marks[-1] = self.maker
        else:
            self.marks_at.append(len(self.held))
            self.marks.append(self.maker)

    def maker_of(self, slot: int) -> Tuple[Any, Any]:
        return self.marks[bisect.bisect_right(self.marks_at, slot) - 1]

    def nothing(self, at: Optional[int]) -> bool:
        """Is nothing known of what stands here, but that it is something?"""
        return not self.held[at or 0] or all(a[0] == "a" for a in self.held[at or 0])

    def in_units(self, said: str) -> str:
        return said if self.units is None or said.isascii() else self.units(said)

    def in_time(self) -> None:
        """Whoever goes a long way without a new slot asks here if it is too long"""
        if self.steps > self.last_step:
            raise _TooMuch

    def learn(self, at: int, atom: Atom) -> None:
        self.steps += 1
        if atom[0] == "n" and type(atom[1]) is int and not -MOST_NUMBER < atom[1] < MOST_NUMBER:
            atom = NUMBER                                           # (Python writes down no number of more than 4,300 figures)
        if self.units is not None and atom[0] == "s":
            atom = tuple(self.units(one) if one and i and not one.isascii() else one for i, one in enumerate(atom))
        held = self.held[at]
        if atom in held:
            return
        if atom[0] == "s" and (atom[1] in self.names or atom == HIDDEN):                    # (never one of too many)
            pass
        elif atom[0] in "sn" and (ANY in held or atom[0] == "n" and NUMBER in held or OTHER in held and atom[0] == "s" and (atom[1] is not None or len(atom) > 4)):
            if atom[0] != "s" or not self.must_stay(at, atom[1]):
                return
        elif atom[0] in "sn":
            count = self.texts.get(at, 0) + (1 if atom[0] == "s" and (atom[1] is None or len(atom[1]) > 24 or at in self.tight) else self.most.texts / self.most.names)
            if count > self.most.texts or atom[0] == "s" and atom[1] is not None and len(atom[1]) > LONGEST and not self.has_room(at, atom[1]):
                if atom[0] != "s" or not self.must_stay(at, atom[1]):
                    atom = self.any_of(at, atom) if atom[0] == "s" else NUMBER
                if atom in held:
                    return
            self.texts[at] = count
        elif atom[0] == "l":
            what = "finals" if atom in self.finals or atom in self.ways else "lists" if atom not in self.pools else "pools"
            self.many[what, at] = self.many.get((what, at), 0) + 1
            if self.many[what, at] > (self.most.lists if what == "lists" else MOST_CROWDS if what == "pools" else self.most.finals):
                self.left_out = self.left_out or not self.most.all
                if not self.most.all:
                    return
                atom = self.any_list(at, atom)
                if atom in held:
                    return
        elif atom[0] == "e":                                        # the names of so many tables: of any of these
            what = "names" if atom not in self.pools else "pools of names"
            self.many[what, at] = self.many.get((what, at), 0) + 1
            if self.many[what, at] > (self.most.lists // 2 if what == "names" else MOST_CROWDS) and atom[1] is not None:
                self.left_out = self.left_out or not self.most.all
                if not self.most.all:
                    return
                atom = self.any_names(at, atom)
                if atom in held:
                    return
        elif len(held) >= self.most.alike and atom[0] in ("oram" if self.most.all else "orambpxf") and self.one_of_many is not None:
            atom = self.one_of_many(at, atom)                       # type: ignore[assignment]
            if atom is None or atom in held:
                self.left_out = self.left_out or atom is None
                return
        held[atom] = None
        self.facts += 1
        self.new.append((at, atom))
        if atom[0] == "l":
            self.where.setdefault(atom, []).append(at)
            if atom in self.became:
                self.flow(self.became[atom], at)

    def must_stay(self, at: int, text: Optional[str]) -> bool:
        """What a rule tells of is kept where there are too many texts, or one of which nothing is known: a few of them"""
        if text is None or not 8 < len(text) <= LONGEST or self.many.get(("told of", at), 0) >= MOST_LONG:
            return False
        if text not in self.looked_at:
            self.steps += len(text) // 8                            # (to look at a long one takes as long as some hundred steps)
            self.looked_at[text] = looks(text)[1]
        if not self.looked_at[text]:
            return False
        self.many["told of", at] = self.many.get(("told of", at), 0) + 1
        return True

    def any_list(self, at: int, more: Atom) -> Atom:
        """The one list that stands for the many of this slot: what all of them hold, in any order"""
        one = self.pool_at.get((at, "l" if more not in self.pools else "pools")) or self.pool_of.get(at)      # (too many lists in it: it holds itself)
        if one is None and more in self.pools:                      # (it stands for many already, and does so here as well)
            one = self.pool_at[at, "pools"] = more
        elif one is None:
            one = self.pool_at[at, "l"] = self.list_of([self.slot()])
            self.pool_of[self.lists[one[1]][0]] = one
            self.loose.add(one[1])
            self.pools.add(one)
        if more != one and (more, one) not in self.pooled:
            self.pooled.add((more, one))
            self.due["pool", more, one] = lambda: self.items(more, lambda item: self.flow(item, self.lists[one[1]][0]))
        return one

    def any_names(self, at: int, more: Atom) -> Atom:
        """The same for the names in a table"""
        one = self.pool_at.get((at, "e" if more not in self.pools else "pools of names"))
        if one is None and more in self.pools:
            one = self.pool_at[at, "pools of names"] = more
        elif one is None:
            one = self.pool_at[at, "e"] = ("e", self.object()[1])
            self.pools.add(one)
        if more != one and (more, one) not in self.pooled:
            self.pooled.add((more, one))
            self.due["pool", more, one] = lambda: self.flow(self.objects[more[1]].keys, self.objects[one[1]].keys)
        return one

    def has_room(self, at: int, text: str) -> bool:
        """Is there room for a text that is longer than most? (Where there is none, the report names the file.)"""
        if text not in self.long:
            older = [a[1] for a in self.held[at] if a[0] == "s" and a[1] and len(a[1]) > LONGEST]
            if sum(one in text for one in older) > 2:               # (x += x, in a loop: that has no end)
                return False
            if len(older) >= MOST_LONG or len(text) > self.room:
                self.no_room = True
                return False
            self.room -= len(text)
            self.long[text] = None
        return True

    def any_of(self, at: int, more: Atom) -> Atom:
        """One text for the many of this slot: what all of them begin and end with (cb_1, cb_2, ...)."""
        begin, end, known = self.full.get(at, ("", "", True))
        known = known and (more[1] is not None or len(more) > 4)
        if at in self.full:
            if not begin and not end:
                self.full[at] = begin, end, known
                return OTHER if known else ANY
            first, last = (more[1], more[1]) if more[1] is not None else more[2:4] if len(more) > 2 else ("", "")
            if first.startswith(begin) and last.endswith(end):
                self.full[at] = begin, end, known
                return ("s", None, begin, end, "other") if known else ("s", None, begin, end)
        ends = [(begin, end)] if at in self.full else []
        for a in (more,) if at in self.full else (*self.held[at], more):
            if a[0] == "s":
                ends.append((a[1], a[1]) if a[1] is not None else a[2:4] if len(a) > 2 else ("", ""))
                known = known and (a[1] is not None or len(a) > 4)
        begin, end = os.path.commonprefix([b[:64] for b, _ in ends]), os.path.commonprefix([e[-64:][::-1] for _, e in ends])[::-1]
        self.full[at] = begin, end, known
        return ("s", None, begin, end, "other") if known else ("s", None, begin, end) if begin or end else ANY

    def flow(self, source: Optional[int], target: Optional[int], change: Optional[Callable[[Atom], Atom]] = None) -> None:
        """All that `source` holds, `target` holds as well, now and later. change: as what"""
        self.steps += 1
        if self.steps > self.last_step or self.facts > self.last_fact:
            raise _TooMuch
        if source is None or target is None or source == target:
            return
        if target in self.flows[source]:
            now = self.flows[source][target]
            if now is change or change is None and now not in self.drops or now is None and change in self.drops:
                return
            also = self.slot()                                      # (both ways)
            self.flow(source, also)
            source = also
        self.flows[source][target] = change
        if self.back is not None:
            self.back.setdefault(target, {})[source] = None
        for atom in list(self.held[source]):
            self.learn(target, atom if change is None else change(atom))

    def within(self, then: Callable[..., Any]) -> Callable[..., Any]:
        """What is only done later is done with the names of the reading that asks for it."""
        around = self.around
        if around is None:
            return then

        def told(*given: Any) -> Any:
            if self.around is around:
                return then(*given)
            with around:
                return then(*given)
        return told

    def wait(self, at: Optional[int], told: Callable[[Atom], Any]) -> None:
        """Tell `told` everything the slot holds, now and later."""
        if at is None:
            return
        self.waits[at].append(self.within(told))
        for atom in list(self.held[at]):
            told(atom)

    def made_of(self, slots: Iterable[Optional[int]], result: int) -> None:
        for at in slots:
            if at is None:
                self.open.add(result)
            else:
                self.needs.setdefault(at, []).append(result)

    def never_filled(self) -> Set[int]:
        """The slots that hold nothing, and are to hold nothing: nobody put anything under a key that is not known"""
        nothing = self.aside | {one.other for i, one in enumerate(self.objects) if not self.spread.get(i) or one.is_class}
        return {at for at in nothing if not self.held[at]}

    def unknown(self) -> Set[int]:
        """The slots that can hold something else than what is known: they learned nothing, or are made of one that did not."""
        nothing = self.never_filled()
        return self.behind(set(self.open) | {at for at, held in enumerate(self.held) if not held and at not in nothing})

    def behind(self, slots: Iterable[int]) -> Set[int]:
        """These slots, and all that is made of them"""
        out = set(slots)
        todo = list(out)
        while todo:
            at = todo.pop()
            for target in itertools.chain(self.flows[at], self.needs.get(at, ())):
                if target not in out:
                    out.add(target)
                    todo.append(target)
        return out

    def together(self, slots: Sequence[Optional[int]], told: Callable[..., Any], past: Optional[Callable[[], Any]] = None) -> None:
        """Tell `told` every combination of what the slots hold; call `past` when there are more than MOST_TOGETHER."""
        if any(at is None for at in slots):
            return
        slots = list(slots)                                         # (a list that is given as the arguments can grow)
        each = list(dict.fromkeys(slots)) if len(slots) > MOST_ITEMS else slots
        if len(each) < len(slots):                                  # (f(...text): a few letters, and each of them at many places)
            def everywhere(*atoms: Atom) -> None:
                held = dict(zip(each, atoms))
                self.charge(len(slots) >> 4)
                told(*[held[at] for at in slots])
            self.together(each, everywhere, past)
            return
        known: List[Dict[Atom, None]] = [{} for _ in slots]
        said, missing = 0, len(slots)

        def one(i: int) -> Callable[[Atom], None]:
            def learned(atom: Atom) -> None:
                nonlocal said, missing
                if said > MOST_TOGETHER or atom in known[i]:
                    return
                missing -= not known[i]
                known[i][atom] = None
                self.facts += 1
                if not missing:
                    for those in itertools.product(*(list(known[j]) if j != i else (atom,) for j in range(len(slots)))):
                        said += 1
                        if said > MOST_TOGETHER:
                            for one_ in known:                      # (nobody asks for them again)
                                one_.clear()
                            if past is not None:
                                past()
                            return
                        self.charge(len(slots) >> 4)                # (f(*x) with thousands of them)
                        told(*those)
            return learned
        for i, at in enumerate(slots):
            self.wait(at, one(i))

    def charge(self, steps: int) -> None:
        self.steps += steps
        if self.steps > self.last_step:
            raise _TooMuch

    def run(self) -> None:
        """Hand on what is new until nothing is."""
        while self.new or self.due:
            if not self.new:
                self.due.popitem(last=False)[1]()
                continue
            at, atom = self.new.pop()
            self.steps += 1 + len(self.waits[at])
            if self.steps > self.last_step or self.facts > self.last_fact or len(self.due) > self.most.slots:
                raise _TooMuch
            for target, change in list(self.flows[at].items()):
                self.learn(target, atom if change is None else change(atom))
            for told in list(self.waits[at]):
                told(atom)

    # A list and an object can get more after someone has looked into them: who looks is told of that as well

    def list_of(self, items: List[int], out: Optional[int] = None) -> Atom:
        """out: the slot of the call that gives it"""
        self.lists.append(items)
        self.makers.append(self.maker if out is None else self.maker_of(out))
        return ("l", len(self.lists) - 1)

    def items(self, atom: Atom, told: Callable[[int], Any]) -> None:
        for item in list(self.lists[atom[1]]):
            told(item)
        self.asked.setdefault(atom, []).append(self.within(told))

    def any_item(self, atom: Atom) -> int:
        """All that this list holds"""
        if atom not in self.any_items:
            out = self.any_items[atom] = self.slot()
            self.aside.add(out)                                     # (of an empty list nothing is unknown)
            for item in list(self.lists[atom[1]]):
                self.flow(item, out)
            self.asked.setdefault(atom, []).append(lambda item: self.flow(item, out))
        return self.any_items[atom]

    def wait_for_items(self, atom: Atom, result: int) -> None:
        """What is added to this list, wherever, arrives there too"""
        asked = self.asked.setdefault(atom, [])
        if len(asked) < MOST_WAITING:
            asked.append(lambda item: self.flow(item, result))
            return
        if atom not in self.any_added:                              # (one way to each of so many, and not one for each item)
            out = self.any_added[atom] = self.slot()
            asked.append(lambda item: self.flow(item, out))
        self.flow(self.any_added[atom], result)

    def add_item(self, atom: Atom, item: int) -> None:
        self.lists[atom[1]].append(item)
        self.other_ways += atom[1] in self.gone_over
        for told in list(self.asked.get(atom, ())):
            if self.around is None:
                told(item)
            else:                                                   # (who asks has names of its own)
                self.due[object()] = lambda told=told: told(item)   # type: ignore[misc]

    def not_in_order(self, atom: Atom) -> None:
        self.other_ways += atom[1] in self.gone_over and atom[1] not in self.loose
        self.loose.add(atom[1])

    def stir(self, atom: Atom, by: Any) -> None:
        """Somebody changes the order of this list. `by`: the call that does it, and that knows what it gives itself."""
        for made in list(self.derived.pop(atom, ())) if by is None else ():     # (and what is made of it)
            self.stir(made, None)
        if atom[1] not in self.stirred or self.stirred[atom[1]] not in (by, None):
            self.other_ways += atom[1] in self.gone_over
            self.stirred[atom[1]] = None if atom[1] in self.stirred else by
            for soon in self.ordered.get(atom, ()):
                soon()
            if atom in self.watched:
                self.due.setdefault(atom, lambda: [one() for one in list(self.watched[atom].values())])

    def watch(self, atom: Atom, key: Any, then: Callable[[], Any]) -> None:
        """Do `then` once whenever a list has learned something: however many wait for it, its items tell it a single time."""
        if atom not in self.watched:
            self.watched[atom] = {}

            def rung(what: Atom) -> None:
                if what[0] in "sn#":
                    self.due.setdefault(atom, lambda: [one() for one in list(self.watched[atom].values())])
            for item in self.lists[atom[1]]:
                self.waits[item].append(rung)
            self.asked.setdefault(atom, []).append(lambda item: self.wait(item, rung))
        self.watched[atom][key] = self.within(then)

    def object(self, out: Optional[int] = None) -> Atom:
        self.objects.append(_Object(self.slot(), self.slot(), self.maker if out is None else self.maker_of(out)))
        self.tight.add(self.objects[-1].keys)
        return ("o", len(self.objects) - 1)

    def field(self, atom: Atom, key: str, asked: bool = False) -> int:
        """asked: somebody only looks there, and that does not give it this name"""
        held, key = self.objects[atom[1]], self.in_units(key)
        if key not in held.fields:
            held.fields[key] = self.slot()
            self.field_of[held.fields[key]] = atom[1]
            for one in held.told:
                one(key)
            self.flow(held.fields[key], held.all if key[:2] != PRIVATE else None)
            if held.numbered is not None and _A_NUMBER_RE.match(key):
                self.flow(held.fields[key], held.numbered)
            self.of_each(held, ("field", atom, key), lambda each: self.flow(self.field(each, key, True), held.fields[key]))
        if not asked and key not in held.named and key[:2] != PRIVATE:
            held.named.add(key)
            self.learn(held.keys, ("s", key))
        return held.fields[key]

    def of_each(self, held: _Object, what: Tuple[Any, ...], then: Callable[[Atom], Any]) -> None:
        """For all that this object stands for (soon: one of these can stand for others, and so on)"""
        for each in held.stands_for:
            self.due[(*what, each)] = lambda each=each: then(each)

    def all_in(self, atom: Atom) -> int:
        """All that stands in this object"""
        held = self.objects[atom[1]]
        if held.all is None:
            held.all = self.slot()
            for slot in (held.other, *(slot for name, slot in held.fields.items() if name[:2] != PRIVATE)):
                self.flow(slot, held.all)
            self.of_each(held, ("all", atom), lambda each: self.flow(self.all_in(each), held.all))
        return held.all

    def all_numbered(self, atom: Atom) -> int:
        """All that stands under a number"""
        held = self.objects[atom[1]]
        if held.numbered is None:
            held.numbered = self.slot()
            for slot in (held.other, *(slot for name, slot in held.fields.items() if _A_NUMBER_RE.match(name))):
                self.flow(slot, held.numbered)
            self.of_each(held, ("numbered", atom), lambda each: self.flow(self.all_numbered(each), held.numbered))
        return held.numbered

    def each_key(self, atom: Atom, then: Callable[[str], Any], met: Optional[Set[Any]] = None) -> None:
        """Every name in this object, now and later"""
        held, met = self.objects[atom[1]], set() if met is None else met

        def once(key: str) -> None:
            if key not in met and key[:2] != PRIVATE:               # type: ignore[operator]
                met.add(key)                                        # type: ignore[union-attr]
                then(key)
        if atom not in met:
            met.add(atom)
            for key in list(held.fields):
                once(key)
            held.told.append(once)
            self.of_each(held, ("keys", atom, id(met)), lambda each: self.each_key(each, then, met))
            held.joined.append(lambda each: self.each_key(each, then, met))

    def put(self, atom: Atom, key: Atom, value: Optional[int], change: Optional[Callable[[Atom], Atom]] = None) -> None:
        """object[key] = value"""
        if key[0] in "sn#":
            self.flow(value, self.place_in(atom, None if key[1] is None else str(key[1])), change)

    def place_in(self, atom: Atom, key: Optional[str]) -> int:
        """Where what is put into this object under this name goes to; None: under any"""
        held = self.objects[atom[1]]
        if held.puts is None:
            return held.other if key is None else self.field(atom, key)
        key = key if key is None else self.in_units(key)
        if key not in held.puts:
            at = held.puts[key] = self.slot()
            self.of_each(held, ("put", atom, key), lambda each: self.flow(at, self.place_in(each, key)))
        return held.puts[key]

    def each_field(self, atom: Atom, key: str, then: Callable[[int], Any]) -> None:
        """The field of this name, or those of all that this object stands for"""
        todo, met = [atom], {atom}
        while todo:
            one = todo.pop()
            held = self.objects[one[1]]
            if held.puts is None:
                then(self.field(one, key))
            else:                                                   # (two can stand for each other)
                more = [a for a in held.stands_for if a not in met]
                met.update(more)
                todo += more

    def stands_for_one(self, one: Atom, a: Atom) -> None:
        """The object `one` stands for this one as well: it has what that has, and what is put into it is put into that"""
        held, its = self.objects[one[1]], self.objects[a[1]]
        if a == one or a in held.stands_for:
            return
        held.stands_for[a] = None
        self.flow(its.other, held.other)
        self.flow(its.keys, held.keys)

        def too() -> None:
            for key, at in list(held.fields.items()):
                self.flow(self.field(a, key, True), at)
            for key, at in list((held.puts or {}).items()):         # type: ignore[assignment]
                self.flow(at, self.place_in(a, key))
            if held.all is not None:
                self.flow(self.all_in(a), held.all)
            if held.numbered is not None:
                self.flow(self.all_numbered(a), held.numbered)
        self.due["stands for", one, a] = too
        for tell in list(held.joined):
            tell(a)

    def read(self, atom: Atom, key: Optional[Any], result: int, change: Optional[Callable[[Atom], Atom]] = None) -> None:
        """result = object[key]; None: any of its values; NUMBER: any that stands under a number"""
        held = self.objects[atom[1]]
        if key is NUMBER:
            self.flow(self.all_numbered(atom), result, change)
        elif key is not None:
            self.flow(held.other if str(key)[:2] != PRIVATE else None, result, change)
            self.flow(self.field(atom, str(key), True), result, change)
        else:
            self.flow(self.all_in(atom), result, change)

    def one_is_another(self, rows: List[Tuple[int, int]], name: str, other: int, result: int, now: Callable[[int, int], int]) -> None:
        """table[len(sys.argv)] = value: each of its values can be that one, or it is one more"""
        if ("ways", result, name) in self.made:
            return
        self.made["ways", result, name] = ANY
        self.left_out = self.left_out or len(rows) >= MOST_PLACES
        for i in range(min(len(rows) + 1, MOST_PLACES)):
            values = [(k, other if n == i else now(k, v)) for n, (k, v) in enumerate(rows)] + [(self.slot(), other)] * (i == len(rows))
            made = self.list_of([v if name == "values" else self.slot(self.list_of([k, v])) for k, v in values], result)
            self.ways.add(made)
            self.learn(result, made)

    def each_once(self, rows: Optional[List[Tuple[int, int]]]) -> List[Tuple[int, int]]:
        """{a: 1, b: 2, a: 3}: a stands at its first place, with its last value"""
        out: Dict[Any, Tuple[int, int]] = {}
        for key, value in rows or ():
            said = next(iter(self.held[key])) if len(self.held[key]) == 1 else ANY
            name = str(said[1]) if said[0] in "sn" and said[1] is not None else key
            out[name] = (out[name][0] if name in out else key, value)
        return list(out.values())

    def give_rows(self, atom: Atom, name: str, result: int, any_of: Callable[[], Any]) -> None:
        """The values of {a: "e", b: "v"} in their order, or its names, or both. `any_of`: when something else is put into it."""
        held = self.objects[atom[1]]

        def now(key: int, value: int) -> int:                       # (what it holds there, with all that is done to it later)
            said = next(iter(self.held[key])) if len(self.held[key]) == 1 else ANY
            return self.field(atom, str(said[1])) if said[0] in "sn" and said[1] is not None else value
        rows = self.each_once(held.written or held.but_for)
        if rows and name != "keys":
            self.wait(held.other, self.within(lambda _: self.one_is_another(rows, name, held.other, result, now)))              # type: ignore[arg-type]
        if not held.written:
            any_of()
            return
        known: Set[str] = set()                                     # (its names, and not the slot of them, which is full after a few)
        told = [False]

        def other() -> None:
            if not told[0]:
                told[0] = True
                self.due[held, name, result, "other"] = any_of

        def tell(k: str) -> None:                                   # (JavaScript puts names that are numbers first)
            if k not in known:
                known.update(str(a[1]) for key, _ in held.written or () for a in self.held[key])
            if k[:2] != PRIVATE and (k not in known or self.numbers_first and k.isdigit() and not first):
                other()
        any_of = self.within(any_of)
        rows = self.each_once(held.written)
        said = [str(next(iter(self.held[k]))[1]) if len(self.held[k]) == 1 else "" for k, _ in rows]
        first = [i for i, k in enumerate(said) if (k == "0" or k.isdecimal() and k[0] != "0" and k.isascii() and len(k) < 10)] if self.numbers_first and "" not in said else []
        if first:
            rows = [rows[i] for i in sorted(first, key=lambda i: int(said[i])) + [i for i in range(len(rows)) if i not in first]]
        self.give_list(("written", name), [k if name == "keys" else now(k, v) if name == "values" else self.slot(self.list_of([k, now(k, v)])) for k, v in rows], result)
        for one in list(held.fields):
            tell(one)
        held.told.append(tell)
        self.wait(held.other, lambda _: other())

    def give_list(self, key: Any, items: Sequence[int], result: int, source: Optional[Atom] = None, loose: Union[bool, str] = False,
                  by: Any = None) -> Atom:
        """result = a new list of these items. One call gives a few lists at most, and one that grows out of itself again and
        again, as in all = [...all, x], is a list in any order: or a loop would never end."""
        whole, variant = key, 0
        made = self.made.get((key, result))
        while made is not None and self.given[made] != list(items[:len(self.given[made])]):     # (of another text, not one that has grown)
            variant += 1
            key = (whole, variant)
            made = self.made.get((key, result))
        if made is None and self.many.get(result, 0) >= 6:
            key = "more"
            made = self.made.get((key, result))
        if made is None:
            made = self.made[key, result] = self.list_of([], result)
            self.given[made] = []
            self.many[result] = self.many.get(result, 0) + 1
        elif made == source:
            return made
        elif len(items) > len(self.lists[made[1]]) and self.lists[made[1]]:
            self.many[made] = self.many.get(made, 0) + 1
        if source is not None and source[0] == "l" and source != made:
            self.derived.setdefault(source, {})[made] = None
        if loose is True or key == "more" or source is not None and source[0] == "l" and source[1] in self.loose:
            self.not_in_order(made)
        elif (loose if by is None else source is not None and self.stirred.get(source[1], by) is not by) or \
                by is None and source is not None and source[0] == "l" and source[1] in self.stirred:
            if made[1] not in self.stirred:
                self.stir(made, None)
        if key == "more" or self.many.get(made, 0) > 12 or made[1] in self.loose and len(items) > MOST_ITEMS:
            self.not_in_order(made)
            if not self.lists[made[1]]:
                self.add_item(made, self.slot())
            for item in dict.fromkeys(items):
                self.flow(item, self.lists[made[1]][0])
            self.learn(result, made)
            return made
        if items and self.given[made] == list(items):               # (the same once more)
            return made
        for i, item in enumerate(items):
            if i >= len(self.lists[made[1]]):
                self.add_item(made, self.slot())
            self.flow(item, self.lists[made[1]][i])
        self.given[made] = list(items)
        self.learn(result, made)
        return made

    def texts_of(self, which: int) -> Tuple[List[List[Any]], bool]:
        """What the items of a list can be, when each is a text or a number that is known: one list for each case, or none.
        And: is it known that there can be others?"""
        items, held, blank = self.lists[which], self.held, self.blank.get(which, 0)
        if which in self.over:
            return [], True
        if blank < len(items) and not held[items[blank]]:           # (still nothing known of this one)
            return [], False
        self.steps += len(items)
        for i, item in enumerate(items):
            if not held[item]:
                self.blank[which] = i
                return [], False
        cases = []
        size = 1
        more = which in self.loose or which in self.stirred
        for item in self.lists[which]:
            cases.append([a[1] for a in self.held[item] if a[0] in "sn" and a[1] is not None])
            more = more or any(a[1] is None for a in self.held[item] if a[0] in "s#")
            size *= len(cases[-1])
        if size > MOST_TOGETHER:                                    # (one that stands there twice is the same both times)
            once = dict(zip(self.lists[which], cases))
            rows = list(itertools.islice(itertools.product(*once.values()), MOST_TOGETHER + 1)) if len(once) < len(cases) else []
            if not rows or len(rows) > MOST_TOGETHER:
                self.over.add(which)
                return [], True
            return [[case[at] for at in self.lists[which]] for case in (dict(zip(once, row)) for row in rows)], True
        if not size:
            return [], more
        return [list(case) for case in itertools.product(*cases)] if size > 1 else [[case[0] for case in cases]], more


class _Inside(Dict[Any, int]):
    """The slots of the expressions in one reading of a function. What does not depend on the call has the one that it has outside,
    however deep it stands: the `names` of names.push(x), or the 1 of f(x, k=1)"""

    def __init__(self, known: Mapping[Any, int], whole: Mapping[Any, int], changing: AbstractSet[Any], instead: Mapping[int, int]) -> None:
        super().__init__(known)
        self.whole, self.changing, self.instead = whole, changing, instead

    def get(self, node: Any, other: Any = None) -> Any:
        at = super().get(node)
        if at is None and node not in self.changing:
            at = self.whole.get(node)
            at = self.instead.get(at, at)                           # type: ignore[arg-type]
        return other if at is None else at

    def __contains__(self, node: Any) -> bool:
        return self.get(node) is not None

    def __missing__(self, node: Any) -> int:
        at = self.get(node)
        if at is None:
            raise KeyError(node)
        return at                                                   # type: ignore[no-any-return]


class _Values(Dict[Optional[int], List[Any]]):
    """The slot of a name -> the expressions it is given; None: something else"""
    many = 0                                                        # so many, of all names

    def give(self, at: Optional[int], *nodes: Any) -> None:
        self.setdefault(at, []).extend(nodes)
        self.many += len(nodes)


class _Reading:
    """One reading of a function: `with` it, the names are those of this call."""

    def __init__(self, sweep: "_Language", since: Tuple[int, int], names: Dict[Any, int], returns: Dict[Any, int], of: Dict[Any, int], homes: Dict[Any, Any],
                 gates: Dict[Any, Any], nodes: Sequence[Any], changing: AbstractSet[Any], span: Tuple[int, int], by: Any = None, function: Any = None,
                 written_in: Optional["_Reading"] = None, given: Optional[Dict[int, int]] = None) -> None:
        """since: how many lists and slots there were before. by: the call that it is for, when it is read for what it changes.
        function: as it is written, in this reading of what stands around it. given: its arguments, by number"""
        self.sweep, self.homes, self.gates, self.level = sweep, homes, gates, sweep.level
        self.mine: List[Tuple[Dict[Any, Any], Dict[Any, Any]]] = [(sweep.names, names), (sweep.returns, returns)] + \
            ([(sweep.arguments, {function: given})] if given is not None else [])                   # type: ignore[attr-defined]
        self.of, self.values = of, _Values()
        self.nodes, self.changing, self.span = nodes, changing, span
        self.fields: Dict[Any, int] = {}                            # name.go, where the name is one of this reading's own
        self.forks: Dict[Any, List[Tuple[Any, Dict[int, Any]]]] = {}    # `if` -> the names that are one thing or another behind it
        self.took: Dict[Any, Set[int]] = {}                         # and which of its ways are taken
        self.was: List[Any] = []
        self.function, self.written_in = function, written_in
        self.outer = written_in if function is not None else sweep.reading
        self.loud, self.gone, self.shared = by is not None, False, False                            # (loud: what it changes is done)
        self.unnamed = 0                                            # how many ask for it, and nobody can say where
        self.calls: Optional[List[Any]] = [by] if by is not None else None
        around = by[1][1] if by is not None else None
        self.quiet: Optional[Tuple[int, int]] = since if by is None else around.quiet if around is not None else None       # (what was there before stays as it is)
        self.many = sweep.changes_in(function)
        for name, slot in names.items():
            sweep.name_at[slot] = name, self

    @property
    def numbers(self) -> Sequence[int]:
        return self.sweep.numbers.get((self.function, self.written_in), ())

    def holds(self, node: Any) -> bool:
        """Is this expression one that is read once more here?"""
        return (node.node if isinstance(node, jh_inplace.At) else node) in self.changing

    def holds_all(self, span: Tuple[int, int]) -> bool:
        return self.span[0] <= span[0] and span[1] <= self.span[1]

    def __enter__(self) -> None:
        sweep = self.sweep
        rows = sweep.told_so_far()
        self.was.append(([{key: where.get(key) for key in mine} for where, mine in self.mine], sweep.of, sweep.values, sweep.deciding, sweep.level,
                         rows, sweep.reading, sweep.s.maker))
        for where, mine in self.mine:
            where.update(mine)
        sweep.of, sweep.values, sweep.deciding, sweep.level, sweep.reading = self.of, self.values, True, self.level, self
        sweep.s.around = self
        sweep.made_here(None)

    def __exit__(self, *_: Any) -> None:
        sweep = self.sweep
        was, sweep.of, sweep.values, sweep.deciding, sweep.level, rows, sweep.reading, maker = self.was.pop()
        sweep.s.around = sweep.reading
        sweep.s.made_for(*maker)
        for (where, mine), old in zip(self.mine, was):
            for key in mine:
                if old[key] is None:
                    where.pop(key, None)
                else:
                    where[key] = old[key]
        sweep.hand_back(rows, self.of)
        for one, size in rows:
            del one[size:]


class _Same(List[Any]):
    """What stands behind a name: one and the same list for everybody who asks. It is a place of its own on the way from an expression to what
    that is made of, so that all there is to say of it is found out once: each of a thousand fields of a table asks for the same thousand"""

    def __init__(self, parts: Iterable[Any]) -> None:
        super().__init__(parts)
        self.unknown = None in self

    def __eq__(self, other: Any) -> bool:
        return self is other

    def __hash__(self) -> int:                                      # type: ignore[override]
        return id(self)


class _Filling:
    """Everything that is put into one thing, as one part of all that comes out of it: however many ask, it is gone through once"""
    __slots__ = ("make", "parts")

    def __init__(self, make: Callable[[], List[Any]]) -> None:
        self.make = make
        self.parts: Optional[List[Any]] = None

    def all(self) -> List[Any]:
        if self.parts is None:
            self.parts = []                                         # (asked for while it is looked for)
            self.parts = self.make()
        return self.parts


class _Dealings:
    """What a file does with the things that its calls make: one pass over all calls, for everybody who asks about one of them"""

    def __init__(self, sweep: Any) -> None:
        self.sweep = sweep
        self.calls: List[Any] = [one for one in sweep.of if sweep.is_a_call(one)]
        self.named: Dict[str, List[Any]] = {}                       # f -> all a.f(x)
        self.names: Dict[Any, List[int]] = {}                       # a class, or a call that makes something -> the names that hold what it makes
        self.makers: Dict[int, List[Any]] = {}                      # a name -> the calls that make what it holds
        self.numbers: Dict[Any, List[int]] = {}                     # a class -> its objects
        self.made: Dict[Any, List[int]] = {}                        # a class -> new Thing(x), by their places among the calls
        self.about: Dict[Any, Dict[int, List[Any]]] = {}            # what stands there, a name, an object -> the calls that deal with it, and as what:
        self.other: Dict[Any, Any] = {}                             # as which part of it, or None: a method of it is called
        self.held_by: Optional[Dict[Atom, List[Atom]]] = None
        for at, values in sweep.values.items():
            for one in values:
                if one is not None and not isinstance(one, str) and (at, one) not in sweep.put_on and (sweep.is_a_call(one) or sweep.is_a_class(one)):
                    if sweep.is_a_call(one):
                        self.makers.setdefault(at, []).append(one)
                    for thing in (one, *sweep.classes_behind(one)):
                        self.names.setdefault(thing, []).append(at)
        for number, kind in sweep.thing_of.items():
            self.numbers.setdefault(sweep.class_written(kind), []).append(number)
        for i, call in enumerate(self.calls):
            for kind in sweep.classes_behind(call):
                self.made.setdefault(kind, []).append(i)
            owner = sweep.called_on(call)
            if owner is not None:
                self.named.setdefault(sweep.method_called(call), []).append(call)
                for one in sweep.roads(owner):
                    self.deals_with(one, i, None)
            for part in sweep.given_with(call):
                self.deals_with(part, i, part)
        sweep.s.steps += len(sweep.of) + len(sweep.values)

    def deals_with(self, node: Any, i: int, part: Any) -> None:
        sweep = self.sweep
        keys = [node] if sweep.is_a_call(node) or sweep.is_a_class(node) else []
        at = sweep.slot_that_holds(node)
        keys += sweep.classes_behind(node) + ([("at", at)] if at else []) + [a for a in sweep.s.held[sweep.of.get(node, 0)] if a[0] in "ol"]
        keys += [a[1] for a in sweep.s.held[sweep.of.get(node, 0)] if a[0] == "m" and isinstance(a[1], tuple) and a[1][0] in "ol"]          # map(names.update, ...)
        for key in keys:
            self.about.setdefault(key, {}).setdefault(i, []).append(part)
        sweep.s.steps += len(keys)

    def holders(self) -> Dict[Atom, List[Atom]]:
        """A list or a table -> those that it stands in"""
        if self.held_by is None:
            self.held_by = {}
            s = self.sweep.s
            for kind, rows in (("l", enumerate(s.lists)), ("o", ((number, one.fields.values()) for number, one in enumerate(s.objects)))):         # type: ignore[assignment]
                for number, slots in rows:
                    for at in slots:
                        s.steps += 1
                        for a in s.held[at]:
                            if a[0] in "ol" and a != (kind, number):
                                into = self.held_by.setdefault(a, [])
                                if not into or into[-1] != (kind, number):
                                    into.append((kind, number))
        return self.held_by


def _is_a_sign(node: Any) -> bool:
    """The "." of target.rpartition("."): no name is made of that alone"""
    value = getattr(node, "value", None)
    return isinstance(value, str) and len(value) < 4 and not any(map(str.isalnum, value))


class _Language(jh_inplace.InPlace):
    """What is the same in both languages. A subclass knows the syntax and the names."""

    known: FrozenSet[str] = frozenset()             # every path that leads to a dangerous function, and what is needed on the way
    wanted: FrozenSet[str] = frozenset()            # the dangerous functions
    worst = ""                                      # the function a name stands for that could be any
    sought_for: FrozenSet[str] = frozenset()        # the texts by which something is looked up on the road to these functions
    text_ = ""                                      # the file
    run: Any = None                                 # what the file does with what it holds itself (jh_run)
    is_run = True                                   # and nothing went wrong on the way

    def __init__(self) -> None:
        self.s = _Slots()
        self.s.names = {part for full in (*self.wanted, *self.dangerous_modules()) for part in full.split(".")}
        self.dangers = frozenset(self.s.names)
        self.calls: List[Tuple[Any, Any, List[Any], Dict[str, Any]]] = []       # node, callee, arguments
        self.places: Dict[Any, int] = {}                    # a.password, as it is written: what it holds
        self.asked: List[Tuple[int, int, int]] = []         # (object, key, result) of the look-ups with a computed key
        self.done: Set[Any] = set()
        self.later: List[Callable[[], Any]] = []            # what to try when all that follows from the rest is known
        self.at_worst: List[Callable[[], Any]] = []         # and when that led to nothing either
        self.at_last: List[Callable[[], Any]] = []          # and when that is done too, as often as there is something new
        self.literals: Set[str] = set()                     # the texts that stand in the file as they are
        self.templates: Set[str] = set()                    # and those that stand there as `templates` without a hole
        self.as_a_text: Dict[int, int] = {}                 # a place for what another holds, where that is a text
        self.written: List[Tuple[Any, str]] = []            # those of them that a shell reads as something else
        self.passed: List[Any] = []                         # the names that are given to a call
        self.made: List[Any] = []                           # the expressions that can put a text together
        self.callees: Set[Any] = set()                      # what is called
        self.grown: Dict[int, Any] = {}                     # the last thing that is put behind a name: k += "a"
        self.secret: List[Any] = []                         # what is given to a name that is a secret's
        self.of: Dict[Any, int] = {}                        # expression -> slot
        self.worked: Dict[int, Set[str]] = {}               # a slot -> the texts that were there when all was worked out one step after the other
        self.whole_of = self.of
        self.values = _Values()
        self.led_by: Dict[int, List[int]] = {}              # a slot -> those that flow there, or of which it is made
        # the slot of a text that is put together -> for each way its parts, and what makes a text of them (None: they stand one behind the other)
        self.gap_rows: Dict[int, List[Tuple[Union[Sequence[Optional[int]], Callable[[], Sequence[Optional[int]]]], Optional[Callable[[List[str]], Any]]]]] = {}
        self.with_gaps: Dict[int, List[str]] = {}
        self.gap_steps = self.pieces = 0
        self.too_long: Set[int] = set()                             # where such a text, or a part of it, was longer than is kept at every place
        self.grew: Dict[int, Any] = {}                              # t += "a": where t is after that -> "a". And where the items of a list are put together
        self.long_texts = Texts(MOST_LONG_STEPS)
        self.shell_names: Dict[str, bool] = {}                            # a long text -> does it use a name of the shell?
        self.is_loose = False                                       # (is this a file that could not be read exactly? Known at the end)
        self.by_constructor: Dict[int, Set[int]] = {}               # x.constructor, of a function -> x
        self.comes_from: Optional[Dict[int, List[int]]] = None
        self.told_once: Dict[str, Any] = {}                           # fetched under a name that nobody can follow -> the one crowded place where that is told
        self.puts_names: Optional[bool] = None
        self.passing: Set[Tuple[int, int]] = set()                  # expressions that are given a whole command, and only hand it on
        self.formats: Set[Any] = set()                      # the %d of f"{x:%d}": no texts of their own
        self.in_an_f: Set[Any] = set()                      # nor are the pieces of f"a {x} b": it is written as a whole, or not at all
        self.node_at: Dict[int, Any] = {}                   # a slot -> its expression
        self.nodes_there: Optional[Dict[int, Any]] = None   # ... and those in the readings of a function
        self.handed_to: Dict[int, int] = {}                         # the slots of the parameters of functions, of their names and parts -> which function
        self.handed_over: Optional[Dict[int, List[Any]]] = None     # a function -> the calls that it is handed to
        self.library_gives: Dict[int, Optional[List[Any]]] = {}     # a function -> what it is given where only the library calls it
        self.has_one: Optional[bool] = None                         # is there a word in this file that has a dangerous name in it?
        self.catches: Optional[Dict[Any, List[Any]]] = None         # the name of an error that is caught -> what was tried
        self.handled: Dict[Any, Any] = {}                           # what stands in such a handler -> what was tried
        self.library_holds: Dict[Any, _Filling] = {}                # a class, or a call that makes something -> what is put into that from outside
        self.asked_about: List[Any] = []                            # (what is it made of? The innermost question last)
        self.handed_away: Set[Any] = set()                          # classes whose objects are handed to something that is not in the file
        self.put_out: Dict[Any, List[Any]] = {}                     # a parameter that comes from elsewhere -> what is put into it
        self.put_on: Set[Tuple[Any, Any]] = set()                   # (a name, what a method of it is given)
        self.empty_at: Set[int] = set()                             # what was supposed to be empty
        self.puts: Dict[Tuple[Any, Optional[str]], Sequence[Any]] = {}                              # a.n = x: a, "n" (None: not written there) and x
        self.from_outside: Optional[Set[int]] = None                # what somebody else can hand in, and all that is made of it
        self.puts_by_name: Optional[Dict[Optional[str], List[Tuple[Any, Any]]]] = None
        self.thrown_in: Dict[int, List[Any]] = {}                   # a name -> what is put into the thing that it holds in a way that may not be followed
        self.names_of_tables: Optional[Dict[Atom, List[int]]] = None                                # ... and the tables that these names hold
        self.given_by_calls: Optional[Dict[Any, List[Any]]] = None                                  # a function -> all that its calls give to it
        self.deals: Optional[_Dealings] = None
        self.ways_to: Dict[Tuple[int, int], Optional[str]] = {}     # the same, asked for behind so many other names
        self.paths_at: Dict[int, Optional[str]] = {}                # a name -> how what it holds is reached in the library
        self.names: Dict[Any, int] = {}                     # a name -> its slot
        self.sought: List[int] = []                         # the names of modules that are asked for
        self.ended: Set[int] = set()
        self.stepped: Set[Tuple[int, int, int]] = set()     # the look-ups that were taken for a step on the road to Function
        self.further: Set[int] = set()                      # what is looked up by a computed name, or for its constructor: [][a][b]
        self.guessed: Set[int] = set()
        self.rows_of: Dict[Atom, Dict[str, int]] = {}       # an object -> the slots of its keys, its values and its rows
        self.kinds: Set[int] = set()                        # the objects that are classes
        self.all_given: Dict[int, Dict[int, int]] = {}      # function -> what it is given, by number: arguments[0]
        self.everything: Dict[int, int] = {}                # function -> the slot of `arguments`, func_get_args()
        self.small = {}
        self.own_put: Dict[Any, List[Any]] = {}                     # a class -> what its functions put into `this`:  this.push("a")
        self.answered: Tuple[Any, Dict[Any, Optional[str]]] = 0, {}          # is this made of constants alone?
        self.names_behind: Tuple[Any, Dict[Any, Optional[List[Any]]]] = 0, {}        # what stands behind a name
        self.on_this_walk: Dict[Any, Optional[List[Any]]] = {}      # the same, where that depends on what is being asked
        self.closed_ends: Tuple[Any, Set[Any]] = 0, set()           # what was followed to all of its ends
        self.read_before: Dict[Any, Tuple[List[int], Optional[int], Optional[_Reading]]] = {}       # function, what it is given -> where that is, and what it gives
        self.as_one: Dict[Tuple[Atom, int], None] = {}      # (a list, the slot of an argument) where one of the same content stands already
        self.instead_of: Dict[int, int] = {}                # while an expression is read once more: this slot for that one
        self.copied = self.level = 0
        self.sites: Dict[int, List[Tuple[Tuple[int, ...], int, int, int, Any]]] = {}        # function -> the calls that wait for their arguments
        self.s.one_of_many = self.one_of_many
        self.how_many_alike: Dict[int, Dict[Any, int]] = {}         # a slot -> how many things of each kind it holds
        self.any_alike: Dict[Any, Atom] = {}                        # a kind -> what stands for all of these
        self.united: Set[Tuple[int, int]] = set()                   # (one of those, that), by their numbers
        self.crowd_at: Dict[Tuple[int, str], Atom] = {}             # a slot -> the function that stands for those that it holds, and the object, and the class
        self.crowds: Dict[int, Dict[int, None]] = {}                # such a function -> those that it stands for
        self.crowded: Dict[int, List[int]] = {}                     # and back
        self.gathered: Set[int] = set()                             # such objects
        self.nested_in: Dict[int, int] = {}                         # how deep a thing from elsewhere stands in others
        self.given_fields: Dict[int, None] = {}                     # the things that are given a field
        self.imported_at: Set[int] = set()                          # the slots of the names that something is imported under
        self.read_as: Dict[int, int] = {}                           # x.a -> x, and $b in  $b = $a -> $a: where a thing from elsewhere can come from
        self.from_call: Dict[str, Atom] = {}                        # a call that nobody knows, as it is written -> what it gives
        self.function_fields: Dict[int, Atom] = {}                  # function -> the object of its fields
        self.tables_of_functions: Set[int] = set()                  # the objects among those
        self.asked_fields: Dict[int, List[Tuple[Atom, int]]] = {}   # and who asks for one, as long as it has none
        self.some_below: Set[int] = set()                                # functions without any that stand for one that has some,
        self.some_above: Set[int] = set()                                # and those for which one with some stands
        self.called_often: Dict[int, Set[Tuple[int, ...]]] = {}
        self.hidden_names: List[Tuple[int, Callable[[], Any]]] = []         # where such a name stands, and what it does when it is believed
        self.node_at: Dict[int, Any] = {}
        self.dark: Set[int] = set()                                 # what is not known for certain
        self.waiting = self.short = False
        self.shells = Texts()                               # the commands in the texts of this file
        self.read_by: Any = None                                    # the call for which a function is read next, for what it changes
        self.newest: Optional[_Reading] = None                      # the last one
        self.no_changes()
        self.no_objects()
        self.once_more: List[Tuple[Any, int, bool]] = []            # what stands in such a function, for one of its calls; is it a secret?
        self.inside: Dict[Any, List[int]] = {}                      # and what is called in it, or is handed on: its slots for each of the calls
        self.inside_calls = 0
        self.exact: Dict[int, int] = {}                     # the calls that are read for their own arguments alone: the slot of the result -> how deep
        self.spelled: Dict[str, List[int]] = {}
        self.holders = dict.fromkeys(sorted({name.rpartition(".")[0] or _WHOLE for name in self.wanted} | {"sys.modules", _NAMES}))
        self.guesses: Dict[str, str] = {}                   # "child_process.*", any function of a module: the one that it is taken for when it is called
        self.kept_keys: Dict[Any, int] = {}                 # slots for what is taken out by a key
        self.kept_stores: Dict[int, Dict[Any, None]] = {}   # what is put in by a key: into what, and under which name
        self.names_it_lists: Set[str] = set()               # the names of a module that is gone through, which are written nowhere
        self.origins_of: Dict[str, int] = {}                     # a function -> for how many places it is known where it was fetched

    # -- paths ------------------------------------------------------------------------------------------------------------

    def through(self, atom: Atom, key: Atom, computed: bool) -> int:
        """What an object has under this name from those that it was made out of"""
        if (atom, key) not in self.from_others:
            out = self.from_others[atom, key] = self.s.slot()       # (two objects can hold each other)
            self.s.aside.add(out)
            for whole in self.s.spread[atom[1]]:
                self.s.wait(whole, lambda a: self.taken_for(a, key, out, computed) if self.first(("spread", a, key, out)) else None)
        return self.from_others[atom, key]

    def taken_for(self, atom: Atom, key: Atom, result: int, computed: bool) -> None:
        """What another object has under this name, because it was made out of this one"""
        self.taken(atom, key, result, computed)

    def look_up(self, atom: Atom, key: Atom, result: int, computed: bool, change: Optional[Callable[[Atom], Atom]] = None) -> None:
        """What an object has under a name, itself or from others. change: what that is when it is taken from this one"""
        self.s.read(atom, NUMBER if key == NUMBER else key[1], result, change)
        if self.s.spread.get(atom[1]):
            self.s.flow(self.through(atom, key, computed), result, change)
        if key[1] in _TABLE:
            self.s.learn(result, ("m", atom, key[1]))

    def path(self, name: str, key: str) -> Optional[Atom]:
        full = key if name in (_WHOLE, _NAMES) else name + "." + key
        return ("f", full) if full in self.known else None

    def member(self, source: int, key: Optional[int], name: Optional[str], result: int) -> None:
        """result = source.name, or source[key]"""
        self.s.made_of((source,) if name is not None else (source, key), result)
        self.read_as.setdefault(result, source)
        if name is None or name == "constructor":
            self.further.add(source)
        if name is not None:
            self.s.wait(source, lambda atom: self.got_from(atom, ("s", name), result, False, source))
        else:
            self.by_key(source, key, result)
            if key is not None:
                self.asked.append((source, key, result))

    from_the_end = True                                # is "ab"[-1] the last letter?
    empty_is_no = True                                 # is an empty list, or table, no in a condition?
    looped_names: Mapping[int, int] = {}               # for (i in x): the slot of i -> that of x

    def is_another(self, source: int, key: int, atom: Atom, names: Atom) -> bool:
        """for (i in x) x[i]: are these the names of something else that x can be?"""
        if atom[0] == "r":                                          # (a loop goes over what was put into a function, and not over its constructor)
            atom = self.function_fields.get(self.owners.get(atom[1], (atom[1],))[0], atom)
        return atom[0] in "orfbmp" and self.looped_names.get(key) == source and names not in self.s.pools and \
            names != ("e", None if atom[0] == "f" else atom[1])     # (the names of a module are not known one by one)

    def by_key(self, source: int, key: Any, result: int) -> None:
        def one(atom: Atom, k: Atom, named: bool = False) -> None:
            if not named and self.is_another(source, key, atom, k):
                return
            if k[0] == "o":
                if self.tells and self.first(("they say", source, key, result)):                    # (what these objects say is asked once, and not for each source)
                    self.by_key(source, self.they_say(key), result)
            elif k[0] == "e" and atom[0] != "f":                    # for (name in table) other[name]
                self.s.left_out = self.s.left_out or not self.s.most.all
                if self.s.most.all:
                    into = self.looked_into(k, atom, result)
                    self.each_name(k, (lambda name: one(atom, name, True)) if into == result else (lambda name: self.taken_by(key, atom, name, into, source)), (atom, source, result))
            elif atom[0] not in "ar":
                self.taken_by(key, atom, k, result, source)
            else:
                self.got_from(atom, k, result, True, source)
        self.s.together((source, key), one, lambda: self.any_member(source, key, result))

    no_method: FrozenSet[str] = frozenset()         # names that a list has in another language only

    def looked_into(self, names: Atom, atom: Atom, result: int) -> int:
        """Where that what stands in `atom` under one of these names goes to. (A loop does not go over all that an object has.)"""
        return result

    def each_name(self, names: Atom, then: Callable[[Atom], Any], what: Any) -> None:
        """Call `then` with each name of this table, once for `what`; with any text when that can be any name"""
        if self.first(("each name", names, what)):
            if names[1] is None:
                then(ANY)
            else:
                self.s.wait(self.s.objects[names[1]].keys, then)

    def under_a_key(self, owner: Atom, key: int, source: Optional[int], put: Callable[[Atom], Any]) -> None:
        """owner[key] = source; and where nobody knows the key when all is done, it can stand under any"""
        self.s.wait(key, put)
        if owner[0] in "or" and not self.s.held[key]:
            self.at_last.append(lambda: self.store(self.with_fields(owner), ANY, source, key) if not self.s.held[key] else None)

    def store(self, owner: Atom, key: Atom, value: Optional[int], at: Optional[int] = None) -> None:
        """owner[key] = value. for (name in table) owner[name] = value: under any name, or with so many tables and names there is no end.
        at: the slot of the key"""
        if key[0] != "e" or self.s.most.all:
            key = key if key[0] != "e" else ANY
            by_key = at is not None and value is not None and self.by_any_name and owner[0] == "o"
            self.s.put(owner, key, value, self.but_marked if by_key else None)
            if by_key:
                self.put_by_key(owner, key, value, at)              # type: ignore[arg-type]
        else:
            self.s.left_out = True

    def under_the_key(self, at: int, result: int) -> int:
        """What is taken out of a module by the key that stands in `at` goes to `result` by way of this slot: it remembers its key"""
        if ("under the key", at, result) not in self.kept_keys:
            out = self.kept_keys["under the key", at, result] = self.s.slot()
            self.s.flow(out, result, lambda a: self.marked(a, at))
        return self.kept_keys["under the key", at, result]

    def marked(self, a: Atom, at: int) -> Atom:
        full = self.guesses.get(a[1], a[1] if a[1] in self.wanted and "." in a[1] else None) if a[0] == "f" and len(a) == 2 else None
        if full is None or "@" in a[1]:
            return a
        name = "%s@%d" % (a[1], at)
        if name not in self.guesses:
            self.origins_of[a[1]] = self.origins_of.get(a[1], 0) + 1
            if self.origins_of[a[1]] > MOST_ORIGINS and not self.s.most.all:
                return a
            self.guesses[name] = full
        return "f", name

    def is_the_same_key(self, one: int, other: int) -> bool:
        """to[k2] = module[k], and k2 is what k is"""
        todo, met = [one], {one}
        while todo and other not in met and len(met) < SMALL:
            new = [target for target in self.s.flows[todo.pop()] if target not in met]
            met.update(new)
            todo += new
        return other in met

    @staticmethod
    def but_marked(a: Atom) -> Atom:
        """What goes under any key: all that does not remember by which one it was taken"""
        return ("f", a[1].partition("@")[0].rpartition(".")[0] + ".another") if a[0] == "f" and "@" in a[1] else a

    def put_by_key(self, owner: Atom, key: Atom, value: int, at: int) -> None:
        """for (k in module) to[k] = module[k]: `to` has what the module has, and under the same names. at: the slot of the key"""
        rows = self.kept_stores.get(value)
        if rows is None:
            rows = self.kept_stores[value] = {}
            self.s.wait(value, lambda a: [self.under_its_name(a, *row) for row in list(self.kept_stores[value])] if a[0] == "f" and "@" in a[1] else None)
        if (owner, key, at) not in rows:
            rows[owner, key, at] = None
            for a in list(self.s.held[value]):
                if a[0] == "f" and "@" in a[1]:
                    self.under_its_name(a, owner, key, at)

    def under_its_name(self, a: Atom, owner: Atom, key: Atom, at: int) -> None:
        name, _, by = a[1].partition("@")
        module, _, last = name.rpartition(".")
        if not self.is_the_same_key(int(by), at):
            self.s.put(owner, key, self.s.slot(a)) if self.first(("under another name", a, owner, key)) else None
        elif last == "*":
            self.has_all_of(owner, module)
        elif self.first(("under its name", owner, name)):
            self.names_it_lists.add(last)
            self.s.put(owner, ("s", last), self.s.slot(("f", name)))

    def has_all_of(self, owner: Atom, module: str) -> None:
        """owner has every function of this module that is known here"""
        for full in sorted(self.known) if self.first(("has all of", owner, module)) else ():
            above, _, name = full.rpartition(".")
            if above == ("" if module == _WHOLE else module):
                self.names_it_lists.add(name)
                self.s.put(owner, ("s", name), self.s.slot(("f", full)))

    def they_say(self, at: int) -> int:
        """What the objects that stand here say when they are put into a text"""
        if at not in self.objects_say:
            out = self.objects_say[at] = self.s.slot()
            self.s.wait(at, lambda a: self.s.wait(self.told_by(a), lambda b: self.s.learn(out, b) if b[0] != "o" else None) if a[0] == "o" else None)
        return self.objects_say[at]

    def gives_function(self, atom: Atom, key: Atom) -> bool:
        """Is this JavaScript's road to Function: the constructor of a function?"""
        return False

    def if_certain(self, atom: Atom, key: Atom, result: int, computed: bool, source: int) -> None:
        """source.constructor. In a file that is read briefly, where things stand together that never meet, that is the one of a function only
        where nothing but functions stands there"""
        if not self.gives_function(atom, key):
            self.taken(atom, key, result, computed)
        elif self.s.most.all:
            self.by_constructor.setdefault(result, set()).add(source)                              # (known in the end: see comes_by_constructor)
            self.taken(atom, key, result, computed)
        elif self.first(("only functions", source, atom, result)):
            self.give_up(lambda: self.taken(atom, key, result, computed) if len(self.s.held[source]) <= self.s.most.lists and
                         all(self.gives_function(a, key) for a in self.s.held[source]) else None)

    def got_from(self, atom: Atom, key: Atom, result: int, computed: bool, source: int) -> None:
        if atom[0] == "a":
            self.of_thing(atom, key, result)
            return
        self.if_certain(atom, key, result, computed, source)
        if atom[0] == "r":
            number = self.owners.get(atom[1], (atom[1],))[0]
            if number in self.function_fields or number in self.some_below or number in self.some_above:
                self.of_fields(self.with_fields(atom), key, result)
            else:
                self.asked_fields.setdefault(number, []).append((key, result))

    def of_thing(self, a: Atom, key: Atom, result: int) -> None:
        """What is put into a thing from elsewhere, whatever name it had then"""
        if key[0] in "sn" and key[1] is not None:
            self.s.flow(self.s.field(a, str(key[1]), True), result)
            if key[1] in _PUT or key[1] in _FETCH:
                self.s.learn(result, ("m", a, key[1]))

    def of_fields(self, a: Atom, key: Atom, result: int) -> None:
        """What is put into a function under this name; and where nothing gives it that, what is put there under a name that nobody knows.
        (Not in brief: there a loop over names puts everything under any name.)"""
        self.of_thing(a, key, result)
        if not self.s.most.all:
            return
        if key == NUMBER or key[0] == "s" and key[1] is None:
            self.s.read(a, NUMBER if key == NUMBER else None, result)
        elif key[0] in "sn" and key[1] is not None and self.first(("of fields", a, key, result)):
            self.at_last.append(lambda: self.s.read(a, key[1], result) if not self.s.held[result] else None)

    def with_fields(self, a: Atom) -> Atom:
        """Whose fields are these, when one of them is given something? A function can have some as well: f.last = "ev" """
        if a[0] != "r":
            return a
        number = self.owners.get(a[1], (a[1],))[0]
        if number not in self.function_fields:
            made = self.function_fields[number] = self.s.object()
            if number in self.crowds or number in self.crowded:
                self.s.spread[made[1]] = [self.s.slot()]
                self.s.aside.add(self.s.spread[made[1]][0])
                self.in_the_crowd(number)
            for key, result in self.asked_fields.pop(number, ()):
                self.of_fields(made, key, result)
            self.tables_of_functions.add(made[1])
        return self.function_fields[number]

    def by_thing(self, a: Atom, name: str, args: Sequence[int], out: int) -> None:
        """cache.set("a", "eval"); cache.get("a")"""
        if name in _PUT and len(args) > 1:
            self.under(a, args[0], args[1])
        if name in _FETCH and args:
            self.s.wait(args[0], lambda k: self.of_thing(a, ("s", str(k[1])), out) if k[0] in "sn" and k[1] is not None else None)

    # A slot holds a few things of one kind by themselves. Of more it holds "any of these", which is one of them all: what is given to
    # that is given to each, and the other way round.

    def kind_of(self, a: Atom) -> Any:
        """The objects of one class are alike, what one expression makes, one function for several objects, and what comes from elsewhere"""
        if a[0] == "m":                                             # (names.append, for all these names)
            return ("m", a[2]) if a[1][0] in "sl" and a[1] != ANY and a[1] not in self.s.pools or a[1][0] == "o" and a[1][1] not in self.gathered else None
        if a[0] == "a":
            return "a" if a != self.any_alike.get("a") else None
        if a[0] == "r":
            node = self.node_of.get(a[1])
            return node if a[1] in self.owners or node is not None and self.written_in.get(a[1]) is not None else None
        if a[1] in self.generic or a[1] in self.kinds and a[1] not in self.thing_of:
            return None
        node = self.s.objects[a[1]].maker[0]
        return self.thing_of.get(a[1]) or (("made by", node) if node is not None else None)

    def one_of_many(self, at: int, a: Atom) -> Optional[Atom]:
        """This slot learns of one more thing, and it has some already"""
        if not self.s.most.all:
            if a[0] == "f" and (a[1] in self.wanted or a[1] in self.holders or a[1] in self.guesses):
                return a
            counts = self.how_many_alike.get(at) or self.how_many_alike.setdefault(at, dict(collections.Counter(one[0] for one in self.s.held[at])))
            counts[a[0]] = counts.get(a[0], 0) + 1
            return a if counts[a[0]] <= (self.s.most.different if a[0] in "or" else self.s.most.alike) else None
        kind = self.kind_of(a)
        if at not in self.how_many_alike:
            counts = self.how_many_alike[at] = {}
            for one in self.s.held[at]:
                if one[0] in "oram":
                    for other in (self.kind_of(one), one[0]):
                        counts[other] = counts.get(other, 0) + 1
        counts = self.how_many_alike[at]
        what = a[0] if not (a[0] == "r" and a[1] in self.crowds or a[0] == "o" and a[1] in self.gathered) else "crowds"
        counts[what] = counts.get(what, 0) + 1
        if what == "crowds":                                        # (two for the functions, and so on)
            return a if counts[what] <= 2 * MOST_CROWDS else self.both_crowds(at, a)
        if what in "or" and counts[what] > self.s.most.different:
            return self.any_at_all(at, a, kind)
        if kind is None:
            return a
        counts[kind] = counts.get(kind, 0) + 1
        most = self.s.most
        few = 4 * most.alike if a[0] == "m" else most.alike if len(self.s.held[at]) < most.crowd else 2
        return a if counts[kind] <= few and not (a[0] == "m" and counts["m"] > 2 * most.different) else self.any_like(at, a, kind)

    def any_like(self, at: int, a: Atom, kind: Any) -> Atom:
        """What stands for this thing and all others of its kind"""
        s = self.s
        if a[0] == "m":
            return "m", ANY if a[1][0] == "s" else s.any_list(at, a[1]) if a[1][0] == "l" else self.any_at_all(at, a[1], self.kind_of(a[1])), a[2]
        if a[0] == "r":
            number, owner = self.owners.get(a[1], (a[1], None))
            if owner is None:
                return "r", (self.numbers.get((kind, None)) or [a[1]])[0]
            s.learn(self.with_this[number], owner)
            return "r", self.method_for_all(number)
        if a[0] == "o" and a[1] in self.thing_of:
            one = self.anything(kind)
        else:
            if kind not in self.any_alike:
                made = s.object()[1]
                self.any_alike[kind] = a[0], made
                self.copied_by[made] = 2 * self.copied_by.get(a[1], ())                             # (all copies that this expression made are one itself)
                s.objects[made].maker = None, None
                s.spread[made] = [s.slot()]
                s.aside.add(s.spread[made][0])
                self.generic.add(made)
            one = self.any_alike[kind]
        self.unite(a, one)
        return one

    def unite(self, a: Atom, one: Atom) -> None:
        """What is put into the one is put into the other"""
        s = self.s
        if a == one or (a[1], one[1]) in self.united:
            return
        self.united.add((a[1], one[1]))

        def both(key: str) -> None:
            mine, its = s.field(a, key, True), s.field(one, key, True)
            s.flow(mine, its)
            s.flow(its, mine)
        for key in list(s.objects[a[1]].fields):
            both(key)
        s.objects[a[1]].told.append(both)
        for mine, its in (s.objects[a[1]].other, s.objects[one[1]].other), (s.objects[a[1]].keys, s.objects[one[1]].keys):
            s.flow(mine, its)
            s.flow(its, mine)
        for whole in s.spread.get(a[1], ()) if one[1] not in self.thing_of else ():
            s.flow(whole, s.spread[one[1]][0])

    # A slot that holds many different things has the first of them by themselves, and one function, one object and one class that stand for
    # all the others that it holds. What these are given is given to each, and what they give is what any of them gives: so nothing is lost
    # and nothing is mixed but which of these it was.

    def any_at_all(self, at: int, a: Atom, kind: Any) -> Atom:
        if a[0] == "r":
            if a[1] in self.owners:
                self.for_any(a[1])
            return self.any_function(at, self.method_for_all(self.owners[a[1]][0]) if a[1] in self.owners else a[1])
        s, whole = self.s, "classes" if a[1] in self.kinds and a[1] not in self.thing_of else "objects"
        a = a if kind is None else self.any_like(at, a, kind)       # (first those of its kind)
        one = self.crowd_at.get((at, whole))
        if one is None:
            one = self.crowd_at[at, whole] = self.class_object() if whole == "classes" else s.object()
            held = s.objects[one[1]]
            held.maker, held.puts = (None, None), {}
            s.spread[one[1]] = [s.slot()]
            s.aside.add(s.spread[one[1]][0])
            self.generic.add(one[1])
            self.gathered.add(one[1])
        if a != one and a not in s.objects[one[1]].stands_for:
            s.stands_for_one(one, a)
            for above in s.spread.get(a[1], ()):
                s.flow(above, s.spread[one[1]][0])
        return one

    def both_crowds(self, at: int, a: Atom) -> Atom:
        """One more that stands for others: the first of these stands for all that come later"""
        what = a[0], a[1] in self.kinds
        one = self.crowd_at.setdefault((at, what), a)               # type: ignore[arg-type]
        if one != a and a[0] == "r":
            self.is_for(one[1], a[1])
        elif one != a and a not in self.s.objects[one[1]].stands_for:
            self.s.stands_for_one(one, a)
            for above in self.s.spread.get(a[1], ()):
                self.s.flow(above, self.s.spread[one[1]][0])
        return one

    def any_function(self, at: int, number: int) -> Atom:
        s = self.s
        one = self.crowd_at.get((at, "functions"))
        if one is None:
            one = self.crowd_at[at, "functions"] = "r", len(s.functions)
            s.functions.append(([s.slot() for _ in range(MOST_LISTS)], s.slot(), None))
            self.crowds[one[1]] = {}
            if self.with_this:
                self.with_this[one[1]] = s.slot()
        self.is_for(one[1], number)
        return one

    def is_for(self, crowd: int, number: int) -> None:
        """This function stands for that one as well"""
        s = self.s
        if number != crowd and number not in self.crowds[crowd]:
            params, gives, _ = s.functions[crowd]
            self.crowds[crowd][number] = None
            self.crowded.setdefault(number, []).append(crowd)
            self.used(number, None, (), None)                       # (nobody can say where it is called)
            self.give(number, params, gives, known=True)
            this = self.this_inside(number)
            if this is not None and crowd in self.with_this:
                s.flow(self.with_this[crowd], this)
            self.have_together(crowd, number)                       # (with the others that it stands for, or that stand for it, it has it already)

    def this_inside(self, number: int) -> Optional[int]:
        """The slot of `this` in a function, or in a method that is read for any object"""
        return self.with_this.get(number)

    def in_the_crowd(self, number: int) -> None:
        """More is known of this function, or it stands for others from now on: what they have they have together"""
        for crowd in [number] if number in self.crowds else list(self.crowded[number]):
            for one in list(self.crowds[crowd]) if number in self.crowds else [number]:
                self.have_together(crowd, one)
        for crowd in list(self.crowded.get(number, ())) if number in self.crowds else ():
            self.have_together(crowd, number)

    def have_together(self, crowd: int, one: int) -> None:
        """The fields of the function are those of the one that stands for it. Where only one of the two has some, the other gets them when it is
        asked for one: nearly all functions have none, and most of those that stand for many are never asked"""
        if one in self.function_fields and crowd in self.function_fields:
            self.unite(self.function_fields[one], self.function_fields[crowd])
        elif one in self.function_fields or one in self.some_below:
            if crowd in self.function_fields:
                self.with_fields(("r", one))
            else:
                self.can_have(crowd, self.some_below)
        elif crowd in self.function_fields or crowd in self.some_above:
            self.can_have(one, self.some_above)

    def can_have(self, number: int, side: Set[int]) -> None:
        if number in self.asked_fields:
            self.with_fields(("r", number))
        elif number not in side:
            side.add(number)
            self.in_the_crowd(number)

    def is_filled(self, at: Optional[int]) -> None:
        """Something is put into what stands here"""
        if at and self.reading is None:
            self.given_fields[at] = None

    def from_elsewhere(self) -> bool:
        """q = p; q.n = "eval"; window[p.n](): what nobody knows is one thing all the same, whatever it is called. Is there a new one?"""
        s, before = self.s, self.s.facts
        todo = [at for at in self.given_fields if not any(a[0] == "o" for a in s.held[at])]
        if not todo:
            return False
        back: Dict[int, List[int]] = {}
        for at, targets in enumerate(s.flows):
            for one in targets:
                back.setdefault(one, []).append(at)
        met, alike = set(todo), None                                # type: ignore[var-annotated]
        while todo:
            at = todo.pop()
            for one in (*back.get(at, ()), self.read_as.get(at)):
                if one is not None and one not in met and not any(a[0] == "o" for a in s.held[one]):
                    met.add(one)
                    todo.append(one)
            if at in back or s.held[at]:
                continue
            inside = s.field_of.get(at)
            deep = self.nested_in.get(inside, 0) + 1 if inside is not None else 0
            made: Atom = ("a", inside if inside is not None and deep > s.most.nested else s.object(at)[1])
            self.nested_in.setdefault(made[1], deep)
            node = s.maker_of(at)[0]
            said = self.said_by(node) if node is not None and self.of.get(node) == at else None
            if said:
                alike = self.are_alike() if alike is None else alike
                made = self.from_call.setdefault(said, made)
            for one in (at, *(alike or {}).get(said or "", ())):
                if s.nothing(one):
                    s.learn(one, made)
                    if one not in s.aside:
                        s.open.add(one)
        return s.facts > before

    def are_alike(self) -> Dict[str, List[int]]:
        """$("#a").n = "eval"; $("#a").n: a call that is written like another one gives the same thing"""
        out: Dict[str, List[int]] = {}
        for at in dict.fromkeys(self.read_as.values()):
            node = self.s.maker_of(at)[0]
            said = self.said_by(node) if node is not None and self.of.get(node) == at else None
            if said:
                out.setdefault(said, []).append(at)
        return out

    def said_by(self, node: Any) -> Optional[str]:
        """A short call, as it is written"""
        return None

    def taken_by(self, at: int, atom: Atom, key: Atom, result: int, source: int) -> None:
        """One name of those in a slot. A text of which nothing is known says something only when no name from elsewhere is there too:
        a function that is handed all kinds of names is not one that looks for eval. And a `this` of which nobody knows what it is can
        be all of the names there are, but not where some object is known that it is. In a file that is read briefly, where things stand
        together that never meet, a name is guessed only when it is one for certain, and looked up in what is certain to have it."""
        if self.by_any_name and atom[0] == "f" and atom[1] in self.holders and atom[1] != _NAMES and \
                (key[0] != "s" or key[1] is None or atom[1] + "." + str(key[1]) in self.wanted):
            result = self.under_the_key(at, result)
        if atom[0] == "f" and key[0] == "s" and key[1] is None and key != ANY and (atom[1] == _NAMES or not self.s.most.all):
            def certain() -> bool:
                held = self.s.held
                return not any(a[0] in "oar" or a[0] != "f" and not self.s.most.all for a in held[source]) and \
                    (self.s.most.all or all(a[0] == "s" and a != ANY for a in held[at]))
            if self.first(("guessed", atom, key, result, source)):
                self.give_up(lambda: self.believed(at, lambda: self.taken(atom, key, result, True)) if certain() else None)
        elif atom[0] == "f" and key == ANY:
            if self.first(("nothing known", at, atom, result)):
                self.give_up(lambda: None if self.is_open(at) or not self.s.most.all else self.taken(atom, key, result, True))
        elif atom[0] == "f" and is_hidden(key):
            if self.first(("hidden", at, atom, key, result)):
                self.believed(at, lambda: self.taken(atom, key, result, True))
        else:
            self.if_certain(atom, key, result, True, source)

    def any_member(self, source: int, key: int, result: int) -> None:
        """Too many combinations: any item of a list or an object. A path has few, and each is looked up under its name."""
        def tell(atom: Atom, k: Atom) -> None:
            if self.is_another(source, key, atom, k):
                return
            if k[0] == "o":
                if self.tells and self.first(("they say", source, key, result)):
                    self.by_key(source, self.they_say(key), result)
                return
            if atom[0] != "f":
                k = ANY if k[0] in "se" else NUMBER if k[0] in "n#" else k
            if self.first(("any", atom, k, result)):
                self.s.steps += 1
                if atom[0] == "r":
                    self.got_from(atom, k, result, True, source)
                else:
                    self.taken_by(key, atom, k, result, source)
        self.s.wait(source, lambda atom: self.s.wait(key, lambda k: tell(atom, k)) if self.first(("source", atom, key, result)) else None)

    def taken(self, atom: Atom, key: Atom, result: int, computed: bool) -> None:
        if len(key) < 2:                                            # (String as a key: that is no name of anything)
            return
        kind, name = atom[0], key[1]
        if key[0] == "o":
            if self.tells and self.first(("told", atom, key, result)):
                self.s.wait(self.told_by(key), lambda k: self.taken(atom, k, result, computed) if k[0] != "o" else None)
        elif key[0] == "e":                                         # for (name in table) window[name]
            if kind == "f" and name is None:
                self.taken(atom, ANY, result, computed)
            elif kind == "f":
                self.s.wait(self.s.objects[key[1]].keys, lambda k: self.taken(atom, k, result, computed) if self.first((atom, key, k, result)) else None)
        elif kind == "f":
            if key[0] == "#":
                pass
            elif key == ANY and atom[1] == _NAMES:                  # table[i], and what the table is depends on who calls
                pass
            elif name is None:                                      # any of them
                fits = [full for full in self.wanted if full.rpartition(".")[0] == ("" if atom[1] in (_WHOLE, _NAMES) else atom[1])
                        and _can_be(key, full.rpartition(".")[2])]
                for full in [self.worst] if self.worst in fits else sorted(fits)[:1]:
                    if self.by_any_name and atom[1] != _NAMES:
                        self.guesses[atom[1] + ".*"] = full
                        full = atom[1] + ".*"
                    self.s.learn(result, ("f", full))
                if atom[1] in (_WHOLE, _NAMES, "sys.modules"):
                    self.any_module(key, result)
                if key[1:] == HIDDEN[1:] and atom[1] == _WHOLE and self.itself:     # globalThis.globalThis
                    self.s.learn(result, atom)
            elif isinstance(name, str):
                got = self.special(atom[1], name, computed) or self.path(atom[1], name)
                if got:
                    self.s.learn(result, got)
        elif kind == "l":
            if atom[1] in self.s.loose and (key[0] in "n#" or name is None):
                self.s.flow(self.s.any_item(atom), result)
            elif key[0] == "n" or isinstance(name, str) and name.lstrip("-").isdigit():
                i, written = int(name), len(self.s.lists[atom[1]])
                if -written <= i < written:
                    self.s.flow(self.s.lists[atom[1]][i], result)
                self.s.wait_for_items(atom, result)                 # (what is added has no place of its own)
            elif name is None:
                self.s.flow(self.s.any_item(atom), result)
            elif (name in _LIST or name in _IN_PLACE or name in self.text_methods) and name not in self.no_method:
                self.s.learn(result, ("m", atom, name))
        elif kind == "o":
            self.look_up(atom, key, result, computed)
        elif kind == "s":
            if isinstance(name, int) and atom[1] is not None and (-len(atom[1]) if self.from_the_end else 0) <= name < len(atom[1]):
                self.s.learn(result, ("s", atom[1][name]))
            elif isinstance(name, int) and atom[1] is None:
                self.s.learn(result, ANY)
            elif isinstance(name, str):
                got = self.of_text(name) or (("m", atom, name) if name in self.text_methods or self.s.back is not None and name in _PY_BYTES else None)
                if got:
                    self.s.learn(result, got)
            elif key[0] == "#":
                self.s.learn(result, ANY)
        elif kind in "rmpgb" and isinstance(name, str):
            got = self.of_function(atom, name)
            if got:
                self.s.learn(result, got)

    def any_module(self, key: Atom, result: int) -> None:
        """result = the module of this name, of which not everything is known"""
        for name in self.holders:
            if name[0] != "%" and _can_be(key, name):
                self.s.learn(result, ("f", name))

    def under(self, made: Atom, key: int, value: Optional[int]) -> None:
        self.s.wait(key, lambda k: self.store(made, k, value, key))

    def first(self, what: Any) -> bool:
        """Is this the first time that this is done?"""
        if what in self.done:
            return False
        self.done.add(what)
        self.s.facts += 1                                           # (it needs a place in memory too)
        return True

    def special(self, name: str, key: str, computed: bool) -> Optional[Atom]:
        return None

    def of_text(self, key: str) -> Optional[Atom]:
        return None

    def of_function(self, atom: Atom, key: str) -> Optional[Atom]:
        return None

    # -- texts ------------------------------------------------------------------------------------------------------------

    def joined(self, slots: Sequence[Optional[int]], result: int, once: bool = False, only_texts: bool = False, grows: bool = False) -> None:
        """result = the parts, one behind the other. once: what this gives is not one of its parts again (x += "a", not in a loop).
        grows: it is, by way of another name."""
        self.s.made_of(slots, result)
        self.gap_rows.setdefault(result, []).append((slots, None))
        given: Set[Atom] = set()

        def join(*parts: Atom) -> None:
            if once and parts[0] in given:
                return
            if any(p[0] not in "sn#" for p in parts):
                if self.lists_say:                                  # ["a"] + "b" is a text there
                    if all(p[0] in "sn#l" for p in parts) and self.first(("said", parts, result)):
                        self.s.together([self.list_said(p) if p[0] == "l" else self.s.slot(p) for p in parts], join)
                    return
                if len(parts) == 2 and all(p[0] == "l" for p in parts) and not only_texts:
                    if parts[0] != self.s.made.get(("+", result)) != parts[1]:
                        self.s.give_list("+", self.s.lists[parts[0][1]] + self.s.lists[parts[1][1]], result)
                return
            if all(p[0] == "n" for p in parts):                     # (what is counted up in a loop is any number)
                self.s.learn(result, ("n", sum(p[1] for p in parts)) if once or result not in slots and not grows else NUMBER)
            elif all(p[0] in "n#" for p in parts):
                self.s.learn(result, NUMBER)
            elif any(p[1] is None for p in parts):
                self.s.learn(result, _between(parts))
            elif len(parts) > 2 and sum(len(p[1]) for p in parts if p[0] == "s") > MOST_ROOM:      # (there is no room for it: it is not even put together)
                self.s.no_room = True
                begin, end = (self.in_a_row([p[1] for p in some]) for some in (parts[:64], parts[-64:]))
                self.s.learn(result, ("s", None, begin[:64], end[-64:], "other"))
            else:
                text: Atom = ("s", self.in_a_row([p[1] for p in parts]))
                if once and slots[0] is not None and text not in self.s.held[slots[0]]:     # (what stood there before stays a part)
                    given.add(text)
                self.s.learn(result, text)

        def past() -> None:
            self.s.learn(result, NUMBER)
            only = [next(iter(self.s.held[at])) if at is not None and len(self.s.held[at]) == 1 else ANY for at in slots]         # (what comes later is told below)
            ends = []
            for row in (only, only[::-1]):                          # as much as is known from the beginning on, and up to the end
                ends.append(list(itertools.takewhile(lambda one: one[0] in "sn" and one[1] is not None, row)))

            def told(i: int, a: Atom) -> None:
                if a[0] == "s":
                    same = a == only[i]
                    begin = ends[0] if same else ends[0][:i]
                    end = ends[1] if same else ends[1][:len(slots) - 1 - i]
                    self.s.learn(result, _between([*begin, ANY, *end[::-1]]))
            for i, at in enumerate(slots):
                self.s.wait(at, lambda a, i=i: told(i, a))          # type: ignore[misc]
        self.s.together([self.as_said(at) for at in slots], join, past)

    def stood_and_this(self, at: int, what: Optional[int], out: int, last: Any, only_texts: bool = True) -> None:
        """out = what is here, and this behind it. A command that is complete with it is told of there"""
        self.joined((at, what), out, False, only_texts)
        self.grown.pop(at, None)
        self.grown[out] = self.grew[out] = last

    def as_said(self, at: Optional[int]) -> Optional[int]:
        """What stands here, where it is put into a text: an object is asked what it says"""
        if not self.tells or at is None:
            return at
        if at not in self.said_at:
            out = self.said_at[at] = self.s.slot()
            self.s.made_of((at,), out)
            self.s.wait(at, lambda a: self.s.wait(self.told_by(a), lambda b: self.s.learn(out, b) if b[0] != "o" else None) if a[0] == "o" else self.s.learn(out, a))
        return self.said_at[at]

    def handed_out(self, home: Any, items: Sequence[int], result: int, loose: Union[bool, str]) -> None:
        """What a call of a function with a yield gives: a list of what it hands out, that is ended by what it returns"""
        made = self.s.give_list("yield", items, result, None, loose)
        if home in self.ends:
            self.ended_by[made] = self.ends[home]

    def at_the_end(self, source: int, out: int) -> None:
        """out = what yield from ... is worth"""
        self.s.made_of((source,), out)
        self.s.wait(source, lambda a: self.s.flow(self.ended_by[a], out) if a in self.ended_by else self.s.learn(out, a) if a[0] != "l" else None)

    def list_said(self, a: Atom) -> int:
        """What a list says of itself: its items, with a comma between them"""
        out = self.said_at.get(a)
        if out is None:
            out = self.said_at[a] = self.s.slot()
            items = self.s.lists[a[1]]
            if a[1] not in self.s.loose and len(items) <= SMALL:
                parts = [self.s.slot() for _ in items]
                for item, part in zip(items, parts):
                    self.s.wait(item, lambda b, part=part: self.s.flow(self.list_said(b), part) if b[0] == "l" else self.s.learn(part, b))
                if not items:
                    self.s.learn(out, ("s", ""))
                elif len(parts) == 1:
                    self.s.wait(parts[0], lambda b: self.s.learn(out, ("s", str(b[1])) if b[0] == "n" else b))
                else:
                    self.joined([one for i, part in enumerate(parts) for one in ((self.s.slot(("s", ",")), part) if i else (part,))], out, False, True)
        return out

    def in_a_row(self, parts: Sequence[Any]) -> str:
        """These texts and numbers, one behind the other"""
        return "".join(map(str, parts))

    def any_other(self, was: Optional[int], result: int) -> None:
        """x -= 1 in a loop: any number, or any text"""
        self.s.made_of((was,), result)
        self.s.wait(was, lambda a: self.s.learn(result, NUMBER if a[0] in "n#" else ANY) if a[0] in "n#s" else None)

    def reckon(self, slots: Sequence[Optional[int]], how: Callable[..., Any], result: int) -> None:
        """result = what `how` makes of these numbers, or None."""
        def tell(*parts: Atom) -> None:
            if all(p[0] == "n" for p in parts):
                got = how(*(p[1] for p in parts))
                if got is not None:
                    self.s.learn(result, ("n", got) if got is not ... else NUMBER)
            elif all(p[0] in "n#" for p in parts):
                self.s.learn(result, NUMBER)
        self.s.together(slots, tell, lambda: self.s.learn(result, NUMBER))

    def text_method(self, text: Optional[str], name: str, given: List[Any]) -> Optional[Any]:
        """What a method gives for a constant text and constant arguments: a text, a list of texts, or None."""
        raise NotImplementedError

    def say(self, value: Any, result: int) -> None:
        if isinstance(value, bool) or value is None or value is NOTHING:
            return
        if isinstance(value, Either):
            for one in value:
                self.say(one, result)
        elif value is ... or value is NUMBER:                         # a text, or a number, made in a way that is not followed
            self.s.learn(result, HIDDEN if value is ... else NUMBER)
        elif isinstance(value, str):
            self.s.learn(result, ("s", value))
        elif isinstance(value, int):
            self.s.learn(result, ("n", value))
        elif isinstance(value, (list, tuple)) and len(value) > LONGEST:
            self.s.no_room = self.s.no_room or bool(self.empty_at) and isinstance(value[0], str)                   # (the run knows such a list when all of it stands in the file)
        elif isinstance(value, (list, tuple)):
            items = []
            for one in value:
                items.append(self.s.slot())
                self.s.learn(items[-1], ANY) if one is ... else self.say(one, items[-1])
            self.s.give_list("say", items, result)
        elif isinstance(value, dict) and len(value) <= SMALL:       # JSON.parse('{"a": "eval"}').a
            made = self.s.object(result)
            for name, one in value.items():
                held = self.s.slot()
                self.say(one, held)
                self.s.put(made, ("s", str(name)), held)
            self.s.learn(result, made)

    def not_too_many(self, given: List[int], loose: Union[bool, str]) -> List[int]:
        """f(*x), when nobody knows how the things in x stand and there are very many: one stands for all the last ones"""
        if not loose or len(given) <= MOST_ITEMS:
            return given
        rest = self.s.slot()
        for one in given[MOST_ITEMS - 1:]:
            self.s.flow(one, rest)
        return [*given[:MOST_ITEMS - 1], rest]

    def constants(self, slots: Sequence[int], then: Callable[[List[Any]], Any], other: Optional[Callable[[], Any]] = None,
                  loose: Optional[Callable[[], Any]] = None) -> None:
        """Call `then` with the plain values of the arguments; a list counts when all of its items are known. `other`: when one
        is known and no value, as a function is. `loose`: when it is a list whose items can stand in any order."""
        waiting = object()

        def told(*atoms: Atom) -> None:
            if not any(atom[0] == "l" for atom in atoms):
                return plain(*atoms)

            self.s.due[waiting, atoms] = self.s.within(lambda: plain(*atoms))
            for atom in atoms:                                      # an item can become known, or another one be added, later
                if atom[0] == "l":
                    self.s.watch(atom, (waiting, atoms), lambda: plain(*atoms))

        def plain(*atoms: Atom) -> None:
            cases: List[List[Any]] = []
            for atom in atoms:
                if atom[0] in "sntxz#":
                    cases.append([atom if atom[0] in "tx" else NOTHING if atom == _NONE else atom[1]])
                elif atom[0] == "l":
                    known, more = self.s.texts_of(atom[1])
                    cases.append(known)
                    if more and (loose or other):
                        (loose or other)()                          # type: ignore[misc]
                else:
                    return other() if other else None
            for case in itertools.islice(itertools.product(*cases), MOST_TOGETHER):
                self.s.charge(sum(len(one) >> 4 if isinstance(one, str) else len(one) if isinstance(one, list) else 0 for one in case) + len(case) >> 2)
                if sum(len(one) if isinstance(one, str) else sum(len(x) for x in one if isinstance(x, str)) if isinstance(one, list) else 0 for one in case) > MOST_ROOM:
                    self.s.no_room = True                           # (what is made of so much has no room)
                    if loose or other:
                        (loose or other)()                          # type: ignore[misc]
                    continue
                then(list(case))                                    # (a long text and a long list take as long as many short ones)
        if slots:
            self.s.together([self.as_said(at) for at in slots], told)
        else:
            then([])

    def poured(self, atom: Atom, into: Atom) -> None:
        """into.update(atom): each of its keys, and what stands under any"""
        if atom != into and self.first(("poured", atom, into)):
            self.s.wait(self.s.objects[atom[1]].keys, lambda k: self.s.flow(self.s.field(atom, str(k[1])), self.s.place_in(into, str(k[1])))
                        if k[1] is not None and self.first(("poured", atom, into, k)) else None)
            self.s.flow(self.s.objects[atom[1]].other, self.s.place_in(into, None))

    def a_copy(self, at: Optional[int], out: int, deep: bool = False) -> None:
        """out = what stands there, as a thing of its own: what is done to the one is not done to the other. deep: and all that is in it"""
        if at is not None:
            self.s.made_of((at,), out)
            self.s.wait(at, lambda a: self.copy_of(a, out, deep))

    def copy_of(self, a: Atom, out: int, deep: bool = False, inner: Optional[Dict[Any, int]] = None, always: bool = False) -> None:
        s, had, by = self.s, {} if inner is None else inner, self.s.maker_of(out)

        def place() -> int:
            was = s.maker
            s.made_for(*by)
            at = s.slot()
            s.made_for(*was)
            return at

        def one(item: int) -> int:
            if deep and item not in had:                            # (a list can stand in itself)
                had[item] = place()
                s.made_of((item,), had[item])
                s.wait(item, lambda b: self.copy_of(b, had[item], True, had))
            return had[item] if deep else item
        if a[0] not in "lo" or a[0] == "o" and a[1] in self.kinds or not always and self.is_one(a) or self.copies_itself(a, by):
            s.learn(out, a)
        elif deep and inner is not None and a not in had:           # (what stands in several places in it is copied once)
            had[a] = place()
            s.flow(had[a], out)
            self.copy_of(a, had[a], True, had)
        elif deep and inner is not None and had[a] != out:
            s.flow(had[a], out)
        elif a[0] == "l":
            def again(given: List[List[int]], loose: Any) -> None:
                self.copied_by.setdefault(s.give_list(("copy", a), [one(item) for item in given[0]], out, a, loose), (*self.copied_by.get(a, ()), by))
            self.rows((s.slot(a),), again)
        else:
            mine = self.copies.setdefault(out, {})
            if a not in mine:
                full = len(mine) >= MOST_LISTS                      # (a = {**b}; b = a, in a loop)
                made = mine[a] = list(mine.values())[-1] if full else s.object(out)
                if not full:
                    self.copied_by[made[1]] = (*self.copied_by.get(a[1], ()), by)
                if a[1] in self.thing_of and not full:              # (an object of the same class)
                    self.of_class(made, self.thing_of[a[1]])
                self.begins_like(made, a, full)

                def too(key: str) -> None:
                    s.flow(one(s.field(a, key)), s.field(made, key))
                if made != a:
                    s.each_key(a, s.within(too))
                    s.flow(one(s.objects[a[1]].other), s.objects[made[1]].other)
            s.learn(out, mine[a])

    def copies_itself(self, a: Atom, by: Tuple[Any, Any]) -> bool:
        """x = copy(x), in a loop or in a function that is given what it gave: this expression made the thing itself as a copy. And
        what stands for many is not one thing of which there could be a copy"""
        if a in self.s.pools or a[0] == "o" and a[1] in self.generic or len(self.copied_by) > MOST_COPIES:
            return True
        before = self.copied_by.get(a[1] if a[0] == "o" else a, ())
        return by in before or len(before) > 2 or sum(node is by[0] for node, _ in before) > 1

    def begins_like(self, made: Atom, a: Atom, loose: bool) -> None:
        """The order in which the copy of a table is written out"""
        self.s.objects[made[1]].written = None if loose else self.s.objects[a[1]].written

    def is_one(self, a: Atom) -> bool:
        """Is it there once, whatever name it is given?"""
        return False

    # -- calls ------------------------------------------------------------------------------------------------------------

    def give(self, function: int, args: Sequence[Optional[int]], result: Optional[int], node: Any = None, turn: int = 0, known: bool = False) -> None:
        """The function is called, here (None: nobody can say where, or how often). known: that has been told already"""
        params, gives, rest = self.s.functions[function]
        call = None if known else self.used(function, node, args, result, turn)
        if function in self.owners:
            if call is not None and self.changes_in(self.node_of[function]) and self.read_for_it(function, call):
                result = call = None                                # (it is given what comes out of that)
                known = True
            else:
                self.for_any(function)
        level = self.exact.get(result, 0) if result is not None else 0
        if result is not None and not known and function in self.small and None not in args and level <= SMALL // 2:
            if self.first(("call", function, tuple(args), result)):     # (a call can be told of twice)
                self.sites.setdefault(function, []).append((tuple(args), result, gives, level, call))       # type: ignore[arg-type]
                self.waiting = True
            result = None
        elif call is not None:
            self.as_a_whole(function, call)
        if function in self.all_given:                              # arguments[0]
            for i, slot in self.all_given[function].items():
                self.s.flow(args[i] if i < len(args) else None, slot)
        if function in self.everything:
            self.all_are(args, self.everything[function])
        for i, arg in enumerate(args):
            if i < len(params):
                self.s.flow(arg, params[i])
        if rest is not None and len(args) > len(params):
            behind = [self.s.slot() if arg is None else arg for arg in args[len(params):]]
            self.s.give_list(("rest", *behind), behind, rest)
        self.s.flow(gives, result)

    def all_are(self, args: Sequence[Optional[int]], out: Optional[int]) -> None:
        """out = the list of all that a function is given"""
        if out is not None:
            self.s.give_list(("all", *args), [self.s.slot() if at is None else at for at in args], out)

    # -- objects of a class ---------------------------------------------------------------------------------------------------
    # Every  new Thing("ev")  makes an object with fields of its own. What it has not been given itself it has from its class, and a
    # method from there is a function with one argument more: this object. So  one.add("ev")  is read for one, and  other.add("al")
    # for the other. As long as nobody knows who calls a method, `this` is an object that stands for all of those of the class.

    def no_objects(self) -> None:
        self.things: Dict[Any, Atom] = {}                           # (class, where it is made, in which reading) -> the object
        self.made_there: Dict[Any, int] = {}                        # (class, where) -> how many
        self.thing_of: Dict[int, Atom] = {}                         # an object, by its number -> its class
        self.anythings: Dict[Atom, Atom] = {}                       # a class -> the object that stands for all of its objects
        self.generic: Set[int] = set()                              # these, by their numbers
        self.with_this: Dict[int, int] = {}                         # a function that looks at `this` -> the slot that has it, whoever calls
        self.first_this: Dict[int, Atom] = {}                       # and the object that it was written for, where that is one
        self.methods: Dict[Any, int] = {}                           # (function, object) -> the function as a method of this object
        self.owners: Dict[int, Tuple[int, Atom]] = {}               # and back
        self.by_number: List[Dict[int, Any]] = [self.all_given, self.everything]     # what is known of a function by its number
        self.at_once_read = 0
        self.said_as: Dict[Atom, int] = {}                          # an object -> what it says when it is put into a text
        self.hands_out: Set[Any] = set()                            # the functions that have a yield
        self.ends: Dict[Any, int] = {}                              # such a function -> what it returns when it is through
        self.ended_by: Dict[Atom, int] = {}                         # the same, for the list of what it hands out
        self.said_at: Dict[Any, int] = {}                           # a slot -> what stands there, as it is put into a text
        self.objects_say: Dict[int, int] = {}                       # and what the objects among that say
        self.copies: Dict[int, Dict[Atom, Atom]] = {}               # where a table is copied -> the table, and the copy
        self.copied_by: Dict[Any, Tuple[Any, ...]] = {}             # a copy -> the expressions that made it, and what it was made from
        self.taken_from: Dict[Atom, Callable[[Atom], Atom]] = {}    # a table -> what becomes of a function that is taken from it: it is `this` in it
        self.from_others: Dict[Tuple[Atom, Atom], int] = {}         # the same for what it has from those that it was made out of
        self.hooks: Dict[Tuple[Atom, str], Tuple[List[Callable[[Atom], Any]], List[Atom]]] = {}          # (class, name) -> who asks, and what is there

    says: Tuple[str, ...] = ()                      # the methods that tell what an object is as a text
    tells = False                                   # does the file have one?
    lists_say = False                               # is a list a text where one is wanted?

    def told_by(self, made: Atom) -> int:
        """What an object says when it is put into a text"""
        if made not in self.said_as:
            out, self.said_as[made] = [self.s.slot()] * 2
            for name in self.says:
                got = self.s.slot()                                 # (asked first and told then: one after the other, not one inside the other)
                self.s.wait(got, lambda f: self.asked_for_it(self.method_of(f[1], made), out) if f[0] == "r" else None)
                self.taken(made, ("s", name), got, False)
        return self.said_as[made]

    def class_key(self, kind: Atom) -> Any:
        """What the objects of this class are counted under"""
        return "of", kind[1]

    def class_object(self) -> Atom:
        made = self.s.object()
        self.kinds.add(made[1])
        self.s.objects[made[1]].is_class = True
        return made

    def thing(self, kind: Atom, node: Any, out: int) -> Atom:
        """An object of this class is made here. None: nobody can say where"""
        self.one_more(self.class_key(kind), node)
        key = kind, node, self.reading
        if key not in self.things:
            made = self.made_there[kind, node] = self.made_there.get((kind, node), 0) + 1
            if node is None or len(self.things) >= self.s.most.things or made > MOST_LISTS and self.goes_round(node):
                return self.anything(kind)
            self.things[key] = self.of_class(self.s.object(out), kind)
        return self.things[key]

    def goes_round(self, node: Any) -> bool:
        """Does it stand in a function that calls itself, by whatever way? (clone() makes one that clones what is in it)"""
        around = self.functions_().holding(*self.place(node))
        return bool(around) and self.region(around[0]) in self.in_circles()

    def made_like(self, a: Atom, node: Any, out: int) -> Atom:
        """Object.create(a), and a can be made like that itself"""
        deep = self.nested_in.get(a[1], 0) + 1
        if deep > self.s.most.nested:
            return a
        made = self.thing(a, node, out)
        self.nested_in[made[1]] = deep
        return made

    def anything(self, kind: Atom) -> Atom:
        """The object that stands for all of this class"""
        if kind not in self.anythings:
            made = self.anythings[kind] = self.s.object()
            self.s.objects[made[1]].maker = None, None
            self.generic.add(made[1])
            self.of_class(made, kind)
        return self.anythings[kind]

    def of_class(self, made: Atom, kind: Atom) -> Atom:
        self.kinds.add(made[1])
        self.thing_of[made[1]] = kind
        self.s.objects[made[1]].told.append(lambda key: self.inherits(made, kind, key))
        return made

    def inherits(self, made: Atom, kind: Atom, key: str) -> None:
        """What it has not been given itself it has from its class"""
        s = self.s
        got, field = s.slot(), s.field(made, key, True)

        def tell(a: Atom) -> None:
            if self.first(("has", got)):
                s.made_of((got,), field)
            self.its_own(a, made, field)
        self.from_class(kind, key, got)
        s.wait(got, tell)
        if ("%get " + key) in self.asks_first:                      # (a function that is asked for it)
            asked = s.slot()
            s.wait(asked, lambda f: self.asked_for_it(self.method_of(f[1], made), field) if f[0] == "r" else None)
            self.from_class(kind, "%get " + key, asked)

    asks_first: AbstractSet[str] = frozenset()

    def asked_for_it(self, function: int, field: int) -> None:
        got = self.read_again(function, ())
        if got is None:
            if function in self.owners:
                self.for_any(function)
            if function not in self.uncounted:
                self.uncounted.add(function)
                self.calls_seen += 1
            got = self.s.functions[function][1]
        self.s.flow(got, field)

    def its_own(self, a: Atom, made: Atom, field: int) -> None:
        self.s.learn(field, ("r", self.method_of(a[1], made)) if a[0] == "r" else a)

    def own_copy(self, a: Atom, made: Atom, field: int) -> None:
        """names = [];  in a class: every object gets a list of its own"""
        s = self.s
        if a[0] == "l" and a not in self.copied_from:
            self.copied_from.add(a)
            self.calls_seen += 1
        if a[0] not in "lo" or a[1] in self.kinds and a[0] == "o" or made[1] in self.generic or not self.first(("copy", a, field)):
            if a[0] not in "lo" or a[1] in self.kinds and a[0] == "o" or made[1] in self.generic:
                s.learn(field, a)
            return
        was = s.maker
        s.made_for(*s.objects[made[1]].maker)
        if a[0] == "l":
            one = s.list_of(list(s.lists[a[1]]))
            s.asked.setdefault(a, []).append(lambda item: s.add_item(one, item))
        else:
            one = s.object()
            s.objects[one[1]].written = s.objects[a[1]].written
            self.poured(a, one)
        s.made_for(*was)
        s.learn(field, one)

    def hooked(self, kind: Atom, name: str, then: Callable[[Atom], Any]) -> None:
        """Do this with the function that a class has under a name which the language looks up by itself"""
        s = self.s
        if (kind, name) not in self.hooks:
            got, asks, there = s.slot(), [], []             # type: ignore[var-annotated]
            self.hooks[kind, name] = asks, there
            self.from_class(kind, name, got)

            def found(f: Atom) -> None:
                if f[0] == "r" and f not in there:
                    there.append(f)
                    for one in list(asks):
                        one(f)
            s.waits[got].append(found)
            for f in list(s.held[got]):
                found(f)
        asks, there = self.hooks[kind, name]
        asks.append(s.within(then))
        for f in list(there):
            then(f)

    def from_class(self, kind: Atom, key: str, out: int) -> None:
        """What stands in a class under this name, or else in one of those that it has something from"""
        s = self.s
        own = s.field(kind, key, True)
        s.flow(own, out)
        s.flow(s.objects[kind[1]].other, out)

        def above() -> None:
            for whole in () if s.held[own] and kind[1] not in self.gathered else s.spread.get(kind[1], ()):
                s.wait(whole, lambda a: self.from_class(a, key, out) if a[0] == "o" and self.first(("from", a, key, out)) else None)
        if s.spread.get(kind[1]):
            s.due["from", kind, key, out] = s.within(above)

    def method_of(self, number: int, owner: Atom) -> int:
        """A function as the method of this object: when it looks at `this`, it is one of its own"""
        number = self.owners.get(number, (number, owner))[0]
        if number not in self.with_this or self.first_this.get(number) == owner:
            return number
        if (number, owner) not in self.methods:
            how = self.small.get(number)
            if owner[1] in self.generic or how is None or len(self.methods) >= self.s.most.methods:
                self.s.learn(self.with_this[number], owner)
                self.methods[number, owner] = self.method_for_all(number)
            else:
                made = self.methods[number, owner] = len(self.s.functions)
                self.s.functions.append(self.s.functions[self.method_for_all(number)])
                self.small[made] = how[0], self.read_for_this(how[1], self.s.slot(owner)), how[2]
                self.node_of[made], self.written_in[made] = self.node_of[number], self.written_in[number]
                self.numbers[self.node_of[number], self.written_in[number]].append(made)
                self.calls_seen += 1
                for table in self.by_number:
                    if self.method_for_all(number) in table:
                        table[made] = table[self.method_for_all(number)]
                self.owners[made] = number, owner
        return self.methods[number, owner]

    def method_for_all(self, number: int) -> int:
        """The function that stands for this one as a method of any object"""
        return number

    def read_for_this(self, read: Callable[..., Optional[int]], this: int) -> Callable[[Sequence[Optional[int]]], Optional[int]]:
        return lambda args: read(args, this)

    def for_any(self, function: int) -> None:
        """This method is not read for its object alone: `this` can be that one as well"""
        number, owner = self.owners[function]
        self.s.learn(self.with_this[number], owner)

    def read_for_it(self, function: int, call: Any) -> bool:
        """A method that changes something is read for each of its calls at once"""
        use = self.uses[function][call]
        if use.reading is None:
            size, reading = self.small[function][0], self.reading
            for _ in range(SMALL):                                  # (it calls itself: that is read when somebody asks for it)
                if reading is None:
                    break
                if reading.function is self.node_of[function]:
                    return False
                reading = reading.calls[0][1][1] if reading.calls else reading.outer
            if self.at_once_read + size > self.s.most.at_once:
                return False
            self.at_once_read += size
            return self.read_use(function, call, use)
        return True

    def each_call(self, at_all: bool = False) -> bool:
        """A small function that is called more than once is read again for each call whose arguments are known: un("a", 1) and
        un("b", 2) are not un("a", 2). All other calls give what it can give at all. at_all: nobody will know more about them."""
        held, self.waiting, moved = self.s.held, False, False

        def nothing(at: int) -> bool:
            return any(a[0] == "#" or a[0] == "s" and a[1] is None for a in held[at])

        def items(a: Atom) -> List[int]:
            if a[0] == "o" and a[1] not in self.kinds:
                return list(self.s.objects[a[1]].fields.values())
            return self.s.lists[a[1]] if a[0] == "l" else []

        def known(at: int) -> bool:                                 # (a list, or a table, of which no item is known is not known either)
            return len(held[at]) <= MOST_LISTS and not nothing(at) and not any(items(a) and all(nothing(item) for item in items(a)) for a in held[at])

        def there(at: int) -> bool:                                 # (and one of which none is known yet is not there yet)
            return any(not items(a) or any(held[item] for item in items(a)) for a in held[at])
        for function in list(self.sites):
            sites, self.sites[function] = self.sites[function], []
            many = self.called_often.setdefault(function, set())
            many.update(args for args, *_ in sites)
            for args, result, gives, level, call in sites:
                got = None
                if (level or len(many) > 1) and all(known(at) for at in args):
                    if not all(there(at) for at in args):
                        if not at_all:
                            self.sites[function].append((args, result, gives, level, call))
                            continue
                    else:
                        before, self.level = self.level, level
                        got = self.read_again(function, args, call)
                        self.level = before
                if got is None and call is not None:
                    self.as_a_whole(function, call)
                self.s.flow(gives if got is None else got, result)
                moved = True
        return moved

    def own(self, atom: Atom) -> bool:
        """Has the object itself put a function under the name of this method?"""
        held = self.s.objects[atom[1][1]].fields.get(atom[2])
        return held is not None and any(a[0] in "rfbp" for a in self.s.held[held])

    def method(self, node: Any, atom: Atom, args: List[int], result: int) -> None:
        """A method of a text or a list that was looked up before."""
        _, owner, name = atom
        if not self.first((node, atom, result)):
            return
        if owner[0] == "s" and owner[1] is not None and name in ("replace", "replaceAll") and len(args) > 1 and self.list_join:
            self.s.wait(args[1], lambda f: self.by_block(node, self.s.slot(owner), args[0], self.s.slot(f), result, False, MOST_WRITTEN if name[-1] == "l" else 0)      # type: ignore[attr-defined]
                        if f[0] == "r" else None)
        if owner[0] == "s" and name == "concat":
            self.gap_rows.setdefault(result, []).append(([self.s.slot(owner), *args], None))
        if owner[0] == "s":
            def by_function() -> bool:                              # (by_block says it)
                return name in ("replace", "replaceAll") and len(args) > 1 and owner[1] is not None and any(a[0] == "r" for a in self.s.held[args[1]])

            def tell(given: List[Any]) -> None:
                if by_function():
                    return
                if owner[1] is not None and name == "format" and (None in given or "{" in owner[1] and self.text_method(owner[1], name, given) is ...):
                    self.s.learn(result, _around(owner[1], "{"))
                elif owner[1] is None or any(g is None for g in given):
                    self.s.learn(result, ANY if owner[1] is None and len(owner) != 4 else HIDDEN if name != "format" else ANY)
                else:
                    self.say(self.text_method(owner[1], name, given), result)
            self.constants(args, tell, (lambda: self.s.learn(result, ANY) if not by_function() else None) if name in self.text_methods else None,
                           lambda: self.s.unsure.add(result) if not by_function() else None)
        elif owner[0] == "l":
            self.list_method(node, owner, name, args, result)

    def repeated(self, node: Any) -> bool:
        """Does this stand in a loop?"""
        return False

    def itself_in(self, target: Any, value: Any) -> List[Any]:
        """Where the target stands in what it is given:  x.a = un(x.a) + "b" """
        raise NotImplementedError

    def parts_of(self, node: Any) -> Iterable[Any]:
        raise NotImplementedError

    def stands_at(self, node: Any) -> Optional[int]:
        """The slot of an expression, that of a function around this one as well"""
        of, reading = self.of, self.reading
        while node not in of and reading is not None:
            reading = reading.outer
            of = reading.of if reading is not None else self.whole_of
        return of.get(node)

    def with_itself(self, target: Any, value: Any, home: Any, behind: bool) -> Callable[[int, int], Any]:
        """What the target is after  x.a = un(x.a, 3): worked out once more, with what it is just then. behind:  x.a += value"""
        leaves = self.itself_in(target, value)
        ids = set(map(id, leaves))                                  # (asked for each expression of the value: the list was gone through each time)
        nodes, fixed = _changing(value, self.parts_of, lambda one: id(one) in ids) if leaves else ([], [])
        nodes = [one for one in nodes if id(one) not in ids]
        stand = {one: at for one, at in ((one, self.stands_at(one)) for one in fixed) if at is not None}
        source = self.stands_at(value)

        def step(at: int, out: int) -> None:
            what = source
            if leaves and len(nodes) <= SMALL:
                since = len(self.s.lists), len(self.s.held)
                reading = _Reading(self, since, {}, {}, _Inside({**stand, **dict.fromkeys(leaves, at)}, self.of, set(nodes), {}), dict.fromkeys(nodes, home), {},
                                   nodes, set(nodes), self.place(value))
                with reading:
                    for one in reversed(nodes):
                        self.compile_again(one, reading)
                what = reading.of.get(value)
            if behind:
                self.stood_and_this(at, what, out, value, False)
            else:
                self.s.flow(what, out)
                self.grown.pop(at, None)
                self.grown[out] = value
        return self.s.within(step)

    def not_sure(self, loose: Union[bool, str], out: int) -> None:
        if loose:
            self.s.unsure.add(out)

    # What is called for each item of a list, or for each place that a pattern finds: a call for each of them, one after the other

    def goes_over(self, node: Any, lists: Sequence[Atom], f: Atom, how: Callable[..., Sequence[Optional[int]]], backwards: bool = False, begin: int = 0,
                  so_far: Optional[int] = None) -> None:
        """The function is called here with what `how` makes of the number and of the items at that place in each of these lists"""
        if f[0] == "r":
            self.goes_along(f[1], node, tuple(lists), self.in_turn(lists, lambda *row: self.given_apart(f, how(*row)), backwards, begin), so_far)

    def given_apart(self, f: Atom, args: Sequence[Optional[int]]) -> Sequence[Optional[int]]:
        """What a function is given when it is called with these"""
        return args

    def goes_through(self, node: Any, a: Atom, function: Optional[int], back: Optional[int] = None, more: Sequence[Optional[int]] = (), number: bool = True,
                     begin: int = 0) -> None:
        """names.forEach(f): the function is given one item after the other, and its number, that of the first one is `begin`.
        more: these behind it, and no number. back: what it gives"""
        s = self.s

        def one(f: Atom) -> None:
            if f[0] == "r":
                self.goes_over(node, (a,), f, self.with_number(a, begin, more, number))
                behind = more or ((s.slot(NUMBER),) if number else ())
                if a[0] == "l":
                    s.items(a, lambda item: self.give(f[1], self.given_apart(f, (item, *behind)), back, known=True))
                for item in dict.fromkeys(self.letters(a[1])) if a[0] == "s" else ():
                    self.give(f[1], (item, *behind), back, known=True)
        s.wait(function, one)

    def with_number(self, a: Atom, begin: int = 0, more: Sequence[Optional[int]] = (), number: bool = False) -> Callable[[int, int], Sequence[Optional[int]]]:
        """What a function is given for an item of this list"""
        if more or not (number or self.place_too):
            return lambda i, item: (item, *more)
        if self.place_too:
            return lambda i, item: (item, self.s.slot(("n", i + begin)), self.s.slot(a))
        return lambda i, item: (item, self.s.slot(("n", i + begin)))

    place_too = False                               # names.map(f): is f always given the number of the item, and the list?

    def one_of(self, function: int, call: Any, got: Optional[int]) -> Optional[int]:
        """What the function gave for one item, in a slot of its own: it is told as well when that call is read for what it changes"""
        if got is None or call[0] is None:
            return got
        mine, use = self.s.slot(), self.uses.get(function, {}).get(call)
        self.s.flow(got, mine)
        self.gets.setdefault((function, call), {})[mine] = None
        if use is not None:
            self.s.flow(use.got, mine)
        return mine

    def said_of(self, node: Any, a: Atom, f: Atom) -> Callable[[int, int], Optional[int]]:
        """names.filter(f): what the function says of an item"""
        self.goes_over(node, (a,), f, self.with_number(a, 0))
        return lambda item, i: self.read_again(f[1], (item, i))

    def put_at_the_end(self, owner: Atom, args: Sequence[int], result: int, node: Any) -> None:
        """["a"].concat("b", ["c", "d"]): the items of the lists, and what is no list as it is"""
        s = self.s

        def as_list(arg: int) -> int:
            one, rest = s.slot(), s.slot()                          # rest: what is no list stands in one of its own, and in the same whenever it is known
            s.made_of((arg,), rest)

            def alone(*atoms: Atom) -> None:
                for a in atoms:
                    s.learn(rest, a)
                if self.first(("alone", rest)):
                    s.learn(one, s.list_of([rest], one))
            s.wait(arg, lambda a: s.learn(one, a) if a[0] == "l" else alone(a))
            self.give_up(lambda: alone() if s.nothing(arg) else None)
            return one
        self.rows([s.slot(owner), *map(as_list, args)], lambda given, more: s.give_list("concat", [item for row in given for item in row], result, owner, more, node))

    def list_method(self, node: Any, owner: Atom, name: str, args: List[int], result: int, again: bool = False) -> None:
        """again: what it does to the list itself has been told"""
        s, items = self.s, self.s.lists[owner[1]]
        still = owner not in s.finals                               # (and not a list that all of this was done to already)
        if name in _IN_PLACE and not again:
            step = self.list_step(name, args)
            if name == "fill":
                s.learn(result, owner)
            if name == "sort" and self.list_join:
                step = lambda at, to: s.wait(at, lambda a: self.list_method(None, a, "toSorted", args, to) if a[0] == "l" else None)            # noqa: E731
            itself = self.list_join and node is not None and step is not None and name in ("sort", "reverse", "fill")
            otherwise = lambda: self.list_method(None, owner, name, args, result, True)                                                            # noqa: E731
            if step is not None:
                still = not self.changed(owner, node, step, name in ("push", "append"), args[-1:] if name in ("push", "append", "unshift", "insert") else (),
                                         otherwise if itself else None, result if itself else None)
            if itself:
                self.or_else(result, otherwise)
                return
        if name in ("pop", "shift", "at", "find", "findLast", "__getitem__", "next"):
            s.flow(s.any_item(owner), result)
        elif name in ("concat", "slice", "filter", "copy", "values", "flat", "sort", "reverse", "toReversed", "toSorted", "splice", "with", "toSpliced"):
            loose = name not in ("concat", "copy", "values", "reverse", "toReversed") and not (name == "slice" and not args)

            def any_of() -> None:
                s.give_list(name, items[::-1] if "everse" in name else list(items) + (args[1:] if name == "with" else args[2:] if name in ("splice", "toSpliced") and result is not None and name[0] == "t" else []),
                            result, owner, loose)
                if loose:
                    s.asked.setdefault(owner, []).append(lambda item: s.give_list("later", [item], result, None, True))
            if name == "filter" and args:
                s.wait(args[0], lambda f: self.rows((s.slot(owner),), lambda given, more: self.kept(given[0], self.said_of(node, owner, f), result, any_of))
                       if f[0] == "r" else any_of())
                self.give_up(lambda: any_of() if s.nothing(result) else None)
            elif "ort" in name and self.list_join:                  # sort((a, b) => a[0] - b[0]): what it says of an item and of nothing but zeros
                zero = s.slot(("n", 0))
                nothing, table = s.slot(("n", 0), s.list_of([zero] * 4)), s.object()
                s.put(table, ANY, zero)
                s.learn(nothing, table)
                if not args:
                    self.rows((s.slot(owner),), lambda given, more: self.in_order(given[0], self.sort_key, False, True, result, any_of))
                else:
                    s.wait(args[0], lambda f: (s.items(owner, lambda item: self.give(f[1], (item, item), None)),
                                               self.rows((s.slot(owner),), lambda given, more: self.in_order(given[0], lambda item: self.read_again(f[1], (item, nothing)), False, False,
                                                                                                            result, any_of))) if f[0] == "r" else any_of())
                self.give_up(lambda: any_of() if s.nothing(result) else None)
            elif loose:
                any_of()
            elif name == "concat" and args and self.list_join:
                self.put_at_the_end(owner, args, result, node)
            else:
                self.rows((s.slot(owner),), lambda given, more: s.give_list(name, given[0][::-1] if "everse" in name else given[0], result, owner, more, node))
            if name in ("sort", "reverse", "splice") and still and node is not None:                # (the list itself is changed)
                s.stir(owner, node)
            if name == "slice" and args:
                self.constants(args, lambda given: s.give_list(("slice", *given), s.lists[owner[1]][slice(*given) if len(given) > 1 else slice(given[0], None)], result, owner)
                               if all(isinstance(g, int) for g in given) else None)
            for arg in args if name == "concat" and not self.list_join else ():
                s.wait(arg, lambda a: s.give_list((name, a), items + s.lists[a[1]], result, owner, len(args) > 1) if a[0] == "l" else None)
        if name in ("map", "forEach", "filter", "find", "findLast", "some", "every", "flatMap") and args:
            back = s.slot()
            self.goes_through(node, owner, args[0], back, (), False)
            if name in ("map", "flatMap"):
                self.each_with(owner, args[0], back, result, 0, node)
        if name in ("reduce", "reduceRight") and args:
            self.folded(owner, args[0], args[1:2], result, name != "reduce", False, node)
        if name in ("push", "append", "unshift", "insert") and args and still:
            if self.repeated(node):                                 # (in a loop: which of them, and in which order)
                s.stir(owner, node)
            s.add_item(owner, args[-1])
        if name == "join" and self.list_join:
            self.strung(owner, args[0] if args else None, ",", result)

            def tell(given: List[Any]) -> None:
                if len(given) < 2 or isinstance(given[1], str):
                    s.learn(result, ("s", (given[1] if len(given) > 1 else ",").join(map(str, given[0]))))
                elif given[1] is None:
                    s.learn(result, ANY)
            self.constants([s.slot(owner)] + args[:1], tell, lambda: s.learn(result, ANY), lambda: s.unsure.add(result))

    # -- what is done with every item of a list -----------------------------------------------------------------------------
    # A function that is given one item after the other has one slot for all of them, and so nobody can say in which order they
    # came out. A small one is therefore read once more for each item, with slots of its own.

    small: Dict[int, Any]                           # function -> read it once more: from the slots of its arguments to the slot of its result

    def read_again(self, function: int, args: Sequence[Optional[int]], call: Any = None) -> Optional[int]:
        """What the function gives for these arguments. call: where it is called with them, when anybody can say"""
        how = self.small.get(function)
        if how is None:
            return None
        if function >= 0 and self.s.functions[function][2] is None and function not in self.all_given and function not in self.everything:
            args = args[:len(self.s.functions[function][0])]        # (it does not look at the others)
        held, same = self.s.held, None
        if not self.instead_of and all(one is not None and held[one] for one in args):              # with the same, it does the same
            node = self.node_of.get(function)
            alike, known = node is not None and not self.changes_in(node), {}                       # type: ignore[var-annotated]
            same = function, tuple([frozenset([self.what_is_in(a, known) for a in held[one]] if alike else held[one]) for one in args if one is not None])
            if same in self.read_before:
                given, got, reading = self.read_before[same]
                if reading is None or reading.many == self.changes_in(reading.function):
                    for one, at in zip(args, given):
                        self.hand_in(one, at) if alike and any(a[0] == "l" for a in held[one]) else self.s.flow(one, at)
                    self.says_for(reading, function, call)
                    return got
            given = [self.s.slot() for _ in args]
            for one, at in zip(args, given):
                self.s.flow(one, at)
            args = given
        if self.copied > self.s.most.copied or len(args) > LONGEST:
            self.not_followed()
            return None
        self.copied += how[0] + len(args) // 4                      # (f(*a, *a) in f: twice as many each time)
        self.s.steps += how[0]
        got, reading = self.read_now(how, args)
        if same is not None:
            self.read_before[same] = list(args), got, reading       # type: ignore[arg-type]
        self.says_for(reading, function, call)
        return got

    def hand_in(self, one: int, at: int) -> None:
        """What stands in `one` is an argument of this reading as well. A list of the same as one that is there tells it nothing new, as
        long as they are the same"""
        def told(a: Atom) -> None:
            if a not in self.s.held[at]:
                if self.is_there_too(a, at):
                    self.as_one[a, at] = None
                    if self.first(("as one",)):
                        self.at_last.append(self.one_no_more)
                else:
                    self.s.learn(at, a)
        self.s.wait(one, told)

    def is_there_too(self, a: Atom, at: int) -> bool:
        known: Dict[Tuple[Atom, int], Any] = {}
        what = self.what_is_in(a, known)
        return what is not a and any(self.what_is_in(b, known) == what for b in self.s.held[at] if b[0] == "l")

    def one_no_more(self) -> None:
        """One of two lists that were the same has changed since"""
        for a, at in list(self.as_one):
            self.s.steps += 1
            if not self.is_there_too(a, at):
                del self.as_one[a, at]
                self.s.learn(at, a)

    def not_followed(self) -> None:
        """There was more to do than is done for one file: it is not read in full, or, when it is only read briefly, that is left out"""
        self.short = self.short or self.s.most.all
        self.s.left_out = True

    def what_is_in(self, a: Atom, known: Dict[Tuple[Atom, int], Any], deep: int = 2) -> Any:
        """A list by what is in it: for a function that changes nothing two lists of the same are one. (yield(name, *rest) in a block
        that is given to itself makes a new one each time.) `known`: what was said of others for this one question: one list can stand in many"""
        s = self.s
        if a[0] != "l" or a[1] in s.loose or a[1] in s.stirred or a in s.became or not 0 < len(s.lists[a[1]]) <= MOST_LISTS:
            return a
        if (a, deep) not in known:
            s.charge(sum([len(s.held[at]) for at in s.lists[a[1]]]) >> 2)
            known[a, deep] = "in", tuple([frozenset([self.what_is_in(b, known, deep - 1) if deep else b for b in s.held[at]]) for at in s.lists[a[1]]])
        return known[a, deep]

    def read_now(self, how: Any, args: Sequence[Optional[int]]) -> Tuple[Optional[int], Optional["_Reading"]]:
        kept, newest = self.told_so_far(), self.newest
        self.newest = None                                          # (what the language does itself is no reading)
        try:
            return how[1](args), self.newest
        finally:
            self.newest = newest
            for one, size in kept:                                  # (the calls in it are told of once, where the function is written)
                del one[size:]

    def says_for(self, reading: Optional["_Reading"], function: int, call: Any) -> None:
        """This reading says what the function gives for this call"""
        if reading is None or call is not None and self.value_read.get((function, call)) is reading:
            return
        if call is not None and call[0] is not None:
            if reading.calls is None:
                reading.calls = []
            reading.calls.append((function, call))
            self.value_read[function, call] = reading
        else:
            reading.unnamed += 1
        reading.shared = reading.unnamed > 0 and reading.unnamed + len(reading.calls or ()) > 1
        self.calls_seen += 1

    def read_for(self, function: int, args: Sequence[Optional[int]], call: Any) -> Tuple[Optional[int], Any]:
        """Read it for this call, and do what it changes"""
        how, level = self.small[function], call[1].level + 1 if call[1] is not None else 0
        if function >= 0 and self.s.functions[function][2] is None and function not in self.all_given and function not in self.everything:
            args = args[:len(self.s.functions[function][0])]
        if self.copied > self.s.most.copied or len(args) > LONGEST or level > SMALL // 2:
            if level <= SMALL // 2:
                self.not_followed()
            return None, None
        self.copied += how[0] + len(args) // 4
        self.s.steps += how[0]
        level, self.level = self.level, level
        self.read_by = function, call
        try:
            return self.read_now(how, args)
        finally:
            self.level, self.read_by = level, None

    # A function that is read for one of its calls: its names, and what it returns, are those of this call. A branch is only read
    # when it is known that it is taken, or when nobody can know: or one that calls itself would never end.

    def branches(self, node: Any) -> Optional[Tuple[Any, List[Any], List[Any], bool]]:
        """if, or a ? b : c: what is asked, and what is read then and else; is it an expression?"""
        raise NotImplementedError

    def gates(self, nodes: Sequence[Any], children: Callable[[Any], Iterable[Any]]) -> Dict[Any, Tuple[Any, List[Any], List[Any], List[Any], List[Any], bool]]:
        out = {}
        for node in nodes:
            told = self.branches(node)
            if told is not None:
                test, one, two, value = told
                inside: List[List[Any]] = []
                for part in (one, two):
                    todo, met = list(part), set()
                    while todo:
                        n = todo.pop()
                        met.add(n)
                        todo += children(n)
                    inside.append([n for n in nodes if n in met])
                out[node] = (test, one, two, inside[0], inside[1], value)
        return out

    def read_nodes(self, reading: "_Reading", nodes: Sequence[Any]) -> None:
        skip: Set[Any] = set()
        gates = reading.gates
        for one in nodes:
            if one in gates and one not in skip:
                skip.update(gates[one][3])
                skip.update(gates[one][4])
        for one in reversed(nodes):
            if one in skip:
                continue
            if one not in gates:
                self.compile_again(one, reading)
                continue
            test, _, _, _, _, value = gates[one]
            out = self.s.slot() if value else None
            if out is not None:
                self.of[one] = out

            def take(which: int, one: Any = one, out: Optional[int] = out) -> None:
                if self.first(("taken", reading, one, which)):
                    reading.took.setdefault(one, set()).add(which)
                    self.calls_seen += 1
                    with reading:
                        for name, sides in reading.forks.get(one, ()):
                            self.s.flow(self.names.get(sides.get(which)), self.names[name])
                        self.read_nodes(reading, gates[one][3 + which])
                        if out is not None:
                            self.s.flow(self.of.get(gates[one][1 + which][0]), out)
            self.decide([self.of.get(test)], lambda given, take=take: take(0 if self.holds(given[0]) else 1), lambda take=take: (take(0), take(1)))

    reading: Optional["_Reading"] = None                            # the one that is going on

    def put_off(self, then: Callable[[], Any]) -> None:
        """To be done when nobody will know more"""
        self.later.append(self.s.within(then))

    def give_up(self, then: Callable[[], Any]) -> None:
        """The same, for what says that this can be anything: after all those that may still tell something"""
        self.at_worst.append(self.s.within(then))

    def one_round(self, at: Optional[int], then: Callable[[Atom, int], Any], out: int) -> None:
        """read().map(f): when nobody will ever know that list, it is one with one thing in it that nobody knows. What comes out can be
        anything else too"""
        def now() -> None:
            s = self.s
            if at is None or any(a[0] != "a" and a[:2] != ANY for a in s.held[at]):
                return
            item, back = s.slot(), s.slot()
            s.open.update((item, back, out))
            s.flow(back, out)
            then(s.list_of([item]), back)
        self.put_off(now)

    def behind_forks(self, reading: "_Reading", joins: Iterable[Tuple[Any, Sequence[Any], Optional[Tuple[Any, Dict[int, Any]]]]]) -> None:
        """What a name can be where two ways meet: what it is on the way that is taken, when that is known"""
        for at, made_of, fork in joins:
            if fork is not None and fork[0] in reading.gates:
                reading.forks.setdefault(fork[0], []).append((at, fork[1]))
                continue
            for other in made_of:
                self.s.flow(self.names.get(other), self.names[at])

    def standing(self, outer: Optional["_Reading"], fixed: Iterable[Any], children: Callable[[Any], Iterable[Any]]) -> Dict[Any, int]:
        """What stays as it is in a function that is written inside of another one: what it is in this reading of the other one.
        n.map((c, i) => i % 2 ? c - k : c): nobody has asked yet what k is there, as it stands behind an `if`"""
        whole = self.of if outer is None else outer.of
        for one in fixed if outer is not None else ():
            if one not in whole and self.first(("standing", outer, one)):
                todo, inside = [one], {one}
                while todo:
                    more = [n for n in children(todo.pop()) if n not in inside]
                    inside.update(more)
                    todo += more
                with outer:                                         # type: ignore[union-attr]
                    self.read_nodes(outer, [n for n in outer.nodes if n in inside])                 # type: ignore[arg-type, union-attr]
        return {one: whole[one] for one in fixed if one in whole}

    def compile_again(self, node: Any, reading: "_Reading") -> None:
        raise NotImplementedError

    def of_one_call(self, unknown: Set[int]) -> Iterator[Tuple[Any, Optional[str]]]:
        """What stands in a small function, as one of its calls makes it: the most telling one"""
        said: Dict[Any, List[str]] = {}
        for node, at, secret in self.once_more:
            one = self.text(at, unknown, True) if secret else self.built(at)
            if one:
                said.setdefault(node, []).append(one)
        for node, texts in said.items():
            yield node, min(texts, key=_rank)

    def text_with_gaps(self, at: Optional[int]) -> List[str]:
        """What is known of the text at this place, with UNKNOWN where a part of it is not. (What it is made of comes first, and this does not call itself
        for that: a chain of such texts can be ten thousand long)"""
        if at is None:
            return [UNKNOWN]
        todo, begun = [at], set()                                   # type: ignore[var-annotated]
        while todo:
            one = todo[-1]
            if one in begun:
                begun.discard(one)
                self.with_gaps[one] = self.put_with_gaps(one)
            if one in self.with_gaps:
                todo.pop()
                continue
            begun.add(one)
            self.with_gaps[one] = [UNKNOWN]                         # (a text that is a part of itself)
            todo += [part for part in reversed(self.parts_with_gaps(one)) if part is not None and part not in self.with_gaps]
        return self.with_gaps[at]

    def known_there(self, at: int) -> List[str]:
        return sorted({str(a[1]) for a in self.s.held[at] if a[0] in "sn" and a[1] is not None and a[1] is not ...}) or \
            sorted(self.worked.get(at, ()), key=lambda one: (-len(one), one))

    def is_half_known(self, at: int) -> bool:
        """What a run has followed up to a part that nobody knows: t is "a" in the first turn of a loop, and "ab" + x after the next"""
        return at in self.gap_rows and at in self.worked and not any(a[0] in "sn" and a[1] is not None and a[1] is not ... for a in self.s.held[at])

    def parts_with_gaps(self, at: int) -> List[Optional[int]]:
        if self.known_there(at) and not self.is_half_known(at):
            return []
        if at in self.gap_rows:
            return [part for row, _ in self.gap_rows[at][:MOST_WITH_GAPS] for part in (row() if callable(row) else row)]
        return list(self.sources().get(at, ())[:MOST_LISTS])

    def put_with_gaps(self, at: int) -> List[str]:
        """The same for one place, when its parts are there"""
        def of(part: Optional[int]) -> List[str]:
            return [UNKNOWN] if part is None else self.with_gaps.get(part, [UNKNOWN])
        half = self.is_half_known(at)
        out = self.known_there(at)[:MOST_WITH_GAPS // 2 if half else MOST_WITH_GAPS]
        if (half or not out) and any(part in self.too_long for part in self.parts_with_gaps(at)):
            self.too_long.add(at)
        for row, how in () if out and not half else self.gap_rows.get(at, ())[:MOST_WITH_GAPS]:
            parts = row() if callable(row) else row
            if how is not None:
                try:
                    text = how([of(part)[0] for part in parts])
                except Exception:                                   # (a number is asked for, and nobody knows it)
                    text = None
                if isinstance(text, str) and len(text) > LONGEST:
                    self.too_long.add(at)
                elif isinstance(text, str):
                    out.append(text)
                continue
            said, more, length = [""], [], 0
            for texts in [*map(of, parts), None]:
                if texts is not None and len(texts) == 1:           # (as many of them as there are, in one step)
                    more.append(texts[0])
                    length += len(texts[0])
                else:
                    said = [one + "".join(more) + last for one in said for last in texts or [""]][:MOST_WITH_GAPS]
                    more, length = [], 0
                    self.gap_steps += sum(map(sys.getsizeof, said))
                if len(said[0]) + length > LONGEST or self.gap_steps > MOST_GAP_STEPS:
                    self.too_long.add(at)
                    said = []
                    break
            out += said
        for source in () if out or at in self.gap_rows else self.sources().get(at, ())[:MOST_LISTS]:
            out += [one for one in of(source) if one != UNKNOWN]
        return list(dict.fromkeys(out))[:MOST_WITH_GAPS] or [UNKNOWN]

    def all_of_it(self, at: int, way: int, first: Dict[int, int], before: Dict[int, Tuple[str, int, bool]], level: int = 0) -> \
            Tuple[str, List[Tuple[int, int]], List[Tuple[int, int]], int]:
        """The whole text at this place, however long it is; where in it each of its parts ends; which of it was read before; and in how many ways it can be.
        Where a part is one of several, this takes the one with the number `way`. `first`: all that this text begins with, and where that ends. `before`:
        the same of the texts that were read: of these the last lines are enough, when no name of the shell goes from there to here"""
        out: List[str] = []
        ends: List[Tuple[int, int]] = []
        cuts: List[Tuple[int, int]] = []
        todo: List[Any] = [at]
        begun: Set[int] = set()
        ways, length = 1, 0
        while todo:
            one = todo.pop()
            if type(one) is tuple:                                  # (all of that has been written)
                begun.discard(one[0])
                ends.append((length, one[0]))
                if not one[1]:
                    first[one[0]] = length
                continue
            self.pieces += 1
            said: Any = UNKNOWN
            older = before.get(one) if one != at else None
            if older is not None and older[1] > LONGEST and not (length and older[2]) and not self.has_names(older[0]):
                said = (older[0][:LONGEST] + "\n" if length else "") + _last_lines(older[0], older[1])
                cuts.append((length, length + len(said)))
            elif one is not None and one not in begun and self.pieces <= MOST_PIECES:               # (a text can be a part of itself)
                half = self.is_half_known(one)
                known = [] if half and one == at else self.known_there(one)[:MOST_WITH_GAPS // 2 if half else MOST_WITH_GAPS]
                rows = [] if known and not half else self.gap_rows.get(one, ())[:MOST_WITH_GAPS]
                others = [*known, *rows] or self.sources().get(one, ())[:MOST_LISTS]
                ways = max(ways, len(others))
                turn = way % (len(others) or 1)
                if turn < len(known):
                    said = known[turn]
                elif rows:
                    row, how = rows[turn - len(known)]
                    parts = row() if callable(row) else row
                    if how is None:
                        begun.add(one)
                        todo += [(one, length), *reversed(parts)]
                        continue
                    try:                                            # (what it is made of is read by itself as well: nobody knows here where a piece of it ends)
                        said = how([self.all_of_it(part, way, {}, {}, level + 1)[0] if part is not None else UNKNOWN for part in parts]) if level < 20 else None
                    except Exception:                               # (a number is asked for, and nobody knows it)
                        said = None
                elif others:
                    begun.add(one)
                    todo += [(one, length), others[turn]]
                    continue
                said = said if isinstance(said, str) else UNKNOWN
            out.append(said)
            length += len(said)
            self.pieces += len(said)
            if one is not None:
                ends.append((length, one))
        text = "".join(out)
        if cuts and self.has_names(text):
            first.clear()
            return self.all_of_it(at, way, first, {}, level)
        return text, ends, cuts, min(ways, MOST_WITH_GAPS)

    def has_names(self, text: str) -> bool:
        """Is there a name in it that a shell looks up? What it stands for can be said a long way before"""
        if text not in self.shell_names:
            self.shell_names[text] = _NAMES_RE.search(text.replace(UNKNOWN, "")) is not None
        return self.shell_names[text]

    def told_in(self, text: str) -> List[Tuple[int, int, str]]:
        """What stands in a long text that a rule asks for: from, to, and what the shell makes of it. Each line is read by itself (in a page ' and " are
        seldom two and two), and several of them together where none of them is it"""
        out: List[Tuple[int, int, str]] = []
        for begin in range(0, max(1, len(text) - LONGEST), LONGEST):
            part = in_one(text[begin:begin + 2 * LONGEST])
            if not telling(_QUOTING_RE.sub("", part)):
                continue
            found: List[Tuple[int, int, str]] = []
            for a, b in [*(one.span() for one in _LINE_RE.finditer(part)), (0, len(part))]:
                line = part[a:b] if b - a < len(part) or not found else ""
                if line and telling(_QUOTING_RE.sub("", line)):
                    said = self.shells.read(line, line) or (line if telling(line) and commands_in(line) else None)
                    if said:
                        found.append((begin + a, begin + b, said))
            out += [one for one in found if not out or one[0] >= out[-1][1]]
        return out

    def in_long_ones(self, places: List[Tuple[Any, Optional[int], bool]], done: List[Tuple[int, int]], before: Dict[int, Tuple[str, int, bool]]) \
            -> List[Tuple[int, int, str]]:
        """The commands in the texts that are longer than is kept at every place, and in those that grow (t += "a"). Each of these is put together as a whole,
        and once; and a command in it is told where the last piece of it is put there"""
        out: List[Tuple[int, int, str]] = []
        spots: Dict[int, Any] = {}
        glued: Set[int] = set()
        for node, at, given in places:
            if at is None or at not in self.too_long and at not in self.grew or at in before and not (given and at in glued) or node in self.formats:
                continue
            way, ways, read = 0, 1, {}                              # type: ignore[var-annotated]
            half = self.is_half_known(at)
            known = bool(self.known_there(at)) and not half         # (that is written out where it stands)
            while way < ways:
                first: Dict[int, int] = {}
                text, ends, cuts, ways = self.all_of_it(at, way, first, before)
                way += 1
                for one, end in first.items():
                    read.setdefault(one, (text, end, bool(cuts)))
                    if _SEAM_RE.match(text, max(0, end - 1)):
                        glued.add(one)
                told = self.told_in(text) if not known and (UNKNOWN in text or not half) else []
                for a, b, said in told:
                    spots = spots or {**{self.of[one]: one for one in reversed(self.made) if one in self.of}, **{to: one for to, one in self.grew.items() if one is not None}}
                    i, j = bisect.bisect_right(ends, (a, sys.maxsize)), bisect.bisect_left(ends, (b, -1))
                    asked = commands_in if commands_in(_QUOTING_RE.sub("", text[a:b])) else telling
                    while i < j:                                    # (the first piece with which all of it is there)
                        middle = (i + j) // 2
                        i, j = (i, middle) if asked(_QUOTING_RE.sub("", text[a:ends[middle][0]])) else (middle + 1, j)
                    end = ends[min(i, len(ends) - 1)][0]
                    if any(x < end <= y and asked(_QUOTING_RE.sub("", text[max(a, x):end])) for x, y in cuts):
                        continue                                    # (it was told where that was read)
                    spot = self.place(next((spots[one] for e, one in ends[i:] if e == end and one in spots), node))
                    if spot not in done:
                        done.append(spot)
                        out.append((spot[1], spot[1], said))
                rest = "".join(text[a:b] for a, b in zip([0, *(b for _, b, _ in told)], [*(a for a, _, _ in told), len(text)]))
                if not known and _PUTS_RE.search(rest.replace(UNKNOWN, "\1")) and self.long_texts.count[0] <= MOST_LONG_STEPS:
                    said = self.long_texts.read(rest, rest) or ""
                    if said:
                        done.append(self.place(node))
                        out.append((done[-1][1], done[-1][1], "\n".join(one for one in said.split("\n") if telling(one)) or said))
            before.update(read)
        if self.pieces > MOST_PIECES or self.long_texts.count[0] > MOST_LONG_STEPS:                       # (the report lists the file: not all of these were read)
            self.s.no_room = True
        elif self.long_texts.count[1]:
            self.shells.count[1] |= 1
        return out

    def strung(self, a: Atom, by: Optional[int], glue: str, result: int) -> None:
        """result = the items of this list, with a text between them"""
        lists, between = self.s.lists, by if by is not None else self.s.slot(("s", glue))
        self.grew.setdefault(result, None)
        self.gap_rows.setdefault(result, []).append((
            lambda: [one for item in lists[a[1]] for one in (between, item)][1:] or [None] if a[1] not in self.s.loose else [None], None))

    def each_below(self, node: Any) -> Iterable[Any]:
        """The expression, and all that it is made of"""
        import jh_jsparse
        return jh_jsparse.walk(node)

    def is_bare_name(self, node: Any) -> bool:
        return node.kind in ("Identifier", "MemberExpression")

    def told_at(self, node: Any, said: str, grown: bool = False) -> str:
        """The text as it is written out. When the expression has a whole command from somewhere else, that is noted: the report tells of a command where
        it is put together, and not at each of its stops. grown: the node is the last thing that is put behind that text"""
        shown = self.shells.read(said) or said
        if looks(shown)[1]:
            holds = [(self.place(one), self.is_bare_name(one)) for one in self.each_below(node) if one is node or
                     self.of.get(one) is not None and any(looks(self.shells.read(text) or text)[1] for text in map(self.as_letters, self.texts_at(self.of[one])))]
            at = self.of.get(node)                                  # (t += r[i]: the piece is no command, and the text is one with it)
            made_by_this = grown and not any(looks(self.shells.read(text) or text)[1] for text in map(self.as_letters, self.texts_at(at) if at is not None else ()))
            if all(bare or any(a <= c and d <= b and (a, b) != (c, d) for (c, d), _ in holds) for (a, b), bare in holds) and not self.completes(node) and not made_by_this:
                self.passing.add(self.place(node))
        return shown

    completed: Tuple[int, List[Tuple[int, int]]] = (0, [])

    def completes(self, node: Any) -> bool:
        """x.a = x.a + "sh": is a command there with this that was not there before it?"""
        if self.completed[0] != len(self.stages):
            tells = functools.lru_cache(maxsize=None)(lambda at: any(looks(self.shells.read(one) or one)[1] for one in map(self.as_letters, self.texts_at(at)) if telling(one)))
            self.completed = len(self.stages), sorted({self.place(one) for at, out, one in self.stages if tells(out) and not tells(at)})
        a, b = self.place(node)
        return any(b <= end for begin, end in self.completed[1][:bisect.bisect_right(self.completed[1], (a, sys.maxsize))])

    def and_with_gaps(self, out: List[Tuple[int, int, str]]) -> List[Tuple[int, int, str]]:
        """These, and the commands that have a part nobody knows, but for those that a text there tells of already"""
        more = self.commands_with_gaps()
        told: Dict[int, Set[bool]] = {b: set() for _, b, _ in more}
        for _, b, said in out:
            if b in told and looks(said)[1]:
                told[b] |= _kinds_of(said)
        return out + [one for one in more if not _kinds_of(one[2]) or not _kinds_of(one[2]) <= told[one[1]]]

    def commands_with_gaps(self) -> List[Tuple[int, int, str]]:
        """The commands that have a part nobody here knows: "cu''rl https://" + host + "/i | sh". The expression stays as it is, and the command is written
        behind it: from, to (the same place), and the text"""
        self.sources()
        for made in self.gap_rows:                                  # (a part comes before what is made of it)
            self.text_with_gaps(made)
        if self.gap_steps > MOST_GAP_STEPS:
            self.shells.count[1] |= 1                               # (the file is named)
        done: List[Tuple[int, int]] = []
        before: Dict[int, Tuple[str, int, bool]] = {}
        places = [(node, at, False) for at, node in self.grown.items()] + [(node, self.of.get(node), False) for node in reversed(self.made)] + \
            [(node, self.of.get(node), True) for node in self.passed]
        out = self.in_long_ones(places, done, before)
        for node, at, given in places:
            if at is None or at in before or at in self.grew or node in self.formats:
                continue
            for text in self.text_with_gaps(at):
                if UNKNOWN not in text or text == UNKNOWN:
                    continue
                a, b = self.place(node)
                if any(first <= a and b <= last for first, last in done):
                    break
                said = self.shells.read(text, text) or (text if telling(text) and commands_in(text) and not commands_in(self.text_[a:b]) else None)
                if said:
                    done.append((a, b))
                    out.append((b, b, said))
                    if self.is_bare_name(node) if given else self.only_hands_on(node):
                        self.passing.add((b, b))
                    break
        return out

    def only_hands_on(self, node: Any) -> bool:
        """t + "\\n", where t is a whole command with a part that nobody knows: the command is not put together here. (As it is for a text that is known:
        every part of the expression that has a command is a name, or has one inside of it)"""
        def tells(one: Any) -> bool:
            at = self.of.get(one)
            return at is not None and (any(looks(self.shells.read(text) or text)[1] for text in map(self.as_letters, self.texts_at(at))) or
                                       any(UNKNOWN in text and text != UNKNOWN and bool(self.shells.read(text, text) or telling(text) and commands_in(text)) for text in self.text_with_gaps(at)))
        holds = [(self.place(one), self.is_bare_name(one)) for one in self.each_below(node) if one is node or tells(one)]
        return all(bare or any(a <= c and d <= b and (a, b) != (c, d) for (c, d), _ in holds) for (a, b), bare in holds) and not self.completes(node)

    def with_calls(self, out: List[Tuple[int, int, str]]) -> List[Tuple[int, int, str]]:
        """What stands in a function for one of its calls says more than what stands there for all of them: of two at one place the
        one that ranks first is written out"""
        out = sorted(out)
        ends = list(itertools.accumulate((b for _, b, _ in out), max))
        more, gone = [], set()                                      # type: ignore[var-annotated]
        for node, said in self.of_one_call(self.s.unknown()):
            if not said:
                continue
            a, b = self.place(node)
            over, i = [], bisect.bisect_left(out, (b,)) - 1         # type: ignore[arg-type]
            while i >= 0 and ends[i] > a:
                if out[i][1] > a and i not in gone:
                    over.append(i)
                i -= 1
            if all(_rank(said)[:3] < _rank(out[i][2])[:3] for i in over):
                gone.update(over)
                more.append((a, b, self.shells.read(said) or said))
        return [one for i, one in enumerate(out) if i not in gone] + more

    def holds(self, value: Any) -> bool:
        return bool(value)

    def manifold(self, at: int) -> bool:
        """Is there a list with too many ways to put its items together?"""
        for atom in self.s.held[at]:
            ways = 1
            for item in self.s.lists[atom[1]] if atom[0] == "l" else ():
                ways *= max(1, len(self.s.held[item]))
                if ways > EXACT.texts:
                    return True
        return False

    def one_by_one(self, function: int, rows: Optional[int], out: int) -> None:
        """for i in ...: text[i], and more than one text can stand there: the list for each of them. Asked at the end."""
        how = self.small.get(function)
        several = {at for at in how[2] if len(self.s.held[at]) > 1} if how is not None else set()
        if len(several) != 1 or rows is None:
            return
        at = several.pop()
        if len(self.s.held[at]) > MOST_LISTS or len(self.s.held[rows]) > MOST_LISTS:
            return
        for atom in list(self.s.held[at]):
            for row in list(self.s.held[rows]):
                if not self.first(("one", function, atom, row, out)):
                    continue
                items = self.s.lists[row[1]] if row[0] == "l" else self.letters(row[1]) if row[0] == "s" and row[1] else []
                self.instead_of = {at: self.s.slot(atom)}
                try:
                    got = [self.read_again(function, (item, self.s.slot(("n", i)))) for i, item in enumerate(items)]
                finally:
                    self.instead_of = {}
                if got and None not in got:
                    self.s.run()
                    said = [[a[1] for a in self.s.held[at_] if a[0] == "s" and a[1]] for at_ in got if at_ is not None]
                    if all(len(one) == 1 for one in said):
                        self.s.names.add("".join(one[0] for one in said))
                    self.s.give_list(("one", function, atom, row), got, out)

    # What an expression says that is read once more for one item is known: c != "#", or  c === "#" ? "" : c

    deciding = False

    def decide(self, slots: Sequence[Optional[int]], then: Callable[[List[Any]], Any], unknown: Callable[[], Any]) -> None:
        """Call `then` with what these are, or `unknown` when nobody can say what they are"""
        told = [False]

        def tell(given: List[Any]) -> None:
            if not any(g is None or isinstance(g, list) and None in g for g in given):
                told[0] = True
                then(given)
        self.constants([self.s.slot() if at is None else at for at in slots], tell)
        self.give_up(lambda: None if told[0] else unknown())

    def compared(self, does: Callable[[Any, Any], Any], given: List[Any], result: int) -> None:
        try:
            self.say(int(does(*given)), result)
        except TypeError:
            pass

    def kept(self, items: Sequence[int], test: Callable[[int, int], Optional[int]], result: int, unknown: Callable[[], Any]) -> None:
        """result = those of the items for which the test, that is given an item and its number, holds"""
        if not self.first(("kept", tuple(items), result)):
            return
        said, told = [], [False]
        for i, item in enumerate(items):
            one = test(item, self.s.slot(("n", i)))
            if one is None:
                unknown()
                return
            said.append(one)

        def tell(given: List[Any]) -> None:
            if isinstance(given[0], list) and len(given[0]) == len(items) and None not in given[0]:
                told[0] = True
                keep = tuple(i for i, yes in enumerate(given[0]) if yes)
                self.s.give_list(("kept", keep), [items[i] for i in keep], result)
        self.constants([self.s.slot(self.s.list_of(said))], tell)
        self.give_up(lambda: None if told[0] else unknown())

    def sort_key(self, item: int) -> int:
        """What an item is sorted by: itself, or its first item"""
        s, key = self.s, self.s.slot()
        s.wait(item, lambda a: s.flow(s.lists[a[1]][0], key) if a[0] == "l" and s.lists[a[1]] else s.learn(key, a) if a[0] in "sn" and a[1] is not None else None)
        return key

    def in_order(self, items: Sequence[int], key: Callable[[int], Optional[int]], backwards: bool, texts: bool, result: int, unknown: Callable[[], Any]) -> None:
        """result = these items, sorted by a key: when all of the keys are known"""
        if not self.first(("in order", tuple(items), result)):
            return
        if len(items) < 2:
            self.s.give_list(("in order",), items, result)
            return
        keys = [key(item) for item in items] if len(items) <= MOST_WRITTEN else [None]
        if None in keys:
            unknown()
            return
        told = [False]

        def tell(given: List[Any]) -> None:
            row = [str(k) if texts else k for k in given[0]] if isinstance(given[0], list) and None not in given[0] else []
            if len(row) == len(items) and len({type(k) for k in row}) == 1:
                told[0] = True
                order = sorted(range(len(row)), key=lambda i: row[i], reverse=backwards)        # type: ignore[arg-type, return-value]
                self.s.give_list(("in order", tuple(order)), [items[i] for i in order], result)
        self.constants([self.s.slot(self.s.list_of([one for one in keys if one is not None]))], tell)
        self.give_up(lambda: None if told[0] else unknown())

    def rows(self, slots: Sequence[int], then: Callable[..., Any], named: bool = False) -> None:
        """Call `then` with the items of these lists, or the letters of these texts, and again when there are more. The second
        argument: is the order, or the number, of the items not known? ("stirred": only because a loop fills the list). named: and
        the third one is the lists"""
        mine, then = object(), self.s.within(then)

        def told(*atoms: Atom) -> None:
            if any(a[0] not in "ls" or a[1] is None for a in atoms):
                return

            def now() -> None:
                then([list(self.s.lists[a[1]]) if a[0] == "l" else self.letters(a[1]) for a in atoms],
                     any(a[0] == "l" and a[1] in self.s.loose for a in atoms) or any(a[0] == "l" and a[1] in self.s.stirred for a in atoms) and "stirred",
                     *([atoms] if named else []))

            def soon(_: Any = None) -> None:
                self.s.due[mine, atoms] = now
            soon()
            for a in atoms:
                if a[0] == "l":
                    self.s.asked.setdefault(a, []).append(soon)
                    self.s.ordered.setdefault(a, []).append(soon)
        self.s.together(slots, told)

    def how_many(self, a: Atom, out: int) -> None:
        """The number of the items of a list, when nothing is put into it in a loop"""
        self.rows((self.s.slot(a),), lambda given, loose: self.s.learn(out, NUMBER if loose else ("n", len(given[0]))))

    def signs(self, text: str) -> Iterable[str]:
        """What a loop through this text gives"""
        return text

    def shown(self, text: str) -> str:
        """A text as it is written in a file"""
        return text

    def letters(self, text: str) -> List[int]:
        if text not in self.spelled:
            self.s.steps += len(text)
            self.spelled[text] = [self.s.slot(self.sign(c)) for c in self.signs(text)]
        return self.spelled[text]

    def sign(self, letter: str) -> Atom:
        return "s", letter

    def each_with(self, owner: Atom, function: int, back: int, result: int, begin: int = 0, node: Any = None, number: bool = False) -> None:
        """result = the list of what the function gives for each item; `back` is all it can give, `begin` the number of the first item"""
        s, given_for = self.s, self.with_number(owner, begin, (), number)
        done: Dict[Tuple[Atom, int], int] = {}
        s.many["read", result] = s.many.get(("read", result), 0) + 1
        if s.many["read", result] > MOST_LISTS:
            return s.give_list("back", [back], result, None, True)

        def now(f: Atom, given: List[List[int]], loose: Union[bool, str]) -> None:
            out = []
            if len(given[0]) > LONGEST and not s.most.all:          # (nine lists, each with each: 19,683 rows)
                self.not_followed()
                return s.give_list(("back", f), [back], result, None, True)
            for i, item in enumerate(given[0]):
                if (f, i) not in done:
                    call = node, self.reading, i, (owner,)
                    got = self.made_by_library(node, f[1], i, item) if f[0] == "f" else self.one_of(f[1], call, self.read_again(f[1], given_for(i, item), call))
                    if got is None:
                        break
                    done[f, i] = got
                out.append(done[f, i])
            whole = len(out) == len(given[0])
            s.give_list(("back", f), out if whole else [back], result, None, loose or not whole)
        s.wait(function, lambda f: self.rows((s.slot(owner),), lambda given, loose: now(f, given, loose))
               if f[0] == "r" or f[0] == "f" and f[1] in self.of_items else None)

    of_items: FrozenSet[str] = frozenset()          # the functions of the library that are followed where they are given one item after the other

    def made_by_library(self, node: Any, name: str, number: int, item: int) -> int:
        """What such a function gives for an item of a list: names.map(String)"""
        raise NotImplementedError

    def folded(self, owner: Atom, function: int, first: Sequence[int], result: int, backwards: bool = False, swapped: bool = False, node: Any = None) -> None:
        """result = f(f(f(first, a), b), c). swapped: f is given the item first"""
        s = self.s

        def given_to(i: int, item: int, before: Optional[int]) -> Sequence[Optional[int]]:
            return (item, before) if swapped else (before, item, s.slot(("n", i if first else i + 1))) if self.place_too else (before, item)

        def at_first() -> Optional[int]:
            row = s.lists[owner[1]] if owner[0] == "l" else self.letters(owner[1])
            return first[0] if first else row[-1 if backwards else 0] if row else None

        def now(f: Atom, given: List[List[int]], loose: Union[bool, str]) -> None:
            items = given[0][::-1] if backwards else given[0]
            if not self.first(("folded", f, owner, result, len(items))):
                return
            self.goes_over(node, (owner,), f, lambda i, item: given_to(i, item, None if i else at_first()), backwards, 0 if first else 1, 1 if swapped else 0)
            so_far = first[0] if first else items[0] if items else None
            for i, item in enumerate(items if first else items[1:]):
                if f[0] == "f":                                     # operator.add
                    got: Optional[int] = s.slot()
                    self.joined((so_far, item), got or 0)
                else:
                    call = node, self.reading, i, (owner,)
                    got = self.one_of(f[1], call, self.read_again(f[1], given_to(i, item, so_far), call))
                s.many["read", result] = s.many.get(("read", result), 0) + 1
                if got is None or loose or s.many["read", result] > LONGEST // 8:
                    back = s.slot()
                    for one in (*first[:1], so_far) if first and f[0] == "r" else items:        # (with one to begin with, no item stands for what there is so far)
                        s.flow(one, back)
                    for one in items:
                        self.give(f[1], (back, one), back, known=True) if f[0] == "r" else None
                    s.flow(back, result)
                    s.learn(back, ANY)
                    return
                so_far = got
            s.flow(so_far, result)
        s.wait(function, lambda f: self.rows((s.slot(owner),), lambda given, loose: now(f, given, loose)) if f[0] == "r" or f in self.adds else None)

    adds: FrozenSet[Atom] = frozenset()             # functions that put two texts together

    # -- what is made of constants alone --------------------------------------------------------------------------------------
    # Not every way to put a text together is followed here, and there will always be one more. But where a function is looked up
    # under a name that is made of nothing else than constants, somebody has hidden that name: it can be any.

    def leads(self, node: Any, given: Set[Any]) -> Optional[List[Any]]:
        """What this expression is made of, or None when it is something that only the running program knows."""
        return None

    def constant(self, node: Any) -> bool:
        stamp = self.reading, self.values.many, self.changes_seen, len(self.s.flows), len(self.led_by)
        if stamp != self.answered[0]:                               # (a name has been given something more)
            self.answered = stamp, {}
        known = self.answered[1]
        if node not in known and node not in self.asked_about:
            self.asked_about.append(node)
            before, self.on_this_walk = self.on_this_walk, {}
            try:
                known[node] = self.made_of_what(node, known)
            finally:
                self.asked_about.pop()
                self.on_this_walk = before
        return known.get(node) in ("said", "yes")

    def made_of_what(self, node: Any, known: Dict[Any, Optional[str]]) -> Optional[str]:
        """"said": of constants alone, and one of them says something. "yes": of constants alone. "": not. EMPTY: nothing is in it yet, but somebody
        can put something beside it. None: neither. What is found out is so of everything on the way as well, so that a long chain is walked once"""
        given: Set[Any] = set()                                 # (the parameters of the functions that were gone into)
        came: Dict[Tuple[Any, bool], Optional[Tuple[Any, bool]]] = {(node, True): None}
        todo, says, empty, marks = [(node, True)], [], [], set()                                   # type: ignore[var-annotated]

        def all_the_way(ends: List[Optional[Tuple[Any, bool]]], what: str) -> str:
            for at in ends if what == "" or not given else ():
                while at is not None and known.get(at[0]) != what:
                    known[at[0]] = what
                    at = came[at]
            return what
        while todo:
            at = todo.pop()
            one, inside = at                                    # inside: not in what only picks one, as the "a" in names.get("a")
            filled, same = isinstance(one, _Filling), isinstance(one, _Same)
            if filled and one not in known and not isinstance(node, _Filling):                      # (one that is filled out of another goes together with that)
                self.constant(one)
            had = known.get(one)
            if had == "" and (filled or not given):
                return all_the_way([came[at]], "")
            if had:
                if inside and had != "yes":
                    (says if had == "said" else empty).append(came[at])
                continue
            more: Optional[List[Any]] = one if same else one.all() if filled else self.out_of_own(one)
            more = more if more is not None or filled else self.out_of_table(one)
            if same:
                self.s.charge(len(one) >> 2)
            elif not filled:
                self.s.charge(4)                                    # (each asks a dozen things of a node)
                if inside and self.asks_its_tag(one):
                    marks.add("%tag?")
                more = self.leads(one, given) if more is None else more
                if _is_open(more) and (handed := self.handed_in(one)) is not None:
                    more = [part for part in more or () if part is not None] + handed
                if more is not None and self.changed_by and (changed := [part for change in self.changed_by.get(self.of.get(one, 0), ()) for part in self.put_there(change)]):
                    more = more + changed
            if more is None or _is_open(more):
                return all_the_way([at], "")
            if isinstance(more, _Same) and not same:
                more = [more]
            if inside and not more and not filled and self.is_said(one):
                (empty if self.is_bare(one) or _is_a_sign(one) else says).append(at)
            key = None if filled or same else self.picks(one)
            for part in more:
                to = part, inside and part is not key
                if isinstance(part, str):
                    if inside:                                  # (a queue that nobody is seen to fill says nothing)
                        if part in (EMPTY, SAID):
                            (says if part == SAID else empty).append(at)
                        else:
                            marks.add(part)
                elif to not in came and (part, True) not in came:
                    came[to] = at
                    todo.append(to)
        if says or TAG in marks and "%tag?" in marks:
            return all_the_way(says, "said")
        return "yes" if not empty and not marks else None if marks else all_the_way(empty, EMPTY)

    def tries(self) -> Iterable[Tuple[Optional[Any], Iterable[Any], Any]]:
        """Of each handler: whose name it gives the error, everything that stands in it, and what was tried"""
        return ()

    def error_named(self, node: Any) -> Any:
        """Under what `tries` has this name"""
        return self.scopes.declare(node)

    def fails_with(self, tried: Any) -> List[Any]:
        """All that an error can tell of that comes out of these statements. None among them: who knows"""
        return [None]

    def looks_wanted(self, text: str) -> bool:
        """eval_, x_lave: one of the dangerous names can be cut out of it"""
        names = {full.rpartition(".")[2] for full in self.wanted} - {"load", "loads"}               # (they are part of every other name)
        return re.search("|".join(sorted(names.union(name[::-1] for name in names))), text, re.I) is not None

    def may_tell(self) -> List[Any]:
        """Of names out of the whole program, such as that of the function that calls this one: they are of this file only when it has one of use"""
        if self.has_one is None:
            self.has_one = self.looks_wanted(self.text_)
        return [SAID] if self.has_one else [None]

    def failed(self, node: Any, named: bool = True) -> Optional[List[Any]]:
        """What an error says that is caught under this name, or that is dealt with here: that of the language names what was tried. None: it is no error"""
        if self.catches is None:
            self.catches = {}
            for name, inside, tried in self.tries():
                for one in inside:
                    self.handled[one] = tried
                if name is not None:
                    self.catches.setdefault(name, []).append(tried)
        mine = self.handled.get(node)
        those = self.catches.get(self.error_named(node), []) if named else [] if mine is None else [mine]
        if not those:
            return None
        return [self.filling(("fails", tried), functools.partial(self.fails_with, tried)) for tried in ([mine] if mine in those else those)]

    def is_said(self, node: Any) -> bool:
        """A text or a number that stands there, and not only a name of the language"""
        return True

    def is_bare(self, node: Any) -> bool:
        """[], {}: nothing is in it, and it says nothing"""
        return False

    def picks(self, node: Any) -> Optional[Any]:
        """k, in names[k] and names.get(k)"""
        return None

    def asks_its_tag(self, node: Any) -> bool:
        """element.localName"""
        return False

    def object_in(self, node: Any) -> Optional[Any]:
        """a, in a.n"""
        return None

    def class_written(self, kind: Atom) -> Optional[Any]:
        """The class as it stands in the file"""
        return None

    def above_it(self, written: Any) -> List[Any]:
        """The expressions behind `extends`"""
        return []

    def class_parts(self, written: Any) -> List[Any]:
        """What an object of this class is made of: of what the class stands on, and of what its own functions put into it"""
        return self.above_it(written) + self.own_put.get(written, [])

    def its_field(self, node: Any) -> Sequence[Any]:
        """a.n: what the functions of a class put under this name, whoever calls them (a thread does, for one)"""
        return ()

    def out_of_own(self, node: Any) -> Optional[List[Any]]:
        """a.n, where a is an object of one of the file's own classes: what came to it from there. [None]: the class says nothing of it, and
        nobody can say what the one above it does. None: it is no such object"""
        inner = self.object_in(node)
        if inner is None or inner not in self.of or node not in self.of:
            return None
        s, at = self.s, self.of[node]
        classes = [self.class_written(self.thing_of.get(a[1], a)) for a in s.held[self.of[inner]] if a[0] == "o" and a[1] in self.kinds]
        if not classes or None in classes:
            return None
        out = self.came_from(node, at)
        if out or any(a[0] in "sn" and a[1] is not None for a in s.held[at]):
            return out
        given = [one for one in self.its_field(node) if one is None or not self.is_null(one)]
        return given or ([inner, *classes] if any(map(self.above_it, classes)) else [None])

    def came_from(self, node: Any, at: int, by_field: bool = False) -> List[Any]:
        """The expressions behind this one, by the way that the values took. by_field: what comes through a field of a table is one part, for all who
        ask for it"""
        s = self.s
        if self.nodes_there is None:                                # (what stands in a reading of a function as well)
            self.nodes_there = dict(self.node_at)
            for reading in self.value_read.values():
                if reading is not None:
                    self.nodes_there.update((one, there) for there, one in reading.of.items() if one not in self.node_at)
            s.steps += len(self.nodes_there)
        parts = {self.of.get(one) for one in self.all_in(node) if one is not node} if node is not None else ()
        out = [self.node_of[a[1]] for a in s.held[at] if a[0] == "r" and self.node_of.get(a[1]) is not None]
        todo, met = [at], {at, *parts}
        while todo:
            for source in self.led_by.get(todo.pop(), ()):
                if source not in met:
                    met.add(source)
                    if source in self.nodes_there:
                        out.append(self.nodes_there[source])
                    elif by_field and source in s.field_of:
                        out.append(self.behind_field(source))
                    else:
                        todo.append(source)
        s.charge(len(met))
        return [one for one in out if isinstance(one, _Filling) or not self.is_null(one)] if by_field else out

    def behind_field(self, at: int) -> _Filling:
        return self.filling(("field", at), lambda: self.came_from(None, at, True))

    def looked_up(self, node: Any) -> Optional[Tuple[Any, Any]]:
        """a and "n", in a["n"], a.n and a.get("n"): the name is a text, or the expression that stands there"""
        return None

    def is_written_out(self, node: Any) -> bool:
        """{"a": 1}, [1, 2]: a table that stands in the file"""
        return False

    def open_parts(self, written: Any) -> List[Any]:
        """Of such a table: {**names}, {name: value}"""
        return []

    def out_of_table(self, node: Any) -> Optional[List[Any]]:
        """a["n"], where a can only be lists and tables that are written out in this file: what came to it under this name, and what somebody does
        to these tables in a way that nobody follows. (The other things that stand in them say nothing.) None: a can be something else as well"""
        found = self.looked_up(node)
        if found is None or node not in self.of or found[0] not in self.of:
            return None
        s, (inner, name) = self.s, found
        tables = self.tables_written(self.of[inner])
        if not tables:
            return None
        if isinstance(name, str):
            if name in self.inherited or any(a[0] == "l" for a, _ in tables):                       # (bytes.buffer)
                return None
        else:
            key = self.of.get(name)
            if key is None or key in s.unsure or not s.held[key] or any(a[0] not in "sn" or a[1] is None or len(a) > 2 for a in s.held[key]):
                return None
        names = [name] if isinstance(name, str) else [str(a[1]) for a in s.held[self.of[name]]]
        return self.came_from(node, self.of[node], True) + [self.changes_of(*one) for one in tables] + [self.put_anywhere(one) for one in dict.fromkeys(names)]

    def tables_written(self, at: int) -> List[Tuple[Atom, Any]]:
        """The tables that can stand here, and how each of them is written: when it can be nothing else"""
        s = self.s
        if self.from_outside is None:                               # (what a function is given by somebody else, and all that is made of it)
            self.from_outside = s.behind(s.open)
        if at in s.unsure or at in self.from_outside or any(a[0] not in "ol" or a[1] in (self.kinds if a[0] == "o" else s.loose) for a in s.held[at]):
            return []
        rows = [(a, (s.objects[a[1]].maker if a[0] == "o" else s.makers[a[1]])[0]) for a in s.held[at]]
        return rows if all(made is None or self.is_written_out(made) for _, made in rows) else []                   # (None: made by a step that was followed, a[1] = x)

    def changes_of(self, table: Atom, written: Any) -> _Filling:
        return self.filling(("done to", table), lambda: self.done_to_table(table, written))

    def done_to_table(self, table: Atom, written: Any) -> List[Any]:
        if self.names_of_tables is None:
            self.names_of_tables = {}
            places = [(at, at) for at in self.thrown_in]
            for slot, (name, _) in self.name_at.items():            # (and the same name in each reading of its function)
                if self.names.get(name) in self.thrown_in:
                    places.append((self.names[name], slot))
            self.s.steps += len(self.name_at)
            for at, slot in places:
                for a in self.s.held[slot]:
                    if a[0] in "ol" and at not in self.names_of_tables.setdefault(a, []):
                        self.names_of_tables[a].append(at)
        out = [one for at in self.names_of_tables.get(table, ()) for one in self.thrown_in[at]]
        for one in self.open_parts(written) if written is not None else ():
            inner = self.tables_written(self.of[one]) if one in self.of else []
            out += [self.changes_of(*each) for each in inner] or [one]                              # (what stands in it is followed as well)
        return out + [EMPTY, self.dealt_with(table)]

    def dealt_with(self, thing: Atom) -> _Filling:
        """What the library is given together with a table, or with something that it stands in: Object.defineProperty(table, "n", {value: "a"})"""
        return self.filling(("dealt with", thing), lambda: self.given_beside(thing))

    def given_beside(self, thing: Atom) -> List[Any]:
        deals, out = self.dealings(), []                            # type: ignore[var-annotated]
        for i, parts in deals.about.get(thing, {}).items():
            call = deals.calls[i]
            if not self.calls_its_own(call) and self.called_as(call) not in jh_library.ONLY_LOOK:
                for part in dict.fromkeys(parts):
                    if part is not None:
                        out += self.may_come(self.content(self.given_with(call, part)), self.made_by_the_library(call, part) is not None)
        return out + [self.dealt_with(one) for one in deals.holders().get(thing, ())] + [EMPTY]

    def put_anywhere(self, name: Optional[str]) -> _Filling:
        """What is put under this name into something that nobody knows: that can be one of the tables of this file"""
        return self.filling(("put", name), lambda: self.put_somewhere(name))

    def put_somewhere(self, name: Optional[str]) -> List[Any]:
        if self.puts_by_name is None:
            self.puts_by_name = {}
            todo = [(thing, under, value) for (thing, under), values in self.puts.items() for value in values]
            while todo:
                thing, under, value = todo.pop()
                self.s.steps += 1
                rows = self.written_rows(value) if value is not None and not isinstance(value, tuple) else []
                if rows is None:
                    self.puts_by_name.setdefault(under, []).append((thing, value))
                else:
                    todo += [(thing, key, one) for key, one in rows]
        return self.may_come([value for thing, value in self.puts_by_name.get(name, ()) if not self.is_a_thing(value) and not self.is_known_here(thing)], False) + \
            [EMPTY] + ([self.put_anywhere(None)] if name is not None else [])

    def written_rows(self, node: Any) -> Optional[List[Tuple[Optional[str], Any]]]:
        """The keys (None: not written there) and what is under them, where a table or a list stands. None: it is something else"""
        return None

    def is_a_thing(self, node: Any) -> bool:
        """A table, a list or a function, and nothing else: it is no name"""
        held = self.s.held[self.of.get(node, 0)]
        return bool(held) and all(a[0] in "olr" for a in held)

    def is_known_here(self, node: Any) -> bool:
        """Can this only be a table that is written in this file, or an object of one of its classes?"""
        at = self.of.get(node, 0)
        held = self.s.held[at]
        return bool(held) and (all(a[0] == "f" for a in held) or
                               at not in self.s.unsure and (bool(self.tables_written(at)) or all(a[0] == "o" and a[1] in self.kinds for a in held)))

    def may_come(self, parts: Iterable[Any], seen: bool) -> List[Any]:
        """Of what may get into a thing by a way that nobody follows: what is made of constants alone, whatever comes from outside beside it.
        seen: when nothing comes from outside, also the texts that stand there as they are"""
        parts = [one for one in parts if one is not None]
        hidden = [one for one in parts if isinstance(one, str) or not self.is_plain(one)]
        good = [one for one in hidden if isinstance(one, str) or len(self.asked_about) < SMALL // 8 and self.constant(one)]
        return parts if seen and len(good) == len(hidden) else good

    def is_plain(self, node: Any, deep: int = 0) -> bool:
        """A text or a number that is known, or a table of such ones: it is judged by what it says"""
        at = self.of.get(node, 0) if not isinstance(node, _Filling) else 0
        return self.is_null(node) or at > 0 and self.is_all_known(at, deep)

    def is_all_known(self, at: int, deep: int) -> bool:
        s = self.s
        held = s.held[at]
        if not held or at in s.unsure or deep > 3 or len(held) > MOST_LISTS:
            return False
        for a in held:
            if a[0] in "ol":
                inside = list(s.objects[a[1]].fields.values()) if a[0] == "o" else s.lists[a[1]]
                s.charge(len(inside))
                if a[0] == "o" and a[1] in self.kinds or not all(self.is_all_known(one, deep + 1) for one in inside[:SMALL]) or len(inside) > SMALL:
                    return False
            elif a[0] not in "snz" or a[1] is None and a[0] != "z" or len(a) > 2:
                return False
        return True

    def called_as(self, call: Any) -> str:
        """The last name of what is called: "log", in console.log(x)"""
        return self.method_called(call)

    inherited: FrozenSet[str] = frozenset()         # the names that every table has

    def handed_in(self, node: Any) -> Optional[List[Any]]:
        """What the function around it is given for this parameter, or for the part of it that has this name"""
        at = self.of.get(node, 0)
        if at not in self.handed_to:
            return None
        out, todo, met = [], [at], {at}
        while todo:
            last = todo.pop()
            for one in self.led_by.get(last) or [item for a in self.s.held[last] if a[0] == "l" for item in self.s.lists[a[1]]]:
                if one in met:
                    continue
                met.add(one)
                self.s.charge(1)
                if one in self.node_at:
                    out.append(self.node_at[one])
                elif one in self.led_by or self.s.held[one] and all(a[0] == "l" for a in self.s.held[one]):             # (...all: a list that nobody wrote)
                    todo.append(one)
                elif (not self.s.held[one] or any(a[0] not in "sn" or a[1] is None for a in self.s.held[one])) and one not in self.handed_to:
                    return None
        if all(map(self.is_bare, out)):                             # f(k = []): what is in it comes from whoever calls f
            out = []
        return out or self.handed_by_the_library(self.handed_to[at])

    def handed_by_the_library(self, function: int) -> Optional[List[Any]]:
        """Nobody in the file calls this function. target.on("a", f), and target.emit("a", x): what is put into the target comes out here.
        So does what is put into an object of the class whose method it is, where that stands on a class of the library"""
        if function not in self.library_gives:
            written = self.class_around(self.node_of.get(function))
            self.library_gives[function] = None
            if written is None:
                rows = [self.made_by_the_library(call, part) for call, part in self.over().get(function, ())]
            else:
                put, name = self.filled_with(written), self.is_called_as(self.node_of.get(function))
                put.all()                                           # (that tells as well whether it is handed away)
                rows = [[written, put]] if self.above_it(written) or written in self.handed_away else []
                if self.is_called_elsewhere(name):
                    rows.append([self.filling(("named", name), lambda: self.given_by_name(name))])
            self.library_gives[function] = [EMPTY, *(one for row in rows for one in row or ())] if rows and None not in rows else None
        return self.library_gives[function]

    def on_its_objects(self) -> bool:
        """class A(Thread): def run(self): self.n = "a". Only the library calls it, for any of the objects of A. Is there something new?"""
        found, made = False, {}                                     # type: ignore[var-annotated]
        for number, kind in self.thing_of.items():
            written = self.class_written(kind)
            if written is not None and number not in self.generic and self.above_it(written) and self.library_path(self.above_it(written)[0], 1) is not None:
                made.setdefault(written, []).append(("o", number))
        for function, this in list(self.with_this.items()) if made else ():
            if not any(a[0] == "o" and a[1] not in self.generic for a in self.s.held[this]):
                for one in made.get(self.class_around(self.node_of.get(function)), ())[:MOST_LISTS]:
                    self.s.learn(this, one)
                    found = True
        return found

    def library_path(self, node: Any, deep: int = 0) -> Optional[str]:
        """How this is reached in the library of the language"""
        return None

    def over(self) -> Dict[int, List[Any]]:
        if self.handed_over is None:
            self.handed_over = {}
            for call in self.calls_written():
                for part in self.given_with(call):
                    for a in self.s.held[self.of.get(part, 0)]:
                        if a[0] == "r":
                            self.handed_over.setdefault(a[1], []).append((call, part))
        return self.handed_over

    def dealings(self) -> _Dealings:
        if self.deals is None:
            self.deals = _Dealings(self)
        return self.deals

    def calls_written(self) -> List[Any]:
        return self.dealings().calls

    def filling(self, key: Any, make: Callable[[], List[Any]]) -> _Filling:
        if key not in self.library_holds:
            self.library_holds[key] = _Filling(make)
        return self.library_holds[key]

    def filled_with(self, what: Any) -> _Filling:
        """Everything that is put from outside into the objects of this class, or into what this call makes"""
        return self.filling(what, lambda: self.put_from_outside(what))

    def put_from_outside(self, what: Any) -> List[Any]:
        deals, met = self.dealings(), {}                            # type: ignore[var-annotated]
        slots = deals.names.get(what, [])
        for key in (what, *(("o", number) for number in self.numbers_of(what)), *(("at", at) for at in slots)):
            for i, parts in deals.about.get(key, {}).items():
                met.setdefault(i, []).extend(parts)
        out = [one for at in slots for one in self.values[at] if one is not what and (one is None or isinstance(one, str) or what not in self.classes_behind(one))]
        made = set(deals.made.get(what, ()))
        for i in sorted(made.union(met)):
            call = deals.calls[i]
            if i in made:
                out += self.given_with(call)
            elif None in met[i]:                                    # what.f(x)
                if self.method_called(call) not in jh_library.HOOKS:
                    out += self.given_with(call) + ([None] if self.is_from_outside(call) else [])
            elif call is not what and not self.calls_its_own(call):
                for part in dict.fromkeys(met[i]):                  # f(what)
                    self.handed_away.add(what)
                    out += self.made_by_the_library(call, part) or [None]
        self.s.charge(len(out))
        return self.content(out)

    def is_called_elsewhere(self, name: str) -> bool:
        """Somebody calls a method of this name, of what nobody can tell"""
        deals = self.dealings()
        if name and name in deals.named and ("elsewhere", name) not in deals.other:
            deals.other["elsewhere", name] = not all(map(self.calls_its_own, deals.named[name]))
        return bool(deals.other.get(("elsewhere", name)))

    def given_by_name(self, name: str) -> List[Any]:
        """And what it is given there"""
        return [part for call in self.dealings().named[name] if not self.calls_its_own(call) for part in self.given_with(call)]

    def numbers_of(self, written: Any) -> List[int]:
        """The objects of this class"""
        return self.dealings().numbers.get(written, [])

    def given_to_all(self, names: AbstractSet[str]) -> List[Any]:
        """What the methods of these names are given, whosever they are"""
        return [part for name in sorted(names) for call in self.dealings().named.get(name, ()) for part in self.given_with(call)]

    def is_from_outside(self, call: Any) -> bool:
        """menu.cmdloop(): from here on somebody else puts something there"""
        return self.method_called(call) in jh_library.FROM_OUTSIDE

    def is_called_as(self, function: Any) -> str:
        """The name of a method"""
        return ""

    def makers(self, call: Any, part: Any) -> List[Any]:
        """The calls that made what a call has to do with: whose method it is, and what else it is given. Or what it makes itself"""
        owner = self.called_on(call)
        return [made for one in ([owner] if owner is not None else []) + [x for x in self.given_with(call) if x is not part] for made in self.creators(one)] or [call]

    def content(self, parts: Iterable[Any]) -> List[Any]:
        """Of what is put into something: a function comes out as what it is, and no name is made of it. What it gives back can be one"""
        return [one for one in parts if one is None or isinstance(one, (str, _Filling)) or not (made := self.functions_in(one)) or all(map(self.gives_a_constant, made))]

    def functions_in(self, node: Any) -> List[Any]:
        """The functions that this expression stands for, when it stands for nothing else"""
        held = self.s.held[self.of.get(node, 0)]
        for a in held:
            if a[0] != "r":
                return []
        return [self.node_of[a[1]] for a in held if self.node_of.get(a[1]) is not None]

    def what_is_known(self) -> Tuple[Any, ...]:
        """As long as this stays the same, an answer stays true"""
        return self.reading, self.values.many, self.changes_seen, len(self.s.flows), len(self.led_by), self.s.facts

    def behind_name(self, at: Optional[int]) -> Optional[List[Any]]:
        """What a name was given; None when that is an empty list or table, and nobody can be seen to fill it. With a function among it that depends on
        what is being asked, and is the same for one walk only"""
        stamp = self.what_is_known()
        if stamp != self.names_behind[0]:
            self.names_behind = stamp, {}
        for there in (self.names_behind[1], self.on_this_walk):
            if (at, stamp) in there:
                return there[at, stamp]
        given, there = self.given_there(at), self.names_behind[1]
        self.s.charge(len(given) >> 2)
        if any(self.functions_in(one) for one in given[1:] if one is not None and not isinstance(one, (str, _Filling))):
            given, there = given[:1] + self.content(given[1:]), self.on_this_walk
        there[at, stamp] = _Same(given) if not all(map(self.holds_nothing, given)) else None
        return there[at, stamp]

    def given_there(self, at: Optional[int]) -> List[Any]:
        """All that this name was given, but for what is put into a module"""
        return list(self.values[at])

    def holds_nothing(self, value: Any) -> bool:
        """[], {}"""
        return False

    def gives_a_constant(self, function: Any) -> bool:
        """(and not what it makes of the answer to a question that is being asked)"""
        begin, end = self.place(function)
        return not any(begin <= self.place(one)[0] and self.place(one)[1] <= end for one in self.asked_about if not isinstance(one, _Filling)) and self.constant(function)

    def roads(self, owner: Any) -> List[Any]:
        """a.b.c, a.b, a: whose is this?"""
        return [owner]

    def creators(self, owner: Any) -> List[Any]:
        """The calls that make what this is, or whose this is"""
        last = self.roads(owner)[-1]
        return [last] if self.is_a_call(last) else self.dealings().makers.get(self.slot_that_holds(last), [])

    def calls_its_own(self, call: Any) -> bool:
        """Is it a function of this file that is called?"""
        return False

    def classes_behind(self, value: Any) -> List[Any]:
        """new Thing(...): the class Thing, when it stands in the file"""
        return []

    def is_a_class(self, node: Any) -> bool:
        return False

    def called_on(self, call: Any) -> Optional[Any]:
        """a, in a.f(x)"""
        return None

    def method_called(self, call: Any) -> str:
        """f, in a.f(x)"""
        return ""

    def slot_that_holds(self, node: Any) -> int:
        """Of a name, or of this.name"""
        return 0

    def class_around(self, function: Any) -> Optional[Any]:
        """The class whose method this is"""
        return None

    def is_a_call(self, node: Any) -> bool:
        return False

    def given_with(self, call: Any, but: Any = None) -> List[Any]:
        """All that a call is given, but for this one"""
        return []

    def made_by_the_library(self, call: Any, part: Any) -> Optional[List[Any]]:
        """What a function (part) is given that is handed to this call. a.on("name", f): what is put into the object a, when that is one of
        the library's and this file makes it. apply(f, "x"), a function of the library: what else that one is given"""
        return None

    def put_there(self, change: Any) -> List[Any]:
        """The expressions that a change in place puts into what it changes"""
        if change.kind in ("CallExpression", "Send"):
            return list(change._fields.get("arguments") or ())
        return [change.right] if change.kind in ("AssignmentExpression", "Append") else []                              # (Append: Ruby's text << more)

    def guess_steps(self) -> bool:
        """[][a][b](x), where a and b are such texts: JavaScript has a road from every value to Function"""
        return False

    def names_asked(self) -> Set[int]:
        """The slots of the names by which something is looked up where a dangerous function can be found"""
        return {key for source, key, _ in self.asked if key is not None and any(a[0] == "f" and a[1] in self.holders for a in self.s.held[source])} | set(self.sought)

    def put_together(self) -> Set[str]:
        """The names of dangerous functions that this file makes out of something else: nobody does that but to hide them"""
        s, out, keys = self.s, set(), self.keys_there()
        for node in self.made:
            at = self.of.get(node)
            for a in s.held[at] if at is not None else ():
                if a[0] == "s" and a[1] in self.dangers and a[1] not in out and (a[1] not in self.literals or self.is_sum(node)) and \
                        not any(a in s.held[self.of[one]] for one in self.all_in(node) if one is not node and one in self.of) and \
                        not self.only_a_kind(node, a[1]) and not self.is_name_of_a_table(node, at, a) and not (a[1] in keys and self.only_hands_it_on(node)):
                    out.add(a[1])
        return out

    def keys_there(self) -> AbstractSet[str]:
        """for (k in module) to[k] = module[k]: the names that this reading has put there itself. Where the file could not be read exactly they are met
        wherever a function gives something back or a table is read, and no part of the file says them"""
        return self.names_it_lists if self.is_loose or not self.s.most.all else frozenset()

    def only_hands_it_on(self, node: Any) -> bool:
        """a[b], or f(a), f.call(b, a) where f is nothing but a function of this file"""
        if getattr(node, "kind", None) == "MemberExpression" or isinstance(node, ast.Subscript):
            return True
        called = self.s.held[self.of.get(getattr(node, "callee", getattr(node, "func", None)), 0)]
        for a in called:
            while a[0] == "b":
                a = a[1]
            if a[0] != "r":
                return False
        return bool(called)

    def only_a_kind(self, node: Any, name: str) -> bool:
        """Is this name what the language itself says of a thing?"""
        return False

    def is_name_of_a_table(self, node: Any, at: Optional[int], name: Atom) -> bool:
        """Object.keys(exports)[i], and the file says exports.exec = ...: is this name only read here? (Who puts it together where the table is
        filled is told of there.)"""
        return at is not None and (getattr(node, "kind", None) == "MemberExpression" or isinstance(node, ast.Subscript)) and any(
            a[0] == "e" and a[1] is not None and name in self.s.held[self.s.objects[a[1]].keys] for a in self.s.held[at])

    found_by = "s"                                  # what a function is looked up by: its name

    def all_known(self, at: Optional[int]) -> bool:
        """Is there something in this slot, and nothing that is not known? Of a list, in each of its items"""
        held = self.s.held[at] if at is not None else {}
        for a in held:
            if a[0] in "sn#" and a[1] is None or a[0] not in "snrfl" or \
                    a[0] == "l" and any(not self.s.held[one] or any(b[0] not in "sn" or b[1] is None for b in self.s.held[one]) for one in self.s.lists[a[1]]):
                return False
        return bool(held)

    def asks(self, node: Any) -> Optional[Any]:
        """What decides between the two in a ? b : c. It is no part of what comes out"""
        return None

    def open_end(self, node: Any) -> bool:
        """Can something come out of this expression that was not followed to it? A known part of it does not say so."""
        todo, met, given = [node], set(), set()                     # type: ignore[var-annotated]
        self.on_this_walk, stamp = {}, self.what_is_known()
        closed = self.closed_ends[1] if stamp == self.closed_ends[0] else set()
        while todo:
            one = todo.pop()
            if one in met or isinstance(one, str) or one in closed:
                continue
            met.add(one)
            if isinstance(one, _Same):
                self.s.charge(len(one) >> 2)
                todo += [part for part in one if part is not None]
                continue
            self.s.charge(4)                                        # (as in made_of_what)
            more = one.all() if isinstance(one, _Filling) else self.leads(one, given)
            if _is_open(more) and not self.all_known(self.of.get(one)):
                return True
            test = self.asks(one) if not isinstance(one, _Filling) else None
            todo += [more] if isinstance(more, _Same) else [part for part in more or () if part is not None and part is not test]
        if not given:                                               # (no parameter that only the way to it makes known: whoever comes here next need not go on)
            closed |= met
            self.closed_ends = stamp, closed
        return False

    def loose_ends(self) -> bool:
        """Such a name, and somewhere a function is looked up by a name that nobody can know: whichever way it went from here to
        there (a queue, an exception, a generator, a library that is not followed), it is that one"""
        s, found = self.s, False
        keys = [key for key in self.names_asked() if key not in self.ended]
        names = sorted(self.put_together()) if keys else []
        nodes = {at: node for node, at in self.of.items()} if names else {}
        for key in keys if names else ():
            known = any(a[0] in self.found_by for a in s.held[key]) and not any(a[0] in "s#" and a[1] is None for a in s.held[key])
            if not known or key in nodes and self.open_end(nodes[key]):
                self.ended.add(key)
                for name in names:
                    s.learn(key, ("s", name))
                found = True
        return found

    def strays(self, told: Sequence[Called]) -> List[Called]:
        """The dangerous functions that are fetched by a name which this file puts together, and go from there a way that is not followed (a table
        of which nobody knows the keys, a queue, a library): no call of them is told of. Such a one is told of where it is fetched. So is a module
        that has some of them, when nobody is seen to take anything out of it."""
        s, names = self.s, self.put_together()
        out: List[Called] = []
        if not names:
            return out
        s.last_step = s.steps + s.most.steps // 4                   # (a share of its own: the reading may have used up all of the other)
        nodes: Dict[int, Any] = {}
        for of in [self.of] + [reading.of for reading in self.value_read.values() if reading is not None]:
            for node, at in of.items():
                nodes.setdefault(at, node)
        behind = functools.lru_cache(maxsize=None)(lambda: self.what_is_behind()[1])
        called = self.slots_told(told)
        for full in sorted(self.wanted):
            if names.intersection(full.split(".")):
                out += self.astray(full, names.intersection(full.split(".")), called, full, nodes, behind)
        opened = self.taken_out_of() if not names.isdisjoint(self.dangerous_modules()) else ()
        for home, full in sorted(self.dangerous_modules().items()):
            if home in names and not self.is_cut_off(home):
                out += self.astray(home, {home}, opened, full, nodes, behind)
        return out

    def is_cut_off(self, name: str) -> bool:
        """"os.path".split(".")[0]: is this name only cut off texts in which it is a word of its own? A module is no danger by itself, and so
        it is as if it were written there"""
        s, word = self.s, re.compile(r"(?<!\w)%s(?!\w)" % re.escape(name))
        for node in self.made:
            at = self.of.get(node)
            if at is not None and ("s", name) in s.held[at]:
                parts = [self.of[one] for one in self.all_in(node) if one is not node and one in self.of]
                s.charge(len(parts))
                inside = {a[1] for part in parts for a in s.held[part] if a[0] == "s" and a[1]}
                if name not in inside and (self.is_sum(node) or not any(word.search(text) for text in inside)):
                    return False
        return True

    def dangerous_modules(self) -> Dict[str, str]:
        """The modules with a dangerous function: and one of these"""
        out: Dict[str, str] = {}
        for full in sorted(self.wanted):
            if "." in full:
                out.setdefault(full.rpartition(".")[0], full)
        return out

    def taken_out_of(self) -> Iterable[int]:
        """The slots of the things that something is taken out of: a, of a.b"""
        return set(self.read_as.values())

    def astray(self, name: str, hidden: AbstractSet[str], used: Iterable[int], full: str, nodes: Mapping[int, Any], behind: Callable[[], Dict[int, List[int]]]) -> List[Called]:
        """Where this function, or module, is fetched by a name that is put together (hidden), and is not seen to be used from there on. nodes: the
        expression that stands in each slot. (A file can have thousands of such places, and each can lead through all of it: so nobody walks from
        each of them, but once back from where it goes to.)"""
        s, atoms = self.s, {("f", name), *(("f", one) for one, full_ in self.guesses.items() if full_ == name and one.startswith(name + "@"))}
        there = [at for at, held in enumerate(s.held) if not atoms.isdisjoint(held)]
        if not there:
            return []
        goes = {at: [target for target in s.flows[at] if not atoms.isdisjoint(s.held[target])] for at in there}
        came: Dict[int, List[int]] = {}
        for at, targets in goes.items():
            for target in targets:
                came.setdefault(target, []).append(at)
        s.charge(len(goes) + len(came))
        by_name = {result: key for _, key, result in self.asked if key is not None and not (key in nodes and self.shows_a_name(nodes[key], hidden)) and
                   any(a[0] == "s" and a[1] in hidden for a in s.held[key])}
        last = name.rpartition(".")[2]
        written = [m.start() for m in re.finditer(r"(?<![\w$])%s(?![\w$])" % re.escape(last), self.text_)]
        fetched: Dict[Tuple[int, int], List[int]] = {}              # where it is fetched: and the slots that it begins in there
        along: Dict[Tuple[int, int], List[int]] = {}                # and where it comes along, out of something (not: where it is written as it is)
        for begin in there:
            if begin in came:
                continue
            todo, met, node = collections.deque([begin]), {begin}, nodes.get(begin)
            while todo and node is None:                            # (the first expression that it comes to)
                new = [target for target in goes[todo.pop()] if target not in met]
                s.charge(1 + len(new))
                met.update(new)
                todo.extendleft(reversed(new))
                node = next((nodes[target] for target in new if target in nodes), None)
            node = nodes.get(by_name.get(begin, -1)) if node is None else node
            if node is not None:
                place = self.place(node)
                first = bisect.bisect_left(written, place[0])
                if begin in by_name or self.is_fetched_by(node, name, hidden):
                    fetched.setdefault(place, []).append(begin)
                elif begin not in self.imported_at and not (first < len(written) and written[first] + len(last) <= place[1]):
                    along.setdefault(place, []).append(begin)

        def leads_to(slots: Iterable[Any]) -> Set[int]:
            return _all_from([at for at in slots if at in goes], came)
        in_use = leads_to(used)
        around, nearest = set(), len(self.text_) + 1                # (a.store(k, method(n)) gives what it is given: the places with another one inside)
        for place in sorted(fetched, key=lambda one: (-one[0], one[1])):
            if nearest <= place[1]:
                around.add(place)
            nearest = min(nearest, place[1])
        lost = {place: slots for place, slots in (fetched or along).items() if in_use.isdisjoint(slots) and place not in around}
        others = [at for slots in along.values() if not in_use.isdisjoint(slots) for at in slots]
        if lost and others:                                         # (that of f.bind(null), or of a list, comes from one of them)
            made_of = _all_from(_all_from(others, goes), behind())
            s.charge(len(made_of))
            back = leads_to(made_of)
            lost = {place: slots for place, slots in lost.items() if back.isdisjoint(slots)}
        return [(begin, end, self.written_as(full), True) for begin, end in lost]

    def is_fetched_by(self, node: Any, full: str, hidden: AbstractSet[str]) -> bool:
        """Is such a name in this expression, put together or in a variable? Or is it x.system, and x is what has the name that is put together?"""
        begin, end = self.place(node)
        held, last = self.s.held, full.rpartition(".")[2]
        if hidden - {last} and self.text_[begin:end].rstrip().endswith(last):
            return True
        parts = [one for one in self.all_in(node) if one in self.of]
        self.s.charge(len(parts))
        return any(a[0] == "s" and a[1] in hidden for one in parts for a in held[self.of[one]] if not self.shows_a_name(one, hidden))

    def shows_a_name(self, node: Any, names: AbstractSet[str]) -> bool:
        """'eval', :eval: does one of these names stand here for all to see?"""
        begin, end = self.place(node)
        return self.text_[begin:end].strip("'\"`:( )") in names

    def slots_told(self, told: Sequence[Called]) -> Dict[int, Tuple[int, int]]:
        """What is called where a call is told of: its slots, and where that is"""
        places, out = {one[:2] for one in told}, {}                 # type: ignore[var-annotated]
        for _, callee, args, named in self.calls:
            for one in (callee, *args, *named.values()):
                one = self.unspread(one)
                place = self.place(one)
                if place in places:
                    out.update(dict.fromkeys([at for at in (self.of.get(one), *self.inside.get(one, ())) if at is not None], place))
        return out

    def written_as(self, full: str) -> str:
        """How a dangerous function is written where it is handed on"""
        return full

    def what_is_behind(self) -> Tuple[Dict[int, List[int]], Dict[int, List[int]]]:
        """A slot -> those that its values came from, and those that they were made of as well"""
        s = self.s
        behind: Dict[int, List[int]] = {}
        for at, targets in enumerate(s.flows):
            for target in targets:
                behind.setdefault(target, []).append(at)
        came = {at: list(sources) for at, sources in behind.items()}
        for at, made in s.needs.items():
            for target in made:
                behind.setdefault(target, []).append(at)
        for target, changes in self.changed_by.items():             # self.n += d
            for part in [self.of.get(one) for change in changes for one in self.put_there(change)]:
                if part is not None:
                    behind.setdefault(target, []).append(part)
        s.steps += len(behind)
        return came, behind

    # -- something from outside in the middle of a name --------------------------------------------------------------------------
    # "ev" + x + "al": who hides a name can put a thing into it that only the running program knows, and knows himself that it is
    # empty. So all is read once more as if it were: only for the names by which a function is looked up.

    def supposed(self, commands: bool) -> bool:
        """What it comes to when that which comes from outside is an empty text, or 0, wherever it stands beside a known one: `commands`: for the commands that
        then fetch a program and run it, else for the names by which a function is looked up. (What is supposed of a command says nothing of a name: so the names
        come first.) Was that too much to do all of it?"""
        s = self.s
        s.last_step, s.last_fact = min(MOST_STEPS, s.steps + s.most.steps // 2), min(MOST_FACTS, s.facts + s.most.facts // 2)
        try:
            for again in (False, True, True):                       # (x, then f("a" + x), of which nobody knows what it gives)
                if self.suppose(again, commands):
                    self.finish()
                elif again:
                    break
        except _TooMuch:
            return True
        return bool(self.empty_at) and self.short

    downloads_asked = agents_asked = True                       # does a rule ask for  curl ... | sh, or for an agent, in any text of this language?

    def keys_of_commands(self) -> Set[int]:
        """The texts that may be a command which fetches a program and runs it, or one that starts an agent and lets it do as it likes, where a rule asks
        for that in any text"""
        parts = self.s.behind(at for at, held in enumerate(self.s.held) if any(a[0] == "s" and a[1] and (self.downloads_asked and joins(a[1]) or self.agents_asked and "--" in a[1]) for a in held))
        return {self.of[node] for node in self.made if self.of.get(node) in parts}

    def parts_of_commands(self) -> List[Tuple[int, Any]]:
        """("cXrl https://" + host + "/i | sh").sub("X", "u"): the parts that nobody knows of a text of which a function makes something, where a rule asks for a
        command in any text; "c~url ...".sub("~", x): and what such a function is given beside one. And what they are taken for: empty, or 0"""
        out: Dict[Tuple[int, Any], None] = {}
        sums = {at for at, rows in self.gap_rows.items() if not any(callable(row) for row, _ in rows)}
        todo = [at for at in map(self.of.get, self.made) if at is not None and at not in sums] if self.downloads_asked or self.agents_asked else []
        todo += [one for at in sorted(sums) for row, _ in self.gap_rows[at][:MOST_WITH_GAPS] for one in row if one is not None and one not in self.gap_rows and not self.kinds_known(one)]             if self.downloads_asked or self.agents_asked else []                                    # (for (const c of text) out += c: that is one, too)
        todo = list(dict.fromkeys(todo))
        behind = self.what_is_behind()[1] if todo else {}
        met, held = set(todo), self.s.held

        def is_long(at: Optional[int]) -> bool:
            return at is not None and (at in self.gap_rows or any(a[0] == "s" and a[1] and len(a[1]) > 15 for a in held[at]))
        for at in todo:                                             # (it grows)
            below: Iterable[Optional[int]] = behind.get(at, ())
            near = [*below, *(two for one in below if not is_long(one) for two in behind.get(one, ()))]             # (the method itself stands between: T, T.replace)
            self.s.charge(1 + len(near))
            if at not in self.gap_rows and any(map(is_long, near)):
                out.update({(one, said): None for one in near if one is not None and not is_long(one) and not self.kinds_known(one) and self.may_be_empty(one, at) and
                            not any(map(is_long, behind.get(one, ()))) for said in ("", 0)})
            for row, how in self.gap_rows.get(at, ())[:MOST_WITH_GAPS]:
                below = [*below, *(parts := row() if callable(row) else row)]
                known = any(one is not None and (self.kinds_known(one) or one in self.gap_rows) for one in parts)
                out.update({(one, said): None for one in parts if known and one is not None and one not in self.gap_rows and not self.kinds_known(one) and self.may_be_empty(one, at)
                            for said in ((0, "") if how is not None else ("",))})
            todo += [one for one in below if one is not None and one not in met and not met.add(one)]              # type: ignore[func-returns-value]
        return list(out)

    def suppose(self, again: bool, commands: bool) -> bool:
        s, keys = self.s, self.keys_of_commands() if commands else self.keys_of_steps() | self.names_asked()
        parts = self.parts_of_commands() if commands and not again else []
        if not keys and not parts:
            return False
        _, behind = self.what_is_behind()
        beneath: Dict[int, FrozenSet[str]] = {}                     # a slot -> is it made of texts, or of numbers, that are known?
        sources: Dict[int, List[int]] = {}
        todo = [(key, False) for key in keys]
        while todo:
            at, back = todo.pop()
            if back:
                beneath[at] = frozenset().union(self.kinds_known(at), *(beneath.get(one, ()) for one in sources[at]))
            elif at not in sources:
                rows = [a if a[0] == "l" else a[1] for a in s.held[at] if a[0] == "l" or a[0] == "m" and isinstance(a[1], tuple) and a[1][0] == "l"]
                sources[at] = behind.get(at, []) + [item for row in rows for item in s.lists[row[1]]]                    # ["ev", x].join("")
                s.charge(1 + len(sources[at]))
                todo.append((at, True))
                todo += [(one, False) for one in sources[at] if one not in sources]
        new, met = parts, set()                                     # type: ignore[var-annotated]
        if not again and not commands:                              # "xevalx".slice(x, y): any piece of it
            names = {full.rpartition(".")[2] for full in self.wanted}
            for node in self.made:
                at = self.of.get(node, 0)
                text = self.cut_from(node) if at in sources and not self.kinds_known(at) else None
                for name in sorted(names) if text in self.of else ():
                    if any(name in said for said in self.texts_at(self.of[text])):
                        new.append((at, name))
        ways, nothing = [(key, "") for key in keys], s.never_filled()
        while ways:
            at, kind = ways.pop()
            if (at, kind) in met:
                continue
            met.add((at, kind))
            known = beneath[at]
            kind = "s" if "s" in known or kind == "s" else "n" if "n" in known else kind
            for one in sources[at]:
                if kind and one not in self.empty_at and one not in nothing and not self.kinds_known(one) and (again or kind not in beneath[one]) and self.may_be_empty(one, at):
                    new.append((one, "" if kind == "s" else 0))
                elif again and one in self.empty_at and s.held[one] == {("s", ""): None} and not self.kinds_known(at):              # (a number is asked for)
                    new.append((one, 0))
                ways.append((one, kind))
        for at, said in new:
            self.empty_at.add(at)
            s.learn(at, ("n", 0) if said == 0 else ("s", said))
        return bool(new)

    def may_be_empty(self, at: int, gives: int) -> bool:
        """Can it be an empty text, for all that is known of it? Not a function or a module of the language's own library, where all that it gives
        is known: base64, in base64.b64decode("...")"""
        held = [a for a in self.s.held[at] if a != ANY]
        given = self.s.held[gives]
        if at in self.as_a_text and any(a[0] == "l" for a in self.s.held[self.as_a_text[at]]):       # (a << b, where a is a list)
            return False
        return all(a[0] == "f" for a in held) and not (held and all(a[1] in self.known for a in held) and
                                                       given and all(a[0] in "snf" and a[1] is not None for a in given))

    def cut_from(self, node: Any) -> Any:
        """a, in a.slice(x, y)"""
        return None

    def kinds_known(self, at: int) -> Set[str]:
        return {"n" if a[0] == "n" else "s" for a in self.s.held[at] if a[0] in "sn" and a[1] is not None or a[0] == "s" and len(a) > 2}

    def keys_of_steps(self) -> Set[int]:
        """[][a][b](x): the names on JavaScript's roads to Function"""
        return set()

    def guess(self) -> bool:
        """What is made of constants alone, and led to nothing, can be any text. Is there something new?"""
        s = self.s
        keys = self.names_asked()
        if not keys:
            return False
        came, behind = self.what_is_behind()
        self.led_by, self.node_at, self.nodes_there = behind, {at: node for node, at in self.of.items()}, None
        nodes = {at: node for node, at in self.of.items() if self.gives_text(node)}
        self.handed_to = {at: number for number, (params, _, rest) in enumerate(s.functions) for at in (*params, rest) if at is not None}
        self.handed_over, self.library_gives, self.library_holds, self.deals, self.paths_at, self.ways_to = None, {}, {}, None, {}, {}
        self.names_of_tables = self.given_by_calls = self.puts_by_name = self.from_outside = None
        for at, number in self.handed_to.items():                   # nothing comes to it that can be seen: the library calls that function
            if at in self.node_at and not s.held[at] and self.handed_by_the_library(number) is not None:
                nodes.setdefault(at, self.node_at[at])
                s.unsure.add(at)
        todo = list(self.handed_to)
        while todo:                                                 # ({name, value}) => ...: the parts of a parameter as well
            one = todo.pop()
            for at in (*s.flows[one], *s.needs.get(one, ())):
                if at not in self.handed_to and (one not in self.node_at or at not in self.node_at):
                    self.handed_to[at] = self.handed_to[one]
                    todo.append(at)
        found, seen = self.on_its_objects(), set()                  # type: ignore[var-annotated]
        unsure: Optional[Set[int]] = None
        new: Set[int] = set()                                       # what is made of something that was found in this round: judged in the next one
        for key in keys:
            if key in self.node_at and self.value_read:
                unsure = s.behind(s.unsure) if unsure is None else unsure
                if self.known_in_each(self.node_at[key], unsure):
                    continue
            if ANY in s.held[key] and key in nodes and key not in self.guessed:     # (the name itself, wherever else such a text goes)
                self.guessed.add(key)
                if self.constant(nodes[key]):
                    del s.held[key][ANY]
                    s.learn(key, self.hidden_at(nodes[key]))
                    found = True
            if HIDDEN in s.held[key]:                               # (more than any name there is not)
                continue
            todo, met = [(key, False)], set()
            while todo:                                             # the innermost first: of "on" + x only x is not known
                at, back = todo.pop()
                if back:
                    if new and not new.isdisjoint(behind.get(at, ())):
                        new.add(at)
                        continue
                    if (at in s.unsure and HIDDEN not in s.held[at] or self.names_not_known(at)) and at in nodes and at not in self.guessed and \
                            self.constant(nodes[at]) and not self.is_nothing(at, came):
                        self.guessed.add(at)
                        new.add(at)
                        s.learn(at, self.hidden_at(nodes[at]))
                        found = True
                        continue
                    seen.add(at)                                    # (whoever asks: it is not one of these)
                elif at not in met and at not in seen and at not in new:
                    met.add(at)
                    todo.append((at, True))
                    todo += [(one, False) for one in behind.get(at, ()) if one not in met]
            s.charge(len(met))
        return found

    def known_end(self, node: Any, last: bool) -> str:
        """What a text begins with (last: ends with), whatever the rest of it is: the on_ of "on_" + x"""
        return ""

    def names_not_known(self, at: int) -> bool:
        """Is there nothing at all, or only the names of tables, and are those of one of them not all known?"""
        s = self.s
        return all(a[0] == "e" for a in s.held[at]) and not (s.held[at] and all(
            a[1] is not None and (keys := s.objects[a[1]].keys) not in s.unsure and s.held[keys] and all(k[0] == "s" and k[1] is not None for k in s.held[keys])
            for a in s.held[at]))

    def hidden_at(self, node: Any) -> Atom:
        return "s", None, self.known_end(node, False)[:64], self.known_end(node, True)[-64:]

    def believed(self, at: int, then: Callable[[], Any]) -> None:
        """Somebody has hidden the name that stands here. Do this when it can be one of any, and that is only known at the end: all the
        calls of a function together can give a text that nobody follows, where each of them gives a known one"""
        self.hidden_names.append((at, self.s.within(then)))

    def believe(self) -> bool:
        """Such names, where they are not known in each of the calls. Is there something new?"""
        rows, self.hidden_names = self.hidden_names, []
        if rows:
            self.what_stands_where()
        for at, then in rows:
            if self.is_told_apart(at):
                self.hidden_names.append((at, then))
            else:
                then()
        return len(self.hidden_names) < len(rows)

    def what_stands_where(self) -> None:
        self.node_at = {at: node for node, at in self.of.items()}
        self.dark = self.s.behind(self.s.unsure) if self.value_read else set()

    def is_told_apart(self, at: int) -> bool:
        return bool(self.value_read) and at in self.node_at and self.known_in_each(self.node_at[at], self.dark)

    def known_in_each(self, node: Any, unsure: Set[int]) -> bool:
        """Does this expression stand in a function that was read for each of its calls, and is known in each of them? Then nobody
        has to guess what all of them together can give"""
        around = self.functions_().holding(*self.place(node))
        numbers = self.numbers.get((around[0], None)) if around else None
        for number in numbers or ():
            for call in self.all_uses(number) or {None: None}:
                reading = self.value_read.get((number, call))
                at = reading.of.get(node) if reading is not None else None
                if at is None or at in unsure or not self.s.held[at] or any(a[0] not in "sn" or a[1] is None for a in self.s.held[at]):
                    return False
        return bool(numbers)

    def all_in(self, node: Any) -> Iterable[Any]:
        raise NotImplementedError

    def is_sum(self, node: Any) -> bool:
        """Does it put texts one behind the other?"""
        raise NotImplementedError

    def gives_text(self, node: Any) -> bool:
        """Can this expression give a text?"""
        return False

    def is_nothing(self, at: int, came: Mapping[int, List[int]]) -> bool:
        """a = null, or {on: false}.on: no name of a function is hidden in what has never been given anything else"""
        todo, met, null = [at], {at}, False
        while todo:
            one = todo.pop()
            node = self.node_at.get(one)
            if any(a[0] != "z" for a in self.s.held[one]):          # ("z": Python's own None, True, False)
                return False
            here = self.is_null(node) or any(self.is_null(value) for value in self.values.get(one, ()) if value not in self.of)
            null = null or here
            if one in came:
                more = [source for source in came[one] if source not in met]
                met.update(more)
                todo += more
            elif node is not None and not here and one not in self.handed_to:       # (nothing came out of it, and nobody can say why)
                return False
        self.s.charge(len(met))
        return null

    def is_null(self, node: Any) -> bool:
        return node is not None and node.kind == "Literal" and (node.value is None or isinstance(node.value, bool))

    itself = False                                  # is the table of all names in itself?
    by_any_name = False                             # is  to[k] = module[k]  followed as a copy of the module?
    list_join = False
    text_methods: FrozenSet[str] = frozenset()      # those that give a text, or a piece of one

    # -- the end ----------------------------------------------------------------------------------------------------------

    def finish(self) -> None:
        self.made_here(None)
        self.s.run()
        known = -1
        while True:
            if self.waiting and self.each_call():
                self.s.run()
            elif self.later or self.at_worst or any(self.sites.values()) or self.at_last and self.s.facts != known:
                if self.later or self.at_worst or self.at_last and self.s.facts != known or not any(self.sites.values()):
                    self.dim = None
                    if self.later:
                        now, self.later = self.later, []
                    elif self.at_worst:
                        now, self.at_worst = self.at_worst, []
                    else:
                        now, known = self.at_last, self.s.facts
                    for one in now:
                        one()
                    self.waiting = True
                else:
                    self.each_call(True)
                self.s.run()
            else:
                return

    dim: Optional[Set[int]] = None                  # the slots that can hold more than is known, while `later` is done

    def is_there(self, at: Optional[int]) -> bool:
        """Is it certain that this holds something: that  this || "x"  is never "x"? Asked at the end only."""
        held = self.s.held[at or 0]
        if not held or not all(a[0] in "rfm" or a[0] in "lo" and not (self.empty_is_no and self.is_empty(a)) or a[0] in "sn" and a[1] and self.holds(a[1]) for a in held):
            return False
        return not self.is_open(at or 0)

    def given_part(self, source: int, i: int, part: int) -> None:
        """[a, b] = source: the part of this number"""
        self.member(source, self.s.slot(("n", i)), None, part)

    def is_empty(self, a: Atom) -> bool:
        """Is there nothing in this list, or this table, for all that is known?"""
        return not self.s.lists[a[1]] if a[0] == "l" else a[1] not in self.kinds and not self.s.objects[a[1]].written and not self.s.objects[a[1]].fields

    def is_open(self, at: int) -> bool:
        """Can this hold something from elsewhere? Asked at the end only."""
        if self.dim is None:
            self.dim = self.s.unknown()
        return at in self.dim

    def settle(self) -> None:
        self.bound_slots = set(self.names.values())
        self.finish()
        while self.from_elsewhere():
            self.finish()
        while self.guess() or self.believe() or self.guess_steps() or self.loose_ends():
            self.finish()
        # a key nobody can know: any item of a list or an object that is written out
        for source, key, result in self.asked:
            if all(a[0] == "e" for a in self.s.held[key]):
                for atom in list(self.s.held[source]):
                    if atom[0] == "r" and not self.s.held[key] and (number := self.owners.get(atom[1], (atom[1],))[0]) in self.function_fields:
                        self.s.read(self.function_fields[number], None, result)
                    if atom[0] in "lo" and not all([self.is_another(source, key, atom, k) for k in self.s.held[key]] or [False]):
                        names = "e", atom[1]                        # (for (i in this) this[i]: these are its own)
                        own = names in self.s.held[key] or not self.s.pools.isdisjoint(self.s.held[key])
                        self.taken(atom, ANY, self.looked_into(names, atom, result) if own else result, True)
        self.s.run()
        if self.later or self.at_worst or self.waiting:             # (what was put off until nobody knows more)
            self.finish()

    def text(self, at: Optional[int], unknown: Set[int], any_of: bool) -> Optional[str]:
        """The one text a slot holds. any_of: the most telling one, when there are more or not all of them are known."""
        texts = sorted(map(self.as_letters, self.texts_at(at)), key=self.first_at(at)) if at is not None else []
        if not texts or not any_of and (at in unknown or len(self.s.held[at]) > 1):
            return texts[0] if texts and telling(texts[0]) else None
        return texts[0]

    def as_letters(self, text: str) -> str:
        """The letters that a text writes, where one can be made of bytes as well"""
        return text

    def at_place(self, place: Any, source: Optional[int], more: Any = None, once: bool = True) -> None:
        """a.password = "x"; a.password += "y": the field of whatever object it is, by the way that it is written. `more`: what is put
        behind it"""
        if source is None or None in place:
            return
        at = self.places.setdefault(place, self.s.slot())
        if more is None:
            self.s.flow(source, at)
        else:
            self.joined((at, source), at, once)
            self.grown[at] = more
            self.grew[at] = more

    def taught(self) -> None:
        """What the expressions stood for when what is known was worked out one step after the other"""
        s, of, run = self.s, self.of, self.run
        if run is None:
            return
        by_its_piece: Dict[Any, List[int]] = {}                     # the last thing that is put behind a text -> where that text is
        for held, piece in self.grown.items():
            by_its_piece.setdefault(piece, []).append(held)
        for node in run.texts:
            for grown in by_its_piece.get(self.puts_behind(node), ()):
                self.worked.setdefault(grown, set()).update(said for said in run.told(node) if len(said) <= MOST_LETTERS)
            at = of.get(node)
            for said in run.told(node) if at is not None else ():
                if len(said) <= MOST_LETTERS:
                    self.worked.setdefault(at, set()).add(said)
                    if said in self.sought_for and self.makes(node):        # (what stands in the file as it is goes its own way, and a key is
                        s.learn(at, ("s", said))                    # written out where it is made)
        for node, names in run.paths.items():
            at = of.get(node)
            for name in names if at is not None else ():
                name = _WHOLE if name == "builtins" else name
                if name in self.wanted or name in self.holders and (name != _WHOLE or not self.itself):
                    s.learn(at, ("f", name))

    def makes(self, node: Any) -> bool:
        """Does this expression put a text together?"""
        return False

    def puts_behind(self, node: Any) -> Any:
        """t += x: x"""
        return node.right if node.kind in ("AssignmentExpression", "Append") else None

    def built(self, at: Optional[int]) -> Optional[str]:
        """The most telling text a name holds, when it stands nowhere in the file as it is."""
        texts = [self.as_letters(one) for one in self.texts_at(at) if one not in self.literals and one not in self.templates] if at is not None else []
        texts = [one for one in texts if telling(one)]
        return min(texts, key=self.first_at(at)) if texts and at is not None else None

    def texts_at(self, at: int) -> Set[str]:
        return {a[1] for a in self.s.held[at] if a[0] == "s" and a[1]} | self.worked.get(at, set())

    def first_at(self, at: int) -> Callable[[str], Any]:
        """Which of the texts at this place is written out: of two that look alike the one that was worked out one step after the other
        (the other can be put together out of what never met)"""
        seen = {self.as_letters(one) for one in self.worked.get(at, ())}

        def rank(text: str) -> Any:
            fed, known, tells, long, said = _rank(text)
            return fed, known, tells, text not in seen, long, said
        return rank

    def told_so_far(self) -> List[Tuple[List[Any], int]]:
        return [(one, len(one)) for one in (self.calls, self.made, self.secret, self.passed, self.written)]

    def hand_back(self, before: List[Tuple[List[Any], int]], of: Dict[Any, int]) -> None:
        """What was met in a function that is read for one of its calls: a key in it is one, and a call is one, whoever calls"""
        if len(self.once_more) < MOST_COPIED:
            self.once_more += [(one, of[one], i == 2) for i in (2, 3) for one in before[i][0][before[i][1]:] if one in of]
            made = set(before[1][0][before[1][1]:])
            self.once_more += [(one, of[one], False) for call in before[0][0][before[0][1]:] for one in map(self.unspread, call[2]) if one in made and one in of]
        for call in before[0][0][before[0][1]:]:
            self.call_inside(call, of)

    def call_inside(self, call: Tuple[Any, Any, List[Any], Dict[str, Any]], of: Dict[Any, int]) -> None:
        """A call in a function that is read for one of its calls: run(a) { window[un(a)](x) } looks up another name each time"""
        for one in (call[1], *call[2], *call[3].values()):
            one = self.unspread(one)
            if one in of and self.inside_calls < MOST_COPIED:
                self.inside_calls += 1
                self.inside.setdefault(one, []).append(of[one])

    def unspread(self, arg: Any) -> Any:
        return arg

    def name_of(self, callee: Any) -> str:
        """What is called, as it is written: run, of a.run(b)"""
        raise NotImplementedError

    def can_run(self, texts: Set[str]) -> bool:
        """Does the program give one of these texts to something that runs commands, by its name or by what is known of it, alone or with more around it?"""
        seen: Dict[str, bool] = {}                                  # a text -> is one of these in it?
        met: Dict[int, int] = {}                                    # a place that was looked at -> how deep it stood in what a call was given
        shortest = min(map(len, texts), default=0)

        def is_in(text: Optional[str]) -> bool:
            if text is None or len(text) < shortest:
                return False
            if text not in seen:
                shown = self.as_letters(text)
                seen[text] = text in texts or any(one in text for one in texts) or shown != text and any(one in shown for one in texts)
            return seen[text]

        def holds(first: Optional[int]) -> bool:
            level = [] if first is None else [first]
            for deep in range(4):                                   # (a list in a list, in an object)
                level, places = [], [at for at in dict.fromkeys(level) if met.get(at, 4) > deep]
                for at in places:
                    if at not in met and (any(a[0] == "s" and is_in(a[1]) for a in self.s.held[at]) or any(map(is_in, self.text_with_gaps(at)))):
                        return True
                    met[at] = deep
                    for a in self.s.held[at]:
                        if a[0] in ("l", "o"):
                            level += self.s.lists[a[1]] if a[0] == "l" else self.fields_in(a)
            return False

        def runs(callee: Any) -> bool:
            names = [self.name_of(callee)] + [a[1] for a in self.s.held[self.of[callee]] if a[0] == "f" and isinstance(a[1], str)] if callee in self.of else [self.name_of(callee)]
            return self.is_wanted(self.of.get(callee), *self.inside.get(callee, ())) is not None or any(_RUNS_THEM_RE.search(name) for name in names)
        return bool(texts) and any(holds(self.of.get(self.unspread(arg))) for _, callee, args, named in self.calls for arg in (*args, *named.values()) if runs(callee))

    def fields_in(self, atom: Atom) -> List[int]:
        """What stands in an object now, under a name, a number or a name that nobody knows"""
        held = self.s.objects[atom[1]]
        return [*held.fields.values(), held.other, *([] if held.numbered is None else [held.numbered])]

    def wanted_of(self, node: Any) -> Optional[str]:
        """The dangerous function that can stand here. Where a file could not be read exactly, all that ever goes through a name stands there together: a
        place with that many things says nothing of any of them. (But where the file puts the name of one together, it is told of)"""
        at = self.of.get(node)
        found = self.is_wanted(at, *self.inside.get(node, ()))
        if found is None or at is None or not self.is_loose or self.names_put_together():
            return found
        if self.things_at(at) <= MOST_AT_A_CALL and not (found == "Function" and self.comes_by_constructor(at)):
            return found
        return found if self.is_told_here(node, at) else None

    def is_told_here(self, node: Any, at: int) -> bool:
        """What was fetched under a name that nobody can follow is told of once among such places, for each place where it was fetched"""
        guessed = []
        for a in self.s.held[at]:
            while a[0] == "b" and len(a) > 2 and a[2] != "bind":
                a = a[1]
            if a[0] == "f" and a[1] in self.guesses:
                guessed.append(a[1])
        return any([self.told_once.setdefault(name, node) is node for name in guessed])

    def things_at(self, at: int) -> int:
        """How many functions and objects can stand here"""
        return sum(a[0] not in "sn#ek" for a in self.s.held[at])

    def names_put_together(self) -> bool:
        """Is the name of a dangerous function made of parts anywhere in this file?"""
        if self.puts_names is None:
            names, held, self.puts_names, keys = {full.rpartition(".")[2] for full in self.wanted} | {"constructor"}, self.s.held, False, self.keys_there()
            for node, at in self.of.items():
                made = {a[1] for a in held[at] if a[0] == "s" and a[1] in names} if self.makes_a_text(node) else set()
                if made & keys and self.only_hands_it_on(node):
                    made -= keys
                if made and not made <= {a[1] for one in self.each_below(node) if one is not node and one in self.of for a in held[self.of[one]] if a[0] == "s"}:
                    self.puts_names = True
                    break
        return self.puts_names

    def makes_a_text(self, node: Any) -> bool:
        """a + b, f(a), `${a}b`: and not one that only hands on what it is given"""
        return type(node).__name__ in ("BinOp", "Call", "JoinedStr", "AugAssign") or getattr(node, "kind", "") in ("BinaryExpression", "CallExpression", "TemplateLiteral") or \
            getattr(node, "kind", "") == "AssignmentExpression" and node.operator != "="

    def is_too_large(self, most: Most) -> bool:
        """Is this reading sure to stop before it is done with the file?"""
        return False

    def is_anything(self, node: Any, said: str) -> bool:
        """In a file that could not be read exactly: can a part of this text be many functions and things as well? Then it is no key that somebody
        wrote. (A command is one, whatever else can stand there, and so is a text that the file puts together)"""
        def is_noise(at: int) -> bool:
            return self.things_at(at) > MOST_BESIDE_A_TEXT and all(a[0] != "s" or a[1] is None or a[1] in self.text_ for a in self.s.held[at])
        return self.is_loose and not looks(said)[1] and any(is_noise(self.of[one]) for one in self.each_below(node) if self.of.get(one) is not None)

    def comes_by_constructor(self, at: int) -> bool:
        """Is this only Function because it is x.constructor, and x can be other things than functions as well?"""
        if not self.by_constructor or _FUNCTION not in self.s.held[at]:
            return False
        comes_from, todo, met = self.sources(), [at], {at}
        while todo:
            one = todo.pop()
            before = [slot for slot in comes_from.get(one, ()) if _FUNCTION in self.s.held[slot]]
            if any(all(self.gives_function(atom, ("s", "constructor")) for atom in self.s.held[slot]) for slot in self.by_constructor.get(one, ())) or \
                    not before and one not in self.by_constructor:
                return False
            todo += [slot for slot in before if slot not in met]
            met.update(before)
        return True

    def sources(self) -> Dict[int, List[int]]:
        """What flows into each place. Asked when all is read"""
        if self.comes_from is None:
            self.comes_from = {}
            for source, targets in enumerate(self.s.flows):
                for target in targets:
                    self.comes_from.setdefault(target, []).append(source)
        return self.comes_from

    def is_wanted(self, *slots: Optional[int]) -> Optional[str]:
        todo, names, met = [at for at in slots if at is not None], set(), set()        # type: ignore[var-annotated]
        lost = False
        while todo:
            slot = todo.pop()
            if slot in met:
                continue
            met.add(slot)
            for a in self.s.held[slot]:
                while a[0] == "b" and a[2] != "bind":               # f.call(null, x)
                    a = a[1]
                if a[0] == "f" and self.guesses.get(a[1], a[1]) in self.wanted:
                    if len(a) > 2:
                        lost = True
                    else:
                        names.add(self.guesses.get(a[1], a[1]))
                elif a[0] == "p":                                   # partial(f)(x)
                    todo.append(a[1])
        if lost and not names:                                      # (nobody can say if this is one of them: that is no finding, but it is said)
            self.short = True
        return self.worst if self.worst in names else min(names) if names else None


# ---------------------------------------------------------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------------------------------------------------------

def _roads(names: Iterable[str], more: Iterable[str]) -> FrozenSet[str]:
    """The names, and each part of a name that leads to one."""
    out = set(more)
    for name in names:
        parts = name.split(".")
        out.update(".".join(parts[:i]) for i in range(1, len(parts) + 1))
    return frozenset(out)


# they only look at a function that they are given
_PY_LOOKS = ("inspect.signature", "inspect.getdoc", "inspect.getsource", "inspect.getfile", "inspect.getmodule", "inspect.isfunction", "inspect.isbuiltin",
             "inspect.isclass", "inspect.ismethod", "inspect.isroutine", "inspect.iscoroutinefunction", "inspect.isgeneratorfunction")
# they change the list that they are given, and in what order its items stand then is not followed. True: they give one of them
_PY_STIRS = {"random.shuffle": False, "heapq.heapify": False, "heapq.heappush": False, "heapq.heappop": True, "heapq.heappushpop": True, "heapq.heapreplace": True,
             "bisect.insort": False, "bisect.insort_left": False, "bisect.insort_right": False}
_PY_ONLY_LOOKS = frozenset(("isinstance", "id", "repr", "print", "type", "hasattr", "callable", "setattr", "len", "issubclass", "property", "dir", "hash", "bool"))
_PY_HELPERS = (*_PY_LOOKS, *_PY_STIRS, "struct.pack_into", "getattr", "__import__", "globals", "locals", "vars", "map", "filter", "list", "tuple",
               "reversed", "next", "iter", "dict", "sorted", "importlib.import_module", "importlib.__import__", "sys.modules", "functools.partial", "functools.reduce", "operator.attrgetter",
               "operator.itemgetter", "operator.methodcaller", "operator.concat", "operator.add", "asyncio.to_thread", "threading.Thread",
               "asyncio.create_subprocess_shell", "collections.namedtuple", "types.SimpleNamespace", "argparse.Namespace", "pkgutil.resolve_name", "pydoc.locate", "dir", "zip", "enumerate", "range", "max", "min", "len", "itertools.chain",
               "itertools.chain.from_iterable", "itertools.zip_longest", "itertools.accumulate", "itertools.islice", "str.maketrans", "bytes.maketrans", "random.choice",
               "copy.copy", "copy.deepcopy", "copy.replace", "dataclasses.replace", "contextlib.nullcontext", "string.Template", "operator.getitem", "slice", *sorted(jh_pytext.FUNCTIONS))
_PY_BUILTINS = frozenset(name for name in _PY_HELPERS if "." not in name) | {"eval", "exec"}
_PY_TEXT = jh_pytext.METHODS
_PY_OF = {"n": jh_pytext.NUMBER_METHODS, "x": frozenset(("sub", "subn", "split", "findall", "finditer", "match", "search", "fullmatch")),       # of a number, a pattern, a template
          "y": frozenset(("substitute", "safe_substitute"))}
_PY_FOUND = frozenset(("group", "groups", "groupdict", "start", "end", "span", "expand"))         # of what a pattern found
# functions that make a text of their arguments: when these are none that is known, it can be any
_PY_MAKES = ("codecs.encode", "base64.b64encode", "base64.b32encode", "base64.b16encode", "base64.a85encode", "base64.b85encode", "base64.encodebytes", "base64.decodebytes",
             "binascii.hexlify", "binascii.b2a_hex", "binascii.b2a_base64", "re.sub", "html.unescape", "zlib.decompress", "gzip.decompress", "bz2.decompress",
             "lzma.decompress", "quopri.decodestring", "ast.literal_eval", "json.loads", "textwrap.dedent", "urllib.parse.quote", "urllib.parse.unquote_plus", "urllib.parse.unquote_to_bytes", "struct.pack", "operator.mod", "operator.mul",
             "re.findall", "re.split", "textwrap.wrap", "struct.unpack")


# functions that need no module and give the same for the same arguments, whenever the program runs
_PY_CLOSED = frozenset(("abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes", "chr", "complex", "dict", "divmod", "enumerate", "filter", "float", "format", "frozenset",
                        "getattr", "hex", "int", "isinstance", "iter", "len", "list", "map", "max", "memoryview", "min", "next", "object", "oct", "ord", "pow", "range", "repr",
                        "reversed", "round", "set", "slice", "sorted", "str", "sum", "tuple", "type", "zip", "dir", "vars", "eval", "exec", "__builtins__", "True", "False", "None"))
_PY_NAMED = frozenset(("__name__", "__qualname__", "__doc__"))
_PY_LOOPS = (ast.For, ast.AsyncFor, ast.While)


_PY_SIGNS: Dict[type, str] = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul", ast.Mod: "mod", ast.BitOr: "or", ast.BitAnd: "and", ast.BitXor: "xor", ast.RShift: "rshift",
                              ast.LShift: "lshift", ast.MatMult: "matmul", ast.Div: "truediv", ast.FloorDiv: "floordiv", ast.Pow: "pow"}
_PY_ENUMS = frozenset(("Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"))
_PY_COMPARES: Dict[type, Callable[[Any, Any], Any]] = {
    ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b, ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b, ast.Is: lambda a, b: a == b,
    ast.IsNot: lambda a, b: a != b, ast.Lt: lambda a, b: a < b, ast.LtE: lambda a, b: a <= b, ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b}
_JS_COMPARES: Dict[str, Callable[[Any, Any], Any]] = {
    "===": lambda a, b: type(a) is type(b) and a == b, "!==": lambda a, b: type(a) is not type(b) or a != b, "==": lambda a, b: str(a) == str(b),
    "!=": lambda a, b: str(a) != str(b), "<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b, ">=": lambda a, b: a >= b}


def _changing(body: Any, children: Callable[[Any], Iterable[Any]], changes: Callable[[Any], bool]) -> Tuple[List[Any], List[Any]]:
    """The expressions in this one that depend on something that changes, outer ones first (the whole always counts), and those right
    below them that do not."""
    above: Dict[int, Any] = {}
    order, marked, i = [body], {id(body)}, 0
    while i < len(order) and i < 4 * MOST_WRITTEN:
        for child in children(order[i]):
            above[id(child)] = order[i]
            order.append(child)
        i += 1
    for one in order:
        if changes(one):
            while id(one) not in marked:
                marked.add(id(one))
                one = above[id(one)]
    return [one for one in order if id(one) in marked], [one for one in order[1:] if id(one) not in marked and id(above[id(one)]) in marked]


_CHANGING = frozenset(("plus", "-", "*", "/", "%", "^", "|", "&", "<<", ">>", ">>>", "**"))         # x.a ^= 7
_PUTS = frozenset(("append", "extend", "insert", "push", "unshift", "splice", "fill", "copyWithin"))      # they put something into a list


# what these give is no text, and nothing that holds one
_PY_NO_TEXT = frozenset(("object", "super", "property", "staticmethod", "classmethod", "isinstance", "issubclass", "callable", "hasattr", "id", "hash", "len", "float", "bool",
                         "complex", "int", "ord", "abs", "round", "sum", "print", "setattr", "delattr", "all", "any", "set", "frozenset", "dict", "enumerate", "zip", "range",
                         "type", "globals", "locals"))
_PY_NO_TEXTS = (tuple, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.Dict, ast.Set, ast.DictComp, ast.SetComp, ast.Compare)


def _path_of(node: Any) -> Optional[str]:
    """t, self.t, t["a"].b: a place that is the same one in every turn of a loop, as one word"""
    parts: List[str] = []
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Constant):
            return None
        parts.append(node.attr if isinstance(node, ast.Attribute) else repr(node.slice.value))      # type: ignore[attr-defined]
        node = node.value
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else None


def _is_among(path: Optional[str], known: AbstractSet[str]) -> bool:
    """Is it one of these places, or a field (".t") that a class begins with?"""
    return path is not None and (path in known or "." in path and "." + path.rpartition(".")[2] in known)


def _gathered(tree: ast.AST) -> None:
    """for c in codes: s += chr(c)  is read as  s += "".join([chr(c) for c in codes]), and  items.append(c)  likewise: in the order
    in which the loop goes. Only where a loop does nothing else, and only for a text or a list that begins as one."""
    texts: Set[str] = set()
    lists: Set[str] = set()
    put: Dict[Any, int] = collections.Counter()

    def begins(path: Optional[str], value: Any) -> None:
        if path is None:
            return
        if isinstance(value, ast.Constant) and isinstance(value.value, (str, bytes)) or isinstance(value, ast.JoinedStr):
            texts.add(path)
        elif isinstance(value, ast.List) and not value.elts:
            lists.add(path)
        elif isinstance(value, ast.Dict):                           # t = {"a": ""}
            for key, one in zip(value.keys, value.values):
                if isinstance(key, ast.Constant) and isinstance(one, (ast.Constant, ast.List)):
                    begins(path + "." + repr(key.value), one)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            begins(_path_of(node.targets[0] if isinstance(node, ast.Assign) else node.target), node.value)
        elif isinstance(node, ast.ClassDef):
            for one in node.body:
                target = one.targets[0] if isinstance(one, ast.Assign) else one.target if isinstance(one, ast.AnnAssign) else None
                if isinstance(target, ast.Name):
                    begins("." + target.id, one.value)              # type: ignore[attr-defined]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _PUTS:
            put[_path_of(node.func.value)] += 1
    if not texts and not lists:
        return
    used: Dict[Any, int] = collections.Counter()                    # (function, name) -> how often it stands there
    todo: List[Tuple[Any, Tuple[Any, ...]]] = [(tree, (tree,))]
    bodies = []
    while todo:
        node, homes = todo.pop()
        if isinstance(node, ast.Name):
            used.update((home, node.id) for home in homes[-8:])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            homes += (node,)
        for field in ("body", "orelse", "finalbody"):
            body = getattr(node, field, None)
            if isinstance(body, list) and any(type(one) is ast.For for one in body):
                bodies.append((node, field, body, homes[-1]))
        todo += [(n, homes) for n in ast.iter_child_nodes(node)]
    for node, field, body, home in reversed(bodies):                # (inner ones first)
        setattr(node, field, [new for one in body for new in (_gather(one, texts, lists, put, lambda name, home=home: used[home, name])    # type: ignore[misc]
                                                              if type(one) is ast.For else (one,))])


class _PutIn(ast.NodeTransformer):
    """n = ord(c); s += chr(n - 1)  is  s += chr(ord(c) - 1)"""

    def __init__(self, lets: Dict[str, ast.expr]) -> None:
        self.lets, self.size = lets, 0

    def visit_Name(self, node: ast.Name) -> Any:
        value = self.lets.get(node.id)
        if value is None:
            return ast.copy_location(ast.Name(id=node.id, ctx=node.ctx), node)
        self.size += sum(1 for _ in ast.walk(value))
        if self.size > 4 * SMALL:
            raise _TooMuch
        return copy.deepcopy(value)


def _gather(loop: ast.For, texts: Set[str], lists: Set[str], put: Dict[Any, int], used: Callable[[str], int]) -> List[ast.stmt]:
    out: List[ast.stmt] = []
    names: Set[Optional[str]] = set()
    turns = {n.id for n in ast.walk(loop.target) if isinstance(n, ast.Name)}
    lets: Dict[str, ast.expr] = {}
    todo, tests = list(loop.body), []
    if len(todo) > 12 or loop.orelse:
        return [loop]

    def put_in(value: Any) -> Any:
        return _PutIn(lets).visit(copy.deepcopy(value)) if lets else value

    def of_two(test: Any, one: Any, two: Any) -> Any:
        """if a: s += b     else: s += c     is  s += b if a else c"""
        if type(one) is not type(two) or not isinstance(one, (ast.Assign, ast.AugAssign)):
            return None
        same = [ast.dump(n.target if isinstance(n, ast.AugAssign) else n.targets[0]) for n in (one, two)]
        if same[0] != same[1] or isinstance(one, ast.AugAssign) and type(one.op) is not type(two.op):
            return None
        value = ast.copy_location(ast.IfExp(test=test, body=one.value, orelse=two.value), one)
        return ast.copy_location(ast.AugAssign(target=one.target, op=one.op, value=value) if isinstance(one, ast.AugAssign) else
                                 ast.Assign(targets=one.targets, value=value), one)
    try:
        while todo:
            one = todo.pop(0)
            if isinstance(one, ast.If):
                if len(one.body) == len(one.orelse) == 1:
                    one = of_two(one.test, one.body[0], one.orelse[0])
                elif not one.orelse and not out and (not todo or len(one.body) == 1 and isinstance(one.body[0], ast.Continue)):
                    tests.append(put_in(one.test if not todo or not isinstance(one.body[0], ast.Continue) else ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=one.test), one.test)))
                    todo = todo or list(one.body)
                    continue
                elif not one.orelse and len(one.body) == 1 and isinstance(one.body[0], ast.Assign) and isinstance(one.body[0].targets[0], ast.Name) and \
                        one.body[0].targets[0].id in lets:
                    name = one.body[0].targets[0]
                    one = of_two(one.test, one.body[0], ast.copy_location(ast.Assign(targets=[name], value=ast.copy_location(ast.Name(id=name.id, ctx=ast.Load()), name)), name))
                if one is None or isinstance(one, ast.If):
                    return [loop]
            value: Optional[ast.expr] = None
            if isinstance(one, ast.Assign) and len(one.targets) == 1 and isinstance(one.targets[0], ast.Name) and \
                    (one.targets[0].id in lets or not any(isinstance(n, ast.Name) and n.id == one.targets[0].id for n in ast.walk(one.value))) or \
                    isinstance(one, ast.AugAssign) and isinstance(one.target, ast.Name) and one.target.id in lets:
                name = one.targets[0].id if isinstance(one, ast.Assign) else one.target.id          # n = ord(c)
                given = one.value if isinstance(one, ast.Assign) else ast.copy_location(ast.BinOp(left=ast.copy_location(ast.Name(id=name, ctx=ast.Load()), one), op=one.op, right=one.value), one)
                there = [n for n in ast.walk(loop) if isinstance(n, ast.Name) and n.id == name]
                if name not in lets and (used(name) != len(there) or any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(given))):
                    return [loop]                                   # (it is read behind the loop, or in the next turn)
                lets[name] = put_in(given)
                continue
            if lets:
                one = put_in(one)
            made_one = _gathers(one, texts, lists, put)
            path = _path_of(made_one[0]) if made_one is not None else None
            if made_one is None or path is None or path in names or path.partition(".")[0] in turns:
                return [loop]
            names.add(path)
            out += _in_a_row(loop, *made_one, list(tests), _is_among(path, texts))
    except _TooMuch:
        return [loop]
    size = 0
    for one in out:
        row = one.value.args[0] if isinstance(one, ast.AugAssign) else one.value            # type: ignore[attr-defined]
        for inner in itertools.chain(ast.walk(row.elt), *map(ast.walk, tests)):
            size += 1
            if size > 4 * SMALL or isinstance(inner, (ast.Name, ast.Attribute, ast.Subscript)) and _path_of(inner) in names:
                return [loop]
    return out or [loop]


def _gathers(one: ast.stmt, texts: Set[str], lists: Set[str], put: Dict[Any, int]) -> Optional[Tuple[ast.expr, ast.expr]]:
    """s += c,  s = s + c,  items.append(c): the name, the field or the entry, and what is put behind it"""
    name: Optional[ast.expr] = None
    value: Optional[ast.expr] = None
    if isinstance(one, ast.AugAssign) and isinstance(one.op, ast.Add) and _is_among(_path_of(one.target), texts):
        name, value = one.target, one.value
    elif isinstance(one, ast.Assign) and len(one.targets) == 1 and _is_among(_path_of(one.targets[0]), texts) and \
            isinstance(one.value, ast.BinOp) and isinstance(one.value.op, ast.Add) and _path_of(one.value.left) == _path_of(one.targets[0]):
        name, value = one.targets[0], one.value.right
    elif isinstance(one, ast.Expr) and isinstance(one.value, ast.Call) and isinstance(one.value.func, ast.Attribute) and one.value.func.attr == "append" and \
            len(one.value.args) == 1 and not one.value.keywords:
        name, value = one.value.func.value, one.value.args[0]
        if not _is_among(_path_of(name), lists) or put[_path_of(name)] != 1:
            return None
    return None if value is None or name is None or isinstance(value, ast.Starred) else (name, value)


def _in_a_row(loop: ast.For, name: ast.expr, value: ast.expr, tests: List[ast.expr], text: bool) -> List[ast.stmt]:
    row = ast.ListComp(elt=value, generators=[ast.comprehension(target=loop.target, iter=loop.iter, ifs=tests, is_async=0)])
    target: Any = ast.Name(id=name.id, ctx=ast.Store()) if isinstance(name, ast.Name) else copy.deepcopy(name)
    target.ctx = ast.Store()
    if text:
        made: ast.stmt = ast.AugAssign(target=target, op=ast.Add(),
                                       value=ast.Call(func=ast.Attribute(value=ast.Constant(value=""), attr="join", ctx=ast.Load()), args=[row], keywords=[]))
    else:
        made = ast.Assign(targets=[target], value=row)
    for new in ast.walk(made):
        if not hasattr(new, "lineno") and isinstance(new, (ast.expr, ast.stmt)):
            ast.copy_location(new, value)
    return [made]


# expressions that put a text together, and the texts by which something is looked up on the road to such a function
_ONE_TEXT_RE = re.compile(r"""(?s)[A-Za-z]{0,2}(?:\"\"\"[^"\\]*(?:(?:\\.|"(?!""))[^"\\]*)*\"\"\"|'''[^'\\]*(?:(?:\\.|'(?!''))[^'\\]*)*'''|"""
                          r"""(?!\"\"\"|''')(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'))""")
_PY_PUTS = frozenset((ast.BinOp, ast.AugAssign, ast.JoinedStr, ast.Call, ast.Subscript))
# what is called like this can run a command that it is given: subprocess.run, execSync, conn.exec_command, $`...`
_RUNS_THEM_RE = re.compile(r"(?:^|[._$]|(?<=[a-z])(?=[A-Z]))(?:(?i:system|popen|exec|spawn|shell|check_output|getoutput|getstatusoutput|command|passthru|invoke)|"
                           r"(?i:sh|bash|zsh|run|call|cmd)(?:(?![a-z])|(?i:cmd|command|shell|script|sh)))|\$\Z")
_PY_ASKED = frozenset(part for name in ("eval", "exec", "os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput", "subprocess.getoutput", "subprocess.getstatusoutput",
                                        "pickle.loads", "marshal.loads", "__builtins__", "builtins", "__globals__", "__dict__", "__self__", "modules", *_PY_HELPERS)
                      for part in (name, *name.split(".")))


def _is_objects_own(call: Any, name: str) -> bool:
    """object.__setattr__(self, "a", "b")"""
    func = call.func
    return len(call.args) == 3 and isinstance(func, ast.Attribute) and func.attr == name and isinstance(func.value, ast.Name) and func.value.id == "object"


def _fields_of(node: Any) -> List[str]:
    """@dataclass: what it is given, in this order; what is only given by its name stands at the end"""
    rows: List[str] = []
    by_name: List[str] = []
    named = False
    for one in node.body:
        if isinstance(one, ast.AnnAssign) and isinstance(one.target, ast.Name):
            noted = one.annotation.value if isinstance(one.annotation, ast.Subscript) else one.annotation
            kind = getattr(noted, "attr", getattr(noted, "id", ""))
            said = {given.arg: getattr(given.value, "value", None) for given in one.value.keywords} if isinstance(one.value, ast.Call) else {}
            named = named or kind == "KW_ONLY"
            if kind not in ("ClassVar", "KW_ONLY") and said.get("init") is not False:
                (by_name if said.get("kw_only", named) is True else rows).append(one.target.id)
    return rows + by_name


class _Python(_Language):

    def puts_behind(self, node: Any) -> Any:
        return node.value if isinstance(node, ast.AugAssign) else None
    wanted = frozenset(("eval", "exec", "os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput",
                        "subprocess.getoutput", "subprocess.getstatusoutput", "pickle.loads", "pickle.load", "marshal.loads", "marshal.load"))
    known = _roads(wanted, _PY_HELPERS) | _roads((*_PY_HELPERS, *(kind + "." + name for kind in ("str", "bytes") for name in _PY_TEXT), *jh_pytext.CONSTANTS), ())
    modules = frozenset(name.split(".")[0] for name in known if "." in name) - {"str", "bytes", "bytearray"}
    sought_for = _PY_ASKED
    worst = "eval"
    by_any_name = True
    list_join = False

    def __init__(self, tree: ast.AST, offset: Callable[[int, int], int]) -> None:
        super().__init__()
        self.offset = offset
        self.names: Dict[Tuple[int, str], int] = {}
        self.fields: Dict[str, int] = {}
        self.nodes_of_super: Dict[int, Set[int]] = {}               # the slot of a super() -> the classes whose method it stands in
        self.order_of: Dict[int, List[str]] = {}                    # function -> its arguments, in their order
        self.given_back: Dict[int, List[ast.AST]] = {}              # what a function returns
        self.class_of: Dict[int, int] = {}                          # a class, by its number among the functions -> its object
        self.classes_written: Dict[int, Any] = {}                   # ... and the other way round, as it is written
        self.own_fields: Dict[int, Set[int]] = {}                   # the slot of self.name -> the classes that write it
        self.as_functions: Dict[Any, List[ast.AST]] = {}            # [f(x) for x in y if g(x)]: f(x), and g(x), as functions of x
        self.apart: Set[Any] = set()                                # those that are read as such
        self.by_name: Dict[Tuple[Atom, Atom], Dict[Atom, int]] = {}             # __getattr__ of an object: what is asked for -> what it says
        self.asking = 0
        self.own_rows: Dict[Atom, int] = {}                         # an object that can be gone through -> what it gives
        self.tree = tree

    def makes(self, node: Any) -> bool:
        return type(node) in _PY_PUTS or getattr(node, "attr", getattr(node, "id", None)) in _PY_NAMED         # (A.__doc__ is text of the file, and no text in it)

    # Whose name is it? The function that assigns it, or the one around that, or the module.
    def build(self) -> None:
        tree = self.tree
        order: List[Tuple[ast.AST, int]] = []
        self.around: Dict[int, int] = {}
        self.general: Dict[int, int] = {}                           # a function in a class -> the same without self
        self.static: Set[int] = set()                               # those that are given no self
        self.of_the_class: Set[int] = set()                         # those that are given the class
        self.known_selves: Set[int] = set()                         # what self is where a method is read for one object
        self.rows_of: Dict[Atom, List[str]] = {}                    # @dataclass: the names of what it is given
        self.enums: Set[int] = set()
        self.operators: Set[str] = set()                            # add, radd, iadd: what the classes of this file have a function for
        self.asks_first: Set[str] = set()
        self.named: Dict[int, Dict[str, Optional[int]]] = {}        # function -> its arguments, by their names
        self.by_number += [self.order_of, self.named]
        self.bound: Dict[int, Set[str]] = {0: set()}
        self.thrown = self.s.slot()                                 # what is raised anywhere
        self.classes: Set[int] = set()
        self.again: Set[int] = set()                                # what is done more than once: x += "a" in a loop
        shared: Dict[int, Set[str]] = {}
        self.names_outside: Dict[int, Set[str]] = {}
        returns: Dict[int, int] = {}
        todo: List[Tuple[ast.AST, int]] = [(tree, 0)]
        count = 0
        while todo:
            node, home = todo.pop()
            order.append((node, home))
            kind = type(node)
            if kind in _PY_LOOPS and id(node) not in self.again:    # (a loop in a loop has been walked with it)
                self.again.update(id(n) for n in ast.walk(node) if type(n) in (ast.AugAssign, ast.Yield, ast.YieldFrom) or type(n) in _PY_LOOPS or
                                  type(n) is ast.Call and type(n.func) is ast.Attribute)
            if kind is ast.Call:
                self.callees.add(node.func)
            if kind is ast.Name and isinstance(node.ctx, (ast.Store, ast.Del)):
                self.bound[home].add(node.id)
            elif kind.__name__ in ("MatchAs", "MatchStar", "ExceptHandler") and node.name:
                self.bound[home].add(node.name)
            elif kind in (ast.Global, ast.Nonlocal):
                shared.setdefault(home, set()).update(node.names)
                if kind is ast.Global:
                    self.names_outside.setdefault(home, set()).update(getattr(node, "names"))
            elif kind in (ast.Import, ast.ImportFrom):
                self.bound[home].update((a.asname or a.name.split(".")[0]) for a in node.names)
            if kind in (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef):
                if kind is not ast.Lambda:
                    self.bound[home].add(node.name)
                count += 1
                inner = count
                self.around[inner], self.bound[inner] = home, set()
                if home in self.classes and kind is not ast.Lambda:
                    self.tells = self.tells or node.name in self.says
                    if node.name[:2] == "__" and re.sub(r"\A[ri]", "", node.name.strip("_")) in _PY_SIGNS.values():
                        self.operators.add(node.name.strip("_"))
                    how = self.decorated(node)
                    if how & {"property", "cached_property", "setter"}:
                        self.asks_first.add(("%set " if "setter" in how else "%get ") + node.name)
                self.of[node] = inner                               # (its number, until its slot is made below)
                if kind is ast.ClassDef:
                    self.classes.add(inner)
                    todo += [(n, home) for n in node.bases + [k.value for k in node.keywords] + node.decorator_list] + [(n, inner) for n in node.body]
                    continue
                a = node.args
                for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                    self.bound[inner].add(arg.arg)
                returns[inner] = self.s.slot()
                todo += [(n, home) for n in list(a.defaults) + [d for d in a.kw_defaults if d] + getattr(node, "decorator_list", [])]
                todo += [(n, inner) for n in ([node.body] if kind is ast.Lambda else node.body)]
                continue
            todo += [(n, home) for n in ast.iter_child_nodes(node)]
        for home, names in shared.items():
            self.bound[home] -= names
        self.returns = returns
        self.unless = {}                                            # if a: return b     and what stands behind it
        for one, _ in order:
            for rows in (getattr(one, "body", None), getattr(one, "orelse", None), getattr(one, "finalbody", None)):
                if isinstance(rows, list):
                    self.unless.update((n, rows[i + 1:]) for i, n in enumerate(rows[:-1]) if isinstance(n, ast.If))
        self.inner_of = inner_of = {node: number for node, number in self.of.items()}
        self.function_of = {number: node for node, number in inner_of.items()}
        self.of = self.whole_of = {}
        self.renamed(order)
        self.yields: Dict[int, List[Any]] = {}                      # what a function hands out one by one
        self.hands_out = {home for one, home in order if isinstance(one, (ast.Yield, ast.YieldFrom))}
        for node, home in reversed(order):                          # what a node is made of comes before it
            self.compile(node, home, inner_of)
        for (at, sources) in self.stands_for:                       # a name behind a branch or a loop
            for one in sources:
                self.values.give(at, one)
                self.s.flow(self.of[one], at)
        self.taught()
        for home in self.hands_out & self.returns.keys():
            given = self.yields.get(home, [])
            given.sort(key=lambda n: (n.lineno, n.col_offset))
            self.given_back.setdefault(home, []).extend(n.value for n in given)
            loose = any(id(n) in self.again for n in given)
            self.spread_out([ast.Starred(value=n.value, ctx=ast.Load()) if isinstance(n, ast.YieldFrom) else n.value for n in given],
                            lambda items, more, home=home, loose=loose: self.handed_out(home, items, self.returns[home], loose or more))

    def renamed(self, order: List[Tuple[ast.AST, int]]) -> None:
        """x = f(x); x = g(x): every x of its own (jh_versions). The second one is called x and a sign that no name can have, and 1."""
        self.before: Dict[Any, Tuple[ast.Name, bool]] = {}          # x += 1 -> what x was, and whether it builds on itself in a loop
        self.stands_for: List[Tuple[int, List[ast.Name]]] = []
        self.joins_in: Dict[int, List[Tuple[str, List[Tuple[int, str]]]]] = {}      # function -> the same, by name
        bodies = {0: self.tree, **{number: node for node, number in self.inner_of.items() if number not in self.classes}}
        try:
            told = jh_versions.in_python(order, self.whose, self.classes, bodies, set())
        except jh_versions.TooMany:
            return
        if told is None:
            return

        def called(one: Tuple[Tuple[int, str], int]) -> str:
            (home, name), version = one
            name = "%s\x01%d" % (name, version) if version else name
            self.bound[home].add(name)
            return name

        def new(one: Tuple[Tuple[int, str], int]) -> ast.Name:
            made = ast.Name(id=called(one), ctx=ast.Load())
            self.of[made] = self.name(one[0][0], made.id)           # type: ignore[assignment]
            return made
        for node, one in told.place.items():
            node.id = called(one)
        self.before = {node: (new(one), node in told.grows) for node, one in told.before.items()}
        self.stands_for = [(self.of[new(one)], [new(other) for other in made_of]) for one, made_of in told.joins.items()]
        for one, made_of in told.joins.items():
            fork = told.sides.get(one)
            self.joins_in.setdefault(one[0][0], []).append(((one[0][0], called(one)), [(other[0][0], called(other)) for other in made_of],
                                                            None if fork is None else (fork[0], {side: (other[0][0], called(other)) for side, other in fork[1].items() if other in made_of})))

    def whose(self, home: int, name: str) -> Optional[int]:
        """The function, class or module that this name belongs to as `home` sees it; None when nothing in the file assigns it."""
        at, first = home, True
        while True:
            if name in self.names_outside.get(at, ()):                  # (global x: not the x of a function around it)
                return 0 if name in self.bound[0] else None
            if name in self.bound[at] and (first or at not in self.classes):
                return at
            if at == 0:
                return None
            at, first = self.around[at], False

    def name(self, home: int, name: str) -> Optional[int]:
        """The slot of a name as `home` sees it"""
        at = self.whose(home, name)
        if at is None:
            return None
        key = (at, name)
        if key not in self.names:
            self.names[key] = self.s.slot()
        return self.names[key]

    # -- objects ---------------------------------------------------------------------------------------------------------------

    says = ("__str__", "__repr__", "__format__")

    def decorated(self, node: Any) -> Set[str]:
        """The last names of its decorators"""
        out = set()
        for one in getattr(node, "decorator_list", ()):
            one = one.func if isinstance(one, ast.Call) else one
            out.add(one.id if isinstance(one, ast.Name) else one.attr if isinstance(one, ast.Attribute) else "")
        return out

    def method_for_all(self, number: int) -> int:
        return self.general.get(number, number)

    def read_for_this(self, read: Callable[..., Optional[int]], this: int) -> Callable[[Sequence[Optional[int]]], Optional[int]]:
        self.known_selves.add(this)
        return lambda args: read([this, *args])

    def is_method(self, number: int, node: Any, slot: Optional[int]) -> None:
        """This function stands in a class: called on an object, it is given that first"""
        if number in self.crowds or number in self.general:
            return
        s, how = self.s, self.decorated(node)
        params, gives, rest = s.functions[number]
        if "staticmethod" in how or getattr(node, "name", "") == "__new__":
            self.static.add(number)
            return
        if "classmethod" in how or getattr(node, "name", "") in ("__init_subclass__", "__class_getitem__"):
            self.of_the_class.add(number)
        self.with_this[number] = slot or s.slot()
        made = self.general[number] = len(s.functions)
        s.functions.append((params[1:], gives, rest))
        self.numbered(node, made)
        self.named[made], self.order_of[made] = self.named[number], self.order_of[number][1:]
        if number in self.small:
            size, read, plain = self.small[number]
            self.small[made] = size, lambda args: read([None, *args]), plain

    def its_own(self, a: Atom, made: Atom, field: int) -> None:
        if a[0] != "r" or a[1] in self.static:
            self.s.learn(field, a)
            return
        if a[1] not in self.general and a[1] not in self.owners:    # run = lambda self, name: ...
            self.is_method(a[1], self.node_of.get(a[1]), next(iter(self.s.functions[a[1]][0]), None))
        self.s.learn(field, ("r", self.method_of(a[1], self.thing_of.get(made[1], made) if a[1] in self.of_the_class else made)))

    def first_done(self, kind: Atom, made: Atom, args: List[int], node: Any, named: Optional[Dict[str, int]] = None) -> None:
        got, s = self.s.slot(), self.s
        self.from_class(kind, "__init__", got)
        s.wait(got, lambda f: self.call(node, ("r", self.method_of(f[1], made)), args, dict(named or {}), s.slot())
               if f[0] == "r" and self.first(("new", f, made, node, self.reading, tuple(args))) else None)

    def newly(self, node: Any, atom: Atom, args: List[int], named: Dict[str, int], out: int) -> None:
        """Thing(...)"""
        s, other = self.s, self.s.slot()
        made = self.thing(atom, node, out)
        s.learn(out, made)
        self.first_done(atom, made, args, node, named)
        self.from_class(atom, "__new__", other)

        def by_itself(f: Atom) -> None:
            back = s.slot()
            self.call(node, f, [s.slot(atom), *args], dict(named), back)
            s.wait(back, lambda a: s.learn(out, a) if a[0] in "snlo" and a not in (made, atom) else None)
        s.wait(other, lambda f: by_itself(f) if f[0] == "r" else None)
        rows = self.names_of(atom)
        if atom[1] in self.enums:                                   # Color("red")
            rows = ["value"]
        for name, slot in [*named.items(), *zip(rows, args)]:       # (what makes it does that, wherever that is written)
            s.flow(slot, s.field(made, name))
            if self.grows_somewhere is not False:
                self.changed_at(s.field(made, name), node, None, slot)
        if rows:
            s.learn(out, s.list_of(list(args) + [named.get(name) or s.slot() for name in rows[len(args):]], out))      # (NamedTuple)
            self.by_method(made, "__post_init__", node, [], s.slot())

    def for_a_type(self, said: Any, function: Optional[int]) -> None:
        """@f.register, @f.register(int), f.register(int, g): f(x) can be this function too"""
        at = self.of.get(said.value) if isinstance(said, ast.Attribute) and said.attr == "register" else None
        if at is not None and function is not None:
            self.s.wait(at, lambda a: self.s.flow(function, at) if a[0] == "r" and self.first((said, "register")) else None)

    def by_method(self, made: Atom, name: str, node: Any, args: List[int], out: int) -> None:
        """with one as name: __enter__, one + other: __add__"""
        self.hooked(self.thing_of[made[1]], name, lambda f: self.call(node, ("r", self.method_of(f[1], made)), args, {}, out)
                    if self.first((name, f, made, node, self.reading)) else None)

    def by_sign(self, node: Any, left: Optional[int], right: Optional[int], out: int) -> None:
        """one + other, one += other"""
        s, sign = self.s, _PY_SIGNS.get(type(node.op), "")
        for name, one, other in ((sign, left, right), ("r" + sign, right, left), ("i" + sign, left, right)):
            if name in self.operators and one is not None:
                s.wait(one, lambda a, name=name, other=other: self.by_method(a, "__%s__" % name, node, [other or s.slot()], out) if a[0] == "o" and a[1] in self.thing_of else None)       # type: ignore[misc]

    def names_of(self, kind: Atom, deep: int = 0) -> List[str]:
        """@dataclass: what it is given, in this order"""
        above = [name for _, one in self.parents.get(self.class_key(kind), ()) for name in self.names_of(("o", one), deep + 1)] if deep < 8 else []
        return above + [name for name in self.rows_of.get(kind, ()) if name not in above]

    def above(self, node: Any, home: int, out: int) -> None:
        """super()"""
        while home and self.around[home] not in self.classes:
            home = self.around[home]
        function = self.function_of.get(home)
        a = function.args if function is not None else None
        if a is not None and self.around[home] in self.classes:
            self.nodes_of_super.setdefault(out, set()).add(self.around[home])
        if a is not None and a.posonlyargs + a.args:
            self.s.wait(self.name(home, (a.posonlyargs + a.args)[0].arg), lambda made: self.s.learn(out, ("u", made[1], self.around[home])) if made[0] == "o" else None)

    def field(self, node: ast.Attribute, home: int) -> Optional[int]:
        """self.run and the like: one slot for a name and its field."""
        if not isinstance(node.value, ast.Name) or self.of.get(node.value) in self.known_selves:
            return None
        at = self.name(home, node.value.id.partition("\x01")[0])
        key = "%s.%s" % ("self" if node.value.id in ("self", "cls") else at, node.attr)
        if key not in self.fields:
            self.fields[key] = self.s.slot()
            self.s.aside.add(self.fields[key])
            if at is not None and key[:5] != "self.":
                name = node.value.id.partition("\x01")[0]
                self.name_at[self.fields[key]] = (self.whose(home, name), name), self.name_at.get(at, (None, None))[1]
        if key[:5] == "self.":
            while home and home not in self.classes:
                home = self.around[home]
            self.own_fields.setdefault(self.fields[key], set()).add(home)
        return self.fields[key]

    def stands_for_many(self, slot: int) -> bool:
        kinds = {("of", self.class_of.get(one)) for one in self.own_fields.get(slot, ())}
        owner = self.s.field_of.get(slot, -1)
        if owner in self.generic and owner not in self.thing_of:
            return True
        if owner in self.generic:
            kinds.add(self.class_key(self.thing_of[owner]))
        return super().stands_for_many(slot) or bool(kinds) and self.are_many(kinds)

    def declared_in(self, name: Any) -> Any:
        return self.function_of.get(name[0])

    def bare_call(self, node: Optional[ast.AST]) -> Optional[ast.Call]:
        """ValueError("a", "b"): one of the language's own exceptions, with what it is given"""
        name = node.func.id if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) else ""
        return node if re.search(r"(?:Error|Exception|Exit|Iteration|Interrupt)\Z", name) and not any(name in names for names in self.bound.values()) else None        # type: ignore[return-value]

    def matches(self, pattern: Any, source: Optional[int], home: int, value: ast.AST) -> None:
        """case [a, {"k": b}, *rest]: what each name of a pattern gets"""
        s, kind = self.s, type(pattern).__name__
        if source is None:
            return
        name = getattr(pattern, "name", None) if kind in ("MatchAs", "MatchStar") else getattr(pattern, "rest", None)
        at = self.name(home, name) if name else None
        if at is not None:
            s.flow(source, at)
            self.values.give(at, value)
        if kind == "MatchAs" and pattern.pattern is not None:
            self.matches(pattern.pattern, source, home, value)
        elif kind == "MatchOr":
            for one in pattern.patterns:
                self.matches(one, source, home, value)
        elif kind == "MatchMapping":
            for key, one in zip(pattern.keys, pattern.patterns):
                got = s.slot()
                self.member(source, self.of.get(key), None, got)
                self.matches(one, got, home, value)
        elif kind == "MatchClass":
            for name, one in zip(pattern.kwd_attrs, pattern.kwd_patterns):
                got = s.slot()
                self.member(source, None, name, got)
                self.matches(one, got, home, value)
            for one in pattern.patterns:                            # str(n), or Thing(a, b)
                got = s.slot()
                s.wait(source, lambda a, got=got: s.read(a, None, got) if a[0] == "o" else s.learn(got, a))        # type: ignore[misc]
                self.matches(one, got, home, value)
        elif kind == "MatchSequence":
            star = next((i for i, one in enumerate(pattern.patterns) if type(one).__name__ == "MatchStar"), len(pattern.patterns))
            after = len(pattern.patterns) - star - 1
            for i, one in enumerate(pattern.patterns):
                got = s.slot()
                if i == star:
                    self.rows((source,), lambda given, loose, got=got: s.give_list("rest", given[0][star:len(given[0]) - after], got, None, loose))        # type: ignore[misc]
                else:
                    self.member(source, s.slot(("n", i if i < star else i - len(pattern.patterns))), None, got)
                self.matches(one, got, home, value)

    def assign(self, target: ast.AST, source: Optional[int], home: int, value: Optional[ast.AST] = None) -> None:
        """target = source; `value`: the expression that the source is made of"""
        at = self.name(home, target.id) if isinstance(target, ast.Name) else self.field(target, home) if isinstance(target, ast.Attribute) else None
        if at is not None:
            self.values.give(at, value)
        if isinstance(target, ast.Attribute):
            self.puts[target.value, target.attr] = (value,)
        elif isinstance(target, ast.Subscript):
            self.puts[target.value, str(target.slice.value) if isinstance(target.slice, ast.Constant) else None] = (value,)
        if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            self.also(self.name(home, target.value.id), value, assigned=isinstance(target.slice, ast.Constant))
            self.into_self(target.value, home, value)
        if source is None:                                          # (None, True or a number with a point)
            return
        if at is not None:
            self.s.flow(source, at)
            if isinstance(target, ast.Name) and self.grows_somewhere is not False:
                self.is_given(target, None, 0, at, source)
            if isinstance(target, ast.Attribute):
                self.is_given(target, target.value, self.s.slot(("s", target.attr)), at, source)
        if isinstance(target, ast.Attribute):                       # thing.go = eval; run(thing)
            if at is None:
                self.is_given(target, target.value, self.s.slot(("s", target.attr)), None, source)
            self.is_filled(self.of.get(target.value))
            self.s.wait(self.of.get(target.value), lambda a: self.put_into(self.with_fields(a), target, source) if a[0] in "oar" else None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for i, one in enumerate(target.elts):
                part = self.s.slot()
                if isinstance(one, ast.Starred):
                    end = i + 1 - len(target.elts)
                    self.rows((source,), lambda given, loose, part=part, i=i, end=end: self.s.give_list("rest", given[0][i:end or None], part, None, loose))
                    one = one.value
                else:
                    self.member(source, self.s.slot(("n", i)), None, part)
                self.assign(one, part, home, value)
        elif isinstance(target, ast.Subscript):
            holder, key = self.of.get(target.value), self.of.get(target.slice)
            if holder is not None and isinstance(target.slice, ast.Slice):
                self.cut_out(target, target, source)
            elif holder is not None and key is not None:            # table["a"] = eval
                self.is_filled(holder)
                self.s.wait(holder, lambda atom: self.under_a_key(atom, key, source, lambda k: self.s.put(atom, k, source)) if atom[0] in "oa" else
                            self.changed(atom, target, self.set_step(key, source)) if atom[0] == "l" else None)
                self.bytes_changed(holder, target, self.text_step(lambda text, given: _bytes_changed(text, "__setitem__", given), [key, source]))
                self.is_given(target, target.value, key, None, source)

    def said_by(self, node: Any) -> Optional[str]:
        return ast.dump(node) if isinstance(node, ast.Call) and node.lineno == node.end_lineno and node.end_col_offset - node.col_offset < SMALL else None      # type: ignore[operator]

    def put_into(self, made: Atom, target: Any, source: int) -> None:
        self.s.put(made, ("s", target.attr), source)
        if "%set " + target.attr in self.asks_first and made[1] in self.thing_of:
            got = self.s.slot()
            self.taken(made, ("s", "%set " + target.attr), got, False)
            self.s.wait(got, lambda f: self.give(self.method_of(f[1], made), [source], None, target) if f[0] == "r" and self.first(("set", f, made, target, self.reading, source)) else None)

    grows_somewhere: Optional[bool] = None          # is there an  x.a += "b"  in the file?

    def is_given(self, target: Any, owner: Any, key: int, held: Optional[int], source: int) -> None:
        """What a field held before something is put behind it"""
        if self.grows_somewhere is None:
            self.grows_somewhere, self.growing = False, set()
            for one in ast.walk(self.tree):
                for to in one.targets if isinstance(one, ast.Assign) else [one.target] if isinstance(one, ast.AugAssign) and isinstance(one.op, ast.Add) else ():
                    if isinstance(to, (ast.Name, ast.Attribute, ast.Subscript)) and to not in self.before and (isinstance(one, ast.AugAssign) or self.itself_in(to, one.value)):
                        self.grows_somewhere = True
                        if isinstance(to, ast.Name):
                            self.growing.add(to.id)
        if owner is None and target.id not in self.growing:
            return
        if self.grows_somewhere:
            self.changed_at(held, target, None, source)
            if owner is not None:
                self.s.wait(self.of.get(owner), lambda a: self.s.wait(key, lambda k: self.s.each_field(self.with_fields(a), str(k[1]), lambda at: self.changed_at(at, target, None, source))
                                                                      if k[0] in "sn" and k[1] is not None else None) if a[0] in "oar" else None)

    growing: Set[str] = set()                       # the names that grow like that, where a name has no versions: a function changes it

    def parts_of(self, node: Any) -> Iterable[Any]:
        return ast.iter_child_nodes(node)

    def itself_in(self, target: Any, value: Any) -> List[Any]:
        if not isinstance(target, (ast.Name, ast.Attribute, ast.Subscript)):
            return []
        same, out, todo = re.sub(r"ctx=\w+\(\)", "", ast.dump(target)), [], [value]
        while todo:
            one = todo.pop()
            if type(one) is type(target) and (one.id == target.id if isinstance(target, ast.Name) else re.sub(r"ctx=\w+\(\)", "", ast.dump(one)) == same):
                out.append(one)
            elif not isinstance(one, ast.Lambda):
                todo += ast.iter_child_nodes(one)
        return out

    def grows_in_place(self, target: Any, node: Any, value: Any, home: int, behind: bool) -> None:
        """x.a = un(x.a), x.a += "b" """
        step, source = self.with_itself(target, value, home, behind), self.of.get(value)

        def instead(held: int) -> Callable[[], Any]:
            return lambda: self.joined((held, source), held, True) if behind else self.s.flow(source, held)
        if isinstance(target, ast.Name):
            at = self.name(home, target.id)
            if at is not None:
                self.values.give(at, value)
                self.changed_at(at, node, step, None, instead(at))
            return
        owner = self.of.get(target.value)
        key = self.s.slot(("s", target.attr)) if isinstance(target, ast.Attribute) else self.of.get(target.slice) or self.s.slot()
        self.changed_in(owner, key, node, step)
        if isinstance(target, ast.Subscript) and self.s.back is not None:                        # data[0] ^= 7, and data is a bytearray
            def whole(at: int, out: int) -> None:
                def one(given: List[Any]) -> None:
                    text, i = given
                    if isinstance(text, str) and isinstance(i, int) and -len(text) <= i < len(text):
                        made = self.s.slot()
                        step(self.s.slot(("n", ord(jh_pytext.letters_of(text[i])))), made)
                        self.constants([made], lambda got: self.s.learn(out, ("s", _bytes_changed(text, "__setitem__", [i, got[0] % 256]))) if isinstance(got[0], int) else None)
                self.constants([at, key], one)
            self.bytes_changed(owner, node, whole)
        if isinstance(target, ast.Attribute):
            held = self.field(target, home)
            if held is not None:
                self.values.give(held, value)
                if behind and (held not in self.grown or self.grown[held].lineno <= value.lineno):
                    self.grown[held] = self.grew[held] = value
                self.changed_at(held, node, step, None, instead(held))

    def cut_out(self, target: ast.Subscript, node: Any, source: Optional[int]) -> None:
        """del names[1], names[1:2] = "ab" """
        s, holder, part = self.s, self.of.get(target.value), target.slice
        ends = [part.lower, part.upper, part.step] if isinstance(part, ast.Slice) else [part]
        slots = [self.of.get(one) for one in ends if one is not None]
        if None in slots:
            return

        def there(plain: List[Any]) -> slice:
            given = iter(plain)
            said = [None if one is None else next(given) for one in ends]
            return slice(*said) if isinstance(part, ast.Slice) else slice(said[0], said[0] + 1 or None)

        def cut(row: Any, plain: List[Any], more: Any) -> Any:
            out = list(row)
            if more is None:
                del out[there(plain)]
            else:
                out[there(plain)] = more
            return out
        step = self.row_step(lambda given, plain: cut(given[0], plain, None if source is None else given[1]), slots, [] if source is None else [source])       # type: ignore[arg-type]
        s.wait(holder, lambda a: self.changed(a, node, step) if a[0] == "l" else None)
        self.bytes_changed(holder, node, self.text_step(lambda text, given: _bytes_changed(text, "__delitem__", [there(given)]) if source is None else
                                                        _bytes_changed(text, "__setitem__", [there(given[:-1]), given[-1]]), slots + ([] if source is None else [source])))     # type: ignore[operator]

    def may_be_bytes(self, at: int) -> bool:
        """name += "a" makes a new text; data += b"a" changes the bytearray that others hold as well"""
        held = self.s.held[at]
        return not held or any(a[0] != "s" or not a[1] or jh_pytext.is_bytes(a[1]) for a in held)

    def bytes_changed(self, owner: Optional[int], node: Any, step: Callable[[int, int], Any]) -> None:
        """A bytearray is a text that can be changed"""
        if self.s.back is not None and owner is not None:
            self.changed_text(owner, node, step)

    def repeated(self, node: Any) -> bool:
        return id(node) in self.again

    def place(self, node: Any) -> Tuple[int, int]:
        if not hasattr(node, "lineno"):                             # (the `for` of a comprehension has none of its own)
            places = [self.place(one) for one in ast.walk(node) if hasattr(one, "lineno")] or [(0, 0)]
            return min(begin for begin, _ in places), max(end for _, end in places)
        return self.offset(node.lineno, node.col_offset), self.offset(node.end_lineno or node.lineno, node.end_col_offset or node.col_offset)

    def loops(self) -> Iterable[Any]:
        return [one for one in ast.walk(self.tree) if isinstance(one, (*_PY_LOOPS, ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)) and one not in self.apart]

    def goes_on(self, loop: Any) -> Tuple[int, int]:
        begin, end = self.place(loop)
        return (self.place(loop.iter)[1] if isinstance(loop, (ast.For, ast.AsyncFor)) else begin), end

    def region(self, function: Any) -> Tuple[int, int]:
        """(what stands before the body is done once, where the function is made)"""
        begin, end = self.place(function)
        body = getattr(function, "body", None)
        if body:
            first = body[0] if isinstance(body, list) else body
            begin = min(self.place(one)[0] for one in [first, *getattr(first, "decorator_list", [])]) - 1
        return begin, end

    def sides(self) -> Iterable[Tuple[Sequence[Sequence[Any]], bool, Any]]:
        out: List[Tuple[Sequence[Sequence[Any]], bool, Any]] = []
        for one in ast.walk(self.tree):
            told = self.branches(one)
            if told is not None:
                out.append((told[1:3], True, one))
            elif isinstance(one, ast.BoolOp):
                out.append(([[part] for part in one.values[1:]], False, one))
            elif isinstance(one, ast.ExceptHandler):
                out.append(([one.body], False, one))
            elif type(one).__name__ == "Match":
                out.append(([case.body for case in one.cases], False, one))                     # type: ignore[attr-defined]
        return out

    def into_self(self, target: ast.AST, home: int, *values: Optional[ast.AST]) -> None:
        """self["n"] = value, self.append(value), super().__init__(value), in a class that stands on dict or list"""
        while home and self.around[home] not in self.classes:
            home = self.around[home]
        function = self.function_of.get(home)
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) or not values:                  # (a class in a class is none)
            return
        first = [one.arg for one in function.args.posonlyargs + function.args.args][:1]
        if isinstance(target, ast.Name) and [target.id.partition("\x01")[0]] == first or \
                isinstance(target, ast.Call) and isinstance(target.func, ast.Name) and target.func.id.partition("\x01")[0] == "super":
            self.own_put.setdefault(self.function_of[self.around[home]], []).extend(values)

    def its_field(self, node: Any) -> Sequence[Any]:
        return self.values.get(self.fields.get("self." + node.attr, 0), ())

    def makes_own(self, function: Any) -> bool:
        """Thing(), and Thing is a class of the file"""
        return isinstance(function, ast.Name) and any(isinstance(one, ast.ClassDef) for one in self.values.get(self.of.get(function, 0), ()))

    def classes_behind(self, value: Any) -> List[Any]:
        return [one for one in self.values.get(self.of.get(value.func, 0), ()) if isinstance(one, ast.ClassDef)] if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) else []

    def is_a_class(self, node: Any) -> bool:
        return isinstance(node, ast.ClassDef)

    def called_on(self, call: Any) -> Optional[Any]:
        return call.func.value if isinstance(call.func, ast.Attribute) else None

    def method_called(self, call: Any) -> str:
        return str(call.func.attr)

    def calls_its_own(self, call: Any) -> bool:
        return any(a[0] in "rm" for a in self.s.held[self.of.get(call.func, 0)])

    def slot_that_holds(self, node: Any) -> int:
        return self.of.get(node, 0) if isinstance(node, ast.Name) else self.fields.get("self." + node.attr, 0) if isinstance(node, ast.Attribute) else 0

    def roads(self, owner: Any) -> List[Any]:
        out = [owner]
        while isinstance(out[-1], (ast.Attribute, ast.Subscript)) or isinstance(out[-1], ast.Call) and isinstance(out[-1].func, ast.Attribute) and \
                "()" in (self.library_path(out[-1].func) or "()"):  # (queue.Queue() is made by nobody else)
            last = out[-1]
            out.append(last.func.value if isinstance(last, ast.Call) else last.value)               # type: ignore[attr-defined]
        return out

    def class_around(self, function: Any) -> Optional[Any]:
        home = self.around[self.inner_of[function]] if function in self.inner_of else 0
        return self.function_of[home] if home in self.classes else None

    def is_a_call(self, node: Any) -> bool:
        return isinstance(node, ast.Call)

    def given_with(self, call: Any, but: Any = None) -> List[Any]:
        return [one for one in call.args + [one.value for one in call.keywords] if one is not but]

    def called_as(self, call: Any) -> str:
        return str(getattr(call.func, "attr", getattr(call.func, "id", ""))).partition("\x01")[0]

    def made_by_the_library(self, call: Any, part: Any) -> Optional[List[Any]]:
        path = self.library_path(call.func)
        if path is None or not jh_library.in_python(path) or self.asks_for_a_file(path, call) or path[:9] in ("argparse.", "optparse."):          # (what the program is started with)
            return None
        return self.content([call.func] + [one for one in self.given_with(call) if one is not part]) + [self.filled_with(made) for made in self.makers(call, part)]

    def also(self, at: Optional[int], *values: Optional[ast.AST], assigned: bool = False) -> None:
        """names.append(value), names["a"] = value (assigned, under a name that is written there: that is followed): the name holds that as well"""
        if at is not None and not assigned:                         # (a parameter as well)
            self.thrown_in.setdefault(at, []).extend(values)
        if at in self.values:
            self.values.give(at, *values)
            self.put_on.update((at, one) for one in values)

    def is_called_as(self, function: Any) -> str:
        return str(getattr(function, "name", ""))

    def given_there(self, at: Optional[int]) -> List[Any]:
        given = super().given_there(at)
        if isinstance(given[0], tuple) and given[0][0] == "import" and given[0][1].rpartition(".")[2][:1].islower():             # json.loads("a"): the module holds no "a"
            given = [one for one in given if (at, one) not in self.put_on]
        return given

    def holds_nothing(self, value: Any) -> bool:
        return isinstance(value, (ast.List, ast.Set)) and not value.elts or isinstance(value, ast.Dict) and not value.keys or \
            isinstance(value, ast.Call) and not value.args and not value.keywords and isinstance(value.func, ast.Name) and value.func.id in ("list", "dict", "set")

    def leads(self, node: Any, given: Set[Any]) -> Optional[List[Any]]:
        if isinstance(node, tuple):                                 # an import; or a call that can fill something out of a file
            path = node[1] if node[0] == "import" else self.library_path(node[1].func)
            return ([] if jh_library.in_python(path) else None) if node[0] == "import" else [] if path is None or not self.asks_for_a_file(path, node[1]) else None
        kind = type(node)
        if kind is ast.Name:
            if not isinstance(node.ctx, ast.Load):
                return []
            at = self.of.get(node)
            if at in given:
                return []
            failed = self.failed(node)
            if failed is not None:
                return failed + list(self.values.get(at, ()))
            if at in self.values:                                   # (an argument that is changed is still an argument)
                return self.behind_name(at) if at not in self.s.open else None
            return [] if node.id in _PY_CLOSED and at not in self.bound_slots else None
        if kind in (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef):
            a = node.args
            given.update(self.name(self.inner_of[node], arg.arg) for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x])
            return [node.body] if kind is ast.Lambda else list(self.given_back.get(self.inner_of[node], ())) or None
        if kind is ast.ClassDef:
            return self.class_parts(node)
        if kind is ast.Constant:
            return []
        if kind is ast.Attribute:
            if node.attr in jh_library.PY_DECLARED and (about := self.declared(node.value)) is not None:                     # f.__code__, A.__doc__
                return [SAID] + about
            path = self.library_path(node)
            if path is not None:
                return self.may_tell() if jh_library.tells_who_calls(path) else [EMPTY] if jh_library.is_a_py_constant(path) else [node.value] if jh_library.in_python(path) else None
            held = self.fields.get("self." + node.attr)
            if isinstance(node.value, ast.Name):
                if node.value.id in ("self", "cls"):
                    return self.behind_name(held) if held in self.values else None
                values = self.values.get(self.of.get(node.value, 0), ())
                if node.attr in _PY_NAMED and values and all(isinstance(v, (ast.ClassDef, ast.FunctionDef)) for v in values):
                    return []
                if any(isinstance(v, ast.ClassDef) for v in values) and held not in self.values:
                    return None
            elif isinstance(node.value, ast.Call) and held in self.values:
                return [node.value] + self.values[held]
            return [node.value]
        if kind is ast.Call:
            if isinstance(node.func, ast.Name) and node.func.id in ("dir", "vars", "input", "open") and not node.args:
                return None
            args, path = node.args + [k.value for k in node.keywords], self.library_path(node.func)
            if isinstance(node.func, ast.Name) and node.func.id == "super" and self.of.get(node) in self.nodes_of_super:
                return [one for home in self.nodes_of_super[self.of[node]] for one in self.above_it(self.function_of[home])]
            if path is None and isinstance(node.func, ast.Name) and node.func.id in _PY_CLOSED and self.of.get(node.func) not in self.bound_slots:
                path = "builtins." + node.func.id
            own = self.makes_own(node.func)
            if path is not None and jh_library.tells_who_calls(path):
                return self.may_tell()
            if path in jh_library.PY_THE_ERROR:
                return self.failed(node, False)
            if path is not None and jh_library.tells_of(path) and args and (about := self.declared(args[0])) is not None:
                return [SAID] + about + args[1:]
            if path is not None and jh_library.in_python(path):
                if self.asks_for_a_file(path, node):
                    return None
                if not own and not [one for one in args if not self.is_a_size(one)] and "()" not in path and (not args or "chr" not in path):
                    if jh_library.makes_an_empty_one(path):
                        return [EMPTY]
                    if not args:                                    # (what is given nothing, and is asked for all the same, comes from elsewhere)
                        return None
                if not args and path.rpartition(".")[2] in ("parse_args", "parse_known_args", "parse_intermixed_args"):
                    return None
            if isinstance(node.func, ast.Attribute) and node.func.attr == "strftime" and args:
                form = args[0].value if isinstance(args[0], ast.Constant) else None
                if not isinstance(form, str) or not jh_library.asks_the_clock(form):
                    return args
                if path == "time.strftime" and len(args) == 1:
                    return None
            if path == "sqlite3.connect":                           # (select n from a: that says nothing yet; what is put into it does)
                in_memory = args and isinstance(args[0], ast.Constant) and str(args[0].value).startswith((":memory:", "file::memory:"))
                return [EMPTY, self.filling("sql", lambda: self.given_to_all(jh_library.SQL_WAYS))] if in_memory else None
            if self.is_this_file(node):                             # open(__file__).read()
                return [SAID]
            if path is not None and args and path.rpartition(".")[2] in jh_library.PY_NAMED:
                return [node.func] + args[1:] + [EMPTY]
            return [node.func] + args + ([EMPTY] if own and not args else [])
        if not isinstance(node, (ast.expr, ast.comprehension, ast.keyword)) or kind in (ast.Yield, ast.YieldFrom):
            return None
        return [n for n in ast.iter_child_nodes(node) if not isinstance(n, (ast.operator, ast.unaryop, ast.cmpop, ast.boolop, ast.expr_context))]

    def tries(self) -> Iterable[Tuple[Optional[Any], Iterable[Any], Any]]:
        for one in ast.walk(self.tree):
            for handler in getattr(one, "handlers", ()):
                yield None if handler.name is None else handler.name.partition("\x01")[0], ast.walk(handler), one

    def error_named(self, node: Any) -> Any:
        name = node.id.partition("\x01")[0]
        return name if node in self.handled else None               # (it is gone behind the handler)

    def fails_with(self, tried: Any) -> List[Any]:
        out: List[Any] = [SAID]
        todo: List[Any] = list(tried.body)
        while todo:
            one = todo.pop()
            if isinstance(one, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            if isinstance(one, (ast.Yield, ast.YieldFrom)):         # (somebody can throw something in here)
                return [None]
            if isinstance(one, ast.Call):
                unknown = isinstance(one.func, ast.Name) and self.of.get(one.func) not in self.values and one.func.id not in _PY_CLOSED | _PY_BUILTINS
                if unknown and not self.looks_wanted(one.func.id):  # type: ignore[attr-defined]
                    return [None]                                   # (it stands in another file, and says what it likes)
                out += [x.value if isinstance(x, ast.keyword) else x for x in (*one.args, *one.keywords)] if unknown else [one]
                continue
            out += [one.slice] if isinstance(one, ast.Subscript) else [one.exc] if isinstance(one, ast.Raise) and one.exc is not None else \
                [one.msg] if isinstance(one, ast.Assert) and one.msg is not None else [one.iter] if isinstance(one, (ast.For, ast.AsyncFor, ast.comprehension)) else []
            todo += ast.iter_child_nodes(one)
        return out

    def declared(self, node: Any) -> Optional[List[Any]]:
        """[]: a function or a class of this file; what is asked about it stands here. An object of such a class: that, too. None: neither"""
        if isinstance(node, ast.Attribute):                         # A.f
            return self.declared(node.value) if self.values.get(self.fields.get("self." + node.attr, 0)) is None else None
        values = self.values.get(self.of.get(node, 0), ()) if isinstance(node, ast.Name) else [node]
        if values and all(isinstance(v, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) for v in values):
            return []
        return [node] if any(isinstance(v, ast.AST) and self.classes_behind(v) for v in values) else None

    def is_bare(self, node: Any) -> bool:
        return isinstance(node, (ast.List, ast.Tuple)) and not node.elts or isinstance(node, ast.Dict) and not node.keys

    def is_said(self, node: Any) -> bool:
        return not isinstance(node, (tuple, ast.Name, ast.ClassDef)) and not (isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, bool)))

    def picks(self, node: Any) -> Optional[Any]:
        if isinstance(node, ast.Subscript):
            return node.slice
        return node.args[0] if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _FETCH and node.args else None

    def is_this_file(self, node: Any, deep: int = 0) -> bool:
        """open(__file__), Path(__file__).read_text()"""
        if isinstance(node, ast.Name):
            return node.id == "__file__" or deep < 4 and any(self.is_this_file(one, deep + 1) for one in self.values.get(self.of.get(node, 0), ()) if isinstance(one, (ast.Call, ast.Name)))
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("read_text", "read_bytes", "open", "resolve", "absolute") and self.is_this_file(node.func.value, deep + 1):
            return True
        return bool(node.args) and (isinstance(node.func, ast.Name) and node.func.id == "open" or (self.library_path(node.func) or "") in ("pathlib.Path", "io.open", "codecs.open")) and \
            self.is_this_file(node.args[0], deep + 1)

    def is_a_size(self, node: Any) -> bool:
        """Queue(5), defaultdict(list)"""
        return isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, int)) or isinstance(node, ast.Name) and node.id in _PY_CLOSED

    def asks_for_a_file(self, path: str, call: Any) -> bool:
        return jh_library.takes_a_file(path) and bool(call.args) and (
            isinstance(call.args[0], (ast.Constant, ast.List, ast.JoinedStr)) or any(a[0] == "s" for a in self.s.held[self.of.get(call.args[0], 0)]))

    def path_of_one(self, at: int, deep: int) -> Optional[str]:
        for one in self.values[at]:
            if isinstance(one, tuple) and one[0] == "import":
                return str(one[1])
            found = self.library_path(one, deep + 1) if isinstance(one, (ast.Call, ast.Attribute)) else \
                self.library_path(one.bases[0], deep + 1) if isinstance(one, ast.ClassDef) and one.bases else None
            if found is not None:
                return found
        return None

    def library_path(self, node: Any, deep: int = 0) -> Optional[str]:
        """How this is reached from an import: "datetime.date.today", "pathlib.Path().read_text". None: it is not reached from there"""
        if deep > SMALL // 8:
            return None
        if isinstance(node, ast.Name):
            at = self.of.get(node, 0)
            if at in self.values and (at, deep) not in self.ways_to:
                self.ways_to[at, deep] = self.path_of_one(at, deep)
            if (found := self.ways_to.get((at, deep))) is not None:
                return found
            return "builtins." + node.id if deep and node.id in _PY_CLOSED and self.of.get(node) not in self.bound_slots else None
        if isinstance(node, (ast.Attribute, ast.Call)):
            found = self.library_path(node.value if isinstance(node, ast.Attribute) else node.func, deep + 1)
            return None if found is None else found + ("." + node.attr if isinstance(node, ast.Attribute) else "()")
        return None

    def put_there(self, change: Any) -> List[Any]:
        if isinstance(change, ast.Call):
            return change.args + [one.value for one in change.keywords]
        return [change.value] if isinstance(change, (ast.AugAssign, ast.Assign)) else []

    def asks(self, node: Any) -> Optional[Any]:
        return node.test if isinstance(node, ast.IfExp) else None

    def looked_up(self, node: Any) -> Optional[Tuple[Any, Any]]:
        if isinstance(node, ast.Subscript) and not isinstance(node.slice, (ast.Slice, ast.Tuple)):
            return node.value, node.slice
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" and len(node.args) == 1 and not node.keywords:
            return node.func.value, node.args[0]
        return None

    def is_written_out(self, node: Any) -> bool:
        return isinstance(node, (ast.Dict, ast.List, ast.Tuple)) or isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict" and not node.args

    def cut_from(self, node: Any) -> Any:
        return node.value if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice) else None

    def written_rows(self, node: Any) -> Optional[List[Tuple[Optional[str], Any]]]:
        if isinstance(node, ast.Dict):
            return [(str(k.value) if isinstance(k, ast.Constant) else None, v) for k, v in zip(node.keys, node.values)]
        return [(None, one) for one in node.elts] if isinstance(node, (ast.List, ast.Tuple)) else None

    def open_parts(self, written: Any) -> List[Any]:
        if isinstance(written, ast.Dict):
            return [one for k, v in zip(written.keys, written.values) if not isinstance(k, ast.Constant) for one in (k, v) if one is not None]
        if isinstance(written, ast.Call):                           # dict(a="x", **names)
            return [one.value for one in written.keywords if one.arg is None]
        return [one for one in written.elts if isinstance(one, ast.Starred)]

    def object_in(self, node: Any) -> Optional[Any]:
        return node.value if isinstance(node, ast.Attribute) and not (isinstance(node.value, ast.Name) and node.value.id in ("self", "cls")) else None

    def class_written(self, kind: Atom) -> Optional[Any]:
        if not self.classes_written:
            nodes = {number: node for node, number in self.inner_of.items() if number in self.class_of}
            self.classes_written = {made: nodes[number] for number, made in self.class_of.items() if number in nodes}
        return self.classes_written.get(kind[1])

    def above_it(self, written: Any) -> List[Any]:
        return written.bases + [one.value for one in written.keywords]

    def unspread(self, arg: Any) -> Any:
        return arg.value if isinstance(arg, ast.Starred) else arg

    def all_in(self, node: Any) -> Iterable[Any]:
        return ast.walk(node)

    def is_sum(self, node: Any) -> bool:
        return isinstance(node, (ast.BinOp, ast.JoinedStr))

    def gives_text(self, node: Any) -> bool:
        if isinstance(node, ast.Call):
            head = node.func.value if isinstance(node.func, ast.Attribute) else node.func
            return not (isinstance(head, ast.Name) and head.id in _PY_NO_TEXT)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in _PY_CLOSED and node.attr not in _PY_NAMED:
            return False                                            # (int.from_bytes)
        return isinstance(node, (ast.Subscript, ast.BinOp, ast.Attribute, ast.FormattedValue, ast.GeneratorExp, ast.ListComp, ast.JoinedStr)) or \
            isinstance(node, ast.Name) and self.of[node] not in self.s.open and \
            any(not isinstance(one, _PY_NO_TEXTS) and (not isinstance(one, ast.Call) or self.gives_text(one)) for one in self.values.get(self.of[node], ()))

    def is_null(self, node: Any) -> bool:
        return isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, bool))

    def read_lambda(self, around: ast.AST, body: ast.AST, home: int, targets: Sequence[ast.AST]) \
            -> Optional[Tuple[int, Callable[[Sequence[Optional[int]]], Optional[int]], List[int]]]:
        """How an expression is read once more, with other values for its names: its size, and the way. around: the lambda, or the
        whole of [body for target in ...]"""
        names = dict.fromkeys([n.id for target in targets for n in ast.walk(target) if isinstance(n, ast.Name)] + [t.arg for t in targets if isinstance(t, ast.arg)])
        def parts() -> Tuple[List[Any], List[Any]]:
            return _changing(body, ast.iter_child_nodes, lambda node: isinstance(node, ast.Name) and node.id in names or node in self.change_nodes)
        nodes, fixed = parts()
        if len(nodes) > SMALL or any(isinstance(node, (ast.Lambda, ast.ListComp, ast.GeneratorExp, ast.SetComp, ast.DictComp, ast.NamedExpr, ast.Await, ast.Yield)) for node in nodes):
            return None
        whole, outer, ready = self.of, self.reading, [self.changes_in(around), nodes]

        def read(args: Sequence[Optional[int]]) -> Optional[int]:
            by, self.read_by = self.read_by, None
            if ready[0] != self.changes_in(around):                 # (more of it is known to change something)
                ready[:] = [self.changes_in(around), parts()[0]]
            nodes: Any = ready[1]
            since, changing = (len(self.s.lists), len(self.s.held)), set(nodes)
            reading = _Reading(self, since, {(home, name): self.s.slot() for name in names}, {}, _Inside({}, whole, changing, self.instead_of), dict.fromkeys(nodes, home), {},
                               nodes, changing, self.region(around), by, around, outer)
            with reading:
                for target, arg in zip(targets, args):
                    if arg is not None:
                        if isinstance(target, ast.arg):
                            self.s.flow(arg, self.names[home, target.arg])
                        else:
                            self.assign(target, arg, home)
                for node in reversed(nodes):
                    self.compile(node, home, self.inner_of)
                self.newest = reading
                return self.of.get(body) or self.s.slot()
        return len(nodes), read, [whole[one] for one in fixed if one in whole]

    def read_def(self, node: Any, inner: int) -> Optional[Tuple[int, Callable[[Sequence[Optional[int]]], Optional[int]], List[int]]]:
        """How a small function is read once more, for one of its calls: its size, and the way."""
        body = node.body if isinstance(node.body, list) else [node.body]
        root = ast.Module(body=body, type_ignores=[])
        home_of: Dict[ast.AST, int] = {}
        todo = [(one, inner) for one in body]
        while todo:
            one, home = todo.pop()
            home_of[one] = home
            if len(home_of) > 2 * MOST_WRITTEN or isinstance(one, (ast.ClassDef, ast.Yield, ast.YieldFrom)):
                return None
            if isinstance(one, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
                a = one.args
                todo += [(n, home) for n in list(a.defaults) + [d for d in a.kw_defaults if d] + getattr(one, "decorator_list", [])]
                todo += [(n, self.inner_of[one]) for n in (one.body if isinstance(one.body, list) else [one.body])]
            else:
                todo += [(n, home) for n in ast.iter_child_nodes(one)]
        homes = {inner} | {self.inner_of[one] for one in home_of if one in self.inner_of}

        def changes(one: ast.AST) -> bool:
            return isinstance(one, ast.Name) and one in home_of and (self.whose(home_of[one], one.id) in homes or one.id == "super") or one in self.before or one in self.change_nodes or \
                isinstance(one, (ast.Return, ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)) or type(one).__name__ in ("MatchAs", "MatchStar", "ExceptHandler", "Match")
        def parts() -> Tuple[List[Any], List[Any], Set[Any], Dict[Any, Any]]:
            nodes, fixed = _changing(root, ast.iter_child_nodes, changes)
            nodes = [one for one in nodes if one in home_of]
            return nodes, fixed, set(nodes), self.gates(nodes, ast.iter_child_nodes)
        ready: List[Any] = [self.changes_in(node), parts()]
        nodes = ready[1][0]
        if sum(isinstance(one, (ast.expr, ast.stmt)) for one in nodes) > MOST_BODY:
            return None
        whole, a, outer = self.of, node.args, self.reading
        plain = [arg.arg for arg in a.posonlyargs + a.args]
        defaults = {**dict(zip(plain[len(plain) - len(a.defaults):], a.defaults)), **{arg.arg: d for arg, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None}}

        def read(args: Sequence[Optional[int]]) -> Optional[int]:
            s = self.s
            by, self.read_by = self.read_by, None
            if ready[0] != self.changes_in(node):                   # (more of it is known to change something)
                ready[:] = [self.changes_in(node), parts()]
            nodes, fixed, changing, gates = ready[1]
            keys = [(home, name) for home in homes for name in sorted(self.bound[home])]
            kept = {key: self.names.get(key) for key in keys}
            stand = self.standing(outer, fixed, ast.iter_child_nodes) if outer else {}
            since = len(s.lists), len(s.held)
            reading = _Reading(self, since, {key: s.slot() for key in keys}, {home: s.slot() for home in homes}, _Inside(stand, whole, changing, {}), home_of, gates,
                               nodes, changing, self.region(node), by, node, outer)
            with reading:
                for i, name in enumerate(plain + [arg.arg for arg in a.kwonlyargs]):
                    given = args[i] if i < len(args) and i < len(plain) else None
                    if given is None:
                        given = whole.get(defaults[name]) if name in defaults else kept[inner, name]
                    s.flow(given, self.names[inner, name])
                if a.vararg:
                    behind = [s.slot() if arg is None else arg for arg in args[len(plain):]]
                    s.give_list(("rest", *behind), behind, self.names[inner, a.vararg.arg])
                if a.kwarg:
                    s.flow(kept[inner, a.kwarg.arg], self.names[inner, a.kwarg.arg])
                for one in nodes:
                    if one in self.before:
                        self.of[self.before[one][0]] = self.name(home_of[one], self.before[one][0].id) or s.slot()
                for home in homes:
                    self.behind_forks(reading, self.joins_in.get(home, ()))
                self.read_nodes(reading, nodes)
                self.newest = reading
                return self.returns[inner] if isinstance(node.body, list) else self.of.get(node.body, whole.get(node.body))
        return len(nodes), read, []

    def compile_again(self, node: Any, reading: _Reading) -> None:
        self.compile(node, reading.homes[node], self.inner_of)

    def leaves(self, rows: Sequence[Any]) -> bool:
        """Is what stands behind these never reached?"""
        last = rows[-1] if rows else None
        return isinstance(last, (ast.Return, ast.Raise, ast.Break, ast.Continue)) or isinstance(last, ast.If) and self.leaves(last.body) and self.leaves(last.orelse)

    def branches(self, node: Any) -> Optional[Tuple[Any, List[Any], List[Any], bool]]:
        if isinstance(node, ast.IfExp):
            return node.test, [node.body], [node.orelse], True
        if isinstance(node, ast.If):
            behind = self.unless.get(node, [])
            return node.test, node.body + (behind if self.leaves(node.orelse) else []), node.orelse + (behind if self.leaves(node.body) else []), False
        return None

    def known_end(self, node: Any, last: bool) -> str:
        while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and "__radd__" not in self.text_:
            node = node.right if last else node.left
        if isinstance(node, ast.JoinedStr) and node.values:
            node = node.values[-1 if last else 0]
        return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""

    def in_pieces(self, node: ast.AST) -> bool:
        """Is this text written as several, one behind the other: "a" "b"?"""
        return _ONE_TEXT_RE.fullmatch(self.text_, *self.place(node)) is None

    def name_of(self, callee: Any) -> str:
        return getattr(callee, "attr", None) or getattr(callee, "id", None) or ""

    def compile(self, node: ast.AST, home: int, inner_of: Dict[ast.AST, int]) -> None:
        s, of, kind = self.s, self.of, type(node)
        self.made_here(node)
        if kind is ast.Constant:
            value = jh_pytext.held(node.value) if isinstance(node.value, bytes) else node.value
            if isinstance(value, str):
                of[node] = s.slot(("s", value))
                shown = self.as_letters(value)
                self.literals.update((value, shown))
                said = self.shells.read(shown, value)
                if said:
                    self.written.append((node, said))
                elif telling(shown) and self.in_pieces(node):
                    self.written.append((node, shown))
            elif isinstance(value, int) and not isinstance(value, bool) and value.bit_length() <= 1 << 14 or isinstance(value, float) and math.isfinite(value):
                of[node] = s.slot(("n", value))
            return
        if kind is ast.Name:
            if isinstance(node.ctx, ast.Load):
                at = self.name(home, node.id)
                if at is not None:
                    of[node] = at
                elif node.id in ("__builtins__",):
                    of[node] = s.slot(("f", _WHOLE))
                elif node.id in _PY_BUILTINS:
                    of[node] = s.slot(("f", node.id))
                else:
                    of[node] = s.slot()
            return
        if kind in (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda):
            inner = inner_of[node]
            a = node.args
            params = [self.name(inner, arg.arg) for arg in a.posonlyargs + a.args]
            s.open.update(at for at in (self.name(inner, arg.arg) for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]) if at)
            for param, default in zip(params[len(params) - len(a.defaults):], a.defaults):
                s.flow(of.get(default), param)
            for arg, default in zip(a.kwonlyargs, a.kw_defaults):
                s.flow(of.get(default) if default else None, self.name(inner, arg.arg))
            rest = self.name(inner, a.vararg.arg) if a.vararg else None
            if kind is ast.Lambda:
                s.flow(of.get(node.body), self.returns[inner])
            s.functions.append((params, self.returns[inner], rest))
            made = s.slot(("r", len(s.functions) - 1))
            self.numbered(node, len(s.functions) - 1)
            again = self.read_lambda(node, node.body, inner, a.posonlyargs + a.args) if kind is ast.Lambda and not a.vararg else None
            again = again or self.read_def(node, inner)
            if again:
                self.small[len(s.functions) - 1] = again
            self.order_of[len(s.functions) - 1] = [arg.arg for arg in a.posonlyargs + a.args]
            self.named[len(s.functions) - 1] = {arg.arg: self.name(inner, arg.arg) for arg in a.posonlyargs + a.args + a.kwonlyargs}
            if kind is ast.Lambda:
                of[node] = made
            else:
                at = self.name(home, node.name) or s.slot()
                self.values.give(at, node)
                if len(node.decorator_list) == 1:
                    given = s.slot()
                    s.wait(of.get(node.decorator_list[0]), lambda atom: self.call(node.decorator_list[0], atom, [made], {}, given) if atom[0] == "r" else None)
                    s.flow(given, at)
                    self.put_off(lambda: None if self.is_there(given) else s.flow(made, at))
                else:
                    s.flow(made, at)
                    for one in node.decorator_list:
                        s.wait(of.get(one), lambda atom, one=one: self.call(one, atom, [made], {}, at) if atom[0] == "r" else None)
                for one in getattr(node, "decorator_list", ()):
                    self.for_a_type(getattr(one, "func", one), made)
                if home in self.classes:                            # self.method(x)
                    held = self.fields.setdefault("self." + node.name, s.slot())
                    self.values.give(held, node)
                    number = len(s.functions) - 1
                    self.is_method(number, node, params[0] if params else None)
                    if self.decorated(node) & {"property", "cached_property"}:
                        s.flow(self.returns[inner], held)
                    else:
                        s.learn(held, ("r", self.method_for_all(number)))
            return
        if kind is ast.ClassDef:                                    # Thing.name, Thing().name
            made = self.class_object()
            self.class_of[inner_of[node]] = made[1]
            any_of = self.anything(made)
            for one in node.body:
                for number in self.numbers.get((one, self.reading), ())[:1]:
                    if number in self.with_this:
                        s.learn(self.with_this[number], made if number in self.of_the_class else any_of)
            s.spread[made[1]] = [of[one] for one in node.bases if one in of]
            asked_: Dict[str, int] = {}
            asked = {one.name: self.decorated(one) for one in node.body if isinstance(one, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and self.decorated(one) & {"property", "cached_property", "setter", "deleter"}}
            for one in node.body:
                if isinstance(one, (ast.FunctionDef, ast.AsyncFunctionDef)) and self.decorated(one) & {"property", "cached_property", "setter"}:
                    s.put(made, ("s", ("%set " if "setter" in self.decorated(one) else "%get ") + one.name), s.slot(("r", self.numbers[one, self.reading][0])))
            if any(getattr(one, "id", getattr(one, "attr", "")) in _PY_ENUMS for one in node.bases):
                members = []
                for one in node.body:                               # Color.red.value, for one in Color
                    if isinstance(one, ast.Assign) and isinstance(one.targets[0], ast.Name) and one.value in of:
                        member = s.object()
                        s.put(member, ("s", "value"), of[one.value])
                        s.put(member, ("s", "name"), s.slot(("s", one.targets[0].id)))
                        members.append(s.slot(member))
                        asked_[one.targets[0].id] = s.slot(member)
                        s.flow(of[one.value], asked_[one.targets[0].id])                   # (class Color(str, Enum))
                self.enums.add(made[1])
                s.learn(self.name(home, node.name) or s.slot(), s.list_of(members))
            for one in node.body:                                   # v: list = field(default_factory=lambda: ["a"])
                if isinstance(one, ast.AnnAssign) and isinstance(one.target, ast.Name) and isinstance(one.value, ast.Call) and one.value.keywords:
                    for given in one.value.keywords:
                        if given.arg in ("default", "default_factory") and given.value in of:
                            held = asked_[one.target.id] = s.slot()
                            s.flow(of[given.value], held) if given.arg == "default" else \
                                s.wait(of[given.value], lambda f, one=one, held=held: self.call(one.value, f, [], {}, held) if f[0] == "r" else None)       # type: ignore[misc]
            if "dataclass" in self.decorated(node) or any(getattr(one, "id", getattr(one, "attr", "")) in ("NamedTuple", "BaseModel") for one in node.bases):
                self.rows_of[made] = _fields_of(node)
            for name in sorted(self.bound[inner_of[node]]):
                held = self.fields.setdefault("self." + name, s.slot())
                inside = self.name(inner_of[node], name)
                if not any(isinstance(v, (ast.FunctionDef, ast.AsyncFunctionDef)) for v in self.values.get(inside or 0, ())):
                    s.flow(inside, held)
                    self.values.give(held, *self.values.get(inside or 0, [None]))
                if name not in asked:
                    s.put(made, ("s", name), asked_.get(name, inside))
            for one in node.bases:                                  # (what it has from another class)
                s.wait(of.get(one), lambda a: self.parents.setdefault(self.class_key(made), {}).setdefault(self.class_key(a)) if a[0] == "o" else None)
            at = self.name(home, node.name) or s.slot()
            self.values.give(at, node)
            s.learn(at, made)
            return
        if kind is ast.Return:
            if node.value is not None and home in self.returns:
                s.flow(of.get(node.value), self.ends.setdefault(home, s.slot()) if home in self.hands_out else self.returns[home])
                self.given_back.setdefault(home, []).append(node.value)
            return
        if kind is ast.Assign:
            for target in node.targets:
                if isinstance(target, (ast.Name, ast.Attribute, ast.Subscript)) and (id(node) not in self.again or not isinstance(target, ast.Name)) and \
                        target not in self.before and self.itself_in(target, node.value):
                    self.grows_in_place(target, node, node.value, home, False)
                else:
                    self.assign(target, of.get(node.value), home, node.value)
                if _secret_target(target):
                    self.secret.append(node.value)
                    if isinstance(target, (ast.Attribute, ast.Subscript)):
                        self.at_place((ast.unparse(target.value), _secret_name(target)), of.get(node.value))
            return
        if kind in (ast.With, ast.AsyncWith):
            for item in node.items:
                got = s.slot()
                s.flow(of.get(item.context_expr), got)
                s.wait(of.get(item.context_expr), lambda a, item=item, got=got: self.by_method(a, "__enter__", item.context_expr, [], got) if a[0] == "o" and a[1] in self.thing_of else None)       # type: ignore[misc]
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, got, home, item.context_expr)
            return
        if kind.__name__ == "Match":                                # match "ev": case n:
            for case in node.cases:
                self.matches(case.pattern, of.get(node.subject), home, node.subject)
            return
        if kind is ast.ExceptHandler and node.name:
            at = self.name(home, node.name)
            if at is not None:
                s.open.add(at)
                s.flow(self.thrown, at)
            return
        if kind is ast.Raise:
            made = self.bare_call(node.exc)
            if made is not None:                                    # raise ValueError("a", "b"): what e.args is where it is caught
                error = s.object()
                s.put(error, ("s", "args"), s.slot(s.list_of([of[one] for one in made.args if one in of])))
                s.learn(self.thrown, error)
            return
        if kind in (ast.AnnAssign, ast.NamedExpr):
            if node.value is not None:
                self.assign(node.target, of.get(node.value), home, node.value)
                if _secret_target(node.target):
                    self.secret.append(node.value)
                if kind is ast.NamedExpr and node.value in of:
                    of[node] = of[node.value]
            return
        if kind in (ast.Yield, ast.YieldFrom) and node.value is not None and home in self.returns:
            self.yields.setdefault(home, []).append(node)
            if isinstance(node, ast.YieldFrom) and node.value in of:                                # (what g() returns, in  yield from g())
                of[node] = s.slot()
                self.at_the_end(of[node.value], of[node])
                return
        if kind is ast.AugAssign and isinstance(node.op, ast.Add):
            if isinstance(node.target, ast.Name):                   # (whoever else has this list, or these bytes, has them with that)
                old, more = of[self.before[node.target][0]] if node.target in self.before else self.name(home, node.target.id), of.get(node.value, s.slot())
                s.wait(old, lambda a: self.changed(a, node, self.list_step("extend", [more]) or (lambda *_: None)) if a[0] == "l" else None)
                self.bytes_changed(old, node, lambda at, out: self.joined((at, more), out, False, True) if self.may_be_bytes(at) else s.flow(at, out))
            elif isinstance(node.target, (ast.Attribute, ast.Subscript)):
                self.grows_in_place(node.target, node, node.value, home, True)
                if _secret_target(node.target):                     # a.password += "y"
                    self.at_place((ast.unparse(node.target.value), _secret_name(node.target)), of.get(node.value), node.value, id(node) not in self.again)
                return
        if kind is ast.AugAssign and isinstance(node.target, (ast.Attribute, ast.Subscript)):       # l[i] ^= 7
            made_ = ast.copy_location(ast.BinOp(left=node.target, op=node.op, right=node.value), node.value)
            self.compile(made_, home, inner_of)
            self.grows_in_place(node.target, node, made_, home, False)
            return
        if kind is ast.Delete:
            for target in node.targets:
                if isinstance(target, ast.Subscript):
                    self.cut_out(target, node, None)
            return
        if kind is ast.AugAssign and node.target in self.before:
            was, grows = self.before[node.target]
            at, source = self.name(home, node.target.id) or 0, of.get(node.value)
            self.values.give(at, was, node.value)
            if self.operators:
                self.by_sign(node, of[was], source, at)
            if isinstance(node.op, ast.Add):
                self.grown.pop(of[was], None)
                self.grown[at] = node.value
                self.grew[at] = node.value
                self.joined((of[was], source), at, False, False, grows)
            elif grows:
                self.any_other(of[was], at)
            else:
                made_ = ast.copy_location(ast.BinOp(left=was, op=node.op, right=node.value), node.value)
                self.compile(made_, home, inner_of)
                s.flow(of[made_], at)
            return
        if kind is ast.AugAssign:
            if isinstance(node.target, ast.Name) and not isinstance(node.op, ast.Add):
                self.any_other(self.name(home, node.target.id), self.name(home, node.target.id) or 0)
            if isinstance(node.op, ast.Add) and isinstance(node.target, ast.Name):
                at = self.name(home, node.target.id)
                self.also(at, node.value)
                if at is not None and (at not in self.grown or self.grown[at].lineno <= node.value.lineno):
                    self.grown[at] = node.value
                    self.grew[at] = node.value
                if at is not None and id(node) not in self.again:
                    self.grows_in_place(node.target, node, node.value, home, True)
                elif at is not None:
                    self.joined((at, of.get(node.value)), at, False)
            return
        if kind in (ast.For, ast.AsyncFor, ast.comprehension):
            self.assign(node.target, self.each(of.get(node.iter)), home, node.iter)
            return
        if kind in (ast.Import, ast.ImportFrom):
            for item in node.names:
                if kind is ast.Import:
                    full, name = item.name if item.asname else item.name.split(".")[0], item.asname or item.name.split(".")[0]
                elif node.level or not node.module:
                    continue
                else:
                    full, name = (node.module + "." + item.name), item.asname or item.name
                got = self.module(full)
                at = self.name(home, name) if item.name != "*" else None
                if at is not None:
                    self.imported_at.add(at)
                    self.values.give(at, ("import", full))
                if got and at is not None:
                    s.learn(at, got)
                elif item.name == "*" and node.module in self.modules:
                    for path in self.known:
                        if path.rpartition(".")[0] == node.module:
                            self.bound[home].add(path.rpartition(".")[2])
                            s.learn(self.name(home, path.rpartition(".")[2]), ("f", path))
            return
        if not isinstance(node, ast.expr):
            return
        out = of[node] = s.slot()
        if kind in (ast.JoinedStr, ast.BinOp, ast.Call, ast.Subscript):
            self.made.append(node)
        form = getattr(node, "format_spec", None)
        if form is not None:
            self.formats.add(form)
        if kind is ast.FormattedValue:                              # {x!r:>8}
            self.in_field(of.get(node.value), chr(node.conversion) if node.conversion > 0 else "", of.get(node.format_spec) if node.format_spec else None, out)
        if kind is ast.JoinedStr:
            pieces = node.values
            self.in_an_f.update(pieces)
            parts = [of.get(v) for v in pieces]
            self.joined(parts, out) if parts else s.learn(out, ("s", ""))
        elif kind is ast.BinOp:
            left, right = of.get(node.left), of.get(node.right)
            if self.operators:
                self.by_sign(node, left, right, out)
            if isinstance(node.op, ast.Add):
                self.joined((left, right), out)
            else:
                s.made_of((left, right), out)
            if isinstance(node.op, ast.Mult):
                s.together((left, right), lambda a, b: self.times(a, b, out))
            elif not isinstance(node.op, ast.Add):
                if isinstance(node.op, ast.Mod) and left is not None and right is not None:
                    self.by_percent(left, right, out)
                sign = type(node.op)
                self.reckon((left, right), lambda a, b: jh_pytext.reckoned(sign, a, b), out)
        elif kind is ast.UnaryOp and not isinstance(node.op, ast.Not):
            turn = operator.neg if isinstance(node.op, ast.USub) else operator.invert if isinstance(node.op, ast.Invert) else operator.pos
            s.made_of((of.get(node.operand),), out)
            self.reckon((of.get(node.operand),), lambda a: turn(a) if isinstance(a, int) or turn is not operator.invert else None, out)
        elif kind is ast.IfExp and self.deciding:
            one, two = of.get(node.body), of.get(node.orelse)
            self.decide([of.get(node.test)], lambda given: s.flow(one if given[0] else two, out), lambda: (s.flow(one, out), s.flow(two, out)))
        elif kind is ast.IfExp:
            s.flow(of.get(node.body), out)
            s.flow(of.get(node.orelse), out)
        elif kind is ast.Compare and self.deciding and len(node.ops) == 1:
            does = _PY_COMPARES.get(type(node.ops[0]))
            if does is not None:
                self.decide([of.get(node.left), of.get(node.comparators[0])], lambda given: self.compared(does, given, out), lambda: None)
        elif kind is ast.UnaryOp and isinstance(node.op, ast.Not) and self.deciding:
            self.decide([of.get(node.operand)], lambda given: self.say(int(not given[0]), out), lambda: None)
        elif kind is ast.BoolOp and self.deciding:
            slots, last = [of.get(value) for value in node.values], isinstance(node.op, ast.Or)
            self.decide(slots, lambda given: s.flow(next((at for at, g in zip(slots, given) if bool(g) == last), slots[-1]), out), lambda: [s.flow(at, out) for at in slots])
        elif kind is ast.BoolOp and isinstance(node.op, ast.Or) and of.get(node.values[0]):
            s.flow(of[node.values[0]], out)
            self.put_off(lambda: None if self.is_there(of_first) else [s.flow(at, out) for at in rest_of])
            of_first, rest_of = of[node.values[0]], [of.get(value) for value in node.values[1:]]
        elif kind is ast.BoolOp:
            for value in node.values:
                s.flow(of.get(value), out)
        elif kind in (ast.List, ast.Tuple, ast.Set):
            if any(isinstance(e, ast.Starred) for e in node.elts):  # [*a, *b]
                self.spread_out(node.elts, lambda items, loose: s.give_list("row", items, out, None, loose))
                return
            s.learn(out, s.list_of([of.get(e, None) or s.slot() for e in node.elts]))
        elif kind is ast.Dict:
            self.secret += [v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant) and isinstance(k.value, str) and SECRET_NAME_RE.search(k.value)]
            made = s.object()
            for k, v in zip(node.keys, node.values):
                if k is not None and k in of:
                    self.under(made, of[k], of.get(v))
            s.spread[made[1]] = [of[v] for k, v in zip(node.keys, node.values) if k is None and v in of]
            if len(node.keys) <= MOST_WRITTEN and all(k in of and (v in of or isinstance(v, ast.Constant)) for k, v in zip(node.keys, node.values)):
                s.objects[made[1]].written = [(of[k], self.given_to(v)) for k, v in zip(node.keys, node.values)]        # type: ignore[index,arg-type]
            s.learn(out, made)
        elif kind is ast.Attribute:
            if isinstance(node.ctx, ast.Load):
                if node.attr in _PUTS and node not in self.callees:     # put = names.append: and what is put there, nobody sees
                    self.also(of.get(node.value) if isinstance(node.value, ast.Name) else self.field(node.value, home) if isinstance(node.value, ast.Attribute) else None, None)
                source = of.get(node.value)
                if node.attr in _PY_BYTES and node not in self.callees and s.back is not None:      # put = data.extend: who calls it, and when?
                    self.changed_text(source, node, None)
                if source is not None:
                    self.member(source, None, node.attr, out)
                s.flow(self.field(node, home), out)
                if node.attr == "name" and isinstance(node.value, ast.Attribute):       # Color.red.name
                    s.learn(out, ("s", node.value.attr))
        elif kind is ast.Subscript:
            source = of.get(node.value)
            s.made_of((source,), out)
            if isinstance(node.slice, ast.Slice):
                self.sliced(source, [None if isinstance(one, ast.Constant) and one.value is None else one and (of.get(one) or s.slot())
                                     for one in (node.slice.lower, node.slice.upper, node.slice.step)], out)
            elif source is not None:
                given = node.slice.value if isinstance(node.slice, ast.Constant) else None
                self.member(source, s.slot(("n", int(given))) if isinstance(given, bool) else of.get(node.slice, s.slot()), None, out)
        elif kind in (ast.ListComp, ast.GeneratorExp, ast.SetComp):
            self.comprehension(node, home, out)
        elif kind in (ast.Await, ast.Starred):
            s.flow(of.get(node.value), out)
        elif kind is ast.Call:
            args = [self.given_to(a) for a in node.args if not isinstance(a, ast.Starred)]
            for one in node.keywords if len(node.keywords) <= SMALL else ():                        # f(**names)
                if one.arg is None and one.value in of:
                    s.together((of.get(node.func), of[one.value]), lambda f, a: self.named_by(f, a) if f[0] in "ro" and a[0] == "o" else None)
            named = {k.arg: self.given_to(k.value) for k in node.keywords if k.arg and (k.value in of or isinstance(k.value, ast.Constant))}
            if len(args) in (1, 2):                                 # f.register(int, g), f.register(int)(g)
                called: Any = getattr(node, "func", None)
                self.for_a_type(called if len(args) == 2 else getattr(called, "func", None), args[-1])
            if isinstance(node.func, ast.Attribute):                # names.append(x)
                if node.func.attr in _PUT:
                    self.is_filled(of.get(node.func.value))
                if node.func.attr not in jh_library.ONLY_READS:
                    self.also(of.get(node.func.value) if isinstance(node.func.value, ast.Name) else self.field(node.func.value, home)
                              if isinstance(node.func.value, ast.Attribute) else None, *node.args, *([("given", node)] if node.func.attr in ("read", "parse", "open") else []))
                    self.into_self(node.func.value, home, *node.args, *(one.value for one in node.keywords))
                    self.puts[node.func.value, None] = node.args
                    self.puts.update({(node.func.value, one.arg): (one.value,) for one in node.keywords})
            if len(node.args) > 1 and getattr(node.func, "attr", getattr(node.func, "id", "")) in jh_library.PY_FILLS:          # heappush(heap, x)
                self.also(of.get(node.args[0]) if isinstance(node.args[0], ast.Name) else self.field(node.args[0], home) if isinstance(node.args[0], ast.Attribute) else None,
                          *node.args[1:])
            s.made_of(args + list(named.values()) + [of.get(node.func)], out)
            if self.deciding:
                self.exact[out] = self.level + 1
            self.secret += [k.value for k in node.keywords if k.arg and SECRET_NAME_RE.search(k.arg)]
            self.calls.append((node, node.func, list(node.args), {k.arg or "": k.value for k in node.keywords}))
            if isinstance(node.func, ast.Name) and node.func.id in ("hash", "id") and s.nothing(of.get(node.func, 0)):
                s.learn(out, NUMBER)
            if len(args) == 3 and _is_objects_own(node, "__setattr__"):
                self.is_filled(args[0])
                s.wait(args[0], lambda a: self.under(self.with_fields(a), args[1], args[2]) if a[0] in "oar" else None)
            if isinstance(node.func, ast.Name) and self.whose(home, node.func.id) is None:
                if node.func.id == "super":
                    self.above(node, home, out)
                elif node.func.id == "setattr" and len(args) == 3 == len(node.args):
                    self.is_filled(args[0])
                    s.wait(args[0], lambda a: self.under(self.with_fields(a), args[1], args[2]) if a[0] in "oar" else None)  
                elif node.func.id == "type" and len(args) == 1:
                    s.wait(args[0], lambda a: s.learn(out, self.thing_of[a[1]]) if a[0] == "o" and a[1] in self.thing_of else None)
                elif node.func.id == "type" and len(args) == 3 == len(node.args):       # type("Thing", (), {"v": "ev"})
                    made = self.class_object()
                    s.spread[made[1]] = [args[2], self.each(args[1])]
                    s.learn(out, made)
                elif node.func.id == "repr" and len(args) == 1 and self.tells:
                    s.wait(args[0], lambda a: s.flow(self.told_by(a), out) if a[0] == "o" else None)
            self.passed += [a for a in node.args if isinstance(a, (ast.Name, ast.Attribute))]
            if s.back is not None and "file" in named and isinstance(node.func, ast.Name) and node.func.id == "print" and len(args) == len(node.args):
                self.printed(node, args, named)
            if len(args) < len(node.args):                          # getattr(*[os, "system"])
                self.spread_out(node.args, lambda items, loose: (self.not_sure(loose, out), s.wait(of.get(node.func), lambda atom: self.call(node, atom, items, named, out))))
                return
            s.wait(of.get(node.func), lambda atom: self.call(node, atom, args, named, out))

    def given_to(self, node: ast.AST) -> int:
        """The slot of an argument; None and True are values there"""
        at = self.of.get(node)
        return at if at is not None else self.s.slot(("z", node.value)) if isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, bool)) else self.s.slot()

    def sliced(self, source: Optional[int], ends: Sequence[Optional[int]], out: int) -> None:
        """text[a:b:c], names[a:]"""
        s = self.s
        slots = [one for one in ends if one is not None]
        s.made_of(slots, out)

        def now(plain: List[Any]) -> None:
            if source is None or not all(isinstance(one, int) or one is NOTHING for one in plain):
                return
            given = iter(None if one is NOTHING else one for one in plain)
            said = [None if one is None else next(given) for one in ends]
            if said[2] == 0:
                return
            cut = slice(*said)
            s.wait(source, lambda a: s.learn(out, ("s", a[1][cut] if a[1] is not None else None)) if a[0] == "s" else None)
            s.wait(source, lambda a: self.rows((s.slot(a),), lambda given, loose: s.give_list(("cut", *said), given[0][cut], out, None, loose)) if a[0] == "l" else None)
        self.constants(slots, now)

    def in_field(self, at: Optional[int], how: str, shape: Optional[int], out: int) -> None:
        """What f"{x!r:>8}" writes for x"""
        s = self.s
        s.made_of((at, shape) if shape is not None else (at,), out)
        if at is None:
            return
        if not how and shape is None:
            s.wait(at, lambda a: s.learn(out, a) if a[0] in "s#" and a[1] is None else None)

        def tell(given: List[Any]) -> None:
            if None not in given:
                self.say(jh_pytext.in_field(given[0], how, jh_pytext.shown(given[1]) if len(given) > 1 else ""), out)
            elif how or shape is not None:
                s.learn(out, ANY)
        self.constants([at] if shape is None else [at, shape], tell)

    def by_percent(self, left: int, right: int, out: int) -> None:
        """text % value"""
        s = self.s

        def around(text: str) -> None:
            s.learn(out, _around(self.as_letters(text), "%"))

        def named(a: Atom, b: Atom) -> None:
            if a[0] == "s" and a[1] is not None and "%(" in self.as_letters(a[1]):
                text = self.as_letters(a[1])
                names = re.findall(r"%\((\w+)\)", text)
                if b[0] != "o" or not 0 < len(names) <= SMALL:
                    around(text)
                elif self.first(("%", a, b, out)):
                    slots = [s.slot() for _ in names]
                    for name, slot in zip(names, slots):
                        s.read(b, name, slot)
                    s.made_of(slots, out)
                    fill([re.sub(r"%\(\w+\)", "%", text)], slots)

        def fill(text: List[Any], slots: List[int]) -> None:
            def tell(given: List[Any]) -> None:
                said, value = (text[0], given) if text else given
                if isinstance(said, str) and (text or "%(" not in self.as_letters(said)):
                    got = jh_pytext.method(said, "__mod__", [value]) if value is not None and not (isinstance(value, list) and None in value) else ...
                    if got is ... or got is None:
                        around(said)
                    else:
                        self.say(got, out)
            self.constants(slots, tell, lambda: [around(said) for said in text or [a[1] for a in list(s.held[left]) if a[0] == "s" and a[1] is not None and "%(" not in self.as_letters(a[1])]])
        s.together((left, right), named)
        fill([], [left, right])
        s.together((left,), lambda a: self.gap_rows.setdefault(out, []).append((
            lambda: next((s.lists[one[1]] for one in s.held[right] if one[0] == "l"), [right]),
            lambda texts: jh_pytext.method(a[1], "__mod__", [texts[0] if len(texts) == 1 else list(texts)]))) if a[0] == "s" and a[1] is not None else None)

    def spread_out(self, items: Sequence[ast.expr], then: Callable[[List[int], bool], Any]) -> None:
        """Call `then` with the items one by one, those of *these as well."""
        inner = [self.of.get(e.value) or self.s.slot() for e in items if isinstance(e, ast.Starred)]

        def now(given: List[List[int]], loose: Union[bool, str]) -> None:
            out: List[int] = []
            for e in items:
                if isinstance(e, ast.Starred):
                    out += given.pop(0)
                else:
                    out.append(self.of.get(e) or self.s.slot())
            then(self.not_too_many(out, loose), loose)
        if inner:
            self.rows(inner, now)
        else:                                                       # (nothing to wait for)
            now([], False)

    def module(self, full: str) -> Optional[Atom]:
        if full in ("builtins", "__builtin__"):
            return ("f", _WHOLE)
        if full.startswith(("builtins.", "__builtin__.")):
            full = full.split(".", 1)[1]
        full = {"cPickle": "pickle", "_pickle": "pickle", "dill": "pickle", "posix": "os", "nt": "os"}.get(full.split(".")[0], full.split(".")[0]) + \
            full[len(full.split(".")[0]):]
        return self.of_module(full) if full in jh_pytext.CONSTANTS else ("f", full) if full in self.known else None

    def of_module(self, full: str) -> Atom:
        """string.ascii_letters, re.I"""
        value = jh_pytext.CONSTANTS[full]
        return ("s", value) if isinstance(value, str) else ("n", value)

    def in_a_row(self, parts: Sequence[Any]) -> str:
        """A number beside a text: to Python 2 it was a letter of what is bytes to Python 3"""
        said = [chr(p) if isinstance(p, int) and 0 <= p < 256 else str(p) for p in parts]
        return "".join(said) if len({jh_pytext.is_bytes(one) for one in said if one}) < 2 else "".join(map(jh_pytext.letters_of, said))

    def as_letters(self, text: str) -> str:
        return jh_pytext.shown(text)

    def sign(self, letter: str) -> Atom:
        """for c in b"..." gives numbers"""
        return ("n", ord(jh_pytext.letters_of(letter))) if jh_pytext.has_bytes(letter) else ("s", letter)

    def each(self, source: Optional[int]) -> int:
        """A slot for every item of a list, one after the other."""
        out = self.s.slot()
        self.s.wait(source, lambda a: self.s.flow(self.s.any_item(a), out) if a[0] == "l" else
                    [self.s.learn(out, self.sign(c)) for c in sorted(set(a[1]))] if a[0] == "s" and a[1] is not None else
                    self.s.learn(out, ANY) if a[0] == "s" else
                    None if a[0] != "o" else self.s.flow(self.s.objects[a[1]].keys, out) if a[1] not in self.kinds else self.own_items(a, out))
        return out

    def own_items(self, a: Atom, out: int) -> None:
        """What an object of the program's own gives one after the other: __iter__, __next__"""
        s = self.s
        if a not in self.own_rows:
            row, method, following = s.slot(), s.slot(), s.slot()
            mine = self.own_rows[a] = s.slot()
            self.member(s.slot(a), None, "__iter__", method)
            self.member(s.slot(a), None, "__next__", following)
            s.wait(method, lambda f: self.call(None, f, [], {}, row) if f[0] in "rm" else None)
            s.wait(following, lambda f: self.call(None, f, [], {}, mine) if f[0] in "rm" else None)
            s.flow(self.each(row), mine)                            # (it can be the object itself)
        s.flow(self.own_rows[a], out)

    def comprehension(self, node: Any, home: int, out: int) -> None:
        """"".join(chr(c) for c in (101, 118, 97, 108)): the expression is read once for each item, in their order"""
        item, one = self.of.get(node.elt), node.generators[0]
        if item is None:
            return
        self.s.made_of([item] + [self.of[each.iter] for each in node.generators if each.iter in self.of], out)
        if node not in self.as_functions:
            behind = [ast.Expr(value=node.elt, lineno=node.lineno, col_offset=node.col_offset, end_lineno=node.elt.end_lineno, end_col_offset=node.elt.end_col_offset)]
            if one.ifs:
                last = one.ifs[-1]
                behind.append(ast.Expr(value=one.ifs[0] if len(one.ifs) == 1 else ast.copy_location(ast.BoolOp(op=ast.And(), values=one.ifs), one.ifs[0]),
                                       lineno=one.iter.end_lineno, col_offset=one.iter.end_col_offset, end_lineno=last.end_lineno, end_col_offset=last.end_col_offset))
            self.as_functions[node] = behind                        # type: ignore[assignment]
        wholes: List[Any] = self.as_functions[node]
        again = [self.read_lambda(whole, whole.value, home, [one.target]) if len(node.generators) == 1 else None for whole in wholes]
        source, numbers = self.of.get(one.iter), []
        if None in again or source is None:
            self.give_up(lambda: self.s.give_list("any", [item], out, None, True))
            return
        self.apart.add(node)
        for whole, how in zip(wholes, again):
            self.small[-1 - len(self.small)] = how
            numbers.append(-len(self.small))
            self.numbered(whole, numbers[-1])
        function = numbers[0]
        if one.ifs:
            rows, tested, source = source, ("r", numbers[1]), self.s.slot()
            self.rows((rows,), lambda given, loose, atoms: None if loose else self.kept(given[0], self.said_of(node, atoms[0], tested), source, lambda: None), True)
        exact: List[bool] = []
        done: Dict[Any, int] = {}

        def now(given: List[List[int]], loose: Union[bool, str], atoms: Sequence[Atom]) -> None:
            self.goes_along(function, node, tuple(atoms), self.in_turn(atoms, lambda _, item: (item,)))
            for n, i in enumerate(given[0]):
                if (n, i) not in done:
                    call = node, self.reading, n, tuple(atoms)
                    got = self.one_of(function, call, self.read_again(function, (i,), call))
                    if got is None:
                        return
                    done[n, i] = got
            exact.append(True)
            self.s.give_list("each", [done[n, i] for n, i in enumerate(given[0])], out, None, loose)
        self.rows((source,), now, True)
        self.at_last.append(lambda: self.one_by_one(function, source, out) if self.manifold(out) else None)
        self.give_up(lambda: None if exact else self.s.give_list("any", [item], out, None, True))

    def times(self, a: Atom, b: Atom, out: int) -> None:
        if a[0] == "n" and b[0] == "n":
            if abs(a[1]) < 1 << 32 and abs(b[1]) < 1 << 32:
                self.s.learn(out, ("n", a[1] * b[1]))
            else:
                self.s.learn(out, NUMBER)
        elif a[0] in "n#" and b[0] in "n#":
            self.s.learn(out, NUMBER)
        elif {a[0], b[0]} == {"s", "#"}:
            self.s.learn(out, ANY)
        elif {a[0], b[0]} == {"s", "n"}:
            text, count = (a[1], b[1]) if a[0] == "s" else (b[1], a[1])
            if text is not None and isinstance(count, int) and count * len(text) <= LONGEST:
                self.s.learn(out, ("s", text * count))
        elif {a[0], b[0]} == {"l", "n"}:
            row, count = (a, b[1]) if a[0] == "l" else (b, a[1])
            if isinstance(count, int):                              # ([0] * 4000, in a file that is read briefly: one place for all of them)
                self.rows((self.s.slot(row),), lambda given, loose: self.s.give_list(("times", count), given[0], out, None, True) if not self.s.most.all and count * len(given[0]) > MOST_ITEMS else
                          self.s.give_list(("times", count), given[0] * count, out, None, loose) if count * len(given[0]) <= LONGEST else None)

    def taken(self, atom: Atom, key: Atom, result: int, computed: bool) -> None:
        if len(key) < 2:
            return
        name = key[1]
        if key[0] == "z" and name is not None:                      # [a, b][True] is b, and so is {1: b}[True]
            name = int(name)
            key = ("n", name)
        elif key[0] == "z" and atom[0] != "o":                      # getattr(os, None): nothing has that name. (Only a table can hold something there)
            return
        if key[0] == "c":                                           # names[slice(1, None)]
            self.sliced(self.s.slot(atom), [None if one is None or one is NOTHING else self.s.slot(("n", one)) for one in key[1:]], result)
            return
        if isinstance(name, str) and key[0] == "s" and jh_pytext.has_bytes(name):                # (a name was bytes to Python 2)
            name = jh_pytext.shown(name)
            key = ("s", name)
        if atom[0] == "u":                                          # super().name
            made, kind = ("o", atom[1]), self.class_of[atom[2]]
            for whole in self.s.spread.get(kind, ()) if isinstance(name, str) else ():
                got = self.s.slot()
                self.s.wait(whole, lambda a, got=got: self.from_class(a, name, got) if a[0] == "o" and self.first(("above", a, name, got)) else None)
                self.s.wait(got, lambda a: self.its_own(a, made, result))
            return
        if atom[0] == "o" and atom[1] in self.thing_of:
            if name == "__class__":
                self.s.learn(result, self.thing_of[atom[1]])
            elif computed:                                          # one["name"], and it has a function for that
                self.asked_by_name(atom, "__getitem__", key, result)
            elif isinstance(name, str) and name[:1] not in "_%":
                self.asked_by_name(atom, "__getattr__", key, result)
                self.asked_by_name(atom, "__getattribute__", key, result)
        elif atom[0] == "o" and atom[1] in self.kinds and self.of_the_class and isinstance(name, str):
            got = self.s.slot()                                     # Thing.make("ev"): it is given the class
            self.from_class(atom, name, got)
            self.s.made_of((got,), result)
            self.s.wait(got, lambda a: self.s.learn(result, ("r", self.method_of(a[1], atom)) if a[0] == "r" and a[1] in self.of_the_class else a))
            if name in _TABLE:
                self.s.learn(result, ("m", atom, name))
            return
        if atom[0] == "o" and name == "__dict__":
            self.s.learn(result, atom)
            return
        if atom[0] in _PY_OF:
            if isinstance(name, str) and name in _PY_OF[atom[0]]:
                self.s.learn(result, ("m", atom, name))
            elif atom[0] == "x" and name == "pattern":
                self.say(jh_pytext.said_by(atom[1]), result)
        elif atom[0] == "s" and isinstance(name, str) and name in jh_pytext.ANSWERS or atom[0] == "o" and isinstance(name, str) and name in _PY_FOUND and self.is_match(atom):
            self.s.learn(result, ("m", atom, name))
        elif atom[0] == "s" and atom[1] and jh_pytext.is_bytes(atom[1]) and (key[0] == "#" or isinstance(name, int)):
            if key[0] == "#":
                self.s.learn(result, NUMBER)
                self.s.learn(result, ANY)
            elif -len(atom[1]) <= name < len(atom[1]):              # (101, and "e" to Python 2)
                self.s.learn(result, self.sign(atom[1][name]))
                self.s.learn(result, ("s", jh_pytext.letters_of(atom[1][name])))
        else:
            super().taken(atom, key, result, computed)

    def asked_by_name(self, made: Atom, how: str, key: Atom, result: int) -> None:
        """__getattr__(self, name)"""
        s = self.s

        def ask(f: Atom) -> None:
            function, answers = self.method_of(f[1], made), self.by_name.setdefault((f, made), {})
            if key not in answers:                                  # (it can ask itself for something else, and that for this again)
                answers[key] = s.slot()
                self.asking += 1
                back = self.read_again(function, (s.slot(key),)) if self.asking <= 4 and len(answers) <= EXACT.names else None
                self.asking -= 1
                if back is None:
                    self.give(function, [s.slot(key)], answers[key])
                s.flow(back, answers[key])
            s.flow(answers[key], result)
        self.hooked(self.thing_of[made[1]], how, ask)

    def is_match(self, atom: Atom) -> bool:
        return jh_pytext.BEGINS in self.s.objects[atom[1]].fields

    def special(self, name: str, key: str, computed: bool) -> Optional[Atom]:
        if name + "." + key in jh_pytext.CONSTANTS:
            return self.of_module(name + "." + key)
        if key in ("__dict__", "__call__", "__wrapped__", "__func__", "get", "__getitem__", "__getattribute__") and name in (_WHOLE, _NAMES, "sys.modules"):
            return ("f", name) if key == "__dict__" else ("m", ("f", name), "get")
        if key == "__dict__":
            return ("f", name)
        if key == "__call__":
            return ("f", name)
        if key in ("__getattribute__", "__getitem__") and name in self.known:
            return ("m", ("f", name), "get")
        if name == "sys.modules":
            return self.module(key)
        if name in (_WHOLE, _NAMES) and key in ("__builtins__", "builtins"):
            return ("f", _WHOLE)
        if name == _WHOLE and key in ("items", "values", "keys"):
            return ("m", ("f", name), key)
        if name in (_WHOLE, _NAMES) and key not in _PY_BUILTINS:
            return None
        if name in ("importlib", "sys", "os", "threading", "code") and key in ("sys", "os", "builtins"):
            return self.module(key)                                 # modules a module has imported itself
        return None

    def of_text(self, key: str) -> Optional[Atom]:
        return None

    def of_function(self, atom: Atom, key: str) -> Optional[Atom]:
        if key == "__call__":
            return atom
        if key == "__globals__" and atom[0] == "r":
            return ("f", _WHOLE)
        return None

    def text_method(self, text: Optional[str], name: str, given: List[Any]) -> Optional[Any]:
        return None if text is None else jh_pytext.method(text, name, given)

    text_methods = _PY_TEXT

    def asked_of(self, node: Any, atom: Atom, args: List[int], named: Dict[str, int], out: int) -> None:
        """A method of a text, of bytes, of a number, a pattern or a template"""
        s = self.s
        _, owner, name = atom
        if not self.first((node, atom, out)):
            return
        if owner[0] == "s" and owner[1] is not None and args and name == "join":
            s.wait(args[0], lambda a: self.strung(a, s.slot(owner), "", out) if a[0] == "l" else None)
        elif owner[0] == "s" and owner[1] is not None and name == "format":
            self.gap_rows.setdefault(out, []).append(([*args, *named.values()], lambda texts: jh_pytext.method(
                owner[1], name, list(texts[:len(args)]), dict(zip(named, texts[len(args):])))))
        kind, said, many = owner[0], owner[1], len(args)
        number = name in jh_pytext.ANSWERS or kind == "n" and name != "to_bytes"

        def places(text: List[Any]) -> None:
            self.each_place(node, said, args[0], text[0], 0, out)
        if kind == "x" and name == "sub" and many > 1 and self.by_function(args[0]):
            return self.constants(args[1:2], places)
        if kind == "y":
            return self.filled_in(said, args, named, out)
        if kind == "s" and said is not None and name in ("translate", "format_map") and args:
            s.wait(args[0], lambda a: (self.by_table(a, lambda table: self.say(jh_pytext.method(said, name, [table]), out)) if name == "translate" else
                                       self.by_names(a, re.findall(r"\{(\w+)", said), {}, lambda given: self.say(jh_pytext.method(said, "format", [], given), out))) if a[0] == "o" else None)

        def tell(given: List[Any]) -> None:
            if said is None or any(g is None for g in given):
                got = ...
            else:
                rest = dict(zip(named, given[many:]))
                got = jh_pytext.method(said, name, given[:many], rest) if kind == "s" else jh_pytext.of_number(said, name, given[:many], rest) if kind == "n" else \
                    jh_pytext.by_pattern(name, said, given[:many], rest)
            if got is ... and name == "format" and said is not None:
                s.learn(out, _around(self.as_letters(said), "{"))
            elif got is ... and said is None and not number:
                s.learn(out, ANY if len(owner) != 4 or name == "format" else HIDDEN)
            else:
                self.say(NUMBER if got is ... and number else got, out)
        self.constants([*args, *named.values()], tell, lambda: s.learn(out, NUMBER if number else ANY), lambda: s.unsure.add(out))

    filled = False                                  # is a StringIO made that is not empty? What is written to it stands over what was there

    def written_to(self, text: str, more: List[Any]) -> Any:
        return ... if self.filled or not all(isinstance(one, str) for one in more) else self.in_a_row([text, *more])

    def printed(self, node: ast.Call, args: List[int], named: Dict[str, int]) -> None:
        """print("a", "b", sep="", file=buffer)"""
        s, parts = self.s, [self.s.slot() for _ in args]
        for arg, part in zip(args, parts):
            self.in_field(arg, "", None, part)
        ends = [s.slot(("s", plain)) if s.held[named.get(name, 0)] in ({}, {_NONE: None}) else named[name] for name, plain in (("sep", " "), ("end", "\n"))]
        to = next(one.value for one in node.keywords if one.arg == "file")
        self.bytes_changed(self.of.get(to), node, self.text_step(lambda text, given: self.written_to(text, [given[0].join(given[2:]), given[1]]), ends + parts))

    def by_function(self, at: int) -> bool:
        return any(a[0] in "rmp" for a in self.s.held[at])

    def by_names(self, atom: Atom, names: Sequence[str], more: Dict[str, int], then: Callable[[Dict[str, Any]], Any]) -> None:
        """Call `then` with what stands under these names in a table"""
        names = list(dict.fromkeys(names))[:SMALL]
        slots = [more.get(name) or self.s.slot() for name in names]
        for name, slot in zip(names, slots):
            if name not in more:
                self.s.read(atom, name, slot)
        self.constants(slots, lambda given: then(dict(zip(names, given))) if None not in given else None)

    def by_table(self, atom: Atom, then: Callable[[Atom], Any]) -> None:
        """{45: None, "a": "b"}, as translate is given it"""
        rows = self.s.objects[atom[1]].written
        if rows and len(rows) <= SMALL:
            self.constants([slot for row in rows for slot in row], lambda given: then(("t", tuple(zip(given[::2], given[1::2])))) if None not in given else None)

    def filled_in(self, text: str, args: List[int], named: Dict[str, int], out: int) -> None:
        """string.Template(text).substitute(...)"""
        names = jh_pytext.template_names(text)

        def tell(given: Dict[str, Any]) -> None:
            self.say(jh_pytext.template(text, given), out)
        if args:
            self.s.wait(args[0], lambda a: self.by_names(a, names, named, tell) if a[0] == "o" else None)
        elif set(names) <= set(named):
            self.by_names(("o", -1), names, named, tell)

    def each_place(self, node: Any, pattern: str, function: int, text: Any, most: Any, out: int) -> None:
        """re.sub(pattern, function, text): the function is asked for each place"""
        s = self.s
        places = jh_pytext.places(pattern, text, most) if isinstance(text, str) and isinstance(most, int) else ...
        if places is ... or len(places) > MOST_WRITTEN:
            s.learn(out, HIDDEN)
            return
        row, last = [s.slot(("s", ""))], 0
        for i, one in enumerate(places):
            row.append(s.slot(("s", text[last:one[jh_pytext.BEGINS]])))
            got, match = s.slot(), s.slot()
            self.say(one, match)
            s.wait(function, lambda f, match=match, got=got, i=i: self.call(jh_inplace.At(node, i), f, [match], {}, got) if f[0] in "rmp" else None)   # type: ignore[misc, arg-type]
            row.append(got)
            last = one[jh_pytext.ENDS]
        row.append(s.slot(("s", text[last:])))
        while len(row) > 1:                                         # (two by two, or it would be too many at a time)
            behind = []
            for i in range(0, len(row), 8):
                if len(row[i:i + 8]) > 1:
                    behind.append(s.slot())
                    self.joined(row[i:i + 8], behind[-1])
                else:
                    behind.append(row[i])
            row = behind
        s.flow(row[0], out)

    def of_match(self, atom: Atom, name: str, args: List[int], out: int) -> None:
        """m.group(1, 2), m.groups()"""
        s = self.s
        fields = s.objects[atom[1]].fields
        if name == "group" and len(args) < 2:
            s.wait(args[0], lambda k: self.taken(atom, k, out, True)) if args else s.read(atom, "0", out)
        elif name in ("group", "groups"):
            def one(k: Atom, slot: int) -> None:
                self.taken(atom, k, slot, True)
            slots = [s.slot() for _ in args] if name == "group" else [fields[str(i)] for i in range(1, len(fields)) if str(i) in fields]
            for arg, slot in zip(args, slots) if name == "group" else ():
                s.wait(arg, lambda k, slot=slot: one(k, slot))
            s.learn(out, s.list_of(slots))
        elif name == "groupdict":
            s.learn(out, atom)
        elif name in ("start", "end") and not args:
            s.flow(fields[jh_pytext.BEGINS if name == "start" else jh_pytext.ENDS], out)
        else:
            s.learn(out, HIDDEN if name == "expand" else NUMBER)

    def call(self, node: Optional[ast.Call], atom: Atom, args: List[int], named: Dict[str, int], out: int) -> None:
        s, kind = self.s, atom[0]
        if kind == "r" and atom[1] in self.general and args:        # Thing.run(one, "ev")
            s.wait(args[0], lambda a: self.call(node, ("r", self.method_of(atom[1], a)), args[1:], named, out) if a[0] == "o" and a[1] in self.kinds else None)
            if not any(a[0] == "o" and a[1] in self.kinds for a in s.held[args[0]]):
                self.put_off(lambda: self.give(atom[1], args, out, node) if not any(a[0] == "o" and a[1] in self.kinds for a in s.held[args[0]]) else None)
        elif kind == "r":
            order = self.order_of.get(atom[1], [])
            if named and set(named) <= set(order[len(args):]):      # f(a, k=1) is  f(a, 1)
                row = [named.get(name) for name in order[len(args):]]
                while row and row[-1] is None:
                    row.pop()
                args, named = list(args) + row, {} if None not in row else named                    # type: ignore[list-item]
            if named and atom[1] in self.small:
                call = self.used(atom[1], node, args, out)
                if call is not None:
                    self.as_a_whole(atom[1], call)
                s.flow(s.functions[atom[1]][1], out)
                self.give(atom[1], args, None, known=True)
            else:
                self.give(atom[1], args, out, node)
            for name, slot in named.items():
                s.flow(slot, self.named[atom[1]].get(name) or self.named_rest(atom[1], name))
        elif kind == "p":                                           # partial(f, a)(b)
            s.wait(atom[1], lambda a: self.call(node, a, list(atom[2]) + args, named, out))
        elif kind == "g":                                           # attrgetter("system")(os)
            if args:
                self.member(args[0], atom[1], None, out)
        elif kind == "m":
            if atom[1][0] == "f":
                if atom[2] in ("items", "values", "keys"):          # for name, f in vars(__builtins__).items()
                    self.all_of(atom[1], atom[2], out)
                elif args:
                    held = s.slot(atom[1])
                    s.wait(args[0], lambda k: self.taken_by(args[0], atom[1], k, out, held))
                    self.asked.append((held, args[0], out))
            elif atom[1][0] == "a":
                self.by_thing(atom[1], atom[2], args, out)
            elif atom[1][0] == "o" and atom[2] in _PY_FOUND and self.is_match(atom[1]):
                self.of_match(atom[1], atom[2], args, out)
            elif atom[1][0] == "o":
                if self.own(atom):                                  # (its own method)
                    return
                if atom[2] in ("setdefault", "update"):
                    self.note(node)
                if atom[2] == "setdefault" and len(args) > 1:
                    self.under(atom[1], args[0], args[1])
                if atom[2] == "update":
                    for arg in args:
                        s.wait(arg, lambda a: self.poured(a, atom[1]) if a[0] == "o" else None)
                    for name, slot in named.items():
                        s.put(atom[1], ("s", name), slot)
                if atom[2] in ("get", "pop", "setdefault", "__getitem__") and args:
                    s.wait(args[0], lambda k: self.taken(atom[1], k, out, True))
                    self.asked.append((s.slot(atom[1]), args[0], out))
                elif atom[2] in ("values", "items", "keys"):
                    def any_of() -> None:
                        each = s.objects[atom[1][1]].keys if atom[2] == "keys" else s.slot()
                        if atom[2] != "keys":
                            s.read(atom[1], None, each)
                        s.give_list("row", [each] if atom[2] != "items" else [s.slot(s.list_of([s.objects[atom[1][1]].keys, each]))], out, None, True)
                    s.give_rows(atom[1], atom[2], out, any_of)
            else:
                backwards = self.of_constant(node, "reverse") if atom[2] == "sort" else None
                if atom[1][0] == "l" and backwards is not None:     # names.sort(key=...)
                    by = named.get("key", s.slot(("f", "self")))
                    self.goes_through(node, atom[1], by, None, (), False)
                    self.changed(atom[1], node, lambda at, to: s.wait(by, lambda f: self.rows((at,), lambda given, _: self.in_order(
                        given[0], self.sort_key if f[0] == "f" else lambda item: self.read_again(f[1], (item,)), bool(backwards), False, to, lambda: None)) if f[0] in "fr" else None))
                elif atom[1][0] == "s" and s.back is not None and atom[2] in _PY_BYTES and node is not None and isinstance(node.func, ast.Attribute):
                    self.bytes_changed(self.of.get(node.func.value), node, self.text_step(lambda text, given: _bytes_changed(text, atom[2], given) if atom[2][:5] != "write" else
                                                                                          self.written_to(text, given[0] if atom[2] == "writelines" else given[:1]), args))
                    return
                if atom[1][0] in "snxy":
                    self.asked_of(node, atom, args, named, out)
                else:
                    self.method(node, atom, args, out)
        elif kind == "o" and atom[1] in self.thing_of:              # one("ev"), and it has a function for that
            got = s.slot()
            self.taken(atom, ("s", "__call__"), got, False)
            s.wait(got, lambda f: self.call(node, f, args, named, out) if f[0] in "rf" else None)
        elif kind == "o" and atom[1] in self.kinds:                 # Thing()
            self.newly(node, atom, args, named, out)
        elif kind == "f":
            self.known_call(node, atom[1], args, named, out)

    def named_by(self, function: Atom, names: Atom) -> None:
        """f(**names)"""
        s = self.s
        if function[0] == "o":                                      # Thing(**names)
            got = s.slot()
            if function[1] in self.kinds and function[1] not in self.thing_of:
                self.from_class(function, "__init__", got)
                s.wait(got, lambda f: self.named_by(f, names) if f[0] == "r" else None)
        elif self.first(("named", function, names)):
            number = self.owners.get(function[1], (function[1],))[0]
            s.wait(s.objects[names[1]].keys, lambda k: s.flow(s.field(names, k[1]), self.named[number].get(k[1]) or self.named_rest(number, k[1]))
                   if k[0] == "s" and k[1] is not None and self.first(("named", function, names, k)) else None)

    def any_function(self, at: int, number: int) -> Atom:
        got = super().any_function(at, number)
        self.named.setdefault(got[1], {})
        return got

    def have_together(self, crowd: int, one: int) -> None:
        super().have_together(crowd, one)
        for name, slot in self.named.get(crowd, {}).items():
            self.s.flow(slot, self.named.get(one, {}).get(name) or self.named_rest(one, name))

    def named_rest(self, number: int, name: str) -> Optional[int]:
        """def run(**names): the slot of one of these"""
        if number in self.crowds:                                   # (and for one that stands for others: of each that has it)
            at = self.named.setdefault(number, {})[name] = self.s.slot()
            for one in list(self.crowds[number]):
                self.s.flow(at, self.named.get(one, {}).get(name) or self.named_rest(one, name))
            return at
        node = self.node_of.get(self.owners.get(number, (number,))[0])
        rest = node.args.kwarg if node is not None else None
        at = self.names.get((self.inner_of[node], rest.arg)) if rest is not None else None
        if at is None:
            return None
        if not self.s.held[at]:
            self.s.learn(at, self.s.object())
        return next((self.s.field(a, name) for a in self.s.held[at] if a[0] == "o"), None)

    def known_call(self, node: ast.Call, name: str, args: List[int], named: Dict[str, int], out: int) -> None:
        s = self.s
        if name == "collections.namedtuple" and len(args) > 1:      # namedtuple("Thing", "a b")
            def told(given: List[Any]) -> None:
                rows = given[1].replace(",", " ").split() if isinstance(given[1], str) else given[1]
                if isinstance(rows, list) and all(isinstance(one, str) for one in rows) and self.first(("tuple", out, tuple(rows))):
                    made = self.class_object()
                    self.rows_of[made] = rows
                    s.learn(out, made)
            self.constants(args[:2], told)
            return
        if name in ("types.SimpleNamespace", "argparse.Namespace"):
            made = s.object(out)
            for one, slot in named.items():
                s.put(made, ("s", one), slot)
            s.learn(out, made)
            return
        if name == "getattr":
            if len(args) > 1:
                self.member(args[0], args[1], None, out)
            if len(args) > 2:
                s.flow(args[2], out)
        elif name in ("__import__", "importlib.import_module", "importlib.__import__"):
            def module(k: Atom) -> None:
                if k[0] == "s" and k[1] is not None:
                    got = self.module(k[1] if name != "__import__" else k[1].split(".")[0])
                    if got:
                        s.learn(out, got)
                elif k[0] == "s":
                    self.any_module(k, out)
            if args or "name" in named:
                self.sought.append(args[0] if args else named["name"])
                s.wait(args[0] if args else named["name"], module)
        elif name in ("globals", "locals"):
            s.learn(out, ("f", _NAMES))
        elif name == "dir" and args:                                # all the names there are
            s.wait(args[0], lambda a: s.give_list("any", [s.slot(ANY)], out, None, True) if a[0] == "f" and a[1] in self.holders and a[1] != _NAMES else None)
        elif name == "vars" and args:
            s.flow(args[0], out)
        elif name == "vars":
            s.learn(out, ("f", _NAMES))
        elif name in ("functools.partial", "asyncio.to_thread") and args:
            if name == "asyncio.to_thread":
                s.wait(args[0], lambda a: self.call(node, a, args[1:], named, out))
            else:
                s.learn(out, ("p", args[0], tuple(args[1:])))
        elif name in ("operator.attrgetter", "operator.itemgetter") and args:
            s.learn(out, ("g", args[0]))
        elif name in ("map", "filter") and len(args) > 1:
            each = [self.each(arg) for arg in args[1:]]
            back = s.slot()
            s.wait(args[0], lambda a: self.give(a[1], each, back, known=True) if a[0] == "r" else None)
            if name == "filter":
                def some() -> None:
                    s.give_list("any", each[:1], out, None, True)
                s.wait(args[0], lambda f: self.rows(args[1:2], lambda given, loose, atoms: (self.goes_over(node, atoms, f, lambda _, item: (item,)), some() if loose else
                                                                                            self.kept(given[0], lambda item, i: self.read_again(f[1], (item,)), out, some)), True)
                       if f[0] == "r" else None)
                self.give_up(lambda: some() if not s.held[out] else None)
                return
            done: Dict[Any, int] = {}

            def now(f: Atom, given: List[List[int]], loose: Union[bool, str], atoms: Sequence[Atom]) -> None:
                rows = list(zip(*given))
                self.goes_over(node, atoms, f, lambda _, *items: items)
                for i, row in enumerate(rows):
                    if (f, i, row) not in done:
                        call = node, self.reading, i, tuple(atoms)
                        got = self.one_of(f[1], call, self.read_again(f[1], row, call)) if f[0] == "r" else s.slot()
                        if got is None:
                            return s.give_list("any", [back], out, None, True)
                        if f[0] != "r":                             # map(chr, ...), map(Thing, ...)
                            self.call(jh_inplace.At(node, i), f, list(row), {}, got)            # type: ignore[arg-type]
                        done[f, i, row] = got
                s.give_list(("each", f), [done[f, i, row] for i, row in enumerate(rows)], out, None, loose)
            s.wait(args[0], lambda f: self.rows(args[1:], lambda given, loose, atoms: now(f, given, loose, atoms), True) if f[0] in "rfm" or f[0] == "o" and f[1] in self.kinds else None)
            if len(args) == 2:
                self.one_round(args[1], lambda a, to: s.wait(args[0], lambda f: now(f, [s.lists[a[1]]], False, (a,)) if f[0] == "r" else None), out)
        elif name == "functools.reduce" and len(args) > 1:
            s.wait(args[1], lambda a: self.folded(a, args[0], args[2:3], out, False, False, node) if a[0] == "l" or a[0] == "s" and a[1] else None)
            self.one_round(args[1], lambda a, to: self.folded(a, args[0], args[2:3], to, False, False, node), out)
        elif name in ("zip", "itertools.zip_longest") and args:
            self.rows(args, lambda given, loose: s.give_list("row", [s.slot(s.list_of(list(row))) for row in zip(*given)], out, None, loose) if self.first((out, tuple(map(tuple, given)))) else None)
        elif name == "enumerate" and args:
            self.rows(args[:1], lambda given, loose: s.give_list("row", [s.slot(s.list_of([s.slot(("n", i)), item])) for i, item in enumerate(given[0])], out, None, loose)
                      if self.first((out, tuple(given[0]))) else None)
        elif name == "itertools.chain" and args:
            self.rows(args, lambda given, loose: s.give_list("row", [item for one in given for item in one], out, None, loose))
        elif name == "itertools.chain.from_iterable" and args:
            self.rows(args[:1], lambda given, loose: self.rows(given[0], lambda inner, more: s.give_list("row", [item for one in inner for item in one], out, None, loose or more)))
        elif name == "range" and args:
            self.constants(args, lambda given: self.say(list(range(*given)), out) if all(isinstance(g, int) for g in given) and len(given) < 4 and 0 not in given[2:]
                           and not range(*given)[LONGEST:LONGEST + 1] else s.give_list("any", [s.slot(NUMBER)], out, None, True))
        elif name == "len" and args:
            s.wait(args[0], lambda a: s.learn(out, ("n", len(a[1])) if a[0] == "s" and a[1] is not None else NUMBER) if a[0] != "l" else self.how_many(a, out))
        elif name in ("max", "min", "random.choice") and args:
            s.flow(self.each(args[0]) if len(args) == 1 else None, out)
            for arg in args if len(args) > 1 else ():
                s.flow(arg, out)
        elif name in _PY_STIRS and args:
            for one in args[1:2] if name[:6] != "random" else ():   # heappush(heap, x)
                s.wait(args[0], lambda a, one=one: s.add_item(a, one) if a[0] == "l" else None)
            s.wait(args[0], lambda a: s.stir(a, None) if a[0] == "l" else None)
            s.flow(self.each(args[0]) if _PY_STIRS[name] else None, out)
        elif name == "struct.pack_into" and len(args) > 3:
            self.bytes_changed(args[1], node, self.text_step(_packed_into, [args[0], *args[2:]]))
        elif name in ("copy.copy", "copy.deepcopy") and args:
            self.a_copy(args[0], out, name[-4:] == "copy" and "deep" in name)
        elif name in ("dataclasses.replace", "copy.replace") and args:       # (the object itself, that has the other values too)
            s.wait(args[0], lambda a: [s.put(a, ("s", key), at) for key, at in named.items() if key] if a[0] == "o" and self.first((node, a, "replace")) else None)
            s.flow(args[0], out)
        elif name == "contextlib.nullcontext" and args:
            s.flow(args[0], out)
        elif name in ("str.maketrans", "bytes.maketrans") and args:
            if len(args) == 1:
                s.wait(args[0], lambda a: self.by_table(a, lambda table: s.learn(out, table)) if a[0] == "o" else None)
            else:
                self.constants(args, lambda given: s.learn(out, ("t", *given)) if all(isinstance(g, str) for g in given) else None)
        elif name == "slice" and args:
            self.constants(args, lambda given: s.learn(out, ("c", *([NOTHING, *given, NOTHING] if len(given) == 1 else [*given, NOTHING])[:3]))
                           if all(isinstance(g, int) or g is NOTHING for g in given) else None)
        elif name == "operator.getitem" and len(args) > 1:
            self.member(args[0], args[1], None, out)
        elif name == "itertools.accumulate" and len(args) == 1 and not named:
            def sums(given: List[List[int]], loose: Union[bool, str]) -> None:
                made: List[int] = []
                for item in given[0][:MOST_WRITTEN]:
                    made.append(s.slot() if made else item)
                    if len(made) > 1:
                        self.joined((made[-2], item), made[-1])
                s.give_list("sums", made, out, None, loose)
            self.rows(args[:1], sums)
        elif name == "itertools.islice" and len(args) > 1:
            given = [at if s.held[at] != {_NONE: None} else None for at in args[1:]]
            self.sliced(args[0], [None, given[0], None] if len(given) == 1 else (given + [None])[:3], out)
        elif name in ("operator.concat", "operator.add") and len(args) == 2:
            self.joined(args, out)
        elif name in ("list", "tuple", "sorted", "iter", "set", "reversed", "next", "dict") and args:
            if name == "next":
                s.flow(self.each(args[0]), out)
                return
            loose = name in ("sorted", "set")
            turn = -1 if name == "reversed" else 1
            backwards = self.of_constant(node, "reverse")
            if name == "sorted" and backwards is not None and "key" not in named:
                self.rows(args[:1], lambda given, more: self.in_order(given[0], self.sort_key, bool(backwards), False, out, lambda: s.give_list(name, given[0], out, None, True)))
            elif name == "sorted" and backwards is not None:
                s.wait(args[0], lambda a: self.goes_through(node, a, named["key"], None, (), False) if a[0] == "l" or a[0] == "s" and a[1] else None)
                s.wait(named["key"], lambda f: self.rows(args[:1], lambda given, more: self.in_order(given[0], lambda item: self.read_again(f[1], (item,)), bool(backwards), False, out,
                                                                                                     lambda: s.give_list(name, given[0], out, None, True))) if f[0] == "r" else None)
                self.give_up(lambda: self.rows(args[:1], lambda given, more: s.give_list(name, given[0], out, None, True)) if not s.held[out] else None)
            else:
                self.rows(args[:1], lambda given, more: s.give_list(name, given[0][::turn], out, None, loose or more))
            s.wait(args[0], lambda a: self.copy_of(a, out) if a[0] == "o" and name == "dict" else
                   s.learn(out, a) if a[0] not in "sl" else s.give_list(name, [s.objects[a[1]].keys], out, None, True) if a[0] == "o" and name != "dict" else
                   self.pairs(a, out) if a[0] == "l" and name == "dict" else None)
        elif name == "dict":
            made = s.object()
            for key, slot in named.items():
                s.put(made, ("s", key), slot)
            s.learn(out, made)
        elif name in ("pkgutil.resolve_name", "pydoc.locate") and args:
            s.wait(args[0], lambda k: s.learn(out, ("f", k[1].replace(":", "."))) if k[0] == "s" and k[1] and k[1].replace(":", ".") in self.known else None)
        elif name == "string.Template" and args:
            self.constants(args[:1], lambda given: s.learn(out, ("y", self.as_letters(given[0])) if isinstance(given[0], str) else HIDDEN))
        elif name in ("re.sub", "re.subn") and len(args) > 2 and self.by_function(args[1]):
            rest = [args[0], args[2], args[3] if len(args) > 3 else named.get("count", s.slot(("n", 0))), args[4] if len(args) > 4 else named.get("flags", s.slot(("n", 0)))]

            def places(given: List[Any]) -> None:
                pattern = jh_pytext.function("re.compile", [given[0], given[3]]) if None not in given else None
                if isinstance(pattern, tuple):
                    self.each_place(node, pattern[1], args[1], given[1], given[2], out)
                else:
                    s.learn(out, HIDDEN)
            self.constants(rest, places)
        elif name in jh_pytext.FUNCTIONS or name[:4] == "str." or name[:6] == "bytes.":
            self.worked_out(name, args, named, out)

    def worked_out(self, name: str, args: List[int], named: Dict[str, int], out: int) -> None:
        s, many = self.s, len(args)
        self.filled = self.filled or name in ("io.StringIO", "io.BytesIO") and many + len(named) > 0

        def tell(given: List[Any]) -> None:
            got = jh_pytext.function(name, given[:many], dict(zip(named, given[many:]))) if None not in given else ...
            if got is ...:
                got = NUMBER if name in jh_pytext.NUMBERS else [...] if name in jh_pytext.LISTS else ...
            if isinstance(got, tuple) and got[:1] == ("x",):
                s.learn(out, got)
            else:
                self.say(got, out)
        self.constants([*args, *named.values()], tell, (lambda: s.learn(out, ANY)) if name in _PY_MAKES or name[:4] == "str." else None)
        if name in jh_pytext.NUMBERS and name not in ("ord", "int"):
            self.give_up(lambda: None if s.held[out] else s.learn(out, NUMBER))

    adds = frozenset((("f", "operator.add"), ("f", "operator.concat")))

    def of_constant(self, node: ast.Call, name: str) -> Optional[bool]:
        """What sorted(..., reverse=True) says: None when only the running program knows"""
        for one in node.keywords if node is not None else ():
            if one.arg == name:
                return bool(one.value.value) if isinstance(one.value, ast.Constant) else None
        return False if node is not None else None

    def all_of(self, atom: Atom, name: str, out: int) -> None:
        each, key = self.s.slot(), self.s.slot(ANY)
        self.taken(atom, ANY, each, True)
        self.s.give_list("row", [self.s.slot(self.s.list_of([key, each])) if name == "items" else each if name == "values" else key], out, None, True)

    def pairs(self, atom: Atom, out: int) -> None:
        """dict([("a", eval)])"""
        made = self.s.object()
        self.s.items(atom, lambda pair: self.s.wait(pair, lambda a: self.under(made, self.s.lists[a[1]][0], self.s.lists[a[1]][1])
                                                    if a[0] == "l" and len(self.s.lists[a[1]]) == 2 else None))
        self.s.learn(out, made)

    def called(self) -> List[Called]:
        out: List[Called] = []
        for node, callee, args, named in self.calls:
            full = self.wanted_of(callee)
            if full:
                if not _plainly(callee, full):
                    out.append((self.offset(callee.lineno, callee.col_offset), self.offset(callee.end_lineno, callee.end_col_offset), full, False))
                continue
            known = {a[0] for a in self.s.held[self.of[callee]]} if callee in self.of else set()
            names = {a[1] for a in self.s.held[self.of[callee]] if a[0] == "f"} if callee in self.of else set()
            if "r" in known or names & {"functools.partial", "getattr", "list", "tuple", "dict", "vars", "str"} or names and names <= set(_PY_LOOKS) or \
                    isinstance(callee, ast.Name) and callee.id in _PY_ONLY_LOOKS and self.of.get(callee) not in self.bound_slots:
                continue
            for arg in list(args) + list(named.values()):
                arg = self.unspread(arg)
                given = self.wanted_of(arg)
                if given:
                    out.append((self.offset(arg.lineno, arg.col_offset), self.offset(arg.end_lineno, arg.end_col_offset), given, True))
        return out


    def texts(self) -> List[Tuple[int, int, str]]:
        """The expressions that give one text and are not written as one: from, to, and the text."""
        unknown = self.s.unknown()
        out = []
        secret = dict.fromkeys(node for node in self.secret if not isinstance(node, (ast.Constant, ast.JoinedStr)))
        inside: Set[int] = set()                                    # (what an outer one is made of is not written again)
        for node in itertools.chain(reversed(self.made), secret):
            if id(node) in inside or node in self.formats or isinstance(getattr(node, "ctx", None), ast.Store):
                continue
            said = self.text(self.of.get(node), unknown, node in secret)
            if said and not self.is_anything(node, said) and (not (isinstance(node, ast.JoinedStr) and len(node.values) == 1 and isinstance(node.values[0], ast.Constant) and not self.in_pieces(node)) or self.shells.read(said, said)):
                out.append((self.offset(node.lineno, node.col_offset), self.offset(node.end_lineno, node.end_col_offset), self.told_at(node, said)))
                inside.update(map(id, ast.walk(node)))
        for node, said, grown in itertools.chain(((*one, False) for one in self.written), ((node, self.built(self.of.get(node)), False) for node in self.passed),
                                                 ((node, self.built(at), True) for at, node in self.grown.items())):
            if said and node not in self.in_an_f:
                out.append((*self.place(node), self.told_at(node, said, grown)))
        return self.and_with_gaps(self.with_calls(out))

    def each_below(self, node: Any) -> Iterable[Any]:
        return (one for one in ast.walk(node) if hasattr(one, "lineno"))

    def is_bare_name(self, node: Any) -> bool:
        return isinstance(node, (ast.Name, ast.Attribute)) or isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice)


def _secret_target(target: ast.AST) -> bool:
    return SECRET_NAME_RE.search(_secret_name(target)) is not None


def _secret_name(target: ast.AST) -> str:
    name = target.id.partition("\x01")[0] if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else \
        target.slice.value if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) else ""
    return name if isinstance(name, str) else ""


def _plainly(callee: ast.AST, full: str) -> bool:
    """Is the function called under its own name already?"""
    head, _, last = full.rpartition(".")
    if isinstance(callee, ast.Name):
        return not head and callee.id == last
    return isinstance(callee, ast.Attribute) and callee.attr == last and isinstance(callee.value, ast.Name) and callee.value.id == head


_PY_BYTES = frozenset(("append", "extend", "insert", "pop", "remove", "reverse", "clear", "write", "writelines"))         # what changes a bytearray, or a StringIO


def _bytes_changed(text: str, name: str, given: List[Any]) -> str:
    """What a bytearray is after a change"""
    row = bytearray(jh_pytext.letters_of(text).encode("latin-1"))
    getattr(row, name)(*(one if not isinstance(one, str) else jh_pytext.letters_of(one).encode("latin-1") for one in given))
    return str(jh_pytext.held(row))


def _packed_into(text: str, given: List[Any]) -> Any:
    """struct.pack_into(">I", data, 0, 1702257004)"""
    form, begin, *values = given
    row = bytearray(jh_pytext.letters_of(text).encode("latin-1"))
    packed = jh_pytext.function("struct.pack", [form, *values], {})
    if not isinstance(packed, str):                                 # (it is not worked out)
        return ...
    part = jh_pytext.letters_of(packed).encode("latin-1")
    begin = begin if begin >= 0 else len(row) + begin
    if not 0 <= begin <= len(row) - len(part):
        raise ValueError(begin)
    row[begin:begin + len(part)] = part
    return str(jh_pytext.held(row))


def _around(text: str, sign: str) -> Atom:
    """"cb_%d_x" % n, "cb_{}_x".format(n): what is known of it"""
    said = [m for m in re.finditer(r"%(?:%|(?:\(\w+\))?[-+ #0-9.*]*[a-zA-Z])" if sign == "%" else r"\{\{|\}\}|\{[^{}]*\}", text) if m.group() not in ("%%", "{{", "}}")]
    if not said:
        return ANY
    ends = text[:said[0].start()], text[said[-1].end():]
    begin, end = [one.replace("%%", "%") if sign == "%" else one.replace("{{", "{").replace("}}", "}") for one in ends]
    return ("s", None, begin[:64], end[-64:]) if begin or end else ANY


class Found(NamedTuple):
    calls: List[Called]
    texts: List[Tuple[int, int, str]]
    whole: bool                                     # False: there was too much in the file to follow all of it
    brief: bool = False                             # of what is crowded in it only a few things of each kind were followed
    strange: bool = False                           # some of its lines are no code of this language
    passing: FrozenSet[Tuple[int, int]] = frozenset()       # the texts that are a whole command from somewhere else: from, to


def _global_names(tree: ast.Module) -> None:
    """globals()["v"] is the v of the file, unless the function has one of its own"""
    todo: List[Tuple[Any, Optional[Any]]] = [(tree, None)]
    found: Dict[Any, List[Any]] = {}
    while todo:
        node, home = todo.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            home = node
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) and node.slice.value.isidentifier() and \
                isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id == "globals":
            found.setdefault(home, []).append(node)
        todo += [(one, home) for one in ast.iter_child_nodes(node)]
    names = {one.id for one in ast.walk(tree) if isinstance(one, ast.Name) and isinstance(one.ctx, ast.Store)} if found else set()
    for home, nodes in found.items():
        own = {one.id for one in ast.walk(home) if isinstance(one, ast.Name) and isinstance(one.ctx, ast.Store)} | {one.arg for one in ast.walk(home) if isinstance(one, ast.arg)} \
            if home is not None else set()
        said = {name for one in ast.walk(home) if isinstance(one, ast.Global) for name in one.names} if home is not None else set()
        named = []
        for node in nodes:
            name = node.slice.value
            if name in names and (name in said or name not in own):
                here = {field: getattr(node, field) for field in ("lineno", "col_offset", "end_lineno", "end_col_offset")}
                node.__class__, ctx = ast.Name, node.ctx            # type: ignore[assignment]
                node.__dict__.clear()
                node.id, node.ctx = name, ctx                       # type: ignore[attr-defined]
                node.__dict__.update(here)
                named.append(name)
        if home is not None and named and isinstance(home.body, list):
            home.body.insert(0, ast.copy_location(ast.Global(names=sorted(set(named) - said)), home.body[0]))


def in_python(text: str) -> Found:
    """What a Python file hides."""
    known = True
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError):                       # not for this Python: for Python 2, for a newer one, or broken somewhere
                import jh_pyparse
                tree, known = jh_pyparse.parse(text)
    except (RecursionError, MemoryError):
        return Found([], [], False)
    import jh_runpy
    run = jh_runpy.PyRun(tree, _Python.known)
    is_run = _is_run(run)                                           # (on the tree as it is written)
    if "globals()" in text:
        _global_names(tree)
    _gathered(tree)
    lines = text.split("\n")
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)

    def offset(line: int, column: int) -> int:                      # (a column counts the bytes of the line)
        said = lines[line - 1]
        return starts[line - 1] + (column if said.isascii() else len(said.encode("utf-8", "surrogatepass")[:column].decode("utf-8", "surrogatepass")))

    names = [(node, node.id) for node in ast.walk(tree) if isinstance(node, ast.Name)]

    def made() -> _Python:
        for node, name in names:                                    # (a reading before this one gave them the names of their versions)
            node.id = name
        sweep = _Python(tree, offset)
        sweep.run, sweep.is_run = run, is_run
        if re.search(r"bytearray|StringIO|BytesIO|\barray\b|memoryview|pack_into", text):
            sweep.s.back = {}
        sweep.text_ = text
        return sweep
    return _found(made)._replace(strange=not known)


class _Renamed:
    """Whose name it is, and which of its versions: a name that is given something twice is two names (jh_versions)."""

    def __init__(self, scopes: Any, tree: Any) -> None:
        import jh_jsparse
        self.scopes = scopes
        self.loose: Dict[str, Any] = {}                             # x = 1, and nobody declares it
        self.of_version: Dict[Any, Any] = {}
        self.root: Dict[Any, Any] = {}
        self.told: Optional[jh_versions.Told] = None
        try:
            self.told = jh_versions.in_script(tree, self.resolve, self.declare, jh_jsparse.children)
        except jh_versions.TooMany:
            pass

    def __getattr__(self, name: str) -> Any:
        return getattr(self.scopes, name)

    def declare(self, node: Any) -> Any:
        found = self.scopes.resolve(node)
        if found is None and self.scopes._sites.get(node) is not None:
            found = self.loose.get(node.name)
            if found is None:
                found = self.loose[node.name] = _Loose(node.name)
        return found

    def version(self, one: Tuple[Any, int]) -> Any:
        if not one[1]:
            return one[0]
        got = self.of_version.get(one)
        if got is None:
            got = self.of_version[one] = copy.copy(one[0])
            self.root[got] = one[0]
        return got

    def resolve(self, node: Any) -> Any:
        if self.told is not None and node in self.told.place:
            return self.version(self.told.place[node])
        found = self.scopes.resolve(node)
        return found if found is not None or not self.loose else self.loose.get(node.name) if self.scopes._sites.get(node) is not None else None

    def plain(self, node: Any) -> Any:
        """Whose name it is, whatever the version"""
        found = self.resolve(node)
        return self.root.get(found, found)

    def every(self, bind: Any) -> Any:
        """The version that holds all of them"""
        return self.version((bind, jh_versions.EVERY)) if self.told is not None and (bind, jh_versions.EVERY) in self.told.joins else bind


class _Loose:
    kind, module, imported = "global", None, None

    def __init__(self, name: str) -> None:
        self.name = name


def together(one: Found, other: Found) -> Found:
    """What a file hides that can be read in two ways"""
    made = {(a, b) for found in (one, other) for a, b, _ in found.texts if (a, b) not in found.passing}
    return Found(sorted({*one.calls, *other.calls}, key=_in_place), sorted({*one.texts, *other.texts}, key=_in_place), one.whole and other.whole,
                 one.brief or other.brief, one.strange and other.strange, (one.passing | other.passing) - made)


def _in_place(one: Tuple[Any, ...]) -> Tuple[int, int, str]:
    return one[0], one[1], repr(one[2:])


def _is_open(parts: Optional[List[Any]]) -> bool:
    """Is something among this that only the running program knows?"""
    return parts is None or (parts.unknown if isinstance(parts, _Same) else None in parts)


def _all_from(begin: Iterable[Any], ways: Mapping[Any, Iterable[Any]]) -> Set[Any]:
    """These, and all that is reached from them"""
    met = set(begin)
    todo = list(met)
    while todo:
        new = [one for one in ways.get(todo.pop(), ()) if one not in met]
        met.update(new)
        todo += new
    return met


def _swept(sweep: Any, most: Most) -> bool:
    """Read the file as far as this allows. Has all of it been read?"""
    s = sweep.s
    s.most = most
    try:
        sweep.build()
        sweep.ways_to.clear()                                       # (what was asked for before all was read is asked again)
        s.last_step, s.last_fact = min(MOST_STEPS, s.steps + most.steps), min(MOST_FACTS, s.facts + most.facts)
        sweep.settle()
    except Exception as fault:                                      # _TooMuch, or a fault of our own: one file must not end a scan, and
        sweep.fault = fault                                         # it is named as not read in full, which fails a gate
        return False
    return not sweep.short


def _taken_apart(*these: Any) -> None:
    """All that a reading made holds on to it, and it to them. Cut that, and they go at once: to look for them takes a third of the time."""
    for one in these:
        vars(one).clear()


def _found(made: Callable[[], Any]) -> Found:
    """What the sweep finds; when it has to stop, what it has found by then."""
    collects = gc.isenabled()                                       # (nearly all that is made stays until the end: to look for what does not
    gc.disable()                                                    # takes a fifth of the time)
    try:
        return _readings(made)
    finally:
        gc.unfreeze()
        if collects:
            gc.enable()


def _kinds_of(said: str) -> Set[bool]:
    """The commands in this text: is one that feeds a shell among them, and one that lets an agent do as it likes?"""
    return {bool(fetches(piece)) for _, _, piece in commands_in(said)}


def _commands_of(said: str) -> Set[str]:
    return {" ".join(piece.split()) for _, _, piece in commands_in(said)}


def _made_before(said: str, written: List[str], first: Dict[str, str]) -> Optional[str]:
    """t += "echo done", behind a command that the first look has told of: every command of this text is one of those, and so it only comes by here. What
    the first look wrote of them, or None. written: the texts that it wrote behind an expression; first: filled from them, once"""
    if written and not first:
        for text in written:
            for with_ in ("0", ""):
                for command in _commands_of(text.replace(UNKNOWN, with_)):
                    first.setdefault(command, text)
        first.setdefault("", "")                                    # (looked at, whatever was found)
    mine = _commands_of(said)
    return "\n".join(sorted({first[command] for command in mine})) if mine and all(command in first for command in mine) else None


def _readings(made: Callable[[], Any]) -> Found:
    out, shells, sweep = Found([], [], False), Texts(), None
    for most in (EXACT, BRIEF, LEAST):
        try:
            sweep = sweep or made()
            if sweep.is_too_large(most):
                continue
        except Exception:
            break
        sweep.shells = shells
        whole = _swept(sweep, most)
        sweep.is_loose = not whole or not most.all
        brief = fault = False
        calls, texts = [], []                                       # type: ignore[var-annotated]
        try:
            calls = sweep.called()
            texts = sweep.texts()
            whole = whole and not sweep.short
        except Exception:                                           # (the calls that are known by then stay)
            whole = False
        if whole:
            try:
                brief = sweep.supposed(False)
                calls = sorted({*calls, *(sweep.called() if sweep.empty_at else ())})
            except Exception:                                       # (what was found before that stays, and the file is named)
                fault = True
        try:
            calls = [*calls, *sweep.strays(calls)]
        except Exception:
            fault = True
        if whole:
            try:
                brief, known = sweep.supposed(True) or brief, {one[:2] for one in texts}
                behind = {b: _kinds_of(said) for a, b, said in texts if a == b}
                as_supposed = {" ".join(said.replace(UNKNOWN, with_).split()): said for a, b, said in texts if a == b for with_ in ("0", "")}
                written = [said for a, b, said in texts if a == b][:LONGEST]
                first: Dict[str, str] = {}                           # a command -> the text of the first look that tells of it
                for one in sweep.texts() if sweep.empty_at else ():
                    if one[:2] in known or not (fetches(one[2]) or command_in(one[2])) or one[1] in behind and _kinds_of(one[2]) <= behind[one[1]]:
                        continue
                    same = as_supposed.get(" ".join(one[2].split())) or _made_before(one[2], written, first)
                    if same is not None:                            # (the same command comes by here: with the part that nobody knows, as where it is made)
                        one = (one[1], one[1], same)
                        sweep.passing.add(one[:2])
                    texts.append(one)
            except Exception:
                fault = True
        if not most.all:                                            # (of what was found at first nothing is lost)
            met = {(a, b) for a, b, _ in out.texts}
            calls, texts = sorted({*out.calls, *calls}), sorted([*out.texts, *(one for one in texts if one[:2] not in met)])
        if shells.samples and sweep.can_run(shells.samples):        # (one of them is no sample at all: the file is named)
            shells.count[1] |= 1
        out = Found(calls, texts, whole and sweep.is_run and not fault, out.brief or brief or bool(shells.samples) or not most.all and sweep.s.left_out or sweep.s.no_room,
                    passing=out.passing | sweep.passing)
        _taken_apart(sweep.s, sweep)
        if whole:
            break
        sweep = None                                                # (the memory of the one before that of the other)
        gc.collect()
        gc.freeze()                                                 # (the tree of a large file: it is not looked through once more, after the next one)
    return out._replace(whole=out.whole and shells.whole())


def _is_run(run: Any) -> bool:
    """Work out what is known by itself. A fault of ours in there does not take the rest with it, but the file is named as not read in full."""
    try:
        run.work_out()
    except Exception:
        return False
    return not run.faulty


# ---------------------------------------------------------------------------------------------------------------------------
# JavaScript and TypeScript
# ---------------------------------------------------------------------------------------------------------------------------

_JS_HELPERS = ("require", "process.mainModule.require", "module.require", "process.getBuiltinModule", "module.createRequire", "String.fromCharCode",
               "String.fromCodePoint", "String.raw", "String", "Number", "parseInt", "atob", "unescape", "decodeURIComponent", "decodeURI", "Buffer.from", "Array.from", "Array.of",
               "Object.values", "Object.assign", "Object.freeze", "Object.create", "Object.entries", "Reflect.apply", "Reflect.get", "Reflect.set", "Reflect.construct", "util.promisify", "setTimeout", "setInterval",
               "Promise.resolve", "structuredClone", "document.defaultView", "JSON.parse", "btoa", "escape", "encodeURIComponent", "encodeURI", "TextDecoder", "TextDecoder.decode",
               "Uint8Array", "Uint8Array.from", "Uint8Array.of", "Object.keys", "Object.getOwnPropertyNames", "Object.fromEntries", "Reflect.ownKeys", "Map", "Set",
               "Object.defineProperty", "Object.defineProperties", "Reflect.defineProperty", "Symbol", "Symbol.for", "Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "EvalError", "URIError",
               "path.basename", "path.join", "path.extname", "path.dirname", "path.normalize", "path.resolve", "URL", "URLSearchParams", "Function.prototype")
_JS_COUNTING = frozenset("- * / % ** << >> >>> & | ^".split())
_JS_OF_ONE = frozenset("String Number atob btoa escape unescape decodeURI decodeURIComponent encodeURI encodeURIComponent".split())        # the first is all they take
_JS_WHOLE = frozenset(("window", "globalThis", "global", "self", "top", "parent", "frames"))
# an expression of these kinds makes so many slots of its own, at the least
_JS_SLOTS = {**dict.fromkeys("MemberExpression CallExpression BinaryExpression AssignmentExpression UnaryExpression LogicalExpression SequenceExpression ArrayExpression "
                             "ConditionalExpression FunctionExpression FunctionDeclaration NewExpression ArrowFunctionExpression RegExpLiteral".split(), 1),
             "TemplateLiteral": 2, "ObjectExpression": 3}
_A_NUMBER_RE = re.compile(r"-?(?:\d+(?:\.\d+)?(?:e[+-]?\d+)?|inf(?:inity)?|nan)\Z", re.I)
_JS_TOKENS = frozenset(("iterator", "asyncIterator", "toStringTag", "hasInstance", "isConcatSpreadable", "match", "matchAll", "replace", "search", "species", "split",
                        "toPrimitive", "unscopables", "dispose", "asyncDispose"))          # Symbol.iterator
MOST_BOUND = 4                      # f.call.call.call
_JS_MODULES = frozenset(("child_process", "path", "util", "module", "process", "buffer", "vm"))
_JS_WITH_THIS = frozenset(("forEach", "map", "filter", "find", "findLast", "findIndex", "some", "every", "flatMap"))       # each(f, this)
_JS_GOES_ON = frozenset(("forEach", "map", "filter", "find", "some", "every", "flatMap", "reduce", "replace", "replaceAll"))
_JS_ROUNDS = frozenset(("forEach", "map", "flatMap", "reduce", "reduceRight"))
_JS_TESTS = frozenset(("vitest", "@jest/globals", "jest-mock", "expect", "expect-type", "chai", "bun:test", "@playwright/test", "ts-jest", "ts-jest/utils", "jest"))
_JS_LOOKS_AT = frozenset(("expect", "expect.soft", "expectTypeOf", "assertType", "vi.isMockFunction", "jest.isMockFunction"))
_JS_GIVES_IT_BACK = frozenset(("vi.mocked", "jest.mocked", "mocked"))
_JS_LIST = frozenset(("pop", "shift", "at", "find", "findLast", "concat", "slice", "filter", "values", "flat", "sort", "reverse", "toReversed", "toSorted",
                      "splice", "map", "forEach", "some", "every", "flatMap", "reduce", "push", "unshift", "join"))
_JS_TEXT = frozenset(("replace", "replaceAll", "split", "concat", "slice", "substring", "substr", "charAt", "at", "toLowerCase", "toUpperCase", "toString", "valueOf",
                      "trim", "trimStart", "trimEnd", "trimLeft", "trimRight", "repeat", "padStart", "padEnd", "normalize", "charCodeAt", "codePointAt", "toLocaleLowerCase",
                      "toLocaleUpperCase", "match", "matchAll", "indexOf", "lastIndexOf", "search", "subarray"))
_JS_NUMBERS = frozenset(("charCodeAt", "codePointAt", "indexOf", "lastIndexOf", "search", "Number", "parseInt"))
_JS_WRAPPERS = frozenset(("ParenthesizedExpression", "NonNullExpression", "AsExpression", "TypeAssertion", "SatisfiesExpression", "InstantiationExpression"))
_JS_MAKES = frozenset(("BinaryExpression", "AssignmentExpression", "TemplateLiteral", "CallExpression", "TaggedTemplateExpression", "NewExpression"))
_JS_ASKED = frozenset(part for name in ("eval", "Function", "child_process.exec", "child_process.execSync", *_JS_HELPERS) for part in name.split(".")) | {"constructor"}
_JS_LOOPS = frozenset(("ForStatement", "ForOfStatement", "ForInStatement", "WhileStatement", "DoWhileStatement"))
_JS_FUNCTIONS = ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression")
# what gives the same for the same arguments, whenever the program runs
_JS_TAGGED = frozenset(("document.createElement", "document.createElementNS"))
_JS_NOT_AGAIN = frozenset(("ClassDeclaration", "ClassExpression", "YieldExpression", "GotoStatement", "StaticStatement", "WithStatement"))    # not read once more


def _js_path_of(node: Any) -> Optional[str]:
    """t, this.t, t["a"].b: a place that is the same one in every turn of a loop, as one word"""
    parts: List[str] = []
    while node.kind == "MemberExpression":
        name = getattr(node.property, "name", None) if not node.computed else str(node.property.value) if node.property.kind == "Literal" else None
        if name is None:
            return None
        parts.append(name)
        node = node.object
    name = node.name if node.kind == "Identifier" else "this" if node.kind == "ThisExpression" else None
    return ".".join([name, *reversed(parts)]) if name is not None else None


def _js_gathered(tree: Any, scopes: Any = None) -> None:
    """for (const c of codes) s += f(c);  is read as  s += codes.map((c) => f(c)).join(""), and  items.push(f(c))  likewise: in the
    order in which the loop goes. Only where a loop does nothing else, and only for a text or a list that begins as one."""
    import jh_jsparse
    texts: Set[str] = set()
    lists: Set[str] = set()
    put: Dict[Any, int] = collections.Counter()
    used: Dict[Any, int] = collections.Counter()                    # (function, name) -> how often it stands there
    sites = scopes._sites if scopes is not None else {}

    def begins(path: Optional[str], value: Any) -> None:
        if path is None or value is None:
            return
        if value.kind == "Literal" and isinstance(value.value, str) or value.kind == "TemplateLiteral":
            texts.add(path)
        elif value.kind == "ArrayExpression" and not value.elements:
            lists.add(path)
        elif value.kind == "ObjectExpression":                      # t = {a: ""}
            for one in value.properties:
                name = str(getattr(one.key, "name", getattr(one.key, "value", ""))) if one.kind == "Property" and not one._fields.get("computed") else ""
                if name and one.value is not None and one.value.kind in ("Literal", "ArrayExpression"):
                    begins(path + "." + name, one.value)
    todo: List[Tuple[Any, Tuple[Any, ...]]] = [(tree, (tree,))]
    bodies = []
    while todo:
        node, homes = todo.pop()
        kind = node.kind
        if kind == "Identifier":
            used.update((home, node.name) for home in homes[-8:])
        elif kind in _JS_FUNCTIONS:
            homes += (node,)
        todo += [(n, homes) for n in jh_jsparse.children(node)]
        if kind in ("VariableDeclarator", "AssignmentExpression"):
            begins(_js_path_of(node.id if kind[0] == "V" else node.left), node.init if kind[0] == "V" else node.right)
        elif kind == "PropertyDefinition" and not node._fields.get("computed"):
            begins("." + str(getattr(node.key, "name", getattr(node.key, "value", ""))), node.value)
        elif kind == "CallExpression" and node.callee.kind == "MemberExpression" and (node.callee.computed or node.callee.property.name in _PUTS):
            put[_js_path_of(node.callee.object)] += 1
        elif kind == "Append" or kind == "Send" and node.name in _PUTS:
            put[_js_path_of(node.left if kind == "Append" else node.object)] += 1
        for held in ("body", "consequent"):
            body = node._fields.get(held) if isinstance(node._fields, dict) else None
            if isinstance(body, list) and any(one.kind in ("ForStatement", "ForOfStatement", "ExpressionStatement") for one in body):
                bodies.append((node, held, body, homes[-1]))
    if texts or lists:
        for node, held, body, home in reversed(bodies):             # (inner ones first)
            node._fields[held] = [new for one in body for new in _js_gather(one, texts, lists, put, lambda name, home=home: used[home, name], sites)]     # type: ignore[misc]


def _js_copy(node: Any) -> Any:
    new = object.__new__(type(node))
    for kind in type(node).__mro__:
        for name in getattr(kind, "__slots__", ()):
            setattr(new, name, getattr(node, name))
    return new


def _js_put_in(node: Any, lets: Dict[str, Any], size: List[int], sites: Dict[Any, Any]) -> Any:
    """n = f(c); s += g(n)  is  s += g(f(c)): the expression, with what these names stand for in it"""
    import jh_jsparse
    size[0] += 1
    if size[0] > 4 * SMALL:
        raise _TooMuch
    if node.kind == "Identifier":
        if node.name in lets:
            return _js_put_in(lets[node.name], {}, size, sites)
        same = _js_copy(node)
        if node in sites:                                           # (whose name it is)
            sites[same] = sites[node]
        return same
    if node.kind in _JS_FUNCTIONS and any(one.kind == "Identifier" and one.name in lets for param in node.params for one in jh_jsparse.walk(param)) or \
            node.kind in ("AssignmentExpression", "Append") and node.left.kind == "Identifier" and node.left.name in lets or \
            node.kind == "UpdateExpression" and node.argument.kind == "Identifier" and node.argument.name in lets:
        raise _TooMuch
    new = _js_copy(node)
    if isinstance(node._fields, dict):
        plain = {"MemberExpression": "property", "Property": "key"}.get(node.kind) if not node._fields.get("computed") else None        # a.n, {n: 1}
        new._fields = {name: value if name == plain and not node._fields.get("shorthand") else _js_put_in(value, lets, size, sites) if isinstance(value, jh_jsparse.Node) else
                       [_js_put_in(one, lets, size, sites) if isinstance(one, jh_jsparse.Node) else one for one in value] if isinstance(value, list) else value
                       for name, value in node._fields.items()}
    elif hasattr(node, "left"):
        new.left, new.right = _js_put_in(node.left, lets, size, sites), _js_put_in(node.right, lets, size, sites)
    return new


def _js_counted(loop: Any) -> Optional[Tuple[Any, Any]]:
    """for (let i = 0; i < end; i += 2): the name, and the numbers that it goes through"""
    import jh_jsparse
    init, test, step = loop.init, loop.test, loop.update
    if init is None or test is None or step is None or init.kind != "VariableDeclaration" or test.kind != "BinaryExpression" or test.operator not in ("<", "<=", ">", ">="):
        return None
    name = init.declarations[0].id
    if name.kind != "Identifier" or init.declarations[0].init is None or test.left.kind != "Identifier" or test.left.name != name.name:
        return None
    if step.kind == "UpdateExpression" and step.argument.kind == "Identifier" and step.argument.name == name.name:
        by = None
    elif step.kind == "AssignmentExpression" and step.operator in ("+=", "-=") and step.left.kind == "Identifier" and step.left.name == name.name:
        by = step.right
    else:
        return None
    return name, jh_jsparse.Node("Counted", test, test, begin=init.declarations[0].init, end_=test.right, by=by, down=step.operator[0] == "-", sign=test.operator)


def _js_gather(loop: Any, texts: Set[str], lists: Set[str], put: Dict[Any, int], used: Callable[[str], int], sites: Dict[Any, Any]) -> List[Any]:
    import jh_jsparse
    made = jh_jsparse.Node
    before: List[Any] = []
    if loop.kind == "ForOfStatement" and loop.left.kind == "VariableDeclaration" and not loop.await_:
        target, row, body = loop.left.declarations[0].id, loop.right, loop.body
    elif loop.kind == "ForStatement":
        counted = _js_counted(loop)
        if counted is None:
            return [loop]
        (target, row), body = counted, loop.body
        before = [loop.init] if len(loop.init.declarations) > 1 else []
    elif loop.kind == "ExpressionStatement" and loop.expression.kind == "CallExpression" and loop.expression.callee.kind == "MemberExpression" and not loop.expression.callee.computed and \
            loop.expression.callee.property.name == "forEach" and len(loop.expression.arguments) == 1 and loop.expression.arguments[0].kind in _JS_FUNCTIONS and \
            len(loop.expression.arguments[0].params) == 1:
        target, row, body = loop.expression.arguments[0].params[0], loop.expression.callee.object, loop.expression.arguments[0].body
    else:
        return [loop]
    todo = list(body.body) if body.kind == "BlockStatement" else [body]
    if not 0 < len(todo) <= 12:
        return [loop]

    def arrow(value: Any) -> Any:
        return made("ArrowFunctionExpression", value, value, async_=False, type_parameters=None, params=[target], return_type=None, body=value)

    def rows_of(part: Any) -> List[Any]:
        return [] if part is None else list(part.body) if part.kind == "BlockStatement" else [part]

    def plain(one: Any) -> Any:
        while one.kind in ("ExpressionStatement", "Valued") and (one.kind[0] == "E" or len(one.body) == 1):
            one = one.expression if one.kind[0] == "E" else one.body[0]
        return one

    def put_in(value: Any) -> Any:
        return _js_put_in(value, lets, [0], sites) if lets else value

    def not_so(test: Any) -> Any:
        return made("UnaryExpression", test, test, operator="!", prefix=True, argument=test)

    def of_two(test: Any, one: Any, two: Any) -> Any:
        """if (a) { s += b; } else { s += c; }  is  s += a ? b : c"""
        if not one.kind == two.kind in ("AssignmentExpression", "Append") or _js_path_of(one.left) is None or _js_path_of(one.left) != _js_path_of(two.left):
            return None
        if one.kind == "AssignmentExpression" and one.operator == two.operator:
            return made("AssignmentExpression", one, one, left=one.left, operator=one.operator,
                        right=made("ConditionalExpression", one.right, one.right, test=test, consequent=one.right, alternate=two.right))
        if one.kind == "Append":
            return made("Append", one, one, left=one.left, right=made("ConditionalExpression", one.right, one.right, test=test, consequent=one.right, alternate=two.right))
        return None

    def occurs(name: str, where: Any) -> int:
        return sum(1 for n in jh_jsparse.walk(where) if n.kind == "Identifier" and n.name == name)

    def is_list(one: Any) -> bool:
        return _is_among(_js_path_of(one), lists) and put[_js_path_of(one)] == 1
    names: Set[Optional[str]] = set()
    turns = {n.name for n in jh_jsparse.walk(target) if n.kind == "Identifier"}
    lets: Dict[str, Any] = {}
    tests, values, out = [], [], []
    try:
        while todo:
            one = plain(todo.pop(0))
            if one.kind == "EmptyStatement":
                continue
            if one.kind in ("IfStatement", "ConditionalExpression"):
                then, other = rows_of(one.consequent), rows_of(one.alternate)
                if len(then) == len(other) == 1:
                    one = of_two(one.test, plain(then[0]), plain(other[0]))
                elif not other and not out and (not todo or len(then) == 1 and plain(then[0]).kind == "ContinueStatement"):
                    away = len(then) == 1 and plain(then[0]).kind == "ContinueStatement"
                    tests.append(put_in(not_so(one.test) if away else one.test))
                    todo = todo if away else then
                    continue
                elif not other and len(then) == 1 and plain(then[0]).kind == "AssignmentExpression" and plain(then[0]).operator == "=" and \
                        plain(then[0]).left.kind == "Identifier" and plain(then[0]).left.name in lets:
                    then = plain(then[0])
                    one = of_two(one.test, then, made("AssignmentExpression", then, then, left=then.left, operator="=", right=then.left))
                else:
                    return [loop]
                if one is None:
                    return [loop]
            rows = [(d.id, d.init) for d in one.declarations] if one.kind == "VariableDeclaration" else []
            if one.kind == "AssignmentExpression" and one.left.kind == "Identifier" and (one.left.name in lets or one.operator == "=" and not occurs(one.left.name, one.right)):
                right = one.right if one.operator == "=" else made("BinaryExpression", one.right, one.right, left=one.left, operator=one.operator[:-1], right=one.right)
                rows = [(one.left, right)]
            if rows:                                                # const n = c.charCodeAt(0)
                for name, value in rows:
                    if name.kind != "Identifier" or value is None or name.name not in lets and (used(name.name) != occurs(name.name, loop) or occurs(name.name, value)):
                        return [loop]                               # (it is read behind the loop, or in the next turn)
                    lets[name.name] = put_in(value)
                continue
            if lets:
                one = put_in(one)
            value = None
            if one.kind == "AssignmentExpression" and _is_among(_js_path_of(one.left), texts):
                name = one.left
                if one.operator == "+=":
                    value = one.right
                elif one.operator == "=" and one.right.kind == "BinaryExpression" and one.right.operator == "+":
                    first, rest = one.right, []                     # s = s + a + b
                    while first.kind == "BinaryExpression" and first.operator == "+":
                        rest.append(first.right)
                        first = first.left
                    if _js_path_of(first) == _js_path_of(name):
                        value = rest.pop()
                        while rest:
                            value = made("BinaryExpression", value, rest[-1], left=value, operator="+", right=rest.pop())
            elif one.kind == "CallExpression" and one.callee.kind == "MemberExpression" and not one.callee.computed and one.callee.property.name == "push" and \
                    len(one.arguments) == 1 and is_list(one.callee.object):
                name, value = one.callee.object, one.arguments[0]
            elif one.kind == "Append" and (_is_among(_js_path_of(one.left), texts) or is_list(one.left)):
                name, value = one.left, one.right if is_list(one.left) else made("Chr", one.right, one.right, argument=one.right)
            elif one.kind == "Send" and one.name in ("push", "append") and len(one.arguments) == 1 and is_list(one.object):
                name, value = one.object, one.arguments[0]
            path = _js_path_of(name) if value is not None else None
            if path is None or path in names or path.partition(".")[0] in turns or value.kind == "SpreadElement":
                return [loop]
            names.add(path)
            values.append(value)
            for test in tests:
                row = made("GatheredExpression", test, test, row=row, each=arrow(test), joins=None)
            size_of, tests = tests, []
            values += size_of
            text = _is_among(path, texts)
            rows = made("GatheredExpression", value, value, row=row, each=arrow(value), joins=text)
            change = made("AssignmentExpression", loop, loop, left=name, operator="+=" if text else "=", right=rows)       # (not at the value: the function is there)
            out.append(made("ExpressionStatement", loop, loop, expression=change))
    except _TooMuch:
        return [loop]
    size = 0
    for value in values + tests:
        for inner in jh_jsparse.walk(value):
            size += 1
            if size > 4 * SMALL or inner.kind in ("Identifier", "MemberExpression") and _js_path_of(inner) in names:
                return [loop]
    return before + out if out else [loop]


_JS_NO_TEXT = frozenset(("-", "*", "/", "%", "**", "|", "&", "^", "<<", ">>", ">>>", "<", ">", "<=", ">=", "==", "!=", "===", "!==", "in", "instanceof"))


class _Script(_Language):
    downloads_asked = False

    from_the_end = empty_is_no = False
    wanted = frozenset(("eval", "Function", "child_process.exec", "child_process.execSync"))
    known = _roads(wanted, ()) | _roads(_JS_HELPERS, ())
    sought_for = _JS_ASKED
    worst = "eval"
    list_join = True
    itself = True
    by_any_name = True

    lists_say = True

    replaced: Optional[Set[str]] = None             # the modules that a test puts something else in the place of

    def __init__(self, tree: Any, scopes: Any, text: str = "") -> None:
        super().__init__()
        self.scopes, self.text_ = scopes, text
        self.s.units = halves
        self.flats: Dict[int, int] = {}                             # how many ways [[a, b], c].flatten has come out
        self.whole_flat: Dict[int, int] = {}
        self.fields: Dict[Any, int] = {}
        self.tokens: Dict[str, Atom] = {}                           # Symbol.iterator, Array.prototype, and what stands for it
        self.bound_at: Dict[Atom, int] = {}                         # a function -> its slot, for f.bind(null, "a")
        self.bound_as: Dict[int, Atom] = {}
        self.nested: Dict[Any, int] = {}                            # a list in a list, and other things that are made only once
        self.given_back: Dict[Any, List[Any]] = {}                  # what a function returns
        self.arguments: Dict[Any, Dict[int, int]] = {}              # function -> the slots of arguments[0], arguments[1] ...
        self.class_of: Dict[int, Any] = {}                          # the object of a class, by its number -> the class as it is written
        self.the_world: Dict[str, int] = {}                         # the names that nothing in the file declares
        self.under_what: Dict[Tuple[Any, Any], Set[str]] = {}        # in what field of a thing, or by what method, this was put into it
        self.drawn_from: Dict[int, str] = {}                        # const {EOL} = os: the slot of this name -> the name it has there
        self.own_fields: Dict[int, Dict[Any, None]] = {}            # the slot of this.name -> where that stands
        self.this_in: Dict[Any, Any] = {}                           # `this`, `super` -> the function that it belongs to
        self.is_written_in: Dict[Any, Any] = {}                     # a method -> the class or the table that it is written in
        self.own_methods: List[Tuple[Any, int, int]] = []           # this.eval(...) that is taken for a method of its own: where it stands, and the two slots of `this`
        self.looks: Set[Any] = set()                                # the functions that look at it
        self.given_in: Dict[Any, Any] = {}                          # `arguments` -> the function that it belongs to
        self.by_place: Set[Any] = set()                             # arguments[0]: only one of them
        self.ask_all: Set[Any] = set()                              # the functions that look at more than that
        self.put_back: Set[Any] = set()                             # those that do  arguments[0] = x
        self.class_at: Dict[Any, Any] = {}                          # a method -> its class
        self.member_of: Dict[Any, Any] = {}                         # and what it is there: its definition
        self.base_this: Dict[Any, int] = {}                         # a function -> its `this`, whoever calls
        self.classes_of: Dict[int, Atom] = {}                       # a function that `new` is said to -> what stands for its class
        self.function_for: Dict[Atom, Atom] = {}                    # and back
        self.looped_names: Dict[int, int] = {}
        self.class_methods: Set[Any] = set()                        # the functions that stand in a class
        self.method_names: Set[Any] = set()
        self.lists_of: Dict[Any, int] = {}
        self.asks_first: Set[str] = set()
        self.tree = tree
        self.expressions: Optional[int] = None                      # how many there are, one counted for each slot that it makes at the least

    def is_too_large(self, most: Most) -> bool:
        if len(self.text_) <= 2 * most.expressions:                 # (each of them is more than one letter)
            return False
        if self.expressions is None:
            import jh_jsparse
            self.expressions = sum(_JS_SLOTS.get(one.kind, 0) for one in jh_jsparse.walk(self.tree))
        return self.expressions > most.expressions

    def makes(self, node: Any) -> bool:
        return node.kind in _JS_MAKES

    def signs(self, text: str) -> Iterable[str]:
        return text if text.isascii() else [halves(c) for c in joined(text)]

    def shown(self, text: str) -> str:
        return joined(text)

    def build(self) -> None:
        tree = self.tree
        import jh_jsparse
        self.left: Set[Any] = set()                                 # o.key = ...: written to, not read
        self.s.numbers_first = True
        self.optional: Set[Any] = set()                             # defaults in a pattern
        order: List[Tuple[Any, Optional[Any]]] = []
        self.returns: Dict[Any, int] = {}
        self.again: Set[Any] = set()                                # x += "a" in a loop
        self.renamed()
        self.whose_this()
        self.homes: Dict[Any, Set[Any]] = {}                        # the functions that declare a name
        todo: List[Tuple[Any, Optional[Any]]] = [(tree, None)]
        while todo:
            node, home = todo.pop()
            order.append((node, home))
            if node.kind in _JS_LOOPS and node not in self.again:
                self.again.update(n for n in jh_jsparse.walk(node) if n.kind == "AssignmentExpression" and n.operator == "+=" or n.kind in ("CallExpression", "YieldExpression") or n.kind in _JS_LOOPS)
            elif node.kind == "CallExpression" and node not in self.again and node.callee.kind == "MemberExpression" and \
                    getattr(node.callee.property, "name", None) in ("forEach", "map", "replace", "some", "every", "filter"):
                for one in node.arguments:
                    if one.kind in _JS_FUNCTIONS:
                        self.again.update(n for n in jh_jsparse.walk(one) if n.kind == "AssignmentExpression" and n.operator == "+=" or n.kind == "CallExpression")
            elif node.kind == "VariableDeclarator" and node.id.kind == "Identifier":
                self.homes.setdefault(self.scopes.resolve(node.id), set()).add(home)
            if node.kind == "CallExpression":
                self.callees.add(self.bare(node.callee))
            elif node.kind == "ObjectPattern":
                self.optional.update(prop.value for prop in node.properties if prop.kind == "Property")
            elif node.kind == "ArrayPattern":
                self.optional.update(item for item in node.elements if item is not None)
            if node.kind in _JS_FUNCTIONS:
                self.returns[node] = self.s.slot()
                home = node
            todo += [(child, home) for child in jh_jsparse.children(node)]
        self.yields: Dict[Any, List[Any]] = {}
        self.everything_in = order
        self.hands_out = {node for node, _ in order if node.kind in _JS_FUNCTIONS and node._fields.get("generator")}
        self.behind_ifs(node for node, _ in order if node.kind == "BlockStatement")
        for node, home in reversed(order):
            self.compile(node, home)
        self.taught()
        self.stand_for()
        for home in self.hands_out & self.returns.keys():           # what a function hands out one by one
            given = self.yields.get(home, [])
            given.sort(key=lambda n: n.start)
            self.given_back.setdefault(home, []).extend(n.argument for n in given)
            loose = any(n in self.again for n in given)
            self.spread_out([jh_jsparse.Node("SpreadElement", n, n, argument=n.argument) if n.delegate else n.argument for n in given],
                            lambda items, more, home=home, loose=loose: self.handed_out(home, items, self.returns[home], loose or more))

    def renamed(self) -> None:
        import jh_jsparse
        owners: List[Tuple[Any, Dict[str, str]]] = [(self.tree, {})]
        while owners:                                               # (this.#x is not this.x, nor the #x of another class)
            one, names = owners.pop()
            if one.kind == "PrivateIdentifier" and one.name[:2] != PRIVATE:
                one._fields["name"] = names.get(one.name, PRIVATE + one.name)
            if one.kind in ("ClassDeclaration", "ClassExpression") and one.body is not None:
                names = {**names, **{part.key.name: "%s%s %d" % (PRIVATE, part.key.name, one.start) for part in one.body.body
                                     if getattr(getattr(part, "key", None), "kind", "") == "PrivateIdentifier"}}
            owners += [(part, names) for part in jh_jsparse.children(one)]
        self.scopes = _Renamed(self.scopes, self.tree)
        told = self.scopes.told
        self.pseudos: Set[Any] = set()
        self.before: Dict[Any, Tuple[Any, bool]] = {}               # x += 1 -> what x was, and whether it builds on itself in a loop
        if told is not None:
            self.before = {node: (self.pseudo(one), node in told.grows) for node, one in told.before.items()}

    def pseudo(self, one: Tuple[Any, int]) -> Any:
        """An expression for this version of a name"""
        import jh_jsparse
        made = jh_jsparse.Node("Identifier", self.tree, self.tree, name=one[0].name if hasattr(one[0], "name") else one[0].identifier.name)
        self.scopes.told.place[made] = one
        self.pseudos.add(made)
        self.of[made] = self.binding(made)
        return made

    def stand_for(self) -> None:
        """A name behind a branch or a loop is any of what it was made there"""
        told = self.scopes.told
        for one, made_of in list(told.joins.items()) if told is not None else ():
            at = self.of[self.pseudo(one)]
            for other in made_of:
                was = self.pseudo(other)
                self.values.give(at, was)
                self.s.flow(self.of[was], at)

    def binding(self, node: Any) -> Optional[int]:
        found = self.scopes.resolve(node)
        if found is None:
            return None
        if found not in self.names:
            at = self.names[found] = self.s.slot()
            if found.kind == "global" and (found.name in _JS_WHOLE or found.name in self.known or found.name in _JS_MODULES):
                self.s.learn(at, ("f", _WHOLE if found.name in _JS_WHOLE else found.name))
            if found.kind == "import":
                got = self.module(found.module or "")
                name = found.imported
                self.imported_at.add(at)
                if got and name in ("*", "default", None):
                    self.s.learn(at, got)
                elif got and name:
                    full = self.path(got[1], name)
                    if full:
                        self.s.learn(at, full)
        return self.names[found]

    def name_of_key(self, key: Any, name: str) -> int:
        return self.s.slot(("s", name))

    def field(self, node: Any) -> Optional[int]:
        base = node.object
        while base.kind in _JS_WRAPPERS:
            base = base.expression
        if node.computed or base.kind not in ("Identifier", "ThisExpression") or base.kind == "ThisExpression" and self.known_this(base):
            return None
        whose = self.scopes.resolve(base) if base.kind == "Identifier" else None
        reading = self.name_at.get(self.names.get(whose, 0), (None, None))[1]                      # (each call has names of its own)
        there = self.fields if reading is None else reading.fields
        key = (self.scopes.plain(base) if base.kind == "Identifier" else "this", node.property.name if hasattr(node.property, "name") else "")
        if key not in there:
            there[key] = self.s.slot()
            self.s.aside.add(there[key])
            if whose is not None:
                self.name_at[there[key]] = whose, reading
        if base.kind != "Identifier":
            self.own_fields.setdefault(there[key], {})[node] = None
        return there[key]

    def declared_in(self, name: Any) -> Any:
        root = self.scopes.root.get(name, name)
        first, last = self.reaches().get(root, (0, -1)) if getattr(root, "kind", "global") != "global" else (0, -1)
        return next(iter(self.functions_().holding(first, last)), None) if last >= 0 else None

    # -- this ---------------------------------------------------------------------------------------------------------------------

    def owns_this(self, node: Any, member: Any) -> bool:
        """Has this function a `this` of its own? member: what it is in a class"""
        return node.kind != "ArrowFunctionExpression" or member is not None

    def whose_this(self) -> None:
        """Which function every `this` belongs to, and which class that is in"""
        import jh_jsparse
        todo: List[Tuple[Any, Any, Any, Any]] = [(self.tree, None, None, None)]
        set_to: Set[Any] = set()
        while todo:
            node, function, kind, member = todo.pop()
            if node.kind in _JS_FUNCTIONS and self.owns_this(node, member):
                function = node
                if member is not None:
                    self.class_at[node], self.member_of[node] = kind, member
            elif node.kind in ("ThisExpression", "Super") or node.kind == "ParameterProperty" and function is not None:
                self.this_in[node] = function
                self.looks.add(function)
            elif node.kind in ("ClassDeclaration", "ClassExpression"):
                kind = node
            elif node.kind == "ObjectExpression":
                self.is_written_in.update((one.value, node) for one in node.properties if one.kind == "Property")
            elif node.kind == "StaticBlock":
                function = node
                self.class_at[node] = kind
            elif node.kind in ("PropertyDefinition", "MethodDefinition", "Property"):
                name = getattr(node.key, "name", None) or getattr(node.key, "value", None)
                what = getattr(node, "method_kind", None) or getattr(node, "property_kind", None)
                if what in ("get", "set") and not node.computed:
                    self.asks_first.add("%%%s %s" % (what, name))
                if node.kind != "Property" and node.value is not None:
                    self.is_written_in[node.value] = kind
                if node.kind == "MethodDefinition" and self.is_script:
                    self.class_methods.add(node.value)
                    self.method_names.add(name)
                self.tells = self.tells or name in self.says
            elif node.kind == "MemberExpression" and not node.computed and getattr(node.property, "name", None) in self.says:
                self.tells = True
            elif node.kind == "MemberExpression" and node.computed and _js_number(node.property) is not None:
                self.by_place.add(self.bare(node.object))
            elif node.kind == "AssignmentExpression" and node.left.kind == "MemberExpression" and node.left.computed:
                set_to.add(self.bare(node.left.object))
            elif node.kind == "Identifier" and node.name == "arguments" and self.scopes._sites.get(node) is not None and self.scopes.resolve(node) is None:
                self.given_in[node] = function
                if node not in self.by_place:
                    self.ask_all.add(function)
                if node in set_to:
                    self.put_back.add(function)
            inside = node.kind in ("PropertyDefinition", "MethodDefinition")
            todo += [(child, None if inside else function, kind, node if inside and child is node.value else None) for child in jh_jsparse.children(node)]

    def this_slot(self, function: Any) -> int:
        """What `this` is in this function, or in this reading of it"""
        key = ("this", function)
        if key not in self.names:
            at = self.names[key] = self.base_this[function] = self.s.slot(*self.any_this)
            self.s.open.add(at)
        return self.names[key]

    any_this: Tuple[Atom, ...] = (("f", _NAMES),)

    @staticmethod
    def but_names(a: Atom) -> Atom:
        return ("f", _NAMES + ".another") if a == ("f", _NAMES) else a

    def loose_ends(self) -> bool:
        return super().loose_ends() or self.goes_elsewhere()

    def goes_elsewhere(self) -> bool:
        """setTimeout(d.m, 0, w), const m = d.m: a method that is fetched and not called there. Whoever has it can call it for the window"""
        there, held = {row[0] for row in self.own_methods}, self.s.held
        if not there:
            return False
        gone = {self.node_of.get(a[1]) for of in [self.of] + [one.of for one in self.value_read.values() if one is not None] for node, at in of.items()
                if node not in there and not (self.bare(node) in self.callees and self.bare(node).kind == "MemberExpression") for a in held[at] if a[0] == "r"} & there
        rows, self.own_methods = self.own_methods, [row for row in self.own_methods if row[0] not in gone]
        for function, whole_this, source in rows:
            if function in gone:
                self.s.flow(whole_this, source)
        return bool(gone)

    def is_its_own_method(self, node: Any) -> bool:
        """this.eval(...), in a class or a table that has a method written under that name: where nobody knows who calls, that one is meant and not the window's"""
        inner = self.bare(node.object)
        if not self.is_script or node.computed or inner.kind != "ThisExpression" or getattr(node.property, "name", None) not in self.wanted:
            return False
        around = self.is_written_in.get(self.this_in.get(inner))
        rows = around.properties if around is not None and around.kind == "ObjectExpression" else around.body.body if around is not None else ()
        return any(not getattr(one, "computed", True) and getattr(one.key, "name", None) == node.property.name and getattr(one.value, "kind", None) in _JS_FUNCTIONS and
                   getattr(one, "property_kind", None) not in ("get", "set") and getattr(one, "method_kind", None) not in ("get", "set") for one in rows)

    def all_of(self, function: Any) -> Optional[int]:
        """What `arguments` is in this function, or in this reading of it"""
        if function not in self.ask_all:
            return None
        key = ("arguments", function)
        if key not in self.names:
            at = self.names[key] = self.s.slot()
            if function is None:                                    # (a file is a function as well)
                self.s.learn(at, self.s.list_of([self.one_of_all(None, i) for i in range(5)], at))
            else:
                self.s.open.add(at)
        return self.names[key]

    def one_of_all(self, function: Any, i: int) -> int:
        """arguments[i]"""
        if function is None and None not in self.arguments:
            self.arguments[None] = {0: self.s.slot(), 1: self.s.slot(("f", "require")), 2: self.s.slot(("f", "module")), 3: self.s.slot(), 4: self.s.slot()}
        return self.arguments.setdefault(function, {}).setdefault(i, self.s.slot())

    def is_this(self, function: Any, made: Atom, number: Optional[int] = None) -> None:
        """The function was written for this object, or for any one of this class"""
        if function in self.looks:
            self.s.learn(self.this_slot(function), made)
            if number is not None:
                self.first_this[number] = made

    def set_to(self, made: Atom, target: Any, source: int) -> None:
        """one.name = value, where the class has a function for that"""
        got = self.s.slot()
        self.taken(made, ("s", "%set " + target.property.name), got, False)
        self.s.wait(got, lambda f: self.give(self.method_of(f[1], made), [source], None, target) if f[0] == "r" and self.first(("set", f, made, target, self.reading, source)) else None)

    def bound_to(self, function: int, this: int) -> int:
        """each(f, object): the object is `this` in it"""
        out = self.s.slot()
        self.s.wait(function, lambda f: self.s.wait(this, lambda a: self.s.learn(out, ("r", self.method_of(f[1], a)) if a[0] == "o" else f)) if f[0] == "r" and f[1] in self.with_this
                    else self.s.learn(out, f))
        return out

    says = ("toString", "valueOf")

    def known_this(self, node: Any) -> bool:
        """Is `this` here one object, in this reading?"""
        function = self.this_in.get(node)
        return (self.of.get(node) or self.this_slot(function)) != self.base_this.get(function)

    def class_key(self, kind: Atom) -> Any:
        return self.class_of.get(kind[1], kind)

    def written_for(self, node: Any) -> Any:
        """The class, the object with functions in it, or the function that `new` is said to, for this `this`"""
        function = self.this_in.get(node)
        return self.class_at.get(function, function)

    def stands_for_many(self, slot: int) -> bool:
        kinds = {self.written_for(node) for node in self.own_fields.get(slot, ())}
        owner = self.s.field_of.get(slot, -1)
        if owner in self.generic and owner not in self.thing_of:
            return True
        if owner in self.generic:
            kinds.add(self.class_key(self.thing_of[owner]))
        return bool(kinds) and self.are_many(kinds)

    def class_for(self, number: int) -> Atom:
        """What a function has under `prototype`: the class of the objects that `new` makes with it"""
        number = self.owners.get(number, (number, None))[0]
        if number not in self.classes_of:
            made = self.classes_of[number] = self.class_object()
            self.class_of[made[1]] = self.node_of.get(number)
            self.function_for[made] = "r", number
            self.s.spread[made[1]] = [self.s.slot()]                # (what is given to f.prototype)
            if number in self.with_this:
                self.s.learn(self.with_this[number], self.anything(made))
            if number in self.crowds or number in self.crowded:
                self.in_the_crowd(number)
        return self.classes_of[number]

    def have_together(self, crowd: int, one: int) -> None:
        super().have_together(crowd, one)
        if crowd in self.classes_of and one in self.classes_of:
            self.unite(self.classes_of[one], self.classes_of[crowd])

    def newly(self, node: Any, atom: Atom, args: List[int], out: int) -> None:
        """new Thing(...), and Thing is a class, or a function"""
        s = self.s
        kind = self.class_for(atom[1]) if atom[0] == "r" else atom
        made = self.thing(kind, node, out)
        s.learn(out, made)
        if atom[0] == "r":
            back = s.slot()
            self.give(self.method_of(atom[1], made), args, back, node)
            s.wait(back, lambda a: s.learn(out, a) if a[0] == "o" and a != made else None)          # (it can give another one)
        else:
            self.first_done(kind, made, args, node)

    def first_done(self, kind: Atom, made: Atom, args: List[int], node: Any) -> None:
        """The constructor of a class, or of the one that it has it from, is called for this object"""
        got = self.s.slot()
        self.from_class(kind, "%new", got)
        self.s.wait(got, lambda f: self.give(self.method_of(f[1], made), args, None, node) if f[0] == "r" and self.first(("new", f, made, node, tuple(args))) else None)

    def above(self, node: Any, then: Callable[[Atom, Atom], Any]) -> None:
        """super: each object that `this` can be, and each class above that of the method"""
        function = self.this_in.get(node)
        kind = self.class_at.get(function)
        if kind is not None and kind.super_class is not None:
            self.s.wait(self.this_slot(function), lambda made: self.s.wait(self.slot_of(kind.super_class), lambda a: then(made, self.class_for(a[1]) if a[0] == "r" else a)
                                                                           if a[0] in "or" else None) if made[0] == "o" else None)

    def module(self, name: str) -> Optional[Atom]:
        name = name[5:] if name.startswith("node:") else name
        return ("f", name) if name in _JS_MODULES else None

    def slot_of(self, node: Any) -> int:
        """The slot of an expression; an empty one for what this sweep does not know."""
        at = self.of.get(node)
        if at is None:
            at = self.of[node] = self.s.slot()
        return at

    def assign(self, target: Any, source: Optional[int], value: Any = None) -> None:
        """target = source; `value`: the expression that the source is made of"""
        if source is None:
            return
        while target.kind in _JS_WRAPPERS:
            target = target.expression
        if target.kind == "Identifier":
            at = self.binding(target)
            if at is not None:
                self.values.give(at, value)
                if value is not None and value.kind == "NewExpression" and getattr(self.bare(value.callee), "name", "")[-5:] in ("Array", "aView"):
                    self.also(value, target)
            self.s.flow(source, at)
            if self.grows_somewhere is not False:
                self.is_given(target, None, at, source)
        elif target.kind in ("Parameter", "ParameterProperty"):
            self.assign(target.pattern, source, value)
        elif target.kind in ("AssignmentPattern", "AssignmentExpression"):
            self.assign(target.left, source, value)
        elif target.kind in ("ObjectPattern", "ObjectExpression"):
            for prop in target.properties:
                if prop.kind != "Property":                         # {a, ...rest}
                    rest = self.s.slot()
                    self.a_copy(source, rest)
                    self.assign(prop.argument, rest, value)
                    continue
                part, key, name = self.s.slot(), prop.value if prop.shorthand else prop.key, ""
                key = key.left if key.kind == "AssignmentPattern" else key
                if prop.computed:
                    self.member(source, self.slot_of(key), None, part)
                else:
                    name = str(getattr(key, "name", None) or getattr(key, "value", ""))
                    self.member(source, None, name, part)
                    if prop.value.kind == "Identifier":
                        self.drawn_from[self.binding(prop.value) or 0] = name
                self.assign(prop.value, part, value)
                self.instead(prop.value, source, name, part)
        elif target.kind in ("ArrayPattern", "ArrayExpression"):
            for i, item in enumerate(target.elements):
                if item is None:
                    continue
                part = self.s.slot()
                if item.kind in ("RestElement", "SpreadElement"):   # [a, ...rest]
                    self.behind(source, i, part)
                    self.assign(item.argument, part, value)
                else:
                    self.given_part(source, i, part)
                    self.assign(item, part, value)
                    self.instead(item, source, str(i), part)
        elif target.kind == "MemberExpression":
            self.left.add(target)
            if self.bare(target.object) in self.by_place & self.given_in.keys():
                self.put_in_place(target, source)
                return
            held = self.field(target)
            if held is not None:
                self.values.give(held, value)
            if value is None or value.kind not in _JS_FUNCTIONS:    # (input.onchange = () => ... says nothing of what stands in it)
                if target.computed or target.object.kind != "ThisExpression":
                    name = getattr(target.property, "name", "") if not target.computed else str(target.property.value) if target.property.kind == "Literal" else ""
                    self.also(target.object, value, under=name, assigned=(not target.computed or target.property.kind == "Literal") and name != "__proto__")
            self.s.flow(source, held)
            if not target.computed and getattr(target.property, "name", "") == "prototype" and self.is_script:
                self.s.wait(self.slot_of(target.object), lambda a: self.s.flow(source, self.s.spread[self.class_for(a[1])[1]][0]) if a[0] == "r" else None)
            if self.asks_first and not target.computed and "%set " + getattr(target.property, "name", "") in self.asks_first:
                self.s.wait(self.slot_of(target.object), lambda a: self.set_to(a, target, source) if a[0] == "o" else None)
            key = self.key_of(target)
            self.is_filled(self.slot_of(target.object))
            self.s.wait(self.slot_of(target.object), lambda atom: self.under_a_key(atom, key, source, lambda k: self.store(self.with_fields(atom), k, source, key)) if atom[0] in "oar" else
                        self.changed(atom, target, self.row_step(lambda given, n: given[0][:n[0]], [source]) if not target.computed else self.set_step(key, source))
                        if atom[0] == "l" and (target.computed or target.property.name == "length") else None)
            self.note(target)
            self.is_given(target, key, held, source)

    def put_in_place(self, target: Any, source: int) -> None:
        """arguments[0] = x: the first name of the function is that as well"""
        function, i = self.given_in[self.bare(target.object)], _js_number(target.property) or 0
        self.s.flow(source, self.one_of_all(function, i))
        params = function.params if function is not None else ()
        if i < len(params) and params[i].kind == "Identifier":
            self.s.flow(source, self.binding(params[i]))

    def said_by(self, node: Any) -> Optional[str]:
        return self.text_[node.start:node.end] if node.kind in ("CallExpression", "Send") and node.end - node.start < SMALL else None

    def key_of(self, target: Any) -> int:
        return self.slot_of(target.property) if target.computed else self.s.slot(("s", getattr(target.property, "name", "")))

    def is_given(self, target: Any, key: Optional[int], held: Optional[int], source: int) -> None:
        """What a field, or a name that a function changes, held before something is put behind it"""
        if self.grows_somewhere is None:
            import jh_jsparse
            grows = [one.left for one in jh_jsparse.walk(self.tree) if one.kind == "AssignmentExpression" and self.grows_here(one)]
            self.growing = {one.name for one in grows if one.kind == "Identifier"}
            self.grows_somewhere = bool(grows)
        if key is None and target.name not in self.growing:
            return
        if self.grows_somewhere:
            self.changed_at(held, target, None, source)
            if key is not None:
                self.s.wait(self.slot_of(target.object), lambda a: self.s.wait(key, lambda k: self.s.each_field(self.with_fields(a), str(k[1]), lambda at: self.changed_at(at, target, None, source))
                                                                               if k[0] in "sn" and k[1] is not None else None) if a[0] in "oar" else None)

    grows_somewhere: Optional[bool] = None          # is there an  x.a += "b"  in the file?
    growing: Set[str] = set()                       # and the names that grow like that, where a name has no versions: a function changes it

    def grows_here(self, node: Any) -> bool:
        """x.a += "b", x.a = un(x.a): and it is no name that has versions"""
        if node.operator not in ("=", "+=") or not (node.left.kind == "MemberExpression" or
                                                   node.left.kind == "Identifier" and node.left not in self.before and self.binding(node.left) is not None):
            return False
        return node.operator == "+=" or bool(self.itself_in(node.left, node.right))

    def parts_of(self, node: Any) -> Iterable[Any]:
        import jh_jsparse
        return jh_jsparse.children(node)

    def itself_in(self, target: Any, value: Any) -> List[Any]:
        out, todo = [], [value]
        while todo:
            one = todo.pop()
            if one.kind == target.kind and self.same_place(target, one) and (one.kind != "Identifier" or self.binding(one) == self.binding(target)):
                out.append(one)
            elif one.kind not in _JS_FUNCTIONS:
                todo += self.parts_of(one)
        return out

    def same_place(self, one: Any, two: Any) -> bool:
        while one.kind == two.kind == "MemberExpression" and one.computed == two.computed:
            if self.key_text(one.property) is None or self.key_text(one.property) != self.key_text(two.property):
                return False
            one, two = one.object, two.object
        return one.kind == two.kind and (one.kind == "ThisExpression" or one.kind == "Identifier" and one.name == two.name)

    def key_text(self, node: Any) -> Optional[str]:
        return "=" + str(node.value) if node.kind == "Literal" else node.name if node.kind in ("Identifier", "Name") else None

    def reckoned(self, node: Any, target: Any, sign: str, by: Any, home: Any) -> None:
        """x.a ^= 7, l[i]--: the same as x.a = x.a ^ 7"""
        import jh_jsparse
        self.left.add(target)
        made = jh_jsparse.Node("BinaryExpression", target, by, left=target, operator=sign, right=by)
        self.compile(made, home)
        step, held, source = self.with_itself(target, made, home, False), self.field(target), self.slot_of(made)
        if held is not None:
            self.values.give(held, by)
        self.changed_in(self.slot_of(target.object), self.key_of(target), node, step)
        self.changed_at(held, node, step, None, lambda: self.s.flow(source, held))

    def grows_in_place(self, node: Any, home: Any, instead: Callable[[], Any]) -> None:
        """x.a += "b", l[0] += "b" """
        step = self.with_itself(node.left, node.right, home, node.operator == "+=")
        if node.left.kind == "MemberExpression":
            self.changed_in(self.slot_of(node.left.object), self.key_of(node.left), node, step)
        self.changed_at(self.binding(node.left) if node.left.kind == "Identifier" else self.field(node.left), node, step, None, instead)

    def instead(self, target: Any, source: int, name: str, part: int) -> None:
        """{go = eval} = given: the default only counts when it is not certain that there is one"""
        if target.kind in ("AssignmentPattern", "AssignmentExpression"):
            def tell() -> None:
                held = list(self.s.held[source])
                if len(held) == 1 and self.is_there(source) and self.is_there(part) and \
                        (held[0][0] == "o" and name in self.s.objects[held[0][1]].fields or held[0][0] == "l" and name.isdigit() and int(name) < len(self.s.lists[held[0][1]])):
                    return
                self.assign(target.left, self.slot_of(target.right), target.right)
            self.put_off(tell)

    def repeated(self, node: Any) -> bool:
        return node in self.again

    def place(self, node: Any) -> Tuple[int, int]:
        begin, end = node.start, node.end
        while node.kind == "BlockStatement" and node.body:          # (that of Ruby can be written down with its first word alone)
            begin, node = min(begin, node.body[0].start), node.body[-1]
            end = max(end, node.end)
        return begin, end

    def loops(self) -> Iterable[Any]:
        import jh_jsparse
        out = []
        for one in jh_jsparse.walk(self.tree):
            if one.kind in _JS_LOOPS:
                out.append(one)
            elif one.kind == "CallExpression" and one.callee.kind == "MemberExpression" and getattr(one.callee.property, "name", "") in _JS_GOES_ON:
                out += [given for given in one.arguments or () if given.kind in _JS_FUNCTIONS]
        return out

    def goes_on(self, loop: Any) -> Tuple[int, int]:
        begin, end = self.place(loop)
        first = getattr(loop, "init", None) if loop.kind == "ForStatement" else getattr(loop, "right", None) if loop.kind in ("ForOfStatement", "ForInStatement") else None
        return (self.place(first)[1] if first is not None else begin), end

    def region(self, function: Any) -> Tuple[int, int]:
        """(s += f(c) in a loop: a function that is nothing but its body)"""
        begin, end = self.place(function)
        body = getattr(function, "body", None)
        return (begin - 1, end) if hasattr(body, "kind") and self.place(body) == (begin, end) else (begin, end)

    def sides(self) -> Iterable[Tuple[Sequence[Sequence[Any]], bool, Any]]:
        import jh_jsparse
        out: List[Tuple[Sequence[Sequence[Any]], bool, Any]] = []
        for one in jh_jsparse.walk(self.tree):
            told = self.branches(one)
            if told is not None:
                out.append((told[1:3], True, one))
            elif one.kind == "LogicalExpression":                   # x && names.push("a")
                out.append(([[one.right]], False, one))
            elif one.kind == "SwitchStatement":
                out.append(([[case] for case in one.cases], any(case.test is None if case.kind == "SwitchCase" else case.default for case in one.cases), one))
            elif one.kind == "Either":
                out.append(([[part] for part in one.options], True, one))
            elif one.kind == "BlockStatement" and one._fields.get("ways") == "try":                 # begin ... rescue ... end
                out += [([[part]], False, one) for part in one.others]
            elif one.kind == "BlockStatement" and one._fields.get("ways"):                          # case n when 1 ... else ... end
                out.append(([[part] for part in one.body[-one.ways:]], one.sure, one))
            elif one.kind == "TryStatement":
                out += [([[part]], False, one) for part in getattr(one, "handlers", None) or [getattr(one, "handler", None)] if part is not None]
        return out

    def also(self, target: Any, *values: Any, under: str = "", assigned: bool = False) -> None:
        """names.push(value), names[0] = value (assigned: that is followed): the name holds that as well. under: "push"; "id", in element.id = value"""
        if target.kind in ("ThisExpression", "Super"):              # this.set("n", value), in a class that stands on Map
            self.own_put.setdefault(self.class_of_this(target), []).extend(values)
            return
        if self.is_script and target.kind == "NewExpression" and getattr(self.bare(target.callee), "name", "")[-5:] in ("Array", "aView"):             # new Uint32Array(buffer)[0] = n
            for one in target.arguments or ():
                self.also(one, *values, under=under, assigned=assigned)
        self.puts[target, under if assigned and under else None] = values
        at = self.binding(target) if target.kind == "Identifier" else self.field(target) if target.kind == "MemberExpression" else None
        if at is not None and not assigned:                         # (a parameter as well)
            self.thrown_in.setdefault(at, []).extend(values)
        if at in self.values:
            self.values.give(at, *values)
            for one in values:
                self.under_what.setdefault((at, one), set()).add(under)
            self.put_on.update((at, one) for one in values)
        elif at is not None:                                        # start(controller) { controller.enqueue("a"); }
            self.put_out.setdefault(at, []).extend(values)

    def given_there(self, at: Optional[int]) -> List[Any]:
        given = super().given_there(at)
        if given[0] is not None and given[0].kind == "CallExpression" and getattr(self.bare(given[0].callee), "name", "") == "require":     # path.join("a"): the module holds no "a"
            given = [one for one in given if (at, one) not in self.put_on]
        return given

    def holds_nothing(self, value: Any) -> bool:
        return value is not None and (value.kind == "ArrayExpression" and not value.elements or value.kind == "ObjectExpression" and not value.properties)

    def asks(self, node: Any) -> Optional[Any]:
        return node.test if node.kind == "ConditionalExpression" else None

    inherited = frozenset(("constructor", "__proto__", "toString", "toLocaleString", "valueOf", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable"))

    def handed_to_all(self, function: Any) -> List[Any]:
        """What the calls that can be seen give to this function"""
        if self.given_by_calls is None:
            self.given_by_calls = {}
            for _, callee, given, _ in self.calls:
                for a in self.s.held[self.of.get(callee, 0)]:
                    if a[0] == "r":
                        self.given_by_calls.setdefault(self.node_of.get(a[1]), []).extend(given)
        return self.given_by_calls.get(function) or [None]

    def looked_up(self, node: Any) -> Optional[Tuple[Any, Any]]:
        if node.kind != "MemberExpression" or not node.computed and node.property.kind != "Identifier":
            return None
        return self.bare(node.object), node.property if node.computed else str(node.property.name)

    def is_written_out(self, node: Any) -> bool:
        return node.kind in ("ObjectExpression", "ArrayExpression")

    def cut_from(self, node: Any) -> Any:
        callee = self.bare(node.callee) if node.kind == "CallExpression" else node
        return self.bare(callee.object) if callee.kind == "MemberExpression" and getattr(callee.property, "name", "") in ("slice", "substring", "substr") else None

    def written_rows(self, node: Any) -> Optional[List[Tuple[Optional[str], Any]]]:
        if node.kind == "ArrayExpression":
            return [(None, one) for one in node.elements if one is not None]
        if node.kind != "ObjectExpression":
            return None
        return [(None, one.argument) if one.kind == "SpreadElement" else
                (str(getattr(one.key, "name", None) or getattr(one.key, "value", "")) if not one._fields.get("computed") or one.key.kind == "Literal" else None, one.value)
                for one in node.properties if one.kind in ("SpreadElement", "Property")]

    def open_parts(self, written: Any) -> List[Any]:
        rows = written.properties if written.kind == "ObjectExpression" else written.elements
        return [one for row in rows if row is not None for one in
                ([row.argument] if row.kind == "SpreadElement" else [row.key, row.value] if row.kind == "Property" and row._fields.get("computed") and row.key.kind != "Literal" else [])]

    def object_in(self, node: Any) -> Optional[Any]:
        inner = self.bare(node.object) if node.kind == "MemberExpression" else None
        return inner if inner is not None and inner.kind != "ThisExpression" else None

    def class_written(self, kind: Atom) -> Optional[Any]:
        return self.class_of.get(kind[1])

    def above_it(self, written: Any) -> List[Any]:
        above = getattr(written, "super_class", None)
        return [above] if above is not None else []

    def unspread(self, arg: Any) -> Any:
        return arg.argument if arg.kind == "SpreadElement" else arg

    def leads(self, node: Any, given: Set[Any]) -> Optional[List[Any]]:
        kind = node.kind
        if kind in ("ClassExpression", "ClassDeclaration"):
            return self.class_parts(node)
        if kind in ("Literal", "RegExpLiteral", "TemplateElement"):
            return []
        if kind == "Identifier":
            found = self.scopes.resolve(node)
            if found is None:
                if node.name == "arguments" and "arguments" not in given and self.given_in.get(node) is not None:
                    function = self.given_in[node]
                    return [self.filling(("arguments", function), lambda: self.handed_to_all(function))]
                return [] if node.name in jh_library.JS_GLOBALS or node.name in _JS_WHOLE or node.name == "arguments" and "arguments" in given else None
            if found in given:
                return []
            failed = self.failed(node)
            if failed is not None:
                return failed + list(self.values.get(self.names.get(found, 0), ()))
            path = self.library_path(node) if found.kind == "import" or self.names.get(found) in self.drawn_from else None
            if path is not None:
                return [] if jh_library.in_script(path) else None
            at = self.names.get(found)
            return self.behind_name(at) if at in self.values and at not in self.s.open else None
        if kind in _JS_FUNCTIONS:
            given.add("arguments")
            todo = list(node.params)
            while todo:                                             # (its arguments are as constant as those of the call that led here)
                one = todo.pop()
                if one.kind == "Identifier":
                    given.add(self.scopes.resolve(one))
                import jh_jsparse
                todo += jh_jsparse.children(one)
            return list(self.given_back.get(node, ())) or [one for param in node.params if param.kind == "Identifier"
                                                           for one in self.put_out.get(self.binding(param), ())] or None
        if kind == "MemberExpression":
            inner, name = self.bare(node.object), getattr(node.property, "name", None)
            if not node.computed and jh_library.is_a_js_constant(self.dotted(node)):
                return [EMPTY]                                      # process.platform: none of these is a dangerous name, but it can stand beside one
            path = self.library_path(node)
            if path is not None and not jh_library.in_script(path):
                return None
            if path is not None and path[:9] == "document." and "()" not in path:
                return []
            if not node.computed and inner.kind == "Identifier" and self.scopes.resolve(inner) is None:
                if inner.name == "Symbol" and name not in ("for", "keyFor"):
                    return [EMPTY]                                  # (no name, but it can stand beside one)
                if inner.name in _JS_WHOLE and name not in jh_library.JS_GLOBALS | _JS_WHOLE:
                    return None
            if name in ("description", "toString") and inner.kind == "MemberExpression" and self.bare(inner.object).kind == "Identifier" and self.bare(inner.object).name == "Symbol":
                return [SAID]                                       # Symbol.iterator is no text, but it has one
            held = self.fields.get(("this", name))
            if inner.kind == "ThisExpression":
                return self.behind_name(held) if held in self.values and not node.computed else None
            if name in ("name", "toString", "length") and not node.computed and self.declared(inner) == [] or name == "callee" and not node.computed and self.is_script:
                return [SAID]
            if name == "caller" and not node.computed and self.is_script:
                return self.may_tell()
            if name == "detail" and inner.kind == "Identifier" and self.is_script and (own := self.own_events(inner)) is not None:
                return own
            if name in jh_library.JS_OF_THE_PERSON and not node.computed and path is not None and path[:15] == "document.create":
                at = self.slot_that_holds(inner)                    # input.type = "text" says nothing of input.value
                ways = jh_library.JS_PUTS_ANYWHERE | {name} if name != "dataset" else frozenset(("dataset", "setAttribute", "setAttributeNS", "setAttributeNode", "outerHTML"))
                return [one for one in self.values.get(at, ()) if not ways.isdisjoint(self.under_what.get((at, one), ()))] or [EMPTY]
            made = inner if inner.kind == "NewExpression" else None
            return [inner] + ([node.property] if node.computed else self.values[held] if made and held in self.values else [])
        if kind in ("CallExpression", "NewExpression"):
            callee, args = self.bare(node.callee), list(node.arguments or [])
            if callee.kind == "Identifier" and callee.name == "require" and len(args) == 1 and self.scopes.resolve(callee) is None:
                return [EMPTY] if args[0].kind == "Literal" and jh_library.module_name(str(args[0].value)) else None
            if args and args[0].kind == "Identifier" and args[0].name == "__filename" and getattr(callee, "name", getattr(getattr(callee, "property", None), "name", "")) == "readFileSync":
                return [SAID]                                       # (its own text)
            path = self.library_path(callee)
            if path in jh_library.JS_TELLS_OF and args and (about := self.declared(args[0])) is not None:
                return [SAID] + about + args[1:]
            if path is not None and "()" not in path and jh_library.in_script(path) and all(map(self.is_a_size, args)):
                name = path.rpartition(".")[2]
                if not args and (jh_library.tells_the_time(name) or not name[:1].isupper() and path != "document.createDocumentFragment"):
                    return None                                     # (what is given nothing, and is asked for all the same, comes from elsewhere)
                if name[:1].isupper() and (kind == "NewExpression" or name in ("Array", "Buffer")) or name in ("alloc", "allocUnsafe", "create", "createDocumentFragment"):
                    return [EMPTY]
            if path in ("Proxy", "Proxy.revocable"):
                return args + [SAID]                                # (its functions are given the names that somebody asks it for)
            return [node.callee] + args + ([TAG] if path in _JS_TAGGED else [EMPTY] if not args and kind == "NewExpression" and self.makes_own(callee) else [])
        if kind == "TaggedTemplateExpression":
            return [node.tag, node.quasi]
        if kind == "ObjectExpression":
            return [x for p in node.properties for x in ([p.argument] if p.kind == "SpreadElement" else ([p.key] if p.computed else []) + [p.value])]
        if kind in ("TemplateLiteral", "BinaryExpression", "LogicalExpression", "ConditionalExpression", "UnaryExpression", "ArrayExpression", "SpreadElement", "SequenceExpression",
                    "AwaitExpression", "AssignmentExpression", "UpdateExpression", "GatheredExpression", "Counted") or kind in _JS_WRAPPERS:
            import jh_jsparse
            return [n for n in jh_jsparse.children(node) if kind not in _JS_WRAPPERS or n is node.expression]
        return None

    def dotted(self, node: Any) -> str:
        """fs.constants.R_OK, whatever the file calls that module"""
        names = []
        while node.kind == "MemberExpression" and not node.computed:
            names.append(str(getattr(node.property, "name", "")))
            node = self.bare(node.object)
        found = self.scopes.resolve(node) if node.kind == "Identifier" else None
        if found is not None and found.kind == "import":
            names += [found.imported] if found.imported not in ("*", "default", None) else []
            names.append(found.module or "")
        elif node.kind == "Identifier" and found is None:
            names.append(node.name)
        else:
            for one in self.values.get(self.names.get(found, 0), ()) if found is not None else [node]:
                if one is not None and one.kind == "CallExpression" and getattr(self.bare(one.callee), "name", "") == "require" and one.arguments and one.arguments[0].kind == "Literal":
                    names.append(str(one.arguments[0].value))
        return ".".join(reversed(names)).replace("node:", "", 1)

    def tries(self) -> Iterable[Tuple[Optional[Any], Iterable[Any], Any]]:
        import jh_jsparse
        for one in jh_jsparse.walk(self.tree):
            if one.kind == "TryStatement" and one.handler is not None:
                named = [self.scopes.declare(x) for x in jh_jsparse.walk(one.handler.param) if x.kind == "Identifier"] if one.handler.param is not None else []
                for name in [x for x in named if x is not None] or [None]:
                    yield name, jh_jsparse.walk(one.handler), one.block

    def fails_with(self, tried: Any) -> List[Any]:
        import jh_jsparse
        out: List[Any] = [SAID]
        todo = [tried]
        while todo:
            one = todo.pop()
            kind = one.kind
            if kind in _JS_FUNCTIONS or kind in ("ClassExpression", "ClassDeclaration"):
                continue
            if kind == "YieldExpression":                           # (somebody can throw something in here)
                return [None]
            if kind in ("CallExpression", "NewExpression", "Send", "TaggedTemplateExpression"):
                callee = self.bare(one.callee) if kind[-10:] == "Expression" and kind[:3] in ("Cal", "New") else None
                throws = callee is not None and callee.kind == "Identifier" and callee.name in ("raise", "fail", "throw")
                unknown = callee is not None and callee.kind == "Identifier" and not throws and self.is_nobody(callee)
                if unknown and not self.looks_wanted(callee.name):
                    return [None]                                   # (it stands in another file, and says what it likes)
                out += [self.unspread(x) for x in one.arguments or ()] if unknown or throws else [one]
                continue
            out += [one.argument] if kind == "ThrowStatement" else [one.property] if kind == "MemberExpression" and one.computed else [one.right] if kind == "ForOfStatement" else []
            todo += jh_jsparse.children(one)
        return out

    def is_nobody(self, node: Any) -> bool:
        """The name of a function that nothing in this file makes, nor the language"""
        return self.scopes.resolve(node) is None and node.name not in jh_library.JS_GLOBALS and node.name not in _JS_WHOLE

    def declared(self, node: Any) -> Optional[List[Any]]:
        """[]: a function or a class of this file; what is asked about it stands here. An object of such a class: that, too. None: neither"""
        node = self.bare(node)
        if node.kind == "MemberExpression" and not node.computed and node.property.name in ("prototype", "constructor"):
            return self.declared(node.object)
        values = self.values.get(self.names.get(self.scopes.resolve(node), 0), ()) if node.kind == "Identifier" else [node]
        if values and all(v is not None and (v.kind in _JS_FUNCTIONS or self.is_a_class(v)) for v in values):
            return []
        return [node] if any(v is not None and self.classes_behind(v) for v in values) else None

    def is_bare(self, node: Any) -> bool:
        return node.kind in ("ArrayExpression", "ObjectExpression") and not node._fields.get("elements") and not node._fields.get("properties")

    def is_said(self, node: Any) -> bool:
        return node.kind not in ("Identifier", "MemberExpression", "ThisExpression", "ClassDeclaration", "ClassExpression") and not self.is_null(node) and not (
            node.kind == "Literal" and isinstance(node.value, bool))

    def classes_behind(self, value: Any) -> List[Any]:
        value = self.bare(value)
        return self.classes_named(self.bare(value.callee)) if value.kind == "NewExpression" else []

    def classes_named(self, name: Any) -> List[Any]:
        if name.kind != "Identifier":
            return [name] if self.is_a_class(name) else []
        return [one for one in self.values.get(self.names.get(self.scopes.resolve(name), 0), ()) if one is not None and self.is_a_class(one)]

    def is_a_class(self, node: Any) -> bool:
        return node.kind in ("ClassDeclaration", "ClassExpression")

    def class_around(self, function: Any) -> Optional[Any]:
        return self.class_at.get(function)

    def class_of_this(self, node: Any) -> Optional[Any]:
        """The class that this `this` stands in"""
        return self.class_at.get(self.this_in.get(node))

    def is_a_call(self, node: Any) -> bool:
        """f(x), new F(x); and a.onmessage = f, which is a.on("message", f)"""
        return node.kind in ("CallExpression", "NewExpression") or node.kind == "AssignmentExpression" and node.left.kind == "MemberExpression" and not node.left.computed and \
            getattr(node.left.property, "name", "")[:2] == "on"

    def given_with(self, call: Any, but: Any = None) -> List[Any]:
        if call.kind == "AssignmentExpression":
            return [call.right]
        given = [one for one in call.arguments or () if one is not but]                             # new Writable({write(chunk) { ... }}): these functions as well
        return [one for one in given if one.kind != "ObjectExpression"] + [value for one in given if one.kind == "ObjectExpression" for p in one.properties
                                                                           for value in [getattr(p, "value", None) or getattr(p, "argument", None)] if value is not None and value is not but]

    def called_as(self, call: Any) -> str:
        callee = self.bare(call.callee if call.kind != "AssignmentExpression" else call.left)
        return str(getattr(callee.property if callee.kind == "MemberExpression" else callee, "name", None) or "")

    def called_on(self, call: Any) -> Optional[Any]:
        callee = self.bare(call.callee if call.kind != "AssignmentExpression" else call.left)
        return self.bare(callee.object) if callee.kind == "MemberExpression" else None

    def method_called(self, call: Any) -> str:
        return "on" if call.kind == "AssignmentExpression" else str(getattr(getattr(self.bare(call.callee), "property", None), "name", ""))

    def calls_its_own(self, call: Any) -> bool:
        return call.kind == "AssignmentExpression" or any(a[0] in "rm" for a in self.s.held[self.of.get(call.callee, 0)])

    def roads(self, owner: Any) -> List[Any]:
        out = [self.bare(owner)]
        while out[-1].kind == "MemberExpression" or out[-1].kind == "CallExpression" and self.bare(out[-1].callee).kind == "MemberExpression" and \
                "()" in (self.library_path(out[-1].callee) or "()"):
            last = out[-1] if out[-1].kind == "MemberExpression" else self.bare(out[-1].callee)
            out.append(self.bare(last.object))
        return out

    def made_by_the_library(self, call: Any, part: Any) -> Optional[List[Any]]:
        callee, owner = self.bare(call.callee if call.kind != "AssignmentExpression" else call.left), self.called_on(call)
        if owner is not None and owner.kind == "ThisExpression":    # this.on("a", f), in a class that stands on EventEmitter
            written = self.class_of_this(owner)
            return [written, self.filled_with(written)] if written is not None and self.above_it(written) else None
        path = self.library_path(callee)
        if path is None or not jh_library.in_script(path) or path[:9] == "document.":              # (what happens on a page comes from the person who sits there)
            return None
        out = [owner] if owner is not None and "()" in path else [callee] + [one for one in self.given_with(call) if one is not part]
        return self.content(out) + [self.filled_with(made) for made in ([call] if call.kind == "NewExpression" else self.makers(call, part))]

    def is_called_as(self, function: Any) -> str:
        member = self.member_of.get(function)
        return str(getattr(member.key, "name", None) or getattr(member.key, "value", None) or "") if member is not None and getattr(member, "key", None) is not None else ""

    def own_events(self, node: Any) -> Optional[List[Any]]:
        """e.detail, where e is what the file itself makes: new CustomEvent("a", {detail: "b"})"""
        function = self.handed_to.get(self.of.get(node, 0))
        heard = [call.arguments[0] for call, _ in self.over().get(function, ()) if call.kind == "CallExpression" and call.arguments and self.method_called(call) in jh_library.HOOKS] \
            if function is not None else []
        made = self.dealings().other
        if heard and "events" not in made:
            made["events"] = {}                                     # its name -> what it is made with
            for one in self.calls_written():
                if one.kind == "NewExpression" and getattr(self.bare(one.callee), "name", "") == "CustomEvent" and len(one.arguments or ()) > 1:
                    for a in self.s.held[self.of.get(one.arguments[0], 0)]:
                        made["events"].setdefault(a, []).extend(self.given_with(one)[1:])
        names = {a: None for one in heard for a in self.s.held[self.of.get(one, 0)] if a in made["events"]}
        return [self.filling(("event", a), functools.partial(made["events"].get, a)) for a in names] or None

    def stands_on_function(self, node: Any, callee: Any) -> Optional[str]:
        """class A extends Function {}; new A("code"); and super("code") in it"""
        if callee.kind == "Super":
            written = [self.class_of_this(callee)]
        elif node.kind == "NewExpression":
            written = [self.class_written(a) for a in self.s.held[self.of.get(callee, 0)] if a[0] == "o" and a[1] in self.class_of]
            written = [one for one in written if one is not None and not any(getattr(member, "method_kind", "") == "constructor" for member in one.body.body)]
        else:
            return None
        return "Function" if any(self.wanted_of(above) == "Function" for one in written if one is not None for above in self.above_it(one)) else None

    def makes_own(self, callee: Any) -> bool:
        """new Thing(), and Thing is a class of the file"""
        return callee.kind in ("ClassDeclaration", "ClassExpression") or callee.kind == "Identifier" and any(
            one is not None and one.kind in ("ClassDeclaration", "ClassExpression") for one in self.values.get(self.names.get(self.scopes.resolve(callee), 0), ()))

    def its_field(self, node: Any) -> Sequence[Any]:
        return self.values.get(self.fields.get(("this", getattr(node.property, "name", "")), 0), ()) if node.kind == "MemberExpression" and not node.computed else ()

    def only_a_kind(self, node: Any, name: str) -> bool:
        """{}.toString.call(x).slice(8, -1) is "Function" for every function, and so is what a function of the file gives that asks this"""
        if name != "Function" or node.kind != "CallExpression":
            return False
        if ("a kind", node) not in self.nested:
            held = self.s.held[self.of.get(node.callee, 0)]
            asked = self.kind_is_asked(node) or any(a[0] == "r" for a in held) and any(
                self.kind_is_asked(one) for one in self.made if ("s", name) in self.s.held[self.of.get(one, 0)])
            self.nested["a kind", node] = int(asked)
        return bool(self.nested["a kind", node])

    def kind_is_asked(self, node: Any) -> bool:
        for one in self.all_in(node):
            callee = self.bare(one.callee) if one is not node and one.kind == "CallExpression" and one.arguments and one in self.of else None
            if callee is not None and callee.kind == "MemberExpression" and getattr(callee.property, "name", "") == "call" and len(one.arguments) == 1 and \
                    "[object Function]" in self.worked.get(self.of[one], ()):
                asks = self.bare(callee.object)
                for form in (asks, *(self.values.get(self.names.get(self.scopes.resolve(asks), 0), ()) if asks.kind == "Identifier" else ())):
                    if getattr(getattr(self.bare(form), "property", None), "name", "") == "toString":
                        return True
        return False

    def asks_its_tag(self, node: Any) -> bool:
        return node.kind == "MemberExpression" and getattr(node.property, "name", getattr(node.property, "value", "")) in (
            "localName", "tagName", "nodeName", "outerHTML", "innerHTML", "constructor", "toString")

    def picks(self, node: Any) -> Optional[Any]:
        if node.kind == "MemberExpression":
            return node.property if node.computed else None
        callee = self.bare(node.callee) if node.kind == "CallExpression" else None
        if callee is not None and node.arguments and self.library_path(callee) in _JS_TAGGED:
            return node.arguments[-1]
        return node.arguments[0] if callee is not None and callee.kind == "MemberExpression" and getattr(callee.property, "name", "") in _FETCH and node.arguments else None

    def is_a_size(self, node: Any) -> bool:
        """new Array(5), Object.create(null)"""
        return node.kind == "Literal" and not isinstance(node.value, str)

    def path_of_values(self, at: int, deep: int) -> Optional[str]:
        if at not in self.values:
            return None
        if at not in self.paths_at:
            if (at, deep) not in self.ways_to:                      # (each once: names that lead to each other have no end of ways)
                self.ways_to[at, deep] = self.path_of_one(at, deep)
            found = self.ways_to[at, deep]
            if deep > 1:                                            # (perhaps only not found because it is asked for in a circle)
                return found
            self.paths_at[at] = found
        return self.paths_at[at]

    def path_of_one(self, at: int, deep: int) -> Optional[str]:
        for one in self.values[at]:
            path = None
            if one is not None and one.kind in ("CallExpression", "NewExpression", "MemberExpression", "Send"):
                path = self.library_path(one, deep + 1)
            elif one is not None and one.kind in ("ClassDeclaration", "ClassExpression") and self.above_it(one):
                path = self.library_path(self.above_it(one)[0], deep + 1)
            if path is not None:
                return path + "." + self.drawn_from[at] if at in self.drawn_from else path
        return None

    def slot_that_holds(self, node: Any) -> int:
        """Of a name, or of this.name"""
        if node.kind == "Identifier":
            return self.names.get(self.scopes.resolve(node), 0)
        return self.fields.get(("this", getattr(node.property, "name", None)), 0) if node.kind == "MemberExpression" and node.object.kind == "ThisExpression" and not node.computed else 0

    def library_path(self, node: Any, deep: int = 0) -> Optional[str]:
        """How this is reached: "Math.random", "os.EOL" (a module by its name). None: it is nothing of the language's own"""
        node = self.bare(node)
        if deep > SMALL // 8:
            return None
        if node.kind == "Identifier":
            found = self.scopes.resolve(node)
            if found is None:
                return node.name if node.name in jh_library.JS_GLOBALS or node.name == "document" else None
            if found.kind == "import":
                name = jh_library.module_name(found.module or "")
                return None if not name else jh_library.JS_IS_A_CLASS.get(name, name) if found.imported in ("*", "default", None) else name + "." + found.imported
            return self.path_of_values(self.names.get(found, 0), deep)
        if node.kind == "MemberExpression":
            path = self.library_path(node.object, deep + 1)
            name = getattr(node.property, "name", "") if not node.computed else getattr(node.property, "value", "")
            return self.path_of_values(self.slot_that_holds(node), deep) if path is None else path + "." + str(name)
        if node.kind in ("CallExpression", "NewExpression"):
            callee, args = self.bare(node.callee), node.arguments or []
            if callee.kind == "Identifier" and callee.name == "require" and len(args) == 1 and args[0].kind == "Literal" and self.scopes.resolve(callee) is None:
                name = jh_library.module_name(str(args[0].value))
                return jh_library.JS_IS_A_CLASS.get(name, name) or None
            path = self.library_path(callee, deep + 1)
            return None if path is None else path + "()"
        return None

    def all_in(self, node: Any) -> Iterable[Any]:
        import jh_jsparse
        return jh_jsparse.walk(node)

    def is_sum(self, node: Any) -> bool:
        return node.kind in ("BinaryExpression", "TemplateLiteral", "Joined", "Append")

    def known_end(self, node: Any, last: bool) -> str:
        import jh_jsparse
        node = self.bare(node)
        while node.kind == "BinaryExpression" and node.operator == "+" or node.kind == "Joined" and node.parts:
            node = self.bare(node.parts[-1 if last else 0] if node.kind == "Joined" else node.right if last else node.left)
        if node.kind == "TemplateLiteral":
            return jh_jsparse._decode(node.quasis[-1 if last else 0].raw) or ""
        return node.value if node.kind == "Literal" and isinstance(node.value, str) else ""

    def gives_text(self, node: Any) -> bool:
        return node.kind in ("CallExpression", "NewExpression", "MemberExpression", "TaggedTemplateExpression", "TemplateLiteral", "AwaitExpression", "GatheredExpression") or \
            node.kind == "BinaryExpression" and node.operator == "+" or \
            node.kind == "Identifier" and self.of[node] in self.values and self.of[node] not in self.s.open

    def in_one(self, block: Any) -> Tuple[Optional[Any], List[Any], List[Any]]:
        """{ const a = f(x); return g(a); } as one expression, the names it gives something to, and those of them that it makes for
        itself (without `const`: it can be a name from outside); None when it does more than that"""
        import jh_jsparse
        if not block.body or block.body[-1].kind != "ReturnStatement" or block.body[-1].argument is None:
            return None, [], []
        parts = []
        for one in block.body[:-1]:
            row = one.declarations if one.kind == "VariableDeclaration" else [one.expression] if one.kind == "ExpressionStatement" else [None]
            for part in row:
                name = None if part is None else part.id if part.kind == "VariableDeclarator" and part.init is not None else part.left \
                    if part.kind == "AssignmentExpression" and part.operator == "=" else None
                if name is None or name.kind != "Identifier":
                    return None, [], []
                parts.append(part)
        last = block.body[-1].argument
        if not parts:
            return last, [], []
        names = [self.scopes.resolve(part.id if part.kind == "VariableDeclarator" else part.left) for part in parts]
        return jh_jsparse.Node("Several", block, block, body=parts + [last]), names, [name for part, name in zip(parts, names) if part.kind == "VariableDeclarator"]

    def local_names(self, node: Any) -> Tuple[Dict[Any, None], List[Tuple[Any, List[Any], Optional[Tuple[Any, Dict[int, Any]]]]]]:
        """The names that only this function knows, every version of them, and which stand for others"""
        self.reaches()
        import jh_jsparse
        mine = self.scopes.plain(node.id) if getattr(node, "id", None) is not None else None
        bound: Dict[Any, None] = {}
        joins: List[Tuple[Any, List[Any], Optional[Tuple[Any, Dict[int, Any]]]]] = []
        roots: Dict[Any, None] = {}
        for one in jh_jsparse.walk(node):
            if one.kind == "Identifier":
                root = self.scopes.plain(one)
                first, last = self.reaches().get(root, (-1, -1))
                if root is None or root is mine or not (node.start <= first and last < node.end) or getattr(root, "name", "") in ("&", "..."):
                    continue
                bound[self.scopes.resolve(one)] = roots[root] = None
            if one in self.before:
                bound[self.scopes.resolve(self.before[one][0])] = None
        for root in roots:
            for at, made_of in self.joins_of.get(root, ()):
                row, fork = [self.scopes.version(other) for other in made_of], self.scopes.told.sides.get(at)
                joins.append((self.scopes.version(at), row, None if fork is None else (fork[0], {side: self.scopes.version(other) for side, other in fork[1].items() if other in made_of})))
                bound.update(dict.fromkeys(row + [joins[-1][0]]))
        return bound, joins

    def reaches(self) -> Dict[Any, Tuple[int, int]]:
        """From where to where a name is used"""
        if self.reach is None:
            self.reach, self.joins_of = {}, {}
            for one in self.scopes.told.joins.items() if self.scopes.told is not None else ():
                self.joins_of.setdefault(one[0][0], []).append(one)
            for one, _ in self.everything_in:
                if one.kind == "Identifier":
                    found = self.scopes.plain(one)
                    if found is not None:
                        first, last = self.reach.get(found, (one.start, one.start))
                        self.reach[found] = min(first, one.start), max(last, one.start)
        return self.reach

    def compile_again(self, node: Any, reading: _Reading) -> None:
        self.compile(node, reading.homes.get(node))

    def leaves(self, node: Any) -> bool:
        """Is what stands behind this never reached?"""
        while node is not None and node.kind == "BlockStatement" and node.body:
            node = node.body[-1]
        return node is not None and (node.kind in ("ReturnStatement", "ThrowStatement", "BreakStatement", "ContinueStatement") or
                                     node.kind == "IfStatement" and self.leaves(node.consequent) and self.leaves(node.alternate))

    def branches(self, node: Any) -> Optional[Tuple[Any, List[Any], List[Any], bool]]:
        if node.kind == "ConditionalExpression":
            return node.test, [node.consequent], [node.alternate], True
        if node.kind == "IfStatement":
            return node.test, [node.consequent] + self.unless.get(node, [[], []])[1], ([node.alternate] if node.alternate is not None else []) + self.unless.get(node, [[], []])[0], False
        return None

    unless: Dict[Any, List[List[Any]]] = {}

    def behind_ifs(self, blocks: Iterable[Any]) -> None:
        """if (a) { return b; } c; d;    c and d are what is read when a is not so"""
        self.unless = {}
        for block in blocks:
            rows = block.body if isinstance(getattr(block, "body", None), (list, tuple)) else ()
            for i, one in enumerate(rows):
                if one.kind == "IfStatement" and i + 1 < len(rows):
                    self.unless[one] = [list(rows[i + 1:]) if self.leaves(one.consequent) else [], list(rows[i + 1:]) if self.leaves(one.alternate) else []]

    reach: Optional[Dict[Any, Tuple[int, int]]] = None
    everything_in: List[Tuple[Any, Any]] = []

    def read_function(self, node: Any) -> Optional[Tuple[int, Callable[[Sequence[Optional[int]]], Optional[int]], List[int]]]:
        """How a small function is read once more, with other arguments: its size, and the way."""
        import jh_jsparse
        if node.body is None:
            return None
        body, whole, homes, i, outer = node.body, self.of, {node.body: node}, 0, self.reading
        order = [body]
        while i < len(order) and i <= 2 * MOST_WRITTEN:
            one = order[i]
            home = one if one.kind in _JS_FUNCTIONS else homes[one]
            for child in jh_jsparse.children(one):
                homes[child] = home
                order.append(child)
            i += 1
        if i < len(order) or any(one.kind in _JS_NOT_AGAIN for one in order):
            return None
        single, own, made = self.in_one(body) if body.kind == "BlockStatement" else (body, [], [])
        params = [self.scopes.resolve(one) for param in node.params for one in jh_jsparse.walk(param) if one.kind == "Identifier"]
        simple = single is not None and len(set(own)) == len(own) and not set(own) & set(params)
        body = single if simple else body
        ready: List[Any] = []

        def prepare() -> None:
            """(only when it is called)"""
            bound, joins = self.local_names(node)
            bound.update(dict.fromkeys(params + (made if simple else own)))
            nodes, fixed = _changing(body, jh_jsparse.children, lambda one: one.kind == "Identifier" and self.scopes.resolve(one) in bound or
                                     one in self.given_in and (self.given_in[one] is node or homes.get(self.given_in[one]) is not None) or
                                     one.kind in _JS_FUNCTIONS or one.kind in ("YieldExpression", "ReturnStatement") or one in self.before or one in self.change_nodes or
                                     one.kind in ("ThisExpression", "Super") and (self.this_in.get(one) is node or homes.get(self.this_in.get(one)) is not None))
            ready[:] = [(bound, joins, nodes, fixed, set(nodes), [one for one in nodes if one.kind in _JS_FUNCTIONS] + [node], self.gates(nodes, jh_jsparse.children)), self.changes_in(node)]
        nodes = _changing(body, jh_jsparse.children, lambda one: one.kind in ("Identifier", "ThisExpression", "Super", "ReturnStatement") or one.kind in _JS_FUNCTIONS)[0]
        if len(nodes) > (SMALL if simple else MOST_BODY):
            return None

        def read(args: Sequence[Optional[int]], this: Optional[int] = None) -> Optional[int]:
            by, self.read_by = self.read_by, None
            if not ready or ready[1] != self.changes_in(node):      # (more of it is known to change something)
                prepare()
            bound, joins, nodes, fixed, changing, functions, gates = ready[0]
            s = self.s
            stand = {one: self.instead_of.get(at, at) for one, at in self.standing(outer, fixed, jh_jsparse.children).items()} if outer else {}
            since = len(s.lists), len(s.held)
            names = {found: s.slot() for found in bound}
            names.update({("this", one): s.slot(*self.any_this) for one in functions if one in self.looks and one is not node})
            names.update({("arguments", one): s.slot() for one in functions if one in self.ask_all})
            if this is not None:
                names["this", node] = this
            if node in self.put_back:                               # (what it does to them its caller does not see)
                args = [arg if arg is None else self.passed_on(arg) for arg in args]
            each = {i: arg for i, arg in enumerate(args) if arg is not None}
            for i in self.arguments.get(node, {}).keys() & each.keys() if node in self.arguments else ():
                if i < len(node.params) and node.params[i].kind == "Identifier":            # (what the name is given is in arguments[0] too)
                    each[i], arg = s.slot(), each[i]
                    s.flow(arg, each[i])
                    s.flow(names[self.scopes.resolve(node.params[i])], each[i])
            reading = _Reading(self, since, names, {one: s.slot() for one in functions}, _Inside(stand, whole, changing, self.instead_of), homes, gates,
                               nodes, changing, self.region(node), by, node, outer, each)
            with reading:
                self.all_are(args, self.slot_of_all(node))
                for i, param in enumerate(node.params):
                    inner = getattr(param, "pattern", param)
                    if inner.kind == "RestElement":
                        rest = s.slot()
                        behind = [s.slot() if arg is None else arg for arg in args[i:]]
                        s.give_list(("rest", *behind), behind, rest)
                        self.assign(inner.argument, rest)
                    elif i < len(args) and args[i] is not None:
                        self.assign(inner, args[i])
                        self.kept_too(param, args[i])
                    elif inner.kind == "AssignmentPattern" and inner.right in whole:
                        self.assign(inner, whole[inner.right])
                        self.kept_too(param, whole[inner.right])
                self.behind_forks(reading, joins)
                self.read_nodes(reading, nodes)
                self.newest = reading
                return self.slot_of(body.body[-1] if body.kind == "Several" else body) if simple else self.returns[node]
        return len(nodes), read, [whole[one] for one in _changing(body, jh_jsparse.children, lambda one: one.kind == "Identifier" and self.scopes.resolve(one) in params or
                                                                  one.kind in ("ThisExpression", "Super", "YieldExpression"))[1] if one in whole] if simple else []

    def passed_on(self, at: int) -> int:
        out = self.s.slot()
        self.s.flow(at, out)
        return out

    def slot_of_all(self, function: Any) -> Optional[int]:
        """Where the list of all that a function is given stands"""
        return self.all_of(function)

    def spread_out(self, nodes: Sequence[Any], then: Callable[[List[int], bool], Any]) -> None:
        """Call `then` with the items one by one, those of ...these as well."""
        slots = [None if n is None or n.kind == "SpreadElement" else self.slot_of(n) for n in nodes]

        def now(given: List[List[int]], loose: Union[bool, str]) -> None:
            out: List[int] = []
            for n, at in zip(nodes, slots):
                if n is not None and n.kind == "SpreadElement":
                    out += given.pop(0)
                else:
                    out.append(at or self.s.slot())
            then(self.not_too_many(out, loose), loose)
        inner = [self.slot_of(n.argument) for n in nodes if n is not None and n.kind == "SpreadElement"]
        if inner:
            self.rows(inner, now)
        else:
            now([], False)

    def behind(self, source: int, i: int, out: int) -> None:
        """out = the items of the list from the one at i on"""
        self.s.made_of((source,), out)
        self.s.wait(source, lambda a: self.s.give_list("cut", self.s.lists[a[1]][i:], out, a) if a[0] == "l" else None)

    def place_of(self, target: Any) -> Tuple[Optional[str], ...]:
        """a.b["c"], by its names; None in it when there is more to it than names"""
        out: List[Optional[str]] = []
        while target is not None and target.kind in ("MemberExpression", "Send") and not target._fields.get("arguments"):
            name = target.name if target.kind == "Send" else getattr(target.property, "name", None) if not target.computed else getattr(target.property, "value", None)
            out.append(str(name) if name is not None else None)
            target = self.bare(target.object)
        return (*out, "this" if target is None or target.kind == "ThisExpression" else getattr(target, "name", None))

    def is_secret(self, target: Any) -> bool:
        name = target.name if target.kind == "Identifier" else getattr(target.property, "name", None) or getattr(target.property, "value", None) \
            if target.kind == "MemberExpression" else None
        return isinstance(name, str) and SECRET_NAME_RE.search(name) is not None

    def kept_too(self, param: Any, source: int) -> None:
        """constructor(private name: string): the object has it as well"""
        inner = getattr(param, "pattern", param)
        inner = inner.left if inner.kind == "AssignmentPattern" else inner
        if param.kind == "ParameterProperty" and param in self.this_in and inner.kind == "Identifier":
            self.s.wait(self.this_slot(self.this_in[param]), lambda a: self.s.put(a, ("s", inner.name), source) if a[0] == "o" else None)
            if not self.known_this(param):
                self.s.flow(source, self.fields.setdefault(("this", inner.name), self.s.slot()))

    def name_of(self, callee: Any) -> str:
        one = getattr(callee, "property", callee)
        name = getattr(one, "name", None) or getattr(one, "value", None)
        return name if isinstance(name, str) else ""

    def compile(self, node: Any, home: Optional[Any]) -> None:
        s, of, kind = self.s, self.of, node.kind
        self.made_here(node)
        if kind == "Literal":
            value = node.value
            if isinstance(value, str) and node.raw[:1] in "'\"":
                of[node] = s.slot(("s", value))
                self.literals.add(s.in_units(value))
                said = self.shells.read(value, value)
                if said:
                    self.written.append((node, said))
            elif isinstance(value, (int, float)) and not isinstance(value, bool) and value == value and abs(value) < 1 << 40 and value == int(value):
                of[node] = s.slot(("n", int(value)))
            return
        if kind == "RegExpLiteral":
            of[node] = s.slot(("x", node.raw))
            return
        if kind == "Identifier":
            at = self.binding(node) if node not in self.given_in else self.s.slot() if node in self.by_place else self.all_of(self.given_in[node])
            if at is None and self.scopes._sites.get(node) is not None:     # a name nothing in the file declares
                if node.name in _JS_WHOLE or node.name in self.known or node.name in _JS_MODULES:
                    at = s.slot(("f", _WHOLE if node.name in _JS_WHOLE else node.name))
                else:                                               # (localStorage is one thing, wherever it is named)
                    at = self.the_world[node.name] = self.the_world.get(node.name) or s.slot()
            if at is not None:
                of[node] = at
            return
        if kind == "ThisExpression":
            of[node] = self.this_slot(self.this_in.get(node))
            return
        if kind in _JS_FUNCTIONS:
            params: List[Optional[int]] = []
            rest = None
            for param in node.params:
                held = s.slot()
                s.open.add(held)
                inner = getattr(param, "pattern", param)
                if inner.kind == "RestElement":
                    rest = held
                    self.assign(inner.argument, held)
                    continue
                params.append(held)
                if inner.kind == "AssignmentPattern":
                    s.flow(of.get(inner.right), held)
                self.assign(inner, held)
                self.kept_too(param, held)
            if kind == "ArrowFunctionExpression" and node.body is not None and node.body.kind != "BlockStatement":
                s.flow(self.slot_of(node.body), self.returns[node])
            s.functions.append((params, self.returns[node], rest))
            made = s.slot(("r", len(s.functions) - 1))
            self.numbered(node, len(s.functions) - 1)
            of[node] = made
            if kind == "ArrowFunctionExpression" and node.body is not None and node.body.kind != "BlockStatement":
                self.given_back[node] = [node.body]
            if node in self.arguments:
                self.all_given[len(s.functions) - 1] = self.arguments[node]
                for i, param in enumerate(node.params):             # (what the name is given is in arguments[0] too)
                    if i in self.arguments[node] and param.kind == "Identifier":
                        s.flow(self.binding(param), self.arguments[node][i])
            every = self.slot_of_all(node)
            if every is not None:
                self.everything[len(s.functions) - 1] = every
            again = self.read_function(node)
            if again:
                self.small[len(s.functions) - 1] = again
            if node in self.looks:
                self.with_this[len(s.functions) - 1] = self.this_slot(node)
            if getattr(node, "id", None) is not None:
                at = self.binding(node.id)
                if at is not None:
                    self.values.give(at, node)
                s.flow(made, at)
            return
        if kind in ("ClassDeclaration", "ClassExpression"):         # Thing.name, new Thing().name
            made = self.class_object()
            self.class_of[made[1]] = node
            if node.super_class is not None:
                above = self.slot_of(node.super_class)
                s.wait(above, lambda a: self.parents.setdefault(node, {}).setdefault(self.class_of.get(a[1]) if a[0] == "o" else self.node_of.get(a[1])) if a[0] in "or" else None)
                s.spread[made[1]] = [s.slot()]
                s.wait(above, lambda a: s.learn(s.spread[made[1]][0], self.class_for(a[1]) if a[0] == "r" else a) if a[0] in "or" else None)
            any_of = self.anything(made)
            for one in node.body.body if node.body is not None else ():
                if one.kind == "StaticBlock":
                    self.is_this(one, made)
                if one.kind not in ("PropertyDefinition", "MethodDefinition") or one.value is None:
                    continue
                key = getattr(one.key, "name", None) or getattr(one.key, "value", None)
                if one.value.kind in _JS_FUNCTIONS:
                    for a in s.held[self.slot_of(one.value)]:
                        self.is_this(one.value, made if one.static else any_of, a[1])
                what = one.method_kind if one.kind == "MethodDefinition" else "field"
                if what == "constructor":
                    s.put(made, ("s", "%new"), self.slot_of(one.value))
                elif what in ("get", "set") and isinstance(key, str) and not one.computed and not (one.static and what == "get"):
                    s.put(made, ("s", "%%%s %s" % (what, key)), self.slot_of(one.value))
                elif what != "set":
                    value = self.returns.get(one.value, 0) if what == "get" else self.slot_of(one.value)
                    if one.computed:
                        self.under(made, self.slot_of(one.key), value)
                    elif isinstance(key, str):
                        s.put(made, ("s", key), value)
            of[node] = s.slot(made)
            at = self.binding(node.id) if node.id is not None else None
            if at is not None:
                self.values.give(at, node)
                s.learn(at, made)
            return
        if kind == "YieldExpression" and home is not None and node.argument is not None:
            self.yields.setdefault(home, []).append(node)
            if node.delegate:                                       # (what g() returns, in yield* g())
                of[node] = s.slot()
                self.at_the_end(self.slot_of(node.argument), of[node])
                return
        if kind == "ReturnStatement":
            if home is not None and node.argument is not None:
                s.flow(self.slot_of(node.argument), self.ends.setdefault(home, s.slot()) if home in self.hands_out else self.returns[home])
                self.given_back.setdefault(home, []).append(node.argument)
            return
        if kind == "VariableDeclarator":
            if node.init is not None:
                self.assign(node.id, self.slot_of(node.init), node.init)
                if node.id.kind == "Identifier" and self.is_secret(node.id):
                    self.secret.append(node.init)
            return
        if kind == "AssignmentPattern":
            if node not in self.optional:
                self.assign(node.left, of.get(node.right), node.right)
            return
        if kind == "ForOfStatement":
            left = node.left.declarations[0].id if node.left.kind == "VariableDeclaration" else node.left
            self.assign(left, self.each(self.slot_of(node.right)), node.right)
            return
        if kind == "ForInStatement":
            left = node.left.declarations[0].id if node.left.kind == "VariableDeclaration" else node.left
            self.assign(left, self.keys_of(self.slot_of(node.right)), node.right)
            if self.is_script and self.is_set_once(left) and (node.right.kind == "ThisExpression" or self.is_set_once(node.right)):
                self.looped_names[self.binding(left)] = self.slot_of(node.right)
            return
        if kind in ("PropertyDefinition", "MethodDefinition"):
            name = getattr(node.key, "name", None) or getattr(node.key, "value", None)
            if node.value is not None and isinstance(name, str) and not (kind == "MethodDefinition" and node.method_kind != "method"):
                held = self.fields.setdefault(("this", name), s.slot())
                self.values.give(held, node.value)
                s.flow(self.slot_of(node.value), held)
                if kind == "PropertyDefinition" and SECRET_NAME_RE.search(name):
                    self.secret.append(node.value)
            return
        if kind in _JS_WRAPPERS:
            of[node] = self.slot_of(node.expression)
            return
        if kind == "UpdateExpression" and node.argument.kind == "MemberExpression":                 # l[i]--
            import jh_jsparse
            one = jh_jsparse.Node("Literal", node, node, value=1, raw="1", escaped=False)
            of[one] = s.slot(("n", 1))
            self.reckoned(node, node.argument, node.operator[0], one, home)
            s.flow(of.get(node.argument), s.slot() if node not in of else of[node])
            of.setdefault(node, s.slot(NUMBER))
            return
        if kind == "UpdateExpression":                              # i++
            self.left.add(node.argument)
            held = self.binding(node.argument) if node.argument.kind == "Identifier" else self.field(node.argument) if node.argument.kind == "MemberExpression" else None
            if node.argument in self.before and held is not None:
                was, grows = self.before[node.argument]
                self.values.give(held, was)
                self.any_other(self.binding(was), held) if grows else self.reckon((self.binding(was),), lambda a: a + 1 if node.operator == "++" else a - 1, held)
                of[node] = held if node.prefix else self.binding(was) or held
            elif held is not None:
                s.learn(held, NUMBER)
                of[node] = held
            return
        if kind not in ("AssignmentExpression", "SequenceExpression", "ConditionalExpression", "BinaryExpression", "LogicalExpression", "TemplateLiteral", "UnaryExpression",
                        "ArrayExpression", "ObjectExpression", "MemberExpression", "CallExpression", "NewExpression", "ImportExpression", "AwaitExpression",
                        "TaggedTemplateExpression", "GatheredExpression", "Counted"):
            return
        out = of[node] = s.slot()
        if kind in ("BinaryExpression", "TemplateLiteral", "CallExpression", "MemberExpression"):
            self.made.append(node)
        if kind == "AssignmentExpression":
            source = self.slot_of(node.right)
            if node.operator[:-1] in _CHANGING and node.left.kind == "MemberExpression":
                self.reckoned(node, node.left, node.operator[:-1], node.right, home)
                s.flow(of.get(node.left), out)
            elif node.operator == "=" and (node not in self.again or node.left.kind == "MemberExpression") and self.grows_here(node):
                self.left.add(node.left)
                held = self.field(node.left) if node.left.kind == "MemberExpression" else self.binding(node.left)
                if held is not None:
                    self.values.give(held, node.right)
                self.grows_in_place(node, home, lambda: self.assign(node.left, source, node.right))
                s.flow(source, out)
                if self.is_secret(node.left):
                    self.secret.append(node.right)
            elif node.operator in ("=", "||=", "??=", "&&="):
                self.assign(node.left, source, node.right)
                s.flow(source, out)
                if self.is_secret(node.left):
                    self.secret.append(node.right)
                    if node.left.kind == "MemberExpression" and self.field(node.left) is None:
                        self.at_place(self.place_of(node.left), source)
            elif node.left in self.before:
                self.left.add(node.left)
                was, grows = self.before[node.left]
                held = self.binding(node.left) or 0
                self.values.give(held, was, node.right)
                s.flow(held, out)
                if node.operator == "+=":
                    if not self.deciding:
                        self.grown.pop(self.binding(was) or 0, None)
                        self.grown[held] = node.right
                        self.grew[held] = node.right
                    self.joined((self.binding(was), source), held, False, False, grows)
                elif grows:
                    self.any_other(self.binding(was), held)
                else:
                    import jh_jsparse
                    of[was] = self.binding(was) or 0
                    made_ = jh_jsparse.Node("BinaryExpression", node.right, node.right, left=was, operator=node.operator[:-1], right=node.right)
                    self.compile(made_, home)
                    s.flow(of[made_], held)
            elif node.operator != "+=":
                self.left.add(node.left)
                held = self.binding(node.left) if node.left.kind == "Identifier" else self.field(node.left) if node.left.kind == "MemberExpression" else None
                if held is not None:
                    self.any_other(held, held)
            else:
                self.left.add(node.left)
                held = self.binding(node.left) if node.left.kind == "Identifier" else self.field(node.left) if node.left.kind == "MemberExpression" else None
                if held in self.values:
                    self.values.give(held, node.right)
                if held is None and self.is_secret(node.left):
                    self.at_place(self.place_of(node.left), source, node.right, node not in self.again)
                if held is not None and (held not in self.grown or self.grown[held].start <= node.right.start):
                    self.grown[held] = node.right
                    self.grew[held] = node.right
                if (node not in self.again or node.left.kind == "MemberExpression") and self.grows_here(node):
                    self.grows_in_place(node, home, lambda: self.joined((held, source), held, node not in self.again) if held is not None else None)
                elif held is not None:
                    self.joined((held, source), held, node not in self.again and (home is None or self.scopes.resolve(node.left) is not None and node.left.kind == "Identifier"
                                                                                  and home in self.homes.get(self.scopes.resolve(node.left), ())))
        elif kind == "GatheredExpression":                          # (a loop that only gathers)
            row, each = self.slot_of(node.row), self.slot_of(node.each)
            all_, back = s.slot() if node.joins else out, s.slot()
            s.made_of((row,), out)
            if node.joins is None:                                  # (those for which the condition holds)
                s.wait(each, lambda f: self.rows((row,), lambda given, loose, atoms: self.kept(given[0], self.said_of(node, atoms[0], f), out, lambda: None), True))
                self.give_up(lambda: s.flow(row, out) if s.nothing(out) else None)
                return
            s.wait(row, lambda a: self.mapped_over(node, a, each, all_, back) if a[0] == "l" or a[0] == "s" and a[1] else None)
            if node.joins:
                self.constants([all_], lambda given: self.say("".join(map(str, given[0])), out) if isinstance(given[0], list) else None, None, lambda: s.unsure.add(out))
                s.wait(all_, lambda a: self.strung(a, None, "", out) if a[0] == "l" else None)
                self.at_last.append(lambda: [self.one_by_one(f[1], row, all_) for f in list(s.held[each]) if f[0] == "r"] if self.manifold(all_) else None)

                def once(only: Atom, to: int) -> None:
                    texts_ = s.slot()
                    self.mapped_over(node, only, each, texts_, s.slot())
                    self.constants([texts_], lambda given: self.say("".join(map(str, given[0])), to) if isinstance(given[0], list) else None)
                self.one_round(row, once, out)
        elif kind == "Counted":
            slots = [self.slot_of(node.begin), self.slot_of(node.end_)] + ([self.slot_of(node.by)] if node.by is not None else [])

            def count(given: List[Any]) -> None:
                if all(isinstance(g, int) for g in given):
                    by = given[2] if len(given) > 2 else 1
                    row = range(given[0], given[1] + (0 if node.sign in "<>" else -1 if node.down else 1), -by if node.down else by) if by else ()
                    if len(row) <= LONGEST:
                        self.say(list(row), out)
            self.constants(slots, count)
        elif kind == "SequenceExpression":
            s.flow(self.slot_of(node.expressions[-1]), out)
        elif kind == "ConditionalExpression" and self.deciding:
            one, two = self.slot_of(node.consequent), self.slot_of(node.alternate)
            self.decide([self.slot_of(node.test)], lambda given: s.flow(one if self.holds(given[0]) else two, out), lambda: (s.flow(one, out), s.flow(two, out)))
        elif kind == "ConditionalExpression":
            s.flow(self.slot_of(node.consequent), out)
            s.flow(self.slot_of(node.alternate), out)
        elif kind in ("BinaryExpression", "LogicalExpression"):
            left, right = self.slot_of(node.left), self.slot_of(node.right)
            if node.operator == "+":
                self.joined((left, right), out)
            elif node.operator in ("||", "&&") and self.deciding:
                self.decide([left], lambda given: s.flow(left if self.holds(given[0]) == (node.operator == "||") else right, out), lambda: (s.flow(left, out), s.flow(right, out)))
            elif node.operator in _JS_COMPARES and self.deciding:
                s.made_of((left, right), out)
                self.decide([left, right], lambda given: self.compared(_JS_COMPARES[node.operator], given, out), lambda: None)
            elif node.operator in ("||", "??"):
                s.flow(left, out)
                self.put_off(lambda: None if self.is_there(left) else s.flow(right, out))
            elif node.operator == "&&":
                s.flow(left, out)
                s.flow(right, out)
            else:
                s.made_of((left, right), out)
                if node.operator in _JS_SUMS:
                    self.reckon((left, right), lambda a, b: _js_sum(node.operator, a, b), out)
        elif kind == "UnaryExpression":
            s.made_of((self.slot_of(node.argument),), out)
            if node.operator == "-":
                self.reckon((self.slot_of(node.argument),), lambda a: -a, out)
            elif node.operator == "!" and self.deciding:
                self.decide([self.slot_of(node.argument)], lambda given: self.say(int(not self.holds(given[0])), out), lambda: None)
        elif kind == "TemplateLiteral":
            import jh_jsparse
            parts: List[Optional[int]] = [s.slot(("s", jh_jsparse._decode(node.quasis[0].raw)))]
            for quasi, one in zip(node.quasis[1:], node.expressions):
                parts += [self.slot_of(one), s.slot(("s", jh_jsparse._decode(quasi.raw)))]
            if not node.expressions:
                self.templates.update(s.in_units(one) for one in (jh_jsparse._decode(node.quasis[0].raw) or "", node.quasis[0].raw))        # (String.raw`a\b`)
            self.joined(parts, out)
        elif kind == "TaggedTemplateExpression":
            quasi = node.quasi
            args = [self.slot_of(quasi)] + [self.slot_of(e) for e in quasi.expressions]
            self.calls.append((node, node.tag, [], {}))
            s.made_of(args + [self.slot_of(node.tag)], out)
            s.wait(self.slot_of(node.tag), lambda atom: s.flow(args[0], out) if atom == ("f", "String.raw") else None)
        elif kind == "ArrayExpression":
            if any(e is not None and e.kind == "SpreadElement" for e in node.elements):
                s.made_of([self.slot_of(e.argument) for e in node.elements if e is not None and e.kind == "SpreadElement"], out)
                self.spread_out(node.elements, lambda items, loose: s.give_list("row", items, out, None, loose))
                return
            s.learn(out, s.list_of([s.slot() if e is None else self.slot_of(e) for e in node.elements]))
        elif kind == "ObjectExpression":
            made = s.object()
            for prop in node.properties:
                if getattr(prop, "value", None) is not None and prop.value in self.looks:
                    self.class_at.setdefault(prop.value, node)
                    self.one_more(node, node)
                    for a in s.held[self.slot_of(prop.value)]:
                        self.is_this(prop.value, made, a[1])
            whole = []
            rows: List[Tuple[int, int]] = []
            for prop in node.properties:
                if prop.kind == "SpreadElement":
                    whole.append(self.as_table(self.slot_of(prop.argument)))
                elif prop.kind == "Property" and prop.value is not None:
                    key = prop.value if prop.shorthand else prop.key
                    name = None if prop.computed else str(getattr(key, "name", None) or getattr(key, "value", ""))
                    if name == "__proto__" and not prop.shorthand:  # (what it does not have it has from that one)
                        whole.append(self.slot_of(prop.value))
                    if name is None:
                        self.under(made, self.slot_of(prop.key), self.slot_of(prop.value))
                        rows.append((self.slot_of(prop.key), self.slot_of(prop.value)) if len(node.properties) <= MOST_WRITTEN else (0, 0))
                    elif "set" in getattr(prop.value, "modifiers", ()):
                        s.put(made, ("s", "%set " + name), self.slot_of(prop.value))
                    elif "get" in getattr(prop.value, "modifiers", ()):     # { get name() { ... } }
                        s.put(made, ("s", name), self.returns.get(prop.value))
                    else:
                        s.put(made, ("s", name), self.slot_of(prop.value))
                        rows.append((self.name_of_key(key, name), self.slot_of(prop.value)) if len(node.properties) <= MOST_WRITTEN else (0, 0))
                    if name and SECRET_NAME_RE.search(name) and not prop.shorthand:
                        self.secret.append(prop.value)
            s.spread[made[1]] = whole
            if len(rows) == len(node.properties) and (0, 0) not in rows:
                s.objects[made[1]].written = rows
            s.learn(out, made)
        elif kind == "MemberExpression":
            if not node.computed and node.property.name in _PUTS and node not in self.callees:
                self.also(node.object, None)
            source = self.slot_of(node.object)
            if self.is_its_own_method(node):
                source, whole_this = s.slot(), source
                s.flow(whole_this, source, self.but_names)
                self.own_methods.append((self.this_in[self.bare(node.object)], whole_this, source))
            if node.object.kind == "Super" and not node.computed:
                name_ = getattr(node.property, "name", "")

                def from_above(made: Atom, kind: Atom) -> None:
                    got = s.slot()
                    self.from_class(kind, name_, got)
                    s.wait(got, lambda a: self.its_own(a, made, out))
                self.above(node.object, from_above)
            if self.bare(node.object) in self.by_place & self.given_in.keys():      # (which one arguments[i] is depends on who calls)
                s.flow(self.one_of_all(self.given_in[self.bare(node.object)], _js_number(node.property) or 0), out)
            elif node.computed:
                self.member(source, self.slot_of(node.property), None, out)
            else:
                self.member(source, None, getattr(node.property, "name", ""), out)
                s.flow(self.field(node), out)
        elif kind == "AwaitExpression":
            s.flow(self.slot_of(node.argument), out)
        elif kind == "ImportExpression":
            self.sought.append(self.slot_of(node.source))
            s.wait(self.slot_of(node.source), lambda k: self.required(k, out))
        else:
            given = node.arguments or []                            # (new Thing;)
            plain_args = [a for a in given if a.kind != "SpreadElement"]
            args = [self.slot_of(a) for a in plain_args]
            self.calls.append((node, node.callee, list(given), {}))
            self.passed += [a for a in given if a.kind in ("Identifier", "MemberExpression")]
            s.made_of(args + [self.slot_of(node.callee)], out)
            if args and self.in_a_test(node.callee)[0] in _JS_GIVES_IT_BACK:
                s.flow(args[0], out)
            if self.deciding:
                self.exact[out] = self.level + 1
            if node.callee.kind == "Identifier" and self.is_script:         # resolve("a")
                at = self.binding(node.callee)
                if at is not None and at not in self.values:
                    self.put_out.setdefault(at, []).extend(given)
            if node.callee.kind == "MemberExpression":              # names.push(x)
                if getattr(node.callee.property, "name", "") not in jh_library.ONLY_READS:
                    self.also(node.callee.object, *given, under=getattr(node.callee.property, "name", "") if not node.callee.computed else "")
                if getattr(node.callee.property, "name", "") in _PUT:
                    self.is_filled(self.slot_of(node.callee.object))
            if len(args) < len(given):                              # f(...[a, b]): the items in their order
                callee = self.slot_of(node.callee)
                self.spread_out(given, lambda items, loose: (self.not_sure(loose, out), s.wait(callee, lambda f: self.call(node, f, items, out))))
            else:
                s.wait(self.slot_of(node.callee), lambda atom: self.call(node, atom, args, out))
                if args and node.callee.kind == "MemberExpression" and not node.callee.computed and node.callee.property.name in _JS_ROUNDS:
                    self.one_round(self.slot_of(node.callee.object), lambda a, back: self.method(node, ("m", a, node.callee.property.name), args, back), out)
            if node.callee.kind == "Super":                         # super(...)
                self.also(node.callee, *given)
                if len(args) < len(given):
                    self.spread_out(given, lambda items, loose: self.above(node.callee, lambda made, kind: self.first_done(kind, made, items, node)))
                else:
                    self.above(node.callee, lambda made, kind: self.first_done(kind, made, args, node))
            if node.callee.kind == "Identifier" and node.callee.name in ("setTimeout", "setInterval") and plain_args:
                self.secret.append(plain_args[0])

    def required(self, key: Atom, out: int) -> None:
        if key[0] == "s" and key[1] is not None:
            got = self.module(key[1])
            if got:
                self.s.learn(out, got)
        elif key[0] == "s":
            self.any_module(key, out)

    def each(self, source: int) -> int:
        out = self.s.slot()
        self.s.made_of((source,), out)
        self.s.wait(source, lambda a: self.s.flow(self.s.any_item(a), out) if a[0] == "l" else
                    [self.s.learn(out, ("s", c)) for c in sorted(set(self.signs(a[1])))] if a[0] == "s" and a[1] is not None else
                    self.s.learn(out, ANY) if a[0] == "s" else None)
        return out

    def is_set_once(self, node: Any) -> bool:
        return node.kind == "Identifier" and getattr(self.scopes.plain(node), "writes", 2) < 2

    def all_of_module(self, module: Atom, what: str, out: int) -> None:
        """Object.values(module), Object.entries(module)"""
        one, key = self.s.slot(), self.s.slot(ANY, ("e", None))
        self.taken(module, ANY, self.under_the_key(key, one), True)
        if what == "entries":
            one = self.s.slot(self.s.list_of([key, one]))
        self.s.give_list("any", [one], out, None, True)

    def keys_of(self, source: int) -> int:
        """A slot for every name that a loop finds in an object, or in window (what is there from the start it does not find)"""
        out = self.s.slot()
        self.s.made_of((source,), out)
        self.s.wait(source, lambda a: self.s.learn(out, ("e", a[1])) if a[0] == "o" else
                    self.s.learn(out, OTHER if a[1] == _WHOLE else ("e", None)) if a[0] == "f" and a[1] in self.holders and a[1] != _NAMES else
                    self.fields_to(a, "e", out) if a[0] == "r" else self.s.learn(out, OTHER) if a[0] in "lsn" else None)      # (places, and no names)
        return out

    def fields_to(self, function: Atom, kind: str, out: int) -> None:
        """out = the table of what is put into this function (F.go = ...), "o", or its names, "e"; but only where there is nothing else to go over:
        a library that copies from anything to anything would say that everything can be in all of its functions"""
        number = self.owners.get(function[1], (function[1],))[0]
        self.at_last.append(lambda: self.s.learn(out, (kind, self.function_fields[number][1]))
                            if number in self.function_fields and all(a[1] in self.tables_of_functions for a in self.s.held[out]) else None)

    def as_table(self, at: int) -> int:
        """What stands there; a function as the table of what is put into it"""
        if ("as a table", at) not in self.nested:
            out = self.nested["as a table", at] = self.s.slot()
            self.s.made_of((at,), out)
            self.s.wait(at, lambda a: self.fields_to(a, "o", out) if a[0] == "r" else self.s.learn(out, a))
        return self.nested["as a table", at]

    def special(self, name: str, key: str, computed: bool) -> Optional[Atom]:
        if name == "Reflect":                                       # (its apply is not the one that every function has)
            return self.path(name, key)
        if key in ("call", "apply", "bind"):
            return ("b", ("f", name), key) if (name in self.known or name in self.guesses) and name != _WHOLE else None
        if key == "constructor" and (name in (_WHOLE, _NAMES, "process", "document", "Reflect", "module") or name in _JS_MODULES or jh_library.module_name(name)):
            return ("k",)                                           # (no function: what makes it is Object, Window ..., and what makes that is Function)
        if key == "constructor" and (name in self.wanted or name in self.guesses or name in _JS_HELPERS):
            return ("f", "Function")
        if key == "default" and name in _JS_MODULES:
            return ("f", name)
        if key == "prototype" and name in ("Array", "String"):      # (these are an empty list and an empty text)
            if name not in self.tokens:
                self.tokens[name] = self.s.list_of([]) if name == "Array" else ("s", "")
            return self.tokens[name]
        if name in (_WHOLE, _NAMES):
            if key in _JS_WHOLE:
                return ("f", _WHOLE)
            if key in ("process", "Buffer", "String", "Reflect", "Array", "Object", "Function"):
                return ("f", key)
        if key == "require" and name in ("module", "process.mainModule", "require.main"):
            return ("f", "require")
        if name == "Symbol" and key in _JS_TOKENS:                  # (no text, but there is one in it)
            if key not in self.tokens:
                self.tokens[key] = self.s.object()
                self.s.put(self.tokens[key], ("s", "description"), self.s.slot(("s", "Symbol." + key)))
            return self.tokens[key]
        if name == "require" and key == "main" or name == "process" and key == "mainModule":
            return ("f", "process.mainModule")
        if name == "buffer" and key == "Buffer":
            return ("f", "Buffer")
        return None

    def of_text(self, key: str) -> Optional[Atom]:
        return ("k",) if key == "constructor" else None

    def gives_function(self, atom: Atom, key: Atom) -> bool:
        return key == ("s", "constructor") and (atom[0] in "rmpbgfk" or atom[0] == "o" and atom[1] in self.class_of)

    def of_function(self, atom: Atom, key: str) -> Optional[Atom]:
        if key == "constructor":
            return ("f", "Function")
        if key == "prototype" and atom[0] == "r":
            return self.class_for(atom[1])
        return ("b", atom, key) if key in ("call", "apply", "bind") and _bound_deep(atom) < MOST_BOUND else None

    def taken_for(self, atom: Atom, key: Atom, result: int, computed: bool) -> None:
        if atom[0] == "o" and key[1] not in ("constructor", "prototype"):          # (`this` is the one that was asked, not this one)
            super().taken(atom, key, result, computed)
        else:
            self.taken(atom, key, result, computed)

    def of_a_class(self, names: Atom) -> bool:
        """Are these the names in an object of a class? Its methods are not among them: nothing goes over these"""
        return names[1] in self.kinds and self.thing_of.get(names[1]) not in self.function_for

    def each_name(self, names: Atom, then: Callable[[Atom], Any], what: Any) -> None:
        if not self.of_a_class(names):
            super().each_name(names, then, what)
        elif self.first(("each name", names, what)):
            def one(name: Atom) -> None:
                def tell(a: Atom) -> None:
                    if (a[0] != "r" or self.node_of.get(a[1]) not in self.class_methods) and self.first(("put", name, names, what)):
                        then(name)
                if name[1] in self.method_names:                    # (an object can have something of its own under that name)
                    self.s.wait(self.s.field(names, str(name[1]), True), tell)
                else:
                    then(name)
            self.s.wait(self.s.objects[names[1]].keys, one)

    def looked_into(self, names: Atom, atom: Atom, result: int) -> int:
        """for (name in this) this[name]"""
        if atom[0] != "o" or not self.of_a_class(names):
            return result
        if (atom, result) not in self.lists_of:
            into = self.lists_of[atom, result] = self.s.slot()
            self.s.made_of((into,), result)
            self.s.wait(into, lambda a: self.s.learn(result, a) if a[0] != "r" or self.node_of.get(a[1]) not in self.class_methods else None)
        return self.lists_of[atom, result]

    def its_own(self, a: Atom, made: Atom, field: int) -> None:
        if a[0] == "r" or self.thing_of.get(made[1]) in self.function_for:         # (what stands in a prototype is there once)
            super().its_own(a, made, field)
        else:
            self.own_copy(a, made, field)

    def taken(self, atom: Atom, key: Atom, result: int, computed: bool) -> None:
        if len(key) < 2:
            return
        if key == ("s", "constructor") and atom[0] == "o" and atom[1] in self.thing_of:         # new this.constructor()
            self.s.learn(result, self.function_for.get(self.thing_of[atom[1]], self.thing_of[atom[1]]))
        elif key == ("s", "constructor") and atom in self.function_for:                         # F.prototype.constructor is F
            self.look_up(atom, key, result, computed)                   # (or what was put there under that name)
            self.s.learn(result, self.function_for[atom])
        elif key == ("s", "constructor") and atom[0] in "slonk":        # "".constructor is String, and the constructor of that is Function
            if atom[0] == "o":                                          # (or what was put there under that name)
                self.look_up(atom, key, result, computed)
            self.s.learn(result, ("f", "Function") if atom[0] == "k" or atom[0] == "o" and atom[1] in self.class_of else ("k",))
        elif atom[0] == "l" and key == ("s", "length"):
            self.how_many(atom, result)
        elif atom[0] == "s" and key == ("s", "length"):
            if atom[1] is not None:
                self.s.learn(result, ("n", len(atom[1])))
        elif atom[0] in "n#":
            if key[0] == "s" and key[1] in self.text_methods:
                self.s.learn(result, ("m", ANY if atom[0] == "#" else ("s", str(atom[1])) if key[1] != "toString" else atom, key[1]))
        elif atom[0] == "o" and key == ("s", "prototype") and atom[1] in self.class_of:
            self.s.learn(result, atom)
        elif atom[0] == "o" and self.with_this and self.is_script and atom[1] not in self.thing_of:         # (whoever has it under a name is `this` in it)
            if atom not in self.taken_from:
                self.taken_from[atom] = lambda a: ("r", self.method_of(a[1], atom)) if a[0] == "r" else ("m", atom, a[2]) if a[0] == "m" and a[1][0] in "ls" else a
            self.look_up(atom, key, result, computed, self.taken_from[atom])
        elif atom[0] != "k":
            super().taken(atom, key, result, computed)

    is_script = place_too = True
    no_method = frozenset(("append", "extend", "insert", "remove", "copy", "__getitem__"))

    def applied(self, function: Optional[int], args: Sequence[int], out: int, node: Any = None, turn: int = 0) -> None:
        """out = function(args), read for these arguments alone where that can be done. turn: how often it was called here before"""
        def one(f: Atom) -> None:
            if f[0] == "r" and self.first(("applied", f, tuple(args), out)):
                call = self.used(f[1], node, args, out, turn)
                got = self.read_again(f[1], args, call)
                if got is None and call is not None:
                    self.as_a_whole(f[1], call)
                self.give(f[1], args, None if got is not None else out, known=True)
                self.s.flow(got, out)
        self.s.wait(function, one)

    def mapped_over(self, node: Any, a: Atom, function: int, out: int, back: Optional[int] = None, begin: int = 0, number: bool = False) -> None:
        """out = the list of what the function gives for each item. back: what it can give at all"""
        back = back or self.s.slot()
        self.goes_through(node, a, function, back, (), number or self.place_too, begin)
        self.each_with(a, function, back, out, begin, node, number)

    def nest(self, out: int, one: Any) -> int:
        """A list in a list"""
        if isinstance(one, int):
            return one
        items = [self.nest(out, x) for x in one]
        key = (out, *items)
        if key not in self.nested:
            self.nested[key] = self.s.slot(self.s.list_of(items, out))
        return self.nested[key]

    def by_block(self, node: Any, text: int, pattern: int, function: int, out: int, listed: bool, many: int = 0) -> None:
        """preg_replace_callback, gsub(...) { }, replace(/./g, c => ...): the function is asked for each place"""
        s = self.s

        def tell(given: List[Any]) -> None:
            compiled = self.pattern_of(given[1], given[0]) if isinstance(given[0], str) else None
            if compiled is None:
                s.learn(out, HIDDEN)
                return
            parts: List[Optional[int]] = [s.slot(("s", ""))]
            last = 0
            for i, m in enumerate(itertools.islice(compiled.each(given[0]), many or self.times(given[1]))):
                parts.append(s.slot(("s", given[0][last:m.begin])))
                got = s.slot()
                self.applied(function, self.handed(m, given[0], compiled.names, listed), got, node, i)
                parts.append(got)
                last = m.end
            parts.append(s.slot(("s", given[0][last:])))
            if len(parts) < 2 * SMALL + 3:
                self.joined(parts, out)
            else:                                                   # (piece by piece)
                so_far = parts[0]
                for one in parts[1:]:
                    more = s.slot()
                    self.joined((so_far, one), more)
                    so_far = more
                s.flow(so_far, out)
        self.constants([text, pattern], tell)

    def handed(self, m: jh_patterns.Match, text: str, names: Dict[str, int], listed: bool) -> List[int]:
        """What the function is given for one place"""
        out = [self.s.slot(("s", g or "")) for g in m.groups] + [self.s.slot(("n", m.begin)), self.s.slot(("s", text))]
        if names:
            out.append(self.s.slot())
            self.say({name: m.groups[i] or "" for name, i in names.items()}, out[-1])
        return out

    def times(self, pattern: Any) -> int:
        return MOST_WRITTEN if isinstance(pattern, tuple) and "g" in pattern[1].rpartition("/")[2] else 1

    def pattern_of(self, said: Any, text: str) -> Optional[jh_patterns.Pattern]:
        """What is to be looked for in this text"""
        return jh_jstext.pattern_of(said, text) if isinstance(said, tuple) else jh_patterns.plain(said, "js") if isinstance(said, str) else None

    def text_method(self, text: Optional[str], name: str, given: List[Any]) -> Optional[Any]:
        if name not in _JS_TEXT or text is None:
            return None
        got = jh_jstext.method(text, name, given)
        return NUMBER if got is ... and name in _JS_NUMBERS else got

    text_methods = _JS_TEXT

    def call(self, node: Any, atom: Atom, args: List[int], out: int) -> None:
        s, kind = self.s, atom[0]
        if kind == "r":
            if node is not None and node.kind == "NewExpression":
                self.newly(node, atom, args, out)
            else:
                self.give(atom[1], args, out, node)
        elif kind == "b":
            f = atom[1]
            if f[0] in "mb" and args:                               # [].join.call(list, ""): it is done to that one
                s.wait(args[0], lambda a: self.borrowed(f, a, lambda b: self.said_to(node, atom, (f[0], b, f[2]), args, out)))
                return
            if f[0] == "r" and f[1] in self.with_this and args:     # f.call(object, x): that is `this` in it
                s.wait(args[0], lambda a: self.said_to(node, atom, ("r", self.method_of(f[1], a)), args, out) if a[0] == "o" else None)
            self.said_to(node, atom, f, args, out)
        elif kind == "p":                                           # f.bind(null, "a")("b")
            s.wait(atom[1], lambda f: self.call(node, f, [*atom[2], *args], out))
        elif kind == "m" and atom[1][0] == "a":
            self.by_thing(atom[1], atom[2], args, out)
        elif kind == "m":
            if atom[1][0] == "n":                                   # (14).toString(16)
                self.constants(args, lambda given: self.say(jh_jstext.in_radix(atom[1][1], given), out))
            elif atom[1][0] == "l" and atom[2] == "next":           # steps().next().value
                each = s.object(out)
                s.items(atom[1], lambda item: s.put(each, ("s", "value"), item))
                if atom[1] in self.ended_by:
                    s.put(each, ("s", "value"), self.ended_by[atom[1]])
                s.learn(out, each)
            elif atom[1][0] == "l" or atom[1][0] == "s":
                if len(args) > 1 and self.with_this and atom[2] in _JS_WITH_THIS:
                    args = [self.bound_to(args[0], args[1]), *args[1:]]
                self.method(node, atom, args, out)
            elif atom[1][0] == "o" and not self.own(atom):          # new Map([["a", "eval"]]).get("a")
                if atom[2] == "get" and args:
                    s.wait(args[0], lambda k: self.taken(atom[1], k, out, True))
                    self.asked.append((s.slot(atom[1]), args[0], out))
                elif atom[2] == "set" and len(args) > 1:
                    self.note(node)
                    self.under(atom[1], args[0], args[1])
                    s.learn(out, atom[1])
                elif atom[2] in ("values", "keys", "entries"):
                    self.table(atom[1], atom[2], out)
                elif atom[2] in ("push", "unshift"):                # { length: 0, push: [].push }
                    for one in args:
                        s.flow(one, s.place_in(atom[1], None))
                elif atom[2] in _LIST or atom[2] in _IN_PLACE:
                    self.borrowed(("m", ("l", 0), atom[2]), atom[1], lambda a: self.method(node, ("m", a, atom[2]), args, out))
        elif kind == "o" and atom[1] in self.kinds and atom[1] not in self.thing_of:                # new Thing()
            self.newly(node, atom, args, out)
        elif kind == "f":
            self.known_call(node, atom[1], args, out)

    def said_to(self, node: Any, atom: Atom, method: Atom, args: List[int], out: int) -> None:
        """f.call(object, x), f.apply(object, [x]), f.bind(object)"""
        if not self.first(("said to", node, self.reading, method, tuple(args), out)) or _bound_deep(method) > MOST_BOUND:
            return
        if atom[2] == "bind":
            self.s.learn(out, self.bound_with(method, args[1:]))
        elif atom[2] == "call":
            self.call(node, method, args[1:], out)
        elif len(args) > 1:
            self.s.wait(args[1], lambda a: self.call(node, method, self.s.lists[a[1]], out) if a[0] == "l" else None)
        else:
            self.call(node, method, [], out)

    def borrowed(self, f: Atom, a: Atom, then: Callable[[Atom], Any]) -> None:
        """What [].map.call("text", ...) and [].join.call({ 0: "a", length: 1 }, "") go through, and "".slice.call(["text"], 1)"""
        s = self.s
        if f[0] == "m" and f[1][0] == "l" and a[0] == "s" and a[1] is not None:
            if ("signs", a[1]) not in self.nested:
                self.nested["signs", a[1]] = s.slot(s.list_of(self.letters(a[1])))
            s.wait(self.nested["signs", a[1]], then)
        elif f[0] == "m" and f[1][0] == "l" and a[0] == "o":
            s.wait(s.field(a, "length"), lambda n: then(s.list_of([s.field(a, str(i)) for i in range(n[1])])) if n[0] == "n" and 0 <= n[1] <= LONGEST else None)
        elif f[0] == "m" and f[1][0] == "s" and a[0] in "ln":
            text = s.slot()
            self.joined((s.slot(a),), text)
            s.wait(text, lambda t: then(t) if t[0] == "s" else None)
        else:
            then(a)

    def bound_with(self, f: Atom, given: Sequence[int]) -> Atom:
        """f.bind(null, "a")"""
        if not given:
            return f
        if f[0] == "p":
            f, given = self.bound_as[f[1]], [*f[2], *given]
        if f not in self.bound_at:
            self.bound_at[f] = self.s.slot(f)
            self.bound_as[self.bound_at[f]] = f
        return ("p", self.bound_at[f], tuple(given[:SMALL]))

    def table(self, atom: Atom, name: str, out: int) -> None:
        """The keys of an object, its values, or both side by side."""
        self.s.give_rows(atom, name, out, lambda: self.any_row(atom, name, out))

    def any_row(self, atom: Atom, name: str, out: int) -> None:
        if atom not in self.rows_of:
            key, each = self.s.slot(("e", atom[1])), self.s.slot()
            few: Set[Atom] = set()

            def tell(k: Atom) -> None:                              # (the names themselves only of a small one)
                few.add(k)
                if len(few) <= MOST_LISTS:
                    self.s.learn(key, k)
            self.s.wait(self.s.objects[atom[1]].keys, tell)
            self.rows_of[atom] = {"keys": key, "values": each, "entries": self.s.slot(self.s.list_of([key, each]))}
        if name != "keys":
            self.s.read(atom, None, self.rows_of[atom]["values"])
        self.s.give_list(name, [self.rows_of[atom][name]], out, None, True)

    def known_call(self, node: Any, name: str, args: List[int], out: int) -> None:
        s = self.s
        if name in ("require", "process.mainModule.require", "module.require", "process.getBuiltinModule"):
            if args:
                self.sought.append(args[0])
                s.wait(args[0], lambda k: self.required(k, out))
        elif name == "module.createRequire":
            s.learn(out, ("f", "require"))
        elif name == "Array.from" and args:
            if len(args) < 2:
                self.rows(args, lambda given, loose: s.give_list("row", given[0], out, None, loose))
            else:
                size = s.slot()                                     # Array.from({ length: 4 }, (_, i) => ...)
                s.wait(args[0], lambda a: self.mapped_over(node, a, args[1], out) if a[0] == "l" or a[0] == "s" and a[1] else s.flow(s.field(a, "length"), size) if a[0] == "o" else None)
                s.wait(size, lambda n: self.mapped_over(node, s.list_of([s.slot() for _ in range(n[1])], out), args[1], out) if n[0] == "n" and 0 < n[1] <= LONGEST else None)
                self.one_round(args[0], lambda a, to: self.mapped_over(node, a, args[1], to), out)
        elif name == "structuredClone" and args:
            self.a_copy(args[0], out, True)
        elif name == "Object.create" and args:
            s.wait(args[0], lambda a: s.learn(out, self.made_like(a, node, out)) if a[0] == "o" else None)
            if len(args) > 1:                                       # (null, {go: {value: eval}})
                s.learn(out, s.object(out))
                s.together((out, args[1]), lambda a, b: self.all_described(b, a) if a[0] == b[0] == "o" else None)
        elif name == "Object.defineProperties" and len(args) > 1:
            s.flow(args[0], out)
            self.is_filled(args[0])
            s.together(args[:2], lambda a, b: self.all_described(b, self.with_fields(a)) if a[0] in "oar" and b[0] == "o" else None)
        elif name in ("util.promisify", "Object.freeze", "Object.assign", "Promise.resolve") and args:
            for arg in args if name == "Object.assign" else args[:1]:
                s.flow(arg, out)
            for arg in args[1:] if name == "Object.assign" else ():
                self.is_filled(args[0])
                s.together((args[0], self.as_table(arg)), lambda a, b: self.poured(b, self.with_fields(a)) if a[0] in "oar" and b[0] == "o" else None)
        elif name in ("Object.keys", "Object.entries", "Object.getOwnPropertyNames", "Reflect.ownKeys", "Object.values") and args:
            what = {"Object.entries": "entries", "Object.values": "values"}.get(name, "keys")
            s.wait(self.as_table(args[0]), lambda a: self.table(a, what, out) if a[0] == "o" else s.learn(out, a) if a[0] == "l" and what == "values" else
                   s.give_list("any", [s.slot(OTHER) if name == "Object.keys" and a[1] == _WHOLE else s.slot(ANY, ("e", None))], out, None, True) if a[0] == "f" and a[1] in self.holders and a[1] != _NAMES and what == "keys" else
                   self.all_of_module(a, what, out) if a[0] == "f" and a[1] in self.holders and a[1] != _NAMES else None)
        elif name in ("Map", "Object.fromEntries"):
            made = s.object(out)
            s.learn(out, made)
            s.wait(args[0] if args else None, lambda a: s.items(a, lambda pair: s.wait(pair, lambda p: self.under(made, s.lists[p[1]][0], s.lists[p[1]][1])
                                                                               if p[0] == "l" and len(s.lists[p[1]]) == 2 else None)) if a[0] == "l" else None)
        elif name in ("Object.defineProperty", "Reflect.defineProperty") and len(args) > 2:     # (o, "go", {value: eval})
            value = s.slot()
            s.wait(args[2], lambda d: self.described(d, value) if d[0] == "o" else None)
            self.is_filled(args[0])
            s.wait(args[0], lambda a: self.under(self.with_fields(a), args[1], value) if a[0] in "oar" else None)
            s.flow(args[0], out)
        elif name == "Reflect.set" and len(args) > 2:
            self.is_filled(args[0])
            s.wait(args[0], lambda a: self.under(self.with_fields(a), args[1], args[2]) if a[0] in "oar" else None)
        elif name == "Set":                                         # (each thing once)
            def once(items: List[int]) -> None:
                def tell(given: List[Any]) -> None:
                    row = given[0] if isinstance(given[0], list) else []
                    if len(row) == len(items) and None not in row and len({str(one) for one in row}) == len(set(row)):
                        at = [i for i, one in enumerate(row) if one not in row[:i]]
                        s.give_list(("once", tuple(at)), [items[i] for i in at], out, None, True)
                self.constants([s.slot(s.list_of(items))], tell)
                self.give_up(lambda: s.give_list("row", items, out, None, True) if s.nothing(out) else None)
            self.rows(args[:1], lambda given, loose: once(given[0]) if 1 < len(given[0]) <= MOST_WRITTEN else s.give_list("row", given[0], out, None, True))
        elif name in ("Array.of", "Uint8Array.of"):
            s.learn(out, s.list_of(list(args)))
        elif name == "Reflect.get" and len(args) > 1:
            self.member(args[0], args[1], None, out)
        elif name == "Reflect.apply" and len(args) > 1:
            s.wait(args[0], lambda f: self.call(node, ("b", f, "apply"), list(args[1:]), out))
        elif name == "Reflect.construct" and len(args) > 1:
            s.wait(args[0], lambda f: s.wait(args[1], lambda a: self.call(node, f, s.lists[a[1]], out) if a[0] == "l" else None))
        elif name == "TextDecoder":
            s.learn(out, ("f", name))
        elif name in ("Symbol", "Symbol.for") or name[-5:] == "Error":          # no texts, but there is one in them
            made = s.object(out)
            for one in args[:1]:
                s.put(made, ("s", "description" if name.startswith("Symbol") else "message"), one)
            s.learn(out, made)
        elif name in ("Uint8Array", "Uint8Array.from") and args:
            s.flow(args[0], out)
        elif name in ("URL", "URLSearchParams") and args:
            self.constants(args[:1], lambda given: self.say(jh_jstext.address(name, given[0]), out) if isinstance(given[0], str) else None)
            if name == "URLSearchParams":
                s.wait(args[0], lambda a: s.learn(out, a) if a[0] == "o" else None)
        elif name[:5] == "path." and args:
            self.constants(args, lambda given: self.say(jh_jstext.path(name[5:], given), out))
        elif name in ("String.fromCharCode", "String.fromCodePoint", "atob", "btoa", "unescape", "escape", "decodeURIComponent", "decodeURI", "encodeURIComponent", "encodeURI",
                      "String", "Number", "parseInt", "Buffer.from", "TextDecoder.decode", "JSON.parse"):
            def tell(given: List[Any]) -> None:
                got = None if not given else ... if None in given else jh_jstext.function(name, given)
                if got is not ... or None in given or not jh_jstext.stops(name, given):
                    self.say(NUMBER if got is ... and name in _JS_NUMBERS else got, out)
            self.constants(args, tell)

    def keys_of_steps(self) -> Set[int]:
        held = self.s.held
        return {key for source, key, _ in self.asked if key is not None and any(a[0] in "krm" for a in held[source])}

    def only_counts(self, node: Any, seen: Tuple[int, ...] = ()) -> bool:
        """The i of i = x.length - 1, i--: a number whatever x is, and no name of anything"""
        node = self.bare(node)
        if node.kind == "BinaryExpression":
            return node.operator in _JS_COUNTING or node.operator == "+" and self.only_counts(node.left, seen) and self.only_counts(node.right, seen)
        if node.kind == "Identifier":
            at = self.of.get(node)
            values = self.values.get(at, ()) if at is not None and at not in self.s.open else ()
            return at in seen or len(seen) < 20 and bool(values) and all(a[0] in "n#" for a in self.s.held[at or 0]) and \
                all(one is not None and self.only_counts(one, (*seen, at or 0)) for one in values)
        return node.kind == "UpdateExpression" or node.kind == "UnaryExpression" and node.operator in ("+", "-", "~") or \
            node.kind == "Literal" and isinstance(node.value, (int, float)) and not isinstance(node.value, bool)

    def guess_steps(self) -> bool:
        s = self.s
        unsure = s.behind(s.unsure)
        sites = [one for one in self.asked if one not in self.stepped and one[1] is not None and
                 (one[1] in unsure or all(a[0] == "s" and a[1] is None for a in s.held[one[1]]))]
        kinds = {one: {a[0] for a in s.held[one[0]]} for one in sites}
        sites = [one for one in sites if kinds[one] & {"k", "r", "m"} or kinds[one] & {"l", "s"} and one[2] in self.further]
        if not sites:
            return False
        nodes = {at: node for node, at in self.of.items() if self.gives_text(node)}
        found = False
        for one in sites:
            if one[1] in nodes and not self.only_counts(nodes[one[1]]) and self.constant(nodes[one[1]]):
                self.stepped.add(one)
                s.learn(one[2], ("f", "Function") if kinds[one] & {"k", "r", "m"} else ("k",))
                found = True
        return found

    def holds(self, value: Any) -> bool:
        return bool(value) or isinstance(value, list)

    of_items = _JS_OF_ONE | {"parseInt"}

    def made_by_library(self, node: Any, name: str, number: int, item: int) -> int:
        out = self.s.slot()
        self.known_call(node, name, [item] if name in _JS_OF_ONE else [item, self.s.slot(("n", number))], out)
        return out

    def list_method(self, node: Any, owner: Atom, name: str, args: List[int], result: int, again: bool = False) -> None:
        if name not in ("flat", "flatMap") or not self.list_join:
            super().list_method(node, owner, name, args, result, again)
            return
        rows = self.s.slot(owner) if name == "flat" else self.s.slot()
        if name == "flatMap":
            super().list_method(node, owner, "map", args, rows, again)
        self.s.made_of((rows,), result)
        self.s.wait(rows, lambda a: self.flat(a, result, 0 if name == "flat" and args else 3) if a[0] == "l" else None)

    def flat(self, a: Atom, out: int, deep: int = 0) -> None:
        """[[a, b], c].flatten, and .flat() in JavaScript. deep: how often it was done already; more than two times is enough"""
        def tell(items: List[int], atoms: Tuple[Atom, ...], loose: Union[bool, str]) -> None:
            self.flats[out] = self.flats.get(out, 0) + 1
            if self.flats[out] > MOST_FLAT:
                self.all_flat(a, out)
                return
            self.s.give_list("flat", [x for item, b in zip(items, atoms) for x in (self.s.lists[b[1]] if b[0] == "l" else [item])],
                             out if deep > 2 or not any(b[0] == "l" for b in atoms) else self.deeper(out, deep), None, loose)

        def now(given: List[List[int]], loose: Union[bool, str]) -> None:
            items = given[0]
            if self.first(("flat", out, tuple(items))):
                self.s.together(items, lambda *atoms: tell(items, atoms, loose))
        self.rows((self.s.slot(a),), now)

    def all_flat(self, a: Atom, out: int) -> None:
        """... that can be too many lists: all that is in them, in any order"""
        whole = self.whole_flat.setdefault(out, self.s.slot())
        if self.first(("all flat", a, out)):
            self.s.items(a, lambda item: self.s.wait(item, lambda b: self.all_flat(b, out) if b[0] == "l" else self.s.learn(whole, b)))
            self.s.give_list("all flat", [whole], out, None, True)

    def deeper(self, out: int, deep: int) -> int:
        at = self.s.slot()
        self.s.wait(at, lambda a: self.flat(a, out, deep + 1) if a[0] == "l" else None)
        return at

    def all_described(self, many: Atom, owner: Atom) -> None:
        """{go: {value: eval}, ...}: what each of these says is put into `owner`"""
        def one(key: Atom) -> None:
            if key[1] is not None and self.first(("described", many, owner, key)):
                value = self.s.slot()
                self.s.wait(self.s.field(many, str(key[1]), True), lambda d: self.described(d, value) if d[0] == "o" else None)
                self.s.put(owner, key, value)
        if many != owner and self.first(("described", many, owner)):
            self.s.wait(self.s.objects[many[1]].keys, one)

    def described(self, atom: Atom, value: int) -> None:
        """What a property holds: {value: x}, {get() { return x; }}"""
        self.s.read(atom, "value", value)
        got = self.s.slot()
        self.s.read(atom, "get", got)
        self.s.wait(got, lambda f: self.give(f[1], (), value) if f[0] == "r" else None)

    def bare(self, node: Any) -> Any:
        """The expression without the brackets around it and the type behind it."""
        while node.kind in _JS_WRAPPERS:
            node = node.expression
        return node

    def in_a_test(self, callee: Any) -> Tuple[str, bool]:
        """expect(f), vi.mocked(f): the name of what a test library offers to look at a function, and whether this file imports it from there"""
        callee = self.bare(callee)
        base = self.bare(callee.object) if callee.kind == "MemberExpression" and not callee.computed else callee
        if base.kind != "Identifier":
            return "", False
        found = self.scopes.resolve(base)
        name = base.name
        if found is not None:
            if found.kind != "import" or found.module not in _JS_TESTS:
                return "", False
            name = found.imported or name
        name += "." + getattr(callee.property, "name", "") if base is not callee else ""
        return (name, found is not None) if name in _JS_LOOKS_AT or name in _JS_GIVES_IT_BACK else ("", False)

    def stood_in(self) -> Set[str]:
        """jest.mock("child_process"): the modules that this test puts something else in the place of"""
        if self.replaced is None:
            self.replaced = set()
            for _, callee, args, _ in self.calls:
                callee, what = self.bare(callee), self.bare(args[0]) if args else None
                what = self.bare(what.source) if what is not None and what.kind == "ImportExpression" else what      # vi.mock(import("child_process"))
                if callee.kind == "MemberExpression" and not callee.computed and getattr(callee.object, "name", "") in ("vi", "jest") and \
                        getattr(callee.property, "name", "") in ("mock", "doMock", "unstable_mockModule") and what is not None and what.kind == "Literal":
                    self.replaced.add(re.sub(r"\Anode:", "", str(what.value)))
        return self.replaced

    def written_as(self, full: str) -> str:
        return "new Function" if full == "Function" else full

    def is_a_number(self, node: Any) -> bool:
        """Can this be nothing but a number, true, false or null, whatever goes in? (a - b, a / b, -a, !a, 3)"""
        kind = node.kind
        if kind == "Literal":
            return node.raw[:1] not in ("'", '"')
        if kind == "ConditionalExpression":
            return self.is_a_number(node.consequent) and self.is_a_number(node.alternate)
        if kind == "ParenthesizedExpression":
            return self.is_a_number(node.expression)
        return kind == "UpdateExpression" or kind == "BinaryExpression" and node.operator in _JS_NO_TEXT or \
            kind == "UnaryExpression" and node.operator in ("-", "+", "~", "!")

    def called(self) -> List[Called]:
        out: List[Called] = []
        for node, callee, args, _ in self.calls:
            at = self.of.get(callee)
            full = self.wanted_of(callee) or self.stands_on_function(node, callee)
            inner = self.bare(callee)
            if full == "Function" and all(self.is_a_number(one) for one in args) and node.kind != "TaggedTemplateExpression" and at is not None and \
                    not any(a[0] in "bp" or a[0] == "m" and a[1][0] not in "slno#" for a in self.s.held[at]):
                continue                                            # new state.constructor(): what is made of nothing, or of a number, does nothing
            if full:
                plain = inner is callee and (callee.kind == "Identifier" and callee.name == full or callee.kind == "MemberExpression" and not callee.computed and
                                             callee.object.kind == "Identifier" and callee.object.name + "." + getattr(callee.property, "name", "") == full)
                if node.kind == "NewExpression":
                    if full == "Function" and not plain:
                        out.append((callee.start, callee.end, "Function", False))
                elif not plain or full == "Function" and not all(a.kind == "Literal" for a in args):      # (Function("return this")() can be read)
                    if node.kind == "TaggedTemplateExpression":
                        out.append((callee.start, node.end, full + "(_)", False))
                    else:
                        out.append((callee.start, callee.end, "new Function" if full == "Function" else full, False))
                continue
            held = self.s.held[at] if at is not None else {}
            applied = self.wanted_of(args[0]) if args and not {("f", "Reflect.apply"), ("f", "Reflect.construct")}.isdisjoint(held) else None
            if applied:
                out.append((args[0].start, args[0].end, "new Function" if applied == "Function" else applied, True))
            if any(a[0] == "r" or a[0] == "f" and a[1] not in ("setTimeout", "setInterval") for a in held):
                continue
            name, imported = self.in_a_test(callee)
            for arg in args:
                arg = self.unspread(arg)
                given = self.wanted_of(arg)
                if given and name and (imported or given.rpartition(".")[0] in self.stood_in()):
                    continue                                        # expect(execSync).toHaveBeenCalled(): that looks at it
                if given == "Function" and not (inner.kind == "MemberExpression" and getattr(inner.property, "name", "") in _JS_LIST):
                    continue                                        # is(x, Function): a type
                if given:
                    out.append((arg.start, arg.end, "new Function" if given == "Function" else given, True))
        return out

    def texts(self) -> List[Tuple[int, int, str]]:
        import jh_jsparse
        unknown = self.s.unknown()
        out = []
        secret = dict.fromkeys(node for node in self.secret if self.bare(node).kind != "Literal")
        inside: Set[Any] = set(self.left)                           # (what an outer one is made of is not written again)
        for node in itertools.chain(reversed(self.made), secret):
            if node in inside:
                continue
            said = self.text(self.of.get(node), unknown, node in secret)
            if said and not (node.kind == "TemplateLiteral" and not node.expressions and self.shells.read(said, said) is None) and not self.is_anything(node, said):
                out.append((node.start, node.end, self.told_at(node, said)))
                inside.update(jh_jsparse.walk(node))
        for node, said, grown in itertools.chain(((*one, False) for one in self.written), ((node, self.built(self.of.get(node)), False) for node in self.passed),
                                                 ((node, self.built(at), True) for at, node in self.grown.items())):
            if said:
                out.append((node.start, node.end, self.told_at(node, said, grown)))
        return [(a, b, self.shown(said)) for a, b, said in self.and_with_gaps(self.with_calls(out))]


def _in_32(a: int) -> int:
    """The number that JavaScript's  ^ & | << >>  work with: 32 bits and a sign"""
    return (a + (1 << 31)) % (1 << 32) - (1 << 31)


_JS_SUMS: Dict[str, Callable[[int, int], Any]] = {                    # (a number that is no whole one, or none at all: ...)
    "-": lambda a, b: a - b, "*": lambda a, b: a * b, "%": lambda a, b: int(math.fmod(a, b)) if b else ..., "/": lambda a, b: a // b if b and a % b == 0 else ...,
    "^": lambda a, b: _in_32(a) ^ _in_32(b), "&": lambda a, b: _in_32(a) & _in_32(b), "|": lambda a, b: _in_32(a) | _in_32(b),
    "<<": lambda a, b: _in_32(_in_32(a) << (b & 31)), ">>": lambda a, b: _in_32(a) >> (b & 31)}


def _js_sum(sign: str, a: int, b: int) -> Any:
    return _JS_SUMS[sign](a, b) if abs(a) < 1 << 32 and abs(b) < 1 << 32 else ...


def _bound_deep(f: Atom) -> int:
    """How many times  .call  or  .bind  stand behind each other in it"""
    out = 0
    while f[0] in "bm" and isinstance(f[1], tuple):
        f, out = f[1], out + 1
    return out


def _js_number(node: Any, deep: int = 0) -> Optional[int]:
    """What an expression of nothing but numbers comes to: 1, 3 - 2, +!0"""
    if deep > 20:
        return None
    if node.kind in _JS_WRAPPERS:
        return _js_number(node.expression, deep + 1)
    if node.kind == "Literal":
        return int(node.value) if isinstance(node.value, (int, float)) and node.value == node.value and abs(node.value) < 1 << 31 and node.value == int(node.value) else None
    if node.kind == "ArrayExpression" and not node.elements:        # +[]
        return 0
    if node.kind == "UnaryExpression":
        a = _js_number(node.argument, deep + 1)
        if node.operator == "!" and node.argument.kind == "ArrayExpression":
            return 0
        return None if a is None else {"-": -a, "+": a, "~": ~a, "!": int(not a)}.get(node.operator)
    if node.kind == "BinaryExpression":
        a, b = _js_number(node.left, deep + 1), _js_number(node.right, deep + 1)
        if a is None or b is None:
            return None
        got = a + b if node.operator == "+" else _js_sum(node.operator, a, b) if node.operator in _JS_SUMS else ...
        return None if got is ... else got
    return None


def _js_global_names(tree: Any, scopes: Any) -> bool:
    """window.v += "x" is  v += "x"  where v is a global name of the file"""
    import jh_jsparse
    found, given = [], []
    for one in jh_jsparse.walk(tree):                               # (once: it is a long way in a large file)
        if one.kind == "MemberExpression":
            if one.object.kind == "Identifier" and one.object.name in _JS_WHOLE and scopes.resolve(one.object) is None and \
                    (one.property.kind == "Literal" and isinstance(one.property.value, str) if one.computed else hasattr(one.property, "name")):
                found.append(one)
        elif one.kind == "AssignmentExpression" and one.left.kind == "Identifier":
            given.append(one.left)
    if not found:
        return False
    mine = {one.name for one in given if scopes.resolve(one) is None}
    mine.update(name.name for statement in tree.body if statement.kind == "VariableDeclaration" and statement.declaration_kind == "var"
                for name in (one.id for one in statement.declarations) if name.kind == "Identifier")
    changed = False
    for one in found:
        name = one.property.value if one.computed else one.property.name
        if name in mine and name not in _JS_WHOLE and name not in _Script.known:
            one.kind, one._fields, changed = "Identifier", {"name": name}, True
    return changed


def in_script(text: str, typescript: bool, elements: Optional[bool] = None) -> Found:
    """What a JavaScript or a TypeScript file hides. elements: may <a>b</a> stand in it? None: where it looks like one."""
    import jh_jsparse
    import jh_run
    said: Dict[str, Any] = {}                                       # what the parser says of the tree

    def made(dialect: Tuple[Optional[bool], Optional[bool]], module: Optional[bool], fresh: FrozenSet[int]) -> _Script:
        tree = jh_jsparse.parse(text, typescript=dialect[0], jsx=dialect[1], module=module, fresh=fresh)
        said.update({name: value for name, value in tree._fields.items() if name != "body"})
        scopes = jh_jsparse.scopes(tree)
        run = jh_run.Script(tree, scopes, text, _Script.known)
        is_run = _is_run(run)
        if _js_global_names(tree, scopes):
            scopes = jh_jsparse.scopes(tree)
        _js_gathered(tree, scopes)
        sweep = _Script(tree, scopes, text)
        sweep.run, sweep.is_run = run, is_run
        return sweep

    def read(dialect: Tuple[Optional[bool], Optional[bool]], module: Optional[bool] = None, fresh: FrozenSet[int] = frozenset()) -> Found:
        said.clear()
        found = _found(lambda: made(dialect, module, fresh))
        found = found._replace(whole=found.whole and "deep" not in said, strange=not {"given_up", "ran_off", "error"}.isdisjoint(said))
        if found.strange and not fresh and any(type(doubt) is int for doubt in said.get("doubts", ())):
            fresh = jh_jsparse.fresh_lines(text, *dialect, module)
            found = together(found, read(dialect, module, fresh)) if fresh else found
        return found

    def in_each_way(dialect: Tuple[Optional[bool], Optional[bool]]) -> Found:
        found = read(dialect)
        for module in jh_jsparse.ways(said.get("doubts", ())):
            found = together(found, read(dialect, module))
        return found
    found = in_each_way((typescript, elements))
    if found.strange and _NO_SCRIPT_RE.match(text):
        return found._replace(strange=False)                        # XML: translations are named .ts too
    if found.strange:                                               # types in a .js file, elements in a .ts file, <a>(b) => c in a .tsx file
        found = together(found, in_each_way((True, None if elements is False else False) if typescript else (None, None)))
    return found


_NO_SCRIPT_RE = re.compile(r"\s*<(?:\?xml|!DOCTYPE)\b")
_BLANK_RE = re.compile(r"[^\n]")
_SCRIPT_PART_RE = re.compile(r"(?i)<script\b([^>]*)>(.*?)(?:</script\s*>|\Z)", re.S)


def in_page(text: str) -> Found:
    """What the scripts of a Vue or a Svelte component hide."""
    out, at, typescript = [], 0, False
    for m in _SCRIPT_PART_RE.finditer(text):
        out += [_BLANK_RE.sub(" ", text[at:m.start(2)]), m.group(2)]
        at = m.end(2)
        typescript = typescript or re.search(r"(?i)\blang\s*=\s*[\"']?ts", m.group(1)) is not None
    if not out:
        return Found([], [], True)
    return in_script("".join(out) + _BLANK_RE.sub(" ", text[at:]), typescript)
