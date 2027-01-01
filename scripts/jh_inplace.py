#!/usr/bin/env python3
"""What is changed where it stands (a part of jh_values).

    names = ["al"]                          one = other = +"ev"
    also = names                            other << "al"
    also.unshift("ev")                      send(one, x)
    window[names.join("")](x)

Whoever holds a list holds what became of it, under whatever name, in a table, or as the argument of a function. So everything that is
done to a list is written down together with its place, and when nobody knows more it is done once more, in that order, to a copy
of the list as it was. All who hold the list are given what came out. A text of Ruby is such a thing as well, and so is what stands
under a key or in a field:  table.go += "al".

The place of a change is where it stands; in a function it is where that function is called. So a function that changes something is
read once more for each of its calls, and one that is handed on, as in names.forEach(add), for each of the items. Only the calls between
the place where the thing was made and the change count: a list that a function makes for itself is another one each time.

What is done in a loop has no such place: it is not done here, unless the thing is made in that loop as well. What stands behind an `if`
of which nobody knows the way is done, and is left out, and so is its `else`.
"""
from __future__ import annotations

import bisect
import itertools
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

Atom = Tuple[Any, ...]
Step = Callable[[int, int], Any]        # from the slot of what it was to the slot of what it is then

MOST_CHANGES = 96                       # so many to one thing are followed
MOST_WAYS = 24                          # so many ways through the `if`s around them
MOST_BEFORE = 12                        # so many of the states on the way are kept as well
MOST_BACK = 400                         # so many slots are gone through to find where a text comes from
MOST_CALLS = 24                         # so many calls, one in another
MOST_USES = 4 * MOST_CHANGES            # so many calls of one function
MOST_READ = 16_000                      # so many expressions are read once more, all in all, because of what they change
_LAST = 1 << 60


class Regions:
    """Parts of a file that lie one in another: which of them hold a place, the smallest one first"""

    def __init__(self, rows: Iterable[Tuple[int, int, Any]]) -> None:
        self.rows = sorted(rows, key=lambda r: (r[0], -r[1]))
        self.begins, self.around = [r[0] for r in self.rows], []        # type: ignore[var-annotated]
        open_: List[int] = []
        for i, (begin, _, _) in enumerate(self.rows):
            while open_ and self.rows[open_[-1]][1] <= begin:
                open_.pop()
            self.around.append(open_[-1] if open_ else -1)
            open_.append(i)

    def at(self, place: int) -> List[Any]:
        return self.holding(place, place)

    def holding(self, begin: int, end: int) -> List[Any]:
        """Those in which all of this stands, and something else"""
        i, out = bisect.bisect_right(self.begins, begin) - 1, []
        while i >= 0:
            if self.rows[i][1] >= end and self.rows[i][:2] != (begin, end):
                out.append(self.rows[i][2])
            i = self.around[i]
        return out


def without(row: List[int], begin: Any, end: Any = ...) -> List[int]:
    """The list without one item, or without a part"""
    gone = set(range(len(row))[begin if isinstance(begin, slice) else slice(begin, end)] if end is not ... or isinstance(begin, slice) else [range(len(row))[begin]])
    return [one for i, one in enumerate(row) if i not in gone]


# where a function is called, in which reading of what stands around that, for which row of arguments, and what these rows are made of
Call = Tuple[Any, Any, int, Any]
Place = Tuple[int, int, int]            # its end, its begin (less than 0), and the row: what is done earlier is less
Row = Tuple[Tuple[Place, ...], Tuple[Tuple[int, int], ...], Step, Optional[int], bool]      # when, in which parts of `if`s, what, the slot of what it gives, and
                                                                                            # is it given a value, whatever it was before?


class Log:
    """What is done to one thing"""

    def __init__(self) -> None:
        self.done: Dict[Any, Step] = {}                             # (where, the reading of the function it is in) -> what
        self.gives: Dict[Any, int] = {}
        self.given: Set[Any] = set()                                # those that give it a value, whatever it was
        self.begin = 0                                              # the slot of what was there before
        self.fed: Set[int] = set()                                  # who else has been told of what came out
        self.put: Set[int] = set()                                  # the items that these put behind a list, the values they put into a field
        self.instead: Dict[Any, Callable[[], Any]] = {}             # what to do when it cannot be followed
        self.plain = True                                           # nothing but what is put behind a list, or into a field: that is known already
        self.listed = False
        self.came = 0                                               # the slot of what came out
        self.state: Any = None
        self.times = 0
        self.stamp: Any = None                                      # what was known when its order was asked for
        self.rows: Optional[List[Row]] = None
        self.unplaced = False                                       # something is done to it, and nobody can say where
        self.told: Dict[int, int] = {}                              # slot -> how many of the changes it was told of
        self.many = 0                                               # how often something was put into `done`

    def add(self, where: Any, step: "Step") -> None:
        self.many += self.done.get(where) is not step
        self.done[where] = step


class At:
    """An expression that does something once for each item, one of these times: names.forEach(all.push.bind(all))"""
    __slots__ = ("node", "turn")

    def __init__(self, node: Any, turn: int) -> None:
        self.node, self.turn = node, turn

    def __getattr__(self, name: str) -> Any:
        return getattr(self.node, name)

    def __eq__(self, other: Any) -> bool:
        return isinstance(other, At) and self.node is other.node and self.turn == other.turn

    def __hash__(self) -> int:
        return hash((id(self.node), self.turn))


class Use:
    """One call of a function"""

    def __init__(self, args: Sequence[Optional[int]], whole: bool = False, so_far: Optional[int] = None) -> None:
        self.args, self.so_far = args, so_far                       # (so_far: which of them is what the call before this one gave)
        self.outs: Dict[int, None] = {}                             # the slots of what it gives
        self.whole = whole                                          # was it given what the function gives in all of its calls together?
        self.reading: Any = None                                    # the one that does what it changes
        self.got: Optional[int] = None


class Way:
    """The way from an expression up through the calls that lead to it. For a thing: from the place where it was made"""

    def __init__(self, node: Any = None) -> None:
        self.node = node                                            # how far it came: the expression, or the last of these calls
        self.places: List[Place] = []                               # in the function that it stands in, in the one that calls that, ...
        self.sides: List[Tuple[int, int]] = []
        self.root: Optional[int] = None                             # which of the functions around the thing it came to
        self.loops: Set[Any] = set()                                # the loops around it there
        self.lost = False                                           # nobody can say how often it is done
        self.gone = False                                           # it does not count: there is a better reading
        self.whole: Sequence[int] = ()                              # it stands for several calls of this function
        self.within: Dict[Any, int] = {}                            # (of a thing) the functions around it
        self.around: List[Set[Any]] = []                            # and the loops around it in each of them
        self.beside: List[Set[Tuple[int, int]]] = []                # and the parts of `if`s
        self.known: Dict[Any, Any] = {}


class InPlace:
    """The part of a sweep that follows it. `s` are the slots, `at_last` is what to do when nobody knows more."""

    s: Any
    at_last: List[Callable[[], Any]]
    reading: Any
    small: Dict[int, Any]
    names: Dict[Any, int]

    def no_changes(self) -> None:
        self.logs: Dict[Any, Log] = {}
        self.stages: List[Tuple[int, int, Any]] = []                # what it was, what it is then, and the statement that did it
        self.text_changes: Dict[Any, Tuple[Optional[int], Step, Optional[Callable[[], Any]]]] = {}
        self.same: Dict[int, int] = {}                              # a name after a change -> the same name before it
        self.uses: Dict[int, Dict[Call, Use]] = {}                  # function -> the calls of it
        self.turns: Dict[int, Dict[Any, Any]] = {}                  # and where it is called for one row of arguments after the other
        self.uncounted: Set[int] = set()                            # the functions that are called in a way that nobody can count
        self.gets: Dict[Any, Dict[int, None]] = {}                  # (function, one of these calls) -> the slots of what it gives
        self.numbers: Dict[Any, List[int]] = {}                     # (a function as it is written, the reading that this is in) -> its numbers
        self.node_of: Dict[int, Any] = {}                           # number -> that function
        self.written_in: Dict[int, Any] = {}                        # number -> the reading of what stands around it
        self.functions_at: Optional[Regions] = None
        self.called_in: Dict[Any, Set[Any]] = {}                    # where a function is -> where those are that its calls stand in
        self.new_calls: List[Tuple[int, Any]] = []
        self.circles: Tuple[int, Set[Any]] = 0, set()
        self.seen_of_them = 0                                      # how many functions there were when it was last asked who calls whom
        self.sides_at: Optional[Regions] = None
        self.sided: List[Tuple[int, Any]] = []                      # (how many ways it has, less than 0: or none of them; the `if`)
        self.loops_at: Optional[Regions] = None
        self.repeats: Set[Any] = set()                              # the functions that are given to something that may call them again and again
        self.text_times = 0
        self.sure: Dict[int, int] = {}                              # an `if` -> how many ways it has; less than 0: or none of them
        self.groups: Dict[Any, int] = {}
        self.change_nodes: Dict[Any, None] = {}                     # what changes something in place, makes such a thing, or calls a function that does
        self.change_places: List[Tuple[int, int]] = []
        self.never_holds: Set[Tuple[int, Any]] = set()              # (function, expression): it is not in what is read again of it
        self.inside_of: Dict[Any, Tuple[int, int]] = {}             # function -> how many of these places it has been told of, and how many are in it
        self.at_places: Dict[Step, Tuple[Sequence[int], Callable[[Dict[int, int]], Step]]] = {}                             # its numbers, and the same step at places that somebody chose
        self.root_of: Dict[Any, Any] = {}                           # a list that came out of changes -> the one that was changed
        self.fell_back: Set[Any] = set()
        self.changed_by: Dict[int, Dict[Any, None]] = {}            # a slot -> what changes the text, the list or the field in it
        self.changes_seen = 0                                       # how many there are in it
        self.calls_seen = 0                                         # how often something new was learned of who calls what
        self.read_for_change = 0
        self.value_read: Dict[Any, Any] = {}                        # (function, one of these calls) -> the reading that says what it gives
        self.name_at: Dict[int, Tuple[Any, Any]] = {}               # the slot of a name in a reading -> the name, and the reading
        self.names_at: Dict[int, Any] = {}                          # and outside of any
        self.at_once: Dict[Any, Dict[Any, None]] = {}               # (where, the reading) -> the things that it is done to: to one of them
        self.copied_from: Set[Atom] = set()
        self.instances: Dict[Any, Dict[Any, None]] = {}             # a class -> where objects of it are made
        self.parents: Dict[Any, Dict[Any, None]] = {}                    # and the classes that it has something from

    # -- where, and in which order --------------------------------------------------------------------------------------------

    def place(self, node: Any) -> Tuple[int, int]:
        raise NotImplementedError

    def sides(self) -> Iterable[Tuple[Sequence[Sequence[Any]], bool, Any]]:
        """Every place of the file where one of several things is done: these, and is one of them done for certain?"""
        raise NotImplementedError

    def loops(self) -> Iterable[Any]:
        """Every loop, and every function that a call gives one item of a list after the other"""
        raise NotImplementedError

    def goes_on(self, loop: Any) -> Tuple[int, int]:
        """The part of a loop that is done again and again: not the list that it goes through"""
        return self.place(loop)

    def region(self, function: Any) -> Tuple[int, int]:
        """The part of a function that is done whenever it is called"""
        return self.place(function)

    def loops_(self) -> Regions:
        if self.loops_at is None:
            functions = {node for node, _ in self.numbers}
            loops = list(self.loops())
            self.repeats = {one for one in loops if one in functions}
            self.loops_at = Regions((*self.goes_on(one), self.goes_on(one)) for one in loops if one not in functions)
        return self.loops_at

    def functions_(self) -> Regions:
        if self.functions_at is None:
            self.functions_at = Regions((*self.region(node), node) for node in {node: None for node, _ in self.numbers})
        return self.functions_at

    def sides_(self) -> Regions:
        if self.sides_at is None:
            sided = []
            for i, (parts, sure, node) in enumerate(self.sides()):
                self.sided.append((len(parts) if sure else -len(parts), node))
                sided += [(*self.place(one), (self.place(one)[0], i, which)) for which, part in enumerate(parts) for one in part]
            self.sides_at = Regions(sided)
        return self.sides_at

    def sides_of(self, begin: int, span: Tuple[int, int], reading: Any) -> Set[Tuple[int, int]]:
        """In which parts of `if`s this place stands, within its function, and as far as nobody knows which way is taken"""
        out = set()
        for start, i, which in self.sides_().at(begin):
            many, node = self.sided[i]
            if start >= span[0] and not (reading is not None and len(reading.took.get(node, ())) == 1):
                group = self.group(("if", i, reading))
                self.sure[group] = many
                out.add((group, which))
        return out

    def group(self, key: Any) -> int:
        return self.groups.setdefault(key, len(self.groups))

    def numbered(self, node: Any, *numbers: int) -> None:
        """A function as it is written: these are its numbers in this reading of what stands around it"""
        self.numbers.setdefault((node, self.reading), []).extend(numbers)
        self.calls_seen += 1
        self.node_of.update(dict.fromkeys(numbers, node))
        self.written_in.update(dict.fromkeys(numbers, self.reading))

    def made_here(self, node: Any) -> None:
        """What is made from now on is made for this expression"""
        self.s.made_for(node, self.reading)

    # -- who calls a function -------------------------------------------------------------------------------------------------

    def used(self, function: int, node: Any, args: Sequence[Optional[int]], out: Optional[int], turn: int = 0) -> Optional[Call]:
        """The function is called here"""
        calls = self.uses.setdefault(function, {})
        call = node, self.reading, turn, None
        if node is None or call not in calls and len(calls) >= MOST_USES:
            if function not in self.uncounted:
                self.uncounted.add(function)
                self.calls_seen += 1
            return None
        if call not in calls:
            calls[call] = Use(args)
            self.calls_seen += 1
            self.new_calls.append((function, node))
        use = calls[call]
        for old, new in zip(use.args, args) if use.args is not args else ():            # (f(...a), and a can be two lists)
            self.s.flow(new, old)
        if out is not None and out not in use.outs:
            use.outs[out] = None
            self.s.flow(use.got, out)
        return call

    def as_a_whole(self, function: int, call: Call) -> None:
        """This call is not one that the function is read for"""
        use = self.uses[function][call]
        self.calls_seen += not use.whole
        use.whole = True

    def goes_along(self, function: int, node: Any, which: Any, rows: Callable[[], Optional[Sequence[Sequence[Optional[int]]]]], so_far: Optional[int] = None) -> None:
        """The function is called here for each of these rows of arguments, one after the other. rows: gives None when nobody can say in
        which order, or how many there are. which: what they are made of. so_far: which argument is what it gave for the row before"""
        if node is None:
            self.used(function, None, (), None)
        elif (node, self.reading, which) not in self.turns.setdefault(function, {}):
            self.turns[function][node, self.reading, which] = rows, so_far
            self.s.gone_over.update([a[1] for a in which if a[0] == "l"])
            self.calls_seen += 1
            self.new_calls.append((function, node))

    def in_turn(self, lists: Sequence[Atom], how: Callable[..., Sequence[Optional[int]]], backwards: bool = False, begin: int = 0)             -> Callable[[], Optional[List[Sequence[Optional[int]]]]]:
        """The rows of arguments that `how` makes of a number and the items of these lists, or the letters of these texts"""
        made: Dict[Any, Sequence[Optional[int]]] = {}

        def rows() -> Optional[List[Sequence[Optional[int]]]]:
            if any(a[0] == "l" and (a[1] in self.s.loose or a[1] in self.s.stirred) for a in lists):
                return None
            given = list(zip(*(self.s.lists[a[1]] if a[0] == "l" else self.letters(a[1]) for a in lists)))              # type: ignore[attr-defined]
            given = (given[::-1] if backwards else given)[begin:]
            for i, items in enumerate(given if len(given) <= MOST_CHANGES else ()):
                if (i, items) not in made:
                    made[i, items] = how(i, *items)
            return [made[i, items] for i, items in enumerate(given)] if len(given) <= MOST_CHANGES else None
        return rows

    def all_uses(self, number: int) -> Optional[Dict[Call, Use]]:
        """Every call of a function; None: nobody can say how many there are"""
        if number in self.uncounted:
            return None
        calls = self.uses.setdefault(number, {})
        became = self.s.became
        for (node, reading, which), (rows, so_far) in self.turns.get(number, {}).items():
            if any(a in became for a in which):                     # (the list as it is after its changes is told of as well)
                continue
            given = rows()
            if given is None:
                return None
            for i, args in enumerate(given):
                if (node, reading, i, which) not in calls:
                    calls[node, reading, i, which] = Use(args, True, so_far if i else None)
        return {call: use for call, use in calls.items() if not any(a in became for a in call[3] or ())}

    def climb(self, node: Any, reading: Any, home: Optional[Way]) -> Way:
        """The way from an expression up to a function that stands around the thing as well. home: where that was made; None: this is it"""
        way = Way(node)
        begin, end = node if isinstance(node, tuple) else self.place(node)
        turn = node.turn if isinstance(node, At) else 0
        for _ in range(MOST_CALLS):
            self.s.steps += 4
            if reading is not None and reading.gone:
                way.gone = True
                return way
            inside, step = (begin, end), None
            for fn in [*self.functions_().holding(begin, end), None]:
                own = reading is not None and (fn is None or fn is reading.function or not reading.holds_all(self.region(fn)))
                here = (reading.function, reading) if own else (fn, reading)
                span = reading.span if own else self.region(fn) if fn is not None else (0, _LAST)
                loops = {one for one in self.loops_().holding(*inside) if span[0] <= one[0] and one[1] <= span[1]}
                place, sides = (end, -begin, turn), self.sides_of(begin, span, reading)
                if home is None:
                    way.within[here] = len(way.places)
                    way.places.append(place)
                    way.around.append(loops)
                    way.beside.append(sides)
                    way.lost = own and reading.shared               # (for whom it was read is not known, only that they are several)
                elif here in home.within:
                    way.root, way.loops = home.within[here], loops
                    way.places.append(place)
                    way.sides += sides - home.beside[way.root]
                    return way
                else:
                    way.lost = way.lost or bool(loops)
                    if own and (not reading.loud or (reading.function, reading.written_in) in home.within):
                        way.gone = True                             # (what was there before is not changed by a reading that only asks for a value;
                        return way                                  # and where the function is taken as a whole, it has this thing for all of its calls)
                if here == (None, None) or own and reading.calls is None:                           # (as far as it goes)
                    if home is not None:
                        way.places.append(place)
                        way.sides += sides
                    return way
                numbers = reading.numbers if own else self.numbers.get(here, ())
                calls = list(reading.calls) if own else self.calls_of(numbers, home, way.node)
                if calls is None and home is not None:
                    way.lost = True
                    return way
                if not calls and home is None and any(self.all_uses(one) for one in numbers):
                    way.gone = True                                 # (each of its calls has one of its own)
                    return way
                if calls is None or len(calls) > 1 or not calls and home is not None and any(self.all_uses(one) for one in numbers):
                    way.whole = numbers
                    return way
                if calls:
                    if home is not None:
                        way.places.append(place)
                        way.sides += sides
                    step = calls[0]
                    break
                if fn in self.repeats and home is not None:         # (nobody knows who has it, but it can be called again and again)
                    way.lost = True
                    return way
                group = self.group(("maybe", here))                 # (nobody can be seen to call it: done or not)
                self.sure[group] = -1
                way.sides.append((group, 0))
                inside = self.place(fn)
            if step is None:
                break
            number, (node, reading, turn, which) = step
            way.node = node
            way.sides.append((self.group(("which", node, reading)), self.group((number, which))))
            begin, end = self.place(node)
        way.lost = True
        return way

    def calls_of(self, numbers: Sequence[int], home: Optional[Way], node: Any) -> Optional[List[Tuple[int, Call]]]:
        """The calls of a function that count: not those that stand in a function that is read for each of its own calls. For a thing
        itself: the calls that were given the one that this expression makes for all of them. None: nobody can say"""
        key = tuple(numbers)
        if home is not None and key in home.known:
            return home.known[key]                                  # type: ignore[no-any-return]
        out: List[Tuple[int, Call]] = []
        if home is not None and key and key[0] in self.node_of and self.region(self.node_of[key[0]]) in self.in_circles():
            out = [(key[0], (None, None, 0, None))] * 2             # (it calls itself: as often as that is seen when it is read)
            home.known[key] = out
            return out
        for number in numbers:
            calls = self.all_uses(number)
            if calls is None:
                return None
            for call, use in calls.items():
                if home is None:
                    if not self.value_read[number, call].holds(node) if (number, call) in self.value_read else use.whole:
                        out.append((number, call))
                    continue
                way = self.climb(call[0], call[1], home)
                if not way.gone and not (way.whole and self.is_settled(way.whole, way.node, home)):
                    out += [(number, call)] * (2 if way.whole else 1)
        if home is not None:
            home.known[key] = out
        return out

    def is_settled(self, numbers: Sequence[int], node: Any, home: Way) -> bool:
        """Has each of the calls of this function a reading of its own that holds the expression?"""
        key = ("settled", tuple(numbers), node)
        if key not in home.known:
            home.known[key] = True                                  # (while it is asked)
            home.known[key] = all(self.has_its_own(number, call, use, node, home) for number in numbers for call, use in (self.all_uses(number) or {(): None}).items())
        return home.known[key]                                      # type: ignore[no-any-return]

    def has_its_own(self, number: int, call: Any, use: Optional[Use], node: Any, home: Way) -> bool:
        if use is None:
            return self.all_uses(number) is not None                # (nobody calls it)
        way = self.climb(call[0], call[1], home)
        return way.gone or (self.is_settled(way.whole, way.node, home) if way.whole else use.reading is not None and use.reading.holds(node))

    def stands_in(self, node: Any) -> Optional[Tuple[int, int]]:
        """Where the function is in which this stands"""
        around = self.functions_().holding(*self.place(node))
        return self.region(around[0]) if around else None

    def in_circles(self) -> Set[Any]:
        """The functions that call themselves, by whatever way, and those between two of them. Of each the place in the file: PHP's
        function f(&$x) is there twice, once for what it gives and once for what it changes, and one of them calls the other"""
        if self.circles[0] and not self.new_calls and len(self.numbers) == self.seen_of_them:
            return self.circles[1]                                  # (nothing new since: it is asked for each step up)
        self.seen_of_them = len(self.numbers)
        many = sum(map(len, self.called_in.values()))
        for number, node in self.new_calls:
            if number in self.node_of:
                self.called_in.setdefault(self.region(self.node_of[number]), set()).add(self.stands_in(node))
        del self.new_calls[:]
        for one in {node: None for node, _ in self.numbers}:
            if self.region(one) not in self.called_in:              # (nobody is seen to call it: it is taken for a part of the one around it)
                self.called_in[self.region(one)] = {self.stands_in(one)}
        now = sum(map(len, self.called_in.values()))
        if now != many or not self.circles[0]:
            ahead = {one: set(those) - {None} for one, those in self.called_in.items()}
            behind: Dict[Any, Set[Any]] = {one: set() for one in ahead}
            for one, those in ahead.items():
                for other in those:
                    behind.setdefault(other, set()).add(one)
            todo = [one for one in behind if not behind[one] or not ahead.get(one)]
            left = set(behind)
            while todo:
                one = todo.pop()
                if one in left:
                    left.discard(one)
                    for other in ahead.get(one, ()):
                        behind[other].discard(one)
                        if not behind[other]:
                            todo.append(other)
                    for other in behind[one]:
                        ahead[other].discard(one)
                        if not ahead[other]:
                            todo.append(other)
            self.circles = now, left
        return self.circles[1]

    def read_uses(self, numbers: Sequence[int], node: Any, home: Way, busy: Tuple[Any, ...] = ()) -> Optional[bool]:
        """Read a function, and this expression in it, once for each of its calls. None: that cannot be done. Is there something new?"""
        key = tuple(numbers)
        if key in busy:
            return False
        asked, seen = ("read", key, node), self.calls_seen          # (many ways can lead here: the functions of a parser all call each other)
        if home.known.get(asked, (-1, None))[0] == seen:
            return home.known[asked][1]                             # type: ignore[no-any-return]
        self.s.in_time()
        got = self.read_each_use(numbers, node, home, (*busy, key))
        if seen == self.calls_seen:                                 # (nothing new since: the same answer)
            home.known[asked] = seen, got
        return got

    def read_each_use(self, numbers: Sequence[int], node: Any, home: Way, busy: Tuple[Any, ...]) -> Optional[bool]:
        new = False
        self.note(node)
        for number in numbers:
            calls = self.all_uses(number)
            if calls is None:
                return None
            for call, use in list(calls.items()):
                way = self.climb(call[0], call[1], home)
                if way.gone:
                    continue
                if way.lost:
                    return None
                if way.whole:                                       # (first the function that this call stands in)
                    got = self.read_uses(way.whole, way.node, home, busy)
                    if got is None:
                        return None
                    new = new or got
                elif use.reading is None or not use.reading.holds(node):
                    if (number, node) in self.never_holds or not self.read_use(number, call, use):
                        return None
                    if not use.reading.holds(node):
                        self.never_holds.add((number, node))
                        return None
                    new = True
        return new

    def read_use(self, number: int, call: Call, use: Use) -> bool:
        how = self.small.get(number)
        if how is None or self.read_for_change > MOST_READ:
            return False
        self.read_for_change += how[0]
        if use.so_far is not None:
            last = self.uses[number].get((call[0], call[1], call[2] - 1, call[3]))
            if last is None or last.got is None:
                return False
            use.args = [last.got if i == use.so_far else at for i, at in enumerate(use.args)]
        if use.reading is not None:
            use.reading.gone = True
        use.got, use.reading = self.read_for(number, use.args, call)
        if use.reading is None:
            return False
        self.calls_seen += 1
        self.s.facts += 1
        for out in (*use.outs, *self.gets.get((number, call), ())):
            self.s.flow(use.got, out)
        return True

    def read_for(self, function: int, args: Sequence[Optional[int]], call: Call) -> Tuple[Optional[int], Any]:
        raise NotImplementedError

    def changes_in(self, function: Any) -> int:
        """How many of the expressions in it are read again with it because of what they change, or because they make what is changed"""
        if function is None:
            return 0
        begin, end = self.region(function)
        told, many = self.inside_of.get(function, (0, 0))
        if told < len(self.change_places):
            many += sum(begin <= a and b <= end for a, b in self.change_places[told:])
            self.inside_of[function] = len(self.change_places), many
        return many

    # -- where a thing was made -----------------------------------------------------------------------------------------------

    def declared_in(self, name: Any) -> Any:
        """The function that has this name for itself; None: the whole file knows it"""
        return None

    def maker(self, what: Any) -> Tuple[Any, Any]:
        """The expression that made this list, or the thing whose field this slot is, and the reading"""
        kind, at = what
        if kind == "l":
            return self.s.makers[at]                                # type: ignore[no-any-return]
        if kind == "text":
            return self.s.maker_of(at)                              # type: ignore[no-any-return]
        return self.s.objects[self.s.field_of[at]].maker if at in self.s.field_of else (None, None)

    def home_of(self, what: Any) -> Way:
        """The way from the place where a thing was made"""
        kind, at = what
        name, reading = None, None
        if kind != "l" and at not in self.name_at and len(self.names_at) != len(self.names):
            self.names_at = {slot: name for name, slot in self.names.items()}
        if kind != "l" and (at in self.name_at or at in self.names_at):
            name, reading = self.name_at.get(at) or (self.names_at[at], None)
            node = self.declared_in(name)
        else:
            node, reading = self.maker(what)
            if node is not None:
                return self.climb(node, reading, None)
        if node is None and reading is not None:
            node = reading.function
            if node is None:
                return self.climb((reading.span[0], reading.span[0]), reading, None)
        begin = self.region(node)[0] + 1 if node is not None else -1                               # (before all that stands in the file)
        return self.climb((begin, begin), reading, None)

    def exactly(self, log: Log, what: Any) -> Union[None, bool, List[Row]]:
        """All that is done to a thing, one after the other. None: nobody can say; False: not yet, first something had to be read again"""
        s = self.s
        stamp = (log.many, self.calls_seen, s.other_ways, log.unplaced, sum([len(self.at_once.get(one, ())) for one in log.done]),
                 len(s.flows[what[1]]) if what[0] == "text" else 0)
        if log.stamp == stamp:
            return log.rows
        home = self.home_of(what)
        found: Dict[Any, Tuple[Way, Row]] = {}
        lost, new = log.unplaced or home.lost or len(log.done) > 4 * MOST_CHANGES or self.is_shared(what), False
        for (node, reading), step in list(log.done.items()) if not home.gone else ():
            if lost:
                break
            way = self.climb(node, reading, home)
            if way.gone:
                continue
            escaped = way.root is None and not way.whole and not way.lost and home.whole
            if way.whole or escaped:                                # (what makes the thing is called more than once, or what changes it)
                got = self.read_uses(home.whole, home.node, home) if escaped else self.read_uses(way.whole, way.node, home)
                lost, new = got is None, new or bool(got)
                continue
            lost = way.lost or way.root is not None and any(home.around[:way.root])                 # (made in a loop, and changed outside of it)
            when = (*(home.places[:way.root:-1] if way.root is not None else [(_LAST, 0, 0)]), *way.places[::-1])
            things = self.at_once.get((node, reading), ())
            if len(things) > 1 and what in things:                  # (its name can stand for another one)
                group = self.group(("one of", node, reading))
                self.sure[group] = len(things)
                way.sides.append((group, list(things).index(what)))
            found.setdefault((node, when, tuple(way.sides)), (way, (when, tuple(way.sides), step, log.gives.get((node, reading)), (node, reading) in log.given)))
        if new and not lost:
            return False
        rows = sorted((row for _, row in found.values()), key=lambda r: r[0])
        loops = {frozenset(way.loops ^ home.around[way.root]) if way.root is not None else frozenset() for way, _ in found.values()}
        if len(rows) > MOST_CHANGES or len(loops) > 1 or any(loops) and not (rows[0][4] and not self.asked_for(rows[0])):
            lost = True                                             # (but for (...) { x.a = ""; x.a += "b" } is the same each time)
        parts: Dict[int, Set[int]] = {}
        for row in rows:
            for group, which in row[1]:
                parts.setdefault(group, set()).add(which)
        for key, group in list(self.groups.items()) if rows else ():
            if key[0] == "which" and group in parts:                # (one of two functions, or the items of one of two lists: one of them for certain)
                self.sure[group] = len(parts[group])
        log.stamp, log.rows = stamp, None if lost else rows
        return log.rows

    def is_shared(self, what: Any) -> bool:
        """Is it kept in a field that stands for those of several objects?"""
        kind, at = what
        if kind == "l":                                             # names = [];  in a class: every object has one of its own
            return what in self.copied_from
        slots = () if not self.instances else (at,) if kind == "at" else self.s.flows[at]
        return any(self.stands_for_many(one) for one in slots)

    def stands_for_many(self, slot: int) -> bool:
        owner = self.s.field_of.get(slot)
        return owner is not None and self.are_many((owner,))

    def one_more(self, kind: Any, node: Any) -> None:
        """An object of this class is made here"""
        there = self.instances.setdefault(kind, {})
        if (node, self.reading) not in there:
            there[node, self.reading] = None
            self.calls_seen += 1

    def are_many(self, kinds: Iterable[Any]) -> bool:
        """Is there more than one object of these classes?"""
        wanted, ways = set(kinds), []
        for kind, there in self.instances.items():
            todo, met = [kind], {kind}
            while todo:
                more = self.parents.get(todo.pop(), {}).keys() - met
                met |= more
                todo += more
            for node, reading in there if not met.isdisjoint(wanted) else ():
                way = self.climb(node, reading, None) if node is not None else Way()
                if node is None or way.lost or way.whole or any(way.around):
                    return True
                ways += [] if way.gone else [way]
        return len(ways) > 1

    def asked_for(self, row: Row) -> bool:
        """Does it stand behind an `if`?"""
        return any(self.sure.get(group, 1) != 1 for group, _ in row[1])

    def or_else(self, slot: int, then: Callable[[], Any]) -> None:
        """When all changes have been followed, and this slot has still been given nothing"""
        left, then = [2], self.s.within(then)                       # type: ignore[attr-defined]

        def look() -> None:
            left[0] -= 1
            if left[0] == 1 and self.s.nothing(slot):
                self.s.facts += 1                                   # (once more)
            elif left[0] == 0 and self.s.nothing(slot):
                then()
        self.at_last.append(look)                                   # type: ignore[attr-defined]

    def follow(self, log: Log, rows: List[Row], begin: int, tell: Callable[[Atom], Any]) -> None:
        """Do it all once more, one after the other, on every way through the `if`s: what is not decided is done, and is left out"""
        s = self.s
        parts: Dict[int, Dict[int, None]] = {}
        last: Dict[int, int] = {}
        for i, row in enumerate(rows):
            for group, which in row[1]:
                parts.setdefault(group, {})[which] = None
                last[group] = i
        others = {(group, which): [one for one in there if one != which] + ([-1] if self.sure[group] != len(there) else []) for group, there in parts.items() for which in there}
        states: Dict[Tuple[Any, Tuple[int, ...]], int] = {(frozenset(), ()): begin}                 # (what is decided, who has what came out) -> the slot
        told = {begin}
        s.wait(begin, tell)
        most = max([len(s.lists[a[1]]) for a in s.held[begin] if a[0] == "l"] or [0])
        for i, (_, sides, step, gives, _) in enumerate(rows):
            now: Dict[Tuple[Any, Tuple[int, ...]], Dict[int, None]] = {}
            for (decided, given), at in states.items():
                known = dict(decided)
                if any(known.setdefault(group, which) != which for group, which in sides):
                    now.setdefault((decided, given), {})[at] = None
                    continue
                having = given if gives is None else (*given, gives)
                ways = self.step_everywhere(step, most + i + 1)
                for n, its in enumerate(ways):
                    out = s.slot()
                    its(at, out)
                    for one in having:                              # (a.reverse() is a, as it is then, and with all that is done later)
                        s.flow(out, one)
                    now.setdefault((frozenset(known.items() if len(ways) == 1 else (*known.items(), (-1 - i, n))), having), {})[out] = None
                    if len(rows) - i <= MOST_BEFORE:
                        told.add(out)
                        s.wait(out, tell)
                left = decided
                for group, which in dict(sides).items():
                    if (group, which) not in decided:
                        for other in others[group, which]:
                            now.setdefault((left | {(group, other)}, given), {})[at] = None
                        left |= {(group, which)}
            states = self.fewer(now, {group for group in last if last[group] > i})
        for at in states.values():
            if at not in told:
                told.add(at)
                s.wait(at, tell)

    def fewer(self, states: Dict[Tuple[Any, Tuple[int, ...]], Dict[int, None]], needed: Set[int]) -> Dict[Tuple[Any, Tuple[int, ...]], int]:
        """One slot for each. Where there are too many, what was decided is forgotten: first what nothing depends on any more, then all of it"""
        for forget in (needed, set()) if len(states) > MOST_WAYS else ():
            fewer: Dict[Tuple[Any, Tuple[int, ...]], Dict[int, None]] = {}
            for (decided, given), slots in states.items():
                fewer.setdefault((frozenset(one for one in decided if one[0] in forget), given), {}).update(slots)
            states = fewer
            if len(states) <= MOST_WAYS:
                break
        if len(states) > MOST_WAYS:
            states = {(frozenset(), tuple(dict.fromkeys(one for _, given in states for one in given))): {at: None for slots in states.values() for at in slots}}
        out = {}
        for key, slots in states.items():
            out[key] = next(iter(slots)) if len(slots) == 1 else self.s.slot()
            for at in slots if len(slots) > 1 else ():
                self.s.flow(at, out[key])
        return out

    def can_follow(self, log: Log, state: Any) -> bool:
        if log.plain or not log.done or log.state == state or log.times > 8:
            return False
        log.state = state
        log.times += 1
        return True

    # -- a list -----------------------------------------------------------------------------------------------------------------

    def changed(self, a: Atom, node: Any, step: Step, plain: bool = False, put: Iterable[int] = (), instead: Optional[Callable[[], Any]] = None,
                gives: Optional[int] = None) -> bool:
        """One more thing that is done to this list. True: the list came out of such changes, and nothing is done to it a second time.
        gives: the slot of what it gives, when that is the list itself"""
        if a in self.s.finals:
            root = self.root_of.get(a)
            if root is not None and node is not None and (node, self.reading) not in self.logs[root].done:
                self.changed(root, node, step, plain, put, instead, gives)
            return True
        if self.stays(a[1], 0):
            return node is not None
        log = self.logs.setdefault(a, Log())
        if node is None:
            log.unplaced, log.plain = True, False
            if not log.listed:
                log.listed = True
                self.at_last.append(lambda: self.done_to(a))
            return False
        log.put.update(put)
        log.plain = log.plain and plain
        log.add((node, self.reading), step)
        self.at_once.setdefault((node, self.reading), {})[a] = None
        if gives is not None:
            log.gives[node, self.reading] = gives
        if instead is not None:
            log.instead[node, self.reading] = self.s.within(instead)
        self.note(node, a)
        if not log.listed:
            log.listed = True
            self.at_last.append(lambda: self.done_to(a))
        return False

    def cannot(self, log: Log) -> None:
        while log.instead:
            log.instead.pop(next(iter(log.instead)))()

    def stays(self, number: int, which: int) -> bool:
        """Was this list, or slot, there before something is only worked out once more?"""
        return self.reading is not None and self.reading.quiet is not None and number < self.reading.quiet[which]       # type: ignore[no-any-return]

    def note(self, node: Any, what: Any = None) -> None:
        """This changes something; and that is made by an expression that is read once more as well"""
        for one in (node, self.maker(what)[0] if what is not None else None):
            one = one.node if isinstance(one, At) else one
            if one is not None and not isinstance(one, tuple) and one not in self.change_nodes:
                self.change_nodes[one] = None
                self.change_places.append(self.place(one))

    def done_to(self, a: Atom) -> None:
        s, log = self.s, self.logs[a]
        if log.plain and all(any(b[0] in "snl" and b[1] is not None for b in s.held[one]) for one in s.lists[a[1]]):
            log.plain = False                                       # (all of it is known)
        if log.plain:
            return
        rows = None if a[1] in s.loose else self.exactly(log, a)
        if rows is None:
            self.cannot(log)
            s.stir(a, None)                                         # (what is made of it is made in a way that is not followed)
        if not rows:
            return
        base = [one for one in s.lists[a[1]] if one not in log.put]
        if not self.can_follow(log, ([r[0] for r in rows], len(base))):
            return
        if not log.came:
            log.came = s.slot()
            s.became[a] = log.came
            s.other_ways += a[1] in s.gone_over
            for at in list(s.where.get(a, ())):
                s.flow(log.came, at)

        def tell(b: Atom) -> None:
            if b[0] == "l":
                s.finals.add(b)
                self.root_of.setdefault(b, a)
                s.learn(log.came, b)
        self.follow(log, rows, s.slot(s.list_of(base)), tell)       # type: ignore[arg-type]

    def row_step(self, how: Callable[[List[List[int]], List[Any]], Optional[List[int]]], numbers: Sequence[int] = (), lists: Sequence[int] = ()) -> Step:
        """What `how` makes of the items (and of those of other lists) and of the plain numbers"""
        def with_places(places: Dict[int, int]) -> Step:
            held = [n for n in numbers if n not in places]

            def step(at: int, out: int) -> None:
                def now(given: List[List[int]], loose: Any) -> None:
                    def tell(some: List[Any]) -> None:
                        rest = iter(some)
                        plain = [places[n] if n in places else next(rest) for n in numbers]
                        try:
                            row = how(given, plain)
                        except (TypeError, IndexError, ValueError):
                            return
                        if row is not None and len(row) <= 4096:
                            self.s.give_list(("step", *map(str, plain)), row, out)
                    if not loose:
                        self.constants(held, tell)                  # type: ignore[attr-defined]
                self.rows([at, *lists], now)                        # type: ignore[attr-defined]
            return step
        out_ = with_places({})
        if numbers:
            self.at_places[out_] = numbers, with_places
        return out_

    def step_everywhere(self, step: Step, most: int) -> List[Step]:
        """items[len(sys.argv)] = value: nobody knows the place, and so it is done once at each. `most`: so many there are"""
        numbers, at = self.at_places.get(step, ((), None))
        asked = [n for n in dict.fromkeys(numbers) if all(a[0] in "sn" and a[1] is None for a in self.s.held[n])]
        if at is None or not asked:
            return [step]
        some = range(min(most, MOST_WAYS if len(asked) == 1 else 8))
        return [at(dict(zip(asked, one))) for one in sorted(itertools.product(some, repeat=min(len(asked), 3)), key=sum)[:MOST_WAYS]]

    def item_step(self, key: int, step: Step) -> Step:
        """The same, done to one item of a list"""
        def one(given: List[List[int]], plain: List[Any]) -> Optional[List[int]]:
            items, i = given[0], plain[0]
            if not isinstance(i, int) or not -len(items) <= i < len(items):
                return None
            made = self.s.slot()
            step(items[i], made)
            return [made if n == i % len(items) else item for n, item in enumerate(items)]
        return self.row_step(one, [key])

    def set_step(self, key: int, value: int) -> Step:
        """items[key] = value"""
        def one(given: List[List[int]], plain: List[Any]) -> Optional[List[int]]:
            items, i = given[0], plain[0]
            if not isinstance(i, int) or not -len(items) <= i <= len(items):
                return None
            return items + [value] if i == len(items) else [value if n == i % len(items) else item for n, item in enumerate(items)]
        return self.row_step(one, [key])

    def list_step(self, name: str, args: List[int]) -> Optional[Step]:
        """What a method of a list of Python or JavaScript does to the list itself"""
        if name in ("push", "append", "unshift"):
            return self.row_step(lambda given, _: given[0] + args if name != "unshift" else args + given[0])
        if name == "extend":
            return self.row_step(lambda given, _: given[0] + given[1], (), args[:1])
        if name == "insert" and len(args) > 1:
            return self.row_step(lambda given, n: [*given[0][:n[0]], args[1], *given[0][n[0]:]], args[:1])
        if name == "pop":
            return self.row_step(lambda given, n: without(given[0], n[0] if n else -1), args[:1])
        if name == "splice" and args:
            def cut(given: List[List[int]], n: List[Any]) -> List[int]:
                row = given[0]
                begin = max(0, len(row) + n[0]) if n[0] < 0 else n[0]
                return row[:begin] + args[2:] + (row[begin + max(0, n[1]):] if len(n) > 1 else [])
            return self.row_step(cut, args[:2])
        if name == "fill" and args:
            return self.row_step(lambda given, n: [args[0] if i in range(len(given[0]))[slice(*n) if len(n) > 1 else slice(n[0] if n else 0, None)] else one
                                                   for i, one in enumerate(given[0])], args[1:3])
        if name == "remove" and args:
            return self.values_step(lambda row, plain: row[:row.index(plain[0])] + row[row.index(plain[0]) + 1:], args[:1])
        return {"shift": self.row_step(lambda given, _: given[0][1:]), "reverse": self.row_step(lambda given, _: given[0][::-1]),
                "clear": self.row_step(lambda given, _: [])}.get(name)

    def values_step(self, how: Callable[[List[Any], List[Any]], Optional[List[Any]]], args: Sequence[int] = ()) -> Step:
        """What `how` makes of the items themselves, when all of them are known"""
        def step(at: int, out: int) -> None:
            def tell(given: List[Any]) -> None:
                try:
                    self.say(how(given[0], given[1:]) if isinstance(given[0], list) else None, out)                 # type: ignore[attr-defined]
                except (TypeError, ValueError):
                    pass
            self.constants([at, *args], tell)                       # type: ignore[attr-defined]
        return step

    def text_step(self, how: Callable[[str, List[Any]], Any], args: Sequence[int]) -> Step:
        def step(at: int, out: int) -> None:
            def tell(given: List[Any]) -> None:
                try:
                    got = how(given[0], given[1:]) if isinstance(given[0], str) else None
                except (TypeError, IndexError, ValueError):
                    return
                if isinstance(got, str) and len(got) <= 4096:
                    self.s.learn(out, ("s", got))
                elif got is ...:                                    # (it is not worked out)
                    self.s.learn(out, ("s", None, "", ""))
            self.constants([at, *args], tell)                       # type: ignore[attr-defined]
        return step

    def with_stage(self, step: Step, node: Any) -> Step:
        def staged(at: int, out: int) -> None:
            step(at, out)
            self.stages.append((at, out, node))
        return staged

    def put_by(self, log: Log, at: int) -> None:
        """What stands in this slot is made of what these changes put there as well"""
        for one in (at, *self.s.flows[at]):
            if log.told.get(one, 0) < len(log.done):
                put = self.changed_by.setdefault(one, {})
                many = len(put)
                put.update((node, None) for node, _ in itertools.islice(log.done, log.told.get(one, 0), None))
                self.changes_seen += len(put) - many
                log.told[one] = len(log.done)

    # -- what stands under a key, or in a field --------------------------------------------------------------------------------

    def changed_at(self, at: Optional[int], node: Any, step: Optional[Step] = None, value: Optional[int] = None, instead: Optional[Callable[[], Any]] = None) -> None:
        """What this slot holds is changed; or it is only given a value"""
        if at is None or node is None or self.stays(at, 1):
            return
        log = self.logs.setdefault(("at", at), Log())
        if step is None:
            if value is None:
                return
            log.put.add(value)
            log.given.add((node, self.reading))
            log.add((node, self.reading), lambda _, out: self.s.flow(value, out))
        else:
            log.plain = False
            log.add((node, self.reading), self.with_stage(step, node))
            if instead is not None:
                log.instead[node, self.reading] = self.s.within(instead)
        if at in self.s.field_of:
            self.at_once.setdefault((node, self.reading), {})["at", at] = None
        self.note(node, ("at", at))
        if not log.plain and not log.listed:
            log.listed = True
            self.at_last.append(lambda: self.done_at(at))

    def begins(self, log: Log, found: Iterable[Atom]) -> None:
        """What was there before all of the changes: more of it can be known later"""
        log.begin = log.begin or self.s.slot()
        for a in found:
            self.s.learn(log.begin, a)

    def done_at(self, at: int) -> None:
        s, log = self.s, self.logs["at", at]
        known = {a for one in log.put for a in s.held[one]}
        self.begins(log, [a for a in s.held[at] if a not in known and not (log.came and a in s.held[log.came])])
        self.put_by(log, at)
        rows = self.exactly(log, ("at", at))
        if rows is None:
            self.cannot(log)
            s.unsure.update((at, *s.flows[at]))
        if not rows or not self.can_follow(log, [r[0] for r in rows]):                              # type: ignore[union-attr]
            return
        if not log.came:
            log.came = s.slot()
            s.flow(log.came, at)
        self.follow(log, rows, log.begin, lambda a: s.learn(log.came, a))                           # type: ignore[arg-type]

    def changed_in(self, owner: Optional[int], key: int, node: Any, step: Step) -> None:
        """owner[key] is changed"""
        def tell(a: Atom) -> None:
            if a[0] == "l":
                self.changed(a, node, self.item_step(key, step))
            elif a[0] in "oar":
                b = self.with_fields(a)                             # type: ignore[attr-defined]
                self.s.wait(key, lambda k: (self.has_from_others(b, str(k[1])), self.s.each_field(b, str(k[1]), lambda at: self.changed_at(at, node, step)))
                            if k[0] in "sn" and k[1] is not None else None)
        self.s.wait(owner, tell)

    def has_from_others(self, a: Atom, key: str) -> None:
        """b = {...a}; b.n += "x": what is changed there it has from another one"""
        if self.first(("from others", a, key)):                     # type: ignore[attr-defined]
            for one in self.s.spread.get(a[1], ()):
                self.s.wait(one, lambda b: (self.has_from_others(b, key), self.s.flow(self.s.field(b, key), self.s.field(a, key))) if b[0] == "o" and b != a else None)

    # -- a text that can be changed ----------------------------------------------------------------------------------------------

    def changed_text(self, owner: Optional[int], node: Any, step: Optional[Step], instead: Optional[Callable[[], Any]] = None) -> None:
        """step: None when nobody can say what is done, or when. `instead`: what to do when it cannot be followed"""
        if self.stays(owner or 0, 1):
            return
        if not self.text_changes:
            self.at_last.append(self.done_to_texts)
        self.text_changes[node, self.reading] = owner, self.with_stage(step, node) if step is not None else None, self.s.within(instead) if instead is not None else None
        self.note(node)

    def roots(self, at: Optional[int]) -> List[int]:
        """The slots where the text of this one was made"""
        out: List[int] = []
        todo, met = [at or 0], {at}
        while todo and len(met) < MOST_BACK:
            one = todo.pop()
            back = [b for b in self.s.back.get(one, ())] + ([self.same[one]] if one in self.same else [])
            if not back:
                out.append(one)
            for b in back:
                if b not in met:
                    met.add(b)
                    todo.append(b)
        return out if not todo else []

    def came_back(self, at: int, a: Atom) -> bool:
        """Is this text what came out of the changes to the one that stands here?"""
        if self.text_times:
            for root in self.roots(at):
                log = self.logs.get(("text", root))
                if log is not None and log.came and a in self.s.held[log.came]:
                    return True
        return False

    def done_to_texts(self) -> None:
        s = self.s
        self.text_times += 1
        if self.text_times > 24:
            return
        found: Dict[int, Log] = {}
        lost = []
        for (node, reading), (owner, step, instead) in list(self.text_changes.items()):
            roots = [one for one in self.roots(owner) if any(a[0] == "s" for a in s.held[one])]
            for root in roots if len(roots) <= 4 else ():
                log = found[root] = self.logs.setdefault(("text", root), Log())
                log.plain = False
                if step is None:
                    log.unplaced = True
                    continue
                log.add((node, reading), step)
                self.at_once.setdefault((node, reading), {})["text", root] = None
                self.note(node, ("text", root))
            if instead is not None and not 0 < len(roots) <= 4:
                lost.append((node, reading))
        for root, log in found.items():
            self.begins(log, [a for a in s.held[root] if a[0] == "s" and not (log.came and a in s.held[log.came])])
            self.put_by(log, root)
            rows = self.exactly(log, ("text", root))
            if rows is None:
                lost += log.done
                s.unsure.update((root, *s.flows[root]))
            elif rows and self.can_follow(log, [r[0] for r in rows]):                               # type: ignore[union-attr]
                if not log.came:
                    log.came = s.slot()
                    s.flow(log.came, root)
                    s.back[root].pop(log.came, None)
                    if not s.back[root]:
                        del s.back[root]
                self.follow(log, rows, log.begin, lambda a, log=log: s.learn(log.came, a) if a[0] == "s" else None)     # type: ignore[arg-type, misc]
        for one in list(self.same) if found else ():                # (a << "b" is a: with all that is done to it later)
            for root in self.roots(one):
                log = found.get(root) or Log()
                if log.came and one not in log.fed:
                    log.fed.add(one)
                    s.flow(log.came, one)
                    s.back.get(one, {}).pop(log.came, None)
        for key in lost:
            instead = self.text_changes[key][2]
            if instead is not None and key not in self.fell_back:
                self.fell_back.add(key)
                instead()
