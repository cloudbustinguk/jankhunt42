"""Which value of a name is read where.

    s = f(s); s = g(s); use(s)

Each of these lines makes a new s. `versions` gives every place where a name is written a number of its own, and every place where it
is read the number that it sees there. Behind a branch or a loop, where more than one can be meant, it makes one more version that
stands for all of them (`Told.joins`). A program is given as a flat list of steps, so that nothing here depends on how deep it is nested."""
import ast
from typing import Any, Callable, Container, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

MOST_STEPS = 4000000
Version = Tuple[Any, int]                   # a name, and the how manieth; 0 is what a function is given
EVERY = -1                                  # what a function sees that is read at any time: all of them
Step = Tuple[Any, ...]                      # ("r", node, name) read, ("w", node, name) write, ("b", node, name) x += 1, and the signs below

# ("(", node) ... ("|",) ... (")",)        one of these is done; node: the `if`, when it is one
# ("loop",) ... ("test",) ... ("next",) ... ("end",)      `next`: where `continue` goes on. `test`: here it can be left (without it: at its beginning)
# ("switch", sure) ("case",) ... ("end",)   sure: one of the cases is always done
# ("label",) ... ("end",)
# ("try",) ... ("catch",) ... (")",)        and right behind it ("final",) ... (")",)
# ("out", "return" | "break" | "continue", far, as_break)       far: it can leave more than the innermost one. as_break: a switch is one of them to continue as well
# ("keep", names) ... ("back",)             these names are what they were before


class Told(NamedTuple):
    place: Dict[Any, Version]               # node -> what it reads, or what it makes
    before: Dict[Any, Version]              # x += 1 -> what x was
    joins: Dict[Version, List[Version]]     # what a version stands for
    grows: Set[Any]                         # those x += 1 that build on themselves, in a loop
    sides: Dict[Version, Tuple[Any, Dict[int, Version]]]     # behind an `if`: which of them it is when it was so (0), and when not (1)


class TooMany(Exception):
    pass


class _Frame:
    __slots__ = ("kind", "before", "ends", "outs", "next", "heads", "adds", "dead", "made", "sure", "entry", "normal", "node", "side", "sides",
                 "passed")

    def __init__(self, kind: str, dead: bool) -> None:
        self.kind, self.dead = kind, dead
        self.before: Dict[Any, int] = {}                            # what has been changed since, and what it was
        self.ends: List[Dict[Any, int]] = []
        self.outs: List[Dict[Any, int]] = []
        self.next: List[Dict[Any, int]] = []
        self.heads: Dict[Any, int] = {}
        self.adds: List[Tuple[Any, Any]] = []
        self.made: List[Version] = []
        self.sure = False                                           # one of its ways is always gone; a loop: it is left at its test
        self.node: Any = None
        self.side = 0                                               # the how manieth way this is
        self.sides: List[int] = []                                  # and which of them have an end
        self.entry: Dict[Any, int] = {}
        self.normal: Tuple[Dict[Any, int], bool] = {}, False
        self.passed: List[Tuple["_Frame", int, int]] = []           # the ways out of what stands around a `try` that there were before it


def _written(steps: Sequence[Step]) -> Dict[int, Dict[Any, None]]:
    """The names that are written in each loop, by the place of its beginning"""
    out: Dict[int, Dict[Any, None]] = {}
    open_: List[Tuple[int, Dict[Any, None]]] = []
    count = 0
    for i, step in enumerate(steps):
        kind = step[0]
        if kind in ("w", "b"):
            if open_:
                open_[-1][1][step[2]] = None
        elif kind in ("loop", "switch", "label"):
            open_.append((i, {}))
        elif kind == "end":
            at, names = open_.pop()
            out[at] = names
            if open_:
                open_[-1][1].update(names)
            count += len(names)
            if count > MOST_STEPS:
                raise TooMany
    return out


class _Run:
    def __init__(self, given: Set[Any]) -> None:
        self.given = given
        self.now: Dict[Any, int] = {}
        self.count: Dict[Any, int] = {}
        self.place: Dict[Any, Version] = {}
        self.old: Dict[Any, Version] = {}
        self.joins: Dict[Version, List[Version]] = {}
        self.sides: Dict[Version, Tuple[Any, Dict[int, Version]]] = {}
        self.grows: Set[Any] = set()
        self.used: Set[Version] = set()
        self.stack: List[_Frame] = []
        self.kept: List[Dict[Any, int]] = []
        self.dead = False
        self.steps = 0
        self.tried: List[Version] = []
        self.untried: Dict[Any, int] = {}                           # and what the names were in front of the `try`
        self.passed: List[Tuple["_Frame", int, int]] = []           # the ways out of what stands around it that there were by then

    def set(self, name: Any, version: int) -> None:
        if self.stack:
            top = self.stack[-1]
            top.before.setdefault(name, self.now.get(name, 0))
            top.made.append((name, version))
        self.now[name] = version

    def new(self, name: Any) -> int:
        self.steps += 1
        if self.steps > MOST_STEPS:
            raise TooMany
        self.count[name] = version = self.count.get(name, 0) + 1
        return version

    def read(self, name: Any, version: int) -> None:
        todo = [(name, version)]
        while todo:
            one = todo.pop()
            if one not in self.used:
                self.used.add(one)
                self.steps += 1
                todo += self.joins.get(one, ())

    def join(self, name: Any, versions: Sequence[int]) -> int:
        """One version for all of these. What a name holds before it is given anything is nothing."""
        self.steps += len(versions)
        some = [v for v in dict.fromkeys(versions) if v or name in self.given]
        if len(some) < 2:
            return some[0] if some else 0
        made = self.new(name)
        self.joins[name, made] = [(name, v) for v in some]
        return made

    def restore(self, frame: _Frame) -> Dict[Any, int]:
        """What is changed now; and all is as it was at the beginning"""
        changed = {name: self.now[name] for name in frame.before}
        self.now.update(frame.before)
        frame.before = {}
        self.steps += len(changed) + 1
        if self.steps > MOST_STEPS:
            raise TooMany
        return changed

    def close(self, frame: _Frame) -> None:
        self.stack.pop()
        if self.stack:
            self.stack[-1].made += frame.made
            self.steps += len(frame.made)

    def all_ways(self, frame: _Frame, ends: List[Dict[Any, int]]) -> None:
        """Behind a branch: what any of the ways made of each name"""
        names = dict.fromkeys(name for end in ends for name in end)
        for name in names:
            was = self.now.get(name, 0)
            self.steps += len(ends)
            before, made = self.count.get(name, 0), self.join(name, [end.get(name, was) for end in ends])
            if frame.node is not None and made > before:
                self.sides[name, made] = frame.node, {side: (name, end.get(name, was)) for side, end in zip(frame.sides, ends)}
            self.set(name, made)
        self.dead = not ends or frame.dead

    def here(self, frame: _Frame) -> Dict[Any, int]:
        """What is changed now, since the beginning of this frame"""
        out = {}
        for one in reversed(self.stack):
            for name in one.before:
                out[name] = self.now[name]
            self.steps += len(one.before) + 1
            if one is frame:
                break
        return out

    # -- the steps ----------------------------------------------------------------------------------------------------------

    def do(self, steps: Sequence[Step]) -> None:
        written = _written(steps)
        for i, step in enumerate(steps):
            kind = step[0]
            if kind in "rwb" and step[1] in self.place:             # (a part that stands in two places of the tree: as it was in the first)
                if kind != "r":
                    self.set(*self.place[step[1]])
            elif kind == "r":
                version = self.now.get(step[2], 0)
                self.place[step[1]] = (step[2], version)
                self.read(step[2], version)
            elif kind == "w":
                version = self.new(step[2])
                self.place[step[1]] = (step[2], version)
                self.set(step[2], version)
            elif kind == "b":
                was = self.now.get(step[2], 0)
                self.read(step[2], was)
                version = self.new(step[2])
                self.old[step[1]], self.place[step[1]] = (step[2], was), (step[2], version)
                self.set(step[2], version)
                for frame in reversed(self.stack):
                    if frame.kind == "loop":
                        frame.adds.append((step[2], step[1]))
                        break
            elif kind == "loop":
                frame = _Frame("loop", self.dead)
                self.stack.append(frame)
                for name in written[i]:
                    frame.heads[name] = head = self.new(name)
                    was = self.now.get(name, 0)
                    self.joins[name, head] = [(name, was)] if was or name in self.given else []
                    self.set(name, head)
            else:
                getattr(self, "do_" + self.WAYS[kind])(step)

    WAYS = {"(": "open", "try": "open", "label": "open", "switch": "open", "|": "other", "catch": "catch", ")": "shut", "case": "case", "next": "next", "end": "end",
            "final": "final", "test": "test", "out": "out", "keep": "keep", "back": "back"}

    def do_open(self, step: Step) -> None:
        passed = [(one, len(one.outs), len(one.next)) for one in self.stack] if step[0] == "try" else []
        self.steps += len(passed)
        self.stack.append(_Frame(step[0], self.dead))
        self.stack[-1].passed = passed
        self.stack[-1].node = step[1] if step[0] == "(" and len(step) > 1 else None
        self.stack[-1].sure = step[0] == "label" or step[0] == "switch" and step[1]

    def do_other(self, step: Step) -> None:
        frame = self.stack[-1]
        changed = self.restore(frame)
        if not self.dead:
            frame.ends.append(changed)
            frame.sides.append(frame.side)
        frame.side += 1
        self.dead = frame.dead

    def do_catch(self, step: Step) -> None:
        """An exception can come at any time: a name is any of what it was in the `try`"""
        frame = self.stack[-1]
        if not frame.entry:
            frame.entry = {"": len(frame.made)}
        self.do_other(step)
        self.at_any_time(frame.made[:frame.entry[""]])

    def at_any_time(self, made: List[Version]) -> None:
        by_name: Dict[Any, List[int]] = {}
        for name, version in made:
            by_name.setdefault(name, []).append(version)
        for name, versions in by_name.items():
            self.set(name, self.join(name, [self.now.get(name, 0)] + versions))

    def do_shut(self, step: Step) -> None:
        frame = self.stack[-1]
        if frame.kind == "final":
            self.shut_final(frame)
            return
        changed = self.restore(frame)
        if not self.dead:
            frame.ends.append(changed)
            frame.sides.append(frame.side)
        self.close(frame)
        if frame.kind == "try":
            self.tried, self.passed = frame.made, frame.passed
            self.untried = {name: self.now.get(name, 0) for name, _ in frame.made}
        self.all_ways(frame, frame.ends)

    def do_final(self, step: Step) -> None:
        tried = self.tried
        frame = _Frame("final", self.dead)
        frame.normal = {name: self.now.get(name, 0) for name, _ in tried}, self.dead
        frame.passed = self.passed
        self.stack.append(frame)
        self.at_any_time([*self.untried.items(), *tried])
        frame.entry = {name: self.now.get(name, 0) for name, _ in tried}
        self.dead = False

    def shut_final(self, frame: _Frame) -> None:
        normal, dead = frame.normal
        changed = self.restore(frame)
        self.close(frame)
        for one, outs, next_ in frame.passed if not self.dead else ():                          # (break, and `finally` comes first)
            for left in one.outs[outs:] + one.next[next_:]:
                self.steps += len(changed)
                left.update((name, version) for name, version in changed.items() if version != frame.entry.get(name))
        for name, version in changed.items():
            self.set(name, normal.get(name, 0) if name in normal and version == frame.entry.get(name) else version)
        self.dead = dead or self.dead

    def do_case(self, step: Step) -> None:
        frame = self.stack[-1]
        dead, changed = self.dead, self.restore(frame)
        self.dead = frame.dead
        if not dead:                                                # (from the case before it)
            for name, version in changed.items():
                self.set(name, self.join(name, [self.now.get(name, 0), version]))

    def do_test(self, step: Step) -> None:
        frame = self.stack[-1]
        if not self.dead:
            frame.outs.append(self.here(frame))
            frame.sure = True

    def do_next(self, step: Step) -> None:
        frame = self.stack[-1]
        if frame.next:
            ends = frame.next + ([] if self.dead else [self.here(frame)])
            for name in dict.fromkeys(name for end in ends for name in end):
                self.steps += len(ends)
                self.set(name, self.join(name, [end.get(name, frame.heads.get(name, 0)) for end in ends]))
            self.dead, frame.next = False, []

    def do_end(self, step: Step) -> None:
        frame = self.stack[-1]
        if frame.kind != "loop":
            changed = self.restore(frame)
            ends = frame.outs + ([] if self.dead else [changed]) + ([] if frame.sure else [{}])
            self.close(frame)
            self.all_ways(frame, ends)
            return
        changed = self.restore(frame)
        for name, head in frame.heads.items():
            if not self.dead and changed[name] != head:
                self.joins[name, head].append((name, changed[name]))
                if (name, head) in self.used:
                    self.used.discard((name, head))
                    self.read(name, head)
        self.close(frame)
        around = next((one for one in reversed(self.stack) if one.kind == "loop"), None)
        for name, node in frame.adds:
            if (name, frame.heads[name]) in self.used:
                self.grows.add(node)
            elif around is not None:
                around.adds.append((name, node))
        for name, head in frame.heads.items():
            self.steps += len(frame.outs)
            self.set(name, self.join(name, ([] if frame.sure else [head]) + [out[name] for out in frame.outs if name in out]))
        self.dead = frame.dead

    def do_out(self, step: Step) -> None:
        if not self.dead and step[1] != "return":
            for frame in reversed(self.stack):
                if frame.kind == "loop" or frame.kind == "switch" and (step[1] == "break" or step[3:] == (True,)) or frame.kind in ("switch", "label") and step[2]:
                    if step[1] == "break" or step[2] or frame.kind == "switch":
                        frame.outs.append(self.here(frame))
                    if frame.kind == "loop" and step[1] == "continue":
                        frame.next.append(self.here(frame))
                    if not step[2]:
                        break
        self.dead = True

    def do_keep(self, step: Step) -> None:
        self.kept.append({name: self.now.get(name, 0) for name in step[1]})

    def do_back(self, step: Step) -> None:
        for name, version in self.kept.pop().items():
            self.set(name, version)


def versions(steps: Sequence[Step], given: Set[Any], seen: Iterable[Any]) -> Told:
    """`given`: the names that hold something at the beginning. `seen`: those that something else can read at any time."""
    run = _Run(given)
    run.do(steps)
    for name in seen:
        every = [(name, v) for v in range(0 if name in given else 1, run.count.get(name, 0) + 1) if (name, v) not in run.joins]
        run.joins[name, EVERY] = every
        run.read(name, EVERY)
    joins = {}
    for one, made_of in run.joins.items():
        if one in run.used:
            joins[one] = list(dict.fromkeys(other for other in made_of if other != one))
    return Told(run.place, run.old, joins, run.grows, {one: run.sides[one] for one in joins if one in run.sides})


# ---------------------------------------------------------------------------------------------------------------------------
# The steps of a program
# ---------------------------------------------------------------------------------------------------------------------------

_FUNCTIONS = frozenset(("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"))
_WRAPPERS = frozenset(("ParenthesizedExpression", "NonNullExpression", "AsExpression", "TypeAssertion", "SatisfiesExpression", "InstantiationExpression"))
_OPEN, _OTHER, _SHUT, _LOOP, _TEST, _NEXT, _END = ("(",), ("|",), (")",), ("loop",), ("test",), ("next",), ("end",)
_FIXED = frozenset(("import", "class", "function", "catch"))


def _targets(node: Any, rights: List[Any]) -> List[Any]:
    """The names, the fields and the like that a pattern gives something to; `rights`: what else is worked out for that"""
    out, todo = [], [node]
    while todo:
        one = todo.pop()
        if one is None:
            continue
        kind = one.kind
        if kind in _WRAPPERS:
            todo.append(one.expression)
        elif kind in ("Parameter", "ParameterProperty"):
            todo.append(one.pattern)
        elif kind in ("AssignmentPattern", "AssignmentExpression"):
            rights.append(one.right)
            todo.append(one.left)
        elif kind in ("RestElement", "SpreadElement"):
            todo.append(one.argument)
        elif kind in ("ObjectPattern", "ObjectExpression"):
            for prop in reversed(one.properties):
                if prop.kind != "Property":
                    todo.append(prop.argument)
                    continue
                if prop.computed:
                    rights.append(prop.key)
                todo.append(prop.value)
        elif kind in ("ArrayPattern", "ArrayExpression"):
            todo += reversed(one.elements)
        else:
            out.append(one)
            if kind != "Identifier":
                rights.append(one)
    return out


class _InScript:
    """The nodes of jh_jsparse and jh_wordparse"""

    def __init__(self, tree: Any, resolve: Callable[[Any], Any], declare: Callable[[Any], Any], children: Callable[[Any], List[Any]]) -> None:
        self.tree, self.resolve, self.children = tree, resolve, children
        self.count: Dict[Any, int] = {}
        self.where: Dict[Any, Any] = {}
        self.given: Set[Any] = set()
        self.fixed: Set[Any] = set()                                # those that are not taken apart
        self.still: Set[Any] = set()                                # functions whose names are not
        self.any_name: Set[Any] = set()                             # functions that read $$name
        self.declare = declare
        self.asks = 0

    def write(self, target: Any, home: Any) -> None:
        for one in _targets(target, []):
            if one.kind == "Identifier":
                name = self.declare(one)
                if name is not None:
                    self.count[name] = self.count.get(name, 0) + 1
                    if self.where.setdefault(name, home) is not home or name.kind in _FIXED:
                        self.fixed.add(name)
            elif one.kind == "NameOf":
                self.still.add(home)

    def keep(self, *nodes: Any) -> None:
        self.fixed.update(self.resolve(one) for node in nodes if node is not None for one in _targets(node, []) if one.kind == "Identifier")

    def look(self) -> None:
        todo: List[Tuple[Any, Any]] = [(self.tree, None)]
        while todo:
            node, home = todo.pop()
            kind = node.kind
            if kind == "Identifier":
                continue
            if kind in _FUNCTIONS:
                home = node
                for param in node.params:
                    self.write(param, node)
                    self.given.update(self.resolve(one) for one in _targets(param, []) if one.kind == "Identifier")
                self.keep(*(one for one in (getattr(node, name, None) for name in ("id", "block", "all_given")) if getattr(one, "kind", "") == "Identifier"))
            elif kind == "VariableDeclarator":
                if node.init is not None:
                    self.write(node.id, home)
            elif kind == "AssignmentExpression":
                self.write(node.left, home)
                if getattr(node, "same", None):
                    self.keep(node.left, node.right)
            elif kind == "UpdateExpression":
                self.write(node.argument, home)
            elif kind == "Append":
                self.write(node.left, home)
            elif kind in ("ForOfStatement", "ForInStatement"):
                self.write(node.left.declarations[0].id if node.left.kind == "VariableDeclaration" else node.left, home)
            elif kind == "CatchClause":
                self.keep(node.param)
            elif kind == "MemberExpression" and home is not None and node.computed and node.object.kind == "Identifier" and node.object.name == "arguments":
                at = getattr(node.property, "value", None)          # (arguments[0] is the first name, whatever that was given)
                self.keep(*(getattr(home, "params", ())[int(at):int(at) + 1] if isinstance(at, (int, float)) and 0 <= at < 1000 else ()))
            elif kind in ("ClassDeclaration", "ClassExpression"):
                self.keep(node.id)
            elif kind == "PropertyDefinition":
                home = node                                         # (done when an object is made)
            elif kind in ("GotoStatement", "StaticStatement") or kind == "CallExpression" and node.callee.kind == "Identifier" and node.callee.name in ("extract", "parse_str"):
                self.still.add(home)
            elif kind == "NameOf":
                self.any_name.add(home)
            todo += [(child, home) for child in self.children(node)]

    def told(self) -> Optional[Told]:
        self.look()
        names = {name: None for name, many in self.count.items() if many > 1 and name not in self.fixed and self.where[name] not in self.still}
        if not names:
            return None
        seen: Dict[Any, List[Any]] = {}
        todo: List[Tuple[Any, Any]] = [(self.tree, None)]
        while todo:
            node, home = todo.pop()
            if node.kind == "Identifier":
                name = self.resolve(node)
                if name in names and self.where[name] is not home:
                    seen.setdefault(name, []).append(node)
                continue
            if node.kind in _FUNCTIONS or node.kind == "PropertyDefinition":
                home = node
            todo += [(child, home) for child in self.children(node)]
        whole = Told({node: (name, EVERY) for name, nodes in seen.items() for node in nodes}, {}, {}, set(), {})
        homes: Dict[Any, Dict[Any, None]] = {}                      # (in the order of the program: what is found must not change from run to run)
        for name in names:
            homes.setdefault(self.where[name], {})[name] = None
        for home, mine in homes.items():
            got = versions(self.steps(home, mine), self.given & mine.keys(), [name for name in mine if name in seen or home in self.any_name])
            for all_, some in zip(whole, got):
                all_.update(some)                                   # type: ignore[attr-defined]
        return whole

    def steps(self, home: Any, names: Container[Any]) -> List[Step]:
        out: List[Step] = []
        todo: List[Any] = [self.tree if home is None else home.body]
        for param in reversed(home.params if home is not None else []):
            _targets(param, todo)
        while todo:
            one = todo.pop()
            if one is None:
                continue
            if type(one) is tuple:
                if one[0] == "to":
                    rights: List[Any] = []
                    now = [("w", target, self.resolve(target)) for target in _targets(one[1], rights) if target.kind == "Identifier"]
                    todo += [step for step in reversed(now) if step[2] in names] + rights[::-1]
                else:
                    out.append(one)
                continue
            kind = one.kind
            if kind == "Identifier":
                name = self.resolve(one)
                if name in names:
                    out.append(("r", one, name))
            elif kind not in _FUNCTIONS and kind != "PropertyDefinition":
                how = getattr(self, "of_" + kind, None)
                more = how(one, names) if how is not None else None
                todo += reversed(self.children(one) if more is None else more)
        return out

    def changed(self, target: Any, names: Set[Any]) -> List[Any]:
        """x += 1"""
        while target.kind in _WRAPPERS:
            target = target.expression
        name = self.resolve(target) if target.kind == "Identifier" else None
        return [("b", target, name)] if name in names else [target]

    def of_AssignmentExpression(self, node: Any, names: Set[Any]) -> List[Any]:
        if node.operator == "=":
            return [node.right, ("to", node.left)] if node.left.kind != "MemberExpression" else [node.left, node.right]
        if node.operator in ("||=", "??=", "&&="):
            return [_OPEN, node.right, ("to", node.left), _OTHER, _SHUT]
        return [node.right] + self.changed(node.left, names)

    def of_UpdateExpression(self, node: Any, names: Set[Any]) -> List[Any]:
        return self.changed(node.argument, names)

    def of_Append(self, node: Any, names: Set[Any]) -> List[Any]:
        return [node.right] + self.changed(node.left, names)

    def of_VariableDeclarator(self, node: Any, names: Set[Any]) -> List[Any]:
        return [node.init, ("to", node.id)] if node.init is not None else []

    def of_IfStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        return [node.test, ("(", node), node.consequent, _OTHER, node.alternate, _SHUT]

    of_ConditionalExpression = of_IfStatement

    def of_LogicalExpression(self, node: Any, names: Set[Any]) -> List[Any]:
        return [node.left, _OPEN, node.right, _OTHER, _SHUT]

    def of_WhileStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        return [_LOOP, node.test, _TEST, node.body, _NEXT, *getattr(node, "more", ()), _END]

    def of_DoWhileStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        return [_LOOP, node.body, _NEXT, node.test, _TEST, _END]

    def of_ForStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        return [node.init, _LOOP, node.test, *[_TEST] * bool(node.test), node.body, _NEXT, node.update, _END]

    def of_ForOfStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        return [node.right, _LOOP, ("to", node.left.declarations[0].id if node.left.kind == "VariableDeclaration" else node.left), node.body, _NEXT, _END]

    of_ForInStatement = of_ForOfStatement

    def of_SwitchStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        sure = any(getattr(case, "default", None) if case.kind != "SwitchCase" else case.test is None for case in node.cases)
        return [node.discriminant, ("switch", sure)] + [x for case in node.cases for x in (("case",), case)] + [_END]

    def of_TryStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        handlers = node.handlers if hasattr(node, "handlers") else [node.handler]                  # (none at all: try { } finally { }, in PHP)
        out = [("try",), node.block]
        for one in handlers:
            if one is not None:
                out += [("catch",), one]
        return out + [_SHUT] + ([("final",), node.finalizer, _SHUT] if node.finalizer is not None else [])

    def of_CatchClause(self, node: Any, names: Set[Any]) -> List[Any]:
        return [node.body]

    def of_BlockStatement(self, node: Any, names: Set[Any]) -> Optional[List[Any]]:
        ways = getattr(node, "ways", None)
        if ways is None:
            return None
        if ways == "try":                                           # (Ruby: what is done at the end, the handlers, and what is tried)
            tried, others, last = node.body[-1], node.others, node.body[:-1 - len(node.others)]
            return [("try",), tried] + [x for one in others for x in (("catch",), one)] + [_SHUT] + ([("final",), *last, _SHUT] if last else [])
        first, cases = node.body[:len(node.body) - ways], node.body[len(node.body) - ways:]
        return first + [_OPEN] + [x for one in cases for x in (one, _OTHER)] + [_SHUT]

    def of_Either(self, node: Any, names: Set[Any]) -> List[Any]:
        return [*node.parts, _OPEN] + [x for one in node.options for x in (one, _OTHER)] + [_SHUT]

    def of_ReturnStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        how = getattr(node, "how", None)                            # (Ruby's break and next with a value)
        return [node.argument, ("out", "return" if how not in ("break", "next") else "break" if how == "break" else "continue", False)]

    of_ThrowStatement = of_ReturnStatement

    def of_BreakStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        return [("out", "break" if node.kind[0] == "B" else "continue", bool(getattr(node, "label", None) or getattr(node, "far", None)), hasattr(node, "many"))]

    of_ContinueStatement = of_BreakStatement

    def of_LabeledStatement(self, node: Any, names: Set[Any]) -> List[Any]:
        return [("label",), node.body, _END]


def in_script(tree: Any, resolve: Callable[[Any], Any], declare: Callable[[Any], Any], children: Callable[[Any], List[Any]]) -> Optional[Told]:
    """`declare`: whose name it is that is given something here"""
    return _InScript(tree, resolve, declare, children).told()


class _InPython:
    """order: every node, and the number of the function it stands in. whose(home, name): the function that this name belongs to."""

    def __init__(self, order: List[Tuple[Any, int]], whose: Callable[[int, str], Optional[int]], classes: Set[int], bodies: Dict[int, Any]) -> None:
        self.order, self.whose, self.classes, self.bodies = order, whose, classes, bodies

    def told(self, at_any_time: Set[int]) -> Optional[Told]:
        count: Dict[Any, int] = {}
        where: Dict[Any, int] = {}
        fixed: Set[Any] = set()
        given: Set[Any] = set()
        for node, home in self.order:
            kind = type(node)
            if kind is ast.Name:
                if type(node.ctx) is not ast.Store:
                    continue
                names = [node.id]
            elif kind in (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef):
                fixed.add((self.whose(home, node.name), node.name))
                continue
            elif kind in (ast.Import, ast.ImportFrom):
                fixed.update((self.whose(home, name), name) for a in node.names for name in [a.asname or a.name.split(".")[0]])
                continue
            elif kind.__name__ in ("MatchAs", "MatchStar", "ExceptHandler", "MatchMapping"):
                name = node.rest if kind.__name__ == "MatchMapping" else node.name
                fixed.add((self.whose(home, name or ""), name))
                continue
            else:
                continue
            for name in names:
                owner = self.whose(home, name)
                key = (owner, name)
                count[key] = count.get(key, 0) + 1
                if owner is None or where.setdefault(key, home) != home or owner in self.classes or name in ("self", "cls"):
                    fixed.add(key)
        for home, node in self.bodies.items():
            a = getattr(node, "args", None)
            for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x] if a is not None else ():
                key = (home, arg.arg)
                count[key] = count.get(key, 0) + 1
                given.add(key)
        names_ = {key: None for key, many in count.items() if many > 1 and key not in fixed}
        if not names_:
            return None
        seen: Dict[Any, List[Any]] = {}
        short = {name for _, name in names_}
        for node, home in self.order:
            if type(node) is ast.Name and node.id in short and type(node.ctx) is not ast.Store:
                owner = self.whose(home, node.id)
                if owner != home and (owner, node.id) in names_:
                    seen.setdefault((owner, node.id), []).append(node)
        whole = Told({node: (key, EVERY) for key, nodes in seen.items() for node in nodes}, {}, {}, set(), {})
        homes: Dict[int, Dict[Any, None]] = {}
        for key in names_:
            homes.setdefault(key[0], {})[key] = None
        for home, mine in homes.items():
            got = versions(self.steps(home, mine), given & mine.keys(), [key for key in mine if key in seen or home in at_any_time])
            for all_, some in zip(whole, got):
                all_.update(some)                                   # type: ignore[attr-defined]
        return whole

    def steps(self, home: int, names: Container[Any]) -> List[Step]:
        out: List[Step] = []
        body = self.bodies[home]
        body = body.body if home else body
        todo: List[Any] = list(reversed(body)) if isinstance(body, list) else [body]
        while todo:
            one = todo.pop()
            if one is None:
                continue
            if type(one) is tuple:
                out.append(one)
                continue
            if type(one) is list:
                todo += reversed(one)
                continue
            kind = type(one)
            if kind is ast.Name:
                key = (home, one.id)
                if key in names and type(one.ctx) is not ast.Del:
                    out.append(("w" if type(one.ctx) is ast.Store else "r", one, key))
            elif kind in (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef):
                if kind is ast.ClassDef:
                    todo += [k.value for k in one.keywords] + one.bases
                else:
                    todo += [d for d in one.args.kw_defaults if d] + one.args.defaults
                todo += getattr(one, "decorator_list", [])
            else:
                how = getattr(self, "of_" + kind.__name__, None)
                more = how(one, home, names) if how is not None else None
                todo += reversed(list(ast.iter_child_nodes(one)) if more is None else more)
        return out

    def of_Assign(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [node.value, *node.targets]

    def of_AnnAssign(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [node.value, node.target] if node.value is not None else []

    of_NamedExpr = of_AnnAssign

    def of_AugAssign(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        name = (home, node.target.id) if type(node.target) is ast.Name else None
        return [node.value, ("b", node.target, name) if name in names else node.target]

    def of_For(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [node.iter, _LOOP, node.target, node.body, _NEXT, _END, *self.otherwise(node)]

    of_AsyncFor = of_For

    def of_While(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [_LOOP, node.test, _TEST, node.body, _NEXT, _END, *self.otherwise(node)]

    def otherwise(self, node: Any) -> List[Any]:
        """for ... else: a break in the loop goes past it"""
        if not node.orelse or not any(type(one) is ast.Break for part in node.body for one in ast.walk(part)):
            return [node.orelse]
        return [_OPEN, node.orelse, _OTHER, _SHUT]

    def of_If(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [node.test, ("(", node), node.body, _OTHER, node.orelse, _SHUT]

    of_IfExp = of_If

    def of_BoolOp(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [node.values[0], _OPEN, *node.values[1:], _OTHER, _SHUT]

    def of_Try(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [("try",), node.body, node.orelse] + [x for one in node.handlers for x in (("catch",), one.type, one.body)] + [_SHUT] + (
            [("final",), node.finalbody, _SHUT] if node.finalbody else [])

    of_TryStar = of_Try

    def of_With(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        """(It can swallow an exception.)"""
        return [x for item in node.items for x in (item.context_expr, item.optional_vars)] + [("try",), node.body, ("catch",), _SHUT]

    of_AsyncWith = of_With

    def of_Match(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [node.subject, _OPEN] + [x for case in node.cases for x in (case.pattern, case.guard, case.body, _OTHER)] + [_SHUT]

    def of_Return(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [*ast.iter_child_nodes(node), ("out", "return", False)]

    of_Raise = of_Return

    def of_Break(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        return [("out", type(node).__name__.lower(), False)]

    of_Continue = of_Break

    def of_ListComp(self, node: Any, home: int, names: Set[Any]) -> List[Any]:
        mine = tuple({(home, n.id): None for g in node.generators for n in ast.walk(g.target) if type(n) is ast.Name and (home, n.id) in names})
        first = node.generators[0]
        out = [first.iter, ("keep", mine), _LOOP, first.target, *first.ifs]
        for one in node.generators[1:]:
            out += [one.iter, one.target, *one.ifs]
        return out + ([node.key, node.value] if type(node) is ast.DictComp else [node.elt]) + [_NEXT, _END, ("back",)]

    of_SetComp = of_GeneratorExp = of_DictComp = of_ListComp


def in_python(order: List[Tuple[Any, int]], whose: Callable[[int, str], Optional[int]], classes: Set[int], bodies: Dict[int, Any], at_any_time: Set[int]) -> Optional[Told]:
    """The names are (function, name). at_any_time: the functions whose names can be read by a text, as globals()["x"] does"""
    return _InPython(order, whose, classes, bodies).told(at_any_time)
