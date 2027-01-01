"""PHP and Ruby for the second reading. A small reader that gives the nodes that jh_jsparse gives for JavaScript, so that one sweep
(jh_values) can follow all three. It is no compiler: it never fails, what it does not know becomes a node "Unknown", and it goes on
behind it. The nodes that JavaScript does not have: Joined (a text put together), Send (x.name(a) { ... } in Ruby), Cut (x[a, n]),
Range, Append (x << y), Valued (statements that have a value: begin ... end), NameOf ($$name), Rows and Pairs (what a loop goes
through), Either (one of these) and Name (what stands behind a dot)."""
import re
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

import jh_jsparse
import jh_phplex
from jh_phplex import PhpLexer
from jh_rubylex import Places, RubyLexer, Tok as _Tok, as_written, unescaped

Node = jh_jsparse.Node
_DEEP = 120                         # brackets in brackets


class Bind:
    """What a name stands for: one for each variable of each function."""
    __slots__ = ("kind", "name")

    def __init__(self, name: str) -> None:
        self.kind, self.name = "name", name


class Scope:
    """The names of a function. A block, and fn() => ..., also sees those around it."""

    def __init__(self, around: Optional["Scope"] = None) -> None:
        self.names: Dict[str, Bind] = {}
        self.around = around

    def find(self, name: str) -> Optional[Bind]:
        scope: Optional[Scope] = self
        while scope is not None:
            if name in scope.names:
                return scope.names[name]
            scope = scope.around
        return None

    def bind(self, name: str) -> Bind:
        found = self.find(name)
        if found is None:
            found = self.names[name] = Bind(name)
        return found


class _Taking(Scope):
    """The names of PHP's  fn() => ...: a name that is not its own is that of the function around it, as it is by then"""

    def __init__(self, around: Scope) -> None:
        super().__init__(around)
        self.taken: Dict[Bind, None] = {}

    def bind(self, name: str) -> Bind:
        found = self.names.get(name)
        if found is None and self.around is not None:
            found = self.names[name] = self.around.bind(name)
            self.taken[found] = None
        return found or super().bind(name)


class Names:
    """What jh_jsparse.scopes is for JavaScript"""

    class _All:
        @staticmethod
        def get(node: Any) -> bool:
            return True
    _sites = _All()

    def __init__(self, reader: "_Reader") -> None:
        self.constants, self.functions = reader.constants, reader.functions
        self.root = reader.root
        self.lost = reader.lost

    @staticmethod
    def resolve(node: Any) -> Optional[Bind]:
        return node._fields.get("bind") if node.kind == "Identifier" else None


class _Reader:
    """What both languages share: the tokens, the names, and making nodes."""
    token_re: "re.Pattern[str]"
    lost = False                                                    # is there more in the file than it can follow?
    lvalues = ("Identifier", "MemberExpression", "NameOf", "ArrayPattern", "ArrayExpression", "ObjectExpression", "Push")

    def __init__(self, text: str) -> None:
        self.toks = self.lex(text, 0)
        self.i = self.depth = 0
        self.root = self.scope = Scope()
        self.functions: Dict[str, Bind] = {}
        self.constants: Dict[str, Bind] = {}
        self.named: List[Node] = []                                 # names that are called: which function they mean is known at the end

    def lex(self, text: str, offset: int) -> List[_Tok]:
        out: List[_Tok] = []
        nl, sp = True, True
        for m in self.token_re.finditer(text):
            word = m.group()
            if not word.strip(" \t\r\n\f\v"):
                nl, sp = nl or "\n" in word, True
                continue
            out.append(_Tok(m.start() + offset, m.end() + offset, word, nl, sp))
            nl = sp = False
        end = len(text) + offset
        return out + [_Tok(end, end, "", True, True)] * 3

    @property
    def t(self) -> _Tok:
        return self.toks[self.i]

    def word(self, n: int = 0) -> str:
        return self.toks[min(self.i + n, len(self.toks) - 1)].text

    def take(self) -> _Tok:
        tok = self.toks[self.i]
        if tok.text:
            self.i += 1
        return tok

    def eat(self, word: str) -> bool:
        if self.toks[self.i].text == word:
            self.i += 1
            return True
        return False

    def make(self, kind: str, first: Any, **fields: Any) -> Node:
        last = self.toks[self.i - 1] if self.i else first
        return Node(kind, first, last if last.end >= first.end else first, fields)

    def literal(self, tok: Any, value: Any, escaped: bool = False) -> Node:
        return Node("Literal", tok, tok, {"value": value, "raw": "''" if isinstance(value, str) else str(value), "escaped": escaped})

    def called(self, tok: Any, name: str) -> Node:
        """The name of a function"""
        node = Node("Identifier", tok, tok, {"name": name, "bind": None})
        self.named.append(node)
        return node

    @staticmethod
    def variable(tok: Any, name: str, bind: Bind) -> Node:
        return Node("Identifier", tok, tok, {"name": name, "bind": bind})

    @staticmethod
    def name_node(tok: Any, name: str) -> Node:
        return Node("Name", tok, tok, {"name": name})

    def member(self, first: Any, owner: Node, name: Any, computed: bool) -> Node:
        return self.make("MemberExpression", first, object=owner, property=name, computed=computed)

    def assignment(self, first: Any, left: Node, sign: str, right: Node) -> Node:
        if sign == "=" and left.kind == "Identifier" and right.kind == "Joined" and right.dots and right.parts[0].kind == "Identifier" and right.parts[0].bind is left.bind:
            rest = right.parts[1:]
            sign, right = "+=", rest[0] if len(rest) == 1 else Node("Joined", rest[0], rest[-1], {"parts": rest, "dots": True})
        return self.make("AssignmentExpression", first, left=left, operator=sign, right=right)

    def function(self, first: Any, params: List[Node], body: Node, arrow: bool = False) -> Node:
        return self.make("ArrowFunctionExpression" if arrow else "FunctionExpression", first, id=None, params=params, body=body)

    def loop(self, first: Any, target: Node, row: Node, body: Node) -> Node:
        left = Node("VariableDeclaration", target, target, {"declarations": [Node("VariableDeclarator", target, target, {"id": target, "init": None})]})
        return self.make("ForOfStatement", first, left=left, right=row, body=body, await_=False)

    def statement_of(self, node: Node) -> Node:
        return Node("ExpressionStatement", node, node, {"expression": node})

    def skip_group(self) -> None:
        """Go behind the bracket that closes the one that stands here."""
        depth = 0
        while self.t.text:
            word = self.take().text
            depth += (word in ("(", "[", "{", "${")) - (word in (")", "]", "}"))
            if depth <= 0:
                return

    def inside(self, text: str, offset: Any, how: Callable[[], Node]) -> Node:
        """An expression that stands in a text: "a#{b}c" """
        held = self.toks, self.i
        self.toks, self.i = self.lex(text, offset), 0
        try:
            return how()
        finally:
            self.toks, self.i = held

    def finish(self, body: List[Node]) -> Node:
        for node in self.named:
            node._fields["bind"] = self.functions.get(node.name)
        return Node("Program", self.toks[0], self.toks[-1], {"body": body})


# ---------------------------------------------------------------------------------------------------------------------------
# PHP
# ---------------------------------------------------------------------------------------------------------------------------
# Ruby: what puts something into the thing whose method it is
_RUBY_PUTS = frozenset(("<<", "push", "append", "unshift", "prepend", "insert", "concat", "replace", "store", "[]="))
_PHP_POWER = {"or": 1, "xor": 2, "and": 3, "?": 5, "?:": 5, "??": 6, "||": 7, "&&": 8, "|": 9, "^": 10, "&": 11, "==": 12, "!=": 12, "===": 12, "!==": 12, "<>": 12,
              "<=>": 12, "<": 13, "<=": 13, ">": 13, ">=": 13, "|>": 14, ".": 15, "<<": 16, ">>": 16, "+": 17, "-": 17, "*": 18, "/": 18, "%": 18, "instanceof": 20,
              "**": 21}
_PHP_SETS = {"=": "=", ".=": "+=", "??=": "??=", "+=": "+", "-=": "-", "*=": "*", "/=": "/", "%=": "%", "^=": "^", "|=": "|", "&=": "&", "<<=": "<<", ">>=": ">>", "**=": "**"}
_PHP_CASTS = frozenset(("string", "int", "integer", "array", "object", "bool", "boolean", "float", "double", "binary", "void"))
# these change their first argument: sort($a)
_PHP_CHANGES = frozenset(("sort", "rsort", "ksort", "krsort", "asort", "arsort", "usort", "uasort", "uksort", "natsort", "natcasesort", "shuffle"))


# and these their first one where it stands
_PHP_PUTS = frozenset(("array_push", "array_unshift", "array_pop", "array_shift", "array_splice")) | _PHP_CHANGES


class _Changes:
    """What is given something in these expressions, and which arrays are changed where they stand: $a[] = 1, $a["k"]["l"] = 2"""

    def __init__(self, nodes: Iterable[Node], by_ref: Iterable[int] = ()) -> None:
        """by_ref: which arguments a function of the file can change"""
        self.given: Set[Any] = set()                                # names
        self.names: Set[Any] = set()                                # names of arrays that are changed
        self.places: Set[Optional[str]] = set()                     # and where those stand that are in another one; None: anywhere
        self.nested = False
        for one in nodes:
            kind = one.kind
            if kind == "AssignmentExpression":
                self.target(one.left)
            elif kind == "UpdateExpression":
                self.target(one.argument)
            elif kind == "VariableDeclarator":
                self.target(one.id)
            elif kind == "CallExpression" and one._fields.get("adds") and one.callee.kind == "MemberExpression":              # $a[] = 1
                self.place(one.callee.object)
            elif kind == "CallExpression" and by_ref and (one.callee.kind != "Identifier" or one.callee._fields.get("bind") is not None):
                for i, arg in enumerate(one.arguments):
                    if i in by_ref:
                        self.place(arg)
            elif kind == "CallExpression" and one.callee.kind == "Identifier":
                for arg in one.arguments if one.callee.name == "unset" else ():
                    self.target(arg)
                for arg in one.arguments[:1] if one.callee.name in _PHP_PUTS else ():
                    self.place(arg)

    @staticmethod
    def bare(node: Node) -> Node:
        while node.kind == "ParenthesizedExpression":
            node = node.expression
        return node

    @staticmethod
    def key(node: Node) -> Optional[str]:
        if not node.computed:
            return str(node.property.name)
        return str(node.property.value) if node.property.kind == "Literal" else None

    def target(self, node: Optional[Node]) -> None:
        if node is None:
            return
        node = self.bare(node)
        if node.kind == "Identifier":
            self.given.add(node._fields.get("bind"))
        elif node.kind in ("MemberExpression", "Push"):
            self.place(node.object if node.kind == "MemberExpression" else node.argument)
        elif node.kind in ("ArrayPattern", "ObjectPattern"):
            for one in node.elements if node.kind == "ArrayPattern" else node.properties:
                self.target(one._fields.get("value") if one is not None and one.kind == "Property" else one)

    def place(self, node: Node) -> None:
        """The array that stands here is changed"""
        while True:
            node = self.bare(node)
            if node.kind == "Identifier":
                self.names.add(node._fields.get("bind"))
                self.given.add(node._fields.get("bind"))
            if node.kind == "MemberExpression":
                self.places.add(self.key(node))
                self.nested = self.nested or node.computed
                node = node.object
            elif node.kind == "Push":
                self.places.add(None)
                self.nested = True
                node = node.argument
            else:
                return

    def hits(self, node: Optional[Node]) -> bool:
        """Is what this target is given changed later?"""
        if node is None:
            return False
        node = self.bare(node)
        if node.kind == "Identifier":
            return node._fields.get("bind") in self.names
        if node.kind == "MemberExpression":
            key = self.key(node)
            return key in self.places or node.computed and self.nested and (key is None or None in self.places)
        if node.kind in ("ArrayPattern", "ObjectPattern"):
            return any(self.hits(one._fields.get("value") if one is not None and one.kind == "Property" else one)
                       for one in (node.elements if node.kind == "ArrayPattern" else node.properties))
        return node.kind == "Push" and self.nested


def _own_names(tree: Node) -> None:
    """function () use ($a) { $a .= "x"; }: that is a name of its own, which begins with what the other one holds"""
    for one in reversed([node for node in jh_jsparse.walk(tree) if node._fields.get("taken")]):
        inside = [node for part in (*one.params, one.body) for node in jh_jsparse.walk(part)]
        given = _Changes(inside).given
        own = {bind: Bind(bind.name) for bind in one._fields["taken"] if bind in given}
        for node in inside if own else ():
            if node.kind == "Identifier" and node._fields.get("bind") in own:
                node._fields["bind"] = own[node._fields["bind"]]
            for how in ("taken", "shared"):                         # (a function in it takes that one)
                held = node._fields.get(how)
                if held and not own.keys().isdisjoint(held):
                    node._fields[how] = {own.get(bind, bind): None for bind in held}
                    node.own_scope.names.update({name: own[bind] for name, bind in node.own_scope.names.items() if bind in own})
        for bind in reversed(list(own)):
            one.own_scope.names[bind.name] = own[bind]
            _begins_with(one, own[bind], bind, one.body)


def _begins_with(function: Node, own: Bind, other: Bind, at: Node) -> None:
    """The function begins with  $own = $other"""
    here = Node("Name", at, at, {})
    here.end, here.end_line = here.start, here.line
    left, right = (Node("Identifier", here, here, {"name": bind.name, "bind": bind}) for bind in (own, other))
    given = Node("AssignmentExpression", here, here, {"left": left, "operator": "=", "right": Node("Copy", here, here, {"argument": right, "deep": True})})
    first = Node("ExpressionStatement", here, here, {"expression": given})
    if function.body.kind != "BlockStatement":
        body = function.body
        function._fields["body"] = Node("BlockStatement", body, body, {"body": [Node("ReturnStatement", body, body, {"argument": body})]})
        function.kind = "FunctionExpression"
    function.body._fields["body"].insert(0, first)


def _as_values(tree: Node) -> None:
    """An array is a value: after  $b = $a  what is done to the one is not done to the other. So what is changed later is given a copy, and a
    function changes one of its own"""
    every = list(jh_jsparse.walk(tree))
    changes = _Changes(every, {i for one in every for i, param in enumerate(one._fields.get("params") or ()) if param._fields.get("ref")})

    def copy(node: Node, deep: bool = False) -> Node:
        """The same expression, with a copy where it names an array that is there already"""
        kind = node.kind
        parts = {"ParenthesizedExpression": ("expression",), "ConditionalExpression": ("consequent", "alternate"), "LogicalExpression": ("left", "right"), "Either": ("options",)}
        for part in parts.get(kind, ()):
            value = node._fields.get(part)
            node._fields[part] = [copy(one, deep) for one in value] if isinstance(value, list) else copy(value, deep) if value is not None else None
        if deep and kind == "ArrayExpression":
            node._fields["elements"] = [copy(one, deep) if one is not None else None for one in node.elements]
        if deep and kind == "ObjectExpression":
            for one in node.properties:
                if one.kind == "Property" and one._fields.get("value") is not None and one.key is not one.value:
                    one._fields["value"] = copy(one.value, deep)
        own = kind == "CallExpression" and (node.callee.kind != "Identifier" or node.callee._fields.get("bind") is not None and node.callee.name[-1:] != "\x01")
        return Node("Copy", node, node, {"argument": node, "deep": deep or changes.nested}) if own or kind in ("Identifier", "MemberExpression", "AssignmentExpression") else node
    if not changes.names and not changes.places:
        return
    targets = {part for one in every if one.kind == "ObjectPattern" for part in one.properties}     # ['a' => $b] = ...: $b is put into
    for one in every:
        if one.kind == "AssignmentExpression" and one.operator in ("=", "??=") and not one._fields.get("same") and changes.hits(one.left):
            one._fields["right"] = copy(one.right, one.left.kind in ("ArrayPattern", "ObjectPattern"))
        elif one.kind == "CallExpression" and changes.nested and (one._fields.get("adds") or one.callee.kind == "Identifier" and one.callee.name in ("array_push", "array_unshift")):
            one._fields["arguments"] = one.arguments[:0 if one._fields.get("adds") else 1] + [copy(item) for item in one.arguments[0 if one._fields.get("adds") else 1:]]
        elif one.kind == "ArrayExpression" and changes.nested:
            one._fields["elements"] = [copy(item) if item is not None and item.kind in ("Identifier", "MemberExpression") else item for item in one.elements]
        elif one.kind == "Property" and changes.nested and one not in targets and one._fields.get("value") is not None and one.value.kind in ("Identifier", "MemberExpression") and one.key is not one.value:
            one._fields["value"] = copy(one.value)
        elif one._fields.get("params") and one.body.kind == "BlockStatement":
            for param in one.params:
                name = param.left if param.kind == "AssignmentPattern" else param
                if name.kind == "Identifier" and name.bind in changes.names and not param._fields.get("ref"):
                    own, name._fields["bind"] = name.bind, Bind(name.name)
                    _begins_with(one, own, name.bind, name)


class PhpReader(_Reader):
    page = False                                                    # is the text a file, with things around its <?php ... ?>?
    short = True                                                    # does <? begin code as well?

    def __init__(self, text: str, page: bool = False, short: bool = True) -> None:
        self.page, self.short = page, short
        self.waits: Set[_Tok] = set()                               # the brackets of f(?) and of f("a", ...)
        self.rows: Set[_Tok] = set()                                # and those of clone($a, [...])
        self.asides: List[List[_Tok]] = []                          # #[What(function () { ... })]
        self.trait = ""                                             # the name of the trait that is read
        super().__init__(text)
        self.page = False
        self.by_ref: Dict[str, int] = {}                            # function -> which of its arguments it changes: function decode(&$text)
        # (the blanks behind `function` are one row, with more only behind a &, and what a function takes is read up to its first &: read in every way, a row of blanks
        # or of & without an end took four times as long for twice as many)
        for name, params in re.findall(r"(?i)\bfunction\s+(?:&\s*)?([\w\x80-\xff]+)\s*\(([^(){};&]*&[^(){};]*)\)", text):
            refs = [i for i, one in enumerate(params.split(",")) if re.search(r"&\s*\$", one)]
            if len(refs) == 1:
                self.by_ref[name.lower()] = refs[0]
        self.gives: Optional[Tuple[Scope, Node]] = None             # while such a function is read once more: what it gives then
        self.strict = False                                         # declare(strict_types=1)
        self.space = ""                                             # namespace A\\B;
        self.used: Dict[str, str] = {}                              # use A\\B as C;
        self.used_too: Dict[Tuple[str, str], str] = {}              # use function A\\f as g;  use const A\\K as L;
        self.lasting: List[Node] = []                               # static $a = 1;
        self.own_lasting: List[List[Node]] = [[]]                   # and those of the function that is being read
        self.itself = False                                         # f(...)
        self.left_out: List[Node] = []                              # f(?, "a"): what such a function waits for
        self.own_hooks: List[Node] = []                             # function __construct(public $a { get => ...; })

    def lex(self, text: str, offset: int) -> List[_Tok]:
        lexer = PhpLexer(text, self.short)
        toks, out, i, end = lexer.tokens(self.page), [], 0, len(text) + offset
        self.lost = self.lost or lexer.lost
        while i < len(toks):
            tok = toks[i]
            i += 1
            if tok.text == "#" and i < len(toks) and toks[i].text == "[":           # #[What("this is")]: it says something, and does nothing
                deep, begin = 0, i
                while i < len(toks):
                    deep += (toks[i].text == "[") - (toks[i].text == "]")
                    i += 1
                    if not deep:
                        break
                if any(one.text == "(" for one in toks[begin:i]):   # (whoever asks for it gets  new What("this is"))
                    aside, deep = [], 0
                    for one in toks[begin:i]:
                        begins = aside and aside[-1].text in ("[", ",") and deep == 1
                        aside += [_Tok(one.start + offset, one.start + offset, "new", False, True)] if begins and one.text != "]" else []
                        aside.append(_Tok(one.start + offset, one.end + offset, one.text, one.nl, one.sp))
                        deep += (one.text in ("[", "(", "{")) - (one.text in ("]", ")", "}"))
                    self.asides.append(aside)
                continue
            tok.start, tok.end = tok.start + offset, tok.end + offset
            out.append(tok)
        out += [_Tok(end, end, "", True, True)] * 3
        self.marked(out)
        return out

    def marked(self, toks: List[_Tok]) -> None:
        """Which brackets hold something that is left out, f(?, "a"), and which more than one thing, clone($a, ["b" => 1])"""
        opened: List[Tuple[_Tok, bool]] = []
        for i, tok in enumerate(toks):
            word = tok.text
            if word in ("(", "[", "{"):
                opened.append((tok, i > 0 and toks[i - 1].text.lower() == "clone"))
            elif word in (")", "]", "}"):
                if opened:
                    opened.pop()
            elif not opened or opened[-1][0].text != "(":
                pass
            elif word == "," and opened[-1][1]:
                self.rows.add(opened[-1][0])
            elif word == "?" and toks[i + 1].text in (",", ")") or word == "..." and toks[i + 1].text == ")" and toks[i - 1].text != "(":
                self.waits.add(opened[-1][0])

    def read(self) -> Node:
        body = []
        while self.t.text:
            before = self.i
            body.append(self.statement())
            self.i = max(self.i, before + 1) if self.t.text else self.i
        while self.asides:
            toks = self.asides.pop()
            self.toks, self.i = toks + [_Tok(toks[-1].end, toks[-1].end, "", True, True)] * 3, 0
            self.marked(self.toks)
            body.append(self.statement_of(self.expr()))
        return self.finish(body)

    def finish(self, body: List[Node]) -> Node:
        tree = super().finish(self.lasting + body)
        tree._fields["strict"] = self.strict
        _own_names(tree)
        _as_values(tree)
        return tree

    # -- statements -------------------------------------------------------------------------------------------------------

    def block(self) -> Node:
        """{ ... }"""
        first = self.t
        body: List[Node] = []
        if self.eat("{"):
            while self.t.text not in ("", "}"):
                before = self.i
                body.append(self.statement())
                self.i = max(self.i, before + 1) if self.t.text else self.i
            self.eat("}")
        return self.make("BlockStatement", first, body=body)

    def body(self, *ends: str) -> Node:
        """A statement, a block, or  : ... endif;"""
        if not self.eat(":"):
            return self.statement()
        first, body = self.t, []
        while self.t.text and self.t.text.lower() not in ends:
            before = self.i
            body.append(self.statement())
            self.i = max(self.i, before + 1) if self.t.text else self.i
        return self.make("BlockStatement", first, body=body)

    def looped(self, end: str) -> Node:
        """The body of a loop. In the other notation a word ends it, which belongs to this loop alone:  for (...): while (...) { } endfor;"""
        other, body = self.t.text == ":", self.body(end)
        self.i += other and self.t.text.lower() == end
        return body

    def condition(self) -> Node:
        if not self.eat("("):
            return self.make("Unknown", self.t)
        node = self.expr()
        while self.t.text not in ("", ")", "{", ";"):
            self.take()
        self.eat(")")
        return node

    def statement(self) -> Node:
        self.depth += 1
        try:
            if self.depth > _DEEP:
                first, self.lost = self.t, True
                self.skip_group()
                return self.make("Unknown", first)
            return self.statement_()
        finally:
            self.depth -= 1

    def statement_(self) -> Node:
        first = self.t
        word = first.text.lower()
        if word == "{":
            return self.block()
        if word == ";":
            self.take()
            return self.make("EmptyStatement", first)
        if word in ("if", "elseif") and self.word(1) == "(":
            self.take()
            test = self.condition()
            closed = self.t.text == ":"
            then = self.body("elseif", "else", "endif")
            other = None
            if self.t.text.lower() == "elseif" or self.t.text.lower() == "else" and self.word(1).lower() == "if":
                self.i += self.t.text.lower() == "else"
                other = self.statement()
            elif self.t.text.lower() == "else":
                self.take()
                other = self.body("endif")
            if closed and self.t.text.lower() == "endif":
                self.take()
            return self.make("IfStatement", first, test=test, consequent=then, alternate=other)
        if word == "while" and self.word(1) == "(":
            self.take()
            test = self.condition()
            body = self.looped("endwhile")
            return self.make("WhileStatement", first, test=test, body=body)
        if word == "do":
            self.take()
            body = self.statement()
            self.i += self.t.text.lower() == "while"
            return self.make("DoWhileStatement", first, body=body, test=self.condition())
        if word == "for" and self.word(1) == "(":
            return self.for_(first)
        if word == "foreach" and self.word(1) == "(":
            return self.foreach(first)
        if word == "switch" and self.word(1) == "(":
            self.take()
            subject, cases = self.condition(), []
            closes = "endswitch" if self.t.text == ":" else "}"
            self.take()
            while self.t.text and self.t.text.lower() != closes:
                begun, body, default = self.i, [], self.t.text.lower() == "default"
                if self.t.text.lower() in ("case", "default"):
                    if self.take().text.lower() == "case":
                        body.append(self.statement_of(self.expr()))
                    self.i += self.t.text in (":", ";")
                while self.t.text and self.t.text.lower() not in ("case", "default", closes):
                    before = self.i
                    body.append(self.statement())
                    self.i = max(self.i, before + 1) if self.t.text else self.i
                cases.append(self.make("BlockStatement", self.toks[begun], body=body, default=default))
                self.i = max(self.i, begun + 1)
            self.take()
            return self.make("SwitchStatement", first, discriminant=subject, cases=cases)
        if word in ("return", "echo", "print", "throw"):
            self.take()
            values = []
            while self.t.text not in ("", ";", "}"):
                before = self.i
                values.append(self.expr())
                if not self.eat(",") or self.i == before:
                    break
            self.end()
            if word == "return":
                return self.make("ReturnStatement", first, argument=self.gives[1] if self.gives is not None and self.gives[0] is self.scope else values[0] if values else None)
            return self.make("BlockStatement", first, body=[self.statement_of(one) for one in values], said=word)
        if word in ("break", "continue", "goto"):
            self.take()
            far = self.t.text not in ("", ";", "}")                 # break 2;
            to, many = self.t.text, int(self.t.text) if self.t.text.isdigit() else 1
            while self.t.text not in ("", ";", "}"):
                self.take()
            self.end()
            return self.make({"continue": "ContinueStatement", "break": "BreakStatement"}.get(word, "GotoStatement"), first, far=far, many=many, to=to)
        if word == "global":
            self.take()
            while self.t.text[:1] == "$" or self.t.text == ",":
                name = self.take().text
                if name != ",":
                    self.scope.names[name] = self.root.bind(name)
            return self.make("EmptyStatement", first)
        if word == "static" and self.word(1)[:1] == "$":
            self.take()
            while self.t.text not in ("", ";", "}"):                # (it is made once, and lives on: as if it stood outside)
                tok = self.take()
                own = self.scope.names[tok.text] = Bind(tok.text)
                given = self.expr() if self.eat("=") else Node("Literal", tok, tok, {"value": None, "raw": "null", "escaped": False})
                here = Node("Name", tok, tok, {})
                here.start = here.end = -1
                for one in jh_jsparse.walk(given):
                    if one.kind in ("ArrayExpression", "ObjectExpression", "NewExpression"):
                        one.start = one.end = -1
                self.lasting.append(self.statement_of(self.assignment(here, Node("Identifier", here, here, {"name": tok.text, "bind": own}), "=", given)))
                self.own_lasting[-1].append(self.lasting[-1].expression)
                if not self.eat(","):
                    break
            self.end()
            return self.make("EmptyStatement", first)
        if word == "try":
            self.take()
            block, handlers, last, which = self.block(), [], None, []
            while self.t.text.lower() in ("catch", "finally"):
                how, begun = self.take(), self.i
                if self.t.text == "(":
                    self.skip_group()
                if how.text.lower() == "catch":                     # (A | B $e)
                    inside = [tok for tok in self.toks[begun:self.i] if re.match(r"[\\$A-Za-z_\x80-\U0010ffff]", tok.text)]
                    names = [self.variable(tok, tok.text, self.scope.bind(tok.text)) for tok in inside if tok.text[0] == "$"]
                    which.append((tuple(tok.text.lower().lstrip("\\") for tok in inside if tok.text[0] != "$"), names[0] if names else None))
                    handlers.append(self.block())
                else:
                    last = self.block()
            return self.make("TryStatement", first, block=block, handlers=handlers, finalizer=last, which=tuple(which))
        if word == "function" and re.match(r"&?[A-Za-z_\x80-\xff]", self.word(1) if self.word(1) != "&" else self.word(2)):
            self.take()
            linked = self.eat("&")
            tok = self.take()
            name = tok.text.lower()
            node, begun = self.declared(first, tok, name), self.i
            node._fields["linked"] = linked
            if name in self.by_ref and self.gives is None and self.t is not first:
                self.i = self.toks.index(tok) + 1                   # and once more, as a function that gives what it has changed
                scope = Scope()
                refs = [one.text for one in self.toks[self.i:self.i + 200] if one.text[:1] == "$" and len(one.text) > 1]
                signs = [i for i in range(self.i, min(self.i + 200, len(self.toks) - 1)) if self.toks[i].text == "&"]
                if refs and signs:
                    text = self.toks[signs[0] + 1].text
                    self.gives = scope, self.variable(tok, text, scope.names.setdefault(text, Bind(text)))
                    twin = self.declared(first, tok, name + "\x01", scope)
                    twin.body._fields["body"].append(self.make("ReturnStatement", tok, argument=self.gives[1]))
                    self.gives, self.i = None, begun
                    return self.make("BlockStatement", first, body=[node, twin])
                self.i = begun
            return node
        if word in ("abstract", "final", "readonly", "class", "interface", "trait", "enum") and re.match(r"[A-Za-z_\x80-\xff]", self.word(1)) and self.word(1).lower() not in ("instanceof",):
            while self.t.text.lower() in ("abstract", "final", "readonly"):
                self.take()
            if self.t.text.lower() in ("class", "interface", "trait", "enum"):
                how, tok = self.take().text.lower(), self.take()
                before, self.trait = self.trait, (self.space + "\\" if self.space else "") + tok.text if how == "trait" else ""
                made = self.class_rest(first, self.variable(tok, tok.text, self.constant("class " + tok.text.lower())))
                self.trait = before
                return made
        if word == "namespace" and self.word(1) not in ("\\", "("):
            self.take()
            self.space, self.used, self.used_too = "", {}, {}
            while self.t.text not in ("", ";", "{"):
                self.space += self.take().text
            return self.block() if self.t.text == "{" else self.make("EmptyStatement", first)
        if word == "use":
            self.take()
            self.names_used()
            return self.make("EmptyStatement", first)
        if word == "declare":
            while self.t.text not in ("", ";", "{"):
                if self.take().text.lower() == "strict_types" and self.t.text == "=":
                    self.strict = self.word(1) == "1"
            self.eat(";")
            return self.make("EmptyStatement", first)
        if word == "const":
            self.take()
            made = []
            while re.match(r"[A-Za-z_\x80-\xff]", self.t.text):
                tok = self.take()
                if self.eat("="):
                    made.append(self.statement_of(self.assignment(tok, self.variable(tok, tok.text, self.constant(tok.text)), "=", self.expr())))
                if not self.eat(","):
                    break
            self.end()
            return self.make("BlockStatement", first, body=made)
        if self.word(1) == ":" and re.fullmatch(r"[A-Za-z_\x80-\xff][\w\x80-\xff]*", first.text) and word not in ("default", "else", "parent", "self", "static"):
            self.i += 2                                             # where a goto leads
            return self.make("EmptyStatement", first, label=first.text)
        node = self.expr()
        self.end()
        return self.statement_of(node)

    def end(self) -> None:
        self.eat(";")

    def constant(self, name: str) -> Bind:
        return self.constants.setdefault(name.lstrip("\\"), Bind(name))

    def for_(self, first: _Tok) -> Node:
        self.i += 2
        parts: List[List[Node]] = [[], [], []]
        for part in parts:
            while self.t.text not in ("", ";", ")"):
                before = self.i
                part.append(self.expr())
                if not self.eat(",") or self.i == before:
                    break
            while self.t.text not in ("", ";", ")"):
                self.take()
            if not self.eat(";"):
                break
        self.eat(")")
        body = self.looped("endfor")
        init, test, step = parts
        for i, one in enumerate(step):
            if one.kind == "AssignmentExpression" and one.operator == "=" and one.left.kind == "Identifier" and one.right.kind == "BinaryExpression" and \
                    one.right.operator in ("plus", "-") and one.right.left.kind == "Identifier" and one.right.left.bind is one.left.bind:
                step[i] = Node("AssignmentExpression", one, one, {"left": one.left, "operator": "+=" if one.right.operator == "plus" else "-=", "right": one.right.right,
                                                                    "sum": True})   # (+= is what .= is, elsewhere in this tree)
        if init and all(one.kind == "AssignmentExpression" and one.operator == "=" and one.left.kind == "Identifier" for one in init) and len(test) == 1 and len(step) == 1:
            begin = Node("VariableDeclaration", init[0], init[-1], {"declarations": [Node("VariableDeclarator", one, one, {"id": one.left, "init": one.right}) for one in init]})
            return self.make("ForStatement", first, init=begin, test=test[0], update=step[0], body=body)
        return self.make("BlockStatement", first, body=[self.statement_of(one) for one in init] + [
            self.make("WhileStatement", first, test=test[0] if test else None, body=body, more=test[1:] + step)])

    def foreach(self, first: _Tok) -> Node:
        """foreach ($a as $k => $v)"""
        self.i += 2
        row = self.expr()
        self.i += self.t.text.lower() == "as"
        same = self.eat("&")
        target = value = self.pattern(self.expr(4))
        if self.eat("=>"):
            same = self.eat("&")
            value = self.pattern(self.expr(4))
            target = Node("ArrayPattern", target, value, {"elements": [target, value]})
            row = Node("Pairs", row, row, {"argument": row, "back": False})
            key = target.elements[0]
        elif same and value.kind == "Identifier":                   # foreach ($a as &$v): as with a key, and $a[$key] = $v at the end
            key = self.variable(value, value.name + "\x01", self.scope.names.setdefault(value.name + "\x01", Bind(value.name + "\x01")))
            target = Node("ArrayPattern", value, value, {"elements": [key, value]})
            row = Node("Pairs", row, row, {"argument": row, "back": False})
        else:
            row = Node("Rows", row, row, {"argument": row})
        while self.t.text not in ("", ")", "{", ";"):
            self.take()
        self.eat(")")
        body = self.looped("endforeach")
        if same and row.kind == "Pairs" and value.kind == key.kind == "Identifier" and row.argument.kind in ("Identifier", "MemberExpression"):
            again = [self.variable(one, one.name, one.bind) if one.kind == "Identifier" else one for one in (row.argument, key, value)]
            body = self.make("BlockStatement", first, body=[body, self.statement_of(self.assignment(value, self.member(value, again[0], again[1], True), "=", again[2]))], back=True)
        made = self.loop(first, target, row, body)
        made._fields["linked"] = same
        return made

    def params(self) -> Tuple[List[Node], List[Node]]:
        """(?string $a = "x", ...$rest): the parameters, and what those of a constructor put into the object"""
        out: List[Node] = []
        made: List[Node] = []
        if not self.eat("("):
            return out, made
        rest = kept = ref = False
        kinds: List[str] = []                                       # ?int, string|array
        while self.t.text not in ("", ")"):
            tok = self.take()
            ref = ref or tok.text == "&"
            rest = rest or tok.text == "..."
            kept = kept or tok.text.lower() in ("public", "private", "protected", "readonly", "final")
            if tok.text[:1] == "$" and len(tok.text) > 1:
                node = self.variable(tok, tok.text, self.scope.names.setdefault(tok.text, Bind(tok.text)))
                if kept:
                    owner = Node("ThisExpression", tok, tok, {})
                    made.append(self.statement_of(self.assignment(tok, self.member(tok, owner, self.name_node(tok, tok.text[1:]), False), "=",
                                                                  self.variable(tok, tok.text, self.scope.names[tok.text]))))
                if self.eat("="):
                    node = self.make("AssignmentPattern", tok, left=node, right=self.expr())
                out.append(self.make("RestElement", tok, argument=node) if rest else node)
                while self.t.text not in ("", ",", ")") and not (kept and self.t.text == "{"):
                    self.take()
                if ref:
                    node._fields["ref"] = True
                out[-1]._fields["fits"] = tuple(kinds)
                if self.t.text == "{":                              # public string $a { set => strtolower($value); }
                    self.own_hooks += self.hooks(tok)
                rest = kept = ref = False
                kinds = []
            elif tok.text in ("(", "["):
                self.i -= 1
                self.skip_group()
            elif re.match(r"[\\\w?|\x80-\xff]", tok.text) and not kept or tok.text in ("?", "|"):
                kinds.append(tok.text.lower().lstrip("\\"))
        self.eat(")")
        return out, made

    def function_rest(self, first: _Tok, scope: Scope, arrow: bool = False) -> Node:
        """What stands behind  function name  or  fn"""
        held, self.scope = self.scope, scope
        self.own_lasting.append([])
        params, made = self.params()
        taken: Dict[Bind, None] = {}                                # use ($a), but not use (&$a)
        shared: Dict[Bind, None] = {}
        if self.t.text.lower() == "use" and self.word(1) == "(":
            self.i += 2
            while self.t.text not in ("", ")"):
                ref, name = self.eat("&"), self.take().text
                if name[:1] == "$":
                    scope.names[name] = held.bind(name)
                    (shared if ref else taken)[scope.names[name]] = None
            self.eat(")")
        gives = []
        if self.eat(":"):                                           # : ?string
            while self.t.text not in ("", "{", ";", "=>", ")", ","):
                gives.append(self.take().text.lower().lstrip("\\"))
        if arrow and self.eat("=>"):
            body = self.expr()                                      # (all of it:  fn() => $a and $b)
        elif self.t.text == "{":
            body = self.block()
            if made:
                body._fields["body"][:0] = made
        else:
            body = self.make("BlockStatement", self.t, body=[])
            self.eat(";")
        self.scope = held
        node = self.function(first, params, body, arrow and body.kind != "BlockStatement")
        if isinstance(scope, _Taking):                              # fn() => $a: that is one of its own as well
            taken.update(scope.taken)
        node._fields["taken"], node._fields["shared"], node._fields["lasting"] = taken, shared, tuple(self.own_lasting.pop())
        node._fields["gives"], node._fields["own_scope"] = tuple(gives), scope
        if "..." in scope.names:
            node._fields["all_given"] = self.variable(first, "...", scope.names["..."])
        return node

    def hooks(self, field: _Tok) -> List[Node]:
        """{ get => ...; set(string $v) { ... } }: what reading $this->field gives, and what writing it does"""
        out: List[Node] = []
        name = field.text.lstrip("$")
        self.eat("{")
        while self.t.text not in ("", "}"):
            tok = self.take()
            how = tok.text.lower()
            if how not in ("get", "set") or self.t.text not in ("{", "=>", "("):
                continue
            scope = Scope()
            given = self.variable(tok, "$value", scope.bind("$value"))
            made = self.function_rest(tok, scope, True)
            self.eat(";")
            if how == "set":
                if not made.params:
                    given._fields["fits"] = ()
                    made._fields["params"] = [given]
                if made.body.kind != "BlockStatement":
                    owner = Node("ThisExpression", tok, tok, {})
                    set_to = self.statement_of(self.assignment(tok, self.member(tok, owner, self.name_node(field, name), False), "=", made.body))
                    made.kind, made._fields["body"] = "FunctionExpression", self.make("BlockStatement", tok, body=[set_to])
            out.append(self.make("MethodDefinition", tok, key=self.name_node(field, name), value=made, marks=frozenset(), method_kind=how))
        self.eat("}")
        return out

    def names_used(self) -> None:
        """use A\\B, A\\C as D;  use A\\{B, C as D};"""
        before, said, other, kind, whole_kind = "", "", "", "", ""
        while True:
            word = self.t.text
            if word in ("", ";", ",", "}"):
                if said:
                    name, short = (before + said).lstrip("\\"), (other or said.rpartition("\\")[2])
                    if kind or whole_kind:
                        self.used_too[kind or whole_kind, short if (kind or whole_kind) == "const" else short.lower()] = name.rpartition("\\")[2]
                    else:
                        self.used[short.lower()] = name
                said = other = kind = ""
                if word in ("", ";"):
                    break
            elif word == "{":
                before, said = said, ""
            elif word.lower() in ("function", "const") and not said:
                kind = word.lower()
                whole_kind = whole_kind or (kind if not before else "")
            elif word.lower() == "as":
                other = self.word(1)
                self.take()
            else:
                said = said + word if said[-1:] == "\\" else word
            self.take()
        self.eat(";")

    def class_bind(self, name: str) -> Bind:
        """A class goes by the last part of its name"""
        low = name.lower().lstrip("\\")
        return self.constant("class " + self.used.get(low, low).lower().rpartition("\\")[2])

    def class_name(self, tok: _Tok, word: str) -> Node:
        node = self.variable(tok, self.of_class(word), self.class_bind(word))
        node._fields["full"] = self.in_full(word)
        return node

    def of_class(self, name: str) -> str:
        """What it is called where it was made: use ReflectionFunction as F;  new F("a")"""
        return self.used.get(name.lower(), name)

    def in_full(self, name: str) -> str:
        """The name of a class as PHP says it: with its namespace"""
        first, _, rest = name.partition("\\")
        if not first:
            return rest
        if first.lower() == "namespace" and rest:
            return (self.space + "\\" if self.space else "") + rest
        if first.lower() in self.used:
            return self.used[first.lower()] + ("\\" + rest if rest else "")
        return (self.space + "\\" if self.space else "") + name

    def class_rest(self, first: _Tok, name: Optional[Node]) -> Node:
        parent, others, how = None, [], ""
        while self.t.text not in ("", "{", ";"):
            word = self.take().text.lower()
            how = word if word in ("extends", "implements") else how
            if word == "extends" and re.match(r"[\\\w\x80-\xff]", self.t.text):
                parent = self.variable(self.t, self.of_class(self.t.text), self.class_bind(self.t.text))
            elif how and word != how and re.match(r"[\\\w\x80-\xff]", word):
                others.append(word.lstrip("\\"))
        members: List[Node] = []
        traits: List[str] = []
        mixed: List[Node] = []                                      # the same, as names of classes
        aliases: List[Tuple[str, str]] = []
        whose: List[Tuple[str, str, str]] = []                      # T::a as b: (t, a, b); T::a instead of U's: (u, a, "")
        declared: List[Tuple[str, FrozenSet[str]]] = []             # public $a;
        marks: Set[str] = set()
        begun = self.t
        self.eat("{")
        while self.t.text not in ("", "}"):
            tok = self.t
            word = tok.text.lower()
            if word == "function":
                self.take()
                linked = self.eat("&")
                name_tok = self.take()
                name_tok.text = name_tok.text.lower()
                made = self.function_rest(tok, Scope())
                made._fields["linked"] = linked
                bind = self.functions.setdefault("->" + name_tok.text.lower(), Bind(name_tok.text))
                made._fields["id"] = self.variable(name_tok, name_tok.text, bind)
                members.append(self.make("MethodDefinition", tok, key=self.name_node(name_tok, name_tok.text), written=name_tok.text, value=made, marks=frozenset(marks),
                                         method_kind="constructor" if name_tok.text.lower() == "__construct" else "method"))
                members, self.own_hooks = members + self.own_hooks, []
                marks = set()
            elif word in ("const", "case") or tok.text[:1] == "$":
                self.i += word in ("const", "case")
                while word == "const" and re.match(r"[\w\\?|\x80-\xff]", self.word(1)):     # const string A = ...
                    self.take()
                while re.match(r"[$A-Za-z_]", self.t.text):
                    name_tok = self.take()
                    value = self.expr() if self.eat("=") else None
                    if value is not None:
                        members.append(self.make("PropertyDefinition", name_tok, key=self.name_node(name_tok, name_tok.text.lstrip("$")), value=value, how=word if word == "case" else
                                                 "const" if word == "const" else "", marks=frozenset(marks)))
                    else:
                        declared.append((("case " if word == "case" else "static " if "static" in marks else "") + name_tok.text.lstrip("$"), frozenset(marks)))
                    if self.t.text == "{":                          # { get => ...; }
                        members += self.hooks(name_tok)
                    if not self.eat(","):
                        break
                self.eat(";")
                marks = set()
            elif word == "use":
                self.take()
                while self.t.text not in ("", ";", "{", "}"):
                    if self.t.text != ",":
                        traits.append(self.t.text.lower().lstrip("\\"))
                        mixed.append(self.class_name(self.t, self.t.text))
                    self.take()
                if self.t.text == "{":                              # { a as b; }
                    begins = self.i
                    self.skip_group()
                    row = [tok.text for tok in self.toks[begins:self.i]]
                    for i, one in enumerate(row[1:-1], 1):
                        if one.lower() == "as":
                            named = [x for x in row[i + 1:i + 3] if re.match(r"[\w\x80-\xff]", x) and x.lower() not in ("public", "private", "protected")]
                            aliases += [(row[i - 1].lower(), named[0].lower())] if named else []
                            whose += [(row[i - 3].lower().lstrip("\\") if row[i - 2] == "::" else "", row[i - 1].lower(), named[0].lower())] if named else []
                        elif one.lower() == "insteadof":
                            for x in row[i + 1:]:
                                if x == ";":
                                    break
                                whose += [(x.lower().lstrip("\\"), row[i - 1].lower(), "")] if x != "," else []
                marks = set()
            else:
                if self.word(1) != "(":                             # (private(set) string $a can be read by everybody)
                    marks.add(word)
                self.take()
                if self.t.text == "(":
                    self.skip_group()
        self.eat("}")
        return self.make("ClassDeclaration", first, id=name, space=self.space, parent=parent, body=self.make("ClassBody", begun, body=members), others=tuple(others), traits=tuple(traits),
                         aliases=tuple(aliases), mixed=mixed, whose=tuple(whose), declared=tuple(declared), begins=first.text.lower())

    # -- expressions ------------------------------------------------------------------------------------------------------

    def expr(self, low: int = 0) -> Node:
        self.depth += 1
        try:
            if self.depth > _DEEP:
                first, self.lost = self.t, True
                self.skip_group()
                return self.make("Unknown", first)
            return self.expr_(low)
        finally:
            self.depth -= 1

    def expr_(self, low: int) -> Node:
        first = self.t
        left = self.prefix()
        while True:
            sign = self.t.text if self.t.text in _PHP_POWER or self.t.text in _PHP_SETS else self.t.text.lower()
            if sign in _PHP_SETS and left.kind in self.lvalues:
                self.take()
                same = self.eat("&")
                right = self.expr(4)
                how = _PHP_SETS[sign]
                if left.kind == "Push":                             # $a[] = x
                    owner = left.argument
                    left = self.make("CallExpression", first, callee=self.member(first, owner, self.name_node(first, "push"), False), arguments=[right], adds=True)
                elif how in ("=", "+=", "??="):
                    left = self.assignment(first, self.pattern(left) if how == "=" else left, how, right)
                    left._fields["same"] = same
                elif left.kind == "Identifier":
                    again = self.variable(left, left.name, left.bind)
                    left = self.assignment(first, left, "=", self.make("BinaryExpression", first, left=again, operator="plus" if how == "+" else how, right=right))
                elif left.kind == "MemberExpression":
                    left = self.assignment(first, left, ("plus" if how == "+" else how) + "=", right)
                else:
                    left = self.make("Unknown", first, parts=[left, right])
                continue
            power = _PHP_POWER.get(sign)
            if power is None or power <= low and not (power == low and sign in ("??", "**")):
                return left
            self.take()
            if sign == "?" and self.eat(":") or sign == "?:":
                left = self.make("LogicalExpression", first, operator="||", left=left, right=self.expr(power), short=True)
            elif sign == "?":
                then = self.expr(4)
                self.eat(":")
                left = self.make("ConditionalExpression", first, test=left, consequent=then, alternate=self.expr(power))
            elif sign == ".":
                right = self.expr(power)
                parts = left.parts if left.kind == "Joined" and left.dots else [left]
                left = self.make("Joined", first, parts=parts + [right], dots=True)
            elif sign == "|>":
                left = self.piped(first, left, self.expr(power))
            elif sign in ("??", "||", "&&", "or", "and"):
                right = self.expr(power - (sign == "??"))
                left = self.make("LogicalExpression", first, operator={"or": "||", "and": "&&"}.get(sign, sign), left=left, right=right)
            else:
                right = self.expr(power - (sign == "**"))
                left = self.make("BinaryExpression", first, left=left, operator={"+": "plus", "<>": "!=", "<=>": "-"}.get(sign, sign), right=right, said=sign)

    def piped(self, first: _Tok, value: Node, to: Node) -> Node:
        """$a |> f(...)  is  f($a),  and so is  $a |> "f" """
        itself = to.kind == "CallExpression" and to._fields.get("itself")
        callee = to.callee if itself else to
        if not itself and (callee.kind == "Identifier" and callee.name[:1] != "$" or callee.kind == "MemberExpression" and not callee._fields.get("item")):
            callee = self.make("ParenthesizedExpression", callee, expression=callee)            # (what F or $a->f holds, and not the function of that name)
        return self.make("CallExpression", first, callee=callee, arguments=[value], scope=self.scope, itself=False, pipe=(to,), bare=not itself)

    def partly(self, first: _Tok, callee: Node) -> Node:
        """f(?, "a")  is  fn($x) => f($x, "a"),  and  f("a", ...)  is  fn(...$x) => f("a", ...$x)"""
        held, scope = self.scope, _Taking(self.scope)
        self.scope = scope
        for one in jh_jsparse.walk(callee):
            if one.kind == "Identifier" and one.name[:1] == "$":
                scope.bind(one.name)
        before, self.left_out = self.left_out, []
        args = self.arguments()
        params, self.left_out = self.left_out, before
        body = self.make("CallExpression", first, callee=callee, arguments=args, scope=scope, itself=False)
        self.scope = held
        node = self.function(first, params, body, True)
        node._fields.update(taken=dict(scope.taken), shared={}, lasting=(), gives=(), own_scope=scope)
        self.itself = False
        return node

    def one_left_out(self, tok: _Tok, rest: bool) -> Node:
        name = "$\x01%d" % len(self.left_out)
        bind = self.scope.names.setdefault(name, Bind(name))
        param = self.variable(tok, name, bind)
        self.left_out.append(self.make("RestElement", tok, argument=param) if rest else param)
        self.left_out[-1]._fields["fits"] = ()
        return self.variable(tok, name, bind)

    def clone_with(self, tok: _Tok) -> Node:
        """clone($a, ["b" => 1]): a copy in which some fields are set"""
        args = self.arguments()
        args.sort(key=lambda one: one._fields.get("named", "") == "withProperties")
        name = "$\x01clone%d" % tok.start
        bind = self.scope.names.setdefault(name, Bind(name))

        def copy() -> Node:
            return self.variable(tok, name, bind)
        body = [self.statement_of(self.assignment(tok, copy(), "=", self.make("Copy", tok, argument=args[0], cast="clone")))]
        for more in args[1:2]:
            if more.kind == "ObjectExpression" and all(one.kind == "Property" for one in more.properties):
                body += [self.statement_of(self.assignment(tok, self.member(tok, copy(), one.key if one.computed or not isinstance(one.key.value, str) else self.name_node(one.key, one.key.value),
                                                                            one.computed or not isinstance(one.key.value, str)), "=", one.value)) for one in more.properties]
            else:                                                   # foreach ($more as $k => $v) $copy->{$k} = $v
                key, value = (self.variable(tok, name + one, self.scope.names.setdefault(name + one, Bind(name + one))) for one in "kv")
                target = Node("ArrayPattern", tok, tok, {"elements": [key, value]})
                again = [self.variable(tok, one.name, one.bind) for one in (key, value)]
                body.append(self.loop(tok, target, Node("Pairs", more, more, {"argument": more, "back": False}),
                                      self.statement_of(self.assignment(tok, self.member(tok, copy(), again[0], True), "=", again[1]))))
        made = copy()
        return self.make("Valued", tok, body=[*body, self.statement_of(made)], tails=(made,), clones=(args[0], args[1] if args[1:] else None))

    def pattern(self, node: Node) -> Node:
        """[$a, "k" => $b] on the left of a ="""
        if node.kind == "ArrayExpression":
            return Node("ArrayPattern", node, node, {"elements": [None if one is None else self.pattern(one) for one in node.elements]})
        if node.kind == "ObjectExpression":
            return Node("ObjectPattern", node, node, {"properties": [Node("Property", p, p, {**p._fields, "value": self.pattern(p.value)}) if p.kind == "Property" else p
                                                                     for p in node.properties]})
        return node

    def prefix(self) -> Node:
        tok = self.take()
        word, low = tok.text, tok.text.lower()
        first = word[:1]
        if first == "$" and len(word) > 1:
            node = Node("ThisExpression", tok, tok, {}) if word == "$this" else self.global_(tok) if word == "$GLOBALS" and self.t.text == "[" else \
                self.variable(tok, word, self.scope.bind(word))
        elif first in "'\"" and len(word) > 1 or word[:3] == "<<<" and len(word) > 3:
            node = self.quoted(tok)
        elif first == "`" and len(word) > 1:                        # what a program says
            node = self.make("Unknown", tok, parts=[self.quoted(tok)])
        elif word == "(":
            if self.t.text.lower() in _PHP_CASTS and self.word(1) == ")":
                kind = self.take().text.lower()
                self.take()
                inner = self.expr(20)
                if kind in ("array", "object"):
                    return self.make("Copy", tok, argument=inner, cast=kind)
                if kind not in ("int", "integer", "void"):
                    if "cast" in inner._fields:                     # (string) (bool) $a
                        inner = self.make("ParenthesizedExpression", tok, expression=inner)
                    inner._fields["cast"] = kind
                return inner if kind not in ("int", "integer") else self.make("CallExpression", tok, callee=self.called(tok, "intval"), arguments=[inner])
            inner = self.expr()
            while self.t.text not in ("", ")", ";", "}"):
                self.take()
            self.eat(")")
            node = self.make("ParenthesizedExpression", tok, expression=inner)
        elif word == "[" or low in ("array", "list") and self.t.text == "(":
            self.i += word != "["
            node = self.array(tok, "]" if word == "[" else ")")
        elif word == "$":                                           # $$a, ${"a"}
            if self.eat("{"):
                inner = self.expr()
                self.eat("}")
            else:
                inner = self.prefix_only()
            node = self.make("NameOf", tok, argument=inner, scope=self.scope, sign="$")
        elif word in ("@", "&", "+"):
            inner = self.expr(20)
            if word == "+":
                if "cast" in inner._fields:
                    inner = self.make("ParenthesizedExpression", tok, expression=inner)
                inner._fields["cast"] = "number"
            return inner
        elif word in ("-", "~", "!"):
            return self.make("UnaryExpression", tok, operator=word, argument=self.expr(19 if word == "!" else 20))
        elif word in ("++", "--"):
            return self.make("UpdateExpression", tok, operator=word, argument=self.expr(20), prefix=True)
        elif low == "clone" and self.t in self.rows:                # clone($a, ["b" => 1])
            node = self.clone_with(tok)
        elif low == "clone" and self.t.text == "(" and self.word(1) == "..." and self.word(2) == ")":
            self.i += 3
            held, self.scope = self.scope, Scope()
            before, self.left_out = self.left_out, []
            copied = self.make("Copy", tok, argument=self.one_left_out(tok, False), cast="clone")
            node = self.function(tok, self.left_out, copied, True)
            self.left_out = before
            node._fields.update(taken={}, shared={}, lasting=(), gives=(), own_scope=self.scope)
            self.scope = held
        elif low in ("clone", "print", "throw", "include", "include_once", "require", "require_once", "yield"):
            how = low
            if low == "yield" and self.t.text.lower() == "from":
                self.take()
                how = "yield from"
            if self.t.text in ("", ";", ")", ",", "]"):
                return self.make("Unknown", tok, how=how)
            parts = [self.expr(22 if low == "clone" else 4 if low in ("print", "yield") else 0)]
            if how == "yield" and self.eat("=>"):                   # yield $key => $value
                parts.append(self.expr(4))
            return self.make("Copy", tok, argument=parts[0], cast="clone") if low == "clone" else self.make("Unknown", tok, parts=parts, how=how)
        elif low == "static" and self.t.text.lower() in ("function", "fn"):
            return self.prefix()
        elif low == "function":
            self.eat("&")
            node = self.function_rest(tok, Scope())
        elif low == "fn" and self.t.text in ("(", "&"):
            self.eat("&")
            node = self.function_rest(tok, _Taking(self.scope), True)
        elif low == "new":
            node = self.new(tok)
        elif low == "match" and self.t.text == "(":
            node = self.match(tok)
        elif low in ("true", "false", "null"):
            node = Node("Literal", tok, tok, {"value": None, "raw": low, "escaped": False})
        elif first in "0123456789":
            node = self.number(tok)
        elif first == "\\" or first.isalpha() or first == "_" or first > "\x7f":
            if self.t.text == "::" or self.t.text.lower() == "instanceof" or low in ("self", "parent", "static"):
                node = Node("ThisExpression", tok, tok, {"said": low}) if low in ("self", "parent", "static") else self.class_name(tok, word)
            elif self.t.text == "(":
                last = low.rpartition("\\")[2]
                node = self.called(tok, self.used_too.get(("function", last), last).lower() if last == low else last)
                if node.name != last:
                    node._fields["other"] = last                    # use function f as g;  g()
            else:
                word = self.used_too.get(("const", word), word)
                node = self.variable(tok, word, self.constant(word.rpartition("\\")[2])) if low != "__trait__" else self.literal(tok, self.trait)
                if low[:2] == "__" and self.space:
                    node._fields["space"] = self.space
        else:
            if word in (")", "]", "}", ";", ",") and self.i:
                self.i -= 1                                         # (it belongs to somebody else)
            return Node("Unknown", tok, tok, {})
        return self.postfix(tok, node)

    def prefix_only(self) -> Node:
        """$$a["k"] is ${$a}["k"]"""
        tok = self.take()
        if tok.text == "$":
            return self.make("NameOf", tok, argument=self.prefix_only(), scope=self.scope, sign="$")
        return self.variable(tok, tok.text, self.scope.bind(tok.text)) if tok.text[:1] == "$" else Node("Unknown", tok, tok, {})

    def global_(self, tok: _Tok) -> Node:
        """$GLOBALS["a"]"""
        self.eat("[")
        inner = self.expr()
        self.eat("]")
        if inner.kind == "Literal" and isinstance(inner.value, str) and inner.value:
            return self.variable(tok, "$" + inner.value, self.root.bind("$" + inner.value))
        return self.make("NameOf", tok, argument=inner, scope=self.root, sign="$")

    @staticmethod
    def number(tok: _Tok) -> Node:
        text = tok.text.replace("_", "")
        try:
            value: Any = int(text, 0) if text[:2].lower() in ("0x", "0b", "0o") else int(text[2:]) if text[:2].lower() == "0d" else int(text, 8) if re.match(r"0[0-7]+\Z", text) else int(text) if text.isdigit() else float(text)
        except ValueError:
            value = 0.5
        return Node("Literal", tok, tok, {"value": value, "raw": tok.text, "escaped": False})

    def match(self, first: _Tok) -> Node:
        """match ($x) { 1, 2 => "a", default => "b" }"""
        parts, options, when = [self.condition()], [], []
        self.eat("{")
        while self.t.text not in ("", "}"):
            before, had = self.i, len(parts)
            while self.t.text not in ("", "}", "=>"):
                here = self.i
                if self.t.text.lower() == "default":
                    self.take()
                else:
                    parts.append(self.expr())
                self.eat(",")
                self.i = max(self.i, here + 1)
            if self.eat("=>"):
                options.append(self.expr())
                when.append(tuple(range(had, len(parts))))
            self.eat(",")
            self.i = max(self.i, before + 1)
        self.eat("}")
        return self.make("Either", first, parts=parts, options=options, when=tuple(when))

    def new(self, first: _Tok) -> Node:
        tok = self.t
        if tok.text.lower() == "class":
            self.take()
            args = self.arguments() if self.t.text == "(" else []
            return self.make("NewExpression", first, callee=self.class_rest(tok, None), arguments=args)
        if tok.text[:1] == "$" and len(tok.text) > 1:
            self.take()
            name: Node = self.variable(tok, tok.text, self.scope.bind(tok.text))
        elif tok.text == "(":
            self.take()
            name = self.expr()
            self.eat(")")
        else:
            self.take()
            name = Node("ThisExpression", tok, tok, {"said": tok.text.lower()}) if tok.text.lower() in ("self", "static", "parent") else \
                self.variable(tok, self.of_class(tok.text), self.class_bind(tok.text))
        return self.make("NewExpression", first, callee=name, arguments=self.arguments() if self.t.text == "(" else [])

    def arguments(self) -> List[Node]:
        out: List[Node] = []
        self.eat("(")
        while self.t.text not in ("", ")"):
            before, tok, name = self.i, self.t, ""
            if re.match(r"[A-Za-z_\x80-\xff]", tok.text) and self.word(1) == ":" and self.word(2) != ":":
                self.i, name = self.i + 2, tok.text                 # name: value
            if self.t.text == "?" and self.word(1) in (",", ")"):  # f(?)
                out.append(self.one_left_out(self.take(), False))
                if name:
                    out[-1]._fields["named"] = name
            elif self.eat("..."):
                if self.t.text != ")":
                    out.append(self.make("SpreadElement", tok, argument=self.expr()))
                elif out:                                           # f("a", ...)
                    out.append(self.make("SpreadElement", tok, argument=self.one_left_out(tok, True)))
                else:                                               # strlen(...): the function itself
                    self.itself = True
            else:
                out.append(self.expr())
                if name:
                    out[-1]._fields["named"] = name
            while self.t.text not in ("", ")", ",", ";", "}"):      # (more than this reader knows)
                here = self.i
                self.expr()
                self.i = max(self.i, here + 1)                      # (what begins nothing is passed by: f(3] stood still here for ever)
            if self.t.text in (";", "}"):
                break
            self.eat(",")
            self.i = max(self.i, before + 1)
        self.eat(")")
        return out

    def array(self, first: _Tok, closes: str) -> Node:
        items: List[Optional[Node]] = []
        keyed = False
        while self.t.text not in ("", closes):
            before, tok = self.i, self.t
            if self.eat(","):
                items.append(None)
                continue
            if self.eat("..."):
                items.append(self.make("SpreadElement", tok, argument=self.expr()))
            else:
                linked = self.eat("&")
                one = self.expr()
                if self.eat("=>"):
                    linked = self.eat("&")
                    items.append(self.make("Property", tok, key=one, value=self.expr(), computed=one.kind != "Literal" or one.value is None, shorthand=False))
                    keyed = True
                else:
                    items.append(one)
                if linked:
                    (items[-1].value if items[-1].kind == "Property" else items[-1])._fields["linked"] = True
            if self.t.text in (";", "}"):
                break
            self.eat(",")
            self.i = max(self.i, before + 1)
        self.eat(closes)
        if not keyed:
            return self.make("ArrayExpression", first, elements=items)
        out, count = [], 0
        for one in items:
            if one is None:
                continue
            if one.kind == "Property" or one.kind == "SpreadElement":
                if one.kind == "Property" and one.key.kind == "Literal" and isinstance(one.key.value, int):
                    count = max(count, one.key.value + 1)
                out.append(one)
            else:
                out.append(Node("Property", one, one, {"key": self.literal(one, count), "value": one, "computed": False, "shorthand": False}))
                count += 1
        return self.make("ObjectExpression", first, properties=out)

    def postfix(self, first: _Tok, node: Node) -> Node:
        while True:
            word = self.t.text
            if word == "[":
                self.take()
                if self.eat("]"):
                    node = self.make("Push", first, argument=node)
                    continue
                key = self.expr()
                while self.t.text not in ("", "]", ";", ")", "}"):
                    self.take()
                self.eat("]")
                node = self.member(first, node, key, True)
                node._fields["item"] = True
            elif word == "(" and self.t in self.waits:
                node = self.partly(first, node)
            elif word == "(":
                self.itself = False
                args = self.arguments()
                node = self.make("CallExpression", first, callee=node, arguments=args, scope=self.scope, itself=self.itself)
                self.itself = False
                node = self.all_given(first, self.changing(first, node))
            elif word in ("->", "?->", "::"):
                self.take()
                tok = self.take()
                if tok.text == "{":
                    name = self.expr()
                    self.eat("}")
                    node = self.member(first, node, name, True)
                    node._fields["by"] = word
                elif tok.text[:1] == "$" and len(tok.text) > 1:     # K::$name, but $o->$name and K::$name()
                    if word == "::" and self.t.text != "(":
                        node = self.member(first, node, self.name_node(tok, tok.text[1:]), False)
                        node._fields["by"] = "::$"
                    else:
                        node = self.member(first, node, self.variable(tok, tok.text, self.scope.bind(tok.text)), True)
                        node._fields["by"] = word
                elif re.match(r"[\w\x80-\xff]", tok.text):
                    if tok.text.lower() == "class" and word == "::" and node.kind == "Identifier" and node.name[:1] != "$":
                        node = self.literal(Node("Name", node, tok, {}), node._fields.get("full") or self.in_full(node.name), True)
                    elif tok.text.lower() == "class" and word == "::" and node.kind != "ThisExpression" and self.t.text != "(":     # $a::class
                        node = self.make("CallExpression", first, callee=self.called(tok, "get_class"), arguments=[node], itself=False)
                    else:
                        node = self.member(first, node, self.name_node(tok, tok.text.lower() if self.t.text == "(" else tok.text), False)
                        node._fields["by"] = word
                else:
                    self.i -= tok.text != ""
                    return node
            elif word in ("++", "--") and node.kind in ("Identifier", "MemberExpression"):
                self.take()
                node = self.make("UpdateExpression", first, operator=word, argument=node, prefix=False)
            else:
                return node

    def changing(self, first: _Tok, node: Node) -> Node:
        """sort($a) is read as  $a = sort($a), and so is  decode($a);  where decode is a function of this file that takes &$text"""
        callee, given = node.callee, node.arguments
        at = self.by_ref.get(callee.name.lower()) if callee.kind == "Identifier" else None
        if at is not None and at < len(given) and given[at].kind in ("Identifier", "MemberExpression") and self.t.text == ";" and self.begins(first):
            twin = self.called(first, callee.name.lower() + "\x01")
            again = self.variable(given[at], given[at].name, given[at].bind) if given[at].kind == "Identifier" else given[at]
            made = self.assignment(first, again, "=", Node("CallExpression", node, node, {**node._fields, "callee": twin}))
            made._fields["called"] = (node,)
            return made
        if callee.kind == "Identifier" and callee.name in _PHP_CHANGES and given and given[0].kind == "Identifier":
            again = self.variable(given[0], given[0].name, given[0].bind)
            made = self.assignment(first, again, "=", node)
            made._fields["called"] = (node,)
            return made
        return node

    def declared(self, first: _Tok, tok: _Tok, name: str, scope: Optional[Scope] = None) -> Node:
        bind = self.functions.setdefault(name, Bind(name))
        node = self.function_rest(first, scope or Scope())
        node.kind = "FunctionDeclaration"
        node._fields["id"] = self.variable(tok, name if name[-1] == "\x01" else tok.text, bind)
        return node

    def begins(self, tok: _Tok) -> bool:
        """Does a statement begin here?"""
        i = self.i
        while i > 0 and self.toks[i] is not tok:
            i -= 1
        return i == 0 or self.toks[i - 1].text in (";", "{", "}", ")", ":", "php", ">", "else")

    def all_given(self, first: _Tok, node: Node) -> Node:
        """func_get_args() is a name for all that this function is given"""
        if node.kind != "CallExpression" or node.callee.kind != "Identifier" or node.callee.name not in ("func_get_args", "func_get_arg"):
            return node
        bind = self.scope.names.setdefault("...", Bind("..."))
        whole = self.variable(first, "...", bind)
        return whole if node.callee.name[-1] == "s" or not node.arguments else self.member(first, whole, node.arguments[0], True)

    _IN_TEXT_RE = re.compile(r"\\.|\$(L S*)(?:\[(?:(L S*)|(-?[0-9]+)|\$(L S*))\]|\??->(L S*))?".replace(" ", "").replace("L", r"[A-Za-z_\x80-\U0010ffff]")
                             .replace("S", r"[\w\x80-\U0010ffff]"), re.S | re.A)

    def quoted(self, tok: _Tok) -> Node:
        word = tok.text
        if word[0] == "'":
            return self.literal(tok, re.sub(r"\\([\\'])", r"\1", word[1:-1]), False)
        begin, end, holes = PhpLexer(word, self.short).parts()
        if word[0] == "<":                                          # <<<X ... X
            rows = list(jh_phplex.lines(word, begin, end, holes))
            if re.match(r"<<<[ \t]*'", word):
                return self.literal(tok, "".join(said for _, said in rows), True)
        else:
            rows, at = [], begin
            for hole in holes:
                rows += [("said", word[at:hole[0]]), ("hole", hole)]
                at = hole[2] + 1
            rows.append(("said", word[at:end]))
        quote, parts = "" if word[0] == "<" else word[0], []
        for kind, said in rows:
            if kind == "said":
                parts += self.names_in(tok, said, quote)
            else:
                sign, at, to = said
                code, there = word[at:to], tok.start + at
                if word[sign] == "$" and re.match(r"[\w\x80-\U0010ffff]+(?:\[|\Z)", code):           # "${a}", "${a[0]}"
                    parts.append(self.inside("$" + code, there - 1, self.expr))
                elif word[sign] == "$":                             # "${"a" . $b}"
                    node = self.make("NameOf", tok, argument=self.inside(code, there, self.expr), scope=self.scope, sign="$")
                    parts.append(node)
                else:
                    parts.append(self.inside(code, there, self.expr))
        if not parts:
            return self.literal(tok, "", word[0] == "<")
        if len(parts) == 1 and parts[0].kind == "Literal":
            return self.literal(tok, parts[0].value, parts[0].value != word[begin:end] or word[0] == "<")
        return Node("Joined", tok, tok, {"parts": parts, "dots": False})

    def names_in(self, tok: _Tok, said: str, quote: str) -> List[Node]:
        """ "a $b[0] $c->d" """
        parts: List[Node] = []
        last = 0
        for m in self._IN_TEXT_RE.finditer(said):
            if m.group()[0] == "\\":
                continue
            if m.start() > last:
                parts.append(self.literal(tok, jh_phplex.unescaped(said[last:m.start()], quote)))
            last, name = m.end(), "$" + m.group(1)
            node = self.variable(tok, name, self.scope.bind(name)) if name != "$this" else Node("ThisExpression", tok, tok, {})
            key, number, by, field = m.group(2), m.group(3), m.group(4), m.group(5)
            if key or number:
                node = Node("MemberExpression", tok, tok, {"object": node, "property": self.literal(tok, int(number) if number and str(int(number)) == number else key or number),
                                                           "computed": True, "item": True})
            elif by:
                node = Node("MemberExpression", tok, tok, {"object": node, "property": self.variable(tok, "$" + by, self.scope.bind("$" + by)), "computed": True, "item": True})
            elif field:
                node = Node("MemberExpression", tok, tok, {"object": node, "property": self.name_node(tok, field), "computed": False})
            parts.append(node)
        if last < len(said):
            parts.append(self.literal(tok, jh_phplex.unescaped(said[last:], quote)))
        return parts


# ---------------------------------------------------------------------------------------------------------------------------
# Ruby
# ---------------------------------------------------------------------------------------------------------------------------

_RUBY_POWER = {"?": 3, "..": 4, "...": 4, "||": 5, "&&": 6, "<=>": 8, "==": 8, "===": 8, "!=": 8, "=~": 8, "!~": 8, "<": 9, "<=": 9, ">": 9, ">=": 9, "|": 10, "^": 10,
               "&": 11, "<<": 12, ">>": 12, "+": 13, "-": 13, "*": 14, "/": 14, "%": 14, "**": 16}
_RUBY_SETS = {"=": "=", "+=": "+=", "||=": "||=", "&&=": "&&=", "<<=": "<<", "-=": "-", "*=": "*", "/=": "/", "%=": "%", "^=": "^", "|=": "|", "&=": "&", ">>=": ">>", "**=": "**"}
_RUBY_STOPS = frozenset(("if", "unless", "while", "until", "and", "or", "then", "do", "end", "rescue", "in", "else", "elsif", "when", "ensure"))
_RUBY_ENDS = frozenset(("end", "else", "elsif", "when", "in", "rescue", "ensure", "}", ")", "]", ""))
# what hands its block more than one thing: the others hand it one, and a list is taken apart when the block has many names
_RUBY_MANY = frozenset(("each_with_index", "each_with_object", "inject", "reduce", "with_index", "with_object", "each_pair", "sort", "max", "min", "map_with_index", "select_with_index",
                        "reject_with_index", "gsub", "sub", "scan", "call", "tap", "then", "step", "fold"))
_RUBY_GOES = frozenset(("each", "each_char", "each_byte", "each_entry", "each_with_index", "each_pair", "times", "upto", "downto", "step", "reverse_each", "each_slice", "each_line", "each_cons"))
_RUBY_BANG = frozenset(("reverse", "gsub", "sub", "tr", "delete", "upcase", "downcase", "swapcase", "capitalize", "strip", "lstrip", "rstrip", "chomp", "chop", "squeeze", "succ",
                        "next", "sort", "sort_by", "map", "collect", "select", "filter", "reject", "uniq", "compact", "flatten", "rotate", "shuffle", "delete_prefix", "delete_suffix", "bitwise_and",
                        "bitwise_or", "bitwise_xor", "bitwise_not"))


class RubyReader(_Reader):
    """The tree is made for who asks what a value can be: a call with a block is a loop, a case is a row of blocks. Where it is simpler than what
    is written, a node has that too: `run`, for who works out what happens (in a row of its own: nobody else looks into that)"""

    def __init__(self, text: str) -> None:
        self.no_do = 0                                              # the `do` here belongs to a loop
        self.eigen = False                                          # in  class << self
        self.blocks: List[Node] = []
        self.unnamed: Set[Bind] = set()                             # the `it` of each block
        self.hard = re.match(r"(?:\s*#.*\n)*?\s*#.*\bfrozen[-_]string[-_]literal\s*:\s*true\b", text, re.I) is not None         # no text that is written here can be changed
        super().__init__(text)

    def lex(self, text: str, offset: Any) -> List[_Tok]:
        """`offset`: the Places of a text that is written in another one"""
        lexer = RubyLexer(text)
        out, end = lexer.tokens(), len(text)
        self.lost = self.lost or lexer.lost
        if offset:
            end = offset.of(end - 1) + 1 if end else offset.of(0)
            for tok in out:
                for one in (tok, tok.other) if tok.other is not None else (tok,):
                    if one.places is not None:
                        one.places = offset.behind(one.places, len(one.text))
                    one.start, one.end = offset.of(one.start), offset.of(one.end - 1) + 1
        return out + [_Tok(end, end, "", True, True)] * 3

    def read(self) -> Node:
        body = []
        while self.t.text:
            body += self.statements()
            if self.t.text:                                         # an `end` too many
                self.take()
        for block in self.blocks:
            self.block_value(block)
        return self.finish(body)

    @staticmethod
    def as_written(node: Node, kind: str, **fields: Any) -> Node:
        node._fields["run"] = (Node(kind, node, node, fields),)
        return node

    # -- statements -------------------------------------------------------------------------------------------------------

    def statements(self) -> List[Node]:
        """What stands here until an `end`, an `else` or a bracket"""
        out: List[Node] = []
        while True:
            while self.eat(";"):
                pass
            if self.t.text in _RUBY_ENDS:
                return out
            before = self.i
            out.append(self.statement())
            self.i = max(self.i, before + 1) if self.t.text else self.i

    def statement(self) -> Node:
        first = self.t
        node = self.low()
        if self.t.text == "=>" and not self.t.nl:                   # a => {b:}
            self.take()
            node = self.matched(first, node)
        made = node.body[0] if node.kind == "Valued" and len(node.body) == 1 else self.goes(first, node)
        while not self.t.nl and self.t.text in ("if", "unless", "while", "until", "rescue"):
            later = first.text == "begin" and self.word(-1) == "end"          # begin ... end while x
            how = self.take().text
            test = self.low()
            if how == "rescue":
                if made.kind == "ExpressionStatement" and made.expression.kind == "AssignmentExpression" and "run" not in made.expression._fields:
                    held = made.expression._fields
                    held["right"] = self.as_written(Node("Either", held["right"], test, {"parts": [], "options": [held["right"], test], "when": None}), "Rescued",
                                                    main=held["right"], other=test)
                else:
                    made = self.as_written(self.make("BlockStatement", first, body=[self.statement_of(test), made], others=(self.statement_of(test),), ways="try"), "Rescued",
                                           main=made, other=test)
                continue
            if how in ("unless", "until"):
                test = Node("UnaryExpression", test, test, {"operator": "!", "argument": test})
            body = Node("BlockStatement", made, made, {"body": [made]})
            made = self.make("IfStatement", first, test=test, consequent=body, alternate=None) if how in ("if", "unless") else \
                self.make("WhileStatement", first, test=test, body=body, later=later)
        return made

    def goes(self, first: _Tok, node: Node) -> Node:
        """codes.each { |c| ... } as a statement is a loop."""
        if node.kind != "Send" or node.block is None or node.block.kind != "ArrowFunctionExpression" or node.name not in _RUBY_GOES or node.block not in self.blocks[-1:]:
            return self.statement_of(node)
        owner, name, given, block = node.object, node.name, node.arguments, node.block
        if len(given) > (name in ("upto", "downto")) and name in ("each", "each_entry", "each_pair", "each_with_index", "times", "upto", "downto"):
            return self.statement_of(node)                          # (what else is handed to it is code too)
        params = block.params
        zero = self.literal(first, 0)
        row: Optional[Node] = None
        if name in ("each", "each_entry", "each_pair"):
            row = Node("Rows", owner, owner, {"argument": owner}) if len(params) < 2 else owner if owner.kind != "ObjectExpression" else owner
            row = Node("Pairs", owner, owner, {"argument": owner, "back": None}) if len(params) == 1 and params[0].kind == "ArrayPattern" or name == "each_pair" else row
        elif name in ("each_char", "each_byte", "each_slice", "each_cons", "reverse_each", "each_line"):
            row = Node("Send", owner, owner, {**node._fields, "block": None})
        elif name == "each_with_index":
            row = Node("Pairs", owner, owner, {"argument": owner, "back": True})
        elif name == "times":
            row = Node("Counted", owner, owner, {"begin": zero, "end_": owner, "by": None, "down": False, "sign": "<"})
        elif name in ("upto", "downto") and given:
            row = Node("Counted", owner, owner, {"begin": owner, "end_": given[0], "by": None, "down": name == "downto", "sign": ">=" if name == "downto" else "<="})
        if row is None or not params and name != "each":
            return self.statement_of(node)
        self.blocks.pop()
        body = self.going_on(block.body)
        target = Node("ArrayPattern", params[0], params[-1], {"elements": params}) if len(params) > 1 else params[0] if params else self.variable(first, "it", Bind("it"))
        made = self.loop(first, target, row, body)
        made._fields["run"] = (node,)
        return made

    @staticmethod
    def going_on(body: Node) -> Node:
        """next if x; rest:  is  unless x; rest; end"""
        row = body.body
        for i, one in enumerate(row):
            if one.kind == "IfStatement" and one.alternate is None and len(one.consequent.body) == 1 and one.consequent.body[0].kind == "ContinueStatement" and i == 0:
                test = Node("UnaryExpression", one.test, one.test, {"operator": "!", "argument": one.test})
                rest = RubyReader.going_on(Node("BlockStatement", body, body, {"body": row[1:]}))
                return Node("BlockStatement", body, body, {"body": [Node("IfStatement", one, one, {"test": test, "consequent": rest, "alternate": None})]})
        return body

    @staticmethod
    def tails(node: Optional[Node]) -> List[Node]:
        """The statements whose value is the value of this one"""
        out: List[Node] = []
        left = [node]
        while left:
            one = left.pop()
            if one is None:
                continue
            if one.kind == "ExpressionStatement":
                out.append(one)
            elif one.kind == "BlockStatement":
                left += [*reversed(one._fields.get("others", ())), *one.body[-1:]]
            elif one.kind == "IfStatement":
                left += [one.alternate, one.consequent]
        return out

    def returning(self, body: Node) -> None:
        for one in self.tails(body):
            one.kind, one._fields = "ReturnStatement", {"argument": one.expression}

    def block_value(self, block: Node) -> None:
        body = block.body
        if body.kind == "BlockStatement":
            if len(body.body) == 1 and body.body[0].kind == "ExpressionStatement":
                block._fields["body"] = body.body[0].expression
            else:
                self.returning(body)
                block.kind = "FunctionExpression"

    @staticmethod
    def alone(node: Optional[Node]) -> Optional[Node]:
        """The one expression that these statements are"""
        ways: List[Tuple[Node, Node]] = []
        while node is not None:
            if node.kind == "BlockStatement" and len(node.body) == 1 and not node._fields.get("others"):
                node = node.body[0]
            elif node.kind == "IfStatement" and node.alternate is not None:
                then = RubyReader.alone(node.consequent)
                if then is None:
                    return None
                ways.append((node, then))
                node = node.alternate
            else:
                break
        out = node.expression if node is not None and node.kind == "ExpressionStatement" else None
        for one, then in reversed(ways) if out is not None else ():
            out = Node("ConditionalExpression", one, one, {"test": one.test, "consequent": then, "alternate": out})
        return out

    def valued(self, first: Any, body: List[Node]) -> Node:
        """Statements where an expression stands"""
        last = body[-1] if body else None
        if last is not None and len(body) == 1 and last.kind == "IfStatement" and not (last.consequent.kind == "BlockStatement" and any(
                one.kind == "ExpressionStatement" and one.expression.kind in ("AssignmentExpression", "Append") for one in last.consequent.body)):
            one = self.alone(last)
            if one is not None:
                one.start, one.end = first.start, self.toks[self.i - 1].end
                return one
        return self.make("Valued", first, body=body, tails=tuple(one.expression for one in self.tails(last)))

    # -- expressions ------------------------------------------------------------------------------------------------------

    def low(self, match: bool = True) -> Node:
        """not a and b or c"""
        first = self.t
        left = self.expr()
        if match and self.t.text == "in" and not self.t.nl:         # a in {b:}
            self.take()
            left = self.matched(first, left)
            left._fields["run"][0]._fields["asks"] = True           # (it says yes or no; `=>` stops the program)
        while self.t.text in ("and", "or"):
            sign = self.take().text
            left = self.make("LogicalExpression", first, operator="&&" if sign == "and" else "||", left=left, right=self.expr())
        return left

    # what a value is matched with takes it apart:  [a, *b],  {c:, d: String => e},  F(g),  ^h
    def matched(self, first: Any, value: Node) -> Node:
        asked: List[Node] = []
        target = self.shape(asked, True)
        rest = [self.statement_of(one) for one in asked]
        made = self.assignment(first, target, "=", value) if target is not None else self.make("ParenthesizedExpression", first, expression=value)
        made = self.make("Valued", first, body=[*rest, self.statement_of(made)], tails=(made,)) if rest else made
        return self.as_written(made, "Matched", value=value, like=self.like)

    like: Tuple[Any, ...] = ()                                      # the pattern that was read last, as it is written

    def shape(self, asked: List[Node], top: bool = False) -> Optional[Node]:
        """One of them: the names it gives. `asked`: the code in it"""
        first = self.t
        if top and (re.match(r"\w+[?!]?:\Z", first.text) or first.text == "**"):
            return self.shape_row(asked, "")
        got, like = self.shape_one(asked), self.like
        while self.t.text == "|":
            self.take()
            got = self.shape_one(asked) or got
            like = "or", like, self.like
        while self.t.text == "=>":
            self.take()
            got = self.shape_one(asked)
            like = "as", like, self.like
        if top and self.t.text == ",":
            row, likes = [got], [like]
            while self.eat(","):
                if self.t.nl and self.toks[self.i - 1].text != "," or self.t.text in ("then", "if", "unless", ""):
                    likes.append(("rest", None))
                    break
                row.append(self.shape(asked))
                likes.append(self.like)
            self.like = "row", tuple(likes)
            return self.make("ArrayPattern", first, elements=row)
        self.like = like if not top or like[0] != "rest" else ("row", (like,))
        return got

    def shape_row(self, asked: List[Node], closes: str) -> Node:
        first, rows, row = self.t, [], []
        keys: List[Any] = []
        likes: List[Any] = []
        others: Any = None
        while self.t.text not in ("", closes) and not (not closes and (self.t.text in ("then", "if", "unless", ";", "and", "or", ")") or self.t.nl and self.word(-1) != ",")):
            before, tok = self.i, self.t
            if re.match(r"\w+[?!]?:\Z", tok.text) or tok.text[:1] in ("'", '"') and self.word(1) == ":":
                self.take()
                self.i += tok.text[-1] != ":"
                name = tok.text[:-1] if tok.text[-1] == ":" else tok.text[1:-1]
                alone = self.t.text in (",", closes, "", "then", "if", "unless", ";", ")") or self.t.nl
                value = self.variable(tok, name, self.scope.bind(name)) if alone else self.shape(asked)
                keys.append((name, ("name", value) if alone else self.like))
                if value is not None:
                    rows.append(self.make("Property", tok, key=self.name_node(tok, name), value=value, computed=False, shorthand=False))
            elif self.eat("**"):
                self.shape(asked)
                others = self.like
            else:
                row.append(self.shape(asked))
                likes.append(self.like)
            self.eat(",")
            self.i = max(self.i, before + 1)
        self.like = ("table", tuple(keys), others) if keys or others or closes == "}" else ("row", tuple(likes))
        return self.make("ObjectPattern", first, properties=rows) if rows else self.make("ArrayPattern", first, elements=row)

    def shape_one(self, asked: List[Node]) -> Optional[Node]:
        tok = self.t
        word = tok.text
        if word in ("[", "{", "("):
            self.take()
            closes = {"[": "]", "{": "}", "(": ")"}[word]
            got = self.shape(asked) if word == "(" else self.shape_row(asked, closes)
            self.eat(closes)
            return got
        if word == "*":
            self.take()
            name = self.take() if re.match(r"[a-z_]\w*\Z", self.t.text) and not self.t.sp else None
            made = self.make("RestElement", tok, argument=self.variable(name, name.text, self.scope.bind(name.text)) if name else self.make("Unknown", tok))
            self.like = "rest", made.argument if name else None
            return made
        if word == "^":
            self.take()
            asked.append(self.prefix())
            self.like = "value", asked[-1]
            return None
        if re.match(r"[a-z_]\w*\Z", word) and word not in ("nil", "true", "false", "self", "__FILE__", "__LINE__") and not hasattr(self, "word_" + word):
            self.take()
            made = self.variable(tok, word, self.scope.bind(word))
            self.like = "name", made
            return made
        if word[:1].isupper() or word[:2] == "::":
            path = ""
            while re.match(r"(?:::)?\w+\Z", self.t.text) or self.t.text == "::":
                path += self.take().text
                if self.t.text != "::" and path[-2:] != "::":
                    break
            if self.t.text in ("(", "[") and not self.t.sp:
                closes = ")" if self.take().text == "(" else "]"
                got = self.shape_row(asked, closes)
                self.like = "is", path, self.like
                self.eat(closes)
                return got
            if self.t.text in ("..", "..."):
                self.take()
                path = ""
            self.like = "is", path, None
            return None
        how = self.take().text if word in ("..", "...") else ""
        before = self.i
        one = self.expr(11)
        asked.append(one)
        self.like = ("range", None, one, how) if how else ("value", one)
        self.i = max(self.i, before + 1) if self.t.text else self.i
        if self.t.text in ("..", "...") and not self.t.nl:
            how, end = self.take().text, None
            if not self.t.nl and self.t.text not in ("then", ",", "|", "]", "}", ")", "if", "unless", "=>", ""):
                end = self.expr(11)
                asked.append(end)
            self.like = "range", one, end, how
        return None

    def expr(self, low: int = 0) -> Node:
        self.depth += 1
        try:
            if self.depth > _DEEP:
                first, self.lost = self.t, True
                self.skip_group()
                return self.make("Unknown", first)
            return self.expr_(low)
        finally:
            self.depth -= 1

    def many_at(self) -> bool:
        """a, b = ..."""
        i, depth, comma, name, held = self.i, 0, False, False, 0
        while i < self.i + 40:
            tok = self.toks[min(i, len(self.toks) - 1)]
            word = tok.text
            if not word or tok.nl and i > self.i and not (i and self.toks[i - 1].text == ","):
                return False
            if depth == 0 and word == "=":
                return comma
            if depth == 0 and not (re.match(r"[@$A-Za-z_]", word) and word[-1] != ":" or word in (",", ".", "*", "(", "[", "&.")) or word in _RUBY_STOPS:
                return False
            if name and re.match(r"[@$A-Za-z_]", word):             # puts a, b = 1, 2   and   def f a, b = 1
                return False
            name = word[-1:].isalnum() or word[-1:] == "_"
            depth += (word in ("(", "[")) - (word in (")", "]"))
            held += (word == "[") - (word == "]")                   # a[0, 2] = b
            comma = comma or word == "," and not held
            i += 1
        return False

    def many(self, closes: str) -> Node:
        """The names on the left of  a, (b, *c) = ...,  or those of a block"""
        first, out = self.t, []
        while self.t.text not in ("", closes):
            before, tok = self.i, self.t
            if self.eat("("):
                out.append(self.many(")"))
                self.eat(")")
            elif self.eat("*"):
                inner = self.prefix() if re.match(r"[@$A-Za-z_]", self.t.text) and closes == "=" else self.own(self.take()) if re.match(r"[a-z_]", self.t.text) else self.make("Unknown", tok)
                out.append(self.make("RestElement", tok, argument=self.target(inner)))
            else:
                out.append(self.target(self.postfix(tok, self.prefix(True))) if closes == "=" else self.own(self.take()))
            self.eat(",")
            self.i = max(self.i, before + 1)
        return self.make("ArrayPattern", first, elements=out)

    def own(self, tok: _Tok) -> Node:
        """A name of this block or function"""
        name = tok.text.rstrip(":")
        bind = self.scope.names[name] = Bind(name)
        return self.variable(tok, name, bind)

    def target(self, node: Node) -> Node:
        if node.kind == "CallExpression" and node.callee.kind == "Identifier" and not node.arguments:
            return self.variable(node, node.callee.name, self.scope.bind(node.callee.name))
        if node.kind == "Send" and not node.arguments:              # x.name = ...
            return Node("MemberExpression", node, node, {"object": node.object, "property": self.name_node(node, "@" + node.name), "computed": False, "by_name": True})
        return node

    def expr_(self, low: int) -> Node:
        first = self.t
        if low == 0 and (re.match(r"[@$A-Za-z_*(]", first.text)) and self.many_at():
            left = self.many("=")
            self.eat("=")
            row = [self.spread()]
            while self.eat(","):
                row.append(self.spread())
            right = row[0] if len(row) == 1 and row[0].kind != "SpreadElement" else self.make("ArrayExpression", row[0], elements=row)
            return self.assignment(first, left, "=", right)
        left = self.prefix()
        while True:
            tok = self.t
            sign = tok.text
            if tok.nl and sign not in ("&&", "||"):                 # (since Ruby 4 such a line goes on with the one before; until then it was none)
                return left
            if sign == "=" and left.kind == "Cut":                  # a[0, 2] = "ev"
                self.take()
                right = self.expr(1)
                ends = [left.begin or self.literal(left, 0), left.end_ or self.literal(left, -1)]            # (a[1..] is a[1..-1])
                node = self.make("Send", first, object=left.object, name="[cut]=", arguments=[*ends, right], block=None, name_end=left.object.end,
                                 how=left.how if left.end_ is not None else "..")
                left = self.make("Valued", first, body=[self.statement_of(node)], tails=(right,))
                continue
            if sign in _RUBY_SETS and (left.kind in self.lvalues or left.kind in ("Send", "CallExpression")):
                self.take()
                left = self.target(left)
                right = self.spread()
                if sign == "=" and self.t.text == "," and not self.t.nl and low == 0 and self.depth < 3:      # a = 1, 2
                    row = [right]
                    while self.eat(","):
                        row.append(self.spread())
                    right = self.make("ArrayExpression", row[0], elements=row)
                how = _RUBY_SETS[sign]
                if how in ("=", "+=", "||=", "&&="):
                    left = self.assignment(first, left, how, right)
                elif how == "<<":
                    left = self.make("Append", first, left=left, right=right, sets=True)
                elif left.kind == "Identifier":
                    left = self.assignment(first, left, "=", self.make("BinaryExpression", first, left=self.variable(left, left.name, left.bind), operator=how, right=right))
                elif left.kind == "MemberExpression":
                    left = self.assignment(first, left, how + "=", right)
                else:
                    left = self.make("Unknown", first, parts=[left, right])
                continue
            power = _RUBY_POWER.get(sign)
            if power is None or power <= low and not (sign == "**" and power == low):
                return left
            self.take()
            if sign == "?":
                then = self.expr(1)
                if self.t.text == ":" or self.t.text[:1] != ":":
                    self.eat(":")
                left = self.make("ConditionalExpression", first, test=left, consequent=then, alternate=self.expr(2))
            elif sign in ("..", "..."):
                stop = self.expr(power) if self.t.text not in _RUBY_ENDS and not self.t.nl and self.t.text not in ("then", ",") else None
                left = self.make("Range", first, begin=left, end_=stop, how=sign)
            elif sign in ("||", "&&"):
                left = self.make("LogicalExpression", first, operator=sign, left=left, right=self.expr(power))
            elif sign == "<<":
                left = self.make("Append", first, left=left, right=self.expr(power))
            else:
                right = self.expr(power - (sign == "**"))
                left = self.make("BinaryExpression", first, left=left, operator={"<=>": "-", "===": "=="}.get(sign, sign), right=right, said=sign)
                if sign == "=~" and left.left.kind == "RegExpLiteral" and "(?<" in left.left.raw:
                    left = self.found_names(first, left)

    def found_names(self, first: Any, node: Node) -> Node:
        """/(?<a>.)(?<b>.)/ =~ c: what was found stands in a and b then"""
        names = list(dict.fromkeys(re.findall(r"\(\?<([a-z_]\w*)>", node.left.raw)))
        if not names:
            return node
        binds = [(name, self.scope.bind(name)) for name in names]
        node._fields["names"] = tuple(binds)
        held = Bind("=~")
        asked = self.make("Send", first, object=node.left, name="match", arguments=[node.right], block=None, name_end=node.end)
        body = [self.statement_of(self.assignment(first, self.variable(first, "=~", held), "=", asked))]
        for name, bind in binds:
            body.append(self.statement_of(self.assignment(first, self.variable(first, name, bind), "=", self.member(first, self.variable(first, "=~", held), self.literal(first, name), True))))
        made = self.make("Valued", first, body=body, tails=(self.variable(first, "=~", held),))
        made._fields["run"] = (node,)
        return made

    def spread(self) -> Node:
        tok = self.t
        if self.eat("*"):
            return self.make("SpreadElement", tok, argument=self.expr(1))
        return self.expr(1)

    def prefix(self, bare: bool = False) -> Node:
        tok = self.take()
        word = tok.text
        first = word[:1]
        if first in "'\"" and len(word) > 1 or word[:2] == "<<" and len(word) > 2 or first == ":" and word[1:2] in ("'", '"') or first == "%" and word[1:2] in tuple("qsQ"):
            node = self.quoted(tok, word)
            if first == ":" or word[:2] == "%s":
                node._fields["symbol"] = True
            if tok.other is not None:
                node = self.make("ConditionalExpression", tok, test=self.make("Unknown", tok), consequent=node, alternate=self.quoted(tok.other, tok.other.text))
            while self.t.text[:1] in ("'", '"') and len(self.t.text) > 1 and not self.t.nl:       # "a" "b"
                more = self.take()
                node = self.make("Joined", tok, parts=[node, self.quoted(more, more.text)], dots=False)
        elif first == ":" and len(word) > 1 and word != "::":
            node = self.symbol(tok, word[1:], True) if word[:2] != "::" else self.constant_node(tok, word[2:])
        elif word == "::":
            return self.prefix()
        elif word[:2] in ("%w", "%i"):
            node = self.make("ArrayExpression", tok, elements=[(self.symbol if word[1] == "i" else self.literal)(tok, as_written(w, word[2], word[-1], True))
                                                               for w in self._WORDS_RE.findall(word[3:-1])])
        elif word[:2] in ("%W", "%I"):
            node = self.make("ArrayExpression", tok, elements=[self.quoted(tok, '"%s"' % w, a + 2, True) for a, w in self.words(word[3:-1])])
            for one in node.elements if word[1] == "I" else ():
                one._fields["symbol"] = True
        elif first == "/" and "#{" in word:                         # /a#{b}/: what it says is not known, and b is code
            stop = word.rindex("/")
            node = self.make("Unknown", tok, said=self.quoted(tok, word[:stop + 1], raw=True), flags=word[stop + 1:])
        elif first == "/" and len(word) > 2:
            node = Node("RegExpLiteral", tok, tok, {"raw": word})
        elif first == "`" and len(word) > 1:                        # what a program says
            node = self.make("Unknown", tok, said=self.quoted(tok, '"%s"' % word[1:-1]))
        elif word[:2] == "&:":
            return self.method_name(tok, word[2:])
        elif first in "0123456789":
            node = PhpReader.number(tok)
        elif word == "(":
            body = self.group(")")
            node = self.make("ParenthesizedExpression", tok, expression=body[0].expression) if len(body) == 1 and body[0].kind == "ExpressionStatement" else self.valued(tok, body)
        elif word == "[":
            args, _ = self.arguments("]")
            node = self.make("ArrayExpression", tok, elements=args)
        elif word == "{":
            args, _ = self.arguments("}", True)
            node = args[0] if len(args) == 1 and args[0].kind == "ObjectExpression" else self.make("ObjectExpression", tok, properties=[])
            node.start, node.end = tok.start, self.toks[self.i - 1].end
        elif word == "->":
            return self.postfix(tok, self.arrow(tok))
        elif word in ("-", "!", "~", "+", "&", "not", "*", "**"):
            if word == "-" and self.t.text[:1] in tuple("0123456789") and not self.t.sp:
                value = PhpReader.number(self.take())
                if self.eat("**"):                                  # -2 ** 2 is -4
                    value = self.make("BinaryExpression", value, left=value, operator="**", right=self.expr(_RUBY_POWER["**"] - 1), said="**")
                node = Node("UnaryExpression", tok, value, {"operator": "-", "argument": value})
            else:
                if word == "not" and self.t.text == "(" and not self.t.sp:       # not(a) ? b : c: only the a is turned round
                    self.take()
                    body = self.group(")")
                    inner = body[0].expression if len(body) == 1 and body[0].kind == "ExpressionStatement" else self.valued(tok, body)
                    return self.postfix(tok, self.make("UnaryExpression", tok, operator="!", argument=inner))
                inner = self.expr({"-": 15, "not": 2}.get(word, 17))
                return inner if word in "+&*" and word else self.make("UnaryExpression", tok, operator="!" if word == "not" else word, argument=inner)
        elif word in ("..", "..."):                                 # ..5: from the beginning
            node = self.make("Range", tok, begin=Node("Literal", tok, tok, {"value": None, "raw": "nil", "escaped": False}), end_=self.expr(_RUBY_POWER[word]), how=word)
        elif word == "?" and len(self.t.text) == 1 and not self.t.sp:                       # ?a
            node = self.literal(tok, self.take().text, True)
        elif first == "@" and len(word) > 1:
            node = Node("MemberExpression", tok, tok, {"object": Node("ThisExpression", tok, tok, {}), "property": self.name_node(tok, word.replace("@@", "@")), "computed": False,
                                                       "of_class": word[:2] == "@@"})
        elif first == "$" and len(word) > 1:
            node = self.variable(tok, word, self.scope.find(word) or self.root.bind(word))
        elif re.match(r"[A-Za-z_\x80-\uffff]", word):
            node = self.named_(tok, bare)
        else:
            if word in _RUBY_ENDS or word in (",", ";", "|"):
                self.i -= word != ""
            return Node("Unknown", tok, tok, {})
        return node if bare else self.postfix(tok, node)

    def symbol(self, tok: Any, name: str, escaped: bool = False) -> Node:
        node = self.literal(tok, name, escaped)
        node._fields["symbol"] = True
        return node

    def method_name(self, tok: Any, name: str, two: bool = False) -> Node:
        """&:chr is { |x| x.chr }, and for inject { |x, y| x.chr(y) }"""
        x, y = Bind("x"), Bind("y")
        body = Node("Send", tok, tok, {"object": self.variable(tok, "x", x), "name": name, "arguments": [self.variable(tok, "y", y)] if two else [], "block": None, "name_end": tok.end})
        params = [self.variable(tok, "x", x)] + ([self.variable(tok, "y", y)] if two else [])
        return Node("ArrowFunctionExpression", tok, tok, {"id": None, "params": params, "body": body, "of_name": name})

    def group(self, closes: str) -> List[Node]:
        held, self.no_do = self.no_do, 0
        body = self.statements()
        while self.t.text not in ("", closes):
            self.take()
            body += self.statements()
        self.eat(closes)
        self.no_do = held
        return body

    def constant_node(self, tok: Any, name: str) -> Node:
        return self.variable(tok, name, self.constants[name]) if name in self.constants else self.later_constant(tok, name)

    def later_constant(self, tok: Any, name: str) -> Node:
        node = Node("Identifier", tok, tok, {"name": name, "bind": None, "constant": True})
        self.named.append(node)
        return node

    def finish(self, body: List[Node]) -> Node:
        for node in self.named:
            node._fields["bind"] = (self.constants if node._fields.get("constant") else self.functions).get(node.name)
        return Node("Program", self.toks[0], self.toks[-1], {"body": body, "hard": self.hard})

    def named_(self, tok: _Tok, bare: bool) -> Node:
        """A word: a variable, a constant, a call, or the beginning of if ... end"""
        word = tok.text
        how = getattr(self, "word_" + word, None) if word.isalpha() and word.islower() else None
        if how is not None and not bare:
            return how(tok)
        if word in ("nil", "true", "false", "redo", "retry"):
            return Node("Literal", tok, tok, {"value": None, "raw": word, "escaped": False})
        if word == "self":
            return Node("ThisExpression", tok, tok, {})
        after = self.t
        if word[-1] == ":" and len(word) > 1:                       # (a ? b: c)
            self.toks[self.i - 1] = _Tok(tok.start, tok.end - 1, word[:-1], tok.nl, tok.sp)
            self.toks.insert(self.i, _Tok(tok.end - 1, tok.end, ":", False, False))
            word, after = word[:-1], self.t
            tok = self.toks[self.i - 1]
        sets = after.text in _RUBY_SETS and not after.nl or bare
        if word in ("BEGIN", "END") and after.text == "{":
            self.take()
            body = self.statements()
            self.eat("}")
            return self.make("Valued", tok, body=body, tails=())
        if word[0].isupper() and after.text != "(" and not (after.sp and not sets and self.argument_at()):
            if sets and word not in self.constants:
                self.constants[word] = Bind(word)
            return self.constant_node(tok, word)
        known = self.scope.find(word)
        if word == "it" and known in self.unnamed and word not in self.scope.names:                 # (that of the block around this one)
            known = None
        if sets or known is not None and not (after.text == "(" and not after.sp):
            return self.variable(tok, word, self.scope.bind(word))
        if word in ("it", "_1", "_2") and self.scope.around is not None and not (word == "it" and self.is_a_command(after)):
            bind = self.scope.names[word] = Bind(word)
            self.unnamed.add(bind)
            return self.variable(tok, word, bind)
        alone = self.t.text != "(" or self.t.sp
        args, block = self.given()
        if word == "alias_method" and len(args) == 2 and all(one.kind == "Literal" and isinstance(one.value, str) for one in args):
            return self.renamed(tok, *(_Tok(one.start, one.end, one.value, False, True) for one in args))
        return self.attached(tok, self.make("CallExpression", tok, callee=self.called(tok, word), arguments=args, block=block, bare=alone and not args, eigen=self.eigen))

    def is_a_command(self, after: _Tok) -> bool:
        """it "works" do ... end, and not the unnamed value of a block"""
        return not after.nl and (after.text == "{" or after.text == "do" and not self.no_do or after.text == "(" and not after.sp or after.sp and self.argument_at())

    def given(self) -> Tuple[List[Node], Optional[Node]]:
        """The arguments of a call, with brackets or without"""
        tok = self.t
        if tok.text == "(" and not tok.sp:
            self.take()
            held, self.no_do = self.no_do, 0
            out = self.arguments(")")
            self.no_do = held
            return out
        if self.argument_at():
            self.no_do += 1
            try:
                return self.arguments("")
            finally:
                self.no_do -= 1
        return [], None

    def argument_at(self) -> bool:
        """puts x: does an argument begin here?"""
        tok, after = self.t, self.toks[min(self.i + 1, len(self.toks) - 1)]
        word = tok.text
        if not word or tok.nl or word in _RUBY_STOPS:
            return False
        if not tok.sp:                                              # send:eval, x
            return word[0] in "'\"`" or word[0] == ":" and len(word) > 1 and word != "::" or word in ("->", "~")
        if word[0] in "'\"@$`" or word[0].isalnum() or word[0] == "_" or word[:2] == "&:" or word in ("->", "!", "~"):
            return len(word) > 1 or word[0].isalnum() or word == "_" or word in "!~"
        if word[0] in ":%/<" and len(word) > 2 and word not in ("::", "<=>", "<<=") or re.match(r":\w\Z|\(\Z", word):       # puts :a; send ("x"), y
            return True
        return word in ("[", "*", "**", "&", "-", "::", ":") and not after.sp

    def arguments(self, closes: str, table: bool = False) -> Tuple[List[Node], Optional[Node]]:
        out: List[Node] = []
        rows: List[Node] = []
        block: Optional[Node] = None
        first = self.t
        while self.t.text and self.t.text != closes:
            before, tok = self.i, self.t
            word, behind = tok.text, self.toks[self.i + 1]
            if word in ("*", "**", "&", "...") and (behind.text in (",", closes) or not closes and behind.nl) and self.scope.find("*" if word == "..." else word) is not None:
                self.take()                                         # g(*, **, &) and g(...): what this function was given without a name
                for sign in ("*", "**", "&") if word == "..." else (word,):
                    bind = self.scope.find(sign)
                    if bind is None:
                        continue
                    given = self.variable(tok, sign, bind)
                    if sign == "&":
                        block = given
                    else:
                        (out if sign == "*" else rows).append(self.make("SpreadElement", tok, argument=given))
            elif self.eat("**"):
                rows.append(self.make("SpreadElement", tok, argument=self.expr(1)))
            elif self.eat("*"):
                out.append(self.make("SpreadElement", tok, argument=self.expr(1)))
            elif self.eat("&"):
                block = self.expr(1)
            elif word[:2] == "&:":
                block = self.prefix()
            elif re.match(r"\w+[?!]?:\Z", word) or word[:1] in "'\"" and len(word) > 1 and self.word(1) == ":" and not self.toks[self.i + 1].sp:
                self.take()
                self.i += word[-1] != ":"
                key = self.symbol(tok, word[:-1]) if word[-1] == ":" else self.quoted(tok, word)
                key._fields["symbol"] = True
                made = key.kind != "Literal"                        # "#{a}": b
                if not made and (self.t.text in (",", closes, "") or self.t.nl and closes in ("", ")")):       # f(x:)
                    value = self.variable(tok, key.value, self.scope.bind(key.value))
                else:
                    value = self.expr(1)
                rows.append(self.make("Property", tok, key=key, value=value, computed=made, shorthand=False))
            else:
                one = self.expr(1) if closes else self.low(False)
                if self.eat("=>"):
                    value = self.expr(1)
                    rows.append(self.make("Property", tok, key=one, value=value, computed=one.kind != "Literal" or one.value is None, shorthand=False))
                else:
                    out.append(one)
            more = self.eat(",")
            if not closes and not more:
                break
            if closes and not more and self.t.text != closes:
                if self.t.text in ("end", "}", ")", "]"):
                    break
                self.i = max(self.i, before + 1)
            self.i = max(self.i, before + 1)
        if closes:
            self.eat(closes)
        if rows or table:
            out.append(self.make("ObjectExpression", first, properties=rows, named=not table))
        return out, block

    _WORDS_RE = re.compile(r"(?:\\.|[^\s\\])+", re.S)

    @staticmethod
    def words(text: str) -> List[Tuple[int, str]]:
        """%W[a#{b c}d e]: two words"""
        out, begin, at = [], 0, 0
        lexer = RubyLexer(text)
        for m in re.finditer(r"\\u\{[^}]*\}|\\.|#\{|\s+", text, re.S):
            if m.start() < at:
                continue
            at = m.end()
            if m.group() == "#{":
                at = lexer.hole(at)
                if at < 0:
                    break
            elif m.group()[0] != "\\":
                out.append((begin, text[begin:m.start()]))
                begin = at
        return [(a, w) for a, w in out + [(begin, text[begin:])] if w]

    def quoted(self, tok: _Tok, word: str, base: int = 0, words: bool = False, raw: bool = False) -> Node:
        """'a', "a#{b}", %q(a), :"a", <<~X.  `base`: where in the text of `tok` the word begins. `words`: it is one of %W[a b]. `raw`: what
        stands between the holes stays as it is written"""
        first = word[0]
        places = tok.places or Places([(0, tok.start)])
        if first == "<":                                            # <<' or <<" and then < and what stands below
            how, inner = word[2:].split("<", 1)
            escaped, begins, single = True, 3 + len(how), how == "'"
        elif first == "%":
            inner, begins, single, escaped = word[3:-1], 3, word[1] in "qs", True
        elif first == ":":
            inner, begins, single, escaped = word[2:-1], 2, word[1] == "'", True
        else:
            inner, begins, single, escaped = word[1:-1], 1, first == "'", False
        if single:
            return self.literal(tok, inner if first == "<" else as_written(inner, word[begins - 1], word[-1]), escaped)
        parts: List[Node] = []
        begins += base
        last = at = 0
        while True:
            m = self._INSIDE_RE.search(inner, at)
            if m is None:
                break
            at = m.end()
            if m.group()[0] == "\\":
                continue
            if m.start() > last:
                parts.append(self.literal(tok, inner[last:m.start()] if raw else unescaped(inner[last:m.start()], words)))
            if m.group() == "#{":
                stop = RubyLexer(inner).hole(at)
                if stop < 0:
                    stop = len(inner) + 1
                parts.append(self.inside(inner[at:stop - 1], places.part(begins + at, begins + stop - 1), self.inner_value))
                at = stop
            else:                                                   # "#@a", "#$a"
                parts.append(self.inside(m.group()[1:], places.part(begins + m.start() + 1, begins + m.end()), self.inner_value))
            last = at
        if not parts:
            said = unescaped(inner, words)
            return self.literal(tok, said, escaped or said != inner)
        if last < len(inner):
            parts.append(self.literal(tok, inner[last:] if raw else unescaped(inner[last:], words)))
        return Node("Joined", tok, tok, {"parts": parts, "dots": False})

    _INSIDE_RE = re.compile(r"\\.|#\{|#@{1,2}\w+|#\$\w+", re.S)

    def inner_value(self) -> Node:
        first = self.t
        body = self.statements()
        return body[0].expression if len(body) == 1 and body[0].kind == "ExpressionStatement" else self.valued(first, body)

    # -- blocks and functions -----------------------------------------------------------------------------------------------

    def attached(self, first: Any, node: Node) -> Node:
        """The block that stands behind a call"""
        tok = self.t
        said = node.arguments[0].value if node.arguments and node.arguments[0].kind == "Literal" else None
        if node.kind == "Send" and node.name in ("method", "public_method") and len(node.arguments) == 1 and node.object is not None and said in _RUBY_PUTS:
            names = [Bind("k%d" % i) for i in range(2 if said in ("insert", "store", "[]=") else 1)]
            given, params = ([Node("Identifier", first, first, {"name": one.name, "bind": one}) for one in names] for _ in "12")
            call = self.make("Append", first, left=node.object, right=given[0]) if said == "<<" else \
                self.make("Send", first, object=node.object, name=said, name_end=node.name_end, arguments=given, block=None)
            made = self.function(first, params, Node("BlockStatement", call, call, {"body": [self.statement_of(call)]}), True)
            made._fields["is_block"] = True
            made._fields["run"] = (node,)
            self.blocks.append(made)
            return made
        if node._fields.get("block") is None and not tok.nl and (tok.text == "{" or tok.text == "do" and not self.no_do):
            name = node.name if node.kind == "Send" else node.callee.name
            node._fields["block"] = self.block(name)
            node.block._fields["is_block"] = name != "lambda"
            node.end = self.toks[self.i - 1].end
            if node.kind == "CallExpression" and name in ("lambda", "proc"):
                return node.block
            if node.kind == "CallExpression" and name == "define_method" and isinstance(said, str) and said:
                made = node.block                                   # define_method(:run) { |x| ... }
                made.kind, made._fields["id"] = "FunctionDeclaration", self.variable(node.arguments[0], said, self.functions.setdefault(said, Bind(said)))
                made._fields.update(defines=said, closure=True, eigen=self.eigen)
                made._fields.setdefault("block", self.variable(node.arguments[0], "&", Bind("&")))
                return self.make("Valued", first, body=[made], tails=())
            if node.kind == "CallExpression" and name == "loop":
                self.blocks.remove(node.block)
                return self.make("Valued", first, body=[self.make("WhileStatement", first, test=None, body=node.block.body, run=(node,))], tails=())
        return node

    def block(self, name: str) -> Node:
        first = self.take()
        closes = "}" if first.text == "{" else "end"
        held, self.scope = self.scope, Scope(self.scope)
        no_do, self.no_do = self.no_do, 0
        params: List[Node] = []
        self.own_rest = self.own_block = None
        refused, self.refuses = self.refuses, frozenset()
        if self.eat("|"):
            params = self.params("|")
            while self.t.text not in ("", "|"):                     # |a; b|
                self.own(self.take())
            self.eat("|")
        elif self.t.text == "||":
            self.take()
        own, more = tuple(params), (self.own_rest, self.own_block, bool(params) and self.toks[self.i - 2].text == ",", self.refuses)
        self.refuses = refused
        if name in ("gsub", "sub", "scan"):
            params = params[:1] or [self.variable(first, "$&", Bind("$&"))]
            params += [self.own(_Tok(first.start, first.end, one, False, False)) for one in ("$1", "$2", "$&")]
        if closes == "end":                                         # do ... rescue ... end
            part = self.body_(first)
            body = [part] if part._fields.get("ways") else part.body
        else:
            body = self.statements()
        while self.t.text not in ("", closes):
            self.take()
            body += self.statements()
        self.eat(closes)
        for word in ("it", "_1"):
            if not params and word in self.scope.names:
                params = [self.variable(first, word, self.scope.names[word])]
        if not own and "_2" in self.scope.names:                    # { _1 + _2 }
            params = [self.variable(first, "_1", self.scope.names.get("_1") or Bind("_1")), self.variable(first, "_2", self.scope.names["_2"])]
        own = own or tuple(self.variable(first, word, self.scope.names[word]) for word in ("it", "_1", "_2") if word in self.scope.names)
        names = frozenset(self.scope.names.values())
        self.scope, self.no_do = held, no_do
        if len(params) > 1 and name not in _RUBY_MANY and name not in ("lambda", "proc", "new", "define_method", "each_with_index"):
            params = [Node("ArrayPattern", params[0], params[-1], {"elements": params})]
        node = self.function(first, params, Node("BlockStatement", first, self.toks[self.i - 1], {"body": body}), True)
        node._fields.update(own_params=own, own_rest=more[0], own_block=more[1], own_open=more[2], refuses=more[3], own_names=names)
        self.blocks.append(node)
        return node

    def arrow(self, first: _Tok) -> Node:
        """->(x) { x + 1 }"""
        held, self.scope = self.scope, Scope(self.scope)
        params: List[Node] = []
        self.own_rest = self.own_block = None
        refused, self.refuses = self.refuses, frozenset()
        if self.eat("("):
            params = self.params(")")
            self.eat(")")
        elif re.match(r"[a-z_*&]", self.t.text) and self.t.text != "do":
            params = self.params("{")
        more = self.own_rest, self.own_block, self.refuses
        self.refuses = refused
        inner = self.block("lambda") if self.t.text in ("{", "do") else self.make("Unknown", first)
        names = frozenset(self.scope.names.values())
        self.scope = held
        if inner.kind == "Unknown":
            return inner
        inner._fields["params"] = params or inner.params
        inner._fields.update(own_params=tuple(params) or inner.own_params, is_block=False, own_names=inner.own_names | names)
        if params or any(more):
            inner._fields.update(own_rest=more[0], own_block=more[1], refuses=more[2])
        inner.start = first.start
        return inner

    refuses: FrozenSet[str] = frozenset()                           # **nil, &nil
    own_rest: Optional[Bind] = None                                 # |**rest, &block|
    own_block: Optional[Bind] = None

    def params(self, closes: str) -> List[Node]:
        above = 11 if closes == "|" else 1                          # |a = 1|
        out: List[Node] = []
        rows: List[Node] = []
        while self.t.text not in ("", closes, "do", ";") and not (closes == "\n" and self.t.nl and self.word(-1) != ","):
            before, tok = self.i, self.t
            if self.eat("(") or self.eat("["):
                out.append(self.many(")"))
                self.eat(")")
            elif self.eat("..."):                                   # def f(...) = g(...)
                out.append(self.make("RestElement", tok, argument=self.own(_Tok(tok.start, tok.end, "*", False, False))))
                self.own_rest = self.own(_Tok(tok.start, tok.end, "**", False, False)).bind
            elif tok.text in ("*", "**", "&"):
                self.take()
                if self.t.text == "nil" and tok.text != "*":        # def f(**nil, &nil): it takes nothing that has a name, and no block
                    self.take()
                    self.refuses |= {tok.text}
                elif tok.text == "*" and not re.match(r"[a-z_]", self.t.text):
                    out.append(self.make("RestElement", tok, argument=self.own(tok)))
                elif tok.text == "**" and not re.match(r"[a-z_]", self.t.text):
                    self.own_rest = self.own(tok).bind
                elif re.match(r"[a-z_]", self.t.text):
                    name = self.take()
                    if tok.text == "&":
                        self.own_block = self.scope.names["&"] = self.scope.names[name.text] = self.scope.names.get("&") or Bind("&")
                    elif tok.text == "*":
                        out.append(self.make("RestElement", tok, argument=self.own(name)))
                    else:
                        self.own_rest = self.own(name).bind
            elif re.match(r"[a-z_]\w*:?\Z", tok.text):
                self.take()
                node = self.own(tok)
                if tok.text[-1] == ":":
                    value = node if self.t.text in (",", closes, "") or self.t.nl else self.make("AssignmentPattern", tok, left=node, right=self.expr(above))
                    rows.append(self.make("Property", tok, key=self.name_node(tok, node.name), value=value, computed=False, shorthand=False))
                elif self.eat("="):
                    out.append(self.make("AssignmentPattern", tok, left=node, right=self.expr(above)))
                else:
                    out.append(node)
            self.eat(",")
            self.i = max(self.i, before + 1)
        if rows:
            out.append(self.make("ObjectPattern", rows[0], properties=rows))
        return out

    def with_rest(self, tok: Any, params: List[Node], rest: Optional[Bind]) -> List[Node]:
        """def f(a:, **more): `more` is a part of the last thing that is given, or all of it"""
        if rest is None:
            return params
        node = self.variable(tok, rest.name, rest)
        if params and params[-1].kind == "ObjectPattern":
            last = params[-1]
            return params[:-1] + [Node("ObjectPattern", last, last, {"properties": last.properties + [Node("RestElement", tok, tok, {"argument": node})]})]
        return params + [node]

    def word_def(self, first: _Tok) -> Node:
        tok, whose = self.take(), None
        if self.t.text == "." and not self.t.sp:                    # def self.name
            self.take()
            whose, tok = tok, self.take()
            whose = Node("ThisExpression", whose, whose, {}) if whose.text == "self" else self.constant_node(whose, whose.text) if whose.text[:1].isupper() else \
                self.variable(whose, whose.text, self.scope.bind(whose.text))
        name = tok.text
        if self.t.text == "=" and not self.t.sp and (self.word(1) == "(" or self.toks[self.i + 1].sp is False):       # def name=(x)
            self.take()
            name += "="
        held, self.scope = self.scope, Scope()
        no_do, self.no_do = self.no_do, 0
        block = self.scope.names["&"] = Bind("&")
        params: List[Node] = []
        self.own_rest, eigen, self.eigen = None, self.eigen, False
        refused, self.refuses = self.refuses, frozenset()
        if self.t.text == "(" and not self.t.nl:
            self.take()
            params = self.params(")")
            self.eat(")")
        elif not self.t.nl and self.t.text not in (";", "="):
            params = self.params("\n")
        rest, refuses, self.refuses = self.own_rest, self.refuses, refused
        if self.t.text == "=" and not self.t.nl:
            self.take()
            value = self.low()
            body = Node("BlockStatement", value, value, {"body": [self.statement_of(value)]})
        else:
            body = self.body_(first)
            self.eat("end")
        self.scope, self.no_do, self.eigen = held, no_do, eigen
        self.returning(body)
        node = self.function(first, self.with_rest(tok, params, rest), body)
        node.kind = "FunctionDeclaration"
        node._fields.update(defines=name, whose=(whose,) if whose is not None else (), own_params=tuple(params), own_rest=rest, refuses=refuses, eigen=eigen)
        node._fields["id"] = self.variable(tok, name, self.functions.setdefault(name, Bind(name)))
        node._fields["block"] = self.variable(tok, "&", block)
        return self.make("Valued", first, body=[node], tails=())

    def body_(self, first: Any) -> Node:
        """... rescue X => e ... else ... ensure ...: `others` are those whose value can be the value too"""
        begun = self.t
        node = Node("BlockStatement", begun, begun, {"body": self.statements()})
        others, more = [], []
        caught: List[Any] = []
        besides: Dict[str, Node] = {}
        while self.t.text in ("rescue", "else", "ensure"):
            how, which = self.take(), []
            target = None
            if how.text == "rescue":
                while self.t.text and not self.t.nl and self.t.text not in ("then", ";"):
                    before = self.i
                    if self.eat("=>"):
                        target = self.target(self.prefix())
                    elif not self.eat(","):
                        which.append(self.statement_of(self.spread()))
                    self.i = max(self.i, before + 1)
                self.eat("then")
            rows = self.statements()
            part = Node("BlockStatement", how, how, {"body": which + rows})
            alone = Node("BlockStatement", how, how, {"body": rows})
            if how.text == "rescue":
                caught.append((tuple(one.expression for one in which), target, alone))
            else:
                besides[how.text] = alone
            (more if how.text == "ensure" else others).append(part)
        if not others and not more:
            return node
        return self.as_written(self.make("BlockStatement", begun, body=more + others + [node], others=tuple(others), ways="try"), "Begin",
                               main=node, caught=tuple(caught), otherwise=besides.get("else"), ensure=besides.get("ensure"))

    def then(self) -> None:
        self.eat("then")
        self.eat(";")
        self.eat("then")

    def word_if(self, first: _Tok) -> Node:
        node = self.if_(first)
        self.eat("end")
        node.end = self.toks[self.i - 1].end
        return self.valued(first, [node])

    word_unless = word_if

    def if_(self, first: _Tok) -> Node:
        ways: List[Tuple[_Tok, Node, Node]] = []
        while True:
            test = self.low()
            if first.text == "unless":
                test = Node("UnaryExpression", test, test, {"operator": "!", "argument": test})
            self.then()
            begun = self.t
            ways.append((first, test, Node("BlockStatement", begun, begun, {"body": self.statements()})))
            if self.t.text != "elsif":
                break
            first = self.take()
        other = None
        if self.eat("else"):
            other = Node("BlockStatement", self.t, self.t, {"body": self.statements()})
        for first, test, body in reversed(ways):
            other = self.make("IfStatement", first, test=test, consequent=body, alternate=other)
        return other

    def word_case(self, first: _Tok) -> Node:
        body = [] if self.t.nl or self.t.text == "when" else [self.statement_of(self.low(False))]
        self.eat(";")
        held = Bind("in")
        asked = body[0].expression if body else None
        rows: List[Any] = []                                        # (which, what it is asked with, guard, block)
        if self.t.text == "in" and body:                            # each of them takes the same value apart
            body = [self.statement_of(self.assignment(first, self.variable(first, "in", held), "=", body[0].expression))]
        parts, last, when, how = [], [], [], first
        while self.t.text in ("when", "in", "else"):
            how, had = self.take(), len(parts)
            if how.text == "when":
                while self.t.text and self.t.text not in ("then", ";"):
                    before = self.i
                    parts.append(self.statement_of(self.spread()))
                    if not self.eat(",") and (self.t.nl or self.t.text in ("then", ";")):
                        break
                    self.i = max(self.i, before + 1)
            begins: List[Node] = []
            guard = None
            if how.text == "in":
                begins.append(self.statement_of(self.matched(how, self.variable(how, "in", held))))
                if self.t.text in ("if", "unless") and not self.t.nl:
                    guard = self.take().text, self.low()
                    begins.append(self.statement_of(guard[1]))
                while self.t.text and not self.t.nl and self.t.text not in ("then", ";"):
                    self.take()
            self.then()
            block = Node("BlockStatement", how, how, {"body": self.statements()})
            rows.append((how.text, begins[0].expression if begins else tuple(one.expression for one in parts[had:]), guard, block))
            last.append(Node("BlockStatement", how, how, {"body": begins + block.body}))
            when.append(tuple(range(had + 1, len(parts) + 1)) if how.text != "in" else None)
        self.eat("end")
        options = [self.alone(one) for one in last]
        if options and None not in options:
            subject = body[0].expression if body else Node("Literal", first, first, {"value": None, "raw": "true", "escaped": False})
            return self.as_written(self.make("Either", first, parts=[subject] + [one.expression for one in parts], options=options,
                                             when=tuple(when) if None not in when else None), "Case", subject=asked, rows=tuple(rows))
        whole = self.make("BlockStatement", first, body=body + parts + last, others=tuple(last[:-1]), ways=len(last), sure=how.text == "else")
        return self.valued(first, [self.as_written(whole, "Case", subject=asked, rows=tuple(rows))])

    def word_while(self, first: _Tok) -> Node:
        self.no_do += 1
        test = self.low()
        self.no_do -= 1
        self.eat("do")
        body = Node("BlockStatement", first, first, {"body": self.statements()})
        self.eat("end")
        return self.make("Valued", first, body=[self.make("WhileStatement", first, test=test, body=body, until=first.text == "until")], tails=())

    word_until = word_while

    def word_for(self, first: _Tok) -> Node:
        names = self.many("in")
        self.eat("in")
        self.no_do += 1
        row = self.low()
        self.no_do -= 1
        self.eat("do")
        body = Node("BlockStatement", first, first, {"body": self.statements()})
        self.eat("end")
        one = len(names.elements) == 1
        rows = Node("Rows" if one else "Pairs", row, row, {"argument": row, "back": None})
        made = self.loop(first, names.elements[0] if one else names, rows, self.going_on(body))
        return self.make("Valued", first, body=[self.as_written(made, "For", names=names, row=row, body=body)], tails=())

    def word_begin(self, first: _Tok) -> Node:
        body = self.body_(first)
        self.eat("end")
        return self.valued(first, [body])

    def word_class(self, first: _Tok) -> Node:
        parent = None
        if self.eat("<<"):                                          # class << self
            whose, eigen = self.expr(1), self.eigen
            self.eigen = True
            rows = self.statements()
            self.eigen = eigen
            self.eat("end")
            return self.as_written(self.make("Valued", first, body=[self.statement_of(whose)] * (whose.kind != "ThisExpression") + rows, tails=()), "Eigen", whose=whose, body=tuple(rows))
        tok = self.take()
        path = [tok.text]
        while self.t.text == "::" and not self.t.nl:
            self.take()
            tok = self.take()
            path.append(tok.text)
        if self.eat("<"):
            parent = self.expr(1)
        held, self.scope = self.scope, Scope()
        eigen, self.eigen = self.eigen, False
        members = self.members(self.statements())
        self.eat("end")
        self.scope, self.eigen = held, eigen
        name = tok.text
        bind = self.constants.setdefault(name, Bind(name))
        node = self.make("ClassDeclaration", first, id=self.variable(tok, name, bind), parent=parent, body=self.make("ClassBody", first, body=members), begins=first.text, path=tuple(path))
        return self.make("Valued", first, body=[node], tails=())

    def members(self, body: List[Node]) -> List[Node]:
        members = []
        for one in [x for one in body for x in (one.body if one.kind == "Valued" else [one])]:
            if one.kind == "FunctionDeclaration":
                name = one.id.name
                one.kind = "FunctionExpression"
                one = Node("MethodDefinition", one, one, {"key": self.name_node(one, name), "value": one, "method_kind": "constructor" if name == "initialize" else "method"})
            elif one.kind == "ExpressionStatement" and one.expression.kind == "CallExpression" and one.expression.callee.name in ("attr_reader", "attr_accessor", "attr"):
                for given in one.expression.arguments:
                    if given.kind == "Literal" and isinstance(given.value, str):
                        members.append(self.getter(given, given.value))
            members.append(one)
        return members

    word_module = word_class

    def getter(self, tok: Any, name: str) -> Node:
        """def name; @name; end"""
        field = Node("MemberExpression", tok, tok, {"object": Node("ThisExpression", tok, tok, {}), "property": self.name_node(tok, "@" + name), "computed": False})
        value = Node("FunctionExpression", tok, tok, {"id": None, "params": [], "body": Node("BlockStatement", tok, tok, {"body": [
            Node("ReturnStatement", tok, tok, {"argument": field})]})})
        return Node("MethodDefinition", tok, tok, {"key": self.name_node(tok, name), "value": value, "method_kind": "method", "made": True})

    def word_return(self, first: _Tok) -> Node:
        value = None
        if self.t.text and not self.t.nl and self.t.text not in _RUBY_ENDS and self.t.text not in _RUBY_STOPS and self.t.text != ";":
            row = [self.spread()]
            while self.eat(","):
                row.append(self.spread())
            value = row[0] if len(row) == 1 and row[0].kind != "SpreadElement" else self.make("ArrayExpression", row[0], elements=row)
        kind = "ReturnStatement" if first.text == "return" or value is not None else "ContinueStatement" if first.text == "next" else "BreakStatement"
        return self.make("Valued", first, body=[self.make(kind, first, argument=value, far=first.text == "return", how=first.text)], tails=())

    word_next = word_break = word_return

    def word_yield(self, first: _Tok) -> Node:
        args, _ = self.given()
        bind = self.scope.find("&")
        callee = self.variable(first, "&", bind if bind is not None else self.scope.bind("&"))
        return self.make("CallExpression", first, callee=callee, arguments=args, block=None)

    def word_alias(self, first: _Tok) -> Node:
        return self.renamed(first, self.take(), self.take())

    def word_undef(self, first: _Tok) -> Node:
        """undef a, :b, +"""
        names = [self.take()]
        while self.t.text == ",":
            self.take()
            names.append(self.take())
        return self.make("CallExpression", first, callee=self.called(first, "undef_method"), arguments=[self.symbol(tok, tok.text.lstrip(":")) for tok in names],
                         block=None, bare=False, eigen=self.eigen)

    def renamed(self, first: Any, new: _Tok, old: _Tok) -> Node:
        name = new.text.lstrip(":")
        return self.as_written(self.assignment(first, self.variable(new, name, self.functions.setdefault(name, Bind(name))), "=", self.called(old, old.text.lstrip(":"))), "Alias",
                               new=name, old=old.text.lstrip(":"), eigen=self.eigen)

    # -- what hangs on a value ------------------------------------------------------------------------------------------------

    def postfix(self, first: Any, node: Node) -> Node:
        while True:
            tok = self.t
            word = tok.text
            if word in (".", "&."):
                self.safe = word == "&."
                self.take()
                name = self.take()
                if name.text == "(":                                # f.(x)
                    args, block = self.arguments(")")
                    node = self.make("Send", first, object=node, name="call", arguments=args, block=block, name_end=name.start)
                    continue
                if not re.match(r"[A-Za-z_\x80-\uffff]|[-+*/%<>=~!^|&\[]", name.text) or name.nl and not name.text[:1].isalpha():
                    self.i -= name.text != ""
                    return node
                node = self.send(first, node, name)
            elif word == "::" and not tok.nl and not tok.sp:
                self.take()
                name = self.take()
                if name.text[:1].isupper() and not (self.t.text == "(" and not self.t.sp):
                    held = Node("Identifier", name, name, {"name": name.text, "bind": None, "constant": True})
                    self.named.append(held)
                    node = self.make("MemberExpression", first, object=node, property=self.name_node(name, name.text), computed=False, constant=held)
                else:
                    node = self.send(first, node, name)
            elif word == "[" and not tok.nl and not tok.sp:
                self.take()
                args, _ = self.arguments("]")
                if len(args) == 1 and args[0].kind == "Range":
                    held_ = args[0]
                    begin = held_.begin if held_.begin.kind != "Literal" or held_.begin.value is not None else self.literal(held_.begin, 0)
                    node = self.make("Cut", first, object=node, begin=begin, end_=held_.end_, how=held_.how)
                elif len(args) == 2:
                    node = self.make("Cut", first, object=node, begin=args[0], end_=args[1], how=",", arguments=tuple(args), name="[]", name_end=node.end)
                elif args[2:]:
                    node = self.make("Send", first, object=node, name="[]", arguments=args, block=None, name_end=tok.start)
                else:
                    of = node
                    node = self.member(first, node, args[0] if args else Node("Unknown", tok, tok, {}), True)
                    if not args:                                    # Set[]
                        node = self.as_written(node, "Send", object=of, name="[]", arguments=[], block=None)
            else:
                return node

    def send(self, first: Any, owner: Node, name: _Tok) -> Node:
        word = name.text
        safe, self.safe = self.safe, False
        if self.t.text in _RUBY_SETS and not self.t.nl and self.t.text != "<<=" and re.match(r"\w", word):
            return self.make("Send", first, object=owner, name=word, arguments=[], block=None, name_end=name.end, safe=safe)
        if word[-1] == ":" and len(word) > 1:                       # a ? b.c: d
            self.toks.insert(self.i, _Tok(name.end - 1, name.end, ":", False, False))
            word = word[:-1]
        args, block = self.given()
        if owner.kind == "Literal" and isinstance(owner.value, str) and not args and block is None and word in ("dup", "clone", "to_s", "to_str", "to_sym", "freeze", "itself"):
            return Node("Literal", owner, name, {**owner._fields, "escaped": True, "hard": word == "freeze" or word == "itself" and owner._fields.get("hard", False), "symbol": word == "to_sym" or word not in ("to_s", "to_str") and owner._fields.get("symbol", False)})
        if block is not None and block._fields.get("of_name") and word in ("inject", "reduce"):
            block = self.method_name(block, block.of_name, True)
        if owner.kind == "Send" and owner.block is None and word in ("with_index", "each_with_index") and owner.name in ("map", "collect", "each", "select", "filter", "reject", "each_char", "each_byte"):
            begun = {"collect": "map", "filter": "select", "each_char": "each", "each_byte": "each"}.get(owner.name, owner.name)
            inner = owner.object if owner.name not in ("each_char", "each_byte") else owner
            owner, word = inner, "each_with_index" if begun == "each" else begun + "_with_index"
        plain = word.rstrip("!")
        if owner.kind == "Identifier" and owner.bind is None and (word == "new" and owner.name in ("Proc", "Struct", "Class", "String") or word == "define" and owner.name == "Data"):
            node = self.attached(first, self.make("Send", first, object=owner, name=word, arguments=args, block=block, name_end=name.end))
            if owner.name == "Proc" and node.block is not None:
                return node.block
            if owner.name in ("Struct", "Data"):
                made = self.struct(first, node)
                made._fields["run"] = (node,)
                rest = [self.statement_of(one) for one in args if one.kind != "Literal"]
                return self.make("Valued", first, body=[*rest, self.statement_of(made)], tails=(made,)) if rest else made
            if owner.name == "String":
                said = self.make("ParenthesizedExpression", first, expression=args[0], copied=True) if args and args[0].kind != "ObjectExpression" else self.literal(node, "")
                rest = [self.statement_of(one) for one in args if one is not said._fields.get("expression")]
                return self.make("Valued", first, body=[*rest, self.statement_of(said)], tails=(said,)) if rest else said
            return node
        node = self.attached(first, self.make("Send", first, object=owner, name=plain if plain in _RUBY_BANG else word, arguments=args, block=block, name_end=name.end, in_place=word != plain, safe=safe))
        if word[-1] == "!" and plain in _RUBY_BANG:                 # x.reverse!
            if owner.kind == "Identifier" and owner.bind is not None:
                made = self.assignment(first, self.variable(owner, owner.name, owner.bind), "=", node)
                made._fields["run"] = (node,)
                return made
        return node

    safe = False                                                    # x&.y

    def struct(self, first: Any, node: Node) -> Node:
        """Struct.new(:a, :b): a class"""
        names = [one for one in node.arguments if one.kind == "Literal" and isinstance(one.value, str)]
        params, body, members = [], [], []
        for one in names:
            bind = Bind(one.value)
            params.append(self.variable(one, one.value, bind))
            field = Node("MemberExpression", one, one, {"object": Node("ThisExpression", one, one, {}), "property": self.name_node(one, "@" + one.value), "computed": False})
            body.append(self.statement_of(self.assignment(one, field, "=", self.variable(one, one.value, bind))))
            members.append(self.getter(one, one.value))
        build = Node("FunctionExpression", node, node, {"id": None, "params": params, "body": Node("BlockStatement", node, node, {"body": body})})
        members.append(Node("MethodDefinition", node, node, {"key": self.name_node(node, "initialize"), "value": build, "method_kind": "constructor"}))
        if node.block is not None and node.block in self.blocks:    # Struct.new(:a) do ... end
            self.blocks.remove(node.block)
            members += self.members(node.block.body.body)
        return self.make("ClassExpression", first, id=None, parent=None, body=Node("ClassBody", node, node, {"body": members}))


def parse(text: str, lang: str, page: bool = False, short: bool = True) -> Tuple[Node, Names]:
    """`page`: a PHP file, with other things around its <?php ... ?>, and around its <? ... ?> when that is `short` for it"""
    reader: Any = PhpReader(text, page, short) if lang == "php" else RubyReader(text)
    tree = reader.read()
    return tree, Names(reader)
