"""What PHP and Ruby files hide: the sweep of jh_values over the nodes that jh_wordparse gives.

It follows what an expression can stand for through variables, functions, blocks, classes, lists and tables, and works out the text
functions of both languages. A block that is done with every item of a list is read once more for each, so that the order is known.
What is not followed, but made of constants alone, can be any name of a function."""
import itertools
import re
from typing import AbstractSet, Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union

import jh_inplace
import jh_jsparse
import jh_library
import jh_patterns
import jh_phptext
import jh_rubytext
import jh_runphp
import jh_runruby
import jh_wordparse
from jh_looks import SECRET_NAME_RE
from jh_phplex import SHORT_RE
from jh_texts import LONGEST, Units, as_text
from jh_values import (ANY, EMPTY, HIDDEN, OTHER, SAID, MOST_COPIED, MOST_LISTS, MOST_WRITTEN, NUMBER, _FETCH, _PUT, SMALL, Atom, Called, Found, _around, _can_be, _found, _is_run, _js_gathered,
                       is_hidden, _JS_FUNCTIONS, _JS_LOOPS, _Language, _NAMES, _Script, _WHOLE, together)


# what gives the same for the same arguments, whenever the program runs: what is not worked out below is a text that is not known
_PHP_CLOSED = frozenset((
    "stdClass", "stdclass", "ArrayObject", "arrayobject",
    "strrev", "base64_decode", "str_rot13", "implode", "join", "chr", "hex2bin", "str_replace", "str_ireplace", "strtolower", "strtoupper", "ucfirst", "lcfirst", "substr",
    "sprintf", "trim", "ltrim", "rtrim", "urldecode", "rawurldecode", "pack", "strtr", "str_repeat", "explode", "array_reverse", "str_split", "strval", "ord", "hexdec", "intval",
    "vsprintf", "array_map", "html_entity_decode", "stripslashes", "array_values", "array_merge", "preg_replace", "substr_replace", "wordwrap", "chunk_split", "nl2br", "ucwords",
    "strstr", "stristr", "strrchr", "gzinflate", "gzuncompress", "gzdecode", "convert_uudecode", "convert_uuencode", "quoted_printable_decode", "htmlspecialchars_decode",
    "htmlspecialchars", "htmlentities", "base64_encode", "bin2hex", "dechex", "decbin", "bindec", "octdec", "decoct", "md5", "sha1", "crc32", "base_convert", "hash", "json_decode",
    "json_encode", "iconv", "mb_convert_encoding", "mb_substr", "mb_strtolower", "mb_strtoupper", "mb_convert_case", "mb_str_split", "utf8_decode", "utf8_encode", "array_pop",
    "array_shift", "array_slice", "array_filter", "array_keys", "array_flip", "array_combine", "array_column", "range", "end", "reset", "current", "next", "key", "max", "min",
    "str_pad", "strpbrk", "addslashes", "addcslashes", "stripcslashes", "strip_tags", "array_reduce", "preg_split", "str_word_count", "array_fill", "array_chunk", "array_unique",
    "array_pad", "array_splice", "array_walk", "array_product", "array_sum", "abs", "strlen", "strpos", "stripos", "strrpos", "count", "sizeof", "similar_text", "soundex",
    "metaphone", "sscanf", "long2ip", "ip2long", "number_format", "floor", "ceil", "round", "ctype_alpha", "array_key_first", "array_key_last", "array_first", "array_last", "clamp", "array_search", "in_array",
    "urlencode", "rawurlencode", "print_r", "var_export", "serialize", "strncmp", "strcmp", "chop", "strspn", "mb_str_pad", "mb_strrev", "mb_strlen", "mb_ord", "mb_chr",
    "preg_replace_callback", "array_fill_keys", "array_diff", "array_intersect", "array_key_exists", "array_intersect_key", "array_diff_key", "sort", "rsort", "ksort", "krsort",
    "asort", "arsort", "usort", "uasort", "uksort", "call_user_func", "call_user_func_array", "constant", "define", "defined", "iterator_to_array", "array_push", "array_unshift", "array_splice", "unset",
    "is_string", "is_array", "is_null", "is_callable", "function_exists", "array_is_list", "str_contains", "str_starts_with", "str_ends_with", "ucwords", "lcg_value", "fdiv", "intdiv",
    "preg_match", "preg_match_all", "parse_str", "mb_parse_str", "putenv", "getenv", "basename", "dirname", "strtok", "str_getcsv", "filter_var", "pow", "fmod", "sqrt", "ctype_digit", "ctype_upper", "nl_langinfo", "array_walk_recursive", "array_replace", "array_flip", "array_rand_none", "compact", "extract", "settype",
    "set_error_handler", "set_exception_handler"))
_PHP_GIVES_BACK = frozenset(("set_error_handler", "set_exception_handler"))
_PHP_FILLS = {"sscanf": 2, "fscanf": 2, "similar_text": 2}         # from here on they put something into what they are given
_RUBY_CLOSED = frozenset(("Base64", "String", "Array", "Integer", "Float", "Hash", "Math", "Zlib", "JSON", "Struct", "Set", "Range", "Symbol", "Regexp", "Kernel", "Object", "Module", "Class",
                          "CGI", "URI", "File", "Shellwords", "CSV", "StringIO", "format", "sprintf", "lambda", "proc", "method", "send", "__send__", "public_send", "binding", "itself", "loop", "Inflate", "Comparable", "Enumerable",
                          "Marshal", "IO", "OpenStruct", "raise", "freeze", "puts", "print", "p", "block_given?", "Rational", "Complex", "Proc", "Method", "NilClass", "Encoding", "UTF_8"))
_RUBY_PATHS = frozenset(("basename", "extname", "dirname", "join"))
_RUBY_SENDS = frozenset(("send", "__send__", "public_send", "method", "public_method", "instance_method", "try", "singleton_method"))
_RUBY_SAME = frozenset(("string", "read", "rewind", "dup", "clone", "deep_dup", "freeze", "itself", "lazy", "force", "eager", "to_enum", "each_entry", "+@", "-@", "unbind", "bind", "to_proc", "curry", "encode", "force_encoding", "b",
                        "unicode_normalize", "scrub", "to_set", "extend", "taint", "untaint", "strict_encode", "to_str", "to_ary"))
_RUBY_CODED = frozenset(("encode", "force_encoding", "b", "unicode_normalize", "scrub"))        # they change nothing but how a text is written
_RUBY_ENDS = {"even?": lambda n: n % 2 == 0, "odd?": lambda n: n % 2 == 1, "zero?": lambda n: n == 0, "positive?": lambda n: n > 0, "negative?": lambda n: n < 0,
              "nonzero?": lambda n: n != 0, "succ": lambda n: n + 1, "next": lambda n: n + 1, "pred": lambda n: n - 1, "abs": abs, "magnitude": abs, "to_i": lambda n: n, "to_int": lambda n: n,
              "floor": lambda n: n, "ceil": lambda n: n, "round": lambda n: n, "ord": lambda n: n, "hash": lambda n: None}
_RUBY_SIGNS = frozenset(("+", "-", "*", "/", "%", "**", "^", "&", "|", ">>", "==", "!=", "<", ">", "<=", ">=", "<=>"))
_SUMS: Dict[str, Callable[[int, int], Optional[int]]] = {
    "plus": lambda a, b: a + b, "+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b, "^": lambda a, b: a ^ b, "&": lambda a, b: a & b, "|": lambda a, b: a | b,
    "<<": lambda a, b: a << b if 0 <= b < 64 else None, ">>": lambda a, b: a >> b if 0 <= b < 64 else None, "**": lambda a, b: a ** b if 0 <= b < 64 else None}
_COMPARES = frozenset(("==", "!=", "===", "!==", "<", "<=", ">", ">="))


def _with_letter(text: str, i: Any, letter: Any) -> Any:
    """$text[i] = letter: behind its end PHP puts blanks between them"""
    if not isinstance(i, int) or not isinstance(letter, str) or not letter or i < -len(text):
        return None
    if i >= LONGEST:
        return ...
    i = i + len(text) if i < 0 else i
    return text[:i].ljust(i) + letter[:1] + text[i + 1:]


class _Words(_Script):
    """What both languages share."""

    by_any_name = False
    known: FrozenSet[str] = frozenset()
    php = False
    list_join = False
    lists_say = False
    itself = False
    is_script = place_too = False
    no_method = frozenset()
    closed: FrozenSet[str] = frozenset()
    text_methods: FrozenSet[str] = frozenset()
    adds = frozenset((("f", "+"),))
    from_the_end = True
    apart: AbstractSet[int] = frozenset()           # where a hidden name stands that is known in each of the calls

    def is_too_large(self, most: Any) -> bool:
        return False                                                # (that is known of scripts only)

    def can_run(self, texts: Set[str]) -> bool:
        return bool(texts)                                          # (what each call is given is not kept here: as far as anyone can say, yes)

    def __init__(self, text: str, lang: str, page: bool = False, short: bool = True) -> None:
        tree, names = jh_wordparse.parse(text, lang, page, short)
        run = self.interpreter(tree, names)
        is_run = run is None or _is_run(run)                        # (on the tree as it is written)
        _js_gathered(tree)
        super().__init__(tree, names)
        self.run, self.is_run = run, is_run and not names.lost      # (another reading would not find more in what is lost)
        self.text_ = text
        self.beyond: Dict[Tuple[Atom, int], int] = {}               # a[9] = x, in a shorter list
        self.s.numbers_first, self.s.units = False, None if lang == "php" else jh_rubytext.as_letters
        self.s.back = {} if lang == "ruby" else None
        self.within: Dict[Any, Any] = {}                            # $this -> its class
        self.mixed_in: Dict[Any, List[Any]] = {}                    # a class -> what it stands on, and the modules that it takes in
        self.classes: Dict[Any, Atom] = {}
        self.this_of: Dict[Any, int] = {}
        self.outer: Dict[Any, Any] = {}                             # a block -> the function that it stands in
        self.takes: Dict[int, int] = {}                             # function -> the slot of its block
        self.first_of: Dict[int, int] = {}                          # function -> the slot of its first name
        self.changing: Set[int] = set()                             # { |x| x << "a" }: it gives what it was given, changed
        self.by_name: Dict[str, List[Any]] = {}                     # .name -> what is given to it anywhere
        self.as_lists: Dict[Tuple[int, str], int] = {}
        self.functions_of: Dict[Any, int] = {}
        self.ready: Dict[Any, Atom] = {}                            # the functions of the language, as functions with slots
        self.added: Dict[int, List[Tuple[int, int, int]]] = {}      # table -> what is put into it: where, name, value
        self.like: Dict[int, int] = {}                              # a table -> the one that it is a copy of
        self.begun: Dict[int, List[Tuple[int, int]]] = {}
        self.places: Dict[Atom, List[Tuple[int, int]]] = {}
        self.sorted_: Set[Atom] = set()
        self.tables: Dict[int, List[Atom]] = {}                     # expression -> the tables that it makes
        self.put_last: Set[Any] = set()                             # what is put behind a text
        self.all_loops: Optional[jh_inplace.Regions] = None
        self.by_number += [self.takes, self.first_of]

    def signs(self, text: str) -> Iterable[str]:
        return text

    def shown(self, text: str) -> str:
        return as_text(text) if self.php else jh_rubytext.shown(text)

    def build(self) -> None:
        self.left = set()
        self.optional = set()
        self.returns = {}
        self.again = set()
        self.homes = {}
        self.yields = {}
        self.renamed()
        order: List[Tuple[Any, Any]] = []
        todo: List[Tuple[Any, Any, Any]] = [(self.tree, None, None)]
        while todo:
            node, home, within = todo.pop()
            order.append((node, home))
            kind = node.kind
            if (kind in _JS_LOOPS or self.is_loop(node)) and node not in self.again:
                self.again.update(n for n in jh_jsparse.walk(node) if n is not node and n.kind in ("AssignmentExpression", "CallExpression", "Append", "Send") or n.kind in _JS_LOOPS)
            elif kind == "AssignmentExpression" and node.left.kind == "Identifier" and node.operator == "=":
                self.homes.setdefault(self.scopes.resolve(node.left), set()).add(home)
            elif kind == "ThisExpression":
                self.within[node] = within
            elif kind == "CallExpression" and node.callee.kind == "Identifier" and within is not None:                 # super("a"), and to_s in a class
                self.within[node.callee] = within
            elif kind == "MethodDefinition":
                self.class_at[node.value], self.member_of[node.value] = within, node
                if node.method_kind == "set":
                    self.asks_first.add("%set " + node.key.name)
            elif kind == "ArrayPattern":
                self.optional.update(item for item in node.elements if item is not None)
            elif kind in ("ClassDeclaration", "ClassExpression"):
                within = node
                self.classes[node] = self.s.object()
                self.kinds.add(self.classes[node][1])
            if kind in _JS_FUNCTIONS:
                self.returns[node] = self.s.slot()
                self.outer[node] = home if node._fields.get("is_block") else None
                home = node
            todo += [(child, home, within) for child in jh_jsparse.children(node)]
        self.everything_in = order
        self.behind_ifs(node for node, _ in order if node.kind == "BlockStatement")
        for node, home in reversed(order):
            self.compile(node, home)
        self.taught()
        self.stand_for()

    def interpreter(self, tree: Any, names: Any) -> Any:
        """What does the file do with the values that it holds itself?"""
        return None

    def makes(self, node: Any) -> bool:
        return node.kind != "Literal"

    def is_loop(self, node: Any) -> bool:
        """a.each { ... }, but not a.tap { ... }"""
        return node.kind == "Send" and node.block is not None and node.block.kind in _JS_FUNCTIONS and node.name not in _RUBY_ONCE

    def loops(self) -> Iterable[Any]:
        return [one if one.kind in _JS_LOOPS else one.block for one in jh_jsparse.walk(self.tree) if one.kind in _JS_LOOPS or self.is_loop(one)]

    def compile(self, node: Any, home: Optional[Any]) -> None:
        how = getattr(self, "on_" + node.kind, None)
        if how is not None:
            self.made_here(node)
            how(node, home)
        else:
            super().compile(node, home)

    def begin(self, node: Any, *slots: Optional[int]) -> int:
        """The slot of what this expression gives"""
        out = self.of[node] = self.s.slot()
        self.s.made_of([at for at in slots if at is not None], out)
        return out

    def name_slot(self, bind: Any) -> int:
        if bind not in self.names:
            self.names[bind] = self.s.slot()
        return self.names[bind]

    # -- names, functions and classes ---------------------------------------------------------------------------------------

    def on_Identifier(self, node: Any, home: Any) -> None:
        bind = self.scopes.resolve(node)
        self.of[node] = self.name_slot(bind) if bind is not None else self.s.slot(("f", node.name))

    def on_Name(self, node: Any, home: Any) -> None:
        pass

    def on_Unknown(self, node: Any, home: Any) -> None:
        self.begin(node, *[self.slot_of(one) for one in node._fields.get("parts", ())])

    def on_ThisExpression(self, node: Any, home: Any) -> None:
        within = self.within.get(node)
        if within is None:
            self.of[node] = self.s.slot(("f", _NAMES))
            self.s.open.add(self.of[node])
            return
        if node._fields.get("said") == "parent" and within.parent is not None:
            above = self.of[node] = self.s.slot()
            self.s.wait(self.slot_of(within.parent), lambda a: self.s.learn(above, a) if a[0] == "o" else None)
            if self.is_above(node):
                self.s.open.add(above)
            return
        if within not in self.this_of:
            at = self.this_of[within] = self.s.slot(self.classes[within])
            if within.parent is not None:
                self.s.wait(self.slot_of(within.parent), lambda a: self.s.learn(at, a) if a[0] == "o" else None)
        self.of[node] = self.this_of[within]

    def takes_in(self, written: Any) -> Sequence[Any]:
        """The traits, or the modules, that a class has the methods of"""
        return written._fields.get("mixed", ())

    def on_ClassDeclaration(self, node: Any, home: Any) -> None:
        s, made = self.s, self.classes[node]
        for one in node.body.body:
            if one.kind == "MethodDefinition" and one.method_kind in ("get", "set"):                      # public $a { get => ...; }
                s.put(made, ("s", one.key.name if one.method_kind == "get" else "%set " + one.key.name), self.returns[one.value] if one.method_kind == "get" else self.slot_of(one.value))
            elif one.kind == "PropertyDefinition" or one.kind == "MethodDefinition":
                name = "%new" if one.kind == "MethodDefinition" and one.method_kind == "constructor" else self.method_key(one.key.name) if one.kind == "MethodDefinition" else one.key.name
                s.put(made, ("s", name), self.slot_of(one.value))
                self.by_name.setdefault(name, []).append(one.value)
            elif one.kind == "ExpressionStatement" and one.expression.kind == "AssignmentExpression" and one.expression.left.kind == "Identifier":
                s.put(made, ("s", one.expression.left.name), self.slot_of(one.expression.left))         # class K; W = "x"; end
        if node.parent is not None:
            s.spread[made[1]] = [self.slot_of(node.parent)]
        mixed = [self.slot_of(one) for one in self.takes_in(node)]                                        # class A { use T { T::a as b; } }
        if mixed:
            s.spread[made[1]] = s.spread.get(made[1], []) + mixed
        for _, old, new in node._fields.get("whose", ()):
            if new:
                out = s.slot()
                for at in mixed:
                    s.wait(at, lambda a, old=old, out=out: self.look_up(a, ("s", old), out, False) if a[0] == "o" else None)
                s.put(made, ("s", new), out)
        self.of[node] = s.slot(made)
        if node.id is not None:
            at = self.name_slot(self.scopes.resolve(node.id))
            self.values.give(at, node)
            s.learn(at, made)

    on_ClassExpression = on_ClassDeclaration

    def method_key(self, name: str) -> str:
        return name

    def on_PropertyDefinition(self, node: Any, home: Any) -> None:
        if SECRET_NAME_RE.search(node.key.name):
            self.secret.append(node.value)

    def on_MethodDefinition(self, node: Any, home: Any) -> None:
        pass

    def on_function(self, node: Any, home: Any) -> None:
        super().compile(node, home)
        which = len(self.s.functions) - 1
        if node.params and node.params[0].kind == "Identifier":
            self.first_of[which] = self.name_slot(self.scopes.resolve(node.params[0]))
            body = node.body if node.body is not None else node
            if body.kind == "Append" and body.left.kind == "Identifier" and body.left.bind is node.params[0].bind:
                self.changing.add(which)
        held = node._fields.get("block")
        if held is not None:
            self.takes[which] = self.name_slot(self.scopes.resolve(held))

    def slot_of_all(self, function: Any) -> Optional[int]:
        held = function._fields.get("all_given")
        return None if held is None else self.name_slot(self.scopes.resolve(held))

    on_FunctionDeclaration = on_FunctionExpression = on_ArrowFunctionExpression = on_function

    def on_ReturnStatement(self, node: Any, home: Any) -> None:
        while node._fields.get("far") and self.outer.get(home) is not None:         # (from the method, not only from its block)
            home = self.outer[home]
        super().compile(node, home)

    def on_NameOf(self, node: Any, home: Any) -> None:
        """$$name"""
        name = self.slot_of(node.argument)
        out = self.begin(node, name)
        self.s.wait(name, lambda k: self.s.flow(self.variable(node, k), out))

    def variable(self, node: Any, key: Atom) -> Optional[int]:
        bind = node.scope.find(node.sign + str(key[1])) if key[0] == "s" and key[1] else None
        return self.name_slot(self.scopes.every(bind)) if bind is not None else None

    def place_of(self, target: Any) -> Tuple[Optional[str], ...]:
        return (self.text_[target.start:target.end].replace(" ", ""),)

    def field(self, node: Any) -> Optional[int]:
        base = self.bare(node.object)
        if node.computed or base.kind not in ("Identifier", "ThisExpression") or base in self.within and self.within[base] is not None:
            return None
        key = (self.scopes.plain(base) or base.name if base.kind == "Identifier" else "this", node.property.name)
        if key not in self.fields:
            self.fields[key] = self.s.slot()
            self.s.aside.add(self.fields[key])
        return self.fields[key]

    # -- what is given to a name --------------------------------------------------------------------------------------------

    def on_AssignmentExpression(self, node: Any, home: Any) -> None:
        super().compile(node, home)
        if node.left.kind == "MemberExpression" and node.operator != "=":
            self.also(node.left.object, node.right)
            if not node.left.computed:
                self.by_name.setdefault(node.left.property.name, []).append(node.right)
        if node._fields.get("same"):                                # $a = &$b
            self.s.flow(self.slot_of(node.left) if node.left.kind != "Identifier" else self.binding(node.left), self.slot_of(node.right))
            self.also(node.right, node.left)                        # (what is put into $a is put into $b)
            if node.right.kind == "MemberExpression":
                self.also(node.right.object, node.left)

    def assign(self, target: Any, source: Optional[int], value: Any = None) -> None:
        s = self.s
        if source is not None and target.kind == "NameOf":
            s.wait(self.slot_of(target.argument), lambda k: s.flow(source, self.variable(target, k)))
            self.left.add(target)
        elif source is not None and target.kind == "MemberExpression":
            name = getattr(target.property, "name", None) if not target.computed else getattr(target.property, "value", None)
            if name is not None:
                self.by_name.setdefault(str(name), []).append(value)
            self.left.add(target)
            self.is_filled(self.slot_of(target.object))
            if target.computed or target.object.kind != "ThisExpression":
                followed = (not target.computed or target.property.kind == "Literal") and (self.php or name not in ("@default", "@default_proc"))
                self.also(target.object, value, under=str(name) if name is not None else "", assigned=followed)
            s.flow(source, self.field(target))
            key, owner = self.slot_of(target.property) if target.computed else s.slot(("s", name)), self.slot_of(target.object)
            s.wait(owner, lambda a: self.put_under(target, a, key, source, owner) if a[0] != "l" or not self.changed(a, target, self.set_step(key, source)) else None)
            self.note(target)
            self.is_given(target, key, self.field(target), source)
            if target.computed:
                self.letter_set(target, owner, key, source)
        else:
            super().assign(target, source, value)

    def also(self, target: Any, *values: Any, under: str = "", assigned: bool = False) -> None:
        super().also(target, *values, under=under, assigned=assigned)
        if target.kind == "MemberExpression" and not target.computed:
            self.by_name.setdefault(target.property.name, []).extend(values)

    def letter_set(self, target: Any, owner: int, key: int, source: int) -> None:
        """$names[0][1] = "v": a letter of a text that stands in a list"""
        where = self.bare(target.object)
        if where.kind == "MemberExpression":
            step = self.text_step(lambda text, given: _with_letter(text, *given), [key, source])
            self.changed_in(self.slot_of(where.object), self.key_of(where), target, step)
            self.changed_at(self.field(where), target, step)

    def put_under(self, node: Any, a: Atom, key: int, source: int, owner: int) -> None:
        """a[key] = source"""
        s = self.s
        if a[0] in "oa" and self.first(("put", node, a, source)):
            self.under_a_key(a, key, source, lambda k: s.put(a, k, source))
            self.added.setdefault(a[1], []).append((-1 if node in self.again else node.start, key, source))
        elif a[0] == "l" and self.first(("put", node, a, source)):
            def fill() -> None:
                for i, value in sorted(self.places.pop(a, ())):
                    if -len(s.lists[a[1]]) <= i < len(s.lists[a[1]]):                        # (a[-1] = x: the last one)
                        s.flow(value, s.lists[a[1]][i])
                    elif (a, i) in self.beyond:
                        s.flow(value, self.beyond[a, i])
                    else:
                        at = self.beyond[a, i] = s.slot()
                        s.flow(value, at)
                        s.add_item(a, at)
                        if a in self.logs:                          # (it was not there at the beginning: a[2] = x behind an a.unshift(y))
                            self.logs[a].put.add(at)

            def place(k: Atom) -> None:
                if k[0] == "n":
                    self.places.setdefault(a, []).append((k[1], source))
                    s.due["place", a] = s.within(fill)
            s.wait(key, place)
        elif a[0] == "s" and s.back is not None:
            self.changed_text(owner, node, self.text_step(_with_part, [key, source]))
        elif a[0] == "s" and a[1]:
            if node in self.again or self.loops_around(node):
                s.unsure.update((owner, *s.flows[owner]))
            self.constants([key, source], lambda given: self.say(_with_letter(a[1], *given), owner))

    def loops_around(self, node: Any) -> bool:
        if self.all_loops is None:
            self.all_loops = jh_inplace.Regions((*self.place(one), one) for one in self.loops())
        return self.reading is None and bool(self.all_loops.at(node.start))

    def name_of_key(self, key: Any, name: str) -> int:
        """1 => "a": here a number stays a number"""
        return self.slot_of(key) if key.kind == "Literal" else super().name_of_key(key, name)

    # -- lists and tables ---------------------------------------------------------------------------------------------------

    def on_ArrayExpression(self, node: Any, home: Any) -> None:
        super().compile(node, home)
        if self.php and not node.elements:                          # $a = []; $a["k"] = ...
            self.s.learn(self.of[node], self.empty(self.of[node]))

    def on_ObjectExpression(self, node: Any, home: Any) -> None:
        super().compile(node, home)
        if not node.properties:
            for a in self.s.held[self.of[node]]:
                self.begun[a[1]] = []

    def empty(self, out: Optional[int] = None) -> Atom:
        made = self.s.object(out)
        self.begun[made[1]] = []
        return made

    def begins_like(self, made: Atom, a: Atom, loose: bool) -> None:
        self.like[made[1]] = -1 if loose else a[1]

    def table(self, atom: Atom, name: str, out: int) -> None:
        """The values of a table, its names, or both side by side: told when all that is put into it is known"""
        self.s.due["table", atom, name, out] = self.s.within(lambda: (self.in_written_order(atom), self.s.give_rows(atom, name, out, lambda: self.any_row(atom, name, out))))

    def in_written_order(self, atom: Atom) -> None:
        held = self.s.objects[atom[1]]
        if atom[1] in self.like and self.first(("written like", atom)):                             # (a copy: as the other one, and what is put into it)
            if self.like[atom[1]] >= 0:
                self.in_written_order(("o", self.like[atom[1]]))
                held.written = self.s.objects[self.like[atom[1]]].written
        if atom[1] not in self.begun:
            self.begun[atom[1]] = list(held.written or ())
        rows, more = self.begun[atom[1]], sorted(self.added.get(atom[1], ()))
        if more and (rows or held.written is not None or not held.written):
            whole = rows + [(key, value) for _, key, value in more]
            names = [frozenset(self.s.held[key]) for key, _ in whole]
            held.written = whole if more[0][0] >= 0 and len(set(names)) == len(names) and all(len(n) == 1 for n in names) else None
            if held.written is None and more[0][0] >= 0:            # (without those of which nobody knows the name)
                known = [(row, n) for row, n in zip(whole, names) if n]
                if len(known) < len(whole) and len({n for _, n in known}) == len(known) and all(len(n) == 1 for _, n in known):
                    held.but_for = [row for row, _ in known]

    def listed(self, at: int, what: str = "values") -> int:
        """A list as it is, and a table as the list of its values"""
        if (at, what) not in self.as_lists:
            out = self.as_lists[at, what] = self.s.slot()
            self.s.made_of((at,), out)
            self.s.wait(at, lambda a: self.table(a, what, out) if a[0] == "o" and a[1] not in self.kinds else self.s.learn(out, a))
        return self.as_lists[at, what]

    def in_a_list(self, at: int) -> int:
        """A list, or a table, as the list of its values, and "x" as ["x"]"""
        if (at, "in a list") not in self.as_lists:
            out = self.as_lists[at, "in a list"] = self.s.slot()
            self.s.made_of((at,), out)
            self.s.wait(self.listed(at), lambda a: self.s.learn(out, a) if a[0] == "l" else None)
            alone = self.s.list_of([at], out)
            self.s.wait(at, lambda a: self.s.learn(out, alone) if a[0] not in "lo" else None)
        return self.as_lists[at, "in a list"]

    def shaped(self, key: Any, a: Atom, args: Sequence[int], how: Callable[[List[int], List[Any]], Any], out: int) -> None:
        """out = what `how` makes of the items (their slots) and of the plain arguments: one of them, or a list, or lists in it"""
        def now(given: List[List[int]], loose: Union[bool, str]) -> None:
            items = given[0]
            if not self.first((key, out, tuple(items), loose)):
                return

            def tell(values: List[Any]) -> None:
                try:
                    got = how(items, values)
                except (TypeError, IndexError, ValueError):
                    got = None
                if isinstance(got, int):
                    self.s.flow(got, out)
                elif got is not None and len(got) <= LONGEST:
                    self.s.give_list((key, *map(str, values)), [self.nest(out, one) for one in got], out, None, loose)
            self.constants(list(args), tell)
        self.rows((self.s.slot(a),), now)

    def tabled(self, a: Atom, out: int) -> None:
        """[["a", 1], ["b", 2]].to_h"""
        def now(given: List[List[int]], loose: Union[bool, str]) -> None:
            def tell(*atoms: Atom) -> None:
                if all(b[0] == "l" and len(self.s.lists[b[1]]) == 2 for b in atoms) and self.first(("table of", out, atoms)):
                    self.s.learn(out, self.table_of([(self.s.lists[b[1]][0], self.s.lists[b[1]][1]) for b in atoms], bool(loose), out))
            self.s.together(given[0], tell)
        self.rows((self.s.slot(a),), now)

    def table_of(self, rows: List[Tuple[int, int]], loose: bool, out: int) -> Atom:
        """A new table for this expression. One that is made again and again (a = a.merge(b), in a loop) is one table in the end."""
        mine = self.tables.setdefault(out, [])
        if len(mine) < MOST_LISTS:
            mine.append(self.s.object(out))
        else:
            loose = True
        made = mine[-1]
        self.s.objects[made[1]].written = None if loose else rows
        for key, value in rows:
            self.under(made, key, value)
        return made

    def joins(self, a: Atom, by: Optional[int], out: int) -> None:
        """A list as one text, and the lists in it as well"""
        def tell(given: List[Any]) -> None:
            glue = given[1] if len(given) > 1 else ""
            if isinstance(given[0], list) and isinstance(glue, str) and None not in given[0]:
                self.say(glue.join(map(str, given[0])), out)
            elif glue is None:
                self.s.learn(out, ANY)

        def unsure() -> None:
            self.s.learn(out, ANY)
            self.s.unsure.add(out)
        rest = [by] if by is not None else []
        self.strung(a, by, "", out)
        self.constants([self.s.slot(a)] + rest, tell, unsure, unsure)
        if self.first(("lists in it", a, out)):
            whole = self.s.slot()
            self.s.items(a, lambda item: self.s.wait(item, lambda b: self.flat(a, whole) if b[0] == "l" and self.first(("flat for", whole)) else None))
            self.constants([whole] + rest, tell, unsure, unsure)

    def ordered_by(self, a: Atom, key: Callable[[int], Optional[int]], backwards: bool, texts: bool, out: int, node: Any) -> None:
        loosely = lambda: self.s.give_list("any order", list(self.s.lists[a[1]]), out, None, True)                    # noqa: E731
        self.rows((self.s.slot(a),), lambda given, more: self.in_order(given[0], key, backwards, texts, out, loosely))

    def nothing(self) -> int:
        """What two items are compared with to know the place of one: 0, and a list and a table of zeros"""
        if "nothing" not in self.ready:
            s = self.s
            zero = s.slot(("n", 0))
            table = s.object()
            s.put(table, ANY, zero)
            self.ready["nothing"] = ("n", s.slot(("n", 0), s.list_of([zero] * 4), table))
        return self.ready["nothing"][1]

    # -- functions that are handed on ---------------------------------------------------------------------------------------

    def ready_made(self, key: Any, how: Callable[[List[int], int], Any]) -> Atom:
        """A function of the language, as one that can be read once more for each item"""
        if key not in self.ready:
            s = self.s
            params: List[Optional[int]] = [s.slot() for _ in range(key[0])]
            result = s.slot()
            s.functions.append((params, result, None))
            which = len(s.functions) - 1
            self.ready[key] = ("r", which)

            def read(args: Sequence[Optional[int]]) -> int:
                out = s.slot()
                how([at if at is not None else s.slot() for at in args[:key[0]]], out)
                return out
            how([at for at in params if at is not None], result)
            self.small[which] = (1, read, [])
        return self.ready[key]

    def as_function(self, at: Optional[int], many: int = 1) -> int:
        """The functions in this slot, and those that it names"""
        if at is None:
            return self.s.slot()
        if (at, many) not in self.functions_of:
            out = self.functions_of[at, many] = self.s.slot()
            self.s.wait(at, lambda a: self.a_function(a, many, out))
        return self.functions_of[at, many]

    def a_function(self, a: Atom, many: int, out: int) -> None:
        raise NotImplementedError

    def picked(self, node: Any, a: Atom, function: int, out: int, no: bool = False, number: bool = False) -> None:
        """The items for which the function says yes, or those for which it does not"""
        self.goes_through(node, a, function, None, (), number)
        s = self.s

        def test(f: Atom, item: int, i: int) -> Optional[int]:
            got = self.read_again(f[1], (item, i) if number else (item,))
            if got is None or not no:
                return got
            other = s.slot()
            self.constants([got], lambda given: self.say(int(not self.holds(given[0])), other) if given[0] is not None else None)
            return other

        def loosely() -> None:
            s.give_list("some", list(s.lists[a[1]]), out, None, True)
        s.wait(function, lambda f: self.rows((s.slot(a),), lambda given, loose: self.kept(given[0], lambda item, i: test(f, item, i), out, loosely)) if f[0] == "r" else None)

    def asks_for_order(self, f: Atom) -> None:
        """usort($a, f): which two items it is given, and how often, nobody can say"""
        if f[0] == "r":
            self.used(f[1], None, (), None)

    def part_of(self, item: int, i: int) -> int:
        """row[0], row[1]"""
        key = ("part", item, i)
        if key not in self.nested:
            at = self.nested[key] = self.s.slot()
            self.member(item, self.number(i), None, at)
        return self.nested[key]

    # -- expressions --------------------------------------------------------------------------------------------------------

    def on_Valued(self, node: Any, home: Any) -> None:
        out = self.begin(node)
        for one in node.tails:
            self.s.flow(self.slot_of(one), out)

    def on_Rows(self, node: Any, home: Any) -> None:
        self.of[node] = self.listed(self.slot_of(node.argument), "values" if self.php else "entries")

    def on_Pairs(self, node: Any, home: Any) -> None:
        source = self.slot_of(node.argument)
        out = self.begin(node, source)
        back = node.back

        def tell(a: Atom) -> None:
            if a[0] == "o" and back is not True:
                self.table(a, "entries", out)
            elif a[0] == "l" and back is None:
                self.s.learn(out, a)
            elif a[0] == "l" or a[0] == "o":
                rows = self.s.slot(a) if a[0] == "l" else self.listed(self.s.slot(a), "entries")
                self.s.wait(rows, lambda b: self.shaped("pairs", b, [], lambda items, _: [[item, self.number(i)] if back else [self.number(i), item] for i, item in enumerate(items)], out))
        self.s.wait(source, tell)

    def number(self, i: int) -> int:
        key = ("number", i)
        if key not in self.nested:
            self.nested[key] = self.s.slot(("n", i))
        return self.nested[key]

    def on_Chr(self, node: Any, home: Any) -> None:
        """What << puts behind a text: a number is the letter of that number"""
        source = self.slot_of(node.argument)
        out = self.begin(node, source)
        self.letter(source, out)

    def letter(self, source: int, out: int) -> None:
        self.s.wait(source, lambda a: self.s.learn(out, ("s", chr(a[1])) if a[0] == "n" and 0 <= a[1] < 0x110000 else a))

    def on_Either(self, node: Any, home: Any) -> None:
        """match, case: the first that fits, when it is known what is asked for, and else any of them"""
        out = self.begin(node)
        options = [self.slot_of(one) for one in node.options]

        def any_of() -> None:
            for one in options:
                self.s.flow(one, out)
        if not node.when or not self.deciding:
            any_of()
            return
        plain = node.parts[0].kind == "Literal" and node.parts[0].raw == "true"

        def choose(given: List[Any]) -> None:
            for option, which in zip(options, node.when):
                if not which or any(self.holds(given[i - 1]) if plain else str(given[i]) == str(given[0]) for i in which):
                    self.s.flow(option, out)
                    return
        self.decide([self.slot_of(one) for one in node.parts[1 if plain else 0:]], choose, any_of)

    def on_Joined(self, node: Any, home: Any) -> None:
        parts = [self.slot_of(one) for one in node.parts]
        out = self.begin(node)
        self.made.append(node)
        self.joined([self.s.slot(("s", ""))] + [self.as_text(at) for at in parts], out)

    def as_text(self, at: int) -> int:
        """An object in a text is what its method for that gives."""
        key = ("text", at)
        if key not in self.nested:
            out = self.nested[key] = self.s.slot()
            self.s.made_of((at,), out)

            def tell(a: Atom) -> None:
                if a[0] == "o" and a[1] in self.kinds:
                    got = self.s.slot()
                    self.look(a, "__tostring" if self.php else "to_s", got)
                    self.s.wait(got, lambda f: self.give(f[1], (), out) if f[0] == "r" else None)
                elif a[0] in "sn#":
                    self.s.learn(out, a)
            self.s.wait(at, tell)
        return self.nested[key]

    def look(self, a: Atom, key: str, out: int) -> None:
        """What stands under this name in an object, or in those that it comes from"""
        self.s.read(a, key, out)
        for whole in self.s.spread.get(a[1], ()):
            self.s.wait(whole, lambda b: self.look(b, key, out) if b[0] == "o" and self.first(("look", b, key, out)) else None)

    def on_MemberExpression(self, node: Any, home: Any) -> None:
        source = self.slot_of(node.object)
        out = self.begin(node)
        self.made.append(node)
        if node.computed:
            self.member(source, self.slot_of(node.property), None, out)
            return
        self.member(source, None, node.property.name, out)
        self.s.flow(self.field(node), out)
        if node._fields.get("constant") is not None:                # Name::K
            self.s.flow(self.slot_of(node.constant), out)

    def taken(self, atom: Atom, key: Atom, result: int, computed: bool) -> None:
        s = self.s
        if atom[0] == "o":
            s.read(atom, key[1] if key[0] in "sn" else NUMBER if key == NUMBER else None, result)
            if s.spread.get(atom[1]):
                s.flow(self.through(atom, key, computed), result)
        elif atom[0] == "s" and self.php and not computed and key == ("s", "value"):         # E::A->value, of an enum
            s.learn(result, atom)
        elif atom[0] == "s" and key[0] == "x" and atom[1] is not None:
            pattern = self.pattern_of(key, atom[1])
            found = pattern.first(atom[1]) if pattern is not None else None
            self.say(found.groups[0] if found else None if pattern is not None else ..., result)
        elif atom[0] in "ls" and key[0] != "e":
            _Language.taken(self, atom, key, result, computed)
        elif atom[0] == "l":
            _Language.taken(self, atom, ANY, result, computed)

    def on_BinaryExpression(self, node: Any, home: Any) -> None:
        left, right = self.slot_of(node.left), self.slot_of(node.right)
        out = self.begin(node)
        self.made.append(node)
        self.binary(node.operator, left, right, out)

    def binary(self, sign: str, left: int, right: int, out: int) -> None:
        s = self.s
        if sign == "+" and not self.php:
            self.joined((left, right), out)
            return
        s.made_of((left, right), out)
        if sign == "<=>":
            self.compares(left, right, out)
        elif sign in _COMPARES:
            if self.deciding:
                does = {"===": "==", "!==": "!="}.get(sign, sign)
                self.decide([left, right], lambda given: self.compared({
                    "==": lambda a, b: str(a) == str(b), "!=": lambda a, b: str(a) != str(b), "<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
                    ">=": lambda a, b: a >= b}[does], given, out), lambda: None)
        elif sign in ("=~", "!~"):
            self.constants([left, right], lambda given: self.matched(given, sign == "!~", out))
        elif sign in ("%", "/"):
            if self.php:
                self.reckon((left, right), lambda a, b: (abs(a) % abs(b)) * (-1 if a < 0 else 1) if b and sign == "%" else a // b if b and a % b == 0 else None, out)
            else:
                self.reckon((left, right), lambda a, b: (a % b if sign == "%" else a // b) if b else None, out)
        elif sign in _SUMS:
            self.reckon((left, right), lambda a, b: _SUMS[sign](a, b) if abs(a) < 1 << 64 and abs(b) < 1 << 64 else None, out)
        if not self.php and sign in ("*", "%", "-", "&", "|"):
            self.of_two(sign, left, right, out)

    def of_two(self, sign: str, left: int, right: int, out: int) -> None:
        pass

    def compares(self, left: int, right: int, out: int) -> None:
        """a <=> b, for the place of an item in a row: compared with nothing (a zero), a text is its own place"""
        def tell(a: Atom, b: Atom) -> None:
            if a[0] == b[0] == "n":
                self.s.learn(out, ("n", (a[1] > b[1]) - (a[1] < b[1]) if a[1] and b[1] else a[1] - b[1]))
            elif a[0] == "s" and a[1] and b == ("n", 0):
                self.s.learn(out, a)
            elif b[0] == "s" and b[1] and a == ("n", 0) and len(b[1]) < 64:                 # (from the last to the first)
                self.s.learn(out, ("s", "".join(chr(0x10ffff - ord(c)) for c in b[1]) + chr(0x10ffff)))
        self.s.together((left, right), tell)

    def handed(self, m: jh_patterns.Match, text: str, names: Dict[str, int], listed: bool) -> List[int]:
        if listed:                                                  # function ($m) { return $m[1]; }
            out = self.s.slot()
            self.say(jh_phptext.told(m, names), out)
            return [out]
        return [self.s.slot(("s", (m.groups[i] if i < len(m.groups) else "") or "")) for i in (0, 1, 2, 0)]

    def times(self, pattern: Any) -> int:
        return MOST_WRITTEN

    def pattern_of(self, said: Any, text: str) -> Optional[jh_patterns.Pattern]:
        return jh_phptext.pattern_of(said, text) if self.php else jh_rubytext.pattern_of(said, text)

    def matched(self, given: List[Any], no: bool, out: int) -> None:
        pattern = next((g for g in given if isinstance(g, tuple)), None)
        text = next((g for g in given if isinstance(g, str)), None)
        compiled = self.pattern_of(pattern, text) if pattern and text is not None else None
        if compiled is not None and text is not None:
            m = compiled.first(text)
            self.say(int((m is not None) != no), out)
            if m is not None and not self.php:
                self.say([g or "" for g in m.groups], self.last_match())

    def last_match(self) -> int:
        return self.nested.setdefault("$~", self.s.slot())

    # -- calls --------------------------------------------------------------------------------------------------------------

    def new(self, node: Any, atom: Atom, args: List[int], out: int) -> None:
        self.s.learn(out, atom)
        got = self.s.slot()
        self.look(atom, "%new", got)
        self.s.wait(got, lambda f: self.give(f[1], args, None, node) if f[0] == "r" else None)

    def told_of(self, node: Any, a: int, b: int, at: int, behind: str = "") -> None:
        """A function that is called: where its name stands, its slot, and what is written behind it"""
        self.calls.append((node, (a, b, at, behind), [], {}))

    def call_inside(self, call: Tuple[Any, Any, List[Any], Dict[str, Any]], of: Dict[Any, int]) -> None:
        if self.inside_calls < MOST_COPIED:
            self.inside_calls += 1
            self.inside.setdefault(call[1][:2], []).append(call[1])

    def hidden_or_any(self, slots: Sequence[int]) -> Atom:
        """(a list counts with what is in it, and a number that nobody knows is no constant yet)"""
        held = [a for at in slots for a in self.s.held[at]]
        held += [b for a in held if a[0] == "l" for item in self.s.lists[a[1]] for b in self.s.held[item] or (ANY,)]
        return ANY if ANY in held or NUMBER in held else HIDDEN

    def worked_out(self, args: List[int], how: Callable[[List[Any]], Any], out: int) -> None:
        """out = what a function of the language makes of these arguments"""
        def tell(given: List[Any]) -> None:
            if None in given or any(isinstance(g, list) and None in g for g in given):
                self.s.learn(out, self.hidden_or_any(args))
                self.s.unsure.add(out)
                return
            try:
                got = how(given)
            except (TypeError, ValueError, AttributeError, LookupError, ArithmeticError):     # (a list where a text is wanted: the program stops there too)
                got = ...
            self.say(got, out) if got is not ... else self.s.learn(out, HIDDEN)

        def unsure() -> None:
            self.s.learn(out, ANY)
            self.s.unsure.add(out)
        self.constants(args, tell, unsure, unsure)

    # -- what is made of constants alone ------------------------------------------------------------------------------------

    def leads(self, node: Any, given: Set[Any]) -> Optional[List[Any]]:
        kind = node.kind
        if kind in ("Literal", "RegExpLiteral", "Name", "ThisExpression"):
            return []
        if kind == "Identifier" and (failed := self.failed(node, node.name != "$!")) is not None:
            return failed + list(self.values.get(self.of.get(node, 0), ()))
        if kind == "Identifier" and self.is_from_the_language(node):
            if jh_library.is_a_php_constant(node.name) if self.php else jh_library.is_a_ruby_constant("", node.name):
                return [EMPTY]                                      # E_USER_ERROR, RUBY_VERSION: no dangerous name, but it can stand beside one
            return [] if node.name in self.closed or (jh_library.in_php(node.name) if self.php else node.name in jh_library.RUBY_NAMES) else \
                [SAID] if node.name == "DATA" and "__END__" in self.text_ and not self.php else None
        if kind in ("CallExpression", "NewExpression", "Send", "MemberExpression"):
            args, block = list(node._fields.get("arguments") or ()), node._fields.get("block")
            callee = node.callee if kind in ("CallExpression", "NewExpression") else node if kind == "MemberExpression" else None
            name, owner = (node.name, self.bare(node.object)) if kind == "Send" else (None, None)
            key = None
            if callee is not None and callee.kind == "MemberExpression":
                key = callee.property if callee.computed else None
                name, owner = None if callee.computed else callee.property.name, self.bare(callee.object)
            parts = args + ([block] if block is not None else []) + ([callee] if owner is None else [owner, key] if key is not None else [owner])
            named = self.by_name.get(self.method_key(name) if name and kind != "MemberExpression" else name or "", [])
            if self.is_above(owner):
                named = []
            if key is not None:                                     # names["a"], and the class says what that does
                named = self.by_name.get("offsetget" if self.php else "[]", [])
            if named and all(v is not None and v.kind in ("ArrayExpression", "ObjectExpression") and not jh_jsparse.children(v) for v in named):
                return None                                         # (an empty list, and nobody can be seen to fill it)
            if not named:
                other = self.of_the_library(node, kind, name, owner, callee, args, parts, given)
                if other is not False:
                    return other
            return parts + named
        if kind == "Copy":
            return [node.argument]
        if kind == "NameOf":
            return [node.argument] if self.s.held[self.slot_of(node)] else None
        if kind in ("Joined", "Append", "Cut", "Range", "Rows", "Pairs", "Either", "Chr", "Several"):
            return jh_jsparse.children(node)
        if kind == "Valued":
            return list(node.tails) or None
        return super().leads(node, given)

    def stands_here(self, node: Any, language: bool = False) -> bool:
        """"A", A::class, an object of A: and this file, or the language, has it"""
        node = self.bare(node)
        if node.kind == "ThisExpression" or self.classes_behind(node) or self.classes_named(node) or node.kind in _JS_FUNCTIONS:
            return True
        names = [str(a[1]).lower().rpartition("\\")[2] for a in self.s.held[self.of.get(node, 0)] if a[0] == "s" and a[1]]
        if language:
            return any(jh_library.in_php(name) or jh_library.is_a_php_class(name) for name in names)
        binds = [bind for name in names for bind in (self.scopes.functions.get(name), self.scopes.constants.get("class " + name)) if bind is not None]
        return any(self.names.get(bind, 0) in self.values for bind in binds)

    def tries(self) -> Iterable[Tuple[Optional[Any], Iterable[Any], Any]]:
        for one in jh_jsparse.walk(self.tree):
            if one.kind == "TryStatement":                          # catch (A $e) { ... }
                for (_, name), handler in zip(one.which, one.handlers):
                    yield None if name is None else self.scopes.declare(name), jh_jsparse.walk(handler), one.block
            elif one.kind == "BlockStatement" and one._fields.get("ways") == "try" and one._fields.get("run") and one.run[0].kind == "Begin":
                begin = one.run[0]                                  # rescue A => e
                for (_, name, handler) in begin.caught:
                    yield self.scopes.declare(name) if name is not None and name.kind == "Identifier" else None, jh_jsparse.walk(handler), begin.main

    def is_nobody(self, node: Any) -> bool:
        return self.is_from_the_language(node) and not (jh_library.in_php(node.name) if self.php else node.name in jh_library.RUBY_NAMES or node.name in self.closed)

    def is_from_the_language(self, node: Any) -> bool:
        """A function, or a class, that nothing in the file makes"""
        found = self.scopes.resolve(node)
        return found is None or node.name[:1] != "$" and self.names.get(found, 0) not in self.values

    def is_a_call(self, node: Any) -> bool:
        return node.kind in ("CallExpression", "NewExpression", "Send")

    def cut_from(self, node: Any) -> Any:
        given = node.arguments if self.php and node.kind == "CallExpression" and getattr(self.bare(node.callee), "name", "") in ("substr", "mb_substr", "mb_strcut", "iconv_substr") else None
        return self.bare(given[0]) if given else None

    def given_with(self, call: Any, but: Any = None) -> List[Any]:
        block = call._fields.get("block")
        return [one for one in list(call._fields.get("arguments") or ()) + ([block] if block is not None else []) if one is not but]

    def called_as(self, call: Any) -> str:
        return str(call.name) if call.kind == "Send" else super().called_as(call)

    def calls_its_own(self, call: Any) -> bool:
        if call.kind == "Send":
            return any(one is not None and one.kind in _JS_FUNCTIONS for one in self.by_name.get(self.method_key(call.name), ()))
        return super().calls_its_own(call)

    def numbers_of(self, written: Any) -> List[int]:
        return super().numbers_of(written) + ([self.classes[written][1]] if written in self.classes else [])               # (one for all of them)

    def roads(self, owner: Any) -> List[Any]:
        out = [self.bare(owner)]
        while True:
            last = out[-1] if out[-1].kind != "CallExpression" else self.bare(out[-1].callee)
            if last.kind not in ("MemberExpression", "Send"):
                return out
            out.append(self.bare(last.object))

    def classes_behind(self, value: Any) -> List[Any]:
        value = self.bare(value)
        return self.classes_named(self.bare(value.object)) if value.kind == "Send" and value.name == "new" else super().classes_behind(value)

    def called_on(self, call: Any) -> Optional[Any]:
        return self.bare(call.object) if call.kind == "Send" else super().called_on(call)

    def method_called(self, call: Any) -> str:
        return str(call.name) if call.kind == "Send" else super().method_called(call)

    def made_by_the_library(self, call: Any, part: Any) -> Optional[List[Any]]:
        owner, others = self.called_on(call), [one for one in self.given_with(call) if one is not part]
        if owner is not None:                                       # $a->add(f), Thread.new("a") { |n| ... }
            path = self.library_path(owner) if owner.kind != "ThisExpression" else None
            if path is None or self.asks_the_world(call, path):
                return None
            return self.content([owner] + (others if "." not in path else [])) + [self.filled_with(made) for made in self.creators(owner) + [call]]
        callee = self.bare(call.callee)
        if callee.kind == "Identifier" and callee.name == "super":  # super("a") { |n| ... }
            written = self.class_of_this(callee)
            return self.content([written, *others]) if written is not None and self.above_it(written) else None
        if callee.kind == "Identifier" and callee.name in ("raise", "fail") and not self.php:                    # raise Mine, "a"
            return self.content([EMPTY, *others])
        if not self.php or callee.kind != "Identifier" or not self.is_from_the_language(callee) or not (callee.name in jh_library.PHP_CALLED_FOR or jh_library.in_php(callee.name)):
            return None
        if callee.name in jh_library.PHP_CALLED_FOR:                # set_error_handler(f), and trigger_error("a")
            ways, known = jh_library.PHP_CALLED_FOR[callee.name], self.dealings().other
            if callee.name not in known:
                known[callee.name] = [
                    one for made in self.calls_written() if made.kind == "CallExpression" and getattr(self.bare(made.callee), "name", "") in ways for one in self.given_with(made)] + [
                    one.expression for node in jh_jsparse.walk(self.tree) if node.kind == "BlockStatement" and node._fields.get("said") in ways for one in node.body
                    if one.kind == "ExpressionStatement"]
            told = self.may_tell() if callee.name == "spl_autoload_register" or callee.name in ("set_error_handler", "set_exception_handler", "error_get_last") and \
                not known[callee.name] else []                      # (the name of a class that is not there; the language itself says what is wrong)
            told = [one for one in told if one is not None or not known[callee.name]]
            return told + [self.filling(("called for", callee.name), lambda: list(known[callee.name]))] if told or known[callee.name] else None
        return self.content([callee, *others]) + [self.filled_with(made) for made in self.makers(call, part)]

    def asks_the_world(self, call: Any, path: str) -> bool:
        """CSV.foreach("a.csv") { |row| ... }"""
        return False

    def is_called_as(self, function: Any) -> str:
        return super().is_called_as(function).lower() if self.php else super().is_called_as(function)

    def of_the_library(self, node: Any, kind: str, name: Optional[str], owner: Any, callee: Any, args: List[Any], parts: List[Any], given: Set[Any]) -> Any:
        """What a call of something that the file does not make is made of. False: of its parts"""
        return False

    def class_of_this(self, node: Any) -> Optional[Any]:
        return self.within.get(node)

    def is_above(self, node: Any) -> bool:
        """parent, in parent::f(), where that is a class of the language"""
        if node is None or node.kind != "ThisExpression" or node._fields.get("said") != "parent":
            return False
        written = self.class_of_this(node)
        return written is not None and written.parent is not None and self.is_from_the_language(written.parent)

    def in_its_class(self, node: Any, parts: List[Any]) -> Optional[List[Any]]:
        """$this->pop(), and the class stands on one of the language: what is put into it, and what that one is"""
        written = self.class_of_this(node)
        return [EMPTY, *parts, written, self.filled_with(written)] if written is not None and self.above_it(written) else None

    def picks(self, node: Any) -> Optional[Any]:
        """:n, in names.fetch(:n); and in fetch(:n), in a class that stands on Hash"""
        args = node._fields.get("arguments") or ()
        if args and (node.kind == "Send" and node.name in _FETCH or node.kind == "CallExpression" and node.callee.kind == "Identifier" and node.callee.name in _FETCH):
            return args[0]
        return super().picks(node)

    def class_written(self, kind: Atom) -> Optional[Any]:
        if len(self.classes_written) != len(self.classes):
            self.classes_written = {made[1]: written for written, made in self.classes.items()}
        return self.classes_written.get(kind[1])

    classes_written: Dict[int, Any] = {}

    def above_it(self, written: Any) -> List[Any]:
        above = written._fields.get("parent")
        return [above] if above is not None else []

    def is_said(self, node: Any) -> bool:
        return node.kind != "Name" and super().is_said(node)

    def its_field(self, node: Any) -> Sequence[Any]:
        return self.by_name.get(node.property.name if node.kind == "MemberExpression" else "@" + node.name, ()) if node.kind == "Send" or not node.computed else ()

    def gives_text(self, node: Any) -> bool:
        if node.kind == "Copy":
            return self.gives_text(node.argument)
        return node.kind in ("CallExpression", "Send", "MemberExpression", "Joined", "Append", "Cut", "Either", "NameOf", "Valued", "GatheredExpression", "ConditionalExpression", "LogicalExpression") or \
            node.kind == "BinaryExpression" and node.operator in ("+", "*", "%") or \
            node.kind == "Identifier" and self.of.get(node) in self.values and self.of[node] not in self.s.open

    def guess_steps(self) -> bool:
        return False

    def holds(self, value: Any) -> bool:                            # ("0" and [] are no in PHP; "" and [] are yes in Ruby)
        return bool(value) and value != "0" if self.php else bool(value) or isinstance(value, (list, str))

    # -- the end ------------------------------------------------------------------------------------------------------------

    def settle(self) -> None:
        super().settle()
        hidden = {one[1][2] for one in self.calls if any(is_hidden(k) for k in self.s.held[one[1][2]])}
        if hidden:
            self.what_stands_where()
            self.apart = {at for at in hidden if self.is_told_apart(at)}

    def things_called(self) -> Set[int]:
        """Where the $x of $x instanceof Closure ? $x(1) : $x stands: a thing of some class, and so no text that names a function"""
        out = set()
        for node in jh_jsparse.walk(self.tree) if self.php else ():
            ways = [([node.test], node.consequent)] if node.kind == "ConditionalExpression" else [([node.left], node.right)] \
                if node.kind == "LogicalExpression" and node.operator in ("&&", "and") else \
                [([node.parts[i] for i in when], then) for when, then in zip(node.when, node.options)] \
                if node.kind == "Either" and node.when and node.parts and getattr(node.parts[0], "raw", "").lower() == "true" else []
            for tests, then in ways:
                then = self.bare(then)
                if then.kind == "CallExpression" and then.callee.kind == "Identifier" and tests and all(
                        one.kind == "BinaryExpression" and one.operator == "instanceof" and getattr(one.left, "name", "") == then.callee.name for one in map(self.bare, tests)):
                    out.add(then.callee.start)
        return out

    def called(self) -> List[Called]:
        out: Dict[Tuple[int, int], Called] = {}
        things = self.things_called()
        for a, b, at, behind in itertools.chain((one[1] for one in self.calls), *self.inside.values()):
            held = self.s.held[at]
            if a in things:
                held = {k: None for k in held if k[0] != "s"}
            names = {k[1] for k in held if k[0] == "f" and k[1] in self.wanted}
            if self.php:
                names |= {k[1].lower().lstrip("\\") for k in held if k[0] == "s" and k[1]} & self.wanted
            if (self.php or behind) and at not in self.apart and any(is_hidden(k) and _can_be(k, self.worst) for k in held):
                names.add(self.worst)                               # (Ruby: a text has no method `call`)
            if names:
                out[a, b] = (a, b, (self.worst if self.worst in names else min(names)) + behind, False)
        return list(out.values())

    def taken_out_of(self) -> Iterable[int]:
        """(k.load(x) looks into k as well)"""
        return {*super().taken_out_of(), *(self.of[one] for one in (self.bare(node.object) for node in self.of if node.kind == "Send" and node.object is not None) if one in self.of)}

    def slots_told(self, told: Sequence[Called]) -> Dict[int, Tuple[int, int]]:
        places = {one[:2] for one in told}
        return {at: (a, b) for a, b, at, _ in itertools.chain((one[1] for one in self.calls), *self.inside.values()) if (a, b) in places}

    def texts(self) -> List[Tuple[int, int, str]]:
        unknown = self.s.unknown()
        out: List[Tuple[int, int, str]] = [(node.start, node.end, said) for node, said in self.written]
        secret = dict.fromkeys(self.bare(node) for node in self.secret if node is not None)
        inside: Set[Any] = set(self.left)
        calls = {(a, b) for a, b, _, _ in self.called()}
        for node in itertools.chain(reversed(self.made), secret):
            if node in inside or (node.start, node.end) in calls:
                continue
            said = self.text(self.of.get(node), unknown, node in secret)
            if said and self.text_[node.start:node.end].strip("'\"") != said:
                out.append((node.start, node.end, self.told_at(node, said)))
                inside.update(jh_jsparse.walk(node))
        for node, said, grown in itertools.chain(((node, self.built(self.of.get(node)), False) for node in self.passed),
                                                 ((node, self.built(at), True) for at, node in self.grown.items())):
            if said:
                out.append((node.start, node.end, self.told_at(node, said, grown)))
        return [(a, b, self.shown(said)) for a, b, said in self.and_with_gaps(self.with_calls(out))]

    def on_Literal(self, node: Any, home: Any) -> None:
        super().compile(node, home)
        if node.escaped and isinstance(node.value, str) and self.text_[node.start:node.start + 1] == '"':
            self.made.append(node)


# ---------------------------------------------------------------------------------------------------------------------------
# PHP
# ---------------------------------------------------------------------------------------------------------------------------

_PHP_CONSTANTS = {"PHP_EOL": "\n", "DIRECTORY_SEPARATOR": "/", "PATH_SEPARATOR": ":", "STR_PAD_LEFT": 0, "STR_PAD_RIGHT": 1, "STR_PAD_BOTH": 2, "SORT_STRING": 2, "SORT_REGULAR": 0,
                  "SORT_NUMERIC": 1, "PREG_SPLIT_NO_EMPTY": 1, "ENT_QUOTES": 3, "ARRAY_FILTER_USE_KEY": 2, "ARRAY_FILTER_USE_BOTH": 1, "PHP_INT_SIZE": 8, "MB_CASE_UPPER": 0,
                  "MB_CASE_LOWER": 1, "MB_CASE_TITLE": 2, "PREG_PATTERN_ORDER": 1, "PREG_SET_ORDER": 2, "PREG_SPLIT_DELIM_CAPTURE": 2, "ENT_COMPAT": 2, "ENT_NOQUOTES": 0,
                  "ENT_HTML401": 0, "ENT_XML1": 16, "ENT_XHTML": 32, "ENT_HTML5": 48, "ENT_SUBSTITUTE": 8, "ENT_IGNORE": 4, "PATHINFO_DIRNAME": 1, "PATHINFO_BASENAME": 2,
                  "PATHINFO_EXTENSION": 4, "PATHINFO_FILENAME": 8, "PATHINFO_ALL": 15, "PHP_URL_SCHEME": 0, "PHP_URL_HOST": 1, "PHP_URL_PORT": 2, "PHP_URL_USER": 3, "PHP_URL_PASS": 4,
                  "PHP_URL_PATH": 5, "PHP_URL_QUERY": 6, "PHP_URL_FRAGMENT": 7, "PHP_INT_MAX": (1 << 63) - 1, "JSON_OBJECT_AS_ARRAY": 1}


_PHP_SHAPES: Dict[str, Callable[[List[int], List[Any]], Any]] = {
    "array_reverse": lambda items, g: items[::-1], "array_values": lambda items, g: items, "iterator_to_array": lambda items, g: items, "array_slice": lambda items, g: items[jh_phptext.cut(len(items), g)],
    "array_pop": lambda items, g: items[-1], "end": lambda items, g: items[-1], "array_last": lambda items, g: items[-1], "array_shift": lambda items, g: items[0], "reset": lambda items, g: items[0],
    "array_first": lambda items, g: items[0], "current": lambda items, g: items[0],
    "array_chunk": lambda items, g: [items[i:i + g[0]] for i in range(0, len(items), g[0])] if g[0] > 0 else None}
_PHP_SORTS = {"sort": ("values", False), "rsort": ("values", True), "asort": ("values", False), "arsort": ("values", True), "ksort": ("keys", False), "krsort": ("keys", True),
              "usort": ("values", False), "uasort": ("values", False), "uksort": ("keys", False)}


# which argument names a function that they call
_PHP_CALLS = {"call_user_func": 0, "call_user_func_array": 0, "forward_static_call": 0, "forward_static_call_array": 0, "array_map": 0, "array_filter": 1, "array_reduce": 1, "array_walk": 1,
              "preg_replace_callback": 1, "iterator_apply": 1, "usort": 1, "uasort": 1, "uksort": 1}


class _Php(_Words):
    agents_asked = False

    wanted = sought_for = frozenset(("unserialize",))
    worst = "unserialize"
    php = True
    empty_is_no = True
    found_by = "srf"                                                # ($f(...): its name, or itself)
    closed = _PHP_CLOSED - {"getenv", "putenv"}                     # (what is in the environment nobody can see here)

    def interpreter(self, tree: Any, names: Any) -> Any:
        self.php_dice = any(re.fullmatch(r"(?:mt_)?srand", one.callee.name, re.I) and one.arguments and one.arguments[0].kind == "Literal"
                            for one in jh_jsparse.walk(tree) if one.kind == "CallExpression" and one.callee.kind == "Identifier")
        return jh_runphp.PhpRun(tree, names, self.wanted)

    def method_key(self, name: str) -> str:
        return name.lower() if name else name

    def of_the_library(self, node: Any, kind: str, name: Optional[str], owner: Any, callee: Any, args: List[Any], parts: List[Any], given: Set[Any]) -> Any:
        said = args[0].value if args and args[0].kind == "Literal" and isinstance(args[0].value, str) else None
        if owner is not None:                                       # $a->f(x), $a->n, A::f(x), $a["n"]
            constant = callee._fields.get("constant")
            if owner.kind == "CallExpression" and owner.callee.kind == "Identifier" and owner.callee.name == "get_defined_functions" and "user" in [
                    getattr(one, "value", None) for one in parts if one.kind == "Literal"]:
                return self.may_tell()
            if owner.kind == "ThisExpression":
                return parts + [constant] if constant is not None else self.in_its_class(owner, args)
            return None if name and kind == "CallExpression" and jh_library.php_opens(name) else parts + ([constant] if constant is not None else [])
        if callee.kind != "Identifier" or callee.name[:1] == "$":
            return False
        low = callee.name.lower().rpartition("\\")[2]
        if kind == "NewExpression":
            if not self.is_from_the_language(callee):
                low = (self.library_path(callee) or "").lower()     # (what its class stands on)
                if not low:
                    return parts if args else parts + [EMPTY]
            if low in ("datetime", "datetimeimmutable", "dateperiod"):
                return parts if said is not None and jh_library.is_a_date(said) else None
            if low[:10] == "reflection":                            # new ReflectionClass("A"): its names, its comment, its attributes
                return args + ([SAID] if low == "reflectionextension" or args and self.stands_here(args[0]) else [] if args and self.stands_here(args[0], True) else [None])
            return None if low[:9] == "simplexml" and len(args) > 2 else parts if args else parts + [EMPTY]
        if low in jh_library.PHP_TELLS_OF:
            return self.may_tell() if low != "get_defined_functions" else [SAID]
        if low == "error_get_last":
            return self.made_by_the_library(node, None)
        if low in _PHP_GIVES_BACK:
            return None
        if low in jh_library.PHP_DATES and len(args) == 1:
            return args if said is not None and not jh_library.asks_the_clock(said, "strf" not in low) else None
        if low in ("strtotime", "date_create", "date_create_immutable"):
            return parts if said is not None and jh_library.is_a_date(said) else None
        if low in jh_library.PHP_STREAMS:                           # file_get_contents(__FILE__)
            if args and args[0].kind == "Identifier" and args[0].name == "__FILE__":
                return [SAID]
            return None if said is None else [EMPTY] if jh_library.php_in_memory(said) else args if said[:5].lower() == "data:" else None
        if low in ("shuffle", "array_rand", "str_shuffle") or low in jh_library.PHP_DICE and self.php_dice:
            return args + [SAID]
        if low in ("func_get_args", "func_get_arg", "func_num_args"):
            return args if "arguments" in given else None
        if low in ("constant", "compact", "get_defined_vars", "extract", "get_object_vars") or low in ("mktime", "gmmktime") and len(args) < 6:
            return None
        i = _PHP_CALLS.get(low)
        by = args[i].value if i is not None and len(args) > i and args[i].kind == "Literal" else None
        if isinstance(by, str) and not jh_library.in_php(by) and self.last_part(by) not in self.scopes.functions and "::" not in by:
            return None                                             # array_map("getenv", ...)
        return False

    def on_Identifier(self, node: Any, home: Any) -> None:
        super().on_Identifier(node, home)
        if node.name in _PHP_CONSTANTS:
            self.say(_PHP_CONSTANTS[node.name], self.of[node])
        elif node.name in ("__FUNCTION__", "__METHOD__", "__CLASS__"):
            self.said_here(node, home)

    def library_path(self, node: Any, deep: int = 0) -> Optional[str]:
        """The class of the language that this one stands on"""
        node = self.bare(node)
        if node.kind == "NewExpression":
            node = self.bare(node.callee)
        if node.kind != "Identifier" or deep > SMALL // 8:
            return None
        return node.name.rpartition("\\")[2] if jh_library.is_a_php_class(node.name) and self.is_from_the_language(node) else self.path_of_values(self.names.get(self.scopes.resolve(node), 0), deep)

    def said_here(self, node: Any, home: Any) -> None:
        """__FUNCTION__, __CLASS__: the name of what the code stands in"""
        around, inside = [one for one in self.classes if one.start <= node.start < one.end], home
        while inside is not None and getattr(inside, "id", None) is None and self.outer.get(inside) is not None:
            inside = self.outer[inside]
        name = around[-1].id if around and node.name == "__CLASS__" else getattr(inside, "id", None) if node.name != "__CLASS__" else None
        if name is not None:
            self.say(name.name.split("\x01")[0], self.of[node])

    def on_CallExpression(self, node: Any, home: Any) -> None:
        s, callee = self.s, node.callee
        given = node.arguments or []
        args = [self.slot_of(one) for one in given if one.kind != "SpreadElement"]
        source = self.slot_of(callee)
        out = self.begin(node, source, *args)
        self.made.append(node)
        self.passed += [one for one in given if one.kind in ("Identifier", "MemberExpression") or self.reading is not None and one.kind != "Literal"]
        if self.deciding:
            self.exact[out] = self.level + 1
        if node._fields.get("itself"):                              # f(...) is the function itself
            s.flow(source, out)
            return
        if node._fields.get("adds"):                                # $a[] = x
            self.also(callee.object, *given)
            self.put_behind(node, self.slot_of(callee.object), args[0])
            return
        method = callee.kind == "MemberExpression" and not callee._fields.get("item")
        if callee.kind == "Identifier" and callee.name in ("array_push", "array_unshift", "fwrite", "fputs", "fputcsv") and given[1:]:
            self.also(self.bare(given[0]), *given[1:])
        elif method and given and not callee.computed and callee.property.name not in jh_library.ONLY_READS:
            self.also(callee.object, *given, *([None] if jh_library.php_opens(callee.property.name) else []))            # $heap->insert("a"), $document->load("a.xml")
        if node.kind == "CallExpression" and not method and not (callee.kind == "Identifier" and callee.name[:1] != "$" and not callee._fields.get("other")):
            self.told_of(node, callee.start, callee.end, source, "(_)" if node._fields.get("bare") else "")           # ($a |> "f")
            self.sought.append(source)
        named = callee.name if callee.kind == "Identifier" else ""
        if method and not callee.computed and callee.property.name in _PUT:
            self.is_filled(self.slot_of(callee.object))
        if named in ("call_user_func", "call_user_func_array", "forward_static_call", "forward_static_call_array") and given and given[0].kind != "SpreadElement":
            self.told_of(node, given[0].start, given[0].end, args[0], "(_)")
            self.sought.append(args[0])
        elif named == "define" and len(args) > 1:
            s.wait(args[0], lambda k: self.secret.append(given[1]) if k[0] == "s" and k[1] and SECRET_NAME_RE.search(k[1]) else None)
        elif named == "extract" and args:
            scope = node._fields.get("scope")
            s.wait(args[0], lambda a: s.wait(s.objects[a[1]].keys, lambda k: s.flow(s.field(a, str(k[1])), self.name_slot(scope.names["$" + str(k[1])]))
                                             if k[1] is not None and scope is not None and "$" + str(k[1]) in scope.names else None) if a[0] == "o" else None)
        elif named in _PHP_FILLS:                                   # sscanf("a b", "%s %s", $a, $b)
            for one in given[_PHP_FILLS[named]:]:
                self.values.give(self.slot_of(self.bare(one)), *given[:_PHP_FILLS[named]])
        elif named == "array_multisort":
            for one in args:
                s.wait(one, lambda a: s.stir(a, node) if a[0] == "l" else None)
        if self.php and args and node.kind == "NewExpression" and named.lower().rpartition("\\")[2] == "reflectionfunction":
            s.flow(args[0], out)                                    # (it is that function)
        elif self.php and method and not callee.computed:
            self.as_a_thing(node, callee, args, out)
        if len(args) < len(given):
            self.spread_out(given, lambda items, loose: (self.not_sure(loose, out), s.wait(source, lambda f: self.call(node, f, items, out) if not method or f[0] in "rm" else None)))
        else:
            s.wait(source, lambda f: self.call(node, f, args, out) if not method or f[0] in "rm" else None)
        if method and not callee.computed:                          # (of an object that nobody knows: any method of this name)
            self.put_off(lambda: [s.wait(self.slot_of(one), lambda f: self.call(node, f, args, out)) for one in self.by_name.get(callee.property.name, ())
                                       if one is not None and one.kind in _JS_FUNCTIONS] if s.nothing(self.slot_of(callee.object)) and not self.is_above(callee.object) else None)

    on_NewExpression = on_CallExpression

    def as_a_thing(self, node: Any, callee: Any, args: List[int], out: int) -> None:
        """$f->invoke(x), where $f is new ReflectionFunction("a"); $f->getClosure(), Closure::fromCallable("a"), $f->call($o, x)"""
        s, name, owner = self.s, callee.property.name.lower(), self.slot_of(callee.object)
        if name in ("invoke", "invokeargs", "__invoke"):
            self.told_of(node, callee.start, callee.end, owner, "(_)")
            self.sought.append(owner)
            s.wait(owner, lambda f: self.call(node, f, args, out) if f[0] in "sr" else None)
        elif name in ("getclosure", "bindto"):
            s.wait(owner, lambda f: s.learn(out, f) if f[0] in "sr" else None)
        elif name in ("fromcallable", "bind") and args and getattr(callee.object, "name", "").lower().rpartition("\\")[2] == "closure":
            s.flow(args[0], out)
        elif name == "call" and args:
            s.wait(owner, lambda f: self.call(node, f, args[1:], out) if f[0] == "r" else None)

    def put_behind(self, node: Any, owner: int, value: int) -> None:
        s = self.s

        def tell(a: Atom) -> None:
            if a[0] == "l" and not self.changed(a, node, self.row_step(lambda given, _: given[0] + [value]), True, [value]) and self.first(("behind", node, a, value)):
                if node in self.again:
                    s.stir(a, node)
                s.add_item(a, value)
            elif a[0] == "o" and self.first(("behind", node, a, value)):
                if a[1] in self.begun and not self.begun[a[1]] and not s.objects[a[1]].written:
                    return                                          # (an empty one is a list as well)
                s.flow(value, s.objects[a[1]].other)
        s.wait(owner, tell)

    def call(self, node: Any, atom: Atom, args: List[int], out: int) -> None:
        s, kind = self.s, atom[0]
        if kind == "r":
            self.give(atom[1], args, out, node)
        elif kind == "o" and atom[1] in self.kinds and node is not None and node.kind == "NewExpression":
            self.new(node, atom, args, out)
        elif kind == "o" and atom[1] in self.kinds:
            got = s.slot()
            self.look(atom, "__invoke", got)
            s.wait(got, lambda f: self.give(f[1], args, out, node) if f[0] == "r" else None)
        elif kind == "s" and atom[1] and node is not None and node.kind == "NewExpression":
            bind = self.scopes.constants.get("class " + atom[1].lower().rpartition("\\")[2])
            s.wait(self.name_slot(bind) if bind is not None else None, lambda a: self.call(node, a, args, out) if a[0] == "o" else None)
        elif kind == "s" and atom[1]:
            self.by_its_name(node, atom[1], args, out)
        elif kind == "f":
            self.known_call(node, atom[1], args, out)
        elif kind == "m":
            self.by_thing(atom[1], atom[2], args, out)
        elif kind == "l":                                           # [$object, "name"]($x)
            s.wait(self.of_pair(atom), lambda f: self.give(f[1], args, out, node) if f[0] == "r" else None)

    def of_pair(self, atom: Atom) -> int:
        key = ("pair", atom)
        if key not in self.nested:
            got = self.nested[key] = self.s.slot()
            items = self.s.lists[atom[1]]
            if len(items) == 2:
                owner = self.s.slot()
                self.s.wait(items[0], lambda a: self.s.flow(self.class_slot(a[1]), owner) if a[0] == "s" and a[1] else self.s.learn(owner, a))
                self.s.together((owner, items[1]), lambda a, k: self.look(a, self.method_key(str(k[1])), got) if a[0] == "o" and k[0] == "s" and k[1] else None)
        return self.nested[key]

    def class_slot(self, name: str) -> Optional[int]:
        bind = self.scopes.constants.get("class " + name.lower().rpartition("\\")[2])
        return self.name_slot(bind) if bind is not None else None

    def last_part(self, name: str) -> str:
        """ "A\\f": a function of this file goes by the last part"""
        low = name.lower().lstrip("\\")
        return low.rpartition("\\")[2] if low.rpartition("\\")[2] in self.scopes.functions else low

    def by_its_name(self, node: Any, name: str, args: List[int], out: int) -> None:
        low = self.last_part(name)
        if low in self.scopes.functions:
            self.s.wait(self.name_slot(self.scopes.functions[low]), lambda f: self.give(f[1], args, out, node) if f[0] == "r" else None)
        elif "::" in name:
            owner, _, method = name.partition("::")
            got = self.s.slot()
            self.s.wait(self.class_slot(owner), lambda a: self.look(a, self.method_key(method), got) if a[0] == "o" else None)
            self.s.wait(got, lambda f: self.give(f[1], args, out, node) if f[0] == "r" else None)
        elif low in _PHP_CLOSED:
            self.known_call(node, low, args, out)

    def a_function(self, a: Atom, many: int, out: int) -> None:
        if a[0] == "r":
            self.s.learn(out, a)
        elif a[0] == "s" and a[1]:
            low = self.last_part(a[1])
            if low in self.scopes.functions:
                self.s.flow(self.name_slot(self.scopes.functions[low]), out)
            elif low in _PHP_CLOSED:
                self.s.learn(out, self.ready_made((many, low), lambda args, back: self.known_call(None, low, args, back)))
        elif a[0] == "l":
            self.s.flow(self.of_pair(a), out)

    def taken_out(self, node: Any, name: str, args: List[int]) -> None:
        """array_pop($a), array_shift($a), array_splice($a, 1, 2, "x"), unset($a[1])"""
        s = self.s
        if name == "unset":
            for one in map(self.bare, node.arguments):
                if one.kind == "MemberExpression" and one.computed:
                    gone = self.row_step(lambda given, n: jh_inplace.without(given[0], n[0]), [self.slot_of(one.property)])
                    s.wait(self.slot_of(one.object), lambda a, gone=gone: self.changed(a, node, gone) if a[0] == "l" else None)
            return
        if name == "array_splice":
            def cut(given: List[List[int]], n: List[Any]) -> List[int]:
                row = given[0]
                begin, end, _ = slice(n[0], None if len(n) < 2 or n[1] is None else n[1] if n[1] < 0 else (n[0] if n[0] >= 0 else max(0, len(row) + n[0])) + n[1]).indices(len(row))
                return row[:begin] + (given[1] if len(given) > 1 else []) + row[max(begin, end):]
            step = self.row_step(cut, args[1:3], [self.in_a_list(args[3])] if len(args) > 3 else [])
        else:
            step = self.row_step(lambda given, _: given[0][:-1] if name == "array_pop" else given[0][1:])
        s.wait(args[0], lambda a: self.changed(a, node, step) if a[0] == "l" else None)

    def known_call(self, node: Any, name: str, args: List[int], out: int) -> None:
        s = self.s
        if name in ("array_pop", "array_shift", "array_splice", "unset") and args and node is not None:
            self.taken_out(node, name, args)
        if name.lower() in ("arrayobject", "arrayiterator") and node is not None and node.kind == "NewExpression":
            if args:
                self.a_copy(args[0], out)
            elif self.first(("empty one", out)):
                s.learn(out, s.list_of([], out))
                s.learn(out, self.empty(out))
        if not args:
            return
        if name in ("call_user_func", "forward_static_call"):
            s.wait(args[0], lambda f: self.call(node, f, args[1:], out))
        elif name in ("call_user_func_array", "forward_static_call_array") and len(args) > 1:
            s.wait(args[0], lambda f: s.wait(self.listed(args[1]), lambda a: self.call(node, f, s.lists[a[1]], out) if a[0] == "l" else None))
        elif name == "define" and len(args) > 1:
            def defined(k: Atom) -> None:
                if k[0] == "s" and k[1]:
                    at = self.name_slot(self.scopes.constants.setdefault(k[1].rpartition("\\")[2], jh_wordparse.Bind(k[1])))
                    s.flow(args[1], at)
                    if node is not None and len(node.arguments) > 1 and getattr(node.callee, "name", "") == "define":
                        self.values.give(at, node.arguments[1])
            s.wait(args[0], defined)
        elif name == "constant":
            s.wait(args[0], lambda k: self.constant_of(k[1], out) if k[0] == "s" and k[1] else None)
        elif name == "array_map" and len(args) > 1:
            f = self.as_function(args[0], len(args) - 1)
            if len(args) == 2:
                s.wait(args[1], lambda a: self.mapped_over(node, a, f, out) if a[0] == "l" else self.mapped_table(node, a, f, out) if a[0] == "o" and a[1] not in self.kinds else None)
                self.one_round(args[1], lambda a, to: self.mapped_over(node, a, f, to), out)
            else:
                self.side_by_side(node, f, [self.listed(one) for one in args[1:]], out)
        elif name == "array_filter":
            rows = self.listed(args[0])
            if len(args) > 1:
                s.wait(rows, lambda a: self.picked(node, a, self.as_function(args[1]), out) if a[0] == "l" else None)
            else:
                s.wait(rows, lambda a: self.kept_known(a, out) if a[0] == "l" else None)
        elif name == "array_reduce" and len(args) > 1:
            s.wait(self.listed(args[0]), lambda a: self.folded(a, self.as_function(args[1], 2), args[2:3] or [s.slot(("s", ""))], out, False, False, node) if a[0] == "l" else None)
            self.one_round(args[0], lambda a, to: self.folded(a, self.as_function(args[1], 2), args[2:3] or [s.slot(("s", ""))], to, False, False, node), out)
        elif name == "array_walk" and len(args) > 1:
            f = self.as_function(args[1])
            s.wait(args[0], lambda a: self.goes_through(node, a, f) if a[0] == "l" else self.walked(node, a, f) if a[0] == "o" and a[1] not in self.kinds else None)
            if node is not None and re.search(r"(?i)\b(?:function|fn)\s*\(\s*&", self.text_[node.start:node.end]):          # (that changes the items)
                s.wait(args[0], lambda a: ([s.learn(one, HIDDEN) for one in s.lists[a[1]]], s.unsure.update(s.lists[a[1]])) if a[0] == "l" else None)
        elif name in _PHP_SORTS:
            what, back = _PHP_SORTS[name]
            s.wait(args[0], lambda a: self.sorted_by(node, a, what, back, args[1] if name[0] == "u" and len(args) > 1 else None, out) if a[0] in "lo" else None)
        elif name in _PHP_SHAPES:
            s.wait(self.listed(args[0]), lambda a: self.shaped(name, a, args[1:3] if name in ("array_slice", "array_chunk") else [], _PHP_SHAPES[name], out) if a[0] == "l" else None)
        elif name in ("array_merge", "array_replace"):
            rows = [self.listed(one) for one in args]
            s.together(rows, lambda *atoms: self.rows([s.slot(a) for a in atoms], lambda given, loose: s.give_list("merged", [x for one in given for x in one], out, None, loose))
                       if all(a[0] == "l" for a in atoms) else None)
            for one in args:
                s.wait(one, lambda a: s.learn(out, a) if a[0] == "o" else None)
        elif name in ("array_push", "array_unshift") and len(args) > 1:
            step = self.row_step(lambda given, _: given[0] + args[1:] if name == "array_push" else args[1:] + given[0])
            s.wait(args[0], lambda a: self.changed(a, node, step, name == "array_push", args[1:]) if a[0] == "l" else None)
            for one in args[1:]:
                s.wait(args[0], lambda a, one=one: None if a[0] != "l" or a in s.finals else s.add_item(a, one) if name == "array_push" and self.first(("pushed", node, a, one)) else
                       s.give_list(("front", tuple(args)), list(args[1:]) + s.lists[a[1]], args[0], a) if name != "array_push" and node in self.again and self.first(("front", node, a)) else None)
        elif name == "array_keys":
            s.wait(args[0], lambda a: self.table(a, "keys", out) if a[0] == "o" else self.shaped("keys", a, [], lambda items, _: [self.number(i) for i in range(len(items))], out) if a[0] == "l" else None)
        elif name in ("array_combine", "array_fill_keys") and len(args) > 1:
            if name == "array_fill_keys":
                s.wait(self.listed(args[0]), lambda a: self.rows((s.slot(a),), lambda given, loose: s.learn(out, self.table_of([(k, args[1]) for k in given[0]], bool(loose), out))
                                                                 if self.first(("filled", out, tuple(given[0]))) else None) if a[0] == "l" else None)
                return
            s.together([self.listed(one) for one in args[:2]], lambda a, b: self.rows((s.slot(a), s.slot(b)), lambda given, loose: s.learn(
                out, self.table_of(list(zip(*given)), bool(loose), out)) if self.first(("combined", out, tuple(given[0]), tuple(given[1]))) else None) if a[0] == b[0] == "l" else None)
        elif name == "array_flip":
            s.wait(args[0], lambda a: s.due.setdefault(("flip", a, out), lambda: self.flipped(a, out)) if a[0] in "lo" else None)
        elif name == "array_column" and len(args) > 1:
            def column(item: int) -> int:
                got = self.nested.setdefault(("column", item, args[1]), s.slot())
                if self.first(("column", item, args[1])):
                    self.member(item, args[1], None, got)
                return got
            s.wait(self.listed(args[0]), lambda a: self.shaped("column", a, [], lambda items, _: [column(item) for item in items], out) if a[0] == "l" else None)
        elif name in ("json_decode",):
            self.worked_out(args[:1], lambda given: jh_phptext.read_json(given[0]), out)
        elif name in ("pathinfo", "parse_url", "parse_ini_string"):
            self.worked_out(args, lambda given: jh_phptext.parts(name, given), out)
        elif name in ("array_search", "array_key_first", "array_key_last", "array_rand"):
            rows = args[1] if name == "array_search" and len(args) > 1 else args[0]

            def of_these(a: Atom) -> None:
                if a[0] == "o":
                    self.a_key(a, args[0] if rows != args[0] else None, name, out)
                elif a[0] == "l" and name != "array_rand" and self.first(("of these", out, a)):
                    self.worked_out([s.slot(a) if one == rows else one for one in args], lambda given: _php_function(name, given), out)
            s.wait(rows, of_these)
        elif name in ("preg_match", "preg_match_all") and len(args) > 2:
            self.worked_out(args[:2] + args[3:4], lambda given: jh_phptext.groups(name, given), args[2])
        elif name in ("parse_str", "mb_parse_str") and len(args) > 1:
            self.worked_out(args[:1], lambda given: jh_phptext.queried(given[0]), args[1])
        elif name == "putenv":
            def set_(k: Atom) -> None:
                if k[0] == "s" and k[1] and "=" in k[1]:
                    key, _, value = k[1].partition("=")
                    s.learn(self.in_environment(key), ("s", value))
            s.wait(args[0], set_)
        elif name == "getenv":
            s.wait(args[0], lambda k: s.flow(self.in_environment(k[1]), out) if k[0] == "s" and k[1] else None)
        elif name in _PHP_GIVES_BACK:                               # (what was set before: by this file, or by nobody that can be seen)
            kept = self.nested.setdefault(("set before", name), s.slot())
            s.flow(args[0], kept)
            s.flow(kept, out)
        elif name in ("preg_replace_callback",) and len(args) > 2:
            self.by_block(node, args[2], args[0], self.as_function(args[1]), out, True)
        elif name in ("is_string", "is_array", "is_null", "is_callable", "function_exists", "defined", "print_r", "var_export", "compact", "settype"):
            pass
        elif name in _PHP_CLOSED:
            self.worked_out([self.listed(one) for one in args], lambda given: _php_function(name, given), out)

    def in_environment(self, key: str) -> int:
        return self.nested.setdefault(("environment", key), self.s.slot())

    def a_key(self, table: Atom, of: Optional[int], name: str, out: int) -> None:
        """A name of this table: that of a value that is known (array_search), the first, the last, or any"""
        s, rows = self.s, self.s.slot()
        self.table(table, "keys" if of is None else "entries", rows)

        def of_row(row: Atom) -> None:
            if row[0] == "l" and len(s.lists[row[1]]) == 2:
                key, item = s.lists[row[1]]
                s.together([of, item], lambda a, b: s.flow(key, out) if a[0] in "sn" and b[0] in "sn" and a[1] is not None and str(a[1]) == str(b[1]) else None)

        def told(a: Atom) -> None:
            if a[0] != "l":
                return
            if of is not None:
                s.items(a, lambda item: s.wait(item, of_row))
            elif name == "array_rand" or a[1] in s.loose:
                s.flow(s.any_item(a), out)
            elif s.lists[a[1]]:
                s.flow(s.lists[a[1]][0 if name == "array_key_first" else -1], out)
        s.wait(rows, told)

    def constant_of(self, name: str, out: int) -> None:
        owner, _, last = name.rpartition("::")
        if owner:
            self.s.wait(self.class_slot(owner), lambda a: self.look(a, last, out) if a[0] == "o" else None)
        else:
            self.s.flow(self.name_slot(self.scopes.constants.setdefault(name.rpartition("\\")[2], jh_wordparse.Bind(name))), out)

    def on_Copy(self, node: Any, home: Any) -> None:
        """$b = $a: an array is a value. And (array) $a, (object) $a, clone $a"""
        s, source, out = self.s, self.slot_of(node.argument), self.slot_of(node)
        if node._fields.get("cast") == "array":
            s.wait(source, lambda a: s.give_list(("array", source), [s.slot(a)], out) if a[0] in "sn" else None)
        elif not node._fields.get("cast") and source is not None:
            self.read_as[out] = source
        if node._fields.get("cast") in ("array", "clone"):
            s.made_of((source,), out)
            s.wait(source, lambda a: self.copy_of(a, out, False, None, True))
            return
        self.a_copy(source, out, bool(node._fields.get("deep")))

    def is_one(self, a: Atom) -> bool:
        """An object that is no array: a second name for it is no copy"""
        node = (self.s.objects[a[1]].maker if a[0] == "o" else self.s.makers[self.root_of.get(a, a)[1]])[0]
        node = node.node if isinstance(node, jh_inplace.At) else node
        return isinstance(node, jh_jsparse.Node) and (node.kind == "NewExpression" or node._fields.get("cast") in ("object", "clone"))

    def mapped_table(self, node: Any, table: Atom, function: int, out: int) -> None:
        """array_map(f, ["a" => "x"]): the names stay as they are"""
        s = self.s
        got = s.slot()
        s.wait(self.listed(s.slot(table)), lambda a: self.mapped_over(node, a, function, got) if a[0] == "l" else None)

        def named(given: List[List[int]], loose: Union[bool, str]) -> None:
            if self.first(("mapped", out, tuple(given[0]), tuple(given[1]))):
                s.learn(out, self.table_of(list(zip(*given)), bool(loose), out))
        s.together((self.listed(s.slot(table), "keys"), got), lambda a, b: self.rows((s.slot(a), s.slot(b)), named) if a[0] == b[0] == "l" else None)

    def walked(self, node: Any, table: Atom, function: int) -> None:
        """array_walk($table, f): the function is given each value and its name"""
        rows = self.s.slot()
        self.table(table, "entries", rows)

        def how(_: int, row: int) -> Sequence[Optional[int]]:
            return self.part_of(row, 1), self.part_of(row, 0)
        self.s.wait(function, lambda f: self.s.wait(rows, lambda a: (
            self.goes_over(node, (a,), f, how), self.s.items(a, lambda row: self.give(f[1], how(0, row), None, known=True))) if a[0] == "l" else None) if f[0] == "r" else None)

    def side_by_side(self, node: Any, function: int, rows: List[int], out: int) -> None:
        """array_map(f, $a, $b)"""
        s = self.s

        def now(given: List[List[int]], loose: Union[bool, str]) -> None:
            items = [[row[i] if i < len(row) else s.slot() for row in given] for i in range(max(map(len, given)))]
            if self.first(("side by side", out, tuple(map(tuple, given)))):
                def one(f: Atom) -> None:
                    if f[0] == "r":
                        got = []
                        for i, args in enumerate(items):
                            got.append(s.slot())
                            self.applied(function, args, got[-1], node, i)
                        s.give_list(("side", f), got, out, None, loose)
                s.wait(function, one)
                if not s.held[function]:                            # (null: the items themselves)
                    s.give_list("side", [self.nest(out, args) for args in items], out, None, loose)
        s.together(rows, lambda *atoms: self.rows([s.slot(a) for a in atoms], now) if all(a[0] == "l" for a in atoms) else None)

    def kept_known(self, a: Atom, out: int) -> None:
        """array_filter($a): without what is empty"""
        s = self.s
        self.rows((s.slot(a),), lambda given, loose: self.kept(given[0], lambda item, i: item, out, lambda: s.give_list("some", list(given[0]), out, None, True)))

    def flipped(self, a: Atom, out: int) -> None:
        s = self.s
        if a[0] == "l":
            rows = [(item, self.number(i)) for i, item in enumerate(s.lists[a[1]])]
            loose = a[1] in s.loose
        else:
            self.in_written_order(a)
            written = s.objects[a[1]].written
            rows, loose = [(v, k) for k, v in written or [(s.objects[a[1]].keys, s.objects[a[1]].other)]], written is None
        if self.first(("flipped", out, tuple(rows))):
            s.learn(out, self.table_of(rows, loose, out))

    def sorted_by(self, node: Any, a: Atom, what: str, back: bool, how: Optional[int], out: int) -> None:
        """sort($a), ksort($a), usort($a, f): of a list a list, of a table a table in that order"""
        s = self.s
        if a in self.sorted_:
            return
        if a[0] == "l":
            if what == "keys":
                s.learn(out, a)
            elif how is None:
                self.ordered_by(a, self.sort_key, back, False, out, node)
            else:
                f = self.as_function(how, 2)
                s.wait(f, self.asks_for_order)
                s.wait(f, lambda f: self.ordered_by(a, lambda item: self.read_again(f[1], (item, self.nothing())), False, False, out, node) if f[0] == "r" else None)
            return

        def rows() -> None:
            self.in_written_order(a)
            written = s.objects[a[1]].written
            if written is None or not written:
                return s.learn(out, a) if a not in s.held[out] else None
            by = [k if what == "keys" else v for k, v in written]
            order = s.slot()
            place = s.slot(s.list_of([self.nest(out, [at, self.number(i)]) for i, at in enumerate(by)]))
            which = next((f for f in s.held[self.as_function(how, 2)] if f[0] == "r"), None) if how is not None else None
            self.asks_for_order(which or ("s", None))

            def key(item: int) -> Optional[int]:
                first = s.lists[next(iter(s.held[item]))[1]][0]
                return first if how is None else self.read_again(which[1], (first, self.nothing())) if which is not None else None
            self.rows((place,), lambda given, loose: self.in_order(given[0], key, back, False, order, lambda: s.learn(out, a)))

            def tell(b: Atom) -> None:
                if b[0] == "l":
                    places = [next(iter(s.held[s.lists[next(iter(s.held[item]))[1]][1]]))[1] for item in s.lists[b[1]]]
                    if sorted(places) == list(range(len(written))) and self.first(("in this order", out, tuple(places))):
                        made = self.table_of([written[i] for i in places], False, out)
                        self.sorted_.add(made)
                        s.learn(out, made)
            s.wait(order, lambda b: s.due.setdefault(("sorted", b), lambda: tell(b)))
        s.due["sort", a, out] = s.within(rows)

def _from_hex(said: str, low_first: bool) -> str:
    """pack("H*", said): what is no hex digit is none less a digit there"""
    digits = [int(c, 16) if c in "0123456789abcdefABCDEF" else 0 for c in said]
    digits += [0] * (len(digits) % 2)
    return "".join(chr(b * 16 + a if low_first else a * 16 + b) for a, b in zip(digits[::2], digits[1::2]))


_PACKED = {"c": (1, "little"), "C": (1, "little"), "n": (2, "big"), "N": (4, "big"), "v": (2, "little"), "V": (4, "little"), "s": (2, "little"), "S": (2, "little"), "l": (4, "little"),
           "L": (4, "little"), "q": (8, "little"), "Q": (8, "little"), "J": (8, "big"), "P": (8, "little")}


def _packed(template: Any, items: List[Any]) -> Any:
    """pack("CnN*", 1, 2, 3): the bytes, one letter for each; ... when a sign of the template is not known here, None where the
    program stops: too few values, or a text where a number is wanted"""
    try:
        return _bytes_of(template, items)
    except (IndexError, TypeError, ValueError, AttributeError):
        return None


def _bytes_of(template: Any, items: List[Any]) -> Any:
    out: List[Any] = []
    i = 0
    if re.sub(r"[a-zA-Z@](?:\*|[0-9]+)?", "", template):
        return ...
    for how, many in re.findall(r"([a-zA-Z@])(\*|[0-9]+)?", template):
        if how in "Hh":
            said = jh_phptext.written(items[i])[:int(many or 1) if many != "*" else None]
            out.append(_from_hex(said, how == "h"))
            i += 1
        elif how in _PACKED:
            count = len(items) - i if many == "*" else int(many or 1)
            wide, order = _PACKED[how]
            row = [jh_phptext.whole(one) for one in items[i:i + count]]
            if len(row) < count:
                return None
            if len(row) > LONGEST:
                return ...
            out += [(one % (1 << 8 * wide)).to_bytes(wide, order).decode("latin-1") for one in row]                                   # type: ignore[arg-type]
            i += count
        elif how in "aAZ":
            text = jh_phptext.written(items[i])
            size = len(text) + (how == "Z") if many == "*" else int(many or 1)
            if size > LONGEST:
                return ...
            said = text[:size - 1] if how == "Z" and many != "*" and size else text[:size]         # (there is a zero behind it in any case)
            out.append(said.ljust(size, " " if how == "A" else "\0"))
            i += 1
        elif how == "x" and many != "*":
            out.append("\0" * min(int(many or 1), LONGEST))
        else:
            return ...
    return ... if None in out else "".join(out)


def _php_function(name: str, given: List[Any]) -> Any:
    return _packed(given[0], given[1:]) if name == "pack" else jh_phptext.worked_out(name, given)


# ---------------------------------------------------------------------------------------------------------------------------
# Ruby
# ---------------------------------------------------------------------------------------------------------------------------

def _cut(size: int, a: Any, b: Any, how: str) -> Optional[slice]:
    """x[a, n], x[a..b], x[a...b]"""
    a = 0 if a is None else a
    a = a + size if a < 0 else a
    if a < 0 or a > size:
        return None
    if how == ",":
        return slice(a, a + b) if b >= 0 else None
    if b is None:
        return slice(a, None)
    b = b + size if b < 0 else b
    return slice(a, max(a, b + (how == "..")))


def _slices(items: List[Any], size: int, by: int) -> Optional[List[List[Any]]]:
    return [items[i:i + size] for i in range(0, len(items) if by == size else len(items) - size + 1, by)] if size > 0 else None


def _rotated(items: List[Any], g: List[Any]) -> List[Any]:
    by = (g[0] if g else 1) % max(1, len(items))
    return items[by:] + items[:by]


_RUBY_SHAPES: Dict[str, Callable[[List[int], List[Any]], Any]] = {
    "reverse": lambda items, g: items[::-1], "reverse_each": lambda items, g: items[::-1], "rotate": _rotated,
    "first": lambda items, g: items[:g[0]] if g else items[0], "last": lambda items, g: items[max(0, len(items) - g[0]):] if g else items[-1],
    "take": lambda items, g: items[:g[0]], "drop": lambda items, g: items[g[0]:], "at": lambda items, g: items[g[0]], "each_slice": lambda items, g: _slices(items, g[0], g[0]),
    "each_cons": lambda items, g: _slices(items, g[0], 1), **{name: lambda items, g: [items[i] for i in g if -len(items) <= i < len(items)] for name in ("values_at", "fetch_values")},
    "slice": lambda items, g: items[g[0]] if len(g) == 1 else items[_cut(len(items), g[0], g[1], ",") or slice(0, 0)], "entries": lambda items, g: items, "to_a": lambda items, g: items,
    "pop": lambda items, g: items[-1] if not g else items[-g[0]:], "shift": lambda items, g: items[0] if not g else items[:g[0]], "cycle": lambda items, g: items * g[0] if len(items) * g[0] <= LONGEST else None,
    "compact": lambda items, g: items, "sum_none": lambda items, g: None}
_RUBY_MAPS = frozenset(("map", "collect", "map_with_index", "flat_map", "collect_concat", "each_with_index_map"))
_RUBY_ROUNDS = _RUBY_MAPS | {"inject", "reduce", "each_with_object"}
_RUBY_PICKS = {"select": False, "filter": False, "find_all": False, "reject": True, "select_with_index": False, "reject_with_index": True, "find": False, "detect": False, "rfind": False, "partition": False,
               "find_index": False}
_RUBY_EACH = frozenset(("each", "each_with_index", "each_entry", "each_pair", "cycle"))


def _split_words(text: Any) -> Any:
    import shlex
    return shlex.split(str(text))


def _split_rows(text: Any, many: bool, by: str = ",") -> Any:
    import csv
    rows = list(csv.reader(str(text).splitlines(), delimiter=by))
    return rows if many else rows[0] if rows else None


_RUBY_LISTS = frozenset(("instance_methods", "public_instance_methods", "private_instance_methods", "methods", "public_methods", "private_methods", "singleton_methods"))
_RUBY_HAS_EVAL = frozenset((_WHOLE, _NAMES, "Kernel", "Binding", "IO", "File", "Marshal", "Object", "BasicObject", "Module", "Class"))               # one of the names there is a dangerous one


_BY_NAME_RE = re.compile(r"%%|%([-+ 0#]*\d*(?:\.\d+)?)(?:\{(\w+)\}|<(\w+)>([-+ 0#]*\d*(?:\.\d+)?)([a-zA-Z]))")      # %{a}, %-5<b>s, %<b>03d


class _Ruby(_Words):
    downloads_asked = True

    wanted = frozenset(("eval", "IO.popen", "Marshal.load"))

    def dangerous_modules(self) -> Dict[str, str]:
        return {**super().dangerous_modules(), "Kernel": "eval"}

    sought_for = frozenset(("eval", "popen", "load", "IO", "Marshal", "Kernel", *_RUBY_SENDS))
    worst = "eval"
    closed = _RUBY_CLOSED

    inherited = frozenset()

    def given_part(self, source: int, i: int, part: int) -> None:
        s, rows = self.s, self.s.slot()                             # (a, b = "text" gives all of it to the first)
        s.made_of((source,), rows)
        s.wait(source, lambda a: s.learn(rows, a) if a[0] != "s" or a[1] is None else s.learn(part, a) if i == 0 else None)
        super().given_part(rows, i, part)

    def cut_from(self, node: Any) -> Any:
        if node.kind == "Cut" or node.kind == "Send" and node.name in ("[]", "slice", "byteslice", "slice!"):
            return self.bare(node.object)
        return self.bare(node.object) if node.kind == "MemberExpression" and node.computed else None

    def looked_up(self, node: Any) -> Optional[Tuple[Any, Any]]:
        if node.kind == "Send" and node.name in ("[]", "fetch", "dig") and len(node.arguments) == 1 and node.arguments[0].kind != "SpreadElement" and not node._fields.get("block"):
            return self.bare(node.object), node.arguments[0]
        return super().looked_up(node)

    def object_in(self, node: Any) -> Optional[Any]:
        """a, in a.n"""
        if node.kind != "Send" or node.arguments or node.name == "new" or not re.match(r"[A-Za-z_]", node.name):
            return None
        inner = self.bare(node.object)
        return inner if inner.kind != "ThisExpression" else None

    def library_path(self, node: Any, deep: int = 0) -> Optional[str]:
        """How this was made: "StringIO.new", "URI.parse" """
        node = self.bare(node)
        if deep > SMALL // 8:
            return None
        if node.kind == "Identifier":
            made = self.yielded_by(node) if not node.name[:1].isupper() else None
            if made is not None:
                return self.library_path(made, deep + 1)
            return node.name if node.name[:1].isupper() and self.is_from_the_language(node) else self.path_of_values(self.names.get(self.scopes.resolve(node), 0), deep)
        if node.kind == "MemberExpression" and not node.computed:   # Zlib::GzipReader
            return node.property.name if node.property.name[:1].isupper() else None
        path = self.library_path(node.object, deep + 1) if node.kind == "Send" else None
        return None if path is None else path + "." + node.name

    def of_the_library(self, node: Any, kind: str, name: Optional[str], owner: Any, callee: Any, args: List[Any], parts: List[Any], given: Set[Any]) -> Any:
        said = args[0].value if args and args[0].kind == "Literal" and isinstance(args[0].value, str) else None
        if kind == "CallExpression" and owner is None:
            if callee.kind == "Identifier" and callee.name in _RUBY_SENDS and "method" not in callee.name and (said is None or not self.by_name.get(self.method_key(said))):
                return None                                         # send(:mine, "x")
            if callee.kind == "Identifier" and self.is_from_the_language(callee) and not jh_library.ruby_asks(callee.name, not args) and callee.name not in jh_library.RUBY_NAMES and callee.name != "&":
                inside = self.in_its_class(callee, args)            # to_s, in a class that stands on SimpleDelegator
                if inside is not None:
                    return inside
            if callee.kind == "Identifier" and callee.name in jh_library.RUBY_TELLS_OF:
                return self.may_tell() if callee.name in jh_library.RUBY_OF_ALL else [SAID]
            return parts if callee.kind == "Identifier" and callee.name == "rand" and "srand" in self.text_ else False
        if name in jh_library.RUBY_TELLS_OF and (owner.kind == "ThisExpression" or self.classes_named(owner) or self.classes_behind(owner)):
            return [SAID]                                           # A.instance_methods(false)
        if kind == "MemberExpression":
            constant = callee._fields.get("constant")
            if owner.kind == "ThisExpression":
                return parts + [constant] if constant is not None else self.in_its_class(owner, [])
            if (constant is None or self.is_from_the_language(constant)) and not callee.computed and (module := self.module_named(owner)) and jh_library.is_a_ruby_constant(module, callee.property.name):
                return [EMPTY]                                      # File::SEPARATOR
            return parts + ([constant] if constant is not None else [])
        if name == "new" and owner.kind == "Identifier" and owner.name in ("Class", "Module", "Struct", "Object", "Symbol"):
            return [EMPTY] if owner.name == "Object" else None      # (no text)
        bare = not args and node._fields.get("block") is None
        if name == "new" and bare:
            return None if owner.kind == "Identifier" and owner.name in jh_library.RUBY_OF_NOW else parts + [EMPTY]
        if owner.kind == "Identifier" and owner.name in ("File", "IO") and name not in _RUBY_PATHS:
            itself = args and args[0].kind == "CallExpression" and getattr(args[0].callee, "name", "") == "__FILE__"
            return [SAID] if itself and name in ("read", "readlines", "open", "binread", "foreach", "new") else None
        if self.is_this_thread(owner, name):
            return self.own_put.get("%thread") or None              # Thread.current: what the file puts there, [:n] = "a"
        path = self.library_path(owner) or ""
        if jh_library.ruby_asks(name or "", bare, path):
            return None
        if name in _RUBY_SENDS and said is not None and jh_library.ruby_asks(said, len(args) == 1, path):
            return None
        if owner.kind == "ThisExpression" and name not in _RUBY_TEXT:
            return self.in_its_class(owner, args)                   # (what it has from elsewhere)
        if name == "strftime" and said is not None and not jh_library.asks_the_clock(said):
            return args
        return False

    def module_named(self, node: Any) -> str:
        """Socket, and Constants in Socket::Constants: when the file has no such thing itself"""
        if node.kind == "Identifier":
            return str(node.name) if self.is_from_the_language(node) else ""
        return str(node.property.name) if node.kind == "MemberExpression" and not node.computed and self.module_named(self.bare(node.object)) else ""

    def is_this_thread(self, owner: Any, name: Optional[str]) -> bool:
        return name in ("current", "main") and owner.kind == "Identifier" and owner.name in ("Thread", "Fiber", "Ractor")

    def also(self, target: Any, *values: Any, under: str = "", assigned: bool = False) -> None:
        if target.kind == "Send" and self.is_this_thread(self.bare(target.object), target.name):
            self.own_put.setdefault("%thread", []).extend(values)
        else:
            super().also(target, *values, under=under, assigned=assigned)

    def above_it(self, written: Any) -> List[Any]:
        """class A < B; include C"""
        if written not in self.mixed_in:
            self.mixed_in[written] = super().above_it(written) + list(self.takes_in(written))
        return self.mixed_in[written]

    def takes_in(self, written: Any) -> Sequence[Any]:
        return [arg for one in written.body.body if one.kind == "ExpressionStatement" and one.expression.kind == "CallExpression" and
                getattr(self.bare(one.expression.callee), "name", "") in ("include", "extend", "prepend") for arg in one.expression.arguments or ()]

    def asks_the_world(self, call: Any, path: str) -> bool:
        return call.kind == "Send" and jh_library.ruby_asks(call.name, not self.given_with(call), path)

    def is_from_outside(self, call: Any) -> bool:
        return super().is_from_outside(call) or call.kind == "Send" and call.name in jh_library.RUBY_BARE and not self.given_with(call)       # options.parse!

    def yielded_by(self, node: Any) -> Optional[Any]:
        """o, in OptionParser.new { |o| ... }: the call that makes it"""
        function = self.handed_to.get(self.of.get(node, 0)) if node.kind == "Identifier" else None
        for call, part in self.over().get(function, ()) if function is not None else ():
            params = part._fields.get("params") or ()
            if call.kind == "Send" and call.name == "new" and not call._fields.get("arguments") and params and self.of.get(params[0], self.names.get(self.scopes.resolve(params[0]), 0)
                                                                                                                      if params[0].kind == "Identifier" else 0) in self.handed_to:
                return call
        return None

    def creators(self, owner: Any) -> List[Any]:
        made = self.yielded_by(self.roads(owner)[-1])
        return [made] if made is not None else super().creators(owner)
    items_grow: Optional[Set[Optional[str]]] = None                 # the names of what something is put behind:  t[:k] += "a"

    def interpreter(self, tree: Any, names: Any) -> Any:
        return jh_runruby.RubyRun(tree, names, self.wanted)

    def on_Identifier(self, node: Any, home: Any) -> None:
        super().on_Identifier(node, home)
        if node.name in _RUBY_SENDS and self.binding(node) is None:        # alias go send
            self.of.setdefault(node, self.s.slot(("f", node.name)))
        if re.fullmatch(r"\$[~1-9]", node.name):
            if node.name == "$~":
                self.s.flow(self.last_match(), self.of[node])
            else:
                self.member(self.last_match(), self.s.slot(("n", int(node.name[1]))), None, self.of[node])

    def on_CallExpression(self, node: Any, home: Any) -> None:
        s, callee, given = self.s, node.callee, node.arguments
        args = [self.slot_of(one) for one in given if one.kind != "SpreadElement"]
        source = self.slot_of(callee)
        out = self.begin(node, source, *args)
        self.made.append(node)
        self.passed += [one for one in given if one.kind in ("Identifier", "MemberExpression") or self.reading is not None and one.kind != "Literal"]
        if self.deciding:
            self.exact[out] = self.level + 1
        if callee.kind == "Identifier" and callee.name in _RUBY_SENDS and callee.bind is None and given:
            self.sending(node, None, given, args, out)
        elif len(args) < len(given):
            self.spread_out(given, lambda items, loose: (self.not_sure(loose, out), s.wait(source, lambda f: self.call(node, f, items, out))))
        else:
            s.wait(source, lambda f: self.call(node, f, args, out))

    def for_block(self, f: Atom, args: List[int]) -> Sequence[Optional[int]]:
        """yield a, b: a block with several parameters, that stand in one pattern, is given them as one list. One value alone is taken apart"""
        block, s = self.node_of.get(f[1]), self.s
        if block is None or not block._fields.get("is_block"):
            return args
        if len(args) < 2 or len(block.params) != 1 or len(block._fields.get("own_params", ())) < 2:
            return self.given_apart(f, args)
        key = ("together", *args)
        if key not in self.nested:
            self.nested[key] = s.slot()
            s.give_list(key, args, self.nested[key])
        return [self.nested[key]]

    def call(self, node: Any, atom: Atom, args: List[int], out: int) -> None:
        block = self.block_of(node)
        if atom[0] == "r":
            self.give(atom[1], self.for_block(atom, args), out, node)
            if block is not None and atom[1] in self.takes:
                self.s.flow(block, self.takes[atom[1]])
        elif atom[0] == "f" and atom[1] in _RUBY_SENDS and node is not None and node.arguments:
            self.sending(node, None, node.arguments, args, out, atom[1])
        elif atom[0] == "f":
            self.known_call(node, atom[1], args, out)

    def block_of(self, node: Any) -> Optional[int]:
        block = node._fields.get("block") if node is not None else None
        return self.slot_of(block) if block is not None else None

    def on_Send(self, node: Any, home: Any) -> None:
        s, name, given = self.s, node.name, node.arguments
        args = [self.slot_of(one) for one in given if one.kind != "SpreadElement"]
        source = self.slot_of(node.object)
        out = self.begin(node, source, *args)
        self.made.append(node)
        self.passed += [one for one in given if one.kind in ("Identifier", "MemberExpression") or self.reading is not None and one.kind != "Literal"]
        if self.deciding:
            self.exact[out] = self.level + 1
        if name in ("push", "append", "unshift", "prepend", "insert", "concat", "append_as_bytes", "replace", "store", "[cut]=") or \
                given and name not in jh_library.ONLY_READS and name not in _RUBY_TEXT and name not in _RUBY_SENDS:
            self.also(node.object, *given)
        elif name in _RUBY_SENDS and len(given) > 2 and given[0].kind == "Literal" and str(given[0].value) not in jh_library.ONLY_READS:                    # names.send(:store, :n, "a")
            self.also(node.object, *given[1:])
        if name in _PUT:
            self.is_filled(source)
        elif not given and node._fields.get("block") is None:
            self.read_as.setdefault(out, source)
        if name in _RUBY_SENDS:
            if given:
                self.sending(node, source, given, args, out)
            return
        if name in ("call", "yield", "===", "[]"):
            self.told_of(node, node.start, node.name_end, source)
        if name in _RUBY_IN_PLACE or node._fields.get("in_place"):
            out = self.in_place(node, source, name, args, out)
        if len(args) < len(given):
            self.spread_out(given, lambda items, loose: (self.not_sure(loose, out), s.wait(source, lambda a: self.sent(node, a, name, items, out))))
        else:
            s.wait(source, lambda a: self.sent(node, a, name, args, out))
            if name in _RUBY_ROUNDS and self.block_of(node) is not None:
                self.one_round(source, lambda a, to: self.sent(node, a, name, args, to), out)
        if name in self.scopes.functions or name in self.by_name:   # (of an object that nobody knows: any method of this name)
            self.put_off(lambda: s.wait(self.name_slot(self.scopes.functions[name]) if name in self.scopes.functions else None, lambda f: self.call(node, f, args, out))
                              if s.nothing(source) else None)

    def item_key(self, target: Any) -> Optional[str]:
        return getattr(target.property, "name", None) if not target.computed else self.key_text(target.property) if target.property.kind == "Literal" else None

    def of_item(self, node: Any, target: Any, step: Any) -> None:
        """t[:k] << "b" when there is a  t[:k] += "a"  too: these are done one after the other"""
        if self.items_grow is None:
            self.items_grow = {self.item_key(one.left) for one in jh_jsparse.walk(self.tree)
                               if one.kind == "AssignmentExpression" and one.operator != "=" and one.left.kind == "MemberExpression"}
        if target.kind == "Send" and not target.arguments and "@" + target.name in self.items_grow:         # o.a << "b"
            self.changed_in(self.slot_of(target.object), self.s.slot(("s", "@" + target.name)), node, step)
        elif target.kind == "MemberExpression" and self.items_grow and (None in self.items_grow or self.item_key(target) in self.items_grow | {None}):
            self.changed_in(self.slot_of(target.object), self.key_of(target), node, step)
            self.changed_at(self.field(target), node, step)

    def in_place(self, node: Any, source: int, name: str, args: List[int], out: int) -> int:
        """a.reverse!, a.insert(0, "x"): whoever has this text, or this list, has it like that. Where to put what it gives otherwise"""
        s, gives = self.s, out
        block = self.block_of(node)
        function = self.as_function(block, 1) if block is not None else None
        pure = {"delete_if": "reject", "keep_if": "select", "reject!": "reject", "select!": "select", "filter!": "select"}.get(name, name)

        def text(at: int, to: int) -> None:
            s.wait(at, lambda a: self.of_text_(None, a, name, args, function, to) if a[0] == "s" else None)
        if name == "slice!" and len(node.arguments) == 1 and node.arguments[0].kind == "Range":
            part = node.arguments[0]                                # a.slice!(2..): from here to there, and not at one place
            nothing = [one is None or one.kind == "Literal" and one.value is None for one in (part.begin, part.end_)]
            args = [self.slot_of(one) for one, none in zip((part.begin, part.end_), nothing) if not none]
        else:
            part, nothing = None, []
        letters = [s.slot() for _ in args]
        for one, letter in zip(args, letters):
            self.letter(one, letter)
        steps = {"clear": lambda said, given: "", **dict.fromkeys(("concat", "append_as_bytes"), lambda said, given: said + "".join(given)), "prepend": lambda said, given: "".join(given) + said,
                 "slice!": lambda said, given: _without_part(said, given) if part is None else _without_these(said, given, nothing, part.how), "[cut]=": lambda said, given: _other_part(said, given, node.how), "setbyte": lambda said, given: jh_rubytext.with_byte(said, given[0], given[1])}
        again = s.slot()
        s.flow(out, again)
        if name in steps or name in ("insert", "replace") or node._fields.get("in_place") and name in _RUBY_TEXT:
            rather = node not in self.again and name in ("concat", "append_as_bytes", "prepend", "insert", "replace") and node.object.kind in ("Identifier", "MemberExpression")
            step_ = self.text_step(steps[name], letters if name in ("concat", "append_as_bytes", "prepend") else args) if name in steps else text
            self.of_item(node, node.object, step_)
            self.changed_text(source, node, step_,
                              (lambda: s.wait(again, lambda b: s.learn(source, b) if b[0] == "s" and self.first(("changed", node, out)) else None)) if rather else None)
        if node._fields.get("in_place"):
            self.same[out] = source

        def row(at: int, to: int) -> None:
            s.wait(at, lambda a: self.of_list(None, a, pure, args, function, to) if a[0] == "l" else None)
        rows = {"push": lambda given, n: given[0] + args, "append": lambda given, n: given[0] + args, "unshift": lambda given, n: args + given[0], "prepend": lambda given, n: args + given[0],
                "insert": lambda given, n: [*given[0][:n[0]], *args[1:], *given[0][n[0]:]], "concat": lambda given, n: [one for part in given for one in part],
                "pop": lambda given, n: given[0][:-n[0] if n else -1], "shift": lambda given, n: given[0][n[0] if n else 1:], "delete_at": lambda given, n: jh_inplace.without(given[0], n[0]),
                "slice!": lambda given, n: _without_these(given[0], n, nothing, part.how) if part is not None else jh_inplace.without(given[0], n[0], n[0] + n[1] if len(n) > 1 else ...), "replace": lambda given, n: given[1],
                "clear": lambda given, n: [], "fill": lambda given, n: [args[0]] * len(given[0]),
                "[cut]=": lambda given, n: _other_items(given[0], n, node.how, given[1] if len(given) > 1 else args[2:])}
        how = rows.get(name)
        step = self.values_step(lambda items, plain: [one for one in items if one != plain[0]], args[:1]) if name == "delete" and args else row if how is None else \
            self.row_step(how, args if name in ("pop", "shift", "delete_at", "slice!") else args[:1] if name == "insert" else args[:2] if name == "[cut]=" else [],
                          args if name in ("concat", "replace") else args[2:] if name == "[cut]=" and node.arguments[-1].kind == "ArrayExpression" else [])
        itself = node._fields.get("in_place") and node not in self.again

        def instead() -> None:
            s.wait(gives, lambda b: s.learn(out, b) if b[0] == "l" else None)
            s.wait(source, lambda b: s.learn(out, b) if b[0] == "l" else None)
        s.wait(source, lambda a: self.changed(a, node, step, name in ("push", "append"), args if name in ("push", "append") else (), instead if itself else None,
                                              out if itself else None) if a[0] == "l" else None)
        if itself:
            self.or_else(out, instead)
        if itself:                                                  # (a.sort! is a, and no other list)
            gives = s.slot()
            s.made_of((source, *args), gives)
            s.wait(gives, lambda b: s.learn(out, b) if b[0] != "l" else None)
            self.same[gives] = source
        return gives

    def sending(self, node: Any, owner: Optional[int], given: List[Any], args: List[int], out: int, how: str = "") -> None:
        """send("eval", x), method(:eval), Marshal.send(:load, x)"""
        s = self.s
        how = how or (node.name if node.kind == "Send" else node.callee.name)
        got = s.slot()

        def named(k: Atom, args: List[int]) -> None:
            if k[0] == "o" and k[1] in self.kinds and not self.php and self.first(("to_str", node, k)):               # def to_str = "eval"
                method, said = s.slot(), s.slot()
                self.look(k, "to_str", method)
                s.wait(method, lambda f: self.give(f[1], (), said) if f[0] == "r" else None)
                s.wait(said, lambda text: named(text, args))
            if k[0] != "s" or k == ANY or len(k) > 4:
                return
            name = k[1]

            def dangerous() -> None:
                if name == "eval" or name is None and _can_be(k, "eval"):
                    s.learn(got, ("f", "eval"))
                if owner is not None:
                    s.wait(owner, lambda o: [s.learn(got, ("f", full)) for full in sorted(self.wanted) if o[0] == "f" and full.rpartition(".")[0] == o[1] and
                                             (_can_be(k, full.rpartition(".")[2]) if name is None else full == o[1] + "." + name)])
            if name is None:
                self.believed(args[0], dangerous)
            else:
                dangerous()
            if not name or name == "eval":
                return
            if name in _RUBY_SENDS and name not in self.scopes.functions:
                if "method" in how:
                    s.learn(out, ("f", name))
                elif len(given) > 1 and len(args) == len(given):    # send(:send, "eval", x)
                    self.sending(node, owner, given[1:], args[1:], out, name)
                elif len(args) > 1:
                    s.wait(args[1], lambda k: named(k, args[1:]))
            elif "method" in how:
                one = self.nested.setdefault(("method", node, name), s.slot())
                self.method_named(owner, name, one)
                s.flow(one, out)
                s.wait(one, lambda f: s.learn(self.nested.setdefault(("name of", f), s.slot()), ("s", name)) if f[0] == "r" else None)
            elif owner is not None and node.object.kind != "ThisExpression":
                s.wait(owner, lambda o: self.sent(node, o, name, args[1:], out))
            else:
                bind = self.scopes.functions.get(name)
                s.wait(self.name_slot(bind), lambda f: self.call(node, f, args[1:], out)) if bind is not None else self.known_call(node, name, args[1:], out)
        def spread(items: List[int], loose: Any) -> None:            # send(*a)
            if items and self.first(("spread", node, items[0])):
                self.sought.append(items[0])
                s.wait(items[0], lambda k: named(k, items))
        if given[0].kind == "SpreadElement":
            self.spread_out(given, spread)
        else:
            self.sought.append(args[0])
            s.wait(args[0], lambda k: named(k, args))
        if "method" in how:
            s.flow(got, out)
            return
        stop = given[0].end if given[0].kind != "SpreadElement" else given[0].start
        if len(given) > 1 and given[0].kind != "SpreadElement":
            comma = self.text_.find(",", stop, given[1].start)
            stop = comma + 1 if comma >= 0 else stop
        self.told_of(node, node.start, stop, got, "(")

    def method_named(self, owner: Optional[int], name: str, out: int) -> None:
        bind = self.scopes.functions.get(name)
        if bind is not None:
            self.s.flow(self.name_slot(bind), out)
        elif owner is None:
            self.s.learn(out, self.ready_made((2, "function", name), lambda args, back: self.known_call(None, name, args[:1], back)))
        else:
            self.s.wait(owner, lambda o: self.s.learn(out, self.ready_made((1, "method", o, name), lambda args, back: self.sent(None, o, name, args, back))) if o[0] != "o" or o[1] not in self.kinds
                        else self.look(o, name, out))

    def a_function(self, a: Atom, many: int, out: int) -> None:
        if a[0] == "r":
            self.s.learn(out, a)
        elif a[0] == "s" and a[1]:                                  # &name.to_sym
            self.s.learn(out, self.ready_made((many, "send", a[1]), lambda args, back: self.s.wait(args[0], lambda o: self.sent(None, o, a[1], args[1:many], back))))

    def on_Append(self, node: Any, home: Any) -> None:
        """a << b: of a text, a list or a number"""
        s = self.s
        left, right = self.slot_of(node.left), self.slot_of(node.right)
        out = self.begin(node, right)
        self.made.append(node)
        self.appended(node, left, right, out, home)

    def itself_in(self, target: Any, value: Any) -> List[Any]:
        """self.t = self.t + "x", where attr_accessor makes t: that is read by a call"""
        out = super().itself_in(target, value)
        if target.kind != "MemberExpression" or target.computed or target.object.kind != "ThisExpression":
            return out
        todo = [value]
        while todo:
            one = todo.pop()
            if self.accessor_of(one) == target.property.name:
                out.append(one)
            elif one.kind not in _JS_FUNCTIONS:
                todo += self.parts_of(one)
        return out

    accessors: Optional[Set[str]] = None

    def accessor_of(self, node: Any) -> Optional[str]:
        """t, self.t: the field that is read here by a call (attr_accessor :t)"""
        if node.kind not in ("Send", "CallExpression") or node.arguments or node.kind == "Send" and node.object.kind != "ThisExpression":
            return None
        if self.accessors is None:
            self.accessors = {one.key.name for one in jh_jsparse.walk(self.tree) if one.kind == "MethodDefinition" and one._fields.get("made")}
        name = node.name if node.kind == "Send" else getattr(node.callee, "name", None)
        return "@%s" % name if name in self.accessors else None

    def is_bare_name(self, node: Any) -> bool:
        return super().is_bare_name(node) or self.accessor_of(node) is not None

    def appended(self, node: Any, left: int, right: int, out: int, home: Any) -> None:
        s = self.s
        owner = self.bare(node.left if node.kind == "Append" else node.object)
        letters, texts = s.slot(), s.slot()
        s.made_of((right,), letters)
        self.letter(right, letters)
        held = self.binding(owner) if owner.kind == "Identifier" and self.scopes.resolve(owner) is not None else self.field(owner) if owner.kind == "MemberExpression" else None
        name = held if held is not None and not self.deciding else None
        was, grows = self.before.get(owner, (None, False))
        if was is not None:
            left = self.binding(was) or left
        self.as_a_text[texts] = left
        s.made_of((left,), texts)
        s.wait(left, lambda a: s.learn(texts, a) if a[0] == "s" and not self.came_back(left, a) else None)
        if name is not None:
            last = node.right if node.kind == "Append" else node.arguments[0]
            self.put_last.add(last)
            if was is not None:
                self.values.give(name, was, last)
                self.grown.pop(left, None)
            elif name in self.values:
                self.values.give(name, last)
            if name not in self.grown or self.grown[name].start <= last.start:
                self.grown[name] = last
                self.grew[name] = last
            self.of_item(node, owner, lambda at, to: self.stood_and_this(at, letters, to, last))
            again = node in self.again or home is not None and home not in self.homes.get(self.scopes.resolve(owner), ()) if owner.kind == "Identifier" else True
            if was is not None:
                self.joined((texts, letters), name, False, True, grows)
                s.wait(left, lambda a: s.learn(name, a) if a[0] != "s" else None)
            elif again:
                self.joined((texts, letters), name, False, True)
            self.changed_text(left, node, lambda at, to: self.stood_and_this(at, letters, to, last), None if was is not None or again else
                              lambda: self.joined((texts, letters), name, True, True))
            if was is not None:
                self.same[name] = left
            s.flow(left, out)
            s.flow(name, out)
        else:
            self.of_item(node, owner, lambda at, to: self.joined((at, letters), to, False, True))
            self.joined((texts, letters), out, False, True)
            self.same[out] = left
            self.changed_text(left, node, lambda at, to: self.joined((at, letters), to, False, True))
        step = self.row_step(lambda given, _: given[0] + [right])

        def put(a: Atom) -> None:
            if a[0] != "l":
                return
            if not self.changed(a, node, step, True, [right]):
                if self.first(("behind", node, a, right)):
                    if node in self.again:
                        s.stir(a, node)
                    s.add_item(a, right)
                s.learn(out, a)
            elif a in s.finals:
                s.learn(out, a)
            else:                                                   # (it is not changed by a reading that only asks what this gives)
                s.give_list("put", s.lists[a[1]] + [right], out, a)
        s.wait(left, put)
        self.reckon((left, right), lambda a, b: a << b if 0 <= b < 64 and abs(a) < 1 << 64 else None, out)

    def on_Range(self, node: Any, home: Any) -> None:
        a, b = self.slot_of(node.begin), self.slot_of(node.end_) if node.end_ is not None else self.s.slot()
        out = self.begin(node, a, b)

        def tell(given: List[Any]) -> None:
            x, y = given
            more = node.how == ".."
            if isinstance(x, int) and isinstance(y, int) and y - x < LONGEST:
                self.say(list(range(x, y + more)), out)
            elif isinstance(x, str) and isinstance(y, str) and len(x) == len(y) == 1 and x.isalnum() and x.isascii():
                self.say([chr(c) for c in range(ord(x), ord(y) + more)], out)
        self.constants([a, b], tell)

    def on_Cut(self, node: Any, home: Any) -> None:
        source = self.slot_of(node.object)
        ends = [self.slot_of(one) if one is not None else None for one in (node.begin, node.end_)]
        out = self.begin(node, source, *ends)
        self.made.append(node)
        self.cut(source, ends, node.how, out)
        if node.how == ",":                                         # k["eval", x], where k is a function or has a [] of its own
            self.told_of(node, node.start, node.name_end, source)
            self.s.wait(source, lambda a: self.sent(node, a, "[]", ends, out) if a[0] in "rfo" else None)

    def cut(self, source: int, ends: List[Optional[int]], how: str, out: int) -> None:
        known = [at for at in ends if at is not None]

        def both(given: List[Any]) -> List[Any]:
            row = iter(given)
            return [next(row) if at is not None else None for at in ends]

        def of_text(given: List[Any]) -> None:
            text = given[0]
            if isinstance(text, str) and None not in given[1:]:
                part = _cut(len(text), *both(given[1:]), how) if all(isinstance(g, int) for g in given[1:]) else None
                self.say(text[part] if part is not None else None, out)
            elif text is None:
                self.s.learn(out, self.hidden_or_any([source]))
        texts = self.s.slot()
        self.s.wait(source, lambda a: self.s.learn(texts, a) if a[0] == "s" else None)
        self.constants([texts] + known, of_text)
        self.s.wait(source, lambda a: self.shaped(("cut", how), a, known, lambda items, given: items[_cut(len(items), *both(given), how) or slice(0, 0)], out) if a[0] == "l" else None)

    def on_MemberExpression(self, node: Any, home: Any) -> None:
        super().on_MemberExpression(node, home)
        if node.computed:                                           # f[x]
            source, key, out = self.slot_of(node.object), self.slot_of(node.property), self.of[node]
            self.told_of(node, node.start, node.object.end, source)
            self.s.wait(source, lambda f: self.give(f[1], self.for_block(f, [key]), out, node) if f[0] == "r" else self.tabled_pairs(node, f, [key], out) if f == ("f", "Hash") else None)
            if "[]" in self.scopes.functions:                       # (a class with a [] of its own)
                self.s.wait(source, lambda a: self.sent(node, a, "[]", [key], out) if a[0] == "o" else None)

    def given_apart(self, f: Atom, args: Sequence[Optional[int]]) -> Sequence[Optional[int]]:
        """proc { |k, w| }: it takes a pair apart that it is given alone"""
        params, s = self.s.functions[f[1]][0], self.s
        if len(args) != 1 or len(params) < 2 or args[0] is None:
            return args
        item, out = args[0], []
        for i in range(len(params)):
            key = ("apart", item, i)
            if key not in self.nested:
                self.nested[key] = s.slot()

                def one(a: Atom, i: int = i, part: int = self.nested[key]) -> None:
                    if a[0] == "l":
                        self.member(s.slot(a), self.number(i), None, part)
                    elif not i:
                        s.learn(part, a)
                s.wait(item, one)
            out.append(self.nested[key])
        return out

    def tabled_pairs(self, node: Any, f: Atom, args: List[int], out: int) -> None:
        self.s.wait(args[0], lambda a: self.tabled(a, out) if a[0] == "l" else self.s.learn(out, a) if a[0] == "o" else None)

    def of_two(self, sign: str, left: int, right: int, out: int) -> None:
        s = self.s

        def tell(given: List[Any]) -> None:
            a, b = given
            if sign == "%" and isinstance(a, str):
                self.worked_out([left, right], lambda given: jh_rubytext.formatted(given[0], given[1] if isinstance(given[1], list) else given[1:]), out)
            elif sign == "*" and isinstance(a, (str, list)):
                if isinstance(b, int):
                    self.say(a * b if 0 <= b * len(a) <= LONGEST else ..., out)
                elif isinstance(a, list) and isinstance(b, str):
                    self.say(b.join(map(str, a)), out)
            elif isinstance(a, list) and isinstance(b, list):
                self.say([x for x in a if (x in b) == (sign == "&")] if sign != "|" else list(dict.fromkeys(a + b)), out)
        self.constants([left, right], tell)
        if sign in "-&|":                                           # methods - Object.instance_methods
            s.together((left, right), lambda a, b: s.give_list("some", [*s.lists[a[1]], *(s.lists[b[1]] if sign == "|" else ())], out, None, True)
                       if a[0] == b[0] == "l" and (a[1] in s.loose or b[1] in s.loose) else None)
        if sign == "-":                                             # (whatever is taken out of it)
            s.wait(left, lambda a: s.give_list("some", list(s.lists[a[1]]), out, None, True) if a[0] == "l" and a[1] in s.loose else None)
        if sign == "%":
            self.gap_rows.setdefault(out, []).append((lambda: [left, *next((s.lists[one[1]] for one in s.held[right] if one[0] == "l"), [right])],
                                                     lambda texts: jh_rubytext.formatted(texts[0], texts[1:])))
            s.together((left, right), lambda a, b: self.by_names(a[1], b, out) if a[0] == "s" and a[1] and b[0] == "o" else
                       s.learn(out, _around(a[1], "%")) if a[0] == "s" and a[1] and "%" in a[1] and b[1] is None else None)

    def by_names(self, text: str, table: Atom, out: int) -> None:
        """"%{a}%<b>03d" % { a: "x", b: 5 }"""
        s, parts, at = self.s, [], 0
        if self.first(("by names", text, table, out)):
            for one in _BY_NAME_RE.finditer(text):
                if one.group() == "%%":
                    continue
                parts.append(s.slot(("s", text[at:one.start()].replace("%%", "%"))))
                before, name, named, behind, kind = one.groups()
                value, at = s.slot(), one.end()
                parts.append(value)
                s.read(table, name or named, value)
                how = before + (behind or "")
                if how or kind not in (None, "s"):
                    parts[-1] = s.slot()
                    self.worked_out([s.slot(("s", "%" + how + (kind or "s"))), value], lambda given: jh_rubytext.formatted(str(given[0]), given[1:]), parts[-1])
            parts.append(s.slot(("s", text[at:].replace("%%", "%"))))
            if len(parts) <= SMALL:
                self.joined(parts, out)

    # -- methods ------------------------------------------------------------------------------------------------------------

    def names_of(self, a: Atom, node: Any, out: int) -> None:
        """A.instance_methods(false), and A stands in this file: the names of its methods. Of a class of the language: names that are not dangerous"""
        s, one = self.s, self.nested.setdefault(("names of", a), self.s.slot())
        if a[0] == "o" and self.first(("names of", a)):
            s.wait(s.objects[a[1]].keys, lambda k: s.learn(one, k) if k[0] == "s" and (k[1] is None or k[1][:1] not in "@%") else None)
            for whole in s.spread.get(a[1], ()):                    # (and those of the class that it stands on)
                s.wait(whole, lambda b: (self.names_of(b, node, two := s.slot()), s.wait(two, lambda many: s.flow(s.lists[many[1]][0], one) if many[0] == "l" else None))
                       if b[0] == "o" and b != a else None)
        elif a[0] == "f":
            s.learn(one, OTHER)
        s.give_list(("names of", a), [one], out, None, True)

    def known_call(self, node: Any, name: str, args: List[int], out: int) -> None:
        """A function that every object has"""
        if name in _RUBY_LISTS and node is not None and (written := self.within.get(node.callee if node.kind == "CallExpression" else node)) is not None and written in self.classes:
            self.names_of(self.classes[written], node, out)
        elif name in ("format", "sprintf") and args:
            self.s.together(args[:2], lambda a, b: self.by_names(a[1], b, out) if a[0] == "s" and a[1] and b[0] == "o" else None) if len(args) > 1 else None
            self.worked_out(args, lambda given: jh_rubytext.formatted(str(given[0]), given[1:]), out)
            self.gap_rows.setdefault(out, []).append((args, lambda texts: jh_rubytext.formatted(texts[0], texts[1:])))
        elif name == "String" and args:
            self.worked_out(args[:1], lambda given: str(given[0]), out)
        elif name == "Integer" and args:
            self.worked_out(args, lambda given: jh_rubytext.integer(given), out)
        elif name == "Array" and args:
            one = self.nested.setdefault(("array", args[0]), self.s.slot())
            self.s.wait(args[0], lambda a: self.s.learn(out, a) if a[0] in "lo" else (self.s.learn(one, a), self.s.give_list(("array", args[0]), [one], out)))
        elif name in ("freeze", "itself") and args:
            self.s.flow(args[0], out)

    def sent(self, node: Any, a: Atom, name: str, args: List[int], out: int) -> None:
        s, kind = self.s, a[0]
        if not self.first((node, a, name, tuple(args), out)):
            return
        block = self.block_of(node)
        function = self.as_function(block, 2 if name in ("inject", "reduce") else 1) if block is not None else None
        if name in ("then", "yield_self", "instance_exec", "class_exec", "instance_eval", "class_eval", "tap") and function is not None:
            one = s.slot(a)
            if a[0] == "s" and node is not None and node.kind == "Send":
                self.same[one] = self.slot_of(node.object)
            if name == "tap":
                changed = s.slot()
                self.applied(function, [one], changed, node)
                s.wait(function, lambda f: s.flow(changed, out) if f[1] in self.changing else (s.learn(out, a), s.flow(self.first_of.get(f[1]), out)) if f[0] == "r" else None)
            else:
                self.applied(function, args or [one], out, node)
        elif kind == "f" and a[1] in _RUBY_SENDS and name in ("call", "()", "yield", "===", "[]"):
            self.call(node, a, args, out)
        elif kind == "f":
            if name in _RUBY_LISTS and a[1] not in _RUBY_HAS_EVAL and name[:7] != "private":
                self.names_of(a, node, out)
            else:
                self.of_module(node, a[1], name, args, function, out)
        elif kind == "o" and a[1] in self.kinds and name in _RUBY_LISTS and not s.objects[a[1]].named & {name}:
            self.names_of(a, node, out)
        elif name in _RUBY_SAME or name in ("to_s", "to_sym") and kind == "s":
            if name in _RUBY_CODED and kind == "s" and a[1] is not None:
                self.of_text_(node, a, name, args, function, out)
            elif name in ("dup", "clone", "deep_dup"):
                self.copy_of(a, out, name == "deep_dup")
            elif name in ("read", "string") and node is not None and node.kind == "Send" and jh_library.ruby_asks(name, not args, self.library_path(node.object) or "StringIO"):
                s.learn(out, ANY)                                   # Pathname.new("a.txt").read
            elif a[0] != "o" or a[1] not in self.kinds or name not in ("read", "string", "to_str", "to_ary", "b", "encode", "force", "force_encoding", "scrub"):
                s.learn(out, a)
        elif kind == "r":
            if name in ("call", "()", "yield", "===", "[]"):
                self.call(node, a, args, out)
            elif name in ("name", "original_name") and not args:    # method(:x).name
                s.flow(self.nested.setdefault(("name of", a), s.slot()), out)
        elif name in _RUBY_SIGNS and args:
            self.binary(name, s.slot(a), args[0], out)
        elif name == "instance_variable_get" and args:
            s.wait(args[0], lambda k: self.look(a, k[1], out) if a[0] in "oa" and k[0] == "s" and k[1] else None)
        elif name == "instance_variable_set" and len(args) > 1:
            self.under(a, args[0], args[1]) if kind in "oa" else None
        elif kind == "o" and a[1] in self.kinds:
            if name == "new":
                self.new(node, a, args, out)
                return
            got = s.slot()
            self.look(a, name, got)
            s.wait(got, lambda f: self.call(node, f, args, out))
        elif kind == "a":                                           # (from elsewhere: what has been put into it)
            if not args:
                self.of_thing(a, ("s", "@" + name), out)
            self.by_thing(a, name, args, out)
        elif kind == "o":
            self.of_table(node, a, name, args, function, out)
        elif kind == "l":
            self.of_list(node, a, name, args, function, out)
        elif kind == "s":
            self.of_text_(node, a, name, args, function, out)
        elif kind in "n#":
            self.of_number(node, a, name, args, function, out)

    def of_module(self, node: Any, owner: str, name: str, args: List[int], function: Optional[int], out: int) -> None:
        s = self.s
        full = "eval" if (owner, name) == ("Kernel", "eval") else owner + "." + name
        if full in self.wanted and node is not None and node.kind == "Send" and not (node.object.kind == "Identifier" and node.object.name == owner):
            self.told_of(node, node.start, node.name_end, s.slot(("f", full)))
        elif name in ("freeze", "itself", "dup", "clone", "tap") and not args:
            s.learn(out, ("f", owner))
        elif owner == _NAMES:
            bind = self.scopes.functions.get(name)
            s.wait(self.name_slot(bind), lambda f: self.call(node, f, args, out)) if bind is not None else self.known_call(node, name, args, out)
        elif name == "const_get" and args:
            self.sought.append(args[0])
            s.wait(args[0], lambda k: self.constant_named(k, out) if k[0] == "s" and k != ANY and len(k) < 5 else None)
        elif name in ("call", "()", "yield") and owner[:1].islower():
            self.known_call(node, owner, args, out)
        elif owner == "Base64" and args:
            self.worked_out(args[:1], lambda given: jh_rubytext.in_base64(name, given[0]), out)
        elif owner in ("URI", "CGI") and args:
            self.worked_out(args[:1], lambda given: jh_rubytext.in_address(name, given[0]), out)
        elif owner == "File" and args:
            if name in _RUBY_PATHS:
                self.worked_out(args, lambda given: jh_rubytext.path(name, given), out)
        elif owner == "Shellwords" and args and name in ("split", "shellsplit", "shellwords"):
            self.worked_out(args[:1], lambda given: _split_words(given[0]), out)
        elif owner == "CSV" and args and name in ("parse", "parse_line"):
            self.worked_out(args[:1], lambda given: _split_rows(given[0], name == "parse") if len(args) == 1 else ..., out)
        elif owner == "StringIO":
            s.flow(args[0], out) if args else s.learn(out, ("s", ""))
        elif owner == "JSON" and args and name in ("parse", "load"):
            self.worked_out(args[:1], lambda given: jh_rubytext.read_json(given[0]), out)
        elif owner == "Array" and name == "new" and args:
            s.wait(args[0], lambda n: self.copy_of(n, out) if n[0] == "l" else self.many(node, n[1], args[1] if len(args) > 1 else None, function, out)
                   if n[0] == "n" and 0 <= n[1] <= LONGEST else None)
        elif owner == "Hash" and name == "new":
            made = self.empty(out)
            s.learn(out, made)
            s.flow(args[0] if args else None, s.objects[made[1]].other)
        elif owner in ("OpenStruct", "Set") and args:
            self.a_copy(args[0], out)
        elif owner == "Kernel":
            self.known_call(node, name, args, out)
        elif owner in _RUBY_CLOSED and args and owner[:1].isupper() and name != "new":
            self.worked_out(args, lambda given: ..., out)

    def many(self, node: Any, size: int, value: Optional[int], function: Optional[int], out: int) -> None:
        if function is not None:
            if self.first(("many", size, out)):
                self.mapped_over(node, self.s.list_of([self.number(i) for i in range(size)], out), function, out)
        else:
            self.s.give_list("many", [value if value is not None else self.s.slot()] * size, out)

    def constant_named(self, k: Atom, out: int) -> None:
        if k[1] is None:
            for full in sorted(self.wanted):
                if "." in full and _can_be(k, full.partition(".")[0]):
                    self.s.learn(out, ("f", full.partition(".")[0]))
            return
        name = k[1].rpartition("::")[2]
        if name in self.scopes.constants:
            self.s.flow(self.name_slot(self.scopes.constants[name]), out)
        else:
            self.s.learn(out, ("f", name))

    def of_table(self, node: Any, a: Atom, name: str, args: List[int], function: Optional[int], out: int) -> None:
        s = self.s
        if name in ("fetch", "dig", "[]") and args:
            self.member(s.slot(a), args[0], None, got := s.slot() if len(args) > 1 and name == "dig" else out)
            if name == "dig" and len(args) > 1:
                s.wait(got, lambda b: self.sent(None, b, "dig", args[1:], out))
            elif name == "fetch" and len(args) > 1:
                self.give_up(lambda: s.flow(args[1], out) if not s.held[out] else None)
        elif name in ("values", "keys"):
            self.table(a, name, out)
        elif name == "store" and len(args) > 1:
            self.note(node)
            self.under(a, args[0], args[1])
        elif name in ("merge", "update", "merge!"):
            if ("merged", out) not in self.nested:
                made = s.object(out)
                whole = self.nested["merged", out] = s.slot()
                s.spread[made[1]] = [whole] + args
                s.learn(out, made)
            s.learn(self.nested["merged", out], a)
        elif name in ("to_h", "compact", "transform_keys"):
            s.learn(out, a)
        elif name == "invert":
            _Php.flipped(self, a, out)                              # type: ignore[arg-type]
        elif name in ("length", "size", "count") or name[-1] == "?":
            pass
        elif name in ("values_at", "fetch_values"):
            got_ = []
            for one in args:
                got_.append(s.slot())
                self.member(s.slot(a), one, None, got_[-1])
            s.give_list("values at", got_, out)
        elif name in ("transform_values",) and function is not None:
            s.wait(self.listed(s.slot(a), "values"), lambda b: self.mapped_over(node, b, function, out) if b[0] == "l" else None)
        elif name in s.objects[a[1]].fields and name not in _RUBY_SHAPES and name not in _RUBY_MAPS:       # OpenStruct.new(a: "x").a
            self.look(a, name, out)
        else:
            s.wait(self.listed(s.slot(a), "entries"), lambda b: self.of_list(node, b, name, args, function, out) if b[0] == "l" else None)

    def of_list(self, node: Any, a: Atom, name: str, args: List[int], function: Optional[int], out: int) -> None:
        s = self.s
        number = name[-6:] == "_index" and name != "find_index"     # (the block is given the number of the item as well)
        if name in _RUBY_MAPS and function is not None:
            if name in ("flat_map", "collect_concat"):
                rows = s.slot()
                self.mapped_over(node, a, function, rows)
                s.wait(rows, lambda b: self.flat(b, out, 3) if b[0] == "l" else None)
            elif args:                                              # with_index(1)
                s.wait(args[0], lambda n: self.mapped_over(node, a, function, out, None, n[1], number) if n[0] == "n" else None)
            else:
                self.mapped_over(node, a, function, out, None, 0, number)
        elif name in _RUBY_PICKS and function is not None:
            if name in ("find", "detect", "rfind"):
                rows, which = s.slot(), "last" if name == "rfind" else "first"
                self.picked(node, a, function, rows)
                s.wait(rows, lambda b: self.shaped(which, b, [], _RUBY_SHAPES[which], out) if b[0] == "l" else None)
            elif name == "partition":
                yes, no = s.slot(), s.slot()
                self.picked(node, a, function, yes)
                self.picked(node, a, function, no, True)
                s.learn(out, s.list_of([yes, no], out))
            else:
                self.picked(node, a, function, out, _RUBY_PICKS[name], number)
        elif name in ("each_with_index", "with_index") and function is None:           # each_with_index.map { |x, i| ... }
            def pairs(given: List[List[int]], loose: Any) -> None:
                if self.first(("with index", out, tuple(given[0]))):
                    s.give_list("with index", [s.slot(s.list_of([one, self.number(i)], out)) for i, one in enumerate(given[0])], out, None, loose)
            if not args:
                self.rows((s.slot(a),), pairs)
        elif name == "cycle" and function is None:
            self.shaped(name, a, args, _RUBY_SHAPES[name], out) if args else s.give_list(name, [s.any_item(a)], out, None, True)
        elif name in _RUBY_EACH:
            if function is not None:
                self.goes_through(node, a, function, None, (), number)
            s.learn(out, a)
        elif name == "each_with_object" and function is not None and args:
            self.goes_through(node, a, function, None, args[:1])
            s.flow(args[0], out)                                    # (that is what the block has changed)
        elif name in ("inject", "reduce", "sum", "fold"):
            self.of_all(node, a, name, args, function, out)
        elif name in ("sort", "sort_by", "min_by", "max_by", "min", "max"):
            rows = out if name[:4] == "sort" else s.slot()
            if function is None:
                self.ordered_by(a, self.sort_key, False, False, rows, node)
            elif name[-3:] == "_by":
                self.goes_through(node, a, function, None, (), False)
                s.wait(function, lambda f: self.ordered_by(a, lambda item: self.read_again(f[1], (item,)), False, False, rows, node) if f[0] == "r" else None)
            else:
                s.wait(function, self.asks_for_order)
                s.wait(function, lambda f: self.ordered_by(a, lambda item: self.read_again(f[1], (item, self.nothing())), False, False, rows, node) if f[0] == "r" else None)
            if rows != out:
                s.wait(rows, lambda b: self.shaped(name, b, args, _RUBY_SHAPES["first" if name[:3] == "min" else "last"], out) if b[0] == "l" else None)
        elif name in ("each_slice", "each_cons") and function is not None:
            rows = s.slot()
            self.shaped(name, a, args, _RUBY_SHAPES[name], rows)
            s.wait(rows, lambda b: self.goes_through(node, b, function, None, (), False) if b[0] == "l" else None)
        elif name in _RUBY_SHAPES:
            self.shaped(name, a, args, _RUBY_SHAPES[name], out)
            if name in ("pop", "shift") and not args and node in self.again:                          # (each time another one)
                s.flow(s.any_item(a), out)
        elif name in ("dig", "fetch", "[]") and args:
            if len(args) == 2 and name == "[]":
                self.cut(s.slot(a), list(args), ",", out)
                return
            got = s.slot() if len(args) > 1 and name == "dig" else out
            self.member(s.slot(a), args[0], None, got)
            if got != out:
                s.wait(got, lambda b: self.sent(None, b, "dig", args[1:], out))
        elif name == "join":
            self.joins(a, args[0] if args else None, out)
        elif name == "flatten":
            self.flat(a, out)
        elif name == "transpose":
            self.crossed(a, out)
        elif name in ("zip", "product"):
            s.together(args, lambda *atoms: self.rows([s.slot(b) for b in (a, *atoms)], lambda given, loose: s.give_list(
                name, [self.nest(out, [row[i] if i < len(row) else self.nest(out, []) for row in given]) for i in range(len(given[0]))], out, None, loose))
                if name == "zip" and all(b[0] == "l" for b in atoms) else None)
        elif name in ("push", "append", "unshift", "prepend", "insert", "concat", "+"):
            self.put_in(node, a, name, args, out)
        elif name == "to_h" and function is None:
            self.tabled(a, out)
        elif name in ("keys", "values"):                            # (of the rows that a table gave)
            s.wait(s.slot(a), lambda b: self.shaped(name, b, [], lambda items, _: [self.part_of(item, int(name == "values")) for item in items], out))
        elif name in ("length", "size", "count", "uniq", "pack", "include?", "index", "delete", "tally", "empty?", "any?", "*") and function is None:
            self.worked_out([s.slot(a)] + args, lambda given: _ruby_list(name, given[0], given[1:]), out)
        elif name in ("grep", "grep_v") and args:
            rows = out if function is None else s.slot()
            self.sifted(a, args[0], name == "grep_v", rows)
            if function is not None:
                s.wait(rows, lambda b: self.mapped_over(node, b, function, out) if b[0] == "l" else None)
        elif name in ("shuffle", "sample", "group_by", "chunk_while", "slice_when", "take_while", "drop_while", "filter_map", "min_max", "uniq", "delete_if", "keep_if"):
            if function is not None:
                self.goes_through(node, a, function, None, (), False)
            s.give_list("any order", list(s.lists[a[1]]), out, None, True)

    def sifted(self, a: Atom, pattern: int, no: bool, out: int) -> None:
        """grep(/^test_/), grep_v(/x/)"""
        s = self.s

        def test(item: int, i: int) -> int:
            got = s.slot()
            self.constants([item, pattern], lambda given: self.matched(given, no, got) if isinstance(given[1], tuple) and isinstance(given[0], str) else None)
            return got

        def loosely() -> None:
            s.give_list("some", list(s.lists[a[1]]), out, None, True)
        self.rows((s.slot(a),), lambda given, loose: loosely() if loose else self.kept(given[0], test, out, loosely))

    def of_all(self, node: Any, a: Atom, name: str, args: List[int], function: Optional[int], out: int) -> None:
        """inject(:+), reduce("") { |a, b| a + b }, sum(""), sum { }"""
        s = self.s
        if name == "sum":
            rows = s.slot(a) if function is None else s.slot()
            if function is not None:
                self.mapped_over(node, a, function, rows)
            s.wait(rows, lambda b: self.folded(b, s.slot(("f", "+")), args[:1] or [s.slot(("n", 0))], out) if b[0] == "l" else None)
            return
        if function is not None:
            self.folded(a, function, args[:1], out, False, False, node)
        elif args:
            def tell(k: Atom) -> None:
                if k[0] == "s" and k[1] in ("+", "concat", "<<"):
                    self.folded(a, s.slot(("f", "+")), args[:-1], out)
                elif k[0] == "s" and k[1]:
                    self.folded(a, self.as_function(args[-1], 2), args[:-1], out, False, False, node)
            s.wait(args[-1], tell)

    def crossed(self, a: Atom, out: int) -> None:
        """[[a, b], [c, d]].transpose"""
        def now(given: List[List[int]], loose: Union[bool, str]) -> None:
            if self.first(("crossed", out, tuple(given[0]))):
                self.s.together(given[0], lambda *atoms: self.s.give_list("crossed", [self.nest(out, list(row)) for row in zip(*(self.s.lists[b[1]] for b in atoms))], out, None, loose)
                                if all(b[0] == "l" for b in atoms) else None)
        self.rows((self.s.slot(a),), now)

    def put_in(self, node: Any, a: Atom, name: str, args: List[int], out: int) -> None:
        s = self.s
        if name in ("push", "append"):
            if node in self.again:
                s.stir(a, node)
            for one in args if a not in s.finals else ():
                s.add_item(a, one)
            s.learn(out, a)
        elif name in ("concat", "+"):
            s.together(args, lambda *atoms: self.rows([s.slot(b) for b in (a, *atoms)], lambda given, loose: s.give_list("more", [x for row in given for x in row], out, None, loose))
                       if all(b[0] == "l" for b in atoms) else None)
        else:
            at = args[:1] if name == "insert" else []
            values = args[len(at):]
            self.constants(at, lambda given: s.give_list(("into", str(given)), [*s.lists[a[1]][:given[0] if given else 0], *values, *s.lists[a[1]][given[0] if given else 0:]], out, a)
                           if not given or isinstance(given[0], int) and given[0] >= 0 else None)
        if name not in ("push", "append", "+") and node in self.again and node.kind == "Send" and node.object.kind in ("Identifier", "MemberExpression") and a not in s.finals:
            s.flow(out, self.slot_of(node.object))

    def of_text_(self, node: Any, a: Atom, name: str, args: List[int], function: Optional[int], out: int) -> None:
        s = self.s
        if function is not None and name in ("gsub", "sub") and args:
            self.by_block(node, s.slot(a), args[0], function, out, False, 0 if name == "gsub" else 1)
        elif name in ("each_char", "each_byte", "each_line") and function is not None:
            rows = s.slot()
            self.of_text_(node, a, {"each_char": "chars", "each_byte": "bytes", "each_line": "lines"}[name], [], None, rows)
            s.wait(rows, lambda b: self.goes_through(node, b, function, None, (), False) if b[0] == "l" else None)
            s.learn(out, a)
        elif name in ("slice", "[]") and len(args) == 2:
            self.cut(s.slot(a), list(args), ",", out)
        elif name in ("slice", "[]") and args:
            self.member(s.slot(a), args[0], None, out)
        elif name in ("concat", "prepend", "insert", "replace") and args:
            self.worked_out([s.slot(a)] + args, lambda given: jh_rubytext.method(given[0], name, given[1:]), out)
        elif a[1] is None:
            known = name in _RUBY_KNOWN
            s.learn(out, a if known and len(a) > 2 and a[2:] == ("", "") else ANY if known else NUMBER) if known or name in ("ord", "length", "size", "to_i", "hex") else None
        elif name[-1] == "?" and not self.deciding and not args:
            pass
        elif name not in _RUBY_TEXT:                                # (a method that a text does not have by itself)
            s.learn(out, ANY)
        else:
            self.worked_out([s.slot(a)] + args, lambda given: jh_rubytext.method(given[0], name, given[1:]), out)

    def of_number(self, node: Any, a: Atom, name: str, args: List[int], function: Optional[int], out: int) -> None:
        s = self.s
        if name in ("times", "upto", "downto", "step"):
            def row(given: List[Any]) -> None:
                if name in ("upto", "downto") and not (given and isinstance(given[0], int)) or not all(isinstance(g, int) for g in given[:2]):
                    return
                numbers = range(a[1]) if name == "times" else range(a[1], given[0] + 1) if name == "upto" else range(a[1], given[0] - 1, -1) if name == "downto" else \
                    range(a[1], given[0] + (1 if given[1] > 0 else -1), given[1]) if len(given) > 1 and given[1] else ()
                if len(numbers) <= LONGEST:
                    rows = s.list_of([self.number(i) for i in numbers], out)
                    s.learn(out, rows)
                    if function is not None:
                        self.goes_through(node, rows, function, None, (), False)
            if a[1] is not None:
                self.constants(args, lambda given: row(given) if all(isinstance(g, int) for g in given) else None)
        elif a[1] is None:
            s.learn(out, ANY if name in ("chr", "to_s") else NUMBER)
        elif name in ("chr", "to_s", "digits", "divmod", "[]", "gcd", "pow", "fdiv", "to_sym", "inspect"):
            self.worked_out([s.slot(a)] + args, lambda given: jh_rubytext.of_number(name, given), out)
        elif name in _RUBY_ENDS and not args:
            got = _RUBY_ENDS[name](a[1])
            self.say(int(got) if got is not None else None, out)


_RUBY_KNOWN = frozenset(("reverse", "sub", "gsub", "tr", "delete", "downcase", "upcase", "capitalize", "swapcase", "strip", "lstrip", "rstrip", "chomp", "chop", "succ", "next", "delete_prefix",
                         "delete_suffix", "squeeze", "center", "ljust", "rjust", "unpack1", "tr_s", "concat", "to_s", "encode", "crypt", "dump", "undump", "chr", "slice", "each_char", "chars", "split"))


_RUBY_TEXT = _RUBY_KNOWN | _RUBY_CODED | frozenset((
    "unpack", "sum", "hex", "oct", "ord", "to_i", "to_f", "to_r", "to_c", "length", "size", "bytesize", "bytes", "codepoints", "each_codepoint", "each_byte", "each_line", "lines",
    "grapheme_clusters", "each_grapheme_cluster", "scan", "partition", "rpartition", "match", "match?", "=~", "[]", "slice", "byteslice", "getbyte", "setbyte", "insert", "replace",
    "prepend", "append_as_bytes", "concat", "count", "index", "rindex", "byteindex", "start_with?", "end_with?", "include?", "empty?", "eql?", "casecmp?", "casecmp", "upto", "each_char",
    "unicode_normalize", "succ!", "next!", "delete!", "replace!", "clear", "intern", "to_sym", "inspect", "%", "*", "+", "tr!", "tr_s!", "encoding", "valid_encoding?", "ascii_only?",
    "bitwise_and", "bitwise_or", "bitwise_xor", "bitwise_not", "bitwise_and!", "bitwise_or!", "bitwise_xor!", "bitwise_not!", "append_as_bytes",
    "format", "unicode_normalize!", "scrub!", "squeeze!", "unpack1", "constantize", "camelize", "underscore", "classify", "titleize", "dasherize", "parameterize", "hash"))


def _ruby_list(name: str, items: List[Any], given: List[Any]) -> Any:
    try:
        if name in ("length", "size", "count"):
            return len(items) if not given else items.count(given[0])
        if name == "uniq":
            return list(dict.fromkeys(items))
        if name == "pack":
            return jh_rubytext.packed(given[0], items)
        if name == "*":
            return given[0].join(map(str, items)) if isinstance(given[0], str) else items * given[0] if 0 <= given[0] * len(items) <= LONGEST else [...]
        if name in ("include?", "index"):
            return int(given[0] in items) if name[-1] == "?" else items.index(given[0]) if given[0] in items else None
        if name in ("empty?", "any?"):
            return int(bool(items) == (name[0] == "a"))
        return next((x for x in items if x == given[0]), None) if name == "delete" else [...]
    except (ValueError, TypeError, IndexError, AttributeError, OverflowError, UnicodeError):
        return ...


_RUBY_ONCE = frozenset(("tap", "then", "yield_self", "instance_eval", "class_eval", "module_eval", "instance_exec", "class_exec", "module_exec", "lambda", "proc", "new"))
_RUBY_IN_PLACE = frozenset(("push", "append", "unshift", "prepend", "insert", "concat", "replace", "pop", "shift", "delete_at", "delete", "delete_if", "keep_if", "clear",
                            "fill", "slice!", "[cut]=", "setbyte", "reject!", "select!", "filter!"))       # they change the text or the list itself


def _with_part(said: str, given: List[Any]) -> Optional[str]:
    """said[1] = "v", said["x"] = "v" """
    key, more = given
    if isinstance(key, str):
        return said.replace(key, more, 1)
    begin = key if key >= 0 else len(said) + key
    return said[:begin] + more + said[begin + 1:] if 0 <= begin <= len(said) else None


def _other_part(said: str, given: List[Any], how: str) -> Optional[str]:
    """said[0, 2] = "ev", said[1..] = "val" """
    part = _cut(len(said), *given[:2], how) if isinstance(given[2], str) and all(one is None or isinstance(one, int) for one in given[:2]) else None
    return said[:part.start] + given[2] + said[part.stop:] if part is not None else None


def _other_items(items: List[Any], ends: List[Any], how: str, by: List[Any]) -> List[Any]:
    """items[0, 2] = "a", items[1..] = ["a", "b"]"""
    part = _cut(len(items), ends[0], ends[1], how) or slice(len(items), None)
    return [*items[:part.start], *by, *(items[part.stop:] if part.stop is not None else [])]


def _without_part(said: str, given: List[Any]) -> Optional[str]:
    """said.slice!(1, 2), said.slice!("x")"""
    if isinstance(given[0], str):
        return said.replace(given[0], "", 1)
    begin = given[0] if given[0] >= 0 else len(said) + given[0]
    return said[:begin] + said[begin + (given[1] if len(given) > 1 else 1):] if 0 <= begin <= len(said) else None


def _without_these(held: Any, given: List[Any], nothing: List[bool], how: str) -> Any:
    """What is left of a text or of the items without held.slice!(1..3). nothing: this end is not given"""
    rest = iter(given)
    begin, end = [None if none else next(rest) for none in nothing]
    these = _cut(len(held), begin, end, how)
    return held if these is None else held[:these.start] + ([] if isinstance(held, list) else "") if these.stop is None else held[:these.start] + held[these.stop:]


def _in_units(text: str, lang: str) -> Found:
    if lang != "php":
        return _found(lambda: _Ruby(text, lang))
    page = "<?" in text
    if not page and "$" not in text:
        return Found([], [], True)
    found = _found(lambda: _Php(text, lang, page))
    if page and SHORT_RE.search(text):                              # what is that to a PHP for which <? begins no code?
        found = together(found, _found(lambda: _Php(text, lang, page, False)))
    return found


def in_words(text: str, lang: str, odd: Sequence[bytes] = (), bytewise: bool = False) -> Found:
    """What a PHP or a Ruby file hides. `odd`, `bytewise`: see jh_texts.Units"""
    units = Units(text, lang, odd, bytewise)
    found = _in_units(units.text, lang)
    return Found([(units.back(a), units.back(b), name, handed) for a, b, name, handed in found.calls],
                 [(units.back(a), units.back(b), said) for a, b, said in found.texts], found.whole, found.brief, found.strange,
                 frozenset((units.back(a), units.back(b)) for a, b in found.passing))
