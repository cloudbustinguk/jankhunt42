"""Lossless C# scanner, syntax tree and name analysis with optional library facts.

Offsets are half-open Python string indices. Lines and columns are one based.
No code in a source string is executed.
"""
import argparse
import json
import re
import sys
import unicodedata
from collections import Counter, namedtuple
from copy import copy


class Token:
    """One lexical token or trivia piece. Text always retains the source spelling."""

    __slots__ = 'kind', 'start', 'end', 'line', 'col', 'text', 'contextual'

    def __init__(self, kind, start, end, line, col, text, contextual=None):
        self.kind = kind
        self.start = start
        self.end = end
        self.line = line
        self.col = col
        self.text = text
        self.contextual = contextual

    @property
    def value(self):
        return _decode(self.text)


class Node:
    """A syntax node. child(role) selects one child, named_children groups repeated roles.

    The identifier token is distinct from an expression child. After scope analysis,
    simple names also carry a binding and the type at this use site, when known.
    """

    __slots__ = ('kind', 'start', 'end', 'line', 'col', 'end_line', 'children',
                 'role', 'identifier', 'binding', 'candidate', 'error', 'trivia', 'source', 'resolved_type',
                 '_expression_type')

    def __init__(self, kind, first, last, kids=(), identifier=None, role=''):
        self.kind = kind
        self.start = first.start
        self.end = last.end
        self.line = first.line
        self.col = first.col
        self.end_line = last.end_line if type(last) is Node else last.line
        if type(last) is Token and ('\n' in last.text or '\r' in last.text or not last.text.isascii()):
            self.end_line += sum(1 for _ in _BREAK.finditer(last.text))
        self.children = kids
        self.role = role or kind
        self.identifier = identifier
        self.binding = self.candidate = self.error = self.source = self.resolved_type = None
        self._expression_type = None
        self.trivia = ()

    def text(self, source):
        return source[self.start:self.end]

    def child(self, role, default=None):
        return next((n for n in self.children if n.role == role), default)

    @property
    def named_children(self):
        result = {}
        for n in self.children:
            result.setdefault(n.role, []).append(n)
        return result

    def named(self, role):
        self.role = role
        return self

    @property
    def name(self):
        return self.identifier.value if self.identifier else None


class _Unit(Node):
    __slots__ = 'choice', 'uncovered', 'static_starts', 'partial_starts', 'const_starts'

    def __init__(self, first, last, items, choice):
        super().__init__('CompilationUnit',first,last,items)
        self.choice = choice
        self.uncovered = []
        self.static_starts = set()
        self.partial_starts = set()
        self.const_starts = set()


class _Unknown(Node):
    __slots__ = 'begin', 'stop', 'reason', 'async_context'

    def __init__(self, parser, begin, depth):
        self.begin, self.stop = begin, parser.i
        super().__init__('Unknown',parser.ts[begin],parser.ts[self.stop-1],[])
        self.reason = 'depth' if depth else 'unknown'
        self.async_context = parser.async_context


def children(node):
    return node.children


def walk(node):
    """Preorder including structured trivia, which can precede the root span."""
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))
        stack.extend(reversed(cur.trivia))


def _decode(word):
    word = word.lstrip('@')
    if '\\' in word:
        word = re.sub(r'\\(?:u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})',
                      lambda m: chr(min(int(m[0][2:], 16), 0x10ffff)), word)
    if not word.isascii():
        word = ''.join(c for c in word if unicodedata.category(c) != 'Cf')
    return word


_BUILTIN = set('bool byte sbyte short ushort int uint long ulong char float double decimal string object void'.split())
_RESERVED = _BUILTIN.union("""
abstract as base break case catch checked class const continue default delegate do else
enum event explicit extern false finally fixed for foreach goto if implicit in interface
internal is lock namespace new null operator out override params private protected public
readonly ref return sealed sizeof stackalloc static struct switch this throw true try typeof
unchecked unsafe using virtual volatile while __arglist __makeref __reftype __refvalue
""".split())
_CONTEXT = set("""
add alias and ascending assembly async await by descending equals field file from get global
group init into join let managed method module nameof not on or orderby param partial
property record remove required scoped select set type typevar unmanaged var when where
with yield _
""".split())
_CASING = {
    'sbyte':'SByte', 'ushort':'UShort', 'uint':'UInt', 'ulong':'ULong',
    'foreach':'ForEach', 'readonly':'ReadOnly', 'sizeof':'SizeOf', 'typeof':'TypeOf',
    'stackalloc':'StackAlloc', 'nameof':'NameOf', 'orderby':'OrderBy', 'typevar':'TypeVar',
    '__arglist':'ArgList', '__makeref':'MakeRef', '__reftype':'RefType', '__refvalue':'RefValue',
    'endif':'EndIf', 'endregion':'EndRegion'
}
_KW = {w: _CASING.get(w, w.capitalize())+'Keyword' for w in _RESERVED | _CONTEXT}
_KW['_'] = 'UnderscoreToken'
_PUNCT = dict(zip('(){}[]<>.,:;?~!=+-*/%&|^',
                  'OpenParen CloseParen OpenBrace CloseBrace OpenBracket CloseBracket LessThan GreaterThan Dot Comma Colon Semicolon Question Tilde Exclamation Equals Plus Minus Asterisk Slash Percent Ampersand Bar Caret'.split()))
_MULTI = '>>>= >>> <<= >>= ??= ++ -- -> && || ?? .. :: => == != >= <= << >> += -= *= /= %= &= |= ^='.split()
_OPS = {op: ''.join(_PUNCT[c] for c in op)+'Token' for op in list(_PUNCT)+_MULTI}
_EOL = r'\r\n|[\n\r\x85\u2028\u2029]'
_BREAK = re.compile(_EOL)
_SPACE = r'[^\S\r\n\x85\u2028\u2029]'
_NAME = r'@?(?:[^\W\d]|\\u[\da-fA-F]{4}|\\U[\da-fA-F]{8})(?:[\w\u0300-\u036f\u200c-\u200f]|\\u[\da-fA-F]{4}|\\U[\da-fA-F]{8})*'
_ID_CONT = re.compile(r'(?:\w|\\u[\da-fA-F]{4}|\\U[\da-fA-F]{8})*')
_NUM = (r'(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|(?:[0-9][0-9_]*(?:\.[0-9][0-9_]*)?|\.[0-9][0-9_]*)(?:[eE][+-]?[0-9][0-9_]*)?)'
        r'(?:[uU][lL]?|[lL][uU]?|[fFdDmM])?')
_SCAN = re.compile(
    r'(?P<WhitespaceTrivia>'+_SPACE+r'+)|(?P<EndOfLineTrivia>'+_EOL+r')'
    r'|(?P<SingleLineCommentTrivia>//[^\r\n\x85\u2028\u2029]*)|(?P<block>/\*)'
    r'|(?P<NumericLiteralToken>'+_NUM+r')|(?P<IdentifierToken>'+_NAME+r')'
    r'|(?P<quote>\$+@?"|@\$?"|["\'])|(?P<pp>#)|(?P<dollars>\$+)'
    r'|(?P<punct>'+'|'.join(map(re.escape, _MULTI))+r'|.)', re.S)
_QUOTE_RUN = re.compile(r'"+')
_LEFT_RUN = re.compile(r'\{+')
_STRING_EVENT = re.compile(r'["\\\r\n\x85\u2028\u2029]')
_CHAR_EVENT = re.compile(r"['\\\r\n\x85\u2028\u2029]")
_INTERP_EVENT = re.compile(r'["{\\\r\n\x85\u2028\u2029]')
_RAW_EVENT = re.compile(r'["{]')
_DIRECTIVE = re.compile(r'#\s*(\w+)')
_NEXT_DIRECTIVE = re.compile(r'(?:\A|(?<=[\r\n\x85\u2028\u2029]))'+_SPACE+r'*#')
_PP_TOKEN = re.compile(_NAME+r'|[0-9]+|&&|\|\||==|!=|[!()]')
_PP_OP = {'||':(1, 'LogicalOr'), '&&':(2, 'LogicalAnd'), '==':(3, 'Equals'),
          '!=':(3, 'NotEquals'), '!':(4, 'LogicalNot'), '(':(0, '')}
_DEPTH = 64


def _condition(ts, symbols):
    """Shunting yard, so even a deeply nested #if needs no recursive calls."""
    stack, values = [], []

    def reduce_once():
        op = stack.pop()
        if not values or op.text == '(':
            return
        if values[-1][0].start < op.end:
            return
        n, v = values.pop()
        kind = _PP_OP[op.text][1]+'Expression'
        if op.text == '!':
            values.append((Node(kind, op, n, (n,)), not v))
        elif values and values[-1][0].end <= op.start:
            left, u = values.pop()
            val = (u and v if op.text == '&&' else u or v if op.text == '||'
                   else u == v if op.text == '==' else u != v)
            values.append((Node(kind, left, n, (left, n)), val))

    for t in ts:
        w = t.text
        if w == ')':
            while stack and stack[-1].text != '(':
                reduce_once()
            if stack:
                begin = stack.pop()
                if values and values[-1][0].start > begin.start:
                    n, v = values.pop()
                    values.append((Node('ParenthesizedExpression', begin, t, (n,)), v))
        elif w in _PP_OP:
            if w not in ('(', '!'):
                while stack and _PP_OP[stack[-1].text][0] >= _PP_OP[w][0]:
                    reduce_once()
            stack.append(t)
        else:
            if w in ('true', 'false'):
                n, v = Node(w.capitalize()+'LiteralExpression', t, t), w == 'true'
            else:
                n, v = Node('IdentifierName', t, t, identifier=t), t.value in symbols
            values.append((n, v))
    while stack:
        reduce_once()
    return values[-1] if values else (None, False)


class _Scanner:
    def __init__(self, text, defines, lossless, choice=None):
        self.s = text
        self.all = [] if lossless else None
        self.code = []
        self.directives = []
        self.symbols = set(defines)
        self.depth_stop = None
        self.active = True
        self.groups = []
        self.choice = {}
        self.forced = {int(k):v for k,v in choice.items()} if choice else {}
        self.line = 1
        self.base = 0
        self.i = 0

    def emit(self, kind, end, ctx=None, trivia=False):
        start = self.i
        s = self.s
        part = s[start:end]
        self.i = end
        if not trivia or self.all is not None:
            t = Token(kind, start, end, self.line, start-self.base+1, part, ctx)
            if not trivia:
                self.code.append(t)
            if self.all is not None:
                self.all.append(t)
        if kind == 'EndOfLineTrivia':
            self.line += 1
            self.base = end
        elif len(part) > 1 and ('\n' in part or '\r' in part or not part.isascii()):
            for m in _BREAK.finditer(s, start, end):
                self.line += 1
                self.base = m.end()

    def branch(self, start, first, condition):
        # Offsets stay stable even if a previous group has a different shape.
        # A reached group with no matching branch has the explicit choice -1.
        if first:
            group, index, parent = start, 0, self.active
            if parent:
                self.choice[group] = -1
        elif self.groups:
            group, index, parent = self.groups.pop()
            index += 1
        else:
            return
        self.groups.append((group,index,parent))
        if group in self.forced:
            condition = self.forced[group]==index
        self.active = parent and self.choice[group]<0 and condition
        if self.active:
            self.choice[group] = index

    def directive(self):
        s, i = self.s, self.i
        nl = _BREAK.search(s, i)
        end = nl.start() if nl else len(s)
        head = _DIRECTIVE.match(s, i, end)
        name = head[1] if head else ''
        tag = _CASING.get(name, name.capitalize())
        kids = []
        first = Token('', i, end, self.line, i-self.base+1, '')
        pos = head.end() if head else end
        stop = s.find('//', pos, end)
        if stop < 0:
            stop = end
        if name in ('if', 'elif', 'define', 'undef', 'pragma', 'line'):
            ts = [Token('', m.start(), m.end(), self.line, m.start()-self.base+1, m[0])
                  for m in _PP_TOKEN.finditer(s, pos, stop)]
            if name in ('if', 'elif'):
                node, cond = _condition(ts, self.symbols)
                if node:
                    kids.append(node)
                self.branch(i,name=='if',cond)
            elif name == 'pragma':
                tag += 'Checksum' if ts and ts[0].text == 'checksum' else 'Warning'
                if tag == 'PragmaWarning':
                    for t in ts[2:]:
                        if t.text.isdigit():
                            kids.append(Node('NumericLiteralExpression', t, t))
                        else:
                            kids.append(Node('IdentifierName', t, t, identifier=t))
            elif name == 'line':
                if ts and ts[0].text == '(':
                    tag = 'LineSpan'
                    for a,b in ((0,3),(4,7)):
                        if len(ts) > b:
                            kids.append(Node('LineDirectivePosition', ts[a], ts[b]))
            elif ts and self.active:
                if name == 'define':
                    self.symbols.add(ts[0].value)
                else:
                    self.symbols.discard(ts[0].value)
        elif name == 'else' and self.groups:
            self.branch(i,False,True)
        elif name == 'endif' and self.groups:
            self.active = self.groups.pop()[2]
        kind = tag+'DirectiveTrivia'
        self.directives.append(Node(kind, first, first, kids))
        self.emit(kind, nl.end() if nl else end, trivia=True)

    def string(self, prefix, depth):
        s, i = self.s, self.i
        end = len(s)
        q = prefix[-1]
        p = i+len(prefix)
        verbatim = '@' in prefix
        dollars = prefix.count('$')
        raw = q == '"' and not verbatim and s.startswith('""', p)
        multi = False
        tag = ''
        if raw:
            p = _QUOTE_RUN.match(s, p).end()
            q = s[i+dollars:p]
            opening = re.compile(_SPACE+'*(?:'+_EOL+')').match(s, p)
            multi = opening is not None
            if multi:
                p = opening.end()
            tag = ('Multi' if multi else 'Single')+'LineRaw'
        if dollars:
            if depth >= _DEPTH:
                self.depth_stop = self.i
                self.emit('BadToken', end)
                return
            self.emit('Interpolated'+('Verbatim' if verbatim else tag)+'StringStartToken', p)
            event = _RAW_EVENT if raw or verbatim else _INTERP_EVENT
            while p < end:
                m = event.search(s, p)
                if not m:
                    p = end
                    break
                p = m.start()
                c = s[p]
                if c == '\\':
                    p += 2
                elif c == '{':
                    last = _LEFT_RUN.match(s, p).end()
                    if not raw and (last-p) % 2 == 0 or last-p < dollars:
                        p = last
                        continue
                    if last-dollars > self.i:
                        self.emit('InterpolatedStringTextToken', last-dollars)
                    self.emit('OpenBraceToken', last)
                    self.scan(dollars, depth+1)
                    p = self.i
                elif c == '"':
                    if raw:
                        last = _QUOTE_RUN.match(s, p).end()
                        if last-p < len(q):
                            p = last
                            continue
                    if verbatim and s.startswith('""', p):
                        p += 2
                        continue
                    close = p
                    if multi:
                        while close > self.i and s[close-1] in ' \t':
                            close -= 1
                        if close > self.i and s[close-1] in '\r\n\x85\u2028\u2029':
                            close -= 1
                            if close > self.i and s[close-1:close+1] == '\r\n':
                                close -= 1
                    if close > self.i:
                        self.emit('InterpolatedStringTextToken', close)
                    self.emit('InterpolatedRawStringEndToken' if raw else 'InterpolatedStringEndToken', p+len(q))
                    return
                else:
                    break
            if p > self.i:
                self.emit('InterpolatedStringTextToken', min(p, end))
            return
        if raw:
            close = s.find(q, p)
            p = end if close < 0 else close+len(q)
        else:
            event = _CHAR_EVENT if q == "'" else _STRING_EVENT
            while p < end:
                if verbatim:
                    p = s.find('"', p)
                    if p < 0:
                        p = end
                        break
                    if s.startswith('""', p):
                        p += 2
                        continue
                    p += 1
                    break
                m = event.search(s, p)
                if not m:
                    p = end
                    break
                p = m.start()
                if s[p] != '\\':
                    p += int(s[p] == q)
                    break
                p = min(p+2, end)
        if q == "'":
            self.emit('CharacterLiteralToken', p)
        else:
            if s[p:p+2].lower() == 'u8':
                p += 2
                tag = 'Utf8'+tag
            self.emit(tag+'StringLiteralToken', p)

    def scan(self, hole=0, depth=0):
        s, size = self.s, len(self.s)
        level = 0
        while self.i < size:
            i = self.i
            if not self.active:
                nxt = _NEXT_DIRECTIVE.search(s, i)
                stop = nxt.start() if nxt else size
                if stop > i:
                    self.emit('DisabledTextTrivia', stop, trivia=True)
                if not nxt:
                    break
                if self.i < nxt.end()-1:
                    self.emit('WhitespaceTrivia', nxt.end()-1, trivia=True)
                self.directive()
                continue
            m = _SCAN.match(s, i)
            kind, end = m.lastgroup, m.end()
            if kind == 'punct':
                op = m[0]
                if hole:
                    if op == '}' and not level:
                        self.emit('CloseBraceToken', i+hole if s.startswith('}'*hole, i) else end)
                        return
                    if op == ':' and not level:
                        self.emit('ColonToken', end)
                        close = s.find('}'*hole, end)
                        stop = size if close < 0 else close
                        self.emit('InterpolatedStringTextToken', stop)
                        if close >= 0:
                            self.emit('CloseBraceToken', close+hole)
                        return
                    if op in ('(', '[', '{'):
                        level += 1
                    elif level and op in (')', ']', '}'):
                        level -= 1
                self.emit(_OPS.get(op, 'BadToken'), end)
            elif kind == 'IdentifierToken':
                # Python's word class omits many C# combining, connector and
                # formatting characters. Consume these only on the Unicode path.
                while end<size and not s[end].isascii() and unicodedata.category(s[end]) in ('Mn','Mc','Cf','Pc'):
                    end += 1
                    more = _ID_CONT.match(s,end)
                    end = more.end()
                w = s[i:end]
                if w in _RESERVED:
                    self.emit(_KW[w], end)
                else:
                    val = w if w.isascii() and w[0]!='@' and '\\' not in w else _decode(w)
                    self.emit(kind, end, _KW.get(val) if val in _CONTEXT else None)
            elif kind == 'quote':
                self.string(m[0], depth)
            elif kind == 'dollars':
                # An unterminated dollar prefix must be consumed as a run.
                self.emit('BadToken', end)
            elif kind == 'block':
                stop = s.find('*/', end)
                self.emit('MultiLineCommentTrivia', size if stop == -1 else stop+2, trivia=True)
            elif kind == 'pp' and not hole and (i==self.base or
                    (not self.code or self.code[-1].end<=self.base) and s[self.base:i].isspace()):
                self.directive()
            elif kind == 'NumericLiteralToken':
                self.emit(kind, end)
            else:
                self.emit('BadToken' if kind == 'pp' else kind, end, trivia=kind!='pp')
        if not hole:
            self.emit('EndOfFileToken', size)
        return self


def _keyword(t):
    if t.contextual:
        t.kind, t.contextual = t.contextual, None


def tokens(text, defines=(), choice=None):
    """Use the syntax decisions for contextual keywords, shifts and omissions."""
    try:
        scan = _Scanner(text, defines, True, choice).scan()
        parser = _Parser(scan)
        tree = parser.unit()
        if not parser.omitted and not parser.shifts:
            return scan.all
        # Type lookahead is speculative. Only committed syntax can introduce
        # a missing size or consume part of a right shift as an angle bracket.
        omitted, closers = {}, set()
        for n in walk(tree):
            if n.kind in ('OmittedArraySizeExpression','OmittedTypeArgument'):
                omitted[n.start] = parser.omitted[n.start]
            elif n.kind in ('TypeArgumentList','TypeParameterList','FunctionPointerParameterList'):
                closers.add(n.end-1)
        split = {t.start:parts for t,parts in parser.shifts.values() if t.start in closers}
        result = []
        for t in scan.all:
            if t.start in omitted:
                result.append(omitted[t.start])
            if t.start in split:
                result.extend(split[t.start])
            else:
                result.append(t)
        return result
    except Exception:
        return [Token('BadToken',0,len(text),1,1,text),Token('EndOfFileToken',len(text),len(text),1,len(text)+1,'')]


class _Syntax(Exception):
    """Abort one production and resume in the enclosing list."""


def _bounded(fn):
    def limited(self, *args):
        if self.depth >= _DEPTH:
            self.depth_events += 1
            raise _Syntax()
        self.depth += 1
        try:
            return fn(self, *args)
        finally:
            self.depth -= 1
    return limited


_PAIRS = {'(':')', '[':']', '{':'}'}
_TYPE_DECLS = {'class', 'interface', 'struct', 'record', 'enum', 'delegate'}
_MODS = set('public private protected internal abstract sealed new virtual static readonly unsafe override extern partial async required volatile const file'.split())
_PARAM_MODS = set('params this in out ref readonly scoped'.split())
_QUERY = set('from let where join orderby select group'.split())
_ASSIGN = {'=':'Simple', '+=':'Add', '-=':'Subtract', '*=':'Multiply', '/=':'Divide',
           '%=':'Modulo', '&=':'And', '|=':'Or', '^=':'ExclusiveOr', '<<=':'LeftShift',
           '>>=':'RightShift', '>>>=':'UnsignedRightShift', '??=':'Coalesce'}
_BIN = {
    '??':(3,'Coalesce'), '||':(4,'LogicalOr'), '&&':(5,'LogicalAnd'),
    '|':(6,'BitwiseOr'), '^':(7,'ExclusiveOr'), '&':(8,'BitwiseAnd'),
    '==':(9,'Equals'), '!=':(9,'NotEquals'), '<':(10,'LessThan'), '>':(10,'GreaterThan'),
    '<=':(10,'LessThanOrEqual'), '>=':(10,'GreaterThanOrEqual'), 'is':(10,'Is'), 'as':(10,'As'),
    '<<':(11,'LeftShift'), '>>':(11,'RightShift'), '>>>':(11,'UnsignedRightShift'),
    '+':(12,'Add'), '-':(12,'Subtract'), '*':(13,'Multiply'), '/':(13,'Divide'),
    '%':(13,'Modulo'), 'switch':(14,'Switch'), 'with':(14,'With'), '..':(15,'Range'),
}
_BIN.update({x:(1,k+'Assignment') for x,k in _ASSIGN.items()})
_PREFIX = {'+':'UnaryPlus', '-':'UnaryMinus', '!':'LogicalNot', '~':'BitwiseNot',
           '++':'PreIncrement', '--':'PreDecrement', '*':'PointerIndirection', '&':'AddressOf',
           '^':'Index', 'ref':'Ref', 'throw':'Throw', 'await':'Await'}
_POSTFIX = {'++':'PostIncrementExpression', '--':'PostDecrementExpression',
            '!':'SuppressNullableWarningExpression'}
_AFTER_GENERIC = set('( ) ] } : ; , . ? == != | ^ & && || ?? < > <= >= is as => ['.split()) | {''}
_LITERAL = {'true':'TrueLiteralExpression','false':'FalseLiteralExpression',
            'null':'NullLiteralExpression', 'this':'ThisExpression','base':'BaseExpression',
            '__arglist':'ArgListExpression'}
_SIMPLE = ('IdentifierName', 'GenericName')


class _Parser:
    """Recursive descent for declarations and statements, precedence climbing for expressions.

    Bracket mates make lambda lookahead and recovery independent of the group size.
    Type probes share failed positions. Shift tokens are provisionally split
    here and committed by tokens() after syntactic disambiguation.
    """

    def __init__(self, scan):
        self.scan = scan
        self.ts = ts = []
        self.mates = {}
        self.shifts = {}
        self.omitted = {}
        self.failed = set()
        self.depth = self.i = 0
        self.depth_events = 0
        self.had_errors = False
        self.static_starts = set()
        self.partial_starts = set()
        self.const_starts = set()
        self.async_context = True
        self.no_lambda = False
        stack = []
        self.final_gt = -1
        for t in scan.code:
            w = t.text
            j = len(ts)
            if t.kind=='InterpolatedStringTextToken':
                # Literal text cannot open a group or form an operator.
                ts.append(t)
                continue
            if w in _PAIRS:
                stack.append((w, j))
            elif w in (')',']','}') and stack and _PAIRS[stack[-1][0]] == w:
                self.mates[stack.pop()[1]] = j
            elif w == '>':
                self.final_gt = j
            elif w in ('>>','>>>'):
                pieces = [Token('GreaterThanToken', t.start+l, t.start+l+1, t.line,
                                t.col+l, '>') for l in range(len(w))]
                self.shifts[j] = (t, pieces)
                ts.extend(pieces)
                self.final_gt = len(ts)-1
                continue
            ts.append(t)
        ts.extend([ts[-1]]*5)
        self.words = [t.text if t.kind not in ('OpenBraceToken', 'CloseBraceToken') else t.text[0]
                      for t in ts]

    def w(self, offset=0):
        return self.words[self.i+offset]

    def take(self, expected=None):
        t = self.ts[self.i]
        if not t.text or expected is not None and self.words[self.i] != expected:
            raise _Syntax()
        self.i += 1
        return t

    def eat(self, w):
        if self.words[self.i] == w:
            self.i += 1
            return True
        return False

    def kw(self, w):
        if self.eat(w):
            _keyword(self.ts[self.i-1])
            return True
        return False

    def is_id(self, offset=0):
        t = self.ts[self.i+offset]
        # A previous type probe may already have classified global:: etc.
        return t.kind=='IdentifierToken' or t.text in _CONTEXT

    def ident(self):
        if not self.is_id():
            raise _Syntax()
        return self.take()

    def finish(self, kind, start, kids=(), ident=None, role=''):
        if start >= self.i:
            raise _Syntax()
        return Node(kind, self.ts[start], self.ts[self.i-1], kids, ident, role)

    def leaf(self, kind, name=False):
        t = self.take()
        return Node(kind, t, t, identifier=t if name else None)

    def omit(self, kind):
        t = self.ts[self.i]
        x = Token(kind+'Token', t.start, t.start, t.line, t.col, '')
        self.omitted[t.start] = x
        return Node(kind, x, x)

    def close_angle(self):
        self.take('>')

    def recover(self, start, depth):
        """Skip balanced groups and stop at a boundary in the containing list."""
        self.i = start
        while self.w():
            w = self.w()
            if w == '}' and self.i > start:
                break
            if self.i in self.mates:
                self.i = self.mates[self.i]+1
                if w == '{':
                    self.eat(';')
                    break
            else:
                self.i += 1
                if w in (';', '}'):
                    break
        self.had_errors = True
        if self.scan.depth_stop is not None and self.ts[start].start<=self.scan.depth_stop<self.ts[self.i-1].end:
            depth = True
        return _Unknown(self,start,depth)

    def lambda_at(self, i):
        w = self.words[i]
        return (w=='delegate' and self.words[i+1] in ('(', '{') or
                w=='(' and i in self.mates and self.words[self.mates[i]+1]=='=>' or
                self.words[i+1]=='=>' and self.ts[i].kind=='IdentifierToken')

    def salvage(self, unknown):
        """Find independent bodies without recursively recovering an Unknown.

        The enclosing list has already picked a boundary. Commit only whole
        children within it, and visit any new recovery nodes on the work stack.
        """
        i, stop = unknown.begin, unknown.stop
        words = self.words
        while i<stop:
            w = words[i]
            if w not in ('{','delegate','=>','(','async','static') and words[i+1]!='=>':
                i += 1
                continue
            self.i = i
            self.async_context, self.no_lambda = unknown.async_context, False
            try:
                if w=='{' and self.mates.get(i,stop)<stop:
                    body = self.block()
                elif w in ('async','static') and self.starts_lambda():
                    body = self.lambda_expr()
                elif w=='=>' and words[i+1]!='{' and not self.lambda_at(i+1):
                    self.i += 1
                    body = self.finish('ArrowExpressionClause',i,(self.expr().named('expression'),),role='body')
                elif self.lambda_at(i):
                    if w not in ('(','delegate') and (w in ('get','set','init','add','remove') or
                            i>unknown.begin and (words[i-1] in _BUILTIN or
                            self.ts[i-1].kind=='IdentifierToken' and words[i-1] not in ('async','static'))):
                        i += 1
                        continue
                    # A member signature ending in name(parameters) => has
                    # an arrow body. The parameters are not a second lambda.
                    if (w=='(' and i>unknown.begin and self.ts[i-1].kind=='IdentifierToken'
                            and words[i-1] not in ('async','static')):
                        i += 1
                        continue
                    # Skip down a deep chain without trying the same doomed
                    # expression at each parameter.
                    if unknown.reason=='depth' and w!='delegate':
                        rhs = self.mates.get(i,i)+2
                        if self.lambda_at(rhs):
                            i = rhs
                            continue
                    body = self.lambda_expr()
                else:
                    i += 1
                    continue
            except _Syntax:
                i += 1
                continue
            if self.i>stop:
                i += 1
                continue
            unknown.children.append(body)
            i = self.i

    def sequence(self, mode, until='}'):
        result = []
        while self.w() and self.w()!=until:
            start = self.i
            old = self.async_context, self.no_lambda
            before = self.depth_events
            try:
                n = self.stmt() if mode == 'block' else self.member(mode)
            except _Syntax:
                self.async_context, self.no_lambda = old
                n = self.recover(start,self.depth_events!=before)
            self.async_context, self.no_lambda = old
            result.append(n)
        return result

    def unit(self):
        items = self.sequence('top', '')
        root = _Unit(self.ts[0],self.ts[self.i],items,self.scan.choice)
        root.source = self.scan.s
        root.trivia = self.scan.directives
        root.static_starts = self.static_starts
        root.partial_starts = self.partial_starts
        root.const_starts = self.const_starts
        if self.had_errors:
            # walk() pushes children after yielding their parent. Even a
            # deeply nested series of recovered blocks uses no Python recursion.
            for node in walk(root):
                if node.kind=='Unknown':
                    self.salvage(node)
            self.i = len(self.ts)-6
        return root

    def generic(self, expr):
        start = self.i
        key = (start,expr)
        if self.final_gt <= start or key in self.failed:
            return None
        self.i += 1
        args = []
        try:
            while True:
                if self.w() in (',','>'):
                    args.append(self.omit('OmittedTypeArgument'))
                else:
                    args.append(self.typ())
                if not self.eat(','):
                    break
            self.close_angle()
            if expr and (self.i-1 in self.shifts or self.w() not in _AFTER_GENERIC) and all(
                    a.kind in _SIMPLE or a.kind in ('QualifiedName','AliasQualifiedName') for a in args):
                raise _Syntax()
            return self.finish('TypeArgumentList', start, args, role='type_arguments')
        except _Syntax:
            self.failed.add(key)
            self.i = start
            return None

    def simple(self, expr=False):
        start = self.i
        t = self.ident()
        if self.w() == '<':
            args = self.generic(expr)
            if args:
                return self.finish('GenericName', start, (args,), t)
        return Node('IdentifierName', t, t, identifier=t)

    def qualified(self, explicit=False):
        start = self.i
        left = self.simple()
        if self.eat('::'):
            if left.identifier.text == 'global':
                _keyword(left.identifier)
            right = self.simple()
            left = self.finish('AliasQualifiedName', start, (left.named('alias'), right.named('name')))
        while self.w()=='.':
            if explicit and (not self.is_id(1) or self.w(2) not in ('.','<')):
                break
            j = self.i
            self.i += 1
            right = self.simple()
            if explicit and self.w()!='.':
                self.i = j
                break
            left = self.finish('QualifiedName', start, (left.named('left'), right.named('right')))
        return left

    def can_type(self):
        return self.is_id() or self.w() in _BUILTIN or self.w() in ('(', 'delegate','ref')

    def try_type(self, mode='normal'):
        start = self.i
        key = (start, mode)
        if key not in self.failed:
            try:
                return self.typ(mode)
            except _Syntax:
                self.i = start
                self.failed.add(key)
        return None

    @_bounded
    def typ(self, mode='normal'):
        start = self.i
        w = self.w()
        if w in _BUILTIN:
            n = self.leaf('PredefinedType')
        elif w == 'ref' or (w == 'scoped' and self.w(1) not in (';', '=', ',', ')', '>', '.', '[')
                            and (self.w(1) in _BUILTIN or self.w(1)=='ref' or self.w(2) not in (';', '=', ',', ')'))):
            self.kw(w)
            self.eat('readonly')
            n = self.finish(w.capitalize()+'Type', start, (self.typ(mode),))
        elif self.eat('('):
            elts = []
            while True:
                j = self.i
                child = self.typ()
                name = self.take() if self.is_id() else None
                elts.append(self.finish('TupleElement', j, (child,), name))
                if not self.eat(','):
                    break
            if len(elts)<2:
                raise _Syntax()
            self.take(')')
            n = self.finish('TupleType', start, elts)
        elif w == 'delegate':
            n = self.function_pointer()
        else:
            n = self.qualified()
        while True:
            if self.w()=='?':
                if mode in ('pattern','as') and self.w(1) not in ('?',')',']','[',',',';','&&','||','=>',':','>','==','!=','??',''):
                    return n.named('type')
                self.i += 1
                n = self.finish('NullableType', start, (n,))
            elif mode not in ('pattern','as') and self.eat('*'):
                n = self.finish('PointerType', start, (n,))
            elif self.w()=='[' and (mode=='new' or self.w(1) in (']',',')):
                ranks = [n.named('element_type')]
                while self.w()=='[' and (mode=='new' or self.w(1) in (']',',')):
                    j = self.i
                    self.i += 1
                    sizes = []
                    while True:
                        if self.w() in (',',']'):
                            sizes.append(self.omit('OmittedArraySizeExpression'))
                        else:
                            sizes.append(self.expr())
                        if not self.eat(','):
                            break
                    self.take(']')
                    ranks.append(self.finish('ArrayRankSpecifier', j, sizes))
                n = self.finish('ArrayType', start, ranks)
            else:
                return n.named('type')

    def function_pointer(self):
        start = self.i
        self.take('delegate')
        self.take('*')
        kids = []
        j = self.i
        if self.kw('managed') or self.kw('unmanaged'):
            conv = []
            p = self.i
            if self.eat('['):
                types = []
                while True:
                    types.append(self.leaf('FunctionPointerUnmanagedCallingConvention'))
                    if not self.eat(','):
                        break
                self.take(']')
                conv.append(self.finish('FunctionPointerUnmanagedCallingConventionList',p,types))
            kids.append(self.finish('FunctionPointerCallingConvention',j,conv))
        j = self.i
        self.take('<')
        params = []
        while True:
            p = self.i
            while self.w() in _PARAM_MODS:
                self.kw(self.w())
            params.append(self.finish('FunctionPointerParameter', p, (self.typ(),)))
            if not self.eat(','):
                break
        self.close_angle()
        kids.append(self.finish('FunctionPointerParameterList',j,params))
        return self.finish('FunctionPointerType', start, kids)

    def type_parameters(self, kids):
        j = self.i
        if not self.eat('<'):
            return
        ps = []
        while True:
            p = self.i
            attrs = self.attrs()
            if self.w() in ('in','out'):
                self.i += 1
            ps.append(self.finish('TypeParameter', p, attrs, self.ident()))
            if not self.eat(','):
                break
        self.close_angle()
        kids.append(self.finish('TypeParameterList', j, ps, role='type_parameters'))

    def constraints(self, kids):
        while self.w()=='where':
            j = self.i
            self.kw('where')
            cons = [self.simple().named('name')]
            self.take(':')
            while True:
                p = self.i
                w = self.w()
                if w in ('class','struct','default'):
                    self.i += 1
                    self.eat('?')
                    c = self.finish(w.capitalize()+'Constraint',p)
                elif self.eat('new'):
                    self.take('(')
                    self.take(')')
                    c = self.finish('ConstructorConstraint',p)
                else:
                    c = self.finish('TypeConstraint',p,(self.typ(),))
                cons.append(c)
                if not self.eat(','):
                    break
            kids.append(self.finish('TypeParameterConstraintClause',j,cons))

    def attrs(self, single=False):
        attrs = []
        while self.w()=='[':
            start = self.i
            self.i += 1
            kids = []
            if self.w(1)==':':
                tag = self.take()
                _keyword(tag)
                self.i += 1
                kids.append(self.finish('AttributeTargetSpecifier', start+1))
            while self.w()!=']':
                j = self.i
                parts = [self.qualified().named('type')]
                if self.w()=='(':
                    parts.append(self.arguments(True))
                kids.append(self.finish('Attribute', j, parts))
                if not self.eat(','):
                    break
            self.take(']')
            attrs.append(self.finish('AttributeList',start,kids,role='attributes'))
            if single:
                break
        return attrs

    def parameters(self, implicit=False):
        start = self.i
        bracket = self.eat('[')
        if not bracket:
            self.take('(')
        close = ']' if bracket else ')'
        params = []
        while self.w()!=close:
            j = self.i
            kids = self.attrs()
            while self.w() in _PARAM_MODS and not (self.is_id() and self.w(1) in (close,',','=')):
                self.kw(self.w())
            name = None
            if not self.eat('__arglist'):
                if not implicit or self.w(1) not in (',',close,'='):
                    kids.append(self.typ())
                name = self.ident()
                self.equals(kids)
            params.append(self.finish('Parameter',j,kids,name, 'parameter'))
            if not self.eat(','):
                break
        self.take(close)
        return self.finish('BracketedParameterList' if bracket else 'ParameterList',start,params,role='parameters')

    def equals(self, kids):
        start = self.i
        if self.eat('='):
            val = self.initializer('Array') if self.w()=='{' else self.expr()
            kids.append(self.finish('EqualsValueClause',start,(val.named('value'),),role='initializer'))

    def variables(self, start, typ, first=None):
        kids = [typ]
        while True:
            j = self.i - int(first is not None)
            name = first or self.ident()
            first = None
            parts = []
            if self.w()=='[':
                parts.append(self.arguments())
            self.equals(parts)
            kids.append(self.finish('VariableDeclarator',j,parts,name,'variable'))
            if not self.eat(','):
                break
        return self.finish('VariableDeclaration',start,kids,role='declaration')

    def body(self, kids):
        j = self.i
        if self.eat('=>'):
            kids.append(self.finish('ArrowExpressionClause', j, (self.expr().named('expression'),), role='body'))
        elif self.w()=='{':
            kids.append(self.block())
            return
        self.take(';')

    def accessors(self, kids):
        start = self.i
        self.take('{')
        access = []
        while self.w()!='}':
            j = self.i
            parts = self.attrs()
            while self.w() in _MODS:
                self.i += 1
            tag = self.w()
            if tag not in ('get','set','add','remove','init'):
                raise _Syntax()
            self.kw(tag)
            self.body(parts)
            access.append(self.finish(tag.capitalize()+'AccessorDeclaration',j,parts))
        self.i += 1
        kids.append(self.finish('AccessorList',start,access, role='accessors'))
        if self.w()=='=':
            self.equals(kids)
            self.take(';')

    def using(self):
        start = self.i
        self.kw('global')
        self.take('using')
        static = self.eat('static')
        self.eat('unsafe')
        j = self.i
        kids, alias = [], None
        if self.w(1)=='=':
            alias = self.ts[j]
            label = self.simple()
            self.i += 1
            kids.append(self.finish('NameEquals',j,(label,)))
        kids.append(self.typ())
        self.take(';')
        return self.finish('UsingDirective',start,kids,alias,'using_static' if static else 'using')

    def type_decl(self, start, kids):
        tag = self.take()
        _keyword(tag)
        kind = tag.text.capitalize()
        if kind=='Record':
            if self.eat('struct'):
                kind += 'Struct'
            else:
                self.eat('class')
        if kind=='Delegate':
            kids.append(self.typ())
        name = self.ident()
        self.type_parameters(kids)
        if self.w()=='(':
            kids.append(self.parameters())
        j = self.i
        if self.eat(':'):
            bases = []
            while True:
                p = self.i
                parts = [self.typ()]
                if self.w()=='(':
                    parts.append(self.arguments())
                bases.append(self.finish('SimpleBaseType' if len(parts)==1 else 'PrimaryConstructorBaseType',p,parts))
                if not self.eat(','):
                    break
            kids.append(self.finish('BaseList',j,bases,role='bases'))
        self.constraints(kids)
        if self.eat('{'):
            if kind=='Enum':
                while self.w()!='}':
                    j = self.i
                    attrs = self.attrs()
                    item = self.ident()
                    self.equals(attrs)
                    kids.append(self.finish('EnumMemberDeclaration',j,attrs,item))
                    if not self.eat(','):
                        break
            else:
                kids.extend(self.sequence('type'))
            self.take('}')
            self.eat(';')
        else:
            self.take(';')
        return self.finish(kind+'Declaration',start,kids,name,'member')

    def ref_struct(self):
        j = self.i+1
        while self.words[j] in _MODS:
            j += 1
        return self.words[j]=='struct'

    @_bounded
    def member(self, mode):
        start = self.i
        w = self.w()
        if mode!='type':
            if w=='namespace':
                self.i += 1
                kids = [self.qualified().named('name')]
                if self.eat(';'):
                    kids.extend(self.sequence('namespace',''))
                    return self.finish('FileScopedNamespaceDeclaration',start,kids)
                self.take('{')
                kids.extend(self.sequence('namespace'))
                self.take('}')
                self.eat(';')
                return self.finish('NamespaceDeclaration',start,kids)
            if w=='extern' and self.w(1)=='alias':
                self.i += 1
                self.kw('alias')
                name = self.ident()
                self.take(';')
                return self.finish('ExternAliasDirective',start,ident=name)
            if w=='global' and self.w(1)=='using' or (w=='using' and self.w(1)!='(' and
                    not (self.is_id(2) and self.w(1) not in ('static','unsafe'))):
                return self.using()
            if w=='[' and self.w(1) in ('assembly','module') and self.w(2)==':':
                return self.attrs(True)[0]
        kids = self.attrs()
        mods = set()
        while (self.w() in _MODS or self.w()=='ref' and self.ref_struct() or
               mode=='type' and self.w()=='scoped' and (self.w(1) in _BUILTIN or
                   self.is_id(1) and self.w(2) not in ('(', ';', '=', '{', '=>', ','))):
            if self.is_id() and self.w(1) in ('(', ';','=', '{', '=>','[','<','.'):
                break
            mods.add(self.w())
            self.kw(self.w())
        w = self.w()
        if w in _TYPE_DECLS and not (w=='delegate' and self.w(1) in ('*','(','{')) and not (
                w=='record' and self.w(1) not in ('class','struct') and not self.is_id(1)):
            self.async_context = False
            return self.type_decl(start,kids)
        if mode=='top':
            self.i = start
            return self.finish('GlobalStatement', start, (self.stmt(),))
        if 'static' in mods or 'const' in mods:
            self.static_starts.add(self.ts[start].start)
        if 'const' in mods:
            self.const_starts.add(self.ts[start].start)
        if 'partial' in mods:
            self.partial_starts.add(self.ts[start].start)
        self.async_context = 'async' in mods
        name = None
        if self.eat('~'):
            name = self.ident()
            kind = 'Destructor'
        elif self.is_id() and self.w(1)=='(':
            name = self.take()
            kind = 'Constructor'
        elif w in ('implicit','explicit'):
            name = self.take()
            self.take('operator')
            self.eat('checked')
            kids.append(self.typ())
            kind = 'ConversionOperator'
        else:
            event = self.eat('event')
            self.eat('fixed')
            p = self.i
            typ = self.typ()
            j = self.i
            if self.is_id() and self.w(1) in ('.','::','<'):
                probe = self.qualified(True)
                if self.eat('.'):
                    kids.extend((typ,self.finish('ExplicitInterfaceSpecifier',j,(probe.named('type'),))))
                else:
                    self.i = j
            if self.eat('operator'):
                if self.i==j+1:
                    kids.append(typ)
                self.eat('checked')
                if self.i in self.shifts:
                    name, pieces = self.shifts[self.i]
                    self.i += len(pieces)
                else:
                    name = self.take()
                kind = 'Operator'
            else:
                name = self.take('this') if self.w()=='this' else self.ident()
                if self.w() in (';',',','=','[') and name.text!='this':
                    if typ in kids:
                        # A field cannot have an explicit interface specifier.
                        raise _Syntax()
                    kids.append(self.variables(p,typ,name))
                    self.take(';')
                    return self.finish('EventFieldDeclaration' if event else 'FieldDeclaration',start,kids)
                if typ not in kids:
                    kids.append(typ)
                self.type_parameters(kids)
                if self.w()!='(':
                    kind = 'Event' if event else 'Property'
                    if name.text=='this':
                        kind = 'Indexer'
                        kids.append(self.parameters())
                    if self.w()=='{':
                        self.accessors(kids)
                    else:
                        self.body(kids)
                    return self.finish(kind+'Declaration',start,kids,name,'member')
                kind = 'Method'
        kids.append(self.parameters())
        self.constraints(kids)
        j = self.i
        if self.eat(':'):
            target = self.take().text.capitalize()
            kids.append(self.finish(target+'ConstructorInitializer',j,(self.arguments(),)))
        self.body(kids)
        return self.finish(kind+'Declaration',start,kids,name,'member')

    def block(self):
        start = self.i
        self.take('{')
        body = self.sequence('block')
        self.take('}')
        return self.finish('Block', start, body, role='body')

    def condition(self):
        self.take('(')
        test = self.expr()
        self.take(')')
        return test.named('condition')

    def local_type(self, ends):
        if not self.can_type() or (self.is_id() and self.w(1) not in (
                '.', '::', '<', '[', '*', '?', 'ref') and not self.is_id(1)
                and self.w()!='scoped'):
            return None
        j = self.i
        t = self.try_type()
        if t and self.is_id() and self.w(1) in ends:
            return t
        self.i = j
        return None

    def expression_list(self, kids, end):
        if self.w()!=end:
            while True:
                kids.append(self.expr())
                if not self.eat(','):
                    break

    def header(self, start, tag):
        self.take('(')
        kids, ident = [], None
        if tag=='foreach':
            t = self.local_type(('in',))
            if t:
                ident = self.ident()
                kids.append(t)
                kind = 'ForEachStatement'
            else:
                kids.append(self.expr().named('variable'))
                kind = 'ForEachVariableStatement'
            self.take('in')
            kids.append(self.expr().named('collection'))
        else:
            kind = tag.capitalize()+'Statement'
            j = self.i
            t = self.local_type(('=',',',';',')'))
            if t:
                kids.append(self.variables(j,t))
            elif tag=='for':
                self.expression_list(kids,';')
            else:
                kids.append(self.expr().named('resource'))
            if tag=='for':
                self.take(';')
                if self.w()!=';':
                    kids.append(self.expr().named('condition'))
                self.take(';')
                self.expression_list(kids,')')
        self.take(')')
        kids.append(self.stmt().named('body'))
        return self.finish(kind,start,kids,ident)

    def try_stmt(self):
        start = self.i
        self.take('try')
        kids = [self.block()]
        while self.w()=='catch':
            j = self.i
            self.i += 1
            parts = []
            p = self.i
            if self.eat('('):
                t = self.typ()
                name = self.ident() if self.is_id() else None
                self.take(')')
                parts.append(self.finish('CatchDeclaration',p,(t,),name))
            p = self.i
            if self.kw('when'):
                parts.append(self.finish('CatchFilterClause',p,(self.condition(),)))
            parts.append(self.block())
            kids.append(self.finish('CatchClause',j,parts))
        j = self.i
        if self.eat('finally'):
            kids.append(self.finish('FinallyClause',j,(self.block(),)))
        return self.finish('TryStatement',start,kids)

    def when(self, kids):
        j = self.i
        if self.kw('when'):
            old = self.no_lambda
            self.no_lambda = True
            kids.append(self.finish('WhenClause',j,(self.expr().named('condition'),)))
            self.no_lambda = old

    def switch_stmt(self):
        start = self.i
        self.take('switch')
        value = self.condition()
        kids = [value]
        self.take('{')
        while self.w()!='}':
            j = self.i
            parts = []
            while self.w() in ('case','default'):
                p = self.i
                labels = []
                if self.eat('case'):
                    pat = self.pattern()
                    if pat.kind=='ConstantPattern' and self.w()!='when':
                        labels.append(pat.children[0])
                        kind = 'CaseSwitchLabel'
                    else:
                        labels.append(pat)
                        self.when(labels)
                        kind = 'CasePatternSwitchLabel'
                else:
                    self.i += 1
                    kind = 'DefaultSwitchLabel'
                self.take(':')
                parts.append(self.finish(kind,p,labels))
            if not parts:
                raise _Syntax()
            while self.w() not in ('case','default','}'):
                parts.append(self.stmt())
            kids.append(self.finish('SwitchSection',j,parts))
        self.i += 1
        return self.finish('SwitchStatement',start,kids)

    @_bounded
    def stmt(self):
        start = self.i
        w = self.w()
        if w=='{':
            return self.block()
        if w==';':
            return self.leaf('EmptyStatement')
        if self.is_id() and self.w(1)==':':
            ident = self.take()
            self.i += 1
            return self.finish('LabeledStatement',start,(self.stmt(),),ident)
        if w in ('break','continue','return','throw','goto') or w=='yield' and self.w(1) in ('return','break'):
            self.kw(w)
            kind = w.capitalize()
            if w=='yield' or w=='goto' and self.w() in ('case','default'):
                kind += self.take().text.capitalize()
            kids = [] if self.w()==';' else [self.expr().named('expression')]
            self.take(';')
            return self.finish(kind+'Statement',start,kids)
        if w in ('if','while','lock'):
            self.i += 1
            kids = [self.condition(), self.stmt().named('body')]
            j = self.i
            if w=='if' and self.eat('else'):
                kids.append(self.finish('ElseClause',j,(self.stmt(),),role='else'))
            return self.finish(w.capitalize()+'Statement',start,kids)
        if self.eat('do'):
            body = self.stmt().named('body')
            self.take('while')
            test = self.condition()
            self.take(';')
            return self.finish('DoStatement', start, (body,test))
        if w=='try':
            return self.try_stmt()
        if w=='switch':
            return self.switch_stmt()
        if w in ('checked','unchecked','unsafe') and self.w(1)=='{':
            self.i += 1
            return self.finish(w.capitalize()+'Statement',start,(self.block(),))
        if w=='await' and self.w(1) in ('using','foreach'):
            self.kw(w)
            w = self.w()
        if w in ('for','foreach','using','fixed') and self.w(1)=='(':
            self.i += 1
            return self.header(start,w)
        if w=='await' and self.async_context:
            kids = []
        else:
            self.eat('using')
            kids = self.attrs() if self.w()=='[' and self.after_group() not in (';', '.',',','') else []
            mods = []
            while self.w() in ('const','static','async','unsafe','extern') and (self.w(1)!='(' or self.w()=='static'):
                if self.w()=='async' and (self.w(1) in ('=', ';', '=>') or self.w(2) in ('=',';')):
                    break
                # Contextual modifiers are speculative until a declaration
                # follows. In particular, async.Member can start a statement.
                mods.append(self.take())
            p = self.i
            t = self.local_type((';','=','(', '<', ','))
            if t:
                for mod in mods:
                    _keyword(mod)
                    if mod.text=='const':
                        self.const_starts.add(self.ts[start].start)
                if self.w(1) in ('(', '<'):
                    ident = self.ident()
                    kids.append(t)
                    self.type_parameters(kids)
                    kids.append(self.parameters())
                    self.constraints(kids)
                    old = self.async_context
                    self.async_context = any(mod.text=='async' for mod in mods)
                    self.body(kids)
                    self.async_context = old
                    return self.finish('LocalFunctionStatement',start,kids,ident)
                kids.append(self.variables(p,t))
                self.take(';')
                return self.finish('LocalDeclarationStatement',start,kids)
        self.i = start
        value = self.expr()
        self.take(';')
        return self.finish('ExpressionStatement',start,(value.named('expression'),))

    def after_group(self, offset=0):
        j = self.mates.get(self.i+offset)
        return self.words[j+1] if j is not None else ''

    @_bounded
    def designation(self):
        j = self.i
        if self.eat('('):
            parts = [self.designation()]
            while self.eat(','):
                parts.append(self.designation())
            self.take(')')
            return self.finish('ParenthesizedVariableDesignation',j,parts,role='designation')
        if self.kw('_'):
            return self.finish('DiscardDesignation',j,role='designation')
        return self.finish('SingleVariableDesignation',j,ident=self.ident(),role='designation')

    def decl_expr(self, typ, start):
        return self.finish('DeclarationExpression',start,(typ,self.designation()))

    def argument(self, attr=False, tuple_item=False):
        start = self.i
        kids = []
        if self.is_id() and (self.w(1)==':' or attr and self.w(1)=='='):
            label = self.simple()
            kind = 'NameColon' if self.take().text==':' else 'NameEquals'
            kids.append(self.finish(kind,start,(label,),role='name'))
        mod = None
        if self.w() in ('out','ref','in'):
            mod = self.take()
        p = self.i
        t = self.local_type((',',')',']','in')) if tuple_item or mod and mod.text=='out' else None
        val = self.decl_expr(t,p) if t else self.expr()
        kids.append(val.named('expression'))
        return self.finish('AttributeArgument' if attr else 'Argument',start,kids,mod,role='argument')

    def arguments(self, attr=False):
        start = self.i
        old = self.no_lambda
        self.no_lambda = False
        bracket = self.eat('[')
        if not bracket:
            self.take('(')
        close = ']' if bracket else ')'
        args = []
        while self.w()!=close:
            args.append(self.argument(attr))
            if not self.eat(','):
                break
        self.take(close)
        self.no_lambda = old
        kind = 'AttributeArgumentList' if attr else 'BracketedArgumentList' if bracket else 'ArgumentList'
        return self.finish(kind,start,args,role='arguments')

    def cast_type(self, pattern=False):
        """If a cast is possible, consume its parenthesized type."""
        start = self.i
        after = self.after_group()
        if (not after or after in (')',']','}',',',';',':','=>','.', '?.', '??','==','!=','&&','||',
                                    '?','..','switch','with','is','as','<','>','>=','<=','/','%','|','^','<<','{')
                or after in _ASSIGN or pattern and after in ('and','or','when')):
            return None
        self.i += 1
        cast = self.try_type()
        if cast and self.w()==')':
            ambiguous = cast.kind in _SIMPLE+('QualifiedName','AliasQualifiedName')
            if not ambiguous or after not in ('+','-','*','&','++','--','!','[') or (
                    after=='[' and (self.w(2)==']' or any(x.kind=='GenericName' for x in walk(cast)))):
                self.i += 1
                return cast
        self.i = start
        return None

    def paren(self):
        start = self.i
        cast = self.cast_type()
        if cast:
            return self.finish('CastExpression',start,(cast,self.expr(16).named('operand')))
        deconstruct = self.after_group() in ('=', 'in')
        self.take('(')
        first = self.argument(tuple_item=deconstruct)
        if self.w()==',':
            args = [first]
            while self.eat(','):
                args.append(self.argument(tuple_item=deconstruct))
            self.take(')')
            return self.finish('TupleExpression',start,args)
        self.take(')')
        return self.finish('ParenthesizedExpression',start,(first.children[-1],))

    @_bounded
    def initializer(self, tag):
        start = self.i
        self.take('{')
        items = []
        obj = False
        while self.w()!='}':
            j = self.i
            if self.w()=='{':
                val = self.initializer('Array' if tag=='Array' else 'ComplexElement')
            elif tag=='Anonymous':
                parts = []
                if self.is_id() and self.w(1)=='=':
                    label = self.simple()
                    self.i += 1
                    parts.append(self.finish('NameEquals',j,(label,)))
                parts.append(self.expr().named('expression'))
                val = self.finish('AnonymousObjectMemberDeclarator',j,parts)
            elif tag in ('Object','With') and (self.is_id() and self.w(1)=='=' or
                                               self.w()=='[' and self.after_group()=='='):
                obj = True
                target = self.simple() if self.is_id() else self.finish('ImplicitElementAccess',j,(self.arguments(),))
                self.take('=')
                rhs = self.initializer('Object') if self.w()=='{' else self.expr()
                val = self.finish('SimpleAssignmentExpression',j,(target.named('left'),rhs.named('right')))
            else:
                val = self.expr()
            items.append(val)
            if not self.eat(','):
                break
        self.take('}')
        if tag=='Anonymous':
            return items
        if tag=='Object' and items and not obj:
            tag = 'Collection'
        return self.finish(tag+'InitializerExpression',start,items,role='initializer')

    def creation(self):
        start = self.i
        stack = self.take().text=='stackalloc'
        parts = []
        if self.w()=='{':
            return self.finish('AnonymousObjectCreationExpression',start,self.initializer('Anonymous'))
        if self.eat('['):
            while self.eat(','):
                pass
            self.take(']')
            tag = 'ImplicitStackAllocArray' if stack else 'ImplicitArray'
            parts.append(self.initializer('Array'))
        else:
            if self.w()=='(' and self.after_group() not in ('[','(') and not (
                    self.after_group()=='?' and self.words[self.mates[self.i]+2]=='[' and self.w(1)!=')'):
                tag = 'ImplicitObject'
            else:
                t = self.typ('new')
                parts.append(t)
                tag = 'StackAllocArray' if stack else 'Array' if t.kind=='ArrayType' else 'Object'
            if self.w()=='(':
                parts.append(self.arguments())
            if self.w()=='{':
                parts.append(self.initializer('Array' if tag.endswith('Array') else 'Object'))
        return self.finish(tag+'CreationExpression',start,parts)

    def collection(self):
        start = self.i
        self.take('[')
        items = []
        while self.w()!=']':
            j = self.i
            kind = 'SpreadElement' if self.eat('..') else 'ExpressionElement'
            items.append(self.finish(kind,j,(self.expr(),)))
            if not self.eat(','):
                break
        self.take(']')
        return self.finish('CollectionExpression',start,items)

    def interpolation(self):
        start = self.i
        self.i += 1
        items = []
        while self.ts[self.i].kind not in ('InterpolatedStringEndToken','InterpolatedRawStringEndToken'):
            j = self.i
            if self.ts[j].kind=='InterpolatedStringTextToken':
                self.i += 1
                items.append(self.finish('InterpolatedStringText',j))
                continue
            self.take('{')
            parts = [self.expr().named('expression')]
            p = self.i
            if self.eat(','):
                parts.append(self.finish('InterpolationAlignmentClause',p,(self.expr(),)))
            p = self.i
            if self.eat(':'):
                if self.ts[self.i].kind=='InterpolatedStringTextToken':
                    self.i += 1
                parts.append(self.finish('InterpolationFormatClause',p))
            self.take('}')
            items.append(self.finish('Interpolation',j,parts))
        self.i += 1
        return self.finish('InterpolatedStringExpression',start,items)

    def lambda_expr(self):
        start = self.i
        parts = self.attrs()
        async_fn = False
        while self.w()=='static' or self.w()=='async' and self.w(1)!='=>':
            async_fn |= self.w()=='async'
            self.kw(self.w())
        old = self.async_context, self.no_lambda
        self.async_context, self.no_lambda = async_fn, False
        if self.eat('delegate'):
            if self.w()=='(':
                parts.append(self.parameters())
            kind = 'AnonymousMethodExpression'
        else:
            if (self.w()!='(' and self.w(1)!='=>') or (self.w()=='(' and self.after_group()=='('):
                parts.append(self.typ().named('return_type'))
            if self.w()=='(':
                parts.append(self.parameters(True))
                kind = 'ParenthesizedLambdaExpression'
            else:
                j = self.i
                parts.append(self.finish('Parameter',j,ident=self.ident(),role='parameter'))
                kind = 'SimpleLambdaExpression'
            self.take('=>')
        parts.append(self.block() if self.w()=='{' else self.expr().named('body'))
        self.async_context,self.no_lambda = old
        return self.finish(kind,start,parts)

    def starts_lambda(self):
        start = self.i
        w = self.w()
        if self.is_id() and self.w(1)=='=>':
            return True
        if w in ('static','delegate'):
            return True
        if w=='(' and self.after_group()=='=>':
            return True
        if w=='[' or w=='async':
            # A leading [..] is also a collection expression. Only commit an
            # attribute list after finding the lambda's parameter list and arrow.
            pos = start
            while self.words[pos]=='[' and pos in self.mates:
                pos = self.mates[pos]+1
            while self.words[pos] in ('async','static') and self.words[pos+1]!='=>':
                pos += 1
            if self.words[pos]=='delegate' or self.words[pos+1]=='=>':
                return True
            if self.words[pos]=='(' and self.words[self.mates.get(pos,pos)+1]=='=>':
                return True
            if pos==start:
                return False
        elif w=='(' and self.after_group()=='(':
            pos = start
        elif (self.w(1)=='(' and self.after_group(1)=='=>' and (self.is_id() or w in _BUILTIN)):
            return True
        elif w=='ref' or ((w in _BUILTIN or self.is_id()) and self.w(1) in ('<','?','[','.')):
            pos = start
        else:
            return False
        self.i = pos
        t = self.try_type()
        result = bool(t and self.w()=='(' and self.after_group()=='=>')
        self.i = start
        return result

    def from_clause(self):
        j = self.i
        if not self.kw('from'):
            raise _Syntax()
        kids = [] if self.w(1)=='in' else [self.typ()]
        name = self.ident()
        self.take('in')
        kids.append(self.expr().named('source'))
        return self.finish('FromClause',j,kids,name)

    @_bounded
    def query_body(self):
        start = self.i
        clauses = []
        while self.w() in _QUERY:
            w, j = self.w(), self.i
            if w=='from':
                clauses.append(self.from_clause())
                continue
            self.kw(w)
            name = None
            parts = []
            if w=='let':
                name = self.ident()
                self.take('=')
                parts.append(self.expr().named('value'))
            elif w=='join':
                if self.w(1)!='in':
                    parts.append(self.typ())
                name = self.ident()
                self.take('in')
                parts.append(self.expr().named('source'))
                if not self.kw('on'):
                    raise _Syntax()
                parts.append(self.expr().named('left'))
                if not self.kw('equals'):
                    raise _Syntax()
                parts.append(self.expr().named('right'))
                p = self.i
                if self.kw('into'):
                    parts.append(self.finish('JoinIntoClause',p,ident=self.ident()))
            elif w=='orderby':
                while True:
                    p = self.i
                    value = self.expr()
                    desc = self.kw('descending')
                    if not desc:
                        self.kw('ascending')
                    parts.append(self.finish('DescendingOrdering' if desc else 'AscendingOrdering',p,(value,)))
                    if not self.eat(','):
                        break
            else:
                parts.append(self.expr())
                if w=='group':
                    if not self.kw('by'):
                        raise _Syntax()
                    parts.append(self.expr().named('key'))
            clauses.append(self.finish(('OrderBy' if w=='orderby' else w.capitalize())+'Clause',j,parts,name))
            if w in ('select','group'):
                p = self.i
                if self.kw('into'):
                    name = self.ident()
                    clauses.append(self.finish('QueryContinuation',p,(self.query_body(),),name))
                break
        return self.finish('QueryBody',start,clauses)

    def atom(self, prec):
        j = self.i
        t = self.ts[j]
        w = self.words[j]
        if t.kind=='NumericLiteralToken':
            return self.leaf('NumericLiteralExpression')
        if t.kind.endswith('LiteralToken'):
            kind = ('Character' if t.kind=='CharacterLiteralToken' else
                    'Utf8String' if t.kind.startswith('Utf8') else 'String')
            return self.leaf(kind+'LiteralExpression')
        if t.kind.startswith('Interpolated') and t.kind.endswith('StartToken'):
            return self.interpolation()
        if w in _LITERAL:
            return self.leaf(_LITERAL[w])
        if w=='delegate' or w in ('async','static') and self.w(1)=='delegate' or (
                prec<=1 and not self.no_lambda and self.starts_lambda()):
            return self.lambda_expr()
        if w in _PREFIX and (w!='await' or self.async_context):
            self.kw(w)
            value = self.expr(3 if w=='throw' else 1 if w=='ref' else 16)
            return self.finish(_PREFIX[w]+'Expression',j,(value.named('operand'),))
        if w=='(':
            return self.paren()
        if w=='[':
            return self.collection()
        if w=='..':
            self.i += 1
            kids = [] if self.w() in (',',']',')',';','}') else [self.expr(16).named('right')]
            return self.finish('RangeExpression',j,kids)
        if w in ('new','stackalloc'):
            return self.creation()
        if w=='default' and self.w(1)!='(':
            return self.leaf('DefaultLiteralExpression')
        if w in ('default','typeof','sizeof','checked','unchecked','__makeref','__refvalue','__reftype'):
            self.i += 1
            self.take('(')
            parts = [self.typ() if w in ('default','typeof','sizeof') else self.expr()]
            if self.eat(','):
                parts.append(self.typ())
            self.take(')')
            return self.finish(_CASING.get(w,w.capitalize())+'Expression',j,parts)
        if w in _BUILTIN:
            return self.leaf('PredefinedType')
        if w=='var' and self.w(1)=='(' and self.after_group(1) in ('=','in'):
            return self.decl_expr(self.simple().named('type'),j)
        if w=='from' and (self.w(2)=='in' or self.is_id(1) or self.w(1) in _BUILTIN):
            return self.finish('QueryExpression',j,(self.from_clause(),self.query_body()))
        left = self.simple(True)
        if self.eat('::'):
            if w=='global':
                _keyword(t)
            return self.finish('AliasQualifiedName',j,(left.named('alias'),self.simple(True).named('name')))
        return left

    @_bounded
    def postfix(self, left, conditional=False):
        while True:
            op = self.w()
            if op in ('.','->'):
                self.i += 1
                name = self.simple(True).named('name')
                kind = 'SimpleMemberAccessExpression' if op=='.' else 'PointerMemberAccessExpression'
                left = Node(kind,left,name,(left.named('expression'),name))
            elif op in ('(', '['):
                args = self.arguments()
                kind = 'InvocationExpression' if op=='(' else 'ElementAccessExpression'
                left = Node(kind,left,args,(left.named('expression'),args))
            elif op in _POSTFIX:
                if conditional and op=='!' and self.w(1) not in ('.','[','(','->'):
                    return left
                left = Node(_POSTFIX[op],left,self.take(),(left.named('operand'),))
            elif op=='?' and self.w(1) in ('.','['):
                if self.w(1)=='[' and self.after_group(1)==':':
                    return left
                self.i += 1
                j = self.i
                if self.eat('.'):
                    right = self.finish('MemberBindingExpression',j,(self.simple(True).named('name'),))
                else:
                    right = self.finish('ElementBindingExpression',j,(self.arguments(),))
                right = self.postfix(right,True)
                left = Node('ConditionalAccessExpression',left,right,(left.named('expression'),right.named('when_not_null')))
            else:
                return left

    @_bounded
    def expr(self, prec=1):
        left = self.atom(prec)
        if self.w() in ('.', '->', '(', '[', '++', '--', '!', '?'):
            left = self.postfix(left)
        while True:
            op = self.words[self.i]
            if op=='?' and prec<=2:
                self.i += 1
                yes = self.expr()
                self.take(':')
                no = self.expr()
                left = Node('ConditionalExpression',left,no,
                            (left.named('condition'),yes.named('when_true'),no.named('when_false')))
                continue
            width = 1
            if op=='>' and self.i in self.shifts:
                op = self.shifts[self.i][0].text
                width = len(op)
            pair = _BIN.get(op)
            if not pair or pair[0]<prec:
                return left
            level, tag = pair
            if op=='with' and self.w(1)!='{':
                return left
            self.i += width
            if op=='switch':
                left = self.switch_expr(left)
                continue
            if op=='with':
                _keyword(self.ts[self.i-1])
                rhs = self.initializer('With')
            elif op=='is':
                rhs = self.pattern()
                # The legacy is-type grammar wins for a bare dotted name.
                # Inside a larger pattern the same syntax is a constant value.
                if rhs.kind=='ConstantPattern' and rhs.children[0].kind=='SimpleMemberAccessExpression':
                    base = rhs.children[0]
                    chain = []
                    while base.kind=='SimpleMemberAccessExpression':
                        chain.append(base)
                        base = base.children[0]
                    if base.kind in _SIMPLE+('AliasQualifiedName',):
                        for name in chain:
                            name.kind = 'QualifiedName'
                            name.children[0].role = 'left'
                            name.children[1].role = 'right'
                if rhs.kind=='TypePattern' or (rhs.kind=='ConstantPattern' and rhs.children[0].kind in _SIMPLE+('QualifiedName','AliasQualifiedName')):
                    rhs = rhs.children[0].named('type')
                else:
                    tag = 'IsPattern'
            elif op=='as':
                rhs = self.typ('as')
            elif op=='..' and self.w() in (']',')',',',';','}'):
                left = Node('RangeExpression',left,self.ts[self.i-1],(left.named('left'),))
                continue
            else:
                rhs = self.expr(level if level in (1,3) else level+1)
            left = Node(tag+'Expression',left,rhs,(left.named('left'),rhs.named('right')))

    def switch_expr(self, left):
        parts = [left.named('governing_expression')]
        self.take('{')
        while self.w()!='}':
            start = self.i
            kids = [self.pattern().named('pattern')]
            self.when(kids)
            self.take('=>')
            kids.append(self.expr().named('expression'))
            parts.append(self.finish('SwitchExpressionArm',start,kids,role='arm'))
            if not self.eat(','):
                break
        return Node('SwitchExpression',left,self.take('}'),parts)

    def pattern_name(self):
        return self.is_id() and self.w() not in ('and','or','when','into','select','where')

    def pattern_clause(self):
        j = self.i
        prop = self.take().text=='{'
        close = '}' if prop else ')'
        parts = []
        while self.w()!=close:
            p = self.i
            kids = []
            if self.is_id() and self.w(1) in (':','.'):
                label = self.simple()
                while self.eat('.'):
                    label = self.finish('SimpleMemberAccessExpression',p,(label,self.simple()))
                if self.eat(':'):
                    kids.append(self.finish('NameColon' if label.kind=='IdentifierName' else 'ExpressionColon',p,(label,)))
                else:
                    self.i = p
            kids.append(self.pattern())
            parts.append(self.finish('Subpattern',p,kids))
            if not self.eat(','):
                break
        self.take(close)
        return self.finish('PropertyPatternClause' if prop else 'PositionalPatternClause',j,parts)

    def pattern_atom(self):
        j = self.i
        w = self.w()
        if w=='(' and self.cast_type(pattern=True):
            self.i = j
            return self.finish('ConstantPattern',j,(self.expr(11),))
        if w=='nameof' and self.w(1)=='(':
            return self.finish('ConstantPattern',j,(self.expr(11),))
        if self.kw('not'):
            return self.finish('NotPattern',j,(self.pattern(3),))
        if self.kw('_'):
            return self.finish('DiscardPattern',j)
        if self.kw('var'):
            return self.finish('VarPattern',j,(self.designation(),))
        if w in ('<','>','<=','>='):
            self.i += 1
            return self.finish('RelationalPattern',j,(self.expr(11),))
        if self.eat('..'):
            kids = [] if self.w() in (',',']') else [self.pattern(3)]
            return self.finish('SlicePattern',j,kids)
        if self.eat('['):
            parts = []
            while self.w()!=']':
                parts.append(self.pattern())
                if not self.eat(','):
                    break
            self.take(']')
            if self.pattern_name():
                parts.append(self.designation())
            return self.finish('ListPattern',j,parts)
        t = self.try_type('pattern') if self.can_type() and w!='(' else None
        if self.w() in ('(', '{'):
            parts = [t] if t else []
            if self.w()=='(':
                clause = self.pattern_clause()
                if not t and len(clause.children)==1 and self.w()!='{' and not self.pattern_name():
                    inner = clause.children[0].children[-1]
                    if inner.kind=='ConstantPattern':
                        e = self.finish('ParenthesizedExpression',j,inner.children)
                        return self.finish('ConstantPattern',j,(e,))
                    return self.finish('ParenthesizedPattern',j,(inner,))
                parts.append(clause)
            if self.w()=='{':
                parts.append(self.pattern_clause())
            if self.pattern_name():
                parts.append(self.designation())
            return self.finish('RecursivePattern',j,parts)
        if t and self.pattern_name():
            return self.finish('DeclarationPattern',j,(t,self.designation()))
        if t and t.kind not in ('IdentifierName','QualifiedName','AliasQualifiedName'):
            return self.finish('TypePattern',j,(t,))
        self.i = j
        return self.finish('ConstantPattern',j,(self.expr(11),))

    @_bounded
    def pattern(self, prec=1):
        left = self.pattern_atom()
        while self.w() in ('and','or'):
            w = self.w()
            level = 2 if w=='and' else 1
            if level<prec:
                break
            self.kw(w)
            right = self.pattern(level+1)
            left = Node(w.capitalize()+'Pattern',left,right,(left.named('left'),right.named('right')))
        return left


def parse(text, defines=(), choice=None):
    """Build a compilation unit, recovering at statement and member boundaries."""
    try:
        return _Parser(_Scanner(text,defines,False,choice).scan()).unit()
    except Exception as exc:
        t = Token('BadToken',0,len(text),1,1,text)
        child = Node('Unknown',t,t)
        root = _Unit(t,t,(child,),{})
        root.error = child.error = repr(exc)
        root.source = text
        root.end_line = child.end_line = 1+sum(1 for _ in _BREAK.finditer(text))
        return root


def choice_for(text, defines=()):
    """Map reached #if offsets to branch numbers (zero based, -1 for none)."""
    return _Scanner(text,defines,False).scan().choice


def _groups(tree):
    """Index conditional structure, including directives in disabled text."""
    groups, stack = {}, []
    for d in tree.trivia:
        if d.kind=='IfDirectiveTrivia':
            groups[d.start] = (stack[-1] if stack else None, [d.start])
            stack.append((d.start,0))
        elif stack and d.kind in ('ElifDirectiveTrivia','ElseDirectiveTrivia'):
            key,index = stack[-1]
            groups[key][1].append(d.start)
            stack[-1] = key,index+1
        elif stack and d.kind=='EndIfDirectiveTrivia':
            stack.pop()
    return groups


def _next_choice(groups, covered, default):
    # Propagate incomplete descendants upwards. Only one reverse pass is
    # needed even for a chain of tens of thousands of conditional groups.
    pending = {}
    for key in reversed(groups):
        parent, arms = groups[key]
        index = next((i for i,offset in enumerate(arms) if offset not in covered),None)
        if index is not None:
            pending[key] = index
        if parent and key in pending:
            pending[parent[0]] = parent[1]
    if not pending:
        return None
    result = {}
    for key,(parent,arms) in groups.items():
        if parent is None or result.get(parent[0])==parent[1]:
            result[key] = pending.get(key,default.get(key,0))
    return result


def _left_out(tree, covered):
    """Lex remaining regions as code, omitting directive lines and trivia."""
    s = tree.source
    stack = []
    empty = {}
    pos = 0
    for d in list(tree.trivia)+[None]:
        stop = d.start if d else len(s)
        if stack and stack[-1] not in covered and pos<stop:
            for token in _Scanner(s[pos:stop],(),False).scan().code:
                if token.end>token.start:
                    empty.pop(stack[-1],None)
                    yield pos+token.start,pos+token.end,'branches'
        if d is None:
            break
        if d.kind=='IfDirectiveTrivia':
            stack.append(d.start)
        elif stack and d.kind in ('ElifDirectiveTrivia','ElseDirectiveTrivia'):
            stack[-1] = d.start
        elif stack and d.kind=='EndIfDirectiveTrivia':
            stack.pop()
        pos = d.end
        if stack and stack[-1]==d.start and d.start not in covered:
            nl = _BREAK.match(s,pos)
            empty[d.start] = nl.end() if nl else pos
    # Even a skipped empty arm (or a parent containing only nested arms)
    # must be visible. A zero-width marker charges no trivia as code.
    for start in empty.values():
        yield start,start,'branches'


def variants(text):
    """Cover each conditional branch directly, starting with the default parse.

    Choices can be supplied to parse() or tokens(), including after JSON
    round-tripping. Uncovered tokens at the 64-tree limit belong to the first
    tree's unread() result so that aggregating trees counts them just once.
    """
    first = parse(text)
    result = [(first.choice,first)]
    if not first.trivia:
        return result
    groups = _groups(first)
    covered = set()
    offsets = {offset for _,arms in groups.values() for offset in arms}
    while True:
        selected,current = result[-1]
        if current is not first and len(current.trivia)!=len(first.trivia):
            # Disabled text is scanned line-by-line. A directive-looking
            # line can turn out to be inside a multiline comment or literal
            # once its parent branch is active. It has already been read.
            covered.update(offsets.difference(d.start for d in current.trivia))
        for key,index in selected.items():
            if key in groups and 0<=index<len(groups[key][1]):
                covered.add(groups[key][1][index])
        choice = _next_choice(groups,covered,first.choice)
        if choice is None:
            break
        if len(result)>=64:
            first.uncovered.extend(_left_out(first,covered))
            break
        tree = parse(text,choice=choice)
        result.append((tree.choice,tree))
    return result


def unread(tree):
    """Return (start, end, reason) for each unread code lexeme, excluding trivia.

    An Unknown owns only the gaps between its recovered children. Nested
    Unknown nodes inside those children contribute their own gaps. An omitted
    branch without direct code has a zero-width marker at its body start.
    """
    result = list(tree.uncovered)
    gaps = []
    for n in walk(tree):
        if n.kind!='Unknown':
            continue
        reason = getattr(n,'reason','unknown')
        pos = n.start
        for child in n.children:
            if pos<child.start:
                gaps.append((pos,child.start,reason))
            pos = child.end
        if pos<n.end:
            gaps.append((pos,n.end,reason))
    if gaps:
        gaps.sort()
        index = 0
        for t in _Scanner(tree.source,(),False,tree.choice).scan().code:
            while index<len(gaps) and gaps[index][1]<=t.start:
                index += 1
            if index==len(gaps):
                break
            start,end,reason = gaps[index]
            if start<=t.start<t.end<=end:
                result.append((t.start,t.end,reason))
    return sorted(result)


# Binding is a separate pass. Syntax nodes never need parent pointers for traversal.
_TYPES = {'ClassDeclaration','StructDeclaration','InterfaceDeclaration','DelegateDeclaration',
          'EnumDeclaration','RecordDeclaration','RecordStructDeclaration'}
_FUNCTIONS = {'MethodDeclaration','OperatorDeclaration','ConversionOperatorDeclaration',
              'DestructorDeclaration','ConstructorDeclaration','LocalFunctionStatement'}
_PROPERTIES = {'PropertyDeclaration','IndexerDeclaration','EventDeclaration'}
_LAMBDAS = {'SimpleLambdaExpression','ParenthesizedLambdaExpression','AnonymousMethodExpression'}
_HEADERS = {'ForStatement','ForEachStatement','ForEachVariableStatement','UsingStatement',
            'FixedStatement','WhileStatement','DoStatement','CatchClause','SwitchSection',
            'SwitchExpressionArm','SwitchStatement','LockStatement'}
_MEMBER = {'field','method','property','event'}
_TYPE_NAMES = {'type','type_parameter','alias','namespace'}
_TYPE_WORD = re.compile(_NAME)
_TYPE_COMPONENT = re.compile('('+_NAME+r')(\s*::\s*)?')
_NAMESPACES = {'NamespaceDeclaration','FileScopedNamespaceDeclaration'}
_ACCESS = {'SimpleMemberAccessExpression','PointerMemberAccessExpression','MemberBindingExpression'}
_INC = {'PreIncrementExpression','PostIncrementExpression','PreDecrementExpression','PostDecrementExpression'}
_LITERAL_TYPES = {'TrueLiteralExpression':'bool','FalseLiteralExpression':'bool','StringLiteralExpression':'string',
                  'CharacterLiteralExpression':'char','InterpolatedStringExpression':'string',
                  'Utf8StringLiteralExpression':'ReadOnlySpan<byte>'}


class Binding:
    """Declaration location, written type and direct write information.

    writes includes initializations. ref_writes counts additional potential writes.
    """
    def __init__(self, kind, name, node, token, scope, typ=None, initial=False):
        self.kind, self.name, self.node, self.scope = kind, name, node, scope
        self.start, self.end = token.start, token.end
        self.type = typ
        self.expanded_type = typ
        self.initialized = bool(initial)
        self.writes = int(self.initialized)
        self.ref_writes = 0
        self.visible_from = 0
        self.visible_to = None
        self.inferred = None
        self.structure = None
        self.target = None
        self.value = None
        self.member_scope = None
        self.extension = None
        self.explicit = False
        self.is_static = False
        self.imports = ()
        self.symbol = None

    @property
    def span(self):
        return self.start, self.end

    @property
    def assigned_once(self):
        return self.initialized and self.writes==1 and self.ref_writes==0

    @property
    def declared_type(self):
        return self.type


class Scope:
    def __init__(self, kind, node, parent=None):
        self.kind, self.node, self.parent = kind, node, parent
        self.children = []
        self.bindings = []
        self.symbols = {}
        self.bases = []
        self.base_class = None
        self.static_imports = []
        self.namespaces = []
        self.error = None
        if parent:
            parent.children.append(self)

    def add(self, kind, node, typ=None, initial=False, token=None, name=None):
        t = token or node.identifier
        b = Binding(kind, name or t.value, node, t, self, typ, initial)
        self.bindings.append(b)
        self.symbols.setdefault(b.name, []).append(b)
        return b

    def walk(self):
        stack = [self]
        while stack:
            s = stack.pop()
            yield s
            stack.extend(reversed(s.children))

    def lookup(self, name, position=None):
        name = _decode(name)
        scope = self
        while scope:
            found = scope.find(name, position)
            if found:
                return found
            scope = scope.parent
        return None

    def find(self, name, pos=None, kinds=None, ordinary=False, arity=None, inherited=True):
        queue, seen = [self], set()
        for s in queue:
            if s in seen:
                continue
            seen.add(s)
            choices = s.symbols.get(name)
            if choices:
                valid = [b for b in choices if (kinds is None or b.kind in kinds)
                         and (arity is None or _matches_arity(b,arity))
                         and not (ordinary and b.node.kind in ('ConstructorDeclaration','DestructorDeclaration'))
                         and (pos is None or (b.visible_from<=pos and (b.visible_to is None or pos<b.visible_to)))]
                if valid:
                    if s.kind=='type':
                        valid = [b for b in valid if not b.explicit] or valid
                        # Explicit record members suppress the synthesized positional property.
                        valid = [b for b in valid if b.node.kind!='Parameter'] or valid
                    methods = [b for b in valid if b.kind=='method']
                    if methods:
                        return methods
                    if valid[0].kind in ('field','property','event'):
                        return valid[0]
                    return valid[-1]
            if inherited:
                for base in s.bases:
                    if s.node.kind=='InterfaceDeclaration' or base.node.kind!='InterfaceDeclaration':
                        queue.append(base)
        return None

    def resolve(self, identifier):
        if isinstance(identifier,str):
            return self.lookup(identifier)
        return resolve(identifier)


def resolve(identifier, include_candidates=False):
    """Resolve a simple name after scopes(root).

    Ordinary lookup excludes values rejected in type positions. Diagnostic
    clients can opt in to rejected type and method-arity candidates.
    """
    return identifier.binding or (identifier.candidate if include_candidates else None)


def _first(item):
    return item[0] if isinstance(item,list) else item


def _arity(n):
    return len(n.children[0].children) if n.kind=='GenericName' else 0


def _matches_arity(b,arity):
    # A generic method may be inferred, a generic type may not.
    if b.kind in ('local','parameter','range_variable') or not arity and b.kind!='type':
        return True
    return b.kind in ('type','method','local_function') and len(_type_params(b.node))==arity


class _Sequence:
    # A projected anonymous type or named tuple has no reusable source spelling.
    __slots__ = ('element','key')

    def __init__(self,element,key=None):
        self.element = element
        self.key = key


def _type_parts(s):
    """Split generic arguments or tuple elements at outer commas."""
    if not isinstance(s,str):
        return []
    s = s.rstrip('?')
    start = 1 if s.startswith('(') else s.find('<')+1
    if not start:
        return []
    result, level = [], 0
    for i in range(start,len(s)):
        ch = s[i]
        if level==0 and ch in ',>)':
            result.append(s[start:i].strip())
            start = i+1
            if ch!=',':
                break
        elif ch in '<([':
            level += 1
        elif ch in '>)]':
            level -= 1
    return result


def _simple_type_name(s):
    if not isinstance(s,str) or not s:
        return ''
    name = s.split('<',1)[0].strip(' ?[]*&').replace('::','.')
    return _decode(name.rsplit('.',1)[-1].split(' ')[-1])


def _element_type(s):
    if isinstance(s,_Sequence):
        return s.element
    if isinstance(s,str) and s:
        s = s.rstrip('?')
        if s.endswith(']'):
            return s.rsplit('[',1)[0]
        if s.endswith('*'):
            return s[:-1].rstrip()
        if '<' in s and s.endswith('>'):
            return s[s.index('<')+1:-1].strip()
        if s=='string':
            return 'char'
    return None


def _number_type(literal):
    s = literal.lower().replace('_','')
    if not s.startswith(('0x','0b')):
        if s[-1:] in ('d','f','m'):
            return {'d':'double','f':'float','m':'decimal'}[s[-1]]
        if '.' in s or 'e' in s:
            return 'double'
    digits = s.rstrip('lu')
    suffix = s[len(digits):]
    if len(digits)>80:
        return None
    try:
        v = int(digits, 0 if digits.startswith(('0x','0b')) else 10)
    except ValueError:
        return None
    if 'l' not in suffix:
        if v<2**31 and 'u' not in suffix:
            return 'int'
        if v<2**32:
            return 'uint'
    return 'long' if v<2**63 and 'u' not in suffix else 'ulong'


def _type_text(t, source):
    while t and t.kind in ('RefType','ScopedType'):
        t = t.children[0]
    return t.text(source) if t else None


def _stated_type(n, source):
    if not n:
        return None
    while n.kind in ('ParenthesizedExpression','SuppressNullableWarningExpression','RefExpression',
                     'CheckedExpression','UncheckedExpression','UnaryMinusExpression','UnaryPlusExpression'):
        n = n.children[0]
    k = n.kind
    if k in _LITERAL_TYPES:
        return _LITERAL_TYPES[k]
    if k=='NumericLiteralExpression':
        return _number_type(n.text(source))
    if k in ('ObjectCreationExpression','CastExpression','DefaultExpression'):
        return _type_text(n.children[0],source)
    if k=='AsExpression':
        return _type_text(n.children[-1],source)
    if k=='ArrayCreationExpression':
        t = n.children[0]
        return t.children[0].text(source)+''.join('['+','*(len(r.children)-1)+']' for r in t.children[1:])
    if k=='ImplicitArrayCreationExpression' and n.children and n.children[0].children:
        items = n.children[0].children
        typ = _stated_type(items[0],source)
        if typ and all(_stated_type(item,source)==typ for item in items[1:]):
            rank = source[n.start:n.children[0].start].count(',')
            return typ+'['+','*rank+']'
    return None


class _Binder:
    def __init__(self, tree):
        self.tree, self.source = tree, tree.source or ''
        self.root = Scope('compilation_unit',tree)
        self.parents = {}
        self.owner = {}
        self.types = {}
        self.type_arities = {}
        self.qualified_types = {}
        self.paths = {self.root:''}
        self.extensions = {}
        self.bases = []
        self.base_names = set()
        self.invalid_bases = set()
        self.type_nodes = []
        self.declarations = {}
        self.info = {}
        self.aliases = set()
        self.imports = []
        self.tuples = {}
        self.tuple_text = {}
        self.tuple_collections = {}
        self.tuple_values = {}
        self.anonymous = {}
        self.global_scope = None

    def type_of(self, n):
        return _type_text(n.child('type'),self.source)

    def declare(self, scope, kind, node, typ=None, initial=False, **kwargs):
        b = scope.add(kind,node,typ,initial,**kwargs)
        self.declarations[node] = b
        if kind in _MEMBER:
            outer = self.parents[self.parents[node]] if node.kind=='VariableDeclarator' else node
            b.is_static = node.kind=='EnumMemberDeclaration' or outer.start in self.tree.static_starts
        return b

    def implicit(self, scope, node, text, kind, typ=None, name=None):
        # Accessor keywords can be preceded by attributes and accessibility modifiers.
        last = node.children[-1].start if node.children and node.children[-1].role=='body' else node.end
        pos = self.source.rfind(text,node.start,last)
        if pos<node.start:
            pos = node.start
        t = Token('',pos,pos+len(text),node.line,node.col,text)
        return self.declare(scope,kind,node,typ,True,token=t,name=name)

    def enter(self, n, s, parent):
        k = n.kind
        pk = parent.kind if parent else ''
        if pk=='JoinClause':
            # The inner collection is evaluated outside the query. Only the
            # new range variable is visible on the right of equals.
            if n.role=='source':
                s = s.parent
            elif n.role=='right':
                s = Scope('join_key',n,s.parent)
                join = self.declarations[parent]
                s.symbols[join.name] = [join]
        if k in _NAMESPACES:
            for part in walk(n.children[0]):
                if part.kind not in _SIMPLE:
                    continue
                key = ('namespace',s,part.name)
                if key not in self.qualified_types:
                    b = self.declare(s,'namespace',part)
                    b.member_scope = self.qualified_types[key] = Scope('namespace',n,s)
                    self.paths[b.member_scope] = self.paths.get(s,'')+part.name+'.'
                s = self.qualified_types[key]
        elif k in _TYPES:
            b = self.declare(s,'type',n)
            arity = n.child('type_parameters')
            key = (s,n.name,len(arity.children) if arity else 0)
            if key not in self.qualified_types:
                self.qualified_types[key] = Scope('type',n,s)
                self.paths[self.qualified_types[key]] = self.paths.get(s,'')+n.name+'.'
            s = self.qualified_types[key]
            self.types.setdefault(n.name,s)
            self.type_arities.setdefault(key[1:],s)
            b.member_scope = s
            if k=='DelegateDeclaration':
                self.declare(s,'method',n,name='Invoke')
            if k!='EnumDeclaration' and n.child('bases'):
                for base in n.child('bases').children:
                    root = base.children[0]
                    self.bases.append((s,root))
                    while root.kind in ('QualifiedName','AliasQualifiedName'):
                        root = root.children[0]
                    self.base_names.add(root)
        elif k in ('UsingDirective','ExternAliasDirective') and n.identifier:
            b = self.declare(s,'alias',n)
            b.target = self.type_of(n)
            if pk in _NAMESPACES:
                b.visible_from,b.visible_to = parent.start,parent.end
            self.aliases.add(n.name)
        elif k=='UsingDirective':
            self.imports.append((s,n))
        elif k=='GlobalStatement':
            if self.global_scope is None:
                self.global_scope = Scope('top_level',n,s)
            s = self.global_scope
        elif k in _FUNCTIONS or k in _PROPERTIES:
            local = k=='LocalFunctionStatement'
            kind = ('local_function' if local else 'event' if k=='EventDeclaration' else
                    'property' if k in _PROPERTIES else 'method')
            b = self.declare(s,kind,n,self.type_of(n) if kind=='property' else None,kind=='property' and n.child('initializer'))
            b.target = self.type_of(n)
            b.explicit = bool(n.child('ExplicitInterfaceSpecifier'))
            ps = n.child('parameters')
            if ps and ps.children and re.search(r'\bthis\b',ps.children[0].text(self.source)):
                b.extension = self.type_of(ps.children[0])
                self.extensions.setdefault(b.name,[]).append(b)
            s = Scope(kind if local else 'member',n,s)
            b.member_scope = s
        elif k.endswith('AccessorDeclaration'):
            s = Scope('accessor',n,s)
            if k!='GetAccessorDeclaration':
                tag = k[:-len('AccessorDeclaration')].lower()
                self.implicit(s,n,tag,'parameter',self.type_of(s.parent.node),'value')
        elif k=='Parameter' and n.identifier:
            typ = self.type_of(n)
            if n.name=='_' and pk=='ParameterList' and sum(x.name=='_' for x in parent.children)>1:
                return s
            self.declare(s,'parameter',n,typ,True)
            if s.node.kind in ('RecordDeclaration','RecordStructDeclaration'):
                self.declare(s,'property',n,typ,True)
        elif k=='TypeParameter':
            self.declare(s,'type_parameter',n)
        elif k=='TypeParameterConstraintClause':
            candidates = s.symbols.get(n.children[0].name,())
            for item in n.children[1:]:
                if item.kind=='TypeConstraint' and candidates:
                    candidates[-1].target = self.type_of(item)
                    break
        elif k=='VariableDeclarator':
            outer = self.parents[parent]
            kind = ('field' if outer.kind=='FieldDeclaration' else
                    'event' if outer.kind=='EventFieldDeclaration' else 'local')
            typ = self.type_of(parent)
            if kind=='field' and n.child('arguments') and typ:
                typ += '*'
            init = n.child('initializer')
            val = init.children[0] if init else None
            if typ=='var' and kind=='local':
                typ = _stated_type(val,self.source)
            b = self.declare(s,kind,n,typ if kind!='event' else None,init)
            b.value = val
            b.target = self.type_of(parent) if kind=='event' else typ
        elif k=='EnumMemberDeclaration':
            self.declare(s,'field',n,s.node.name,True)
        elif k=='TupleType':
            tup = self.tuples[n] = Scope('tuple',n,s)
            text = self.expand(n.text(self.source),s)
            self.tuple_text[text] = tup if text not in self.tuple_text else None
            for i,element in enumerate(n.children,1):
                default = 'Item'+str(i)
                b = self.declare(tup,'field',element,self.type_of(element),True,
                                 token=element.identifier or element.children[0],name=element.name or default)
                if b.name!=default:
                    tup.symbols.setdefault(default,[b])
        elif k in _LAMBDAS:
            s = Scope('lambda',n,s)
        elif k=='Block':
            s = Scope('block',n,s)
        elif k=='LabeledStatement':
            self.declare(s,'label',n)
        elif k in _HEADERS:
            s = Scope(k,n,s)
            if k=='ForEachStatement':
                typ = self.type_of(n)
                b = self.declare(s,'local',n,None if typ=='var' else typ,True)
                b.visible_from = n.child('collection').end
                b.value = n.child('collection')
        elif k=='CatchDeclaration' and n.identifier:
            self.declare(s,'local',n,self.type_of(n),True)
        elif k=='SingleVariableDesignation':
            typ = self.type_of(parent)
            if typ=='var':
                typ = None
            self.declare(s,'local',n,typ,True)
        elif k=='QueryExpression':
            s = Scope('query',n,s)
        elif k=='QueryContinuation':
            while s.kind=='query':
                s = s.parent
            s = Scope('query',n,s)
            b = self.declare(s,'range_variable',n)
            b.value = parent.children[-2].children[0]
        elif k in ('FromClause','LetClause','JoinClause','JoinIntoClause'):
            b = self.declare(s,'range_variable',n)
            b.target = self.type_of(n)
            b.value = n.child('source') or n.child('value')
            if k=='JoinIntoClause':
                b.value = parent.child('source')
            b.visible_from = n.end
            if k=='JoinClause':
                b.visible_from = n.child('right').start
                if n.children[-1].kind=='JoinIntoClause':
                    b.visible_to = n.end
        elif k=='TupleExpression':
            tuple_scope = Scope('tuple',n,s)
            self.anonymous[n] = tuple_scope
            for i,arg in enumerate(n.children,1):
                value = arg.children[-1]
                label = arg.child('name')
                token = (label.children[0].identifier if label else
                         value.identifier if value.kind in _SIMPLE else
                         value.children[-1].identifier if value.kind in _ACCESS else None)
                default = 'Item'+str(i)
                b = self.declare(tuple_scope,'field',arg,initial=True,token=token or value,
                                 name=token.value if token else default)
                if not label and value.kind in _ACCESS:
                    # Roslyn locates an inferred tuple name at the full projection.
                    b.start,b.end = value.start,value.end
                b.value = value
                if label:
                    self.declarations[label.children[0]] = b
                if b.name!=default:
                    tuple_scope.symbols.setdefault(default,[b])
        elif k=='AnonymousObjectCreationExpression':
            self.anonymous[n] = Scope('anonymous',n,s)
        elif k=='AnonymousObjectMemberDeclarator':
            v = n.children[-1]
            label = n.children[0].children[0] if n.children[0].kind=='NameEquals' else None
            target = label or (v.children[-1] if v.kind in _ACCESS else v)
            if target.identifier:
                b = self.declare(self.anonymous[parent],'property',n,None,True,token=target.identifier)
                b.value = v
                if label:
                    self.declarations[label] = b
        return s

    def expand(self,text,s,pos=None,annotation=None):
        """Decode type names and substitute only aliases in the lexical scope."""
        if not text or not self.aliases and '\\' not in text and '@' not in text and text.isascii():
            return text
        labels = set()
        if annotation and '(' in text:
            labels = {n.identifier.start-annotation.start for n in walk(annotation)
                      if n.kind=='TupleElement' and n.identifier}

        def replace(m):
            word = _decode(m[1])
            separator = m[2] or ''
            if word in self.aliases and m.start() not in labels and not text[:m.start()].rstrip().endswith(('.', '::')):
                scope = s
                while scope:
                    b = scope.find(word,s.node.start if pos is None else pos,_TYPE_NAMES)
                    if b:
                        if b.kind=='alias' and b.target:
                            target = _TYPE_WORD.sub(lambda t:_decode(t[0]),b.target)
                            # The alias contributes a namespace prefix. Preserve
                            # any global:: qualification in the target itself.
                            return target+('.' if separator else '')
                        break
                    scope = scope.parent
            return word+separator
        return _TYPE_COMPONENT.sub(replace,text)

    def type_scope(self, text, s=None, pos=None):
        if not isinstance(text,str) or not text:
            return None
        if pos is None:
            pos = s.node.start if s else 0
        if s:
            text = self.expand(text,s,pos)
        text = text.strip().rstrip('?')
        if text.startswith('(') and text.endswith(')'):
            return self.tuple_text.get(text)
        if text.endswith(']'):
            return None
        base = text.rstrip(' ?*')
        if '<' in base:
            base = _shape(base)[0]
        absolute = base.startswith('global::')
        parts = []
        for word in re.split(r'\s*(?:\.|::)\s*',base.removeprefix('global::')):
            part,sep,count = word.partition('#')
            parts.append((_decode(part.strip()),int(count) if sep and count.isdecimal() and len(count)<9 else 0))
        name,arity = parts[-1]
        if absolute or len(parts)>1:
            # A qualified receiver must follow the actual namespace/type chain.
            scope = self.root if absolute else s or self.root
            while scope:
                target = scope
                for part,count in parts:
                    b = target.find(part,kinds=('type','namespace'),arity=count)
                    if not b or not b.member_scope:
                        target = None
                        break
                    target = b.member_scope
                if target:
                    return target
                scope = scope.parent
            return None
        if s is None:
            return self.type_arities.get((name,arity))
        imported = []
        while s:
            b = s.find(name,kinds=('type','namespace'),arity=arity)
            if b:
                return b.member_scope
            match = None
            for directive,ns in s.namespaces:
                owner = self.parents[directive]
                if not owner.start<=pos<owner.end:
                    continue
                b = ns.find(name,kinds=('type','namespace'),arity=arity)
                if b:
                    if match and match is not b.member_scope:
                        return None
                    match = b.member_scope
            if match:
                return match
            for directive,_,target in s.static_imports:
                owner = self.parents[directive]
                if target and owner.start<=pos<owner.end:
                    imported.append(target)
            s = s.parent
        for target in imported:
            nested = target.find(name,kinds=('type',),arity=arity)
            if nested:
                return nested.member_scope
        return None

    def containing_type(self, s):
        while s and s.kind!='type':
            s = s.parent
        return s

    def lookup(self, s, n, type_only=False):
        name = n.name
        arity = _arity(n)
        if n in self.base_names:
            # A base list is outside the member declaration space of the
            # type being defined. Its type parameters are still in scope.
            own = s.find(name,n.start,('type_parameter',),arity=arity)
            if own:
                return own
            s = s.parent
        imports = []
        while s:
            if not type_only and s.kind=='type' and name in s.symbols:
                param = s.find(name,n.start,('parameter',))
                if param:
                    p = self.parents[n]
                    while p and p.kind not in _FUNCTIONS | _PROPERTIES | _TYPES and p.kind not in (
                            'PrimaryConstructorBaseType','FieldDeclaration','EventFieldDeclaration'):
                        p = self.parents.get(p)
                    if p and (p.kind in ('PrimaryConstructorBaseType','FieldDeclaration','EventFieldDeclaration') or
                              p.kind=='PropertyDeclaration' and p.child('initializer') and
                              n.start>=p.child('initializer').start):
                        return param
            # Constructors aren't ordinary members. Filtering them *during*
            # base lookup lets an inherited name win before any static import.
            found = s.find(name,n.start,_TYPE_NAMES if type_only else None,ordinary=True,arity=arity)
            if found and _first(found).kind=='label':
                found = s.find(name,n.start,_TYPE_NAMES | {'local','range_variable','parameter','local_function'})
            if found:
                return found
            match = None
            for directive,ns in s.namespaces:
                owner = self.parents[directive]
                if not owner.start<=n.start<owner.end:
                    continue
                found = ns.find(name,kinds=('type','namespace'),arity=arity)
                if found:
                    if match and match.member_scope is not found.member_scope:
                        return None
                    match = found
            if match:
                return match
            for entry in s.static_imports:
                directive = entry[0]
                owner = self.parents[directive]
                if owner.start<=n.start<owner.end and not directive.start<=n.start<directive.end:
                    imports.append(entry)
            s = s.parent
        if not imports:
            return None
        matches = []
        extension_only = False
        for directive,text,scope in imports:
            if scope:
                found = scope.find(name,kinds={'type'} if type_only else _MEMBER | {'type'},arity=arity)
                for b in found if isinstance(found,list) else [found]:
                    # using static makes extensions available for reduced
                    # member access, never for an unqualified invocation.
                    if b and b.extension:
                        extension_only = True
                    elif b and (b.kind=='type' or b.is_static):
                        matches.append(b)
        if matches:
            return matches if matches[0].kind=='method' else matches[0]
        if extension_only and all(scope for _,_,scope in imports):
            return None
        if name=='var' and type_only:
            return None
        directive = imports[0][0]
        result = Binding('static_import',name,directive,directive.child('type'),self.owner[directive])
        result.imports = tuple(dict.fromkeys(text for _,text,_ in imports))
        return result

    def member(self, target, name, context=None, node=None):
        """Member access never searches the surrounding lexical scope."""
        if not target:
            return None
        sc = target if isinstance(target,Scope) else self.type_scope(target,context)
        if sc:
            kinds = {'namespace','type'} if sc.kind in ('namespace','compilation_unit') else _MEMBER | {'type'}
            b = sc.find(name,kinds=kinds,arity=_arity(node) if node else None,ordinary=True)
            if b:
                return b
            if node and _arity(node):
                node.candidate = sc.find(name,kinds=('method',),ordinary=True)
        # Only extension methods compatible with a known receiver participate.
        options = []
        for b in self.extensions.get(name,()):
            if node and not _matches_arity(b,_arity(node)):
                continue
            if context and not self.extension_visible(b,context):
                continue
            if node:
                access = self.parents[node]
                call = self.parents.get(access)
                if call and call.kind=='InvocationExpression' and call.children[0] is access:
                    ps = b.node.child('parameters').children[1:]
                    count = len(call.children[1].children)
                    last = ps[-1].child('type') if ps else None
                    variadic = bool(last and 'params' in self.source[ps[-1].start:last.start].split())
                    required = sum(not p.child('initializer') for p in ps)-int(variadic)
                    if count<required or count>len(ps) and not variadic:
                        continue
            receiver = self.type_scope(b.extension,b.scope)
            if receiver and sc and (receiver is sc or receiver in sc.bases):
                options.append(b)
            elif isinstance(target,str) and self.extension_matches(b,target):
                options.append(b)
        return options or None

    def extension_visible(self,b,context):
        pos = context.node.start
        while context:
            if context is b.scope.parent:
                return True
            for directive,namespace in context.namespaces:
                block = self.parents[directive]
                if namespace is b.scope.parent and block.start<=pos<block.end:
                    return True
            for directive,_,target in context.static_imports:
                block = self.parents[directive]
                if target is b.scope and block.start<=pos<block.end:
                    return True
            context = context.parent
        return False

    def extension_matches(self,b,target):
        formal = self.expand(b.extension,b.scope)
        if not formal:
            return False
        if formal.rstrip('?')==target.rstrip('?'):
            return True
        outer = _simple_type_name(formal)
        if '<' in formal and '<' in target and outer==_simple_type_name(target):
            return True
        if outer=='IEnumerable' and (target.endswith('[]') or _simple_type_name(target) in (
                'List','IList','ICollection','IReadOnlyList','IReadOnlyCollection','HashSet')):
            return True
        if outer=='IEnumerable':
            receiver = self.type_scope(target)
            if receiver:
                for container,base in self.bases:
                    if container is receiver and _simple_type_name(base)=='IEnumerable':
                        base = self.substitute(container,target,base)
                        if _type_parts(base)==_type_parts(formal):
                            return True
        return False

    def describe(self, b):
        b = _first(b)
        if not b:
            return None
        if b.kind in ('type','namespace'):
            return b.member_scope
        if b.kind=='method' and b.target:
            # The caller may be outside the namespace of a return type.
            # Carry that identity through a sequence or task result as well.
            def qualify(m):
                name = _decode(m[0])
                if name in self.types and not m.string[:m.start()].rstrip().endswith(('.', '::')):
                    sc = self.type_scope(name,b.scope)
                    if sc and sc.kind=='type' and sc.parent.kind=='namespace':
                        return self.paths[sc.parent]+name
                return name
            return _TYPE_WORD.sub(qualify,self.expand(b.target,b.scope))
        return b.expanded_type or b.inferred or b.target

    def sequence_element(self,t):
        if isinstance(t,str) and not t.endswith((']','*')):
            name = _simple_type_name(t)
            if name in ('Dictionary','IDictionary','IReadOnlyDictionary','ConcurrentDictionary') and '<' in t:
                return 'KeyValuePair'+t[t.index('<'):]
            if name=='IGrouping' and len(_type_parts(t))==2:
                return _type_parts(t)[1]
            collection = self.type_scope(t)
            if collection:
                if collection in self.tuple_collections:
                    return self.tuple_collections[collection]
                for container,base in self.bases:
                    if container is collection and _simple_type_name(base) in (
                            'IEnumerable','IAsyncEnumerable','IList','IReadOnlyList','ICollection','IReadOnlyCollection'):
                        t = self.substitute(collection,t,base)
                        break
        return _element_type(t)

    def pattern_input(self,n):
        depth = 0
        p = self.parents.get(n)
        value = None
        while p:
            if p.kind in ('IsPatternExpression','SwitchStatement','SwitchExpression'):
                value = self.info.get(p.children[0])
                break
            if p.kind=='RecursivePattern' and p.child('type'):
                value = self.type_of(p)
                break
            if p.kind=='ListPattern':
                depth += 1
            p = self.parents.get(p)
        for _ in range(depth):
            value = self.sequence_element(value)
        return value

    def argument_type(self,arg):
        args = self.parents[arg]
        call = self.parents.get(args)
        if not call or call.kind!='InvocationExpression':
            return None
        fn = call.children[0]
        method = _first(fn.children[-1].binding if fn.kind in _ACCESS else fn.binding)
        if not method or method.kind not in ('method','local_function'):
            return None
        ps = method.node.child('parameters')
        if not ps or not ps.children:
            return None
        index = args.children.index(arg) + int(bool(method.extension and fn.kind in _ACCESS))
        if arg.child('name'):
            name = arg.child('name').children[0].name
            param = next((p for p in ps.children if p.name==name),None)
        else:
            param = ps.children[min(index,len(ps.children)-1)]
        if not param:
            return None
        typ = self.type_of(param)
        if param.text(self.source).startswith('params '):
            typ = _element_type(typ)
        receiver = self.info.get(fn.children[0]) if fn.kind in _ACCESS else None
        if method.extension and method.member_scope:
            return self.method_type(method,fn,receiver,typ)
        return self.substitute(method.scope,receiver,typ)

    def method_type(self,b,fn,receiver,typ):
        if not typ:
            return None
        name = fn.children[-1] if fn.kind in _ACCESS else fn
        explicit = name.child('type_arguments')
        parameters = _type_params(b.node)
        if explicit and len(parameters)==len(explicit.children):
            values = dict(zip(parameters,(self.expand(c.text(self.source),self.owner[c]) for c in explicit.children)))
            return _sub(typ,values)
        if b.extension and isinstance(receiver,str):
            formal,actual = _type_parts(b.extension),_type_parts(receiver)
            if _simple_type_name(b.extension)=='IEnumerable':
                actual = [self.sequence_element(receiver)]
            values = {p:a for p,a in zip(formal,actual) if p in parameters and isinstance(a,str)}
            return _sub(typ,values)
        return typ

    def expected_type(self,n):
        elements = 0
        result = None
        parent = self.parents.get(n)
        while parent:
            k = parent.kind
            if k=='VariableDeclaration' or k=='PropertyDeclaration':
                result = self.type_of(parent)
                break
            if k=='SimpleAssignmentExpression':
                result = self.info.get(parent.children[0])
                break
            if k=='Argument':
                result = self.argument_type(parent)
                break
            if k in _FUNCTIONS:
                result = self.type_of(parent)
                break
            if k in ('ArrayCreationExpression','ObjectCreationExpression'):
                result = self.type_of(parent)
                break
            if k in ('ArrayInitializerExpression','CollectionExpression','CollectionInitializerExpression'):
                elements += 1
            elif k not in ('ExpressionElement','ReturnStatement','Block','EqualsValueClause',
                           'VariableDeclarator','ArrowExpressionClause','ConditionalExpression','ParenthesizedExpression',
                           'ImplicitObjectCreationExpression'):
                break
            parent = self.parents.get(parent)
        while elements and isinstance(result,str):
            result = _element_type(result)
            elements -= 1
        return result

    def infer_context(self,n,b):
        if n.kind=='Parameter' and b.scope.kind=='lambda' and not b.type:
            lam = b.scope.node
            arg = self.parents[lam]
            expected = self.expected_type(lam)
            if arg.kind.endswith('AssignmentExpression'):
                expected = self.info.get(arg.children[0])
            elif arg.kind=='CastExpression':
                expected = self.type_of(arg)
            index = lam.child('parameters').children.index(n) if lam.child('parameters') else 0
            sc = self.type_scope(expected,b.scope)
            if sc and sc.node.kind=='DelegateDeclaration':
                ps = sc.node.child('parameters')
                if ps and index<len(ps.children):
                    typ = self.type_of(ps.children[index])
                    b.inferred = self.substitute(sc,expected,self.expand(typ,sc))
                    return
            if _simple_type_name(expected) in ('Func','Action','Predicate','EventHandler'):
                args = _type_parts(expected)
                if _simple_type_name(expected)=='EventHandler':
                    args.insert(0,'object')
                if index<len(args):
                    b.inferred = args[index]
                    return
            if arg.kind=='Argument':
                call = self.parents.get(self.parents[arg])
                if call and call.kind=='InvocationExpression' and call.children[0].kind in _ACCESS:
                    fn = call.children[0]
                    recv = fn.children[0]
                    t = self.receiver(fn.children[-1],fn)
                    if not t and recv.kind in _ACCESS and recv.children[-1].name=='Enumerable':
                        t = self.info.get(call.children[1].children[0])
                    if isinstance(t,(str,_Sequence)):
                        b.inferred = self.sequence_element(t)
        if n.kind=='SingleVariableDesignation' and not b.type:
            group = self.parents[n]
            arg = self.parents.get(group)
            if group.kind in ('VarPattern','RecursivePattern'):
                b.inferred = self.pattern_input(n)
            if group.kind=='ParenthesizedVariableDesignation' and arg:
                assignment = self.parents.get(arg)
                if assignment and assignment.kind=='ForEachVariableStatement':
                    receiver = self.info.get(assignment.child('collection'))
                    result = self.sequence_element(receiver)
                    parts = _type_parts(result)
                    index = group.children.index(n)
                    if isinstance(result,Scope) and result.kind=='tuple' and index<len(result.bindings):
                        field = self.describe(result.bindings[index])
                        b.inferred = self.substitute(result.parent,receiver,field)
                    elif index<len(parts):
                        b.inferred = re.sub(r'\s+\w+$','',parts[index])
                if assignment and assignment.kind=='SimpleAssignmentExpression':
                    result = self.info.get(assignment.children[1])
                    if isinstance(result,Scope) and result.kind=='tuple':
                        index = group.children.index(n)
                        if index<len(result.bindings):
                            b.inferred = self.describe(result.bindings[index])
            if arg and arg.kind=='Argument' and arg.identifier and arg.identifier.text=='out':
                call = self.parents.get(self.parents[arg])
                if call and call.kind=='InvocationExpression':
                    fn = call.children[0]
                    b.inferred = self.argument_type(arg)
                    if fn.kind=='SimpleMemberAccessExpression' and fn.children[-1].name=='TryGetValue':
                        t = self.info.get(fn.children[0])
                        recv = fn.children[0]
                        name_node = recv.children[-1] if recv.kind in _ACCESS else recv
                        b.structure = self.tuple_values.get(_first(name_node.binding))
                        if len(_type_parts(t))==2:
                            name = _type_parts(t)[1]
                            constraint = _first(b.scope.lookup(name))
                            b.inferred = constraint.target if constraint and constraint.kind=='type_parameter' else name

    def info_for(self,n):
        k = n.kind
        if k in _SIMPLE:
            if n.identifier.kind=='GlobalKeyword':
                return self.root
            if n.name=='Clients' and (not n.binding or _first(n.binding).kind=='static_import'):
                owner = self.containing_type(self.owner[n])
                for container,base in self.bases:
                    if container is owner and _simple_type_name(base)=='Hub' and '<' in base:
                        return 'IHubCallerClients'+base[base.index('<'):]
            if k=='GenericName' and n.binding and _first(n.binding).kind=='type':
                if (_first(n.binding).scope.kind=='type' or
                        self.parents[n].kind in ('QualifiedName','AliasQualifiedName')):
                    return _first(n.binding).member_scope
                return self.expand(n.text(self.source),self.owner[n])
            if n.binding and _first(n.binding).structure:
                return _first(n.binding).structure
            return n.resolved_type or self.describe(n.binding)
        if k in ('ThisExpression','BaseExpression'):
            s = self.containing_type(self.owner[n])
            if k=='BaseExpression':
                return s.base_class if s else None
            return s
        if k in ('AnonymousObjectCreationExpression','TupleExpression'):
            return self.anonymous[n]
        if k in ('ParenthesizedExpression','SuppressNullableWarningExpression','Argument','RefExpression'):
            return self.info.get(n.children[-1])
        if k=='SimpleMemberAccessExpression' and not n.children[-1].binding:
            recv = self.info.get(n.children[0])
            member = n.children[-1].name
            if isinstance(recv,_Sequence) and member=='Key':
                return recv.key
            typ = _simple_type_name(recv)
            if (member=='Current' and typ in ('IEnumerator','IAsyncEnumerator') or
                member=='Value' and typ in ('IOptions','IOptionsSnapshot','Nullable') or
                typ in ('IHubCallerClients','IHubClients') and member in
                ('All','Caller','Others','Client','Clients','Group','Groups','User','Users','OthersInGroup')):
                return _element_type(recv)
            if member=='Reader' and typ=='Channel' and '<' in recv:
                return 'ChannelReader'+recv[recv.index('<'):]
        if k in _ACCESS or k in ('ConditionalAccessExpression','QualifiedName','AliasQualifiedName'):
            return self.info.get(n.children[-1])
        if k=='ImplicitObjectCreationExpression':
            return self.expected_type(n)
        if k=='ImplicitArrayCreationExpression' and n.children[0].children:
            stated = _stated_type(n,self.source)
            if stated:
                return stated
            items = n.children[0].children
            first = self.info.get(items[0])
            if first and all(self.info.get(c)==first for c in items[1:]):
                return _Sequence(first)
        if k=='QueryExpression':
            body = n.children[-1]
            while body.children[-1].kind=='QueryContinuation':
                body = body.children[-1].children[0]
            clause = body.children[-1]
            if clause.children:
                return _Sequence(self.info.get(clause.children[0]))
        if k in ('AddExpression','SubtractExpression','MultiplyExpression','DivideExpression'):
            left = self.info.get(n.children[0])
            op = self.source[n.children[0].end:n.children[1].start].strip()
            method = _first(self.member(left,op,self.owner[n]))
            if method:
                return method.target
        if k=='InvocationExpression':
            fn = n.children[0]
            if fn.kind in ('SimpleMemberAccessExpression','MemberBindingExpression'):
                receiver = self.receiver(fn.children[-1],fn)
                method = fn.children[-1].name
                binding = _first(fn.children[-1].binding)
                if binding and binding.kind=='method' and binding.member_scope and binding.target:
                    if fn.children[-1].kind=='GenericName' or binding.extension:
                        result = self.method_type(binding,fn,receiver,binding.target)
                        if result!=binding.target:
                            return result
                    params = binding.node.child('parameters')
                    tp = binding.node.child('type_parameters')
                    if tp and params and len(tp.children)==1 and binding.target==tp.children[0].name:
                        for param,arg in zip(params.children,n.children[1].children):
                            formal = self.type_of(param)
                            if formal==binding.target:
                                return self.info.get(arg)
                            if _element_type(formal)==binding.target:
                                return self.sequence_element(self.info.get(arg))
                if method=='Select' and n.children[-1].children:
                    selector = n.children[-1].children[0].children[-1]
                    projection = self.info.get(selector.child('body'))
                    if projection:
                        return _Sequence(projection)
                if isinstance(receiver,(str,_Sequence)):
                    element = self.sequence_element(receiver)
                    if binding and binding.kind=='method' and binding.target and isinstance(receiver,str):
                        if binding.extension and not binding.structure and _simple_type_name(receiver)==_simple_type_name(binding.extension):
                            return self.substitute(binding.member_scope,receiver,binding.target,True)
                        if self.type_scope(receiver) is binding.scope and not binding.structure:
                            return self.substitute(binding.scope,receiver,binding.target)
                    if method=='GroupBy' and element:
                        return _Sequence(_Sequence(element))
                    if method=='ReadAllAsync' and _simple_type_name(receiver)=='ChannelReader':
                        return _Sequence(element)
                    if method in ('OrderBy','OrderByDescending','Where','ThenBy','Skip','Take','AsEnumerable','ConfigureAwait',
                                  'DefaultIfEmpty','WithCancellation','FindAll','Distinct'):
                        return receiver
                    if method in ('First','Last','FirstOrDefault','LastOrDefault','Single','SingleOrDefault','ElementAt','Find'):
                        return element
                    if method in ('GetEnumerator','GetAsyncEnumerator') and isinstance(element,str):
                        return 'I'+method[3:]+'<'+element+'>'
                    if method in ('ToList','ToArray') and element:
                        if not isinstance(element,str):
                            return receiver
                        return element+'[]' if method=='ToArray' else 'List<'+element+'>'
                    # An inapplicable extension is not a binding. If its only
                    # possible return type is exactly the known receiver type,
                    # retain that type for subsequent calls in the chain.
                    extensions = self.extensions.get(method)
                    if not binding and extensions and all(b.target==receiver for b in extensions):
                        return receiver
            return self.info.get(fn)
        if k=='ElementBindingExpression':
            parent = self.conditional_parent(n)
            return _element_type(self.info.get(parent.children[0])) if parent else None
        if k in ('ElementAccessExpression','AwaitExpression'):
            t = self.info.get(n.children[0])
            if k=='ElementAccessExpression' and n.children[1].children and n.children[1].children[0].children[-1].kind=='RangeExpression':
                return t
            if k=='ElementAccessExpression':
                indexer = _first(self.member(t,'this',self.owner[n]))
                if indexer:
                    return self.describe(indexer)
            return _element_type(t)
        if k in ('WithExpression','CoalesceExpression'):
            return self.info.get(n.children[0])
        if k=='ConditionalExpression':
            return self.info.get(n.children[1])
        if k=='PredefinedType':
            return n.text(self.source)
        return _stated_type(n,self.source)

    def conditional_parent(self,n):
        while n in self.parents:
            p = self.parents[n]
            if p and p.kind=='ConditionalAccessExpression' and n.role=='when_not_null':
                return p
            n = p
        return None

    def receiver(self, n, parent):
        p = self.parents.get(parent)
        if parent.kind in _ACCESS:
            if parent.kind=='MemberBindingExpression':
                p = self.conditional_parent(parent)
                return self.info.get(p.children[0]) if p else None
            return self.info.get(parent.children[0])
        if parent.kind=='NameColon' and p:
            if p.kind=='Subpattern':
                return self.pattern_input(p)
        if parent.kind=='SimpleAssignmentExpression' and p:
            creation = self.parents.get(p)
            if creation:
                if creation.kind=='WithExpression':
                    return self.info.get(creation.children[0])
                if creation.kind=='ImplicitObjectCreationExpression':
                    return self.expected_type(creation)
                return self.type_of(creation)
        return None

    def named_argument(self,n,arg):
        call = self.parents.get(self.parents.get(arg))
        if not call:
            return None
        candidates = []
        if call.kind=='InvocationExpression':
            fn = call.children[0]
            while fn.kind in ('ParenthesizedExpression','SuppressNullableWarningExpression'):
                fn = fn.children[0]
            bindings = fn.children[-1].binding if fn.kind in _ACCESS else fn.binding
            for b in bindings if isinstance(bindings,list) else [bindings]:
                if b and b.kind in ('method','local_function'):
                    candidates.append(b.node)
        else:
            if call.kind in ('ThisConstructorInitializer','BaseConstructorInitializer'):
                sc = self.containing_type(self.owner[n])
                if call.kind=='BaseConstructorInitializer':
                    sc = sc.base_class if sc else None
            elif call.kind in ('ObjectCreationExpression','ImplicitObjectCreationExpression',
                               'PrimaryConstructorBaseType','Attribute'):
                text = self.type_of(call) or self.expected_type(call)
                sc = self.type_scope(text,self.owner[n])
                if not sc and text and call.kind=='Attribute':
                    sc = self.type_scope(text+'Attribute',self.owner[n])
            elif call.kind=='ElementAccessExpression':
                r = self.info.get(call.children[0])
                sc = r if isinstance(r,Scope) else self.type_scope(r,self.owner[n])
            else:
                return None
            if sc:
                if call.kind=='ElementAccessExpression':
                    candidates.extend(b.node for b in sc.symbols.get('this',()))
                else:
                    candidates.append(sc.node)
                    candidates.extend(b.node for b in sc.symbols.get(sc.node.name,())
                                      if b.node.kind=='ConstructorDeclaration')
        matches = []
        for decl in candidates:
            b = self.named_parameter(decl,n.name)
            if b:
                matches.append(b)
        return matches if len(matches)>1 else _first(matches or None)

    def named_parameter(self,decl,name):
        parameters = decl.child('parameters')
        if parameters:
            for param in parameters.children:
                if param.name==name:
                    return next((b for b in self.owner[param].symbols.get(name,())
                                 if b.node is param and b.kind=='parameter'),None)

    def attribute_scope(self,sc):
        seen = set()
        while sc and sc not in seen:
            seen.add(sc)
            if sc.node.kind!='ClassDeclaration':
                return False
            if not sc.base_class:
                bases = sc.node.child('bases')
                if bases:
                    base = self.expand(bases.children[0].children[0].text(self.source),sc)
                    return base.replace('global::','') in ('Attribute','System.Attribute')
            sc = sc.base_class
        return False

    def bind_name(self,n,s):
        p = self.parents[n]
        k = p.kind
        outer = self.parents.get(p)
        n.candidate = None
        if n in self.invalid_bases:
            return None
        if n in self.declarations:
            return self.declarations[n]
        if k=='GotoStatement':
            while s:
                b = s.find(n.name,kinds=('label',))
                if b:
                    return b
                s = s.parent
            return None
        if k=='NameEquals' and outer and outer.kind=='AttributeArgument':
            attr = self.parents.get(self.parents.get(outer))
            target = self.type_of(attr) if attr else None
            return self.member(self.types.get(_simple_type_name(target)+'Attribute') or target,n.name,s)
        if k=='NameEquals' or k in _NAMESPACES:
            return None
        if k in _ACCESS and n is p.children[0] and n.role=='IdentifierName':
            return self.member(self.pattern_input(n),n.name,s)
        if k=='NameColon' and outer and outer.kind in ('Argument','AttributeArgument'):
            return self.named_argument(n,outer)
        if (k in _ACCESS and n is p.children[-1] or k=='NameColon' or
                k=='SimpleAssignmentExpression' and n.role=='left' and outer and
                outer.kind in ('ObjectInitializerExpression','WithInitializerExpression')):
            target = self.receiver(n,p)
            if isinstance(target,str) and target.isidentifier() and target not in _BUILTIN:
                parameter = _first(s.lookup(target))
                if parameter and parameter.kind=='type_parameter' and parameter.target:
                    target = parameter.target
            return self.member(target,n.name,s,n)
        if k in ('QualifiedName','AliasQualifiedName') and n is p.children[-1]:
            target = self.info.get(p.children[0])
            sc = target if isinstance(target,Scope) else self.type_scope(target,s)
            if sc and outer and outer.kind=='IsExpression':
                return sc.find(n.name,kinds=_MEMBER | {'type'})
            if not sc and p.children[0].candidate:
                n.candidate = self.member(self.describe(p.children[0].candidate),n.name,s)
            return sc.find(n.name,kinds=('type','namespace'),arity=_arity(n)) if sc else None
        if k=='Attribute':
            alias = self.lookup(s,n,True)
            if alias and alias.kind=='alias':
                return alias
            for suffix in ('','Attribute') if not n.identifier.text.startswith('@') else ('',):
                text = n.name+suffix+self.source[n.identifier.end:n.end]
                sc = self.type_scope(text,s)
                if self.attribute_scope(sc):
                    ctors = [b for b in sc.symbols.get(sc.node.name,()) if b.node.kind=='ConstructorDeclaration']
                    return ctors or Binding('method',sc.node.name,sc.node,sc.node.identifier,sc)
            return alias if alias and alias.kind=='static_import' else None
        typ = (n.role in ('type','return_type','element_type') or
               k in ('TypeArgumentList','NullableType','PointerType','QualifiedName','AliasQualifiedName',
                     'TypeParameterConstraintClause','TypePattern') or
               k in ('AsExpression','IsExpression') and n.role=='right')
        found = self.lookup(s,n,typ)
        if typ and not found:
            # Roslyn's diagnostic record can name the value that failed a
            # type lookup. Keep this separate from the binding and data flow.
            if k=='VariableDeclaration' and n.identifier.text=='var':
                init = p.children[1].child('initializer')
                if init and init.children[0].kind=='CastExpression':
                    n.candidate = init.children[0].children[0].candidate
                previous = _first(self.lookup(s,n))
                if previous and previous.kind=='local' and previous.start<n.start:
                    n.candidate = previous
            else:
                rejected = self.lookup(s,n)
                if rejected and _first(rejected).kind in _MEMBER | {'local','range_variable','parameter','local_function'}:
                    n.candidate = rejected
        if not typ and k=='SimpleMemberAccessExpression' and n is p.children[0] and found:
            # A value and its type can share a name. Only access to a static
            # member of that same type selects the type over the value.
            b = _first(found)
            if b.kind in ('parameter','local','field','property','range_variable'):
                value_type = self.describe(b)
                t = value_type if isinstance(value_type,Scope) else self.type_scope(value_type,s)
                if t and (t.node.name==n.name or n.name in self.aliases):
                    candidate = _first(t.find(p.children[-1].name,kinds=_MEMBER | {'type'}))
                    if candidate and (candidate.is_static or candidate.kind=='type'):
                        type_name = self.lookup(s,n,True)
                        if type_name and (type_name.member_scope is t or
                                type_name.kind=='alias' and self.type_scope(type_name.target,s) is t):
                            return type_name
        return found

    def reference_type(self,n):
        """Substitute the receiver's type arguments without changing the declaration."""
        b = _first(n.binding)
        if not b or not b.type:
            return None
        text = b.expanded_type
        if isinstance(n.binding,list) and any(x.expanded_type!=text for x in n.binding):
            return None
        p = self.parents[n]
        if b.kind not in ('property','field') or not (
                p.kind in _ACCESS and n is p.children[-1] or
                p.kind=='SimpleAssignmentExpression' and n.role=='left' and
                self.parents[p].kind in ('ObjectInitializerExpression','WithInitializerExpression')):
            return text
        return self.substitute(b.scope,self.receiver(n,p),text)

    def substitute(self,scope,receiver,text,extension=False):
        parameters = scope.node.child('type_parameters')
        if not parameters or not text:
            return text
        if not isinstance(receiver,str) or '<' not in receiver or (not extension and self.type_scope(receiver) is not scope):
            return text
        args = _type_parts(receiver)
        values = dict(zip((p.name for p in parameters.children),args))
        return _sub(text,values)

    def write(self,n,possible=False):
        stack = [n]
        while stack:
            x = stack.pop()
            if x.kind in _SIMPLE:
                b = _first(x.binding)
                if b and b.kind in ('local','field','parameter','property','event'):
                    if possible:
                        b.ref_writes += 1
                    else:
                        b.writes += 1
            elif x.kind=='TupleExpression':
                stack.extend(x.children)
            elif x.kind in _ACCESS or x.kind in ('Argument','ParenthesizedExpression','SuppressNullableWarningExpression'):
                stack.append(x.children[-1])

    def tuple_structure(self,annotation):
        """Retain the particular tuple declaration through element access."""
        seen = set()
        wrappers = 0
        while annotation and annotation not in seen and len(seen)<64:
            seen.add(annotation)
            k = annotation.kind
            if k=='TupleType':
                result = self.tuples[annotation]
                for _ in range(wrappers):
                    result = _Sequence(result)
                return result
            if k in ('NullableType','ScopedType','RefType','ArrayType','QualifiedName','AliasQualifiedName'):
                if k=='ArrayType':
                    wrappers += len(annotation.children)-1
                annotation = annotation.children[-1 if k in ('QualifiedName','AliasQualifiedName') else 0]
            elif k=='GenericName' and annotation.name in (
                    'List','IList','IReadOnlyList','IEnumerable','ICollection','IReadOnlyCollection',
                    'Span','ReadOnlySpan','ImmutableArray','Task','ValueTask') and _arity(annotation)==1:
                wrappers += 1
                annotation = annotation.children[0].children[0]
            elif k=='IdentifierName' and annotation.name in self.aliases:
                alias = self.lookup(self.owner[annotation],annotation,True)
                if not alias or alias.kind!='alias':
                    return None
                annotation = alias.node.child('type')
            else:
                break

    def connect_bases(self):
        """Discard edges within cycles before either lookup pass can inherit.

        Use declaration scopes as vertices, even for A<T> : A<T[]>.
        Two iterative DFS passes find the strongly connected components.
        Edges into a cyclic group and unrelated interface bases stay intact.
        """
        edges = []
        forward,reverse = {},{}
        for scope,syntax in self.bases:
            text = syntax.text(self.source)
            # Build the lookup key from syntax, independent of trivia and
            # the spelling or size of generic arguments.
            parts = []
            part = syntax
            while part.kind in ('QualifiedName','AliasQualifiedName'):
                parts.append(part.children[-1])
                part = part.children[0]
            parts.append(part)
            base = None
            if part.kind in _SIMPLE:
                key = '.'.join(c.identifier.text+('#'+str(_arity(c)) if c.kind=='GenericName' else '')
                               for c in reversed(parts))
                if part.identifier.kind=='GlobalKeyword':
                    key = 'global::'+key[len('global.'):]
                base = self.type_scope(key,scope.parent,syntax.start)
            edges.append((scope,syntax,text,base))
            if base:
                forward.setdefault(scope,[]).append(base)
                reverse.setdefault(base,[]).append(scope)
        seen,finish = set(),[]
        for scope in forward:
            if scope in seen:
                continue
            stack = [(scope,False)]
            while stack:
                vertex,done = stack.pop()
                if done:
                    finish.append(vertex)
                elif vertex not in seen:
                    seen.add(vertex)
                    stack.append((vertex,True))
                    stack.extend((v,False) for v in forward.get(vertex,()) if v not in seen)
        component = {}
        for root in reversed(finish):
            if root in component:
                continue
            pending = [root]
            while pending:
                vertex = pending.pop()
                if vertex not in component:
                    component[vertex] = root
                    pending.extend(reverse.get(vertex,()))
        self.bases = []
        for scope,syntax,text,base in edges:
            if base and component[scope] is component[base]:
                self.invalid_bases.add(syntax)
                if syntax.kind in ('QualifiedName','AliasQualifiedName'):
                    self.invalid_bases.add(syntax.children[-1])
                continue
            self.bases.append((scope,text))
            if base and base not in scope.bases:
                scope.bases.append(base)
                if base.node.kind in ('ClassDeclaration','RecordDeclaration') and not scope.base_class:
                    scope.base_class = base

    def run(self, facts=None):
        pending = [(self.tree,self.root,None)]
        order = []
        while pending:
            n, s, p = pending.pop()
            n._expression_type = None
            n.binding = n.candidate = n.resolved_type = None
            self.parents[n] = p
            self.owner[n] = s = self.enter(n,s,p)
            if (n.role in ('type','element_type','return_type') or
                    n.role=='right' and p.kind in ('AsExpression','IsExpression')):
                self.type_nodes.append(n)
            order.append(n)
            pending.extend((c,s,n) for c in reversed(n.children))
        for s,n in self.imports:
            text = self.expand(self.type_of(n),s)
            target = self.type_scope(text,s)
            if n.role=='using_static':
                s.static_imports.append((n,text,target))
            elif target and target.kind=='namespace':
                s.namespaces.append((n,target))
        if self.bases:
            self.connect_bases()
        if 'var' in self.types:
            for n,b in self.declarations.items():
                if n.kind=='VariableDeclarator' and self.type_of(self.parents[n])=='var':
                    b.type = 'var'
        # Keep the source spelling and the alias-expanded type separately.
        for sc in self.root.walk():
            for b in sc.bindings:
                decl = self.parents[b.node] if b.node.kind=='VariableDeclarator' else b.node
                annotation = decl.child('type')
                while annotation and annotation.kind in ('RefType','ScopedType'):
                    annotation = annotation.children[0]
                if self.tuples:
                    b.structure = self.tuple_structure(annotation)
                    if b.kind=='type' and b.node.child('bases'):
                        for base in b.node.child('bases').children:
                            structure = self.tuple_structure(base.children[0])
                            if isinstance(structure,_Sequence):
                                self.tuple_collections[b.member_scope] = structure.element
                    if annotation and annotation.kind=='GenericName' and annotation.name in (
                            'Dictionary','IDictionary','IReadOnlyDictionary','ConcurrentDictionary') and _arity(annotation)==2:
                        self.tuple_values[b] = self.tuple_structure(annotation.children[0].children[1])
                    if (not b.structure and b.value and annotation and annotation.name=='var' and
                            b.value.kind in ('ObjectCreationExpression','ArrayCreationExpression',
                                             'CastExpression','DefaultExpression','AsExpression')):
                        typ = b.value.children[-1 if b.value.kind=='AsExpression' else 0]
                        b.structure = self.tuple_structure(typ)
                if b.type:
                    b.expanded_type = self.expand(b.type,sc,b.start,annotation)
                if b.kind=='alias':
                    b.expanded_type = self.expand(b.target,sc)
        # Visit receivers before the member they qualify, then propagate types
        # from expressions into declarations. The second pass sees forward uses.
        pending = [self.tree]
        post = []
        while pending:
            n = pending.pop()
            post.append(n)
            pending.extend(n.children)
        post.reverse()
        for turn in range(2):
            for n in post:
                k = n.kind
                if k in _SIMPLE:
                    n.binding = self.bind_name(n,self.owner[n])
                    n.resolved_type = self.reference_type(n)
                    self.info[n] = self.info_for(n)
                elif k.endswith('Expression') or k in ('Argument','PredefinedType','QualifiedName','AliasQualifiedName'):
                    # Only value-bearing syntax and qualifiers can supply
                    # receiver information. Overwrite it on each pass.
                    self.info[n] = self.info_for(n)
                if n.role=='collection' and self.parents[n].kind=='ForEachStatement':
                    loop = self.declarations[self.parents[n]]
                    if not loop.type:
                        loop.inferred = self.sequence_element(self.info.get(n))
                b = self.declarations.get(n)
                if b and not b.type:
                    self.infer_context(n,b)
                if b and b.value:
                    t = self.info.get(b.value)
                    if n.kind=='QueryContinuation' and self.parents[b.value].kind=='GroupClause':
                        t = _Sequence(t,self.info.get(self.parents[b.value].child('key')))
                    if n.kind in ('FromClause','JoinClause','ForEachStatement') and isinstance(t,(str,_Sequence)):
                        t = self.sequence_element(t)
                    if t:
                        b.inferred = t
        if facts is not None or self.type_nodes:
            analysis = _TypeAnalysis(self,facts if facts is not None else Facts())
            if facts is not None:
                analysis.run(post)
            elif any(sc.parent.kind=='type' and sc.parent.node.child('type_parameters')
                     for sc in self.types.values()):
                analysis.spell_declarations(order,plain=True)
            analysis.publish_types()
        for n in order:
            k = n.kind
            if k.endswith('AssignmentExpression') or k in _INC:
                self.write(n.children[0])
            elif k=='Argument' and n.identifier and n.identifier.text in ('ref','out'):
                self.write(n.children[-1],n.identifier.text=='ref')
        # A declaration can be observed through several constructed receivers.
        # Preserve its written type and final write counts on each such view.
        views = {}
        for n in order:
            b = n.binding
            if (n.resolved_type and isinstance(b,Binding) and b.kind in ('property','field','parameter','local')
                    and b.type and n.resolved_type!=b.expanded_type):
                key = b,n.resolved_type
                if key not in views:
                    view = views[key] = copy(b)
                    view.expanded_type = n.resolved_type
                n.binding = views[key]
        return self.root


def scopes(tree, facts=None):
    """Build scopes and count writes. With Facts, also bind metadata and type expressions."""
    try:
        return _Binder(tree).run(facts)
    except Exception as exc:
        scope = Scope('compilation_unit',tree)
        scope.error = repr(exc)
        return scope


def type_of(node):
    """Resolved type syntax or, with facts, a value's type. Unknowns return None."""
    try:
        return node._expression_type
    except AttributeError:
        # Optional children can be absent. Keep the ordinary lookup a
        # single slot read and surface incorrect API arguments as before.
        if node is not None:
            raise
        return None


_CLR = dict(zip('Boolean Byte SByte Int16 UInt16 Int32 UInt32 Int64 UInt64 Single Double Decimal Char Object String Void IntPtr UIntPtr'.split(),
                'bool byte sbyte short ushort int uint long ulong float double decimal char object string void nint nuint'.split()))
_SYSTEM = 'global::System.'
_GENERIC = _SYSTEM+'Collections.Generic.'
_TASKS = _SYSTEM+'Threading.Tasks.'
_FORMATTABLE = (_SYSTEM+'FormattableString',_SYSTEM+'IFormattable')
_HANDLER_ATTRIBUTE = _SYSTEM+'Runtime.CompilerServices.InterpolatedStringHandlerAttribute'
# The signature index omits attributes. These public framework types have
# InterpolatedStringHandlerAttribute. A name ending in Handler is insufficient.
_FRAMEWORK_HANDLERS = {_SYSTEM+name for name in (
    'Runtime.CompilerServices.DefaultInterpolatedStringHandler',
    'Diagnostics.Debug.AssertInterpolatedStringHandler',
    'Diagnostics.Debug.WriteIfInterpolatedStringHandler',
    'MemoryExtensions.TryWriteInterpolatedStringHandler',
    'Text.StringBuilder.AppendInterpolatedStringHandler',
    'Text.Unicode.Utf8.TryWriteInterpolatedStringHandler')}
_EF = 'global::Microsoft.EntityFrameworkCore.'
_BUILDERS = _EF+'Metadata.Builders.'
_INCLUDED = _EF+'Query.IIncludableQueryable#2'
_ATTRIBUTE = _SYSTEM+'Attribute'
# These framework bases occur in the SDK signatures but their namespaces
# aren't part of the dump. A suffix alone is not evidence of an attribute.
_EXTERNAL_ATTRIBUTE_BASES = {
    'global::Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute',
    'global::Microsoft.AspNetCore.Mvc.Routing.RouteValueAttribute',
    _SYSTEM+'ComponentModel.DataAnnotations.ValidationAttribute',
    _SYSTEM+'ComponentModel.DescriptionAttribute',
}
_RANGE_ATTRIBUTE = _SYSTEM+'ComponentModel.DataAnnotations.RangeAttribute'
_GUID_ATTRIBUTE = _SYSTEM+'Runtime.InteropServices.GuidAttribute'
_ATTRIBUTE_CTORS = {
    _RANGE_ATTRIBUTE: ((('minimum','int'),('maximum','int')),
                       (('minimum','double'),('maximum','double')),
                       (('type',_SYSTEM+'Type'),('minimum','string'),('maximum','string'))),
    _GUID_ATTRIBUTE: ((('guid','string'),),)
}
_IMMUTABLE = _SYSTEM+'Collections.Immutable.'
# Sequence conversions still matter when the separate immutable collections
# assembly isn't indexed. Member symbols always come from actual signatures.
_IMMUTABLE_SEQUENCES = {_IMMUTABLE+name+'#1' for name in (
    'ImmutableList','ImmutableQueue','ImmutableStack','ImmutableHashSet','ImmutableSortedSet',
    'IImmutableList','IImmutableQueue','IImmutableStack','IImmutableSet')}
_WIDENS = {
    'sbyte': 'short int long nint float double decimal',
    'byte': 'short ushort int uint long ulong nint nuint float double decimal',
    'short': 'int long nint float double decimal',
    'ushort': 'int uint long ulong nint nuint float double decimal',
    'char': 'ushort int uint long ulong nint nuint float double decimal',
    'int': 'long nint float double decimal',
    'uint': 'long ulong nuint float double decimal',
    'nint': 'long float double decimal',
    'nuint': 'ulong float double decimal',
    'long': 'float double decimal', 'ulong': 'float double decimal',
    'float': 'double', 'double': '', 'decimal': ''
}
_WIDENS = {t:frozenset(targets.split()) for t,targets in _WIDENS.items()}
_NUMERIC = set(_WIDENS)
_CONSTANT_BOUNDS = {'sbyte':(-128,127),'byte':(0,255),'short':(-32768,32767),
                    'ushort':(0,65535),'uint':(0,2**32-1),'ulong':(0,2**64-1),
                    'nuint':(0,2**32-1)}


_ARRAY_RANK = re.compile(r'\[,*\]$')
# In canonical tuple and anonymous type displays the word after a type
# and a space is a label, even when it also names a type parameter.
_TYPE_VAR = re.compile(r'(?<![\w.:@])(?<![\w\]>?*)] )\w+')
_MAX_TYPE = 4096
# Not a C# identifier. Retain known parts of a constructed receiver during
# inference, e.g. Dictionary<unknown,string>. Never export the placeholder.
_HOLE = '\x00'


def _complete(t):
    return t if t and _HOLE not in t else None


def _construct(base, args):
    if not args:
        return base
    if not all(args) or 'void' in args or sum(map(len,args))>_MAX_TYPE:
        return None
    return base+'<'+', '.join(args)+'>'


def _tuple_part(text):
    """A tuple label is the final identifier after whitespace outside the type."""
    head,space,tail = text.rpartition(' ')
    return (head,tail) if space and tail.lstrip('@').isidentifier() else (text,None)


def _shape(t):
    """Erase arguments but keep arities, including generic containing types."""
    if not t:
        return '',()
    t = t.rstrip('?')
    if t.startswith('(') and t.endswith(')'):
        parts = _type_parts(t)
        return 'tuple#'+str(len(parts)),tuple(_tuple_part(p)[0] for p in parts)
    if '<' not in t:
        return t,()
    # Split only at top level, so nested generics, tuples and ranks stay intact.
    chunks, args = [], []
    pos = depth = 0
    for i,ch in enumerate(t):
        if ch=='<':
            if not depth:
                chunks.append(t[pos:i])
                pos = i
            depth += 1
        elif ch=='>':
            depth -= 1
            if not depth:
                parts = _type_parts(t[pos:i+1])
                chunks.append('#'+str(len(parts)))
                args.extend(parts)
                pos = i+1
    return ''.join(chunks)+t[pos:],tuple(args)


def _sub(t, values):
    if not t or not values:
        return t
    # Substitution is simultaneous. Never replace a component of a qualified name.
    result = _TYPE_VAR.sub(lambda m: values.get(m[0]) or m[0],t)
    return result if len(result)<=_MAX_TYPE else None


def _common(values):
    it = iter(values)
    first = next(it,None)
    if first and all(v and v.replace('?','')==first.replace('?','') for v in it):
        return first
    return None


class Facts:
    """Reusable JSON signature index. No per-source bindings or inference state."""
    def __init__(self):
        self.types = {}
        self.namespaces = set()
        self.members = {}
        self.extensions = {}
        self.parameters = {}
        self.symbols = set()
        self.referenced = set()
        self.aliases = {_SYSTEM+k:v for k,v in _CLR.items()}

    def reference(self,t):
        """A signature can establish a type's identity outside the indexed namespaces."""
        if not t or 'global::' not in t:
            return
        stack = [t]
        while stack:
            item = stack.pop().rstrip('?*[],')
            if 'global::' not in item:
                continue
            key,args = _shape(item)
            stack.extend(args)
            if key.startswith('global::') and ' ' not in key and key not in self.referenced:
                self.referenced.add(key)
                parent = key.rpartition('.')[0]
                while parent and parent not in self.namespaces:
                    self.namespaces.add(parent)
                    parent = parent.rpartition('.')[0]

    def add(self, record):
        name = record['t']
        key, args = _shape(name)
        self.types.setdefault(key,record)
        # Nested definitions can use parameters of the outer type even when
        # their own tp list is empty.
        self.parameters[key] = args or tuple(record['tp'])
        namespace = key.rpartition('.')[0]
        self.reference(name)
        self.reference(record['base'])
        for t in record['ifaces']:
            self.reference(t)
        # Multiple assemblies can contribute the same static extension class.
        table = self.members.setdefault(key,{})
        for m in record['m']:
            self.reference(m.get('r'))
            for p in m.get('p',()):
                self.reference(p[1])
            table.setdefault(m['n'],[]).append(m)
            self.symbols.add(name+'.'+m['n'])
            if m.get('x'):
                self.extensions.setdefault(m['n'],[]).append((namespace,name,m))


def load_facts(paths):
    """Index JSON lines from explicitly supplied paths or open streams.

    This is the only analysis input adapter that opens paths. The parser and
    binder use in-memory data and never follow names or paths found in it.
    """
    facts = Facts()
    for path in paths:
        if hasattr(path,'read'):
            for line in path:
                if line.strip():
                    facts.add(json.loads(line))
        else:
            with open(path,encoding='utf-8-sig') as stream:
                for line in stream:
                    if line.strip():
                        facts.add(json.loads(line))
    # Complete only the two framework attributes with competing System
    # names. Supplied definitions always take precedence. Keep the index
    # of actual members and symbols identical to the input.
    if _ATTRIBUTE in facts.types:
        for t in _ATTRIBUTE_CTORS:
            facts.reference(t)
    return facts


def _type_params(n):
    ps = n.child('type_parameters')
    return tuple(p.name for p in ps.children) if ps else ()


def _qualify(prefix, name):
    if name in _RESERVED:
        name = '@'+name
    if not prefix or prefix=='global::':
        return 'global::'+name
    return prefix+'.'+name


def _generic_values(definition, actual):
    key, names = _shape(definition)
    other, args = _shape(actual)
    return dict(zip(names,args)) if key==other else {}


def _array_element(t):
    if not t:
        return None
    t = t.rstrip('?')
    rank = _ARRAY_RANK.search(t)
    if rank:
        # C# spells the outermost rank first.
        start = t.rfind('>')+1
        start = max(start,t.rfind(')')+1)
        return t[:start]+re.sub(r'\[,*\]', '',t[start:],count=1)


class _Overload:
    """A signature together with the instantiation that brought it into lookup."""
    __slots__ = 'owner','member','values','extension','source','level'

    def __init__(self,owner,member,values=None,extension=False,source=None):
        self.owner = owner
        self.member = member
        self.values = values or {}
        self.extension = extension
        self.source = source
        self.level = 0


_Match = namedtuple('_Match','option result targets formals ranks preference uncertain')


class _TypeAnalysis:
    """Propagate types over already bound syntax. Keep file and metadata identities separate."""
    def __init__(self,binder,facts):
        self.b = binder
        self.facts = facts
        self.parents = binder.parents
        self.scopes = binder.owner
        self.text = binder.source
        self.decls = binder.declarations
        self.sources = {}
        self.full = {binder.root:'global::'}
        self.namespaces = set()
        self.imports = {}
        self.statics = {}
        self.environments = {}
        self.annotations = dict.fromkeys(binder.invalid_bases)
        self.ambiguous = set()
        self.spellings = {}
        self.opaque_names = set()
        self.lineages = {}
        self.qualified = {}
        self.values = {}
        self.expected = {}
        self.methods = {}
        self.lambda_uses = {}
        self.lambda_bodies = {}
        self.lambda_outputs = {}
        self.handlers = {}
        self.constants = {}
        self.captures = {}
        self.anon = {}
        self.anon_types = {}
        self.anon_origins = {}
        self.original = {}
        self.signatures = {}
        self.constraints = {}
        self.conflicts = set()
        self.tuple_scopes = {}
        self.tuple_origins = {}
        self.queries = {}
        self.changed = False
        for sc in binder.root.walk():
            if sc.kind=='namespace':
                name = 'global::'+binder.paths[sc].rstrip('.')
                self.full[sc] = name
                self.namespaces.add(name)
            elif sc.kind=='type':
                name = _qualify(self.full.get(sc.parent),sc.node.name)
                name = _construct(name,_type_params(sc.node))
                if name:
                    self.sources[_shape(name)[0]] = sc
                    self.full[sc] = name
        self.base_types = {}
        self.unknown_bases = set()
        for sc,node in binder.imports:
            if node.role!='using_static':
                ns = ''.join(binder.type_of(node).split()).replace('global::','')
                ns = _TYPE_WORD.sub(lambda m:_decode(m[0]),ns)
                self.imports.setdefault(sc,[]).append((binder.parents[node],'global::'+ns))
        for sc,node in binder.imports:
            if node.role=='using_static':
                target = self.syntax(node.child('type'))
                if target:
                    self.statics.setdefault(sc,[]).append((binder.parents[node],target))
        for n,s in self.scopes.items():
            if n.kind in _TYPES:
                if s.node.kind!=n.kind:
                    self.conflicts.add(s)
                bases = n.child('bases')
                if bases and n.kind!='EnumDeclaration':
                    for i,c in enumerate(bases.children):
                        t = self.syntax(c.children[0])
                        if t:
                            self.base_types.setdefault(s,[]).append(t)
                        elif i==0 and n.kind in ('ClassDeclaration','RecordDeclaration'):
                            self.unknown_bases.add(s)
            elif n.kind=='TypeParameterConstraintClause':
                types = []
                for clause in n.children[1:]:
                    if clause.kind=='StructConstraint' or clause.text(self.text)=='unmanaged':
                        types.append(_SYSTEM+'ValueType')
                    elif clause.kind=='TypeConstraint':
                        t = self.syntax(clause.child('type'))
                        if t and not self.value_type(t):
                            types.append(t)
                self.constraints[s,n.children[0].name] = types
            elif n.kind=='TupleType':
                t = self.syntax(n)
                if t:
                    self.tuple_scopes[t] = binder.tuples[n] if t not in self.tuple_scopes else None
                # Keep the containing type syntax, even when the tuple is
                # several levels inside a generic argument or a base list.
                owner = n
                parent = self.parents[owner]
                while parent and parent.kind in ('TypeArgumentList','GenericName','QualifiedName','AliasQualifiedName',
                                                  'NullableType','ArrayType','RefType','ScopedType'):
                    owner = parent
                    parent = self.parents[owner]
                if parent and parent.kind in ('SimpleBaseType','PrimaryConstructorBaseType'):
                    owner = s
                self.tuple_origins[owner] = binder.tuples[n] if owner not in self.tuple_origins else None

    def environment(self,n):
        s = self.scopes[n]
        if s in self.environments:
            return self.environments[s]
        prefixes, imports, statics = [],[],[]
        scope = s
        while scope:
            if scope in self.full:
                prefixes.append(self.full[scope])
            for container,ns in self.imports.get(scope,()):
                if container.start<=n.start<container.end:
                    imports.append(ns)
            for container,t in self.statics.get(scope,()):
                if container.start<=n.start<container.end:
                    statics.append(t)
            scope = scope.parent
        result = prefixes,imports,statics
        if s.kind not in ('namespace','compilation_unit'):
            self.environments[s] = result
        return result

    def known(self,t):
        if not t:
            return None
        if t in self.facts.aliases:
            return self.facts.aliases[t]
        key = _shape(t)[0]
        if (key in self.sources or key in self.facts.types or key in self.facts.referenced or
                t in self.namespaces or t in self.facts.namespaces
                or key in _IMMUTABLE_SEQUENCES or t==_IMMUTABLE[:-1]):
            return t

    def type_args(self,n,depth=0,display=False):
        args = n.child('type_arguments')
        return tuple(self.syntax(c,depth+1,display) or self.opaque(c) for c in args.children) if args else ()

    def opaque(self,annotation):
        # Missing imports can leave both sides of an identity conversion
        # unqualified. Keep a private identity within that lexical context.
        if not annotation or annotation.end-annotation.start>256:
            return _HOLE
        s = self.scopes[annotation]
        while s.parent and s.kind!='namespace':
            s = s.parent
        text = self.b.expand(annotation.text(self.text),self.scopes[annotation],annotation.start,annotation)
        key = _HOLE+str(s.node.start)+':'+''.join(text.split())
        # An unindexed named type may have user-defined conversions, but
        # cannot be identical to a built-in with a different name. Aliases
        # and CLR spellings such as String must remain possible identities.
        if (annotation.kind=='IdentifierName' and annotation.name not in self.b.aliases
                and annotation.name not in _CLR and annotation.name not in _BUILTIN
                and annotation.name not in ('var','dynamic','nint','nuint')):
            self.opaque_names.add(key)
        return key

    def argument_value(self,val):
        t = type_of(val)
        if t:
            return t
        # Even an incomplete anonymous initializer has a distinct reference
        # type. It can bind to object or a type variable without inventing
        # types for any of its properties or downstream query variables.
        origin = self.anonymous_origin(val) if self.b.anonymous else None
        if origin and origin.kind=='anonymous':
            return _HOLE+'anonymous'+str(origin.node.start)
        if val.kind in ('DeclarationExpression','ObjectCreationExpression','DefaultExpression','CastExpression'):
            typ = val.child('type')
        else:
            name = val.children[-1] if val.kind in _ACCESS else val
            b = _first(self.original.get(name))
            if not b or not b.type:
                return None
            decl = self.parents[b.node] if b.node.kind=='VariableDeclarator' else b.node
            typ = decl.child('type')
            if typ and typ.name=='var' and b.value:
                typ = b.value.child('type')
        if typ and typ.name!='var':
            return self.opaque(typ)

    def nested_owner(self,n,owner):
        """Find the constructed container of an unqualified nested type."""
        prefix = self.full.get(owner)
        if owner.kind!='type' or not prefix or '<' not in prefix:
            return prefix
        key = _shape(prefix)[0]
        sc = self.b.containing_type(self.scopes[n])
        while sc:
            if sc is owner:
                return prefix
            if sc in self.base_types:
                base = self.as_base(self.full.get(sc),key)
                if base:
                    return base
            sc = self.b.containing_type(sc.parent)
        imported = {t for t in self.environment(n)[2] if _shape(t)[0]==key}
        return next(iter(imported)) if len(imported)==1 else None

    def simple_type(self,n,depth=0,prefix=None,suffix='',display=False):
        name = n.name+suffix
        if n.kind=='GenericName' and all(c.kind=='OmittedTypeArgument' for c in n.children[0].children):
            parent = self.parents[n]
            while parent.kind in ('QualifiedName','AliasQualifiedName'):
                parent = self.parents[parent]
            if parent.kind!='TypeOfExpression':
                return None
            args = n.children[0].children
            part = name+'<'+','*(len(args)-1)+'>'
        else:
            args = self.type_args(n,depth,display)
            part = _construct(name,args)
        if not part:
            return None
        if prefix is not None:
            qualified = _qualify(prefix,part)
            return self.known(qualified) or (qualified if display else None)
        if n.identifier.kind=='GlobalKeyword':
            return 'global::'
        b = _first(self.original.get(n,n.binding))
        if b and not suffix:
            if b.kind=='alias':
                return self.syntax(b.node.child('type'),depth+1,display)
            if b.kind=='type_parameter':
                return name
            # The file pass can see only the first imported source type.
            # Let it compete with other imports, including metadata below.
            imported = (b.kind=='type' and b.scope.kind=='namespace' and
                        self.full.get(b.scope) not in self.environment(n)[0])
            if (not imported and b.kind in ('type','namespace') and b.member_scope in self.full
                    and _matches_arity(b,len(args))):
                if b.member_scope.parent.kind!='type' and not args:
                    return self.full[b.member_scope]
                owner = self.nested_owner(n,b.member_scope.parent)
                if owner and len(_type_params(b.member_scope.node))==len(args):
                    return _qualify(owner,part)
        if part in ('dynamic','nint','nuint'):
            return part
        prefixes,imports,statics = self.environment(n)
        if n in self.b.base_names:
            prefixes = prefixes[1:]
        for base in prefixes:
            found = self.known(_qualify(base,part))
            if found:
                return found
        candidates = {self.known(_qualify(base,part)) for base in imports+statics}
        candidates.discard(None)
        # A namespace import brings in its types, not its child namespaces.
        candidates = {t for t in candidates if t not in self.facts.namespaces and t not in self.namespaces
                      or _shape(t)[0] in self.facts.types or _shape(t)[0] in self.sources}
        if len(candidates)==1:
            return candidates.pop()
        if len(candidates)>1 and not display and not suffix:
            self.ambiguous.add(n)
        if display:
            return part

    def syntax(self,n,depth=0,display=False):
        """Resolve syntax, or render a declaration retaining unknown names.

        The display cache never supplies a conversion or an expression type.
        In particular, a missing outer type need not hide a known argument.
        """
        if not n or depth>64:
            return None
        cache = self.spellings if display else self.annotations
        if n in cache:
            return cache[n]
        cache[n] = None
        k = n.kind
        t = None
        if k in _SIMPLE:
            t = self.simple_type(n,depth,display=display)
        elif k=='PredefinedType':
            t = n.text(self.text)
        elif k in ('QualifiedName','AliasQualifiedName'):
            left = self.syntax(n.children[0],depth+1,display)
            if left:
                t = self.simple_type(n.children[1],depth,left,display=display)
        elif k in ('ScopedType','RefType','PointerType','NullableType','ArrayType'):
            t = self.syntax(n.children[0],depth+1,display)
            if k=='ArrayType':
                t = (t or _HOLE)+''.join('['+','*(len(r.children)-1)+']' for r in n.children[1:])
            if t and k=='PointerType':
                t += '*'
            if t and k=='NullableType':
                parameter = _first(n.children[0].binding)
                if display or self.value_type(t) or (parameter and parameter.kind=='type_parameter' and
                        _SYSTEM+'ValueType' in self.constraints.get((parameter.scope,t),())):
                    t += '?'
        elif k=='TupleType':
            parts = []
            for c in n.children:
                part = self.syntax(c.child('type'),depth+1,display) or _HOLE
                parts.append(part+(' '+c.name if c.name else ''))
            t = '('+', '.join(parts)+')'
        elif k=='FunctionPointerType':
            parts = []
            for c in n.children[-1].children:
                typ = c.child('type')
                mods = self.text[c.start:typ.start].split()
                parts.append(' '.join(mods+[self.syntax(typ,depth+1,display) or _HOLE]))
            convention = ''
            if len(n.children)>1 and n.children[0].text(self.text).startswith('unmanaged'):
                convention = ' '+n.children[0].text(self.text)
            t = 'delegate*'+convention+'<'+', '.join(parts)+'>'
        if t and t.startswith(_SYSTEM+'Nullable<') and t.endswith('>') and not t.endswith('<>'):
            t = _type_parts(t)[0]+'?'
        if t and not display and self.namespace_only(t):
            p = self.parents[n]
            if p and p.kind not in ('QualifiedName','AliasQualifiedName','UsingDirective') and p.kind not in _ACCESS:
                return None
        if t and len(t)<=_MAX_TYPE:
            cache[n] = t
            return t

    def namespace_only(self,t):
        return (t=='global::' or (t in self.namespaces or t in self.facts.namespaces) and
                t not in self.sources and t not in self.facts.types and t not in self.facts.referenced)

    def publish_types(self):
        """Expose syntax after inference so it never behaves like a value.

        A qualified name's right child is resolved *with* its prefix. Looking
        up that child independently could select an unrelated local type.
        """
        for node in self.b.type_nodes:
            n = node
            p = self.parents[n]
            if p.kind=='Attribute':
                t = self.attribute_type(n)
            else:
                t = self.syntax(n)
            if not t and n.kind=='IdentifierName' and n.identifier.text=='var':
                decl = p
                if p.kind in ('VariableDeclaration','DeclarationExpression'):
                    decl = p.children[1]
                t = self.values.get(self.decls.get(decl))
            while True:
                t = _complete(t)
                if t and not self.namespace_only(t):
                    n._expression_type = t
                    if n.kind in ('QualifiedName','AliasQualifiedName'):
                        n.children[-1]._expression_type = t
                if n.kind not in ('QualifiedName','AliasQualifiedName','NullableType','PointerType'):
                    break
                n = n.children[0]
                t = self.syntax(n)
        for n in self.ambiguous:
            if n.binding and _first(n.binding).kind=='type':
                n.binding = None
        # Keep the original declaration and alias identities for source
        # types. Metadata types have no source coordinates, like members.
        for n,t in self.qualified.items():
            if (n.kind not in _SIMPLE or not _complete(t) or self.namespace_only(t) or
                    self.parents[n].kind not in _ACCESS and self.parents[n].kind!='Argument'):
                continue
            b = _first(n.binding)
            if b and b.kind in _TYPE_NAMES:
                continue
            sc = self.sources.get(_shape(t)[0])
            if sc:
                n.binding = self.decls.get(sc.node)
            else:
                b = Binding('type',n.name,n,n.identifier,self.scopes[n],t)
                b.start = b.end = None
                b.symbol = t
                n.binding = b

    def value_type(self,t):
        if t and t.endswith('?'):
            return True
        if t in _NUMERIC or t=='bool':
            return True
        key = _shape(t)[0]
        sc = self.sources.get(key)
        if sc:
            return sc.node.kind in ('StructDeclaration','RecordStructDeclaration','EnumDeclaration')
        return self.facts.types.get(key,{}).get('k') in ('Struct','Enum') or key.startswith('tuple#')

    def constrained(self,n,t,member):
        if not t or not t.isidentifier() or t in _BUILTIN or t=='dynamic':
            return t
        scope = self.scopes[n]
        while scope:
            key = (scope,t)
            if key in self.constraints or any(b.kind=='type_parameter' for b in scope.symbols.get(t,())):
                for bound in self.constraints.get(key,()):
                    if self.members(bound,member):
                        return bound
                return 'object' if self.members('object',member) else t
            scope = scope.parent
        return t

    def lineage(self,t):
        """Constructed bases and interfaces, with cycles and expanding bases bounded."""
        if not t:
            return ()
        if t in self.lineages:
            return self.lineages[t]
        result = []
        seen = set()
        queue = [t]
        for current in queue:
            if not current or current in seen or len(current)>_MAX_TYPE:
                continue
            if len(seen)>=96:
                break
            seen.add(current)
            if current.endswith('?') and self.value_type(current):
                current = _SYSTEM+'Nullable<'+current[:-1]+'>'
            key,args = _shape(current)
            result.append((key,current))
            if current.endswith(']'):
                queue.append(_SYSTEM+'Array')
                elem = _array_element(current)
                if elem and len(current)-len(elem)==2:
                    queue.extend(_GENERIC+x+'<'+elem+'>' for x in
                                 ('IList','IReadOnlyList','ICollection','IReadOnlyCollection','IEnumerable'))
                continue
            sc = self.sources.get(key)
            if sc:
                values = _generic_values(self.full[sc],current)
                queue.extend(_sub(base,values) for base in self.base_types.get(sc,()))
                if sc.node.kind=='EnumDeclaration':
                    queue.append(_SYSTEM+'Enum')
                elif sc.node.kind in ('StructDeclaration','RecordStructDeclaration'):
                    queue.append(_SYSTEM+'ValueType')
                elif sc.node.kind=='DelegateDeclaration':
                    queue.append(_SYSTEM+'MulticastDelegate')
                elif (sc.node.kind!='InterfaceDeclaration' and sc not in self.unknown_bases and
                      all(self.interface(base) for base in self.base_types.get(sc,()))):
                    queue.append('object')
            else:
                record = self.facts.types.get(key)
                if record:
                    values = dict(zip(self.facts.parameters[key],args))
                    if record['base']:
                        queue.append(_sub(record['base'],values))
                    queue.extend(_sub(base,values) for base in record['ifaces'])
                elif key in _EXTERNAL_ATTRIBUTE_BASES or key in _ATTRIBUTE_CTORS:
                    queue.append(_ATTRIBUTE)
                elif key==_INCLUDED:
                    # The EF query namespace is outside the dump. Include and
                    # ThenInclude preserve the query's original entity type.
                    queue.append(_construct(_SYSTEM+'Linq.IQueryable',args[:1]))
        self.lineages[t] = result
        return result

    def as_base(self,actual,key):
        own,args = _shape(actual)
        if own==key:
            return actual
        if key==_GENERIC+'IEnumerable#1' and own in _IMMUTABLE_SEQUENCES:
            return _construct(_GENERIC+'IEnumerable',args)
        return next((v for k,v in self.lineage(actual) if k==key),None)

    def element(self,t):
        if not t:
            return None
        if t=='string':
            return 'char'
        if t.endswith('*'):
            return t[:-1]
        if t.endswith(']'):
            return _array_element(t)
        for key,base in self.lineage(t):
            if key in _IMMUTABLE_SEQUENCES or key in (_GENERIC+'IEnumerable#1',_GENERIC+'IAsyncEnumerable#1',_SYSTEM+'Span#1',
                       _SYSTEM+'ReadOnlySpan#1',_SYSTEM+'Runtime.CompilerServices.ConfiguredCancelableAsyncEnumerable#1'):
                return _type_parts(base)[0]

    def annotation(self,b):
        n = b.node
        decl = self.parents[n] if n.kind=='VariableDeclarator' else n
        if n.kind.endswith('AccessorDeclaration'):
            decl = b.scope.parent.node
        if n.kind=='SingleVariableDesignation':
            decl = self.parents[n]
        return decl.child('type')

    def declared(self,b):
        """The declaration's type, before receiver or method instantiation."""
        n = b.node
        if b in self.values:
            return self.values[b]
        if n.kind=='EnumMemberDeclaration':
            return self.full.get(b.scope)
        typ = self.syntax(self.annotation(b))
        if typ and n.kind=='VariableDeclarator' and n.child('arguments'):
            typ += '*'
        return typ

    def spell_declarations(self,refs,plain=False):
        # Preserve the original type text on the declaration. For incomplete
        # types, expand the parts that can be identified, including components
        # nested in a tuple, array or unindexed generic container.
        displays = {}
        for b in self.decls.values():
            if not b.type or b.kind not in ('local','parameter','field','property'):
                continue
            canonical = None if plain else _complete(self.declared(b))
            if canonical:
                b.expanded_type = canonical
                if '?' not in b.type:
                    continue
            node = self.annotation(b)
            if node and node.name=='var' and b.value:
                val = b.value
                while val.kind in ('ParenthesizedExpression','SuppressNullableWarningExpression'):
                    val = val.children[0]
                if val.kind in ('ObjectCreationExpression','ArrayCreationExpression','CastExpression',
                                'DefaultExpression','AsExpression'):
                    node = val.children[-1 if val.kind=='AsExpression' else 0]
                else:
                    continue
            text = _complete(self.syntax(node,display=True))
            if not text or text==b.expanded_type:
                continue
            if plain and not ('>.' in text and 'global::' in text):
                continue
            if b.node.kind=='VariableDeclarator' and b.node.child('arguments'):
                text += '*'
            displays[b] = b.expanded_type
            b.expanded_type = text
        if not displays:
            return
        for n in refs:
            b = n.binding
            if not isinstance(b,Binding) or b not in displays:
                continue
            t = b.expanded_type
            p = self.parents[n]
            if b.kind in ('property','field') and b.scope in self.full:
                if plain:
                    t = self.b.reference_type(n)
                else:
                    receiver = self.receiver_type(p) if p.kind in _ACCESS and n is p.children[-1] else self.containing(n)
                    t = self.specialize(b,t,receiver)
            # Keep substitutions already supplied by a named argument, or
            # by a constructed receiver with a different type at this use.
            if _complete(t) and (not n.resolved_type or n.resolved_type==displays[b] or
                                 n.resolved_type.replace('?','')==t.replace('?','')):
                n.resolved_type = t

    def signature(self,b):
        if b in self.signatures:
            return self.signatures[b]
        n = b.node
        params = n.child('parameters')
        args = []
        if params:
            for p in params.children:
                t = self.syntax(p.child('type'))
                if not t and p.child('type'):
                    t = self.opaque(p.child('type'))
                mods = self.text[p.start:p.child('type').start].split() if p.child('type') else ()
                ref = next((m.title() for m in mods if m in ('in','out','ref')),'None')
                if ref=='Ref' and 'readonly' in mods:
                    ref = 'RefReadOnlyParameter'
                args.append((p.name,t,ref,bool(p.child('initializer')),'params' in mods))
        result = self.declared(b)
        if not result and n.child('type'):
            result = self.opaque(n.child('type'))
        # A delegate's type parameters belong to its constructed receiver.
        # Invoke itself has no method type parameters to infer from arguments.
        tp = () if n.kind=='DelegateDeclaration' else _type_params(n)
        sig = dict(n=b.name,r=result,tp=tp,p=args,
                   s=b.is_static,k='Method' if b.kind in ('method','local_function') else 'Property')
        self.signatures[b] = sig
        return sig

    def file_options(self,bindings,receiver=None,extension=False):
        result = []
        partials = {}
        for b in bindings if isinstance(bindings,list) else [bindings]:
            owner = self.full.get(b.scope)
            m = self.signature(b)
            values = {}
            if receiver and owner:
                base = self.as_base(receiver,_shape(owner)[0])
                values = _generic_values(owner,base)
            reduced = bool(extension and b.extension and m['p'])
            if reduced and not self.infer(m['p'][0][1],receiver,m['tp'],values):
                continue
            option = _Overload(owner,m,values,reduced,b)
            if b.node.kind=='MethodDeclaration' and b.node.start in self.b.tree.partial_starts:
                # The defining declaration owns the callable symbol and its
                # parameter names, even if the implementation appeared first.
                key = b.scope,b.name,m['s'],m['tp'],tuple(p[1:3] for p in m['p'])
                if key in partials:
                    if not b.node.child('body'):
                        result[partials[key]] = option
                    continue
                partials[key] = len(result)
            result.append(option)
        return result

    def interface(self,t):
        key = _shape(t)[0]
        sc = self.sources.get(key)
        if sc:
            return sc.node.kind=='InterfaceDeclaration'
        return self.facts.types.get(key,{}).get('k')=='Interface'

    def members(self,receiver,name,static=None):
        if not receiver or receiver=='dynamic':
            return []
        if (name=='.ctor' and receiver in _ATTRIBUTE_CTORS and receiver not in self.facts.types
                and receiver not in self.sources):
            return [_Overload(receiver,dict(n=name,k='Ctor',s=False,r='void',
                                            p=[(n,t,'None',False,False) for n,t in params]))
                    for params in _ATTRIBUTE_CTORS[receiver]]
        # A class's members take precedence over its implemented interfaces.
        interfaces = []
        methods = []
        signatures = {}
        for key,actual in self.lineage(receiver):
            if name=='.ctor' and actual!=receiver:
                break
            # An implemented interface is a conversion target, not an
            # additional base class. Its members require an interface receiver.
            if actual!=receiver and self.interface(actual) and not self.interface(receiver):
                continue
            sc = self.sources.get(key)
            if sc:
                if sc in self.conflicts:
                    return []
                if name=='.ctor':
                    constructors = [b for b in sc.symbols.get(sc.node.name,())
                                    if b.node.kind=='ConstructorDeclaration' and not b.is_static]
                    options = self.file_options(constructors,receiver)
                    if sc.node.child('parameters'):
                        signature = self.signature(self.decls[sc.node])
                        options.append(_Overload(self.full[sc],signature,
                                                 _generic_values(self.full[sc],receiver)))
                    return options
                found = sc.find('this' if name=='this[]' else name,kinds=_MEMBER,ordinary=True,inherited=False)
                if found:
                    opts = self.file_options(found,actual)
                    if opts[0].member['k']!='Method':
                        return methods or opts
                    methods.extend(op for op in opts if static is None or op.member['s']==static)
                continue
            record = self.facts.types.get(key)
            if not record:
                continue
            choices = self.facts.members[key].get(name)
            if not choices:
                continue
            values = dict(zip(self.facts.parameters[key],_shape(actual)[1]))
            opts = [_Overload(record['t'],m,values) for m in choices
                    if static is None or m['s']==static]
            if opts:
                if opts[0].member['k']=='Method':
                    # A derived overload hides only base methods with the
                    # same signature. Methods from unrelated interfaces
                    # participate together, including metadata interfaces.
                    for opt in opts:
                        sig = (opt.member['s'],len(opt.member.get('tp',())),
                               tuple((_sub(p[1],values),p[2]) for p in opt.member.get('p',())))
                        if sig not in signatures or (record['k']=='Interface' and
                                                     not self.as_base(signatures[sig],key)):
                            methods.append(opt)
                            signatures[sig] = actual
                elif record['k']=='Interface' and actual!=receiver:
                    interfaces.append(opts)
                else:
                    return methods or opts
        if methods or interfaces:
            return methods or interfaces[0]
        # Object members can be called on interface values even though
        # interfaces have no class base in the signature index.
        if static is not True and self.interface(receiver) and name in self.facts.members.get('object',{}):
            return self.members('object',name,False)
        return []

    def extensions(self,n,receiver):
        if not receiver or receiver=='dynamic':
            return []
        prefixes,imports,statics = self.environment(n)
        allowed = set(prefixes+imports)
        declared = [b for b in self.b.extensions.get(n.name,())
                    if self.full.get(b.scope.parent) in allowed or self.full.get(b.scope) in statics]
        candidates = self.file_options(declared,receiver,True)
        for namespace,owner,m in self.facts.extensions.get(n.name,()):
            if namespace not in allowed and owner not in statics:
                continue
            formal = m['p'][0][1]
            values = {}
            if self.infer(formal,receiver,m.get('tp',()),values):
                candidates.append(_Overload(owner,m,values,True))
        if len(candidates)>1:
            # Test each namespace's own extensions, then its imports, before
            # moving out one level. A nearer *inapplicable* group is skipped.
            levels = {}
            scope = self.scopes[n]
            level = 0
            while scope:
                if scope.kind in ('namespace','compilation_unit'):
                    levels.setdefault(self.full.get(scope),level)
                    for imports in (self.imports,self.statics):
                        for container,t in imports.get(scope,()):
                            if container.start<=n.start<container.end:
                                levels.setdefault(t,level+1)
                    level += 2
                scope = scope.parent
            for op in candidates:
                ns = op.owner.rpartition('.')[0] or 'global::'
                op.level = min(levels.get(ns,level),levels.get(op.owner,level))
        return candidates

    def infer(self,formal,actual,params,values,depth=0):
        """Unify a parameter and an argument, including a constructed base."""
        if not formal or not actual or actual=='void' or depth>24:
            return False
        if formal in params:
            if formal in values:
                return values[formal].rstrip('?')==actual.rstrip('?')
            values[formal] = actual
            return True
        if formal=='object' or (formal==actual and not any(m[0] in params for m in _TYPE_VAR.finditer(formal))):
            return True
        if formal.endswith('?'):
            return self.infer(formal[:-1],actual.rstrip('?'),params,values,depth+1)
        if formal.endswith('[]'):
            return actual.endswith('[]') and self.infer(formal[:-2],actual[:-2],params,values,depth+1)
        key,parts = _shape(formal)
        target = self.as_base(actual,key)
        if not target:
            return False
        args = _shape(target)[1]
        return len(parts)==len(args) and all(self.infer(f,a,params,values,depth+1) for f,a in zip(parts,args))

    def delegate(self,t):
        if not t:
            return None
        if t.startswith(_SYSTEM+'Linq.Expressions.Expression<'):
            t = _type_parts(t)[0]
        if t.startswith(_SYSTEM+'Buffers.SpanAction<'):
            element,state = _type_parts(t)
            return ([_construct(_SYSTEM+'Span',[element]),state],'void')
        # The notification interfaces are referenced by the SDK. Their
        # standard delegates live in an unindexed namespace.
        if t in (_SYSTEM+'ComponentModel.PropertyChangedEventHandler',
                 _SYSTEM+'ComponentModel.PropertyChangingEventHandler') and t not in self.sources and t not in self.facts.types:
            return (['object',t[:-len('Handler')]+'Args'],'void')
        methods = self.members(t,'Invoke',False)
        if len(methods)==1:
            op = methods[0]
            return ([_sub(p[1],op.values) for p in op.member.get('p',())],_sub(op.member['r'],op.values))
        return None

    def lambda_params(self,n):
        ps = n.child('parameters')
        return ps.children if ps else [p for p in n.children if p.kind=='Parameter']

    def lambda_body(self,n):
        """Return expressions and bare returns belonging to this function only."""
        if n not in self.lambda_bodies:
            body = n.child('body')
            bare = False
            results = []
            if body and body.kind!='Block':
                results.append(body)
            elif body:
                stack = [body]
                while stack:
                    item = stack.pop()
                    if item.kind=='ReturnStatement':
                        if item.children:
                            results.append(item.children[0])
                        else:
                            bare = True
                    elif item.kind not in _LAMBDAS and item.kind!='LocalFunctionStatement':
                        stack.extend(reversed(item.children))
            prefix = next((c.start for c in n.children if c.kind!='AttributeList'),n.end)
            asynchronous = bool(re.search(r'\basync\b',self.text[n.start:prefix]))
            self.lambda_bodies[n] = body,results,bare,asynchronous
        return self.lambda_bodies[n]

    def return_types(self,n,inputs):
        """Keep the results observed under different delegate inputs separate.

        An instance method can reject x => x.Id under one input. The extension
        may give x another type. Request a pass with that input instead of
        using the first Id's type to decide both candidates.
        """
        results = self.lambda_body(n)[1]
        types = tuple(type_of(r) for r in results)
        if not inputs or not results:
            return types
        params = self.lambda_params(n)
        bindings = [self.decls.get(p) for p in params]
        current = tuple(self.declared(b) if b else None for b in bindings)
        requested = tuple(inputs)
        if current==requested or not all(requested):
            if all(current):
                self.lambda_outputs[n,current] = types
            return types
        if (n,requested) in self.lambda_outputs:
            return self.lambda_outputs[n,requested]
        # Direct returns need no member lookup. All other dependent
        # expressions wait for contextualization.
        assigned = {b:t for b,t in zip(bindings,inputs) if b}
        outputs = []
        for expr,t in zip(results,types):
            ref = _first(self.original.get(expr))
            if ref in assigned:
                outputs.append(assigned[ref])
            elif not any(current) or expr.kind.endswith('LiteralExpression'):
                outputs.append(t)
            else:
                outputs.append(None)
        return tuple(outputs)

    def lambda_result(self,n,inputs=None):
        body,results,bare,asynchronous = self.lambda_body(n)
        if not body or bare and results:
            return None
        if body.kind=='Block' and results and self.falls_through(body):
            return None
        explicit = n.child('return_type')
        if explicit:
            return self.syntax(explicit)
        result = self.unify_results(results,self.return_types(n,inputs)) if results else 'void'
        if result and asynchronous:
            return _TASKS+'Task' if result=='void' else _construct(_TASKS+'Task',[result])
        return result

    def natural_lambda(self,n):
        """The standard delegate type of an untargeted, explicitly typed lambda."""
        params = self.lambda_params(n)
        if (n.kind=='AnonymousMethodExpression' and not n.child('parameters') or len(params)>16 or
                self.captures_reference(n)):
            return None
        inputs = []
        for p in params:
            typ = p.child('type')
            t = self.syntax(typ)
            if not t or p.child('initializer') or any(mod in self.text[p.start:typ.start].split()
                                                       for mod in ('ref','in','out','params')):
                return None
            inputs.append(t)
        result = self.lambda_result(n)
        if result=='void':
            return _construct(_SYSTEM+'Action',inputs)
        if result:
            return _construct(_SYSTEM+'Func',inputs+[result])

    def captures_reference(self,n):
        if n not in self.captures:
            self.captures[n] = False
            for use in walk(n):
                b = _first(self.original.get(use))
                if b and b.kind=='parameter' and not n.start<=b.start<n.end:
                    p = b.node
                    typ = p.child('type')
                    if typ and any(mod in self.text[p.start:typ.start].split() for mod in ('in','ref','out')):
                        self.captures[n] = True
                        break
        return self.captures[n]

    def falls_through(self,body):
        """Check simple block endpoints. Leave complex control flow undecided."""
        stack = [body]
        while stack:
            statement = stack.pop()
            if statement.kind in ('ThrowStatement','ReturnStatement'):
                continue
            if statement.kind=='IfStatement':
                if statement.children[-1].kind!='ElseClause':
                    return True
                stack.extend(statement.children[-2:])
            elif statement.kind in ('Block','ElseClause'):
                tail = next((c for c in reversed(statement.children) if c.kind!='LocalFunctionStatement'),None)
                if not tail:
                    return True
                stack.append(tail)
            elif statement.kind in ('ExpressionStatement','LocalDeclarationStatement','EmptyStatement'):
                return True
        return False

    def lambda_conversion(self,n,ret,inputs):
        """Check each reachable return against the delegate's effective result.

        A zero score requests another pass once the argument has a context.
        Negative scores are definitive failures, including invalid void bodies.
        """
        body,results,bare,asynchronous = self.lambda_body(n)
        if self.captures_reference(n):
            return -1
        if not body or not ret:
            return 0
        explicit = n.child('return_type')
        if explicit and self.syntax(explicit)!=ret:
            return -1
        target = ret
        if asynchronous and ret!='void':
            key,args = _shape(ret)
            if key in (_TASKS+'Task',_TASKS+'ValueTask'):
                target = 'void'
            elif key in (_TASKS+'Task#1',_TASKS+'ValueTask#1'):
                target = args[0]
            else:
                return -1
        block = body.kind=='Block'
        types = self.return_types(n,inputs)
        if target=='void':
            if block:
                if results:
                    return -1
            elif body.kind not in _INC and not (body.kind.endswith('AssignmentExpression') or body.kind in (
                    'InvocationExpression','ObjectCreationExpression','ImplicitObjectCreationExpression',
                    'AwaitExpression','ConditionalAccessExpression','ThrowExpression')):
                return -1
            elif body.kind!='ThrowExpression':
                actual = types[0]
                if not actual:
                    return 0
                if actual!='void':
                    return 2
            return 3 if asynchronous and ret=='void' else 10
        if bare or block and self.falls_through(body):
            return -1
        if not results:
            return 5 if body.children and body.children[-1].kind=='ThrowStatement' else -1
        ranks = []
        for item,actual in zip(results,types):
            if item.kind in ('ThrowExpression','DefaultLiteralExpression','ImplicitObjectCreationExpression'):
                ranks.append(5)
            elif item.kind=='NullLiteralExpression':
                ranks.append(-1 if self.value_type(target) and not target.endswith('?') else 5)
            else:
                ranks.append(self.conversion(actual,target,item))
        rank = min(ranks)
        return max(4,rank) if rank>0 else rank

    def method_group_result(self,options,inputs):
        returns = []
        for op in options:
            ps = op.member.get('p',())[int(op.extension):]
            if len(ps)==len(inputs) and all(self.conversion(t,_sub(p[1],op.values))>=0
                                            for t,p in zip(inputs,ps)):
                returns.append(self.result(op.member['r'],op.values,op.member.get('tp',())))
        return bool(returns),_common(returns)

    def handler(self,t):
        key = _shape(t)[0]
        if key not in self.handlers:
            sc = self.sources.get(key)
            if sc:
                self.handlers[key] = any(
                    self.attribute_type(attr.child('type'))==_HANDLER_ATTRIBUTE
                    for group in sc.node.children if group.kind=='AttributeList'
                    for attr in group.children if attr.kind=='Attribute')
            else:
                self.handlers[key] = key in _FRAMEWORK_HANDLERS and key in self.facts.types
        return self.handlers[key]

    def interpolation_rank(self,node,formal):
        # Only the expression itself has these conversions. A string local,
        # a cast to string and the result of a method call do not.
        while node and node.kind=='ParenthesizedExpression':
            node = node.children[0]
        if node and node.kind=='InterpolatedStringExpression':
            if formal in _FORMATTABLE:
                return 6
            if self.handler(formal):
                return 11    # better than the natural string type
        return 0

    def argument_map(self,args,ps,expanded):
        """Match one form of a parameter list. Try normal form before expansion."""
        used = set()
        mapped = []
        reordered = False
        for pos,arg in enumerate(args):
            label = arg.child('name')
            if label:
                name = label.children[0].name
                i = next((j for j,p in enumerate(ps) if p[0]==name),-1)
                reordered |= i!=pos
            elif reordered:
                return None
            else:
                i = min(pos,len(ps)-1) if expanded else pos
            if i<0 or i>=len(ps):
                return None
            _,t,ref,optional,params = ps[i]
            if expanded and params:
                if label or not t or not t.endswith('[]'):
                    return None
                t = _array_element(t)
            elif i in used:
                return None
            used.add(i)
            mod = arg.identifier.text if arg.identifier else ''
            if ref in ('RefReadOnlyParameter','In'):
                if mod not in ('','in','ref'):
                    return None
            elif ref=='Ref' and not mod and self.interpolation_rank(arg.children[-1],t)==11:
                # The caller passes a synthesized handler temporary by ref.
                pass
            elif mod!=('' if ref=='None' else ref.lower()):
                return None
            mapped.append(t)
        if any(i not in used and not (p[3] or expanded and p[4]) for i,p in enumerate(ps)):
            return None
        return mapped

    def identity(self,a,b,depth=0):
        if a==b:
            return True
        if depth>16 or not a or not b or a.endswith('?')!=b.endswith('?'):
            return False
        if {a,b}=={'dynamic','object'}:
            return True
        if '(' in a and '(' in b:
            ak,av = _shape(a)
            bk,bv = _shape(b)
            return ak==bk and av and len(av)==len(bv) and all(
                self.identity(x,y,depth+1) for x,y in zip(av,bv))
        return False

    def integer_constant(self,n,depth=0):
        """Fold a bounded integral constant expression, following const declarations only."""
        if not n or depth>24:
            return None
        if n in self.constants:
            return self.constants[n]
        # Break cycles and avoid repeated work on a diamond of declarations.
        self.constants[n] = None
        value = self.fold_integer(n,depth+1)
        if value is not None and -2**63<=value<2**63:
            self.constants[n] = value
            return value

    def fold_integer(self,n,depth):
        k = n.kind
        if k=='NumericLiteralExpression' and n.end-n.start<=80:
            text = n.text(self.text).lower().rstrip('ul').replace('_','')
            try:
                return int(text,0 if text.startswith(('0x','0b')) else 10)
            except ValueError:
                return None
        if k in _ACCESS or k in _SIMPLE:
            b = _first((n.children[-1] if k in _ACCESS else n).binding)
            if (b and b.node.kind=='VariableDeclarator' and b.value and
                    self.parents[self.parents[b.node]].start in self.b.tree.const_starts):
                return self.integer_constant(b.value,depth)
        if k in ('ParenthesizedExpression','UnaryMinusExpression','UnaryPlusExpression','BitwiseNotExpression'):
            operand = self.integer_constant(n.children[0],depth)
            if operand is not None:
                if k=='BitwiseNotExpression':
                    return ~operand if type_of(n) in ('int','long') else None
                return -operand if k=='UnaryMinusExpression' else operand
        if k not in ('BitwiseOrExpression','BitwiseAndExpression','ExclusiveOrExpression',
                     'LeftShiftExpression','RightShiftExpression','AddExpression',
                     'SubtractExpression','MultiplyExpression'):
            return None
        x,y = (self.integer_constant(c,depth) for c in n.children)
        if x is None or y is None:
            return None
        if k=='BitwiseOrExpression':
            return x|y
        if k=='BitwiseAndExpression':
            return x&y
        if k=='ExclusiveOrExpression':
            return x^y
        if k=='AddExpression':
            return x+y
        if k=='SubtractExpression':
            return x-y
        if k=='MultiplyExpression':
            return x*y
        t = type_of(n.children[0])
        if t in ('int','long'):
            width = 32 if t=='int' else 64
            shift = y & (width-1)
            if k=='RightShiftExpression':
                return x>>shift
            sign = 1<<(width-1)
            return ((x<<shift)+sign)%(2*sign)-sign

    def numeric_conversion(self,source,target,node):
        if source==target or target in _WIDENS[source]:
            return True
        if target in _CONSTANT_BOUNDS and (source=='int' or source=='long' and target=='ulong'):
            value = self.integer_constant(node)
            lo,hi = _CONSTANT_BOUNDS[target]
            return value is not None and lo<=value<=hi
        return False

    def conversion(self,actual,formal,node=None,depth=0):
        if not actual or not formal or actual=='dynamic' or depth>16:
            return 0
        if self.identity(actual,formal):
            return 10
        if actual=='void' or formal=='void':
            return -1
        if actual=='string' and node:
            rank = self.interpolation_rank(node,formal)
            if rank:
                return rank
        if formal in ('object','dynamic') and not actual.endswith('*'):
            return 1
        if formal.endswith('?'):
            rank = self.conversion(actual.rstrip('?'),formal[:-1],node,depth+1)
            return min(rank,9)
        if actual.endswith('?') and self.value_type(formal):
            return -1
        if actual in _NUMERIC and formal in _NUMERIC:
            return 4 if self.numeric_conversion(actual,formal,node) else -1
        if actual.startswith('(') and formal.startswith('('):
            ak,ap = _shape(actual)
            bk,bp = _shape(formal)
            if ak==bk and ak.startswith('tuple#'):
                items = node.children if node and node.kind=='TupleExpression' else ()
                ranks = [self.conversion(x,y,items[i].children[-1] if i<len(items) else None,depth+1)
                         for i,(x,y) in enumerate(zip(ap,bp))]
                return min(ranks,default=0)
        if actual.endswith('[]') and formal.endswith('[]') and not self.value_type(actual[:-2]):
            if self.conversion(actual[:-2],formal[:-2],depth=depth+1)>0:
                return 6
        key,parts = _shape(formal)
        base = self.as_base(actual,key)
        if base==formal:
            return 6
        if base and key in (_GENERIC+'IEnumerable#1',_GENERIC+'IReadOnlyList#1',_GENERIC+'IReadOnlyCollection#1',
                             _SYSTEM+'Linq.IQueryable#1',_GENERIC+'IAsyncEnumerable#1'):
            item = _shape(base)[1][0]
            if not self.value_type(item) and self.conversion(item,parts[0],depth=depth+1)>0:
                return 6
        if key in (_SYSTEM+'Span#1',_SYSTEM+'ReadOnlySpan#1'):
            if actual==parts[0]+'[]' or (key==_SYSTEM+'ReadOnlySpan#1' and
                    (actual=='string' and parts[0]=='char' or actual==_construct(_SYSTEM+'Span',parts))):
                return 4
        if actual.endswith('*') and formal=='void*':
            return 4
        if _HOLE in actual or _HOLE in formal:
            return 0
        # User-defined implicit conversions may be declared at either end.
        for t in (actual,formal):
            key,types = _shape(t)
            sc = self.sources.get(key)
            if sc:
                for b in sc.symbols.get('implicit',()):
                    if b.node.kind=='ConversionOperatorDeclaration':
                        op = self.signature(b)
                        values = _generic_values(self.full[sc],t)
                        if op['p'] and _sub(op['p'][0][1],values)==actual and _sub(op['r'],values)==formal:
                            return 4
            values = dict(zip(self.facts.parameters.get(key,()),types))
            for op in self.facts.members.get(key,{}).get('op_Implicit',()):
                if op.get('p') and _sub(op['p'][0][1],values)==actual and _sub(op['r'],values)==formal:
                    return 4
        return -1

    def result(self,t,values,params):
        if not t or any(m[0] in params and m[0] not in values for m in _TYPE_VAR.finditer(t)):
            return None
        return _sub(t,values)

    def lambda_members(self,param):
        """Direct member constraints on an implicitly typed parameter."""
        b = self.decls.get(param)
        if b not in self.lambda_uses:
            uses = []
            if b:
                for p in walk(b.scope.node):
                    if p.kind=='SimpleMemberAccessExpression':
                        left = p.children[0]
                        while left.kind in ('ParenthesizedExpression','SuppressNullableWarningExpression'):
                            left = left.children[0]
                        if self.original.get(left) is b:
                            uses.append(p.children[-1])
            self.lambda_uses[b] = uses
        return self.lambda_uses[b]

    def score(self,op,args,explicit,receiver):
        """An inapplicable form is dropped. An uncertain form blocks a guess."""
        ps = op.member.get('p',())[int(op.extension):]
        if explicit and len(explicit)!=len(op.member.get('tp',())):
            return None
        for expanded in ((False,True) if ps and ps[-1][4] else (False,)):
            mapped = self.argument_map(args,ps,expanded)
            if mapped is not None:
                match = self.check_form(op,args,explicit,receiver,ps,mapped,expanded)
                if match:
                    return match

    def infer_arguments(self,args,mapped,tp,values):
        # First collect types that do not need a lambda target. A ref argument
        # fixes its parameter exactly. Ordinary bounds can widen to a common
        # type among the supplied arguments, e.g. M<T>(1, longValue).
        fixed = set(values)
        for f,arg in zip(mapped,args):
            val = arg.children[-1]
            if not f or val.kind in ('ImplicitObjectCreationExpression','DefaultLiteralExpression'):
                continue
            if val.kind=='CollectionExpression':
                if val.children and all(c.kind=='ExpressionElement' for c in val.children):
                    elem = self.unify_results([c.children[0] for c in val.children])
                    self.infer(self.element(f),elem,tp,values)
                continue
            actual = self.argument_value(val)
            if not actual or actual=='void':
                continue
            if f in tp and arg.identifier:
                if f not in fixed:
                    values[f] = actual
                    fixed.add(f)
            elif f in values and f in tp and f not in fixed:
                if self.conversion(values[f],actual)>0:
                    values[f] = actual
            else:
                self.infer(f,actual,tp,values)
        # Infer output bounds before constructing *any* dependent delegate.
        # This also handles named arguments supplied in reverse order.
        for f,arg in zip(mapped,args):
            val = arg.children[-1]
            group = val.children[-1] if val.kind in _ACCESS else val
            if val.kind not in _LAMBDAS and group not in self.methods:
                continue
            if f in tp and val.kind in _LAMBDAS:
                self.infer(f,self.natural_lambda(val),tp,values)
            delegate = self.delegate(_sub(f,values))
            if not delegate:
                continue
            inputs,ret = delegate
            if val.kind in _LAMBDAS:
                for p,target in zip(self.lambda_params(val),inputs):
                    declared = self.syntax(p.child('type'))
                    if declared:
                        self.infer(target,declared,tp,values)
                body = self.lambda_result(val,inputs)
            else:
                _,body = self.method_group_result(self.methods[group][0],inputs)
            if body and ret!='void':
                self.infer(ret,body,tp,values)

    def check_form(self,op,args,explicit,receiver,ps,mapped,expanded):
        m = op.member
        tp = m.get('tp',())
        values = {k:v for k,v in op.values.items() if k not in tp or op.extension}
        for key,t in zip(tp,explicit):
            values[key] = t
        if tp and not explicit:
            self.infer_arguments(args,mapped,tp,values)
        pending = set(tp).difference(values)
        ranks,formals,targets = [],[],[]
        uncertain = set()
        if op.extension:
            formal = _sub(m['p'][0][1],values)
            # Explicit arguments replace the tentative receiver inference.
            # E.g. Derived[] converts to IEnumerable<Base> by covariance.
            # Reduced receivers require identity, reference or boxing, not
            # arbitrary numeric or user-defined conversions.
            if explicit and self.conversion(receiver,formal) not in (1,6,10):
                return None
            formals.append(formal)
            ranks.append(10 if receiver==formal else 6)
        for f,arg in zip(mapped,args):
            val = arg.children[-1]
            actual = self.argument_value(val)
            group = val.children[-1] if val.kind in _ACCESS else val
            target = self.result(f,values,tp)
            formals.append(target)
            context = target
            rank = 0
            if not f:
                pass
            elif val.kind in _LAMBDAS or group in self.methods:
                is_lambda = val.kind in _LAMBDAS
                delegate = self.delegate(_sub(f,values))
                if target==_SYSTEM+'Delegate' and is_lambda:
                    if any(not p.child('type') for p in self.lambda_params(val)):
                        return None
                    rank = 1 if self.natural_lambda(val) else 0
                elif delegate:
                    inputs,ret = delegate
                    if is_lambda:
                        parameters = self.lambda_params(val)
                        if len(inputs)!=len(parameters) and not (val.kind=='AnonymousMethodExpression'
                                                                and not val.child('parameters')):
                            return None
                        # The signature above is already instantiated. A T
                        # inside List<T> supplied by the caller is a different
                        # symbol from the method's original type variable T.
                        context = [self.result(t,{},pending) for t in inputs]
                        for param,t in zip(parameters,context):
                            declared = self.syntax(param.child('type'))
                            if declared and t and not self.identity(declared,t):
                                return None
                            if not declared and t and not t.startswith('(') and _shape(t)[0] in self.facts.types:
                                for use in self.lambda_members(param):
                                    if not self.members(t,use.name,False) and not self.extensions(use,t):
                                        return None
                        effective = self.result(ret,{},pending)
                        if not effective and self.lambda_result(val,context)=='void':
                            return None
                        rank = self.lambda_conversion(val,effective,context)
                    else:
                        applicable,body = self.method_group_result(self.methods[group][0],inputs)
                        if not applicable or (body=='void')!=(ret=='void') and body:
                            return None
                        rank = self.conversion(body,ret)
                elif _complete(target):
                    return None
            elif val.kind=='CollectionExpression':
                if target and self.element(target):
                    rank = 5
            elif (arg.identifier and arg.identifier.text=='out' and (
                    val.kind=='DeclarationExpression' and val.children[0].name=='var' and not actual or
                    val.kind=='IdentifierName' and val.name=='_' and not val.binding)):
                rank = 5 if target else 0
            elif val.kind=='NullLiteralExpression':
                if target and self.value_type(target) and not target.endswith('?'):
                    return None
                rank = 5 if target else 0
            elif val.kind in ('DefaultLiteralExpression','ImplicitObjectCreationExpression') or (
                    val.kind=='SuppressNullableWarningExpression' and val.children[0].kind=='DefaultLiteralExpression'):
                rank = 5 if target else 0
            elif val.kind=='IndexExpression' and target=='int' and m['n']=='this[]' and receiver and (
                    self.members(receiver,'Count',False) or self.members(receiver,'Length',False)):
                rank = 4
            elif not actual and val.kind=='TupleExpression' and target and target.startswith('('):
                parts = _shape(target)[1]
                if len(parts)!=len(val.children):
                    return None
                ranks_tuple = []
                for item,t in zip(val.children,parts):
                    expr = item.children[-1]
                    if expr.kind=='NullLiteralExpression':
                        ranks_tuple.append(-1 if self.value_type(t) and not t.endswith('?') else 5)
                    else:
                        ranks_tuple.append(self.conversion(type_of(expr),t,expr))
                rank = min(ranks_tuple,default=0)
            elif actual and target:
                if arg.identifier:
                    rank = 10 if self.identity(actual,target) else -1
                else:
                    rank = self.conversion(actual,target,val)
            if rank<0:
                return None
            if not rank:
                uncertain.add(len(ranks))
            ranks.append(rank)
            targets.append(context)
        if pending and not uncertain:
            return None
        if uncertain and tp and not explicit and not op.extension:
            # The declaration can be unique before type inference is done.
            # In Pair<T>(T a,T b), a known int and an unknown b need not
            # infer int. Keep only substitutions independent of those inputs.
            unresolved = set()
            for i in uncertain:
                formal = mapped[i]
                # An implicit lambda parameter receives its type from the
                # signature. Only the return can add a new inference bound.
                if isinstance(targets[i],list):
                    delegate = self.delegate(formal)
                    if delegate:
                        formal = delegate[1]
                if formal:
                    unresolved.update(v[0] for v in _TYPE_VAR.finditer(formal) if v[0] in tp)
            unresolved.intersection_update(values)
            if unresolved:
                for key in unresolved:
                    values.pop(key,None)
                for i,f in enumerate(mapped):
                    formals[i] = self.result(f,values,tp)
                    if isinstance(targets[i],list):
                        delegate = self.delegate(f)
                        if delegate:
                            targets[i] = [self.result(t,values,tp) for t in delegate[0]]
                    else:
                        targets[i] = formals[i]
        ret = self.result(m['r'],values,tp)
        preference = (not expanded,len(ps)<=len(args),not tp,sum(f.count('<') for f in mapped if f),
                      -sum(p[2] in ('In','RefReadOnlyParameter') for p in ps))
        return _Match(op,ret,targets,formals,ranks,preference,uncertain)

    def better(self,a,b):
        """One better conversion, none worse. Never sum competing arguments."""
        wins = False
        different = False
        for i,(x,y,rx,ry) in enumerate(zip(a.formals,b.formals,a.ranks,b.ranks)):
            if x!=y and (i in a.uncertain or i in b.uncertain):
                if rx==10 and ry==0 and x and y and (_HOLE in x or _HOLE in y):
                    wins = True
                    continue
                # Distinct inputs may decide this call once an unknown is
                # resolved. Keep both possible return types in that case.
                if x and y or rx==3 or ry==3:
                    return False
                if a.preference[:2]==b.preference[:2]:
                    different = True
            if rx!=ry:
                if rx<ry:
                    return False
                wins = True
            elif x and y and x!=y:
                different = True
                # For lambdas with the same parameter types, compare the
                # conversions of the body to the two return types. Distinct
                # delegate classes by themselves need not be convertible.
                j = i-int(a.option.extension)
                if (j>=0 and j<len(a.targets) and j<len(b.targets) and
                        isinstance(a.targets[j],list) and a.targets[j]==b.targets[j]):
                    left,right = self.delegate(x),self.delegate(y)
                    if left and right and left[1] and right[1]:
                        x,y = left[1],right[1]
                u,v = x.rstrip('?'),y.rstrip('?')
                if u in _NUMERIC and v in _NUMERIC:
                    xy = (u==v or v in _WIDENS[u]) and (x==u or y!=v)
                    yx = (v==u or u in _WIDENS[v]) and (y==v or x!=u)
                    if not xy and not yx:
                        xy = x in ('sbyte','short','int','long') and y in ('byte','ushort','uint','ulong')
                        yx = y in ('sbyte','short','int','long') and x in ('byte','ushort','uint','ulong')
                else:
                    xy = y=='object' or self.as_base(x,_shape(y)[0])==y
                    yx = x=='object' or self.as_base(y,_shape(x)[0])==x
                if yx and not xy:
                    return False
                wins |= xy and not yx
        return wins or not different and a.preference>b.preference

    def best(self,matches):
        if len(matches)<2:
            return matches
        # Look at an inherited overload only if no applicable declaration
        # was found on the more derived type. A pending match blocks fallback.
        first = matches[0].option
        if first.extension:
            level = min(m.option.level for m in matches)
            matches = [m for m in matches if m.option.level==level]
            # A successful overload must beat every applicable competitor.
            # If one extension certainly applies and has an identity
            # conversion where a rival necessarily does worse, that rival
            # cannot win, even if another argument would favour it.
            proven = [m for m in matches if not m.uncertain]
            if len(proven)==1:
                a = proven[0]
                matches = [m for m in matches if not any(
                    a.ranks[i]==10 and a.formals[i] in _BUILTIN and m.formals[i] in self.opaque_names
                    for i in m.uncertain)]
        elif first.owner and first.source and first.member['k']=='Method':
            matches = [m for m in matches if m.option.owner==first.owner or
                       not self.as_base(first.owner,_shape(m.option.owner)[0])]
        # Large unresolved overload sets stay available to the caller.
        if len(matches)>64:
            return matches
        return [m for m in matches if not any(other is not m and self.better(other,m)
                                             for other in matches)] or matches

    def tuple_origin(self,node):
        """Where was the tuple written on this particular value path?"""
        for _ in range(64):
            if not node:
                break
            if node in self.b.anonymous:
                return self.b.anonymous[node] if node.kind=='TupleExpression' else None
            if node.kind in _SIMPLE:
                b = _first(node.binding)
                if not b:
                    break
                if b in self.tuple_origins:
                    return self.tuple_origins[b]
                decl = self.parents[b.node] if b.node.kind=='VariableDeclarator' else b.node
                typ = decl.child('type')
                if typ in self.tuple_origins:
                    return self.tuple_origins[typ]
                sc = self.sources.get(_shape(type_of(node))[0])
                if sc in self.tuple_origins:
                    return self.tuple_origins[sc]
                node = b.value
            elif node.kind=='InvocationExpression' and node.children[0].kind in _ACCESS:
                fn = node.children[0]
                b = _first(fn.children[-1].binding)
                if b and b.kind=='method' and b.node.child('type') in self.tuple_origins:
                    return self.tuple_origins[b.node.child('type')]
                node = self.receiver_node(fn)
            elif node.kind in _ACCESS:
                node = node.children[-1]
            elif node.kind in ('SwitchExpression','ConditionalExpression'):
                # The merged type determines which names survived. Use the
                # first contributing arm for the location of a retained name.
                arms = (c.children[-1] if c.kind=='SwitchExpressionArm' else c for c in node.children[1:])
                node = next((c for c in arms if (type_of(c) or '').startswith('(')),None)
            elif node.kind in ('ParenthesizedExpression','ElementAccessExpression','AwaitExpression',
                                'SuppressNullableWarningExpression','InvocationExpression'):
                node = node.children[0]
            else:
                return self.tuple_origins.get(node.child('type'))

    def anonymous_origin(self,node):
        """Follow a projection's value to its initializer, independent of its shape."""
        for _ in range(64):
            if not node:
                break
            if node.kind=='AnonymousObjectCreationExpression':
                return self.b.anonymous[node]
            if node in self.anon_origins:
                return self.anon_origins[node]
            if node.kind in _SIMPLE:
                b = _first(node.binding)
                if not b:
                    break
                if b in self.anon_origins:
                    return self.anon_origins[b]
                node = b.value
            elif node.kind in _ACCESS:
                node = node.children[-1]
            elif node.kind in ('ParenthesizedExpression','ElementAccessExpression','AwaitExpression',
                                'SuppressNullableWarningExpression'):
                node = node.children[0]
            else:
                break

    def contextualize(self,args,matches,name,fixed=False):
        origin = None
        if self.tuple_origins and name and self.parents[name].kind in _ACCESS and any(
                arg.children[-1].kind in _LAMBDAS or arg.children[-1].kind=='DeclarationExpression' for arg in args):
            origin = self.tuple_origin(self.receiver_node(self.parents[name]))

        # In M<T>(Func<A,T> create, Action<B<T>> configure), a property
        # read inside configure belongs to the result of create. Even an
        # identical projection inside configure has its own source locations.
        projections = {}
        if self.anon_types and name:
            access = self.parents[name]
            sources = [self.receiver_node(access)] if access.kind in _ACCESS else []
            for arg in args:
                val = arg.children[-1]
                if val.kind in _LAMBDAS:
                    sources.extend(self.lambda_body(val)[1])
                else:
                    sources.append(val)
            for expr in sources:
                sc = self.anonymous_origin(expr)
                if sc in self.anon_types:
                    t = self.anon_types[sc]
                    if projections.setdefault(t,sc) is not sc:
                        projections[t] = None
            result = _common(m.result for m in matches)
            if result and '<anonymous type:' in result:
                call = self.parents.get(access) if access.kind in _ACCESS else access
                if call and call.kind=='InvocationExpression':
                    for shape,scope in projections.items():
                        if shape in result and scope:
                            self.anon_origins[call] = scope

        def assign_input(node,t):
            b = self.decls.get(node)
            if origin and b and t and '(' in t and self.tuple_origins.get(b) is not origin:
                self.tuple_origins[b] = origin
                self.changed = True
            if b and t and '<anonymous type:' in t:
                origins = [sc for shape,sc in projections.items() if sc and shape in t]
                if len(origins)==1 and self.anon_origins.get(b) is not origins[0]:
                    self.anon_origins[b] = origins[0]
                    self.changed = True
            self.assign(b,t)

        for i,arg in enumerate(args):
            val = arg.children[-1]
            targets = [m.targets[i] for m in matches]
            if val.kind in _LAMBDAS:
                for j,p in enumerate(self.lambda_params(val)):
                    if not p.child('type') and all(isinstance(ts,list) and j<len(ts) for ts in targets):
                        assign_input(p,_common(ts[j] for ts in targets))
            elif val.kind=='DeclarationExpression' and val.children[0].name=='var':
                if fixed or all(not m.uncertain for m in matches):
                    assign_input(val.children[-1],_common(targets))
            elif val.kind in ('ImplicitObjectCreationExpression','DefaultLiteralExpression','CollectionExpression'):
                target = _common(targets)
                if target and self.expected.get(val)!=target:
                    self.changed = True
                    self.expected[val] = target

    def bind_options(self,n,options,returns):
        if n is None or not options:
            return
        if options[0].source:
            bindings = [op.source for op in options if op.source]
            n.binding = bindings if bindings[0].kind=='method' else bindings[0]
            return
        bindings = []
        for op,t in zip(options,returns):
            m = op.member
            b = Binding('library',m['n'],n,n.identifier,self.scopes[n],_complete(t))
            b.start = b.end = None
            b.symbol = op.owner+'.'+m['n']
            b.is_static = m['s']
            b.extension = op.extension
            b.parameters = tuple(tuple(p) for p in m.get('p',()))
            bindings.append(b)
        n.binding = bindings[0] if len(bindings)==1 else bindings
        n.resolved_type = _complete(_common(returns))

    def no_extension_fallback(self,op,name,receiver):
        """Is lookup confined to ordinary methods, even if an argument fails?"""
        if op.extension or op.member['k']!='Method':
            return False
        if name is None:
            # Direct invocation of a delegate has a fixed Invoke signature.
            return op.member['n']=='Invoke'
        parent = self.parents[name]
        if parent.kind not in _ACCESS or op.member['s']:
            return True
        return bool(receiver and not self.extensions(name,receiver))

    def same_unknown_inputs(self,matches):
        # Ranking on known arguments is decisive if every remaining method
        # requires the very same conversions on the unknown ones. A params
        # array can still switch forms once the last argument becomes known.
        first = matches[0]
        for m in matches:
            ps = m.option.member.get('p',())
            if m.uncertain!=first.uncertain or ps and ps[-1][4]:
                return False
            for i in first.uncertain:
                if not _complete(m.formals[i]) or m.formals[i]!=first.formals[i]:
                    return False
        return True

    def call(self,options,args,name=None,receiver=None):
        if not options:
            return None
        explicit = self.type_args(name) if name else ()
        scored = [self.score(op,args,explicit,receiver) for op in options]
        matches = [item for item in scored if item is not None]
        # The lexical identity of a local function (and of its named
        # parameters) survives even an ill-formed argument list.
        local = options[0].source and options[0].source.kind=='local_function'
        if name and options[0].member['k']=='Method' and not local:
            name.binding = None
            name.resolved_type = None
            for arg in args:
                if arg.child('name'):
                    label = arg.child('name').children[0]
                    label.binding = label.resolved_type = None
        if not matches:
            if (name and receiver and not options[0].extension and not options[0].member['s']
                    and self.parents[name].kind in _ACCESS):
                return self.call(self.extensions(name,receiver),args,name,receiver)
            return None
        possible = matches
        matches = self.best(possible)
        # Count signatures after matching names, optional/params slots and
        # known conversions, before using derived-member precedence. An
        # uncertain derived method cannot exclude a viable base method.
        uncertain = any(m.uncertain for m in matches)
        ordinary = uncertain and self.no_extension_fallback(matches[0].option,name,receiver)
        fixed = ordinary and len(matches)==1 and (len(possible)==1 or self.same_unknown_inputs(possible))
        self.contextualize(args,matches,name,fixed)
        opts = [item.option for item in matches]
        returns = [item.result for item in matches]
        if any(op.owner!=opts[0].owner for op in opts):
            return None
        if len(opts)>1 and any(op.source for op in opts):
            return None
        if uncertain and not fixed:
            if ordinary and len(matches)>1 and all(not op.source and not op.member['s'] for op in opts):
                # Leave the method undecided. A result shared by every
                # possible signature can still type the next receiver.
                return _common(m.result for m in possible)
            # Keep an unresolved metadata overload set if its symbol is
            # fixed by a static receiver. Never select a single guess.
            if not (len(opts)>1 and all(not op.source and op.member['s'] and not op.extension for op in opts)):
                return None
        self.bind_options(name,opts,returns)
        if opts[0].source and (name or opts[0].member['n']=='Invoke'):
            for i,arg in enumerate(args):
                if arg.child('name'):
                    label = arg.child('name').children[0]
                    label.binding = self.b.named_parameter(opts[0].source.node,label.name)
                    offset = int(opts[0].extension)
                    label.resolved_type = _complete(_common(m.formals[i+offset] for m in matches))
        return _common(returns)

    def containing(self,n):
        return self.full.get(self.b.containing_type(self.scopes[n]))

    def expected_type(self,n):
        item = n
        wrappers = []
        t = None
        while item:
            if item in self.expected:
                t = self.expected[item]
                break
            p = self.parents.get(item)
            if not p:
                break
            k = p.kind
            if k in ('VariableDeclaration','PropertyDeclaration','IndexerDeclaration','CastExpression',
                     'ObjectCreationExpression','ArrayCreationExpression') or k in _FUNCTIONS:
                t = self.syntax(p.child('type'))
                if k in _FUNCTIONS and t and t.startswith((_TASKS+'Task<',_TASKS+'ValueTask<')):
                    if 'async' in self.text[p.start:p.identifier.start].split():
                        t = _type_parts(t)[0]
                break
            if k.endswith('AssignmentExpression') and item.role=='right':
                t = type_of(p.children[0])
                break
            if k=='CoalesceExpression':
                t = type_of(p.children[0])
                break
            if k in ('CollectionExpression','ArrayInitializerExpression','CollectionInitializerExpression'):
                wrappers.append('element')
            elif k in _LAMBDAS:
                wrappers.append('return')
            elif k not in ('VariableDeclarator','EqualsValueClause','ImplicitObjectCreationExpression',
                            'ReturnStatement','Block','ArrowExpressionClause','ExpressionElement','ConditionalExpression',
                            'ParenthesizedExpression','SwitchExpressionArm','SwitchExpression','CheckedExpression',
                            'UncheckedExpression','GetAccessorDeclaration','AccessorList','SuppressNullableWarningExpression',
                            'LockStatement','IfStatement','ElseClause','TryStatement','CatchClause','UsingStatement'):
                break
            item = p
        for role in reversed(wrappers):
            if role=='return':
                delegate = self.delegate(t)
                t = delegate[1] if delegate else None
            else:
                t = self.element(t)
        return t

    def receiver_node(self,n):
        if n.kind in ('MemberBindingExpression','ElementBindingExpression'):
            outer = self.b.conditional_parent(n)
            if outer:
                return outer.children[0]
        elif n.children:
            return n.children[0]

    def receiver_type(self,p):
        r = self.receiver_node(p)
        t = type_of(r) or self.qualified.get(r)
        if t and p.kind in ('MemberBindingExpression','ElementBindingExpression'):
            t = t.rstrip('?')
        if t and p.kind=='PointerMemberAccessExpression' and t.endswith('*'):
            t = t[:-1]
        return t

    def pattern_type(self,n):
        child = n
        p = self.parents.get(child)
        levels = 0
        t = None
        while p:
            if p.kind in ('SwitchStatement','SwitchExpression','IsPatternExpression'):
                t = type_of(p.children[0])
                break
            if p.kind=='RecursivePattern' and p.child('type'):
                t = self.syntax(p.child('type'))
                break
            if p.kind=='Subpattern' and p.children[0].kind in ('NameColon','ExpressionColon') and child is not p.children[0]:
                t = type_of(p.children[0].children[0])
                break
            if p.kind=='ListPattern' and child.kind!='SlicePattern':
                levels += 1
            child = p
            p = self.parents.get(p)
        for _ in range(levels):
            t = self.element(t)
        return t

    def initializer_type(self,p):
        outer = self.parents.get(p)
        create = self.parents.get(outer)
        if create and create.kind=='WithExpression':
            return type_of(create.children[0])
        if create and create.kind=='ImplicitObjectCreationExpression':
            return self.expected_type(create)
        if create and create.kind=='SimpleAssignmentExpression':
            return type_of(create.children[0])
        return self.syntax(create.child('type')) if create else None

    def file_value(self,b,receiver,n):
        if b.scope in self.conflicts:
            # A conflicting type declaration blocks lookup from outside.
            # A positional property used lexically inside the very record
            # that declares it still has its own explicit annotation.
            if b.kind!='property' or b.node.kind!='Parameter' or self.parents[n].kind in _ACCESS:
                return None
            record = self.parents[self.parents[b.node]]
            if not record.start<=n.start<record.end:
                return None
        if b.kind in ('property','field') and b.scope.kind=='type' and sum(
                x.kind==b.kind and x.node.kind!='Parameter' and not x.explicit for x in b.scope.symbols[b.name])>1:
            return None
        return self.specialize(b,self.declared(b),receiver)

    def specialize(self,b,t,receiver):
        if t and receiver and b.scope in self.full:
            definition = self.full[b.scope]
            base = self.as_base(receiver,_shape(definition)[0])
            if not base and _type_params(b.scope.node):
                return None
            t = _sub(t,_generic_values(definition,base))
        return t

    def attribute_type(self,node):
        t = self.syntax(node)
        if self.as_base(t,_ATTRIBUTE):
            return t
        name = node
        prefix = None
        if node.kind in ('AliasQualifiedName','QualifiedName'):
            name = node.children[1]
            prefix = self.syntax(node.children[0])
            if not prefix:
                return None
        if name.kind in _SIMPLE and not name.identifier.text.startswith('@'):
            t = self.simple_type(name,prefix=prefix,suffix='Attribute')
            if self.as_base(t,_ATTRIBUTE):
                return t

    def matching_arity(self,options,n):
        count = _arity(n)
        if count:
            return [op for op in options if op.member['k']=='Method' and len(op.member.get('tp',()))==count]
        return options

    def simple_members(self,n):
        """Search each enclosing type with its bases, then lexical static imports."""
        scope = self.scopes[n]
        while scope:
            if scope.kind=='type':
                receiver = self.full.get(scope)
                options = self.matching_arity(self.members(receiver,n.name),n)
                if options:
                    return options,receiver
            scope = scope.parent
        scope = self.scopes[n]
        excluded = False
        imports = set()
        while scope:
            options = []
            for container,t in self.statics.get(scope,()):
                if t in imports or not container.start<=n.start<container.end:
                    continue
                imports.add(t)
                for op in self.matching_arity(self.members(t,n.name,True),n):
                    if op.member.get('x') or op.source and op.source.extension:
                        excluded = True
                    else:
                        options.append(op)
            if options:
                return options,None
            scope = scope.parent
        b = _first(n.binding)
        discard = n.name=='_' and n.role=='left' and self.parents[n].kind=='SimpleAssignmentExpression'
        if (excluded or discard) and b and b.kind=='static_import' and len(imports)==len(b.imports):
            n.binding = None
        return [],None

    def rejected_receiver(self,n):
        # The file-only pass may have propagated an overload's return type
        # before the argument types became available. Do not reuse members
        # reached through a call that subsequently failed applicability.
        for _ in range(64):
            if not n:
                break
            if n.kind=='InvocationExpression':
                fn = n.children[0]
                name = fn.children[-1] if fn.kind in _ACCESS else fn
                if name in self.methods and not type_of(n):
                    return True
                n = fn
            elif n.kind in _SIMPLE:
                b = _first(n.binding)
                if not b or b.type:
                    break
                n = b.value
            elif n.kind in _ACCESS:
                n = self.receiver_node(n)
            elif n.kind in ('ParenthesizedExpression','ElementAccessExpression','AwaitExpression',
                            'SuppressNullableWarningExpression','ConditionalAccessExpression'):
                n = n.children[0]
            else:
                break
        return False

    def name(self,n):
        p = self.parents[n]
        outer = self.parents.get(p)
        k = p.kind
        b = _first(self.original[n])
        name = n.name
        access = k in _ACCESS and n is p.children[-1]
        static = None
        receiver = None
        if k=='Attribute' or k in ('QualifiedName','AliasQualifiedName') and outer and outer.kind=='Attribute' and n is p.children[-1]:
            return None
        if k in ('NameEquals','NameColon') and n not in self.decls:
            if outer and outer.kind=='AttributeArgument' and k=='NameEquals':
                attr = self.parents[self.parents[outer]]
                receiver = self.attribute_type(attr.child('type'))
            elif outer and outer.kind=='Subpattern':
                receiver = self.pattern_type(n)
            else:
                return None
            static = False
        elif access:
            r = self.receiver_node(p)
            receiver = self.receiver_type(p)
            static = r in self.qualified
            if static and receiver:
                nested = self.simple_type(n,prefix=receiver)
                if nested:
                    self.qualified[n] = nested
                    return None
            if not receiver:
                if b and b.scope.kind=='anonymous' and self.anonymous_origin(r) is b.scope:
                    return self.declared(b)
                if b and (r in self.ambiguous or self.rejected_receiver(r)):
                    n.binding = n.resolved_type = None
                return None
            if receiver=='dynamic':
                n.binding = None
                return 'dynamic'
            receiver = self.constrained(n,receiver,name)
        elif k=='SimpleAssignmentExpression' and n.role=='left' and outer and outer.kind in (
                'ObjectInitializerExpression','WithInitializerExpression'):
            receiver = self.initializer_type(p)
            static = False
        elif (n.role in ('type','element_type','return_type') or k in (
                'TypeArgumentList','QualifiedName','AliasQualifiedName','NullableType','PointerType','TypePattern',
                'TypeParameterConstraintClause','UsingDirective','GotoStatement') or k in _NAMESPACES):
            return None
        elif b and b.kind in _TYPE_NAMES:
            q = self.syntax(n)
            if q:
                self.qualified[n] = q
            return None
        elif not b or b.kind=='static_import':
            if name=='args' and self.b.global_scope and k not in ('NameEquals','NameColon'):
                sc = self.scopes[n]
                while sc:
                    if sc is self.b.global_scope:
                        # The top-level program's parameter has no written
                        # declaration span. Do not invent a local binding.
                        n.binding = None
                        return 'string[]'
                    sc = sc.parent
            if k in _ACCESS and n is p.children[0]:
                q = self.syntax(n)
                if q:
                    self.qualified[n] = q
                    return None
        if (b and b.kind in _MEMBER and b.is_static and static is None and
                self.full.get(b.scope) in self.environment(n)[2]):
            # An imported source member can have been selected before its
            # competitor on a metadata base was visible to the file pass.
            enclosing = self.b.containing_type(self.scopes[n])
            while enclosing and enclosing is not b.scope:
                if self.members(self.full.get(enclosing),name):
                    b = None
                    break
                enclosing = self.b.containing_type(enclosing.parent)
        if access and receiver in self.anon:
            sc = self.anonymous_origin(r)
            if self.anon_types.get(sc)!=receiver:
                sc = self.anon[receiver]
            member = sc.find(name) if sc else None
            if member:
                n.binding = member
                return self.declared(member)
            if b and b.scope.kind=='anonymous':
                n.binding = b = None
        if (access and b and b.kind in ('field','property','event') and b.scope in self.full and
                _shape(receiver)[0] in self.sources and not self.as_base(receiver,_shape(self.full[b.scope])[0])):
            # A previous candidate can have given this lambda parameter a
            # different input. Repeat lookup on the actual receiver.
            n.binding = n.resolved_type = b = None
        if receiver and receiver.startswith('(') and receiver.endswith(')?') and b and b.scope.kind=='tuple':
            # Nullable<T> does not expose T's fields without .Value or ?.
            n.binding = n.resolved_type = b = None
        if receiver and receiver.startswith('(') and receiver.endswith(')'):
            # The source field supplies the location, the constructed tuple
            # supplies the substituted type (including nested tuple labels).
            for i,part in enumerate(_type_parts(receiver),1):
                field,label = _tuple_part(part)
                if name==label or name=='Item'+str(i):
                    sc = self.tuple_origin(self.receiver_node(p)) if access else None
                    sc = sc or self.tuple_scopes.get(receiver)
                    if sc and not b:
                        n.binding = sc.find(name)
                    return field
        if b and b.kind not in ('static_import','method','local_function'):
            if access and b.scope.kind=='type' and receiver and receiver.isidentifier() and receiver not in _BUILTIN:
                return None
            t = self.file_value(b,receiver or self.containing(n),n)
            if t and k=='SimpleMemberAccessExpression' and p.children[0] is n:
                # In Color Color, a static-only member through the shared
                # spelling selects the type. An instance member keeps the value.
                if (name==_simple_type_name(t) or name in self.b.aliases or _CLR.get(name)==t) and self.simple_type(n)==t:
                    member = p.children[-1].name
                    if self.members(t,member,True) and not self.members(t,member,False):
                        self.qualified[n] = t
                        n.binding = None
                        n.resolved_type = None
                        return None
            return t
        if b and b.kind=='local_function':
            options = self.file_options(b)
        elif static is not None:
            options = self.matching_arity(self.members(receiver,name,static),n)
            if (access and options and options[0].member['k']!='Method' and outer and
                    outer.kind=='InvocationExpression' and outer.children[0] is p and
                    not self.delegate(_sub(options[0].member['r'],options[0].values))):
                options = []
            if not options and access and not static:
                # A missing property on an unindexed receiver is insufficient
                # evidence for an extension method group of the same name.
                key = _shape(receiver)[0]
                if (key in self.sources or key in self.facts.types or receiver.endswith(']') or
                        outer and outer.kind in ('InvocationExpression','Argument') or
                        self.delegate(self.expected_type(p))):
                    options = self.matching_arity(self.extensions(n,receiver),n)
        else:
            options,receiver = self.simple_members(n)
        if not options:
            return None
        if options[0].member['k']=='Method':
            self.methods[n] = (options,receiver)
            fn = p if access else n
            call = self.parents.get(fn)
            if call and call.kind=='InvocationExpression' and call.children[0] is fn:
                return None
        explicit = self.type_args(n)
        returns = []
        for op in options:
            tp = op.member.get('tp',())
            values = dict(op.values)
            values.update((k,v) for k,v in zip(tp,explicit) if v)
            returns.append(self.result(op.member['r'],values,tp))
        self.bind_options(n,options,returns)
        if options[0].member['k']!='Method':
            return _common(returns)

    def invocation(self,n):
        fn,arguments = n.children
        while fn.kind in ('ParenthesizedExpression','SuppressNullableWarningExpression'):
            fn = fn.children[0]
        name = fn.children[-1] if fn.kind in _ACCESS else fn
        if (fn.kind=='IdentifierName' and fn.identifier.text=='nameof' and fn not in self.methods and
                (not self.original.get(fn) or _first(self.original[fn]).kind=='static_import')):
            if len(arguments.children)==1:
                arg = arguments.children[0].children[-1]
                if arg.kind in _SIMPLE and not arg.binding and not type_of(arg):
                    t = self.syntax(arg)
                    if t:
                        self.qualified[arg] = t
            return 'string'
        if type_of(fn)=='dynamic' or any(type_of(arg.children[-1])=='dynamic' for arg in arguments.children):
            return 'dynamic'
        if name in self.methods:
            options,receiver = self.methods[name]
            return self.call(options,arguments.children,name,receiver)
        if fn.kind in _ACCESS:
            receiver = self.receiver_type(fn)
            if receiver and receiver.startswith(_BUILDERS) and _shape(receiver)[0] not in self.sources:
                return self.builder_call(receiver,name.name,arguments.children)
            if name.name=='Invoke' and receiver:
                signature = self.delegate(receiver)
                if signature and len(signature[0])==len(arguments.children):
                    return signature[1]
        delegate = type_of(fn)
        if delegate and delegate.startswith('delegate*'):
            parts = _type_parts(delegate)
            if not parts or len(parts)!=len(arguments.children)+1:
                return None
            params = []
            for part in parts[:-1]:
                mod = next((v for v in ('ref','out','in') if part.startswith(v+' ')),None)
                t = part[len(mod)+1:] if mod else part
                params.append((None,t,mod.title() if mod else 'None',False,False))
            result = parts[-1].removeprefix('ref ').removeprefix('readonly ')
            op = _Overload(delegate,dict(n='Invoke',k='Method',p=params,r=result))
            match = self.score(op,arguments.children,(),delegate)
            return result if match and not match.uncertain else None
        options = self.members(delegate,'Invoke',False)
        if options:
            return self.call(options,arguments.children)
        if delegate:
            signature = self.delegate(delegate)
            if signature and len(signature[0])==len(arguments.children):
                return signature[1]

    def builder_call(self,receiver,name,args):
        """Project entity types into EF model selectors outside the indexed namespaces.

        The real ModelBuilder signatures supply EntityTypeBuilder<TEntity>.
        Keep these flow rules separate from metadata binding. No symbol is
        emitted for a method missing from the index.
        """
        key,types = _shape(receiver)
        if not types:
            return None
        kind = key[len(_BUILDERS):]
        if kind=='PropertyBuilder#1' and name in ('HasMaxLength','IsRequired','HasPrecision','IsUnicode'):
            return receiver
        if kind=='IndexBuilder#1' and name=='IsUnique':
            return receiver
        if not args or args[0].children[-1].kind not in _LAMBDAS:
            return None
        selector = args[0].children[-1]
        parameters = self.lambda_params(selector)
        if len(parameters)!=1:
            return None
        if kind=='EntityTypeBuilder#1' and name in ('Property','HasKey','HasIndex','HasOne','HasMany',
                                                    'OwnsMany','OwnsOne','Ignore','HasAlternateKey'):
            self.assign(self.decls.get(parameters[0]),types[0])
            selected = self.lambda_result(selector)
            if name=='Property':
                return _construct(_BUILDERS+'PropertyBuilder',[selected])
            if name in ('HasKey','HasAlternateKey'):
                return _BUILDERS+'KeyBuilder'
            if name=='HasIndex':
                return _construct(_BUILDERS+'IndexBuilder',types)
            if name=='HasOne':
                return _construct(_BUILDERS+'ReferenceNavigationBuilder',[types[0],selected])
            if name=='HasMany':
                return _construct(_BUILDERS+'CollectionNavigationBuilder',[types[0],self.element(selected)])
        if kind=='ReferenceNavigationBuilder#2' and name=='WithMany':
            self.assign(self.decls.get(parameters[0]),types[1])
            return _construct(_BUILDERS+'ReferenceCollectionBuilder',types[::-1])
        if kind=='ReferenceCollectionBuilder#2' and name in ('HasForeignKey','HasPrincipalKey'):
            self.assign(self.decls.get(parameters[0]),types[1 if name=='HasForeignKey' else 0])
            return receiver

    def assign(self,b,t):
        if b and t and len(t)<=_MAX_TYPE and self.values.get(b)!=t:
            self.values[b] = t
            self.changed = True

    def deconstructed(self,t,count,index):
        if not t:
            return None
        key,parts = _shape(t)
        if key in ('tuple#'+str(count),_GENERIC+'KeyValuePair#2') and len(parts)==count:
            return parts[index]
        results = []
        for method in self.members(t,'Deconstruct',False):
            params = method.member.get('p',())
            if len(params)==count and all(p[2]=='Out' for p in params):
                results.append(_sub(params[index][1],method.values))
        if results:
            return _common(results)
        sc = self.sources.get(key)
        if sc and sc.node.kind in ('RecordDeclaration','RecordStructDeclaration'):
            params = sc.node.child('parameters')
            if params and len(params.children)==count:
                typ = self.syntax(params.children[index].child('type'))
                return _sub(typ,_generic_values(self.full[sc],t))

    def deconstruct(self,left,t):
        pending = [(left,t)]
        while pending:
            node,typ = pending.pop()
            if not typ:
                continue
            if node.kind in ('Argument','DeclarationExpression'):
                pending.append((node.children[-1],typ))
            elif node.kind in ('ParenthesizedVariableDesignation','TupleExpression'):
                for i,child in enumerate(node.children):
                    pending.append((child,self.deconstructed(typ,len(node.children),i)))
            elif node.kind=='SingleVariableDesignation':
                b = self.decls.get(node)
                if b and not b.type:
                    self.assign(b,typ)

    def update_declaration(self,n,b):
        k = n.kind
        if k=='VariableDeclarator':
            typ = self.parents[n].child('type')
            while typ and typ.kind in ('RefType','ScopedType'):
                typ = typ.children[0]
            if typ and typ.name=='var' and not self.syntax(typ):
                val = b.value
                while val and val.kind=='ParenthesizedExpression':
                    val = val.children[0]
                self.assign(b,self.natural_lambda(val) if val and val.kind in _LAMBDAS else type_of(val))
        elif b.kind=='range_variable' and not self.query_available(n):
            return
        elif k in ('ForEachStatement','FromClause','JoinClause'):
            if not self.syntax(n.child('type')):
                source = type_of(b.value)
                if k=='ForEachStatement' and source and source.startswith(_GENERIC+'IAsyncEnumerable<') and not (
                        self.text.startswith('await',n.start)):
                    return
                self.assign(b,self.element(source))
        elif k=='JoinIntoClause':
            self.assign(b,_construct(_GENERIC+'IEnumerable',[self.element(type_of(b.value))]))
        elif k=='QueryContinuation':
            clause = self.parents[b.value]
            t = type_of(b.value)
            if clause.kind=='GroupClause':
                t = _construct(_SYSTEM+'Linq.IGrouping',[type_of(clause.child('key')),t])
            self.assign(b,t)
        elif k in ('LetClause','Argument','AnonymousObjectMemberDeclarator'):
            self.assign(b,type_of(b.value))
        elif k=='Parameter' and b.scope.kind=='lambda' and not b.type:
            lam = b.scope.node
            outer = self.parents[lam]
            if outer.kind in _LAMBDAS:
                enclosing = self.delegate(self.expected_type(outer))
                target = self.delegate(enclosing[1]) if enclosing else None
            else:
                target = self.delegate(self.expected_type(lam))
            if target:
                idx = self.lambda_params(lam).index(n)
                if idx<len(target[0]):
                    self.assign(b,target[0][idx])
        elif k=='SingleVariableDesignation' and not b.type:
            group = self.parents[n]
            if group.kind=='DeclarationExpression':
                b.inferred = None
            if group.kind in ('VarPattern','RecursivePattern'):
                t = self.pattern_type(n)
                if t and group.kind=='RecursivePattern':
                    t = t.rstrip('?')
                self.assign(b,t)

    def tuple_type(self,n):
        named = n.kind=='AnonymousObjectCreationExpression'
        sc = self.b.anonymous[n]
        parts = []
        counts = Counter(b.name for b in sc.bindings)
        for i,b in enumerate(sc.bindings,1):
            t = self.declared(b)
            if not t:
                return None
            label = b.name if named or counts[b.name]==1 and b.name!='Item'+str(i) else None
            parts.append(t+(' '+label if label else ''))
        if named:
            typ = 'global::<anonymous type: '+', '.join(parts)+'>'
            self.anon_types[sc] = typ
            if self.anon.setdefault(typ,sc) is not sc:
                self.anon[typ] = None
            return typ
        t = '('+', '.join(parts)+')'
        if self.tuple_scopes.setdefault(t,sc) is not sc:
            self.tuple_scopes[t] = None
        return t

    def query_available(self,n):
        p = n
        while p and p.kind!='QueryExpression':
            p = self.parents[p]
        if not p or _SYSTEM+'Linq' not in self.environment(p)[1]:
            return False
        if p not in self.queries:
            self.queries[p] = [c.child('source') for c in walk(p) if c.kind in ('FromClause','JoinClause')]
        return all(type_of(source) for source in self.queries[p] if source.end<=n.end)

    def unify_results(self,nodes,types=None):
        values = []
        for i,child in enumerate(nodes):
            if child.kind in ('NullLiteralExpression','DefaultLiteralExpression','ThrowExpression','CollectionExpression'):
                continue
            t = type_of(child) if types is None else types[i]
            if not t:
                return None
            values.append(t)
        if not values:
            return None
        if all(t==values[0] for t in values):
            return values[0]
        if all(v.startswith('(') for v in values):
            # Infer from actual arm types, without inventing a tuple of
            # independently widened components that no arm supplied.
            suffix = values[0][values[0].rfind(')')+1:]
            parts = [[_tuple_part(part) for part in _type_parts(t)] for t in values]
            if all(len(row)==len(parts[0]) and t[t.rfind(')')+1:]==suffix for row,t in zip(parts,values)):
                candidates = dict.fromkeys(tuple(t for t,label in row) for row in parts)
                if len(candidates)>64:
                    return None
                best = [target for target in candidates if all(
                    all(self.conversion(x,y)>0 for x,y in zip(row,target)) for row in candidates)]
                if len(best)!=1:
                    return None
                merged = []
                for typ,items in zip(best[0],zip(*parts)):
                    name = _common(label for t,label in items)
                    merged.append(typ+(' '+name if name else ''))
                return '('+', '.join(merged)+')'+suffix
        if _common(values):
            return next((t for t in values if t.endswith('?')),values[0])
        if all(t in _NUMERIC for t in values):
            possible = {t for t in values if all(v==t or t in _WIDENS[v] for v in values)}
            return _common(possible)
        for t in dict.fromkeys(values):
            if all(self.as_base(v,_shape(t)[0])==t for v in values):
                return t

    def operators(self,n,x,y):
        kind = n.kind
        symbol,metadata = {'AddExpression':('+','op_Addition'),'SubtractExpression':('-','op_Subtraction'),
                           'MultiplyExpression':('*','op_Multiply'),'DivideExpression':('/','op_Division'),
                           'ModuloExpression':('%','op_Modulus')}[kind]
        matches = []
        for t in dict.fromkeys((x,y)):
            if not t or t in _NUMERIC or t=='string':
                continue
            sc = self.sources.get(_shape(t)[0])
            options = self.members(t,symbol if sc else metadata,True)
            for op in options:
                ps = op.member.get('p',())
                if len(ps)!=2:
                    continue
                formals = [_sub(p[1],op.values) for p in ps]
                ranks = [self.conversion(actual,formal,expr) for actual,formal,expr
                         in zip((x,y),formals,n.children)]
                if min(ranks)>=0:
                    matches.append(_Match(op,_sub(op.member['r'],op.values),(),formals,ranks,(),set()))
        return self.best(matches)

    def binary(self,n):
        k = n.kind
        left,right = map(type_of,n.children)
        if 'dynamic' in (left,right):
            return 'dynamic'
        if not left or not right:
            if k=='AddExpression' and 'string' in (left,right) and any(
                    c.kind=='NullLiteralExpression' for c in n.children):
                return 'string'
            return None
        x,y = left.rstrip('?'),right.rstrip('?')
        options = self.operators(n,x,y)
        if options:
            return _common(m.result for m in options)
        if k in ('AddExpression','SubtractExpression'):
            if k=='AddExpression' and 'string' in (x,y):
                return 'string'
            integral = _NUMERIC-{'float','double','decimal'}
            if x.endswith('*') and y in integral:
                return x
            if y.endswith('*') and x in integral and k=='AddExpression':
                return y
            if x.endswith('*') and x==y and k=='SubtractExpression':
                return 'long'
        if x in _NUMERIC and y in _NUMERIC:
            if 'decimal' in (x,y) and ('double' in (x,y) or 'float' in (x,y)):
                return None
            if 'uint' in (x,y) and (x in ('int','sbyte','short') or y in ('int','sbyte','short')):
                i = int(x=='uint')
                if self.numeric_conversion((x,y)[i],'uint',n.children[i]):
                    return 'uint'
                return 'long'
            for t in ('decimal','double','float','ulong','long','nuint','nint','uint'):
                if t in (x,y):
                    return t
            return 'int'

    def expression(self,n):
        k = n.kind
        if k in _SIMPLE:
            return self.name(n)
        if k=='Attribute':
            # The name precedes its arguments in the walk. Wait until all
            # constructor argument types are available to choose a signature.
            typ = n.child('type')
            name = typ if typ.kind in _SIMPLE else typ.children[-1]
            b = _first(name.binding)
            if not b or b.kind in ('static_import','type'):
                target = self.attribute_type(typ)
                if b and b.kind=='type':
                    name.binding = None
                args = n.child('arguments')
                positional = [a for a in args.children if not a.child('name') or a.child('name').kind!='NameEquals'] if args else ()
                self.call(self.members(target,'.ctor'),positional,name)
            return None
        if k in ('AliasQualifiedName','QualifiedName','PredefinedType'):
            t = self.syntax(n)
            if t:
                self.qualified[n] = t
            return None
        if k in _ACCESS:
            member = n.children[-1]
            if member in self.qualified:
                self.qualified[n] = self.qualified[member]
            return type_of(member)
        if k=='InvocationExpression':
            return self.invocation(n)
        if k in ('ObjectCreationExpression','ImplicitObjectCreationExpression'):
            t = self.syntax(n.child('type')) if k=='ObjectCreationExpression' else self.expected_type(n)
            args = n.child('arguments')
            if args and args.children:
                self.call(self.members(t,'.ctor'),args.children)
            return t
        if k in ('ArrayCreationExpression','CastExpression','AsExpression','DefaultExpression','DeclarationExpression'):
            return self.syntax(n.children[-1] if k=='AsExpression' else n.children[0])
        if k in ('StackAllocArrayCreationExpression','ImplicitStackAllocArrayCreationExpression'):
            if k=='StackAllocArrayCreationExpression':
                elem = _array_element(self.syntax(n.children[0]))
            else:
                elem = self.unify_results(n.children[0].children)
            if elem:
                target = self.expected_type(n)
                if target and _shape(target)[0] in (_SYSTEM+'Span#1',_SYSTEM+'ReadOnlySpan#1'):
                    return _construct(_SYSTEM+'Span',[elem])
                return elem+'*'
        if k=='PointerIndirectionExpression':
            t = type_of(n.children[0])
            if t and t.endswith('*'):
                return t[:-1]
        if k=='AddressOfExpression':
            t = type_of(n.children[0])
            if t:
                return t+'*'
            group = n.children[0]
            if group.kind in _ACCESS:
                group = group.children[-1]
            methods = self.methods.get(group,((),))[0]
            if len(methods)==1 and methods[0].member['s'] and not methods[0].member.get('tp'):
                op = methods[0]
                params = op.member.get('p',())
                if all(p[2]=='None' and p[1] for p in params) and op.member['r']:
                    types = [_sub(p[1],op.values) for p in params]+[_sub(op.member['r'],op.values)]
                    if all(types):
                        return 'delegate*<'+', '.join(types)+'>'
        if k=='ImplicitArrayCreationExpression':
            init = n.children[0]
            t = self.unify_results(init.children)
            if t:
                return t+'['+','*self.text[n.start:init.start].count(',')+']'
        if k in ('ElementAccessExpression','ElementBindingExpression'):
            t = self.receiver_type(n)
            args = n.children[-1].children
            if t=='dynamic' or any(type_of(arg.children[-1])=='dynamic' for arg in args):
                return 'dynamic'
            if t and args and args[0].children[-1].kind=='RangeExpression':
                if t.endswith(']') or t=='string':
                    return t
                slices = self.members(t,'Slice',False)
                if slices:
                    return _common(_sub(op.member['r'],op.values) for op in slices)
            if t and (t.endswith((']','*')) or t=='string'):
                return self.element(t)
            return self.call(self.members(t,'this[]',False),args,receiver=t)
        if k=='AwaitExpression':
            t = type_of(n.children[0])
            key,args = _shape(t)
            if key in (_TASKS+'Task#1',_TASKS+'ValueTask#1',_SYSTEM+'Runtime.CompilerServices.ConfiguredTaskAwaitable#1',
                       _SYSTEM+'Runtime.CompilerServices.ConfiguredValueTaskAwaitable#1'):
                return args[0]
            if key in (_TASKS+'Task',_TASKS+'ValueTask',_SYSTEM+'Runtime.CompilerServices.YieldAwaitable',
                       _SYSTEM+'Runtime.CompilerServices.ConfiguredTaskAwaitable',_SYSTEM+'Runtime.CompilerServices.ConfiguredValueTaskAwaitable'):
                return 'void'
            if t=='dynamic':
                return 'dynamic'
        if k=='ConditionalAccessExpression':
            t = type_of(n.children[1])
            if t and t!='void' and not t.endswith('?') and self.value_type(t):
                return t+'?'
            return t
        if k=='ConditionalExpression':
            return self.unify_results(n.children[1:])
        if k=='SwitchExpression':
            return self.unify_results([arm.children[-1] for arm in n.children[1:]])
        if k=='CoalesceExpression':
            left,right = map(type_of,n.children)
            if left and (not right or left.rstrip('?')==right.rstrip('?')):
                return left.rstrip('?')
            if left and right and self.conversion(right,left.rstrip('?'),n.children[1])>0:
                return left.rstrip('?')
            if left and right and self.conversion(left.rstrip('?'),right)>0:
                return right
            return self.unify_results(n.children)
        if k in ('RangeExpression','IndexExpression'):
            return _SYSTEM+k[:-len('Expression')]
        if k in ('BitwiseAndExpression','BitwiseOrExpression','ExclusiveOrExpression','BitwiseNotExpression'):
            t = _common(type_of(c) for c in n.children)
            if all(type_of(c) in ('sbyte','byte','short','ushort','char','int') for c in n.children):
                return 'int'
            if t in ('bool','int','uint','long','ulong','nint','nuint') or self.as_base(t,_SYSTEM+'Enum'):
                return t
        if k in ('AddExpression','SubtractExpression','MultiplyExpression','DivideExpression','ModuloExpression'):
            return self.binary(n)
        if k in ('LeftShiftExpression','RightShiftExpression','UnsignedRightShiftExpression'):
            t = type_of(n.children[0])
            if t in ('sbyte','byte','char','short','ushort'):
                return 'int'
            if t in ('int','uint','long','ulong','nint','nuint'):
                return t
        if k in _LITERAL_TYPES:
            return _SYSTEM+'ReadOnlySpan<byte>' if k=='Utf8StringLiteralExpression' else _LITERAL_TYPES[k]
        if k=='NumericLiteralExpression':
            return _number_type(n.text(self.text))
        if k in ('TrueLiteralExpression','FalseLiteralExpression','LogicalNotExpression','EqualsExpression',
                 'NotEqualsExpression','IsExpression','IsPatternExpression','LessThanExpression','GreaterThanExpression',
                 'LessThanOrEqualExpression','GreaterThanOrEqualExpression','LogicalOrExpression','LogicalAndExpression'):
            return 'bool'
        if k=='ThisExpression':
            return self.containing(n)
        if k=='BaseExpression':
            sc = self.b.containing_type(self.scopes[n])
            if sc in self.unknown_bases:
                return None
            bases = self.base_types.get(sc,())
            return next((t for t in bases if not self.interface(t)),'object')
        if k=='ImplicitElementAccess':
            t = self.initializer_type(self.parents[n])
            return self.call(self.members(t,'this[]',False),n.children[0].children)
        if k in ('TupleExpression','AnonymousObjectCreationExpression'):
            return self.tuple_type(n)
        if k in ('Argument','ParenthesizedExpression','RefExpression','SuppressNullableWarningExpression',
                 'CheckedExpression','UncheckedExpression','UnaryMinusExpression','UnaryPlusExpression'):
            return type_of(n.children[-1])
        if k=='SimpleAssignmentExpression':
            left,right = n.children
            if left.kind=='IdentifierName' and left.name=='_' and not left.binding:
                left._expression_type = type_of(right)
            if left.kind in ('DeclarationExpression','TupleExpression'):
                self.deconstruct(left,type_of(right))
        if k=='ForEachVariableStatement':
            self.deconstruct(n.children[0],self.element(type_of(n.child('collection'))))
        if k in _INC or k.endswith('AssignmentExpression') or k=='WithExpression':
            return type_of(n.children[0])
        if k=='TypeOfExpression':
            return _SYSTEM+'Type'
        if k=='SizeOfExpression':
            return 'int'
        if k=='QueryExpression' and self.query_available(n):
            body = n.children[-1]
            while body.children[-1].kind=='QueryContinuation':
                body = body.children[-1].children[0]
            last = body.children[-1]
            if last.kind=='SelectClause':
                return _construct(_GENERIC+'IEnumerable',[type_of(last.children[0])])
        if k in ('CollectionExpression','DefaultLiteralExpression'):
            return self.expected_type(n)

    def run(self,post):
        # Left-to-right postorder visits each receiver before its member.
        # Context can flow back into lambda bodies, out variables and new().
        # Revisit only a bounded number of times, even on cyclic invalid code.
        self.original = {n:n.binding for n in post if n.kind in _SIMPLE}
        for turn in range(10):
            self.changed = False
            self.methods.clear()
            self.qualified.clear()
            for n in post:
                if n.kind in _SIMPLE:
                    n.binding = self.original[n]
                t = self.expression(n)
                n._expression_type = t if t and t!=_HOLE and len(t)<=_MAX_TYPE else None
                if n in self.decls:
                    self.update_declaration(n,self.decls[n])
            if not self.changed:
                break
        for n in post:
            n._expression_type = _complete(n._expression_type)
        for n in self.original:
            t = type_of(n)
            if t:
                n.resolved_type = t
        self.spell_declarations(self.original)
        for b in self.decls.values():
            if not b.type and b.inferred and b.value and self.rejected_receiver(b.value):
                b.inferred = None
        for b,t in self.values.items():
            if _complete(t) and not b.type and b.kind in ('local','parameter','range_variable'):
                b.inferred = t


def _token_json(t):
    return {slot:getattr(t,slot) for slot in Token.__slots__ if getattr(t,slot) is not None}


def _node_json(n):
    data = {key:getattr(n,key) for key in ('kind','role','start','end','line','col','end_line','error')
            if getattr(n,key) is not None}
    if n.identifier:
        data['identifier'] = _token_json(n.identifier)
    if n.kind=='Unknown':
        data['reason'] = getattr(n,'reason','unknown')
    return data


def _scope_json(scope):
    data = {'kind':scope.kind,'start':scope.node.start,'end':scope.node.end,
            'bindings':[{key:getattr(b,key) for key in ('kind','name','start','end','type','expanded_type','target',
                         'writes','ref_writes','initialized','assigned_once')} for b in scope.bindings]}
    if scope.error:
        data['error'] = scope.error
    return data


def _compact(x):
    return json.dumps(x,separators=(',',':'))


def _print_tree(root, encode, newline=True):
    """Stream nested JSON without recursing even on long left-associated chains."""
    stack = [root]
    write = sys.stdout.write
    while stack:
        item = stack.pop()
        if isinstance(item,str):
            write(item)
            continue
        write(_compact(encode(item))[:-1])
        stack.append('}')
        for field in ('children','trivia'):
            nodes = getattr(item,field,())
            if nodes:
                stack.append(']')
                for i in range(len(nodes)-1,-1,-1):
                    stack.append(nodes[i])
                    if i:
                        stack.append(',')
                stack.append(',"'+field+'":[')
    if newline:
        write('\n')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('file')
    cli.add_argument('--define',action='append',default=[])
    what = cli.add_mutually_exclusive_group()
    for flag in ('tokens','scopes','stats','all-branches'):
        what.add_argument('--'+flag,action='store_true')
    args = cli.parse_args()
    with open(args.file,encoding='utf-8-sig',errors='surrogateescape',newline='') as f:
        text = f.read()
    if args.all_branches:
        sys.stdout.write('[')
        for i,(choice,tree) in enumerate(variants(text)):
            sys.stdout.write((',' if i else '')+'{"choice":'+_compact(choice)+',"tree":')
            _print_tree(tree,_node_json,False)
            if tree.uncovered:
                sys.stdout.write(',"unread":'+_compact(unread(tree)))
            sys.stdout.write('}')
        print(']')
        return
    if args.tokens:
        print(_compact([_token_json(t) for t in tokens(text,args.define)]))
        return
    tree = parse(text,args.define)
    if args.stats:
        counts = Counter()
        unknown = []
        for node in walk(tree):
            counts[node.kind] += 1
            if node.kind=='Unknown':
                unknown.append(_node_json(node))
        print(_compact({'counts':counts,'unknown_count':len(unknown),'unknown':unknown,
                        'unread':unread(tree),'error':tree.error}))
    elif args.scopes:
        _print_tree(scopes(tree),_scope_json)
    else:
        _print_tree(tree,_node_json)


if __name__=='__main__':
    main()
