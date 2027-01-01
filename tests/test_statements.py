"""A name that is put together is found behind every kind of statement, in every block of it, and at every place where such a statement can stand.

In the forms $$ is where a call stands. Each form is read with a dangerous name in each of its places in turn, with one behind it, and with a
harmless one, and all of it has to be read: a file that is not read to the end is named, and nothing in it is found. A PHP function and a Ruby
method do not see the names around them, so there the first part of the name comes from a constant too."""
import contextlib
import itertools
import re
import sys
import unittest

import _util  # noqa: F401  (puts the scripts on the path)
import jh_run
import jh_runphp
import jh_runpy
import jh_runruby
import jh_values
import jh_words

PYTHON = r"""
if a:\n    $$
if a:\n    g()\nelse:\n    $$
if a:\n    $$\nelif b:\n    $$\nelif c:\n    $$\nelse:\n    $$
for i in a:\n    $$
for i, (j, *k) in a:\n    $$\nelse:\n    $$
for i in a:\n    if i: continue\n    if b: break\n    $$
while a:\n    $$
while a:\n    a = b\nelse:\n    $$
while True:\n    $$\n    break
try:\n    $$\nexcept E:\n    $$
try:\n    $$\nexcept E as e:\n    $$\nexcept (F, G):\n    $$\nexcept:\n    $$
try:\n    $$\nfinally:\n    $$
try:\n    $$\nexcept E:\n    $$\nelse:\n    $$\nfinally:\n    $$
try:\n    try:\n        $$\n    finally:\n        $$\nexcept E:\n    $$
with a:\n    $$
with a as b, c as (d, e):\n    $$
with a as b.c, d as e[1]:\n    $$
def f():\n    $$\nf()
def f(a, b=1, *c, d, e=2, **k):\n    $$\nf(1, d=2)
def f(a, b=lambda: 1):\n    return $$\nb = f(1)
def f():\n    yield $$\n    yield from a\nfor i in f():\n    pass
def f():\n    def g():\n        $$\n    return g\nf()()
@d\n@e(1)\ndef f():\n    $$
async def f():\n    async with a as b:\n        $$\n    async for i in b:\n        $$\n    await $$
async def f():\n    return [$$ async for i in a if await b]
class A:\n    b = 1\n    c: int = 2\n    def f(self):\n        $$
class A(B, c=1):\n    @property\n    def f(self):\n        return $$\n    @f.setter\n    def f(self, v):\n        $$
class A:\n    @staticmethod\n    def f():\n        $$\n    @classmethod\n    def g(cls):\n        $$\nA.f()
class A:\n    class B:\n        def f(self):\n            $$
class A:\n    class B:\n        $$
class A:\n    def f(self):\n        class B:\n            $$\n        return B
class A:\n    b = [$$ for c in a]\n    d = lambda self: $$
def f():\n    class A:\n        class B:\n            b = $$
class A:\n    $$
b = [$$ for i in a if b]
b = {i: $$ for i in a for j in i}
b = {$$ for i in a}
b = list($$ for i in a)
b = $$ if a else $$
b = a and $$ or $$
b = not $$
b = (lambda: $$)()
b = (lambda c, *d, e=1, **k: $$)(1)
b = [1, *a, $$]
b = {"c": $$, **d}
b = f(1, *a, c=$$, **d)
b = a[$$]
b = a[1:$$:2, ...]
b = $$[0].c.d()
b = f"{a} {$$} {b!r:>{c}}"
b = -$$ + 1 ** 2 // 3 % 4 @ 5
b = 1 < $$ <= 2 != 3
b = c = $$
b, *c = $$, 1
(b, [c, d]), e.f, h[1] = a
b += $$
b: int = $$
b: int
a.b[c].d = $$
a[1:2] = [$$]
print((b := $$), b)
if (b := a) and b > 1:\n    $$
assert a, $$
del b, a.c, a[1]
raise E($$) from None
raise
return_ = 1; b = 2; $$
import a.b as c, d
from a import (b, c as d)
from . import b
from .. a import *
global q\nq = 1
pass
...
b = "c" "d" 'e'
b = r"\d" + b"c".decode() + u"d"
b = '''c\n  d''' + \\n    "e"
b = 1_000 + 0x1f + 0o17 + 0b1 + 1.5e3 + 2j
b = (yield_, True, False, None, NotImplemented)
b = sorted(a, key=lambda c: (c[0], -c[1]))
b = "%s %d" % (a, 1) + "{} {c}".format(a, c=1)
if __name__ == "__main__":\n    $$
"""
PYTHON_310 = r"""
match a:\n    case 1:\n        $$\n    case "b" | None:\n        $$\n    case _:\n        $$
match a:\n    case [b, *c]:\n        $$\n    case {"d": e, **f}:\n        $$\n    case B(c=1, d=x1) if e:\n        $$\n    case (1, 2) as h:\n        $$\n    case A.B:\n        $$
with (a as b, c as d):\n    $$
"""
PYTHON_312 = r"""
try:\n    $$\nexcept* E as e:\n    $$
type X = int
def f[T](a: T) -> T:\n    $$
class A[T]:\n    def f(self):\n        $$
b = f"{a + "c"} {$$}"
"""
JS = r"""
if (a) $$;
if (a) { $$; } else { $$; }
if (a) { $$; } else if (b) { $$; } else $$;
for (let i = 0; i < a.length; i++) { $$; }
for (;;) { $$; break; }
for (const i of a) { if (i) continue; $$; }
for (const [i, { j, ...k }] of a) $$;
for (const i in a) { $$; }
for (var i = 0, j = 1; i < j; i++, j--) $$;
while (a) { $$; }
do { $$; } while (a);
out: for (const i of a) { for (const j of i) { if (j) continue out; if (b) break out; $$; } }
try { $$; } catch (e) { $$; }
try { $$; } catch { $$; }
try { $$; } finally { $$; }
try { $$; } catch ({ message }) { $$; } finally { $$; }
switch (a) { case 1: $$; break; case 2: case 3: { $$; } default: $$; }
switch (a) { default: $$; case 1: }
function f() { $$; }
function f(a, b = 1, { c, d: [e] = [] } = {}, ...h) { $$; } f(1);
function f() { return $$; } f();
function* f() { yield $$; yield* a; }
async function f() { await $$; for await (const i of a) { $$; } }
const f1 = function () { $$; };
const f1 = function h() { return $$; };
const f1 = () => $$;
const f1 = async (a, ...b) => { $$; };
const f1 = a => ({ b: $$ });
(function () { $$; })();
(() => { $$; })();
(async () => { await $$; })().catch(() => { $$; });
!function () { $$; }();
class A { f() { $$; } }
class A extends B { constructor(c) { super(c); $$; } get d() { return $$; } set d(v) { $$; } static e() { $$; } async *h() { yield $$; } }
class A { static b = 1; #c = 2; d = () => $$; static { $$; } ["e" + 1]() { return this.#c; } }
const A = class { f() { $$; } };
{ $$; }
;
debugger;
let b1, b2 = 1, b3 = $$;
var b1 = $$;
const { b1, c: { d1 = 1 }, ...e1 } = a;
const [b1, , [c1] = [], ...d1] = a;
[b.c, d] = [1, $$];
({ b, c: d.e } = a);
b = c = $$;
b += $$;
b ??= $$;
b = a ? $$ : $$;
b = a && $$ || $$;
b = a ?? $$;
b = [1, ...a, $$, ,];
b = { c: $$, d, "e": 1, 2: 3, [a]: $$, ...d, f() { return $$; }, get h() { return $$; }, async i() { $$; } };
b = `a ${$$} b ${`c ${$$}`}`;
b = f`a ${$$} b`;
b = a?.b?.[$$]?.(1);
b = a[$$].c(1)[2];
b = new A($$);
b = new A;
b = (1, $$);
b = typeof $$ === "string" && !a;
b = void 0, -1, +a, ~b, a++, --b;
b = delete a.b, a in b, a instanceof B;
b = /a[/]b\/c/g.test(a) ? 1 / 2 / 3 : a;
b = 0x1f + 1_000 + 0b1 + 0o7 + .5 + 1e3 + 10n;
b = a ** 2 % 3 >>> 1 | 2 & 3 ^ 4;
b = "a\x41\u{42}" + 'b';
b = f(1, ...a, $$);
b = a.if.class.default;
if (a) {} else {}
a: { break a; }
throw_(new Error($$));
f(function () { $$; }, () => { $$; });
f(a)(b)(c).then(d => { $$; }, e => $$);
b = a\n  .map(c => $$)\n  .filter(Boolean)
var b = 1\nvar c = 2\nb++\nc
b = a // c\n  + 1 /* d */ + 2
b = import("a").then(() => $$);
b = <any1>1 </any1>/.test(a) ? 1 : 2;
"""
JS_NOT = frozenset(("b = <any1>1 </any1>/.test(a) ? 1 : 2;",))       # (no JavaScript: the test says so)
JS_FILE = r"""
import a from "b"; import * as c from "d"; import { e, f as g1 } from "h"; import "i";
export const b = $$;
export default function () { $$; }
export default class { f() { $$; } }
export { a as b }; export * from "c"; export * as d from "e";
export async function f() { $$; }
await $$;
"""
TS = r"""
let b: string = $$;
const b: Array<{ c?: number; readonly d: string }> = [];
interface A<T extends B = C> extends D { a: string; b?(c: number): void; [k: string]: any; new (a: string): A; (): void }
type A<T> = T extends infer U ? U[] : never;
type A = { [K in keyof B as `x${K}`]-?: B[K] } | "c" | 1 | typeof d | readonly string[] | [a: string, b?: number, ...c: any[]];
type A = (a: string, ...b: any[]) => asserts a is string;
enum A { B, C = 1, D = "e" }
const enum A { B = 1 << 2 }
declare const b: string;
declare function f(a: string): void;
declare module "a" { export const b: string; }
namespace A.B { export const c = 1; $$; }
abstract class A<T> implements B, C<T> { private readonly b: string; protected abstract c(): void; constructor(public d: string, private e?: number) { super(); $$; } static f?: string; g!: number; public h(): void { $$; } override i() { $$; } }
class A { @dec() b: string; @dec c(@dec() d: string) { $$; } }
function f(this: A, a?: string, b: number = 1): a is string { $$; return true; }
function f(a: string): void; function f(a: number): void; function f(a: any) { $$; }
const f1 = <T,>(a: T): T => { $$; return a; };
const f1 = async <T extends A>(a: T): Promise<T> => $$;
b = a as unknown as string;
b = $$ as any;
b = a!.b![0]!;
b = a satisfies B;
b = f<string, A<B>>(a);
b = new Map<string, A[]>();
for (const i of a as string[]) { $$; }
try { $$; } catch (e: unknown) { $$; }
import type { A } from "b";
import { type A, b as b2 } from "c";
export type { A };
export abstract class A { f(): void { $$; } }
let b: unique symbol, c: A.B<C>["d"], d: abstract new () => void;
b = (a as any)[$$];
"""
PHP = r"""
if ($a) $$;
if ($a) { $$; } else { $$; }
if ($a) { $$; } elseif ($b) { $$; } else if ($c) { $$; } else { $$; }
if ($a): $$; elseif ($b): $$; else: $$; endif;
for ($i = 0, $j = 1; $i < 3; $i++, $j--) { $$; }
for (;;) { $$; break; }
for ($i = 0; $i < 3; $i++): $$; endfor;
foreach ($a as $b) { if ($b) continue; $$; }
foreach ($a as $k => &$b) $$;
foreach ($a as ["c" => $c, "d" => [$d]]) { $$; }
foreach ($a as list($c, , $d)): $$; endforeach;
while ($a) { $$; }
while ($a): $$; endwhile;
do { $$; } while ($a);
foreach ($a as $b) { while ($c) { if ($d) continue 2; break 2; } $$; }
try { $$; } catch (E $e) { $$; }
try { $$; } catch (E | F $e) { $$; } catch (G) { $$; }
try { $$; } finally { $$; }
try { $$; } catch (E $e) { $$; } finally { $$; }
try { try { $$; } finally { $$; } } catch (\A\B $e) { $$; }
switch ($a) { case 1: $$; break; case 2: case "b": { $$; } default: $$; }
switch ($a): case 1: $$; break; default: $$; endswitch;
$b = match ($a) { 1, 2 => $$, "c" => $$, default => $$ };
$b = match (true) { $a > 1 => $$, default => throw new E("c") };
function f1() { $$; } f1();
function f1(int $a, ?string $b = null, A|B $c = new C(), &$d = [], ...$e): ?array { $$; return null; }
function f1() { yield $$; yield 1 => 2; yield from $a; return 3; }
$f1 = function ($a) use ($b, &$c) { $$; };
$f1 = static function (): void { $$; };
$f1 = fn($a) => $$;
$f1 = static fn(int ...$a): int => $$;
(function () { $$; })();
$b = new class($a) extends B implements C { public $d = 1; function f() { $$; } };
{ $$; }
;
static $q1 = 1, $q2;
global $q3, $q4;
$b = $$;
$b .= $$;
$b ??= $$;
$b = $c = $$;
[$b, [$c, "d" => $d]] = $a;
["b" => $b, "c" => $c] = $a;
list($b, , $c) = $a;
$b = &$a;
$b[] = $$;
$b["c"][1] = $$;
$b->c->d = $$;
$b?->c?->d($$);
$b::$c = $$;
$b = $a ? $$ : $$;
$b = $a ?: $$;
$b = $a ?? $$;
$b = $a && $$ || $$;
$b = $a and $$;
$b = !$$;
$b = [1, "c" => $$, ...$a];
$b = array(1, "c" => $$, array(2));
$b = "a $c b {$c['d']} ${c} {$c->d()} \x41\u{42}" . 'e';
$b = <<<EOT\n  a $c\n    b\n  EOT . $$;
$b = <<<'EOT'\na $c\nEOT;
$b = (string) $$ . (int) $a . (array) $c[0];
$b = $a <=> 1 | 2 & 3 ^ 4 << 5 ** 6;
$b = 0x1f + 1_000 + 0b1 + 017 + .5 + 1e3;
$b = new A($$);
$b = new A;
$b = new $a(1);
$b = clone $a;
$b = $a instanceof A;
$b = A::B . A::class . self1::C;
$b = f($$, c: 1, d: $a);
$b = strlen(...);
$b = $a->$c . $a->{"d" . $e} . $$c . ${"e"};
$b = @f($$);
$b = print $$;
$b = include "a.php";
$b = isset($a, $c["d"]) && !empty($c);
$b = $a[1:0] ?? 1;
echo $$, 1;
print($$);
unset($b, $a["c"]);
return_($$);
throw_(new E($$));
exit_(1);
goto a1; a1: $$;
declare(ticks=1);
?><b><?= $$ ?></b><?php
?><?php if ($a): ?><b><?php $$ ?></b><?php endif ?><?php
"""
PHP_NOT = frozenset(("$b = $a[1:0] ?? 1;",))
PHP_FILE = r"""
namespace A\B; use C\D; use C\{E, F as G}; use function h\i; use const J\K; $$;
interface A extends B, C { const D = 1; public function f(int $a): void; }
abstract class A extends B implements C { use D, E { D::f as protected g; E::f insteadof D; } const F = 1; public ?int $a = null; protected static $b = [1]; abstract function h(); final public static function i(): static { $$; } function __construct(private readonly int $c = 1) { $$; } }
trait A { private $b; function f() { $$; } }
enum A: string { case B = "c"; const D = self::B; public function f(): string { $$; return "d"; } }
final readonly class A { public function __get($a) { return $$; } }
#[A(1)] function f1(#[B] $a) { $$; }
const A1 = 1, A2 = "b"; $$;
"""
RUBY = r"""
if a\n  $$\nend
if a then $$ else $$ end
if a\n  $$\nelsif b\n  $$\nelse\n  $$\nend
unless a\n  $$\nelse\n  $$\nend
$$ if a
$$ unless a
$$ while a
$$ until a
begin\n  $$\nend while a
while a\n  $$\n  next if b\n  break\nend
until a do $$ end
for i in a do $$ end
for i, j in a\n  $$\nend
loop do\n  $$\n  break\nend
case a\nwhen 1, 2 then $$\nwhen String, /b/\n  $$\nelse\n  $$\nend
case\nwhen a > 1\n  $$\nend
case a\nin [Integer => b, *c]\n  $$\nin {d: 1, e:} if e\n  $$\nin nil | 1..2\n  $$\nelse\n  $$\nend
begin\n  $$\nrescue\n  $$\nend
begin\n  $$\nrescue A, B => e\n  $$\nrescue C\n  $$\nelse\n  $$\nensure\n  $$\nend
begin\n  $$\nensure\n  $$\nend
b = $$ rescue $$
def f1\n  $$\nend\nf1
def f1(a, b = 1, *c, d:, e: 2, **k, &h)\n  $$\nend
def f1\n  $$\nrescue A\n  $$\nensure\n  $$\nend
def f1(a) = $$
def self.f1\n  $$\nend
def f1\n  return $$ if a\n  yield $$\nend
a.each do |i|\n  $$\nend
a.each { |i, (j, *k), l: 1| $$ }
a.map { $$ }.select { |i| $$ }
a.each_with_index.map do |i, j| $$ end
f1 = ->(a, b = 1) { $$ }
f1 = -> do $$ end
f1 = lambda { |a| $$ }
f1 = proc do |a| $$ end
f1 = Proc.new { $$ }
b = $$
b += "c"
b ||= $$
b, *c = $$, 1
b, (c, d) = a
b = c = $$
a.b = $$
a[1] = $$
a[1, 2] ||= $$
@b = $$
@@b = 1
$b = $$
b = a ? $$ : $$
b = a && $$ || $$
b = (a and $$)
b = !$$
not a
b = [1, *a, $$]
b = { c: $$, "d" => 1, "e": 2, **a }
b = %w[a b] + %i[c d] + %q(e) + %Q(f #{$$})
b = "a #{$$} #{"b #{$$}"}"
b = 'a' "b" 'c'
b = <<~EOT\n  a #{$$}\n    b\nEOT
b = <<-'EOT'\n  a\n  EOT
b = f(<<A, <<B)\na\nA\nb\nB
b = /a#{b}c/mi =~ a
b = %r{a/b}
b = :a, :"b c", :+
b = 1..2, (1...), (..2)
b = 0x1f + 1_000 + 0b1 + 017 + 1.5e3 + 2r + 3i
b = a&.b&.c($$)
b = a::B::C
b = A.new($$).c
b = f1 $$, 1
b = f1($$, c: 1, &:to_s)
b = f1 a, b: 1 do |c| $$ end
b = defined?(a)
b = __method__
b = a <=> 1, a === 2, a =~ /b/, a !~ /c/, a ** 2, a << 1
puts $$, 1
alias f2 f1
undef f2
b = a\n  .map { |c| $$ }\n  .compact
b = a +\n  1
b = (1; $$)
b = if a then $$ else $$ end
b = begin $$ end
b = while a do break $$ end
$stdout.puts($$)
BEGIN1 = 1
raise A, $$
=begin\n a\n=end\n$$
"""
RUBY_FILE = r"""
class A\n  $$\nend
class A < B::C\n  attr_accessor :a, :b\n  D = 1\n  def f1\n    $$\n  end\n  private\n  def f2 = $$\nend
class A\n  class << self\n    def f1\n      $$\n    end\n  end\nend
class << a\n  $$\nend
module A\n  module_function\n  def f1\n    $$\n  end\nend
module A::B\n  include C\n  extend self\n  $$\nend
Struct.new(:a, :b) do\n  def f1\n    $$\n  end\nend
class A\n  class B\n    $$\n  end\nend
class A\n  def ==(b)\n    $$\n  end\n  def [](b) = $$\n  def b=(c)\n    $$\n  end\n  def c?\n    $$\n  end\n  def d!\n    $$\n  end\nend
require "a"; require_relative "b"; $$
"""


def forms(*tables):
    return [line.replace("\\n", "\n").replace("\\\n", "\\\n") for table in tables for line in table.split("\n") if line]


def set_in(text, blanks):
    return "\n".join(blanks + line if line else line for line in text.split("\n"))


LANGUAGES = {
    # the reader, and the ways to say it: the first part of the name, the call with the rest of it, the same with a harmless name
    "python": (jh_values.in_python, [('x = "sys"', 'getattr(os, x + "tem")(a)', 'getattr(os, x + "path")(a)')]),
    "js": (lambda text: jh_values.in_script(text, False, False), [('const x = "ev";', 'window[x + "al"](a)', 'window[x + "ery"](a)')]),
    "ts": (lambda text: jh_values.in_script(text, True, False), [('const x: string = "ev";', 'window[x + "al"](a)', 'window[x + "ery"](a)')]),
    "php": (lambda text: jh_words.in_words(text, "php"), [('$x = "unseri";', '($x . "alize")($a)', '($x . "ous")($a)'), ('define("X", "unseri");', '(X . "alize")($a)', '(X . "ous")($a)')]),
    "ruby": (lambda text: jh_words.in_words(text, "ruby"), [('x = "ev"', '(send(x + "al", a))', '(send(x + "en?", a))'), ('$x = "ev"', '(send($x + "al", a))', '(send($x + "en?", a))')]),
}
OTHERS = ("g()", "a.append(c)", "a.b.push(c, 1)")                   # the calls for the other places
# a name that is given something twice: something harmless, the same again, the first part of the dangerous name inside of a statement, and the call
TWICE = {
    "python": ('x = "q"', 'x = "q"', '(x := "sys")', 'getattr(os, x + "tem")(a)'), "js": ('let x = "q";', 'x = "q";', '(x = "ev")', 'window[x + "al"](a);'),
    "ts": ('let x: string = "q";', 'x = "q";', '(x = "ev")', 'window[x + "al"](a);'), "php": ('$x = "q";', '$x = "q";', '($x = "unseri")', '($x . "alize")($a);'),
    "ruby": ('x = "q"', 'x = "q"', '(x = "ev")', '(send(x + "al", a))'),
}
# what is given to a name in there is not given to the name outside
INNER_NAMES = {"python": re.compile(r"\b(?:def|class|lambda)\b"), "php": re.compile(r"\b(?:function|fn|class)\b"), "ruby": re.compile(r"\bdef\b")}
# what does not see the names around it. Only the second way says anything there
OWN_NAMES = {"php": re.compile(r"\b(?:function|class|trait|enum|interface)\b"), "ruby": re.compile(r"\b(?:def|class|module)\b")}
# where the statements stand: the text around @, and how far in they stand
PLACES = {
    "python": {"file": ("import os\n@\n", ""), "function": ("import os\ndef z(a, b):\n@\n", "    "), "method": ("import os\nclass Z(Y):\n    def z(self, a, b):\n@\n", "        "),
               "function in a function": ("import os\ndef z(a):\n    def y(b):\n@\n    return y\n", "        "), "async": ("import os\nasync def z(a, b):\n@\n", "    ")},
    "js": {"file": ("@\n", ""), "function": ("function z(a, b, c) {\n@\n}\n", "  "), "method": ("class Z extends Y {\n  z(a, b) {\n@\n  }\n}\n", "    "), "arrow": ("export const z = async (a, b) => {\n@\n};\n", "  "),
           "callback": ("on('a', function (a) {\n@\n});\n", "  "), "generator": ("function* z(a) {\n@\n}\n", "  ")},
    "ts": {"file": ("@\n", ""), "function": ("function z(a: any, b?: string): void {\n@\n}\n", "  "), "method": ("export class Z<T> extends Y<T> {\n  private async z(a: T): Promise<void> {\n@\n  }\n}\n", "    ")},
    "php": {"file": ("<?php\n@\n", ""), "function": ("<?php\nfunction z($a, $b) {\n@\n}\n", "    "), "method": ("<?php\nclass Z extends Y {\n    public function z(int $a) {\n@\n    }\n}\n", "        "),
            "closure": ("<?php\non('a', function ($a) {\n@\n});\n", "    ")},
    "ruby": {"file": ("@\n", ""), "method": ("def z(a, b)\n@\nend\n", "  "), "method of a class": ("class Z < Y\n  def z(a)\n@\n  end\nend\n", "    "), "block": ("on(:a) do |a|\n@\nend\n", "  ")},
}


WITHOUT_END = {
    "python": """
def f1():
    while True:
        yield $$
for f2 in f1():
    $$
---
def f1(a):
    b = 0
    while True:
        c = yield b
        b += 1
        $$
f2 = f1(1)
next(f2)
---
def f1():
    yield 1
    yield from f1()
    $$
list(f1())
---
def f1(a):
    return f1(a + 1) + $$
f1(1)
---
while True:
    a = $$
---
while 1:
    try:
        $$
    except A:
        continue
    finally:
        $$
---
import itertools
for b in itertools.count():
    $$
---
f2 = lambda b: f2(b + 1)
f2($$)
""",
    "js": """
function* f1() {
  while (true) { yield $$; }
}
for (const f2 of f1()) { $$; }
---
function* f1(a) {
  let b = 0;
  while (true) {
    const c = yield b++;
    if (!(yield c)) { $$; }
  }
}
const f2 = f1(1);
f2.next();
---
function* f1() {
  for (;;) { try { yield 1; } finally { $$; } }
}
[...f1()];
---
function* f1() { yield 1; yield* f1(); $$; }
Array.from(f1());
---
function f1(a) { return f1(a + 1) + $$; }
f1(1);
---
for (;;) { $$; }
---
do { $$; } while (true);
---
while (true) { try { $$; } catch (e) { continue; } finally { $$; } }
---
const f2 = (b) => f2(b + 1);
f2($$);
---
async function* f1() { while (true) { yield await $$; } }
""",
    "php": """
function f1($d) {
    while (true) { yield $d; }
}
foreach (f1($$) as $e) { $$; }
---
function f1($d) {
    for (;;) { $e = yield $d++; if (!(yield $e)) { break; } }
}
$f = f1($$);
$f->next();
---
function f1() { yield 1; yield from f1(); }
iterator_to_array(f1());
$$;
---
function f1($d) { return f1($d + 1) . 'a'; }
f1($$);
---
for (;;) { $$; }
---
do { $$; } while (true);
---
while (true) { try { $$; } catch (A $e) { continue; } finally { $$; } }
---
$f = fn($d) => $d + 1;
while (1) { $f($$); }
""",
    "ruby": """
f1 = Enumerator.new do |d|
  loop { d << $$ }
end
f1.next
---
f1 = Enumerator.new { |d| e = 0; while true; d.yield(e += 1); end }
f1.each { |f| $$ }
---
def f1(d) = f1(d + 1)
f1($$)
---
loop do
  $$
end
---
while true
  begin
    $$
  rescue A
    next
  ensure
    $$
  end
end
---
until false do a = $$ end
---
1.step { |d| $$ }
---
(1..).each { |d| $$ }
---
[1, 2].cycle { |d| $$ }
""",
}
WITHOUT_END["ts"] = WITHOUT_END["js"]
BROKEN_OFF = {
    "php": """
yield from;
---
return yield from;
---
$a = yield;
---
yield $a =>;
---
print;
---
print
---
print print
---
echo print;
---
print throw;
---
echo;
---
throw;
---
return
---
$a = ;
---
$a[] = [, 1, ];
---
$a->;
---
A::;
---
new;
---
f(1, ;
---
foreach ($a as) { b(); }
---
for (;;
---
if () { b(); } elseif () { c(); }
---
switch ($a) { case: b(); default }
---
try { a(); } catch { b(); }
---
match ($a) { };
---
fn() =>;
---
clone;
---
include;
---
list() = $a;
---
[$a, ] = ;
---
unset();
---
isset();
---
goto;
---
break 1 2;
---
const A;
---
static;
---
global;
""",
    "js": """
yield;
---
return
---
throw;
---
const a;
---
let { a, } = ;
---
new;
---
f(1, ;
---
for (const a of) { b(); }
---
for (;;
---
if () { b(); }
---
switch (a) { case: b(); default }
---
try { a(); }
---
a ? b;
---
a?.;
---
`${}`;
---
`${a`;
---
await;
---
import();
---
typeof;
---
delete;
---
(a, ) => ;
---
[...];
---
({ a: });
---
super;
""",
    "ruby": """
yield
---
return
---
a =
---
a = [1, , 2]
---
f(1,
---
a.
---
A::
---
if
---
case a
when
end
---
begin
rescue =>
end
---
def f1(
---
alias a
---
undef
---
->(a, )
---
a ? b
---
"#{}"
---
"#{a"
---
super(
---
a, = b
---
*a = *
---
for a in
end
---
while
end
---
{ a: }
---
{ 1 => }
---
%w[
---
retry
---
redo
""",
}
BROKEN_OFF["ts"] = BROKEN_OFF["js"]


@contextlib.contextmanager
def watched():
    """What goes wrong while something is worked out: the kinds of errors, as they are noted. (Nothing should.)"""
    wrong = []

    class Watched:
        def __setattr__(self, name, value):
            if name == "faulty" and value:
                wrong.append(repr(sys.exc_info()[1]))
            super().__setattr__(name, value)
    kinds = [(jh_run, "Script"), (jh_runpy, "PyRun"), (jh_runphp, "PhpRun"), (jh_runruby, "RubyRun")]
    before = [getattr(module, name) for module, name in kinds]
    for (module, name), kind in zip(kinds, before):
        setattr(module, name, type(name, (Watched, kind), {}))
    try:
        yield wrong
    finally:
        for (module, name), kind in zip(kinds, before):
            setattr(module, name, kind)


class EveryStatement(unittest.TestCase):
    def read(self, lang, rows, places=None):
        reader, ways = LANGUAGES[lang]
        odd, asked, end = [], 0, ";" if lang in ("js", "ts", "php") else ""
        for place, (around, blanks) in (places or PLACES[lang]).items():
            for form in rows:
                parts = form.split("$$") if lang != "php" else form.replace("$$c", "\0").split("$$")
                if blanks and any(one in form for one in ("EOT", "<<A", "=begin", "'''")):
                    continue                                        # (its lines cannot be moved to the right)
                for (way, (first, call, harmless)), other in itertools.product(enumerate(ways), OTHERS):
                    other = other.replace("a.", "$a->").replace("$a->b.", "$a->b->") if lang == "php" else other
                    apart = way == 0 and lang in OWN_NAMES and OWN_NAMES[lang].search(form)
                    for at in [*range(len(parts) - 1), "behind", "harmless"]:
                        text = parts[0]
                        for i, part in enumerate(parts[1:]):
                            text += (call if i == at else harmless if at == "harmless" else other) + part
                        last = call if at == "behind" else harmless if at == "harmless" else other
                        text = first + "\n" + text.replace("\0", "$$c") + "\n" + last + end
                        whole = around.replace("@", set_in(text, blanks))
                        found = reader(whole)
                        asked += 1
                        if not found.whole or found.strange or bool(found.calls) is (at == "harmless") and not (apart and at != "behind"):
                            odd.append("%s, %s at %s: %s\n%s" % (place, form.replace("\n", "\\n"), at, "not read" if not found.whole else "no code" if found.strange else found.calls, whole))
        self.assertEqual(len(odd), 0, "%d of %d: %s" % (len(odd), asked, "\n".join(odd[:12])))
        return asked

    def test_python(self):
        self.assertGreater(self.read("python", forms(PYTHON)), 1000)

    def test_javascript(self):
        self.assertGreater(self.read("js", [one for one in forms(JS) if one not in JS_NOT]), 1000)
        self.read("js", forms(JS_FILE), {"file": PLACES["js"]["file"]})

    def test_typescript(self):
        self.assertGreater(self.read("ts", [one for one in forms(JS) if one not in JS_NOT]), 500)
        self.read("ts", forms(TS, JS_FILE), {"file": PLACES["ts"]["file"]})

    def test_php(self):
        self.assertGreater(self.read("php", [one for one in forms(PHP) if one not in PHP_NOT]), 700)
        self.read("php", forms(PHP_FILE), {"file": PLACES["php"]["file"]})

    def test_ruby(self):
        self.assertGreater(self.read("ruby", forms(RUBY)), 700)
        self.read("ruby", forms(RUBY_FILE), {"file": PLACES["ruby"]["file"]})

    def read_twice(self, lang, rows, places=None):
        """The name is given something else before the statement (it is found behind it), in one place of the statement (it is found, unless that is
        another name), and behind the statement (nothing is found: it never holds the dangerous part where it is called)"""
        reader, (first, again, given, call) = LANGUAGES[lang][0], TWICE[lang]
        end = "" if lang in ("python", "ruby") else ";"
        odd, asked = [], 0
        for place, (around, blanks) in (places or PLACES[lang]).items():
            for form in rows:
                parts = form.split("$$") if lang != "php" else form.replace("$$c", "\0").split("$$")
                if blanks and any(one in form for one in ("EOT", "<<A", "=begin", "'''")):
                    continue
                for at in ["before", "behind", *range(len(parts) - 1)]:
                    text = parts[0]
                    for i, part in enumerate(parts[1:]):
                        text += (given if i == at else OTHERS[0]) + part
                    lines = [first, *([given + end] if isinstance(at, str) else []), text.replace("\0", "$$c"), *([again] if at == "behind" else []), call]
                    whole = around.replace("@", set_in("\n".join(lines), blanks))
                    found = reader(whole)
                    asked += 1
                    none = at == "behind" and "goto" not in form or isinstance(at, int) and lang in INNER_NAMES and INNER_NAMES[lang].search(form)
                    if not found.whole or found.strange or bool(found.calls) is bool(none):
                        odd.append("%s, %s, given %s: %s\n%s" % (place, form.replace("\n", "\\n"), at, "not read" if not found.whole else "no code" if found.strange else found.calls, whole))
        self.assertEqual(len(odd), 0, "%d of %d: %s" % (len(odd), asked, "\n".join(odd[:12])))
        return asked

    def test_a_name_that_is_given_something_twice(self):
        for lang, rows in (("python", forms(PYTHON)), ("js", forms(JS)), ("ts", forms(TS)), ("php", forms(PHP)), ("ruby", forms(RUBY))):
            with self.subTest(lang=lang):
                self.assertGreater(self.read_twice(lang, [one for one in rows if one not in JS_NOT | PHP_NOT]), 180)

    def test_what_never_ends(self):
        """Functions that hand out values for ever, loops without an end, calls of themselves: what stands in there and behind them is read all the same"""
        for lang, rows in WITHOUT_END.items():
            with self.subTest(lang=lang):
                self.assertGreater(self.read(lang, rows.strip("\n").split("\n---\n")), 100)

    def test_what_breaks_off(self):
        """Statements with something missing: nothing goes wrong in here (it is said of the file when it is no code)"""
        for lang, rows in BROKEN_OFF.items():
            for form in rows.strip("\n").split("\n---\n"):
                with self.subTest(lang=lang, form=form):
                    for around, blanks in PLACES[lang].values():
                        with watched() as wrong:
                            LANGUAGES[lang][0](around.replace("@", set_in(form, blanks)))
                        self.assertEqual(wrong, [])

    def test_a_class_with_the_name_of_one_that_php_has(self):
        """use A\\Generator;  new Generator(...): nobody knows what that one does"""
        for name in sorted(jh_runphp._KINDS):
            for text in ("use A\\%s;\n$a = new %s($b);" % (name, name), "$a = new B\\%s($b, 1);" % name, "$a = new \\%s($b);" % name, "class %s { }\n$a = new %s(1, 2);" % (name, name)):
                with self.subTest(text=text), watched() as wrong:
                    found = LANGUAGES["php"][0]("<?php\n%s\n$a->next();\n$c = $a->current() . $a->send($a);\nforeach ($a as $k => $v) { $a[$k] = $v; }\necho $a[1], count($a);\n$x = 'unseri';\n($x . 'alize')($a);\n" % text)
                    self.assertEqual(wrong, [])
                    self.assertTrue(found.calls)

    def test_what_is_no_code_is_said_to_be_none(self):
        for form in JS_NOT:
            with self.subTest(form=form):
                found = LANGUAGES["js"][0](form)
                self.assertTrue(found.strange or not found.whole)


if __name__ == "__main__":
    unittest.main()
