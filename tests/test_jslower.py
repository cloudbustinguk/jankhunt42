#!/usr/bin/env python3
"""Resolution oracle, corpus and stress tests. Run with python3 -I -B.

The examples below are hand annotated before parsing. A tilde starts a new
line. The marker on a use gives the declaration kind and one-based line
(default 1). ! requires an exported binding. h is the inner class name.
u means unbound, x means no Name at this token, t/s mean This/Super and
r means a literal module reference. The JS subsets also go to node --check.
"""
import collections
import gc
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import jh_ir as ir
import jh_jsparse as js
import jh_jslower as front
from jh_jslower import lower

SCRIPTS = HERE.parent / "scripts"
# The corpus these classes read is not kept in the repository: name its folder in JH_JS_CORPUS to run them.
CORPUS = Path(os.environ.get("JH_JS_CORPUS") or HERE / "fixtures" / "jscorpus")
HAVE_CORPUS = CORPUS.is_dir()
KINDS = dict(l="local", f="function", p="param", k="catch", c="class",
             h="class", i="import", m="module")
MARK = re.compile(r'([\w$]+)\^([lfpkchimuxtrs])(\d*)(!?)')

SCRIPT = r"""
# hoisted var
x^l; var x;
f(x^l2);~var x=1;
var x=x^l;
var x; x^l=3;
var x=1; {var x; use(x^l)}
var x=1; {use(x^l);var x=2}
var x; var x=x^l+1;
if(ok) var x=1; else x^l=2;
if(ok){var x=1} x^l;
while(ok){var x=1} use(x^l);
do{var x=1}while(x^l)
for(;;){var x=1;break} x^l;
for(var x of a){} x^l;
for(var x in a){} x^l;
for(var i=0;i^l<n;i^l++){} i^l;
try {var x} finally {x^l}
try {} catch(e){var x} x^l;
switch(v){case 1:var x;} x^l;
function f(){x^l; var x=3}
function f(){return x^l2;~var x}
function f(){ {var x=1} return x^l } x^u;
let x;~function f(){use(x^l2);var x}
let x;~function f(){if(a){var x}return x^l2} x^l;
var x;~function f(){return ()=>x^l2;var x}
function f(){const read=()=>x^l2;~if(ok){var x}}
function f(){function g(){return x^l2}~var x}
function f(){var x; function g(){return x^l}}
function f(){var x;~function g(){return x^l2;var x} x^l}
function f(){var a=b^l,b=a^l}
function f(){var a; {var a=1} return a^l}
function f(){return missing^u}
function f(){var x} function g(){return x^u}
function f(){function g(){var x} return x^u}
(function(){var x}) (); x^u;
(()=>{var x;return x^l})(); x^u;
let x;~(()=>{var x=1;return x^l2})(); x^l;
var x; {let y=x^l; {var z=y^l}} z^l;
var x; {const y=()=>x^l} y^u;
var x;~{x^l;{let x}} x^l;
var x; (()=>{if(a)return x^l2;~var x=1})();
# functions and block declarations
f^f(); function f(){}
function f(){return f^f()}
function f(){return ()=>f^f()}
function f(){function g(){return f^f()}}
function f(){g^f();function g(){}}
function f(){return g^f2;~function g(){}}
function f(){g^f()} function g(){f^f()}
function f(){return a^f2()}~function a(){return f^f()}
var f; f^f();function f(){}
function f(){} var f; f^f();
function f(){} function f(){} f^f();
function f(){var g;g^f();function g(){}}
function* g(){yield g^f()}
async function f(){await f^f()}
async function* f(){yield* f^f()}
"use strict"; {f^f();function f(){}} f^u;
"use strict"; function f(){{function g(){}} return g^u}
"use strict"; function f(){if(x){h^f(); function h(){}} h^u()}
"use strict"; function f(){if(x){function h(){return h^f}}}
"use strict"; let f;~{f^f2();function f(){}} f^l;
"use strict"; function f(){}~{function f(){} f^f2()} f^f();
"use strict"; {function f(){return f^f}} {f^u}
"use strict"; switch(n){case 0:h^f();break;case 1:function h(){}} h^u;
"use strict"; {function f(){return g^f2()}~function g(){return f^f()}}
"use strict"; if(x){function f(){}} else {f^u()}
"use strict"; function f(){function g(){}~{let g;g^l2}g^f()}
"use strict"; function f(){function g(){}~{const g=0;g^l2}g^f()}
"use strict"; function f(a){~{function a(){} a^f2()} return a^p}
function f(){return h^u} function g(){function h(){}}
function f(){return g^u} const h=function g(){};
function f(){return f^l2;~let f}
function f(){return f^l2;~var f}
function f(f){return ()=>f^p}
# lexical declarations and TDZ
x^l; let x;
x^l; const x=1;
let x=x^l;
const x=x^l;
let a=b^l,b=a^l;
const a=b^l,b=a^l;
let x; {x^l}
let x;~{x^l2;let x;} x^l;
let x;~{x^l2;const x=x^l2;} x^l;
const x=1;~{use(x^l2);let x}
const x=1;~{use(x^l2);const x=2}
var x;~{x^l2;let x;}
var x;~{x^l2;const x=3;}
{let x;} x^u;
{const x=1;} x^u;
{let x; {x^l}}
{{let x;} x^u}
{let x;} {x^u}
{let x;}~{x^l2; let x;}
{let x;~{let x;~{x^l3; let x}x^l2}x^l}
let x;~{let x; ~{()=>x^l3; let x} x^l2;} x^l;
let x;~if(x^l){let x;use(x^l2)}else use(x^l)
if(a){let x}else{x^u}
if(a){let x;returner(()=>x^l)} x^u;
while(x^u){let x;x^l}
do{let x; x^l}while(x^u);
let x;~do{const x=1;use(x^l2)}while(x^l)
try{let x}finally{x^u}
try{const x=1}catch(e){x^u}
try{a^u}catch(e){let a}finally{a^u}
let x;~try{let x;x^l2}catch(e){x^l}finally{x^l}
let x;~function f(){return x^l2;const x=1}
const x=1;~function f(){return ()=>x^l2;let x}
let x;~function f(){let x; return function(){return x^l2}}
function f(){const x=1;return ()=>()=>x^l}
function f(){let x; ~return ()=>{let x;return ()=>x^l2}}
function f(){const x=()=>x^l}
function f(){let x;~{let x;return ()=>x^l2}}
{const f=()=>x^l2;~let x}
let a;~{const f=()=>a^l3;~let a} a^l;
let x; function read(){return x^l}~{const x=2;read^f()}
function f(){return typeof a^l2;~let a}
typeof absent^u;
void x^l; let x;
let x;~switch(x^l){case x^l2:let x;break;default:use(x^l2)}
switch(x^u){case 1:let x;case 2:x^l;} x^u;
switch(a){case 1:{let x;}case 2:x^u;}
switch(a){case 1:use(x^l2);~case 2:const x=3;}
switch(a){case 1:let x;~case 2:{x^l2;let x;}}
switch(a){case 1:let x;case 2:()=>x^l;}
let \u0078=1; x^l;
let π; function f(){return π^l}
let $a; {$a^l++}
let undefined=1; undefined^l;
let NaN; Infinity^u+NaN^l;
# parameters and default environments
function f(x){x^p}
function f(x){return x^p}
function f(x){var x;return x^p}
function f(x){var x=x^p;return x^p}
function f(x,x){return x^p}
function f(f){return f^p}
let x;~function f(x){return x^p2} x^l;
function f(x){~{return x^l2;let x}}
function f(x){return function(){return x^p}}
function f(x){return y=>x^p+y^p}
function f(x){~return x=>x^p2}
function f(x){~function g(x){return x^p2}return x^p}
function f(x){~function g(){return x^l2;var x}}
function f(x){~function g(){return x^l2;let x}}
function f(x){try{}catch(x){return x^k}return x^p}
function f(x=1){return x^p}
function f(x=x^p){}
function f(a=b^p,b=2){}
function f(a,b=a^p){}
function f(a=()=>b^p,b){}
function f(a=b^p2,~b=a^p){}
function f(a=f^f){}
function f(a=x^u){var x}
function f(a=x^u){let x}
function f(a=x^u){const x=2}
function f(a=g^u){function g(){}}
function f(a=C^u){class C{}}
let x;~function f(a=x^l){var x;return x^l2}
var x;~function f(a=x^l){let x;return x^l2}
const x=1;~function f(a=x^l){const x=2;return x^l2}
function g(){}~function f(a=g^f){function g(){}return g^f2}
function f(a=()=>x^u){var x}
function f(a=()=>g^u){function g(){}}
function f(a=()=>b^p,b){return a^p}
function f(a=1,b=a^p){~var a;return a^l2}
function f(a,b=0){~var a=2;return a^l2}
function f(a=1){~{var a}return a^l2}
function f(a=1){~function a(){}return a^f2}
function f(a=1){~{let a; a^l2}return a^p}
function f(x){~return function g(y=x^p){var x;return x^l2}}
function f(...xs){return xs^p}
function f(x,...xs){return xs^p[x^p]}
function f(a=rest^p,...rest){}
(x=>x^p)(x^u)
((a,b)=>a^p+b^p)(a^u,b^u)
((a=b^p,b)=>a^p)()
((a=x^u)=>{var x;return x^l})()
let x;~const f=(a=x^l)=>{let x;return x^l2}
const f=(a=f^l)=>f^l;
const f=(...args)=>args^p;
const f=async x=>await x^p;
const f=async (x=y^u)=>{let y;return x^p}
function* f(x){yield x^p}
async function f(x){return await x^p}
async function* f(x){yield* x^p}
function f(a){return (b=a^p)=>b^p}
function f(x){~return (x=x^p2)=>x^p2}
"""

SCRIPT += r"""
# named functions, arguments, this and super
const f=function g(){return g^f()}; g^u;
const f=function g(){return f^l()}; f^l;
let g;~const f=function g(){return g^f2}; g^l;
const f=function g(g){return g^p};
const f=function g(){var g;return g^l};
const f=function g(){let g;return g^l};
const f=function g(a=g^f){var g;return g^l};
const f=function g(a=()=>g^f){function g(){}}
const f=function g(){return ()=>g^f};
(function f(){return f^f})(); f^u;
(function f(){return function(){return f^f}})();
const f=async function g(){return await g^f()};
const f=function* g(){yield g^f};
const f=function(){return f^l};
arguments^u;
(()=>arguments^u)();
function f(){return arguments^l}
function f(){return arguments^l[0]}
function f(){return ()=>arguments^l}
function f(){return ()=>()=>arguments^l}
function f(){~return function(){return arguments^l2}}
function f(){~return function(){return ()=>arguments^l2}}
function f(){~return ()=>function(){return arguments^l2}}
function f(arguments){return arguments^p}
function f(arguments){return ()=>arguments^p}
function f(...arguments){return arguments^p}
function f({arguments}){return arguments^p}
function f(x=arguments^l){return x^p}
function f(x=arguments^p,arguments){}
function f(x=()=>arguments^l){}
function f(){var arguments;return arguments^l}
function f(){~let arguments;return arguments^l2}
function f(a=arguments^l){~let arguments;return arguments^l2}
function f(a=arguments^l){~var arguments;return arguments^l2}
function f(){~{const arguments=1;arguments^l2}return arguments^l}
function f(){return (arguments)=>arguments^p}
const f=arguments=>()=>arguments^p;
let arguments;~function f(){return arguments^l2} arguments^l;
let arguments;~const f=()=>arguments^l;
const f=function arguments(){return arguments^l}
const obj={m(){return arguments^l}};
const obj={get a(){return ()=>arguments^l}};
class A {m(){return arguments^l}}
class A {m(){~return ()=>arguments^l}}
function f(){return this^t}
function f(){return ()=>this^t}
function f(){return ()=>function(){return this^t}}
const a=()=>this^t;
this^t.x^x=1;
class A extends B^u {constructor(){super^s();this^t.x^x=1}}
class A extends B^u {m(){return ()=>super^s.m^x()}}
class A extends B^u {static m(){return super^s.x^x}}
class A extends B^u {x=super^s.y^x;}
class A extends B^u {static {super^s.f^x()}}
const obj={m(){return super^s.x^x}};
# classes, methods, fields
C^c; class C{}
class C{} C^c;
{class C{} C^c} C^u;
class C{}~{C^c2;class C{}} C^c;
let C;~{class C{} C^c2} C^l;
class C extends C^h {}
class C {m(){return C^h}}
class C {static me=C^h}
class C {static {use(C^h)}} C^c;
class C { [C^h](){} }
class C {m(C){return C^p}}
class C {m(){let C;return C^l}}
class C {m(){return ()=>C^h}}
class C {static {let C;C^l} self=C^h}
class B {} class D extends B^c {}
let base; class C extends base^l.factory^x() {}
const A=class B{}; A^l; B^u;
const A=class B extends B^h{m(){return B^h}}
let B;~const A=class B{static m(){return B^h2}}; B^l;
const A=class B{ x=()=>B^h };
const A=class { m(){return A^l} };
const A=class {static m(){return A^l}};
const C=class C { x=C^h }; C^l;
let x; class C {x^x=x^l}
let x; class C {static x^x=x^l}
let x; class C {[x^l]=x^l}
let x; class C { [x^l](){return x^l} }
let x; class C { [x^l](x){return x^p} }
class C {foo^x(){return foo^u}}
class C {foo^x(){return this^t.foo^x()}}
class C {x^x; m(){return x^u}}
class C {get x^x(){return x^u}}
class C {set x^x(x){this^t.x^x=x^p}}
class C {async f^x(x){await x^p}}
class C {*f^x(x){yield x^p}}
class C {constructor(x){this^t.x^x=x^p}}
class C {m(x=y^u){var y;return y^l}}
let x; class C {#x^x=x^l;get(){return this^t.#x^x}}
class C {#x^x;has(o){return #x^x in o^p}}
class C {static #x^x;static f(){return C^h.#x^x}}
class C {static {var x; x^l}} x^u;
class C {static {x^l; {var x}}}
class C {static {var x} static {x^u}}
class C {static {let x} m(){return x^u}}
let x;~class C {static {var x; x^l2} m(){return x^l}} x^l;
class C {static {f^f(); function f(){}}} f^u;
class C {static {let x; let f=()=>x^l}}
class C {static {let x;~{const x=1;x^l2}x^l}}
function f(x){return class C {m(){return x^p}}}
function f(){return class C {m(){return C^h}}} C^u;
# catch, labels, with and eval
try{}catch(e){e^k}
try{}catch(e){e^k} e^u;
try{}catch(e){e^k}finally{e^u}
let e;~try{e^l}catch(e){e^k2}finally{e^l}
try{}catch(e){()=>e^k}
try{}catch(e){function f(){return e^k}}
try{}catch(e){~{let e;e^l2}e^k}
try{}catch(e){~try{}catch(e){e^k2} e^k}
try{}catch(e){var e=1; e^k} e^l;
try{}catch(e){var x=e^k} x^l;
let e; try{}catch{e^l}
try{}catch{e^u}
try{}catch({message:m}){m^k;message^u}
try{}catch({e}){e^k} e^u;
try{}catch({a:{b}}){b^k;a^u}
try{}catch([x,y]){x^k+y^k}
try{}catch([,x,...xs]){xs^k[x^k]}
try{}catch({x=y^k,y}){x^k}
try{}catch({x,...r}){r^k.x^x+x^k}
let k;try{}catch({[k^l]:x}){x^k}
let d;try{}catch({x=d^l}){let d;x^k}
try{}catch({x=x^k}){x^k}
let x; x^x: while(x^l){break x^x}
again^x: for(;;){continue again^x}
exit^x:{break exit^x} exit^u;
function f(x){x^x:for(;;){if(x^p)break x^x}}
outer^x:for(;;){inner^x:while(1){continue outer^x}}
let o,x; with(o^l){x^u} x^l;
let x;with(x^l){x^u}
let x;with(o){let x;x^l}
let x;with(o){const f=()=>x^u; f^l}
let x;with(o){(x=>x^p)(x^u)}
function f(x){with(o){x^u}return x^p}
function f(x){with(o){var x^u=1}return x^p}
try{}catch(e){var e^k=1} e^l;
function f(x){with(o){function g(p){return p^p+x^u}}}
let x; function f(){eval^u(code);return x^u} x^l;
function f(x){eval^u(s);return x^u}
function f(){let x;eval^u(s);return x^u}
function f(){x^u; var x;eval^u(s)}
let x;function f(){eval(s);return ()=>x^u}
let x;function f(){eval(s);return x=>x^p}
let x;function f(eval){eval^p(s);return x^l}
let x;function f(){eval^l(s);var eval;return x^l}
let x;function f(){eval^l(s);let eval;return x^l}
let x;function f(){(eval^u)(s);return x^u}
let x;function f(){(0,eval^u)(s);return x^l}
let x;function f(){obj.eval^x(s);return x^l}
let x;function f(){eval^u?.(s);return x^l}
let x;function f(){const e=eval^u;e^l(s);return x^l}
let x;function f(){function g(){eval(s);return x^u}return x^l}
"""

SCRIPT += r"""
# properties and destructuring
let a; ({a^l});
({a^u});
let a,b; ({a^x:b^l});
let a,b; ({[a^l]:b^l});
let a; ({[a^l](){return a^l}});
let a; ({a^x(){return a^l}});
let a; ({get a^x(){return a^l}});
let a; ({set a^x(a){use(a^p)}});
let a; ({async a^x(a){await a^p}});
let a; ({*a^x(a){yield a^p}});
let a; ({...a^l});
let key; ({[key^l()]:key^l});
let a; ({nested^x:{a^l}});
let x; ({x^x:x^l=x^l});
let a; ({a^x:function b(){return b^f}}); b^u;
let a,b; a^l.b^x;
let a,b; a^l[b^l];
let a,b; a^l?.b^x?.(b^l);
let a,b; a^l?.[b^l];
let a; a^l.a^x.a^x++;
let a; delete a^l.a^x;
let a; new a^l.A^x(a^l);
let x; const {a}=x^l; a^l;
let a;~{const {a}=o; a^l2} a^l;
let a;~{const {k:a}=o; a^l2;k^u} a^l;
const {x^x:y}=o; y^l; x^u;
const {x:{y}}=o; x^u; y^l;
const {x:[a,b]}=o; a^l+b^l;
const [{x:a}]=o; a^l;x^u;
const [x,,y]=o;x^l+y^l;
let [x,...rest]=o;rest^l[x^l];
const {a,...rest}=o;rest^l.a^x+a^l;
let [a=b^l,b]=o; a^l;
let {a=b^l,b}=o; a^l;
let {x:a=b^l,b}=o; a^l;
let {a=a^l}=o;
let d;~const {x=d^l}=o;x^l2;
let k;~const {[k^l]:x}=o; x^l2;
const {[x^l]:x}=o;
const {a:{b=c^l}={},c}=o; b^l;
const {x:[y=z^l]=[],z}=o; y^l;
x^l; var {x}=o;
function f(){return y^l;var [x,y]=o}
let x;~{const {x}=x^l2}
let x; [x^l]=o;
let x; ({x^l}=o);
let x; ({a^x:x^l}=o);
let k,x; ({[k^l]:x^l}=o);
let x,y; ({x^l=y^l}=o);
let x,y; [x^l=y^l]=o;
let x,y; [x^l,...y^l]=o;
let x,y; ({x^l,...y^l}=o);
let obj,k; [obj^l[k^l]]=o;
let obj; ({x^x:obj^l.x^x}=o);
let a,b; ({k:[a^l,{b^l}]}=o);
let x; use([x^l]=o);
let x; const a=({x^l}=o); a^l;
([x^u]=source^u);
({a^x:x^u}=source^u);
let x;~{let x;({x^l2}=o)}x^l;
function f({x}){return x^p}
function f({x:y}){return y^p+x^u}
function f({x=1}){return x^p}
function f({x=y^p},y){return x^p}
function f({x=y^u}){var y;return x^p}
function f({x}={x:1}){return x^p}
function f({x,...r}){return r^p[x^p]}
function f([x,...rest]){return rest^p[x^p]}
function f([x=y^p,y]){return x^p}
function f(...[x,y]){return x^p+y^p}
function f([{x:[y]}]){return ()=>y^p}
let k;~function f({[k^l]:v}){var k;return v^p2}
let v;~function f({k:v=v^p2}){return v^p2}
const f=({x})=>x^p;
const f=([x,y=x^p])=>y^p;
const f=({[k^u]:x})=>{var k;return x^p};
const f=({x:{y=z^p}={}},z)=>y^p;
# loop scopes
for(let i=0;i^l<3;i^l++){i^l} i^u;
let i;~for(let i=i^l2;i^l2;i^l2--){} i^l;
for(let i=0;;){()=>i^l;break}
for(let i=0;i^l<1;i^l++){~let i;i^l2}
for(let i=0;;){~for(let i=1;;){i^l2}i^l}
for(let x of xs){x^l}x^u;
for(const x of xs){()=>x^l}x^u;
for(const x of x^l){}
let x;~for(const x of x^l2){x^l2}x^l;
for(const x of xs){~let x;x^l2}
for(const x of xs){~for(const y of x^l){y^l2+x^l}}
for(const x in o){x^l}x^u;
for(let x in x^l){x^l}
let x;~for(let x in o){()=>x^l2}x^l;
for(var x in x^l){x^l} x^l;
for(var x of x^l){x^l} x^l;
let x;for(x^l of xs){} x^l;
let x;for(x^l in o){} x^l;
for(x^u of xs){}
let obj; for(obj^l.k^x of xs){}
let obj,k;for(obj^l[k^l] in o){}
for(const [x,y] of xs){x^l+y^l} x^u;
for(const {k:x} of xs){x^l;k^u}
for(const {x,...r} of xs){r^l[x^l]}
for(const {x=y^l,y} of xs){()=>x^l}
let k;for(const {[k^l]:x} of xs){x^l}
for(var [x] of xs){} x^l;
for(let [x] in o){x^l}x^u;
let x;for([x^l] of xs){}
let x;for({x^l} of xs){}
let x,d;for({x^l=d^l} of xs){}
for(let [x]=xs;x^l;x^l--){x^l}
async function f(xs){for await(const x of xs^p){x^l}x^u}
async function f(xs){for await(const {x} of xs^p){()=>x^l}}
async function f(xs){for await(var x of xs^p){}return x^l}
"""

MODULE = r"""
# imported bindings
import x from "mod"; x^i;
x^i2(); ~import x from "mod";
import * as ns from "pkg"; ns^i.x^x;
import {x} from "pkg"; x^i;
import {x as y} from "pkg"; x^u; y^i;
import {default as y} from "pkg"; y^i;
import {"s-x" as x} from "pkg"; x^i;
import x, {a as b,c} from "pkg";x^i+b^i+c^i+a^u;
import x, * as ns from "pkg";x^i(ns^i);
import "pkg"; pkg^u;
import {} from "pkg"; pkg^u;
import x from "pkg";~{let x;x^l2}x^i;
import {x} from "pkg";function f(x){return x^p}
import x from "pkg";~function f(){return x^l2;var x}
import x from "pkg";~function f(a=x^i){var x;return a^p2}
import {x} from "pkg"; const f=()=>x^i;
import * as ns from "pkg";class C extends ns^i.Base^x{}
import {require} from "pkg"; require^i("x");
import data from "pkg" with { type: "json" };data^i;
import.meta^x.url^x;
# exports and re-exports
export const x=1; x^l!;
export let x; x^l!;
export var x=1; x^l!;
export var x; x^l!;
export const [x,y]=o; x^l!+y^l!;
export let {k:x,...r}=o; x^l!+r^l!;
export function f(){return f^f!}
export async function f(){return f^f!}
export function* f(){yield f^f!}
export class C{} C^c!;
export default function f(){return f^f!}
export default class C{} C^c!;
let x; export default x^l!;
let x; export default (x^l!);
let x; export default ()=>x^l;
let x; export default function(){return x^l}
let x; export default class {m(){return x^l}}
let x; export {x}; x^l!;
let x; export {x as y}; x^l!; y^u;
let x; export {x as default}; x^l!;
export {x};~const x=1;x^l2!;
import {x} from "p";export {x};x^i!;
import * as ns from "p";export {ns as y};ns^i!;y^u;
export {x} from "pkg"; x^u;
export {x as y} from "pkg";x^u;y^u;
export * from "pkg";x^u;
export * as ns from "pkg"; ns^u;
let x;export {x as y} from "pkg";x^l;y^u;
export {default as d} from "pkg"; d^u;
# CommonJS and import()
const x=require^r("pkg"); x^l;
const {x}=require^r("pkg"); x^l;
const x=(require^x)("pkg"); x^l;
let require;require^l("pkg");
require^l2("pkg");~var require;
function f(require){return require^p("pkg")}
function f(){return require^f("pkg");function require(){}}
let path;require^u(path^l);
let obj;obj^l.require^x("pkg");
module^u.exports^x=require^r("pkg");
let module;module^l.exports^x={};
exports^u.x^x=1;
function f(exports){exports^p.foo^x=1}
let exports,x;exports^l[x^l]=x^l;
import^r("pkg");
const x=await import^r("pkg"); x^l;
let path;import(path^l);
let options;import("pkg",options^l);
let x; export default await import(x^l);
for await(const x of xs^u){x^l}x^u;
"""

TS = r"""
# erased declarations, value namespaces and assertions
type X=number; X^u;
interface X{} X^u;
let X;type X=string;X^l;
let X;~interface X{a:string} X^l;
declare let x:string; x^u;
declare const x:number; x^u;
declare function f():void; f^u;
declare class C{} C^u;
declare namespace N{let a:number} N^u;a^u;
declare enum E{A} E^u;
function f(x:number):string; f^u;
function f(x:number):string;~function f(x:any){return x^p2} f^f2;
abstract class C {abstract f(x:number):void} C^c;x^u;
abstract class C {abstract x:number; m(){return x^u}}
let x:T^x; x^l;
let T; let x:T^x=T^l; x^l;
function f<T>(x:T^x):T^x{return x^p}
function f<T>(x:T){return T^u}
function f(this:U^x,x:number){return this^t.p^x+x^p}
function f({a:x}:P){return x^p}
function f({x=d^u}:P){var d;return x^p}
let x; (x^l as T^x);
let x; (<T^x>x^l);
let x; (x^l)!;
let x; x^l satisfies T^x;
let x; (x^l as unknown as T^x)!;
let x; x^l<T^x>();
let x; const y=x^l<T^x>;y^l;
const f=<T>(x:T^x)=>x^p;
const f=async <T>(x:T)=>await x^p;
let d; class C{constructor(private x:string=d^l){use(x^p)}}
class C{constructor(public readonly x:T){this^t.x^x=x^p}}
class C{constructor(protected x:T){} m(){return x^u}}
let d; @d^l class C{}
let d; @d^l() export class C{} C^c!;
let d; class C{@d^l m(d){return d^p}}
let d; class C{@d^l x=d^l}
let d; class C{m(@d^l d:T){return d^p}}
class C<T>{static f(){return T^u}}
try{}catch(e:unknown){e^k}
# TS import/export and enums
import type {x} from "p"; x^u;
import type X from "p"; X^u;
import type * as X from "p"; X^u;
import {type X,Y} from "p"; X^u; Y^i;
import {type X as Y,Z as W} from "p";X^u;Y^u;W^i;Z^u;
import {type as t} from "p"; t^i;
import {type} from "p"; type^i;
import x=require^r("p"); x^i;
import type x=require^x("p"); x^u;
import x=NS^u.v^x; x^i;
export import x=require^r("p"); x^i!;
let x; export = x^l!;
let x; export type {x}; x^l;
export type {X} from "p"; X^u;
let x,y; export {type x,y}; x^l;y^l!;
enum E{A} E^l.A^x; A^u;
enum E{A,B=A^l+1}
let A;~enum E{A,B=A^l2} A^l;
let x;enum E{A=x^l()}
enum E{A=1,B=E^l.A^x}
const enum E{A} E^l;
export enum E{A} E^l!;
namespace N{let x;x^l} N^m;x^u;
namespace N{export let x=1; x^l!} N^m.x^x;
namespace N{export function f(){return f^f!}} N^m;
namespace N{var x;function f(){return x^l}} x^u;
module M{export const x=1} M^m.x^x;
namespace A.B{export const x=1; x^l!} A^m; B^u;
namespace A {export let x=1;let y=2} ~namespace A{x^l!;y^u}
namespace A {export function f(){return x^l2!}} ~namespace A{export let x=1; f^f!()}
namespace A {export let x=1} ~namespace A.B.C {export const y=x^l!} A^m;
namespace A.B {export let x=1} ~namespace A.B.C {x^l!;B^m!;C^m2!}
namespace A{export namespace B{let x}} ~namespace A{let y;export namespace B{x^u;y^l2}}
function F(){} namespace F{export const x=1} F^f.x^x;
export namespace N{export const x=2} N^m!;
"""

TSX = r"""
# JSX
let X; <X^l/>;
let X; <X^l></X^x>;
let div; <div^x/>;
let UI; <UI^l.Button^x/>;
let ui; <ui^l.Button^x/>;
class C{render(){return <this^t.Item^x/>}}
let UI; <UI^l.Forms^x.Input^x/>;
let a; <X^u a^x={a^l}/>;
let a; <a^x {...a^l}/>;
let a; <>{a^l}</>;
let X; <div^x><X^l/></div^x>;
function f(X){return <X^p/>}
let X;~function f(){return <X^l2/>;const X=1}
let X; <X^l render^x={X=>X^p}/>;
let X; <X^l<T^x> prop^x="x"/>;
const f=<T,>(x:T)=> <div^x>{x^p}</div^x>;
import C from "pkg"; <C^i/>;
import type C from "pkg"; <C^u/>;
"""

def annotated():
    for mode, cases in (("script", SCRIPT), ("module", MODULE), ("ts", TS), ("tsx", TSX)):
        for line in cases.splitlines():
            if line and not line.startswith("#"):
                yield mode, line


def source_of(line):
    return MARK.sub(r'\1', line.replace("~", "\n"))


def checked(text, path=""):
    m = lower(text, path)
    if not m.analysed:
        raise AssertionError((m.reason, text[:300]))
    problems = ir.check(m)
    if problems:
        raise AssertionError((problems, text[:300]))
    return m


class Resolution(unittest.TestCase):
    def check_example(self, mode, annotated_line):
        source = source_of(annotated_line)
        path = {"ts": "case.ts", "tsx": "case.tsx", "module": "case.mjs"}.get(mode, "case.js")
        m = checked(source, path)
        by_site = collections.defaultdict(list)
        for n in ir.walk(m):
            self.assertNotIn(n.kind, ("Unknown", "UnknownStmt"), (annotated_line, n))
            by_site[n.line, n.col].append(n)
        self.assertTrue(MARK.search(annotated_line), annotated_line)
        for i, row in enumerate(annotated_line.split("~"), 1):
            for mark in MARK.finditer(row):
                name, code, decl, exported = mark.groups()
                col = len(MARK.sub(r'\1', row[:mark.start()]))
                desc = (annotated_line, mark[0], i, col)
                hits = by_site[i, col]
                names = [n for n in hits if n.kind == "Name" and n.id == name]
                if code == "x":
                    self.assertFalse(names, desc)
                elif code in "tsr":
                    kind = {"t": "This", "s": "Super", "r": "Require"}[code]
                    self.assertIn(kind, [n.kind for n in hits], desc)
                else:
                    self.assertTrue(names, desc)
                    for use in names:
                        if code == "u":
                            self.assertIsNone(use.binding, desc)
                            continue
                        self.assertIsNotNone(use.binding, desc)
                        b = m.bindings[use.binding]
                        self.assertEqual((b.kind, b.line), (KINDS[code], int(decl or 1)), desc)
                        if code in "ch":
                            self.assertEqual(m.scopes[b.scope].kind == "class", code == "h", desc)
                        if exported:
                            self.assertTrue(b.exported, desc)


def install_examples():
    seen = set()
    for i, (mode, line) in enumerate(annotated(), 1):
        if (mode, source_of(line)) in seen:
            raise AssertionError("duplicate oracle program " + line)
        seen.add((mode, source_of(line)))

        def case(self, mode=mode, line=line):
            self.check_example(mode, line)
        setattr(Resolution, "test_%03d_%s" % (i, mode), case)


install_examples()


# Node can give a real second opinion on a limited part of resolution.
# A local export must be declared at module scope. Adding one at the end
# probes the name without linking, running, or even opening an imported file.
EXPORT_PROBES = [
    ("", "x"),
    ("var x;", "x"),
    ("let x;", "x"),
    ("const x=1;", "x"),
    ("function x(){}", "x"),
    ("class x{}", "x"),
    ("{var x}", "x"),
    ("{let x}", "x"),
    ("{const x=1}", "x"),
    ("{class x{}}", "x"),
    ("{function x(){}}", "x"),
    ("if(a){function x(){}}", "x"),
    ("if(a){var x}", "x"),
    ("switch(y){case 0:var x;}", "x"),
    ("switch(y){case 0:let x;}", "x"),
    ("try{}catch(x){}", "x"),
    ("try{}catch(e){var x}", "x"),
    ("try{}finally{let x}", "x"),
    ("function f(x){}", "x"),
    ("function f(){var x}", "x"),
    ("const f=function x(){};", "x"),
    ("const f=class x{};", "x"),
    ("class A{static{var x}}", "x"),
    ("class A{x=1}", "x"),
    ("for(let x of xs){}", "x"),
    ("for(var x of xs){}", "x"),
    ("for(const x in xs){}", "x"),
    ("for(var x in xs){}", "x"),
    ("for(let x=0;;)break;", "x"),
    ("for(var x=0;;)break;", "x"),
    ("for(var [x] of xs){}", "x"),
    ("for(const {x} of xs){}", "x"),
    ("for await (let x of xs){}", "x"),
    ("const {key:x}=o;", "x"),
    ("const {key:x}=o;", "key"),
    ("let {a,...x}=obj;", "x"),
    ("let [x=other]=a;", "other"),
    ("let [x=other]=a;", "x"),
    ("let {[k]:x}=a;", "k"),
    ("let {[k]:x}=a;", "x"),
    ("({x}=o);", "x"),
    ("x: while(0){}", "x"),
    ("import x from 'mod';", "x"),
    ("import {a as x} from 'mod';", "x"),
    ("import {a as x} from 'mod';", "a"),
    ("import * as x from 'mod';", "x"),
    ("export {x as z} from 'mod';", "x"),
    ("export * from 'mod';", "x"),
    ("export default function x(){}", "x"),
    ("export default class x{}", "x"),
]


@unittest.skipUnless(shutil.which("node"), "node --check unavailable")
class NodeParser(unittest.TestCase):
    def accepts(self, source, mode):
        # No NODE_OPTIONS preloads. Input is only ever sent to --check.
        proc = subprocess.run(["node", "--check", "--input-type=" + mode],
                              input=source, text=True, capture_output=True,
                              env={"PATH": os.environ["PATH"]}, timeout=12)
        if proc.returncode:
            self.assertIn("SyntaxError", proc.stderr)
        return not proc.returncode

    def test_annotated_js(self):
        for mode, line in annotated():
            if mode in ("script", "module"):
                with self.subTest(program=line):
                    goal = "commonjs" if mode == "script" else mode
                    self.assertTrue(self.accepts(source_of(line), goal))

    def test_export_probe(self):
        for source, name in EXPORT_PROBES:
            with self.subTest(source=source, name=name):
                self.assertTrue(self.accepts(source, "module"))
                answer = self.accepts(source + "\nexport {" + name + "};", "module")
                m = checked(source, "probe.mjs")
                self.assertEqual(any(b.name == name and b.scope == 0 for b in m.bindings), answer)


class ScopeSites(front._Scopes):
    """Capture syntax regions at scope creation. Block places do not survive
    as explicit IR nodes. This uses no resolution or lookup result."""
    def __init__(self, tree):
        self.regions = []
        self.owners = {}
        for n in js.walk(tree):
            if n.kind == "FunctionExpression" and n.id:
                self.owners[n.id] = n
            if n.kind == "ModuleDeclaration":
                x = n.id
                while x and x.kind == "QualifiedName":
                    self.owners[x.right] = n
                    x = x.left
                self.owners[x] = n
        super().__init__(tree)

    def scope(self, node, *args, **kwargs):
        region = self.owners.get(node, node)
        self.regions.append((region.start, region.end))
        return super().scope(node, *args, **kwargs)


def inspect_corpus_file(path, counts):
    with path.open(encoding="utf-8", newline="") as f:
        s = f.read()
    m = checked(s, path)
    ts, jsx = front._flags(str(path), None, None)
    tree = js.parse(s, typescript=ts, jsx=jsx)
    starts = [0, 0] + [x.end() for x in js._NL.finditer(s)]
    def span(x):
        return starts[x.line] + x.col, starts[x.end_line] + x.end_col

    sites = ScopeSites(tree)
    assert [(e.kind, e.parent) for e in m.scopes] == [(e.kind, e.parent) for e in sites.scopes]
    seen = set()
    for b in m.bindings:
        assert (b.scope, b.name) not in seen, b.name
        seen.add((b.scope, b.name))
        if b.kind == "param":
            assert m.scopes[b.scope].kind == "function"
            counts["parameters"] += 1
    counts["bindings"] += len(seen)
    counts["scopes"] += len(m.scopes)

    unknown = collections.Counter()
    constants = {}
    modules = {}
    functions = 0
    for n in ir.walk(m):
        start, end = span(n)
        assert 0 <= start <= end <= len(s), n
        assert n.line + 1 >= len(starts) or start < starts[n.line + 1], n
        assert n.end_line + 1 >= len(starts) or end < starts[n.end_line + 1], n
        counts["nodes"] += 1
        if n.kind == "Name":
            counts["names"] += 1
            if n.binding is not None:
                b = m.bindings[n.binding]
                begin, limit = sites.regions[b.scope]
                assert begin <= start <= end <= limit, (n, n.id, b.line, begin, limit)
                counts["bound"] += 1
        elif n.kind == "Function":
            functions += 1
        elif n.kind == "Const" and n.type == "str":
            constants[start, end] = n.value
        elif n.kind in ("Import", "Require"):
            modules[start, end] = n.module
        elif n.kind in ("Unknown", "UnknownStmt"):
            unknown[start, end] += 1
        elif n.kind == "Derived":
            counts["derived"] += 1

    # Account for every quoted token by position, not by set membership of
    # its value. Cross-check scalar module names against their owning syntax
    # node. Type-only text has no run-time node by design.
    erased = []
    parser_unknown = collections.Counter()
    syntax_functions = 0
    scalar = set()
    for a in js.walk(tree):
        site = a.start, a.end
        if a.kind in ("FunctionExpression", "FunctionDeclaration", "ArrowFunctionExpression"):
            if a.body is not None:
                syntax_functions += 1
            else:
                counts["signatures"] += 1
        if a.kind == "Unknown":
            parser_unknown[site] += 1
        if a.kind == "Type" or getattr(a, "type_only", False):
            erased.append(site)
        if a.kind == "Literal" and a.raw.startswith(("'", '"')) and site in constants:
            assert constants[site] == a.value
        if site in modules and a.kind in ("ImportDeclaration", "CallExpression", "ImportExpression",
                                          "ExportNamedDeclaration", "ExportAllDeclaration"):
            literal = a.arguments[0] if a.kind == "CallExpression" else a.source
            assert modules[site] == literal.value, a
            scalar.add((literal.start, literal.end))
    assert parser_unknown == unknown, (parser_unknown, unknown)
    assert functions == syntax_functions, (functions, syntax_functions)
    counts["functions"] += functions
    counts["unknown"] += sum(unknown.values())
    for t in js.tokens(s, typescript=ts, jsx=jsx):
        if t.kind != "string":
            continue
        counts["quoted"] += 1
        site = t.start, t.end
        if site in constants:
            counts["literal constants"] += 1
        elif site in scalar:
            counts["module literals"] += 1
        elif any(lo <= t.start and t.end <= hi for lo, hi in unknown):
            counts["unread literals"] += 1
        elif any(lo <= t.start and t.end <= hi for lo, hi in erased):
            counts["erased literals"] += 1
        else:
            raise AssertionError(("unaccounted string", t))
    counts["files"] += 1
    counts["bytes"] += path.stat().st_size


@unittest.skipUnless(HAVE_CORPUS, "the JS/TS corpus folder is absent")
class Corpus(unittest.TestCase):
    def test_properties(self):
        counts = collections.Counter()
        for path in sorted(CORPUS.rglob("*")):
            if path.is_file():
                with self.subTest(file=path):
                    inspect_corpus_file(path, counts)
        print("corpus", dict(counts))
        self.assertEqual(counts["files"], 925)
        self.assertEqual(counts["quoted"], sum(counts[k] for k in
                         ("literal constants", "module literals", "erased literals", "unread literals")))


def mutations(data, rand):
    i = rand.randrange(len(data) + 1)
    yield data[:i]
    j = rand.randrange(max(1, len(data)))
    yield data[:j] + data[j + rand.randint(1, 13):]
    yield data[:i] + rand.choice((b"[((", b"{{[", b"{{(")) + data[i:]
    yield data[:i] + rand.choice((b"])}", b"})]", b"))}")) + data[i:]


class Stress(unittest.TestCase):
    @unittest.skipUnless(HAVE_CORPUS, "the JS/TS corpus folder is absent")
    def test_mutations(self):
        rand = random.Random(78291)
        n = 0
        for path in sorted(CORPUS.rglob("*")):
            if path.is_file():
                for i, data in enumerate(mutations(path.read_bytes(), rand)):
                    with self.subTest(file=path, edit=i):
                        checked(data.decode("utf-8", "surrogateescape"), path)
                        n += 1
        print("edited files", n)

    def test_broken_tokens(self):
        rand = random.Random(599339)
        words = ('var let const x y x = ( [ { } ] ) : await function eval arguments class '
                 'private type import export as require a ... x + - = , ; ; if this @ "x" '
                 '2 super #p enum namespace => = ? ?. return default with catch').split()
        for _ in range(3000):
            checked(" ".join(rand.choices(words, k=rand.randrange(8, 90))))

    def test_what_the_parser_could_not_read_is_in_the_reason(self):
        # the tree is still made (an Unknown where reading stopped); the reason tells a caller that must not read
        # a file in part
        m = checked("x = " + "(" * 20000 + "1" + ")" * 20000 + ";\nok();")
        self.assertIn(front.DEEP_REASON, m.reason.split(", "))
        m = checked("const e = <div><span>\nok();", "x.tsx")
        self.assertIn(front.RAN_OFF_REASON, m.reason.split(", "))
        m = checked("const e = <div><span/></div>;\nok(" + "f(" * 20 + ")" * 20 + ");", "x.tsx")
        self.assertEqual(m.reason, "")

    def test_deep(self):
        depth = 20000
        for opener, closer in (("(", ")"), ("[", "]"), ("({a:", "})"), ("f(", ")"),
                               ("!", ""), ("if(x)", ""), ("{", "}"), ("do{", "}while(x);"),
                               ("a=>", ""), ("a=", ""), ("<X>", "</X>"), ("class X{m(){", "}}"),
                               ("[", ""), ("{", ""), ("", "}")):
            with self.subTest(opener=opener, closer=closer):
                checked(opener * depth + "x" + closer * depth)
        for source, kind in [("a+" * depth + "z", "BinOp"),
                             ("x" + ".m" * depth, "Member"),
                             ("f" + "()" * depth, "Call"),
                             ("a&&" * depth + "z", "BoolOp"),
                             ("x" + "[a]" * depth, "Index"),
                             ("tag" + "`x`" * depth, "TaggedTemplate")]:
            with self.subTest(kind=kind):
                m = checked(source)
                self.assertEqual(sum(n.kind == kind for n in ir.walk(m)), depth)
        path = "Root." + "Child." * depth + "Leaf"
        m = checked("namespace " + path + " {" + "use(Child);" * depth + "}", "deep.ts")
        self.assertEqual(len(nodes(m, "Call")), depth)
        self.assertTrue(all(c.args[0].value.binding is not None for c in nodes(m, "Call")))


def benchmark():
    # Count ASCII bytes. Time only lower (includes parsing), on a normal
    # interpreter with cyclic GC enabled. Check the complete result afterwards.
    for size in (250000, 500000, 1000000):
        for name in ("functions", "expression"):
            if name == "functions":
                unit = "function f000000(x){var y=2;return x+y;}\n"
                n = size // len(unit)
                source = "".join(unit.replace("000000", "%06d" % i) for i in range(n)).ljust(size)
            else:
                source = "a+" * (size // 2 - 1) + "a;"
            assert len(source) == size
            gc.collect()
            t0 = time.perf_counter()
            m = lower(source)
            seconds = time.perf_counter() - t0
            assert m.analysed and not ir.check(m), m.reason
            want = "Function" if name == "functions" else "BinOp"
            count = sum(x.kind == want for x in ir.walk(m))
            assert count == (n if name == "functions" else size // 2 - 1)
            rate = seconds * 1e6 / size
            print("%-12s %7d bytes %6d %-8s %.4f s  %.4f s/MB" %
                  (name, size, count, want, seconds, rate), flush=True)
            assert rate < 6
            del m


def nodes(m, kind):
    return [n for n in ir.walk(m) if n.kind == kind]


class Shapes(unittest.TestCase):
    def test_chain(self):
        m = checked("a = b.c = d[e] = fn();")
        self.assertEqual(len(m.body), 1)
        self.assertEqual([t.kind for t in m.body[0].targets], ["Name", "Member", "Index"])
        self.assertEqual(m.body[0].value.kind, "Call")

    def test_writes(self):
        m = checked("a += x; b **= y; c &&= d; fn(x = y, x *= y, ++i, i--);")
        self.assertEqual([a.aug for a in nodes(m, "Assign")], ["+", "**", "&&"])
        self.assertEqual([a.aug for a in nodes(m, "AssignExpr")], [None, "*", "+", "-"])
        self.assertEqual([a.value.value for a in nodes(m, "AssignExpr")[-2:]], [1, 1])

    def test_effects(self):
        m = checked("delete o.x; f(delete o[k]); debugger;")
        self.assertEqual(m.body[0].targets[0].name, "x")
        self.assertEqual(m.body[1].value.args[0].value.op, "delete")
        self.assertEqual(m.body[2].kind, "UnknownStmt")

    def test_comma_optional_new_spreads(self):
        m = checked("(first(), new Foo(...a),obj?.m?.(x,...xs)?.[i], [a,,...xs], {...b,c});")
        seq = m.body[0].value
        self.assertEqual(seq.kind, "Sequence")
        first, ctor, chain, array, obj = seq.exprs
        self.assertTrue(ctor.new)
        self.assertEqual(ctor.args[0].spread, "*")
        self.assertTrue(chain.optional and chain.obj.optional and chain.obj.func.optional)
        self.assertEqual([a.spread for a in chain.obj.args], ["", "*"])
        self.assertEqual([a.kind for a in array.elts], ["Name", "Derived", "Spread"])
        self.assertTrue(obj.entries[0].spread)
        self.assertIsNone(obj.entries[0].key)
        self.assertEqual(obj.entries[1].value.id, "c")

    def test_templates(self):
        m = checked(r"`a\n${x}${f()}z`; tag`\n${g()}`; `plain`;")
        a, b, c = [s.value for s in m.body]
        self.assertEqual(a.kind, "Concat")
        self.assertEqual([x.value for x in a.parts[::2]], ["a\n", "", "z"])
        self.assertEqual([x.kind for x in a.parts[1::2]], ["Name", "Call"])
        self.assertEqual(b.kind, "TaggedTemplate")
        self.assertEqual(b.quasis, [r"\n", ""])
        self.assertEqual(b.values[0].func.id, "g")
        self.assertEqual(c.parts[0].value, "plain")

    def test_literals(self):
        m = checked(r"""[123, 0x10, 1_000, 10n, null, false, true, /abc/i, 'a\x41']""")
        values = m.body[0].value.elts
        self.assertEqual([x.type for x in values], ["num"] * 4 + ["null", "bool", "bool", "regex", "str"])
        self.assertEqual([x.value for x in values], [123, 16, 1000, "10n", None, False, True, "/abc/i", "aA"])

    def test_booleans(self):
        m = checked("!x && (y??z) || a===b ? a+b : c instanceof d;")
        v = m.body[0].value
        self.assertEqual((v.kind, v.test.op, v.test.values[0].op), ("Cond", "or", "and"))
        self.assertEqual(v.test.values[0].values[1].op, "??")
        self.assertEqual(v.test.values[1].kind, "Compare")
        self.assertEqual((v.body.op, v.orelse.op), ("+", "instanceof"))

    def test_destructure_once(self):
        m = checked("const {[key()]:[x=def(),,...rest],z,...tail}=source();")
        self.assertEqual([x.func.id for x in nodes(m, "Call")], ["source", "key", "def"])
        self.assertEqual([x.op for x in nodes(m, "BoolOp")], ["default"])
        self.assertTrue(all(len(s.targets) == 1 for s in m.body))
        self.assertEqual([b.name for b in m.bindings if b.kind == "local"], ["x", "rest", "z", "tail"])
        self.assertEqual([s.targets[0].id for s in m.body if s.decl == "const"], ["x", "rest", "z", "tail"])
        self.assertEqual(nodes(m, "Derived")[0].sources[1].value, 2)
        self.assertEqual(nodes(m, "Derived")[-1].sources[1].binding, m.body[1].targets[0].binding)

    def test_pattern_result(self):
        m = checked("use(({x, k: obj[i]}=f()));")
        seq = m.body[0].value.args[0].value
        self.assertEqual(seq.kind, "Sequence")
        self.assertEqual([step.kind for step in seq.exprs], ["AssignExpr"] * 3 + ["Name"])
        self.assertEqual(seq.exprs[0].target.binding, seq.exprs[-1].binding)
        self.assertEqual(m.bindings[seq.exprs[-1].binding].kind, "temp")
        self.assertEqual(seq.exprs[2].target.kind, "Index")

    def test_computed_target_order(self):
        m = checked("({[key()]: target()[index()]=fallback()}=source());")
        self.assertEqual([c.func.id for c in nodes(m, "Call")],
                         ["source", "key", "target", "index", "fallback"])

    def test_body_var_copy(self):
        m = checked("function f(a=arguments){ let arguments;return arguments }")
        self.assertEqual(len(nodes(m, "Assign")), 1)
        m = checked("function f(a=1){var a;return a}")
        copy, ret = m.body[0].value.body
        self.assertEqual(copy.value.binding, m.body[0].value.params[0].binding)
        self.assertEqual(copy.targets[0].binding, ret.value.binding)
        self.assertNotEqual(copy.value.binding, ret.value.binding)

    def test_parameter_catch(self):
        m = checked("function f({x=k()}=source(), ...args){try{}catch([e,...r]){return e}}")
        f = m.body[0].value
        self.assertEqual(f.params[0].default.func.id, "source")
        self.assertEqual(f.params[1].form, "rest")
        self.assertEqual(f.body[0].value.op, "default")
        self.assertEqual(f.body[0].value.values[0].obj.binding, f.params[0].binding)
        h = f.body[1].handlers[0]
        self.assertEqual(m.bindings[h.binding].kind, "temp")
        self.assertEqual(h.body[0].value.obj.binding, h.binding)
        self.assertEqual(m.bindings[h.body[0].targets[0].binding].kind, "catch")

    def test_loops(self):
        m = checked("for(let i=0;i<3;i++){if(c)continue;f(i)} for(;;)break; do tick();while(go);")
        init, loop, forever, post = m.body
        self.assertEqual((init.decl, loop.kind, loop.test.kind), ("let", "While", "Compare"))
        self.assertEqual(loop.body[0].body[0].kind, "Continue")
        self.assertEqual(loop.update[0].value.aug, "+")
        self.assertFalse(loop.post_test)
        self.assertIs(forever.test.value, True)
        self.assertTrue(post.post_test)

    def test_iteration(self):
        m = checked("for(x in o){} for(const [x] of xs){} for await(let {a} of it){use(a)}")
        self.assertEqual([f.form for f in m.body], ["keys", "each", "await"])
        for loop in m.body[1:]:
            self.assertEqual(m.bindings[loop.target.binding].kind, "temp")
            self.assertEqual(loop.target.binding, loop.body[0].value.obj.binding)

    def test_fallthrough(self):
        m = checked("""function f(x) {switch(x) {
            case 1: case 2: foo(); case 3: if(x) break;
            case 4: if(x) return; else throw x;
            case 5: {break;} case 6: try{foo()}finally{return}
            default: bar(); case 7: baz();
        }}""")
        cases = nodes(m, "Case")
        self.assertEqual([c.falls for c in cases], [True, True, True, False, False, False, True, False])
        self.assertEqual(cases[-2].tests, [])

    def test_functions(self):
        m = checked("async function* f(){yield* await g();yield;} const h=async x=>await x;")
        f, h = nodes(m, "Function")
        self.assertTrue(f.is_async and f.generator and not f.arrow)
        self.assertTrue(h.arrow and h.is_async and not h.generator)
        self.assertTrue(f.body[0].value.delegate)
        self.assertIsNone(f.body[1].value.value)
        self.assertEqual((h.body[0].kind, h.body[0].value.kind), ("Return", "Await"))

    def test_methods(self):
        m = checked("const o={m(){},get x(){return y},set x(v){},[f()](){}};"
                    "class C{#x;static y=1;get a(){return this.#x}set a(v){}static {run()}}")
        self.assertEqual([e.value.kind for e in m.body[0].value.entries], ["Function"] * 4)
        c = m.body[1].value
        self.assertEqual(c.body[0].targets[0].name, "#x")
        self.assertEqual(c.body[1].targets[0].obj.id, "C")
        self.assertEqual([a.value.kind for a in c.body[2:]], ["Function", "Function", "Call"])
        self.assertFalse(any(b.name in ("#x", "a", "m", "x", "y") for b in m.bindings))

    def test_decorators_and_types(self):
        s = """@dec(x) export abstract class C<T> extends B<T> implements I {
          @field y!: T; declare erased: U; abstract no(): T;
          constructor(private x: string, readonly z: T){run()}
          @meth f(@p a: T): T {return a as T}
        }"""
        m = checked(s, "x.ts")
        c = m.body[0].value
        self.assertEqual([d.kind for d in c.decorators], ["Call", "Name"])
        self.assertEqual(c.bases[0].value.id, "B")
        self.assertEqual(len(c.body), 3)
        ctor, f = [a.value for a in c.body[1:]]
        self.assertEqual([a.targets[0].name for a in ctor.body[:2]], ["x", "z"])
        for p, a in zip(ctor.params, ctor.body):
            self.assertEqual(a.targets[0].obj.kind, "This")
            self.assertEqual(a.value.binding, p.binding)
        self.assertEqual([d.id for d in f.decorators], ["meth", "p"])

    def test_erasure(self):
        m = checked("""type X = 'x'
            interface I {f(): void}
            declare class Y {}
            declare function g(): void;
            function f(x: string): string;
            import type {A} from "p";
            import {type B} from "p";
            export type {C} from 'q'; export interface U{}
            export {type T};""", "x.ts")
        self.assertFalse(m.body or m.bindings)

    def test_enum_namespace(self):
        m = checked("enum E { A, B=4, C, D=f(x) } namespace N {export const y=E.D;const z=2}", "x.ts")
        e = m.body[0]
        self.assertEqual((e.decl, e.value.kind), ("const", "Dict"))
        self.assertEqual([p.value.value for p in e.value.entries[:3]], [0, 4, 5])
        self.assertEqual(e.value.entries[-1].value.func.id, "f")
        self.assertEqual([a.targets[0].name for a in m.body if a.targets[0].kind == "Member"], ["y"])

    def test_enum_reference(self):
        m = checked("enum E { A=f(), B=A+1, C, D=-2, F }", "x.ts")
        a, b, c, d, e = [x.value for x in m.body[0].value.entries]
        self.assertEqual(len(nodes(m, "Call")), 1)
        self.assertEqual(a.target.binding, b.value.left.binding)
        self.assertEqual(b.target.binding, c.left.binding)
        self.assertEqual(e.value, -1)

    def test_imports(self):
        m = checked("""import d, {a as b, type T} from 'one';
            import * as ns from 'two'; import 'three'; import x=require('four');
            export {a as c} from 'five'; export * from 'six';""", "x.ts")
        self.assertEqual([i.module for i in nodes(m, "Import")], ["one", "two", "three", "five", "six"])
        self.assertEqual([x.name for x in nodes(m, "ImportName")], ["default", "a", "*", "a", "*"])
        self.assertEqual([x.module for x in nodes(m, "Require")], ["four"])
        self.assertTrue(all(b.exported for b in m.bindings[-2:]))

    def test_module_calls(self):
        m = checked("""module.exports=(require)('p'); exports.x=import('q');
                     import(url(),opts()); require('m',arg()); require?.('o')""")
        self.assertEqual([x.module for x in nodes(m, "Require")], ["p", "q"])
        self.assertEqual([a.targets[0].name for a in m.body[:2]], ["exports", "x"])
        self.assertEqual([a.func.id for a in m.body[2].value.sources], ["url", "opts"])
        self.assertEqual(m.body[3].value.kind, "Call")
        self.assertTrue(m.body[4].value.optional)

    def test_jsx(self):
        m = checked('const el=<><X.Y a b="B" c={v} {...props}>hello {w}<b/>{/*skip*/}</X.Y></>;', "x.tsx")
        frag, el, bold = nodes(m, "Element")
        self.assertIsNone(frag.tag)
        self.assertEqual((el.tag.obj.id, el.tag.name), ("X", "Y"))
        self.assertEqual([a.name for a in el.attrs], ["a", "b", "c", None])
        self.assertEqual(el.attrs[-1].spread, "*")
        self.assertIs(el.attrs[0].value.value, True)
        self.assertEqual(el.children[0].value, "hello ")
        self.assertEqual(len(el.children), 3)
        self.assertEqual(bold.tag.value, "b")

    def test_dynamic(self):
        m = checked("function f(){eval(code);require('a')}with(o){require('b')}")
        self.assertIn("direct eval", m.reason)
        self.assertIn("with", m.reason)
        self.assertFalse(nodes(m, "Require"))
        self.assertFalse(checked("function f(eval){eval('x')}").reason)

    def test_locations(self):
        m = checked("let π;\r\nπ=\u2028`α\n  ${π}`;\rπ")
        self.assertEqual([(n.line, n.col, n.end_line, n.end_col) for n in nodes(m, "Name")],
                         [(1, 4, 1, 5), (2, 0, 2, 1), (4, 4, 4, 5), (5, 0, 5, 1)])
        v = nodes(m, "Concat")[0]
        self.assertEqual((v.line, v.col, v.end_line, v.end_col), (3, 0, 4, 7))

    def test_failure(self):
        for data in (None, object(), b"var x", 3):
            m = lower(data)
            self.assertFalse(m.analysed)
            self.assertTrue(m.reason)
            self.assertFalse(ir.check(m))
        m = checked("const (bad);\nlet x=1;")
        self.assertEqual([s.kind for s in m.body], ["UnknownStmt", "Assign"])
        self.assertEqual((m.body[0].line, m.body[0].end_col), (1, 12))

    def test_cli(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample-exported.js"
            p.write_text("export function pick(list, n) {\n  const [first, ...rest] = list;\n"
                         "  return n ? first : rest.map((x) => `${x}:${n}`);\n}\n", encoding="utf8")
            out = subprocess.check_output([sys.executable, "-I", "-B", str(SCRIPTS / "jh_jslower.py"),
                                           str(p)], text=True)
            self.assertEqual(len(out.splitlines()), len(list(ir.walk(checked(p.read_text(), p)))))
        self.assertRegex(out, r"\sName \d+:\d+-\d+:\d+ id=.* binding=\d+\(\w+ .* L\d+")


if __name__ == "__main__":
    if sys.argv[1:] == ["--bench"]:
        benchmark()
    else:
        unittest.main()
