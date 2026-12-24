"""Structural ASP.NET Core leads, not a C# compiler or proof of deployment behavior.

Code views exclude comments and strings. Balanced call/block spans keep policies, route groups and guards local;
project-local context supports fallback authorization and HTTPS middleware without mixing neighboring apps.
"""
from __future__ import annotations

import bisect
import os
from functools import lru_cache
from itertools import islice
import re
from typing import Any, Dict, List, Optional, Sequence

import jh_agent
import jh_checks
from jh_core import SourceFile, Rule, Finding, make_finding, xml_elements
from jh_graph import sanitize_text

_PACKAGES = {'packagereference', 'packageversion'}
_ANY_ADDRESS = re.compile(r'(?i)http://(?:0\.0\.0\.0|\*|\+|\[::\])(?=[:/;]|$)')
_PRIVATE = re.compile(r'(?i)users?|customers?|patients?|employees?|accounts?|profiles?|bookings?|intakes?|events?|'
                      r'reports?|invoices?|payments?|documents?|files?|messages?|config|admin|expenses?|timesheets?')
_PERSONAL = re.compile(r'(?i)\b(?:Email|FullName|Phone|SSN|SocialSecurityNumber|DateOfBirth|MedicalRecord)\b')
_AI = re.compile(r'(?i)openai|anthropic|generativelanguage|gemini|ai[-.]|/chat/completions|\b(?:I?ChatClient|AIClient)\b')


@lru_cache(maxsize=8)
def _delimiters(code: str) -> Dict[int, int]:
    """Index masked delimiters once: malformed/nested calls must not repeatedly rescan a file."""
    stack, ends = [], {}
    pairs = {')': '(', ']': '[', '}': '{'}
    for i, c in enumerate(code):
        if c in '([{':
            stack.append((c, i))
        elif c in pairs:
            if stack and stack[-1][0] == pairs[c]:
                _, begin = stack.pop()
                ends[begin] = i + 1
            else:
                stack.clear()
    return ends


def _end(code: str, start: int, opening: str = '(', closing: str = ')') -> int:
    """Where what opens at start closes. A bracket nothing closes (half a file) is read for a few lines, a block for more."""
    limit = min(len(code), start + 65536)
    finish = _delimiters(code).get(start)
    return finish if finish is not None and finish <= limit else limit if opening == '{' else min(limit, start + 4000)


_STATEMENT_STOP = re.compile(r'[(\[{)\]};]')
_ARGUMENT_STOP = re.compile(r'[(\[{,]')


def _statement(code: str, start: int) -> int:
    ends = _delimiters(code)
    limit = min(len(code), start + 65536)
    i = start
    while i < limit:
        stop = _STATEMENT_STOP.search(code, i, limit)
        if stop is None:
            return limit
        i, c = stop.start(), stop.group()
        if c in ')]}':
            return i
        if c == ';':
            return i + 1
        finish = ends.get(i)
        if finish is None and c != '{':
            return min(limit, i + 4000)
        if finish is None or finish > limit:
            return limit
        i = finish
    return limit


def _args(code: str, start: int, end: int) -> List[tuple]:
    parts, last, i = [], start, start
    ends = _delimiters(code)
    while i < end:
        stop = _ARGUMENT_STOP.search(code, i, end)
        if stop is None:
            break
        i = stop.start()
        if stop.group() == ',':
            parts.append((last, i))
            last = i = i + 1
            continue
        finish = ends.get(i)
        if finish is None or finish > end:
            break
        i = finish
    return parts + [(last, end)]


_HOLE = re.compile(r'(?<!\{)\{(?!\{)([^}]+)\}')


def _holes(text: str) -> List[str]:
    """What an interpolated string puts in: the text between each { and the } after it."""
    return _HOLE.findall(text, 0, text.rfind('}') + 1)


_LAST: List[Any] = [None, None, None]             # the file asked for last, its two views as one text each, where its lines start


def _views(sf: SourceFile) -> tuple:
    if _LAST[0] is not sf:
        code = '\n'.join(sf.code)
        _LAST[:] = [sf, (code, '\n'.join(sf.nocomment)), [0] + [m.end() for m in re.finditer('\n', code)]]
    return _LAST[1]


def _condition_value(code: str, raw: str, development: bool) -> Optional[bool]:
    """Evaluate only literal booleans and development checks; everything else stays unknown."""
    pairs = _delimiters(code)

    def evaluate(a: int, b: int, depth: int) -> Optional[bool]:
        if depth > 16:
            return None
        while a < b and raw[a].isspace():
            a += 1
        while b > a and raw[b - 1].isspace():
            b -= 1
        if a == b:
            return None
        if code[a] == '(' and pairs.get(a) == b:
            return evaluate(a + 1, b - 1, depth + 1)
        for op in ('||', '&&'):
            parts, last, i = [], a, a
            while i < b:
                if code[i] in '([{':
                    finish = pairs.get(i)
                    if finish is None or finish > b:
                        return None
                    i = finish
                    continue
                if code.startswith(op, i):
                    parts.append((last, i))
                    last = i + len(op)
                    i = last
                    continue
                i += 1
            if parts:
                values = [evaluate(x, y, depth + 1) for x, y in parts + [(last, b)]]
                decisive = op == '||'
                if any(v is decisive for v in values):
                    return decisive
                return None if None in values else not decisive
        if code[a] == '!':
            value = evaluate(a + 1, b, depth + 1)
            return None if value is None else not value
        fragment = code[a:b]
        comparison = re.fullmatch(r'(.*\S)\s*(==|!=|is\s+not|is)\s*(true|false)', fragment, re.S)
        reverse = False
        if not comparison:
            comparison = re.fullmatch(r'(true|false)\s*(==|!=)\s*(.+)', fragment, re.S)
            reverse = True
        if comparison:
            group = 3 if reverse else 1
            value = evaluate(a + comparison.start(group), a + comparison.end(group), depth + 1)
            literal = comparison[1 if reverse else 3] == 'true'
            if value is None:
                return None
            equal = value == literal
            return not equal if ' '.join(comparison[2].split()) in ('!=', 'is not') else equal
        if fragment in ('true', 'false'):
            return fragment == 'true'
        if re.fullmatch(r'(?:\w+\.)*IsDevelopment\s*\(\s*\)', fragment):
            return development
        env = re.fullmatch(r'\s*(?:\w+\.)*EnvironmentName\s*(==|!=)\s*"Development"\s*', raw[a:b])
        if env:
            return development if env[1] == '==' else not development
        return None

    return evaluate(0, len(code), 0)


def _branches(code: str, raw: str) -> List[tuple]:
    """Conditional body spans and whether each branch is known to run outside development."""
    branches = []
    for m in re.finditer(r'\bif\s*\(', code):
        start = code.find('(', m.start())
        end = _end(code, start)
        if _delimiters(code).get(start) != end:
            continue
        value = _condition_value(code[start:end], raw[start:end], development=False)
        body = end
        while body < len(code) and code[body].isspace():
            body += 1
        finish = _end(code, body, '{', '}') if code[body:body+1] == '{' else _statement(code, body)
        branches.append((body, finish, value))
        other = re.match(r'\s*else\b\s*', code[finish:])
        if other:
            begin = finish + other.end()
            stop = _end(code, begin, '{', '}') if code[begin:begin+1] == '{' else _statement(code, begin)
            branches.append((begin, stop, None if value is None else not value))
    return branches


def _unconditional_in_production(pos: int, branches: Sequence[tuple]) -> bool:
    return all(value is True for a, b, value in branches if a <= pos < b)


def _finding(sf: SourceFile, rule: Rule, pos: int, **kw: Any) -> Finding:
    _views(sf)
    line = bisect.bisect_right(_LAST[2], pos)
    evidence = sanitize_text(sf.raw[line - 1] if line <= len(sf.raw) else '', 200, True)
    return make_finding(rule, sf, line, evidence=evidence, **kw)


def context(sources: Sequence[SourceFile]) -> Dict[str, Dict[str, Any]]:
    dirs = {os.path.dirname(s.rel) for s in sources if s.rel.lower().endswith('.csproj')}
    out: Dict[str, Dict[str, Any]] = {}
    groups: Dict[str, Dict[str, Any]] = {}
    for sf in sources:
        if sf.lang != 'csharp' and not sf.rel.lower().endswith('.json'):
            continue
        parent = os.path.dirname(sf.rel)
        candidates = [d for d in dirs if not d or parent == d or parent.startswith(d + '/')]
        group = max(candidates, key=len) if candidates else parent
        item = groups.setdefault(group, {'fallback': False, 'https': False, 'controllers': False, 'ai_types': set(), 'fallback_bad': False})
        out[sf.rel] = item
        code, raw = _views(sf)
        dev = '.development.' in sf.rel.lower() or sf.rel.lower().endswith('launchsettings.json')
        if not dev and sf.lang != 'csharp':
            # appsettings: an https_port setting, or an HTTPS URL among the server's own urls or Kestrel endpoints
            item['https_port'] = item.get('https_port') or bool(re.search(
                r'"(?:https_port|HttpsPort)"\s*:|"(?:urls|url)"\s*:\s*"[^"]*https://', sf.text, re.I))
        if sf.lang == 'csharp':
            branches = _branches(code, raw)
            for m in re.finditer(r'\b(?:FallbackPolicy\s*=|SetFallbackPolicy\s*\()', code):
                finish = _statement(code, m.end())
                fragment = code[m.end():finish]
                if re.search(r'\bRequireAuthenticatedUser\s*\(', fragment) and _unconditional_in_production(m.start(), branches):
                    item['fallback'] = True
                else:
                    item['fallback_bad'] = True
            item['https'] |= any(_unconditional_in_production(m.start(), branches)
                                 for m in re.finditer(r'\.UseHttpsRedirection\s*\(', code))
            # somewhere for the redirect to go: a TLS listener, an HTTPS URL given to the server, or a configured port
            item['https_port'] = item.get('https_port') or bool(
                re.search(r'\.UseHttps\s*\(|\bHttpsPort\s*=', code) or any(
                    re.search(r'https://', raw[m.end():_end(code, m.end() - 1)], re.I)
                    for m in re.finditer(r'(?:\.UseUrls|\.Run(?:Async)?|\.Urls\s*\.\s*Add)\s*\(', code)))
            item['controllers'] |= any(_unconditional_in_production(m.start(), branches)
                                       for m in re.finditer(r'\.MapControllers\s*\(\s*\)\s*\.RequireAuthorization\s*\(', code))
            for m in re.finditer(r'AddHttpClient\s*<\s*(\w+)\s*>\s*\(', code):
                end = _end(code, code.find('(', m.start()))
                if _AI.search(raw[m.start():end]):
                    item['ai_types'].add(m[1])
    # the port can also come from the environment: a Dockerfile, compose file or manifest anywhere in the repository
    env = any(re.search(r'\bASPNETCORE_HTTPS_PORTS?\b|\bASPNETCORE_URLS\b\W{1,4}(?:(?!\bASPNETCORE_URLS\b)[^\n])*https://', sf.text)
              for sf in sources if not sf.rel.lower().endswith('launchsettings.json') and '.development.' not in sf.rel.lower())
    for item in groups.values():
        item['https_port'] = item.get('https_port') or env
        item['fallback'] = item['fallback'] and not item['fallback_bad']
    return out


# Calls that change stored data. Unambiguous names count on any receiver: EF Core (SaveChanges, bulk
# ExecuteUpdate/ExecuteDelete, raw ExecuteSql), ADO.NET ExecuteNonQuery, MongoDB *One/*Many, and the async names
# 4.4.1 read. Bare Execute/Insert/Update/Delete (Dapper, repositories, NHibernate) are common on caches, queues,
# schedulers and UI state too, so they count only on a receiver named like data access.
_WRITES = re.compile(r'\.\s*(?:SaveChanges(?:Async)?|ExecuteNonQuery(?:Async)?|Execute(?:Update|Delete)(?:Async)?'
                     r'|ExecuteSql(?:Raw|Interpolated)?(?:Async)?|InsertAsync|UpdateAsync|DeleteAsync|ExecuteAsync'
                     r'|(?:Insert|Replace|Update|Delete)(?:One|Many)(?:Async)?)\s*(?:<[^<>()]{0,200}>\s*)?\(')
_DATA_WRITES = re.compile(r'\b(\w*(?:db|conn|context|repo|collection|table|session|unitofwork|uow)'
                          r'(?:(?!db|conn|context|repo|collection|table|session|unitofwork|uow)\w)*)'
                          r'\s*\.\s*(?:Execute|Insert|Update|Delete)\s*(?:<[^<>()]{0,200}>\s*)?\(', re.I)


def _writes(body: str) -> bool:
    return bool(_WRITES.search(body) or _DATA_WRITES.search(body))


def _constant_response(body: str) -> bool:
    # Strings are blank in this view. Empty/constant health/metrics objects do not expose application data.
    if _writes(body):
        return False
    if re.search(r'(?:\breturn|=>)\s*(?:Results\.)?(?:Ok|Json|File)\s*\(\s*[A-Za-z_]\w*(?!\w)\s*[,.)]', body) \
            and not re.search(r'\(\s*(?:true|false|null)\s*\)', body):
        return False
    if re.search(r'(?:\breturn|=>)\s*(?!(?:new|true|false|null|Results|Ok|Json|File)\b)[A-Za-z_]\w*\s*(?:[.;(]|$)', body):
        return False
    if re.search(r'\b\w+\s*=\s*(?!(?:true|false|null)\b)[A-Za-z_]\w*', body):
        return False
    return True


# A condition that checks who the caller is: the signed-in user, a role or claim, a signature, a key or a token.
_CALLER_CHECK = re.compile(r'\b(?:User|Identity|IsAuthenticated|IsInRole|Claims?|FindFirst\w*|AuthorizeAsync|Principal'
                           r'|\w*(?:Signature|Hmac|ApiKey|Secret|Token|Authorization)\w*|Verify\w*|Valid\w*)\b')
_REJECTION = re.compile(r'\bif\s*\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)\s*(?:\{\s*)?return\s+'
                        r'(?:Results\s*\.\s*|TypedResults\s*\.\s*)?(?:Unauthorized|Forbid|Challenge)\s*\(')


def _sensitive(verb: str, route: str, body: str) -> bool:
    # Sign-in and sign-up routes are public by design, wherever they are mounted (/api/auth/login), but not one
    # nested under an admin path or a route parameter (/api/tenants/{id}/admins/register provisions an admin).
    segments = route.lower().strip('/').split('/')
    if segments[-1] in {'login', 'register', 'signup', 'token', 'forgot-password', 'reset-password'} and \
            not any('admin' in seg or '{' in seg for seg in segments[:-1]):
        return False
    # A handler that rejects callers itself is visible authorization only when the rejection checks the caller
    # (a webhook signature, an API key, the user's role), not a record's existence.
    if any(_CALLER_CHECK.search(m[1]) for m in _REJECTION.finditer(body)):
        return False
    if _writes(body):
        return True
    return bool((_PRIVATE.search(route) or _PERSONAL.search(body)) and not _constant_response(body))


def _authorization(sf: SourceFile, rule: Rule, ctx: Dict[str, Any]) -> List[Finding]:
    code, raw = _views(sf)
    out = []
    protected, anonymous_vars = set(), set()
    branches = _branches(code, raw)
    assignments = {}
    for m in re.finditer(r'\b(\w+)\s*=(?!=|>)', code):
        assignments[m[1]] = assignments.get(m[1], 0) + 1
    for m in re.finditer(r'\b(\w+)\.(RequireAuthorization|AllowAnonymous)\s*\(', code):
        if m[2] == 'AllowAnonymous':
            anonymous_vars.add(m[1])
        elif assignments.get(m[1], 0) <= 1 and _unconditional_in_production(m.start(), branches):
            protected.add(m[1])
    for m in re.finditer(r'\b(?:var|RouteGroupBuilder)\s+(\w+)\s*=\s*(\w+)\.MapGroup\s*\(', code):
        end = _statement(code, m.end() - 1)
        if re.search(r'\.AllowAnonymous\s*\(', code[m.end():end]) or m[2] in anonymous_vars:
            anonymous_vars.add(m[1])
        if assignments.get(m[1], 0) <= 1 and _unconditional_in_production(m.start(), branches) and \
                (re.search(r'\.RequireAuthorization\s*\(', code[m.end():end]) or m[2] in protected):
            protected.add(m[1])
    protected = {v for v in protected if assignments.get(v, 0) <= 1}
    for m in re.finditer(r'\b(\w+)\.Map(Get|Post|Put|Patch|Delete|Methods)\s*\(', code):
        start = code.find('(', m.start())
        end = _end(code, start)
        if _delimiters(code).get(start) != end:
            continue
        finish = _statement(code, m.start())
        tail = code[end:finish]
        assigned = re.search(r'(?:var|RouteHandlerBuilder)\s+(\w+)\s*=\s*$', code[max(0,m.start()-150):m.start()])
        anonymous = bool(re.search(r'\.AllowAnonymous\s*\(', tail)) or m[1] in anonymous_vars or (assigned and assigned[1] in anonymous_vars)
        metadata_auth = re.search(r'\.WithMetadata\s*\(\s*new\s+(?:\w+\.)*AuthorizeAttribute\s*\(', tail)
        args = _args(code, start + 1, end - 1)
        # Attributes on the handler lambda itself: app.MapPut("/x", [Authorize] async (...) => ...)
        handler = code[args[1][0]:args[1][1]] if len(args) > 1 else ''
        lambda_attrs = re.match(r'\s*((?:\[[^\[\]]{0,300}\]\s*)+)', handler)
        lambda_attrs = lambda_attrs[1] if lambda_attrs else ''
        lambda_auth = re.search(r'(?:\[|,)\s*(?:\w+\.)*Authorize(?:Attribute)?\b', lambda_attrs)
        anonymous = anonymous or bool(re.search(r'(?:\[|,)\s*(?:\w+\.)*AllowAnonymous(?:Attribute)?\b', lambda_attrs))
        if not anonymous and (ctx.get('fallback') or m[1] in protected or (assigned and assigned[1] in protected) or metadata_auth or lambda_auth or re.search(r'\.RequireAuthorization\s*\(', tail)):
            continue
        route_match = re.search(r'"((?:[^"\\]|\\.)*)"', raw[args[0][0]:args[0][1]]) if args else None
        route = route_match[1] if route_match else ''
        body = code[args[1][0]:end] if len(args) > 1 else ''
        if _sensitive(m[2], route, body):
            out.append(_finding(sf, rule, m.start()))
    # Controller attributes apply to their own class/actions; AllowAnonymous overrides an Authorize attribute.
    attribute = lambda name, text: bool(re.search(r'(?:\[|,)\s*(?:\w+\.)*' + name + r'(?:Attribute)?\b', text))
    for cls in re.finditer(r'\bclass\s+(\w+)\s*:\s*[^{};]{0,500}\bController(?:Base)?\b[^{};]{0,500}\{', code):
        begin = code.find('{', cls.start())
        end = _end(code, begin, '{', '}')
        prefix = code[max(0, max(code.rfind('}', 0, cls.start()), code.rfind(';', 0, cls.start()))):cls.start()]
        class_auth = attribute('Authorize', prefix)
        class_anon = attribute('AllowAnonymous', prefix)
        for action in re.finditer(r'(?:\[|,)\s*(?:\w+\.)*Http(Get|Post|Put|Patch|Delete)(?:Attribute)?\b', code[begin:end]):
            pos = begin + action.start()
            boundary = max(code.rfind('}', begin, pos), code.rfind(';', begin, pos), begin)
            attrs_end = code.find('public', pos, min(end, pos + 3000))
            if attrs_end < 0:
                continue
            attrs = code[boundary:attrs_end]
            params = code.find('(', attrs_end, min(end, attrs_end + 2000))
            if params < 0:
                continue
            after_params = _end(code, params)
            tail = re.match(r'\s*(=>|\{)', code[after_params:])
            if not tail:
                continue
            method_end = (_end(code, after_params + tail.end() - 1, '{', '}') if tail[1] == '{'
                          else _statement(code, after_params))
            auth = class_auth or attribute('Authorize', attrs) or ctx.get('fallback') or ctx.get('controllers')
            anon = class_anon or attribute('AllowAnonymous', attrs)
            if auth and not anon:
                continue
            route_text = cls[1] + raw[pos:attrs_end]
            if _sensitive(action[1], route_text, code[attrs_end:method_end]):
                out.append(_finding(sf, rule, pos))
    return out


def _cors(sf: SourceFile, rule: Rule) -> List[Finding]:
    code, _ = _views(sf)
    out = []
    for m in re.finditer(r'\.\s*(AllowAnyOrigin|SetIsOriginAllowed)\s*\(', code):
        start = code.find('(', m.start())
        end = _end(code, start)
        if m[1] == 'SetIsOriginAllowed' and not re.search(r'=>\s*(?:true\b|\{\s*return\s+true\s*;)', code[start:end]):
            continue
        # Stay in this lambda/statement, not another named CORS policy nearby.
        begin = max(code.rfind('=>', 0, m.start()), code.rfind(';', 0, m.start()), code.rfind('{', 0, m.start()), 0)
        finish = end
        while True:
            nxt = re.match(r'\s*\.\s*\w+\s*\(', code[finish:])
            if not nxt:
                break
            finish = _end(code, finish + nxt.end() - 1)
        if re.search(r'\.AllowCredentials\s*\(', code[begin:finish]):
            out.append(_finding(sf, rule, m.start()))
    return out


def _development(sf: SourceFile, rule: Rule) -> List[Finding]:
    code, raw = _views(sf)
    guarded = [(a,b) for a,b,value in _branches(code, raw) if value is False]
    return [_finding(sf, rule, m.start()) for m in re.finditer(r'\.UseDeveloperExceptionPage\s*\(|\bDetailedErrors\s*=\s*true\b', code)
            if not any(a <= m.start() < b for a,b in guarded)]


_NO_HTTPS_PORT = ("An HTTP listener accepts nonlocal traffic. UseHttpsRedirection is called, but nothing in the project "
                  "gives it an HTTPS port (no HTTPS URL or endpoint, https_port setting or ASPNETCORE_HTTPS_PORTS), so it "
                  "cannot redirect and requests are served in cleartext; confirm TLS termination.")


def _http(sf: SourceFile, rule: Rule, ctx: Dict[str, Any]) -> List[Finding]:
    # redirection is a control only with somewhere to redirect to; without an HTTPS port the middleware logs a warning
    # and passes the request through
    if (ctx.get('https') and ctx.get('https_port')) or sf.rel.lower().endswith('launchsettings.json') or \
            '.development.' in sf.rel.lower():
        return []
    message = _NO_HTTPS_PORT if ctx.get('https') else None
    code, raw = _views(sf)
    if sf.lang == 'csharp':
        out = []
        # the web applications this file builds (or the conventional app): Run(url) on anything else (a test
        # harness, a job runner) opens no listener
        apps = set(re.findall(r'\b(\w+)\s*=\s*(?:\w+\s*\.\s*Build\s*\(\s*\)|WebApplication\s*\.\s*Create\s*\()', code))
        # app.Run/RunAsync/Urls.Add take a URL like UseUrls; Listen(IPAddress.Any...) is ListenAnyIP spelled out.
        for m in re.finditer(r'\.ListenAnyIP\s*\(|\.Listen\s*\(\s*(?:System\s*\.\s*Net\s*\.\s*)?IPAddress\s*\.\s*(?:Any|IPv6Any)\b|'
                             r'\.UseUrls\s*\(|\b(\w+)\s*\.\s*Run(?:Async)?\s*\(|\.Urls\s*\.\s*Add\s*\(', code):
            if m[1] and m[1] not in apps and m[1] != 'app':
                continue
            end = _end(code, code.find('(', m.start()))
            text = raw[m.start():end]
            if m[0].startswith(('.ListenAnyIP', '.Listen')):
                bad = not re.search(r'\.UseHttps\s*\(', code[m.start():end])
            else:
                bad = bool(re.search(r'http://(?:0\.0\.0\.0|\*|\+|\[::\])(?=[:/"\s])', text, re.I))
            if bad:
                out.append(_finding(sf, rule, m.start(), message=message))
        return out
    if sf.lang == 'json' and os.path.basename(sf.rel).lower().startswith('appsettings'):
        try:
            config = jh_agent.loads_jsonc(sf.text)      # .NET reads it with comments and with a comma behind the last entry
        except (ValueError, RecursionError) as exc:
            jh_checks._parse_failed(sf, exc)
            return []
        lines, found = jh_agent.json_lines(sf.text), set()
        pending = [(config, ())]
        while pending:
            item, keys = pending.pop()
            if isinstance(item, dict):
                pending.extend((v, keys + (k,)) for k, v in item.items())
            elif isinstance(item, str) and _ANY_ADDRESS.search(item):
                path = ':'.join(keys).lower().split(':')            # "Kestrel:Endpoints:Http:Url" is the same setting
                if path == ['urls'] or path[:2] == ['kestrel', 'endpoints'] and path[-1] == 'url':
                    found.add(lines.get(keys) or 1)
        return [make_finding(rule, sf, line, evidence=sanitize_text(sf.raw[line - 1], 200, True), message=message)
                for line in sorted(found)]
    return []


def _sql(sf: SourceFile, rule: Rule) -> List[Finding]:
    code, raw = _views(sf)
    out, seen = [], set()
    assigned: Dict[str, List[int]] = {}         # where each name is given a value
    pattern = r'\b(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?|SqlQueryRaw|Query(?:Single|First|Multiple)?(?:OrDefault)?(?:Async)?|Execute(?:Scalar)?(?:Async)?|SqlCommand)\s*(?:<[^<>\n]{1,150}>\s*)?\(|\bCommandText\s*='
    for m in re.finditer(pattern, code):
        if m[0].rstrip().endswith('='):
            a, b = m.end(), _statement(code, m.end())
        else:
            start = code.find('(', m.start())
            end = _end(code, start)
            parts = _args(code, start + 1, end - 1)
            a,b = parts[0]
        first = raw[a:b].strip()
        pos = a
        if re.fullmatch(r'\w+', first):
            if first not in assigned:
                assigned[first] = [a.end() for a in re.finditer(r'\b' + first + r'\s*=\s*', code)]
            last = bisect.bisect_right(assigned[first], m.start()) - 1
            if last < 0:
                continue
            pos = assigned[first][last]
            first = raw[pos:_statement(code, pos)].strip()
        # The generic SQL rule already handles concatenation. This adds C# interpolation at string sinks only;
        # FromSql/FromSqlInterpolated are deliberately absent because EF parameterizes those arguments.
        if re.search(r'(?:\$@?|@\$)"', first) and re.search(r'\b(?:SELECT|INSERT|UPDATE|DELETE|EXEC)\b', first, re.I) and \
                pos not in seen and _HOLE.search(first, 0, first.rfind('}') + 1) and not _fixed_interpolation(sf, code, pos, first):
            out.append(_finding(sf, rule, pos))
            seen.add(pos)
    return out


def _fixed_interpolation(sf: SourceFile, code: str, pos: int, text: str) -> bool:
    """Every value interpolated into the SQL is fixed text, read as JH104 reads a name (jh_rules._fixed_operand): a
    literal, or a name whose every assignment above, in this method, is fixed. A format after the value ({x:N0}) is
    left out; anything else (a call, a member, a parameter) is not fixed."""
    import jh_rules                         # late: jh_rules imports this module
    holes = islice(re.finditer(r'(?<!\{)\{(?!\{)([^{}\n]{1,200})\}', text), jh_rules.SQL_RESOLVE_NAMES + 1)
    values = [m[1].split(':', 1)[0].split(',', 1)[0].strip() for m in holes]
    line = code.count('\n', 0, pos) + 1
    return bool(values) and len(values) <= jh_rules.SQL_RESOLVE_NAMES and \
        all(jh_rules._fixed_operand(sf, line, v) for v in values)


def _types(sf: SourceFile, rule: Rule) -> List[Finding]:
    code, _ = _views(sf)
    uses: List[List[int]] = []                  # the places inside a deserialization call; a call inside another adds nothing
    for use in re.finditer(r'\b(?:\w+\.)?Deserialize(?:Object)?(?:<[^<>]{1,100}>)?\s*\(', code):
        end = _end(code, code.find('(', use.start()))
        if uses and use.start() < uses[-1][1]:
            uses[-1][1] = max(uses[-1][1], end)
        else:
            uses.append([use.start(), end])
    names = {name for a, b in uses for name in re.findall(r'\w+', code[a:b])}
    starts = [a for a, _ in uses]
    out = []
    begin = finish = -1
    variable: Optional[str] = None
    bound = False
    for m in re.finditer(r'\bTypeNameHandling\s*\.\s*(?:All|Auto|Objects|Arrays)\b|\bnew\s+SimpleTypeResolver\s*\(', code):
        # Tie the setting to a deserialization call, rather than an unrelated serializer in this file.
        if not begin <= m.start() < finish or code.rfind(';', begin, m.start()) >= 0:     # (else the same statement as before)
            begin = code.rfind(';', 0, m.start()) + 1
            finish = _statement(code, begin)
            fragment = code[begin:finish]
            # correctness of an explicit binder needs review beyond this lead
            bound = re.search(r'\b(?:SerializationBinder|Binder)\s*=\s*new\b', fragment) is not None
            assigned = re.search(r'\b(\w+)\s*=\s*new\s+(?:\w+\.)*(?:JsonSerializerSettings|JavaScriptSerializer)\b', fragment)
            direct = re.search(r'\b(\w+)\.TypeNameHandling\s*=', fragment)
            variable = direct[1] if direct else assigned[1] if assigned else None
        if bound:
            continue
        i = bisect.bisect_right(starts, m.start()) - 1
        if i >= 0 and m.start() < uses[i][1] or variable in names:
            out.append(_finding(sf, rule, m.start()))
    return out


_KEYWORDS = {'true', 'false', 'null', 'default', 'this', 'base', 'await', 'new', 'var', 'out', 'ref', 'in', 'is', 'as'}
_CONDITIONAL = re.compile(r'\b(?:if|else|while|for|foreach|do|switch|case|catch|finally)\b')
_CLEARED = re.compile(r'(?:null!?|""|string\.Empty|String\.Empty|default(?:\s*\([^()]*\))?)\s*;?')


def _enclosing(code: str, pos: int) -> int:
    """Where the innermost { block holding pos opens, or -1."""
    depth = 0
    for i in range(pos - 1, max(-1, pos - 20000), -1):
        c = code[i]
        if c == '}':
            depth += 1
        elif c == '{':
            if not depth:
                return i
            depth -= 1
    return -1


def _local_personal(code: str, raw: str, name: str, call: int, unredacted: Any, depth: int = 0) -> bool:
    """Whether the local `name` can hold personal data where it is passed at `call`: the latest declaration of it whose
    block holds the call (so a same-named local in another handler is not it), its initializer, then each assignment
    up to the call. payload.Email = req.Email taints Email and payload.Email = null (or "", or a redactor) clears it;
    payload = new ... starts again; payload.Messages.Add(...) and payload.A.B = ... can only add. An assignment under
    a condition or loop can add personal data but never clear it: the small tracker cannot prove every path clears.
    Another local the value reads (prompt = sb.ToString()) is followed the same way, two levels deep. Anything it
    cannot read (a helper's result, a value from elsewhere) is not reported."""
    def taint(a: int, b: int) -> bool:
        if unredacted(code[a:b]):
            return True
        if re.search(r'(?:\$@?|@\$)"', raw[a:b]) and \
                any(unredacted(e) for e in _holes(raw[a:b])):
            return True
        return follow(a, b)

    def follow(a: int, b: int) -> bool:
        return depth < 2 and any(
            other != name and other not in _KEYWORDS and _local_personal(code, raw, other, a, unredacted, depth + 1)
            for other in dict.fromkeys(re.findall(r'(?<![.\w])([A-Za-z_]\w*)(?=\s*(?:\.\s*ToString\s*\(\s*\)\s*)?(?:[,;)}\]+]|$))',
                                                  code[a:b])))

    def built(a: int, b: int) -> Dict[str, bool]:
        """The fields an expression gives the local: an object or collection initializer member by member, constructor
        arguments together, a string expression whole; anything else nothing."""
        lead = re.match(r'\s*new\b\s*(?:[\w.]+\s*(?:<[^<>;]*>)?\s*(?:\[\s*\])?)?\s*', code[a:b])
        if not lead:
            # a string expression whole; any other value only through a local it reads (prompt = sb.ToString())
            return {'*': taint(a, b) if re.match(r'\s*(?:\$@?|@\$?)?"', raw[a:b]) else follow(a, b)}
        fields: Dict[str, bool] = {}
        p = a + lead.end()
        if code[p:p + 1] == '(':
            q = _end(code, p)
            fields['()'] = taint(p, q)
            p = q
            while p < b and code[p].isspace():
                p += 1
        if code[p:p + 1] == '{':
            q = _end(code, p, '{', '}')
            for i, (x, y) in enumerate(_args(code, p + 1, q - 1)):
                item = code[x:y]
                member = re.match(r'\s*(\w+)\s*=(?![=>])', item) or re.search(r'(?<![\w(])\w+\.(\w+)\s*$', item)
                fields[member[1] if member else '#%d' % i] = taint(x, y)
        return fields

    region = code[max(0, call - 8000):call]
    base = max(0, call - 8000)
    decl, block = None, -1
    for d in re.finditer(r'(?<![.\w])(?:var|[A-Za-z_][\w.]*(?:\s*<[^<>;()=]*>)?\??)\s+' + re.escape(name) +
                         r'\s*=(?![=>])', region):
        if d[0].split()[0] in ('return', 'await', 'else', 'case', 'new', 'throw', 'yield'):
            continue
        b = _enclosing(code, base + d.start())
        if b < 0 or _end(code, b, '{', '}') > call:
            decl, block = d, b
    if not decl:
        return False
    rhs = base + decl.end()
    stop = _statement(code, rhs)
    state = built(rhs, stop)
    ref = r'(?<![.\w])' + re.escape(name)
    for a in re.finditer(ref + r'\s*(?:(\.\s*\w+\s*)((?:\.\s*\w+\s*)*)=(?![=>])|=(?![=>])|'
                         r'(?:\.\s*\w+\s*)*\.\s*(?:Add|AddRange|Insert|Append|AppendLine)\s*\()', code[stop:call]):
        at = stop + a.start()
        edge = max(code.rfind(';', 0, at), code.rfind('{', 0, at), code.rfind('}', 0, at))
        conditional = _enclosing(code, at) != block or bool(_CONDITIONAL.search(code, edge + 1, at))
        value = stop + a.end()
        finish = _end(code, value - 1) if a[0].endswith('(') else _statement(code, value)
        if a[0].endswith('('):                                   # payload.Messages.Add(...)
            state['+%d' % at] = taint(value, finish)
        elif a[1] and not a[2]:                                  # payload.Email = ...
            member = a[1].strip(' .\t\n')
            cleared = bool(_CLEARED.fullmatch(raw[value:finish].strip())) or not taint(value, finish)
            state[member] = (state.get(member, False) or not cleared) if conditional else not cleared
        elif a[1]:                                               # payload.User.Email = ...: part of a field
            member = a[1].strip(' .\t\n')
            state[member] = state.get(member, False) or taint(value, finish)
        else:                                                    # payload = new ...
            fresh = built(value, finish)
            if conditional:
                for key, hit in fresh.items():
                    state[key] = state.get(key, False) or hit
            else:
                state = fresh
    return any(state.values())


def _ai(sf: SourceFile, rule: Rule, ctx: Dict[str, Any]) -> List[Finding]:
    code, raw = _views(sf)
    receivers = set()
    for typ in ctx.get('ai_types', set()):
        receivers.update(re.findall(r'\b' + re.escape(typ) + r'\s+(\w+)\b', code))
    # an AI SDK's client injected or held by type: OpenAI, Azure OpenAI, Anthropic, Microsoft.Extensions.AI
    receivers.update(re.findall(r'\b(?:I?ChatClient|OpenAIClient|AzureOpenAIClient|AnthropicClient|'
                                r'ChatCompletionsClient)(?:<[^<>]*>)?\??\s+(\w+)\s*[,)=;]', code))
    out = []
    for m in re.finditer(r'\b(\w+)\.(\w+)\s*\(', code):
        start = code.find('(', m.start())
        end = _end(code, start)
        args = raw[start:end]
        known = m[1] in receivers or m[2] in {'CompleteChatAsync', 'GetChatCompletionsAsync', 'GetResponseAsync'} or \
                (m[2] in {'PostAsJsonAsync','PostAsync','SendAsync'} and _AI.search(args))
        if not known:
            continue
        # UserEmail, CustomerPhone and HomePhoneNumber are the same fields under a prefix or suffix
        field = (r'\b\w+\.\w*(?:Email|FullName|Phone|SSN|SocialSecurityNumber|DateOfBirth|NationalId|'
                 r'NationalInsuranceNumber|PassportNumber)(?:Address|Number)?\b|'
                 r'\b\w+\.(?:Home|Postal|Street|Mailing|Billing|Shipping)?Address\b')
        def unredacted(fragment: str) -> bool:
            spans = []
            for red in re.finditer(r'\b(?:Redact|Anonymi[sz]e|Saniti[sz]e(?:Pii|PersonalData)|RemovePii)\w*\s*\(', fragment, re.I):
                spans.append((red.start(), _end(fragment, fragment.find('(',red.start()))))
            return any(not any(a <= p.start() < b for a,b in spans) for p in re.finditer(field,fragment,re.I))
        personal = unredacted(code[start:end])
        # A local built before the call and passed by name: its fields as they stand at the call (_local_personal)
        if not personal:
            for name in dict.fromkeys(re.findall(r'(?<![.\w])([A-Za-z_]\w*)(?![\w(]|\s*[.(=])', code[start + 1:end - 1])):
                if name not in _KEYWORDS and _local_personal(code, raw, name, m.start(), unredacted):
                    personal = True
                    break
        # Interpolated strings are blank in the code view. Only expressions inside their braces count.
        if not personal and re.search(r'(?:\$@?|@\$)"', args):
            personal = any(unredacted(expr) for expr in _holes(args))
        if personal:
            out.append(_finding(sf, rule, m.start()))
    return out


def _xml(sf: SourceFile, rule: Rule) -> List[Finding]:
    """JH142 and JH143 in a project file, read as MSBuild reads it: the names of elements and attributes in any case, and a
    document type declaration left out."""
    elements, error = xml_elements(sf.text)
    if error:
        jh_checks._parse_failed(sf, error)
    found = set()
    for i, element in enumerate(elements):
        if rule.id == 'JH143':
            command = '\n'.join(element.attrs.get('command', ())) if element.name == 'exec' else ''
            if re.search(r'\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile)\b', command, re.I) and \
                    re.search(r'https?://', command, re.I):
                found.add(i)
        elif element.name in _PACKAGES and '*' in ''.join(element.attrs.get('version', ())):
            found.add(i)
        elif element.name == 'version' and '*' in element.text and element.inside >= 0 and \
                elements[element.inside].name in _PACKAGES:
            found.add(element.inside)
    out, line, last = [], 1, 0
    for i in sorted(found):
        line += sf.text.count('\n', last, elements[i].at)
        last = elements[i].at
        out.append(make_finding(rule, sf, line, evidence=sanitize_text(sf.raw[line - 1], 200, True)))
    return out


def findings(sf: SourceFile, rule: Rule, contexts: Dict[str, Dict[str, Any]]) -> List[Finding]:
    ctx = contexts.get(sf.rel, {})
    if rule.id in ('JH142','JH143'):
        return _xml(sf,rule)
    if sf.lang != 'csharp' and rule.id != 'JH138':
        return []
    return {'JH135': lambda: _authorization(sf,rule,ctx), 'JH136': lambda: _cors(sf,rule),
            'JH137': lambda: _development(sf,rule), 'JH138': lambda: _http(sf,rule,ctx),
            'JH139': lambda: _sql(sf,rule), 'JH140': lambda: _types(sf,rule),
            'JH141': lambda: _ai(sf,rule,ctx)}[rule.id]()
