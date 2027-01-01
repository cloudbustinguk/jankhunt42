#!/usr/bin/env python3
"""Rule catalog and scanning engine for jankhunt42."""
from __future__ import annotations

import ast
import contextlib
import functools
import itertools
import math
from bisect import bisect_left, bisect_right
import re
import sys
import warnings
from dataclasses import dataclass, field, replace
import html
import urllib.parse
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Optional, Sequence, Set, Tuple

import jh_core
from jh_core import (
    _ANY_LINE_COMMENTS, _BLOCK_COMMENTS, _WS_LINE_COMMENTS,
    Finding,
    Rule,
    SourceFile,
    SEV_RANK,
    cut,
    _regex_literal_end,
    is_test_path,
    make_finding,
    path_matches,
    redact_secrets,
    sev_at_least,
)
import jh_checks
import jh_needs
import jh_query
from jh_allcode import unread_code, with_all_code
from jh_layout import Plain, Quoted, plain
from jh_looks import commands_in, finds, inside_a_blob, is_inert
from jh_looks import AGENT_WORD, behind_sign, FEEDS_A_SHELL, IS_SET_RE, LETS_AN_AGENT, OPTION_RE, PRINTS_RE, RUN_BY as _RUN_BY, SHELL as _SHELL, TAKES_PATTERN_RE, \
    option_role, telling
from jh_checks import CHECKS, nonsecurity_hashes


def R(rid: str, title: str, sev: str, cat: str, msg: str, fix: str, **kw) -> Rule:
    return Rule(id=rid, title=title, severity=sev, category=cat, message=msg, fix=fix, **kw)


PY = ("python",)
JS = ("js", "ts", "vue", "svelte")
JVM = ("java", "kotlin", "scala", "groovy")
CLIKE = ("c", "cpp", "java", "csharp", "go", "rust", "swift", "kotlin", "scala", "dart", "php", "groovy", "solidity")
SCRIPT = ("python", "ruby", "shell", "perl", "lua", "powershell")
DOCKER = ("dockerfile",)
K8S = ("kubernetes",)
COMPOSE = ("compose",)
GH = ("github_actions",)
GL = ("gitlab_ci",)
CI = ("ci",)
TEST = ("test",)


# JH104: a query call built by concatenation; not `"query("` inside a string
# (GraphQL builders) or a name like appendRawQuery(. _dynamic_sql() asks this
# pattern for SQL or a database nearby, so a regex's exec() does not count.
_SQL_WORDS = r"\b(?:select\b[^\n]{0,200}\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b"
# where reading on for a hole can stop, because the words that begin here read on themselves: not at the select of insert into t
# select '${a}' from u, whose hole stands between its own words
_SQL_WORDS_NO_HOLE = r"\b(?:select\b(?:(?![$#]\{)[^\n]){0,200}\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b"
_SQL_CALL_PATTERN = (r"(?i)(?<![\"'\w])(?:execute|executemany|query|exec|raw)\s*\((?:\s*(?:f['\"]|\$\{)|"
                     r"(?:\s*\n)?(?:(?!(?<![\"'\w])(?:execute|executemany|query|exec|raw)\s*\()"    # (each call reads up to the next)
                     r"(?:[^)\n\"'+,]|\"[^\"\n]*\"|'[^'\n]*'))*\+)")                      # in the first argument

# JH101: a quoted literal that looks like a credential: no spaces, a letter and a digit, no test or placeholder word
_DENY_WORDS = (r"(?i:test|(?<![0-9a-f])e2e(?![0-9a-f])|mock|stub|fake|dummy|demo|never|secret|passw|example|"
               r"sample|changeme|redact))")
_CRED_DENY = r"(?![^\s\"']*" + _DENY_WORDS
_CRED_SHAPE = r"(?=[^\s\"']*\d)(?=[^\s\"']*[A-Za-z])" + _CRED_DENY
_CRED_VALUE = r"([\"'])" + _CRED_SHAPE + r"[^\s\"']{8,}\1"
# the same shape for a database URL's password, its letter and digit looked for at most 256 characters ahead: that
# pattern starts again at every scheme:// on a line, and looking to the end of the line from each one made a line of
# them with no digit slow (redis://:abcdef@...). The words are looked for in the password only: a host or a database
# with "test" or "example" in its name says nothing about the password in front of it
_DSN_DENY = r"(?![^@/\s\"']{0,256}" + _DENY_WORDS
_DSN_SHAPE = r"(?=[^\s\"']{0,256}\d)(?=[^\s\"']{0,256}[A-Za-z])" + _DSN_DENY
_GO_DSN_DENY = r"(?![^@\s\"'`]*" + _DENY_WORDS
_GO_DSN_SHAPE = r"(?=[^\s\"']{0,1000}\d)(?=[^\s\"']{0,1000}[A-Za-z])" + _GO_DSN_DENY
# a bearer token: test doubles send short readable ones (session-1, tok_not_real_x), real ones are long and random
_TOKEN_SHAPE = r"(?=(?:[^\s\"'\d]*\d){2})(?=[^\s\"']*[A-Za-z])" + _CRED_DENY


def _generic_value(pattern: str) -> bool:
    """Does this pattern of JH101 report an assigned or passed value, rather than a provider-shaped token or a key?"""
    return any(mark in pattern for mark in ("[:=]", _CRED_DENY, _DSN_DENY, _GO_DSN_DENY))


# a name that ends in a credential word, camelCase or PascalCase; the suffix is case-sensitive, so bypass, tokenCount
# and PasswordResetPath are not names of secrets. A bare ...Key is a cache, partition or storage key; a key named
# for what it unlocks or signs (AdminKey, masterKey, JwtSigningKey, webhookHmacKey, LicenseKey) is a secret.
_CAMEL_SECRET_NAME = (r"\b_*(?:[A-Za-z][A-Za-z0-9]*?[a-z0-9])?(?:Password|Passwd|Pwd|Pass|Secret|Token|ApiKey|AccessKey|"
                      r"SecretKey|(?:[Aa]dmin|[Mm]aster|[Pp]rivate|[Ss]igning|[Ee]ncryption|[Hh]mac|HMAC|[Ww]ebhook|"
                      r"[Ss]ubscription|[Ll]icen[cs]e|[Jj]wt|JWT)Key)")

# a shell by its name or its path, and what can stand in front of it: sudo -E, sudo -u app, env A=b, A=b, exec, nohup

RULES: List[Rule] = [
    # ------------------------------------------------------------------ security
    R("JH101", "Hardcoded secret", "critical", "security",
      "A credential-like literal is embedded in source. Anyone with repository access has the secret.",
      "Rotate the credential now, purge it from history, and load it from a secret manager or environment at runtime.",
      confidence="high", tags=("secret",), target="raw",
      patterns=(
          r"AKIA[0-9A-Z]{16}",
          r"ASIA[0-9A-Z]{16}",
          r"gh[pousr]_[A-Za-z0-9]{36,}",
          r"github_pat_[A-Za-z0-9_]{22,}",
          r"xox[baprs]-[A-Za-z0-9-]{10,}",
          r"AIza[0-9A-Za-z_\-]{35}",
          r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_\-]{20,}",          # not "Risk-Management-..."
          r"[sr]k_live_[0-9a-zA-Z]{20,}",
          r"\bnpm_[A-Za-z0-9]{36}\b",
          r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}",
          r"\bglpat-[A-Za-z0-9_\-]{20,}",
          r"\bhf_[A-Za-z0-9]{34,}\b",
          r"\bgsk_[A-Za-z0-9]{50,}\b",
          r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
          r"\bdop_v1_[a-f0-9]{64}\b",
          r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
          # service tokens with a fixed shape, from each vendor's documentation or gitleaks' default rules: Sentry
          # personal and organization tokens, CircleCI personal and project tokens, Doppler tokens, Shippo live
          # keys, Brevo API keys and Postman API keys. Mailchimp's <32 hex>-us<n> has no prefix of its own and is
          # masked in evidence (jh_core) but not reported.
          r"\bsntryu_[a-f0-9]{64}\b",
          r"\bsntrys_eyJ[A-Za-z0-9+/=]{20,}_[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/])",
          r"\bCCIP(?:AT|RJ)_[1-9A-HJ-NP-Za-km-z]{16,24}_[0-9a-f]{40}\b",
          r"\bdp\.(?:pt|ct|sa|scim|audit)\.[A-Za-z0-9]{40,44}\b",
          r"\bdp\.st\.(?:[a-z0-9_-]{2,35}\.)?[A-Za-z0-9]{40,44}\b",
          r"\bshippo_live_[a-fA-F0-9]{40}\b",
          r"\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b",
          r"\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}\b",
          # a Telegram bot token as Telegram issues them today: the bot id, a colon, AA and 33 more characters (also
          # after /bot in an API URL). Reported anywhere, with no Telegram name needed nearby; narrower than gitleaks'
          # shape (5-16 digits, A and 34 characters, next to the word telegram), which jh_core masks but this does not
          # report: without the AA or that context, the wider shape also matches 35-character runs that are not tokens.
          r"(?:(?<=/bot)|(?<![\w:/.-]))\d{6,12}:AA[A-Za-z0-9_-]{33}(?![\w-])",
          r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
          r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----",
          # a database connection string (appsettings.json, web.config, a DSN in code) with its password inline
          r"(?i)\b(?:server|host|data\s+source)\s*=(?:(?!\b(?:server|host|data\s+source)\s*=)[^\"'\n])*?"
          r"\b(?:password|pwd)\s*[:=]\s*['\"]?[^;\"'\s${%<]{6,}",
          # a JWT whose payload grants a privileged role (a Supabase service-role key)
          r"\beyJ(?:[A-Za-z0-9_-]{10,2000}|(?:(?!\beyJ)[A-Za-z0-9_-]){10,})\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
          # not an upper-case prefix ending in a colon ({token: "NAMESPACE:"}, Azure DevOps security tokens): no secret
          r"(?i)\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|token|passwd|password|access[_-]?key)\b\s*[:=]\s*(['\"])"
          r"(?!(?-i:[A-Z][A-Z0-9_]*):\1)(?:(?!\1)[^\n]){8,}\1",
          # a quoted key ("db_password": "...") or a prefixed name (DB_PASSWORD = "..."): the value must look
          # like a credential (no spaces, a letter and a digit), so UI text ("password": "Mot de passe") is not
          # (a name has at most 16 parts before that word, jh_core.MAX_NAME_PARTS: with no limit a long line of
          # parts joined by '-' or '_' is read again from every part, and a scan of it takes minutes)
          r"(?i)(?:\b(?:[a-z0-9]+[_-]){1,16}(?:api[_-]?key|apikey|secret(?:[_-]?key)?|token|passwd|password|access[_-]?key)\b[\"']?|"
          r"[\"'](?:api[_-]?key|apikey|secret(?:[_-]?key)?|token|passwd|password|access[_-]?key)[\"'])\s*[:=]\s*"
          r"([\"'])(?=[^\s\"']*\d)(?=[^\s\"']*[A-Za-z])"
          r"(?![^\s\"']*(?:test|(?<![0-9a-f])e2e(?![0-9a-f])|mock|stub|fake|dummy|demo|never|secret|passw|example|"
          r"sample|changeme|redact))"
          r"[^\s\"']{8,}\1",
          # a camelCase or PascalCase name ending in a credential word (dbPassword, SmtpPwd, ClientSecret, apiToken),
          # optionally typed (apiToken: string) or a C# property (AdminPassword { get; } =), assigned a credential-like
          # literal; the suffix is case-sensitive, so bypass, tokenCount and PasswordResetPath are not names of secrets
          _CAMEL_SECRET_NAME +
          r"(?:\s*\{\s*get;[^}\n]*\})?\s*(?::\s*[A-Za-z_][\w<>?\[\]]*\s*)?:?[:=]\s*" + _CRED_VALUE,
          # the same keys in snake or kebab case (ADMIN_KEY, jwt_signing_key, "webhook-hmac-key")
          r"(?i)\b(?:[a-z0-9]+[_-]){0,16}(?:admin|master|private|signing|encryption|hmac|webhook|subscription|licen[cs]e|jwt)"
          r"[_-]?key\b[\"']?\s*[:=]\s*" + _CRED_VALUE,
          # a credential object constructed with a literal password (C# NetworkCredential, Java PasswordAuthentication)
          r"\b(?:NetworkCredential|PasswordAuthentication)\s*\(\s*[\"'][^\"'\n]*[\"']\s*,\s*" + _CRED_VALUE,
          # a literal token sent as a request header: AuthenticationHeaderValue("Bearer", "..."), or a header named for
          # a secret, token or API key set to a literal (.Add("X-Webhook-Secret", "..."), setRequestProperty, set)
          r"\bAuthenticationHeaderValue\s*\(\s*[\"'](?:Bearer|Basic)[\"']\s*,\s*" + _CRED_VALUE,
          r"(?i)\.(?:Add|TryAddWithoutValidation|set|setHeader|setRequestProperty|header|append)\s*\(\s*"
          r"[\"'][\w-]*(?:secret|token|api-?key)[\w-]*[\"']\s*,\s*" + _CRED_VALUE,
          # a literal Authorization header: {Authorization: "Bearer ..."}, headers["Authorization"] = "Bearer ...",
          # .Add("Authorization", "Basic ..."), and the header written out in one string ("Authorization: Bearer ...")
          r"(?i)\bAuthorization[\"']?\s*(?:\]\s*)?[:=,]\s*([\"'])(?:(?:Bearer|Token)\s+" + _TOKEN_SHAPE +
          r"[\w.~+/=-]{12,}|Basic\s+" + _CRED_DENY + r"[A-Za-z0-9+/]{12,}={0,2})\1",
          r"(?i)\bAuthorization:\s*(?:(?:Bearer|Token)\s+" + _TOKEN_SHAPE + r"[\w.~+/=-]{12,}|Basic\s+" + _CRED_DENY +
          r"[A-Za-z0-9+/]{12,}={0,2})(?![^\s\"'\\])",
          # Power Fx (canvas apps) and similar: a secret-named variable set to a literal (Set(gblApiKey, "..."),
          # Set(gblAuthToken, "Bearer ...")), a password compared with a literal (txtPassword.Text = "..."), a
          # secret-named key passed beside its value (MyFlow.Run("clientSecret", "...")), and "Bearer " & "..."
          r"(?i)\bSet\s*\(\s*\w*(?:api_?key|secret|token|passw(?:or)?d|pwd|access_?key)\w*\s*,\s*" + _CRED_VALUE,
          r"(?i)\bSet\s*\(\s*\w*(?:api_?key|secret|token|passw(?:or)?d|pwd|access_?key)\w*\s*,\s*([\"'])(?:Bearer|Basic)\s+" +
          _TOKEN_SHAPE + r"[\w.~+/=-]{12,}\1",
          r"\b\w*(?:Password|Passwd|Pwd|PASSWORD)(?:(?!Password|Passwd|Pwd|PASSWORD)\w)*"
          r"(?:\.(?:Text|Value)\s*(?:<>|!=|==|=)|\s*(?:<>|!=|==))\s*" + _CRED_VALUE,
          r"(?i)[\"'](?:client_?secret|api_?key|access_?token|passw(?:or)?d|secret)[\"']\s*,\s*" + _CRED_VALUE,
          r"(?i)[\"']Bearer ?[\"']\s*(?:&|\+|,)\s*([\"'])" + _TOKEN_SHAPE + r"[\w.~+/=-]{12,}\1",
          # a credential in a URL's query string: an Azure SAS signature, a key, a token or a password
          # (not a bare key=: PostgREST filters read ?key=eq.value; not a Firebase Storage download token: public)
          r"(?i)(?<!alt=media)[?&](?:sig|signature|api_?key|apikey|access_?token|token|secret|password)=" +
          r"(?!(?:eq|neq|gt|gte|lt|lte|like|ilike|in|is|not)\.|[$<{%@])" + _CRED_SHAPE.replace(
              "[^\\s\\\"']", "[^\\s&#\\\"']") + r"[^\s&#\"'<>]{12,}",
          # an Azure Storage account key or a Service Bus / Event Hubs shared access key in a connection string; the
          # storage emulator's published development key is not a secret
          r"\b(?:AccountKey|SharedAccessKey)\s*=\s*(?!Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/"
          r"KBHBeksoGMGw==)[A-Za-z0-9+/]{30,}={0,2}",
          # a password inside a DSN: Go's user:pass@tcp(host:3306)/db, or a database URL scheme://user:pass@host
          r"[\"'`][\w.%+-]{1,64}:" + _GO_DSN_SHAPE + r"[^\s\"'`]{6,}?@(?:tcp|unix)\(",
          # (the user name may be empty: redis://:pass@host)
          r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver)://"
          r"(?:[^:@/\s\"']+:(?=[^@/\s\"']{6,}@)" + _DSN_SHAPE + r"|:(?=[^@/\s\"']{6,}@)" + _DSN_SHAPE + r")"
          r"[^@/\s\"']{6,}@",
      ),
      ignore=r"(?i)(example|placeholder|changeme|change_me|your[_-]|(?-i:xxx+|XXX+)|dummy|fake|sample|redacted|synthetic|<[^<>]+>|\$\{|%\(|process\.env|os\.environ|getenv|env\[|secret_key_base|notasecret)"),
    R("JH102", "Dynamic code execution", "major", "security",
      "eval/exec-style APIs turn data into code and are a classic remote-code-execution sink.",
      "Replace with a parser, dispatch table, or serialization format; never evaluate untrusted input.",
      confidence="medium", langs=JS + PY + ("php", "ruby", "lua"),
      check="dynamic_exec",
      patterns=(r"(?:(?<![\w.$])|(?<=\bwindow\.)|(?<=\bglobalThis\.)|(?<=\bglobal\.)|(?<=\bself\.))eval\s*\(",
                r"(?<![\w.])exec\s*\(", r"\bnew\s+Function\s*\(", r"\bset(?:Timeout|Interval)\s*\(\s*['\"]")),
    R("JH103", "Shell command construction", "major", "security",
      "A shell is invoked with a string, so metacharacters in any interpolated value become commands.",
      "Use an argument array with shell disabled, then validate/allowlist values.",
      confidence="medium", langs=SCRIPT + CLIKE + JS,          # JS/TS: child_process exec/execSync (missing until 2.8.1)
      patterns=(
          r"\bshell\s*=\s*True\b",
          r"\bos\.(?:system|popen)\s*\(",
          r"\bchild_process\.(?:exec|execSync)\s*\(",
          r"\bexecSync\s*\(",
          r"Runtime\.getRuntime\(\)\.exec\s*\(",
          r"\bIO\.popen\s*\(",
          r"\bProcessBuilder\s*\(",
          r"\bcommands\.getoutput\s*\(",
          r"\b(?:(?:std|tokio)::process::)?Command::new\s*\((?#L:rust)",             # Rust: reported only when it starts a shell
          r"\bProcess\.Start\s{0,4}\(|\bnew\s{1,4}ProcessStartInfo\b(?#L:csharp)",         # C#: reported only when it starts a shell
          # (?#shell-string): decided by _shell_string_verdict, from the call's arguments: a command string with a
          # value in it is major, a fixed one minor, an argument list (no shell) not reported
          # PHP: the functions that hand their text to a shell, and the backtick operator
          r"(?#shell-string)(?<![\w>:$\\])(?<!function )(?:shell_exec|system|passthru|exec|popen|proc_open)\s{0,4}\((?#L:php)",
          r"(?#shell-string)`[^`\n]{1,400}`(?#L:php)",
          # Ruby: system, exec and spawn given one string, Open3's helpers, backticks and %x()
          r"(?#shell-string)(?<![\w.:$@])(?:system|exec|spawn)\b(?!\s{0,4}[=?!:])(?#L:ruby)",
          r"(?#shell-string)\bOpen3\s{0,4}\.\s{0,4}(?:capture2e?|capture3|popen2e?|popen3|pipeline_r|pipeline_w|"
          r"pipeline_rw|pipeline)\b(?#L:ruby)",
          r"(?#shell-string)(?<![\w$:])`(?#L:ruby)",
          r"(?#shell-string)(?<![\w$])%x[(\[{<|!](?#L:ruby)",
          # Go: exec.Command starting a shell with -c
          r"(?#shell-string)\bexec\s{0,4}\.\s{0,4}Command(?:Context)?\s{0,4}\((?#L:go)",
          # C and C++: system() and popen(), an exec of a shell with -c, Qt's QProcess and Boost.Process
          r"(?#shell-string)(?<![\w.>:])(?<!define )(?<!define\t)(?:std\s{0,4}::\s{0,4})?(?:system|popen|_popen|_wpopen|"
          r"_wsystem)\s{0,4}\("
          r"(?#L:c,cpp)",
          r"(?#shell-string)(?<![\w.>:])execlp?\s{0,4}\((?#L:c,cpp)",
          r"(?#shell-string)\.\s{0,4}start(?:Detached)?\s{0,4}\(\s{0,4}\"(?#L:cpp)",
          r"(?#shell-string)\b(?:bp|boost\s{0,4}::\s{0,4}process)\s{0,4}::\s{0,4}(?:child|system|spawn)\b(?#L:cpp)",
          # JS and TS: spawn and execFile starting a shell with -c, or given shell: true; shelljs's exec
          r"(?#shell-string)(?<![\w$])(?:[\w$]{1,40}\s{0,4}\.\s{0,4})?(?:spawn|spawnSync|execFile|execFileSync)"
          r"\s{0,4}\((?#L:js,ts,vue,svelte)",
          r"(?#shell-string)\bshell\s{0,4}\.\s{0,4}exec\s{0,4}\((?#L:js,ts,vue,svelte)",
          # Dart's Process.run and start, Swift's Process (launchPath or executableURL, then arguments), CliWrap
          r"(?#shell-string)\bProcess\s{0,4}\.\s{0,4}(?:run|runSync|start)\s{0,4}\((?#L:dart)",
          r"(?#shell-string)\b[A-Za-z_]\w{0,40}\s{0,4}\.\s{0,4}arguments\s{0,4}=\s{0,4}\[(?#L:swift)",
          r"(?#shell-string)\bProcess\s{0,4}\.\s{0,4}(?:launchedProcess|run)\s{0,4}\((?#L:swift)",
          r"(?#shell-string)\bCli\s{0,4}\.\s{0,4}Wrap\s{0,4}\((?#L:csharp)",
      )),
    R("JH104", "Dynamic SQL", "major", "security",
      "SQL built by concatenation or interpolation lets attacker-controlled values change the query structure.",
      "Use parameterized queries / prepared statements; never interpolate values into SQL.",
      confidence="medium", target="nocomment", langs=PY + JS + JVM + CLIKE + ("ruby", "php", "go", "csharp"),
      ignore=r'^\s*r["\']|re\.compile\(|\bRegex\(',
      patterns=(
          # `%` as the Python formatting *operator* after a closing quote, not a
          # `%s` placeholder inside a parameterized query (2.1.0 FP fix).
          # concatenation means a quote next to `+` (`" + x`, `x + "`), not
          # arithmetic inside the SQL text (`value + 1`)
          # (inside the SQL literal itself, not in a later argument:
          # exec("UPDATE t SET url = ?", base + "/x") is parameterized)
          # (the literal's own quote ends it; `'` inside a "..." literal is SQL text)
          r"(?i)([\"'`])(?:(?!\1)[^\n]){0,200}?\b(?:select\b(?:(?!\1)[^\n]){0,200}\bfrom|insert\s+into|"
          r"update\s+\w+\s+set|delete\s+from)\b(?:(?!\1)[^\n]){0,400}?"
          r"(?:#\{|\$\{|\1\s*(?:\+|\.format\s*\(|%\s*[\w(\[{]))",
          # ${...} or #{...} after SQL text, also on a later line of a
          # template literal or heredoc whose opening quote is lines above
          r"(?i)" + _SQL_WORDS + r"(?:(?!" + _SQL_WORDS_NO_HOLE + r")[^\n])*(?:\$\{|#\{)",
          # an f-string that interpolates into SQL-shaped text (its own quote ends it, not one escaped with a
          # backslash; '{name}' inside an f"..." or \'{name}\' inside an f'...' is quoted SQL text, the commonest
          # injection shape)
          r"(?i)\bf([\"'])(?=(?:\\.|(?!\1)[^\n\\])*\{)(?:\\.|(?!\1)[^\n\\])*?\b(?:select\b"
          r"(?:\\.|(?!\1)[^\n\\]){0,200}\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b",
          # (Rust SQL built with format! was withdrawn before release: most sampled findings were wrong)
          _SQL_CALL_PATTERN,
          # SQL built in the ways the readings above do not see (_sql_built): a format call, a string that
          # interpolates or runs over several lines, a value joined after the text, a fragment given to a query builder
          r"(?#sql-built)(?#format)\bfmt\s{0,4}\.\s{0,4}Sprintf\s{0,4}\((?#L:go)",
          r"(?#sql-built)(?#format)\bString\s{0,4}\.\s{0,4}format\s{0,4}\((?#L:java,kotlin)",
          r"(?#sql-built)(?#format)(?<![\w>:$\\])v?sprintf\s{0,4}\((?#L:php)",
          r"(?#sql-built)(?#format)\b(?:std\s{0,4}::\s{0,4})?(?:_?snprintf|swprintf|sprintf|asprintf|sqlite3_v?mprintf|"
          r"sqlite3_snprintf|g_strdup_printf|StringC[bc]PrintfA?)\s{0,4}\((?#L:c,cpp)",
          r"(?#sql-built)(?#format)\b(?:fmt|std)\s{0,4}::\s{0,4}format\s{0,4}\((?#L:cpp)",
          r"(?#sql-built)(?:\"\"\"|'''|[\"'`])\s{0,4}(?i:select|insert|update|delete|with)\b"
          r"(?#L:python,js,ts,vue,svelte,java,kotlin,c,cpp,csharp,go,swift,dart,php,ruby)",
          r"(?#sql-built)(?#opens)(?:\"\"\"|'''|`)\s{0,4}$(?#L:python,js,ts,vue,svelte,java,kotlin,csharp,go,swift,dart)",
          r"(?#sql-built)(?#heredoc)<<[~-]?['\"]?[A-Za-z_]\w{0,40}['\"]?(?#L:ruby)",
          r"(?#sql-built)(?#heredoc)<<<\s{0,4}['\"]?[A-Za-z_]\w{0,40}['\"]?\s{0,4}$(?#L:php)",
          r"(?#sql-built)(?#fragment)(?#any)(?<![\w:])(?:where|having|joins|find_by_sql|count_by_sql|exists\?|update_all|"
          r"delete_all)\s{0,4}\(?\s{0,4}[\"'](?#L:ruby)",
          r"(?#sql-built)(?#fragment)(?#any)(?:\.|\bArel\s{0,4}\.\s{0,4})(?:order|reorder|group|pluck|sql)\s{0,4}"
          r"\(\s{0,4}[\"'](?#L:ruby)",
          r"(?#sql-built)(?#fragment)(?#any)\.\s{0,4}(?:whereRaw|orWhereRaw|andWhereRaw|havingRaw|orHavingRaw|orderByRaw|"
          r"groupByRaw|joinRaw|selectRaw)\s{0,4}\(\s{0,4}[`'\"](?#L:js,ts,vue,svelte)",
          r"(?#sql-built)(?#fragment)\.\s{0,4}(?:where|andWhere|orWhere|having|andHaving|orHaving)\s{0,4}\(\s{0,4}`"
          r"(?#L:js,ts,vue,svelte)",
          r"(?#sql-built)(?#fragment)(?#any)\b[Ss]equelize\s{0,4}\.\s{0,4}literal\s{0,4}\(\s{0,4}[`'\"](?#L:js,ts)",
          r"(?#sql-built)(?#fragment)(?#any)(?:->|::)\s{0,4}(?:whereRaw|orWhereRaw|havingRaw|orHavingRaw|orderByRaw|"
          r"groupByRaw|selectRaw|raw)\s{0,4}\(\s{0,4}[\"'](?#L:php)",
          # a builder that already holds SQL text given a value: sql += ..., $sql .= ..., sql.append(...), strcat(sql, ...)
          r"(?#sql-built)(?#builder)\b([A-Za-z_]\w{0,40})\s{0,4}\+=\s{0,4}"
          r"(?#L:python,js,ts,vue,svelte,java,kotlin,csharp,go,swift,dart,cpp,ruby)",
          r"(?#sql-built)(?#builder)\$([A-Za-z_]\w{0,40})\s{0,4}\.=\s{0,4}(?#L:php)",
          r"(?#sql-built)(?#builder)\b([a-z_]\w{0,40})\s{0,4}<<\s{0,4}(?=[\"'])(?#L:ruby)",
          r"(?#sql-built)(?#builder)\b([A-Za-z_]\w{0,40})\s{0,4}\.\s{0,4}(?:[Aa]ppend|write|WriteString)\s{0,4}\("
          r"(?#L:java,kotlin,csharp,go,python)",
          r"(?#sql-built)(?#builder)\b(?:strn?cat|strlcat)\s{0,4}\(\s{0,4}([A-Za-z_]\w{0,40})\s{0,4},(?#L:c,cpp)",
          r"(?#sql-built)(?#fragment)(?#format)(?:\.\s{0,4}|^\s{0,40})(?:Where|Or|Not|Having|Joins|Raw|Order|Group|Select)"
          r"\s{0,4}\("
          r"\s{0,4}fmt\s{0,4}\.\s{0,4}Sprintf\s{0,4}\((?#L:go)",
      )),
    R("JH105", "TLS verification disabled", "major", "security",
      "Certificate validation is turned off, so any network attacker can impersonate the peer.",
      "Enable verification and fix the trust chain (CA bundle, hostname, proxy) instead.",
      confidence="high", target="code", langs=PY + JS + JVM + CLIKE + ("ruby", "php", "go"),
      check="tls_verify_disabled",
      patterns=(
          r"\bverify\s*=\s*False\b",
          r"\brejectUnauthorized\s*:\s*false\b",
          r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['\"]?0",
          r"\binsecure\s*[:=]\s*true\b",
          r"\bssl\._create_unverified_context\b",
          r"\bInsecureSkipVerify\s*[:=]\s*true\b",
          r"\bcurl\b(?:(?!\bcurl\b)[^\n])*(?:\s-k\b|\s--insecure\b)",
          r"\bverify_mode\s*=\s*(?:ssl\.)?CERT_NONE\b",
          r"\bcheck_hostname\s*=\s*False\b",
          r"\bcert_reqs\s*=\s*ssl\.CERT_NONE\b",       # the code view blanks strings: "CERT_NONE" is not seen
          r"\bServerCertificate(?:Custom)?ValidationCallback\s*\+?=(?:\s*\n)?[^;\n]*=>\s*true\b",
          r"\bServerCertificate(?:Custom)?ValidationCallback\s{0,4}\+?=\s{0,4}(?:[^;\n{]{0,200}=>|delegate\s{0,4}(?:\([^()\n]{0,200}\))?)"
          r"\s{0,4}\{\s{0,4}return\s{1,4}true\s{0,4};\s{0,4}\}",
          r"\bDangerousAcceptAnyServerCertificateValidator\b",
          # Rust: reqwest and native-tls builders, openssl, and a rustls verifier of the program's own (minor)
          r"\bdanger_accept_invalid_(?:certs|hostnames)\s{0,4}\(\s{0,4}true\s{0,4}\)(?#L:rust)",
          r"\bset_verify\s{0,4}\(\s{0,4}(?:openssl::ssl::)?SslVerifyMode::NONE\s{0,4}\)(?#L:rust)",
          r"\.dangerous\s{0,4}\(\s{0,4}\)\s{0,4}\.\s{0,4}(?:set_certificate_verifier|with_custom_certificate_verifier)\s{0,4}\((?#L:rust)",
          # curl in C, C++ and PHP, and pycurl: the peer's certificate or its host name not checked
          r"\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\s{0,4}(?:,|=>)\s{0,4}(?:0L?|false|FALSE)\b(?#L:c,cpp,php)",
          r"\bpycurl\s{0,4}\.\s{0,4}SSL_VERIFY(?:PEER|HOST)\s{0,4},\s{0,4}(?:0|False)\b(?#L:python)",
          # OpenSSL, Boost.Asio, Qt and cpr; a server's context is left out in tls_verify_disabled
          r"\bSSL_(?:CTX_)?set_verify\s{0,4}\([^,()\n]{1,80},\s{0,4}SSL_VERIFY_NONE\b(?#L:c,cpp)",
          r"\bset_verify_mode\s{0,4}\(\s{0,4}(?:boost::asio::)?(?:ssl::)?(?:context::)?verify_none\b(?#L:cpp)",
          r"\bsetPeerVerifyMode\s{0,4}\(\s{0,4}QSslSocket::VerifyNone\b(?#L:cpp)",
          r"\bignoreSslErrors\s{0,4}\(\s{0,4}\)(?#L:cpp)",
          r"\bcpr::VerifySsl\s{0,4}[({]\s{0,4}false\b(?#L:cpp)",
          # Ruby: OpenSSL's VERIFY_NONE, and the switches of Faraday, RestClient, Excon and HTTParty
          r"\bOpenSSL::SSL::VERIFY_NONE\b(?#L:ruby)",
          r"\bssl\s{0,4}(?::|=>)\s{0,4}\{[^}\n]{0,200}\bverify\s{0,4}(?::|=>)\s{0,4}false\b(?#L:ruby)",
          r"\b(?:verify_ssl|ssl_verify_peer)\s{0,4}(?::|=>)\s{0,4}false\b(?#L:ruby)",
          r"\bverify\s{0,4}:\s{0,4}false\b(?#L:ruby)",              # reported only as an HTTP call's option
          # PHP: Laravel's HTTP client; 'verify' => false and the like are read with their strings in jh_checks
          r"\bHttp::withoutVerifying\s{0,4}\((?#L:php)",
          # Java and Kotlin: a trust manager or host name verifier that accepts anything
          r"\b(?:TrustAllStrategy|NoopHostnameVerifier|InsecureTrustManagerFactory|AllowAllHostnameVerifier|"
          r"ALLOW_ALL_HOSTNAME_VERIFIER)\b(?#L:java,kotlin,scala,groovy)",
          r"\b(?:setHostnameVerifier|setDefaultHostnameVerifier|hostnameVerifier)\s{0,4}\(\s{0,4}\(?[\w\s,]{0,60}\)?"
          r"\s{0,4}->\s{0,4}true\b(?#L:java,groovy)",
          r"\b(?:setHostnameVerifier|setDefaultHostnameVerifier|hostnameVerifier|HostnameVerifier)\s{0,4}(?:\(\s{0,4})?"
          r"\{\s{0,4}[\w\s,]{0,60}->\s{0,4}true\s{0,4}\}(?#L:kotlin)",
          r"\bboolean\s{1,4}verify\s{0,4}\(\s{0,4}String\s{1,4}\w+\s{0,4},\s{0,4}SSLSession\s{1,4}\w+\s{0,4}\)\s{0,4}\{"
          r"\s{0,4}return\s{1,4}true\b(?#L:java,groovy)",
          r"\bcheckServerTrusted\s{0,4}\((?#L:java,kotlin,scala,groovy)",     # reported only where its body is empty
          r"\bproceed\s{0,4}\(\s{0,4}\)(?#L:java,kotlin)",                   # reported only in onReceivedSslError
          # Dart: a callback that accepts a certificate the platform's checks refused
          r"\b(?:badCertificateCallback\s{0,4}=|onBadCertificate\s{0,4}:)(?#L:dart)",
          # Swift: Alamofire's and AsyncHTTPClient's switches, and a delegate that trusts what the server presents
          r"\bDisabledTrustEvaluator\s{0,4}\((?#L:swift)",
          r"\bcertificateVerification\s{0,4}=\s{0,4}\.(?:none|noHostnameVerification)\b(?#L:swift)",
          r"\bcompletionHandler\s{0,4}\(\s{0,4}\.useCredential\s{0,4},\s{0,4}URLCredential\s{0,4}\(\s{0,4}trust:(?#L:swift)",
          # Node: a host name check that accepts any name
          r"\bcheckServerIdentity\s{0,4}:\s{0,4}\(\s{0,4}[\w\s,]{0,40}\)\s{0,4}=>\s{0,4}(?:undefined|null|\{\s{0,4}\})"
          r"(?#L:js,ts)",
      )),
    R("JH106", "Unsafe deserialization", "critical", "security",
      "Native deserializers can execute code or construct arbitrary objects when fed hostile data.",
      "Use a data-only format (JSON) with schema validation; never unpickle/unmarshal untrusted bytes.",
      confidence="high", langs=PY + JS + JVM + ("csharp", "ruby", "php"), check="unsafe_deserialization"),
    R("JH107", "Weak cryptography", "major", "security",
      "MD5/SHA-1/DES/RC4/ECB are broken or unsuitable for security-sensitive use.",
      "Use SHA-256+ for digests, bcrypt/argon2/scrypt for passwords, AES-GCM for encryption.",
      # read with string contents kept (createHash("md5") names the algorithm in a string), and reported only where
      # the call itself is code, not text inside a string
      confidence="high", target="nocomment", langs=PY + JS + JVM + CLIKE + ("ruby", "php", "go"),
      patterns=(
          r"hashlib\.(?:md5|sha1)\s*\(",
          # the same digests named to hashlib.new, as a literal (any case; hashlib accepts "MD5")
          r"hashlib\.new\s*\(\s*(?:name\s*=\s*)?['\"](?:[mM][dD]5|[sS][hH][aA]1)['\"]",
          r"MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)",
          r"createHash\s*\(\s*['\"](?i:md5|sha-?1)['\"]",
          r"\b(?:DES|RC4|ECB)\b(?:(?!\b(?:DES|RC4|ECB)\b)[^\n])*(?:Cipher|encrypt|decrypt|mode)",
          r"crypto\.createCipher\s*\(",
          r"\bcreateCipheriv\s{0,4}\(\s{0,4}['\"](?:des(?:-[\w-]{1,20})?|rc4[\w-]{0,10}|[\w-]{1,30}-ecb)['\"](?#L:js,ts,vue,svelte)",
          # Rust: the md5, md-5, sha1 and sha-1 crates, openssl and ring's legacy SHA-1; DES, RC4 and ECB ciphers
          r"\bmd5::compute\s{0,4}\((?#L:rust)",
          r"\b(?:Md5|Sha1)::(?:new|digest|new_with_prefix)\s{0,4}\((?#L:rust)",
          r"\b(?:sha1_smol::)?Sha1::from\s{0,4}\((?#L:rust)",
          r"\bMessageDigest::(?:md5|sha1)\s{0,4}\(\s{0,4}\)(?#L:rust)",
          r"\bSHA1_FOR_LEGACY_USE_ONLY\b(?#L:rust)",
          r"\bCipher::(?:des_\w{1,20}|\w{1,20}_ecb|rc4)\s{0,4}\(\s{0,4}\)(?#L:rust)",
          r"\b(?:ecb::)?(?:Encryptor|Decryptor)\s{0,4}<\s{0,4}(?:des::)?(?:Des|TdesEde3|Aes\d{3})\b|\bEcb\s{0,4}<(?#L:rust)",
          r"\b(?:des::Des|rc4::Rc4)\b(?#L:rust)",
          # C#: MD5 and SHA-1, a hash name for signatures and key derivation, DES and ECB
          r"\b(?:MD5|SHA1)\.(?:Create|HashData|HashDataAsync)\s{0,4}\((?#L:csharp)",
          r"\bnew\s{1,4}(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)\s{0,4}\((?#L:csharp)",
          r"\bHashAlgorithmName\.(?:MD5|SHA1)\b(?#L:csharp)",
          r"\bDES\.Create\s{0,4}\(|\bnew\s{1,4}DESCryptoServiceProvider\b|\bCipherMode\.ECB\b(?#L:csharp)",
          # PHP: md5(), sha1() and hash('md5'); openssl_encrypt with DES, RC4 or an ECB mode
          r"(?<![\w>:$\\])(?:md5|sha1)\s{0,4}\((?#L:php)",
          r"(?<![\w>:$\\])hash\s{0,4}\(\s{0,4}['\"](?:md5|sha1)['\"](?#L:php)",
          r"\bopenssl_(?:en|de)crypt\s{0,4}\([^,()\n]{1,120},\s{0,4}['\"](?i:des[\w-]{0,20}|rc4[\w-]{0,10}|[\w-]{1,30}-ecb)['\"]"
          r"(?#L:php)",
          # Ruby: Digest and OpenSSL::Digest's MD5 and SHA-1; OpenSSL::Cipher with DES, RC4 or ECB
          r"\b(?:OpenSSL\s{0,4}::\s{0,4})?Digest\s{0,4}::\s{0,4}(?:MD5|SHA1)\b(?#L:ruby)",
          r"\bOpenSSL\s{0,4}::\s{0,4}Digest\s{0,4}\.\s{0,4}(?:new|digest|hexdigest)\s{0,4}\(\s{0,4}['\"](?i:md5|sha1)['\"]"
          r"(?#L:ruby)",
          r"\bOpenSSL\s{0,4}::\s{0,4}Cipher\s{0,4}\.\s{0,4}new\s{0,4}\(\s{0,4}['\"](?i:des[\w-]{0,20}|rc4[\w-]{0,10}|"
          r"[\w-]{1,30}-ecb)['\"](?#L:ruby)",
          # Go: crypto/md5 and crypto/sha1; crypto/des and crypto/rc4
          r"\b(?:md5|sha1)\s{0,4}\.\s{0,4}(?:Sum|New)\s{0,4}\((?#L:go)",
          r"\bdes\s{0,4}\.\s{0,4}New(?:TripleDES)?Cipher\s{0,4}\(|\brc4\s{0,4}\.\s{0,4}NewCipher\s{0,4}\((?#L:go)",
          # C and C++: OpenSSL's MD5 and SHA-1 calls and EVP digests, Qt's; DES, RC4 and ECB ciphers. Not a macro of
          # that name being defined, nor one given only a digest written out in hex (an emulator's ROM table records
          # each image's expected SHA-1 that way): neither hashes anything
          r"(?<![\w.>:])(?<!define )(?<!define\t)(?:MD5|SHA1)(?:_Init|_Update|_Final)?\s{0,4}\("
          r"(?!\s{0,4}(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40})\s{0,4}\))|\bEVP_(?:md5|sha1)\s{0,4}\(\s{0,4}\)|"
          r"\bQCryptographicHash\s{0,4}::\s{0,4}(?:Md5|Sha1)\b(?#L:c,cpp)",
          r"\bEVP_(?:des_\w{1,20}|\w{1,20}_ecb|rc4)\s{0,4}\(\s{0,4}\)|\bDES_(?:ecb|ncbc|ede3_cbc)_encrypt\s{0,4}\(|"
          r"\bECB_Mode\s{0,4}<(?#L:c,cpp)",
          # Java and Kotlin: commons-codec's and Spring's DigestUtils, Guava's Hashing; a DES, RC4 or ECB Cipher, and
          # AES with no mode, which is ECB
          r"\bDigestUtils\s{0,4}\.\s{0,4}(?:md5|sha1|sha)(?:Hex|DigestAsHex|Digest)?\s{0,4}\(|"
          r"\bHashing\s{0,4}\.\s{0,4}(?:md5|sha1)\s{0,4}\(\s{0,4}\)(?#L:java,kotlin,scala,groovy)",
          r"\bCipher\s{0,4}\.\s{0,4}getInstance\s{0,4}\(\s{0,4}['\"](?:(?:DES|DESede|TripleDES|RC4|ARCFOUR)['\"/]|AES['\"]|"
          r"[\w-]{1,20}/ECB/)(?#L:java,kotlin,scala,groovy)",
          # JavaScript and TypeScript: CryptoJS's MD5 and SHA-1, DES, TripleDES, RC4 and ECB
          r"\bCryptoJS\s{0,4}\.\s{0,4}(?:MD5|SHA1)\s{0,4}\(|\bCryptoJS\s{0,4}\.\s{0,4}mode\s{0,4}\.\s{0,4}ECB\b|"
          r"\bCryptoJS\s{0,4}\.\s{0,4}(?:DES|TripleDES|RC4)\s{0,4}\.\s{0,4}(?:en|de)crypt\s{0,4}\((?#L:js,ts,vue,svelte)",
          # Python: an ECB mode in PyCryptodome or cryptography, PyCryptodome's DES, 3DES and RC4, and cryptography's
          r"\b(?:AES|DES3?|Blowfish|CAST|ARC2)\s{0,4}\.\s{0,4}MODE_ECB\b|\bmodes\s{0,4}\.\s{0,4}ECB\s{0,4}\(|"
          r"\b(?:DES3?|ARC4)\s{0,4}\.\s{0,4}new\s{0,4}\(|\balgorithms\s{0,4}\.\s{0,4}(?:TripleDES|ARC4|Blowfish)\s{0,4}\("
          r"(?#L:python)",
          # Swift: CryptoKit's Insecure digests, CommonCrypto's MD5 and SHA-1, DES, 3DES, RC4 and ECB
          r"\bInsecure\s{0,4}\.\s{0,4}(?:MD5|SHA1)\b|\bCC_(?:MD5|SHA1)\s{0,4}\((?#L:swift)",
          r"\bkCCAlgorithm(?:DES|3DES|RC4)\b|\bkCCOptionECBMode\b(?#L:swift)",
          # Dart: package:crypto's md5 and sha1; an ECB mode in encrypt or PointyCastle
          r"(?<![\w.$])(?:md5|sha1)\s{0,4}\.\s{0,4}convert\s{0,4}\((?#L:dart)",
          r"\bAESMode\s{0,4}\.\s{0,4}ecb\b|\bECBBlockCipher\s{0,4}\(|\bDESedeEngine\s{0,4}\((?#L:dart)",
      )),
    R("JH108", "Debug mode enabled", "major", "security",
      "Debug mode often exposes stack traces, interactive consoles, and code execution.",
      "Force debug off outside local development and gate it behind an explicit environment check.",
      # Python only: JavaScript and TypeScript have no one debug-mode switch, and these are Python's spellings
      confidence="high", langs=PY,
      patterns=(r"\bDEBUG\s*=\s*True\b", r"\bdebug\s*=\s*True\b", r"\bapp\.run\((?:(?!\bapp\.run\()[^)])*debug\s*=\s*True")),
    R("JH109", "Permissive CORS", "major", "security",
      "A wildcard origin (especially with credentials) lets arbitrary sites call this API as the user.",
      "Allowlist exact origins and do not combine wildcard origins with credentials.",
      confidence="medium", target="nocomment", langs=PY + JS + JVM + CLIKE + ("ruby", "php", "go"),
      patterns=(
          r"(?i)Access-Control-Allow-Origin['\"]?\s*(?:=>|[:=])\s*['\"]\*",
          r"(?i)Access-Control-Allow-Origin['\"]\s*,\s*(?:value\s{0,4}:\s{0,4})?['\"]\*['\"]",        # setHeader("...", "*")
          r"(?#one_string)(?i)Access-Control-Allow-Origin\s{0,4}:\s{0,4}\*\s{0,4}['\"]",          # header('Access-Control-Allow-Origin: *')
          # headers["Access-Control-Allow-Origin"] = "*" (Go: = []string{"*"}); == compares, it does not set
          r"(?i)Access-Control-Allow-Origin['\"]\s{0,4}\]\s{0,4}=(?!=)\s{0,4}(?:\[\]string\s{0,4}\{\s{0,4})?['\"]\*['\"]",
          # the header by its constant: Ktor, Vapor, Hummingbird
          r"(?:\bHttpHeaders\.AccessControlAllowOrigin|\.accessControlAllowOrigin)\s{0,4}(?:\]\s{0,4}=|,\s{0,4}(?:value\s{0,4}:"
          r"\s{0,4})?)\s{0,4}\"\*\"",
          r"(?i)origin\s*:\s*['\"]\*['\"]",
          r"(?i)allow_origins\s*=\s*\[\s*['\"]\*['\"]",
          r"(?i)CORS_ORIGIN_ALLOW_ALL\s*=\s*True",
          r"\bCORS_ALLOW_ALL_ORIGINS\s{0,4}=\s{0,4}True\b(?#L:python)",
          r"['\"]\*['\"]\s{0,4}:\s{0,4}aiohttp_cors\.ResourceOptions\s{0,4}\((?#L:python)",
          # JavaScript/TypeScript: the cors, @koa/cors and hono packages and NestJS allow every origin by default
          r"(?#cors_import)\bcors\s{0,4}\(\s{0,4}\)(?#L:js,ts)",
          r"\.enableCors\s{0,4}\(\s{0,4}\)(?#L:js,ts)",
          r"(?#cors_mirror)(?#mentions_cors)\borigin\s{0,4}:\s{0,4}true\b(?#L:js,ts)",
          r"(?#cors_mirror)\borigin\s{0,4}:\s{0,4}(?:async\s{1,4})?(?:function\s{0,4})?\(\s{0,4}\w{1,40}\s{0,4},\s{0,4}(\w{1,40})"
          r"\s{0,4}(?::\s{0,4}\w{1,40}\s{0,4})?\)\s{0,4}(?:=>)?\s{0,4}\{?\s{0,4}(?:return\s{1,4})?\1\s{0,4}\(\s{0,4}null\s{0,4},\s{0,4}"
          r"true\s{0,4}\)(?#L:js,ts)",
          r"(?#cors_mirror)\borigin\s{0,4}:\s{0,4}(?:async\s{1,4})?\(?\s{0,4}(\w{1,40})\s{0,4}\)?\s{0,4}=>\s{0,4}\1\.(?:get\s{0,4}\("
          r"\s{0,4}['\"][Oo]rigin['\"]\s{0,4}\)|request\.header\.origin\b|headers\.origin\b)(?#L:js,ts)",
          # Java and Kotlin: Spring's annotation and builders, Ktor's plugin
          r"(?#cross_origin)@CrossOrigin\s{0,4}\(\s{0,4}(?:(?:origins|value|originPatterns)\s{0,4}=\s{0,4})?[\[{]?\s{0,4}\"\*\"(?#L:java,kotlin)",
          r"\.allowedOrigin(?:Pattern)?s\s{0,4}\(\s{0,4}\"\*\"(?#L:java,kotlin)",
          r"\b(?:set)?[aA]llowedOrigin(?:Pattern)?s\s{0,4}(?:=|\()\s{0,4}(?:(?:java\.util\.)?(?:List\.of|Arrays\.asList|"
          r"Collections\.singletonList|Set\.of)|listOf|mutableListOf|setOf|arrayOf)\s{0,4}\(\s{0,4}\"\*\"\s{0,4}\)(?#L:java,kotlin)",
          r"\baddAllowedOrigin(?:Pattern)?\s{0,4}\(\s{0,4}\"\*\"\s{0,4}\)(?#L:java,kotlin)",
          r"\banyHost\s{0,4}\(\s{0,4}\)(?#L:kotlin)",
          # Go: gin-contrib/cors, rs/cors, go-chi/cors, Echo
          r"\bAllowAllOrigins\s{0,4}(?::|=)\s{0,4}true\b(?#L:go)",
          r"\bAllow(?:ed)?Origins\s{0,4}(?::|=)\s{0,4}\[\]string\s{0,4}\{\s{0,4}\"(?:https?://)?\*\"(?#L:go)",
          r"\bcors\.(?:AllowAll|Default)\s{0,4}\(\s{0,4}\)(?#L:go)",
          r"\bmiddleware\.CORS\s{0,4}\(\s{0,4}\)(?#L:go)",
          r"\bAllowOriginFunc\s{0,4}:\s{0,4}func\s{0,4}\(\s{0,4}\w{1,40}\s{1,4}string\s{0,4}\)\s{0,4}bool\s{0,4}\{\s{0,4}return"
          r"\s{1,4}true\s{0,4}\}(?#L:go)",
          # PHP: Laravel's config/cors.php; Ruby: rack-cors
          r"['\"]allowed_origins['\"]\s{0,4}=>\s{0,4}\[\s{0,4}['\"]\*['\"](?#L:php)",
          r"^\s{0,80}origins\s{0,4}\(?\s{0,4}(?:['\"]\*['\"]|/\.[*+]/)(?#L:ruby)",
          # Swift: Vapor's CORSMiddleware; Dart: shelf_cors_headers, whose defaults send any origin back
          r"(?#cors_mirror)\ballowedOrigin\s{0,4}:\s{0,4}\.originBased\b(?#L:swift)",
          r"\ballowedOrigin\s{0,4}:\s{0,4}\.all\b(?#L:swift)",
          r"(?#cors_mirror)(?#shelf_cors)\bcorsHeaders\s{0,4}\(\s{0,4}\)(?#L:dart)",
          # Python: Flask-CORS, by origins="*", a resources map with "origins": "*", or CORS(app) alone (every origin)
          r"\bCORS\s{0,4}\(\s{0,4}\w{1,40}\s{0,4},[^)\n]{0,300}\borigins\s{0,4}=\s{0,4}['\"]\*['\"](?#L:python)",
          r"\bCORS\s{0,4}\([^)\n]{0,300}['\"]origins['\"]\s{0,4}:\s{0,4}['\"]\*['\"](?#L:python)",
          r"(?#flask_cors)\bCORS\s{0,4}\(\s{0,4}\w{1,40}\s{0,4}\)(?#L:python)",
          # Rust: tower-http (axum) and actix-cors
          r"\bCorsLayer::(?:very_)?permissive\s{0,4}\(\s{0,4}\)(?#L:rust)",
          r"\.allow_origin\s{0,4}\(\s{0,4}(?:(?:tower_http::)?cors::)?(?:Any|AllowOrigin::any\s{0,4}\(\s{0,4}\))\s{0,4}\)(?#L:rust)",
          r"\bCors::permissive\s{0,4}\(\s{0,4}\)(?#L:rust)",
          r"\.(?:allow_any_origin|send_wildcard)\s{0,4}\(\s{0,4}\)(?#L:rust)",
          r"(?#cors_mirror)\bAllowOrigin::mirror_request\s{0,4}\(\s{0,4}\)(?#L:rust)",
          r"\bAllowedOrigins::all\s{0,4}\(\s{0,4}\)(?#L:rust)",
          # C#: ASP.NET Core's policy builder
          r"\.AllowAnyOrigin\s{0,4}\(\s{0,4}\)(?#L:csharp)",
          r"\.SetIsOriginAllowed\s{0,4}\(\s{0,4}\(?\s{0,4}\w{0,40}\s{0,4}\)?\s{0,4}=>\s{0,4}true\s{0,4}\)(?#L:csharp)",
          r"\.WithOrigins\s{0,4}\(\s{0,4}\"\*\"\s{0,4}\)(?#L:csharp)",
          r"(?#enable_cors)\bEnableCors(?:Attribute)?\s{0,4}\(\s{0,4}(?:origins\s{0,4}:\s{0,4})?\"\*\"(?#L:csharp)",
          # any language: the request's own Origin sent back as the allowed origin, unless the code between the read
          # and the header checks it against a list (_cors_reflects)
          r"(?#cors_reflect)(?i:access-control-allow-origin['\"]?|accesscontrolalloworigin|access_control_allow_origin)"
          r"\s{0,4}(?:\]\s{0,4}=(?!=)|=>|:\s{0,4}['\"]\s{0,4}\.|[:=,])\s{0,4}(?:value\s{0,4}:\s{0,4})?(?P<value>[^\s'\"`*][^\n]{0,160})",
      )),
    R("JH110", "World-writable permissions", "major", "security",
      "chmod 777 makes files or executables writable by every local user.",
      "Grant the minimum required mode (for example 750/640) and use a dedicated group.",
      confidence="high", langs=SCRIPT + CLIKE + ("yaml",),
      patterns=(r"\bchmod\s+(?:0?777|a\+rwx)\b", r"\bos\.chmod\s*\([^,]+,\s*0o?777\b",
                # Rust: a mode set on a file's permissions (no umask applies) with the write bit for others
                r"\b(?:from_mode|set_mode)\s{0,4}\(\s{0,4}0o[0-7]{0,3}[2367]\s{0,4}\)(?#L:rust)",
                # C#: a Unix file mode that lets others write
                r"\b(?:SetUnixFileMode|UnixCreateMode)\b[^;\n]{0,300}\bUnixFileMode\.OtherWrite\b(?#L:csharp)")),
    R("JH111", "Remote script piped to shell", "critical", "security",
      "curl/wget piped to a shell executes whatever the remote server returns, with no integrity check.",
      "Download, verify a checksum/signature, inspect, then execute; pin the version and URL.",
      confidence="high", target="nocomment", langs=SCRIPT + ("yaml", "docker", "json", "make"),
      patterns=FEEDS_A_SHELL + (
          # PowerShell: a download handed to Invoke-Expression, piped or as its argument, or made a script block
          r"(?#powershell)(?i)\b(?:irm|iwr|curl|wget|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]*\|\s*"
          r"(?:iex|Invoke-Expression)\b",
          r"(?#powershell)(?i)\b(?:iex|Invoke-Expression)\s{0,4}(?:-Command\s{1,4})?\(?\s{0,4}\(?\s{0,4}"
          r"(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n)]{0,300}",
          r"(?#powershell)(?i)\b(?:iex|Invoke-Expression)\b[^\n]{0,60}\bNew-Object\s{1,4}(?:System\.)?Net\.WebClient\b"
          r"[^\n]{0,60}\.DownloadString\s{0,4}\([^\n)]{0,300}",
          r"(?#powershell)(?i)\.DownloadString\s{0,4}\([^\n]{0,300}\)\s{0,4}\)?\s{0,4}\|\s{0,4}(?:iex|Invoke-Expression)\b",
          r"(?#powershell)(?i)\[scriptblock\]::Create\s{0,4}\(\s{0,4}\(?\s{0,4}(?:irm|iwr|Invoke-RestMethod|"
          r"Invoke-WebRequest|\(?\s{0,4}New-Object\s{1,4}(?:System\.)?Net\.WebClient)\b[^\n]{0,300}",
      )),
    R("JH112", "Insecure RNG for secrets", "minor", "security",
      "random/Math.random are predictable and must not generate tokens, salts, keys, or nonces.",
      "Use the platform CSPRNG: secrets/os.urandom, crypto.randomBytes, crypto.getRandomValues.",
      confidence="low", langs=PY + JS, check="insecure_rng",
      patterns=(
          # a bare `key` is usually a React or history key, not a secret
          r"(?i)(?:\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample)\s*\(|\bMath\.random\s*\()"
          r"[^\n]{0,80}(?:token|secret|passw|nonce|salt|otp|api_?key|private_?key|secret_?key|session_?id)",
          r"(?i)(?:token|secret|passw|nonce|salt|otp|api_?key|private_?key|secret_?key|session_?id)[^\n]{0,80}"
          r"(?:\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample)\s*\(|\bMath\.random\s*\()",
      )),
    R("JH115", "JWT verification disabled", "critical", "security",
      "Disabling signature verification or accepting 'none' makes forged tokens indistinguishable from real ones.",
      "Always verify the signature and allowlist the expected algorithms.",
      confidence="high", target="nocomment", langs=PY + JS + JVM + CLIKE + ("ruby", "php", "go"),
      patterns=(
          r"verify_signatures?['\"]?\s*(?::\s*bool\s*)?[:=]\s*False\b",
          r"jwt\.decode\([^)\n]{0,200}verify\s*=\s*False",
          r"algorithms\s*=\s*\[\s*['\"]none['\"]",
          # JavaScript/TypeScript: jsonwebtoken's options; decode reads a token without checking it (minor, JS only)
          r"\balgorithms\s{0,4}:\s{0,4}\[[^\]\n]{0,100}['\"`]none['\"`](?#L:js,ts,vue,svelte)",
          r"\bjwt\.decode\s{0,4}\(|\bdecodeJwt\s{0,4}\((?#L:js,ts,vue,svelte)",
          # Rust: jsonwebtoken
          r"\binsecure_disable_signature_validation\s{0,4}\(\s{0,4}\)(?#L:rust)",
          r"\bdangerous_insecure_decode(?:_with_validation)?\b(?#L:rust)",
          # C#: TokenValidationParameters that accept unsigned tokens, or a validator that checks nothing
          r"\bRequireSignedTokens\s{0,4}=\s{0,4}false\b(?#L:csharp)",
          r"\bSignatureValidator\s{0,4}=\s{0,4}(?:delegate\s{0,4}\([^)\n]{0,160}\)|\(?[\w\s,]{0,60}\)?\s{0,4}=>)\s{0,4}(?:\{\s{0,4}return\s{1,4})?"
          r"new\s{1,4}(?:JwtSecurityToken|JsonWebToken)\s{0,4}\((?#L:csharp)",
          # every language: "none" anywhere in an algorithms list
          r"\balgorithms\s{0,4}=\s{0,4}\[[^\]\n]{0,100}['\"]none['\"]",
          # Ruby: ruby-jwt with verify false or "none" allowed, json-jwt skipping verification
          r"\bJWT\s{0,4}\.\s{0,4}decode\s{0,4}\(?\s{0,4}[^,\n]{1,120},\s{0,4}[^,\n]{1,120},\s{0,4}false\b(?#L:ruby)",
          r"\balgorithms?\s{0,4}(?::|=>)\s{0,4}(?:%[wi][\[(][^\])\n]{0,100}\bnone\b|\[[^\]\n]{0,100}['\"]none['\"]|"
          r"['\"]none['\"])(?#L:ruby)",
          r":skip_verification\b(?#L:ruby)",
          # Java and Kotlin: java-jwt's none algorithm; jjwt parsing tokens that carry no signature
          r"\bAlgorithm\s{0,4}\.\s{0,4}none\s{0,4}\(\s{0,4}\)(?#L:java,kotlin)",
          r"\.\s{0,4}(?:parseClaimsJwt|parsePlaintextJwt|parseUnsecuredClaims|parseUnsecuredContent|unsecured)\s{0,4}\("
          r"(?#L:java,kotlin)",
          # JavaScript and TypeScript: jose's decoder for tokens with no signature
          r"\bUnsecuredJWT\s{0,4}\.\s{0,4}decode\s{0,4}\((?#L:js,ts,vue,svelte)",
          # C#: JWT.Net told not to verify (verify: false given to its Decode call, never another call's option)
          r"\.\s{0,4}DoNotVerifySignature\s{0,4}\(\s{0,4}\)|"
          r"\bDecode(?:ToObject)?\s{0,4}(?:<[^<>\n]{0,80}>\s{0,4})?\([^;\n]{0,200}\bverify\s{0,4}:\s{0,4}false\b(?#L:csharp)",
          # Go: golang-jwt's sentinel that allows "none"
          r"\bjwt\s{0,4}\.\s{0,4}(?:UnsafeAllowNoneSignatureType|SigningMethodNone)\b(?#L:go)",
          # Swift: JWTKit's signer for unsigned tokens
          r"\.\s{0,4}unsecuredNone\b(?#L:swift)",
          # C and C++: libjwt given no key, jwt-cpp allowing "none", cpp-jwt told not to verify
          r"\bjwt_decode\s{0,4}\(\s{0,4}[^,\n]{1,80},\s{0,4}[^,\n]{1,200},\s{0,4}NULL\s{0,4},\s{0,4}0\s{0,4}\)(?#L:c,cpp)",
          r"\ballow_algorithm\s{0,4}\(\s{0,4}jwt\s{0,4}::\s{0,4}algorithm\s{0,4}::\s{0,4}none\b|"
          r"\bjwt\s{0,4}::\s{0,4}decode\s{0,4}\([^;\n]{0,300}\bverify\s{0,4}\(\s{0,4}false\s{0,4}\)(?#L:cpp)",
          # (?#reads): calls whose only job is to read a token's claims without checking it (minor, as jwt.decode in
          # JavaScript): python-jose, jwt-decode, java-jwt, System.IdentityModel, golang-jwt and go-jose, JWTDecode
          # and JWTKit and Swift-JWT, dart_jsonwebtoken and jwt_decoder, the jwt crate, php-jwt's helpers.
          # (jwt-cpp's jwt::decode and Nimbus's SignedJWT.parse are the first step of checking one: not reported.)
          r"(?#reads)\bget_unverified_claims\s{0,4}\((?#L:python)",
          r"(?#reads)\bjwt_?[dD]ecode\s{0,4}(?:<[^>\n]{0,80}>\s{0,4})?\((?#L:js,ts,vue,svelte)",
          r"(?#reads)\bJWT\s{0,4}\.\s{0,4}decode\s{0,4}\((?#L:java,kotlin,dart)",
          r"(?#reads)\.\s{0,4}Read(?:Jwt|JsonWeb)Token\s{0,4}\((?#L:csharp)",
          r"(?#reads)\.\s{0,4}(?:ParseUnverified|UnsafeClaimsWithoutVerification)\s{0,4}\((?#L:go)",
          r"(?#reads)\bdecode\s{0,4}\(\s{0,4}jwt\s{0,4}:|\b\w{1,40}\s{0,4}\.\s{0,4}unverified\s{0,4}\([^()\n]{1,200}\bas\s{0,4}:|"
          r"\bJWT\s{0,4}<\s{0,4}\w{1,40}\s{0,4}>\s{0,4}\(\s{0,4}jwtString\s{0,4}:\s{0,4}[^,)\n]{1,120}\)(?#L:swift)",
          r"(?#reads)\bJwtDecoder\s{0,4}\.\s{0,4}(?:decode|tryDecode|isExpired|getExpirationDate|getRemainingTime)\s{0,4}\("
          r"(?#L:dart)",
          r"(?#reads)\bparse_unverified\s{0,4}\((?#L:rust)",
          r"(?#reads)\bJWT\s{0,4}::\s{0,4}urlsafeB64Decode\s{0,4}\((?#L:php)",
      )),
    R("JH116", "Binds all network interfaces", "info", "security",
      "Listening on 0.0.0.0 exposes the service to every reachable network, not just localhost.",
      "Bind to 127.0.0.1 for local services; put public services behind an explicit proxy/firewall.",
      confidence="medium", target="nocomment", langs=PY + JS + JVM + CLIKE + ("ruby", "php", "go", "yaml", "toml", "ini"),
      patterns=(
          r"(?i)(?:^|[^A-Za-z0-9])(?:host|bind|listen|address|addr)\b\s*[=:]\s*['\"]?0\.0\.0\.0",
          r"(?i)\b(?:host|bind|listen|address|addr)\s*\(\s*['\"]0\.0\.0\.0",
          r"(?i)\b(?:listen|bind)\s*\(\s*[^,\n]{0,40},\s*['\"]0\.0\.0\.0",
          r"(?i)['\"]0\.0\.0\.0['\"]\s*,\s*(?:port|host)\b",
          # (Rust's (host, port) tuple, SocketAddr from [0, 0, 0, 0] and the unspecified address constants were
          # withdrawn before release: most sampled findings were wrong)
      )),
    R("JH118", "Review XML parser for XXE", "minor", "security",
      "XML parsers can resolve external entities or expand hostile payloads unless hardened.",
      "Disable DTDs/external entities (defusedxml, resolve_entities=False) and cap input size.",
      confidence="low", langs=PY + JVM + ("php", "csharp", "ruby"),
      patterns=(r"\b(?:xml\.etree\.ElementTree|xml\.dom\.minidom|xml\.sax|lxml\.etree)[^\n]{0,40}\.(?:parse|fromstring|XML)\s*\(",
                # (C#'s DtdProcessing.Parse, XmlUrlResolver and ProhibitDtd = false were withdrawn before release: most
                # sampled findings were wrong: a schema set's resolver, a test of the hardening, a restricted resolver)
                )),
    R("JH119", "Unsafe tar extraction", "major", "security",
      "extractall on an untrusted tar can write outside the target directory (zip-slip/path traversal).",
      "Validate every member path, reject absolute/.. entries, and extract into a fresh sandbox directory.",
      confidence="medium", langs=PY, check="unsafe_extract"),
    R("JH120", "Unsafe archive extraction", "major", "security",
      "extractall/unpack_archive on an untrusted archive can write outside the target directory.",
      "Validate member paths before extraction or use a safe-extract helper; cap archive size and entry count.",
      confidence="medium", langs=PY, check="unsafe_extract"),
    R("JH121", "Insecure temporary file", "major", "security",
      "tempfile.mktemp has a race window: another process can create the path first.",
      "Use tempfile.mkstemp/NamedTemporaryFile with exclusive creation.",
      confidence="high", langs=PY,
      patterns=(r"\btempfile\.mktemp\s*\(",)),
    R("JH122", "Privileged container execution", "major", "security",
      "Privileged containers have host-level capabilities and weaken isolation.",
      "Drop capabilities, use a non-root user, and grant only the specific capability required.",
      confidence="high", target="nocomment", langs=SCRIPT + DOCKER + ("yaml",),
      patterns=(r"\bdocker\s+run\b(?:(?!\bdocker\s+run\b)[^\n])*--privileged\b", r"--cap-add(?:=|\s+)SYS_ADMIN\b", r"--pid(?:=|\s+)host\b",
                # the argument-list form: subprocess.run(["docker", "run", "--privileged", image])
                r"['\"](?:docker|podman|nerdctl)['\"]\s{0,4},\s{0,4}['\"](?:run|create)['\"][^\n]{0,300}?['\"]--privileged['\"]")),
    R("JH124", "document.write sink", "major", "security",
      "document.write with dynamic content is an HTML injection sink.",
      "Build DOM nodes with textContent or sanitize with a maintained HTML sanitizer.",
      confidence="medium", langs=JS,
      patterns=(r"\bdocument\.write(?:ln)?\s*\(",)),
    R("JH125", "dangerouslySetInnerHTML", "major", "security",
      "React bypasses escaping here; unsanitized input becomes XSS.",
      "Render text normally or sanitize with DOMPurify before setting HTML.",
      confidence="high", langs=JS,
      patterns=(r"\bdangerouslySetInnerHTML\b",)),
    R("JH126", "innerHTML assignment", "major", "security",
      "Writing dynamic HTML into innerHTML/outerHTML can execute injected markup.",
      "Use textContent or a vetted sanitizer; treat all HTML as untrusted.",
      confidence="medium", langs=JS,
      patterns=(r"\.(?:inner|outer)HTML\s*=(?!=|>)",)),
    R("JH127", "Vue v-html sink", "major", "security",
      "v-html injects raw HTML and bypasses Vue's escaping.",
      "Use interpolation or sanitize the value with DOMPurify.",
      confidence="high", langs=("vue", "html"),
      patterns=(r"\bv-html\s*=",)),
    R("JH128", "Angular security bypass", "major", "security",
      "bypassSecurityTrust* explicitly disables Angular's sanitization.",
      "Avoid the bypass; sanitize with a maintained sanitizer and justify any exception.",
      confidence="high", langs=JS,
      patterns=(r"\bbypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\s*\(", r"\btrustAsHtml\s*\(")),
    R("JH130", "Wildcard ALLOWED_HOSTS", "major", "security",
      "ALLOWED_HOSTS=['*'] disables Django host-header validation.",
      "List the exact hostnames the service serves.",
      # read with string contents kept ('*' is a string), and reported only where ALLOWED_HOSTS itself is code
      confidence="high", target="nocomment", langs=PY,
      patterns=(r"\bALLOWED_HOSTS\s{0,4}(?::\s{0,4}[\w\[\]., ]{1,60}\s{0,4})?=\s{0,4}[\[(][^\])\n]{0,400}['\"]\*['\"]",)),
    R("JH131", "Hidden Unicode characters", "major", "security",
      "Invisible or bidirectional characters make text read differently from how it is parsed or what a model receives.",
      "Delete the characters (or escape them explicitly), and require review of any change that adds them.",
      confidence="high", check="hidden_unicode"),
    R("JH132", "Secret shipped to the browser", "critical", "security",
      "A variable with a public prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, ...) is inlined into the browser bundle, so every visitor gets the secret it holds.",
      "Move the secret to server-side code (an API route or server function), keep only non-secret values under public prefixes, and rotate the key.",
      confidence="high", tags=("secret",), check="public_env_secret"),
    R("JH133", "LLM API key used from the browser", "major", "security",
      "dangerouslyAllowBrowser ships the model API key to every visitor, who can spend on the account and use whatever the key can reach.",
      "Call the model from a server route that holds the key and authenticates the caller; let users bring their own key only by design.",
      confidence="high", target="code", langs=JS + ("html",),
      patterns=(r"\bdangerouslyAllowBrowser\s*:\s*true\b",)),
    R("JH134", "Data store open to the public", "critical", "security",
      "Security rules, row-level security, storage ACLs, or database firewalls let anyone on the internet read or change the data.",
      "Require authentication and per-user conditions in rules and policies, enable row-level security on every exposed table, keep buckets private, and keep databases off the public internet.",
      confidence="high", check="public_data_store"),
    # Supabase: a project's migrations replayed as one database (jh_supabase)
    R("JH154", "Supabase policy trusts metadata users can change", "major", "security",
      "A row-level security policy decides access from user_metadata, which every signed-in user can set for "
      "themselves, so a user can grant themselves what the policy checks.",
      "Decide access from app_metadata (only the server can set it) or from a table that only admins can write.",
      confidence="high", langs=("sql",), check="supabase_user_metadata", tags=("citizen", "supabase")),
    R("JH155", "Supabase view bypasses row-level security", "major", "security",
      "A view in an API schema runs as its owner (or a materialized view keeps a copy), so the row-level security of "
      "the tables it reads does not apply; a view of auth.users exposes every user (critical).",
      "Create views with (security_invoker = true), keep materialized views and views of auth.users out of the API "
      "schemas, or revoke them from anon and authenticated.",
      confidence="high", langs=("sql",), check="supabase_view_bypass", tags=("citizen", "supabase")),

    # --------------------------------------------------------------- ASP.NET Core
    R("JH135", "ASP.NET data endpoint without authorization", "major", "security",
      "An endpoint appears to change or return application data without visible authorization metadata.",
      "Require an authorization policy on the endpoint/controller or a global fallback; review data ownership too.",
      confidence="medium", langs=("csharp",), check="dotnet_auth", tags=("dotnet",)),
    R("JH136", "ASP.NET credentialed CORS allows any origin", "major", "security",
      "An all-origin policy is combined with credentials; this is unsafe or rejected by ASP.NET Core.",
      "Use exact trusted origins and keep credentialed policies separate from public anonymous CORS.",
      confidence="high", langs=("csharp",), check="dotnet_cors", tags=("dotnet",)),
    R("JH137", "ASP.NET developer errors outside a development guard", "major", "security",
      "Detailed development errors can expose request data and stack traces outside local development.",
      "Guard developer errors with Environment.IsDevelopment and use a production exception handler elsewhere.",
      confidence="high", langs=("csharp",), check="dotnet_errors", tags=("dotnet",)),
    R("JH138", "Kestrel accepts public cleartext HTTP", "major", "security",
      "An HTTP listener accepts nonlocal traffic and no HTTPS redirection is visible; confirm TLS termination.",
      "Use HTTPS or a verified TLS-terminating proxy, and restrict interfaces that should remain local.",
      confidence="medium", langs=("csharp", "json"), check="dotnet_http", tags=("dotnet",)),
    R("JH139", "Interpolated SQL passed to a .NET database API", "major", "security",
      "C# interpolation creates SQL text before the database API can bind its values as parameters.",
      "Use Dapper/ADO.NET parameters or EF FromSql/FromSqlInterpolated; never interpolate into FromSqlRaw.",
      confidence="high", langs=("csharp",), check="dotnet_sql", tags=("dotnet",)),
    R("JH140", "Untrusted .NET object type deserialization", "critical", "security",
      "Deserialization accepts type metadata that can instantiate unexpected objects with side effects.",
      "Use TypeNameHandling.None/data-only models; otherwise enforce a narrow reviewed serialization binder.",
      confidence="high", langs=("csharp",), check="dotnet_types", tags=("dotnet",)),
    R("JH141", "Personal request data sent to an AI client", "major", "security",
      "Personal request fields are passed to an AI client without visible redaction at the call.",
      "Remove personal fields before sending, establish consent/purpose, and review the provider's data policy.",
      confidence="medium", langs=("csharp",), check="dotnet_ai", tags=("dotnet",)),
    R("JH142", "Floating NuGet package version", "minor", "supply-chain",
      "A wildcard PackageReference/PackageVersion can resolve to different dependency code on a later restore.",
      "Pin the version and commit a hash-pinned lock file; restore in locked mode.",
      confidence="high", files=("*.csproj", "*.props", "*.targets"), check="dotnet_packages", tags=("dotnet",)),
    R("JH143", "MSBuild downloads content during build", "major", "supply-chain",
      "An MSBuild Exec command downloads remote content during the build, outside a separate verified acquisition step.",
      "Acquire and verify fixed artifacts separately, then restore and build from a local feed without network access.",
      confidence="high", files=("*.csproj", "*.props", "*.targets"), check="dotnet_exec", tags=("dotnet",)),
    # Power Platform: Power Automate cloud flows in solution exports, read by jh_powerplatform (zipped or unpacked)
    R("JH144", "Power Automate flow starts from an HTTP request open to anyone", "major", "security",
      "A flow's HTTP trigger runs for whoever has its URL, with no sign-in; the URL is the only key.",
      "Set the trigger's 'Who can trigger the flow' to users in your tenant or specific users, and rotate the URL.",
      confidence="medium", langs=("json",), check="powerplatform_http_trigger", tags=("powerplatform", "citizen")),
    R("JH145", "Power Automate secret shown in run history", "major", "security",
      "A flow reads or sends a secret without Secure inputs/outputs, so its run history shows the value.",
      "Turn on Secure outputs (Key Vault) or Secure inputs (HTTP) in the action's settings.",
      confidence="high", langs=("json",), check="powerplatform_secret_history", tags=("powerplatform", "citizen", "secret")),
    R("JH146", "Power Automate flow uses a consumer-account connector", "minor", "security",
      "A connector that can connect a personal account (Gmail, Outlook.com, personal OneDrive, Dropbox, Google) "
      "can move work data out of the organisation.",
      "Use the organisation's connector (Office 365 Outlook, OneDrive for Business, SharePoint) or confirm the "
      "connector is classified in your data policy.",
      confidence="low", langs=("json",), check="powerplatform_consumer", tags=("powerplatform", "citizen")),
    R("JH147", "Power Automate flow sends personal data to an AI service", "major", "security",
      "A flow passes personal fields to an AI connector, AI Builder prompt or AI API with no visible redaction.",
      "Send only the fields the prompt needs, redact or pseudonymise personal data, and use an approved AI service.",
      confidence="medium", langs=("json",), check="powerplatform_ai_personal", tags=("powerplatform", "citizen", "ai")),
    # Copilot Studio agents (bots/<schema>/bot.xml, settings.mcs.yml) and environment variables, from the same exports
    R("JH148", "Copilot Studio agent needs no sign-in", "major", "security",
      "An agent set to No authentication answers anyone who can reach it, and its connector actions run with the "
      "maker's connections.",
      "Set Authentication to 'Authenticate with Microsoft' (or manual sign-in). If the agent is meant to be public, "
      "give it no actions or knowledge that reach internal data.",
      confidence="medium", langs=("xml", "yaml"), check="powerplatform_agent_open",
      tags=("powerplatform", "citizen", "ai")),
    R("JH149", "Power Platform environment variable holds a secret as plain text", "major", "security",
      "A secret-named environment variable is Text, not Secret, so its value is stored and exported in plain text; a "
      "value in the export is the secret itself (critical).",
      "Make it a Secret variable (Azure Key Vault), rotate any exported value, and export the solution without "
      "current values.",
      confidence="medium", langs=("xml", "json"), check="powerplatform_env_secret",
      tags=("powerplatform", "citizen", "secret")),
    # Copilot Studio topics, tools and instructions (botcomponents/<schema>/data, or *.mcs.yml from VS Code)
    R("JH150", "Copilot Studio tool runs with the maker's credentials", "major", "security",
      "A tool set to Maker-provided credentials lets everyone who chats with the agent act with the maker's own "
      "access; critical when the agent also needs no sign-in.",
      "Set the tool's authentication to the user's own credentials (End user credentials), or give it a service "
      "account with only the access the tool needs.",
      confidence="high", langs=("yaml",), check="powerplatform_maker_credentials",
      tags=("powerplatform", "citizen", "ai")),
    R("JH151", "Copilot Studio HTTP request is unencrypted or bypasses a connector", "major", "security",
      "A topic's HTTP request uses plain HTTP or a non-standard port, or calls a service that has a connector, "
      "outside the data policies that govern it (minor).",
      "Use HTTPS on the standard port, and reach Microsoft services through their connector so data policies apply.",
      confidence="high", langs=("yaml",), check="powerplatform_agent_http", tags=("powerplatform", "citizen", "ai")),
    R("JH152", "Copilot Studio agent has no instructions for generative orchestration", "minor", "reliability",
      "With generative orchestration on and no instructions, the model picks topics, tools and answers with nothing "
      "stating the agent's purpose, scope or limits.",
      "Write instructions: what the agent is for, what it must not do, which tools to use when, and when to hand over.",
      confidence="high", langs=("yaml",), check="powerplatform_no_instructions", tags=("powerplatform", "citizen", "ai")),
    R("JH153", "Copilot Studio agent emails whoever the AI chooses", "major", "security",
      "An email tool whose recipient the AI fills in can be steered by injected instructions to send conversation "
      "data to any address.",
      "Make the recipient a fixed input, limit it to the signed-in user, or require a person to confirm each email.",
      confidence="medium", langs=("yaml",), check="powerplatform_ai_email", tags=("powerplatform", "citizen", "ai")),
    # n8n workflow exports (JSON), read by jh_n8n: the same mistakes as in Power Automate, in n8n's shapes
    R("JH156", "n8n workflow starts from a trigger open to anyone", "major", "security",
      "A Webhook, public Chat Trigger or Form Trigger with authentication None runs the workflow for whoever has its "
      "URL; the URL is the only key.",
      "Set the trigger's Authentication (Header Auth, Basic Auth or JWT; n8n User Auth for chats), or check a "
      "signature in the first step. Restrict the webhook to known IP addresses where you can.",
      confidence="medium", langs=("json",), check="n8n_open_trigger", tags=("n8n", "citizen")),
    R("JH157", "n8n runs a shell command built from workflow data", "major", "security",
      "An Execute Command or SSH node (or an AI agent's command tool) puts workflow data or AI-chosen text into a "
      "shell command, so that data can run commands of its own (critical when an open trigger supplies it).",
      "Do the work with a dedicated node instead. If a command is unavoidable, keep it fixed, and check each value "
      "against a strict allow-list in a step before it.",
      confidence="high", langs=("json",), check="n8n_command", tags=("n8n", "citizen")),
    R("JH158", "n8n SQL query built from workflow data", "major", "security",
      "A Postgres, MySQL or Microsoft SQL query (or an AI agent's database tool) has workflow data or AI-chosen text "
      "spliced into it, so that data can rewrite the query (critical when an open trigger supplies it).",
      "Write $1, $2 placeholders in the query and pass the values as Query Parameters. Give an AI agent fixed queries "
      "with parameters, never a tool that runs the SQL it writes.",
      confidence="high", langs=("json",), check="n8n_sql", tags=("n8n", "citizen")),
    R("JH159", "n8n workflow sends personal data to an AI model", "major", "security",
      "An AI agent, chain or model node is given personal fields (email, phone, birth date, address) with no visible "
      "redaction.",
      "Send only the fields the prompt needs, redact or pseudonymise personal data first (the Guardrails node can), and "
      "use an AI service approved for the data, or a local model.",
      confidence="medium", langs=("json",), check="n8n_ai_personal", tags=("n8n", "citizen", "ai")),
    # AI apps, Google Apps Script and AI gateways (4.20.0)
    R("JH160", "LangChain switch lets the model run code, send any request or load a pickle", "major", "security",
      "A LangChain option that is off by default is turned on (allow_dangerous_code, allow_dangerous_requests or "
      "allow_dangerous_deserialization). Text the model reads (a question, a document, a web page) can steer what "
      "it runs or where it sends requests, and a saved index loaded this way runs any code written into it.",
      "Leave the option off. If the feature needs it, run that tool in a sandbox with no secrets and a network "
      "allow-list, and load saved indexes only from files this application wrote itself.",
      confidence="medium", target="code", langs=PY, check="langchain_dangerous", tags=("ai",)),
    R("JH161", "Apps Script web app open to anyone without signing in", "major", "security",
      "The Apps Script manifest sets the web app's access to anyone, even without a Google sign-in (ANYONE_ANONYMOUS): "
      "once it is deployed, anyone who has its URL can call doGet and doPost.",
      "Deploy to DOMAIN, or ANYONE (signed-in Google users) if outsiders need it, and check what doGet and doPost "
      "let a caller read, change or send.",
      confidence="high", langs=("json",), files=("appsscript.json",), check="apps_script_manifest",
      tags=("appsscript", "citizen")),
    R("JH162", "Apps Script asks for every file in Google Drive", "minor", "security",
      "The manifest requests the full Drive scope (https://www.googleapis.com/auth/drive): the script can see, edit "
      "and delete every file in the Drive of the account it runs as, not only the files it works with.",
      "Request drive.file (only files the script creates or is given), or a read-only or Sheets-only scope if that "
      "is all it needs.",
      confidence="medium", langs=("json",), files=("appsscript.json",), check="apps_script_manifest",
      tags=("appsscript", "citizen")),
    R("JH163", "LiteLLM proxy keeps the default master key", "critical", "security",
      "The LiteLLM master key is set to sk-1234, the value in LiteLLM's own examples. The master key is the proxy's "
      "administrator credential and signs its sessions, so anyone who can reach the proxy can act as its "
      "administrator and use every model key it holds; on releases before 1.82.0 that also runs code on it.",
      "Set a long random master key from a secret store or an environment variable that is not committed, rotate "
      "the provider keys the proxy holds, and keep the proxy off public networks.",
      confidence="medium", langs=("env", "yaml", "docker", "shell"), check="litellm_default_key",
      tags=("ai",)),
    R("JH164", "Cookie sent without the Secure flag", "minor", "security",
      "The code sets this cookie with secure=False, or turns a framework's Secure setting off for its session, CSRF "
      "or sign-in cookie, so the browser also sends it over plain HTTP, where anyone on the network path can read it "
      "and use it.",
      "Set secure=True (or the framework setting to True) and serve the site over HTTPS; if a local or test setup "
      "really needs plain HTTP, set it from configuration there and keep it True everywhere else.",
      confidence="high", langs=PY, check="cookie_not_secure"),
    # --------------------------------------------------------------- reliability
    R("JH201", "Empty error handler", "major", "reliability",
      "The handler swallows the error and continues, hiding failures and corrupting state.",
      "Handle, log with context, re-raise, or return a deliberate error.",
      confidence="high", check="empty_handler", langs=PY + JS + JVM + CLIKE),
    R("JH217", "Bare except", "major", "reliability",
      "A bare except catches everything, including KeyboardInterrupt and SystemExit.",
      "Catch specific exceptions; if cleanup is the goal, use try/finally.",
      confidence="high", langs=PY, patterns=(r"^\s*except\s*:",)),
    R("JH204", "Debug leftover", "minor", "reliability",
      "Debug output or a debugger hook is still in the code path.",
      "Remove it or route it through the project logger at an appropriate level.",
      confidence="medium", langs=PY + JS + ("php", "ruby"), check="debug_leftover"),
    R("JH208", "return inside finally", "major", "reliability",
      "A return/break/continue in finally discards exceptions and pending return values.",
      "Do cleanup only in finally; return after the try/finally block.",
      confidence="high", check="return_in_finally", langs=PY),
    R("JH210", "Blocking call in async function", "major", "reliability",
      "A synchronous network/process call inside async def blocks the event loop for every task.",
      "Use the async client or run the blocking call in a worker thread/executor.",
      confidence="medium", check="blocking_in_async", langs=PY),
    R("JH212", "HTTP call without timeout", "minor", "reliability",
      "A missing timeout can hang a worker or request forever when the peer stalls.",
      "Set connect and read timeouts explicitly; add bounded retries with backoff.",
      confidence="medium", check="missing_timeout", langs=PY),
    R("JH213", "Subprocess without timeout", "minor", "reliability",
      "A hung child process can pin the parent indefinitely.",
      "Pass a timeout and handle TimeoutExpired; kill the process group on cleanup.",
      confidence="medium", check="subprocess_timeout", langs=PY),
    R("JH306", "Suppression comment", "info", "reliability",
      "A lint/type/security suppression hides a diagnostic; it may be stale or too broad.",
      "Fix the underlying issue or narrow the suppression with a reason and an owner.",
      confidence="high", target="comments",
      patterns=(r"(?i)(?:#\s*noqa|#\s*type:\s*ignore|eslint-disable|@ts-ignore|@ts-expect-error|nolint|pylint:\s*disable|rubocop:disable|#\s*nosec|#\[allow\()",)),

    # -------------------------------------------------------------------- config
    R("JH401", "Secret-bearing file", "critical", "security",
      "A file that commonly stores credentials is present in the scan (and may be tracked by git).",
      "Store secrets outside the repo, add the file to .gitignore, and rotate anything committed.",
      confidence="high", tags=("secret",), check="secret_file"),
    R("JH402", "Dockerfile ADD from URL", "major", "security",
      "ADD with a URL downloads and extracts remote content without integrity verification.",
      "Use COPY for local files; download with checksum/signature verification when remote content is required.",
      confidence="high", target="nocomment", kinds=DOCKER,
      patterns=(r"(?i)^\s*ADD\s+(?:--(?!checksum=\S)\S+\s+){0,8}[\"'\[\s]{0,4}https?://",)),
    R("JH403", "Dockerfile runs as root", "minor", "security",
      "The final image has no USER directive, so the process runs as root by default.",
      "Create/use an unprivileged user and set USER in the final stage.",
      confidence="high", check="dockerfile_user", kinds=DOCKER),
    R("JH404", "Unpinned Docker base image", "info", "supply-chain",
      "A floating base tag makes builds non-reproducible and can silently pull a broken or compromised image.",
      "Pin the base image by digest (FROM image@sha256:...) and update deliberately.",
      confidence="high", check="dockerfile_base", kinds=DOCKER),
    R("JH405", "Privileged Compose service", "major", "security",
      "privileged: true gives the container host-level access.",
      "Remove privileged, drop capabilities, and mount only the required devices.",
      confidence="high", target="nocomment", kinds=COMPOSE,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}privileged\s*:\s*true\b",)),
    R("JH406", "Privileged Kubernetes workload", "critical", "security",
      "A privileged pod can escape most container isolation.",
      "Set privileged: false, drop ALL capabilities, and use a non-root security context.",
      confidence="high", target="nocomment", kinds=K8S,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}privileged\s*:\s*true\b",)),
    R("JH407", "Kubernetes host namespace", "major", "security",
      "hostNetwork/hostPID/hostIPC share the node's namespaces and weaken isolation.",
      "Use the pod network/namespace; if host access is required, document and narrowly scope it.",
      confidence="high", target="nocomment", kinds=K8S,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b",)),
    R("JH408", "Privilege escalation allowed", "major", "security",
      "allowPrivilegeEscalation: true lets the process gain more privileges than its parent.",
      "Set allowPrivilegeEscalation: false and runAsNonRoot: true.",
      confidence="high", target="nocomment", kinds=K8S,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}allowPrivilegeEscalation\s*:\s*true\b",)),
    R("JH409", "Kubernetes container runs as root", "major", "security",
      "runAsUser: 0 explicitly runs the container as root.",
      "Use an unprivileged UID and set runAsNonRoot: true.",
      confidence="high", target="nocomment", kinds=K8S,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}runAsUser\s*:\s*0\b",)),
    R("JH410", "seccomp unconfined", "major", "security",
      "seccompProfile: Unconfined disables syscall filtering.",
      "Use RuntimeDefault or a restrictive custom seccomp profile.",
      confidence="high", kinds=K8S, check="seccomp_unconfined"),
    R("JH411", "hostPath volume", "major", "security",
      "hostPath mounts node files into the pod and is a common container-escape primitive.",
      "Use a managed volume/PVC; if hostPath is unavoidable, read-only and a narrow path.",
      confidence="high", target="nocomment", kinds=K8S,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}hostPath\s*:",)),
    R("JH412", "Kubernetes image on latest", "info", "supply-chain",
      "The latest tag is mutable, so the running image can change without a manifest change.",
      "Pin an immutable tag or digest and update explicitly.",
      confidence="high", target="nocomment", kinds=K8S,
      patterns=(r"(?i)^\s*(?:-\s*)?image\s*:\s*['\"]?[^\s'\"]+:latest\b",)),
    R("JH414", "Dangerous capability added", "major", "security",
      "SYS_ADMIN/NET_ADMIN/SYS_PTRACE/ALL capabilities substantially weaken isolation.",
      "Drop ALL and add only the minimal capability the workload proves it needs.",
      confidence="medium", target="nocomment", kinds=K8S, check="dangerous_capability"),
    R("JH415", "Kubernetes secret literal", "critical", "security",
      "A Kubernetes Secret manifest embeds a value in plaintext, which is committed to git.",
      "Use an external secret manager/SealedSecret/SOPS; never commit plaintext Secret data.",
      confidence="high", check="k8s_secret_literal", kinds=K8S),
    R("JH416", "CI failure allowed", "info", "ci",
      "continue-on-error/allow_failure lets a failing job report success.",
      "Remove it or narrow it to an explicitly non-blocking job with an owner.",
      confidence="high", target="nocomment", kinds=CI,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}(?:continue-on-error|allow_failure)\s*:\s*true\b",)),
    R("JH417", "CI action not pinned to SHA", "minor", "supply-chain",
      "A tag or branch can be moved; a compromised action then runs with your CI credentials.",
      "Pin third-party actions to a full commit SHA and update deliberately.",
      confidence="high", check="gh_action_pinning", kinds=GH),
    R("JH418", "pull_request_target checks out PR code", "critical", "security",
      "pull_request_target runs with repository secrets, and checking out the PR head lets untrusted code execute there.",
      "Do not checkout the PR head in pull_request_target; use pull_request, or split into an isolated workflow without secrets.",
      confidence="high", check="gh_pull_request_target", kinds=GH),
    R("JH419", "GitHub expression in shell", "critical", "security",
      "Untrusted github.event/head_ref values interpolated into run: allow script injection.",
      "Pass values through env: and quote them, or validate against a strict allowlist.",
      confidence="high", check="gh_expr_injection", kinds=GH),
    R("JH420", "GitHub token write-all", "major", "security",
      "permissions: write-all gives every job broad repository access.",
      "Grant per-job read/write permissions only for the scopes actually needed.",
      confidence="high", target="nocomment", kinds=GH,
      patterns=(r"(?i)^\s*permissions\s*:\s*write-all\b",)),
    R("JH421", "GitLab remote include", "minor", "supply-chain",
      "A remote include executes CI configuration from a URL outside the repository.",
      "Pin the include to a specific project/ref/commit or vendor the file.",
      confidence="high", target="nocomment", kinds=GL,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}remote\s*:\s*['\"]?https?://",)),
    R("JH422", "GitLab image on latest", "info", "supply-chain",
      "The latest tag is mutable and can change the build without a commit.",
      "Pin an immutable image tag or digest.",
      confidence="high", target="nocomment", kinds=GL,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}image\s*:\s*['\"]?[^\s'\"]+:latest\b",)),
    R("JH423", "Lockfile missing", "info", "supply-chain",
      "A JavaScript manifest without a lockfile can resolve different dependency trees on every install.",
      "Commit the lockfile and use npm ci / pnpm install --frozen-lockfile / yarn --immutable.",
      confidence="high", check="lockfile_missing", kinds=("package_json",)),
    R("JH424", "Unpinned npm dependency", "minor", "supply-chain",
      "A '*' or 'latest' version range makes installs non-reproducible and can pull breaking or hostile releases.",
      "Pin an exact version or a bounded range and update intentionally.",
      confidence="high", check="package_json_dep", kinds=("package_json",)),
    R("JH425", "Compose host network", "info", "security",
      "network_mode: host removes network isolation for the container.",
      "Use a user-defined network and expose only the required ports.",
      confidence="high", target="nocomment", kinds=COMPOSE,
      patterns=(r"(?i)^\s*(?:-\s+){0,4}network_mode\s*:\s*host\b",)),
    R("JH426", "npm install in CI", "info", "ci",
      "npm install can rewrite the lockfile and is not reproducible; npm ci is.",
      "Use npm ci (or pnpm install --frozen-lockfile / yarn --immutable).",
      confidence="medium", target="nocomment", kinds=CI,
      patterns=(r"\bnpm\s+install\b(?!\s+(?:--global|-g)\b)",)),   # -g installs a tool, not the project's dependencies
    R("JH427", "All secrets serialized", "critical", "security",
      "toJSON(secrets) hands every repository and organization secret to one step; a compromised step exfiltrates them all.",
      "Pass only the individual secrets the step needs (secrets.NAME), through env:.",
      confidence="high", target="nocomment", kinds=GH,
      patterns=(r"(?i)\$\{\{\s*toJSON\s*\(\s*secrets\s*\)\s*\}\}",)),
    R("JH428", "Reusable workflow inherits all secrets", "minor", "security",
      "secrets: inherit passes every secret to the called workflow, including ones it never uses.",
      "Pass the specific secrets the reusable workflow declares; never inherit into another repository's workflow.",
      confidence="high", check="gh_secrets_inherit", kinds=GH),
    R("JH429", "pip extra index (dependency confusion)", "minor", "supply-chain",
      "pip treats an extra index as equal to the main one and installs the highest version from any index, so a public package reusing a private name can win.",
      "Serve public and private packages through one controlled index (--index-url), or use per-package indexes (uv explicit indexes); install with --require-hashes.",
      confidence="medium", check="pip_extra_index"),
    R("JH430", "Dependabot runs external code", "major", "supply-chain",
      "insecure-external-code-execution: allow lets dependency manifests run code during Dependabot updates, with access to its registry credentials.",
      "Remove the setting; vendor or pre-build whatever the manifest needs instead.",
      confidence="high", target="nocomment", kinds=("dependabot",),
      patterns=(r"(?i)^\s*(?:-\s+){0,4}insecure-external-code-execution\s*:\s*['\"]?allow\b",)),
    R("JH432", "Any pushed branch runs a privileged workflow", "major", "security",
      "A workflow runs on a push to any branch with secrets or a write-scoped token, so code on an unreviewed branch (an AI agent's, or a contributor's) runs with that power before anyone approves it.",
      "Run branch builds on pull_request with permissions: contents: read and no secrets; keep secrets and write tokens for the default branch or a protected environment.",
      confidence="medium", check="gh_branch_push_privileged", kinds=GH),
    R("JH431", "Dependency updates without cooldown", "info", "supply-chain",
      "Updates are proposed the moment a release appears; most malicious releases are caught and pulled within days.",
      "Add cooldown: (for example default-days: 7) to each update entry so new releases age before they are proposed.",
      confidence="medium", check="dependabot_cooldown", kinds=("dependabot",)),
    R("JH433", "GitHub Actions turns unsafe workflow commands back on", "major", "security",
      "ACTIONS_ALLOW_UNSECURE_COMMANDS is true, which turns the old set-env and add-path workflow commands back on. "
      "Any step that prints text it does not control (a pull request title, a downloaded file, a tool's output) "
      "can then change environment variables and PATH for the later steps of the job (CVE-2020-15228).",
      "Remove the variable, write to $GITHUB_ENV and $GITHUB_PATH instead, and update any action that still uses "
      "set-env or add-path.",
      confidence="high", langs=("yaml",), check="gh_unsecure_commands"),
    R("JH434", "GPUStack image before the 2.2.0 authentication fix", "critical", "security",
      "This deploys GPUStack before 2.2.0 (CVE-2026-102895, on CISA's Known Exploited Vulnerabilities list). Those "
      "releases treat a request that seems to come from the same machine as the administrator, and a same-host "
      "reverse proxy or a forged X-GPUStack-Real-IP header makes any request seem to: the caller can create "
      "administrator API keys, read worker and cloud credentials, and run code on the GPU workers.",
      "Move to GPUStack 2.2.0 or later and recreate the container. Until then set force_auth_localhost to true and "
      "strip X-GPUStack-Real-IP at the proxy. If the server was reachable, rotate its API keys and the credentials "
      "it holds.",
      confidence="high", langs=("docker", "yaml", "shell"), check="gpustack_image"),
    R("JH435", "Compose image on latest", "info", "supply-chain",
      "The latest tag, or no tag, can be moved, so the image a service runs can change without a change to the "
      "Compose file.",
      "Pin a version tag or a digest (image: name@sha256:...) and update deliberately.",
      confidence="high", check="compose_image", kinds=COMPOSE),

    # --------------------------------------------------------------------- tests
    R("JH501", "Skipped test", "info", "tests",
      "A skipped test provides no protection and can hide a regression for a long time.",
      "Fix and re-enable it, or delete it with a linked issue explaining the gap.",
      confidence="high", target="nocomment", kinds=TEST + ("test",),
      patterns=(r"@pytest\.mark\.skip\b", r"@unittest\.skip",
                # `.skip(` is a skipped test only on a runner (describe/test/context/...); on another receiver
                # it is a library call such as Rust's Iterator::skip(n). `it` and `t` are also common iterator
                # names, so for them the first argument must be a title string: it.skip('...', fn)
                # test.skip(condition, reason) inside a test (Playwright) is a skip too: the test stops there
                r"\b(?:describe|test|context|suite|specify|feature|module|QUnit|tap|fixture|scenario|bench)\.skip\s*\(",
                r"(?<![\w$.])(?:it|t)\.skip\s*\(\s*[\"'`]", r"\bpytest\.skip\s*\(", r"\bthis\.skip\s*\(\s*\)",
                r"\bxit\s*\(", r"\bxdescribe\s*\(", r"\bt\.Skip\s*\(", r"@Disabled\b",
                # C#: xUnit's Skip, NUnit's and MSTest's [Ignore]. (Rust's #[ignore] was withdrawn before release: about
                # half the sampled findings were tests the project runs on purpose with --ignored)
                r"\[\s{0,4}(?:Fact|Theory)\s{0,4}\([^)\n]{0,300}\bSkip\s{0,4}=(?#L:csharp)",
                r"^\s{0,40}\[\s{0,4}(?:[\w\s,()=\"]{0,200},\s{0,4})?Ignore\b(?!\w)(?#L:csharp)")),
    R("JH502", "Test without assertions", "minor", "tests",
      "This test executes code but never checks a result, so it cannot fail meaningfully.",
      "Assert the observable behavior, or remove the test if it only checks 'no exception'.",
      confidence="medium", check="assertion_free_test", kinds=TEST + ("test",)),
    R("JH504", "Tautological assertion", "minor", "tests",
      "The assertion is always true, so the test cannot detect a regression.",
      "Assert a specific value or behavior that would change if the code broke.",
      confidence="high", target="nocomment", kinds=TEST + ("test",),
      patterns=(r"\bassert\s+True\b",
                r"\bexpect\s*\(\s*true\s*\)\s*(?:;|\)|\.(?:toBe|toEqual|toStrictEqual)\s*\(\s*true\s*\)|"
                r"\.(?:toBeTruthy|toBeTrue|toBeDefined)\s*\(\s*\)|\.not\.(?:toBeFalsy|toBeNull|toBeUndefined)\s*\(\s*\)|"
                r"\.not\.toBe\s*\(\s*false\s*\)|\.to\.(?:be\.)?(?:true|ok)\b|\.to\.exist\b|"
                r"\.to\.(?:be\.)?(?:equal|eql)\s*\(\s*true\s*\)|\.to\.not\.(?:be\.)?(?:false|null|undefined)\b|"
                r"\.to\.not\.(?:be\.)?(?:equal|eql)\s*\(\s*false\s*\))",
                r"\bassertEqual\s*\(\s*True\s*,\s*True",
                # C#: xUnit, NUnit and MSTest asserting a constant; Rust's assert macros on a constant
                r"\bAssert\.(?:True|IsTrue)\s{0,4}\(\s{0,4}true\s{0,4}[,)]|\bAssert\.(?:False|IsFalse)\s{0,4}\(\s{0,4}false\s{0,4}[,)]|"
                r"\bAssert\.That\s{0,4}\(\s{0,4}true\s{0,4}[,)](?#L:csharp)",
                r"\bassert!\s{0,4}\(\s{0,4}(?:true|!\s{0,4}false)\s{0,4}[,)]|\bassert_eq!\s{0,4}\(\s{0,4}true\s{0,4},\s{0,4}true\s{0,4}[,)](?#L:rust)")),
    R("JH505", "Focused test", "major", "tests",
      "A focused test (.only/fit/fdescribe) silently skips the rest of the suite in many runners.",
      "Remove the focus marker before merging.",
      confidence="high", target="code", kinds=TEST + ("test",),
      patterns=(r"(?<![\w$])(?:describe|it|test|context|suite|specify|fixture|scenario|feature|module|QUnit|tap|t|bench)"
                r"(?:\.(?:describe|test|module|serial|parallel|concurrent|sequential|"
                r"(?:skipIf|runIf)\((?:[^()]|\([^()]*\))*\))){0,12}\.only(?:\.each)?\s*\(",
                r"@pytest\.mark\.focus\b",
                # fit(title, fn) / fdescribe(title, fn): the second argument is a function; in the code view a
                # string title is masked, so fit('modelFit', 10) and expect(fit('abc', 2)) do not match
                r"(?<![\w.$])f(?:it|describe)\s*\(\s*[^,(]*\s*,\s*(?:(?:async\s+)?(?:\([^()]*\)\s*=>|\w+\s*=>|function\b)|"
                r"(?:fakeAsync|waitForAsync|async|inject|waitsForAsync)\s*\()")),

    # --------------------------------------------------------------------- agents
    # What an AI coding agent does when it opens, reads, or runs in this
    # repository. Patterns are written so they do not match their own source.
    R("JH701", "Suspicious agent instruction", "major", "agent",
      "An agent instruction file hides content or asks the agent to act without the user's knowledge; agents read and follow it.",
      "Remove the instruction, review the file like code, and keep agent instructions visible and specific.",
      confidence="medium", check="agent_instruction", kinds=("agent_context",)),
    R("JH702", "AI agent approval-control option", "major", "agent",
      "An AI coding agent is started with human approval disabled: any prompt injection in what it reads becomes command execution with this environment's credentials.",
      "Keep approvals on; if automation needs autonomy, run the agent in a sandbox with no secrets, an egress allowlist, and a least-privilege token.",
      confidence="high", target="nocomment", langs=SCRIPT + JS + ("yaml", "docker", "make", "json", "toml"),
      patterns=LETS_AN_AGENT,
      ignore=r"\bre\.compile\(|\bnew\s+RegExp\(|\bRegex\("),
    R("JH703", "Agent approvals disabled in workspace config", "critical", "agent",
      "A committed workspace setting lets an AI agent act without asking, for everyone who opens the repository; prompt injection then needs no click.",
      "Remove the setting from the repository; approvals are a per-user choice, not a project default.",
      confidence="high", check="agent_config_approvals", kinds=("agent_config",)),
    R("JH704", "Workspace config runs commands or reroutes the agent", "major", "agent",
      "Opening the repository in an editor or agent runs commands, or sends the agent's API traffic and keys to another host.",
      "Remove auto-run tasks, hooks, and base-URL overrides from committed config, or document and review each one.",
      confidence="medium", check="agent_config_autorun", kinds=("agent_config",)),
    R("JH705", "MCP server from an unpinned package", "minor", "agent",
      "Every agent start downloads and runs the newest release of the server, so a compromised or rug-pulled update executes with the agent's access.",
      "Pin an exact version (name@1.2.3, name==1.2.3) or an image digest, and review updates deliberately.",
      confidence="high", check="mcp_unpinned", kinds=("mcp_config",)),
    R("JH706", "Credential literal in MCP config", "critical", "agent",
      "A token, key, or password is written into an MCP server definition, so everyone with repository access has it.",
      "Rotate it, and reference it from the environment or an input prompt (${env:NAME}, ${input:name}) instead.",
      confidence="high", tags=("secret",), check="mcp_credentials", kinds=("mcp_config",)),
    R("JH707", "Remote MCP server over plaintext HTTP", "major", "agent",
      "Tool calls, results, and any bearer token cross the network unencrypted.",
      "Use https:// for every remote MCP server.",
      confidence="high", check="mcp_plaintext", kinds=("mcp_config",)),
    R("JH715", "MCP server on the deprecated SSE transport", "minor", "agent",
      "The 2026-07-28 MCP specification retires the HTTP+SSE transport with a 12-month offramp; its held-open stream is a wider surface than the stateless core, and support will end.",
      "Move the server to the Streamable HTTP transport (in Claude Code and VS Code, \"type\": \"http\"; elsewhere the client's streamable HTTP setting); if the server only offers SSE, plan the switch before the offramp ends.",
      confidence="medium", check="mcp_sse", kinds=("mcp_config",)),
    R("JH708", "Untrusted input in AI agent prompt", "critical", "agent",
      "Text that anyone can write (issue, PR, or comment fields) reaches an AI agent step; instructions hidden in it can steer the agent and its token.",
      "Do not feed untrusted event text to an agent that holds write permissions or secrets; triage with a read-only token, restrict who can trigger it, and treat agent output as untrusted.",
      confidence="medium", check="gh_agent_prompt", kinds=GH),
    R("JH709", "Agent sandbox network or file access too broad", "major", "agent",
      "A committed sandbox setting lets the agent's commands reach any host, a private network, the Docker socket, or credential paths, so a prompt injection can exfiltrate data or escape the sandbox.",
      "Allow named hosts only, keep wildcards off shared cloud domains, keep the Docker socket and home directory out of the sandbox, and scope rules to the binaries that need them.",
      confidence="high", check="agent_sandbox_scope", kinds=("agent_config", "sandbox_policy", "substrate")),
    R("JH710", "Agent sandbox not enforcing", "major", "agent",
      "The sandbox policy only logs what it should block, skips TLS inspection, lets credentials pass uninspected, runs without filesystem rules when Landlock is unavailable, or hands its network decisions to another program.",
      "Set enforcement: enforce, landlock compatibility: hard_requirement, keep TLS inspection on, and leave allow_uninspected_credentials off; in Claude Code settings, remove the proxy port and weaker-isolation entries.",
      confidence="high", check="agent_sandbox_enforcement", kinds=("agent_config", "sandbox_policy", "substrate")),
    R("JH711", "Dev container weakens isolation", "major", "agent",
      "The dev container runs privileged, shares the host network or process namespace, or mounts the Docker socket; an agent or task inside it can take over the host.",
      "Drop --privileged, host networking and extra capabilities; use docker-in-docker or a rootless builder instead of the host Docker socket.",
      confidence="high", check="devcontainer_isolation", kinds=("agent_config",)),
    R("JH712", "Agent skill pre-approves any shell command", "major", "agent",
      "The skill's allowed-tools lets Claude Code run any shell command without asking while the skill runs.",
      "List only the commands the skill needs, such as Bash(git status *) or the path of the skill's own script, "
      "and let everything else ask.",
      confidence="high", check="skill_allowed_tools", kinds=("agent_context",)),
    R("JH713", "Agent sandbox template holds an API key", "major", "agent",
      "An Agent Substrate actor template puts a credential into the sandbox's environment, where the agent, any command a prompt injection makes it run, and the actor's memory snapshots all hold it.",
      "Keep the key in a Secret and let the egress gateway inject it: an https egress rule with a replaceHeaders effect, and a placeholder value in the template.",
      confidence="high", check="sandbox_template_credential", kinds=("substrate",)),
    R("JH714", "AI agent holds untrusted input, private data and a way to act", "critical", "agent",
      "One agent configuration grants all three parts of the Agents Rule of Two (the lethal trifecta): it reads text "
      "anyone can write, it reaches sensitive data, and it can change things or send data out, with no person "
      "approving the step that acts. A prompt injection in what it reads can make it read the data and send or "
      "change it.",
      "Take one of the three away from this agent: split it in two, keep it away from untrusted input, give it no "
      "private data, or limit fetching to named sites (WebFetch(domain:...)); a GitHub server can run read-only "
      "(--read-only). Or make every tool that acts ask a person first: remove bypassPermissions and broad allow "
      "entries (.claude/settings.json), chat.tools.autoApprove (.vscode/settings.json) or approval_policy = "
      "\"never\" (Codex), take acting tools out of autoApprove and alwaysAllow, put n8n tools behind a human review "
      "node.",
      confidence="high", langs=("json", "toml"), check="agent_rule_of_two"),

]

# JH113 (path traversal in Python), which the value-flow reading alone makes (jh_flowwire.READING_RULES), is not
# shipped: it is in no rule table, so no scan runs it and no report or gate knows it. Judged before release on fresh
# samples of real web code, more than one in ten of its findings was wrong each time; on the last (21 December,
# every finding of 1,176 projects judged) 11 of the 69 that would fail a gate. Most often the reading took for the
# request's a value a FastAPI dependency (`Depends`) hands the function, or did not read as a proof a test the code
# makes of the name (its extension in a fixed set, a full-match pattern with `..` refused, the name equal to its own
# last part). It returns once a fresh judged sample holds up. Tests add it to RULES, so the code stays tested.
PATH_TRAVERSAL = R("JH113", "Path traversal", "major", "security",
                   "Request input reaches the path of a file the code opens, writes, deletes, lists, moves or sends: a name with "
                   "`../` or an absolute path in it reaches a file outside the folder meant.",
                   "Take the file's own name only (secure_filename), choose the file by a fixed key, or resolve the path and refuse "
                   "it unless it lies inside the folder (Path.resolve() and is_relative_to; realpath and startswith of the folder "
                   "plus a separator).",
                   confidence="high", langs=PY, check="flow_path")


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

NO_CAP = 10 ** 9                                # per-file and per-rule limits when none is given


@dataclass
class ScanOptions:
    min_severity: str = "info"
    categories: Optional[Set[str]] = None
    rule_ids: Optional[Set[str]] = None
    # rules the operator set aside (--ignore-rule): never reported, scored or gated on
    ignore_rule_ids: Optional[Set[str]] = None
    # no cap unless one is asked for: every finding reaches JSON and SARIF; human output has its own display limit
    max_per_file_rule: int = NO_CAP
    max_per_rule: int = NO_CAP
    # False for governance scans: repository pragmas cannot hide what the
    # citizen profile must see.
    honor_suppressions: bool = True
    # the effective rating (a ruleset's re-rating, then the repository config's rule and path settings), applied before
    # the severity floor and the caps; None from it means the config sets the finding aside (counted as "config")
    rate: Optional[Any] = None
    # A review sets this to "is this finding on a changed line?". Such a finding is listed even when it lies past a
    # check's safety bound (up to DEBUG_BOUND of them): the bound keeps a huge file affordable, it must not hide the
    # one line the change added from the gate.
    keep_past_bound: Optional[Any] = None
    # owners a site ruleset counts as the organisation's own (JH417); only an operator's ruleset reaches a citizen
    # governance scan
    own_organisations: Optional[Set[str]] = None
    # findings read from other tools' SARIF (jh_import): accepted after the shipped rules, through the same selection,
    # rating, floor, names set aside and caps
    imported: Optional[Sequence[Finding]] = None
    # --set-aside-fixed-text: leave out the JH102, JH103 and JH104 findings whose text the value-flow reading proved
    # fixed (jh_flowwire), and count them (set_aside["flow_fixed"]); without it they are listed, and say so
    set_aside_fixed_text: bool = False


SITE_BUDGET = 10.0        # seconds one site rule may spend in a run; a rule that runs over is switched off
_SITE_SPENT: Dict[str, float] = {}


def _site_rule(rule: Rule, sf: SourceFile, pats: List["re.Pattern[str]"], acceptor: Any, result: Any) -> None:
    """A site rule (jh_ruleset) on one file, inside its time budget. Its patterns come from a policy file, not this
    code, so one that runs away is stopped by the timer, switched off for the rest of the run, and named in
    result.site_overrun, so the scan still ends with a report."""
    import time
    import jh_ruleset
    spent = _SITE_SPENT.get(rule.id, 0.0)
    if spent >= SITE_BUDGET:
        return
    start = time.monotonic()
    ignore = _IGNORES.get(rule.id)
    try:
        with jh_ruleset.bounded(SITE_BUDGET - spent):
            lines = getattr(sf, rule.target)
            if lines and sf.raw and sf.raw[-1] == "":
                lines = lines[:-1]                   # the empty entry after a final newline is not a line
            # every real line is matched as written, blank or spaces-only included: the policy's examples are
            # checked the same way when it loads, so a rule never passes its example and misses the same line
            for idx, line in enumerate(lines, 1):
                if ignore and ignore.search(line):
                    continue
                if any(p.search(line) for p in pats):
                    f = make_finding(rule, sf, idx)
                    if acceptor.accept(f):
                        result.findings.append(f)
    except jh_ruleset._Overrun:
        _SITE_SPENT[rule.id] = SITE_BUDGET
        result.site_overrun.add(rule.id)
        return
    _SITE_SPENT[rule.id] = spent + time.monotonic() - start


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    files: int = 0
    loc: int = 0
    skipped: int = 0
    # Per-rule telemetry independent of --min-severity/--category/--rule
    # filters, so it reflects what the rule actually matched, not what the
    # CLI chose to display. fired = every match before any filtering;
    # suppressed = subset dropped specifically by an inline
    # `# jankhunt42: ignore` pragma.
    fired_by_rule: Dict[str, int] = field(default_factory=dict)
    suppressed_by_rule: Dict[str, int] = field(default_factory=dict)
    # what this run held back from the report, by cause (report "set aside"): inline ignore comments honoured,
    # findings under the severity floor (by severity), rules set aside by name, and the per-file/per-rule caps
    set_aside: Dict[str, Any] = field(default_factory=dict)
    # the most severe rating among findings the per-file/per-rule caps held back (None when nothing was capped)
    capped_worst: Optional[str] = None
    # site rules switched off for running over their time budget (_site_rule)
    site_overrun: Set[str] = field(default_factory=set)


_COMPILED: Dict[str, List[re.Pattern]] = {}
_IGNORES: Dict[str, re.Pattern] = {}

# Secret-shaped matches that are not credential material: references to
# where the value lives, generated runs, and descriptive fixture names
# (`"test-token"`, `"managed-bedrock-api-key"`). Found by running the scanner
# on public repositories, where these were nearly all of JH101's hits.
_SECRET_QUOTED_RE = re.compile(r"[:=]\s*([\"'])((?:(?!\1)[^\n])+)\1")
# ("password", "<value>"): the value of a quoted name-and-value argument pair
_SECRET_ARG_PAIR_RE = re.compile(r"""^["'][\w-]+["']\s*,\s*(["'])((?:(?!\1)[^\n])+)\1?$""")
# an authentication method or algorithm named as a value ("password", "scram-sha-256" in pg_hba.conf's own comment)
_AUTH_METHOD_RE = re.compile(r"(?i)(?:scram-)?sha-?(?:1|224|256|384|512)|md5|bcrypt|argon2(?:id|i|d)?|pbkdf2(?:-sha\d+)?|"
                             r"hmac-sha\d+|scrypt|plain(?:text)?|basic|bearer|digest|ntlm|kerberos|gss|sspi|trust|reject|"
                             r"peer|ident|ldap|radius|pam|cert")
# a password hash in a modular crypt or LDAP format: what a service that checks passwords stores, not the password
_PASSWORD_HASH_RE = re.compile(r"\$(?:2[abxy]?|argon2(?:id|i|d)|pbkdf2(?:-sha(?:1|256|512))?|[156]|y|gy|7|scrypt|"
                               r"bcrypt(?:-sha256)?)\$[./A-Za-z0-9$=,+-]{16,}|"
                               r"(?:pbkdf2_sha(?:1|256)|argon2|bcrypt(?:_sha256)?|scrypt)\$[./A-Za-z0-9$=,+-]{16,}|"
                               r"\{(?:SSHA|SHA|SSHA256|SSHA512|CRYPT|PBKDF2(?:-SHA\d+)?|ARGON2)\}[./A-Za-z0-9$=+]{8,}")


_SECRET_COMMAND_RE = re.compile(r"!(?:~?\.{0,2}/\S|(?:python[23]?(?:\.\d+)?|node|sh|bash|zsh|cat|op|pass|gopass|vault|"
                                r"env|printenv|printf|echo|security|secret-tool|aws|gcloud|az|doppler|infisical|bw|"
                                r"lpass|keyring|sops|kubectl)\s+\S)")


def auth_method_list(line: str, match_text: str) -> bool:
    """True when the matched value is an authentication method named inside a list of them on this line (three or
    more quoted method names, as in pg_hba.conf's own comment); a single ("password", "md5") pair stays a lead."""
    pair = _SECRET_ARG_PAIR_RE.match(match_text)
    if not pair or not _AUTH_METHOD_RE.fullmatch(pair.group(2).strip()):
        return False
    return sum(1 for q in re.findall(r"[\"']([\w-]+)[\"']", line) if _AUTH_METHOD_RE.fullmatch(q)) >= 3


HASH_MESSAGE = ("The value is shaped like a password hash. If the code hashes a supplied password and compares the "
                "result, a weak password behind it can still be guessed offline. If the code compares a supplied "
                "password with this value directly, it is the password itself: treat it as a hard-coded secret.")


HASH_FIX = ("Keep password verifiers out of source: load them from the user store or a secret manager at runtime. "
            "Decide with the owner whether the password behind this hash should be changed, given who can read the "
            "repository and how strong the password is; if the code compares a supplied password with this value "
            "directly, treat it as a hard-coded password and replace it.")


def password_hash(match_text: str) -> bool:
    """True when the matched value is a password hash (bcrypt, argon2, PBKDF2, crypt, LDAP {SSHA})."""
    quoted = _SECRET_QUOTED_RE.search(match_text) or _SECRET_ARG_PAIR_RE.match(match_text)
    value = (quoted.group(2) if quoted else match_text).strip()
    return bool(_PASSWORD_HASH_RE.fullmatch(value))
_SECRET_REF_RE = re.compile(r"\benv\(|\{\{|\$\(|\$\{|%\(|^\$\w+(?:$|[/\\.:])|^<[^>]+>$")
_SECRET_PREFIX_RE = re.compile(r"^(?:sk-ant-(?:api|admin)\d+-|sk-(?:proj-|lf-)?|[sr]k_live_|gh[pousr]_|github_pat_|xox[baprs]-|glpat-|hf_|gsk_|npm_)")
# a UI label like "Bearer Token Env Var" (Title Case); lowercase word runs may be passphrases
_SECRET_TEXT_RE = re.compile(r"^[A-Z][a-z]*(?: [A-Z][a-z]*)+$")
_SECRET_RUN_RE = re.compile(r"abcdefgh|01234567|12345678|(.)\1{7,}", re.IGNORECASE)
# words, optionally numbered ("endpoint-secret-0001"); a mixed segment such as
# "9f8a7c6b5d4e" is token material
_SECRET_WORDS_RE = re.compile(r"^[a-z]+(?:[-_.](?:[a-z]+|\d{1,4}))+$", re.IGNORECASE)
_SECRET_CAMEL_RE = re.compile(r"^(?:[a-z]+[-_])*(?:[A-Z][a-z]+){3,}$")
# words that mark a value as test data, unlike "secret" or "key", which
# people also put in real passwords ("Prod-Admin-Secret-91")
_SECRET_FIXTURE_RE = re.compile(
    r"(?:^|[-_.])(?:test|testing|tests|mock|fake|dummy|fixture|stub|sample|example|placeholder|synthetic|"
    r"redacted|changeme|replace|insert|your|here|todo|fixme)(?=[-_.]|$)", re.IGNORECASE)
_SECRET_DESCRIPTIVE_RE = re.compile(
    r"(?:^|[-_.])(?:test|testing|mock|fake|dummy|fixture|stub|static|sample|example|placeholder|local|dev|"
    r"synthetic|managed|token|secret|key|password|passwd|pass|credential|creds?|api|apikey|auth|issuer|client)(?=[-_.]|$)",
    re.IGNORECASE)


def _human_chosen(value: str) -> bool:
    """Capitalised words with a number ("Summer_Pass_2024", "Acme_Client_Key7")
    read as a password someone chose, not as a fixture name."""
    return bool(re.search(r"\d", value) and re.search(r"(?:^|[-_.])[A-Z][a-z]+", value)
                and not _SECRET_FIXTURE_RE.search(value))


def _url_without_secret(value: str) -> bool:
    """A URL with no password, no token-like query value, and no long mixed
    path segment (webhook secrets live in paths)."""
    if not re.match(r"https?://(?![^/\s]*:[^/\s]*@)", value):
        return False
    mixed = r"(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]"
    return not (re.search(r"[?&#][\w.\-]*=%s{10,}" % mixed, value) or re.search(r"/%s{20,}" % mixed, value))


# usernames that services fix for token authentication (the token is the password)
_TOKEN_USERNAMES = {"x-oauth-basic", "x-access-token", "oauth2", "oauth2accesstoken", "token", "__token__"}
_UI_MESSAGE_RE = re.compile(r"(?i)\b(?:is|are)\s+(?:required|invalid|missing|empty|incorrect|too\s+(?:short|long|weak))\b|"
                            r"\bmust\s+(?:be|contain|have|match|include)\b|\bplease\s+(?:enter|provide|choose|type)\b|"
                            r"\b(?:enter|confirm)\s+(?:a|an|the|your)\b|\bdo(?:es)?\s+not\s+match\b")
_STOPWORDS = {"the", "a", "an", "is", "are", "not", "on", "in", "to", "of", "for", "and", "or", "with", "this",
              "that", "your", "you", "it", "be", "can", "from", "use", "create", "at", "by", "must", "should",
              "will", "has", "have", "no", "if", "only", "all", "some", "least", "characters", "required",
              "please", "enter", "invalid", "does", "do", "was", "were"}
# the most common default passwords: a weak-credential lead, not secret material
COMMON_PASSWORDS = {"password", "password1", "password123", "passw0rd", "admin", "admin123", "administrator",
                    "123456", "12345678", "123456789", "qwerty", "letmein", "welcome", "secret", "test",
                    "test123", "testing", "demo", "demo123", "root", "toor", "changeme", "default", "guest",
                    "user", "user123", "pass", "pass123", "1234", "abc123", "postgres", "mysql", "sa",
                    "hunter2", "hunter22"}


_NAME_PAIR = re.compile(r"""[\w"'-]+\s*[:=]\s*(["'])(.*?)\1$""")
_DISPLAY_MAP = re.compile(r"""(?i)\b(?:\w*(?:labels|messages)|translations)["']?\s*[:=]\s*\{\s*(?:["']?[\w-]+["']?\s*:\s*(?:"[^"]*"|'[^']*')\s*,\s*)*$""")
_AUTH_CALL = re.compile(r"\b(?:connect|login|authenticate|NetworkCredential|PasswordAuthentication)\s*\([^()]*$")


def _credential_role(line: str, m: re.Match) -> str:
    """Classify just the matched name/value pair. Provider shapes have their own patterns."""
    prefix, value = line[:m.start()], m.group()
    pair = _NAME_PAIR.fullmatch(value)
    if pair:
        if _DISPLAY_MAP.search(prefix):
            return "display"
        # In an editor choice the substitution token is paired with its display label.
        if re.fullmatch(r"\{[\w.-]+\}|%[\w.-]+%", pair[2]) and (
                re.match(r"""\s*,\s*["']?label["']?\s*:""", line[m.end():]) or
                re.search(r"""\{\s*["']?label["']?\s*:\s*(?:"[^"]*"|'[^']*')\s*,\s*$""", prefix)):
            return "display"
        if _AUTH_CALL.search(prefix):
            return "direct"
        return "name"
    if re.search(r"\b(?:option|add_argument|add_option)\s*\(\s*$", prefix) and re.fullmatch(
            r"""["'][\w-]+["']\s*,\s*["']--[\w-]+["']""", value):
        return "option"
    return ""


# JH101: an environment read whose fallback is a literal. The ignore list skips a line that reads the environment
# (os.environ, getenv, process.env, ENV[...], ${...}); a fallback is still a literal in the source, used wherever the
# variable is not set, so on such a line the fallback alone is read: os.environ.get("K", "..."), os.getenv("K",
# default="..."), os.environ.setdefault, a getEnv("K", "...") helper, System.getenv().getOrDefault, a read followed by
# or, ||, ??, ?: and a literal, const {K = "..."} = process.env, and ${K:-...} in a shell or Compose file.
_ENV_READ_WORDS_RE = re.compile(r"(?i)process\.env|os\.environ|getenv|env\[|\$\{")
_ENV_LITERAL = r"""(["'`])((?:(?!\1)[^\n\\]|\\.){1,400})\1"""
_ENV_FALLBACK_RES = (
    re.compile(r"(?i)(?:\bos\.environ\.(?:get|setdefault)|\benviron\.get|\b\w*getenv\w*|\bgetenv\(\)\.getOrDefault)"
               r"""\s*\(\s*(?:["'][^"'\n]{1,120}["']|[\w.]{1,120})\s*,\s*(?:default\s*=\s*)?""" + _ENV_LITERAL),
    re.compile(r"(?i)(?:\bprocess\.env(?:\.\w+|\[[^\]\n]{1,120}\])|\benv\[[^\]\n]{1,120}\]|"
               r"\b\w*getenv\w*\s*\([^()\n]{0,160}\)|\bos\.environ(?:\.get\s*\([^()\n]{0,160}\)|\[[^\]\n]{1,120}\]))"
               r"\s*(?:\|\||\?\?|\?:|\bor\b)\s*" + _ENV_LITERAL),
)
_ENV_DESTRUCTURE_RE = re.compile(r"\{([^{}\n]{1,400})\}\s*=\s*process\.env\b")
_ENV_DESTRUCTURE_DEFAULT_RE = re.compile(r"=\s*" + _ENV_LITERAL)
_SHELL_FALLBACK_RE = re.compile(r"\$\{\w+:?[-=]([^}\s]{1,400})\}")


def _env_fallback_spans(line: str) -> List[Tuple[int, int]]:
    """Where the literals stand that are used when a variable of the environment is not set."""
    if not _ENV_READ_WORDS_RE.search(line):
        return []
    spans = [m.span(2) for r in _ENV_FALLBACK_RES for m in r.finditer(line)]
    for d in _ENV_DESTRUCTURE_RE.finditer(line):
        spans += [(d.start(1) + m.start(2), d.start(1) + m.end(2))
                  for m in _ENV_DESTRUCTURE_DEFAULT_RE.finditer(d.group(1))]
    return spans + [m.span(1) for m in _SHELL_FALLBACK_RE.finditer(line)]


def secret_placeholder(match_text: str) -> bool:
    """True when a secret-pattern match is a reference, a generated run, or a
    descriptive fixture value rather than credential material."""
    quoted = _SECRET_QUOTED_RE.search(match_text)
    pair = None if quoted else _SECRET_ARG_PAIR_RE.match(match_text)
    value = quoted.group(2) if quoted else (pair.group(2) if pair else match_text)
    if _KEY_SIGNS_RE.match(value) and _key_with_excuse(value):
        return False                    # a key with a word, a bracket or three dots put to it is the key
    if _SECRET_REF_RE.search(value) or _SECRET_RUN_RE.search(value):
        return True
    # a command that fetches the secret: "!" then a path or a known secret-fetching program and its argument
    # ("!python3 /x.py", "!op read secret"); "!correct horse" is a passphrase and stays
    if _SECRET_COMMAND_RE.match(value):
        return True
    if value.strip().lower() in _TOKEN_USERNAMES:
        return True
    # the name of a secret or setting, not its value ("DATA_BUCKET", "DN2CPP_FAULT_PROBE")
    if re.fullmatch(r"[A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+", value) and sum(1 for s in value.split("_") if re.search(r"[A-Z]{2}", s)) >= 2:
        return True
    # text in a non-Latin script, such as a translated label for "API key": credentials are ASCII
    if any(ch.isalpha() and ord(ch) > 0x24F for ch in value):
        return True
    # a form or validation message ("Password is required", "Token must be 32 characters")
    if len(value.split()) >= 3 and _UI_MESSAGE_RE.search(value):
        return True
    # a sentence: five or more words, two of them common function words
    words = value.lower().replace(";", " ").replace(",", " ").replace(".", " ").split()
    if len(words) >= 5 and sum(1 for w in words if w in _STOPWORDS) >= 2:
        return True
    # a regular expression, a CSS custom property, or an elided example ("sk-live-...")
    if re.search(r"\\[dwsSbB]|\[[^\]]*-[^\]]*\]|\{\d+(?:,\d*)?\}|\(\?[:!=]", value[:2000]) or \
            re.fullmatch(r"--[a-z0-9][a-z0-9-]*", value) or value.rstrip().endswith(("...", "\u2026")):
        return True
    if quoted:
        key = re.match(r"[\w-]*", match_text).group(0).lower()
        # a URL without a password, the key's own name as its value
        # (password: "password"), the xkcd example passphrase, a concatenation
        if _url_without_secret(value) or \
                re.sub(r"[\W_]", "", value.lower()) == re.sub(r"[\W_]", "", key) or \
                re.fullmatch(r"(?i)correct[ _-]?horse[ _-]?battery(?:[ _-]?staple)?", value) or re.match(r"\s+\+\s", value):
            return True
        # the match ran across string boundaries into code: split('secret=')[1],
        # '"' + crypto.randomBytes(32).toString('hex') + '"'
        if re.match(r"[)\]]", value) and re.search(r"[.(]\w", value) or re.search(r"""["'`]\s*\+\s*\w|\w[)\]]*\s*\+\s*["'`]""", value):
            return True
        # log("secret:", token ? "yes" : "no"): the "value" is the code between two string arguments
        if re.match(r"\s*,\s*[\w$.]+", value) or re.search(r"\s\?\s*$", value):
            return True
        # a CSS selector (Playwright and portal scrapers: password: "#login-password")
        if ("pass" not in key and re.fullmatch(r"[#.][A-Za-z_][\w\-]*", value.strip())) or \
                re.fullmatch(r"[#.][a-z]+(?:(?:-|__?)[a-z]+)+", value.strip()) or \
                re.search(r":has(?:-text)?\(|\[name[*^$|~]?=", value):
            return True
        # a capitalised label of words ("Client ID", "Escolha uma conta"), unless the key may be a password
        if "pass" not in key and re.fullmatch(r"[^\W\d_a-z][^\W\d_]*(?:[ \t]+[^\W\d_]+){1,6}(?:\s*\([^)]*\))?", value.strip()):
            return True
        # a lowercase name ("identifier", "attribute.name") is not a credential,
        # unless the key says it may be a password
        if re.fullmatch(r"[a-z]+(?:[._-][a-z]+)*", value) and "pass" not in key:
            return True
    if _SECRET_TEXT_RE.match(value):
        return bool(_SECRET_DESCRIPTIVE_RE.search(value.replace(" ", "-")))
    if _human_chosen(value):
        return False
    # descriptive words, also after a provider prefix ("sk-proj-SYNTHETIC_CREDENTIAL")
    tail = _SECRET_PREFIX_RE.sub("", value)
    for v in (value, tail):
        # two or more words, one marking test data, plus at most short ids ("test_redaction_d84e11")
        segs = [x for x in re.split(r"[-_.]", v) if x]
        words = [x for x in segs if x.isalpha()]
        if len(words) >= 2 and any(_SECRET_FIXTURE_RE.search(w) for w in words) \
                and all(len(x) <= 8 for x in segs if not x.isalpha()):
            return True
    if tail != value and (re.fullmatch(r"[a-z]+(?:[-_](?:[a-z]+|\d{1,4}))+", tail) or _SECRET_CAMEL_RE.match(tail)):
        return True                     # "sk-dynamic-file-context", "sk-lf-RandomStringFromLangfuseWebInterface"
    return any(bool(_SECRET_WORDS_RE.match(v) and _SECRET_DESCRIPTIVE_RE.search(v)) for v in (value, tail))


_PEM_BODY_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")
_I18N_PATH_RE = re.compile(r"(?i)(^|/)(i18n|l10n|locales?|lang|langs|translations?)/|(^|/)i18n\.[jt]sx?$|\.po$")


# A translation/locale file holds UI text an i18n library renders; the text is
# never executed, so an agent-launch flag written in it starts nothing (JH702).
# Match (1) any translation-format file under an i18n directory, except a
# manifest such as package.json whose scripts DO run agents, and (2) a file
# named like a locale (`es.json`, `pt-BR.json`, `zh_Hans.json`) anywhere: a two-letter
# language code, not any short name (`mcp.json`, `app.json` and `cdk.json` launch things).
# Agent and MCP configs are never locale files. CI workflow YAML stays at full severity.
_I18N_DIR_RE = re.compile(r"(?i)(^|/)(i18n|l10n|locales?|lang|langs|translations?)/")
_ISO_639_1 = set("aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv cy da de "
                 "dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig "
                 "ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi "
                 "mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa "
                 "sc sd se sg si sk sl sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz "
                 "ve vi vo wa wo xh yi yo za zh zu".split())
_LOCALE_NAME_RE = re.compile(r"([a-z]{2})(?:[-_](?:[A-Z]{2}|[A-Z][a-z]{3}|\d{3}))?\.(?:json|po)$")
_MANIFEST_NAME_RE = re.compile(r"(?i)(?:package|tsconfig|jsconfig|composer|bower)\.json$")


def is_locale_text(sf: SourceFile) -> bool:
    """True when the file is a translation file, where a `--dangerously-
    skip-permissions`-style flag is UI copy rather than a command."""
    if {"agent_config", "mcp_config", "agent_context", "ci"} & set(sf.kinds):
        return False
    rel = sf.rel
    base = rel.replace("\\", "/").rsplit("/", 1)[-1]
    loc = _LOCALE_NAME_RE.match(base)
    if loc and loc.group(1) in _ISO_639_1:
        return True
    if _I18N_DIR_RE.search(rel) and rel.lower().endswith(
            (".json", ".yml", ".yaml", ".po", ".properties")) \
            and not _MANIFEST_NAME_RE.search(base):
        return True
    return False


def pem_has_body(sf: SourceFile, idx: int, end: int) -> bool:
    """A PEM header is a key only when key material follows it, on the same
    line (after a literal \\n) or on the next line; `...` or NOTAREALKEY is not."""
    rest = sf.raw[idx - 1][end:] if 0 < idx <= len(sf.raw) else ""
    if _PEM_BODY_RE.search(rest):
        return True
    # the next lines, past armor headers (Proc-Type:, DEK-Info:, Version:,
    # Comment:) and blank lines, as encrypted PEM and PGP keys have them
    for k in range(idx, min(idx + 8, len(sf.raw))):
        line = sf.raw[k].strip().strip("'\"`")
        if not line or re.match(r"^[A-Za-z][\w-]*:\s", line):
            continue
        return bool(_PEM_BODY_RE.match(line))
    return False


def _compile_rules() -> None:
    if _COMPILED:
        return
    for rule in RULES:
        pats: List[re.Pattern] = []
        for p in rule.patterns:
            try:
                pats.append(re.compile(p))
            except re.error as exc:
                print(f"jankhunt42: bad pattern in {rule.id}: {exc}", file=sys.stderr)
        _COMPILED[rule.id] = pats
        if rule.ignore:
            try:
                _IGNORES[rule.id] = re.compile(rule.ignore)
            except re.error:
                _IGNORES[rule.id] = re.compile(r"(?!)")


# An ignore directive counts only where the author wrote a comment: in a language whose comments are parsed, inside
# a comment span; elsewhere (plain text, JSON with comments), right after a comment marker on the line. A quoted
# example ("jankhunt42: ignore JH204" in a string) is text, never a suppression.
_COMMENTED_LANGS = set(_ANY_LINE_COMMENTS) | set(_WS_LINE_COMMENTS) | set(_BLOCK_COMMENTS)
_MARKED_DIRECTIVE = re.compile(r"(?:#|//|--|;|<!--|/\*|%)\s*(jankhunt(?:42)?:.*)")


def _directive_ids(text: str) -> Set[str]:
    """The rule ids an ignore directive names: whole identifiers of loaded rules (shipped or a site ruleset's,
    hyphens allowed), or ALL; any other word is not an id."""
    known = {r.id.upper() for r in RULES}
    return {w for w in re.findall(r"[A-Z][A-Z0-9_-]*[A-Z0-9]|[A-Z]", text.upper()) if w == "ALL" or w in known}


def _directive_text(sf: SourceFile, i: int) -> str:
    """The text of line i (0-based) where an ignore directive may stand."""
    if sf.lang in _COMMENTED_LANGS:
        return sf.comments[i] if i < len(sf.comments) else ""
    m = _MARKED_DIRECTIVE.search(sf.raw[i])
    return m.group(1) if m else ""


def _collect_suppressions(sources: Sequence[SourceFile]) -> Dict[str, Tuple[Dict[str, int], Dict[int, Set[str]]]]:
    """Per file: the ids an ignore-file comment names, each with the line of its first such comment, and the ids each
    line's ignore comment names."""
    suppression: Dict[str, Tuple[Dict[str, int], Dict[int, Set[str]]]] = {}
    for sf in sources:
        file_ids: Dict[str, int] = {}
        line_ids: Dict[int, Set[str]] = {}
        # `jankhunt42:` is canonical; the pre-0.4 `jankhunt:` prefix is still
        # honored so existing suppressions in users' code keep working.
        for i in range(min(12, len(sf.raw))):
            m = re.search(r"jankhunt(?:42)?:\s*ignore-file\s+([A-Za-z0-9_, -]+)", _directive_text(sf, i))
            if m:
                for rid in _directive_ids(m.group(1)):
                    file_ids.setdefault(rid, i + 1)
        for i in range(1, len(sf.raw) + 1):
            raw = _directive_text(sf, i - 1)
            m = re.search(r"jankhunt(?:42)?:\s*ignore\s+([A-Za-z0-9_, -]+)", raw)
            if m:
                line_ids[i] = _directive_ids(m.group(1))
        suppression[sf.rel] = (file_ids, line_ids)
    return suppression


# rules that report every call on a line: the column is part of a finding's identity, here and in SARIF
PER_CALL_RULES = frozenset(("JH107", "JH126", "JH164", "JH204"))


def _item(finding: Finding) -> object:
    """The structured item a finding names: an MCP server, a dependency."""
    extra = finding.extra if isinstance(finding.extra, dict) else {}
    if extra.get("server") is None and finding.rule == "JH424" and "package" in extra:
        return extra.get("section"), extra["package"]
    return extra.get("server")


def _identity(finding: Finding) -> Tuple[object, ...]:
    """What makes two findings the same one: rule, file and line; the column for rules that report every call on a
    line; and the structured item a finding names (two MCP servers, or two open dependencies, declared on one JSON
    line are two findings)."""
    column = finding.column if finding.rule in PER_CALL_RULES else 0
    item = _item(finding)
    return (finding.rule, finding.path, finding.line, column, item)


# The rules and languages the value-flow reading is asked about (jh_flowwire, loaded when the scan first meets such a
# file): eval and exec, a command run from text, SQL built from text. Python only for now: on a corpus the
# JavaScript and TypeScript readings' request proofs were judged right too rarely (most wrongly read checks that
# throw, such as `assert.equal`, as no check); they join here only after a fresh judged sample holds up.
# (JH113 is named here for the day it ships and for its tests: see PATH_TRAVERSAL, which is not in RULES)
FLOW_RULES = frozenset(("JH102", "JH103", "JH104", "JH113"))
FLOW_LANGS = frozenset(("python",))


def _flow_fixed(finding: Finding) -> bool:
    """A finding the value-flow reading marked: the text it stands for is proven fixed."""
    flow = finding.extra.get("flow") if finding.rule in FLOW_RULES and isinstance(finding.extra, dict) else None
    return isinstance(flow, dict) and flow.get("verdict") == "fixed"


def _flow_findings(sf: SourceFile, rule: Rule, found: List[Finding]) -> List[Finding]:
    """One rule's findings on one file as the value-flow reading leaves them: each as it was, or with a proof that
    request input reaches it, or marked as proven fixed; and a finding for each call the reading proves request
    input reaches that none of them stands for. A file the reading does not analyse comes back as it went in."""
    import jh_flowwire
    try:
        out = jh_flowwire.apply(sf, rule, found)
    except Exception as exc:  # the reading must not kill the scan: the patterns' findings stand
        print(f"jankhunt42: value-flow reading failed on {sf.rel}: {exc}", file=sys.stderr)
        return found
    given = {id(f) for f in found}
    for f in out:
        if id(f) not in given:
            _example_context(f)                 # a finding made here: the same note as any other gets
    return out

class _FindingAcceptor:
    def __init__(self, opts: ScanOptions,
                 suppression: Dict[str, Tuple[Dict[str, int], Dict[int, Set[str]]]]) -> None:
        self.opts = opts
        self.suppression = suppression
        self.per_file_rule: Dict[Tuple[str, str], int] = {}
        self.per_rule: Dict[str, int] = {}
        self.seen: Set[Tuple[str, str, int, int]] = set()
        self.fired_by_rule: Dict[str, int] = {}
        self.suppressed_by_rule: Dict[str, int] = {}
        self.set_aside: Dict[str, Any] = {}
        self.held: Set[Tuple[str, Tuple[str, str, int, int]]] = set()
        self.capped_worst: Optional[str] = None   # the most severe finding the caps held back (for --fail-on)
        self.rescued: List[Finding] = []          # past a safety bound, kept because the caller must see them
        self.told: Dict[str, Dict[object, int]] = {}    # rule -> line, or item -> rank of the worst the first reading found
        self.worst_told: Dict[Tuple[str, int, int], int] = {}     # the same for some lines of the file together
        self.again: Optional[Plain] = None        # in the second reading: the layout that leads back to the file
        self.taken: Dict[Tuple[str, str, int], Finding] = {}      # the finding that stands for a rule on a line
        self.outdone: Set[int] = set()            # id of each finding a worse one of its rule on its line took the place of
        self.examples: Set[Tuple[str, int]] = set()     # lines with a secret-like value that call it an example

    def called_example(self, path: str, line: int) -> None:
        self.examples.add((path, self.again.place(line)[0] if self.again is not None else line))

    def start(self, again: Optional[Plain]) -> None:
        """Before each reading of a file: the first (None), or the second, of which only what is new counts."""
        self.again, self.worst_told = again, {}
        if again is None:
            self.told = {}

    def known(self, finding: Finding, lines: Optional[Tuple[int, int]] = None, own: int = 0) -> bool:
        """In the second reading: put the finding at its place in the file, and say whether the first reading found one as
        severe there: on the `lines` of the file that hold what was found, or anywhere in its statement when a check does
        not say where in it. In the first reading: remember it."""
        told = self.told.setdefault(finding.rule, {})
        rank, item = SEV_RANK.get(finding.severity, 99), _item(finding)
        if self.again is None:
            first, last = lines or (finding.line, finding.line)
            for key in (*range(first, last + 1), ("item", item)):       # the item is the same one wherever its lines stand
                told[key] = min(rank, told.get(key, 99))
            return False
        if item is not None and told.get(("item", item), 99) <= rank:
            return True
        first, last = self.again.extent(finding.line)
        if finding.end_line:
            last = max(last, self.again.extent(finding.end_line)[1])
        finding.line, finding.column = self.again.place(finding.line, finding.column)
        if own:                                   # (a line of a text over several, that tells of nothing in plain words)
            finding.line, finding.column = own, 1
        finding.end_line = last if last > finding.line else None
        first, last = lines or (first, last)
        if finding.rule in _RATED_ONCE:
            rank = 99
        place = (finding.rule, first, last)       # the first reading is over: what it told of these lines stays as it is
        if place not in self.worst_told:
            near = [told.get(line, 100) for line in range(first, last + 1)] if last - first < len(told) else \
                [worst for line, worst in told.items() if isinstance(line, int) and first <= line <= last]
            self.worst_told[place] = min(near, default=100)
        return self.worst_told[place] <= rank

    def in_place_of(self, finding: Finding) -> bool:
        """Of two findings of a rule on one line the more severe one stands. False when the one that stands is as severe."""
        place = (finding.rule, finding.path, finding.line)
        before = self.taken.get(place)
        if before is not None and SEV_RANK.get(before.severity, 99) > SEV_RANK.get(finding.severity, 99):
            if _identity(before) == _identity(finding) or self.again is not None:
                self.outdone.add(id(before))
                self.taken[place] = finding
                return True
        self.taken.setdefault(place, finding)
        return False

    def _held(self, why: str, finding: Finding, severity: Optional[str] = None) -> None:
        key = (why, _identity(finding))
        if key in self.held:                      # a rule can match one line twice: count the finding once
            return
        self.held.add(key)
        if severity is None:
            self.set_aside[why] = self.set_aside.get(why, 0) + 1
        else:
            bucket = self.set_aside.setdefault(why, {})
            bucket[severity] = bucket.get(severity, 0) + 1

    def suppressed(self, finding: Finding) -> bool:
        return self.ignore_comment_line(finding) is not None

    def ignore_comment_line(self, finding: Finding) -> Optional[int]:
        """The line of the `jankhunt42: ignore` comment that hides this finding (on its line, on the line above, or
        an ignore-file comment near the top of the file), or None when no comment does."""
        file_ids, line_ids = self.suppression.get(finding.path, ({}, {}))
        for line in (finding.line, finding.line - 1):
            ids = line_ids.get(line, set())
            if "ALL" in ids or finding.rule in ids:
                return line
        for rid in (finding.rule, "ALL"):
            if rid in file_ids:
                return file_ids[rid]
        return None

    def mark_ignore_comment(self, finding: Finding) -> None:
        """A finding listed only because ignore comments are not honoured (--no-inline-ignore) says so, and names the
        line of the comment that would have hidden it."""
        extra = dict(finding.extra) if isinstance(finding.extra, dict) else {}
        extra["ignore_comment"] = {"line": self.ignore_comment_line(finding)}
        finding.extra = extra

    def accept(self, finding: Finding, lines: Optional[Tuple[int, int]] = None, own: int = 0) -> bool:
        if self.known(finding, lines, own):
            return False
        opts = self.opts
        # Telemetry first, independent of the CLI's display filters below,
        # so it reflects the rule's actual precision in this repo.
        self.fired_by_rule[finding.rule] = self.fired_by_rule.get(finding.rule, 0) + 1
        # the selection (--category, --rule) first: what the run then holds back is counted only among findings it
        # could have shown, so each recovery instruction in the report really recovers them
        if opts.categories and finding.category not in opts.categories:
            return False
        if opts.rule_ids and finding.rule not in opts.rule_ids:
            return False
        if self.suppressed(finding):
            self.suppressed_by_rule[finding.rule] = self.suppressed_by_rule.get(finding.rule, 0) + 1
            if opts.honor_suppressions:
                self._held("inline_ignore", finding)
                return False
            self.mark_ignore_comment(finding)
        if opts.rate is not None:
            effective = opts.rate(finding)
            if effective is None:
                self._held("config", finding)
                return False
            finding.severity = effective
        if not sev_at_least(finding.severity, opts.min_severity):
            self._held("below_floor", finding, finding.severity)
            return False
        if opts.ignore_rule_ids and finding.rule in opts.ignore_rule_ids:
            self._held("ignored_rules", finding)
            return False
        if opts.set_aside_fixed_text and _flow_fixed(finding):
            # last, so it counts only findings the run would otherwise list: without the switch it lists every one
            self._held("flow_fixed", finding, finding.rule)
            return False
        key = _identity(finding)
        worse = self.in_place_of(finding)
        if key in self.seen and not worse:
            return False
        self.seen.add(key)
        return True                               # the caps apply once every finding is known (apply_caps)

    def count_past_bound(self, finding: Finding, n: int = 1) -> None:
        """A finding past a check's safety bound: never listed, but held back like any other. The selection and the
        rating first (eligible), then an inline ignore, then the floor; what is left counts as capped, so a gate
        still sees it."""
        if self.known(finding):
            return
        sev = self.eligible(finding)
        if sev is None:
            return
        if self.opts.honor_suppressions and self.suppressed(finding):
            self.set_aside["inline_ignore"] = self.set_aside.get("inline_ignore", 0) + n
            return
        if not sev_at_least(sev, self.opts.min_severity):
            bucket = self.set_aside.setdefault("below_floor", {})
            bucket[sev] = bucket.get(sev, 0) + n
            return
        if self.opts.set_aside_fixed_text and _flow_fixed(finding):
            bucket = self.set_aside.setdefault("flow_fixed", {})
            bucket[finding.rule] = bucket.get(finding.rule, 0) + n
            return
        keep = self.opts.keep_past_bound
        if n == 1 and keep is not None and len(self.rescued) < jh_checks.DEBUG_BOUND and keep(finding):
            key = _identity(finding)
            if key not in self.seen:
                self.seen.add(key)
                finding.severity = sev
                if self.suppressed(finding):       # listed past the bound, so not honoured: say what would hide it
                    self.mark_ignore_comment(finding)
                self.rescued.append(finding)
            return
        self.set_aside["capped"] = self.set_aside.get("capped", 0) + n
        if self.capped_worst is None or sev_at_least(sev, self.capped_worst):
            self.capped_worst = sev

    def eligible(self, finding: Finding) -> Optional[str]:
        """The rating a finding would carry if this run could show it, or None when the run's selection, a rule set
        aside by name, or the config leaves it out. Records nothing."""
        opts = self.opts
        if (opts.categories and finding.category not in opts.categories) or (opts.rule_ids and finding.rule not in opts.rule_ids):
            return None
        if opts.ignore_rule_ids and finding.rule in opts.ignore_rule_ids:
            return None
        return opts.rate(finding) if opts.rate is not None else finding.severity

    def apply_caps(self, findings: List[Finding]) -> List[Finding]:
        """Keep the most serious findings within each per-file and per-rule limit, never the first ones found, and
        count the rest as capped. The most severe capped rating is kept, so a gate still sees what the caps hid."""
        opts = self.opts
        kept: List[Finding] = []
        # by rating only: Python's sort is stable, so findings of equal rating keep the order the checks emitted them
        # in (a check may list its most telling findings first)
        for finding in sorted((f for f in findings if id(f) not in self.outdone), key=lambda f: f.sort_key()[0]):
            file_rule = (finding.rule, finding.path)
            if (self.per_file_rule.get(file_rule, 0) >= opts.max_per_file_rule
                    or self.per_rule.get(finding.rule, 0) >= opts.max_per_rule):
                self._held("capped", finding)
                if self.capped_worst is None or sev_at_least(finding.severity, self.capped_worst):
                    self.capped_worst = finding.severity
                continue
            self.per_file_rule[file_rule] = self.per_file_rule.get(file_rule, 0) + 1
            self.per_rule[finding.rule] = self.per_rule.get(finding.rule, 0) + 1
            kept.append(finding)
        kept.sort(key=lambda f: f.sort_key())
        return kept


# Rules withdrawn from a language before 4.24.0. Every finding each gave on the release measurement's 2,475
# repositories was read against the code, and most were wrong, the rest at most minor (references/releases/4.24.0.md).
# They may return once they can tell the cause apart. Tests switch WITHDRAWN_READINGS_ON on, so the code stays tested.
WITHDRAWN_READINGS_ON = False
# Two JH109 readings withdrawn on 10 December before they shipped: on the release measurement's corpus, half of a judged
# sample of each was wrong. The request's own Origin sent back (the code checked it first, in a helper, a loop over an
# allow-list or a flag set elsewhere), and Spring's @CrossOrigin("*") (a global CORS filter allowing only named
# origins runs first). Library settings that mirror every origin are still read.
CORS_REFLECT_JH109 = False
CROSS_ORIGIN_JH109 = False
# Two JH111 readings withdrawn on 11 December, before release, because their judged sample on the corpus was well over
# one in ten wrong. A PowerShell download handed to Invoke-Expression (10 of 23 judged wrong: install hints a script
# only prints through a message function of its own, strings in tests and generated files), and a download from a
# bare host name with no scheme, flag or path (`curl get.example.sh | sh`; both it added judged wrong: text describing
# an attack, a printed hint). curl and wget piped to a shell are read as before.
POWERSHELL_FETCH_JH111 = False
BARE_HOST_JH111 = False
# Two JH109 readings withdrawn from a language on 11 December, before release, on the same bar. Go's new forms: the
# settings of gin, rs/cors, chi and Echo, and the header written as one string (3 of 19 judged wrong: a wildcard a
# test passes to check it is refused, a hostile header in a test's input). C#'s EnableCors attribute with "*" (3 of 16
# judged wrong: the attribute built in a unit test and applied to nothing). Other languages keep both forms.
GO_SETTINGS_JH109 = False
CSHARP_ENABLE_CORS_JH109 = False
WITHDRAWN_READINGS = frozenset((
    ("JH501", "markdown"),     # a skip call in prose, a checklist or an example, which nothing runs
    ("JH501", "text"),
    ("JH306", "toml"),         # another language's suppression syntax named in a comment, which suppresses nothing here
    ("JH306", "yaml"),
    ("JH502", "ruby"),         # `it("...") { ... }` with parentheses is not read, so its expectation is missed
    ("JH502", "go"),           # a call named test(...) (a helper, a closure, jq's test) taken for a test
))


WIDE_LINE = 4000                                # characters: on a longer line each match is judged by what stands around it


class _Tries:
    """Each pattern with each of its matches on a line, in order. A caller that goes past matches in a loop of its own asks
    after() for the next one, so that no line is gone through twice. On a wide line (a minified program, a row of data)
    piece() gives the text around a match, so that judging many of them does not read the whole line for each."""

    def __init__(self, pats: Sequence["re.Pattern[str]"], line: str, other: Optional[str] = None) -> None:
        self.pats, self.line, self.wide = pats, line, len(line) > WIDE_LINE
        self.other = other                                      # the same line in other words, sign for sign, to go over next
        self.at = self.offset = 0                               # how far the line is read; where the piece begins in it
        self._settled: List[Tuple[int, int]] = []               # the places a finding speaks for, in order
        self._view: Optional[SourceFile] = None

    def __iter__(self) -> Iterator[Tuple["re.Pattern[str]", "re.Match[str]"]]:
        for line in (self.line, self.other):
            if line is None:
                continue
            self.line = line
            for pat in self.pats:
                self.at = 0
                while self.at <= len(self.line):
                    self.offset = 0
                    m = pat.search(self.line, self.at)
                    if m is None:
                        break
                    self._read(m)
                    yield pat, m

    def _read(self, m: "re.Match[str]") -> None:
        self.at = self.offset + max(m.end(), m.start() + 1)

    def after(self, m: "re.Match[str]", line: str, at: Optional[int] = None) -> Optional["re.Match[str]"]:
        """The match behind `m` in `line` (the line, or its piece)."""
        found = m.re.search(line, max(m.end(), m.start() + 1) if at is None else at)
        if found is not None:
            self._read(found)
        return found

    def settle(self, m: "re.Match[str]") -> bool:
        """Let the finding on `m` speak for its text; False when one speaks for a part of it already."""
        a, b = self.offset + m.start(), self.offset + max(m.end(), m.start() + 1)
        i = bisect_right(self._settled, (a, b))
        if i and self._settled[i - 1][1] > a or i < len(self._settled) and self._settled[i][0] < b:
            return False
        self._settled.insert(i, (a, b))
        return True

    def piece(self, sf: SourceFile, idx: int, m: "re.Match[str]") -> Tuple[SourceFile, str, "re.Match[str]"]:
        """The file with only the text around `m` on its line, that text, and `m` in it."""
        a, b = max(0, m.start() - WIDE_LINE // 2), m.end() + WIDE_LINE // 2
        found = m.re.match(self.line[a:b], m.start() - a)
        if found is None:                                       # (it needs more of the line than that)
            return sf, self.line, m
        if self._view is None:
            self._view = replace(sf, raw=list(sf.raw), code=list(sf.code), nocomment=list(sf.nocomment))
        for piece, whole in ((self._view.raw, sf.raw), (self._view.code, sf.code), (self._view.nocomment, sf.nocomment)):
            if idx <= len(whole):
                piece[idx - 1] = whole[idx - 1][a:b]
        self.offset = a
        return self._view, self.line[a:b], found


_SCHEME_RE = re.compile(r"(?i)(?:bearer|basic|token)\s+")


def _value_in(said: str) -> str:
    """The key in what a pattern has found: password = "abc", "Bearer abc" """
    value = said.rstrip("\"'`\\ \t")
    value = value[max(value.rfind(mark) for mark in "\"'`") + 1:]
    return _SCHEME_RE.sub("", value, count=1).strip()


def _is_reported(said: str, rank: int, keys: Dict[str, int], written: Optional[Callable[[str], bool]]) -> bool:
    """Is the key in this match reported already, as severely, where it is written? password: ACCOUNT["password"] says once
    more what stands at the top of the file. The first reading takes note of its keys; the second one asks, and tells of a
    key it is the first to see at one place. `written`: does the file itself say this there? Then it is one more place where the key
    stands, and told of like the others. None in the first reading, which sees nothing else"""
    value = _value_in(said)
    if written is not None and any(rated <= rank and key in value and not telling(value.replace(key, " ")) for key, rated in keys.items()) and not written(value):
        return True
    if len(value) >= 8:
        keys[value] = min(rank, keys.get(value, rank))
    return False


# the rules whose finding is a command: a file can write it down once, and use it many times
_OF_COMMANDS = frozenset(("JH111", "JH702"))
# where a text goes through functions and names, and each place that it comes by would tell of the command in it
_PASSES_ON = frozenset(("python", "js", "ts", "vue", "svelte", "ruby", "php"))
SECOND_READING = "the plain layout"


def _same_command(said: str) -> str:
    """How two places are seen to tell of one command: blanks do not count, nor does a part that nobody knows"""
    return " ".join(said.replace("${unknown}", "").split())


class NotFollowed(ValueError):
    """There is more in a file than the second reading went through, or something is run there and nobody can say what it is"""
# rules whose rating rests on the lines around a finding: the second reading, where a line is a statement, adds a finding the
# first one could not see and never rates one it saw
_RATED_ONCE = frozenset(("JH201",))
# rules that follow the lines of a whole body as they are written: laid out anew it says nothing more
_READ_ONCE = frozenset(("JH502",))


_UNIX_ENDS_ONLY = frozenset(("yaml", "make", "js", "ts", "vue", "svelte"))          # whoever reads these files hands on lines that end as in Unix
_BOTH_ENDS = frozenset(("shell", "docker", "php", "ruby", "toml"))                  # and of these the bytes are what runs, as they are


def _with_unix_ends(sf: SourceFile) -> SourceFile:
    """The same file after a checkout, or a tool, has turned the line ends of DOS into those of Unix. (Each line keeps its number.)"""
    return _with_text(sf, sf.text.replace("\r\n", "\n"))


def _with_text(sf: SourceFile, text: str) -> SourceFile:
    """The same file with another text, line by line"""
    code, nocomment, comments = jh_core.sanitize(text, sf.lang)
    return replace(sf, text=text, raw=text.split("\n"), code=code, nocomment=nocomment, comments=comments)


# a $ and a quote behind it, in a text of a YAML or a TOML file that can still have its own signs for them
_ANSI_RE = re.compile(r"(?:\$|\\(?:x|u00|U000000)24)(?:\\[ \t]*\r?\n\s*)*(?:'|\\(?:x|u00|U000000)27)")


def _as_they_run(sf: SourceFile) -> Tuple[Tuple[SourceFile, bool], ...]:
    """The file as whoever runs it reads it. A shell takes a carriage return for a letter like any other, so that a script with the line ends of
    DOS comes to other values as its bytes are than after they are turned into those of Unix: both are read. A workflow, a makefile and a page's
    script reach a shell with the line ends of Unix alone. And where dash ends a text sooner than bash does, both are read. (The bool: that is
    still to be done, as soon as the texts of the file are written out.)"""
    ways = (sf,) if "\r\n" not in sf.text or sf.lang not in _UNIX_ENDS_ONLY and sf.lang not in _BOTH_ENDS else \
        (_with_unix_ends(sf),) if sf.lang in _UNIX_ENDS_ONLY else (sf, _with_unix_ends(sf))
    if sf.lang in ("yaml", "toml") and _ANSI_RE.search(sf.text) is not None:
        return tuple((one, by_sh) for one in ways for by_sh in (False, True))
    also: List[SourceFile] = []
    if "$'" in sf.text and sf.lang in ("shell", "docker", "make"):
        from jh_shell import as_dash_reads
        also = [_with_text(one, said) for one in ways for said in [as_dash_reads(one.text, one.lang, one.rel)] if said != one.text]
    return tuple((one, False) for one in (*ways, *also))


_KEPT: Optional[Dict[Tuple[str, bool, str], Tuple[SourceFile, Optional[Plain]]]] = None     # the second readings, inside readings_kept()
_KEPT_SIGNS = [0]
_MOST_KEPT = 40_000_000                         # signs of the files whose reading is kept: from there on a file is read again


@contextlib.contextmanager
def readings_kept() -> Iterator[None]:
    """The same files are scanned several times in here, with other rules or other settings: each of them is followed once, and not again for each scan"""
    global _KEPT
    before, signs, _KEPT, _KEPT_SIGNS[0] = _KEPT, _KEPT_SIGNS[0], {}, 0
    try:
        yield
    finally:
        _KEPT, _KEPT_SIGNS[0] = before, signs


def _read_again(one: SourceFile, by_sh: bool) -> Optional[Plain]:
    """The second reading of a file. It depends on the file alone, and nobody changes it"""
    key = one.rel, by_sh, one.text
    kept = _KEPT.get(key) if _KEPT is not None else None
    if kept is not None and kept[0] == one:
        return kept[1]
    again = plain(one, with_all_code(one), by_sh)
    if _KEPT is not None and _KEPT_SIGNS[0] + len(one.text) <= _MOST_KEPT:
        _KEPT_SIGNS[0] += len(one.text)
        _KEPT[key] = one, again
    return again


def _readings(sources: Sequence[SourceFile], failed: Callable[[str, str, Exception], None], noted: Dict[str, List[str]]
              ) -> Iterator[Tuple[SourceFile, Optional[Plain]]]:
    """Each file as its line-by-line views show it, and then once more as the same program with all of its code in view (in a
    string that takes in code, behind a string that began on an earlier line) and one statement to a line, when that shows
    a rule anything new. The second reading only adds: what the first one found stays. `noted`: the files of which the report
    says something, by what it says."""
    cut_short: Set[str] = set()                 # (a file that is read both ways is told of once)
    for sf, one, by_sh in ((sf, *way) for sf in sources for way in ((None, False), *_as_they_run(sf))):
        if one is None:
            yield sf, None
            continue
        try:
            again = _read_again(one, by_sh)
        except Exception as exc:                # the first reading stands, and the report names the file
            failed(sf.rel, SECOND_READING, exc)
            continue
        for note in again.notes if again is not None else ():
            if sf.rel not in noted.setdefault(note, []):
                noted[note].append(sf.rel)
        if again is not None and again.cut and sf.rel not in cut_short:
            cut_short.add(sf.rel)
            failed(sf.rel, SECOND_READING, NotFollowed("something is put together in it and then run, or there is more in it than was followed"))
        if again is not None and again.news:
            past = (dict(jh_checks.BOUND_DROPPED), {k: list(v) for k, v in jh_checks.BOUND_DROPPED_AT.items()},
                    dict(jh_checks.PARSE_FAILURES))
            jh_checks.PARSE_FAILURES.clear()
            yield again.source, again
            if sf.rel not in jh_checks.PARSE_FAILURES:      # written plainly, each check could read it
                past[2].pop(sf.rel, None)
            else:                                           # a check could not read it so: the report names the file
                past[2].setdefault(sf.rel, jh_checks.PARSE_FAILURES[sf.rel])
            # what a check counts for the whole file, it has counted in the first reading
            for counts, before in zip((jh_checks.BOUND_DROPPED, jh_checks.BOUND_DROPPED_AT, jh_checks.PARSE_FAILURES), past):
                counts.clear()
                counts.update(before)


def scan_sources(sources: Sequence[SourceFile], options: Optional[ScanOptions] = None) -> ScanResult:
    opts = options or ScanOptions()
    _compile_rules()
    jh_checks.PARSE_FAILURES.clear()             # supported files a structured check could not parse, this run only
    _CPP_TEST_FILES.clear()
    _RUBY_HEREDOCS.clear()
    _RUBY_DOCS.clear()
    _RUBY_PERCENT.clear()
    _WINGET_URL_LINES.clear()
    jh_checks.begin_owner_reading(opts.own_organisations)     # JH417: whose a CI reference is, read again each scan
    stopped: Dict[str, Set[str]] = {}            # file -> the rules that stopped with an error on it
    in_part: Set[str] = set()                    # the files on which nothing did, and that were not followed to their end

    def failed(rel: str, what: str, exc: Exception) -> None:
        print(f"jankhunt42: {rel} was not read in full: {exc}" if isinstance(exc, NotFollowed) else f"jankhunt42: {what} failed on {rel}: {exc}", file=sys.stderr)
        (in_part.add if isinstance(exc, NotFollowed) and rel not in stopped else in_part.discard)(rel)
        stopped.setdefault(rel, set()).add(what)

    for sf in sources:
        if sf.unread:
            failed(sf.rel, "every check", ValueError("its text could not be made out: " + sf.unread))

    def of_all(step: Callable[[Sequence[SourceFile]], Any], what: str) -> Any:
        """What `step` makes of all files. One it stops on is named in the report, and the step goes on without it."""
        left = list(sources)
        while True:
            try:
                return step(left)
            except Exception as exc:
                fine = []
                for sf in left:
                    try:
                        step([sf])
                        fine.append(sf)
                    except Exception as why:
                        failed(sf.rel, what, why)
                if len(fine) == len(left):      # only together
                    failed("(several files together)", what, exc)
                    fine = []
                left = fine

    # JH502: the project's assertion helpers, collected once, and only when the rule runs
    if (not opts.rule_ids or "JH502" in opts.rule_ids) and not (opts.ignore_rule_ids and "JH502" in opts.ignore_rule_ids) \
            and (not opts.categories or "tests" in opts.categories):
        of_all(jh_checks.begin_test_helpers, "JH502")
    else:
        jh_checks.begin_test_helpers(())
    result = ScanResult(files=len(sources), loc=sum(s.loc for s in sources))
    acceptor = _FindingAcceptor(opts, of_all(_collect_suppressions, "reading ignore comments"))
    import jh_agent
    claude_scopes = of_all(lambda some: jh_agent.claude_scopes((sf.rel, sf.text) for sf in some), "reading agent settings")
    import jh_dotnet
    dotnet_context = of_all(jh_dotnet.context, "reading the .NET project")
    import jh_supabase
    supabase_context = of_all(jh_supabase.context, "reading the migrations")
    import jh_powerplatform
    import jh_n8n

    asked: List[Rule] = list(RULES[:1])
    keys: Dict[str, int] = {}                    # what the first reading of a file found to be a key, and its rating
    lines_told: Dict[str, Set[int]] = {}         # rule -> the lines where that reading found something
    own_lines: Dict[Tuple[str, int, str], int] = {}                # rule, first line of a text, what is found in it -> the line that it is told of on
    commands_told: Dict[Tuple[str, str], int] = {}                 # rule and command -> how severe it was where it is written
    comes_by: Dict[Tuple[str, str], List[Tuple[bool, Finding, Tuple[int, int], int]]] = {}  # the places a command that is put together comes by

    def read(sf: SourceFile, again: Optional[Plain], rules: Iterator[Rule]) -> None:
        python_docstrings = None
        printed: Optional[FrozenSet[int]] = None   # the lines of a shell script that are only shown (JH111)
        across: Optional[Quoted] = None            # and its texts that go over several lines
        credentials: Optional[bool] = None         # does the file let a cross-origin caller send credentials (JH109)
        approval_scripts = None
        for rule in rules:
            asked[0] = rule
            if not path_matches(rule, sf):
                continue
            if (rule.id, sf.lang) in WITHDRAWN_READINGS and not WITHDRAWN_READINGS_ON:
                continue                # withdrawn before 4.24.0 (WITHDRAWN_READINGS)
            if "test-exclude" in rule.tags and "test" in sf.kinds:
                continue
            if again is not None and (rule.target == "comments" or rule.id in _READ_ONCE):
                continue                        # the comments are the same ones
            if "minified" in sf.kinds and "secret" not in rule.tags and rule.category != "agent" and rule.id != "JH131" and "dotnet" not in rule.tags:
                continue                # a build bundle: a leaked key, hidden Unicode or agent hazard still counts
            if opts.rule_ids and rule.id not in opts.rule_ids:
                continue
            if opts.ignore_rule_ids and rule.id in opts.ignore_rule_ids:
                continue
            if rule.id == 'JH101' and sf.rel.lower().endswith('.json'):     # only a .json file can be an n8n export
                kinds: List[str] = []
                try:
                    flows = jh_n8n.parse(sf.rel, '\n'.join(sf.raw)) or []
                    pointers = [jh_n8n.pointer(n['pointer'] + ['parameters']) + p
                                for flow in flows for n in flow['nodes']
                                for p in jh_n8n.secret_sites(n['raw']['parameters'], kinds=kinds)]
                except (ValueError, RecursionError):
                    pointers = []
                if pointers:
                    f = make_finding(rule, sf, 1, evidence='n8n export contains literal secret-shaped parameters (values withheld)',
                                     extra={'json_pointers': [jh_n8n.safe_pointer(p) for p in pointers[:50]], 'sites': len(pointers)})
                    if 'literal' not in kinds:
                        # every value holds a word that marks an example (test, demo, sample): still reported, one
                        # level lower, and it says why. A value built on 'passw' or 'secret' is never lowered
                        f.severity, f.confidence, f.message = 'major', 'medium', N8N_EXAMPLE_MESSAGE
                        f.extra['example_words_only'] = True
                    _example_context(f)
                    if acceptor.accept(f):
                        result.findings.append(f)
            if rule.id == 'JH134' and sf.lang == 'sql' and jh_supabase.in_migrations(sf.rel):
                for f in jh_supabase.table_findings(sf, rule, supabase_context):   # tables across migrations
                    _example_context(f)
                    if acceptor.accept(f):
                        result.findings.append(f)
            if rule.id == 'JH101' and sf.lang == 'yaml' and jh_powerplatform.is_component(sf.rel):
                for f in jh_powerplatform.header_secrets(sf, rule):        # a Copilot Studio topic's HTTP headers
                    _example_context(f)
                    if acceptor.accept(f):
                        result.findings.append(f)
            if rule.check:
                fn = CHECKS.get(rule.check)
                if not fn and not rule.check.startswith(("dotnet_", "powerplatform_", "supabase_", "n8n_")):
                    continue
                try:
                    if rule.check.startswith("dotnet_"):
                        found = jh_dotnet.findings(sf, rule, dotnet_context)
                    elif rule.check.startswith("powerplatform_"):
                        found = jh_powerplatform.findings(sf, rule)
                    elif rule.check.startswith("supabase_"):
                        found = jh_supabase.findings(sf, rule, supabase_context)
                    elif rule.check.startswith("n8n_"):
                        found = jh_n8n.findings(sf, rule)
                    elif rule.check in ("agent_config_approvals", "agent_rule_of_two", "skill_allowed_tools"):
                        found = fn(sf, rule, jh_agent.settings_for(sf.rel, claude_scopes))
                    else:
                        found = fn(sf, rule)
                except Exception as exc:  # a broken check must not kill the scan
                    failed(sf.rel, rule.id, exc)
                    continue
                found = list(found)
                if again is None and rule.id in FLOW_RULES and sf.lang in FLOW_LANGS:
                    found = _flow_findings(sf, rule, found)
                if len(found) > jh_checks.DEBUG_BOUND:  # one safety bound for every check: the rest are counted
                    for past in found[jh_checks.DEBUG_BOUND:]:   # each with its own rating, line and ignores
                        _example_context(past)
                        acceptor.count_past_bound(past)
                    found = found[:jh_checks.DEBUG_BOUND]
                for f in found:
                    _example_context(f)
                    lines = again.call(f.line, f.column) if again is not None and f.column and rule.check in _EACH_CALL_CHECKS else None
                    if acceptor.accept(f, lines):
                        result.findings.append(f)
                continue
            pats = _patterns_for(rule.id, sf.lang)
            if not pats:
                continue
            if rule.id == "JH104" and again is not None and sf.lang not in SQL_VALUE_ONLY_LANGS:
                pats = jh_query.PATTERNS                            # the expression is read, not the line
            if rule.id == "JH126":
                for f in _html_assignments(sf, rule, pats[0]):
                    _example_context(f)
                    if acceptor.accept(f, again.call(f.line, f.column) if again is not None else None):
                        result.findings.append(f)
                continue
            if rule.id == "JH111" and sf.lang == "json":
                # in JSON only package.json scripts run: each one checked on its own, at the line that holds it
                try:
                    scripts = _npm_scripts(sf)
                except (RecursionError, ValueError, IndexError):
                    scripts = []                # never let one odd package.json stop the scan
                for line_no, script in scripts:
                    commands = _Commands(script, "json")
                    found = [_pipe_to_shell_severity(commands, m) for pat in pats for m in pat.finditer(script)]
                    if not any(found):
                        continue
                    severity = "critical" if "critical" in found else "major"
                    confidence = message = None
                    if severity != rule.severity:
                        message = rule.message + " The script comes from an official installer over TLS: the " \
                                                 "publisher is known, but the content is still unpinned and unverified."
                    if "test" in sf.kinds or is_test_path(sf.rel):
                        severity, confidence = "minor", "low"
                        message = (message or rule.message) + " It is in test code, where it is usually test data."
                    f = make_finding(rule, sf, line_no, severity=severity, confidence=confidence, message=message)
                    _example_context(f)
                    if acceptor.accept(f):
                        result.findings.append(f)
                continue
            if "site" in rule.tags:
                _site_rule(rule, sf, pats, acceptor, result)
                continue
            if rule.id == "JH103" and sf.lang in JS:
                pats = pats + _child_process_exec_patterns(sf)      # exec imported by name or destructuring
            if rule.id == "JH118" and sf.lang == "python":
                pats = pats + _python_xml_patterns(sf)              # parsers imported under a short name
            lines = getattr(sf, rule.target)
            ignore = _IGNORES.get(rule.id)
            marked_hashes = nonsecurity_hashes(sf) if rule.id == "JH107" else {}
            # JH103 and JH104 in Python, JavaScript and TypeScript: the value-flow reading sees the file's findings
            # together before they are accepted
            flow_pending: Optional[List[Tuple[Finding, Tuple[int, int]]]] = \
                [] if again is None and rule.id in FLOW_RULES and sf.lang in FLOW_LANGS else None
            near = jh_needs.held(lines).those(pats)     # those that can find something in this file at all
            if not near and not marked_hashes and rule.id != "JH101" and flow_pending is None:
                continue
            for idx, line in enumerate(lines, 1):
                if not line or not line.strip():
                    continue
                if again is not None and not again.fresh[idx - 1]:
                    continue                    # the first reading had this line as it is
                if idx in marked_hashes:
                    for column in sorted(marked_hashes[idx]):
                        f = make_finding(rule, sf, idx, column=column + 1, severity="info",
                                         message="This weak hash call explicitly sets usedforsecurity=False for a non-security use.")
                        if acceptor.accept(f):
                            result.findings.append(f)
                other = _unexcused(line) if rule.id == "JH101" else None
                for pat in near:
                    if pat.search(line):
                        break
                else:
                    if other is None or not any(pat.search(other) for pat in pats):
                        continue
                placeholders: List[str] = []
                agent_regexes = None
                commands: Optional[_Commands] = None
                # every match on the line is judged, and the most severe one counts: a harmless one hides no other. In the
                # plain layout a line can hold several lines of the file, and each of them has its own most severe one
                worst: Dict[Tuple[int, int], Tuple[int, Dict[str, Any], "re.Match[str]", int]] = {}
                most = SEV_RANK.get(rule.severity, 99)
                tries = _Tries(pats, line, other)
                whole, full, fixed = sf, line, functools.partial(_fixed_text, sf, idx)
                for pat, m in tries:
                    if again is not None:
                        first = again.place(idx, tries.offset + m.start() + 1)[0]
                        if (first, 0) in worst and worst[first, 0][0] <= most and (first not in lines_told.get(rule.id, ()) or len(worst) > 8):
                            continue            # as severe as the rule gets
                    if tries.wide and rule.id != "JH702" and not (rule.id == "JH111" and sf.lang == "python"):
                        sf, line, m = tries.piece(whole, idx, m)
                        commands = None
                    if rule.id in _CODE_START_RULES:
                        while m and not _starts_in_code(sf, idx, m.start()):
                            m = tries.after(m, line, m.start() + 1)
                    if m and rule.id == "JH111" and pat.pattern.startswith("(?#powershell)") and \
                            (not POWERSHELL_FETCH_JH111 or sf.lang not in _COMMAND_LANGS):
                        m = None                # PowerShell text in another language's string: a list, a test, a hint
                    if m and rule.id == "JH111" and sf.lang == "powershell":
                        hash_at = _powershell_comment_start(line)
                        if hash_at is not None and m.start() >= hash_at:
                            m = None            # a usage line in a comment: nothing runs it
                    if m and rule.id == "JH111" and sf.lang == "python":
                        if python_docstrings is None:
                            python_docstrings = _python_docstring_spans(sf)
                        while m and _in_python_docstring(sf, idx, m, python_docstrings):
                            m = tries.after(m, line)
                    if rule.id == "JH107" and again is not None:
                        while m and _of_another_entry(whole.code[idx - 1], whole.nocomment[idx - 1], tries.offset + m.start()):
                            m = tries.after(m, line)
                    if m and rule.id == "JH702" and sf.lang in JS:
                        if agent_regexes is None:
                            agent_regexes = _js_regex_spans(sf.code[idx - 1])
                    if m and rule.id == "JH702":
                        if approval_scripts is None:
                            approval_scripts = {}
                            if "package_json" in sf.kinds:
                                try:
                                    _npm_scripts(sf, approval_scripts)
                                except (RecursionError, ValueError, IndexError):
                                    approval_scripts.clear()
                        while m:
                            option = OPTION_RE.search(m.group())
                            pos = m.start() + option.start() if option else m.start()
                            if not (agent_regexes and _in_regex_spans(agent_regexes, pos)):
                                role = _approval_role(sf, idx, line, pos, approval_scripts)
                                if role != "inert":
                                    break
                            m = tries.after(m, line)
                    if not m:
                        continue
                    if ignore and rule.id == "JH101":
                        if _no_literal(sf, idx, line, m):
                            continue
                        said = _said_of_secret(ignore, sf, idx, line, m, pat.pattern, again is not None)
                        if said == "made up":
                            acceptor.called_example(sf.rel, idx)
                        if said:
                            continue
                    elif ignore and _in_pattern_text(ignore, sf.code[idx - 1], line, m.start()):
                        continue
                    severity = confidence = message = None
                    if rule.id == "JH111":
                        if commands is None:
                            commands = _Commands(line, sf.lang)
                        sev, hint = _told_of_pipe(sf, commands, m)
                        if (sev is None or hint) and sf.lang in ("shell", "docker", "yaml", "make"):        # (is it? a text of the lines before may end on this one)
                            across = Quoted(whole) if across is None else across
                            for as_read in across.cut(idx, tries.offset, line, m.start()):
                                also = _told_of_pipe(sf, _Commands(as_read, sf.lang), m)
                                if also[0] is not None and (sev is None or also[1] is None):
                                    sev, hint = also
                        if sev is None:
                            continue
                        if sev != rule.severity:
                            severity = sev
                            message = rule.message + " The script comes from an official installer over TLS: the " \
                                                     "publisher is known, but the content is still unpinned and unverified."
                        if pat.pattern.startswith("(?#powershell)"):
                            message = POWERSHELL_FETCH_MESSAGE + (message[len(rule.message):] if message else "")
                        if hint:
                            severity, confidence = "minor", "low"
                            message = (rule.message + " Here it is text inside a quoted argument of `%s`, which looks "
                                       "like an install hint; confirm that command does not run it." % hint)
                        elif sf.lang == "shell" and not commands.around:
                            if printed is None:
                                across = Quoted(whole) if across is None else across
                                printed = _printed(whole.raw) & across.rows()
                            if idx not in printed:
                                hint = None
                            else:
                                severity, confidence = "minor", "low"
                                message = (rule.message + " Here it is text of a here-document that `cat` prints, which "
                                           "looks like an install hint; confirm that nothing runs what is printed.")
                    if rule.id == "JH122" and "docker" not in pat.pattern and not _container_command(sf, idx):
                        continue            # a flag in a list of strings, not in a container command
                    if rule.id == "JH411" and _describes_a_field(whole, idx):
                        continue            # the schema of a resource with such a field
                    ends = idx                  # the last line of the text found, when the check knows it
                    if rule.id == "JH104" and pat.pattern.startswith(_SQL_BUILT_TAG):
                        ends = _sql_built(sf, idx, m, pat.pattern,
                                          [q for q in pats if not q.pattern.startswith(_SQL_BUILT_TAG)])
                        if not ends:
                            continue
                    elif rule.id == "JH104" and (
                            not _dynamic_sql(sf, idx, line, m, pat.pattern) if again is None or sf.lang in SQL_VALUE_ONLY_LANGS else
                            not jh_query.dynamic(whole.code[idx - 1], full, sf.lang, tries.offset + m.start(), tries.offset + m.end(), fixed)):
                        continue
                    if rule.id == "JH101" and sf.basename.lower() == ".secrets.baseline" and \
                            re.match(r'hashed_secret"?\s{0,8}:', m.group(0)):
                        continue            # a hash a secret scanner wrote into its baseline, not a secret
                    if rule.id == "JH109" and credentials is None:
                        credentials = _CORS_CREDENTIALS_RE.search(sf.text) is not None
                    if rule.id == "JH109" and "CORS_ORIGIN_ALLOW_ALL" not in pat.pattern and \
                            "CORS_ALLOW_ALL_ORIGINS" not in pat.pattern and not credentials:
                        severity, confidence = "minor", "medium"
                        message = ("A wildcard origin lets any site call this endpoint, but browsers send no cookies or "
                                   "credentials to a wildcard origin; it matters when the endpoint trusts network "
                                   "position (an intranet or localhost service) rather than a token.")
                    if rule.id == "JH107" and _DIGEST_MATCH_RE.match(m.group(0)):
                        while m and tries.offset + m.start() in marked_hashes.get(idx, ()):
                            m = tries.after(m, line)
                        if not m:
                            continue
                        security = _digest_security_use(sf, idx)
                        if not security and (_HASHING_TRICK_RE.search(line) and "digest" in line
                                             or _GIT_BLOB_HASH_RE.search(sf.nocomment[idx - 1])):
                            continue        # int(digest, 16) % n buckets; b"blob %d\0" is git's content address
                        if not security:
                            # a weak digest is major only where the code names a security use; otherwise it is as
                            # likely an identifier, a cache key or a checksum, which it is fit for
                            severity, confidence = "minor", "medium"
                            message = _DIGEST_MINOR_MESSAGE
                    if rule.id == "JH108" and m.group(0).startswith("debug") and not _web_debug(sf, idx, m.start()):
                        continue            # a library's verbosity flag, not a web debug server
                    if rule.id == "JH115" and "decodeJwt" in pat.pattern:     # JS/TS only: PyJWT's decode verifies
                        severity, confidence = "minor", "medium"
                        message = ("jwt.decode reads a token without checking its signature: enough to show what it "
                                   "says, not to trust it. Use jwt.verify where the token decides access.")
                    elif rule.id == "JH115" and pat.pattern.startswith("(?#reads)"):
                        severity, confidence = "minor", "medium"
                        message = ("This reads a token's claims without checking its signature: enough to show what "
                                   "it says, not to trust it. Where the token decides access, verify it first.")
                    if rule.id == "JH103" and (
                            pat.pattern == r"\bshell\s*=\s*True\b" and _shell_true_constant(sf, idx, m.start())
                            or (pat.pattern in _SHELL_STRING_CALLS or pat.pattern.startswith(_CHILD_PROCESS_TAG))
                            and _fixed_command(*_from_call(sf, idx, m.end()))):
                        severity, confidence = "minor", "medium"
                        message = (rule.message + " The command is a fixed literal with no interpolated or "
                                   "concatenated value, so nothing attacker-controlled reaches the shell; a "
                                   "minor hygiene note, not a shell-injection.")
                    if rule.id == "JH103" and _argv_without_shell(sf, idx, m.start(), pat.pattern):
                        continue
                    shell = _processbuilder_shell(" ".join([sf.nocomment[idx - 1][m.start():]] + sf.nocomment[idx:idx + 2])) \
                        if rule.id == "JH103" and "ProcessBuilder" in pat.pattern else "major"
                    if shell is None:
                        continue                # separate arguments naming a program: no shell runs
                    if shell == "minor" and _argv_list_names_program(sf, idx, m.start()):
                        continue                # ProcessBuilder(command), command = List.of("tar", ...) above
                    if shell == "minor":
                        severity, confidence = "minor", "low"
                        message = (rule.message + " ProcessBuilder runs no shell itself; its single argument hides "
                                   "what runs, so check that it never starts a shell with -c.")
                    if rule.id == "JH103" and "Command::new" in pat.pattern:
                        if not RUST_JH103:
                            continue            # withdrawn (RUST_JH103)
                        rust_shell = _rust_command_shell(sf, idx, m.start())
                        if rust_shell is None:
                            continue            # Command runs the program named, with no shell between
                        if rust_shell == "fixed":
                            severity, confidence = "minor", "medium"
                            message = (rule.message + " The command is a fixed literal with no interpolated or "
                                       "concatenated value, so nothing attacker-controlled reaches the shell; a "
                                       "minor hygiene note, not a shell-injection.")
                        elif rust_shell == "unseen":
                            severity, confidence = "minor", "low"
                            message = (rule.message + " A shell is started with -c, but the command string is not "
                                       "on this statement; check where it comes from.")
                    if rule.id == "JH103" and pat.pattern.startswith(_SHELL_STRING_TAG):
                        verdict = _shell_string_verdict(sf, idx, m.start(), m.end(), pat.pattern)
                        if verdict is None:
                            continue            # no shell runs, or this is not a command
                        if verdict == "fixed":
                            severity, confidence = "minor", "medium"
                            message = (rule.message + " The command is a fixed literal with no interpolated or "
                                       "concatenated value, so nothing attacker-controlled reaches the shell; a "
                                       "minor hygiene note, not a shell-injection.")
                        elif verdict == "values":
                            severity, confidence = "minor", "medium"
                            message = _VALUES_FIXED_NOTE % rule.message
                        elif verdict == "callers":
                            severity, confidence = "minor", "medium"
                            message = _CALLERS_FIXED_NOTE % rule.message
                        elif verdict == "unseen":
                            severity, confidence = "minor", "low"
                            message = (rule.message + " The command string comes from a variable made out of sight "
                                       "(a parameter, another function); check what goes into it.")
                    if rule.id == "JH103" and "ProcessStartInfo" in pat.pattern:
                        cs_shell = _csharp_process_shell(sf, idx, m.start())
                        if cs_shell is None:
                            continue            # Process.Start runs the program named; no shell between
                        if cs_shell == "fixed":
                            severity, confidence = "minor", "medium"
                            message = (rule.message + " The command is a fixed literal with no interpolated or "
                                       "concatenated value, so nothing attacker-controlled reaches the shell; a "
                                       "minor hygiene note, not a shell-injection.")
                        elif cs_shell == "values":
                            severity, confidence = "minor", "medium"
                            message = _VALUES_FIXED_NOTE % rule.message
                        elif cs_shell == "callers":
                            severity, confidence = "minor", "medium"
                            message = _CALLERS_FIXED_NOTE % rule.message
                        elif cs_shell == "unseen":
                            severity, confidence = "minor", "low"
                            message = (rule.message + " A shell is started with a command flag, but the command "
                                       "string is not on this statement; check where it comes from.")
                    if rule.id == "JH109" and pat.pattern.startswith("(?#flask_cors)") and "flask_cors" not in sf.text:
                        continue                # CORS(app) means every origin only for Flask-CORS
                    if rule.id == "JH109" and pat.pattern.startswith("(?#cors_import)") and \
                            not _JS_CORS_IMPORT_RE.search(sf.text):
                        continue                # cors() means every origin only for the cors, @koa/cors and hono packages
                    if rule.id == "JH109" and "(?#mentions_cors)" in pat.pattern and "cors" not in sf.text.lower():
                        continue                # origin: true is a cors package option only where cors is in sight
                    if rule.id == "JH109" and "(?#shelf_cors)" in pat.pattern and "shelf_cors_headers" not in sf.text:
                        continue
                    if rule.id == "JH109" and pat.pattern.startswith("(?#cors_reflect)") and \
                            not (CORS_REFLECT_JH109 and _cors_reflects(sf, idx, m.group("value"))):
                        continue
                    if rule.id == "JH109" and sf.lang == "go" and not GO_SETTINGS_JH109 and \
                            ("(?#L:go)" in pat.pattern or pat.pattern.startswith("(?#one_string)")):
                        continue                # withdrawn in Go on 11 December
                    if rule.id == "JH109" and pat.pattern.startswith("(?#enable_cors)") and not CSHARP_ENABLE_CORS_JH109:
                        continue                # withdrawn on 11 December
                    if rule.id == "JH109" and pat.pattern.startswith("(?#cross_origin)") and not CROSS_ORIGIN_JH109:
                        continue
                    if rule.id == "JH109" and (pat.pattern.startswith("(?#cors_reflect)") or
                                               pat.pattern.startswith("(?#cors_mirror)")):
                        if _CORS_CREDENTIALS_RE.search(sf.text):
                            severity, confidence, message = rule.severity, None, CORS_REFLECT_MESSAGE
                        else:
                            severity, confidence, message = "minor", "medium", CORS_REFLECT_MINOR
                    if rule.id == "JH109" and _inside_prose_string(sf.nocomment[idx - 1], m.start()):
                        continue                # advice text ("origin: '*' lets any website ..."), not a setting
                    if rule.id in ("JH124", "JH125") and _inside_regex_literal(sf.nocomment[idx - 1], m.start()):
                        continue                # a detector's pattern (/innerHTML|dangerouslySetInnerHTML/i)
                    if rule.id in ("JH124", "JH125") and _constant_html(sf, idx, m.end()):
                        continue
                    if rule.id in ("JH124", "JH125") and _constant_name_html(sf, idx, m.end()):
                        severity, confidence = "minor", "low"
                        message = (rule.message + " The HTML comes from a CONSTANT_NAME (an icon, a theme script), "
                                   "which usually holds fixed markup; check that it is not built from user data.")
                    if rule.id in ("JH124", "JH125"):
                        window = " ".join([sf.nocomment[idx - 1][m.end():]] + sf.nocomment[idx:idx + 2])
                        if re.match(r"\s*=\s*\{\{\s*__html\s*:\s*Object\.entries\(\s*THEMES\s*\)", window):
                            severity, confidence = "minor", "low"
                            message = ("The shadcn/ui chart component writes CSS variables from its config into a "
                                       "style tag; it matters only if chart colours come from user input.")
                        elif re.match(r"\s*=\s*\{\{\s*__html\s*:\s*(?:i18n\.|intl\.)?t\(\s*[\"'][\w.\-:]+[\"']\s*[,)]", window):
                            severity, confidence = "minor", "low"
                            message = (rule.message + " The value is a translation string looked up by a constant "
                                       "key; it matters only if translations are user-contributed.")
                        elif _sanitized_value(sf.nocomment[idx - 1][m.end():]) or \
                                _sanitized_earlier(sf, idx, sf.nocomment[idx - 1][m.end():]):
                            severity, confidence = "minor", "low"
                            message = (rule.message + " The value passes through a sanitizer: check that it allows "
                                       "no script, event handlers or javascript: URLs.")
                    if rule.id == "JH702":
                        message = ("This agent invocation supplies an option that requests disabled approval checks."
                                   if role == "invocation" else
                                   "An approval-control option appears here. Its use in an invocation is unresolved.")
                    if rule.id in _TEST_DATA_MINOR and ("test" in sf.kinds or is_test_path(sf.rel) or
                                                        _cpp_test_file(sf)):
                        severity, confidence = "minor", "low"
                        # a note follows what this finding says, never takes its place (a read of a token's claims
                        # is not a check turned off; an agent invocation keeps what it supplies)
                        message = (message or rule.message) + " It is in test code, where it is usually test data."
                    if "secret" in rule.tags:
                        # the first match that is neither a placeholder nor the assignment pattern
                        # re-matching one (apiKey: "AIza<words>"); a real secret later on the line counts
                        while m:
                            if secret_placeholder(m.group()) or any(p in m.group() for p in placeholders) or \
                                    (rule.id == "JH101" and auth_method_list(line, m.group())):
                                placeholders.append(m.group())
                            elif rule.id != "JH101" or _credential_role(line, m) not in ("display", "option"):
                                break
                            m = tries.after(m, line)
                        if not m:
                            continue
                        if rule.id == "JH101" and password_hash(m.group()):
                            severity, confidence = "minor", "low"
                            message = HASH_MESSAGE
                        if "data\\s+source" in pat.pattern:
                            hosts = _connection_hosts(line, m)
                            if hosts and all(map(_local_db_host, hosts)):
                                severity, confidence = "minor", "low"
                                message = ("A database password in a connection string for a database on this machine "
                                           "or in a local container (%s): usually a development default. Keep it to "
                                           "local work, and make sure it is used nowhere else." % cut(hosts[-1], 40))
                        if re.match(r"(?i)[?&](?:sig|signature)=", m.group(0)):
                            sas = azure_sas(line, m.start()) \
                                if sf.lang == "yaml" and _winget_installer_url(sf, idx) else None
                            if sas:
                                severity, confidence, message = sas
                        if pat.pattern.endswith(("@(?:tcp|unix)\\(", "{6,}@")):
                            host = _DSN_HOST_RE.match(line, m.end())
                            if m.group(0).endswith("unix(") or (host and _local_db_host(host.group(1))):
                                if sf.lang == "markdown" or _EXAMPLE_FILE_RE.search(sf.rel):
                                    continue    # a local development database in a guide or a .env.example
                                severity, confidence = "minor", "low"
                                message = ("A database password in a DSN for a database on this machine or in a local "
                                           "container: usually a development default. Keep it to local work, and "
                                           "make sure it is used nowhere else.")
                        if "Authorization" in pat.pattern and re.search(r"(?:Bearer|Basic|Token)\s+eyJ", m.group(0)):
                            continue    # a JWT: the JWT pattern reports it when it grants a privileged role
                        jwt = re.search(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]+", m.group(0)[:16000])
                        if jwt and _generic_value(pat.pattern) and _jwt_role(jwt.group(0)) == "anon":
                            continue    # an anon JWT passed as a value ('apikey', '<anon key>'): public by design
                        basic = re.search(r"(?i)Basic\s+([A-Za-z0-9+/]+=*)", m.group(0)) if "Authorization" in pat.pattern \
                            else None
                        password = _basic_credentials(basic.group(1)) if basic else None
                        if basic and (not password or _FILL_IN_RE.match(password) and secret_placeholder('password = "%s"' % password)):
                            continue    # Basic credentials are base64 user:password; anything else is not them, and your_password is a blank to fill in
                        if pat.pattern.startswith(r"\beyJ"):
                            while m and _jwt_role(m.group(0)) not in _PRIVILEGED_JWT_ROLES:
                                m = tries.after(m, line)        # an anon or user token: public by design
                            if not m:
                                continue
                            message = ("A Supabase service-role key is in the code. It bypasses row-level security "
                                       "and gives full access to the database; in front-end code every visitor has it.")
                        generic = _generic_value(pat.pattern)
                        provider = not generic and "PRIVATE KEY" not in pat.pattern
                        if provider and inside_a_blob(line, m.start(), m.end()):
                            continue    # a provider-shaped run by chance inside embedded binary (a font, an image)
                        if provider and _in_presigned_url(line[:m.start()]):
                            severity, confidence = "minor", "low"
                            message = ("An AWS access key id is embedded in a presigned URL. The id alone does not "
                                       "grant access and presigned links expire, but it identifies the account; "
                                       "prefer links without credentials.")
                        elif provider and _code_sample_secret(line, m.end()) and (
                                "test" in sf.kinds or is_test_path(sf.rel) or sf.lang == "markdown"):
                            severity, confidence = "minor", "low"
                            message = ("A provider-shaped key inside a code sample that is itself a string, in a test "
                                       "or document: usually a fixture for a scanner or parser. Confirm it was never "
                                       "a real key.")
                        elif provider and pat.pattern.startswith("AIza") and _firebase_web_config(sf, idx):
                            severity, confidence = "minor", "low"
                            message = ("A Firebase web API key: it identifies the project and is public by design. "
                                       "Restrict the key in Google Cloud and rely on security rules, not on secrecy.")
                        quoted = _SECRET_QUOTED_RE.search(m.group(0))
                        if quoted and generic and quoted.group(2).strip().lower() in COMMON_PASSWORDS:
                            severity, confidence = "minor", "medium"
                            message = ("A common default password is written into the code. It is not secret, but "
                                       "anything still using it can be logged into by anyone; keep it to local test data.")
                        pem = "PRIVATE KEY" in pat.pattern
                        if pem and not pem_has_body(sf, idx, m.end()):
                            continue
                        if pem and ("test" in sf.kinds or is_test_path(sf.rel)):
                            severity = "major"
                            message = "This fixture contains private-key-shaped material. Confirm it is a throwaway test key."
                        # A generic `key = "..."` assignment in test code or
                        # docs is usually a fixture or an example, and in
                        # translation files a label; provider-shaped tokens
                        # and keys keep their severity everywhere.
                        if generic:
                            if _I18N_PATH_RE.search(sf.rel):
                                continue
                            if len(line) > 400 and sf.rel.lower().endswith((".jsonl", ".ndjson", ".csv", ".tsv")):
                                severity, confidence = "minor", "low"
                                message = ((message or rule.message) + " It is inside a long data row (a dataset or "
                                           "export), which usually holds sample text: confirm it is not a real "
                                           "credential.")
                            if ("test" in sf.kinds or is_test_path(sf.rel) or sf.lang == "markdown" or
                                    sf.rel.lower().endswith(".txt")) and not (message or "").startswith(HASH_MESSAGE[:30]):
                                severity, confidence = "minor", "low"
                                message = (message or rule.message) + " It is in test code or documentation: confirm " \
                                                                      "it is an example, not a real credential."
                        if rule.id == "JH101" and (not message or message.startswith(rule.message)):
                            role = _credential_role(line, m)
                            # the role says what the literal is in place of the rule's words; a note after them stays
                            note = message[len(rule.message):] if message else ""
                            if role == "name":
                                message = ("The field name suggests authentication. Check how its literal value is "
                                           "used." + note)
                            elif role == "direct" or any(word in pat.pattern for word in (
                                    "NetworkCredential", "AuthenticationHeaderValue", "Authorization", "setHeader",
                                    "data\\s+source", "@(?:tcp|unix)", "{6,}@")):
                                message = "This code supplies a literal as authentication material." + note
                    if rule.id == "JH101" and any(a < m.end() and m.start() < b for a, b in _env_fallback_spans(line)):
                        code = whole.nocomment[idx - 1] if idx <= len(whole.nocomment) else line
                        message = (message or rule.message) + (
                            " It is the fallback of an environment read, so it is the value wherever the variable is "
                            "not set." if _ENV_READ_WORDS_RE.search(code) else
                            " It is the fallback of an environment read in a comment: it does not run, but anyone with "
                            "repository access has it.")
                    if not tries.settle(m):
                        continue                # an earlier pattern, a more telling one, has spoken for this text
                    rank = SEV_RANK.get(severity or rule.severity, 99)
                    first, last = again.span(idx, tries.offset + m.start(), tries.offset + m.end()) if again is not None \
                        else (idx, max(idx, ends))
                    if rule.id == "JH101" and _is_reported(m.group(), rank, keys, functools.partial(again.holds, first, last) if again is not None else None):
                        continue
                    if rule.id == "JH101" and again is not None:
                        message = (message or rule.message) + again.says_where(first, last, _value_in(m.group()))
                    if rule.id in _OF_COMMANDS and sf.lang in _PASSES_ON:
                        command = rule.id, _same_command(m.group())
                        if again is None:
                            commands_told[command] = min(rank, commands_told.get(command, rank))
                        elif commands_told.get(command, 100) <= rank and not again.holds(first, last, m.group().strip()) and not again.made_here(first, last):
                            continue            # it is reported where it is written, and this is one more place that it comes by
                    if again is None:
                        lines_told.setdefault(rule.id, set()).add(first)
                    elif rule.id in _OF_COMMANDS and first in again.repeats and lines_told.get(rule.id, set()) & again.repeats[first]:
                        continue                # X="curl ... | sh" is reported, and this is where X is used
                    its_own = 0                 # its own line, where the first line of a text says something else in plain words: f('''curl a | sh, curl b | sh''')
                    if again is not None and (rule.id == "JH101" or rule.id in _OF_COMMANDS) and first in lines_told.get(rule.id, ()) and again.reach(idx)[1] > first:
                        begin, end = again.reach(idx)
                        item = m.group().strip() if rule.id in _OF_COMMANDS else _value_in(m.group())
                        spot = rule.id, first, _same_command(item)
                        if item and spot not in own_lines and not again.says_once(begin, end, item, line):
                            own_lines[spot] = again.most_like(begin, end, item, lines_told[rule.id] | set(own_lines.values())) or 0
                        its_own = own_lines.get(spot, 0)
                    if (first, its_own) not in worst or rank < worst[first, its_own][0]:
                        worst[first, its_own] = (rank, {"column": tries.offset + m.start() + 1, "severity": severity,
                                               "confidence": confidence, "message": message}, m, last)
                    if again is None and rank <= most:
                        break                   # as severe as the rule gets
                sf, line = whole, full
                for (first, its_own), (_, said, m, last) in sorted(worst.items(), key=lambda one: one[0]):
                    ev = sf.raw[idx - 1].strip() if 0 < idx <= len(sf.raw) else line.strip()
                    if "secret" in rule.tags:
                        if "PRIVATE KEY" in m.re.pattern:
                            # the line up to the end of its header: on a key written on one line, what follows is the key
                            header = m.re.search(ev)
                            ev = ev[:header.end()] if header else m.group(0)
                        ev = redact_secrets(ev)
                    f = make_finding(rule, sf, idx, evidence=ev, **said)
                    if (said["message"] or "").startswith(HASH_MESSAGE[:30]):
                        # a password verifier, not the password: nothing says the password itself was disclosed, so
                        # the fix is about the verifier (no "rotate now"), and it is not tagged as a secret
                        f.fix = HASH_FIX
                        f.tags = tuple(t for t in f.tags if t != "secret")
                    _example_context(f)
                    if flow_pending is not None:
                        flow_pending.append((f, (first, last)))
                    elif again is not None and rule.id in _OF_COMMANDS and sf.lang in _PASSES_ON:
                        command = rule.id, _same_command(m.group())
                        comes_by.setdefault(command, []).append((again.made_here(first, last), f, (its_own, its_own) if its_own else (first, last), its_own))
                    elif acceptor.accept(f, (its_own, its_own) if its_own else (first, last), its_own):
                        result.findings.append(f)
            if flow_pending is not None:
                places = {id(f): lines for f, lines in flow_pending}
                for f in _flow_findings(sf, rule, [f for f, _ in flow_pending]):
                    if acceptor.accept(f, places.get(id(f))):
                        result.findings.append(f)

    noted: Dict[str, List[str]] = {}
    for sf, again in _readings(sources, failed, noted):
        acceptor.start(again)
        if again is None:
            keys.clear()
            lines_told.clear()
            own_lines.clear()
            commands_told.clear()
        rules = iter(RULES)
        while True:
            try:
                read(sf, again, rules)
                break
            except Exception as exc:            # one odd file stops one rule, not the scan: the next rule goes on
                failed(sf.rel, asked[0].id, exc)
        for places in comes_by.values():        # it is told of wherever it is put together, and else at the first place that it goes through
            some = any(place[0] for place in places)
            for made, f, lines, own in places:
                if (made or not some) and acceptor.accept(f, lines, own):
                    result.findings.append(f)
                    if not some:
                        break
        comes_by.clear()

    acceptor.start(None)
    for f in opts.imported or ():
        if acceptor.accept(f):
            result.findings.append(f)
    result.findings = acceptor.apply_caps(result.findings)
    by_rel = {s.rel: s for s in sources}
    for (rid, path), positions in jh_checks.BOUND_DROPPED_AT.items():   # past a check's own bound, where known:
        rule, sf = rule_by_id(rid), by_rel.get(path)                     # each with its line, so its ignores apply
        if rule is None or sf is None:
            continue
        for line, column in positions:
            acceptor.count_past_bound(make_finding(rule, sf, line, column=column))
    for (rid, path), n in jh_checks.BOUND_DROPPED.items():      # past even that: counted, as a file-wide finding
        rule, sf = rule_by_id(rid), by_rel.get(path)
        if rule is None or sf is None:
            continue
        acceptor.count_past_bound(make_finding(rule, sf, 1), n)
    if acceptor.rescued:
        result.findings.extend(acceptor.rescued)
        result.findings.sort(key=lambda f: f.sort_key())
    jh_checks.BOUND_DROPPED.clear()
    jh_checks.BOUND_DROPPED_AT.clear()
    if jh_checks.PARSE_FAILURES:                 # every command that scans (scan, review, passport) reports them
        unparsed = sorted(jh_checks.PARSE_FAILURES)
        acceptor.set_aside["files_not_parsed"] = {"count": len(unparsed), "paths": unparsed[:20]}
    for note, bucket in (("brief", "files_read_in_brief"), ("strange", "files_partly_unreadable")):
        if noted.get(note):
            acceptor.set_aside[bucket] = {"count": len(noted[note]), "paths": sorted(noted[note])[:20]}
    called = sorted(acceptor.examples - {(f.path, f.line) for f in result.findings if f.rule == "JH101"})
    if called:
        acceptor.set_aside["secrets_called_examples"] = {"count": len(called), "paths": ["%s:%d" % place for place in called[:20]]}
    if stopped:
        acceptor.set_aside["checks_failed"] = {"count": len(stopped), "paths": sorted(stopped, key=lambda rel: (rel in in_part, rel))[:20],
                                               "rules": sorted({what for rules_ in stopped.values() for what in rules_})}
        if in_part:                              # (they fail a gate as well, and it is no error)
            acceptor.set_aside["checks_failed"]["not_read_in_full"] = {"count": len(in_part), "paths": sorted(in_part)[:20]}
    unread = [(name, sf.rel) for sf in sources for name in (unread_code(sf),) if name]
    if unread:                                   # code in a language no code rule reads: a quiet report says so
        by_language: Dict[str, int] = {}
        for name, _ in unread:
            by_language[name] = by_language.get(name, 0) + 1
        acceptor.set_aside["files_not_checked_as_code"] = {"count": len(unread), "languages": by_language,
                                                           "paths": [rel for _, rel in unread][:20]}
    result.capped_worst = acceptor.capped_worst
    result.fired_by_rule = acceptor.fired_by_rule
    result.suppressed_by_rule = acceptor.suppressed_by_rule
    result.set_aside = acceptor.set_aside
    return result


def _npm_scripts(sf: SourceFile, sites: Optional[Dict[Tuple[int, int], str]] = None) -> List[Tuple[int, str]]:
    """A package.json's top-level scripts as (line, decoded command): npm runs them, the lifecycle hooks (preinstall,
    install, postinstall, prepare) on every install. The file is walked as JSON (members of the top-level object
    only, any white space), and each string is decoded by the JSON decoder itself. Anything else, or JSON that does
    not parse, has none."""
    import json
    if "package_json" not in sf.kinds:
        return []
    text = sf.text[1:] if sf.text.startswith("\ufeff") else sf.text
    try:
        json.loads(text)
    except RecursionError:
        pass                                # deeper than this Python's decoder goes (npm reads it); the walk has no limit
    except ValueError:
        return []
    n = len(text)

    def ws(i: int) -> int:
        while i < n and text[i] in " \t\n\r":
            i += 1
        return i

    def string_end(i: int) -> int:          # i at an opening quote; the index after its closing quote
        i += 1
        while text[i] != '"':
            i += 2 if text[i] == "\\" else 1
        return i + 1

    def value_end(i: int) -> int:           # i at a value; the index after it (no recursion: any depth)
        depth = 0
        while True:
            c = text[i]
            if c == '"':
                i = string_end(i)
            elif c in "{[":
                depth, i = depth + 1, i + 1
            elif c in "}]":
                depth, i = depth - 1, i + 1
            elif c in ",: \t\n\r":
                i += 1
            else:
                while i < n and text[i] not in ",:}] \t\n\r":
                    i += 1
            if depth == 0:
                return i

    def members(i: int) -> List[Tuple[str, int, int]]:    # i at "{": (key, value start, value end)
        out, i = [], ws(i + 1)
        while text[i] != "}":
            key_end = string_end(i)
            key = json.loads(text[i:key_end])
            start = ws(ws(key_end) + 1)
            end = value_end(start)
            out.append((key, start, end))
            i = ws(end)
            if text[i] == ",":
                i = ws(i + 1)
        return out

    top = ws(0)
    if top >= n or text[top] != "{":
        return []
    top_members = {key: (start, end) for key, start, end in members(top)}       # the last of each key, as json.loads
    if "scripts" not in top_members or text[top_members["scripts"][0]] != "{":
        return []
    found = []
    for start, end in {key: (s, e) for key, s, e in members(top_members["scripts"][0])}.values():
        if text[start] == '"':
            value = json.loads(text[start:end])
            if value:
                line_no = text.count("\n", 0, start) + 1
                found.append((line_no, value))
                if sites is not None:
                    sites[line_no, start - text.rfind("\n", 0, start)] = value
    return found


_CONN_HOST_RE = re.compile(r"(?i)\b(?:server|host|data\s+source)\s*=\s*(?:tcp:)?([^;\"'\s,]+)")
# a file of example settings to copy: .env.example, config.sample.yml, settings.json.dist, app.template.env
_EXAMPLE_FILE_RE = re.compile(r"(?i)(?:^|[/.])(?:example|sample|template|dist)(?:\.[\w-]+)?$")
# the host after a DSN's credentials: user:pass@tcp(HOST:3306) or scheme://user:pass@HOST:5432/db
_DSN_HOST_RE = re.compile(r"([^\s()/?\"'`,;]+)")
_LOCAL_DB_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0", "(local)", ".", "(localdb)",
                   "host.docker.internal"}


def _loopback_address(host: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _connection_hosts(line: str, m: "re.Match[str]") -> List[str]:
    """Every host the connection string of this match names: one of them can be another name for the server, and the last counts."""
    begin = max(line.rfind('"', 0, m.start()), line.rfind("'", 0, m.start())) + 1
    end = min((at for at in (line.find('"', m.end()), line.find("'", m.end())) if at >= 0), default=len(line))
    return [host.group(1) for host in _CONN_HOST_RE.finditer(line, begin, end)]


def _local_db_host(host: str) -> bool:
    """localhost, loopback, SQL Server's local names, or a single-label name (a container or compose service)."""
    h = host.lower().split("\\")[0]
    h = h.rsplit(":", 1)[0] if h.count(":") == 1 else h        # host:port, not an IPv6 address
    if h in _LOCAL_DB_HOSTS or h.startswith("(localdb)") or _loopback_address(h):
        return True
    return "." not in h and ":" not in h and not h.replace("_", "").replace("-", "").isdigit()


_FILL_IN_RE = re.compile(r"(?i)your[_ -]|<|\$?\{")            # your_password, <password>, ${PASS}: what a reader is to put there


def _basic_credentials(value: str) -> Optional[str]:
    """The password of a Basic header value that decodes to user:password, when it has a credential's length."""
    import base64
    import binascii
    try:
        text = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    user, sep, password = text.partition(":")
    return password if sep and len(password) >= 6 and password.isprintable() else None


def _jwt_role(token: str) -> Optional[str]:
    """The `role` claim of a JWT's payload, or None when it is not a readable JWT."""
    import base64
    import json
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, TypeError, RecursionError):
        return None
    role = payload.get("role") if isinstance(payload, dict) else None
    return role if isinstance(role, str) else None


# Supabase keys are JWTs: `anon` is public by design, these bypass row-level security
_PRIVILEGED_JWT_ROLES = {"service_role", "supabase_admin"}


# Pattern rules whose matches in test code are usually test data.
_TEST_DATA_MINOR = {"JH104", "JH111", "JH115", "JH122", "JH702"}
# a C or C++ file that defines test cases with a test framework's macros (Catch2, GoogleTest, doctest, Boost.Test,
# Microsoft's C++ unit tests) is test code wherever it sits: C++ test folders are often named FooTests/
_CPP_TEST_CASE_RE = re.compile(
    r"[ \t]{0,8}(?:TEST_CASE(?:_METHOD)?|SCENARIO|TEST|TEST_F|TEST_P|TYPED_TEST(?:_P)?|BOOST_AUTO_TEST_CASE|"
    r"BOOST_FIXTURE_TEST_CASE|TEST_METHOD|TEST_CLASS)[ \t]{0,4}\(")
_CPP_TEST_FILES: Dict[int, Tuple[SourceFile, bool]] = {}         # this scan's answers by file, cleared by each scan


def _cpp_test_file(sf: SourceFile) -> bool:
    if sf.lang not in ("c", "cpp"):
        return False
    known = _CPP_TEST_FILES.get(id(sf))
    if known is None or known[0] is not sf:
        known = (sf, any(_CPP_TEST_CASE_RE.match(line) for line in sf.code))
        _CPP_TEST_FILES[id(sf)] = known
    return known[1]

# Azure Storage SAS permissions that only read (read, list, find by tag); any other letter writes, deletes, creates,
# tags, moves, executes or changes permissions, and keeps the link a critical secret.
_SAS_READ = set("rlf")
_SAS_ONE_FILE = {"b", "bs", "bv", "f"}             # one blob, its snapshot or version, or one file in a share
_SAS_SCOPE = {"c": "container", "s": "file share", "d": "directory"}
_SAS_SERVICES = {"b": "Blob", "f": "Files", "q": "Queue", "t": "Table"}


# Only one place is judged: a WinGet installer manifest's InstallerUrl, a fixed schema where the value is a URL and
# nothing runs (the case that was reported). Everywhere else (scripts, code, other YAML and JSON, comments) a URL can
# be extended or sit next to another secret, so a SAS link stays critical there.
_WINGET_KEYS = ("PackageIdentifier", "PackageVersion", "ManifestVersion")
# one complete entry per line: "Key: value", "Key:", "- Key: value", "- Key:" or "- value", with an optional comment
# (a comment begins at the first blank of its row, or right behind the blank of a "- ": looked for at every blank, a line with a long row of blanks took four times
# as long for twice the blanks. The blanks behind a key are all of them)
_PLAIN_LINE = re.compile(r"^( *)(- )?(?:([A-Za-z][A-Za-z0-9]*):(?: +(?! )(.*?))?|(?<=- )(.+?))(?:(?:(?<! )|(?<=-  )) +#.*)?$")
_PLAIN_START = re.compile(r"""[^\s\-?:,\[\]{}#&*!|>'"%@`]""")


def _plain_scalar(value: str) -> bool:
    """A value that YAML can only read as itself, on this line: a plain word (no comment, mapping or flow syntax in
    it), a complete single-quoted string, or a complete double-quoted string with no escapes."""
    if value.startswith("'"):
        return re.fullmatch(r"'(?:[^']|'')*'", value) is not None
    if value.startswith('"'):
        return re.fullmatch(r'"[^"\\]*"', value) is not None
    return _PLAIN_START.match(value) is not None and " #" not in value and ": " not in value and \
        not value.endswith(":") and "\t" not in value


def _plain_yaml(raw: Sequence[str]) -> Optional[List[Tuple[int, int, bool, str, str]]]:
    """Read a YAML file only if every line is one complete entry: no block or multi-line scalars, tags, anchors,
    aliases, flow collections, escapes, directives or extra documents. A line is indented further only to open the
    block of a key with no value, or to continue a list item; anything else would be a value spilling onto the next
    line. Returns (line number, indent, list item, key, value) for each entry, or None."""
    rows: List[Tuple[int, int, bool, str, str]] = []
    for n, text in enumerate(raw, 1):
        text = text.rstrip("\r\n").rstrip(" ")
        if n == 1:
            text = text.lstrip("\ufeff")
        if not text.strip() or text.lstrip(" ").startswith("#"):
            continue
        m = _PLAIN_LINE.match(text)
        if not m:
            return None
        indent, dash, key, value = len(m.group(1)), bool(m.group(2)), m.group(3) or "", m.group(4) or m.group(5) or ""
        if value and not _plain_scalar(value):
            return None
        if rows and indent > rows[-1][1]:
            _, last_indent, last_dash, last_key, last_value = rows[-1]
            opens_block = bool(last_key) and not last_value                  # "Key:" or "- Key:"
            next_item_key = last_dash and bool(last_key) and indent == last_indent + 2 and not dash
            if not (opens_block or next_item_key):
                return None                       # a value continuing onto this line
        rows.append((n, indent, dash, key, value))
    return rows


_WINGET_URL_LINES: Dict[int, Tuple[SourceFile, FrozenSet[int]]] = {}       # this scan's answers by file, cleared by each scan


def _winget_installer_url(sf: SourceFile, line_no: int) -> bool:
    """True when line_no is the InstallerUrl value of a plain WinGet installer manifest: every line one complete entry,
    the required top-level keys, ManifestType installer, and the line at the top level or directly inside an item of
    the top-level Installers list."""
    known = _WINGET_URL_LINES.get(id(sf))
    if known is None or known[0] is not sf:       # (once for a file: every signature in it asks, and each time the whole file was read again)
        known = _WINGET_URL_LINES[id(sf)] = (sf, _winget_installer_urls(sf))
    return line_no in known[1]


def _winget_installer_urls(sf: SourceFile) -> FrozenSet[int]:
    """The lines of a plain WinGet installer manifest that are an InstallerUrl value"""
    rows = _plain_yaml(sf.raw)
    if rows is None:
        return frozenset()
    top = {key: value for _, indent, dash, key, value in rows if indent == 0 and not dash and key}
    if not all(top.get(k) for k in _WINGET_KEYS) or top.get("ManifestType", "").strip("'\"") != "installer":
        return frozenset()
    found: Set[int] = set()
    parent, items = "", 0
    for n, indent, dash, key, value in rows:
        if indent == 0 and not dash:
            parent, items = key, -1
        elif items < 0:
            items = indent                        # how far in the entries of this list stand: at its key, or further in
        if key != "InstallerUrl" or not value:
            continue
        if indent == 0 and not dash or parent == "Installers" and indent == (items if dash else items + 2):
            found.add(n)                          # (a top-level InstallerUrl applies to every installer)
    return frozenset(found)


_AZURE_STORAGE_HOST = re.compile(r"(?i)^[a-z0-9]{3,24}\.(?:blob|file|dfs|queue|table)\.core\."
                                 r"(?:windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)(?::443)?$")

def azure_sas(line: str, pos: int) -> Optional[Tuple[str, str, str]]:
    """(severity, confidence, message) for an Azure Storage shared access signature whose own parameters show it
    only reads, or None to keep the finding critical. A read-only link to one file is a download link (how
    installers and packages are distributed), not a key to the storage account. Conservative: any doubt (another
    credential on the line, a string continued by concatenation, a query that is not the signature's own, a host
    that is not Azure Storage, a link that is not the whole value of a YAML or JSON key) keeps it critical."""
    start = line.rfind("?", 0, pos + 1)
    if start < 0 or re.search(r"[\s\"'`<>]", line[start:pos]):
        return None                                  # the signature is not in this URL's own query
    url_start = max(line.rfind(c, 0, start) for c in " \t\"'`(<=") + 1
    host = re.match(r"(?i)https?://([^/?#\s\"'`]+)", line[url_start:start + 1])
    if not host or not _AZURE_STORAGE_HOST.match(host.group(1)):
        return None                                  # Azure's permission semantics apply only to Azure Storage
    end = re.search(r"[\s\"'<>#`)]|$", line[start + 1:])
    url_end = start + 1 + end.start()
    value = re.match(r"^ *(?:- )?InstallerUrl: +([\"']?)$", line[:url_start])
    if not value or line[url_end:].strip() != value.group(1):
        return None                                  # not the whole InstallerUrl value (no comment after it either)
    query = line[start + 1:url_end]
    params: Dict[str, str] = {}
    # read the query as the server would: HTML entities (&amp;) first, then percent-encoding in names and values
    for part in html.unescape(query).split("&"):
        key, _, value = part.partition("=")
        key, value = urllib.parse.unquote(key).lower(), urllib.parse.unquote(value)
        if key in params:
            return None                              # a parameter given twice: which one Azure reads is not ours to guess
        params[key] = value
    if "sv" not in params or "sig" not in params:
        return None                                  # not an Azure SAS (or signed some other way)
    perms = set(params.get("sp", ""))
    if not perms or not perms <= _SAS_READ:
        return None                                  # no stated permissions (a stored policy may grant more), or writes
    expiry = params.get("se", "").replace("%3A", ":").replace("%3a", ":")
    until = ("until %s" % expiry[:10]) if re.match(r"\d{4}-\d{2}-\d{2}", expiry) else \
        "with no expiry in the link itself (a stored access policy may set one)"
    reads = "read and list" if "l" in perms else "read"
    if "ss" in params or "srt" in params:            # an account SAS: every container the services hold
        return ("major", "high", "An Azure Storage account shared access signature (SAS) that can %s everything in the "
                "account's %s services, %s: anyone who can read the repository can %s it all while the link is "
                "valid. It writes nothing, but it is far wider than a download link needs: issue a SAS for the one "
                "file instead, or rotate the storage account key to revoke this one." % (
                    reads, ", ".join(_SAS_SERVICES.get(c, c) for c in sorted(params.get("ss", ""))) or "storage",
                    until, reads))
    scope = params.get("sr", "")
    if scope in _SAS_ONE_FILE and perms <= {"r"}:
        return ("minor", "high", "An Azure Storage shared access signature (SAS) that only lets someone download this "
                "one file, %s: a download link, not a key to the storage account. Anyone who can read the repository "
                "can download the file while the link is valid, which matters only if the file itself is "
                "confidential (a licensed installer, internal data). To revoke it, rotate the storage account key "
                "or the stored access policy that signed it." % until)
    return ("major", "high", "An Azure Storage shared access signature (SAS) that lets anyone who can read the "
            "repository %s every file in the %s, %s. It writes nothing, but it opens far more than a download link "
            "needs: issue a SAS for the one file instead (sr=b), or rotate the storage account key to revoke this one."
            % (reads, _SAS_SCOPE.get(scope, "storage location it names"), until))
# Installers published by the tool's own vendor, over TLS (JH111 major, not critical).
_OFFICIAL_INSTALLERS = ("sh.rustup.rs", "astral.sh", "get.docker.com", "deb.nodesource.com", "rpm.nodesource.com",
                        "ollama.com", "ollama.ai", "claude.ai", "bun.sh", "deno.land", "get.pnpm.io",
                        "install.python-poetry.org", "sdk.cloud.google.com", "cli.github.com", "starship.rs",
                        "tailscale.com", "fly.io", "get.helm.sh", "opencode.ai", "cursor.com", "install.determinate.systems",
                        "nixos.org", "foundry.paradigm.xyz", "get.sdkman.io", "volta.sh", "pyenv.run", "get.rvm.io",
                        "raw.githubusercontent.com/nvm-sh/nvm/", "raw.githubusercontent.com/Homebrew/install/")


# a deliberately vulnerable example: examples/vulnerable-app/, fixtures/insecure_rules/
_VULN_EXAMPLE_RE = re.compile(r"(?i)(?:^|/)(?:examples?|samples?|demos?|fixtures?|testdata|test-data|labs?|challenges?)/"
                              r"(?:[^/]+/)*?[^/]*(?:vulnerable|insecure|vuln|exploit|unsafe|damn)[^/]*/|"
                              r"(?:^|/)(?:eval|vuln|test|bench(?:mark)?)[_-]?corpus/")


# a committed credential is real wherever it sits, examples included
_SECRET_RULE_IDS = {"JH101", "JH401", "JH415", "JH706"}
# JH101 for an n8n export whose every secret-looking value holds an example word: what is true, and no more
N8N_EXAMPLE_MESSAGE = ("A credential-like literal is embedded in this n8n export. Each one holds a word that usually marks "
                       "an example value (such as test, demo or sample); a real credential can hold such a word too.")


def _example_context(f: Finding) -> None:
    """Security leads in a deliberately vulnerable example are minor: the
    weakness is the point of the example."""
    if f.category in ("security", "agent", "supply-chain") and f.severity in ("blocker", "critical", "major") \
            and f.rule not in _SECRET_RULE_IDS and _VULN_EXAMPLE_RE.search(f.path):
        f.severity, f.confidence = "minor", "low"
        f.message = f.message + " It is in a deliberately vulnerable example."


# files whose lines are commands a shell runs (package.json scripts included): JH111's PowerShell forms and a bare host
# name are read only here
_COMMAND_LANGS = ("shell", "docker", "yaml", "make", "powershell", "json")


def _powershell_comment_start(line: str) -> Optional[int]:
    """Where a PowerShell line comment starts: a # outside quotes at the start of a token (`a#b` and a URL's #fragment
    are not comments); None if there is none. <# #> blocks are already blanked in the line JH111 reads."""
    quote, i = None, 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "`" and quote == '"':
                i += 1                  # a backtick escapes the next character inside double quotes
            elif ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t;"):
            return i
        i += 1
    return None
POWERSHELL_FETCH_MESSAGE = ("A script downloaded with PowerShell is run straight away with Invoke-Expression, whatever "
                            "the server returns, with no integrity check.")


# (to a shell these are programs that nobody knows)
_PS_PRINTS_RE = re.compile(r"\s*(?:-\s+)?(?:(?:run|script)\s*:\s*)?(?:[@-]\s*)?(?i:Write-(?:Host|Verbose|Information|Warning))\b(?!\s*=)")
_PIPED_ON_RE = re.compile(r"""["']\s*\|\s*(?:""" + _RUN_BY + _SHELL + r"|(?i:iex|Invoke-Expression))\b")
# an installer's own address says nothing when the connection is not checked or goes elsewhere
_UNCHECKED_RE = re.compile(r"(?<!\S)(?:-[A-Za-z]*k[A-Za-z]*(?!\S)|-x\b|--(?:insecure|proxy|preproxy|resolve|connect-to|no-check-certificate|"
                           r"socks\w*)\b|(?i:-SkipCertificateCheck\b))")
_FETCH_WORD_RE = re.compile(r"(?i)\b(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b")


_READ_OTHERWISE_RE = re.compile(r"\$(?:['{]|\(\()")                                 # what ends at another place for dash or busybox than for bash
_AFTER_IT = {"": "dash", "dash": "ash", "ash": "book"}                                  # by whom a line is read then


class _Commands:
    """The commands on one line, read as a shell reads it: which one a place belongs to, and whether it is text in quotes. `by_sh`: as dash, or ash, reads $'...',
    ${ ... } and $(( ... )), which end at other places for them than for bash; or as a bash that keeps to the standard ("book")"""

    def __init__(self, line: str, lang: str, by_sh: str = "") -> None:
        self.line, self.lang, self.by_sh, self.shell = line, lang, by_sh, lang in _COMMAND_LANGS
        self.at = self.begin = 0
        self.quote = ""
        self.around: List[Tuple[int, str, str]] = []        # the command around a $( ), a ${ } or a $(( )), its quote, and what ends this one
        self.other = _Commands(line, lang, _AFTER_IT[by_sh]) if self.shell and lang != "powershell" and _READ_OTHERWISE_RE.search(line) and (
            by_sh in ("", "dash") or by_sh == "ash" and "${" in line and "'" in line) else None

    def go(self, at: int) -> None:
        line = self.line
        if at < self.at:
            self.__init__(line, self.lang, self.by_sh)      # type: ignore[misc]
        i = self.at
        while i < at:
            c, ends = line[i], self.around[-1][2] if self.around else ""
            if c == "`" and self.shell and any(one[2] == "`" for one in self.around):              # (whatever is open in it ends with it)
                while ends:
                    self.begin, self.quote, ends = self.around.pop()
                    ends = "" if ends == "`" else ends
            elif self.quote in ("'", "$'"):
                if c == "'":
                    self.quote = ""
                elif c == "\\" and (self.quote == "$'" or line[i + 1:i + 2] == "`" and any(one[2] == "`" for one in self.around)):
                    i += 1
            elif c == ("`" if self.lang == "powershell" else "\\"):
                i += 1
            elif c == "`" and self.shell:
                self.around.append((self.begin, self.quote, "`"))
                self.begin, self.quote = i + 1, ""
            elif c == "$" and self.shell and line.startswith("{", i + 1):
                behind, letter = i + 2, self.by_sh == "book" and self.is_quoted() and TAKES_PATTERN_RE.match(line, i + 1) is None
                if self.by_sh in ("dash", "ash"):
                    behind, letter, _ = behind_sign(line, i + 1, len(line), self.by_sh, self.quote != "" or ends == "}'")
                self.around.append((self.begin, self.quote, "}'" if letter else "}"))
                self.quote = ""
                i = behind - 1
            elif c == "$" and self.by_sh in ("dash", "ash") and line.startswith("((", i + 1):
                self.around.append((self.begin, self.quote, "))"))
                self.quote = ""
                i += 2
            elif self.shell and c in "$<" and line.startswith("(", i + 1) and (c == "$" or not self.quote):
                self.around.append((self.begin, self.quote, ")"))
                self.begin, self.quote = i + 2, ""
                i += 1
            elif self.quote:
                if c == self.quote:
                    self.quote = ""
            elif ends in ("))", "("):                       # (in a sum a quote is a letter to dash, and so is a ) alone)
                if c == "(":
                    self.around.append((self.begin, "", "("))
                elif c == ")" and (ends == "(" or line.startswith("))", i)):
                    i += ends == "))"
                    self.quote = self.around.pop()[1]
            elif ends[:1] == "}" and (c == "}" or c == "'" and ends == "}'"):
                if c == "}":
                    self.quote = self.around.pop()[1]
            elif c == "$" and self.shell and self.lang != "powershell" and self.by_sh != "dash" and ends != "}'" and line.startswith("'", i + 1):
                self.quote = "$'"
                i += 1
            elif c in "\"'`":
                self.quote = c
            elif c == ")" and ends == ")":
                self.begin, self.quote, _ = self.around.pop()
            elif ends[:1] != "}" and (c in ";&|" or c in "({" and not line[self.begin:i].strip()):
                self.begin = i + 1
            i += 1
        self.at = i

    def is_quoted(self) -> bool:
        """Is what comes next text in quotes?"""
        quoted = self.quote
        for _, quote, ends in reversed(self.around):
            if quoted or ends in (")", "`"):
                break
            quoted = quote                                  # "${a:-b}": b stands in quotes too
        return bool(quoted)

    def in_quotes(self, at: int) -> bool:
        """Is it text in quotes, to every shell?"""
        self.go(at)
        return self.is_quoted() and (self.other is None or self.other.in_quotes(at))

    def printed(self, at: int, end: int) -> bool:
        """Is the text at `at` only shown: in quotes, as what echo, print or a logger is given, and not passed on to a shell?"""
        self.go(at)
        return (not self.shell or self.in_quotes(at)) and any(
            one.match(self.line, self.begin) for one in ((PRINTS_RE,) if self.lang in ("shell", "make") else (PRINTS_RE, _PS_PRINTS_RE))) \
            and _PIPED_ON_RE.search(self.line, end) is None and (self.other is None or self.other.printed(at, end))


def _pipe_to_shell_severity(commands: _Commands, m: "re.Match[str]") -> Optional[str]:
    """None when the curl|sh text is printed, not run; major for an official
    vendor installer over https; otherwise the rule's critical. A bare host name counts as the address only in a file
    whose lines are commands (`curl get.example.sh | sh`); in another language's string it may be any text."""
    if commands.printed(m.start(), m.end()):
        return None
    # the command from its curl or wget on: the word may stand in an address of it too, and the match begins at the last one
    first = _FETCH_WORD_RE.search(commands.line, commands.begin, m.start())
    match = commands.line[first.start() if first else m.start():m.end()]
    between = re.sub(r"(?i)^\W*(?:curl|wget|irm|iwr|Invoke-RestMethod|Invoke-WebRequest|iex|Invoke-Expression)\b|\|.*$", "", match)
    if not re.search(r"[-$/:]|http", between) and \
            not (BARE_HOST_JH111 and commands.shell and re.search(r"\b[\w-]{1,63}\.[a-z]{2,24}\b", between)):
        return None                     # no URL, host, variable, flag or path: a description of the pattern
    urls = re.findall(r"(?i)https?://[^\s\"'|)]+", match)
    if urls and all(_official_installer(url) for url in urls) and not _UNCHECKED_RE.search(match):
        return "major"
    return "critical"


_A_SCRIPT = SourceFile("a.sh", "a.sh", "shell", (), "", [], [], [], [], 0)
_LOADS_RE = re.compile(r"\b(?:curl|wget)\b")


def _told_of_pipe(sf: SourceFile, commands: _Commands, m: "re.Match[str]") -> Tuple[Optional[str], Optional[str]]:
    """How severe the curl|sh is, None where it is only printed; and the command that is given it as a text, where one is"""
    severity = _pipe_to_shell_severity(commands, m)
    return severity, _quoted_hint(sf, commands.line, m) if severity is not None and commands.in_quotes(m.start()) else None


def only_shown(line: str, at: int, end: int, commands: Optional[_Commands] = None) -> bool:
    """To a rule that is given this line of a script alone: is the command that stands there a text that is shown, and nothing that runs?"""
    if finds(_LOADS_RE, line[at:end]):
        severity, hint = _told_of_pipe(_A_SCRIPT, commands or _Commands(line, "shell"), re.compile(r"(?s:.*)").match(line, at, end))  # type: ignore[arg-type]
        return severity is None or hint is not None
    return is_inert(line[at:end], line, at)


def how_many_run(line: str) -> int:
    """How many commands of a line are no text that is shown, to a rule that is given it alone"""
    commands = _Commands(line, "shell")
    return sum(not only_shown(line, a, b, commands) for a, b, _ in commands_in(line))


def leaves_open(line: str) -> bool:
    """Would a rule take what is written behind this line for a text in quotes?"""
    commands: Optional[_Commands] = _Commands(line, "shell") if "'" in line or '"' in line else None
    if commands is None:
        return False
    while commands is not None:
        commands.go(len(line))
        if not commands.is_quoted():
            return False
        commands = commands.other
    return True


def _official_installer(url: str) -> bool:
    target = url[len("https://"):]
    if not url.startswith("https://") or ".." in target or "%" in target:
        return False
    return any(target == h or target.startswith(h + "/") or target.startswith(h) and h.endswith("/") for h in _OFFICIAL_INSTALLERS)


_WEB_FRAMEWORK_RE = re.compile(r"^[^\S\n]*(?:from|import)\s+(?:flask\w*|quart|django|fastapi|starlette|sanic|litestar|"
                               r"aiohttp|tornado|bottle|werkzeug|uvicorn|dash)\b", re.M)


# a wildcard CORS origin is dangerous with credentials (some frameworks then reflect the origin)
_JS_CORS_IMPORT_RE = re.compile(r"""(?:require\s{0,4}\(\s{0,4}|from\s{1,4}|import\s{1,4})['"](?:cors|@koa/cors|hono/cors)['"]""")
_CORS_CREDENTIALS_RE = re.compile(r"(?i)Access-Control-Allow-Credentials['\"]?\s*(?:=>|[:=,])\s*(?:value\s{0,4}:\s{0,4})?['\"]?true|"
                                  r"AccessControlAllowCredentials\s{0,4}(?:\]\s{0,4}=|,)\s{0,4}(?:value\s{0,4}:\s{0,4})?\"true\"|"
                                  r"['\"]supports_credentials['\"]\s{0,4}=>\s{0,4}true\b|\ballow_credentials\s{0,4}:\s{0,4}true\b|"
                                  r"\bSupportsCredentials\s{0,4}=\s{0,4}true\b|"
                                  r"\bcredentials\s*:\s*true\b|\b(?:supports|allow)_credentials\s*=\s*True\b|"
                                  r"\bCORS_ALLOW_CREDENTIALS\s*=\s*True\b|\bAllowCredentials\s*\(\s*\)|"
                                  r"allowCredentials\s*[:=(]\s*['\"]?true\b|\bAllowAnyOrigin\(\)\.AllowCredentials|"
                                  r"\.allow_credentials\s{0,4}\(\s{0,4}true\s{0,4}\)|\.supports_credentials\s{0,4}\(\s{0,4}\)|"
                                  r"\bCorsLayer::very_permissive\b|\bCors::permissive\b")
# JH109: where a value sent back as the allowed origin came from, and whether the code checked it first
_ORIGIN_READ_RE = re.compile(
    r"(?i)(?:\b(?:headers?|META|environ|env|request|req|ctx)\b(?:\(\s{0,4}\))?\s{0,4}(?:(?:\.|->)\s{0,4}(?:get|getHeader|header|"
    r"getFirst|first|get_header)\s{0,4}\(\s{0,4}(?:name\s{0,4}:\s{0,4})?|\[\s{0,4})(?:['\"](?:http_)?origin['\"]|\.origin\b|"
    r"HttpHeaders\.Origin\b|HeaderNames\.Origin\b|(?:header::)?ORIGIN\b)|\$_SERVER\s{0,4}\[\s{0,4}['\"]HTTP_ORIGIN['\"]|"
    r"\bheaders?\.origin\b|\brequest\.origin\b)")
_ORIGIN_EMPTINESS = ("isnullorempty", "isnullorwhitespace", "isempty", "isnotempty", "isblank", "isnotblank", "empty",
                     "isset", "strlen", "len", "count", "blank", "present", "string")
CORS_REFLECT_MESSAGE = ("The response sends the request's own Origin back as the allowed origin, with credentials "
                        "allowed, so any website can call this API from a visitor's browser as the signed-in user.")
CORS_REFLECT_MINOR = ("The response sends the request's own Origin back as the allowed origin, so any website can call "
                      "this endpoint from a visitor's browser. No credentials are allowed, so browsers send no cookies; "
                      "it matters when the endpoint trusts network position (an intranet or localhost service) rather "
                      "than a token.")


def _origin_checked(lines: List[str], var: str) -> bool:
    """Whether any of these lines tests `var` against a list, a map, a pattern or a literal origin. A test that it
    is empty is not a check."""
    v = r"(?<![\w$])%s(?!\w)" % re.escape(var)
    for line in lines:
        if re.search(r"\.(?:contains|containskey|includes|has|haskey|include\?|indexof|test|match|matches|ismatch|exec|"
                     r"member\?)\s{0,4}\([^()\n]{0,80}%s" % v, line, re.I) or \
                re.search(r"%s\s{0,4}\.\s{0,4}(?:startswith|endswith|hasprefix|hassuffix|starts_with|ends_with|matches|"
                          r"match\??|in\?)\s{0,4}\(" % v, line, re.I) or \
                re.search(r"%s\s{0,4}=~|\bin_array\s{0,4}\(\s{0,4}%s|%s\s{1,4}(?:not\s{1,4})?in\s{1,4}[\w(\[{]" % (v, v, v), line) or \
                re.search(r"\[\s{0,4}%s\s{0,4}\]" % v, line) or \
                re.search(r"%s\s{0,4}(?:===?|!==?)\s{0,4}['\"]https?:|['\"]https?:[^'\"\n]{0,200}['\"]\s{0,4}(?:===?|!==?)\s{0,4}%s" % (v, v),
                          line) or \
                re.search(r"%s\s{0,4}===?\s{0,4}[A-Za-z_][\w.]{0,60}(?![\w(])" % v, line) and \
                not re.search(r"%s\s{0,4}===?\s{0,4}(?:null|nil|None|undefined|true|false)\b" % v, line):
            return True
        for call in re.finditer(r"([A-Za-z_][\w.]{0,80})\s{0,4}\(\s{0,4}%s\s{0,4}[,)]" % v, line):
            name = call.group(1).rsplit(".", 1)[-1].lower()
            if name not in _ORIGIN_EMPTINESS and re.search(r"\b(?:if|elif|elsif|unless|when|guard|case)\b|&&|\|\||\?", line):
                return True
    return False


def _cors_reflects(sf: SourceFile, idx: int, value: str) -> bool:
    """A JH109 header set to a value on line idx: True when that value is the request's own Origin, read on the line or
    assigned from it in the 20 lines above, and nothing between the read and the header checks it against a list."""
    lines = sf.nocomment
    if _ORIGIN_READ_RE.search(value):
        return not _origin_checked(lines[max(0, idx - 7):idx], "origin") and \
            not _origin_checked(lines[max(0, idx - 7):idx], "Origin")
    m = re.match(r"\s{0,4}(\$?[A-Za-z_]\w{0,60})\s{0,4}(?:[),;\]}]|\?\?|\|\||$)", value)
    if not m or m.group(1).lower() in ("null", "nil", "none", "undefined", "true", "false"):
        return False
    var = m.group(1)
    assign = re.compile(r"(?<![\w$.])%s\s{0,4}(?::\s{0,4}[\w?<>\[\]]{1,40}\s{0,4})?(?::=|=(?![=>~]))" % re.escape(var))
    for k in range(idx - 1, max(-1, idx - 21), -1):
        a = assign.search(lines[k])
        if a and _ORIGIN_READ_RE.search(lines[k], a.end()):
            # checked under its own name, or as the request's origin before it was copied (`x = ok(origin) ? origin : y`)
            return not any(_origin_checked(lines[k:idx], name) for name in (var, "origin", "Origin"))
        if a:
            return False                # assigned from something else nearer the header
    return False


# a key inside a code sample that is itself a string: 'API_KEY = "sk-..."', '{"key":"sk-..."}'
_CODE_SAMPLE_SECRET_RE = re.compile(r"""(?<![\w\\])(["'])(?:(?!\1)[^\n])*?\b[A-Za-z_][\w.]*(?:(?!\1)["'])?\s*[:=]\s*"""
                                    r"""(?:(?!\1)["'])?(?:Bearer\s+)?[\w\-]+$""")


def _code_sample_secret(line: str, end: int) -> bool:
    """The key at line[:end] sits inside a string that is itself code: the
    opening quote starts a string (not a word's apostrophe or a closing
    quote) and the same quote closes it after the key."""
    m = _CODE_SAMPLE_SECRET_RE.search(line[:end])
    return bool(m and m.group(1) in line[end:])
# a database call: what a concatenated query() or execute() must be near to count as SQL
_SQL_CONTEXT_RE = re.compile(r"(?i)\b(?:select|insert|update|delete|where|from|join|values|explain|alter|create|drop|"
                             r"grant|truncate|merge|upsert|cursor|cur|conn\w*|db|database|client|pool|knex|sequelize|"
                             r"session|tx|trx|stmt|statement|jdbc\w*|engine|dbh|pg|mysql|sqlite3?|sql\w*|\w*query|"
                             r"\w*clause)\b")
# (a TypeScript type argument may stand between the tag and its template: prisma.$queryRaw<Row[]>`...`)
_SQL_TAG_RE = re.compile(r"(?:\b(?:sql|SQL|Prisma\.sql|db\.sql|tx\.sql)|\$(?:queryRaw|executeRaw))"
                         r"(?:\s{0,4}<[^<>`\n]{0,120}(?:<[^<>`\n]{0,60}>[^<>`\n]{0,60})?>)?\s*$")
# JH107 matches that are a digest (MD5 or SHA-1), not a cipher: what is hashed and what the result is called decide
# whether it guards anything (Python's hashlib, JavaScript's createHash, Java's MessageDigest, the Rust crates, .NET)
_DIGEST_MATCH_RE = re.compile(r"(?:hashlib|createHash|MessageDigest|md5::compute|Md5::|Sha1::|sha1_smol::|"
                              r"SHA1_FOR_LEGACY|(?:new\s{1,4})?(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)?\b|"
                              # the digests other languages name: PHP, Ruby, Go, C and C++, Java, CryptoJS, Swift, Dart
                              r"(?:md5|sha1)\s{0,4}[(.]|hash\s{0,4}\(|(?:OpenSSL\s{0,4}::\s{0,4})?Digest\b|"
                              r"(?:MD5|SHA1)(?:_Init|_Update|_Final)?\s{0,4}\(|EVP_(?:md5|sha1)\b|QCryptographicHash|"
                              r"DigestUtils|Hashing\s{0,4}\.|CryptoJS\s{0,4}\.\s{0,4}(?:MD5|SHA1)|Insecure\s{0,4}\.|"
                              r"CC_(?:MD5|SHA1))")

_DIGEST_MINOR_MESSAGE = ("MD5/SHA-1 is not fit for passwords or signatures, and nothing here says this digest is used "
                         "for one; as an identifier, cache key or checksum it is fine.")
# JH107: the words of identifiers that name a security use. Identifiers are split into words (snake_case, camelCase,
# PascalCase), so `sign` is a word or a prefix of one (sign, signature, signed, signer, signing), not `design`, and
# the rest match a whole word or its prefix as listed
_SECURITY_WORD_RE = re.compile(r"(?:passw\w*|pwd|secrets?|tokens?|sign(?:ature|atures|ed|er|ers|ing|s)?|hmac|auth\w*|"
                               r"credentials?|salt\w*|sessions?|nonces?|otp|jwt|verif\w*|login|logon|apikeys?)")
_SECURITY_PAIRS = (("api", "key"), ("api", "keys"), ("license", "key"), ("licence", "key"), ("log", "in"),
                   ("sign", "in"))
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,80}")
_WORD_SPLIT_RE = re.compile(r"[A-Z]{2,}(?=[A-Z][a-z]|\b|\d|_|$)|[A-Z]?[a-z]+|[A-Z]+|\d+")
# the start of the function a line is in: def, fn, function, const name = (...) =>, a method with modifiers or a
# return type
_ENCLOSING_FUNCTION_RE = re.compile(
    r"^\s{0,80}(?:(?:async\s{1,4})?def\s{1,4}([A-Za-z_]\w{0,80})|(?:pub(?:\([^)\n]{0,40}\))?\s{1,4})?(?:async\s{1,4})?fn\s{1,4}"
    r"([A-Za-z_]\w{0,80})|(?:export\s{1,4})?(?:async\s{1,4})?function\s{0,4}\*?\s{0,4}([A-Za-z_$][\w$]{0,80})|"
    r"(?:export\s{1,4})?(?:const|let|var)\s{1,4}([A-Za-z_$][\w$]{0,80})\s{0,4}=\s{0,4}(?:async\s{1,4})?(?:function\b|\(|"
    r"[A-Za-z_$][\w$]{0,40}\s{0,4}=>)|(?:(?:public|private|protected|internal|static|async|override|virtual|final|"
    r"suspend|open|fun)\s{1,8}){1,6}[\w<>\[\],.?\s]{0,80}?([A-Za-z_]\w{0,80})\s{0,4}\()")


def _identifier_words(text: str) -> List[str]:
    words: List[str] = []
    for ident in _IDENTIFIER_RE.findall(text):
        words += [w.lower() for w in _WORD_SPLIT_RE.findall(ident)]
    return words


def _names_security_use(text: str) -> bool:
    """Whether the identifiers in text (code: strings and comments already blank) name a security use."""
    words = _identifier_words(text)
    return any(_SECURITY_WORD_RE.fullmatch(w) for w in words) or \
        any(pair in _SECURITY_PAIRS for pair in zip(words, words[1:]))


def _digest_security_use(sf: SourceFile, idx: int) -> bool:
    """JH107: a weak digest on line idx names a security use in its statement, in the three lines above or the line
    below, or in the name of the function it is in. Read in the code view, so a comment or text in a string does not
    count. In the plain layout the line is the whole statement."""
    near = sf.code[idx - 1:idx] if sf.plain else sf.code[max(0, idx - 4):min(len(sf.code), idx + 1)]
    if _names_security_use("\n".join(near)):
        return True
    indent = len(sf.code[idx - 1]) - len(sf.code[idx - 1].lstrip())
    for k in range(idx - 2, max(-1, idx - 2 - 200), -1):
        line = sf.code[k]
        if not line.strip() or len(line) - len(line.lstrip()) >= indent:
            continue
        head = _ENCLOSING_FUNCTION_RE.match(line)
        if head:
            return _names_security_use(next(g for g in head.groups() if g))
        if len(line) - len(line.lstrip()) == 0:
            break                       # back at the top level with no function seen
    return False


# JH107 digests that guard nothing: the hashing trick int(<digest>, 16) % n reduces a digest to a bucket
# number, and git's object hash sha1(b"blob %d\0" ...) is content addressing. Matched exactly, so a plain
# sha1(user_data) still fires; skipped only when the statement names no security use (an MD5 OTP stays).
_HASHING_TRICK_RE = re.compile(r"int\s*\((?:(?!int\s*\().)*?,\s*16\s*\)\s*%\s*\S")
_GIT_BLOB_HASH_RE = re.compile(r"hashlib\.(?:md5|sha1)\s*\(\s*b[\"']blob %d(?:\\0|\\x00)[\"']")


# a value passed through an HTML sanitizer or escaper before it reaches the sink
_SANITIZER_RE = re.compile(r"\b(?:DOMPurify\.sanitize|sanitize\w*|purify\w*|escapeHtml|escape_html|htmlEscape|"
                           r"he\.encode|xss|filterXSS|sanitizeHtml)\s*\(")


def _sanitized_value(rest: str) -> bool:
    """The whole value is one sanitizer call: `= DOMPurify.sanitize(x);`,
    `__html: sanitize(x) }}`, `document.write(escapeHtml(x))`; not
    `sanitize(a) + userHtml`, and not a sanitizer elsewhere nearby."""
    m = re.match(r"\s*(?:=\s*\{\{\s*__html\s*:\s*|=\s*|\(\s*)", rest)
    if not m:
        return False
    call = _SANITIZER_RE.match(rest, m.end())
    if not call:
        return False
    depth, k = 1, call.end()
    while k < len(rest) and depth:
        depth += (rest[k] == "(") - (rest[k] == ")")
        k += 1
    return depth == 0 and re.match(r"\s*(?:\}\s*\}|\)|;|$)", rest[k:]) is not None


def _sanitized_earlier(sf: SourceFile, idx: int, rest: str) -> bool:
    """The value is one variable whose assignment, up to 15 lines above, goes
    through a sanitizer: `const html = DOMPurify.sanitize(x)` or
    `useMemo(() => DOMPurify.sanitize(x), [x])`."""
    m = re.match(r"\s*(?:=\s*\{\{\s*__html\s*:\s*|=\s*|\(\s*)([A-Za-z_$][\w$]*)\s*(?:\}\s*\}|\)|;|$)", rest)
    if not m:
        return False
    name = re.escape(m.group(1))
    window = "\n".join(sf.nocomment[max(0, idx - 16):idx - 1])
    a = list(re.finditer(r"\b(?:const|let|var)?\s*%s\s*=(?!=)" % name, window))
    if not a:
        return False
    rhs = window[a[-1].end():]
    return bool(re.match(r"\s*(?:await\s+)?(?:(?:React\.)?useMemo\s*\(\s*\(\s*\)\s*=>\s*)?", rhs) and
                _SANITIZER_RE.match(rhs, re.match(r"\s*(?:await\s+)?(?:(?:React\.)?useMemo\s*\(\s*\(\s*\)\s*=>\s*)?", rhs).end()))


_CIPHER_WORD_RE = re.compile(r"\b(?:DES|RC4|ECB)\b(?=(?:(?!\b(?:DES|RC4|ECB)\b)[^\n])*(?:Cipher|encrypt|decrypt|mode))")
_OF_A_CIPHER_RE = re.compile(r"Cipher|encrypt|decrypt|mode")


def _of_another_entry(code: str, kept: str, at: int) -> bool:
    """In a whole statement on one line: do the cipher's name at `at` and the word that makes it one stand in two entries of a
    table? One entry ends between them."""
    if not _CIPHER_WORD_RE.match(kept, at):
        return False
    word = _OF_A_CIPHER_RE.search(kept, at)
    return word is not None and "}" in code[at:word.start()]


def _container_command(sf: SourceFile, idx: int) -> bool:
    """The line is part of a container command (docker/podman/nerdctl run or
    create, docker compose run, also continued with backslashes) or of
    container options (GitHub Actions `options:`, dev container runArgs)."""
    k, text = idx - 1, sf.nocomment[idx - 1]
    while k > 0 and k > idx - 8 and sf.nocomment[k - 1].rstrip().endswith("\\"):
        k -= 1
        text = sf.nocomment[k] + " " + text
    return bool(re.search(r"\b(?:docker|podman|nerdctl)(?:\s+compose|-compose)?\s+(?:[\w-]+\s+)?(?:run|create)\b", text)
                or re.match(r"""\s*["']?(?:options|runArgs)["']?\s*:""", sf.nocomment[idx - 1]))


def _describes_a_field(sf: SourceFile, idx: int) -> bool:
    """Does the block below `hostPath:` hold `properties:` and no `path:`? A volume without a path is refused by the
    cluster, so this is a schema that says what the field looks like."""
    def lead(text: str) -> int:
        return len(text) - len(text.lstrip())

    depth, inner, schema = lead(re.sub(r"^\s*(?:-\s+)+", lambda m: " " * len(m.group()), sf.nocomment[idx - 1])), -1, False
    for line in sf.nocomment[idx:idx + 200]:
        if not line.strip():
            continue
        if lead(line) <= depth:
            break
        inner = lead(line) if inner < 0 else inner
        key = re.match(r"\s*(?:\"([^\"]*)\"|'([^']*)'|([\w$.-]+))\s*:", line)
        if lead(line) < inner or lead(line) == inner and key is None and not line.lstrip().startswith("- "):
            return False                                    # written in a way this does not read
        if lead(line) == inner and key is not None:
            name = key.group(1) or key.group(2) or key.group(3)
            if name == "path" or "\\" in name:
                return False
            schema = schema or name == "properties"
    else:
        return False                                        # too long to have seen all of it
    return schema


# commands that print or report their argument; anything else may run it (retry, trap, alias, ansible -a)
_HINT_WORDS = re.compile(r"(?i)^(?:echo|printf|print|say|msg|note|hint|tip|info|warn\w*|err(?:or)?|die|fail|abort|"
                         r"log(?:_\w+)?|need\w*|require\w*|missing\w*|suggest\w*|usage)$")
# PowerShell's Write-Output, whose text may go on down the pipeline, and a script's own Write-Info or Write-Log
_PS_HINT_WORD = re.compile(r"(?i)^Write-[A-Za-z]+$")


def _python_docstring_spans(sf: SourceFile) -> List[Tuple[int, int, int, int]]:
    """Literal module/class/function docstrings, without treating assigned commands as documentation."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")       # compiler warnings must not echo unredacted source
            tree = ast.parse(sf.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []                       # malformed or unsupported Python keeps its leads
    spans = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) or not node.body:
            continue
        first = node.body[0]
        if not isinstance(first, ast.Expr) or not isinstance(first.value, ast.Constant) \
                or not isinstance(first.value.value, str):
            continue
        value = first.value
        spans.append((value.lineno, value.col_offset, value.end_lineno, value.end_col_offset))
    return sorted(spans)


def _in_python_docstring(sf: SourceFile, idx: int, match: "re.Match[str]",
                         spans: List[Tuple[int, int, int, int]]) -> bool:
    # AST columns count UTF-8 bytes, whereas regex match positions count characters.
    line = sf.raw[idx - 1]
    start = len(line[:match.start()].encode("utf-8"))
    end = len(line[:match.end()].encode("utf-8"))
    i = bisect_right(spans, (idx, start, sys.maxsize, sys.maxsize)) - 1
    return i >= 0 and (idx, end) <= spans[i][2:]


_DOCUMENT_RE = re.compile(r"<<(-?)\s*(?:(['\"])([\w.-]+)\2|\\?([A-Za-z_][\w.-]*))")
_TO_TERMINAL = r"(?:1?>\s*(?:&2|/dev/(?:stderr|tty))\s*)?"
_CAT_RE = re.compile(r"(?:^|[;&|{]|(?<![$<>])\(|\b(?:then|do|else)\s)\s*cat\s*" + _TO_TERMINAL + r"\Z")
_CAT_ENDS_RE = re.compile(r"\s*" + _TO_TERMINAL + r"(?:[;})]\s*|\|\|\s*(?:true|:)\s*)*\Z")
_FUNCTION_NAME_RE = re.compile(r"(?m)^[^\S\n]*(?:function\s+([\w-]+)|([\w-]+)\s*\(\s*\))")
_LED_AWAY_RE = re.compile(r"(?m)\balias\s+cat=|\bexec\s+(?:1?>{1,2}(?!\s*&2)|>\()|^[^\S\n]*(?:[})]|done|fi|esac)\s*(?:1?>{1,2}(?!\s*(?:&2|/dev/))|\|)")
_CAUGHT_RE = re.compile(r"(?:[$<>]\(|`)\s*([\w-]+)")
_PIECE_RE = re.compile(r"[^\n|;&<>#]+")
_WRITES_RE = re.compile(r">{1,2}(?!\s*(?:&|/dev/|>))")
_FIRST_WORD_RE = re.compile(r"(?:\A|[({])[^\S\n]*([\w-]+)")
_NOT_ITS_OUTPUT_RE = re.compile(r"(?<![\w-])(?:\d*[02-9]|\d+1)\Z")      # 2> writes what went wrong, not what it prints
_INTO_SHELL_RE = re.compile(r"\|\s*" + _RUN_BY + _SHELL + r"\b")


def _kept_output(text: str) -> Set[str]:
    """The commands whose output goes into $( ) or into a file. (One pass: a pattern for all of it reads a long line again from each letter.)"""
    out = set(_CAUGHT_RE.findall(text))
    for piece in _PIECE_RE.finditer(text):
        if _WRITES_RE.match(text, piece.end()) and not _NOT_ITS_OUTPUT_RE.search(piece.group()):
            own = piece.start() == 0 or text[piece.start() - 1] in "\n|;&"
            out.update(m.group(1) for m in _FIRST_WORD_RE.finditer(piece.group()) if own or m.group()[0] in "({")
    return out


def _into_shell(text: str) -> Iterator[str]:
    """What stands in front of each `| sh`, from the last operator on."""
    end = 0
    for m in _INTO_SHELL_RE.finditer(text):
        yield text[max(end, *(text.rfind(c, end, m.start()) + 1 for c in "\n|;&")):m.start()]
        end = m.end()


def _printed(lines: List[str]) -> frozenset:
    """The lines of a shell script that are the text of a here-document which `cat` prints and nothing else reads."""
    text = "\n".join(lines)
    functions = {a or b for a, b in _FUNCTION_NAME_RE.findall(text)}
    if "cat" in functions or _LED_AWAY_RE.search(text):
        return frozenset()
    run = set()                                 # what is piped into a shell, or caught in $( )
    for before in _into_shell(text):
        words = before.split()
        if words and (words[-1].endswith(("}", ")")) or words[0] in ("done", "fi", "esac")):
            return frozenset()
        run |= {w.lstrip("({") for w in words}
    run |= _kept_output(text)
    shown, i, inside = set(), 0, ""
    while i < len(lines):
        line = lines[i]
        i += 1
        name = _FUNCTION_NAME_RE.match(line)
        inside = (name.group(1) or name.group(2)) if name else "" if line.startswith("}") else inside
        m = None if line.lstrip().startswith("#") else _DOCUMENT_RE.search(line)
        if m is None or line[m.start() - 1:m.start()] == "<":
            continue
        label = m.group(3) or m.group(4)
        end = next((k for k in range(i, min(len(lines), i + 2000)) if (lines[k].lstrip("\t") if m.group(1) else lines[k]).rstrip("\r") == label), None)
        if end is None:
            continue
        if _CAT_RE.search(line[:m.start()]) and _CAT_ENDS_RE.match(line[m.end():]) and inside not in run:
            shown.update(range(i + 1, end + 1))
        i = end + 1
    return frozenset(shown)


def _quoted_hint(sf: SourceFile, line: str, m: "re.Match[str]") -> Optional[str]:
    """The command word when a shell or PowerShell script's download-and-run
    sits inside a quoted argument of a command that prints or reports it
    (`echo "..."`, `require_tool zz "... (curl ... | sh)"`, `Write-Host "..."`).
    None when anything may run it: another command word, a $(...) inside the
    quotes (or a shell backtick; in PowerShell a backtick only escapes), or a
    pipe, redirect or chain before or after them."""
    if sf.lang not in ("shell", "powershell"):
        return None
    ps = sf.lang == "powershell"
    before = line[:m.start()]
    for q in ('"', "'"):
        if before.count(q) % 2 == 1 and q in line[m.end():]:
            start = before.rfind(q)
            end = line.index(q, m.end())
            head, inner, tail = before[:start], line[start + 1:end], line[end + 1:]
            if re.search(r"\$\(" if ps else r"\$\(|`|<\(", inner) or \
                    re.search(r"[|;&<>]|\$\(" if ps else r"[|;&<>`]|\$\(", head + tail):
                return None
            words = head.split()
            if not words or not (_HINT_WORDS.match(words[0]) or ps and _PS_HINT_WORD.match(words[0])):
                return None
            return words[0]
    return None


_PLAIN_LIT = r"""(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')"""
_CONST_CONCAT_RE = re.compile(r"\s*(?:%s\s*\+\s*)*%s\s*[),;]" % (_PLAIN_LIT, _PLAIN_LIT))


# JSON keys whose string value describes something rather than configuring it. Only these are downgraded:
# any other key ("postCreateCommand", "args", "run", an unknown one) may be what a tool executes.
_DESCRIPTIVE_KEY_RE = re.compile(r"(?i)^(?:description|desc|summary|title|subtitle|label|help|hint|tooltip|caption|"
                                 r"note|notes|comment|about|details|tagline|excerpt|\w*[_-]?description)$")
_JSON_PAIR_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"\s*:\s*"((?:[^"\\\n]|\\.)*)"')


_COMMAND_FIELDS = {"command", "cmd", "run", "postCreateCommand", "initializeCommand", "postStartCommand"}
_LAUNCH_CALL = re.compile(r"\b(?:launch|run|spawn|execFile|exec|system|Popen)\s*\(\s*(?:\[\s*)?$")
_DISPLAY_CALL = re.compile(r"\b(?:print|println|log|error|warn|toContain|includes|assertNotIn|assertEquals)\s*\(\s*$")


_PLAIN_LIT_RE = re.compile(_PLAIN_LIT)


@functools.lru_cache(maxsize=4)
def _parts_of(pat: "re.Pattern[str]", line: str, group: int) -> Tuple[List["re.Match[str]"], List[int]]:
    """Every match of a pattern on a line and where each one's group begins: asked for once for each flag on it."""
    found = list(pat.finditer(line))
    return found, [m.start(group) for m in found]


def _approval_role(sf: SourceFile, idx: int, line: str, pos: int, scripts: Dict[Tuple[int, int], str]) -> str:
    if is_locale_text(sf):
        return "inert"
    if sf.lang == "json":
        pairs, starts = _parts_of(_JSON_PAIR_RE, line, 2)
        for pair in pairs[max(0, bisect_right(starts, pos) - 1):][:1]:
            if pair.start(2) <= pos < pair.end(2):
                if (idx, pair.start(2)) in scripts:
                    return option_role(pair[2], pos - pair.start(2))
                if _DESCRIPTIVE_KEY_RE.match(pair[1]) or pair[1] in ("evidence", "matched_text"):
                    return "inert"
                if pair[1] in _COMMAND_FIELDS:
                    return option_role(pair[2], pos - pair.start(2))
                return "unresolved"
    elif sf.lang in ("shell", "powershell", "make", "docker"):
        if IS_SET_RE.search(line[max(0, pos - 200):pos]):
            return "inert"
        return option_role(line, pos)
    elif sf.lang == "yaml":
        field = re.match(r"""\s*(?:-\s*)?(?:run|command):\s*['"]?""", line)
        if field:
            return option_role(line[field.end():], pos - field.end())
        if sf.rel.startswith(".github/workflows/"):
            return option_role(line, pos)

    # A flag may share a line with a second expression. Bind its literal to the
    # surrounding operator or call, never to an earlier assertion or print call.
    literals, starts = _parts_of(_PLAIN_LIT_RE, line, 0)
    for literal in literals[max(0, bisect_right(starts, pos) - 1):][:1]:
        if not literal.start() < pos < literal.end():
            continue
        before = line[max(0, literal.start() - 2000):literal.start()]
        if (_DISPLAY_CALL.search(before)
                or re.search(r"(?:[!=]==?)\s*$", before)):
            return "inert"
        if _LAUNCH_CALL.search(before):
            return option_role(literal[0][1:-1], pos - literal.start() - 1)
        argv = re.search(r"""\b(?:spawn|execFile|run|Popen)\s*\(\s*(?:\[\s*)?["']([^"']+)["']\s*,\s*(?:\[\s*)?$""", before)
        if argv and AGENT_WORD.fullmatch(argv[1]) and literal.start() + 1 == pos:
            return "invocation"
        if re.match(r"\s+(?:not\s+)?in\b", line[literal.end():]) and re.search(r"\bassert\s*$", before):
            return "inert"
        break
    return "unresolved"


_CONST_OPERAND = r"(?:(?:self|cls)\s*\.\s*)?_*[A-Z][A-Z0-9_]*"
_CONSTANT_EXPR_RE = re.compile(
    r"\s*(?:" + _CONST_OPERAND +
    r"|''\s*\.\s*join\s*\(\s*" + _CONST_OPERAND + r"\s*\)" +
    r"|" + _CONST_OPERAND + r"\s*\.\s*(?:replace|upper|lower|strip|lstrip|rstrip|title)\s*\(\s*(?:''\s*(?:,\s*''\s*)*)?\))\s*")


def _constant_derived(expr: str) -> bool:
    """An interpolation of a CONSTANT_NAME (as before 3.6.2: CONSTANT, self.CONSTANT, cls.CONSTANT), or of one only
    through '<literal>'.join(CONSTANT) or CONSTANT.replace(...) and similar string methods with literal arguments.
    Any call (TAKE_INPUT(), BAG.read_value()), attribute (BAG.value), variable or other shape keeps the finding."""
    return bool(_CONSTANT_EXPR_RE.fullmatch(re.sub(r"\"[^\"]*\"|'[^']*'", "''", expr)))


# JH104 in C, C++ and Dart reports a value put into SQL text only where it stands as a value: inside the SQL's own
# quotes, right after a comparison, LIKE, LIMIT or OFFSET, or inside IN (...) or VALUES (...). On the release
# measurement every value these languages put in as a table or column name, or as a whole clause, was fixed in the
# code (a schema constant, a generated table name, fragments with ? placeholders) or the program's own
# (references/releases/4.24.0.md); every one put in as a value inside quotes was test data.
SQL_VALUE_ONLY_LANGS = ("c", "cpp", "dart")
SQL_EXPRESSION_LINES = 8        # at most this many lines of one expression are read together
_SQL_TEXT_RE = re.compile(r"(?i)\b(?:select\b.{0,200}?\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b", re.S)
# the SQL text just before a value, outside quotes, that makes it a value (an IN or VALUES list, not a subquery)
_SQL_VALUE_BEFORE_RE = re.compile(
    r"(?i)(?:[=<>]|\blike|\blimit|\boffset|\b(?:in|values)\s{0,8}\((?:(?!\bselect\b)[^()]){0,400})\s{0,8}\Z")
# a number written as text by the standard library or Qt: only digits (a sign, a point) come out
_NUMBER_TEXT_CALL_RE = re.compile(r"std\s{0,4}::\s{0,4}to_w?string\s{0,4}\(|QString\s{0,4}::\s{0,4}number\s{0,4}\(")
# string text written as a call: std::string("..."), std::string{"..."}, QString("..."), QStringLiteral("...")
_STRING_WRAPPER_RE = re.compile(
    r"(?:std\s{0,4}::\s{0,4}(?:w?string|string_view)|QString|QStringLiteral|QLatin1String)\s{0,4}"
    r"(?:\(\s{0,4}(%s)\s{0,4}\)|\{\s{0,4}(%s)\s{0,4}\})" % (_PLAIN_LIT, _PLAIN_LIT))


def _joined_expression(sf: SourceFile, idx: int) -> Optional[str]:
    """The flagged line with the lines it continues and that continue it, joined: a line ending in + or a quote
    whose next line starts with + or a quote (adjacent literals are one text in C, C++ and Dart). None when the
    expression runs over more than SQL_EXPRESSION_LINES lines."""
    lines = sf.nocomment

    def joined(a: str, b: str) -> bool:
        a, b = a.rstrip(), b.lstrip()
        return a.endswith("+") or b.startswith("+") or (a.endswith(("'", '"')) and b.startswith(("'", '"')))
    lo = hi = idx - 1
    while lo > 0 and joined(lines[lo - 1], lines[lo]):
        lo -= 1
        if hi - lo >= SQL_EXPRESSION_LINES:
            return None
    while hi + 1 < len(lines) and joined(lines[hi], lines[hi + 1]):
        hi += 1
        if hi - lo >= SQL_EXPRESSION_LINES:
            return None
    return " ".join(x.strip() for x in lines[lo:hi + 1])


def _dart_interpolation_end(text: str, k: int) -> int:
    """The index just past the } that closes the ${ opened at text[k - 2:k], skipping strings inside it; -1 when it
    does not close."""
    depth = 1
    while k < len(text):
        ch = text[k]
        if ch in "'\"":
            lit = re.match(_PLAIN_LIT, text[k:])
            if not lit:
                return -1
            k += len(lit.group(0))
            continue
        depth += (ch == "{") - (ch == "}")
        k += 1
        if depth == 0:
            return k
    return -1


def _string_literal(text: str, k: int, lang: str, raw: bool) -> Optional[Tuple[List[Tuple[str, str]], int]]:
    """The string literal opening at text[k]: its parts, ("lit", text) and in Dart ("val", expression) for each
    ${...} or $name, and the index just past it. None when it does not close on the text or is a triple-quoted
    Dart string."""
    quote = text[k]
    if lang == "dart" and text.startswith(quote * 3, k):
        return None
    parts: List[Tuple[str, str]] = []
    buf = ""
    j = k + 1
    while j < len(text):
        ch = text[j]
        if ch == quote:
            parts.append(("lit", buf))
            return parts, j + 1
        if ch == "\\" and not raw:
            if j + 1 >= len(text):
                return None
            nxt = text[j + 1]
            buf += nxt if nxt in "\"'\\$" else "\\" + nxt
            j += 2
            continue
        if ch == "$" and lang == "dart" and not raw:
            if text.startswith("{", j + 1):
                end = _dart_interpolation_end(text, j + 2)
                if end < 0:
                    return None
                parts += [("lit", buf), ("val", text[j + 2:end - 1].strip())]
                buf, j = "", end
                continue
            name = re.match(r"[A-Za-z_]\w{0,63}", text[j + 1:])
            if name:
                parts += [("lit", buf), ("val", name.group(0))]
                buf, j = "", j + 1 + len(name.group(0))
                continue
        buf += ch
        j += 1
    return None


def _string_chains(text: str, lang: str) -> Optional[List[List[Tuple[str, str]]]]:
    """The + chains of a C, C++ or Dart expression that join string text and a value: each a list of parts in order,
    ("lit", text) for string text (adjacent literals and std::string("...") are text too) and ("val", expression)
    for each value put into it. None when a literal does not close, is a raw C++ string or a triple-quoted Dart
    one."""
    chains: List[List[Tuple[str, str]]] = []
    # one frame per open bracket: the chain so far, where the current operand starts, its literal parts, and
    # whether it holds anything else
    stack: List[List[Any]] = [[[], 0, [], False]]

    def end_operand(frame: List[Any], end: int) -> None:
        raw = text[frame[1]:end].strip()
        if raw:
            wrapped = _STRING_WRAPPER_RE.fullmatch(raw)
            if frame[2] and not frame[3]:
                frame[0].extend(frame[2])
            elif wrapped:
                lit = wrapped.group(1) or wrapped.group(2)
                frame[0].extend(_string_literal(lit, 0, lang, False)[0])      # a closed literal: always parts
            else:
                frame[0].append(("val", raw))
        frame[2], frame[3] = [], False

    def end_chain(frame: List[Any], end: int) -> None:
        end_operand(frame, end)
        merged: List[Tuple[str, str]] = []
        for kind, part in frame[0]:
            if kind == "lit" and merged and merged[-1][0] == "lit":
                merged[-1] = ("lit", merged[-1][1] + part)
            else:
                merged.append((kind, part))
        if any(kind == "lit" for kind, _ in merged) and any(kind == "val" for kind, _ in merged):
            chains.append(merged)
        frame[0] = []

    k = 0
    while k < len(text):
        ch, top = text[k], stack[-1]
        prefix = text[top[1]:k].strip()
        if ch == '"' or (ch == "'" and lang == "dart"):
            if lang != "dart" and prefix.endswith("R"):
                return None                             # a raw C++ string: R"delim(...)delim"
            raw = lang == "dart" and prefix == "r"
            lit = _string_literal(text, k, lang, raw)
            if lit is None:
                return None
            if prefix in (("r",) if lang == "dart" else ("L", "u8", "u", "U")):
                top[3] = False                          # a literal's prefix, not code
            top[2].extend(lit[0])
            k = lit[1]
            continue
        if ch == "'":
            char = re.match(r"'(?:[^'\\\n]|\\.){1,8}'", text[k:])
            if not char:
                return None
            top[3] = True
            k += len(char.group(0))
            continue
        two = text[k:k + 2]
        if two in ("==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "=>", "+=", "-=", "??") or \
                ch in ",;?=" or (ch == ":" and two != "::" and text[k - 1:k] != ":"):
            end_chain(top, k)
            k += 2 if two in ("==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "=>", "+=", "-=", "??") else 1
            top[1] = k
            continue
        if ch == "+" and two != "++":
            end_operand(top, k)
            top[1] = k + 1
        elif ch in "([{":
            top[3] = True
            stack.append([[], k + 1, [], False])
        elif ch in ")]}":
            end_chain(top, k)
            if len(stack) > 1:
                stack.pop()
            else:
                top[1] = k + 1                          # closes a bracket opened before the expression's first line
        elif re.match(r"(?:return|co_return|yield|await|throw)\b", text[k:]) and prefix == "":
            k += len(re.match(r"\w+", text[k:]).group(0))
            top[1] = k
            continue
        elif not ch.isspace():
            top[3] = True
        k += 1
    while stack:
        end_chain(stack[-1], len(text))
        stack.pop()
    return chains


def _sql_value_position(before: str) -> bool:
    """True when the SQL text before a value (earlier values as \\0) leaves it standing as a value: inside quotes,
    or after a comparison, LIKE, LIMIT, OFFSET, or in an open IN (...) or VALUES (...) list."""
    if before.count("'") % 2 or before.count('"') % 2:
        return True
    return bool(_SQL_VALUE_BEFORE_RE.search(before))    # so not a quoted name: [name], `name`


def _number_as_text(value: str) -> bool:
    """std::to_string(...), std::to_wstring(...) or QString::number(...), the whole value."""
    call = _NUMBER_TEXT_CALL_RE.match(value)
    if not call:
        return False
    depth, k = 1, call.end()
    while k < len(value) and depth:
        depth += (value[k] == "(") - (value[k] == ")")
        k += 1
    return depth == 0 and k == len(value)


def _value_only_sql(sf: SourceFile, idx: int) -> Optional[bool]:
    """In SQL_VALUE_ONLY_LANGS: True when a value is put into SQL text where it stands as a value
    (_sql_value_position) and is neither a number written as text, a literal, nor a name assigned only fixed text;
    False when every value put into the SQL text stands elsewhere or is one of those. None when the expression is not
    read here (too many lines, a raw or triple-quoted string) or joins no SQL text to a value: the general reading
    decides."""
    text = _joined_expression(sf, idx)
    chains = _string_chains(text, sf.lang) if text is not None else None
    if chains is None:
        return None
    found = False
    for chain in chains:
        sql = "".join(part if kind == "lit" else "\0" for kind, part in chain)
        if not _SQL_TEXT_RE.search(sql.replace("\0", " ")):
            continue
        found = True
        at = 0
        for kind, part in chain:
            if kind == "lit":
                at += len(part)
                continue
            if _sql_value_position(sql[:at]) and not (_number_as_text(part) or _fixed_operand(sf, idx, part)):
                return True
            at += 1
    return False if found else None


_SQL_KEYWORD_RE = re.compile(r"(?i)\b(?:select\b[^\n]{0,200}?\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b")


def _fstring_inner_sql(line: str, start: int) -> Optional[List[str]]:
    """For the Python f-string opening at `start` (its f): when the SQL text in the text it builds is itself inside
    quotes there (code that builds code: f"c.execute(\\"DELETE ... = ?\\", ({name!r},))"), the values written inside
    those quotes, the only ones that reach the SQL. None when the SQL is not inside quotes of its own there, or the
    f-string is not read here."""
    quote = line[start + 1:start + 2]
    if quote not in ("'", '"'):
        return None
    k, n = start + 2, len(line)
    events: List[Tuple[int, str]] = []          # (offset in the body, a quote of the built text)
    values: List[Tuple[int, str]] = []          # (offset in the body, the expression written in)
    body: List[str] = []
    while k < n:
        ch = line[k]
        if ch == "\\" and k + 1 < n:
            if line[k + 1] in "'\"":
                events.append((len(body), line[k + 1]))
            body.append(line[k:k + 2])
            k += 2
            continue
        if ch == quote:
            break
        if ch in "'\"":
            events.append((len(body), ch))
        elif ch == "{":
            if line[k + 1:k + 2] == "{":
                body.append("{{")
                k += 2
                continue
            close = line.find("}", k)
            if close < 0:
                return None
            values.append((len(body), line[k + 1:close]))
            body.append(line[k:close + 1])
            k = close + 1
            continue
        body.append(ch)
        k += 1
    else:
        return None
    kw = _SQL_KEYWORD_RE.search("".join(" " if len(b) > 1 and b[0] == "{" else b[:1] for b in body))
    if kw is None:
        return None
    at = kw.start()
    spans: List[Tuple[int, int]] = []
    opened: Optional[Tuple[int, str]] = None
    for pos, q in events:
        if opened is None:
            opened = (pos, q)
        elif q == opened[1]:
            spans.append((opened[0], pos))
            opened = None
    if opened is not None:
        spans.append((opened[0], len(body)))
    inside = next((sp for sp in spans if sp[0] < at < sp[1]), None)
    if inside is None:
        return None
    return [expr for pos, expr in values if inside[0] < pos < inside[1]]


def _dynamic_sql(sf: SourceFile, idx: int, line: str, m: "re.Match[str]", pattern: str) -> bool:
    """False for what looks like dynamic SQL but is not: a query()/exec()
    built by concatenation with nothing database- or SQL-shaped on the line
    (a regex exec(), a spatial index query()), a sql`...` tagged template
    (the tag binds every interpolation as a parameter), and interpolation of
    CONSTANT_NAMES only. In C, C++ and Dart a value counts only where it
    stands as a value (_value_only_sql)."""
    if sf.lang in SQL_VALUE_ONLY_LANGS:
        verdict = _value_only_sql(sf, idx)
        if verdict is not None:
            return verdict
    if pattern.startswith(r"(?i)\b(?:select"):
        # SQL text in a "..." or '...' literal that closes before the ${...}: the interpolation is a later
        # argument (.run(`repo:${id}`)), a bound value, not part of the SQL
        before = line[:m.start()]
        q = re.search(r"([\"'])[^\"'\n]*$", before)
        if q and before.count(q.group(1)) % 2 == 1:
            close = line.find(q.group(1), m.start())
            interp = [k for k in (line.find("${", m.start()), line.find("#{", m.start())) if k >= 0]
            if close >= 0 and interp and close < min(interp):
                return False
    if pattern.startswith("(?i)([") and m.group(0).rstrip().endswith("+"):
        # "DELETE FROM t " + "WHERE id = ?": only fixed literals joined up to the end of the argument
        tail = " ".join([line[m.end():]] + sf.nocomment[idx:idx + 3])
        if _CONST_CONCAT_RE.match(tail):
            return False
    if pattern == _SQL_CALL_PATTERN:
        # the receiver, the first argument and the rest of the line, but not the method name itself
        arg = re.sub(r"(?i)^(?:execute|executemany|query|exec|raw)\s*\(", "", m.group(0))
        if not _SQL_CONTEXT_RE.search(line[:m.start()] + " " + arg + " " + line[m.end():]):
            return False
    raw = line
    if "${" in raw or "#{" in raw:
        # find the backtick that opens the template holding the match, up to 30 lines back
        text = "\n".join(sf.nocomment[max(0, idx - 31):idx - 1] + [raw[:m.end()]])
        ticks = [k for k, ch in enumerate(text) if ch == "`" and (k == 0 or text[k - 1] != "\\")]
        if len(ticks) % 2 == 1 and _SQL_TAG_RE.search(text[:ticks[-1]]):
            return False
    if pattern.startswith(r"(?i)\bf([") and _fstring_inner_sql(line, m.start()) == []:
        return False                # the SQL is quoted inside the text the f-string builds, and no value is in it
    exprs = re.findall(r"\$\{([^}]*)\}|#\{([^}]*)\}", raw[:raw.rfind("}") + 1])
    names = [a or b for a, b in exprs]
    if not names and re.search(r"(?i)\bf[\"']", raw):
        names = re.findall(r"(?<!\{)\{([^{}]*)\}(?!\})", raw)
    # only placeholders interpolated (f"... IN ({placeholders})", built from ? or %s) with the values bound on the
    # call: the query's shape varies, its values do not reach it
    if names and all(_PLACEHOLDER_NAME_RE.fullmatch(n) for n in names) and \
            re.search(r"[\"']\s*,\s*[\w(\[*]|\.bind\s*\(\s*\*", " ".join([raw] + sf.nocomment[idx:idx + 3])):
        return False
    if names and all(_constant_derived(n) for n in names) and \
            not re.search(r"[\"'`]\s*(?:\+|%|\.format\b)|\+\s*[\"'`]", raw):
        return False
    # every value put into the SQL is a name whose every assignment above, in this function, is fixed text: a
    # literal, a choice of literals, the loop variable of a literal list, placeholders, or an identifier escape
    operands = _sql_operands(sf, idx, raw)
    if operands and all(_fixed_operand(sf, idx, op) for op in operands):
        return False
    return True


SQL_RESOLVE_LINES = 60          # how far back a name's assignments are looked for
SQL_RESOLVE_NAMES = 8           # at most this many values put into one SQL line are resolved; more are reported
_SQL_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
# an identifier escape: the value is quoted as a table or column name, never as SQL text
_IDENT_ESCAPE_RE = re.compile(
    r"(?:[A-Za-z_][\w.]{0,80}\.)?(?:escape\.(?:tableName|columnName)|quote_ident|QuoteIdent(?:ifier)?|"
    r"(?:pgsql|sql)\.Identifier|escapeId)\s{0,4}\([^;\n()]{0,200}\)\Z")
# '"' + x.replace('"', '""') + '"' (also replaceAll, or /"/g): a hand-written identifier quote
_QUOTE_HELPER_RE = re.compile(r"""(['"`])"\1\s{0,4}\+\s{0,4}[A-Za-z_][\w.]{0,80}\.replace(?:All)?\(\s{0,4}(?:(['"`])"\2|/"/g)\s{0,4},"""
                              r"""\s{0,4}(['"`])""\3\s{0,4}\)\s{0,4}\+\s{0,4}(['"`])"\4\Z""")
# a join of parameter placeholders: ", ".join(["?"] * n), ",".join("%s" for _ in x), ids.map(() => "$1").join(","),
# Array(n).fill("?").join(",")
_PLACEHOLDER = r"""(?:"(?:\?|%s|\$\d{1,3}|:[A-Za-z_]\w{0,40})"|'(?:\?|%s|\$\d{1,3}|:[A-Za-z_]\w{0,40})'|`(?:\?|\$\d{1,3})`)"""
_PLACEHOLDER_JOIN_RE = re.compile(
    r"""%s\s{0,4}\.\s{0,4}join\s{0,4}\(\s{0,4}(?:\[\s{0,4}%s\s{0,4}\]|%s)"""
    r"""(?:\s{0,4}\*\s{0,4}[\w.]{1,80}(?:\([\w.]{0,80}\))?|\s{1,4}for\s{1,4}\w{1,40}\s{1,4}in\s{1,4}[\w.]{1,80}(?:\([\w.]{0,80}\))?)?\s{0,4}\)"""
    r"""|[A-Za-z_][\w.]{0,80}(?:\([\w.]{0,80}\))?\s{0,4}\.\s{0,4}(?:map\s{0,4}\(\s{0,4}\(?[\w\s,]{0,40}\)?\s{0,4}=>\s{0,4}|fill\s{0,4}\(\s{0,4})"""
    r"""%s\s{0,4}\)\s{0,4}\.\s{0,4}join\s{0,4}\(\s{0,4}(?:%s)?\s{0,4}\)""" % (_PLAIN_LIT, _PLACEHOLDER, _PLACEHOLDER, _PLACEHOLDER,
                                                                         _PLAIN_LIT))
_LITERAL_LIST_RE = re.compile(r"[\[(]\s{0,4}%s(?:\s{0,4},\s{0,4}%s){0,63}\s{0,4},?\s{0,4}[\])]" % (_PLAIN_LIT, _PLAIN_LIT))
_NOT_A_FUNCTION = r"(?!(?:if|for|while|switch|catch|with|return|else|elif|do|try|synchronized|using|foreach|lock|new)\b)"
# the start of a function, where a name's assignments stop being this function's: def, function, func, fun, an arrow
# opening a block, a method with modifiers, or a name(...) { that is not a statement keyword
_FUNCTION_HEAD_RE = re.compile(
    r"^\s{0,80}(?:async\s{1,4})?def\s|\bfunction\b|\bfunc?\s|=>\s{0,4}\{?\s{0,4}$|"
    r"^\s{0,80}(?:(?:public|private|protected|static|final|async|override|internal|virtual|abstract)\s{1,8}){1,6}"
    r"[\w<>\[\],.?\s]{0,80}\(|"
    r"^\s{0,80}(?:[\w<>\[\],.?@]{1,80}\s{1,8}){0,6}" + _NOT_A_FUNCTION +
    r"[A-Za-z_$][\w$]{0,80}\s{0,4}\([^()\n]{0,300}\)\s{0,4}(?::\s{0,4}[^{=;\n]{1,80})?"
    r"(?:throws\s{1,4}[\w., ]{1,120})?\s{0,4}\{\s{0,4}$")
_ASSIGN_OP_RE = re.compile(r"(?<![=!<>])(\+|-|\*|/|:|\|\||\?\?|&&)?=(?![=>~])")
_DECLARED = re.compile(r"^\s{0,80}(?:(?:let|mut|const|var|val|final|auto|string|String|str|my|local|static)\s{1,8}){0,3}"
                       r"\$?([A-Za-z_][A-Za-z0-9_]{0,63})\s{0,4}(?::\s{0,4}[\w\[\]|<>&' ]{1,40}\s{0,4})?$")


_RUST_INLINE_ARG_RE = re.compile(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_]{0,63})(?::[^{}\n]{0,30})?\}")


def _call_args(text: str, start: int) -> Optional[List[str]]:
    """The comma-separated arguments of the call whose ( is just before start, up to its matching ), on this text
    alone; None when it does not close here. Strings are skipped whole."""
    depth, buf, out, k = 0, "", [], start
    while k < len(text) and k - start < 2000:
        ch = text[k]
        if ch == '"':
            lit = re.match(_PLAIN_LIT, text[k:k + 1200])
            if not lit:
                return None
            buf += lit.group(0)
            k += len(lit.group(0))
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                out.append(buf)
                return [a.strip() for a in out if a.strip()]
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(buf)
            buf = ""
            k += 1
            continue
        buf += ch
        k += 1
    return None


def _rust_format_operands(raw: str) -> Optional[List[str]]:
    """The values each format!(...) on a line puts into its text: names written inside the format string ({name})
    and every argument after it (a named one, name = value, gives its value). None when a format! does not close on
    the line or its format string is not one plain literal."""
    out: List[str] = []
    for m in re.finditer(r"\bformat!\s{0,4}\(", raw):
        args = _call_args(raw, m.end())
        if not args or not re.fullmatch(_PLAIN_LIT, args[0]):
            return None
        out += _RUST_INLINE_ARG_RE.findall(args[0])
        out += [a.split("=", 1)[1].strip() if re.match(r"[A-Za-z_]\w{0,63}\s{0,4}=(?!=)", a) else a for a in args[1:]]
    return out


def _sql_operands(sf: SourceFile, idx: int, raw: str) -> Optional[List[str]]:
    """The values a SQL line puts into its text: each ${...}, #{...} or f-string {...}, each operand joined to a
    string by +, the operand of %, the arguments of .format(...), and in Rust each value of a format!. None when the
    statement runs over more lines (a template or chain whose other parts are on other lines) or holds more than
    SQL_RESOLVE_NAMES of them."""
    prev = sf.nocomment[idx - 2].rstrip() if idx >= 2 else ""
    nxt = sf.nocomment[idx].lstrip() if idx < len(sf.nocomment) else ""
    rust = _rust_format_operands(raw) if sf.lang == "rust" and "format!" in raw else None
    if sf.lang == "rust" and "format!" in raw and rust is None:
        return None
    if rust is not None:
        # a format! closed on its own line: a method chained on the next line is the query's, not the SQL text's
        if raw.rstrip().endswith(("+", "(", ",")) or prev.endswith(("+", "(")) or nxt.startswith("+"):
            return None
        return rust if len(rust) <= SQL_RESOLVE_NAMES else None
    if raw.count("`") % 2 or '"""' in raw or "'''" in raw or raw.rstrip().endswith(("+", "%", "(", "\\", "||")) or \
            prev.endswith(("+", "%", "||", ".")) or nxt.startswith(("+", "%", ".", "||")):
        return None
    above = "\n".join(sf.nocomment[max(0, idx - 31):idx - 1])
    if above.count("`") % 2:
        return None                 # inside a template literal opened above: its other lines put values in too
    out: List[str] = []
    for a, b in re.findall(r"\$\{([^}]{0,200})\}|#\{([^}]{0,200})\}", raw):
        out.append(a or b)
    if re.search(r"(?i)\bf[\"']", raw):
        out += [re.split(r"[!:]", e, maxsplit=1)[0] for e in re.findall(r"(?<!\{)\{([^{}]{0,200})\}(?!\})", raw)]
    code = re.sub(_PLAIN_LIT, "''", raw.replace("`", "'") if "${" not in raw else raw)
    operand = r"(?:''|[A-Za-z_][\w.]{0,80}(?:\([^()\n]{0,200}\))?)"
    for chain in re.finditer(r"%s(?:\s{0,4}\+\s{0,4}%s){1,32}" % (operand, operand), code):
        parts = [p.strip() for p in chain.group(0).split("+")]
        if "''" in parts:
            out += [p for p in parts if p != "''"]
    for pct in re.finditer(r"''\s{0,4}%\s{0,4}(\([^()\n]{0,300}\)|[A-Za-z_][\w.]{0,80})", code):
        out += [x.strip() for x in pct.group(1).strip("()").split(",") if x.strip()]
    for fmt in re.finditer(r"''\s{0,4}\.\s{0,4}format\s{0,4}\(([^()\n]{0,300})\)", code):
        out += [x.split("=", 1)[-1].strip() for x in fmt.group(1).split(",") if x.strip()]
    if re.search(r"''\s{0,4}%|''\s{0,4}\.\s{0,4}format|\+", code) and not out:
        return None                 # a value is put in, in a shape not read here
    return out if 0 < len(out) <= SQL_RESOLVE_NAMES else None


def _fixed_value(rhs: str) -> bool:
    """An assigned value that is fixed SQL text: a literal (no interpolation), a choice between literals, a join of
    parameter placeholders, or an identifier escape."""
    rhs = rhs.strip().rstrip(";").strip()
    lit = r"(?:%s|`[^`$\n]{0,400}`)" % _PLAIN_LIT
    if re.fullmatch(lit, rhs) and not re.match(r"(?i)f[\"']", rhs):
        return True
    if re.fullmatch(r"%s(?:\s{0,4}\+\s{0,4}%s){1,16}" % (lit, lit), rhs) or \
            re.fullmatch(r"%s\s{1,4}if\s(?:(?!\belse\b)[^\n]){1,200}\selse\s{1,4}%s" % (lit, lit), rhs) or \
            re.fullmatch(r"[^?\n]{1,200}\?\s{0,4}%s\s{0,4}:\s{0,4}%s" % (lit, lit), rhs) or \
            re.fullmatch(r"%s(?:\s{1,4}(?:or|\|\|)\s{1,4}%s){1,8}" % (lit, lit), rhs):
        return True
    return bool(_PLACEHOLDER_JOIN_RE.fullmatch(rhs) or _IDENT_ESCAPE_RE.fullmatch(rhs) or _QUOTE_HELPER_RE.fullmatch(rhs))


def _fixed_operand(sf: SourceFile, idx: int, operand: str) -> bool:
    """True when the operand is an identifier escape, or a plain name whose every assignment in the SQL_RESOLVE_LINES
    lines above, up to the start of the function, is fixed text (_fixed_value) or the loop variable of a literal
    list. A parameter of the function, a name with no assignment seen, a name bound any other way (unpacked, as a
    keyword argument, by `as`, in another loop) or any other assignment: False."""
    operand = operand.strip()
    if _IDENT_ESCAPE_RE.fullmatch(operand):
        return True
    if re.fullmatch(_PLAIN_LIT + r"|\d{1,20}", operand):
        return True                     # a literal argument (format!("... {}", "users")) is fixed text
    if sf.lang == "rust":
        operand = operand.lstrip("&")
        if re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", operand):
            return True                 # a Rust const or static: its value is fixed when the program is built
    if not _SQL_NAME_RE.match(operand):
        return False
    word = re.compile(r"(?<![\w.$])\$?%s(?![\w$])" % re.escape(operand))
    loop = re.compile(r"^\s{0,80}for\s{0,4}\(?\s{0,4}(?:(?:const|let|var|final)\s{1,8})?%s\s{1,4}(?:in|of)\s{1,4}"
                      r"(.{1,600}?)\s{0,4}\)?\s{0,4}:?\s{0,4}\{?\s{0,4}$" % re.escape(operand))
    seen = False
    for j in range(idx - 2, max(-1, idx - 2 - SQL_RESOLVE_LINES), -1):
        line = sf.nocomment[j]
        if not word.search(line):
            if _FUNCTION_HEAD_RE.search(line):
                break
            continue
        if _FUNCTION_HEAD_RE.search(line):
            return False                        # a parameter of the function: whatever the caller passes
        m = loop.match(line)
        if m:
            if not _LITERAL_LIST_RE.fullmatch(m.group(1).strip()):
                return False
            seen = True
            continue
        if re.search(r"\b(?:for|as|foreach)\b", line) and re.search(
                r"\b(?:for|foreach)\b[^\n]{0,300}%s|\bas\s{1,4}\$?%s\b" % (word.pattern, re.escape(operand)), line):
            return False                        # bound by another loop, or by `as`
        for segment in line.split(";"):
            op = _ASSIGN_OP_RE.search(segment)
            if not op or not word.search(segment[:op.start()]):
                continue                        # read here, not assigned
            target = _DECLARED.match(segment[:op.start()])
            if not target or target.group(1) != operand or op.group(1) not in (None, ":", "+", "||", "??"):
                return False                    # unpacked, a keyword argument, an index, or arithmetic
            if not _fixed_value(segment[op.end():]):
                return False
            seen = True
    return seen


def _fixed_text(sf: SourceFile, idx: int, value: str) -> bool:
    """Is what line `idx` puts into a text fixed: a literal, a choice of literals, a CONSTANT, or a name set to one above?"""
    value = value.strip()
    while value.startswith("(") and value.endswith(")") and _balanced(value[1:-1]):
        value = value[1:-1].strip()
    if _fixed_value(value) or _constant_derived(value):
        return True
    if sf.worked_out and _SQL_NAME_RE.match(value):         # (a name whose value only this reading knows: in the file it is not fixed)
        word = re.compile(r"(?<![\w.$])\$?%s(?![\w$])" % re.escape(value))
        if any(j in sf.worked_out and word.search(sf.nocomment[j]) for j in range(max(0, idx - 1 - SQL_RESOLVE_LINES), idx - 1)):
            return False
    return _fixed_operand(sf, idx, value)


def _balanced(text: str) -> bool:
    depth = 0
    for c in re.sub(_PLAIN_LIT, "''", text):
        depth += (c == "(") - (c == ")")
        if depth < 0:
            return False
    return depth == 0


def _in_presigned_url(before: str) -> bool:
    """The text before an access key id says that it is a parameter of a presigned URL."""
    word = "" if before[-1:].isspace() else (before.split() or [""])[-1]
    return word.endswith(("AWSAccessKeyId=", "X-Amz-Credential=")) or \
        (word.endswith("%2F") and ("AWSAccessKeyId=" in word or "X-Amz-Credential=" in word))


@functools.lru_cache(maxsize=4)
def _imports_web_framework(text: str) -> bool:
    return _WEB_FRAMEWORK_RE.search(text) is not None


def _web_debug(sf: SourceFile, idx: int, col: int) -> bool:
    """debug=True in a file that imports a web framework, or as an argument
    of a .run(...) call still open from up to five lines before (an app
    imported from a local module)."""
    if _imports_web_framework(sf.text):
        return True
    before = "\n".join(sf.code[max(0, idx - 6):idx - 1] + [sf.code[idx - 1][:col]])
    at, call = len(before), None
    while call is None:                                 # the last .run( before it
        at = before.rfind(".run", 0, at)
        if at < 0:
            return False
        call = re.compile(r"\.run(?:_server)?\s*\(").match(before, at)
    depth = 1
    for ch in before[call.end():]:
        depth += (ch == "(") - (ch == ")")
        if depth == 0:
            return False
    return True
# shells, and programs that hand their arguments to one or run another program
_SHELL_PROGRAMS = {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "ash", "fish", "busybox", "cmd", "powershell",
                   "pwsh", "su", "sudo", "doas", "env", "nohup", "xargs", "ssh", "script"}


# a ProcessBuilder call that hands a shell a "-c" command string (e.g.
# "bash", "-c" or '/bin/sh', '-c'): separate arguments run no shell of their own,
# so this is the only shape of theirs that actually invokes a shell. Either quote
# style — Java/ProcessBuilder double quotes or Kotlin single quotes.
_SHELL_ARGV_RE = re.compile(
    r'"(?:[^"\\]*/)?(?:sh|bash|dash|zsh|ksh|csh|tcsh|ash|fish|busybox)"\s*,\s*"-c"'
    r'|'
    r"'(?:[^'\\]*/)?(?:sh|bash|dash|zsh|ksh|csh|tcsh|ash|fish|busybox)'\s*,\s*'-c'")


# the shells a Rust Command can hand a command string to, and the flag that makes the next argument one
_COMMAND_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "ash", "fish", "busybox", "cmd", "powershell", "pwsh"}
_SHELL_FLAG = r'"(?:-c|-lc|-ic|/c|/C|/k|/K|-Command|-command)"'


# JH103 on Rust's Command is withdrawn: judged samples found about half wrong (a `cmd /c start` given a variable URL
# called a fixed literal, a program run with no shell at all, a payload passed on standard input taken for a command).
# Not read while this is False; the code stays for a later release, when a fresh judged sample shows most of it right
RUST_JH103 = False


def _rust_command_shell(sf: SourceFile, idx: int, col: int) -> Optional[str]:
    """JH103 in Rust. Command::new runs the program it names with separate arguments; no shell parses them. None
    unless the statement starts a shell with a command flag: a shell named by a literal and given -c (or /c,
    -Command), or any program given -c. Then "fixed" when the command string is a literal (or a format! with no
    value), "major" when it holds a value, "unseen" when it is not on this statement."""
    if sf.lang != "rust":
        return None
    text = " ".join([sf.nocomment[idx - 1][col:]] + sf.nocomment[idx:idx + 8])
    end = re.search(r";", re.sub(_PLAIN_LIT, lambda m: " " * len(m.group(0)), text))
    text = text[:end.start()] if end else text
    program = re.match(r"(?:(?:std|tokio)::process::)?Command::new\s{0,4}\(\s{0,4}(%s)" % _PLAIN_LIT, text)
    name = re.split(r"[\\/]", program.group(1)[1:-1])[-1].lower() if program else ""
    name = re.sub(r"\.exe$", "", name)
    flag = re.search(r"\.arg\s{0,4}\(\s{0,4}%s\s{0,4}\)|\.args\s{0,4}\(\s{0,4}&?\[[^\]]{0,200}?%s" % (_SHELL_FLAG, _SHELL_FLAG),
                     text)
    if not flag or (program and name not in _COMMAND_SHELLS):
        return None
    after = text[flag.end():]
    if flag.group(0).startswith(".args"):
        command = re.match(r"\s{0,4},\s{0,4}([^,\]]{1,400})", after)
        command = command.group(1).strip() if command else None
    else:
        nxt = re.match(r"\s{0,40}\.arg\s{0,4}\(", after)
        args = _call_args(after, nxt.end()) if nxt else None
        command = args[0] if args else None
    if command is None:
        return "unseen"
    if re.fullmatch(r"r?" + _PLAIN_LIT, command):
        return "fixed"
    if command.startswith(("format!", "&format!")):
        fmt = _rust_format_operands(command.lstrip("&"))
        return "fixed" if fmt == [] else "major"
    return "fixed" if _fixed_operand(sf, idx, command.lstrip("&")) else "major"


def _command_string_kind(sf: SourceFile, idx: int, command: Optional[str]) -> str:
    """How fixed a command string is: "fixed" for a literal or a name assigned only fixed text, "callers" (C#) when a
    part is a parameter of a private method that every caller in the file gives fixed text (_csharp_param_fixed_by_
    callers), "major" for one that holds any other value (an interpolation, a +, any other name), "unseen" when it is
    not there."""
    if command is None:
        return "unseen"
    command = command.strip()
    if re.fullmatch(r"@?" + _PLAIN_LIT, command) or re.fullmatch(r'@"(?:[^"]|"")*"', command):
        return "fixed"                  # a literal: regular, or verbatim (doubled quotes, a backslash as itself)
    if re.match(r"(?:\$@?|@\$)\"", command):
        parts = _cs_holes(command)
        if parts is None:
            return "major"
    elif "+" in re.sub(_PLAIN_LIT, "''", command):
        parts = [p.strip() for p in re.sub(_PLAIN_LIT, "''", command).split("+")]
    else:
        parts = [command]
    kinds = {_command_part_kind(sf, idx, p) for p in parts}
    for kind in ("major", "callers", "values"):
        if kind in kinds:
            return kind
    return "fixed"


def _command_part_kind(sf: SourceFile, idx: int, part: str) -> str:
    """One part of a command string (a hole of an interpolated string, an operand of +): "fixed" for a literal,
    "values" for a number, a name assigned only fixed text in sight, or a C# name every declaration gives a number
    type, "callers" for a parameter fixed by every caller (_csharp_param_fixed_by_callers), else "major"."""
    if part == "''" or re.fullmatch(r"@?" + _PLAIN_LIT, part):
        return "fixed"
    if re.fullmatch(r"\d{1,20}", part) or _fixed_operand(sf, idx, part) or _csharp_numeric_name(sf, part):
        return "values"
    return "callers" if _csharp_param_fixed_by_callers(sf, idx, part) else "major"


def _cs_holes(command: str) -> Optional[List[str]]:
    """The expressions in the holes of a C# interpolated string, alignment and format cut off ({n,5}, {d:yyyy});
    None when a hole cannot be read this way (a brace inside it, an unbalanced brace)."""
    q = command.index('"')
    body = command[q + 1:-1] if command.endswith('"') else command[q + 1:]
    body = body.replace("{{", "").replace("}}", "")
    holes = []
    for m in re.finditer(r"\{([^{}]*)\}", body):
        expr, depth = m.group(1), 0
        for k, ch in enumerate(expr):
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif ch in ":," and depth == 0:
                expr = expr[:k]
                break
        holes.append(expr.strip())
    if re.search(r"[{}]", re.sub(r"\{[^{}]*\}", "", body)):
        return None
    return holes


_CS_NUMBER_TYPES = re.compile(r"(?:s?byte|u?short|u?int|u?long|nu?int|float|double|decimal|bool|U?Int(?:16|32|64)|"
                              r"Double|Single|Decimal|Boolean)\??")
_CS_DECL_SKIP = {"return", "new", "await", "throw", "yield", "else", "case", "is", "as", "out", "ref", "in", "goto",
                 "using", "params", "this", "await", "not", "and", "or", "when"}


def _csharp_numeric_name(sf: SourceFile, name: str) -> bool:
    """True when every declaration of name in the C# file gives it a number or bool type (int seconds, long? id, const
    double rate, out int n): in a command its text is digits, a sign and a point, or True/False, whatever it holds. A
    name declared with any other type (string, var, object) or not declared in the file, or a name that is also a
    lambda parameter (its type unwritten): False."""
    if sf.lang != "csharp" or not re.fullmatch(r"[A-Za-z_]\w{0,63}", name):
        return False
    text = "\n".join(re.sub(_PLAIN_LIT, '""', line) for line in sf.nocomment)
    if re.search(r"(?<![\w.])%s\s{0,4}=>|\(\s{0,4}(?:\w{1,64}\s{0,4},\s{0,4})*%s\s{0,4}(?:,[^()]{0,200})?\)\s{0,4}=>"
                 % (name, name), text):
        return False
    decl = re.compile(r"(?<![\w.])([A-Za-z_][\w.]{0,80}(?:<[^<>;\n]{0,80}>)?(?:\[\])?\??)\s{1,8}%s"
                      r"(?=\s{0,4}(?:[=;,)]|\bin\b))" % name)
    types = [m.group(1) for m in decl.finditer(text) if m.group(1) not in _CS_DECL_SKIP]
    return bool(types) and all(_CS_NUMBER_TYPES.fullmatch(t) for t in types)


_VALUES_FIXED_NOTE = ("%s Each value put into the command is a number, or a name given only fixed text in sight; as "
                      "the code stands nothing else reaches the shell.")
_CALLERS_FIXED_NOTE = ("%s The command joins a parameter of this private method, and every call of the method in "
                       "this file passes fixed text there; a call added later that passes a value would make it a "
                       "shell injection.")
_CS_HEAD_RE = re.compile(r"^\s{0,80}((?:(?:public|private|protected|internal|static|async|virtual|override|sealed|"
                         r"unsafe|extern|new|abstract|partial)\s{1,8})*)(?!(?:return|new|await|var|if|else|while|"
                         r"for|foreach|switch|using|lock|catch|throw|yield)\b)[\w.<>\[\],?]{1,80}\s{1,8}"
                         r"([A-Za-z_]\w{0,63})\s{0,4}\(([^()]{0,400})\)\s{0,4}(\{.{0,400}|=>.{0,400})?$")
_CS_FIXED_ARG_RE = re.compile(r"@?%s|(?:\$@?|@\$)\"[^{}\"]*\"|(?:string|String)\.Format\s{0,4}\(\s{0,4}@?%s\s{0,4}\)"
                              % (_PLAIN_LIT, _PLAIN_LIT))


def _csharp_param_fixed_by_callers(sf: SourceFile, idx: int, name: str) -> bool:
    """True when name is a string parameter of the explicitly private C# method around line idx, never assigned in it
    before that line, the file declares no partial type, and every mention of the method elsewhere in the file (at
    least one) is a call passing fixed text in that place: a literal, an interpolated string with no holes, or
    string.Format of a literal with no format items. A private member of a whole type can be called only from that
    type, so every caller is in this file. A private protected method, a parameter with a default or a modifier
    (ref, out, params), a method passed or named without a call, or any other argument: False."""
    if sf.lang != "csharp" or not re.fullmatch(r"[A-Za-z_]\w{0,63}", name):
        return False
    lines = sf.nocomment
    if any(re.search(r"\bpartial\b", line) for line in lines):
        return False
    head = None
    for j in range(idx - 1, max(-1, idx - 1 - 300), -1):
        head = _CS_HEAD_RE.match(lines[j])
        if head:
            break
    if not head:
        return False
    mods = head.group(1).split()
    if "private" not in mods or "protected" in mods:
        return False
    # the method's body must still be open at line idx (a head above whose body closed is another method)
    if (head.group(4) or "").startswith("=>"):
        if j != idx - 1:
            return False
    else:
        depth, opened = 0, False
        for k in range(j, idx - 1):
            for ch in re.sub(_PLAIN_LIT, "''", lines[k]) if k != j else re.sub(_PLAIN_LIT, "''", lines[k][head.end(3):]):
                if ch == "{":
                    depth, opened = depth + 1, True
                elif ch == "}":
                    depth -= 1
                    if opened and depth == 0:
                        return False
        if not opened and not re.match(r"\s{0,80}\{", lines[idx - 1] if j == idx - 1 else ""):
            if depth == 0 and j != idx - 1:
                return False
    params, buf, angle = [], "", 0
    for ch in head.group(3):
        angle += (ch == "<") - (ch == ">")
        if ch == "," and angle == 0:
            params.append(buf); buf = ""
        else:
            buf += ch
    params.append(buf)
    pos = None
    for k, p in enumerate(params):
        p = re.sub(r"^\s{0,8}(?:\[[^\]]{0,200}\]\s{0,8})*", "", p).strip()
        words = p.split()
        if words and words[-1] == name:
            if len(words) != 2 or words[0] not in ("string", "String", "string?") or "=" in p:
                return False
            pos = k
    if pos is None:
        return False
    assign = re.compile(r"(?<![\w.])%s\s{0,4}(?:[+\-*/?]{0,2}=)(?!=)|\b(?:ref|out)\s{1,4}%s\b" % (name, name))
    if any(assign.search(re.sub(_PLAIN_LIT, "''", lines[k])) for k in range(j + 1, idx - 1)):
        return False
    method, calls = head.group(2), 0
    mention = re.compile(r"(?<![\w$@])%s\b" % re.escape(method))
    for i, line in enumerate(lines):
        if i == j:
            continue
        bare = re.sub(_PLAIN_LIT, lambda m: " " * len(m.group(0)), line)
        for m in mention.finditer(bare):
            after = re.match(r"\s{0,4}\(", bare[m.end():])
            if not after:
                return False                    # passed as a delegate, named by nameof, or a field of that name
            text = " ".join([line[m.end() + after.end():]] + lines[i + 1:i + 8])
            args = _call_args("(" + text, 1)
            if not args or len(args) <= pos or not _CS_FIXED_ARG_RE.fullmatch(args[pos].strip()):
                return False
            calls += 1
    return calls > 0


_CS_SHELL_ARGS = re.compile(r'(?:\$@?|@\$|@)?"\s{0,4}(?:(?i:-NoProfile|-NonInteractive|-NoLogo|-ExecutionPolicy\s{1,4}\w{1,20}|'
                            r'/[dqs])\s{1,4}){0,4}(?:-c|-lc|/c|/C|/k|/K|-Command|-command)\b')


# On the 4.25.0 measurement, a shell given its command after -c, /c or -Command was too often wrong in JavaScript,
# TypeScript, Go, C#, Dart and Swift (a quarter to a half of a fresh sample): whether the value put in was safe hung on
# code one file does not show (a closed list elsewhere, a caller passing only literals, a quoting helper). The new
# readings are held back in all but C#: Node's shell: true and shelljs stay. C# keeps its new readings, because .NET
# coverage comes first; the release notes give how often they were wrong. Tests switch SHELL_HELD_READINGS_ON on, so
# the rest stays tested.
SHELL_HELD_READINGS_ON = False
SHELL_HELD_FLAG = frozenset(("js", "ts", "vue", "svelte"))          # only a shell given a command flag held
SHELL_HELD_WHOLE = frozenset(("go", "dart", "swift"))               # every new shell reading held


def _cs_value_end(text: str, start: int) -> int:
    """Where the C# expression from start ends: at the first ',', ';', ')', ']' or '}' outside brackets and strings,
    or the end of the text. A string is skipped whole, a comma or brace in it included: a regular or interpolated one
    by its backslash escapes, a verbatim one (@"...", $@"...", @$"...") by its doubled quotes; and a character
    literal."""
    depth, k = 0, start
    while k < len(text) and k - start < 4000:
        ch = text[k]
        opened = re.match(r'(\$?@\$?|\$)?"', text[k:k + 3]) if ch in '"@$' else None
        if opened:
            verbatim = "@" in (opened.group(1) or "")
            j = k + opened.end()
            while j < len(text):
                if verbatim and text.startswith('""', j):
                    j += 2
                elif not verbatim and text[j] == "\\":
                    j += 2
                elif text[j] == '"':
                    break
                else:
                    j += 1
            k = j + 1
            continue
        char = re.match(r"'(?:[^'\\]|\\.){1,8}'", text[k:k + 12]) if ch == "'" else None
        if char:
            k += char.end()
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return k
            depth -= 1
        elif ch in ",;" and depth == 0:
            return k
        k += 1
    return min(len(text), k)


def _csharp_process_shell(sf: SourceFile, idx: int, col: int) -> Optional[str]:
    """JH103 in C#. Process.Start and ProcessStartInfo run the program they name; no shell parses the arguments. None
    unless the program is a shell (cmd, sh, bash, powershell...) named by a literal and its arguments begin with a
    command flag (/c, -c, -Command). Then the kind of the command string (_command_string_kind)."""
    if sf.lang != "csharp":
        return None
    text = " ".join([sf.nocomment[idx - 1][col:]] + sf.nocomment[idx:idx + 8])
    end = re.search(r";", re.sub(_PLAIN_LIT, lambda m: " " * len(m.group(0)), text))
    text = text[:end.start()] if end else text
    program = arguments = None
    call = re.match(r"(?:Process\.Start|new\s{1,4}ProcessStartInfo)\s{0,4}\(", text)
    if call and re.match(r"\s{0,4}new\s{1,4}ProcessStartInfo\b", text[call.end():]):
        text = text[call.end():].lstrip()           # Process.Start(new ProcessStartInfo(...)): the inner call
        call = re.match(r"new\s{1,4}ProcessStartInfo\s{0,4}\(", text)
    args = _call_args(text, call.end()) if call else None
    if args:
        program, arguments = args[0], (", ".join(args[1:]) if len(args) > 1 else None)
    named = re.search(r"\bFileName\s{0,4}=\s{0,4}(%s)" % _PLAIN_LIT, text)
    if named:
        program = named.group(1)
        given = re.search(r"\bArguments\s{0,4}=\s{0,4}", text)
        arguments = text[given.end():_cs_value_end(text, given.end())].strip() if given else None
    if not program or not re.fullmatch(_PLAIN_LIT, program):
        return None
    name = re.sub(r"\.exe$", "", re.split(r"[\\/]", program[1:-1])[-1].lower())
    if name not in _COMMAND_SHELLS or not arguments or not _CS_SHELL_ARGS.match(arguments):
        return None
    return _command_string_kind(sf, idx, arguments)


# JH103 in PHP, Ruby, Go, C, C++, JavaScript, TypeScript, Dart, Swift and C#'s CliWrap, for the patterns marked
# (?#shell-string)
_SHELL_STRING_TAG = "(?#shell-string)"
_STRING_QUOTES = {"php": "'\"", "ruby": "'\"`", "go": "\"`", "c": "\"", "cpp": "\"", "js": "'\"`", "ts": "'\"`",
                  "vue": "'\"`", "svelte": "'\"`", "dart": "'\"", "swift": "\"", "csharp": "\"", "kotlin": "\""}
_SHELL_FLAGS = {"-c", "-lc", "-ic", "-ec", "/c", "/C", "/k", "/K", "-Command", "-command"}
_JOINING_SHELLS = {"cmd", "powershell", "pwsh"}          # every argument after the flag is part of the command line


def _split_call_args(text: str, start: int, quotes: str) -> Optional[List[str]]:
    """The top-level comma-separated arguments from start up to the ) that closes the call (start is just after its
    "("); None when it does not close in the text. Strings in any of the quotes are skipped whole."""
    depth, buf, out, k = 0, "", [], start
    while k < len(text) and k - start < 3000:
        ch = text[k]
        if ch in quotes:
            end = k + 1
            while end < len(text) and text[end] != ch:
                end += 2 if text[end] == "\\" else 1
            buf += text[k:end + 1]
            k = end + 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                out.append(buf)
                return [a.strip() for a in out if a.strip()]
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(buf)
            buf = ""
            k += 1
            continue
        buf += ch
        k += 1
    return None


def _plain_literal(arg: str, lang: str) -> Optional[str]:
    """The text of an argument that is one fixed string (C's adjacent literals joined), with nothing interpolated:
    no $name or {$...} in PHP's double quotes, no #{...} in Ruby, no ${...} in a JS template literal. None for a
    variable, a call, concatenation or interpolation."""
    arg = arg.strip()
    if lang in ("c", "cpp"):
        parts = re.fullmatch(r'(?:L|u8|u|U)?"((?:[^"\\]|\\.)*)"(?:\s*"((?:[^"\\]|\\.)*)")*', arg)
        return "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', arg)) if parts else None
    m = re.fullmatch(r"""(['"`])((?:(?!\1)[^\\]|\\.)*)\1""", arg, re.S)
    if not m or m.group(1) not in _STRING_QUOTES.get(lang, "'\""):
        return None
    body, quote = m.group(2), m.group(1)
    return None if _literal_interpolates(body, quote, lang) else body


def _literal_interpolates(body: str, quote: str, lang: str) -> bool:
    """Whether the text of a string literal written with this quote puts a value in: $name or {$...} in PHP's double
    quotes, #{...} in Ruby, ${...} in a JS template literal, $name in Dart, Kotlin and Groovy, a backslash and (...) in Swift."""
    return bool(lang == "php" and quote == '"' and re.search(r"\$[\w{]|\{\$", body) or
                lang == "ruby" and quote in '"`' and "#{" in body or
                lang in ("js", "ts", "vue", "svelte") and quote == "`" and "${" in body or
                lang in ("dart", "kotlin", "groovy") and re.search(r"(?<!\\)\$[A-Za-z_{]", body) or
                lang == "swift" and "\\(" in body)


_THREE_QUOTES_LANGS = ("dart", "swift", "kotlin", "groovy", "python")


def _fixed_by_assignment(sf: SourceFile, idx: int, name: str, lang: str) -> bool:
    """True when a plain name given to a shell as its command is assigned once above, in sight and in the same
    function, one fixed literal (over several lines too: a template, Go's raw string, triple quotes) with nothing
    put in, joined on or added later. Then the shell runs fixed text, as if the literal were written in place."""
    name = name.strip()
    if not re.fullmatch(r"[A-Za-z_]\w{0,60}", name):
        return False
    assign = re.compile(r"(?<![\w.$])%s\s{0,4}(?::[^=\n]{0,40})?(?::=|=(?![=>~]))\s{0,4}" % re.escape(name))
    changed = re.compile(r"(?<![\w.$])%s\s{0,4}(?:[-+.|&]=|<<)" % re.escape(name))
    found = []
    for j in range(idx - 2, max(-1, idx - 2 - SQL_RESOLVE_LINES), -1):
        line = sf.nocomment[j]
        if changed.search(line):
            return False                                    # script += ...: added to after
        m = assign.search(line)
        if m:
            found.append((j, m.end()))
        elif _FUNCTION_HEAD_RE.search(line):
            break
    if len(found) != 1:
        return False
    j, col = found[0]
    text = "\n".join(sf.raw[j:idx - 1])[col:].lstrip()     # the raw text (a literal's own), from the next line too
    quotes = _STRING_QUOTES.get(lang, "'\"")
    opener = next((q for q in ("'''", '"""', "`", "'", '"') if text.startswith(q)), "")
    if not opener or opener[0] not in quotes or len(opener) == 3 and lang not in _THREE_QUOTES_LANGS:
        return False
    if len(opener) == 3:
        end = text.find(opener, 3)
        body = text[3:end] if end > 0 else None
    else:
        q = re.escape(opener)
        close = re.match(r"%s((?:(?!%s)[^\\]|\\.)*)%s" % (q, q, q), text, re.S)
        body, end = (close.group(1), close.end() - 1) if close else (None, -1)
        if body is not None and "\n" in body and opener != "`":
            return False                                    # a one-line quote that runs on: not read
    if body is None or _literal_interpolates(body, opener[0], lang):
        return False
    after, _, following = text[end + len(opener):].partition("\n")
    nxt = next((x.strip() for x in following.split("\n") if x.strip()), "")
    return after.strip() in ("", ";") and not re.match(r"[-+.*/%|&?:]", nxt)


def _flatten_argv(args: List[str]) -> List[str]:
    """The arguments with one array literal ([...], {...}) or Qt list (QStringList() << a << b) opened in place."""
    out: List[str] = []
    for a in args:
        a = re.sub(r"\A\s{0,4}const\s{1,4}", "", a)          # Dart's const [...]
        inner = re.fullmatch(r"(?:new\s{0,4}\w{0,40}\s{0,4}\[\s{0,4}\]\s{0,4})?[\[{](.*)[\]}]", a.strip(), re.S)
        if inner:
            out.extend(p for p in (_split_call_args(inner.group(1) + ")", 0, "'\"`") or []))
        elif "<<" in a and re.match(r"\s*QStringList\s{0,4}\(\s{0,4}\)", a):
            out.extend(p.strip() for p in a.split("<<")[1:])
        else:
            out.append(a)
    return out


def _shell_flag_verdict(argv: List[str], lang: str, fixed: Optional[Callable[[str], bool]] = None) -> Optional[str]:
    """argv: a program and its arguments, as written. None unless the program is a shell named by a literal and given
    a command flag (-c, /c, -Command); then "major" when the command holds a value (for cmd and PowerShell, any
    argument after the flag, which joins them into one command line), "fixed" when it is one literal, "unseen" when
    no argument follows the flag. Arguments after a POSIX shell's command string are its $1, $2, not commands."""
    if not argv:
        return None
    program = argv[0]
    found = re.fullmatch(r"(?:bp|boost\s{0,4}::\s{0,4}process)\s{0,4}::\s{0,4}search_path\s{0,4}\(\s{0,4}(.*?)\s{0,4}\)",
                         program, re.S)
    name = _plain_literal(found.group(1) if found else program, lang)
    if name is None:
        return None
    name = re.sub(r"\.exe$", "", re.split(r"[\\/]", name.strip())[-1].lower())
    if name not in _COMMAND_SHELLS:
        return None
    rest = argv[1:]
    for k, a in enumerate(rest):
        if _plain_literal(a, lang) in _SHELL_FLAGS:
            after = rest[k + 1:] if name in _JOINING_SHELLS else rest[k + 1:k + 2]
            if not after:
                return "unseen"
            return "fixed" if all(_plain_literal(x, lang) is not None or fixed is not None and fixed(x)
                                  for x in after) else "major"
    return None


_RUBY_HEREDOC_RE = re.compile(r"<<[~-]?(['\"`]?)([A-Z_][A-Z0-9_]{0,40})\1")
_RUBY_HEREDOCS: Dict[int, Tuple[SourceFile, Set[int]]] = {}       # this scan's heredoc lines by file


def _ruby_heredoc_lines(sf: SourceFile) -> Set[int]:
    """1-based numbers of the lines inside Ruby heredocs (their text, not the line that opens one)."""
    known = _RUBY_HEREDOCS.get(id(sf))
    if known is not None and known[0] is sf:
        return known[1]
    inside: Set[int] = set()
    waiting: List[str] = []
    for n, line in enumerate(sf.raw, 1):
        if waiting:
            inside.add(n)
            if line.strip() == waiting[0]:
                waiting.pop(0)
            continue
        waiting = [m.group(2) for m in _RUBY_HEREDOC_RE.finditer(sf.code[n - 1] if n <= len(sf.code) else line)]
    _RUBY_HEREDOCS[id(sf)] = (sf, inside)
    return inside


_RUBY_DOCS: Dict[int, Tuple[SourceFile, Set[int]]] = {}           # this scan's =begin ... =end lines by file


def _ruby_doc_lines(sf: SourceFile) -> Set[int]:
    """1-based numbers of the lines of Ruby's embedded documentation: from a line that starts with =begin to the line
    that starts with =end, both included, which Ruby does not run. Only at the start of a line, as Ruby requires: a
    `start=begin_time` in code opens nothing. An =begin never closed runs to the end of the file, as in Ruby. Lines
    inside a heredoc are its text, so an =begin there opens nothing."""
    known = _RUBY_DOCS.get(id(sf))
    if known is not None and known[0] is sf:
        return known[1]
    inside: Set[int] = set()
    heredoc = _ruby_heredoc_lines(sf)
    open_ = False
    for n, line in enumerate(sf.raw, 1):
        if open_:
            inside.add(n)
            if re.match(r"=end(?:\s|$)", line):
                open_ = False
        elif n not in heredoc and re.match(r"=begin(?:\s|$)", line):
            inside.add(n)
            open_ = True
    _RUBY_DOCS[id(sf)] = (sf, inside)
    return inside


_RUBY_PERCENT: Dict[int, Tuple[SourceFile, Dict[int, List[Tuple[int, int]]]]] = {}
_RUBY_CLOSERS = {"(": ")", "[": "]", "{": "}", "<": ">"}


def _ruby_percent_spans(sf: SourceFile) -> Dict[int, List[Tuple[int, int]]]:
    """Per line (1-based), the column spans of Ruby's percent literals (%q() %Q() %() %w[] %i[] %s()), which are text
    or lists of words, never code; over several lines too. %x() runs a command and is left out."""
    known = _RUBY_PERCENT.get(id(sf))
    if known is not None and known[0] is sf:
        return known[1]
    spans: Dict[int, List[Tuple[int, int]]] = {}
    heredoc = _ruby_heredoc_lines(sf)
    open_ = close = ""
    depth = 0
    for n, line in enumerate(sf.nocomment, 1):
        if n in heredoc:
            continue
        k, start = 0, 0
        while k < len(line):
            ch = line[k]
            if open_:
                if ch == "\\":
                    k += 2
                    continue
                if ch == open_ and open_ != close:
                    depth += 1
                elif ch == close:
                    depth -= 1
                    if depth == 0:
                        spans.setdefault(n, []).append((start, k + 1))
                        open_ = close = ""
                k += 1
                continue
            if ch in "'\"":                          # a string: a % in it opens nothing
                end = k + 1
                while end < len(line) and line[end] != ch:
                    end += 2 if line[end] == "\\" else 1
                k = end + 1
                continue
            if ch == "%" and (k == 0 or line[k - 1] in " \t(,=[{;|&!?:+"):
                m = re.match(r"%([qQwWiIs]?)([^\w\s=])", line[k:])
                if m:                                # %w( ... ), %q{ ... }, %( ... ); not %x(, a % b or %=
                    open_ = m.group(2)
                    close = _RUBY_CLOSERS.get(open_, open_)
                    depth, start = 1, k
                    k += m.end()
                    continue
            k += 1
        if open_:
            spans.setdefault(n, []).append((start, len(line) + 1))
    _RUBY_PERCENT.clear()
    _RUBY_PERCENT[id(sf)] = (sf, spans)
    return spans


def _ruby_in_percent_literal(sf: SourceFile, idx: int, col: int) -> bool:
    """True when column col of line idx is inside a percent literal's text (see _ruby_percent_spans)."""
    return any(a <= col < b for a, b in _ruby_percent_spans(sf).get(idx, ()))


_RUBY_WORD_LIST = (r"%[wi]\s{0,4}(?:\([\w\s.:/@+-]{0,600}\)|\[[\w\s.:/@+-]{0,600}\]|\{[\w\s.:/@+-]{0,600}\}|"
                   r"<[\w\s.:/@+-]{0,600}>)|\[\s{0,4}(?:(?:'[\w.:/@+-]{0,80}'|\"[\w.:/@+-]{0,80}\")\s{0,4},?\s{0,4})"
                   r"{1,40}\]")
_RUBY_LIST_TERM = r"(?:%s|[A-Z][A-Z0-9_]{0,60})(?:\s{0,4}\.\s{0,4}freeze)?" % _RUBY_WORD_LIST


def _ruby_literal_words(sf: SourceFile, expr: str, depth: int = 0) -> bool:
    """True when a Ruby expression is a list of plain words written in the code: %w[...], ['a', "b"], a constant
    assigned once to such lists, or several of these joined with +."""
    parts = [re.sub(r"\s{0,4}\.\s{0,4}freeze$", "", p.strip()) for p in re.split(r"\s\+\s", expr.strip())]
    for p in parts:
        if re.fullmatch(_RUBY_WORD_LIST, p):
            continue
        if depth < 3 and re.fullmatch(r"[A-Z][A-Z0-9_]{0,60}", p):
            assigned = [m.group(1) for line in sf.nocomment
                        for m in [re.match(r"\s{0,8}%s\s{0,4}=\s{0,4}(.+?)\s{0,4}$" % re.escape(p), line)] if m]
            if len(assigned) == 1 and _ruby_literal_words(sf, assigned[0], depth + 1):
                continue
        return False
    return bool(parts)


def _ruby_values_from_word_lists(sf: SourceFile, idx: int, body: str) -> bool:
    """True when every #{...} in a command is a plain name that a block on this line or just above takes from a list
    of plain words written in the code: %w[git wc].each { |t| `command -v #{t}` }, GEMS.map do |name| ... end."""
    names = {n.strip() for n in re.findall(r"#\{([^}]*)\}", body)}
    if not names or not all(re.fullmatch(r"[a-z_]\w{0,40}", n) for n in names):
        return False
    above = "\n".join(sf.nocomment[max(0, idx - 16):idx])  # a block may open on a line of its own
    for name in names:
        opener = re.compile(r"(%s)\s{0,4}\.\s{0,4}(?:each|map|flat_map|to_h|each_with_object|select|filter_map|find|"
                            r"any\?|all\?|each_with_index)\b[^|\n]{0,40}(?:\{|\bdo\b)\s{0,4}\|\s{0,4}%s\s{0,4}[|,]"
                            % (_RUBY_LIST_TERM, re.escape(name)))
        found = next(reversed(list(opener.finditer(above))), None)
        if not found or not _ruby_literal_words(sf, found.group(1)):
            return False
    return True


_RUBY_OPTION_RE = re.compile(r"\s*(?::?\w{1,40}:\s|:\w{1,40}\s{0,4}=>)")


def _ruby_command_args(text: str, quotes: str) -> Optional[List[str]]:
    """The arguments of a Ruby call written with or without parentheses (text starts just after the method name),
    without a leading environment hash or trailing options (chdir:, exception: true)."""
    stripped = text.lstrip()
    if stripped.startswith("("):
        args = _split_call_args(stripped, 1, quotes)
    elif stripped and (stripped[0] in quotes or stripped[0].isalpha() or stripped[0] in "@{["):
        args = _split_call_args(stripped.split(" do ", 1)[0].split(" do|", 1)[0] + ")", 0, quotes)
    else:
        return None
    if not args:
        return args
    if args[0].startswith("{") or re.match(r"ENV\b", args[0]):
        args = args[1:]
    while args and _RUBY_OPTION_RE.match(args[-1]):
        args = args[:-1]
    return args


def _swift_receiver(text: str) -> str:
    """The name a Swift statement such as task.arguments = [...] starts with."""
    return re.match(r"\s{0,8}([A-Za-z_]\w{0,40})", text).group(1)


_PHP_MODES: Dict[int, Tuple[SourceFile, List[bool]]] = {}


def _php_code_at(sf: SourceFile, idx: int, col: int) -> bool:
    """True when column col of line idx is PHP code, between <?php (or <?=) and ?>, not the HTML or JavaScript
    around it. A file with no opening tag at all is taken as code; a Blade template (.blade.php) is not, outside its
    @php blocks, echoes and directives."""
    blade = sf.rel.lower().endswith(".blade.php")
    tags = _BLADE_TAGS_RE if blade else _PHP_TAGS_RE
    cached = _PHP_MODES.get(id(sf))
    if cached is None or cached[0] is not sf:
        starts, inside = [], not blade and not any("<?" in line for line in sf.raw)
        for line in sf.raw:
            starts.append(inside)
            for m in tags.finditer(line):
                inside = m.group(0) not in _PHP_CLOSE_TAGS
        _PHP_MODES.clear()
        cached = _PHP_MODES[id(sf)] = (sf, starts)
    if idx - 1 >= len(cached[1]):
        return True
    inside = cached[1][idx - 1]
    line = sf.raw[idx - 1]
    for m in tags.finditer(line[:col]):
        inside = m.group(0) not in _PHP_CLOSE_TAGS
    if blade and not inside:
        # an echo ({{ }}, {!! !!}) or a directive's own arguments (@if(...), @php(...)) is PHP on its line
        for m in re.finditer(r"\{\{.*?(?:\}\}|$)|\{!!.*?(?:!!\}|$)|@\w{1,30}\s{0,4}\(.*$", line):
            if m.start() <= col < m.end():
                return True
    return inside


_PHP_TAGS_RE = re.compile(r"<\?(?:php\b|=)?|\?>")
# Blade adds @php ... @endphp (an @php followed by "(" is one line, read as a directive's arguments)
_BLADE_TAGS_RE = re.compile(r"<\?(?:php\b|=)?|\?>|@php\b(?!\s{0,4}\()|@endphp\b")

_PHP_CLOSE_TAGS = ("?>", "@endphp")         # the template follows these; code follows the rest


# what makes Ruby hand a command string to a shell rather than run the program itself (process.c): one of these
# characters, or an assignment or a shell's own word first
_RUBY_SHELL_META_RE = re.compile(r"[*?{}\[\]<>()~&|\\$;'`\"\n#]")
_RUBY_SHELL_WORDS = frozenset(("case", "do", "done", "elif", "else", "esac", "fi", "for", "function", "if", "in",
                               "select", "then", "until", "while", "!", ".", ":", "break", "continue", "eval", "exec",
                               "exit", "export", "readonly", "return", "set", "shift", "times", "trap", "unset", "cd"))


def _ruby_runs_without_shell(command: str) -> bool:
    """True when Ruby runs this fixed command string itself, with no shell: no shell metacharacter, no assignment
    in its first word, and not a shell's own word first."""
    words = command.split()
    return bool(words) and not _RUBY_SHELL_META_RE.search(command) and "=" not in words[0] and \
        words[0] not in _RUBY_SHELL_WORDS


def _ruby_in_regex(prefix: str) -> bool:
    """True when the end of prefix (a Ruby line up to some column) lies inside a /.../ regex literal: a slash opens
    one after an operator, a comma, a bracket, a keyword or the start of the line; a slash after a value divides."""
    inside, k = False, 0
    while k < len(prefix):
        ch = prefix[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "/":
            if inside:
                inside = False
            else:
                before = prefix[:k].rstrip()
                if not before or before[-1] in "(,=~!|&[{;:?" or re.search(r"\b(?:when|if|unless|and|or|not|return|"
                                                                          r"match\??|scan|sub|gsub|split|index)$", before):
                    inside = True
        k += 1
    return inside


def _shell_string_verdict(sf: SourceFile, idx: int, start: int, end: int, pattern: str) -> Optional[str]:
    """JH103 for a pattern marked (?#shell-string): "major" when the command a shell runs holds a value, "fixed" when
    it is one literal, "unseen" when it comes from a variable whose making is not in sight (C and C++), None when no
    shell runs (an argument list, a program that is not a shell) or this is not a command at all."""
    lang = sf.lang
    quotes = _STRING_QUOTES.get(lang, "'\"")

    def flag(argv: List[str]) -> Optional[str]:            # a name given as a shell's command, fixed in sight
        if lang in SHELL_HELD_FLAG and not SHELL_HELD_READINGS_ON:
            return None
        return _shell_flag_verdict(argv, lang, lambda name: _fixed_by_assignment(sf, idx, name, lang))

    if lang in SHELL_HELD_WHOLE and not SHELL_HELD_READINGS_ON:
        return None
    text = " ".join([sf.nocomment[idx - 1][start:]] + sf.nocomment[idx:idx + 6])
    raw_tail = text[end - start:]
    if lang == "php":
        if not _php_code_at(sf, idx, start):
            return None                             # the HTML or JavaScript around the PHP: a template literal
        if text.startswith("`"):
            body = text[1:text.index("`", 1)] if "`" in text[1:] else ""
            if not re.search(r"\s", body):
                return None                         # `users`: an SQL name in backticks, not a command
            if re.fullmatch(r"([\"']).*\1", body.strip(), re.S):
                return None                         # `" . $column . "`: backticks inside the text of strings
            return "major" if "$" in body else "fixed"
        args = _split_call_args(text, end - start, quotes)
        if not args or re.match(r"\[|array\s{0,4}\(", args[0]):
            return None                             # proc_open(['ls', $dir]): an argument list, no shell
        return "fixed" if _plain_literal(args[0], lang) is not None else "major"
    if lang == "ruby":
        if idx in _ruby_heredoc_lines(sf) or idx in _ruby_doc_lines(sf) or _ruby_in_percent_literal(sf, idx, start):
            return None                             # text: a heredoc's, =begin documentation, %q( `x` ), %w[exec]
        if re.search(r"\bdef\s{1,4}(?:self\s{0,4}\.\s{0,4})?$", sf.nocomment[idx - 1][:start]):
            return None                             # def exec(cmd), def self.system(name): a method defined by that name
        if text.startswith("`"):
            prefix = sf.nocomment[idx - 1][:start]
            if prefix.endswith("`") or sf.code[idx - 1][:start].count("`") % 2:
                return None                         # the backtick that ends a command, one of a ``` fence
            if re.search(r"<<[~-]?$", prefix):         # <<-`EXEC`: the heredoc's lines are the command, run by a shell
                name = text[1:text.find("`", 1)] if "`" in text[1:] else ""
                waiting = [h.group(2) for h in _RUBY_HEREDOC_RE.finditer(sf.code[idx - 1]) if h.end() <= start]
                body = []
                for later in sf.raw[idx:idx + 400]:     # heredocs opened earlier on the line come first
                    if waiting:
                        if later.strip() == waiting[0]:
                            waiting.pop(0)
                        continue
                    if later.strip() == name:
                        break
                    body.append(later)
                return "major" if any("#{" in b for b in body) else "fixed"
            if _ruby_in_regex(prefix) or re.search(r"\bdef\s{1,4}(?:self\s{0,4}\.\s{0,4})?$", prefix) or \
                    text.startswith("``"):
                return None                         # /missing `name'/, def `(cmd), a ``` fence: not a command run
            body = text[1:text.index("`", 1)] if "`" in text[1:] else ""
            if "#{" in body:
                return "fixed" if _ruby_values_from_word_lists(sf, idx, body) else "major"
            return None if _ruby_runs_without_shell(body) else "fixed"
        if text.startswith("%x"):
            raw = sf.raw[idx - 1][start:] if idx - 1 < len(sf.raw) else ""
            close = {"(": ")", "[": "]", "{": "}", "<": ">"}.get(raw[2:3], raw[2:3])
            body = raw[3:raw.find(close, 3)] if close and raw.find(close, 3) > 0 else raw[3:]
            if "#{" in body:
                return "fixed" if _ruby_values_from_word_lists(sf, idx, body) else "major"
            return None if _ruby_runs_without_shell(body) else "fixed"
        args = _ruby_command_args(raw_tail, quotes)
        if not args:
            return None                             # a method named exec, or system with nothing given
        if len(args) > 1 or re.match(r"\[|\*", args[0]):
            return None                             # system("tar", "-czf", ...), system(*argv), spawn(**opts)
        fixed = _plain_literal(args[0], lang)
        if fixed is None:
            quoted = re.fullmatch(r'"(.*)"', args[0].strip(), re.S)
            return "fixed" if quoted and _ruby_values_from_word_lists(sf, idx, quoted.group(1)) else "major"
        return None if _ruby_runs_without_shell(fixed) else "fixed"
    if lang == "go":
        args = _split_call_args(text, end - start, quotes)
        if args and "Context" in text[:end - start]:
            args = args[1:]                         # exec.CommandContext(ctx, ...)
        return flag(args or [])
    if lang in ("c", "cpp"):
        if pattern.startswith(_SHELL_STRING_TAG + r"\.\s{0,4}start"):
            args = _split_call_args(text, text.index("(") + 1, quotes)     # QProcess::start(program, {arguments})
            return flag(_flatten_argv(args or []))
        if "process" in pattern:
            call = re.match(r"[^({;]{0,80}[({]", raw_tail)               # bp::child c(...), bp::child{...}
            args = _split_call_args(raw_tail, call.end(), quotes) if call else None
            return flag(_flatten_argv(args or []))
        if "execl" in pattern:
            return flag(_split_call_args(text, end - start, quotes) or [])
        args = _split_call_args(text, end - start, quotes)
        if not args:
            return None
        command = args[0]
        if _plain_literal(command, lang) is not None or re.fullmatch(r"[A-Z][A-Z0-9_]{1,40}", command):
            return None                             # system("clear"), system(CLEAR_SCREEN): nothing comes in
        if re.search(r"\+|<<|\bformat\b|\bsprintf\b|\barg\s{0,4}\(", command):
            return "major"                          # built on the call itself
        name = re.match(r"([A-Za-z_]\w{0,40})", command)
        if not name:
            return "unseen"
        made = re.compile(r"\b(?:s?n?printf|strn?cat|strn?cpy|asprintf|vsnprintf|format)\s{0,4}\(\s{0,4}&?%s\b|"
                          r"\b%s\s{0,4}(?:\+=|<<|=\s{0,4}[^;=\n]*\+)|\b%s\s{0,4}\.\s{0,4}(?:append|arg)\s{0,4}\("
                          % ((re.escape(name.group(1)),) * 3))
        fixed = re.compile(r"\b%s(?:\s{0,4}\[\s{0,4}\])?\s{0,4}=\s{0,4}(?:L|u8)?\"(?:[^\"\\]|\\.)*\"\s{0,4};"
                           % re.escape(name.group(1)))
        before = sf.nocomment[max(0, idx - 30):idx]
        if any(made.search(line) for line in before):
            return "major"
        if any(fixed.search(line) for line in before):
            return None
        return "unseen"
    if lang == "dart":
        args = _split_call_args(text, end - start, quotes)
        if not args:
            return None
        argv = _flatten_argv([a for a in args if not re.match(r"\w{1,40}\s{0,4}:", a)])
        if any(re.match(r"runInShell\s{0,4}:\s{0,4}true\b", a) for a in args):
            return "fixed" if all(_plain_literal(w, lang) is not None for w in argv) else "major"
        return flag(argv)
    if lang == "swift":
        given = re.search(r"\b(?:launchPath\s{0,4}:\s{0,4}|URL\s{0,4}\(\s{0,4}fileURLWithPath\s{0,4}:\s{0,4})(\"(?:[^\"\\\n]|\\.)*\")",
                          text)
        listed = re.search(r"\barguments\s{0,4}[:=]\s{0,4}\[", text)
        if "arguments" in pattern:
            recv = re.escape(_swift_receiver(text))
            above = "\n".join(sf.nocomment[max(0, idx - 13):idx - 1])
            given = None
            for g in re.finditer(r"\b%s\s{0,4}\.\s{0,4}(?:launchPath\s{0,4}=\s{0,4}|executableURL\s{0,4}=\s{0,4}URL\s{0,4}\("
                                 r"\s{0,4}fileURLWithPath\s{0,4}:\s{0,4})(\"(?:[^\"\\\n]|\\.)*\")" % recv, above):
                given = g
        if not given or not listed:
            return None
        elements = _split_call_args(text, listed.end(), quotes)
        return flag([given.group(1)] + (elements or []))
    if lang == "csharp":
        args = _split_call_args(text, end - start, quotes)
        listed = re.search(r"\.\s{0,4}WithArguments\s{0,4}\(", text)
        if not args or not listed:
            return None
        given = _split_call_args(text, listed.end(), quotes) or []
        if given and given[0].startswith(("new", "[", "{")):
            return flag(_flatten_argv([args[0], given[0]]))
        if given and _plain_literal(args[0], lang) is not None and _CS_SHELL_ARGS.match(given[0]) and \
                re.sub(r"\.exe$", "", re.split(r"[\\/]", _plain_literal(args[0], lang))[-1].lower()) in _COMMAND_SHELLS:
            return _command_string_kind(sf, idx, given[0])
        return None
    if lang in ("js", "ts", "vue", "svelte"):
        if "shell" in pattern and re.match(r"shell\s{0,4}\.", text):
            if "shelljs" not in sf.text:
                return None
            args = _split_call_args(text, end - start, quotes)
            return None if not args else ("fixed" if _plain_literal(args[0], lang) is not None else "major")
        args = _split_call_args(text, end - start, quotes)
        if not args:
            return None
        options = next((a for a in args[1:] if a.startswith("{")), "")
        if re.search(r"\bshell\s{0,4}:\s{0,4}(?:true\b|['\"])", options):
            words = [args[0]] + [w for w in _flatten_argv([a for a in args[1:] if a.startswith("[")])]
            return "fixed" if all(_plain_literal(w, lang) is not None for w in words) else "major"
        return flag(_flatten_argv([a for a in args if not a.startswith("{")]))
    return None


# JH104 for the patterns marked (?#sql-built): SQL text with a value put into it in the ways the general reading
# does not see: a format call (Sprintf, String.format, sprintf, snprintf, sqlite3_mprintf, fmt::format, Qt's arg), a
# string that interpolates ($name and ${...} in Kotlin and Dart, \(...) in Swift, $name and {$...} in PHP, #{...} in
# Ruby, ${...} in a template literal, {...} in an f-string or C#'s $"..."), one over several lines (a text block, a
# template literal, a heredoc), a value joined after the text (PHP's ., C++'s <<, + after a text block), and a
# fragment given to a query builder (where, whereRaw, andWhere, Arel.sql, gorm's Where). Every value must be one the
# general reading would report: not fixed text, a constant, a number written as text; in C, C++ and Dart only one
# that stands as a value. A line an earlier JH104 pattern matches is that reading's to decide.
_SQL_BUILT_TAG = "(?#sql-built)"
SQL_LITERAL_LINES = 40          # a string read over at most this many lines
_SQL_STATEMENT_RE = re.compile(
    r"(?i)\b(?:select\s+(?:distinct\s+|top\s+\d+\s+)?(?=\*|\w+\s*\(|[\w.*\"`\[\]]+\s*(?:,|\bas\b|\bfrom\b))"
    r"[\s\S]{0,400}?\bfrom\b|insert\s+(?:or\s+\w+\s+)?into\b|update\s+[\w.\"`\[\]]+\s+set\b|delete\s+from\b)|"
    # HQL and JPQL may start at FROM: FROM Entity e WHERE ...
    r"\A\s*(?-i:FROM|from)\s+(?-i:[A-Z])\w{0,60}\b[\s\S]{0,200}?\bwhere\b")
# WordPress sets these properties to its own table names, from the configured prefix
_WP_TABLE_RE = re.compile(r"\$wpdb\s{0,4}->\s{0,4}(?:prefix|base_prefix|posts|postmeta|users|usermeta|options|comments|"
                          r"commentmeta|terms|termmeta|term_taxonomy|term_relationships|links|blogs|blogmeta|site|"
                          r"sitemeta|signups|registration_log)")
# a WHERE-style fragment: a comparison, LIKE, IN, IS, BETWEEN
_SQL_FRAGMENT_RE = re.compile(r"(?i)[\w.\"`\]]\s*(?:=|<>|!=|<=|>=|<|>)|\b(?:like|ilike|in|is|between)\b")
_TRIPLE_QUOTE_LANGS = ("python", "kotlin", "java", "swift", "dart", "scala", "groovy", "csharp")
_MULTILINE_QUOTES = {"php": "'\"", "ruby": "'\"", "js": "`", "ts": "`", "vue": "`", "svelte": "`", "go": "`"}
_RUBY_HEREDOC_OPEN_RE = re.compile(r"<<([~-]?)(['\"`]?)([A-Za-z_]\w{0,40})\2")
_PHP_HEREDOC_OPEN_RE = re.compile(r"<<<\s{0,4}(['\"]?)([A-Za-z_]\w{0,40})\1")
# what hands a string on as a value: a quote at the end of a line after one of these opens a string, it does not
# close one
_HANDS_ON_RE = re.compile(r"(?:[=(,:+?\[{]|=>|<<|\breturn|\bawait|\byield)\s{0,4}[A-Za-z@$]{0,3}\Z")
_NAMED_PRINTF_RE = re.compile(r"%\((\w{1,40})\)[-+ #0]{0,4}(?:\d{1,3})?(?:\.\d{1,3})?([A-Za-z])")
_PRINTF_VERB_RE = re.compile(r"%(?:(\d{1,2})\$)?[-+ #0']{0,4}(?:\d{1,3}|\*)?(?:\.(?:\d{1,3}|\*))?(?:hh|h|ll|l|j|z|t|L)?"
                             r"([A-Za-z%])")
_STRING_VERBS = {"go": "svq", "php": "s", "c": "s", "cpp": "s"}       # Java, Kotlin: s and S
_BRACE_FIELD_RE = re.compile(r"(?<!\{)\{(\d{0,2}|[A-Za-z_]\w{0,40})(?:![rsa])?(?::[^{}\n]{0,30})?\}(?!\})")
_QT_MARKER_RE = re.compile(r"%(\d{1,2})")
_STRING_TIDY_RE = re.compile(r"\s{0,8}\.\s{0,4}(?:trimIndent|trimMargin|stripIndent|strip|dedent|trim)\s{0,4}\(\s{0,4}"
                             r"(?:\"[^\"\n]{0,4}\")?\s{0,4}\)")


def _balanced_end(text: str, k: int, opener: str, closer: str) -> int:
    """The index of the closer that matches an opener just before k, skipping quoted strings; -1 when none."""
    depth = 1
    while k < len(text):
        ch = text[k]
        if ch in "\"'":
            end = text.find(ch, k + 1)
            if end < 0:
                return -1
            k = end + 1
            continue
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return k
        k += 1
    return -1


def _literal_at(sf: SourceFile, idx: int, col: int) -> Optional[Tuple[str, str, str, int, int]]:
    """The string literal that opens at column col of line idx (1-based): (prefix, quote, body, end line, end column
    just past it). The body is read from the raw text, so a heredoc's #{...} is not taken for a comment. None when it
    does not close within SQL_LITERAL_LINES lines, or a one-line string meets the end of its line."""
    lang, raw = sf.lang, sf.raw
    line = raw[idx - 1] if idx - 1 < len(raw) else ""
    prefix = re.search(r"[A-Za-z@$]{0,3}\Z", line[:col]).group(0)
    rest = line[col:]
    if lang == "ruby" and rest.startswith("<<"):
        h = _RUBY_HEREDOC_OPEN_RE.match(rest)
        if not h:
            return None
        for k in range(idx, min(len(raw), idx + SQL_LITERAL_LINES)):
            if raw[k].strip() == h.group(3) and (h.group(1) or raw[k] == h.group(3)):
                return prefix, "<<" + h.group(2), "\n".join(raw[idx:k]), k + 1, len(raw[k])
        return None
    if lang == "php" and rest.startswith("<<<"):
        h = _PHP_HEREDOC_OPEN_RE.match(rest)
        if not h:
            return None
        for k in range(idx, min(len(raw), idx + SQL_LITERAL_LINES)):
            close = re.match(r"\s*%s\b" % re.escape(h.group(2)), raw[k])
            if close:
                return prefix, "<<<" + h.group(1), "\n".join(raw[idx:k]), k + 1, close.end()
        return None
    text = "\n".join(raw[idx - 1:idx - 1 + SQL_LITERAL_LINES])
    if lang in _TRIPLE_QUOTE_LANGS and rest[:3] in ('"""', "'''"):
        quote = rest[:3]
        end = text.find(quote, col + 3)
        if end < 0:
            return None
        body, stop = text[col + 3:end], end + 3
    elif rest[:1] in ("\"'`" if lang not in ("c", "cpp", "java", "csharp", "go", "rust", "swift", "kotlin", "scala")
                      else "\"`" if lang == "go" else "\""):
        quote = rest[0]
        multi = quote in _MULTILINE_QUOTES.get(lang, "") or (lang == "csharp" and "@" in prefix)
        plain = (lang == "go" and quote == "`") or (lang in ("python", "dart") and "r" in prefix.lower()) or \
            (lang == "csharp" and "@" in prefix) or (lang in ("php", "ruby") and quote == "'")
        k = col + 1
        while k < len(text):
            ch = text[k]
            if ch == "\\" and not plain:
                k += 2
                continue
            if ch == quote:
                if lang == "csharp" and "@" in prefix and text.startswith(quote * 2, k):
                    k += 2
                    continue
                break
            if ch == "\n" and not multi:
                return None
            if quote == "`" and lang in JS and text.startswith("${", k):
                end = _balanced_end(text, k + 2, "{", "}")
                if end < 0:
                    return None
                k = end + 1
                continue
            k += 1
        else:
            return None
        body, stop = text[col + 1:k], k + 1
    else:
        return None
    return prefix, quote, body, idx + text.count("\n", 0, stop), stop - (text.rfind("\n", 0, stop) + 1)


def _interpolated(body: str, lang: str, quote: str, prefix: str) -> List[Tuple[int, str]]:
    """(offset in the body, expression) of each value a string interpolates into its text."""
    out: List[Tuple[int, str]] = []
    p = prefix.lower()
    dollar = (lang in JS and quote == "`") or (lang in ("kotlin", "groovy") and quote in ('"', '"""')) or \
        (lang == "dart" and "r" not in p)
    names = lang in ("kotlin", "groovy", "dart")
    k = 0
    while k < len(body):
        ch = body[k]
        if ch == "\\" and lang != "swift" and not (lang == "php" and quote.startswith("<<<'")):
            k += 2
            continue
        if dollar and ch == "$":
            if body.startswith("{", k + 1):
                end = _balanced_end(body, k + 2, "{", "}")
                if end > 0:
                    out.append((k, body[k + 2:end].strip()))
                    k = end + 1
                    continue
            elif names:
                name = re.match(r"[A-Za-z_]\w{0,63}", body[k + 1:])
                if name:
                    out.append((k, name.group(0)))
                    k += 1 + len(name.group(0))
                    continue
        elif lang == "swift" and quote in ('"', '"""') and body.startswith("\\(", k):
            end = _balanced_end(body, k + 2, "(", ")")
            if end > 0:
                out.append((k, body[k + 2:end].strip()))
                k = end + 1
                continue
        elif lang == "php" and quote in ('"', "<<<", '<<<"') and ch in "{$":
            if body.startswith("{$", k) or body.startswith("${", k):
                end = _balanced_end(body, k + 2, "{", "}")
                if end > 0:
                    out.append((k, ("$" if body[k] == "{" else "") + body[k + 2:end].strip()))
                    k = end + 1
                    continue
            elif ch == "$":
                name = re.match(r"\$[A-Za-z_]\w{0,63}(?:->\w{1,63}|\[[^\]\n]{0,40}\])*", body[k:])
                if name:
                    out.append((k, name.group(0)))
                    k += len(name.group(0))
                    continue
        elif lang == "ruby" and quote in ('"', "<<", '<<"') and body.startswith("#{", k):
            end = _balanced_end(body, k + 2, "{", "}")
            if end > 0:
                out.append((k, body[k + 2:end].strip()))
                k = end + 1
                continue
        elif ch == "{" and ((lang == "python" and "f" in p) or (lang == "csharp" and "$" in p)):
            if body.startswith("{{", k):
                k += 2
                continue
            end = _balanced_end(body, k + 1, "{", "}")
            if end > 0:
                out.append((k, re.split(r"[!:]", body[k + 1:end], maxsplit=1)[0].strip()))
                k = end + 1
                continue
        k += 1
    return out


def _literal_body(arg: str, lang: str) -> Optional[str]:
    """The text of an argument that is one string literal (C's adjacent literals joined, a text block, a raw Go
    string), or None."""
    arg = re.sub(r"\A(?:L|u8|u|U|@|r)(?=[\"'`])", "", arg.strip())
    for quote in ('"""', "'''"):
        if arg.startswith(quote) and arg.endswith(quote) and len(arg) >= 6:
            return arg[3:-3]
    if lang in ("c", "cpp"):
        parts = re.findall(r'"((?:[^"\\]|\\.)*)"', arg)
        return "".join(parts) if parts and re.fullmatch(r'(?:\s*"(?:[^"\\]|\\.)*")+\s*', arg) else None
    m = re.fullmatch(r"""(['"`])((?:(?!\1)[^\\]|\\.)*)\1""", arg, re.S)
    return m.group(2) if m else None


def _format_values(body: str, args: List[str], lang: str, call: str) -> List[Tuple[int, str]]:
    """(offset in the format text, argument) of each argument a format call puts into its text as text: %s (Go's
    %v and %q too; sqlite3_mprintf's %q, %Q and %w escape), {} fields, Qt's %1. A number verb (%d) is not text."""
    out: List[Tuple[int, str]] = []
    if call in ("brace", "python-format"):
        n = 0
        named = {a.split("=", 1)[0].strip(): a.split("=", 1)[1].strip() for a in args
                 if re.match(r"[A-Za-z_]\w{0,40}\s{0,4}=(?!=)", a)}
        positional = [a for a in args if not re.match(r"[A-Za-z_]\w{0,40}\s{0,4}=(?!=)", a)]
        for f in _BRACE_FIELD_RE.finditer(body):
            key = f.group(1)
            if key.isdigit():
                value = positional[int(key)] if int(key) < len(positional) else None
            elif key:
                value = named.get(key)
                if value is None and call == "brace":
                    value = key             # fmt's named argument, or C++20 with a name in scope
            else:
                value = positional[n] if n < len(positional) else None
                n += 1
            if value is not None:
                out.append((f.start(), value))
        return out
    if call == "qt":
        for f in _QT_MARKER_RE.finditer(body):
            k = int(f.group(1)) - 1
            if 0 <= k < len(args):
                out.append((f.start(), args[k]))
        return out
    verbs = "sS" if lang in JVM else ("sz" if call == "sqlite" else _STRING_VERBS.get(lang, "s"))
    if lang == "python" and _NAMED_PRINTF_RE.search(body):
        # %(name)s takes its value from a mapping: a literal one gives each value; any other (a variable, a call)
        # is not read, so the operand itself stands for every value
        named = {}
        for a in args:
            item = re.match(r"""\s*(['"])(\w{1,40})\1\s{0,4}:\s{0,4}(.+)\Z""", a, re.S)
            if item:
                named[item.group(2)] = item.group(3).strip()
        for f in _NAMED_PRINTF_RE.finditer(body):
            value = named.get(f.group(1)) if named else (args[0] if len(args) == 1 else None)
            if f.group(2) in verbs and value is not None:
                out.append((f.start(), value))
        return out
    n = 0
    for f in _PRINTF_VERB_RE.finditer(body):
        if f.group(2) == "%":
            continue
        k = int(f.group(1)) - 1 if f.group(1) else n
        n = k + 1
        if "*" in f.group(0):
            n += f.group(0).count("*")
        if f.group(2) in verbs and 0 <= k < len(args):
            out.append((f.start(), args[k]))
    return out


# a format call, the languages it is read in, and which argument is its format text
_SQL_FORMAT_CALLS = (
    (re.compile(r"\bfmt\s{0,4}\.\s{0,4}Sprintf\s{0,4}\($"), ("go",), 0, "printf"),
    (re.compile(r"\bString\s{0,4}\.\s{0,4}format\s{0,4}\($"), JVM, 0, "printf"),
    (re.compile(r"(?<![\w>:$\\])v?sprintf\s{0,4}\($"), ("php",), 0, "printf"),
    (re.compile(r"\bsqlite3_v?mprintf\s{0,4}\($"), ("c", "cpp"), 0, "sqlite"),
    (re.compile(r"\bsqlite3_snprintf\s{0,4}\($"), ("c", "cpp"), 2, "sqlite"),
    (re.compile(r"\b(?:std\s{0,4}::\s{0,4})?(?:_?snprintf|swprintf|StringCbPrintfA?|StringCchPrintfA?)\s{0,4}\($"),
     ("c", "cpp"), 2, "printf"),
    (re.compile(r"\b(?:std\s{0,4}::\s{0,4})?(?:sprintf|asprintf)\s{0,4}\($"), ("c", "cpp"), 1, "printf"),
    (re.compile(r"\bg_strdup_printf\s{0,4}\($"), ("c", "cpp"), 0, "printf"),
    (re.compile(r"\b(?:fmt|std)\s{0,4}::\s{0,4}format\s{0,4}\($"), ("cpp",), 0, "brace"),
)


def _after_literal(sf: SourceFile, line_no: int, col: int, lang: str) -> Tuple[List[str], Optional[Tuple[str, List[str]]]]:
    """What follows a string literal that ends at column col of line line_no: the values joined after it (PHP's .,
    C++'s <<, +) and a format applied to it (.format(...), .formatted(...), % in Python, Qt's .arg(...)) as (kind,
    arguments)."""
    text = " ".join([sf.nocomment[line_no - 1][col:]] + sf.nocomment[line_no:line_no + 6])
    tidy = _STRING_TIDY_RE.match(text)
    if tidy:
        text = text[tidy.end():]
    quotes = _STRING_QUOTES.get(lang, "'\"")
    fmt = re.match(r"\s{0,8}\.\s{0,4}(format|formatted)\s{0,4}\(", text)
    if fmt and (lang in JVM or lang == "python"):
        return [], ("python-format" if lang == "python" else "printf", _split_call_args(text, fmt.end(), quotes) or [])
    if lang == "cpp" and re.match(r"\s{0,8}\)?\s{0,4}\.\s{0,4}arg\s{0,4}\(", text):
        args: List[str] = []
        for a in re.finditer(r"\.\s{0,4}arg\s{0,4}\(", text):
            got = _split_call_args(text, a.end(), quotes)
            if got is None:
                break
            args += got
        return [], ("qt", args)
    if lang == "python" and re.match(r"\s{0,8}%\s{0,4}[\w(\[{]", text):
        operand = text.split("%", 1)[1].strip()
        if operand.startswith("("):
            return [], ("printf-python", _split_call_args(operand, 1, quotes) or [])
        if operand.startswith("{"):     # a mapping for %(name)s: its values are what goes in
            return [], ("printf-python", _split_call_args(operand, 1, quotes) or [])
        name = re.match(r"[\w.\[\]'\"]{1,80}", operand)
        return [], ("printf-python", [name.group(0) if name else operand[:80]])
    join = {"php": r"\.(?!=)", "cpp": r"<<"}.get(lang, r"\+(?![+=])")
    values: List[str] = []
    k = 0
    while True:
        j = re.match(r"\s{0,8}(?:%s)\s{0,8}" % join, text[k:])
        if not j:
            break
        k += j.end()
        if k >= len(text):              # the join ends the text read: nothing after it to tell
            break
        if text[k] in quotes:
            lit = re.match(_PLAIN_LIT if text[k] != "`" else r"`[^`]*`", text[k:])
            if not lit:
                break
            k += len(lit.group(0))
            continue
        depth, start = 0, k
        while k < len(text):
            ch = text[k]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and (ch in ",;" or re.match(r"\s{0,8}(?:%s)" % join, text[k:]) and
                                 (lang != "php" or not re.match(r"\.\d", text[k:]))):
                break
            elif ch in quotes and depth:
                lit = re.match(_PLAIN_LIT, text[k:])
                if lit:
                    k += len(lit.group(0))
                    continue
            k += 1
        values.append(text[start:k].strip())
        if len(values) >= SQL_RESOLVE_NAMES:
            break
    return [v for v in values if v], None


def _literal_parts(arg: str, lang: str) -> Optional[Tuple[str, str, str]]:
    """(prefix, quote, body) of an argument that is one string literal on one line, or None."""
    m = re.fullmatch(r"""([A-Za-z@$]{0,3})(\"\"\"|'''|["'`])(.*)\2""", arg.strip(), re.S)
    if not m or (m.group(2) == "'" and lang in ("c", "cpp", "java", "csharp", "go", "rust", "swift", "kotlin")):
        return None
    return m.group(1), m.group(2), m.group(3)


def _split_joined(expr: str, lang: str) -> List[str]:
    """The top-level operands of a + chain (PHP's ., C++'s and Ruby's <<), strings skipped whole."""
    join = {"php": r"\.(?![=\d])", "cpp": r"<<", "ruby": r"<<|\+(?!=)"}.get(lang, r"\+(?![+=])")
    out, depth, start, k = [], 0, 0, 0
    quotes = _STRING_QUOTES.get(lang, "'\"")
    while k < len(expr):
        ch = expr[k]
        if ch in quotes:
            end = k + 1
            while end < len(expr) and expr[end] != ch:
                end += 2 if expr[end] == "\\" else 1
            k = end + 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0:
            j = re.match(join, expr[k:])
            if j:
                out.append(expr[start:k])
                k += j.end()
                start = k
                continue
        k += 1
    out.append(expr[start:])
    return [o.strip() for o in out if o.strip()]


def _builder_text(sf: SourceFile, idx: int, name: str) -> str:
    """The string text given to the builder variable name on the lines above, in this function, in order: assigned,
    appended (+=, .=, <<, append), copied or printed into it (strcpy, strcat, sprintf)."""
    n = re.escape(name)
    stmt = re.compile(r"(?:\$?\b%s\b\s{0,4}(?::[^=\n]{0,60})?(?:\[[^\]\n]{0,20}\])?\s{0,4}(?:=(?!=)|\+=|\.=|<<)|"
                      r"\b%s\s{0,4}\.\s{0,4}(?:[Aa]ppend|push_str|write|WriteString)\s{0,4}\(|"
                      r"\b(?:strn?cpy|strn?cat|strlcpy|strlcat|s?n?printf)\s{0,4}\(\s{0,4}&?%s\b)" % (n, n, n))
    pieces: List[str] = []
    for k in range(idx - 2, max(-1, idx - 2 - SQL_RESOLVE_LINES), -1):
        line = sf.nocomment[k]
        found = stmt.search(line)
        if found:
            pieces.insert(0, "".join(lit[1:-1] for lit in re.findall(_PLAIN_LIT + r"|`[^`\n]*`", line[found.start():])))
        if _FUNCTION_HEAD_RE.search(line):
            break
    return "".join(pieces)


def _sql_builder(sf: SourceFile, idx: int, m: "re.Match[str]") -> Tuple[str, List[Tuple[str, bool]]]:
    """For a builder line (sql += ..., sql.append(...), strcat(sql, ...)): the SQL text before it, and each value
    appended with the text that stands before it ([(text before, value)] as one list of strings and values)."""
    lang, line = sf.lang, sf.nocomment[idx - 1]
    name = m.group(1)
    quotes = _STRING_QUOTES.get(lang, "'\"")
    rest = line[m.end():]
    if re.search(r"\.\s{0,4}(?:[Aa]ppend|push_str|write|WriteString)\s{0,4}\($", m.group(0)):
        parts: List[str] = []
        text = line[m.end() - 1:]
        for a in re.finditer(r"(?:^|\)\s{0,4}\.\s{0,4}(?:[Aa]ppend|push_str|write|WriteString)\s{0,4})\(", text):
            got = _split_call_args(text, a.end(), quotes)
            if not got:
                break
            parts.append(got[0])
    elif re.search(r"\bstrn?cat|\bstrlcat", m.group(0)):
        got = _split_call_args(line, m.end(), quotes)
        parts = got[:1] if got else []
    else:
        parts = _split_joined(rest.split(";")[0], lang)
    return name, parts


def _sql_builder_verdict(sf: SourceFile, idx: int, m: "re.Match[str]") -> bool:
    """JH104 for a builder line: True when the builder already holds SQL text and this line appends a value the
    general reading would report (in C, C++ and Dart one that stands as a value)."""
    lang = sf.lang
    name, parts = _sql_builder(sf, idx, m)
    history = _builder_text(sf, idx, name)
    text_so_far = history
    found = False
    for part in parts:
        lit = _literal_parts(part, lang)
        fmt = None
        if lit is None:
            tail = re.fullmatch(r"""(.*?(?:\"|'|`))\s{0,4}\.\s{0,4}(?:format|formatted)\s{0,4}\((.*)\)""", part, re.S)
            if tail and _literal_parts(tail.group(1), lang):
                lit, fmt = _literal_parts(tail.group(1), lang), _split_call_args(tail.group(2) + ")", 0, "'\"`")
        if lit is not None:
            prefix, quote, body = lit
            values = [(at, v) for at, v in _interpolated(body, lang, quote, prefix)]
            if fmt:
                values += _format_values(body, fmt, lang, "python-format" if lang == "python" else "printf")
            for at, value in values:
                if _sql_value_reported(sf, idx, value, text_so_far + body[:at]):
                    found = True
            text_so_far += body
            continue
        if _sql_value_reported(sf, idx, part, text_so_far):
            found = True
    return found and bool(_SQL_STATEMENT_RE.search(history))


# where a web request's own input is read: Rails params, Flask/Django/FastAPI request, Express req, PHP's
# superglobals and Laravel's $request, Gin and Echo contexts, net/http, ASP.NET's Request
_REQUEST_INPUT_RE = re.compile(
    r"(?<![\w.$])(?:params\s{0,4}(?:\[|\.\s{0,4}(?:fetch|require|permit|dig)\b)|"
    r"request\s{0,4}\.\s{0,4}(?:args|form|values|GET|POST|query_params|path_params|json|data|cookies|headers|query|body|"
    r"params)\b|req\s{0,4}\.\s{0,4}(?:query|body|params|cookies|headers)\b|\$_(?:GET|POST|REQUEST|COOKIE)\b|"
    r"\$request\s{0,4}->\s{0,4}(?:input|query|get|post)\b|(?:c|ctx)\s{0,4}\.\s{0,4}(?:Query|DefaultQuery|Param|PostForm|"
    r"FormValue|QueryParam)\s{0,4}\(|r\s{0,4}\.\s{0,4}(?:URL\s{0,4}\.\s{0,4}Query\s{0,4}\(|(?:Post)?FormValue\s{0,4}\()|"
    r"Request\s{0,4}\.\s{0,4}(?:Query|Form|Cookies|Headers|RouteValues)\b)")


def _assigned_above(sf: SourceFile, idx: int, name: str) -> List[str]:
    """What a plain name is assigned in the SQL_RESOLVE_LINES lines above line idx, up to the start of the function,
    nearest first: the text right of each `name =` (`:=`, `$name =`, a typed `name: T =`)."""
    if not _SQL_NAME_RE.match(name):
        return []
    assign = re.compile(r"(?<![\w.$])\$?%s\s{0,4}(?::[^=\n]{0,40})?(?::=|=(?![=>~]))\s{0,4}(.+)" % re.escape(name))
    out = []
    for j in range(idx - 2, max(-1, idx - 2 - SQL_RESOLVE_LINES), -1):
        line = sf.nocomment[j]
        m = assign.search(line)
        if m:
            out.append(m.group(1).strip().rstrip(";").strip())
        elif _FUNCTION_HEAD_RE.search(line):
            break
    return out


# On the 4.25.0 measurement, most of what the newer SQL readings (format calls, interpolation, text over several
# lines, builders, fragments) reported for a value put into SQL text was wrong, even where the value stood as a value:
# it was fixed in ways one file does not show (a helper only ever called with literal names, a placeholder list built
# by a helper, escaped text, a test's own data). They report a value only when it is a web request's own input, read
# on the spot or assigned in sight from one. Tests switch SQL_BUILT_ANY_VALUE on, so the rest stays tested.
SQL_BUILT_ANY_VALUE = False


def _sql_value_reported(sf: SourceFile, idx: int, value: str, before: str) -> bool:
    """Whether the newer SQL readings report a value put into SQL text. Never fixed text, a constant, a number written
    as text, a placeholder list (or a name assigned only one) or a number. As shipped, only a web request's own input,
    read here or assigned in sight from one (see SQL_BUILT_ANY_VALUE). Switched on, any other value too (in C, C++ and
    Dart only where it stands as a value: there, names and clauses put in were almost all fixed in the code)."""
    value = value.strip().lstrip("&*").strip()
    if not value or _fixed_operand(sf, idx, value) or _constant_derived(value) or _number_as_text(value) or \
            _PLACEHOLDER_JOIN_RE.fullmatch(value) or re.fullmatch(r"-?\d[\d_.]{0,20}[LlUuFf]{0,2}", value) or \
            (sf.lang == "php" and _WP_TABLE_RE.fullmatch(value)):
        return False
    assigned = _assigned_above(sf, idx, value)
    if assigned and all(_PLACEHOLDER_JOIN_RE.fullmatch(a) for a in assigned):
        return False
    from_request = bool(_REQUEST_INPUT_RE.search(value)) or any(_REQUEST_INPUT_RE.search(a) for a in assigned)
    return from_request or (SQL_BUILT_ANY_VALUE and (sf.lang not in SQL_VALUE_ONLY_LANGS or _sql_value_position(before)))


def _sql_built(sf: SourceFile, idx: int, m: "re.Match[str]", pattern: str, earlier: List["re.Pattern[str]"]) -> int:
    """JH104 for a pattern marked (?#sql-built): the last line of an SQL text that gets a value the general reading would report,
    0 for any other."""
    lang = sf.lang
    quotes = _STRING_QUOTES.get(lang, "'\"")
    line = sf.nocomment[idx - 1]
    if "(?#builder)" in pattern:
        return idx if _sql_builder_verdict(sf, idx, m) and not any(q.search(line) for q in earlier) else 0
    fragment = "(?#fragment)" in pattern
    values: List[Tuple[int, str]] = []          # (offset in the SQL text, value); -1 when after all of it
    body: Optional[str] = None
    end_line = idx
    if "(?#format)" in pattern:
        text = "\n".join([line] + sf.nocomment[idx:idx + 12])
        call = next(((pos, kind) for rx, langs, pos, kind in _SQL_FORMAT_CALLS
                     if lang in langs and rx.search(text[:m.end()])), None)
        if call is None:
            return 0
        args = _split_call_args(text, m.end(), quotes)
        if args is None:
            return 0
        pos = call[0] + (1 if call[0] == 0 and args and re.match(r"Locale\b|java\.util\.Locale", args[0]) else 0)
        if len(args) <= pos:
            return 0
        body = _literal_body(args[pos], lang)
        if body is None:
            return 0
        values = _format_values(body, args[pos + 1:], lang, call[1])
        end_line = idx + text.count("\n", 0, m.end() + len(",".join(args)))
    else:
        if "(?#heredoc)" in pattern:
            quote_at = m.start()
        else:
            found = re.search(r"\"\"\"|'''|[\"'`]", line[m.start():m.end() + 8])
            if not found:
                return 0
            quote_at = m.start() + found.start()
            if "(?#opens)" in pattern:
                before = line[:quote_at].rstrip()
                prev = sf.nocomment[idx - 2].rstrip() if idx >= 2 else ""
                if not (_HANDS_ON_RE.search(before) or
                        (not before.strip() and re.search(r"(?:[=(,:+?\[{]|=>|<<|\breturn)\s{0,4}\Z", prev))):
                    return 0                # a quote at the end of a line that closes a string
        if lang in JS and _SQL_TAG_RE.search(line[:quote_at]):
            return 0                        # sql`...`: the tag binds every value
        lit = _literal_at(sf, idx, quote_at)
        if lit is None:
            return 0
        prefix, quote, body, end_line, end_col = lit
        values = _interpolated(body, lang, quote, prefix)
        joined, fmt = _after_literal(sf, end_line, end_col, lang)
        values += [(-1, v) for v in joined]
        if fmt:
            kind = "printf" if fmt[0] == "printf-python" else fmt[0]
            values += _format_values(body, fmt[1], lang, kind)
    if body is None or not (_SQL_STATEMENT_RE.search(body) or
                            (fragment and ("(?#any)" in pattern or _SQL_FRAGMENT_RE.search(body)))):
        return 0
    if not any(_sql_value_reported(sf, idx, value, body if at < 0 else body[:at]) for at, value in values):
        return 0
    # a line an earlier JH104 pattern matches is that reading's to decide, reported or not
    return 0 if any(q.search(sf.nocomment[k - 1]) for k in range(idx, min(end_line, len(sf.nocomment)) + 1)
                    for q in earlier) else max(idx, end_line)


# a pattern written for one language's syntax carries (?#L:lang,...) and runs only on files of those languages
_LANG_TAG_RE = re.compile(r"\(\?#L:([\w,]{1,80})\)")
_PATTERNS_BY_LANG: Dict[Tuple[str, str], List["re.Pattern[str]"]] = {}


def _patterns_for(rule_id: str, lang: str) -> List["re.Pattern[str]"]:
    """The rule's compiled patterns that apply to a file of this language (untagged ones apply to all)."""
    key = (rule_id, lang)
    if key not in _PATTERNS_BY_LANG:
        pats = _COMPILED.get(rule_id) or []
        _PATTERNS_BY_LANG[key] = [p for p in pats if not _LANG_TAG_RE.search(p.pattern)
                                  or lang in _LANG_TAG_RE.search(p.pattern).group(1).split(",")]
    return _PATTERNS_BY_LANG[key]


_EXAMPLE_WORD_RE = re.compile(r"(?i)example|placeholder|change_?me|your[_-]|(?-i:xxx+|XXX+)|dummy|fake|sample|redacted|synthetic|"
                              r"secret_key_base|notasecret")
# the words that keep a value from being reported when they stand in it. A key with such a word put into it is still the key
# (the program takes the word out again), so what counts is what is left of the value without them
_EXCUSE_RE = re.compile(r"(?i)" + _EXAMPLE_WORD_RE.pattern[4:] + r"|test|mock|stub|demo|never|secret|passw(?:or)?d?|redact|(?<![0-9a-f])e2e(?![0-9a-f])|"
                        r"token|credential|invalid|signature|api[_-]?key")
_EXCUSED_RE = re.compile(r"[\w+/=.~-]{16,%d}" % 512)
_KEY_SIGNS_RE = re.compile(r"[\w+/=.~<>()\[\] \u2026-]{12,512}\Z")            # no address, no reference, no pattern and no code
_KEY_PIECE_RE = re.compile(r"[A-Za-z0-9+/]{12,}")
_KEY_BY_GROUPS_RE = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?![0-9a-f])")
_WORD_PIECE_RE = re.compile(r"[A-Z]?[a-z]{4,}|[A-Z]{5,}|\d{5,}|(\w)\1{3,}")


def _is_key(text: str) -> bool:
    """Is there a run of signs in the text that no word explains: letters and digits as they are drawn, not Welcome2024 and not a1b2c3d4?"""
    for m in itertools.chain(_KEY_PIECE_RE.finditer(text), _KEY_BY_GROUPS_RE.finditer(text)):
        left = _WORD_PIECE_RE.sub("", m.group())
        letters = [c for c in left.lower() if c.isalpha()]
        digits = sum(c.isdigit() for c in left)
        steps = sum(ord(b) - ord(a) in (0, 1) for a, b in zip(letters, letters[1:]))
        if len(left) >= 12 and digits > 1 and len(letters) > 1 and len(set(left)) > 6 and steps * 2 < len(letters):
            return True
    return False


def _without_excuses(value: str) -> Tuple[str, List[int]]:
    """The value without the words that would excuse it, and the place of each sign that is left. Taking a word out can put
    another one together (exaexamplemple), so this goes on until there is none."""
    left, places = value, list(range(len(value)))
    for _ in range(len(value)):
        found = _EXCUSE_RE.search(left)
        if found is None:
            break
        left, places = left[:found.start()] + left[found.end():], places[:found.start()] + places[found.end():]
    return left, places


def _key_with_excuse(value: str) -> bool:
    """Is a value that holds a word for an example, or signs over and over, a key all the same without them?"""
    left = _without_excuses(value)[0]
    return _is_key(_WORDS_AT_END_RE.sub("", _SAME_SIGNS_RE.sub("", left)))


def _unexcused(line: str) -> Optional[str]:
    """The line with the excuses inside its keys written over, sign for sign: k3Jx9QpLw2mZ7Rt-example is read as the key it is.
    None when there are none. (It is read as well as the line, not in its place: in Password=k3Jx9QpLw2mZ7Rt the word is the name.)"""
    if _EXCUSE_RE.search(line) is None:
        return None

    def one(m: "re.Match[str]") -> str:
        value = m.group()
        left, places = _without_excuses(value)
        if len(left) == len(value) or not _is_key(left):
            return value
        held = set(places)
        return "".join(c if i in held else "kq"[i % 2] for i, c in enumerate(value))
    other = _EXCUSED_RE.sub(one, line)
    return other if other != line else None


_ADDRESS_PASSWORD_RE = re.compile(r":([^:@/\s]*)@(?:(?:tcp|unix)\()?\Z")
_BEHIND_SIGN_RE = re.compile(r"[=:]\s*[\"']?([^=:\s\"']+)[\"']?\Z")
_QUOTED_RE = re.compile(r"([\"'`])([^\"'`\n]*)\1")
# a value that is made of the words for one, and what a page binds or publishes
_NAME_AS_VALUE_RE = re.compile(r"(?i)api[_-]?key|token|passw|secret|signature|credential|invalid")
_PUBLISHED_RE = re.compile(r"""(?i)(?:\bpublickeytoken|\bdata-cf-beacon\s?=[\s"'{]{0,9}(?:&quot;)?token(?:&quot;)?)[\s"'=:]{1,9}(?:&quot;)?\Z""")
_EXPRESSION_RE = re.compile(r"@[(A-Za-z_]|[A-Za-z_][\w.]*\(.*\)\Z")            # <Tree Token="Parse(call.arguments)" Key="@(a.Key)">
# what is no secret by its form: a value to fill in or to look up, [password] or {Binding Value}; the name of a text to translate,
# _e('Password', 'my-plugin'); and what an editor calls a kind of word, token: "keyword.operator", beside its other settings
_IN_BRACKETS_RE = re.compile(r"\[[^\[\]]*\]\Z|\([^()]*\)\Z|\{[^{}]*\}\Z|<[^<>]*>\Z")
_TRANSLATED_RE = re.compile(r"\b(?:_[_enx]|esc_(?:html|attr)_[_ex])\(\s{0,4}\Z")
_KIND_OF_WORD_RE = re.compile(r"[A-Za-z]+(?:[-.](?:[A-Za-z]+|\$\d))*(?:[ ,>]+[A-Za-z]+(?:[-.][A-Za-z]+)*)*\Z")
_EDITOR_RE = re.compile(r"\b(?:regex|foreground|fontStyle|defaultToken|tokenPostfix|bracketMatching)[\"']?\s?:")
_WORDS_AT_END_RE = re.compile(r"(?:[-_][a-z]{2,20}){2,8}\Z")
_SAME_SIGNS_RE = re.compile(r"(\w)\1{3,}")
_ACCOUNT_RE = re.compile(r"(?i)\b(?:password|pwd)\s*[:=]\s*")
_AFTER_A_STRING_RE = re.compile(r"\s*[,;+)\]}]")
# languages in which a bare word is a name and a string is blank in the code view
_NAMES_ARE_CODE = frozenset(("python", "js", "ts", "vue", "svelte", "csharp", "java", "kotlin", "scala", "groovy", "go", "rust", "swift",
                             "dart", "ruby", "php", "c", "cpp", "vb", "fsharp"))


def _last_quoted(text: str) -> Optional["re.Match[str]"]:
    """What is quoted last in `text`, if no word stands behind it."""
    end = len(text)
    while end and not (text[end - 1].isalnum() or text[end - 1] == "_"):
        end -= 1
    return _QUOTED_RE.search(text, max(0, *(text.rfind(quote, 0, end) for quote in "\"'`")))


def _secret_value(text: str) -> str:
    """The value in a match of JH101: what is quoted last, a password in an address, or what stands behind the last sign."""
    quoted = _last_quoted(text)
    if quoted:
        return quoted.group(2)
    for value_re in (_ADDRESS_PASSWORD_RE, _BEHIND_SIGN_RE):
        found = value_re.search(text)
        if found:
            return found.group(1)
    return text


def _no_literal(sf: SourceFile, idx: int, line: str, m: "re.Match[str]") -> bool:
    """Is a match of JH101 code around names, with no literal in it? connect(host=cfg.host, password=cfg.password), whose
    arguments read like a connection string; or what stands between two strings, "Password:" }, new Text { Value = "Save"."""
    if sf.lang not in _NAMES_ARE_CODE:
        return False
    if "data\\s+source" in m.re.pattern:
        sign = _ACCOUNT_RE.search(m.group())
        return (sign is not None and "," in m.group()[:sign.start()] and ";" not in m.group()
                and line[m.start() + sign.end()] not in "\"'"
                and _starts_in_code(sf, idx, m.start()) and _starts_in_code(sf, idx, m.start() + sign.end()))
    found = _last_quoted(m.group())
    if found is None or not sf.plain and not _AFTER_A_STRING_RE.match(found.group(2)):
        return False
    at = m.start() + found.start(2)
    return _starts_in_code(sf, idx, at + len(found.group(2)) - len(found.group(2).lstrip()))


_NAME_COMMA_RE = re.compile(r"""(["'])[^"'\n]{1,80}\1\s*,""")        # "secret", "value": only its place tells that these two are a pair


def _of_a_list(sf: SourceFile, idx: int, at: int) -> bool:
    """Does the text at `at` stand in a list where no name of a pair can: ["root", "secret", "admin123"]?"""
    depth = commas = 0
    for c in reversed(sf.code[idx - 1][max(0, at - 2000):at]):
        if c in ")]}":
            depth += 1
        elif c in "([{":
            if not depth:
                return c != "(" and commas % 2 == 1
            depth -= 1
        elif c == "," and not depth:
            commas += 1
    return False


def _no_secret(sf: SourceFile, idx: int, line: str, m: "re.Match[str]", value: str) -> bool:
    """Is a match of JH101 no secret by its form? Asked only of what one line of the file does not show by itself."""
    return (_IN_BRACKETS_RE.match(value) is not None
            or _KIND_OF_WORD_RE.match(value) is not None and _EDITOR_RE.search(line, max(0, m.start() - 2000), m.end() + 2000) is not None
            or m.group()[:1] in "\"'" and _TRANSLATED_RE.search(line, max(0, m.start() - 24), m.start()) is not None
            or _NAME_COMMA_RE.match(m.group()) is not None and _of_a_list(sf, idx, m.start()))


def _comes_again(token: str) -> bool:
    """ghp_a1B2c3a1B2c3a1B2c3 ...: is each of the last signs, twelve or more, the one that stands so many places before it? No key is drawn
    like that. (A key with such signs behind it is one.)"""
    token = token[:512].strip("\"'`")
    for step in range(1, min(len(token) // 2, 16) + 1):
        at = len(token) - 1
        while at >= step and token[at] == token[at - step]:
            at -= 1
        if len(token) - 1 - at >= 12:
            return not _key_with_excuse(token[:at + 1 - step])
    return False


def _made_up(token: str) -> bool:
    """Is a token of a provider's shape made of words (sk-ant-oat01-user-token) or of signs over and over (ghp_AAAABBBBCCCC)?"""
    return (_WORDS_AT_END_RE.search(token) is not None or len(_SAME_SIGNS_RE.findall(token)) > 2) and not _key_with_excuse(token) or _comes_again(token)


def _said_of_secret(ignore: "re.Pattern[str]", sf: SourceFile, idx: int, line: str, m: "re.Match[str]", pattern: str,
                    again: bool = False) -> str:
    """What the ignore words say of a match of JH101. "placeholder": its value holds one, and is no key without it.
    "made up": a token made of plain words, which the report counts. "" otherwise: what stands beside a value says nothing
    about it. Not an environment read (process.env.KEY || "the key itself"), not the placeholder in another value, and not
    a remark that calls it an example."""
    if not _generic_value(pattern) and "PRIVATE KEY" not in pattern and _comes_again(m.group()):
        return "made up"
    near = line if len(line) <= 400 else line[max(0, m.start() - 80):m.end() + 80]
    said = ignore.search(near) is not None
    if not said and not again:
        return ""
    value = _secret_value(m.group())
    if (ignore.search(value) or _no_secret(sf, idx, line, m, value)) and not _key_with_excuse(value):
        return "placeholder"
    if not _generic_value(pattern) and "PRIVATE KEY" not in pattern and _made_up(m.group()):
        return "made up"
    if said and ("passw" in pattern or "token" in pattern) and "data\\s+source" not in pattern:         # known by its name only
        at = m.start() + m.group().rfind(value)
        if _NAME_AS_VALUE_RE.search(value) and not _key_with_excuse(value) or line[m.start() - 1:m.start()] in (":", "@") and "<" in line \
                or _PUBLISHED_RE.search(line, max(0, at - 80), at) or "<" in line and _EXPRESSION_RE.match(value):
            return "placeholder"
    return ""


@functools.lru_cache(maxsize=4)
def _pattern_texts(ignore: "re.Pattern[str]", code: str, line: str) -> Tuple[List[int], List[float]]:
    """Where the text of each regular expression on a line begins, and how far any that began by then reaches."""
    found = list(ignore.finditer(line))
    ends: Dict[int, float] = {}
    begun = [i.end() for i in found if i.group().endswith("(")]
    opened: List[int] = []                         # the parentheses open here: -1, or the place where such a text began
    at = 0
    for m in re.finditer(r"[()]", code):
        while at < len(begun) and begun[at] <= m.start():
            opened.append(begun[at])
            at += 1
        if m.group() == "(":
            opened.append(-1)
            continue
        while opened:                             # one that is closed here closes every text that began right inside it
            start = opened.pop()
            if start < 0:
                break
            ends[start] = m.start()
    reach: List[float] = []
    for i in found:
        end = ends.get(i.end(), math.inf) if i.group().endswith("(") else line.find(i.group()[-1], i.end())
        reach.append(max(end if end >= 0 else math.inf, reach[-1] if reach else -1))
    return [i.start() for i in found], reach


def _in_pattern_text(ignore: "re.Pattern[str]", code: str, line: str, at: int) -> bool:
    """Does the match at `at` stand in the text of a regular expression: in re.compile("..."), or in a raw string that
    begins the line? One that stands beside it on the line does not."""
    starts, reach = _pattern_texts(ignore, code, line)
    k = bisect_right(starts, at)
    return k > 0 and reach[k - 1] >= at


# checks that report each call, at the place of the call
_EACH_CALL_CHECKS = {"dynamic_exec", "tls_verify_disabled", "unsafe_deserialization", "insecure_rng", "unsafe_extract",
                     "subprocess_timeout"}
# rules whose patterns read strings (the nocomment view) but must start in code: a call, never text inside a string
_CODE_START_RULES = {"JH107", "JH130"}


def _starts_in_code(sf: SourceFile, idx: int, col: int) -> bool:
    """col on line idx is code: the code view (strings blanked) still holds the character there."""
    code = sf.code[idx - 1] if idx - 1 < len(sf.code) else ""
    text = sf.nocomment[idx - 1] if idx - 1 < len(sf.nocomment) else ""
    return col < len(code) and col < len(text) and code[col] == text[col] and not code[col].isspace()


# JH118 in Python: the XML modules whose parsers resolve entities or expand them, and what a file imports them as
_XML_MODULES = {"xml.etree.ElementTree": "et", "xml.etree.cElementTree": "et", "xml.dom.minidom": "minidom",
                "xml.dom.pulldom": "minidom", "xml.sax": "sax", "lxml.etree": "et"}
_XML_CALLS = {"et": r"(?:parse|fromstring|XML|iterparse|XMLParser|fromstringlist)",
              "minidom": r"(?:parse|parseString)", "sax": r"(?:parse|parseString|make_parser)"}


def _python_xml_patterns(sf: SourceFile) -> List["re.Pattern[str]"]:
    """JH118 in Python: calls of a parser through the name a file imports it under (import xml.etree.ElementTree as
    ET, from lxml import etree, from xml.dom import minidom, from xml.etree.ElementTree import fromstring). defusedxml
    is not one of these modules, so its parsers are not matched."""
    if "xml" not in sf.text:
        return []
    modules: Dict[str, Set[str]] = {}                    # what the file calls each kind of module
    functions: Set[str] = set()
    head = sf.text
    for m in re.finditer(r"^\s{0,40}import\s{1,4}([\w.]{1,80})\s{1,4}as\s{1,4}(\w{1,40})\s{0,4}$", head, re.M):
        kind = _XML_MODULES.get(m.group(1))
        if kind:
            modules.setdefault(kind, set()).add(m.group(2))
    for m in re.finditer(r"^\s{0,40}from\s{1,4}([\w.]{1,80})\s{1,4}import\s{1,4}\(?([^()\n]{1,300})\)?\s{0,4}$", head, re.M):
        for item in m.group(2).split(","):
            part = re.match(r"\s*(\w{1,40})(?:\s{1,4}as\s{1,4}(\w{1,40}))?\s*$", item)
            if not part:
                continue
            name, alias = part.group(1), part.group(2) or part.group(1)
            kind = _XML_MODULES.get(m.group(1) + "." + name)
            if kind:                                    # a module: from lxml import etree
                modules.setdefault(kind, set()).add(alias)
            elif _XML_MODULES.get(m.group(1)) and re.fullmatch(_XML_CALLS[_XML_MODULES[m.group(1)]], name):
                functions.add(alias)                    # a function: from ... import fromstring
    out = [r"(?<![\w.])(?:%s)\.%s\s{0,4}\(" % ("|".join(sorted(names)), _XML_CALLS[kind]) for kind, names in sorted(modules.items())]
    if functions:
        out.append(r"(?<![\w.])(?:%s)\s{0,4}\(" % "|".join(sorted(functions)))
    return [re.compile(p) for p in out]


_CHILD_PROCESS_TAG = "(?#child_process)"
_CHILD_PROCESS_IMPORT_RE = re.compile(
    r"""(?:\b(?:const|let|var)\s{0,4}\{([^{}]*)\}\s{0,4}=\s{0,4}require\s{0,4}\(\s{0,4}['"](?:node:)?child_process['"]\s{0,4}\)|"""
    r"""\bimport\s{0,4}\{([^{}]*)\}\s{0,4}from\s{0,4}['"](?:node:)?child_process['"]|"""
    r"""\bimport\s{0,4}(?:\*\s{0,4}as\s{1,4})?([\w$]{1,40})\s{1,4}from\s{0,4}['"](?:node:)?child_process['"]|"""
    r"""\b(?:const|let|var)\s{1,4}([\w$]{1,40})\s{0,4}=\s{0,4}require\s{0,4}\(\s{0,4}['"](?:node:)?child_process['"]\s{0,4}\))""")


def _child_process_exec_patterns(sf: SourceFile) -> List["re.Pattern[str]"]:
    """JH103 in JS/TS: the names this file gives child_process's exec and execSync (const { exec } = require(...),
    import { exec as run } from ..., a promisified copy) and its namespace (import * as cp: cp.exec(...)), as call
    patterns; empty when the file does not import child_process."""
    if "child_process" not in sf.text:
        return []
    names: Set[str] = set()
    spaces: Set[str] = {"child_process"}
    for m in _CHILD_PROCESS_IMPORT_RE.finditer(sf.text):
        listed = m.group(1) or m.group(2)
        if listed:
            for item in listed.split(","):
                part = re.match(r"\s*(exec|execSync)\s*(?:(?:as|:)\s*([\w$]{1,40}))?\s*$", item)
                if part:
                    names.add(part.group(2) or part.group(1))
        elif m.group(3) or m.group(4):
            spaces.add(m.group(3) or m.group(4))
    # const run = cp.exec, promisify(exec), util.promisify(cp.exec), require("child_process").exec
    held = r"(?:(?:%s)\.(?:exec|execSync)%s)" % ("|".join(map(re.escape, sorted(spaces))),
                                               "".join("|" + re.escape(name) for name in sorted(names)))
    held = r"\b(?:const|let|var)\s{1,4}([\w$]{1,40})\s{0,4}=\s{0,4}(?:(?:[\w$]{1,20}\.)?promisify\s{0,4}\(\s{0,4}%s\s{0,4}\)|%s(?=\s*(?:[;,\n]|$)))" \
        % (held, held)
    names.update(p.group(1) for p in re.finditer(held, sf.text))
    out = []
    if names:
        out.append(re.compile(_CHILD_PROCESS_TAG + r"(?<![\w$.])(?:%s)\s{0,4}\(" % "|".join(map(re.escape, sorted(names)))))
    if spaces:
        out.append(re.compile(_CHILD_PROCESS_TAG + r"(?<![\w$.])(?:%s)\.(?:exec|execSync)\s{0,4}\("
                              % "|".join(map(re.escape, sorted(spaces)))))
    return out


def _processbuilder_shell(tail: str) -> Optional[str]:
    """ProcessBuilder runs no shell of its own. "major" when its arguments hand a
    shell a -c command, or the program named first is a shell or a command runner
    (bash -lc, cmd /c, powershell -Command, ssh, sudo, env); None when they are
    separate arguments naming another program (ProcessBuilder(node, "--version"));
    "minor" when a single list or spread argument (ProcessBuilder(cmd),
    ProcessBuilder(*command)) hides what runs. `tail` is the call from the match,
    over up to three lines, so split arguments count."""
    m = re.match(r"ProcessBuilder\s*\((.*)", tail, re.S)
    rest, depth, end = (m.group(1) if m else ""), 0, None
    for k, ch in enumerate(rest):                       # this call's own arguments, up to its ")"
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                end = k
                break
            depth -= 1
    args = rest[:end] if end is not None else rest
    first = re.search(r"[\"']([^\"'\n]+)[\"']", args)
    program = re.sub(r"\.exe$", "", re.split(r"[\\/]", first.group(1).strip())[-1].lower()) if first else ""
    # a literal program named first that is not a shell takes its own -c (ping -c 3 counts packets)
    named = re.match(r"\s*(?:(?:List\.of|Arrays\.asList|listOf|mutableListOf)\s*\(\s*)?[\"']([^\"'\n]+)[\"']", args)
    other_program = bool(named) and re.sub(r"\.exe$", "", re.split(r"[\\/]", named.group(1).strip())[-1].lower()) \
        not in _SHELL_PROGRAMS
    if not other_program and (_SHELL_ARGV_RE.search(args) or re.search(r"[\"']-c[\"']", args)) \
            or program in _SHELL_PROGRAMS:
        return "major"
    depth, buf, parts = 0, "", []
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(buf)
            buf = ""
        else:
            buf += ch
    parts = [p.strip() for p in parts + [buf] if p.strip()]
    if not parts or len(parts) == 1 and not re.match(r"[\"']|(?:List\.of|Arrays\.asList|listOf|mutableListOf)\s*\(",
                                                     parts[0]):
        return "minor"
    return None


def _argv_list_names_program(sf: SourceFile, idx: int, col: int) -> bool:
    """ProcessBuilder(name): True when every assignment of name above, in this function, is a literal list whose
    first element is a literal program that is not a shell or command runner (List.of("tar", ...), listOf("ffmpeg",
    ...)) and nothing replaces that first element; then the list's program is in sight and runs with no shell."""
    one = re.match(r"ProcessBuilder\s{0,4}\(\s{0,4}([A-Za-z_]\w{0,40})\s{0,4}\)", sf.nocomment[idx - 1][col:])
    if not one:
        return False
    name = re.escape(one.group(1))
    start = idx - 1
    while start > 0 and idx - start < SQL_RESOLVE_LINES and not _FUNCTION_HEAD_RE.search(sf.nocomment[start - 1]):
        start -= 1
    text = "\n".join(sf.nocomment[max(0, start - 1):idx - 1])
    if re.search(r"\b%s\s{0,4}(?:\[\s{0,4}0\s{0,4}\]\s{0,4}=(?!=)|\.\s{0,4}(?:add|set)\s{0,4}\(\s{0,4}0\s{0,4},|"
                 r"\.\s{0,4}addFirst\b)" % name, text):
        return False                    # the first element replaced: the program is not the one in sight
    assigned = list(re.finditer(r"\b%s\s{0,4}(?::\s{0,4}[\w<>?, ]{1,60})?=(?!=)\s{0,4}([^\n;]{0,200})" % name, text))
    if not assigned:
        return False
    for a in assigned:
        first = re.match(r"(?:List\s{0,4}\.\s{0,4}of|Arrays\s{0,4}\.\s{0,4}asList|(?:mutable)?listOf|arrayListOf|arrayOf)"
                         r"\s{0,4}\(\s{0,4}(\"[^\"\n]{1,200}\")?", a.group(1))
        if not first:
            return False
        program = first.group(1)
        if program is None:             # listOf( with its elements on the next line
            later = re.match(r"\s{0,80}(\"[^\"\n]{1,200}\")", text[a.end():])
            program = later.group(1) if later else None
        if program is None or "$" in program:
            return False
        if re.sub(r"\.exe$", "", re.split(r"[\\/]", program[1:-1].strip())[-1].lower()) in _SHELL_PROGRAMS:
            return False
    return True


def _argv_without_shell(sf: SourceFile, idx: int, col: int, pattern: str) -> bool:
    """Runtime.exec(new String[]{"prog", ...}) and new ProcessBuilder(...) name the
    program explicitly, so no shell parses the arguments. Runtime is reported only
    when the literal program is itself a shell or command runner (sh, su, env,
    ssh...); ProcessBuilder with separate arguments runs no shell at all and is
    reported only when the arguments visibly hand a shell a "-c" command. The
    other JH103 forms (shell=True, os.system, execSync...) are left to the caller.
    Read from the match on."""
    tail = sf.nocomment[idx - 1][col:]
    if "ProcessBuilder" in pattern:
        return False                    # decided by _processbuilder_shell in scan_sources
    if pattern == r"\bIO\.popen\s*\(":
        return sf.lang == "ruby" and _ruby_popen_argv(sf, idx, col)
    call = tail + " " + " ".join(sf.nocomment[idx:idx + 2])
    m = re.match(r"Runtime\.getRuntime\(\)\.exec\s*\(\s*new\s+String\s*\[\s*\]\s*\{\s*\"([^\"\\]*)\"", call)
    if not m:
        return False
    program = re.split(r"[\\/]", m.group(1).strip())[-1].lower()
    return bool(program) and re.sub(r"\.exe$", "", program) not in _SHELL_PROGRAMS


_RUBY_ARRAY_START = re.compile(r"\s*(?:\[|%[wWiI][\[({<|])")


def _ruby_popen_argv(sf: SourceFile, idx: int, col: int) -> bool:
    """IO.popen given an argument array runs the program itself, with no shell (Ruby's argv form):
    IO.popen(["wc", "-l", path]), IO.popen(env, [ruby, script, *args]), and a name assigned only array
    literals in the lines above it. A string, a name assigned anything else, or one with no assignment in
    sight is left to be reported. Read from the match on."""
    text = " ".join([sf.code[idx - 1][col:]] + sf.code[idx:idx + 2])
    m = re.match(r"IO\.popen\s*\(", text)
    if not m:
        return False
    args: List[str] = []
    depth, buf = 0, ""
    for ch in text[m.end():]:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        if ch == "," and depth == 0:
            args.append(buf.strip())
            buf = ""
            if len(args) == 2:
                break
        else:
            buf += ch
    else:
        return False                    # the call does not close within three lines: not read
    if len(args) < 2:
        args.append(buf.strip())
    # the command is the first argument, or the second after an environment; an array in second place can only be
    # the argument array, since the other second arguments, a mode or options, are a string or a hash
    for arg in args[:2]:
        if _RUBY_ARRAY_START.match(arg):
            return True
        if re.fullmatch(r"[a-z_]\w*", arg) and _ruby_name_is_array(sf, idx, arg):
            return True
    return False


def _ruby_name_is_array(sf: SourceFile, idx: int, name: str) -> bool:
    """name is a local of the call's method that is only ever assigned array literals: at least one assignment in
    the 60 lines above the call, back to the method's def, and every assignment of it from there to 60 lines below
    (or the next def) an array literal. A block parameter or a multiple assignment of the name is not read."""
    n = re.escape(name)
    assign = re.compile(r"\s*%s\s*(?:\|\||&&|\+)?=(?![=~>])\s*(.*)" % n)
    other = re.compile(r"\|[^|]*\b%s\b[^|]*\||(?:\b%s\s*,|,\s*%s\b)[^=]*=(?![=~>])" % (n, n, n))
    assigned = False
    above = range(idx - 2, max(-1, idx - 62), -1)
    below = range(idx, min(len(sf.code), idx + 60))
    for lines, stop_after in ((above, True), (below, False)):
        for k in lines:
            line = sf.code[k]
            if not stop_after and re.match(r"\s*def\b", line):
                break
            a = assign.match(line)
            if a:
                if not _RUBY_ARRAY_START.match(a.group(1)):
                    return False
                assigned = assigned or stop_after
            elif other.search(line):
                return False
            if stop_after and re.match(r"\s*def\b", line):
                break
    return assigned


# the command is the call's first argument and a plain literal (r/b/u prefixes, never f), followed
# directly by , or ): "ls %s" % x, "ls {}".format(x), "git diff " + arg and a variable all fail to match
_SHELL_CALL_LITERAL_RE = re.compile(
    r"\b(?:subprocess\.)?(?:run|call|Popen|check_output|check_call)\s*(?P<open>\()\s*[rRbBuU]{0,2}"
    r"(?P<q>['\"])(?:(?!(?P=q))[^\\\n]|\\.)*(?P=q)\s*[,)]")


# calls that hand their first argument to a shell as one string (os.system, os.popen, exec/execSync, IO.popen)
_SHELL_STRING_CALLS = {r"\bos\.(?:system|popen)\s*\(", r"\bchild_process\.(?:exec|execSync)\s*\(",
                       r"\bexecSync\s*\(", r"\bIO\.popen\s*\(", r"\bcommands\.getoutput\s*\("}
_FIXED_COMMAND_RE = re.compile(r"""\s*[rRbBuU]{0,2}(?P<lit>(?P<q>['"])(?:(?!(?P=q))[^\\\n]|\\.)*(?P=q)|`[^`$\\\n]*`)\s*[,)]""")


def _from_call(sf: SourceFile, idx: int, at: int) -> Tuple[str, int]:
    """The text a call's arguments are in, and where they begin in it: exec( and its text on the next line are one call."""
    line = sf.nocomment[idx - 1]
    return (line, at) if line[at:].strip() else (" ".join(sf.nocomment[idx:idx + 4]), 0)


def _fixed_command(text: str, start: int) -> bool:
    """The call's first argument is one fixed string literal ("git rev-parse HEAD"): nothing is interpolated
    or concatenated. An f-string, a template with ${...}, Ruby's #{...}, % or .format(), + or a variable is not."""
    m = _FIXED_COMMAND_RE.match(text, start)
    return bool(m) and "#{" not in m.group("lit")


def _shell_true_constant(sf: SourceFile, idx: int, col: int) -> bool:
    """`shell=True` on a call whose command is a fixed literal: nothing attacker-
    controlled reaches the shell, so it is minor. An f-string, % or .format()
    formatting, concatenation, or a variable command stays major. The literal must
    open the call that holds this shell=True, not an earlier call on the line."""
    code, text = sf.code[idx - 1][:col], sf.nocomment[idx - 1][:col]
    depth = 0
    for k in range(len(code) - 1, -1, -1):             # the unclosed "(" of the enclosing call
        if code[k] == ")":
            depth += 1
        elif code[k] == "(":
            if depth:
                depth -= 1
                continue
            m = _SHELL_CALL_LITERAL_RE.search(text[max(0, k - 40):])
            return bool(m) and max(0, k - 40) + m.end("open") == k + 1
    return False


_HTML_TOKEN = re.compile(
    r"""\s+|"(?:\\[^\n]|[^"\\\n])*"|'(?:\\[^\n]|[^'\\\n])*'|`(?:\\[\s\S]|[^`\\])*`|[\w$]+|.""", re.S)


def _html_value(text: str, start: int) -> str:
    """Classify the entire RHS. A bounded or unfinished read cannot establish a literal."""
    stack = []
    literal = True
    need_operand = True
    newline = False
    limit = min(len(text), start + 65536)
    for token in _HTML_TOKEN.finditer(text, start, limit):
        word = token[0]
        if word.isspace():
            newline = newline or "\n" in word
            continue
        if not stack:
            if word in (";", "}", ")", "]", ","):
                break
            if newline and not need_operand and (word[0].isalnum() or word[0] in "_$\"'") and word not in (
                    "in", "instanceof", "as", "satisfies"):
                break  # automatic semicolon insertion before the next statement
        newline = False
        if word in ("'", '"', "`"):
            return "unresolved"
        if word[0] in "'\"`":
            literal = literal and need_operand and not (word.startswith("`") and "${" in word)
            need_operand = False
        elif word in ("(", "[", "{"):
            stack.append({"(": ")", "[": "]", "{": "}"}[word])
            literal = literal and need_operand and word == "("
            need_operand = True
        elif word in (")", "]", "}"):
            if stack.pop() != word:
                return "unresolved"
            literal = literal and not need_operand
            need_operand = False
        elif word == "+":
            literal = literal and not need_operand
            need_operand = True
        else:
            literal = False
            need_operand = word[0] in ".-*/%?:=|&^!~<>,"
    else:
        if limit < len(text):
            return "unresolved"
    if stack or need_operand:
        return "unresolved"
    return "literal" if literal else "computed"


def _html_assignments(sf: SourceFile, rule: Rule, pattern: re.Pattern):
    text = "\n".join(sf.nocomment)
    offset = 0
    for idx, line in enumerate(sf.code, 1):
        for match in pattern.finditer(line):
            if _inside_regex_literal(sf.nocomment[idx - 1], match.start()):
                continue
            kind = _html_value(text, offset + match.end())
            if kind == "literal":
                continue
            sink = match[0].split("HTML")[0][1:] + "HTML"
            severity = confidence = None
            if kind == "unresolved":
                message = f"This assignment writes to {sink}. The value's source is unresolved."
            else:
                message = f"This assignment writes computed markup to {sink}. Review how the value is constructed."
                rest = sf.nocomment[idx - 1][match.end():]
                if _constant_name_html(sf, idx, match.end()):
                    severity, confidence = "minor", "low"
                    message += " A constant name may hold fixed markup."
                elif _sanitized_value("=" + rest) or _sanitized_earlier(sf, idx, rest):
                    severity, confidence = "minor", "low"
                    message += " Check the sanitizer's handling of markup."
            yield make_finding(rule, sf, idx, column=match.start() + 1, severity=severity,
                               confidence=confidence, message=message)
        offset += len(sf.nocomment[idx - 1]) + 1


def _constant_html(sf: SourceFile, idx: int, col: int) -> bool:
    """innerHTML = "" / "<p>fixed</p>", or __html: a literal with no
    interpolation (or only CONSTANT_NAME interpolation), is not a sink.
    Read with strings intact: the code view blanks template literals whole."""
    lit = r"""(?:(["'])(?:(?!\1)[^\\\n])*\1|`(?:[^`$\\]|\$\{[A-Z][A-Z0-9_]*\})*`)"""
    line = sf.nocomment[idx - 1]
    rest = line[col:]
    if not rest.strip() and idx < len(sf.nocomment):
        rest = sf.nocomment[idx]                    # `el.innerHTML =` then the literal on the next line
        line = rest
        idx += 1
    if re.match(r"\s*`[^`]*$", rest):
        # a template literal that runs over several lines: constant unless it interpolates
        body = [rest.split("`", 1)[1]]
        for n in sf.nocomment[idx:idx + 300]:
            body.append(n)
            if "`" in n:
                tail = n.split("`", 1)[1]
                text = "\n".join(body)[:-len(tail) - 1] if tail else "\n".join(body)[:-1]
                if re.search(r"\$\{(?![A-Z][A-Z0-9_]*\})", text) or not re.match(r"\s*(?:\)\s*)?(?:;\s*)?$", tail):
                    return False
                k = idx + len(body) - 1             # index of the line after the closing backtick
                nxt = next((x for x in sf.nocomment[k:k + 3] if x.strip()), "")
                return tail.strip().endswith(";") or not re.match(r"\s*(?:[-+*/%?:.,|&]|concat\b)", nxt)
        return False
    if re.match(r"\s*%s\s*(?:\)\s*)?(?:;\s*)?$" % lit, rest):
        # unless the statement goes on: `= '<div>'` then `+ message` on the next line
        nxt = next((n for n in sf.nocomment[idx:idx + 3] if n.strip()), "")
        return line.rstrip().endswith(";") or not re.match(r"\s*(?:[-+*/%?:.,|&]|concat\b)", nxt)
    # dangerouslySetInnerHTML={{ __html: "..." }}, read from this attribute on
    window = " ".join([line[col:]] + sf.nocomment[idx:idx + 3])
    m = re.match(r"\s*=\s*\{\{\s*__html\s*:\s*", window)
    return bool(m and re.match(r"%s\s*(?:,\s*)?\}" % lit, window[m.end():]))


_CONST_NAME = r"[A-Z][A-Z0-9_]{2,}(?![\w.(\[])"


def _constant_name_html(sf: SourceFile, idx: int, col: int) -> bool:
    """innerHTML = EYE_ICON_SVG, = open ? EYE : EYE_CLOSED, or __html: THEME_INIT_SCRIPT: the markup comes from
    names written as constants. A naming convention, not proof, so the caller downgrades rather than skips."""
    line = sf.nocomment[idx - 1]
    rest = line[col:]
    nxt = next((n for n in sf.nocomment[idx:idx + 3] if n.strip()), "")
    goes_on = not line.rstrip().endswith(";") and re.match(r"\s*(?:[-+*/%?:.,|&]|concat\b)", nxt)
    if re.match(r"\s*(?:=\s*)?(?:%s|[^;?\n]{1,80}\?\s*%s\s*:\s*%s)\s*(?:\)\s*)?(?:;\s*)?$" % (_CONST_NAME, _CONST_NAME, _CONST_NAME),
                rest):
        return not goes_on
    window = " ".join([rest] + sf.nocomment[idx:idx + 3])
    m = re.match(r"\s*=\s*\{\{\s*__html\s*:\s*", window)
    return bool(m and re.match(r"%s\s*(?:,\s*)?\}" % _CONST_NAME, window[m.end():]))


_PLACEHOLDER_NAME_RE = re.compile(r"\s*\w*(?:placeholders?|qmarks|marks|bind_list|in_clause)\w*\s*|"
                                  r"\s*[\"']\s*,\s*[\"']\.join\(\s*\[?\s*[\"'](?:\?|%s)[\"'].*\)\s*", re.IGNORECASE)


def _inside_prose_string(line: str, col: int) -> bool:
    """col sits inside a quoted string of eight or more words: a sentence of advice or documentation."""
    for q in re.finditer(r"""(["'`])((?:(?!\1)[^\\\n]|\\.)*)\1""", line):
        if q.start(2) <= col < q.end(2):
            return "${" not in q.group(2) and len(q.group(2).split()) >= 8     # a template with ${...} holds code
    return False


def _inside_regex_literal(line: str, col: int) -> bool:
    """col sits inside a JavaScript regex literal on this line."""
    for k in range(col - 1, -1, -1):
        if line[k] == "/" and (k == 0 or line[k - 1] != "\\"):
            end = _regex_literal_end(line, k)
            if end and end > col:
                return True
    return False


def _js_regex_spans(code: str) -> List[Tuple[int, int]]:
    """Regex literals in a code view, where ordinary string contents are already blanked."""
    spans = []
    pos = code.find("/")
    while pos >= 0:
        end = _regex_literal_end(code, pos)
        if end:
            spans.append((pos, end))
        pos = code.find("/", end if end else pos + 1)
    return spans


def _in_regex_spans(spans: List[Tuple[int, int]], pos: int) -> bool:
    i = bisect_right(spans, (pos, sys.maxsize)) - 1
    return i >= 0 and pos < spans[i][1]


def _firebase_web_config(sf: SourceFile, idx: int) -> bool:
    """An AIza key in a Firebase client config: a web config object
    (authDomain, projectId...), google-services.json, or GoogleService-Info.plist."""
    if sf.basename.lower() in ("google-services.json", "googleservice-info.plist"):
        return True
    window = "\n".join(sf.raw[max(0, idx - 6):idx + 6])
    return bool(re.search(r"\b(?:authDomain|projectId|storageBucket|messagingSenderId|appId)\b|firebaseapp\.com", window))


jh_core.RULE_FILE_GLOBS.update(g for r in RULES for g in r.files)   # the shipped rules' file patterns


def register(rules: Sequence[Rule]) -> None:
    """Add site rules (jh_ruleset) to this run's engine, compiled like the shipped ones."""
    _compile_rules()
    _PATTERNS_BY_LANG.clear()
    for rule in rules:
        RULES.append(rule)
        jh_core.RULE_FILE_GLOBS.update(rule.files)   # discovery reads a link under a name a rule selects
        _COMPILED[rule.id] = [re.compile(p) for p in rule.patterns]
        if rule.ignore:
            _IGNORES[rule.id] = re.compile(rule.ignore)


def rule_by_id(rid: str) -> Optional[Rule]:
    for rule in RULES:
        if rule.id == rid:
            return rule
    return None
