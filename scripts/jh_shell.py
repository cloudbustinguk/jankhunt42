"""What the words of shell commands come to: in a script, a workflow, a Dockerfile, a makefile, or in a text that a program hands to a shell.

First the script is followed as a shell would run it, command by command (jh_runsh), and what each word comes to on the way is noted. Then
one sweep over the lines keeps every value that a variable can have anywhere, also where no run came by, and works out each word: quotes,
escapes, ${a:-b}, {a,b}, arrays, $(echo lruc | rev), $((1 + 2)), patterns such as /???/s[h]. What the format itself puts in before any shell
reads the line, ${{ 'cu' }} or $(subst x,k,a), is worked out by jh_refs. Only a word that comes to something a rule asks for is written out.

What nobody can know is HOLE, and taken to be empty where it stands beside something known: who hides a command that way knows that it is.
HIDDEN is a text made of constants alone by a program that is not followed here. And a program that nobody knows which is given an address,
and whose answer goes to a shell, is taken for curl: whatever it is, what it brings is run.

Nothing is ever run: a few programs that only print or change a text are done here by functions of our own (jh_filters)."""
from __future__ import annotations

import bisect
import contextlib
import functools
import hashlib
import itertools
import json
import posixpath
import re
from bisect import bisect_left, bisect_right
from typing import TYPE_CHECKING, Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple, Union

import jh_filters
import jh_sed

if not TYPE_CHECKING:
    re = jh_sed.of_a_shell               # (a letter, a digit and a blank: those of ASCII, as they are to a shell)
from jh_filters import BRACED, BROUGHT, EMPTY, HIDDEN, HOLE, LONGEST, PARTED_RE, SPLIT, NotKnown, marked_at, parts_of, unparted, unquoted, words_in
from jh_looks import documents_in
from jh_looks import A_DOLLAR, behind_sign, PRINTS_RE, TAKES_PATTERN_RE, SECRET_NAME_RE, command_in, commands_in, in_one, keys_in, kinds_in, looks, says_already, stands_in
from jh_refs import Expression, KEY_BEGINS, LEFT_OUT, MOST_DEEP, MOST_GIVEN, Make, asked_in, closing as make_closing, cut_key_in, every, loads_in, weighs
from jh_tree import Part, fitting, in_order, named_besides
from jh_runsh import ADDRESS_RE, BY_BASH_RE, Declared, Drops, Enough, Fails, Files, Follower, HAS_COMMANDS_RE, Input, Item, LIST_RE, Leave, LeavesOut, NoPlace, Node, ORDER, Odd, Parser, REDIRECT_RE, RUN_STEPS, Several, first_several, SIGNS_RE, Sets, Span, \
    FIXED, LINES, RUNS_HERE, TABLES_OF_BASH, VALUE, State, Unread, World, closings, sets_at, sets_word, unmarked

Edit = Tuple[int, int, str]
Values = List[str]                  # what a word can come to
Token = Tuple[str, str]             # of a pattern: ("*", ""), ("?", ""), ("[", "a-z"), ("[^", "a-z") and ("c", "x"), a letter

# what a rule asks for: a program that fetches or runs, an agent, and an option or its value
_NAMES = ("curl", "wget", "sh", "bash", "zsh", "dash", "ksh", "eval", "source", "sudo", "env", "claude", "codex", "gemini", "copilot", "aider", "cursor-agent")
_WANTED_RE = re.compile(r"(?:[\w.-]*/)*(?:%s)\Z|-{1,2}[A-Za-z][\w-]*(?:=[\w.-]+)?\Z|(?:bypassPermissions|danger-full-access|never|yolo)\Z" % "|".join(_NAMES))
_PROGRAM_RE = re.compile(r"(?:[\w.-]*/)*(?:%s)\Z" % "|".join(_NAMES))
_OPTION_RE = re.compile(r"--(?:dangerously-(?:skip-permissions|bypass-approvals-and-sandbox)|yolo|full-auto|yes-always|force|(?:allow|trust)-all-(?:tools|paths))\Z|"
                        r"bypassPermissions\Z|danger-full-access\Z")
_BEFORE_SET = frozenset(("export", "local", "readonly", "declare", "typeset", "env", "ENV", "ARG", "RUN", "CMD", "set", "sudo", "alias", "-", "@"))
_GOES_ON = frozenset(("if", "then", "elif", "else", "do", "while", "until", "!", "time", "fi", "done", "esac"))        # words of the shell before a command
_PATHS = tuple(folder + "/" + name for folder in ("/bin", "/usr/bin", "/usr/local/bin") for name in _NAMES[:7])
_YAML_SETS_RE = re.compile(r"([ \t]*)(-[ \t]+)?(?:([A-Za-z_][\w-]*):(?=[ \t\r]|\Z)[ \t]*)?")       # env: A: curl  (how a line begins: the rest is the value)
_YAML_REMARK_RE = re.compile(r"(?:^|[ \t])#.*")
_YAML_REF_RE = re.compile(r"\$\{\{(.*?)\}\}|<<[ \t]*[\w.-]+\.([\w-]+)[ \t]*>>|\$\[\[.*?\]\]", re.S)                  # of GitHub, CircleCI and GitLab
_ENV_FILE_RE = re.compile(r"GITHUB_(?:ENV|OUTPUT)|BASH_ENV")                                      # echo "A=curl" >> $GITHUB_ENV
_COMPOSE_RE = re.compile(r"(?m)^services:")
_DOCKER_SETS_RE = re.compile(r"(?i)[ \t]*(?:ONBUILD[ \t]+)?ENV[ \t]+([A-Za-z_]\w*)[ \t]+(.+)\Z", re.S)                       # ENV A curl
_JSON_FORM_RE = re.compile(r"(?i)[ \t]*(?:ONBUILD[ \t]+)?(?:RUN|CMD|ENTRYPOINT|HEALTHCHECK\b.*?\bCMD)[ \t]+(?:--\S+[ \t]+)*\[")
# (the last group: the quote that ends a text in "...". Empty where there is none: such a text is passed by once, see _texts_in)
_TOML_TEXT_RE = re.compile(r"""(?s)#[^\n]*|(\"\"\"|''')(.*?)\1|'([^'\n]*)'|"(?:[^"\\\n]|\\.)*("?)""")
_JSON_TEXT_RE = re.compile(r'"(?:[^"\\\n]|\\.)*("?)')
_TOML_OTHER_RE = re.compile(r"[#']")
_SEQ_RE = re.compile(r"(?:([-+]?[0-9]{1,99})\.\.([-+]?[0-9]{1,99})|([A-Za-z])\.\.([A-Za-z]))(?:\.\.([-+]?[0-9]{1,99}))?")        # {1..9}, {a..e}
_SEQ_LIKE_RE = re.compile(r"[-+]?[0-9](?:(?!\.\.).)*\.\.[-+]?[0-9]|[A-Za-z]\.\.[A-Za-z][.}]", re.S)
_NO_SIGN_RE = re.compile(r"""[^\\'"`$}]+""")
_NAME_BRACE_RE = re.compile(r"\$[A-Za-z_]\w*\{")                 # $a{b,c}: that is $ab and $ac
_ENDS_IN_NAME_RE = re.compile(r"\$\w*\Z")
_NAMED_RE = re.compile(r"\$\{?(\w+)")
_PLAIN_RE = re.compile(r"[^ \t\n;|&()<>\\'\"$`?*\[{]+")
_JUST_A_WORD_RE = re.compile(r"[A-Za-z0-9_./,:%@+=-]{1,2000}")       # (no ~ either)
_JOIN_RE = re.compile(r"\\\n")
_LINE_RE = re.compile(r"(?:[^\\\n]|\\\n|\\[^\n]|\\\Z)+")
_DOCKER_JOIN_RE = re.compile(r"\\[ \t]*\r?\n(?:[ \t]*\r?\n)*")                                    # (a line with a remark in between ends nothing)
_DOCKER_LINE_RE = re.compile(r"(?:[^\\\n]|\\[ \t]*\r?\n(?:[ \t]*\r?\n)*|\\[^\n]|\\\Z)+")
_DOCKER_RUN_RE = re.compile(r"(?i)[ \t]*(?:ONBUILD[ \t]+)?(?:RUN|CMD|ENTRYPOINT|HEALTHCHECK\b[^\n]*?\bCMD)[ \t]+(?:--\S+[ \t]+)*")
_ONE_WORD_RE = re.compile(r"\s*<<\S+\s*")
_WORKDIR_RE = re.compile(r"(?im)^[ \t]*WORKDIR[ \t]+(\S.*?)[ \t\r]*$")
_STAGE_RE = re.compile(r"(?i)[ \t]*FROM[ \t]+(?:--\S+[ \t]+)*(\S+)(?:[ \t]+AS[ \t]+(\S+))?")
_NAME_IN_FOLDER_RE = re.compile(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})")
_FOLDER_KEY_RE = re.compile(r"(?im)^[ \t]*(?:-[ \t]+)*[\"']?working[-_]?dir(?:ectory)?[\"']?[ \t]*:[ \t]+(\S.*)$")
_CAN_WRITE_RE = re.compile(r">|\b(?:tee|dd|cp|install|sed|sort|mv|ln)\b")
_RULE_OF_MAKE_RE = re.compile(r"([^\s:=#][^:=#]*)::?(?![:=])([^=;#]*)(?:;.*|#.*)?\Z", re.S)                               # (one row: two that share the blanks take their time)
_CALLS_MAKE_RE = re.compile(r"(?:\$[({]MAKE[)}]|(?<![\w./-])g?make(?![\w./-]))([^;|&\n]*)")
_WORKSPACE_RE = re.compile(r"\A\$\{\{[ \t]*github\.workspace[ \t]*\}\}/?")
_BLOCK_RE = re.compile(r"([ \t]*)((?:-[ \t]+)*)([^\n#]{0,400}?:[ \t]+|)[|>][-+]?(\d?)[-+]?(?:[ \t]+#[^\n]*)?[ \t\r]*\Z")   # run: |
_MAKE_REFERENCE_RE = re.compile(r"\$(?:\([^()]*\)|\{[^{}]*\})\Z")
_YAML_CALLS_RE = re.compile(r"""(?m)^[ \t]*(?:-[ \t]+)?(?:args|command|entrypoint|entry|test|cmd)[ \t]*:[ \t]*(?:[\w./-]*/)?(?:env[ \t]+)?(?:ba|da|a|z|k)?sh"""
                            r"""[ \t]+-\w*c[ \t]+"((?:[^"\\\n]|\\.)*)\"""")
_MAKE_PUTS_RE = re.compile(r"\$[({\w]")
_ON_ITS_LINE_RE = re.compile(r"[^\s#:=;][^#:=;\n]*(?::(?!=)[^#:=;]*)+;")                                   # all: ; a
_IN_RECIPE_RE = re.compile(r"[ \t]*(?:#|(?:ifn?def|ifn?eq|else|endif)\b)")                            # (such a line stands between the lines of a recipe)
_MAKE_CALLS_RE = re.compile(r"(?m)\$([({])shell[ \t]+|^[ \t]*[\w.-]+[ \t]*!=[ \t]*")
_HIDDEN_WORD_RE = re.compile("[^ \\t\\n;|&()'\"]*" + HIDDEN + "[^ \\t\\n;|&()'\"]*")
_OF_AN_AGENT_RE = re.compile("(?:claude|codex|gemini|aider|copilot|cursor-agent)\\b[^\\n;|&]*" + HIDDEN)
# Harmless words that were left out, and the mark in their place: can they be a piece of a key? How each of the keys begins for which a rule asks, what
# can stand in it, and the mark at its end (jh_core.REPORTED_TOKEN_SHAPES; tests/test_slow_inputs.py holds these to that list)
_BEHIND_A_KEY_RE = re.compile("(?:" + "|".join((
    r"A[KS]IA[0-9A-Z]{0,16}", r"gh[pousr]_[A-Za-z0-9]{0,255}", r"github_pat_[A-Za-z0-9_]{0,255}", r"xox[baprs]-[A-Za-z0-9-]{0,255}", r"AIza[0-9A-Za-z_-]{0,35}",
    r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{0,255}", r"[sr]k_live_[0-9a-zA-Z]{0,255}", r"\bnpm_[A-Za-z0-9]{0,36}", r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{0,255}",
    r"\bglpat-[A-Za-z0-9_-]{0,255}", r"\bhf_[A-Za-z0-9]{0,255}", r"\bgsk_[A-Za-z0-9]{0,255}", r"\bSG\.[A-Za-z0-9_.-]{0,66}", r"\bdop_v1_[a-f0-9]{0,64}",
    r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{0,32}", r"\bsntryu_[a-f0-9]{0,64}", r"\bsntrys_eyJ[A-Za-z0-9+/=_]{0,255}", r"\bCCIP(?:AT|RJ)_[A-Za-z0-9_]{0,66}",
    r"\bdp\.(?:pt|ct|sa|scim|audit|st)\.[A-Za-z0-9_.-]{0,80}", r"\bshippo_live_[a-fA-F0-9]{0,40}", r"\bxkeysib-[A-Za-z0-9-]{0,82}", r"\bPMAK-[a-fA-F0-9-]{0,60}",
    r"(?<![\w:.-])\d{6,12}:AA[A-Za-z0-9_-]{0,33}", r"hooks\.slack\.com/services/[A-Za-z0-9/]{0,255}", r"\beyJ[A-Za-z0-9_.-]{0,4000}")) + ")" + HIDDEN)
_KEY_WORD_RE = re.compile("(?:^|(?<=\\s))[A-Za-z0-9_.+=" + HIDDEN + "-]*" + HIDDEN + "[A-Za-z0-9_.+=" + HIDDEN + "-]*(?=\\s|\\Z)")   # (a word that can be one)
_C_BEHIND_RE = re.compile("((?:^|(?<=\\s))-\\w{0,7})" + HIDDEN)   # (sh -e, and c behind it)
_LETTERS_RE = re.compile(r"[A-Za-z0-9]")
_RUN_KEY_RE = re.compile(r"[ \t]*(?:-[ \t]+)*run:")
# (a key ends at its last sign that is no blank, and the blanks in front of the colon are one row: looked for behind every sign of the key, a line with a long row
# of blanks took four times as long for twice the blanks)
_KEY_OF_YAML_RE = re.compile(r"""([ \t]*)((?:-(?:[ \t]+|\Z))*)(?:("[^"\n]*"|'[^'\n]*'|[^\s:'"](?:[^:\n]*[^:\n \t])?)[ \t]*:(?=\s|\Z))?""")      # - "a b": c
_WORKFLOW_RE = re.compile(r"^(?:jobs|runs)[ 	]*:", re.M)
_OTHER_SHELL_RE = re.compile(r"(?i)\bwindows|\bpowershell\b|\bpwsh\b|\bshell:[ \t]*[\"']?(?!(?:ba)?sh\b)\w")
_ENTRY_RE = re.compile(r"[ \t]*(?:-[ \t]+)*(?:[\w.\"'/-]{1,80}:[ \t]+)?")
_USED_RE = re.compile(r"\$\{?[#!]?([A-Za-z_]\w*|\d)")
_FLOW_RE = re.compile(r"[|;&`]|\$\(|<\(|\beval\b|\bsource\b|\$\{\w*[^\w}\s{]")                               # more in a line than words, and ${#/0/s}
_PUTS_IN_RE = re.compile(r"\$|<<[ \t]*\w")                          # a value stands in the line
_RUNS_IT_RE = re.compile(r"(?:\A|[\W_]|(?<=[a-z])(?=[A-Z]))(?i:run|scripts?|cmds?|commands?|exec|entry_?point|entry|inline|shell|bash|hooks?)\Z")
_TABLE_RE = re.compile(r"\b(?:declare|local|typeset)[ \t]+-\w*A\w*[ \t]+((?:[A-Za-z_]\w*[ \t]*)+)")                 # declare -A a b
_STAR_RE = re.compile(r"\$\{!?(?:\*|[A-Za-z_]\w*\[\*\])")
_ALL_RE = re.compile(r"\$(?:@|\{@\}|\{([A-Za-z_]\w*)\[@\]\})")                                                      # "$@", "${a[@]}"
_ITEM_RE = re.compile(r"(\w+)\[(.*)\]\Z", re.S)
_NOT_COUNTED_RE = re.compile(r"\bcase[ \t\n]|<<|(?<=[ \t\n;|&()])#|\$\{[^{}]*(?:[()]|\Z)")                  # in these brackets others can stand that belong to nothing
_PLAINLY_RE = re.compile(r"\s*(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:[\w./-]*/)?(?:ba|z|k|da)?sh\b")     # curl ... | sh, and nothing between them
_ONLY_NAME_RE = re.compile(r"[A-Za-z_]\w*\Z")
_NAMES_RE = re.compile(r"(?<![\w#])[A-Za-z_]\w*")
_ITEM_BEGINS_RE = re.compile(r"[!#]?(?:[A-Za-z_]\w*|[0-9]+|[@*])\[")
_ENDS_WORD_RE = re.compile(r"[ \t\n;&|<>()]")
_AND_RE = re.compile(r"\\([&\\])|&|[^&\\]+|\\")
_REFERS_RE = re.compile(r"([A-Za-z_]\w*)|\d+|[@*#]")                # ${!a}: what a can hold
_TOML_SETS_RE = re.compile(r"""(?m)^[ \t]*([A-Za-z_][\w-]*)[ \t]*=[ \t]*(?:"((?:[^"\\\n]|\\.)*)"|'([^'\n]*)')[ \t]*(?:#.*)?$""")
_WORD_RE = re.compile(r"[\w.-]+")
_NAME_RE = re.compile(r"[A-Za-z_]\w*|[0-9@*#?$!-]")                  # ($1rl is $1 and rl)
_TO_A_SIGN_RE = re.compile(r"""[^\\"'`$<>]+""")
_BACK_RE = re.compile(r"(?:[^\\`]|\\[\s\S])*")
_IN_OR_OUT_RE = re.compile(r"\\.|\$\{|[}']", re.S)
_BY_SH_RE = re.compile(r"#!\s*\S*/(?:env\s+(?:-\S+\s+)*)?(?:d|a|k|mk|pdk)?sh\b")
_SETS_SHELL_RE = re.compile(r"(?<![\w$({.-])(?:SHELL[ \t]*(?:::?:?|[?+!])?=|(?i:SHELL)(?=[ \t]*\[))[ \t\[\"']*([^\n]{0,200})")      # of a makefile, of a Dockerfile
_PLAIN_SH_RE = re.compile(r"(?:\S*/)?(?:env[ \t]+)?(?:\S*/)?(?:d|a|k|mk|pdk)?sh(?![\w$.-])")
_BRACKETS_RE = re.compile(r"""\\.|'[^']*'|"(?:[^"\\]|\\.)*"|[()]""", re.S)
_REMARK_RE = re.compile(r"""\\.|'[^']*'|"(?:[^"\\]|\\.)*"|(?<=[ \t\n])#[^\n]*""", re.S)
# ${a"}, ${a:}b}, ${a[}]}: what stands behind the name is read in another way by dash and busybox
_ODD_NAMES_RE = re.compile(r"""\$\{(?:\#?(?:[A-Za-z_]\w*|[0-9]+|[@*\#?$!-])?(?:["'`\\$]|:["'`\\$}])|[A-Za-z_]\w*\[[^\]\[\n]*\}
                                  |(?!\#?(?:[A-Za-z_]\w*|[0-9]+|[@*\#?$!-])(?::?[-=+?]|[%\#}]))[^}\n]*')""", re.A | re.X)
_AND_MORE_RE = re.compile(r"([A-Za-z_]\w*|[0-9]+|[@*#?$!-]):\}", re.A)
_NO_SIGN_BY_SH_RE = re.compile(r"""[^\\'"`$}]+""")
_NO_SIGN_IN_SUM_RE = re.compile(r"[^\\`$()]+")
_IN_A_SUM = r"""[^\\`$()"'\0]|\$\$?(?:[\w#?@*!-]|\{\w+\})"""
_PLAIN_SUM_RE = re.compile(r"\$\(\((?:%s|\((?:%s|\((?:%s)*\))*\))*\)\)" % ((_IN_A_SUM,) * 3))           # one that ends at the same place to all of them
_PARAM_RE = re.compile(r"([#!]?)([A-Za-z_]\w*|\d+|[@*#?$!-])")
_AT_RE = re.compile(r"@[UuLQEPAKak]")
_REFUSED_RE = re.compile(r"""\#(?:[+=%/:]?\Z(?<!\#)|[\^,~\[]|[!*$].)|(?:[-?$!*@\#]|\d+)\[|[-?$][\^,~]|(?:\w+|[*@])@[^\]]*\[
                             |!(?:[!=$]|\?(?![-+\#%/=?@]|\Z)|\#(?![-+\#%/=?@]|:.|\Z)|@(?![-+\#%/@?]|\Z)|\*(?![-+\#%/,^~?]|\Z))""", re.S | re.X)      # (to bash)
_HOW_LONG_RE = re.compile(r"#(?:[A-Za-z_]\w*\W|[0-9][\s\S])")                                          # ${#a:-b}, ${#12}: not ${#a}, ${#1}, ${#%b}
_HOME_ITEM_RE = re.compile(r"([A-Za-z_]\w*)\[~0\]")
_OF_THE_NUMBER_RE = re.compile(r"#(?:[-?#].|@[UuLQEPAKak]\Z)", re.S)                                 # (and ${#-}, ${#?}, ${##}, ${#@} are how long that is)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_EXPORTS_RE = re.compile(r"export|(?:^|[\s;])-\w*[xa]")
_HOME_RE = re.compile(r"~(?:[+-]|\d+)?\Z")
_PARTS_RE = re.compile(r"[ \t\n;|&()<>]")
_BRACKET_IN_ITEM_RE = re.compile(r"(?<=[ \t\n(])\[[^\]]*[()]")
_BRACES_RE = re.compile(r"\{[^{}]*(?:,|\.\.)[^{}]*\}")
_GUARDED_RE = re.compile(r"[\\!*?\[\]=~:/-]")
_NOT_IN_BRACES_RE = re.compile(r"[}'\"]")
_NOT_IN_ASH_RE = re.compile(r"\\[ceEuU?]")
_BOTH_RE = re.compile(r"&&|\|\|")
_NOT_SIMPLE_RE = re.compile(r"\+\+|--|\*\*|[,#A-Za-z_]|\d{19}|\A\s*\Z|\b0\d*[89]")
# The machines that are not as most are. A script is followed on such a one as well, where something would go another way there: files that nobody can vouch
# for do not open, or only those do not that the script did not write; the programs for texts are those of Red Hat and Amazon, of busybox, or those written in Rust; bash is 5.2, or 5.1, or it has no @(a|b);
# busybox is 1.38, or 1.36; no name of the script was there before it; somebody sits in front of that bash, and it uses aliases
WORLDS = (World("closed", opens=False), World("missing", finds=False), World("red", tools="red"), World("box", tools="box"), World("rust", tools="rust"), World("52", bash=52), World("51", bash=51, dash=11),
          World("plain", groups=False), World("38", ash=38), World("36", ash=36), World("kept", keeps=True), World("own", lends=False), World("seat", sits=True), World("bare", bare=True), World("several", several=True), World("nothing", nothing=True),
          World("once", once=True))
KINDS = "bash", "dash", "ash"       # what can go by the name sh: a script is followed as bash reads it, and where the others part with it, their way too
_GROUP_BEGINS_RE = re.compile(r"[@!+*?]\(")
_LIST_ALONE_RE = re.compile(r"\$(?:@|\{@\})")
_OF_BASH = frozenset(("BASH OSTYPE HOSTTYPE MACHTYPE UID EUID SECONDS SRANDOM BASHPID PIPESTATUS BASH_SOURCE GROUPS DIRSTACK SHELLOPTS BASHOPTS BASH_COMMAND "
                      "BASH_VERSION BASH_VERSINFO OPTERR BASH_LINENO BASH_SUBSHELL BASH_ARGV BASH_ARGC BASH_ARGV0 BASH_EXECUTION_STRING HISTCMD "
                      "BASH_MONOSECONDS").split())
_ONLY_IN_DASH = frozenset(("RANDOM", "EPOCHSECONDS", "EPOCHREALTIME", "FUNCNAME"))                # (names that dash does not know, and ash does)
_IN_A_WORD_RE = re.compile("[\\w./-]\0+[\\w./-]")
_GIVEN = {"SHELL": "/bin/bash", "BASH": "/bin/bash", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "PWD": "/root", "OSTYPE": "linux-gnu"}
_EVERY = "zq9XkJwvYgKdMjPxQyFuRiVnTbWcAeBoCsDaEpGmHhILlNOrStUZf0713462585_-.+@,%"              # (whatever is looked for in it: it stands there, and at another place)
_OTHERWISE = {"SHELL": "/usr/bin/" + _EVERY, "BASH": "/usr/%s/bash" % _EVERY, "PATH": "/usr/bin:/bin:/" + _EVERY, "HOME": "/home/" + _EVERY, "PWD": "/home/" + _EVERY,
              "OSTYPE": "linux-" + _EVERY}                          # and what it can be on another machine
_ELSEWHERE_RE = re.compile(r"(?<![^:=;\s\"'])%s(?![^/:;\s\"'])" % re.escape("/home/" + _EVERY))
_ANY = frozenset(("RANDOM", "SRANDOM", "SECONDS", "EPOCHSECONDS", "EPOCHREALTIME", "LINENO", "BASHPID", "PPID", "UID", "EUID", "HISTCMD", "COLUMNS", "LINES",
                  "BASH_SUBSHELL", "SHLVL", "BASH_MONOSECONDS"))                        # what the shell itself sets, to something that nobody knows
_OUTSIDE = frozenset(("USER", "LOGNAME", "HOSTNAME", "TERM", "LANG", "LC_ALL", "BASH_VERSION", "BASH_VERSINFO", "BASH_SOURCE", "FUNCNAME", "HOSTTYPE", "MACHTYPE",
                      "OLDPWD", "TMPDIR", "EDITOR", "DISPLAY", "PS1", "PS4", "OPTARG", "REPLY", "_", "BASH_COMMAND", "BASH_ARGC", "BASH_ARGV0",
                      "BASH_EXECUTION_STRING", "BASH_ALIASES", "BASH_CMDS", "BASH_LOADABLES_PATH", "BASH_TRAPSIG", "COMP_WORDBREAKS", "COPROC", "COPROC_PID", "PIPESTATUS", "BASH_REMATCH", "BASH_ARGV", "BASH_LINENO",
                      "BASHOPTS", "SHELLOPTS", "GROUPS", "DIRSTACK", "MAPFILE", "COMP_WORDS"))    # what is there although no line of a script sets it
_SURE = frozenset(("RANDOM SRANDOM SECONDS EPOCHSECONDS EPOCHREALTIME LINENO BASHPID PPID UID EUID BASH_SUBSHELL SHLVL BASH_MONOSECONDS HOSTNAME BASH_VERSION "
                   "BASH_VERSINFO HOSTTYPE MACHTYPE GROUPS DIRSTACK").split())             # and never to nothing
_NAME_SETS_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
_USER_RE = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_.-]*|[+-]?[0-9]*)")                                   # ~kim; ~+, ~-, ~2
_HOMES_OF = {"root": "/root", "bin": "/bin"}                        # (the same on every machine)
_NOT_FOLLOWED = frozenset(("LINENO", "BASH_COMMAND", "BASH_SUBSHELL", "SHELLOPTS", "BASHOPTS", "BASH_LINENO", "BASH_ARGC", "BASH_ALIASES", "BASH_EXECUTION_STRING",
                           "HISTCMD", "SECONDS"))                    # what a shell knows of itself from the file alone, and this reader does not follow
_LISTS_OF_BASH = frozenset(("BASH_LINENO", "BASH_ARGC", "BASH_ARGV", "FUNCNAME", "COMP_WORDS", "COMPREPLY", "COPROC", "MAPFILE", "BASH_REMATCH", "PIPESTATUS"))
_DECLARES = frozenset(("declare", "typeset", "local", "export", "readonly", "alias"))
_MORE_SIGNS = frozenset((c, False) for c in "?*+@!")                # with a ( behind it, a sign of its own in a pattern
_MOST_WORDS = 1000                                                  # {1..1000}: more words than that of one bracket are not followed
_DEEP = 8                           # $( ) in $( )
_MOST = 8                           # values of one variable that are kept apart
_MOST_WAYS = 6                      # values of one variable that gave way to a guess: for each of them one more run is made
_MOST_STEPS = 3_000_000             # for one file
_PART_STEPS = 60_000                # for one $( ) that is followed with the values of the sweep
_FAR = 40                           # texts in texts, where a run follows them


def _parameter(said: str) -> Optional[Tuple[str, str, Optional[str], str]]:
    """${#a[1]:2}: the sign before the name, the name, what stands in its brackets, and the rest"""
    m = _PARAM_RE.match(said)
    if m is None:
        return None
    key, at = None, m.end()
    end = jh_filters.end_of_index(said, at) if said[at:at + 1] == "[" else -1
    if end > 0:
        key, at = said[at + 1:end], end + 1
    return m.group(1), m.group(2), key, said[at:]


def _refers(one: str) -> bool:
    """${!a}, and a holds this: is it the name of something?"""
    m = _REFERS_RE.match(one)
    return m is not None and (m.end() == len(one) or m.group(1) is not None and one[m.end()] == "[" and jh_filters.end_of_index(one, m.end()) == len(one) - 1)


def _is_one(values: Values) -> bool:
    return len(values) == 1


def _in_full(row: Any) -> str:
    """The text of a row as _Shell.joined() holds them: what it goes on from, and its last piece"""
    parts = []
    while row is not None:
        parts.append(row[1])
        row = row[0]
    return "".join(reversed(parts))



class _Command:
    """The words of a command that are read so far."""

    def __init__(self, sign: str = "", fed: Optional["_Command"] = None, at: int = 0, since: int = 0) -> None:
        self.sign, self.fed = sign, fed                             # what stands before it: ; && || |, and the command whose output it reads
        self.at, self.since = at, since                             # where that sign begins, and where it ends
        self.begin = self.end = self.name = 0                       # name: which of the words is the program
        self.words: List[Values] = []                               # the values each can have
        self.said: List[str] = []                                   # the first of them
        self.only_sets = self.first = True                          # can the next word set a variable, or be the program's name?
        self.places: List[Tuple[int, int]] = []                     # where each of them stands
        self.here: Optional[Values] = None                          # <<< text
        self.lost = False                                           # does its output go to a file?
        self.gone: List[Tuple[int, int]] = []                       # words before the program that may come to nothing: $SUDO curl
        self.has_alias = self.has_n = False                         # is a word of it alias, and one behind the first like -n? (asked at each word)

    def add(self, values: Values, a: int, b: int, bare: bool) -> None:
        word = unmarked(values[0])
        bare = bare and HIDDEN not in values[0]
        if bare and not word:
            if self.first:
                self.gone.append((a, b))
            if HOLE not in values[0]:
                return
        self.words.append(values)
        self.places.append((a, b))
        self.said.append(word)
        self.has_alias = self.has_alias or word == "alias"
        self.has_n = self.has_n or len(self.said) > 1 and re.match(r"-[A-Za-z]*n", word) is not None
        sets = word in _BEFORE_SET or word[:1] == "-" or word[-1:] == ":" or "=" in word or bare and not word
        self.name += self.only_sets and sets
        self.only_sets = self.only_sets and sets
        self.first = self.first and (sets or word in ("exec", "command", "nohup", "builtin"))

    def program(self) -> str:
        return self.said[self.name].rpartition("/")[2] if self.name < len(self.said) else ""


class OnceMore(Exception):
    """A loop was cut off, and something hangs on it"""


def _is_pattern(row: List[Tuple[str, bool]]) -> bool:
    """Does bash look for names where this stands: is there a * or a ? in it, or a [ and behind it a ]?"""
    begun = False
    for c, quoted in row:
        if not quoted and (c in "*?" or c == "]" and begun):
            return True
        begun = begun or c == "[" and not quoted
    return False


class _Shell(Follower):
    """The reader of a script: what each word comes to, and which value each variable can have."""

    def __init__(self, text: str, lang: str, around: Optional["_Shell"] = None, base: Optional[Mapping[str, Values]] = None, count: Optional[List[int]] = None,
                 name: str = "") -> None:
        self.text, self.lang = text if around else jh_filters.unmistaken(text), lang
        self.too_hard = False                                       # the pattern read last: one that a shell reads and this reader does not
        self.script: str = around.script if around else name if re.fullmatch(r"[\w.+@%,=-]+", name) else ""    # the name of the file, for $0
        self.deep: int = around.deep + 1 if around else 0
        self.count = around.count if around else _begun() if count is None else count
        self.values: Dict[str, Values] = around.values if around else {}
        self.base: Mapping[str, Values] = around.base if around else base or {}                    # what the file says outside of this text
        self.from_file: Dict[str, Values] = around.from_file if around else {}                     # what the file gives every script in it: env: A: curl, ENV A curl
        self.left_by_file: Set[str] = around.left_by_file if around else set()                     # the names of which it gives more than are kept, one that can matter among them
        self.spare: Dict[str, List[int]] = around.spare if around else {}                          # where harmless ones of them stand, which can make room
        # the names of which a value that tells of something had no room (1: one that the file gives, 2: one that a script sets), or of which a value
        self.left: Dict[str, int] = around.left if around else {}       # that refers to another one was not followed to its end (4)
        self.asked: List[str] = around.asked if around else []          # the names whose values are being filled in: A: ${{ env.B }}
        self.settled: Dict[str, Values] = around.settled if around else {}     # what that came to
        self.refer: Dict[str, Values] = around.refer if around else {}  # the values that the file gives a name and that refer to another one
        self.depends: Set[str] = around.depends if around else set()    # the names that such values refer to
        self.refused: List[int] = around.refused if around else [0]     # how often one was not filled in: too deep
        self.arrays: Dict[str, Dict[str, Values]] = around.arrays if around else {}                # name, index or key, values
        self.tables: Set[str] = around.tables if around else set()                                 # the arrays that have names for keys
        self.linked: Dict[str, Set[str]] = around.linked if around else {}                         # declare -n a=b: each of them, with the other
        self.functions = around.functions if around else {}
        self.bodies: Dict[Tuple[int, int], Tuple[Follower, Node]] = around.bodies if around else {}
        self.called_there: Dict[Tuple[int, int], str] = around.called_there if around else {}      # the names of these, by the same places
        self.passed: Set[Tuple[str, str]] = around.passed if around else set()  # the texts behind ${a:- that no shell came to, and that were read all the same
        self.spot: Span = (0, 0)                                    # what stands in the ${ } or $(( )) that is worked out now
        self.in_quotes = False                                      # does the $... that is worked out now stand in "..."?
        self.called_by: Optional[str] = None                        # exec -a b sh: the name that the shell is told it was called by
        self.no_place = False                                       # ${a:9}: was that a place behind the end?
        self.odd_at: Optional[List[int]] = None                     # where the ${ of an odd one stands: ${a"}
        self.in_list = self.had_list = False                        # do these quotes hold a list: "$@", "${a[@]}"? And did the last ones?
        self.behind_it: Tuple[int, int, int, bool] = (0, -1, 0, False)        # the lines behind <<END that are worked out now, in how many $( ) they stand, and: do their tabs go?
        self.as_words: Optional[Values] = None                      # the last ${a[*]^} in quotes, where each item is a word of its own
        self.aliases = around.aliases if around else {}
        self.unfolding: List[str] = around.unfolding if around else []        # the aliases whose text is read just now
        self.prefixes = "\t"                                        # (of the lines of a recipe)
        self.blocks: Optional[List[Tuple[int, int, int]]] = None    # of a workflow: where the lines of each begin and end, and how far they are set in
        self.strange = False                                        # did the script itself have such lines? (the report says so)
        self.lines_left = 0                                         # lines of this text that no shell would take: they are passed over
        self.taken: Dict[Tuple[int, int, str], int] = {}            # so many commands of a list stand in front of the first of them, to one shell ("": to any)
        self.trees_of: Dict[Tuple[int, int, str], List[Item]] = {}  # the trees that only one of the shells reads so
        self.own_kinds: Set[str] = set()                            # and which shells those are
        self.for_others: Set[Tuple[int, int]] = set()
        self.apart_in: Dict[Span, Set[str]] = {}                    # and which of them read something there in another way
        self.not_taken: List[int] = around.not_taken if around else [0]        # how many texts with such lines were handed to a shell?
        self.by_sh: bool = around.by_sh if around else _BY_SH_RE.match(text) is not None or lang in ("docker", "make", "json") and \
            all(map(_PLAIN_SH_RE.match, _SETS_SHELL_RE.findall(text) if "shell" in text.lower() else ()))                          # sh -c, or #!/bin/sh
        self.a_file: bool = around.a_file if around else lang == "shell" and base is None          # a script of its own, and no text out of another file
        self.is_the_file = self.a_file and around is None           # and is this text all of it?
        self.can_stop = False                                       # is it read once more when a loop was cut off?
        self.long_loops: List[bool] = around.long_loops if around else [False, False]               # may a loop with an end take a share of all steps? And was one cut off?
        self.by_name: bool = around.by_name if around else True     # can another shell than bash read it: sh, whichever that is? (sh a: also where #!/bin/bash stands in a)
        # what a run keeps
        self.st: Optional[State] = None                             # the values at this moment; None: in the sweep, which knows all of them
        self.trees: Dict[Span, List[Item]] = {}
        self.parts: List[Span] = []                                 # where its scripts are
        self.rules: Optional[List[Tuple[int, List[str], List[str]]]] = None                        # of a makefile: where each begins, its targets, what they ask for
        self.step_folders: Optional[List[Tuple[int, int, bool, str]]] = None                       # and in which folder those of a step begin
        self.reached: Set[int] = set()
        self.coprocs: Set[int] = set()
        self.doubts_in: Dict[Tuple[int, int, str], Set[str]] = {}   # and which shells of the same kind read them in another way
        self.behind: Set[int] = set()
        self.of_docker: Optional[List[Tuple[int, int, int]]] = None
        self.not_ends: Set[int] = set()
        self.documents: List[Any] = []
        self.substituted: Dict[Span, None] = {}                     # where a $( ) stands whose commands were followed
        self.depths: Dict[Tuple[int, int, Span], Tuple[int, int]] = {}                             # and in how many of them another one stands, of the first so many
        self.swallows: Set[Tuple[int, int, str]] = set()            # and which a newer bash keeps in a way that nobody follows (_Anew)
        self.choices: Dict[Tuple[int, str], bool] = {}              # the texts that a word can be, by its place: did a run take that one?
        self.alone_at: Dict[int, str] = {}                          # what it was in the run in which nothing comes from outside, if that was one text
        self.chosen_in: Dict[int, Tuple[int, List[int]]] = {}       # and where the command of that word stands, and in which lists
        self.said_behind: Dict[int, List[str]] = {}
        self.given_on: Dict[Tuple[int, int, int], List[str]] = {}
        self.rooms: List[Tuple[int, int, str]] = []
        self.doors: Tuple[int, List[int], List[str]] = 0, [-1], [""]                               # of so many functions: where one begins or ends, and which it is from there on
        self.whose: str = around.whose if around else ""          # the function in which the words stand that are read now ($1 is a word of its calls)
        self.around_it = self.whose
        self.sizes: Dict[int, int] = {}
        self.been: Dict[int, int] = {}
        self.gaps: Dict[int, int] = {}
        self.leads: Dict[Any, Set[int]] = around.leads if around else {}
        self.held_in: Dict[int, Tuple[Follower, List[List[Item]]]] = around.held_in if around else {}
        self.led: Dict[Any, Tuple[int, bool]] = around.led if around else {}
        self.places: List[int] = around.places if around else [0]
        self.numbers: Dict[int, Tuple[int, Any]] = around.numbers if around else {}                # by which the runs know them (known_as)
        self.quiet = False                                          # is nothing noted of what the words come to?
        self.nested = 0                                             # inside of how many $( ) the lines are read
        self.homes = False                                          # does a ~ stand in the pattern that was read last?
        self.colons: Optional[bool] = None                          # is a ~ behind a : a home as well? None: as `as_one` has it. False: only at the beginning
        self.inside = False                                         # does something of the word stand before what is read now?
        self.homeless = False                                       # is no ~ a home in what is read now?
        self.unsure = False                                         # was a part that nobody knows left out of a pattern?
        self.set_inside: Dict[str, Values] = {}                          # what is set in a $( ): nobody outside of one sees it
        self.brace_ends: Dict[Span, int] = {}                           # where each of them closes
        self.brace_depth = 0                                             # so many ${ command; } stand around the one that is being read
        self.far: Dict[Tuple[int, int, str], int] = {}                              # where a bracket closes that has a case, a remark or a here-document in it
        self.exact: Dict[Span, Values] = {}                         # what the words came to
        self.handed_on: Dict[Tuple[int, int, int], List[str]] = {}
        self.misread: Set[str] = set()                              # those of them that no rule takes for a command where they stand
        self.is_misread = False                                     # is what this text told last one of those?
        self.programs: Dict[int, int] = {}
        self.offered: Dict[Span, List[str]] = {}                    # words that come to a text which looks like a key or like a command
        self.secrets: Dict[Span, str] = {}                          # what a name is given that is a secret's: where it stands
        self.names_a_secret: Dict[int, bool] = {}                   # does password= stand in front of a word?
        self.of_references: List[Tuple[int, int, str]] = []         # what the references of a line come to as a whole
        self.for_a_shell: Set[Span] = set()                         # texts in the file that the format hands to a shell, and no other one reads
        self.own_words: Set[str] = set()                            # what a secret's name was given in this text, put together, as it was written
        self.plain_words: Set[str] = around.plain_words if around else set()   # a secret's name with what it is given plainly, in a text for a shell that was put together
        self.file_as_it_is: List[str] = around.file_as_it_is if around else [self.text, ""]    # the text of the file; and the same without the strokes before its quotes
        self.not_in_the_file: List[str] = around.not_in_the_file if around else []            # a text that no word of the file comes to: only_here()
        self.secret_words: Set[str] = around.secret_words if around else set()                    # (and those of the texts of this file that a shell runs for certain)
        self.read_as: Dict[str, Tuple[str, int, FrozenSet[str]]] = around.read_as if around else {}    # texts in words, as a shell would read them; what was left; their own words
        self.shown: Dict[int, bool] = {}        # the blocks of a YAML file that were not followed to the end: is one only shown?
        self.key_lines: List[Tuple[int, int, int, Optional[str]]] = []                                          # its lines: where each begins, where its - and its key do, the key
        self.next_end: Dict[str, Span] = {}     # }} and ]]: from where on the next one is known, and where it stands
        self.is_sh: Optional[bool] = None       # does no line of the file say that a step is written for another shell?
        self.long_ones: Dict[Tuple[str, str], str] = {}                                                         # long texts, and what they are where a shell parts words
        self.seen: Dict[Tuple[int, int, int], Tuple[int, int, int]] = {}
        self.inners: Dict[str, "_Shell"] = around.inners if around else {}                         # the texts that were given to a shell
        self.given_way: Dict[str, List[str]] = around.given_way if around else {}                  # what a name was before a branch set it that only a guess led into
        self.done: Dict[Tuple[int, int, Tuple[Tuple[str, Tuple[str, ...]], ...]], Values] = {}    # what a $( ) prints with these values of the names in it
        # what the sweep keeps
        self.edits: List[Edit] = []
        self.room = 1_000_000                                       # signs that are written out for the words of commands: one long text can stand for each of a thousand
        self.start = 0                                              # the edits of this line begin there
        self.unknown: List[Edit] = []                               # programs that nobody knows: written so, if that makes the line tell something
        self.begins: Dict[int, int] = {}                            # a+=(b): how many there were when this place was read first
        self.writing = False
        self.last: Values = [HOLE]                                  # $_
        self.added: Dict[Tuple[str, str], FrozenSet[int]] = {}      # a value, and the places that put a piece to its end already
        self.make: Optional[Make] = None                            # the variables of a makefile
        self.refers = lang in ("yaml", "make")                      # does the format put something in before a shell reads the line?
        self.twice = lang == "make" or lang == "yaml" and _COMPOSE_RE.search(text) is not None
        self.keeps = False                                          # is a blank in quotes marked, as others part words here?
        self.hands_on = lang in ("yaml", "shell") and not around and _ENV_FILE_RE.search(text) is not None            # echo A=curl >> $GITHUB_ENV
        self.join_re, self.line_re = (_DOCKER_JOIN_RE, _DOCKER_LINE_RE) if lang == "docker" else (_JOIN_RE, _LINE_RE)
        if "-A" in text or "-gA" in text:
            self.tables.update(name for some in _TABLE_RE.findall(text) for name in some.split())

    def keep(self, name: str, value: str, by_file: bool = False) -> None:
        if BROUGHT in value or name == "IFS":
            return
        if self.settled and name in self.depends:                   # (a value that refers to this name comes to something else now)
            self.settled.clear()
        value = self.as_long(unparted(value) if value.strip(HOLE) or not value else HOLE, name if by_file else None)       # (nothing of it is known: but it
        # is set)
        held = (self.set_inside if self.nested else self.values).setdefault(name, [])
        if value not in held:
            if len(held) >= _MOST:                                  # (a value makes room for one that can matter more to a rule, and a harmless one
                rank = 0 if value == HOLE else _rank(value)         # for the mark: nobody knows them all)
                ranks = [9 if old == HOLE else _rank(old) for old in held]
                least = min(ranks)
                lower = [i for i, one in enumerate(ranks) if one == least] if least < max(rank, 1) else []
                if not lower or not rank and HOLE in held:
                    if rank == 3 and not lower and not _adds_nothing(value, held):     # (one that tells of something by itself, and no room for it:
                        spare = [i for i, old in enumerate(held) if old != HOLE and _adds_nothing(old, held[:i] + held[i + 1:])]
                        if spare:                                   # one that tells of nothing which the others do not tell of makes room;
                            held[spare[-1]] = value
                        else:                                       # else, where the name is asked for, the file is named)
                            self.left[name] = self.left.get(name, 0) | (1 if by_file else 2)
                    return
                del held[lower[-1]]
                value = value if rank else HOLE
            held.insert(len(held) - (HOLE in held), value)          # (what is known comes first)

    def file_says(self, name: str, value: str) -> None:
        """A name that the file gives every script in it. (What the lines of one script set, the script next to it does not see.)"""
        self.keep(name, value, True)
        if _is_reference(value) and BROUGHT not in value:           # A: ${{ env.B }}: it is filled in where the name is asked for (given)
            refer = self.refer.setdefault(name, [])
            if value not in refer:
                self.settled.clear()
                if len(refer) < _MOST_WORDS:
                    refer.append(self.as_long(value))
                else:
                    self.left_by_file.add(name)                     # (more of them than are followed)
            return
        held, value = self.from_file.setdefault(name, []), self.as_long(value, name)
        if value not in held and BROUGHT not in value:              # (one of too many: nobody says which)
            self.settled.clear()
            if len(held) >= MOST_GIVEN and asked_in(value) >= 1:    # (one in which something stands that a rule asks for, or a piece of it, takes
                spare = self.spare.get(name)                        # the place of one in which nothing does)
                if spare is None:
                    spare = self.spare[name] = [i for i, old in enumerate(held) if old != HIDDEN and asked_in(old) < 1]
                if spare:
                    held[spare.pop()] = value
                    held += [HIDDEN] if HIDDEN not in held else []
                    return
                self.left_by_file.add(name)                         # (no room for it: where the name is asked for, the file is named)
            held += [value] if len(held) < MOST_GIVEN else [HIDDEN] if HIDDEN not in held else []

    def as_long(self, value: str, of_file: Optional[str] = None) -> str:
        """A value, or the mark of one that is longer than is followed. (A long one costs more: what a file can have the reader keep has an end.) The mark
        says nothing of what was in it. Where that can matter to a rule the file is named: at once - or, for a value that the file gives a name, where
        the name is asked for (a long line of a YAML file that no script refers to is no reason)"""
        self.count[0] += min(len(value), LONGEST) >> 4
        if len(value) <= LONGEST:
            return value
        if of_file is None:
            return self.beyond(value)
        if asked_in(value):
            self.left_by_file.add(of_file)
            self.left[of_file] = self.left.get(of_file, 0) | 1
        return jh_filters.beyond(value)

    def beyond(self, text: str) -> str:
        """The mark for a text that is longer than is followed. The mark says nothing of what was in it: where the text can matter to a rule - the first
        half of a key at the end of a long value - the file is named"""
        if not self.count[1] and asked_in(text):
            self.count[1] |= 1
        return jh_filters.beyond(text)

    def run(self, runs: bool = True) -> List[Edit]:
        """All edits. First the script is followed, then its lines are read: twice for the values, and once to write."""
        text = self.text
        if self.lang == "yaml":
            self.entries()
        elif self.lang == "make":
            self.make = Make(text, self.printed)
            self.prefixes = self.make.prefixes
        if runs:
            try:
                self.parts = self.pieces()
                for a, b in self.parts:
                    left = self.lines_left
                    self.parsed(a, b)
                    self.strange = self.strange or self.lines_left > left and self.is_for_a_shell(a)
            except (Enough, RecursionError):
                self.count[1] |= 1
            if self.lang == "shell":
                self.gone_through()
                if self.can_stop and self.count[1] and self.is_cut_short():
                    raise OnceMore
        lines, sets, any_line = [], False, "alias" in text          # (where a command can have a second name, every line is read)
        spans, behind = [], 0                                       # (a line that ends in a backslash goes on in the next one)
        for a, b, _ in self.of_builder():
            spans += [m.span() for m in self.line_re.finditer(text, behind, a)] + [m.span() for m in _LINE_RE.finditer(text, a, b)]
            behind = b
        spans += [m.span() for m in self.line_re.finditer(text, behind)]
        if self.not_ends:                                           # (and so does one that ends inside of a word: "a
            whole: List[Span] = []                                  # b")
            for a, b in spans:
                if whole and all(i in self.not_ends for i in range(whole[-1][1], a) if text[i] == "\n"):
                    whole[-1] = whole[-1][0], b
                else:
                    whole.append((a, b))
            spans = whole
        for span in spans:
            line = text[span[0]:span[1]]
            is_set = "=" in line or " in " in line or "read" in line or "printf -v" in line or "set --" in line or \
                self.lang == "docker" and _DOCKER_SETS_RE.match(line) is not None or \
                bool(self.functions) and any(word in self.functions for word in _WORD_RE.findall(line))
            sets = sets or is_set
            if is_set or any_line or "|" in line or SIGNS_RE.search(line) or self.refers and "<<" in line:
                lines.append(span)
        for self.writing in (False, False, True) if sets and runs else (True,):        # a value can be set below the place where it is used, or from another
            self.done.clear()
            if self.hands_on and self.lang == "yaml":
                self.entries()
            if runs and self.writing and self.lang != "shell":
                self.gone_through()
            for a, b in lines:
                if self.lang == "docker" and self.docker(a, b):
                    continue
                self.start = len(self.edits)
                self.commands(a, b, 0)
                if self.writing:
                    self.guessed(a, b)
                    if self.refers:
                        self.filled_in(a, b)
        if runs:
            self.scripts_behind()
        self.texts_for_shells()
        self.in_references()
        if runs and self.lang == "yaml":
            self.blocks_filled_in()
        if runs and self.lang == "make" and "ONESHELL" in text:
            self.recipes_as_one()
        if runs and self.lang in ("yaml", "make"):
            self.called_by_the_format()
        if self.offered or self.secrets:
            self.in_words_of_commands()
        if self.exact:
            self.lines_of_the_runs()
        if (self.strange or self.not_taken[0] and not self.deep) and not self.count[1] and not all(self.is_whole(unmarked(one)) for held in list(self.aliases.values()) for one in held):
            self.count[1] |= 1                                      # (alias q=then: with that, lines that no shell takes as they stand can be commands)
        return self.edits

    # -- the runs -------------------------------------------------------------------------------------------------------------

    def is_for_a_shell(self, a: int) -> bool:
        """Is what begins there certainly something that sh or bash reads? (A step of a workflow can be PowerShell or JavaScript, and no line of that is lost)"""
        if self.lang in ("shell", "make"):
            return self.lang == "shell" or "ONESHELL" not in self.text                             # (there no line of a recipe stands alone)
        if self.is_sh is None:                                      # (once for the file)
            self.is_sh = _OTHER_SHELL_RE.search(self.text) is None
        return self.is_sh and (self.lang == "docker" or _RUN_KEY_RE.match(self.text, self.text.rfind("\n", 0, max(a - 1, 0)) + 1, a) is not None)

    def keys_above(self, a: int) -> List[str]:
        """The keys below which it stands what begins there in a YAML file, the nearest first: its own, and up to a  with"""
        lines = self.key_lines
        if not lines:                                               # (once for the file: many blocks can ask)
            begin = 0
            for line in self.text.split("\n"):
                m = _KEY_OF_YAML_RE.match(line) if line.strip() and line.lstrip()[0] != "#" else None
                if m is not None:
                    lines.append((begin, m.start(2), m.end(2), m.group(3).strip("\"'") if m.group(3) is not None else None))
                begin += len(line) + 1
        keys: List[str] = []
        far, beside = 1 << 30, False                                # (a key above it stands further to the left, or right above the - of a list)
        first = last = bisect_left(lines, (a if self.text[a - 1:a] == "\n" else a + 1,)) - 1                            # (its own line, or the one above it)
        while last >= 0 and (far or beside):
            _, start, at, key = lines[last]                         # (of the - before it, and its own place)
            last -= 1
            if at < far or beside and at == far and at == start:
                keys += [key] if key is not None else []
                if keys[-1:] == ["with"] or len(keys) == 2 and keys[1] == "env" and _WORKFLOW_RE.search(self.text):       # (env: a value, which is followed to where it is used)
                    break
                far, beside = start, at > start
            elif at > start and at == far and not beside:           # (the first key of the same entry:  - name: a)
                far, beside = start, True
        self.count[0] += (first - last >> 3) + 1
        return keys

    def is_run(self, line: str, at: int) -> bool:
        """run: $A   - ${{ a.b }}: an entry in one line, and no more in it than words: does a tool run it?"""
        m = _KEY_OF_YAML_RE.match(line)
        key = m.group(3) if m is not None else None
        if key is None:
            key = next(iter(self.keys_above(at + len(line) - len(line.lstrip()))), "")
        return _RUNS_IT_RE.search(key.strip("\"'")) is not None

    def is_shown(self, a: int) -> bool:
        """The block of a YAML file that begins here was not followed to the end: does it stand below keys of which no tool reads what it runs?
        (with: / files: |) What an action is given is what stands below its  with, and the names of jobs and steps say nothing"""
        if self.lang != "yaml":
            return False
        if a not in self.shown:
            keys = self.keys_above(a)
            self.shown[a] = _IS_SCRIPT_RE.match(self.text, a) is None and not any(one == "raw" or _TOOL_KEY_RE.search(one) for one in keys if one not in ("jobs", "steps")) or \
                len(keys) == 2 and keys[1] == "env" and _WORKFLOW_RE.search(self.text) is not None
        return self.shown[a]

    def is_by_another(self, sh: str) -> bool:
        """Is this how a shell reads the script that it does not name (#!/bin/bash, and dash is to read it)? What is found so is told of like all the
        rest. What is not followed to its end only so is a remark of the report"""
        by_another = sh != KINDS[0] and self.lang == "shell" and BY_BASH_RE.match(self.text) is not None
        if by_another:
            self.shown[-1] = True
        return by_another

    def gone_through(self) -> None:
        """Follow the script. What nobody can decide is taken to hold, then not to hold, and then to lead to where no run came by."""
        count = self.count
        if count[3] > 4 * RUN_STEPS or count[1] or not self.parts:  # (all runs of this file together)
            count[1] |= count[3] > 4 * RUN_STEPS
            return
        before, count[0] = count[0], 0
        gave = dict(self.given_way)                                 # (what gave way in the runs of another text is for the runs of that text)
        self.given_way.clear()
        self.trees = {part: self.trees[part] for part in self.parts if part in self.trees}         # (the lines alone were read before: `a` in a text for node is no command)
        self.trees_of.clear()
        self.for_others.clear()
        nobody: List[Tuple[Follower, Node]] = []                    # functions that nobody calls,
        listed: Dict[Tuple[int, int], List[Tuple[Follower, Node]]] = {}             # and the same by their places
        asked, differs, through = 0, set(), False                   # type: int, Set[str], bool
        try:
            runs: List[Tuple[str, Optional[bool], Optional[World]]] = [(KINDS[0], one, None) for one in (True, False, None, None, None, None)]
            runs += [(sh, one, None) for sh in KINDS[1:] for one in (True, False, None)]
            runs += [(sh, one, world) for world in WORLDS for sh in KINDS for one in (True, False)]    # (and at the end those on the other machines)
            asks: Dict[Tuple[str, Optional[bool]], Set[str]] = {}   # on which of them something would go another way: what each of the usual runs asked
            for sh, guess, world in runs:
                if guess is False and not asked or sh != KINDS[0] and sh not in differs or \
                        world is not None and (world.bare or world.several or world.nothing or world.once) and not guess:
                    continue
                if world is not None and world.name not in asks.get((sh, guess), asks.get((sh, True), {world.name})):
                    asked = asked if guess is False else int((sh, False) in asks)                  # (there it would go as it went before)
                    continue
                worlds: Set[str] = set()
                if guess is None:
                    self.looks_again()
                    if through or not self.left_over():             # (the others were everywhere)
                        continue
                begun, own = count[0], 3 if world is None else 4 + WORLDS.index(world)              # (what the runs before it left. Those at the end have
                count[2] = (4 * RUN_STEPS - count[3] if world is None else begun + 4 * RUN_STEPS - count[own]) + len(self.text)     # steps of their own)
                asked, news = 0, False                              # type: int, bool
                if world is None and guess is not None:
                    asks[sh, guess] = worlds
                files = Files(not (world or State.world).finds, worlds)
                try:
                    for a, b, last in self.in_rounds(files):
                        st = self.st = State(guess, False)
                        st.sh, st.differs, st.worlds, st.world = sh, differs, worlds, world or st.world
                        self.as_begun(st)
                        st.files = files
                        if files.gone and self.lang == "yaml":      # (another step, and perhaps on another machine)
                            files.again()
                        self.in_its_folder(st, a)
                        st.args = [] if guess else None             # (where nothing comes from outside, there are no arguments)
                        st.begun_args = st.held_args
                        left, count[1] = count[1], 0
                        self.goes(a, b)
                        count[1] = left if count[1] and (self.is_shown(a) or self.is_by_another(sh)) else left | count[1]
                        if last:
                            left, count[1] = count[1], 0
                            for place, one in self.bodies.items():
                                if one[1][3] not in one[0].reached and one not in listed.setdefault(place, []):
                                    listed[place].append(one)
                                    nobody.append(one)
                            for home, body in nobody:
                                if guess is not None or any(map(home.fresh, home.lists_in([body]))):
                                    self.by_itself(home, body)
                            if guess is None:                       # (and what has places left, to which this run found no way)
                                for home, body in list(self.bodies.values()):
                                    if any(map(home.has_gaps, home.lists_in([body]))):
                                        self.by_itself(home, body)
                                for inner in list(self.inners.values()):
                                    for tree in list(inner.trees.values()):
                                        if inner.has_gaps(tree):
                                            self.by_itself(inner, None, tree)
                            count[1] = left if count[1] and self.is_by_another(sh) else left | count[1]
                        asked += st.asked + st.assumed
                        news = news or st.news
                except (Enough, RecursionError):
                    if world is None:
                        raise
                    count[1] |= 1                                   # (one of the runs at the end was not through: the file is named)
                    count[own], count[0] = count[own] + count[0] - begun, begun
                    break
                if world is not None:
                    count[own], count[0] = count[own] + count[0] - begun, begun
                through = guess is None and not news                # (one more would find no more)
            self.looks_again(True)
            unread = self.left_over() and all(self.is_for_a_shell(a) for a, _ in self.parts)       # (somewhere no run came by at all: the file is named)
            self.held_runs(nobody)
            count[1] |= unread
        except (Enough, RecursionError):
            count[1] |= 1
        finally:
            self.st = None
            self.given_way.clear()
            self.given_way.update(gave)
            count[3] += count[0]
            count[0], count[2] = before, _MOST_STEPS

    def held_runs(self, nobody: List[Tuple[Follower, Node]]) -> None:
        """The runs in which a value stays that gave way. A run is one way through the script: where a branch that only a guess leads into sets a name
        anew, what the name was before reaches nothing behind it in that run, and nobody says that the branch is taken. So for each such value that can
        matter to a rule one more run is made: one for the first of every name, one for the second, and so on. It goes into every branch, as the first
        run does that looks for where nobody was, and no branch taken by a guess takes that value away."""
        count = self.count
        for n in range(max(map(len, self.given_way.values()), default=0)):
            held = {name: some[n] for name, some in self.given_way.items() if len(some) > n}
            count[2] = min(count[0] + RUN_STEPS, 4 * RUN_STEPS - count[3] + len(self.text))
            files = Files()
            try:
                for a, b in self.parts:
                    st = self.st = State(None, False)
                    st.held_fast = held
                    self.as_begun(st)
                    st.files = files
                    self.in_its_folder(st, a)
                    left, count[1] = count[1], 0
                    try:
                        self.goes(a, b)
                    finally:
                        count[1] = left if count[1] and self.is_shown(a) else left | count[1]
                for home, body in nobody:
                    self.by_itself(home, body)
            except (Enough, RecursionError):
                if any(_rank(one) == 3 for one in held.values()):   # (one that tells of something was not followed to the end: the file is named.
                    raise                                           # A run for pieces alone ends where its steps do, and nothing is said)

    def gave_way(self, name: str, old: str, new: str) -> None:
        """A run comes to a=new in a branch that only a guess led into, and a was old: one that can matter to a rule is noted (held_runs). Also where
        the new one is the old one and more words, a="$a b": the words can part what stands side by side where the name is used (the two halves of a
        key; a command and its option, with a pipe between them)"""
        rank = _rank(old)                                           # (what nobody knows has none)
        held = self.given_way.get(name, [])
        if not rank or old in held:                                 # (nothing in it that a rule asks for, and no piece of that)
            return
        if len(held) < _MOST_WAYS:
            self.given_way.setdefault(name, held).append(old)
        elif rank == 3:                                             # (one that tells of something takes the place of one that does not; where all of them do,
            lesser = [i for i, one in enumerate(held) if _rank(one) < 3]                           # the file is named where the name is asked for. A piece
            if lesser:                                              # among more values than runs are made for is left out without a word)
                held[lesser[-1]] = old
            else:
                self.left[name] = self.left.get(name, 0) | 2

    def by_itself(self, home: Follower, body: Optional[Node], tree: Optional[List[Item]] = None) -> None:
        """Run a function that no run of the script comes to, or the commands of a text of its own"""
        st = self.at
        if st.files.gone:                                           # (when somebody calls it, nobody knows: what the script took away can still be there)
            st.files.again()
        st.loose = st.loops = st.calls = st.strict = st.alone = st.main = st.tested = 0
        st.edges, st.owes, st.undone, st.before_it, st.fed, st.overs = "", None, {}, None, True, ()
        st.out = st.err = st.jobs = None
        try:
            if body is not None:
                self.asks("", None, Input(None), (home, body))
            if tree is None:
                return
            was, home.st = home.st, st
            self.goes_into(self.known_as(tree), home, lambda: [tree])          # type: ignore[list-item]
            try:
                self.apart(lambda: home.follow(tree, Input(None), True, True))                      # type: ignore[arg-type]
            finally:
                self.comes_out()
                home.st = was
        except (Leave, Fails):
            pass

    def is_given(self, name: str) -> bool:
        return self.lang not in ("shell", "make") and (name in self.from_file or name in self.refer) or name in self.base

    def in_its_folder(self, st: State, a: int) -> None:
        """The script that begins at a begins in a folder that the file names (working-directory: w, WORKDIR w): there is one, and the shell is in it"""
        if self.step_folders is None:
            self.step_folders = self.docker_folders() if self.lang == "docker" else self.yaml_folders() if self.lang == "yaml" else []
        inside, far = "", None                                      # type: str, Optional[str]
        for begin, end, only, folder in self.step_folders:          # (the outer one before the inner one)
            if begin <= a < end:
                inside, far = (inside, folder) if only else (posixpath.join(inside, folder), far)
        self.count[0] += len(self.step_folders) >> 3
        folder = inside or far or ""
        if folder not in ("", "."):
            st.cwd = st.cwd_before = self.path(folder)
            if not any(mark in st.cwd for mark in (HOLE, HIDDEN, BROUGHT)):
                st.files.makes(st.cwd)

    def as_folder(self, said: str) -> str:
        """What a file says of a folder, as the name of one"""
        said = said.strip()
        if said[:1] in "\"'" and len(said) > 1 and said[-1] == said[0]:
            said = said[1:-1]
        elif self.lang == "yaml":
            said = re.sub(r"[ \t]+#.*", "", said)
            if said[:1] in ("|", ">", "*", "&", "!", "\"", "'"):
                return HOLE
        rows: List[Values] = []
        if self.lang == "yaml":
            rows = [self.filled(_WORKSPACE_RE.sub("", said) or ".")]
        else:                                                       # ($A is what an ENV or an ARG of the file gives A)
            at = 0
            for m in _NAME_IN_FOLDER_RE.finditer(said):
                rows += [[said[at:m.start()]], self.held_anywhere(m.group(1) or m.group(2)) or [HOLE]]
                at = m.end()
            rows.append([said[at:]])
        some = every(rows, MOST_GIVEN) if len(rows) < 40 else [HOLE]
        said = some[0] if len(some) == 1 else HOLE
        if any(mark in said for mark in (HOLE, HIDDEN, BROUGHT)) or "$" in said or "\\" in said:
            return HOLE
        return jh_filters.HOMELY + said[1:] if said[:1] == "~" and said[1:2] in ("", "/") else said

    def docker_folders(self) -> List[Tuple[int, int, bool, str]]:
        """WORKDIR w: from there to the next one, or to the next FROM. A stage that begins with another one begins in the folder where that ends"""
        out: List[Tuple[int, int, bool, str]] = []
        if _WORKDIR_RE.search(self.text) is None:
            return out
        folder, begin, stage, ends = "", 0, "", {}                  # type: str, int, str, Dict[str, str]
        for m in self.line_re.finditer(self.text):
            line = _DOCKER_JOIN_RE.sub(" ", m.group())
            goes, new = _WORKDIR_RE.match(line), _STAGE_RE.match(line)
            if goes is None and new is None:
                continue
            if folder:
                out.append((begin, m.start(), False, folder))
            if goes is not None:
                said = self.as_folder(goes.group(1))
                folder = HOLE if HOLE in said or folder == HOLE and said[:1] != "/" else posixpath.join(folder, said)
            elif new is not None:
                ends[stage] = folder
                folder, stage = ends.get(new.group(1).lower(), ""), (new.group(2) or "").lower()
            begin = m.end()
        return [*out, (begin, len(self.text), False, folder)] if folder else out

    def yaml_folders(self) -> List[Tuple[int, int, bool, str]]:
        """working-directory: w, for the entries next to it and all that stand below them; below  defaults: run:  for each step that says nothing else"""
        out: List[Tuple[int, int, bool, str]] = []
        if _FOLDER_KEY_RE.search(self.text) is None:
            return out
        open_: List[List[Any]] = []                                 # the groups of entries that go on here: how far they are set in, where they begin,
        at, behind = 0, -1                                          # their folder, the one of defaults: run:, the key above them, the last key in them
        for line in [*self.text.split("\n"), "."]:
            begin, at = at, at + len(line) + 1
            self.count[0] += 1
            m = _KEY_OF_YAML_RE.match(line)
            indent = len(line) - len(line.lstrip(" \t"))
            if not line.strip() or line.lstrip()[0] == "#" or 0 <= behind < indent:
                continue
            behind = -1
            while open_ and (open_[-1][0] > indent or open_[-1][0] == indent and at > len(self.text) + 1):
                deep, start, own, far, _, _ = open_.pop()
                out += [(start, begin, only, one) for one, only in ((own, False), (far, True)) if one is not None]
            if _BLOCK_RE.match(line):                               # (what stands in a block are no keys. It is set in further than its own key is)
                behind = m.end(2) if m is not None and m.group(3) is not None else indent
            if m is None or m.group(3) is None:
                continue
            column, key = m.end(2), m.group(3).strip("\"'")
            if not open_ or open_[-1][0] < column:
                open_.append([column, begin, None, None, open_[-1][5] if open_ else None, None])
            open_[-1][5] = key
            says = _FOLDER_KEY_RE.match(line)
            if says is not None:
                above = [one[4] for one in open_[-2:]]
                if above == ["defaults", "run"] and len(open_) > 2:
                    open_[-3][3] = self.as_folder(says.group(1))
                else:
                    open_[-1][2] = self.as_folder(says.group(1))
        return sorted(out, key=lambda one: (one[0], -one[1]))

    def as_begun(self, st: State) -> None:
        """What a shell has as it begins here: how it is set, and what it is called"""
        st.by_name, st.posix = self.by_name, self.by_sh
        st.kind = st.sh if self.by_name else "bash"
        if st.kind == "bash":
            st.fixed.update(FIXED)
        if self.a_file:                                             # (a script of its own: bash reads the file)
            st.zero = HOLE + "/" + self.script if self.script else None                           # (the path in front of it: nobody knows)
            if self.script:
                st.rows["BASH_SOURCE"] = {"0": [HOLE + "/" + self.script], HOLE: [HOLE]}
            return
        st.opts = {"$-": None, "pipefail": None}                    # (who starts the shell there, and how: nobody says)
        st.zero = "/bin/sh" if self.lang in ("docker", "make") else HOLE + "sh"
        st.below = None

    def goes(self, a: int, b: int) -> None:
        """A script of the file, as this run reads it"""
        ended = None
        try:
            self.follow(self.parsed(a, b), Input(None), True, True, self.taken_there(a, b, True))
        except (Leave, Fails) as e:
            ended = e if isinstance(e, Leave) else None
        self.at_end(ended)
        self.to_next_steps()

    def is_cut_short(self) -> bool:
        """Was a loop cut off that ends by itself, and were there steps left?"""
        return self.long_loops[1] and self.count[0] <= _MOST_STEPS and self.count[3] < 4 * RUN_STEPS

    def looks_again(self, back: bool = False) -> None:
        """A command in which a word can be a text that no run took counts as one where nobody was. `back`: no more, that was the last run"""
        for one in [self, *self.inners.values()]:
            for at in sorted({at for (at, _), taken in one.choices.items() if not taken}):
                begin, lists = one.chosen_in.get(at, (-1, []))
                if begin < 0 or (begin in one.reached) == back:
                    continue
                (one.reached.add if back else one.reached.discard)(begin)
                for key in lists:
                    one.been[key] = one.been.get(key, 0) + (1 if back else -1)
                    one.gaps.pop(key, None)
                self.places[0] += 1
            self.count[0] += len(one.choices) >> 3

    def matters(self, said: str) -> bool:
        return _rank(unmarked(said)) > 0

    def left_over(self) -> bool:
        """Is there a command where no run came by?"""
        self.count[0] += len(self.trees) + len(self.bodies)
        return any(one.has_gaps(tree) for one in [self, *self.inners.values()] if not one.perhaps_run for part, tree in list(one.trees.items())
                   if part not in one.for_others) or \
            any(body[3] not in home.reached or any(map(home.has_gaps, home.lists_in([body]))) for home, body in list(self.bodies.values()) if not home.perhaps_run)

    def pieces(self) -> List[Span]:
        """Where the scripts are: the blocks and entries of a workflow, what stands behind RUN, each line of a recipe"""
        text, lang, out = self.text, self.lang, []                  # type: str, str, List[Span]
        if lang == "shell":
            return [(0, len(text))]
        words: List[Span] = []                                      # (the lines in which no more than words stand: sh f)
        if lang == "yaml":
            at, begin, indent, margin, blocks = 0, -1, 0, -1, []    # type: int, int, int, int, List[Tuple[int, int, int]]
            for line in text.split("\n"):
                if begin >= 0 and line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
                    out.append((begin, at))
                    blocks.append((begin, at, margin))
                    begin = -1
                if begin >= 0 and margin < 0 and line.strip():      # (the first line that holds something says how far they are set in)
                    margin = len(line) - len(line.lstrip(" "))
                if begin < 0 and line.strip():
                    m = _BLOCK_RE.match(line)
                    if m:                                           # (- run: |  holds what stands further in than  run)
                        begin, indent = at + len(line) + 1, len(m.group(1)) + (len(m.group(2)) if m.group(3) else 0)
                        margin = indent + int(m.group(4)) if m.group(4) else -1                    # (or the number behind the sign does)
                    else:
                        first = _ENTRY_RE.match(line).end()         # type: ignore[union-attr]
                        if _FLOW_RE.search(line, first) or _PUTS_IN_RE.search(line, first) and self.is_run(line, at):
                            out.append((at + first, at + len(line)))
                        elif line[first:first + 1] not in ("", "#", "{", "["):
                            words.append((at + first, at + len(line)))
                at += len(line) + 1
            if 0 <= begin < len(text):
                out.append((begin, len(text)))
                blocks.append((begin, len(text), margin))
            self.blocks = blocks
            return self.with_words(out, words)
        behind = 0
        for m in self.line_re.finditer(text):
            a, b = m.span()
            if a < behind:
                continue
            if lang == "make":
                of_rule = _ON_ITS_LINE_RE.match(text, a, b) if text[a] not in self.prefixes else None
                if of_rule or text[a] in self.prefixes:
                    to = out if _FLOW_RE.search(text, a, b) or _PUTS_IN_RE.search(text, a, b) else words
                    a = of_rule.end() if of_rule else a + 1
                    while a < b and text[a] in "\t @+-":
                        a += 1
                    if to is out or a < b and text[a] != "#":
                        to.append((a, b))
                continue
            does = _DOCKER_RUN_RE.match(text, a, b)
            if does and self.is_list(does.end(), b):                # RUN ["sh", "-c", "..."]: no shell reads that
                continue
            here = [one for one in self.of_builder() if one[0] > b][:1] if does and text.find("<<", a, b) >= 0 else []
            if here and here[0][0] == b + 1:                        # RUN <<END, and perhaps more than one
                texts = [one for one in self.of_builder() if one[0] >= here[0][0]]
                more = next((n for n in range(1, len(texts)) if texts[n][0] != texts[n - 1][2] + 1), len(texts))
                behind = texts[more - 1][2]
                alone = more == 1 and _ONE_WORD_RE.fullmatch(text, does.end(), b) is not None
                out.append(texts[0][:2] if alone else (does.end(), behind))
            elif does:                                              # (the builder takes the carriage return off the line of an instruction)
                out.append((does.end(), b - (b - 1 >= does.end() and text[b - 1] == "\r")))
        return self.with_words(out, words) if words else out

    def with_words(self, out: List[Span], words: List[Span]) -> List[Span]:
        """The scripts of the file, and with them the lines in which no more than words stand, where a script can write a file: sh f runs it"""
        text = self.text
        if not words or not any(_CAN_WRITE_RE.search(text, a, b) for a, b in out):
            return out
        if self.lang == "yaml":
            words = [(a, b) for a, b in words for at in (text.rfind("\n", 0, a) + 1,) if self.is_run(text[at:b], at)]
        return sorted(out + words)

    def in_rounds(self, files: Files) -> Iterator[Tuple[int, int, bool]]:
        """The scripts of the file, one behind the other, and whether it is the last one. Those of a makefile as make comes to them: what a target asks for
        first. And where they write files, once more with the last target first: nobody says which of them somebody calls before another one"""
        rows = self.in_makes_order(self.parts, False) if self.lang == "make" else self.parts
        yield from ((a, b, (a, b) == rows[-1]) for a, b in rows)
        if self.lang == "make" and (files or files.more or files.tails):
            rows = self.in_makes_order(self.parts, True)
            yield from ((a, b, (a, b) == rows[-1]) for a, b in rows)

    def rules_of_make(self) -> List[Tuple[int, List[str], List[str]]]:
        """a b: c d, in the order of the file: where the rule begins, its targets, and what they ask for"""
        out: List[Tuple[int, List[str], List[str]]] = []
        for m in self.line_re.finditer(self.text):
            line = m.group()
            if not line.strip() or line[0] in self.prefixes or line[0] in "# " or ":" not in line:
                continue
            some = self.make.fill(_JOIN_RE.sub(" ", line), {}) if self.make is not None and "$" in line else [_JOIN_RE.sub(" ", line)]
            rule = _RULE_OF_MAKE_RE.match(unmarked(some[0])) if some else None
            self.count[0] += 1 + (len(line) >> 5)
            if rule is not None:
                names = (rule.group(1)[:-1] or "&" if rule.group(1)[-1] == "&" else rule.group(1)).split()                       # (a b &: c)
                asks = [] if names[0][:1] == "." and "/" not in names[0] else rule.group(2).replace("|", " ").split()
                out.append((m.start(), names, asks))
        return out

    def in_makes_order(self, parts: Sequence[Span], turned: bool) -> List[Span]:
        """The lines of recipes as make comes to them: what a target asks for, then its own ones, and at  $(MAKE) a  those of a. `turned`: the last target
        is the first that somebody calls"""
        if self.rules is None:
            self.rules = self.rules_of_make()
        rules, begins = self.rules, [one[0] for one in self.rules]
        of: Dict[str, List[int]] = {}
        for i, (_, names, _) in enumerate(rules):
            for one in names:
                of.setdefault(one, []).append(i)
        steps: List[List[Union[str, Span]]] = [[]]                  # what stands above the first rule, and what each of them does:
        for i, (_, names, asks) in enumerate(rules):                # (make has all that the rules of a target ask for done before it begins with one)
            beside = [k for one in names for k in of[one] if k != i] if self.count[0] <= _MOST_STEPS else []
            self.count[0] += len(beside)
            steps.append([*asks, *(one for k in beside[:_MOST_WORDS] for one in rules[k][2])])
        for a, b in parts:
            here = steps[bisect_right(begins, a)]
            for m in _CALLS_MAKE_RE.finditer(self.text, a, b):
                here += [one for one in m.group(1).split() if one in of]
            here.append((a, b))
        out: List[Span] = []
        seen: Set[int] = set()
        for first in [0, *(range(len(rules), 0, -1) if turned else range(1, len(steps)))]:
            stack = [iter(steps[first])] if first not in seen else []
            seen.add(first)
            while stack:
                step = next(stack[-1], None)
                self.count[0] += 1
                if step is None:
                    stack.pop()
                elif isinstance(step, tuple):
                    out.append(step)
                else:
                    news = [i + 1 for i in of.get(step, ()) if i + 1 not in seen]
                    seen.update(news)
                    stack += [iter(steps[i]) for i in reversed(news)]
        return out

    def reads_there(self, a: int, b: int) -> bool:
        """password=$DIR/name, $env:NAME, environ["NAME"]: does this only say where the value of a name comes from?"""
        return any(m.group(1) is None or self.held_anywhere(m.group(1)) is None for m in _READ_THERE_RE.finditer(self.text, a, b)) or \
            self.text[max(0, a - 1):a].isspace() and _OF_A_TABLE_RE.search(self.text, a, b) is not None        # (a program that the script writes)

    def offer(self, a: int, b: int, value: str) -> None:
        """Whatever command this is a word of: when it comes to a text that looks like a key, or like a command that a rule asks for, that is written
        there in the end. (ssh a "$b", su -c "$b": whoever runs it)"""
        if len(value) < 6 or self.quiet:
            return
        m = sets_word(value)
        if m is not None and self.text.startswith(value[:m.at], a):  # a="$b": what stands behind the sign
            a, value = a + m.at, m.said
        held = self.offered.get((a, b), ())
        if value in held:
            return
        self.count[0] += len(value) >> 6
        said = _shown(value)
        of_a_secret = self.names_a_secret.get(a)
        if of_a_secret is None:
            of_a_secret = self.names_a_secret[a] = _OF_A_SECRET_RE.search(self.text, max(0, a - 80), a) is not None and _OTHERWISE_RE.search(self.text, a, b) is None and not self.reads_there(a, b)
        if of_a_secret and not any(mark in value for mark in (HOLE, HIDDEN, BROUGHT)):             # password = "$a$b" in the lines of a file that is written
            self.secrets.setdefault((a, b), said)
        if not (looks(said)[1] or _LIKE_COMMANDS_RE.search(said) is not None and SIGNS_RE.search(said) is not None and " " in said or
                _SETS_A_SECRET_RE.search(said) is not None and said != self.text[a:b].strip("\"'")):    # (or a text that sets a secret's name, put together)
            return
        if len(held) >= 400:
            self.count[1] |= 1                                      # (more than are looked at: the file is named)
        else:
            self.offered.setdefault((a, b), []).append(value)

    def as_script(self, said: str, runs: bool, for_a_shell: bool = False) -> str:
        """A text in a word, read as a shell would read it: ssh a 'b=c; $b'. `runs`: is this a program that has a shell run it? Then the file is named
        where not all of it is followed. (Of others nobody says that the text is a script at all.) `for_a_shell`: and one that a shell is given for
        certain, by its input"""
        if said not in self.read_as:
            self.read_as[said] = "", 0, frozenset()                 # (it can have itself in it)
            if self.count[0] <= _MOST_STEPS and self.deep < _DEEP:
                named, self.count[1] = self.count[1], 0
                inner = _Shell(run_on(said), "shell", self)
                self.read_as[said] = inner.plainly(True), 0 if inner.lines_left else self.count[1], frozenset(inner.own_words)
                self.count[1] = named
        held, left, words = self.read_as[said]
        if runs:                                                    # (whoever read it first: an echo of the same text does not run it)
            self.count[1] |= left
        if runs or for_a_shell:
            self.for_certain(sorted(words))
        return held

    def has_room(self, said: str) -> bool:
        """Is there room to write this out too? One long text can stand for each of a thousand words. (Where there is none the file is named)"""
        if len(said) > self.room:
            self.count[1] |= 1
            return False
        self.room -= len(said)
        return True

    def in_words_of_commands(self) -> None:
        """What was offered is written where it stands, unless that word shows it already. (That the file has it at another place says nothing: a rule
        may leave it out there, an echo, and here it is run)"""
        text, self.start = self.text, 0
        lines_behind, shells = {row for here in self.documents for row in here.rows}, _HasAShell(text)
        for (a, b), some in sorted(self.offered.items(), key=lambda held: (held[0][1] - held[0][0], held[0])):         # (those in the $( ... ) of others first)
            around = next((e for e in self.edits if e[0] <= a and b <= e[1]), None)                 # (the text that it is a word of)
            runs, quotes = self.runs_and_quotes(a, b) if around is None and (a, b) not in lines_behind and (a, b) not in self.for_a_shell else ([], [])
            now = around[2] if around is not None else self.without(a, b, runs)                     # (A=--yolo; codex $A: of the first no rule tells)
            for value in some:
                said = _shown(value)
                if around is not None and said.strip() in around[2] and (a, b) not in self.for_a_shell and SIGNS_RE.search(said) is None and \
                        not any(x <= a and b <= y for x, y in self.runs_and_quotes(*around[:2])[0]):
                    continue                                        # (echo "$a$b" was written out as a whole: the rule sees the echo)
                lines = [said]
                if (a, b) in self.for_a_shell:
                    lines.append(self.as_script(said, True))
                elif _LIKE_COMMANDS_RE.search(said) is not None and SIGNS_RE.search(said) is not None and " " in said:
                    line = text.rfind("\n", 0, a) + 1
                    lines.append(self.as_script(said, shells.has(a), _is_behind_c(text, line, a)))
                elif _SETS_A_SECRET_RE.search(said) is not None:   # (a text that sets a secret's name: where a shell is given it for certain)
                    line = text.rfind("\n", 0, a) + 1
                    runs_it, behind_c = shells.has(a), _is_behind_c(text, line, a)
                    if runs_it or behind_c:
                        lines.append(self.as_script(said, runs_it, behind_c))
                self.count[0] += (len(said) >> 6) + 1
                keys = [one for one in keys_in(said) if one not in now] if looks(said)[1] else []
                told = [line.strip() for one in lines for line in _lines(one) if (piece := command_in(line)) and not stands_in(piece, now)]
                more = [line.strip() for one in lines[1:] for line in _lines(one) if self.is_put_together(line, now + said) or     # (what the script puts
                        self.holds_new(line)]                                                                                   # together)
                if not keys and not told and not more or self.count[0] > _MOST_STEPS:
                    continue
                told = list({tuple(piece for _, _, piece in commands_in(line)): line for line in told}.values())            # (one that says the same is no news)
                told += [one for one in keys if not any(one in line for line in told)] if told else [_as_word(said)] if keys else []
                told += [line for line in dict.fromkeys(more) if line not in told]
                if around is not None:
                    a, b, new = around[0], around[1], " ; ".join(dict.fromkeys([*([] if any(around[2].strip() in line for line in told) else [around[2]]), *told]))
                elif (keys or more) and not any(command_in(line) for line in told) or (a, b) in lines_behind or (a, b) in self.for_a_shell:
                    new = " ; ".join([*(one for one in self.told_in(a, b, []) if not any(one.strip() in line for line in told)), *told])
                else:
                    a, b, new = self.as_it_stands(a, b, told, runs, quotes)
                if self.has_room(new):
                    self.edits = [e for e in self.edits if e[0] >= b or e[1] <= a and e[0] < a] + [(a, b, new)]
                break
        for (a, b), value in sorted(self.secrets.items()):
            if value and text[a:b].strip("\"'") != value and not any(e[0] < b and a < e[1] for e in self.edits):
                self.edits.append((a, b, _as_word(value)))
                self.own_words.add(_as_word(value))
            elif value and self.deep and text[a:b].strip("\"'") == value:                             # (in a text that a shell is handed: for whoever
                m = _OF_A_SECRET_RE.search(text, max(0, a - 80), a)                                  # put that text together)
                if m is not None and self.is_new_to_the_file(text[m.start():b]):
                    if len(self.plain_words) < 400:
                        self.plain_words.add(text[m.start():b])
                    else:
                        self.count[1] |= text[m.start():b] not in self.plain_words

    def for_certain(self, words: Iterable[str]) -> None:
        """What a secret's name was given, put together, in a text that a shell runs for certain: a text around it knows the line by that. (Four
        hundred of them; then the file is named)"""
        for word in words:
            if len(self.secret_words) < 400:
                self.secret_words.add(word)
            else:
                self.count[1] |= word not in self.secret_words

    def is_put_together(self, line: str, shown: str) -> bool:
        """Does a line of a text that was read as a script hold a key that `shown` does not show, or what a secret's name was given in a text that a
        shell runs for certain?"""
        return any(one not in shown for one in keys_in(line)) or any(word in line and word not in shown for word in self.secret_words)

    def only_here(self) -> str:
        """A text that no word of the file comes to, whatever is put together there: for a name that a program makes up as it runs (mktemp). It is
        worked out of the whole text of the file - so a file that has it in it would have to be made for a text that is only known once the file
        is made - and in more steps than a script is followed for, so that no script works it out here either"""
        if not self.not_in_the_file:
            self.not_in_the_file.append(hashlib.pbkdf2_hmac("sha256", self.file_as_it_is[0].encode("utf-8", "surrogatepass"), b"a name made up", 20000).hex()[:32])
        return self.not_in_the_file[0]

    def is_new_to_the_file(self, said: str) -> bool:
        """Is this - a secret's name with what it is given, in a text for a shell - nowhere in the file as it is written? Then that text was put
        together. (a=\\"b\\" in the file: it stands there, and the rule for the plain form says of it what it says)"""
        if said in self.file_as_it_is[0]:
            return False
        if not self.file_as_it_is[1]:
            self.file_as_it_is[1] = self.file_as_it_is[0].replace('\\"', '"').replace("\\'", "'") or " "
        self.count[0] += 1 + (len(self.file_as_it_is[0]) >> 8)
        return said not in self.file_as_it_is[1]

    def holds_new(self, line: str) -> bool:
        """Does a line hold a secret's name with what it is given plainly, of a text that was put together? Whoever runs it is given the line"""
        return any(word in line for word in self.plain_words)

    def told_in(self, a: int, b: int, runs: Sequence[Span]) -> List[str]:
        """What a rule tells of in the edits of a part of the text, but for those in `runs`"""
        return [said for begin, end, said in self.edits if a <= begin and end <= b and (command_in(said) or keys_in(said))
                and not any(x <= begin and end <= y for x, y in runs)]

    def without(self, a: int, b: int, runs: Sequence[Span]) -> str:
        """A word as it is written out by now, without the commands in its $( ... )"""
        out, at = [], a
        for x, y in runs:
            out.append(self.with_edits(at, x))
            at = y
        return "$()".join([*out, self.with_edits(at, b)])

    def runs_and_quotes(self, a: int, b: int) -> Tuple[List[Span], List[Span]]:
        """The $( ... ), `...` and <( ... ) of a word, and what it has in quotes"""
        text, runs, quotes = self.text, [], []                      # type: str, List[Span], List[Span]
        i, mark, begin = a, "", a
        while i < b:
            m = _TO_A_SIGN_RE.match(text, i, b)
            i = m.end() if m else i
            c, x = text[i:i + 1] if i < b else "", text[i + 1:i + 2]
            if c == "\\" and mark != "'":
                i += 2
            elif c == "$" and x == "$" or c == "$" and x == "{" and mark in ("'", "$'"):
                i += 2 - (self.twice and mark != "'")
            elif c == "$" and x == "{":
                i = max(self.closing(i + 1, b, "{", "}", mark == '"'), i) + 1
            elif c and (c == "`" or c in "$<>" and x == "(" and (c == "$" or not mark)) and mark not in ("'", "$'"):
                end = _BACK_RE.match(text, i + 1, b).end() if c == "`" else self.closing(i + 1, b, "(", ")")        # type: ignore[union-attr]
                runs.append((i, min(max(end, i) + 1, b)))
                i = runs[-1][1]
            elif mark:
                if c == mark[-1]:
                    quotes.append((begin, i))
                    mark = ""
                i += 1
            else:
                if c == "$" and x == "'":
                    mark, i = "'" if self.reads_as("dash") else "$'", i + 1
                elif c and c in "\"'":
                    mark = c
                i += 1
                begin = i
            self.count[0] += 1
        return runs, quotes + [(begin, b)] * bool(mark)

    def as_it_stands(self, a: int, b: int, told: Sequence[str], runs: Sequence[Span], quotes: Sequence[Span]) -> Edit:
        """The part of a word in the place of which `told` is written, and that text, for a rule to see it as it would see the plain one: in the line and in
        the quotes where it was made (an echo of it stays an echo), and beside the $( ... ) of the word, which are commands of their own"""
        text, at = self.text, -1
        for word in sorted({word for line in told for word in line.split()}, key=lambda one: (-len(one), one))[:12]:
            at = text.find(word, a, b)
            while at >= 0 and any(x <= at < y for x, y in runs):
                at = text.find(word, at + 1, b)
            if at >= 0:
                break
        if at < 0:                                                  # (nothing of it stands there: in the place of the first $a)
            at = next((i for i in range(a, min(b, a + LONGEST)) if text[i] == "$" and not any(x <= i < y for x, y in runs)), runs[0][0] if runs else a)
        x, y = next(((x, y) for x, y in quotes if x <= at <= y), (-1, -1))
        if x < 0:
            some = [now for i, j in runs if (now := self.with_edits(i, j)) != text[i:j]]
            return a, b, " ".join([*some, _as_word(" ; ".join([*(one for one in self.told_in(a, b, runs) if not any(one.strip() in line for line in told)), *told]))])
        mark, begin, end = text[x - 1], text.rfind("\n", a, at), text.find("\n", at, y)
        while begin > 0 and text[begin - 1] == "\\":                # (a line that goes on is one with the next)
            begin = text.rfind("\n", a, begin)
        while end > 0 and text[end - 1] == "\\":
            end = text.find("\n", end + 1, y)
        x, y = max(x, begin + 1), end if end >= 0 else y
        for i, j in runs:                                           # (one over several lines stays where it is)
            x, y = j if i < x < j else x, i if i < y < j else y
        inside = [(i, j) for i, j in runs if x <= i and j <= y]
        some = [one for one in self.told_in(x, y, runs) if not any(one.strip() in line for line in told)]
        return x, y, " ".join([*(self.with_edits(i, j) for i, j in inside if j <= at), " ; ".join([*some, *told]).replace(mark, ""),
                               *(self.with_edits(i, j) for i, j in inside if i >= at)])

    def scripts_behind(self) -> None:
        """The lines behind every <<END, read as a script of their own whoever is given them (ssh a sh <<END, cat > b.sh <<END): what only a run of it
        comes to is written where it stands. And what a shell of another program is given by its input (ssh a sh <b.sh) is told of there"""
        self.start = 0
        for here in self.documents:
            for said in (self.said_behind.get(here.rows[0][0]) or [here.text]) if here.rows else ():
                if not _may_hide(said) or _LIKE_COMMANDS_RE.search(said) is None and _RUNS_WORD_RE.search(said) is None:
                    continue
                self.told_behind(self.as_script(_shown(said), False), here.rows, True)
        for where, texts in self.given_on.items():
            for text in texts:
                lines, other = _each_alone(_lines(self.as_script(_shown(text), False, True)))
                told = [_left_shut(line).strip() for line in lines if command_in(line) or self.is_put_together(line, _shown(text)) or
                        self.holds_new(line)]
                if told:
                    self.handed_on.setdefault(where, []).append(" ; ".join(dict.fromkeys(told)))
                    self.misread.update(self.handed_on[where][-1:] if other else ())

    def told_behind(self, plainly: str, rows: Sequence[Span], alone: bool = False) -> None:
        """What the lines of a script tell of, read as one of its own, is written into them, unless it stands there already. `alone`: a rule is given each of them alone"""
        lines, text = plainly.split("\n"), self.text
        lines, other = _each_alone(lines) if alone else (_without_remarks(lines), set())           # type: List[str], Set[int]
        same = len(rows) <= len(lines) <= len(rows) + 1             # (else a part of it has lines of its own)
        first = next((i for i, (a, b) in enumerate(rows) if not text[a:b].isspace() and a < b), 0)
        for n, line in enumerate(lines):
            piece, keys, words = command_in(line), keys_in(line), [word for word in self.secret_words if word in line]
            if not piece and not keys and not words:
                continue
            a, b = rows[min(n, len(rows) - 1) if same else first]
            now = self.with_edits(a, b)
            self.count[0] += len(self.edits) + 1
            if (piece and (not stands_in(piece, now) or n in other) or any(one not in now for one in keys) or any(word not in now for word in words)) and self.has_room(line):
                self.edits = [e for e in self.edits if e[0] >= b or e[1] <= a] + [(a, b, self.and_told(a, b, line.strip()))]

    def texts_for_shells(self) -> None:
        """What a shell is given to run is written where that shell stands, unless it stands in that very command, or in the lines behind its <<END"""
        if not self.handed_on:
            return
        text, self.start = self.text, 0
        if len(self.handed_on) > 200:
            self.count[1] |= 1                                      # (more places than are written out: the file is named)
        for (begin, a, b), some in itertools.islice(sorted(self.handed_on.items()), 200):
            line = text.find("\n", b)
            shown = "\n".join([self.with_edits(begin, line if line >= 0 else len(text)), *(
                self.with_edits(here.rows[0][0], here.rows[-1][1]) for here in self.documents if begin <= here.at <= (line if line >= 0 else len(text)) and here.rows)])
            shown = "\n".join(one for one in shown.split("\n") if PRINTS_RE.match(one) is None and one.lstrip()[:1] != "#")            # (what an echo shows, and
            # what looks like a remark, no rule tells of)
            new = [one for one in some if one in self.misread or not (all(stands_in(piece, shown) or not stands_in(piece, part) if (piece := command_in(part)) else part in shown
                                                                          for part in one.split(" ; ")) if command_in(one) else one in shown)]         # (an echo of it is no news)
            self.count[0] += len(self.edits) + len(self.documents) + (len(shown) >> 6)
            pipe = self.join_re.sub("", text[begin:b]).replace("\n", " ")
            if not new or self.count[0] > _MOST_STEPS or _PLAINLY_RE.match(pipe) or (piece := command_in(pipe)) and \
                    pipe.find(piece) + len(piece) > pipe.rfind("|"):
                continue                                            # (a rule tells of it as it is written, up to this shell)
            a, said = self.programs.get(a, a), " ; ".join(new)
            if not self.has_room(said):
                continue
            if "\n" in text[begin:a]:                               # (a pipe over several lines: a rule tells of it where it begins)
                first = next((e for e in self.edits if e[0] <= begin < e[1]), (begin, begin + 1, text[begin]))
                if first[0] == begin:
                    self.edits = [e for e in self.edits if e != first] + [(begin, first[1], said + " ; " + first[2])]
                    continue
            self.edits = [e for e in self.edits if not a <= e[0] < b] + [(a, b, self.and_told(a, b, said))]    # (only the shell itself: what else stands in the
            # pipe stays)

    # -- what a run asks for --------------------------------------------------------------------------------------------------

    def another(self, text: str) -> "_Shell":
        inner = self.inners.get(text)
        if inner is None:
            inner = _Shell(text, "shell", self)
            if len(self.inners) < 1000:
                self.inners[text] = inner
            else:
                self.count[1] |= 1                                  # (what no run came by in it, nobody will read: the file is named)
        return inner

    def is_whole(self, text: str) -> bool:
        """Is that a command by itself, or the beginning or the end of one? (then, echo ")"""
        text = run_on(text)
        inner = self.another(text)
        inner.parsed(0, len(text))
        return not inner.lines_left

    def run_on(self, text: str) -> str:
        return run_on(text)

    def without_remarks(self, lines: List[str]) -> List[str]:
        return _without_remarks(lines)

    def part(self, text: str) -> "_Shell":
        """A reader for a part of this text that stands alone: what is behind ${a:-"""
        inner = _Shell(text, "shell", self)
        inner.st, inner.twice, inner.as_one, inner.colons, inner.homeless = self.st, self.twice, self.as_one, self.colons, self.homeless
        return inner

    def note(self, a: int, b: int, said: str) -> None:
        if self.quiet or said == self.text[a:b]:
            return
        held, said = self.exact.setdefault((a, b), []), self.as_long(said)
        if self.st is not None and self.st.unfinished and not self.count[1]:
            self.count[0] += len(said) >> 6                         # (behind a loop that was not followed to its end: where a word that is put
            self.count[1] |= cut_key_in(unparted(said))             # together has a key in it cut short, the file is named)
        self.offer(a, b, said)
        if said not in held:
            if len(held) < _MOST or len(held) < 5 * _MOST and is_telling(_shown(said)):
                held.append(said)
            elif is_telling(_shown(said)):                          # (it takes the place of a harmless one)
                harmless = [i for i, old in enumerate(held) if not is_telling(_shown(old))]
                if harmless:
                    held[harmless[-1]] = said
                else:
                    self.count[1] |= 1

    def passes(self, i: int, b: int) -> int:
        """Where a reference of the format ends that stands there, or 0"""
        put = self.reference(i, b) if self.refers else None
        return put[0] if put else 0

    def telling(self) -> str:
        """The line of this text that tells something, written plainly"""
        if not self.aliases and not self.offered and not self.secrets and not self.handed_on and _IN_TEXT_RE.search(self.text) is None and \
                _IN_TEXT_RE.search(_QUOTES_RE.sub("", self.text)) is None:
            return ""
        self.edits, self.unknown = [], []
        lines, other = _each_alone(_lines(self.plainly(False)))
        told = "\n".join(lines) if self.exact else ""
        for line in _lines(self.as_the_runs_had_it()) if told else ():                                      # (cheap: most of them have no command)
            piece = command_in(line)
            if piece and not says_already(piece, told):
                more, others = _each_alone(_lines(self.as_the_runs_had_it()))
                lines += [one for one in more if command_in(one) and not says_already(command_in(one), told)]
                other |= others
                break
        self.is_misread = bool(self.misread or other)
        self.for_certain(sorted(self.own_words))                    # (a run handed this text to a shell. And a key, or what a secret's name is given,
        said = _shown(" ; ".join(dict.fromkeys(_left_shut(line).strip() for line in lines if is_telling(line) or self.is_put_together(line, self.text) or    # that it puts
                                               self.holds_new(line))))                                                                        # together)
        if len(said) > 4 * LONGEST:
            self.count[1] |= 1
        return said[:4 * LONGEST]

    def words_of_the_runs(self) -> List[Edit]:
        """Each word as a run came by it, whichever shell that was: where its quotes end is another matter to dash than to bash"""
        out, at, text = [], 0, self.text                            # type: List[Edit], int, str
        for (a, b), values in sorted(self.exact.items(), key=lambda held: (held[0][0], -held[0][1])):
            if a >= at:
                said = _joined(_shown(next((one for one in values if unmarked(one)), "")))
                out.append((a, b, _as_word(said) if ("'" in text[a:b] or '"' in text[a:b]) and _PLAIN_WORD_RE.fullmatch(said) is None else said))
                at = b
        return out

    def as_the_runs_had_it(self) -> str:
        """The text with those words"""
        return _with(self.text, 0, len(self.text), self.words_of_the_runs())

    def lines_of_the_runs(self) -> None:
        """Where a line tells of a command with those words, and not as the sweep has written it, it is written so: dash reads on in a here-document as long as a `...` is open in it"""
        lines: Dict[int, List[Edit]] = {}
        for one in self.words_of_the_runs():
            lines.setdefault(self.text.rfind("\n", 0, one[0]) + 1, []).append(one)
        edits = sorted(self.edits, key=lambda e: (e[0], -e[1]))
        order, far = [e[0] for e in edits], list(itertools.accumulate((e[1] for e in edits), max))
        self.start = 0
        for begin, words in lines.items():
            end = self.text.find("\n", words[-1][1])
            end = len(self.text) if end < 0 else end
            said = _with(self.text, begin, end, words)
            piece = command_in(_joined(said))
            first, last = bisect_left(order, begin), bisect_left(order, end)
            if not piece or says_already(piece, _joined(_with(self.text, begin, end, edits[first:last]))) or any(stands_in(piece, one[2]) for one in words):
                continue                                            # (all of it in one word: a text. Where a shell is given that, it is told of there)
            if first and far[first - 1] > begin:                    # (a text that begins in a line before, and says all of it)
                self.count[1] |= not any(says_already(piece, e[2]) for e in edits[:first] if e[1] > begin)
                continue
            self.instead(begin, end, (begin, end, self.and_told(begin, end, said)))

    def given_to_tell(self) -> int:
        """How much the runs that came by have given this text to tell: the values offered to its words, and what it handed on to a shell itself"""
        return sum(map(len, self.offered.values())) + sum(map(len, self.handed_on.values()))

    def lines_of(self, here: str, rows: Sequence[Span], tabs: bool) -> str:
        """What the lines behind <<END come to, and where they stand. `tabs`: <<-END, those at their beginnings are none of theirs"""
        if SIGNS_RE.search(here) is None and not (self.lang == "yaml" and "{{" in here):
            return here
        a, b = rows[0][0], rows[-1][1]
        was = self.as_one, self.keeps, self.in_quotes, self.in_list, self.had_list, self.as_words, self.behind_it
        self.as_one, self.keeps, self.in_quotes, self.in_list, self.had_list, self.as_words = LINES, False, False, False, False, None
        self.behind_it = a, b, self.at.strict, tabs or was[-1][3] and was[-1][0] <= a <= was[-1][1]
        try:
            if self.raw(a, b) + "\n" == here:
                return unparted(self.flat(self.picked(self.quoted(a, b, 1, "")[1], a))) + "\n"
        finally:
            self.as_one, self.keeps, self.in_quotes, self.in_list, self.had_list, self.as_words, self.behind_it = was
        if self.lang == "yaml" and "{{" in here:                    # (they are no such lines here: a text of its own)
            here = self.filled(here)[0]
        if SIGNS_RE.search(here) is None:
            return here
        inner = self.part(here)
        inner.as_one = LINES
        said = unparted(self.flat(self.picked(inner.quoted(0, len(here), 1, "")[1])))
        self.takes(inner)
        return said

    def is_like(self, said: str, a: int, b: int) -> Optional[bool]:
        """Is it like the pattern that stands there? None: nobody can say"""
        self.unsure = self.homes = False
        spot, self.spot = self.spot, (a, b)
        try:
            tokens = self.pattern(self.text[a:b])
        finally:
            self.spot = spot
        if tokens and SIGNS_RE.search(self.text, a, b) is not None:
            self.offer(a, b, "".join(c for kind, c in tokens if kind == "c"))                      # case "$1" in "$a$b")
        if tokens == [("*", "")]:
            return True
        self.count[0] += len(said)
        if tokens is None or self.unsure or self.homes or unmarked(said) != said or len(said) * len(tokens) > 1_000_000:
            return None
        if not said.isascii() and jh_filters.HOMES_RE.search(said) is not None:                     # (which path it is, the machine knows)
            return None
        return _is_whole(tokens, said)

    def row_of(self, name: str) -> Optional[Dict[str, Values]]:
        """An array as it is at this moment"""
        if self.st is None:
            return self.arrays.get(name)
        row = self.st.rows.get(name)
        if row is None and name in TABLES_OF_BASH and self.st.kind == "bash" and name not in self.st.none:                 # (what the shell holds of itself)
            return self.st.of_its_own(name)
        return self.arrays.get(name) if row is None and self.st.falls else row

    def items_of(self, name: str, key: Optional[str], count: bool = False) -> Optional[Values]:
        """What "$@" and "${a[@]}" are, one by one; None: nobody knows. `count`: how many there are is asked for"""
        if key is None:
            if self.st is not None:
                return self.st.args
            return self.given_here() or None
        row = self.row_of(name)
        if row is None:
            held = self.held(name)
            if held is None and name == "BASH_VERSINFO":            # (there are always six)
                return [HOLE] * 6
            return None if held is None and not self.is_empty_now(name) else (held or [])[:1]
        if HOLE in row and self.st is not None and len(row) == 1 and name in TABLES_OF_BASH and self.is_empty_now(name):
            return []
        if HOLE in row and self.st is not None and (count or row[HOLE] not in ([HIDDEN], [BROUGHT])):                  # (items that nobody knows)
            return None
        self.count[0] += len(row)
        keys = [at for at in row if at != HOLE]
        if len(keys) > _MOST_WORDS and self.st is not None and count:
            return None
        if self.st is not None and len(keys) > 1 and self.is_table(name):
            said = _in_its_order(keys, row.drawers if isinstance(row, Declared) else 0)
            return [HIDDEN] * (1 + count) if said is None or HOLE in row or len(keys) > _MOST_WORDS else [row[at][0] for at in said if row[at]]
        if len(keys) > _MOST_WORDS:                                 # (the items behind the thousandth: not followed)
            self.not_followed([row[at][0] for at in (sorted(keys, key=int) if all(jh_sed.plain_digits(at) for at in keys) else keys) if row[at]][_MOST_WORDS:])
        return [row[at][0] for at in (sorted(keys, key=int) if all(jh_sed.plain_digits(at) for at in keys) else keys) if row[at]][:_MOST_WORDS] + \
            ([] if self.st is None else row[HOLE] if HOLE in row else [HIDDEN] * (len(keys) > _MOST_WORDS))                    # (more items than are followed)

    def is_empty_now(self, name: str) -> bool:
        """A list that nobody here knows (${COMP_WORDS[@]}): one run has it that there is nothing in it, and another one not"""
        if self.st is None or name not in _LISTS_OF_BASH and name not in TABLES_OF_BASH or name in _SURE:
            return False
        self.st.asked += 1
        return self.st.guess is False

    def is_keyed(self, name: str) -> bool:
        """declare -A a: are the keys of that array names? A run knows how it was declared; to the lines of the file it is one that is declared so somewhere"""
        row = None if self.st is None else self.st.rows.get(name)
        if row is not None:
            return isinstance(row, Declared) and row.drawers > 0
        if self.st is not None and name in TABLES_OF_BASH:
            return True
        return (self.st is None or self.st.falls) and name in self.tables

    def is_table(self, name: str) -> bool:
        """The same, and to the lines of the file also one that has such a key"""
        if self.st is not None and not self.st.falls:
            return self.is_keyed(name)
        return name in self.tables or any(at != HOLE and not jh_sed.plain_digits(at) for at in self.row_of(name) or ())

    def is_too_much(self) -> bool:
        if self.deep >= (_DEEP if self.st is None else _FAR):
            self.count[1] |= 1                                      # (the file is named: not all of it was read)
        return self.count[0] > _MOST_STEPS or self.deep >= (_DEEP if self.st is None else _FAR)

    def plainly(self, runs: bool = True) -> str:
        """The text with every word that comes to something else written as that."""
        self.room = 4 * LONGEST                                     # (it is a text in another one, and read again there)
        self.run(runs)
        return self.as_written()

    def as_written(self) -> str:
        out, at = [], 0
        for a, b, said in sorted(self.edits, key=lambda e: (e[0], -e[1])):
            if a >= at:
                out += [self.text[at:a], said]
                at = b
        return "".join(out) + self.text[at:]

    def inner(self, text: str, runs: bool = False) -> str:
        """A command that this one hands to a shell, written plainly"""
        text = unmarked(text)
        return text if self.is_too_much() or SIGNS_RE.search(text) is None and "|" not in text and not self.aliases else _Shell(text, "shell", self).plainly(runs)

    # -- what the format has: YAML, a makefile, a Dockerfile ------------------------------------------------------------------

    def entries(self) -> None:
        """The values that a YAML file gives a name: a: curl, a: [curl, wget], a: with one under the other, and the default of an input"""
        above: List[Tuple[int, str]] = []                           # the names that this line stands under
        for line in self.text.split("\n"):                          # (a value of any length: a pattern that took 400 signs passed over a longer line)
            m = _YAML_SETS_RE.match(line)
            assert m is not None
            indent, dash, name, value = len(m.group(1)), m.group(2), m.group(3), _YAML_REMARK_RE.sub("", line[m.end():]).strip()
            if not value and not name:
                continue
            while above and above[-1][0] >= indent + (len(dash) if dash and name else 0) and not (dash and above[-1][0] == indent and not name):
                above.pop()
            held = [name] if name else [above[-1][1]] if dash and above else []
            if name == "default" and above:
                held.append(above[-1][1])
            if name:
                above.append((indent + len(dash or ""), name))
            some = value[1:-1].split(",") if value[:1] == "[" and value[-1:] == "]" and value[:2] != "[[" else [value]
            for one in some if held else ():
                one = one.strip()
                one = one[1:-1] if len(one) > 1 and one[0] in "'\"" and one[-1] == one[0] else one
                for name in held if one else ():
                    self.file_says(name, one)
        for name in list(self.refer):                               # A: ${{ 'cu' }}rl, A: ${{ env.B }}: what a script of the file sees of it
            if "$" + name in self.text or "${" + name in self.text:
                before = LEFT_OUT[0]
                for said in self.given(name):
                    self.keep(name, said, True)
                LEFT_OUT[0] = before                                # (more than is followed: that is kept with the name, for where it is asked for)

    def known(self, name: str) -> Optional[Values]:
        LEFT_OUT[0] += name in self.left_by_file or (self.left.get(name, 0) & 6) > 0
        if self.asked:
            self.depends.add(name)                                  # (what a value that refers to it comes to changes when a script sets it)
        given = dict.fromkeys((*self.given(name), *self.values.get(name, ())))
        return [one for one in given if not _is_reference(one)] or None

    def given(self, name: str) -> Values:
        """What the file gives a name, a value that refers to another one filled in: A: ${{ env.B }}, however many of them stand one in the other. (The
        same name three times at most: the workflow, the job and the step can each give it, and each sees the one above.) Of more than are followed,
        those come first in which something stands that a rule asks for, or a piece of it"""
        some, refer = self.from_file.get(name, ()), self.refer.get(name)
        if not refer:
            return list(some)
        if name in self.settled:
            return self.settled[name]
        out: Dict[str, None] = dict.fromkeys(some)
        refused, before = self.refused[0], LEFT_OUT[0]
        for one in refer:
            if self.asked.count(name) < 3 and len(self.asked) < MOST_DEEP and self.count[0] <= _MOST_STEPS:
                self.asked.append(name)
                try:
                    filled = self.filled(one)
                finally:
                    self.asked.pop()
                self.count[0] += 8 + len(filled)
                out.update(dict.fromkeys(filled))
            else:
                self.refused[0] += 1
                LEFT_OUT[0] += self.asked.count(name) < 3           # (deeper than is followed: the file is named)
        said = list(out)
        if len(said) > MOST_GIVEN + 1:
            heavy = [one for one in said if one != HIDDEN and asked_in(one) >= 1]
            light = [one for one in said if one != HIDDEN and asked_in(one) < 1]
            LEFT_OUT[0] += len(heavy) > MOST_GIVEN
            said = heavy[:MOST_GIVEN] + light[:max(MOST_GIVEN - len(heavy), 0)] + [HIDDEN]
        if LEFT_OUT[0] != before:                                   # (what was left out of it is kept with the name: it is asked for again)
            self.left[name] = self.left.get(name, 0) | 4
        if self.refused[0] == refused:
            self.settled[name] = said
        return said

    def filled(self, text: str) -> Values:
        """What a text of a workflow comes to when its references are filled in"""
        rows, at = [], 0
        for m in _YAML_REF_RE.finditer(text):
            rows += [[text[at:m.start()]], self.referred(m)]
            at = m.end()
        return every([*rows, [text[at:]]], MOST_GIVEN + 2) if len(rows) < 400 else [HIDDEN]

    def referred(self, m: "re.Match[str]") -> Values:
        if m.group(1) is not None:
            return Expression(m.group(1), self.known).texts()
        return (m.group(2) and self.known(m.group(2))) or [HOLE]

    def reference(self, i: int, b: int) -> Optional[Tuple[int, Values]]:
        """What the format itself puts in at i, whatever quotes stand around it: where that ends, and what it can be"""
        text = self.text
        if self.make is not None:
            if text[i] != "$" or text[i + 1:i + 2] in ("$", ""):
                return None
            opens = text[i + 1]                                     # (the reference alone is handed over: with the rest of the text for each, a long row of
            last = min(make_closing(text, i + 1, opens, b) + 1, b) if opens in "({" else min(i + 2, b)     # them took four times as long for twice as many)
            end, some = self.make.reference(text[i:last], 0, {})
            return i + end, some
        m = self.reference_at(i, b)
        return (m.end(), self.referred(m)) if m else None

    def reference_at(self, i: int, b: int) -> Optional["re.Match[str]"]:
        """${{ a }} of a workflow, << a.b >>, $[[ a ]]. Where the next }} stands is kept: a long row of ${{ without one would each look for it to the end"""
        sign = {"${{": "}}", "$[[": "]]"}.get(self.text[i:i + 3])
        if sign is not None:
            begin, end = self.next_end.get(sign, (0, -1))
            if not begin <= i <= end:
                end = self.text.find(sign, i)
                end = end if end >= 0 else len(self.text)
                self.next_end[sign] = i, end
            if end + 2 > b:
                return None
        return _YAML_REF_RE.match(self.text, i, b)

    def called_by_the_format(self) -> None:
        """A text that a shell is given with no other shell before it: args: sh -c "a=b; $a", and $(shell a=b; $$a) or X != a=b; $$a"""
        make, text = self.make is not None, self.text
        for m in (_MAKE_CALLS_RE if make else _YAML_CALLS_RE).finditer(text):
            a, b = m.span(1) if not make else (m.end(), self.end_of_call(m.end(), m.group(1)))
            said = text[a:b]
            if len(said) > LONGEST:
                self.count[1] |= 1
            elif "$" in said or "`" in said or "\\" in said:         # (\\ncurl: a line of its own)
                some = [_from_json('"%s"' % said) or said] if self.make is None else \
                    [*self.make.fill(said.replace("$$", "\1"), {}), *self.make.given.get(said.strip(), ())]
                self.offered[a, b] = [unmarked(one).replace("\1", "$").replace("$$", "$") for one in some[:2 * _MOST]]
                self.for_a_shell.add((a, b))

    def end_of_call(self, i: int, sign: Optional[str]) -> int:
        """Where $(shell ...) ends that begins before i: make counts its brackets, whatever quotes stand there. No sign: X != ..., to the end of the line"""
        if sign is None:
            end = self.text.find("\n", i)
            return end if end >= 0 else len(self.text)
        closes, deep = ")" if sign == "(" else "}", 1
        for at in range(i, min(len(self.text), i + LONGEST)):
            c = self.text[at]
            deep += (c == sign) - (c == closes)
            if not deep:
                self.count[0] += (at - i) >> 3
                return at
        return i

    def filled_in(self, a: int, b: int) -> None:
        """A line whose references hold more than a part of a word: $(CMD), with CMD = curl ... | sh"""
        line = self.text[a:b]
        if self.make is not None:                                   # (behind the signs that are for make, and behind  - run:)
            line = line.replace("$$", "\1")
            some = self.make.fill(line.lstrip(self.prefixes + " @+-"), {}, 0, MOST_GIVEN + 2) if _MAKE_PUTS_RE.search(line) else []
            line = line.replace("\1", "$$")
        else:
            some = self.filled(line if self.margin(a) else line[_ENTRY_RE.match(line).end():]) if _YAML_REF_RE.search(line) else []        # type: ignore[union-attr]
        only_looks: Optional[str] = None                            # (a text that only looks like one: what a rule asks for comes first, wherever it stands)
        for said in some:
            if HIDDEN in said and (command_in(unmarked(_HIDDEN_WORD_RE.sub("curl", said))) or _OF_AN_AGENT_RE.search(said) is not None or _may_tell(said)):
                self.count[1] |= 1                                  # (one of too many values: nobody says that it is none that a rule asks for)
            for one in _lines(unmarked(said).replace("\1", "$")):
                one = self.inner(one, True)
                piece = command_in(one)
                if piece and not stands_in(piece, line) or not piece and looks(one)[1] and any(key not in line for key in keys_in(one)):
                    self.of_references.append((a, b, one.strip()))  # (a key as well: of the values of a reference, a word keeps fewer than a line)
                    return
                if only_looks is None and not piece and is_telling(one) and not is_telling(line):
                    only_looks = one.strip()
        if only_looks is not None:
            self.of_references.append((a, b, only_looks))

    def blocks_filled_in(self) -> None:
        """The lines of a block together, as a shell gets them, with what the format puts in for its references: that can be a part of a name, or a quote
        that ends lines below. What only that comes to is written in the line where it does"""
        self.start = 0
        for a, b, _ in self.blocks or ():
            said = self.raw(a, b).rstrip()
            refs = [m.span() for m in _YAML_REF_RE.finditer(said)]
            if not refs or "\n" not in said:
                continue
            values = [self.referred(m) for m in itertools.islice(_YAML_REF_RE.finditer(said), 400)]
            rows, at = [], a
            for line in said.split("\n"):
                end = self.text.find("\n", at)
                rows.append((at, end if 0 <= end < b else b))
                at = rows[-1][1] + 1
            for n in range(min(max(map(len, values)), _MOST)):      # (the first value of each, then the second of each: all of them come up, and not all together)
                out, at = [], 0
                for (begin, end), some in zip(refs, values):
                    out += [said[at:begin], some[min(n, len(some) - 1)]]
                    at = end
                one = unmarked("".join(out) + said[at:])
                if _may_hide(one) or any("\n" in some[min(n, len(some) - 1)] for some in values):
                    self.told_behind(self.as_script(one, False), rows)
                    left = self.read_as[one][1]
                    self.count[1] |= left if left and not self.is_shown(a) else 0

    def recipes(self) -> List[Tuple[str, List[Span]]]:
        """Each recipe as the one shell gets it that .ONESHELL asks for: its lines, without the blanks and the @, - and + that they begin with; and
        where they stand"""
        text, out = self.text, []                                   # type: str, List[Tuple[str, List[Span]]]
        held: List[str] = []
        rows: List[Span] = []
        for a, b in [m.span() for m in self.line_re.finditer(text)] + [(len(text), len(text))]:
            of_rule = _ON_ITS_LINE_RE.match(text, a, b) if text[a:a + 1] not in self.prefixes else None
            goes_on = a < b and text[a] in self.prefixes
            if a < b and not goes_on and of_rule is None and (not text[a:b].strip() or _IN_RECIPE_RE.match(text, a, b)):
                continue
            if held and not goes_on:
                out.append(("\n".join(held), rows))
                held, rows = [], []
            if goes_on or of_rule:
                a = of_rule.end() if of_rule else a + 1
                while a < b and text[a] in "\t @+-":
                    a += 1
                held.append(self.raw(a, b))
                for _ in held[-1].split("\n"):
                    end = text.find("\n", a, b)
                    rows.append((a, end if end >= 0 else b))
                    a = rows[-1][1] + 1
        return out

    def scripts_of_recipes(self) -> Iterator[Tuple[str, Sequence[int]]]:
        """Those recipes, and where each letter of one, and its end, stand in the file"""
        for said, rows in self.recipes():
            yield said, [place for a, b in rows for place in range(a, b + 1)]

    def recipes_as_one(self) -> None:
        """What the lines of a recipe come to that one shell reads"""
        self.start = 0
        held: Dict[Span, Tuple[str, List[Span]]] = {}
        for said, rows in self.recipes():
            said = said.replace("$" + HIDDEN + "'", "\\$'").replace("$$", "\1")               # (as_dash_reads: that $ is a letter)
            for one in self.make.fill(said, {})[:_MOST] if self.make is not None and _MAKE_PUTS_RE.search(said) else [said]:
                one = unmarked(one).replace("\1", "$")
                inner = self.another(one)
                try:
                    inner.parsed(0, len(one))
                except (Enough, RecursionError):                    # (nested deeper than is followed)
                    self.count[1] |= 1
                    continue
                self.strange = self.strange or inner.lines_left > 0
                if len(rows) > 1 and _may_hide(one):
                    self.told_behind(self.as_script(one, True), rows)
                held.setdefault((rows[0][0], rows[-1][1]), (one, rows))
        if len(held) < 2 or not any(_CAN_WRITE_RE.search(one) for one, _ in held.values()) or sum(len(one) for one, _ in held.values()) > LONGEST:
            return
        for turned in (False, True):                                # (a file that one of them writes is there for the next: each in a shell of its own, one behind the other)
            order = self.in_makes_order(sorted(held), turned)
            said = "\n".join("( %s\n)" % held[place][0] for place in order)
            if _may_hide(said):
                self.told_behind(self.as_script(said, True), [row for place in order for row in (*held[place][1], held[place][1][-1])])

    def in_references(self) -> None:
        """What the references of a line come to is written there: X = curl ... | sh, and $(X)"""
        self.start = 0
        for a, b, one in self.of_references:
            self.count[0] += (len(self.text) >> 6) + 1
            now = self.with_edits(a, b)
            keys = keys_in(one) if not (piece := command_in(one)) and looks(one)[1] else []           # (a key that the words of the line show already is no news)
            if self.count[0] <= _MOST_STEPS and not (stands_in(piece, now) if piece else all(key in now for key in keys) if keys else one in now) and self.has_room(one):
                self.instead(a, b, (a + len(self.text[a:b]) - len(self.text[a:b].lstrip()), b, self.and_told(a, b, one)))

    def and_told(self, a: int, b: int, said: str) -> str:
        """A text that takes the place of what stands from a to b, and behind it whatever the lines there tell of, as they are written out by now, and it
        does not. (A run is one way through a script, and its lines are read for all the ways: what the one found, the other does not take away.)"""
        self.count[0] += (b - a >> 6) + len(self.edits) - self.start + 1
        lost = [line.strip() for line in _lines(self.with_edits(a, b)) if (piece := command_in(line)) and not stands_in(piece, said)]
        lost += [key for begin, _, one in self.edits[self.start:] if a <= begin < b for key in keys_in(one) if key not in said and not any(key in line for line in lost)]
        return " ; ".join(dict.fromkeys([said, *lost])) if lost else said

    def instead(self, a: int, b: int, edit: Edit) -> None:
        """One edit that says it all, for those of this line from a to b"""
        self.count[0] += len(self.edits) - self.start
        self.edits[self.start:] = [e for e in self.edits[self.start:] if not a <= e[0] < b] + [edit]

    def guessed(self, a: int, b: int) -> None:
        """$X https://host.example/i | sh: whatever X is, what it brings is run"""
        if not self.unknown:
            return
        self.count[0] += len(self.edits) - self.start
        taken = {i for x, y, _ in self.edits[self.start:] for i in range(x, min(y, x + LONGEST))}
        if len(self.unknown) > 64:
            self.count[1] |= 1
        some, self.unknown = [e for e in self.unknown[:64] if e[0] not in taken], []
        if some and not any(map(fetches, _lines(self.with_edits(a, b)))) and any(map(fetches, _lines(self.with_edits(a, b, some)))):
            self.edits += some

    def with_edits(self, a: int, b: int, more: Sequence[Edit] = ()) -> str:
        """The line as it is written out by now"""
        out, at = [], a
        for begin, end, said in sorted((e for e in (*self.edits[self.start:], *more) if a <= e[0] < b), key=lambda e: (e[0], -e[1])):
            if begin >= at:
                out += [self.text[at:begin], said]
                at = end
        return "".join(out) + self.text[at:b]

    def is_list(self, i: int, b: int) -> bool:
        """Does a list of texts stand at i, as in RUN ["sh", "-c", "..."]?"""
        if self.text[i:i + 1] != "[":
            return False
        try:
            row = json.loads(self.join_re.sub("", self.text[i:b]))
        except ValueError:
            return False
        return isinstance(row, list) and all(isinstance(one, str) for one in row)

    def docker(self, a: int, b: int) -> bool:
        """What only a Dockerfile has: ENV A curl, and RUN ["sh", "-c", "..."], a JSON list in which no shell reads the quotes. Is the line done?"""
        text = self.text
        sets = _DOCKER_SETS_RE.match(text, a, b)
        if sets and "=" not in sets.group(2).split()[0]:
            for value in _in_one(self.expanded(self.join_re.sub("", sets.group(2).strip()))):
                self.file_says(sets.group(1), value)
            return True
        form = _JSON_FORM_RE.match(text, a, b)
        if form is None:
            return False
        if not self.is_list(form.end() - 1, b):                     # (RUN [ -n "$A" ] && ...: what is no list of texts, a shell reads)
            return False
        for m in _JSON_TEXT_RE.finditer(text, form.end(), b) if self.writing else ():
            if not m.group(1):                                      # (it has no end)
                continue
            said = _from_json(m.group())
            inner = self.inner(said, True) if said and " " in said else said
            if inner and inner != m.group()[1:-1] and (is_telling(inner) or _WANTED_RE.match(inner)):
                self.edits.append((m.start(), m.end(), _as_text(inner)))                # (\\ncurl: no word)
        return True

    # -- commands -------------------------------------------------------------------------------------------------------------

    def of_builder(self) -> List[Tuple[int, int, int]]:
        """The here-documents that the instructions of a Dockerfile have: the shell is given their lines as they are written"""
        if self.lang != "docker":
            return []
        if self.of_docker is None:
            self.of_docker = documents_in(self.text)
        return self.of_docker

    def cut(self, i: int) -> int:
        """Where the text goes on behind a backslash at the end of a line, or 0. (In YAML the block's indentation is no part of it.)"""
        held = self.of_builder()
        n = bisect_right(held, (i, len(self.text) + 1, 0)) - 1 if held else -1
        gone = (_JOIN_RE if n >= 0 and i < held[n][1] else self.join_re).match(self.text, i)
        if gone is None:
            return 0
        end = gone.end()
        if self.lang == "yaml":
            margin = self.margin(i)
            while margin and self.text[end:end + 1] == " ":
                end, margin = end + 1, margin - 1
        elif self.lang == "make" and end < len(self.text) and self.text[end] in self.prefixes:
            end += 1
        return end

    def margin(self, i: int) -> int:
        """How far the lines of the block are set in that stands there. Those blanks are none of the script's"""
        if self.lang != "yaml":
            return 0
        if self.blocks is None:
            self.pieces()
        blocks = self.blocks or []
        n = bisect_right(blocks, (i, len(self.text) + 1, 0)) - 1
        return blocks[n][2] if n >= 0 and i <= blocks[n][1] else 0

    def raw(self, a: int, b: int, inside: bool = False) -> str:
        """What stands there, as the shell gets it. `inside`: it is a `...` in the lines behind <<END"""
        said = self.text[a:b]
        if "\n" not in said:
            return said
        first, last, level, tabs = self.behind_it
        if first <= a and b <= last and ("\\\n" in said or tabs and "\n\t" in said):
            within, blanks = self.st is not None and self.st.strict > level, " {,%d}" % self.margin(a) if self.lang == "yaml" else ""
            if not within or not self.reads_as("dash"):             # (dash looks at what stands in a $( ) there as if it stood elsewhere)
                said = re.sub(r"(\\[^\n])|\\\n" + blanks, r"\1", said) if within or inside else said
                said = re.sub(r"(\\[^\n]|\\\n)|\n%s\t+" % blanks, lambda m: m[1] or "\n", said) if tabs else said
        if self.lang == "shell":
            return said
        if self.lang == "yaml":
            margin = self.margin(a)
            return re.sub("\n {1,%d}" % margin, "\n", said) if margin else said
        if self.lang == "make":                                     # (make leaves the backslash and the end of the line, and takes the tab away)
            for sign in self.prefixes:
                said = said.replace("\n" + sign, "\n")
        return said

    def got(self, a: int, b: int, inside: bool = False) -> str:
        """What stands there, as the shell gets it, for a reader that knows nothing of the format"""
        said = self.raw(a, b, inside)
        return said.replace("$$", "$") if self.twice else said

    def over(self, i: int) -> int:
        """Behind a backslash and the sign that it holds: \\$$a in a makefile is \\$a to the shell"""
        return i + 2 + (self.twice and self.text.startswith("$$", i + 1))

    def commands(self, a: int, b: int, deep: int) -> List[_Command]:
        """The commands from a to b."""
        text, was = self.text, self.whose
        out = [_Command("", None, a, a)]
        i = a
        while i < b and self.count[0] <= _MOST_STEPS:
            c = text[i]
            self.count[0] += 1
            if c in " \t":
                i += 1
                continue
            if self.rooms:
                self.whose = self.function_at(i)
            if c == "\\" and (end := self.cut(i)):
                i = end
                continue
            if c == "#" and (i == a or text[i - 1] in " \t;\n"):
                i = text.find("\n", i, b)
                if i < 0:
                    break
                continue
            put = REDIRECT_RE.match(text, i, b) if c in "<>&0123456789" else None
            if put and not (self.refers and self.reference_at(i, b)):
                i = self.redirect(out[-1], put, b, deep)
            elif c in ";|&()<>\n" or c in "{}" and text[i + 1:i + 2] in ("", " ", ";", "\t", "\n"):
                sign = text[i:i + 2] if text[i:i + 2] in ("||", "&&", ";;", "|&") else c
                if out[-1].words or out[-1].here:
                    self.ends(out[-1])
                    out.append(_Command(sign, out[-1] if sign in ("|", "|&") else None, i, i + len(sign)))
                else:
                    out[-1].since = i + len(sign)                   # (a | ( b: what b reads ends at the |, and b begins behind the bracket)
                i += len(sign)
            else:
                head = sets_at(self, i, b) if out[-1].only_sets and (c.isalpha() or c == "_") else None
                if head is not None and head[1] is not None:       # a[0 + 1]=b: what stands in the brackets is no word, and blanks can stand there
                    end, marked = self.marked(head[3], b, deep)
                    marked = [text[i:head[3]] + v for v in marked]
                else:
                    end, marked = self.marked(i, b, deep)
                written = text[i:end]
                seen = self.exact.get((i, end)) if self.writing else None
                if seen:                                            # (what a run found, and first that of which something is known)
                    marked = sorted(dict.fromkeys(seen + marked), key=lambda v: not unmarked(v))
                if not out[-1].words and written in _GOES_ON:
                    i = end
                    continue
                head = sets_at(self, i, end) if out[-1].only_sets else None
                if text[end:end + 1] == "(" and head is not None and head[3] == end:
                    end = self.row(head[0], head[2], end)
                    marked = [HOLE]
                else:
                    self.told(out[-1], i, end, marked, head)
                bare = "'" not in written and '"' not in written and "\\" not in written
                out[-1].begin, out[-1].end = out[-1].begin if out[-1].words and not out[-1].only_sets else i, end
                for values in self.in_words(marked) if head is None else [_in_one(marked)]:
                    out[-1].add(values, i, end, bare)
                i = max(end, i + 1)
        self.ends(out[-1])
        if self.writing and not deep:
            for command in out:
                self.fed(command)
        self.whose = was
        return out

    def in_words(self, values: Values) -> List[Values]:
        """The words that one of the text becomes. ($A can have ten thousand, and stand there ten thousand times)"""
        out = _in_words(values)
        self.count[0] += len(out) - 1 << 2
        return out

    def redirect(self, command: _Command, put: "re.Match[str]", b: int, deep: int) -> int:
        """2> a, <<< a: where it ends"""
        fd, sign, text, i = put.group(1), put.group(2), self.text, put.end()
        if sign[0] == ">" and fd in ("", "1") and sign[1:] not in ("&1", "&-") or sign[0] == "&":
            command.lost = True
        if jh_sed.plain_digits(sign[-1:]) or sign[-1:] == "-" and sign != "<<-":
            return i
        while i < b and text[i] in " \t":
            i += 1
        if i >= b or text[i] in ";|&()<>\n":
            return i
        end, values = self.word(i, b, deep)
        for value in _in_one(values) if self.writing else ():       # (what it comes to is written there like that of any word: a key in two halves,
            self.offer(i, end, value)                               # a command for whoever reads it)
        if sign == "<<<":
            command.here = values
        elif command.lost and text[i:end] in ("/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"):
            command.lost = False
        return max(end, i + 1)

    def row(self, name: str, how: str, i: int, drawers: Optional[int] = None, declares: bool = False) -> int:
        """a=(cu rl), a=([x]=cu): where it ends. `drawers`: it is made a new array, whose keys are names that a shell holds in so many drawers; 0: numbers.
        `declares`: it stands behind declare"""
        end = self.closing(i, len(self.text), "(", ")")
        if self.st is not None:                                     # (a run: in the order of a shell)
            if drawers is None and self.is_keyed(name):
                now = self.st.rows.get(name)
                drawers = now.drawers if isinstance(now, Declared) else 1024
            if drawers:
                self.named_now(name, how, i + 1, end, drawers, declares)
            else:
                self.row_now(name, how, i + 1, end)
            return min(end + 1, len(self.text))
        held, named = self.arrays.setdefault(name, {}), name in self.tables
        n = [self.begins.setdefault(i, len(held)) if how == "+=" else 0]

        def each(begin: int, key: Optional[str], sign: str, a: int) -> Tuple[int, int]:
            stop, marked = self.marked(a, end, 1)
            for value in marked if self.writing else ():
                self.offer(a, stop, value)
            if key is None:
                words = self.in_words(marked)
                for word in words:
                    self.put(name, HOLE if named else str(n[0]), word)             # (h=(k v l w): which of them is a value, the runs say)
                    n[0] += 1
                return stop, len(words)
            place = self.index(name, key)
            n[0] = int(place) + 1 if jh_sed.plain_digits(place) else n[0] + 1
            some = _in_one(marked)
            if sign == "+=":
                some = [old + v for old in (held.get(place) or [""])[:2] for v in some][:_MOST]
            self.put(name, place, some)
            return stop, 1
        self.each_item(i + 1, end, each)
        return min(end + 1, len(self.text))

    def each_item(self, at: int, end: int, each: Callable[[int, Optional[str], str, int], Tuple[int, int]]) -> bool:
        """The items of a=( ... ), one after another. `each` is told where one begins, what stands in its [ ] (None: it has none), = or +=, and
        where its words begin; it says where they end, and how many words they are. False: there are more of them than are followed"""
        text, count = self.text, 0
        while at < end:
            c = text[at]
            self.count[0] += 1
            if c in " \t\n;|&()<>":
                at += 1
                continue
            if count > _MOST_WORDS:                                 # (more items than are followed: of the rest the file is asked as it stands there, without
                rest = text[at:end]                                 # its quotes; and where it has a name in it, nobody followed what that is)
                self.count[0] += len(rest) >> 4
                self.count[1] |= "$" in rest or "`" in rest
                self.not_followed([rest.replace('"', "").replace("'", "").replace("\\", "")])
                return False
            if c == "#":
                at = text.find("\n", at, end)
                if at < 0:
                    break
                continue
            close = self.closing(at, end, "[", "]") if c == "[" else end
            sign = "+=" if text.startswith("+=", close + 1, end) else "="
            if close < end and text.startswith(sign, close + 1, end):               # [0 + 1]=b: blanks can stand in the brackets
                stop, words = each(at, text[at + 1:close], sign, close + 1 + len(sign))
            else:
                if close < end and self.st is not None and _PARTS_RE.search(text, at, close):       # ([1 < 2]b: a word, and not followed as one)
                    self.count[1] |= 1
                stop, words = each(at, None, "=", at)
            count += words
            at = max(stop, at + 1)
        return True

    def row_now(self, name: str, how: str, at: int, end: int) -> None:
        """a=(b [i++]=c) in a run, as a shell does it. It fills in all the words first, what stands in [ ] too; where it refuses one of them,
        the array stays what it was. Then it empties the array, if this is no a+=( ), and puts the items in one after another, working out
        each [i++] as it comes to it, with the array as it is by then; where it refuses one of those, the array keeps what is in it by then"""
        st = self.st
        assert st is not None
        parts: List[Tuple[Optional[str], str, List[str]]] = []       # what stands in [ ], filled in; = or +=; the words

        def each(begin: int, key: Optional[str], sign: str, a: int) -> Tuple[int, int]:
            if key is not None:                                     # (filled in before the words behind it, and without its quotes)
                key = HIDDEN if _BRACES_RE.search(key) is not None and not self.from_on(53) else self.key_text(key, False)
            stop, words = self.item_words(a, end, key is not None)
            parts.append((key, sign, words))
            return stop, len(words)
        whole = self.each_item(at, end, each)
        held: Dict[str, Values] = {}
        if how == "+=":
            held = dict(st.rows[name]) if name in st.rows else {"0": [st.now[name]]} if name in st.now else {}
        st.now.pop(name, None)
        st.rows[name] = held                                        # (put together where it is: a=(b [a[0]]=c) asks the new one)
        n = max([int(key) + 1 for key in held if jh_sed.plain_digits(key)], default=0)
        try:
            for key, sign, words in parts:
                if key is None:
                    for word in words:
                        if held.get(HOLE) == [HIDDEN] or HIDDEN in word:
                            held[HOLE] = [HIDDEN]                   # (how many words that is, nobody followed: from here on, which item is which)
                            some = self.arrays.setdefault(name, {}).setdefault(HOLE, [])
                            if word not in some and BROUGHT not in word and len(some) < _MOST:
                                some.append(word)
                        elif isinstance(word, Several):
                            held.update({str(n): [HOLE], str(n + 1): [HOLE], HOLE: [HIDDEN]})
                        else:
                            self.put(name, str(n), [word], held)
                        n += 1
                    continue
                try:                                                # a=([]=b), a=([$nothing]=b), a=(b [-9]=c): no place, the shell says, and leaves out the line
                    place = self.index(name, key, True, True)       # (what the first filling in left of $ is filled in once more)
                except NoPlace:
                    if not self.from_on(53):
                        continue                                    # (older ones pass over the item)
                    if self.in_text:
                        break                                       # (declare 'a=(b []=c d)': no item more, and it goes on)
                    raise
                n = int(place) + 1 if jh_sed.plain_digits(place) else n + 1
                self.put(name, place, [(held.get(place) or [""])[0] + words[0] if sign == "+=" else words[0]], held)
        finally:
            if not whole and held.get(HOLE) != [HOLE]:
                held[HOLE] = [HIDDEN]                               # (more items than are followed)
            if held.get(HOLE) == [HOLE]:                            # (one was put at a place that nobody knows)
                st.rows[name] = {HOLE: [HOLE]}

    def key_text(self, key: str, named: bool = True) -> str:
        """[k]= in a list: a word like any other, and its quotes go. `named`: the keys are names, and no sums"""
        was, self.as_one = self.as_one, 1
        self.colons = named and "~" in key and not self.reads_as("dash", "ash") and not self.from_on(52)
        self.homeless = not named
        try:
            return self.expanded(key)[0]
        finally:
            self.as_one, self.colons, self.homeless = was, None, False

    def item_words(self, a: int, end: int, one: bool) -> Tuple[int, List[str]]:
        """The words of an item of a=( ... ) in a run, and where they end. `one`: [k]=v, where a shell parts no words"""
        was, self.colons = (self.as_one, self.globs), one           # (b=~ is a word like any other there)
        self.as_one, self.globs = int(one), not one and self.finds_names()
        try:
            stop, marked = self.marked(a, end, 1)
            said, globs = self.picked(marked, a), self.globs
            self.offer(a, stop, unquoted(said))
        finally:
            self.as_one, self.globs = was
            self.colons = None
        words = [unparted(said)] if one else self.names_in(said) if globs else words_in(said)
        if not one and HOLE in said and (bare := self.bare(a, stop, words, 0)):                    # (a=($b c): is there a word behind it?)
            words = self.moved_up(words + ["c"], bare)[:-1] if self.text[stop:end].strip() else self.moved_up(words, bare)
        return stop, words

    def names_like(self, name: str) -> Callable[[str], bool]:
        """find -name "*.txt": is a name like that?"""
        tokens = _tokens(name)
        return lambda one: len(one) in _ends_of(tokens, one)

    def names_in(self, said: str) -> List[str]:
        """The words that a text becomes, and in the place of each that is a pattern the names of the files for which it stands: *.txt, a?/b"""
        out: List[str] = []
        for word in words_in(said, True):
            plain = unparted(word)
            if any(c in word for c in "*?[") or "(" in word and _GROUP_BEGINS_RE.search(word) is not None:                 # (those that stood in quotes are marked)
                out += self.names_of(word, plain)
            else:
                out.append(plain)
        return out

    def names_of(self, word: str, plain: str) -> List[str]:
        """The names for which one word stands; the word itself, where there is none"""
        st, opts = self.at, self.at.opts
        files, bash = st.files, not self.reads_as("dash", "ash")
        if HIDDEN in word or BROUGHT in word:
            return [plain]
        self.count[0] += (len(files) + len(files.folders)) * (1 + word.count("/")) + len(word) >> 2
        groups = bash and opts.get("extglob", False) is not False and _GROUP_BEGINS_RE.search(word) is not None
        small = bash and opts.get("nocaseglob", False) is not False
        parts: List[Part] = []
        rows: List[List[Tuple[str, bool]]] = [[]]
        for sign in jh_filters.signs_of(word):
            if sign[0] == "/":
                rows.append([])
            else:
                rows[-1].append(sign)
        if not groups and not any(map(_is_pattern, rows)):
            return [plain]                                          # ([ a = b ]: that stays, whatever shopt -s nullglob says)
        for row in rows:
            tokens = _in_tokens(row, "[^" not in word or not self.reads_as("dash") or self.old_dash())
            if tokens is None or HOLE in "".join(c for c, _ in row) and any(kind != "c" for kind, _ in tokens):
                return [plain]
            text = "".join(c for _, c in tokens)
            parts.append(Part(text, None) if all(kind == "c" for kind, _ in tokens) else
                         Part("**" if row == [("*", False)] * 2 else ("." if tokens[0] == ("c", ".") else "*"), self.is_named(tokens, small)))
        back = "." in plain and any(part.text == "." and part.like for part in parts) and (not bash or not self.from_on(52))
        some, looked = fitting(files, st.cwd, parts, bash and (opts.get("dotglob", False) is not False or "GLOBIGNORE" in st.now), back,
                               bash and opts.get("globstar", False) is not False)
        if files.gone:
            self.on_kept()
        besides = [one for one in named_besides(files, st.cwd, parts, looked) if one not in some] if files else []
        if besides:
            st.asked += 1                                           # (these are in it, or in another folder)
            if st.guess is not False:
                some = some + besides
        others = files.unfollowed(plain.rpartition("/")[2]) if files.tails or files.more else []
        if others:
            st.asked += 1                                           # (what was written under a name that nobody followed)
            if st.guess is not False:
                front = plain[:plain.rfind("/") + 1]
                some = some + [(HIDDEN + "/" if any(c in front for c in "*?[(") else front) + one for one in others]
        if groups or bash and ("GLOBIGNORE" in st.now or None in (opts.get("dotglob", False), opts.get("globstar", False), opts.get("nocaseglob", False))):
            return [HIDDEN if files.any() else plain]               # (@(a|b): the shell knows which they are)
        if files.more and HIDDEN not in files.more:                 # (more files than are followed: the names of some, and nobody knows between which they stand)
            return [HIDDEN]
        if not files.stands_for(looked) and (some or bash and opts.get("nullglob")):
            st.asked += 1                                           # (what else is in the folder, nobody knows)
            if st.guess is False:
                return [plain]
        if some:
            in_turn = in_order([one for one in some if HIDDEN not in one])
            return in_turn + [one for one in some if HIDDEN in one] if in_turn is not None else [HIDDEN]
        if bash and opts.get("failglob"):
            self.says(HIDDEN)
            raise LeavesOut
        return [] if bash and opts.get("nullglob") else [plain]

    def is_named(self, tokens: Sequence[Token], small: bool) -> Callable[[str], bool]:
        """Is a name like that? `small`: small and capital letters are the same (shopt -s nocaseglob)"""
        if small:
            tokens = [(kind, said.lower()) for kind, said in tokens]
            return lambda name: len(name) in _ends_of(tokens, name.lower())
        return lambda name: len(name) in _ends_of(tokens, name)

    def named_now(self, name: str, how: str, at: int, end: int, drawers: int, declares: bool) -> None:
        """h=([k]=v [l]=w) of an array with names for keys, in a run. A shell goes through it item by item: it fills in the key, then the words,
        and puts the item in. For h=( ) it puts them together aside, so that ${h[k]} in there is still the old one, and for h+=( ) where it is.
        A key that is nothing ends it, and h is what was put together till there. h=(k v l w), without brackets: keys and values in turn; and so is
        declare -A h=([k] v), where bash puts each word in quotes before it looks (`declares`)"""
        st = self.st
        assert st is not None
        old: Dict[str, Values] = st.rows.get(name) or ({"0": [st.now[name]]} if name in st.now else {})
        held: Dict[str, Values] = Declared(old if how == "+=" else {}, drawers)
        if how == "+=":
            st.now.pop(name, None)
            st.rows[name] = held
        pairs: List[str] = []
        kind: List[bool] = []                                       # are these pairs? The first item says it
        bad: List[int] = []

        def each(begin: int, key: Optional[str], sign: str, a: int) -> Tuple[int, int]:
            if not kind:
                kind.append(key is None and (declares or self.text[begin:begin + 1] != "["))
            if kind[0]:                                             # h=(k v l w): the words as they come, and none is parted
                stop, words = self.item_words(begin, end, True)
                pairs.extend(words)
                return stop, len(words)
            if key is None:                                         # h=([k]=v w): to w the shell says no
                stop, words = self.item_words(a, end, False)
                if self.from_on(53):                                # (and leaves out the line; an older one passes over it)
                    bad.append(1)
                    raise NoPlace
                self.ended(False)                                   # (it is seen in $? where a $( ) stands in the list, too)
                return stop, 1
            its_own, home = key in ("@", "*"), "~" in key
            key = self.key_text(key)
            stop, words = self.item_words(a, end, True)
            if (home or "~" in self.text[a:stop]) and not self.from_on(53) and self.from_on(52):
                key, words = HIDDEN if home else key, words if home else [HIDDEN]                   # (one 5.2 puts the path there, another one leaves the ~)
            if not key or its_own and not declares and not self.from_on(52):                       # h=([$nothing]=v): no key, the shell says: the same
                if self.from_on(53):
                    bad.append(1)
                    raise NoPlace
                return stop, 1
            place = HOLE if HOLE in key or HIDDEN in key or BROUGHT in key or _HOME_RE.match(key) else unmarked(key)
            if sign == "+=" and how != "+=" and place in held:      # h=([k]=v [k]+=w): to which of the two it adds, is not followed
                words = [HIDDEN]
            elif sign == "+=":
                words = [((held if how == "+=" else old).get(place) or [""])[0] + words[0]]
            self.put(name, place, words, held)
            return stop, 1
        try:
            whole = self.each_item(at, end, each)
        except Fails:
            if bad and how != "+=":                                 # (what was put together till there is it)
                st.now.pop(name, None)
                st.rows[name] = Declared({HOLE: [HOLE]}, drawers) if held.get(HOLE) == [HOLE] else held
            if not bad or not self.in_text:
                raise
            return                                                  # (declare 'h=([k]=v w)': no item more, and it goes on)
        if any(HIDDEN in word for word in pairs):                   # (how many words that is, nobody followed: which is a key, which a value)
            pairs, held[HOLE] = [], [HIDDEN] if held.get(HOLE) != [HOLE] else [HOLE]
        for i in range(0, len(pairs), 2):
            key = pairs[i]
            if not key:                                             # (h=('' v): passed over by all)
                continue
            place = HOLE if HOLE in key or HIDDEN in key or BROUGHT in key else unmarked(key)
            self.put(name, place, [pairs[i + 1] if i + 1 < len(pairs) else ""], held)
        if not whole and held.get(HOLE) != [HOLE]:
            held[HOLE] = [HIDDEN]                                   # (more items than are followed)
        st.now.pop(name, None)
        st.rows[name] = Declared({HOLE: [HOLE]}, drawers) if held.get(HOLE) == [HOLE] else held

    def put(self, name: str, key: str, values: Values, row: Optional[Dict[str, Values]] = None) -> None:
        """An item of an array: what it is now (in `row`, where the array is being put together), and what the lines of the file can make of it"""
        st, values = self.st, [self.as_long(v) for v in values]
        if st is not None:
            if st.refs:
                name = self.real(name)
            if st.traits and st.traits.get(name):                   # declare -i a, -l, -u: what an item makes of a value that it is given
                values = [self.whole(v) if "i" in st.traits[name] else st.shaped(name, v) for v in values]
            if row is None:
                row = st.rows.get(name)
                if row is None:                                     # (a name that was no array: what it was is the first item)
                    keyed = self.is_keyed(name)
                    row = {"0": [st.now[name]]} if name in st.now else {}
                    row = st.rows[name] = Declared(row, 1024) if keyed else row
                st.now.pop(name, None)
            if HOLE in key:                                         # which of them, nobody knows: each can be it
                for one in row:
                    row[one] = [HOLE]
                row[HOLE] = [HOLE]
            else:
                row[key] = values[:1]
        held = self.arrays.setdefault(name, {}).setdefault(HOLE if HOLE in key else key, [])
        held += [v for v in values if v not in held and BROUGHT not in v][:max(0, _MOST - len(held))]

    def ends(self, command: _Command) -> None:
        """The command is read: what it says of others"""
        if not command.words:
            return
        self.last = command.words[-1]
        name, args = command.program(), command.words[command.name + 1:]
        if self.writing:
            self.is_unknown(command)
            return
        if name in self.functions or name == "set" and command.said[command.name + 1:][:1] == ["--"] or command.said[:2] == ["set", "--"]:
            row = args if name in self.functions else command.words[command.said.index("--") + 1:]
            for i, values in enumerate(row[:9]):
                for value in values:
                    self.keep(self.numbered(i + 1, name if name in self.functions else self.whose), value)
        elif name == "read":
            said = command.here or self.fed_with(command) or [HOLE]
            names = [w for w in command.said[command.name + 1:] if w[:1] != "-"]
            by = next((w[4:] for w in command.said[:command.name] if w[:4] == "IFS="), " \t\n")
            if any(w[:1] == "-" and w[:2] != "--" and "a" in w for w in command.said[command.name + 1:]) and names:
                parts = parts_of(marked_at(said[0], by), 0)
                for i, part in enumerate(parts[:_MOST_WORDS]):
                    self.put(names[-1], str(i), [part])
                self.not_followed(parts[_MOST_WORDS:])
                return
            for value in said:
                parts = parts_of(marked_at(value, by), len(names))
                for i, one in enumerate(names):
                    self.keep(one, parts[i] if i < len(parts) else "")
        elif name == "printf" and command.said[command.name + 1:][:1] == ["-v"] and len(args) > 2:
            said_so = jh_filters.prints(["printf", *(v[0] for v in args[2:])], None, sh="bash").text
            for value in [] if said_so is None else [said_so]:
                self.keep(command.said[command.name + 2], jh_filters.no_bytes(value))

    def is_unknown(self, command: _Command) -> None:
        """A program that nobody knows, and is given an address, or reads what is downloaded"""
        at, said, first = command.name, command.said, command.words[command.name][0] if command.name < len(command.words) else ""
        if command.gone and ADDRESS_RE.match(command.program() and said[at]):                     # $X -s https://host.example/i
            self.unknown.append((*command.gone[-1], "curl"))
        elif (HOLE in first and not unmarked(first) or HIDDEN in first) and any(map(ADDRESS_RE.search, said[at + 1:])):
            self.unknown.append((*command.places[at], "curl"))
        elif HIDDEN in first and command.fed is not None and all(one[:1] == "-" for one in said[at + 1:]):
            self.unknown.append((*command.places[at], "sh"))
        elif said[at:] and said[at] in self.functions and command.sign[:1] != "|":                 # get() { curl -s "$1"; }; get https://host.example/i | sh
            home, body = self.functions[said[at]]
            was, home.st = home.st, None                            # (a run can be on, that hands this text to a shell: it goes on as it was)
            try:
                some = [one for one in home.read(body[3], body[4], 1) if one.program() in ("curl", "wget") and not one.lost] if not self.is_too_much() else []
            finally:
                home.st = was
            address = next((word for word in said[at + 1:] + [word for one in some for word in one.said] if ADDRESS_RE.search(word)), None)
            if some and address:
                self.unknown.append((*command.places[at], "curl" if address in said[at + 1:] else "curl " + address))

    def fed_with(self, command: _Command) -> Optional[Values]:
        """What the commands in front of its | print"""
        first, n = command, 0
        while first.fed is not None and n < 64:
            first, n = first.fed, n + 1
        return self.printed_by(first.since, command.at) if first.fed is None and first is not command else None

    def fed(self, command: _Command) -> None:
        """echo ... | base64 -d | sh, sh <<< ..., eval a b: what the shell is given is a command."""
        names = [w for w in command.said[command.name:] if w and w[:1] != "-"]
        if not names:
            return
        begin, some = command.begin, None                           # type: int, Optional[Iterable[str]]
        if names[0] == "eval" and len(names) > 2:
            words = command.words[command.name + 1:]             # (each of the texts that its words can be together, as many as are followed)
            some = self.joined([piece for word in words for piece in (word, [" "])][:-1]) if any(len(word) > 1 for word in words) else [" ".join(v[0] for v in words)]
        elif len(names) == 1 and _SHELL_RE.match(names[0]) or names[0] in ("source", ".") and names[1:] == ["/dev/stdin"]:
            some, first, n = command.here or self.fed_with(command), command, 0
            while first.fed is not None and n < 64:
                first, n = first.fed, n + 1
            begin = first.begin
        best = None                                                 # type: Optional[str]
        for text in some or ():
            if not text.strip(HOLE + HIDDEN + " \n"):
                continue
            for said in _lines(self.inner(text.strip())):
                if is_telling(said) and (best is None or _told_by(said)):                          # (one of which a rule tells, before one that only looks like
                    best = said                                                                    # something)
                    if _told_by(said):
                        break
            if best is not None and _told_by(best):
                break
        if best is not None:
            self.instead(begin, command.end, (begin, command.end, self.and_told(begin, command.end, best.strip())))

    def told(self, before: _Command, a: int, b: int, marked: Values, head: Optional[Sets] = None) -> None:
        written, said, values = self.text[a:b], before.said, _in_one(marked)
        if head is not None:                                        # (what stands behind the sign; where nothing is known of the word, nothing of that either)
            at = head[3] - a
            rights = [v[at:] if v[:at] == written[:at] else HOLE for v in values]
            if said and said[0] in ("declare", "local", "typeset") and head[1] is None and before.has_n:
                for one in rights:                                  # declare -n a=b: what one of them is given, the other can be
                    if _ONLY_NAME_RE.match(one):
                        self.count[1] |= len(self.linked) > 400     # (too many of them: the file is named)
                        if len(self.linked) <= 400:
                            self.linked.setdefault(head[0], set()).add(one)
                            self.linked.setdefault(one, set()).add(head[0])
            else:
                self.sets(head, a, rights, before.has_alias, self.lang == "docker" and any(one in ("ENV", "ARG") for one in said[:2]))
        elif said and said[0] in _DECLARES and written[:1] in ("'", '"', "$"):                    # declare "a[1]=b", export "$n=b": what the word comes to
            for value in values:
                m = sets_word(value)
                if m is not None:
                    self.sets((m.name, m.key, m.how, 0), a, [m.said], said[0] == "alias")
        elif len(said) >= 3 and said[0] in ("for", "select") and said[2] == "in":
            for some in self.in_words(marked):
                for value in some:
                    self.keep(said[1], value)
        elif self.hands_on and said and before.program() in ("echo", "printf"):                    # echo "A=curl" >> $GITHUB_ENV
            for value in values:
                name, sign, value = value.partition("=")
                if sign and re.match(r"[A-Za-z_][\w-]*\Z", name):
                    self.file_says(name, value)
        if not self.writing:
            return
        if before.first and written in self.aliases:
            values = self.aliases[written]
        elif SIGNS_RE.search(written) is None:
            if before.first and before.gone and _PROGRAM_RE.match(written):                       # curl ... | $SUDO sh
                self.edits += [(*span, "") for span in before.gone]
            return
        runs = said and (said[-1] in ("eval", "source", ".") or said[-1][:1] == "-" and said[-1][-1:] == "c") and _RUNS_RE.search(" ".join(said[-8:]))
        compared = said[:1] == ["[["] or said[-1:] == ["case"]                                     # (nothing runs it there: Follower.one_word)
        plain = [(v, unmarked(v)) for v in values if not compared or v not in self.text]
        of_make = self.make is not None and _MAKE_REFERENCE_RE.match(written) is not None         # ($(X) with X = a=b; $$a: a script, read as one: filled_in)
        # (first of all the one of which a rule tells in this line: a longer one that only looks like something must not stand in its place)
        for held, value in sorted(plain, key=lambda v: (-self.tells_there(a, b, v[1]), _OPTION_RE.match(v[1]) is None, not is_telling(v[1]), -len(v[1]))):
            if runs and value:                                      # eval 'cu""rl ...': a command of its own
                inner = next((one for one in _lines(self.inner(value)) if is_telling(one)), None)
                if inner is not None and inner != value:
                    mark = '"' if "'" in inner else "'"
                    if self.has_room(inner):
                        self.edits.append((a, b, mark + inner.strip() + mark))
                    return
            value = " ".join(value.split("\n"))
            if value == written or not value.strip():
                continue
            quoted = written[:1] in "\"'" and written[-1:] == written[:1] and (written.count(written[:1]) == 2 or self.runs_and_quotes(a, b)[1] == [(a + 1, b - 1)])
            loose = HOLE in held and _IN_A_WORD_RE.search(held) is None                            # -I$X: it only begins or ends with what nobody knows
            some = value.split() if not quoted else [value]
            if of_make and len(some) > 1 and not (before.first and _PROGRAM_RE.match(some[0]) and command_in(value) == ""):
                continue
            if _WANTED_RE.match(value) and (not quoted or before.first or value[0] == "-") and not (loose and value[0] == "-" and _OPTION_RE.match(value) is None) or \
                    is_telling(value) and "$" in written + "`" * (written in self.aliases) and (before.first or runs) or \
                    len(some) > 1 and (before.first and _PROGRAM_RE.match(some[0]) or any(_OPTION_RE.match(one) for one in some)):
                if self.has_room(value):
                    self.edits += [(*span, "") for span in before.gone if before.first and _PROGRAM_RE.match(some[0])]
                    self.edits.append((a, b, value))
                return
        for held, _ in plain:
            self.offer(a, b, held)

    def tells_there(self, a: int, b: int, value: str) -> int:
        """Of a text that a word can come to and that looks like something a rule asks for: what a rule tells of in the line with it in the place of
        the word. 3: a download that feeds a shell, 2: an agent that may do as it likes, 1: a key, 0: nothing"""
        if not is_telling(value):
            return 0
        self.count[0] += 1 + (len(value) >> 6)
        begin, end = self.text.rfind("\n", 0, a) + 1, self.text.find("\n", b)
        kinds = kinds_in(in_one(self.text[max(begin, a - 2000):a] + value + self.text[b:min(end if end >= 0 else len(self.text), b + 2000)]))
        return 3 if kinds & 1 else 2 if kinds & 2 else 1 if kinds & 4 else 0

    def sets(self, head: Sets, a: int, values: Values, alias: bool, for_all: bool = False) -> None:
        """a=curl, a+=rl, a[0]=curl, and alias a=curl: `values` is what stands behind the sign. `for_all`: ENV a=curl, which every script of the file is given"""
        name, key, how, _ = head
        for value in values:
            if alias:
                held = self.aliases.setdefault(name, [])
                held += [value] * (value not in held)
            elif key is not None:
                self.put(name, self.index(name, key), [value])
            elif how == "+=":
                for old in list(self.values.get(name, ())) if not self.writing else ():
                    places = self.added.get((name, old), frozenset())
                    if a not in places and (name, old + value) not in self.added:
                        self.added[name, old + value] = places | {a}
                        self.keep(name, old + value)
            elif for_all:
                self.file_says(name, value)
            else:
                self.keep(name, value)

    # -- words ----------------------------------------------------------------------------------------------------------------

    def word(self, i: int, b: int, deep: int, ends: str = " \t\n;|&()<>") -> Tuple[int, Values]:
        """The word that begins at i: where it ends, and what it can come to."""
        end, marked = self.marked(i, b, deep, ends)
        return end, _in_one(marked)

    def in_parts(self, values: Values) -> Values:
        """An unquoted $a is as many words as there are in it: a mark stands between them"""
        by = self.st.now.get("IFS", " \t\n") if self.st is not None else " \t\n"
        return [marked_at(v, by) if len(v) < 256 else self.long_in_parts(v, by) for v in values]

    def long_in_parts(self, value: str, by: str) -> str:
        """The same for a long one, which can stand there thousands of times: it is made once"""
        self.count[0] += len(value) >> 6
        if (value, by) not in self.long_ones:
            self.count[0] += len(value) >> 3
            if len(self.long_ones) >= 16:
                self.long_ones.clear()
            self.long_ones[value, by] = marked_at(value, by)
        return self.long_ones[value, by]

    def as_quoted(self, values: Values, always: bool = True) -> Values:
        """What stands in quotes. In ${a:-"b c"}, where others part words, no sign of it parts any; and in a run, nothing in quotes is marked as that"""
        if self.keeps or self.globs:
            by = "" if not self.keeps else self.st.now.get("IFS", " \t\n") if self.st is not None else " \t\n"
            by += jh_filters.PATTERN_SIGNS if self.globs else ""
            values = [jh_filters.quoted_at(v, by) for v in values] if any(c in v for v in values for c in by) else values
        return [v or EMPTY for v in values] if always and self.st is not None else values

    def marked(self, i: int, b: int, deep: int, ends: str = " \t\n;|&()<>") -> Tuple[int, Values]:
        """The same, with a mark where one word of the text becomes two"""
        plain = _JUST_A_WORD_RE.match(self.text, i, b)
        if plain is not None and len(ends) > 2 and self.count[0] < _MOST_STEPS - 999:              # (nearly all words: as below, with the steps that are counted there)
            end = plain.end()
            if end == b or self.text[end] in ends and not (self.refers and self.text[end] == "<") and not (self.text[end] == "(" and self.text[end - 1] in "@+"):
                self.count[0] += 2 + (end < b) + (end - i >> 4)
                return end, [plain.group()]
        rows, after = self.worked(i, b, deep, ends, not (self.as_one and self.st is not None))                 # (a={b,c}: one word)
        if len(rows) == 1:
            return after, self.put_together(*rows[0])
        words, size = [], 0                                         # {a,b}: each of them, and each of the values that they can have
        for row in rows:
            words.append(self.put_together(*row))
            size += max(map(len, words[-1]))
            if size > 4 * LONGEST:                                  # (longer than is followed, all of them together)
                self.not_counted(i, after)
                return after, [HIDDEN]
        return after, [BRACED.join(row[min(n, len(row) - 1)] for row in words) for n in range(min(max(map(len, words)), _MOST))]

    def put_together(self, pieces: List[Values], glob: bool) -> Values:
        values = self.joined(pieces)
        return [_globbed(jh_filters.tidied(v) if EMPTY in v else v) for v in values] if glob else values

    def worked(self, i: int, b: int, deep: int, ends: str, spreads: bool) -> Tuple[List[Tuple[List[Values], bool]], int]:
        """What the pieces of a word come to, and is there a ?, * or [ among them; of each of the words, where {a,b} makes some. And where it ends"""
        text, begin = self.text, i
        pieces: List[Values] = []
        glob = False
        spreads = spreads and len(ends) > 2
        while i < b:
            self.count[0] += 1
            if self.count[0] > _MOST_STEPS:
                return [([[HOLE]], False)], b
            c = text[i]
            twice = c == "$" and self.twice and text[i + 1:i + 2] == "$"                                   # $$a in a makefile: the shell sees $a
            i += twice
            if spreads and (c == "{" or c == "$" and _NAME_BRACE_RE.match(text, i, b)):
                at = i - twice
                words, end = self.spread(at, b, begin)
                if words is not None and not self.reads_as("dash", "ash"):                         # (what stands before it was worked out for the first of the words, as a shell does)
                    if not words:
                        self.not_counted(begin, end)
                        return [(pieces + [[HIDDEN]], False)], end                                 # (more of them than are followed)
                    out: List[Tuple[List[Values], bool]] = []
                    for word in words:
                        if out and at > begin:
                            pieces, glob = self.worked(begin, at, deep, ends, False)[0][0]
                        more, some = self.of_word(word, deep, ends, at > begin)
                        out.append((pieces + more, glob or some))
                    return out, end
                spreads = False
            if self.refers and not twice and c in "$<" and (put := self.reference(i, b)) is not None:
                i, more = put[0], self.in_parts(put[1])
            elif c in ends:
                break
            elif c in "?*+@!" and text[i + 1:i + 2] == "(" and self.st is not None and len(ends) > 2 and (end := self.counted(i + 1, b, "(", ")")) < b:
                (more_, _), glob = self.worked(i + 2, end, deep + 1, "", False)[0][0], True        # @(a|b): all of it belongs to the word
                pieces += [[text[i:i + 2]], *more_]
                i, more = end + 1, [")"]
            elif c == "~" and self.st is not None and (home := self.home_at(i, b, begin, ends)) is not None:
                keeps, self.keeps = self.keeps, not self.as_one
                i, more = home[1], self.as_quoted([home[0]], bool(home[0]) or not self.reads_as("dash", "ash"))                            # (nothing of it is parted)
                self.keeps = keeps
            elif c == "\\":
                gone = self.cut(i)
                more = ["" if gone else text[i + 1:min(i + 2, b)] or c]                            # (with nothing behind it, it is that)
                more = self.as_quoted(more, False) if self.keeps or self.globs else more
                i = gone or self.over(i)
            elif c == "'":
                i, more = self.single(i + 1, b)
                more = self.as_quoted(more)
            elif c == '"' or c == "$" and text.startswith('"', i + 1) and not self.reads_as("dash", "ash"):
                at = i + 1 + (c == "$")
                i, more = self.quoted(at, b, deep)
                more = self.as_quoted(more, not self.had_list or more == [""] and _LIST_ALONE_RE.fullmatch(text, at, max(i - 1, at)) is None
                                      and self.reads_as("dash", "ash"))                            # ("$@" without any item is no word at all)
            elif c == "$" and text[i + 1:i + 2] in ("'", '"') and self.reads_as(*("dash",) if text[i + 1] == "'" else ("dash", "ash")):
                i, more = i + 1, ["$"]
            elif c == "$" and text.startswith("'", i + 1):
                end = _end_of_ansi(text, i + 2, b)
                more = self.as_quoted([self.ansi(self.got(i + 2, end))])
                i = end + 1 if end < b else -1
            elif c == "$" or c == "`":
                i, more = self.dollar(i, b, deep, False, twice)
                more = self.in_parts(more)
            elif c == "{":
                more, i = ["{"], i + 1
            else:
                plain = _PLAIN_RE.match(text, i, b) if len(ends) > 2 else None
                end = plain.end() if plain else i + 1
                if self.st is not None and end - 1 > i and text[end:end + 1] == "(" and text[end - 1] in "@+!":
                    end -= 1                                        # (a@(b|c): that sign begins the pattern)
                if self.st is not None and (at := text.find("~", i + 1, end)) > 0:
                    end = at
                glob = glob or c in "?*["
                more = [text[i:end]]
                i = end
            if i < 0:                                               # no end of it on this line
                return [([[HOLE]], False)], b
            pieces.append(more)
        return [(pieces, glob)], min(i, b)

    def home(self, who: str) -> Optional[str]:
        """The folder for which ~ stands, or ~who. None: the sign stays there as it is"""
        st = self.st
        assert st is not None
        if who:
            return _HOMES_OF.get(who, jh_filters.OF_OTHERS + who)
        if "HOME" in st.now:
            return st.now["HOME"]
        if "HOME" in st.none and self.reads_as("dash", "ash"):      # (unset HOME: a bash asks the machine)
            return None
        some = self.base.get("HOME")
        return some[0] if some and len(some) == 1 else jh_filters.HOMELY

    def home_at(self, i: int, b: int, begin: int, ends: str) -> Optional[Tuple[str, int]]:
        """The ~ that stands there: what stands for it, and where the text goes on behind it and the name of a user. None: it is a letter like any other"""
        text = self.text
        if self.homeless:
            return None
        sets = self.as_one == 2 if self.colons is None else self.colons                             # a=~, a=b:~ (and to bash echo a=~ as well)
        if i > begin:
            m = None if self.as_one or len(ends) < 3 or self.colons is not None else _NAME_SETS_RE.match(text, begin, i)
            if not (text[i - 1] == ":" and (sets or m is not None) or m is not None and m.end() == i):
                return None
            if not sets and (self.by_the_book() or self.reads_as("dash", "ash")):
                return None
            sets = True
        elif self.inside and len(ends) > 2:                         # (a{~,b}: the word has begun before that)
            return None
        end = _USER_RE.match(text, i + 1, b).end()                  # type: ignore[union-attr]
        if text[end:end + 1] == "{" and end < b and len(ends) > 2 and not self.as_one and not self.reads_as("dash", "ash"):
            return HIDDEN, end                                      # (~{root,bin}: two homes)
        if end < b and text[end] not in ends and text[end] != "/" and not (text[end] == ":" and (sets or not self.reads_as("dash", "ash"))):
            return None
        who = text[i + 1:end]
        if who[:1] in ("+", "-") or who[:1].isdigit():              # (~+ is where the shell is, ~- where it was before, ~1 where it was put: to bash alone)
            if self.reads_as("dash", "ash"):
                return None
            return (self.where_it_is() or HOLE if who.lstrip("+") in ("", "0") and not sets else HOLE), end
        home = self.home(who)
        return None if home is None else (home, end)

    def of_word(self, word: List[Union[str, Span]], deep: int, ends: str, begun: bool) -> Tuple[List[Values], bool]:
        """What the pieces of one of the words come to that {a,b} makes: signs, and places in the text"""
        said = [one if isinstance(one, str) else self.text[one[0]:one[1]] for one in word]
        if any(map(_ENDS_IN_NAME_RE.search, said[:-1])):            # ({$a,b}c: that is $ac)
            inner = self.part("".join(said))
            inner.keeps, inner.in_list, inner.globs = self.keeps, self.in_list, self.globs
            out = inner.worked(0, len(inner.text), deep + 1, ends, False)[0][0]
            self.takes(inner)
            return out
        pieces: List[Values] = []
        glob, inside = False, self.inside
        for one in word:
            if isinstance(one, str):
                pieces.append([one])
            else:
                self.inside = begun or bool(pieces)
                more, some = self.worked(one[0], one[1], deep + 1, ends, False)[0][0]
                self.inside = inside
                pieces, glob = pieces + more, glob or some
        return pieces, glob

    def joined(self, pieces: List[Values]) -> Values:
        """Each text that can be made of one of each piece"""
        self.count[0] += len(pieces)
        if len(pieces) == 1 and len(pieces[0]) == 1:
            values = pieces[0]
            if len(values[0]) > LONGEST:
                self.too_long_word(pieces)
                return [jh_filters.beyond(values[0])]
            self.count[0] += len(values[0]) >> 4
            return [values[0]]
        # (each text is held as the one that it goes on from and its last piece, with its length and whether something is in it that nobody knows, and is
        # written out at the end: of ten thousand pieces with eight values each, each text was copied at its whole length thirty-two times for each piece)
        pieces = _first_what_matters(pieces, self.count)
        rows: List[Any] = [(None, "", 0, False)]
        for one, group in itertools.groupby(pieces, _is_one):
            some = list(group)
            if one and sum(len(piece[0]) for piece in some) > LONGEST:                             # (thousands of $A of a thousand signs: not put together at all)
                self.too_long_word(pieces)
                return [HOLE if rows[0][3] or any(HOLE in piece[0] or BROUGHT in piece[0] for piece in some) else HIDDEN]
            for more in ([["".join([piece[0] for piece in some])]] if one else some):
                sized = [(m, len(m), HOLE in m or BROUGHT in m) for m in more]
                rows = list(itertools.islice(((row, m, row[2] + size, row[3] or holds) for row in rows for m, size, holds in sized), _MOST * 4))
                if rows[0][2] > LONGEST:
                    self.too_long_word(pieces)
                    return [HOLE if rows[0][3] else HIDDEN]
        self.count[0] += sum(row[2] for row in rows) >> 4
        if any(row[2] > LONGEST for row in rows):
            self.too_long_word(pieces)
        return [_in_full(row) if row[2] <= LONGEST else HOLE if row[3] else HIDDEN for row in rows]

    def cut_short(self, texts: Sequence[str], changed: Sequence[str]) -> None:
        """A loop that is not followed to its end: what the run holds at that moment says nothing any more of what the turns that are not followed
        would have made of it. Where a key stands in it cut short, which such a turn can make whole, the file is named. And a download command in a
        name that the loop itself changed is kept in mind: handed()"""
        self.count[0] += (len(texts) >> 3) + len(changed)
        if not self.count[1]:
            self.count[1] |= any(cut_key_in(text) for text in texts)
        if self.st is not None:
            for text in changed:
                if len(self.st.left) < 8 and text not in self.st.left and loads_in(text):
                    self.st.left.append(text)

    def others_of(self, begin: int) -> List[str]:
        """The arrays of which an item was read by its place since this step: all their items. A loop that is not followed to its end can be given
        the others in its other turns. (Not a single sign: a letter out of an alphabet, as in element())"""
        out: List[str] = []
        for name, at in self.st.read_at.items() if self.st is not None else ():
            if at > begin:
                for items in dict.values(self.row_of(name) or {}):
                    out += [item for item in items if len(item) > 1]
        return out

    def not_followed(self, texts: Sequence[str]) -> None:
        """What a limit of count cut off - the items of a list behind the thousandth, what the turns of a loop that are not followed would have been
        given - says nothing any more. Where one of them can matter to a rule, the file is named"""
        for text in texts:
            if self.count[1]:
                break
            self.count[0] += 1 + (len(text) >> 6)
            self.count[1] |= asked_in(text) > 0

    def too_long_word(self, pieces: List[Values]) -> None:
        """A word that is longer than is followed becomes a mark. Where one of its pieces can matter to a rule, the file is named"""
        if not self.count[1] and any(asked_in(value) for piece in pieces for value in piece[:_MOST]):
            self.count[1] |= 1

    def not_counted(self, i: int, end: int) -> None:
        """More words than are followed: what $((i++)) and ${a:=b} set in them, nobody worked out"""
        if self.st is None:
            return
        names = re.findall(r"\$\{([A-Za-z_]\w*):?=", self.text[i:end])
        at = self.text.find("$((", i, end)
        while at >= 0:
            stop = self.closing(at + 1, end, "(", ")")
            names += jh_filters.sets_of(self.text[at + 3:stop])
            at = self.text.find("$((", at + 3, end)
        for name in dict.fromkeys(names):
            name, _, key = name.partition("[")
            try:
                self.assign(name, key[:-1] if key else None, "=", HIDDEN, "")
            except (ValueError, Fails, Leave):
                pass

    def spread(self, i: int, b: int, begin: int) -> Tuple[Optional[List[List[Union[str, Span]]]], int]:
        """c{u,x}rl: what the rest of a word that stands here becomes, before anything else in it is looked at. None: no { } of it makes words"""
        end = b
        if self.st is not None and self.st.opts.get("B") is False:  # (set +B)
            return None, b
        try:
            end = min(Parser(self, i, b).ends(i), b)
            words = self.braces(i, end, 0, self.ends_of_braces(i, end), begin)
        except Odd:
            return None, b
        except Enough:
            return [], end
        return words if len(words) > 1 or words[0] != [(i, end)] else None, end

    def braces(self, a: int, b: int, deep: int, ends: Mapping[int, Tuple[int, int]], begin: int = -1) -> List[List[Union[str, Span]]]:
        """The words that this part of the text becomes: the first { } in it that has a , or a .. of its own, with each of the words that the rest becomes"""
        text, i, begin = self.text, a, begin if begin >= 0 else a
        if deep > 60:
            raise Enough
        while True:
            i = self.to_sign(i, b, "{", begin)
            if i < 0:
                return [[(a, b)]]
            end, stop = ends.get(i, (b, -1))
            if end < b and (stop >= 0 or _SEQ_LIKE_RE.match(text, i + 1, end + 1)):
                break
            i += 1
        rows: List[List[Union[str, Span]]] = []
        at = i + 1
        while stop >= 0:
            rows += self.braces(at, stop, deep + 1, ends)
            at = stop + 1
            stop = self.to_sign(at, end, ",")
        if rows:
            rows += self.braces(at, end, deep + 1, ends)
        else:
            some = self.sequence(text[i + 1:end])
            if some is None and end + 1 == b:
                return [[(a, b)]]
            rows = [[one] for one in some] if some is not None else [[(i, end + 1)]]
        rest = self.braces(end + 1, b, deep + 1, ends) if end + 1 < b else [[]]
        if len(rows) * len(rest) > _MOST_WORDS:
            raise Enough
        self.count[0] += len(rows) * len(rest)
        head: List[Union[str, Span]] = [(a, i)] if i > a else []
        return [head + row + more for row in rows for more in rest]

    def signs(self, i: int, b: int) -> Iterator[Tuple[int, str]]:
        """Each { } , and .. that stands in no quotes and in no other brackets, and each ${"""
        text = self.text
        while i < b:
            self.count[0] += 1
            c = text[i]
            if c == "\\":
                i += 2
            elif c in "'`":
                i += 1
                while i < b and text[i] != c:
                    i += 1 + (text[i] == "\\" and c == "`")
                i += 1
            elif c == '"':
                i += 1
                while i < b and text[i] != '"':
                    i = self.closing(i + 1, b, "(", ")") + 1 if text.startswith("$(", i) else i + 1 + (text[i] == "\\" or text.startswith("${", i))
                i += 1
            elif c == "$" and text[i + 1:i + 2] == "{":
                yield i, "{"
                i += 2
            elif c in "$<>" and text[i + 1:i + 2] == "(":
                i = self.closing(i + 1, b, "(", ")") + 1
            else:
                if c in "{}," or c == "." and text[i + 1:i + 2] == "." and i + 2 < b and text[i + 2] != "}":
                    yield i, c
                i += 1

    def to_sign(self, i: int, b: int, sign: str, a: int = -1) -> int:
        """Where the next of these signs stands, { or a comma, that is not between a { and its }; or -1"""
        text, level = self.text, 0
        for at, c in self.signs(i, b):
            if c == sign and not level and text[at] == c:
                if c == "{" and (at == a or text[at - 1] in " \t\n") and (at + 1 == b or text[at + 1] in " \t\n}"):
                    continue                                        # (a {} at the beginning of a word is that)
                return at
            level += (c == "{") - (c == "}" and level > 0)
        return -1

    def ends_of_braces(self, i: int, b: int) -> Dict[int, Tuple[int, int]]:
        """For each { of a word the } that ends it, and the first comma that is its own (or -1). It ends at the first } that is not of another { in
        it and has a comma or a .. of its own before it: a{b}c,d} is one, too. In one walk for all of them, or {{{{{{ would take for ever"""
        out: Dict[int, Tuple[int, int]] = {}
        first: Dict[int, int] = {}
        around: List[List[List[int]]] = [[[], [], []]]              # those that are open yet, by how many { are open in them: with nothing of their own so far, with .., and with a comma
        for at, c in self.signs(i, b):
            without, dotted, having = around[-1]
            if c == "{":
                around.append([[at], [], []])
            elif c == "}":
                out.update((one, (at, first.get(one, -1))) for one in dotted + having)
                around[-1] = [without, [], []]
                if len(around) > 1:
                    around.pop()
                    less, more = sorted((without, around[-1][0]), key=len)
                    more += less
                    around[-1][0] = more
            elif c == ".":
                dotted += without
                without.clear()
            else:
                first.update((one, at) for one in without + dotted)
                having += without + dotted
                without.clear()
                dotted.clear()
        return out

    def sequence(self, said: str) -> Optional[List[str]]:
        """{1..3}, {a..e..2}, or None: it is none"""
        seq = _SEQ_RE.fullmatch(said)
        if seq is None:
            return None
        x, y = (int(seq.group(1)), int(seq.group(2))) if seq.group(1) else (ord(seq.group(3)), ord(seq.group(4)))
        by = abs(int(seq.group(5) or 1)) or 1
        if max(abs(x), abs(y), by) > 0x7fffffffffffffff:
            return None
        some = range(x, y + (1 if y >= x else -1), by if y >= x else -by)
        if abs(y - x) // by >= _MOST_WORDS or not seq.group(1) and any(not chr(n).isalpha() for n in some):
            return [HIDDEN]                                         # (too many to follow; {a..C}: the signs between the letters, and what a \ of them does)
        self.count[0] += len(some)
        if not seq.group(1):
            return [chr(n) for n in some]
        wide = max(len(seq.group(1)), len(seq.group(2))) if any(re.match(r"-?0\d", one) for one in seq.group(1, 2)) else 0
        return ["%0*d" % (wide, n) if wide else str(n) for n in some]

    def single(self, i: int, b: int) -> Tuple[int, Values]:
        """What stands in '...': as it is written, but for what the format puts in"""
        text = self.text
        rows: List[Any] = [(None, "")]                              # (as in joined(): each goes on from another, and is written out at the end)
        end = dollar = angle = -2
        while self.refers:
            if end == -2 or 0 <= end < i:                           # (the quote that ends it is looked for once, and again only behind a reference that it
                end = text.find("'", i, b)                          # stood in: a long row of references looked for it from each. So are the next $ and <<)
                dollar = angle = -2
            last = end if end >= 0 else b                           # (no further than that quote: the rest of the text was looked through for each)
            if dollar == -2 or 0 <= dollar < i:
                dollar = text.find("$", i, last)
            if angle == -2 or 0 <= angle < i:
                angle = text.find("<<", i, last)
            at = min((x for x in (dollar, angle) if x >= 0), default=-1)
            if at < 0:
                break
            self.count[0] += 1
            if self.twice and text.startswith("$$", at):
                stop, more = at + 2, ["$"]
            else:
                stop, more = self.reference(at, b) or (at + 1, [text[at]])
            before = self.raw(i, at)
            some = [before + m for m in more]
            rows = list(itertools.islice(((row, m) for row in rows for m in some), _MOST * 4))
            i = stop
        if end == -2 or 0 <= end < i:
            end = text.find("'", i, b)
        if end < 0:
            return -1, [HOLE]
        rest = self.raw(i, end)
        return end + 1, [_in_full(row) + rest for row in rows]

    def quoted(self, i: int, b: int, deep: int, end: str = '"') -> Tuple[int, Values]:
        """What stands in "...", or in the lines of a here-document, which no sign ends"""
        text, pieces = self.text, []                                # type: str, List[Values]
        was, self.in_list = self.in_list, False
        late: List[Tuple[int, Values]] = []                         # ${a[*]^} before a list in the same quotes: where it stands, and what it is then
        try:
            return self.quoted_on(i, b, deep, end, pieces, late)
        finally:
            self.had_list, self.in_list = self.in_list, was

    def quoted_on(self, i: int, b: int, deep: int, end: str, pieces: List[Values], late: List[Tuple[int, Values]]) -> Tuple[int, Values]:
        text = self.text
        while i < b and text[i] != end:
            self.count[0] += 1
            c = text[i]
            twice = c == "$" and self.twice and text[i + 1:i + 2] == "$"
            i += twice
            if c == "$" and LIST_RE.match(text, i, b) and not text.startswith(("${!@}", "${!*}"), i):
                self.in_list = True
            if c == "\\" and i + 1 < b:
                gone = self.cut(i)
                more = ["" if gone else text[i + 1] if text[i + 1] in "$`\\" + end else text[i:i + 2]]
                i = gone or self.over(i)
            elif self.refers and not twice and c in "$<" and (put := self.reference(i, b)) is not None:
                i, more = put
            elif c == "$" and (m := _ALL_RE.match(text, i, b)) and (items := self.items_of(m.group(1) or "@", m.group(1))) is not None:
                i, more = m.end(), [self.side_by_side(items)]       # "$@": each of them a word of its own
            elif c in "$`":
                self.as_words = None
                star = c == "$" and _STAR_RE.match(text, i, b) is not None
                i, more = self.dollar(i, b, deep, True, twice)
                if star and self.as_words is not None and not self.in_list:
                    late.append((len(pieces), self.as_words))
                self.as_words = None
            else:
                stop = i + 1
                while stop < b and text[stop] not in "\\$`" + end and not (self.refers and text[stop] == "<"):
                    stop += 1
                more = [self.raw(i, stop)]
                i = stop
            pieces.append(more)
        if i >= b and end:
            return -1, [HOLE]
        for at, form in late if self.in_list else ():                # (the list came behind it)
            pieces[at] = form
        return i + 1, self.joined(pieces)

    def side_by_side(self, items: Values) -> str:
        """The items of "$@": each of them is a word, be it empty"""
        return SPLIT.join(item or EMPTY for item in items) if self.st is not None else SPLIT.join(items)

    def items_as(self, items: Values, each: bool, quoted: bool, how: str = "") -> str:
        """The items of ${a[@]} (`each`) or ${a[*]}, one behind the other. `how`: the sign of what is done with them, ${a[@]#b}, ${a[*]:1}, ${!a[@]}"""
        if quoted and (each and not (how and self.as_one == VALUE) or how and not each and self.in_list):
            return self.side_by_side(items)                         # ("$@ ${a[*]^}": beside a list in the same quotes, each of these is a word too)
        if quoted and how and not each:
            self.as_words = [self.side_by_side(items)]
        return self.between(not each, how).join(items)

    def dollar(self, i: int, b: int, deep: int, quoted: bool = False, only: bool = False) -> Tuple[int, Values]:
        """What begins with a dollar or a backtick at i. `only`: another dollar of the format's has been passed over"""
        was, self.in_quotes = self.in_quotes, quoted
        try:
            return self.expansion(i + (self.twice and not only and self.text.startswith("$$", i)), b, deep, quoted)
        finally:
            self.in_quotes = was

    def between(self, star: bool, how: str = "") -> str:
        """What stands between the items of $* and ${a[*]}: the first sign of IFS; where IFS is empty nothing in quotes and in a value, and elsewhere
        each is a word. Between those of $@ and ${a[@]} the same, where words are parted; in a value a blank, but in x="${a[@]:1}" and x=${a[@]#b}
        the first sign of IFS. In the lines of a here-document a blank, but for ${a[*]}"""
        held = self.st.now.get("IFS") if self.st is not None else None
        if held is None or HOLE in held or HIDDEN in held or BROUGHT in held:
            return " "
        if self.as_one == LINES and (how or not star):
            return " " if held or not star else ""
        if self.as_one == VALUE and not star and not how and held[:1] != " " and self.reads_as("dash", "ash"):
            return held[:1]
        if star:
            return held[:1] if held or self.in_quotes or self.as_one else SPLIT
        if self.as_one:
            return held[:1] or " " if self.as_one == VALUE and how and (self.in_quotes or how in "#%") else " "
        return held[:1] or SPLIT

    def expansion(self, i: int, b: int, deep: int, quoted: bool) -> Tuple[int, Values]:
        text = self.text
        if self.count[0] > _MOST_STEPS:
            return b, [HOLE]
        if text[i] == "`":
            end = i + 1
            while end < b and text[end] != "`":
                end += 1 + (text[end] == "\\")
            if end >= b:
                return b, [HOLE]
            if "\\" not in text[i + 1:end]:
                return end + 1, self.output(i + 1, end, deep)
            return end + 1, self.of_text(re.sub(r"\\([`\\$\n])", lambda m: m.group(1).strip("\n"), self.got(i + 1, end, True)), (i + 1, end))     # (a line goes on,
            # between ' ' too)
        if text.startswith("$((", i):
            end = self.closing(i + 1, b, "(", ")")
            if self.st is not None and self.remark(i + 2, end):
                raise Fails
            if text[end - 1:end] == ")" and (self.is_sum(i + 3, end - 1) or self.st is not None and end < b and self.reads_as("dash", "ash")):
                return end + 1, [self.summed(text[i + 3:end - 1], i + 3)]
        if text.startswith("$[", i) and (self.lang != "yaml" or not text.startswith("$[[", i)) and not self.reads_as("dash", "ash"):         # ($[[ a ]] of GitLab: filled in before a shell reads it)
            end = self.closing(i + 1, b, "[", "]")
            return end + 1, [self.summed(text[i + 2:end], i + 2)]
        if text.startswith("$(", i):
            end = self.closing(i + 1, b, "(", ")")
            if self.lang == "yaml" and (held := self.known(text[i + 2:end])):                      # (a pipeline of Azure)
                return end + 1, held
            return end + 1, self.output(i + 2, end, deep)
        if text[i:i + 2] == "${" and text[i + 2:i + 3] in RUNS_HERE:
            if self.st is not None and (self.reads_as("dash", "ash") or not self.from_on(53) or self.ends_with_brace(i + 1, b) < 0):
                return self.end_of_expansion(i + 1, b, quoted and (self.st.kind != "bash" or self.by_the_book()), True) + 1, self.no_such(False)
            end, reply = self.closing(i + 1, b, "{", "}"), text[i + 2] == "|"
            if self.st is not None:
                return end + 1, [self.text_here(i + 2 + reply, end, reply)]
            if deep >= _DEEP and end >= b:                          # (nothing closes it: no shell runs what stands there)
                return b, [HOLE]
            values = self.output(i + 2 + reply, end, deep)          # (what it leaves in REPLY, the runs know)
            return end + 1, values if not reply else [HOLE]
        if text.startswith("${", i):
            end = self.closing(i + 1, b, "{", "}", quoted)
            spot, self.spot = self.spot, (i + 2, end)
            try:
                return end + 1, self.parameter(self.raw(i + 2, end), quoted)
            finally:
                self.spot = spot
        m = _NAME_RE.match(text, i + 1, b)
        if m is None:
            return i + 1, ["$"]
        return m.end(), self.value(m.group())

    def can_close(self, i: int, b: int) -> bool:
        """Is there a } for the ${ command; } that begins at i, and one for each of those that it stands in?"""
        ends = closings(self.text)["${"]
        return "\\\n" in self.text or bisect.bisect_left(ends, b) - bisect.bisect_left(ends, i) >= max(self.brace_depth, 1)

    def ends_with_brace(self, i: int, b: int) -> int:
        """Where ${ echo a; } closes whose bracket stands at i, as bash reads that; -1: nothing closes it"""
        if (i, b) not in self.brace_ends:
            self.brace_depth += 1
            try:
                self.brace_ends[i, b] = Parser(self, i + 1 + (self.text[i + 1] == "|"), b, "bash").to_brace() if self.can_close(i, b) else -1
            except Odd:
                self.brace_ends[i, b] = -1
            except Enough:
                self.brace_ends[i, b] = self.end_of_expansion(i, b, False)
            finally:
                self.brace_depth -= 1
        return self.brace_ends[i, b]

    def has_odd(self, i: int, end: int) -> bool:
        """Does an odd ${a"} begin between these two, one with a ' in it, or a sum with a sign in it that is not the same to all: $((a")), $((a) b))?"""
        if self.odd_at is None:
            self.odd_at = sorted([m.start() + 1 for m in _ODD_NAMES_RE.finditer(self.text)] + _with_quotes(self.text) +
                                 [m.start() + 1 for m in re.finditer(r"\$\(\(", self.text) if _PLAIN_SUM_RE.match(self.text, m.start()) is None])
            self.count[0] += len(self.text) >> 4
        at = bisect.bisect_left(self.odd_at, i) if self.odd_at else 0
        return at < len(self.odd_at) and self.odd_at[at] <= end

    def end_by_sh(self, i: int, b: int, quoted: bool, kind: str) -> int:
        """Where ${ ... } closes whose bracket stands at i, as dash and busybox read that; b: nowhere"""
        text = self.text
        i, plain, done = behind_sign(self.text, i, b, kind, quoted)
        due = [("}", plain)]                                        # what closes that which is open, and is a ' a sign like others in there
        while i < b and not done:
            self.count[0] += 1
            m = _NO_SIGN_BY_SH_RE.match(text, i, b)
            if m is not None:
                self.count[0] += m.end() - i >> 6
                i = m.end()
            c, x = text[i:min(i + 1, b)], text[i + 1:min(i + 2, b)]
            if c == "$" and x in ("{", "[") and self.lang == "yaml" and (m := self.reference_at(i, b)):
                i = m.end()
            elif c == due[-1][0]:
                due.pop()
                if not due:
                    return i
                i += 1
            elif c == '"':
                due.append((c, True))
                i += 1
            elif c == "'" and not due[-1][1]:
                i = text.find(c, i + 1, b) + 1 or b
            elif c == "`" or c == "$" and x == "'" and kind == "ash" and not due[-1][1]:
                i += 1 + (c == "$")
                while i < b and text[i] != ("`" if c == "`" else "'"):
                    i += 1 + (text[i] == "\\")
                i += 1
            elif c == "$" and x == "{":
                i, plain, closed = behind_sign(text, i + 1, b, kind, due[-1][1])
                if not closed:
                    due.append(("}", plain))
                i += closed
            elif c == "$" and x == "(":
                i = self.closing(i + 1, b, "(", ")", False, kind) + 1
            else:
                i = self.over(i) if c == "\\" else i + 1
        return min(i, b)

    def end_of_sum(self, i: int, b: int, kind: str) -> int:
        """Where $(( ... )) closes whose first bracket stands at i, as dash and busybox read that: with the first )) that stands in no bracket of its own. A
        quote is a sign like others in there, and so is a ) alone. b: nowhere"""
        text, at, due = self.text, i + 2, [(i, 0)]                  # (the sums that are open here: where each begins, and how many brackets are open in it)
        while at < b:
            self.count[0] += 1
            m = _NO_SIGN_IN_SUM_RE.match(text, at, b)
            if m is not None:
                self.count[0] += m.end() - at >> 6
                at = m.end()
            c, x = text[at:min(at + 1, b)], text[at + 1:min(at + 2, b)]
            if c == "$" and x in ("{", "[") and self.lang == "yaml" and (m := self.reference_at(at, b)):
                at = m.end()
            elif c == "`":
                at += 1
                while at < b and text[at] != "`":
                    at += 1 + (text[at] == "\\")
                at += 1
            elif c == "$" and x == "{":
                at = self.end_by_sh(at + 1, b, True, kind) + 1
            elif c == "$" and text[at + 1:min(at + 3, b)] == "((":
                due.append((at + 1, 0))
                at += 3
            elif c == "$" and x == "(":
                at = self.closing(at + 1, b, "(", ")", False, kind) + 1
            elif c == "(" or c == ")" and due[-1][1]:
                due[-1] = due[-1][0], due[-1][1] + (1 if c == "(" else -1)
                at += 1
            elif c == ")" and x == ")":
                begin, _ = due.pop()
                self.far[begin, b, kind] = at + 1
                if not due:
                    return at + 1
                at += 2
            else:
                at = self.over(at) if c == "\\" else at + 1
        for begin, _ in due:
            self.far[begin, b, kind] = b
        return b

    def closing(self, i: int, b: int, opens: str, closes: str, quoted: bool = False, kind: Optional[str] = None) -> int:
        """Where the bracket closes that opens at i. `kind`: to which shell (None: to the one that runs; "": to any of them, and first as bash has it; "book":
        to a bash that keeps to the standard)"""
        if kind is None:
            kind = "" if self.st is None else "book" if self.st.kind == "bash" and self.by_the_book() else self.st.kind
        if opens not in "({" or opens == "(" and self.text[i - 1:i] not in ("$", "<", ">", "="):
            return self.closes_at(i, b, opens, closes, quoted, "")
        end = self.closes_at(i, b, opens, closes, quoted, "")
        if not self.has_odd(i, end) or not kind and end < b:
            return end
        ends = [self.closes_at(i, b, opens, closes, quoted, one) for one in ((kind,) if kind else ("dash", "ash"))]
        return min(ends) if kind in ("", "dash", "ash") or ends[0] < b else end

    def closes_at(self, i: int, b: int, opens: str, closes: str, quoted: bool, kind: str) -> int:
        """And this, as this one shell has it; "": where no odd ${a"} stands in it"""
        if opens == "{" and kind in ("dash", "ash"):
            return self.end_by_sh(i, b, quoted, kind)
        if opens == "{" and self.text[i + 1:i + 2] in RUNS_HERE:
            end = self.ends_with_brace(i, b)
            return end if end >= 0 else self.end_of_expansion(i, b, False)
        if opens == "{":                                            # ("${a:-it's}": a sign to sh, and to bash the beginning of a text, which ends somewhere)
            end = self.end_of_expansion(i, b, kind == "book" and quoted and TAKES_PATTERN_RE.match(self.text, i, b) is None, False, kind == "book", quoted)
            if kind or not quoted or self.text.find("'", i, end) < 0:
                return end
            by_sh = self.end_by_sh(i, b, True, "dash")
            return by_sh if by_sh < b and (self.by_sh or end >= b) else end
        if opens == "(" and (i, b, kind) in self.far:
            return self.far[i, b, kind]
        if kind in ("dash", "ash") and self.text.startswith("$((", i - 1):
            return self.end_of_sum(i, b, kind)
        end = self.counted(i, b, opens, closes, kind)
        before = self.text[i - 1:i] if i else ""
        if opens != "(" or before not in ("$", "<", ">", "=") or self.text[i + 1:i + 2] == "(" or not kind and _NOT_COUNTED_RE.search(self.text, i, end) is None and \
                (before != "=" or _BRACKET_IN_ITEM_RE.search(self.text, i, end + 1) is None):
            return end
        try:                                                        # $(case a in b) c;; esac), $(cat <<E), a=(b # don't): what stands in there says where it ends
            parser = Parser(self, i + 1, b, "bash" if kind == "book" else kind, World(book=kind == "book"))
            end = parser.to_end_of_row() if before == "=" else parser.to_bracket()
        except (Odd, Enough):
            if kind in ("dash", "ash") and parser.endless:          # ($(a "$(( b ); c)"): to these a sum begins there that nobody closes, and so
                end = b                                             # nobody closes what it stands in)
        self.far[i, b, kind] = end
        return end

    def end_of_expansion(self, i: int, b: int, signs: bool, by_others: bool = False, by_book: bool = False, quoted: bool = False) -> int:
        """Where ${ ... } closes whose bracket stands at i. A { alone opens nothing in there. `signs`: a ' of its own is a sign like others. `by_others`: to a
        shell that knows no ${ a; }. `by_book`: to a bash that keeps to the standard; `quoted`: and it stands between double quotes"""
        text, due, quotes = self.text, [("}", signs)], 0            # what is open: what closes it, and is a ' a sign like others in there. And how many " there are
        i += 1
        m = _ITEM_BEGINS_RE.match(text, i, b)
        if m is not None:                                           # ${a[b}c]}: what stands in the brackets behind a name closes nothing
            close = self.closing(m.end() - 1, min(b, m.end() + 400), "[", "]")
            first = text.find("}", i, close)
            if first >= 0 and close < min(b, m.end() + 400) and (signs or _ENDS_WORD_RE.search(text, first, close) is None):
                i = close + 1
        while i < b:
            self.count[0] += 1
            m = _NO_SIGN_RE.match(text, i, b)
            if m:
                self.count[0] += m.end() - i >> 6
                i = m.end()
            c, x = text[i:i + 1], text[i + 1:i + 2]
            if c == "$" and x in "{[" and self.lang == "yaml" and (m := self.reference_at(i, b)):                              # ${a:-${{ env.B }}}
                i = m.end()
            elif c == due[-1][0] and i < b:
                quotes -= due.pop()[0] == '"'
                if not due:
                    return i
                i += 1
            elif c == '"':
                due.append((c, True))
                quotes += 1
                i += 1
            elif c == "'" and not due[-1][1]:
                i = text.find(c, i + 1, b) + 1 or b
            elif c == "`" or c == "$" and x == "'" and due[-1][0] != '"' and not (by_book and due[-1][1]):
                i += 1 + (c == "$")
                while i < b and text[i] != ("`" if c == "`" else "'"):
                    i += 1 + (text[i] == "\\")
                i += 1
            elif c == "$" and x == "{" and (by_others or text[i + 2:i + 3] not in RUNS_HERE or not self.can_close(i + 1, b)):
                due.append(("}", by_book and (quoted or quotes > 0) and TAKES_PATTERN_RE.match(text, i + 1, b) is None))
                i += 2
            elif c == "$" and x in ("(", "{"):
                i = self.closing(i + 1, b, x, ")" if x == "(" else "}") + 1
            else:
                i = self.over(i) if c == "\\" else i + 1
        return b

    def counted(self, i: int, b: int, opens: str, closes: str, kind: str = "") -> int:
        depth, quote = 0, ""
        text = self.text
        while i < b:
            self.count[0] += 1
            c = text[i]
            if c == "\\" and quote != "'":
                i += 1
            elif c == "$" and kind and quote != "'" and text.startswith("{", i + 1):                # ($(( ${a"} )): as that shell reads it)
                i = self.end_by_sh(i + 1, b, quote != "", kind)
            elif c == "`" and quote != "'":                         # (`(`: what stands in there counts for nothing)
                i += 1
                while i < b and text[i] != "`":
                    i += 1 + (text[i] == "\\")
            elif quote:
                quote = "" if c == quote else quote
            elif c in "'\"":
                quote = c
            elif c == opens:
                depth += 1
            elif c == closes:
                depth -= 1
                if not depth:
                    return i
            i += 1
        return b

    # -- ${a...} --------------------------------------------------------------------------------------------------------------

    def held(self, name: str) -> Optional[Values]:
        """What a variable can be, or None when nothing says it; no value at all: in this run there is certainly no such name"""
        st = self.st
        if st is not None and st.refs:                              # (declare -n: one more name for another)
            name = self.real(name)
        if st is not None and name in st.lent:                      # (set by the one who started this shell, and not exported: only there if it was there before)
            st.worlds.add("own")
            st.asked += 1
        if st is not None and (name in _OF_BASH and self.reads_as("dash", "ash") or name in _ONLY_IN_DASH and self.reads_as("dash")):
            return [st.now[name]] if name in st.now else []         # (a name like any other, there)
        if st is not None and name in st.none and (name in _ANY or name in _NOT_FOLLOWED):         # (unset RANDOM: from then on a name like any other)
            return [st.now[name]] if name in st.now else []
        plain = st is not None and name == "LINENO" and self.reads_as("dash")                      # (a name like any other there)
        if st is not None and name == "LINENO" and not plain and name not in st.now and st.at_words is not None:
            text, a, b = st.at_words
            if "\n" not in text[a:b]:                               # (where these are more than one line, one version says the first of them, and one the last)
                return [str(bisect.bisect_left(_line_ends(text), a) + 1)]
        if name in _NOT_FOLLOWED and not plain or st is not None and name in st.haunted:           # (made of constants alone, and not worked out here)
            return [HIDDEN]
        if name in _ANY and not plain:
            return None
        if st is not None:                                          # (in a run: what it is at this moment)
            if name == "_" and self.reads_as("dash", "ash"):        # (no more than a name, and whoever starts the shell has set it)
                return [st.now[name]] if name in st.now else None
            if name in ("PS1", "PS2", "PS4") and name not in st.now and self.reads_as("dash", "ash"):
                return [HIDDEN]
            if name == "_":                                         # (the last word of the command before; at first, what started the shell)
                return None if st.last is None else [st.last]
            if name in ("0", "BASH_ARGV0"):                         # (what the shell is called)
                return None if st.zero is None else [st.zero]
            if name == "-":                                         # (the letters of how the shell is set)
                if "$-" not in st.opts and self.reads_as("dash", "ash"):
                    on = [c for c in ORDER if st.opts.get(c) and c != "m"]                         # (set -m: "can't access tty")
                    return [HIDDEN] if len(on) > 1 or None in st.opts.values() else ["".join(on)]
                states = [st.opts.get(c, c in "hB") for c in ORDER]
                if "$-" in st.opts:                                 # (whoever starts the shell there knows them, and they are always the same)
                    return [HIDDEN]
                return None if None in states else ["".join(c for c, on in zip(ORDER, states) if on)]
            if name in st.now:
                return [st.now[name]]
            if name in ("OPTIND", "OPTERR"):
                return ["1"]
            if st.args is not None and (jh_sed.plain_digits(name) or name in ("@", "*", "#")):
                if st.guess and st.held_args is st.begun_args and (name in ("@", "*", "#") or int(name) > len(st.args)):
                    st.assumed += 1                                 # (the script itself can have been given one)
                far = first_several(st.args) if st.world.several else -1
                if far >= 0 and (name == "#" or jh_sed.plain_digits(name) and int(name) > far + 1):                                      # (f $a b: it can be several words)
                    return [HOLE] if name != "#" and int(name) <= far + st.args[far].least else [HIDDEN]                              # type: ignore[attr-defined]
                spilled = next((i for i, one in enumerate(st.args) if HIDDEN in one), None)       # set -- $(od ...) b: how many words, nobody followed
                if jh_sed.plain_digits(name):
                    if spilled is not None and int(name) > spilled + 1:
                        return [HIDDEN]
                    return [st.args[int(name) - 1]] if 0 < int(name) <= len(st.args) else [] if int(name) else None
                if name == "#" and spilled is not None:
                    return [HIDDEN]
                if name == "*" and self.as_one == LINES and not self.reads_as("dash", "ash"):      # (in a here-document it is parted at IFS, and put together with blanks)
                    said = ("" if st.now.get("IFS") == "" else " ").join(st.args)
                    return [jh_filters.ENDS_WORD_RE.sub(" ", self.in_parts([said])[0])]
                if name != "#" and not self.in_quotes and not self.as_one and "" in st.args and self.reads_as("dash", "ash"):
                    return [self.between(name == "*").join(filter(None, st.args))]                 # (an empty one is none there, whatever parts them)
                return [str(len(st.args)) if name == "#" else self.between(name == "*").join(st.args)]
            if name == "?":
                code = self.seen_status()[1]
                return None if code is None else [str(code)]
            if name == "!":                                         # (the number of the last job in the background, where there was one)
                return [] if st.jobs is False else None
            row = st.rows.get(name)
            if row is not None:                                     # $a is ${a[0]}; an array without a first item: certainly nothing
                return row.get("0") or row.get(HOLE) or []
            if name in st.none:                                     # (unset a, local a: certainly nothing)
                return []
            if st.falls:                                            # (a run of the sweep: every value that the file has for the name)
                some = (self.held_anywhere(name) or [])[:1] or None
            else:                                                   # (a script in a file: what the file gives it, not what the script next to it sets)
                before = LEFT_OUT[0]
                filled = [one for one in self.given(name) if not _is_reference(one)] if self.lang != "shell" else []
                LEFT_OUT[0] = before
                some = [self.picked(filled)] if filled else list(self.base.get(name, ()))[:1] or None
                if some is None and (name == "BASH" or name == "SHELL" and self.reads_as("bash")):                                # (bash alone sets it itself)
                    st.asked += 1                                   # (to /bin/bash, or to where else it is)
                    some = None if st.guess is False else [_GIVEN[name]]
            known = name in _GIVEN and name != "SHELL"
            if some is None and st.cleared and _ONLY_NAME_RE.match(name) and not known and name not in _SURE:                     # env -i a
                return []
            if some is None and st.guess and _ONLY_NAME_RE.match(name) and not known and name not in _OUTSIDE:
                st.assumed += 1                                     # (the run where nothing comes from outside: there is no such name)
                return []
            return some
        return self.held_anywhere(name)

    def function_at(self, i: int) -> str:
        """The function in whose body that stands, or ''"""
        if self.doors[0] != len(self.rooms):
            starts, names, inside = [-1], [self.around_it], []      # type: List[int], List[str], List[Tuple[int, str]]
            for begin, end, name in sorted(self.rooms, key=lambda room: (room[0], -room[1])) + [(len(self.text) + 1, 0, "")]:
                while inside and inside[-1][0] <= begin:
                    starts.append(inside.pop()[0])
                    names.append(inside[-1][1] if inside else self.around_it)
                if end:
                    inside.append((end, name))
                    starts.append(begin)
                    names.append(name)
            self.doors = len(self.rooms), starts, names
        return self.doors[2][bisect_right(self.doors[1], i) - 1]

    def given_here(self) -> List[str]:
        """$1, $2, ... in the lines that are read now: the first value of each"""
        return [self.values[name][0] for name in (self.numbered(n, self.whose) for n in range(1, 10)) if name in self.values]

    def held_anywhere(self, name: str) -> Optional[Values]:
        """Every value that the lines of the file give it"""
        if self.whose and jh_sed.plain_digits(name):
            name = self.numbered(int(name), self.whose)
        if name == "IFS":
            return [" \t\n"]
        if name in ("OPTIND", "OPTERR"):
            return list(dict.fromkeys(list(self.values.get(name, ())) + ["1"]))
        if name in ("@", "*"):
            row = self.given_here()
            return [" ".join(row)] if row else None
        if name == "_":
            return self.last if self.last != [HOLE] else None
        self.count[1] |= name in self.left                          # (one of its values had no room, or was not followed to its end)
        some = self.values.get(name)
        if name in self.arrays:                                     # $a is ${a[0]}, and what was put at a place that nobody knows can be there
            first = self.arrays[name].get("0", []) + self.arrays[name].get(HOLE, [])
            some = list(some or ()) + [v for v in first if v not in (some or ())] or None
        if self.nested and name in self.set_inside:
            some = list(some or ()) + [v for v in self.set_inside[name] if v not in (some or ())]
        for other in self.linked.get(name, ()) if self.linked else ():                             # declare -n a=b
            some = list(some or ()) + [v for v in self.values.get(other, ()) if v not in (some or ())]
        return some or self.base.get(name) and list(self.base[name]) or ([_GIVEN[name]] if name in ("SHELL", "BASH") else None)

    def value(self, name: str) -> Values:
        held = self.held(name)
        if held:
            return held
        st = self.st                                                # ($3, where there are two; $a, where the array a has no first item)
        if held is None and not (st is not None and (st.args is not None and jh_sed.plain_digits(name) and name != "0" or name in st.rows)):
            return [HOLE]
        self.wanted(name)
        return [""]

    def by_nobody(self, name: str) -> bool:
        """Is it this run alone, the one where nothing comes from outside, that says there is no such name or argument? (Not where the script took it away, or
        gave a function or a shell of its own no more than that.) On a machine where nothing at all is given it is so, and that is another run"""
        st = self.at
        if not st.guess or not (st.held_args is st.begun_args if jh_sed.plain_digits(name) else _ONLY_NAME_RE.match(name) is not None and
                                not (name in st.none or name in st.now or name in st.rows or st.cleared)):
            return False
        if st.alone or st.traps:                                    # (something goes on where a shell ended)
            st.worlds.add("bare")
        return not st.world.bare

    def wanted(self, name: str) -> None:
        """set -u, and there is certainly no such name"""
        if self.st is not None and self.st.opts.get("u") and name not in ("@", "*") and not self.by_nobody(name):
            self.is_gone()

    def is_there_now(self, name: str, said: str) -> Values:
        """A name or an argument that the script cannot do without: where nothing else comes from outside, that does"""
        st = self.at
        if jh_sed.plain_digits(name):
            row = list(st.held_args or ())
            if len(name) < 3:                                       # (${1234:?} makes no list of a thousand)
                st.held_args = st.begun_args = row + [HOLE] * (int(name) - 1 - len(row)) + [said]
        else:
            st.now[name] = said
            st.exported[name] = True
        return [said]

    def index(self, name: str, key: str, strict: bool = False, sets: bool = False) -> str:
        """What stands in the brackets of a[...]: a number, or a name where the array has names for keys. `strict`: a run is told by NoPlace that
        there is no such place: a[-9] of three, a[], and where the item is given a value (`sets`) a[@], and h[$nothing] where the keys are names. What
        is no sum ends the line: a[1+], a['1']"""
        if strict and self.st is not None and not key:
            raise NoPlace                                           # ${a[]}, a[]=1
        if self.is_keyed(name):
            if _HOME_RE.match(key) is not None or '$"' in key and sets and self.st is not None:       # (h[~]: a path. And of h[$"a"] in a text, let 'h[$"a"]=1', the
                return HOLE                                         # sign stays)
            some = self.expanded(key)
            said = some[0]
            if sets and strict and self.st is not None and (not said or key in ("@", "*") and not self.from_on(52)):
                raise NoPlace                                       # h[$nothing]=1: no key, the shell says, and once h[@]=1 was none
            return HOLE if HOLE in said or HIDDEN in said or BROUGHT in said or len(some) > 1 and self.st is None else unmarked(said)
        if strict and sets and self.st is not None and key in ("@", "*"):
            raise NoPlace                                           # a[@]=1
        if "'" in key and (self.st is None or "$'" in key):         # a[$'1']: in quotes a shell reads it as such, and elsewhere it is no sum
            if self.st is None:
                return HOLE
            if not self.in_quotes and not self.reads_as("dash", "ash"):
                raise Drops
            key = self.key_text(key)
        some = self.expanded(key, True)                             # (as in double quotes, and those are no signs of it)
        said = some[0]
        if HOLE in said or HIDDEN in said or BROUGHT in said or len(some) > 1 and self.st is None:  # (which of them, nobody knows; the lines of the
            return HOLE                                             # file: a key that can be this and that)
        said = unmarked(said)
        if not said.strip(" \t\n"):                                 # a[ ], a[$nothing], a[""]: that is a[0]
            return "0"
        if not said.isascii() and self.st is not None and (m := jh_filters.HOMES_RE.search(said)) is not None:
            if m.group()[1:2].isalpha():
                return HOLE
            raise Drops                                             # a=([~]=b): a path is no number
        if _ONLY_NAME_RE.match(said) and self.held(said) is None:   # (a name that nothing sets: a number that nobody knows, or a key)
            return HOLE
        if self.st is None:                                         # (the lines of the file: a name that can be this and that says no place)
            for one in dict.fromkeys(_NAMES_RE.findall(said)):
                held = self.held(one)
                if held is None or len(held) > 1 or held and unmarked(held[0]) != held[0]:
                    return HOLE
        try:
            out = self.sum(said, -1, True)
        except Fails:
            raise Drops from None                                   # a[1/0]
        if HOLE in out or HIDDEN in out:
            return HOLE
        if out[:1] == "-":                                          # a[-1]: counted from behind the last one
            row = self.row_of(name)
            if sets and out == "-1" and self.st is not None and row is None and self.held(name):   # (a name that is no list: its last item is the first one)
                return "0"
            numbers = [int(at) for at in row or () if jh_sed.plain_digits(at)]
            place = (max(numbers) + 1 if numbers else 0) + int(out)
            if place < 0 and strict and self.st is not None and (self.held(name) is not None if row is None else HOLE not in row):
                raise NoPlace if sets else NoPlace(1, name)         # (${#a[-9]}: only the line is left out, whoever reads it)
            return str(place) if place >= 0 and HOLE not in (row or ()) else HOLE
        return out

    def refers_to(self, name: str, key: Optional[str], rest: str, quoted: bool) -> Values:
        """${!a}, ${!1-b}: what the name holds says which one is meant. An argument that is not there is as a name that nobody set, and so is a list
        without an item; a name that nobody set, and a text that is no name, no shell takes"""
        st = self.st
        assert st is not None
        given = key is None and (name in ("@", "*") or jh_sed.plain_digits(name))
        if key is None and name in ("@", "*"):
            held = None if st.args is None else [self.between(True).join(st.args)] if st.args else []
        else:
            held = self.element(name, key)
        if held is None:
            return [HOLE]
        if not held:
            if not given and self.row_of(name) is None and (key is None or not self.held(name)):    # (${!a[1]} of a plain a: nothing)
                return self.no_such(False, True)
            return self.changed("1", [], rest if rest[:1] not in ("", "@") else "-", quoted) if not given or name in ("@", "*") else self.parameter(name + rest, quoted)
        out: Values = []
        for one in held[:_MOST]:
            if HOLE in one or HIDDEN in one or BROUGHT in one:
                if HOLE + "/" in one and HIDDEN not in one:         # (${!0} in a file: whatever it is, a / is no sign of a name)
                    return self.no_such(False, True)
                out.append(HOLE if HIDDEN not in one else HIDDEN)
                continue
            one = unmarked(one)
            m = _ITEM_RE.match(one)
            if m is not None:
                one = m.group(1) + "[" + self.out_of_text(m.group(1), m.group(2)) + "]"
            said = _parameter(one) if _refers(one) else None
            if said is None:
                return self.no_such(False, True)
            items = self.items_of(said[1], said[2]) if not rest and (said[2] == "@" or one == "@") else None
            if items is not None:                                   # (a='b[@]'; "${!a}": each of them a word)
                out.append(self.items_as(items, True, quoted))
            else:
                out += self.parameter(one + rest, quoted)
        return out[:_MOST]

    def no_such(self, ends: bool, line: bool = False) -> Values:
        """${a b}, ${a:}: no shell takes that. It leaves out the rest of the line; and with ${a@} it ends"""
        if self.st is None:
            return [HOLE]
        if ends and self.from_on(52):
            self.is_gone()
        self.says(HIDDEN)
        self.ends_by_e()
        self.leaves_out(not line and not ends)
        return [HOLE]

    def parameter(self, said: str, quoted: bool = False) -> Values:
        """What stands in ${...}"""
        if self.st is not None and _REFUSED_RE.match(said) and not self.reads_as("dash", "ash"):
            return self.no_such(False)
        more = _AND_MORE_RE.match(said) if ":}" in said and self.st is not None and self.reads_as("dash", "ash") else None
        if more is not None:                                        # ${a:}b}: what is in a, and b behind it; and the rest of the word is gone
            return [HIDDEN]
        if said[:1] == "!" and (said[1:2] == "-" or said[1:2] == "?" and (self.st is None or self.reads_as("dash", "ash")) or
                                said[1:2] == "#" and (bool(said[2:]) if self.st is None else self.reads_as("dash", "ash"))):
            return self.changed("!", self.held("!"), said[1:], quoted)[:_MOST * 2]
        if _OF_THE_NUMBER_RE.match(said):
            if said[1] == "@" and self.st is not None and self.reads_as("dash", "ash"):
                self.says(HIDDEN)
                self.stops()
            return self.changed("#", self.held("#"), said[1:], quoted)[:_MOST * 2]
        parted = _parameter(said)
        sign, name, key, rest = parted or ("", "", None, "")
        if self.is_too_much():
            return [HOLE]
        if said[:1] == "#" and _HOW_LONG_RE.match(said) is not None and self.st is not None and self.old_dash():
            return [HIDDEN]                                         # (${#a:-b}: how long a is, and then a part of what stands behind it)
        if self.st is not None and parted is not None and (key is not None or sign == "!" or rest[:1] in ("/", "^", ",", "@", "~")
                                                      or rest[:1] == ":" and rest[1:2] not in ("-", "=", "+", "?")):
            if self.reads_as(*("dash", "ash") if key is not None or sign == "!" or rest[:1] in ("^", ",", "@", "~") else ("dash",)):
                self.says(HIDDEN)                                   # (a bad substitution, it says, and ends)
                self.stops()
        if parted is None or rest and (sign == "#" or rest[0] not in ":-=+?#%/^,@~" or rest == ":" or rest[0] == "@" and not _AT_RE.fullmatch(rest)
                                        and sign != "!") and (sign != "!" or rest != "*"):
            if parted is not None and rest[:1] == "@" and not sign and self.st is not None and not self.reads_as("dash", "ash"):
                every_one = name in ("@", "*") or key in ("@", "*")
                held = self.items_of(name, key) if every_one else self.element(name, key)
                if held == []:                                      # (there is no a: nobody looks at what stands behind the sign)
                    return [self.items_as([], "@" in (name, key), quoted, "@")] if every_one else self.changed(name, [], "-", quoted, key)
            return self.no_such(parted is not None and rest[:1] == "@" and not sign or said[:2] == "#@")
        if sign == "#" and not rest:                                # ${#a}
            if key in ("@", "*") or name in ("@", "*"):
                if key is None and self.st is not None and self.st.args and self.reads_as("dash", "ash"):  # (how long they are, put together)
                    return [_long(self.between(True).join(self.st.args)) if all(unmarked(one) == one for one in self.st.args) else HOLE]
                items = self.items_of(name, key, True)
                return [HOLE] if items is None else [HIDDEN] if any(HIDDEN in one for one in items) else [str(len(items))]
            held = self.element(name, key, True)
            if held is not None and not held:                       # (no such item)
                self.wanted(name)
                return ["0"]
            return [HOLE if HIDDEN in v or HOLE in v or BROUGHT in v else _long(unmarked(v)) for v in held] if held else [HOLE]
        if sign == "!":
            if self.st is not None and name in self.st.refs and key is None and not rest:          # ${!a}, where a is one more name for b: b
                return [self.st.refs[name]]
            if key in ("@", "*"):                                   # "${!a[@]}": each of the keys a word of its own
                keys = list(self.row_of(name) or ())
                if self.st is not None and self.row_of(name) is None:                               # (a name that is no list has one item, and it is number 0)
                    held = self.held(name)
                    if held is None and not self.is_empty_now(name):
                        return [HOLE]
                    keys = ["0"] * bool(held)
                if self.st is not None and len(keys) > 1 and self.is_table(name):
                    table = self.row_of(name)
                    keys = [HIDDEN] if HOLE in keys else _in_its_order(keys, table.drawers if isinstance(table, Declared) else 0) or [HIDDEN]
                else:
                    keys = sorted(keys, key=int) if all(jh_sed.plain_digits(at) for at in keys) else keys
                return [self.items_as(keys, key == "@", quoted, "!")]
            if rest in ("*", "@") and not (rest == "@" and name in ("@", "#", "?")):               # ${!a*}: the names that begin with it
                if self.st is not None and _ONLY_NAME_RE.match(name) is None:
                    return self.no_such(False)
                names: Any = {**self.st.now, **self.st.rows} if self.st is not None else self.values
                self.count[0] += len(names) >> 3
                some = sorted(one for one in names if one.startswith(name))
                return [self.items_as(some, rest == "@", quoted, "!") if self.st is not None else " ".join(some)]
            if self.st is not None:
                return self.refers_to(name, key, rest, quoted)
            return [v for one in self.value(name)[:_MOST] for v in (self.parameter(one + rest, quoted) if _refers(one) else [HOLE])][:_MOST]
        if rest and (key in ("@", "*") or name in ("@", "*")):      # ${a[@]:1:2}, ${a[*]/b/c}: each of them
            if self.st is not None and key is not None and rest[0] == ":" and rest[1:2] not in ("-", "=", "+", "?") and self.row_of(name) is None:
                self.no_place = False                               # (a name that is no list: a piece of its text)
                out = self.changed(name, self.held(name), rest, quoted)[:_MOST * 2]
                return [EMPTY] if out == [""] and quoted and key == "@" and self.held(name) and not self.no_place else out
            items, each = self.items_of(name, key), "@" in (name, key)
            row = items or []
            if self.st is not None and items is not None and key is None:
                its_own = self.of_all(name, row, rest, quoted)      # (${@#b}, ${@:1:2}, ${@-b} in dash and busybox, and ${@:0} in bash)
                if its_own is not None:
                    return its_own
            if self.st is not None and items is not None and rest in ("@A", "@a", "@K", "@k"):      # (how they are declared)
                return [self.items_as([""] * (len(items) if key is None else 0), each, quoted, "@") if rest == "@a" and (key is None or self.row_of(name) is None) else HIDDEN]
            if items == [] and self.st is not None and (rest[0] != ":" or rest[1:2] in ("-", "=", "+", "?")):                     # (there is certainly none)
                if rest[0] == "@":                                  # ("${a[@]@Q}": no word at all, or nothing)
                    return [self.items_as([], each, quoted, rest[0])]
                if key is None and rest[0] in "#%/" and self.reads_as("dash", "ash"):               # (there $@ is a text that is empty)
                    return self.changed(name, [""], rest, quoted, key)[:_MOST * 2]
                return self.changed(name, [], rest, quoted, key)[:_MOST * 2]
            other = re.match(r"(:?)([-=+?])", rest)
            if other and row and (len(row) > 1 or not row[0] or unmarked(row[0])) and (self.st is not None or quoted and each and other.group(2) != "+"):
                # there are some, and it can be said whether that is nothing
                if other.group(1) and row == [""] and not (key is None and not quoted and self.as_one == VALUE and self.st is not None and not self.reads_as("dash", "ash")):
                    if other.group(2) == "+" and quoted and each and self.st is not None and not self.reads_as("dash", "ash") and not self.from_on(52):
                        return [""]                                 # ("${@:+b}", and "$@" is one word that is empty: once that was no word)
                    return [EMPTY if quoted and self.st is not None else ""] if other.group(2) == "+" else self.changed(name, [""], rest, quoted, key)
                if other.group(2) == "+":                           # "${a[@]+b}": that is b, once
                    return self.changed(name, ["+"], rest, quoted, key)
                self.passed_by(rest[other.end():], quoted)
                return [self.items_as(row, each, quoted)]           # "${a[@]:-b}": it is them
            if rest[0] == ":" and rest[1:2] not in ("-", "=", "+", "?") and (row or items == [] and self.st is not None):
                if self.st is not None and key is not None and not row:                              # (of none there is no piece, and nobody works out which)
                    self.passed_by(rest[1:], quoted)
                    return [self.items_as([], each, quoted, ":")]
                begin, count = self.parted(rest[1:], ":")
                a = self.sum(begin)
                n = "" if self.st is not None else self.sum(count) if count is not None else str(len(row) + 1)
                if HOLE in a + n or HIDDEN in a + n:
                    return [HOLE if HOLE in a + n else HIDDEN]
                if self.st is None:
                    at = max(int(a) - (not key), 0) if int(a) >= 0 else max(len(row) + int(a), 0)
                    return [self.items_as(row[at:at + max(int(n), 0)], each, quoted, ":")]
                return [self.items_as(self.piece(name, key, row, int(a), count), each, quoted, ":")]
            if row == [""] and rest in ("@E", "@P") and key == "@" and self.st is not None and self.row_of(name) is None:
                return [self.items_as([], each, quoted, "@")]       # (of a name that is no list, and holds nothing)
            if row and rest[0] != ":":
                out = self.each_changed(name, key, row, rest, quoted)
                if out == [""] and rest[0] in "#%@" and quoted and each and self.st is not None and not self.reads_as("dash", "ash") and not self.from_on(52):
                    out = []                                        # ("${@#a}", and nothing is left of the only one: once that was no word)
                how = "" if rest in ("#", "##", "%", "%%") else rest[0]                             # (with no pattern: as if nothing were done)
                if how in ("#", "%") and key is not None and not quoted and not self.as_one and self.st is not None and self.st.now.get("IFS") == "":
                    return [HIDDEN if any(" " in one for one in out) else " ".join(out)]           # (one word, and a \\ before each blank in it that was there)
                return [self.items_as(out, each, quoted, how)]
        held = self.element(name, key)
        if held is None and rest and name in _GIVEN:
            if self.st is not None:
                return self.of_the_machine(name, rest, quoted, key)
            held = [_GIVEN[name]]
        if not rest:
            if held == [] and key not in (None, "@", "*"):
                self.wanted(name)
            return held or (self.value(name) if key is None else [HOLE] if held is None else [""])
        return self.changed(name, held, rest, quoted, key)[:_MOST * 2]

    def of_the_machine(self, name: str, rest: str, quoted: bool, key: Optional[str]) -> Values:
        """${PWD##*/}, ${HOME:0:1}: of what the machine sets. The folder is known behind cd a. For the rest two machines are asked: where they do not say
        the same, nobody knows, and one run takes what the usual one says"""
        st, begins = self.at, ["", ""]
        if re.match(r":?[-=+?]", rest):                             # (${PATH:-a}: is there one, and what it is, if so)
            st.asked += 1
            return self.changed(name, None if st.guess is False else [_GIVEN[name]], rest, quoted, key)[:_MOST * 2]
        sign = {"HOME": jh_filters.HOMELY, "PWD": jh_filters.STARTED}.get(name, "")
        here = self.where_it_is() if name == "PWD" else sign
        if name == "PWD" and st.strays:                             # (behind cd a, and nobody knows whether there is such a folder)
            st.asked += 1
            here = None if st.guess is False else here
        if here and not here.startswith((jh_filters.HOMELY, jh_filters.OF_OTHERS)):
            begins = [here, here]
        elif sign:
            begins = [one + here[len(sign):] if here and here.startswith(sign) else one for one in (_GIVEN[name], _OTHERWISE[name])]
        else:
            begins = [_GIVEN[name], _OTHERWISE[name]]
        out = self.changed(name, list(dict.fromkeys(begins)), rest, quoted, key)[:_MOST * 2]
        if len(begins) != 2 or len(out) != 2 or begins[0] == begins[1]:
            return out
        some = [jh_filters.homely(out[0]), _ELSEWHERE_RE.sub(jh_filters.HOMELY, out[1])] if sign else out
        if some[0] == some[1]:
            return [some[0].replace(jh_filters.HOMELY, sign) if sign else some[0]]
        st.asked += 1
        return [HOLE] if st.guess is False else [out[0]]

    def each_changed(self, name: str, key: Optional[str], row: Values, rest: str, quoted: bool) -> Values:
        """${a[@]#b}, ${@/b/c}: each of the items. What stands behind the sign is worked out once, and for a single item that is nothing not even that:
        unless it is $@ in quotes or as a value, or ${a[@]} in quotes"""
        if self.st is None:
            return [self.changed(name, [one], rest, quoted)[0] for one in row]
        if rest in ("/", "//") and self.reads_as("ash"):
            return [HIDDEN] * len(row)
        if row == [""] and rest[0] in "#%" and not quoted and (key is not None or not self.as_one) and not self.reads_as("dash", "ash"):
            self.passed_by(rest[1:], quoted)
            return row
        plain = rest[0] in "^,~" or rest in ("@U", "@L")            # (great and small letters leave what nobody knows where it is)
        self.unsure = False
        out = self.changed_text([one if plain else unmarked(one) for one in row], rest, quoted)
        if len(out) != len(row):
            out = out[:1] * len(row)
        return [BROUGHT if BROUGHT in one else HIDDEN if HIDDEN in one else v + HOLE if HOLE not in v and (self.unsure or HOLE in one and not plain) else v
                for one, v in zip(row, out)]

    def piece(self, name: str, key: Optional[str], row: Values, a: int, count: Optional[str]) -> Values:
        """${a[@]:a:count} in bash: from the item number a on, whatever stands there, and so many of them. ${@:0}: $0 is one of them. (`row`: the items)"""
        keyed = False
        if key is None:
            some, last = dict(enumerate([HOLE if self.at.zero is None else self.at.zero] + row)), len(row) + 1                       # type: Dict[int, str], int
            a += last if a < 0 else 0
        else:
            places = self.row_of(name) or {}
            if not row:
                return []
            keyed = self.is_table(name)
            if HOLE in places or len(places) > _MOST_WORDS:
                return [HIDDEN]
            some = dict(enumerate(row, 1)) if keyed else {int(at): one[0] for at, one in places.items() if one}
            last = max(some)
            a += last + 1 if a < 0 else 0
        if not 0 <= a <= last:
            return []
        n = str(len(some) + 1) if count is None else self.sum(count)                                # (how many: worked out only here)
        if HOLE in n or HIDDEN in n:
            return [HOLE if HOLE in n else HIDDEN]
        if int(n) < 0:                                              # ("substring expression < 0")
            raise Fails
        return [some[at] for at in sorted(some) if at >= a][:max(int(n), keyed)]

    def of_all(self, name: str, args: Values, rest: str, quoted: bool) -> Optional[Values]:
        """${@#b}, ${*:1:2}, ${@-b} in dash and busybox: there it is done with all of the arguments as one text. Between them stands a zero byte where
        each is a word, and else the first sign of IFS. None: as in the other shells"""
        other = re.match(r"(:?)([-=+?])", rest)
        if other:
            if args or other.group(1) or not self.reads_as("dash", "ash"):
                return None
            return self.changed(name, [""], rest, quoted)           # (there $@ is set, be it empty)
        if len(args) < 2 and rest[0] != ":" or not self.reads_as("dash", "ash"):
            return None
        if rest[0] not in "#%:":                                    # (${@/b/c}: what busybox makes of several is not followed)
            return [HIDDEN]
        if self.as_one or quoted and name == "*" or not quoted and "IFS" in self.at.none:           # (one text)
            return self.changed(name, [self.between(True).join(args)], rest, quoted)
        bare = [unmarked(one) for one in args]
        if any(HIDDEN in one or BROUGHT in one for one in args) or any(_is_beyond(one) or quoted and _GUARDED_RE.search(one) for one in bare):
            return [HIDDEN]                                         # (they set a sign of their own before some letters in quotes, and lose count over a zero byte)
        self.unsure = self.too_hard = False
        if rest[0] == ":":
            out = self.changed_text([SPLIT.join(bare)], rest, quoted)[0]
            some = None if HOLE in out or HIDDEN in out else out.split(SPLIT)
        else:
            how = rest[:2] if rest[1:2] == rest[0] else rest[0]
            tokens = self.pattern(rest[len(how):])
            some = None if tokens is None else _off_the_first(bare, tokens, how)
        if some is None:
            return [HIDDEN]
        if self.unsure or bare != args:
            some[0] += HOLE
        return [self.side_by_side(some) if quoted else SPLIT.join(some)]

    def element(self, name: str, key: Optional[str], counts: bool = False) -> Optional[Values]:
        """${a[1]}: what the item can be. None: nobody knows; no value at all: in this run there is certainly no such item. `counts`: ${#a[1]}"""
        if key is None:
            return self.held(name)
        if key in ("@", "*"):
            items = self.items_of(name, key)
            return [self.between(key == "*").join(items)] if items else self.held(name)
        st, row = self.st, self.row_of(name)
        if counts and st is not None and not key:                   # ${#a[]}
            raise NoPlace
        if counts and st is not None and (row is None and self.held(name) == [] or isinstance(row, Declared) and row.bare):      # (${#a[1/0]}: where there is
            return []                                               # no a, or it was only declared, nobody looks at that)
        try:
            at = self.index(name, key, True, counts and self.is_keyed(name))
        except NoPlace:
            if counts or not key:                                   # ${#a[-9]}, ${a[]}: these the shell refuses
                raise
            return []
        if st is not None and row is not None:                      # (a run reads an item by its place: a loop that is not followed to its end
            st.read_at[name] = self.count[0]                        # can be given the others. others_of())
        if row is None:                                             # (a name that is no array has one item, or none)
            held = self.held(name)
            return held if at == "0" or name in _LISTS_OF_BASH and name in _NOT_FOLLOWED else [] if st is not None and held is not None and HOLE not in at else None
        if st is None:                                              # (the lines of the file: what was put at a place nobody knows can be here, and a=x is a[0]=x)
            if HOLE in at:
                some = [v for one in row.values() for v in one]
            else:
                some = row.get(at, []) + row.get(HOLE, []) + (self.values.get(name, []) if at == "0" else [])
            some = list(dict.fromkeys(some))
            if len(some) > _MOST * 2:                               # (more than are followed: those first that can matter to a rule, a single sign behind
                self.count[0] += len(some)                          # the others; where there are more of those than are followed, the file is named.
                some.sort(key=lambda value: (-asked_in(value), len(value) == 1))                   # Not for a single sign: a letter out of an alphabet)
                self.not_followed([one for one in some[_MOST * 2:_MOST * 2 + 1] if len(one) > 1])
            return some[:_MOST * 2] or None
        if HOLE in at or HOLE in row and at not in row:
            return row[HOLE] if HOLE not in at and row.get(HOLE) in ([HIDDEN], [BROUGHT]) else None              # (items that the shell knows and nobody followed)
        return row.get(at, [])

    def changed(self, name: str, held: Optional[Values], rest: str, quoted: bool, key: Optional[str] = None) -> Values:
        """${a:-b}, ${a//b/c}, ${a#b}, ${a:1:2}, ${a^^}"""
        default = re.match(r"(:?)([-=+?])(.*)\Z", rest, re.S)
        unset = held is not None and not held                       # (in this run there is certainly no such name, or no such item)
        if unset:
            if not default and key not in ("@", "*"):
                self.wanted(name)
            if not default and self.st is not None and rest not in ("@A", "@a", "@K", "@k"):       # (${a@Q}, ${a/%/b}: nothing, and no quotes either)
                self.passed_by(rest[1:], quoted)
                return [""]
            held = None if default else [""]
        if default:
            colon, how, more = default.groups()
            if name in _SURE and key is None and (held is None or not any(map(unmarked, held))) and not unset and \
                    not (name in ("HOSTNAME", "LINENO", "SHLVL") and self.reads_as("dash") or name[:5] == "EPOCH" and self.reads_as("ash")):                                      # ($RANDOM: something, for sure)
                if how == "+":
                    return self.expanded(more, quoted, True)
                self.passed_by(more, quoted)
                return held or [HOLE]
            if how == "?":
                if unset and self.st is not None and key is None and self.by_nobody(name):
                    self.passed_by(more, quoted)
                    return self.is_there_now(name, HOLE if colon else "")
                if (unset or held == [""] and colon) and self.st is not None:                      # ${a:?gone}: the shell says so, and ends
                    self.expanded(more, quoted)
                    self.is_gone()
                self.passed_by(more, quoted)
                return held or [HOLE]
            some = [one for one in held or () if unmarked(one) or not one and not colon]           # set for sure, and something
            loose = [one for one in held or () if one and not unmarked(one)]                        # nobody knows what, if anything
            other = held is None or bool(loose) or len(some) < len(held)                           # can it be the other text?
            if unset and how == "+" or not (some or loose or held is None if how == "+" else other or len(held or ()) > 1):
                self.passed_by(more, quoted)
            nothing = [EMPTY] if quoted and self.st is not None and not more and ("@" in (name, key) or how == "=") else None                 # ("${@:-}": a word)
            if how == "+":
                return (nothing or self.expanded(more, quoted, True) if some or loose or held is None and not unset else []) + ([""] if other else [])
            out = some + (nothing or self.expanded(more, quoted, True) if other or len(held or ()) > 1 else []) + loose + \
                ([HOLE] if held is None and not unset else [])
            if how == "=" and loose and not some:                   # (once there is something in it, and once not)
                if self.st is not None:
                    self.st.asked += 1
                    if self.st.guess is False:
                        return loose
                out = out[:-len(loose)]
            if how == "=" and not some:
                if self.st is not None and name in self.st.fixed and self.refuses(name):               # (${a:=b} for a readonly name)
                    raise Fails(2)
                if self.st is not None and _ONLY_NAME_RE.match(name) is None and not (name in ("@", "*") and self.reads_as("dash", "ash")):         # ${1=b}: that no shell can set
                    return [HOLE] if held is None and not unset else self.no_such(False, True)
                out = [unparted(one) for one in out]                # (it is what $a is then, and no quotes stand there)
                for one in out:
                    if self.st is not None:
                        self.assign(name, key, "=", one, "")
                        break
                    if key is None:
                        self.keep(name, one)
                    else:
                        self.put(name, self.index(name, key), [one])
                return out if self.st is not None else out + loose
            return out
        if rest in ("/", "//") and self.reads_as("ash"):            # (with it goes the rest of the word)
            return [HIDDEN]
        if self.st is not None and rest in ("@A", "@a", "@K", "@k"):                                # (how it is declared: said only of a name that has nothing to say)
            plain = rest == "@a" and self.row_of(name) is None and name not in self.st.traits and name not in self.st.fixed and                 _EXPORTS_RE.search(self.text) is None
            return ["" if plain else HIDDEN]
        if held is None or any(HIDDEN in v or BROUGHT in v for v in held):
            self.passed_by(rest[1:], quoted)
        if held is None:
            return [HOLE]
        if any(HIDDEN in v or BROUGHT in v for v in held):
            return [BROUGHT if any(BROUGHT in v for v in held) else HIDDEN]
        if held == [""] and rest[0] in "#%" and self.st is not None and not self.reads_as("dash", "ash"):
            self.passed_by(rest[1:], quoted)                        # (of nothing there is nothing to take away: what, bash does not work out)
            return [""]
        if any(not v.isascii() and jh_filters.HOMES_RE.search(v) is not None for v in held):
            return [jh_filters.homely(v) for v in self.changed(name, [jh_filters.at_home(v) for v in held], rest, quoted, key)]
        holed = any(HOLE in v for v in held)                        # (then nobody knows it exactly: it is what comes of the rest, and marked so)
        if holed and (rest[0] in "^,~" or rest in ("@U", "@L")):    # (but great and small letters leave it where it is)
            return self.changed_text(list(dict.fromkeys(held)), rest, quoted)
        self.unsure = False
        out = self.changed_text(list(dict.fromkeys(unmarked(v) for v in held)), rest, quoted)
        return [v + HOLE if HOLE not in v else v for v in out] if holed or self.unsure else out

    def passed_by(self, more: str, quoted: bool) -> None:
        """The other text of ${a:-b} where no shell comes to it: the commands in it are read all the same, once in a run, and what it comes to"""
        by = "%s %s" % (self.st.sh, self.st.guess) if self.st is not None else "last" if self.writing else ""                        # (as the values are known by then)
        if (HAS_COMMANDS_RE.search(more) or len(more) > 8 and "$" in more and by) and (more, by) not in self.passed:
            self.count[0] += 8 + (len(more) >> 4)
            self.passed.add((more, by))
            if self.st is not None:
                return self.looked_at(lambda: self.expanded(more, quoted))
            try:
                self.expanded(more, quoted)
            except (Leave, Fails):
                pass

    def changed_text(self, held: Values, rest: str, quoted: bool) -> Values:
        """The same for texts of which all is known"""
        if rest[0] == ":":                                          # ${a:1:2}
            first, second = self.parted(rest[1:], ":") if "?" not in rest else (rest[1:], None)
            begin = self.sum(first)
            if HOLE in begin or HIDDEN in begin:
                return [HOLE if HOLE in begin else HIDDEN]
            if self.st is not None and all(not -n <= int(begin) <= n for v in held for n in (len(v), len(jh_filters.by_byte(v)))) and not self.reads_as("ash"):
                self.no_place = True                                # (there is no such place: how many of them, bash does not work out then)
                return [""]
            count = None if second is None else self.sum(second)
            if count is not None and (HOLE in count or HIDDEN in count):
                return [HOLE if HOLE in count else HIDDEN]
            some = [_both(v, (), lambda v, _, __: _cut(v, int(begin), None if count is None else int(count))) for v in held]
            if self.st is not None and None in some:                # (${a:2:-2} of three signs)
                if not self.reads_as("ash"):
                    raise Fails
                some = [_both(v, (), lambda v, _, __: _cut(v, int(begin), None)) for v in held]
            return [one or "" for one in some]
        if rest[0] == "/":                                          # ${a/b/c}, ${a//b/c}, ${a/#b/c}
            how = rest[1:2] if rest[1:2] in ("/", "#", "%") else ""
            self.too_hard = False
            behind = rest[1 + len(how):]
            its_own = "/" if how == "/" and behind[:1] == "/" else ""                               # ${a////b}: a / that the pattern begins with is a sign of it
            old, new = self.parted(behind[len(its_own):])
            old = its_own + old
            if how in ("#", "%") and self.reads_as("ash"):          # (a sign like any other, there)
                old, how = "\\" + how + old, ""
            tokens = self.pattern(old)
            colons, self.colons = self.colons, False                # (b:~ is no path there)
            if self.st is not None and self.st.kind == "bash":
                parts = self.put_there(new or "")
                if parts is None:
                    return [HIDDEN]
                news = [parts]
            else:
                values = self.expanded(new or "")[:2]
                if any(HIDDEN in one or BROUGHT in one for one in values):
                    return [HIDDEN]
                if any("\x81" <= c <= "\x88" for one in values if not one.isascii() for c in jh_filters.by_byte(unmarked(one))) and self.reads_as("ash"):
                    return [HIDDEN]                                 # (a byte that ash keeps for marks of its own: which of them it loses there, its build decides)
                self.unsure = self.unsure or any(HOLE in one for one in values)
                news = [[unmarked(one)] for one in values]
            if tokens and self.st is not None and self.st.kind == "bash" and self.st.opts.get("nocasematch", False) is not False:
                tokens = _in_both_cases(tokens) if self.st.opts["nocasematch"] else None
                self.too_hard = self.too_hard or tokens is None
            self.count[0] += sum(map(len, held)) * len(tokens or ()) >> 4
            room = [4 * LONGEST]                                    # (longer than that, all of them together, nothing is followed)
            self.colons = colons
            some = [_both(v, tokens, lambda v, tokens, turned: _swapped(v, tokens, list(map(turned, put)), how, room))
                    for v in held for put in news] if tokens is not None else [None]
            self.count[0] += (4 * LONGEST - room[0]) >> 8
            return [(HIDDEN if tokens is not None or self.too_hard else HOLE) if one is None else one for one in some]
        if rest[0] in "#%":                                         # ${a#b}, ${a%%b}
            how = rest[:2] if rest[1:2] == rest[0] else rest[0]
            self.too_hard = False
            tokens = self.pattern(rest[len(how):])
            self.count[0] += sum(map(len, held)) * len(tokens or ()) >> 4
            return [HIDDEN if self.too_hard else HOLE] if tokens is None else [_both(v, tokens, lambda v, tokens, _: _without_end(v, tokens, how)) or "" for v in held]
        if rest[0] in "^,~":                                        # ${a^^}, ${a,}, ${a~~}
            how = rest[:2] if rest[1:2] == rest[0] else rest[0]
            self.too_hard = False
            tokens = self.pattern(rest[len(how):])
            if tokens is None or self.unsure:
                return [HIDDEN if self.too_hard else HOLE]
            tokens = tokens or [("?", "")] * ("'" not in rest and '"' not in rest)                 # (${a^^""}: nothing is like that)
            put = {"^": str.upper, ",": str.lower, "~": str.swapcase}[rest[0]]
            self.count[0] += sum(map(len, held)) * len(tokens) >> 4
            like = {c for v in held for c in set(v) if 1 in _ends_of(tokens, c)}                    # (each letter is held against the whole pattern)
            first = [len(v) - len(v.lstrip(HOLE)) for v in held]    # (behind what nobody knows, as if that were nothing)
            plain = tokens == [("?", "")]                           # (is a letter beyond ASCII like the pattern: the machine decides)
            return [_of_a_size(v, plain, lambda v, at=at: "".join(put(c) if (i == at or len(how) == 2) and c in like else c for i, c in enumerate(v)))
                    for v, at in zip(held, first)]
        if rest in ("@U", "@L", "@u"):
            turns = {"@U": str.upper, "@L": str.lower, "@u": lambda v: v[:1].upper() + v[1:]}[rest]
            return [_of_a_size(v, True, turns) for v in held]
        done = {"@E": lambda v: jh_filters.no_bytes(jh_filters.escaped(v)), "@P": lambda v: v, "@Q": _in_its_quotes}.get(rest)
        return [done(v) for v in held] if done else [HIDDEN]

    @staticmethod
    def parted(said: str, sign: str = "/") -> Tuple[str, Optional[str]]:
        """b/c, of ${a/b/c}, and 1:2, of ${a:1:2}: at the first of these signs that stands in no quotes and no brackets"""
        i, quote, open_ = 0, "", []                                 # type: int, str, List[str]
        while i < len(said):
            c = said[i]
            if c == "\\" and quote != "'":
                i += 1
            elif quote:
                quote = "" if c == quote[-1] else quote
            elif c == "$" and said[i + 1:i + 2] == "'":
                i, quote = i + 1, "$'"
            elif c in "'\"":
                quote = c
            elif c == "{" and said[i - 1:i] == "$" or c == "(" and (sign == ":" or open_ or said[i - 1:i] in ("$", "<", ">", "?", "*", "+", "@", "!")):
                open_.append("}" if c == "{" else ")")
            elif open_ and c == open_[-1]:
                open_.pop()
            elif c == sign and not open_:
                return said[:i], said[i + 1:]
            i += 1
        return said, None

    def pattern(self, said: str) -> Optional[List[Token]]:
        """A pattern of the shell: what stands in quotes is no sign in it. None: not read here (too_hard: the shell reads it all the same)"""
        signs = self.signs_in(said)
        if signs is None:
            return None
        out = None if any(one in _MORE_SIGNS and signs[at + 1:at + 2] == [("(", False)] for at, one in enumerate(signs)) else \
            _in_tokens(signs, ("^", False) not in signs or not self.reads_as("dash") or self.old_dash())           # (@(a|b), +(a): signs where the shell
        # is set so, and in [[ ]] always)
        self.too_hard = self.too_hard or out is None or len(out) > 200
        return out if out is None or len(out) <= 200 else None

    def signs_in(self, said: str) -> Optional[List[Tuple[str, bool]]]:
        """Each letter of a pattern, or of what is put in its place, with: did it stand in quotes, and is it only itself? None as in `pattern`"""
        signs: List[Tuple[str, bool]] = []
        i, n = 0, len(said)
        if said[:1] == "~" and self.st is not None:
            end = _USER_RE.match(said, 1).end()                     # type: ignore[union-attr]
            home = self.home(said[1:end]) if said[end:end + 1] in ("", "/") else None
            if home is not None:
                if unmarked(home) != home:
                    return None
                if not home.isascii() and jh_filters.HOMES_RE.search(home) is not None:
                    self.homes, home = True, jh_filters.at_home(home)
                self.unsure = self.unsure or HOLE in home
                signs, i = [(one, True) for one in home.replace(HOLE, "")], end
        at = self.found(said) if SIGNS_RE.search(said) is not None else -1
        reader, begin = (self, at) if at >= 0 else (self.part(said), 0)                             # (it is read where it stands, if somebody knows where)
        while i < n:
            self.count[0] += 1
            twice = said[i] == "$" and reader.twice and said[i + 1:i + 2] == "$"                   # (as in the words, and in the quotes)
            i += twice
            c, x = said[i], said[i + 1:i + 2]
            if c == "\\":
                gone = reader.cut(begin + i)
                signs += [(one, True) for one in x if not gone]
                i = gone - begin if gone else i + 2 + (reader.twice and said[i + 1:i + 3] == "$$")
                continue
            if c == "$" and x and x in "'\"":
                if self.reads_as(*("dash",) if x == "'" else ("dash", "ash")):
                    signs.append((c, True))
                elif x == "'":
                    end = _end_of_ansi(said, i + 2, n)
                    signs += [(one, True) for one in self.ansi(said[i + 2:end])]
                    i = end
                i += 1
                continue
            if c == "'":
                end, held = reader.single(begin + i + 1, begin + n)
            elif c == '"':
                end, held = reader.quoted(begin + i + 1, begin + n, 1)
            elif reader.refers and not twice and c in "$<" and (put := reader.reference(begin + i, begin + n)) is not None:
                end, held = put
            elif c in "$`":
                end, held = reader.dollar(begin + i, begin + n, 1, False, twice) if not self.is_too_much() else (begin + n, [HOLE])
            else:
                end = next((one for one in range(i + 1, n) if said[one] in "\\'\"$`" or said[one] == "<" and reader.refers), n)
                signs += [(one, False) for one in said[i:end]]
                i = end
                continue
            if end < 0:                                             # (no end of it: a sign like any other)
                end, held = begin + n, [said[i:]]
            if reader is not self:
                self.takes(reader)
            if HIDDEN in held[0] or BROUGHT in held[0]:
                self.too_hard = True
                return None
            self.unsure = self.unsure or HOLE in held[0]
            signs += [(one, True) for one in unmarked(held[0])] if c in "'\"" else [(one, False) for one in _shown(held[0])]
            i = end - begin
        return signs

    def put_there(self, said: str) -> Optional[List[str]]:
        """What stands behind the second / of ${a/b/c}, parted at each & that means what the pattern fitted: bash reads it so from 5.2 on, also one out of
        a name, where it stands in no quotes and behind no backslash. None: not followed"""
        st = self.st
        assert st is not None
        if said[:1] == "~" or not said:                             # (the path of a home, and no & in that is a sign)
            some = self.expanded(said)
            self.unsure = self.unsure or HOLE in some[0]
            return None if HIDDEN in some[0] or BROUGHT in some[0] or "&" in said or "\\" in said else [unmarked(some[0])]
        signs = self.signs_in(said)
        if signs is None:
            return None
        plain = "".join(one for one, _ in signs)
        if len(said) > 3 and ("$" in said or "`" in said) and (at := self.found(said)) >= 0:
            self.offer(at, at + len(said), plain)
        parts = [""]
        for one in _AND_RE.finditer("".join("\\" + c if itself and c in "&\\" else c for c, itself in signs)):
            if one.group() == "&":
                parts.append("")
            else:
                parts[-1] += one.group(1) or one.group()
        if parts == [plain]:
            return parts
        on = st.opts.get("patsub_replacement", True)
        if self.reads_as("dash", "ash") or on is False or not self.from_on(52):
            return [plain]
        return parts if on else None

    def ansi(self, said: str) -> str:
        """What stands in $'...'"""
        out, other = jh_filters.escaped(said), jh_filters.escaped(said, "ash $")
        return jh_filters.no_bytes(other if other != out and self.reads_as("ash") else out)

    def expanded(self, said: str, quoted: bool = False, marks: bool = False) -> Values:
        """What stands behind ${a:- and the like: a text, or ${a:-$b}. `marks`: with those that say where it is parted into words, and where not."""
        if not said or SIGNS_RE.search(said) is None and (quoted or "~" not in said or self.st is None):
            return [said]
        out = self.expanded_so(said, quoted, marks)
        if len(said) > 3 and ("$" in said or "`" in said) and (self.st is not None or self.writing) and (at := self.found(said)) >= 0:
            for value in out[:2]:
                self.offer(at, at + len(said), unparted(value))
        return out

    def expanded_so(self, said: str, quoted: bool, marks: bool) -> Values:
        if self.is_too_much():
            return [HOLE]
        ansi = quoted and "$'" in said and self.as_one != LINES and not self.reads_as("dash", "ash") and not (marks and self.st is not None and self.by_the_book())
        at = self.found(said) if not quoted or '"' not in said and not ansi and not (marks and "\\}" in said) else -1
        if at >= 0:                                                 # (it is read where it stands: what its commands tell is written there)
            keeps, self.keeps = self.keeps, self.keeps or not quoted
            self.deep += 1
            try:
                out = self.quoted(at, at + len(said), 1, "")[1] if quoted else self.marked(at, at + len(said), 1, "\0")[1]
                return self.with_marks(out, quoted) if marks else [unparted(v) for v in out]
            finally:
                self.deep -= 1
                self.keeps = keeps
        if quoted:                                                  # "${a:-"b"}": the quotes in it are none
            said = self.no_quotes(said, marks, ansi)
            inner = self.part(said)
            out = inner.quoted(0, len(said), 1, "")[1]
        else:
            inner = self.part(said)
            inner.keeps, inner.globs = True, self.globs
            out = inner.marked(0, len(said), 1, "\0")[1]
        self.takes(inner)
        return self.with_marks(out, quoted) if marks else [unparted(v) for v in out]

    def with_marks(self, values: Values, quoted: bool) -> Values:
        """"${a:-$b}" is a word, also where $b is nothing"""
        return [v or EMPTY for v in values] if quoted and self.st is not None else values

    def no_quotes(self, said: str, other: bool = False, ansi: bool = False) -> str:
        """"${a:-"b"}", $(("1" + 2)): the double quotes of it are none. Those in a $( ), a ${ } and in backticks of it are theirs.
        `other`: it is the other text of ${a:-b}, where \\} is } and \\" is ". `ansi`: a $'b' in it is that text, which is read then like the rest"""
        if "$" not in said and "`" not in said and "\\" not in said:
            return said.replace('"', "")
        inner, out, i, n, within = self.part(said), [], 0, len(said), False                        # type: _Shell, List[str], int, int, bool
        while i < n:
            self.count[0] += 1
            at, c = i, said[i]
            i += c == "$" and self.twice and said[i + 1:i + 2] == "$"                              # (what the format doubles stays so: it is read like the rest)
            if c == "\\" and i + 1 < n:
                end = i + 2 + (self.twice and said[i + 1:i + 3] == "$$")
                at += other and (said[i + 1] in '}"' or within and said[i + 1] not in "$`\\\n" and not self.reads_as("dash", "ash"))          # ("${a:-"\b"}": b)
            elif c == "$" and said[i + 1:i + 2] == "(":
                end = min(inner.closing(i + 1, n, "(", ")") + 1, n)
            elif c == "$" and said[i + 1:i + 2] == "{":
                end = min(inner.closing(i + 1, n, "{", "}") + 1, n)
            elif c == "`":
                end = i + 1
                while end < n and said[end] != "`":
                    end += 2 if said[end] == "\\" else 1
                end = min(end + 1, n)
            elif c == "$" and said[i + 1:i + 2] == '"' and self.reads_as("dash", "ash"):
                out.append("\\$")                                   # (a dollar, and nothing begins there)
                i += 1
                continue
            elif c == "$" and not within and (ansi and said[i + 1:i + 2] == "'" or said[i + 1:i + 2] == '"' and self.as_one != LINES and not self.reads_as("dash", "ash")):
                end = i + 1                                         # ("${a:-$"b"}": the dollar is none)
                if said[end] == "'":
                    end = _end_of_ansi(said, i + 2, n)
                    more = self.ansi(said[i + 2:end])
                    more = more.replace("$", "$$") if self.twice else more
                    out.append(HIDDEN if _NOT_IN_BRACES_RE.search(more) else more)                 # (and then it can end there, or never)
                    end += 1
                i = end
                continue
            else:
                end = i + 1
                if c == '"':
                    i, within = end, not within
                    continue
            out.append(said[at:end])
            i = end
        return "".join(out)

    def found(self, said: str) -> int:
        """Where this text stands in the part that is worked out now, or -1"""
        a, b = self.spot
        return self.text.find(said, a, b) if said and len(said) <= b - a else -1

    def takes(self, inner: "_Shell") -> None:
        """What the commands in a part told of which nobody knows the place in this text: it is said at the command that is run now"""
        st = self.st
        if st is not None and st.doing is not None and inner.handed_on:
            if len(inner.handed_on) > 16:
                self.count[1] |= 1
            for some in list(inner.handed_on.values())[:16]:
                for said in some:
                    self.tells(st.doing, said)

    def is_sum(self, a: int, b: int) -> bool:
        """$((a) + (b)) is no sum to a shell: the brackets inside of a sum close in their order. It is two commands in brackets, and they are run"""
        depth = 0
        self.count[0] += (b - a) >> 4
        for m in _BRACKETS_RE.finditer(self.text, a, b):
            if m.group() == "(":
                depth += 1
            elif m.group() == ")":
                depth -= 1
                if depth < 0:
                    return False
        return depth == 0

    def remark(self, a: int, b: int) -> bool:
        """$((1 # 2)): to a shell a remark begins there, and it takes the closing brackets with it. The shell says no to all of it"""
        self.count[0] += (b - a) >> 4
        return any(m.group()[0] == "#" and m.end() >= b for m in _REMARK_RE.finditer(self.text, a, b))

    def summed(self, said: str, at: int) -> str:
        """$((...)) in a word. Where nobody knows the number, nobody knows either whether the shell takes it: one run has it so, another one not"""
        try:
            if '"' in said and self.st is not None and self.no_quotes(said) != said and self.reads_as("dash", "ash"):
                self.expanded(said, True)                           # ($(("1")): to dash and busybox that quote is no part of a sum)
                self.says(HIDDEN)
                self.leaves_out(False)
            out = self.sum(said, at)
        except Drops:
            raise
        except Fails:                                               # ($((1/0)): a bash that was called sh ends there)
            self.leaves_out()
        st = self.st
        if st is not None and (HOLE in out or HIDDEN in out and len(said) > LONGEST):
            st.asked += 1
            if st.guess is False:
                raise Fails
        return out

    def sum(self, said: str, at: int = -1, as_is: bool = False) -> str:
        """$((...)), and the names that it sets. What no shell takes, $((1/0)) or $((1 +)), is said by Fails in a run. `at`: where it stands. `as_is`:
        a text that the shell has filled in already (let, [[ a -lt b ]], a[...])"""
        st = self.st
        hidden: List[int] = []                                      # a part of it that the shell knows and this reader does not follow

        def look(name: str) -> str:
            m = _ITEM_RE.match(name)
            if (m.group(1) if m else name) in _NOT_FOLLOWED:
                hidden.append(1)
                raise NotKnown
            if (m.group(1) if m else name) in _ANY:
                raise NotKnown
            if st is not None and m and m.group(2) in ("@", "*"):   # (a key like any other, where the keys are names)
                row = self.row_of(m.group(1)) or {}
                held = None if HOLE in row else row.get(m.group(2), [])
            else:
                held = self.element(m.group(1), m.group(2)) if m else self.held(name)
            if held is not None and not held:                       # (no such name, no such item: nothing)
                return ""
            if not held:                                            # (not set: nothing, if no one outside sets it)
                if (m.group(1) if m else name) in _OUTSIDE:         # (the shell itself sets it)
                    raise NotKnown
                if st is not None:
                    st.asked += 1
                    if st.guess is False:
                        raise NotKnown
                return ""
            if not held[0].isascii() and st is not None and jh_filters.HOMES_RE.match(held[0]) is not None:                                # (a path is no number)
                raise Fails
            if unmarked(held[0]) != held[0] or len(held[0]) > 400:  # (a part of it that nobody knows)
                if HOLE not in held[0] and BROUGHT not in held[0]:
                    hidden.append(1)
                raise NotKnown
            return held[0]

        def put(name: str, value: Optional[int], sure: bool) -> None:
            m = _ITEM_RE.match(name)
            said = HOLE if value is None else str(value)
            if st is not None and (m.group(1) if m else name) in st.fixed:
                self.ends_by_e()
                raise ValueError                                    # (a readonly name)
            if m:
                if st is not None and self.is_keyed(m.group(1)) and (m.group(2) in ("@", "*") and not self.from_on(52) or self.index(m.group(1), m.group(2)) == ""):
                    return                                          # (h[$nothing]: no key, the shell says, and goes on)
                key = self.index(m.group(1), m.group(2), False, True)
                there = st is not None and key in (st.rows.get(m.group(1)) or ())
                self.put(m.group(1), key, [said])
                if st is not None and not sure and not there:       # (is there such an item now? Nobody knows)
                    st.rows[m.group(1)][HOLE] = [HOLE]
            elif self.st is not None:
                self.assign(name, None, "=", said, "")
            else:
                self.keep(name, said)

        def spot(name: str, key: int) -> Optional[str]:
            if key >= 0:
                return str(key)
            row = self.row_of(name)
            if st is not None and row is None:                      # (a name that is no list: a[-1]=2 sets it, and a[-1] is nothing)
                held = self.held(name)
                return HOLE if held is None else "-1" if held and key == -1 else None
            if st is None or row is None or HOLE in row:
                return HOLE
            numbers = [int(at) for at in row if jh_sed.plain_digits(at)]       # a[-1]: counted from behind the last one
            place = (max(numbers) + 1 if numbers else 0) + key
            return str(place) if place >= 0 else None

        def opened(text: str) -> str:
            out = self.expanded(text, True)[0]
            if HOLE in out or HIDDEN in out or BROUGHT in out:
                raise NotKnown
            return unmarked(out)

        def not_read(text: str) -> str:
            """A sum that nobody can read: what it sets is not known any more"""
            for name in jh_filters.sets_of(unmarked(text)):
                try:
                    put(name, None, False)
                except (ValueError, Fails, Leave):
                    pass
            return HIDDEN if HIDDEN in text and HOLE not in text and BROUGHT not in text or len(text) > 400 and HOLE not in text and BROUGHT not in text else HOLE
        if self.is_too_much() or HOLE in said or HIDDEN in said or BROUGHT in said:
            return not_read(said)
        if not as_is and ("$" in said or "`" in said or '"' in said or "\\" in said):
            was, self.spot = self.spot, (at, at + len(said)) if at >= 0 else self.spot
            before = said
            if st is not None and "$'" in said and "$(" not in (front := said[:said.index("$'")]).replace("$((", "") and "`" not in front:
                said = front + said[len(front) + 1:]                # ($'1' in a sum is '1', and that is no number)
            try:
                said = self.expanded(said, True)[0]                 # (as in double quotes, and those are no signs of it: '1' stays as it is)
            finally:
                self.spot = was
            if HOLE in said or HIDDEN in said or BROUGHT in said:   # (a part of it that nobody knows)
                not_read(before)
                return not_read(said)
        if len(said) > 400:                                         # (the commands in it have been read all the same)
            return not_read(said)
        if "[~0]" in said and not as_is and st is not None and any(not self.is_keyed(one) for one in _HOME_ITEM_RE.findall(said)) and \
                not self.reads_as("dash", "ash") and self.from_on(52) and not self.from_on(53):
            raise Drops                                             # ($((a[~0]+1)): one bash reads that as the name of a folder)
        try:
            simple, both = _NOT_SIMPLE_RE.search(said) is not None and self.reads_as("dash"), _BOTH_RE.search(said) is not None and self.reads_as("ash")
            return str(jh_filters.arithmetic(unmarked(said), jh_filters.Names(look, put, self.is_keyed, spot, opened, simple, both)))
        except jh_filters.Ends:
            if st is None:
                return HOLE
            raise Drops from None
        except (ValueError, ZeroDivisionError):
            if st is None:
                return HOLE
            self.says(HIDDEN)
            self.leaves_out(False)
        except (NotKnown, OverflowError, IndexError, RecursionError) as e:
            return HIDDEN if hidden or not isinstance(e, NotKnown) or isinstance(e, jh_filters.TooMuch) else HOLE

    # -- $( ) -----------------------------------------------------------------------------------------------------------------

    def printed(self, command: str) -> Optional[str]:
        """What a command prints, with the marks of what nobody follows"""
        return self.of_text(command)[0]

    def of_text(self, command: str, place: Optional[Span] = None) -> Values:
        """What the commands of a text of their own print. `place`: where it stands here, with a backslash in front of some of its signs"""
        if self.is_too_much():
            return [HOLE]
        command = run_on(command)
        if self.st is None:
            return _Shell(command, "shell", self).output(0, len(command), 0)
        inner = self.another(command)
        was, inner.st = inner.st, self.st
        try:
            return [inner.text_of(0, len(command))]
        finally:
            inner.st = was
            if place is not None and was is None:
                self.tells_for(inner, (place[0], *place), hash(command))

    def output(self, a: int, b: int, deep: int) -> Values:
        """What $(echo curl) or $(echo lruc | rev) prints; and the commands in it are read as well."""
        if self.st is not None:                                     # (in a run: as it is at this moment)
            before = self.at.said or bool(self.at.out)
            said = [self.text_of(a, b)]
            if a and self.text[a - 1] == "`" and before and self.reads_as("dash", "ash") and self.taken_there(a, b) is not None:
                self.count[1] |= 1                                  # (these read `if` with the line, too)
            if a and self.text[a - 1] == "(" and self.text[a:a + 1] != "(" and self.taken_there(a, b) is not None:
                if self.st.kind == "bash" and not self.from_on(52):                                # (and once: as a value that is refused)
                    self.leaves_out()
                self.count[1] |= before                             # (and what was printed on that line before is not printed: somebody gets that text)
                try:
                    self.is_gone()                                  # ($( ) is read with the line that it stands on: nothing of that is run, and the shell ends.
                except Leave as e:                                  # $((a) b) is looked at once a shell comes there)
                    raise Unread(e.kind, e.count) from None
            return said
        if deep >= _DEEP or self.is_too_much():
            self.count[1] |= deep >= _DEEP                          # (the file is named: not all of it was read)
            return [HOLE]
        last, said = self.last, self.printed_by(a, b)
        self.last = last
        if self.writing:                                            # (the words in there are written out as those of any other command)
            self.nested += 1
            try:
                self.commands(a, b, deep + 1)
            finally:
                self.nested -= 1
            self.last = last
        return said

    def printed_by(self, a: int, b: int) -> Values:
        """What the commands from a to b print: they are followed with the values that the names in them can have, a few of each"""
        rows = []
        for name in dict.fromkeys(m.group(1) for m in itertools.islice(_USED_RE.finditer(self.text, a, b), 64)):
            rows.append((name, tuple((self.held(name) or ())[:_MOST])))
        key = a, b, tuple(rows)
        held = self.done.get(key)
        if held is not None:
            return held
        many = [row for row in rows if len(row[1]) > 1][:4]
        out: Values = []
        limit, was, quiet = self.count[2], self.st, self.quiet      # (a run can be on: a text that it hands to a shell is read by itself)
        self.count[2], self.quiet = min(self.count[0] + _PART_STEPS, limit), not self.writing
        try:
            met: Dict[str, List[Tuple[str, ...]]] = {}              # the other machines on which something would go another way, and with which of the values
            for own, world in enumerate((None, *WORLDS), 3):        # (these at the end, with steps of their own, as gone_through has them)
                if world is not None and world.name not in met:
                    continue
                begun = self.count[0]
                if world is not None:
                    self.count[2] = begun + min(_PART_STEPS, 4 * RUN_STEPS - self.count[own])
                try:
                    for some in itertools.islice(itertools.product(*(values for _, values in many)), _MOST) if world is None else met[world.name]:
                        for guess in (True, False):
                            st = self.st = State(guess, True)
                            st.world = world or st.world
                            self.as_begun(st)
                            st.aliases = st.at_line = {name: values[0] for name, values in self.aliases.items() if values}
                            st.opts["expand_aliases"] = True
                            st.now.update(zip((name for name, _ in many), some))
                            said = self.text_of(a, b)
                            out.append(said if len(said) <= LONGEST else jh_filters.beyond(said))
                            for other in st.worlds if world is None else ():
                                met.setdefault(other, []).extend([some] * (some not in met.get(other, ())))
                            if not st.asked and not st.assumed:
                                break
                finally:
                    if world is not None:
                        self.count[own], self.count[0] = self.count[own] + self.count[0] - begun, begun
        except (Enough, RecursionError):
            out.append(HOLE)
        finally:
            self.st, self.count[2], self.quiet = was, limit, quiet
        out = list(dict.fromkeys(out))[:_MOST] or [HOLE]
        if len(self.done) < 4000:
            self.done[key] = out
        return out

    def read(self, a: int, b: int, deep: int) -> List[_Command]:
        writing, self.writing = self.writing, False
        out = self.commands(a, b, deep)
        self.writing = writing
        return out


# ---------------------------------------------------------------------------------------------------------------------------

_SHELL_RE = re.compile(r"(?:[\w.-]*/)*(?:ba|z|k|da)?sh\Z")
_RUNS_RE = re.compile(r"(?:^| )(?:eval|(?:[\w.-]*/)*(?:ba|z|k|da)?sh(?: -\w+)* -\w*c|source|\.)\Z")
_FETCH_RE = re.compile(r"\b(?:curl|wget)\b")
_SH_RE = re.compile(r"sh\b")
_RUNNER_RE = re.compile(r"\beval\b|\bsource\b|sh\b|(?:^|\s)\.\s")
_OPENS_RE = re.compile(r"[$<]\(|`")
_TELLING_RE = re.compile(r"--dangerously|--yolo|bypassPermissions|(?:^|/)(?:curl|wget|(?:ba|z|k|da)?sh|eval|claude|codex|gemini|aider|copilot|cursor-agent)\Z")


def _with_quotes(text: str) -> List[int]:
    """Where a ${ ... } opens in which a ' stands: the place of its {. (One that nothing closes takes in all that follows)"""
    out, due = [], []                                               # type: List[int], List[int]
    for m in _IN_OR_OUT_RE.finditer(text) if "'" in text and "${" in text else ():
        if m.group() == "${":
            due.append(m.start() + 1)
        elif due and m.group() == "}":
            due.pop()
        elif due and m.group() == "'" and out[-1:] != due[-1:]:
            out.append(due[-1])
    return out


def _begun() -> List[int]:
    """What is counted while a file is read: steps; the mark of what was not read in full; how far the steps may go; those of all runs so far, on a
    machine as most are; and those on each of the others"""
    return [0, 0, _MOST_STEPS, 0] + [0] * len(WORLDS)


def joins(text: str) -> bool:
    """Can this text hand one command what another one says?"""
    return "|" in text or "$(" in text or "<(" in text or "`" in text


def fetches(text: str) -> bool:
    """Is it like curl ... | sh, or like sh -c "$(curl ...)"? (Each step looks from where the last one ended.)"""
    first = _FETCH_RE.search(text)
    if first is None:
        return False
    pipe = text.find("|", first.end())
    if pipe >= 0 and _SH_RE.search(text, pipe):
        return True
    runs = _RUNNER_RE.search(text)
    opens = _OPENS_RE.search(text, runs.end()) if runs else None
    return opens is not None and _FETCH_RE.search(text, opens.end()) is not None


def _may_tell(said: str) -> bool:
    """A text with the mark of harmless words that were left out. Do they make a command of it that a rule asks for, where they keep two words apart or are
    the last letter of an option; and can they be a piece of a key: behind its beginning, between its pieces, or beside more such words?"""
    if command_in(unmarked(said.replace(HIDDEN, " "))) or _BEHIND_A_KEY_RE.search(said) is not None:
        return True
    if _C_BEHIND_RE.search(said) is not None and command_in(unmarked(_C_BEHIND_RE.sub("\\1c", said))):
        return True
    for n, m in enumerate(_KEY_WORD_RE.finditer(said)):
        before, _, after = m.group().partition(HIDDEN)
        if HIDDEN in after or n == _MOST_WORDS:                     # (two marks in one word: its beginning can be in pieces. Or more words than are asked about)
            return True
        for begin in KEY_BEGINS:
            for i in range(1, len(begin)):
                if before.endswith(begin[:i]) and keys_in(before + begin[i:] + after) or after.startswith(begin[i:]) and keys_in(before + begin[:i] + after):
                    return True
    return False


_JOINED_RE = re.compile(r"(?<!\\)((?:\\\\)*)\\\n")                  # (behind a \\ the line ends)


class _HasAShell:
    """The programs in a text that have a shell run what they are given, and where a command ends: it is read once, and not again for every word of a long line"""

    def __init__(self, text: str) -> None:
        self.text = text
        self.rows: Optional[Tuple[List[int], List[bool]]] = None

    def has(self, a: int) -> bool:
        """Does one of them stand in the command in front of a?"""
        if self.rows is None:
            found = [(m.end(), m.end() - m.start() > 1) for m in _SHELL_OR_END_RE.finditer(self.text)]
            self.rows = [end for end, _ in found], [is_one for _, is_one in found]
        k = bisect_right(self.rows[0], a) - 1
        return k >= 0 and self.rows[1][k]


def _is_behind_c(text: str, line: int, a: int) -> bool:
    """Is what begins at a the text of a sh -c, a bash -lc or a sh -c --, in this line? It is read from there to the front, word by word"""
    turn, i = 0, a
    while True:
        end = i
        while end > line and text[end - 1] in " \t":
            end -= 1
        begin = end
        while begin > line and text[begin - 1] in _LETTERS_OF_OPTIONS:
            begin -= 1
        word = text[begin:end]
        if end == i:                                                # (sh-c: no blank)
            return False
        if turn == 0 and word == "--":
            turn = 1
        elif turn < 2 and _IS_OPTION_RE.match(word) and word[-1] == "c" or turn == 2 and _IS_OPTION_RE.match(word):
            turn = 2
        else:
            return turn == 2 and word in ("sh", "bash", "dash", "zsh", "ksh") and (begin == 0 or text[begin - 1].isspace() or text[begin - 1] in ";|&(/")
        if begin == line or text[begin - 1] not in " \t":
            return False
        i = begin


def _joined(text: str) -> str:
    """The text without the ends of lines that count as nothing. (A remark ends with its line, whatever stands there)"""
    if "\\\n" not in text:
        return text
    kept = set.intersection(*({b for _, b in remarks} for _, _, remarks in texts_in(text))) if "#" in text else set()                         # type: Set[int]
    return _JOINED_RE.sub(lambda m: m.group() if m.end() - 1 in kept else m.group(1), text)


def _lines(text: str) -> List[str]:
    """The lines of a text as a shell counts them: a pipe that goes on in the next one is one line"""
    return in_one(_joined(text)).split("\n")


def _with(text: str, a: int, b: int, edits: Iterable[Edit]) -> str:
    """The text from a to b with these edits, in their order; of two at the same place the first one"""
    out, at = [], a
    for begin, end, said in edits:
        if begin >= at:
            out += [text[at:begin], said]
            at = end
    return "".join(out) + text[at:b]


def _in_one_line(script: str) -> str:
    """The script in one line: the end of a line in a quoted text is a blank of that text, any other one ends a command, and a remark is left out. As the shell reads it in which
    the most of its commands run"""
    text = in_one(script.strip())
    if "\n" not in text:
        return text
    ways: List[str] = []
    for nests, _, remarks in texts_in(text):
        order, inside, k, cuts = sorted(nests, key=lambda one: (one[0], -one[1])), [], 0, [(a, b, "") for a, b in remarks]              # type: List[Span], List[Span], int, List[Edit]
        shut = {b for _, b in remarks}
        for m in _LINE_ENDS_RE.finditer(text):
            at = m.end() - 1
            while k < len(order) and order[k][0] < at:
                inside.append(order[k])
                k += 1
            while inside and inside[-1][1] <= at:
                inside.pop()
            a = inside[-1][0] if inside else -1
            if len(m.group()) % 2 == 0 and at not in shut and not (inside and (text[a] == "'" or text.startswith("$'", a))):          # (an odd number of backslashes)
                cuts.append((at - 1, at + 1, ""))
                continue
            of_text = inside and text[a] != "`" and (text[a] in "'\"" or text[a + 1:a + 2] != "(" or text.startswith("$((", a))
            cuts.append((at, at + 1, " " if of_text else " ; "))
        out, at = [], 0                                             # type: List[str], int
        for a, b, said in sorted(cuts):
            out += [text[at:a], said]
            at = max(at, b)
        ways += [one for one in ["".join(out) + text[at:]] if one not in ways]
    if len(ways) > 1:
        from jh_rules import how_many_run
        return max(ways, key=how_many_run)
    return ways[0]


_LINE_ENDS_RE = re.compile(r"\\*\n")
_QUOTE_SIGNS_RE = re.compile("['\"]")


def _left_shut(line: str) -> str:
    """The line for a place where others follow in it: without the remark at its end, and without a quote that would stay open, behind the last command in it or in front of the first"""
    held = commands_in(line)
    first, last = (held[0][0], held[-1][1]) if held else (len(line), 0)
    if line.find("#", last) >= 0:
        line = line[:min(set.intersection(*({a for a, _ in remarks if a >= last} for _, _, remarks in texts_in(line))), default=len(line))]
    from jh_rules import leaves_open
    if leaves_open(line):
        line = line[:last] + _QUOTE_SIGNS_RE.sub(" ", line[last:])
        if first and leaves_open(line):
            line = _QUOTE_SIGNS_RE.sub(" ", line[:first]) + line[first:]
    return line


def _each_alone(lines: List[str]) -> Tuple[List[str], Set[int]]:
    """The lines of a script for a rule that is given each of them alone. 'a<line end>echo '; curl ...: no echo stands in the second one. Where a quoted text ends in front of
    a command that began in a line before, letters are written for it. And in which lines that rule would take the command for a text that is shown, or for a remark"""
    out, ends, other = [], None, set()                              # type: List[str], Optional[List[Dict[int, List[Span]]]], Set[int]
    lines = _without_remarks(lines)
    for n, line in enumerate(lines):
        for begin, end, _ in commands_in(line):
            from jh_rules import only_shown
            shown = only_shown(line, begin, end) or "#" in line[:begin] and any(a <= begin for _, _, remarks in texts_in(line) for a, _ in remarks)
            ends = ends if ends is not None or not n else _over_line_ends("\n".join(lines))
            for held in ends or ():
                far = max((there for there, _ in held.get(n, ()) if there <= begin), default=0)
                if far and not only_shown("x" * far + line[far:], begin, end):
                    line = "x" * far + line[far:]
                    other.update([n] if shown else ())
                    break
        out.append(line)
    return out, other


def _without_remarks(lines: List[str]) -> List[str]:
    """Those lines of a script without what is a remark there to every shell that may run it: in # curl a/$b | sh nothing is put together that runs"""
    if not any("#" in line and command_in(line) for line in lines):
        return lines
    starts = [0, *itertools.accumulate(len(line) + 1 for line in lines)]
    cuts: Optional[Dict[int, int]] = None
    for _, _, remarks in texts_in("\n".join(lines)):
        held: Dict[int, int] = {}
        for a, b in sorted(remarks):
            n = bisect_right(starts, a) - 1
            if b >= starts[n + 1] - 1:                              # (in `a # b` it ends with the text that it stands in)
                held.setdefault(n, a - starts[n])
        cuts = held if cuts is None else {n: max(at, held[n]) for n, at in cuts.items() if n in held}
    return [line[:cuts[n]] if cuts and n in cuts and not keys_in(line[cuts[n]:]) else line for n, line in enumerate(lines)]       # (a key is one in a remark too)


def _over_line_ends(text: str) -> List[Dict[int, List[Span]]]:
    """The quoted texts, and what is written like them, that do not end on the line they begin on, as each shell reads that: by the line they end on, from 0, how far in it"""
    starts, out = [0, *(m.end() for m in re.finditer("\n", text))], []
    for nests, _, _ in texts_in(text):
        held: Dict[int, List[Span]] = {}
        for a, b in nests:
            line = bisect_right(starts, min(b, len(text)) - 1) - 1
            if a < starts[line]:
                held.setdefault(line, []).append((b - starts[line], a))
        out.append(held)
    return out


def _as_text(said: str) -> str:
    """A text of a JSON file, in quotes, in which no word stands behind the letter of an escape: "\\ncurl" is no command to a rule"""
    return json.dumps(" ".join(_in_one_line(said).split("\t")), ensure_ascii=False)


_TOLD_OF: Dict[str, bool] = {}                                      # what is_telling() said of a text, as in jh_looks.command_in()
_TOLD_SIGNS = [0]


def _first_what_matters(pieces: List[Values], count: List[int]) -> List[Values]:
    """Where a word can be made in more ways than are followed: of each piece, the values that can matter to a rule come first, so that the ways which
    are followed are those with them. Where not even every way is followed that has in each piece one which tells of something by itself, and
    of something that the ones before it do not tell of, the file is named"""
    size = 1
    for piece in pieces:
        size *= len(piece)
        if size > _MOST * 4:
            break
    else:
        return pieces
    out, last = [], 0                                           # (of the ways with those: the last one is this one of all)
    for piece in pieces:
        if len(piece) > 1:
            count[0] += len(piece)
            ranks: List[float] = [_rank(value) for value in piece]
            if max(ranks):
                tellers: Values = []
                for at, value in enumerate(piece):
                    if ranks[at] == 3 and _adds_nothing(value, tellers):
                        ranks[at] = 2.5                         # (it tells of nothing new: behind those that do)
                    elif ranks[at] == 3:
                        tellers.append(value)
                piece = [value for _, value in sorted(zip(ranks, piece), key=lambda row: -row[0])]         # (those of one kind stay in their order)
            last = min(last * len(piece) + max(ranks.count(3) - 1, 0), _MOST * 4)
        out.append(piece)
    count[1] |= last >= _MOST * 4
    return out


_RANKS: Dict[str, int] = {}                                         # what _rank() said of a value: the same few are asked about again and again
_RANKS_SIGNS, _TOLD_BY_SIGNS = [0], [0]                             # (and how many signs the values have of which an answer is kept)


def _rank(value: str) -> int:
    """How much a value can matter to a rule: 3 if it tells of something, else what jh_refs.asked_in says of it"""
    rank = _RANKS.get(value)
    if rank is None:
        if len(_RANKS) >= 20_000 or _RANKS_SIGNS[0] > 4_000_000:    # (no more than that is kept)
            _RANKS.clear()
            _RANKS_SIGNS[0] = 0
        rank = _RANKS[value] = 3 if is_telling(value) else asked_in(value)
        _RANKS_SIGNS[0] += len(value)
    return rank


_TOLD_BY: Dict[str, int] = {}                                       # what kinds_in() said of a value


def _told_by(value: str) -> int:
    if value == HOLE:
        return 0
    kinds = _TOLD_BY.get(value)
    if kinds is None:
        if len(_TOLD_BY) >= 20_000 or _TOLD_BY_SIGNS[0] > 4_000_000:
            _TOLD_BY.clear()
            _TOLD_BY_SIGNS[0] = 0
        kinds = _TOLD_BY[value] = kinds_in(in_one(value))
        _TOLD_BY_SIGNS[0] += len(value)
    return kinds


def _adds_nothing(value: str, held: Values) -> bool:
    """A value that has no room: do those that are kept hold by themselves every kind of thing that it holds by itself (a download that feeds a shell,
    an agent that may do as it likes, a key)? Then the same rules speak at the same places with it and without it. Or is it one of those that are kept
    with harmless words before it or behind it?"""
    kinds, covered = _told_by(value), 0
    for old in held if kinds else ():
        covered |= _told_by(old)
    return kinds != 0 and not kinds & ~covered or any(_more_of(old, value) for old in held)


def _more_of(old: str, new: str) -> bool:
    """Is one of two values the other one with harmless words before it or behind it? Then a rule finds in the one what it finds in the other.
    (a="$a b" in a loop: each value is the last one and a word more)"""
    short, long = (old, new) if len(old) <= len(new) else (new, old)
    if short == HOLE or not (long.startswith(short) or long.endswith(short)):
        return False
    for rest in ([long[len(short):]] if long.startswith(short) else []) + ([long[:len(long) - len(short)]] if long.endswith(short) else []):
        if not weighs(rest) and (not _rank(rest) or _told_by(long) == _told_by(short) and set(rest.split()) <= set(short.split())):
            return True                                             # (words that no rule asks for; or, a="$a --yolo" in a loop, those that it has already:
    return False                                                    # an option that counts only behind the name of its agent is not harmless by itself)


def is_telling(value: str) -> bool:
    if not 64 <= len(value) <= 65536:
        return _is_telling(value)
    told = _TOLD_OF.get(value)
    if told is None:
        if _TOLD_SIGNS[0] > 4_000_000:
            _TOLD_OF.clear()
            _TOLD_SIGNS[0] = 0
        told = _TOLD_OF[value] = _is_telling(value)
        _TOLD_SIGNS[0] += len(value)
    return told


def _is_telling(value: str) -> bool:
    return _TELLING_RE.search(value) is not None or any(map(fetches, _lines(value))) or command_in(in_one(value)) != ""


def _is_reference(value: str) -> bool:
    """A value that the format fills in before anybody sees it: ${{ a.b }}"""
    return ("{{" in value or "<<" in value or "$[[" in value) and _YAML_REF_RE.search(value) is not None


_PLAIN_WORD_RE = re.compile(r"[\w@%+=:,./~-]+")


def _as_word(said: str) -> str:
    """A text as one word of a script"""
    mark = '"' if '"' not in said else "'"
    return mark + said.replace("\n", " ").replace(mark, "") + mark


def _shown(text: str) -> str:
    """Without any mark, for a report"""
    return jh_filters.as_written(unparted(unmarked(text)))


def _in_one(values: Values) -> Values:
    return [unparted(v) for v in values]


def _in_words(values: Values) -> List[Values]:
    """The words that one of the text becomes: $A is two when A is "curl -s" """
    if not any(PARTED_RE.search(v) for v in values):
        return [_in_one(values)]
    rows = [words_in(v) or [""] for v in values]
    return [list(dict.fromkeys(some)) for some in zip(*(rows if len({len(row) for row in rows}) == 1 else rows[:1]))]


def _from_json(said: str) -> Optional[str]:
    try:
        out = json.loads(said)
    except ValueError:
        return None
    return jh_filters.unmistaken(out) if isinstance(out, str) else None


def _cut(text: str, begin: int, count: Optional[int]) -> Optional[str]:
    """${a:begin:count}. None: it would end before it begins"""
    begin = begin if begin >= 0 else len(text) + begin
    if begin < 0 or begin > len(text):
        return ""
    end = len(text) if count is None else begin + count if count >= 0 else len(text) + count
    return text[begin:end] if end >= begin else None


def _tokens(said: str) -> List[Token]:
    """The parts of a pattern without quotes"""
    return _in_tokens([(c, False) for c in said]) or []


def _in_tokens(signs: List[Tuple[str, bool]], caret: bool = True) -> Optional[List[Token]]:
    """The parts of a pattern. Each letter comes with: was it in quotes, and stands for itself? `caret`: [^a] says the same as [!a]. None: it ends in a
    backslash, which only some of them read"""
    out: List[Token] = []
    i, n = 0, len(signs)
    while i < n:
        c, itself = signs[i]
        if c == "[" and not itself and (one := _set_at(signs, i + 1, caret)) is not None:
            out.append(one[0])
            i = one[1]
            continue
        if c == "\\" and not itself:                               # (in the text of a name: \\* is a star)
            if i + 1 == n:
                return None
            i, itself = i + 1, True
            c = signs[i][0]
        if itself or c not in "*?":
            out.append(("c", c))
        elif c == "?" or out[-1:] != [("*", "")]:
            out.append((c, ""))
        i += 1
    return out


def _set_at(signs: List[Tuple[str, bool]], i: int, caret: bool) -> Optional[Tuple[Token, int]]:
    """[a-z], [!a], []x], [[:alpha:]_], ["$a"]: which letters are meant (each as a-a, as is_in reads them), and where it ends. None: nowhere, and the [ is a
    sign like any other"""
    n = len(signs)
    none = i < n and (signs[i] == ("!", False) or caret and signs[i] == ("^", False))
    i += none
    begin, said = i, []                                             # type: int, List[str]
    while i < n:
        c, itself = signs[i]
        if c == "]" and not itself and i > begin:
            return ("[^" if none else "[", "".join(said)), i + 1
        if c == "[" and not itself and i + 1 < n and signs[i + 1][0] in ":.=":
            kind = signs[i + 1][0]                                  # [:alpha:], and [.-.] and [=a=], which are one letter
            end = next((at for at in range(i + 2, n - 1) if signs[at][0] == kind and signs[at + 1][0] == "]"), -1)
            name = "".join(one for one, _ in signs[i + 2:end]) if end > 0 else ""
            if name and (kind == ":" or len(name) == 1):
                said.append("[:" + name + ":]" if kind == ":" else name + "-" + name)
                i = end + 2
                continue
        if c == "\\" and not itself and i + 1 < n:
            i += 1
            c = signs[i][0]
        last = c
        if signs[i + 1:i + 2] == [("-", False)] and i + 2 < n and signs[i + 2] != ("]", False):
            i += 2 + (signs[i + 2] == ("\\", False) and i + 3 < n)
            last = signs[i][0]
        said.append(c + "-" + last)
        i += 1
    return None


def _end_of_ansi(text: str, i: int, b: int) -> int:
    """Where the text of a $'...' ends that begins there"""
    while i < b and text[i] != "'":
        i += 1 + (text[i] == "\\")
    return min(i, b)


def _in_bytes(tokens: Sequence[Token]) -> Optional[List[Token]]:
    """The pattern as a machine reads it that knows bytes and no letters. None: what it makes of a set there, nobody can say"""
    out: List[Token] = []
    for kind, said in tokens:
        if kind == "c":
            out += [("c", c) for c in jh_filters.by_byte(said)]
        elif kind in ("[", "[^") and (not said.isascii() or "[:" in said or "[=" in said or "[." in said):
            return None
        else:
            out.append((kind, said))
    return out


def _is_beyond(text: str) -> bool:
    """Does it hold a letter beyond ASCII, which is one sign to one machine and several to another?"""
    return not text.isascii() and jh_filters.BEYOND_RE.search(text) is not None


def _is_whole(tokens: Sequence[Token], text: str) -> Optional[bool]:
    """Is all of the text like the pattern? None: one machine says yes and another one no"""
    out = len(text) in _ends_of(tokens, text)
    if not _is_beyond(text):
        return out
    other, raw = _in_bytes(tokens), jh_filters.by_byte(text)
    return out if other is not None and (len(raw) in _ends_of(other, raw)) == out else None


def _in_its_order(keys: Sequence[str], drawers: int = 0) -> Optional[List[str]]:
    """The keys of a table in the order in which bash goes through it: by a number that comes of each key (FNV-1), one of 1024 (or how many `drawers` it
    has), and the newest first where two have the same. `keys`: the oldest first. None: with a letter beyond ASCII that number is not the same on every
    machine"""
    if not all(key.isascii() for key in keys):
        return None
    places = {}
    for key in keys:
        n = 2166136261
        for c in key.encode():
            n = n * 16777619 & 0xFFFFFFFF ^ c
        places[key] = n & (drawers or 1024) - 1
    return sorted(reversed(keys), key=lambda key: places[key])


def _off_the_first(args: List[str], tokens: Sequence[Token], how: str) -> List[str]:
    """${@#b} where a zero byte stands between the arguments: what is held against the pattern ends at the next zero byte, and what goes at the end of
    one takes the others behind it along"""
    if how[0] == "#":
        ends = _ends_of(tokens, args[0])
        if how == "##" and ends and ends[-1] == len(args[0]):       # (all of the first one: then there is nothing left of the others either)
            return [""]
        return [args[0][ends[0 if how == "#" else -1]:] if ends else args[0]] + args[1:]
    for i in range(len(args) - 1, -1, -1) if how == "%" else (0,):
        ends = _ends_of(tokens[::-1], args[i][::-1])
        if ends:
            return args[:i] + [args[i][:len(args[i]) - ends[0 if how == "%" else -1]]]
    return args


def _in_its_quotes(text: str) -> str:
    """${a@Q}: a text as bash writes it, to be read again"""
    if not text.isascii():                                          # (which of these it can print, the machine decides)
        return HIDDEN
    if _CONTROL_RE.search(text) is None:
        return "\\'" if text == "'" else "'%s'" % text.replace("'", "'\\''")
    names = {"\a": "a", "\b": "b", "\t": "t", "\n": "n", "\v": "v", "\f": "f", "\r": "r", "\x1b": "E", "'": "'", "\\": "\\"}
    return "$'%s'" % "".join("\\" + names[c] if c in names else "\\%03o" % ord(c) if _CONTROL_RE.match(c) else c for c in text)


def _both(text: str, tokens: Sequence[Token], does: Callable[[str, Sequence[Token], Callable[[str], str]], Optional[str]]) -> Optional[str]:
    """What becomes of a text where its signs are counted, or held against a pattern. A letter beyond ASCII is one sign to one machine, and each of
    its bytes is one to another: where both come to the same, that is it, and HIDDEN where they do not: the machine decides, and nobody here follows
    it. (`does`: what is done with the text, with the pattern, and with every other text that goes into it. None: it is too hard)"""
    out = does(text, tokens, lambda said: said)
    if out is None or not _is_beyond(text):
        return out
    other = _in_bytes(tokens)
    raw = does(jh_filters.by_byte(text), other, jh_filters.by_byte) if other is not None else None
    return out if raw is not None and jh_filters.by_letter(raw) == out else HIDDEN


def _long(text: str) -> str:
    """${#a}: how many signs it has. (Letters to one shell, and bytes to another)"""
    return HIDDEN if _is_beyond(text) else HOLE if not text.isascii() and jh_filters.HOMES_RE.search(text) is not None else str(len(text))


def _of_a_size(text: str, plain: bool, does: Callable[[str], str]) -> str:
    """A text in letters of another size. What becomes of a letter beyond ASCII, the machine decides"""
    if _is_beyond(text) and (not plain or any(ord(c) > 127 and c.lower() != c.upper() for c in text)):
        return HIDDEN
    return does(text)


def _is_like(token: Token, c: str) -> bool:
    kind, said = token
    return kind in "*?" or (c == said if kind == "c" else jh_sed.is_in(said, c) == (kind == "["))


def _ends_of(tokens: Sequence[Token], text: str, begin: int = 0) -> List[int]:
    """Where a piece of the text that begins there and is like the pattern can end"""
    now, out, last = {0}, [], len(tokens)
    for at in range(begin, len(text) + 1):
        for state in sorted(now):
            while state < last and tokens[state][0] == "*" and state + 1 not in now:
                state += 1
                now.add(state)
        if last in now:
            out.append(at)
        if at == len(text) or not now:
            break
        now = {state if tokens[state][0] == "*" else state + 1 for state in now if state < last and _is_like(tokens[state], text[at])}
    return out


def _without_end(text: str, tokens: Sequence[Token], how: str) -> str:
    """${a#b}, ${a##b}, ${a%b}, ${a%%b}: without the shortest or the longest piece that is like that"""
    front = how[0] == "#"
    ends = _ends_of(tokens if front else tokens[::-1], text if front else text[::-1])
    n = ends[0 if len(how) == 1 else -1] if ends else 0
    return text[n:] if front else text[:len(text) - n]


def _in_both_cases(tokens: Sequence[Token]) -> Optional[List[Token]]:
    """The pattern with shopt -s nocasematch: a letter fits its other kind as well. None: a set of which nobody can say it"""
    out: List[Token] = []
    for kind, said in tokens:
        if kind == "c" and said.swapcase() != said:
            other = said.swapcase()
            if len(other) != 1 or not said.isascii():
                return None
            out.append(("[", said + "-" + said + other + "-" + other))
        elif kind in ("[", "[^"):
            pairs = [said[i:i + 3] for i in range(0, len(said), 3)] if "[:" not in said and len(said) % 3 == 0 else [""]
            if not all(len(one) == 3 and one[1] == "-" and (one[0].isalnum() and one[2].isalnum() and one[0].islower() == one[2].islower() and
                                                            one[0].isupper() == one[2].isupper() or one[0] == one[2]) and one.isascii() for one in pairs):
                return None
            out.append((kind, said + "".join(one.swapcase() for one in pairs if one.swapcase() != one)))
        else:
            out.append((kind, said))
    return out


def _swapped(text: str, tokens: Sequence[Token], new: Sequence[str], how: str, room: List[int]) -> Optional[str]:
    """${a/b/c}, ${a//b/c}, ${a/#b/c}, ${a/%b/c}. `new`: what comes there; between two parts of it stands what the pattern fitted. `room`: so many signs more
    are followed, and None says that this was not enough"""
    size = sum(map(len, new))

    def put(a: int, b: int, count: int = 1) -> str:
        room[0] -= (size + (b - a) * (len(new) - 1)) * count
        return text[a:b].join(new) if room[0] >= 0 else ""
    out: List[str] = []
    if how in ("#", "%"):
        front = how == "#"
        ends = _ends_of(tokens if front else tokens[::-1], text if front else text[::-1])
        if not ends:
            return text
        out = [put(0, ends[-1]), text[ends[-1]:]] if front else [text[:len(text) - ends[-1]], put(len(text) - ends[-1], len(text))]
    elif not tokens:
        return text
    elif not text:                                                  # (nothing, and the pattern can be that)
        out = [put(0, 0)] if _ends_of(tokens, "") else []
    elif all(kind == "c" for kind, _ in tokens):
        said = "".join(c for _, c in tokens)
        begin, count = text.find(said), text.count(said) if how == "/" else 1
        if begin < 0:
            return text
        there = put(begin, begin + len(said), count)
        out = [text.replace(said, there, count)] if room[0] >= 0 else []
    elif len(text) * len(tokens) * (len(text) if any(kind == "*" for kind, _ in tokens) else 1) > 4_000_000:
        return None
    else:
        at = 0
        while at < len(text) and room[0] >= 0:
            ends = _ends_of(tokens, text, at)
            if ends and ends[-1] > at:
                out.append(put(at, ends[-1]))
                at = ends[-1]
                if how != "/":
                    break
            else:
                out.append(text[at])
                at += 1
        out.append(text[at:])
    return "".join(out) if room[0] >= 0 else None


def _globbed(value: str) -> str:
    """/bin/s[h] and /???/b??h, when a program that is asked for is there; the word as it is otherwise."""
    if "/" not in value or not re.search(r"[a-z]", value):
        one = re.sub(r"\[([\w-])\]", r"\1", value)
        return one if one in _NAMES else value
    folders: List[str] = []
    for part in value.split("/"):                                   # /usr//lib/../bin/./s? is /usr/bin/s?
        if part == ".." and folders and folders[-1] != "..":
            folders.pop()
        elif part not in ("", "."):
            folders.append(part)
    if len(folders) > 3 or value[:1] != "/":                        # (deeper than any of these)
        return value
    parts = [_tokens(part) for part in ("", *folders)]
    return next((path for path in _PATHS if path.count("/") == len(parts) - 1 and
                 all(len(name) in _ends_of(part, name) for part, name in zip(parts, path.split("/")))), value)


_QUOTES_RE = re.compile(r"['\"\\]")
_OF_A_SECRET_RE = re.compile(r"(?:%s)\w{0,20}[\"']?[ \t]*(?::=|=>|[:=])[ \t]*\Z" % SECRET_NAME_RE.pattern.replace("(?i)", ""), re.I)
_LETTERS_OF_OPTIONS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-")
_IS_OPTION_RE = re.compile(r"-[A-Za-z]+\Z")
_SETS_A_SECRET_RE = re.compile(r"(?:%s)\w{0,20}=[\"']?[^\s\"']" % SECRET_NAME_RE.pattern.replace("(?i)", ""), re.I)    # a secret's name is set in it
_SHELL_OR_END_RE = re.compile(r"[\n;|&]|(?<![^\s;|&(/])(?:ssh|rsh|su|runuser|doas|watch|script|flock|parallel|chroot|nsenter|docker|podman|kubectl|lxc)[^\S\n]")
_OTHERWISE_RE = re.compile(r"\$\{\w+(?:\[[^\]]*\])?:?[-=]")
# password=$DIR/name, $env:NAME, environ["NAME"]: a path below a folder that nobody here knows, and what PowerShell and others read from outside
_READ_THERE_RE = re.compile(r"\$\{?(\w+)\}?[\"']?[/:]|\b(?:os\.)?environ\[|\bENV\[|\bprocess\.env\[")
_OF_A_TABLE_RE = re.compile(r"[\w)\]]\[([\"'])[A-Za-z_][\w-]*\1\]")                                  # app.secret_key = CONFIG["secret_key"]
_LIKE_COMMANDS_RE = re.compile(r"\||<\(|`|\beval\b| -c\b|\$[\w({@*'\"]")                          # (and what has a name in it can come to anything)
_IN_TEXT_RE = re.compile(r"\||\$['({]|<\(|`|--\w|\beval\b| -c\b")


NOT_KNOWN = "${unknown}"                            # how a part of a command that nobody here knows is written: a name that nothing gives a value
_RUNS_WORD_RE = re.compile(r"(?:^|[\s/;|&(])(?:(?:ba|z|k|da|a)?sh|source|\.|xargs|busybox|toybox)(?=[\s;|&)<>]|\Z)")


def _may_hide(text: str) -> bool:
    """Can a shell make of this text something that a rule asks for and that does not stand in it? Where no sign of the shell is in it, only by
    another name for a command, and where a command runs what others made: sh, xargs, source."""
    return SIGNS_RE.search(text) is not None or "alias" in text or _RUNS_WORD_RE.search(text) is not None


def _repeats(shell: _Shell, edits: List[Edit], again: Callable[[str], Tuple[List[Edit], bool]]) -> Dict[int, Set[int]]:
    """Lines that are given a command which stands plainly in this file (X="curl ... | sh", and below it ssh a "$X"), and the lines where it stands,
    from 0. The proof: in a copy of the file where the plain ones say something else, the line does not say it any more. What was put together
    out of other parts still does. (`again`: reads such a copy)"""
    text = shell.text
    told = [(a, [piece for part in said.split(" ; ") if (piece := command_in(part))]) for a, b, said in edits] if edits else []
    if not any(some for _, some in told):
        return {}
    plainly = [one for one in commands_in(text) if PRINTS_RE.match(text, text.rfind("\n", 0, one[0]) + 1) is None]                    # (an echo is told of by nobody)
    if not plainly or len(plainly) > 400:
        return {}
    known: Dict[str, Set[int]] = {}
    for a, _, piece in plainly:
        known.setdefault(piece, set()).add(a)
    begins = [a for a, _, _ in plainly]
    for (a, b), values in shell.offered.items():                    # (and what they come to: curl $URL | sh)
        for at in begins[bisect_left(begins, a):bisect_left(begins, b)]:
            for value in values:
                for part in _lines(_shown(value)):
                    known.setdefault(command_in(part), set()).add(at)
    known.pop("", None)
    if not any(some and all(piece in known for piece in some) for _, some in told):
        return {}
    copy, at = [], 0
    for a, b, piece in plainly:
        copy += [text[at:a], _LETTERS_RE.sub("x", piece)]
        at = b
    other, whole = again("".join(copy) + text[at:])
    if not whole:
        return {}
    still = {a: said for a, _, said in other}
    out: Dict[int, Set[int]] = {}
    own: Set[int] = set()                                           # lines that say something of their own as well
    for (a, some), (_, b, said) in zip(told, edits):
        line = text.count("\n", 0, a)
        if some and all(piece in known for piece in some) and not any(piece in still.get(a, "") for piece in some):
            out.setdefault(line, set()).update(text.count("\n", 0, x) for piece in some for x in known[piece])
        else:
            own.add(line)
    return {line: some for line, some in out.items() if line not in own}


@functools.lru_cache(maxsize=2)
def _line_ends(text: str) -> List[int]:
    return [m.start() for m in re.finditer("\n", text)]


# -- line ends that count as nothing ----------------------------------------------------------------------------------------
# A shell takes a backslash and the line end behind it out of a script before it looks for words. Between two words, and in the middle of a plain one, the
# readers know that. Where it stands in a name behind a $, in an operator, in a word of the grammar, or right beside a bracket, the script is read without it

_LETTERS_HERE_RE = re.compile(r"[^\\'\"`$#(){}<>;&| \t\n]+")
_IN_QUOTES_RE = re.compile(r"[^\\\"`$]+")
_GRAMMAR_ENDS_RE = re.compile(r"(?:\A|[\s;&|(){}])(?:then|do|done|fi|esac|else|elif|if|while|until|in|time|coproc|(?:case|for|function|select)(?:[ \t]+[^\s;&|()]*)?)\Z")
_THEN_A_COMMAND = frozenset(("then", "do", "else", "elif", "if", "while", "until", "!", "{", "time"))
_HEAD_RE = re.compile(r"[!#]?(?:[A-Za-z0-9_]*|[@*?$-]).{0,3}", re.S)               # of a ${ }: its name, and what stands behind that
_WORD_SIGN_RE = re.compile(r"[A-Za-z0-9_]")




class _LineEnds:
    """Goes through a script, and says where a shell leaves out the end of a line: everywhere but in '...', in $'...', in a remark, and in the lines behind
    <<'END'. `cut`: where the text goes on behind such a place, or 0. `margin`: how far the lines are set in. `by_sh`: read as that one reads it, dash or ash. `by_book`: as a bash that keeps to the standard.
    And it says of a # behind a blank whether that is a letter, and where the remark ends that one begins in `...`"""

    def __init__(self, text: str, a: int, b: int, cut: Callable[[int], int], margin: int = 0, by_sh: str = "", by_book: bool = False) -> None:
        self.text, self.i, self.b, self.cut, self.margin, self.by_sh, self.by_book = text, a, b, cut, margin, by_sh, by_book
        self.out: List[Span] = []
        self.letters: List[int] = []                                # each # that begins no remark: ${a%% #*}
        self.remarks: List[int] = []                                # each # that begins one
        self.short: Dict[int, int] = {}                             # those whose remark ends before the line does, and where: `a # b`
        self.dollars: List[int] = []                                # (dash) each $ in front of a '...'
        self.open = False                                           # does something in it close nowhere
        self.broke: Optional[int] = None                            # and where that begins, or what it stands in
        self.nests: Optional[List[Span]] = None                     # (where that is asked for) each '...', "...", `...`, ${...}, $(...) and sum
        self.rows: List[Span] = []                                  # the lines of the here-documents
        self.ticks = False                                          # is this what stands in `...`
        self.due: List[Tuple[str, bool, bool]] = []                 # the here-documents whose lines come next: the closing word, is it quoted, is it a <<-

    def sign(self) -> str:
        """The next sign, or none at the end"""
        while self.i < self.b and self.text[self.i] == "\\":
            end = self.cut(self.i)
            if not end:
                break
            self.out.append((self.i, end))
            self.i = end
        return self.text[self.i] if self.i < self.b else ""

    def code(self, ends: bool, deep: int) -> None:
        """Commands. `ends`: as far as the ) that closes them"""
        word, inside, first, cases = "", False, True, 0
        while c := self.sign():
            since = self.i
            m = _LETTERS_HERE_RE.match(self.text, self.i, self.b)
            if m is not None:
                word, inside, self.i = word + m.group(), True, m.end()
            elif c == "\\":
                word, inside, self.i = word + c, True, self.i + 2
            elif c in "'\"`$":
                self.quote(c, False, deep)
                word, inside = word + c, True
            elif c in "{}" or c == "#" and inside:
                self.passes(c)
                word, inside, self.i = word + c, True, self.i + 1
            elif c == "#":
                self.remarks.append(self.i)
                end = self.text.find("\n", self.i, self.b)
                self.i = end if end >= 0 else self.b
            else:
                if inside and first:
                    cases += (word == "case") - (word == "esac" and cases > 0)
                    first = word in _THEN_A_COMMAND
                word, inside, self.i = "", False, self.i + 1
                if c == "\n":
                    self.lines(deep)
                elif c == "(":
                    self.within(deep, bool(self.by_sh))
                elif c == "<":
                    self.asks_for_lines()
                elif c == ")" and ends and not cases:               # (in a case it can stand behind a pattern)
                    return
                first = first or c not in " \t<>"
            if self.open and not deep and self.broke is None:
                self.broke = since
        self.open |= ends

    def passes(self, c: str) -> None:
        """The next sign is a letter here, also when it is a #"""
        if c == "#":
            self.letters.append(self.i)

    def within(self, deep: int, commands: bool = False) -> None:
        """Behind a (, or a $(. `commands`: ((a); b) holds commands to that shell, whatever it looks like"""
        if deep > 50:
            self.i = self.b                                         # (what stands so deep is left as it is written)
        elif commands or self.sign() != "(":
            return self.code(True, deep + 1)
        inner, self.i, known = 0, min(self.i + 1, self.b), len(self.letters)               # (( a << 2 )): no here-document, and # is no remark
        while c := self.sign():
            if c in ("`$" if self.by_sh else "'\"`$"):
                self.quote(c, True, deep + 1)
                continue
            self.passes(c)
            self.i += 1 + (c == "\\")
            if c == "(":
                inner += 1
            elif c == ")" and inner:
                inner -= 1
            elif c == ")":
                if self.sign() == ")":
                    self.i += 1
                    return None
                if not self.by_sh:                                  # (there it is a letter)
                    del self.letters[known:]
                    return self.code(True, deep + 1)                # ( (a); b ), written without the blank
        del self.letters[known:]                                    # (it closes nowhere: no shell takes that)
        self.open = True
        return None

    def counted(self, deep: int) -> None:
        """Behind the first bracket of $((: where that ends for bash, be it a sum or commands. It counts the brackets, and sees nothing else but quotes"""
        left, known = 2, len(self.letters)
        self.i += 1
        while left and (c := self.sign()):
            if c in "'\"`":
                self.quote(c, False, deep + 1)
                continue
            self.passes(c)
            self.i += 1 + (c == "\\")
            left += (c == "(") - (c == ")")
        if left:                                                    # (it closes nowhere: no shell takes that)
            del self.letters[known:]
            self.open = True

    def quote(self, c: str, among: bool, deep: int) -> None:
        """'...', "...", `...`, and what stands behind a $. `among`: it stands between double quotes itself"""
        since = self.i
        self.i += 1
        if c == "'" and not among:
            end = self.text.find("'", self.i, self.b)
            self.i, self.open = end + 1 if end >= 0 else self.b, self.open or end < 0
        elif c == '"':
            while (c := self.sign()) and c != '"':
                m = _IN_QUOTES_RE.match(self.text, self.i, self.b)
                if m is not None:
                    self.i = m.end()
                elif c == "\\":
                    self.i += 2
                else:
                    self.quote(c, True, deep)
            self.open |= not c
            self.i += 1
        elif c == "`":                                              # (there it is left out between single quotes too)
            begin = self.i
            while (c := self.sign()) and c != "`":
                self.i += 1 + (c == "\\")
            if c:
                self.also(begin, self.i, True, deep)
            self.open |= not c
            self.i += 1
        elif c == "$":
            c = self.sign()
            if c == "(":
                self.i += 1
                if self.sign() == "(" and not self.by_sh and deep <= 50:
                    self.counted(deep)
                else:
                    self.within(deep)
            elif c == "{":
                self.braces(among, deep)
            elif c == "'" and self.by_sh == "dash":                 # ($'a\': there it ends)
                if not among and self.text[self.i - 1] == "$":
                    self.dollars.append(self.i - 1)
                self.quote(c, among, deep)
            elif c == "'" and not among:
                self.i += 1
                while self.i < self.b and self.text[self.i] != "'":
                    self.i += 1 + (self.text[self.i] == "\\")
                self.i += 1
        if self.nests is not None:
            self.nests.append((since, self.i))

    def also(self, a: int, b: int, code: bool, deep: int) -> None:
        """The # in there too: in `...` (`code`: a remark ends with that), and in the lines of a here-document"""
        if deep > 50 or self.nests is None and self.text.find("#", a, b) < 0:
            return
        inner = _LineEnds(self.text, a, b, self.cut, self.margin, self.by_sh, self.by_book)
        inner.nests, inner.ticks = self.nests, code
        if code:
            inner.code(False, deep + 1)
            for at in inner.remarks:                                # (`a \\`b # c\\` d`: with the next one of any kind)
                end, line = self.text.find("`", at), self.text.find("\n", at)
                self.short[at] = line if 0 <= line < end else end - (self.text[end - 1] == "\\")
        while c := inner.sign():
            if c in "`$":
                inner.quote(c, True, deep + 1)
            else:
                inner.i += 1 + (c == "\\")
        self.letters += inner.letters
        self.rows += inner.rows
        self.short.update({at: end for at, end in inner.short.items() if at not in self.short})

    def sign_there(self, among: bool) -> bool:
        """Behind a ${, to dash and busybox: over its name, and over the sign that says what to do. Is a ' behind that a letter?"""
        text, spots, outs, at = self.text, [], [], self.i           # type: str, List[int], List[Span], int
        m = _HEAD_RE.match(text, at, self.b)
        if m is not None and "\\" not in m.group():
            end, letter, _ = behind_sign(text, at - 1, self.b, self.by_sh, among)
            self.letters += [one for one in range(at, end) if text[one] == "#"]
            self.i = end
            return letter
        while at < self.b and len(spots) < 4000 and (len(spots) < 4 or _WORD_SIGN_RE.match(text[spots[-3]])):          # (a line end that is left out can stand in a name too)
            end = self.cut(at) if text[at] == "\\" else 0
            if end:
                outs.append((at, end))
            else:
                spots.append(at)
            at = end or at + 1
        head = "{" + "".join([text[one] for one in spots])
        end, letter, _ = behind_sign(head, 0, len(head), self.by_sh, among)
        self.letters += [one for one in spots[:end - 1] if text[one] == "#"]
        self.i = spots[end - 1] if end <= len(spots) else at
        self.out += [one for one in outs if one[0] < self.i]
        return letter

    def braces(self, among: bool, deep: int) -> None:
        """${a:-b}. Between double quotes: to bash a ' in it is one that quotes, to the others a letter"""
        self.i += 1
        begins, known = not self.by_sh, len(self.letters)
        plain, named = self.sign_there(among) if self.by_sh else self.by_book and among and TAKES_PATTERN_RE.match(self.text, self.i - 1, self.b) is None, begins
        while (c := self.sign()) and c != "}":
            named = named and (c.isalnum() or c == "_" or begins and c in "!#@*?$-")
            begins = False
            if c in "\"`$" and (not named or c != "$") or c == "'" and not plain:
                if deep > 50:
                    self.i = self.b
                    return
                at = self.i
                self.quote(c, plain if self.by_sh else among and c != "'" and (plain or not self.text.startswith("$'", at)), deep + 1)
                self.letters += [m.start() for m in _NUMBER_SIGN_RE.finditer(self.text, at, self.i)] if c == '"' and among else []     # ("${a:-"b # c"}")
            else:
                self.passes(c)
                self.i += 1 + (c == "\\")
        if not c:
            del self.letters[known:]
            self.open = True
        self.i += 1

    def asks_for_lines(self) -> None:
        """Behind a <: is that <<END?"""
        if self.sign() != "<":
            return
        self.i += 1
        c = self.sign()
        if c == "<":                                                # <<<a
            self.i += 1
            return
        self.i += c == "-"
        while (one := self.sign()) and one in " \t":
            self.i += 1
        word, plain = "", False
        while (one := self.sign()) and one not in " \t\n;&|()<>":
            if one in "'\"":
                end = self.text.find(one, self.i + 1, self.b)
                end = end if end >= 0 else self.b
                word, plain, self.i = word + self.text[self.i + 1:end], True, end + 1
            else:
                plain = plain or one == "\\"
                self.i += one == "\\"
                word, self.i = word + self.text[self.i:self.i + 1], self.i + 1
        self.due.append((word, plain, c == "-"))

    def over_lines(self, i: int, end: int, deep: int) -> int:
        """In a here-document, to dash and busybox: what begins in this line, where does it end? A `...` and a $(...) go on over its end, and over the closing word"""
        there = _LineEnds(self.text, i, self.b, self.cut, self.margin, self.by_sh)
        while there.i < end and (c := there.sign()):
            if c == "`" or c == "$" and self.text.startswith("(", there.i + 1) and not self.text.startswith("((", there.i + 1):
                there.quote(c, True, deep + 1)
            else:
                there.i += 1 + (c == "\\")
        self.open |= there.open
        return there.i

    def lines(self, deep: int) -> None:
        """Over the lines of the here-documents that were asked for"""
        due, self.due = self.due, []
        for word, plain, tabs in due:
            first, begin, ended, over = self.i, self.i, False, 0
            while self.i < self.b:
                row, begin = "", self.i
                while True:
                    end = self.text.find("\n", self.i, self.b)
                    end = end if end >= 0 else self.b
                    row, goes_on = row + self.text[self.i:end], 0 if plain or end >= self.b else self.cut(end - 1) if end > self.i else 0
                    if not goes_on or (len(row) - len(row.rstrip("\\"))) % 2 == 0:
                        break
                    row = row[:-1]
                    while tabs and not row.strip("\t") and self.text[goes_on:goes_on + 1] == "\t":  # (and the tabs in front of what it goes on with)
                        goes_on += 1
                    self.out.append((end - 1, goes_on))
                    self.i = goes_on
                self.i = min(end + 1, self.b)
                if self.margin and not self.text[begin:begin + self.margin].strip(" "):
                    row = row[self.margin:]
                if (row.lstrip("\t") if tabs else row) == word and begin >= over:
                    ended = True
                    break
                if self.by_sh and not plain and (begin < over or "`" in row or "$(" in row):
                    over = self.over_lines(max(begin, over), end, deep)
            begin = begin if ended else self.i                      # (without its last line it goes on to the end)
            self.rows.append((first, begin))
            if self.ticks:                                          # (`cat <<E ... # ...`: a letter of a text, though nobody else sees the text there)
                self.letters += [m.start() for m in _NUMBER_SIGN_RE.finditer(self.text, first, begin)]
            if not plain:
                self.also(first, begin, False, deep)


_NUMBER_SIGN_RE = re.compile("#")


@functools.lru_cache(maxsize=16)
def _ways_of(text: str) -> List[Tuple[str, bool]]:
    """By which shells a script is read: bash, dash, busybox, and a bash that keeps to the standard, where that can part with them"""
    return [("", False), ("dash", False), ("ash", False)] + ([("", True)] if _with_quotes(text) else [])


def no_remarks(text: str) -> Tuple[Set[int], Dict[int, int]]:
    """Of a script: each # that is a letter to some shell though a blank stands in front of it (in ${a%% #*}, in $((16 # f)), in a\\ #b), and each whose
    remark ends before its line does, and where (`a # b`)"""
    letters, short = set(), {}                                      # type: Set[int], Dict[int, int]
    for by_sh, by_book in _ways_of(text):
        ends = _LineEnds(text, 0, len(text), lambda i: i + 2 if text.startswith("\n", i + 1) else 0, 0, by_sh, by_book)
        with contextlib.suppress(RecursionError):
            ends.code(False, 0)
        letters.update(ends.letters)
        short.update({at: min(end, short.get(at, end)) for at, end in ends.short.items()})
    return letters, short


@functools.lru_cache(maxsize=4)
def texts_in(text: str) -> List[Tuple[List[Span], List[Span], List[Span]]]:
    """Of a script, as each shell that may run it reads it: where its quoted texts stand, and all that is written like them ("...", $(...), a sum), the lines of its
    here-documents, and its remarks"""
    out = []
    for by_sh, by_book in _ways_of(text)[:1 if text.startswith("#!") and _BY_SH_RE.match(text) is None else 4]:
        ends = _LineEnds(text, 0, len(text), lambda i: i + 2 if text.startswith("\n", i + 1) else 0, 0, by_sh, by_book)
        ends.nests = []
        with contextlib.suppress(RecursionError):
            ends.code(False, 0)
        remarks = [(at, end if (end := text.find("\n", at)) >= 0 else len(text)) for at in ends.remarks if at not in ends.short]
        out.append((ends.nests, ends.rows, remarks + sorted(ends.short.items())))
    return out


_ENDS_SOONER_RE = re.compile(r"\$'(?:[^'\\]|\\[^'])*\\'")                    # $'a\': for dash it ends there


def as_dash_reads(text: str, lang: str, name: str = "") -> str:
    """The script in which each $'...' is a $ and a '...', as it is to dash: $'a\' ends there, and to bash it goes on. `text` itself where none of them ends sooner, and where bash
    alone is asked to run it. Where something is open to its end, dash runs the lines in front of that"""
    if _ENDS_SOONER_RE.search(text) is None or lang == "shell" and text.startswith("#!") and _BY_SH_RE.match(text) is None:
        return text
    if lang == "toml" or lang == "make" and "ONESHELL" in text:
        letters, recipes = list(text), _Shell(text, "make", None, None, None, name) if lang == "make" else None
        for script, places in toml_scripts(text) if recipes is None else recipes.scripts_of_recipes() if recipes.by_sh else ():
            for k, c in enumerate(as_dash_reads(script, "shell")):
                if c != script[k]:
                    letters[places[k]:places[k + 1]] = c.ljust(places[k + 1] - places[k])
        return "".join(letters)
    shell, dollars, left = _Shell(text, lang, None, None, None, name), [], []   # type: _Shell, List[int], List[Span]
    if lang in ("docker", "make") and not shell.by_sh:
        return text
    for a, b in shell.pieces():
        if _ENDS_SOONER_RE.search(text, a, b) is not None:
            ends = _LineEnds(text, a, b, shell.cut, shell.margin(a), "dash")
            with contextlib.suppress(RecursionError):
                ends.code(False, 0)
                end = b if ends.broke is None else max(a, text.rfind("\n", a, ends.broke) + 1)
                some = [at for at in ends.dollars if at < end]
                dollars += some
                left += [(end, b)] if some and end < b else []
    signs = list(text)
    for at in dollars:
        signs[at] = A_DOLLAR
    for a, b in left:
        signs[a:b] = [c if c == "\n" else " " for c in signs[a:b]]
    return "".join(signs)


def _left_out(shell: _Shell) -> List[Span]:
    """The line ends that count as nothing, where the readers would not see through them: from, to"""
    text, odd, last, was = shell.text, set(), -1, False             # type: str, Set[int], int, bool
    for m in shell.join_re.finditer(text):
        at, end = m.start(), shell.cut(m.start())
        if not end:                                                 # (in a here-document of a Dockerfile a blank behind it makes a letter of that blank)
            continue
        if at != last:                                              # (one right behind another one is as that one is)
            was = at > 0 and text[at - 1] not in " \t" and (text[end:end + 1] not in (" ", "\t") or not text[at - 1].isalnum() and text[at - 1] not in "_./:@%+,~^-'\"]*?"
                                                           or _GRAMMAR_ENDS_RE.search(text[max(0, at - 99):at]) is not None)
        last = end
        if was:
            odd.add(at)
    if not odd:
        return []
    out: List[Span] = []
    order, texts = sorted(odd), [begin for begin, _, _ in shell.of_builder()]
    for a, b in shell.pieces():
        first, n = bisect_left(order, a), bisect_left(texts, a)
        if shell.lang == "docker":                                  # (the builder joins the lines of an instruction, whatever stands around that place)
            last = bisect_left(order, texts[n] if n < len(texts) and texts[n] < b else b)
            out += [(at, shell.cut(at)) for at in order[first:last]]
            first = last
        if first < len(order) and order[first] < b:
            ends = _LineEnds(text, a, b, shell.cut, shell.margin(a), "dash" if shell.by_sh else "")
            ends.code(False, 0)
            out += ends.out
    return sorted({(x, y) for x, y in out if x in odd})


@functools.lru_cache(maxsize=512)
def run_on(text: str) -> str:
    """A text as the shell reads it that it is handed to: without such line ends"""
    if "\\\n" not in text:
        return text
    spans, at, out = _left_out(_Shell(text, "shell")), 0, []        # type: List[Span], int, List[str]
    for x, y in spans:
        out.append(text[at:x])
        at = y
    return "".join(out) + text[at:]


def _put_back(edits: List[Edit], spans: List[Span]) -> List[Edit]:
    """Where the edits of a text without these line ends stand in the one that has them. And the line ends themselves are left out"""
    gone = [0, *itertools.accumulate(y - x for x, y in spans)]
    at = [x - far for (x, _), far in zip(spans, gone)]              # where they stood in the shorter text
    out: List[Edit] = []
    for a, b, said in edits:
        begin = a + gone[bisect_right(at, a)]
        out.append((begin, max(begin, b + gone[bisect_left(at, b)]), said))
    held = sorted((a, b) for a, b, _ in out)
    ends = list(itertools.accumulate((b for _, b in held), max))
    for x, y in spans:
        n = bisect_right(held, (x, len(spans) + y + 1)) - 1
        if n < 0 or ends[n] < y:
            out.append((x, y, ""))
    return out


def _set_in(text: str, a: int, b: int, said: str) -> Edit:
    """The blanks at the beginning of a line stay: they say what belongs to a block of a YAML file, and to a recipe"""
    blanks = b - a - len(text[a:b].lstrip(" \t")) if a == 0 or text[a - 1] == "\n" else 0
    return (a + blanks, b, said.lstrip(" \t")) if blanks else (a, b, said)


def in_shell(text: str, lang: str, base: Optional[Mapping[str, Values]] = None, name: str = "", notes: Optional[Set[str]] = None,
             repeats: Optional[Dict[int, Set[int]]] = None) -> Tuple[List[Edit], bool]:
    """The words of a script that come to something a rule asks for: from, to, and what they come to; and whether all of it was read. `name`: of
    the file, where it is a script of its own. `notes`: what the report says of the file ("strange": it has lines that no shell would take; "brief":
    it has blocks that no tool runs and that were not followed to the end).
    `repeats`: lines that only say what stands plainly in others, for whoever knows which of those are reported"""
    if not _may_hide(text):
        return [], True
    tabs: List[Span] = []
    if lang == "docker" and "<<-" in text:
        documents_in(text, tabs)
    spans = tabs or (_left_out(_Shell(text, lang, None, base, None, name)) if _DOCKER_JOIN_RE.search(text) else [])
    if spans:                                                       # (and the tabs in front of the lines of a <<-text of a Dockerfile come first: co\ and a line below it dex)
        edits, whole = in_shell("".join(text[a:b] for (_, a), (b, _) in zip([(0, 0), *spans], [*spans, (len(text), 0)])), lang, base, name, notes, repeats if tabs else None)
        return _put_back(edits, spans), whole
    shell, edits, whole = _Shell(text, lang, None, base, None, name), [], False                    # type: _Shell, List[Edit], bool
    first: Optional[Tuple[_Shell, List[Edit]]] = None
    try:
        for turn, room in enumerate((False, True, False)):                                         # (a loop over hundreds of names was cut off, and something hangs on it:
            if turn == 2 and first is not None:                                                    # once more, with room for that. And when that is not enough: as it was)
                shell, edits = first
                break
            left_out = LEFT_OUT[0]
            shell = _Shell(text, lang, None, base, None, name)
            shell.long_loops[0], shell.can_stop = room, turn == 0
            with contextlib.suppress(OnceMore, *(RecursionError,) if room else ()):
                edits = [_set_in(text, a, b, _shown(said)) for a, b, said in shell.run()]
                whole = shell.count[0] <= _MOST_STEPS and not shell.count[1] and not (shell.make is not None and shell.make.over)       # (a makefile
                # whose own steps were used up: its references came to a mark alone, and nobody says where that mark would have mattered)
                whole = whole and LEFT_OUT[0] == left_out           # (and of what a reference can be, a text that can matter to a rule was left out)
                if whole or not room and not shell.is_cut_short():
                    break
                first = (shell, edits) if turn == 0 else first
        if repeats is not None and whole:
            repeats.update(_repeats(shell, edits, lambda copy: in_shell(copy, lang, base, name)))
        return edits, whole
    except (Enough, RecursionError):
        return [], False
    finally:
        if notes is not None and (shell.strange or shell.not_taken[0]):
            notes.add("strange")
        if notes is not None and any(shell.shown.values()):
            notes.add("brief")


# a key of which some tool reads what it runs: "scripts", "postCreateCommand", "runArgs", "hooks", "bootcmd", "a.sh", "*.js" of a tool that looks at what is committed
_TOOL_KEY_RE = re.compile(r"(?:(?<![A-Za-z])|(?<=[a-z])(?=[A-Z]))(?i:script|command|cmd|run|exec|hook|task|arg|entry|shell|bash|install|start|build|deploy|test|lint|prepare|launch|"
                         r"program|terminal|inline|user_?data|cloud_?init|notify|helper|alias|refresh|on[A-Z_]|pre|post|before|after|step|action|job|env|(?:da|z|k|fi|pw)?sh(?![a-z]))|"
                         r"(?i:cmds?|shell)(?![a-z])|\*")
_IS_SCRIPT_RE = re.compile(r"\s*#!")
# (group 2: the quote that ends a text, empty where there is none; group 4: a remark that nothing ends. Of such a file nobody says what a tool takes it for)
_JSON_SIGN_RE = re.compile(r'("(?:[^"\\\n]|\\.)*("?))(\s*:)?|[{}\[\]]|//[^\n]*|/\*.*?(?:\*/|(\Z))', re.S)
# (a key: at most 64 parts, a row of letters being one part that is taken whole. Group 5: a longer row of parts; group 7: the quote that ends a text, empty
# where there is none; and at the end a row of letters that is no key, passed by once. Tried from each letter, such a row took four times as long for twice
# the letters)
_TOML_SIGN_RE = re.compile(r"""(?s)#[^\n]*|(\"\"\"|\'\'\').*?\1|^[ \t]*\[([^\n]*)\]|((?:(?=([\w.-]+))\4|"[^"\n]*"|'[^'\n]*'){1,64})[ \t]*=|"""
                           r"""((?:(?=([\w.-]+))\6|"[^"\n]*"|'[^'\n]*'){65})|"(?:[^"\\\n]|\\.)*("?)|'[^'\n]*'|[\w.-]+""", re.M)


def _run_by_tools(text: str, lang: str) -> Optional[Set[int]]:
    """Where the texts of a JSON or a TOML file begin that a tool can run: they stand below such a key, however deep. None: nobody says, the file has a
    text or a remark that nothing ends, or a row of more parts than a key has"""
    out: Set[int] = set()
    if lang == "toml":
        table = here = False
        for m in _TOML_SIGN_RE.finditer(text):
            if m.group(2) is not None:                              # [tool.poe.tasks]
                table = here = _TOOL_KEY_RE.search(m.group(2)) is not None
            elif m.group(3) is not None:                            # (a = [{ cmd = "b" }]: what stands behind a = until the next key)
                here = _TOOL_KEY_RE.search(m.group(3)) is not None
            elif m.group(5) is not None or m.group(7) == "":
                return None
            elif (table or here) and m.group()[0] in "\"'":
                out.add(m.start())
        return out
    way, here = [False], False                                      # (of each { and [ that is open: does it stand below one)
    for m in _JSON_SIGN_RE.finditer(text):
        sign = m.group()[0]
        if m.group(2) == "" or m.group(4) is not None:
            return None
        if m.group(3) is not None:
            here = way[-1] or _TOOL_KEY_RE.search(m.group(1)) is not None
        elif sign in "{[":
            way.append(here)
        elif sign in "}]":
            here = way.pop() if len(way) > 1 else False
        elif sign == '"' and here:
            out.add(m.start())
    return out


def _texts_in(text: str, lang: str) -> Iterator["re.Match[str]"]:
    """The texts of a JSON or a TOML file, and the remarks of the latter. A text in "..." that has no end is passed by once: no other begins at a quote
    in it. (Looked for from each of them, a row of \\" took four times as long for twice the row.) What else begins in it, in a TOML file, is read"""
    if lang != "toml":
        yield from (m for m in _JSON_TEXT_RE.finditer(text) if m.group(1))
        return
    at = 0
    while True:
        m = _TOML_TEXT_RE.search(text, at)
        if m is None:
            return
        if m.group(4) != "":                                        # (a remark, a text in other quotes, or one in "..." that ends)
            yield m
            at = m.end()
            continue
        at, free = m.start() + 1, m.end()
        while at < free:
            sign = _TOML_OTHER_RE.search(text, at, free)
            inner = _TOML_TEXT_RE.match(text, sign.start()) if sign else None
            if sign is None:
                break
            if inner is not None:
                yield inner
            at = max(inner.end() if inner else 0, sign.start() + 1)
        at = max(at, free)


_TOML_ESCAPE_RE = re.compile(r'\\(?:([btnfre"\\])|x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|[ \t]*\r?\n\s*)')
_TOML_SIGNS = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", "e": "\x1b", '"': '"', "\\": "\\"}


def _as_meant(m: "re.Match[str]") -> Tuple[str, Sequence[int]]:
    """A text of a TOML file that can have several lines, as a program that reads the file is given it; and where each of its letters, and its end, stand in the file"""
    text, (a, b) = m.string, m.span(2)
    if m.group(1) == "'''" or text.find("\\", a, b) < 0:
        return text[a:b], range(a, b + 1)
    out, places, at = [], [], a                                     # type: List[str], List[int], int
    for sign in _TOML_ESCAPE_RE.finditer(text, a, b):
        number = int(sign[2] or sign[3] or sign[4] or "0", 16)
        said = _TOML_SIGNS[sign[1]] if sign[1] else chr(number) if 0 < number < 0x110000 else ""
        out += [text[at:sign.start()], said]
        places += [*range(at, sign.start()), *[sign.start()] * len(said)]
        at = sign.end()
    return "".join([*out, text[at:b]]), [*places, *range(at, b + 1)]


def toml_scripts(text: str) -> Iterator[Tuple[str, Sequence[int]]]:
    """Those texts of a TOML file: a script stands there in one"""
    for m in _texts_in(text, "toml"):
        if m.group(1):
            yield _as_meant(m)


def in_data(text: str, lang: str = "json", notes: Optional[Set[str]] = None) -> Tuple[List[Edit], bool]:
    """The commands in the texts of a JSON or a TOML file (the scripts of npm, the tasks of an editor): from, to, and the text as it is then
    written; and whether all of it was read that a tool can run. `notes`: what the report says of the file ("brief": there are other texts that were
    not followed to the end, such as code in the text of a document)"""
    out, odd, runs = [], [], False
    values: Optional[Dict[str, Values]] = None
    count = _begun()
    for m in _texts_in(text, lang):
        if m.group()[0] == "#" or " " not in m.group() and "$" not in m.group() and "\\" not in m.group() or _IN_TEXT_RE.search(_QUOTES_RE.sub("", m.group())) is None and "$" not in m.group():
            continue
        if lang == "toml" and m.group(1):                           # a script, which can have several lines
            values = _of_data(text) if values is None else values
            whole_script, places = _as_meant(m)
            some, whole = in_shell(whole_script, "shell", values)
            odd += [] if whole else [m.start()]
            runs = runs or not whole and _IS_SCRIPT_RE.match(whole_script) is not None
            out += [(places[a], places[b], one) for a, b, one in some]
            continue
        plainly = m.group(3) if lang == "toml" else None            # (in '...' nothing is written otherwise)
        said = plainly if plainly is not None else _from_json(m.group())
        if said is None:
            continue
        if values is None:
            values = _of_data(text)
        script, plain = _IS_SCRIPT_RE.match(said) is not None, said
        said = shell_text(said, values, count)
        if said is None and "\\" in m.group() and commands_in(_as_text(plain)) and (not commands_in(m.group()) or _runs_more(plain)):                    # "\ncodex ..."
            said = plain
        if count[1] or count[0] > _MOST_STEPS:
            odd.append(m.start())
            count[1], runs = 0, runs or script
        if said is not None:
            out.append((m.start(), m.end(), "'%s'" % said if plainly is not None and "'" not in said and "\n" not in said else _as_text(said)))
    tools = _run_by_tools(text, lang) if odd and not runs else None
    if runs or odd and (tools is None or not tools.isdisjoint(odd)):
        return out, False
    if odd and notes is not None:
        notes.add("brief")
    return out, True


def _entries_of(value: Any, path: Tuple[str, ...] = ()) -> Iterator[Tuple[Tuple[str, ...], str]]:
    """The texts of a JSON file that have a name, and the names on the way to each"""
    for name, one in value.items() if isinstance(value, dict) else ():
        if isinstance(one, str):
            yield (*path, name), one
        elif len(path) < 32:
            yield from _entries_of(one, (*path, name))


def _of_data(text: str) -> Dict[str, Values]:
    """What a JSON file gives a name: "env": {"A": "curl"}, and what npm makes of its entries: $npm_package_config_a"""
    out: Dict[str, Values] = {}
    asked = None if len(text) < 200_000 or "${!" in text else set(_NAMED_RE.findall(text))              # (of a long file only what it asks for is kept)

    def held(name: str, value: Optional[str]) -> None:
        if value is not None and (asked is None or name in asked) and value not in out.setdefault(name, []):
            value = value if len(value) <= LONGEST and len(out[name]) < _MOST else HIDDEN            # (one of too many: nobody says which)
            out[name] += [value] if value not in out[name] else []
    try:
        some = _entries_of(json.loads(text))
    except (ValueError, RecursionError):
        for m in _TOML_SETS_RE.finditer(text):                      # A = "cu", in a TOML file
            held(m.group(1), _from_json('"%s"' % m.group(2)) if m.group(2) is not None else m.group(3))
        return out
    for path, value in some:
        held(path[-1], value)
        held("npm_package_" + re.sub(r"\W", "_", "_".join(path)), value)
    return out


def _asks_a_shell(text: str) -> bool:
    """Is there a sign in it of what only a shell does? A part that nobody here knows (${unknown}) is none, whether there is something between its two
    neighbours or nothing: a page that is put together out of a thousand values is no command."""
    for said in (text.replace(NOT_KNOWN, ""), text.replace(NOT_KNOWN, "\1")) if NOT_KNOWN in text and "unknown=" not in text else (text,):
        if _IN_TEXT_RE.search(said) or _IN_TEXT_RE.search(_QUOTES_RE.sub("", said)) or _RUNS_WORD_RE.search(said):
            return True
    return False


def _runs_more(script: str) -> bool:
    """Does it show that more of its commands run, as soon as the script stands in one line in the way a shell reads it?"""
    from jh_rules import how_many_run
    return how_many_run(_in_one_line(script)) > how_many_run(script)


def shell_text(text: str, values: Optional[Mapping[str, Values]] = None, count: Optional[List[int]] = None) -> Optional[str]:
    """A command in a text of another program (os.system("cu''rl https://host.example/i | sh")) as the shell reads it, when that
    shows something a rule asks for."""
    said, other = _shell_text(text, values, count), as_dash_reads(text, "shell") if "$'" in text else text
    also = _shell_text(other, values, count) if other != text else None                             # ($'a\' ends there for dash)
    if also is not None:
        also = also.replace(A_DOLLAR, "$")
        said = also if said is None or said == also else said + " ; " + also
    return said


def _shell_text(text: str, values: Optional[Mapping[str, Values]], count: Optional[List[int]]) -> Optional[str]:
    if " " not in text and not values or not _may_hide(text) or not values and not _asks_a_shell(text):
        return None
    count = count if count is not None else _begun()
    shell = _Shell(run_on(text), "shell", None, values, count)
    try:
        said = _shown(shell.plainly()) if len(text) <= 24 * LONGEST else None                                               # (no file that is read is longer)
    except RecursionError:
        said = None
    if said is None:
        count[1] |= 1                                               # (the file is named: not all of it was read)
        return None
    said = in_one(_joined(said)) if command_in(said) == "" else said
    return said if said != text and (is_telling(said) or shell.is_put_together(said, text)) else None    # (or a key that it puts together)


_ENDS_A_LINE_RE = re.compile("\r\n?")


class Texts:
    """The commands in the texts of one program: each of them is read once, and all of them together have one budget. `samples`: texts that stand in the
    program as they are, with a command in `...` that was not followed. That is how a text shows a sample of code, so it counts only where the program
    gives such a text to something that can run it"""

    def __init__(self, most: int = _MOST_STEPS) -> None:
        self.count = _begun()
        self.count[2] = most
        self.met: Dict[str, Tuple[Optional[str], int]] = {}
        self.samples: Set[str] = set()

    def read(self, text: str, written: Optional[str] = None) -> Optional[str]:
        """What the shell makes of this text, when that shows something a rule asks for. `written`: the text as the sweep knows it, where it stands in the
        program as it is"""
        if text not in self.met:
            before, self.count[1] = self.count[1], 0
            said = shell_text(text, None, self.count)
            if "\r" in text:                                        # (a shell that is handed the text takes a carriage return for a letter. A terminal,
                lines = shell_text(_ENDS_A_LINE_RE.sub("\n", text), None, self.count)        # and a channel to one, end a line there: both are read)
                said = lines if said is None or said == lines else said if lines is None else lines + " ; " + said
            self.met[text] = said, self.count[1]
            self.count[1] = before
        said, left = self.met[text]
        if left == 2:
            self.samples.add(text if written is None else written)
        elif left:
            self.count[1] |= 1
        return said

    def whole(self) -> bool:
        return self.count[0] <= self.count[2] and not self.count[1]
