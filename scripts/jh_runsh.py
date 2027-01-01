"""A shell script followed as a shell would run it, one command after the other: what each word comes to, and what the commands print.

Parser makes a tree of the script: lists, pipes, if, case, for, while, functions, groups, here-documents. Follower goes through it with the
value that each variable has at that moment, and with the files that the script writes itself.

Nothing is run. What a few programs print is worked out by functions of our own (jh_filters). Of any other nobody can say it (HOLE), or only
that it is made of constants alone (HIDDEN), or that it comes from an address (BROUGHT). A test that nobody can decide is taken to hold in one
run and not to hold in another. What takes too many steps is given up, and what it sets counts as HIDDEN."""
from __future__ import annotations

import bisect
import functools
import itertools
import posixpath
import re
from typing import TYPE_CHECKING, Any, Callable, Dict, FrozenSet, List, NamedTuple, Optional, Sequence, Set, Tuple, TypeVar

import jh_filters
import jh_sed
import jh_tree

if not TYPE_CHECKING:
    re = jh_sed.of_a_shell               # (a letter, a digit and a blank: those of ASCII, as they are to a shell)
from jh_filters import BROUGHT, EMPTY, HIDDEN, HOLE, HOMELY, HOMES_RE, LONGEST, OF_OTHERS, SPLIT, STARTED, beyond, marked_at, parting, parts_of, quoting, tidied, unparted, unquoted, words_in, ZERO
from jh_looks import PRINTS_RE, SECRET_NAME_RE, kinds_in
from jh_sed import GREPS

Node = Tuple[Any, ...]              # its kind, what belongs to it, its redirections, where it begins and where it ends
Item = Tuple[str, bool, List[Node], int]                             # the sign before it (; && ||), does a ! turn it round, the parts of the pipe, where it begins
Span = Tuple[int, int]
_T = TypeVar("_T")

_SET_NAME_RE = re.compile(r"(?<![\w$.-])[A-Za-z_]\w*")                     # a=, a+=, a[1]=, a[${#a[@]}]=  (a name of any length)
_BEGINS_WITH_NAME_RE = re.compile(r"[A-Za-z_]\w*")


class SetsWord(NamedTuple):
    """The same in what a word comes to: declare "a[1]+=b". `at`: where `said` begins in it"""
    name: str
    key: Optional[str]
    how: str
    said: str
    at: int


def sets_word(word: str) -> Optional[SetsWord]:
    m = _BEGINS_WITH_NAME_RE.match(word)
    if m is None:
        return None
    key, at = None, m.end()
    if word[at:at + 1] == "[":
        end = jh_filters.end_of_index(word, at)
        if end < 0:
            return None
        key, at = word[at + 1:end], end + 1
    how = "+=" if word.startswith("+=", at) else "=" if word.startswith("=", at) else ""
    return SetsWord(m.group(), key, how, word[at + len(how):], at + len(how)) if how else None


Sets = Tuple[str, Optional[str], str, int]                          # the name, what stands in its brackets, = or +=, where the value begins
REDIRECT_RE = re.compile(r"(\d*|\{[A-Za-z_]\w*\})(<<<|<<-?|<>|>>|>\||[<>]&(?:\d+-?|-)(?![^ \t\n;|&()<>\\])|&>>?|[<>]&|[<>](?!\())")
HAS_COMMANDS_RE = re.compile(r"`|\$\(|\$\{[ \t\n|]")
BY_BASH_RE = re.compile(r"#![^\n]*\bbash\b")
SHELL_RE = re.compile(r"(?:ba|z|k|da|a)?sh\Z")
ADDRESS_RE = re.compile(r"(?i)(?:https?|ftp)://")
SIGNS_RE = re.compile(r"[$`'\"\\{\[?*]")                             # does a shell make something else of this text?
RUNS_HERE = frozenset(" \t\n|")                                     # ${ echo a; }: bash 5.3 takes that for commands
_KEY_RE = re.compile(r"(?:if|then|elif|else|fi|for|select|while|until|do|done|case|esac|function|time|coproc|in)(?=[ \t\n;|&()<>]|\Z)|[{!](?=[ \t\n;|&(<>]|\Z)|\}(?=[ \t\n;|&()<>]|\Z)|\[\[(?=[ \t\n;|&()<>]|\Z)")
_NO_FUNCTION_RE = re.compile(r"['\"\\$]")                               # (a function under such a name is none)
_NAME_RE = re.compile(r"[A-Za-z_]\w*")
_IN_QUOTES_RE = re.compile(r"[^\"\\$`]+")
_PLAIN_RE = re.compile(r"[^ \t\n;|&()<>\\'\"$`?*+@{!]+")
_ERR_FILES = ("/dev/stderr", "/dev/fd/2", "/proc/self/fd/2")
_SHELLS = "bash", "dash", "ash"      # the shells whose grammar is known here
_OF_SOME = {"[[": ("bash",), "function": ("bash", "ash"), "select": ("bash",)}                # words that only these know: to the others they are a command like any
_SETS_ARRAYS = frozenset(("declare", "typeset", "local", "export", "readonly", "alias", "eval", "let"))     # behind these a=(b) can stand
_OF_TIME_RE = re.compile(r"(?:-p|--)(?=[ \t\n;|&()<>]|\Z)")
_SIGN_RE = re.compile(r"&&|\|\||;;|[;&|()<>\n]")
_UNARY_RE = re.compile(r"-[abcdefghknoprstuvwxzGLNORS]\Z")
_BINARY = frozenset(("=", "==", "!=", "=~", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"))
_CLOSERS = frozenset(("then", "elif", "else", "fi", "do", "done", "esac", "}"))
_THEN, _ELSE, _FI, _DO, _DONE, _BRACE, _PAREN, _CASE = map(frozenset, (("then",), ("elif", "else", "fi"), ("fi",), ("do",), ("done",), ("}",), (")",), (";;", ";&", "esac")))
_CLOSED_BY = {_THEN: "fi", _ELSE: "fi", _FI: "fi", _DO: "done", _DONE: "done", _BRACE: "}", _PAREN: ")", _CASE: "esac"}
_DECLARES = frozenset(("export", "local", "readonly", "declare", "typeset", "alias"))
_BEFORE = frozenset(("command", "builtin", "exec", "env", "nohup", "sudo", "doas", "time", "nice", "ionice", "stdbuf", "setsid", "timeout", "busybox", "toybox"))
_SHELLS_NUMBER_RE = re.compile("\1[$]@(\\d+)\1")                                                   # the sign for $$ in the text that names a file
_SIGN_OF_A_NAME_RE = re.compile("\1[^\1]*\1")
_IN_A_NAME_RE = re.compile(                                         # the parts of a word that names a file: 'a b'; $a, ${a}, $1; $$; and what stands as it is
    r"""'([^'$\x00-\x1f\x7f]*)'|"|\$(?:([A-Za-z_]\w*|[0-9])|\{([A-Za-z_]\w*|[0-9]+)\}|(\$))|([^'"$\\`*?\[\]{}~\x00-\x1f\x7f]+)|"""
    r"""(\$\(\s*pwd(?:\s+-[LP]+)?\s*\)|`\s*pwd(?:\s+-[LP]+)?\s*`)""")       # and $(pwd)
_PLAIN_VALUE_RE = re.compile(r"[^\x00-\x1f\x7f]*\Z")                # what a name holds is known: nothing in it that nobody knows
_SETS_AN_OPTION_RE = re.compile(r"[a-z]+=")                         # dd of="$1"
_NEVER_THE_SAME = frozenset((                                       # the names that a shell gives something by itself, and not the same each time
    "RANDOM", "SRANDOM", "SECONDS", "EPOCHSECONDS", "EPOCHREALTIME", "BASHPID", "LINENO", "BASH_COMMAND", "BASH_SUBSHELL", "FUNCNAME", "PIPESTATUS",
    "PWD", "OLDPWD", "_", "REPLY", "OPTARG", "OPTIND", "BASH_REMATCH", "DIRSTACK", "HISTCMD", "COLUMNS", "LINES", "PPID", "BASH_ARGV0"))
_FD_RE = re.compile(r"(?:/dev|/proc/self)/fd/(\d+)\Z")
_NO_NAME_RE = re.compile(r"[0-9.,:/%@^]|=|[A-Za-z_]\w*[^\w\[=+\0-\5]")
_FEW_TAILS = 64
_NAME_ENDS_RE = re.compile(r"[\s/=,:]+")
_PROGRAM_RE = re.compile(r"(?:/usr(?:/local)?)?/s?bin/")
_STARTS_A_SHELL = frozenset(("ssh", "rsh", "su", "runuser", "chroot", "arch-chroot", "nsenter", "unshare", "newgrp", "sg", "doas", "sudo"))   # and it reads what they are given
_HANDS_ON_RE = re.compile(r"GITHUB_(?:ENV|OUTPUT)|BASH_ENV")                                          # echo "A=curl" >> $GITHUB_ENV
# programs that make a text of what they are given: what they print is made of constants when all of that is
_MAKERS = frozenset(("awk", "gawk", "mawk", "sed", "expr", "bc", "dc", "jq", "openssl",
                     "iconv", "xxd", "od", "hexdump", "base64", "base32", "gzip", "gunzip", "zcat", "bzip2", "bunzip2", "xz", "unxz", "sort", "uniq", "column", "tr", "cut",
                     "fold", "paste", "head", "tail", "xargs", "m4", "grep", "egrep", "uudecode", "nl", "fmt", "pr", "split", "join", "printf", "echo", "cat", "tac", "rev", "tee",
                     "fgrep", "strings", "shuf", "expand", "unexpand", "comm", "diff", "tsort", "ptx", "look", "less", "more", "dd", "envsubst", "xzcat", "bzcat", "lzma", "unlzma",
                     "pv", "unzip", "7z", "7za", "7zr", "ar", "bsdtar", "bsdcat", "unrar", "pax", "lzcat",
                     "zstd", "unzstd", "zstdcat", "lz4", "unlz4", "lz4cat", "uuencode", "basenc", "tar", "cpio", "yq", "nawk",
                     *jh_filters.SUMS, "cksum", "sum", "b2sum", "cmp", "stat", "du", "file", "wc"))
# programs that run code of another language: which option it stands behind, and which options take a word that is no code
_LANGUAGE_RE = re.compile(r"(python|pypy|perl|ruby|node|nodejs|php|lua|luajit|tclsh)[\d.]*\Z")
_CODE_BEHIND = {"python": re.compile(r"-[^-WXm]*?c(.*)", re.S), "perl": re.compile(r"-[^-MmIiCDdxF]*?[eE](.*)", re.S), "ruby": re.compile(r"-[^-rICEFKTWx]*?e(.*)", re.S),
                "node": re.compile(r"(?:-e|-p|-pe|--eval|--print)()\Z|--(?:eval|print)=(.*)", re.S), "php": re.compile(r"-[rRBE](.*)", re.S), "lua": re.compile(r"-e(.*)", re.S)}
_TAKES_A_WORD = {"python": ("-W", "-X"), "perl": ("-I",), "ruby": ("-r", "-I", "-C", "-E"), "node": ("-r", "--require", "--import", "--loader"), "php": ("-d", "-c", "-z"), "lua": ("-l",)}
_SAME_AS = {"pypy": "python", "nodejs": "node", "luajit": "lua"}
_READS = frozenset(("cat", "rev", "tac", "base64", "base32", "sed", "cut", "head", "tail", "awk", "gawk", "mawk", "fold", "paste", "gunzip", "zcat", "xxd", "sort", "uniq", "wc",
                    *GREPS, *jh_filters.SUMS))
_NOT_EVERYWHERE = frozenset(("rev", "xxd", "gunzip", "zcat", "gzip", "openssl", "base32", "bc", "dc", "jq", "hexdump", "m4",
                             "bash", "rbash", "dash", "ash", "zsh", "ksh"))
_SAYS_ALL = frozenset(("echo", "printf", "eval"))
_BY_PLACE = frozenset(("set", "eval", ".", "source", "printf", "echo", "sh", "bash", "rbash", "dash", "ash", "zsh", "ksh"))     # to these it matters
#                                                                   which of their words is the first, and which the second. (And to a function)
_BARE_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])|\0")
_UNKNOWN_FIELD_RE = re.compile("(?:(?<=[%s])|\\A)\0+[%s]+" % ((jh_filters.BLANKS,) * 2))
_UNKNOWN_WORD_RE = re.compile(r"(?:\A|(?<=[ \t\n;&|(]))\0+(?=[ \t]+[^\s;|&)])")
_KEPT_WORD = "\U0010FF05"                                           # stands for such a word, while the other marks are taken out of a text
_TAKES_APART = frozenset(("base64", "base32", "openssl", "xxd", "gunzip", "zcat", "gzip"))           # what they refuse can stand in what they read
_STOPS_THERE = frozenset(("sort", "base64", "base32", "uniq", "xxd"))                                # where one of the files is missing, they print nothing
_OF_SHELL = frozenset(("command", "builtin"))                       # behind them: a command of the shell itself or a program, never a function
# programs that take no file away and make none but where they are told to (> a)
_LEAVES_FILES = _MAKERS | _READS | frozenset(
    "ls find du df stat file date uname id whoami hostname which env printenv sleep seq yes basename dirname realpath readlink md5sum sha1sum sha256sum sha512sum "
    "cksum sum b2sum cmp diff comm nproc ps kill pkill killall tty stty tput clear less more strings bc dc factor true false test ssh ping logger mail "
    "getent groups users who w uptime free lsof ss netstat ip ifconfig arch locale getconf numfmt shuf tsort expand unexpand logname pidof pgrep "
    "curl wget nohup nice time timeout egrep fgrep grep zgrep rg nslookup dig host sudo doas mktemp cd wait".split()) - frozenset(
    "tar bsdtar cpio pax ar unzip 7z 7za 7zr unrar split uudecode".split())                       # (and these unpack them, or cut them in pieces)
_ON_EVERY_MACHINE = frozenset(("sh awk basename cat chmod chown cp cut date dirname echo env expr false find grep head hostname id kill ln ls mkdir mktemp mv nohup od "
                               "printf ps pwd readlink rm rmdir sed sleep sort stat tail tee test touch tr true uname uniq wc which xargs").split())
_AS_PROGRAMS = frozenset(("[", "echo", "false", "kill", "printf", "pwd", "test", "true"))          # commands of the shell that are programs as well, and do the same
_SPECIAL = frozenset(": . break continue eval exec exit export local readonly return set shift times trap unset".split())
_SPECIAL_BY_SH = _SPECIAL - {"local"} | {"source"}                     # (to bash, when it is called sh: no names for functions)
_NOT_IN_DASH = frozenset("let source declare typeset builtin shopt mapfile readarray enable compgen complete compopt pushd popd dirs caller disown bind function select coproc [[".split())
_HANDLES = frozenset(("rm", "unlink", "rmdir", "mkdir", "mkfifo", "touch", "chmod", "cp", "mv", "ln", "install"))                  # what becomes of files: jh_tree
_LOOKS_AT = frozenset(("date", "stat", "readlink", "realpath", "file", "du", "md5sum", "sha1sum", "sha256sum"))
_OF_FOLDERS = _HANDLES | {"ls", "find", "cat"}                        # a word that is no option is the name of a file or a folder to these
_HOME_BEGINS_RE = re.compile(r'''"?(?:\$(?:([A-Za-z_]\w*|[0-9])|\{([A-Za-z_]\w*|[0-9]+)\})|\$\(\s*(?:pwd)(?:\s+-[LP]+)?\s*\)|`\s*(?:pwd)(?:\s+-[LP]+)?\s*`)"?/''', re.A)
_FAILS = 256                                                        # a program says no, and which number that is, nobody can say
_NEEDS_FILES = frozenset(("nl", "od", "cksum", "sum", "gzip", "hexdump", "strings", "shuf", "expand", "unexpand", "comm", "join", "cmp", "diff", "split", "xxd"))
_ENDS_WITH_ONE = frozenset(("cat", "tac", "rev", "head", "tail", "cut", "uniq", "wc", "paste", "nl", "od", "base64", "base32", "cksum", "sum", "expand", "unexpand", "shuf",
                            "gzip", "gunzip", "zcat", "hexdump", "strings", "join", "stat", "readlink", "realpath", "du", "date", "comm", "split", *jh_filters.SUMS))      # where a file is missing
_NO_WORD = frozenset(("cd", "pushd", "popd", "mkdir", "touch", "chmod", "rm", "sleep", "wait", "umask", "shopt", "export", "local", "declare", "readonly", "typeset",
                      "alias", "trap"))                             # they print nothing, and whether they went well is not said here
_PATTERN_RE = re.compile(r"""(?:[^ \t\n\\'"()]|\\.|'[^']*'|"(?:[^"\\]|\\.)*"|\((?:[^()\\]|\\.|\((?:[^()\\]|\\.)*\))*\)|[()])+""", re.S)
_OWN = frozenset(". : [ alias bg bind break builtin caller cd command compgen complete compopt continue declare dirs disown echo enable eval exec exit export false fc fg "
                 "getopts hash help history jobs kill let local logout mapfile popd printf pushd pwd read readarray readonly return set shift shopt source suspend test "
                 "times trap true type typeset ulimit umask unalias unset wait".split())            # the commands of bash itself
_LETTERS = {"allexport": "a", "notify": "b", "errexit": "e", "noglob": "f", "hashall": "h", "keyword": "k", "monitor": "m", "noexec": "n", "privileged": "p",
            "onecmd": "t", "nounset": "u", "verbose": "v", "xtrace": "x", "braceexpand": "B", "noclobber": "C", "errtrace": "E", "histexpand": "H", "physical": "P",
            "functrace": "T"}                                       # set -o errexit is set -e
_LONG = frozenset(("emacs", "history", "ignoreeof", "interactive-comments", "nolog", "pipefail", "posix", "vi"))
_LONG_STARTS = frozenset(("posix", "norc", "noprofile", "rcfile", "init-file", "login", "verbose", "version", "help", "debugger", "debug", "dump-strings",
                          "dump-po-strings", "noediting", "restricted", "pretty-print"))           # bash --posix
TABLES_OF_BASH = frozenset(("BASH_CMDS", "BASH_ALIASES"))
FIXED = frozenset(("UID", "EUID", "PPID", "BASHOPTS", "SHELLOPTS", "BASH_VERSINFO"))                # (readonly in bash from the start)
_SHOPTS = frozenset("autocd cdable_vars cdspell checkhash checkjobs checkwinsize cmdhist dirspell dotglob execfail expand_aliases extdebug extglob extquote failglob "
                    "force_fignore globstar gnu_errfmt histappend histreedit histverify hostcomplete huponexit interactive_comments lastpipe lithist login_shell "
                    "mailwarn no_empty_cmd_completion nocaseglob nocasematch nullglob progcomp promptvars restricted_shell shift_verbose sourcepath "
                    "xpg_echo".split())                             # what every bash of these years takes behind shopt -s
_ON = frozenset(("h", "B", "interactive-comments", "checkwinsize", "cmdhist", "extquote", "force_fignore", "hostcomplete", "interactive_comments", "progcomp",
                 "promptvars", "sourcepath"))                       # what is on as a shell begins
ORDER = "abefhikmnprtuvxBCEHIPT"                                    # the letters of $-, as bash writes them
# the letters that the commands of a shell take, as bash, dash and busybox have them ("a:" with a word). None: that one knows no options there, and what looks
# like one is a word like any. A command that is not named here looks at its words by itself
_LETTERS_OF: Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]] = {
    "alias": ("p", None, None), "unalias": ("a", "a", "a"), "cd": ("LPe@", "LP", "LP"), "pwd": ("LP", "LP", "LP"), "command": ("pvV", "pvV", "pvV"),
    "export": ("fnp", "p", "np"), "readonly": ("aAfp", "p", "np"), "exec": ("cla:", None, "a:"), "hash": ("lrdtp:", "rv", "r"), "trap": ("lpP", "", ""),
    "type": ("afptP", None, None), "umask": ("pS", "S", "S"), "unset": ("fnv", "fv", "fv"), "wait": ("fnp:", "", ""), "jobs": ("lnprsx", "lp", "lp"),
    "eval": ("", None, None), "builtin": ("", None, None), ".": ("", "", ""), "source": ("", None, ""), "enable": ("adnpsf:", None, None),
    "shopt": ("pqsuo", None, None), **dict.fromkeys(("declare", "typeset"), ("aAcfFgiIlnprtux", None, None)), "local": ("aAcfFgiIlnprtux", None, None)}
_SIGNALS = tuple("EXIT HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF "
                 "WINCH IO PWR SYS".split())                        # by their numbers
_REAL_TIME_RE = re.compile(r"RTMIN(?:\+(?:[1-9]|1[0-5]))?\Z|RTMAX(?:-(?:[1-9]|1[0-4]))?\Z")
_NO_ALIAS_RE = re.compile(r"[ \t\n;|&()<>/$'\"\\`]")                   # a name with one of these is none for an alias (to bash)
_KEYS = frozenset("if then else elif fi case esac for select while until do done in function time { } ! [[ ]] coproc".split())
_NO_PROGRAM_RE = re.compile(r"\A[A-Za-z_]\w*(?:\[[^\x02]*\])?\+?=")             # x+="..." and a["b"]=..., which are no more than words to dash
_A_SAMPLE_RE = re.compile(r"`|(?:/?\*+|\?)(?=\s|\Z)")                           # `a`, and "* a point of a list", "/* a remark */", "? a : b"
_AGAIN_RE = re.compile(r"((?:[\x00\x02][^\w\x00\x02]{0,3})+?)\1+")                   # what nobody knows, again and again
_LISTS_RE = re.compile(r"""["']?(?:(?:\$\(|`)\s*(["']?)(export|readonly|declare|typeset|trap|shopt|set|alias)\1\s*[)`]|"""       # $(export), and in a page $("export")
                       r"""\$(?:\{(?=\w+\}))?(SECONDS|LINENO|HISTCMD|BASH_SUBSHELL|SHELLOPTS|BASHOPTS)\b)""")                                    # a number, or the names of options
_QUOTED_WORD_RE = re.compile(r'"(?:[^"\\`]|\\.)*"(?=[ \t\n;|&)<>]|\Z)', re.S)
LIST_RE = re.compile(r"\$(?:@|\{!?(?:@|[A-Za-z_]\w*\[@\]))")       # a list in quotes: "$@", "${@:2}", "${a[@]}", "${a[@]/b/c}", "${!a[@]}"
_GROWS_RE = re.compile(r"[0-9]+|(?:\|[ \t]{2,}|[ \t\u2500-\u257f])+|(?:/\*)+")             # a number, what a tree is drawn with, and the folders below a folder
_FRESH_RE = re.compile(r"(/dev/fd/|/tmp/tmp\.)\d+")
_SAYS_RE = re.compile(r"[A-Za-z0-9+/\\]{3}")                        # a text that something can be made of
_DEEPEST = 60                       # commands in commands
_CALLS = 24                         # functions, $( ) and texts that are run, one in the other
_TURNS = 1000                       # of a loop
_CHOICES = 2000                     # of texts that words of one script can be, where nobody knows which
VALUE, LINES = 2, 3                 # how a text is used in which no words are parted: the value in a=b, the lines of a here-document
_AGENTS = frozenset(("claude", "codex", "gemini", "copilot", "aider", "cursor-agent"))
_READ_LATER = frozenset(("PROMPT_COMMAND", "PS0", "PS1", "PS2", "PS4", "ENV", "BASH_ENV"))
_OF_THE_GRAMMAR = frozenset(("if", "then", "elif", "else", "fi", "for", "in", "do", "done", "while", "until", "case", "esac", "select", "function", "time", "coproc"))
_ONLY_WORDS_RE = re.compile(r"[\w./:@%+, \t-]*\Z")               # no sign of the shell in it
_ASKED_AGAIN = 16                                                   # so often a text that a shell is handed at one place is asked what it tells
_FEW_TURNS = 64                     # of one that ends with something that nobody can decide
_LOOP_STEPS = 40_000                # and the steps of all its turns
RUN_STEPS = 400_000                 # of a run through the whole text
_FILES = 1000                       # that a script writes
_KEPT_FILES = 1000                  # and that it writes under names nobody can follow: they are kept by the text that names them
# options of the programs that stand before a command which take a word of their own
_TAKES = {"sudo": "ugChprtUDRT", "doas": "uC", "env": "uCS", "timeout": "ks", "nice": "n", "ionice": "cnp", "stdbuf": "ioe", "exec": "a"}


class Odd(Exception):
    """Nested too deeply, or no command that a shell would take"""


class Enough(Exception):
    """The steps of this run are used up"""


_LINES_RE = re.compile(r"[<>&|;$`\n]")                               # ((a; b)): what a shell runs there, and no sum
_OF_ANOTHER_RE = re.compile(r"#![^\n]*\b(?:z|k|mk|c|tc|fi)sh\b")       # a script of a shell with a grammar of its own
REFUSED = -1                        # Leave("exit", REFUSED): not at an exit, but because the shell did not take something
GONE = -2                           # and Leave("exit", GONE): so does bash end where a value is refused


class Fails(Exception):
    """The shell refuses something: $((1/0)), a value for a readonly name. It leaves out the command, and what else stands with it on the line"""


_SETS_IN_IT_RE = re.compile(r"\$\{[^\n}]*=|\$\(\(|\$\[")


class NotOpened(Exception):
    """A redirection that a shell refuses: the command is not run, and that is a no"""


class Drops(Fails):
    """The shell refuses the sum in a[...]. A script that is a file leaves out all of the command that it was at, with every text that it was reading
    for it (eval, a file that it sources), and goes on with its next command; a text that a shell was given with -c ends there"""


class NoNumber(Exception):
    """[ a -eq 1 ]: the test wants a whole number there"""


class LeavesOut(Drops):
    """A list for a readonly name, "a=(b) c=(d)", a pattern that no file fits where a shell takes that for a fault: as with Drops, but a text that a shell
    was given with -c goes on with its next line"""


class ForGood(LeavesOut):
    """One at which a bash that was called sh ends"""


class NoPlace(LeavesOut):
    """a[-9] of an array of three, a[], a[@]=1: there is no such place. (Behind that a text goes on that a shell was given with -c)"""


class Leave(Exception):
    """exit, return, break and continue"""

    def __init__(self, kind: str, count: int = 1) -> None:
        super().__init__(kind)
        self.kind, self.count = kind, count
        self.edges: Optional[str] = None                            # exit: what stood around it, and where the output went there
        self.outs: Optional[Tuple[Any, Any]] = None
        self.surely = False
        self.by_e = self.through = self.within = False              # exit: set -e made it; it came out of an eval, or of a file that is read in; and that eval
        #                                                             stands in the function, or in no function
        self.held: Dict[str, Was] = {}                              # what the names of the functions were that it ended in, and (bash) the arguments
        self.given: Optional[Tuple[Any, ...]] = None
        self.put_back: Optional[_Names] = None                      # names in front of a call that bash put back before it
        self.deep = 0                                               # how many calls, and commands with a=b in front, stood around the redirection that is undone
        self.returned = False                                       # by a return, and that stood in no function: to dash and busybox it is an exit


class Shielded(Leave):
    """A value for a readonly name, in a text behind  command eval: a bash in its standard mode goes on behind that"""


class NotTaken(Leave):
    """A line that no shell takes: what was handed to the shell ends there"""


class Unread(Leave):
    """$(fi): the shell finds that out while it reads the line, and nothing of that line is run"""


def sets_at(shell: "Follower", x: int, y: int) -> Optional[Sets]:
    """a=, a+=, a[1]=, a[0 + 1]+= where a word begins. (What stands in the brackets ends where they close: blanks can stand there.)"""
    text = shell.text
    m = _SET_NAME_RE.match(text, x, y)
    if m is None:
        return None
    i, key = m.end(), None                                          # type: int, Optional[str]
    if text.startswith("[", i, y):
        close = shell.closing(i, y, "[", "]")
        if close >= y:
            return None
        key, i = text[i + 1:close], close + 1
    how = "+=" if text.startswith("+=", i, y) else "="
    return (m.group(), key, how, i + len(how)) if text.startswith(how, i, y) else None


def unmarked(text: str) -> str:
    """The text without the marks of what is not known"""
    if "\0" in text or "\2" in text or "\5" in text:
        text = text.replace(HOLE, "").replace(HIDDEN, "").replace(BROUGHT, "")
    return text if text.isascii() else unquoted(text)


# ---------------------------------------------------------------------------------------------------------------------------
# The tree
# ---------------------------------------------------------------------------------------------------------------------------

class _Anew:
    """Which signs ; does a bash lose from 5.2 on? It keeps a $( ) as a text that it writes anew from the tree of it. The first ; that it comes to behind the
    lines of a here-document it leaves out, where nothing stood in between that makes it forget them: a redirection, a function; to the newest also the end
    of a ( ), of a { }, and of the test of an if or a while. And where such lines come to stand in front of a sign that cannot begin a line, or the one that
    follows them is taken for one of them, that is no text any more that a shell can read"""

    def __init__(self, shell: "Follower", b: int, newest: bool) -> None:
        self.shell, self.b, self.newest = shell, b, newest
        self.due = self.was = False                                 # lines that still have to be written; and some were written last
        self.lost: Dict[int, int] = {}                              # where such a sign stands, and where the next command begins
        self.broken = self.swallows = False                         # no text any more; and one that has other lines in its here-document

    def written(self) -> None:
        if self.due:
            self.due, self.was = False, True

    def in_front(self, row: bool) -> None:
        """A sign that joins what stands in front of it to the next one: |, && or &. `row`: is that a row already? (To those before the newest the lines
        that are due end that, and stand in front of the sign)"""
        self.broken |= self.due and row and not self.newest
        self.written()

    def items(self, rows: List[Item], on: bool = False) -> None:
        """The commands of a list. `on`: do they stand in a row themselves? (Then the lines are written behind the next sign, and not at once)"""
        on = on or len(rows) > 1 or any(len(parts) > 1 or begin in self.shell.behind for _, _, parts, begin in rows)
        chain, before = 0, ";"                                      # where the last a && b begins, and which sign stands in front of it
        for n, (_, _, parts, begin) in enumerate(rows):
            for m, part in enumerate(parts):
                if m:
                    self.written()
                self.node(part, on)
            row = n > chain or len(parts) > 1
            if n + 1 < len(rows) and rows[n + 1][0] != ";":
                self.in_front(row)
                continue
            behind = Parser(self.shell, parts[-1][4], self.b)
            behind.skip(False)
            sign = self.shell.text[behind.i:behind.i + 1]
            if sign == "&":
                self.in_front(row or n > 0 and before != ";")
            elif n + 1 == len(rows):
                break
            elif self.due:
                self.written()
                self.was = self.newest or not (row or n > 0)
            elif self.was:
                self.was = False
                if sign == ";":
                    self.lost[behind.i] = rows[n + 1][3]
            chain, before = n + 1, sign
        if len(rows) > 1 or rows and len(rows[0][2]) > 1:
            self.in_front(False)

    def body(self, rows: List[Item], on: bool, ends: bool = False) -> None:
        """Those of a compound command. `ends`: a ( ) or a { }"""
        self.items(rows, on)
        self.written()
        self.was = self.was and not (ends and self.newest)

    def node(self, part: Node, on: bool) -> None:
        kind, what, puts = part[:3]
        if kind == "if":
            for test, body in what[0]:
                self.items(test, on)
                if self.newest:
                    self.due = self.was = False
                elif self.due:
                    self.swallows, self.broken = True, self.broken or len(body) < 2 and len(body[0][2]) < 2
                self.body(body, on)
            self.body(what[1], on)
        elif kind == "while":
            self.body(what[0], on, True)
            self.body(what[1], on)
        elif kind in ("group", "sub"):
            self.body(what, on, True)
        elif kind in ("for", "count"):
            self.body(what[2 if kind == "for" else 1], on)
        elif kind == "case":
            for _, body, _ in what[1]:
                self.body(body, on)
        elif kind == "def":                                         # (each command of a function is written on a line of its own)
            self.was, puts = False, what[1][2]
        if puts:
            self.was = False
            if any(sign == "<<" for _, sign, _ in puts):
                self.due, self.was = (True, False) if on else (self.due, True)


class _Here:
    """The lines behind  <<END"""

    def __init__(self, word: str, tabs: bool) -> None:
        self.plain = any(c in word for c in "'\"\\")                # nothing in it is worked out
        self.word, self.tabs, self.text = re.sub(r"['\"\\]", "", word), tabs, ""
        self.rows: List[Span] = []                                  # where its lines stand
        self.whole = True                                           # has each ${a}, $(a) and `a` in it an end?
        self.open = self.joined = False                             # does the text end in the middle of the last one? Is that one joined with one that is not there?
        self.at = 0                                                 # and where it is asked for


# where a ${ a; } can end: a } as the first word of a command, whatever stands behind it
_ENDS_HERE_RE = re.compile(r"(?:\A|[\n;&|(){}]|\]\]|\b(?:then|do|else|fi|done|in|esac)\b)(?=[ \t]*\})")
# where a group, a loop or a branch can end: } fi done esac as the first word of a command, and each )
_CLOSES_RE = re.compile(r"(?:\A|[\n;&|(){}]|\]\]|\b(?:then|do|else|fi|done|in|esac)\b)(?=[ \t]*(\}|fi|done|esac)(?![^ \t\n;&|()<>]))|\)")


@functools.lru_cache(maxsize=8)
def closings(text: str) -> Dict[str, List[int]]:
    out: Dict[str, List[int]] = {")": [], "}": [], "fi": [], "done": [], "esac": [], "${": [m.start() for m in _ENDS_HERE_RE.finditer(text)]}
    for m in _CLOSES_RE.finditer(text):
        out[m.group(1) or ")"].append(m.start())
        if m.group() == ")" and m.group(1):
            out[")"].append(m.start())
    return out


class Parser:
    """The tree of the commands in a part of a text"""

    def __init__(self, shell: "Follower", a: int, b: int, kind: str = "", world: Optional["World"] = None, lost: Optional[Dict[int, int]] = None) -> None:
        self.shell, self.text, self.i, self.b = shell, shell.text, a, b
        self.lost, self.joins = lost or {}, a                       # (_Anew) the ; that count as blanks, and where the next command begins behind each. Up to there
        self.kind = kind                                            # the shell that reads; "": any of them
        self.world = world or World()                               # and which one of its kind
        self.doubts: Set[str] = set()                               # those that read something in here in another way
        self.in_test = False                                        # between [[ and ]]
        self.braced = False                                         # in a ${ a; }
        self.open = False                                           # one of those that nobody closes was read here
        self.endless = False                                        # and a word that has no end
        self.apart: Set[str] = set()                                # (any) those that read something in here in another way
        self.as_words: Set[int] = set()                             # (any) where a word stands that is none of the shell's own there, as no such command follows
        self.torn: Optional[bool] = None                            # (bash up to 5.1, in a $( )) was a \ and the line end behind it dropped where it is none to the others?
        self.due: List[_Here] = []                                  # their lines begin on the next line
        self.deep = self.last = 0
        self.waits: List[str] = []                                  # the words that close what is open now
        self.began = a                                              # the command of the script itself that is being read
        self.taken: Optional[int] = None                            # so many of its commands stand on lines in front of the first one that no shell takes
        self.list_at = -1                                           # where an a=(b) goes wrong
        self.indent = shell.margin(a)                               # (the blanks of a block in YAML are none of the script's)

    def script(self) -> List[Item]:
        """Everything from here on. A command that no shell would take is passed over, and what stands below it is read."""
        out: List[Item] = []
        while True:
            try:
                return self.items(out, frozenset())
            except Odd:
                at, self.list_at, by_bash = self.list_at, -1, self.list_at >= 0 and self.kind == "bash"
                if by_bash:                                         # (a=(b;c): it leaves out that line, and no more)
                    n = self.lines_before(out)
                    first = out[n][3] if n < len(out) else self.began
                    out.insert(n, (";", False, [("no", None, [], first, first)], at))
                elif self.taken is None:
                    self.taken = self.lines_before(out)
                    self.apart.update(("bash",) if at >= 0 and not self.kind else ())
                self.due, self.deep, self.waits = [], 0, []
                end = self.text.find("\n", at if by_bash else self.began, self.b)
                self.i = end if end >= 0 else self.b
                self.shell.count[0] += 20
                self.shell.lines_left += not self.kind

    def read_by(self, *kinds: str) -> bool:
        """Does the shell that reads here take it as these do? (No shell of its own: yes, and the others get a tree of their own)"""
        if self.kind:
            return self.kind in kinds
        self.apart.update(one for one in _SHELLS if one not in kinds)
        return True

    def takes_it(self, kind: str, world: str, so: bool) -> bool:
        """What only some shells of this kind take. `world`: one that does it the other way; `so`: does the one that reads here? (No shell of its own: yes)"""
        if self.kind == kind:
            self.doubts.add(world)
            return so
        if not self.kind:
            self.apart.add(kind)
        return True

    def in_its_way(self, kinds: Tuple[str, ...], does: Callable[[], Any]) -> Any:
        """What stands here, as these shells read it; None: a word like any other, to the shell that reads"""
        if not self.read_by(*kinds):
            return None
        if self.kind:
            return does()
        at = self.i, self.last, self.deep, len(self.due), len(self.waits)
        if self.i not in self.as_words:
            try:
                return does()
            except Odd:
                self.as_words.add(at[0])                            # (once: what stands behind it is read again)
        self.apart.update(kinds)
        self.i, self.last, self.deep = at[:3]
        del self.due[at[3]:], self.waits[at[4]:]
        return None

    def lines_before(self, out: List[Item]) -> int:
        """How many of these commands stand on lines in front of the one that is being read. (A shell reads a line to its end before it runs any of it)"""
        n, at = len(out), self.began
        while n:
            between = self.text[out[n - 1][2][-1][4]:at].replace("\\\n", "")
            if "\n" in between and between.lstrip(" \t")[:2] not in ("&&", "||"):
                break
            n -= 1
            at = out[n][3]
        return n

    def to_bracket(self) -> int:
        """Where the bracket closes in which these commands stand: $(case a in b) c;; esac)"""
        self.items([], _PAREN, True)
        return self.i

    def to_brace(self) -> int:
        """And the one of ${ echo a; }, which stands where a command could"""
        self.braced = True
        self.items([], _BRACE, True)
        return self.i

    def to_end_of_row(self) -> int:
        """Where the bracket closes in which these items stand: a=(b c)"""
        while True:
            self.skip(True)
            if self.i >= self.b:
                raise Odd
            if self.text[self.i] == ")":
                return self.i
            end = self.item_ends()
            if end == self.i:
                raise Odd
            self.i = end

    def item_ends(self) -> int:
        """Where a word of a=(b c) ends. One that begins with a bracket goes on to where that closes, whatever stands in there: a=([1 < 2]=b)"""
        if self.text[self.i:self.i + 1] != "[":
            return self.ends(self.i)
        close = self.shell.closing(self.i, self.b, "[", "]")
        if close >= self.b:
            raise Odd
        return self.ends(close + 1)

    def skip(self, lines: bool) -> None:
        """Over blanks and remarks, and over the ends of lines too"""
        text = self.text
        while self.i < self.b:
            c = text[self.i]
            if c in " \t":                                         # (and no other sign: a carriage return is a letter to a shell)
                self.i += 1
            elif c == "\\" and (end := self.shell.cut(self.i)):
                self.i = end
            elif c == "#":
                end = text.find("\n", self.i, self.b)
                self.i = end if end >= 0 else self.b
            elif c == "\n" and (lines or self.i < self.joins):
                self.line()
            elif c == ";" and self.i in self.lost:
                self.joins = self.lost[self.i]
                self.i += 1
            else:
                break

    def line(self) -> None:
        """Over the end of a line, and over the here-documents that stand behind it"""
        self.i += 1
        due, self.due = self.due, []
        for here in due:
            rows: List[str] = []
            said, on, first = "", False, 0                          # the line that could be the closing word; does this one go on with it? And where it began
            around = self.shell.behind_it                           # (it can stand in a $( ) in such lines itself)
            tabs, joins = here.tabs or around[3] and around[0] <= self.i < around[1], not here.plain or around[0] <= self.i < around[1]
            over, torn = 0, self.torn is not None                   # where that ends what these lines began
            while self.i < self.b:
                begin, end = self.i, self.text.find("\n", self.i, self.b)
                after = self.b if end < 0 else end
                row = self.text[self.i:after]
                end = self.i + len(row)
                self.i = min(after + 1, self.b)
                self.shell.count[0] += 1
                row = row[self.indent:] if self.indent and row[:self.indent].isspace() else row
                if begin < over:
                    said = "\n"                                     # (that is no closing word, whatever stands there)
                elif not on or tabs and not said:                   # (where \ stands alone, the line begins with the next one, and so do its tabs)
                    front, row, said = row, row.lstrip("\t") if tabs else row, ""
                    first = first if on else len(rows)
                    if row == "\\" and front != row and here.tabs and not here.plain and not self.read_by("bash") and \
                            not (self.kind == "ash" and self.takes_it("ash", "38", self.world.ash > 37)):
                        rows.append("\\\\\n")                       # (dash and busybox: behind a tab it is a letter, and the line goes on behind that line end)
                        here.rows.append((end - 1, end))
                        on, said = True, "\n"
                        continue
                on = joins and (len(row) - len(row.rstrip("\\"))) % 2 == 1                 # (joined with the next line before anything else)
                if torn and not on and row[-1:] == "\\" and (not here.plain or row == "\\" == self.text[begin:end] and first == 0 and not said):
                    self.torn = on = True
                said = (said + (row[:-1] if on else row))[:len(here.word) + 1]
                if not on and said == here.word:
                    del rows[first:], here.rows[first:]
                    break
                rows.append(row[:-1] if on and (here.plain or torn) else row + "\n")
                here.rows.append((end - len(row), end))
                if not here.plain and self.kind in ("dash", "ash"):
                    over = self.over_lines(max(begin, over), after)
            else:                                                   # (nobody closes them: the text is at its end)
                here.open = bool(rows) and self.text[self.b - 1] != "\n"
                here.joined = bool(rows) and not here.open and on and not here.plain
                if here.open and on and not here.plain and not torn:                       # (a\ and no more: that stays as it is)
                    rows[-1], here.open = rows[-1][:-1], False
            here.text = "".join(rows)
            if not here.plain and HAS_COMMANDS_RE.search(here.text.replace("${", "$(")) is not None and not self.has_ends(here.text):
                here.whole = False                                  # (bash finds that out when it comes there. The others go on over the closing word)
                if not self.read_by("bash"):
                    raise Odd

    def over_lines(self, i: int, b: int) -> int:
        """In the lines behind <<END, to dash and busybox: what begins in the one from i to b, where does it end? A `a and a $(a go on over the end of the line,
        and over the closing word"""
        text = self.text
        while i < b:
            m = _IN_QUOTES_RE.match(text, i, b)
            if m is not None:
                i = m.end()
            elif text[i] == "`":
                i = self.behind(i + 1, "`")
            elif text.startswith("$(", i) and not text.startswith("$((", i):
                i = self.closes(i + 1, True) + 1
            else:
                i += 1 + (text[i] == "\\")
        return i

    def has_ends(self, said: str) -> bool:
        """Has everything an end that begins in these lines behind <<END? Not in ${a, and not in $(a"""
        parser = Parser(self.shell.part(said), 0, len(said), self.kind, self.world)
        parser.doubts, parser.apart = self.doubts, self.apart
        try:
            return parser.quoted(0, "") == len(said) + 1
        except Odd:
            return False

    def key(self) -> str:
        """The word of the shell's own that stands here"""
        m = _KEY_RE.match(self.text, self.i, self.b)
        if m is None and self.braced and self.i < self.b and self.text[self.i] == "}":                 # ${ a; }b, ${ { a; }}: in there it closes, whatever stands behind it
            return "}"
        if m is not None and m.group() == "!" and self.text.startswith("(", m.end()) and "extglob" in self.text and self.read_by("bash"):                  # !(a|b): a pattern then
            return ""
        return m.group() if m else ""

    def take(self, word: str) -> None:
        if not self.text.startswith(word, self.i) or self.i + len(word) > self.b or word[0] in "defit" and self.key() != word:                # (done is no do)
            raise Odd
        self.i += len(word)
        self.last = self.i

    def items(self, out: List[Item], ends: FrozenSet[str], empty: bool = False) -> List[Item]:
        """The commands up to one of these words. `empty`: there can be none"""
        text, sign = self.text, ";"
        if ends:
            self.waits.append(_CLOSED_BY[ends])
        while True:
            self.skip(True)
            if not ends:
                self.began = self.i
            if self.i >= self.b:
                if ends or sign != ";":
                    raise Odd
                return out
            two, key = text[self.i:min(self.i + 2, self.b)], self.key()
            if key in ends or two in (";;", ";&") and two in ends or two[0] == ")" and ")" in ends:
                if sign != ";" or not out and not empty and ends is not _CASE:
                    raise Odd
                self.waits.pop()
                return out
            if key in _CLOSERS or key == "in" or two[0] in ");&|" and (two != "&>" or not self.read_by("bash", "ash")):
                raise Odd
            begin = self.i
            turned, node = self.turned(begin)
            parts: List[Node] = [node]
            self.skip(False)
            while text[self.i:self.i + 1] == "|" and text[self.i:self.i + 2] != "||" and self.i < self.b:
                if text[self.i + 1:self.i + 2] == "&":              # a |& b is a 2>&1 | b
                    if not self.read_by("bash"):
                        raise Odd
                    parts[-1][2].append(("2", ">&1", None))
                self.i += 1 + (text[self.i + 1:self.i + 2] == "&")
                self.skip(True)
                parts.append(self.command())
                self.skip(False)
            out.append((sign, turned, parts, begin))
            two = text[self.i:min(self.i + 2, self.b)]
            sign = two if two in ("&&", "||") else ";"
            if sign != ";":
                self.i += 2
            elif two[:1] == "&" or two[:1] == ";" and two not in (";;", ";&"):
                if two[:1] == "&":
                    self.shell.behind.add(begin)                    # a &: in a shell of its own
                self.i += 1
            elif two and two[0] not in "\n);" and self.key() not in _CLOSERS:
                raise Odd

    def turned(self, begin: int) -> Tuple[bool, Node]:
        """A command, with what stands in front of it: !, and to bash time and coproc"""
        turned, some = False, 0
        while self.key() == "!":
            if some and not self.read_by("bash"):
                raise Odd
            some += 1
            turned ^= True
            self.i += 1
            self.skip(False)
        key = self.key()
        if key == "time":
            said = self.in_its_way(("bash",), lambda: self.timed(key, begin))
            if said is not None:
                return turned ^ said[0], said[1]
        elif some and self.at_end():                                # ! alone: nothing, turned round
            if not self.read_by("bash"):
                raise Odd
            return turned, ("run", [], [], self.i, self.i)
        return turned, self.command()

    def at_end(self) -> bool:
        """Does a line of commands end here, or one of them?"""
        two = self.text[self.i:min(self.i + 2, self.b)]
        return two[:1] in ("", "\n") or two[:1] in ";&" and two not in (";;", ";&", "&&", "&>")

    def timed(self, key: str, begin: int) -> Tuple[bool, Node]:
        """time a, coproc a, as bash reads them"""
        self.deep += 1
        self.take(key)
        self.skip(False)
        if key == "coproc":
            self.shell.coprocs.add(begin)                            # (in a shell of its own, and nobody waits for it)
            if self.key() in ("", "time") and not self.at_end() and self.text[self.i] != "(" and REDIRECT_RE.match(self.text, self.i, self.b) is None:
                at = self.i                                         # coproc NAME { a; }: the name is no command
                self.word(True, True)
                self.skip(False)
                word = self.key()
                if not word and self.text[self.i:self.i + 1] != "(":           # (coproc a b)
                    self.i = at
                elif word in _CLOSERS or word in ("!", "in", "function", "coproc") or self.text.startswith("]]", self.i):
                    raise Odd
            said = False, self.command()
            if said[1][0] == "def":
                raise Odd
            self.deep -= 1
            return said
        while (m := _OF_TIME_RE.match(self.text, self.i, self.b)):  # time -p a
            self.i = m.end()
            self.skip(False)
        if self.at_end():
            said = False, ("run", [], [], self.i, self.i)
        else:
            said = self.turned(begin)
        self.deep -= 1
        return said

    def command(self) -> Node:
        self.deep += 1
        shell, text, begin, key = self.shell, self.text, self.i, self.key()
        if self.deep > _DEEPEST:
            if "alias" in text or "\\\n" in text or all(self.waits.count(word) <= bisect.bisect_left(ends, self.b) - bisect.bisect_left(ends, begin) for word, ends in closings(text).items()):
                shell.count[1] |= 1                                 # (a shell goes on in there: the file is named. {"a": 1}, {"a": 2}, ... in lines is never closed, and so never run)
            raise Odd
        if begin >= self.b:
            raise Odd
        if shell.count[0] > shell.count[2]:
            raise Enough
        shell.count[0] += 1
        kind, what = "", None                                       # type: str, Any
        if key == "if":
            rows: List[Any] = []
            other: List[Item] = []
            while key in ("if", "elif"):
                self.take(key)
                cond = self.items([], _THEN)
                self.take("then")
                rows.append((cond, self.items([], _ELSE)))
                key = self.key()
            if key == "else":
                self.take("else")
                other = self.items([], _FI)
            self.take("fi")
            kind, what = "if", (rows, other)
        elif key in ("while", "until"):
            self.take(key)
            cond = self.items([], _DO)
            self.take("do")
            kind, what = "while", (cond, self.items([], _DONE), key == "until")
            self.take("done")
        elif key == "for":
            self.take(key)
            kind, what = self.loop()
        elif key == "case":
            self.take(key)
            kind, what = "case", self.case()
        elif key == "{":
            self.take(key)
            kind, what = "group", self.items([], _BRACE)
            self.take("}")
        elif key in _OF_SOME or key in ("time", "coproc"):          # (behind a | time is a command like any)
            if key == "coproc" and (node := self.in_its_way(("bash",), lambda: self.timed(key, begin)[1])) is not None:
                self.deep -= 1
                return node
            said = self.in_its_way(_OF_SOME[key], lambda: self.of_some(key)) if key in _OF_SOME else None
            if said is not None:
                kind, what = said
        elif key:
            raise Odd
        elif key:
            raise Odd
        elif text[begin] == "(":
            end = shell.closing(begin + 1, self.b, "(", ")") if text.startswith("((", begin) else self.b
            sums = end + 1 < self.b and text[end + 1] == ")"        # ((a) + (b)) is no sum to a shell: both brackets of a sum close together
            if sums and self.read_by("bash"):
                self.i = self.last = end + 2
            else:
                self.take("(")
                kind, what = "sub", self.items([], _PAREN)
                self.take(")")
            if sums and (kind == "" or self.i == end + 2 and _LINES_RE.search(text, begin + 2, end) is None):
                kind, what = "sum", (begin + 2, end)                # (to dash and busybox a command, in two shells: what comes of it is known as well)
        puts: List[Any] = []
        if kind:
            while True:
                self.skip(False)
                if self.i >= self.b or not self.put(puts):
                    break
            if puts and self.key() in _CLOSERS:                     # ({ { a; } >b }: a word like others, behind that)
                raise Odd
            if kind in ("test", "sum") and self.i < self.b and self.key() in _CLOSERS and not self.takes_it("bash", "51", self.world.bash > 51):
                raise Odd                                           # (if [[ a ]] then)
        else:
            kind, what = "run", self.words(puts)
            if self.i < self.b and text[self.i] == "(":             # f ( )
                kind, what = self.function(what[0])
            elif key == "[[" and self.kind == "ash" and len(what) > 1 and text[slice(*what[-1])] == "]]":
                kind = "test"                                       # (no word of the shell there, but a command)
                what = [text[a:b] if text[a:b] in ("&&", "||") else (a, b) for a, b in what[1:-1]]
        self.deep -= 1
        return kind, what, puts, begin, self.last

    def of_some(self, key: str) -> Tuple[str, Any]:
        """[[ a ]], function f { a; } and select a in b; do c; done: to a shell that knows them"""
        if key == "function":
            return self.function()
        self.take(key)
        if key == "select":
            return self.loop(True)
        what, lines = self.test()
        self.skip(False)
        if self.i < self.b and self.text[self.i] not in ";|&)\n" and REDIRECT_RE.match(self.text, self.i, self.b) is None and self.key() not in _CLOSERS or \
                not self.is_a_test(what, lines):
            raise Odd
        return "test", what

    def function(self, name: Optional[Span] = None) -> Tuple[str, Any]:
        """f() a; and function f a (no `name` is known by then). Which names a shell takes, and what can be the body, it has rules of its own for"""
        text, by_word, signs = self.text, name is None, False
        if name is None:
            self.take("function")
            self.skip(False)
            name = self.word()
            if (one := sets_at(self.shell, *name)) is not None and one[1] is None and one[2] == "=" and not self.read_by("bash"):
                raise Odd
            self.skip(False)
        said = text[slice(*name)]
        if self.i < self.b and text[self.i] == "(":
            at, self.i = self.i, self.i + 1
            self.skip(False)
            signs = self.i < self.b and text[self.i] == ")"
            self.i = self.i + 1 if signs else at
        if not signs and not by_word or not by_word and not (_NAME_RE.fullmatch(said) and said not in _SPECIAL) and not self.read_by("bash", "ash"):
            raise Odd
        if self.kind in ("", "ash") and not by_word and not (_NAME_RE.fullmatch(said) and said not in _SPECIAL and said != "source") and \
                not self.takes_it("ash", "36", self.world.ash > 36):
            raise Odd
        self.skip(True)
        alone = by_word and not signs                               # function f { a; }
        if alone and text[self.i:self.i + 1] == "(" and not self.read_by("bash"):
            raise Odd
        test = self.key() == "[["
        if self.key() == "coproc" and not self.read_by("dash", "ash"):
            raise Odd
        body = self.command()
        if body[0] in ("run", "def") and (alone and not test or not self.read_by("dash", "ash")):
            raise Odd                                               # (f() a: to bash that is no body)
        self.shell.functions.setdefault(said, (self.shell, body))
        self.shell.rooms.append((body[3], body[4], said))
        return "def", (said, body)

    def is_a_test(self, parts: List[Any], lines: Set[int]) -> bool:
        """Does bash take what stands there between [[ and ]]? `lines`: in front of which of them a line ends"""
        said = [one if isinstance(one, str) else self.text[one[0]:one[1]] for one in parts]
        i = depth = 0
        while True:
            while i < len(parts) and (parts[i] == "(" or said[i] == "!"):                           # (what stands in front of a term)
                depth += parts[i] == "("
                i += 1
            if i >= len(parts) or isinstance(parts[i], str):
                return False
            then, i = said[i + 1:i + 2], i + 1
            if _UNARY_RE.match(said[i - 1]) and not (then and then[0] in _BINARY and len(parts) > i + 1 and not isinstance(parts[i + 1], str)):
                if i >= len(parts) or isinstance(parts[i], str) or i in lines:
                    return False
                i += 1
            elif then and then[0] in _BINARY:
                if i + 1 >= len(parts) or isinstance(parts[i + 1], str) or i in lines or i + 1 in lines:
                    return False
                i += 2
            elif i in lines:                                        # (behind a word alone)
                return False
            while i < len(parts) and parts[i] == ")":
                depth -= 1
                i += 1
            if i >= len(parts):
                return depth == 0
            if depth < 0 or parts[i] not in ("&&", "||"):
                return False
            i += 1

    def words(self, puts: List[Any]) -> List[Span]:
        """The words of a command, and its redirections"""
        out: List[Span] = []
        sets = True                                                 # can a=b stand here?
        takes, late = True, False                                   # and a=(b)?
        test = False                                                # (busybox: behind a word [[ the signs && and || are words, up to a word ]])
        if self.text[self.i:self.i + 2] == "]]" and self.text[self.i + 2:self.i + 3] in " \t\n;|&()<>" and not self.read_by("dash", "ash"):
            raise Odd
        while True:
            self.skip(False)
            if self.i >= self.b or self.put(puts):
                if self.i >= self.b:
                    break
                late = bool(out)                                    # (x=1 <b y=(1): behind that no list can stand)
                continue
            if test and self.text[self.i:self.i + 2] in ("&&", "||"):
                if self.kind == "ash":
                    out.append((self.i, self.i + 2))
                    self.i = self.last = self.i + 2
                    continue
                if not self.kind:
                    self.apart.add("ash")
            if self.text[self.i] in ";|&)\n" or self.text[self.i] == "(" and len(out) == 1 and not puts and \
                    (not sets or (one := sets_at(self.shell, *out[0])) is not None and (one[1] is not None or one[2] == "+=") and self.read_by("ash")):
                break
            out.append(self.word(sets, takes and not (late and sets)))
            late = False
            if self.text[out[-1][0]:out[-1][0] + 2] in ("[[", "]]") and out[-1][1] == out[-1][0] + 2:
                test = self.text[out[-1][0]] == "["
            if sets and sets_at(self.shell, *out[-1]) is None:
                sets, takes = False, self.text[slice(*out[-1])] in _SETS_ARRAYS
        if not out and not puts:
            raise Odd
        return out

    def put(self, puts: List[Any]) -> bool:
        """A redirection, if one stands here"""
        text = self.text
        m = REDIRECT_RE.match(text, self.i, self.b) if text[self.i] in "<>&0123456789{" else None
        if m is None or self.shell.passes(self.i, self.b):
            return False
        fd, sign = m.groups()
        if sign[:2] == "&>" and not self.read_by("bash", "ash") or fd[:1] == "{" and not self.read_by("bash"):
            return False
        if sign == "<<<" and not self.read_by("bash") and not (self.kind == "ash" and self.takes_it("ash", "38", self.world.ash > 37)) or \
                sign == "&>>" and not self.read_by("bash", "dash"):
            raise Odd
        self.i = self.last = m.end()
        if jh_sed.plain_digits(sign[-1:]) or sign[-1:] == "-" and sign != "<<-":
            puts.append((fd, sign, None))
            return True
        self.skip(False)
        m = REDIRECT_RE.match(text, self.i, self.b)
        if m is not None and m.group(1) and (m.group(1)[0] != "{" or self.read_by("bash")):       # (> 2>a: there is no name of a file)
            raise Odd
        a, b = self.word()
        if sign in ("<<", "<<-"):
            self.due.append(_Here(text[a:b], sign == "<<-"))
            self.due[-1].at = a
            self.shell.documents.append(self.due[-1])
            puts.append((fd, "<<", self.due[-1]))
        else:
            puts.append((fd, sign, (a, b)))
        return True

    def word(self, sets: bool = False, takes: bool = False, item: bool = False) -> Span:
        """The word that begins here. `sets`: a=b can stand here, and then blanks can stand in the brackets of a[0 + 1]=b. `takes`: and a=(b c). `item`: it is
        one of those"""
        begin = self.i
        one = sets_at(self.shell, begin, self.b) if sets else None
        end = self.ends(one[3] if one is not None and one[1] is not None else begin) if not item else self.item_ends()
        if end == begin:
            raise Odd
        if takes and self.text[end - 1] == "=" and self.text[end:end + 1] == "(" and end < self.b and (one := sets_at(self.shell, begin, end)) and one[3] == end \
                and self.read_by("bash"):
            row = Parser(self.shell, end + 1, self.shell.closing(end, self.b, "(", ")"), self.kind, self.world)                        # a=(b c)
            row.doubts, row.apart = self.doubts, self.apart
            end = row.b + 1
            row.skip(True)
            while row.i < row.b:                                    # (words, and no other signs)
                self.list_at = row.i
                try:
                    row.word(item=True)
                except Odd:
                    if row.open:
                        self.list_at = -1                           # (it reads on to the end of the text)
                    raise
                row.skip(True)
            if end > self.b:                                        # (nobody closes it)
                self.list_at = self.b
                raise Odd
            self.list_at = -1
            end = self.ends(end)                                    # (a=(b)c is no list. In simply)
        at = self.text.find("\n", begin, end)
        while at >= 0:                                              # (a line end inside of a word ends no line of commands)
            self.shell.not_ends.add(at)
            at = self.text.find("\n", at + 1, end)
        self.i = self.last = end
        return begin, end

    def ends(self, i: int) -> int:
        text, b, shell = self.text, self.b, self.shell
        while i < b:
            shell.count[0] += 1
            m = _PLAIN_RE.match(text, i, b)
            if m:
                i = m.end()
                continue
            c = text[i]
            if c == "$" and shell.twice and text[i + 1:i + 2] == "$":
                i += 1
            elif shell.refers and c in "$<" and (end := shell.passes(i, b)):
                i = end
                continue
            x = text[i + 1:i + 2]
            if c in " \t\n;|&()<>":
                if c not in "<>" or x != "(" or not self.read_by("bash", "ash"):
                    break
                i = shell.closing(i + 1, b, "(", ")") + 1           # <(curl ...)
            elif c == "\\":
                i = shell.cut(i) or min(shell.over(i), b)           # (with nothing behind it, it stands for itself)
            elif c == "'":
                i = text.find("'", i + 1, b) + 1 or b + 1
            elif c == '"':
                i = self.quoted(i + 1)
            elif c == "`":
                i = self.behind(i + 1, "`")
            elif c == "$" and x == "'":
                i = self.behind_ansi(i + 2)
            elif x == "(" and c in "?*+@!" and (text[i + 2:i + 3] == ")" and "extglob" not in text or not self.read_by("bash") or
                                                not (self.in_test or "extglob" in text or self.takes_it("bash", "plain", self.world.groups))):
                i += 1                                              # (no pattern to the others: @() { a; } is a function)
            elif c == "$" and x in ("(", "{") or c in "?*+@!" and x == "(":                        # $(a), ${a}, @(a|b)
                i = self.closes(i + 1) + 1
            elif c == "$" and x == "[" and (shell.lang != "yaml" or text[i + 2:i + 3] != "[") and self.read_by("bash"):                      # $[1 + 2]
                i = shell.closing(i + 1, b, "[", "]") + 1
            else:
                i += 1
        if i > b:                                                   # no end of it
            self.endless = True
            raise Odd
        return i

    def closes(self, i: int, quoted: bool = False) -> int:
        """Where $( ... ) or ${ ... } ends whose bracket stands at i"""
        shell, b, sign, was = self.shell, self.b, self.text[i], self.open
        try:
            end, odd = self.closes_first(i, quoted), None           # type: int, Optional[Odd]
        except Odd as e:
            end, odd = b, e
        if shell.has_odd(i, end):                                   # ${a"}, "${a-'}'}": they see other ends
            bash = () if sign == "{" and self.text[i + 1:i + 2] in RUNS_HERE else ("bash", "book")
            ends = {one: shell.closes_at(i, b, sign, ")" if sign == "(" else "}", quoted, one) for one in (*bash, "dash", "ash") if self.kind in ("", one[:4].replace("book", "bash"))}
            if self.kind == "bash" and bash:
                self.doubts.update(("book",) if ends["bash"] != ends["book"] else ())
                return ends["book" if self.world.book else "bash"]
            if self.kind in ends:
                return ends[self.kind]
            if not self.kind:
                took = end if end < b else min(ends.values())
                self.apart.update(one if one != "book" else "bash" for one, at in ends.items() if at != took)
                self.apart.update(("bash",) if took != end else ())
                self.open = was
                return took
        if odd is not None:
            raise odd
        return end

    def closes_first(self, i: int, quoted: bool) -> int:
        """As bash reads that, and the others where nothing is odd. ${ a; } holds commands to a bash from 5.3 on, and to the others a name that is none"""
        shell, b = self.shell, self.b
        if self.text[i] == "{" and self.text[i + 1:i + 2] in RUNS_HERE:
            end = shell.ends_with_brace(i, b)
            if self.read_by("bash") and self.takes_it("bash", "52", self.world.bash > 52) and (end >= 0 or self.kind):
                if end < 0:
                    self.open = True
                    raise Odd
                return end
            self.doubts.update(("book",) if quoted and self.kind == "bash" else ())
            return shell.end_of_expansion(i, b, quoted and (self.kind != "bash" or self.world.book), True)
        return shell.closes_at(i, b, self.text[i], ")" if self.text[i] == "(" else "}", quoted, "")

    def behind_ansi(self, i: int) -> int:
        """Behind the $'...' whose text begins at i. To dash that is a $ and a '...', which a \\' ends"""
        end, first = self.behind(i, "'"), self.text.find("'", i, self.b) + 1 or self.b + 1
        if first == end:
            return end
        if not self.kind:
            self.apart.update(("dash",) if end <= self.b else ("bash", "ash"))
            return end if end <= self.b else first
        return first if self.kind == "dash" else end

    def behind(self, i: int, sign: str) -> int:
        """Behind the next of these signs that has no backslash"""
        while i < self.b and self.text[i] != sign:
            i += 1 + (self.text[i] == "\\")
            self.shell.count[0] += 1
        return i + 1

    def quoted(self, i: int, end: str = '"') -> int:
        """Where "..." ends"""
        text, b = self.text, self.b
        while i < b and text[i] != end:
            m = _IN_QUOTES_RE.match(text, i, b)
            if m:
                i = m.end()
            elif text[i] == "`":
                i = self.behind(i + 1, "`")
            elif text[i] == "$" and text[i + 1:i + 2] in ("(", "{"):
                i = self.closes(i + 1, True) + 1
            else:
                i = self.shell.over(i) if text[i] == "\\" else i + 1
        return i + 1

    def loop(self, picks: bool = False) -> Tuple[str, Any]:
        """What stands behind  for. `picks`: it is a select"""
        text, words = self.text, None                               # type: str, Optional[List[Span]]
        self.skip(False)
        head: Any = None
        if text.startswith("((", self.i):
            if not self.read_by("bash"):
                raise Odd
            end = self.shell.closing(self.i, self.b, "(", ")")
            a, rows = self.i + 2, []                                # type: int, List[Span]
            for part in text[a:end - 1].split(";"):
                rows.append((a, a + len(part)))
                a += len(part) + 1
            if end >= self.b or len(rows) != 3:
                raise Odd
            self.i, head = end + 1, rows
        else:
            head = text[slice(*self.word())]                        # (for a[1] in b: no name; bash says so as it comes there)
            if _NAME_RE.fullmatch(head) is None and not self.read_by("bash"):
                raise Odd
            begun = self.i
            self.skip(True)
            if re.match(r"in[ \t\n;]", text[self.i:self.i + 3]):
                self.i, words = self.i + 2, []
                self.skip(False)
                while self.i < self.b and text[self.i] not in ";\n":
                    words.append(self.word())
                    self.skip(False)
            elif text[self.i:self.i + 1] == ";" and "\n" in text[begun:self.i] and not self.read_by("dash", "ash"):
                raise Odd
        self.skip(False)
        begun = self.i
        self.i += text[self.i:self.i + 1] == ";"
        self.skip(True)
        if self.key() == "{":
            if not self.read_by("bash") or self.i == begun and not isinstance(head, list):          # (for a { b; }: there an end is wanted in front of it)
                raise Odd
            self.take("{")
            body = self.items([], _BRACE)
            self.take("}")
        else:
            self.take("do")
            body = self.items([], _DONE)
            self.take("done")
        if picks and isinstance(head, str):
            return "for", (head, words, body, True)
        return ("for", (head, words, body)) if isinstance(head, str) else ("count", (head, body))

    def of_a_case(self) -> Span:
        """A pattern. (To dash and busybox a sign can stand there as well, and what that fits nobody would guess)"""
        m = _SIGN_RE.match(self.text, self.i, self.b)
        if m is None or not self.read_by("dash", "ash"):
            return self.word()
        self.i = self.last = m.end()
        return m.span()

    def case(self) -> Any:
        self.skip(False)
        word = self.word()
        self.skip(True)
        self.take("in")
        rows: List[Any] = []
        while True:
            self.skip(True)
            if self.key() == "esac":
                self.take("esac")
                return word, rows
            if self.text[self.i:self.i + 1] == "(":
                self.i += 1
                self.skip(False)
            some = [self.of_a_case()]
            self.skip(False)
            while self.text[self.i:self.i + 1] == "|":
                self.i += 1
                self.skip(False)
                some.append(self.of_a_case())
                self.skip(False)
            self.take(")")
            body = self.items([], _CASE)
            two = self.text[self.i:self.i + 2]
            if two in (";;", ";&"):
                if self.text[self.i + 1:self.i + 3] in (";&", "& ", "&\n", "&") and not self.read_by("bash"):
                    raise Odd
                two = ";;&" if self.text.startswith(";;&", self.i) else two
                self.i += len(two)
            rows.append((some, body, {";&": 1, ";;&": 2}.get(two, 0)))                            # 1: and the next one, 2: and the next one that it is like

    def test(self) -> Tuple[List[Any], Set[int]]:
        """What stands between [[ and ]]: signs, and where words are; and in front of which of them a line ends"""
        was, self.in_test = self.in_test, True
        try:
            return self.test_on()
        finally:
            self.in_test = was

    def test_on(self) -> Tuple[List[Any], Set[int]]:
        out: List[Any] = []
        text, lines = self.text, set()                              # type: str, Set[int]
        while True:
            at = self.i
            self.skip(True)
            if self.i >= self.b:
                raise Odd
            if "\n" in self.shell.join_re.sub("", text[at:self.i]):
                lines.add(len(out))
            two = text[self.i:self.i + 2]
            if two == "]]":
                self.take("]]")
                return out, lines
            if out and isinstance(out[-1], tuple) and text[out[-1][0]:out[-1][1]] == "=~":      # (a pattern: brackets and | are signs of its own)
                m = _PATTERN_RE.match(text, self.i, self.b)
                if m is None:
                    raise Odd
                out.append(m.span())
                self.i = m.end()
            elif two in ("&&", "||") or two[0] in "()<>" and two not in ("<(", ">("):
                out.append(two if two in ("&&", "||") else two[0])
                self.i += len(out[-1])
            elif two[0] in ";&|":
                raise Odd
            elif (m := REDIRECT_RE.match(text, self.i, self.b)) is not None and m.group(1):                    # [[ 2>a ]]
                raise Odd
            else:
                out.append(self.word())


# ---------------------------------------------------------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------------------------------------------------------

class Input:
    """What stands on the input of a command: read takes a line of it, others all. None: nobody knows. Several can have one and the same `box`: what one
    of them takes, the others do not find any more"""

    def __init__(self, text: Optional[str], box: Optional[List[Optional[str]]] = None) -> None:
        self.box = [text] if box is None else box
        self.others = False                                         # does a list of commands stand at it, so that others find what one of them leaves?

    @property
    def text(self) -> Optional[str]:
        return self.box[0]

    @text.setter
    def text(self, text: Optional[str]) -> None:
        self.box[0] = text

    def again(self) -> "Input":
        """The same, for a shell of its own: exec <file changes it there alone"""
        out = Input(None, self.box)
        out.others = self.others
        return out

    def all(self) -> Optional[str]:
        out = self.text
        self.text = None if out is None else ""
        return out


class _Live(List[Optional[str]]):
    """The box of an input that is a file of the script: what stands in it at the moment, behind what was read of it before"""

    def __init__(self, pieces: List[str]) -> None:
        super().__init__([None])
        self.pieces, self.at, self.known, self.lost = pieces, 0, True, False

    def whole(self) -> str:
        if len(self.pieces) > 1:
            self.pieces[:] = ["".join(self.pieces)]
        return self.pieces[0] if self.pieces else ""

    def anew(self) -> Optional[str]:
        """/dev/stdin: the file is opened once more, and read from its beginning; and where it stands in this one, that changes nothing"""
        was, self.at = self.at, 0
        try:
            return self[0]                                          # type: ignore[no-any-return]
        finally:
            self.at = was

    def __getitem__(self, _: Any) -> Any:
        if self.lost:                                               # (nobody follows how much of it was read)
            return HIDDEN + "\n"
        text = self.whole()[self.at:] if self.known else None
        return text if text is None or len(text) <= LONGEST and BROUGHT not in text else beyond(text)

    def __setitem__(self, _: Any, text: Any) -> None:
        self.at, self.known, self.lost = len(self.whole()) - len(text or ""), self.known and text is not None, False


class _BothWays(Input):
    """3<>file: what is written there stands over what was in it, from where it is read. (In a pipe that has a name it goes in behind the rest)"""

    def __init__(self, pieces: List[str]) -> None:
        super().__init__(None, _Live(pieces))
        self.pieces = pieces

    def __getitem__(self, at: Any) -> Any:
        return self.pieces[at]

    def append(self, text: str) -> None:
        """(as to other outputs)"""
        box = self.box
        if isinstance(self.pieces, jh_tree.Pipe) or not isinstance(box, _Live):
            self.pieces.append(text)
            return
        whole = box.whole()
        if not (whole + text).isascii() or any(mark in whole + text for mark in (HOLE, HIDDEN, BROUGHT)):
            self.pieces[:] = [whole[:box.at] + (text if box.at >= len(whole) else HIDDEN)]
            box.at = len(self.pieces[0])
        else:
            self.pieces[:] = [whole[:box.at] + text + whole[box.at + len(text):]]
            box.at += len(text)


class _Shut(List[str]):
    """Where an output goes that was closed: >&-"""

    def append(self, _: str) -> None:
        """(gone)"""


Was = Tuple[Optional[str], Optional[Dict[str, List[str]]], Optional[str], Optional[str], bool, bool, Optional[bool]]  # what a name was: a text, or an array; whose other name; of
#                                                                                                       what kind; is it certainly not set; is it readonly; is it exported


class _Names(dict):                                                 # type: ignore[type-arg]
    """The own names of a function that runs, or (`front`) those of a=b in front of a command, and what they were before. `temp`: those that were given
    in front of a command: to bash, local a keeps what is in them. `takes`: local a makes a name of its own here"""

    def __init__(self, front: bool = False, takes: bool = True) -> None:
        dict.__init__(self)
        self.front, self.takes = front, takes
        self.temp: Set[str] = set()
        self.leaves: Set[str] = set()                               # those that are the caller's from then on (Follower.goes_out)
        self.fronted = False                                        # what stands below is what was given in front of this very call

    def twin(self) -> "_Names":
        new = _Names(self.front, self.takes)
        new.update(self)
        new.temp, new.leaves, new.fronted = set(self.temp), set(self.leaves), self.fronted
        return new


class _Stack(dict):                                                 # type: ignore[type-arg]
    """FUNCNAME: the functions that run now. It notes that somebody looked at it: from then on the script may know how deep in calls it is."""

    def __init__(self, held: Dict[str, List[str]], st: "State") -> None:
        dict.__init__(self, held)
        self.st = st

    def same(self) -> "_Stack":
        """A copy (which is not a look at it)"""
        return _Stack(dict(dict.items(self)), self.st)

    def __getitem__(self, key: str) -> List[str]:
        self.st.looked = True
        return dict.__getitem__(self, key)                          # type: ignore[no-any-return]

    def get(self, key: str, default: Any = None) -> Any:
        self.st.looked = True
        return dict.get(self, key, default)

    def __iter__(self) -> Any:
        self.st.looked = True
        return dict.__iter__(self)

    def __len__(self) -> int:
        self.st.looked = True
        return dict.__len__(self)

    def __contains__(self, key: object) -> bool:
        self.st.looked = True
        return dict.__contains__(self, key)

    def keys(self) -> Any:
        self.st.looked = True
        return dict.keys(self)

    def values(self) -> Any:
        self.st.looked = True
        return dict.values(self)

    def items(self) -> Any:
        self.st.looked = True
        return dict.items(self)

    def copy(self) -> Any:
        self.st.looked = True
        return dict.copy(self)


class Declared(Dict[str, List[str]]):
    """An array as it was declared. `drawers`: its keys are names (declare -A a), and a shell holds them in so many drawers, which says in what order
    they come out; 0: they are numbers. `bare`: nothing was ever put in it. What an array is stands here and not with its name: it goes where the
    array goes, with local a, unset a, and into a shell of its own"""

    def __init__(self, held: Dict[str, List[str]], drawers: int = 0, bare: bool = False) -> None:
        super().__init__(held)
        self.drawers, self.bare = drawers, bare

    def __setitem__(self, key: str, value: List[str]) -> None:
        self.bare = False
        super().__setitem__(key, value)

    def same(self) -> "Declared":
        """A copy of it"""
        return Declared(self, self.drawers, self.bare)


def _size(rows: Dict[str, Dict[str, List[str]]]) -> int:
    """How many items the arrays have in all (which is not a look at them)"""
    return sum(dict.__len__(row) for row in rows.values())


def _copied(rows: Dict[str, Dict[str, List[str]]]) -> Dict[str, Dict[str, List[str]]]:
    """The arrays, each one a copy"""
    return {name: row.same() if isinstance(row, (Declared, _Stack)) else dict(row) for name, row in rows.items()}


def _meant(refs: Dict[str, str], name: str) -> str:
    """The name that this one stands for (declare -n)"""
    for _ in range(8):
        name = refs.get(name, name)
    return name


class _Aliased(dict):                                               # type: ignore[type-arg]
    """The names of a shell where one is one more name for another (declare -n a=b): what is asked of a is asked of b"""

    def __init__(self, held: Any, refs: Dict[str, str]) -> None:
        super().__init__(held)
        self.refs = refs

    def real(self, name: Any) -> Any:
        for _ in range(8):
            other = self.refs.get(name)
            if other is None:
                break
            name = other
        return name

    def __getitem__(self, name: Any) -> Any:
        return super().__getitem__(self.real(name))

    def __setitem__(self, name: Any, value: Any) -> None:
        super().__setitem__(self.real(name), value)

    def __delitem__(self, name: Any) -> None:
        super().__delitem__(self.real(name))

    def __contains__(self, name: Any) -> bool:
        return super().__contains__(self.real(name))

    def get(self, name: Any, default: Any = None) -> Any:
        return super().get(self.real(name), default)

    def pop(self, name: Any, *default: Any) -> Any:
        return super().pop(self.real(name), *default)

    def setdefault(self, name: Any, default: Any = None) -> Any:
        return super().setdefault(self.real(name), default)
_ITEM_RE = re.compile(r"([A-Za-z_]\w*)\[(.+)\]\Z", re.S)           # a[1], where a command is given a name


def _alike(said: str) -> str:
    """The text without what makes no difference to how a script goes on: the number in a fresh name (<( ), mktemp), and how often a thing that nobody
    knows stands in a row"""
    if HOLE in said or HIDDEN in said:
        said = _AGAIN_RE.sub(r"\1", said)
    return _FRESH_RE.sub(r"\1", said) if "/dev/fd/" in said or "/tmp/tmp." in said else said


def _all_alike(row: Dict[str, List[str]]) -> Dict[str, List[str]]:
    """The same for the items of an array, which are one less where two that stand together are alike, and nobody knows them"""
    out: Dict[str, List[str]] = {}
    last: Optional[List[str]] = None
    for at, held in row.items():
        some = [_alike(one) for one in held]
        if some != last or not jh_sed.plain_digits(at) or not any(HOLE in one or HIDDEN in one for one in some):
            out[_alike(at)] = some
        last = some
    return out


def _signs_alike(files: jh_tree.Tree) -> Tuple[Any, ...]:
    """The signs of a tree of files, as _alike has their names"""
    return tuple({_alike(one) for one in part} if isinstance(part, set) else {_alike(one): _alike(held) if isinstance(held, str) else held for one, held in part.items()}
                 for part in files.signs())


@functools.lru_cache(maxsize=4096)
def _rough_text(one: str) -> str:
    return _GROWS_RE.sub(lambda m: "0" if jh_sed.plain_digits(m.group()[0]) else "/*" if m.group()[0] == "/" else " ", one)


class _Shot(Tuple[Any, ...]):
    """What a function was called with and what every name was then; the last of it: the functions"""
    rough: Any = None

    def is_about(self, other: "_Shot") -> bool:
        """Is it the same but for the numbers and the blanks in it, f "$x" $((depth + 1)) "$2  ", and for how far down it is, for x in "$1"/*; do f "$x"?"""
        for one in (self, other):                                   # (it is asked again at each call that is made further down)
            if one.rough is None:
                one.rough = _roughly(one[:-1])
        mine, those = self[-1], other[-1]
        return bool(self.rough == other.rough and mine.keys() == those.keys() and
                    all(held is those[name] or _roughly(held) == _roughly(those[name]) for name, held in mine.items()))


def _roughly(one: Any) -> Any:
    if isinstance(one, str):
        return _rough_text(one)
    if isinstance(one, dict):
        return {name: _roughly(held) for name, held in one.items()}
    return type(one)(map(_roughly, one)) if isinstance(one, (list, tuple, set)) else one


class Files(jh_tree.Tree):
    """What a script made: under each name the pieces of a file, and folders and links. `more`: the names of those that are too many to be followed; HIDDEN: it can be any. `taken`:
    exec > >( ... ): the names that stay open as long as the shell does. `unnamed`: what was written where nobody followed the name. `by_text`: so
    many files are kept by the text that names them (their names here are _KeptName); `more_kept`: and there were more of them than are kept"""

    def __init__(self, alone: bool = False, asked: Optional[Set[str]] = None) -> None:
        super().__init__(alone, asked)
        self.more: Set[str] = set()
        self.taken: Set[str] = set()
        self.unnamed: List[str] = []
        self.tails: Set[str] = set()                                # and how the names end under which that was written, where they have an end: "$a.json"
        self.by_text = 0
        self.more_kept = False
        self.partly_known = 0                                       # so many files stand here under a name with a part that nobody can follow
        self.made_so_far = 0                                        # the names that mktemp made up

    def like(self, path: str) -> str:
        """What is there. (One of those that were too many to be followed can stand there as well: then nobody can say)"""
        said = super().like(path)
        return "" if said == "-" and self.more and (HIDDEN in self.more or path.rpartition("/")[2] in self.more) else said

    def can_be(self, end: str) -> bool:
        """Can a file of this name be one that was written under a name that nobody followed, or one of those that are too many?"""
        if end in self.more or HIDDEN in self.more:
            return True
        return any(jh_tree.can_end_so(one, end) for one in self.tails)

    def unfollowed(self, end: str) -> List[str]:
        """The names of those that can be called so (`end`: the last part of a name, or a pattern), as far as they are known"""
        return [HIDDEN] * bool(self.more) + [HIDDEN + one for one in sorted(self.tails) if jh_tree.can_end_so(one, end)]


class KeptFile(List[str]):
    """The pieces of a file that is kept by the text that names it. `goes_as_before`: where they go as before - the file of that name, as far as
    the name is known"""

    goes_as_before: Optional[List[str]] = None

    def append(self, text: str) -> None:
        super().append(text)
        if self.goes_as_before is not None:
            self.goes_as_before.append(text)

    def anew(self, text: str) -> None:
        """All that stands in it from now on (dd of=a)"""
        self[:] = [text]
        if self.goes_as_before is not None:
            self.goes_as_before[:] = [text]


class _KeptName(str):
    """The name under which such a file stands among the files of a run. No name that a script writes is the same as this one, whatever it is"""

    def __eq__(self, other: object) -> bool:
        return type(other) is _KeptName and str.__eq__(self, other)                                # pylint: disable=unidiomatic-typecheck

    def __ne__(self, other: object) -> bool:
        return not self == other

    def __hash__(self) -> int:
        return str.__hash__(self) ^ 1


class _BoundValue(str):
    """What a name holds, where a file was named by it. `stamped`: a number of its own - whatever gives the name something puts another value in its
    place, and so the number is gone. `given_as`: f=$1 - the text that the name was given, as that text names a file"""

    stamped = 0
    given_as: Optional[str] = None


class _GivenValue(str):
    """What a name is about to be given, with the text that names a file by it (f=$1). named() makes of it what the name holds"""

    given_as = ""


class Several(str):
    """$a in f $a b, of which nobody knows what it is, where it is more than one word: `least` so many. What stands behind it can be at any place"""

    least = 2


def first_several(words: Sequence[str]) -> int:
    """Where the first of these stands that is several, or -1"""
    return next((i for i, one in enumerate(words) if isinstance(one, Several)), -1)


class World(NamedTuple):
    """What a script does not say of the machine that it runs on. `opens`: does a file open of which nobody knows whether it can be opened? `tools`:
    whose programs for texts are there (jh_filters.MACHINE). `bash`: which one it is, 53 for bash 5.3. `ash`: and which busybox, 37 for 1.37. `dash`: and
    which dash, 11 for 0.5.11. `groups`:
    is that bash set so that @(a|b) is a pattern (shopt -s extglob), where the text does not say it? `finds`: is a file there that the script did not
    write? `keeps`: rm takes nothing away there (whoever runs it may not), each file of the script can be started, and is found by its bare name.
    `lends`: does a shell see a name that the one which started it has set and not exported? (So it is where the name was there before, from outside.)
    `sits`: does somebody sit in front of that bash? Then it uses aliases without being told to. `bare`: is there nothing at all of what the script names
    and does not set? (Elsewhere it is there and empty, which is no fault to set -u, and what the script cannot do without, ${a:?}, is given.)
    `several`: is a value that nobody knows, and that stands in no quotes, more than one word? `nothing`: is it no word at all, also where it is the only one?"""

    name: str = ""
    opens: bool = True
    tools: str = ""
    bash: int = 53
    ash: int = 37
    dash: int = 12
    groups: bool = True
    finds: bool = True
    keeps: bool = False
    lends: bool = True
    sits: bool = False
    bare: bool = False
    several: bool = False
    nothing: bool = False
    once: bool = False                                              # (does a loop whose end nobody knows go round once? Else twice, or not at all)
    book: bool = False                                              # (of a tree alone: is it a bash that keeps to the standard?)


class State:
    """What a shell knows at one moment. A name is in `now`, or it is an array and in `rows`, or nothing is known of it; an array with the key HOLE has
    items that nobody knows. The run with the guess True is the script as it goes where nothing comes from outside: no arguments, and a name that
    nothing sets is empty. In the others such a name is something that nobody knows."""

    world = World()                                                 # the machine that it runs on: as most are, if nobody says another

    def __init__(self, guess: Optional[bool], falls: bool) -> None:
        self.guess = guess                                          # what a test comes to that nobody can decide. None: what leads to where nobody has been
        self.falls = falls                                          # a run of the sweep: does every value that the file has for a name count?
        self.now: Dict[str, str] = {"IFS": " \t\n"}                 # (a shell begins with this IFS, whatever it was outside)
        self.rows: Dict[str, Dict[str, List[str]]] = {}             # arrays
        self.held_args: Optional[List[str]] = None                  # $1, $2: args
        self.begun_args: Optional[List[str]] = None                 # and those that this run gives the script itself: none, but for what it cannot do without
        self.last_mark = 0                                          # the numbers given out so far: new_mark()
        self.args_mark = 0                                          # the arguments as they are bound now: another number whenever they are given anew
        self.args_far = 0                                           # and how many of them a shift has taken away since: "$1" is what "$2" was
        self.shell_mark = 0                                         # and the shell that reads now: one of its own has another $$
        self.arg_alikes: Dict[int, str] = {}                        # f "$a": in f, the text that names the file which "$1" names
        self.word_texts: Dict[str, List[str]] = {}                  # the words of the command that is run: what they came to, and how each names a file
        self.files = Files()                                        # what the script wrote: the pieces, and whoever writes there adds to them
        self.cwd = self.cwd_before = ""                             # where it stands, from where it began: cd a
        self.strays = False                                         # and it went into a folder of which nobody knows whether it is there
        self.dirs: List[str] = []                                   # pushd a
        self.given = Input(None)                                    # where the commands read from that run now
        self.out: Optional[List[str]] = None                        # what is printed, where somebody reads it
        self.said = False                                           # is something printed in one of those that stand around that
        self.err: Optional[List[str]] = None                        # and what is said (>&2, and where something does not go well)
        self.fds: Dict[str, Any] = {}                               # what is open by a number from 3 on: an Input, or pieces as above
        self.behind: List[Tuple["Follower", str, Span]] = []        # >( ... ): what reads there, once the command is through
        self.running: List[Tuple[str, Any]] = []                    # the texts that shells read now, one in the other, and what each of them was given
        self.pipes = 0                                              # so many <( ... ) and >( ... ) are open: they are called /dev/fd/63, /dev/fd/62
        self.at_last: List[Tuple["Follower", str, Span]] = []       # exec > >( ... ): once the shell is
        self.inside: List[Tuple[int, int]] = []                     # the lists of commands that it is in, and where the one stands that it is at
        #                                                             (0: a function begins there, or a text of its own)
        self.into: List[int] = []                                   # these functions and texts
        self.went: Optional[bool] = True                            # $?; None: nobody can say
        self.code: Optional[int] = 0                                # the number where it did not go well; None: which one, nobody can say
        self.asked = 0                                              # tests that nobody could decide
        self.ending = False                                         # is it at its EXIT trap?
        self.doubted: Set[bool] = set()                             # did it write (False) and read (True) files that may not open?
        self.worlds: Set[str] = set()                               # the other machines on which something would go another way: these runs are to be made too
        self.assumed = 0                                            # names that nothing sets, taken for empty
        self.dropped = False                                        # was a text run without a part of it that nobody knows?
        self.loose = self.loops = self.calls = 0                    # inside of how many branches taken by a guess, loops, functions
        self.held_fast: Optional[Dict[str, str]] = None             # a run that goes into every branch: the values that none taken by a guess takes away
        self.came_by: Set[Tuple[int, int]] = set()                  # and the commands that it came by, each in its text
        self.otherwise = 0                                          # inside of how many arms of a case that a shell takes only where it took none of those
        #                                                             before them, into one of which a guess led this run
        self.entered = self.strict = 0                              # how loose it was where this function began; inside of how many $( )
        self.alone = 0                                              # inside of how many shells of their own: what is set there, nobody else sees
        self.guarded = 0                                            # inside of how many texts behind  command eval: at an end in there dash and ash go on
        self.shields = 0                                            # and to a bash in its standard mode not all that is wrong in there is an end
        self.outer = 0                                              # so many of `tested` stand around the text of the eval, or of the file, that is run
        self.news = False                                           # was this run somewhere where none was before?
        self.ran = False                                            # did a command run in the words of the simple command that is worked out?
        self.sub: Optional[Tuple[Optional[bool], Optional[int]]] = None                            # and what was $? before that? (dash and ash go on seeing it)
        self.own: List[_Names] = []                                 # local names of functions, and what they were before
        self.stays: FrozenSet[str] = frozenset()                    # names in front of a declaration: a=b export a
        self.fronts = False                                         # something stands in front of the command that begins now
        self.fixed: Set[str] = set()                                # readonly names
        self.traps: Dict[str, Tuple["Follower", str, Tuple[int, int, int], Set[str], bool, Optional[Tuple[str, int]]]] = {}   # trap "text" EXIT: the text, the names it sets, and does it print
        self.haunted: Set[str] = set()                              # the names that a trap sets at a time that is not followed: trap a=b DEBUG
        self.ahead = 0                                              # is the text of a trap read, before its time?
        self.sources = 0                                            # how many files that are read with . are open now
        self.overs: Tuple[List[str], ...] = ()                      # the files that are open at this moment to be written from their beginning
        self.fed = False                                            # (bash) was a { ... } around it given an input, or is that a part of a | b? What stands
        #                                                             behind & in there reads that one
        self.edges = ""                                             # what stands around the command that is run, from the outside in: o a loop, f a
        #                                                             function, ( a shell of its own, x a trap "text" EXIT, t a trap "text" that is only read
        self.owes: Optional[Leave] = None                           # ${ break; }: that loop is left once the command is through
        self.undone: Dict[int, Any] = {}                            # where the output (1) and the messages (2) went before the first redirection that holds here
        self.before_it: Optional[Tuple[Any, Any, Tuple[Any, ...], int]] = None                 # and before those of the function, or the command of the shell itself,
        #                                                             that runs here; which arguments there were, and how many calls stood around it
        self.leaves: Optional[Tuple[str, int]] = None               # the trap "text" that is read holds a break for a loop that the signal comes in
        self.jobs: Optional[bool] = None if falls else False        # has it sent a command to the background? (Then there is a $!)
        self.unmet = 0                                              # the block, the loop that was read last did not go through: 1: its file was not opened; 2: it
        #                                                             had nothing to give its name
        self.new_args = False                                       # has set -- a b been there, in no function? (behind . file c d, bash keeps them, and else has those of
        #                                                             before. It forgets that at each . file, behind one that was given words, and behind a function)
        self.bare: Set[str] = set()                                 # names outside of functions that were declared, and given nothing
        self.none: Set[str] = set()                                 # names that are certainly not set, unless they are in `now` or `rows`: unset a, local a
        self.defs: Dict[str, Tuple["Follower", Node]] = {}          # the functions that there are by now
        self.gone: Set[str] = set()                                 # and those that unset -f has taken away
        self.doing: Optional[Tuple[int, int, int]] = None           # the command that is run now: where its pipe begins, and where it stands
        self.at_words: Optional[Tuple[str, int, int]] = None        # while its words are worked out: the script, and where the first two of them stand ($LINENO)
        self.brought = ""                                           # the last command that brought something from an address
        self.last: Optional[str] = None                             # $_
        self.refs: Dict[str, str] = {}                              # declare -n a=b: a is one more name for b
        self.traits: Dict[str, str] = {}                            # declare -i a, -l, -u, -c: what the name makes of a value that it is given
        self.exported: Dict[str, bool] = {}                         # export a, export -n a: does what is started from here see the name? Not there: only where it was there before
        #                                                             the script set it, from outside. ("a()": the function a. No name of the script is written so)
        self.lent: Set[str] = set()                                 # the names that this shell sees only if they were there before
        self.lasts = 0                                              # how many programs were started of which nobody knows how they end, nor when
        self.cleared = False                                        # env -i a: nothing comes from outside
        self.sends: List[Tuple[str, Optional[str]]] = []            # env -i -u a b=c d: what d sees besides: ("", None) nothing of what there is, (a, None) no a, (b, c)
        self.aliases: Dict[str, str] = {}                           # alias a=b (never changed, but another one put in its place)
        self.at_line: Dict[str, str] = {}                           # and those that there were when the line was read that is run now: only these count
        self.read_with: Dict[Tuple[int, int], Dict[str, str]] = {}  # and when a function was read
        self.hashed: Dict[str, str] = {}                            # hash -p b a: where bash finds the program a (never changed either)
        self.off: FrozenSet[str] = frozenset()                      # enable -n a: no command of the shell any more
        self.opts: Dict[str, Optional[bool]] = {}                   # set -o pipefail, shopt -s lastpipe: is it on? None: nobody knows. Not there: as a shell begins
        self.zero: Optional[str] = None                             # $0; None: nobody knows
        self.stack: List[str] = []                                  # the functions that run now ("": one that nobody knows the name of)
        self.below: Optional[str] = "main"                          # FUNCNAME at the bottom, in a script of its own; None: nobody knows
        self.set_before: List[Optional[Dict[str, Optional[bool]]]] = []     # local -: how the shell was set as the function began
        self.frames: List[Tuple[Tuple[int, int], Optional[_Shot]]] = []       # the functions that run now: which, and (one that calls itself) how all was as it began
        self.recurs: Set[Tuple[int, int]] = set()                   # the functions that were seen to call themselves
        self.looked = False                                           # did the script look at FUNCNAME? Then it may know how deep in calls it is
        self.sh = "bash"                                            # what goes by the name sh in this run: bash, dash, or the ash of busybox
        self.kind = "bash"                                          # the shell that reads now
        self.by_name = False                                        # is it one that was called sh, or that nobody knows?
        self.posix = False                                          # was it called sh, for sure? (a bash keeps to other rules then: by_the_book)
        self.main = 0                                               # how `alone` it was as this shell began: beyond that, it is a ( ) of it
        self.left_out: Optional[Tuple[int, str]] = None             # the last text of which a line was left out, and how `alone` the shell was that read it
        self.tested = 0                                             # inside of how many commands whose no is asked for: if a, a && b, ! a. (-e does not end it there)
        self.differs: Set[str] = set()                              # where such a one reads otherwise: these runs are to be made too
        self.unfinished = False                                     # was a loop of this run not followed to its end?
        self.left: List[str] = []                                   # (and the download commands that such a loop had changed, and left in a name)
        self.read_at: Dict[str, int] = {}                           # the arrays of which an item was read by its place: at which step, the last time

    @property
    def args(self) -> Optional[List[str]]:
        """$1, $2. None: nobody knows them"""
        return self.held_args

    @args.setter
    def args(self, now: Optional[List[str]]) -> None:
        self.held_args = now                                        # (given anew - shift, set --, a function that begins: "$1" is another word from here on)
        self.args_mark = self.new_mark()
        self.arg_alikes = {}
        self.args_far = 0

    def shifted(self, by: int) -> None:
        """shift: what is left of the arguments is what it was, so many places further on - also where nobody knows which there are"""
        if self.held_args is not None:
            self.held_args = self.held_args[by:]
        self.arg_alikes = {at - by: said for at, said in self.arg_alikes.items() if at > by}
        self.args_far += by

    def new_mark(self) -> int:
        """A number that stood for nothing before"""
        self.last_mark += 1
        return self.last_mark

    def bound_anew(self, value: str) -> str:
        """What a name is given, as it stands in the name from here on: with the text that names a file by it (f=$1) - and never as it stood in
        another name, or in this one before. The name is bound anew"""
        if type(value) is not _GivenValue:                          # pylint: disable=unidiomatic-typecheck
            return value[:]
        now = _BoundValue(value)
        now.stamped, now.given_as = self.new_mark(), value.given_as
        return now

    def named(self, name: str, value: str) -> None:
        """a=x; where a is an array, that is its first item"""
        if self.traits:
            value = self.shaped(name, value)
        if type(value) is not str:                                  # pylint: disable=unidiomatic-typecheck
            value = self.bound_anew(value)
        row = self.rows.get(name)
        if row is None:
            self.now[name] = value
        else:
            row["0"] = [value]
        if self.opts.get("a"):                                      # (set -a)
            self.exported[_meant(self.refs, name)] = True

    def shaped(self, name: str, value: str) -> str:
        """What a name makes of a value that it is given: declare -l a, -u, -c, and -i (there the sum is worked out before: what is no number here,
        nobody knows)"""
        kind = self.traits.get(self.refs.get(name, name))
        if not kind:
            return value
        if "i" in kind:
            return value if re.fullmatch(r"-?\d+", value) else HOLE
        if len(kind) > 1:                                           # declare -lu a: the value as it is
            return value if kind == "lu" else HOLE
        if any(ord(c) > 127 and c.lower() != c.upper() for c in value):                            # (what becomes of such letters, the machine decides)
            return HOLE
        if kind == "c":
            return value[:1].upper() + value[1:].lower() if value[:1] == unmarked(value[:1]) else HOLE
        return value.lower() if kind == "l" else value.upper()

    def was(self, name: str) -> Was:
        """What a name is, to put it back later: the name itself, also where it is one more name for another"""
        row = dict.get(self.rows, name)
        return dict.get(self.now, name), None if row is None else row.same() if isinstance(row, Declared) else dict(row), self.refs.get(name), \
            self.traits.get(name), name in self.none, name in self.fixed, self.exported.get(name)

    def again(self, name: str, was: Was) -> None:
        self.refs.pop(name, None)
        if was[0] is None:
            dict.pop(self.now, name, None)
        else:
            dict.__setitem__(self.now, name, was[0])
        if was[1] is None:
            dict.pop(self.rows, name, None)
        else:
            dict.__setitem__(self.rows, name, was[1])
        if was[2] is not None:
            self.refer(name, was[2])
        if was[3] is None:
            self.traits.pop(name, None)
        else:
            self.traits[name] = was[3]
        (self.none.add if was[4] else self.none.discard)(name)
        (self.fixed.add if was[5] else self.fixed.discard)(name)
        if was[6] is None:
            self.exported.pop(name, None)
        else:
            self.exported[name] = was[6]

    @property
    def in_function(self) -> bool:
        return any(not one.front for one in self.own)

    @property
    def takes_local(self) -> bool:
        return any(one.takes for one in self.own)

    def local(self, name: str, empty: bool = False) -> bool:
        """local a: from here to the end of the function that runs, the name is its own, and no more a name for another. `empty`: and nothing is
        in it. Was it not so before?"""
        n = len(self.own) - 1
        while n > 0 and self.kind == "bash" and self.own[n].front and name not in self.own[n]:
            n -= 1                                                  # (b=c eval 'local a': a belongs to the function around that)
        if n < 0 or name in self.own[n] or self.own[n].front and self.kind == "bash":
            return False
        if self.kind == "bash":
            held = next((one for one in reversed(self.own[:n]) if name in one), None)
        else:                                                       # (a=b f: there a is one of f's own names from the start)
            held = self.own[n - 1] if n and self.own[n - 1].front else None
        self.own[n][name] = self.was(name)
        self.refs.pop(name, None)
        self.traits.pop(name, None)
        self.fixed.discard(name)
        if held is not None and name in held.temp:
            self.own[n].temp.add(name)
        elif empty:
            self.rows.pop(name, None)
            self.now.pop(name, None)
            self.none.add(name)
        return True

    def of_its_own(self, name: str) -> Declared:
        """The two tables of bash: BASH_ALIASES, and BASH_CMDS with the programs that it has found by now (which, nobody knows)"""
        if name == "BASH_ALIASES":
            return Declared({one: [held] for one, held in self.aliases.items()}, _DRAWERS >> 4)
        return Declared({**{one: [held] for one, held in self.hashed.items()}, HOLE: [HOLE]}, _DRAWERS >> 2)

    def drop(self, name: str, outer: bool) -> None:
        """unset a. `outer`: where a is the own name of a function further up, or was given in front of the command, it is again what it was before"""
        if outer:
            own = next((one for one in reversed(self.own) if not one.front), None)
            held = next((one for one in reversed(self.own) if name in one), None)
            if held is not None and held is not own:
                return self.again(name, held.pop(name))
        self.now.pop(name, None)
        self.rows.pop(name, None)
        self.none.add(name)
        self.bare.discard(name)
        self.exported[name] = False                                 # (and what is called so later is another one)
        return None

    def refer(self, name: str, target: str) -> None:
        """declare -n name=target"""
        if not isinstance(self.now, _Aliased):
            self.now, self.rows = _Aliased(self.now, self.refs), _Aliased(self.rows, self.refs)
        self.refs.pop(name, None)
        dict.pop(self.now, name, None)
        dict.pop(self.rows, name, None)
        self.refs[name] = target

    def names(self, held: Any) -> Any:
        """A copy of the names, or of the arrays"""
        return _Aliased(held, self.refs) if self.refs else dict(held)


class Follower:
    """The part of the reader of shell commands that goes through them one after the other. (The other part reads the words.)"""

    text: str
    lang: str
    refers: bool
    twice: bool                                                     # is $$ a dollar?
    count: List[int]                                                # steps of all shells of this file; 1 when something was not read; how many steps there may be
    st: Optional[State]
    aliases: Dict[str, List[str]]
    unfolding: List[str]
    went: Optional[int] = None                                      # the number that the last program ended with. None: nobody can say; -1: it printed
    #                                                                 something, and so it went well
    went_out: List[str]                                             # the names that readonly -a "a=(b)" has set outside of all functions
    outside = 0                                                     # does a program do what the command says that is run now? 0: the shell, or a program of no other
    #                                                                 name; 1: the same, behind command and builtin; 2: a program; 3: one of busybox
    texts_of_words: List[Tuple[str, List[str]]] = []                # the words of the command that is read now which name a file by a text
    secrets: Dict[Span, str]
    quiet: Any
    lines_left: int
    taken: Dict[Tuple[int, int, str], int]
    doubts_in: Dict[Tuple[int, int, str], Set[str]]
    trees_of: Dict[Tuple[int, int, str], List[Item]]
    own_kinds: Set[str]
    for_others: Set[Tuple[int, int]]                                # the trees that no run was given: the shell that asked reads it in its own way
    apart_in: Dict[Span, Set[str]]
    not_taken: List[int]
    in_text = False                                                 # is this a list that stands in a text (declare "a=(b)")?
    perhaps_run: Optional[bool] = None                              # is it a text of which nobody says that a shell runs it? None: nobody handed it to one
    functions: Dict[str, Tuple["Follower", Node]]
    trees: Dict[Span, List[Item]]
    substituted: Dict[Tuple[int, int], None]                        # the $( ) and the backticks that a run came by, by where the text in them stands
    depths: Dict[Tuple[int, int, Span], Tuple[int, int]]            # in how many of them one stands, and of how many that was asked
    swallows: Set[Tuple[int, int, str]]                             # the trees in which the lines of a here-document take in what stands behind them
    misread: Set[str]
    is_misread: bool
    join_re: "re.Pattern[str]"
    reached: Set[int]                                               # where a run came by
    coprocs: Set[int]                                               # and those with a coproc in front of them
    behind: Set[int]                                                # the commands with & behind them, by where they begin
    bodies: Dict[Tuple[int, int], Tuple["Follower", Node]]          # every function that was defined, by its text and where it begins there
    called_there: Dict[Tuple[int, int], str]                        # and its name
    rooms: List[Tuple[int, int, str]]                               # where the body of every function of this text stands, and what it is called
    said_behind: Dict[int, List[str]]                               # what they came to in the runs, by where the first of them stands
    given_on: Dict[Tuple[int, int, int], List[str]]                 # what another program that starts a shell is given
    documents: List["_Here"]                                        # the lines behind every <<END of this text
    behind_it: Tuple[int, int, int, bool]
    not_ends: Set[int]                                              # line ends that stand inside of a word
    sizes: Dict[int, int]                                           # how many commands a list holds, with those in them
    been: Dict[int, int]                                            # and at how many of them a run came by
    gaps: Dict[int, int]                                            # a place in it where none did
    choices: Dict[Tuple[int, str], bool]                            # the texts that a word can be, by its place: did a run take that one?
    alone_at: Dict[int, str]
    chosen_in: Dict[int, Tuple[int, List[int]]]
    leads: Dict[Any, Set[int]]                                      # from a list of commands, a command, a function: into which functions and texts a run went
    held_in: Dict[int, Tuple["Follower", List[List[Item]]]]         # the commands of each of these
    led: Dict[Any, Tuple[int, bool]]                                # does one lead to where nobody was? As it was when so many places were known:
    places: List[int]
    numbers: Dict[int, Tuple[int, Any]]
    globs = False                                                   # is it one that can stand for the names of files (*.txt)?
    as_one = 0                                                      # does the word that is worked out now stand where a shell parts no words? 1, VALUE, LINES
    handed_on: Dict[Tuple[int, int, int], List[str]]                # where a pipe begins and the shell that ends it stands, and what that is given, plainly
    programs: Dict[int, int]                                        # A=1 b: where the program stands, behind the names that it alone is given
    seen: Dict[Tuple[int, int, int], Tuple[int, int, int]]
    values: Dict[str, List[str]]                                    # what the lines of the file give each name
    base: Any                                                       # and what the file around it does
    from_file: Dict[str, List[str]]
    by_sh: bool
    long_loops: List[bool]
    is_the_file: bool

    # what the reader of words does
    def marked(self, i: int, b: int, deep: int) -> Tuple[int, List[str]]:
        raise NotImplementedError

    def row(self, name: str, how: str, i: int, drawers: Optional[int] = None, declares: bool = False) -> int:
        raise NotImplementedError

    def is_keyed(self, name: str) -> bool:
        raise NotImplementedError

    def got(self, a: int, b: int) -> str:
        raise NotImplementedError

    def over(self, i: int) -> int:
        raise NotImplementedError

    def margin(self, i: int) -> int:
        raise NotImplementedError

    def sum(self, said: str, at: int = -1, as_is: bool = False) -> str:
        raise NotImplementedError

    def is_like(self, said: str, a: int, b: int) -> Optional[bool]:
        raise NotImplementedError

    def keep(self, name: str, value: str) -> None:
        raise NotImplementedError

    def file_says(self, name: str, value: str) -> None:
        raise NotImplementedError

    def passed_by(self, more: str, quoted: bool) -> None:
        raise NotImplementedError

    def offer(self, a: int, b: int, value: str) -> None:
        raise NotImplementedError

    def reads_there(self, a: int, b: int) -> bool:
        raise NotImplementedError

    def put(self, name: str, key: str, values: List[str], row: Optional[Dict[str, List[str]]] = None) -> None:
        raise NotImplementedError

    def index(self, name: str, key: str, strict: bool = False, sets: bool = False) -> str:
        raise NotImplementedError

    def note(self, a: int, b: int, said: str) -> None:
        raise NotImplementedError

    def beyond(self, text: str) -> str:
        """The mark for a text that is longer than is followed. (jh_shell: and where the text can matter to a rule, the file is named)"""
        return beyond(text)

    def cut_short(self, texts: Sequence[str], changed: Sequence[str]) -> None:
        """A loop that is not followed to its end: what the run holds at that moment, and of that what the loop itself changed. (jh_shell: where
        a rule can be concerned, the file is named)"""

    def not_followed(self, texts: Sequence[str]) -> None:
        """What a limit of count cut off: the items of a list behind the thousandth, what the turns of a loop that are not followed would have been
        given. (jh_shell: where one of them can matter to a rule, the file is named)"""

    def names_in(self, said: str) -> List[str]:
        raise NotImplementedError

    def names_like(self, name: str) -> Callable[[str], bool]:
        raise NotImplementedError

    def others_of(self, begin: int) -> List[str]:
        """The arrays of which an item was read by its place since this step: all their items. (jh_shell)"""
        return []

    def other_turns(self, given: Input, input_before: Optional[str], args_before: Optional[List[str]], before: Dict[str, str], begin: int) -> None:
        """A loop that is not followed to its end - cut off, or left by a guess where nobody can decide whether it goes on: what its other turns would
        have been given, where the file says it (the lines that it reads, the arguments that it takes off, the items of an array of which it read one
        by its place), and what the run holds at that moment. (dict.values: that is read here, which is not the script looking at FUNCNAME)"""
        st = self.at
        st.unfinished = True
        self.not_followed([given.text] * (given.text is not None and given.text != input_before) + list(st.args or ()) * (st.args != args_before) +
                          self.others_of(begin))
        self.cut_short([*st.now.values(), *(item for row in st.rows.values() for items in dict.values(row) for item in items), *(st.args or ()),
                        *(piece for some in st.files.values() for piece in some), *st.files.unnamed, given.text or ""],
                       [now for name, now in st.now.items() if before.get(name) != now])

    def gave_way(self, name: str, old: str, new: str) -> None:
        raise NotImplementedError

    def closes_at(self, i: int, b: int, opens: str, closes: str, quoted: bool, kind: str) -> int:
        raise NotImplementedError

    def end_of_expansion(self, i: int, b: int, signs: bool, by_others: bool = False, by_book: bool = False, quoted: bool = False) -> int:
        raise NotImplementedError

    def ends_with_brace(self, i: int, b: int) -> int:
        raise NotImplementedError

    def has_odd(self, i: int, end: int) -> bool:
        raise NotImplementedError

    def signs_in(self, said: str) -> Optional[List[Tuple[str, bool]]]:
        raise NotImplementedError

    def without_remarks(self, lines: List[str]) -> List[str]:
        raise NotImplementedError

    def part(self, text: str) -> "Follower":
        raise NotImplementedError

    def run_on(self, text: str) -> str:
        raise NotImplementedError

    def another(self, text: str) -> "Follower":
        raise NotImplementedError

    def only_here(self) -> str:
        raise NotImplementedError

    def telling(self) -> str:
        raise NotImplementedError

    def given_to_tell(self) -> int:
        raise NotImplementedError

    def lines_of(self, here: str, rows: Sequence[Span], tabs: bool) -> str:
        raise NotImplementedError

    def held(self, name: str) -> Optional[List[str]]:
        raise NotImplementedError

    def held_anywhere(self, name: str) -> Optional[List[str]]:
        raise NotImplementedError

    def cut(self, i: int) -> int:
        raise NotImplementedError

    def passes(self, i: int, b: int) -> int:
        raise NotImplementedError

    def closing(self, i: int, b: int, opens: str, closes: str, quoted: bool = False) -> int:
        raise NotImplementedError

    # -- the run --------------------------------------------------------------------------------------------------------------

    @property
    def at(self) -> State:
        if self.st is None:
            raise Odd
        return self.st

    def reads_as(self, *kinds: str) -> bool:
        """Is the shell that reads here one of these, dash or ash? Where bash and they part, a run says so, and there is one more for the others"""
        st = self.st
        if st is None:
            return False
        if st.kind in kinds:
            return True
        if st.by_name:
            st.differs.update(kinds)
        return False

    def by_tools(self, does: Callable[[], _T]) -> _T:
        """What the programs for texts do on the machine of this run. On which others they do something else there, is noted"""
        st, was = self.at, jh_filters.MACHINE[0]
        jh_filters.MACHINE[0] = "box" if self.outside == 3 else st.world.tools
        jh_filters.DIFFERS.clear()
        try:
            return jh_filters.compared(does)
        finally:
            st.worlds |= jh_filters.DIFFERS
            jh_filters.MACHINE[0] = was

    def stops(self, code: Optional[int] = 2) -> None:
        """A shell that ends there: at $((1+)), ${a:1}, a=(b), where it does not take that"""
        if code == 2 and self.at.kind == "bash" and self.at.edges[-2:] == "|.":     # (| eval 'shift a': bash shows its own number for that part)
            code = 1
        self.ended(False, code)
        if self.at.strict or self.at.loose <= 0:
            raise Leave("exit", REFUSED)
        raise Fails

    def ends_by_e(self, code: int = 1) -> None:
        """What bash says of a=1, where a is readonly, or of ${a b}, is its end where set -e holds: also where that no is asked for, a=1 || b. But not in
        the text of an eval, of a file, behind the word command, when their no is asked for: there set -e does not hold"""
        if self.at.kind == "bash" and self.at.opts.get("e") and not self.at.outer:
            self.stops(code)

    def by_the_book(self) -> bool:
        """Is it a bash that was called sh, or one with set -o posix? It ends where dash does"""
        st = self.at
        return st.kind == "bash" and (st.posix or st.opts.get("posix") is True or "POSIXLY_CORRECT" in st.now)

    def ends_by_the_book(self) -> bool:
        """A special command of the shell went wrong. A bash in its standard mode ends there; but not where its no is asked for, nor behind command and
        builtin. (One before 5.3 does not know in the text of an eval, or of a file, that the no of all of it is asked for)"""
        st = self.at
        return self.by_the_book() and self.outside != 1 and st.tested <= st.outer and (not st.tested or not self.from_on(53))

    def from_on(self, version: int) -> bool:
        """Is it that bash, or one that came later? (Ask it last: that another one does it in another way is noted)"""
        st = self.at
        st.worlds.add({53: "52", 52: "51"}[version])
        return st.world.bash >= version

    def out_of(self) -> Tuple[int, bool]:
        """How many loops a break can leave where it stands. Those around a ( ... ), and around a { ... } or a loop that is a part of a pipe or runs behind a
        &, bash has forgotten; those around a function bash and dash; and those in which a shell ended, by the time of its trap "text" EXIT, dash and
        busybox. And: does it stand in a trap "text" that is only read here, so that it can leave a loop in which the signal comes?"""
        edges, n = self.at.edges, 0
        for m in range(len(edges) - 1, -1, -1):
            edge = edges[m]
            if edge == "o":
                n += 1
            elif edge == "w":                                       # (the words that a loop goes through: to bash they stand in it)
                n += not self.reads_as("dash", "ash")
            elif edge == "t":
                return n, True
            elif edge in "$|.":
                continue
            elif not set("owt") & set(edges[:m]):
                break
            elif not self.reads_as("ash") if edge == "f" else self.reads_as("dash", "ash") == (edge == "x"):
                break
        return n, False

    def old_dash(self) -> bool:
        """Is it a dash before 0.5.12? (Ask it last)"""
        if not self.reads_as("dash"):
            return False
        self.at.worlds.add("51")                                    # (they come together)
        return self.at.world.dash < 12

    def leaves_out(self, ends: bool = True) -> None:
        """A value that no shell takes: $((1+)), ${a b}, a=1 where a is readonly. dash and ash end there, and a bash that was called sh; else bash leaves
        out what stands behind it on the line, and a ( ... ) of it ends. `ends`: not ${a:1/0}, ${!nothing}, ${1:=b}: these leave out the line there, too"""
        if self.reads_as("dash", "ash"):
            self.stops()
        if ends and self.by_the_book():
            self.ended(False, None)
            raise Leave("exit", GONE)
        raise Fails

    def is_gone(self) -> None:
        """${a?no}, and $a behind a set -u, where there is no a: every shell ends there"""
        self.says(HIDDEN)
        if self.reads_as("dash", "ash"):
            self.stops()
        self.ended(False, 1 if self.at.alone > self.at.main else None)
        raise Leave("exit", GONE)

    def refuses(self, name: str, sure: bool = False, by_word: bool = False, declared: str = "") -> bool:
        """Is that a readonly name (`sure`: it is)? The shell leaves it as it is, and dash and ash end there. `by_word`: it stands behind  command export;
        `declared`: behind this word, export or another one"""
        st = self.at
        if name not in st.fixed and not sure:
            return False
        if self.reads_as("dash", "ash"):
            self.stops()
        if self.by_the_book() and not by_word:
            if st.shields and not declared:
                self.ended(False, 1)
                raise Shielded("exit")
            self.stops(1 if st.shields else None)
        if declared not in ("declare", "typeset", "local"):
            self.ends_by_e()
        return True

    def parsed(self, a: int, b: int) -> List[Item]:
        """The commands that stand there, as the shell reads them that runs just now; and in the sweep as any of them does"""
        tree = self.trees.get((a, b))
        is_new = tree is None
        if tree is None:
            parser = Parser(self, a, b)
            tree = self.trees[a, b] = parser.script()
            if parser.apart:
                self.apart_in[a, b] = parser.apart
            if parser.taken is not None:
                self.taken[a, b, ""] = parser.taken
        st, apart = self.st, self.apart_in.get((a, b))
        if st is None or apart is None:
            return tree
        if st.by_name:
            st.differs.update(apart if st.kind not in apart else _SHELLS)
        if st.kind not in apart:
            self.for_others.discard((a, b))
            return tree
        if is_new:                                                  # (so far no run was given the one that the others have)
            self.for_others.add((a, b))
        own = self.own_tree(a, b, st.kind, World())
        doubts = self.doubts_in.get((a, b, st.kind))
        if doubts:
            st.worlds |= doubts - ({"plain", "book"} if st.opts.get("extglob") else {"book"})
            own = self.own_tree(a, b, self.kind_of_tree(a, b), st.world._replace(groups=st.world.groups or bool(st.opts.get("extglob")), book=self.by_the_book()))
        return own

    def own_tree(self, a: int, b: int, kind: str, world: "World") -> List[Item]:
        """The commands that stand there, as this shell reads them"""
        own = self.trees_of.get((a, b, kind))
        if own is not None:
            return own
        parser = Parser(self, a, b, kind.partition(" ")[0], world)
        self.own_kinds.add(kind)
        own = self.trees_of[a, b, kind] = parser.script()
        if parser.taken is not None:
            self.taken[a, b, kind] = parser.taken
        if parser.doubts and " " not in kind:
            self.doubts_in[a, b, kind] = parser.doubts
        return own

    def kind_of_tree(self, a: int, b: int) -> str:
        """Under which name the tree is kept that the shell of this run has of what stands there. "": it is that of all of them"""
        st = self.st
        if st is None or st.kind not in self.apart_in.get((a, b), ()):
            return ""
        here = st.world
        ways = {"plain": not (here.groups or st.opts.get("extglob")), "38": here.ash > 37, "36": here.ash < 37, "52": here.bash < 53, "51": here.bash < 52,
                "book": self.by_the_book()}
        return " ".join([st.kind] + [one for one in sorted(self.doubts_in.get((a, b, st.kind), ())) if ways[one]])

    def next_pipe(self) -> int:
        """The number of the next <( ... ): from 63 down, and to busybox from 64 up"""
        n = self.at.pipes
        return 64 + n if self.reads_as("ash") else 63 - n if n < 60 else 1000 + n

    def taken_there(self, a: int, b: int, top: bool = False) -> Optional[int]:
        """So many of these commands stand on lines in front of one that the shell does not take that reads here. `top`: but another one does (what none
        takes is passed over in a script, and the report says so)"""
        return None if top and (a, b, "") in self.taken else self.taken.get((a, b, self.kind_of_tree(a, b)))

    def say(self, text: str) -> None:
        out = self.at.out
        if out is not None:
            out.append(text if len(text) <= LONGEST else self.beyond(text))
            self.count[0] += len(text) >> 4

    def ended(self, went: Optional[bool], code: Optional[int] = 1) -> None:
        """What $? is; None when nobody can say. `code`: the number where it did not go well (None: which one, nobody can say)"""
        st = self.at
        st.went, st.code, st.sub = went, 0 if went else code if went is False else None, None
        if st.err is not None and went is not True and st.err[-1:] not in ([HOLE], [HIDDEN]):
            st.err.append(HOLE if went is None else HIDDEN)         # (a 2>&1: what the shell or the program says of it is not followed)

    def seen_status(self) -> Tuple[Optional[bool], Optional[int]]:
        """What $? is to the command that is worked out, or that it calls: to dash and ash a $( ) in its words changes nothing of that"""
        st = self.at
        now = st.went, st.code
        return st.sub if st.sub is not None and st.sub != now and self.reads_as("dash", "ash") else now

    def says(self, text: str) -> None:
        """The shell says something of its own (where it refuses a word): not followed what, but it is there"""
        to = self.at.err
        if to is not None and to[-1:] != [text]:
            to.append(text)

    def path(self, name: str) -> str:
        """The name of a file, from where the script began"""
        if name[:2] == STARTED and jh_tree.is_from_start(name):
            return posixpath.normpath(name[2:].lstrip("/") or ".")
        cwd, name = self.at.cwd, jh_tree.from_home(name)
        if cwd and name[:1] not in ("/", "%", HOLE, HIDDEN, ""):
            name = cwd + "/" + name
        return posixpath.normpath(name) if "/" in name else name

    def leads_to(self, name: str) -> str:
        """The same, where a link leads to: ln -s a b, and b is a"""
        return self.at.files.real(self.path(name))

    def on_kept(self) -> bool:
        """Something would go another way on a machine where rm takes nothing away, and where each file of the script can be started by its bare name. Is
        this run on such a one? (And one that looks for where nobody was takes nothing away in a branch into which no more than a guess led)"""
        self.at.worlds.add("kept")
        return self.at.world.keeps

    def is_missing(self, name: str) -> bool:
        """Is it certain that there is no such file or folder: the script took it away, or its folder is one in which it put no such thing?"""
        files = self.at.files
        if not (files.gone or files.folders or files.alone) or not name or any(mark in name for mark in (HOLE, HIDDEN, BROUGHT)) or self.at.strays:
            return False
        if files.can_be(name.rpartition("/")[2]):                   # (something wrote files, and nobody knows which)
            return False
        self.count[0] += (len(files) + len(files.folders)) >> 3
        return (files.kind(self.leads_to(name)) in ("-", "l") or ".." in name and not files.passes(self.at.cwd, name)) and not self.on_kept()

    def is_there(self, sign: str, name: str) -> Optional[bool]:
        """[ -f a ] and the like, of what the script made or took away. None: nobody can say. (That a step went well is certain only on a machine that has
        nothing else: a folder in which nobody may write, and there is no such file)"""
        st, files = self.at, self.at.files
        if self.kept_name(self.text_of_word(name)) in files:
            return True if files.alone and sign in ("-e", "-f", "-r") else None
        if not name or st.strays or any(mark in name for mark in (HOLE, HIDDEN, BROUGHT)) or not (files.any() or files.gone or files.alone):
            return None
        self.count[0] += (len(files) + len(files.folders)) >> 3
        path = self.path(name)
        kind = files.kind(files.real(path, False))
        if sign in ("-L", "-h") and kind == "l" and name[-1:] != "/":
            return True if files.alone else None
        path = files.real(path)
        kind = files.kind(path)
        if kind in ("-", "l") or name[-1:] == "/" and kind == "f" and files.alone or ".." in name and not files.passes(st.cwd, name):
            return None if self.on_kept() else False
        if not (kind == "f" and files.alone or kind == "d" and (files.alone or path in ("", ".", "/"))):
            return None
        if isinstance(files.get(path), jh_tree.Pipe):
            return True if sign in ("-e", "-p") else False if sign in ("-f", "-d") else None
        if sign in ("-e", "-f", "-d", "-b", "-c", "-p", "-S", "-L", "-h"):
            return sign == "-e" or sign == "-f" and kind == "f" or sign == "-d" and kind == "d"
        if sign in ("-s", "-x") and kind == "f":
            said = "".join(files[path])
            self.count[0] += len(said) >> 6
            if sign == "-x":
                return files.runs.get(path, False)
            return True if unmarked(said) else None if said or path in files.began else False
        return True if kind == "f" and path not in files.runs or kind == "d" and sign == "-x" else None

    def goes_to(self, name: str, words: List[str]) -> Optional[bool]:
        """cd a, pushd a, popd: where the names of files begin from then on. False: there is no such folder"""
        st = self.at
        to = next((one for one in words if one[:1] != "-" or one == "-"), st.now.get("HOME", HOMELY) if name == "cd" else "-")
        to = self.as_known(self.text_of_word(to), to) or to if HOLE in to else to
        if name != "popd" and to not in ("-", "") and (self.is_missing(to) or st.files.kind(self.leads_to(to)) == "f" and not st.strays):
            return False                                            # (it stays where it is)
        new = st.cwd_before if to == "-" else self.path(to) if to else st.cwd
        if name != "cd":
            some = self.by_stack(name, words, new)
            if some is None:
                return False
            new, st.dirs = some[0], some[:0:-1]
            if new == st.cwd:
                return None
        if name != "popd" and to != "-" and st.files.like(st.files.real(new)) != "d":
            st.strays = True
        st.cwd_before, st.cwd = st.cwd, "" if new == "." else new
        return None

    def by_stack(self, name: str, words: List[str], new: str) -> Optional[List[str]]:
        """pushd a, pushd +1, popd -n: the folders that bash keeps then, and the first is the one where it stands. `new`: a. None: it takes none of that"""
        some, stays, rest = [self.at.cwd, *reversed(self.at.dirs)], False, list(words)
        while rest and rest[0] in ("-n", "--"):
            stays = stays or rest[0] == "-n"
            if rest.pop(0) == "--":
                break
        m = re.match(r"([+-])([0-9]{1,6})\Z", unmarked(rest[0])) if rest else None
        at = 0 if m is None else int(m.group(2)) if m.group(1) == "+" else len(some) - 1 - int(m.group(2))
        if len(rest) > 1 or not 0 <= at < len(some) or len(some) < 2 and (name == "popd" or not rest):
            return None
        if name == "popd":
            if rest and m is None and HOLE not in rest[0] and HIDDEN not in rest[0]:
                return None
            del some[1 if stays and m is None else at]
        elif m is not None:                                         # (pushd +1: that one comes to the front, and what stood before it, behind the others)
            some = some[at:] + some[:at]
        elif rest:
            some.insert(1 if stays else 0, new)
        elif not stays:
            some[:2] = some[1], some[0]
        return some

    def where_it_is(self) -> Optional[str]:
        """The folder where the shell is ($PWD), as the name of a file begins with it. None: nobody knows, or $PWD is something that the script gave it"""
        st, cwd = self.at, self.at.cwd
        if "PWD" in st.now or "PWD" in st.none or "PWD" in self.base or any(mark in cwd for mark in (HOLE, HIDDEN, BROUGHT)):
            return None
        if cwd[:2] == "/~":
            return (HOMELY if cwd[2:3] in ("", "/") else OF_OTHERS) + cwd[2:]
        return cwd if cwd[:1] == "/" else STARTED + "/" + cwd if cwd else STARTED

    def as_known(self, said_as: Optional[str], come_to: str) -> Optional[str]:
        """What a word that begins with a folder which the machine knows is as the name of a file: $HOME/a, where no line of the script sets HOME, is ~/a,
        and $PWD/a the a of the folder where the shell is. `said_as`: the text that names the file; `come_to`: what the word came to. None: it is another one"""
        name = self.in_home(said_as)
        return name if name is not None and come_to[:1] == HOLE and name.endswith(come_to[1:]) and come_to[1:2] in ("", "/") else None

    def stands_as(self, name: str) -> Optional[str]:
        """What stands for $name in the text that names a file: what the name holds, where that is known; the text that it was given (f=$1); or a
        sign of this name as it is bound now, which is another one as soon as anything gives the name something. None: a name that is not the same
        from one reading to the next ($RANDOM), an array, a name for another name"""
        st = self.at
        if name in ("$", "0"):
            return "\1%s@%d\1" % (name, st.shell_mark)
        if jh_sed.plain_digits(name):
            said = st.arg_alikes.get(int(name))
            if said is not None:
                return said
            args = st.args
            if args is not None and int(name) <= len(args) and _PLAIN_VALUE_RE.match(args[int(name) - 1]) is not None:
                return args[int(name) - 1]
            return "\1%d@%d\1" % (int(name) + st.args_far, st.args_mark)
        if name == "PWD":
            return self.where_it_is()
        if name in _NEVER_THE_SAME or name in st.refs or name in st.rows:
            return None
        now = dict.get(st.now, name)
        if now is None:
            return "" if name in st.none else "\1%s\1" % name
        if type(now) is _BoundValue:                                # pylint: disable=unidiomatic-typecheck
            return now.given_as if now.given_as is not None else "\1%s#%d\1" % (name, now.stamped)
        if _PLAIN_VALUE_RE.match(now) is not None:
            return now
        held = _BoundValue(now)                                     # (the same value, and from here on told from every other that the name is given)
        held.stamped = st.new_mark()
        dict.__setitem__(st.now, name, held)
        return "\1%s#%d\1" % (name, held.stamped)

    def as_file_name(self, src: str) -> Optional[str]:
        """The text of a word as it names a file: the same for two words of which a shell makes the same name, whatever that name is - "$f", ${f}
        and, behind f=$1, "$1". In the place of each name stands what stands_as() says. None: a word of which nobody can say that - one that is
        something else each time it is read ($(mktemp), $RANDOM), or that a shell makes something else of (a*, {a,b}, ~, a stroke, ${a:-b})"""
        if len(src) > 400:
            return None
        st, out = self.at, []                                       # type: State, List[str]
        at, inside = 0, False
        if src[:1] == "~" and src[1:2] in ("", "/"):                # (~/$1 is $HOME/$1)
            home = self.stands_as("HOME")
            if home is None:
                return None
            out, at = [home], 1
        while at < len(src):
            m = _IN_A_NAME_RE.match(src, at)
            if m is None:
                return None
            at = m.end()
            if m.group(1) is not None:                              # 'a b'
                if inside:
                    return None
                out.append(m.group(1))
            elif m.group(5) is not None:
                out.append(m.group(5))
            elif m.group(6) is not None:                            # $(pwd). (-P: without a link in it)
                here = None if self.function("pwd") is not None or "pwd" in st.off or "P" in m.group(6) and st.files.links else self.where_it_is()
                if here is None:
                    return None
                out.append(here)
            elif m.group(0) == '"':
                inside = not inside
            else:
                said = self.stands_as(m.group(2) or m.group(3) or "$")
                if said is None:
                    return None
                out.append(said)
        return None if inside else "".join(out)

    def in_home(self, said_as: Optional[str]) -> Optional[str]:
        """The name of a file that such a text says: $HOME/a, where no line of the script sets HOME, and that is ~/a; $PWD/a. None: it says another one"""
        if said_as and said_as[:1] in (OF_OTHERS, HOMELY, "/") and "\1" not in said_as:
            return said_as
        if not said_as or not said_as.startswith("\1HOME\1") or "\1" in said_as[6:] or said_as[6:7] not in ("", "/"):
            return None
        return HOMELY + said_as[6:]

    def begins_with(self, m: Optional["re.Match[str]"]) -> Optional[str]:
        """The folder with which a word begins that names a file, where the machine knows it: that of $HOME/a and $PWD/a, and of "$d"/a behind d=$PWD"""
        if m is None:
            return None
        said = self.stands_as(m.group(1) or m.group(2)) if m.group(1) or m.group(2) else self.as_file_name(m.group().strip('"/'))
        return self.in_home(said)

    def with_home(self, a: int, b: int, some: List[str]) -> List[str]:
        """What a word comes to: $HOME/a and $HOME/*, where no line of the script sets HOME, is ~/a and ~/*; $PWD/a the a of the folder where the shell is"""
        home = self.begins_with(_HOME_BEGINS_RE.match(self.text, a, b)) if any(one[:2] == HOLE + "/" for one in some) else None
        return some if home is None else [home + one[1:] if one[:2] == HOLE + "/" else one for one in some]

    def words_as_names(self, srcs: List[Tuple[str, List[str]]]) -> Dict[str, List[str]]:
        """The words of a command that name a file by a text: by what each of them came to, the texts in their order"""
        out: Dict[str, List[str]] = {}
        for said_as, some in srcs:
            for word in some:
                out.setdefault(word, []).append(said_as)
                plain = unmarked(word)
                if plain != word:
                    out.setdefault(plain, []).append(said_as)
                if _SETS_AN_OPTION_RE.match(said_as) is not None and "=" in word:                   # (dd of="$1")
                    out.setdefault(word.partition("=")[2], []).append(said_as.partition("=")[2])
        return out

    def text_of_word(self, name: str, last: bool = False) -> str:
        """The text that names a file by the word of the command that is run which came to this name; "": none. `last`: the last such word (cp a b:
        where it goes)"""
        some = self.at.word_texts.get(name)
        return "" if not some else some[-1] if last else some[0]

    def file_names_of(self, args: Sequence[str]) -> List[str]:
        """The same for each of these words of the command, in their order. "": none - or as many words came to the same and these are not all of
        them, so that nobody can say which is which"""
        texts = self.at.word_texts
        most: Dict[str, int] = {}
        for arg in args:
            most[arg] = most.get(arg, 0) + 1
        out, so_far = [], {}                                        # type: List[str], Dict[str, int]
        for arg in args:
            some, n = texts.get(arg), so_far.get(arg, 0)
            so_far[arg] = n + 1
            out.append(some[n] if some and len(some) == most[arg] else "")
        return out

    def alike_in(self, args: Optional[List[str]]) -> Dict[int, str]:
        """A function, or a shell of its own, that is given words of the command: "$1" there names the file that the word names"""
        if not args or not self.at.word_texts:
            return {}
        return {i: said_as for i, said_as in enumerate(self.file_names_of(args), 1) if said_as}

    def kept_name(self, said_as: Optional[str]) -> Optional["_KeptName"]:
        """The name among the files of the run under which a file is kept by the text that names it. None: the text names a file that anybody can
        follow (nothing in it but what is known), or it is none"""
        if not said_as or "\1" not in said_as or self.in_home(said_as) is not None:
            return None
        if said_as[:2] == STARTED and jh_tree.is_from_start(said_as):                               # ($PWD/a$1 is a$1)
            said_as = said_as[2:].lstrip("/")
        elif self.at.cwd and said_as[:1] not in ("/", "\1", OF_OTHERS, HOMELY):
            said_as = self.at.cwd + "/" + said_as
        while said_as[:2] == "./":
            said_as = said_as[2:].lstrip("/")
        return _KeptName("%" + said_as)

    def kept_as(self, said_as: Optional[str], adds: bool, to: Optional[List[str]]) -> Optional[List[str]]:
        """A file is written under a name that nobody can follow - a part of it comes from outside, or only the running shell knows it: its pieces
        are kept by the text that names it as well. `to`: where they go as before"""
        name, files = self.kept_name(said_as), self.at.files
        if name is None:
            return to
        some = files.get(name)
        if not isinstance(some, KeptFile):
            if files.by_text >= _KEPT_FILES:                        # (more of them than are followed: whoever reads one that is not among them names the file)
                files.more_kept = True
                return to
            some = files[name] = KeptFile()
            files.by_text += 1
        elif not adds:
            del some[:]
        some.goes_as_before = to
        return self.written_twice(some)

    def kept_by_text(self, said_as: Optional[str], come_to: str = "") -> Optional[str]:
        """What stands in a file whose name nobody can follow, where the script wrote one that the same text names: > "$1", and then cat "$1".
        None: it wrote no such file - what is read there comes from outside. `come_to`: what the text came to. Where something else was written by that
        (cd "$1"; echo a >>b, and then cat "$1/b"), it can be the same file or another one: a run takes this, and another one that"""
        name, files = self.kept_name(said_as), self.at.files
        if name is None:
            return None
        some = files.get(name)
        if some is None:
            self.count[1] |= files.more_kept
            return None
        other = files.get(self.leads_to(self.meant(come_to))) if come_to else None
        if other is not None and other is not some:
            self.count[0] += len(other) + sum(map(len, other)) >> 6
            if "".join(other) != "".join(some):
                self.at.asked += 1
                some = some if self.at.guess is False else other
        text = "".join(some)
        self.count[0] += 1 + (len(text) >> 6)
        if len(text) > LONGEST:                                     # (longer than is followed: the file is named)
            return self.beyond(text)
        return beyond(text) if BROUGHT in text else text

    def file(self, name: str, said_as: Optional[str] = None) -> Optional[str]:
        """What stands in a file that the script wrote; None: it wrote none of that name. (cd is not followed: one of that name in another folder is it too)"""
        if self.at.files.by_text:
            text = self.kept_by_text(self.text_of_word(name) if said_as is None else said_as, name)
            if text is not None:
                return text
        files, said, name = self.at.files, name, self.leads_to(name)
        some, end = files.get(name), name.rpartition("/")[2]
        if some is not None and name in files.began and not any(some):                              # (touch a: what stood in it before, nobody knows)
            return None
        if HOLE in end and files.by_text and self.is_of_another_shell(said, end):
            return None
        if files and (HIDDEN in end or some is None and files.can_be(end)):
            self.count[1] |= some is None and end in files.more and HIDDEN not in end              # (one of those that were too many to be followed: the
            return HIDDEN                                           # file is named. And so it is where a shell gets this)
        if some is None and self.is_missing(said):                  # (it is certain that there is none, wherever others of that name are)
            return None
        self.count[0] += len(files) >> 3
        last = jh_tree.last_name(name)
        same = [one for one in files if one[:1] != "%" and jh_tree.last_name(one) == last and (   # (those kept by their text stand there twice)
            some is None or jh_tree.may_be_it(one, name))] if last else []
        if not same:
            return None
        if len(same) > 1:                                           # (the last one that was written, or the one that is called just so)
            some = files[self.picked([same[-1], name if name in files else same[0]] if same[-1] != name else [name])]
        some = files[same[0]] if some is None else some
        if isinstance(some, jh_tree.Pipe):                          # (whoever reads it takes that out, or waits for what others write there)
            text = "".join(some)
            del some[:]
            return text or HIDDEN
        if len(some) > 1:
            some[:] = ["".join(some)]
        text = some[0] if some else ""
        self.count[0] += len(text) >> 6
        return text if len(text) <= LONGEST and BROUGHT not in text else self.beyond(text) if len(text) > LONGEST else beyond(text)

    def is_of_another_shell(self, said: str, end: str) -> bool:
        """a.$$, and the script wrote files that end so only where $$ was the number of another shell: each of them is another file"""
        mine, files = _SHELLS_NUMBER_RE.findall(self.text_of_word(said)), self.at.files
        if not mine:
            return False
        self.count[0] += len(files) >> 3
        theirs = [_SHELLS_NUMBER_RE.findall(key) for key in files if key[:1] == "%" and _SIGN_OF_A_NAME_RE.sub(HOLE, key[1:]).rpartition("/")[2] == end]
        return bool(theirs) and all(one and one != mine for one in theirs)

    def can_be_own(self, name: str) -> bool:
        """"$dir/a", and nobody knows which folder that is: did the script write an a anywhere? And a, where it wrote one as "$dir/a" """
        files = self.at.files
        path = self.leads_to(name) if files and name else ""
        end = jh_tree.last_name(path)
        if not end or HIDDEN in end or BROUGHT in end or self.is_missing(name):
            return False
        self.count[0] += len(files) >> 3
        return any(one[:1] != "%" and jh_tree.last_name(one) == end and (path not in files or jh_tree.may_be_it(one, path)) for one in files)

    def meant(self, name: str, reads: bool = False) -> str:
        """The name of a file that a command writes, changes or takes away (or `reads`: then one of that name in any folder can be it, as for `file`). Where nobody knows the folder that it says, or into which the script wrote one of
        that name before, a run takes it for that one, and another run for a file of its own"""
        st, files = self.at, self.at.files
        if not files or not name or HIDDEN in name or BROUGHT in name or name[:5] == "/dev/":
            return name
        path = self.leads_to(name)
        end = jh_tree.last_name(path)
        if path in files or not end:
            return name
        self.count[0] += len(files) >> 3
        some = [one for one in files if one[:1] != "%" and jh_tree.last_name(one) == end and (reads or jh_tree.may_be_it(one, path))]
        if not some:
            return name
        st.asked += 1
        return name if st.guess is False else some[-1] if some[-1][:1] in ("/", HOLE) else STARTED + "/" + some[-1]

    def not_kept(self, name: str) -> bool:
        """Did the script write a file of this name when there were too many of them to be followed: what it says, nobody knows"""
        files, end = self.at.files, name.rpartition("/")[2]
        return bool(end) and files.can_be(end) and self.leads_to(name) not in files

    def script_in(self, name: str) -> Optional[str]:
        """The same, for a shell that reads it: where nobody knows the file, it can be the one that was written under a name that nobody followed"""
        if self.at.files.by_text:
            text = self.kept_by_text(self.text_of_word(name), name)
            if text is not None:
                return text
        files, name = self.at.files, unquoted(name)
        end = name.rpartition("/")[2]
        if end in files.more or HIDDEN not in end and (not files.can_be(end) or self.leads_to(name) in files):
            return self.file(name)
        some = [files.unnamed]                                      # (and bash "$x", where nobody followed the name: any of them)
        some += [one for at, one in files.items() if at != HIDDEN and at[:1] != "%" and (HIDDEN in end or at.rpartition("/")[2] == end)]
        self.count[0] += sum(map(len, some)) >> 3
        text = "\n".join(map("".join, some))
        return text if len(text) <= LONGEST and BROUGHT not in text else beyond(text)

    def opens(self, name: str, adds: bool) -> List[str]:
        """A file, as the script begins to write there"""
        files, end = self.at.files, name.rpartition("/")[2]
        name = HIDDEN if HIDDEN in end else self.leads_to(name)
        if name == HIDDEN:                                          # (a name that the shell knows, and nobody here: every file that ends so can be the one)
            tail = jh_tree.known_end(end)
            if tail and len(files.tails) < _FEW_TAILS:
                files.tails.add(tail)
            else:
                files.more.add(HIDDEN)
            files[HIDDEN] = [HIDDEN]
            files.unnamed.append("\n")
            return files.unnamed
        some = files.pop(name, None)                                # (the last one that is written stands last)
        if some is not None:
            files[name] = some
        if some is None:
            partly = HOLE in name or HIDDEN in name                 # (its folder is nothing that anybody can follow: those are counted for themselves)
            if files.partly_known >= _KEPT_FILES if partly else len(files) - files.by_text - files.partly_known >= _FILES:
                files.more.add(name.rpartition("/")[2])             # (which of them says what, nobody follows: whoever reads one, or gives it to a
                folder = name.rpartition("/")[0]                    # shell, names the script. And what its folder holds, nobody knows any more)
                deep = folder.count("/")
                while folder and deep < _DEEPEST and files.folders.get(folder) is not False:
                    files.folders[folder], folder = False, folder.rpartition("/")[0]
                if len(files.more) > 20 * _FILES or deep >= _DEEPEST:
                    files.more.add(HIDDEN)
                    files.unnamed.append(HIDDEN)
                return files.setdefault(HIDDEN, [HIDDEN])
            some = files[name] = []
            files.partly_known += partly
        elif not adds and not isinstance(some, jh_tree.Pipe):
            del some[:]
        return self.written_twice(some)

    def written_twice(self, some: List[str]) -> List[str]:
        """{ echo a; echo b >>c; echo d; } >c: each of them goes on from where it is itself, over what the other one wrote. That is not followed"""
        if any(one is some or isinstance(one, KeptFile) and one.goes_as_before is some for one in self.at.overs) and not isinstance(some, jh_tree.Pipe):
            some.append(HIDDEN)
        return some

    def pieces_of(self) -> Dict[str, List[str]]:
        """The files as they are at this moment"""
        files = self.at.files
        self.count[0] += (len(files) + sum(map(len, files.values()))) >> 3
        return {name: jh_tree.Pipe(some) if isinstance(some, jh_tree.Pipe) else list(some) for name, some in files.items()}

    def known_as(self, one: Any) -> int:
        """The number by which the runs know a list of commands, or a shell. (By its place in memory another one would be taken for it when it is gone;
        and what is done first would be left to chance)"""
        held = self.numbers.get(id(one))
        if held is None:
            held = self.numbers[id(one)] = len(self.numbers) + 1, one                               # (it stays there as long as its number is known)
        return held[0]

    def size(self, items: List[Item]) -> int:
        """How many commands there are in a list, with those inside of them (but not those of a function: nobody is in there who is not called)"""
        key = self.known_as(items)
        n = self.sizes.get(key)
        if n is None:
            n = len(items)
            for _, _, parts, _ in items:
                self.count[0] += len(parts)
                n += sum(map(self.size, self.lists_in(parts)))
            self.sizes[key] = n
        return n

    def lists_in(self, parts: List[Node]) -> List[List[Item]]:
        """The lists of commands that stand in these commands"""
        out: List[List[Item]] = []
        for kind, what, _, _, _ in parts:
            out += [x for row in what[0] for x in row] + [what[1]] if kind == "if" else [what[0], what[1]] if kind == "while" else [what[2]] if kind == "for" else \
                [what[1]] if kind == "count" else [row[1] for row in what[1]] if kind == "case" else [what] if kind in ("group", "sub") else []
        return out

    def has_gaps(self, items: List[Item]) -> bool:
        """Is there something in it where no run came by?"""
        key = self.known_as(items)
        if self.been.get(key, 0) >= self.size(items):
            return False
        at = self.gaps.get(key, -1)
        if at < 0 or at in self.reached:                            # (another list can hold the same place, where a text was read twice: then it was counted there)
            at = self.gaps[key] = self.first_gap(items)
            if at < 0:
                self.been[key] = self.size(items)
        return at >= 0

    def first_gap(self, items: List[Item]) -> int:
        """Where the first command stands where no run came by; or -1"""
        self.count[0] += len(items) >> 2
        for _, _, parts, begin in items:
            if begin not in self.reached:
                return begin
            for one in self.lists_in(parts):
                if self.been.get(self.known_as(one), 0) < self.size(one):
                    at = self.first_gap(one)
                    if at >= 0:
                        return at
        return -1

    def fresh(self, items: List[Item]) -> bool:
        """Is there, or something that leads to such a place?"""
        if self.st is not None and self.st.held_fast is not None:   # (the run in which a value stays: where it has not been itself)
            self.count[0] += len(items) >> 4
            return any((id(self), one[3]) not in self.st.came_by for one in items)
        return self.has_gaps(items) or self.leads_on(self.known_as(items))

    def not_been(self, parts: List[Node], begin: int) -> bool:
        """Is this a command where no run came by, or is one in it, or does it lead to one?"""
        if self.st is not None and self.st.held_fast is not None:
            return (id(self), begin) not in self.st.came_by or any(self.fresh(one) for one in self.lists_in(parts))
        return begin not in self.reached or self.leads_on((self.known_as(self), begin)) or any(self.fresh(one) for one in self.lists_in(parts))

    def leads_on(self, place: Any) -> bool:
        """Did a run go from there into a function, or into a text of its own, in which there is something where nobody was? (Or on from that one.
        Not one that is run just now: this very run comes by there)"""
        some = self.leads.get(place)
        if not some:
            return False
        known = self.led.get(place)
        if known is not None and known[0] == self.places[0]:
            return known[1]
        now = set(self.st.into) if self.st is not None else set()
        seen, found = now | some, False
        todo, all_of_them = list(some - now), not some & now
        while todo and not found:
            one = todo.pop()
            home, lists = self.held_in[one]
            found = any(map(home.has_gaps, lists))
            on = self.leads.get(one, set())
            all_of_them = all_of_them and not on & now
            todo += on - seen
            seen |= on
        self.count[0] += len(seen) >> 2
        if found or all_of_them:
            self.led[place] = self.places[0], found
        return found

    def goes_into(self, key: int, home: "Follower", lists: Callable[[], List[List[Item]]]) -> None:
        """The command that is run now has a function run, or a text of its own. (Where a command stands says what it stands in: this is noted once.)"""
        st = self.at
        if key not in self.held_in:
            self.held_in[key] = home, lists()
        me = self.known_as(self)
        if st.inside and st.inside[-1][0] and key not in self.leads.get((me, st.inside[-1][1]), ()):
            for one, begin in reversed(st.inside):
                if not one:
                    break
                self.leads.setdefault(one, set()).add(key)
                self.leads.setdefault((me, begin), set()).add(key)
            if st.into:
                self.leads.setdefault(st.into[-1], set()).add(key)
            self.places[0] += 1
        st.inside.append((0, 0))
        st.into.append(key)

    def comes_out(self) -> None:
        self.at.inside.pop()
        self.at.into.pop()

    def after_a_turn(self, first: Any, n: int) -> Any:
        """A loop whose end nobody knows, behind its first turn and behind its second: what had been made by then. Did the second add to that, there is one
        more run, in which it goes round once"""
        st = self.at
        if not st.guess or st.world.once or n not in (1, 2) or n == 2 and first is None:
            return first
        now = dict(st.now), _copied(st.rows), {name: len(some) for name, some in st.files.items()}, 0 if st.out is None else len(st.out)
        self.count[0] += 1 + (len(st.now) >> 3) + (_size(st.rows) >> 3)
        if n == 2 and (any(first[0].get(name) != said and not jh_sed.plain_digits(said.lstrip("-")) and said.strip(HOLE) for name, said in now[0].items()) or
                       now[1] != first[1] or now[2] != first[2] or st.out is not None and any(one.strip(" \t\n" + HOLE) for one in st.out[first[3]:])):
            st.worlds.add("once")
        return now

    def enters(self, wanted: bool, body: List[Item]) -> Tuple[bool, bool]:
        """Is the body run, if it takes this to be so? And is that only a guess?"""
        st = self.at
        if st.went is not None:
            if st.went == wanted or st.guess is not None or not self.fresh(body):
                return st.went == wanted, False
            return True, True                                       # (a shell leaves it out: a run that looks for where nobody was reads it all the same)
        st.asked += 1
        return st.guess == wanted if st.guess is not None else self.fresh(body), True

    def caught(self, does: Callable[[], None]) -> str:
        """What is printed meanwhile. (What is said meanwhile goes on to where it went before)"""
        st = self.at
        kept, st.out = st.out, []
        out, said_, st.said = st.out, st.said, st.said or bool(kept)
        try:
            does()
        finally:
            said, st.out, st.said = jh_filters.renewed("".join(out)), kept, said_
        self.count[0] += len(said) >> 4
        return said if len(said) <= LONGEST else self.beyond(said)

    def apart(self, does: Callable[[], None], edge: str = "(", kind: str = "") -> None:
        """In a shell of its own: what is set there is gone afterwards. `edge`: "(" where bash forgets the loops that stand around it. `kind`: what the
        part of a pipe is, or a command behind which stands a &. At the end of a loop, an if and a case bash does not do what is trapped at EXIT"""
        st = self.at
        if st.calls >= _CALLS:
            self.count[1] |= 1                                      # (named as not read in full)
            self.say(HOLE)
            return
        kept = st.now, st.rows, st.args, st.fixed, st.refs, st.traits, st.last, st.opts, st.zero, st.err, st.out, st.none, st.defs, st.gone
        others = st.exported, st.lent, st.cleared, st.sends, st.aliases, st.at_line, st.hashed, st.off, st.bare, st.fed, st.overs
        st.exported, st.bare = dict(st.exported), set(st.bare)
        bound = st.args_mark, st.arg_alikes, st.args_far, st.shell_mark             # (the arguments are those of before again, and so is what "$1" names)
        jobs, own, st.own = st.jobs, st.own, [one.twin() for one in st.own]         # ((local a; ...): a is no name of the function itself)
        fds, given, at_last, st.fds, st.at_last = st.fds, st.given, st.at_last, dict(st.fds), []
        cwd, st.dirs = (st.cwd, st.cwd_before, st.dirs, st.strays), list(st.dirs)
        traps, haunted, st.traps, st.haunted = st.traps, st.haunted, {}, set(st.haunted)
        st.refs, st.traits, st.opts = dict(st.refs), dict(st.traits), dict(st.opts)
        st.now, st.rows, st.fixed = st.names(st.now), st.names(_copied(st.rows)), set(st.fixed)
        st.none, st.defs, st.gone = set(st.none), dict(st.defs), set(st.gone)
        self.count[0] += 1 + (len(st.now) >> 3) + (_size(st.rows) >> 3)
        st.calls += 1
        st.alone += 1
        around, st.edges, news = st.edges, st.edges + edge, st.new_args
        try:
            ended = None
            try:
                does()
            except Leave as e:
                ended = e
            except Fails:
                pass
            if kind in ("while", "for", "count", "if", "case") and "EXIT" in st.traps and not self.reads_as("dash", "ash"):
                del st.traps["EXIT"]
            self.at_end(ended)
        finally:
            st.alone -= 1
            st.calls -= 1
            st.edges, st.owes = around, None
            st.traps, st.haunted = traps, haunted
            st.fds, st.given, st.at_last = fds, given, at_last
            st.cwd, st.cwd_before, st.dirs, st.strays = cwd
            st.now, st.rows, st.args, st.fixed, st.refs, st.traits, st.last, st.opts, st.zero, st.err, st.out, st.none, st.defs, st.gone = kept
            st.new_args = news
            st.exported, st.lent, st.cleared, st.sends, st.aliases, st.at_line, st.hashed, st.off, st.bare, st.fed, st.overs = others
            st.args_mark, st.arg_alikes, st.args_far, st.shell_mark = bound
            st.jobs, st.own = jobs, own

    def begun_anew(self, inner: "Follower", by_name: bool, start: Dict[str, Any]) -> None:
        """A shell of its own begins, and of the one that starts it it sees the names that were exported, as texts. A function only where both are
        bash, and it was exported too; and no array, no alias, nothing that was readonly or had a kind. What was set and not exported it sees where the
        name was there before the script set it: so says the run in which such things come from outside, and the one without them says no. `start`: the
        options that it is started with"""
        st = self.at
        bash = not by_name or st.sh == "bash"
        both = bash and st.kind == "bash" and not start.get("p")
        lends = st.falls or st.guess is not True and st.world.lends
        now: Dict[str, str] = {}
        none, lent, out = set(st.none), set(), {}                   # type: Set[str], Set[str], Dict[str, bool]
        some = [(name, held, st.exported.get(name)) for name, held in dict.items(st.now)]
        if st.kind == "bash":                                       # (local a, and no more: what is outside of the function under that name is passed on)
            for name in st.none:
                was = next((one[name] for one in reversed(st.own) if name in one and one[name][0] is not None), None)
                if was is not None and dict.get(st.now, name) is None and dict.get(st.rows, name) is None and was[6] is not False:
                    some.append((name, was[0] or "", was[6]))
                    none.discard(name)
        for name, held, sent in some:
            if sent is None and (name == "PATH" or self.is_given(name)):
                sent = True
            if sent is None:
                lent.add(name)
            if sent or sent is None and lends:
                now[name] = held
                if sent:
                    out[name] = True
            elif sent is False or st.guess is not True:
                none.add(name)
        none.update(name for name in dict.keys(st.rows) if name not in now and name not in _BY_ITSELF)
        opts = {key: on for key, on in st.opts.items() if on is not False and key != "$-" and st.exported.get("SHELLOPTS" if key not in _SHOPTS else "BASHOPTS")} if both else {}
        for name, said in [(one, now[one]) for one in ("SHELLOPTS", "BASHOPTS") if one in now and out.get(one)] + st.sends:
            if not name:
                now, none, lent, out, st.cleared, opts, both = {}, set(), set(), {}, True, {}, False
                continue
            now.pop(name, None)
            lent.discard(name)
            out.pop(name, None)
            none.add(name)
            if name in ("SHELLOPTS", "BASHOPTS"):
                opts = {key: on for key, on in opts.items() if (key in _SHOPTS) != (name == "BASHOPTS")}
                if said is not None and bash and not start.get("p"):
                    opts.update((_LETTERS.get(one, one), True) for one in unmarked(said).split(":")
                                if one in (_SHOPTS if name == "BASHOPTS" else _LETTERS) or one in _LONG and name != "BASHOPTS")
            if said is not None:
                none.discard(name)
                now[name], out[name] = said, True
        for name in ("IFS", "PWD", "OPTIND", "_", "SHELLOPTS", "BASHOPTS"):                        # (each shell sets these itself)
            now.pop(name, None)
            none.discard(name)
        out.update({one: True for one, on in st.exported.items() if on and both and one[-2:] == "()"})
        st.now, st.rows, st.none, st.lent, st.exported = {**now, "IFS": " \t\n"}, {}, none, lent, out
        st.refs, st.traits, st.bare, st.fixed = {}, {}, set(), set(FIXED) if bash else set()
        st.defs = {one: held_ for one, held_ in st.defs.items() if one + "()" in out}
        st.gone = {one for one, held_ in self.functions.items() if one + "()" not in out and held_[0] is not inner}
        st.sends, st.aliases, st.at_line, st.hashed, st.off, st.last = [], {}, {}, {}, frozenset(), None
        st.haunted, st.went, st.code, st.sub = set(), True, 0, None
        st.opts = {**opts, **{key: on for key, on in start.items() if key != "$0"}}

    def seen_by_programs(self, name: str) -> Optional[str]:
        """What a program that is started here sees under this name; None: nothing"""
        st = self.at
        for one, said in reversed(st.sends):
            if one == name or not one:
                return said
        if dict.get(st.rows, name) is not None or st.exported.get(name) is False or name in st.refs:            # (declare -n a=b: it is b that is given on)
            return None
        held = dict.get(st.now, name)
        if held is not None and not st.exported.get(name) and name != "PATH" and not self.is_given(name):
            st.worlds.add("own")
            st.asked += 1
            return held if st.falls or st.guess is not True and st.world.lends else None
        if held is None:
            some = self.held(name)
            return some[0] if some else None
        return held

    def all_seen(self) -> str:
        """env: they stand there in an order of their own, among those that come from outside. That is not followed"""
        st = self.at
        return HIDDEN if any(said is not None for _, said in st.sends) or any(on and one[-2:] != "()" for one, on in st.exported.items()) else HOLE

    def told_by_table(self, name: str) -> None:
        """BASH_CMDS[a]=b is hash -p b a, and BASH_ALIASES[a]=b is alias a=b: what was put into these two arrays of bash is taken out of them again"""
        st = self.at
        for key, held in (st.rows.pop(name, None) or {}).items():
            if HOLE in key or HIDDEN in key:
                self.count[1] |= HIDDEN in key
            elif name == "BASH_CMDS":
                st.hashed = {**st.hashed, key: "".join(held[:1])}
            else:
                self.assign(key, None, "=", "".join(held[:1]), "alias")

    def reads_first(self) -> None:
        """BASH_ENV=a bash b: it reads the file a before b. What stands there it works out as in quotes"""
        st = self.at
        held = unmarked(st.now.get("BASH_ENV", ""))
        if not held or st.kind != "bash" or self.by_the_book() or st.opts.get("p") or st.opts.get("n"):
            return
        home = held[:2] == "~/"
        try:
            self.handed(". " + "~/" * home + '"' + re.sub(r'(?=["\\])', r"\\", held[2 * home:]) + '"' if "$" not in held and "`" not in held else
                        ". " + "~/" * home + '"' + held[2 * home:] + '"', (0, 0, 0), None)
        except Leave as e:
            if e.kind == "exit":
                raise
        except Fails:
            pass
        st.went, st.code = True, 0

    def uses_aliases(self) -> bool:
        """Does the shell that reads here put the text of an alias in its place? dash and busybox do. A bash does where it was called sh, where it was
        told to, and where somebody sits in front of it"""
        st = self.at
        if st.kind != "bash":
            return True
        if "expand_aliases" in st.opts:
            return st.opts["expand_aliases"] is not False
        if self.by_the_book() or st.world.sits:
            return True
        st.worlds.add("seat")
        return self.reads_as("dash", "ash")

    def is_given(self, name: str) -> bool:
        """Does the file give the name to every command there: env: in a workflow, ENV in a Dockerfile? (jh_shell)"""
        return False

    def trap(self, args: List[str], plain: List[str], where: Tuple[int, int, int]) -> None:
        """trap "text" EXIT INT: the text is read here, and once more as the shell ends, with all that is set by then"""
        st, now = self.at, set()                                    # type: State, Set[str]
        by_number = jh_sed.plain_digits(plain[0]) and (_signal(self, plain[0]) != "" or self.reads_as("ash"))
        if len(plain) == 1 and not by_number and (_signal(self, plain[0]) == "" or self.by_the_book()):
            self.says(HIDDEN)                                       # (trap a: that is no signal)
            if self.ends_by_the_book():
                self.stops()
            return self.ended(False, 1 if self.reads_as("dash", "ash") else 2)
        resets = len(plain) == 1 or by_number                       # trap EXIT, trap 0 2: no more
        signs = [_signal(self, one) for one in plain[0 if resets else 1:]]
        went = None if HOLE in signs or any(one[:2] == "RT" for one in signs) and self.reads_as("ash") else "" not in signs          # (one busybox knows RTMIN, one not)
        if "" in signs:
            self.says(HIDDEN)
            if self.reads_as("dash"):                               # (the first one that it does not know ends it, and the others are set)
                signs = signs[:signs.index("")]
        signs = [one for one in signs if one]
        if resets or plain[0] == "-":
            for one in signs:
                st.traps.pop(one, None)
            return self.ended(went)
        leaves, st.leaves = st.leaves, None
        prints = self.aside(args[0], where, now)
        leaves, st.leaves = st.leaves, leaves
        for one in signs:
            st.traps[one] = self, args[0], where, now, prints, leaves
            if one in ("DEBUG", "RETURN", "ERR"):
                st.haunted |= now
        return self.ended(went)

    def has_a_function(self, declares: str) -> None:
        """local a: where no function runs, bash says no and goes on, and dash and busybox end"""
        if declares == "local" and not self.at.takes_local and self.reads_as("dash", "ash"):
            self.says(HIDDEN)
            self.stops()

    def takes_letters(self, name: str, plain: Sequence[str], only_asks: bool = False) -> bool:
        """Does the shell that reads here know the options that stand behind its own command? One that does not know them says so, and does nothing: a 2.
        Where it is one of the special commands, dash and busybox end there, and so does a bash that was called sh. `only_asks`: no more than that"""
        if name not in _LETTERS_OF or not plain or len(plain[0]) < 2 or plain[0][0] not in "-+":
            return True
        signs = "-+" if name in ("declare", "typeset", "local") else "-"
        wrong = [kind for kind, letters in zip(_SHELLS, _LETTERS_OF[name]) if _wrong_letter(letters, plain, signs)]
        others = [kind for kind in ("dash", "ash") if (kind in wrong) != ("bash" in wrong)]
        if others:
            self.reads_as(*others)                                  # (that these do something else is noted)
        if self.at.kind not in wrong:
            return True
        if only_asks:
            return False
        self.says(HIDDEN)
        if name in _SPECIAL and self.reads_as("dash", "ash") or name in _SPECIAL_BY_SH and self.ends_by_the_book():
            self.stops()
        self.ended(False, 2)
        return False

    def fronts_fit(self, words: List[str]) -> bool:
        """command -p, builtin, exec -a b, in front of a command: does the shell know what stands behind these?"""
        for i, one in enumerate(words):
            if one in ("command", "builtin", "exec"):
                rest = [unmarked(more) for more in words[i + 1:]]
                if not self.takes_letters(one, rest):
                    return False
                if one == "exec" and rest and len(rest[0]) > 1 and rest[0][0] == "-" and self.reads_as("dash"):            # (dash looks for a program of that name)
                    self.says(HIDDEN)
                    self.ended(False, 127)
                    raise Leave("exit")
        return True

    def aside(self, text: str, where: Optional[Tuple[int, int, int]], now: Optional[Set[str]] = None) -> bool:
        """A text that a shell runs at some time, and nobody says when: what stands behind trap, alias a= and PROMPT_COMMAND=. It is read here, and
        what it sets is gone afterwards. `now`: the names that it sets are put in there. (Without that a text of plain words is not looked at.) Does it
        print something?"""
        st, prints = self.at, []                                    # type: State, List[str]
        if where is None or now is None and HIDDEN not in text and _ONLY_WORDS_RE.match(unmarked(text)):
            return False

        def read() -> None:
            held, rows, out, st.out = dict(st.now), _copied(st.rows), st.out, prints
            st.edges = "t" if now is not None else ""
            try:
                self.handed(text, where, None)                      # type: ignore[arg-type]
            finally:
                st.out = out
                if now is not None:
                    now.update(one for one in {**held, **st.now} if held.get(one) != st.now.get(one))
                    now.update(one for one in {**rows, **st.rows} if rows.get(one) != st.rows.get(one))
        self.looked_at(read)
        return any(prints)

    def trapped(self, sign: str) -> None:
        """trap "text" DEBUG, ERR, RETURN: here it can come, and what it prints stands here. And where it holds a break, the loop can end here: one run has it so"""
        st = self.at
        held = st.traps.get(sign)
        if held is None:
            return
        if held[4]:
            self.say(HIDDEN)
        if held[5] is not None and sign != "EXIT" and "o" in st.edges and st.guess is not None:
            loops = self.out_of()[0]
            if loops:
                st.asked += 1
                if st.guess:
                    raise Leave(held[5][0], min(held[5][1], loops))  # (a number that is refused is less than any)

    def looked_at(self, does: Callable[[], object]) -> None:
        """What no shell comes to here, or at a time that nobody can say: it is read, and what it sets, writes and prints is gone afterwards"""
        st = self.at

        def read() -> None:
            files = st.files.kept()
            self.count[0] += (len(st.files) + sum(map(len, st.files.values()))) >> 3
            st.loose += 1                                           # (nobody says that it is ever done)
            st.ahead += 1
            st.edges = ""
            try:
                does()
            finally:
                st.loose -= 1
                st.ahead -= 1
                st.files.back(files)
        went = st.went, st.code
        self.caught(lambda: self.apart(read, ""))
        st.went, st.code = went

    def at_end(self, by: Optional[Leave] = None) -> None:
        """What trap "text" EXIT makes a shell do as it ends. `by`: the exit that ended it. What the text prints goes where the output went before the shell
        came to { ... } >a. To busybox that is as it was before the first such redirection, those outside of ( ... ) and $( ... ) among them; bash has some of
        its own still in force when it is an exit that ended it, and some not: once so, and once so; and set -e undoes those of a >b, a function"""
        st = self.at
        edges, outs, names, given = (by.edges, by.outs, by.held, by.given) if by is not None else (None, None, {}, None)
        held = st.traps.pop("EXIT", None)
        if held is None:
            return self.fed_now(st.at_last)
        home, text, where, *_ = held
        went, (was, home.st) = (st.went, st.code), (home.st, st)
        ending, st.ending = st.ending, True
        around, st.edges, sinks = st.edges, (st.edges if edges is None else edges) + "x", (st.out, st.err)
        if st.undone and self.reads_as("ash"):
            st.out, st.err = st.undone.get(1, st.out), st.undone.get(2, st.err)
        elif outs is not None and (outs[0] is not st.out or outs[1] is not st.err) and not self.reads_as("dash", "ash"):
            st.asked += not by.surely                               # type: ignore[union-attr]
            if by.surely or st.guess is False:                      # type: ignore[union-attr]
                st.out, st.err = outs
        were, args = {one: st.was(one) for one in names}, (st.args, st.args_mark, st.arg_alikes, st.args_far)
        for one, there in names.items():
            st.again(one, there)
        if given is not None:
            st.args, st.args_mark, st.arg_alikes, st.args_far = given
        try:
            home.handed(text, where, None)
            st.went, st.code = went
        except (Leave, Fails) as e:                                 # (exit 5 there: that is what the shell ends with)
            if isinstance(e, (Fails, NotTaken)) or e.count == GONE if st.kind == "bash" else isinstance(e, Leave) and e.kind == "return":
                st.went, st.code = went
        finally:
            home.st, st.ending, st.edges, (st.out, st.err) = was, ending, around, sinks
            for one, there in were.items():
                st.again(one, there)
            st.args, st.args_mark, st.arg_alikes, st.args_far = args
        self.fed_now(st.at_last)

    def fed_now(self, some: List[Tuple["Follower", str, Span]]) -> None:
        """a > >( ... ): what reads there has it all now"""
        st = self.at
        while some:
            home, name, (a, b) = some.pop(0)
            text = self.file(name)
            was, home.st = home.st, st
            tree = home.parsed(a, b)
            self.goes_into(self.known_as(tree), home, lambda tree=tree: [tree])                                # type: ignore[misc]
            try:
                home.apart(lambda home=home, tree=tree, text=text: home.follow(tree, Input(text)), "")                 # type: ignore[misc]
            finally:
                self.comes_out()
                home.st = was

    def text_of(self, a: int, b: int) -> str:
        """What $(...) comes to"""
        st, tree = self.at, self.parsed(a, b)
        begun, ran, ends, sub = (st.went, st.code), st.ran, a < 2 or self.text[a - 2:a] not in ("<(", ">("), st.sub
        st.strict += 1
        taken = self.taken_there(a, b)
        reads_on = not a or self.text[a - 1] != "("                 # (`...`: a shell looks at it once it comes there, and goes on)
        if not reads_on:
            tree = self.written_anew(a, b, tree) if taken is None and "<<" in self.text[a:b] else tree
            self.substituted[a, b] = None
        self.goes_into(self.known_as(tree), self, lambda: [tree])
        taken = None if reads_on and st.kind != "bash" else taken   # (there dash and ash run what stands in front of the word that they do not take)

        def does() -> None:
            if st.opts.get("e") and (st.kind == "bash" and not self.by_the_book() and not st.opts.get("inherit_errexit") or self.reads_as("ash")):
                st.opts["e"] = False                                # (bash: a $( ) has no -e, unless it is told so; and busybox does as bash does)
            if not tree:                                            # $( )
                self.ended(True)
            asked = st.tested, st.outer
            if st.tested and self.reads_as("dash"):                 # (if a $(b; c): of the no of b nobody asks in there)
                st.tested = st.outer = 0
            try:
                self.follow(tree, st.given.again(), taken=taken)
            except Fails as e:
                if e.args:                                          # $(shift 1 2): a 1 there, where ( shift 1 2 ) is a 2
                    self.ended(False, 1)
                raise
            finally:
                st.tested, st.outer = asked
        try:
            return self.without_ends(self.caught(lambda: self.apart(does, "$")))
        finally:
            self.comes_out()
            st.strict -= 1
            st.ran = ran or ends
            st.sub = sub if sub is not None or not ends else begun
            if not ends:                                            # (<(false): nobody asks how that went)
                st.went, st.code = begun

    def torn_lines(self, a: int, b: int, tree: List[Item]) -> List[Item]:
        """The commands of a $( ), as bash up to 5.1 has them: from the lines behind a <<END in it, it drops each backslash in front of a line end with that, and
        behind a <<'END' the one that they begin with"""
        key = a, b, "bash torn"
        if key not in self.trees_of:
            rows = tree
            if self.text.find("\\\n", a, b) >= 0:
                parser = Parser(self, a, b, "bash", World()._replace(bash=51))
                parser.torn = False
                rows = parser.script()
                rows = rows if parser.torn else tree
            self.trees_of[key] = rows
        return self.trees_of[key]

    def how_deep(self, a: int, b: int, within: Span) -> int:
        """In how many of the $( ) in that part whose commands were followed a text stands. (They are only ever more: those that were counted are not asked again)"""
        deep, asked = self.depths.get((a, b, within), (0, 0))
        if asked < len(self.substituted):
            deep += sum(x < a and b <= y and within[0] <= x and y <= within[1] for x, y in itertools.islice(self.substituted, asked, None))
            self.depths[a, b, within] = deep, len(self.substituted)
        return deep

    def written_anew(self, a: int, b: int, tree: List[Item]) -> List[Item]:
        """The commands of a $( ), as a newer bash has them: each time that it reads a text with a $( ) in it, that is written anew (_Anew). So one in
        another has gone through that twice"""
        if self.st is None or self.text[a:a + 1] == "(":            # ($(( a ) | b): it takes that as it stands, as a sum could begin there)
            return tree
        first, last, inside = self.behind_it[0], self.behind_it[1], self.behind_it[0] <= a < self.behind_it[1]
        deep = (not inside) + self.how_deep(a, b, (first, last) if inside else (0, len(self.text)))
        ways = []
        for newest in (True, False):
            key = a, b, "bash anew %d %d" % (newest, deep)
            if key not in self.trees_of:
                rows, lost, at = tree, {}, 0                        # type: List[Item], Dict[int, int], int
                while at < deep:
                    one = _Anew(self, b, newest)
                    one.items(rows)
                    if not one.lost and not one.broken and not one.swallows:
                        break
                    lost.update(one.lost)
                    parser, at = Parser(self, a, b, "bash", World()._replace(bash=53 if newest else 52), lost), at + 1
                    rows = parser.script()
                    if one.swallows and not one.broken:             # (what is run then nobody follows: the file is named)
                        self.swallows.add(key)
                    if parser.taken is not None or one.broken:      # (no commands any more: nothing of it is run)
                        self.taken[key] = at
                        break
                self.trees_of[key] = rows if at else tree
            ways.append(key)
        older = self.torn_lines(a, b, tree)
        if older is tree and all(self.trees_of[key] is tree for key in ways) or self.reads_as("dash", "ash"):
            return tree
        if not self.from_on(52):
            if older is not tree:
                self.all_been(tree)
            return older
        key = ways[0] if self.from_on(53) else ways[1]
        self.all_been(tree)                                         # (and as they are written the older ones run them)
        self.count[1] |= key in self.swallows
        if key in self.taken:                                       # (nothing of what it stands in is run, and nothing that stands behind that on the line)
            self.count[1] |= self.taken[key] < deep                 # (the text around it cannot be read either, and there the script ends)
            self.says(HIDDEN)
            if not self.st.falls:
                self.leaves_out()
            return []
        return self.trees_of[key]

    def all_been(self, items: List[Item]) -> None:
        """No run has to come by at any of them any more"""
        for _, _, parts, begin in items:
            self.reached.add(begin)
            for one in self.lists_in(parts):
                self.all_been(one)

    def without_ends(self, said: str) -> str:
        """What $(...) is of a text: the ends of lines at its end are gone. Where a part that nobody knows stands behind them, that can be nothing, and
        so one run has it"""
        st, said = self.at, jh_filters.no_bytes(said).rstrip("\n")
        bare = said.rstrip("\n" + HOLE + HIDDEN)
        if "\n" not in said[len(bare):]:
            return said
        st.asked += 1
        return bare + (HIDDEN if HIDDEN in said[len(bare):] else HOLE) if st.guess else said

    def text_here(self, a: int, b: int, reply: bool) -> str:
        """What ${ echo a; } comes to: its commands run in this very shell, as those of a function do. `reply`: ${| ...; } is what they leave in REPLY,
        and what they print goes where all goes"""
        st = self.at
        if st.calls >= _CALLS:
            self.count[1] |= 1                                      # (named as not read in full)
            return HOLE
        tree = self.parsed(a, b)

        def does() -> None:
            try:
                self.follow(tree, st.given)
            except Leave as e:
                if e.kind == "exit":
                    raise
                st.owes = e if e.kind != "return" else None         # (break: once the command is through that this stands in)
        entered, st.entered = st.entered, st.loose
        st.own.append(_Names())
        st.set_before.append(None)
        self.goes_into(self.known_as(tree), self, lambda: [tree])
        st.calls += 1
        try:
            if reply:
                st.local("REPLY", True)
                does()
                return st.now.get("REPLY", "")
            return self.without_ends(self.caught(does))
        finally:
            st.ran = True
            st.calls -= 1
            self.comes_out()
            st.entered = entered
            opts = st.set_before.pop()
            if opts is not None:                                    # local -
                st.opts = opts
            for one, old in st.own.pop().items():
                st.again(one, old)

    def follow(self, items: List[Item], given: Input, lines: bool = False, top: bool = False, taken: Optional[int] = None) -> None:
        """The commands of a list, one after the other. `lines`: a shell reads them line by line here, and where it refuses something, $((1/0)), it
        leaves out what else stands on that line. `top`: they are the lines of a file, where what Drops says ends as well. A run that looks for where
        nobody was also reads what a shell leaves out: it stands there all the same. `taken`: behind so many of them stands a line that no shell takes"""
        st = self.at
        given.others = True
        me = self.known_as(items)
        st.inside.append((me, 0))
        left: Optional[Exception] = None                            # the rest is left out: it is only read where nobody was, and then this goes on
        refused = -1                                                # (lines) where the command ends that was refused
        try:
            for n, (sign, turned, parts, begin) in enumerate(items):
                guessed = False
                if n == taken and left is None:
                    left = self.not_taken_there()
                if left is None and st.opts.get("n") and (st.kind == "bash" or lines and n and "\n" in self.text[items[n - 1][2][-1][4]:begin]):
                    left = Leave("exit")                            # (set -n: what stands behind it is read, and not run)
                st.inside[-1] = me, begin
                if lines and (st.aliases is not st.at_line or n and st.opts.get("t")) and \
                        (not n or sign == ";" and "\n" in self.text[items[n - 1][2][-1][4]:begin].replace("\\\n", "")):
                    st.at_line = st.aliases                         # (a new line is read: what is an alias by now counts in it)
                    if n and top and left is None and st.opts.get("t") and st.kind == "bash":
                        left = Leave("exit")                        # (set -t: one more line, and that is the end)
                if refused >= 0 and sign == ";" and "\n" in self.text[refused:begin].replace("\\\n", ""):
                    refused = -1                                    # (the next line)
                if left is not None or refused >= 0:
                    if st.guess is not None or not self.not_been(parts, begin):
                        continue
                    guessed = True
                elif sign != ";":
                    if st.went is None:
                        st.asked += 1
                        guessed = True
                        if not (st.guess == (sign == "&&") if st.guess is not None else self.not_been(parts, begin)):
                            continue
                    elif st.went != (sign == "&&"):
                        if st.guess is not None or not self.not_been(parts, begin):
                            continue
                        guessed = True                              # (a shell leaves it out)
                if st.held_fast is not None:
                    st.came_by.add((id(self), begin))
                if begin not in self.reached:
                    self.reached.add(begin)
                    st.news = True
                    self.places[0] += 1
                    for one, _ in reversed(st.inside):
                        if not one:
                            break
                        self.been[one] = self.been.get(one, 0) + 1
                st.loose += guessed
                asked_for = turned or n + 1 < len(items) and items[n + 1][0] != ";"                 # (! a, a && b: its no is asked for)
                st.tested += asked_for
                refuses, unmet = False, 0
                try:
                    if begin in self.behind or begin in self.coprocs and st.kind == "bash":  # a &: what it sets, nobody else sees, and nobody waits for how it goes
                        reads = self.in_back(parts, given) if begin in self.behind else given
                        self.apart(lambda: self.piped(parts, reads, begin, True), "" if len(parts) > 1 and begin not in self.coprocs else                # pylint: disable=cell-var-from-loop
                                   "(" if begin in self.coprocs or parts[0][0] != "run" else "|",
                                   parts[0][0] if len(parts) == 1 and begin not in self.coprocs else "")
                        st.jobs = True
                        self.ended(True)
                        st.rows["PIPESTATUS"] = {"0": ["0"]}
                    else:
                        self.piped(parts, given, begin)
                        unmet, st.unmet = st.unmet if len(parts) == 1 and parts[0][0] != "run" else 0, 0
                        if (st.opts.get("e") or "ERR" in st.traps) and not st.tested and st.went is not True and \
                                (len(parts) > 1 or parts[0][0] in ("run", "sub", "test", "sum") or unmet and not self.reads_as("ash") and not self.old_dash() or
                                 parts[0][0] == "group" and parts[0][2] and self.lone(parts[0]) is not None and self.reads_as("dash", "ash")):
                            self.trapped("ERR")
                            if st.opts.get("e"):
                                self.ends_at_a_no(len(parts) == 1 and parts[0][0] == "run")
                except Fails as e:
                    refuses = True
                    self.ended(False, e.args[0] if e.args and (top or not lines) else 1)            # (behind -c it is a 1, whatever it is in a file)
                    st.left_out = st.alone, self.text
                    if left is not None:
                        pass
                    elif lines and (top or not isinstance(e, Drops) or isinstance(e, LeavesOut)) and st.alone <= st.main:
                        refused = parts[-1][4]
                    elif st.guess is None and any(self.not_been(p, b) for _, _, p, b in items[n + 1:]):
                        left = e
                    else:
                        if lines and not top and not isinstance(e, Drops):
                            e.args = ()
                        raise
                except Leave as e:
                    if left is not None:
                        pass
                    elif st.guess is None and any(self.not_been(p, b) for _, _, p, b in items[n + 1:]):
                        left = e
                    else:
                        if turned and st.went is not None and (e.kind in ("break", "continue") and (not self.reads_as("dash") or self.old_dash())
                                                               or e.returned and (self.reads_as("ash") or self.old_dash())):
                            st.went, st.code = not st.went, int(st.went)                            # (that is what the loop leaves; to one dash it is a yes)
                        raise
                finally:
                    st.loose -= guessed
                    st.tested -= asked_for
                if turned and st.went is not None and not refuses and not (unmet == 1 and st.kind == "bash"):                       # (! echo ${a!}: that is
                    #                                                 left out, and with it the !)
                    self.ended(not st.went)
        finally:
            st.inside.pop()
        if left is None and taken == len(items):
            left = self.not_taken_there()
        if left is not None:
            raise left

    def ends_at_a_no(self, plain: bool = True) -> None:
        """set -e: a command went wrong, and the shell ends there. Where nobody knows how it went: a script goes on, as whoever wrote it had in mind; of a
        shell whose text is taken up somewhere, $(set -e; a; b), one run has it so, and another one not. `plain`: a command that is none of several, and no ( ... )"""
        st = self.at
        if st.went is None:
            if not st.alone:
                return
            st.asked += 1
            if st.guess is not False:
                return
            self.ended(False, None)
        by = Leave("exit")
        by.by_e = True
        if plain and st.before_it is not None:
            by.outs, by.surely = st.before_it[:2], True
            if st.kind == "bash":
                by.given, by.deep = st.before_it[2:]
        raise by

    def takes_along(self, e: Leave, own: _Names, called: bool) -> None:
        """The shell ends in the middle of a function, or of a=b eval: what trap "text" EXIT makes it do sees the names as they are there. To bash the
        arguments as well are those of the function (`called`). But where set -e ended it, bash puts the names back first, from 5.2 on; and where it did not
        take a value, all of it (or not: one run has it so, and another one not)"""
        st = self.at
        if e.kind != "exit" or "EXIT" not in st.traps or e.put_back is own:
            return
        below = st.own[-2] if called and own.fronted else None
        keeps = True
        if st.kind == "bash":
            undone = e.by_e and e.surely and len(st.own) > e.deep
            if called and e.count in (REFUSED, GONE) and not st.opts.get("e") and not e.through:
                st.asked += 1
                undone = st.guess is not False
            if called and not undone and e.given is None:
                e.given = st.args, st.args_mark, st.arg_alikes, st.args_far
                e.held.setdefault("FUNCNAME", st.was("FUNCNAME"))
            keeps = not undone and not self.puts_back(e)
        if keeps:
            for one in (*own, *(below or ())):
                if one not in e.held:
                    e.held[one] = st.was(one)
        elif below is not None:
            e.put_back = below

    def puts_back(self, e: Leave) -> bool:
        """set -e ended the shell in a function: from 5.2 on bash puts the names back first, also in a $( ... ), and not in a ( ... )"""
        st = self.at
        return e.by_e and self.from_on(52) and (st.alone == st.main or st.edges.rfind("$") > st.edges.rfind("("))

    def comes_through(self, e: Leave) -> None:
        """... and on its way out it comes to an eval, or a file that is read in. There a bash before 5.2 puts all back that was done in there"""
        st = self.at
        if e.kind == "exit" and st.kind == "bash" and (e.within if e.by_e else not st.opts.get("e") if e.count in (REFUSED, GONE) else not self.from_on(52)):
            e.held, e.given = {}, None
        e.through = True
        e.within = e.within or e.given is None

    def not_taken_there(self) -> NotTaken:
        """What a shell says of a line that it does not take"""
        self.says(HIDDEN)
        self.ended(False, 2)
        if self.by_the_book() or "[[" in self.text and self.at.kind == "bash" and not self.from_on(53) and self.from_on(52):
            self.ended(None)                                        # (one version ends with a 0 there, at a [[ that is wrong)
        return NotTaken("exit", REFUSED)

    def like(self, said: str, a: int, b: int) -> Optional[bool]:
        """Is it like the pattern that stands there? With shopt -s nocasematch a letter is like its other kind too, and that is not followed"""
        fits = self.is_like(said, a, b)
        return None if fits is False and self.at.opts.get("nocasematch", False) is not False else fits

    def in_back(self, parts: List[Node], given: Input) -> Input:
        """What a command behind & reads: nothing. (A bash lets it read what was given to the block that it stands in, and what it says itself)"""
        if not given.text or self.reads_as("dash", "ash"):
            return Input("") if given.text else given
        if self.at.fed or self.at.opts.get("m") or len(parts) > 1 or any(sign[:1] == "<" for _, sign, _ in parts[0][2]):
            return given
        return Input("")

    def piped(self, parts: List[Node], given: Input, begin: int, back: bool = False) -> None:
        """a | b | c; and PIPESTATUS, how each of them went. `back`: behind them stands a &"""
        st = self.at
        if len(parts) == 1:
            self.node(parts[0], given, begin, int(back))
            if parts[0][0] in ("run", "test", "sum", "sub"):
                st.rows["PIPESTATUS"] = {"0": [_status(st)]}
            return
        went: List[Tuple[Optional[bool], Optional[int], str]] = []
        given, begun = given.again(), (st.went, st.code, st.sub)    # (each of them begins with the number that there was before)
        for n, part in enumerate(parts[:-1]):
            given = Input(self.caught(lambda: self.apart(lambda part=part, given=given, n=n: self.one_part(part, given, begin, 1 + (n > 0)),               # type: ignore[misc]
                                                         "|" if part[0] == "run" else "(", part[0])))                      # pylint: disable=cell-var-from-loop
            went.append((st.went, st.code, _status(st)))
            st.went, st.code, st.sub = begun
        if st.opts.get("lastpipe") and not st.opts.get("m") and begin not in self.behind:
            self.node(parts[-1], given, begin, 2)                   # shopt -s lastpipe: the last one runs in this very shell
        else:
            self.apart(lambda: self.one_part(parts[-1], given, begin, 2), "|" if parts[-1][0] == "run" else "(", parts[-1][0])
        went.append((st.went, st.code, _status(st)))
        st.rows["PIPESTATUS"] = {str(n): [one[2]] for n, one in enumerate(went)}
        fails = st.opts.get("pipefail", False)
        if fails is not False:                                      # set -o pipefail: as the last of them went that did not go well
            end = next((one for one in reversed(went) if one[0] is not True), went[-1])
            if fails is None and end[0] is not None and went[-1][0] is not None and st.guess is not None:                    # (nobody says: once so, and once so)
                st.asked += end[:2] != went[-1][:2]
                end = went[-1] if st.guess else end
            if end[0] is None or fails is None and end[:2] != went[-1][:2] and st.guess is None:
                st.went, st.code = None, None
            else:
                st.went, st.code = end[0], end[1]

    def one_part(self, node: Node, given: Input, begin: int, place: int) -> None:
        """One of a | b: a shell of its own, which ends where a value is refused"""
        try:
            self.node(node, given, begin, place)
        except Fails as e:
            self.ended(False, e.args[0] if e.args else 1)
            raise

    def lone(self, node: Node) -> Optional[Node]:
        """The ( a ) of { ( a ) >b; } 2>c, where nothing else stands in the { ... }: to dash and busybox that is ( a ) 2>c, and what it prints does not go
        to b"""
        while node[0] == "group" and len(node[1]) == 1:
            sign, turned, parts, begin = node[1][0]
            if sign != ";" or turned or len(parts) != 1 or parts[0][0] not in ("group", "sub") or begin in self.behind or begin in self.coprocs:
                return None
            node = parts[0]
        return node if node[0] == "sub" else None

    def node(self, node: Node, given: Input, begin: int, place: int = 0) -> None:
        """One command, with what stands behind it. `place`: 1 it stands before a &, or is the first of a | b; 2 one of the others there"""
        kind, what, puts, a, b = node
        st = self.at
        if puts and kind == "group":
            lone = self.lone(node)
            if lone is not None and self.reads_as("dash", "ash"):
                self.all_been(what)
                kind, what = "sub", lone[1]
        self.count[0] += 1
        if self.count[0] > self.count[2]:
            raise Enough
        was, st.given, behind, st.behind, pipes, fed = st.given, given, st.behind, [], st.pipes, st.fed
        if place > 1:
            st.fed = True
        elif kind == "sub" or puts and kind not in ("run", "def") and not place:                                                    # (and so it stays, also behind it)
            st.fed = any(sign[:1] == "<" for _, sign, _ in puts)
        self.trapped("DEBUG")
        try:
            if kind == "run":
                self.simple(node, given, begin)
            elif puts:
                self.placed(puts, given, lambda given: self.compound(kind, what, given, begin, b), False, kind == "sub")
            else:
                self.compound(kind, what, given, begin, b)
            if st.behind:
                went = st.went, st.code
                self.fed_now(st.behind)
                st.went, st.code = went
            if st.owes is not None:
                owes, st.owes = st.owes, None
                raise owes
        finally:
            st.given, st.behind, st.pipes = was, behind, pipes
            if place or kind == "sub":
                st.fed = fed

    def in_a_child(self, puts: List[Any], own: bool, argv: Optional[Sequence[str]]) -> bool:
        """Does bash open the files of that command, and work out what stands in there, in a shell of its own? For ( ... ), for a program, and from 5.3 on
        where there is no command and its input is changed. (`argv` None: { ... }, a loop)"""
        if not own:
            if argv is None:
                return False
            before = len(argv)
            while argv and unmarked(argv[0]) == "command" and not _looks_up(list(argv)):
                argv = argv[2 if argv[1:2] in (["-p"], ["--"]) else 1:]
            if argv and (unmarked(argv[0]) in _OWN or len(argv) == before and self.function(argv[0]) is not None):
                return False
            if not argv and not any(sign[:1] == "<" and fd in ("", "0") for fd, sign, _ in puts):
                return False
        return not self.reads_as("dash", "ash") and (own or bool(argv) or self.from_on(53))

    def opened(self, puts: List[Any], given: Input, kept: Dict[str, Any], special: bool, own: bool, argv: Optional[Sequence[str]]) -> Input:
        """The same as redirected(). Where bash does it in a shell of its own, what is set in there is gone afterwards, and at a value that it refuses only
        that command is left out"""
        st = self.at
        sets = any(_SETS_IN_IT_RE.search(what.text if sign == "<<" else self.text[slice(*what)]) for _, sign, what in puts if what is not None)
        if sets and self.in_a_child(puts, own, argv):
            to: List[Any] = []

            def does() -> None:
                try:
                    to[:] = [self.redirected(puts, given, kept, special), st.out, st.err, st.fds]
                except (Fails, Leave) as e:
                    to[:] = [e]
            self.apart(does, "(" if own else "")
            if len(to) == 4:
                st.out, st.err, st.fds = to[1:]
                return to[0]
            raise NotOpened(to[0].args[0] if to and isinstance(to[0], Fails) and to[0].args and argv != [] else 1)
        try:
            return self.redirected(puts, given, kept, special)
        except (Fails, Leave) as e:
            if not self.in_a_child(puts, own, argv):
                raise
            self.says(HIDDEN)
            raise NotOpened(e.args[0] if isinstance(e, Fails) and e.args and argv != [] else 1) from None

    def placed(self, puts: List[Any], given: Input, does: Callable[[Input], None], special: bool = False, own: bool = False,
               argv: Optional[Sequence[str]] = None) -> None:
        """Do it while these redirections hold. `special`: one of the commands of the shell at which dash and ash end when a file is not opened;
        `own`: ( ... ), a shell of its own; `argv`: the words of a simple command"""
        st = self.at
        kept, st.fds, undone, overs = (st.out, st.err, st.fds), dict(st.fds), (st.undone, st.before_it), st.overs
        try:
            try:
                st.given = self.opened(puts, given, kept[2], special, own, argv)
                for n, before, now in ((1, kept[0], st.out), (2, kept[1], st.err)) if not own else ():
                    if now is not before and n not in st.undone:
                        st.undone = {**st.undone, n: before}
                if argv is not None and puts:
                    st.before_it = kept[0], kept[1], (st.args, st.args_mark, st.arg_alikes, st.args_far), len(st.own)
            except NotOpened:
                if st.guess is None:                                # (a run that looks for where nobody was reads what is left out there: it prints nothing)
                    st.out, st.err = [], []
                    does(given)
                raise
            does(st.given)
        except NotOpened as e:
            if special and self.reads_as("dash", "ash"):
                try:
                    self.stops()
                finally:
                    if self.reads_as("ash"):                        # (a 1 to it, where dash ends with a 2)
                        st.code = 1
            if special and self.by_the_book():
                self.stops(1)
            self.ended(False, e.args[0] if e.args else 2 if self.reads_as("dash") or own and self.reads_as("ash") else 1)
            st.unmet = int(argv is None)
        except Leave as e:
            if e.kind == "exit" and e.outs is None:
                e.outs = st.out, st.err
            raise
        finally:
            st.out, st.err, st.fds = kept
            (st.undone, st.before_it), st.overs = undone, overs
            self.to_next_steps()

    def compound(self, kind: str, what: Any, given: Input, begin: int, end: int) -> None:
        st = self.at
        if kind == "if":
            some = entered = False
            left: List[Exception] = []
            for n, (cond, body) in enumerate(what[0]):
                if entered:                                         # (a shell is through with it: a run that looks for where nobody was reads the rest)
                    for one in (cond, body):
                        if self.fresh(one):
                            self.tried(True, one, given, left)
                    continue
                before = len(left)
                st.tested += 1
                try:
                    self.tried(False, cond, given, left)
                finally:
                    st.tested -= 1
                if len(left) > before:
                    self.ended(None)
                enters, guessed = self.enters(True, body)
                some = some or guessed
                if guessed and st.guess is not None:                # (as it takes this to be, so went the test)
                    st.went, st.code = enters, 0 if enters else None
                if enters:
                    entered = True
                    self.tried(guessed, body, given, left)
                    if st.guess is not None or not (any(self.fresh(c) or self.fresh(b) for c, b in what[0][n + 1:]) or self.fresh(what[1])):
                        break
                    some = True
            else:
                if not entered or self.fresh(what[1]):              # (a run that looks for where nobody was goes into each of them)
                    if not what[1]:                                 # (and an else begins with the number that the last test left)
                        self.ended(True)
                    elif st.guess is None and some:
                        st.went, st.code = None, None
                    self.tried(some, what[1], given, left)
            if left:
                raise left[0]
        elif kind in ("while", "for", "count"):
            try:
                self.turns(kind, what, given)
            except (Leave, Fails) as e:                             # (while exit; do: the lines in it stand there all the same)
                body = what[2] if kind == "for" else what[1]
                if st.guess is None and self.fresh(body):
                    self.tried(True, body, given, [e])
                raise
        elif kind == "case":
            self.chosen(what, given)
        elif kind == "group":
            self.follow(what, given)
        elif kind == "sub":
            self.apart(lambda: self.follow(what, given.again()))
        elif kind == "def":
            at = self.known_as(self), what[1][3]
            self.bodies[at] = self, what[1]
            if _NO_FUNCTION_RE.search(what[0]) is not None or self.by_the_book() and (what[0] in _SPECIAL_BY_SH or
                                                                                      not _NAME_RE.fullmatch(what[0]) and not self.from_on(53)):
                self.says(HIDDEN)                                   # ("f"() { a; }: no function comes of it)
                if self.by_the_book():
                    self.stops()
                return self.ended(st.kind != "bash")
            self.functions[what[0]] = st.defs[what[0]] = self.bodies[at]
            self.called_there[at] = what[0]
            st.gone.discard(what[0])
            st.read_with[at] = st.at_line
            if st.opts.get("a") and st.kind == "bash":              # (set -a: functions too)
                st.exported[what[0] + "()"] = True
            self.ended(True)
        elif kind == "test":
            try:
                if self.reads_as("dash"):                           # (no command there; and [[ a < b ]] reads a file)
                    self.ended(False, None if any(isinstance(one, str) and one in ("<", ">") for one in what) else 127)
                else:
                    self.ended(self.decided_of(what))
            except NoNumber:
                self.says(HIDDEN)
                self.ended(False, 2)
        elif kind == "no":                                          # (a=(b;c): what bash does not take, and a list of commands goes on behind it)
            self.says(HIDDEN)
            self.leaves_out()
        elif kind == "sum" and self.reads_as("dash", "ash"):        # (( a = 1 )): a command a in a shell of its own, and there is none
            does = self.text[what[0]:what[1]]
            sets = _SETS_ALONE_RE.fullmatch(does)
            refused = sets is not None and does.partition("=")[0].strip() in self.at.fixed
            self.ended(sets is not None and not refused, None if re.search("[<>&|;$`]", does) else 2 if refused else 127)
        elif kind == "sum":
            try:
                said = self.sum(self.text[what[0]:what[1]], what[0])
            except Drops:
                raise
            except Fails:                                           # ((1/0)): that is a no
                return self.ended(False)
            self.ended(None if HOLE in said or HIDDEN in said else said != "0")

    def tried(self, guessed: bool, body: List[Item], given: Input, left: List[Exception]) -> None:
        """One of several branches: when a shell leaves from there, or refuses something, a run that looks for where nobody was reads the others first"""
        try:
            self.within(guessed, body, given)
        except (Leave, Fails) as e:
            if self.at.guess is not None:
                raise
            left.append(e)

    def within(self, guessed: bool, body: List[Item], given: Input) -> None:
        st = self.at
        st.loose += guessed
        try:
            self.follow(body, given)
        finally:
            st.loose -= guessed

    def turns(self, kind: str, what: Any, given: Input) -> None:
        """for, while and until, turn by turn"""
        st, begin = self.at, self.count[0]
        before, asked, too_much, n = dict(st.now), st.asked, False, 0
        rows_before = _copied(st.rows)
        args_before, files_before, input_before = st.args, self.pieces_of(), given.text
        bound_before = st.args_mark, st.args_far
        self.count[0] += (len(before) + _size(rows_before) + len(files_before)) >> 3
        many = False                                                # for a in {1..2000}: more words than are followed
        first: Any = None                                           # what there was behind the first turn, where nobody knows how many there are
        words: List[str] = []
        refused = False                                             # a sum that the shell does not take ends the loop
        picks = kind == "for" and len(what) > 3                     # select a in b c: which of them, whoever sits in front of it says
        reads = picks and given.text is not None and not set(given.text) & {HOLE, HIDDEN, BROUGHT}  # (or the lines of a known input)
        st.asked += picks and not reads
        around = st.edges
        if kind == "for":
            st.edges += "w"
            try:
                bare: List[int] = []
                for a, b in what[1] or ():
                    some = self.with_home(a, b, self.words_at(a, b))
                    bare += self.bare(a, b, some, len(words))
                    words += some
                words = [one for some_ in self.moved_up(words, bare) for one in ([HOLE] * 2 if isinstance(some_, Several) else [some_])]
            finally:
                st.edges = around
            words = words if what[1] is not None else list(st.args) if st.args is not None else [HOLE]
            stays = bool(words) and self.refuses(what[0])           # (a readonly name: no turn, and that is a no)
            words = words if not stays else []
            many = any(HIDDEN in word for word in words)
            if not words:                                           # (select a in; do: nothing to pick, and so no turn)
                picks = reads = False
            if not _NAME_RE.fullmatch(what[0]):                     # for a[1] in b: that is no name, the shell says, and goes on
                refused = True
                if self.by_the_book() and (not picks or self.from_on(53)):
                    self.stops()
        elif kind == "count":
            st.edges += "w"
            try:
                self.sum(self.text[what[0][0][0]:what[0][0][1]], what[0][0][0])
            except Drops:
                raise
            except Fails:
                refused = True
            finally:
                st.edges = around
        body = what[2] if kind == "for" else what[1]
        most = begin + max(_LOOP_STEPS, self.count[2] - begin >> 2 if kind == "for" and self.long_loops[0] else 0)                 # (it ends by itself: a share of what is left)
        left: Tuple[Optional[bool], Optional[int]] = (False, 1) if refused or kind == "for" and stays else (True, 0)       # $? behind the loop: what the last
        #                                                             command in it left
        st.loops += 1
        st.edges += "o"
        st.unmet = 0 if left[0] else 2
        so_far = before
        try:
            while not refused:
                self.count[0] += 1
                if kind == "for" and not reads and n >= len(words):
                    break
                if n >= (_FEW_TURNS if kind == "while" and st.asked > asked else _TURNS) or self.count[0] > most:
                    too_much = True
                    self.long_loops[1] = self.long_loops[1] or kind == "for" and n < _TURNS
                    if kind == "for":                               # (the words of its list that no turn was given; all of them, where a line that
                        self.not_followed(words if reads else words[n:])                           # is read picks one)
                    self.other_turns(given, input_before, args_before, before, begin)
                    break
                if not n & n - 1:                                   # (at the first, the second, the fourth, the eighth turn: what still changes behind that)
                    so_far = dict(st.now)
                if reads:
                    line, found, rest = (given.text or "").partition("\n")
                    if not found and not line or what[0] in st.fixed:      # (nothing more on its input: that ends it, and it is a no)
                        if "REPLY" not in st.fixed:
                            st.named("REPLY", "")
                        left = False, 1
                        if not found and not line:
                            self.say("\n")
                        break
                    given.text = rest
                    n += not line                                   # (an empty line: it asks once more)
                    if "REPLY" not in st.fixed and line:
                        st.named("REPLY", line)
                    if not line:
                        continue
                    pick = int(line.strip(" \t")) if re.fullmatch(r"[-+]?\d{1,9}", line.strip(" \t")) else 0
                    st.named(what[0], words[pick - 1] if 0 < pick <= len(words) else "")
                elif kind == "for":
                    if n and self.refuses(what[0]):                 # (a turn made it readonly)
                        left, st.unmet = (False, 1), 2
                        break
                    if st.refs and what[0] in st.refs:              # for a in b c, where a is one more name for another: now it is one for b, then for c
                        self.stands_for(what[0], None, "=", words[n])
                    else:
                        st.named(what[0], words[n])
                    if picks and "REPLY" not in st.fixed:
                        st.named("REPLY", HOLE)
                elif kind == "count":
                    try:
                        said = self.sum(self.text[what[0][1][0]:what[0][1][1]], what[0][1][0]) if self.text[what[0][1][0]:what[0][1][1]].strip() else "1"
                    except Drops:
                        raise
                    except Fails:                                   # (that is a no, and the loop ends)
                        left, st.unmet = (False, 1), 2
                        break
                    if said == "0":
                        break
                    if said in (HOLE, HIDDEN):                      # (nobody can decide whether it goes on: as a while of which nobody can. It is entered
                        st.asked += 1                               # by a guess, and left by one behind its second turn)
                        first = self.after_a_turn(first, n)
                        if not (st.guess if st.guess is not None else self.fresh(body)) or n > (not st.world.once):
                            if not (st.world.once and n == 1):
                                self.other_turns(given, input_before, args_before, before, begin)
                            break
                else:
                    st.tested += 1
                    try:
                        self.follow(what[0], given)
                    except Leave as e:                              # (while a; break; do: that is the end of it. Before bash leaves, it asks how the test went,
                        if e.kind not in ("break", "continue"):     # and that decides whether the number of the last turn is still the one that counts)
                            raise
                        ends = e.kind == "break" or e.count != 1
                        if not self.reads_as("dash", "ash"):
                            if st.went is what[2]:
                                ends = True
                            else:
                                left = st.went, st.code
                        st.went, st.code = left
                        if e.count > 1 or e.count == REFUSED and self.out_of()[0] > 1:
                            e.count -= e.count > 1
                            raise
                        n += 1
                        if ends:
                            break
                        continue
                    finally:
                        st.tested -= 1
                    enters, guessed = self.enters(not what[2], body)
                    first = self.after_a_turn(first, n) if guessed else first
                    if not enters or guessed and n > (not st.world.once):
                        if guessed and not (st.world.once and n == 1):                             # (left by a guess: of its other turns the same is asked as of those of a loop that
                            self.other_turns(given, input_before, args_before, before, begin)                     # is cut off)
                        break
                n += 1
                try:
                    self.follow(body, given)
                    left = st.went, st.code
                except Leave as e:
                    if e.kind not in ("break", "continue"):
                        raise
                    if e.count > 1 or e.count == REFUSED and self.out_of()[0] > 1:                 # (break 0: out of all of them, and that is a 1)
                        e.count -= e.count > 1
                        raise
                    left = st.went, st.code
                    if e.kind == "break":
                        break
                if kind == "count":
                    try:
                        self.sum(self.text[what[0][2][0]:what[0][2][1]], what[0][2][0])
                    except Drops:
                        raise
                    except Fails:
                        left, st.unmet = (False, 1), 2
                        break
            if not n and not too_much and st.guess is None and self.fresh(body):
                if kind == "for" and what[0] not in st.fixed and _NAME_RE.fullmatch(what[0]):      # (no turn at all: a run that looks for where nobody was reads it all the same)
                    st.named(what[0], HOLE)
                try:
                    self.within(True, body, given)
                except Leave as e:
                    if e.kind not in ("break", "continue") or e.count > 1:
                        raise
            said = HOLE if st.asked > asked and not many else HIDDEN
            for last in (True, False) if too_much else (False,) if many else ():
                for name, now in st.now.items():                    # (a text that grows out of constants to the end: hidden; not a number that counts them)
                    if before.get(name) != now:
                        st.now[name] = HOLE if jh_sed.plain_digits(now.lstrip("-")) or too_much and so_far.get(name) == now else \
                            HIDDEN if said == HIDDEN and now.strip(HOLE) else beyond(now)
                for name, row in st.rows.items():                   # (the items of arrays that it set, the arguments, the files it wrote)
                    if rows_before.get(name) != row:
                        st.rows[name] = Declared({HOLE: [said]}, row.drawers) if isinstance(row, Declared) else {HOLE: [said]}
                if st.args != args_before or bound_before != (st.args_mark, st.args_far):
                    st.args = None
                for name, some in st.files.items():
                    if files_before.get(name) != some:
                        some[:] = [said]
                for name in set(files_before) - set(st.files):      # (one that it took away: whether another turn wrote it again, nobody says)
                    st.files[name] = files_before[name]
                    st.files.unsure.add(name)
                if last:                                            # (the turns that are not followed: once more, with what is known of all of them)
                    if kind == "for" and not reads and not refused and what[0] not in st.fixed:
                        others = words[n:]                          # (for a in $TESTS; do $a; done: its own functions, each of which is read by itself)
                        st.named(what[0], others[-1] if others and all(word in st.defs for word in others) else
                                 HOLE if all(jh_sed.plain_digits(word.lstrip("-")) or HOLE in word for word in others) else HIDDEN)
                    try:
                        self.within(True, body, given)
                    except (Leave, Fails):
                        pass
                else:
                    self.say(said)
        except Leave as e:
            if e.kind == "exit" and e.edges is None:
                e.edges = st.edges
            raise
        finally:
            st.loops -= 1
            st.edges = around
        changed = [name for name, value in st.now.items() if before.get(name) != value]
        for name in changed if not st.loops and not st.alone else ():
            self.keep(name, st.now[name])
        for name in (what[0], "REPLY") if picks and not reads else ():
            if name not in st.fixed and _NAME_RE.fullmatch(name):
                st.named(name, HOLE)
        st.went, st.code = (None, None) if too_much or many or picks and not reads else left
        st.sub = None

    def chosen(self, what: Any, given: Input) -> None:
        """case a in b) ... esac"""
        word, rows = what
        st, on, over, by_guess = self.at, False, False, False
        left: List[Exception] = []
        end: Tuple[Optional[bool], Optional[int], Any] = (True, 0, None)                           # (what it leaves behind: how the last one went that it ran)
        begun, st.ran = (st.went, st.code, st.sub), False
        try:
            said = self.one_word(word[0], word[1], 1, True)
        except (Leave, Fails) as e:
            if st.guess is not None:
                raise
            left.append(e)
            over = True
        for n, (some, body, goes_on) in enumerate(rows):
            if over:                                                # (a shell is through with it: a run that looks for where nobody was reads the rest)
                if self.fresh(body):
                    self.tried(True, body, given, left)
                continue
            fits = [self.like(said, x, y) for x, y in some] if not on else [True]
            if st.ran and not on:                                   # (a $( ) in the word or in a pattern leaves its own number, in bash)
                begun, st.ran = (st.went, st.code, st.sub), False
            self.ended(True if True in fits else None if None in fits else False)
            enters, guessed = self.enters(True, body)
            if not enters:
                continue
            st.went, st.code, st.sub = begun if body else (True, 0, None)                          # (a body begins with the number that there was before)
            st.otherwise += by_guess and not guessed
            try:
                self.tried(guessed, body, given, left)
            finally:
                st.otherwise -= by_guess and not guessed
            if body:                                                # (and behind ;& the next one with that of this one)
                begun = st.went, st.code, st.sub
            by_guess, end = by_guess or guessed, (st.went, st.code, st.sub)
            if guessed and st.guess is None:                        # (and into the next one where nobody was)
                continue
            if not goes_on:
                if st.guess is not None or not any(self.fresh(one[1]) for one in rows[n + 1:]):
                    break
                over = True
            on = goes_on == 1
        else:
            self.ended(True)
            st.went, st.code, st.sub = end                          # (a;;& and none behind it that it is like)
        if left:
            raise left[0]

    # -- one command ----------------------------------------------------------------------------------------------------------

    def picked(self, values: List[str], at: int = -1) -> str:
        """One of the texts that a word can be, which stands at `at`: where nobody can say which (${a:-b}, and a is not known), a run takes this and another
        one that; and one that looks for where nobody was takes one that no run took"""
        st, choices = self.at, self.choices
        if len(values) < 2:
            if at >= 0 and st.guess and not st.falls:
                self.alone_at[at] = values[0]
            return values[0]
        st.asked += 1
        if st.guess is False:                                       # (one that nobody followed comes before one that is known)
            out = next((one for one in values[1:] if HIDDEN in one), values[-1])
        else:
            out = values[0]
        if st.falls or at < 0 or not st.inside or not st.inside[-1][0]:
            return out
        keys = [(at, one.replace(HOLE, "")) for one in values]      # (what nobody knows can be nothing: another run has nothing there)
        for one, key in zip(values, keys):
            if key not in choices and len(choices) < _CHOICES:
                choices[key] = self.alone_at.get(at) == one or not self.matters(one)
        if st.guess is None:
            new = next((one for one, key in zip(values, keys) if not choices.get(key, True)), None)
            if new is not None:
                out, st.news = new, True
        choices[at, out.replace(HOLE, "")] = True
        if at not in self.chosen_in and not all(choices.get(key, True) for key in keys):
            lists: List[int] = []
            for one_list, _ in reversed(st.inside):
                if not one_list:
                    break
                lists.append(one_list)
            self.chosen_in[at] = st.inside[-1][1], lists
        return out

    def matters(self, said: str) -> bool:
        """Can a rule ask for that text, or for one that it is a piece of?"""
        raise NotImplementedError

    def stands_bare(self, a: int, b: int) -> bool:
        """$a, $(b)$c: a word of which nothing stands in quotes, and nothing as it is. It can come to nothing, and then there is no such word"""
        text = self.text
        while a < b:
            a += self.twice and text.startswith("$$", a)            # ($$a in a makefile)
            m = _BARE_RE.match(text, a, b)
            if m is not None:
                a = m.end()
            elif text[a:a + 2] in ("$(", "${"):
                a = self.closing(a + 1, b, text[a + 1], ")" if text[a + 1] == "(" else "}") + 1
            elif text[a] == "`":
                a = text.find("`", a + 1, b) + 1 or b
            else:
                return False
        return True

    def bare(self, a: int, b: int, words: List[str], first: int) -> List[int]:
        """Which of the words that $a comes to can be none, since nobody knows what they are. `first`: how many stand before them"""
        some = [first + i for i, one in enumerate(words) if one and not one.strip(HOLE)]
        return some if some and self.stands_bare(a, b) else []

    def moved_up(self, words: List[str], bare: Sequence[int]) -> List[str]:
        """f $a b, and nobody knows what $a is: it can be nothing, and then b is the first of them. One run has it so. `bare`: which can be that"""
        known = max((i for i, one in enumerate(words) if one.strip(HOLE)), default=0) if bare else 0
        if self.at.world.nothing:
            return [one for i, one in enumerate(words) if i not in bare]
        if not any(i < known for i in bare):                        # (for a in $b, set -- $b: there it counts whether there is one at all)
            if bare and self.at.guess and words[0] not in _SAYS_ALL:
                self.at.worlds.add("nothing")
            return words
        if self.at.world.several:
            return [Several(one) if i in bare and i < known else one for i, one in enumerate(words)]
        self.at.asked += 1
        if self.at.guess:
            self.at.worlds.add("several")
        return [one for i, one in enumerate(words) if i > known or i not in bare] if self.at.guess else words

    def keeps_words(self) -> bool:
        """eval "f $a b", and nobody knows what $a is: is that a word, in this run?"""
        return self.at.guess is False or self.at.world.several

    def words_at(self, a: int, b: int) -> List[str]:
        """The words that one of the text becomes"""
        text = self.text
        if text[a] in "<>" and text[a + 1:a + 2] == "(":
            end = self.closing(a + 1, b, "(", ")") + 1
            if not a + 2 < end < b:
                return [self.beside(a, b)]
            name = self.beside(a, end)                              # <(echo a)b: the name of that file, and a b behind it
            rest = self.words_at(end, b)
            return [name + (rest[0] if rest else "")] + rest[1:]
        was = self.as_one, self.globs, self.colons, self.inside
        self.as_one, self.globs, self.colons, self.inside = 0, self.finds_names(), None, False
        try:
            said, globs = self.picked(self.marked(a, b, 1)[1], a), self.globs
        finally:
            self.as_one, self.globs, self.colons, self.inside = was
        said = tidied(said) if EMPTY in said else said
        if globs:
            home = self.begins_with(_HOME_BEGINS_RE.match(text, a, b)) if HOLE in said else None
            if home is not None and not unparted(said[:said.find(HOLE)]):
                said = said.replace(HOLE, home, 1)                  # ("$HOME"/*.sh: the names in the home folder)
            out = self.names_in(said)
            said = SPLIT.join(out) if any(c in said for c in "*?[") else unquoted(said)
            self.note(a, b, said if said != EMPTY else "")
        else:
            self.note(a, b, said if said != EMPTY else "")
            out = words_in(said)
        self.count[0] += len(out) - 1 if out else 0                 # ($a can be thousands of words, thousands of times)
        return out

    def one_word(self, a: int, b: int, how: int = 1, compared: bool = False, colons: Optional[bool] = None) -> str:
        """The same where a shell parts no words: case $a in, and a=$b (VALUE). `compared`: nothing runs it there. What stands in the file as it is was
        told of where it stands"""
        if self.text[a] in "<>" and self.text[a + 1:a + 2] == "(":
            end = self.closing(a + 1, b, "(", ")") + 1
            if not a + 2 < end < b:
                return self.beside(a, b)
            return self.beside(a, end) + self.one_word(end, b, how, compared)
        was = self.as_one, self.globs, self.colons, self.inside
        self.as_one, self.globs, self.colons, self.inside = how, False, colons, False
        try:
            said = unparted(self.flat(self.picked(self.marked(a, b, 1)[1], a)))
        finally:
            self.as_one, self.globs, self.colons, self.inside = was
        if not compared or said not in self.text:
            self.offer(a, b, said)
        return said

    def finds_names(self) -> bool:
        """Can a word with a * in it stand for names here: for files that the script made, or (shopt -s nullglob) for none at all?"""
        st = self.at
        if not (st.files.any() or st.files.gone or st.opts.get("nullglob") or st.opts.get("failglob")):
            return False
        off = st.opts.get("f", False)                               # set -f
        st.asked += off is None
        return off is False or off is None and st.guess is not False

    def offered_lines(self, here: _Here, said: str) -> None:
        """What the lines behind <<END come to, each where it stands"""
        text, some = self.text, self.without_remarks(said.split("\n"))
        if here.rows:
            held = self.said_behind.setdefault(here.rows[0][0], [])
            held += [said] * (said not in held and len(held) < 4)
        if len(some) == len(here.rows) + 1:
            for (a, b), one in zip(here.rows, some):
                if SIGNS_RE.search(text, a, b) is not None:
                    self.offer(a, b, one)
        else:                                                       # (a part of it has lines of its own: what stands in no line there, where the first sign is)
            shown = [text[a:b] for a, b in here.rows if PRINTS_RE.match(text[a:b]) is None]
            self.count[0] += len(shown) * len(some) >> 4
            left = [one for one in some if not any(one in row for row in shown)]
            if left:
                self.offer(*next(row for row in here.rows if SIGNS_RE.search(text, *row) is not None or row == here.rows[-1]), "\n".join(left))

    def flat(self, said: str) -> str:
        """The words of "$@", where they come to one text: with blanks between them, and in dash and ash with the first sign of IFS"""
        if SPLIT in said:
            between_ = self.at.now.get("IFS", " ")[:1]
            if between_ != " " and unmarked(between_) == between_ and self.reads_as("dash", "ash"):
                return said.replace(SPLIT, between_)
        return said

    def beside(self, a: int, b: int) -> str:
        """<(curl ...): the name of a file with what the commands print"""
        st = self.at
        name = "/dev/fd/%d" % self.next_pipe()
        while name in st.files.taken:
            st.pipes += 1
            name = "/dev/fd/%d" % self.next_pipe()
        st.pipes += 1
        if self.text[a] == ">":                                     # >(sh): what the command writes there is what those commands read
            st.files[name] = []
            st.behind.append((self, name, (a + 2, b - 1)))
            return name
        tree = self.parsed(a + 2, b - 1)
        tree = self.written_anew(a + 2, b - 1, tree) if "<<" in self.text[a:b] and self.taken_there(a + 2, b - 1) is None else tree
        self.substituted[a + 2, b - 1] = None
        self.goes_into(self.known_as(tree), self, lambda: [tree])
        st.pipes -= 1                                               # (in there it is not open)
        try:
            st.files[name] = [self.caught(lambda: self.apart(lambda: self.follow(tree, st.given.again()), ""))]
        finally:
            st.pipes += 1
            self.comes_out()
        return name

    def real(self, name: str) -> str:
        """The name that this one stands for, where it is one more name for another (declare -n)"""
        refs = self.at.refs
        for _ in range(8):
            if name not in refs:
                break
            name = refs[name]
        return name

    def stands_for(self, name: str, key: Optional[str], how: str, target: str, outside: bool = False) -> None:
        """declare -n a=b: from here on a is one more name for b. What is not as plain as that (b[1], a name that nobody knows, a for a) is not
        followed: the file is named as not read in full"""
        st = self.at
        if key is None and how == "=" and _NAME_RE.fullmatch(target) and name not in st.fixed and self.real(target) != name:
            if (outside or not st.local(name)) and dict.get(st.rows, name) is not None:
                raise NoPlace                                       # (an array is never one more name for another, the shell says)
            st.refer(name, target)
        else:
            self.count[1] |= 1

    def passes_on(self, argv: List[str], declares: str, name: str) -> None:
        """export a, export -n a, declare -x a, declare +x a: do the programs that are started see the name?"""
        st = self.at
        name = self.real(name)
        if declares == "export":
            st.exported[name] = not _has(argv, "n")
            if st.exported[name]:
                self.goes_out(name, declares)
            return
        for one in argv[1:]:
            if re.fullmatch(r"[-+][A-Za-z]+", one) and "x" in one:
                st.exported[name] = one[0] == "-"
                if st.exported[name] and not _has(argv, "g"):
                    self.goes_out(name, declares)

    def goes_out(self, name: str, declares: str) -> None:
        """a=b f, and f exports a or makes it readonly: to a bash before 5.3 it is the caller's a from then on, with all that is done to it. And to every
        bash a=b eval 'declare -x a', where no function runs"""
        own = self.at.own
        if self.at.kind != "bash" or name in self.at.stays or not any(one.front for one in own):
            return
        n = next((i for i in reversed(range(len(own))) if name in own[i]), 0)
        n -= own[n].fronted                                         # (a local a of that very function goes out as well)
        if own[n].front and name in own[n].temp and (own[n + 1:] and own[n + 1].fronted and not self.from_on(53) if any(not one.front for one in own) else
                                                     declares in ("declare", "typeset")):
            own[n].leaves.add(name)

    def goes_back(self, names: _Names, below: Optional[_Names]) -> None:
        """A call is through: the names that were its own are again what they were. `below`: those that stood in front of this call of a function"""
        st = self.at
        for one, was in names.items():
            if below is not None and one in below.leaves:
                continue
            if one not in names.leaves or dict.get(st.now, one) is None and dict.get(st.rows, one) is None:
                st.again(one, was)
                continue
            row = st.rows.pop(one, None)
            if row is not None:                                     # (of a list, its first item)
                st.now[one] = HIDDEN
                st.exported[one] = False
            elif was[6]:
                st.exported[one] = True
            self.goes_out(one, "declare")

    def kinds(self, argv: List[str], name: str) -> None:
        """declare -i a, -l, -u, -c, and declare +i a"""
        st = self.at
        self.passes_on(argv, "declare", name)
        for one in argv[1:]:
            if re.fullmatch(r"[-+][A-Za-z]+", one) and any(c in "iluc" for c in one):
                was = st.traits.get(name, "")
                now = "".join(sorted(set(was) | {c for c in one if c in "iluc"})) if one[0] == "-" else "".join(c for c in was if c not in one)
                if now:
                    st.traits[name] = now
                else:
                    st.traits.pop(name, None)

    def whole(self, value: str) -> str:
        """What a name with declare -i makes of a value that it is given: the sum that it is"""
        try:
            return self.sum(value, -1, True) if value.strip() else "0"
        except Drops:
            raise
        except Fails as e:
            raise Drops(*e.args) from None

    def declared(self, argv: List[str], declares: str, name: str, key: Optional[str], how: str, value: str) -> None:
        """a=b, and declare -n a=b, declare -i a=1+1, local a=b"""
        st = self.at
        if declares in ("local", "declare", "typeset") and _asked_kinds(argv) == "Aa" and self.from_on(53):
            raise NoPlace(2)                                        # (declare -aA a=b: nothing is done)
        if key and declares:
            key = self.out_of_text(name, key)
        if (how != "=" or key is not None) and declares != "alias" and self.reads_as("dash", "ash"):
            if declares == "local":                                 # (a name "a+", which nobody can read)
                return
            self.stops()                                            # (export a+=b: "bad variable name")
        if declares in ("local", "declare", "typeset"):
            if any(re.match(r"-[A-Za-z]*n", one) for one in argv[1:]):
                if _has(argv, "g"):
                    return self.kinds_of_global(argv, name, lambda: self.stands_for(name, key, how, value, True))
                return self.stands_for(name, key, how, value)
            if _has(argv, "g"):
                return self.declared_outside(argv, name, key, how, value)
            if name not in st.fixed or self.of_a_caller(argv, name):
                st.local(name, True)
                self.kinds(argv, name)
                return self.set_as(argv, declares, name, key, how, value, st.in_function)
        elif declares == "readonly" and _asked_kinds(argv):         # (readonly -a "a=(b)": the a outside of all functions)
            return self.declared_outside(argv, name, key, how, value)
        self.assign(name, key, how, value, declares)

    def declared_outside(self, argv: List[str], name: str, key: Optional[str], how: str, value: str) -> None:
        """declare -g a=b, readonly -a a=b: that means the a outside of all functions, and its kind is what counts. But where a function has an a of its
        own, a[1]=b goes to that one, and so does a=b where the a outside is a list (bash looks for the name once more, from the inside)"""
        st, text, row = self.at, unmarked(value), []                # type: State, str, List[Any]
        if all(name not in one for one in st.own) or key is None and text[:1] == "(" and text[-1:] == ")":
            self.kinds_of_global(argv, name, lambda: self.set_as(argv, "", name, key, how, value, False))
            self.went_out.append(name)
            return

        def does() -> None:
            if name in st.fixed:
                raise NoPlace
            self.made_array(argv, name, False, key is not None)
            row.append(st.rows.get(name) is not None and not self.is_keyed(name))
        self.kinds_of_global(argv, name, does)
        self.went_out.append(name)
        if key is None and not row[0]:
            return self.kinds_of_global(argv, name, lambda: self.assign(name, key, how, value, ""))
        if key is None and self.is_keyed(name):                     # (a table is made a list, with that as its one item; behind += stands what lay in memory)
            st.rows[name] = Declared({"0": [HIDDEN if how == "+=" else value]}, 0)
            return None
        if key is None:
            self.made_array(["", "-a"], name, False)
        return self.assign(name, key, how, value, "")

    def set_as(self, argv: List[str], declares: str, name: str, key: Optional[str], how: str, value: str, own: bool) -> None:
        """declare -a a=b, declare a[1]=b: first the name is made an array, where that is asked for. And where it is one, a text in brackets is read once
        more, as the list that it says (declare "a=(b c)")"""
        self.made_array(argv, name, own, key is not None)
        text = unmarked(value)
        if key is None and text[:1] == "(" and text[-1:] == ")" and self.at.rows.get(name) is not None:
            return self.list_of(name, how, value)
        self.assign(name, key, how, value, declares)

    def made_array(self, argv: List[str], name: str, own: bool, lists: bool = False) -> None:
        """declare -a a, declare -A a, and with `lists` declare a[1]=b: from here on the name is an array, and what it was is its first item - but not where
        it is a function's `own`: that is gone. What is an array stays one, and never becomes one of the other kind: the shell says no (NoPlace)"""
        st, asked, name = self.at, _asked_kinds(argv), self.real(name)
        row = st.rows.get(name)
        if asked == "Aa":                                           # declare -aA a: nothing is done
            if self.from_on(53):
                raise NoPlace(2)
            self.count[1] |= 1                                      # (older ones make a table of it, more or less: not followed)
        if row is not None:
            if ("a" if self.is_keyed(name) else "A") in asked or ("A" if self.is_keyed(name) else "a") in _asked_kinds(argv, "+"):
                raise NoPlace
        elif asked or lists:
            was = None if own else st.now.get(name)
            st.now.pop(name, None)
            st.rows[name] = Declared({} if was is None else {"0": [was]}, 0 if "A" not in asked else _DRAWERS if was is None else _DRAWERS >> 3, was is None)

    def list_of(self, name: str, how: str, value: str) -> None:
        """declare "a=(b $c)": the text is the list that it says when it stands in a script: names, quotes, commands and all. An item at a place that is
        none is passed over"""
        st, before = self.at, self.not_taken[0]
        inside = value.replace(ZERO, "")[1:-1]
        inside += "\\" * (len(inside) - len(inside.rstrip("\\")) & 1)                                 # (a last backslash alone stands for itself)
        went, text = (st.went, st.code), "%s%s(%s\n)" % (name, how, inside)                          # (and a remark in it ends with the text)
        if self.another(text).closing(len(name + how), len(text), "(", ")") != len(text) - 1:
            self.says(HIDDEN)
            raise ForGood                                           # ("a=(b) c=(d)": the first bracket that closes is not the last sign)
        inner, st.left_out = self.another(text), None
        was, inner.in_text = inner.in_text, True
        try:
            self.handed(text, st.doing or (0, 0, 0), None, a_list=True)
        finally:
            inner.in_text = was
        if self.not_taken[0] > before and st.went is False and st.code == 2 or st.left_out == (st.alone, inner.text):
            raise LeavesOut                                         # (no shell takes that, or there is a ${b!} in it: it leaves out the line)
        st.went, st.code = went

    def fills_array(self, argv: List[str], declares: str, name: str, how: str, at: int) -> bool:
        """a=(b c), declare -A a=([k]=v), local a=(b): the name is made an array of the kind that is asked for, and filled. What stands in the brackets is
        worked out with all names as they were before that. False: the shell says no, the array is one of the other kind and stays that; and where no
        function runs, it leaves out the line as well (Drops)"""
        st, asked, back = self.at, _asked_kinds(argv) if declares else "", _asked_kinds(argv, "+") if declares else ""
        own, made, went, written = False, False, [True], bool(declares) and not self.in_text

        def does() -> None:
            row = None if made else st.rows.get(name)
            if row is not None and ("a" if self.is_keyed(name) else "A") in asked:
                was = st.was(self.real(name))
                try:
                    self.row(name, how, at, None, written)          # (its commands run all the same)
                except Fails:                                       # (and whatever is wrong in there: it is left out as it is)
                    pass
                finally:
                    st.again(self.real(name), was)
                went[0] = False
            elif row is not None and st.in_function and declares and not own and "A" not in asked and self.is_keyed(name) and not self.from_on(53):
                self.row(name, how, at, None, written)              # (export a=(b c) in a function, where a is a table: a list, whose items hold signs of
                st.rows[self.real(name)] = {HOLE: [HIDDEN]}         # quotes. It is not followed)
            elif row is not None or not own and "A" not in asked:
                went[0] = row is None or ("A" if self.is_keyed(name) else "a") not in back
                self.row(name, how, at, None, written)
            else:                                                   # (own: what the name was is no item of it)
                few = not own and name in st.now
                self.row(name, "=" if own else how, at, (_DRAWERS >> 3 if few else _DRAWERS) if "A" in asked else 0, written)
        if declares in ("local", "declare", "typeset") and not _has(argv, "g"):
            own, made = st.in_function, st.local(name)
            self.kinds(argv, name)
            does()
        elif declares in ("local", "declare", "typeset"):
            self.kinds_of_global(argv, name, does)
        else:                                                       # (readonly -a a=(b): the one that is seen from here)
            does()
        if name in TABLES_OF_BASH:
            self.told_by_table(name)
        if not went[0] and (declares == "readonly" or not st.in_function) and not back:
            raise LeavesOut
        return went[0]

    @staticmethod
    def not_a_name(word: str) -> bool:
        """local -r, local "", local 1a: a word that is no name to dash and busybox, and with which they end. (local - is fine)"""
        return word != "-" and "=" not in word and unmarked(word) == word and _NAME_RE.fullmatch(word) is None

    def taken_aside(self, words: List[str]) -> bool:
        """command local a, in dash and busybox: the names are gone behind it, whatever they are given. Is it a yes?"""
        st = self.at
        return not any(self.not_a_name(one) or one in st.fixed and st.kind == "ash" for one in words)

    def own_scope(self, name: str) -> Tuple[int, bool]:
        """Which of the tables of names is that of the function that runs (-1: none is), and is this name one of its own"""
        own = self.at.own
        n = len(own) - 1
        while n > 0 and own[n].front:
            n -= 1
        return n, n >= 0 and not own[n].front and (name in own[n] or n > 0 and own[n - 1].front and name in own[n - 1])     # (x=k f: x is one of f)

    def of_a_caller(self, argv: List[str], name: str) -> bool:
        """local a, where a is a readonly name of a function further up, and of that alone: bash gives this function one of its own all the same"""
        st = self.at
        if st.kind != "bash" or name not in st.fixed or not st.in_function or _has(argv, "g") or argv[:1] not in (["local"], ["declare"], ["typeset"]):
            return False
        n, mine = self.own_scope(name)
        return not mine and any(name in one for one in st.own[:max(n, 0)])

    def may_stay_readonly(self, argv: List[str], name: str) -> bool:
        """local a, and no value, where a is readonly: is that fine with the shell? With dash it always is, with busybox where the function has that name by
        now (and else it ends there), and so with bash, where no letters stand there that would change it"""
        if not self.at.in_function or _has(argv, "g"):
            return False
        mine = self.own_scope(name)[1]
        if self.reads_as("dash"):
            return True
        if self.reads_as("ash"):
            if not mine:
                self.stops()
            return True
        return mine and (all(re.fullmatch(r"-[rxt]+|[+][xt]+|[^-+].*", one, re.S) for one in argv[1:]) or not self.from_on(53))

    def is_readonly(self, argv: List[str], name: str) -> bool:
        """Is the name readonly that a declaration means: with -g that is the one outside of all functions"""
        st, name = self.at, self.real(name)
        scope = next((one for one in st.own if name in one), None) if _has(argv, "g") else None
        return name in st.fixed if scope is None else scope[name][5]

    def simple(self, node: Node, given: Input, begin: int) -> None:
        st = self.at
        was, st.doing = st.doing, (begin, node[3], node[4])
        words, st.at_words = st.at_words, (self.text, node[3], node[1][1][1] if len(node[1]) > 1 else node[4]) if self.is_the_file else None
        try:
            self.simply(node, given, begin)
        except LeavesOut as e:
            self.says(HIDDEN)
            if (isinstance(e, NoPlace) and len(e.args) < 2 or isinstance(e, ForGood)) and self.by_the_book():         # (a[]=1, a=(b c) where a is readonly)
                self.ended(False, None)
                raise Leave("exit", GONE) from None
            raise
        except Fails:
            self.says(HIDDEN)                                       # { echo $((1/0)); } 2>&1: what the shell says of it
            raise
        finally:
            st.doing, st.at_words = was, words

    def sets_word(self, x: int, y: int) -> Optional[Sets]:
        """a=b, a+=b, a[1]=b: a word that sets a name. (The last two are none to dash and ash, but commands that nobody has)"""
        m = sets_at(self, x, y)
        return None if m is not None and (m[1] is not None or m[2] != "=") and self.reads_as("dash", "ash") else m

    def simply(self, node: Node, given: Input, begin: int) -> None:
        _, words, puts, a, b = node
        st, text = self.at, self.text
        if st.opts.get("x") or st.opts.get("v"):                    # (set -x: the shell writes down what it does, where its errors go)
            self.says(HIDDEN)
        argv: List[str] = []
        fronts: List[Tuple[int, int, Sets]] = []                    # a=b c: read once the words of the command are
        only = all(self.sets_word(x, y) for x, y in words)
        if puts and only and words and self.reads_as("dash", "ash"):   # a=b <file, to them: where the file is not opened, nothing is set
            def sets(given: Input) -> None:
                went, ran = (st.went, st.code), st.ran
                self.simply((node[0], words, [], a, b), given, begin)
                if ran and not st.ran:
                    st.went, st.code = went                         # (a=b <<E, and $(false) in those lines: that is how it went)
            st.ran = False
            return self.placed(puts, given, sets)
        st.ran = False
        front, behind = not only, False                             # behind: command export a=b
        declares = ""
        void = 0
        named: List[str] = []
        later: List[Tuple[str, Optional[str], str, str]] = []       # export a=1 b=$a: all words are read before the first of them is set
        behind_words: List[int] = []                                # behind how many words each of them stands
        srcs: List[Tuple[str, List[str]]] = []                      # the words that name a file by a text, and what they came to
        bare: List[int] = []                                        # and which of the words can be none
        tail: Optional[str] = None                                  # declare a=b: the last word of it, for $_
        refused = 0                                                 # declare -A a=(b), where a is a list: a no, and how it ends then
        for i, (x, y) in enumerate(words):
            if text[x:y] in ("&&", "||"):                           # (busybox: [[ a && b ]], where [[ is a word like any other)
                argv.append(text[x:y])
                continue
            m = sets_at(self, x, y) if declares else self.sets_word(x, y) if only or front else None
            if declares in ("declare", "typeset") and self.reads_as("dash", "ash"):
                declares, m = "", None                              # (no such command there)
            if m is not None and declares and len(argv) > 1 and not self.takes_letters(declares, [unmarked(one) for one in argv[1:]], True):
                m = None                                            # (export -Z a=b: it sets nothing)
            if front and m is not None:
                fronts.append((x, y, m))
                continue
            if front and fronts:
                self.programs[a] = x
            front = st.opts.get("k", False) is not False            # ($nothing a=b: a command of that name. With set -k each a=b stands in front)
            if m is None:
                if not argv and text[x:y] in st.at_line and text[x:y] not in self.unfolding and self.uses_aliases():
                    said = st.at_line[text[x:y]]
                    front_ = said.split()[:1]
                    if not front_ or _ONLY_WORDS_RE.match(said) is None or said[-1] in " \t" or front_[0] in st.at_line or front_[0] in _DECLARES or \
                            front_[0] in _OF_THE_GRAMMAR:
                        return self.aliased(words, i, puts, given, (begin, a, b))
                    argv += said.split()
                    continue
                some = self.words_at(x, y)
                if "$" in text[x:y] or "`" in text[x:y]:
                    some = self.with_home(x, y, some)
                    said_as = self.as_file_name(text[x:y])
                    if said_as is not None and ("\1" in said_as or some == [HOLE]):
                        home = self.as_known(said_as, some[0]) if len(some) == 1 else None
                        if home is not None and (len(some[0]) > 1 or argv and argv[0] in _OF_FOLDERS):                                         # ($HOME/a)
                            some = [home]
                        else:
                            if not some and argv and self.kept_name(said_as) in st.files:
                                some = [""]                         # ($1 without quotes, where the run has no arguments: a file was written by that name, so it is a word)
                            srcs.append((said_as, some))
                tail = None if some else tail
                if st.world.several and st.args and len(some) == len(st.args) and text[x:y].strip('"') in ("$@", "$*", "${@}"):
                    some = [was_ if isinstance(was_, Several) else one for one, was_ in zip(some, st.args)]
                bare += self.bare(x, y, some, len(argv))
                argv += some
                if not declares and argv and argv[-1] in _DECLARES and (len(argv) == 1 or argv[:-1] == ["command"] * (len(argv) - 1)) and \
                        (len(argv) > 1 or argv[0] not in self.functions or self.function(argv[0]) is None) and \
                        (len(argv) == 1 and text[x:y] == argv[0] or self.reads_as("dash", "ash")):         # ("export", $a, command export: a word like
                    behind = len(argv) > 1                          # any other to bash, and what stands behind it is parted at the blanks)
                    argv = argv[-1:]
                    declares = argv[0]
                void = 0 if declares != "local" else 2 if behind else int(not st.takes_local)
                #                                                   local a=b outside of a function: no, and a stays what it was. 2: command local a=b, in dash
                #                                                   and busybox: a yes, but it is a name of what `command` runs, and gone behind it
                continue
            name, key, how, at = m
            if declares and "{" in text[at:y] and "$" not in text[x:y] and "`" not in text[x:y]:
                some = self.words_at(x, y)
                if len(some) > 1:                                   # declare a={b,c}: two words to the shell, a=b and a=c
                    argv += some
                    tail = None
                    continue
            ends = self.closing(at, y, "(", ")") if text[at:at + 1] == "(" and at < y else -1         # (-1: no bracket opens there)
            if ends >= y - 1:
                tail = HOLE
                if self.reads_as("dash", "ash"):                    # (that is nothing to them)
                    self.stops()
                if self.is_readonly(argv, name) and not self.of_a_caller([declares, *argv[1:]], name):     # (its commands run all the same, but not those of a plain a=(b))
                    if only:
                        self.ends_by_e()
                        raise ForGood
                    self.says(HIDDEN)
                    was = st.was(self.real(name))
                    self.row(name, how, at)
                    st.again(self.real(name), was)
                    mine, kinds = self.own_scope(name)[1], bool(_asked_kinds(argv))
                    code = 0 if not st.in_function or declares in ("export", "readonly") or mine and not kinds else self.stays_readonly(argv, name)
                    self.count[1] |= mine and kinds                 # (local -r a=b; local -a a=(c): what a is then, is not followed)
                    if not code and not _has(argv, "p"):            # (a function that wants a name of its own goes on behind that)
                        raise LeavesOut
                    named += [name] * bool(code)
                    refused = code
                    continue
                if void:                                            # local a=(b) outside of a function: no, the shell says, and has put a together by then
                    self.row(name, how, at)
                    named.append(name)
                    continue
                named.append(name)
                if not self.fills_array(argv, declares, name, how, at):
                    refused = 1
                continue
            asked = st.asked
            said = HIDDEN if ends > 0 and declares and "{" in text[at:y] else self.in_brackets(at, ends, y) if ends > 0 else self.one_word(at, y, VALUE) if at < y else ""
            if key is None and how == "=" and ("$" in text[at:y] or "`" in text[at:y]):             # f=$1: from here on "$f" names the file that "$1" names
                given_as = self.as_file_name(text[at:y])
                home = self.as_known(given_as, said)
                if home is not None and len(said) > 1:
                    said = home
                elif given_as is not None and ("\1" in given_as or home is not None):
                    said = _GivenValue(said)
                    said.given_as = given_as
            self.note(x, y, text[x:at] + said)
            self.keeps_secret(name, at, y, said, st.asked == asked)
            if declares:
                tail = text[x:at] + said if "$" not in text[x:at] and "`" not in text[x:at] else HOLE
            one = name, key, how, said
            if only and self.refuses(name):                         # (a value for a readonly name: the shell leaves out the line)
                raise Fails
            if void:
                named.append(name)
            elif declares:
                later.append(one)
                behind_words.append(len(argv))
                named.append(name)
            else:
                try:
                    self.declared(argv, declares, *one)
                except NoPlace:                                     # (a[-9]=b)
                    self.ends_by_e()
                    raise
                named.append(name)
        if bare and not declares and bare[0] and ((name := next((one for one in argv if one not in ("command", "builtin", "exec")), "")) in _BY_PLACE or
                                                  name in self.functions):
            argv = self.moved_up(argv, bare)
        if behind:                                                  # (dash and ash: a=b command export c, there a is gone behind it)
            self.fronted(fronts, False, lambda: None)
            fronts = []

        def does(given: Input) -> None:
            ends, sets, twice = refused, list(later), False
            if len(later) > 1 or later and len(argv) > 1:
                sets, twice = self.one_by_one(argv, declares, later, behind_words)
            try:
                self.went_out = []
                for one in sets:
                    try:
                        self.declared(argv, declares, *one)
                    except NoPlace as e:                            # declare a[-9]=x: that one alone is refused
                        self.says(HIDDEN)
                        ends = e.args[0] if e.args else 1
                if twice:                                           # readonly a=1 a=2
                    self.says(HIDDEN)
                    ends = 1
                    self.refuses(later[-1][0], True)
            except Leave as e:
                if e.count != REFUSED or not behind:
                    raise
                self.says(HIDDEN)
                return self.ended(False, 2)
            self.texts_of_words = srcs
            try:
                self.simply_on(node, given, begin, argv, fronts, only, declares, void, named, last)
            except Leave as e:
                if e.count != REFUSED or not behind:
                    raise
                self.says(HIDDEN)
                return self.ended(False, 2)
            if ends:
                self.ended(False, ends)
            return None
        last = "" if (only or not argv) and not declares else tail if tail is not None else argv[-1] if argv else HOLE
        if puts and [unmarked(one) for one in argv] == ["exec"]:     # exec 2>&1, exec >file, exec <file: from here on
            st.last = last
            try:
                given.box = self.redirected(puts, given, st.fds, True).box
            except NotOpened:
                if self.reads_as("dash", "ash"):                    # (they end there)
                    try:
                        self.stops()
                    finally:
                        if self.reads_as("ash"):
                            st.code = 1
                if self.by_the_book():
                    self.stops(1)
                return self.ended(False, 1)
            st.at_last += st.behind
            st.files.taken.update(one for _, one, _ in st.behind)
            del st.behind[:]
            self.fronted(fronts, self.stays_set("exec"), lambda: None)
            return self.ended(True)
        self.placed(puts, given, does, bool(argv) and not behind and unmarked(argv[0]) in _SPECIAL and unmarked(argv[0]) != "local", False,
                    argv if not declares else ["declare"])
        for fd, _, _ in puts:                                       # (cat {a}<file: that number is for the program alone, and the shell never sees it)
            if fd[:1] == "{" and argv and argv[0] not in _OWN and self.function(argv[0]) is None:
                st.named(self.real(fd[1:-1]), HIDDEN)

    def in_brackets(self, at: int, end: int, y: int) -> str:
        """a=(b  c)d: no list. To bash that is the text (b c)d, with what stands in it for something else filled in"""
        if self.text[y - 1] == ")":                                 # a=(b)$(c): to bash that is a list with a wrong end, and it leaves out the line
            self.says(HIDDEN)
            raise LeavesOut
        row, spans = Parser(self, at + 1, end, "bash"), []          # type: Parser, List[Span]
        row.skip(True)
        while row.i < row.b:
            spans.append(row.word())
            row.skip(True)
        said = ["~" + self.one_word(p + 1, q, VALUE) if self.text[p] == "~" else self.one_word(p, q, VALUE) for p, q in spans + [(end + 1, y)]]
        return "(%s)%s" % (" ".join(said[:-1]), said[-1])           # (a ~ is no home behind a bracket)

    def aliased(self, words: List[Span], i: int, puts: List[Any], given: Input, where: Tuple[int, int, int]) -> None:
        """alias a='b; c | d', and then a e: the shell puts that text there and reads on in it, where a is no alias any more. Where the text ends with
        a blank, the next word can be an alias too"""
        text, count, here = self.text, len(self.unfolding), any(sign in ("<<", "<<-") for _, sign, _ in puts)
        st = self.at
        known = st.at_line
        out = self.got(where[1], words[i][0]) if not here else " ".join([self.got(x, y) for x, y in words[:i]] + [""])
        while True:
            x, y = words[i]
            said = known[text[x:y]]
            self.unfolding.append(text[x:y])
            out, i = out + said, i + 1
            if said[-1:] not in (" ", "\t") or i >= len(words) or text[slice(*words[i])] not in known or text[slice(*words[i])] in self.unfolding or \
                    "<" in text[y:words[i][0]] or ">" in text[y:words[i][0]]:                      # (a redirection stands between them)
                break
            out += " "
        out += self.got(y, where[2]) if not here else " ".join([""] + [self.got(x, y) for x, y in words[i:]])          # (the lines behind <<END stand elsewhere)

        def does(given: Input) -> None:
            now, st.aliases = st.aliases, known                     # (it is still the same line)
            try:
                self.handed(out, where, None)
            finally:
                st.aliases = {**now, **{one: held for one, held in st.aliases.items() if known.get(one) != held}} if st.aliases is not known else now
                st.at_line = known
            if self.another(unmarked(out)).lines_left:              # (alias a='if b; then': the text alone is no command)
                self.count[1] |= 1
        try:
            self.placed(puts if here else [], given, does)
        finally:
            del self.unfolding[count:]

    @staticmethod
    def one_by_one(argv: List[str], declares: str, later: List[Tuple[str, Optional[str], str, str]],
                   behind: List[int]) -> Tuple[List[Tuple[str, Optional[str], str, str]], bool]:
        """export $a b=2, where $a is b=1: the words of a declaration set their names one after another. `later`: those that are written out, each behind
        so many of `argv`. Gives the ones that still say something, and was one of them refused, as the name was readonly by then? A word of `argv`
        that says no more goes out of it"""
        seals = declares == "readonly" or any(re.match(r"-[A-Za-z]*r", one) for one in argv[1:])
        first: Dict[str, int] = {}                                  # behind how many words a name was given its first value
        for i, word in enumerate(argv[1:], 1):
            m = sets_word(word) if "=" in word else None
            if m is not None and not (seals and m.name in first):
                first[m.name] = i
        out: List[Tuple[str, Optional[str], str, str]] = []
        twice, names = False, set()                                 # type: bool, Set[str]
        for one, at in zip(later, behind):
            i = first.get(one[0], 0)
            if seals and (one[0] in names or i and i < at):
                twice = True
                continue
            if i and i < at and not seals:                          # (what the word before it said is gone, or this one is added to that)
                m = sets_word(argv[i])
                if one[2] != "=" or one[1] is not None or m is None or m.key is not None:
                    one = one[0], one[1], one[2], HIDDEN
                argv[i] = "--"
            names.add(one[0])
            out.append(one)
        return out, twice

    def simply_on(self, node: Node, given: Input, begin: int, argv: List[str], fronts: List[Tuple[int, int, Sets]],
                  only: bool, declares: str, void: int, named: List[str], last: Optional[str]) -> None:
        """The rest of a simple command, as its redirections hold"""
        _, words, puts, a, b = node
        st = self.at
        st.at_words = None
        srcs = self.texts_of_words
        if void:
            st.last = last
            if void == 1:
                self.has_a_function(declares)
            return self.ended(void == 2 and self.taken_aside(argv[1:]) and not any(one in st.fixed for one in named), void)
        if only or declares:
            st.last = last
            if declares and not self.takes_letters(declares, [unmarked(one) for one in argv[1:]]):
                return None
            self.outside = 0
            if declares:                                            # (also behind local a=$(false): that is a yes)
                self.ended(declares == "alias" or not any(self.is_readonly(argv, one) and not self.of_a_caller(argv, one) for one in named),
                           2 if _asked_kinds(argv) == "Aa" and self.from_on(53) else self.leaks(4))
                self.declaring(argv, declares, named, fronts)
            elif not st.ran or \
                    any(sign[:1] == "<" and fd in ("", "0") for fd, sign, _ in puts) and not self.reads_as("dash", "ash") and self.from_on(53):
                self.ended(True)                                    # (a=$(false) <file: from 5.3 on a yes to bash)
            st.sub = None
            if not words and any(sign[:1] == "<" for _, sign, _ in puts):                          # $(<file), and in a Dockerfile RUN <<END
                said = given.all()
                if self.lang == "docker":
                    self.handed(said, (begin, a, b), [])
                else:
                    self.say(HOLE if said is None else said)
            return

        def does() -> None:
            st.word_texts = self.words_as_names(srcs) if srcs else {}
            if not argv and st.ran:                                 # $(false), and nothing else: that is how it went
                st.sub = None
                return
            self.call(self.behind_a_list(argv, self.programs.get(a, a)), given, (begin, a, b))
            if isinstance(st.out, _Shut):                           # (echo a >&-: that does not go well, and others print nothing)
                self.ended(None)

        try:                                                        # (a=b $nothing: no command after all, and a stays b; in dash and ash also a=b eval c)
            self.fronted(fronts, not argv or self.stays_set(argv[0]), does, bool(argv) and argv[0] in _SPECIAL)
        finally:
            st.last = last                                          # (also behind a function, and behind eval: the last word of the call)

    def stays_set(self, name: str) -> bool:
        """a=b eval c: is a still b behind it? So it is behind each command that the standard calls special, to dash and busybox, and to bash in its standard mode"""
        return name in _SPECIAL if self.reads_as("dash", "ash") else name in _SPECIAL_BY_SH and self.by_the_book()

    def fronted(self, fronts: List[Tuple[int, int, Sets]], keeps: bool, then: Callable[[], None], special: bool = False) -> None:
        """a=b c=$a in front of a command: one after the other, and each sees those before it. `keeps`: and the names are so from then on"""
        self.at.fronts = False
        if not fronts:
            return then()
        st, text, names = self.at, self.text, _Names(True)
        if not keeps:
            names.takes = False
            st.own.append(names)
        before = {}                                                 # type: Dict[str, Was]
        try:
            for x, y, (name, key, how, at) in fronts:
                real = self.real(name)
                if real in st.fixed and not keeps and text[at:at + 1] != "(" and st.kind == "bash":
                    self.says(HIDDEN)                               # (a=$(b) c, where a is readonly: b is not run, c is, and $? is what it was. c is given
                    if special and self.by_the_book():              # nothing of it)
                        self.stops(None)
                    if self.by_the_book() and self.from_on(52):
                        raise Fails
                    if not self.by_the_book():
                        self.ends_by_e(st.code or 1)
                    continue
                if keeps and special and st.kind == "bash":
                    before.setdefault(real, st.was(real))
                if not keeps and real not in names:
                    names[real] = st.was(real)
                    if key is None:                                 # (a[1]=b c: the shell refuses that, and c is not given an a)
                        names.temp.add(real)
                if text[at:at + 1] == "(" and at < y:
                    if self.reads_as("dash", "ash"):                # (that is nothing to them)
                        self.stops()
                    if name not in st.fixed:
                        self.row(name, how, at)
                    if not keeps and real not in st.fixed:          # (a=(b) c: what c is given is a text)
                        st.rows.pop(real, None)
                        st.now[real] = text[at:y] if re.fullmatch(r"\([\w ]*\)", text[at:y]) else HIDDEN
                        st.exported[real] = True
                    continue
                held, asked = {one: dict.get(st.now, one) for one in names}, st.asked
                said = self.one_word(at, y, VALUE) if at < y else ""
                self.keeps_secret(name, at, y, said, st.asked == asked)
                for one, old in held.items():                       # (a=1 b=$((a=2)) c: that a is 2 also behind the command)
                    if dict.get(st.now, one) != old:
                        names[one] = st.was(one)
                self.note(x, y, text[x:at] + said)
                if not keeps and key is None:
                    st.exported[real] = True
                if key is not None and not keeps and self.by_the_book():
                    self.says(HIDDEN)
                    if special:
                        self.stops(None)
                    if self.from_on(52):
                        raise Fails
                elif real in st.fixed and not keeps:
                    self.says(HIDDEN)
                    if key is None:
                        self.assign(name, key, how, said, "")
                elif key is None or keeps:                          # (a[1]=b c: the shell refuses that)
                    if key is None and not keeps and dict.get(st.rows, real) is not None:           # (a=b c, where a is a list: c is given a text of
                        first = self.held(real) if how != "=" else None                             # that name, and the list is not seen there)
                        if how != "=" and "i" in st.traits.get(real, ""):                            # (a+=5 c, where a is a list of numbers: bash ends)
                            if self.from_on(52):
                                self.says(HIDDEN)
                                self.stops(1)
                            first, said, how = None, HIDDEN, "="
                        st.rows.pop(real, None)
                        st.now[real] = first[0] if first else ""
                    if how == "=":
                        st.traits.pop(real, None)
                    self.assign(name, key, how, said, "")
            st.fronts = not keeps
            then()
        except Leave as e:
            if not keeps:
                self.takes_along(e, names, False)
            elif e.kind == "exit" and self.puts_back(e):
                e.held = {**before, **e.held}
            raise
        finally:
            st.fronts = False                                       # (it is for a function that this very command calls)
            if not keeps:
                self.goes_back(st.own.pop(), None)

    def kinds_of_global(self, argv: List[str], name: str, does: Callable[[], Any]) -> None:
        """declare -g a=b: the a outside of all functions"""
        st = self.at
        scope = next((one for one in st.own if name in one), None)
        now = st.was(name)
        if scope is not None:
            st.again(name, scope[name])
        try:
            self.kinds(argv, name)
            does()
        finally:
            if scope is not None:
                scope[name] = st.was(name)
                st.again(name, now)

    def declaring(self, argv: List[str], declares: str, named: List[str],
                  fronts: List[Tuple[int, int, Sets]]) -> None:
        """export "a=b", local a, readonly a: what the words of a declaration do. `named`: the names that it has set by now. `fronts`: what stands
        in front of it"""
        st = self.at
        st.stays = frozenset()
        if not named:
            self.went_out = []
        if fronts:
            keeps = self.stays_set(declares)                        # (a=b export c: there a stays b)
            some: List[Tuple[str, str]] = []
            self.fronted(fronts, keeps, lambda: some.extend((one, st.now[one]) for one in dict.fromkeys(m[0] for _, _, m in fronts) if one in st.now))
            st.stays = frozenset(one for one, _ in some)
            for one, said in some if not keeps and declares in ("export", "readonly", "local") else ():
                if one in argv[1:]:                                 # (a=b export a: here too, that one)
                    self.declared(argv, declares, one, None, "=", said)
                    named.append(one)
        for one in named if declares == "export" else ():           # (export a=b: set by now)
            self.passes_on(argv, declares, one)
        if _shows(declares, [unmarked(one) for one in argv[1:]], len(named)):
            own = declares not in ("export", "alias") or bool(st.running) or bool(st.aliases) or _GIVES_A_LIST_RE.search(self.text) is not None
            self.say(HIDDEN if own else HOLE)                       # declare -p a, alias a: what they print is not followed. (Where the script itself
            self.ended(None)                                        # exports nothing, and has no alias, they can only list what nobody here knows)
            letters = "".join(one[1:] for one in argv[1:] if re.fullmatch(r"-[A-Za-z]+", one))
            if declares in ("declare", "typeset", "local") and re.search(r"[pfF]", letters):       # (declare -p a, declare -f b: they change nothing)
                some = [one for one in argv[1:] if one[:1] not in ("-", "+")]
                if "x" in letters and "p" not in letters:           # declare -fx a: the function a
                    st.exported.update((one + "()", True) for one in some if self.function(one) is not None)
                if some and all(self.function(one) is not None if re.search(r"[fF]", letters) else one in st.rows or bool(self.held(one)) for one in some):
                    self.ended(True)
                return
        if declares in ("export", "readonly") and any(re.fullmatch(r"-[a-z]*f[a-z]*", one) for one in argv[1:]):              # export -f a: the function a
            some = [one for one in argv[1:] if one[:1] != "-"]
            missing = [one for one in some if self.function(one) is None]
            if declares == "export":
                st.exported.update((one + "()", not _has(argv, "n")) for one in some if one not in missing)
            return self.ended(None if any(one not in st.gone for one in missing) else not missing)
        seals, done = declares == "readonly" or any(re.match(r"-[A-Za-z]*r", one) for one in argv[1:]), set()                                      # type: bool, Set[str]
        for word in argv[1:]:                                       # declare "a[1]=b", export "$n=b": what the word comes to sets the name
            if declares == "alias":                                 # alias ..='cd ..': (nearly) any name is one for an alias
                name, _, said = word[1:].partition("=")
                if word[:1] == "=" or "=" in word[1:] and _NO_ALIAS_RE.search(word[:1] + name) and not self.reads_as("dash", "ash"):
                    self.says(HIDDEN)
                    self.ended(False, 1)
                elif "=" in word[1:]:
                    self.assign(word[:1] + name, None, "=", said, "alias")
                continue
            m2 = sets_word(word)
            if m2 is None:
                if _NO_NAME_RE.match(word):                         # (export 1a=2: "not a valid identifier", and the others are set)
                    self.ended(False, self.leaks(4) if declares not in ("export", "readonly") else self.leaks(7) if self.by_the_book() and self.from_on(53) else 1)
                    if declares in ("export", "readonly") and self.ends_by_the_book() and self.from_on(53):
                        self.stops(self.leaks(7))
                    if self.reads_as("dash", "ash"):
                        self.stops()
                continue
            if seals and m2.name in done:
                self.says(HIDDEN)
                self.refuses(m2.name, True, self.outside == 1, declares)
                self.ended(False, 1)
                continue
            done.add(m2.name)
            if not self.of_a_caller(argv, m2.name) and self.refuses(m2.name, False, self.outside == 1, declares):
                self.ended(False, 2 if _asked_kinds(argv) == "Aa" and self.from_on(53) else 1)
                self.passes_on(argv, declares, m2.name)
                continue
            try:
                self.declared(argv, declares, m2.name, m2.key, m2.how, m2.said)
                if declares == "export":
                    self.passes_on(argv, declares, m2.name)
            except NoPlace as e:
                self.says(HIDDEN)
                self.ended(False, e.args[0] if e.args else 1)
            named.append(m2.name)
        if declares == "local" and "-" in argv[1:] and st.set_before and st.set_before[-1] is None:
            st.set_before[-1] = dict(st.opts)                       # local -: how the shell is set comes back as the function ends
        for name in argv[1:] if declares == "export" else ():
            if _NAME_RE.fullmatch(name):
                self.passes_on(argv, declares, name)
        front = True                                                # (letters stand in front of the names)
        for name in argv[1:] if declares in ("local", "declare", "typeset") else ():
            if not _NAME_RE.fullmatch(name) or name in named:
                if declares == "local" and self.not_a_name(name):
                    if self.reads_as("dash", "ash"):
                        self.says(HIDDEN)                           # (local -r a: "-r: bad variable name")
                        self.stops()
                    front = front and name[:1] in ("-", "+") and len(name) > 1
                    if not front:                                   # (local "", local a -r)
                        self.says(HIDDEN)
                        self.ended(False, 1)
                front = front and name[:1] in ("-", "+") and name != "--"
                continue
            front = False
            if self.is_readonly(argv, name) and not self.of_a_caller(argv, name):
                self.passes_on(argv, declares, name)
                code = 0 if self.may_stay_readonly(argv, name) else self.stays_readonly(argv, name)
                if code:
                    self.ended(False, code)
                continue
            if _asked_kinds(argv) == "Aa" and self.from_on(53):
                self.ended(False, 2)
                continue
            if any(re.match(r"-[A-Za-z]*n", one) for one in argv[1:]):          # declare -n a, and a=b says later for which: not followed
                self.count[1] |= 1
                continue
            try:
                if _has(argv, "g"):
                    self.kinds_of_global(argv, name, lambda name=name: self.made_array(argv, name, False))                 # type: ignore[misc]
                    continue
                st.local(name, not (name in st.now and self.reads_as("dash")))                     # local a: a name of its own, and none is set
                st.bare.update([name] * (not st.in_function))
                self.kinds(argv, name)
                self.made_array(argv, name, st.in_function)         # (local a=5; declare -a a: the 5 is gone)
            except NoPlace as e:
                self.says(HIDDEN)
                self.ended(False, e.args[0] if e.args else 1)
        if declares == "readonly" or declares in ("declare", "typeset", "local", "export") and any(re.match(r"-[A-Za-z]*r", one) for one in argv[1:]):
            for name in dict.fromkeys(named + [name for name in argv[1:] if _NAME_RE.fullmatch(name)]):
                if _has(argv, "g") or name in self.went_out:
                    self.kinds_of_global([""], name, lambda name=name: st.fixed.add(self.real(name)))   # type: ignore[misc]
                else:
                    st.fixed.add(name)
                    self.goes_out(name, declares)

    def stays_readonly(self, argv: List[str], name: str) -> int:
        """declare -a a, local a, declare +i a: what a declaration says of a readonly name. 0: it takes that, and nothing changes"""
        asked, back = _asked_kinds(argv), _asked_kinds(argv, "+")
        if asked == "Aa" and self.from_on(53):
            return 2
        if self.at.in_function and not _has(argv, "g"):             # (a name of its own is what the function wants there)
            return 1
        if any(re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*|[+][A-Za-z]*r[A-Za-z]*", one) for one in argv[1:]):
            return 1
        if not any(re.fullmatch(r"[-+][A-Za-z]*[aAiluc][A-Za-z]*", one) for one in argv[1:]) or not self.from_on(53):
            held = self.at.rows.get(name)                           # (older ones say no only where it is an array of the other kind)
            keyed = self.is_keyed(name)
            return int(held is not None and (("a" if keyed else "A") in asked or ("A" if keyed else "a") in back))
        return 1

    def gives(self, name: str, key: Optional[str], value: str) -> bool:
        """read 'a[1]', printf -v 'a[1]': an item is given a value. Where there is no such place, that is a no and no more"""
        try:
            self.assign(name, key and self.out_of_text(name, key), "=", value, "")
            return True
        except NoPlace:
            self.says(HIDDEN)
            return False

    def assign(self, name: str, key: Optional[str], how: str, value: str, declares: str) -> None:
        """a=curl, a+=rl, a[0]=curl"""
        st = self.at
        if declares == "alias":
            self.aliases[name] = [value]                            # (for the lines of the file; in a run it counts where it is one: at_line)
            st.aliases = {**st.aliases, name: value}
            before = self.not_taken[0]
            self.aside(value, st.doing)
            self.not_taken[0] = before                              # (alias a="curl b |": on its own that is no line, and no shell reads it on its own)
            return None
        if self.refuses(name, declared=declares if declares in ("declare", "typeset", "local") else ""):                           # (it stays what it is)
            return self.ended(False)
        if name in ("FUNCNAME", "PIPESTATUS", "GROUPS", "DIRSTACK"):                                # (the shell says what they are, and a=b for them does nothing)
            if self.reads_as("dash", "ash"):
                st.now[name] = value
            elif name == "PIPESTATUS":                              # (but for this one, until the next command ends)
                st.haunted.add(name)
            return None
        if (how == "+=" or key is not None) and self.reads_as("dash", "ash"):
            return self.ended(False, 127)                           # (a+=b, a[1]=b: no more than a word there, and there is no such program)
        if name == "BASH_ARGV0" and not self.reads_as("dash", "ash"):                              # BASH_ARGV0=a: $0 is a
            st.zero = value if key is None and how == "=" else None
            return None
        if declares in ("local", "declare", "typeset"):
            st.local(name, key is None)                             # (a name of its own, and no array)
        if st.refs:
            name = self.real(name)
            if name in st.fixed:
                return self.ended(False)
        whole = bool(st.traits) and "i" in st.traits.get(name, "")  # declare -i a: what it is given is a sum, and a+=1 adds
        if whole:
            value = self.whole(value)
        if key is not None:
            at = self.index(name, key, True, True)                  # (a[-9]=x: the shell refuses it)
            if name in st.now and name not in st.rows:              # (what it was is the first item)
                st.rows[name] = {"0": [st.now.pop(name)]}
            old = (st.rows.get(name, {}).get(at) or [""])[0] if how == "+=" else ""
            self.put(name, at, [self.whole("(%s)+(%s)" % (old or "0", value)) if whole and how == "+=" else old + value])
            return self.told_by_table(name) if name in TABLES_OF_BASH else None
        if how == "+=":
            old = (self.held(name) or [""])[0]
            value = self.whole("(%s)+(%s)" % (old or "0", value)) if whole else old + value
        value = value if len(value) <= LONGEST else HIDDEN
        self.count[0] += len(value) >> 4
        if (st.loose > 0 or st.otherwise > 0) and not st.loops and not st.alone:                      # (a branch that only a guess leads into, or one beside it:
            # nobody says that it is taken)
            old = st.now.get(name, value)
            if old != value:
                if st.held_fast is None:
                    self.gave_way(name, old, value)
                elif st.held_fast.get(name) == old:                 # (the run in which this one stays)
                    return None
        if name in _READ_LATER:
            self.later(name, value)
        st.named(name, value)
        if not st.loops and not st.alone:
            self.keep(name, value)

    def keeps_secret(self, name: str, a: int, b: int, said: str, sure: bool) -> None:
        """password="$a$b": that is written there when it is made of constants. (Not password="${1:-b}", where everyone sees the b. `sure`: no name was
        asked for that nobody has set)"""
        if sure and len(said) >= 6 and (a, b) not in self.secrets and SECRET_NAME_RE.search(name) is not None and HOLE not in said and HIDDEN not in said and \
                BROUGHT not in said and not self.quiet and not self.reads_there(a, b):
            self.secrets[a, b] = jh_filters.as_written(unparted(unmarked(said)))

    def later(self, name: str, value: str) -> None:
        """PROMPT_COMMAND=a: a shell that someone types into runs that before each line. PS1=a, BASH_ENV=a: it works out what is in it"""
        if name == "PROMPT_COMMAND":
            self.aside(value, self.at.doing)
        else:
            self.passed_by(unmarked(value), True)

    def may_not_open(self, special: bool = False, reads: bool = False) -> None:
        """A file that the script did not write, a number that it did not open, a folder that can be missing: whether a shell can open that, nobody
        knows. The runs that open none of them do not run the command. (A special command of the shell would end dash and ash there, and nothing
        would be left to follow: to them it counts as opened, but in a shell of its own, which is what ends then)"""
        st = self.at
        st.worlds.add("closed")
        st.doubted.add(reads)                                       # (`reads`: a file that the script did not write. Where it writes others, that one alone
        if len(st.doubted) > 1:                                     # can be missing)
            st.worlds.add("missing")
        if not (st.world.opens and (st.world.finds or not reads)) and not (special and not st.alone and not st.guarded and self.reads_as("dash", "ash")):
            self.says(HIDDEN)
            raise NotOpened

    def redirected(self, puts: List[Any], given: Input, kept: Dict[str, Any], special: bool = False) -> Input:
        """Do these redirections, one after the other: what stands on the input then. (Whoever calls this puts the rest back.) `kept`: the numbers as
        they are to be afterwards: what {a}>file opens stays open"""
        st = self.at
        for fd, sign, what in puts:
            n = str(int(fd)) if jh_sed.plain_digits(fd) else "0" if sign[0] == "<" else "1"
            both = not fd and what is not None and sign in ("&>", "&>>", ">&")
            if sign[1:2] == "&" and what is not None:               # 2>& "$n", <& "$n"; but >& a is &> a
                said = self.one_word(*what)
                if re.fullmatch(r"\d+-?|-", said) or HOLE in said or HIDDEN in said or BROUGHT in said:
                    sign, what, both = sign + said, None, False
                else:
                    if self.reads_as("dash"):
                        self.stops()
                    if not both:                                    # ("ambiguous redirect": the command is not run)
                        self.says(HIDDEN)
                        raise NotOpened
            if fd[:1] == "{":                                       # {a}>file: the shell opens it by the next number that is free, from 10 on
                name = self.real(fd[1:-1])
                if what is None and sign[2:] == "-":
                    for held in (st.fds, kept):
                        held.pop(st.now.get(name, ""), None)
                    continue
                n = next((str(i) for i in range(10, 250) if str(i) not in st.fds), "250")
                if name in st.fixed:
                    continue
                st.rows.pop(name, None)
                st.named(name, n)
            to: Any = None
            if sign == "<<":
                try:
                    if not what.whole and st.guess is not None and self.lang != "docker":
                        if "$(" in what.text and self.reads_as("bash") and not self.from_on(52):                   # (that one runs a $(a that nobody closes)
                            self.count[1] |= 1
                        self.leaves_out()                           # (${a, and no more)
                    to = Input(what.text if what.plain else self.lines_of(what.text, what.rows, what.tabs))
                except (Fails, Leave) as e:
                    if isinstance(e, Unread):                       # ($(fi): bash finds that out when it comes there, and the others read no line of it)
                        if self.reads_as("dash", "ash"):
                            raise
                        self.leaves_out()
                    if not self.reads_as("dash", "ash"):
                        raise
                    self.says(HIDDEN)                               # (to them that is a file that cannot be opened)
                    raise NotOpened from None
                if what.open and to.text and self.reads_as("dash", "ash"):                         # (bash puts one there)
                    to.text = to.text[:-1]
                if what.joined and to.text and not self.reads_as("dash", "ash"):
                    to.text += "\n"
                if not what.plain and SIGNS_RE.search(what.text) is not None:
                    self.offered_lines(what, to.text or "")
            elif what is None:                                      # 3>&1, 1>&3-, 3>&-
                m = sign[2:].rstrip("-")
                if not m:
                    to = Input("") if n == "0" else _Shut()
                    if n not in ("0", "1", "2"):
                        st.fds.pop(n, None)
                        continue
                elif m in ("0", "1", "2"):
                    to = given if m == "0" else st.out if m == "1" else st.err
                elif m in st.fds:
                    to = st.fds.pop(m) if sign[-1] == "-" else st.fds[m]
                elif n in ("1", "2"):                               # >&3: where that goes, nobody knows: it can be here
                    self.may_not_open(special)                      # (and whether whoever called the script opened it)
                    self.say(HIDDEN if HIDDEN in m else HOLE)
                elif n != "0":
                    self.may_not_open(special)
                    st.fds.pop(n, None)
                    continue
                else:
                    self.may_not_open(special)
                    to = Input(HIDDEN if HIDDEN in m else None)
            else:
                a, b = what
                if sign != "<<<" and st.files.any() and _SIGNS_IN_IT_RE.search(self.text, a, b) and not self.reads_as("dash", "ash") and not self.by_the_book():
                    names = self.words_at(a, b)                     # (>*.txt: to bash alone that is the one file that fits)
                    if len(names) != 1:
                        self.says(HIDDEN)
                        raise NotOpened
                    said = names[0]
                else:
                    said = self.one_word(a, b, VALUE if sign == "<<<" else 1, colons=False if sign == "<<<" and "~" in self.text[a:b] and self.reads_as("ash") else None)
                if sign == "<<<":
                    to = Input(said + "\n")
                elif not said and "$" not in self.text[a:b] and "`" not in self.text[a:b]:        # < "", > '': no file of that name, to every shell. (A
                    self.says(HIDDEN)                               # name that a run takes for empty is no such word: nobody knows what is in it)
                    raise NotOpened
                elif sign == "<>" and said[:5] != "/dev/" and said[:6] != "/proc/" and not self.has_no_place(said):
                    if self.is_missing(said) or self.leads_to(said) not in st.files:
                        self.may_not_open(special)                  # (it is made then)
                    pieces = self.target(said, ">>", a, b)
                    to = Input(None) if pieces is None else _BothWays(pieces)
                elif self.is_missing(said) if sign[0] == "<" else self.has_no_place(said):          # (certain, and not only possible)
                    self.says(HIDDEN)
                    raise NotOpened
                elif sign[0] == "<":
                    to = self.source(said, given, a, b)
                    if to is not given and to.text is None and said[:5] != "/dev/" and said[:6] != "/proc/":
                        self.may_not_open(special, True)            # (a file that the script did not write: whether it is there, nobody knows)
                else:
                    if said[:5] != "/dev/" and said[:6] != "/proc/" and _HANDS_ON_RE.search(self.text, a, b) is None:
                        self.may_not_open(special)                  # (its folder can be missing, it can be one that nobody may write)
                    to = self.target(said, sign, a, b)
                    if to is not None and ">>" not in sign:
                        st.overs += (to,)
            if n == "0":
                given = to if isinstance(to, Input) else Input(None)
            elif n in ("1", "2"):
                to = None if isinstance(to, Input) and not isinstance(to, _BothWays) else to
                st.out = to if n == "1" or both else st.out
                st.err = to if n == "2" or both else st.err
            else:
                st.fds[n] = to
                if fd[:1] == "{":
                    kept[n] = to
        return given

    def has_no_place(self, name: str) -> bool:
        """Is it certain that no file can be written there: that is a folder, or its folder is not there?"""
        files = self.at.files
        if not (files.gone or files.folders or files.alone) or any(mark in name for mark in (HOLE, HIDDEN, BROUGHT)) or self.at.strays:
            return False
        self.count[0] += (len(files) + len(files.folders)) >> 3
        path = self.leads_to(name)
        return files.kind(path) in ("d", "l") or (files.kind(posixpath.dirname(path)) in ("-", "f") or ".." in name and not files.passes(self.at.cwd, name)) and \
            not self.on_kept()

    def source(self, name: str, given: Input, a: int = 0, b: int = 0) -> Input:
        """<file"""
        if name in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"):
            return given
        m = _FD_RE.match(name)
        held = self.at.fds.get(m.group(1)) if m else None
        if isinstance(held, Input):
            return held
        if "$" in self.text[a:b] or "`" in self.text[a:b]:          # (< $HOME/a, and < $a behind a=$HOME)
            name = self.as_known(self.as_file_name(self.text[a:b]), name) or name
        text = "" if name == "/dev/null" else self.file(name, self.as_file_name(self.text[a:b]) or "" if "$" in self.text[a:b] and self.at.files.by_text else "")
        pieces = self.at.files.get(self.leads_to(name))
        return Input(None, _Live(pieces)) if pieces and pieces[0] == text and len(pieces) == 1 else Input(text)

    def target(self, name: str, sign: str, a: int, b: int, said_as: str = "") -> Optional[List[str]]:
        """>file: the pieces that are to be written there; None: nowhere that anybody reads. `said_as`: the text that names the file, where it is
        not the word that stands there"""
        st, m = self.at, _FD_RE.match(name)
        if _HANDS_ON_RE.search(self.text, a, b):
            return self.opens("%env", True)
        if name in ("/dev/stdout", "/dev/fd/1", "/proc/self/fd/1") or name in _ERR_FILES:
            return st.err if name in _ERR_FILES else st.out
        if m or name[:5] == "/dev/" and name not in st.files:
            held = st.fds.get(m.group(1)) if m else None
            return held if isinstance(held, list) else st.files.get(name)
        if BROUGHT in name:
            return None
        if b > a and ("$" in self.text[a:b] or "`" in self.text[a:b]):
            said_as = self.as_file_name(self.text[a:b]) or ""
        home = self.as_known(said_as, name) if said_as else None
        if home is not None:
            name, said_as = home, ""
        name = self.meant(name)
        if sign in (">", "&>", ">&") and st.opts.get("C", False) is not False and (
                self.kept_name(said_as) in st.files or bool(name.strip(HOLE)) and self.leads_to(name) in st.files):
            if st.opts["C"] is None:
                return None
            self.says(HIDDEN)                                       # (set -C: one that is there is not written anew, and the command is not run)
            raise NotOpened
        if not name.strip(HOLE):                                    # (a file that nobody knows: kept by the text that names it, for whoever reads it by that)
            return self.kept_as(said_as, ">>" in sign, None)
        return self.kept_as(said_as, ">>" in sign, self.opens(name, ">>" in sign))

    def to_next_steps(self) -> None:
        """What a workflow hands on to its next steps: echo "a=b" >> $GITHUB_ENV"""
        said = "".join(self.at.files.pop("%env", ()))
        for m in re.finditer(r"(?m)^([A-Za-z_][\w-]*)(?:=(.*)|<<(.*)\n((?:.*\n)*?)\3)$", said):
            self.file_says(m.group(1), m.group(2) if m.group(3) is None else m.group(4).rstrip("\n"))

    def handles(self, name: str, args: List[str]) -> Optional[bool]:
        """rm a, mv a b, cp a b, ln -s a b, install -m 755 a b, mkdir, touch, chmod: what becomes of the files. None: whether it goes well, the machine
        knows; False: it cannot"""
        st, files = self.at, self.at.files
        stays = st.world.keeps or st.guess is None and st.loose > 0
        self.count[0] += (len(files) + len(files.folders) + sum(map(len, args)) >> 3) + len(args)
        names = [one for one in args if one[:1] != "-"]

        def opens(path: str) -> List[str]:                          # (from where the script began)
            cwd, st.cwd = st.cwd, ""
            try:
                return self.opens(path, False)
            finally:
                st.cwd = cwd
        if name in ("cp", "install") and len(names) == 2 and names[1] in ("/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"):
            text = self.file(names[0])
            self.say(HOLE if text is None else text)
            return None if text is None else True
        said_as = [self.kept_name(one) for one in self.file_names_of(names)] if st.word_texts else [None] * len(names)
        held = None
        if name in ("cp", "mv", "ln", "install") and len(names) == 2 and (said_as[0] in files or said_as[1] is not None):
            held = self.file(names[0])                              # (a name that nobody can follow: kept by the text that names it)
        if name not in ("rmdir", "mkdir", "mkfifo"):
            reads = [] if name not in ("cp", "mv", "ln", "install") else names if any(re.match("-[a-zA-Z]*t|--target", one) for one in args) else names[:-1]
            for i, one in enumerate(args):
                args = args if i else list(args)
                args[i] = one if one[:1] == "-" else self.meant(one)
                if args[i] == one and one in reads and not self.is_missing(one):
                    args[i] = self.meant(one, True)
                    stays = stays or args[i] != one
        try:
            if name in ("rm", "unlink", "rmdir"):
                strokes = name == "rm" and any(one[-1:] == "/" and files.kind(self.leads_to(one.rstrip("/"))) == "f" for one in args)
                went = jh_tree.removed(files, st.cwd, name, args, stays, strokes and self.by_tools(lambda: jh_sed.of("box")))
            elif name in ("mkdir", "touch", "chmod", "mkfifo"):
                went = {"mkdir": jh_tree.made, "touch": jh_tree.touched, "chmod": jh_tree.modes, "mkfifo": jh_tree.pipes}[name](files, st.cwd, args)
            else:
                went = jh_tree.moved(files, st.cwd, name, args, self.file, opens, stays)
        except jh_tree.NotSaid:                                     # (an option that is not followed)
            went = None
            for one in names:
                files.doubts(self.path(one))
            if name not in ("rm", "rmdir", "mkdir", "touch", "chmod", "mkfifo") and len(names) > 1 and any(self.file(one) is not None for one in names[:-1]):
                self.opens(names[-1], False)[:] = [HIDDEN]
        for one in said_as if name in ("rm", "unlink") and not stays else said_as[:1] if name == "mv" and not stays else ():
            if one in files:
                files.once[one] = files.pop(one)
                files.by_text -= 1
        if held is not None and said_as[1] is not None:
            to = self.kept_as(self.text_of_word(names[1], True), False, None)
            if to is not None:
                list.append(to, held)
        return went

    def has_files(self, args: List[str]) -> bool:
        """Is there anything of the script for ls and find to see, as far as this run goes?"""
        st, files = self.at, self.at.files
        if not (files.any() or files.gone):
            return False
        if st.strays:                                               # (behind cd a, and nobody knows whether there is such a folder)
            st.asked += 1
            if st.guess is False:
                return False
        self.count[0] += (len(files) + len(files.folders)) * (1 + len(args)) >> 2
        return True

    def lists(self, args: List[str]) -> bool:
        """ls: the names of what the script made. False: that is not known here"""
        st, files = self.at, self.at.files
        if not self.has_files(args):
            return False
        try:
            some = self.by_tools(lambda: jh_tree.listed(files, st.cwd, args, jh_sed.of("box")))
        except jh_tree.Outside:
            if not files.more and not files.tails:
                return False
            self.say(HIDDEN)                                        # (or those that were too many to be followed)
            self.ended(None)
            return True
        except jh_tree.NotSaid:
            self.say(HIDDEN if files.any() else HOLE)               # (more than names: the names are in there)
            self.ended(None)
            return True
        if not files.stands_for(some.looked):                       # (what else is in a folder, nobody knows)
            st.asked += 1
            if st.guess is False:
                return False
        if files.gone:
            self.on_kept()
        if some.missing:
            self.says(HIDDEN)
        others = files.unfollowed("*")
        st.asked += others != []
        self.say("".join(one + "\n" for one in [*some.lines, *(others if st.guess is not False else ())]))
        self.ended(not some.missing, 1 if not some.missing or self.by_tools(lambda: jh_sed.of("box")) else 2)
        return True

    def finds(self, args: List[str], where: Tuple[int, int, int]) -> bool:
        """find: the names of what the script made, and what becomes of them. False: it finds what is none of the script's (too)"""
        st, files = self.at, self.at.files
        ends: List[Optional[int]] = []                              # how -delete went, and the commands with many names
        turns, others = [0], [False]

        def unsure() -> bool:
            st.asked += 1
            return st.guess is not False

        def goes_in(looked: Set[str]) -> None:                      # (what else is in a folder, nobody knows)
            others[0] = not files.stands_for(looked) and not unsure()

        def does(steps: List[jh_tree.Step]) -> Optional[bool]:
            went: Optional[bool] = True
            for one in steps:
                if one.what == "say":
                    if not others[0]:
                        self.say(one.said)
                    went = True
                elif one.what == "away":
                    went = self.handles("rmdir" if one.said == "d" else "rm", ["--", one.name])
                    ends.append(0 if went else 1 if went is False else None)
                else:
                    turns[0] += 1
                    if turns[0] > _FEW_TURNS:
                        if turns[0] == _FEW_TURNS + 1:              # (what it prints is not known from there on)
                            self.say(HIDDEN)
                        self.not_followed([one.name])
                        went = None
                        continue
                    was = st.cwd
                    if one.said[-3:] == "dir":                      # -execdir: it stands in the folder of the file
                        st.cwd = jh_tree.placed(was, posixpath.dirname(one.name.rstrip("/")) or ".")
                    try:
                        code = self.runs_row(list(one.words), where)
                    finally:
                        st.cwd = was
                    went = None if code is None else not code
                    if one.said == "+":
                        ends.append(code)
            return went

        def blind() -> bool:                                        # (more than names, or in an order that not every machine keeps: the names are in there)
            self.say(HIDDEN if files.any() else HOLE)
            for row in jh_tree.with_names(args):
                self.runs_row([one.replace("{}", HIDDEN) for one in row], where)
            return self.ended(None) is None

        if not self.has_files(args):
            return False
        try:
            found = jh_tree.sought(files, st.cwd, args, jh_tree.Asks(self.names_like, does, unsure, lambda: self.by_tools(lambda: jh_sed.of("box")), goes_in, st.world.keeps, files.unfollowed("*")))
        except jh_tree.Refused:
            self.says(HIDDEN)
            return self.ended(False) is None
        except jh_tree.Outside:                                     # (or those that were too many to be followed)
            return bool(files.more or files.tails) and blind()
        except jh_tree.NotSaid:
            return blind()
        if files.gone:
            self.on_kept()
        if found.in_doubt and self.on_kept() and found.in_doubt > 2:                                # (which comes first in a folder: a find takes them as they lie on the disk)
            return blind()
        if found.elsewhere and not unsure():                        # (and one of the folders is none of the script's)
            self.say(HOLE)
        does(found.steps)
        if others[0]:
            return False
        if found.missing:
            self.says(HIDDEN)
        self.ended(False if found.missing or any(ends) else None if None in ends else True)
        return True

    def runs_row(self, row: List[str], where: Tuple[int, int, int]) -> Optional[int]:
        """xargs, and find -exec: one command, put together of words that were given. Its status; None: nobody can say"""
        st = self.at
        self.call(row, Input(None), where, 2)
        code = None if st.went is None else 0 if st.went else st.code
        said = self.another(" ".join("'%s'" % unmarked(one).replace("'", "'\\''") for one in row)).telling()
        if said:
            self.tells(where, said)
        else:                                                       # (and a key that it puts together: echo <half> | xargs -I{} tool --token {}<half>)
            row_text = " ".join(unmarked(one) for one in row)
            self.count[0] += 1 + (len(row_text) >> 6)
            if kinds_in(row_text) & 4:
                self.tells(where, row_text)
        return code

    def by_path(self, name: str) -> Tuple[Optional[str], bool]:
        """Where PATH leads a shell that looks for a program of this name: to a file of the script; and is it certain that there is none of the usual
        folders in it, nor one that nobody knows?"""
        st, files = self.at, self.at.files
        held = st.now.get("PATH")
        if held is None:
            return None, False
        known = True
        self.count[0] += len(held) >> 4
        for folder in held.split(":"):
            if any(mark in folder for mark in (HOLE, HIDDEN, BROUGHT)):                             # ("$PWD/a": it ends in the name of a folder of the script)
                known = False
                end = unmarked(folder).strip("/")
                some = [one for one in files if end and one == end + "/" + name] if folder[-1:] not in (HOLE, HIDDEN, BROUGHT) else []
                if some and files.runs.get(some[0], False) is not False:
                    st.asked += 1
                    if st.guess is not False:
                        return some[0], False
                continue
            path = self.leads_to((folder or ".") + "/" + name)
            if files.like(path) == "f" and files.runs.get(path, False) is not False:
                return path, False
            known = known and _PROGRAM_RE.match(folder + "/") is None
        return None, known

    def started(self, said: str, name: str) -> Tuple[Optional[str], int]:
        """What stands in a file of the script that is run as a program: ./a, or a where PATH leads there. And where no shell starts it, the status: 127
        there is none, 126 it may not be started"""
        st, files = self.at, self.at.files
        if self.kept_name(self.text_of_word(said)) in files:
            return self.script_in(said), 0
        if "/" not in name:
            path, none = self.by_path(name) if files or "PATH" in st.now else (None, False)
            if path is not None:
                return self.script_in(path if path[:1] == "/" or not st.cwd else posixpath.relpath(path, st.cwd)), 0
            if none and name not in _OWN and not self.reads_as("ash"):                             # (no folder with programs in it: as good as certain)
                st.asked += 1
                if st.guess is False:
                    return None, 127
            return (self.script_in(said), 0) if self.leads_to(name) in files and self.on_kept() else (None, 0)
        if not (files.any() or files.gone):
            return None, 0
        path = self.leads_to(name)
        if any(mark in said for mark in (HOLE, HIDDEN, BROUGHT)) or st.strays:
            return (self.script_in(said), 0) if path in files or _PROGRAM_RE.match(name) is None else (None, 0)
        kind = files.kind(path)
        if kind == "-" and not self.on_kept():
            above = files.kind(files.real(self.path(posixpath.dirname(name))))
            return None, 126 if above == "f" and not self.reads_as("dash", "ash") else 127          # (a/b, and a is a file)
        if kind in ("d", "l"):                                      # (a link that leads to itself)
            return None, 127 if kind == "l" and self.reads_as("dash", "ash") else 126
        if files.like(path) == "f":
            runs = files.runs.get(path, False)
            if runs is None:
                st.asked += 1
                runs = st.guess is not False
            return (self.script_in(said), 0) if runs or self.on_kept() else (None, 126)
        return (self.script_in(said), 0) if files and _PROGRAM_RE.match(name) is None else (None, 0)

    def call(self, argv: List[str], given: Input, where: Tuple[int, int, int], outside: int = 0) -> None:
        """What a program, a function or a command of the shell itself does. `outside`: 1 behind command and builtin, 2 behind env, sudo, exec and the like, or
        where another program runs it (xargs, find), 3 behind busybox"""
        st = self.at
        if argv and argv[0] == "builtin" and self.reads_as("dash", "ash"):
            self.says(HIDDEN)
            return self.ended(False, 127)
        front, execs, built, called = unmarked(argv[0]) if argv else "", False, False, None        # type: str, bool, bool, Optional[str]
        far, lists, sends, by_command, guessed, first = False, False, st.sends, False, False, ""
        lost, at_once = None, False                                 # (exec a: what was trapped at EXIT, and is it a that takes the place of the shell?)
        refused, last, ends = None, "", False                       # type: Optional[Tuple[Optional[int]]], str, bool
        while not (front in _BEFORE and front in self.functions and self.function(front) is not None and not outside):     # (sudo() { "$@"; }: a function)
            while len(argv) > 1 and argv[0] and not argv[0].strip(HOLE) and argv[1][:1] != "-" and not ADDRESS_RE.match(unmarked(argv[1])):
                argv, guessed = argv[1:], True                      # $SUDO sh: whatever stands in front, a command follows
            split = _split_place(argv)
            if split is not None:                                   # env -S "a b" c: env a b c
                at, said_, rest = split
                some = _split_by_env(unmarked(said_)) if HOLE not in said_ and HIDDEN not in said_ else None
                self.count[1] |= some is None and HOLE not in said_
                argv = [*argv[:at], *([HOLE] if some is None else some), *rest]
            bare, refused = self.by_tools(lambda some=argv: _started(some, outside == 3, st))               # type: ignore[misc]
            if len(bare) == len(argv):
                break
            if outside < 2 and not self.fronts_fit(argv[:len(argv) - len(bare)]):
                return None
            for i, one in enumerate(argv[:len(argv) - len(bare)]):
                front = unmarked(one).rpartition("/")[2]
                if one == "builtin" and (outside > 1 or self.reads_as("dash", "ash")):              # (no program of that name)
                    self.says(HIDDEN)
                    st.sends = sends
                    return self.ended(False, 127)
                by_command = by_command or one == "command"
                first = first or (one if one in ("command", "builtin") else "")
                if front in ("exec", "env"):                        # exec -a a sh -c b: the name that it is told it is called by
                    called = _called_by(front, argv[i + 1:len(argv) - len(bare)], called)
                if front in ("exec", "env", "sudo"):                # (what the program behind it sees of names)
                    st.sends = st.sends + _gives(front, argv[i + 1:len(argv) - len(bare)])[0]
                far = far or front in _BEFORE and front not in ("command", "builtin", "exec")
                lists = front == "env" or lists and front not in _BEFORE
                built = built and front in ("builtin", "command") or front == "builtin"
                at_once = at_once and (front not in _BEFORE or argv[i - 1] == "-a")
                if front == "exec":                                 # (no shell is left that could do what was trapped)
                    lost = st.traps.pop("EXIT", None) or lost
                    execs = execs or outside < 2
                    at_once = execs
                outside = max(outside, 1 if front in _OF_SHELL else 3 if front == "busybox" else 2 if front in _BEFORE else 0)
                last = front if front in _BEFORE else last
                ends = ends or front == "timeout"
            argv = bare
            front, outside = "", max(outside, 1)
        if not argv:
            if lists:                                               # env: all names that a program sees, and their values
                self.say(self.all_seen())
            st.sends = sends
            if last in ("", "env", "command", "builtin", "exec"):
                return self.ended(True)
            self.say(HOLE if last != "time" else "")                # (sudo, busybox: whatever they say of themselves)
            return self.ended(None)
        if built and (argv[0] not in _OWN or argv[0] in st.off) and argv[0] == unmarked(argv[0]):                          # (builtin a: a is no command of the shell)
            self.says(HIDDEN)
            st.sends = sends
            return self.ended(False, 1)
        if (st.off or st.hashed) and st.kind == "bash" and not far and (outside or self.function(argv[0]) is None):
            if argv[0] in st.off:                                   # enable -n a: no command of the shell, but there can be a program of that name
                outside = 2
            path = st.hashed.get(argv[0]) if outside >= 2 or argv[0] not in _OWN else None
            if path is not None:                                    # hash -p b a: a is the program b
                argv, outside = [path, *argv[1:]], 2
                if "/" not in unmarked(path) and HOLE not in path and HIDDEN not in path:
                    self.says(HIDDEN)
                    st.sends = sends
                    return self.ended(False, 127)
        was, by, self.called_by = self.outside, self.called_by, called
        its_own = outside == 1 and argv[0] in ("eval", ".", "local") and self.reads_as("dash", "ash")
        shields = by_command and outside == 1 and st.kind == "bash" and argv[0] in ("eval", ".", "source")
        st.guarded += its_own
        st.shields += shields
        asked, alone = (st.tested, st.outer), first == "builtin" and (by_command or argv[0] in ("eval", ".", "source"))
        if first and st.kind == "bash":
            st.tested, st.outer = (0, 0) if alone else (st.tested, st.tested if first == "command" else st.outer)
        if its_own:
            st.own.append(_Names(True))
            st.set_before.append(None)
        goes_on = st.opts.get("execfail", False) is not False and self.from_on(52)
        try:
            begins, code = self.takes_over(argv[0]) if lost is not None and at_once and (goes_on or self.reads_as("dash", "ash") or "/" not in argv[0]) else (True, None)
            if not begins:
                if goes_on or not st.opts.get("execfail", False):   # (a bash before 5.2 that goes on has forgotten it)
                    st.traps["EXIT"] = lost                         # type: ignore[assignment]
                self.says(HIDDEN)
                self.ended(False, code if st.kind != "bash" or self.from_on(52) else None)
            elif refused is not None:                               # timeout a: that is no time, and nothing is started
                if refused[0] is None or not refused[0]:
                    self.say(HOLE)
                self.says(HIDDEN)
                self.ended(None if refused[0] is None else refused[0] == 0, refused[0])
            else:
                lasts = st.lasts
                self.called(argv, given, where, outside, guessed)
                st.lasts += st.went is None
                if ends and st.lasts != lasts and st.went is not None:                             # timeout 5 sh -c "a; b": how long a takes, nobody knows, and so
                    self.say(HOLE)                                                                  # whether it came to b
                    self.ended(None)
            if alone and by_command and st.opts.get("e") and st.went is not True:
                self.ends_at_a_no()
            if execs:                                               # exec a: no shell is left behind it. (With shopt -s execfail there is one where nobody has that program)
                if st.opts.get("execfail", False) is not False and st.went is not True:
                    st.asked += 1
                    execs = st.guess is False
                if execs:
                    raise Leave("exit")
        except Leave as e:                                          # (command export a=b, of a readonly a: a no, and in front of it nothing ends)
            if not (shields and isinstance(e, Shielded)) and (e.count != REFUSED or outside != 1 or st.kind == "bash"):
                raise
            self.says(HIDDEN)
            self.ended(False, 1 if st.went is False and st.code == 1 else 2)
        finally:                                                    # (what a command is given can have been read by others, in the middle of it)
            self.outside, self.called_by, st.sends = was, by, sends
            st.tested, st.outer = asked
            st.guarded -= its_own
            st.shields -= shields
            if its_own:                                             # command local a=b, command eval 'local a=b': gone behind it, in dash and busybox
                opts = st.set_before.pop()
                if opts is not None:
                    st.opts = opts
                for one, old in st.own.pop().items():
                    st.again(one, old)

    def takes_over(self, program: str) -> Tuple[bool, Optional[int]]:
        """exec a: is there a program of that name, which takes the place of the shell? And where not, what the shell ends with"""
        st, name = self.at, unmarked(program)
        if name in ("", "."):                                       # (a folder)
            return False, 126 if name or self.reads_as("dash", "ash") else 127
        if name in _OWN and name not in _AS_PROGRAMS:
            return False, 127
        text, code = self.started(program, name) if st.files or st.files.gone or "PATH" in st.now else (None, 0)
        if text is not None or code:
            return text is not None, code
        if (name if "/" not in name else name.rpartition("/")[2] if _PROGRAM_RE.match(name) else "") in _ON_EVERY_MACHINE:
            return True, None
        if "/" in name and self.is_missing(program):
            return False, 127
        st.worlds.add("missing")                                    # (a machine that has it not)
        return st.world.finds, None if "/" in name else 127

    def called(self, argv: List[str], given: Input, where: Tuple[int, int, int], outside: int, guessed: bool = False) -> None:
        """The same, without what stands in front of it. `guessed`: there is something, and nobody knows whether it runs the rest"""
        st = self.at
        plain = [unmarked(arg) for arg in argv]
        name, args = plain[0].rpartition("/")[2], argv[1:]
        if st.files.links and "/" in plain[0] and _PROGRAM_RE.match(self.leads_to(plain[0])):           # (ln -s /bin/sh a; ./a: that is a shell)
            plain[0] = self.leads_to(plain[0])
            name = plain[0].rpartition("/")[2]
        if HIDDEN in argv[0] and given.text is not None and given.text.lstrip(" \n\t" + HOLE)[:1] == BROUGHT and all(one[:1] == "-" for one in plain[1:]):
            self.tells(where, st.brought + " | sh")                 # (made of constants alone, and given what was brought: a shell, as far as anyone can say)
            given.all()
            self.say(HOLE)
            return self.ended(None)
        if "/" in plain[0]:                                         # (scripts/a: a program, and never the function a)
            held = self.function(plain[0]) if not outside and plain[0] in self.functions else None
            if held is not None and self.reads_as("bash") and not self.by_the_book():              # (but bash has functions of such a name)
                return self.asks(plain[0], args, given, held)
            outside = max(outside, 2)
        if HIDDEN in argv[0] and (HIDDEN in argv[0].rpartition("/")[2] or not name or not self.is_one_word(where)) and (len(argv) > 1 or _NO_PROGRAM_RE.search(argv[0]) is None or given.text is not None) or name in _AGENTS and any(HIDDEN in one and argv[i] not in ("-p", "--print") for i, one in enumerate(argv[1:])):
            # (and so it is where nobody can say which program is run, or how an agent is started. 2: so does a sample of code stand in a text, or a list)
            self.count[1] |= 2 if _A_SAMPLE_RE.match(self.text, self.programs.get(where[1], where[1])) else 1
        if outside:
            if outside > 1 and name in _OWN and name not in _AS_PROGRAMS:               # env eval, sudo read: no command of this shell
                self.say(HOLE)
                return self.ended(None)
        else:
            held = self.function(name)
            if held is not None:
                return self.asks(name, args, given, held)
        if SHELL_RE.match(name):
            if name in _NOT_EVERYWHERE and not (name == "bash" and st.kind == "bash"):             # (many a machine has no bash, and dash only by the name sh)
                st.worlds.add("missing")
                if not st.world.finds:
                    self.says(HIDDEN)
                    return self.ended(False, 127)
            text, code_ = self.started(argv[0], plain[0]) if st.files or "PATH" in st.now else (None, 0)
            if text is None and not code_:                          # (and where the script has made a file of this name, that is no shell)
                by, self.called_by = self.called_by, None
                return self.shell(args, plain[1:], given, where, argv[0], by)
        self.outside = outside
        if plain[0] == name in _LETTERS_OF and not self.takes_letters(name, plain[1:]):
            return None
        if name in ("eval", ".", "source") and plain[1:2] == ["--"] and not (name == "eval" and self.reads_as("dash", "ash")):
            argv, args, plain = [argv[0], *argv[2:]], args[1:], [plain[0], *plain[2:]]             # (eval -- a, . -- a)
        if name == "eval":
            return self.in_its_text(False, lambda: self.handed(" ".join(args), where, None))
        if name in (".", "source") and not args and not (name == "source" and self.reads_as("dash")):
            self.says(HIDDEN)                                       # (the name of a file is missing: to dash that is no fault)
            if self.reads_as("dash"):
                return self.ended(True)
            return self.ended(False, 2)
        if (name == "." or name == "source" and not self.reads_as("dash")) and args:
            lost = plain[1] != "/dev/stdin" and self.is_missing(argv[1])
            code = given.all() if plain[1] == "/dev/stdin" else "" if plain[1] == "/dev/null" else None if lost else self.sourced(argv[1], plain[1])
            if code is None and plain[1] != "/dev/stdin":
                try:
                    if lost:
                        self.says(HIDDEN)
                        raise NotOpened
                    self.may_not_open(True, True)
                    if self.reads_it(given, False):                 # (nobody knows what it does, and whether it reads the input)
                        given.all()
                except NotOpened:                                   # (to dash and ash that is the end, and to a bash that was called sh)
                    if self.reads_as("dash", "ash"):
                        self.stops()
                    if self.by_the_book() and not st.shields:
                        self.stops(None)
                    return self.ended(False)
            source, st.rows["BASH_SOURCE"] = st.rows.get("BASH_SOURCE"), {"0": [args[0]], HOLE: [HOLE]}
            loose, st.entered = st.entered, st.loose
            st.sources += 1
            try:
                words = args[1:] if args[1:] and not self.reads_as("dash") else None
                st.new_args = False
                self.in_its_text(True, lambda: self.handed(code, where, None, given=words))
                return self.trapped("RETURN")
            except Leave as e:
                if e.kind != "return":                              # (return: no more than the end of that file)
                    raise
                return self.trapped("RETURN")
            finally:
                st.sources -= 1
                st.entered = loose
                if source is None:
                    st.rows.pop("BASH_SOURCE", None)
                else:
                    st.rows["BASH_SOURCE"] = source
        text, code_ = self.started(argv[0], plain[0])
        if code_:
            self.says(HIDDEN)
            return self.ended(False, code_)
        if text is not None:
            path, left = self.leads_to(plain[0]), self.count[1]
            guessed = guessed or st.world.keeps and path in st.files and not st.files.runs.get(path, False)
            try:
                return self.handed(text, where, args, True, {"$-": None, "$0": argv[0]}, BY_BASH_RE.match(text) is None, perhaps=guessed)
            finally:
                self.count[1] = left if guessed else self.count[1]  # ($@ "$file": what it tells counts, but nobody says that it is a script)
        if name in _NOT_IN_DASH and (self.reads_as("dash") if name in ("let", "source", "[[") else self.reads_as("dash", "ash")):
            self.says(HIDDEN)
            return self.ended(False, 127)
        self.outside = outside
        if name in _DECLARES:                                       # command export a=b, "export" a=b, $a b=c: no words of their own kind
            self.has_a_function(name)
            self.ended(name != "local" or st.takes_local)
            return self.declaring([name, *args], name, [], []) if st.went else self.says(HIDDEN)
        does = _DOES.get(name)
        if does is not None:
            return does(self, name, args, plain[1:], given)
        if name == "dirs" and "-c" in args:
            self.at.dirs = []
        if name in ("cd", "pushd", "popd") and self.goes_to(name, args) is False:
            self.says(HIDDEN)
            return self.ended(False, 2 if self.reads_as("dash", "ash") else 1)
        if name == "wait" and not args and not set(st.traps) - {"EXIT"}:
            return self.ended(True)
        if name in _HANDLES:
            went_ = self.handles(name, args)
            if any(re.match(r"-[a-zA-Z]*v|--v", one) or name == "chmod" and re.match(r"-[a-zA-Z]*c|--c", one) for one in plain[1:]):
                self.say(HOLE)                                      # (rm -v)
            return self.ended(went_, 1)
        if name == "find":
            self.stands_by(name, plain[1:], given)
        if name == "ls" and self.lists(args) or name == "find" and self.finds(args, where):
            return self.wrote(name, args, None) if name == "find" and any(one[:4] == "-fpr" or one == "-fls" for one in args) else None
        if name in _NO_WORD and _shows(name, plain[1:]):
            self.say(HOLE if name in ("umask", "cd", "rm", "mkdir", "chmod", "touch") else HIDDEN)                # (the machine says it; the shell knows it)
            return self.ended(None)
        if name == "trap" and args:
            n = plain[1] == "--" and len(args) > 1
            return self.trap(args[n:], plain[1 + n:], where)
        if name == "kill":                                          # (kill -USR1 $$: what is trapped is done now, and when that is, nobody says)
            for one, held_ in list(st.traps.items()):
                st.haunted |= held_[3]
                self.ended(True)
                self.trapped(one)
        if name in ("curl", "wget") or not plain[0] and (argv[0] or (st.assumed or st.dropped) and not st.world.name) and any(ADDRESS_RE.match(arg) for arg in plain):
            return self.brings(name or "curl", plain[1:])
        if name == "xargs":
            file, rest = jh_filters.given_by_file(args)             # xargs -a file: it reads its words there
            if file == "-" and self.by_tools(lambda: jh_sed.of("box")) or file is not None and file not in ("-", "/dev/stdin", "/dev/null") and self.is_missing(file):
                self.ended(False)                                   # (it cannot open it, and runs nothing. busybox looks for one of the name -)
                return True
            if file in ("-", "/dev/stdin"):
                args, argv = rest, [argv[0], *rest]
            elif file is not None:
                text = "" if file == "/dev/null" else self.file(unmarked(file))
                args, argv, given = rest, [argv[0], *rest], Input(HOLE if text is None else text)
            rows = self.for_each(args, given)
            if rows is not None:
                bad, ends = self.went, set()                        # type: Optional[int], Set[Optional[int]]
                for row in rows:
                    code = self.runs_row(row, where)
                    ends.add(code if code not in (126, 127, 255) else None)
                if bad == 1 and ends - {0} and not self.by_tools(lambda: jh_sed.of("box")):
                    bad = None if None in ends else 0
                return self.ended(None if bad is None or not bad and None in ends else not bad and not ends - {0}, bad or 123)
        if name == "tee":
            said = given.all()
            names = [shown if HOLE in shown else one for shown, one in zip(argv[1:], plain[1:])]
            said_as = dict(zip(names, self.file_names_of(argv[1:]))) if st.word_texts else {}
            for one in names:
                to = self.target(one, ">>" if "-a" in plain else ">", 0, 0, said_as.get(one, "")) if one[:1] != "-" else None
                if to is not None:
                    to.append(HOLE if said is None else said)
            for _ in range(1 + ("-" in plain[1:] and self.by_tools(lambda: jh_sed.of("box")))):        # (tee -: that is the output once more to busybox)
                self.say(HOLE if said is None else said)
            return self.ended(None if said is None else True)
        if name in _NOT_EVERYWHERE:                                 # (a machine that has it not says so, and prints nothing)
            st.worlds.add("missing")
            if not st.world.finds:
                self.says(HIDDEN)
                return self.ended(False, 127)
        if name == "dd" and self.copies(args, given):
            return None
        if name in ("sort", "shuf", "iconv", "uniq", "xxd", "openssl") and self.puts_aside(name, args, given):
            return None
        if name == "sed" and st.files and any(re.match(r"-[a-zA-Z]*i|--in-place", one) for one in plain[1:]):             # (it writes the files anew)
            rest = [one for one in argv[1:] if not re.match(r"-i|--in-place", unmarked(one))]
            rest = [one if one[:1] == "-" else self.meant(one) for one in rest]
            for one in {self.leads_to(one) for one in rest} & set(st.files):
                at = [self.leads_to(arg) for arg in rest]
                anew = [self.prints(name, [name] + [arg for arg, is_ in zip(rest, at) if is_ == one or is_ not in st.files], given)]
                if one in st.files:
                    st.files[one] = anew                            # (another file of that name: whoever has the old one open, or has it by another name, keeps it)
            return self.ended(None)
        if given.text and BROUGHT not in given.text and (name in _STARTS_A_SHELL or any(SHELL_RE.match(one.rpartition("/")[2]) for one in plain[1:])):
            held_on = self.given_on.setdefault(where, [])           # ssh a sh <b.sh: another machine runs it, and it is read as a script of its own
            held_on += [given.text] * (given.text not in held_on and len(held_on) < 8)
        self.went, self.outside = -1, outside
        given_text = given.text
        said_ = self.prints(name, argv, given)
        self.say(said_)
        went = self.went
        if name not in _MAKERS and name not in _OWN and _LANGUAGE_RE.match(name) is None:
            self.stands_by(name, plain[1:], given)
        if st.files.any() or given_text is not None:
            self.wrote(name, args, given_text)
        if name not in _LEAVES_FILES and name not in _OWN:
            st.files.others()
        if went == -1:                                              # (cd, mkdir: whether it went well, the machine knows)
            went = None if said_ in (HOLE, HIDDEN) or name in _NO_WORD or name in GREPS or name == "expr" else 0
        self.ended(None if went is None else went == 0, None if went == _FAILS else went or 1)

    def stands_by(self, name: str, plain: List[str], given: Input) -> None:
        """A program that nobody follows stands at an input: what it leaves of it for whoever comes behind it"""
        if given.others:
            reads = jh_tree.reads_input(name, plain)
            if reads or reads is None and self.reads_it(given, False):
                self.taken_by(name, plain, given)

    def copies(self, args: List[str], given: Input) -> bool:
        """dd if=a of=b bs=1 skip=2 count=3. False: it is one like other programs here"""
        st, plain = self.at, list(map(unmarked, args))
        said = {one.partition("=")[0]: (one.partition("=")[2], word.partition("=")[2])
                for one, word in zip(args, self.file_names_of(args) if st.word_texts else [""] * len(args))}
        source, target = said.get("if", ("", ""))[0], said.get("of", ("", ""))[0]
        if source and self.is_missing(source) or any(re.match(r"[^=\0-\5]*\Z", one) for one in plain):
            self.says(HIDDEN)                                       # ("No such file or directory", "unrecognized operand", and nothing is written)
            self.ended(False)
            return True
        text = given.all() if "if" not in said or source in ("/dev/stdin", "-") else "" if source == "/dev/null" else             self.file(source, said["if"][1])
        try:
            does = jh_tree.copied_by_dd(plain)
            if does.how and self.by_tools(lambda: jh_sed.of("box")):                                # (it knows no conv=ucase)
                self.says(HIDDEN)
                self.ended(False)
                return True
        except ValueError:
            does = None
        if text and given.others and does is not None and does.count is not None and ("if" not in said or source in ("/dev/stdin", "-")) and text.isascii() and \
                not any(mark in text for mark in (HOLE, HIDDEN, BROUGHT)):
            given.text = text[does.begin + does.count:]             # (dd bs=1 count=1: so many bytes, and no more)
        to = None
        if "of" in said:
            path = self.leads_to(self.meant(target if HOLE in target else unmarked(target)))
            to = self.target(target, ">", 0, 0, said["of"][1]) if does is None or does.cuts and not does.at else st.files.get(path)
        old = "".join(to or ())
        if source and target and does is not None and does.cuts and not does.at and st.files.get(self.leads_to(unmarked(source))) is to and to is not None:
            text = ""                                               # (dd if=a of=a: it is empty before it is read)
        known = text is not None and not any(mark in text + old for mark in (HOLE, HIDDEN, BROUGHT))
        self.count[0] += len(text or "") >> 6
        out = HOLE if text is None else text
        try:
            if does is None:
                out = HOLE if text is None or not text.strip(HOLE) else HIDDEN
            elif known:
                out = does.of(text or "", old)
            elif does.begin or does.count is not None or does.at or not does.cuts or does.how:
                out = BROUGHT if BROUGHT in out else HIDDEN if out.strip(HOLE + "\n") else HOLE
        except ValueError:
            out = HIDDEN
        if "of" not in said:
            self.say(out)
        elif to is not None:
            if isinstance(to, KeptFile):
                to.anew(out)
            to[:] = [out]
        elif does is not None and (does.at or not does.cuts) and text is not None and bool(text.strip(HOLE)):                         # (into one that was there before)
            self.opens(target, False)[:] = [HIDDEN]
        self.says(HIDDEN)                                           # (how many blocks it copied)
        self.ended(None if source and source != "/dev/null" else True)
        return True

    def puts_aside(self, name: str, args: List[str], given: Input) -> bool:
        """sort -o a b, uniq a b, xxd a b, openssl -out a: what it would print goes into that file. False: it is not told to do that"""
        rest, to, lost, many = list(args), None, False, False       # type: List[str], Optional[str], bool, bool
        if name == "openssl":
            for option in ("-out", "-in"):
                if option in rest[:-1]:
                    at = rest.index(option)
                    if option == "-out":
                        to = rest[at + 1]
                    else:
                        lost, text = self.is_missing(rest[at + 1]), self.file(rest[at + 1])
                        given = Input(HOLE if text is None else text)
                    del rest[at:at + 2]
            if to is None and "-in" not in args[:-1]:
                return False
        else:
            words = jh_tree.words_of(name, args)
            to, rest = (words.to, words.rest) if words is not None else (None, rest)
            many = name in ("uniq", "xxd") and words is not None and len(words.files) > 1
            if to is None and not many or to == "-" and name != "uniq":
                return False
        if many or lost or name == "xxd" and self.by_tools(lambda: jh_sed.of("box")) or                 name in ("sort", "uniq") and any(one[:2] == "--" != one for one in args) and self.by_tools(lambda: jh_sed.of("box")):
            self.says(HIDDEN)                                       # (one file and one to write into, and no third; and busybox knows no long options)
            self.ended(False, 2 if name in ("sort", "xxd") and not many and not self.by_tools(lambda: name == "xxd" and jh_sed.of("box")) else 1)
            return True
        self.went = -1
        said = self.prints(name, [name, *rest], given)
        went = self.went if self.went != -1 else None if said in (HOLE, HIDDEN) else 0
        if to in (None, "-"):
            self.say(said)
            self.ended(None if went is None else went == 0, None if went in (_FAILS, None) else went)
            return True
        if went not in (0, None) and not said or self.has_no_place(to):         # (it could not read them all: then it does not even begin to write)
            self.says(HIDDEN)
            self.ended(False, None)
            return True
        held = self.target(to, ">", 0, 0, "")
        if held is not None:
            if isinstance(held, KeptFile):
                held.anew(said)
            held[:] = [said]
        self.ended(None if went is None else True)
        return True

    def wrote(self, name: str, args: List[str], given: Optional[str]) -> None:
        """The files that a program wrote beside what it printed: what stands in them now is not followed"""
        files, does = self.at.files, jh_tree.written_by(name, args)
        if not (does.anew or does.gone or does.others):
            return
        said_as = dict(zip(args, self.file_names_of(args))) if self.at.word_texts else {}
        self.count[0] += len(files) >> 3
        mine = name == "find" or given is not None and given.strip(HOLE + BROUGHT + "\n") != "" or (self.is_of_own(args) if does.reads is None else self.holds_own(does.reads))
        for said in does.anew:
            if said[:5] == "/dev/":                                 # (patch -r /dev/null)
                continue
            one, text = self.meant(said), said_as.get(said, "")
            if any(mark in one for mark in (HOLE, HIDDEN, BROUGHT)):
                if BROUGHT in one or not (mine or does.empty or self.kept_name(text) in files):
                    continue
                to = self.kept_as(text, False, self.opens(one, False) if one.strip(HOLE) else None)
            else:
                to = self.opens(one, False) if self.leads_to(one) in files or does.empty or mine and name not in ("perl", "ruby") else None
            if to is not None:
                of_own = mine or does.reads is None or any(text.strip(HOLE + BROUGHT + "\n") for text in to)
                to[:] = [] if does.empty else [HIDDEN if of_own else HOLE]                          # (tar cf a b: with nothing of the script's own in b, from outside)
        gone = [one for one in map(self.meant, does.gone) if self.leads_to(one if HOLE in one else unmarked(one)) in files]
        if gone:
            self.handles("rm", ["-f", *gone])
        if does.others and mine:
            files.more.add(HIDDEN)
            files.unnamed += [HIDDEN] * (files.unnamed[-1:] != [HIDDEN])

    def holds_own(self, args: List[str]) -> bool:
        """Does something of the script's own stand in one of these files? What curl brought there is none of it"""
        files = self.at.files
        for one in args:
            if self.is_of_own([one]):
                self.count[0] += 1 + (len(files) >> 2)
                last = jh_tree.last_name(self.leads_to(one))
                held = [text for name, some in files.items() if jh_tree.last_name(name) == last for text in some]
                if not held and files.kind(self.leads_to(one)) == "f":                              # (a=$(mktemp): and nothing in it)
                    continue
                if not held or any(text.strip(HOLE + BROUGHT + "\n") for text in held):
                    return True
        return False

    def is_of_own(self, args: List[str]) -> bool:
        """Is one of these words the name of a file that the script wrote, or of a folder with such a one in it? Also a=b, -ob, and b in any folder"""
        files = self.at.files
        parts = {part for one in args for part in _NAME_ENDS_RE.split(one)}
        ends = {one.rpartition("/")[2] for one in files} - {"", HOLE, HIDDEN}
        self.count[0] += (len(parts) + len(ends)) >> 3
        if not ends.isdisjoint(parts) or any(one[:1] == "-" and one.endswith(tuple(ends)) for one in args) or any(" " in end and end in one for end in ends for one in args):
            return True
        if (files.tails or files.more) and any(HIDDEN in one and files.unfollowed(one.rpartition("/")[2]) for one in args):
            return True
        paths = [self.leads_to(unmarked(one)) for one in args if one[:1] != "-" and HIDDEN not in one]
        return any(path in files or files.kind(path) == "d" and (files.unfollowed("*") or next(iter(files.below(path)), None) is not None) for path in paths)

    def sourced(self, said: str, name: str) -> Optional[str]:
        """What . a runs: a file that PATH leads to; and only bash (when it was not called sh) looks for it where it stands as well"""
        files = self.at.files
        if "/" in name or not files or self.kept_name(self.text_of_word(said)) in files:
            return self.script_in(said)
        held = self.at.now.get("PATH")
        for folder in held.split(":") if held is not None else ():
            path = self.leads_to((folder or ".") + "/" + name)
            if path in files and not any(mark in folder for mark in (HOLE, HIDDEN, BROUGHT)):
                return self.script_in(path if path[:1] == "/" or not self.at.cwd else posixpath.relpath(path, self.at.cwd))
        if self.leads_to(name) in files and (self.reads_as("dash", "ash") or self.by_the_book()) and not self.on_kept():
            return None
        return self.script_in(said)

    def for_each(self, args: List[str], given: Input) -> Optional[List[List[str]]]:
        """xargs: the commands that it runs with the words it is given, a few of them; None where it only prints them"""
        plain = list(map(unmarked, args))
        told, _, takes, well = self.by_tools(lambda: jh_filters.each_run(plain, None))
        self.went = None
        if not takes:                                               # (it does not know that option)
            self.says(HIDDEN)
            self.went = 1
            return []
        at = told.at if told is not None else next((i for i, one in enumerate(plain) if one[:1] != "-"), len(plain))
        rest, mark = args[at:], told.mark if told is not None else ""
        if not rest or plain[at].rpartition("/")[2] in ("echo", "printf"):
            return None
        text = given.all()
        self.count[0] += 1 + (len(text or "") >> 4)
        known = text if text is None or HOLE not in text and HIDDEN not in text and BROUGHT not in text else None
        groups = [[HIDDEN if told is None else HOLE if text is None else BROUGHT if BROUGHT in text else HIDDEN if HIDDEN in text else HOLE]]
        if told is not None and known is not None:
            _, groups, _, well = self.by_tools(lambda: jh_filters.each_run(plain, known))
            self.went = None if len(groups) > _FEW_TURNS else 0 if well else 1
        elif told is not None and text is not None and HIDDEN not in text and BROUGHT not in text and text.strip(HOLE + " \t\n"):
            self.at.asked += 1
            if self.at.guess is not False:
                groups = self.by_tools(lambda: jh_filters.each_run(plain, text))[1]
        self.not_followed([one for group in groups[_FEW_TURNS:] for one in group])
        groups = groups[:_FEW_TURNS] + [[HIDDEN]] * (len(groups) > _FEW_TURNS)
        return [[one.replace(mark, group[0]) for one in rest] if mark else rest + group for group in groups]

    def prints(self, name: str, argv: List[str], given: Input) -> str:
        """What a program prints. Where nobody here knows what it reads: what it puts there by itself, and HOLE for the rest"""
        language = _LANGUAGE_RE.match(name)
        if language is not None:
            return self.of_language(_SAME_AS.get(language.group(1), language.group(1)), argv[1:], given)
        if name in _LOOKS_AT and (self.at.files.any() or self.at.files.gone or self.at.files.alone) and (known := self.of_names(name, argv[1:])) is not None:
            return known
        if name == "pwd":
            here = self.where_it_is()
            if self.at.strays:                                      # (behind cd a, and nobody knows whether there is such a folder)
                self.at.asked += 1
                here = None if self.at.guess is False else here
            return HOLE if here in (None, STARTED) or "P" in "".join(argv[1:]) and self.at.files.links else (here or "") + "\n"
        if name in _NEEDS_FILES:                                    # (programs that are not followed: without their files they print nothing)
            words = jh_tree.words_of(name, argv[1:])
            files = [] if words is None else [argv[1 + i] for i in words.files]
            lost = [one for one in files if one not in ("-", "/dev/stdin") and self.is_missing(one)]
            if lost and (len(lost) == len(files) or name in ("cmp", "diff", "comm", "join")):
                self.says(HIDDEN)
                self.went = self.says_no(name)
                return ""
        said = self.printed_out(name, argv, given)
        if said != HOLE or name not in jh_filters.BY_THEMSELVES:
            return said
        if self.went == -1 and (name != "date" or any(re.match("-[A-Za-z]*r|--ref", one) for one in argv[1:])):                    # (what it looks for, or reads,
            self.went = None
        st, args = self.at, list(map(unmarked, argv[1:]))
        some = self.by_tools(lambda: [jh_filters.by_itself(name, args, finds) for finds in (True, False)])
        self.count[0] += sum(map(len, args)) >> 2
        st.asked += some[0] != some[1]
        return some[0 if st.guess else -1]

    def of_names(self, name: str, args: List[str]) -> Optional[str]:
        """stat -c %n a, readlink a, realpath a: what they say of what the script made. None: that is not known here"""
        files, names = self.at.files, [one for one in args if one[:1] != "-" and "%" not in one]
        if name == "date":                                          # (date -r a: when it was written)
            i = next((i for i, one in enumerate(args) if re.match("-[A-Za-z]*r|--ref", one)), None)
            names = [] if i is None else [args[i].partition("=")[2] if args[i][:2] == "--" and "=" in args[i] else args[i].partition("r")[2] or args[i + 1:][:1] and args[i + 1]]
            names = [one for one in names if one]
        letters = "".join(one if one[:2] == "--" else one[1:] for one in args if one[:1] == "-")
        ends = name == "realpath" and "e" not in letters or name == "readlink" and "f" in letters                              # (the last part can be missing,
        if names and all(map(self.is_missing, names)) and not (name == "file" or "m" in letters or                              # to all but busybox)
                                                               any(files.real(self.path(one), False) in files.links for one in names)) and (
                not ends or all(self.is_missing(posixpath.dirname(one) or ".") for one in names) or self.by_tools(lambda: jh_sed.of("box"))):
            self.says(HIDDEN)                                       # ("No such file or directory")
            self.went = self.says_no(name)
            return ""
        if len(names) != 1 or name == "date" or any(mark in names[0] for mark in (HOLE, HIDDEN, BROUGHT)) or self.at.strays:
            return None
        if name == "stat" and args[:-1] in (["-c", "%n"], ["--format=%n"], ["--format", "%n"]):
            self.went = 0 if files.is_alone() and files.kind(self.leads_to(names[0])) else None
            return names[0] + "\n"
        path, end = self.path(names[0]), "" if "n" in letters and letters[:2] != "--" else "\n"
        if name == "readlink" and letters in ("", "n"):             # (what the link says)
            link, self.went = files.links.get(files.real(path, False)), None
            if link is not None:
                self.went = 0 if files.alone else None
                return link + end
            if files.alone and files.kind(path):
                self.went = 1
                return ""
            return None
        at = files.real(path)
        if name in ("readlink", "realpath") and letters in ("", "f", "e", "nf", "fn", "m") and at and at[:2] != ".." and (
                files.like(at) in ("f", "d") or ends and files.like(at) == "-" and files.like(posixpath.dirname(at)) == "d"):
            self.went = 0 if files.alone else None
            return (STARTED + "/") * (at[:1] != "/") + at + end
        return None

    def of_language(self, name: str, args: List[str], given: Input) -> str:
        """What python3, perl or node print. Their code is not followed: where that is made of constants (behind -c, on the input, in a file that is
        written here), so is what they print. What a file of somebody else's prints, nobody here knows"""
        plain, whole, reads = list(map(unmarked, args)), "".join(args), True
        behind, code, file, i = _CODE_BEHIND.get(name), None, None, 0                              # type: Any, Optional[str], Optional[str], int
        while i < len(plain):
            m = behind.match(plain[i]) if behind is not None else None
            if m is not None:
                code = next((one for one in m.groups() if one), None) or (plain[i + 1] if i + 1 < len(plain) else "")
                break
            if plain[i][:1] != "-" or plain[i] == "-":
                if plain[i] not in ("-", "/dev/stdin"):
                    file = plain[i]
                break
            if name == "python" and plain[i][:2] == "-m":           # (a module, that reads the input)
                reads = False
                break
            i += 1 + (plain[i] in _TAKES_A_WORD.get(name, ()))
        reads = reads and code is None and file is None or self.reads_it(given, not given.others)            # (else it is the code that reads it, or not)
        text = given.all() if reads else None
        if code is None:
            code = text if file is None else self.file(file)
        whole += (text or "") + (code or "")
        if BROUGHT in whole or HIDDEN in whole:
            return BROUGHT if BROUGHT in whole else HIDDEN
        return HIDDEN if code is not None and (_SAYS_RE.search(code) or self.is_written_here(args)) else HOLE

    def listed(self) -> str:
        """What a bare set prints: each name, and what is in it as this shell writes it. The first line stands for all those that come from outside"""
        st, names = self.at, dict(self.at.now)                      # type: State, Dict[str, str]
        if self.base or self.lang != "shell" and self.from_file or st.refs or st.haunted or not _BY_ITSELF.issuperset(st.rows):
            return HIDDEN
        if st.falls:                                                # (a run of the sweep: every value that the file has for the name)
            names.update((name, (self.held_anywhere(name) or [HOLE])[0]) for name in self.values if name not in names)
        posix = self.by_sh or st.opts.get("posix")
        out = [HOLE] + ["%s=%s" % (name, _as_set_says(names[name], st.kind, bool(posix))) for name in sorted(names) if _NAME_RE.fullmatch(name)]
        if st.defs and st.kind == "bash" and not posix:             # (and the functions behind them)
            out.append(HIDDEN)
        said = "\n".join(out) + "\n"
        self.count[0] += len(said) >> 4
        return said if len(said) <= 200_000 else HIDDEN

    def is_written_here(self, args: List[str]) -> bool:
        """Is a file that this script writes among the arguments: a, -in a, --file=a, @a"""
        files = self.at.files
        def says(name: str) -> bool:
            held = self.file(name) or ""
            return HIDDEN in held or _SAYS_RE.search(held) is not None
        return bool(files) and any(one and (self.not_kept(one) or self.path(one) in files and says(one))
                                   for arg in map(unmarked, args) for one in (arg, arg.partition("=")[2], arg.lstrip("@"), arg[2:]))

    def reads_it(self, given: Input, mostly: bool) -> bool:
        """Does a program read its input of which nobody knows whether it does? Where others read there, too: once so, and once not"""
        text = given.text
        if not given.others or text is None or not text.strip(HOLE + HIDDEN + " \t\n"):
            return mostly
        self.at.asked += 1
        return (self.at.guess is not False) == mostly

    def reads_from(self, name: str, args: List[str], given: Input) -> Optional[str]:
        """What a program reads of its input; whoever comes behind it finds the rest there. None: nothing, or nobody knows what"""
        plain = list(map(unmarked, args))
        told_in = [one for one in jh_tree.programs_in(name, plain) if one != "-"]
        if told_in and given.others and given.text:
            self.at.worlds.add("missing")
        if any(map(self.is_missing, told_in)):                      # (sed -f nothing: it ends before it reads)
            return None
        reads = jh_tree.reads_input(name, plain)
        if reads is None and name not in jh_tree.SOMEWHERE and all(one[:1] == "-" for one in plain):
            reads = True
        if reads is False and name in GREPS and (words := jh_tree.words_of(name, plain)) is not None and not words.files:
            reads = self.by_tools(lambda: jh_sed.of("box"))         # (grep -r a: to all others that is the folder where they stand)
        if reads is None:
            reads = self.reads_it(given, True)
        if not reads:
            return None
        return self.taken_by(name, plain, given)

    def taken_by(self, name: str, plain: List[str], given: Input) -> Optional[str]:
        """What a program finds on the input that it reads, and what it leaves there"""
        text = given.all()
        if not text or not given.others:
            return text
        left, live = jh_tree.left_by(name, plain), isinstance(given.box, _Live)
        if left is None:
            if live and name in ("tail", "tac") and self.by_tools(lambda: jh_sed.of("rust")):      # (it looks at the file from its end, and is back where it was)
                given.text = text
            return text
        how, n = left
        if how and not n:                                           # (head -n 0)
            given.text = text
        elif how in ("bytes", "exact", "some"):
            if text.isascii() and (live or how == "exact" or how == "bytes" and not self.by_tools(lambda: jh_sed.of("box"))):
                given.text = text[n:]
        elif live and how == "lines":
            if name == "sed" and self.by_tools(lambda: jh_sed.of("box")):                          # (it has read one line more by then)
                n += 1
            given.text = "".join(text.splitlines(True)[n:]) if text.isascii() else text.split("\n", n)[-1] if text.count("\n") >= n else ""
        elif live:
            given.box.lost = True                                   # type: ignore[attr-defined]
        return text

    def printed_out(self, name: str, argv: List[str], given: Input) -> str:
        """What a program prints that reads its arguments, its input and files"""
        st, args = self.at, argv[1:]
        shown = name in ("echo", "printf")                          # (there a part that nobody knows stays in its place)
        at: Set[int] = set()                                        # which of the words are files that the script wrote
        own: Set[int] = set()                                       # and which can be some, in a folder that nobody knows
        said_as, kept = [], []                                      # type: List[str], List[Optional[str]]
        words: Optional[jh_tree.Words] = None
        lost: Set[int] = set()
        before = None if shown else given.text
        if name in _READS and not {"/dev/fd/0", "/proc/self/fd/0"}.isdisjoint(args):
            args = ["/dev/stdin" if one in ("/dev/fd/0", "/proc/self/fd/0") else one for one in args]
        if name in _READS and (st.files.any() or st.files.gone or st.files.alone or not {"/dev/null", "/dev/stdin", "-"}.isdisjoint(args)):
            plain = list(map(unmarked, args))
            words = jh_tree.words_of(name, args)
            may = list(range(len(args))) if words is None else words.files
            if words is not None:
                lost = {i for i in may if args[i] not in ("-", "/dev/stdin") and self.is_missing(args[i])}
                if name == "rev" and "-" in args and not self.by_tools(lambda: jh_sed.of("box")):    # (to all others that is the name of a file)
                    lost |= {i for i in may if args[i] == "-"}
            if lost and words is not None and name not in GREPS:
                return self.of_the_others(name, args, words, lost, given)
            said_as = self.file_names_of(args) if st.files.by_text and st.word_texts else [""] * len(args)
            kept = [self.kept_by_text(one, args[i]) if one else None for i, one in enumerate(said_as)]      # (what stands in those that are kept by a text)
            if words is not None and name in GREPS and not {"r", "R"}.isdisjoint(words.letters) and st.files.any() and any(
                    st.files.kind(self.leads_to(one)) != "f" and next(iter(st.files.below(self.leads_to(one))), None) is not None
                    for one in ([args[i] for i in may] or ["."])) and (may or not self.by_tools(lambda: jh_sed.of("box"))):
                self.went = None                                    # (it goes through the folder, and files of the script are in there)
                return HIDDEN
            if name in ("head", "tail") and words is None and any(re.match("-[0-9]", one) for one in plain[1:]):
                self.went = None                                    # (head a -1: most of them take none of that)
                return HIDDEN
            if name == "sed" and any(args[i] == "-" for i in may) and self.by_tools(lambda: jh_sed.of("box")):                    # (its last line is one
                self.went, _ = None, given.all()                    # of its own there)
                return HIDDEN
            at = {i for i in may if kept[i] is not None or args[i] == "/dev/null" or args[i] in ("-", "/dev/stdin") and words is not None or plain[i] and self.leads_to(plain[i]) in st.files or self.not_kept(plain[i])} | lost
            own = {i for i in may if i not in at and self.can_be_own(args[i] if HOLE in args[i] else plain[i])}
            at |= own
        of_files: jh_filters.Files = None
        itself, out = False, st.out.goes_as_before if isinstance(st.out, KeptFile) else st.out.pieces if isinstance(st.out, _BothWays) else st.out
        if name == "cat" and out is not None and isinstance(given.box, _Live) and given.box.pieces is out and given.text and not set(args) - {"-"}:
            self.says(HIDDEN)                                       # ("input file is output file"; and one of them goes on for ever)
            self.went = None if self.by_tools(lambda: jh_sed.of("box")) else _FAILS
            return ""
        if at:
            itself = out is not None and any(args[i] != "-" and (st.files.get(self.leads_to(unmarked(args[i]))) is out or
                                                                 kept[i] is not None and st.files.get(self.kept_name(said_as[i])) is st.out) for i in at)
            quiet = itself and name in GREPS and words is not None and ("q" in words.letters or not {"--quiet", "--silent"}.isdisjoint(args))
            if itself and not quiet and name != "cat" and any(map(unmarked, out or ())):
                self.went = None
                return HIDDEN
            at |= {i for i, arg in enumerate(args) if arg in ("-", "/dev/stdin")}
            texts = [None if i in lost else given.box.anew() if args[i] == "/dev/stdin" and isinstance(given.box, _Live) else            # type: ignore[attr-defined]
                     self.taken_by(name, list(map(unmarked, args)), given) if args[i] in ("-", "/dev/stdin") else "" if args[i] == "/dev/null" else
                     ("" if not quiet and st.files.get(self.kept_name(said_as[i])) is st.out else kept[i]) if kept[i] is not None else             # type: ignore[arg-type]
                     "" if out is not None and not quiet and st.files.get(self.leads_to(unmarked(args[i]))) is out else
                     _doubted(self.file(args[i] if HOLE in args[i] else plain[i], "")) if i in own else self.file(unmarked(args[i]), "") for i in sorted(at)]
            text: Optional[str] = "".join("" if i in lost else HOLE if one is None else one for i, one in zip(sorted(at), texts))     # (cat a >>a: "input
            # file is output file")
            named = [unmarked(args[i]) for i in sorted(at)]
            if words is not None and sorted(at) == words.files and (name in GREPS or name in jh_filters.SUMS or name == "paste" and len(at) > 1):
                of_files = [(one, None if i in lost else HOLE if said_ is None else unmarked(said_) if HOLE not in said_ else said_)
                            for i, one, said_ in zip(sorted(at), named, texts)]
            args = [arg for i, arg in enumerate(args) if i not in at]
        else:
            text = given.text if shown or name not in _MAKERS else self.reads_from(name, args, given)
        if at and words is None and not shown:                      # grep -f a: that one is a file, and it reads its input all the same
            self.stands_by(name, plain, given)
        if any(OF_OTHERS in one for one in (text or "", *args)) and not (name in ("cat", "tee") or name == "echo" and args[0][:1] != "-" and "\\" not in "".join(args) or
                                                                         name in ("basename", "dirname") and "/" in args[0].rstrip("/") and OF_OTHERS not in "".join(args)[1:]):
            args = [jh_filters.of_others(one) for one in args]      # (a path that nobody knows, for whoever looks at its letters)
            text = None if text is None else jh_filters.of_others(text)
            of_files = None if of_files is None else [(jh_filters.of_others(one), None if said_ is None else jh_filters.of_others(said_)) for one, said_ in of_files]
        self.went = -1
        whole = "".join(args)
        if not shown:
            if text is not None and BROUGHT in text or BROUGHT in whole:
                return BROUGHT if name in _MAKERS else HOLE
            if HIDDEN in whole or text is not None and HIDDEN in text:
                return HIDDEN if name in _MAKERS else HOLE
        if any(arg and not arg.strip(HOLE) for arg in args) and (not shown or not any(map(unmarked, args))):
            return HOLE                                             # an argument of which nothing is known
        if text is not None and not shown and HOLE in text and not text.strip(HOLE + "\n"):
            return HOLE
        if at and (name == "wc" or name in ("head", "tail", "tac") and len(texts) > 1 or name in ("head", "tail") and "-v" in args):
            if HOLE in whole + (text or ""):                        # (they say the names, and take each file for itself)
                return HOLE
            said = self.each_file(name, list(map(unmarked, args)), named, [unmarked(one or "") for one in texts])
            return HIDDEN if said is None else said
        cost, voice, reads = jh_sed.COST[0], self.voice(name, args), bool(st.opts.get("xpg_echo"))
        line, read = [name] + (args if shown else list(map(unmarked, args))), text if text is None or shown else unmarked(text)
        some = self.by_tools(lambda: jh_filters.prints(line, read, reads, voice, of_files))
        self.count[0] += (jh_sed.COST[0] - cost) >> 8
        if some.refused:                                            # (it takes none of that: nothing is printed, and nothing is read)
            self.went = some.status
            if before is not None and name not in _TAKES_APART:     # (a base64 -d reads it, and then finds what is wrong)
                given.text = before
            return ""
        if some.text is not None:
            said = some.text
            self.went = some.status if HOLE not in whole + (text or "") or not some.status and name not in GREPS and name not in ("expr", "bc") else None
            if itself and name == "cat" and any(out or ()):         # ("input file is output file"; and one of them goes on for ever)
                self.went = None if self.by_tools(lambda: jh_sed.of("box")) or not any(map(unmarked, out or ())) else _FAILS
            if text is not None and not shown and HOLE in text and _COUNTS_RE.match(" ".join([name, *args])):
                return HOLE
            if name in ("cat", "tee") and text is not None and HOLE in text and said == read:       # (it prints what it reads)
                return HOLE.join(map(unmarked, text.split(HOLE)))
            if text is not None and text[:2] == HOLE + "\n" and HOLE not in said + whole and said[-1:] == "\n" and "\n" in said[:-1] and name in _BY_LINE:
                said = HOLE + "\n" + said                           # (lines from outside: what becomes of them are lines of their own)
            if not shown and HOLE not in said and (HOLE in whole or text is not None and HOLE in text):
                end = len(said.rstrip("\n"))                        # (made of a text with a part that nobody knows: so it is not known exactly,
                at_end = HOLE not in whole and (text or "").rstrip("\n").find(HOLE) == len((text or "").rstrip("\n")) - 1
                said = HOLE * (not at_end) + said[:end] + HOLE + said[end:]                         # and where its parts stand, nobody knows either)
            return said
        if name == "bc" and text is not None and HOLE in text and HOLE not in whole and jh_filters.gives_numbers(unmarked(text)):
            return HOLE                                             # (a sum with a part that nobody knows)
        if name in ("expr", "seq"):                                 # (they read nothing)
            return HIDDEN if HOLE not in whole and re.search(r"[A-Za-z]{3}", whole) else HOLE       # (expr / 2: it only says that this is no sum)
        if text is not None and (text.strip() or text and HOLE not in whole + text):
            knows = HOLE not in whole + text or _SAYS_RE.search(text) is not None
        else:
            knows = self.is_written_here(args)
        return HIDDEN if name in _MAKERS and knows else HOLE

    def of_the_others(self, name: str, args: List[str], words: jh_tree.Words, lost: Set[int], given: Input) -> str:
        """cat a b, and there is no a: the program says so, and what it prints of the others"""
        self.says(HIDDEN)
        rest, others = [arg for i, arg in enumerate(args) if i not in lost], [i for i in words.files if i not in lost]
        whole, said = " ".join(args), ""
        if name in _STOPS_THERE or name == "paste" and "s" not in words.letters:
            pass
        elif name in ("awk", "gawk", "mawk") and jh_tree.reads_input(name, [arg for i, arg in enumerate(args) if i not in words.files]) is False:
            return self.printed_out(name, [name, *(arg for i, arg in enumerate(args) if i not in words.files)], given)             # (it opens none of them)
        elif name in ("awk", "gawk", "mawk"):                       # (it stops at the first one that is missing, and what it does at the end is not done)
            before = [i for i in others if i < min(lost)]
            said = HIDDEN if "BEGIN" in whole or before and "END" in whole else self.printed_out(name, [name, *args[:min(lost)]], given) if before else ""
        elif others and name in ("head", "tail") and not ("q" in words.letters or "--quiet" in args or "--silent" in args):
            box, first, old = self.by_tools(lambda: jh_sed.of("box")), min(lost) < others[0], re.match("-[0-9]", args[0]) is not None
            if name == "tail" and old and not box:                  # (tail -1 a b: it takes one of them)
                pass
            elif name == "tail" and box or len(others) > 1 or "v" in words.letters:                  # (with several files each has its name in front:
                said = self.printed_out(name, [name, *rest], given)                                  # which of them counts those it did not find)
            else:
                said = self.printed_out(name, [name, rest[0], "-v", *rest[1:]] if old else [name, "-v", *rest], given)
            said = "\n" * (box and first and name == "head") + said
        elif others or name == "wc" and len(words.files) > 1:
            said = HIDDEN if name in ("wc", "paste") else self.printed_out(name, [name, *rest], given)
        if name not in GREPS or self.went != 0 or not ("q" in words.letters or {"--quiet", "--silent"} & set(args)):       # (grep -q a b c: found, and
            self.went = self.says_no(name) if name != "cat" or not self.by_tools(lambda: jh_sed.of("rust")) else len(lost) & 255                  # that is all
        return said

    def model_of(self, args: List[str]) -> Optional[Tuple[str, str]]:
        """mktemp /a/b.XXXXXX.c: what stands before those signs, and behind them. None: it is not told that"""
        words, folder, end, i = [], "", "", 0                       # type: List[str], str, str, int
        while i < len(args):
            one, i = args[i], i + 1
            m = re.match("(?s)-([dqut]*)p(.*)|--(tmpdir|suffix)(?:=(.*))?$", one)
            if m is not None and m.group(3) == "suffix":
                end = m.group(4) if m.group(4) is not None else args[i] if i < len(args) else ""
                i += m.group(4) is None
            elif m is not None:
                folder = m.group(4) or "/tmp" if m.group(3) else m.group(2) or (args[i] if i < len(args) else "")
                i += not m.group(3) and not m.group(2)
            elif one[:1] != "-":
                words.append(one)
            elif "t" in one and one[:2] != "--":
                folder = folder or "/tmp"
        m = re.fullmatch("(?s)(.*?)X{3,}([^X/]*)", words[0]) if len(words) == 1 and not any(mark in words[0] + folder + end for mark in (HOLE, HIDDEN, BROUGHT)) else None
        return None if m is None else ((folder.rstrip("/") + "/" if folder else "") + m.group(1), m.group(2) + end)

    def says_no(self, name: str) -> Optional[int]:
        """The number with which a program ends that does not find a file"""
        if name in GREPS or name in ("sort", "cmp", "diff"):
            return 2
        if name in ("sed", "awk", "gawk", "mawk", "xxd"):
            return 1 if self.by_tools(lambda: jh_sed.of("box")) else 2
        if name == "fold":                                          # (that of one distributor finds nothing wrong with it)
            return None if self.by_tools(lambda: jh_sed.of("red")) else 1
        return 1 if name in _ENDS_WITH_ONE else _FAILS

    def each_file(self, name: str, words: List[str], files: List[str], texts: List[str]) -> Optional[str]:
        """wc, head, tail and tac that are given files by name: what they print for each of them, with its name where they say it. None: that is not
        followed (several numbers in a row: how wide each of them stands depends on the program)"""
        quiet = any(one in ("-q", "--quiet", "--silent") for one in words)
        loud = any(one in ("-v", "--verbose") for one in words)
        words = [one for one in words if one not in ("--", "-q", "--quiet", "--silent", "-v", "--verbose")]
        outs: List[str] = []
        if name == "tail" and len(files) > 1 and re.match("-[0-9]", "".join(words[:1])) and not self.by_tools(lambda: jh_sed.of("box")):
            self.says(HIDDEN)                                       # (tail -1 a b: it takes one of them)
            self.went = 1
            return ""
        for text in texts:
            some = self.by_tools(functools.partial(jh_filters.prints, [name] + words, text))
            self.count[0] += len(text) >> 6
            if some.refused:
                self.went = some.status
                return ""
            if some.text is None or HOLE in some.text or HIDDEN in some.text:
                return None
            outs.append(some.text)
        if name == "wc":
            if len(files) != 1 or len(words) != 1 or re.fullmatch(r"-[lcwmL]", words[0]) is None or re.fullmatch(r"[0-9]+\n", outs[0]) is None:
                return None
            return "%s %s\n" % (outs[0][:-1], files[0])
        if name == "tac" or quiet or len(files) == 1 and not loud:
            return "".join(outs)
        input_ = "-" if name == "tail" and self.by_tools(lambda: jh_sed.of("box")) else "standard input"
        return "\n".join("==> %s <==\n%s" % (input_ if file == "-" else file, out) for file, out in zip(files, outs))

    def voice(self, name: str, args: List[str]) -> str:
        """Whose echo or printf that is: the others have their own way with a \\, and with -e. "": it is a program (env echo, /bin/echo)"""
        if self.outside > 1:
            return ""
        if name == "echo" and (any("\\" in one for one in args) or args and args[0][:1] == "-") or name == "printf" and any("\\" in one for one in args):
            self.reads_as("dash", "ash")
        return self.at.kind

    def brings(self, name: str, args: List[str]) -> None:
        """curl and wget, and a program that nobody knows which is given an address"""
        st, said = self.at, " " + " ".join(args) + " "
        if name == "wget":
            shown = re.search(r" -\w*O ?(?:-|/dev/stdout) | --output-document[= ](?:-|/dev/stdout) ", said) is not None
        else:
            shown = re.search(r" -\w*[oO](?! ?(?:-|/dev/stdout) )| --(?:output|remote-name)\b(?![= ]- )", said) is None
        if shown:
            some = [arg for arg in map(jh_filters.as_written, args) if re.match(r"[\w./:@%?&=+~,#-]+\Z", arg)]
            st.brought = (" ".join([name, *some]) if any(ADDRESS_RE.search(arg) for arg in some) else " ".join([name, *some, '"$URL"']))[:400]
            self.say(BROUGHT)
        self.ended(None)

    def function(self, name: str) -> Optional[Tuple["Follower", Node]]:
        """The function that has this name now. (One that is written down somewhere, and is not known by now: only the runs that guess call it.)"""
        st = self.at
        return st.defs.get(name) or (None if st.guess or name in st.gone else self.functions.get(name))

    def behind_a_list(self, argv: List[str], at: int) -> List[str]:
        """The words of a command. When the first of them is what the shell lists of itself ($(export), $(trap), $SECONDS), that is no program: such a list begins
        with a word of the shell, or with one that has a = in it, or is a number. Where it is empty, what stands behind it is the command"""
        listed = _LISTS_RE.match(self.text, at) if argv and argv[0][:1] == HIDDEN else None
        if listed is None or listed.group(2) and self.function(listed.group(2)) is not None or \
                listed.group(3) and (not self.reads_as("bash") or listed.group(3) in self.at.none or listed.group(3) in self.at.haunted):
            return argv
        return [argv[0][1:]] * (len(argv[0]) > 1) + argv[1:]

    def is_one_word(self, where: Tuple[int, int, int]) -> bool:
        """Does the program stand in quotes there, so that what it comes to is one word in any case?"""
        a = self.programs.get(where[1], where[1])
        return _QUOTED_WORD_RE.match(self.text, a) is not None and LIST_RE.match(self.text, a + 1) is None

    def asks(self, name: str, args: Optional[List[str]], given: Input, known: Optional[Tuple["Follower", Node]] = None) -> None:
        """A function of the script"""
        st, (home, body) = self.at, known or self.functions[name]
        if st.calls >= _CALLS:
            self.count[1] |= 1                                      # (named as not read in full: what it would set, nobody has followed)
            self.say(HOLE)
            return self.ended(None)
        key, shot = (self.known_as(home), body[3]), None                       # type: Tuple[int, int], Optional[_Shot]
        if not st.looked and (key in st.recurs or any(one[0] == key for one in st.frames)):
            st.recurs.add(key)
            self.count[0] += (len(st.now) + _size(st.rows) + len(st.files)) >> 3
            self.count[0] += (len(st.files) + sum(map(len, st.files.values()))) >> 3
            shot = _Shot((None if args is None else [_alike(one) for one in args], given.text, st.strict > 0, st.loose > 0, st.loops > 0,
                    {one: _alike(held) for one, held in st.now.items()},
                    {one: _all_alike(row) for one, row in st.rows.items() if type(row) is not _Stack},  # pylint: disable=unidiomatic-typecheck
                    {(_alike(one), _alike("".join(some))) for one, some in st.files.items()}, _signs_alike(st.files),
                    set(st.fixed), dict(st.refs), dict(st.traits), dict(st.opts), set(st.none), set(st.gone), dict(st.defs)))
            same = [one[1] for one in st.frames if one[0] == key]
            if shot in same:
                self.say(HOLE if args is None or any(HOLE in one or BROUGHT in one for one in args) else HIDDEN)
                return self.ended(None)                             # the same call, and all is as it was then: a shell would never be through with it
            if args is not None and any(HOLE in one or BROUGHT in one or "*" in one for one in args) and len(same) >= 8 and same[-1] is not None and same[-2] is not None and \
                    _roughly(same[-1][0]) == _roughly(shot[0]) and same[-1].is_about(shot) and same[-2].is_about(same[-1]):
                for one, held in same[-1][5].items():               # (how deep it goes, nobody knows; and so what grows on the way down)
                    if one in st.now and _alike(st.now[one]) != held:
                        st.now[one] = HOLE
                self.say(HOLE)
                return self.ended(None)
        st.frames.append((key, shot))
        line, st.at_line = st.at_line, st.read_with.get(key, st.aliases)                          # (a function knows the aliases that there were as it was read)
        bound, alikes = (st.args_mark, st.arg_alikes, st.args_far), self.alike_in(args)            # (what "$1" names, outside and in the function)
        before, st.args = st.args, args
        st.arg_alikes = alikes
        loose, st.entered = st.entered, st.loose
        st.own.append(_Names())
        st.own[-1].fronted, st.fronts = st.fronts, False
        st.set_before.append(None)
        named = name or home.called_there.get(key, "")              # (or another function has that name by now)
        st.stack.append(named if name or named in home.functions and home.functions[named][1] is body else "")
        names = st.rows.get("FUNCNAME")
        st.rows["FUNCNAME"] = _calls(st)
        st.calls += 1
        around, st.edges = st.edges, st.edges + "f"
        was, home.st = home.st, st
        home.reached.add(body[3])
        self.goes_into(self.known_as(body), home, lambda: home.lists_in([body]))
        try:
            home.node(body, given, body[3])
            self.trapped("RETURN")
        except Leave as e:
            if e.kind != "return":                                  # (break: out of a loop that stands around the call, to the one shell that has not forgotten it)
                self.takes_along(e, st.own[-1], True)
                raise
            self.trapped("RETURN")
        finally:
            self.comes_out()
            home.st, st.edges = was, around
            st.calls -= 1
            st.args, st.entered, st.new_args = before, loose, False
            st.args_mark, st.arg_alikes, st.args_far = bound
            st.stack.pop()
            st.frames.pop()
            st.at_line = line
            if names is None:
                st.rows.pop("FUNCNAME", None)
            else:
                st.rows["FUNCNAME"] = names
            opts = st.set_before.pop()
            if opts is not None:                                    # local -
                st.opts = opts
            names_ = st.own.pop()
            self.goes_back(names_, st.own[-1] if names_.fronted else None)

    def shell(self, args: List[str], plain: List[str], given: Input, where: Tuple[int, int, int], called: str = "sh", zero: Optional[str] = None) -> None:
        """sh, sh -c text, sh file, sh -s. `called`: the word that it is called by, which is its $0, where it is not told that it has another name (`zero`)"""
        name = unmarked(called).rpartition("/")[2]
        by_name, sure = name not in ("bash", "rbash") or zero is not None and unmarked(zero).rpartition("/")[2].lstrip("-") == "sh", name not in ("zsh", "ksh")
        opts: Dict[str, Any] = {"$-": None, "$0": called if zero is None else zero}                # (which shell it is, and so its letters: nobody says)
        st = self.at
        reader = st.kind, st.by_name, st.posix
        st.kind, st.by_name, st.posix = st.sh if by_name else "bash", by_name, by_name             # (it is the one that is started that reads its own options)
        try:
            i, letters = self.begun_with(args, plain, opts) if sure else self.begun_like(args, plain)
        finally:
            st.kind, st.by_name, st.posix = reader
        if letters is None:                                         # (an option that is none to it: it does not begin)
            self.says(HIDDEN)
            return self.ended(i == 0, 2)
        if "c" in letters:                                          # sh -c text name: $0 is name
            if i >= len(args):
                self.says(HIDDEN)
                return self.ended(False, 2)
            if i + 1 < len(args):
                opts["$0"] = args[i + 1]
            return self.handed(args[i], where, args[i + 2:], False, opts, by_name, sure=sure)
        if i < len(args) and "s" not in letters:
            here = plain[i] == "/dev/stdin"
            if not here:
                if self.is_missing(args[i]):
                    self.says(HIDDEN)
                    return self.ended(False, 2 if by_name and st.sh != "bash" else 127)
                opts["$0"] = args[i]
            text = given.all() if here else "" if plain[i] == "/dev/null" else self.script_in(args[i])
            if text is None and self.reads_it(given, False):        # (nobody knows what it does, and whether it reads the input)
                given.all()
            return self.handed(text, where, args[i + 1:], True, opts, by_name, sure=sure)
        self.handed(given.all(), where, args[i:], True, opts, by_name, sure=sure)

    def begun_like(self, args: List[str], plain: List[str]) -> Tuple[int, Optional[str]]:
        """zsh -c a, ksh a: how many words are options, and their letters. (Which ones it takes, nobody follows)"""
        i, letters = 0, ""
        while i < len(args) and plain[i][:1] in ("-", "+") and plain[i] not in ("-", "--"):
            letters += plain[i][1:] if plain[i][:2] != "--" else ""
            i += 1 + (plain[i][-1:] in ("o", "O") and plain[i][:2] != "--")
        return i + (plain[i:i + 1] in (["-"], ["--"])), letters

    def begun_with(self, args: List[str], plain: List[str], opts: Dict[str, Any]) -> Tuple[int, Optional[str]]:
        """sh -eu -o pipefail -c a: how many words are options, and their letters; what they turn on is put into `opts`. None: one of them is none to this
        shell, and nothing is run (and 0 words: it says that all went well)"""
        st, i, letters, longs = self.at, 0, "", []                  # type: State, int, str, List[Tuple[str, bool]]
        while i < len(args):
            one = plain[i]
            if one in ("-", "--"):
                i += 1
                break
            if HOLE in one or HIDDEN in one:                        # (a word that nobody knows. In front of -c it is one of the options)
                if one[:1] in ("-", "+") or not one.strip(HOLE + HIDDEN) and any(re.match(r"-\w*c\w*\Z", other) for other in plain[i + 1:]):
                    i += 1
                    continue
                break
            if one[:1] not in ("-", "+") or len(one) < 2:
                break
            i += 1
            if one[:2] == "--":
                if self.reads_as("ash"):                            # (busybox passes over it)
                    continue
                if self.reads_as("dash") or letters or one[2:] not in _LONG_STARTS:
                    return 1, None
                if one in ("--version", "--help"):
                    self.say(HIDDEN)
                    return 0, None
                if one == "--posix":
                    opts["posix"] = True
                i += one in ("--rcfile", "--init-file")
                continue
            for n, c in enumerate(one[1:], 1):
                if c == "o" or c == "O" and not self.reads_as("dash", "ash"):
                    if i >= len(args):
                        return (0 if self.reads_as("ash") else 1), None
                    longs.append((plain[i], one[0] == "-"))
                    if c == "O":
                        if plain[i] not in _SHOPTS:
                            return 1, None
                        opts[longs.pop()[0]] = one[0] == "-"
                    i += 1
                elif c in "csil" or c == "D" and st.kind == "bash":
                    letters += c
                else:
                    if _takes_set(self, c, []) and not (c in "rD" and not self.reads_as("dash", "ash")):
                        return 1, None
                    letters += c
                    opts[c] = one[0] == "-"
        for long, on in longs:
            if _takes_set(self, "", [long]):
                return (0 if self.reads_as("ash") else 1), None
            opts[_LETTERS.get(long, long)] = on
        if "i" in letters:
            opts["expand_aliases"] = True
        return i, letters

    def in_its_text(self, a_file: bool, does: Callable[[], None]) -> None:
        """eval a, . file: does the shell know in there that the no of all of it is asked for? In a file dash and busybox do not"""
        st = self.at
        was = st.tested, st.outer, st.edges
        if a_file and st.tested and self.reads_as("dash", "ash"):
            st.tested = 0
        st.outer = st.tested
        st.edges += "."
        try:
            does()
        finally:
            st.tested, st.outer, st.edges = was

    def leaks(self, code: int) -> int:
        """The number of a no. In a | declare 1a, where the command is itself a part of a pipe, bash shows its own one for that"""
        return code if self.at.edges[-1:] == "|" and self.at.kind == "bash" else 1

    def handed(self, text: Optional[str], where: Tuple[int, int, int], args: Optional[List[str]], file: bool = False,
               opts: Optional[Dict[str, Optional[bool]]] = None, by_name: bool = True, given: Optional[List[str]] = None, sure: bool = True,
               a_list: bool = False, perhaps: bool = False) -> None:
        """A text that a shell runs: it is gone through, and written down plainly where that tells something. No args: in this very shell. `file`:
        the shell reads it as a file, and not as the text behind -c. `opts`: a shell of its own, and how it is set as it begins. `by_name`: one that
        was called sh, and nobody says which that is. `given`: the words behind . file. `sure`: it is none that has a grammar of its own (zsh, ksh).
        `a_list`: it is a=(b c), out of a text; what nobody knows in it is still that when it stands in the list. `perhaps`: nobody says that a shell runs it"""
        st = self.at
        if st.left and text is not None and (HOLE in text or any(unmarked(one) in unmarked(text) for one in st.left)):
            self.count[0] += len(text) >> 4                         # (a loop that was not followed to its end left a download command in a name: what
            self.count[1] |= 1                                      # its other turns would have made of that is run here, and the file is named)
        if text is not None and text.lstrip(" \n\t" + HOLE)[:1] == BROUGHT:
            self.tells(where, st.brought + " | sh")
            text = None
        if text is not None and HIDDEN in text and not a_list:      # (a part of what is run here is nothing that this reader follows: the file is named)
            self.count[1] |= 1
        sure = sure and not perhaps and text is not None and HOLE not in text and HIDDEN not in text and _OF_ANOTHER_RE.match(text) is None
        holed = text is not None and HOLE in text and not a_list
        st.dropped = st.dropped or holed or text is not None and HIDDEN in text
        if text is not None and not a_list:
            if holed and _UNKNOWN_WORD_RE.search(text) is not None:                                # (f $a b: one run has it that there is no such word, and one
                st.asked += 1                                       # that it is one. What it is only a part of is read without it)
                if st.guess:
                    st.worlds.add("several")
                text = _UNKNOWN_WORD_RE.sub(_KEPT_WORD, text) if self.keeps_words() else text
            text = self.run_on(unmarked(text).replace(ZERO, "").replace(_KEPT_WORD, HOLE))
        if text is not None and not text.strip() and not holed and HIDDEN not in text:                                     # (nothing to run, and that goes well)
            return self.ended(True)
        if text is None or not text.strip() or st.calls >= _CALLS:
            if text is None:                                        # (what it does to files, nobody knows)
                st.files.others()
            self.count[1] |= st.calls >= _CALLS
            self.say(HOLE)
            return self.ended(None)
        shot: Any = None
        if any(one[0] == text for one in st.running):
            self.count[0] += (len(st.now) + _size(st.rows)) >> 3
            shot = None if args is None else [_alike(one) for one in args], {one: _alike(held) for one, held in st.now.items()}, \
                {one: _all_alike(row) for one, row in st.rows.items() if type(row) is not _Stack}      # pylint: disable=unidiomatic-typecheck
            if any(one == (text, shot) for one in st.running):      # (a script that runs itself: once more, and all is as it was then)
                self.say(HOLE)
                return self.ended(None)
        inner = self.another(text)
        inner.perhaps_run = perhaps and inner.perhaps_run is not False
        was, inner.st = inner.st, st
        left: Optional[Leave] = None
        reader = st.kind, st.by_name, st.posix, st.opts
        if opts is not None:                                        # (it is read in the grammar of the shell that it is handed to)
            st.kind, st.by_name, st.posix, st.opts = st.sh if by_name else "bash", by_name, by_name, opts
        tree = inner.parsed(0, len(inner.text))
        taken = inner.taken_there(0, len(inner.text))
        st.kind, st.by_name, st.posix, st.opts = reader
        if taken is not None and sure:
            self.not_taken[0] += 1
        elif taken is not None:                                     # (the part that nobody knows can make a line of it that a shell takes: once so, and once so)
            st.asked += 1
            taken = None if st.guess is False else taken
        st.calls += 1
        st.running.append((text, shot))
        self.goes_into(self.known_as(tree), inner, lambda: [tree])

        def does() -> None:
            before, stack, below, news, own, sources = st.args, st.stack, st.below, st.new_args, st.own, st.sources
            bound = st.args_mark, st.arg_alikes, st.args_far, st.shell_mark
            if args is not None or given is not None:
                alikes = self.alike_in(args) if args is not None else {}
                st.args = list(given if args is None else args)     # type: ignore[arg-type]
                st.arg_alikes = alikes
            st.new_args = st.new_args and args is None
            how = st.kind, st.by_name, st.posix, st.main, st.tested, st.edges, st.undone, st.before_it, st.fed, st.outer, st.shields
            if opts is not None:                                    # (a shell of its own)
                st.edges, st.undone, st.before_it, st.fed = "", {}, None, False
                self.begun_anew(inner, by_name, opts)
                st.posix, st.main, st.tested, st.outer, st.shields = by_name, st.alone, 0, 0, 0
                st.shell_mark = st.new_mark()
                st.own, st.sources, st.jobs = [], 0, False
                st.by_name = by_name
                st.kind = st.sh if by_name else "bash"
                st.zero = opts["$0"] if isinstance(opts.get("$0"), str) else None                   # type: ignore[assignment]
                st.stack, st.below = [], None
            ended = None
            try:
                if opts is not None and st.opts.get("n") and st.guess is not None:                 # (sh -n -c a: nothing of it is run)
                    raise Leave("exit")
                try:
                    if opts is not None and "BASH_ENV" in st.now:
                        inner.reads_first()
                    if not tree:                                    # (no command in it: remarks alone)
                        self.ended(True)
                    inner.follow(tree, st.given if args is None else st.given.again(), True, file, taken)
                except NotTaken:                                    # (behind an eval bash goes on)
                    if args is None and self.reads_as("dash", "ash"):
                        self.stops()
                    if args is None and self.by_the_book():
                        if not st.shields:
                            self.stops(None)
                        self.ended(False, 2)
                except (Leave, Fails) as e:
                    if args is None:
                        if isinstance(e, Leave):
                            self.comes_through(e)
                        raise
                    ended = e if isinstance(e, Leave) else None
                if args is not None:
                    inner.at_end(ended)
            finally:
                if args is not None or given is not None and not (st.new_args and st.kind == "bash" and not own):
                    st.args = before
                    st.args_mark, st.arg_alikes, st.args_far = bound[:3]
                st.shell_mark = bound[3]
                st.new_args = news if args is not None else st.new_args and given is None
                st.stack, st.below, st.own, st.sources = stack, below, own, sources
                st.kind, st.by_name, st.posix, st.main, st.tested, st.edges, st.undone, st.before_it, st.fed, st.outer, st.shields = how
        before, begun = dict(st.now) if holed and args is None else {}, len(st.out or ())
        self.count[0] += len(before) >> 4
        try:
            if args is None:
                does()
            else:
                self.apart(does)
        except Leave as e:
            left = e
        finally:
            if holed:
                self.marks_all(before if args is None else None, begun)
            self.comes_out()
            st.calls -= 1
            st.running.pop()
            inner.st = was
        if was is None:
            self.tells_for(inner, where, hash(text))
        if left is not None:
            raise left

    def tells_for(self, inner: "Follower", where: Tuple[int, int, int], text: int) -> None:
        """What a text of its own has to tell, now that it was run, is told at the place that has it run"""
        key = where[0], where[2], text
        last, times, ways = self.seen.get(key, (-1, 0, 0))
        is_more = inner.given_to_tell() != last                     # (run again with other arguments, it can tell something else: asked again,
        if is_more or len(inner.own_kinds) != ways:                 # a few times; then the file is named. And when a shell read it in a way of its own)
            if times < _ASKED_AGAIN:
                said = unmarked(inner.telling())
                self.seen[key] = inner.given_to_tell(), times + is_more, len(inner.own_kinds)
                if said:
                    self.tells(where, said)
                    self.misread.update([said] if inner.is_misread else ())
            elif is_more:
                self.count[1] |= 1

    def marks_all(self, before: Optional[Dict[str, str]], begun: int) -> None:
        """A text was run of which nobody knows a part: what it printed (behind so many pieces), and what it set, can be something else as well"""
        st = self.at
        if st.out is not None and len(st.out) > begun and HOLE not in "".join(st.out[begun:]):
            st.out[-1] = _doubted(st.out[-1])
        for name, said in list(st.now.items()) if before is not None else ():
            if before.get(name) is not said and before.get(name) != said and HOLE not in said and HIDDEN not in said and name not in _SET_BY_SHELL:         # type: ignore[union-attr]
                st.now[name] = said + HOLE

    def numbered(self, n: int, function: str) -> str:
        """$1 of a function has a name of its own among the values that the lines are read with"""
        return "%d %s" % (n, function) if function else str(n)

    def tells(self, where: Tuple[int, int, int], said: str) -> None:
        held = self.handed_on.setdefault(where, [])
        if said not in held and len(held) < 64:
            held.append(said)
        elif said not in held:
            self.count[1] |= 1                                      # (more than are written out: the file is named)

    # -- tests ----------------------------------------------------------------------------------------------------------------

    def out_of_text(self, name: str, key: str) -> str:
        """let 'a[$"1"]=2', read 'a[$"1"]', x='a[$"1"]'; ${!x}: where a script has that the quotes go, and out of a text the sign stays. That is no sum, and the
        line ends there; where the keys are names it is a key"""
        if '$"' in key and not self.reads_as("dash", "ash"):
            if not self.is_keyed(name):
                raise Drops
            return key.replace('$"', '\\$"')
        return key

    def looks_at(self, args: Sequence[Any]) -> None:
        """[[ -v a[1+] ]]: also where no more is asked than whether there is one, a place that is no sum ends the line"""
        for sign, one in zip(args, args[1:]):
            m = _ITEM_RE.match(one) if sign == "-v" and isinstance(one, str) else None
            if m and m.group(2) not in ("@", "*") and not self.is_keyed(m.group(1)) and not self.reads_as("dash", "ash"):
                self.out_of_text(m.group(1), m.group(2))
                try:
                    self.index(m.group(1), m.group(2), True)
                except NoPlace:
                    pass

    def comes_to_it(self, before: List[Any], out: List[Any]) -> bool:
        """[[ a && b =~ c ]]: does the shell surely look at what stands behind these?"""
        signs = {one for one in before if isinstance(one, str)}
        return signs <= {"!"} or signs == {"&&"} and decided(out[:-1], self.is_there) is True

    def matched(self, said: str, a: int, b: int, sure: bool) -> Optional[bool]:
        """[[ said =~ what stands there ]]. What was found is in BASH_REMATCH then. None: nobody can say. `sure`: the shell looks at it in any case"""
        st = self.at
        self.unsure = self.homes = False
        spot, self.spot = self.spot, (a, b)
        try:
            signs = self.signs_in(self.text[a:b])
        finally:
            self.spot = spot
        if signs is not None and SIGNS_RE.search(self.text, a, b) is not None:
            self.offer(a, b, "".join(c for c, _ in signs))
        held: Dict[str, List[str]] = {HOLE: [BROUGHT if BROUGHT in said else HOLE if HOLE in said or self.unsure else HIDDEN]}
        fits: Optional[bool] = None
        if signs is not None and len(signs) <= 400 and not self.unsure and not self.homes and unmarked(said) == said and not self.reads_as("ash") and (said.isascii() or HOMES_RE.search(said) is None) and \
                st.opts.get("nocasematch", False) is False and not (("[", False) in signs and any(itself and c in _OF_FINDS for c, itself in signs)):
            old = "".join("\\" + c if itself and c in _OF_FINDS else c for c, itself in signs)      # (what stands in quotes is only itself)
            try:
                fits = not old or jh_sed.Find(old, True, True, "", False).asks(said)
                if sure and fits:
                    find = jh_sed.Find(old, True, False, "", False) if old else None
                    m = find.find.search(said) if find is not None else None
                    held = {"0": [m.group()], **{str(n): [one or ""] for n, one in enumerate(m.groups(), 1)}} if m is not None else {"0": [""]}
                elif sure:
                    held = {}
            except ValueError:                                      # (more than is read here, or it costs too much)
                pass
        if "BASH_REMATCH" not in st.fixed:
            st.now.pop("BASH_REMATCH", None)
            st.rows["BASH_REMATCH"] = held
        return fits

    def decided_of(self, parts: List[Any]) -> Optional[bool]:
        """[[ ... ]]"""
        out: List[Any] = []
        i = 0
        while i < len(parts):
            part = parts[i]
            if isinstance(part, str):
                if part in ("<", ">") and self.reads_as("ash"):     # (a file, there)
                    return None
                out.append({"&&": "-a", "||": "-o"}.get(part, part))
                i += 1
                continue
            if _SIGNS_IN_IT_RE.search(self.text, *part) and self.st is not None and self.st.files.any() and self.reads_as("ash"):
                names = self.words_at(*part)                        # (there f?.txt stands for the files that fit, as in [ ])
                if len(names) != 1:
                    return None
                said = names[0]
            else:
                said = self.one_word(part[0], part[1], 1, True)
            if self.text[part[0]] in "$`" and (not said or " " in said) and self.reads_as("ash"):
                return None                                         # (no word at all, or several: nobody can say what [ makes of that)
            sign = self.text[slice(*parts[i + 1])] if i + 2 < len(parts) and isinstance(parts[i + 1], tuple) else ""
            if sign in ("=", "==", "!=", "=~") and isinstance(parts[i + 2], tuple):
                fits = self.like(said, *parts[i + 2]) if sign != "=~" else self.matched(said, *parts[i + 2], self.comes_to_it(parts[:i], out))
                if sign != "=~" and _QUOTED_SIGNS_RE.search(self.text, *parts[i + 2]) and self.reads_as("ash"):
                    fits = None                                     # ([[ ab == "a*" ]]: a yes, there)
                out.append(("is", fits if fits is None or sign != "!=" else not fits))
                i += 3
                continue
            if sign in _NUMBERS and isinstance(parts[i + 2], tuple) and not (_DECIMAL_RE.fullmatch(said) and _DECIMAL_RE.fullmatch(self.text[slice(*parts[i + 2])])) \
                    and self.reads_as("ash"):                       # (numbers, there, as in [ a -lt b ])
                out.append(("is", decided([said, sign, self.one_word(*parts[i + 2])], None, 0, True)))
                i += 3
                continue
            if sign in _NUMBERS and isinstance(parts[i + 2], tuple):                                # [[ a -lt b ]]: both are sums
                try:
                    x, y = self.sum(said, -1, True), self.sum(self.one_word(*parts[i + 2]), -1, True)
                    out.append(("is", None if HOLE in x + y or HIDDEN in x + y else _NUMBERS[sign](int(x), int(y))))
                except Drops:
                    raise
                except Fails:
                    out.append(("is", False))
                i += 3
                continue
            out.append(said)
            i += 1
        if out[:1] == ["-v"] and len(parts) > 1 and isinstance(parts[1], tuple):
            m = _GUARDED_KEY_RE.match(self.text, *parts[1])
            if m is not None and not self.reads_as("ash"):          # [[ -v a['$b'] ]], [[ -v a[~0] ]]: these signs stay, and make no sum
                if self.is_keyed(m.group(1)):
                    return None
                if self.text.startswith(("~]", "~+]"), m.end(1) + 1) or self.from_on(52):
                    raise Drops
                return None
            self.looks_at(out)
        return decided(out, self.is_there)


_SIGNS_IN_IT_RE = re.compile(r"(?<!\\)[*?\[]")
_OF_FINDS = frozenset(".[]()*+?{}|^$\\")                             # the signs of a pattern behind =~


def decided(args: Sequence[Any], files: Optional[Callable[[str, str], Optional[bool]]], deep: int = 0, whole: bool = False) -> Optional[bool]:
    """[ ... ] and test; None when nobody can say. `files`: says so of a file (Follower.is_there). `whole`: it is the test of the shell itself, which
    says NoNumber where it wants a whole number and has none"""
    if not args:
        return False
    if deep > 40:
        return None
    if len(args) == 3 and (args[1] in _COMPARES or args[1] in _NUMBERS) and isinstance(args[0], str) and isinstance(args[2], str):
        x, y = args[0], args[2]
        if any(mark in x + y for mark in (HOLE, HIDDEN, BROUGHT)) or not (x + y).isascii() and jh_filters.NO_LETTER_RE.search(x + y) is not None:
            return None
        if not (x + y).isascii() and HOMES_RE.search(x + y) is not None:                            # (which path it is, the machine knows. But it is the same)
            return args[1] != "!=" if x == y and args[1] in ("=", "==", "!=") else None
        if args[1] in ("<", ">") and not _same_order(x, y):          # (which of two texts comes first: the language that a machine is set to decides)
            return None
        if args[1] in _NUMBERS:                                     # [ x -lt 1 ]: test wants whole numbers, and without them that is a no
            if whole and not (_WHOLE_RE.match(x) and _WHOLE_RE.match(y)):
                raise NoNumber
            return _NUMBERS[args[1]](int(x), int(y)) if _WHOLE_RE.match(x) and _WHOLE_RE.match(y) else False
        return _COMPARES[args[1]](x, y)
    if whole and not deep and len(args) in (2, 3) and all(isinstance(one, str) and one == unmarked(one) and one not in ("!", "(", ")", "-a", "-o") for one in args):
        if len(args) == 2 and re.fullmatch(r"-[A-Za-z]", args[0]) is None or len(args) == 3 and re.fullmatch(r"-[a-z][a-z]|[=!<>]=?|=~", args[1]) is None:
            raise NoNumber                                          # [ a b ], [ a b c ]: the shell wants a sign of a test there, and that is a 2
    for sign in ("-o", "-a"):                                       # (what binds least comes first)
        if sign in args[1:-1]:
            at = list(args).index(sign, 1)
            a, b = decided(args[:at], files, deep + 1, whole), decided(args[at + 1:], files, deep + 1, whole)
            if sign == "-o":
                return True if a or b else None if a is None or b is None else False
            return False if a is False or b is False else None if a is None or b is None else True
    if args[0] == "!" and len(args) > 1:
        a = decided(args[1:], files, deep + 1, whole)
        return None if a is None else not a
    if args[0] == "(" and args[-1] == ")" and len(args) > 2:
        return decided(args[1:-1], files, deep + 1, whole)
    if len(args) == 1:
        if isinstance(args[0], tuple):
            return args[0][1]                                       # type: ignore[no-any-return]
        return True if unmarked(args[0]) else None if args[0] else False
    if len(args) == 2 and isinstance(args[1], str):
        if args[0] in ("-n", "-z"):
            return None if args[1] and not unmarked(args[1]) else bool(args[1]) == (args[0] == "-n")
        if files is not None and args[0] in _FILE_TESTS:
            return files(args[0], args[1])
    return None


_FILE_TESTS = frozenset("-e -f -d -s -x -L -h -r -w -b -c -p -S".split())


_WHOLE_RE = re.compile(r"[ \t\n\v\f\r]*[-+]?[0-9]{1,18}[ \t\n\v\f\r]*\Z")


def _same_order(x: str, y: str) -> bool:
    """Do two texts stand in the same order on every machine? Only where they are the same, or made of digits alone"""
    return x == y or re.fullmatch("[0-9]*", x + y) is not None


_COMPARES: Dict[str, Callable[[str, str], bool]] = {
    "=": lambda a, b: a == b, "==": lambda a, b: a == b, "!=": lambda a, b: a != b, "<": lambda a, b: a < b, ">": lambda a, b: a > b,
    }
_DECIMAL_RE = re.compile(r"-?(?:0|[1-9]\d{0,17})")
_QUOTED_SIGNS_RE = re.compile(r"[\"'\\][^\s]*[*?\[]|[*?\[][^\s]*[\"'\\]")
_SETS_ALONE_RE = re.compile(r"\s*[A-Za-z_]\w*=[^\s;|&()<>]*\s*")
_NUMBERS: Dict[str, Callable[[int, int], bool]] = {
    "-eq": lambda a, b: a == b, "-ne": lambda a, b: a != b, "-lt": lambda a, b: a < b, "-le": lambda a, b: a <= b, "-gt": lambda a, b: a > b, "-ge": lambda a, b: a >= b}


def _calls(st: State) -> Dict[str, List[str]]:
    """FUNCNAME: the function that runs, the one that called it, and so on"""
    row = {str(n): [one or HOLE] for n, one in enumerate(reversed(st.stack))}
    row[HOLE if st.below is None else str(len(row))] = [HOLE if st.below is None else st.below]
    return _Stack(row, st)


def _status(st: State) -> str:
    """$? as a text"""
    return "0" if st.went else HOLE if st.went is None or st.code is None else str(st.code)


_DRAWERS = 1024                                                     # in so many drawers a table holds its keys; and an eighth of that where it was made of a text


def _asked_kinds(words: List[str], sign: str = "-") -> str:
    """declare -ga, declare +A: which kinds of arrays do the options say? "a", "A", "Aa" or none"""
    return "".join(c for c in "Aa" if any(one[:1] == sign and c in one and re.match(r"[-+][A-Za-z]+\Z", one) for one in words[1:]))


def _has(words: List[str], letter: str) -> bool:
    """declare -ga: is that letter one of its options?"""
    return any(one[:1] == "-" and letter in one and re.match(r"-[A-Za-z]+\Z", one) for one in words[1:])


_GIVES_A_LIST_RE = re.compile(r"\b(?:export|alias)\b[\"']?[ \t]+[^\s;|&)`]|\b(?:declare|typeset|local|allexport)\b|\bset\b[^;|&\n]*-\w*a|\$[\w{(][^;|&\n]*[\s\"']\w+=")


_BY_ITSELF = frozenset(("BASH_SOURCE", "PIPESTATUS", "FUNCNAME"))    # (arrays that bash itself fills)
_SET_BY_SHELL = frozenset(("IFS", "PWD", "OLDPWD", "OPTIND", "_"))
_COUNTS_RE = re.compile(r"wc\b|[ef]?grep (?:.* )?(?:-[a-zA-Z]*c|--count\b)")
_BY_LINE = frozenset(("sed", "cut", "tr", "sort", "uniq", *GREPS))
_NO_QUOTES_RE = re.compile(r"""(?:[^ \t\n'"\\|&;()<>!{}*\[\]?^$`~#]|(?<!^)(?<![=:])~|(?<!^)#)*\Z""")
_OUR_MARKS = HOLE + HIDDEN + SPLIT + BROUGHT + EMPTY
_BY_LETTER = {"\n": "\\n", "\t": "\\t", "\r": "\\r", "\a": "\\a", "\b": "\\b", "\f": "\\f", "\v": "\\v", "\x1b": "\\E", "'": "\\'", "\\": "\\\\"}


def _as_set_says(value: str, kind: str, posix: bool) -> str:
    """How bash, dash and ash write a value in what set prints"""
    if kind != "bash":                                              # 'it'"'"'s'
        out = []
        while True:
            text, _, _ = value.partition("'")
            marks = len(value) - len(text) - len(value[len(text):].lstrip("'"))
            out.append("'%s'" % text + ('"%s"' % ("'" * marks) if marks else ""))
            value = value[len(text) + marks:]
            if not marks or not value:
                return "".join(out)
    if not posix and any(ord(c) < 32 and c not in _OUR_MARKS or c == "\x7f" for c in value):
        return "$'%s'" % "".join(_BY_LETTER.get(c) or (c if c in _OUR_MARKS or c.isprintable() else "\\%03o" % ord(c) if ord(c) < 128 else HIDDEN) for c in value)
    if _NO_QUOTES_RE.match(value):
        return value
    return "\\'" if value == "'" else "'%s'" % value.replace("'", "'\\''")


def _in_single_quotes(value: str) -> str:
    """A text as dash and busybox write it down: 'it'"'"'s'"""
    parts = re.split("('+)", value)
    return "".join('"' + one + '"' if n % 2 else "'" + one + "'" for n, one in enumerate(parts) if one or not n)


def _shows(name: str, words: List[str], sets: int = 0) -> bool:
    """declare -p a, alias a, trap, umask, shopt -p, cd -: they print what the shell holds, and that is not followed here. `sets`: how many a=b it has"""
    options = [one for one in words if len(one) > 1 and one[0] in "-+" and one != "--"]
    rest = [one for one in words if one not in options and one != "--"]
    letters = "".join(one[1:] for one in options if one[1] != "-")
    if name in ("declare", "typeset", "local", "export", "readonly"):
        return "p" in letters or not rest and not sets or name in ("declare", "typeset") and ("f" in letters or "F" in letters)
    if name == "alias":
        return "p" in letters or not sets and not rest or any("=" not in one for one in rest)
    if name == "trap":
        return not rest or bool(set(letters) & set("plP"))
    if name == "shopt":
        return not set(letters) & set("suq")
    if name == "umask":
        return not rest
    if name == "cd":
        return "-" in words
    if name in ("rm", "mkdir", "chmod", "touch"):
        return "v" in letters or "c" in letters and name == "chmod" or any(one[:3] in ("--v", "--c") for one in options)
    return False


def _wrong_letter(letters: Optional[str], words: Sequence[str], signs: str = "-") -> bool:
    """Stands an option there that a command with these letters does not have? (What a word is that nobody knows, nobody can say)"""
    i = 0
    while letters is not None and i < len(words) and len(words[i]) > 1 and words[i][0] in signs and words[i] != "--":
        one, i = words[i], i + 1
        for n, c in enumerate(one[1:], 2):
            if c in (HOLE, HIDDEN, SPLIT, BROUGHT):
                return False
            at = letters.find(c)
            if at < 0 or c == ":":
                return True
            if letters[at + 1:at + 2] == ":":                       # (exec -a b, exec -ab)
                i += n == len(one)
                break
    return False


def _looks_up(argv: List[str]) -> bool:
    """command -v a, command -p -V a: it looks for a, and does not run it"""
    for one in argv[1:]:
        if re.match(r"-[pvV]+\Z", one) is None:
            return False
        if one.strip("-p"):
            return True
    return False


def _signal(shell: Follower, said: str) -> str:
    """The name of a signal behind trap, as the shell that reads here takes it: HUP for hup, SIGHUP and 1. "": it knows none that is called so"""
    if HOLE in said or HIDDEN in said or BROUGHT in said:
        return HOLE
    if jh_sed.plain_digits(said):
        n = int(said) if len(said) < 10 else 65
        return _SIGNALS[n] if n < len(_SIGNALS) else str(n) if n < 65 else ""
    name = said.upper()
    long, name = name[:3] == "SIG", name[3:] if name[:3] == "SIG" else name
    if name == "EXIT":
        return name if not long or shell.reads_as("ash") else ""
    if name in ("DEBUG", "RETURN", "ERR"):
        return name if not long and not (shell.reads_as("dash") if name == "ERR" else shell.reads_as("dash", "ash")) else ""
    if name == "POLL":
        return "IO" if shell.reads_as("ash") else ""
    if name not in _SIGNALS and _REAL_TIME_RE.match(name) is None or (long or name == "STKFLT") and shell.reads_as("dash"):
        return ""
    return name


def _bare(argv: List[str]) -> List[str]:
    """Without sudo, env A=b, exec and the like"""
    while argv and argv[1:2] not in (["-v"], ["-V"]) and not (argv[0] == "command" and _looks_up(argv)):
        name = unmarked(argv[0]).rpartition("/")[2]
        if name not in _BEFORE:
            break
        argv = _without_first(argv, name)
    return argv


def _without_first(argv: List[str], name: str) -> List[str]:
    """nice -n 5 a: a. (Whatever looks like an option of the program that starts it, is one)"""
    argv, takes = argv[1:], _TAKES.get(name, "")
    while argv and (argv[0][:1] == "-" and (argv[0] != "-" or name in ("env", "su")) or "=" in argv[0] and name in ("env", "sudo") or name in ("timeout", "nice", "ionice") and jh_sed.plain_digits(argv[0][:1])):
        argv = argv[1 + (len(argv[0]) == 2 and argv[0][1] in takes):]
    return argv


# The programs that only start another one: their options without a value, those with one, the same as long words, those that are not followed here, and
# what they end with where they take none of what they are given: from GNU, Rust and util-linux, and from busybox. (time: the program, not the word of bash)
_BEGINS = {"nohup": ("", "", "", "", "", 125), "nice": ("", "n", "", "adjustment", "", 125), "ionice": ("t", "cn", "ignore", "class classdata", "pPuhV pid pgid uid", 1),
           "stdbuf": ("", "ioe", "", "input output error", "", 125), "setsid": ("w", "", "wait", "", "cfhV ctty fork", 1),
           "timeout": ("v", "ks", "foreground preserve-status verbose", "kill-after signal", "fp", 125),
           "time": ("apvq", "fo", "append portability verbose quiet", "format output", "", 125),
           "env": ("iv", "u", "ignore-environment debug", "unset", "0CSafP null chdir split-string argv0 file block-signal default-signal ignore-signal list-signal-handling", 125)}
_BEGINS_IN_BOX = {"nice": ("", "n", "", "", "", 1), "ionice": ("", "cn", "", "", "p", 1), "setsid": ("", "", "", "", "c", 1), "timeout": ("", "ks", "", "", "", 1),
                  "env": ("i", "u", "ignore-environment", "unset", "0 null", 1), "time": ("vpa", "fo", "", "", "", 1)}
_A_TIME_RE = re.compile(r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)[smhd]?\Z")
_NO_TIME_RE = re.compile(r"(?!inf|nan|0x)(?:[A-Za-z/-]|\.(?![0-9])|[0-9]+[a-ce-gi-ln-rt-z]|\Z)", re.I)
_ODD_TIME_RE = re.compile(r"\s*\+?(?:0x[0-9a-f]+|[0-9]+e[0-9]+|[0-9]+[smhd]?|inf(?:inity)?)\Z", re.I)


def _fits_there(name: str, letter: str, value: str, box: bool) -> Optional[bool]:
    """nice -n 5, timeout -s TERM 5, stdbuf -o L: does the program take this value? None: that is not known"""
    if HOLE in value or HIDDEN in value:
        return None
    if name == "timeout" and letter != "s":
        if _A_TIME_RE.match(value):
            return True if not box or value.strip("0.smhd") else None                                   # (timeout 0 a: one busybox ends it at once)
        return not box if _ODD_TIME_RE.match(value) else False if _NO_TIME_RE.match(value) else None
    if name == "timeout":
        plain = value[3:] if value[:3] == "SIG" else value
        return True if plain in _SIGNALS[1:] or jh_sed.plain_digits(value) and int(value) < 65 else False if re.match(r"[A-Z]+\Z", value) else None
    if name == "stdbuf":
        return value == "0" or jh_sed.plain_digits(value) or value == "L" and letter != "i" or (None if re.match("[0-9]", value) else False)
    if name == "ionice" and letter == "c":
        return True if value in ("0", "2", "3") else None if value in ("1", "realtime") else not box if value in ("none", "best-effort", "idle") else False
    if name in ("nice", "ionice"):
        return True if re.match(r"[-+]?[0-9]+\Z" if name == "nice" else r"[0-7]\Z", value) else False if re.match(r"[A-Za-z]|\Z", value) else None
    return name == "time" or "=" not in value and value != ""


def _begins(name: str, words: List[str], box: bool) -> Tuple[int, Optional[int]]:
    """nice -n 5 a: how many of these words stand in front of the command that is started. -1: that is not known. -2: none is started, and beside it
    stands what the program ends with - 0 where it prints something of its own. -3: that is known, but not followed"""
    if box and name not in _BEGINS_IN_BOX:                          # (nohup takes no options there, and there is no stdbuf)
        return (0, None) if name == "nohup" and words and words[0] != "--help" else (-2, 127 if name == "nohup" and not words else None)
    alone, valued, long_alone, long_valued, others, no = (_BEGINS_IN_BOX if box else _BEGINS)[name]
    i, given = 0, ""
    while i < len(words) and words[i][:1] == "-" and (words[i] != "-" or name in ("env", "nice") and (box or name == "env")):
        one = unmarked(words[i])
        i += 1
        if HOLE in one or HIDDEN in one:
            return -1, None
        if one == "-":
            if name == "nice":
                return -2, no
            continue
        if one == "--" and not (box and name in ("nice", "ionice")):
            break
        letters, value = one[1:], None                              # type: str, Optional[str]
        if name == "nice" and re.match(r"-[-+]?[0-9]+\Z", one):
            given += "n"
            continue
        if one[:2] == "--":
            word, is_there, said = one[2:].partition("=")
            if box and (word == "help" or not long_alone):
                return -2, None if word == "help" else no
            some = [each for each in ("help version "[:0 if box else None] + long_alone + " " + long_valued + " " + others).split() if each.startswith(word) and len(each) > 2]
            if not some or not word:
                return -2, no
            word = word if word in some else some[0] if len(some) == 1 else ""
            if word in ("help", "version"):
                return -2, 0
            if word in long_alone.split() and not is_there:
                continue
            if word not in long_valued.split():
                return (-2, no) if word in long_alone.split() else (-3, None)
            letters, value = word[0] if word != "classdata" else "n", said if is_there else None
            letters = {"adjustment": "n", "unset": "u"}.get(word, letters)
        for j, letter in enumerate(letters):
            if letter in alone:
                continue
            if letter not in valued:
                return (-2, 0) if name == "time" and letter == "V" else (-3, None) if letter in others.partition(" ")[0] else (-2, no)
            given += letter
            if one[:2] != "--" and letters[j + 1:]:
                value = letters[j + 1:]
            elif value is None:
                if i >= len(words):
                    return -2, no
                value = unmarked(words[i])
                i += 1
            fits = _fits_there(name, letter, value, box)
            if not fits:
                return (-1 if HOLE in value or HIDDEN in value else -3, None) if fits is None else (-2, no)
            break
    if name == "timeout":
        fits = _fits_there(name, "", unmarked(words[i]), box) if i < len(words) else False
        if not fits:
            return (-1 if HOLE in words[i] or HIDDEN in words[i] else -3, None) if fits is None else (-2, no)
        i += 1
    while name == "env" and i < len(words) and "=" in words[i]:
        i += 1
    if name == "env":
        return i, None
    if i >= len(words):                                             # (nice, ionice: they print what holds now)
        return -2, 0 if name in ("nice", "ionice") and not given else no
    if name == "stdbuf" and not given:
        return -2, no
    if box and name == "ionice" and "c" not in given:               # (what stands there is the number of a program)
        return -2, None if jh_sed.plain_digits(unmarked(words[i])) or HOLE in words[i] else no
    return i, None


def _started(argv: List[str], box: bool, st: State) -> Tuple[List[str], Optional[Tuple[Optional[int]]]]:
    """nice nohup a b: a b, without what starts it. And where one of these programs takes none of what it is given: from that one on, and what it ends with"""
    box = box or jh_sed.of("box")
    while argv and not (argv[0] == "command" and _looks_up(argv)):
        name = unmarked(argv[0]).rpartition("/")[2]
        if name not in _BEFORE or name not in _BEGINS and argv[1:2] in (["-v"], ["-V"]):
            break
        n, code = _begins(name, argv[1:], box) if name in _BEGINS else (-1, None)
        if n == -3:                                                 # (setsid -c a: with a terminal it starts a, and without one it does not)
            st.asked += 1
        if n == -2 or n == -3 and st.guess is False:
            return argv, (code,)
        box = box or name == "busybox"
        argv = argv[1 + n:] if n >= 0 else _without_first(argv, name)
    return argv, None


def _split_by_env(said: str) -> Optional[List[str]]:
    """env -S "a 'b c' d": the words that env makes of it. None: with something in it that is not followed"""
    out: List[str] = []
    for m in re.finditer(r"""[ \t\n\v\f\r]+|((?:'[^'\\]*'|"[^"\\$]*"|[^ \t\n\v\f\r'"\\$#]|(?<=[^ \t\n\v\f\r])\#)+)|(.)""", said, re.S):
        if m.group(2) is not None:
            return None
        if m.group(1) is not None:
            out.append(re.sub(r"""'([^']*)'|"([^"]*)\"""", lambda q: (q.group(1) or "") + (q.group(2) or ""), m.group(1)))
    return out


def _split_place(argv: List[str]) -> Optional[Tuple[int, str, List[str]]]:
    """Where env -S text a stands in these words: the place of the option, the text, and what follows it"""
    for n, one in enumerate(argv[:-1]):
        if unmarked(one).rpartition("/")[2] == "env" and (n == 0 or not _bare(argv[:n])):
            i = n + 1
            while i < len(argv) and unmarked(argv[i])[:1] == "-":
                m = re.match(r"-[iv0]*S(.*)|--split-string(?:=(.*))?\Z", argv[i], re.S)
                if m is not None:
                    said = m.group(1) or m.group(2)
                    return (i, said, argv[i + 1:]) if said else (i, argv[i + 1], argv[i + 2:]) if i + 1 < len(argv) else None
                i += 1 + (argv[i] in ("-u", "-C"))
    return None


def _doubted(text: Optional[str]) -> Optional[str]:
    """What is printed there, or something else: a mark says so, before the end of the last line"""
    if text is None or HOLE in text:
        return text
    bare = text.rstrip("\n")
    return bare + HOLE + text[len(bare):]


def _gives(front: str, words: Sequence[str]) -> Tuple[List[Tuple[str, Optional[str]]], int]:
    """env -i -u a b=c d: what d sees of names - ("", None), nothing of what there was; (a, None), no a; (b, c) - and how many words that were.
    sudo a=b c, exec -c d"""
    out: List[Tuple[str, Optional[str]]] = []
    i, more, takes = 0, True, _TAKES.get(front, "")
    while i < len(words):
        one = unmarked(words[i])
        if more and one == "-" and front == "env":
            out.append(("", None))
        elif more and one == "--":
            more = False
        elif more and one[:2] == "--":
            if front == "env" and one == "--ignore-environment":
                out.append(("", None))
            elif front == "env" and one[:7] == "--unset":
                out.append((one[8:] if one[7:8] == "=" else unmarked(words[i + 1]) if i + 1 < len(words) else "\0", None))
                i += one[7:8] != "="
        elif more and one[:1] == "-" and len(one) > 1:
            for n, c in enumerate(one[1:], 2):
                if c in takes:
                    said = one[n:] or (unmarked(words[i + 1]) if i + 1 < len(words) else "")
                    i += not one[n:]
                    if front == "env" and c == "u":
                        out.append((said or "\0", None))
                    break
                if front == "env" and c == "i" or front == "exec" and c == "c":
                    out.append(("", None))
        elif "=" in one and front in ("env", "sudo"):
            more = False
            out.append((one.partition("=")[0] or "\0", words[i].partition("=")[2]))
        else:
            break
        i += 1
    return out, i


def _called_by(front: str, words: Sequence[str], before: Optional[str]) -> Optional[str]:
    """exec -a b, exec -cla b, exec -ab, env --argv0=b: the name that a program is told it was called by. None: no other than its own"""
    for i, one in enumerate(words):
        said = unmarked(one)
        m = re.match(r"-[cl]*a", said) if front == "exec" else re.match(r"--argv0=|-[iv0]*a|--argv0\Z", said)
        if m is not None:
            return said[m.end():] or (words[i + 1] if i + 1 < len(words) else HOLE)
        if front == "exec" and re.match(r"-c*l", said):             # (exec -l sh: that is -sh)
            return "-" + HOLE
    return before


# ---------------------------------------------------------------------------------------------------------------------------
# Commands of the shell itself
# ---------------------------------------------------------------------------------------------------------------------------

_Does = Callable[["Follower", str, List[str], List[str], Input], None]


_PADDED_RE = re.compile(r"[ \t\n\v\f\r]*([-+]?[0-9]+)[ \t\n\v\f\r]*\Z")


_LINE_END_BEHIND_RE = re.compile(r"[0-9][ \t]*[\n\v\f\r][ \t\n\v\f\r]*\Z")


def _padded(shell: Follower, text: str) -> Any:
    """A number with blanks around it, as bash takes one. Before 5.3 only blanks and tabs can stand behind it"""
    m = _PADDED_RE.match(text)
    return None if m is not None and text[m.end(1):].strip(" \t") and not shell.from_on(53) else m


def _number_given(shell: Follower, args: List[str], plain: List[str]) -> Tuple[str, int]:
    """The number that shift, return, exit, break and continue are given, as the shell takes it that reads here. "": none stands there; "n": this
    one; "?": a word that nobody knows; "many": a number, and more words behind it than bash takes; "no": no number to this shell"""
    if not plain:
        return "", 0
    if any(one != args[i] for i, one in enumerate(plain)):
        return "?", 0
    if len(plain) == 1 and jh_sed.plain_digits(plain[0]) and len(plain[0]) < 10:
        return "n", int(plain[0])                                   # (to every shell)
    if shell.reads_as("ash"):                                       # (digits and nothing else. What stands behind them, it does not look at)
        if not jh_sed.plain_digits(plain[0]):
            return "no", 0
        return ("n", int(plain[0])) if len(plain[0]) < 10 else ("?", 0)                            # (beyond that it counts as nobody would)
    if shell.reads_as("dash"):                                      # (blanks around it, a + before it. What stands behind it, it does not look at)
        m = _PADDED_RE.match(plain[0])
        if m is None or len(m.group(1)) > 40 or not 0 <= int(m.group(1)) < 1 << 31:
            return "no", 0
        return "n", int(m.group(1))
    words = plain[1:] if plain[0] == "--" else plain
    if not words:
        return "", 0
    m = _padded(shell, words[0])
    if m is None or len(m.group(1)) > 40 or not -(1 << 63) <= int(m.group(1)) < 1 << 63:
        return "no", 0
    return ("many", 0) if len(words) > 1 else ("n", int(m.group(1)))


def _too_many(shell: Follower) -> None:
    """exit 1 2, break 1 2: "too many arguments", says bash, and it leaves out all that it was at"""
    shell.says(HIDDEN)
    code = 2 if "$" not in shell.at.edges and shell.at.edges.rstrip(".")[-1:] != "|" and shell.from_on(53) else 1            # (a 1 in a $( ), wherever in it)
    shell.ended(False, code)
    raise Drops(code)


def _leave(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    st = shell.at
    kind, n = _number_given(shell, args, plain)
    by_return = name == "return"
    if name in ("break", "continue"):                               # (behind this, nothing of the loop is read any more)
        shell.ended(True)
        if (kind == "no" or kind == "n" and n < 1) and shell.reads_as("dash", "ash"):
            shell.says(HIDDEN)                                      # (no number of loops: they end there, in a loop or not)
            shell.stops()
        loops, in_a_trap = shell.out_of()
        if in_a_trap and (kind != "n" or n > loops or n < 1):       # (trap "break" USR1: the loop that this comes in)
            st.leaves = {"no": ("exit", GONE), "many": ("exit", REFUSED)}.get(kind, (name, 1)) if kind != "n" else (name, n - loops) if n > 0 else ("break", REFUSED)
        if not loops:
            return
        if kind == "many":                                          # (bash: "too many arguments", and it leaves out all that it was at)
            return _too_many(shell)
        if kind == "n" and n < 1:                                   # (bash: "loop count out of range", and it leaves all of them)
            shell.says(HIDDEN)
            shell.ended(False, 1)
            if st.opts.get("e") and not st.tested:
                shell.ends_at_a_no()
            raise Leave("break", REFUSED)
        if kind == "?":                                             # (out of how many loops, nobody knows: the file is named)
            shell.count[1] |= 1
        if kind != "no":
            raise Leave(name, min(n, loops) if kind == "n" else 1)  # (more than there are: all of them)
        shell.says(HIDDEN)                                          # (bash: "numeric argument required", and it ends there)
        shell.ended(False, 2 if shell.from_on(53) else 128)
        name = "exit"
    else:
        if name == "return" and not st.in_function and not st.sources and kind != "many":          # (not in a function: bash says no, and goes on.
            if not shell.reads_as("dash", "ash"):                   # dash and ash end there)
                shell.says(HIDDEN)
                if shell.ends_by_the_book():
                    shell.stops()
                return shell.ended(False, 2)
            name = "return" if st.ending else "exit"
        if kind == "many":                                          # (bash: "too many arguments": it leaves out all that it was at, and is still there)
            return _too_many(shell)
        if kind == "no":
            shell.says(HIDDEN)
            if shell.reads_as("dash", "ash"):
                shell.stops()
            if name == "exit" and not shell.ends_by_the_book() and shell.from_on(53):               # ("numeric argument required": the newer bash goes on,
                return shell.ended(False, 2)                        # and those before it end there)
            shell.ended(False, 2)
        elif kind == "?":
            shell.ended(None)
        elif not kind:                                              # (as it stands)
            st.went, st.code = shell.seen_status()
            st.sub = None
        elif kind == "n":
            if not (0 <= n < 256 or name == "return" and shell.reads_as("dash")):
                n &= 255
            shell.ended(n == 0, n)
    if not st.strict and st.loose > (st.entered if name == "return" else 0):                       # (only a guess leads here: what stands below is run just as well)
        return
    if name == "return" and shell.reads_as("dash", "ash") and st.opts.get("e") and not st.tested and st.went is not True:
        shell.ends_at_a_no()                                        # (set -e: to dash and busybox that return is itself what went wrong, and they end in the function)
    gone = Leave(name)
    gone.returned = by_return
    raise gone


def _test(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    if name == "[" and (not plain or plain[-1] != "]"):             # [ a = a  and  [ a = a ]<CR>: "missing ]", and that is a 2
        if args and any(mark in args[-1] for mark in (HOLE, HIDDEN, BROUGHT)):
            return shell.ended(None)                                # (nobody knows the last word)
        if not (plain and plain[-1][:1] == "]" and shell.reads_as("dash")):                        # (dash looks at the first sign of it alone)
            shell.says(HIDDEN)
            return shell.ended(False, 2)
    if "==" in plain[1:-1] and "=" not in plain and shell.reads_as("dash"):
        shell.says(HIDDEN)
        return shell.ended(False, 2)
    if "-v" in plain:
        shell.looks_at(args)
    if shell.at.kind == "bash" and any(one in _NUMBERS for one in plain) and any(_LINE_END_BEHIND_RE.search(one) for one in args) and not shell.from_on(53):
        args = ["-" if _LINE_END_BEHIND_RE.search(one) and (args[i - 1:i] or [""])[0] in _NUMBERS or _LINE_END_BEHIND_RE.search(one) and (args[i + 1:i + 2] or [""])[0] in _NUMBERS
                else one for i, one in enumerate(args)]             # [ $'1\r' -eq 1 ]: no number to those before 5.3
    try:
        shell.ended(decided(args[:-1] if name == "[" else args, shell.is_there, 0, True))
    except NoNumber:                                                # [ a -eq 1 ]: "integer expression expected", and that is a 2
        shell.says(HIDDEN)
        shell.ended(False, 2)


def _nothing(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    shell.ended(name != "false")


_READ_TAKES = {"bash": ("ersE", "adinNptu"), "dash": ("r", "p"), "ash": ("rs", "dnptu")}         # read -r, read -d x: the signs that each shell takes
_SHELL_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def _read_as(shell: Follower, plain: List[str]) -> Tuple[Optional[int], List[str], int, int, Dict[str, str]]:
    """read with these words, as the shell takes them that reads here: the number that it ends with where it refuses them and reads nothing (None:
    it reads); the names; how many of them it sets (-1: all. Else one stands behind them that is no name to it); the number that it ends with
    then; and what the options say: r for -r, and those that take a word (-d x, -n 3, -u 3, -a row)"""
    opts, i, takes = {}, 0, ("r", "p")                              # type: Dict[str, str], int, Tuple[str, str]
    kind = ""
    while i < len(plain) and len(plain[i]) > 1 and plain[i][0] == "-":
        one, i = plain[i], i + 1
        if one == "--":
            break
        for j, c in enumerate(one[1:], 1):
            if c not in takes[0] + takes[1] and not kind:           # (not one that every shell takes)
                kind = "ash" if shell.reads_as("ash") else "dash" if shell.reads_as("dash") else "bash"
                takes = _READ_TAKES[kind]
            if c in takes[0]:
                if c == "E" and not shell.from_on(53):              # (that one is new)
                    return 2, [], 0, 0, opts
                opts[c] = c
                continue
            if c not in takes[1] or not one[j + 1:] and i == len(plain):                           # (no option to it, or one without its word)
                return 2, [], 0, 0, opts
            opts[c], i = (one[j + 1:], i) if one[j + 1:] else (plain[i], i + 1)
            if c in "nN":
                opts["#"] = opts[c]                                 # (of two numbers the second one counts, and one N is enough)
            break
    if kind == "bash" and any(c in opts and (_padded(shell, opts[c]) is None or len(opts[c]) > 40 or int(opts[c]) < 0) for c in "nNu") or \
            "t" in opts and re.fullmatch(r"[0-9]+\.?[0-9]*|\.[0-9]+|", opts["t"]) is None and kind == "bash" or \
            "a" in opts and _SHELL_NAME_RE.match(opts["a"]) is None:
        return 1, [], 0, 0, opts                                    # (bash: no number, no name of a row)
    if kind == "ash" and (any(c in opts and not (jh_sed.plain_digits(opts[c]) and len(opts[c]) < 10) for c in "nu") or
                          "t" in opts and re.fullmatch(r"[0-9]+\.?[0-9]*", opts["t"]) is None):
        return 2, [], 0, 0, opts
    names = plain[i:]
    if names and all(_SHELL_NAME_RE.match(one) for one in names):
        return None, names, -1, 0, opts
    if (kind or "ash" if shell.reads_as("ash") else kind) == "ash":                                 # (one that is no name: it reads nothing)
        return (1 if names else None), names, -1, 0, opts
    if kind == "dash" or not kind and shell.reads_as("dash"):       # (it wants a name. a=1 is the name a to it; at one that is none it ends with a 2)
        names = [one.partition("=")[0] for one in names]
        good = next((n for n, one in enumerate(names) if _SHELL_NAME_RE.match(one) is None), len(names))
        return (None if names else 2), names, good if good < len(names) else -1, 2, opts
    good = next((n for n, one in enumerate(names) if _SHELL_NAME_RE.match(one) is None and _ITEM_RE.match(one) is None), len(names))
    if names and not good:                                          # (bash looks at the first name before it reads)
        return 1, names, 0, 1, opts
    return None, names, good if good < len(names) else -1, 1, opts


_ALONE_RE = re.compile(r"(?<!\\)(?:\\\\)*\\\Z")
_ODD_END_RE = re.compile(r"\\(?:" + ZERO + r"|\W\W*\Z)")


def _without_its_end(line: str, by: str, count: int) -> str:
    """read x of a line 'a b\\ ': where the last name gets more than one word, bash takes away the blanks at the end, also those behind a \\"""
    signs, words, inside = [one for one in re.findall(r"\\.|.", line, re.S) if one != "\\\n"], 0, False
    for one in signs:
        parts = len(one) == 1 and one in by
        words, inside = words + (not parts and not inside), not parts
    while words > count and signs and signs[-1][-1] in by:
        signs.pop()
    return "".join(signs)


def _so_many(text: str, count: int, raw: bool, mark: str, each: bool) -> Tuple[str, Optional[bool], str]:
    """read -n 3: so many signs of a text, and no more of it than a line. What was read, as it stands there; was there enough of it (None: nobody can
    say); and what is left. `mark`: what ends a line ("": read -N 3 takes what it finds). `each`: a \\ is one of the signs, and so is a zero byte"""
    i, n, sure = 0, 0, True
    while n < count:
        if i >= len(text):
            return text, False if sure else None, ""
        c, i = text[i], i + 1
        if c == mark:
            return text[:i - 1], sure or None, text[i:]
        if c == HOLE:                                               # (what nobody knows can be nothing)
            sure = False
        elif c == "\\" and not raw:
            n += each
            if n >= count:                                          # (and then there is no sign for it to stand before)
                return text[:i - 1], sure or None, text[i:]
            if i >= len(text):
                return text[:i - 1], False if sure else None, ""
            n, i = n + (each or text[i] != "\n"), i + 1
        else:
            n += each or c != ZERO
    return text[:i], sure or None, text[i:]


def _read(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    """read -r a b: a line of what stands on the input"""
    st, names, mark, count, array, raw = shell.at, [], "\n", 0, "", False                              # type: State, List[str], str, int, str, bool
    other, counts, waits = "", "", None                             # type: str, str, Optional[str]   # (`counts`: n is read -n 3, and N is read -N 3)
    rest = list(plain)
    keeps, ends = -1, 0
    if all(one == args[i] for i, one in enumerate(plain)):          # (words that are known: as the shell takes them)
        refused, names, keeps, ends, opts = _read_as(shell, plain)
        if refused is not None:
            shell.says(HIDDEN)
            return shell.ended(False, refused)
        raw, array, other, rest = "r" in opts, opts.get("a", ""), opts.get("u", "").strip(), []
        mark = (opts["d"][:1] or ZERO) if "d" in opts else mark
        counts = "N" if "N" in opts else "n" if "#" in opts else ""
        waits = opts["t"] if "t" in opts and st.kind != "dash" else None
        count = int(opts.get("#", "0"))
    elif (any(re.match(r"-r?[adnNtuesi]", one) for one in rest) or not rest) and shell.reads_as("dash") or \
            any(re.match(r"-r?[aeNi]", one) for one in rest) and shell.reads_as("ash"):
        shell.says(HIDDEN)
        return shell.ended(False, 2)
    told = names if keeps < 0 else names[:keeps]                    # (those that are set)
    keyed: List[str] = []                                           # (read -a a, where a is a table: a no, once the line is read)
    while rest:
        one = rest.pop(0)
        if one[:1] != "-" or len(one) < 2:
            names.append(one)
            continue
        m = re.match(r"-(\w*?)([adnNptui])(.*)\Z", one, re.S)
        raw = raw or "r" in (m.group(1) if m else one)
        if m:
            value = m.group(3) or (rest.pop(0) if rest else "")
            array = value if m.group(2) == "a" else array
            mark = (value[:1] or ZERO) if m.group(2) == "d" else mark
            if m.group(2) in "nN":
                counts, count = "N" if "N" in (counts, m.group(2)) else "n", int(value) if jh_sed.plain_digits(value) else -1
            other = value if m.group(2) == "u" else other
    text = given.text
    if other and other != "0":                                      # read -u 3: what the script itself opened there
        held = st.fds.get(other)
        given = held if isinstance(held, Input) else Input(HIDDEN if HIDDEN in other else None)
        text = given.text
    if array and shell.is_keyed(array):
        keyed.append(array)
    if waits is not None and not float(waits or "0"):               # read -t 0: is there something to read? Nothing is read, and nobody knows
        return shell.ended(None)
    counts = "" if counts == "n" and not count and st.kind == "ash" and shell.reads_as("ash") else counts                         # (read -n 0: a whole line there)
    if count < 0:                                                   # (read -n $a: how many of them, nobody knows)
        given.text = text = None
    if text is not None and not text.isascii():
        text = ZERO.join(map(jh_filters.no_bytes, text.split(ZERO)))                                # (bytes that are no text: as a word they are not followed)
    if counts and not count:                                        # read -n 0: nothing is read, and that is a yes
        text = ""
    some = None
    if count and text is not None and HIDDEN not in text and BROUGHT not in text:
        some = _so_many(text, count, raw, "" if counts == "N" else mark, st.kind == "ash" and shell.reads_as("ash"))
        if jh_filters.BEYOND_RE.search(some[0]) is not None:
            some, text = None, HIDDEN                               # (so many letters to one shell, so many bytes to another)
    if text is not None and HIDDEN in text:                         # (a line of what a shell knows and this reader does not follow)
        for one in told if names else ["REPLY"] * (not array):
            m = _ITEM_RE.match(one)
            if m and m.group(1) not in st.fixed:
                shell.gives(m.group(1), m.group(2), HIDDEN)
            elif one not in st.fixed:
                st.named(one, HIDDEN)
        if array and array not in st.fixed and not keyed:
            st.now.pop(array, None)
            st.rows[array] = {HOLE: [HIDDEN]}
        return shell.ended(None)
    if not {one.partition("[")[0] for one in names + [array]}.isdisjoint(st.fixed) and shell.reads_as("dash", "ash"):
        for one in names:                                           # (those before it are set)
            if one in st.fixed:
                break
            st.named(one, HIDDEN)
        shell.says(HIDDEN)
        return shell.ended(False, 2)
    if text is None or HOLE in text and not text.strip(HOLE + "\n") or BROUGHT in text:                    # (a line of what was brought, and nobody knows how many there are)
        for one in told if names else ["REPLY"] * (not array):
            m = _ITEM_RE.match(one)
            if m and m.group(1) not in st.fixed:
                shell.gives(m.group(1), m.group(2), HOLE)
            elif one not in st.fixed:
                st.named(one, HOLE if text is None or BROUGHT not in text else BROUGHT)
        if array and array not in st.fixed and not keyed:
            st.now.pop(array, None)
            st.rows[array] = {HOLE: [HOLE if text is None or BROUGHT not in text else BROUGHT]}
        return shell.ended(None)
    if mark == ZERO and HOLE in text.partition(ZERO)[0]:            # (what nobody knows can hold the end of it as well)
        text = text.replace(HOLE, HOLE + ZERO, 1)
    line, found, left = "", True, ""                                # type: str, Optional[bool], str
    if some is not None:
        line, found, left = some
    elif counts:
        left = given.text or ""
    elif raw or "\\" not in text:
        line, sign, left = text.partition(mark)
        found = bool(sign)
    else:                                                           # (a \ before the end of a line: it goes on in the next one)
        m = re.match(r"((?:\\.|[^\\%s])*)(%s|\\?\Z)" % (re.escape(mark), re.escape(mark)), text, re.S)
        line, found, left = (m.group(1), m.group(2) == mark, text[m.end():]) if m else (text, False, "")
    given.text = left
    held = st.now.get("IFS")
    by = "" if counts == "N" else held if held is not None else " \t\n"                              # (read -N 3 a b: a gets all of it)
    if not raw and not left and not found and _ALONE_RE.search(text) is not None and not shell.reads_as("dash", "ash") and not shell.from_on(53):
        for one in told if names else ["REPLY"]:                    # (a \ with nothing behind it: once that left a sign of the shell's own in the name)
            if one not in st.fixed and _NAME_RE.fullmatch(one):
                st.named(one, HIDDEN)
        return shell.ended(found)
    if not raw and "\\" in line and _ODD_END_RE.search(line) is not None:
        ends = "\\" + ZERO in line                                  # (busybox: a text ends at a zero byte that a \ stands before)
        m = re.search(r"([%s]?)\\[%s][%s]*\Z" % ((re.escape(by),) * 3), line) if by else None         # (and a blank at the end goes with the others,
        if (ends or m) and shell.reads_as("ash") or m and m.group(1) and shell.reads_as("dash") or \
                m and names and by.strip(" \t\n") and not shell.reads_as("dash", "ash") or \
                ends and not shell.reads_as("dash", "ash") and not shell.from_on(53):           # be there a \ before it)
            for one in told if names else ["REPLY"]:
                if one not in st.fixed and _NAME_RE.fullmatch(one):
                    st.named(one, HIDDEN)
            return shell.ended(found)
        if m and names and not shell.reads_as("dash", "ash"):
            line = _without_its_end(line, by, len(names))
    line = line.replace(ZERO, "")
    line = jh_filters.at_home(line) if by.strip(" \t\n") else line
    if raw or "\\" not in line:
        line = marked_at(line, by)
    else:                                                           # (a \ before a sign of IFS: it parts no words)
        line = re.sub(r"\\(.)|(.)", lambda m: (parting(m.group()) if m.group() in by else m.group()) if m.group(2) else
                      "" if m.group(1) == "\n" else quoting(m.group(1)) if m.group(1) in by else m.group(1), line, flags=re.S)
    several = -1                                                    # the first word that can be several
    if HOLE in line and (names or array):                           # read a b of a line "$c d": where nobody knows what $c is, a can be d
        known = max(line.rfind(one) for one in set(line) - set(jh_filters.BLANKS) - {HOLE}) if line.strip(HOLE + jh_filters.BLANKS) else 0
        if (m := _UNKNOWN_FIELD_RE.search(line)) is not None and m.end() <= known and st.world.several:
            several = len(parts_of(line[:m.start()], 0))
        elif m is not None and m.end() <= known:
            st.asked += 1
            if st.guess:
                st.worlds.add("several")
            line = _UNKNOWN_FIELD_RE.sub(lambda m: m.group() if m.end() > known else "", line) if st.guess else line
    if array and array not in st.fixed and not keyed:
        st.now.pop(array, None)
        st.rows[array] = {}
        items = parts_of(line, 0)
        if several >= 0:
            items = items[:several] + [HOLE] * 2
            st.rows[array][HOLE] = [HIDDEN]
        for i, part in enumerate(items[:_TURNS]):
            shell.put(array, str(i), [part])
        if len(items) > _TURNS:                                     # (more of them than are followed)
            st.rows[array][HOLE] = [HIDDEN]
            shell.not_followed(items[_TURNS:])
    for one in names if st.fixed else ():
        m = _ITEM_RE.match(one)
        if m and m.group(1) in st.fixed and not shell.is_keyed(m.group(1)):                        # (read 'a[1+]': first the place, and then the look at readonly)
            try:
                shell.index(m.group(1), m.group(2), True, True)
            except NoPlace:
                pass
    parts = parts_of(line, len(names)) if names else [unparted(line)]
    if several >= 0:
        parts = [one if i < several else HOLE if i < several + 2 and i < len(names) - 1 else HIDDEN for i, one in enumerate(parts + [""] * (len(names) - len(parts)))]
    for i, one in enumerate(names or ["REPLY"] * (not array)):
        if 0 <= keeps <= i:                                         # (no name to this shell: those before it are set, and that is a no)
            shell.says(HIDDEN)
            return shell.ended(False, ends)
        m = _ITEM_RE.match(one)
        if (m.group(1) if m else one) in st.fixed:                  # (and those behind it get nothing)
            shell.ends_by_e()
            return shell.ended(False, 2 if i + 1 < len(names) and shell.from_on(53) else 1)
        if m:                                                       # read 'a[1]'
            if not shell.gives(m.group(1), m.group(2), parts[i] if i < len(parts) else ""):
                return shell.ended(False, 2 if i + 1 < len(names) and shell.from_on(53) else 1)
            continue
        st.named(one, parts[i] if i < len(parts) else "")
        if not st.loops:
            shell.keep(one, parts[i] if i < len(parts) else "")
    shell.ended(found and array not in st.fixed and not keyed)


def _array(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    """mapfile -t a: the lines of what stands on the input"""
    st, rest, row = shell.at, list(plain), "MAPFILE"
    strips, mark, most, skips, first, adds, known = False, "\n", 0, 0, 0, False, True
    while rest:
        one = rest.pop(0)
        if len(one) < 2 or one[0] != "-":
            row = one
            break
        for i, c in enumerate(one[1:], 1):
            if c == "t":
                strips = True
                continue
            value = one[i + 1:] or (rest.pop(0) if rest else "")
            if c == "d" and len(value) < 2:                         # (-d '': up to a sign that no text of a shell holds)
                mark = value or ZERO
            elif c == "u" and jh_sed.plain_digits(value):
                held = st.fds.get(value) if value != "0" else given
                given = held if isinstance(held, Input) else Input(None)
            elif c == "n" and jh_sed.plain_digits(value):
                most = int(value)
            elif c == "s" and jh_sed.plain_digits(value):
                skips = int(value)
            elif c == "O" and jh_sed.plain_digits(value):
                first, adds = int(value), True
            elif c == "c" and jh_sed.plain_digits(value):
                pass
            else:                                                   # -C command: it runs for the lines, and that is not read
                shell.count[1] |= c == "C"
                known = False
            break
    if row in st.fixed or not _NAME_RE.fullmatch(row) or shell.is_keyed(row):
        if row in st.fixed:
            shell.ends_by_e()
        return shell.ended(False)
    text = given.all()
    if text and most and text.count(mark) >= skips + most:          # (it reads line by line, and leaves the rest)
        given.text = text.split(mark, skips + most)[-1]
    was = st.now.pop(row, None)
    others = "" if text is None else HIDDEN if HIDDEN in text else BROUGHT if BROUGHT in text else ""
    if not known or text is None or HOLE in text and not text.strip(HOLE + "\n") or first > 100_000:                   # (how many lines, nobody knows)
        st.rows[row] = {HOLE: [others or (HIDDEN if text is not None and _SAYS_RE.search(text) else HOLE)]}
        return shell.ended(None)
    if not adds or row not in st.rows:
        st.rows[row] = {"0": [was]} if adds and was is not None else {}
    lines = text.split(mark)
    lines = [line + mark for line in lines[:-1]] + [lines[-1]] * bool(lines[-1])
    lines = lines[skips:][:most or None]
    for i, line in enumerate(lines[:_TURNS]):
        shell.put(row, str(first + i), [(line[:-1] if strips and line.endswith(mark) else line).partition(ZERO)[0]])                   # (a byte 0 ends it)
    if len(lines) > _TURNS or others:                               # (the others: not followed; and there can be more in what is hidden, or was brought)
        st.rows[row][HOLE] = [others or HIDDEN]
        shell.not_followed(lines[_TURNS:])
    shell.ended(None if others or HOLE in text else True)


_SET_SIGNS = {"bash": "abefhkmnprtuvxBCEHPT", "dash": "abefimnpsuvxCEIV", "ash": "abefmnuvxCEI"}                  # set -e: the signs that each shell takes
_SET_NAMES = {"bash": frozenset(("allexport braceexpand emacs errexit errtrace functrace hashall histexpand history ignoreeof interactive-comments keyword monitor "
                                 "noclobber noexec noglob nolog notify nounset onecmd physical pipefail posix privileged verbose vi xtrace").split()),
              "dash": frozenset("allexport debug emacs errexit ignoreeof interactive monitor noclobber noexec noglob nolog notify nounset pipefail privileged stdin verbose vi xtrace".split()),
              "ash": frozenset("allexport errexit errtrace ignoreeof monitor noclobber noexec noglob notify nounset pipefail verbose vi xtrace".split())}
_SET_ALIKE = ("abefmnuvxCE", frozenset("allexport errexit ignoreeof monitor noclobber noexec noglob notify nounset verbose vi xtrace".split()))


def _takes_set(shell: Follower, signs: str, longs: List[str]) -> str:
    """Does the shell that reads here take these signs and names of options with set? "": yes; "sign", "name": one of those is none to it; "?":
    bash at -?, where nobody says how it ends"""
    if all(c in _SET_ALIKE[0] for c in signs) and all(one in _SET_ALIKE[1] for one in longs):
        return ""
    kind = "ash" if shell.reads_as("ash") else "dash" if shell.reads_as("dash") else "bash"
    if any(c not in _SET_SIGNS[kind] for c in signs):
        return "?" if kind == "bash" and all(c in _SET_SIGNS[kind] or c == "?" for c in signs) else "sign"
    if kind == "ash" and "" in longs and all(not one or one in _SET_NAMES[kind] for one in longs):
        return "?"                                                  # (busybox takes a name of no letters for one of its own)
    if kind == "dash" and "pipefail" in longs and shell.old_dash():
        return "name"
    return "name" if any(one not in _SET_NAMES[kind] for one in longs) else ""


def _turns(shell: Follower, some: List[Tuple[str, bool]]) -> None:
    """set -e, set +o noglob: the options that a set turns on or off"""
    st = shell.at
    for key, on in some:
        if key in _LETTERS.values() or key in _LONG:
            st.opts[key] = on
        if key not in _LETTERS.values() and key != "pipefail" and (key not in _LONG or shell.reads_as("dash", "ash")):
            st.opts["$-"] = None                                    # (set -r, and to dash set -o vi: its letter in $-, nobody follows)


def _set(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    st = shell.at
    if name == "set" and not plain:                                 # (it prints all that the shell holds)
        shell.say(shell.listed())
        return shell.ended(True)
    if name == "shift":
        kind, by = _number_given(shell, args, plain)
        by = by if kind == "n" else 1
        if kind == "many":                                          # (bash: "too many arguments", and it leaves out all that it was at)
            return _too_many(shell)
        if kind == "no" or by < 0:                                  # (no number to this shell: they stay. dash and ash end there)
            shell.says(HIDDEN)
            if shell.reads_as("dash", "ash"):
                shell.stops()
            if kind == "no" and shell.ends_by_the_book() and shell.from_on(53):
                shell.stops()
            return shell.ended(False, 2 if kind == "no" and shell.from_on(53) else 1)
        if st.args is None or kind == "?":
            if kind == "?":
                st.args = None                                      # (by how many, nobody knows)
            else:
                st.shifted(by)                                      # (which there are, nobody knows: "$1" is what "$2" was all the same)
            return shell.ended(None)
        far = first_several(st.args) if st.world.several else -1
        if -1 < far < by:                                           # (so many words are gone, and nobody knows whether more of them stand there)
            left = Several(HOLE)
            left.least = max(st.args[far].least - by + far, 0)      # type: ignore[attr-defined]
            st.args = [left] + st.args[far + 1:]
            return shell.ended(None)
        spilled = next((i for i, one in enumerate(st.args) if HIDDEN in one), None)
        if spilled is not None and by > spilled:
            st.args = st.args[spilled:]                             # (a word that is nobody knows how many: it stays, and what stands behind it)
            return shell.ended(None)
        if by > len(st.args):                                       # shift 5 of three: no, and they stay
            if not st.args:
                st.shifted(by)                                      # (a run without arguments: with some, "$1" is what "$2" was)
            if shell.reads_as("dash"):
                shell.stops()
            return shell.ended(False, 1)
        st.shifted(by)
    else:
        i, signs, longs, sets, rest = 0, "", [], [], None            # type: int, str, List[str], List[Tuple[str, bool]], Optional[List[str]]
        said: List[Tuple[str, bool]] = []                           # (each sign and each name as it stands there, in their order)
        while i < len(plain):
            one, i = plain[i], i + 1
            if args[i - 1] != one and (one[:1] in ("-", "+") or not one):                          # (a word that nobody knows: what it turns on, nobody says)
                st.args = None
                for key in ("pipefail", "m", "C", "$-"):
                    st.opts[key] = None
                return shell.ended(None)
            if one in ("--", "-", "+"):                             # set -- a b: the arguments. set - a and set + a as well; alone, those leave them
                rest = args[i:] if one == "--" or i < len(plain) else None
                break
            if one[:1] not in ("-", "+"):                           # set a b
                rest = args[i - 1:]
                break
            for c in one[1:]:
                if c != "o":
                    signs += c
                    sets.append((c, one[0] == "-"))
                    said.append((c, False))
                elif i < len(plain) and (plain[i][:1] not in ("-", "+", "") or args[i] != plain[i] or shell.reads_as("dash", "ash")):
                    long, i = plain[i], i + 1
                    longs.append(long)
                    sets.append((_LETTERS.get(long, long), one[0] == "-"))
                    said.append((long, True))
                else:                                               # (set -eo: it prints them. To bash also where the next word is no name: -o -u, -o '')
                    shell.say(HIDDEN)
        bad = _takes_set(shell, signs, longs)
        if bad:                                                     # (a sign or a name that is none to this shell: the arguments stay as they are)
            shell.says(HIDDEN)
            first = next(n for n, (word, long) in enumerate(said) if _takes_set(shell, "" if long else word, [word] if long else []))
            if shell.reads_as("dash") or shell.reads_as("ash") and not said[first][1] or bad != "?" and "" not in longs and shell.ends_by_the_book():
                shell.stops()                                       # (dash ends there, and ash at a sign that is none)
            if bad == "?" or "" in longs:                           # (turned on or not, nobody says)
                for key, _ in sets:
                    if key in _LETTERS.values() or key in _LONG:
                        st.opts[key] = None
                st.opts["$-"] = None
                return shell.ended(None, 2)
            if bad == "name" or shell.reads_as("ash"):              # (what stands before a name that is none is set. With a sign that is none, bash sets
                _turns(shell, sets[:first])                         # nothing: it looks at all of them first. ash sets one after the other)
            return shell.ended(False, 1 if shell.reads_as("ash") else 2)
        _turns(shell, sets)
        if rest is not None:
            st.args, st.new_args = rest, st.new_args or not st.own
        for i, one in enumerate((st.args or ())[:9]):
            shell.keep(shell.numbered(i + 1, st.stack[-1] if st.stack else ""), one)
        return shell.ended(True)
    for i, one in enumerate((st.args or ())[:9]):
        shell.keep(shell.numbered(i + 1, st.stack[-1] if st.stack else ""), one)
    shell.ended(True)


def _unalias(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    """unalias a, unalias -a"""
    st = shell.at
    names = [one for one in plain if one[:1] != "-"]
    if any(one[:1] == "-" and "a" in one for one in plain):
        st.aliases = {}
        return shell.ended(True)
    if list(args) != list(plain) or any(HOLE in one or HIDDEN in one for one in plain):            # (which ones, nobody knows)
        return shell.ended(None)
    went = bool(names) and all(one in st.aliases for one in names)
    st.aliases = {one: held for one, held in st.aliases.items() if one not in names}
    shell.ended(True if went else None)


def _hash(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    """hash -p /a/b c: c is the program /a/b to bash from here on. hash -d c, hash -r: no more"""
    st = shell.at
    letters, rest = "", list(args)
    while rest and unmarked(rest[0])[:1] == "-" and len(unmarked(rest[0])) > 1:
        one = unmarked(rest.pop(0))
        if one == "--":
            break
        letters += one[1:]
        if one[-1] == "p" and rest:
            path = rest.pop(0)
            st.hashed = {**st.hashed, **{unmarked(other): path for other in rest}}
            return shell.ended(True)
    if "r" in letters:
        st.hashed = {}
        return shell.ended(True)
    names = [unmarked(one) for one in rest]
    if "d" in letters:
        st.hashed = {one: held for one, held in st.hashed.items() if one not in names}
    elif not names or "t" in letters or "l" in letters:
        shell.say(HOLE)
    shell.ended(None)


def _printenv(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    """printenv a: what the name a is to a program"""
    some = [(one, args[i]) for i, one in enumerate(plain) if one[:1] != "-"]
    if not some:
        shell.say(shell.all_seen())
        return shell.ended(True)
    went: Optional[bool] = None if len(some) < len(plain) and shell.by_tools(lambda: jh_sed.of("box")) else True            # (printenv -- a: that of busybox looks for a --)
    for one, held in some:
        said = shell.seen_by_programs(one) if one == held else HOLE
        if said is not None:
            shell.say(said + "\n" * (said != HOLE))
        went = False if said is None or went is False else None if said == HOLE else went
    shell.ended(went)


def _enable(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    """enable -n a: a is no command of bash from here on. enable a: it is one again"""
    st = shell.at
    letters = "".join(one[1:] for one in plain if one[:1] == "-")
    names = [one for one in plain if one[:1] != "-"]
    if not names or set(letters) & set("aps"):
        shell.say(HIDDEN)
        return shell.ended(None)
    if "f" in letters or "d" in letters:                            # (a command out of a library: what it does, nobody says)
        return shell.ended(None)
    st.off = st.off | set(names) if "n" in letters else st.off - set(names)
    shell.ended(True if all(one in _OWN for one in names) else False)


def _shopt(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    """shopt -s lastpipe, shopt -so pipefail, shopt -q extglob"""
    st = shell.at
    letters = "".join(one[1:] for one in plain if len(one) > 1 and one[0] == "-")
    names = [one for one in plain if not (len(one) > 1 and one[0] == "-")]
    if list(args) != list(plain):                                   # (a word that nobody knows)
        for key in ("pipefail", "lastpipe", "xpg_echo", "nocasematch", "m", "C", "$-"):
            st.opts[key] = None
        return shell.ended(None)
    if not set(letters) & set("suq") or "p" in letters or not names:
        shell.say(HIDDEN)                                           # (it prints how the shell is set, and that is not followed)
        return shell.ended(None)
    keys = [_LETTERS.get(one, one) for one in names] if "o" in letters else names
    known = all(one in _LETTERS or one in _LONG for one in names) if "o" in letters else all(one in _SHOPTS for one in names)
    if "s" in letters and "u" in letters:                           # (on and off cannot be)
        shell.says(HIDDEN)
        return shell.ended(False)
    if "s" in letters or "u" in letters:
        for key in keys:
            st.opts[key] = "s" in letters
        return shell.ended(True if known else None)
    states = [st.opts.get(key, key in _ON) for key in keys]         # shopt -q a: is it on?
    shell.ended(None if None in states or not known else all(states))


def _unset(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    st = shell.at
    options = [one for one in plain if re.match(r"-[fnv]+\Z", one)]
    names, went = [one for one in plain if one not in options and one != "--"], True
    letters = "".join(options)
    if "f" in letters and "v" in letters and not shell.reads_as("dash", "ash"):
        shell.says(HIDDEN)                                          # (both cannot be)
        return shell.ended(False, 1)
    if "f" in letters:                                              # unset -f a: the function
        for one in names:
            st.defs.pop(one, None)
            st.gone.add(one)
            st.exported.pop(one + "()", None)
        return shell.ended(True)
    if plain[:1] == ["-n"]:                                         # unset -n a: no more a name for another
        for one in plain[1:]:
            st.refs.pop(one, None)
        return shell.ended(True)
    for one in names:
        m = _ITEM_RE.match(one)
        if m is not None and shell.reads_as("dash", "ash"):
            shell.stops()                                           # (unset 'a[1]': no name to them)
        if m is None:
            if one in options:
                continue
            if one in ("BASH_SOURCE", "BASH_LINENO", "BASH_ARGC", "BASH_ARGV") and not shell.reads_as("dash", "ash"):              # ("cannot unset")
                shell.says(HIDDEN)
                went = False
                continue
            if one in st.fixed:                                     # (a readonly name stays)
                shell.says(HIDDEN)
                if shell.reads_as("dash", "ash") or shell.ends_by_the_book() and shell.from_on(53):
                    shell.stops(2 if st.kind != "bash" else shell.leaks(7))
                went = False
                continue
            if not _NAME_RE.fullmatch(one) and unmarked(one) == one:                               # (unset 1a: "bad variable name")
                shell.says(HIDDEN)
                if shell.reads_as("dash", "ash"):
                    shell.stops()
                if "v" in letters and shell.ends_by_the_book() and shell.from_on(53):
                    shell.stops(shell.leaks(7))
                went = went and "v" not in letters
                continue
            if one not in st.now and one not in st.rows and not options and shell.function(one) is not None and not shell.reads_as("dash", "ash"):
                st.defs.pop(one, None)                              # (there is no such name, but a function: that one, then)
                st.gone.add(one)
                st.exported.pop(one + "()", None)
                continue
            st.drop(shell.real(one), not shell.reads_as("dash", "ash"))
            continue
        if m.group(1) in st.fixed:
            continue
        went = _unset_item(shell, shell.real(m.group(1)), m.group(2)) and went
    went = went and not any(one.partition("[")[0] in st.fixed and one[-2:] != "[]" for one in plain)
    shell.ended(went, 1 if went or shell.leaks(7) == 1 or not shell.from_on(53) else 7)


def _unset_item(shell: Follower, name: str, key: str) -> bool:
    """unset 'a[1]': does that go well?"""
    st = shell.at
    row, table = st.rows.get(name), shell.is_keyed(name)
    if row is None and shell.held(name) == [] and not (name in st.bare or any(name in one and not one.front for one in st.own)):
        return True                                                 # (there is no a: a yes, whatever stands in the brackets)
    if key[:1] == '"' and not table and not shell.from_on(52):
        return False
    key = shell.out_of_text(name, key)
    if key in ("@", "*") and not (table and shell.from_on(52)):     # (all items; and a name that is no list stays)
        if row is not None and table:
            st.drop(name, True)                                     # (once the table itself was gone, too)
        elif row is not None:
            row.clear()
        return row is not None
    try:
        at = shell.index(name, key, True)
    except NoPlace:
        return False
    if table and not at:
        return False
    if row is None:
        if at == "0":
            st.now.pop(name, None)
            st.traits.pop(name, None)
            st.none.add(name)
        if HOLE in at:                                              # (is that a[0]? Once so, and once not)
            st.asked += 1
            if st.guess is not False:
                st.now[name] = HOLE if st.guess is None else ""
            return st.guess is not False
        return at == "0"
    if HOLE in at:                                                  # (which of them, nobody knows)
        for one in row:
            row[one] = [HOLE]
        row[HOLE] = [HOLE]
    else:
        row.pop(at, None)
    return True


_KEY_IN_KEY_RE = re.compile(r"([A-Za-z_]\w*)\[[^\[\]]*\[")
_KEY_IN_TEXT_RE = re.compile(r'([A-Za-z_]\w*)\[([^\[\]]*\$"[^\[\]]*)\]')
_GUARDED_KEY_RE = re.compile(r"([A-Za-z_]\w*)\[(?:~|[^\]]*(?:'[^']*\$|\\\$))")                      # a[~0], a['$b']


def _let(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    said = "0"
    if not plain:                                                   # ("expression expected")
        shell.says(HIDDEN)
        return shell.ended(False, 2 if shell.reads_as("ash") else 1)
    try:
        for one in plain:
            for m in _KEY_IN_KEY_RE.finditer(one):                  # (let 'h[[1]]=2': no key of a table, where ((h[[1]]=2)) is one)
                if shell.is_keyed(m.group(1)) and not shell.reads_as("dash", "ash") and shell.from_on(53):
                    raise Fails
            for m in _KEY_IN_TEXT_RE.finditer(one):
                shell.out_of_text(*m.groups())
            said = shell.sum(one, -1, True)
    except Drops:
        raise
    except Leave as e:
        if e.count != REFUSED or shell.at.kind == "bash" and shell.at.opts.get("e") and not shell.at.outer and shell.at.code == 1:
            raise                                                   # (a readonly name, where set -e holds)
        return shell.ended(False, 2)
    except Fails:                                                   # let c=1/0: that is a no
        return shell.ended(False)
    shell.ended(None if HOLE in said or HIDDEN in said else said != "0")


def _which(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    """command -v curl, which curl, type -t curl: what the shell says of a name"""
    letters = "".join(one[1:] for one in plain if len(one) > 1 and one[0] == "-")
    names = [(one, held) for one, held in zip(plain, args) if not (len(one) > 1 and one[0] == "-")]
    if not names:
        return shell.ended(None)
    if name == "command" and shell.reads_as("dash", "ash"):
        del names[1:]
    if name == "type" and letters and shell.reads_as("dash", "ash"):         # (dash knows no options, and looks for one like for a program)
        dash, own = shell.at.kind == "dash", {one for one, _ in names if one in _OWN or one in _KEYS or shell.function(one) is not None}
        if any(one != held or one not in own for one, held in names):                              # (a program: is it there? Nobody says)
            shell.say(HOLE)
        else:
            shell.say("".join([one + (": not found\n" if len(one) > 1 and one[0] == "-" else " is " + HOLE + "\n") for one in plain] if dash else [HOLE + one + "\n" for one, _ in names]))
        return shell.ended(False, 127) if dash else shell.ended(None)
    out, missed, went = [], [], True                                # type: List[str], List[str], Optional[bool]
    for one, held in names:
        if one == held and one in shell.at.aliases and one not in _KEYS and name != "which" and shell.reads_as("dash", "ash"):         # (to them an alias is one in a script, too)
            value = shell.at.aliases[one]
            tells = name == "type" or "V" in letters
            out.append(one + " is an alias for " + value if tells else "alias " + one + "=" + _in_single_quotes(value))
            continue
        if one != held or one in shell.at.at_line and name != "which":
            kind = None                                             # (a name that nobody knows; and are other names read in this shell? Nobody says)
        elif name == "which":
            kind = "file"
        else:
            kind = "function" if shell.function(one) is not None else "builtin" if one in _OWN else "keyword" if one in _KEYS else "file"
            kind = "file" if name == "type" and "P" in letters or kind == "builtin" and one in shell.at.off else kind
        if kind == "file" and one in shell.at.hashed and name != "which" and "P" not in letters and shell.at.kind == "bash" and not set(letters) & set("Va"):
            out.append(shell.at.hashed[one] if name == "command" or "p" in letters else "file" if "t" in letters else HIDDEN)
            continue
        if kind == "file" and one not in _ON_EVERY_MACHINE and not (one == "bash" and shell.at.kind == "bash"):        # (a machine that has it not finds none)
            shell.at.worlds.add("missing")
            if not shell.at.world.finds:
                missed.append(one)
                continue
        went = None if kind in (None, "file") else went
        if kind is None or name == "type" and not set(letters) & set("tpP") or name == "command" and "V" in letters:
            out.append(HOLE if kind in (None, "file") else HIDDEN)  # (a is a function, a is /usr/bin/a: the words of it are not followed)
        elif name == "type" and "t" in letters:
            out.append(kind if kind != "file" else HOLE)            # (a program, or nothing at all: the machine says)
        elif kind != "file":
            out.append(one if name == "command" else "")            # (type -p of a function: nothing)
        else:
            out.append(one if "/" in one else HOLE + "/" + one)     # (where it lies, the machine says)
    shell.say("".join(one + "\n" * (one != HOLE) for one in out if one))
    if missed and (len(missed) == len(names) or went is not True):  # (of several it is enough that one is found: to command, and not to type and which)
        return shell.ended(False, 127 if shell.reads_as("dash", "ash") and name != "which" else 1) if len(missed) == len(names) else shell.ended(None)
    shell.ended(went if not missed or name == "command" and not shell.reads_as("ash") else None)


def _getopts(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    """getopts ab: o: the next of the letters. Followed where there are no words at all; over known words the shell knows it, and this reader does
    not work it out."""
    st = shell.at
    words = args[2:] if len(args) > 2 else st.args
    known = words is not None and list(args[:2]) == list(plain[:2]) and all(unmarked(one) == one for one in words)
    if known and not words and len(plain) > 1 and st.now.get("OPTIND", "1") == "1" and _NAME_RE.fullmatch(plain[1]):       # (nothing to read: the name is ?,
        # and that is a no)
        if plain[1] not in st.fixed:
            st.rows.pop(plain[1], None)
            st.named(plain[1], "?")
        if "OPTARG" not in st.fixed:
            st.now.pop("OPTARG", None)
            st.rows.pop("OPTARG", None)
        if plain[1] in st.fixed:
            shell.ends_by_e()
        return shell.ended(False, 2 if plain[1] in st.fixed and shell.reads_as("dash", "ash") else 1)
    for one in plain[1:2] + ["OPTARG", "OPTIND"]:
        if _NAME_RE.fullmatch(one) and one not in st.fixed:
            st.rows.pop(one, None)
            st.named(one, HIDDEN if known else HOLE)
    if len(plain) > 1 and args[1] == plain[1] and _NAME_RE.fullmatch(plain[1]) is None:             # (getopts a b-c: no name)
        shell.says(HIDDEN)
        return shell.ended(False, 2 if shell.reads_as("dash", "ash") else 1)
    shell.ended(None)


def _made_there(shell: Follower, made: str, folder: bool) -> None:
    if folder:
        shell.at.files.makes(shell.path(made), True)
    else:
        shell.opens(made, False)


def _made_name(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    st, letters = shell.at, "".join(one.replace("--directory", "-d").replace("--dry-run", "-u")[1:] for one in plain if one[:1] == "-")
    st.files.made_so_far += 1
    made, model = "/tmp/tmp.%d.%s" % (st.files.made_so_far, shell.only_here()), shell.model_of(args)
    if model:                                                       # (mktemp a/b.XXXXXX: a file of that folder, and its name begins like that)
        made = model[0] + "%d.%s" % (st.files.made_so_far, shell.only_here()) + model[1]
        if shell.has_no_place(made):
            shell.says(HIDDEN)
            return shell.ended(False)
        if "/" in made and made[:5] != "/tmp/" and not st.files.alone:                             # (is there such a folder?)
            st.worlds.add("missing")
            shell.say(made + "\n")
            if "u" not in letters:
                _made_there(shell, made, "d" in letters)
            return shell.ended(True if st.files.like(st.files.real(posixpath.dirname(shell.path(made)))) == "d" else None)
    if "u" not in letters:                                          # (it is there from then on, and nothing is in it)
        _made_there(shell, made, "d" in letters)
    shell.say(made + "\n")
    shell.ended(True)


def _printf(shell: Follower, name: str, args: List[str], plain: List[str], given: Input) -> None:
    if plain[:1] == ["-v"] and (shell.outside > 1 or shell.reads_as("ash")):                       # (no option there, but what is to be printed)
        shell.say("-v")
        return shell.ended(True)
    if plain[:1] == ["-v"] and shell.outside < 2 and shell.reads_as("dash", "ash"):
        shell.says(HIDDEN)
        return shell.ended(False, 2)
    if plain[:1] == ["-v"] and len(args) > 2:
        said = jh_filters.no_bytes(shell.prints("printf", ["printf", *args[2:]], given))
        m = _ITEM_RE.match(plain[1])
        if (m.group(1) if m else plain[1]) in shell.at.fixed:
            if m:
                shell.looks_at(["-v", plain[1]])                    # (a place that is no sum ends the line all the same)
            shell.ends_by_e()
            return shell.ended(False)
        if m is None and plain[1] == args[1] and _SHELL_NAME_RE.match(plain[1]) is None:           # (printf -v 1a, printf -v 'a[]')
            shell.says(HIDDEN)
            return shell.ended(False, 2)
        if not shell.gives(m.group(1) if m else plain[1], m.group(2) if m else None, said):
            return shell.ended(False)
    else:
        said = shell.prints("printf", ["printf", *args], given)
        shell.say(said)
    went = shell.went if shell.went != -1 else None if HOLE in said or HIDDEN in said else 0         # (printf %d a: no, and what it prints for that is not followed)
    shell.ended(None if went is None else went == 0, went or 1)


_DOES: Dict[str, _Does] = {
    **dict.fromkeys(("exit", "return", "break", "continue"), _leave), **dict.fromkeys(("[", "test"), _test), **dict.fromkeys((":", "true", "false"), _nothing),
    **dict.fromkeys(("set", "shift"), _set), **dict.fromkeys(("mapfile", "readarray"), _array), **dict.fromkeys(("command", "which", "type"), _which),
    "read": _read, "unset": _unset, "let": _let, "mktemp": _made_name, "printf": _printf, "getopts": _getopts, "shopt": _shopt, "unalias": _unalias, "hash": _hash,
    "enable": _enable, "printenv": _printenv}
