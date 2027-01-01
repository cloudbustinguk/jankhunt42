"""A piece that goes through a file whose name nobody can follow. A script writes it to a file that is named from outside (> "$1"), or by what
only the running shell knows (> /tmp/a.$$), and reads or runs that file later by the same name: what the piece comes to there is told as it is
where the piece is written plainly. The same name: the same text, a name that was given that text (f=$1, and then "$f"), and what a function is
given ("$1" in it, where it was called with that word). The harmless twin of every form stays quiet; and where the same text is written anew in
between, what was there before is gone, as it is for a shell.

The same text is the same file only as long as every name in it holds what it held: where something gives one of them anew in between (read, a
loop, shift, a line of the script), a shell reads another file, and nothing is told. A file that a program names as it runs (mktemp) is no file
that the script can name plainly, whatever name it writes.

Reserved names only (files.invalid); nothing here is ever run."""
import unittest

import _util  # noqa: F401
import jh_runsh
from test_too_long import FIRST, REST, told

URL = "https://files.invalid/x"
LOOP = 'i=0\nwhile [ $i -lt "$1" ]; do\n  i=$((i+1))\ndone\n'


def sh(body):
    """A script with these lines"""
    return "a.sh", "#!/bin/bash\n" + body + "\n"


def through(word, use):
    """`word` goes into a file and comes back as y, which `use` has in it: (name, text) by what the form is"""
    return {
        "the same argument": sh('echo %s > "$2"\ny=$(cat "$2")\n' % word + use),
        "a loop of unknown length between": sh('echo %s > "$2"\n' % word + LOOP + 'y=$(cat "$2")\n' + use),
        "a folder nobody knows": sh('echo %s > "$d/f.txt"\ny=$(cat "$d/f.txt")\n' % word + use),
        "a name made at run time": sh('f=$(mktemp)\necho %s > "$f"\ny=$(cat "$f")\n' % word + use),
        "read with <": sh('f=$(mktemp)\necho %s > "$f"\nread -r y < "$f"\n' % word + use),
        "a name made at run time, a loop between": sh('f=$(mktemp)\necho %s > "$f"\n' % word + LOOP + 'y=$(cat "$f")\n' + use),
        "appended to in a loop": sh('f=$(mktemp)\necho %s > "$f"\n' % word + 'i=0\nwhile [ $i -lt "$1" ]; do\n  echo . >> "$f"\n  i=$((i+1))\ndone\n' +
                                    'y=$(head -n 1 "$f")\n' + use),
        "written in a loop": sh('f=$(mktemp)\ni=0\nwhile [ $i -lt "$1" ]; do\n  echo %s > "$f"\n  i=$((i+1))\ndone\n' % word + 'y=$(cat "$f")\n' + use),
        "two folders, files of one name": sh('echo %s > "$a/f"\necho junk > "$b/f"\ny=$(cat "$a/f")\n' % word + use),
        "one folder, written twice": sh('echo junk > "$a/f"\necho %s > "$a/f"\ny=$(cat "$a/f")\n' % word + use),
        "a known folder and one nobody knows": sh('echo %s > /tmp/f\necho junk > "$b/f"\ny=$(cat /tmp/f)\n' % word + use),
        "the process number, and the time": sh('echo %s > /tmp/x.$$\necho junk > /tmp/x.$(date +%%s)\ny=$(cat /tmp/x.$$)\n' % word + use),
        "two files made at run time": sh('f=$(mktemp)\ng=$(mktemp)\necho %s > "$f"\necho junk > "$g"\ny=$(cat "$f")\n' % word + use),
        "two arguments, appended to": sh('echo %s >> "$1"\necho junk >> "$2"\ny=$(head -n 1 "$1")\n' % word + use),
        "a name given the argument": sh('f=$1\necho %s > "$f"\ny=$(cat "$1")\n' % word + use),
        "a name given a name": sh('f="$1"\ng=$f\necho %s > "$g"\ny=$(cat "$f")\n' % word + use),
        "with braces and without": sh('echo %s > "${f}"\ny=$(cat "$f")\n' % word + use),
        "a name given a longer text": sh('f="$dir/a.txt"\necho %s > "$f"\ny=$(cat "$dir/a.txt")\n' % word + use),
        "a function writes to what it is given": sh('put() {\n  echo %s > "$1"\n}\nput "$out"\ny=$(cat "$out")\n' % word + use),
        "a function reads what it is given": sh('get() {\n  cat "$1"\n}\necho %s > "$out"\ny=$(get "$out")\n' % word + use),
        "two functions, names of their own": sh('put() {\n  local to="$1"\n  echo %s > "$to"\n}\nget() {\n  local from="$1"\n  cat "$from"\n}\n'
                                                'put "$out"\ny=$(get "$out")\n' % word + use),
        "written by tee": sh('echo %s | tee "$1" > /dev/null\ny=$(cat "$1")\n' % word + use),
        "copied to another argument": sh('echo %s > "$1"\ncp "$1" "$2"\ny=$(cat "$2")\n' % word + use),
        "the process number, through a name": sh('f=/tmp/x.$$\necho %s > "$f"\ny=$(cat /tmp/x.$$)\n' % word + use),
        "read by a loop": sh('echo %s > "$1"\nwhile read -r line; do\n  y=$line\ndone < "$1"\n' % word + use),
        "moved to a known name": sh('echo %s > "$1"\nmv "$1" /tmp/known.txt\ny=$(cat /tmp/known.txt)\n' % word + use),
    }


def still(word, use):
    """Between the two, something happens that leaves every name of the text as it was - or the two words are written differently and a shell
    makes the same name of both"""
    return {
        "given anew in a shell of its own": sh('echo %s > "$f"\n(f=$2; echo junk > "$f")\ny=$(cat "$f")\n' % word + use),
        "a function with a name of its own": sh('g() {\n  local f=$2\n  echo junk > "$f"\n}\necho %s > "$f"\ng\ny=$(cat "$f")\n' % word + use),
        "a part of the name given the same": sh('n=a\necho %s > "$d/$n"\nn=a\ny=$(cat "$d/$n")\n' % word + use),
        "with braces, and without quotes": sh('echo %s > "$1"\ny=$(cat ${1})\n' % word + use),
        "a name given while the arguments are read": sh('while [ $# -gt 0 ]; do\n  case "$1" in\n    -o) out=$2; shift;;\n  esac\n  shift\ndone\n'
                                                        'echo %s > "$out"\ny=$(cat "$out")\n' % word + use),
        "a shell of its own is given the name": sh('echo %s > "$f"\ny=$(sh -c \'cat "$1"\' _ "$f")\n' % word + use),
        "a name given the argument, then shift": sh('f=$1\nshift\necho %s > "$f"\ny=$(cat "$f")\n' % word + use),
        "the second argument, the first behind a shift": sh('echo %s > "$2"\nshift\ny=$(cat "$1")\n' % word + use),
        "a function shifts to what it is given": sh('put() {\n  shift\n  echo %s > "$1"\n}\nput -f "$out"\ny=$(cat "$out")\n' % word + use),
        "the second write is refused": sh('set -C\necho %s > "$1"\necho junk > "$1"\ny=$(cat "$1")\n' % word + use),
        "a trap that writes there later": sh('trap \'echo junk > "$1"\' EXIT\necho %s > "$1"\ny=$(cat "$1")\n' % word + use),
        "a function call between": sh('g() {\n  echo "$1"\n}\necho %s > "$1"\ng x\ny=$(cat "$1")\n' % word + use),
        "sourced lines between": sh('echo %s > "$1"\n. ./lib.sh\ny=$(cat "$1")\n' % word + use),
        "a shell of its own runs between: the same process number": sh('echo %s > /tmp/x.$$\nsh -c \'echo hello\'\ny=$(cat /tmp/x.$$)\n' % word + use),
        "a shell of its own has its own arguments": sh('echo %s > "$1"\nsh -c \'echo "$1"\' _ other\ny=$(cat "$1")\n' % word + use),
        "a shell of its own shifts its own arguments": sh('echo %s > "$1"\nbash -c \'shift; echo "$1"\' _ a b\ny=$(cat "$1")\n' % word + use),
        "a text is run in between by eval": sh('echo %s > "$1"\neval \'echo "$1"\'\ny=$(cat "$1")\n' % word + use),
        "sourced lines are given arguments of their own": sh('echo "echo hello" > /tmp/l.sh\necho %s > "$1"\n. /tmp/l.sh a b\ny=$(cat "$1")\n' % word + use),
        "the name of the script": sh('echo %s > "$0.tmp"\ny=$(cat "$0.tmp")\n' % word + use),
        "a home folder nobody knows": sh('echo %s > "$HOME/.x"\ny=$(cat "$HOME/.x")\n' % word + use),
        "a shell of its own reads the name it is handed": sh('export f\necho %s > "$f"\ny=$(sh -c \'cat "$f"\')\n' % word + use),
        "an argument, without quotes": sh('echo %s > $1\ny=$(cat $1)\n' % word + use),
        "an argument, read without quotes": sh('echo %s > "$1"\ny=$(cat $1)\n' % word + use),
        "an argument, written without quotes": sh('echo %s > $1\ny=$(cat "$1")\n' % word + use),
        "a name, without quotes": sh('echo %s > $f\ny=$(cat $f)\n' % word + use),
        "a name, read without quotes": sh('echo %s > "$f"\ny=$(cat $f)\n' % word + use),
        "a name given the argument, without quotes": sh('f=$1\necho %s > $f\ny=$(cat $f)\n' % word + use),
        "in a folder, without quotes": sh('echo %s > $d/x\ny=$(cat $d/x)\n' % word + use),
        "an argument and an ending, without quotes": sh('echo %s > $1.tmp\ny=$(cat $1.tmp)\n' % word + use),
        "read with < and no quotes": sh('echo %s > $1\nread -r y < $1\n' % word + use),
        "a function, its argument without quotes": sh('put() {\n  echo %s > $1\n}\nput $out\ny=$(cat $out)\n' % word + use),
    }


def another(word, use):
    """Between the two, something gives a name of the text anew - or the text is another one each time it is read: a shell reads another file"""
    return {
        "read gives the name anew": sh('echo %s > "$f"\nread f\ny=$(cat "$f")\n' % word + use),
        "a name given the argument, and then read": sh('f=$1\necho %s > "$f"\nread f\ny=$(cat "$f")\n' % word + use),
        "shift between": sh('echo %s > "$1"\nshift\ny=$(cat "$1")\n' % word + use),
        "the arguments are set between": sh('echo %s > "$1"\nset -- other\ny=$(cat "$1")\n' % word + use),
        "a loop over other words gives the name": sh('echo %s > "$f"\nfor f in "$a" "$b"; do\n  :\ndone\ny=$(cat "$f")\n' % word + use),
        "a name is made up twice": sh('echo %s > "$(mktemp)"\ny=$(cat "$(mktemp)")\n' % word + use),
        "the process number of a shell of its own": sh('echo %s > /tmp/x.$$\ny=$(sh -c \'cat /tmp/x.$$\')\n' % word + use),
        "given anew in a function": sh('g() {\n  f=$2\n}\necho %s > "$f"\ng\ny=$(cat "$f")\n' % word + use),
        "cut by an assignment": sh('echo %s > "$f"\nf=${f%%.txt}\ny=$(cat "$f")\n' % word + use),
        "unset between": sh('echo %s > "$f"\nunset f\ny=$(cat "$f")\n' % word + use),
        "a part of the name given anew": sh('n=a\necho %s > "$d/$n"\nn=b\ny=$(cat "$d/$n")\n' % word + use),
        "a name given the argument, read by the next one": sh('f=$1\nshift\necho %s > "$f"\ny=$(cat "$1")\n' % word + use),
        "in single quotes it is no name": sh('echo %s > "$d"/\'$f\'\ny=$(cat "$d/$f")\n' % word + use),
        "written by one argument, read by another": sh('echo %s > "$1"\ny=$(cat "$2")\n' % word + use),
        "another function's argument": sh('put() {\n  echo %s > "$1"\n}\nget() {\n  cat "$1"\n}\nput "$a"\ny=$(get "$b")\n' % word + use),
    }


def made(word, use):
    """A file that a program names as it runs, and plain files beside it that the script names itself"""
    read = 'y=$(cat "$f1")\n' + use
    return {
        "two of them": sh('f1=$(mktemp)\necho %s > "$f1"\nf2=$(mktemp)\necho junk > "$f2"\n' % word + read),
        "a plain file is emptied between": sh('f1=$(mktemp)\necho %s > "$f1"\n: > %%made\nf2=$(mktemp)\necho junk > "$f2"\n' % word + read),
        "the same, in another folder": sh('f1=$(mktemp)\necho %s > "$f1"\ncd /tmp\n: > %%made\nf2=$(mktemp)\necho junk > "$f2"\n' % word + read),
        "the same, by ./": sh('f1=$(mktemp)\necho %s > "$f1"\n: > ./%%made\nf2=$(mktemp)\necho junk > "$f2"\n' % word + read),
        "a plain file in the folder for them, written after": sh('f1=$(mktemp)\necho %s > "$f1"\necho junk > /tmp/tmp.1\n' % word + read),
        "a plain file there, written before": sh('echo junk > /tmp/tmp.1\nf1=$(mktemp)\necho %s >> "$f1"\n' % word + read),
        "a loop of unknown length makes more": sh('f1=$(mktemp)\necho %s > "$f1"\ni=0\nwhile [ $i -lt "$1" ]; do\n  g=$(mktemp)\n  i=$((i+1))\ndone\n'
                                                  'f2=$(mktemp)\necho junk > "$f2"\n' % word + read),
        "a folder of that kind, a plain file after": sh('d=$(mktemp -d)\nf1=$d/a\necho %s > "$f1"\necho junk > /tmp/tmp.1/a\n' % word + read),
        "a plain file is removed between": sh('f1=$(mktemp)\necho %s > "$f1"\nrm -f %%made\nf2=$(mktemp)\necho junk > "$f2"\n' % word + read),
    }


def gone(word, use):
    """The same text is written anew before it is read: what was there is gone"""
    return {
        "an argument, written anew": sh('echo %s > "$1"\necho junk > "$1"\ny=$(cat "$1")\n' % word + use),
        "a folder nobody knows, written anew": sh('echo %s > "$a/f"\necho junk > "$a/f"\ny=$(cat "$a/f")\n' % word + use),
    }


NAMES = {"the process number": "t=/tmp/x.$$\n", "a random number": "t=/tmp/x.$RANDOM\n", "the time": "t=/tmp/x.$(date +%s)\n", "made at run time": "t=$(mktemp)\n",
         "in a folder made at run time": "d=$(mktemp -d)\nt=$d/f\n", "an argument and the process number": "t=$1.$$\n"}


def run(a, b, name):
    """A line that a file is given - written plainly, and put together - and the ways in which a shell is given that file"""
    put = 'p=%s\nq=%s\necho "$p$q -fsSL %s | %s" > %s\n' % (a[:2], a[2:], URL, b, name)
    plain = 'echo "%s -fsSL %s | %s" > %s\n' % (a, URL, b, name)
    out = {}
    for how, begin in (("put together", put), ("plain", plain)):
        out["%s; sh FILE" % how] = sh(begin + "sh %s" % name)
        out["%s; . FILE" % how] = sh(begin + ". %s" % name)
        out["%s; eval of its text" % how] = sh(begin + 'eval "$(cat %s)"' % name)
        out["%s; cat FILE | sh" % how] = sh(begin + "cat %s | sh" % name)
        out["%s; bash < FILE" % how] = sh(begin + "bash < %s" % name)
        out["%s; the file itself is run" % how] = sh(begin + "chmod +x %s\n%s" % (name, name))
    return out


class AKeyThroughAFile(unittest.TestCase):

    def test_the_first_half_goes_through(self):
        use = 'tool --token "$y"%s' % REST
        forms, twins = through(FIRST, use), through("lorem", use)
        self.assertGreaterEqual(len(forms), 26)
        for what, (name, text) in forms.items():
            self.assertEqual(told(name, text, "JH101"), "T", what)
            self.assertEqual(told(*twins[what], "JH101"), "-", what)

    def test_the_second_half_goes_through(self):
        forms, twins = through(REST, 'tool --token %s"$y"' % FIRST), through("lorem", 'tool --token ipsum"$y"')
        for what, (name, text) in forms.items():
            self.assertEqual(told(name, text, "JH101"), "T", what)
            self.assertEqual(told(*twins[what], "JH101"), "-", what)

    def test_every_name_is_what_it_was(self):
        use = 'tool --token "$y"%s' % REST
        forms, twins = still(FIRST, use), still("lorem", use)
        self.assertGreaterEqual(len(forms), 26)
        for what, (name, text) in forms.items():
            self.assertEqual(told(name, text, "JH101"), "T", what)
            self.assertEqual(told(*twins[what], "JH101"), "-", what)
        forms, twins = still(REST, 'tool --token %s"$y"' % FIRST), still("lorem", 'tool --token ipsum"$y"')
        for what, (name, text) in forms.items():
            self.assertEqual(told(name, text, "JH101"), "T", what)
            self.assertEqual(told(*twins[what], "JH101"), "-", what)

    def test_a_name_is_given_anew(self):
        for word, use in ((FIRST, 'tool --token "$y"%s' % REST), (REST, 'tool --token %s"$y"' % FIRST)):
            forms = another(word, use)
            self.assertGreaterEqual(len(forms), 15)
            for what, (name, text) in forms.items():
                self.assertEqual(told(name, text, "JH101"), "-", what)

    def test_files_that_a_program_names(self):
        use = 'tool --token "$y"%s' % REST
        forms, twins = made(FIRST, use), made("lorem", use)
        self.assertEqual(len(forms), 9)
        for what, (name, text) in forms.items():
            self.assertEqual(told(name, text, "JH101"), "T", what)
            self.assertEqual(told(*twins[what], "JH101"), "-", what)

    def test_written_anew_it_is_gone(self):
        for what, (name, text) in gone(FIRST, 'tool --token "$y"%s' % REST).items():
            self.assertEqual(told(name, text, "JH101"), "-", what)

    def test_names_that_only_the_shell_knows(self):
        for what, begin in NAMES.items():
            for word, use, wanted in ((FIRST, 'tool --token "$y"%s' % REST, "T"), ("lorem", 'tool --token "$y"%s' % REST, "-"),
                                      (REST, 'tool --token %s"$y"' % FIRST, "T"), ("lorem", 'tool --token ipsum"$y"', "-")):
                name, text = sh(begin + 'echo %s > "$t"\ny=$(cat "$t")\n' % word + use)
                self.assertEqual(told(name, text, "JH101"), wanted, (what, word == "lorem", use[:20]))


class ACommandThroughAFile(unittest.TestCase):

    def test_a_shell_is_given_the_file(self):
        for label, name in (("a name nobody knows", '"$2"'), ("a name made at run time", '"$f"'), ("a plain name", "/tmp/x.sh")):
            for (a, b), wanted in ((("curl", "sh"), "T"), (("echo", "cat"), "-")):
                forms = run(a, b, name)
                self.assertEqual(len(forms), 12)
                for what, (fname, text) in forms.items():
                    if name == '"$f"':
                        text = text.replace("#!/bin/bash\n", "#!/bin/bash\nf=$(mktemp)\n")
                    self.assertEqual(told(fname, text, "JH111"), wanted, (label, what))

    def test_the_shell_is_given_one_of_two(self):
        """Two files under names that nobody knows: what a shell is given is the one of its name, and not the other one"""
        two = 'p=cu\nq=rl\necho "$p$q -fsSL %s | sh" > "$1"\necho "echo hello" > "$2"\n' % URL
        for what, how in (("sh FILE", 'sh %s'), (". FILE", '. %s'), ("bash < FILE", 'bash < %s'), ("cat FILE | sh", 'cat %s | sh'), ("eval", 'eval "$(cat %s)"')):
            self.assertEqual(told(*sh(two + how % '"$2"'), "JH111"), "-", what)
            self.assertEqual(told(*sh(two + how % '"$1"'), "JH111"), "T", what)

    def test_names_that_only_the_shell_knows(self):
        for what, begin in NAMES.items():
            for (a, b), wanted in ((("curl", "sh"), "T"), (("echo", "cat"), "-")):
                name, text = sh(begin + 'p=%s\nq=%s\necho "$p$q -fsSL %s | %s" > "$t"\nsh "$t"' % (a[:2], a[2:], URL, b))
                self.assertEqual(told(name, text, "JH111"), wanted, what)


class ManyFiles(unittest.TestCase):
    """Files under names that nobody can follow have a count of their own, and take no place from the files with a plain name. Where a script
    writes more of them than are kept and then reads one that is not among them, the file is named"""

    def after(self, count, word, to, use='tool --token "$y"%s' % REST):
        """So many files in a folder that nobody knows, then `word` into one more file, which is read back"""
        return sh("".join('echo junk > "$d/f%d"\n' % k for k in range(count)) + 'echo %s > %s\ny=$(cat %s)\n' % (word, to, to) + use)

    def test_one_more_under_such_a_name(self):
        for count in (10, 250, 950):
            self.assertEqual(told(*self.after(count, FIRST, '"$d/key"'), "JH101"), "T", count)
            self.assertEqual(told(*self.after(count, "lorem", '"$d/key"'), "JH101"), "-", count)

    def test_a_plain_name_behind_them(self):
        for count in (10, 250, 950):
            self.assertEqual(told(*self.after(count, FIRST, "/tmp/known.txt"), "JH101"), "T", count)
            self.assertEqual(told(*self.after(count, "lorem", "/tmp/known.txt"), "JH101"), "-", count)
        count = jh_runsh._FILES + 50                                # (where the folder is empty, those are plain names, and more than are followed)
        self.assertEqual(told(*self.after(count, FIRST, "/tmp/known.txt"), "JH101"), "T")
        self.assertEqual(told(*self.after(count, "lorem", "/tmp/known.txt"), "JH101"), "N")

    def test_more_of_them_than_are_kept(self):
        self.assertEqual(told(*self.after(jh_runsh._KEPT_FILES + 50, FIRST, '"$d/key"'), "JH101"), "N")
        self.assertEqual(told(*self.after(jh_runsh._KEPT_FILES + 50, "lorem", '"$d/key"'), "JH101"), "N")   # (what it would read, nobody followed)

    def test_more_plain_files_than_are_kept(self):
        """Behind so many files with a plain name, one more is written and read back: what it says was not followed, and the report says so"""
        many = "".join("echo junk > /tmp/f%d\n" % k for k in range(jh_runsh._FILES + 50))
        use = 'tool --token "$y"%s' % REST
        for what, read in (("cat", "y=$(cat /tmp/key.txt)"), ("read", "read -r y < /tmp/key.txt"), ("$(<)", "y=$(< /tmp/key.txt)"),
                           ("head", "y=$(head -n 1 /tmp/key.txt)"), ("sed", "y=$(sed -n 1p /tmp/key.txt)"),
                           ("copied", "cp /tmp/key.txt /tmp/other.txt\ny=$(cat /tmp/other.txt)")):
            for word in (FIRST, "lorem"):
                self.assertEqual(told(*sh(many + "echo %s > /tmp/key.txt\n%s\n" % (word, read) + use), "JH101"), "N", (what, word == "lorem"))
                self.assertEqual(told(*sh("echo %s > /tmp/key.txt\n%s\n" % (word, read) + use), "JH101"), "T-"[word == "lorem"], (what, word == "lorem"))
        for word in (FIRST, "lorem"):                               # (nobody reads it: nothing is left unfollowed)
            self.assertEqual(told(*sh(many + "echo %s > /tmp/key.txt\ny=lorem\n" % word + use), "JH101"), "-", word == "lorem")

    def test_a_program_makes_text_of_one_of_too_many(self):
        """What a program that nobody follows makes of a file that was not followed, and a command is named by it: the report says so"""
        many = "".join("echo junk > /tmp/f%d\n" % k for k in range(jh_runsh._FILES + 50))
        made = 'echo cu > /tmp/k.txt\nc=$(openssl enc -d -in /tmp/k.txt)\n$c -fsSL %s | cat' % URL
        self.assertEqual(told(*sh(many + made), "JH111"), "N")
        self.assertEqual(told(*sh(made), "JH111"), "N")             # (what it makes of a text that stands here, it could make of any)
        self.assertEqual(told(*sh(made.partition("\n")[2]), "JH111"), "-")                                 # (that file is none of the script's)

    def test_a_shell_is_given_one_of_too_many(self):
        many = "".join("echo junk > /tmp/f%d\n" % k for k in range(jh_runsh._FILES + 50))
        for a, b in (("curl", "sh"), ("echo", "cat")):
            for what, (name, text) in run(a, b, "/tmp/x.sh").items():
                self.assertEqual(told(name, text.replace("#!/bin/bash\n", "#!/bin/bash\n" + many), "JH111"), "N", (what, a))


if __name__ == "__main__":
    unittest.main()
