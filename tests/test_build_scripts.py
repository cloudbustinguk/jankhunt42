"""The scripts that build tools write (a wrapper that starts the tool, a configure) are long, and hold the same few idioms in every project. Each is read in
full, so that no build fails by a script that nobody wrote by hand; and a command that comes out of the same steps is told of all the same.

What else a second reading must not lose: the values of a run while another text is read in the middle of it, the blanks at the beginning of a line of a
workflow, a value behind the name of a secret where one long text stands at thousands of places. Nothing of it is ever run."""
import contextlib
import io
import unittest

import _util  # noqa: F401
import hidden_places
import jh_core
import jh_rules
import jh_yaml

OPTION = "--dangerously-skip-permissions"

WRAPPER = r'''#!/bin/sh
app_path=$0
while [ -h "$app_path" ]; do
    ls=$( ls -ld -- "$app_path" )
    link=${ls#*' -> '}
    case $link in
      /*)   app_path=$link ;;
      *)    app_path=${app_path%"${app_path##*/}"}$link ;;
    esac
done
HOME_OF_IT=$( cd -P "${app_path%"${app_path##*/}"}." > /dev/null && printf '%s\n' "$PWD" ) || exit
OPTS='"-Xmx64m" "-Xms64m"'
die () {
    echo "$*"
    exit 1
} >&2
CMD=java
if ! command -v java >/dev/null 2>&1; then
    die "ERROR: no 'java' in your PATH."
fi
set -- -classpath "$HOME_OF_IT/lib/a.jar" org.example.Main "$@"
eval "set -- $(
        printf '%s\n' "$OPTS $MORE_OPTS" |
        xargs -n1 |
        sed ' s~[^-[:alnum:]+,./:=@_]~\\&~g; ' |
        tr '\n' ' '
    )" '"$@"'
exec "$CMD" "$@"
'''

FOLDERS = r'''#!/bin/sh
as_dir=/a/b/c
as_dirs=
case $as_dir in #(
  *\'*) as_q=`printf "%s\n" "$as_dir" | sed "s/'/'\\\\\\\\''/g"`;; #'(
  *) as_q=$as_dir;;
esac
as_dirs="'$as_q' $as_dirs"
as_dir=`expr X"$as_dir" : 'X\(.*[^/]\)//*[^/][^/]*/*$' \| \
X"$as_dir" : 'X\(//\)[^/]' \| X"$as_dir" : 'X\(//\)$' \| . 2>/dev/null ||
printf "%s\n" X"$as_dir" |
    sed '/^X\(.*[^/]\)\/\/*[^/][^/]*\/*$/{
	    s//\1/
	    q
	  }
	  s/.*/./; q'`
as_me=`echo "$as_dir/me" | sed 's/[^/]*$//; s/[.][^/]*$//'`
line=$LINENO
eval "$as_dir/tool $as_dirs $as_me $line"
'''

# What a shell says of $LINENO differs, so this text is another one in each of them, and none of the first two looks comes to the end of its first line
ONE_LOOK_MORE = r'''#!/bin/sh
text='test -x / || exit 1
echo '; text=$text$LINENO
if test -f a.txt; then
  sh -c "$text"
fi
'''


def names(more="", many=400):
    """A loop over all names that `set` lists, as a configure has it"""
    return "#!/bin/sh\n" + "".join("v%d=%d\n" % (i, i) for i in range(1, many + 1)) + more + r'''r=
for v in `set | sed -n 's/^\(v[0-9]*\)=.*/\1/p'`; do
  eval "w=\$$v"
  case $v in #(
  v*) case $w in #(
    *[!0-9]*) r="$r $w" ;; #(
    *) for s in a b c d e f; do case $s$w in [a-c]*) t=$s ;; *) u=$s ;; esac; done ;;
    esac ;;
  *) : ;;
  esac
done
$r
'''


def scan(name, text):
    """(the rules and lines, what is said of files that are not read in full)"""
    with contextlib.redirect_stderr(io.StringIO()) as said:
        found = jh_rules.scan_sources([jh_core.source_from_text(name, name, text)])
    return {(f.rule, f.line) for f in found.findings}, said.getvalue()


class WhatBuildToolsWrite(unittest.TestCase):
    def quiet(self, text):
        self.assertEqual(scan("a.sh", text), (set(), ""))

    def told(self, text, line):
        found, said = scan("a.sh", text)
        self.assertEqual(said, "")
        self.assertIn(("JH702", line), found)

    def test_a_wrapper(self):
        self.quiet(WRAPPER)
        text = WRAPPER.replace("CMD=java\n", "CMD=claude\n").replace('"-Xmx64m" "-Xms64m"', '"-p" "x" "--dangerously-skip-""permissions"')
        self.told(text, text.count("\n"))

    def test_the_folder_of_a_path(self):
        self.quiet(FOLDERS)
        text = FOLDERS.replace("/a/b/c", "claude/b/c").replace('eval "$as_dir/tool', "eval \"`echo $as_dir | sed 's/[/][^/]*$//'` -p a " + OPTION)
        self.told(text, text.count("\n"))

    def test_a_loop_over_all_names(self):
        self.quiet(names())
        text = names("v401='claude -p x'\nv402='%s'\n" % OPTION)
        self.told(text, text.count("\n"))

    def test_a_text_that_only_one_shell_makes(self):
        self.quiet(ONE_LOOK_MORE)
        self.told(ONE_LOOK_MORE.replace("exit 1", "claude -p x $x-permissions").replace("text='", "x=--dangerously-skip\nexport x\ntext='"), 7)

    def test_the_first_line_says_how_it_is_read(self):
        """To sh the ' in "${x+'}" is a sign like any other, to bash the beginning of a quoted text. And sh can be told to read a script that names bash"""
        text = "#!/bin/%s\na=\"${x+'}--dangerously-skip-\"; b=\"permissions${x+'}\"\nclaude -p x $a$b\n"
        self.told(text % "sh", 3)
        self.told(text % "bash", 3)

    def test_a_text_that_is_read_in_the_middle_of_a_run(self):
        """g reads what a pipe hands to it, inside a text that eval runs: the run goes on behind it with all that it knew"""
        for call in ('eval "y=\\$(g ab)"\n', "eval 'z=\"$(g \"ab\")\"'\n"):
            self.told('#!/bin/bash\ng() {\n  echo "$1" | read a\n}\n' + call + "x=--dangerously-skip\nclaude -p a $x-permissions\n", 7)


class TheLaidOutCopy(unittest.TestCase):
    def test_a_workflow_stays_one(self):
        """The blanks at the beginning of a line say what belongs to a block: whatever is written plainly there, they stay"""
        asked = 0
        for make in (hidden_places.in_references, hidden_places.scripts_in_scripts):
            for case in make():
                name = next((one for one in case if isinstance(one, str) and one.endswith((".yml", ".yaml"))), None)
                if name is None:
                    continue
                text = max((one for one in case if isinstance(one, str)), key=len)
                jh_yaml.load_all(text)
                for _, again in jh_rules._readings([jh_core.source_from_text(name, name, text)], lambda *a: None, {}):
                    if again is not None:
                        jh_yaml.load_all("\n".join(again.source.raw))
                        asked += 1
        self.assertGreater(asked, 200)

    def test_one_long_text_at_thousands_of_places(self):
        """It is written out once where no rule can tell more of a copy. Behind the name of a secret it can"""
        a, b = ('"%s"' % (word + " ipsum dolor sit amet " * 7) for word in ("lorem", "Lorem"))
        for name, head, use, key in (("a.js", "var a = %s, b = %s;\n", "f(a + b);\n", "var password = a + b;\n"), ("a.py", "a = %s\nb = %s\n", "f(a + b)\n", "password = a + b\n"),
                                     ("a.rb", "a = %s\nb = %s\n", "f(a + b)\n", "password = a + b\n"),
                                     ("a.php", "<?php\n$a = %s;\n$b = %s;\n", "f($a . $b);\n", "$password = $a . $b;\n")):
            with self.subTest(name=name):
                text = head % (a, b) + use * 4000
                self.assertEqual(scan(name, text), (set(), ""))
                found, said = scan(name, text + key)
                self.assertEqual((found, said), ({("JH101", text.count("\n") + 1)}, ""))


if __name__ == "__main__":
    unittest.main()
