"""JH103 in the languages the recall benchmark found it did not read (references/recall.md): PHP's shell functions
and backticks, Ruby's system, exec, spawn, Open3, backticks and %x(), Go's exec.Command with a shell, C and C++
system(), popen() and an exec of a shell, Qt's QProcess and Boost.Process, Node's spawn and execFile with a shell or
shell: true, and shelljs. A command with a value in it is major, a fixed one minor, an argument list not reported.
Also: ProcessBuilder given a program that is not a shell keeps its own -c. Invented text only."""
import unittest

import _util
import jh_rules
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources

_SAVED = []


def setUpModule():
    # the readings themselves, the held ones too (as shipped, some languages hold them back: HeldBack)
    _SAVED.append(jh_rules.SHELL_HELD_READINGS_ON)
    jh_rules.SHELL_HELD_READINGS_ON = True


def tearDownModule():
    jh_rules.SHELL_HELD_READINGS_ON = _SAVED.pop()


def found(name, text):
    """(line, severity) of each JH103 finding on one invented file."""
    sf = source_from_text(name, "/fixture/" + name, text)
    return sorted((f.line, f.severity) for f in scan_sources([sf], ScanOptions(rule_ids={"JH103"})).findings)


class PHP(unittest.TestCase):

    def test_a_value_in_the_command(self):
        self.assertEqual(found("app/tools.php", "<?php\n$out = shell_exec('ping -c 4 ' . $host);\n"
                                                "system(\"tar -czf {$archive} .\", $code);\n"
                                                "exec(sprintf('convert %s %s', $in, $out), $lines);\n"
                                                "passthru($cmd);\n"
                                                "$w = `whois $domain`;\n"),
                         [(2, "major"), (3, "major"), (4, "major"), (5, "major"), (6, "major")])

    def test_fixed_or_no_shell(self):
        self.assertEqual(found("app/tools.php", "<?php\n$v = shell_exec('git rev-parse HEAD');\n"), [(2, "minor")])
        self.assertEqual(found("app/tools.php", "<?php\n$p = proc_open(['tar', '-czf', $archive], $spec, $pipes);\n"
                                                "$rows = $pdo->exec(\"DELETE FROM t WHERE id = $id\");\n"
                                                "$q = $this->system($name);\n"), [])

    def test_a_blade_template_is_not_php(self):
        # outside @php blocks, echoes and directives, a Blade template is HTML and JavaScript
        blade = ("<script>\n  sel.innerHTML += `<option value=\"${c.id}\">${c.name}</option>`;\n</script>\n"
                 "@php\n  $out = shell_exec('du -sh ' . $dir);\n@endphp\n<p>{{ shell_exec('ls ' . $d) }}</p>\n"
                 "@if(exec($cmd))\n@endif\n<?php system($x); ?>\n")
        self.assertEqual(found("resources/views/admin.blade.php", blade),
                         [(5, "major"), (7, "major"), (8, "major"), (10, "major")])

    def test_sql_names_in_backticks(self):
        self.assertEqual(found("app/repo.php", "<?php\n$sql = $db->query(\"x\") . `users`;\n"), [])
        # backticks against a string's own quotes: a name quoted inside SQL text that runs over lines
        self.assertEqual(found("app/migrate.php", "<?php\n$db->query(\"ALTER TABLE t\n"
                                                  "  ADD COLUMN `\" . self::COLUMN . \"` varchar(10)\");\n"), [])

    def test_only_php_code_is_read(self):
        # the HTML and JavaScript of a template around the PHP: template literals, not commands
        page = ("<?php $rows = load(); ?>\n<script>\nsel.innerHTML += `<option value=\"${c.id}\">${c.name}</option>`;\n"
                "</script>\n<?php\n$out = shell_exec(\"du -sh \" . $dir);\n")
        self.assertEqual(found("views/admin.php", page), [(6, "major")])
        # a method named for a shell function, declared: nothing runs
        self.assertEqual(found("src/Message.php", "<?php\nclass Message {\n"
                                                  "  public static function system(string $content): self {}\n}\n"), [])


class Ruby(unittest.TestCase):

    def test_a_value_in_the_command(self):
        self.assertEqual(found("app/jobs/backup.rb", "@r = `dig +short #{domain} MX`\n"
                                                     "ok = system(\"tar -czf #{archive} .\")\n"
                                                     "log = %x(git -C #{repo} log)\n"
                                                     "out, st = Open3.capture2e(\"git clone #{url} #{dest}\")\n"
                                                     "system \"convert #{path} out.png\", exception: true\n"),
                         [(1, "major"), (2, "major"), (3, "major"), (4, "major"), (5, "major")])

    def test_fixed_or_no_shell(self):
        # a fixed command with something only a shell reads in it: minor
        self.assertEqual(found("app/jobs/backup.rb", "rev = `git log -1 | head -c 7`\n"), [(1, "minor")])
        # with nothing a shell reads, Ruby runs the program itself: no shell, not reported
        self.assertEqual(found("app/jobs/backup.rb", "rev = `git rev-parse HEAD`\n"
                                                     "system(\"git init --initial-branch=main\", out: File::NULL)\n"), [])
        self.assertEqual(found("app/jobs/backup.rb", "system(\"FOO=1 make\")\n"), [(1, "minor")])
        self.assertEqual(found("app/jobs/backup.rb", "ok = system(\"tar\", \"-czf\", archive, \".\")\n"
                                                     "ok = system(\"ls *.rb\", \"-l\")\n"
                                                     "out, st = Open3.capture2e(\"git\", \"clone\", \"--\", url, dest)\n"
                                                     "conn.exec(\"SELECT 1\")\n"
                                                     "result = record.system\n"), [])

    def test_not_a_command(self):
        # a backtick in a regular expression, the backtick method's own name, an argument list given by a splat
        self.assertEqual(found("spec/user_spec.rb",
                               "expect { x }.to raise_error(NoMethodError, /missing attribute `name'/)\n"
                               "assert_match(/undefined method [`']real' for true/, error.message)\n"
                               "allow_any_instance_of(Kernel).to receive(:`).and_return(\"1.0\")\n"
                               "def `(cmd)\nend\n"
                               "out, err, st = Open3.capture3(*cmd)\n"
                               "spawn(**options) do |instance|\nend\n"), [])
        # a slash that divides opens no expression: a backtick after it still runs a command
        self.assertEqual(found("app/x.rb", "half = total / 2; out = `ls #{dir}`\n"), [(1, "major")])

    def test_text_and_word_lists(self):
        # backticks in %( ... ) text over lines, in %q(...), a ``` fence; the words system and exec in %w[] and %i[]
        self.assertEqual(found("test/op_test.rb", "assert_equal out, %(\\e[30mOp\n`-- \\e[37mtask\n    `-- a\n)\n"
                                                  "x = `ls #{d}`\n"), [(5, "major")])
        self.assertEqual(found("lib/client.rb", "raise %q(You need `gem \"x\"` in your Gemfile)\n"
                                                "FORBIDDEN = %w[system exec spawn popen].freeze\n"
                                                "driver.public_send(%i[exec execute query].find { |n| n })\n"
                                                "  ```\n"), [])
        # a % that divides opens no text: a command after it is still read
        self.assertEqual(found("lib/x.rb", "x = a % (b)\ny = `ls #{d}`\nratio = count % `#{tool}`.to_i\n"),
                         [(2, "major"), (3, "major")])

    def test_values_from_word_lists(self):
        # every value a block takes from a list of words written in the code: the command is fixed
        self.assertEqual(found("scripts/build.rb", "INTEGRATIONS = %w(sentry-rails sentry-sidekiq)\n"
                                                   "GEMS = %w(sentry-ruby) + INTEGRATIONS\n\n"
                                                   "ok = GEMS.map do |gem_name|\n  puts(`cd #{gem_name}; make build`)\nend\n"),
                         [(5, "minor")])
        self.assertEqual(found("spec/tools_spec.rb",
                               "%w[git wc xargs].to_h { |t| [t, shim(`command -v #{t}`.strip)] }\n"
                               "%w[a b].each do |n|\n  system(\"make #{n} && echo done\")\nend\n"),
                         [(1, "minor"), (3, "minor")])
        # a parameter, or a constant assigned anything else, is a value
        self.assertEqual(found("lib/x.rb", "def run(names)\n  names.each do |n|\n    system(\"convert #{n} out.png\")\n"
                                           "  end\nend\n"), [(3, "major")])
        self.assertEqual(found("lib/x.rb", "TOOLS = ENV.fetch('TOOLS').split\nTOOLS.each { |t| `which #{t}` }\n"),
                         [(2, "major")])

    def test_a_heredoc_run_as_a_command(self):
        # <<-`EXEC`: the heredoc's own lines are the command, run by a shell
        self.assertEqual(found("lib/tasks/build.rb", "out = <<-`EXEC`\n  make clean all\nEXEC\n"), [(1, "minor")])
        self.assertEqual(found("lib/tasks/build.rb", "out = <<~`EXEC`\n  git clone #{url}\nEXEC\n"), [(1, "major")])
        # the text of heredocs opened before it on the line is not its command
        self.assertEqual(found("lib/tasks/build.rb", "docs = [<<BAR, <<-`EXEC`]\n  Hello #{name}\nBAR\n  make all\n  EXEC\n"),
                         [(1, "minor")])

    def test_backticks_in_a_heredoc_are_text(self):
        self.assertEqual(found("lib/help.rb", "HELP = <<~TEXT\n  Run `bin/setup #{env}` first.\nTEXT\n"), [])

    def test_a_backtick_hides_nothing_after_it(self):
        # backticks are strings: a # inside one is not a comment, so the rest of the line is still read
        sf = source_from_text("app/x.rb", "/fixture/app/x.rb", "out = `ls #{dir}`; token = compute\n")
        self.assertIn("token = compute", sf.code[0])


class Go(unittest.TestCase):

    def test_a_shell_given_a_value(self):
        self.assertEqual(found("cmd/backup/main.go", "cmd := exec.Command(\"sh\", \"-c\", \"tar -czf \"+name)\n"
                                                     "err := exec.Command(\"bash\", \"-c\", fmt.Sprintf(\"ffmpeg -i %s\", src)).Run()\n"
                                                     "out, err := exec.CommandContext(ctx, \"/bin/sh\", \"-c\", cmdline).Output()\n"
                                                     "c := exec.Command(\"cmd\", \"/c\", \"start\", url)\n"),
                         [(1, "major"), (2, "major"), (3, "major"), (4, "major")])

    def test_fixed_or_no_shell(self):
        self.assertEqual(found("cmd/backup/main.go", "cmd := exec.Command(\"sh\", \"-c\", \"uname -a\")\n"),
                         [(1, "minor")])
        self.assertEqual(found("cmd/backup/main.go", "cmd := exec.Command(\"tar\", \"-czf\", name, \"-C\", dir)\n"
                                                     "c := exec.Command(\"sh\", \"-c\", `echo \"$1\"`, \"sh\", value)\n"),
                         [(2, "minor")])


class CAndCpp(unittest.TestCase):

    def test_a_built_command(self):
        c = ("int run(const char *host) {\n"
             "    char cmd[256];\n"
             "    snprintf(cmd, sizeof cmd, \"ping -c 1 %s\", host);\n"
             "    return system(cmd);\n"
             "}\n")
        self.assertEqual(found("src/net.c", c), [(4, "major")])
        self.assertEqual(found("src/net.cpp", "std::string cmd = \"unzip \" + path;\nreturn std::system(cmd.c_str());\n"),
                         [(2, "major")])
        self.assertEqual(found("src/net.cpp", "FILE* p = popen(fmt::format(\"git log -n {}\", n).c_str(), \"r\");\n"),
                         [(1, "major")])
        self.assertEqual(found("src/net.c", "execl(\"/bin/sh\", \"sh\", \"-c\", cmd, (char *)NULL);\n"), [(1, "major")])

    def test_unseen_fixed_or_no_shell(self):
        self.assertEqual(found("src/net.c", "int run(const char *command) {\n    return system(command);\n}\n"),
                         [(2, "minor")])
        self.assertEqual(found("src/net.c", "system(\"clear\");\nsystem(CLEAR_SCREEN);\n"
                                            "const char *cmd = \"uptime\";\nsystem(cmd);\n"
                                            "execvp(\"ping\", args);\nexecl(\"/usr/bin/convert\", \"convert\", in, out, NULL);\n"),
                         [])

    def test_a_macro_defined_runs_nothing(self):
        self.assertEqual(found("src/port.h", "#define popen(a,b) pgwin32_popen(a,b)\n#define\tsystem(x) my_system(x)\n"), [])

    def test_qt_and_boost(self):
        self.assertEqual(found("src/job.cpp", "proc.start(\"/bin/sh\", {\"-c\", \"unzip \" + archive});\n"
                                              "bp::child c(bp::search_path(\"sh\"), \"-c\", script);\n"
                                              "p.start(\"sh\", QStringList() << \"-c\" << cmd);\n"),
                         [(1, "major"), (2, "major"), (3, "major")])
        self.assertEqual(found("src/job.cpp", "proc.start(\"unzip\", {\"-o\", archive});\n"
                                              "bp::child c(bp::search_path(\"pandoc\"), in, \"-o\", out);\n"), [])


class Node(unittest.TestCase):

    def test_a_shell_given_a_value(self):
        self.assertEqual(found("src/run.js", "const p = spawn('sh', ['-c', command]);\n"
                                             "execFile('/bin/bash', ['-c', `grep ${pattern} app.log`], cb);\n"
                                             "const c = spawn('ping', ['-c', '4', host], { shell: true });\n"
                                             "const r = spawnSync(`git clone ${url}`, { shell: true });\n"),
                         [(1, "major"), (2, "major"), (3, "major"), (4, "major")])

    def test_no_shell(self):
        self.assertEqual(found("src/run.js", "execFile('convert', [input, '-resize', size, output], cb);\n"
                                             "const r = spawnSync('git', ['clone', '--', url, dir]);\n"
                                             "const p = cp.spawn('ls', ['-la'], { stdio: 'inherit' });\n"
                                             "const q = spawn('ping', ['-c', '4', host]);\n"), [])
        self.assertEqual(found("src/run.js", "const c = spawn('npm', ['ci'], { shell: true });\n"), [(1, "minor")])

    def test_a_name_fixed_in_sight(self):
        # a shell given a name assigned once above, one literal with nothing put in: as if written in place
        fixed = ("test('x', () => {\n  const script = `\nset -e\nprior=$1\necho \"$prior\"\n`;\n"
                 "  const r = spawnSync('bash', ['-c', script, 'bash', prior]);\n});\n")
        self.assertEqual(found("tests/run.test.mjs", fixed), [(7, "minor")])
        # a value put in, text joined on, or added to later: still a value in the command
        self.assertEqual(found("tests/run.test.mjs", "function f() {\n  const script = `echo ${dir}`;\n"
                                                     "  spawnSync('bash', ['-c', script]);\n}\n"), [(3, "major")])
        self.assertEqual(found("tests/run.test.mjs", "function f() {\n  const script =\n    `echo a`\n    + more;\n"
                                                     "  spawnSync('bash', ['-c', script]);\n}\n"), [(5, "major")])
        self.assertEqual(found("tests/run.test.mjs", "function f() {\n  let script = `echo a`;\n  script += more;\n"
                                                     "  spawnSync('bash', ['-c', script]);\n}\n"), [(4, "major")])
        self.assertEqual(found("tests/run.test.mjs", "function f(a) {\n  let script = `echo a`;\n  if (a) script = a;\n"
                                                     "  spawnSync('bash', ['-c', script]);\n}\n"), [(4, "major")])
        self.assertEqual(found("tests/run.test.mjs", "function f(a) {\n  let script = a;\n  if (!a) script = `echo a`;\n"
                                                     "  spawnSync('bash', ['-c', script]);\n}\n"), [(4, "major")])
        self.assertEqual(found("tests/run.test.mjs", "function f() {\n  const script = `echo a` + more;\n"
                                                     "  spawnSync('bash', ['-c', script]);\n}\n"), [(3, "major")])
        # the literal may start on the line after the name
        self.assertEqual(found("tests/run.test.mjs", "function f() {\n  const script =\n    `echo a`;\n"
                                                     "  spawnSync('bash', ['-c', script]);\n}\n"), [(4, "minor")])

    def test_shelljs(self):
        self.assertEqual(found("src/deploy.js", "const shell = require('shelljs');\n"
                                                "shell.exec(`git checkout ${branch}`);\nshell.exec('npm ci');\n"),
                         [(2, "major"), (3, "minor")])
        self.assertEqual(found("src/deploy.js", "shell.exec(`git checkout ${branch}`);\n"), [])


class DartSwiftCSharp(unittest.TestCase):

    def test_a_name_fixed_in_sight(self):
        # Go's raw string, Dart's and Swift's triple quotes: fixed text assigned once above is fixed
        self.assertEqual(found("x/tty_test.go", "func TestTTY(t *testing.T) {\n"
                                                "\tconst script = `if [ -t 1 ]; then echo TTY; fi`\n"
                                                "\tout, err := exec.Command(\"sh\", \"-c\", script).Output()\n}\n"),
                         [(3, "minor")])
        dart = ("Future<void> f() async {\n  const String script = '''\n    Remove-Item -Path \"NAME.lnk\"\n  ''';\n"
                "  await Process.run('powershell', ['-Command', script]);\n}\n")
        self.assertEqual(found("lib/startup.dart", dart.replace("NAME", "startup")), [(5, "minor")])
        self.assertEqual(found("lib/startup.dart", dart.replace("NAME", "$appName")), [(5, "major")])
        swift = ("func f() {\n    let script = \"\"\"\n    sleep 1; open TARGET\n    \"\"\"\n    let p = Process()\n"
                 "    p.executableURL = URL(fileURLWithPath: \"/bin/bash\")\n    p.arguments = [\"-c\", script]\n}\n")
        self.assertEqual(found("Sources/App/Relaunch.swift", swift.replace("TARGET", "/Applications/App.app")),
                         [(7, "minor")])
        self.assertEqual(found("Sources/App/Relaunch.swift", swift.replace("TARGET", "\\(q(target))")), [(7, "major")])

    def test_dart(self):
        self.assertEqual(found("lib/thumbs.dart",
                               "final r = await Process.run('sh', ['-c', 'convert uploads/$image thumbs/$image']);\n"
                               "final p = await Process.start('/bin/sh', ['-c', command]);\n"
                               "final q = await Process.run('git', ['clone', url], runInShell: true);\n"),
                         [(1, "major"), (2, "major"), (3, "major")])
        self.assertEqual(found("lib/thumbs.dart",
                               "final r = await Process.run('convert', [input, '-thumbnail', size, output]);\n"
                               "final s = await Process.run('sh', const ['-c', 'uname -a']);\n"), [(2, "minor")])

    def test_swift(self):
        self.assertEqual(found("Sources/App/Transcode.swift",
                               "let process = Process()\n"
                               "process.executableURL = URL(fileURLWithPath: \"/bin/sh\")\n"
                               "process.arguments = [\"-c\", \"ffmpeg -i \\(inputPath) out.mp4\"]\n"
                               "let t = Process.launchedProcess(launchPath: \"/bin/sh\", arguments: [\"-c\", command])\n"),
                         [(3, "major"), (4, "major")])
        self.assertEqual(found("Sources/App/Transcode.swift",
                               "let process = Process()\n"
                               "process.executableURL = URL(fileURLWithPath: \"/usr/bin/ffmpeg\")\n"
                               "process.arguments = [\"-i\", inputPath, \"-c\", \"copy\", output]\n"), [])

    def test_csharp(self):
        self.assertEqual(found("Controllers/Ping.cs",
                               "var p = Process.Start(new ProcessStartInfo(\"cmd.exe\", \"/c ping -n 2 \" + host)\n{\n});\n"),
                         [(1, "major")])
        self.assertEqual(found("Controllers/Svc.cs",
                               "var psi = new ProcessStartInfo\n{\n    FileName = \"powershell.exe\",\n"
                               "    Arguments = $\"-NoProfile -Command \\\"Restart-Service -Name '{name}'\\\"\",\n};\n"),
                         [(1, "major")])
        self.assertEqual(found("Services/Git.cs",
                               "var r = await Cli.Wrap(\"/bin/bash\")\n"
                               "    .WithArguments(new[] { \"-c\", $\"git clone {repoUrl}\" })\n    .ExecuteAsync();\n"),
                         [(1, "major")])
        self.assertEqual(found("Services/Git.cs",
                               "var r = await Cli.Wrap(\"git\")\n"
                               "    .WithArguments(new[] { \"clone\", \"--\", repoUrl })\n    .ExecuteAsync();\n"), [])


class HeldBack(unittest.TestCase):
    """As shipped: in JavaScript and TypeScript a shell given a command flag is not reported, nor any of the new shell
    readings in Go, Dart and Swift (on the corpus, whether the value put in was safe hung on code out of sight).
    Node's shell: true and shelljs stay, and C# keeps its new readings: .NET coverage comes first."""

    def setUp(self):
        was = jh_rules.SHELL_HELD_READINGS_ON
        jh_rules.SHELL_HELD_READINGS_ON = False
        self.addCleanup(setattr, jh_rules, "SHELL_HELD_READINGS_ON", was)

    def test_shipped_default(self):
        self.assertIs(_SAVED[0], False)

    def test_held(self):
        self.assertEqual(found("src/run.js", "spawnSync('sh', ['-c', `ls ${dir}`]);\n"), [])
        self.assertEqual(found("cmd/run/main.go", "c := exec.Command(\"sh\", \"-c\", \"ls \"+dir)\n"), [])
        self.assertEqual(found("lib/run.dart", "await Process.run('sh', ['-c', 'ls $dir']);\n"
                                               "await Process.run('open', [path], runInShell: true);\n"), [])
        self.assertEqual(found("Sources/App/Run.swift", "let p = Process()\n"
                                                        "p.executableURL = URL(fileURLWithPath: \"/bin/sh\")\n"
                                                        "p.arguments = [\"-c\", \"ls \" + dir]\n"), [])

    def test_kept(self):
        self.assertEqual(found("src/run.js", "spawnSync(cmd, { shell: true });\n"
                                             "const shell = require('shelljs');\nshell.exec(`git checkout ${b}`);\n"),
                         [(1, "major"), (3, "major")])
        self.assertEqual(found("App/Run.cs", "var p = new ProcessStartInfo(\"cmd.exe\", \"/c \" + command);\n"),
                         [(1, "major")])
        # C#: inside Process.Start, options before -Command, and CliWrap, as with every reading on
        self.assertEqual(found("App/Run.cs", "Process.Start(new ProcessStartInfo(\"powershell\", $\"-NoProfile -Command {x}\"));\n"
                                             "var r = Cli.Wrap(\"sh\").WithArguments(new[] { \"-c\", cmd });\n"
                                             "Process.Start(new ProcessStartInfo(\"cmd\", \"/c \" + command));\n"
                                             "var p = new ProcessStartInfo(\"powershell\", $\"-NoProfile -Command {x}\");\n"),
                         [(1, "major"), (2, "major"), (3, "major"), (4, "major")])

    def test_the_finding_stands_at_the_outer_call(self):
        text = "var p = Process.Start(new ProcessStartInfo(\"cmd\", \"/c \" + command));\n"
        sf = source_from_text("App/Run.cs", "/fixture/App/Run.cs", text)
        self.assertEqual([(f.line, f.column) for f in scan_sources([sf], ScanOptions(rule_ids={"JH103"})).findings],
                         [(1, text.index("Process.Start") + 1)])


class ProcessBuilderOwnFlag(unittest.TestCase):

    def test_ping_counts_packets(self):
        self.assertEqual(found("src/main/java/a/Net.java", "Process p = new ProcessBuilder(\"ping\", \"-c\", \"3\", host).start();\n"), [])
        self.assertEqual(found("app/src/main/java/a/Net.kt", "val p = ProcessBuilder(\"ping\", \"-c\", \"3\", host).start()\n"), [])

    def test_a_list_in_sight(self):
        # ProcessBuilder(command), where command is a literal list naming a program that is not a shell
        self.assertEqual(found("src/main/java/a/Backup.java",
                               "List<String> command = List.of(\"tar\", \"-czf\", target, \"-C\", root, name);\n"
                               "ProcessBuilder pb = new ProcessBuilder(command);\n"), [])
        self.assertEqual(found("app/src/main/java/a/Video.kt",
                               "val command = listOf(\n    \"ffmpeg\", \"-i\", input,\n    output\n)\n"
                               "val p = ProcessBuilder(command).start()\n"), [])
        # a shell named first, a list made elsewhere, or a first element replaced: the note stays
        self.assertEqual(found("src/main/java/a/Backup.java",
                               "List<String> command = List.of(\"sh\", \"-c\", script);\n"
                               "ProcessBuilder pb = new ProcessBuilder(command);\n"), [(2, "minor")])
        self.assertEqual(found("src/main/java/a/Backup.java",
                               "void run(List<String> command) throws Exception {\n"
                               "    ProcessBuilder pb = new ProcessBuilder(command);\n}\n"), [(2, "minor")])
        self.assertEqual(found("src/main/java/a/Backup.java",
                               "List<String> command = Arrays.asList(\"tar\", \"-czf\", target);\n"
                               "command.set(0, shell);\nProcessBuilder pb = new ProcessBuilder(command);\n"), [(3, "minor")])

    def test_a_shell_is_still_reported(self):
        self.assertEqual(found("src/main/java/a/Net.java", "new ProcessBuilder(\"sh\", \"-c\", \"ping \" + host).start();\n"),
                         [(1, "major")])
        self.assertEqual(found("src/main/java/a/Net.java", "new ProcessBuilder(shell, \"-c\", command).start();\n"),
                         [(1, "major")])




class RubyNotRun(unittest.TestCase):
    """A method defined by the name of a command runner, and Ruby's embedded documentation, run nothing."""

    def test_a_method_named_exec_or_system(self):
        self.assertEqual(found("lib/runner.rb", "class Runner\n  def exec(cmd)\n    run(cmd)\n  end\nend\n"), [])
        self.assertEqual(found("lib/host.rb", "module Host\n  def self.system(name)\n    @systems[name]\n  end\nend\n"), [])
        self.assertEqual(found("lib/runner.rb", "  def exec(cmd)\n    system(\"sh -c #{cmd}\")\n  end\n"), [(2, "major")])

    def test_embedded_documentation(self):
        self.assertEqual(found("lib/task.rb", "=begin\nRun it like this:\n  `rake db:migrate #{env}`\n=end\nputs 1\n"), [])
        self.assertEqual(found("lib/task.rb", "puts 1\n=begin\n`ls #{dir}`\n"), [])     # never closed: to the end
        self.assertEqual(found("lib/task.rb", "=begin\nnote\n=end\nout = `ls #{dir}`\n"), [(4, "major")])

    def test_only_at_the_start_of_a_line(self):
        for text in ("x = 1\n  =begin\n`ls #{dir}`\n", "start=begin_time\n`ls #{dir}`\n", "=beginning\n`ls #{dir}`\n"):
            self.assertEqual(found("lib/task.rb", text), [(len(text.splitlines()), "major")], text)

    def test_not_inside_a_heredoc(self):
        self.assertEqual(found("lib/task.rb", "doc = <<~TXT\n=begin\nTXT\nout = `ls #{dir}`\n"), [(4, "major")])


_NET = """using System.Diagnostics;
namespace A {
    public static class Net {
        public static void Show() {
            Run(%s);
        }

        %s static void Run(string command)
        {
            var process = Process.Start(new ProcessStartInfo("cmd", "/c " + command)
            {
                UseShellExecute = false,
            });
            process.WaitForExit();
        }
    }
}
"""


def net(caller='"ipconfig /all"', mods="private", edit=None):
    text = _NET % (caller, mods)
    return found("App/Net.cs", edit(text) if edit else text)


class CSharpPrivateHelper(unittest.TestCase):
    """A string parameter of a private C# method that every call in the file gives fixed text: the command is fixed
    as the code stands, reported minor with what makes it so. Every other shape stays major."""

    def test_every_caller_passes_fixed_text(self):
        for caller in ('"ipconfig /all"', 'string.Format(@"ipconfig /all")', '$"ipconfig /all"', '@"ipconfig /all"'):
            self.assertEqual(net(caller), [(10, "minor")], caller)

    def test_it_says_why(self):
        sf = source_from_text("App/Net.cs", "/fixture/App/Net.cs", _NET % ('"ipconfig /all"', "private"))
        (f,) = scan_sources([sf], ScanOptions(rule_ids={"JH103"})).findings
        self.assertEqual(f.confidence, "medium")
        self.assertIn("every call of the method in this file passes fixed text", f.message)
        self.assertNotIn("fixed literal with no interpolated", f.message)

    def test_a_caller_passing_a_value(self):
        for caller in ("userInput", '$"ping {host}"', 'string.Format("ping {0}", host)', '"ping " + host',
                       'command: "ipconfig"'):
            self.assertEqual(net(caller), [(10, "major")], caller)
        self.assertEqual(net(edit=lambda t: t.replace("            Run(", "            Run(arg);\n            Run(")),
                         [(11, "major")])

    def test_a_method_others_can_call(self):
        for mods in ("public", "internal", "protected", "private protected", "", "public static async"):
            self.assertEqual(net(mods=mods), [(10, "major")], mods)
        self.assertEqual(net(edit=lambda t: t.replace("static class", "static partial class")), [(10, "major")])

    def test_the_method_named_without_a_call(self):
        self.assertEqual(net(edit=lambda t: t.replace("            Run(", "            Action<string> a = Run;\n"
                                                                        "            Run(")), [(11, "major")])
        self.assertEqual(net(edit=lambda t: t.replace("            Run(", "            Log(nameof(Run));\n"
                                                                        "            Run(")), [(11, "major")])

    def test_no_caller(self):
        self.assertEqual(net(edit=lambda t: t.replace('            Run("ipconfig /all");\n', "")), [(9, "major")])

    def test_the_parameter_changed_before_the_shell(self):
        for change in ("command += extra;", "command = Read();", "Fill(ref command);", "command ??= other;"):
            self.assertEqual(net(edit=lambda t: t.replace("        {\n            var process",
                                                          "        {\n            %s\n            var process" % change)),
                             [(11, "major")], change)
        self.assertEqual(net(edit=lambda t: t.replace("        {\n            var process",
                                                      "        {\n            if (command == \"x\") return;\n"
                                                      "            var process")), [(11, "minor")])

    def test_a_parameter_with_a_default_or_modifier(self):
        for sig in ('string command = "dir"', "ref string command", "params string[] command", "object command"):
            self.assertEqual(net(edit=lambda t: t.replace("Run(string command)", "Run(%s)" % sig)), [(10, "major")], sig)

    def test_another_parameter_of_the_same_method(self):
        text = _NET % ('"ipconfig /all", user', "private")
        text = text.replace("Run(string command)", "Run(string command, string extra)").replace(
            '"/c " + command', '"/c " + command + extra')
        self.assertEqual(found("App/Net.cs", text), [(10, "major")])
        text = text.replace('"ipconfig /all", user', '"ipconfig /all", "/all"')
        self.assertEqual(found("App/Net.cs", text), [(10, "minor")])

    def test_a_private_method_above_whose_body_closed(self):
        # the method around the line has a head this reading does not take (a return type with a space), so the
        # nearest head above is the private one, whose body has closed
        self.assertEqual(found("App/B.cs", "using System.Diagnostics;\npublic class B {\n"
                                           "    private static void Helper(string command) { Log(command); }\n"
                                           "    public static Dictionary<string, string> Go(string command)\n    {\n"
                                           "        Process.Start(new ProcessStartInfo(\"cmd\", \"/c \" + command));\n"
                                           "    }\n    public static void Main() { Helper(\"x\"); }\n}\n"),
                         [(6, "major")])

    def test_an_expression_bodied_private_method_above(self):
        self.assertEqual(found("App/B.cs", "using System.Diagnostics;\npublic class B {\n"
                                           "    private static string Q(string command) => command.Trim();\n"
                                           "    public static Dictionary<string, string> Go(string command)\n    {\n"
                                           "        Process.Start(new ProcessStartInfo(\"cmd\", \"/c \" + command));\n"
                                           "    }\n    public static void Main() { Q(\"x\"); }\n}\n"),
                         [(6, "major")])

    def test_an_expression_bodied_method(self):
        text = ("using System.Diagnostics;\npublic static class C {\n    public static void Main() { Run(\"dir\"); }\n"
                "    private static Process Run(string command) => Process.Start(new ProcessStartInfo(\"cmd\", \"/c \" + command));\n}\n")
        self.assertEqual(found("App/C.cs", text), [(4, "minor")])
        self.assertEqual(found("App/C.cs", text.replace('Run(\"dir\")', "Run(arg)")), [(4, "major")])



def cs(body):
    """(line, severity) of each JH103 finding in a C# class holding body."""
    return found("App/T.cs", "using System.Diagnostics;\npublic class T {\n%s\n}\n" % body)


def cs_message(body):
    sf = source_from_text("App/T.cs", "/fixture/App/T.cs", "using System.Diagnostics;\npublic class T {\n%s\n}\n" % body)
    (f,) = scan_sources([sf], ScanOptions(rule_ids={"JH103"})).findings
    return f.message


class CSharpValuesInSight(unittest.TestCase):
    """C#: each hole of an interpolated command, and each operand of a +, read on its own. A number, a name given only
    fixed text in sight, or a name every declaration types as a number or bool: minor, saying so. Anything else:
    major."""

    def test_a_number_typed_name(self):
        self.assertEqual(cs('    public static void S(int seconds) {\n        Process.Start(new ProcessStartInfo('
                            '"powershell", $"-NoProfile -Command Start-Sleep {seconds}"));\n    }'), [(4, "minor")])
        self.assertEqual(cs('    public static void S(long? seconds) {\n        Process.Start(new ProcessStartInfo('
                            '"cmd", "/c timeout " + seconds));\n    }'), [(4, "minor")])
        self.assertEqual(cs('    public void C(int n) {\n        Process.Start(new ProcessStartInfo("cmd", '
                            '$"/c echo {n:D4} {n,5}"));\n    }'), [(4, "minor")])

    def test_it_says_what_the_values_are(self):
        message = cs_message('    public static void S(int seconds) {\n        Process.Start(new ProcessStartInfo('
                             '"powershell", $"-Command Start-Sleep {seconds}"));\n    }')
        self.assertIn("Each value put into the command is a number, or a name given only fixed text", message)
        self.assertNotIn("fixed literal with no interpolated", message)

    def test_a_name_typed_otherwise(self):
        self.assertEqual(cs('    public static void S(string seconds) {\n        Process.Start(new ProcessStartInfo('
                            '"powershell", $"-Command Start-Sleep {seconds}"));\n    }'), [(4, "major")])
        self.assertEqual(cs('    int n;\n    public void A(string n) {\n        Process.Start(new ProcessStartInfo('
                            '"cmd", $"/c echo {n}"));\n    }'), [(5, "major")])
        self.assertEqual(cs('    int s;\n    void E() {\n        list.ForEach(s => Process.Start(new ProcessStartInfo('
                            '"cmd", $"/c echo {s}")));\n    }'), [(5, "major")])
        self.assertEqual(cs('    void G() {\n        var n = 5;\n        Process.Start(new ProcessStartInfo("cmd", '
                            '$"/c echo {n}"));\n    }'), [(5, "major")])

    def test_a_choice_between_literals(self):
        body = ('    public void P(bool dotnet, string other) {\n        var command = dotnet ? "dotnet publish" : %s;\n'
                '        var psi = new ProcessStartInfo("cmd.exe", $"/d /s /c \\"({command}) 2>&1\\"");\n    }')
        self.assertEqual(cs(body % '"npm run build"'), [(5, "minor")])
        self.assertEqual(cs(body % "other"), [(5, "major")])

    def test_any_other_hole(self):
        for hole in ("PathHelper.WIKI_URL", "n.ToString()", "(n > 0 ? \"a\" : \"b\")", "new[] {1}[0]"):
            self.assertEqual(cs('    public void F(int n) {\n        Process.Start(new ProcessStartInfo("cmd", '
                                '$"/c echo {%s}"));\n    }' % hole), [(4, "major")], hole)

    def test_escaped_braces_are_text(self):
        self.assertEqual(cs('    void D() {\n        Process.Start(new ProcessStartInfo("powershell", '
                            '$"-Command if (1) {{ exit 0 }}"));\n    }'), [(4, "minor")])


class CSharpArgumentsWhole(unittest.TestCase):
    """Arguments = ... in an object initializer is read to its end, past commas and braces inside its strings."""

    def args(self, value):
        return cs('    public void Go(string name, string x) {\n        var psi = new ProcessStartInfo\n        {\n'
                  '            FileName = "powershell",\n            Arguments = %s,\n            UseShellExecute = false,\n'
                  '        };\n    }' % value)

    def test_a_hole_after_a_comma(self):
        self.assertEqual(self.args('$"-NoProfile -Command \\"$m = New-Object System.Threading.Mutex($false, '
                                   '\'{name}\'); Start-Sleep 5\\""'), [(4, "major")])

    def test_commas_and_braces_in_a_literal(self):
        self.assertEqual(self.args('"-Command dir, Get-Date"'), [(4, "minor")])
        self.assertEqual(self.args('"-Command if ($true) { exit 0 }"'), [(4, "minor")])

    def test_verbatim_strings(self):
        self.assertEqual(self.args('@"-Command dir C:\\temp\\"'), [(4, "minor")])
        self.assertEqual(self.args('@"-Command ""dir"" C:\\x"'), [(4, "minor")])
        self.assertEqual(self.args('$@"-Command dir {x}\\"'), [(4, "major")])


class RubyNotRunLineByLine(RubyNotRun):
    """The same with the first reading alone, which the second one would otherwise cover for."""

    def setUp(self):
        super().setUp()
        _util.first_reading_only(self)


if __name__ == "__main__":
    unittest.main()
