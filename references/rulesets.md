# Site rulesets and ignoring rules in CI

Two ways for a team to make the scan its own, both given on the command
line, so they belong to whoever runs the pipeline:

```sh
jankhunt42 scan . --ignore-rule JH417 --fail-on major          # set a shipped rule aside for this run
jankhunt42 scan . --ignore-ci                                  # set aside the rules that read only CI files
jankhunt42 scan . --ruleset /policy/acme.json --fail-on major  # your own rules and rule settings
jankhunt42 passport . --profile citizen --ruleset /policy/acme.json --ignore-rule JH417
```

Both work with `scan`, `review` and `passport`, and both can be repeated.

## `--ignore-rule`

`--ignore-rule JH417` sets a rule aside for one run. Comma-separated ids
(`--ignore-rule JH417,JH418`) and repeats both work, in any case. The
rule's findings are not reported, scored or gated on. Every output still
says it happened:

- **scan:** `ignored_rules` in the JSON, the "Set aside in this run"
  section of the Markdown and terminal reports, and no results in SARIF;
- **passport:** `scope.ignored_rules`. The citizen profile's governance
  scans honour it too, because the flag is the operator's own call, not
  the repository's.

An id that no rule has is refused (exit 2), so a typo cannot pass for an
ignore that took effect.

Use it for a rule your team owns the answer to. JH417 (an action not
pinned to a commit SHA) is the usual one: whether a tag from a publisher
you trust is good enough is a policy choice, not a defect.

## `--ignore-ci`

`--ignore-ci` is `--ignore-rule` for every rule that reads only CI
configuration (GitHub Actions and GitLab CI): JH416–JH422, JH426–JH428
and JH432. Use it when CI hygiene is someone else's job and you want the
rest of the report on its own. It sets rules aside by name, exactly as
`--ignore-rule` does. It is not a path or category filter, so every other
rule still reads every file, the workflow folder included. JH708 stays:
an AI agent in a workflow acting on untrusted text is an agent risk.

A category filter (`--category`) is not a way to leave CI out: CI rules
belong to the security and supply-chain categories too, and the filter
also drops the categories you did not list.

## What a scan sets aside

The Markdown and terminal reports end their header with **Set aside in
this run** whenever the run held something back, and the JSON carries the
same facts in `set_aside`:

| Cause | How to see it |
|---|---|
| findings under the severity floor (`minor` by default) | `--min-severity info` |
| findings hidden by `jankhunt42: ignore` comments in the code | `--no-inline-ignore` |
| rules set aside by name (`--ignore-rule`, `--ignore-ci`, a ruleset) | drop the flag |
| findings a config file set aside | `--no-config` |
| findings over a per-file or per-rule limit you set (there is none by default) | drop `--max-per-file-rule`, `--max-per-rule` |
| folders not read: dependencies, build output, caches | scan the folder by its path |
| files over the size limit, or past the file limit | `--max-file-bytes`, `--max-files` |
| Python SQL, command and code-execution findings whose text is read as fixed (`set_aside.flow_fixed`, per rule), only with `--set-aside-fixed-text` | drop `--set-aside-fixed-text` |
| files that could not be followed to their end (`checks_failed.not_read_in_full`): something is put together there and then run, and what it is could not be worked out, or there is more to follow than a scan goes through. `--fail-on` fails on them | look at what the file runs; write it plainly, or leave the file out with `--exclude` or the config's `ignore` list |
| files read in brief: very entangled code, a text that nothing runs with a command in it that could not be worked out, or a script that could not be followed only the way another shell than its own reads it | look at the file; `--fail-on` does not count them |
| files with lines that are no code of their language | look at the file; `--fail-on` does not count them |

For SQL, command and code-execution findings (`JH104`, `JH103`, `JH102`)
in Python files, the scan also follows how values move through each file. Where a value from an HTTP request reaches
the text of the call, the finding's message names the lines it travels
through and the JSON finding carries `extra.flow` (`verdict: "request"`
and the trace). A call the patterns missed is not reported from the reading alone: judged on real code, such
findings were too often wrong. Where the reading saw nothing but text written in the program itself, the finding stays
listed at its rating, its message says so and that the reading can miss a way in, and the JSON finding carries
`extra.flow.verdict: "fixed"`; a gate counts it like any other. `--set-aside-fixed-text` leaves such findings out and
counts them under `set_aside.flow_fixed`.
A finding the pattern already rates as a fixed literal says no more. Values
passed separately from the text do not make it fixed. The
reading covers one file at a time: a value that comes from another file is
not followed, and the finding is reported as before. JavaScript and
TypeScript findings are reported as before.

Path traversal is not checked. A Python rule for it built on the reading (request input that reaches the path of a
file the code opens, writes, deletes, lists, moves or sends) was measured on fresh real web code before release
and held back: more than one in ten of its findings was judged wrong each time. It is in no rule table, and no
scan, report or gate runs it. A scan that reports nothing says nothing about path traversal.

What the code's author says is labelled, never taken as proof. An
inline ignore comment hides its findings, and the report names the rules
it silenced (`set_aside.inline_ignore_rules`). For rules set aside by
name, the report says which switch did it (`set_aside.ignored_rules.by`:
`--ignore-rule`, `--ignore-ci` or the ruleset's name), and `--ignore-ci`
adds how many CI files no rule then checked
(`set_aside.ignored_rules.ci_files_not_checked`; the AI agent rules still
read them). An empty error handler (`JH201`) with an explaining comment
beside it is reported at its usual level, its message ending "A comment
here says this is deliberate; the comment was not checked.", and the JSON
finding carries `extra.author_says: "deliberate"`. At minor it has low
confidence, so it weighs less in the Jank Score; the Markdown and
terminal reports group these findings after the rest, one line per rule
with the places behind it, and the coding-agent prompt asks for each to be
checked after the others. JSON lists every one; SARIF leaves them out
and counts them by rule in the file's notes, and `--fail-on` does not
count them but says how many it left out. `--include-explained` counts
them in both.

A config file applies only to the repository it sits in: the search
stops at the root of the git work tree, and without git only the scanned
folder itself is searched, so a stray config in a parent folder never
filters another project.

## How pinning findings are rated

A pinning finding is a reference to someone else's code or image that
can be moved after it was written: a tag, a branch, a version range, a
package with no version. Each sits on one of two rungs, and none is
rated above minor.

- **Info**, under the default floor (`--min-severity info` shows it):
  every container image, whatever its tag (`JH404` a Dockerfile base
  image, `JH412` Kubernetes, `JH422` GitLab CI, `JH435` Compose); an
  official CI action (`actions/...`, `github/...`) on a tag, or an
  action or reusable workflow from the repository's own organisation
  (`JH417`); an open npm peer range (`JH424`); a missing lockfile (`JH423`). Some
  ways of running containers at scale call for `latest` on purpose.
- **Minor**, shown by a default scan: a third-party CI action not pinned
  to a commit SHA (`JH417`); an MCP server started from a package with
  no exact version (`JH705`); a GitLab remote include (`JH421`); a
  floating NuGet version (`JH142`); an npm dependency on `*` or `latest`
  (`JH424`). Here a third party's code runs with the project's
  credentials, or on the developer's machine, through a reference that
  can be moved.

A pinned reference changes only when you change it, and receives no
fixes until you do; an unpinned one follows its publisher, fixes and
mistakes alike. These findings say where a reference can move; which of
the two is wanted is your decision.

Whose organisation a CI reference belongs to is read offline: the
`GITHUB_REPOSITORY_OWNER` variable (GitHub sets it on its runners), else
the owner part of `GITHUB_REPOSITORY`, else the `origin` remote in the
repository's own `.git/config`, read as text. Only the owner is compared,
never the host, because github.com and a GitHub Enterprise host cannot be
told apart offline. Without any of these the owner is unknown, and a
reference that is not official is minor, described as from another
repository. Shared workflows kept in a second organisation count as the
organisation's own when a ruleset lists it:

```json
{"schema_version": "jankhunt.ruleset.v1", "name": "acme", "own_organisations": ["acme-platform"]}
```

Being at most minor, these findings do not meet `--fail-on major`, the
stop hook's default threshold. A site that wants them higher can say so
in a ruleset's `severity` (below) or in the repository's config.

## `--ruleset FILE.json`

A ruleset is your site policy in one file: rules of your own, and shipped
rules set aside or re-rated.

```json
{
  "schema_version": "jankhunt.ruleset.v1",
  "name": "acme-site-policy",
  "ignore": ["JH417"],
  "severity": {"JH213": "minor"},
  "rules": [
    {
      "id": "ACME001",
      "title": "Internal hostname in code",
      "severity": "major",
      "category": "security",
      "message": "An internal hostname is written into the code.",
      "fix": "Read it from configuration.",
      "patterns": ["\\b[a-z0-9-]+\\.corp\\.acme\\.internal\\b"],
      "target": "raw",
      "files": ["*.cs", "*.json", "*.py"],
      "examples": {
        "match": ["host = \"db1.corp.acme.internal\""],
        "no_match": ["see acme.com"]
      }
    }
  ]
}
```

`templates/site-ruleset.example.json` is a starting point.

| Rule field | Required | Means |
|---|---|---|
| `id` | yes | Upper-case letters and digits, optionally `-` and a suffix (`ACME001`, `SITE-12`). Ids starting with `JH` are reserved for shipped rules. |
| `title`, `message` | yes | Shown in every report. |
| `severity` | yes | `blocker`, `critical`, `major`, `minor` or `info`. |
| `patterns` | yes | Up to 10 Python regular expressions; a line that matches any is reported. |
| `examples` | yes | `match`: lines the rule must report (at least one). `no_match`: lines it must not. |
| `category` | no | Defaults to `site`. |
| `fix` | no | What to do instead. |
| `files` | no | Globs on the path or file name; default all files. |
| `langs` | no | Languages, as jankhunt42 names them (`python`, `js`, `ts`, `csharp`, ...). |
| `target` | no | Which view of each line the patterns see: `code` (the default: comments and string contents blanked), `raw`, `nocomment` or `comments`. |
| `exclude` | no | A regular expression: a line that matches it is never reported. |
| `confidence` | no | `high`, `medium` (default) or `low`. |

Site rules run on the same engine as the shipped ones. They appear in
JSON, SARIF (with their own rule descriptors), Markdown and the passport;
they count in the Jank Score; they gate with `--fail-on`; and inline
`jankhunt42: ignore ACME001` pragmas and `--ignore-rule ACME001` work on
them.

### Checks

A ruleset is refused (exit 2, with the reason) when:

- a rule misses one of its own `match` examples or reports a `no_match`
  one, checked against the patterns and `exclude` directly, so a site
  policy stays honest as people edit it;
- an id is reserved, repeated, or already a shipped rule;
- a pattern does not compile, or a field has the wrong type or an unknown
  name;
- `ignore` or `severity` names a rule that does not exist;
- `own_organisations` is not a list of at most 50 GitHub owner names
  (letters, digits and single hyphens inside, at most 39 characters);
- the file is over 1 MB, is not JSON, or repeats a key.

### Trust

Trust follows where the file lives, as it does for every operator input:

- **Outside the scanned repository:** the operator's policy. It applies
  everywhere, including the citizen profile's governance scans.
- **Inside it:** the repository's own say, like `.jankhunt42.toml`. Its
  rules still run, but its `ignore`, `severity` and `own_organisations`
  do not reach the governance scans, so a repository cannot quietly switch off what the
  citizen profile must see.

Every report records each ruleset's name, sha256, and whether it was
trusted (`rulesets` in scan JSON, `scope.rulesets` in the passport), so a
reader can tell which policy was applied.
