# The jankhunt42 GitHub App

`jankhunt42 app` runs a GitHub App on your own machine. It reviews each open pull request with `jankhunt42 review`,
the same review and the same gate as the command line, and writes three things back to the pull request:

- a check run named `jankhunt42`, which a branch rule can require;
- annotations on the lines the pull request adds;
- one summary comment, edited in place on each new commit.

It is one App per organisation, registered and run by you. Nothing is hosted for you, and the App sends nothing
anywhere but the GitHub host it was registered on.

## What it needs

- Python 3.9 or later and `git`, as for the rest of jankhunt42.
- An RSA signer for the App's sign-in token: the Python `cryptography` package when it is installed, otherwise the
  `openssl` command. With neither, the App stops with a message and does not start.
- An account on the machine that keeps the App's private key. The key file must be readable by that account only
  (`chmod 600`); the App refuses a key others can read.

## Setting it up

### 1. Register the App

```sh
jankhunt42 app register --org your-org
```

This writes a page, `register.html`, into the App's folder (by default `~/.config/jankhunt42-app`; `--config-dir`
picks another). Open the page in a browser signed in as an owner of the organisation and press the button. GitHub
shows the App it is about to create, with the permissions listed below; create it. Leave out `--org` to register
the App on your own account instead.

GitHub then sends the browser to the page named by `--redirect-url` (by default `http://127.0.0.1/jankhunt42-app-registered`,
which shows an error page: that is expected). Copy the `code` value from the address bar and, within the hour:

```sh
jankhunt42 app register --code THE_CODE
```

This exchanges the code for the App's id, its private key and its webhook secret, and stores them in the App's
folder, each file readable by your account only. The client secret GitHub also returns is not kept: the App never
signs users in. The command prints the address where you install the App on the repositories it should review.

On GitHub Enterprise Server, add `--github-url https://github.example.com` to the first command.

### 2. Run it

Polling is the default and needs no inbound connection:

```sh
jankhunt42 app poll
```

Every two minutes (`--interval MINUTES` changes it) it lists the open pull requests of every repository the App is
installed on, asking GitHub with the previous answer's tag so an unchanged list costs little, and reviews each head
commit it has not reviewed yet. `--once` makes one pass and stops.

To review as soon as a pull request changes, register with a webhook address and serve it:

```sh
jankhunt42 app register --org your-org --webhook-url https://hooks.example.com/jankhunt42
jankhunt42 app serve
```

`serve` listens on `127.0.0.1:8742` at `/webhook` (`--host`, `--port`, `--path`). Put a reverse proxy that holds
the TLS certificate in front of it, and send it only the webhook path. Webhook deliveries can be lost; `poll` can
run beside `serve` on the same folder to pick up anything missed. Both keep one record of the heads reviewed, so a
head one of them has reviewed is skipped by the other.

### 3. Try one pull request

```sh
jankhunt42 app review-once --repo your-org/your-repo --pr 12 --dry-run
```

`--dry-run` prints the summary comment instead of posting anything. Without it, the check run and the comment are
posted, and the command exits 0 when the gate passed, 1 when it failed and 2 when the review could not run.

## Settings

Every action takes `--fail-on SEVERITY` (default `major`), `--include-withdrawn`, `--honour-ignore-comments`,
`--max-repo-mb MB`, `--max-changed-files N`, `--max-added-lines N`, `--logo-url URL` and `--no-images`. Lasting
settings go under `"review"` in `app.json` in the App's folder:

| Setting | Default | Meaning |
|:--|:--|:--|
| `fail_on` | `major` | the gate fails on a finding at or above this severity on an added line, as `review --fail-on` |
| `min_severity` | `minor` | findings below this are not reported, as `review --min-severity` |
| `include_unverified` | `false` | count unverified leads in the gate, as `review --include-unverified` |
| `include_explained` | `false` | count findings the author's comment explains, as `review --include-explained` |
| `include_withdrawn` | `false` | count withdrawn readings in the gate |
| `accept_from` | `"write"` | who other than the pull request's author may accept, in a review, a finding an ignore comment would hide: `"write"` (write, maintain or admin access), `"admin"`, or `"none"` (see [Accepting a finding in a review](#accepting-a-finding-in-a-review)) |
| `author_bypass` | `"admin"` | whether the pull request's author may accept such a finding as an admin of the repository, recorded as a bypass (`"admin"`), or never (`"none"`) |
| `honour_ignore_comments` | `false` | let `jankhunt42: ignore` comments keep findings on the lines a pull request adds out of the gate; without it, only an acceptance in a review does (see [Ignore comments](#ignore-comments)) |
| `ignore_rules` | `[]` | rule ids set aside, as `review --ignore-rule` |
| `rulesets` | `[]` | absolute paths of site rulesets on this machine, as `review --ruleset` |
| `exclude` | `[]` | path patterns left out, as `review --exclude` |
| `max_annotations` | `1000` | the most annotations one review sends |
| `max_repo_mb` | `2048` | refuse a repository larger than this, in MB as GitHub states it (see [Size limits](#size-limits)) |
| `max_changed_files` | `3000` | refuse a pull request that changes more files |
| `max_added_lines` | `200000` | refuse a pull request that adds more lines |
| `fetch_timeout`, `review_timeout` | `600`, `900` | seconds before a fetch or a review is stopped and reported as not run |
| `images` | `true` | show the logo in the comment and the check run |
| `logo_url` | the release's logo | an https address for the logo, for a host that cannot reach GitHub's raw files |

A setting of the wrong kind stops the App with a message naming it.

## Permissions it asks for

| Permission | Why |
|:--|:--|
| Checks: read and write | to create the `jankhunt42` check run and add its annotations |
| Pull requests: read and write | to list open pull requests and their reviews, and write the summary comment |
| Contents: read | to fetch the pull request's commits |
| Metadata: read | required by GitHub for every App; also how it reads a reviewer's access to the repository |

With a webhook address it subscribes to four events: `pull_request` (opened, synchronize, reopened,
ready_for_review), `pull_request_review` (submitted, edited, dismissed: a review may accept findings, see
[Accepting a finding in a review](#accepting-a-finding-in-a-review)), `check_run` and `check_suite` (both for the
re-run button). Without one it subscribes to none. An App registered before `pull_request_review` was added keeps its
old events until it is ticked in the App's settings; until then an acceptance is seen on the next push or re-run.
It asks for nothing else: it cannot push, merge, approve, change settings or read secrets.

## What it posts

### The check run

The check run starts as in progress when the review starts and ends with one of three conclusions:

| Conclusion | When |
|:--|:--|
| success | the gate passed: no finding at or above `fail_on` on the added lines, in the rules that ran, and every changed file that was checked was read in full |
| failure | the gate failed; the title names what failed it, such as `Gate failed: 2 critical, 1 major on changed lines`, or a file that could not be read in full |
| neutral | the review could not run (over a size limit, too little disk space, a fetch failed, a timeout, a broken report); the summary gives the reason, and the gate has no result |

Its summary follows the comment's layout. GitHub caps a summary at 65,535 characters; past that the findings table
is cut and its last row says how many were left out and where they are.

Each finding on an added line becomes an annotation: blocker and critical as failure, major as warning, minor and
info as notice. GitHub takes at most 50 annotations a request, so they go in batches of 50 and the last batch
completes the run. Up to `max_annotations` are sent, most severe first; when there are more, the summary says how
many were sent and that every one is in the review's report. If GitHub refuses a batch, the run is still completed
and the summary says which annotations were not sent.

### The summary comment

One comment per pull request, found again by a hidden marker on its first line and by its author being the App
itself, so a comment someone else writes with the same marker is never edited. From top to bottom:

1. A header: the logo, "jankhunt42 review", and the verdict: ✅ gate passed, ❌ gate failed or ⚠️ review could
   not run.
2. A banner with the gate's result and what failed it, or the reason the review could not run.
3. Key figures, one row each: findings on changed lines by severity (🔴 critical, 🟠 major, 🟡 minor, 🔵 info);
   🙈 findings an ignore comment would hide; 📈 coverage of added lines and 🧩 imported findings when the review
   has them; 🗂️ what was set aside.
4. Folded sections: the findings on changed lines (each linked to its line at the head commit), 🙈 Hidden by an
   ignore comment (each with the comment's line linked), what was set aside and why, and what this review was
   (version, settings, size limits, base and head commits).
5. A footer with the version, the head commit and a link to the check run.

All text taken from the pull request (its title, branch names, file names) and from findings is escaped before it
is posted, so it shows as written and cannot add links, images, mentions or markup.

The logo is `assets/jankhunt42.png` from this release's tag, shown at 40 pixels. `--logo-url` points it elsewhere;
`--no-images` leaves it out of both the comment and the check run. No other image is used.

## Which pull requests it reviews

- Open pull requests, each head commit once. A new push is a new head and is reviewed again.
- Drafts are skipped until they are marked ready.
- Pull requests from forks are reviewed like any other: the head commit is fetched from the base repository, where
  GitHub keeps it, with the App's own token.
- The re-run button on the check run reviews that head again.
- A review that could not run is tried again on the next two passes, then left until the next push or a re-run.
  A pull request over a size limit is not tried again for that head.

The review compares the head with its merge base with the target branch, so the findings are those on the lines the
pull request adds.

## Ignore comments

A `jankhunt42: ignore` comment in the code hides a finding from `scan` and `review` by default. In a pull request
that is a problem: the pull request writes the comment and the gate obeys it, so a change could silence its own
review. The App therefore runs `review --no-inline-ignore` (on every release whose review has the switch). Each
finding a comment would hide is listed and marked with the line of that comment (`extra.ignore_comment.line` in the
JSON report), with whether the pull request adds that line (`added`), and with whether the code the pull request
starts from already had the same finding hidden by the same comment (`same_on_base`).

The review does not gate the lines a pull request leaves alone, so comments over those lines go on hiding findings
as before. On a line the pull request adds, a comment silences nothing by itself:

- **A comment the pull request adds or rewrites** could silence its own review. The finding counts.
- **An old comment over new or changed code** (the line above a line the pull request writes or rewrites, or an
  `ignore-file` comment above code it adds) was written for the code that was there before. The finding counts.
- **An old comment whose line was only moved or re-indented**: the base branch had the same finding (the same rule at
  the same level, on the same code, under a comment with the same text, in the same file or the file it was renamed
  from, spacing aside; occurrences counted one by one, so a copy is not the same). The line itself is unchanged, but
  the code around it may not be: a query that read a fixed value can be moved to where it reads a request. The
  finding counts, and is labelled as moved so a reviewer can tell it apart at a glance.
- A comment the review cannot place (no line, or a release whose review does not say) counts the same way, and is
  listed as not placed by the review.

Each of these can be accepted in a review of the pull request by someone other than its author (below), or kept
out of the gate by the operator's `--honour-ignore-comments`.

The comment and the check run list every kind under "🙈 Hidden by an ignore comment", each with a link to the
comment's line and where it comes from, and give each kind its own row in the key figures. Their annotations say
which it is.

### Accepting a finding in a review

A finding an ignore comment would hide on a line the pull request adds (a new comment, an old one over new code, or
an old one over a moved line) needs a decision by someone other than the person who wrote the change. That person
accepts it in a review of the pull request: a comment or an approval whose text holds a line of its own like this
one, with the finding's name from the hidden-findings table (the summary offers the line, ready to copy):

```
jankhunt42 accept 3f9a0c21d4b7e865
```

- **Who.** Someone with write access to the repository (maintain and admin included; GitHub reports maintain as
  write), who is not the pull request's author and is not a bot account. `accept_from` (or `--accept-from`) sets it to
  `admin` only, or to `none`. The App asks GitHub for the person's access at every review, so someone who has lost
  it accepts nothing.
- **The author, as an admin: a bypass.** On a repository someone looks after alone there is nobody else to ask, so
  the author may accept a finding on their own pull request if GitHub reports them as an admin of the repository
  (write access is not enough). GitHub lets an author leave a comment review on their own pull request, and an
  approval where a ruleset lets them approve it; the line goes in either. This gives an admin nothing they lack
  already, since an admin can merge past a failing required check, but it leaves a record for each finding: it is
  labelled "accepted by its author, an admin, as a bypass" in the tables and the annotation, has its own row in the
  key figures and its own line under set aside, and never reads as a second person's decision. Another person's
  acceptance of the same finding comes first. `author_bypass` (or `--author-bypass`) set to `none` turns it off,
  for teams where every finding needs a second person; with both settings at `none` the reviews are left unread.
- **What.** Only a finding an ignore comment would hide, on a line the pull request adds, with the comment's line
  known; never a finding without a comment, so the decision stays written in the code. The comment is the record
  once the pull request is merged: later pull requests that leave the line alone are not gated on it, and one that
  moves or changes it asks for a review again.
- **How long.** A name stands for the finding's file, rule and level, its code and its comment, spacing aside, and
  which occurrence of that it is in the file. It does not change with an unrelated push, and it does not reach a
  finding whose code or comment changes later, or a copy added beyond the occurrences there were: those need their
  own acceptance. A dismissed review, or a review whose line is edited away, accepts nothing.
- **When.** In poll mode the App lists the reviews of each pull request that has a finding a review could accept, on
  every poll, and reviews it again when they change. With a webhook, a `pull_request_review` event does the same.

What was accepted is listed under "🙈 Hidden by an ignore comment" with who accepted it (and, for a bypass, that it
was the author), has its own row in the key figures, counts under set aside, and is annotated as a notice.

`--honour-ignore-comments` (or `"honour_ignore_comments": true`) obeys the other comments as well: their findings no
longer count toward the gate either. They are still listed under the same heading, and the summary says that they
did not count. Use it only where the people who write pull requests are the people who decide what the gate
enforces.

On a release whose review cannot list them, the App obeys the comments, says so in the key figures and in "About
this review", and counts the hidden findings under "set aside" only.

## Size limits

Before anything is fetched, the App reads the repository's size and the pull request's numbers of changed files and
added lines from GitHub, and refuses a review over any of these limits:

| Limit | Default | Setting |
|:--|:--|:--|
| repository size, as GitHub states it | 2,048 MB | `--max-repo-mb`, `max_repo_mb` |
| files the pull request changes | 3,000 | `--max-changed-files`, `max_changed_files` |
| lines the pull request adds | 200,000 | `--max-added-lines`, `max_added_lines` |

A refused review ends the check run as neutral, titled with the limit it hit, and its summary gives both numbers,
for example "the pull request adds 250,000 lines, over the limit of 200,000 (--max-added-lines); nothing was
fetched". It is not tried again for that head. When GitHub does not state one of the numbers, nothing is fetched
either, and the review is tried again later.

The App then checks the free space in its work folder: it needs at least twice the repository's size. With less, the
review is not run and is tried again later.

## Security notes

The code in a pull request is treated as data from someone who may wish you harm.

- **Nothing from the pull request runs.** No checkout is made. The two commits are fetched by their ids into a new
  empty git folder, with hooks, filters, submodules, other protocols and your own git configuration turned off; the
  review reads files from git's objects. The folder is deleted afterwards.
- **Tokens stay in memory and out of command lines.** Installation tokens are asked for when needed and never
  written to disk. git receives the token in its environment, scoped to the one repository address; it never
  appears in a command line a process listing can show. Known tokens are removed from every log line. Redirects
  are refused, so a token is never sent to another address.
- **The private key** is refused unless only its owner can read it. The App's sign-in token lasts nine minutes.
- **Webhooks** are refused unless their signature matches the webhook secret, checked in constant time before the
  body is read as JSON. Bodies over 2 MiB are refused unread. Each delivery id is remembered (the last 5,000, kept
  across restarts), and a repeated one is dropped. Events the App does not use are logged and ignored.
- **Text from the pull request** is escaped wherever it is posted, and file names are checked before they become
  links.
- **Rate limits** are honoured: the App waits as long as GitHub asks, up to an hour, and gives up on a request after
  four attempts rather than retrying without end.

- **Ignore comments** silence nothing by themselves on a line a pull request adds: not one it adds, not an old one
  over new code, and not an old one over a line it moved. Such a finding stays out of the gate only when someone with
  write access other than the author accepts it in a review (the operator can narrow that to admins or turn it off),
  when the author does as an admin of the repository, recorded as a bypass (the operator can turn that off), or
  when the operator chooses `--honour-ignore-comments`.
- **Size** is checked against the operator's limits and the free disk space before anything is fetched.

What it does not protect against:

- The size limits rest on the numbers GitHub states. The repository's size is GitHub's estimate and can lag
  behind a push, and a pull request's own commits may add more. The fetch is stopped after `fetch_timeout`, but
  nothing caps the bytes downloaded before then.
- The review reads only what it has rules for, and runs nothing, so it cannot show that a change works or holds no
  fault. A passed gate means only that no finding at or above `fail_on` was reported on the added lines, and that no
  check stopped on a changed file.
- Anyone who can read the App's folder can act as the App. Keep it on a machine and an account you control.
