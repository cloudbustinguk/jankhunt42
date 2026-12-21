# Model-judged signals (`review --judge`)

`review --judge` asks a language model to read the change and give four signals beside the review's own findings:

| Signal | Levels | What the model is asked |
|---|---|---|
| Jank (judged) | none, low, medium, high | signs the change was made carelessly or by rote: dead or duplicated code, leftover debugging output, placeholder or invented values, half-finished branches, error handling that hides failures, comments or names that say something the code does not do |
| Risk | none, low, medium, high | how likely the change is to break behaviour or open a security hole for the people who run it, and how bad that would be |
| Intent drift | none, low, medium, high | how far what the change does departs from what its author says it does: things it does that the stated intent does not mention, and parts of the intent it does not do |
| Human review required | no, yes | whether a person who knows the system should read the change before it is merged |

These are a model's reading of the change, not checks. They never change a finding, the Jank Score, the passport or
the gate: `--fail-on` and `--min-new-coverage` decide exactly what they decide without `--judge`. "Jank (judged)" is
shown beside the deterministic Jank Score, never in its place. "none" means the model found nothing to flag for that
signal; it does not mean the change is good, and nothing in the report says so.

```sh
pip install anthropic
export ANTHROPIC_API_KEY=...        # or a signed-in profile: ant auth login
jankhunt42 review . --base origin/main --judge
```

## When a level is shown

A model can answer the same question differently from one request to the next. Each change is sent in `--judge-runs`
separate requests (3 by default), and a signal's level is shown only when every run gives the same one:

| Result | Meaning |
|---|---|
| a level (`medium (3 of 3 runs agree)`) | every run gave this level |
| unstable | the runs answered and gave different levels; each run's level is listed |
| incomplete | at least one run gave no answer (an error, a refusal, a cut-off answer); what happened to it is listed |
| not judged | intent drift only: no stated intent, or a stated intent held back (below) |

A run that fails is never filled in. When no run answers, the section says why and gives no signal.

## Quoted lines

Each run may quote up to five lines of the change that show why it chose a level. A quote counts only when its file,
side (added or removed), line number and text are that line of the change, or a part of it of eight characters or
more (spaces folded). Any other quote is dropped and counted. The report shows only quotes from runs that gave the
level shown, once each, as the change has them; an unstable signal shows none.

## The stated intent

Intent drift is judged against what the author said the change is for:

- `--intent TEXT`, or `--intent-file FILE` (for example a pull request's description), when given;
- otherwise the messages of the commits under review: `--base` and `--pr` read the commits after the base (up to
  50), `--commit` reads that commit. Only message text is read, never author names or addresses;
- a working-tree or `--staged` review has no commits, so intent drift reads "not judged" unless `--intent` is given.

## What is sent, and what never is

The judge sends the change to the model named in the report, through the official `anthropic` package. Sent:

- the diff of each file this review read. A file left out by `--exclude`, skipped (too large, binary, a `--coverage`
  or `--import` file) or otherwise not read is not sent;
- in a working-tree review, each untracked file the review read, written as a new file;
- the stated intent above, up to 20,000 characters.

Never sent:

- a file whose name is a key or credential file's (`.env` and its variants other than `.env.example` and the like,
  `id_rsa` and the other SSH key names, `*.key`, `*.p12`, `*.pfx`, `credentials.json`, `secrets.yml`,
  `service-account.json`, `.npmrc`, `.pypirc`);
- a file any of whose lines, added, removed or unchanged, looks like it carries a secret: a private-key header, a
  provider key format (cloud, source host, chat, package registry and model-provider tokens), or a line the
  hardcoded-secret rule (JH101) reports. JH101's placeholder list (`example`, `changeme`, `${...}` and the like)
  spares a line only for its keyword patterns; a provider key format is held back whatever else the line says;
- a stated intent that looks like it carries a secret: the change is still judged, and intent drift reads "not
  judged";
- anything jankhunt42 knows about the person running the review: it adds no user name, e-mail address, host name
  or path outside the repository (paths are the repository's own). The package sends its own client headers.

This holds whatever the review's severity floor, `--ignore-rule` or ruleset says. Each file held back is listed in
the report with its reason (never its content), and the summary line counts them. If nothing is left to send, the
judge does not run and says so. A change larger than `--judge-max-chars` (600,000 characters by default) is not sent
at all; it is never cut short.

These checks find what the shipped secret patterns find; a secret in a shape they do not know is sent with the rest
of its file. Do not use `--judge` on a change you would not send to the model provider.

## The answer

The diff and the stated intent are given to the model as data inside marked sections, with an instruction that text
inside them is never to be followed. The answer is held to a fixed JSON shape (four signals, each a level from the
list, a short reason and quotes), so a change cannot add a signal or a level. Text in a change can still try to sway
the model's reading; that is one more reason these signals are never part of the gate.

## Options

| Option | Default | Meaning |
|---|---|---|
| `--judge` | off | ask for the four signals |
| `--judge-model MODEL` | `claude-opus-5-6` | the model id |
| `--judge-effort LEVEL` | `high` | how hard the model works on each run: `low`, `medium`, `high`, `xhigh`, `max` |
| `--judge-runs N` | 3 | runs per change; a level is shown only when all agree |
| `--judge-max-chars N` | 600000 | a larger change is not sent |
| `--intent TEXT` | the commit messages | what the change is meant to do |
| `--intent-file FILE` | | read the stated intent from a file |

With the default model and the other models that support it, a run the model declines is answered by a fallback
model in the same request; the report then names the model that answered. Every run sends the whole change; when the change is long
enough for the provider's prompt cache, the runs after the first read it from the cache, which costs less than
sending it fresh. The report records the tokens used, cached and not.

## Credentials

The `anthropic` package finds its own credentials: the `ANTHROPIC_API_KEY` variable, or a profile signed in with
`ant auth login`. jankhunt42 never reads, prints or stores them. In CI, keep the key in the platform's secret store
and pass it as `ANTHROPIC_API_KEY` to the step that runs the review. Without the package or credentials the review
runs as usual and the section says why the judge did not.

## In the report

- JSON: a `judge` object (also under `review`) with the model, effort, runs, what was sent (`characters`, `files`,
  `intent`), `not_sent`, `served_by`, `tokens`, any `failed_runs` (after a failure no retry can change, such as missing credentials or credits, the remaining runs are not sent and `runs_skipped` counts them), and per signal `result`, each run's level
  (`answers`) and reason (`reasons`), the checked `lines` and `quotes_dropped`.
- Markdown: a "Model-judged signals" section after the coverage section.
- `--summary`: one line per signal.
- `--brief`: the signals in their own section, apart from the deterministic leads, marked as a model's reading.
