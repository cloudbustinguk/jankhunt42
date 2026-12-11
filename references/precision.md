# Precision: how often a finding is worth a look

A scanner whose major findings are mostly noise teaches people to stop reading
majors. This page records how jankhunt42's precision is measured and what the
measurements say. It is not a guarantee about your repository. What a
scan misses is measured in [recall.md](recall.md).

**The core.** The fifteen core rules in the [README](../README.md#what-it-looks-for-first) are measured first. The
results below come from earlier versions and count findings by severity, not by rule; the next measurement gives
each core rule on its own.

## Method

Findings come from scans of public repositories, most of them written with AI
assistants or by people who are not professional developers. Repository names
are not published.

Each finding is labelled from the flagged line and the code around it:

| label | meaning |
|---|---|
| `TP` | a real lead worth a human look |
| `FP` | the rule's claim is false here |
| `NOISE` | the claim is true but not actionable here: test data, a deliberately vulnerable example, a protocol that requires it, best-effort cleanup |
| `UNSURE` | the context is not enough to decide |

- **Precision** is `TP / (TP + FP)`: of the findings judged true or false, the share that were true, with a 95%
  Wilson interval.
- **Actionable** is `TP / all`, NOISE included: the share of all sampled findings worth acting on. It is closer
  to what a reader experiences.
- NOISE is reported separately and never folded into the false-positive rate.
  A NOISE label that a later review overturns to FP counts as a leak.

**Who labels.** The labels come from a frontier AI model, not human judgement.
- A second AI model labelled sample A as a cross-check. It agreed on 57% of
  items (Cohen's kappa 0.31), and its labels were rejected: it scored 13 of 22
  on a gold set fixed before its labels were seen, and it called most NOISE a
  true lead.
- Disagreements were settled by the first model.

**Two samples, two purposes:**
- **A — stratified by rule (96 findings, 34 rules).** For finding rules that
  misfire, so rare rules count as much as common ones. It does not estimate
  what a user sees.
- **B — what a user sees (174 findings).** Every critical finding (54, a
  census), plus 120 majors drawn at random from 3,523. Within each part,
  every finding had the same chance of being picked.

## Results

Sample B, labelled on the 2.6.1 findings. The 2.6.2 rows count only the
findings 2.6.2 still reports at that severity. No finding labelled TP changed
between the two versions.

| version | severity | findings | precision | actionable |
|---|---|---|---|---|
| 2.6.1 | critical | 54 | 0.86 (0.69-0.95) | 0.46 |
| 2.6.2 | critical | 32 | 0.89 (0.73-0.96) | 0.78 |
| 2.6.1 | major | 120 | 0.37 (0.23-0.53) | 0.12 |
| 2.6.2 | major | 48 | 0.48 (0.31-0.66) | 0.29 |

What changed in 2.6.2:
- Most of the non-actionable criticals were provider-shaped keys inside other
  scanners' test suites.
- Most of the non-actionable majors were:
  - best-effort error handling (`JH201`);
  - wildcard CORS with bearer-token auth (`JH109`);
  - SQL already bound through tagged templates or placeholders (`JH104`);
  - constant HTML (`JH126`).

Sample A found the rules that misfired in 2.6.1: `JH102`, `JH103`, `JH108`,
`JH120`, `JH125`, `JH126` and `JH505`.

## C# empty catches (`JH201`), 11 December

The C# empty catches `JH201` reported on the release measurement's corpus of 2,475 public repositories were judged
against the code afresh: 100 at random (60 of them one per project), then 65 more after the changes below. A judged
sample counts what was wrong, not what was worth fixing first.

- **Before:** 7,773 findings in 294 projects, 1,697 of them major. 36 of the 100 judged were wrong.
- **A narrow catch is withdrawn in C#.** A catch that names one exception type other than `Exception`, or narrows
  itself with a `when` filter: 29 of 46 judged wrong (26 of 36 in the first sample; 3 of 10 more, mixed in blind
  after the change, so 7 of those it removed were right, most of them at minor). The code had named the one failure
  it expected (a cancellation on shutdown, a parse it falls back from, a test that expects the exception) and let
  every other error through. 1,694 findings in 172 projects go. A bare `catch` and `catch (Exception)` are read as
  before, and other languages keep their narrow catches.
- **File system failures go with them.** A catch of `IOException`, `UnauthorizedAccessException` or a missing file,
  folder or drive was judged on its own, 20 at random from 20 projects: 6 were wrong (an error handled in a `finally`
  block, a test that expects the exception, a delete of something that may not exist, a write retried on the next
  frame). Of the 14 right, 9 fit minor at most, most of them a temporary file or folder left behind. About 480 of the
  findings removed are of this kind, and some were real: a default file that silently fails to copy, a console left in
  the wrong encoding.
- **A file or folder delete no longer makes one major on its own.** 936 findings in 77 projects were major only
  because the `try` called `File.Delete` or `Directory.Delete`, mostly temporary files removed after a test. Of 27
  judged, 25 fit minor at least as well and 2 should have stayed major. Any other call whose failure decides an
  outcome, in the same `try`, still makes the finding major.
- **After:** 6,079 findings in 249 projects, 359 of them major. Of those still reported, 13 of 104 judged were wrong
  (10 of 64, then 3 of 40), from 13 projects.
- **What is still wrong:** an empty catch whose method then returns a failure value (`false`, `-1`, an "unknown"
  result) that its callers check, a parse that falls back to the raw text, a result checked on the next line.
  Nothing in the handler or the lines around it tells these apart from a dropped error, so they are still reported.

## Limits

- **Interval width.** 48 majors give a wide interval.
- **Clustering.** Findings cluster by repository: one repository can supply
  many findings, so the intervals understate the real uncertainty.
- **AI labels.** They are consistent, but they are one reviewer's
  judgement. Each label carries a one-line reason, so a human can audit it.
- **Population.** Public, mostly AI-assisted repositories are not your
  repository. Enterprise code with mature practices will see fewer findings
  and a different mix.
