# jankhunt42

<p align="center">
  <img src="assets/jankhunt42.png" alt="jankhunt42 logo: a citizen developer, grinning wildly through a beard and glasses, hammers a keyboard so hard the keycaps fly off, while screens full of AI agent faces glow behind; the jankhunt42 wordmark beneath" width="320">
</p>

**People who are not software engineers now ship software with AI coding agents. jankhunt42 finds the jank before it finds production, works out what it can hurt, and helps decide whether it can ship.**

AI app builders and coding agents let anyone turn an idea into running software in an afternoon. That software inherits its builder's credentials, the tools their agent is wired to, and their access to production data, often without an engineer ever looking at it. jankhunt42 is the review that is missing. It reads a repository the way a security engineer would and explains what it finds in plain terms, both to the citizen developer who built it and to the team asked to approve it.

**Two ways to use it.** Both run the same checks on your own machine:

- **Ask your AI coding agent.** Install jankhunt42 as an [Agent Skill](https://skills-hub.ai/skill-md) in Claude Code, Cursor, Codex CLI or OpenCode, then ask in plain words, such as "can this ship?". The agent runs the checks and explains what they found in the conversation.
- **Run it yourself.** Use the command-line tool directly (`jankhunt42 scan .`) in a terminal or a CI job. It needs nothing but Python 3.9+.

Either way there are no packages, no service, no telemetry, and no network access unless you ask for it (`sandbox --fetch`, `app`, `review --judge`).

**Version:** 4.24.1 · **License:** MIT · **Runtime:** Python 3.9+ · stdlib only (`review --judge` needs the `anthropic` package)

## What it looks for first

Every rule runs on every scan. These fifteen are the core: ways an app or an agent built by a citizen developer can
leak data or run someone else's code, and the empty error handler that hides the failure which would have shown it.
They are the first to be measured for what a scan misses and for how often a finding is wrong, and the first to be
fixed. A scan can still miss them: [recall.md](references/recall.md) says how often, rule by rule.

| | rule | what it reports |
|---|---|---|
| **Secrets and data** | `JH101` | a secret written into the code |
| | `JH132` | a secret shipped to the browser |
| | `JH134` | a data store open to the public |
| **Someone else's input run** | `JH104`, `JH139` | SQL built from values |
| | `JH103` | a shell command built from values |
| | `JH102` | data run as code (`eval` and its kin) |
| | `JH106`, `JH140` | untrusted data turned back into objects (deserialization) |
| **Checks turned off** | `JH105` | TLS certificate or host name checking turned off |
| | `JH115` | a JWT accepted without checking its signature |
| | `JH109` | any website allowed to call the app (CORS) |
| | `JH111` | a script from the internet piped straight into a shell |
| **AI agents** | `JH703` | an agent's approval prompts turned off in its workspace settings |
| | `JH704` | workspace settings that run commands or reroute the agent |
| | `JH712` | an agent skill that pre-approves any shell command |
| **Hidden failures** | `JH201` | an empty error handler |

## Three questions

| Question | Commands | What you get |
|---|---|---|
| **What's broken?** | `scan`, `review` | Evidence-backed leads across code, low-code exports, CI, containers, secrets, and AI-agent workspaces; Jank Score 3.0; diff review with receipts |
| **What can it hurt?** | `map`, `map --base REF` | A typed connectivity graph with a receipt per edge, covering apps, CI, Kubernetes, Terraform, n8n workflows, cloud data platforms (Azure, AWS, Google Cloud, Databricks, Snowflake) and cloud identities; confidentiality/integrity/availability blast radius; a credential blast radius per identity; trust-boundary crossings, explicit unknowns, and a graph diff |
| **Can we responsibly ship it?** | `passport`, `sandbox` | Ownership, provenance and SBOM quality, data sources, AI use, operations evidence, change control on the default branch, package sources, the Jank Score and the exposure class, joined in an explainable `pass` / `review` / `insufficient-evidence` / `block` decision; a pull-request gate recipe for citizen developers |

Each answer keeps its own evidence model:

- A Jank Score is not an exposure class, and neither is a release decision.
- A scanner lead is not a confirmed defect.
- A graph path is not proven access.
- A passport is not an approval.

## Quick start

```sh
git clone https://github.com/cloudbustinguk/jankhunt42.git ~/jankhunt42 && git -C ~/jankhunt42 checkout -q v4.24.1
alias jankhunt42="python3 ~/jankhunt42/scripts/jankhunt42"

cd your-repo
jankhunt42 scan .                  # what's broken?
jankhunt42 map .                   # what can it hurt?
jankhunt42 passport .              # can we responsibly ship it?
jankhunt42 map . --html > map.html # the blast radius explorer, offline
```

Any folder works. Add the alias to your shell profile to keep it.

The `checkout` puts your copy on the latest release, 4.24.1. To move to a later one, run
`git -C ~/jankhunt42 fetch --tags` and then `git -C ~/jankhunt42 checkout -q v<version>`. Leave the `checkout` out
and you get `main`, which also holds changes not yet released.

Was a finding wrong, or did it miss a problem? [Tell us](https://github.com/cloudbustinguk/jankhunt42/issues/new?template=finding.yml): a few made-up lines with the same shape as your code are enough, so nothing private needs to leave your machine.

Output adapts to where it goes:

- **Interactive terminals** get the rich views, in the same colours as the HTML views. Colour is exact with `COLORTERM=truecolor`, and a light palette is used when `COLORFGBG` reports a light background.
- **Pipes** get clean Markdown. `NO_COLOR` or `TERM=dumb` turns colour off.
- **`--json`** gives versioned machine output.
- **`--html`** gives one self-contained, offline file.

### Install as a skill for your agent

To let your coding agent use jankhunt42 too, clone it into the folder the agent loads skills from instead of `~/jankhunt42`:

<details>
<summary>Claude Code</summary>

```sh
# For you, in every project:
git clone https://github.com/cloudbustinguk/jankhunt42.git ~/.claude/skills/jankhunt42 && git -C ~/.claude/skills/jankhunt42 checkout -q v4.24.1
# Or for one repository only, from its root:
git clone https://github.com/cloudbustinguk/jankhunt42.git .claude/skills/jankhunt42 && git -C .claude/skills/jankhunt42 checkout -q v4.24.1
```

</details>

<details>
<summary>Codex CLI</summary>

```sh
# For you, in every project:
git clone https://github.com/cloudbustinguk/jankhunt42.git ~/.agents/skills/jankhunt42 && git -C ~/.agents/skills/jankhunt42 checkout -q v4.24.1
# Or for one repository only, from its root:
git clone https://github.com/cloudbustinguk/jankhunt42.git .agents/skills/jankhunt42 && git -C .agents/skills/jankhunt42 checkout -q v4.24.1
```

</details>

<details>
<summary>Cursor</summary>

```sh
# For you, in every project:
git clone https://github.com/cloudbustinguk/jankhunt42.git ~/.cursor/skills/jankhunt42 && git -C ~/.cursor/skills/jankhunt42 checkout -q v4.24.1
# Or for one repository only, from its root:
git clone https://github.com/cloudbustinguk/jankhunt42.git .cursor/skills/jankhunt42 && git -C .cursor/skills/jankhunt42 checkout -q v4.24.1
```

</details>

<details>
<summary>OpenCode</summary>

```sh
# For you, in every project:
git clone https://github.com/cloudbustinguk/jankhunt42.git ~/.config/opencode/skills/jankhunt42 && git -C ~/.config/opencode/skills/jankhunt42 checkout -q v4.24.1
# Or for one repository only, from its root:
git clone https://github.com/cloudbustinguk/jankhunt42.git .opencode/skills/jankhunt42 && git -C .opencode/skills/jankhunt42 checkout -q v4.24.1
```

</details>

<details>
<summary>Another agent</summary>

Codex CLI, Cursor and OpenCode all read `.agents/skills/`, and other agents that support Agent Skills may too. Check your agent's documentation.

```sh
# For you, in every project:
git clone https://github.com/cloudbustinguk/jankhunt42.git ~/.agents/skills/jankhunt42 && git -C ~/.agents/skills/jankhunt42 checkout -q v4.24.1
# Or for one repository only, from its root:
git clone https://github.com/cloudbustinguk/jankhunt42.git .agents/skills/jankhunt42 && git -C .agents/skills/jankhunt42 checkout -q v4.24.1
```

</details>

Point the alias at the same folder, for example `alias jankhunt42="python3 ~/.agents/skills/jankhunt42/scripts/jankhunt42"`, then ask your agent in your own words: "is my app safe to share?" Every folder each agent reads is listed under [Install as an agent skill](#install-as-an-agent-skill).

## Citizen developers and AI agents

People who are not software engineers now build and ship software with AI coding agents. That software inherits their credentials, the tools their agent is wired to, and their access to production data. jankhunt42 governs it offline:

```sh
jankhunt42 scan . --category agent          # what an agent would do when it opens or works in this repository
jankhunt42 map .                            # what the software and its agent's MCP servers can reach
jankhunt42 passport . --profile citizen     # a strict release decision, explained in plain terms
jankhunt42 passport . --emit-sandbox-policy claude-code   # a least-privilege network fence for the agent (also codex, openshell, substrate)
jankhunt42 passport . --emit-sandbox-policy claude-code --sandbox-network-ceiling /etc/it/approved.json   # capped by IT's approved list
jankhunt42 sandbox .                    # opt-in: run the install hooks, the dependencies as they load, and what runs on open in a sandbox
jankhunt42 passport . --base <ref> --md   # what new access, and which agent definitions, this change asks for (for IT to approve)
jankhunt42 passport . --base <ref> --policy /etc/it/policy.json --emit-capability-approval   # an approval record for IT to fill in
jankhunt42 hook install --agent claude-code --write   # agent hooks: an end-of-turn check, a check after each change, a session-start briefing
```

- **Agent hooks**: at the end of each turn, `hook stop` reviews what the agent changed and keeps it
  working while it has left a problem at or above `--fail-on` (default major). Each problem is raised once per
  session: an agent that answers with its reasons instead of a fix may stop at once, one whose fixes keep failing
  after three rounds; either way you see a warning with what is still open, and it is not raised again that session.
  A clean change prints nothing to the agent. It reviews everything since the
  session began, committed or not, checks each commit for secrets (one removed later stays in the history), and
  treats ignore comments or jankhunt42 config changes the agent added as problems, not fixes. It covers the repository
  the session began in and the one the agent is in when it stops. What it could not review (a submodule, a file in Git
  LFS, an archive, a review that did not run) it tells you; commits on a branch the agent has left, and files git
  ignores, it does not see. After each tool call, `hook edit` reviews only the files that changed since its last check (20 at a time) and tells the agent at once
  about a problem it has not been told of yet, as context after the tool's result; a call that changed nothing costs
  two git calls. At session start, `hook start` briefs
  it on what the repository reaches (credential names, data stores, outside hosts, AI services), what not to widen,
  and the most frequent problems from the last saved scan, in under 2,500 characters; names from the repository are filtered and marked as
  data. `hook install` prints the entries for Claude Code, Codex or OpenCode; `--write` adds them to
  `.claude/settings.local.json` (or your user settings), never to the committed project settings.

- **Agent workspace checks** (`JH701`-`JH715`, `JH432`):
  - an agent that holds untrusted input, private data and a way to act with nothing approving the step that acts (the Agents Rule of Two, `JH714`: MCP configurations with their Claude Code or VS Code settings, and n8n AI Agent nodes);
  - approval bypasses committed in VS Code, Claude Code, Codex, Zed, or Cursor CLI settings, including a pre-approved runner such as `Bash(python:*)`, `Bash(awk:*)` or `Bash(make:*)`, which runs any command;
  - sandboxes that let agent commands reach any host, the Docker socket, or credential paths, or that hand their network decisions to another program (Codex, Claude Code, OpenShell, Agent Substrate), and dev containers that weaken isolation;
  - Claude Code managed settings that switch a protection off, and plugin marketplaces a project turns on for everyone;
  - Agent Substrate actor templates that put an API key inside the sandbox, and egress rules that pass a keyed API through where the gateway cannot inject the key;
  - CI that runs any pushed branch, an agent's included, with secrets or a write token;
  - commands that run on folder open, in dev containers, or in hooks;
  - agent CLIs started with bypass flags;
  - unpinned or credential-holding MCP servers, and servers on the deprecated SSE transport;
  - hidden instructions in agent files;
  - agent skills and commands whose `allowed-tools` pre-approves any shell command, or a runner that runs any command;
  - untrusted issue and PR text fed to AI steps in CI.
- **Mistakes AI-built apps make** (`JH131`-`JH134`, `JH154`, `JH155`, `JH160`-`JH163`):
  - secrets behind `NEXT_PUBLIC_`/`VITE_`-style prefixes;
  - `dangerouslyAllowBrowser` LLM clients;
  - open Firebase rules (Realtime Database test mode included), disabled row-level security, and public buckets;
  - safety defaults switched off in AI code: `torch.load` with `weights_only=False` (`JH106`) and LangChain's `allow_dangerous_*` options;
  - Google Apps Script web apps anyone can call without signing in, and scripts that ask for every file in Google Drive;
  - a LiteLLM proxy left on its default master key, and a GPUStack server before its 2.2.0 authentication fix (`JH434`);
  - Supabase migrations read together as one database: tables served to the API without row-level security, policies that trust `user_metadata`, and views that bypass row-level security or show `auth.users`;
  - invisible Unicode.
- **ASP.NET Core checks** (`JH135`-`JH143`): data endpoints without visible authorization, credentialed open CORS, developer errors, public HTTP listeners, interpolated SQL, unsafe type deserialization, personal fields sent to AI clients, floating NuGet versions and build downloads. See [the .NET guide](references/dotnet.md). The sandbox restores and builds hash-pinned NuGet packages offline in a separate SDK image.
- **Power Platform checks** (`JH144`-`JH153`): solution exports and flow packages, zipped or unpacked, canvas apps (`.msapp`), and Copilot Studio agents cloned with the VS Code extension (`*.mcs.yml`). Flows: HTTP triggers open to anyone, secrets shown in run history, consumer-account connectors, and personal data sent to AI services. Copilot Studio agents: no sign-in, tools that run with the maker's credentials, HTTP requests over plain HTTP or around a connector, generative orchestration with no instructions, and email sent wherever the AI chooses. Environment variables that keep a secret as plain text. Secrets in a zipped flow, a canvas app's formulas or an agent's topics are found too. See [the Power Platform guide](references/powerplatform.md).
- **n8n checks** (`JH156`-`JH159`): exported workflows, older exports included. Triggers anyone with the URL can use (Webhook, public Chat Trigger, Form Trigger); shell commands and SQL built from workflow data or written by an AI agent, critical when an open trigger feeds them; and personal fields sent to an AI model. See [the n8n guide](references/n8n.md).
- **The citizen profile** will not pass a release without:
  - an owner, and an engineering custodian named by the operator;
  - observed tests and CI;
  - declared data classification.

  It blocks on public exposure, agent-guardrail leads, sensitive data reachable alongside an AI service, exposure above Moderate, unverified authority over production data, and a development configuration that points at production (or the reverse). The repository can opt in to the profile but never out.
- **AI governance**:
  - The passport inventories the AI model services and agent tooling a repository uses.
  - Every rule maps to the NIST AI RMF and AIGP outcomes it informs. This is orientation, not certification.
  - Every scanner rule names the OWASP Citizen Development (`CD-SEC`) and Agentic Applications (`ASI`) risks its findings are an instance of: in the catalog, in each report format (SARIF tags included), and counted in the passport. Also orientation.
- **Fix prompts**: every finding carries a short instruction for the citizen's coding agent (Claude Code, Cursor, Copilot): the file, the change and the check to rerun, never a secret's value. `jankhunt42 scan . --prompt` prints one prompt for all of them, most serious first.

Details and limits: [`references/citizen.md`](references/citizen.md) and [`references/ai-governance.md`](references/ai-governance.md).

## Gallery

Real output from the synthetic fixture `tests/fixtures/demo-app`, a fictional payments service. The citizen example is a small synthetic app built the way AI app builders do. Its agent settings are deliberately unsafe, so it is not checked in.

<table>
  <tr>
    <th width="50%">In the terminal</th>
    <th width="50%">As one offline HTML file (<code>--html</code>)</th>
  </tr>
  <tr>
    <td colspan="2"><b>What's broken?</b> <code>jankhunt42 scan .</code>: the Jank Score, its dimensions, hot spots, and every finding with its evidence.</td>
  </tr>
  <tr>
    <td><img src="assets/readme/terminal-scan.png" alt="Terminal scan view: the code autopsy banner, a Jank gauge at 69 out of 100 graded E with the label biohazard and policy fail, the three dimension bars, top offenders and rules, and the first finding with evidence, why and fix"></td>
    <td><img src="assets/readme/scan-report.png" alt="HTML scan report: a score ring at 69 out of 100 graded E labelled biohazard, severity counts, and a scorecard for security, reliability and test confidence"></td>
  </tr>
  <tr>
    <td colspan="2"><b>What can it hurt?</b> <code>jankhunt42 map .</code>: the exposure class, evidence coverage, trust-boundary crossings, and the highest-impact paths. The explorer is shown with the application's integrity blast radius highlighted.</td>
  </tr>
  <tr>
    <td><img src="assets/readme/terminal-map.png" alt="Terminal map view: the blast radius explorer banner, exposure High, evidence coverage and edge evidence counts, connected systems by kind, an internal-to-external trust-boundary crossing, and High integrity and confidentiality paths to the production ledger database"></td>
    <td><img src="assets/readme/blast-radius-explorer.png" alt="HTML blast radius explorer: summary cards, the connectivity graph with the application's integrity reach highlighted in magenta towards the ledger database, an S3 bucket, a Redis cache and external endpoints, and an inspector panel for the restricted production ledger database"></td>
  </tr>
  <tr>
    <td colspan="2"><b>Can we responsibly ship it?</b> <code>jankhunt42 passport .</code>: the decision, the rules that produced it (including sensitive data reachable alongside an AI service), the evidence areas, and the AI services in use.</td>
  </tr>
  <tr>
    <td><img src="assets/readme/terminal-passport.png" alt="Terminal passport: release assessment REVIEW, Jank Score 69 out of 100, exposure High, evidence coverage 4 of 10, three review reasons P-DAT-002, P-AI-001 and P-JNK-001, the evidence areas, change control and package sources"></td>
    <td><img src="assets/readme/software-passport.png" alt="HTML passport: summary cards for review, 69 out of 100, High, 4 of 10 and assessed, the three review reasons, and the table of every rule with its outcome"></td>
  </tr>
  <tr>
    <td colspan="2"><b>Software built by citizen developers.</b> <code>jankhunt42 passport . --profile citizen</code> leads with a plain-language brief: why it blocks (here, among other things, development settings that point at the production database), what the software and its AI agent's tool servers can reach, and who must sign off.</td>
  </tr>
  <tr>
    <td><img src="assets/readme/terminal-citizen.png" alt="Terminal citizen passport: release assessment BLOCK, Jank Score 69 out of 100, exposure High, and an in-plain-terms box listing nine blocking reasons, among them development settings that point at a live production system, then the most serious problem found and what the software can reach"></td>
    <td><img src="assets/readme/citizen-passport.png" alt="HTML citizen passport: release assessment block under the citizen profile with no custodian named, exposure High, and the plain-language brief with nine blocking reasons, the most serious problem found, what the software can reach and the AI service it uses"></td>
  </tr>
  <tr>
    <td colspan="2"><b>Run it in a sandbox (opt-in).</b> <code>jankhunt42 sandbox .</code> runs the install hooks and what runs when the folder is opened, in a disposable container with the network off and canary credentials, and reads like a firewall log. <code>passport --sandbox-run</code> sets what it tried against what the code declares, and <code>passport --sandbox-log</code> does the same for an AI agent's own sandbox (OpenShell or Agent Substrate).</td>
  </tr>
  <tr>
    <td><img src="assets/readme/terminal-sandbox.png" alt="Terminal sandbox run: 3 ALERT and 3 DENY with complete coverage of the install, import and open surfaces; an npm postinstall and a VS Code folder-open task ran; the audit log shows canary reads of ~/.aws/credentials and ~/.npmrc, a persistence attempt on ~/.bashrc, two DNS lookups and a blocked connection to 203.0.113.9:443."></td>
    <td><img src="assets/readme/sandbox-passport.png" alt="HTML passport with the sandbox run and an agent's sandbox log: review on P-RUN-001 for 3 ALERTs, P-RUN-002 for 2 undeclared destinations and P-RUN-003 for 3 destinations in the agent's OpenShell log that the repository does not declare; the run table marks api.invoices.example.com declared, and the log table shows paste.example.net reached and undeclared, two blocked attempts, and the npm registry declared."></td>
  </tr>
</table>

Text output for the same fixture, regenerated by the test suite on every run, is in [`references/examples.md`](references/examples.md), with notes on how to read it.

## Commands

```sh
# What's broken?
jankhunt42 scan .                        # TTY "code autopsy"; Markdown when piped
jankhunt42 scan . --json                 # full machine report
jankhunt42 scan . --sarif > jank.sarif   # SARIF 2.1.0 for code scanning
jankhunt42 scan . --html > jankhunt42.html
jankhunt42 scan . --prompt               # one prompt to paste into your coding agent to fix the findings
jankhunt42 scan . --fail-on critical     # explicit CI gate
jankhunt42 scan . --score --json         # Jank Score 3.0 breakdown
jankhunt42 rules --category security     # the rule catalog
jankhunt42 review . --base HEAD~1 --json # committed changes, with receipts
jankhunt42 review . --staged --md
jankhunt42 review . --commit HEAD --brief            # handoff for a semantic reviewer
jankhunt42 review . --base HEAD~1 --save-baseline baseline.json --json
jankhunt42 review . --base HEAD~1 --baseline baseline.json --fail-on major

# What can it hurt?
jankhunt42 map . --json                        # jankhunt.map.v1 (templates/map.schema.json)
jankhunt42 map . --base HEAD~1 --json          # graph delta from committed git objects only
jankhunt42 map . --redact --json               # shareable: pseudonymous IDs, no hosts or snippets
jankhunt42 map . --inventory ../inventory.json # operator inventory: classifications and verified grants

# Can we responsibly ship it?
jankhunt42 passport . --json                   # jankhunt.passport.v1 (templates/passport.schema.json)
jankhunt42 passport . --html > passport.html   # printable, offline
jankhunt42 passport . --policy ../policy.json  # operator policy (outside the repo)
jankhunt42 passport . --fail-on block          # opt-in enforcement: exit 1 at or above block
jankhunt42 passport . --compare ../old-passport.json      # regressions since a stored passport
jankhunt42 passport . --acceptance ../acceptance.json     # operator acceptance, bound to revision and policy
jankhunt42 sandbox . --json                   # opt-in sandbox run of the install hooks and what runs on open
jankhunt42 sandbox . --fetch https://registry.npmjs.org/ --json   # dependencies' hooks too: fetches the pinned npm packages, verified
jankhunt42 passport . --sandbox-run /path/outside/run.json   # carry a saved run into the passport (P-RUN-001, P-RUN-002)
jankhunt42 passport . --sandbox-log /path/outside/ocsf.jsonl   # what an agent's own sandbox (OpenShell, Agent Substrate) let through or blocked (P-RUN-003)
jankhunt42 passport . --branch-rules ../rules/app.json    # rulesets exported by an operator: is review enforced?
jankhunt42 selftest --full                                # self-assurance, with a pass/fail gate
```

### Other tools' findings

`scan` and `review` also read findings that other tools wrote as SARIF 2.1.0 (Ruff, ESLint, the .NET analysers,
Clippy, Semgrep, Gitleaks, OSV-Scanner and others), so one report, one baseline and one gate cover them with
jankhunt42's own:

```sh
jankhunt42 scan . --import ../ruff.sarif --import ../eslint.sarif --fail-on major
```

Each result becomes a finding named `tool/ruleId`, rated from its `security-severity` or `level`, at its path in the
folder. Its evidence is read from the scanned file and masked; nothing is copied from the SARIF file's snippets.
Every report counts, per file, what was read, imported and not imported, and why. Imported findings do not enter the
Jank Score or the passport. [How results are read](references/import.md) ·
[One gate on a pull request, per language](references/gate.md)

### Coverage of added lines

`review` also reads the coverage report a project's tests wrote (Cobertura XML or LCOV, from coverage.py, Coverlet,
c8, nyc or cargo-llvm-cov) and counts, of the lines the change adds, how many the report lists as executable and how
many of those ran:

```sh
jankhunt42 review . --base origin/main --coverage ../coverage.xml --min-new-coverage 80
```

What cannot be measured is listed, never counted: a changed file no report names is "no coverage data", an added
line the report does not list counts neither way, and a change with no executable added line says "nothing to
measure". `--min-new-coverage` fails the review below the given share and names the files that pull it down, with
their lines that did not run. jankhunt42 runs no tests; coverage never changes a finding, the Jank Score or the
passport. [How reports are read](references/coverage.md) ·
[One gate on a pull request, per language](references/gate.md)

### Model-judged signals (opt-in)

`review --judge` asks a language model for four signals about the change: jank (judged), risk, intent drift (against
the commit messages or `--intent`) and human review required. Each change is sent in three separate requests and a
level is shown only when all three agree; every line a model quotes is checked against the change. Only the files
the review read are sent, and a file that looks like it carries a secret is held back and listed. These signals sit
beside the findings and the Jank Score and are never part of the gate. They need the `anthropic` package and its
credentials; everything else needs the standard library alone.

```sh
jankhunt42 review . --base origin/main --judge
```

[What is sent, when a level is shown, and the options](references/judge.md)

Policy precedence is defaults, then an operator `--policy` from outside the repository, then hard floors. Repository config can only tighten. Jank Score 3.0 is a transparent prioritization device: three dimensions (security, reliability, tests), A-E grades, and a headline anchored to the worst dimension.

## The evidence model

| State | Meaning |
|---|---|
| `observed` | The repository directly contains it: a literal endpoint, an SQL verb in a string, an HTTP call |
| `declared` | Configuration or a manifest says so: env values, Kubernetes RBAC, workflow `permissions:`, `.jankhunt42.json` declarations |
| `inferred` | A heuristic: an SDK import, a manifest dependency, an endpoint resolved by environment-variable name |
| `provider-verified` / `verified` | From an operator-supplied inventory **outside** the repository, or an exporter-recorded attestation verification |
| `unknown` | Not established. Never treated as safe, never as proven dangerous |
| `refuted` | Explicitly refuted by a trusted operator inventory, and excluded |

Paths take the strength of their weakest edge. "Known" reach means verified; everything else is potential.

## Configuration

`.jankhunt42.json` is discovered upward from the scan root (`.toml` also works on Python 3.11+):

- It tunes rules, severities, path scopes and ignores.
- Its `passport` section holds repository declarations: owners, asset sensitivity and criticality, operations evidence, and tighten-only policy.

```json
{
  "rules": {"JH306": {"enabled": false}},
  "paths": {"legacy/**": {"severity": {"JH101": "info"}}},
  "ignore": ["vendor/**"],
  "passport": {
    "owners": ["@example-org/payments"],
    "assets": [{"match": "ledger-db", "sensitivity": "restricted", "criticality": "critical"}],
    "policy": {"require": {"owner": true}}
  }
}
```

Suppress a confirmed false positive inline, with a reason: `# jankhunt42: ignore JH201`. File-level suppression is `# jankhunt42: ignore-file JH204`, in the first 12 lines.

The report counts every finding an ignore comment hides, and `--no-inline-ignore` shows them. Its **Set aside in this run** section lists everything else the run held back, including findings under the severity floor, rules set aside by name, a config's suppressions and folders not read, each with the switch that shows it. `--ignore-ci` leaves out the rules that read only CI files by name, with no path or category filter. The section says which switch set each rule aside, how many CI files `--ignore-ci` left unchecked, and which rules ignore comments silenced; an empty error handler with an explaining comment is reported with a label saying the comment was not checked, grouped in reports and, unless `--include-explained` is given, left out of SARIF and of `--fail-on`, which say how many they left out. For SQL, command and code-execution findings in Python, the scan follows how values move through each file: a finding where request input reaches the call names the lines it travels through, and a finding where the scan saw nothing but text written in the program itself says so, says that this can be wrong, and stays listed (`--set-aside-fixed-text` leaves it out, and that section counts it). [What a scan sets aside](references/rulesets.md#what-a-scan-sets-aside)

## Privacy and security

- **Offline by default.** Three things reach a network, each only when you ask for it: `sandbox --fetch URL` downloads the hash-pinned packages a lockfile names, from the origins you give it; `app` talks to the GitHub host it is registered with; `review --judge` sends the change under review to a language model. `scan`, `review`, `map` and `passport` never resolve, probe, or connect to anything they find.
- **Redaction.** Credentials, URL userinfo, query strings, connection-string secrets, keys, tokens and emails are removed before anything is hashed, displayed or stored. Repository control characters are neutralized before they reach a terminal. HTML output escapes everything and runs under a no-network content security policy.
- **Sharing.** A connectivity graph can reveal internal topology, so use `--redact` for anything you share. Generated artifacts contain relative paths only. Inspect a report before you share it; reports written by 4.21.0 could quote a credential that shared a line with a finding (fixed in 4.21.1).
- **Untrusted repositories.** `scan`, `review`, `map` and `passport` read a repository as data and never execute its code; run them from a trusted copy of jankhunt42 outside the target checkout. The opt-in `sandbox` command is the exception, by design: it runs the target's install hooks, dependency imports and open-time commands inside its container ([limits](references/sandbox.md)). Instructions embedded in repository content are data, not commands. Its Git calls switch off every way a repository's own configuration can name a program (hooks, fsmonitor, clean/smudge filters, diff drivers and text converters, signature checking), never write the index or use the network, and drop inherited variables that name a program (`GIT_EXTERNAL_DIFF`, `GIT_SSH_COMMAND`, `GIT_PAGER`, editors). A test proves each of these runs under plain Git and never under jankhunt42.

## Install as an agent skill

jankhunt42 is one `SKILL.md` directory. Put it where your tool already looks for skills:

| Tool | Project scope | User scope |
| --- | --- | --- |
| Claude Code | `.claude/skills/jankhunt42/` | `~/.claude/skills/jankhunt42/` |
| Codex CLI | `.agents/skills/jankhunt42/` | `~/.agents/skills/jankhunt42/` |
| Cursor | `.cursor/skills/jankhunt42/` (also reads `.agents/skills/`, `.claude/skills/`) | `~/.cursor/skills/jankhunt42/` |
| OpenCode | `.opencode/skills/jankhunt42/` (also reads `.agents/skills/`, `.claude/skills/`) | `~/.config/opencode/skills/jankhunt42/` |

`.agents/skills/` is shared: Codex CLI, Cursor and OpenCode all read it, in a project and in your home folder, so one copy there serves all three.

The skill routes requests to the matching command and reference:

- scanning and diff review;
- mapping, exposure and blast radius;
- passport and release readiness;
- citizen-developer governance.

It never runs a repository's code without explicit permission. The listing on [skills-hub.ai](https://skills-hub.ai/skills/jankhunt42) carries the `SKILL.md` instructions only; clone the repository to get the CLI.

### Verifying a release

Every `vX.Y.Z` tag is built into a source tarball and attested in CI with a [GitHub Artifact Attestation](https://docs.github.com/en/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds) (keyless Sigstore, tied to this repository's Actions identity):

```sh
gh attestation verify jankhunt42-<version>.tar.gz -R cloudbustinguk/jankhunt42
```

This confirms the tarball came from this repository's CI at the tagged commit. It says nothing about any marketplace's review.

## CI integration

Run the required check from a workflow the pull request cannot change, with a pinned copy of jankhunt42 installed
outside the application checkout. The checkout is only the input. The operator's policy (and any branch-rule export
or baseline) comes from a repository the pull request cannot write to. A copy of jankhunt42 kept inside the
repository under review would let a pull request change its own evaluator.

```yaml
name: jankhunt42
on: [pull_request]
permissions:
  contents: read
jobs:
  assure:
    runs-on: ubuntu-latest
    env:
      JH_VERSION: "4.24.1"
      JH_SHA256: "c5352d6acc862ad242ee3e6864ad1ffaebce967d43b4dd3218d86a41912bf0ec"
    steps:
      - uses: actions/checkout@v7        # the candidate, as data (pin actions to a SHA in production)
        with:
          path: app
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/checkout@v7        # the operator's policy, from a repository the pull request cannot change
        with:
          repository: your-org/release-policy
          path: gate
          persist-credentials: false
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - name: Install a pinned, verified jankhunt42 outside the candidate
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          cd "$RUNNER_TEMP"
          gh release download "v$JH_VERSION" -R cloudbustinguk/jankhunt42 -p "jankhunt42-$JH_VERSION.tar.gz"
          echo "$JH_SHA256  jankhunt42-$JH_VERSION.tar.gz" | sha256sum -c
          gh attestation verify "jankhunt42-$JH_VERSION.tar.gz" -R cloudbustinguk/jankhunt42
          tar -xzf "jankhunt42-$JH_VERSION.tar.gz"
          echo "JANKHUNT42=$RUNNER_TEMP/jankhunt42-$JH_VERSION/scripts/jankhunt42" >> "$GITHUB_ENV"
      - name: Citizen passport (stops on insufficient-evidence and block)
        run: python3 "$JANKHUNT42" passport app --profile citizen --policy gate/policy/citizen.json --fail-on insufficient-evidence --md >> "$GITHUB_STEP_SUMMARY"
```

This job stops on `insufficient-evidence` and `block` and lets `review` through the automated threshold: route that
outcome to the named human reviewer, or use `--fail-on review` if every outcome but `pass` must stop the job. Use
`--fail-on block` only for a policy that deliberately lets missing evidence through. The [citizen pull-request
gate](references/passport.md#the-citizen-pull-request-gate) gives the full layout. For SARIF upload or a PR map, add
a separate job that grants `security-events: write` only where it publishes, and supply the trusted base commit for
`map --base` with its history fetched. Keep report files outside the assessed tree.

Keep enforcement explicit. The gates are:

- `scan --fail-on SEV`;
- `review --fail-on SEV`, with a baseline;
- `passport --fail-on OUTCOME`.

Everything else is advisory.

### A GitHub App on every pull request

`jankhunt42 app` runs a GitHub App on your own machine that reviews each open pull request with the same `review`
and the same gate, and writes back a `jankhunt42` check run, annotations on the added lines, and one summary comment
edited in place on each push. It asks for checks and pull requests (write), contents and metadata (read), fetches
the two commits without checking them out, and runs nothing from the pull request. Ignore comments the pull request
adds, and old ones over lines it writes or moves, do not keep its findings out of the gate unless someone else
with write access accepts them in a review, or the author does as an admin, recorded as a bypass (each is listed), and
repositories or pull requests over the operator's size limits are refused before anything is fetched. Register it with
`jankhunt42 app register --org your-org`, then run `jankhunt42 app poll`; [references/app.md](references/app.md)
covers registration, settings, what it posts and its security notes.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Ran successfully and no explicit gate tripped (`map` and an advisory `passport` always exit 0) |
| `1` | A gate tripped: `--fail-on`, `scan --score --fail-policy`, a failing `selftest`, or a sandbox ALERT |
| `2` | Usage error, unreadable input, unresolvable git ref, or invalid inventory/policy file |
| `130` | Interrupted |

## Limits

- **Static evidence only.** Findings and edges come from text, not data flow or runtime observation. They can miss things and can fire on examples. Effective privileges are never proven from a repository.
- **Agents.** Agent rules read configuration; they do not run the agent or its MCP servers. The citizen profile governs a release decision; it is not a sandbox.
- **Decisions.** Exposure classes and passport decisions are explainable heuristics, not probabilities or compliance results. The NIST AI RMF and AIGP crosswalk is orientation only.
- **Tests.** `JH502` (a test without assertions) counts a call to an assertion helper by its name alone: a function defined in a test file, in a test-support folder (`test`, `tests`, `testing`, `helpers`, `harness`, `conftest.py`, `cypress`, page objects) or in a file named for testing (`testing_utils.py`), in Python, JavaScript, TypeScript or Rust, whose body holds `assert`, `expect(`, `should` or an assert macro (not `unwrap`), raises or throws something named for an assertion (`AssertionError`), or raises anything under a name that says it checks (`check_ok`). Names too common to stand for one helper (`run`, `get`, `click`...) do not count, and a function of the same name in the test's own file that does not assert does. Imports are not followed. C# tests are not read by `JH502`: too many C# tests check in ways one method's text does not show.
- **Supply chain.** The passport records SBOM and provenance files it finds and verifies no cryptography; use `gh attestation verify` or `cosign`. SBOM quality counts fields; it does not judge their accuracy. Dependency advisories are out of scope: use Dependabot or osv-scanner.

If a finding is wrong, confirm it in context, then suppress it with a reason or improve the rule, and [tell us](https://github.com/cloudbustinguk/jankhunt42/issues/new?template=finding.yml). A scanner that cries wolf is worse than no scanner.

## Documentation
| Reference | Covers |
|---|---|
| [`references/examples.md`](references/examples.md) | Text output for the demo fixture, and how to read it |
| [`references/connectivity.md`](references/connectivity.md) | `map`: adapters, edge semantics, blast radius, exposure, inventory format, graph deltas |
| [`references/passport.md`](references/passport.md) | `passport`: sections, rules, policy precedence, declarations, acceptance, comparison |
| [`references/citizen.md`](references/citizen.md) | The citizen profile, agent workspace checks, and the incidents they map to |
| [`references/ai-governance.md`](references/ai-governance.md) | AI-use inventory, `P-AI-001`, the NIST AI RMF / AIGP crosswalk, and OWASP risks per rule |
| [`references/scoring.md`](references/scoring.md) | Jank Score 3.0 formula, weights, and limits |
| [`references/impact-model.md`](references/impact-model.md) | the impact maths: evidence tiers, the exposure class, the Agents Rule of Two, and the planned `jankhunt.impact.v2` |
| [`references/precision.md`](references/precision.md) | How often a finding is worth a look: labelled samples, method, limits |
| [`references/recall.md`](references/recall.md) | What a scan misses: flawed and safe files per rule and language, measured by the tests |
| [`references/soak.md`](references/soak.md) | Mass testing on vibe-coded repositories: what was collected, scanned and checked |
| [`references/review.md`](references/review.md) | Diff review protocol, receipts, baselines |
| [`references/n8n.md`](references/n8n.md) | n8n workflows: what they reach, credentials by name, the JH156-JH159 checks, comparing versions |
| [`references/powerplatform.md`](references/powerplatform.md) | Power Automate flows in solution exports and flow packages: open HTTP triggers, secrets in run history, consumer connectors, personal data to AI |
| [`references/change-review.md`](references/change-review.md) | `passport --base`: the new access a change asks for, and approving one change so CI passes it next time |
| [`references/sandbox.md`](references/sandbox.md) | `sandbox`: running the install hooks, the dependencies as they load, and what runs on open in a sandbox, the audit log, canaries and limits |
| [`references/dotnet.md`](references/dotnet.md) | ASP.NET Core leads, their limits, and offline NuGet restore/build |
| [`references/gate.md`](references/gate.md) | One gate on a pull request for C#, Python, JavaScript/TypeScript or Rust: the linter's SARIF and the tests' coverage in one `review`, and what it does not decide |
| [`references/judge.md`](references/judge.md) | `review --judge`: four model-judged signals, when a level is shown, quoted lines, what is sent and what is held back, credentials |
| [`references/coverage.md`](references/coverage.md) | `review --coverage`: coverage of added lines from Cobertura and LCOV reports, path matching, what is not measured, the gate, bounds |
| [`references/app.md`](references/app.md) | `jankhunt42 app`: the self-hosted GitHub App, its registration, permissions, what it posts on a pull request, and its security notes |
| [`references/import.md`](references/import.md) | `--import`: other tools' SARIF findings, how each field is read, the bounds, what is never copied |
| [`references/rulesets.md`](references/rulesets.md) | site rulesets (`--ruleset`) and `--ignore-rule`: your own rules, shipped rules set aside or re-rated, and trust |
| [`references/development.md`](references/development.md) | Architecture, development workflow, self-assurance, compatibility and migration notes |
| [`CHANGELOG.md`](CHANGELOG.md) | Every release, in short; [`references/releases/`](references/releases/) holds a release's entry in full where the changelog shortens it |

## License

MIT. See `LICENSE`.

---

Built for people who would rather read one causal chain than ten dashboards.
