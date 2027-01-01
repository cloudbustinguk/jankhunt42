# Development, architecture, and compatibility

## Development

```sh
export PYTHONDONTWRITEBYTECODE=1              # selftest.sh rejects stray __pycache__ in the skill dir
python3 -m unittest discover -s tests         # fast suite
bash scripts/selftest.sh                       # end-to-end regression
python3 scripts/jankhunt42 selftest --full     # everything, with a gate
JH_UPDATE_SNAPSHOTS=1 python3 -m unittest discover -s tests -p test_terminal.py   # accept an intended view change
python3 tests/flow_programs.py --programs 20000 --jobs 4                          # random programs (below)
python3 tests/flow_attacks.py --programs 20000 --jobs 4                           # proofs undone (below)
python3 tests/flow_places.py --jobs 4                                             # places a proof is refused (below)
```

To add a rule, add it to `RULES` in `jh_rules.py` (or a `check=` in `jh_checks.py`), add a fixture case to `selftest.sh`, and run the self-scan. To add a map adapter, add it to `jh_map.py` with positive *and* negative fixtures in `tests/test_map.py`. Keep every claim's `verification` honest, and update `tests/fixtures/self-expected.json` by hand if this repository's own connectivity changes. Fixtures must be synthetic.

## Self-assurance

```sh
jankhunt42 selftest           # the unit suite
jankhunt42 selftest --full    # everything below, with a pass/fail/insufficient-evidence gate
```

`selftest --full` runs:

- the unittest suite: an independent reference oracle for reachability, metamorphic and monotonicity properties, adapter fixtures, policy precedence, `--base` isolation, seeded fuzzing, random programs against the value-flow reading (below), golden terminal snapshots, schema checks, and cross-version compatibility against the previous local release tag;
- the end-to-end shell regression suite;
- a self-map compared with a hand-maintained ground truth;
- a self-scan and self-passport, reported but never self-approving;
- mutants that the tests must kill (224 in 4.2.0), each with an unmutated control;
- a privacy scan of shipped files and generated artifacts;
- a stdlib byte-compile of every script, plus ruff, pyflakes, bandit and shellcheck when they are already installed (never installed for you);
- the suite on locally cached Python 3.9 to 3.14 container images (every minor version), which are never pulled.

Python 3.9 is past its upstream end of life. It stays the minimum only because some systems still ship it as their `python3` (for example macOS Command Line Tools and RHEL 9); use a current Python where you can. TOML config needs 3.11+; JSON config works everywhere.

Missing optional tools are reported as `skip`, never as a pass. A perfect self-score is not evidence of correctness; the independent checks are.

### Random programs against the value-flow reading

`tests/flow_programs.py` makes small Flask applications from a seed and lets Python run them, with stand-ins for the request, the environment, the shell and the database. Everything that comes from outside a program holds a character the program never writes, so what arrives at each call is seen and not worked out. The claims of the reading and of the scan are then held against the runs: a call said to hold fixed text is never given anything from outside, no finding is said to hold fixed text on a line where such a call is, the scan lists every finding it lists without the reading, and so on. The list is `CLAIMS` in that file.

The unit tests run a fixed set, and show that engines broken on purpose are caught, at least one for each claim (`tests/test_flow_programs.py`). The `flow-programs` workflow runs 40,000 on every change, different ones for each commit. When a run contradicts a claim, the output names the seed of the program that shows it:

```sh
python3 tests/flow_programs.py --show 1234      # that program, what is said of each call and what the runs gave it
```

A fault found this way gets a case written by hand as well (`tests/test_flow_found.py`), because the programs change when the generator does. To hold the reading to something it learns, add it to `SHAPES`, `READS`, `STORES` or a `do_` method: Python supplies the answer.

Runs that contradict nothing are not a proof. The programs are single Python files that hold what those tables hold: no other framework, no second file, no escaping or checking of what the request sends, no shell text that reads the environment, no SQL builder, no JavaScript or C#. A change to a part of the engine that they do not reach needs tests of its own.

### Undoing what makes a text fixed

A random program holds what its generator knows, and a clean run says nothing of the rest. The programs of the tests hold much more of Python. `tests/flow_attacks.py` takes each of them in which a text is called fixed and changes it in one place: a text is replaced by one from a library nobody knows, a name is bound again by any statement that binds one, a class gets a method Python calls by itself, an object is handed on inside a list, and so on. Python runs the changed program with stand-ins (`tests/stand_ins.py`). Where the reading still calls the text of a call fixed, nothing from outside may arrive.

```sh
python3 tests/flow_attacks.py --programs 20000 --jobs 4     # needs Python 3.11; prints the program when something arrives
```

`tests/flow_families.py` goes about it the other way round. A list has one content and many names; a field has a default, and many hands that may store to it; a name may be bound again by anything that binds. The families hold every way of reaching such a thing, times every way of changing it there, times ways of reading it afterwards. `tests/flow_statements.py` holds the families of single statements: every kind of place a value is stored in, every way a call is handed what it runs, every way an argument becomes a parameter, every order in which the parts of a statement are worked out, and what may stop half way. Together they are more than sixty thousand programs. They are quick, and find what neither random programs nor changed ones meet. When a fault is found, ask which family it belongs to and add the row that was missing. When none is found, ask what the engine never looks at: every place of the grammar where an expression can stand is a family too, and it showed that annotations were not looked at.

A family may be empty for a reason of its own: a helper in its header that spoils every proof makes it say nothing. So the tool prints how many calls were called fixed, and how many of those a run reached.

The unit tests run a fixed set of a few programs and some of each family, and show that faults found this way are caught when they are put back (`tests/test_flow_attacks.py`). The `flow-programs` workflow runs all families and many more changed programs on every change. Each run has Python's modules to itself, and what arrives has to arrive again in a process of its own before it counts.

Nothing a program does reaches the machine. Files, processes and the network are stand-ins, a thread runs when it is started, an iterator without an end is ended, and a process that asks for more than four gigabytes gets a `MemoryError`. A function of Python's own modules that would reach further belongs in `SEALED` in `tests/stand_ins.py`.

What the stand-ins cannot do is never tested. They may fail, change, keep and call what they are given, and fill in the fields of a class that has one of them as a base. When a fault turns up that no run shows, widen them first: that is how the faults in fields a library fills in were found.

What both the reading and the stand-ins take for granted: a call that logs, or that runs a command or a query, does not change what it is given; a star import does not put something else under a module's name; no other file of the project binds this one's names anew; what a route hands back is not changed afterwards; a wrapped method is still called with an object of its class.

And a clean run says nothing of kinds of code that no program of the tests holds. A new kind belongs in the tests as a program of its own: `tests/fixtures/flow-kinds.txt` holds one for each kind that real files made the engine read and no other test did.

### Where a proof is refused

The engine calls a text fixed only while nothing is in doubt. It gives that up in some seven hundred places: a value nobody knows is handed on, a value is made and not said to be fixed, a proof is taken back, a value is asked whether it is fixed. If one of these stopped working, would a test see it? `tests/flow_places.py` finds them in the engine's syntax tree, weakens each in turn, and has the engine read the programs of the tests again. A place is watched when one of them is then called safer than it is.

```sh
python3 tests/flow_places.py --jobs 4      # counts them; needs Python 3.12 and some minutes
```

Most are not watched. Often another safeguard stands behind the one that was weakened, but the count does not tell these from the ones where nothing does. `tests/fixtures/flow-places.json` holds the numbers, function by function, and the `flow-programs` workflow fails when one grows: a new refusal needs a program that shows what it is for. When one shrinks, `--record` writes it down.

A clean run of random or changed programs says little while so many places are not watched. Both numbers belong together when it is decided what may rest on a proof.

## Architecture

```text
SKILL.md                 routing doctrine for agents (three questions, permission gates)
references/              scoring, review, connectivity (map), passport (passport, exposure, policy), change-review,
                         citizen, ai-governance, n8n, network-ceiling, sandbox, rulesets, examples, soak, development
templates/               review-receipt, map, passport and approval JSON Schemas; CI gate; sandbox images
scripts/jankhunt42       CLI entry point
scripts/jh_core.py       types, discovery, sanitizer, safe_text      scripts/jh_rules.py, jh_checks.py, jh_dotnet.py  scanner rules
scripts/jh_score.py      Jank Score 3.0                              scripts/jh_review.py   diff review and receipts
scripts/jh_supply.py     SBOM/attestation parsers (passport)         scripts/jh_sandbox.py  opt-in sandbox runs
scripts/jh_acquire.py    sandbox --fetch: verified downloads     scripts/jh_n8n.py      n8n workflow reader
scripts/jh_graph.py      graph model, sanitizing, reachability, exposure, diff, redaction
scripts/jh_map.py        discovery adapters, coverage, map views    scripts/jh_yaml.py     bounded YAML subset reader
scripts/jh_policy.py     passport rules, profiles, precedence       scripts/jh_passport.py passport assembly
scripts/jh_agent.py      MCP and agent workspace config parsing    scripts/jh_frameworks.py NIST AI RMF / AIGP crosswalk
scripts/jh_views.py      map/passport terminal views                scripts/jh_explorer.py offline HTML explorer
scripts/jh_selftest.py   self-assurance orchestrator                scripts/selftest.sh    shell regression suite
tests/                   unittest suite, oracle, fixtures (synthetic), golden snapshots
```

There is no circular dependency between scoring, the graph and the passport: they share only the canonical JSON shapes. `scan` never computes a passport.

## Compatibility and migration

- Every 1.x command, flag, exit code, JSON field and SARIF field was unchanged until 4.6.0, except the commands 4.0.0 removed (`hunt`, `merge`, `report`). The compatibility suite runs the 1.1.0 release and 2.0 side by side on the demo fixture and requires identical `scan`/`score`/`rules` JSON and SARIF (ignoring only version, timing, and absolute-root fields).
- 2.1.0 adds options only (`map --what-if/--drift/--mermaid/--csv`, `passport --acceptance/--compare/--against`), plus `passport.bindings`. It also narrows `JH104`, which no longer flags parameterized `%s`/`%(name)s` placeholders; this removes findings and never adds them.
- 2.2.0 adds options only (`supply-chain --verify/--online/--fetch-dir`, `passport --verify/--online`) and additive fields (`key_source`, `origin`, `verification`). JFrog records whose key came from the Sigstore bundle now carry a warning; their state is unchanged.
- 2.3.0 adds 17 rules (`JH131`-`JH134`, `JH427`-`JH431`, `JH701`-`JH708`, with the new `agent` category), `passport --profile`, `passport.profile` and `passport.custodians`, five passport rules, an additive `governance` section, and the map's `mcp` adapter. Every older rule's catalog entry and every existing JSON and SARIF field is unchanged. Under the standard profile, `P-SEC-001` and `P-AGT-001` add `review` reasons when their leads appear. The effective policy gained keys, so the policy hash changed: acceptance records bound to an earlier hash must be re-issued. Under the citizen profile, governance leads ignore repository scan config and inline pragmas, and only a custodian named in the operator policy lets `P-CUS-001` pass or signs an acceptance. `JH502` no longer fires on unittest-style assertions or on assertions made in helper methods, and `JH401` no longer treats a CI workflow named `secrets.yml` as a credential file.
- 2.4.0 adds `supply-chain --require-sbom-minimum`, policy `require.sbom_minimum`, the passport rule `P-AI-001`, and additive fields: SBOM `quality`, `hashes` and `cpe`; summary `sbom_minimum_elements`; passport `ai`, `alignment`, `provenance.sbom_minimum_elements` and `sbom_missing`. Under the standard profile, `P-AI-001` adds a `review` reason when sensitive data is reachable alongside an external AI service. The effective policy gained keys, so the policy hash changed again: re-issue acceptance records. SPDX 3.0.1 and tag-value SBOMs now yield versions, purls and suppliers that were missed before, and a CycloneDX `group` no longer counts as a supplier.
- 2.6.0 adds 4 rules (`JH432`, `JH709`-`JH711`), the passport rules `P-CHG-001` and `P-SUP-001`, `passport --branch-rules/--default-branch`, policy `require.change_control`, `require.registry_pinning` and `allowed_registries`, and additive fields: passport `change_control`, `package_sources` and `egress`; map `egress` and `assessment.credential_blast_radius` (2.5.0). Evidence coverage counts 10 areas instead of 9. Under the standard profile both new rules pass unless the policy asks for them; under the citizen profile `P-CHG-001` is `insufficient-evidence` until rulesets are supplied from outside the repository. The effective policy gained keys, so re-issue acceptance records.
- 2.6.1 changes no options or fields. A path argument that does not exist or cannot be read now exits 2 instead of scanning the working directory. It narrows `JH102`, `JH103`, `JH108`, `JH120`, `JH125`, `JH126` and `JH505`, downgrades `JH122` in test code, lets `JH101` find a secret after a placeholder on the same line, and moves `JH703` to the line of the allow entry. A baseline or SARIF history may show those findings as fixed or moved.
- 2.6.2 changes no options or fields. `JH201` and `JH109` findings are minor unless the call decides an outcome or credentials are allowed; `JH104` and `JH122` are minor in test code; several rules narrow (see CHANGELOG). Gates on `--fail-on major` see fewer failures; the rule catalog's severities are unchanged.
- 2.7.0 adds the map node attribute `port` (additive) and `passport --emit-sandbox-policy` (it prints a policy instead of a passport, and cannot be combined with `--json`, `--html`, `--md` or `--compare`). No fields change. `JH101`, `JH124`-`JH126`, `JH203`, `JH205` and `JH502` narrow (see CHANGELOG).
- 2.7.1 adds one field: scan `--json` lists files treated as minified bundles under `minified` (additive). JavaScript regex literals no longer end the code view early, so findings after one on the same line can appear; minified bundles need a build-output name or path; `JH107`, `JH109`, `JH124` to `JH126`, `JH131`, `JH132`, `JH203`, `JH210`, `JH502`, `JH601`, `JH701` and `JH702` narrow.
- 2.7.2 changes no options or fields. `JH101` reads quoted-key and prefixed-name credentials; test-support folders count as tests; `JH104`, `JH111`, `JH504` and `JH505` narrow.
- 2.7.3 changes no options or fields. `JH401`, `JH501`, `JH505`, `JH601`, `JH701` and `JH702` narrow; `JH212` and `JH213` now report `timeout=None`; `JH210` follows a waited `Popen` handle; `JH404` ignores earlier build stages; root `test-*.js` scripts are no longer test paths (2.7.2 regression).
- 2.7.4 changes no options or fields. Git calls drop inherited variables that name a program (`GIT_EXTERNAL_DIFF`, `GIT_SSH_COMMAND`, `GIT_PAGER`) and override the repository's hooks, fsmonitor, filters, diff drivers and signature checking; `JH103` and `JH201` narrow.
- 2.7.5 changes no options or fields. `JH107`, `JH212`, `JH415` and `JH426` narrow; `JH424` reports an open peer dependency range as info instead of minor; the sandbox-policy output gate also checks the fallback switches and credential read-denies.
- 2.8.0 changes how map and passport `egress` is assessed; options are unchanged. New fields: `egress.contexts` (one assessment per declaration), `egress.unassessed`, boundary `profile`, `selected` and `enabled`, and `contexts` on each `outside` row (all additive). `egress.state` is now `unknown` when a declaration is disabled, unselected or not fully modeled, where 2.7 credited it; consumers must treat `unknown` with an empty `outside` as no evidence. Redacted copies keep the new counts. `JH103` now also runs on JavaScript and TypeScript (new findings), and is minor for a fixed command string; `JH101` narrows.
- 2.8.1 changes no options or fields. `JH102`, `JH104`, `JH105` and `JH210` narrow.
- 2.9.0 adds `passport --sandbox-network-ceiling PATH` (with `--emit-sandbox-policy openshell` or `claude-code`; its input schema is `jankhunt.network-ceiling.v1`). Default policy output is unchanged. Egress `outside` and `unassessed` rows may now carry `port`, and one host reached on two ports gives two rows. A Claude Code allowlist entry jankhunt42 cannot parse makes that tool's coverage `unknown`.
- 2.9.1 changes no options or fields. `JH702` is minor inside a descriptive JSON field.
- 2.9.2 changes no options, fields or findings: the code/comment/string tokenizer is faster.
- 2.9.3 changes no options or fields. `JH701` is minor for an override phrase handed to code; the skill description leads with citizen developers.
- 2.9.4 changes no options or fields. `JH101` narrows; `JH124`-`JH126` are minor for HTML from a CONSTANT_NAME.
- 3.0.0 adds the opt-in command `detonate` (schema `jankhunt.detonate.v1`) and `templates/detonate.Containerfile`. No existing command, option or field changes. Exit codes for `detonate`: 0 no ALERT, 1 at least one ALERT, 2 the sandbox could not run.
- 3.1.0 adds `passport --base REF` and the passport field `capability_delta` (schema `jankhunt.capability-delta.v1`; `not-requested` without `--base`), the policy rule `P-CAP-001`, and its reference page (in 4.0.0, `references/change-review.md`). Without `--base`, passports are unchanged apart from the additive field.
- 3.1.1 changes no options or fields: a changed hook or MCP definition behind an unchanged identity is reported (`change: definition-changed`) and needs review.
- 3.1.2 changes no options or fields. `JH101`, `JH104`, `JH109`, `JH124`-`JH126`, `JH131`, `JH203`, `JH205` and `JH502` narrow.
- 3.2.0 adds `passport --capability-approval PATH` and `--emit-capability-approval` (with `--base`), the passport field `capability_approval`, the operator-policy section `capability_approvals`, and `templates/capability-approval.schema.json`. Unmapped-language files are compared whole under `--base`.
- 3.3.0 adds `detonate --surface install|open|all` (default all: the open surface is new). `jankhunt.detonate.v1` gains `surfaces` and, per step, `surface`, `source` and `note`; step commands are redacted and bounded. Exit codes are unchanged.
- 3.4.0 adds the map adapter `n8n` (`scripts/jh_n8n.py`): n8n workflow exports become workloads, `authenticates-as` credential identities, `calls`/`reads`/`writes`/`deletes` edges and explicit unknowns. JH101 gains a value-free n8n lead with `json_pointers`. No option or existing field changes.
- 3.4.1 changes no options or fields. detonate steps may carry a `note` for a VS Code dependency; coverage gaps are sanitized single lines.
- 3.5.0 adds `passport --detonation PATH`, the passport field `sandbox_run`, the policy rule `P-RUN-001` (standard review, citizen block), and `tree` (`digest`, `entries`) in `jankhunt.detonate.v1`. `read_external_json` takes an optional size `limit`. n8n triggers add the map and passport field `triggers` (the passport and shared copies keep counts only) and the capability-delta request kind `trigger`.
- 3.6.0 adds `detonate --npm-cache DIR` and `--wheelhouse DIR`, and `dependency_caches` (file and byte counts) in `jankhunt.detonate.v1`. `jh_ceiling.inside_repository()` is shared by the external-input checks.
- 3.6.1: the detonate `tree` gains `format` (2): sorted entries and the user-executable bit only, so results from 3.5.0 and 3.6.0 must be re-run. `passport --base --detonation` binds to the commit's own objects (`git_tree_digest`).
- 3.6.2 changes no options or fields.
- 4.0.0 removes `hunt`, `merge` and `report` (each name exits 2 with a pointer), `scripts/jh_hunt.py` and the deep-hunt templates. `score` becomes `scan --score` (the old name works through 4.0, with a notice on stderr); `triage` and `doctor` still work but leave the main help. `detonate --fetch URL` downloads the npm packages the lockfile pins from approved origins (`scripts/jh_acquire.py`) and adds `fetch` to `jankhunt.detonate.v1`. n8n Code-node JavaScript (`scripts/jh_n8n_code.py`): map evidence may carry `json_pointer` and `code_line`. The policy rule `P-RUN-002` (declared versus attempted; standard review, citizen block) and the passport fields `sandbox_run.attempts`, `attempts_total` and `undeclared`; `--sandbox-network-ceiling` is also accepted with `--detonation`. JSON and SARIF of `scan`, `scan --score`, `review` and `rules` are unchanged.
- 4.0.1 adds the passport field `governance.top_problems` (rule, severity, path, line, plain text; at most three) and its lines in the citizen brief. JH101, JH105, JH111 and JH701 find more (see CHANGELOG); evidence now redacts connection-string passwords and JWTs. `detonate` gains a terminal view and `--no-color`; each `sandbox_run.attempts` entry gains `declared` (additive).
- 4.1.0 renames `detonate` to `sandbox` (the old name still works, hidden, until 4.2), `passport --detonation` to `--sandbox-run` (the old flag still works), the result schema `jankhunt.detonate.v1` to `jankhunt.sandbox.v1` (the passport reads both), `templates/detonate.Containerfile` to `templates/sandbox.Containerfile` and the image to `localhost/jankhunt42-sandbox:0.1` (an image built under the old name is used when the new one is absent), and `references/detonate.md` to `references/sandbox.md`. It adds `sandbox --surface import` (each direct dependency loaded after the install, plus one step for installed `.pth` files; steps carry `surface: import`; the passport's `sandbox_run.surfaces` may hold `import`), pyproject.toml dependencies installed and loaded, four canaries (`gh`, `docker`, `kube`, `pypi`), `--fetch` for hash-pinned requirements.txt (the fetch receipt gains Python artifacts), `--ignore-rule` and `--ruleset` (schema `jankhunt.ruleset.v1`) on `scan`, `review` and `passport`, the scan JSON keys `ignored_rules` and `rulesets` (present only when used), and the passport fields `scope.ignored_rules` and `scope.rulesets` (all additive). It removes the `score` alias, as 4.0.0 said it would: use `scan --score`.
- 4.2.0 adds ASP.NET Core leads `JH135`–`JH143`, citizen public-exposure governance for `JH135`/`JH136`, `sandbox --nuget-cache`, hash-pinned NuGet `--fetch`, and a separate .NET SDK runner image. NuGet artifacts/lock receipts and cache counts are additive; existing report schemas remain unchanged. The hidden `detonate` and `--detonation` compatibility aliases remain accepted through 4.2.
- 4.6.0 pares jankhunt42 down to its core (citizen-built software: what's broken, what it can reach, whether it can ship, the sandbox). Removed: the commands `supply-chain`, `triage` and `doctor`; the options `scan --cve/--calibrate/--since`, `map --drift/--what-if/--mermaid/--csv`, `passport --verify/--online`, the supply-chain options of `review`, and the hidden `detonate`/`--detonation` names; 17 rules (`JH202`, `JH203`, `JH205`-`JH207`, `JH301`-`JH305`, `JH307`, `JH308`, `JH315`, `JH413`, `JH503`, `JH601`, `JH901`); the scan JSON keys `calibration`, `summary.cve` and `summary.cve_packages`; review's `supply_chain`. Jank Score 3.0 drops the maintainability dimension (security 0.45, reliability 0.35, tests 0.20), and `JH306` moves to reliability. `agent-fuzz` still works but is no longer listed. Every removed command name exits 2 with a pointer. The compatibility suite still compares against 1.1.0, with exactly these removals taken out.
- 4.24.0 adds `--import FILE` on `scan` and `review` (SARIF 2.1.0; findings named `tool/ruleId` in the category `imported`; `imports` in JSON), `review --coverage FILE` and `--min-new-coverage N` (`coverage` in JSON, part of the `scan_id`), and `--include-explained` on `scan` and `review`. A `JH201` finding with an explaining comment is reported and carries `extra.author_says`; `review` JSON gains `gate.not_counted`, and `set_aside` gains `ignored_rules.by`, `ignored_rules.ci_files_not_checked` and `inline_ignore_rules`. It also adds the rule `JH435` (info, supply-chain: a Compose image on `latest` or with no tag) and puts every pinning finding at info or minor. `JH417` gives minor for a third-party action and info for an official one (major and minor before); An action or reusable workflow from the repository's own organisation is info; the finding's `extra` gains `own` and `reusable_workflow`, and a ruleset may carry `own_organisations` (additive; a ruleset's summary lists it only when set). `JH705`, `JH421` and `JH142` move from major to minor. The pinning change adds no option and changes no exit code. The compatibility suite compares `rules` with `JH417` and `JH421` at their new ratings, and compares the demo fixture's workflow on its own, line by line and message by message.
- 4.21.0 adds the rule `JH715` (minor, agent category: an MCP server on the SSE transport that the 2026-07-28 MCP specification deprecates). `JH703`, `JH712`, the Cursor CLI check and `JH714` count a pre-approved runner (`Bash(python:*)`, and now awk, sed and make) as any command. The SBOM minimum elements follow the 2026 CISA document, which replaces the 2021 NTIA one: hash, license, tool name, generation context and component name are now required, `missing` names them, the additive `not_counted` lists the four elements a file count cannot settle, and `cisa_2025_draft_missing` is kept but always empty. An SPDX 2 SBOM cannot state a generation context, so it no longer meets the minimum.
- 4.20.0 renames the exposure model id to `jankhunt.exposure.v2` (map `assessment.model`, passport `assessment.exposure.model`) and adds exposure drivers `K1-OPEN-DESTRUCTION`, `K2-OPEN-READ`, `K3-TRIFECTA` and `K4-TRIFECTA-SUPERVISED`, with an `ingredients` list, and the map node attributes `entry` and `rule_of_two` (additive). The class values are unchanged, but a principal can now be classed higher than in 4.19.0. In the citizen profile `P-EXP-001` can then block, and in any profile `P-OWN-001` asks for an owner once the class reaches High.
  It also adds six security rules (`JH160`-`JH163`, `JH433`, `JH434`), each mapped to its OWASP risks. `JH101`
  knows seven more token formats and masks them in evidence, `JH106` reads `torch.load(..., weights_only=False)`
  and `JH134` reads Realtime Database test-mode rules, so repositories with them may get new findings.
- 4.19.0 adds no rule, option or exit code. Additive field: the passport's `assessment.owasp.decision_risks`.
  `JH704`, `JH709` and `JH710` read `.cursor/hooks.json`, `.cursor/sandbox.json` and a Claude Code plugin's
  `hooks/hooks.json`, so repositories with them may get new findings. Hook and helper evidence shows the program
  only (no arguments) and a hook URL's scheme and host only.
- 4.18.2 adds no rule, option, field or exit code. The definition lock covers additional vendor-documented
  locations and formats for Claude Code, Gemini CLI, Codex, Cline and Kiro (see `change-review.md`). Changes to
  those committed definitions now require review under `P-CAP-001`.
- 4.18.1 adds no rule, option or exit code. `JH101` reports a read-only Azure Storage SAS download link that is the whole
  `InstallerUrl` of a WinGet installer manifest as minor (was critical), and a read-only container or account SAS there
  as major; every other SAS link is unchanged.
- 4.18.0 adds no rule, option or exit code. `passport --base` reports more `agent` requests (action `load`, a target
  with `definition` and `path`, and a `definition_change` of `added`, `changed` or `removed`), so a change that
  touches an agent definition now needs review under `P-CAP-001`. The capability-delta model stays
  `jankhunt.capability-delta.v1`; the new fields are additive.
- 4.17.0 adds no rule, option or exit code. `JH703`, `JH704`, `JH709` and `JH710` read more settings, `JH710` now also reads Claude Code settings, and two more files are agent configuration: `.cursor/cli.json` and Claude Code managed settings (`managed-settings.json`, `managed-settings.d/*.json`). Expect new findings from those four rules on repositories that commit such settings. One finding is re-rated: `JH703` for `defaultMode: bypassPermissions` in a repository's own Claude Code settings is minor (was major) and no longer feeds `P-AGT-001`.
- 4.16.0 adds the rule `JH714` (agent category), the passport rule `P-AGT-002` with the additive passport field `agent_rule_of_two`, and the policy key `actions.P-AGT-002`. `JH714` findings count for `P-AGT-002` only, not `P-AGT-001`. No option or exit code changes.
- New top-level commands: `map`, `passport`, `selftest`. The new payloads carry their own schema versions (`jankhunt.map.v1`, `jankhunt.passport.v1`).
- The product name is written `jankhunt42` everywhere, including the `SKILL.md` `name` and the human-readable Markdown and HTML titles (`# jankhunt42 scan`). If you grepped human output for the old capitalization, update the pattern; machine formats were already lowercase.
- Repository strings in terminal and Markdown output now have control and bidi characters replaced with `U+FFFD`, so a hostile repository cannot drive your terminal.

## Publishing checklist

- [ ] `jankhunt42 selftest --full` gate is `pass` on a clean checkout.
- [ ] The version is synchronized in `SKILL.md`, `scripts/jh_core.py`, `README.md`, and `CHANGELOG.md`.
- [ ] No `__pycache__`, generated reports, secrets, private prompts, or agent working files are committed.
- [ ] README and SKILL commands are exercised by `tests/test_docs.py`.
- [ ] The tag matches the version, and the release archive is built from the clean tree by `provenance.yml`.
