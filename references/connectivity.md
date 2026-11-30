# Connectivity map and blast radius (`jankhunt42 map`)

`map` answers **what can it hurt?** It reads repository text offline, builds
a typed, directed connectivity graph with a receipt for every claim, and
computes what each principal (the repository's code, a Kubernetes workload,
a CI workflow) could reach, read, change, or break. It never connects to,
resolves, probes, or executes anything.

> A path in this graph is a **possibility**, not proof of access and not an
> exploit. A connection string is not a grant. An SDK import is not a data
> flow. Unknown is never treated as safe, and never as proven dangerous.

## Commands

```sh
jankhunt42 map .                              # TTY: blast radius explorer; piped: Markdown
jankhunt42 map . --json                       # jankhunt.map.v1 (stdout carries only JSON)
jankhunt42 map . --html > map.html            # offline explorer: graph, inspector, filters
jankhunt42 map . --redact --json              # shareable: pseudonymous labels, no hosts/snippets
jankhunt42 map . --base HEAD~1 --json         # graph delta from committed git objects only
jankhunt42 map . --inventory ../inventory.json --json   # operator inventory (see below)
jankhunt42 map . --max-depth 6                # reachability bound (1-8, default 4)
```

Exit codes: `0` success, `2` usage error (bad path, unresolvable `--base`,
unreadable inventory). `map` never gates; gating belongs to `passport --fail-on`.

## Evidence states

Every edge records how it was learned, separately from its confidence and
from the trust of its source:

| `verification` | Meaning | Example |
|---|---|---|
| `observed` | The artifact directly contains the statement | `psycopg.connect("postgresql://db/x")`, `requests.post("https://…")`, `"DELETE FROM t"` in a string |
| `declared` | Configuration or a manifest says so | `.env` value, Kubernetes env/RBAC, workflow `permissions:`, Terraform role assignment |
| `inferred` | Heuristic only | an SDK import, a manifest dependency, an endpoint resolved by environment-variable name |
| `provider-verified` | An operator inventory outside the scanned repository says so | effective grant exported by your platform team |
| `unknown` | Not established | |
| `refuted` | An operator inventory explicitly refutes the edge | excluded from reachability |

Paths take the evidence tier of their **weakest** edge: `verified` (3,
provider-verified only) > `supported` (2, observed or declared) >
`inferred` (1) > `unknown` (0). "Known" reach in the terminal view means
verified; everything else is potential.

`provider-verified` can only come from `--inventory PATH` where `PATH` is
outside the scanned repository. A repository-controlled inventory, or one
inside the tree, is downgraded to `declared` with a warning. jankhunt42 does
not verify inventory signatures; it records who claimed what.

## Graph model

Nodes: `application` (the repository's code), `workload` (Kubernetes
workload, compose service, CI workflow), `identity` (service account,
`GITHUB_TOKEN`, OIDC federation, cloud deploy identity, IaC principal),
`database`, `api`, `storage`, `queue`, `external`, and `unknown` (an
unresolved target; jankhunt42 never invents a host).

Each node carries `trust_domain` (`local`, `internal`, `external`, `unknown`),
`environment` (`production`, `non-production`, `unknown`), `sensitivity`
(`public`, `internal`, `confidential`, `restricted`, `unknown`), and
`criticality` (`low`…`critical`, `unknown`). Trust domain is an attribute
rather than a node: a boundary crossing is any edge whose endpoints sit in
different known domains or environments. Sensitivity and criticality come only
from declarations (`.jankhunt42.json` `passport.assets`) or an operator
inventory, never from guessing at names; environment may be *inferred* from
tokens such as `prod`/`staging` in hostnames, namespaces, or file names. The
one exception is a credential store: Kubernetes Secrets and Azure Key Vault
are `restricted` by resource type (`classification_source: resource-type:
credentials`). Names that suggest personal, health or financial data
(`payroll`, `patient`, `ledger`, `customer`…) on a data store add a
`sensitivity_hint` attribute and the `sensitive-by-name` unknown, never a
sensitivity.

Edges: `connects`, `authenticates-as`, `reads`, `writes`, `deletes`,
`administers`, `calls`, `publishes`, `exports`, `depends-on`, each with a
`capability` (`none`, `read`, `write`, `delete`, `admin`, `unknown`). Parallel
edges are kept (the same app can have an observed `reads` and an unknown
`connects` to one database). Repeated receipts merge into one edge: duplicate
evidence never creates a second asset or inflates any count.

IDs are `kind:` plus a hash of the sanitized canonical key (credentials are
removed before hashing), so they are stable across runs, file order, and
machines. Output is sorted; with `SOURCE_DATE_EPOCH` set, repeated runs are
byte-identical (`generated_at` is the only volatile field and is excluded from
`scan_id`).

## Propagation semantics

Direction convention: `A -> B` means **A acts on B**. Blast radius walks
forward from each principal, separately per impact:

| Edge | Confidentiality | Integrity | Availability |
|---|---|---|---|
| `authenticates-as` | yes | yes | yes |
| capability `read` | yes | — | — |
| capability `write` | via `calls`/`exports`/`publishes` only | yes | — |
| capability `delete` | via `calls`/`exports`/`publishes` only | yes | yes |
| capability `admin` | yes | yes | yes |
| `connects`/`calls` with capability `unknown` | potential (≤ inferred) | potential | potential |
| `exports`/`publishes` with capability `unknown` | potential | — | — |
| `depends-on` | never | never | never |
| `refuted` | never | never | never |

Availability also lists the principals that directly use anything the
principal could disrupt (one reverse hop), because they break with it.

Each reachable asset appears once with its best tier and a deterministic
witness path (every edge on it carries receipts). Traversal is a bounded BFS
per tier, so cycles terminate; hitting `--max-depth` with admissible edges
left is reported as truncation, never as a clean result. An independent
brute-force oracle (`tests/oracle.py`) enumerates every simple path on
thousands of seeded small graphs and must agree exactly.

## Exposure class

One qualitative class per principal, and the worst across principals:
**Low**, **Moderate**, **High**, **Critical**, or **Unknown**. It is a
separate axis from the numeric Jank Score and from the passport decision.

| Class | When (any of) |
|---|---|
| Critical | verified write/delete/admin over a `critical` or `restricted` asset; verified export of sensitive data to an external destination |
| High | possible write/delete/admin over a production, high/critical, or sensitive asset; supported read of `restricted` data; a sensitive source and an external destination reachable from the same principal (co-reachability, explicitly not a data flow) |
| Moderate | any possible reach to a non-local system whose capability or classification is not established |
| Low | only local assets reached, or nothing reached with coverage (`0 observed`, not "none possible") |
| Unknown | no supported files were inspected |

Since 4.20.0 the model is `jankhunt.exposure.v2`: toxic combinations on one
principal raise the class beside those conditions, each as strong as its
weakest ingredient and firing only above unknown (details in
[impact-model.md](impact-model.md)):

| Combination | When | Class |
|---|---|---|
| `K1-OPEN-DESTRUCTION` | anyone can start the principal (an open n8n webhook, form or public chat, or a mail or Telegram trigger) and it can write, delete or administer a production, high- or critical-criticality, confidential or restricted asset | Critical |
| `K2-OPEN-READ` | anyone can start it and it can read confidential or restricted data | High |
| `K3-TRIFECTA` | an AI agent (MCP configuration or n8n AI Agent node) holds untrusted input, sensitive data and a way to act, with nothing approving the step that acts (`JH714` K3) | Critical |
| `K4-TRIFECTA-SUPERVISED` | the same with every acting step approved, when certain (`JH714` K4) | High |

Each map node records what feeds these: `entry` (level, trigger, why) on n8n
nodes, and `rule_of_two` (verdict, certainty, the parts behind each property)
on agents. Every condition is upward-closed, so adding authority, sensitivity,
criticality, evidence strength, reach, or a more open entry can never lower
the class (tested exhaustively), and the class is never below v1's. The
breadth indicator
`1 + 0.5 × (1 − e^(−(n−1)/4))`, where n is the number of distinct trust domains, is
shown for context only; it saturates at 1.5 and never blocks or lowers
anything. These are explainable heuristics, not calibrated probabilities of
compromise.

## Credential blast radius

The exposure class asks what each principal can hurt. The credential blast
radius asks the same question from the credential's side: for every
`identity` node (a managed identity, service principal, deploy identity,
`GITHUB_TOKEN`, Databricks secret, Kubernetes service account), what it
unlocks if it is misused or leaks, and which principals hold it. It walks the
same edges with the same admissibility table, starting at the identity.

Each entry (`assessment.credential_blast_radius.identities`) lists `holders`,
`unlocks` (asset, impacts, best tier, witness path), the `mutating` subset,
whether the identity is `secretless` (managed or workload identity), and flags:

| Flag | Meaning |
|---|---|
| `shared` | two or more principals hold an identity with mutating authority, so one leak or misuse reaches every holder's authority |
| `secret-store-pivot` | it can read a credential store; the secrets inside may unlock systems that are not in the graph (also the `secret-store-pivot` unknown) |
| `broad-scope` | it holds a role on a subscription, resource group, or other scope wider than the mapped assets |
| `holder-not-visible` | grants are declared for it, but nothing in the repository runs as it |

Entries are ordered by mutating reach, then total reach, then holders. The
section is informational: it never changes the exposure class, so the
monotonicity guarantee above still holds.

## Adapters

| Adapter | Reads | Emits |
|---|---|---|
| python | imports, client constructors, literal DB/queue URLs, HTTP calls (literal or URL constant), `os.environ`/`getenv`, SQL verbs in string literals, S3/Blob/queue and Key Vault secret operations, boto3 service clients, Spark/Unity Catalog tables, `dbutils.secrets`/`dbutils.fs`, Azure credentials | connects/calls/reads/writes/deletes/administers/publishes/authenticates-as |
| javascript | `require`/`import` of DB, cloud, queue, LLM SDKs; `fetch`/axios calls; `process.env`; Azure credentials | same |
| dotnet | `SqlConnection`, `UseNpgsql`, `ConnectionMultiplexer`, Azure clients and credentials, `HttpClient`, `GetConnectionString`, `Configuration[...]` | same |
| go, rust, jvm | Go imports, Rust `use`, Java/Kotlin imports of database, cloud, queue, and model SDKs; JDBC URLs; `os.Getenv`/`env::var`/`System.getenv`; SQL verbs; Azure credentials | same |
| notebook | Jupyter and Databricks `.ipynb` code cells (read by the python adapter); `%sql` cells count as `spark.sql`; other magics are skipped | same |
| config / appsettings | `.env*`, `*.properties`, `*.ini`, `*.toml`, config/settings JSON, `appsettings*.json` `ConnectionStrings` | declared endpoints (definitions for the env-var join) |
| kubernetes | workloads, `serviceAccountName`, env values, `secretKeyRef` (name only, never dereferenced), `envFrom`, Role/ClusterRole + bindings | workloads, identities, RBAC authority over the Kubernetes API and Secrets |
| compose | services, data-store images, `depends_on`, environment | workloads, data stores, dependencies |
| github-actions | `permissions:` (top-level and per job), `environment:`, cloud login actions, `secrets.*` names | workflow, `GITHUB_TOKEN` scopes, OIDC and deploy identities |
| terraform | `resource` blocks for data stores; Owner/Contributor/`roles/owner`/`Action: "*"` grants. `azurerm`/`azuread` in depth: data stores, Key Vault, Databricks, Synapse, Service Bus and AI accounts (also `data` blocks for existing ones); compute with `identity {}` blocks; user-assigned identities; `azurerm_role_assignment` (role by name, built-in GUID, or a custom `azurerm_role_definition` whose actions set the capability; scope and principal resolved by reference, including `<resource>.identity` and AKS `kubelet_identity`); Key Vault access policies | assets, workloads, managed identities, and declared grants with capabilities from the role (best effort; no HCL evaluation) |
| manifest | `requirements*.txt`, `pyproject.toml`, `package.json`, `*.csproj`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle(.kts)` | weak `inferred` evidence, only when code shows nothing for that family |
| openapi | OpenAPI 3 / Swagger 2 documents (YAML or JSON): servers and operations | **no edges**: enriches an `api`/`external` node the code already calls (`openapi_operations`), otherwise records the operations the application `exposes` |
| mcp | MCP server definitions: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.codex/config.toml` MCP tables, `opencode.json(c)`, `claude_desktop_config.json`, and any JSON with `mcpServers` | an **AI agent** principal per file (`platform: ai-agent`), `calls` to each enabled server (local process or remote endpoint), `connects` from a server to endpoints in its args/env, `authenticates-as` to credentials by name; every capability `unknown`, every edge `declared` |

The `n8n` adapter reads workflow JSON objects/arrays, including exports under
test paths: per-node workloads, inert control-flow links, credential references,
HTTP endpoints and logical data operations. Expressions, code, unknown versions
and external credential grants remain unresolved. See [n8n exports](n8n.md) for
versioned operations, bounds and comparison behavior.

The code adapters also know the stack AI app builders use: Supabase,
Firebase/Firestore, Neon/Vercel Postgres, Upstash, Turso, Airtable, and
Google Sheets clients and hosts (`*.supabase.co`, `*.firebaseio.com`,
`firestore.googleapis.com`, `*.neon.tech`, `*.upstash.io`, `*.turso.io`,
`api.airtable.com`, `sheets.googleapis.com`) are data stores; Stripe, Twilio,
SendGrid, Resend, Slack, Notion, and model APIs (OpenAI, Anthropic, Gemini,
Groq, Mistral) are external services. A `${PASSWORD}` placeholder in a
connection string's userinfo no longer hides a concrete host.

**Cloud data platforms.** Hosts identify the service: Azure SQL
(`*.database.windows.net`), Azure Database for PostgreSQL/MySQL, Cosmos DB,
Storage (blob, dfs, file, queue, table), Service Bus, Azure Cache for Redis,
Key Vault, Databricks (`*.azuredatabricks.net`, `*.cloud.databricks.com`),
Synapse, Fabric/OneLake, Data Explorer, AI Search, Azure OpenAI and AI
services; AWS RDS, Redshift and S3; BigQuery and Cloud Storage; Snowflake;
MongoDB Atlas. A per-tenant host written as a bare string
(`server_hostname="adb-1.2.azuredatabricks.net"`) is a node; a shared global
endpoint named alone is not, because lookup tables and docs name those
without connecting. JDBC URLs are parsed with their `;property=value` tail
removed.

**Spark and Unity Catalog.** `spark.read.table`, `spark.table` and
`DeltaTable.forName` read; `saveAsTable`, `insertInto` and `toTable` write,
and a write with `mode("overwrite")` counts as delete. SQL text with
three-part names (`catalog.schema.table`) in a Spark file, and also
`schema.table` or `{table}` names inside a `spark.sql(...)` literal, reads
(`FROM`/`JOIN`/`USING`), writes (`INTO`/`UPDATE`, `CREATE TABLE/VIEW`),
deletes (`DELETE FROM`, `TRUNCATE`, `DROP`, `CREATE OR REPLACE TABLE`,
`INSERT OVERWRITE`), or administers (`ALTER TABLE`). Each catalog is one
`database` node; a two-part name is the workspace's `default` catalog.
f-string names are resolved through simple string assignments (the file's
own, then a name with one value anywhere in the repository); a catalog that
stays unresolved gets its own node. `dbutils.secrets.get(scope, key)`
becomes an identity named by scope and key; the value is never read.

**Azure identity.** `DefaultAzureCredential`, `ManagedIdentityCredential`,
`WorkloadIdentityCredential` (secretless) and `ClientSecretCredential`,
`ClientCertificateCredential` and similar (secret-bearing) in Python, .NET,
JavaScript and Go become identity nodes the application `authenticates-as`.
Their role assignments are not visible in code; in Terraform they are, and
the role name sets the capability: Owner, Contributor, User Access
Administrator and `* Data Owner` administer; `* Data Contributor`, writers
and senders write; Reader, `* Data Reader`, receivers and Key Vault Secrets
User read; custom roles stay `unknown`.

The **agent blast radius** from the mcp adapter is walked like any other
principal: unknown capability counts as possibly anything, so an agent
whose database server points at a production host is High exposure. The
`agent-tool-capability` unknown records that each server decides at runtime
what its tools can do. See `references/citizen.md`.

Endpoint resolution: a code-side environment read (`DATABASE_URL`) is joined
to a repository definition of the same name (`.env.example`, compose,
Kubernetes, appsettings) as `inferred`, with the assumption that the deployed
value may differ. A read with no definition becomes an `unknown`/unresolved
node. Placeholders such as `${DB_HOST}` or `{{ .Values.host }}` stay
unresolved.

Not inspected: test paths (they do not describe the deployed principal),
documentation, `.sql` migration files, binaries, lockfiles, generated and
vendored trees, files over `--max-file-bytes`, anything beyond `--max-files`,
and git symlinks/submodules. These appear in `coverage`. Malformed YAML/JSON
is recorded as a parse failure and makes coverage `partial`.

## Egress boundary (`egress`)

A committed, structured network allowlist for an AI agent's sandbox is read
as a **declared boundary**:

- Codex `config.toml`: `features.network_proxy.domains` and
  `permissions.<name>.network.domains` (`allow` / `deny`), with typed proxy
  activation and declared profile selection. Both the Boolean feature switch
  and nested `enabled` form are recognized. A legacy `sandbox_mode` selector
  makes applicability unknown because effective precedence is not resolved.
- Claude Code `.claude/settings*.json`: `sandbox.network.allowedDomains` and
  `deniedDomains`, including optional destination ports and bracketed IPv6.
  An unqualified entry matches every port. Known protocol defaults supply a
  missing mapped port; unknown ports that affect the decision remain unassessed.
  Malformed or unsupported domain patterns make applicability unknown.
  Custom proxy ports make built-in domain-filter applicability unknown; the
  external proxy's policy is not inspected.
- OpenShell policies: every `network_policies` endpoint `host` and
  `allowed_ips` (default deny).
- Agent Substrate egress policies, and an actor template's
  `goldenEgressPolicy`: every rule's `hostnames` (default deny).

It is compared with the resolved hosts the map reaches (any principal,
including AI agents and MCP servers), in both directions, with the evidence
tier of the best path: **outside** (a reached host no allowlist admits, or
one a deny list names), **unused** (an allowed entry nothing mapped reaches;
tooling such as package registries may still need it), and **wildcards**.
Permission profiles are inventoried separately. Only the repository's declared
selection counts; inactive profiles add no permissions, and disabled or
unresolved activation is not credited.

Each tool is assessed on its own (`egress.contexts`), and one tool's allowlist
never covers another tool's reach. When every tool's selected declaration is
resolved, `egress.state` is `declared` and `egress.outside` lists each reached
destination that at least one of them does not admit, with `contexts` naming
which. Different ports on the same host remain separate; known ports are in
the optional `port` field of `outside` and `unassessed` rows and are displayed
with the host in text and HTML views.
So a repository that commits the Claude Code, Codex, OpenShell and Agent Substrate
policies from `--emit-sandbox-policy` gets one answer for all four. Two settings scopes of
the same tool (for example `.claude/settings.json` and
`.claude/settings.local.json`) merge in ways this does not model, so they make
coverage unknown.

If selection, activation, inheritance or syntax is unresolved for any tool,
`egress.state` is `unknown` and `egress.unassessed` records the reached
endpoints whose coverage is unknown. An empty `outside` list in that state is
not evidence of containment. With no allowlist committed, reach is also unknown
rather than open or closed.

The boundary fields `profile`, `selected` and `enabled` describe declaration
applicability, not runtime verification. Policies without activation switches
are assessed as declarations when selected alone. Endpoint inventory does not
model every process, port or request constraint. Effective settings and runtime
enforcement are not verified; `--redact` keeps counts and preserves unknown state.

## Redaction and safety

- Before anything is hashed, displayed, or stored, URLs lose userinfo, query,
  fragment, and path; `.NET` connection strings lose `Password`/`User ID`/keys;
  private keys, JWTs, long opaque tokens, provider token formats, and email
  addresses are removed; control and bidi characters are neutralized.
  Passwords are masked whole. Where an unquoted value ends is read from what
  separates the settings around it: in a `;`-separated string it runs to the
  `;` before the next setting, spaces included; elsewhere (a URL's query
  included) to white space. A quote ends it only when it closes the
  string literal the value is in. A quoted value runs to its closing quote
  past escaped ones. Any name ending in `password` counts (`sslpassword=`,
  `PGPASSWORD=`), and so does an upper-case environment name holding
  `SECRET`, `TOKEN`, `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `PASSWD`,
  `PASSPHRASE` or `CREDENTIALS` (`API_KEY=`, `JWT_SECRET=`); these two are
  masked in evidence and decide no finding. A URL whose slashes are escaped
  as JSON may write them (`mysql:\/\/user:...@host`, also with two or three
  backslashes before each slash) is read the same way. A
  URL's user information ends at the last `@` of its authority; in a
  database or queue URL a password may also hold `/`, `?` or `#` unescaped,
  and the host is what follows the last `@`. Go's
  `user:password@tcp(...)` form and Oracle's
  `jdbc:oracle:thin:user/password@host` are read the same way. Map and
  passport snippets also hide the user name of these forms; scan evidence
  masks passwords and secrets but still shows database user names.
- A host is kept only when it is a plain DNS name or IP address of at most 253
  characters, and a database, bucket or path name only when it is at most 128
  letters, digits, `_`, `$`, `.`, `-`, `%XX` escapes and single spaces.
  Anything else (a libpq string split at a `;` inside its password, a name
  holding other settings, a control or bidi character, an oversized value) is
  never shown: the target becomes unresolved or loses the name, the node lists
  what could not be read under `attributes.unreadable` (`host`, `name`), and
  the `unreadable-endpoint-values` unknown counts those nodes. A URL whose
  host part never read as a host (a placeholder, a wildcard, a list of hosts,
  a URL that runs into the text after it) stays a plain unresolved target, as
  before, and is not counted there. SQL
  Server's `.`, `(local)` and `(localdb)` are `localhost`; an instance name
  after a backslash, and a port or service after the host
  (`db.internal:1521/ORCL`), are not part of the host.
- The value beside a name that marks a secret is masked in evidence, and
  decides no finding. A name is read part by part, so `DB_PASS`, `smtpPass`,
  `x-api-key`, `spring.datasource.password` and `APP_KEY` all count; a name
  about a secret (`token_url`, `secret_name`, `hasKey`) and a key that is no
  secret (`primary_key`, `cache_key`) do not. The value is masked:
  - after `=`, `:` or `=>`, quoted or not, also behind a subscript
    (`config["db_pass"] = ...`), a type (`password: str = "..."`,
    `var dbPass string = "..."`), a conversion (`[]byte("...")`) or escaped
    quotes;
  - as the string after a quoted name (`setenv("DB_PASS", "...")`,
    `["--password", "..."]`), the string given to a call named for a secret
    (`setPassword("...")`), and a default written after the variable it stands
    in for (`getenv('DB_PASS') ?: '...'`, `process.env.JWT_SECRET || '...'`).
    The last two are read in a template literal too (``setPassword(`...`)``,
    after `||`, `??` or `?:`) when it holds no `${...}` and no white space;
  - in an XML element or attribute pair named for a secret
    (`<password>...</password>`, `<add key="DbPassword" value="..." />`), a
    servlet parameter written on one line
    (`<param-name>api_key</param-name><param-value>...</param-value>`), and
    where a name and its value are two settings (`name: DB_PASS value: ...`).
    In a data file a `value:` line is read with the `name:` line above it (a
    Kubernetes container's environment), up to a `;`, `|` or `&&` that white
    space follows, so a command written after the secret stays;
  - after a flag named for a secret (`--api-key ...`, `-Password '...'`), in
    a URL's query, and as a long token used as a URL's user name;
  - where a keyword or a well-known call marks it: SQL's `IDENTIFIED BY '...'`
    and `PASSWORD '...'`; what follows `Bearer` or `Basic` when it has a digit
    in it; the password argument of `mysqli_connect`, `mysql_connect`, `PDO`,
    `oci_connect`, `ftp_login`, `getConnection`, `login`, `auth`,
    `authenticate`, `setCredentials`, `SetBasicAuth`, `HTTPBasicAuth`,
    `username_pw_set`, `PSCredential`, `createHmac` and `jwt.sign`, `verify`,
    `encode` and `decode`; `auth=("user", "...")`; a `.netrc` line;
    `ConvertTo-SecureString '...'`; curl's `CURLOPT_USERPWD`; and the password
    flags of `curl` (`-u user:...`), `http` (`-a user:...`), `sshpass` and
    `docker login` (`-p ...`), `mysql` (`-p...`), `mongosh` (`-p ...`),
    `redis-cli` (`-a ...`), `sqlcmd` and `unzip` (`-P ...`), `ldapsearch`
    (`-w ...`), `smbclient` (`-U user%...`, `--user=user%...`) and `openssl`
    (`pass:...`), also with the value attached (`-Uuser%...`, `--user=...`).
    A flag belongs to the nearest command before it, in the same command: a
    `;`, `|` or `&` inside a quoted argument or after a backslash ends
    nothing, and a command word inside an earlier argument (`backup.zip`,
    `db.mongo.internal`, `$(wget ...)`, `-d '{"engine": "mysql"}'`) is passed
    over;
  - as a setting written `NAME value`: a Dockerfile's `ENV NAME value`, and
    where it opens a line of a data file (`requirepass ...`,
    `ssl_certificate_password ...;`, `db.pass ...`, and a one-word setting
    whose last word is `Password`, `Secret` or `Token`:
    `AuthLDAPBindPassword ...`). Anywhere else a value
    after a name and a space is masked only when it reads as a secret.

  In a data file (YAML, `.env`, a Dockerfile, a shell script, a Makefile,
  `.ini`, `.properties`) every unquoted value beside such a name is masked.
  In code and prose an unquoted value is masked unless it reads as code or a
  word (`token: userToken`, `password: must be longer`). Beside a bare `key`
  or `auth`, and beside a key that is no secret by its name (`cache_key`,
  `storage_key`), a value is masked only when it reads as a secret: twelve or
  more letters, digits and base64 punctuation with a letter and a digit among
  them, and not a lower-case path. A reference (`$TOKEN`, `'${key}'`, `"%s"`),
  a switch and a number of up to five digits are left alone. A quoted value
  is read once and no further than 65,536 characters, so a line of repeated
  names costs linear time.
- A default written into a shell or Compose reference is masked as far as its
  closing brace (`${POSTGRES_PASSWORD:-...}`, `${ADMIN_TOKEN:=...}`, and a
  shell's `${POSTGRES_PASSWORD-...}` under an environment-style name), also
  inside a default (`${A:-${B:-...}}`); `${NAME:?message}` and
  `${NAME:+other}` hold no value of the name's and stay as written. White
  space inside a reference does not end a URL, so the password of
  `user:${DB_PASSWORD:?set it}@host` is read whole. The user name of a URL is
  no setting: in `https://token:...@host` what follows the colon is the URL's
  password, masked as far as the `@`.
- A token in a format `JH101` reports is masked wherever it stands on a line,
  also directly against another letter, a digit or an underscore
  (`fooAKIA...`, `xghp_...`, `ghp_..._old`) and when it ends in `-`: the mask
  reads every such format as the rule does. The other token formats are
  masked at the edge of a word. The body of a private key written on its
  header's line (`-----BEGIN PRIVATE KEY-----\nMIIE...`, or in a literal of
  its own after the header's) is masked when it holds key material.
- A map snippet shows no host for a URL when a mask has taken the rest of its
  authority, its `@` included: what stands before the mask may be a user
  name.
- Masking a line takes time in step with its length. A name has at most 16
  parts before the word that marks it (`MY_APP_DB_PASSWORD` has three), in the
  mask and in `JH101`: without that limit a line of parts joined by `-` or
  `_` was read again from every part.
- Not covered. Evidence is the source line with the values this tool
  recognises masked: a name, a flag, a command or a token format has to mark
  a value. It still shows:
  - database user names, in scan evidence;
  - a secret that nothing marks: an argument of a call or a command that is
    not one of those above (`connect(host, user, "...")`,
    `htpasswd -b file user ...`, `tool -p ...`), and a value alone on its
    line with no name on the line above;
  - an unquoted value of letters only beside a lower-case or mixed-case name,
    in code or prose (a data file masks it);
  - beside a bare `key` or `auth`, or a key that is no secret by its name, a
    value that does not read as a secret;
  - a quoted value that starts like a reference (`'$x'`, `"{{ x }}"`, `"%s"`,
    `"<token>"`): it is read as one even where the file's own rules make it
    a literal (single quotes in a shell script);
  - a value beside a name written as several words (`pass phrase: ...`);
  - a value beside a name longer than 256 characters (a name is read up to
    that length; until 4.23.2 it was 64, which real Spring property names
    pass);
  - under a name whose value is a list, a tuple, a set or a mapping written
    on the line: an item or a value that does not read as a secret (fewer
    than twelve characters, no digit, or white space in it), an item of a
    list that is a call or an expression (`api_key = [f("...")]`,
    `["..." + x]`), an unquoted item of a list outside a data file, and
    anything in a list longer than 400 characters;
  - the default of a reference when it is shorter than four characters, or
    a number (`${DB_PASS:0:8}` is a shell's offset and length), and the
    default of a template that is not a quoted literal;
  - the rest of an unquoted value that has a space in it, outside a
    `;`-separated string;
  - a value that continues on the next line (a YAML block, the body of a
    key);
  - in map and passport snippets: a Kubernetes `value:` line (it is not
    read with the line above it there);
  - a token written directly against another letter, digit or underscore
    when its format is reported only at the edge of a word (npm, Hugging
    Face, Groq, SendGrid, DigitalOcean, Shopify, Sentry, CircleCI, Doppler,
    Shippo, Brevo and Postman tokens, a JSON web token), or when it is too
    short to be reported.

  Map and passport snippets are read as source lines, like scan evidence. A
  label or a name the tool writes itself (a host, a credential's name) is not:
  what follows its colon is what the thing is called.

  A value in one of these places is still masked when it has a known token
  format. A connection string that is invalid under its own format can still
  be read in the wrong place (a quoted value with an unescaped quote of the
  same kind inside it; a database URL whose password holds a `/` and then
  `?name=`). An unquoted secret on a YAML, `.env`, Dockerfile or shell line is
  not reported as a finding of its own unless it has a known token format:
  such a line reaches a report when another finding is on it.

  Scan time is not covered either. A line of hundreds of thousands of
  characters made of one piece repeated can still take minutes to scan:
  `exec(` or `SELECT ... FROM` in any code file, `curl` in a shell script,
  `a/` in a JavaScript or TypeScript file, `name.call(` in a C# file. Four
  rule patterns (in `JH104`, `JH105` and `JH111`) and two language checks
  read such a line again from every repeat, so time grows with the square of
  its length. Give a scan of code you do not trust a time limit.
- Allowlist entries from a repository's own sandbox settings are shown in
  `egress` with control and bidi characters neutralized and at most 300
  characters long; matching uses them as written.
- `--redact` (shareable): ordinal pseudonyms for every node, edge, and receipt;
  labels reduced to engine + ordinal; snippets and hashes dropped; repository
  name replaced. The graph itself is sensitive architecture: share the
  redacted form.
- The HTML explorer is one file with a `default-src 'none'` Content-Security-
  Policy: no network, fonts, or CDNs. Data is embedded as escaped JSON and
  rendered with `textContent` only.
- Paths in every artifact are relative to the scan root; absolute paths, home
  directories, and usernames are not emitted.

## `--base` graph delta

`map --base REF` builds both graphs from **committed git objects** (`REF` and
`HEAD`) via `git ls-tree`/`cat-file`; dirty or untracked files never leak in
(a warning says so). Declarations are read from each revision's own
`.jankhunt42.json`. The `delta` reports added/removed nodes and edges,
permission escalations and reductions grouped by source/target/identity,
newly reachable (and newly reachable sensitive) assets per principal and
impact, added/removed trust-boundary crossings, exposure change, and coverage
regression. A removed edge whose evidence file was skipped on the head side is
`not-observed`, not `removed`.

## Code-to-workload bindings

By default jankhunt42 does not guess which workload runs the repository code. Declare it instead:

```json
{"passport": {"bindings": [{"workload": "Deployment payments-prod/payments-api"}]}}
```

A binding adds two `declared` edges. The workload `authenticates-as` the application, so its blast radius includes everything the code reaches. The application `authenticates-as` each of the workload's identities, so the code inherits its RBAC paths. The `code-to-workload-binding` unknown then disappears. A binding that matches nothing produces a warning.

## Path strength (operator-weighted, optional)

A trusted operator inventory may weight a grant with `"attenuation": 0.0-1.0`. Repository inventories are ignored, with a warning. When any edge carries a weight, each reachable asset also gets `strength` and `strength_path`. This is the maximum product of weights over admissible paths within `--max-depth`, computed by exact bounded dynamic programming and checked against a brute-force oracle. Unweighted edges count as 1.0, and 0 removes an edge.

Strength orders presentation only. It is **not a probability**, and it never changes the exposure class or any passport rule.

## Inventory file (`--inventory`)

```json
{
  "schema_version": "jankhunt.inventory.v1",
  "assets": [
    {"match": "ledger-db", "sensitivity": "restricted", "criticality": "critical", "environment": "production"}
  ],
  "grants": [
    {"principal": "payments-api", "target": "ledger-db", "capability": "write", "verification": "provider-verified"},
    {"principal": "demo-app", "target": "analytics-vendor", "target_kind": "external",
     "target_trust_domain": "external", "kind": "exports", "capability": "write", "data_sensitivity": "confidential",
     "verification": "provider-verified"}
  ],
  "refute": [{"principal": "demo-app", "target": "redis cache"}]
}
```

`match`, `principal`, and `target` match a node ID exactly or a display-label
substring, engine, or kind (case-insensitive). Unmatched entries are warnings.
Operator classifications override repository declarations; repository
declarations never override operator ones. `refute` applies only to a trusted
inventory.

## Limitations

- Static text only: no data-flow analysis, no evaluation of Helm/Kustomize/
  HCL/variables, no runtime reachability, firewall, or IAM evaluation.
  Helm and Go templates (YAML with `{{ ... }}` under `templates/` or
  `charts/`) are listed as the `unrendered-templates` unknown rather than
  failing to parse: render them (`helm template`) and map the output to see
  what they define.
- The YAML reader is a bounded subset: block mappings and sequences, flow
  collections (also across lines), block scalars, and `---` documents.
  Anchors and aliases are kept as text. `appsettings*.json` may carry
  comments and trailing commas, as .NET allows.
- Effective privileges cannot be proven from a connection string or an SQL
  verb; they are labeled as possibilities until an operator inventory says
  otherwise.
- Terraform is read block by block: modules, variables, `count`/`for_each`,
  inherited role assignments, conditions, and deny assignments are not
  evaluated. A principal given as a variable becomes an `azure principal`
  node with no visible holder.
- Spark tables are grouped by catalog, not by table. Notebook evidence line
  numbers count the notebook's joined code cells, not the JSON file's lines.
- Which workload runs the repository code is not inferred; declare it with a
  `passport.bindings` entry.
- Logical databases on one server are one node (`databases` attribute); a
  different host or environment is a different node.
- Monorepos map as one `application` node.
- MCP servers are mapped from their definitions only: the tools a server
  exposes, and what they do, are not visible statically. A server that is
  defined but never enabled in the user's client still appears.
- Adapter precision and recall are measured only on the synthetic fixtures in
  `tests/` and on the repository's own hand-maintained self-map ground truth;
  no broader accuracy claim is made.
