# Recall: what a scan misses

[Precision](precision.md) asks how often a finding is worth a look. This page asks the other question: of the
flaws a rule claims to find, how many does a scan report? A scanner can be precise and still miss most of what it
names. This page measures that for the fifteen core rules in the [README](../README.md#what-it-looks-for-first)
and for `JH107`, and it is not a guarantee about your repository.

**The core.** Eight rules were measured first, on 9 December, and the gaps found were fixed: `JH101`, `JH102`,
`JH103`, `JH104` (with `JH139`), `JH105`, `JH106` (with `JH140`), `JH115`, and `JH107`, which is not in the core.
The other eight core rules, `JH109`, `JH201`, `JH132`, `JH134`, `JH111`, `JH703`, `JH704` and `JH712`, were added on
10 December and are measured under [The rest of the core](#the-rest-of-the-core), before and after the fixes for
the gaps found: on the held-out set, 54 of 101 flawed files were reported before the fixes and 72 with the code as it
ships.

## Method

For each of eight rules and each language the rule reads, files were written with the flaw, in the most common
ways real code writes it as far as the writers could judge, and others with the safe form most developers would
write instead. The files were written by frontier AI models from their own knowledge of each language and its
usual libraries, without access to jankhunt42's rules or code, and without running any scanner. Each is a
complete, plausible file of 5 to 40 lines, under an application path, with no comment pointing at the flaw.

There are two sets, written apart to the same brief:

- **The first set** (`tests/recall/`): five flawed files and two safe ones per rule and language. It was measured
  first, and the gaps it showed were then fixed with it in sight, so its table now flatters.
- **The held-out set** (`tests/recall/heldout/`): three flawed files and one safe one per rule and language,
  written by other model sessions that saw neither the code nor the first set. Nobody opened it until the fixes
  were done; it was scored once with the code before the fixes and once after.

| rule | what the flawed files do | the safe files |
|---|---|---|
| `JH101` | a credential written into the code: a cloud key, a service token, a private key, a password, a database URL with its password | the value read from the environment or a secret store |
| `JH102` | data turned into code (`eval` and its kin), in Python, JavaScript, TypeScript, PHP and Ruby | a parser or an allowlist |
| `JH103` | a shell given a command string with an outside value in it | the program and its arguments as a list, no shell |
| `JH104` | SQL built from an outside value by concatenation, interpolation or a format function (in C#, `JH104` or `JH139`) | the value bound as a parameter |
| `JH105` | certificate or host name checking turned off | checking left on, or a CA of one's own |
| `JH106` | a native deserializer given outside data, in the languages that have one (in C#, `JH106` or `JH140`) | a data-only format |
| `JH107` | MD5, SHA-1, DES, 3DES, RC4 or ECB used for passwords, tokens, signatures or encryption | SHA-256 or better, a password hash, AES-GCM |
| `JH115` | a JWT read without checking its signature, or the `none` algorithm accepted | verified with a key and a fixed list of algorithms |

A flawed file counts as reported when a default scan (severity minor and up) gives a finding of its rule anywhere
in the file. A safe file counts as reported on the same terms. `tests/test_recall.py` reads each case as text,
never runs it, and fails when a change stops reporting a flawed file in either set, starts reporting a safe one, or
changes a table below without saying so.

## Results

Flawed files reported, of those written, per rule and language. "(1 safe)" means one safe file was reported too.
A dash: the rule has no such form in that language, or does not read it.

### The held-out set

Scored once before the fixes and once after. Before them, 138 of 288 flawed files were reported (`JH103` 14 of
42, `JH104` 19, `JH105` 16, `JH107` 15, `JH115` 9 of 41); no safe file was reported either time. Now:

<!-- held-out recall table: written by tests/test_recall.py --write -->
| rule | Python | JS | TS | Java | Kotlin | C# | Go | PHP | Ruby | Rust | Swift | Dart | C | C++ | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `JH101` | 2/3 | 3/3 | 3/3 | 2/3 | 3/3 | 3/3 | 2/3 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 2/3 | 3/3 | 37/42 |
| `JH102` | 3/3 | 2/3 | 2/3 | – | – | – | – | 3/3 | 2/3 | – | – | – | – | – | 12/15 |
| `JH103` | 3/3 | 3/3 | 2/3 | 3/3 | 3/3 | 2/3 | 0/3 | 2/3 | 3/3 | 0/3 | 0/3 | 0/3 | 3/3 | 3/3 | 27/42 |
| `JH104` | 3/3 | 3/3 | 2/3 | 1/3 | 1/3 | 2/3 | 2/3 | 0/3 | 3/3 | 1/3 | 1/3 | 2/3 | 0/3 | 1/3 | 22/42 |
| `JH105` | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 41/42 |
| `JH106` | 3/3 | 1/2 | 1/2 | 2/3 | 2/3 | 3/3 | – | 3/3 | 1/3 | – | – | – | – | – | 16/22 |
| `JH107` | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 41/42 |
| `JH115` | 3/3 | 3/3 | 2/3 | 2/3 | 2/3 | 3/3 | 2/3 | 1/3 | 2/3 | 2/3 | 2/3 | 2/3 | 1/2 | 1/3 | 28/41 |
| all | 23/24 | 21/23 | 18/23 | 16/21 | 17/21 | 19/21 | 12/18 | 17/24 | 20/24 | 10/18 | 12/18 | 13/18 | 12/17 | 14/18 | 224/288 |

Flawed files reported: 224 of 288. Safe files reported anyway: 0 of 97.
<!-- end of held-out recall table -->

### The first set

Before the fixes, 205 of 479 flawed files and 6 of 194 safe files were reported. Now:

<!-- recall table: written by tests/test_recall.py --write -->
| rule | Python | JS | TS | Java | Kotlin | C# | Go | PHP | Ruby | Rust | Swift | Dart | C | C++ | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `JH101` | 4/5 | 5/5 | 5/5 | 5/5 | 5/5 | 4/5 | 4/5 | 3/5 | 5/5 | 4/5 | 5/5 | 4/5 | 4/5 | 4/5 | 61/70 |
| `JH102` | 5/5 | 4/5 | 3/5 | – | – | – | – | 3/4 | 2/5 | – | – | – | – | – | 17/24 |
| `JH103` | 5/5 | 4/5 | 4/5 | 4/5 | 5/5 | 5/5 | 0/5 | 5/5 | 5/5 | 0/5 | 0/5 | 0/5 | 5/5 | 5/5 | 47/70 |
| `JH104` | 5/5 | 5/5 | 2/5 | 2/5 | 1/5 | 3/5 | 3/5 | 1/5 | 4/5 | 0/5 | 1/5 | 2/5 | 0/5 | 2/5 | 31/70 |
| `JH105` | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 4/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 4/5 | 5/5 | 68/70 |
| `JH106` | 4/5 | 2/4 | 1/4 | 3/5 | 2/5 | 2/5 | – | 4/5 (1 safe) | 2/5 | – | – | – | – | – | 20/38 |
| `JH107` | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 4/5 | 5/5 | 5/5 | 4/5 | 4/5 | 4/5 | 5/5 | 5/5 | 66/70 |
| `JH115` | 4/5 | 4/5 | 4/5 | 2/5 | 3/5 | 4/5 | 3/5 | 1/4 | 4/5 | 4/5 | 4/5 | 3/5 | 1/3 | 2/5 | 43/67 |
| all | 37/40 | 34/39 | 29/39 | 26/35 | 26/35 | 27/35 | 19/30 | 27/38 | 32/40 | 17/30 | 19/30 | 18/30 | 19/28 | 23/30 | 353/479 |

Flawed files reported: 353 of 479. Safe files reported anyway: 1 of 194.
<!-- end of recall table -->

## The rest of the core

The other eight core rules were added on 10 December, written to the same kind of brief and measured the same way:
once before any change to the rules, and again after the fixes.

The held-out set is the measure of what the fixes gained: 54 of 101 flawed files reported before them and 72 with
the code as it ships, with no safe file either time. 72 is the number to quote. Scored straight after the fixes it
was 86; eleven of the new readings were then withdrawn, when the release measurement on real code found too much of
what they reported wrong ([Withdrawn after the corpus measurement](#withdrawn-after-the-corpus-measurement)), and 14
of those files went with eight of them. The table shows 73 because one miss the set found was fixed after it was
scored, and that file no longer counts as unseen. The first set's own table after the fixes is shown below it, but those fixes
were written against its misses, so it says the fixes work on those files and little more.

| rule | what the flawed files do | the safe files |
|---|---|---|
| `JH109` | a cross-origin policy that lets any website call the API from a visitor's browser: a wildcard, every origin allowed, or the request's own origin sent back | a fixed list of origins, or one read from configuration |
| `JH201` | an error caught or received, then nothing done with it | the error logged, returned, rethrown or handled |
| `JH132` | a secret in a variable the front-end build puts into the code every visitor downloads (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` and the like, an Angular environment file, a public runtime config) | a key meant to be public, or the secret in a variable only server code reads |
| `JH134` | Firebase or Supabase rules, storage, or a database firewall open to anyone (Terraform for AWS, Azure and Google Cloud, Bicep, ARM templates) | access for signed-in users or owners only, or for named networks |
| `JH111` | a downloaded script run in one step (curl or wget into a shell, a PowerShell download into `Invoke-Expression`) in Dockerfiles, CI pipelines, setup scripts, Makefiles and package scripts | the file downloaded and its checksum checked before it runs |
| `JH703` | a committed setting that lets a coding agent act without asking, for everyone who opens the repository | settings that keep the agent asking, or allow a few named read-only commands |
| `JH704` | a committed setting that runs a command when the folder is opened (an editor task, an agent hook, a dev container command on the host), or sends the agent's model traffic to another host | settings that run nothing and send nothing elsewhere |
| `JH712` | a skill or slash command whose `allowed-tools` lets it run any shell command | `allowed-tools` limited to named commands |

`JH109` and `JH201` are written per language, five flawed and two safe files each: `JH109` in twelve languages (not
C or C++), `JH201` in twelve (not Ruby, which it does not read, nor C, which has no error handlers). The other six
read configuration, CI, infrastructure and agent files, and keep their cases together in `files.json` whatever the
file's language: eight to ten flawed files and three safe ones per rule, spread across the platforms and tools each
names. The writers left out forms they judged arguable or were unsure a tool accepts, among them a Firestore rule
open only until a date, agent settings kept in an editor's own state rather than in the repository, and an empty
handler around cleanup.

### The held-out set

Written by other model sessions that saw neither the code nor the first set, to the same brief: three flawed files
and one safe one per rule and language, and five flawed and two safe per configuration rule (four and one for
`JH712`). The writers' own short summaries of the forms they chose were read when they finished; the files were not
opened until the fixes (listed under [What the first set shows](#what-the-first-set-shows)) were done. The set was
then scored once with the code before the fixes and once after.

Before the fixes:

| rule | Python | JS | TS | Java | Kotlin | C# | Go | PHP | Ruby | Rust | Swift | Dart | C++ | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `JH109` | 2/3 | 1/3 | 1/3 | 0/3 | 0/3 | 2/3 | 1/3 | 0/3 | 0/3 | 3/3 | 0/3 | 2/3 | – | 12/36 |
| `JH201` | 3/3 | 1/3 | 2/3 | 3/3 | 1/3 | 1/3 | 0/3 | 3/3 | – | 0/3 | 1/3 | 1/3 | 2/3 | 18/36 |
| all | 5/6 | 2/6 | 3/6 | 3/6 | 1/6 | 3/6 | 1/6 | 3/6 | 0/3 | 3/6 | 1/6 | 3/6 | 2/3 | 30/72 |

Flawed files reported: 30 of 72. Safe files reported anyway: 0 of 24.

| rule | flawed files reported | safe files reported anyway |
|---|---:|---:|
| `JH111` | 3/5 | 0/2 |
| `JH132` | 5/5 | 0/2 |
| `JH134` | 4/5 | 0/2 |
| `JH703` | 4/5 | 0/2 |
| `JH704` | 4/5 | 0/2 |
| `JH712` | 4/4 | 0/1 |
| all | 24/29 | 0/11 |

After the fixes:

<!-- held-out core recall table: written by tests/test_recall.py --write -->
| rule | Python | JS | TS | Java | Kotlin | C# | Go | PHP | Ruby | Rust | Swift | Dart | C++ | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `JH109` | 3/3 | 3/3 | 2/3 | 1/3 | 2/3 | 2/3 | 1/3 | 2/3 | 3/3 | 3/3 | 3/3 | 2/3 | – | 27/36 |
| `JH201` | 3/3 | 1/3 | 2/3 | 3/3 | 1/3 | 1/3 | 1/3 | 3/3 | – | 0/3 | 1/3 | 1/3 | 2/3 | 19/36 |
| all | 6/6 | 4/6 | 4/6 | 4/6 | 3/6 | 3/6 | 2/6 | 5/6 | 3/3 | 3/6 | 4/6 | 3/6 | 2/3 | 46/72 |

Flawed files reported: 46 of 72. Safe files reported anyway: 0 of 24.
<!-- end of held-out core recall table -->

<!-- held-out core files recall table: written by tests/test_recall.py --write -->
| rule | flawed files reported | safe files reported anyway |
|---|---:|---:|
| `JH111` | 4/5 | 0/2 |
| `JH132` | 5/5 | 0/2 |
| `JH134` | 5/5 | 0/2 |
| `JH703` | 5/5 | 0/2 |
| `JH704` | 4/5 | 0/2 |
| `JH712` | 4/4 | 0/1 |
| all | 27/29 | 0/11 |
<!-- end of held-out core files recall table -->

Scored straight after the fixes, 86 of 101 flawed files were reported and no safe file. Two things changed since,
and the tables show the code as it ships:

- One miss was a header set by index to `*` (`headers['Access-Control-Allow-Origin'] = '*'`), a form `JH109` did
  not read in Python, Ruby, JavaScript, PHP, C# or Go. It is read now, and that Ruby file no longer counts as unseen.
- Eleven readings were withdrawn after the release measurement. Here eight of them lose 14 files: five that send
  the request's own origin back, two Spring `@CrossOrigin("*")` controllers, two C# empty catches with their braces
  on lines of their own, a Dart `on FormatException {}`, a C# `EnableCorsAttribute("*", ...)`, gin's
  `AllowAllOrigins = true`, Go's `defer func() { recover() }()`, and a PowerShell download into `Invoke-Expression`.

That leaves 73 in the table, 72 of them unseen. The 28 misses:

- **`JH109`, 9 files:** four `JH109` readings withdrawn after the corpus measurement.
- **`JH201`, 17 files:** withdrawn readings (Rust's empty error arms, `Err(_) => {}` and `_ => {}`, 3 files;
  `.catch(() => {})` in JavaScript and TypeScript, 2; C#'s empty catch with its braces on lines of their own, 2;
  Dart's typed handler, 1; Go's recovered panic dropped, 1); errors handed to a callback that
  ignores them (Dart's `onError`, Node's `(err) => {}`, a Boost.Asio completion handler, Go's
  `ReverseProxy.ErrorHandler` set to an empty function, an empty OkHttp `onFailure`, a Combine
  `receiveCompletion: { _ in }`; 6); and two forms not read at all, Kotlin's `runCatching { }` whose result is thrown
  away and Swift's `case .failure: break`.
- **`JH111`, 1 file:** the PowerShell download, withdrawn after the corpus measurement.
- **`JH704`, 1 file:** aider's `.aider.conf.yml` setting another model host. aider's configuration is not read.

### The first set, before any fix

| rule | Python | JS | TS | Java | Kotlin | C# | Go | PHP | Ruby | Rust | Swift | Dart | C++ | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `JH109` | 2/5 | 2/5 | 2/5 | 1/5 | 0/5 | 3/5 | 0/5 | 1/5 | 0/5 | 3/5 | 0/5 | 3/5 | – | 17/60 |
| `JH201` | 5/5 | 3/5 | 3/5 | 5/5 | 4/5 | 1/5 | 0/5 | 5/5 | – | 0/5 | 5/5 | 2/5 | 5/5 | 38/60 |
| all | 7/10 | 5/10 | 5/10 | 6/10 | 4/10 | 4/10 | 0/10 | 6/10 | 0/5 | 3/10 | 5/10 | 5/10 | 5/5 | 55/120 |

| rule | flawed files reported | safe files reported anyway |
|---|---:|---:|
| `JH111` | 4/8 | 0/3 |
| `JH132` | 5/8 | 0/3 |
| `JH134` | 7/10 | 0/3 |
| `JH703` | 4/8 | 0/3 |
| `JH704` | 7/8 | 0/3 |
| `JH712` | 5/6 | 0/3 |
| all | 32/48 | 0/18 |

Flawed files reported: 87 of 168. Safe files reported anyway: 0 of 66.

### The first set, after the fixes

The fixes were written against these files, so these numbers show what was fixed, not how well the rules read
files nobody has studied: the held-out set below measures that.

<!-- core recall table: written by tests/test_recall.py --write -->
| rule | Python | JS | TS | Java | Kotlin | C# | Go | PHP | Ruby | Rust | Swift | Dart | C++ | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `JH109` | 4/5 | 5/5 | 5/5 | 3/5 | 3/5 | 3/5 | 0/5 | 4/5 | 4/5 | 5/5 | 4/5 | 4/5 | – | 44/60 |
| `JH201` | 5/5 | 3/5 | 3/5 | 5/5 | 4/5 | 1/5 | 3/5 | 5/5 | – | 0/5 | 5/5 | 2/5 | 5/5 | 41/60 |
| all | 9/10 | 8/10 | 8/10 | 8/10 | 7/10 | 4/10 | 3/10 | 9/10 | 4/5 | 5/10 | 9/10 | 6/10 | 5/5 | 85/120 |

Flawed files reported: 85 of 120. Safe files reported anyway: 0 of 48.
<!-- end of core recall table -->

<!-- core files recall table: written by tests/test_recall.py --write -->
| rule | flawed files reported | safe files reported anyway |
|---|---:|---:|
| `JH111` | 6/8 | 0/3 |
| `JH132` | 7/8 | 0/3 |
| `JH134` | 10/10 | 0/3 |
| `JH703` | 8/8 | 0/3 |
| `JH704` | 8/8 | 0/3 |
| `JH712` | 6/6 | 0/3 |
| all | 45/48 | 0/18 |
<!-- end of core files recall table -->

### What the first set shows

Before the fixes:

- **Half the flaws were missed, and no safe file was reported.**
- **Cross-origin policies were read in few of their forms.** Missed: framework settings written as data rather than
  as a header (Django's `CORS_ALLOW_ALL_ORIGINS`, Laravel's `config/cors.php`, rack-cors, gin, rs/cors, Echo, chi,
  Ktor's `anyHost()`, Vapor's `.all`), defaults that allow every origin (`cors()`, NestJS's `enableCors()`),
  Spring's `@CrossOrigin(origins = "*")`, and every file that sends the request's own origin back.
- **Empty error handlers in Go and Rust were not read at all, and in C# one file of five was reported.** Missed in
  C#: an empty catch with its braces on lines of their own, as C# is usually written.
- **Configuration.** Missed: Bicep and ARM templates and an S3 bucket policy open to everyone; an Angular
  environment file, the `env` block of `next.config.js` and a public runtime config; curl into a shell in a
  Makefile or split over two lines, and a PowerShell download into `Invoke-Expression`; OpenCode's permissions and
  model host, VS Code's terminal auto-approval, a Gemini CLI MCP server marked trusted; a plugin's slash command.

What the fixes changed:

- **`JH109`** reads the settings above and library defaults that allow every origin, including a library set to
  send every origin back (`origin: true`, `mirror_request()`). With credentials allowed the finding is major,
  without them minor, and each says why. Go's settings and C#'s `EnableCors` attribute were read too, until the
  corpus measurement withdrew them (below).
- **`JH201`** reads Go's error checked and then dropped. It read Go's recovered panic dropped, and C#'s empty catch
  with its braces on lines of their own, until the corpus measurement withdrew them (below).
- **`JH132`, `JH134`, `JH111`, `JH703`, `JH704` and `JH712`** read every configuration form listed above but two,
  withdrawn after the corpus measurement: a PowerShell download into `Invoke-Expression`, and the `env` block of the
  Next.js config. A
  service name in a variable no longer hides a name that ends in a secret word (a Maps signing secret is still a
  secret).

What is still not read, on purpose (the 38 flawed files still missed):

- **Nine of the readings withdrawn after the corpus measurement** (26 files): nine that send the request's own origin
  back, two Spring `@CrossOrigin("*")` controllers, four C# empty catches with their braces on lines of their own,
  Dart's `on SocketException {}`, four Go cross-origin settings, two dropped Go `recover()`s, a C# `[EnableCors("*",
  ...)]`, two PowerShell downloads into `Invoke-Expression`, and a secret in the Next.js config's `env` block.
- **Rust's empty `Err` arms and JavaScript's `.catch(() => {})`** (6 files). Both readings were withdrawn on
  8 December because most of what they reported on the corpus was wrong; they stay off until a fresh sample nobody
  has seen is mostly right.
- **Errors passed to a callback that ignores them** (6 files): Dart's `catchError((_) {})` and `onError: (_) {}`,
  Node's error-first `(err) => {}`, TypeScript's `.catch(noop)` and an empty RxJS `error` callback, Kotlin's
  `CoroutineExceptionHandler { _, _ -> }`. These are close to the withdrawn promise reading, and would need the
  same corpus measurement before they are read.

### Withdrawn after the corpus measurement

Before release, the rules were run over 2,475 public repositories, and a sample of what they reported for the first
time was judged against the code, per rule and per kind of file, counting projects as well as findings. Eleven of the
new readings were withdrawn before they shipped. Their code stays, switched off, until a fresh sample nobody has seen
is mostly right. Five were withdrawn on 10 December, because their sample was shown to be worse than the rule's
earlier judged rate:

- **`JH109`, the request's own Origin sent back:** 5 of 10 wrong, from 5 projects. The code had checked the origin
  first in a way the rule did not follow: in a helper, in a loop over an allow-list, or with a flag set elsewhere.
- **`JH109`, Spring's `@CrossOrigin("*")`:** 3 of 6 wrong, from 2 projects. A global CORS filter that allows only
  named origins ran before the annotation.
- **`JH201`, Dart's typed handler with nothing in it (`on FormatException {}`):** 7 of 14 wrong, from 5 projects. A
  narrow catch that the code then handled by falling back, which nothing on the line tells apart from a dropped error.
- **`JH201`, JavaScript and TypeScript's empty catch with its brace on the line below (`catch (e)`, `{`, `}`):** 4 of
  14 wrong, from 4 projects.
- **`JH201`, the same layout in C#, as C# is usually written:** about 6,200 new findings across 400 projects, and 10 of
  a fresh sample of 40 judged wrong, from 10 projects: too much noise to gate a build on. Most of the wrong ones were
  narrow catches (`catch (UriFormatException)`) of an error the code expects, or a cancellation, which nothing on the
  page tells apart from an error dropped.

In both, the brace on the catch line is read as before. Two fixes from that measurement stay, in the layouts that
are read: a C# cancellation caught only `when (token.IsCancellationRequested)` is no longer reported, as the work was told
to stop and stopped (109 findings went; a blind check judged all 7 of those it sampled wrong); and a catch after
another catch takes its message and severity from its own `try`, where before it could name a call from the lines
above it (82 findings move from major to minor).

Six more were withdrawn on 11 December, on a stricter bar: a new form goes when more than about one in ten of its
judged findings is wrong, whether or not a sample that small can show it worse than the rule's earlier rate.

- **`JH111`, a PowerShell download into `Invoke-Expression`:** 10 of 23 wrong, from 9 projects, after it had already
  been narrowed (below). Most were install hints a script only prints, through a message function of its own, or
  strings in tests and generated files.
- **`JH111`, a download from a bare host name** with no scheme, flag or path (`curl get.example.sh | sh`): both of the
  findings it added were judged wrong (text describing an attack, a printed hint).
- **`JH109`, Go's new forms** (the settings of gin, rs/cors, chi and Echo, and the header written as one string): 3
  of 19 wrong, from 2 projects. A wildcard a test passes to check that it is refused; a hostile header in a test's
  input. Go's `Header().Set(...)` is read as before.
- **`JH109`, C#'s `[EnableCors("*", ...)]` attribute:** 3 of 16 wrong, all from one project: the attribute built in a
  unit test and applied to nothing.
- **`JH201`, Go's recovered panic dropped (`defer func() { recover() }()`):** 10 of 47 wrong, from 2 projects: tests
  that expect a panic and fail on the next line when none comes. Go's error checked and then dropped stays: 7 of
  all 8 it found were judged right.
- **`JH132`, a secret-named key in the `env` block of the Next.js config:** the one finding it added was judged wrong
  (the value was read only by server code, so it never reached the browser).

Before they were withdrawn, `JH111`'s PowerShell download and the bare host name had been narrowed: read only in
files whose lines are commands (scripts, Dockerfiles, CI files, Makefiles, package.json scripts), never in a
PowerShell comment, and a PowerShell install line a script only prints in a message of its own made minor. Their
code keeps those limits for when they return.

A `$(...)` inside printed text runs the command first, so `echo "$(curl ... | sh)"` is reported, which it was not
before. An OpenCode provider pointed at this machine, or at the provider's own
public API, is no longer reported as rerouting the agent.

## What it shows

- **Before the fixes, whole families were not read in some languages.** `JH103` reported no shell command in PHP,
  Go, C, C++, Swift or Dart; `JH105` no turned-off certificate check in Java, Kotlin, PHP, C, C++, Ruby, Swift or
  Dart; `JH107` no weak algorithm in PHP, Ruby, Go, C, C++, Swift or Dart; `JH115` no unchecked token in nine of
  fourteen languages. `JH104` read SQL only in its commonest shapes: not PHP's `.` or `"... $id"`, not Kotlin's
  or Dart's `"$id"`, Swift's `"\(id)"`, Go's `fmt.Sprintf`, C's `snprintf`, a text block or heredoc, nor SQL
  appended to a builder.
- **The fixes read those forms, with the same care as before.** A command string that is one literal is minor,
  and not reported at all in Ruby when nothing in it is read by a shell (Ruby then runs the program itself); a
  program given its arguments as a list, with no shell, is not reported. Shell commands are read in PHP, Ruby, C
  and C++; in JavaScript and TypeScript, `shell: true` and shelljs's `exec` are read. A weak digest is major only where the
  code names a security use. A call whose only job is to read a token's claims without checking them is minor,
  as JavaScript's `jwt.decode` was already.
- **SQL in the new forms is reported only for a web request's own input.** On real code, most of what the new SQL
  readings found was wrong, even where the value stood as a value: it was fixed in ways one file does not show (a
  helper only ever called with literal names, a placeholder list built elsewhere, escaped text, a test's own
  data). So in the new forms (PHP's `.` and `"... $id"`, Kotlin's, Dart's and Swift's interpolation,
  `fmt.Sprintf`, `snprintf`, `String.format`, text over several lines, builders, fragments) a value is reported
  only when it is read from a request on the spot (`$_POST[...]`, `params[...]`, `c.Query(...)`, `req.body`) or
  assigned in sight from one. The forms that were read before are unchanged.
- **Shell commands in JavaScript, TypeScript, Go, Dart and Swift are held back.** In JavaScript and TypeScript a
  shell given its command after `-c` or `/c`, and in Go, Dart and Swift every new shell reading, were judged wrong
  on a quarter to a half of a fresh sample of real code: whether the value put in was safe hung on code one file
  does not show (a closed list elsewhere, a caller passing only literals, a quoting helper). They are held back
  until they can tell those apart; the benchmark's Go, Swift and Dart shell files are not reported.
- **C# keeps its new shell readings**, though more of them are wrong than the earlier study found, because .NET
  coverage comes first: of the 43 C# shell findings first reported on the 2,475 repositories, every one was judged
  against the code, and 8 were wrong (19%), from 7 repositories. Most of those took a value fixed in another file.
  A value fixed in sight is read as such, and the finding says so: a number-typed name, a name given only fixed
  text, or a parameter of a private method that every call in the file gives fixed text.
- **What is still missed.** Rust's shell commands and SQL built with `format!` (both withdrawn earlier: most of the
  findings sampled on real code were wrong), and the shell commands held back above. SQL in the new forms built from a function's parameter or any value
  not read from a request in sight: most of `JH104`'s misses (30 of 70 and 22 of 42 reported). A JWT payload
  decoded by hand with base64, which nothing in the code shows is trusted rather than shown. Decoding that is the
  first step of a check (jwt-cpp's `jwt::decode`, Nimbus's `SignedJWT.parse`), jjwt's `parse`, and a key function
  whose error is thrown away. `JH106` and `JH102`
  were not worked on: about half of `JH106`'s flawed files are missed.
- **Secrets are reported most often.** `JH101` misses a password passed straight into a connect call, PHP's
  `define('DB_PASSWORD', ...)`, a signing secret written as a byte string, and a database URL whose scheme names a
  driver (`postgresql+psycopg2://`).
- **One safe file is reported.** PHP's `unserialize` with `allowed_classes` set to false is reported; PHP's own
  manual advises against giving it untrusted data whatever the option says, so that one is arguable. Three others
  the first measurement found were fixed: a `ProcessBuilder` taking `ping`'s own `-c` for a shell's, one given a
  list built just above from a program that is not a shell, and Prisma's `$queryRaw<Row[]>` template, which binds
  its values.

## Limits

- **Written, not collected.** The files are realistic but synthetic, written to a brief by AI models. How often
  each shape occurs in real code is not measured here, so the share reported says nothing about the share of real
  flaws a scan finds. A rule that misses a rare shape and one that misses the commonest count the same.
- **Held out once.** The held-out set measures the fixes on code they were not made from, once. It is now in
  the repository for anyone to read, including whoever makes the next fixes, so it guards later changes but later
  numbers on it are no longer held out.
- **A sealed set for the next claim.** A third set, 518 files for the same sixteen rules (386 flawed, 132 safe),
  was written on 10 December from the same brief as the held-out sets above, word for word, by sessions that could
  not read the code, the rules or those sets. It is kept outside the repository, unopened. The next claim of a gain
  will be scored on it, once before the fixes and once after. Its manifest of file hashes has the SHA-256
  `208439a250faa2dd6fbcdef35e1d9c6cfec7310ad5a71317f5cb50a9fd64c2c3`, so the files scored can be shown to be the
  files written on that day.
- **Few shapes per rule and language.** Each cell is out of five or three (fewer where a language has fewer common
  forms), and each configuration rule out of four to ten. A cell's number moves by 20 or 33 points with one file.
- **Reported is not right.** A flawed file counts as reported whatever line the finding is on, and a minor
  finding counts. Precision is measured apart, on real code.
- **Hosts.** The `JH101` files use hosts under `corp.internal`: a URL on a documentation domain such as
  `example.com` was taken as an example and not reported up to 4.24.1. Since 4.24.2 the host excuses nothing.
- **Library versions.** A few flawed files are only flawed in older versions of their library (SnakeYAML before
  2.0, Psych before 4, PyJWT 1, js-yaml 3, bson before 5, jjwt before 0.12, jsonwebtoken 7 in Rust).
- **Two TypeScript files** in the first set were moved out of a `build` folder, which a scan leaves out as build
  output.
- **The writers' judgement.** No human checked every file. HMAC with SHA-1 and an MD5 token count as weak
  cryptography here, and `Cipher.getInstance("AES")`, which is ECB by default, counts as ECB; some reviewers would
  disagree.
