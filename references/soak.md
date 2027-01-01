# Mass testing on vibe-coded repositories (the soak)

jankhunt42 was tested on public repositories built with AI coding tools, in batches, with frontier and local AI models
checking a sample of each batch's findings; no person repeated the labels. This page states what was done and what it
showed, as aggregate numbers. Repository names are never published.

Three numbers are kept apart on purpose: how many repositories were **collected**, how many were **scanned**, and how
many findings were **sampled and checked**. All three are useful; mixing them up is not.

## How it was done

- **Finding repositories.** Public GitHub repositories whose README says they were built with AI app builders or
  coding agents (Lovable, Bolt, v0, Cursor, Claude Code, Replit and similar), or that pair common vibe-coding stacks
  (Supabase with Stripe, Streamlit with OpenAI, n8n workflows, Power Apps), found through GitHub's repository search.
- **Cloning.** Shallow clones only: no hooks, no submodules, no LFS, no credential prompts; nothing built or run.
- **Scanning.** Each repository was scanned in a container with no network, a read-only root and read-only mounts,
  no capabilities and resource limits. The scanner was the jankhunt42 build current at the time (from a pre-2.7.0 build to 3.6.0).
- **Checking.** For every batch an AI model sampled findings and labelled each one, and a second model checked the
  labels against the code: at first TP (the code does what the rule claims and a person should look), FP (it does
  not), NOISE (true but not worth a person's time) or UNSURE; from batch 19 on, simply whether the finding's claim is
  true, false or unsure. The labels are defined in [precision.md](precision.md). False positives were fixed between
  batches, which is why the rate falls.

## What it showed

| Batches | Unique repositories scanned | Findings | Sampled | Result |
|---|---|---|---|---|
| b01-b16 | 591 | 191,779 | 1,676 findings | 468 TP, 142 FP (8.5%), 982 noise, 22 unsure |
| b17-b18 | 111 | 31,302 | 189 findings | 86 TP, 2 FP, 101 noise |
| b19-b32 | 552 | 140,258 | 1,041 claims | 1,020 true, 16 false, 5 unsure |
| **b01-b32** | **1,254** | | **2,906** | |

The last six batches (b27 to b32, 240 repositories) had **461 of 461** sampled claims true. After that the mass
test was stopped: the scanner's claims were holding.

Eleven later batch runs (b33 to b43) scanned **365** further repositories with release builds, without a sampled
review, so they add to what was scanned, not to what was checked. Unique repositories scanned in all: **1,619**.

**Correction.** Earlier changelog entries add the first batches as 80 + 160 + 40 = 280 repositories. Batches b01 to
b04 rescanned the repositories cloned before them, so unique repositories through b05 were **200**. The changelog is
left as written; this page is the corrected count.

## The evaluation corpus

A larger corpus of **17,529 public repositories** was collected on 2026-11-17:

| Group | Repositories |
|---|---|
| Vibe-coded or AI-built (README discovery, including the soak's own) | 3,510 |
| Found by code search for specific file types (low-code exports, Supabase and Firebase, agent configs, CI, WinGet) | 6,070 |
| Ordinary repositories across 16 languages, for false-alarm rates | 7,949 |

**How each snapshot is pinned.** Each snapshot is identified by its git tree hash, which names its exact content.
When it was pinned, the tip of the repository's default branch was also recorded; for a repository that kept
changing, that tip can be later than the snapshot. On 2026-11-24 all 17,529 were fetched again with their history:
for **17,013** of them the commit holding the snapshot's content is now recorded (16,041 with the identical tree, 972
with the same files and different file permissions). For 332 no commit in the history fetched matches, and 184 are no
longer available.

**Release measurement.** A release is compared, before it ships, with the previous one on a full scan of the same
**1,840** repositories from this corpus (1,239 found by code search, 396 ordinary, 205 vibe-coded), in the same
locked-down containers; the release's changelog entry states what changed. 4.22.0, 4.22.1, 4.22.2, 4.23.1, 4.23.2,
4.23.3 and 4.24.0 were measured this way; for 4.23.2 the reach map was measured as well, and for 4.23.3 and 4.24.0 the
reach map and the passport. 4.24.1 was measured on the same 2,475 repositories as 4.24.0, and on 3,176 more that no
earlier version was measured on; 4.24.2 on the same two sets, both versions side by side. 4.24.0 was also measured on
635 more repositories, mainly .NET, and every finding it reports for the first time or at another level sits in a group
(the file's language and the rule) of which a sample was labelled by frontier AI models. The groups unchanged since
4.23.3 were sampled too, and where every sampled finding of a group was wrong, every finding in it was read. Where a
group was kept or narrowed, its findings were also counted per repository, since one repository can hold most of them.
4.22.3, 4.22.4, 4.22.5 and 4.23.0 were not: before they shipped, 4.22.4, 4.22.5 and 4.23.0 were compared on 126
repositories from the corpus and 4.22.3 on none, and their changelog entries carry no measurement. All four were
measured on the 1,840 after release, on 2026-11-29, each against the release before it:

| Release | Findings | Repositories with the same findings | What differs |
|---|---|---|---|
| 4.22.3 | 269,132, as in 4.22.2 | 1,840 | nothing |
| 4.22.4 | 269,132 | 1,840 | nothing |
| 4.22.5 | 269,149 | 1,838 | 17 more in 2 repositories: MCP servers after the tenth in a config file, which the unpinned-package check (`JH705`) used to leave out; none fewer |
| 4.23.0 | 269,149 | 1,837 | 27 in 3 repositories are the same findings on the same lines, in files whose name holds a tab or a line break that is now shown escaped; none fewer |

On this set, no release from 4.22.3 to 4.23.0 stopped reporting a finding the release before it reported, and no Jank
Score changed. For 4.22.2, 200 of the 1,840 were also
scanned with and without their git folders: the two scans read the same files and reported the same findings, except
that a committed secrets file is rated critical only when git can show it is committed.

No precision figure on this page comes from the corpus: the release measurement counts what changed, not whether each
finding is right.
