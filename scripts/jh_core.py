#!/usr/bin/env python3
"""Core types, language detection, sanitizing, and file discovery for jankhunt42."""
from __future__ import annotations

import bisect
import errno
import fnmatch
import functools
import os
import re
import stat
import subprocess
import sys
import warnings
from array import array
from dataclasses import dataclass, field
from itertools import groupby
from pathlib import Path
from typing import Any, Callable, Container, Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

TOOL = "jankhunt42"
VERSION = "4.24.2"

SEVERITIES = ("blocker", "critical", "major", "minor", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_WEIGHT = {"blocker": 50, "critical": 20, "major": 8, "minor": 3, "info": 1}
SEV_LABEL = {
    "blocker": "BLOCKER",
    "critical": "CRITICAL",
    "major": "MAJOR",
    "minor": "MINOR",
    "info": "INFO",
}


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    category: str
    message: str
    fix: str
    confidence: str = "medium"
    langs: Tuple[str, ...] = ()
    kinds: Tuple[str, ...] = ()
    files: Tuple[str, ...] = ()
    patterns: Tuple[str, ...] = ()
    target: str = "code"  # raw | code | nocomment | comments
    ignore: str = ""
    check: str = ""
    tags: Tuple[str, ...] = ()


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    category: str
    path: str
    line: int
    column: int = 1
    end_line: Optional[int] = None
    evidence: str = ""
    message: str = ""
    fix: str = ""
    confidence: str = "medium"
    tags: Tuple[str, ...] = ()
    extra: Dict[str, object] = field(default_factory=dict)

    def sort_key(self) -> Tuple[int, str, int, str]:
        return (SEV_RANK.get(self.severity, 99), self.path, self.line, self.rule)

    def author_says(self) -> bool:
        """A minor finding whose code carries the author's own word that it is deliberate, unchecked. Reports group
        these in one line per rule instead of listing each among the rest; nothing is hidden or dropped."""
        return self.severity == "minor" and bool(self.extra.get("author_says"))


@dataclass
class SourceFile:
    rel: str
    abspath: str
    lang: str
    kinds: Tuple[str, ...]
    text: str
    raw: List[str]
    code: List[str]
    nocomment: List[str]
    comments: List[str]
    loc: int
    fs_rel: str = ""                 # the name on disk, when the report shows an escaped form (rel)
    git_line: Sequence[Tuple[int, int]] = ()     # its lines as git counts them (git_lines), when that differs
    plain: bool = False              # the second reading (jh_layout): a line is a whole statement, and its neighbours are others
    worked_out: FrozenSet[int] = frozenset()     # its lines (from 0) with a text that is not written there: what it comes to is
    unread: str = ""                 # the error that kept its text from being made out: no check ran on it, which fails the gate
    odd: Tuple[bytes, ...] = ()      # the bytes behind each \ufffd of a PHP or Ruby file: these languages count them one by one
    in_texts: Tuple[Tuple[int, str], ...] = ()   # lines (from 0) of a text in a script that look like a remark, as they are written: for the reader that knows whose text it is

    @property
    def basename(self) -> str:
        return os.path.basename(self.rel)

    def names(self) -> Tuple[str, ...]:
        """What a file pattern is matched against: the name on disk and its file name. Never the shown form, which
        for one file can equal another file's name on disk (tile\\xFF.md shows as the name tile\\\\xFF.md has)."""
        on_disk = self.fs_rel or self.rel
        return (on_disk, os.path.basename(on_disk))


# ---------------------------------------------------------------------------
# Language and file-kind detection
# ---------------------------------------------------------------------------

EXT_LANG = {
    ".py": "python", ".pyi": "python", ".pyw": "python",
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "ts", ".tsx": "ts", ".mts": "ts", ".cts": "ts",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "groovy",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".m": "c", ".mm": "cpp",
    ".cs": "csharp", ".go": "go", ".rs": "rust", ".rb": "ruby", ".php": "php",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ksh": "shell", ".fish": "shell",
    ".ps1": "powershell", ".psm1": "powershell",
    ".sql": "sql", ".lua": "lua", ".r": "r", ".pl": "perl", ".pm": "perl",
    ".swift": "swift", ".dart": "dart",
    ".ex": "elixir", ".exs": "elixir", ".erl": "erlang", ".hrl": "erlang",
    ".hs": "haskell", ".lhs": "haskell", ".ml": "ocaml", ".mli": "ocaml",
    ".clj": "clojure", ".cljs": "clojure", ".cljc": "clojure",
    ".vue": "vue", ".svelte": "svelte",
    ".html": "html", ".htm": "html", ".xml": "xml", ".xsl": "xml", ".svg": "xml",
    ".css": "css", ".scss": "css", ".sass": "css", ".less": "css",
    ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".jsonc": "json", ".json5": "json",
    ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".conf": "ini", ".properties": "ini",
    ".md": "markdown", ".mdx": "markdown", ".mdc": "markdown", ".rst": "markdown", ".txt": "text",
    ".tf": "hcl", ".hcl": "hcl", ".tfvars": "hcl",
    ".dockerfile": "docker",
    ".sol": "solidity", ".zig": "zig", ".nim": "nim", ".jl": "julia",
    ".fs": "fsharp", ".fsx": "fsharp", ".vb": "vb", ".asm": "asm", ".s": "asm",
}

TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|testing|specs?|__tests__|testdata|fixtures?|e2e|integration-tests?|testutils?|"
    r"test[_-]?(?:support|helpers?|vectors)|apitests?|__mocks__)(/|$)"
    r"|(^|/)test_[^/]*\.py$|(^|/)conftest\.py$"
    r"|(_test\.|\.test\.|\.spec\.|_spec\.|Test\.java$|Tests?\.cs$|_test\.go$|_tests\.rs$|(^|/)tests\.rs$)",
    re.IGNORECASE,
)

# Files set aside by name: generated code, maps, snapshots, minified libraries and lockfiles. Folders are the shared
# folder rule's job (skipped_dir_reason), which matches names exactly; a name merely ending in "lock" (clock) is read.
GENERATED_RE = re.compile(
    r"(\.min\.(js|css)$|\.map$|\.generated\.|_pb2(_grpc)?\.py$|\.pb\.go$|"
    r"\.designer\.cs$|\.g\.dart$|\.freezed\.dart$|\.lock$)",
    re.IGNORECASE,
)

# Folders never read, in a scan with or without git: version control, installed dependencies, build output and
# caches. Every other folder is read, hidden ones included, and each folder set aside is listed in the report
# (discover_files' not_read), so a quiet result never hides where the scan did not look. An `env` folder is read
# unless it is a Python virtual environment (it holds pyvenv.cfg): on the corpus it was application code every time.
VCS_DIRS = {".git", ".hg", ".svn"}
DEPENDENCY_DIRS = {"node_modules", "vendor", "bower_components", "Pods", "site-packages", ".yarn", ".pnpm-store",
                   ".venv", "venv", ".bundle", ".m2", ".npm"}
BUILD_DIRS = {"dist", "build", "target", "out", "coverage", ".next", ".nuxt", ".svelte-kit", ".turbo", ".vercel",
              ".open-next", ".output", ".firebase", ".serverless", ".aws-sam", ".docusaurus", ".dart_tool",
              ".stack-work", ".pio", "DerivedData", ".nyc_output"}
CACHE_DIRS = {"__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".cache", ".gradle", ".terraform",
              ".idea", ".vs", ".parcel-cache", ".angular", ".sass-cache", ".webpack", ".expo", ".metals", ".bloop",
              ".history", ".ipynb_checkpoints"}
DEFAULT_SKIP_DIRS = VCS_DIRS | DEPENDENCY_DIRS | BUILD_DIRS | CACHE_DIRS


# Installed plugin code inside a tool's own folder: an Obsidian plugin's bundle is someone else's released code (on the
# corpus, minified selectors read as secrets), while its data.json beside it holds the user's settings, API keys
# included, and is read. The plugin folder is listed under dependencies.
_INSTALLED_PLUGIN_RE = re.compile(r"(?:^|/)(\.obsidian/plugins/[^/]+)/(?:main\.js|styles\.css)$")


def installed_plugin_dir(rel: str) -> Optional[str]:
    """The plugin folder when `rel` is installed plugin code that is not read, else None."""
    m = _INSTALLED_PLUGIN_RE.search(rel)
    return rel[:m.end(1)] if m else None


def skipped_dir_reason(name: str, path: Optional[str] = None) -> Optional[str]:
    """Why a folder is not read ("dependencies", "build output", "cache", "version control"), or None to read it.
    `path` (the folder on disk) lets an `env` folder be recognised as a virtual environment."""
    if name in VCS_DIRS:
        return "version control"
    if name == ".jankhunt42":                    # this tool's own reports (--out .jankhunt42/...)
        return "jankhunt42 reports"
    if name in DEPENDENCY_DIRS:
        return "dependencies"
    if name in BUILD_DIRS:
        return "build output"
    if name in CACHE_DIRS:
        return "cache"
    if name == "env" and path is not None and os.path.isfile(os.path.join(path, "pyvenv.cfg")):
        return "dependencies"
    return None
def tree_skip_reason(rel: str, has_file: Callable[[str], bool]) -> Optional[str]:
    """The shared folder rule for a path inside a tree that is not walked on disk (a git revision, a review's
    changed files): why it is not read, or None. `has_file(path)` says whether that tree holds a file, so an `env`
    folder counts as a virtual environment only when it holds pyvenv.cfg, as in a walk. Installed plugin code is
    set aside as in discovery."""
    segs = rel.split("/")
    for i, seg in enumerate(segs[:-1]):
        if seg == "env":
            if has_file("/".join(segs[:i + 1]) + "/pyvenv.cfg"):
                return "dependencies"
            continue
        reason = skipped_dir_reason(seg)
        if reason:
            return reason
    return "installed plugin" if installed_plugin_dir(rel) else None


# Agent and editor workspace directories are walked too: what a coding agent
# or editor does when it opens the repository is part of the attack surface.
AGENT_DIRS = {".vscode", ".claude", ".cursor", ".gemini", ".codex", ".amazonq", ".windsurf", ".agent", ".antigravity",
              ".pi", ".copilot",
              ".agents", ".opencode", ".roo", ".kiro", ".clinerules", ".continue", ".zed", ".devcontainer"}
ALLOWED_HIDDEN_DIRS = {".github", ".gitlab", ".circleci", ".azure"} | AGENT_DIRS

# Instruction files that coding agents load into their context.
AGENT_CONTEXT_NAMES = {"agents.md", "agent.md", "claude.md", "claude.local.md", "gemini.md", "skill.md",
                       ".cursorrules", ".windsurfrules", ".clinerules", ".roorules", "copilot-instructions.md"}
AGENT_CONTEXT_DIRS = (".cursor/rules/", ".windsurf/rules/", ".clinerules/", ".kiro/steering/", ".roo/",
                      ".amazonq/rules/", ".continue/rules/", ".claude/commands/", ".claude/agents/",
                      ".gemini/commands/", ".github/instructions/", ".github/prompts/", ".github/chatmodes/",
                      ".opencode/agent/", ".opencode/command/")
# Settings files that change what an agent or editor may do without asking.
# Claude Code's hook events (code.claude.com/docs/en/hooks, 2026-11-17): a hooks file without one is not Claude's
CLAUDE_HOOK_EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PostToolBatch", "Notification",
                      "UserPromptSubmit", "UserPromptExpansion", "MessageDisplay", "Stop", "StopFailure",
                      "SubagentStart", "SubagentStop", "PreCompact", "PostCompact", "PreModelSwitch",
                      "PostModelSwitch", "SessionStart", "SessionEnd", "Setup", "PermissionRequest",
                      "PermissionDenied", "TeammateIdle", "TaskCreated", "TaskCompleted", "ConfigChange",
                      "CwdChanged", "DirectoryAdded", "FileChanged", "WorktreeCreate", "WorktreeRemove",
                      "InstructionsLoaded", "Elicitation", "ElicitationResult")
AGENT_CONFIG_FILES = (".vscode/settings.json", ".vscode/tasks.json", ".claude/settings.json",
                      ".claude/settings.local.json", ".codex/config.toml", ".gemini/settings.json",
                      ".zed/settings.json", ".cursor/cli.json", "managed-settings.json", ".cursor/hooks.json",
                      ".cursor/sandbox.json", "opencode.json", "opencode.jsonc")
MCP_CONFIG_FILES = (".mcp.json", ".claude.json", "managed-mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json",
                    ".codex/config.toml", ".amazonq/mcp.json", ".roo/mcp.json", ".kiro/settings/mcp.json",
                    "claude_desktop_config.json", "opencode.json", "opencode.jsonc")


def _ends_with_path(posix: str, suffix: str) -> bool:
    return ("/" + posix.lower()).endswith("/" + suffix)


def is_agent_context(rel: str) -> bool:
    posix = rel.replace(os.sep, "/")
    low = "/" + posix.lower()
    base = os.path.basename(low)
    if base in AGENT_CONTEXT_NAMES or base.endswith((".instructions.md", ".prompt.md", ".chatmode.md")):
        return True
    return any("/" + d in low for d in AGENT_CONTEXT_DIRS) and not base.endswith(".json")


def is_command_file(rel: str, text: str) -> bool:
    """A Claude Code command outside .claude/commands/: a plugin's commands/<name>.md, known by its frontmatter's
    allowed-tools key, which only agent command and skill files carry."""
    low = "/" + rel.replace(os.sep, "/").lower()
    if "/commands/" not in low or not low.endswith(".md") or not text.startswith("---"):
        return False
    end = re.search(r"(?m)^(?:---|\.\.\.)\s*$", text[3:4000])
    return bool(re.search(r"(?m)^allowed-tools\s*:", text[3:3 + end.start()] if end else ""))


def is_mcp_config(rel: str, text: str = "") -> bool:
    posix = rel.replace(os.sep, "/")
    if any(_ends_with_path(posix, f) for f in MCP_CONFIG_FILES) or os.path.basename(posix).lower() == "mcp.json":
        return True
    return posix.lower().endswith((".json", ".jsonc")) and '"mcpServers"' in text


def detect_lang(path: str) -> str:
    base = os.path.basename(path)
    low = base.lower()
    # Podman's name for the same file is Containerfile; the bare name is also written in lower case. A lower-case
    # name with something after the dot (dockerfile.js, dockerfile.md) is a source file about Dockerfiles, not one
    if base == "Dockerfile" or base.startswith("Dockerfile.") or low.endswith(".dockerfile") \
            or base == "Containerfile" or base.startswith("Containerfile.") or low.endswith(".containerfile") \
            or low in ("dockerfile", "containerfile"):
        return "docker"
    if base in ("Makefile", "GNUmakefile"):
        return "make"
    if low.startswith(".env") or low.endswith(".env"):
        return "env"
    if base in (".gitignore", ".dockerignore", ".npmignore"):
        return "config"
    if base in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        return "yaml"
    if base == "data" and path.replace("\\", "/").lower().split("/")[-3:-2] == ["botcomponents"]:
        return "yaml"           # a Copilot Studio component in a solution export: botcomponents/<schema>/data
    ext = os.path.splitext(low)[1]
    return EXT_LANG.get(ext, "text")


def _looks_like_sandbox_policy(text: str) -> bool:
    """An OpenShell sandbox policy: schema version 1 with network_policies or
    filesystem/landlock sections at the top level."""
    head = text
    if head.lstrip().startswith("{"):
        return bool(re.search(r'"version"\s*:\s*1\b', head)
                    and re.search(r'"(?:network_policies|filesystem_policy|landlock)"\s*:', head))
    return bool(re.search(r"(?m)^version\s*:\s*1\s*$", head)
                and re.search(r"(?m)^(?:network_policies|filesystem_policy|landlock)\s*:", head))


SUBSTRATE_TEMPLATE_EXTS = (".yaml.tmpl", ".yml.tmpl")


def substrate_shape(text: str) -> Optional[str]:
    """An Agent Substrate manifest as `kubectl ate` reads it: an EgressPolicy
    (`rules:` of http, https or tlsPassthrough entries with hostnames) or an
    ActorTemplate (`containers:` with a Substrate-only field)."""
    head = text
    if re.search(r"(?m)^rules\s*:", head) and re.search(r"(?m)^[^\S\n]*hostnames\s*:", head) and \
            re.search(r"(?m)^[^\S\n]*-\s*(?:https?|tlsPassthrough|tls_passthrough)\s*:\s*$", head):
        return "egress_policy"
    if re.search(r"(?m)^containers\s*:", head) and re.search(
            r"(?m)^(?:workerSelector|snapshotConfig|goldenEgressPolicy|golden_egress_policy|worker_selector)\s*:|"
            r"^metadata\s*:\s*\n\s+atespace\s*:", head):
        return "actor_template"
    return None


# build output: dist/, build/, assets/, public/, static/, vendor/, .next/, bundles and hashed chunk names
_MINIFIED_PATH_RE = re.compile(r"(?i)(?:^|/)(?:dist|build|out|assets|static|public|vendors?|bundles?|_next|\.next|\.nuxt|"
                               r"wwwroot/lib|wwwroot/_framework|third[_-]?party)/|\.min\.(?:js|mjs|cjs|css)$|"
                               r"(?:bundle|chunk|vendor)[\w.-]*\.(?:js|mjs|css)$|"
                               r"[-.](?=[A-Za-z0-9_]*\d)[A-Za-z0-9_]{8,}\.(?:js|mjs|css)$")


def detect_kinds(rel: str, text: str, lang: str) -> Tuple[str, ...]:
    """Classify a file for infrastructure-specific rules."""
    kinds: Set[str] = set()
    base = os.path.basename(rel).lower()
    posix = rel.replace(os.sep, "/")
    if posix.startswith(".github/workflows/") or (
        base in ("action.yml", "action.yaml") and ".github/" in posix
    ):
        kinds.add("github_actions")
    if base in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        kinds.add("gitlab_ci")
    if base == "package.json":
        kinds.add("package_json")
    if base in ("package-lock.json", "npm-shrinkwrap.json"):
        kinds.add("package_lock")
    if base in ("yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"):    # bun.lock: Bun 1.2's text lockfile
        kinds.add("package_lock")
    if base.startswith("requirements") and base.endswith(".txt"):
        kinds.add("requirements")
    if base in ("pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock"):
        kinds.add("python_manifest")
    if base == "cargo.lock":
        kinds.add("cargo_lock")
    if base == "go.mod":
        kinds.add("gomod")
    if base == "go.sum":
        kinds.add("gosum")
    if base in ("pom.xml", "build.gradle", "build.gradle.kts"):
        kinds.add("jvm_manifest")
    if base.endswith((".csproj", ".fsproj", ".vbproj")):
        kinds.add("nuget")
    if base == "gemfile.lock":
        kinds.add("gem_lock")
    if base == "composer.lock":
        kinds.add("composer_lock")
    if base == "pubspec.lock":
        kinds.add("pub_lock")
    if base in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml") or base.startswith("docker-compose"):
        kinds.add("compose")
    if lang == "docker":
        kinds.add("dockerfile")
    if lang == "markdown":
        kinds.add("markdown")
    if lang in ("yaml", "json") and _looks_like_k8s(text):
        kinds.add("kubernetes")
    if lang == "hcl":
        kinds.add("terraform")
    if is_agent_context(rel) or (lang == "markdown" and is_command_file(rel, text)):
        kinds.add("agent_context")
    if any(_ends_with_path(posix, f) for f in AGENT_CONFIG_FILES) or base == ".devcontainer.json" \
            or (base.endswith(".json") and "/managed-settings.d/" in "/" + posix.lower()) \
            or (base == "devcontainer.json" and "/.devcontainer/" in "/" + posix.lower()) \
            or (("/" + posix.lower()).endswith("/hooks/hooks.json") and '"hooks"' in text
                and re.search(r'"(?:%s)"\s*:' % "|".join(CLAUDE_HOOK_EVENTS), text)):
        kinds.add("agent_config")       # the last: a Claude Code plugin's hooks/hooks.json, by its event names
    if is_mcp_config(rel, text):
        kinds.add("mcp_config")
    if lang in ("yaml", "json") and _looks_like_sandbox_policy(text):
        kinds.add("sandbox_policy")
    if (lang == "yaml" or base.endswith(SUBSTRATE_TEMPLATE_EXTS)) and substrate_shape(text):
        kinds.add("substrate")
    if _ends_with_path(posix, ".github/dependabot.yml") or _ends_with_path(posix, ".github/dependabot.yaml"):
        kinds.add("dependabot")
    if is_test_path(rel):
        kinds.add("test")
    if "github_actions" in kinds or "gitlab_ci" in kinds:
        kinds.add("ci")
    # a minified bundle needs a build-output name or path AND the shape, so one long string cannot
    # turn a hand-written file into a "bundle"; secret, hidden-Unicode and agent rules still read it,
    # and the scan lists every such file
    if lang in ("js", "ts", "css", "html") and _MINIFIED_PATH_RE.search(posix):
        head = text[:400000].split("\n")
        if head and max(len(x) for x in head) > 3000 and sum(len(x) for x in head) / len(head) > 300:
            kinds.add("minified")
    return tuple(sorted(kinds))


def _looks_like_k8s(text: str) -> bool:
    if not re.search(r"(?m)^[^\S\n]*[\"']?apiVersion[\"']?\s*:", text):
        return False
    return bool(re.search(
        r"(?m)^[^\S\n]*[\"']?kind[\"']?\s*:\s*[\"']?(Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob|"
        r"Service|Ingress|ConfigMap|Secret|Role|ClusterRole|RoleBinding|"
        r"ClusterRoleBinding|ServiceAccount|NetworkPolicy|PersistentVolumeClaim|"
        r"HorizontalPodAutoscaler|PodDisruptionBudget|CustomResourceDefinition)[\"']?\s*(?:#.*)?$",
        text,
    ))


def is_test_path(rel: str) -> bool:
    return bool(TEST_PATH_RE.search(rel.replace(os.sep, "/")))


def path_matches(rule: Rule, sf: SourceFile) -> bool:
    if rule.langs and sf.lang not in rule.langs:
        return False
    if rule.kinds and not (set(rule.kinds) & set(sf.kinds)):
        return False
    if rule.files:
        for pat in rule.files:
            if any(fnmatch.fnmatch(name, pat) for name in sf.names()):
                return True
        return False
    return True


# ---------------------------------------------------------------------------
# Sanitizer: produce code / no-comment / comment views without changing lines
# ---------------------------------------------------------------------------

_ANY_LINE_COMMENTS: Dict[str, Tuple[str, ...]] = {
    "python": ("#",), "ruby": ("#",), "perl": ("#",), "r": ("#",),
    "js": ("//",), "ts": ("//",), "java": ("//",), "c": ("//",), "cpp": ("//",),
    "csharp": ("//",), "go": ("//",), "rust": ("//",), "php": ("//", "#"),
    "swift": ("//",), "kotlin": ("//",), "scala": ("//",), "dart": ("//",),
    "groovy": ("//",), "solidity": ("//",), "zig": ("//",), "nim": ("#",),
    "julia": ("#",), "fsharp": ("//",), "vb": ("'",), "asm": (";",),
    "clojure": (";",), "hcl": ("//",),
}

_WS_LINE_COMMENTS: Dict[str, Tuple[str, ...]] = {
    "shell": ("#",), "yaml": ("#",), "toml": ("#",), "make": ("#",),
    "docker": ("#",), "config": ("#",), "env": ("#",),
    "ini": (";", "#"), "sql": ("--",), "lua": ("--",),
    "haskell": ("--",), "erlang": ("%",), "hcl": ("#",),
}

_BLOCK_COMMENTS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "js": (("/*", "*/"),), "ts": (("/*", "*/"),), "java": (("/*", "*/"),),
    "c": (("/*", "*/"),), "cpp": (("/*", "*/"),), "csharp": (("/*", "*/"),),
    "go": (("/*", "*/"),), "rust": (("/*", "*/"),), "php": (("/*", "*/"),),
    "swift": (("/*", "*/"),), "kotlin": (("/*", "*/"),), "scala": (("/*", "*/"),),
    "dart": (("/*", "*/"),), "groovy": (("/*", "*/"),), "css": (("/*", "*/"),),
    "sql": (("/*", "*/"),), "solidity": (("/*", "*/"),), "zig": (("/*", "*/"),),
    "lua": (("--[[", "]]"),), "html": (("<!--", "-->"),), "xml": (("<!--", "-->"),),
    "markdown": (("<!--", "-->"),), "powershell": (("<#", "#>"),),
    "haskell": (("{-", "-}"),), "ocaml": (("(*", "*)"),), "fsharp": (("(*", "*)"),),
    "matlab": (("%{", "%}"),),
}

_QUOTES: Dict[str, Tuple[str, ...]] = {
    "js": ("'", '"', "`"), "ts": ("'", '"', "`"), "vue": ("'", '"', "`"),
    "svelte": ("'", '"', "`"), "python": ("'", '"'), "ruby": ("'", '"', "`"),
    "shell": ("'", '"'), "sql": ("'", '"'), "sqlite": ("'", '"'),
    "yaml": ("'", '"'), "toml": ("'", '"'), "json": ('"',), "ini": ("'", '"'),
    "markdown": (), "text": (), "html": ("'", '"'), "xml": ("'", '"'),
    "css": ("'", '"'), "c": ("'", '"'), "cpp": ("'", '"'), "java": ("'", '"'),
    "csharp": ("'", '"'), "go": ('"', "`"), "rust": ("'", '"'),
    "php": ("'", '"'), "swift": ('"',), "kotlin": ("'", '"'),
    "scala": ("'", '"'), "dart": ("'", '"'), "groovy": ("'", '"'),
    "hcl": ('"',), "docker": ("'", '"'), "make": ("'", '"'),
}


def _comment_token(line: str, i: int, lang: str) -> Optional[str]:
    for tok in _ANY_LINE_COMMENTS.get(lang, ()):
        if line.startswith(tok, i):
            if lang == "php" and tok == "#" and line.startswith("#[", i):
                continue                     # a PHP 8 attribute, not a comment
            return tok
    for tok in _WS_LINE_COMMENTS.get(lang, ()):
        if line.startswith(tok, i) and (i == 0 or line[i - 1].isspace()):
            return tok
    return None


def _blank(chars: List[str], start: int, end: int) -> None:
    for k in range(start, min(end, len(chars))):
        chars[k] = " "


_REGEX_PREV_RE = re.compile(r"(?:^|=>|[(,=:\[!&|?{;+\-*%~^]|\b(?:return|typeof|case|in|of|void|delete|throw|new|yield|await|else|do))\s*$")


@functools.lru_cache(maxsize=4)
def _regex_closers(line: str) -> Sequence[int]:
    """For each place of the line, the slash that closes a JS regex literal read from there (-1: none does). Worked out in
    one pass from the right: reading on from every slash took time by the square of the line's length."""
    n = len(line)
    plain, in_class = array("i", [-1]) * (n + 2), array("i", [-1]) * (n + 2)
    for k in range(n - 1, -1, -1):
        c = line[k]
        if c == "\\":
            plain[k], in_class[k] = plain[k + 2], in_class[k + 2]
        elif c == "[":
            plain[k] = in_class[k] = in_class[k + 1]
        elif c == "]":
            plain[k] = in_class[k] = plain[k + 1]
        else:
            plain[k], in_class[k] = k if c == "/" else plain[k + 1], in_class[k + 1]
    return plain


def _regex_literal_end(line: str, i: int) -> Optional[int]:
    """The index after a JS regex literal starting at line[i] == "/", or None
    when the slash is division (after a name, a number or a closing bracket)
    or the literal does not close on this line."""
    j = i
    while j and line[j - 1].isspace():
        j -= 1
    before = line[max(0, j - 12):j]         # (as far back as the longest word of _REGEX_PREV_RE, and what it follows)
    if before and (before.endswith(("++", "--")) or not _REGEX_PREV_RE.search(before)):
        return None                         # i++ / 2, </div>: division or a closing tag, not a regex
    k, n = _regex_closers(line)[i + 1], len(line)
    if k < 0:
        return None
    k += 1
    while k < n and line[k].isalpha():
        k += 1
    return k


_PHP_OPEN = re.compile(r"<\?(?:php\b|=)", re.I)


class _Sanitizer:
    """Line-oriented comment/string masking with cross-line state."""

    def __init__(self, lang: str) -> None:
        self.lang = lang
        self.blocks = _BLOCK_COMMENTS.get(lang, ())
        self.quotes = _QUOTES.get(lang, ("'", '"'))
        self.triple = lang == "python"
        self.backtick = "`" in self.quotes and lang in ("js", "ts", "vue", "svelte")
        self.regex = lang in ("js", "ts", "vue", "svelte")
        self.block_end: Optional[str] = None
        self.str_end: Optional[str] = None
        self.csharp = lang == "csharp"
        self.cs_verbatim = False                 # C#: inside @"...", which runs over lines and writes a quote as ""
        self.cs_interpolated = False             # C#: that string is $@"...": {value} holds code, {{ is a brace
        self.cs_hole = 0                         # C#: brace depth inside such a {value}
        self.php_line_template = False           # PHP: on a line where a comment closed the block, tags alternate
        self.php_doc = False                     # PHP: the document has an opening tag, so text outside tags is template
        self.php_template = False                # PHP: the scan position is in template text (kept across lines)
        self.page: Optional["_Sanitizer"] = None  # PHP: reads the template text, with its own comment state
        starts = {token[0] for token in self.quotes}
        starts.update(start[0] for start, _ in self.blocks)
        starts.update(token[0] for token in _ANY_LINE_COMMENTS.get(lang, ()))
        starts.update(token[0] for token in _WS_LINE_COMMENTS.get(lang, ()))
        if lang == "php":
            starts.add("?")
        if self.regex:
            starts.add("/")
        self.opener_chars = "".join(sorted(starts))
        self.openers = re.compile("[" + re.escape(self.opener_chars) + "]") if starts else None

    def run(self, text: str) -> Tuple[List[str], List[str], List[str]]:
        code_lines: List[str] = []
        nc_lines: List[str] = []
        comment_lines: List[str] = []
        if self.lang == "php" and _PHP_OPEN.search(text):
            # a file with an opening tag starts as template text: a quote in the HTML is prose, not a PHP string
            self.php_doc = self.php_template = True
            self.page = _Sanitizer("php")
        for line in text.split("\n"):
            code = list(line)
            nc = list(line)
            comments: List[str] = []
            self._scan_line(line, code, nc, comments)
            code_lines.append("".join(code))
            nc_lines.append("".join(nc))
            comment_lines.append("".join(comments))
        return code_lines, nc_lines, comment_lines

    def _consume_block(self, line: str, code: List[str], nc: List[str],
                       comments: List[str], i: int, n: int) -> int:
        end = self.block_end
        if end is None:
            return n
        j = line.find(end, i)
        if j < 0:
            _blank(code, i, n)
            _blank(nc, i, n)
            comments.append(line[i:])
            return n
        stop = j + len(end)
        _blank(code, i, stop)
        _blank(nc, i, stop)
        comments.append(line[i:stop])
        self.block_end = None
        return stop

    def _consume_string(self, line: str, code: List[str], i: int, n: int) -> int:
        end = self.str_end
        if end is None:
            return n
        j = line.find(end, i)
        if j < 0:
            _blank(code, i, n)
            return n
        stop = j + len(end)
        _blank(code, i, stop)
        self.str_end = None
        return stop

    def _start_block(self, line: str, code: List[str], nc: List[str],
                     comments: List[str], i: int) -> Optional[int]:
        for start, end in self.blocks:
            if line.startswith(start, i):
                _blank(code, i, i + len(start))
                _blank(nc, i, i + len(start))
                comments.append(line[i:i + len(start)])
                self.block_end = end
                return i + len(start)
        return None

    @staticmethod
    def _consume_quoted(line: str, code: List[str], i: int, n: int, quote: str) -> int:
        i += 1
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                code[i] = " "
                code[i + 1] = " "
                i += 2
                continue
            if ch == quote:
                return i + 1
            code[i] = " "
            i += 1
        return i

    def _consume_verbatim(self, line: str, code: List[str], i: int, n: int) -> int:
        """C#: the rest of a verbatim string. A backslash is a character like any other, "" is a quote inside the
        string, and the string goes on over the line's end until a single quote closes it."""
        while i < n:
            ch = line[i]
            if self.cs_hole:
                # the value of an interpolated string is code: its own strings ("a" in {(x ? "a" : "b")}) do not end
                # the string around it, and its closing brace gives the text back
                if ch in "\"'":
                    i = self._consume_quoted(line, code, i, n, ch)
                    continue
                self.cs_hole += (ch == "{") - (ch == "}")
                if self.cs_hole == 0:
                    code[i] = " "
                i += 1
                continue
            if ch == '"':
                if i + 1 < n and line[i + 1] == '"':
                    code[i] = code[i + 1] = " "
                    i += 2
                    continue
                self.cs_verbatim = False
                return i + 1
            if self.cs_interpolated and ch in "{}":
                if i + 1 < n and line[i + 1] == ch:
                    code[i] = code[i + 1] = " "
                    i += 2
                    continue
                if ch == "{":
                    self.cs_hole = 1
            code[i] = " "
            i += 1
        return n

    def _scan_line(self, line: str, code: List[str], nc: List[str],
                   comments: List[str]) -> None:
        i = 0
        n = len(line)
        self.php_line_template = False
        while i < n:
            if self.block_end is not None:
                i = self._consume_block(line, code, nc, comments, i, n)
                continue
            if self.cs_verbatim:
                i = self._consume_verbatim(line, code, i, n)
                continue
            if self.php_template:
                reopen = line.find("<?", i)          # template text until the next opening tag, on this line or a later one
                stop = n if reopen == -1 else reopen
                if self.php_line_template or self.page is None:
                    _blank(code, i, stop)            # after a comment's closing tag on this line: page text, not code
                else:
                    # Inline script and style in a template are code a rule may match, so page text is read as it
                    # always was. Its quotes and comments end at the opening tag: they cannot hide the block after it.
                    part = line[i:stop]
                    part_code, part_nc = list(part), list(part)
                    self.page._scan_line(part, part_code, part_nc, comments)
                    code[i:stop] = part_code
                    nc[i:stop] = part_nc
                if reopen == -1:
                    return
                self.php_template = False
                i = reopen + 2
                continue
            if self.str_end is not None:
                i = self._consume_string(line, code, i, n)
                continue
            # Ordinary spans cannot change lexical state or mask a character.
            # Visit every possible opener; the existing state machine decides it.
            if line[i] not in self.opener_chars:
                opener = self.openers.search(line, i) if self.openers is not None else None
                if opener is None:
                    return
                i = opener.start()
            block_i = self._start_block(line, code, nc, comments, i)
            if block_i is not None:
                i = block_i
                continue
            if self.regex and line[i] == "/" and not line.startswith(("//", "/*"), i):
                end = _regex_literal_end(line, i)
                if end:
                    i = end                 # /^https:\/\//i: the // inside is not a comment
                    continue
            if _comment_token(line, i, self.lang):
                # a PHP one-line comment ends at the closing tag: what follows ?> is template text or the next block
                close = line.find("?>", i) if self.lang == "php" else -1
                if close != -1:
                    _blank(code, i, close)
                    _blank(nc, i, close)
                    comments.append(line[i:close])
                    if self.php_doc:
                        self.php_line_template = True    # the rest of this line's page text is not code
                        i = close                    # the closing tag is handled below, with every other one
                        continue
                    # the text after that tag on this line is template text, not code, until a <? reopens a block
                    reopen = line.find("<?", close + 2)
                    _blank(code, close, n if reopen == -1 else reopen)
                    if reopen == -1:
                        return
                    self.php_line_template = True   # a later ?> on this line closes the reopened block too
                    i = reopen
                    continue
                _blank(code, i, n)
                _blank(nc, i, n)
                comments.append(line[i:])
                return
            if self.php_doc and line.startswith("?>", i):
                self.php_template = True
                i += 2
                continue
            if self.php_line_template and line.startswith("?>", i):
                reopen = line.find("<?", i + 2)      # template text again until the next opening tag
                _blank(code, i, n if reopen == -1 else reopen)
                if reopen == -1:
                    return
                i = reopen
                continue
            ch = line[i]
            if self.triple and ch in ("'", '"') and line.startswith(ch * 3, i):
                _blank(code, i, i + 3)
                i += 3
                self.str_end = ch * 3
                continue
            if self.backtick and ch == "`":
                code[i] = " "
                i += 1
                self.str_end = "`"
                continue
            if self.csharp and ch == '"':
                if i and (line[i - 1] == "@" or (line[i - 1] == "$" and i > 1 and line[i - 2] == "@")):
                    # before the raw form: @"""x""" is a verbatim string that begins with a quote
                    self.cs_interpolated = line[i - 1] == "$" or (i > 1 and line[i - 2] == "$")
                    self.cs_hole = 0
                    i += 1
                    self.cs_verbatim = True
                    continue
                if line.startswith('"""', i):
                    # a raw string: three or more quotes open it, the same number close it, on this line or a later one
                    k = 3
                    while i + k < n and line[i + k] == '"':
                        k += 1
                    _blank(code, i, i + k)
                    i += k
                    self.str_end = '"' * k
                    continue
            if ch in self.quotes:
                i = self._consume_quoted(line, code, i, n, ch)
                continue
            i += 1


def sanitize(text: str, lang: str) -> Tuple[List[str], List[str], List[str]]:
    """Return (code, nocomment, comments) line views.

    code: comments and string contents blanked (quote delimiters kept)
    nocomment: comments blanked, string contents kept
    comments: comment text only (markers included)
    """
    return _Sanitizer(lang).run(text)


# ---------------------------------------------------------------------------
# File discovery and loading
# ---------------------------------------------------------------------------

SKIP_FILENAMES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lockb", "bun.lock", "cargo.lock", "poetry.lock", "uv.lock", "pipfile.lock",
    "go.sum", "composer.lock", "gemfile.lock", "pubspec.lock", "mix.lock",
}


def skipped_file_reason(path: Path) -> Optional[str]:
    """Why a file is set aside by its name ("lockfile", "minified", "generated"), or None to read it."""
    low = path.name.lower()
    if low in SKIP_FILENAMES or low.endswith(".lock"):
        return "lockfile"
    if low.endswith((".min.js", ".min.css")):
        return "minified"
    if low.endswith((".map", ".snap")) or GENERATED_RE.search(low):
        return "generated"
    return None


def _is_skipped_file(path: Path) -> bool:
    return skipped_file_reason(path) is not None


# Git reads the repository's own .git/config, attributes and hooks, and an untrusted folder controls
# all three: core.fsmonitor and hooks run programs, diff drivers and filters run converters, and
# log.showSignature runs gpg.program. Every git call goes through run_git(), which overrides those
# settings on the command line (it outranks the repository's config), runs no hooks, never writes
# the index, never uses the network, and drops inherited GIT_* variables.
_GIT_SAFE_CONFIG = (
    # empty values: git before 2.36 reads core.fsmonitor as a hook command, so "false" would run a program
    "core.fsmonitor=", "core.hooksPath=/dev/null", "core.untrackedCache=false",
    "diff.external=", "core.pager=cat", "log.showSignature=false", "gpg.program=",
    "credential.helper=", "core.askPass=", "protocol.allow=never",
    "submodule.recurse=false", "diff.ignoreSubmodules=all", "status.submoduleSummary=false",
)
# commands that run diff drivers; an empty diff.<driver>.textconv makes git fail, so they get flags instead
_GIT_DIFF_COMMANDS = {"diff": True, "log": True, "show": True, "whatchanged": True, "format-patch": True,
                      "blame": False, "grep": False}       # value: also takes --no-ext-diff
# commands that never apply filters, so they need no per-repository config lookup
_GIT_NO_FILTER_COMMANDS = {"rev-parse", "symbolic-ref", "rev-list", "ls-tree", "cat-file", "config", "branch",
                           "ls-files", "stash"}
# inherited variables that name a program; the caller's other GIT_* settings (GIT_DIR, GIT_WORK_TREE,
# GIT_INDEX_FILE in a hook) are their own and are kept
_GIT_PROGRAM_ENV = {"GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_EDITOR",
                    "GIT_SEQUENCE_EDITOR", "GIT_PROXY_COMMAND", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"}
_git_filter_cache: Dict[str, Optional[List[Tuple[str, str]]]] = {}


def git_env(extra: Sequence[Tuple[str, str]] = ()) -> Dict[str, str]:
    """The caller's environment without the GIT_* variables that name programs (_GIT_PROGRAM_ENV and
    GIT_CONFIG_KEY_n/VALUE_n), plus no optional index writes, no prompts, and `extra` as command-line config."""
    env = {k: v for k, v in os.environ.items()
           if k not in _GIT_PROGRAM_ENV and not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_PAGER="cat")
    # Nothing here fetches. A folder's own settings can make git fetch all the same: marked as a partial clone, a
    # read of an object it lacks goes to the remote the folder names, and a remote's transport starts a program
    # (ext::command, core.sshCommand, remote.<name>.uploadpack). protocol.allow=never on the command line does not
    # stop it: the folder's protocol.<name>.allow is more specific and wins. These two variables do: git 2.45 and
    # later fetch no missing object, and every git since 2.12 refuses each transport not named in the list, whatever
    # the configuration says. No transport is called "none".
    env.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="none")
    if extra:
        # GIT_CONFIG_KEY_n/VALUE_n keep key and value apart, so a filter named "a=b" is still overridden
        env["GIT_CONFIG_COUNT"] = str(len(extra))
        for n, (key, value) in enumerate(extra):
            env["GIT_CONFIG_KEY_%d" % n], env["GIT_CONFIG_VALUE_%d" % n] = key, value
    return env


def _git_filter_overrides(root: str) -> Optional[List[Tuple[str, str]]]:
    """Every configured filter driver, blanked: a clean, smudge or process command of "" runs nothing,
    and required=false lets git carry on without it (git-lfs marks its filter required).
    A name is kept byte for byte (os.fsdecode, and os.fsencode when it is handed back to git): a filter whose name
    is not valid UTF-8 was read with its bytes replaced, so the override named another filter and git ran the real
    one. None when the names could not be read (git failed on the folder's settings, or took too long): no command
    that applies filters is then run on this repository."""
    if root not in _git_filter_cache:
        names: Set[str] = set()
        try:
            # every setting, picked out here: git's own --get-regexp matches a name as text in the user's locale,
            # and a name that is not valid text there is not matched at all
            proc = subprocess.run(["git", "-C", root] + [a for kv in _GIT_SAFE_CONFIG for a in ("-c", kv)] +
                                  ["config", "-z", "--list"],
                                  capture_output=True, timeout=10, env=git_env(), stdin=subprocess.DEVNULL)
        except OSError:
            return []                       # git cannot be started: the caller's own call says so
        except subprocess.SubprocessError:
            _git_filter_cache[root] = None
            return None
        if proc.returncode != 0:
            _git_filter_cache[root] = None
            return None
        for entry in proc.stdout.split(b"\0"):
            key = os.fsdecode(entry.split(b"\n", 1)[0])
            if key.startswith("filter.") and key.endswith((".clean", ".smudge", ".process")) and key.count(".") >= 2:
                names.add(key[len("filter."):key.rfind(".")])
        _git_filter_cache[root] = [("filter.%s.%s" % (n, part), value) for n in sorted(names)
                                   for part, value in (("clean", ""), ("smudge", ""), ("process", ""),
                                                       ("required", "false"))]
    return _git_filter_cache[root]


def run_git(argv: Sequence[str], **kwargs: object) -> "subprocess.CompletedProcess[Any]":
    """subprocess.run for `["git", "-C", root, command, ...]` on a repository that may be hostile."""
    argv = [str(a) for a in argv]
    if argv[:2] != ["git", "-C"] or len(argv) < 4:
        raise ValueError("run_git expects ['git', '-C', root, command, ...]")
    root, rest = argv[2], argv[3:]
    # the subcommand is the first argument that is not an option (or an option's value)
    pos = next((i for i, a in enumerate(rest) if not a.startswith("-") and (i == 0 or rest[i - 1] not in ("-c", "-C"))),
               len(rest))
    command = rest[pos] if pos < len(rest) else ""
    if command in _GIT_DIFF_COMMANDS:
        flags = ["--no-ext-diff", "--no-textconv"] if _GIT_DIFF_COMMANDS[command] else ["--no-textconv"]
        rest = rest[:pos + 1] + flags + rest[pos + 1:]
    if "input" not in kwargs and "stdin" not in kwargs:
        kwargs["stdin"] = subprocess.DEVNULL
    opts = [a for kv in _GIT_SAFE_CONFIG for a in ("-c", kv)]
    filters = [] if command in _GIT_NO_FILTER_COMMANDS else _git_filter_overrides(root)
    if filters is None:
        # the filters this repository names are not known, so none can be switched off: git is not run
        text = any(kwargs.get(k) for k in ("text", "universal_newlines", "encoding", "errors"))
        note = "fatal: this repository's git settings could not be read; git was not run on it\n"
        if kwargs.get("check"):
            raise subprocess.CalledProcessError(128, ["git", "-C", root] + rest, "" if text else b"",
                                                note if text else note.encode())
        return subprocess.CompletedProcess(["git", "-C", root] + rest, 128, "" if text else b"",
                                           note if text else note.encode())
    # the environment carries every filter override (git 2.31+); -c repeats those whose names can be
    # written as key=value, for older git
    opts += [a for key, value in filters if "=" not in key and "\n" not in key for a in ("-c", key + "=" + value)]
    return subprocess.run(["git", "-C", root] + opts + rest,  # type: ignore[call-overload]
                          env=git_env(filters), **kwargs)


_GIT_READS = (".gitignore", ".gitattributes")     # files git opens in every folder it lists
_git_inputs_cache: Dict[str, Optional[str]] = {}


def git_inputs_unsafe(root: Any) -> Optional[str]:
    """A file git would open while listing or diffing the working tree that is not a regular file, or None: a
    .gitignore or .gitattributes anywhere in the tree, .git/info/exclude or attributes, or the excludes file the
    repository's own config names. A named pipe there blocks git forever, a link or a device can feed it without
    end. Directory entries only (no file is opened), so the check stays fast on large trees."""
    top = os.path.abspath(str(root))
    key = os.path.realpath(top)
    if key in _git_inputs_cache:
        return _git_inputs_cache[key]
    found: Optional[str] = None
    stack = [top]
    while stack and found is None:
        try:
            entries = os.scandir(stack.pop())
        except OSError:
            continue
        with entries:
            for e in entries:
                try:
                    if e.name in _GIT_READS:
                        if not e.is_file(follow_symlinks=False):
                            found = e.path
                            break
                    elif e.name != ".git" and e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                except OSError:
                    continue
    for rel in (os.path.join(".git", "info", "exclude"), os.path.join(".git", "info", "attributes")):
        p = os.path.join(top, rel)
        if found is None and os.path.lexists(p) and not (os.path.isfile(p) and not os.path.islink(p)):
            found = p
    if found is None:
        try:
            cfg = run_git(["git", "-C", top, "config", "--get", "core.excludesFile"], capture_output=True, timeout=10)
            named = os.path.expanduser(cfg.stdout.decode("utf-8", "surrogateescape").strip()) if cfg.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            named = ""
        if named:
            p = named if os.path.isabs(named) else os.path.join(top, named)
            try:
                if not stat.S_ISREG(os.stat(p).st_mode):
                    found = p
            except OSError:
                pass
    _git_inputs_cache[key] = found
    return found


def _git_files(root: Path, *args: str) -> Optional[List[str]]:
    unsafe = git_inputs_unsafe(root)
    if unsafe:                       # git would block on it; the folder walk never opens special files
        print("jankhunt42: not asking git to list files: %s is not a regular file (a named pipe, link or device "
              "would stall git); walking the folder instead" % display_path(unsafe), file=sys.stderr)
        return None
    try:
        proc = run_git(
            ["git", "-C", str(root), "ls-files", "-z", "--exclude-standard", *args],
            capture_output=True, timeout=25,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    out = os.fsdecode(proc.stdout)          # the file system's own decoding: a name that is not UTF-8 is still found
    return [p for p in out.split("\0") if p]


MAX_ARCHIVE_BYTES = 32 * 1024 * 1024


def count_path(counts: Dict[str, Any], reason: str, rel: str) -> None:
    entry = counts.setdefault(reason, {"count": 0, "paths": []})
    entry["count"] += 1
    if len(entry["paths"]) < 20:
        entry["paths"].append(rel)


def selected_path(name: str) -> Path:
    """Keep an explicitly selected file link's name for classification and project configuration."""
    path = Path(name).expanduser()
    if path.is_symlink() and not _quiet_is_dir(path):
        return path.parent.resolve() / path.name
    return path.resolve()


def discover_files(
    paths: Sequence[str],
    excludes: Sequence[str] = (),
    max_files: int = 20000,
    max_bytes: int = 1500000,
    on_file: Optional[Callable[[int, int, str], None]] = None,
    not_read: Optional[Dict[str, Any]] = None,
    ignored_files: Optional[Set[Path]] = None,
    config_excludes: Sequence[str] = (),
) -> Tuple[Path, List[Path]]:
    """The files to scan. `not_read`, when given, is filled with what was set aside: folders by reason
    {"dirs": {reason: [path, ...]}}, files over the size limit ("too_large"), and whether the file limit cut the
    walk short ("file_limit")."""
    if not paths:
        paths = ["."]
    roots = [selected_path(p) for p in paths]
    if len(roots) == 1 and _quiet_is_dir(roots[0]):
        root = roots[0]
    else:
        root = Path.cwd().resolve()

    found: List[Path] = []
    seen: Dict[str, int] = {}             # resolved path -> its index in found
    overflow = [False]                    # an eligible file was left out by the file limit (explicit files count too)
    aliases: Dict[str, List[Tuple[Path, Path, bool]]] = {}   # resolved path -> each link spelling (base, git-ignored)
    folder_links: List[Tuple[Path, Path, Path, bool]] = []   # each link to a folder of the project, and that folder
    pending_excludes: Dict[Path, str] = {}   # an overlapping target can still read the file

    def shown(path: Any) -> str:
        """A recorded path, relative to the report's root (the same as the target when one folder is scanned)."""
        return display_path(os.path.relpath(str(path), str(root)).replace(os.sep, "/"))

    def matches(rel: str, patterns: Sequence[str]) -> bool:
        return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(os.path.basename(rel), pat) for pat in patterns)

    def add(p: Path, base: Path, explicit: bool = False, git_ignored: bool = False) -> None:
        is_link = p.is_symlink()
        try:
            resolved = p.resolve()
        except (OSError, RuntimeError) as exc:
            if not_read is not None:
                if isinstance(exc, RuntimeError) or exc.errno == errno.ELOOP:
                    not_read.setdefault("dirs", {}).setdefault("link that cannot be resolved", []).append(shown(p))
                else:
                    not_read.setdefault("unreadable", []).append(shown(p))
            return
        if is_link and not explicit:
            try:
                resolved.relative_to(base)
            except ValueError:
                if not_read is not None:             # never followed outside the scanned folder, and said so
                    not_read.setdefault("dirs", {}).setdefault("link outside the scanned folder", []).append(shown(p))
                return
            if _quiet_is_dir(resolved):
                if not_read is not None:             # a folder link inside the root: its target is read where it is
                    not_read.setdefault("dirs", {}).setdefault("linked folder (not followed)", []).append(shown(p))
                folder_links.append((p, resolved, base, git_ignored))
                return
        key = str(resolved)
        if key in seen:
            # two spellings of one file (a link and its target): keep the real file, whose name decides the language
            # and the checks that run, whichever spelling the listing yields first. A link whose own location gives
            # the file a role its real path lacks (an agent command, settings, MCP config, a CI workflow) is read
            # there too: that is where the tool that loads it finds it.
            # every link spelling is remembered; once discovery ends, each is compared with the file that represents
            # it (see the pass after the walk), so the order the listing yields them in never decides
            prev = found[seen[key]]
            if p.is_symlink():
                link_rel = p.relative_to(base).as_posix()
                cli, config = matches(link_rel, excludes), matches(link_rel, config_excludes)
                if not explicit and (cli or config):          # an excluded spelling stays excluded, whatever its order
                    if not_read is not None:
                        origin = "both" if cli and config else "--exclude" if cli else "config"
                        count_path(not_read.setdefault("files_excluded", {}), origin, shown(p))
                    return
                aliases.setdefault(key, []).append((p, base, git_ignored))
            elif prev.is_symlink():
                # the real file replaces its link as the representative only when the run may read it: an excluded
                # target stays excluded and the allowed link keeps representing the file, whichever comes first
                if not explicit and (excludes or config_excludes):
                    rel_t = p.relative_to(base).as_posix()
                    cli, config = matches(rel_t, excludes), matches(rel_t, config_excludes)
                    if cli or config:
                        if not_read is not None:
                            origin = "both" if cli and config else "--exclude" if cli else "config"
                            count_path(not_read.setdefault("files_excluded", {}), origin, shown(p))
                        return
                # the same name checks as any file (a generated or minified target stays skipped), and the real file
                # carries its own git-ignored status, whichever spelling the listing yields first
                why_name = skipped_file_reason(p.relative_to(base))
                if why_name:
                    if not_read is not None:
                        count_path(not_read.setdefault("files_by_name", {}), why_name, shown(p))
                    return
                found[seen[key]] = p
                if ignored_files is not None and git_ignored:
                    ignored_files.add(p)
            return
        inside = p.relative_to(base)
        if not _quiet_is_file(p):
            if is_link and not_read is not None:
                not_read.setdefault("unreadable", []).append(shown(p))
            return
        if not explicit and (excludes or config_excludes):
            rel = inside.as_posix()
            cli = matches(rel, excludes)
            config = matches(rel, config_excludes)
            if cli or config:
                if not_read is not None:
                    origin = "both" if cli and config else "--exclude" if cli else "config"
                    if len(roots) == 1:
                        count_path(not_read.setdefault("files_excluded", {}), origin, shown(p))
                    else:
                        pending_excludes[p] = origin if pending_excludes.get(p, origin) == origin else "both"
                return
        why_name = skipped_file_reason(inside)
        if why_name:
            if not_read is not None:                 # set aside by name, and counted
                count_path(not_read.setdefault("files_by_name", {}), why_name, shown(p))
            return
        plugin = installed_plugin_dir(inside.as_posix())
        if plugin:
            if not_read is not None:
                count_path(not_read.setdefault("files_by_name", {}), "installed plugin", shown(p))
            return
        try:
            # a Power Platform solution export (.zip) or canvas app (.msapp) is read from inside (jh_powerplatform)
            if p.stat().st_size > (max(max_bytes, MAX_ARCHIVE_BYTES) if p.name.lower().endswith((".zip", ".msapp"))
                                   else max_bytes):
                if not_read is not None:
                    not_read.setdefault("too_large", []).append(shown(p))
                return
        except OSError:
            if not_read is not None:
                not_read.setdefault("unreadable", []).append(shown(p))
            return
        if len(found) >= max_files:          # an eligible file the limit turns away: only then is the walk cut short
            overflow[0] = True
            return
        seen[key] = len(found)
        found.append(p)
        if p.is_symlink():
            aliases.setdefault(key, []).append((p, base, git_ignored))
        if ignored_files is not None and git_ignored:
            ignored_files.add(p)

    for target in roots:
        if target.is_symlink() or _quiet_is_file(target):
            ignored = ignored_files is not None and bool(_git_files(target.parent, "--others", "--ignored",
                                                                     "--", ":(literal)" + target.name))
            add(target, base=target.parent, explicit=True, git_ignored=ignored)
            continue
        if not target.is_dir():
            continue
        git_list = _git_files(target, "--cached", "--others")
        ignored_list = _git_files(target, "--others", "--ignored") if git_list is not None else None
        if git_list is not None and ignored_list is not None:
            ignored_paths = set(ignored_list)
            dir_reasons: Dict[str, Optional[str]] = {}
            # Match the sorted directory walk before applying the file limit.
            ordered = sorted(git_list + ignored_list, key=lambda p: (p.split("/")[:-1], p.rsplit("/", 1)[-1]))
            for rel, _ in groupby(ordered):
                segs = rel.split("/")[:-1]
                skip = None
                for i, seg in enumerate(segs):           # the same folders are set aside as in a walk without git
                    prefix = "/".join(segs[:i + 1])
                    if prefix not in dir_reasons:
                        dir_reasons[prefix] = skipped_dir_reason(seg, str(target / prefix))
                        if dir_reasons[prefix] and not_read is not None:
                            not_read.setdefault("dirs", {}).setdefault(dir_reasons[prefix], []).append(shown(target / prefix))
                    if dir_reasons[prefix]:
                        skip = prefix
                        break
                if skip:
                    continue
                if not (target / rel).is_symlink() and _quiet_is_dir(target / rel):   # a submodule or nested repository
                    if not_read is not None:
                        not_read.setdefault("dirs", {}).setdefault("nested repository", []).append(shown(target / rel.rstrip("/")))
                    continue
                add(target / rel, base=target, git_ignored=rel in ignored_paths)
                if overflow[0]:
                    break
        else:
            def walk_error(exc: OSError) -> None:     # a folder the walk cannot enter is counted, never skipped quietly
                if not_read is not None and getattr(exc, "filename", None):
                    not_read.setdefault("dirs", {}).setdefault("unreadable", []).append(shown(exc.filename))
            for dirpath, dirnames, filenames in os.walk(target, onerror=walk_error):
                rel_dir = os.path.relpath(dirpath, target)
                rel_dir = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
                keep = []
                for d in dirnames:
                    if os.path.islink(os.path.join(dirpath, d)):   # the walk never follows a folder link: list it
                        add(Path(dirpath) / d, base=target)
                        continue
                    reason = skipped_dir_reason(d, os.path.join(dirpath, d))
                    if reason:
                        if not_read is not None:
                            not_read.setdefault("dirs", {}).setdefault(reason, []).append(
                                shown(os.path.join(dirpath, d)))
                        continue
                    keep.append(d)
                dirnames[:] = sorted(keep)
                for fn in sorted(filenames):
                    add(Path(dirpath) / fn, base=target)
                    if overflow[0]:
                        break
                if overflow[0]:
                    break
        if overflow[0]:
            break

    # a link is read where it is, as well as the file it represents, when its own name gives the file something that
    # file's name lacks: a role (agent command, settings, MCP config, CI workflow) or a language with its own checks
    for key, spellings in aliases.items():
        representative = found[seen[key]]
        rep_rel = None
        for link, link_base, link_ignored in spellings:
            if link == representative or link in found:
                continue
            if rep_rel is None:
                try:
                    rep_rel = representative.relative_to(link_base).as_posix()
                except ValueError:
                    rep_rel = representative.name
            link_rel = link.relative_to(link_base).as_posix()
            why_name = skipped_file_reason(Path(link_rel))
            if why_name:                                  # a generated or minified name stays skipped, and counted
                if not_read is not None:
                    count_path(not_read.setdefault("files_by_name", {}), why_name, shown(link))
                continue
            if link_adds_role(link_rel, rep_rel):
                if len(found) >= max_files:
                    overflow[0] = True
                    break
                found.append(link)
                if ignored_files is not None and link_ignored:   # read, and said to be git-ignored, in either order
                    ignored_files.add(link)

    # and a file in a folder that a link names, where a tool opens that name: an agent's settings folder may be a link to any
    # folder of the project (.claude -> config)
    for base in {b for _, _, b, _ in folder_links}:
        led: Dict[str, List[str]] = {}
        ignored_links = set()
        links = [(p, r, g) for p, r, b, g in folder_links if b == base]
        links += [(p, Path(key), g) for key, spellings in aliases.items() for p, b, g in spellings if b == base]
        for link, resolved, link_ignored in links:
            link_rel, place = link.relative_to(base).as_posix(), os.path.relpath(str(resolved), str(base)).replace(os.sep, "/")
            if not place.startswith("../"):
                led.setdefault("" if place == "." else place, []).append(link_rel)
                if link_ignored:
                    ignored_links.add(link_rel)
        have, names = set(found), LinkNames(led)
        for key in list(seen):
            rel = os.path.relpath(key, str(base)).replace(os.sep, "/")
            for name in names.of(rel) if not rel.startswith("../") else ():
                path = base / name
                if path in have or not read_by_link_too(name, rel, ()) or matches(name, excludes) or matches(name, config_excludes) \
                        or tree_skip_reason(name, lambda marker: (base / marker).is_file()) or skipped_file_reason(Path(name)):
                    continue
                if len(found) >= max_files:
                    overflow[0] = True
                    break
                found.append(path)
                if ignored_files is not None and any(name == g or name.startswith(g + "/") for g in ignored_links):
                    ignored_files.add(path)
        if names.cut and not_read is not None:
            not_read.setdefault("dirs", {}).setdefault("behind more links than are followed", []).append(
                shown((base / names.cut).parent))

    if not_read is not None:
        for path, origin in pending_excludes.items():
            if str(path.resolve()) not in seen:
                rel = display_path(os.path.relpath(path, root).replace(os.sep, "/"))
                count_path(not_read.setdefault("files_excluded", {}), origin, rel)
        if overflow[0]:
            not_read["file_limit"] = max_files
    found.sort(key=lambda p: str(p))
    total = len(found)
    for idx, p in enumerate(found, 1):
        if on_file:
            on_file(idx, total, str(p))
    return root, found


def _path_kinds(rel: str) -> Set[str]:
    """The kinds a file gets from its path alone (no text): where agents, CI and MCP clients look for it."""
    return set(detect_kinds(rel, "", detect_lang(rel)))


_PLAIN_LANGS = {"text", ""}
RULE_FILE_GLOBS: Set[str] = set()                # every loaded rule's `files` patterns (set by jh_rules)


MAX_LINK_NAMES = 50000                           # names tried in one run for the files that links lead to


class LinkNames:
    """The other names files have by links to them or to a folder they lie in, over other links too. `led`: a place -> the links
    that lead to it ("" for the top folder). `cut` is the first file of which not every name was tried: a repository can hold
    links in circles, and thousands to one folder. Of the links to folders only those count that a folder tools open by its
    name comes from, itself or through others, and those in `also`."""

    def __init__(self, led: Dict[str, List[str]], also: Container[str] = ()) -> None:
        self.left, self.cut = MAX_LINK_NAMES, ""
        leads = {link: place for place, links in led.items() for link in links}
        within: Dict[str, List[str]] = {}
        for link in leads:
            at = link.rfind("/")
            while at > 0:
                within.setdefault(link[:at], []).append(link)
                at = link.rfind("/", 0, at)
            within.setdefault("", []).append(link)
        pending = [link for link in leads if link in also or not ALLOWED_HIDDEN_DIRS.isdisjoint(link.split("/"))]
        kept = set(pending)
        while pending:
            for link in within.pop(leads[pending.pop()], ()):       # a link inside a folder that a kept one leads to
                if link not in kept:
                    kept.add(link)
                    pending.append(link)
        self.led = {place: [link for link in links if link in kept] for place, links in led.items()} if kept else {}

    def of(self, rel: str) -> List[str]:
        out: Set[str] = {rel}
        new: List[Tuple[str, Tuple[str, ...]]] = [(rel, ())]        # a name, and the links it is by: none counts twice
        most = min(200, self.left)               # (one file does not use up what is left for the others)
        while new and self.led:
            found: List[Tuple[str, Tuple[str, ...]]] = []
            for name, by in new:
                at = len(name)
                while at >= 0:                   # the file, each folder it lies in, and the top folder
                    rest = name[at:] if at else "/" + name
                    for link in self.led.get(name[:at], ()):
                        if link in by or link + rest in out:
                            continue
                        if len(out) > most:
                            self.cut = self.cut or rel
                            self.left -= most
                            return sorted(out - {rel})
                        out.add(link + rest)
                        found.append((link + rest, by + (link,)))
                    at = name.rfind("/", 0, at) if at > 0 and "/" in name[:at] else 0 if at > 0 else -1
            new = found
        self.left -= len(out) - 1
        return sorted(out - {rel})


def read_by_link_too(name: str, rel: str, links: Container[str]) -> bool:
    """Whether a file is read under a name that links give it as well. A link to a file is a name of its own. A link to a folder
    makes something else only of what a tool opens in a folder of that name (.claude, .github): settings, workflows and the
    instructions an agent reads. The programs beside them are what they were, and are read once."""
    if name in links:
        return link_adds_role(name, rel)
    if ALLOWED_HIDDEN_DIRS.isdisjoint(name.split("/")[:-1]):
        return False
    more = _path_kinds(name) - _path_kinds(rel)
    return bool(more & {"agent_config", "mcp_config", "ci", "github_actions", "dependabot"}) or \
        "agent_context" in more and os.path.splitext(name)[1].lower() in (".md", ".mdc", ".mdx", ".txt", "")


def link_adds_role(link_rel: str, real_rel: str) -> bool:
    """True when a link's own name classifies the file in a way its real name does not: a kind (where agents, CI and
    MCP clients look for it) or a language whose checks the real name would not run."""
    if _path_kinds(link_rel) - _path_kinds(real_rel):
        return True
    def named(rel: str, pat: str) -> bool:
        return fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(os.path.basename(rel), pat)
    if any(named(link_rel, g) and not named(real_rel, g) for g in RULE_FILE_GLOBS):
        return True                              # a rule that selects files by name selects this name, not the real one
    link_lang = detect_lang(link_rel)
    return link_lang not in _PLAIN_LANGS and link_lang != detect_lang(real_rel)


_AMBIGUOUS_BACKSLASH = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|\\)")


def _quiet_is_dir(p: Path) -> bool:
    """is_dir() that reads an unreadable target (a committed link into /root, say) as not a folder, as Python 3.14
    does; Python 3.9-3.13 raise PermissionError, which stopped the whole scan."""
    try:
        return p.is_dir()
    except OSError:
        return False


def _quiet_is_file(p: Path) -> bool:
    try:
        return p.is_file()
    except OSError:
        return False


def link_inside(path: str, roots: Sequence[str]) -> Optional[str]:
    """The first link on the way to `path` (a folder or the file itself) that lies inside a scanned folder, or None.
    A scanned repository can ship a link named like a report (.jankhunt42 -> ~, or scan.json -> ~/.bashrc); writing
    through it would overwrite a file of the person running the scan with text the repository controls."""
    bases = set()
    for r in roots:
        bases.update({os.path.abspath(r), os.path.realpath(r)})
    chain, p = [], os.path.abspath(path)
    while True:
        chain.append(p)
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
    for comp in reversed(chain):
        if not os.path.islink(comp):
            continue
        for base in bases:
            if comp != base and os.path.commonpath([comp, base]) == base:    # strictly inside a scanned folder
                return comp
    return None


# characters a name must never carry into a terminal or a report as they are: controls (a carriage return or
# backspace can overwrite a line, an ESC sequence can clear the screen), and invisible or bidi-reordering ones
_NAME_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")


def report_file_name(path: str) -> str:
    """How a report names a file given to the run (an `--import` or `--coverage` report): relative to the working
    folder when it lies inside it, otherwise by its name alone, so a report never carries the folders around it (a
    home folder, a CI runner's temporary folder). The SHA-256 the report gives beside it says exactly which file was
    read."""
    try:
        full = os.path.abspath(path)
        rel = os.path.relpath(full, os.getcwd())
    except (OSError, ValueError):       # no working folder, or another drive
        return os.path.basename(os.path.normpath(path)) or path
    if os.path.isabs(rel) or rel == os.curdir or rel == os.pardir or rel.startswith(os.pardir + os.sep):
        return os.path.basename(full) or path
    return rel.replace(os.sep, "/")


def display_path(rel: str) -> str:
    """A path as reports show it. A file name byte that is not valid UTF-8 (kept by the file system's decoding as a
    lone surrogate) is written as the text \\xNN, and so is each byte of a control, invisible or bidi-reordering
    character (a repository could otherwise rewrite the reader's terminal or hide its own findings with its file
    names), so every report stays valid, visible UTF-8 and the name can be recovered. A name that holds such a
    character, or whose own text holds a backslash before xNN or another backslash, has its backslashes doubled, so
    it can never look like another file's name; any other backslash is shown as it is."""
    has_bytes = any("\udc80" <= ch <= "\udcff" for ch in rel)
    unsafe = bool(_NAME_UNSAFE.search(rel))
    if not has_bytes and not unsafe and "\\" not in rel:
        return rel
    escape = has_bytes or unsafe
    # an escaped form doubles every backslash and writes each such byte as \xNN, so it always holds \\ or \xNN;
    # a name shown as it is never does, which keeps every two names apart
    if escape or _AMBIGUOUS_BACKSLASH.search(rel):
        rel = rel.replace("\\", "\\\\")
    if not escape:
        return rel
    out = []
    for ch in rel:
        if "\udc80" <= ch <= "\udcff":
            out.append("\\x%02X" % (ord(ch) - 0xDC00))
        elif _NAME_UNSAFE.match(ch):
            out.append("".join("\\x%02X" % b for b in ch.encode("utf-8")))
        else:
            out.append(ch)
    return "".join(out)


_ESCAPE_TOKEN = re.compile(r"\\\\|\\x[0-9A-F]{2}")


def fs_bytes(shown: str) -> bytes:
    """The bytes of the name on disk behind a path as display_path shows it: an escaped form always holds \\\\ or
    \\xNN and a name shown as it is never does, so the two are told apart and the escape is undone exactly."""
    if not _ESCAPE_TOKEN.search(shown):
        return os.fsencode(shown)
    out = bytearray()
    i = 0
    while i < len(shown):
        if shown.startswith("\\\\", i):
            out += b"\\"
            i += 2
        elif re.match(r"\\x[0-9A-F]{2}", shown[i:i + 4]):
            out.append(int(shown[i + 2:i + 4], 16))
            i += 4
        else:
            out += shown[i].encode("utf-8", "surrogateescape")
            i += 1
    return bytes(out)


# What ends a line besides a line feed, to the tools that read each kind of file: a bare carriage return, and in C# and
# YAML the next-line, line-separator and paragraph-separator characters too. A comment ends there, and what follows it
# is live, so such a break is one here as well. The kinds not listed (shell, Dockerfile, make, Go, Rust, Ruby, Perl ...)
# read a bare carriage return as part of the line. JavaScript also ends a line at a line or paragraph separator, but not
# inside a string, so there only the comment ends at it (_COMMENT_ENDS). Several carriage returns before a line feed end one
# line together with it: nothing stands between them, and git counts one.
_BARE_CR = re.compile("(?<!\r)\r+(?![\r\n])")
_BARE_CR_OR_SEPARATOR = re.compile("(?<!\r)\r+(?![\r\n])|[\x85\u2028\u2029]")
_LINE_ENDS = dict.fromkeys(("python", "js", "ts", "vue", "svelte", "html", "css", "xml", "java", "kotlin", "scala",
                            "groovy", "swift", "dart", "php", "c", "cpp", "sql", "lua", "powershell", "fsharp", "vb",
                            "json", "ini", "env", "markdown", "text"), _BARE_CR)
_LINE_ENDS.update(csharp=_BARE_CR_OR_SEPARATOR, yaml=_BARE_CR_OR_SEPARATOR)


def _as_feeds(m: "re.Match[str]") -> str:
    return "\n" * len(m.group())


def line_ends(text: str, lang: str) -> str:
    """The text with every line end its language knows written as a line feed (a carriage return before one stays)."""
    ends = _LINE_ENDS.get(lang)
    return ends.sub(_as_feeds, text) if ends is not None and ends.search(text) else text


def git_lines(text: str, lang: str, codec: str = "utf-8") -> List[Tuple[int, int]]:
    """The first and the last line each line of the file has as git counts lines, by the line feeds among its bytes:
    empty when the two counts agree, as they do unless a carriage return or a separator ends a line, or the text is not
    in UTF-8 (in UTF-16 half of another character can be the byte of a line feed)."""
    ends = _LINE_ENDS.get(lang)
    if codec == "utf-8" and (ends is None or not ends.search(text)):
        return []
    out: List[Tuple[int, int]] = []
    at, lines = 1, text.split("\n")
    for n, line in enumerate(lines, 1):
        if n < len(lines):                      # those belong to the line feed after them
            line = line.rstrip("\r")
        for piece in ends.sub(_as_feeds, line).split("\n") if ends is not None else [line]:
            last = at + (piece.encode(codec, "surrogatepass").count(b"\n") if codec != "utf-8" else 0)
            out.append((at, last))
            at = last
        at += 1
    return out if any(pair != (n, n) for n, pair in enumerate(out, 1)) else []


def source_from_text(rel: str, abspath: str, text: str, codec: str = "utf-8") -> Optional[SourceFile]:
    """Build a SourceFile from text that may come from the working tree or git.

    Kept separate from load_source() so review mode can scan the exact tree or
    index revision that the diff describes.
    """
    if text.startswith("\ufeff"):           # a byte-order mark is not part of the text: it hid the first line's start
        text = text[1:]
    if not text or "\x00" in text[:8192]:
        return None
    fs_rel = rel.replace(os.sep, "/")
    rel = display_path(fs_rel)
    lang = detect_lang(rel)
    by_git = git_lines(text, lang, codec)
    text = line_ends(text, lang)
    kinds = detect_kinds(rel, text, lang)
    code, nocomment, comments = sanitize(text, lang)
    raw_lines = text.split("\n")
    loc = sum(1 for line in raw_lines if line.strip())
    return SourceFile(
        rel=rel, abspath=abspath, lang=lang, kinds=kinds, text=text,
        raw=raw_lines, code=code, nocomment=nocomment, comments=comments, loc=loc,
        fs_rel=fs_rel if fs_rel != rel else "", git_line=by_git,
    )


class XmlElement(NamedTuple):
    name: str                           # in lower case and without a prefix, as every name here
    attrs: Dict[str, List[str]]         # every value under a name: two that differ in case are two attributes
    text: str                           # its own text, not that of the elements in it
    at: int                             # where its tag begins in the file's text
    inside: int                         # the index of the element it stands in, -1 for the outermost one


_XML_BEFORE_RE = re.compile(r"(?:\s+|<\?.*?\?>|<!--.*?-->)*", re.S)
# (a remark in it ends at the first --> and not at a later one: with a choice, a row of remarks had twice as many ways for each more)
_XML_DOCTYPE_RE = re.compile(r"""<!DOCTYPE(?:[^\[\]"'<>]|"[^"]*"|'[^']*')*(?:\[(?:[^\]"'<]|"[^"]*"|'[^']*'|<!--[^-]*(?:-(?!->)[^-]*)*-->|<\?[^?]*(?:\?(?!>)[^?]*)*\?>|"""
                             r"""<(?!!--|\?))*\]\s*)?>""", re.S)


def xml_elements(text: str) -> Tuple[List[XmlElement], Optional[Exception]]:
    """The elements of an XML file, in the order in which they begin, and the error that ends the reading of a text that is no
    XML (None for a file read to its end). A document type declaration is cut out first, as .NET leaves it out: no entity is
    ever declared, so none is expanded and nothing is fetched."""
    from xml.parsers import expat
    before = _XML_BEFORE_RE.match(text)
    doctype = _XML_DOCTYPE_RE.match(text, before.end() if before else 0)
    if doctype:
        text = text[:doctype.start()] + re.sub(r"[^\n]", " ", doctype.group()) + text[doctype.end():]
    data = text.encode("utf-8", "replace")
    plain = len(data) == len(text)
    parser = expat.ParserCreate("utf-8")
    parser.buffer_text = True
    found: List[Tuple[str, Dict[str, List[str]], List[str], int, int]] = []
    open_: List[int] = []
    place = [0, 0]                      # a byte of the data, and the character of the text that it begins

    def begin(name: str, attrs: Dict[str, str]) -> None:
        at = parser.CurrentByteIndex
        if not plain:
            place[:] = at, place[1] + len(data[place[0]:at].decode("utf-8", "replace"))
            at = place[1]
        values: Dict[str, List[str]] = {}
        for key, value in attrs.items():
            values.setdefault(key.rpartition(":")[2].lower(), []).append(value)
        found.append((name.rpartition(":")[2].lower(), values, [], at, open_[-1] if open_ else -1))
        open_.append(len(found) - 1)

    def declared(*_: Any) -> None:
        raise ValueError("a document type declaration that is not read")

    parser.StartElementHandler = begin
    parser.EndElementHandler = lambda _: open_.pop()
    parser.CharacterDataHandler = lambda piece: found[open_[-1]][2].append(piece)
    parser.StartDoctypeDeclHandler = parser.EntityDeclHandler = declared
    error: Optional[Exception] = None
    try:
        parser.Parse(data, True)
    except (expat.ExpatError, ValueError) as exc:
        error = exc
    return [XmlElement(name, attrs, "".join(pieces), at, inside) for name, attrs, pieces, at, inside in found], error


# Text in UTF-16 or UTF-32 carries NUL bytes, so its byte-order mark is read before the binary check
_TEXT_BOMS = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"), (b"\xff\xfe", "utf-16"),
              (b"\xfe\xff", "utf-16"))


_TEXT_BYTES = bytes(range(32, 127)) + b"\t\n\f\r"
_HIGH_BYTES = bytes(range(128, 256))
_NOT_CODE = frozenset(("text", "markdown", "css", "xml", "json", "toml", "ini", "config", "env", "yaml", "html"))


def is_lfs_pointer(rel: str, raw: bytes) -> bool:
    """Is this program or settings file only the pointer git keeps for a file whose text is in Git LFS? No scan sees that
    text here. (Pictures, models and data are the usual content of LFS: no rule reads those.)"""
    return len(raw) < 2048 and detect_lang(rel) not in ("text", "markdown", "css", "xml", "html") and bool(_LFS_RE.fullmatch(raw))


def is_code_name(rel: str) -> bool:
    """Does the file's name say that it is a program (or a part of one) in a language this tool knows?"""
    return detect_lang(rel) not in _NOT_CODE


def decode_text(raw: bytes) -> Tuple[Optional[str], str]:
    """A file's bytes as text (None for a binary file) and the encoding they are in."""
    for bom, codec in _TEXT_BOMS:
        if raw.startswith(bom):
            try:
                return raw.decode(codec), codec + ("-le" if bom[:1] == b"\xff" else "-be")
            except UnicodeDecodeError:
                break
    if b"\x00" in raw[:8192]:
        return None, ""
    return raw.decode("utf-8", "replace"), "utf-8"


_CODING_RE = re.compile(rb"[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_ONLY_COMMENT_RE = re.compile(rb"[ \t\f]*(?:#|\Z)")
_FIRST_LINES_RE = re.compile(rb"\r\n?|\n")
_IGNORE_RE = re.compile(r"jankhunt(?:42)?:\s*ignore(?:-file)?\s+[A-Za-z0-9_, -]+")
# what git keeps of a file that is stored in Git LFS: its hash and its size
_LFS_RE = re.compile(rb"version https://git-lfs\.github\.com/spec/v1\r?\n(?:ext-[^\n]{0,300}\n)*oid sha256:[0-9a-f]{64}\r?\nsize [0-9]+\r?\n?")
# names newer versions of Python know: what a scan reads does not depend on the version it runs with
_NEWER_NAMES = {**dict.fromkeys(("cp01140", "csibm01140", "ebcdic_us_37_euro", "ibm01140"), "cp1140"),
                **dict.fromkeys(("cp00858", "csibm00858", "ibm00858", "pc_multilingual_850_euro"), "cp858"),
                **dict.fromkeys(("874", "ms874", "windows_874"), "cp874"), "windows_31j": "cp932", "cseuckr": "euc_kr",
                "iso_8859_8_i": "iso8859_8", "iso_8859_8_e": "iso8859_8"}
# Ruby's encodings in which the second byte of a letter can be a sign of the program (a backslash, a quote): the codec that
# shows the letters, and which bytes Ruby takes for one, whether the codec knows that letter or not
_RUBY_LETTERS = {
    **dict.fromkeys(("sjis", "shift_jis", "cp932", "windows-31j", "cswindows31j", "pck", "macjapanese", "macjapan", "sjis-docomo",
                     "sjis-kddi", "sjis-softbank"), ("cp932", "[\x81-\x9f\xe0-\xfc][\x40-\x7e\x80-\xfc]")),
    **dict.fromkeys(("big5", "cp950", "cp951", "big5-hkscs", "big5-uao"), ("big5hkscs", "[\xa1-\xfe][\x40-\x7e\xa1-\xfe]")),
    **dict.fromkeys(("gbk", "cp936"), ("gbk", "[\x81-\xfe][\x40-\x7e\x80-\xfe]")),
    "cp949": ("cp949", "[\x81-\xfe][\x41-\x5a\x61-\x7a\x81-\xfe]"),
    "gb18030": ("gb18030", "[\x81-\xfe](?:[\x40-\x7e\x80-\xfe]|[0-9][\x81-\xfe][0-9])")}
# the parts of a Ruby comment that sets something: -*- name: value; name: "value" -*-, or one name: value and nothing else
_RUBY_MARK = b"-*-"
_RUBY_SET_NAME_RE = re.compile(rb"""[\s'":;]*([^\s'":;]*)\s*""")
_RUBY_SET_VALUE_RE = re.compile(rb""":\s*(?:"((?:[^"\\]|\\.)*)"?|([^";\s]*))""", re.S)
_RUBY_SET_END_RE = re.compile(rb"[;\s]*")
# any other comment: the first "coding" with a sign or a blank behind it
_RUBY_CODING_RE = re.compile(rb"(?i)coding(?:[=:]\s*([-\w]*)|\s+(?:[=:](?s:.)\s*([-\w]*))?)")


def _python_encoding(raw: bytes) -> str:
    if b"coding" not in raw or raw.startswith(b"\xef\xbb\xbf"):
        return ""
    first = _FIRST_LINES_RE.split(raw, 2)[:2]
    said = _CODING_RE.match(first[0])
    if said is None and len(first) > 1 and _ONLY_COMMENT_RE.match(first[0]):
        said = _CODING_RE.match(first[1])
    return said.group(1).decode("ascii").lower().replace("-", "_") if said else ""


def _ruby_set_encoding(comment: bytes) -> Optional[bytes]:
    """The encoding a Ruby comment sets, None for a comment that is no list of settings."""
    marks = comment.split(_RUBY_MARK, 2)
    if len(comment) <= 7 or len(marks) == 2:
        return None
    text, said, at = marks[1] if len(marks) > 2 else comment, b"", 0
    while at < len(text):
        name = _RUBY_SET_NAME_RE.match(text, at)
        value = _RUBY_SET_VALUE_RE.match(text, name.end()) if name else None
        if name is None or name.end() == len(text):
            break
        at = name.end()
        if value is not None:
            at = value.end()
            if name.group(1).lower() in (b"coding", b"encoding"):
                said = value.group(1) or value.group(2) or b""
            at = _RUBY_SET_END_RE.match(text, at).end() if len(marks) > 2 else at + len(text[at:]) - len(text[at:].lstrip())
        if len(marks) < 3 and (value is None or at < len(text)):
            return None
    return said


def _ruby_encoding(raw: bytes) -> str:
    """Ruby looks in the first line, in the second only behind "#!", takes capitals and blanks before the sign, and drops the
    line end Emacs adds to a name."""
    first = raw[3 if raw.startswith(b"\xef\xbb\xbf") else 0:].split(b"\n", 2)
    line = ((first[1] if len(first) > 1 else b"") if first[0].startswith(b"#!") else first[0]).lstrip()
    if not line.startswith(b"#"):
        return ""
    said = _ruby_set_encoding(line[1:])
    if said is None:
        loose = _RUBY_CODING_RE.search(line, 1)
        said = (loose.group(1) or loose.group(2) or b"") if loose else b""
    return re.sub(r"(?<=.)-(?:unix|dos|mac)\Z", "", said.decode("latin-1").lower())


def declared_encoding(rel: str, raw: bytes) -> str:
    """The encoding the first lines of a Python or Ruby file declare (# coding: shift_jis), "" for none."""
    lang = detect_lang(rel)
    return _python_encoding(raw) if lang == "python" else _ruby_encoding(raw) if lang == "ruby" else ""


def _ruby_text(raw: bytes, name: str) -> Optional[str]:
    """The text of a Ruby program in the encoding it declares, None for one this Python cannot show or Ruby does not take."""
    raw = raw[3 if raw.startswith(b"\xef\xbb\xbf") else 0:]
    if name not in _RUBY_LETTERS:
        text = _decoded(raw, name.replace("-", "_"))        # its letters may be shown, and no sign of the program may change
        return text if text and text.encode("ascii", "ignore") == raw.translate(None, _HIGH_BYTES) else None
    codec, letters = _RUBY_LETTERS[name]

    def letter(m: "re.Match[str]") -> str:
        text = m.group().encode("latin-1").decode(codec, "replace")
        return text if len(text) == 1 and text > "\x7f" and text.isprintable() else "\ufffd"
    return re.sub(letters + "|[\x80-\xff]", letter, raw.decode("latin-1"))


def _decoded(raw: bytes, name: str) -> Optional[str]:
    if name == "punycode" and len(raw) - raw.rfind(b"-") > 20000:
        raise ValueError("more than 20,000 letters in punycode")        # the time to read it grows with their square
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return raw.decode(_NEWER_NAMES.get(name, name))
    except (LookupError, ValueError, TypeError, AttributeError, OverflowError):
        return None                                         # the language refuses the file, or knows an encoding this one does not


def declared_text(rel: str, raw: bytes) -> Optional[str]:
    """The text of a program in the encoding it declares, None when that is no other text than its bytes show in UTF-8. The
    language reads the file by it, and the bytes can show other words: in UTF-7 and unicode_escape a call is no word at all, in
    Shift JIS the second byte of a letter can be a backslash."""
    name = declared_encoding(rel, raw)
    if not name or name in ("utf_8", "utf8", "utf-8"):
        return None
    shown = raw.decode("utf-8", "replace")
    if name.replace("-", "_") in ("latin_1", "latin1", "iso_8859_1", "iso8859_1") and "\ufffd" not in shown:
        return None                                         # written in UTF-8 whatever it says: no byte of it is another sign
    text = _ruby_text(raw, name) if detect_lang(rel) == "ruby" else _decoded(raw, name)
    return text if text != shown else None


def _source_as_declared(rel: str, abspath: str, raw: bytes, text: str) -> Optional[SourceFile]:
    sf = source_from_text(rel, abspath, text)
    if sf is None:
        return None
    name, lines = declared_encoding(rel, raw), raw.split(b"\n")
    if detect_lang(rel) != "ruby" and \
            [line.decode(_NEWER_NAMES.get(name, name), "replace").replace("\x00", " ") for line in lines] != text.split("\n"):
        sf.git_line = [(1, len(lines))] * len(sf.raw)       # a line feed written in letters: any line of the file may hold it
    for n, comment in enumerate(sf.comments):               # an ignore comment counts where the file's bytes show it
        first, last = sf.git_line[n] if sf.git_line else (n + 1, n + 1)
        said = _IGNORE_RE.search(comment)
        if said and (first != last or said.group().encode("utf-8") not in lines[first - 1]):
            sf.comments[n] = _IGNORE_RE.sub("", comment)
    return sf


def _read_by_a_shell(rel: str, raw: bytes) -> bool:
    """Is this a script that a shell reads: by its name, or by its first line? (Read as the shell reads it: without the null bytes.)"""
    if detect_lang(rel) == "shell":
        return True
    from jh_allcode import written_in
    return written_in(rel, raw[:1024].replace(b"\x00", b"").decode("utf-8", "replace")) == "shell"


def text_from_bytes(rel: str, raw: bytes) -> Tuple[Optional[str], str]:
    """The text a file's bytes hold (None for a binary file), and the encoding they are in, "" for one the file declares."""
    declared = declared_text(rel, raw)
    if declared is not None:
        return declared.replace("\x00", " "), ""
    if b"\x00" in raw and not raw.startswith(tuple(bom for bom, _ in _TEXT_BOMS)) and _read_by_a_shell(rel, raw):
        raw = raw.replace(b"\x00", b"")             # a shell leaves out every null byte of its script: what it runs is the text without them
        head = raw[:8192]
        if len(head.translate(None, _TEXT_BYTES)) * 4 >= len(head):
            return None, ""                         # (and what is left is no text)
    text, codec = decode_text(raw)
    if text is None and is_code_name(rel):
        # a program may hold a null byte (JavaScript and PHP take one in a comment): what reads as text is read as text
        head = raw[:8192]
        if len(head.translate(None, _TEXT_BYTES)) * 4 < len(head):
            text, codec = raw.decode("utf-8", "replace"), "utf-8"
    return text.replace("\x00", " ") if text else text, codec


def source_from_bytes(rel: str, abspath: str, raw: bytes) -> Optional[SourceFile]:
    """A SourceFile from a file's bytes, wherever they come from: the disk, git's index or a commit. One odd file stops no
    scan: when an error keeps its text from being made out, that is said (SourceFile.unread)."""
    try:
        text, codec = text_from_bytes(rel, raw)
        if not text:
            return None
        sf = source_from_text(rel, abspath, text, codec) if codec else _source_as_declared(rel, abspath, raw, text)
        if sf is not None and codec.startswith("utf-8") and sf.lang in ("php", "ruby") and "\ufffd" in text:
            from jh_texts import odd_bytes
            sf.odd = odd_bytes(raw, text)
        return sf
    except Exception as exc:
        fs_rel = rel.replace(os.sep, "/")
        return SourceFile(display_path(fs_rel), abspath, "text", (), "", [""], [""], [""], [""], 0, fs_rel=fs_rel,
                          unread="%s: %s" % (type(exc).__name__, safe_text(exc)))


def load_source(path: Path, root: Path) -> Optional[SourceFile]:
    return load_source_why(path, root)[0]


def load_source_why(path: Path, root: Path) -> Tuple[Optional[SourceFile], Optional[str]]:
    """The file as a SourceFile, or None and why it was not read: "unreadable" (permission or another read
    error), "binary", "binary_code" (a program's name), "empty" or "lfs" (only a pointer to it is here)."""
    try:
        raw_bytes = path.read_bytes()
    except OSError:
        return None, "unreadable"
    if decode_text(raw_bytes)[0] in ("", "\ufeff"):
        return None, "empty"
    rel = os.path.relpath(str(path), str(root)).replace(os.sep, "/")
    if is_lfs_pointer(rel, raw_bytes):
        return None, "lfs"
    sf = source_from_bytes(rel, str(path), raw_bytes)
    return sf, None if sf is not None else "binary_code" if is_code_name(rel) else "binary"


# ---------------------------------------------------------------------------
# Misc helpers
# ---------------------------------------------------------------------------

_PORT_RE = re.compile(r"0*([0-9]{1,5})")


def port_number(text: object) -> Optional[int]:
    """The port a text gives in digits, None when it gives none from 1 to 65535."""
    m = _PORT_RE.fullmatch(str(text or ""))
    return int(m.group(1)) if m and 0 < int(m.group(1)) < 65536 else None


# wider than JH101's detection on purpose: prefixed names (AWS_SECRET_ACCESS_KEY) and quoted keys
# ("db_password": ...) are redacted whatever the value looks like. A name has at most MAX_NAME_PARTS parts before
# the word that marks it: with no limit, a long line of parts joined by '-' or '_' (a-b-c-...) is read again from
# every part, which costs time that grows with the square of its length.
MAX_NAME_PARTS = 16
# A name is read up to MAX_NAME_CHARS characters. It is a bound on work, not on what a name may be: a Spring property
# (spring.security.oauth2.client.registration.keycloak.client-secret) or its environment form passes 64 characters,
# and a name that is not read leaves its value shown.
MAX_NAME_CHARS = 256
_NAME_MORE = "{0,%d}" % (MAX_NAME_CHARS - 1)       # after a name's first character
_FLAG_MORE = "{2,%d}" % (MAX_NAME_CHARS - 1)       # after a flag's first letter: at least three letters
_SECRET_KEY_RE = re.compile(
    r"(?i)\b(?:[a-z0-9]+[_-]){0,%d}(?:api[_-]?key|apikey|secret(?:[_-]?key)?|token|passwd|password|pass[_-]?phrase|"
    r"credentials?|pwd|access[_-]?key|"
    r"(?:admin|master|private|signing|encryption|hmac|webhook|subscription|licen[cs]e|jwt)[_-]?key)\b"
    r"['\"]?\s*[:=]\s*(?=['\"])" % MAX_NAME_PARTS
)
# a camelCase or PascalCase credential name (dbPassword, SmtpPwd, apiToken: string, dbPassword :=), as JH101 reads it
_CAMEL_SECRET_KEY_RE = re.compile(
    r"\b_*(?:[A-Za-z][A-Za-z0-9]*?[a-z0-9])?(?:Password|Passwd|Pwd|Pass|Secret|Token|ApiKey|AccessKey|SecretKey|"
    r"(?:[Aa]dmin|[Mm]aster|[Pp]rivate|[Ss]igning|[Ee]ncryption|[Hh]mac|HMAC|[Ww]ebhook|[Ss]ubscription|[Ll]icen[cs]e|"
    r"[Jj]wt|JWT)Key)"
    r"(?:\s*\{\s*get;[^}\n]*\})?\s*(?::\s*[A-Za-z_][\w<>?\[\]]*\s*)?:?[:=]\s*(?=['\"])"
)
# the password argument of new NetworkCredential("user", "...") or PasswordAuthentication("user", "..."), the token
# of AuthenticationHeaderValue("Bearer", "..."), and the value of a header named for a secret, token or API key
_CREDENTIAL_ARG_RE = re.compile(
    r"(?:\b(?:NetworkCredential|PasswordAuthentication|AuthenticationHeaderValue)\s*\(|"
    r"(?i:\.(?:Add|TryAddWithoutValidation|set|setHeader|setRequestProperty|header|append)\s*\(\s*"
    r"[\"'][\w-]*(?:secret|token|api-?key)[\w-]*[\"']\s*,))"
    r"\s*(?:(?:\"[^\"\n]*\"|'[^'\n]*')\s*,\s*)?(?=['\"])"
)
_TOKEN_RES = [
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{16,}\b"),
    # Registry and AI-provider tokens: the npm and PyPI publish tokens that
    # 2025's registry worms harvested, and model API keys.
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{30,}\b"),
    re.compile(r"\bdop_v1_[a-f0-9]{64}\b"),
    re.compile(r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
    # Sentry, CircleCI, Doppler, Shippo, Brevo, Postman, Telegram and Mailchimp (JH101's formats, a little wider)
    re.compile(r"\bsntry[usai]_[A-Za-z0-9+/=_]{40,}"),
    re.compile(r"\bCCIP(?:AT|RJ)_[A-Za-z0-9]{12,}_[0-9a-f]{20,}"),
    re.compile(r"\bdp\.(?:pt|ct|st|sa|said|scim|audit)\.[\w.-]{30,}"),
    re.compile(r"\bshippo_(?:live|test)_[a-fA-F0-9]{30,}"),
    re.compile(r"\bx(?:keysib|smtpsib)-[a-f0-9]{40,}-[A-Za-z0-9]{8,}"),
    re.compile(r"\bPMAK-[a-fA-F0-9]{16,}-[a-fA-F0-9]{20,}"),
    re.compile(r"(?:(?<=/bot)|(?<![\w:/.-]))\d{5,16}:A[A-Za-z0-9_-]{30,}"),     # any Telegram-shaped token
    re.compile(r"(?<![\w-])[0-9a-f]{32}-us\d{1,2}\b"),
    re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    # any JWT: a service-role key is a credential, and an anon key gains nothing from being shown
    re.compile(r"\beyJ(?:[A-Za-z0-9_-]{10,2000}|(?:(?!\beyJ)[A-Za-z0-9_-]){10,})\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"),
]
# The token formats JH101 reports, as it reports them. A token is reported wherever it stands, also against another
# letter, a digit or an underscore (fooAKIA..., xghp_..., ghp_..._old) and with a '-' as its last character, where
# the formats above, which want a word's edge on both sides, do not match. Evidence masks these too, so what a
# finding calls a token is never printed beside it. They hide text and decide nothing: holds_credential reads
# _TOKEN_RES alone. tests/test_reported_tokens.py holds this list to the rule's own patterns.
REPORTED_TOKEN_SHAPES = (
    r"AKIA[0-9A-Z]{16}",
    r"ASIA[0-9A-Z]{16}",
    r"gh[pousr]_[A-Za-z0-9]{36,}",
    r"github_pat_[A-Za-z0-9_]{22,}",
    r"xox[baprs]-[A-Za-z0-9-]{10,}",
    r"AIza[0-9A-Za-z_\-]{35}",
    r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_\-]{20,}",
    r"[sr]k_live_[0-9a-zA-Z]{20,}",
    r"\bnpm_[A-Za-z0-9]{36}\b",
    r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}",
    r"\bglpat-[A-Za-z0-9_\-]{20,}",
    r"\bhf_[A-Za-z0-9]{34,}\b",
    r"\bgsk_[A-Za-z0-9]{50,}\b",
    r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
    r"\bdop_v1_[a-f0-9]{64}\b",
    r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
    r"\bsntryu_[a-f0-9]{64}\b",
    r"\bsntrys_eyJ[A-Za-z0-9+/=]{20,}_[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/])",
    r"\bCCIP(?:AT|RJ)_[1-9A-HJ-NP-Za-km-z]{16,24}_[0-9a-f]{40}\b",
    r"\bdp\.(?:pt|ct|sa|scim|audit)\.[A-Za-z0-9]{40,44}\b",
    r"\bdp\.st\.(?:[a-z0-9_-]{2,35}\.)?[A-Za-z0-9]{40,44}\b",
    r"\bshippo_live_[a-fA-F0-9]{40}\b",
    r"\bxkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}\b",
    r"\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}\b",
    r"(?:(?<=/bot)|(?<![\w:/.-]))\d{6,12}:AA[A-Za-z0-9_-]{33}(?![\w-])",
    r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
    r"\beyJ(?:[A-Za-z0-9_-]{10,2000}|(?:(?!\beyJ)[A-Za-z0-9_-]){10,})\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
)
_REPORTED_TOKEN_RES = [re.compile(shape) for shape in REPORTED_TOKEN_SHAPES]
# the password inside a connection string or DSN: Password=...; or Pwd=...;
_CONN_PASSWORD_RE = re.compile(r"(?i)\b(?:password|pwd|accountkey|sharedaccesskey)\s*=\s*")
# a longer name ending in password (PGPASSWORD=, sslpassword=, trustStorePassword=, newPassword =): masked in
# evidence, but it decides no finding, because it also matches ordinary code (newPassword = $json.password)
_LONGER_PASSWORD_NAME_RE = re.compile(r"(?i)\b\w+?password\s*=\s*")
# the literal beside a secret-named variable or key where no = or : separates them: Set(gblApiKey, "..."),
# txtPassword.Text = "...", gblPassword <> "...", MyFlow.Run("clientSecret", "..."), "Bearer " & "...". A name has
# at most 80 characters on either side of the word that marks it: with no limit, a long run of letters that holds
# that word many times is read again from each of them.
_SECRET_ARG_RE = re.compile(
    r"(?i)(?:\bSet\s*\(\s*\w{0,80}(?:api_?key|secret|token|passw(?:or)?d|pwd|access_?key)\w{0,80}\s*,|"
    r"\b\w{0,80}(?:passw(?:or)?d|pwd)\w{0,80}(?:\.(?:text|value)\s*(?:<>|!=|==|=)|\s*(?:<>|!=|==))|"
    r"[\"'](?:client_?secret|api_?key|access_?token|passw(?:or)?d|secret)[\"']\s*,|"
    r"[\"']Bearer ?[\"']\s*(?:&|\+|,))\s*(?=[\"'])")
# an unquoted value given to an upper-case environment name that says it holds a secret (export API_KEY=...,
# ENV JWT_SECRET=..., - CLIENT_SECRET=...). A reference to another variable ($X, ${X}, <x>), a switch or a plain
# number is no secret, and neither is a name about a secret (TOKEN_URL, SECRET_NAME) or one that only holds the
# letters (MAX_TOKENS, TOKENIZER).
_ENV_ASSIGN_RE = re.compile(r"\b([A-Z][A-Z0-9_]" + _NAME_MORE + r")="
                            r"(?![$<{%\s\"'`]|(?i:true|false|yes|no|none|null|on|off|\d+)(?![\w.\-]))")
_ENV_SECRET_PART_RE = re.compile(r"(?:^|_)(?:SECRET|TOKEN|APIKEY|API_KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|PASSWD|"
                                 r"PASSPHRASE|CREDENTIALS?)(?:_|$)")
_ENV_ABOUT_A_SECRET_RE = re.compile(r"_(?:NAME|URL|URI|ENDPOINT|PATH|FILE|DIR|HEADER|TTL|EXPIRY|EXPIRES|EXPIRATION|"
                                    r"LIFETIME|TYPE|ALG|ALGORITHM|LENGTH|SIZE|ENABLED|REQUIRED|PREFIX|ISSUER|AUDIENCE|"
                                    r"LOCATION|VERSION|PROVIDER|ARN)$")


class _EnvSecretNames:
    """NAME= where NAME is an upper-case environment name for a secret, found the way a pattern's finditer finds it.
    The name is at most MAX_NAME_CHARS characters, so a long line costs linear time."""

    def finditer(self, text: str) -> Iterable["re.Match[str]"]:
        for m in _ENV_ASSIGN_RE.finditer(text):
            name = m.group(1)
            if _ENV_SECRET_PART_RE.search(name) and not _ENV_ABOUT_A_SECRET_RE.search(name):
                yield m


_ENV_SECRET_RE = _EnvSecretNames()
# a credential in a URL's query string (?sig=..., &key=..., token=...), bare up to the next parameter
_QUERY_SECRET_RE = re.compile(r"(?i)(?<!alt=media)[?&](?:sig|signature|api_?key|apikey|access_?token|token|secret|"
                              r"password)=(?!(?:eq|neq|gt|gte|lt|lte|like|ilike|in|is|not)\.|[$<{%@])")
# a header written out in one string ("Authorization: Bearer ..."): the credential after the scheme, bare
_AUTH_HEADER_RE = re.compile(r"(?i)\bAuthorization:\s*(?:[A-Za-z][\w-]{1,20}\s+)?(?=[\w.~+/=-]{8,}(?:[\s\"'`\\]|$))")
# the word _AUTH_HEADER_RE takes as the scheme: a token when it reads as one (Authorization: TOKEN required)
_AUTH_SCHEME_WORD_RE = re.compile(r"(?i)\bAuthorization:\s*([A-Za-z][\w-]{1,20})\s+(?=[\w.~+/=-]{8,}(?:[\s\"'`\\]|$))")
# a literal Authorization value ({Authorization: "Bearer ..."}), whole; not "Bearer " + token, not a placeholder
_AUTH_VALUE_RE = re.compile(r"(?i)\bAuthorization[\"']?\s*(?:\]\s*)?[:=,]\s*(?=[\"'](?:[A-Za-z][\w-]{1,20}\s+)?[^\s\"']{8,}[\"'])")
class _Found:
    """One value a finder located, read the way a pattern's match is: span(1) is where it lies."""
    __slots__ = ("_span",)

    def __init__(self, start: int, end: int) -> None:
        self._span = (start, end)

    def span(self, group: int = 0) -> Tuple[int, int]:
        return self._span


class _Literals:
    """Says which string literal is open at a position: at(pos) is its quote character and where it opened, or
    ("", -1) outside one. The text is read once, left to right, so asking at rising positions costs linear time in
    all. A literal ends with its line, and a backslash escapes the character after it."""
    _TOKEN = re.compile(r"\\[\s\S]|[\"'`\n]")

    def __init__(self, text: str) -> None:
        self._text = text
        self._restart()

    def _restart(self) -> None:
        self._tokens = self._TOKEN.finditer(self._text)
        self._pending: Optional["re.Match[str]"] = None
        self._last, self._quote, self._opened = 0, "", -1

    def at(self, pos: int) -> Tuple[str, int]:
        if pos < self._last:
            self._restart()
        self._last = pos
        while True:
            token = self._pending or next(self._tokens, None)
            if token is None or token.start() >= pos:
                self._pending = token
                return self._quote, self._opened
            self._pending = None
            char = token.group()
            if char == "\n" or char == self._quote:
                self._quote, self._opened = "", -1
            elif len(char) == 1 and not self._quote:
                self._quote, self._opened = char, token.start()


def _closer(text: str, quote: str, start: int, stop: int) -> int:
    """Where the literal opened with quote closes between start and stop, or -1: at a quote character that no
    backslash precedes and that is not doubled."""
    i = start
    while quote:
        end = text.find(quote, i, stop)
        if end < 0:
            break
        if end > start and text[end - 1] == "\\":
            i = end + 1
        elif text.startswith(quote, end + 1):
            i = end + 2
        else:
            return end
    return -1


class _GoDsnPasswords:
    """The password of Go's user:PASS@tcp(...) DSN. The driver splits at the last @, so the password can hold quotes,
    colons, spaces and @: it runs from the first colon of the DSN to the @ before tcp( or unix(. The DSN starts where
    its string literal opens, or after the last white space when it is in none; when no colon follows that white
    space (a space in the password), it starts at its line, past a 'name: ' key (_spaced). Each search looks back
    no further than the previous @tcp(, so a long line costs linear time."""
    _AT = re.compile(r"@(?:tcp|unix)\(")

    @staticmethod
    def _spaced(text: str, line: int, at: int) -> int:
        """The colon of a DSN with a space in its unquoted password (dsn: user:pa ss@tcp(...)), read from the start
        of its line, past a 'name: ' key; -1 unless the DSN is a value there: it opens the line, or follows '=' or
        such a key."""
        colon = text.find(":", line, at)
        if 0 <= colon < at - 1 and text[colon + 1] in " \t":
            colon = text.find(":", colon + 1, at)
        user = colon
        while user > line and text[user - 1] not in " \t=":
            user -= 1
        before = text[line:user].rstrip(" \t")
        return colon if colon >= 0 and (before in ("", "-") or before.endswith(("=", ":"))) else -1

    def finditer(self, text: str) -> Iterable[_Found]:
        prev, literals = 0, _Literals(text)
        for m in self._AT.finditer(text):
            at = m.start()
            opened = literals.at(at)[1]
            if opened >= prev:
                start = opened + 1
            else:
                start = max([prev] + [text.rfind(c, prev, at) + 1 for c in " \t\n\r\f\v"])
            colon = text.find(":", start, at)
            if colon < 0 and opened < prev:
                colon = self._spaced(text, max(prev, text.rfind("\n", prev, at) + 1), at)
            prev = m.end()
            if 0 <= colon < at - 1:
                yield _Found(colon + 1, at)


# schemes whose URLs carry user:password@host and never an @ in the path (jh_graph's database and queue schemes)
_CREDENTIAL_URL_SCHEMES = frozenset((
    "postgres", "postgresql", "cockroachdb", "mysql", "mariadb", "mssql", "sqlserver", "mongodb", "redis", "rediss",
    "cassandra", "neo4j", "bolt", "clickhouse", "snowflake", "databricks", "oracle", "amqp", "amqps", "kafka", "nats",
    "mqtt"))
_MAX_AUTHORITY = 600    # characters of a URL read after :// for its user information


_URL_PART_END_RE = re.compile(r"[/?#]")
_URL_QUERY_START_RE = re.compile(r"[?#]")


def url_user_info_end(text: str, start: int, stop: int, scheme: str) -> int:
    """Where the user information of scheme://USER:PASS@host ends: the index of its '@' between start (just after
    ://) and stop (the end of the URL), or -1 when the URL has none.

    By the URL grammar the authority ends at the first '/', '?' or '#' and the user information at the last '@'
    before that, so a password can hold '@'. People also write passwords with '/', '?' and '#' in them unescaped,
    and drivers that split at the last '@' accept that:
    - a database or queue URL never has an '@' after its host, so its user information runs to the last '@' before
      the query, or else (a '?' or '#' in the password) to the last '@' before the first '/', or else to the '@'
      after a '?' or '#' that no key=value pair follows (postgres://db:5432/app?user=a@b keeps its host);
    - any other URL is read that way only when the text before its first '/', '?' or '#' cannot be host:port (what
      follows the colon is neither a port number nor a placeholder): then the user information runs to the last '@'
      of the part that holds the first '@' after it. https://example.com:8080/@scope keeps its host."""
    found = _URL_PART_END_RE.search(text, start, stop)
    cut = found.start() if found else stop
    if scheme.lower().split("+")[0] in _CREDENTIAL_URL_SCHEMES:
        query = _URL_QUERY_START_RE.search(text, start, stop)
        at = text.rfind("@", start, query.start() if query else stop)
        if at >= 0:
            return at
        slash = text.find("/", start, stop)
        at = text.rfind("@", start, stop if slash < 0 else slash)
        if at < 0 and query:
            # a '/' and then a '?' or '#' in the password: what follows is no query when no '=' stands before its '@'
            slash = text.find("/", query.end(), stop)
            at = text.rfind("@", query.end(), stop if slash < 0 else slash)
            if "=" in text[query.end():max(at, query.end())]:
                at = -1
        return at
    at = text.rfind("@", start, cut)
    if at >= 0 or text.startswith("[", start):
        return at
    colon = text.find(":", start, cut)
    port = text[colon + 1:cut].rstrip("\\")     # host:8080\/ in a URL whose slashes are escaped
    if colon < 0 or port == "" or port.isdigit() or any(c in port for c in "${}%<>"):
        return -1
    first = text.find("@", cut, stop)
    if first < 0:
        return -1
    found = _URL_PART_END_RE.search(text, first, stop)
    return text.rfind("@", first, found.start() if found else stop)


_URL_SPACE_RE = re.compile(r"\s")
_MAX_REFERENCE_DEPTH = 8    # ${A:-${B:-${C}}}: references nested deeper than this are not read as one


def reference_end(text: str, start: int, limit: int) -> int:
    """The '}' that closes the ${...} reference opened just before start, or -1 when it does not close before limit
    or on its line. Braces nest (${A:-${B}}), to _MAX_REFERENCE_DEPTH."""
    opened, depth = start, 0
    close = text.find("}", start, limit)
    while close >= 0:
        depth += text.count("{", opened, close)
        if depth == 0:
            return -1 if "\n" in text[start:close] else close
        if depth > _MAX_REFERENCE_DEPTH:
            return -1
        depth -= 1
        opened = close + 1
        close = text.find("}", opened, limit)
    return -1


def _url_text_end(text: str, start: int, limit: int) -> int:
    """Where the URL text that starts at start ends: at white space, or at limit. White space inside a ${...}
    reference is part of the reference and ends nothing (Compose's user:${DB_PASSWORD:?set it}@host)."""
    pos = start
    while True:
        space = _URL_SPACE_RE.search(text, pos, limit)
        if not space:
            return limit
        opens = text.find("${", pos, space.start())
        closes = reference_end(text, opens + 2, limit) if opens >= 0 else -1
        if closes < space.start():
            if opens < 0 or closes < 0:
                return space.start()        # no reference before the white space, or one that never closes
            pos = closes + 1                # a reference that closed before the white space: read on from there
        else:
            pos = closes + 1                # the white space is inside the reference


class _UrlPasswords:
    """The password of scheme://user:PASS@host, with the user information read by url_user_info_end. The URL ends at
    white space or at the quote that closes the literal it is in, and text that runs from one literal into the next
    ("a:1","b@c") is no user information, so two neighbouring strings are never read as one URL."""
    # also mysql:\/\/ in JSON, mysql:\\/\\/ in a source literal of JSON, mysql:\\\/\\\/ in JSON inside JSON
    _SCHEME = re.compile(r"(?i)(?<![a-z0-9+.\-])([a-z][a-z0-9+.\-]{0,30}):(?://|\\{1,3}/\\{1,3}/)")
    _URL_END = re.compile(r"\s")
    _TWO_LITERALS = re.compile(r"[\"'`][,:;)\]}][\"'`]")

    def finditer(self, text: str) -> Iterable[_Found]:
        literals = _Literals(text)
        for m in self._SCHEME.finditer(text):
            start = m.end()
            limit = min(len(text), start + _MAX_AUTHORITY)
            closes = _closer(text, literals.at(m.start())[0], start, limit)
            if closes >= 0:
                limit = closes
            stop = _url_text_end(text, start, limit)
            at = url_user_info_end(text, start, stop, m.group(1))
            colon = text.find(":", start, at) if at >= 0 else -1
            if 0 <= colon < at - 1 and not self._TWO_LITERALS.search(text, colon, at):
                yield _Found(colon + 1, at)


class _OracleThinPasswords:
    """The password of Oracle's jdbc:oracle:thin:user/PASS@host (and the oci driver's form): from the first '/' after
    the driver name to the last '@' of the connection text, which ends at white space or at the quote that closes the
    literal it is in. At most 600 characters are read per string."""
    _START = re.compile(r"(?i)\bjdbc:oracle:[a-z0-9]{1,10}:")
    _END = re.compile(r"\s")

    def finditer(self, text: str) -> Iterable[_Found]:
        literals = _Literals(text)
        for m in self._START.finditer(text):
            start = m.end()
            limit = min(len(text), start + _MAX_AUTHORITY)
            closes = _closer(text, literals.at(m.start())[0], start, limit)
            if closes >= 0:
                limit = closes
            stop = _url_text_end(text, start, limit)
            slash, at = text.find("/", start, stop), text.rfind("@", start, stop)
            if 0 <= slash < at - 1:
                yield _Found(slash + 1, at)


# a DSN's password: Go's user:PASS@tcp(...) (the driver splits at the last @), scheme://user:PASS@host, or Oracle's
# jdbc:oracle:thin:user/PASS@host
_DSN_PASSWORD_RES = (_GoDsnPasswords(), _UrlPasswords(), _OracleThinPasswords())
_QUERY_VALUE_END_RE = re.compile(r"[&#;\"'`\s<>)]")
_MAX_BARE_VALUE = 4096  # characters read for one unquoted value: no password or key is longer
_MAX_QUOTED_VALUE = 65536   # characters read for one quoted value (a private key on one line is a few thousand)
# where an unquoted value ends, by what separates the settings around it (see _bare_value_end)
_LIST_VALUE_END_RE = re.compile(r";(?=[ \t]*(?:$|[A-Za-z][\w .\-]{0,40}?[ \t]*=))")
_PLAIN_VALUE_END_RE = re.compile(r"\s|;(?=\s|$)")
# a setting that follows the password when it is the first one of a ';'-separated connection string
_LIST_LATER_SETTING_RE = re.compile(
    r"(?i);[ \t]*(?:server|data source|addr(?:ess)?|network address|host|port|database(?:name)?|initial catalog|"
    r"user(?: ?id|name)?|uid|encrypt|trust ?server ?certificate|trusted_connection|integrated security|"
    r"persist security info|multipleactiveresultsets|connect(?:ion)? timeout|timeout|application name|pooling|"
    r"(?:max|min) pool size|driver|dsn|provider|ssl ?mode|charset|accountname|endpointsuffix|"
    r"defaultendpointsprotocol|endpoint|sharedaccesskeyname|entitypath|authentication)[ \t]*=")


def _bare_value_end(text: str, quote: str, key_start: int, start: int, stop: int) -> int:
    """Where the unquoted value that starts at start ends: never past stop, its line or _MAX_BARE_VALUE characters.

    What separates the settings around it decides. In a ';'-separated connection string (the name follows a ';', or it
    opens the string and a known setting follows a later ';') the value runs to the ';' before the next setting or
    at the end of the string, spaces included: a ';' that starts no setting is part of the value. Anywhere else
    (libpq's key=value text, a URL's query, a shell or properties line) it runs to white space, and a ';' ends it
    only before white space or at the end: a password can hold '&' and '#', so neither ends it.
    quote is the literal the name is in: only the quote that closes it ends the value, other quotes are part of it."""
    stop = min(stop, start + _MAX_BARE_VALUE)
    line_end = text.find("\n", start, stop)
    stop = stop if line_end < 0 else line_end
    closes = _closer(text, quote, start, stop)
    stop = stop if closes < 0 else closes
    before = key_start - 1
    while before >= 0 and text[before] in " \t":
        before -= 1
    prev = text[before] if before >= 0 else "\n"
    listed = prev == ";" or (prev in "\n\"'`=:([{," and bool(_LIST_LATER_SETTING_RE.search(text, start, stop)))
    end_re = _LIST_VALUE_END_RE if listed else _PLAIN_VALUE_END_RE
    found = end_re.search(text, start, stop)
    return found.start() if found else stop


def _closing_quote(text: str, quote: str, start: int, stop: int) -> int:
    """Where a quoted value opened just before start closes; stop when it does not close before stop. Inside it a
    doubled delimiter is an escaped quote (the DSN rule), whichever way the source spells the delimiter, and a
    one-character delimiter after a backslash is escaped too (libpq's rule and most languages'; also \\\\' as source
    spells it, so a value read either way is redacted whole, or more)."""
    i = start
    while True:
        end = text.find(quote, i, stop)
        if end < 0:
            return stop
        if len(quote) == 1 and end > start and text[end - 1] == "\\":
            i = end + 1                     # \' or \\' inside the value
            continue
        if text.startswith(quote, end + len(quote)):
            i = end + 2 * len(quote)        # a doubled delimiter inside the value: "", '', """" or \"\"
            continue
        after = end + len(quote)
        if after < stop and (text[after].isalnum() or text[after] == "_"):
            i = after                       # 'ab'cd': no value ends where a letter follows its quote
            continue
        return end


def _value_spans(text: str, key_re: "re.Pattern[str]", quotes: Tuple[str, ...], bare: bool, shortest: int,
                 line: bool) -> List[Tuple[int, int]]:
    """Where each value after a key_re match lies, each found on its own. A quoted value runs to its own closing quote
    (_closing_quote), spaces and semicolons included; with bare, an unquoted one runs to where _bare_value_end says.
    With line, a value that does not close ends with its line. Values shorter than shortest are skipped.
    A quoted value is read once: a name whose own value would begin inside it marks nothing new, and no value is
    read further than _MAX_QUOTED_VALUE characters, so a line of repeated names (pwd = 'pwd = 'pwd = '...) costs
    linear time. A name inside it whose value begins where it ended is still read (password="a\\" token="-x")."""
    spans = []
    covered = 0
    literals = _Literals(text)
    for m in key_re.finditer(text):
        if m.end() < covered:
            continue
        start = m.end()
        quote = next((q for q in quotes if text.startswith(q, start)), "")
        if not quote and not bare:
            continue
        start += len(quote)
        limit = min(len(text), start + _MAX_QUOTED_VALUE)
        stop = text.find("\n", start, limit) if line else -1
        stop = limit if stop < 0 else stop
        if quote:
            end = _closing_quote(text, quote, start, stop)
            covered = end
        else:
            end = _bare_value_end(text, literals.at(m.start())[0], m.start(), start, stop)
        if end - start >= shortest:
            spans.append((start, end))
    return spans


def _conn_password_spans(text: str) -> List[Tuple[int, int]]:
    """The value after Password= or Pwd=, whole: '...', "...", \\"...\\" (escaped in source), ""..."" (a C# verbatim
    string) or bare."""
    return _value_spans(text, _CONN_PASSWORD_RE, ('\\"', '""', "''", '"', "'"), True, 1, False)


def _query_secret_spans(text: str) -> List[Tuple[int, int]]:
    """The value of a credential in a URL's query (?sig=..., &token=...), to the next parameter or the end of the
    text. A name inside a value already read marks nothing new, so each value is read once."""
    spans, covered = [], 0
    for m in _QUERY_SECRET_RE.finditer(text):
        if m.end() < covered:
            continue
        found = _QUERY_VALUE_END_RE.search(text, m.end())
        end = covered = found.start() if found else len(text)
        if end - m.end() >= 8:
            spans.append((m.end(), end))
    return spans


def _secret_assignment_spans(text: str) -> List[Tuple[int, int]]:
    """A quoted value assigned to a secret-looking name (api_key = '...', "db_password": "...", dbPassword = "...")
    or passed as a credential's password, whole."""
    return [span for key_re in (_SECRET_KEY_RE, _CAMEL_SECRET_KEY_RE, _CREDENTIAL_ARG_RE, _AUTH_VALUE_RE, _SECRET_ARG_RE)
            for span in _value_spans(text, key_re, ("'", '"'), False, 4, True)] + \
        _value_spans(text, _AUTH_HEADER_RE, (), True, 4, True) + _query_secret_spans(text) + \
        [m.span(1) for dsn_re in _DSN_PASSWORD_RES for m in dsn_re.finditer(text)]


# the body of a private key written on the header's own line ("-----BEGIN PRIVATE KEY-----\nMIIE..."): what
# follows the header up to a quote, the line's end, the END line or the next header, when it holds key material (a
# run of 40 base64 characters, as JH101 asks). The body never starts again inside itself, so a line of repeated
# headers costs linear time.
_PEM_ONE_LINE_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]{1,12} ){0,2}PRIVATE KEY(?: BLOCK)?-----"
                              r"((?:(?!-----(?:END|BEGIN) )[^\"'`\n]){1,65536})")
_KEY_MATERIAL_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")
_PEM_HEADER_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]{1,12} ){0,2}PRIVATE KEY(?: BLOCK)?-----")


def _pem_line_spans(text: str) -> List[Tuple[int, int]]:
    """The body of a private key on its header's line: what _PEM_ONE_LINE_RE reads, and every run of key material
    with a letter and a digit after the header on its line, as JH101 reads that line, so that a body in a literal
    of its own counts too
    ("-----BEGIN PRIVATE KEY-----\\n" + "MIIE..." + ..., ["-----BEGIN ...-----", "MIIE...", ...].join("\\n")).
    A line is read once, from its first header, so a line of repeated headers costs linear time."""
    spans = [m.span(1) for m in _PEM_ONE_LINE_RE.finditer(text) if _key_material(text, *m.span(1))]
    read_to = 0
    for m in _PEM_HEADER_RE.finditer(text):
        start = max(m.end(), read_to)
        read_to = text.find("\n", start)
        read_to = len(text) if read_to < 0 else read_to
        spans += _key_material(text, start, read_to)
    return spans


def _key_material(text: str, start: int, end: int) -> List[Tuple[int, int]]:
    """The runs of key material in text[start:end] that read as a secret: not a long word or a lower-case path."""
    return [run.span() for run in _KEY_MATERIAL_RE.finditer(text, start, end) if _reads_as_a_secret(run.group())]


def _evidence_only_spans(text: str) -> List[Tuple[int, int]]:
    """Values masked to be safe in evidence that decide no finding: after a longer name ending in password
    (PGPASSWORD=..., sslpassword=...), unquoted, after an upper-case environment name for a secret (API_KEY=...),
    the body of a private key on its header's line, and a token that an Authorization header's reading took for
    its scheme word. The first two also match ordinary code
    (newPassword = $json.password) and placeholders (API_KEY=your_key_here).
    A value that is already a mask is left as it is, with the label it has."""
    spans = _value_spans(text, _LONGER_PASSWORD_NAME_RE, ('\\"', '""', "''", '"', "'"), True, 1, False) + \
        _value_spans(text, _ENV_SECRET_RE, (), True, 4, True)
    spans += _pem_line_spans(text)
    spans += [m.span(1) for m in _AUTH_SCHEME_WORD_RE.finditer(text) if _reads_as_a_secret(m.group(1))]
    return [(start, end) for start, end in spans if not text.startswith("***REDACTED", start)]


# ---------------------------------------------------------------------------------------------------------------
# Values a name marks as a secret. Evidence only: redact_secrets masks them and holds_credential does not count
# them, so they decide no finding. The reading is wider than any rule's on purpose: DB_PASS, smtpPass, x-api-key,
# spring.datasource.password and APP_KEY all count, quoted or not, after '=', ':' or '=>'.
# ---------------------------------------------------------------------------------------------------------------
_NAME_SPLIT_RE = re.compile(r"[_.\-]+")
_NAME_PART_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_SECRET_NAME_PARTS = frozenset(("password", "passwd", "passphrase", "passcode", "secret", "token", "apikey",
                                "credential", "credentials", "cred", "creds", "salt", "pwd", "pw", "requirepass",
                                "masterauth", "userpwd"))
# words that end in "pass" or "pwd" and hold no password
_NOT_A_PASSWORD_PART = frozenset(("bypass", "compass", "overpass", "underpass", "surpass", "trespass", "encompass",
                                  "bandpass", "lowpass", "highpass", "oldpwd"))
_AFTER_PASS_NOT_A_SECRET = frozenset(("through", "thru", "rate", "count", "mark", "band", "fail", "filter"))
# what a key is for when it is not a secret: primary_key, cache_key, sort_key, public_key, event.key
_NOT_A_SECRET_KEY = frozenset((
    "public", "primary", "foreign", "partition", "sort", "sorting", "cache", "object", "row", "hash", "range",
    "idempotency", "dedup", "group", "composite", "unique", "index", "lookup", "natural", "shortcut", "hot",
    "translation", "i18n", "locale", "message", "item", "map", "dict", "json", "registry", "routing", "topic",
    "order", "query", "storage", "state", "event", "evt", "e", "config", "env", "field", "form", "column", "table",
    "element", "el", "node", "tree", "file", "path", "bucket", "blob", "list", "array", "enum", "prop", "props",
    "property", "option", "opt", "setting", "param", "arg", "header", "label", "name", "id", "type", "parent",
    "child", "next", "prev", "last", "first", "min", "max", "start", "end", "error", "this", "self", "obj", "entry",
    "pair", "kv", "record", "data", "i", "k", "x", "the", "a", "each", "any", "by", "press", "down", "up", "tab",
    "enter", "escape", "arrow", "ctrl", "alt", "shift", "meta", "new", "old", "mode", "theme", "sidebar", "zoom",
    "settings", "prefs", "preferences", "layout", "filter", "view", "lang", "draft", "history", "recent", "selected",
    "active", "current", "version", "feature", "flag", "toggle", "store", "storage", "local", "session", "nav",
    "menu", "panel", "modal", "page", "route", "tabs", "test", "fixture", "mock", "dummy", "example", "sample",
    "fake", "demo", "placeholder"))
# a name about a secret rather than one holding it: token_url, secret_name, password_field, --password-stdin
_ABOUT_A_SECRET_PARTS = frozenset((
    "name", "names", "url", "uri", "endpoint", "path", "file", "filename", "dir", "header", "ttl", "expiry",
    "expires", "expiration", "expire", "lifetime", "type", "alg", "algorithm", "length", "len", "size", "enabled",
    "required", "prefix", "issuer", "audience", "location", "version", "provider", "arn", "ref", "field", "label",
    "placeholder", "policy", "regex", "pattern", "strength", "hint", "error", "message", "text", "title", "prompt",
    "column", "format", "count", "limit", "min", "max", "attempts", "timeout", "mode", "method", "scheme", "env",
    "var", "variable", "stdin", "fd", "helper", "command", "cmd", "store", "manager", "source", "input", "form",
    "page", "view", "screen", "icon", "class", "style", "usage", "status", "kind", "scope", "scopes", "claims", "help", "description", "desc", "doc", "docs", "info",
    "note", "comment", "suffix", "argument", "arg", "args", "param", "params", "option", "flag"))
# a name that asks or says something about a secret: hasKey, isTokenValid, showPassword, needs_token
_ASKS_ABOUT_A_SECRET = frozenset((
    "has", "is", "should", "can", "needs", "need", "show", "hide", "enable", "disable", "allow", "no", "valid",
    "invalid", "missing", "expired", "require", "requires", "check", "verify", "validate", "not", "without"))
# a call that hands a secret over (setPassword("..."), .password("..."), withApiKey("...")) and one that does not
_SETTER_VERBS = frozenset(("set", "with", "add", "put"))
_NOT_A_SETTER = frozenset((
    "get", "fetch", "read", "load", "find", "lookup", "has", "is", "check", "verify", "validate", "hash", "encrypt",
    "decrypt", "encode", "decode", "generate", "gen", "create", "make", "new", "reset", "change", "update",
    "delete", "remove", "revoke", "refresh", "parse", "mask", "redact", "compare", "match", "test", "assert",
    "expect", "require", "prompt", "ask", "request", "send", "forgot", "forget", "confirm", "show", "hide",
    "toggle", "render", "input", "on", "handle", "log", "print", "debug", "warn", "error", "describe", "translate",
    "getenv", "env", "use"))


def _name_parts(name: str) -> List[str]:
    """A name split where its writer split it: at '_', '-' and '.', and at each capital of a camelCase word."""
    return [part.lower() for piece in _NAME_SPLIT_RE.split(name) for part in _NAME_PART_RE.findall(piece)]


def _secret_parts(parts: Sequence[str]) -> bool:
    not_a_key = _NOT_A_SECRET_KEY
    if not parts or parts[-1] in _ABOUT_A_SECRET_PARTS or parts[0] in _ASKS_ABOUT_A_SECRET:
        return False
    if len(parts) > 1 and parts[-1] == "key" and parts[-2] in not_a_key:
        return False                        # what something is filed under: TOKEN_CACHE_KEY, secretNameKey
    last = len(parts) - 1
    for i, part in enumerate(parts):
        if part in _SECRET_NAME_PARTS or part.endswith(("password", "passwd")):
            return True
        if part.endswith("pass") and part not in _NOT_A_PASSWORD_PART \
                and not (i < last and parts[i + 1] in _AFTER_PASS_NOT_A_SECRET):
            return True
        if part.endswith("pwd") and part not in _NOT_A_PASSWORD_PART:
            return True
        if part == "key" and i > 0 and parts[i - 1] not in not_a_key:
            return True
        if part == "auth" and i == last and i > 0:
            return True
        if part == "jwt" and i == last:
            return True
    return False


@functools.lru_cache(maxsize=4096)
def secret_name(name: str) -> bool:
    """Whether a variable, key, flag or header name says that its value is a secret: DB_PASS, smtpPass, x-api-key,
    spring.datasource.password, APP_KEY. A name about a secret (token_url, secret_name, password_field) is not one,
    and neither is a key that is not a secret (primary_key, cache_key, event.key)."""
    return _secret_parts(_name_parts(name))


# NAME, then what assigns to it: '=', ':', ':=', '?=', '+=' or '=>'. The name may be a quoted key ("db_pass": ...),
# a subscript (config["db_pass"] = ...), a flag (--token=...) or a header (X-Api-Key: ...).
_NAMED_VALUE_RE = re.compile(r"(?<![\w.\-])((?:--?)?[A-Za-z_][\w.\-]" + _NAME_MORE + r")((?:\\?[\"'`])?\]?)[ \t]{0,8}"
                             r"(=>|:=|\?=|\+=|=(?![=~])|:(?![:=/]))[ \t]{0,8}")
# a type between a name and its default value: password: str = "...", apiKey: string = "...", PASSWORD: &str = "..."
_ANNOTATION_RE = re.compile(r"[&*\[\]' ]{0,10}[A-Za-z_][\w.<>?\[\]|,' ]{0,60}?[ \t]{0,3}=(?![=~>])[ \t]{0,8}")
_VALUE_QUOTES = ('"""', "'''", '\\"', "\\'", '"', "'", "`")
# what is no literal value: a reference to something else ($X, ${X}, <x>, {{x}}, %s, a :bind parameter), an
# opening bracket, a switch, a number of up to five digits (a longer one may be a password: 12345678), a permission
# level or a type name (token: string, id-token: write)
_NO_LITERAL_RE = re.compile(r"[$<{%(\[]|:[A-Za-z_]|(?i:true|false|yes|no|none|null|nil|undefined|on|off|read|write|string|str|"
                            r"number|int|integer|float|boolean|bool|bytes|any|unknown|object|void|never|"
                            r"\d{1,5}(?:\.\d+)?)(?![\w.\-])")
# after a ':' (YAML): a tag, an alias or an anchor, a block scalar, a comment
_YAML_NO_LITERAL_RE = re.compile(r"[!*&][A-Za-z]|[|>][-+]?[ \t]*(?:\n|$)|#(?:\s|$)")
_ENV_STYLE_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]*")
# one word of code or prose: an identifier or a dotted path, with an operator before it (!!process.env.API_KEY)
# and the punctuation that may follow it
_WORD_OR_PATH_RE = re.compile(r"[!~*&+\-]{0,2}[A-Za-z_$@][\w$]*(?:(?:\.|::|->|\?\.)[A-Za-z_$][\w$]*)*[,;:.!?)\]}\"'`]*")
_SPACE_RE = re.compile(r"\s")
# what follows the quote that closes a literal when more code comes after it ("db_pass: " + value, "x=" . $v);
# anything else after that quote is read as a value it opens (password="a\" token="-x": masked, to be safe)
_AFTER_A_CLOSED_LITERAL = ("", " ", "\t", ")", "+", ",", ";", ".", "%", "]", "}", ":")
# where an unquoted value ends in code written without spaces: {apikey:env.KEY,auth:'...'}
_CODE_VALUE_END_RE = re.compile(r"[,;)\]}]")
# a literal wrapped in a conversion: jwtSecret := []byte("..."), key = Buffer.from("..."), secret = bytes("...")
_WRAPPED_LITERAL_RE = re.compile(r"(?:\[\]byte|bytes|bytearray|str|String|Buffer\.from|new String)\([ \t]{0,2}(?=[\"'`])|[bru](?=[\"'])")
# what a quoted value starts with when it holds no literal: a reference ('${key}', "%s", '{0}', "<token>",
# "#{key}") or the quote of a string being joined to it ('" + key + "')
_QUOTED_NO_LITERAL_RE = re.compile(r"[$<{%\"'`]|:[A-Za-z_]|#\{")


def _reads_as_code_or_prose(value: str) -> bool:
    """Whether an unquoted value outside a data file reads as code or a word rather than a literal: a call, an
    index, or an identifier or dotted path with no digit in it (token: userToken, password: must)."""
    if any(c in value for c in "([{<"):
        return True
    has_digit = _DIGIT_RE.search(value) is not None if value.isascii() else any(c.isdigit() for c in value)
    return not has_digit and _WORD_OR_PATH_RE.fullmatch(value) is not None


def _line_stop(text: str, start: int) -> int:
    """Where reading a value that starts at start stops at the latest: its line's end, or _MAX_BARE_VALUE on."""
    stop = min(len(text), start + _MAX_BARE_VALUE)
    line_end = text.find("\n", start, stop)
    return stop if line_end < 0 else line_end


def _quoted_or_word(text: str, start: int, open_quote: str, data: bool) -> Optional[Tuple[int, int]]:
    """The value that starts at start: a quoted one to its closing quote, an unquoted one to white space or to the
    quote that closes the literal it is in. None for a reference, a switch or a number, quoted or not, and, outside
    a data file, for an unquoted word of code or prose."""
    stop = _line_stop(text, start)
    quote = next((q for q in _VALUE_QUOTES if text.startswith(q, start)), "")
    if (_QUOTED_NO_LITERAL_RE if quote else _NO_LITERAL_RE).match(text, start + len(quote)):
        return None                         # --token "$TOKEN", -p ${PW}: a reference, quoted or not
    if quote:
        return start + len(quote), _closing_quote(text, quote, start + len(quote), stop)
    closes = _closer(text, open_quote, start, stop)
    stop = stop if closes < 0 else closes
    found = _SPACE_RE.search(text, start, stop)
    end = found.start() if found else stop
    if not data and _reads_as_code_or_prose(text[start:end]):
        return None
    return start, end


# ${NAME:-default}, ${NAME:=default} and Spring's ${name:default}, as the value of a name; also a shell's
# ${NAME-default} and ${NAME=default} under an environment-style name (${db-password} is a property's name)
_REFERENCE_DEFAULT_RE = re.compile(r"\$\{(?:[A-Za-z_][\w.\-]" + _NAME_MORE + r":[-=]?|[A-Z_][A-Z0-9_]" + _NAME_MORE
                                   + r"[-=])(?![?+])")
# a shell's ${NAME-default}, without the colon, under an environment-style name for a secret inside the braces
# (${NAME=default} is read as NAME=default)
_SHELL_DEFAULT_RE = re.compile(r"\$\{([A-Z_][A-Z0-9_]" + _NAME_MORE + r")-")
# a template's default: {{ .Values.password | default "..." }}, {{ default "..." .Values.password }},
# {{ db_password | default('...') }}
_TEMPLATE_DEFAULT_RE = re.compile(r"\bdefault[ \t]{0,3}\(?[ \t]{0,3}(?=[\"'`])")
# an entry of a mapping written on one line: its value is the literal after ':', '=>' or '='
_ENTRY_VALUE_RE = re.compile(r"(?::|=>|=)[ \t]{0,3}(?=[\"'`])")


def _several_secrets_name(name: str) -> bool:
    """A name for several secrets: api_keys, API_KEYS, tokens, passwords, secrets."""
    return len(name) > 3 and name[-1] in "sS" and name[-2] not in "sS" and secret_name(name[:-1])


def _held_values(text: str, start: int, stop: int, data: bool, depth: int = 0) -> Tuple[List[Tuple[int, int]], int]:
    """What a secret-looking name holds when its value is no plain literal, and how far the text was read:
    - the default of a reference: password: ${DB_PASSWORD:-...}, Spring's password: ${DB_PASSWORD:...};
    - the default of a template: password: {{ .Values.password | default "..." }};
    - the items of a list, tuple or set written on the line, and the values of a mapping: API_KEYS = ["...", "..."],
      tokens: [..., ...] in a data file, secrets = {"db": "..."}; each only when it reads as a secret.
    Only an item or a value that stands directly in the brackets is taken, so a call inside them keeps its
    arguments (token = (request.headers.get("Authorization"))). A list is read no further than _CALL_WINDOW
    characters, so a line of opening brackets costs time in step with its length."""
    if text.startswith("${", start):
        m = _REFERENCE_DEFAULT_RE.match(text, start)
        closes = reference_end(text, m.end(), stop) if m else -1
        if closes < 0:
            return [], start
        if text.startswith("${", m.end()) and depth < _MAX_REFERENCE_DEPTH:
            return _held_values(text, m.end(), closes, data, depth + 1)[0], closes
        if closes - m.end() >= 4 and not _NO_LITERAL_RE.match(text, m.end()) \
                and (data or not _reads_as_code_or_prose(text[m.end():closes])):
            return [(m.end(), closes)], closes
        return [], closes
    if text.startswith("{{", start):
        closes = text.find("}}", start, min(stop, start + _CALL_WINDOW))
        m = _TEMPLATE_DEFAULT_RE.search(text, start, closes) if closes >= 0 else None
        found = _quoted_literal(text, m.end()) if m else None
        return ([found] if found and found[1] < closes and found[1] > found[0] else []), max(closes, start)
    if text[start:start + 1] not in ("[", "(", "{") or text.startswith(("{%", "{#"), start):
        return [], start
    items, read_to = _call_arguments(text, start + 1)
    spans = []
    for begin, end in items:
        while begin < end and text[begin] in " \t":
            begin += 1
        while end > begin and text[end - 1] in " \t":
            end -= 1
        entry = None
        for entry in _ENTRY_VALUE_RE.finditer(text, begin, end):
            pass
        literal = _quoted_literal(text, entry.end() if entry else begin)
        if literal:
            quote = literal[0] - (entry.end() if entry else begin)
            if literal[1] + quote == end:
                spans.append(literal)       # a quoted item, or the quoted value of an entry, and nothing after it
        elif data and not entry:
            spans.append((begin, end))      # tokens: [abc123def456, ...] in a data file
    # what stands in brackets is more often a user name, a message or a query than a secret (measured on 1,840
    # repositories): only what reads as a secret is taken
    return [(a, b) for a, b in spans if _reads_as_a_secret(text[a:b])], read_to


def _named_value_spans(text: str, data: bool) -> List[Tuple[int, int]]:
    """The value after a secret-looking name and '=', ':' or '=>'. A quoted value is taken whole. An unquoted one is
    taken when it can only be a literal: in a data file (data), after NAME=value written as an environment
    assignment, or in a URL's query; elsewhere when it does not read as code or prose."""
    spans = []
    covered = 0                             # a value that would begin inside one already taken marks nothing new
    literals = _Literals(text)
    for m in _NAMED_VALUE_RE.finditer(text):
        name = m.group(1).lstrip("-")
        ambiguous = _ambiguous_name(name)
        if m.end() < covered or (not ambiguous and not secret_name(name)):
            if m.end() >= covered and text[m.end():m.end() + 1] in ("[", "(", "{") and _several_secrets_name(name):
                # API_KEYS = ["...", "..."], tokens: [..., ...]: a name for several secrets holds a list of them
                spans += _held_values(text, m.end(), _line_stop(text, m.end()), data)[0]
            continue
        key_start, sep, start = m.start(1), m.group(3), m.end()
        if key_start >= 3 and text.startswith("://", key_start - 3):
            continue                        # scheme://token:...@host: a URL's user name; its password is the URL readers'
        if key_start >= 2 and text.startswith("${", key_start - 2):
            # ${NAME:-default}, ${NAME:=default}: a default written into a shell or Compose reference. It ends at
            # the closing brace, never beyond: the text after it (@host:5432/db) is not part of it.
            default = -1
            if sep in (":=", "="):
                default = start
            elif sep == ":" and m.end() == m.end(3):
                # ${NAME:-default}; and Spring's ${name:default}. A shell reads that as ${NAME:offset}: a number,
                # which is no literal value (_NO_LITERAL_RE)
                default = start + 1 if text.startswith("-", start) else -1 if text[start:start + 1] in ("?", "+") \
                    else start
            if default < 0:
                continue                    # ${NAME:?message}, ${NAME:+other}: no value of the name's
            closes = reference_end(text, default, _line_stop(text, default))
            if closes >= 0:
                if closes - default >= 4 and not _NO_LITERAL_RE.match(text, default) and not (
                        ambiguous and not _reads_as_a_secret(text[default:closes])) and (
                        data or not _reads_as_code_or_prose(text[default:closes])):
                    spans.append((default, closes))
                    covered = max(covered, closes)
                continue                    # a default that is itself a reference (${A:-${B:-...}}) is read at B
            start = default                 # a reference that does not close on its line: read as any other value
        if sep == ":" and not data:
            typed = _ANNOTATION_RE.match(text, start)
            if typed:
                sep, start = "=", typed.end()
        open_quote = literals.at(key_start)[0]
        if open_quote:
            closed = _closer(text, open_quote, key_start, start + 1)
            if closed == start and text[start + 1:start + 2] in _AFTER_A_CLOSED_LITERAL:
                continue                    # "Password: " + value: the literal the name is in ends here
            if closed >= 0:
                open_quote = ""             # a quoted key ("db_pass": ...): its literal closed before the value
        closing = m.group(2).lstrip("\\").rstrip("]")
        if closing and (not text.startswith(closing, key_start - 1)
                        or text[max(0, key_start - 4):key_start - 1].rstrip().endswith("?")):
            continue                        # ok ? 'PASS' : 'FAIL': the strings of a choice, not a quoted key
        stop = _line_stop(text, start)
        quote = next((q for q in _VALUE_QUOTES if text.startswith(q, start)), "")
        if quote:
            start += len(quote)
            if _QUOTED_NO_LITERAL_RE.match(text, start):
                continue                    # api_key='${key}', token = "%s": what a finding points at stays shown
            end = covered = _closing_quote(text, quote, start, stop)
        elif _WRAPPED_LITERAL_RE.match(text, start):
            found = _quoted_literal(text, _WRAPPED_LITERAL_RE.match(text, start).end())
            if not found:
                continue
            start, end = found
            covered = end
        else:
            if _NO_LITERAL_RE.match(text, start) or (sep == ":" and _YAML_NO_LITERAL_RE.match(text, start)):
                # a bare key or auth is too often no secret's name: what it holds must read as a secret
                spans += [(a, b) for a, b in _held_values(text, start, stop, data)[0]
                          if not ambiguous or _reads_as_a_secret(text[a:b])]
                continue
            query = sep == "=" and key_start > 0 and (text[key_start - 1] in "?&"
                                                      or text.startswith("&amp;", key_start - 5))
            if query:
                found = _QUERY_VALUE_END_RE.search(text, start, stop)
                end = found.start() if found else stop
            else:
                end = _bare_value_end(text, open_quote, key_start, start, stop)
            env_style = m.end() == m.end(1) + 1 and sep == "=" and _ENV_STYLE_NAME_RE.fullmatch(m.group(1))
            if not (data or query or env_style):
                closes = _CODE_VALUE_END_RE.search(text, start, end)
                end = closes.start() if closes else end     # {apikey:env.KEY,auth:'...'}: the value is env.KEY
            if not (data or query or env_style) and _reads_as_code_or_prose(text[start:end]):
                continue
        if ambiguous:
            colon = text.find(":", start, end) if name.lower() in ("auth", "credentials") \
                and not _SPACE_RE.search(text, start, end) else -1
            if colon > start and end - colon > 4:
                start = colon + 1           # auth: user:password
            elif not _reads_as_a_secret(text[start:end]):
                continue
        elif name.lower() == "pwd" and text[start:start + 1] in "/~.\\":
            continue                        # PWD=/srv/app, pwd: ./build: a folder
        if end - start >= (1 if quote else 4):
            spans.append((start, end))
            covered = max(covered, end)
    covered = 0
    for m in _SHELL_DEFAULT_RE.finditer(text):
        if m.end() < covered or not secret_name(m.group(1)):
            continue
        closes = reference_end(text, m.end(), _line_stop(text, m.end()))
        if closes - m.end() >= 4 and not _NO_LITERAL_RE.match(text, m.end()) \
                and (data or not _reads_as_code_or_prose(text[m.end():closes])):
            spans.append((m.end(), closes))
            covered = closes
    return spans


# "NAME", "value": define('DB_PASSWORD', '...'), setenv("DB_PASS", "...", 1), setProperty("db.password", "..."),
# ["--password", "..."], Kotlin's "db_pass" to "..."
_NAMED_PAIR_RE = re.compile(r"([\"'])(-{0,2}[A-Za-z_][\w.\-]" + _NAME_MORE + r")\1[ \t]{0,3}(?:,|\bto\b)[ \t]{0,3}(?=[\"'])")
# NAME("value"): setPassword("..."), .password(`...`), withApiKey("..."); a space before the bracket only after a
# name that sets (setPassword ("...")), because SQL text writes a table that way (auth_token ("id", ...))
_NAMED_CALL_RE = re.compile(r"(?<![\w$])([A-Za-z_]\w" + _NAME_MORE + r")([ \t]{0,2})\([ \t]{0,2}(?=[\"'`])")


def _template_expression(text: str, start: int, end: int) -> bool:
    """Whether the backtick literal whose inside is text[start:end] is no plain value: it holds a ${...} or white
    space (a message, `Bearer ${token}`; a Ruby or shell command, `cat /run/secrets/db`)."""
    return text[start - 1] == "`" and ("${" in text[start:end] or _SPACE_RE.search(text, start, end) is not None)


def _named_argument_spans(text: str) -> List[Tuple[int, int]]:
    """A quoted value handed over beside a secret-looking name: the string after a quoted name and a comma, and the
    first string given to a call named for a secret (not to one that reads, checks or changes it)."""
    spans = []
    covered = 0
    literals = _Literals(text)
    for m in _NAMED_PAIR_RE.finditer(text):
        start = m.end() + 1
        if m.end() < covered or text[max(0, m.start() - 3):m.start()].rstrip().endswith((":", "=")):
            continue                        # "type": "apiKey", "name": ...: a value and then the next key
        if literals.at(m.start())[0] not in ("", m.group(1)):
            continue                        # `INSERT INTO t ("apiKey", "name")`: column names inside a string
        if secret_name(m.group(2).lstrip("-")) and not _QUOTED_NO_LITERAL_RE.match(text, start):
            end = covered = _closing_quote(text, text[m.end()], start, _line_stop(text, start))
            if end - start >= 4:
                spans.append((start, end))
    covered = 0
    for m in _NAMED_CALL_RE.finditer(text):
        if m.end() < covered:
            continue
        parts = _name_parts(m.group(1))
        setter = bool(parts) and parts[0] in _SETTER_VERBS
        if m.group(2) and not setter:
            continue                        # a space before the bracket: a call that sets, not a table in SQL text
        if setter:
            parts = parts[1:]
        start = m.end() + 1
        if len(parts) > 1 and parts[-1] in ("provider", "auth", "authenticator"):
            parts = parts[:-1]              # ConstantTokenProvider("..."), ApiKeyAuth("..."): the secret is given
        if _secret_parts(parts) and not any(part in _NOT_A_SETTER for part in parts) \
                and not _QUOTED_NO_LITERAL_RE.match(text, start):
            end = covered = _closing_quote(text, text[m.end()], start, _line_stop(text, start))
            if end - start >= 4 and not _template_expression(text, start, end):
                spans.append((start, end))
    return spans


# --NAME value, or -NAME value with a name of three letters or more (PowerShell's -Password, keytool's -storepass):
# a flag named for a secret, and the word after it
_NAMED_FLAG_RE = re.compile(r"(?<![\w\-])--?([A-Za-z][\w\-]" + _FLAG_MORE + r")[ \t]{1,4}(?=[^\s\-])")
# ENV NAME value: a Dockerfile's older form, where the rest of the line is the value
_DOCKER_ENV_RE = re.compile(r"(?mi)^[ \t]*ENV[ \t]+([A-Za-z_]\w" + _NAME_MORE + r")[ \t]+(?=[^\s=])")
# a flag that some commands take a password with: curl -u user:PASS, http -a user:PASS, sshpass -p PASS,
# mysql -pPASS, docker login -p PASS, mongosh -p PASS, redis-cli -a PASS, sqlcmd -P PASS, ldapsearch -w PASS,
# smbclient -U user%PASS, unzip -P PASS
_COMMAND_FLAG_RE = re.compile(r"(?<=[ \t])(-u|--user|-U|-p|-P|-a|--auth|-w)(?:[ \t]{1,4}|(?=[^\s\-]))")
_COMMAND_WORD_RE = re.compile(r"(?<![\w\-])(curl|wget|sshpass|mysql|mysqldump|mysqladmin|mysqlimport|mariadb|"
                              r"mariadb-dump|redis-cli|docker[ \t]+login|sqlcmd|bcp|osql|ldapsearch|ldapmodify|"
                              r"ldapadd|ldapwhoami|smbclient|mongo|mongosh|mongodump|mongorestore|zip|unzip|"
                              r"https?(?!:))(?![\w\-])")
# which flag carries the password for which command, and how the value is written: "joined" to the flag
# (mysql -pVALUE), "apart" from it (docker login -p VALUE), or "either"
_COMMAND_PASSWORD_FLAGS = {
    "sshpass": ("-p", "either"), "docker": ("-p", "apart"), "mysql": ("-p", "joined"), "mysqldump": ("-p", "joined"),
    "mysqladmin": ("-p", "joined"), "mysqlimport": ("-p", "joined"), "mariadb": ("-p", "joined"),
    "mariadb-dump": ("-p", "joined"), "redis-cli": ("-a", "apart"), "sqlcmd": ("-P", "apart"), "bcp": ("-P", "apart"),
    "osql": ("-P", "apart"), "ldapsearch": ("-w", "apart"), "ldapmodify": ("-w", "apart"), "ldapadd": ("-w", "apart"),
    "ldapwhoami": ("-w", "apart"), "mongo": ("-p", "apart"), "mongosh": ("-p", "apart"), "mongodump": ("-p", "apart"),
    "mongorestore": ("-p", "apart"), "zip": ("-P", "apart"), "unzip": ("-P", "apart")}
# commands that take user:password (or user%password) after a flag
_COMMAND_USER_FLAGS = {"curl": ("-u", "--user", ":"), "http": ("-a", "--auth", ":"), "https": ("-a", "--auth", ":"),
                       "smbclient": ("-U", "--user", "%")}


class _CommandEnds:
    """Where a command ends: at a line's end, or at a ';', '|' or '&' outside a quoted argument (curl "...?a=1&b=2"
    -u ...) that no backslash escapes (curl https://x/?a=1\\&b=2 -u ...). search(text, pos, endpos) answers as a
    pattern's search does: whether such an end lies between pos and endpos. The ends of the text last asked about
    are kept, so asking many times about one text costs linear time in all."""
    _BREAK = re.compile(r"\\[^\n]|[;|&\n]")

    def __init__(self) -> None:
        self._last: Tuple[Optional[str], List[int]] = (None, [])

    def search(self, text: str, pos: int, endpos: int) -> bool:
        last, ends = self._last
        if last is not text:
            literals = _Literals(text)
            ends = [b.start() for b in self._BREAK.finditer(text)
                    if b.group() == "\n" or (len(b.group()) == 1 and not literals.at(b.start())[0])]
            self._last = (text, ends)
        i = bisect.bisect_left(ends, pos)
        return i < len(ends) and ends[i] < endpos


_COMMAND_END_RE = _CommandEnds()
_COMMAND_LOOK_BACK = 300
# what stands just before a command word that is part of another argument: a file name (backup.zip), a path
# (/api/http), a host (db.mongo.internal), a value (--file=zip) or a command substitution ($(wget ...), `wget ...`).
# A command word in a quoted argument that closes before the flag (-d '{"engine": "mysql"}') is one too.
_INSIDE_AN_ARGUMENT = "./@=:(`"


def _takes_flag(command: str, flag: str, attached: bool) -> bool:
    """Whether command takes a password, or user:password, with flag written that way."""
    user_flags, wanted = _COMMAND_USER_FLAGS.get(command), _COMMAND_PASSWORD_FLAGS.get(command)
    return bool(user_flags and flag in user_flags[:2]) \
        or bool(wanted and wanted[0] == flag and wanted[1] != ("apart" if attached else "joined"))


def _command_line_spans(text: str, data: bool) -> List[Tuple[int, int]]:
    """A secret given on a command line: the word after a flag named for a secret, the rest of a Dockerfile's
    ENV NAME value line (data files only), and the password flags of the commands in _COMMAND_PASSWORD_FLAGS and
    _COMMAND_USER_FLAGS. A flag belongs to the nearest command word before it in the same command; a command word
    inside an earlier argument (backup.zip, $(wget ...), -d '{"engine": "mysql"}') is passed over when it takes no
    such flag. Other listed
    words (wget) take no password flag here: they end the reach of an earlier command, so that their own flags are
    not read as its password."""
    spans = []
    covered = 0
    literals = _Literals(text)
    for m in _NAMED_FLAG_RE.finditer(text):
        if m.end() < covered or not secret_name(m.group(1)):
            continue
        open_quote = literals.at(m.start())[0]
        if open_quote and text.startswith(open_quote, m.end()):
            continue
        found = _quoted_or_word(text, m.end(), open_quote, data)
        if found and found[1] - found[0] >= 4:
            spans.append(found)
            covered = found[1]
    if data:
        for m in _DOCKER_ENV_RE.finditer(text):
            if secret_name(m.group(1)) and not _NO_LITERAL_RE.match(text, m.end()):
                end = _line_stop(text, m.end())
                if end - m.end() >= 4:
                    spans.append((m.end(), end))
    words = _Literals(text)
    # each command word: where it ends, the command, whether a character before it puts it inside an argument, and
    # the quoted literal it stands in
    commands = [(m.end(), m.group(1).split()[0], m.start() > 0 and text[m.start() - 1] in _INSIDE_AN_ARGUMENT,
                 words.at(m.start())) for m in _COMMAND_WORD_RE.finditer(text)]
    ends = [command[0] for command in commands]
    covered = 0
    literals = _Literals(text)
    for m in _COMMAND_FLAG_RE.finditer(text) if commands else ():
        if m.end() < covered:
            continue
        flag, start = m.group(1), m.end()
        attached = start == m.end(1)
        nearest = bisect.bisect_right(ends, m.start()) - 1
        in_literal = literals.at(m.start())
        open_quote = in_literal[0]
        while nearest >= 0 and m.start() - ends[nearest] <= _COMMAND_LOOK_BACK \
                and (commands[nearest][2] or (commands[nearest][3][0] and commands[nearest][3] != in_literal)) \
                and not _takes_flag(commands[nearest][1], flag, attached):
            nearest -= 1                    # a command word inside an earlier argument: the command is before it
        if nearest < 0 or m.start() - ends[nearest] > _COMMAND_LOOK_BACK \
                or _COMMAND_END_RE.search(text, ends[nearest], m.start()):
            continue                        # no such command before the flag, or another command began since
        command = commands[nearest][1]
        user_flags = _COMMAND_USER_FLAGS.get(command)
        if user_flags and flag in user_flags[:2]:
            if attached and flag.startswith("--"):      # --user=VALUE is read after its '='; --username is no flag
                attached, start = not text.startswith("=", start), start + 1
            elif attached:
                flag = "-u"                 # -uUSER:PASS, -UUSER%PASS, -aUSER:PASS: a short flag with its value joined
            found = None if attached and flag != "-u" else _quoted_or_word(text, start, open_quote, True)
            covered = found[1] if found else covered
            split = text.find(user_flags[2], found[0], found[1]) if found else -1
            if split >= 0 and found[1] - split > 1 and not _NO_LITERAL_RE.match(text, split + 1):
                spans.append((split + 1, found[1]))         # user:PASSWORD
            elif found and _reads_as_a_secret(text[found[0]:found[1] if split < 0 else split]) \
                    and (split < 0 or found[1] - split == 1) and (found[1] if split < 0 else split) - found[0] >= 16:
                spans.append((found[0], found[1] if split < 0 else split))      # a token as the user: -u TOKEN:
            continue
        wanted = _COMMAND_PASSWORD_FLAGS.get(command)
        if not wanted or wanted[0] != flag or wanted[1] == ("apart" if attached else "joined"):
            continue
        found = _quoted_or_word(text, start, open_quote, True)
        if found and found[1] > found[0]:
            spans.append(found)
            covered = found[1]
    return spans


def _url_user_token_spans(text: str) -> List[Tuple[int, int]]:
    """A long token given as a URL's user name with no password (https://TOKEN@host): 16 characters or more with a
    digit among them. A short name (git@, deploy@) stays."""
    spans = []
    literals = _Literals(text)
    for m in _UrlPasswords._SCHEME.finditer(text):
        start = m.end()
        limit = min(len(text), start + _MAX_AUTHORITY)
        closes = _closer(text, literals.at(m.start())[0], start, limit)
        if closes >= 0:
            limit = closes
        found = _SPACE_RE.search(text, start, limit)
        at = url_user_info_end(text, start, found.start() if found else limit, m.group(1))
        user = text[start:max(at, start)]
        if len(user) >= 16 and ":" not in user and any(c.isdigit() for c in user) \
                and not any(c in user for c in "${}<>/"):
            spans.append((start, at))
    return spans


# ---- more places where a name, a keyword or a well-known call marks the value -------------------------------

# <password>...</password>, <dbPassword>...</dbPassword>: a Maven settings.xml, a Tomcat context, a web.config
_XML_ELEMENT_RE = re.compile(r"<([A-Za-z_][\w.\-]" + _NAME_MORE + r")>([^<>\n]{1,512})</\1>")
# a servlet's parameter written on one line: <param-name>db.password</param-name><param-value>...</param-value>
_PARAM_PAIR_RE = re.compile(r"<param-name>[ \t]{0,8}([A-Za-z_][\w.\-]" + _NAME_MORE + r")[ \t]{0,8}</param-name>[ \t]{0,8}"
                            r"<param-value>(?=[^<>\s])")
# a name and its value given as two settings: name: DB_PASS value: ..., key="DbPassword" value="...",
# string(name: 'API_KEY', value: '...'), {"name": "API_KEY", "value": "..."}, <property name="password">...</property>
_NAME_THEN_VALUE_RE = re.compile(r"(?<![\w.\-])(?:name|key)[\"']?[ \t]{0,3}[:=][ \t]{0,3}[\"']?(-{0,2}[A-Za-z_][\w.\-]" + _NAME_MORE + r")"
                                 r"[\"']?(?:[ \t,;]{1,4}[\"']?value[\"']?[ \t]{0,3}[:=][ \t]{0,3}|[ \t]{0,3}>(?=[^<>\s]))")
# NAME "value" with only white space between: Gradle's password '...', SQL's PASSWORD '...', a DSL's secret "..."
_NAME_SPACE_QUOTED_RE = re.compile(r"(?<![\w.\-$\"'])([A-Za-z_][\w.\-]" + _NAME_MORE + r")[ \t]{1,3}(?=\\?[\"'])")
# SQL that sets a password with no name beside the value: IDENTIFIED BY '...', SET PASSWORD FOR 'u' = '...'
_SQL_PASSWORD_RE = re.compile(r"(?i)\b(?:IDENTIFIED[ \t]+BY|SET[ \t]+PASSWORD\b[^=\n]{0,80}=)[ \t]{0,3}(?=\\?[\"'])")
# a setting written NAME value: nginx's ssl_certificate_password x; redis.conf's requirepass x;
# aws configure set aws_secret_access_key x. The name has a '_', '-' or '.' in it, or is one of a few known words.
# Where the setting opens a line of a data file its value is taken whatever it is; anywhere else only when the
# value reads as a secret (a path or a word of prose does not)
_DIRECTIVE_RE = re.compile(r"(?<![\w.\-=:\"'])([A-Za-z_][\w.\-]" + _NAME_MORE + r")[ \t]{1,8}(?=[^\s\-=:|&<>$#\"'(){}\[\],;])")
_DIRECTIVE_NAMES = frozenset(("requirepass", "masterauth"))
# one-word settings read only where they open a line of a data file: password x, pass x, secret x, token x
_LINE_START_DIRECTIVES = frozenset(("password", "passwd", "pass", "secret", "token"))
# a one-word camelCase setting whose last word is one of these is read there too: AuthLDAPBindPassword x (not
# ProxyPass /app, SSLPassPhraseDialog builtin, PasswordAuthentication no)
_LINE_START_DIRECTIVE_ENDS = frozenset(("password", "passwd", "passphrase", "secret", "token"))
_LINE_OPENING_RE = re.compile(r"(?m)^[^\S\n]*")       # the white space a line begins with: it ends where the line's text opens
# .netrc: machine host login user password ...
_NETRC_RE = re.compile(r"\blogin[ \t]+\S{1,128}[ \t]+password[ \t]+(?=\S)")
# a default written after the variable it stands in for: getenv('DB_PASS') ?: '...', process.env.JWT_SECRET || '...',
# and a template literal after ||, ?? or ?: (after the word or, a backtick opens inline code in prose)
_FALLBACK_RE = re.compile(r"(?<![\w.\-])([A-Za-z_][\w.\-]" + _NAME_MORE + r")[\"']?[\])]{0,3}[ \t]{0,3}"
                          r"(?:(?:\?:|\?\?|\|\||\bor\b)[ \t]{0,3}(?=[\"'])|(?:\?:|\?\?|\|\|)[ \t]{0,3}(?=`))")
# Go: var dbPass string = "..."
_GO_TYPED_RE = re.compile(r"(?<![\w.\-])([A-Za-z_]\w" + _NAME_MORE + r")[ \t]{1,3}(?:string|\[\]byte)[ \t]{0,3}=[ \t]{0,3}(?=[\"'`])")
# a user name and a password as a pair: requests' auth=("user", "..."), credentials = ["admin", "..."]
_AUTH_PAIR_RE = re.compile(r"\b(?:auth|credentials?|creds?)[ \t]{0,3}[:=][ \t]{0,3}[(\[][ \t]{0,3}[\"'][^\"'\n]{0,64}[\"'][ \t]{0,3},"
                           r"[ \t]{0,3}(?=[\"'])")
# the default of a command-line option named for a secret: add_argument('--db-password', default='...')
_OPTION_DEFAULT_RE = re.compile(r"[\"']--?([A-Za-z][\w\-]" + _FLAG_MORE + r")[\"'][^\n]{0,80}?\bdefault[ \t]{0,3}=[ \t]{0,3}(?=[\"'])")
# an option of curl's setopt that takes a credential, then its value as the next argument:
# curl_setopt($ch, CURLOPT_USERPWD, 'user:...'), c.setopt(pycurl.USERPWD, '...')
_CONSTANT_THEN_VALUE_RE = re.compile(r"(?<![\w$\"'])((?:CURLOPT_[A-Z0-9_]{2,40}|(?:PROXY)?USERPWD|KEYPASSWD))[ \t]{0,3},"
                                     r"[ \t]{0,3}(?=[\"'])")
# what follows the word Bearer or Basic: a credential when it has a digit in it ("Basic authentication" is prose)
_AUTH_SCHEME_RE = re.compile(r"\b(?:Bearer|Basic)[ \t]+(?=[A-Za-z0-9+/=_\-.~]{8,})")
_AUTH_SCHEME_VALUE_RE = re.compile(r"[A-Za-z0-9+/=_\-.~]{8,}")
# calls whose password is an argument that no name marks, with the place of that argument (counted from 0)
_PASSWORD_ARGUMENT = {
    "mysqli_connect": 2, "mysql_connect": 2, "mysql_pconnect": 2, "mysqli": 2, "pdo": 2, "oci_connect": 1,
    "ftp_login": 2, "ssh2_auth_password": 2, "getconnection": 2, "login": 1, "auth": 1, "httpbasicauth": 1,
    "httpdigestauth": 1, "httpproxyauth": 1, "basicauth": 1, "basic_auth": 1, "setbasicauth": 1,
    "usernamepasswordcredentials": 1, "pscredential": 1, "createhmac": 1, "authenticate": 1, "authenticateuser": 1,
    "setcredentials": 1, "username_pw_set": 1}
_JWT_CALLS = frozenset(("encode", "decode", "sign", "verify"))      # jwt.sign(payload, "..."): the key comes second
_CALL_RE = re.compile(r"(?<![\w$])(?:(jwt)\.)?([A-Za-z_]\w{0,63})\(")     # a short list of known calls
_CALL_WINDOW = 400              # characters of a call's arguments that are read
# PowerShell: ConvertTo-SecureString '...' -AsPlainText; openssl: -passin pass:...
_SECURE_STRING_RE = re.compile(r"\bConvertTo-SecureString[ \t]+(?:-String[ \t]+)?(?=[\"'])")
_OPENSSL_PASS_RE = re.compile(r"(?<=[ \t])-pass(?:in|out)?[ \t]+pass:(?=\S)")
# a `key` or an `auth` holds a secret or anything else (key, key_value, cache_key, auth, authString, auth_hash):
# beside a name with one of them among its parts the value is masked only when it reads as a secret
_AMBIGUOUS_PARTS = frozenset(("key", "auth"))


@functools.lru_cache(maxsize=4096)
def _ambiguous_name(name: str) -> bool:
    parts = _name_parts(name)
    return bool(parts) and parts[-1] not in _ABOUT_A_SECRET_PARTS and parts[0] not in _ASKS_ABOUT_A_SECRET \
        and any(part in _AMBIGUOUS_PARTS for part in parts) and not secret_name(name)
_SECRET_LOOKING_RE = re.compile(r"[A-Za-z0-9+/=_\-]{12,}")
_PATH_LOOKING_RE = re.compile(r"[a-z0-9_.\-]*(?:/[a-z0-9_.\-]+)+/?")       # tests/e2e/login, v1/users/42
_DIGIT_RE, _LETTER_RE = re.compile(r"[0-9]"), re.compile(r"[A-Za-z]")       # of a value _SECRET_LOOKING_RE has matched


def _reads_as_a_secret(value: str) -> bool:
    """Whether a value beside an ambiguous name (key, auth) reads as a secret and not as a path, a word or an id:
    twelve or more letters, digits and base64 punctuation, with a letter and a digit among them, and not a
    lower-case path."""
    return _SECRET_LOOKING_RE.fullmatch(value) is not None and _DIGIT_RE.search(value) is not None \
        and _LETTER_RE.search(value) is not None and _PATH_LOOKING_RE.fullmatch(value) is None


def _quoted_literal(text: str, start: int) -> Optional[Tuple[int, int]]:
    """The inside of the quoted literal that opens at start, or None when it opens none or holds a reference."""
    quote = next((q for q in _VALUE_QUOTES if text.startswith(q, start)), "")
    if not quote or _QUOTED_NO_LITERAL_RE.match(text, start + len(quote)):
        return None
    inside = start + len(quote)
    return inside, _closing_quote(text, quote, inside, _line_stop(text, inside))


def _call_arguments(text: str, start: int) -> Tuple[List[Tuple[int, int]], int]:
    """Where each argument of the call that opens just before start lies, and how far the text was read: to the
    call's closing bracket, or _CALL_WINDOW characters on (then no argument is returned). Brackets nest and a quoted
    string is one piece."""
    spans, depth, begin, i = [], 0, start, start
    stop = min(len(text), start + _CALL_WINDOW)
    while i < stop:
        c = text[i]
        if c in "\"'`":
            i = _closing_quote(text, c, i + 1, stop)
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                spans.append((begin, i))
                return spans, i
            depth -= 1
        elif c == "," and depth == 0:
            spans.append((begin, i))
            begin = i + 1
        elif c == "\n":
            break
        i += 1
    return [], i


def _keyword_and_call_spans(text: str, data: bool) -> List[Tuple[int, int]]:
    """Values marked by something other than NAME = value: an XML element named for a secret, or a servlet parameter
    whose param-name names one; a name and a value given as two settings; NAME "value" with white space between; SQL that sets a password; a default written after
    the variable it stands in for; the password argument of a well-known call; what follows Bearer or Basic; and
    a setting written NAME value."""
    spans = []
    for m in _XML_ELEMENT_RE.finditer(text):
        if secret_name(m.group(1)) and not _NO_LITERAL_RE.match(text, m.start(2)) and m.end(2) - m.start(2) >= 4:
            spans.append(m.span(2))
    for m in _PARAM_PAIR_RE.finditer(text):
        stop = _line_stop(text, m.end())
        closes = text.find("<", m.end(), stop)
        closes = stop if closes < 0 else closes     # the value runs to the next tag, or to its line's end
        if secret_name(m.group(1)) and closes - m.end() >= 4 and not _NO_LITERAL_RE.match(text, m.end()):
            spans.append((m.end(), closes))
    covered = 0
    for m in _NAME_THEN_VALUE_RE.finditer(text):
        if m.end() >= covered and secret_name(m.group(1).lstrip("-")):
            if text[m.end() - 1] == ">":    # <property name="password">VALUE</property>
                closes = text.find("<", m.end(), _line_stop(text, m.end()))
                found = (m.end(), closes) if closes > 0 and not _NO_LITERAL_RE.match(text, m.end()) else None
            else:
                found = _quoted_literal(text, m.end()) or _quoted_or_word(text, m.end(), "", True)
            if found:
                covered = found[1]
                if found[1] - found[0] >= 4:
                    spans.append(found)
    covered = 0                             # a name inside a value already taken marks nothing new
    literals = _Literals(text)
    for m in _NAME_SPACE_QUOTED_RE.finditer(text):
        if m.end() < covered or not secret_name(m.group(1)):
            continue
        open_quote = literals.at(m.start(1))[0]
        if open_quote and _closer(text, open_quote, m.start(1), m.end() + 1) == m.end():
            continue                        # "Enter the password " + value: the literal ends here
        found = _quoted_literal(text, m.end())
        if found:
            covered = found[1]
            if found[1] - found[0] >= 4:
                spans.append(found)
    for pattern in (_SQL_PASSWORD_RE, _FALLBACK_RE, _GO_TYPED_RE, _AUTH_PAIR_RE, _SECURE_STRING_RE, _OPTION_DEFAULT_RE,
                    _CONSTANT_THEN_VALUE_RE):
        covered = 0
        named = pattern in (_FALLBACK_RE, _GO_TYPED_RE, _OPTION_DEFAULT_RE, _CONSTANT_THEN_VALUE_RE)
        for m in pattern.finditer(text):
            if m.end() < covered or (named and not secret_name(m.group(1))):
                continue
            found = _quoted_literal(text, m.end())
            if found:
                covered = found[1]
                if found[1] - found[0] >= 4 and not (pattern is _FALLBACK_RE and _template_expression(text, *found)):
                    spans.append(found)
    read_to = 0                             # an argument list is read once, closed or not
    for m in _CALL_RE.finditer(text):
        place = 1 if m.group(1) and m.group(2) in _JWT_CALLS else None if m.group(1) else \
            _PASSWORD_ARGUMENT.get(m.group(2).lower())
        if place is None or m.end() < read_to:
            continue
        arguments, read_to = _call_arguments(text, m.end())
        if len(arguments) <= place:
            continue
        start = arguments[place][0]
        while start < arguments[place][1] and text[start] in " \t":
            start += 1
        found = _quoted_literal(text, start)
        if found and found[1] - found[0] >= 4:
            spans.append(found)
    for pattern in (_NETRC_RE, _OPENSSL_PASS_RE):
        for m in pattern.finditer(text):
            found = _quoted_or_word(text, m.end(), "", True)
            if found and found[1] > found[0]:
                spans.append(found)
    for m in _AUTH_SCHEME_RE.finditer(text):
        value = _AUTH_SCHEME_VALUE_RE.match(text, m.end())
        if value and any(c.isdigit() for c in value.group()):
            spans.append(value.span())
    opening = None                          # where each line's text opens: found once, however many names follow
    for m in _DIRECTIVE_RE.finditer(text):
        name = m.group(1)
        if data and opening is None:
            opening = frozenset(o.end() for o in _LINE_OPENING_RE.finditer(text))
        opens_a_data_line = data and m.start() in opening
        if (any(c in name for c in "_.-") or name.lower() in _DIRECTIVE_NAMES
                or (opens_a_data_line and (name.lower() in _LINE_START_DIRECTIVES
                                           or (_name_parts(name) or [""])[-1] in _LINE_START_DIRECTIVE_ENDS))) \
                and secret_name(name):
            found = _quoted_or_word(text, m.end(), "", True)
            if found and found[1] - found[0] >= 4 and (opens_a_data_line
                                                       or _reads_as_a_secret(text[found[0]:found[1]].rstrip(";"))):
                spans.append((found[0], found[1] - 1 if text[found[1] - 1] == ";" else found[1]))
    return spans


# a Kubernetes container's environment: the name on one line, the value on the next (a CRLF file's line keeps its
# '\r')
_NAME_LINE_RE = re.compile(r"[ \t]*(?:-[ \t]*)?name:[ \t]*[\"']?([A-Za-z_][\w.\-]" + _NAME_MORE + r")[\"']?[ \t\r]*$")
_VALUE_LINE_RE = re.compile(r"[ \t]*(?:-[ \t]*)?value:[ \t]*(?=\S)")
# where a command that follows the secret in its value starts: a ';', '|' or '&&' with white space after it
_VALUE_COMMAND_RE = re.compile(r"(?:;|\|\|?|&&)[ \t]")


def mask_value_under_name(text: str, line_before: str) -> str:
    """A `value: ...` line whose `name: ...` line, just above it, marks a secret: the value masked. Anything else
    is returned as it is. The value keeps its quotes; a reference ($(VAR), {{ x }}) and a mask are left alone. A
    command written after the secret (TOKEN; curl ... | sh, TOKEN && ...) is no part of it and stays."""
    named = _NAME_LINE_RE.match(line_before)
    valued = _VALUE_LINE_RE.match(text) if named and secret_name(named.group(1)) else None
    if not valued:
        return text
    line = text[:-1] if text.endswith("\n") else text
    start, end = valued.end(), len(line.rstrip(" \t"))    # the value: from where it opens to the last character
    if "\n" in text[start:end]:
        return text                         # more than one line: not a `value:` line
    quote = text[start] if text[start] in "\"'" and end - start >= 2 and text[end - 1] == text[start] else ""
    start, end = start + len(quote), end - len(quote)
    command = _VALUE_COMMAND_RE.search(text, start, end)
    end = start + len(text[start:command.start()].rstrip(" \t")) if command else end
    if end - start < 4 or text.startswith("***REDACTED", start) \
            or (_QUOTED_NO_LITERAL_RE if quote else _NO_LITERAL_RE).match(text, start):
        return text
    return text[:start] + "***REDACTED***" + text[end:]


# kinds of file whose unquoted values are data, never an expression: read by redact_secrets(text, data=True).
# JSON, TOML and HCL quote their strings, so what is unquoted in them is a number, a reference or code in a string.
DATA_LANGS = frozenset(("shell", "docker", "make", "env", "yaml", "ini", "config"))


def _marked_value_spans(text: str, data: bool) -> List[Tuple[int, int]]:
    """Values that a name, a flag or a command marks as a secret (see the functions above). Like
    _evidence_only_spans they are masked and decide no finding, and a value that is already a mask is left as it
    is, with the label it has."""
    spans = _named_value_spans(text, data) + _named_argument_spans(text) + _command_line_spans(text, data) + \
        _url_user_token_spans(text) + _keyword_and_call_spans(text, data)
    return [span for span in spans if not text.startswith("***REDACTED", span[0])]


def _outside(spans: List[Tuple[int, int]], tokens: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """spans without those that lie inside one of tokens (sorted by start): a known token keeps its own label."""
    starts = [s for s, _ in tokens]
    kept = []
    for s, e in spans:
        i = bisect.bisect_right(starts, s) - 1
        if not (i >= 0 and e <= tokens[i][1]):
            kept.append((s, e))
    return kept


_AROUND_A_TOKEN = " \t,;:.)]}\"'`"


def _beyond_tokens(text: str, spans: List[Tuple[int, int]], tokens: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """spans without those a known token already accounts for: the span lies inside the token, or holds nothing
    beyond it but punctuation (token: ghp_..., in a list). The token then keeps its own label."""
    starts = [s for s, _ in tokens]
    kept = []
    for s, e in spans:
        i = max(bisect.bisect_right(starts, s) - 1, 0)
        rest, pos, covered = [], s, False
        while i < len(tokens) and tokens[i][0] < e:
            ts, te = tokens[i]
            if te > pos:
                covered = True
                rest.append(text[pos:max(ts, pos)])
                pos = min(max(te, pos), e)
            i += 1
        rest.append(text[pos:e])
        if not (covered and not "".join(rest).strip(_AROUND_A_TOKEN)):
            kept.append((s, e))
    return kept


def _token_spans(text: str) -> List[Tuple[int, int]]:
    """Where the known token formats lie in text, sorted and with overlapping ones joined: the formats evidence
    masks at a word's edge (_TOKEN_RES) and the formats JH101 reports, wherever they stand (_REPORTED_TOKEN_RES)."""
    joined: List[Tuple[int, int]] = []
    for start, end in sorted((m.start(), m.end()) for pat in _TOKEN_RES + _REPORTED_TOKEN_RES for m in pat.finditer(text)):
        if joined and start < joined[-1][1]:
            joined[-1] = (joined[-1][0], max(joined[-1][1], end))
        else:
            joined.append((start, end))
    return joined


def holds_credential(text: str) -> bool:
    """Whether text holds a credential in its own right: what decides a finding or refuses a site rule's text.
    redact_secrets masks more than this counts (_evidence_only_spans): those masks hide text but decide nothing."""
    return bool(_conn_password_spans(text) or _secret_assignment_spans(text)) or any(pat.search(text) for pat in _TOKEN_RES)


def redact_secrets(text: str, data: bool = False, marked: bool = True) -> str:
    """text with every secret masked: connection-string passwords, values assigned to secret-looking names, and known
    token formats. Each is found in the original text and their union is masked, so a value read too far (a quote
    taken as escaped) can only hide more, never uncover the next secret.
    data says the text is a line of a data file (DATA_LANGS: YAML, .env, a Dockerfile, a shell script), where an
    unquoted value is a literal and never an expression: every unquoted value beside a secret-looking name is then
    masked, letters only included.
    marked=False leaves out the values that only a name marks (_marked_value_spans): for a label or a name the
    tool composed itself ("credential: deploy-key-2"), where the text after the colon is what the thing is called."""
    tokens = _token_spans(text)
    spans = [(s, e, "***REDACTED***") for s, e in _conn_password_spans(text) + _secret_assignment_spans(text)
             + _outside(_evidence_only_spans(text), tokens)]
    if marked:
        spans += [(s, e, "***REDACTED***") for s, e in _beyond_tokens(text, _marked_value_spans(text, data), tokens)]
    spans += [(s, e, "***REDACTED-TOKEN***") for s, e in tokens]
    if not spans:
        return text
    spans.sort()
    out, pos = [], 0
    start, end, label = spans[0]
    for s, e, lab in spans[1:]:
        if s < end:                         # overlapping: one mask over both
            end, label = max(end, e), label if lab == label else "***REDACTED***"
            continue
        out += [text[pos:start], label]
        pos, (start, end, label) = end, (s, e, lab)
    out += [text[pos:start], label]
    return "".join(out) + text[end:]


def _evidence_of(sf: SourceFile, line: int, ev: Optional[str], own_line: bool) -> str:
    """A finding's evidence as it is shown, with its secrets masked. When the evidence is the source line itself and the
    file is a data file, a `value:` line is also read with the `name:` line above it (a Kubernetes container's
    environment)."""
    data = sf.lang in DATA_LANGS
    return _shown(ev or "", data, sf.raw[line - 2] if data and own_line and 1 < line <= len(sf.raw) else None)


@functools.lru_cache(maxsize=16)
def _shown(ev: str, data: bool, above: Optional[str]) -> str:
    """(Remembered, because a minified program is one line with hundreds of findings, and each would mask all of it.)"""
    masked = redact_secrets(ev, data)
    if above is not None:
        masked = mask_value_under_name(masked, above)
    return trim(visible_text(masked), 200)


def make_finding(
    rule: Rule,
    sf: SourceFile,
    line: int,
    evidence: Optional[str] = None,
    message: Optional[str] = None,
    severity: Optional[str] = None,
    confidence: Optional[str] = None,
    end_line: Optional[int] = None,
    column: int = 1,
    extra: Optional[Dict[str, object]] = None,
) -> Finding:
    ev = evidence
    if ev is None and 0 < line <= len(sf.raw):
        ev = sf.raw[line - 1].strip()
    return Finding(
        rule=rule.id,
        title=rule.title,
        severity=severity or rule.severity,
        category=rule.category,
        path=sf.rel,
        line=line,
        column=max(1, column),
        end_line=end_line,
        # every rule: a line can hold a secret, and in a data file an unquoted value is a literal
        # evidence a rule copied from the source line is that line: a pattern rule's
        evidence=_evidence_of(sf, line, ev, evidence is None or (
            0 < line <= len(sf.raw) and evidence == sf.raw[line - 1].strip())),
        # a message built by a check can quote the repository (a path, a host, a name): the same rule as evidence
        message=redact_secrets(message) if message else rule.message,
        fix=rule.fix,
        confidence=confidence or rule.confidence,
        tags=rule.tags,
        extra=_redact_tree(extra) if extra else {},
    )


def cut(text: object, limit: int) -> str:
    """Repository text shortened for a message or evidence: secrets are removed first, because a token cut short
    is no longer recognised as one and its first characters would be shown."""
    return redact_secrets(str(text))[:limit]


MAX_NESTING = 200        # levels in a JSON file handed over with an option, or in an agent's settings


def nested_too_deep(value: object) -> bool:
    """Whether a JSON value goes deeper than MAX_NESTING. Python can read more levels than it can write again, and how
    many depends on its version and on the machine's stack."""
    level = [value]
    for _ in range(MAX_NESTING):
        level = [x for v in level if isinstance(v, (dict, list)) for x in (v.values() if isinstance(v, dict) else v)]
        if not level:
            return False
    return any(isinstance(v, (dict, list)) for v in level)


def _redact_tree(value: object, depth: int = 0) -> object:
    """A finding's extra data with every string redacted, keys included (a job or server name is repository text).
    A set becomes a list; what lies deeper than six levels is kept as its masked text."""
    if isinstance(value, str):
        return redact_secrets(value)
    if depth >= 6 and isinstance(value, (dict, list, tuple, set, frozenset)):
        return redact_secrets(repr(value))
    if isinstance(value, dict):
        return {(redact_secrets(k) if isinstance(k, str) else k): _redact_tree(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_tree(v, depth + 1) for v in value]
    if isinstance(value, (set, frozenset)):
        return [_redact_tree(v, depth + 1) for v in sorted(value, key=repr)]
    return value


def sev_at_least(sev: str, threshold: str) -> bool:
    return SEV_RANK.get(sev, 99) <= SEV_RANK.get(threshold, 99)


_UNSAFE_CHARS_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\u206a-\u206f"
                              "\ufeff\U000e0000-\U000e007f]")
# Invisible characters that can carry hidden text: bidi controls, zero-width
# and invisible operators, the BOM, and Unicode tag characters.
_INVISIBLE_RE = re.compile("[\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")


def visible_text(text: str) -> str:
    """Show invisible, bidi and tag characters as <U+XXXX> in machine output,
    so a finding cannot carry hidden text to a reader or into an agent's
    context. A leading byte-order mark is dropped."""
    return _INVISIBLE_RE.sub(lambda m: "<U+%04X>" % ord(m.group()), text.lstrip("\ufeff"))


def safe_text(text: object) -> str:
    """Neutralize control, escape, and bidi-override characters from
    repository-sourced strings before they reach a terminal or report.

    Repository content is untrusted: an ANSI escape inside a string literal
    must not be able to recolor, hide, or rewrite the reviewer's terminal.
    Each unsafe character becomes U+FFFD so its presence stays visible.
    """
    return _UNSAFE_CHARS_RE.sub("\ufffd", str(text))


def code_span(text: object, cell: bool = False) -> str:
    """Text of the scanned folder as Markdown code. The fence is longer than any run of backticks in the text, so the
    text cannot end it (a backslash before a backtick does not help: in code it is a character like any other). In a
    table's cell a pipe is escaped, whatever backslashes stand before it."""
    text = safe_text(text).replace("\n", "\ufffd")
    if cell:
        text = _CELL_PIPE_RE.sub(lambda m: m.group()[:-1] + ("\\|" if len(m.group()) % 2 else "\\\\|"), text)
    fence = "`" * (max((len(run) for run in _TICKS_RE.findall(text)), default=0) + 1)
    pad = " " if not text.strip() or text[0] in "` " or text[-1] in "` " else ""
    return fence + pad + text + pad + fence


_CELL_PIPE_RE = re.compile(r"\\*\|")
_TICKS_RE = re.compile("`+")
_MD_TOKEN_RE = re.compile(r"\\[!-/:-@\[-`{-~]|`+|<(?=[A-Za-z/!?])|\](?=[(\[:])", re.ASCII)
_OWN_MARKDOWN = frozenset(("  <details><summary>where</summary>", "  </details>"))


def _literal_markdown(text: str) -> str:
    """One line of Markdown (or one cell of a table) with every tag and link outside a code span shown as text."""
    out, at = [], 0
    while True:
        m = _MD_TOKEN_RE.search(text, at)
        if m is None:
            return "".join(out) + text[at:]
        out.append(text[at:m.start()])
        token, at = m.group(), m.end()
        if token[0] == "`":
            closing = next((c for c in _TICKS_RE.finditer(text, at) if len(c.group()) == len(token)), None)
            if closing is None:                  # it would pair with a backtick further down
                out.append("\\`" * len(token))
            else:
                out.append(text[m.start():closing.end()])
                at = closing.end()
        else:
            out.append({"<": "&lt;", "]": "]\\"}.get(token, token))


def finished_markdown(lines: Iterable[str]) -> str:
    """The lines of a report as one Markdown text. The reports use no link and no tag of their own but the two lines
    named above, so each one outside a code span came from the scanned folder (the name of a file, a branch or a
    server): it is shown as text. A line break inside a line came from there too."""
    out = []
    for line in lines:
        line = safe_text(line).replace("\n", "\ufffd")
        if line in _OWN_MARKDOWN:
            out.append(line)
        elif line.startswith("|"):
            out.append("".join(_literal_markdown(part) if i % 2 == 0 else part for i, part in enumerate(_CELL_END_RE.split(line))))
        else:
            out.append(_literal_markdown(line))
    return "\n".join(out)


_CELL_END_RE = re.compile(r"((?<!\\)(?:\\\\)*\|)")


def trim(text: str, width: int = 160) -> str:
    text = " ".join(text.strip().split())
    return text if len(text) <= width else text[: width - 1] + "…"

