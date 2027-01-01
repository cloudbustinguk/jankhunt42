#!/usr/bin/env python3
"""Diff-aware review, receipts, coverage, and baseline deltas.

The review command is intentionally a deterministic pre-pass. It answers:
what changed, what did the scanner see, what was skipped, what is new versus
persisting, and what evidence supports each finding. It does not pretend a
static rule is a runtime confirmation.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
from collections import deque
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from jh_core import (  # noqa: F401
    code_span,
    display_path,
    finished_markdown,
    fs_bytes,
    git_inputs_unsafe,
    is_code_name,
    is_lfs_pointer,
    link_adds_role,
    LinkNames,
    read_by_link_too,
    link_inside,
    tree_skip_reason,
    run_git,
    Finding,
    safe_text,
    GENERATED_RE,
    skipped_dir_reason,
    SEV_RANK,
    SEVERITIES,
    TOOL,
    VERSION,
    is_test_path,
    sev_at_least,
    source_from_bytes,
    trim,
)
from jh_rules import RULES, ScanOptions, ScanResult, rule_by_id, scan_sources
import jh_score
import jh_import
import jh_coverage
import jh_judge

_REVIEW_RECEIPT_VERSION = "1.0"
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class ReviewError(Exception):
    pass


@dataclass
class DiffFile:
    path: str
    status: str = "modified"
    added: Set[int] = field(default_factory=set)
    hunk_lines: Set[int] = field(default_factory=set)
    hunks: List[Tuple[int, int, int, int]] = field(default_factory=list)
    binary: bool = False
    old_path: str = ""
    kept: Dict[int, int] = field(default_factory=dict)      # a line a hunk shows unchanged -> its number before the change
    link: bool = False                                      # the change makes or moves a link of this name

    def before(self, line: int) -> Optional[int]:
        """The number `line` had before the change; None for a line the change adds."""
        if line in self.added:
            return None
        if line in self.kept:
            return self.kept[line]
        moved = 0
        for old_start, old_count, new_start, new_count in self.hunks:
            if new_start + new_count > line:
                break
            moved = old_start + old_count - new_start - new_count
        return line + moved


@dataclass
class DiffScope:
    mode: str
    text: str
    files: Dict[str, DiffFile]
    base: str = ""
    head: str = ""
    commit: str = ""
    pr: str = ""
    warning: str = ""
    revision: Optional[str] = None
    index: bool = False
    tree: Any = None                                        # its files and links, listed once (_tree)

    @property
    def changed_files(self) -> List[str]:
        return sorted(display_path(p) for p in self.files)

    @property
    def changed_lines(self) -> int:
        return sum(len(f.added) for f in self.files.values())


# ---------------------------------------------------------------------------
# Git plumbing
# ---------------------------------------------------------------------------

def _run_git(root: str, args: Sequence[str], timeout: int = 45) -> subprocess.CompletedProcess:
    try:
        proc = run_git(["git", "-C", root] + list(args), capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReviewError(str(exc))
    # a file name that is not UTF-8 survives decoding (the file system's own rule), never crashes it. Decoded here, not by
    # subprocess: its text mode writes every carriage return as a line end, and a changed line that holds one falls in two
    return subprocess.CompletedProcess(proc.args, proc.returncode, os.fsdecode(proc.stdout), os.fsdecode(proc.stderr))


def git_root(path: str) -> str:
    path = os.path.abspath(path)
    if os.path.isfile(path):
        path = os.path.dirname(path)
    proc = _run_git(path, ["rev-parse", "--show-toplevel"])
    if proc.returncode != 0:
        raise ReviewError("not a git worktree: %s" % path)
    return proc.stdout.rstrip("\r\n")              # only git's line ending: a folder name may end in a space


def _git_head(root: str) -> str:
    proc = _run_git(root, ["rev-parse", "HEAD"])
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _gh_pr_context(root: str, number: str) -> Tuple[str, str]:
    try:
        proc = subprocess.run(
            ["gh", "pr", "view", str(number), "--json", "baseRefOid,headRefOid,baseRefName,headRefName"],
            capture_output=True, text=True, timeout=30, cwd=root,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReviewError("--pr requires the GitHub CLI (gh): %s" % exc)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "gh pr view failed").strip().splitlines()
        raise ReviewError(msg[0] if msg else "gh pr view failed")
    try:
        data = json.loads(proc.stdout)
    except ValueError as exc:
        raise ReviewError("gh returned invalid JSON: %s" % exc)
    head = str(data.get("headRefOid") or "")
    base = str(data.get("baseRefOid") or "")
    if not head or not base:
        raise ReviewError("could not determine PR base/head")
    local = _git_head(root)
    if local != head:
        raise ReviewError(
            "PR head %s is not checked out (local HEAD %s); check out the PR branch first"
            % (head[:12], local[:12] or "unknown")
        )
    return base, head


def _is_tree(root: str, name: str) -> bool:
    """Does `name` stand for the files of a commit (its tree) and not for a commit?"""
    return not name.startswith("-") and _run_git(root, ["cat-file", "-t", name]).stdout.strip() == "tree"


def _diff_command(root: str, mode: str, base: str = "", commit: str = "",
                  pr: str = "") -> Tuple[str, str, str, str, str, str, Optional[str], bool, List[Tuple[str, str, str]],
                                          Dict[str, Tuple[str, str]]]:
    """Return (diff_text, mode, base, head, commit, pr, revision, index, inventory, modes)."""
    unsafe = git_inputs_unsafe(root)
    if unsafe:                       # git reads these while it lists and diffs; a named pipe would stall it
        raise ReviewError("%s is not a regular file (a named pipe, link or device would stall git); not reviewed"
                          % display_path(os.path.relpath(unsafe, root)))
    head = _git_head(root)
    base_ref = base
    pr_ref = ""
    revision: Optional[str] = None
    index = False
    warning = ""
    if mode == "staged":
        args = ["diff", "--cached", "--unified=3", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff", "--find-renames"]
        revision, index = None, True
    elif mode == "base":
        if not base:
            raise ReviewError("--base requires a git ref")
        # (the files a commit held, a tree, have no history: HEAD is compared with them as they are)
        args = ["diff", *([base, "HEAD"] if _is_tree(root, base) else ["%s...HEAD" % base]), "--unified=3", "--no-color",
                "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff", "--find-renames"]
        revision = "HEAD"
    elif mode == "commit":
        if not commit:
            raise ReviewError("--commit requires a commit")
        # (a merge against its first parent: what it brings to the branch it was made on. git shows none of it otherwise)
        args = ["show", "--format=", "-m", "--first-parent", "--unified=3", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff",
                "--find-renames", commit]
        revision = commit
        head = commit
    elif mode == "pr":
        if not pr:
            raise ReviewError("--pr requires a PR number or URL")
        base_ref, pr_ref = _gh_pr_context(root, pr)
        args = ["diff", "%s...HEAD" % base_ref, "--unified=3", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff", "--find-renames"]
        revision = "HEAD"
    else:
        # Default review: everything not committed, including staged changes.
        args = ["diff", "HEAD", "--unified=3", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff", "--find-renames"]
        if not head:
            # Before the first commit: the working tree against the empty tree, read from the working tree, so an
            # edit made after `git add` is reviewed (the staged copy is what --staged reviews)
            empty = _run_git(root, ["hash-object", "-t", "tree", "/dev/null"])
            if empty.returncode != 0:
                raise ReviewError("git could not name the empty tree")
            args = ["diff", empty.stdout.strip(), "--unified=3", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff", "--find-renames"]
        revision = None
    text = git_patch(root, args, revision, index)
    return text, mode, base_ref, head, commit, pr_ref, revision, index, _inventory(root, args), _modes(root, args)


def git_patch(root: str, args: Sequence[str], revision: Optional[str] = None, index: bool = False) -> str:
    """The patch git gives for `args`, with the lines of the text files the repository marks binary (an attribute,
    -diff), of which git shows none. Those files alone get a text diff, and only when they are small and read as text;
    real binaries keep git's one-line summary, so a changed image or zip never becomes megabytes of patch."""
    proc = _run_git(root, args)
    if proc.returncode != 0:
        msg = (proc.stderr or "git diff failed").strip().splitlines()
        raise ReviewError(msg[0] if msg else "git diff failed")
    readable = _binary_but_text(root, args, revision, index)
    if readable:
        main = _run_git(root, list(args) + ["--", ":(top)"] + [":(top,exclude,literal)" + p for p in readable])
        extra = _run_git(root, list(args) + ["--text", "--"] + [":(top,literal)" + p for p in readable])
        if main.returncode == 0 and extra.returncode == 0:
            return main.stdout + extra.stdout
    return proc.stdout


_TEXT_DIFF_LIMIT = 1500000                         # the scan's default per-file limit: larger files are never read


def _binary_but_text(root: str, args: Sequence[str], revision: Optional[str], index: bool) -> List[str]:
    """Changed paths git reports as binary (no line counts) that jankhunt42 would read as text: within the size
    limit, and no NUL byte in the first 8 KB unless a UTF-16 byte-order mark explains it."""
    proc = _run_git(root, [a for a in args if not a.startswith("--unified")] + ["--numstat", "-z"])
    if proc.returncode != 0:
        return []
    parts = proc.stdout.split("\0")
    out: List[str] = []
    i = 0
    while i < len(parts):
        fields = parts[i].split("\t")
        if len(fields) == 3 and fields[2] == "" and i + 2 < len(parts):      # a rename: both paths follow
            path, i = parts[i + 2], i + 3
        else:
            path, i = (fields[2] if len(fields) >= 3 else ""), i + 1
        if fields[:2] == ["-", "-"] and path and _reads_as_text(root, path, revision, index):
            out.append(path)
    return out


def _reads_as_text(root: str, rel: str, revision: Optional[str], index: bool) -> bool:
    head = b""
    try:
        if revision is None and not index:
            full = os.path.join(root, rel)
            if os.path.getsize(full) > _TEXT_DIFF_LIMIT:
                return False
            with open(full, "rb") as fh:
                head = fh.read(8192)
        else:
            ref = (":%s" % rel) if index else ("%s:%s" % (revision, rel))
            size = _run_git(root, ["cat-file", "-s", ref])
            if size.returncode != 0 or not size.stdout.strip().isdigit() or int(size.stdout) > _TEXT_DIFF_LIMIT:
                return False
            blob = run_git(["git", "-C", root, "cat-file", "-p", ref], capture_output=True, timeout=30)
            if blob.returncode != 0:
                return False
            head = blob.stdout[:8192]
    except (OSError, subprocess.SubprocessError, ValueError):
        return False
    return b"\0" not in head or head.startswith((b"\xff\xfe", b"\xfe\xff"))


_STATUS = {"A": "added", "M": "modified", "D": "deleted", "R": "renamed", "C": "added", "T": "modified"}


def _modes(root: str, args: Sequence[str]) -> Dict[str, Tuple[str, str]]:
    """What each changed path was and is to git: its mode before and after ("120000" is a link, "160000" a repository of its
    own, "000000" nothing). Of a repository inside this one (a submodule) git keeps the name of a commit and nothing else.
    Commits alone are compared there, so git runs nothing under the settings such a folder brings along."""
    proc = _run_git(root, [a for a in args if not a.startswith("--unified")] +
                    ["--raw", "-z", "--no-renames", "--ignore-submodules=dirty"])
    parts = proc.stdout.split("\0") if proc.returncode == 0 else []
    out: Dict[str, Tuple[str, str]] = {}
    for head, path in zip(parts[::2], parts[1::2]):             # ":old-mode new-mode old new status", then the path
        old, new = head.lstrip(":").split(" ")[:2]
        out[path] = old, new
    return out


def _where(root: str, rel: str, link_at: Callable[[str], Optional[str]], kind_at: Callable[[str], str]) -> Tuple[str, str]:
    """What a link of the repository leads to, over other links too: ("file", its path), ("folder", its path), ("out", "") for
    a place outside the repository, ("nowhere", "") for none."""
    parents: List[str] = []
    pending, links = deque(rel.split("/")), 0
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if not parents:
                return "out", ""
            parents.pop()
            continue
        place = "/".join(parents + [part])
        if place == ".git":
            return "out", ""
        target = link_at(place)
        if target is not None:
            links += 1
            if links > 40 or not target or "\0" in target:
                return "nowhere", ""
            if os.path.isabs(target):
                if os.path.splitdrive(target)[0] != os.path.splitdrive(root)[0]:
                    return "out", ""
                target, parents = os.path.relpath(target, root).replace(os.sep, "/"), []
            pending.extendleft(reversed(target.split("/")))
            continue
        kind = kind_at(place)
        if kind == "folder":
            parents.append(part)
        else:
            return ("file", place) if kind and not pending else ("nowhere", "")
    return "folder", "/".join(parents)


class _Tree:
    """The files and links of the tree under review: the index, a revision, or the working tree."""

    def __init__(self, root: str, scope: DiffScope) -> None:
        self.root, self.kept = root, bool(scope.index or scope.revision)
        command = ["ls-tree", "-r", "-z", "--end-of-options", scope.revision] if scope.revision and not scope.index else \
            ["ls-files", "--stage", "-z"]
        listed = run_git(["git", "-C", root, *command], capture_output=True, timeout=120)
        self.modes: Dict[str, Tuple[str, str]] = {}         # path -> (mode, the name git keeps the text under)
        for record in listed.stdout.split(b"\0") if listed.returncode == 0 else ():
            head, _, name = record.partition(b"\t")
            said = head.decode("ascii", "replace").split()
            if len(said) == 3:
                self.modes[os.fsdecode(name)] = said[0], said[2] if command[0] == "ls-tree" else said[1]
        self.links = {name for name, (mode, _oid) in self.modes.items() if mode == "120000"}
        self.targets: Dict[str, str] = {}
        self.folders: Set[str] = set()
        if not self.kept:
            now = {*self.links, *(name for name, df in scope.files.items() if df.link)}
            self.links = {name for name in now if os.path.islink(os.path.join(root, name))}
            for name, df in scope.files.items():
                if df.status == "untracked":
                    self.modes[name] = "", ""
        elif self.links:
            self.targets = _blobs(root, sorted({self.modes[name][1] for name in self.links}))
            for name, (mode, _oid) in self.modes.items():
                if mode == "160000":
                    self.folders.add(name)
                at = name.rfind("/")
                while at > 0 and name[:at] not in self.folders:
                    self.folders.add(name[:at])
                    at = name.rfind("/", 0, at)
        self.led: Dict[str, Tuple[str, str]] = {}
        self.cut = ""                                       # a file behind more links than are followed

    def _link_at(self, place: str) -> Optional[str]:
        if self.kept:
            mode, oid = self.modes.get(place, ("", ""))
            return self.targets.get(oid, "") if mode == "120000" else None
        path = os.path.join(self.root, place)
        return os.readlink(path) if os.path.islink(path) else None

    def _kind_at(self, place: str) -> str:
        if self.kept:
            return "folder" if place in self.folders else "file" if place in self.modes else ""
        path = os.path.join(self.root, place)
        return "folder" if os.path.isdir(path) else "file" if os.path.isfile(path) else ""

    def lead(self, rel: str) -> Tuple[str, str]:
        """What a name of the tree is in the end (_where); a tree without links holds each file under its own name alone."""
        if not self.links:
            return "file", rel
        if rel not in self.led:
            self.led[rel] = _where(self.root, rel, self._link_at, self._kind_at)
            if self.led[rel][0] == "out" and not self.kept:     # out of this folder, and maybe into it again by its name
                top, path = os.path.realpath(self.root), os.path.realpath(os.path.join(self.root, rel))
                place = os.path.relpath(path, top).replace(os.sep, "/") if path.startswith(os.path.join(top, "")) else ".git"
                kind = "" if place == ".git" or place.startswith(".git/") else self._kind_at(place)
                self.led[rel] = (kind, place) if kind else ("out", "")
        return self.led[rel]


def _tree(root: str, scope: DiffScope) -> _Tree:
    if scope.tree is None:
        scope.tree = _Tree(root, scope)
    return scope.tree


def _set_aside(rel: str, has_marker: Callable[[str], bool]) -> str:
    """Why no scan reads a file of this name: generated, or in a folder of installed code."""
    return tree_skip_reason(rel, has_marker) or ("generated/vendor" if GENERATED_RE.search(rel) else "")


def _files_through_links(root: str, scope: DiffScope) -> Dict[str, DiffFile]:
    """What the change makes of a file under the other names links give it, where such a name makes it something else: a text
    named like a program, settings where an agent looks for them. All of it is new when the name led to no such file before."""
    tree = _tree(root, scope)
    if not tree.links:
        return {}
    led: Dict[str, List[str]] = {}
    for link in sorted(tree.links):
        kind, place = tree.lead(link)
        if kind in ("file", "folder"):
            led.setdefault(place, []).append(link)
    changed = {rel for rel, df in scope.files.items() if not df.link and df.status not in ("deleted", "repository")}
    ends = [tree.lead(rel) for rel, df in scope.files.items() if df.link and df.status != "deleted"]
    changed.update(place for kind, place in ends if kind == "file")
    under = tuple(place + "/" if place else "" for kind, place in ends if kind == "folder")
    if under:
        changed.update(name for name in tree.modes if name.startswith(under) and name not in tree.links)
    revision, was = _revision_before(root, scope), None
    out: Dict[str, DiffFile] = {}

    @lru_cache(maxsize=None)
    def has_marker(path: str) -> bool:
        return _in_reviewed_tree(root, scope, path)

    names = LinkNames(led, {link for place, links in led.items() for link in links
                            if tree.lead(link)[0] == "file" or _set_aside(place + "/x", has_marker)})
    for place in sorted(changed):
        for name in names.of(place):
            if name in scope.files and scope.files[name].status != "deleted" or name in out or tree_skip_reason(name, has_marker) or \
                    not (read_by_link_too(name, place, tree.links) or _set_aside(place, has_marker)):
                continue
            if was is None and revision:
                was = _Tree(root, DiffScope(mode="commit", text="", files={}, revision=revision))
            now = scope.files.get(place)
            if was is None or name not in was.modes and not was.links or was.lead(name) != ("file", place):
                out[name] = DiffFile(path=name, status="added", link=True)
            elif now is not None and not now.link:
                out[name] = replace(now, path=name, old_path="", added=set(now.added), hunk_lines=set(now.hunk_lines),
                                    status="modified" if now.status == "renamed" else now.status)
    tree.cut = names.cut
    return out


def _blobs(root: str, oids: Sequence[str]) -> Dict[str, str]:
    """The texts git keeps under these names, all in one question."""
    proc = run_git(["git", "-C", root, "cat-file", "--batch"], input="".join(oid + "\n" for oid in oids).encode("ascii"),
                   capture_output=True, timeout=120)
    out, at = {}, 0
    for oid in oids if proc.returncode == 0 else ():
        head, _, _ = proc.stdout[at:at + 200].partition(b"\n")
        said = head.split()
        if len(said) != 3:                                  # "<name> missing"
            at += len(head) + 1
            continue
        begin, size = at + len(head) + 1, int(said[2])
        out[oid] = os.fsdecode(proc.stdout[begin:begin + size])
        at = begin + size + 1
    return out


def _inventory(root: str, args: Sequence[str]) -> List[Tuple[str, str, str]]:
    """Every changed path, exactly as git names it, with its status: (status, old path, new path). A binary file has
    no text header in the patch, so the patch alone cannot be the inventory."""
    proc = _run_git(root, [a for a in args if not a.startswith("--unified")] + ["--name-status", "-z"])
    if proc.returncode != 0:
        return []
    parts = proc.stdout.split("\0")
    out: List[Tuple[str, str, str]] = []
    i = 0
    while i < len(parts) and parts[i]:
        code = parts[i][:1]
        if code in ("R", "C") and i + 2 < len(parts):
            out.append((_STATUS[code], parts[i + 1], parts[i + 2]))
            i += 3
        elif i + 1 < len(parts):
            out.append((_STATUS.get(code, "modified"), parts[i + 1], parts[i + 1]))
            i += 2
        else:
            break
    return out


_C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def _unquote_git_path(value: str) -> str:
    """Undo git's C-style quoting ("p\\303\\252che.py" is pêche.py): octal escapes are bytes of the UTF-8 name."""
    if not (len(value) >= 2 and value[0] == '"' and value[-1] == '"'):
        return value
    s, out, i = value[1:-1], bytearray(), 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            if re.match(r"[0-3][0-7]{2}", s[i + 1:i + 4]):
                out.append(int(s[i + 1:i + 4], 8))
                i += 4
                continue
            if nxt in _C_ESCAPES:
                out.append(_C_ESCAPES[nxt])
                i += 2
                continue
        out.extend(ch.encode("utf-8", "surrogateescape"))
        i += 1
    return out.decode("utf-8", "surrogateescape")


def _clean_diff_path(raw: str) -> str:
    # git ends a ---/+++ path that holds a space with a tab; the quotes come off before the a/ or b/ prefix
    value = _unquote_git_path(raw.rstrip("\r\n")[:-1] if raw.rstrip("\r\n").endswith("\t") else raw.rstrip("\r\n"))
    if value.startswith("/dev/null"):
        return "/dev/null"
    if value.startswith(("a/", "b/")):
        value = value[2:]
    return value


def parse_diff(text: str, on_added: Optional[Callable[[str, int, str], None]] = None) -> Dict[str, DiffFile]:
    """The changed files of a patch and the lines it adds to each. A patch's lines end at line feeds alone, and a hunk
    has as many lines as its header says: until they are read, each is content, whatever it looks like. So nothing
    written in a changed line (a form feed and "@@ -1 +9000 @@", "diff --git a/x b/x") can pass for a header and take
    the lines after it out of the review. `on_added` gets the path, the number and the text of each added line."""
    files: Dict[str, DiffFile] = {}
    current: Optional[DiffFile] = None
    old_path = ""
    rename_from = ""
    new_ln = old_ln = 0
    old_left = new_left = 0                     # how many lines of the hunk are still to come, on either side
    for line in text.split("\n"):
        if old_left > 0 or new_left > 0:
            if line.startswith("+"):
                current.added.add(new_ln)
                current.hunk_lines.add(new_ln)
                if on_added is not None:
                    on_added(current.path, new_ln, line[1:])
                new_ln += 1
                new_left -= 1
            elif line.startswith("-"):
                old_ln += 1
                old_left -= 1
            elif not line.startswith("\\"):      # (a backslash: "\\ No newline at end of file", not a line of the file)
                current.kept[new_ln] = old_ln
                new_ln += 1
                old_ln += 1
                old_left -= 1
                new_left -= 1
            continue
        if line.startswith("diff --git "):
            current = None
            old_path = ""
            rename_from = ""
            continue
        if line.startswith("rename from "):
            rename_from = _clean_diff_path(line[12:])
            continue
        if line.startswith("rename to "):
            new_path = _clean_diff_path(line[10:])
            if new_path:
                current = files.setdefault(new_path, DiffFile(
                    path=new_path, status="renamed", old_path=rename_from))
                current.status = "renamed"
                current.old_path = rename_from
            continue
        if line.startswith("Binary files ") and line.endswith(" differ"):
            # Keep the current path; no line-level findings are possible.
            if current is not None:
                current.binary = True
            continue
        if line.startswith("--- "):
            old_path = _clean_diff_path(line[4:])
            continue
        if line.startswith("+++ "):
            new_path = _clean_diff_path(line[4:])
            if new_path == "/dev/null":
                path = old_path
                if path and path != "/dev/null":
                    current = files.setdefault(path, DiffFile(path=path, status="deleted",
                                                              old_path=old_path))
                else:
                    current = None
            else:
                path = new_path
                status = "added" if old_path == "/dev/null" else "modified"
                if path in files and files[path].status == "deleted":
                    del files[path]             # taken away and put there anew: a link that becomes a file, or the reverse
                current = files.setdefault(path, DiffFile(path=path, status=status,
                                                          old_path=old_path))
            continue
        m = _HUNK_RE.match(line)
        if m:
            if current is None:                 # (no header named a file: its lines are still read as content)
                current = DiffFile(path="", status="")
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            current.hunks.append((old_start, old_count, new_start, new_count))
            current.hunk_lines.update(range(new_start, new_start + max(0, new_count)))
            new_ln, old_ln = new_start, old_start
            old_left, new_left = old_count, new_count
    return files


def _untracked(root: str) -> List[str]:
    proc = _run_git(root, ["ls-files", "--others", "--exclude-standard", "-z"])
    if proc.returncode != 0:
        return []
    return [p for p in proc.stdout.split("\0") if p]      # git always writes "/"; a backslash is part of a name


def _changed_repositories(root: str) -> List[str]:
    """The submodules that hold changes of their own that are not committed: git says nothing about them here."""
    listed = _run_git(root, ["ls-files", "--stage", "-z"])
    out: List[str] = []
    for entry in listed.stdout.split("\0") if listed.returncode == 0 else ():
        if not entry.startswith("160000 "):
            continue
        rel = entry.partition("\t")[2]
        path = os.path.join(root, rel)
        if os.path.lexists(os.path.join(path, ".git")) and not link_inside(path, [root]) and \
                (_run_git(path, ["diff", "--name-only", "HEAD"]).stdout or _untracked(path)):
            out.append(rel)
    return out


def _as_git_keeps_it(root: str, rel: str) -> bytes:
    """A file of the working tree as git would store it. A link is the path it names; what a link leads to is no part of the
    change, and may be any file of the person who runs the review."""
    path = os.path.join(root, rel)
    if link_inside(os.path.dirname(path), [root]):
        return b""
    return os.fsencode(os.readlink(path)) if os.path.islink(path) else Path(path).read_bytes()


def unwatched(root: str) -> List[str]:
    """Files git was told not to look at (update-index --assume-unchanged, --skip-worktree) that hold something else than
    the index does: `git diff` says nothing about them, so they are read whole, as a new file is."""
    proc = _run_git(root, ["ls-files", "-v", "-z"])
    found: List[str] = []
    for entry in proc.stdout.split("\0") if proc.returncode == 0 else ():
        rel = entry[2:]
        if rel and (entry[0].islower() or entry[0] == "S"):
            path = os.path.join(root, rel)
            try:
                if os.path.isfile(path) or os.path.islink(path):
                    now = _as_git_keeps_it(root, rel)
                    if now.replace(b"\r\n", b"\n") != _git_show(root, ":" + rel).replace(b"\r\n", b"\n"):
                        found.append(rel)
            except OSError:
                found.append(rel)               # it cannot be read here: the review says so when it tries
    return found


def collect_diff(root: str, mode: str, base: str = "", commit: str = "",
                 pr: str = "") -> DiffScope:
    text, mode, base_ref, head, commit_ref, pr_ref, revision, index, inventory, modes = _diff_command(
        root, mode, base, commit, pr
    )
    files = parse_diff(text)
    for status, old, new in inventory:       # a path the patch gave no text header (a binary file) is still changed
        path = old if status == "deleted" else new
        if path not in files or files[path].status == "deleted" != status:
            files[path] = DiffFile(path=path, status=status, old_path=old if status == "renamed" else "",
                                   binary=True)
    for path, (before, after) in modes.items():
        if "160000" in (before, after) and path not in files:
            files[path] = DiffFile(path=path, status="deleted" if after == "000000" else "modified")
        if after == "160000":
            files[path].status = "repository"
        elif path in files:
            files[path].link = after == "120000"
    if mode == "working":
        for rel in _untracked(root) + unwatched(root):
            if rel in files and files[rel].status != "deleted":     # (taken out of the index and still there: git rm --cached)
                continue
            if rel.endswith("/"):               # git lists a repository inside this one as a folder, not by its files
                files[rel[:-1]] = DiffFile(path=rel[:-1], status="repository")
                continue
            files[rel] = DiffFile(path=rel, status="untracked", link=os.path.islink(os.path.join(root, rel)))
        for rel in _changed_repositories(root):
            files.setdefault(rel, DiffFile(path=rel, status="repository"))
            # Filled after the source is loaded; see load_sources().
    scope = DiffScope(
        mode=mode, text=text, files=files, base=base_ref, head=head,
        commit=commit_ref, pr=pr_ref, revision=revision, index=index,
        warning="",
    )
    files.update(_files_through_links(root, scope))
    return scope


def _snapshot_entry(root: str, scope: DiffScope, rel: str) -> Tuple[bytes, bytes]:
    path = os.fsencode(rel)
    if scope.index:
        args = ["ls-files", "--stage", "-z"]
    else:
        args = ["ls-tree", "-z", "--end-of-options", scope.revision]
    proc = run_git(["git", "-C", root, "--literal-pathspecs", *args, "--", rel], capture_output=True, timeout=10)
    if proc.returncode == 0:
        for record in proc.stdout.split(b"\0"):
            header, _, name = record.partition(b"\t")
            if name == path:
                mode, second, third = header.split()
                if not scope.index or third == b"0":
                    return mode, second if scope.index else third
            elif scope.index and name.startswith(path + b"/"):
                return b"040000", b""   # the index records a directory's children
    return b"", b""


def _in_reviewed_tree(root: str, scope: "DiffScope", rel: str) -> bool:
    """Whether the tree under review holds a file: the index for a staged review, the revision for a revision
    review, the working tree otherwise. An unstaged file never changes a review of the index or of a commit."""
    if not (scope.index or scope.revision):
        return os.path.isfile(os.path.join(root, rel))
    parents = rel.split("/")
    pending = deque([parents.pop()])
    links = 0
    try:
        while pending:
            part = pending.popleft()
            if part in ("", "."):
                continue
            if part == "..":
                if not parents:
                    return False
                parents.pop()
                continue
            mode, oid = _snapshot_entry(root, scope, "/".join(parents + [part]))
            if mode == b"040000":
                parents.append(part)
            elif mode == b"120000" and links < 40:
                links += 1
                proc = run_git(["git", "-C", root, "cat-file", "blob", oid.decode("ascii")],
                               capture_output=True, timeout=10)
                target = os.fsdecode(proc.stdout)
                if proc.returncode or not target or target.startswith("/") or "\0" in target:
                    return False
                pending.extendleft(reversed(target.split("/")))
            else:
                return not pending and mode in (b"100644", b"100755")
    except (OSError, subprocess.SubprocessError):
        return False
    return False


def _git_show(root: str, name: str) -> bytes:
    """What git holds under `name` (":path" in the index, "revision:path" in a commit); nothing when it holds none."""
    try:
        proc = run_git(["git", "-C", root, "show", name], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return b""
    return proc.stdout if proc.returncode == 0 else b""


def _review_bytes(root: str, rel: str, scope: DiffScope, status: str = "") -> bytes:
    """What the change makes of a file: in the index, in the revision or in the working tree. A link is the file it leads to."""
    kind, rel = _tree(root, scope).lead(rel)
    if kind != "file":
        return b""
    if scope.index and status != "untracked":
        return _git_show(root, ":%s" % rel)
    if scope.revision and status != "untracked":
        return _git_show(root, "%s:%s" % (scope.revision, rel))
    try:
        return _as_git_keeps_it(root, rel)
    except OSError:
        return b""


def load_review_source(root: str, rel: str, scope: DiffScope, status: str = ""):
    return source_from_bytes(rel, os.path.join(root, rel), _review_bytes(root, rel, scope, status))


# why a changed file was not reviewed although it may hold code: every form of the report names these, and the end-of-turn
# check tells the user
UNREAD = {
    "repository": "a git repository of its own: its code is reviewed there",
    "lfs": "kept in Git LFS: only the pointer to it is here",
    "archive": "an archive: a scan reads the flows and apps in it, a review does not",
    "out": "a link to a place outside the repository: what is there is not part of the change",
    "nowhere": "a link that leads to no file",
    "links": "behind more links than are followed: a link may make something else of it",
    "code": "named like code, but it does not read as text",
    "large": "larger than max-file-bytes",
    "many": "max-files reached",
}


def unread_lines(scope: Dict[str, Any], limit: int = 10) -> List[str]:
    """The changed files that were not reviewed: each that may hold code, with the reason, and how many others there are
    (those the run was told to leave out, and files that are gone, are not among them)."""
    skipped = scope.get("skipped_files") or []
    found = [s for s in skipped if s.get("reason") in UNREAD.values()]
    others: Dict[str, int] = {}
    for s in skipped:
        reason = "%d more like these" if s in found[limit:] else str(s.get("reason"))
        if s not in found[:limit] and reason not in ("deleted", "outside selected paths", "excluded by pattern"):
            others[reason] = others.get(reason, 0) + 1
    out = ["%s: %s" % (safe_text(s.get("path")), s["reason"]) for s in found[:limit]]
    rest = [reason % n if "%d" in reason else "%d %s" % (n, reason) for reason, n in sorted(others.items(), key=lambda x: (-x[1], x[0]))]
    return out + (["%s; see scope.skipped_files" % ", ".join(rest)] if rest else [])


# ---------------------------------------------------------------------------
# Scope and scanning
# ---------------------------------------------------------------------------

def _revision_before(root: str, scope: DiffScope) -> str:
    """The commit a review compares with: HEAD, the point where the branch left its base, or a commit's first parent."""
    if (scope.base + scope.commit).startswith("-"):
        return ""
    if scope.mode in ("base", "pr"):
        if _is_tree(root, scope.base):
            return scope.base
        proc = _run_git(root, ["merge-base", scope.base, "HEAD"])
    elif scope.mode == "commit":
        proc = _run_git(root, ["rev-parse", "--verify", "--quiet", "%s^" % scope.commit])
    else:
        return scope.head
    return proc.stdout.split()[0] if proc.returncode == 0 and proc.stdout.strip() else ""


def _path_selected(rel: str, paths: Sequence[str], root: str = "") -> bool:
    if not paths:
        return True
    rel = rel.replace("\\", "/")
    for raw in paths:
        p = raw.replace("\\", "/")                  # exactly as given: a name may begin or end with a space
        # a relative path names a place as seen from where the command runs ("review one" from the parent folder);
        # one that does not exist from there keeps its meaning inside the repository
        if root and p and not os.path.isabs(p) and os.path.exists(p):
            p = os.path.abspath(p)
        if root and os.path.isabs(p):
            try:
                p = os.path.relpath(p, root).replace("\\", "/")
            except ValueError:  # jankhunt42: ignore JH201 (a path on another Windows drive stays absolute)
                pass
        while p.startswith("./"):
            p = p[2:]
        p = p.rstrip("/")
        if not p or p == ".":
            return True
        if rel == p or rel.startswith(p + "/"):
            return True
    return False


def _excluded(rel: str, patterns: Sequence[str]) -> bool:
    import fnmatch
    for pat in patterns:
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(os.path.basename(rel), pat):
            return True
    return False


def _brought_in(root: str, scope: DiffScope, sources: Sequence[Any], found: Sequence[Finding], args: Any) -> Dict[int, str]:
    """The findings on lines a change leaves as they are that the version before it does not have, or has as less serious: a
    guard it takes away, a comment it opens, a value that now comes from outside, a file it moves out of a folder no scan
    reads. By id, with what to say about each. The version before is read under the same settings; a file it had that no
    scan would have read showed nothing."""
    shown = {display_path(s.rel): s for s in sources}
    asked: Dict[str, List[Finding]] = {}
    for f in found:
        imported = isinstance(f.extra, dict) and f.extra.get("import")
        if f.path in shown and not imported:        # (what another tool said about the version before is not known here)
            asked.setdefault(shown[f.path].rel, []).append(f)
    if not asked:
        return {}
    then = DiffScope(mode="commit", text="", files={}, revision=_revision_before(root, scope))
    before: Dict[str, Any] = {}
    for rel in asked:
        old = scope.files[rel].old_path or rel
        if not then.revision or _excluded(old, getattr(args, "exclude", ()) or ()) or GENERATED_RE.search(old) \
                or tree_skip_reason(old, lambda path: _in_reviewed_tree(root, then, path)):
            continue
        sf = load_review_source(root, old, then)
        if sf is not None and _source_size(sf) <= int(getattr(args, "max_file_bytes", 1_500_000)):
            before[rel] = sf
    told: Dict[Tuple[str, str, int], int] = {}
    for f in scan_review(list(before.values()), args, root, then, before=True).findings if before else ():
        rank = SEV_RANK.get(f.severity, 99)
        for line in range(f.line, (f.end_line or f.line) + 1):
            told[(f.path, f.rule, line)] = min(rank, told.get((f.path, f.rule, line), 99))
    out: Dict[int, str] = {}
    for rel, findings in asked.items():
        now, was, df = shown[display_path(rel)], before.get(rel), scope.files[rel]
        for f in findings:
            worst = min((told.get((display_path(was.rel), f.rule, line), 99) for line in _lines_before(now, was, df, f.line)),
                        default=99) if was is not None else 99
            if worst == 99:
                out[id(f)] = ("The change does not touch this line, but the version before the change has no such finding: the "
                              "change brought it about.")
            elif worst > SEV_RANK.get(f.severity, 99):
                out[id(f)] = "The change does not touch this line, but before the change this was only %s." % SEVERITIES[worst]
    return out


def _lines_before(now: Any, was: Any, df: DiffFile, line: int) -> List[int]:
    """The line or lines of the file before the change that `line` was, in the numbers findings have (git counts line feeds
    alone; SourceFile.git_line)."""
    first, last = now.git_line[line - 1] if now.git_line and line <= len(now.git_line) else (line, line)
    old = {n for n in map(df.before, range(first, last + 1)) if n is not None}
    if not was.git_line:
        return sorted(old)
    return [n for n, (a, b) in enumerate(was.git_line, 1) if any(a <= o <= b for o in old)]


def _source_size(sf) -> int:
    return len(sf.text.encode("utf-8", "replace"))


def build_review_scope(root: str, scope: DiffScope, args: Any) -> Tuple[List[Any], Dict[str, Any]]:
    sources = []
    reviewed: List[str] = []
    skipped: List[Dict[str, str]] = []
    handled: Set[str] = set()
    untracked = [p for p, f in scope.files.items() if f.status == "untracked"]

    @lru_cache(maxsize=None)
    def has_marker(path: str) -> bool:
        return _in_reviewed_tree(root, scope, path)

    for rel in sorted(scope.files):
        handled.add(rel)
        df = scope.files[rel]
        if not _path_selected(rel, getattr(args, "paths", ()) or (), root):
            skipped.append({"path": rel, "reason": "outside selected paths"})
            continue
        if df.status == "deleted":
            skipped.append({"path": rel, "reason": "deleted"})
            continue
        if _excluded(rel, getattr(args, "exclude", ()) or ()):
            skipped.append({"path": rel, "reason": "excluded by pattern"})
            continue
        # the shared folder rule: an env folder holding pyvenv.cfg (on disk or among the changes) is installed code,
        # and so is an installed plugin's bundle
        folder_why = _set_aside(rel, has_marker)
        if folder_why:
            skipped.append({"path": rel, "reason": folder_why})
            continue
        if df.status == "repository":
            skipped.append({"path": rel, "reason": UNREAD["repository"]})
            continue
        kind, place = _tree(root, scope).lead(rel) if df.link else ("file", rel)
        if kind == "folder" or kind == "file" and df.link and not link_adds_role(rel, place) and \
                not _set_aside(place, has_marker) and not _excluded(place, getattr(args, "exclude", ()) or ()):
            skipped.append({"path": rel, "reason": "a link to a %s of the repository" % kind})
            continue
        raw = _review_bytes(root, rel, scope, df.status)
        why = kind if kind != "file" else "lfs" if is_lfs_pointer(rel, raw) else ""
        sf = None if why else source_from_bytes(rel, os.path.join(root, rel), raw)
        if sf is None:
            why = why or ("archive" if rel.lower().endswith((".zip", ".msapp")) else "code" if raw and is_code_name(rel) else "")
            skipped.append({"path": rel, "reason": UNREAD.get(why) or "binary or unreadable"})
            continue
        if _source_size(sf) > int(getattr(args, "max_file_bytes", 1_500_000)):
            skipped.append({"path": rel, "reason": UNREAD["large"]})
            continue
        if sf.git_line:                          # its lines as git counts them, in the numbers the findings have
            for name in ("added", "hunk_lines"):
                setattr(df, name, {n for n, (first, last) in enumerate(sf.git_line, 1)
                                   if any(line in getattr(df, name) for line in range(first, last + 1))})
        if df.status == "untracked" or df.status == "added" or df.link:    # (a link makes every line of the file its own)
            real = len(sf.raw) - (1 if sf.raw and sf.raw[-1] == "" else 0)   # a final newline ends a line, adds none
            lines = set(range(1, real + 1))
            df.added.update(lines)
            df.hunk_lines.update(lines)
        sources.append(sf)
        reviewed.append(rel)
        if len(sources) >= int(getattr(args, "max_files", 20000)):
            break
    for rel in sorted(scope.files):
        if rel not in handled:
            skipped.append({"path": rel, "reason": UNREAD["many"]})
    if _tree(root, scope).cut:
        skipped.append({"path": _tree(root, scope).cut, "reason": UNREAD["links"]})
    changed_lines = sum(len(scope.files[p].added) for p in reviewed)
    hunk_lines = sum(len(scope.files[p].hunk_lines) for p in reviewed)
    meta = {
        "mode": scope.mode,
        "base": scope.base,
        "head": scope.head,
        "commit": scope.commit,
        "pr": scope.pr,
        "files_changed": len(scope.files),
        "files_reviewed": len(reviewed),
        "changed_lines": changed_lines,
        "hunk_lines": hunk_lines,
        "reviewed_loc": sum(s.loc for s in sources),
        # paths as reports show them (a name byte that is not UTF-8 is written \xNN), the same form findings use
        "reviewed_files": [display_path(p) for p in reviewed],
        "skipped_files": [dict(s, path=display_path(s["path"])) for s in skipped],
        "deleted_files": [display_path(p) for p, f in scope.files.items() if f.status == "deleted"],
        "untracked_files": [display_path(p) for p in untracked],
        "test_files": sum(1 for p in reviewed if is_test_path(p)),
        "languages": sorted({s.lang for s in sources}),
        "rev": scope.revision or ("INDEX" if scope.index else "WORKTREE"),
    }
    return sources, meta


def scan_review(sources: Sequence[Any], args: Any, root: str = "", scope: Optional[DiffScope] = None,
                before: bool = False) -> ScanResult:
    """Scan the reviewed sources. With `root` and `scope`, a check that asks whether another file exists is answered
    from the tree under review (the index or the revision), not from whatever the working folder holds now. `before`: they
    are the files as they were before the change."""
    opts = ScanOptions(
        min_severity=getattr(args, "min_severity", "minor"),
        categories=set(getattr(args, "category", ()) or ()) or None,
        rule_ids=set(getattr(args, "rule", ()) or ()) or None,
        ignore_rule_ids=set(getattr(args, "ignore_rule_ids", None) or ()) or None,
        # the caps are applied after findings are sorted into new, contextual and unchanged (cap_review): a finding
        # on an unchanged line must never take the slot of one on a changed line
        max_per_file_rule=10 ** 9,
        max_per_rule=10 ** 9,
        own_organisations=getattr(args, "own_organisations", None),
        # --no-inline-ignore: report what `jankhunt42: ignore` comments would hide, each marked with the comment's line
        honor_suppressions=not getattr(args, "no_inline_ignore", False),
        # other tools' findings, classed against the diff and the baseline like the shipped ones
        imported=jh_import.findings(args.imports, root or ".", sources, int(getattr(args, "max_file_bytes", 1500000)))
        if getattr(args, "imports", None) and not before else None,
        set_aside_fixed_text=bool(getattr(args, "set_aside_fixed_text", False)),
    )
    import jh_checks
    if scope is not None:
        shown_files = {display_path(k): v for k, v in scope.files.items()}

        def on_added_line(f: Finding) -> bool:
            df = shown_files.get(f.path) or scope.files.get(f.path)
            return df is not None and bool(set(range(f.line, (f.end_line or f.line) + 1)) & df.added)
        opts.keep_past_bound = on_added_line if not before else lambda f: True
    if scope is not None and (scope.index or scope.revision):
        top = os.path.abspath(root)

        @lru_cache(maxsize=None)
        def in_tree(path: str) -> bool:
            rel = os.path.relpath(os.path.abspath(path), top).replace(os.sep, "/")
            return not rel.startswith("../") and rel not in ("..", ".") and _in_reviewed_tree(root, scope, rel)
        jh_checks.TREE_HAS_FILE = in_tree
    try:
        result = scan_sources(sources, opts)
    finally:
        jh_checks.TREE_HAS_FILE = None
    for f in result.findings:                  # a ruleset's severity changes (prepare_rules)
        f.severity = (getattr(args, "severity_map", None) or {}).get(f.rule, f.severity)
    return result


def _base_revision(root: str, scope: DiffScope) -> Optional[str]:
    """The commit the change starts from: the merge base for --base and --pr (their diff is base...HEAD), the parent
    for --commit, HEAD for staged and working-tree changes. None when there is none (a first commit)."""
    if scope.mode in ("base", "pr") and scope.base:
        proc = _run_git(root, ["merge-base", scope.base, "HEAD"])
        sha = proc.stdout.strip() if proc.returncode == 0 else ""
        return sha or None
    if scope.mode == "commit" and scope.commit:
        return scope.commit + "^"
    return "HEAD" if scope.head else None


def _flat(text: str) -> str:
    return " ".join(text.split())


def _hidden_key(f: Finding, raw: Sequence[str]) -> Optional[Tuple[str, str, str, str]]:
    """What a finding an ignore comment hides is, apart from where it is: its rule and level, the text of the code it
    is on and the text of the comment, each text with its spacing collapsed (so code that is moved or indented again
    is the same). The level is part of it: a line moved to where the review rates it higher is a new finding."""
    mark = f.extra.get("ignore_comment") if isinstance(f.extra, dict) else None
    line = mark.get("line") if isinstance(mark, dict) else None
    if type(line) is not int or not 0 < line <= len(raw) or not 0 < f.line <= len(raw):
        return None
    end = min(max(f.end_line or f.line, f.line), len(raw))
    code = _flat("\n".join(raw[f.line - 1:end]))
    return f.rule, f.severity, code, _flat(raw[line - 1])


def ignore_comment_fingerprints(sources: Sequence[Any], candidates: Sequence[Finding]) -> Dict[int, str]:
    """A name for each candidate that holds while the finding does: a digest of its file, its rule and level, the text
    of its code and of its comment (spacing aside), and which occurrence of all that it is among the candidates in the
    file, counted from the top. An acceptance in a pull request names it, so it reaches neither a different finding
    nor a copy added later beyond the occurrences there were. Returns ids of findings mapped to their names."""
    head = {display_path(s.rel): s for s in sources}
    seen: Dict[Tuple[Any, ...], int] = {}
    out: Dict[int, str] = {}
    for f in sorted(candidates, key=lambda f: (f.path, f.line, f.column, f.rule)):
        sf = head.get(f.path)
        key = _hidden_key(f, sf.raw) if sf is not None else None
        if key is None:
            continue
        whole = (f.path,) + key
        seen[whole] = seen.get(whole, 0) + 1
        out[id(f)] = hashlib.sha256(json.dumps(["jankhunt42 accept", *whole, seen[whole]]).encode("utf-8")
                                    ).hexdigest()[:16]
    return out


def ignore_comments_kept(root: str, scope: DiffScope, sources: Sequence[Any], findings: Sequence[Finding],
                         candidates: Sequence[Finding], args: Any) -> Set[int]:
    """The candidates (findings on changed lines that an ignore comment would hide) whose comment is kept from the
    code the change starts from: that code already had the same finding (rule and code text) hidden by a comment
    with the same text. Counted per occurrence: the base's occurrences, less those the change leaves where they were,
    are all that changed lines may claim, so copying an accepted line does not bring its comment along. A comment
    over code the change writes or rewrites, under an ignore-file comment or the line above, is not kept. Returns the
    ids of the kept findings."""
    base_rev = _base_revision(root, scope)
    if not base_rev:
        return set()
    shown = {display_path(k): v for k, v in scope.files.items()}
    head_sources = {display_path(s.rel): s for s in sources}
    wanted = {id(f) for f in candidates}
    kept: Set[int] = set()
    by_path: Dict[str, List[Finding]] = {}
    for f in candidates:
        by_path.setdefault(f.path, []).append(f)
    for path, group in sorted(by_path.items()):
        df, sf = shown.get(path) or scope.files.get(path), head_sources.get(path)
        if df is None or sf is None or df.status == "added":
            continue
        base_path = df.old_path or df.path
        base_sf = source_from_bytes(base_path, os.path.join(root, base_path), _git_show(root, "%s:%s" % (base_rev, base_path)))
        if base_sf is None:
            continue
        opts = dict(vars(args)) if hasattr(args, "__dict__") else {}   # the same levels and filters as the head's
        opts.update(no_inline_ignore=True, imports=None, rule=sorted({f.rule for f in group}))
        base_found = scan_review([base_sf], SimpleNamespace(**opts))
        available: Dict[Tuple[str, str, str, str], int] = {}
        for b in base_found.findings:
            key = _hidden_key(b, base_sf.raw)
            if key:
                available[key] = available.get(key, 0) + 1
        for f in findings:                       # occurrences the change leaves in place keep their own share
            if f.path == path and id(f) not in wanted:
                key = _hidden_key(f, sf.raw)
                if key and available.get(key, 0) > 0:
                    available[key] -= 1
        for f in group:
            key = _hidden_key(f, sf.raw)
            if key and available.get(key, 0) > 0:
                available[key] -= 1
                kept.add(id(f))
    return kept


# ---------------------------------------------------------------------------
# Receipts and baseline
# ---------------------------------------------------------------------------

def _review_aside(result: ScanResult, capped: int, floor: str, ignored: Sequence[str] = ()) -> Dict[str, Any]:
    """What the review's scan of the changed files held back, in the same shape as a scan's set_aside."""
    out: Dict[str, Any] = {k: v for k, v in result.set_aside.items() if v and k not in ("capped", "ignored_rules")}
    capped = capped + int(result.set_aside.get("capped") or 0)   # the engine's own: past a check's bound or a limit
    if ignored:
        out["ignored_rules"] = {"rules": sorted(ignored)}      # set aside by name: these rules did not run
    if out.get("below_floor"):
        out["below_floor"] = dict(out["below_floor"], floor=floor)
    if capped:
        out["capped"] = capped
    return out


def cap_review(new: List[Finding], others: List[List[Finding]], max_per_file_rule: int,
               max_per_rule: int) -> Tuple[List[List[Finding]], int]:
    """Apply the per-file-rule and per-rule caps after classification. Findings on changed lines are never capped
    (they are what the review is for, and the gate must see every one); they use up slots first, and the contextual
    and unchanged findings share what is left. Returns the capped lists and how many findings the caps held back."""
    per_file: Dict[Tuple[str, str], int] = {}
    per_rule: Dict[str, int] = {}
    for f in new:
        per_file[(f.rule, f.path)] = per_file.get((f.rule, f.path), 0) + 1
        per_rule[f.rule] = per_rule.get(f.rule, 0) + 1
    out, held = [], 0
    for group in others:
        kept = []
        for f in group:
            if per_file.get((f.rule, f.path), 0) >= max_per_file_rule or per_rule.get(f.rule, 0) >= max_per_rule:
                held += 1
                continue
            per_file[(f.rule, f.path)] = per_file.get((f.rule, f.path), 0) + 1
            per_rule[f.rule] = per_rule.get(f.rule, 0) + 1
            kept.append(f)
        out.append(kept)
    return out, held


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _receipt_hash(receipt: Dict[str, Any]) -> str:
    payload = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def rulepack_hash() -> str:
    payload = {
        "version": VERSION,
        # every field that changes what a rule reports, so a site rule narrowed to other files is a different pack
        "rules": [{"id": r.id, "severity": r.severity, "category": r.category,
                   "confidence": r.confidence, "patterns": list(r.patterns),
                   "check": r.check, "langs": list(r.langs), "files": list(r.files), "target": r.target,
                   "ignore": r.ignore} for r in RULES],
    }
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _repro(f: Finding, policy: str = "") -> str:
    path = shlex.quote(f.path)
    imported = ((f.extra or {}).get("import") or {}) if isinstance(f.extra, dict) else {}
    source = " --import %s" % shlex.quote(str(imported.get("file", ""))) if imported else ""
    if isinstance(f.extra, dict) and f.extra.get("ignore_comment"):
        source += " --no-inline-ignore"          # an ignore comment hides it from a plain scan
    return "jankhunt42 scan %s --rule %s --min-severity info --json%s%s" % (path, shlex.quote(f.rule), source, policy)


def _repro_policy(args: Any, root: str) -> str:
    """The --ruleset arguments a replay needs (from the repository root, where the receipt's path is relative): a site
    rule, or a ruleset's severity change, is lost without them. Their digests are in the report's `rulesets`."""
    out = ""
    for given in getattr(args, "ruleset", None) or ():
        full = os.path.abspath(given)
        try:
            shown = os.path.relpath(full, root)
        except ValueError:                       # another drive: only the full path names it
            shown = full
        out += " --ruleset %s" % shlex.quote(shown.replace(os.sep, "/"))
    return out


def make_receipt(f: Finding, scope_status: str, scan_id: str, policy: str = "",
                 added: Optional[Set[int]] = None, same_on_base: Optional[bool] = None,
                 fingerprint: str = "") -> Dict[str, Any]:
    """One finding as a receipt. `added` is the set of lines the change adds to the finding's file, when the
    file is in the diff: an ignore comment's mark then says whether the change adds the comment's own line.
    `same_on_base`, when known, says whether the code the change starts from already had this finding, on the same
    code, hidden by a comment with the same text (see ignore_comments_kept). `fingerprint` names the finding for an
    acceptance in a pull request (see ignore_comment_fingerprints)."""
    verification = "supported" if f.confidence in ("high", "medium") and f.evidence else "unverified"
    receipt: Dict[str, Any] = {
        "id": "",
        "rule": f.rule,
        "title": f.title,
        "severity": f.severity,
        "category": f.category,
        "confidence": f.confidence,
        "path": f.path,
        "line": f.line,
        "column": f.column,
        "end_line": f.end_line,
        "location": {"file": f.path, "line": f.line, "column": f.column,
                     **({"end_line": f.end_line} if f.end_line else {})},
        "scope": scope_status,
        "verification": verification,
        "evidence": f.evidence,
        "message": f.message,
        "fix": f.fix,
        "counterevidence": (
            "Static pattern/structural rule only. Reachability, guards, and runtime behavior "
            "were not reproduced by this review."
        ),
        "repro": _repro(f, policy),
        "tags": list(f.tags),
        "scan_id": scan_id,
        "receipt_version": _REVIEW_RECEIPT_VERSION,
    }
    imported = (f.extra or {}).get("import") if isinstance(f.extra, dict) else None
    if imported:                                 # where it came from: the import file's digest, the tool, its version
        receipt["import"] = {"tool": imported.get("tool", ""), "version": imported.get("version", ""),
                             "file": imported.get("file", ""), "sha256": imported.get("sha256", "")}
    if f.author_says():                          # a minor finding the code's own comment calls deliberate, unchecked
        receipt["author_says"] = "deliberate"
    flow = f.extra.get("flow") if isinstance(f.extra, dict) else None
    if isinstance(flow, dict) and flow.get("verdict"):
        # what the reading found of the text (see jh_flowwire): request input, with the lines from where it is read
        # to the call, or text proven fixed
        receipt["flow"] = {k: flow[k] for k in ("verdict", "trace") if k in flow}
    hidden = f.extra.get("ignore_comment") if isinstance(f.extra, dict) else None
    if isinstance(hidden, dict):                 # listed only because --no-inline-ignore: the comment's line, as scan says
        mark: Dict[str, Any] = {"line": hidden.get("line")}
        line = hidden.get("line")
        if added is not None and type(line) is int and line > 0:
            # whether the change adds the comment's line; a line it does not add was already in the code it starts from
            mark["added"] = line in added
        if same_on_base is not None and type(line) is int and line > 0:
            mark["same_on_base"] = bool(same_on_base)
        if fingerprint and type(line) is int and line > 0:
            mark["fingerprint"] = fingerprint
        receipt["extra"] = {"ignore_comment": mark}
    receipt["receipt_hash"] = _receipt_hash(receipt)
    receipt["id"] = "JH-" + receipt["receipt_hash"][:12]
    return receipt


AUTHOR_SAYS_RANK = 10.0       # SARIF rank (0 to 100) of a finding the code's own comment calls deliberate


def sarif_code_flows(uri: str, flow: Any) -> List[Dict[str, Any]]:
    """Request input's path to a finding, as one SARIF code flow: the line where the input is read, then each line
    the reading followed it to (the call last), all in the finding's file. [] for any other flow, or a path of
    fewer than two lines."""
    if not isinstance(flow, dict) or flow.get("verdict") != "request" or not isinstance(flow.get("trace"), list):
        return []
    lines = [step[0] for step in flow["trace"]
             if isinstance(step, (list, tuple)) and step and type(step[0]) is int and step[0] > 0]
    if len(lines) < 2:
        return []
    return [{"threadFlows": [{"locations": [
        {"location": {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}},
                      "message": {"text": "input from the request is read here" if i == 0
                                  else "the input reaches this line"}}}
        for i, line in enumerate(lines)]}]}]


def _finding_from_any(item: Dict[str, Any]) -> Dict[str, Any]:
    loc = item.get("location") if isinstance(item.get("location"), dict) else {}
    return {
        "rule": str(item.get("rule") or item.get("rule_id") or ""),
        "title": str(item.get("title") or ""),
        "severity": str(item.get("severity") or "info"),
        "confidence": str(item.get("confidence") or "low"),
        "path": str(item.get("path") or loc.get("file") or item.get("file") or ""),
        "line": int(item.get("line") or loc.get("line") or 0),
        "evidence": str(item.get("evidence") or ""),
        "message": str(item.get("message") or item.get("why") or ""),
        "fix": str(item.get("fix") or ""),
    }


def _fingerprints(findings: Sequence[Dict[str, Any]]) -> List[str]:
    counts: Dict[str, int] = {}
    out: List[str] = []
    for item in findings:
        f = _finding_from_any(item)
        basis = "%s|%s|%s" % (f["rule"], f["path"], trim(f["evidence"] or f["title"], 500))
        n = counts.get(basis, 0) + 1
        counts[basis] = n
        out.append("%s#%d" % (basis, n))
    return out


def _jank_of(report: Dict[str, Any]) -> Any:
    summary = report.get("summary")
    jank = summary.get("jank") if isinstance(summary, dict) else None
    return jank.get("score") if isinstance(jank, dict) else None


def load_baseline(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError, RecursionError) as exc:
        raise ReviewError("baseline unreadable: %s" % exc)
    findings: Any = []
    score: Optional[int] = None
    if isinstance(data, list):
        findings = data
    elif isinstance(data, dict):
        review = data.get("review") if isinstance(data.get("review"), dict) else {}
        findings = review.get("findings") or data.get("findings") or data.get("receipts") or []
        for candidate in (
            review.get("score", {}).get("score") if isinstance(review.get("score"), dict) else None,
            _jank_of(review),
            data.get("summary", {}).get("jank_score") if isinstance(data.get("summary"), dict) else None,
            _jank_of(data),
            data.get("score"),
        ):
            if isinstance(candidate, (int, float)) and abs(candidate) <= 100:
                score = int(candidate)
                break
    if not isinstance(findings, list):
        raise ReviewError("baseline has no findings list")
    try:
        normalized = [_finding_from_any(x) for x in findings if isinstance(x, dict)]
        fps = _fingerprints(normalized)
    except (TypeError, ValueError, AttributeError, OverflowError) as exc:
        raise ReviewError("baseline is no report of jankhunt42: %s" % exc)
    index = {fp: f for fp, f in zip(fps, normalized)}
    return {"path": path, "score": score, "findings": normalized, "fingerprints": index}


def compare_baseline(current: Sequence[Dict[str, Any]], baseline: Dict[str, Any],
                     current_score: int, context: Sequence[Dict[str, Any]] = (),
                     reviewed_paths: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """`context`: the other current findings in the same files (unchanged and contextual lines). Occurrences of the
    same finding are numbered across all of them in line order, so a second copy added on a new line is the second
    occurrence and stays new while the original sits unchanged."""
    if context:
        everything = sorted([(dict(c), False) for c in context] + [(dict(c), True) for c in current],
                            key=lambda pair: (_finding_from_any(pair[0])["path"], _finding_from_any(pair[0])["line"]))
        fps_all = _fingerprints([pair[0] for pair in everything])
        mine = iter(fp for fp, (_, is_current) in zip(fps_all, everything) if is_current)
        order = sorted(range(len(current)), key=lambda i: (_finding_from_any(current[i])["path"],
                                                           _finding_from_any(current[i])["line"]))
        current_fps = [""] * len(current)
        for i in order:
            current_fps[i] = next(mine)
        all_fps = set(fps_all)
    else:
        current_fps = _fingerprints(current)
        all_fps = set(current_fps)
    current_index = {fp: f for fp, f in zip(current_fps, current)}
    base_index = baseline["fingerprints"]
    new = [current_index[fp] for fp in current_fps if fp not in base_index]
    persisting = [current_index[fp] for fp in current_fps if fp in base_index]
    gone = [f for fp, f in base_index.items() if fp not in all_fps]
    # a baseline finding is resolved only when its file was reviewed this time; in a file the review skipped or did
    # not reach, its state is unknown, and saying "resolved" would be a claim nobody checked
    if reviewed_paths is None:
        resolved, unassessed = gone, []
    else:
        seen = set(reviewed_paths)
        resolved = [f for f in gone if _finding_from_any(f)["path"] in seen]
        unassessed = [f for f in gone if _finding_from_any(f)["path"] not in seen]
    base_score = baseline.get("score")
    delta = (current_score - base_score) if isinstance(base_score, int) else None
    return {
        "path": baseline["path"],
        "baseline_score": base_score,
        "current_score": current_score,
        "delta": delta,
        "new": len(new),
        "persisting": len(persisting),
        "resolved": len(resolved),
        "unassessed": len(unassessed),
        "new_findings": new,
        "persisting_fingerprints": [fp for fp in current_fps if fp in base_index],
        "current_fingerprints": current_fps,
        "resolved_findings": resolved,
        "unassessed_findings": unassessed,
    }


# ---------------------------------------------------------------------------
# Review assembly
# ---------------------------------------------------------------------------


def _risk_rank(f: Finding) -> Tuple[int, str, int, str]:
    return (SEV_RANK.get(f.severity, 99), f.path, f.line, f.rule)


INTENT_MAX_CHARS = 20_000
INTENT_MAX_COMMITS = 50


def stated_intent(root: str, scope: DiffScope, args: Any) -> Tuple[str, str]:
    """What the change's author says it does, and where that came from: --intent or --intent-file when given;
    otherwise the messages of the commits the review reads (base and pr modes: the commits on the head that the
    base does not have, up to 50; commit mode: that commit); nothing for working-tree and staged reviews."""
    given = getattr(args, "intent", None)
    if getattr(args, "intent_file", None):
        try:
            with open(args.intent_file, encoding="utf-8", errors="replace") as fh:
                given = fh.read(INTENT_MAX_CHARS + 1)
        except OSError as exc:
            raise ReviewError("--intent-file: %s" % exc)
    if given is not None:
        return given[:INTENT_MAX_CHARS], "--intent-file" if getattr(args, "intent_file", None) else "--intent"
    if scope.mode == "commit" and scope.commit:
        span = ["-1", scope.commit]
    elif scope.mode in ("base", "pr") and scope.base and scope.head:
        span = ["--max-count=%d" % INTENT_MAX_COMMITS, "%s..%s" % (scope.base, scope.head)]
    else:
        return "", ""
    proc = _run_git(root, ["log", "--no-color", "--format=%B%x00"] + span)
    if proc.returncode != 0:
        return "", ""
    messages = [m.strip() for m in proc.stdout.split("\x00") if m.strip()]
    return "\n\n---\n\n".join(messages)[:INTENT_MAX_CHARS], ("commit messages (%d)" % len(messages)) if messages else ""


def run_review(args: Any) -> Dict[str, Any]:
    t0 = time.time()
    start = (getattr(args, "paths", ()) or ["."])[0] or "."
    root = git_root(start)
    mode = "working"
    base = getattr(args, "base", "") or ""
    commit = getattr(args, "commit", "") or ""
    pr = getattr(args, "pr", "") or ""
    if getattr(args, "staged", False):
        mode = "staged"
    elif base:
        mode = "base"
    elif commit:
        mode = "commit"
    elif pr:
        mode = "pr"
    diff_scope = collect_diff(root, mode, base=base, commit=commit, pr=pr)
    sources, scope_meta = build_review_scope(root, diff_scope, args)
    if getattr(args, "imports", None):           # an import file is input, not the project's code
        given = {os.path.realpath(i.path) for i in args.imports}
        sources = [s for s in sources if os.path.realpath(s.abspath) not in given]
    coverage_paths = getattr(args, "coverage_files", None) or []
    coverage_reports: List[jh_coverage.Report] = []
    if coverage_paths:                           # a coverage report is input too, and is not a changed file to measure
        given = {os.path.realpath(p) for p in coverage_paths}
        held = [s for s in sources if os.path.realpath(s.abspath) in given]
        sources = [s for s in sources if s not in held]
        for s in held:                           # the scope says so, rather than counting it as reviewed code
            scope_meta["reviewed_files"].remove(display_path(s.rel))
            scope_meta["files_reviewed"] -= 1
            scope_meta["changed_lines"] -= len(diff_scope.files[s.rel].added) if s.rel in diff_scope.files else 0
            scope_meta["skipped_files"].append({"path": display_path(s.rel), "reason": "a --coverage report"})
        added_lines = {s.rel: set(diff_scope.files[s.rel].added) for s in sources if s.rel in diff_scope.files}
        matcher = jh_coverage.Matcher(root, added_lines)
        coverage_reports = jh_coverage.load_all(coverage_paths, matcher.keep)
    untracked_set = set(scope_meta.get("untracked_files", []))
    # each new file by its path and length as well as its text, so moving a line from one new file to another
    # changes the hash (joining the texts alone gave both states the same input)
    diff_material = diff_scope.text + "".join(
        "\0%s\0%d\0%s" % (s.rel, len(s.text), s.text) for s in sources if s.rel in untracked_set
    )
    diff_hash = hashlib.sha256(diff_material.encode("utf-8", "replace")).hexdigest()
    result = scan_review(sources, args, root, diff_scope)
    overrun = ["site rule %s ran over its time budget and was switched off for this run; its findings are incomplete"
               % rid for rid in sorted(result.site_overrun)]
    for note in overrun:
        print("jankhunt42: %s" % note, file=sys.stderr)

    new: List[Finding] = []
    contextual: List[Finding] = []
    unchanged: List[Finding] = []
    shown_files = {display_path(k): v for k, v in diff_scope.files.items()}

    def lines_of(f: Finding) -> Set[int]:
        return set(range(f.line, (f.end_line or f.line) + 1))
    others = [f for f in result.findings if f.path in shown_files and not lines_of(f) & shown_files[f.path].added]
    brought = _brought_in(root, diff_scope, sources, others, args)
    for f in result.findings:
        df = shown_files.get(f.path) or diff_scope.files.get(f.path)   # a finding names the path as shown (unique)
        if df is None:
            unchanged.append(f)
            continue
        lines = lines_of(f)
        if id(f) in brought:
            f.message = (f.message + " " + brought[id(f)]).strip()
            new.append(f)
        elif lines & df.added:
            new.append(f)
        elif lines & df.hunk_lines:
            contextual.append(f)
        else:
            unchanged.append(f)
    new.sort(key=_risk_rank)
    contextual.sort(key=_risk_rank)
    (contextual, unchanged), review_capped = cap_review(new, [contextual, unchanged],
                                                        getattr(args, "max_per_file_rule", None) or 10 ** 9,
                                                        getattr(args, "max_per_rule", None) or 10 ** 9)
    changed_lines = max(0, scope_meta["changed_lines"])
    jank = jh_score.compute(new, changed_lines, budget_limits=False)   # changed lines were never limited
    jank_dict = jank.to_dict()
    jank_dict["new_code"] = {
        "since": diff_scope.revision or diff_scope.mode,
        "changed_files": scope_meta["files_reviewed"],
        "changed_lines": changed_lines,
        "findings": len(new),
        "score": jank.score,
        "grade": jank.grade,
        "label": jank.label,
        "policy": jank.policy,
        "dimensions": {k: v.to_dict() for k, v in jank.dimensions.items()},
    }
    scan_id = hashlib.sha256(
        _canonical({
            "mode": diff_scope.mode, "base": diff_scope.base,
            "head": diff_scope.head, "changed": scope_meta["reviewed_files"],
            "diff_hash": diff_hash, "rulepack": rulepack_hash(),
            # the policy that shaped this review: which rulesets, which rules switched off, which ratings changed
            "rulesets": [r.get("sha256") for r in getattr(args, "rulesets", None) or []],
            "ignored": sorted(getattr(args, "ignore_rule_ids", None) or ()),
            "severity": dict(sorted((getattr(args, "severity_map", None) or {}).items())),
            **({"imports": [i.sha256 for i in args.imports]} if getattr(args, "imports", None) else {}),
            **({"coverage": [r.sha256 for r in coverage_reports],
                "min_new_coverage": getattr(args, "min_new_coverage", None)} if coverage_paths else {}),
        }).encode("utf-8")
    ).hexdigest()
    policy = _repro_policy(args, root)
    added_by_path = {display_path(rel): set(fd.added) for rel, fd in diff_scope.files.items()}
    # only findings on lines the change adds claim a comment from the base; the rest of the file stays where it was
    hidden = [f for f in new if isinstance(f.extra, dict) and isinstance(f.extra.get("ignore_comment"), dict)]
    kept = ignore_comments_kept(root, diff_scope, sources, result.findings, hidden, args) if hidden else set()
    checked = {id(f) for f in hidden}
    names = ignore_comment_fingerprints(sources, hidden)

    def receipt(f: Finding, status: str) -> Dict[str, Any]:
        return make_receipt(f, status, scan_id, policy, added_by_path.get(f.path),
                            (id(f) in kept) if id(f) in checked else None, names.get(id(f), ""))
    receipts = [receipt(f, "new") for f in new]
    contextual_receipts = [receipt(f, "contextual") for f in contextual]

    baseline = None
    if getattr(args, "baseline", ""):
        baseline_data = load_baseline(args.baseline)
        context = [{"rule": f.rule, "title": f.title, "path": f.path, "line": f.line, "evidence": f.evidence}
                   for f in unchanged + contextual]
        baseline = compare_baseline(receipts, baseline_data, jank.score, context, scope_meta["reviewed_files"])
        # Mark current findings that already existed in the baseline.
        persisting_fps = set(baseline.get("persisting_fingerprints", []))
        current_fps = baseline["current_fingerprints"]
        for receipt, fp in zip(receipts, current_fps):
            if fp in persisting_fps:
                receipt["scope"] = "persisting"
                receipt["receipt_hash"] = _receipt_hash(receipt)
                receipt["id"] = "JH-" + receipt["receipt_hash"][:12]
        receipts = [r for r in receipts if r.get("scope") != "persisting"] + [
            r for r in receipts if r.get("scope") == "persisting"
        ]

    gate_reasons: List[str] = []
    gate_notes: List[str] = []
    fail_on = getattr(args, "fail_on", None)
    include_unverified = bool(getattr(args, "include_unverified", False))
    if fail_on:
        include_explained = bool(getattr(args, "include_explained", False))
        gated = [r for r in receipts
                 if r.get("scope") == "new" and sev_at_least(r["severity"], fail_on)
                 and (include_unverified or r.get("verification") != "unverified")]
        # a minor finding beside a comment calling it deliberate does not fail the gate unless asked: counted below
        explained = [r for r in gated if r.get("author_says")] if not include_explained else []
        gated = [r for r in gated if r not in explained]
        if gated:
            gate_reasons.append("%d new finding%s at or above %s"
                                % (len(gated), "" if len(gated) == 1 else "s", fail_on))
        stopped = result.set_aside.get("checks_failed")
        if stopped:                              # a change that stops a check must not get past the gate by it
            from jh_render import stopped_text
            gate_reasons.append(stopped_text(stopped))
        if explained:
            gate_notes.append("%d new minor finding%s beside a comment calling %s deliberate not counted by "
                              "--fail-on (the comment was not checked); --include-explained counts them"
                              % (len(explained), "" if len(explained) == 1 else "s",
                                 "it" if len(explained) == 1 else "them"))
    coverage = None
    minimum = getattr(args, "min_new_coverage", None)
    failed_by: List[str] = []
    if coverage_paths:
        coverage = jh_coverage.measure(coverage_reports, matcher, added_lines)
        if minimum is not None:                  # two gates: each reason says which one it comes from
            failed_by = ["fail-on"] if gate_reasons else []
            gate_reasons = ["--fail-on %s: %s" % (fail_on, r) for r in gate_reasons]
            outcome, text = jh_coverage.gate(coverage, minimum)
            coverage["gate"] = {"min_new_coverage": minimum, "result": outcome, "text": text}
            if outcome == "fail":
                gate_reasons.append(text)
                failed_by.append("min-new-coverage")
    gate = {
        "fail_on": fail_on,
        "result": "fail" if gate_reasons else "pass",
        "reasons": gate_reasons,
        **({"not_counted": gate_notes} if gate_notes else {}),
    }
    if coverage is not None and minimum is not None:
        gate.update({"min_new_coverage": minimum, "coverage_result": coverage["gate"]["result"],
                     "failed_by": failed_by})
    scope_meta.update({
        "changed_files": diff_scope.changed_files,
        "changed_file_status": {display_path(p): f.status for p, f in diff_scope.files.items()},
    })
    unknowns = [
        "No runtime or test execution was performed by this review.",
        "Static rules only; the project compiler, typechecker, tests, and native linters were not run.",
        "Only changed files were considered, as they are and as they were before the change; what a change in one file "
        "does to code in another file was not reviewed.",
        "Dependency advisories (CVEs) are out of scope; use Dependabot, osv-scanner or your registry's audit.",
    ]
    unknowns.extend(gate_notes)
    if scope_meta["skipped_files"]:
        one = len(scope_meta["skipped_files"]) == 1
        unknowns.append("%d changed file%s skipped; see scope.skipped_files."
                        % (len(scope_meta["skipped_files"]), " was" if one else "s were"))

    new_receipts = [r for r in receipts if r.get("scope") == "new"]
    summary = {
        "files_changed": scope_meta["files_changed"],
        "files_reviewed": scope_meta["files_reviewed"],
        "changed_lines": changed_lines,
        "findings": len(receipts),
        "new_findings": len(new_receipts),
        "persisting_findings": len(receipts) - len(new_receipts),
        "contextual_findings": len(contextual_receipts),
        "unchanged_findings": len(unchanged),
        # contextual and unchanged findings held back: by the review's caps, or past a check's safety bound
        "capped_findings": review_capped + int(result.set_aside.get("capped") or 0),
        "counts": _counts(new_receipts),
        "verification": _verification_counts(new_receipts),
        "jank_score": jank.score,
        "jank": jank_dict,
        "elapsed_seconds": round(time.time() - t0, 3),
    }
    review = {
        "mode": diff_scope.mode,
        "base": diff_scope.base,
        "head": diff_scope.head,
        "commit": diff_scope.commit,
        "pr": diff_scope.pr,
        "revision": scope_meta.get("rev"),
        "diff_hash": diff_hash,
        "scope": scope_meta,
        "summary": summary,
        "score": jank_dict,
        "baseline": baseline,
        "findings": receipts,
        "contextual": contextual_receipts,
        "resolved": (baseline or {}).get("resolved_findings", []),
        "unknowns": unknowns,
        "gate": gate,
        "set_aside": _review_aside(result, review_capped, getattr(args, "min_severity", "minor"),
                                   sorted(getattr(args, "ignore_rule_ids", None) or ())),
        "receipt_version": _REVIEW_RECEIPT_VERSION,
        "rulepack_hash": rulepack_hash(),
    }
    data: Dict[str, Any] = {
        "tool": TOOL,
        "version": VERSION,
        "command": "review",
        "root": display_path(str(root)),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scan_id": scan_id,
        "summary": summary,
        "review": review,
        "findings": receipts,
        "warnings": list(dict.fromkeys(
            ([] if not diff_scope.warning else [diff_scope.warning])
            + overrun
        )),
    }
    if getattr(args, "rulesets", None):              # name and digest of each policy, as a scan records them
        data["rulesets"] = args.rulesets
    if getattr(args, "imports", None):               # each import file: tool, version, digest and what was taken
        data["imports"] = review["imports"] = [i.summary() for i in args.imports]
    if coverage is not None:                     # added lines the coverage reports list as executable, and run
        data["coverage"] = review["coverage"] = coverage
    if getattr(args, "judge", False):            # opt-in: a model's reading of the change, beside the checks
        intent, source = stated_intent(root, diff_scope, args)
        read = {name for s in sources for name in (s.rel, getattr(s, "fs_rel", "") or s.rel)}
        # a deleted file has no source to read, but its removal is part of the change: sent on the terms a read
        # file is (a selected path, not --exclude'd, not generated or vendored)
        read |= {rel for rel, df in diff_scope.files.items() if df.status == "deleted"
                 and _path_selected(rel, getattr(args, "paths", ()) or (), root)
                 and not _excluded(rel, getattr(args, "exclude", ()) or ())
                 and not GENERATED_RE.search(rel)
                 and not tree_skip_reason(rel, lambda p: _in_reviewed_tree(root, diff_scope, p))}
        untracked = [(getattr(s, "fs_rel", "") or s.rel, s.text) for s in sources
                     if (diff_scope.files.get(s.rel) or DiffFile(path="")).status == "untracked"]
        text, held = jh_judge.prepare(diff_scope.text, sorted(read), untracked,
                                      max_piece=int(getattr(args, "max_file_bytes", 1_500_000)))
        data["judge"] = review["judge"] = jh_judge.judge(
            text, intent, source, held=held,
            model=getattr(args, "judge_model", None) or jh_judge.DEFAULT_MODEL,
            effort=getattr(args, "judge_effort", None) or jh_judge.DEFAULT_EFFORT,
            runs=getattr(args, "judge_runs", None) or jh_judge.DEFAULT_RUNS,
            max_chars=getattr(args, "judge_max_chars", None) or jh_judge.DEFAULT_MAX_CHARS)
    return data


def _counts(receipts: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for r in receipts:
        out[r["severity"]] = out.get(r["severity"], 0) + 1
    return out


def _verification_counts(receipts: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for r in receipts:
        key = r.get("verification", "unverified")
        out[key] = out.get(key, 0) + 1
    return out


# ---------------------------------------------------------------------------
# Output renderers
# ---------------------------------------------------------------------------

def _sev_chip(sev: str) -> str:
    return {"blocker": "BLOCKER", "critical": "CRITICAL", "major": "MAJOR",
            "minor": "MINOR", "info": "INFO"}.get(sev, sev.upper())


def _scope_line(review: Dict[str, Any]) -> str:
    scope = review["scope"]
    bits = [
        "%s → %s" % (review.get("base") or "working tree", review.get("head") or "HEAD"),
        "%d/%d files" % (scope.get("files_reviewed", 0), scope.get("files_changed", 0)),
        "%d changed lines" % scope.get("changed_lines", 0),
    ]
    if scope.get("skipped_files"):
        bits.append("%d skipped" % len(scope["skipped_files"]))
    return " · ".join(bits)


def _receipt_block(receipt: Dict[str, Any], index: int) -> List[str]:
    out = [
        "### %d. `%s` · **%s** · %s" % (
            index, receipt["rule"], _sev_chip(receipt["severity"]),
            code_span("%s:%d" % (receipt["path"], receipt["line"]))),
        "",
        "- **Title:** %s" % receipt["title"],
        "- **Scope:** %s · **Verification:** %s · **Confidence:** %s"
        % (receipt["scope"], receipt["verification"], receipt["confidence"]),
    ]
    if receipt.get("evidence"):
        out.append("- **Evidence:** %s" % code_span(receipt["evidence"]))
    if receipt.get("message"):
        out.append("- **Why:** %s" % receipt["message"])
    out.append("- **Counterevidence:** %s" % receipt["counterevidence"])
    out.append("- **Repro:** %s" % code_span(receipt["repro"]))
    if receipt.get("fix"):
        out.append("- **Fix direction:** %s" % receipt["fix"])
    out.append("- **Receipt:** `%s`" % receipt["id"])
    out.append("")
    return out


def markdown(review: Dict[str, Any], max_findings: int = 300) -> str:
    scope = review["scope"]
    summary = review["summary"]
    out: List[str] = ["# jankhunt42 review", ""]
    out.append("**%s**" % _scope_line(review).replace("*", "\\*"))
    out.append("")
    out.append("**New-code Jank:** %d/100 · %s · %s · policy **%s** · gate **%s**"
               % (review["score"]["score"], review["score"]["grade"],
                  review["score"]["label"], review["score"]["policy"],
                  review["gate"]["result"]))
    baseline = review.get("baseline")
    if baseline:
        delta = baseline.get("delta")
        delta_text = ("%+d" % delta) if isinstance(delta, int) else "n/a"
        out.append("**Baseline:** %s → %s (**%s**) · new %d · persisting %d · resolved %d%s"
                   % (baseline.get("baseline_score", "?"), baseline.get("current_score", "?"),
                      delta_text, baseline.get("new", 0), baseline.get("persisting", 0),
                      baseline.get("resolved", 0),
                      " · not reassessed %d (file not reviewed this time)" % baseline["unassessed"]
                      if baseline.get("unassessed") else ""))
    import jh_render
    aside = jh_render.set_aside_lines({"set_aside": review.get("set_aside") or {}})
    if aside:
        out += ["", "### Set aside in this review", ""] + ["- %s" % text for _, text in aside]
    imported_from = jh_render.import_lines(review)
    if imported_from:
        out += ["", "### Imported from other tools", ""] + ["- %s" % t.replace("`", "'") for t in imported_from] + \
            ["", "_Imported findings are not part of the new-code Jank Score._"]
    out += _coverage_markdown(review.get("coverage"))
    out += _judge_markdown(review.get("judge"))
    out.append("")
    out.append("| Metric | Value |")
    out.append("|---|---|")
    out.append("| Findings the change brings | %d |" % summary["findings"])
    out.append("| New findings | %d |" % summary.get("new_findings", summary["findings"]))
    out.append("| Persisting baseline findings | %d |" % summary.get("persisting_findings", 0))
    out.append("| Contextual findings | %d |" % summary["contextual_findings"])
    out.append("| Unchanged-line findings suppressed | %d |" % summary["unchanged_findings"])
    out.append("| Verification (new) | %s |" % (", ".join("%s %d" % (k, v) for k, v in summary["verification"].items()) or "none"))
    out.append("| Reviewed LOC | %d |" % scope.get("reviewed_loc", 0))
    out.append("| Test files touched | %d |" % scope.get("test_files", 0))
    out.append("| Languages | %s |" % (", ".join(scope.get("languages", [])) or "—"))
    out.append("")
    new_receipts = [r for r in review.get("findings", []) if r.get("scope") == "new"]
    persisting_receipts = [r for r in review.get("findings", []) if r.get("scope") == "persisting"]
    if new_receipts:
        out.append("## New findings")
        out.append("")
        for idx, receipt in enumerate(new_receipts[:max_findings], 1):
            out.extend(_receipt_block(receipt, idx))
        if len(new_receipts) > max_findings:
            out.append("_Showing %d of %d new findings. Use `--json` for the full set._"
                       % (max_findings, len(new_receipts)))
    else:
        out.append("## New findings")
        out.append("")
        out.append("No new deterministic finding on the added lines. This is not proof of correctness; "
                   "run the compiler, tests, linters, and the human review path.")
        out.append("")
    if persisting_receipts:
        out.append("## Persisting baseline findings")
        out.append("")
        out.append("These fingerprints existed in the baseline. They are reported for context and "
                   "do not participate in the default `--fail-on` gate.")
        out.append("")
        for idx, receipt in enumerate(persisting_receipts[:max_findings], 1):
            out.extend(_receipt_block(receipt, idx))
    if review.get("contextual"):
        out.append("## Contextual findings")
        out.append("")
        out.append("These stand beside the changed lines and were there before the change. They are leads, not PR-blocking findings.")
        out.append("")
        for idx, receipt in enumerate(review["contextual"][:max_findings], 1):
            out.extend(_receipt_block(receipt, idx))
    if review.get("resolved"):
        out.append("## Resolved since baseline")
        out.append("")
        for item in review["resolved"][:max_findings]:
            out.append("- `%s` · %s · %s"
                       % (item.get("rule"), item.get("title"), code_span("%s:%d" % (item.get("path"), item.get("line", 0)))))
        out.append("")
    out.append("## Coverage and unknowns")
    out.append("")
    for unknown in review.get("unknowns", []):
        out.append("- %s" % unknown)
    out.append("")
    out.append("## Scope")
    out.append("")
    out.append("| Kind | Count / detail |")
    out.append("|---|---|")
    out.append("| Changed files | %d |" % scope.get("files_changed", 0))
    out.append("| Reviewed files | %d |" % scope.get("files_reviewed", 0))
    out.append("| Skipped files | %d |" % len(scope.get("skipped_files", [])))
    out.append("| Deleted files | %d |" % len(scope.get("deleted_files", [])))
    out.append("| Untracked files | %d |" % len(scope.get("untracked_files", [])))
    out.append("| Changed lines | %d |" % scope.get("changed_lines", 0))
    if scope.get("skipped_files"):
        out.append("")
        for item in scope["skipped_files"]:
            out.append("- %s — %s" % (code_span(item.get("path")), item.get("reason")))
    out.append("")
    out.append("## Gate")
    out.append("")
    if review["gate"]["result"] == "pass":
        out.append("**PASS** — no gated finding.")
    else:
        out.append("**FAIL**")
        for reason in review["gate"].get("reasons", []):
            out.append("- %s" % reason)
    out.append("")
    out.append("> A review receipt is evidence of a deterministic check, not a runtime proof. "
               "`supported` is static evidence; `unverified` is a lead.")
    return finished_markdown(out)


def _coverage_markdown(coverage: Optional[Dict[str, Any]]) -> List[str]:
    if not coverage:
        return []
    clean = lambda text: str(text).replace("`", "'").replace("|", "\\|")
    out = ["", "### Coverage of added lines", ""] + ["- %s" % clean(t) for t in jh_coverage.lines(coverage)]
    rows = jh_coverage.file_rows(coverage)
    if rows:
        out += ["", "| File | Added lines | Executable | Ran | Share | Not run |", "|---|---|---|---|---|---|"]
        out += ["| %s | %d | %d | %d | %s | %s |" % (code_span(p, cell=True), a, e, c, s, clean(u) or "-")
                for p, a, e, c, s, u in rows]
    out += [""] + ["_%s_" % t for t in coverage.get("not_covered") or []]
    return out


def _judge_markdown(section: Optional[Dict[str, Any]]) -> List[str]:
    if not section:
        return []
    out = ["", "### Model-judged signals (not in the Jank Score, not a gate)", ""]
    for text in jh_judge.lines_out(section, md=True):        # model and repository text, escaped for Markdown
        out.append(("  - " + text.strip()) if text.startswith("  ") else ("- " + text))
    return out


def summary(review: Dict[str, Any], out_path: Optional[str] = None, limit: int = 10) -> str:
    """A bounded overview of a review for an AI agent's conversation."""
    import jh_render
    scope, gate, summ = review.get("scope") or {}, review.get("gate") or {}, review.get("summary") or {}
    lines = ["jankhunt42 %s review summary: gate %s; %s changed file(s), %s reviewed, %s skipped; %s changed line(s)"
             % (VERSION, str(gate.get("result", "?")).upper(), scope.get("files_changed", 0),
                scope.get("files_reviewed", 0), len(scope.get("skipped_files") or []), scope.get("changed_lines", 0))]
    for reason in (gate.get("reasons") or [])[:5]:
        lines.append("  gate: " + jh_render._short(reason, 150))
    found = [r for r in review.get("findings") or [] if r.get("scope") != "persisting"]
    persisting = len(review.get("findings") or []) - len(found)
    counts = summ.get("counts") or {}
    lines.append("new findings: %d%s" % (len(found), (" (" + ", ".join("%s %d" % (s, counts[s]) for s in
                 ("blocker", "critical", "major", "minor", "info") if counts.get(s)) + ")") if counts else ""))
    if persisting:
        lines.append("in the baseline already: %d, not counted by --fail-on" % persisting)
    for r in found[:limit]:
        lines.append("  %s %s %s:%s %s" % (r.get("severity"), r.get("rule"), jh_render._tail(r.get("path"), 60),
                                           r.get("line"), jh_render._short(r.get("title"), 60)))
    if len(found) > limit:
        lines.append("  ... %d more" % (len(found) - limit))
    unread = unread_lines(scope)
    if unread:
        lines.append("not reviewed:")
        lines.extend("  " + jh_render._short(text, 200) for text in unread)
    held = jh_render.set_aside_lines({"set_aside": review.get("set_aside") or {}})
    if held:
        lines.append("set aside:")
        lines.extend("  " + jh_render._short(text.replace("`", ""), 160) for _, text in held)
    imported_from = jh_render.import_lines(review, path_width=60)      # the path shortens, never the counts
    if imported_from:
        lines.append("imported (not in the Jank Score):")
        lines.extend("  " + jh_render._short(t, 300) for t in imported_from[:20])
    if review.get("coverage"):
        lines.append("coverage of added lines (not in the Jank Score):")
        lines.extend("  " + jh_render._short(t, 300) for t in jh_coverage.lines(review["coverage"])[:20])
    if review.get("judge"):
        lines.append("model-judged signals (not in the Jank Score, not a gate):")
        lines.extend("  " + jh_render._short(t.strip(), 300) for t in jh_judge.lines_out(review["judge"])[:30])
    lines.append("full review: %s" % (jh_render._tail(out_path, 120) + " (JSON; read only the parts you need)" if out_path
                                      else "rerun with --out FILE, then read only the parts you need"))
    return "\n".join(lines)


def brief(review: Dict[str, Any]) -> str:
    """A compact pack for the host agent or an external LLM reviewer."""
    out = [
        "# Review brief",
        "",
        "You are reviewing a diff. The deterministic pre-pass below is not a verdict.",
        "",
        "## Contract",
        "",
        "1. Do not repeat a listed receipt unless you can add new evidence.",
        "2. For each lead, classify it as `confirmed`, `supported`, `contested`, `unverified`, or `rejected`.",
        "3. `confirmed` requires a repro command, a test result, or direct runtime evidence.",
        "4. Review only the changed lines and the context needed to judge them.",
        "5. Report concrete impact and the cheapest discriminating test; do not invent style nits.",
        "",
        "## Diff scope",
        "",
        _scope_line(review).replace("*", "\\*"),
        "",
    ]
    facts = ["```json", json.dumps({"scope": review["scope"], "gate": review["gate"], "summary": review["summary"]}, indent=2), "```", ""]
    head, out = finished_markdown(out), []
    import jh_render
    unread = unread_lines(review["scope"])
    if unread:
        out.extend(["## Not reviewed", ""] + ["- %s" % code_span(text) for text in unread] + [""])
    held = jh_render.set_aside_lines({"set_aside": review.get("set_aside") or {}})
    if held:                                     # what the pre-pass held back is part of what the reviewer must know
        out.append("## Set aside in this review")
        out.append("")
        out.extend("- %s" % text for _, text in held)
        out.append("")
    if review.get("coverage"):                   # what the build's own coverage report says about the added lines
        out.extend(["## Coverage of added lines (from the build's coverage report; not run by jankhunt42)", ""])
        out.extend("- %s" % t for t in jh_coverage.lines(review["coverage"]))
        out.extend("- %s: %d of %d executable added lines ran; not run: %s" % (p, c, e, u)
                   for p, a, e, c, s, u in jh_coverage.file_rows(review["coverage"]) if u)
        out.append("")
    if review.get("judge") and not review["judge"].get("not_run"):
        # a model's reading, kept apart from the deterministic leads: the reviewer weighs it, never repeats it
        out.extend(["## Model-judged signals (a model's reading of the change; not evidence)", ""])
        out.extend("- %s" % t.strip() for t in jh_judge.lines_out(review["judge"], md=True))
        out.append("")
    out.extend(["## Deterministic leads", ""])
    if review.get("findings"):
        for idx, r in enumerate(review["findings"], 1):
            out.extend(_receipt_block(r, idx))
    else:
        out.append("_No deterministic leads in what this change brings._")
        out.append("")
    if review.get("contextual"):
        out.append("## Contextual leads")
        out.append("")
        out.append("These stand beside the changed lines and were there before the change. Treat them as optional context.")
        out.append("")
        for idx, r in enumerate(review["contextual"], 1):
            out.extend(_receipt_block(r, idx))
    out.append("## Output contract")
    out.append("")
    out.append("Return JSON with `agent`, `findings`, and `rejected`. Each finding needs "
               "`title`, `severity`, `confidence`, `status`, `path`, `line`, `evidence`, "
               "and either `repro` or `runtime_evidence` when status is `confirmed`.")
    return "\n".join([head] + facts + [finished_markdown(out)])


def tty(review: Dict[str, Any], max_findings: int = 300, no_color: bool = False) -> str:
    import jh_render
    color = jh_render.Colors(not no_color)
    width = jh_render._width()
    scope = review["scope"]
    out = jh_render.banner(
        "diff review // evidence first",
        "%s  ·  %s → %s" % (review.get("root", ""), review.get("base") or "worktree",
                            review.get("head") or "HEAD"),
        color, width,
    )
    out.append("")
    out.append("  " + color.grey(_scope_line(review)))
    out.append("")
    score = review["score"]
    score_line = "  NEW CODE  %s/%s  %s  policy %s  gate %s" % (
        color.bold(str(score["score"])), color.bold(score["grade"]),
        color.sev("major" if score["score"] >= 36 else "minor", score["label"]),
        color.grey(score["policy"]),
        color.sev("critical" if review["gate"]["result"] == "fail" else "minor",
                  review["gate"]["result"].upper()),
    )
    out.append(score_line)
    baseline = review.get("baseline")
    if baseline:
        delta = baseline.get("delta")
        out.append("  " + color.grey("baseline %s → %s  delta %s  new %d  persisting %d  resolved %d%s"
                                     % (baseline.get("baseline_score", "?"),
                                        baseline.get("current_score", "?"),
                                        ("%+d" % delta) if isinstance(delta, int) else "n/a",
                                        baseline.get("new", 0), baseline.get("persisting", 0),
                                        baseline.get("resolved", 0),
                                        "  not reassessed %d" % baseline["unassessed"]
                                        if baseline.get("unassessed") else "")))
    for text in unread_lines(scope):
        out.append("  " + color.grey("not reviewed: " + text))
    for label, text in jh_render.set_aside_lines({"set_aside": review.get("set_aside") or {}}):
        out.append("  " + color.grey("set aside: " + text.replace("`", "")))   # what the gate did not see
    for text in jh_coverage.lines(review.get("coverage") or {}):
        out.append("  " + color.grey("coverage: " + text))
    out.append("")
    counts = review["summary"]["counts"]
    bits = []
    for sev in ("blocker", "critical", "major", "minor", "info"):
        if counts.get(sev):
            bits.append("%s %s" % (color.chip(sev), color.bold(str(counts[sev]))))
    out.append("  " + ("   ".join(bits) if bits else color.green("no new deterministic findings")))
    if review["summary"].get("persisting_findings"):
        out.append("  " + color.grey("persisting baseline findings: %d"
                                     % review["summary"]["persisting_findings"]))
    out.append("")
    if review.get("findings"):
        out.append("  " + color.dim("─" * (width - 4)))
        out.append("")
        for idx, r in enumerate(review["findings"][:max_findings], 1):
            out.append("  %02d  %s  %s  %s" % (
                idx, color.chip(r["severity"]), color.bold(r["rule"]),
                color.bold(jh_render._truncate(r["title"], width - 30))))
            out.append("      " + color.cyan("%s:%d" % (safe_text(r["path"]), r["line"]))
                       + color.grey("  ·  %s  ·  %s" % (r["scope"], r["verification"])))
            if r.get("evidence"):
                out.append("      " + color.grey("│ ") + color.dim(jh_render._truncate(safe_text(r["evidence"]), width - 10)))
            out.append("      " + color.grey("repro ") + color.cyan(r["repro"]))
            out.append("      " + color.grey("receipt ") + r["id"])
            out.append("")
    else:
        out.append("  " + color.green("✦ no deterministic finding in what this change brings"))
        out.append("  " + color.grey("That is not proof of correctness: run the project's compiler, tests, and linters."))
        out.append("")
    if review.get("unknowns"):
        out.append("  " + color.bold("UNKNOWNS"))
        for unknown in review["unknowns"][:4]:
            out.append("    " + color.grey("· " + unknown))
        out.append("")
    if review["gate"]["result"] == "fail":
        out.append("  " + color.red("GATE FAIL") + color.grey("  ·  " + "; ".join(review["gate"]["reasons"])))
    return "\n".join(out)


def sarif(review: Dict[str, Any], include_explained: bool = False) -> str:
    import urllib.parse
    levels = {"blocker": "error", "critical": "error", "major": "warning",
              "minor": "note", "info": "note"}
    rules: Dict[str, Any] = {}
    results = []
    # an alert's identity is the finding itself (rule, path, evidence, occurrence), the identity baselines compare;
    # the receipt hash also covers the whole review, so an unrelated change elsewhere would rename every alert
    stable = [hashlib.sha256(fp.encode("utf-8", "surrogateescape")).hexdigest()
              for fp in _fingerprints(review.get("findings", []))]
    explained: Dict[str, int] = {}
    for n, r in enumerate(review.get("findings", [])):
        if "/" in r["rule"]:
            continue                              # an imported tool is a run of its own, below
        if r.get("author_says") and not include_explained:
            explained[r["rule"]] = explained.get(r["rule"], 0) + 1       # counted in the notes below, never an alert
            continue
        if r["rule"] not in rules:
            rule = rule_by_id(r["rule"])
            rules[r["rule"]] = {
                "id": r["rule"],
                "name": r["title"],
                "shortDescription": {"text": r["title"]},
                "fullDescription": {"text": r.get("message") or (rule.message if rule else r["title"])},
                "help": {"text": r.get("fix") or ""},
                "properties": {"category": r["category"], "severity": r["severity"],
                               "confidence": r["confidence"]},
            }
        uri = urllib.parse.quote(fs_bytes(r["path"].replace(os.sep, "/")), safe="/")
        flows = sarif_code_flows(uri, r.get("flow"))
        result = {
            "ruleId": r["rule"],
            # a minor finding the code's own comment calls deliberate is a note, ranked low: lowest on a code
            # scanning page, still one alert each
            "level": "note" if r.get("author_says") else levels.get(r["severity"], "note"),
            **({"rank": AUTHOR_SAYS_RANK} if r.get("author_says") else {}),
            "message": {"text": r.get("message") or r["title"]},
            **({"codeFlows": flows} if flows else {}),
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": max(1, r["line"]),
                               "startColumn": max(1, r.get("column", 1)),
                               **({"endLine": r["end_line"]} if r.get("end_line") else {})},
                }
            }],
            "partialFingerprints": {"jankhunt42": stable[n]},
            "properties": {
                "severity": r["severity"], "confidence": r["confidence"],
                "scope": r["scope"], "verification": r["verification"],
                "evidence": r.get("evidence", ""), "fix": r.get("fix", ""),
                "repro": r.get("repro", ""), "receipt": r["id"],
                "receipt_hash": r["receipt_hash"],
            },
        }
        results.append(result)
    run: Dict[str, Any] = {
        "tool": {"driver": {"name": "jankhunt42", "version": VERSION,
                            "informationUri": "https://github.com/cloudbustinguk/jankhunt42",
                            "rules": list(rules.values())}},
        "results": results,
    }
    # what the review held back (findings under the floor, ignore comments, rules off, caps) and the changed files it
    # skipped are notes, never results: a run with no alerts still says what it did not show
    rv = review.get("review") or review           # the CLI passes the review record itself
    aside = rv.get("set_aside") or {}
    if explained:
        aside = dict(aside, sarif_author_says=explained)
    skipped = (rv.get("scope") or {}).get("skipped_files") or []
    import jh_render
    held = [text.replace("`", "") for _, text in jh_render.set_aside_lines({"set_aside": aside})]
    if skipped:
        held.append("%d changed file%s skipped (see the review's scope.skipped_files)"
                    % (len(skipped), "" if len(skipped) == 1 else "s"))
        held.extend("not reviewed: " + text for text in unread_lines(rv.get("scope") or {}))
    if held:
        run["invocations"] = [{"executionSuccessful": True, "toolExecutionNotifications":
                               [{"level": "note", "message": {"text": h}} for h in held]}]
    if aside or skipped:
        run["properties"] = {k: v for k, v in (("setAside", aside), ("skippedFiles", skipped)) if v}
    runs = [run]
    imports = rv.get("imports") or []
    if imports:
        run.setdefault("properties", {})["imports"] = imports
        receipts = [r for r in review.get("findings", []) if "/" in r["rule"]]
        as_findings = [Finding(rule=r["rule"], title=r["title"], severity=r["severity"], category=r["category"],
                               path=r["path"], line=r["line"], column=r.get("column") or 1, end_line=r.get("end_line"),
                               evidence=r.get("evidence", ""), message=r.get("message", ""),
                               extra={"import": r.get("import") or {}}) for r in receipts]
        runs += jh_import.sarif_runs(as_findings, imports, levels)
    if rv.get("coverage"):
        run.setdefault("properties", {})["coverage"] = rv["coverage"]
    if rv.get("judge"):                          # a model's reading: a run property, never a result or an alert
        run.setdefault("properties", {})["judge"] = rv["judge"]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    }, indent=2, ensure_ascii=False)
