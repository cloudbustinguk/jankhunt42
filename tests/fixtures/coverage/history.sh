#!/bin/sh
# history.sh SRC DEST: DEST becomes a git repository of SRC with two commits. The first holds every file with the
# lines marked "jh-added" left out; the second adds them back, so the change adds lines to both functions.
set -eu
src=$1
dest=$2
rm -rf "$dest"
mkdir -p "$dest"
cp -R "$src"/. "$dest"/
cd "$dest"
marked=$(grep -rl 'jh-added' . || true)
git init -q
git config user.name fixture
git config user.email fixture@example.invalid
git config commit.gpgsign false
for f in $marked; do
  cp "$f" "$f.final"
  grep -v 'jh-added' "$f.final" > "$f"
done
git add -A -- . ':!*.final'
git commit -qm "before the change"
for f in $marked; do
  mv "$f.final" "$f"
done
git add -A
git commit -qm "the change: lines added to a tested and an untested function"
git diff --stat HEAD~1 HEAD
