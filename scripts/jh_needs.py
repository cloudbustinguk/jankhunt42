"""What a text has to hold for a pattern to find something in it, read from the pattern itself: (?i)\\bverify\\s*=\\s*False needs "verify",
and "false" too. A scan asks hundreds of patterns of every line, and nearly all of them need a word that is nowhere in the file: one look
for that word does instead of a thousand searches. In doubt a pattern is asked."""
import re
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

_reader: Any
try:
    from re import _parser as _reader                               # type: ignore[attr-defined,no-redef]
except ImportError:
    try:
        import sre_parse as _reader                                 # before Python 3.11
    except ImportError:
        _reader = None                                              # (every pattern is asked)

Words = Optional[FrozenSet[str]]                                    # None: nothing is known
_MOST, _LONGEST = 24, 48                                            # so many ways to write it, and so long: what is more is not followed
_NOTHING: FrozenSet[str] = frozenset(("",))
# four letters that are the same as i, s or k for a pattern that does not look at the case, and stay others, or become two, when a text is
# written small. (Every other letter that is no ASCII is never asked for.)
_ODD_RE = re.compile("[\u0130\u0131\u017f\u212a]")


def _better(one: Words, other: Words) -> Words:
    """The one of the two that is found in fewer texts: the longer words, and fewer of them"""
    if not other or "" in other:
        return one
    return other if one is None or min(map(len, other)) * 4 - len(other) > min(map(len, one)) * 4 - len(one) else one


def _in_a_row(parts: Any) -> Tuple[Words, Words]:
    """All that these can match one after the other, when that is a handful of texts, and words of which each match has at least one"""
    now = _NOTHING
    some: Words = None
    whole = True
    for sign, value in parts:
        every, words = _read(str(sign), value)
        if every is not None and len(every) * len(now) <= _MOST and max(map(len, every)) + max(map(len, now)) <= _LONGEST:
            now = frozenset(a + b for a in now for b in every)
            continue
        whole = False
        some = _better(_better(some, now), words)
        now = every or _NOTHING
    return now if whole else None, _better(some, now)


def _read(sign: str, value: Any) -> Tuple[Words, Words]:
    """The same for one part of a pattern"""
    if sign == "LITERAL":
        return (frozenset((chr(value).lower(),)), None) if value < 128 else (None, None)
    if sign == "IN":                                                # [ab], [0-3]; not [^a], \\w
        letters: List[int] = []
        for kind, what in value:
            letters += [what] if str(kind) == "LITERAL" else range(what[0], what[1] + 1) if str(kind) == "RANGE" and what[1] - what[0] < _MOST else [128]
        return (frozenset(chr(one).lower() for one in letters), None) if max(letters) < 128 and len(letters) <= _MOST else (None, None)
    if sign == "BRANCH":
        ways = [_in_a_row(way) for way in value[1]]
        every: Words = frozenset()
        words: Words = frozenset()
        for all_of_it, some in ways:
            if every is not None:
                every = None if all_of_it is None or len(every) + len(all_of_it) > _MOST else every | all_of_it
            some = all_of_it if all_of_it and "" not in all_of_it else some
            words = None if words is None or some is None else words | some
        return every, words
    if sign == "SUBPATTERN":
        return _in_a_row(value[3])
    if sign == "ATOMIC_GROUP":
        return _in_a_row(value)
    if sign in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
        low, high, inner = value
        one, some = _in_a_row(inner)
        if low == 0:
            return one | _NOTHING if one is not None and high == 1 else None, None
        if one is not None and low == high == 1:
            return one, some
        return None, one if one and "" not in one else some
    if sign in ("AT", "ASSERT", "ASSERT_NOT"):                      # it takes no letter of the text
        return _NOTHING, None
    return None, None


_NEEDS: Dict[Any, Words] = {}


def needs(pattern: Any) -> Words:
    """Words, written small, of which every text that this finds holds at least one; None: nobody can say"""
    if pattern not in _NEEDS:
        try:
            _NEEDS[pattern] = _in_a_row(_reader.parse(pattern.pattern, pattern.flags))[1]
        except Exception:                                           # (a Python with another reader)
            _NEEDS[pattern] = None
    return _NEEDS[pattern]


_LOOKED_FOR: Dict[Any, Optional[Tuple[str, ...]]] = {}
SHORT = 160                         # a text of so many signs is searched at once: that takes no longer than to look for the words


def finds(pattern: Any, text: str) -> bool:
    """Does it find something in this text? In a long one its words are looked for first, which takes a tenth of the time"""
    if len(text) > SHORT:
        if pattern not in _LOOKED_FOR:
            words = needs(pattern)                                  # ("sk-proj-" needs no look of its own where "sk-" is looked for)
            _LOOKED_FOR[pattern] = None if words is None else tuple(sorted(one for one in words if not any(other != one and other in one for other in words)))
        wanted = _LOOKED_FOR[pattern]
        if wanted is not None and (text.isascii() or _ODD_RE.search(text) is None):
            low = text.lower()
            if not any(word in low for word in wanted):
                return False
    return pattern.search(text) is not None


class Held:
    """The lines of a file: which patterns can find something in one of them?"""

    def __init__(self, lines: Sequence[str]) -> None:
        self.lines = lines                                          # (kept, so that no other list can be at its place: held)
        text = "\n".join(lines)
        self.text = text.lower()
        self.odd = not text.isascii() and _ODD_RE.search(text) is not None
        self.has: Dict[str, bool] = {}

    def may(self, pattern: Any) -> bool:
        words = needs(pattern)
        if words is None or self.odd:
            return True
        for word in words:
            here = self.has.get(word)
            if here is None:
                here = self.has[word] = word in self.text
            if here:
                return True
        return False

    def those(self, patterns: Sequence[Any]) -> List[Any]:
        return [one for one in patterns if self.may(one)]


_LAST: List[Held] = []


def held(lines: Sequence[str]) -> Held:
    """That of the lines that were asked for last (the code of a file, the same without its remarks, ...)"""
    for one in _LAST:
        if one.lines is lines:
            return one
    _LAST.insert(0, Held(lines))
    del _LAST[4:]
    return _LAST[0]
