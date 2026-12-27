"""
grep and sed patterns, made safe to run on text an attacker controls.

Python's regex engine backtracks, so a pattern like (a+)+$ can run for years and
take the whole backend with it. Patterns are translated from POSIX syntax, then
costed before they run; anything too expensive is refused.
"""

import re

try:
    from re import _parser as _sre
except ImportError:  # Python 3.10 and older
    import sre_parse as _sre

# Roughly half a second of matching, worst case.
MAX_STEPS = 5_000_000

_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z",
            "lower": "a-z", "space": r"\s", "blank": r" \t", "xdigit": "0-9A-Fa-f",
            "punct": r"!-/:-@\[-`{-~", "print": " -~", "graph": "!-~", "cntrl": r"\x00-\x1f"}


class BadPattern(Exception):
    """The message is what grep would say after 'grep: '."""


class TooExpensive(Exception):
    pass


def _bracket(pattern, start):
    """Translate the [...] at `start`. Returns (python text, index after it)."""
    i, out = start + 1, "["
    if pattern[i:i + 1] == "^":
        out, i = "[^", i + 1
    first = True
    while i < len(pattern):
        ch = pattern[i]
        if ch == "]" and not first:
            return out + "]", i + 1
        named = re.compile(r"\[:(\w+):\]").match(pattern, i)
        if named:
            if named.group(1) not in _CLASSES:
                raise BadPattern("Invalid character class name")
            out, i = out + _CLASSES[named.group(1)], named.end()
        else:
            out, i = out + ("\\" + ch if ch in "\\[]&~|" else ch), i + 1
        first = False
    raise BadPattern("Unmatched [, [^, [:, [., or [=")


def translate(pattern, extended):
    """POSIX basic or extended syntax to Python's."""
    out, i, depth, at_start = "", 0, 0, True
    while i < len(pattern):
        ch = pattern[i]
        escaped = ch == "\\"
        if escaped:
            if i + 1 >= len(pattern):
                raise BadPattern("Trailing backslash")
            ch = pattern[i + 1]
        if ch == "[" and not escaped:
            text, i = _bracket(pattern, i)
            out, at_start = out + text, False
            continue
        i += 2 if escaped else 1
        # These are operators when escaped in basic syntax, and bare in extended.
        if ch in "(){}|+?":
            if escaped == extended or (ch in "{+?" and at_start):
                out, at_start = out + "\\" + ch, False
                continue
            depth += {"(": 1, ")": -1}.get(ch, 0)
            if depth < 0:
                raise BadPattern("Unmatched ) or \\)")
            out, at_start = out + ch, ch in "(|"
        elif ch == "*" and not escaped:
            out, at_start = out + ("\\*" if at_start else "*"), False
        elif escaped and ch in "<>":
            out, at_start = out + r"\b", False
        elif escaped:
            out, at_start = out + ("\\" + ch if ch in "wWbBsS123456789" else re.escape(ch)), False
        elif ch in "^$.":
            out, at_start = out + ch, ch == "^"
        else:
            out, at_start = out + re.escape(ch), False
    if depth:
        raise BadPattern("Unmatched ( or \\(")
    return out


def _ways(tree, length):
    """Upper bound on the ways this could match a line: what backtracking explores."""
    total = 1
    for op, value in tree:
        name = str(op)
        if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            low, high, body = value
            if high > 1 and _ways(body, length) > 1:
                raise TooExpensive      # a repeat inside a repeat is the exponential case
            total *= (min(int(high), length) - min(low, length) + 1) * _ways(body, length)
        elif name == "BRANCH":
            total *= sum(_ways(option, length) for option in value[1])
        elif name == "SUBPATTERN":
            total *= _ways(value[-1], length)
        if total > MAX_STEPS:
            raise TooExpensive
    return total


def compile_for(pattern, lines, extended=False, ignore_case=False):
    """Compile a pattern to use on `lines`. Raises BadPattern or TooExpensive."""
    if len(pattern) > 500:
        raise TooExpensive
    flags = re.I if ignore_case else 0
    try:
        text = translate(pattern, extended)
        tree = _sre.parse(text, flags)
        steps = 0
        for length in map(len, lines):
            steps += max(length, 1) * _ways(tree, max(length, 1))
            if steps > MAX_STEPS:
                raise TooExpensive
        return re.compile(text, flags)
    except (re.error, OverflowError):
        raise BadPattern("Invalid regular expression") from None
