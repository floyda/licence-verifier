"""Strict JSON reading (SPEC section 3.7) and strict base64url (section 3.2)."""
import base64
import json
import re

MAX_INT = 9007199254740991
MAX_DEPTH = 16

_B64_RE = re.compile(rb"[A-Za-z0-9_-]+")
_PLAIN_RE = re.compile(r"(0|[1-9][0-9]*)")
ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


class JsonError(ValueError):
    pass


class Num:
    """A JSON number as read: `plain` says whether it is a plain integer."""

    __slots__ = ("text", "plain")

    def __init__(self, text, plain):
        self.text = text
        self.plain = plain

    def value(self):
        """The integer value if plain and within 0..MAX_INT, else None."""
        if not self.plain or len(self.text) > 16:
            return None
        n = int(self.text)
        return n if n <= MAX_INT else None


def b64_strict(part):
    """Decode a strict base64url part (bytes), or return None."""
    if not part or not _B64_RE.fullmatch(part):
        return None
    r = len(part) % 4
    if r == 1:
        return None
    if r:
        v = _b64_value(part[-1])
        if (r == 2 and v & 0xF) or (r == 3 and v & 0x3):
            return None
    try:
        return base64.urlsafe_b64decode(part + b"=" * (-len(part) % 4))
    except ValueError:
        return None


def _b64_value(c):
    return b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(c)


def _depth_ok(text):
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def _pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise JsonError("duplicate member")
        d[k] = v
    return d


def _bad_const(name):
    raise JsonError("bad literal")


def _check_strings(x):
    if isinstance(x, str):
        try:
            x.encode("utf-8")
        except UnicodeEncodeError:
            raise JsonError("unpaired surrogate")
    elif isinstance(x, list):
        for i in x:
            _check_strings(i)
    elif isinstance(x, dict):
        for k, v in x.items():
            _check_strings(k)
            _check_strings(v)


def loads(data):
    """Parse bytes as strict JSON. Raises JsonError. Numbers become Num."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise JsonError("bad utf-8")
    if not _depth_ok(text):
        raise JsonError("too deep")
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_int=lambda s: Num(s, bool(_PLAIN_RE.fullmatch(s))),
            parse_float=lambda s: Num(s, False),
            parse_constant=_bad_const,
        )
    except JsonError:
        raise
    except (ValueError, RecursionError):
        raise JsonError("bad json")
    _check_strings(obj)
    return obj
