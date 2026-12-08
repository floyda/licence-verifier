"""Strict reading of base64url and JSON (SPEC.md sections 3.2, 3.7, 3.8)."""

import base64
import json
import re
from typing import Any

MAX_INT = 9007199254740991
MAX_DEPTH = 16

_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_B64_RE = re.compile(rb"[A-Za-z0-9_-]+")
_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_PLAIN_RE = re.compile(r"(?:0|[1-9][0-9]*)")


class StrictError(ValueError):
    """The text breaks the strict rules."""


class Num:
    """A JSON number kept as its text, so no digit run can crash a parser."""

    __slots__ = ("text",)

    def __init__(self, text: str) -> None:
        self.text = text


def b64url_decode(part: bytes) -> bytes:
    """Decode strict base64url (section 3.2), or raise StrictError."""
    if not _B64_RE.fullmatch(part) or len(part) % 4 == 1:
        raise StrictError("bad base64url")
    last = part[-1:]
    index = _ALPHABET.index(last)
    if (len(part) % 4 == 2 and index & 0xF) or (len(part) % 4 == 3 and index & 0x3):
        raise StrictError("non-zero unused bits")
    return base64.urlsafe_b64decode(part + b"=" * (-len(part) % 4))


def is_name(value: object) -> bool:
    """A device ID, entitlement name or key ID (section 3.8)."""
    return isinstance(value, str) and _NAME_RE.fullmatch(value) is not None


def plain_int(value: object) -> int | None:
    """The value of a plain integer from 0 to 2^53 - 1, else None."""
    if not isinstance(value, Num):
        return None
    return plain_int_text(value.text)


def plain_int_text(text: str) -> int | None:
    if len(text) > 16 or not _PLAIN_RE.fullmatch(text):
        return None
    number = int(text)
    return number if number <= MAX_INT else None


def _no_constant(name: str) -> Any:
    raise StrictError(name)


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result or _has_surrogate(key):
            raise StrictError("duplicate or bad member name")
        result[key] = value
    return result


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(c) <= 0xDFFF for c in text)


def _check_strings(value: Any) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _has_surrogate(item):
                raise StrictError("unpaired surrogate")
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item.values())


def _depth_ok(text: str) -> bool:
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return False
        elif char in "]}":
            depth -= 1
    return True


def parse_json(data: bytes) -> Any:
    """Parse strict JSON (section 3.7); numbers come back as Num."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictError("invalid UTF-8") from exc
    if not _depth_ok(text):
        raise StrictError("nested too deeply")
    try:
        value = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_int=Num,
            parse_float=Num,
            parse_constant=_no_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise StrictError("not strict JSON") from exc
    _check_strings(value)
    return value
