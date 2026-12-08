"""The checks of SPEC.md section 5.2, in order."""

from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from licence_verify.strict import (
    MAX_INT,
    StrictError,
    b64url_decode,
    is_name,
    parse_json,
    plain_int,
)

MAX_FILE = 65536
MAX_HEADER_PART = 256
SUPPORTED_VERSIONS = frozenset({1})
PAYLOAD_MEMBERS = frozenset({"v", "lid", "dev", "nbf", "exp", "ent"})


@dataclass
class Result:
    reason: str | None
    lid: str | None = None
    active: tuple[str, ...] = ()
    # The clock, when the licence passed checks 1 to 11 (section 5.4).
    trusted_clock: int | None = None

    @property
    def valid(self) -> bool:
        return self.reason is None


def _reject(code: str, clock: int | None = None) -> Result:
    return Result(reason=code, trusted_clock=clock)


def _valid_lid(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 43:
        return False
    try:
        return len(b64url_decode(value.encode("ascii"))) == 32
    except (StrictError, UnicodeEncodeError):
        return False


def _window(obj: dict[str, Any]) -> tuple[int, int] | None:
    """The validated (nbf, exp) of an object that has both, else None."""
    nbf, exp = plain_int(obj["nbf"]), plain_int(obj["exp"])
    if nbf is None or exp is None or exp <= nbf:
        raise StrictError("bad window")
    return nbf, exp


def _entitlements(payload: dict[str, Any]) -> list[tuple[str, tuple[int, int] | None]]:
    """Check 8 on the entitlements; raises StrictError when malformed."""
    ent = payload["ent"]
    if not isinstance(ent, list) or len(ent) > 64:
        raise StrictError("bad ent")
    result: list[tuple[str, tuple[int, int] | None]] = []
    previous: bytes | None = None
    for item in ent:
        if not isinstance(item, dict) or "name" not in item:
            raise StrictError("bad entitlement")
        if not set(item) <= {"name", "nbf", "exp"}:
            raise StrictError("unknown member")
        if ("nbf" in item) != ("exp" in item):
            raise StrictError("one-sided window")
        name = item["name"]
        if not is_name(name):
            raise StrictError("bad name")
        encoded = name.encode("ascii")
        if previous is not None and encoded <= previous:
            raise StrictError("unsorted")
        previous = encoded
        result.append((name, _window(item) if "nbf" in item else None))
    return result


def verify(
    data: bytes,
    keys: dict[str, Ed25519PublicKey],
    device_id: str,
    now: int | None,
    last_seen: int | None,
) -> Result:
    """Verify a licence file. `data` is at most the first 65537 bytes."""
    if len(data) > MAX_FILE:
        return _reject("TOO_LARGE")

    # Check 2.
    parts = data.split(b".")
    if len(parts) != 3:
        return _reject("MALFORMED")
    header_part, payload_part, sig_part = parts
    if len(header_part) > MAX_HEADER_PART:
        return _reject("MALFORMED")
    try:
        header_bytes = b64url_decode(header_part)
        b64url_decode(payload_part)
        signature = b64url_decode(sig_part)
        header = parse_json(header_bytes)
    except StrictError:
        return _reject("MALFORMED")
    if len(signature) != 64:
        return _reject("MALFORMED")
    if not isinstance(header, dict) or set(header) != {"alg", "kid", "typ"}:
        return _reject("MALFORMED")
    if not all(isinstance(v, str) for v in header.values()) or not is_name(header["kid"]):
        return _reject("MALFORMED")

    # Checks 3 to 5.
    if header["alg"] != "Ed25519" or header["typ"] != "licence+jws":
        return _reject("BAD_ALG")
    key = keys.get(header["kid"])
    if key is None:
        return _reject("UNKNOWN_KEY")
    try:
        key.verify(signature, header_part + b"." + payload_part)
    except InvalidSignature:
        return _reject("BAD_SIGNATURE")

    # Checks 6 to 8.
    try:
        payload = parse_json(b64url_decode(payload_part))
    except StrictError:
        return _reject("MALFORMED")
    if not isinstance(payload, dict):
        return _reject("MALFORMED")
    version = plain_int(payload.get("v"))
    if version is None or version > MAX_INT:
        return _reject("MALFORMED")
    if version not in SUPPORTED_VERSIONS:
        return _reject("UNSUPPORTED_VERSION")
    try:
        if set(payload) != PAYLOAD_MEMBERS:
            raise StrictError("members")
        if not _valid_lid(payload["lid"]) or not is_name(payload["dev"]):
            raise StrictError("lid or dev")
        window = _window(payload)
        entitlements = _entitlements(payload)
    except StrictError:
        return _reject("MALFORMED")
    assert window is not None
    nbf, exp = window

    # Checks 9 to 11.
    if payload["dev"] != device_id:
        return _reject("WRONG_DEVICE")
    if now is None:
        return _reject("NO_CLOCK")
    if last_seen is not None and now < last_seen:
        return _reject("CLOCK_ROLLBACK")

    # Checks 12 to 14: the clock is trusted from here on.
    for _, own in entitlements:
        if own is not None and (own[0] < nbf or own[1] > exp):
            return _reject("BAD_ENTITLEMENT_WINDOW", now)
    if now < nbf:
        return _reject("NOT_YET_VALID", now)
    if now >= exp:
        return _reject("EXPIRED", now)

    active = tuple(n for n, own in entitlements if own is None or own[0] <= now < own[1])
    return Result(None, payload["lid"], active, now)
