"""The `licence-verify` command line (SPEC.md section 8.2)."""

import contextlib
import fcntl
import json
import os
import sys
import tempfile
from collections.abc import Iterator, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from licence_verify.strict import (
    StrictError,
    b64url_decode,
    is_name,
    parse_json,
    plain_int,
    plain_int_text,
)
from licence_verify.verify import MAX_FILE, Result, verify


class UsageError(Exception):
    """A problem with the arguments, keys or state: exit status 2."""


OPTIONS = ("--file", "--keys", "--device-id", "--now", "--state")


def parse_args(argv: Sequence[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    items = list(argv)
    while items:
        token = items.pop(0)
        name, eq, value = token.partition("=")
        if name not in OPTIONS:
            raise UsageError(f"unknown argument: {token}")
        if not eq:
            if not items:
                raise UsageError(f"{name} needs a value")
            value = items.pop(0)
        if name in values:
            raise UsageError(f"{name} given twice")
        values[name] = value
    for required in ("--file", "--keys", "--device-id", "--state"):
        if required not in values:
            raise UsageError(f"{required} is required")
    if not is_name(values["--device-id"]):
        raise UsageError("--device-id breaks the value rules")
    if "--now" in values and plain_int_text(values["--now"]) is None:
        raise UsageError("--now must be a plain integer from 0 to 2^53-1")
    return values


def _read(path: str, limit: int | None = None) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read(limit) if limit is not None else handle.read()
    except OSError as exc:
        raise UsageError(f"cannot read {path}: {exc.strerror}") from exc


def load_keys(path: str) -> dict[str, Ed25519PublicKey]:
    try:
        doc = parse_json(_read(path))
    except StrictError as exc:
        raise UsageError(f"{path}: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {"keys"}:
        raise UsageError(f"{path}: must be an object with only `keys`")
    entries = doc["keys"]
    if not isinstance(entries, list) or not entries:
        raise UsageError(f"{path}: `keys` must be a non-empty array")
    keys: dict[str, Ed25519PublicKey] = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"kty", "crv", "kid", "x"}:
            raise UsageError(f"{path}: a key has the wrong members")
        if entry["kty"] != "OKP" or entry["crv"] != "Ed25519":
            raise UsageError(f"{path}: a key is not OKP Ed25519")
        kid, x = entry["kid"], entry["x"]
        if not is_name(kid) or not isinstance(x, str) or kid in keys:
            raise UsageError(f"{path}: a key has a bad or repeated kid")
        try:
            raw = b64url_decode(x.encode("ascii"))
            if len(raw) != 32:
                raise ValueError("x is not 32 bytes")
            keys[kid] = Ed25519PublicKey.from_public_bytes(raw)
        except (StrictError, ValueError, UnicodeEncodeError) as exc:
            raise UsageError(f"{path}: a key cannot be loaded") from exc
    return keys


@contextlib.contextmanager
def locked(state_path: str) -> Iterator[None]:
    try:
        fd = os.open(state_path + ".lock", os.O_RDWR | os.O_CREAT, 0o644)
    except OSError as exc:
        raise UsageError(f"cannot open the state lock: {exc.strerror}") from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def load_state(path: str) -> int | None:
    try:
        data = _read_state(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise UsageError(f"cannot read the state file: {exc.strerror}") from exc
    try:
        doc = parse_json(data)
    except StrictError as exc:
        raise UsageError(f"{path}: {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != {"last_seen"}:
        raise UsageError(f"{path}: must be an object with only `last_seen`")
    last_seen = plain_int(doc["last_seen"])
    if last_seen is None:
        raise UsageError(f"{path}: `last_seen` is not a time")
    return last_seen


def _read_state(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def save_state(path: str, last_seen: int) -> None:
    directory = os.path.dirname(path) or "."
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-", suffix=".tmp")
        with os.fdopen(fd, "wb") as handle:
            handle.write(json.dumps({"last_seen": last_seen}).encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except FileNotFoundError:
            mode = 0o644 & ~_umask()
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except OSError as exc:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
        raise UsageError(f"cannot save the state file: {exc.strerror}") from exc


def _umask() -> int:
    current = os.umask(0)
    os.umask(current)
    return current


def run(argv: Sequence[str]) -> Result:
    args = parse_args(argv)
    keys = load_keys(args["--keys"])
    data = _read(args["--file"], MAX_FILE + 1)
    state_path = args["--state"]
    now = int(args["--now"]) if "--now" in args else None
    with locked(state_path):
        last_seen = load_state(state_path)
        result = verify(data, keys, args["--device-id"], now, last_seen)
        clock = result.trusted_clock
        if clock is not None and (last_seen is None or clock > last_seen):
            save_state(state_path, clock)
    return result


def main(argv: Sequence[str] | None = None) -> int:
    try:
        result = run(sys.argv[1:] if argv is None else argv)
    except UsageError as exc:
        print(f"licence-verify: {exc}", file=sys.stderr)
        return 2
    line = json.dumps(
        {
            "valid": result.valid,
            "reason": result.reason,
            "lid": result.lid,
            "active": list(result.active),
        },
        separators=(",", ":"),
    )
    sys.stdout.write(line + "\n")
    sys.stdout.flush()
    return 0 if result.valid else 1
