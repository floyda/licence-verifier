"""licence-verify: SPEC sections 5 and 8.2."""
import argparse
import fcntl
import json
import os
import sys
import tempfile

from . import strictjson as sj
from .strictjson import ID_RE, MAX_INT, Num

MAX_FILE = 65536


class Usage(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Usage(message)


def _parse_args(argv):
    p = _Parser(prog="licence-verify", allow_abbrev=False, add_help=False)
    p.add_argument("--file", required=True)
    p.add_argument("--keys", required=True)
    p.add_argument("--device-id", required=True)
    p.add_argument("--now")
    p.add_argument("--state", required=True)
    return p.parse_args(argv)


def _plain_int_arg(s):
    if not s or not s.isascii() or not s.isdigit():
        return None
    if len(s) > 1 and s[0] == "0":
        return None
    if len(s) > 16 or int(s) > MAX_INT:
        return None
    return int(s)


def _load_keys(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
        doc = sj.loads(data)
    except (OSError, sj.JsonError) as e:
        raise Usage("bad key set: %s" % e)
    if not isinstance(doc, dict) or set(doc) != {"keys"}:
        raise Usage("key set must have exactly the member keys")
    keys = doc["keys"]
    if not isinstance(keys, list) or not keys:
        raise Usage("keys must be a non-empty array")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    out = {}
    for k in keys:
        if not isinstance(k, dict) or set(k) != {"kty", "crv", "kid", "x"}:
            raise Usage("bad key members")
        if k["kty"] != "OKP" or k["crv"] != "Ed25519":
            raise Usage("bad key type")
        kid, x = k["kid"], k["x"]
        if not isinstance(kid, str) or not ID_RE.fullmatch(kid):
            raise Usage("bad kid")
        if not isinstance(x, str) or not x.isascii():
            raise Usage("bad x")
        raw = sj.b64_strict(x.encode("ascii"))
        if raw is None or len(raw) != 32:
            raise Usage("bad x")
        if kid in out:
            raise Usage("duplicate kid")
        try:
            out[kid] = Ed25519PublicKey.from_public_bytes(raw)
        except Exception:
            raise Usage("cannot load key")
    return out


def _read_state(path):
    """Return last seen or None. Caller holds the lock."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Usage("cannot read state: %s" % e)
    try:
        doc = sj.loads(data)
    except sj.JsonError:
        raise Usage("bad state file")
    if not isinstance(doc, dict) or set(doc) != {"last_seen"}:
        raise Usage("bad state file")
    v = doc["last_seen"]
    if not isinstance(v, Num) or v.value() is None:
        raise Usage("bad state file")
    return v.value()


def _write_state(path, value):
    d = os.path.dirname(path) or "."
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".state-", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(json.dumps({"last_seen": value}, separators=(",", ":")).encode() + b"\n")
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            raise
        try:
            os.chmod(tmp, os.stat(path).st_mode & 0o7777)
        except OSError:
            pass
        os.replace(tmp, path)
        tmp = None
    except OSError as e:
        raise Usage("cannot save state: %s" % e)
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _read_licence(path):
    try:
        with open(path, "rb") as f:
            return f.read(MAX_FILE + 1)
    except OSError as e:
        raise Usage("cannot read licence file: %s" % e)


def _fail(code):
    return {"valid": False, "reason": code, "lid": None, "active": []}


def _time(x):
    return x.value() if isinstance(x, Num) else None


def _valid_ent_name(s):
    return isinstance(s, str) and ID_RE.fullmatch(s) is not None


def _check_payload(p):
    """Check 8: every other rule of sections 3.4, 3.7 and 3.8. True if ok."""
    if set(p) != {"v", "lid", "dev", "nbf", "exp", "ent"}:
        return False
    lid = p["lid"]
    if not isinstance(lid, str) or not lid.isascii() or len(lid) != 43:
        return False
    raw = sj.b64_strict(lid.encode("ascii"))
    if raw is None or len(raw) != 32:
        return False
    if not _valid_ent_name(p["dev"]):
        return False
    nbf, exp = _time(p["nbf"]), _time(p["exp"])
    if nbf is None or exp is None or exp <= nbf:
        return False
    ent = p["ent"]
    if not isinstance(ent, list) or len(ent) > 64:
        return False
    prev = None
    for e in ent:
        if not isinstance(e, dict) or "name" not in e or not set(e) <= {"name", "nbf", "exp"}:
            return False
        if ("nbf" in e) != ("exp" in e):
            return False
        name = e["name"]
        if not _valid_ent_name(name):
            return False
        if prev is not None and not (prev.encode() < name.encode()):
            return False
        prev = name
        if "nbf" in e:
            a, b = _time(e["nbf"]), _time(e["exp"])
            if a is None or b is None or b <= a:
                return False
    return True


def _verify(data, keys, device, clock, last_seen):
    """Run checks 1 to 14. Returns (result, new_last_seen)."""
    if len(data) > MAX_FILE:
        return _fail("TOO_LARGE"), last_seen
    parts = data.split(b".")
    if len(parts) != 3 or len(parts[0]) > 256:
        return _fail("MALFORMED"), last_seen
    hb, pb, sb = (sj.b64_strict(x) for x in parts)
    if hb is None or pb is None or sb is None or len(sb) != 64:
        return _fail("MALFORMED"), last_seen
    try:
        header = sj.loads(hb)
    except sj.JsonError:
        return _fail("MALFORMED"), last_seen
    if (
        not isinstance(header, dict)
        or set(header) != {"alg", "kid", "typ"}
        or not all(isinstance(v, str) for v in header.values())
        or not ID_RE.fullmatch(header["kid"])
    ):
        return _fail("MALFORMED"), last_seen
    if header["alg"] != "Ed25519" or header["typ"] != "licence+jws":
        return _fail("BAD_ALG"), last_seen
    key = keys.get(header["kid"])
    if key is None:
        return _fail("UNKNOWN_KEY"), last_seen
    from cryptography.exceptions import InvalidSignature

    try:
        key.verify(sb, parts[0] + b"." + parts[1])
    except InvalidSignature:
        return _fail("BAD_SIGNATURE"), last_seen
    try:
        payload = sj.loads(pb)
    except sj.JsonError:
        return _fail("MALFORMED"), last_seen
    if not isinstance(payload, dict) or not isinstance(payload.get("v"), Num):
        return _fail("MALFORMED"), last_seen
    v = payload["v"]
    if not v.plain or int(v.text) > MAX_INT:
        return _fail("MALFORMED"), last_seen
    if int(v.text) != 1:
        return _fail("UNSUPPORTED_VERSION"), last_seen
    if not _check_payload(payload):
        return _fail("MALFORMED"), last_seen
    if payload["dev"] != device:
        return _fail("WRONG_DEVICE"), last_seen
    if clock is None:
        return _fail("NO_CLOCK"), last_seen
    if last_seen is not None and clock < last_seen:
        return _fail("CLOCK_ROLLBACK"), last_seen
    new_seen = clock if last_seen is None else max(last_seen, clock)
    nbf, exp = _time(payload["nbf"]), _time(payload["exp"])
    ents = payload["ent"]
    for e in ents:
        if "nbf" in e and (_time(e["nbf"]) < nbf or _time(e["exp"]) > exp):
            return _fail("BAD_ENTITLEMENT_WINDOW"), new_seen
    if clock < nbf:
        return _fail("NOT_YET_VALID"), new_seen
    if clock >= exp:
        return _fail("EXPIRED"), new_seen
    active = [
        e["name"]
        for e in ents
        if "nbf" not in e or _time(e["nbf"]) <= clock < _time(e["exp"])
    ]
    return {"valid": True, "reason": None, "lid": payload["lid"], "active": active}, new_seen


def _run(argv):
    args = _parse_args(argv)
    if not ID_RE.fullmatch(args.device_id):
        raise Usage("bad --device-id")
    clock = None
    if args.now is not None:
        clock = _plain_int_arg(args.now)
        if clock is None:
            raise Usage("bad --now")
    keys = _load_keys(args.keys)
    lock_path = args.state + ".lock"
    try:
        lock = open(lock_path, "a")
    except OSError as e:
        raise Usage("cannot open lock: %s" % e)
    with lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        except OSError as e:
            raise Usage("cannot lock: %s" % e)
        last_seen = _read_state(args.state)
        data = _read_licence(args.file)
        result, new_seen = _verify(data, keys, args.device_id, clock, last_seen)
        if new_seen != last_seen:
            _write_state(args.state, new_seen)
    return result


def main(argv):
    try:
        result = _run(argv)
    except Usage as e:
        sys.stderr.write("licence-verify: %s\n" % e)
        return 2
    except Exception as e:  # never an unhandled error
        sys.stderr.write("licence-verify: internal error: %r\n" % (e,))
        return 2
    try:
        sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        pass
    return 0 if result["valid"] else 1
