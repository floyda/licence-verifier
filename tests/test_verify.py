import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DEV = "device-0001"
NBF, EXP = 1767225600, 1769904000
LID = base64.urlsafe_b64encode(b"x" * 32).rstrip(b"=").decode()
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
PUB = KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def b64(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def licence(
    payload: object = None, header: object = None, raw_payload: bytes | None = None
) -> bytes:
    if payload is None:
        payload = {
            "v": 1,
            "lid": LID,
            "dev": DEV,
            "nbf": NBF,
            "exp": EXP,
            "ent": [
                {"name": "beta-sync", "nbf": NBF, "exp": NBF + 604800},
                {"name": "export-pdf"},
            ],
        }
    if header is None:
        header = {"alg": "Ed25519", "kid": "k1", "typ": "licence+jws"}
    body = raw_payload if raw_payload is not None else json.dumps(payload).encode()
    signing = b64(json.dumps(header).encode()) + b"." + b64(body)
    return signing + b"." + b64(KEY.sign(signing))


@pytest.fixture
def env(tmp_path: Path) -> Path:
    keys = {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": b64(PUB).decode()}]}
    (tmp_path / "keys.json").write_text(json.dumps(keys))
    return tmp_path


def run(
    env: Path,
    data: bytes | None,
    now: str | None = str(NBF),
    device: str = DEV,
    extra: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    if data is not None:
        (env / "lic").write_bytes(data)
    cmd = [
        sys.executable, "-m", "licence_verify",
        "--file", str(env / "lic"), "--keys", str(env / "keys.json"),
        "--device-id", device, "--state", str(env / "state.json"),
    ]  # fmt: skip
    if now is not None:
        cmd += ["--now", now]
    proc = subprocess.run(
        cmd + (extra or []), capture_output=True, text=True,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")},
    )  # fmt: skip
    return proc


def reason(proc: subprocess.CompletedProcess[str]) -> str | None:
    assert proc.returncode in (0, 1)
    out = json.loads(proc.stdout)
    assert (proc.returncode == 0) == out["valid"]
    reason_code: str | None = out["reason"]
    return reason_code


def test_valid_and_active(env: Path) -> None:
    proc = run(env, licence())
    assert json.loads(proc.stdout) == {
        "valid": True, "reason": None, "lid": LID, "active": ["beta-sync", "export-pdf"],
    }  # fmt: skip
    proc = run(env, None, now=str(NBF + 604800))
    assert json.loads(proc.stdout)["active"] == ["export-pdf"]


def test_expired(env: Path) -> None:
    assert reason(run(env, licence(), now=str(EXP))) == "EXPIRED"


def test_not_yet_valid(env: Path) -> None:
    assert reason(run(env, licence(), now="5")) == "NOT_YET_VALID"


def test_wrong_device_and_no_clock(env: Path) -> None:
    assert reason(run(env, licence(), device="other")) == "WRONG_DEVICE"
    assert reason(run(env, licence(), now=None)) == "NO_CLOCK"


def test_rollback_and_state(env: Path) -> None:
    assert reason(run(env, licence(), now=str(EXP))) == "EXPIRED"
    assert json.loads((env / "state.json").read_text()) == {"last_seen": EXP}
    assert reason(run(env, licence(), now=str(NBF))) == "CLOCK_ROLLBACK"


def test_rejected_early_leaves_state(env: Path) -> None:
    assert reason(run(env, licence(), device="other")) == "WRONG_DEVICE"
    assert not (env / "state.json").exists()


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"x" * 65537, "TOO_LARGE"),
        (b"", "MALFORMED"),
        (b"a.b", "MALFORMED"),
        (licence() + b"\n", "MALFORMED"),
        (licence() + b"=", "MALFORMED"),
        (licence(header={"alg": "none", "kid": "k1", "typ": "licence+jws"}), "BAD_ALG"),
        (licence(header={"alg": "EdDSA", "kid": "k1", "typ": "licence+jws"}), "BAD_ALG"),
        (licence(header={"alg": "Ed25519", "kid": "k1", "typ": "JWT"}), "BAD_ALG"),
        (licence(header={"alg": "Ed25519", "kid": "zz", "typ": "licence+jws"}), "UNKNOWN_KEY"),
        (licence(header={"alg": "Ed25519", "kid": "k1"}), "MALFORMED"),
        (licence(header={"alg": 1, "kid": "k1", "typ": "licence+jws"}), "MALFORMED"),
        (licence(header={"alg": "Ed25519", "kid": "k 1", "typ": "licence+jws"}), "MALFORMED"),
        (licence(raw_payload=b"\xff"), "MALFORMED"),
        (licence(raw_payload=b'{"v":1,"v":1}'), "MALFORMED"),
        (licence(raw_payload=b'{"v":1.0}'), "MALFORMED"),
        (licence(raw_payload=b'{"v":' + b"9" * 5000 + b"}"), "MALFORMED"),
        (licence(raw_payload=b'{"v":2,"zzz":[1]}'), "UNSUPPORTED_VERSION"),
        (licence(raw_payload=b'{"v":2,"a":' + b"[" * 17 + b"]" * 17 + b"}"), "MALFORMED"),
        (licence(raw_payload=b'{"v":2,"a":' + b"[" * 15 + b"]" * 15 + b"}"), "UNSUPPORTED_VERSION"),
        (licence(raw_payload=b'{"v":2,"a":"\\ud800"}'), "MALFORMED"),
        (licence({"v": 1}), "MALFORMED"),
        (licence({"v": 0}), "UNSUPPORTED_VERSION"),
    ],
)  # fmt: skip
def test_rejections(env: Path, data: bytes, code: str) -> None:
    assert reason(run(env, data)) == code


def _payload(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {"v": 1, "lid": LID, "dev": DEV, "nbf": NBF, "exp": EXP, "ent": []}
    base.update(changes)
    return base


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        (_payload(extra=1), "MALFORMED"),
        (_payload(lid="short"), "MALFORMED"),
        (_payload(exp=NBF), "MALFORMED"),
        (_payload(nbf=-1), "MALFORMED"),
        (_payload(dev="bad dev"), "MALFORMED"),
        (_payload(ent=[{"name": "b"}, {"name": "a"}]), "MALFORMED"),
        (_payload(ent=[{"name": "a"}, {"name": "a"}]), "MALFORMED"),
        (_payload(ent=[{"name": "a", "nbf": 1}]), "MALFORMED"),
        (_payload(ent=[{"name": "a", "nbf": 5, "exp": 5}]), "MALFORMED"),
        (_payload(ent=[{"name": "a", "x": 5}]), "MALFORMED"),
        (_payload(ent=[{"name": str(i)} for i in range(65)]), "MALFORMED"),
        (_payload(ent=[{"name": "a", "nbf": 1, "exp": 2}]), "BAD_ENTITLEMENT_WINDOW"),
        (_payload(ent=[{"name": "a", "nbf": NBF, "exp": EXP + 1}]), "BAD_ENTITLEMENT_WINDOW"),
        (_payload(ent=[{"name": "a", "nbf": NBF, "exp": EXP}]), None),
    ],
)
def test_payload_rules(env: Path, payload: dict[str, object], code: str | None) -> None:
    assert reason(run(env, licence(payload))) == code


def test_any_flip_rejected(env: Path) -> None:
    data = licence()
    for i in range(len(data)):
        changed = bytearray(data)
        changed[i] ^= 0x01
        assert reason(run(env, bytes(changed))) is not None
        (env / "state.json").unlink(missing_ok=True)


@pytest.mark.parametrize(
    "content", [b"", b"[]", b'{"last_seen":-1}', b'{"last_seen":1,"x":1}', b'{"last_seen":1.0}']
)
def test_bad_state_is_usage_error(env: Path, content: bytes) -> None:
    (env / "state.json").write_bytes(content)
    proc = run(env, licence())
    assert proc.returncode == 2
    assert proc.stdout == ""


@pytest.mark.parametrize(
    "keys",
    [
        "{}", '{"keys":[]}', '{"keys":[{"kty":"OKP"}]}', "not json",
        json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k", "x": "AA"}]}),
        json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k", "x": "A" * 43,
                              "d": "A" * 43}]}),
    ],
)  # fmt: skip
def test_bad_keys_are_usage_errors(env: Path, keys: str) -> None:
    (env / "keys.json").write_text(keys)
    proc = run(env, licence())
    assert proc.returncode == 2
    assert proc.stdout == ""


def test_duplicate_kids_usage_error(env: Path) -> None:
    key = {"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": b64(PUB).decode()}
    (env / "keys.json").write_text(json.dumps({"keys": [key, key]}))
    assert run(env, licence()).returncode == 2


@pytest.mark.parametrize(
    "kwargs",
    [
        {"now": ""}, {"now": "-1"}, {"now": "01"}, {"now": "1.0"},
        {"now": "9007199254740992"}, {"device": "bad id"}, {"device": ""},
    ],
)  # fmt: skip
def test_bad_args(env: Path, kwargs: dict[str, str]) -> None:
    proc = run(env, licence(), **kwargs)  # type: ignore[arg-type]
    assert proc.returncode == 2
    assert proc.stdout == ""


def test_missing_file_and_unknown_option(env: Path) -> None:
    assert run(env, None).returncode == 2
    (env / "lic").write_bytes(licence())
    assert run(env, None, extra=["--bogus", "1"]).returncode == 2


def test_unsavable_state(env: Path) -> None:
    (env / "state.json").mkdir()
    proc = run(env, licence())
    assert proc.returncode == 2
    assert proc.stdout == ""


def test_usage_error_beats_result(env: Path) -> None:
    (env / "state.json").write_text("x")
    proc = run(env, b"x" * 70000)
    assert proc.returncode == 2
