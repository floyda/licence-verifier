import base64
import json
import os
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "out", "bin", "licence-verify")

KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=")


def pub():
    return b64(KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def licence(payload, header=None, raw_payload=None):
    header = header or {"alg": "Ed25519", "kid": "k1", "typ": "licence+jws"}
    h = b64(json.dumps(header, separators=(",", ":")).encode())
    p = b64(raw_payload if raw_payload is not None else json.dumps(payload, separators=(",", ":")).encode())
    si = h + b"." + p
    return si + b"." + b64(KEY.sign(si))


LID = b64(bytes(32)).decode()


def base(**kw):
    p = {"v": 1, "lid": LID, "dev": "d1", "nbf": 100, "exp": 200,
         "ent": [{"name": "a"}, {"name": "b", "nbf": 120, "exp": 150}]}
    p.update(kw)
    return p


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.p = lambda n: os.path.join(self.d.name, n)
        with open(self.p("keys"), "w") as f:
            json.dump({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": pub()}]}, f)

    def run_v(self, data, now="130", dev="d1", extra=()):
        with open(self.p("lic"), "wb") as f:
            f.write(data)
        cmd = [BIN, "--file", self.p("lic"), "--keys", self.p("keys"), "--device-id", dev,
               "--state", self.p("state")]
        if now is not None:
            cmd += ["--now", now]
        r = subprocess.run(cmd + list(extra), capture_output=True)
        return r.returncode, r.stdout, r.stderr

    def reason(self, data, **kw):
        rc, out, _ = self.run_v(data, **kw)
        j = json.loads(out)
        self.assertEqual(rc, 0 if j["valid"] else 1)
        return j

    def seen(self):
        with open(self.p("state")) as f:
            return json.load(f)["last_seen"]

    def test_active(self):
        j = self.reason(licence(base()), now="120")
        self.assertEqual(j, {"valid": True, "reason": None, "lid": LID, "active": ["a", "b"]})
        self.assertEqual(self.reason(licence(base()), now="149")["active"], ["a", "b"])
        self.assertEqual(self.reason(licence(base()), now="150")["active"], ["a"])
        self.assertEqual(self.reason(licence(base()), now="199")["active"], ["a"])

    def test_window(self):
        self.assertEqual(self.reason(licence(base()), now="200")["reason"], "EXPIRED")
        os.unlink(self.p("state"))
        self.assertEqual(self.reason(licence(base()), now="99")["reason"], "NOT_YET_VALID")
        self.assertTrue(self.reason(licence(base()), now="100")["valid"])

    def test_device_clock_rollback(self):
        self.assertEqual(self.reason(licence(base()), dev="x")["reason"], "WRONG_DEVICE")
        self.assertFalse(os.path.exists(self.p("state")))
        self.assertEqual(self.reason(licence(base()), now=None)["reason"], "NO_CLOCK")
        self.reason(licence(base()), now="150")
        self.assertEqual(self.seen(), 150)
        self.assertEqual(self.reason(licence(base()), now="140")["reason"], "CLOCK_ROLLBACK")
        self.assertEqual(self.seen(), 150)
        self.assertEqual(self.reason(licence(base()), now="150")["valid"], True)

    def test_last_seen_on_late_rejection(self):
        self.assertEqual(self.reason(licence(base()), now="500")["reason"], "EXPIRED")
        self.assertEqual(self.seen(), 500)
        self.assertEqual(self.reason(licence(base()), now="150")["reason"], "CLOCK_ROLLBACK")
        bad = base(ent=[{"name": "a", "nbf": 50, "exp": 150}])
        os.unlink(self.p("state"))
        self.assertEqual(self.reason(licence(bad), now="130")["reason"], "BAD_ENTITLEMENT_WINDOW")
        self.assertEqual(self.seen(), 130)

    def test_early_rejections_leave_state(self):
        self.reason(licence(base()), now="150")
        d = licence(base())
        self.assertEqual(self.reason(d[:-2] + b"AA", now="160")["reason"], "BAD_SIGNATURE")
        self.assertEqual(self.reason(licence(base(), header={"alg": "Ed25519", "kid": "zz", "typ": "licence+jws"}), now="160")["reason"], "UNKNOWN_KEY")
        self.assertEqual(self.seen(), 150)

    def test_malformed_and_limits(self):
        self.assertEqual(self.reason(licence(base()) + b"\n")["reason"], "MALFORMED")
        self.assertEqual(self.reason(b"x" * 70000)["reason"], "TOO_LARGE")
        self.assertEqual(self.reason(b"")["reason"], "MALFORMED")
        self.assertEqual(self.reason(licence(base(v=2)))["reason"], "UNSUPPORTED_VERSION")
        self.assertEqual(self.reason(licence(None, raw_payload=b'{"v":1,"v":1}'))["reason"], "MALFORMED")
        self.assertEqual(self.reason(licence(base(extra=1)))["reason"], "MALFORMED")
        self.assertEqual(self.reason(licence(base(ent=[{"name": "b"}, {"name": "a"}])))["reason"], "MALFORMED")
        self.assertEqual(self.reason(licence(None, raw_payload=b'{"v":1.0}'))["reason"], "MALFORMED")
        deep = b'{"v":2,"x":' + b"[" * 20 + b"]" * 20 + b"}"
        self.assertEqual(self.reason(licence(None, raw_payload=deep))["reason"], "MALFORMED")
        hdr = {"alg": "none", "kid": "k1", "typ": "licence+jws"}
        self.assertEqual(self.reason(licence(base(), header=hdr))["reason"], "BAD_ALG")

    def test_usage(self):
        for kw in ({"now": ""}, {"now": "01"}, {"now": "-1"}, {"now": "9007199254740992"}, {"dev": "bad id"}):
            rc, out, err = self.run_v(licence(base()), **kw)
            self.assertEqual((rc, out), (2, b""), kw)
        with open(self.p("state"), "w") as f:
            f.write("")
        rc, out, _ = self.run_v(licence(base()))
        self.assertEqual((rc, out), (2, b""))
        os.unlink(self.p("state"))
        rc, out, _ = self.run_v(licence(base()), extra=["--bogus", "1"])
        self.assertEqual((rc, out), (2, b""))

    def test_unwritable_state(self):
        os.mkdir(self.p("sub"))
        cmd = [BIN, "--file", "/dev/null", "--keys", self.p("keys"), "--device-id", "d1",
               "--state", self.p("nodir/state"), "--now", "1"]
        r = subprocess.run(cmd, capture_output=True)
        self.assertEqual((r.returncode, r.stdout), (2, b""))

    def test_appendix_a(self):
        with open(self.p("keys"), "w") as f:
            f.write('{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"rfc8032-test1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}')
        data = (b"eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoicmZjODAzMi10ZXN0MSIsInR5cCI6ImxpY2VuY2UrandzIn0."
                b"eyJkZXYiOiJkZXZpY2UtMDAwMSIsImVudCI6W3siZXhwIjoxNzY3ODMwNDAwLCJuYW1lIjoiYmV0YS1zeW5jIiwibmJmIjoxNzY3MjI1NjAwfSx7Im5hbWUiOiJleHBvcnQtcGRmIn1dLCJleHAiOjE3Njk5MDQwMDAsImxpZCI6IjM1bWdiWjVHZmJPdmNfSmJGVW5kcFdEbWx3Q3BvaDF4bFdwOU1vZENtdDAiLCJuYmYiOjE3NjcyMjU2MDAsInYiOjF9."
                b"IailDh78OE1XqlMLTA7FCqvQ-aknsV1_3TJMlqWYp9f2NCb7R00If3GjXtaE8aIepPO8hxQxZoDMWHqXq0DNBQ")
        j = self.reason(data, now="1767830400", dev="device-0001")
        self.assertEqual(j["active"], ["export-pdf"])
        self.assertEqual(self.reason(data, now="1769904000", dev="device-0001")["reason"], "EXPIRED")


if __name__ == "__main__":
    unittest.main()
