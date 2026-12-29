"""MA-28: the frozen v0.1.0 Python SDK (imported from the v0.1.0 release tree, unchanged)
against a v0.2 daemon. Checks negotiation, out-of-range version rejection, unsupported host
capabilities, error semantics and object identity. Prints one line per check; exits non-zero on
the first unexpected result.

Environment: OPENAEVC_V010_PYTHON_SDK (the frozen sdk/python directory), OPENAEVC_ENDPOINT,
OPENAEVC_ADMIN_KEY, OPENAEVC_KV_ENTRYPOINT, OPENAEVC_KV_DIGEST,
OPENAEVC_WANTS_UNSUPPORTED_ENTRYPOINT, OPENAEVC_WANTS_UNSUPPORTED_DIGEST.
"""
import hashlib
import json
import os
import pathlib
import sys

sys.path.insert(0, os.environ["OPENAEVC_V010_PYTHON_SDK"])
import openaevc.client as frozen  # noqa: E402
from openaevc import Client, ProtocolError, Session, SigningKey  # noqa: E402
from openaevc.canonical import decode  # noqa: E402
from openaevc.ids import new_id  # noqa: E402

assert pathlib.Path(frozen.__file__).resolve().is_relative_to(
    pathlib.Path(os.environ["OPENAEVC_V010_PYTHON_SDK"]).resolve()
), "the frozen v0.1.0 SDK must be the one imported"
assert frozen.PROTOCOL_VERSION == "0.1.0", frozen.PROTOCOL_VERSION


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (f": {detail}" if detail else ""))
    if not cond:
        sys.exit(1)


def refused(name, code, f):
    try:
        f()
    except ProtocolError as e:
        check(name, e.code == code and e.retryable is False, f"{e.code} {e.detail}")
        return e
    check(name, False, f"expected {code}, the call succeeded")


ver = lambda s: tuple(map(int, s.split(".")))  # noqa: E731
endpoint = os.environ["OPENAEVC_ENDPOINT"]
admin = json.loads(pathlib.Path(os.environ["OPENAEVC_ADMIN_KEY"]).read_text())
a = Client(endpoint, Session(SigningKey.from_hex(admin["seed"]), admin["id"]))

# Negotiation (AEVC-VER-0001..0003): the daemon's range contains 0.1.0, and the frozen client
# negotiates 0.1.0.
info = a.info()
lo, hi = info["protocol"]["min"], info["protocol"]["max"]
print(f"info protocol {lo}..{hi} contract {info.get('contract')}")
check("negotiate selects 0.1.0", a.negotiate() == "0.1.0")
check("advertised range contains 0.1.0", ver(lo) <= (0, 1, 0) <= ver(hi), f"{lo}..{hi}")

# A request outside the daemon's range, from the frozen envelope code (AEVC-VER-0002).
root = SigningKey.generate()
roots_arg = [{"kind": "KEY", "public_key": root.public_key}]
frozen.PROTOCOL_VERSION = "9.0.0"
try:
    refused("out-of-range protocol_version", "PROTOCOL_VERSION_UNSUPPORTED",
            lambda: a.create_namespace(roots_arg))
finally:
    frozen.PROTOCOL_VERSION = "0.1.0"

ns, roots = a.create_namespace(roots_arg)
c = Client(endpoint, Session(root, roots[0], ns))

# Host capabilities the host implements no call for are reported, never granted (AEVC-EXT-0009):
# a fixture whose manifest requests them, registered by the frozen client approving them all.
c.register_extension(os.environ["OPENAEVC_KV_ENTRYPOINT"], os.environ["OPENAEVC_KV_DIGEST"])
c.register_extension(os.environ["OPENAEVC_WANTS_UNSUPPORTED_ENTRYPOINT"],
                     os.environ["OPENAEVC_WANTS_UNSUPPORTED_DIGEST"],
                     approved=("resource.read", "resource.write", "network.connect", "secret.read"))
exts = {e["id"]: e for e in c.query({"type": "ListExtensions"})}
w = exts["org.openaevc.conformance.wants-unsupported"]
unsupported = {"resource.write", "network.connect", "secret.read"}
check("unimplemented capabilities reported", set(w["unsupported_host_capabilities"]) == unsupported, str(w))
check("unimplemented capabilities never granted", not unsupported & set(w["granted_host_capabilities"]), str(w))

# Error semantics: codes, retryability and the frozen error decoding.
pack = c.create_change_pack()
refused("stale generation", "STALE_GENERATION", lambda: c.seal(pack, 7))
refused("unknown pack", "NOT_FOUND", lambda: c.get_change_pack(new_id("cpk")))
refused("unknown command", "INVALID_ARGUMENT", lambda: c.command({"type": "NoSuchCommand"}))
stranger = SigningKey.generate()
sid = c.register_principal({"kind": "KEY", "public_key": stranger.public_key})
refused("default deny", "FORBIDDEN",
        lambda: Client(endpoint, Session(stranger, sid, ns)).create_change_pack())

# Object identity: the candidate the v0.2 runtime created is fetched, re-hashed and decoded by
# the frozen client; its digest is the SHA-256 of the canonical bytes served.
candidate = c.seal(pack, 1)
data = c.get_object(candidate)
check("object digest is sha256 of its bytes", "sha256:" + hashlib.sha256(data).hexdigest() == candidate)
obj = decode(data)
check("frozen decoder reads the candidate", obj.get("kind") == "candidate", str(obj.get("kind")))
check("object is stamped 0.1.0", obj.get("protocol_version") == "0.1.0", str(obj.get("protocol_version")))
refused("sealed pack is immutable to seal", "INVALID_TRANSITION", lambda: c.seal(pack, 1))
print("v0.1 python matrix ok")
