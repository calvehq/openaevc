"""MA-28: a complete workflow of the frozen v0.1.0 Python SDK (imported from the v0.1.0 release
tree, unchanged) against a v0.2 daemon, using only v0.1-compatible artifacts and operations.

Part 1 is the whole lifecycle with the frozen v0.1.0 `reference-null` artifact (contract 0.1, no
host-call transcript, no facts): namespace, registration, provider, pack, execution, effect,
seal, policy, verification, qualification, promotion, Baseline, events and errors. Every object a
v0.1 client can represent is fetched, re-hashed and decoded by the frozen client and must be
stamped 0.1.0. Objects that always carry v0.2 security provenance (the verification result's
invocation provenance, D4; the host-attached evidence's `origin`, ADR 0023) are refused
explicitly, never served stripped or re-stamped.

Part 2 drives the contract-0.2 reference-kv through the same frozen client: its effect records
`provenance.host_call_transcript` (D4), so the sealed candidate is a 0.2 object and reading it
at 0.1 is refused explicitly (AEVC-VER-0007).

Environment: OPENAEVC_V010_PYTHON_SDK, OPENAEVC_ENDPOINT, OPENAEVC_ADMIN_KEY,
OPENAEVC_NULL_ENTRYPOINT, OPENAEVC_NULL_DIGEST (the frozen v0.1.0 reference-null),
OPENAEVC_KV_ENTRYPOINT, OPENAEVC_KV_DIGEST (this tree's contract-0.2 reference-kv).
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

assert pathlib.Path(frozen.__file__).resolve().is_relative_to(
    pathlib.Path(os.environ["OPENAEVC_V010_PYTHON_SDK"]).resolve()
), "the frozen v0.1.0 SDK must be the one imported"
assert frozen.PROTOCOL_VERSION == "0.1.0", frozen.PROTOCOL_VERSION


def check(name, cond, detail=""):
    print(("ok   " if cond else "FAIL ") + name + (f": {detail}" if detail else ""))
    if not cond:
        sys.exit(1)


def refused(name, code, f, text=None):
    try:
        f()
    except ProtocolError as e:
        msg = str(e.detail)
        check(name, e.code == code and (text is None or text in msg), f"{e.code} {msg}")
        return e
    check(name, False, f"expected {code}, the call succeeded")


def v01_object(name, digest, kind):
    """Fetched by the frozen client, re-hashed and decoded: a 0.1.0 object of `kind`."""
    data = c.get_object(digest)
    check(f"{name}: digest is sha256 of the bytes", "sha256:" + hashlib.sha256(data).hexdigest() == digest)
    obj = decode(data)
    check(f"{name}: kind {kind}", obj.get("kind") == kind, str(obj.get("kind")))
    check(f"{name}: stamped 0.1.0", obj.get("protocol_version") == "0.1.0", str(obj.get("protocol_version")))
    return obj


UNREPRESENTABLE = "cannot be represented under protocol 0.1.0"
endpoint = os.environ["OPENAEVC_ENDPOINT"]
admin = json.loads(pathlib.Path(os.environ["OPENAEVC_ADMIN_KEY"]).read_text())
a = Client(endpoint, Session(SigningKey.from_hex(admin["seed"]), admin["id"]))
check("negotiate selects 0.1.0", a.negotiate() == "0.1.0")
root = SigningKey.generate()
ns, roots = a.create_namespace([{"kind": "KEY", "public_key": root.public_key}])
c = Client(endpoint, Session(root, roots[0], ns))

# --- Part 1: the complete lifecycle with the frozen contract-0.1 reference-null -------------
c.register_extension(os.environ["OPENAEVC_NULL_ENTRYPOINT"], os.environ["OPENAEVC_NULL_DIGEST"])
exts = {e["id"]: e for e in c.query({"type": "ListExtensions"})}
check("frozen reference-null registered", "org.openaevc.reference.null" in exts, str(list(exts)))
c.register_provider({
    "id": "org.example.v01-provider", "version": "1.0.0", "worker_kinds": ["org.example.worker"],
    "harnesses": ["org.example.harness"], "cancellation": True, "resumable": False, "heartbeat": True,
    "principal": roots[0],
})
policy = c.command({"type": "RegisterPolicy", "mandatory": True, "document": {
    "name": "org.example.v01-gate",
    "rules": [{"id": "null-pass", "expr": {"verifier": {"kind": "null.pass", "status": "PASS"}}}],
}})
check("mandatory policy registered", bool(policy["result"].get("digest")), str(policy["result"]))
pack = c.create_change_pack()
wu = c.add_work_unit(pack, 1, "org.example.task")
lease = c.start_execution({
    "pack": pack, "expected_generation": 2, "work_unit": wu, "provider": "org.example.v01-provider",
    "harness": "org.example.harness", "allowed_resources": [{"kind": "null.item"}],
    "allowed_effects": ["null.noop"], "timeout_ms": 60000, "max_attempts": 1, "idempotency_key": "v01-flow",
})
c.heartbeat(lease)
effect = {"kind": "null.noop", "target": {"kind": "null.item", "locator": "x", "extension": "org.openaevc.reference.null"},
          "payload": {}}
check("effect applied", c.submit_effect(lease, effect))
c.complete_execution(lease)
candidate = c.seal(pack, 2)
v01_object("candidate", candidate, "candidate")
refused("promotion before qualification", "NOT_QUALIFIED", lambda: c.promote(pack, 2))
verification = c.run_verification(pack, 2, "null.pass", {})
check("verification PASS", verification["result"]["state"] == "PASS", str(verification["result"]))
qual = c.refresh_qualification(pack, 2)
check("qualified", qual["result"]["state"] == "QUALIFIED", str(qual["result"]))
promoted = c.promote(pack, 2)
v01_object("promoted pack", promoted, "promoted_pack")
members, baseline = c.create_baseline([promoted])
check("baseline valid", c.query({"type": "ValidateBaseline", "digest": baseline})["valid"])
v01_object("baseline", baseline, "baseline")
for e in c.events(kinds=["changepack.promoted"]):
    check("promotion event", e["body"]["pack"] == pack, str(e["body"]))
    break
refused("a promoted pack is immutable", "IMMUTABLE_OBJECT", lambda: c.seal(pack, 2))
# Security provenance is never stripped to make an object fit 0.1 (ADR 0033 §6).
result = verification["result"].get("digest")
check("the verification result has a digest", bool(result), str(verification["result"]))
refused("verification result (invocation provenance) refused explicitly", "PROTOCOL_VERSION_UNSUPPORTED",
        lambda: c.get_object(result), UNREPRESENTABLE)
print(f"v0.1 python workflow part 1 ok {promoted}")

# --- Part 2: a contract-0.2 artifact's candidate is a 0.2 object --------------------------
c.register_extension(os.environ["OPENAEVC_KV_ENTRYPOINT"], os.environ["OPENAEVC_KV_DIGEST"])
pack2 = c.create_change_pack()
wu2 = c.add_work_unit(pack2, 1, "org.example.task")
lease2 = c.start_execution({
    "pack": pack2, "expected_generation": 2, "work_unit": wu2, "provider": "org.example.v01-provider",
    "harness": "org.example.harness", "allowed_resources": [{"kind": "kv.entry"}],
    "allowed_effects": ["kv.set"], "timeout_ms": 60000, "max_attempts": 1, "idempotency_key": "v01-kv",
})
check("kv effect applied", c.submit_effect(lease2, {
    "kind": "kv.set", "target": {"kind": "kv.entry", "locator": "k", "extension": "org.openaevc.reference.kv"},
    "payload": {"value": "v"}}))
c.complete_execution(lease2)
cand2 = c.seal(pack2, 2)
refused("0.2 candidate (host-call transcript) refused explicitly", "PROTOCOL_VERSION_UNSUPPORTED",
        lambda: c.get_object(cand2), UNREPRESENTABLE)
print("v0.1 python workflow ok")
