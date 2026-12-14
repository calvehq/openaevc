"""Scenario M (rev 2, plan §16.5), Python: Scenario A's flow plus chunked upload, receipts and a
constrained grant, against the daemon prepared by bins/openaevcd/tests/scenario_m.rs. Prints one
line `M-RESULT <json>`; the driver requires every SDK's line to agree (modulo IDs and time).

Environment (set by the driver): OPENAEVC_ENDPOINT, OPENAEVC_M_* (see scenario_m.rs).
"""
import json
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from openaevc import Client, ProtocolError, Session, SigningKey, chunked  # noqa: E402
from openaevc.crypto import digest_of  # noqa: E402

E = os.environ
endpoint = E["OPENAEVC_ENDPOINT"]
lang = E["OPENAEVC_M_LANG"]
ns = E["OPENAEVC_M_NAMESPACE"]
root_key = SigningKey.from_hex(E["OPENAEVC_M_ROOT_SEED"])
worker_key = SigningKey.from_hex(E["OPENAEVC_M_WORKER_SEED"])
root_id, worker_id = E["OPENAEVC_M_ROOT_ID"], E["OPENAEVC_M_WORKER_ID"]
root_s = Session(root_key, root_id, ns)
root = Client(endpoint, root_s)
worker = Client(endpoint, Session(worker_key, worker_id, ns))
root.negotiate()
worker.negotiate()
out = {"lang": lang}

# 1. The shared, fully fixed constrained grant: byte-identical in every SDK.
fixed = root_s.sign_grant(json.loads(E["OPENAEVC_M_FIXED_GRANT"]))
out["grant_signature"] = fixed["signature"]
out["grant_digest"] = digest_of(fixed)

# 2. Chunked upload of the shared deterministic content (same manifest in every SDK).
blob = bytes((i * 7 + 3) % 256 for i in range(2 * 65536 + 5))
# A closed file in a temporary directory: Windows cannot reopen an open NamedTemporaryFile.
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "blob")
    with open(path, "wb") as f:
        f.write(blob)
    out["manifest"] = chunked.upload_file(root, path, chunk_size=65536)

# 3. Scenario A's flow with a worker constrained to its own pack.
states = []


def cmd(c, body):
    r = c.command(body)
    states.append(r["result"].get("state", "-"))
    return r


pack = cmd(root, {"type": "CreateChangePack", "spec": {}})["result"]["id"]
grant = dict(json.loads(E["OPENAEVC_M_GRANT_TEMPLATE"]))
grant["constraints"] = {"aevc.packs": [pack]}
cmd(root, {"type": "IssueCapabilityGrant", "grant": root_s.sign_grant(grant)})
wu = cmd(root, {"type": "AddWorkUnit", "pack": pack, "expected_generation": 1, "kind": "org.openaevc.scenario.task"})["result"]["id"]
request = json.loads(E["OPENAEVC_M_EXECUTION_TEMPLATE"])
request.update({"pack": pack, "expected_generation": 2, "work_unit": wu, "idempotency_key": f"m-{lang}"})
lease = cmd(worker, {"type": "StartExecution", "request": request})["result"]["lease"]
hb = {"type": "HeartbeatExecution", "execution": lease["execution"], "lease": lease["id"], "generation": lease["generation"]}
cmd(worker, hb)
effect = {"kind": "kv.set", "target": {"kind": "kv.entry", "locator": f"m/{lang}", "extension": "org.openaevc.reference.kv"}, "payload": {"value": lang}}
submit = {"type": "SubmitEffectProposal", "execution": lease["execution"], "lease": lease["id"], "effect": effect, "idempotency_key": "m-1"}
first = cmd(worker, submit)
again = cmd(worker, submit)
assert first["result"]["id"] == again["result"]["id"], "a keyed retry admitted twice"
cmd(worker, hb)
cmd(worker, {"type": "CompleteExecution", "execution": lease["execution"], "lease": lease["id"]})
cmd(root, {"type": "SealChangePack", "pack": pack, "expected_generation": 2})
cmd(worker, {"type": "RunVerification", "pack": pack, "generation": 2, "verifier": "kv.expect", "config": {"key": f"m/{lang}", "value": lang}, "evidence": []})
cmd(root, {"type": "RefreshQualification", "pack": pack, "generation": 2})
promoted = cmd(root, {"type": "PromoteChangePack", "pack": pack, "generation": 2})
out["states"] = states
try:
    worker.command({"type": "StartExecution", "request": dict(request, pack=E["OPENAEVC_M_OTHER_PACK"], idempotency_key=f"m-{lang}-other")})
    out["other_pack"] = "ACCEPTED"
except ProtocolError as e:
    out["other_pack"] = e.code
events = root.query({"type": "ListEvents", "after": 0, "kinds": []})
out["events"] = [e["kind"] for e in events if pack in e.get("subjects", [])]

# 4. Receipts by digest.
r = root.query({"type": "GetReceipt", "digest": promoted["receipt"]})
out["receipt_keys"] = sorted(r["envelope"]["body"].keys())
out["receipt_matches"] = r.get("digest") == promoted["receipt"]

# 5. Unsupported capabilities are reported, never silently granted; an unknown one is refused.
side = Client(endpoint, Session(root_key, E["OPENAEVC_M_SIDE_ROOT_ID"], E["OPENAEVC_M_SIDE_NAMESPACE"]))
side.register_extension(E["OPENAEVC_M_UNSUPPORTED_ENTRYPOINT"], E["OPENAEVC_M_UNSUPPORTED_DIGEST"],
                        approved=("resource.read", "resource.write", "network.connect", "secret.read"), approve_unconfined=True)
ext = [x for x in side.query({"type": "ListExtensions"}) if x.get("unsupported_host_capabilities")]
out["unsupported"] = sorted(ext[0].get("unsupported_host_capabilities", [])) if ext else None
out["granted"] = sorted(ext[0].get("granted_host_capabilities", [])) if ext else None
try:
    side.register_extension(E["OPENAEVC_M_UNSUPPORTED_ENTRYPOINT"], E["OPENAEVC_M_UNSUPPORTED_DIGEST"], approved=("teleport.now",), approve_unconfined=True)
    out["unknown_capability"] = "ACCEPTED"
except ProtocolError as e:
    out["unknown_capability"] = e.code
print("M-RESULT " + json.dumps(out, sort_keys=True))
