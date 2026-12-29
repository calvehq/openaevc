// Scenario M (rev 2, plan §16.5), TypeScript: Scenario A's flow plus chunked upload, receipts and a
// constrained grant, against the daemon prepared by bins/openaevcd/tests/scenario_m.rs. Prints one
// line `M-RESULT <json>`; the driver requires every SDK's line to agree (modulo IDs and time).
import { Client, ProtocolError, Session, SigningKey, upload, digestOf } from "../src/index.ts";

const E = process.env as Record<string, string>;
const [host, port] = E.OPENAEVC_ENDPOINT.split(":");
const endpoint = { host, port: Number(port) };
const lang = E.OPENAEVC_M_LANG;
const ns = E.OPENAEVC_M_NAMESPACE;
const rootKey = SigningKey.fromHex(E.OPENAEVC_M_ROOT_SEED);
const rootS = new Session(rootKey, E.OPENAEVC_M_ROOT_ID, ns);
const root = new Client(endpoint, rootS);
const worker = new Client(endpoint, new Session(SigningKey.fromHex(E.OPENAEVC_M_WORKER_SEED), E.OPENAEVC_M_WORKER_ID, ns));
await root.negotiate();
await worker.negotiate();
const out: Record<string, unknown> = { lang };

// 1. The shared, fully fixed constrained grant: byte-identical in every SDK.
const fixed = rootS.signGrant(JSON.parse(E.OPENAEVC_M_FIXED_GRANT)) as any;
out.grant_signature = fixed.signature;
out.grant_digest = digestOf(fixed);

// 2. Chunked upload of the shared deterministic content.
const blob = Uint8Array.from({ length: 2 * 65536 + 5 }, (_, i) => (i * 7 + 3) % 256);
out.manifest = await upload(root, (o, n) => blob.subarray(o, o + n), blob.length, 65536);

// 3. Scenario A's flow with a worker constrained to its own pack.
const states: string[] = [];
const cmd = async (c: Client, body: any) => {
  const r = await c.command(body);
  states.push(r.result.state ?? "-");
  return r;
};
const pack = (await cmd(root, { type: "CreateChangePack", spec: {} })).result.id;
const grant = { ...JSON.parse(E.OPENAEVC_M_GRANT_TEMPLATE), constraints: { "aevc.packs": [pack] } };
await cmd(root, { type: "IssueCapabilityGrant", grant: rootS.signGrant(grant) });
const wu = (await cmd(root, { type: "AddWorkUnit", pack, expected_generation: 1, kind: "org.openaevc.scenario.task" })).result.id;
const request = { ...JSON.parse(E.OPENAEVC_M_EXECUTION_TEMPLATE), pack, expected_generation: 2, work_unit: wu, idempotency_key: `m-${lang}` };
const lease = (await cmd(worker, { type: "StartExecution", request })).result.lease;
const hb = { type: "HeartbeatExecution", execution: lease.execution, lease: lease.id, generation: lease.generation };
await cmd(worker, hb);
const effect = { kind: "kv.set", target: { kind: "kv.entry", locator: `m/${lang}`, extension: "org.openaevc.reference.kv" }, payload: { value: lang } };
const submit = { type: "SubmitEffectProposal", execution: lease.execution, lease: lease.id, effect, idempotency_key: "m-1" };
const first = await cmd(worker, submit);
const again = await cmd(worker, submit);
if (first.result.id !== again.result.id) throw new Error("a keyed retry admitted twice");
await cmd(worker, hb);
await cmd(worker, { type: "CompleteExecution", execution: lease.execution, lease: lease.id });
await cmd(root, { type: "SealChangePack", pack, expected_generation: 2 });
await cmd(worker, { type: "RunVerification", pack, generation: 2, verifier: "kv.expect", config: { key: `m/${lang}`, value: lang }, evidence: [] });
await cmd(root, { type: "RefreshQualification", pack, generation: 2 });
const promoted = await cmd(root, { type: "PromoteChangePack", pack, generation: 2 });
out.states = states;
try {
  await worker.command({ type: "StartExecution", request: { ...request, pack: E.OPENAEVC_M_OTHER_PACK, idempotency_key: `m-${lang}-other` } });
  out.other_pack = "ACCEPTED";
} catch (e) {
  if (!(e instanceof ProtocolError)) throw e;
  out.other_pack = e.code;
}
const events = (await root.query({ type: "ListEvents", after: 0, kinds: [] })) as any[];
out.events = events.filter((e) => (e.subjects ?? []).includes(pack)).map((e) => e.kind);

// 4. Receipts by digest.
const r = (await root.query({ type: "GetReceipt", digest: promoted.receipt })) as any;
out.receipt_keys = Object.keys(r.envelope.body).sort();
out.receipt_matches = r.digest === promoted.receipt;

// 5. Unsupported capabilities are reported, never silently granted; an unknown one is refused.
const side = new Client(endpoint, new Session(rootKey, E.OPENAEVC_M_SIDE_ROOT_ID, E.OPENAEVC_M_SIDE_NAMESPACE));
await side.negotiate();
await side.registerExtension(E.OPENAEVC_M_UNSUPPORTED_ENTRYPOINT, E.OPENAEVC_M_UNSUPPORTED_DIGEST,
  ["resource.read", "resource.write", "network.connect", "secret.read"], { approveUnconfined: true });
const ext = ((await side.query({ type: "ListExtensions" })) as any[]).filter((x) => (x.unsupported_host_capabilities ?? []).length);
out.unsupported = ext.length ? [...ext[0].unsupported_host_capabilities].sort() : null;
out.granted = ext.length ? [...ext[0].granted_host_capabilities].sort() : null;
try {
  await side.registerExtension(E.OPENAEVC_M_UNSUPPORTED_ENTRYPOINT, E.OPENAEVC_M_UNSUPPORTED_DIGEST, ["teleport.now"], { approveUnconfined: true });
  out.unknown_capability = "ACCEPTED";
} catch (e) {
  if (!(e instanceof ProtocolError)) throw e;
  out.unknown_capability = e.code;
}
const sorted = (v: any): any =>
  Array.isArray(v) ? v.map(sorted) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v;
console.log("M-RESULT " + JSON.stringify(sorted(out)));
