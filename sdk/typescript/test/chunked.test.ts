// Chunked upload/download helpers: cross-SDK golden manifest and a streamed round trip.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decode, encode } from "../src/canonical.ts";
import { b64url, fromB64url, sha256 } from "../src/crypto.ts";
import { plan, upload, download, type ChunkClient } from "../src/chunked.ts";

const golden = JSON.parse(readFileSync(new URL("../../../fixtures/canonical/chunked.json", import.meta.url), "utf8"));
const content = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 7 + 3) % 256);

test("the manifest matches the Rust builder", async () => {
  const data = content(golden.total_length);
  const m = await plan(golden.namespace, golden.creator, (o, n) => data.subarray(o, o + n), golden.total_length, golden.chunk_size, golden.media_type);
  assert.deepEqual(m.chunks, golden.chunks);
  assert.equal(m.digest, golden.manifest);
});

function fakeRuntime(page = 2) {
  const objects = new Map<string, Uint8Array>();
  const manifest = (d: string) => (decode(objects.get(d)!) as any).body;
  const client: ChunkClient = {
    session: { namespace: "ns_agaqaaaaaaaaaaaaaaaaaaaaaa", principal: "pri_agaqaaaaaaaaaaaaaaaaaaaaaa" },
    async command(b: any) {
      if (b.type === "BeginUpload") { objects.set(b.manifest.digest, fromB64url(b.manifest.bytes)); return { result: { state: "STAGING" } }; }
      if (b.type === "PutStagedChunk") { const d = fromB64url(b.bytes); objects.set(sha256(d), d); return { result: {} }; }
      if (b.type === "FinalizeUpload") return { result: { state: "FINALIZED" } };
      throw new Error(b.type);
    },
    async query(b: any) {
      const m = manifest(b.manifest);
      if (b.type === "GetUpload") return { missing: m.chunks.flatMap((c: string, i: number) => (objects.has(c) ? [] : [i])), next: null };
      const start = (b.after ?? -1) + 1;
      const idx = [...Array(Math.max(0, Math.min(page, m.chunks.length - start))).keys()].map((k) => start + k);
      return {
        content_digest: m.content_digest,
        chunks: idx.map((i) => ({ index: i, digest: m.chunks[i], length: Math.min(m.chunk_size, m.total_length - i * m.chunk_size) })),
        next: idx.length && idx[idx.length - 1] + 1 < m.chunks.length ? idx[idx.length - 1] : null,
      };
    },
    async getObject(d: string) { return objects.get(d)!; },
  };
  return { client, objects, manifest };
}

test("upload then download streams and verifies", async () => {
  const data = content(3 * 65536 + 11);
  const { client } = fakeRuntime();
  const m = await upload(client, (o, n) => data.subarray(o, o + n), data.length, 65536);
  const parts: Uint8Array[] = [];
  assert.equal(await download(client, m, (b) => { parts.push(b); }), sha256(data));
  assert.deepEqual(Buffer.concat(parts), Buffer.from(data));
});

test("a corrupted chunk is refused", async () => {
  const data = content(2 * 65536);
  const { client, objects, manifest } = fakeRuntime();
  const m = await upload(client, (o, n) => data.subarray(o, o + n), data.length, 65536);
  const first = manifest(m).chunks[0];
  const env = decode(objects.get(first)!) as any;
  env.body.data = b64url(new Uint8Array(65536).fill(120));
  objects.set(first, encode(env));
  await assert.rejects(download(client, m, () => {}));
});

test("an out-of-range missing index is refused", async () => {
  const data = content(65536);
  const { client } = fakeRuntime();
  client.query = async () => ({ missing: [99], next: null });
  await assert.rejects(upload(client, (o, n) => data.subarray(o, o + n), data.length, 65536));
});
