// Large content as `blob` chunks plus a `blob_manifest` (AEVC-XCH-0005..0009), bounded memory.
// Upload reads the source twice (hash pass, then staging), holding at most one chunk; download
// fetches the manifest by its digest and verifies every chunk and the content digest against it.
import { createHash } from "node:crypto";
import { encode, decode, prune, type Json } from "./canonical.ts";
import { b64url, fromB64url, sha256 } from "./crypto.ts";
import { PROTOCOL_VERSION } from "./generated.ts";

/** Client-built objects carry this sequence so every SDK builds identical bytes. */
export const CREATED_SEQ = 0;
export const DEFAULT_CHUNK_SIZE = 1 << 20;

/** `readAt(offset, length)` returns exactly those bytes of the source. */
export type ReadAt = (offset: number, length: number) => Promise<Uint8Array> | Uint8Array;

/** An object's protocol_version follows its content (AEVC-VER-0005): `blob` is a protocol 0.1 kind, `blob_manifest` was added in 0.2. */
const KIND_VERSION: Record<string, string> = { blob: "0.1.0", blob_manifest: "0.2.0" };

function object(namespace: string, creator: string, kind: string, body: Json): { digest: string; bytes: Uint8Array } {
  const env = prune({ kind, protocol_version: KIND_VERSION[kind], namespace, created_seq: CREATED_SEQ, creator, body: prune(body) });
  const bytes = encode(env);
  return { digest: sha256(bytes), bytes };
}

export function blobObject(namespace: string, creator: string, data: Uint8Array, mediaType = "application/octet-stream") {
  return object(namespace, creator, "blob", { media_type: mediaType, data: b64url(data) });
}

export async function plan(namespace: string, creator: string, readAt: ReadAt, totalLength: number,
                           chunkSize = DEFAULT_CHUNK_SIZE, mediaType?: string) {
  if (totalLength <= 0) throw new Error("content must be at least one byte");
  const content = createHash("sha256");
  const chunks: string[] = [];
  for (let off = 0; off < totalLength; off += chunkSize) {
    const part = await readAt(off, Math.min(chunkSize, totalLength - off));
    content.update(part);
    chunks.push(blobObject(namespace, creator, part).digest);
  }
  const body: { [k: string]: Json } = {
    total_length: totalLength, chunk_size: chunkSize, chunks,
    content_digest: "sha256:" + content.digest("hex"),
  };
  if (mediaType !== undefined) body.media_type = mediaType;
  const manifest = object(namespace, creator, "blob_manifest", body);
  return { ...manifest, chunks };
}

/** The client surface the helpers need (the SDK `Client` satisfies it). */
export interface ChunkClient {
  session: { namespace?: string; principal: string };
  command(body: Json): Promise<any>;
  query(body: Json): Promise<any>;
  getObject(digest: string): Promise<Uint8Array>;
}

/** Stages and finalizes content through a private staging session; returns the manifest digest. */
export async function upload(client: ChunkClient, readAt: ReadAt, totalLength: number,
                             chunkSize = DEFAULT_CHUNK_SIZE, mediaType?: string): Promise<string> {
  const ns = client.session.namespace!, creator = client.session.principal;
  const m = await plan(ns, creator, readAt, totalLength, chunkSize, mediaType);
  const begun = await client.command({ type: "BeginUpload", manifest: { digest: m.digest, bytes: b64url(m.bytes) } });
  if (begun?.result?.state === "FINALIZED") return m.digest;
  let after: number | null = null;
  for (;;) {
    const page = await client.query(prune({ type: "GetUpload", manifest: m.digest, after }));
    for (const i of page.missing as number[]) {
      if (!Number.isInteger(i) || i < 0 || i >= Math.ceil(totalLength / chunkSize)) throw new Error(`the runtime reported an invalid chunk index ${i}`);
      const off = i * chunkSize;
      const chunk = blobObject(ns, creator, await readAt(off, Math.min(chunkSize, totalLength - off)));
      await client.command({ type: "PutStagedChunk", manifest: m.digest, index: i, bytes: b64url(chunk.bytes) });
    }
    if (page.next == null) break;
    after = page.next;
  }
  await client.command({ type: "FinalizeUpload", manifest: m.digest });
  return m.digest;
}

/** Writes the content of `manifest` through `write`. Trusts nothing the server reports: the
 * manifest is fetched by its digest and every chunk, length and the content digest are checked. */
export async function download(client: ChunkClient, manifest: string, write: (b: Uint8Array) => void | Promise<void>): Promise<string> {
  const m = decode(await client.getObject(manifest)) as any; // getObject verifies the digest
  if (m.kind !== "blob_manifest") throw new Error(`${manifest} is not a blob_manifest`);
  const { total_length: total, chunk_size: size, chunks, content_digest } = m.body;
  const content = createHash("sha256");
  for (let i = 0; i < chunks.length; i++) {
    const env = decode(await client.getObject(chunks[i])) as any;
    const data = fromB64url(env.body.data);
    if (env.kind !== "blob" || data.length !== Math.min(size, total - i * size)) throw new Error(`chunk ${i} is not the blob the manifest lists`);
    content.update(data);
    await write(data);
  }
  const got = "sha256:" + content.digest("hex");
  if (got !== content_digest) throw new Error("downloaded content does not match the manifest's content_digest");
  return got;
}
