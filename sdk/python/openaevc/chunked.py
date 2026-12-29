"""Large content as `blob` chunks plus a `blob_manifest` (AEVC-XCH-0005..0009), bounded memory.

Upload reads the source twice (once to hash the chunks and build the manifest, once to stage
them), so it needs a seekable source; it never holds more than one chunk. Download fetches the
manifest by its digest and verifies every chunk, its length and the content digest against it,
streaming to a writer.
"""
import hashlib
import os

from ._generated import PROTOCOL_VERSION
from .canonical import decode, encode, prune
from .crypto import b64url, from_b64url, sha256

# Client-built objects carry this sequence, so every SDK builds byte-identical chunks and
# manifests for the same input (cross-SDK golden: fixtures/canonical/chunked.json).
CREATED_SEQ = 0
DEFAULT_CHUNK_SIZE = 1 << 20


# An object's protocol_version follows its content (AEVC-VER-0005): `blob` is a protocol 0.1
# kind, `blob_manifest` was added in 0.2.
_KIND_VERSION = {"blob": "0.1.0", "blob_manifest": "0.2.0"}


def _object(namespace: str, creator: str, kind: str, body: dict) -> tuple:
    env = prune({
        "kind": kind,
        "protocol_version": _KIND_VERSION[kind],
        "namespace": namespace,
        "created_seq": CREATED_SEQ,
        "creator": creator,
        "body": prune(body),
    })
    data = encode(env)
    return sha256(data), data


def blob_object(namespace: str, creator: str, data: bytes, media_type: str = "application/octet-stream") -> tuple:
    """(digest, canonical bytes) of one chunk."""
    return _object(namespace, creator, "blob", {"media_type": media_type, "data": b64url(data)})


def manifest_object(namespace: str, creator: str, total_length: int, chunk_size: int, chunks: list,
                    content_digest: str, media_type: str | None = None) -> tuple:
    return _object(namespace, creator, "blob_manifest", {
        "total_length": total_length, "chunk_size": chunk_size, "chunks": chunks,
        "content_digest": content_digest, "media_type": media_type,
    })


def plan(namespace: str, creator: str, read_at, total_length: int, chunk_size: int = DEFAULT_CHUNK_SIZE,
         media_type: str | None = None) -> tuple:
    """First pass: (manifest digest, manifest bytes, chunk digests). `read_at(offset, n)` returns bytes."""
    if total_length <= 0:
        raise ValueError("content must be at least one byte")
    content = hashlib.sha256()
    chunks = []
    for offset in range(0, total_length, chunk_size):
        part = read_at(offset, min(chunk_size, total_length - offset))
        content.update(part)
        chunks.append(blob_object(namespace, creator, part)[0])
    digest, data = manifest_object(namespace, creator, total_length, chunk_size, chunks,
                                   "sha256:" + content.hexdigest(), media_type)
    return digest, data, chunks


def upload_file(client, path: str, chunk_size: int = DEFAULT_CHUNK_SIZE, media_type: str | None = None) -> str:
    """Stages and finalizes a file through a private staging session; returns the manifest digest.
    Resumable: chunks the runtime already has are skipped (GetUpload)."""
    ns, creator = client.session.namespace, client.session.principal
    total = os.path.getsize(path)
    with open(path, "rb") as f:
        def read_at(offset, n):
            f.seek(offset)
            return f.read(n)
        digest, manifest, _ = plan(ns, creator, read_at, total, chunk_size, media_type)
        result = client.command({"type": "BeginUpload", "manifest": {"digest": digest, "bytes": b64url(manifest)}})
        if result.get("result", {}).get("state") == "FINALIZED":
            return digest
        after = None
        while True:
            page = client.query(prune({"type": "GetUpload", "manifest": digest, "after": after}))
            for i in page["missing"]:
                if not isinstance(i, int) or not 0 <= i < -(-total // chunk_size):
                    raise ValueError(f"the runtime reported an invalid chunk index {i!r}")
                _, chunk = blob_object(ns, creator, read_at(i * chunk_size, min(chunk_size, total - i * chunk_size)))
                client.command({"type": "PutStagedChunk", "manifest": digest, "index": i, "bytes": b64url(chunk)})
            if page.get("next") is None:
                break
            after = page["next"]
    client.command({"type": "FinalizeUpload", "manifest": digest})
    return digest


def download(client, manifest: str, out) -> str:
    """Writes the content of `manifest` to `out` (a binary writer); returns the content digest.
    Trusts nothing the server reports: the manifest is fetched by its digest and every chunk,
    chunk length and the final content digest are checked against it."""
    m = decode(client.get_object(manifest))  # get_object verifies the digest
    body = m.get("body", {})
    if m.get("kind") != "blob_manifest":
        raise ValueError(f"{manifest} is not a blob_manifest")
    total, size, chunks = body["total_length"], body["chunk_size"], body["chunks"]
    content = hashlib.sha256()
    for i, digest in enumerate(chunks):
        env = decode(client.get_object(digest))
        data = from_b64url(env["body"]["data"])
        if env["kind"] != "blob" or len(data) != min(size, total - i * size):
            raise ValueError(f"chunk {i} is not the blob the manifest lists")
        content.update(data)
        out.write(data)
    got = "sha256:" + content.hexdigest()
    if got != body["content_digest"]:
        raise ValueError("downloaded content does not match the manifest's content_digest")
    return got
