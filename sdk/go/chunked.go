package openaevc

// Large content as `blob` chunks plus a `blob_manifest` (AEVC-XCH-0005..0009), bounded memory.
// Upload reads the source twice (hash pass, then staging) through an io.ReaderAt, holding at
// most one chunk; Download fetches the manifest by its digest and verifies every chunk and the
// content digest against it, streaming to an io.Writer.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// ChunkCreatedSeq is carried by client-built objects so every SDK builds identical bytes.
const ChunkCreatedSeq = 0

// DefaultChunkSize is the helpers' default chunk size (1 MiB).
const DefaultChunkSize = 1 << 20

// ChunkClient is the client surface the helpers need (*Client satisfies it).
type ChunkClient interface {
	Command(body map[string]any) (map[string]any, error)
	Query(body map[string]any) (any, error)
	GetObject(digest string) ([]byte, error)
}

// kindVersion: an object's protocol_version follows its content (AEVC-VER-0005); `blob` is a
// protocol 0.1 kind, `blob_manifest` was added in 0.2.
var kindVersion = map[string]string{"blob": "0.1.0", "blob_manifest": "0.2.0"}

func chunkObject(namespace, creator, kind string, body map[string]any) (string, []byte, error) {
	env := map[string]any{
		"kind":             kind,
		"protocol_version": kindVersion[kind],
		"namespace":        namespace,
		"created_seq":      ChunkCreatedSeq,
		"creator":          creator,
		"body":             body,
	}
	b, err := Encode(env)
	if err != nil {
		return "", nil, err
	}
	return Sha256(b), b, nil
}

// BlobObject returns the digest and canonical bytes of one chunk.
func BlobObject(namespace, creator string, data []byte) (string, []byte, error) {
	return chunkObject(namespace, creator, "blob", map[string]any{
		"media_type": "application/octet-stream", "data": B64.EncodeToString(data),
	})
}

// Manifest is the result of PlanUpload.
type Manifest struct {
	Digest string
	Bytes  []byte
	Chunks []string
}

// PlanUpload hashes the content (first pass) and builds its manifest.
func PlanUpload(namespace, creator string, r io.ReaderAt, total int64, chunkSize int, mediaType string) (*Manifest, error) {
	if total <= 0 {
		return nil, errors.New("content must be at least one byte")
	}
	content := sha256.New()
	var chunks []any
	var digests []string
	buf := make([]byte, chunkSize)
	for off := int64(0); off < total; off += int64(chunkSize) {
		part := buf[:min(int64(chunkSize), total-off)]
		if _, err := r.ReadAt(part, off); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		content.Write(part)
		d, _, err := BlobObject(namespace, creator, part)
		if err != nil {
			return nil, err
		}
		chunks = append(chunks, d)
		digests = append(digests, d)
	}
	body := map[string]any{
		"total_length": total, "chunk_size": chunkSize, "chunks": chunks,
		"content_digest": "sha256:" + hex.EncodeToString(content.Sum(nil)),
	}
	if mediaType != "" {
		body["media_type"] = mediaType
	}
	d, b, err := chunkObject(namespace, creator, "blob_manifest", body)
	if err != nil {
		return nil, err
	}
	return &Manifest{Digest: d, Bytes: b, Chunks: digests}, nil
}

func asInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case uint64:
		return int64(x), true
	case int:
		return int64(x), true
	case float64:
		return int64(x), true
	}
	return 0, false
}

// Upload stages and finalizes content through a private staging session (resumable: only the
// chunks GetUpload reports missing are sent); it returns the manifest digest.
func Upload(c ChunkClient, namespace, creator string, r io.ReaderAt, total int64, chunkSize int, mediaType string) (string, error) {
	m, err := PlanUpload(namespace, creator, r, total, chunkSize, mediaType)
	if err != nil {
		return "", err
	}
	begun, err := c.Command(map[string]any{"type": "BeginUpload",
		"manifest": map[string]any{"digest": m.Digest, "bytes": B64.EncodeToString(m.Bytes)}})
	if err != nil {
		return "", err
	}
	if res, _ := begun["result"].(map[string]any); res["state"] == "FINALIZED" {
		return m.Digest, nil
	}
	buf := make([]byte, chunkSize)
	var after any
	for {
		q := map[string]any{"type": "GetUpload", "manifest": m.Digest}
		if after != nil {
			q["after"] = after
		}
		raw, err := c.Query(q)
		if err != nil {
			return "", err
		}
		page, _ := raw.(map[string]any)
		missing, _ := page["missing"].([]any)
		count := (total + int64(chunkSize) - 1) / int64(chunkSize)
		for _, v := range missing {
			i, ok := asInt(v)
			if !ok || i < 0 || i >= count {
				return "", fmt.Errorf("the runtime reported an invalid chunk index %v", v)
			}
			off := i * int64(chunkSize)
			part := buf[:min(int64(chunkSize), total-off)]
			if _, err := r.ReadAt(part, off); err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
			_, b, err := BlobObject(namespace, creator, part)
			if err != nil {
				return "", err
			}
			if _, err := c.Command(map[string]any{"type": "PutStagedChunk", "manifest": m.Digest,
				"index": i, "bytes": B64.EncodeToString(b)}); err != nil {
				return "", err
			}
		}
		if page["next"] == nil {
			break
		}
		after = page["next"]
	}
	if _, err := c.Command(map[string]any{"type": "FinalizeUpload", "manifest": m.Digest}); err != nil {
		return "", err
	}
	return m.Digest, nil
}

// Download writes the content of manifest to w. It trusts nothing the server reports: the
// manifest is fetched by its digest and every chunk, length and the content digest are checked.
func Download(c ChunkClient, manifest string, w io.Writer) (string, error) {
	raw, err := c.GetObject(manifest) // *Client.GetObject verifies the digest
	if err != nil {
		return "", err
	}
	v, err := Decode(raw)
	if err != nil {
		return "", err
	}
	env, _ := v.(map[string]any)
	body, _ := env["body"].(map[string]any)
	if env["kind"] != "blob_manifest" || body == nil {
		return "", fmt.Errorf("%s is not a blob_manifest", manifest)
	}
	total, _ := asInt(body["total_length"])
	size, _ := asInt(body["chunk_size"])
	chunks, _ := body["chunks"].([]any)
	expected, _ := body["content_digest"].(string)
	content := sha256.New()
	for i, cv := range chunks {
		digest, _ := cv.(string)
		b, err := c.GetObject(digest)
		if err != nil {
			return "", err
		}
		cv, err := Decode(b)
		if err != nil {
			return "", err
		}
		ch, _ := cv.(map[string]any)
		cb, _ := ch["body"].(map[string]any)
		s, _ := cb["data"].(string)
		data, err := B64.DecodeString(s)
		if err != nil || ch["kind"] != "blob" || int64(len(data)) != min(size, total-int64(i)*size) {
			return "", fmt.Errorf("chunk %d is not the blob the manifest lists", i)
		}
		content.Write(data)
		if _, err := w.Write(data); err != nil {
			return "", err
		}
	}
	got := "sha256:" + hex.EncodeToString(content.Sum(nil))
	if got != expected {
		return "", errors.New("downloaded content does not match the manifest's content_digest")
	}
	return got, nil
}
