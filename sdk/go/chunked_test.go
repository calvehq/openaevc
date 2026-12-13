package openaevc

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func goldenContent(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*7 + 3) % 256)
	}
	return b
}

func TestChunkedManifestMatchesRustBuilder(t *testing.T) {
	raw, err := os.ReadFile("../../fixtures/canonical/chunked.json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Namespace, Creator, Manifest, MediaType string
		TotalLength, ChunkSize                  int
		Chunks                                  []string
	}
	dec := map[string]any{}
	if err := json.Unmarshal(raw, &dec); err != nil {
		t.Fatal(err)
	}
	g.Namespace, g.Creator, g.Manifest = dec["namespace"].(string), dec["creator"].(string), dec["manifest"].(string)
	g.MediaType = dec["media_type"].(string)
	g.TotalLength, g.ChunkSize = int(dec["total_length"].(float64)), int(dec["chunk_size"].(float64))
	for _, c := range dec["chunks"].([]any) {
		g.Chunks = append(g.Chunks, c.(string))
	}
	data := goldenContent(g.TotalLength)
	m, err := PlanUpload(g.Namespace, g.Creator, bytes.NewReader(data), int64(len(data)), g.ChunkSize, g.MediaType)
	if err != nil {
		t.Fatal(err)
	}
	if m.Digest != g.Manifest {
		t.Fatalf("manifest %s, golden %s", m.Digest, g.Manifest)
	}
	for i := range g.Chunks {
		if m.Chunks[i] != g.Chunks[i] {
			t.Fatalf("chunk %d differs", i)
		}
	}
}

type fakeRuntime struct {
	objects map[string][]byte
	page    int
}

func (f *fakeRuntime) manifest(d string) map[string]any {
	v, _ := Decode(f.objects[d])
	return v.(map[string]any)["body"].(map[string]any)
}

func (f *fakeRuntime) Command(b map[string]any) (map[string]any, error) {
	switch b["type"] {
	case "BeginUpload":
		m := b["manifest"].(map[string]any)
		raw, _ := B64.DecodeString(m["bytes"].(string))
		f.objects[m["digest"].(string)] = raw
		return map[string]any{"result": map[string]any{"state": "STAGING"}}, nil
	case "PutStagedChunk":
		raw, _ := B64.DecodeString(b["bytes"].(string))
		f.objects[Sha256(raw)] = raw
	}
	return map[string]any{"result": map[string]any{}}, nil
}

func (f *fakeRuntime) Query(b map[string]any) (any, error) {
	m := f.manifest(b["manifest"].(string))
	chunks := m["chunks"].([]any)
	if b["type"] == "GetUpload" {
		var missing []any
		for i, c := range chunks {
			if _, ok := f.objects[c.(string)]; !ok {
				missing = append(missing, int64(i))
			}
		}
		return map[string]any{"missing": missing, "next": nil}, nil
	}
	start := int64(0)
	if a, ok := asInt(b["after"]); ok {
		start = a + 1
	}
	cs, _ := asInt(m["chunk_size"])
	total, _ := asInt(m["total_length"])
	var out []any
	var next any
	for i := start; i < int64(len(chunks)) && i < start+int64(f.page); i++ {
		out = append(out, map[string]any{"index": i, "digest": chunks[i], "length": min(cs, total-i*cs)})
		if i+1 < int64(len(chunks)) {
			next = i
		} else {
			next = nil
		}
	}
	return map[string]any{"chunks": out, "content_digest": m["content_digest"], "next": next}, nil
}

func (f *fakeRuntime) GetObject(d string) ([]byte, error) { return f.objects[d], nil }

func TestChunkedRoundTripAndCorruption(t *testing.T) {
	ns, who := "ns_agaqaaaaaaaaaaaaaaaaaaaaaa", "pri_agaqaaaaaaaaaaaaaaaaaaaaaa"
	data := goldenContent(3*65536 + 11)
	f := &fakeRuntime{objects: map[string][]byte{}, page: 2}
	m, err := Upload(f, ns, who, bytes.NewReader(data), int64(len(data)), 65536, "")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	got, err := Download(f, m, &out)
	if err != nil || got != Sha256(data) || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("round trip: %v %s", err, got)
	}
	first := f.manifest(m)["chunks"].([]any)[0].(string)
	v, _ := Decode(f.objects[first])
	env := v.(map[string]any)
	env["body"].(map[string]any)["data"] = B64.EncodeToString(bytes.Repeat([]byte("x"), 65536))
	f.objects[first], _ = Encode(env)
	if _, err := Download(f, m, &bytes.Buffer{}); err == nil {
		t.Fatal("a corrupted chunk must be refused")
	}
}

type badIndex struct{ fakeRuntime }

func (b *badIndex) Query(map[string]any) (any, error) {
	return map[string]any{"missing": []any{int64(99)}, "next": nil}, nil
}

func TestChunkedRejectsOutOfRangeIndex(t *testing.T) {
	f := &badIndex{fakeRuntime{objects: map[string][]byte{}, page: 2}}
	data := goldenContent(65536)
	if _, err := Upload(f, "ns_agaqaaaaaaaaaaaaaaaaaaaaaa", "pri_agaqaaaaaaaaaaaaaaaaaaaaaa", bytes.NewReader(data), int64(len(data)), 65536, ""); err == nil {
		t.Fatal("an out-of-range index must be refused")
	}
}
