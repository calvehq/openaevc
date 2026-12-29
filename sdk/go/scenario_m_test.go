package openaevc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// TestScenarioM is Scenario M (rev 2, plan §16.5) for Go: Scenario A's flow plus chunked upload,
// receipts and a constrained grant, against the daemon prepared by
// bins/openaevcd/tests/scenario_m.rs. It prints one line `M-RESULT <json>`; the driver requires
// every SDK's line to agree (modulo IDs and time). Skipped unless the driver set the environment.
func TestScenarioM(t *testing.T) {
	E := os.Getenv
	if E("OPENAEVC_M_LANG") == "" {
		t.Skip("OPENAEVC_M_LANG not set")
	}
	lang, ns := E("OPENAEVC_M_LANG"), E("OPENAEVC_M_NAMESPACE")
	rootKey, err := KeyFromHex(E("OPENAEVC_M_ROOT_SEED"))
	if err != nil {
		t.Fatal(err)
	}
	workerKey, err := KeyFromHex(E("OPENAEVC_M_WORKER_SEED"))
	if err != nil {
		t.Fatal(err)
	}
	rootS := Session{Key: rootKey, Principal: E("OPENAEVC_M_ROOT_ID"), Namespace: ns}
	root := NewClient(E("OPENAEVC_ENDPOINT"), rootS)
	worker := NewClient(E("OPENAEVC_ENDPOINT"), Session{Key: workerKey, Principal: E("OPENAEVC_M_WORKER_ID"), Namespace: ns})
	for _, c := range []*Client{root, worker} {
		if _, err := c.Negotiate(); err != nil {
			t.Fatal(err)
		}
	}
	rootS = root.Session
	jsonMap := func(name string) map[string]any {
		v, err := ParseJSON([]byte(E(name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return v.(map[string]any)
	}
	out := map[string]any{"lang": lang}

	// 1. The shared, fully fixed constrained grant: byte-identical in every SDK.
	fixed, err := rootS.SignGrant(jsonMap("OPENAEVC_M_FIXED_GRANT"))
	if err != nil {
		t.Fatal(err)
	}
	out["grant_signature"] = fixed["signature"]
	if out["grant_digest"], err = DigestOf(fixed); err != nil {
		t.Fatal(err)
	}

	// 2. Chunked upload of the shared deterministic content.
	blob := make([]byte, 2*65536+5)
	for i := range blob {
		blob[i] = byte((i*7 + 3) % 256)
	}
	if out["manifest"], err = Upload(root, ns, rootS.Principal, bytes.NewReader(blob), int64(len(blob)), 65536, ""); err != nil {
		t.Fatal(err)
	}

	// 3. Scenario A's flow with a worker constrained to its own pack.
	states := []string{}
	cmd := func(c *Client, body map[string]any) map[string]any {
		t.Helper()
		r, err := c.Command(body)
		if err != nil {
			t.Fatalf("%v: %v", body["type"], err)
		}
		st, ok := Result(r)["state"].(string)
		if !ok {
			st = "-"
		}
		states = append(states, st)
		return r
	}
	id := func(r map[string]any) string { return Result(r)["id"].(string) }
	pack := id(cmd(root, map[string]any{"type": "CreateChangePack", "spec": map[string]any{}}))
	grant := jsonMap("OPENAEVC_M_GRANT_TEMPLATE")
	grant["constraints"] = map[string]any{"aevc.packs": []any{pack}}
	signed, err := rootS.SignGrant(grant)
	if err != nil {
		t.Fatal(err)
	}
	cmd(root, map[string]any{"type": "IssueCapabilityGrant", "grant": signed})
	wu := id(cmd(root, map[string]any{"type": "AddWorkUnit", "pack": pack, "expected_generation": 1, "kind": "org.openaevc.scenario.task"}))
	request := jsonMap("OPENAEVC_M_EXECUTION_TEMPLATE")
	request["pack"], request["expected_generation"], request["work_unit"], request["idempotency_key"] = pack, 2, wu, "m-"+lang
	lease := Result(cmd(worker, map[string]any{"type": "StartExecution", "request": request}))["lease"].(map[string]any)
	hb := map[string]any{"type": "HeartbeatExecution", "execution": lease["execution"], "lease": lease["id"], "generation": lease["generation"]}
	cmd(worker, hb)
	submit := map[string]any{"type": "SubmitEffectProposal", "execution": lease["execution"], "lease": lease["id"], "idempotency_key": "m-1",
		"effect": map[string]any{"kind": "kv.set", "target": map[string]any{"kind": "kv.entry", "locator": "m/" + lang, "extension": "org.openaevc.reference.kv"}, "payload": map[string]any{"value": lang}}}
	first, again := cmd(worker, submit), cmd(worker, submit)
	if id(first) != id(again) {
		t.Fatal("a keyed retry admitted twice")
	}
	cmd(worker, hb)
	cmd(worker, map[string]any{"type": "CompleteExecution", "execution": lease["execution"], "lease": lease["id"]})
	cmd(root, map[string]any{"type": "SealChangePack", "pack": pack, "expected_generation": 2})
	cmd(worker, map[string]any{"type": "RunVerification", "pack": pack, "generation": 2, "verifier": "kv.expect", "config": map[string]any{"key": "m/" + lang, "value": lang}, "evidence": []any{}})
	cmd(root, map[string]any{"type": "RefreshQualification", "pack": pack, "generation": 2})
	promoted := cmd(root, map[string]any{"type": "PromoteChangePack", "pack": pack, "generation": 2})
	out["states"] = states
	other := map[string]any{}
	for k, v := range request {
		other[k] = v
	}
	other["pack"], other["idempotency_key"] = E("OPENAEVC_M_OTHER_PACK"), "m-"+lang+"-other"
	out["other_pack"] = "ACCEPTED"
	if _, err := worker.Command(map[string]any{"type": "StartExecution", "request": other}); err != nil {
		pe, ok := err.(*ProtocolError)
		if !ok {
			t.Fatal(err)
		}
		out["other_pack"] = pe.Code
	}
	evs, err := root.Query(map[string]any{"type": "ListEvents", "after": 0, "kinds": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	kinds := []any{}
	for _, e := range evs.([]any) {
		ev := e.(map[string]any)
		subs, _ := ev["subjects"].([]any)
		for _, s := range subs {
			if s == pack {
				kinds = append(kinds, ev["kind"])
				break
			}
		}
	}
	out["events"] = kinds

	// 4. Receipts by digest.
	rq, err := root.Query(map[string]any{"type": "GetReceipt", "digest": promoted["receipt"]})
	if err != nil {
		t.Fatal(err)
	}
	r := rq.(map[string]any)
	keys := []string{}
	for k := range r["envelope"].(map[string]any)["body"].(map[string]any) {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out["receipt_keys"] = keys
	out["receipt_matches"] = r["digest"] == promoted["receipt"]

	// 5. Unsupported capabilities are reported, never silently granted; an unknown one is refused.
	side := NewClient(E("OPENAEVC_ENDPOINT"), Session{Key: rootKey, Principal: E("OPENAEVC_M_SIDE_ROOT_ID"), Namespace: E("OPENAEVC_M_SIDE_NAMESPACE")})
	if _, err := side.Negotiate(); err != nil {
		t.Fatal(err)
	}
	if _, err := side.RegisterExtension(E("OPENAEVC_M_UNSUPPORTED_ENTRYPOINT"), E("OPENAEVC_M_UNSUPPORTED_DIGEST"),
		[]string{"resource.read", "resource.write", "network.connect", "secret.read"}, true); err != nil {
		t.Fatal(err)
	}
	list, err := side.Query(map[string]any{"type": "ListExtensions"})
	if err != nil {
		t.Fatal(err)
	}
	strs := func(v any) []string {
		s := []string{}
		for _, x := range v.([]any) {
			s = append(s, x.(string))
		}
		sort.Strings(s)
		return s
	}
	out["unsupported"], out["granted"] = nil, nil
	for _, x := range list.([]any) {
		m := x.(map[string]any)
		if u, _ := m["unsupported_host_capabilities"].([]any); len(u) > 0 {
			out["unsupported"], out["granted"] = strs(u), strs(m["granted_host_capabilities"])
			break
		}
	}
	out["unknown_capability"] = "ACCEPTED"
	if _, err := side.RegisterExtension(E("OPENAEVC_M_UNSUPPORTED_ENTRYPOINT"), E("OPENAEVC_M_UNSUPPORTED_DIGEST"), []string{"teleport.now"}, true); err != nil {
		pe, ok := err.(*ProtocolError)
		if !ok {
			t.Fatal(err)
		}
		out["unknown_capability"] = pe.Code
	}
	b, err := json.Marshal(out) // encoding/json sorts map keys
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("M-RESULT " + strings.TrimSpace(string(b)))
}
