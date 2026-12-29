package openaevc

// Typed convenience methods over Command and Query (SDK parity with Rust, Python and
// TypeScript; see sdk/parity.json). Optional arguments are omitted when zero, because the
// canonical encoding has no null.

import (
	"bytes"
	"encoding/json"
	"net/http"
)

func with(m map[string]any, kv ...any) map[string]any {
	for i := 0; i+1 < len(kv); i += 2 {
		switch v := kv[i+1].(type) {
		case string:
			if v == "" {
				continue
			}
		case int64:
			if v == 0 {
				continue
			}
		case int:
			if v == 0 {
				continue
			}
		case nil:
			continue
		}
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func (c *Client) commandResult(body map[string]any) (map[string]any, error) {
	r, err := c.Command(body)
	if err != nil {
		return nil, err
	}
	return result(r), nil
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// RegisterPrincipal returns the new principal ID.
func (c *Client) RegisterPrincipal(principal map[string]any) (string, error) {
	r, err := c.commandResult(map[string]any{"type": "RegisterPrincipal", "principal": principal})
	return str(r, "id"), err
}

// IssueGrant issues a signed grant and returns its digest.
func (c *Client) IssueGrant(grant map[string]any) (string, error) {
	r, err := c.commandResult(map[string]any{"type": "IssueCapabilityGrant", "grant": grant})
	return str(r, "digest"), err
}

// RegisterExtension returns the manifest digest. approveUnconfined explicitly approves
// running the pinned artifact without OS confinement (AEVC-EXT-0015).
func (c *Client) RegisterExtension(entrypoint, digest string, approved []string, approveUnconfined bool) (string, error) {
	caps := make([]any, len(approved))
	for i, a := range approved {
		caps[i] = a
	}
	cmd := map[string]any{"type": "RegisterExtension", "entrypoint": entrypoint,
		"artifact_digest": digest, "approved_host_capabilities": caps}
	if approveUnconfined {
		cmd["approve_unconfined"] = true
	}
	r, err := c.commandResult(cmd)
	return str(r, "digest"), err
}

// RegisterProvider returns the provider ID.
func (c *Client) RegisterProvider(provider map[string]any) (string, error) {
	r, err := c.commandResult(map[string]any{"type": "RegisterProvider", "provider": provider})
	return str(r, "id"), err
}

// CreateChangePack returns the new pack ID.
func (c *Client) CreateChangePack(spec map[string]any) (string, error) {
	if spec == nil {
		spec = map[string]any{}
	}
	r, err := c.commandResult(map[string]any{"type": "CreateChangePack", "spec": spec})
	return str(r, "id"), err
}

// GetChangePack returns the pack as decoded JSON.
func (c *Client) GetChangePack(pack string) (any, error) {
	return c.Query(map[string]any{"type": "GetChangePack", "pack": pack})
}

// AddWorkUnit returns the new work unit ID.
func (c *Client) AddWorkUnit(pack string, generation int64, kind string) (string, error) {
	r, err := c.commandResult(map[string]any{"type": "AddWorkUnit", "pack": pack,
		"expected_generation": generation, "kind": kind})
	return str(r, "id"), err
}

// StartExecution returns the granted lease.
func (c *Client) StartExecution(request map[string]any) (map[string]any, error) {
	r, err := c.commandResult(map[string]any{"type": "StartExecution", "request": request})
	lease, _ := r["lease"].(map[string]any)
	return lease, err
}

func leaseCmd(t string, lease map[string]any) map[string]any {
	return map[string]any{"type": t, "execution": lease["execution"], "lease": lease["id"]}
}

// Heartbeat renews a lease.
func (c *Client) Heartbeat(lease map[string]any) (map[string]any, error) {
	cmd := leaseCmd("HeartbeatExecution", lease)
	cmd["generation"] = lease["generation"]
	return c.Command(cmd)
}

// SubmitEffect reports whether the effect was applied. A stable idempotencyKey makes
// retries exactly-once (AEVC-EXE-0010).
func (c *Client) SubmitEffect(lease, effect map[string]any, idempotencyKey string) (bool, error) {
	cmd := with(leaseCmd("SubmitEffectProposal", lease), "effect", effect, "idempotency_key", idempotencyKey)
	r, err := c.commandResult(cmd)
	return str(r, "state") == "APPLIED", err
}

// CompleteExecution completes the leased execution.
func (c *Client) CompleteExecution(lease map[string]any) (map[string]any, error) {
	return c.Command(leaseCmd("CompleteExecution", lease))
}

// Seal returns the candidate digest.
func (c *Client) Seal(pack string, generation int64) (string, error) {
	r, err := c.commandResult(map[string]any{"type": "SealChangePack", "pack": pack, "expected_generation": generation})
	return str(r, "digest"), err
}

// RunVerification runs a verifier against the sealed candidate.
func (c *Client) RunVerification(pack string, generation int64, verifier string, config map[string]any) (map[string]any, error) {
	return c.Command(with(map[string]any{"type": "RunVerification", "pack": pack,
		"generation": generation, "verifier": verifier}, "config", config))
}

// RunEvaluation runs an evaluator against the sealed candidate.
func (c *Client) RunEvaluation(pack string, generation int64, evaluator string, config map[string]any) (map[string]any, error) {
	return c.Command(with(map[string]any{"type": "RunEvaluation", "pack": pack,
		"generation": generation, "evaluator": evaluator}, "config", config))
}

// RefreshQualification re-evaluates qualification.
func (c *Client) RefreshQualification(pack string, generation int64) (map[string]any, error) {
	return c.Command(map[string]any{"type": "RefreshQualification", "pack": pack, "generation": generation})
}

// Promote returns the PromotedPack digest.
func (c *Client) Promote(pack string, generation int64) (string, error) {
	r, err := c.commandResult(map[string]any{"type": "PromoteChangePack", "pack": pack, "generation": generation})
	return str(r, "digest"), err
}

// CreateBaseline returns the Baseline ID and digest.
func (c *Client) CreateBaseline(members []string) (string, string, error) {
	ms := make([]any, len(members))
	for i, m := range members {
		ms[i] = m
	}
	r, err := c.commandResult(map[string]any{"type": "CreateBaseline", "members": ms, "edges": []any{}})
	return str(r, "id"), str(r, "digest"), err
}

// PutObject imports canonical object bytes by digest (bytes travel as the HTTP body).
func (c *Client) PutObject(digest string, data []byte) (map[string]any, error) {
	env, err := c.Session.Envelope(map[string]any{"type": "PutImmutableObject", "digest": digest, "bytes": ""})
	if err != nil {
		return nil, err
	}
	hdr, _ := Encode(env)
	req, _ := http.NewRequest("PUT", c.url("/v1/objects/"+digest), bytes.NewReader(data))
	req.Header.Set("openaevc-envelope", B64.EncodeToString(hdr))
	req.Header.Set("content-type", "application/cbor")
	out, err := c.do(req)
	if err != nil {
		return nil, err
	}
	var v map[string]any
	return v, json.Unmarshal(out, &v)
}

// v0.2 checkout-free inspection (spec/queries.md, AEVC-LIFE-0011/0012, AEVC-QRY-*).

// ListChangePacks lists packs, optionally of one state ("" for all).
func (c *Client) ListChangePacks(state, after string, limit int, authoritative bool) (any, error) {
	q := with(map[string]any{"type": "ListChangePacks"}, "state", state, "after", after, "limit", limit)
	if authoritative {
		q["authoritative"] = true
	}
	return c.Query(q)
}

// GetPackStatus explains where a pack stands.
func (c *Client) GetPackStatus(pack string) (any, error) {
	return c.Query(map[string]any{"type": "GetPackStatus", "pack": pack})
}

// GetOperationStatus reports where one operation stands (AEVC-QRY-0007): name exactly one of
// request (optionally with caller), execution or invocation; pass "" for the others.
func (c *Client) GetOperationStatus(request, caller, execution, invocation string) (any, error) {
	return c.Query(with(map[string]any{"type": "GetOperationStatus"},
		"request", request, "caller", caller, "execution", execution, "invocation", invocation))
}

// ListEventPage reads one bounded journal page (AEVC-QRY-0008); follow "next" until "complete".
func (c *Client) ListEventPage(after int64, limit int, kinds []string) (any, error) {
	q := with(map[string]any{"type": "ListEventPage", "after": after}, "limit", limit)
	if len(kinds) > 0 {
		q["kinds"] = kinds
	}
	return c.Query(q)
}

// ListEvidenceReferences pages the results citing an evidence object (AEVC-QRY-0010).
func (c *Client) ListEvidenceReferences(evidence string, after int64, limit int) (any, error) {
	return c.Query(with(map[string]any{"type": "ListEvidenceReferences", "evidence": evidence},
		"after", after, "limit", limit))
}

// ListPackResults pages a pack's results ("" result type for all).
func (c *Client) ListPackResults(pack, result string, generation, after int64, limit int) (any, error) {
	return c.Query(with(map[string]any{"type": "ListPackResults", "pack": pack},
		"result", result, "generation", generation, "after", after, "limit", limit))
}

// ListGenerations pages a pack's generation lineage.
func (c *Client) ListGenerations(pack string, after int64, limit int) (any, error) {
	return c.Query(with(map[string]any{"type": "ListGenerations", "pack": pack}, "after", after, "limit", limit))
}

// ListReceipts pages command receipts ("" caller for the session's own).
func (c *Client) ListReceipts(caller, after string, limit int) (any, error) {
	return c.Query(with(map[string]any{"type": "ListReceipts"}, "caller", caller, "after", after, "limit", limit))
}

// ListBaselines pages the Namespace's Baselines.
func (c *Client) ListBaselines(after string, limit int) (any, error) {
	return c.Query(with(map[string]any{"type": "ListBaselines"}, "after", after, "limit", limit))
}

// CompareBaselines returns member and head differences.
func (c *Client) CompareBaselines(a, b string) (any, error) {
	return c.Query(map[string]any{"type": "CompareBaselines", "a": a, "b": b})
}
