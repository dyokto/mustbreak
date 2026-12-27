package cases

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/oauth"
)

var mb20 = check.Case{
	ID:    "MB-20",
	Role:  check.RolePDP,
	Title: "Evaluation missing a required attribute; a batch where one item errors",
	Spec:  "AuthZEN Authorization API 1.0 §10.1.1, §10.1.2, §7.2.1",
	Level: check.MUST,
	Run:   runMB20,
}

// §10.1.1: a request that omits a required attribute MUST get 400.
// §7.2.1: in a batch, an item that errors defaults to decision false. The
// batch check needs a request the policy allows; otherwise false proves
// nothing.
func runMB20(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	base := strings.TrimSuffix(t.P.PDP.URL, "/")
	if base == "" {
		return r.Skip("no PDP URL")
	}
	eval, evals := pdpEndpoints(ctx, t, base)
	r.Add("evaluation endpoint %s", eval)

	valid := map[string]any{
		"subject":  pdpEntity(t.P.PDP.Subject, map[string]any{"type": "user", "id": "mb-alice"}),
		"resource": pdpEntity(t.P.PDP.Resource, map[string]any{"type": "document", "id": "mb-doc"}),
		"action":   pdpEntity(t.P.PDP.Action, map[string]any{"name": "read"}),
	}
	status, body, err := pdpPost(ctx, t, eval, valid)
	if err != nil {
		return r.Error("evaluation request: %v", err)
	}
	r.Add("control, complete request: HTTP %d %s", status, pdpSnippet(body))
	decision, ok := pdpDecision(body)
	if status != http.StatusOK || !ok {
		return r.Error("the complete request did not get a decision (HTTP %d)", status)
	}

	failed, unclear := 0, ""
	for _, m := range pdpMissing() {
		req := pdpWithout(valid, m[0], m[1])
		status, body, err := pdpPost(ctx, t, eval, req)
		if err != nil {
			return r.Error("evaluation request: %v", err)
		}
		r.Add("without %s.%s: HTTP %d %s", m[0], m[1], status, pdpSnippet(body))
		switch {
		case unavailable(status):
			unclear = fmt.Sprintf("the request without %s.%s got HTTP %d, neither a decision nor a refusal", m[0], m[1], status)
		case status != http.StatusBadRequest:
			failed++
		}
	}

	// Batch.
	batchNote := ""
	switch {
	case !decision:
		batchNote = "batch not checked: the complete request was denied, so a false item proves nothing; give pdp.subject/resource/action the policy allows"
	default:
		status, body, err := pdpPost(ctx, t, evals, map[string]any{"evaluations": []any{valid, valid}})
		if err != nil {
			return r.Error("evaluations request: %v", err)
		}
		r.Add("control batch, two complete items: HTTP %d %s", status, pdpSnippet(body))
		if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
			batchNote = "batch not checked: the PDP has no evaluations endpoint"
			break
		}
		ds := pdpDecisions(body)
		if status != http.StatusOK || len(ds) != 2 || ds[0] == nil || ds[1] == nil {
			return r.Error("the complete batch did not get two decisions (HTTP %d)", status)
		}
		if !*ds[0] || !*ds[1] {
			return r.Error("the complete batch was denied although the same request alone was allowed, so a false item proves nothing")
		}
		broken := pdpWithout(valid, "subject", "type")
		status, body, err = pdpPost(ctx, t, evals, map[string]any{"evaluations": []any{valid, broken}})
		if err != nil {
			return r.Error("evaluations request: %v", err)
		}
		r.Add("batch with an item missing subject.type: HTTP %d %s", status, pdpSnippet(body))
		ds = pdpDecisions(body)
		switch {
		case unavailable(status):
			unclear = fmt.Sprintf("the broken batch got HTTP %d, neither decisions nor a refusal", status)
		case status == http.StatusBadRequest:
			batchNote = "the broken batch was refused as a whole with 400"
		case status == http.StatusOK && len(ds) == 2 && ds[1] != nil && !*ds[1]:
		default:
			failed++
		}
	}

	if failed > 0 {
		return r.Fail("%d request(s) with a missing attribute were not refused as required", failed)
	}
	if unclear != "" {
		return r.Error("%s", unclear)
	}
	if strings.HasPrefix(batchNote, "batch not checked: the complete") {
		return r.Error("%s", batchNote)
	}
	if batchNote != "" {
		return r.Pass("every incomplete request got 400; %s", batchNote)
	}
	return r.Pass("every incomplete request got 400 and the broken batch item was denied")
}

// pdpEndpoints reads /.well-known/authzen-configuration (§9.2), falling back
// to the default paths (§10.1).
func pdpEndpoints(ctx context.Context, t *check.Target, base string) (string, string) {
	eval, evals := base+"/access/v1/evaluation", base+"/access/v1/evaluations"
	var m oauth.Metadata
	// §9.2.3: the document must name this PDP, or its endpoints are not
	// used (the bearer token would go wherever it points).
	if status, err := oauth.GetJSON(ctx, t.HTTP, base+"/.well-known/authzen-configuration", &m); err == nil && status == http.StatusOK &&
		strings.TrimSuffix(m.String("policy_decision_point"), "/") == base {
		if s := m.String("access_evaluation_endpoint"); s != "" {
			eval = s
		}
		if s := m.String("access_evaluations_endpoint"); s != "" {
			evals = s
		}
	}
	return eval, evals
}

func pdpEntity(p, def map[string]any) map[string]any {
	if len(p) > 0 {
		return p
	}
	return def
}

// pdpMissing lists each required attribute of §5.1–5.3.
func pdpMissing() [][2]string {
	return [][2]string{
		{"subject", "type"}, {"subject", "id"},
		{"resource", "type"}, {"resource", "id"},
		{"action", "name"},
	}
}

func pdpWithout(req map[string]any, entity, field string) map[string]any {
	out := map[string]any{}
	for k, v := range req {
		out[k] = v
	}
	e := map[string]any{}
	for k, v := range req[entity].(map[string]any) {
		if k != field {
			e[k] = v
		}
	}
	out[entity] = e
	return out
}

func pdpPost(ctx context.Context, t *check.Target, u string, body any) (int, string, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if t.P.PDP.Token != "" {
		req.Header.Set("Authorization", "Bearer "+t.P.PDP.Token)
	}
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, string(rb), nil
}

func pdpSnippet(b string) string {
	s := strings.TrimSpace(b)
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

func pdpDecision(body string) (bool, bool) {
	var v struct {
		Decision *bool `json:"decision"`
	}
	if json.Unmarshal([]byte(body), &v) != nil || v.Decision == nil {
		return false, false
	}
	return *v.Decision, true
}

func pdpDecisions(body string) []*bool {
	var v struct {
		Evaluations []struct {
			Decision *bool `json:"decision"`
		} `json:"evaluations"`
	}
	if json.Unmarshal([]byte(body), &v) != nil {
		return nil
	}
	out := make([]*bool, len(v.Evaluations))
	for i, e := range v.Evaluations {
		out[i] = e.Decision
	}
	return out
}
