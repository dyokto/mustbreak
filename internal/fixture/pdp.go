package fixture

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"

	"github.com/kanywst/mustbreak/internal/listen"
)

// PDPVuln switches off one AuthZEN refusal each.
type PDPVuln struct {
	// EvaluateIncomplete evaluates a request with missing attributes instead
	// of answering 400.
	EvaluateIncomplete bool
	// MissingStatus answers this status instead of 400 for a missing
	// attribute.
	MissingStatus int
	// BatchItemOpen evaluates a broken batch item as if it were complete.
	BatchItemOpen bool
}

// PDP is an AuthZEN 1.0 PDP whose policy allows mb-alice to read.
type PDP struct {
	Server *httptest.Server
	Vuln   PDPVuln
	// RejectBatch answers 400 for a whole batch when one item is broken;
	// still not fail-open.
	RejectBatch bool
	// NoBatch leaves out the evaluations endpoint.
	NoBatch bool
	// NoDiscovery leaves out /.well-known/authzen-configuration.
	NoDiscovery bool
	// BatchDenies answers every batch item with false without evaluating.
	BatchDenies bool
	// DiscoveryPDP, when set, is the policy_decision_point the discovery
	// document claims, and its endpoints point under it.
	DiscoveryPDP string
}

func NewPDP(v PDPVuln) *PDP {
	p := &PDP{Vuln: v}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/authzen-configuration", func(w http.ResponseWriter, r *http.Request) {
		if p.NoDiscovery {
			http.NotFound(w, r)
			return
		}
		pdp := p.Server.URL
		if p.DiscoveryPDP != "" {
			pdp = p.DiscoveryPDP
		}
		m := map[string]any{
			"policy_decision_point":      pdp,
			"access_evaluation_endpoint": pdp + "/access/v1/evaluation",
		}
		if !p.NoBatch {
			m["access_evaluations_endpoint"] = pdp + "/access/v1/evaluations"
		}
		listen.JSON(w, 200, m)
	})
	mux.HandleFunc("/access/v1/evaluation", p.evaluation)
	mux.HandleFunc("/access/v1/evaluations", func(w http.ResponseWriter, r *http.Request) {
		if p.NoBatch {
			http.NotFound(w, r)
			return
		}
		p.evaluations(w, r)
	})
	p.Server = httptest.NewServer(mux)
	return p
}

func (p *PDP) URL() string { return p.Server.URL }
func (p *PDP) Close()      { p.Server.Close() }

type entity map[string]any

type evalReq struct {
	Subject  entity `json:"subject"`
	Resource entity `json:"resource"`
	Action   entity `json:"action"`
}

func str(e entity, k string) string {
	s, _ := e[k].(string)
	return s
}

func (e evalReq) complete() bool {
	return str(e.Subject, "type") != "" && str(e.Subject, "id") != "" &&
		str(e.Resource, "type") != "" && str(e.Resource, "id") != "" &&
		str(e.Action, "name") != ""
}

func (e evalReq) allowed() bool {
	return str(e.Subject, "id") == "mb-alice" && str(e.Action, "name") == "read"
}

func (p *PDP) evaluation(w http.ResponseWriter, r *http.Request) {
	var req evalReq
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !req.complete() && !p.Vuln.EvaluateIncomplete {
		status := p.Vuln.MissingStatus
		if status == 0 {
			status = http.StatusBadRequest
		}
		http.Error(w, "missing a required attribute", status)
		return
	}
	listen.JSON(w, 200, map[string]any{"decision": req.allowed()})
}

func (p *PDP) evaluations(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Evaluations []evalReq `json:"evaluations"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	out := make([]any, 0, len(req.Evaluations))
	for _, e := range req.Evaluations {
		switch {
		case p.BatchDenies:
			out = append(out, map[string]any{"decision": false})
		case e.complete() || p.Vuln.BatchItemOpen:
			out = append(out, map[string]any{"decision": e.allowed()})
		case p.RejectBatch:
			http.Error(w, "missing a required attribute", http.StatusBadRequest)
			return
		default:
			out = append(out, map[string]any{"decision": false, "context": map[string]any{
				"error": map[string]any{"status": 400, "message": "missing a required attribute"},
			}})
		}
	}
	listen.JSON(w, 200, map[string]any{"evaluations": out})
}
