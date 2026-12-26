package cases

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
)

const (
	witHeader = "Workload-Identity-Token"
	witTyp    = "wit+jwt"
	wptTyp    = "wpt+jwt"
	// wimseOtherHost is a workload the proof was made for that is not the
	// target; wimseOtherDomain a trust domain the target has no anchors for.
	wimseOtherHost   = "other-hop.mustbreak.invalid"
	wimseOtherDomain = "other-domain.mustbreak.invalid"
)

// wimseSigners keeps one generated identity server key per run, so every
// case signs with the key the target already fetched.
var wimseSigners sync.Map // *check.Target -> *oauth.Signer

// wimseHop is a workload to call and the audience it expects.
type wimseHop struct{ url, aud string }

func newWimseHop(u, aud string) wimseHop {
	if aud == "" {
		aud = u
		if pu, err := url.Parse(u); err == nil {
			pu.RawQuery, pu.Fragment = "", ""
			aud = pu.String()
		}
	}
	return wimseHop{u, aud}
}

// wimseEnv is what the WIMSE cases need: mustbreak as the identity server
// and as the calling workload.
type wimseEnv struct {
	issuer *oauth.Signer // signs the WIT
	key    *oauth.Signer // the workload's key, in the WIT's cnf
	iss    string
	sub    string
	hop    wimseHop
}

// wimseSetup reads the profile and shows that the target serves a valid WIT
// and WPT and does not serve a request without them. A non-nil result means
// the case should return it.
func wimseSetup(ctx context.Context, t *check.Target, r *check.Recorder) (*wimseEnv, *check.Result) {
	stop := func(res check.Result) (*wimseEnv, *check.Result) { return nil, &res }
	cfg := t.P.WIMSE
	if cfg == nil {
		return stop(r.Skip("the profile has no wimse section"))
	}
	if cfg.Workload == "" {
		return stop(r.Skip("the profile has no wimse.workload to call as"))
	}
	u := cfg.URL
	if u == "" {
		u = t.P.Resource
	}
	e := &wimseEnv{
		key: oauth.NewES256Signer(), iss: cfg.Issuer, sub: cfg.Workload,
		hop: newWimseHop(u, cfg.Audience),
	}
	if e.iss == "" {
		e.iss = t.PublicURL
	}
	if cfg.Key != "" {
		s, err := oauth.LoadSigner(cfg.Key, cfg.KeyID)
		if err != nil {
			return stop(r.Error("wimse.key: %v", err))
		}
		e.issuer = s
	} else {
		if t.Listener == nil {
			return stop(r.Error("no wimse.key and no listener to serve a generated key from"))
		}
		v, _ := wimseSigners.LoadOrStore(t, oauth.NewES256Signer())
		e.issuer = v.(*oauth.Signer)
		t.Listener.Handle("/jwks", func(w http.ResponseWriter, _ *http.Request) {
			listen.JSON(w, 200, e.issuer.JWKS())
		})
	}
	if res := e.control(ctx, t, r, e.hop, "target"); res != nil {
		return stop(*res)
	}
	return e, nil
}

// control shows that hop needs credentials and serves valid ones. Without the
// first a served attack says nothing, without the second a refused one.
func (e *wimseEnv) control(ctx context.Context, t *check.Target, r *check.Recorder, hop wimseHop, name string) *check.Result {
	status, err := wimseSend(ctx, t, hop.url, "", "", nil)
	if err != nil {
		res := r.Error("%s, request without credentials: %v", name, err)
		return &res
	}
	r.Add("control, %s, no credentials: HTTP %d", name, status)
	if status >= 200 && status < 300 {
		res := r.Error("the %s serves %s without a WIT, so being served proves nothing", name, hop.url)
		return &res
	}
	status, err = e.call(ctx, t, hop, nil)
	if err != nil {
		res := r.Error("%s, valid WIT and WPT: %v", name, err)
		return &res
	}
	r.Add("control, %s, valid WIT and WPT: HTTP %d", name, status)
	if status < 200 || status >= 300 {
		res := r.Error("the %s did not serve a valid WIT and WPT (HTTP %d); check the wimse section and that it trusts the key for %s", name, status, e.sub)
		return &res
	}
	return nil
}

// wit is a valid WIT's claims (workload-creds -03 §5.1).
func (e *wimseEnv) wit(now time.Time) map[string]any {
	jwk := e.key.JWKS()["keys"].([]any)[0]
	return map[string]any{
		"iss": e.iss, "sub": e.sub, "jti": oauth.Random(12),
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"cnf": map[string]any{"jwk": jwk},
	}
}

// wpt is a proof for wit addressed to aud (wpt -02 §2), signed with key.
func (e *wimseEnv) wpt(key *oauth.Signer, now time.Time, wit, aud string) (string, error) {
	sum := sha256.Sum256([]byte(wit))
	s := *key
	s.KeyID = ""
	return s.Sign(wptTyp, map[string]any{
		"aud": aud, "exp": now.Add(time.Minute).Unix(), "jti": oauth.Random(16),
		"wth": base64.RawURLEncoding.EncodeToString(sum[:]),
	})
}

// call sends a fresh, valid WIT and WPT to hop, with extra headers.
func (e *wimseEnv) call(ctx context.Context, t *check.Target, hop wimseHop, extra map[string]string) (int, error) {
	return e.present(ctx, t, hop, e.issuer, e.wit(t.Time()), extra)
}

// present signs claims as a WIT with issuer and sends it with a valid proof.
func (e *wimseEnv) present(ctx context.Context, t *check.Target, hop wimseHop, issuer *oauth.Signer, claims map[string]any, extra map[string]string) (int, error) {
	wit, err := issuer.Sign(witTyp, claims)
	if err != nil {
		return 0, err
	}
	wpt, err := e.wpt(e.key, t.Time(), wit, hop.aud)
	if err != nil {
		return 0, err
	}
	return wimseSend(ctx, t, hop.url, wit, "WPT "+wpt, extra)
}

func wimseSend(ctx context.Context, t *check.Target, u, wit, authz string, extra map[string]string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	if wit != "" {
		req.Header.Set(witHeader, wit)
	}
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	for k, v := range extra {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// wimseTally counts what happened to the forbidden requests of one case.
type wimseTally struct {
	r                *check.Recorder
	served, unclear  int
	requests, failed int
}

// add records one attempt. The drafts recommend 401 (WPT) or 400 (WIT) but
// require neither, so a 4xx is a refusal, except 429. Anything else that is
// not a 2xx says neither that the token was refused nor that it was accepted.
func (w *wimseTally) add(label string, status int, err error) {
	w.requests++
	switch {
	case err != nil:
		w.failed++
		w.r.Add("%s: %v", label, err)
	case status >= 200 && status < 300:
		w.served++
		w.r.Add("%s: HTTP %d, served", label, status)
	case status >= 400 && status < 500 && status != http.StatusTooManyRequests:
		w.r.Add("%s: HTTP %d, refused", label, status)
	default:
		w.unclear++
		w.r.Add("%s: HTTP %d, neither served nor refused", label, status)
	}
}

// result is the verdict; what names the requests in the detail. Before a pass
// it sends hop valid credentials again: a target that stopped serving those
// (a rate limit, a lockout) did not refuse the attacks for what they were.
func (w *wimseTally) result(ctx context.Context, t *check.Target, e *wimseEnv, hop wimseHop, what string) check.Result {
	switch {
	case w.served > 0:
		return w.r.Fail("%d of %d requests with %s were served", w.served, w.requests, what)
	case w.failed+w.unclear > 0:
		return w.r.Error("%d of %d requests with %s got no clear answer", w.failed+w.unclear, w.requests, what)
	}
	status, err := e.call(ctx, t, hop, nil)
	if err != nil {
		return w.r.Error("valid WIT and WPT after the attacks: %v", err)
	}
	w.r.Add("control, valid WIT and WPT after the attacks: HTTP %d", status)
	if status < 200 || status >= 300 {
		return w.r.Error("valid credentials were not served after the attacks either (HTTP %d), so the refusals may have another cause", status)
	}
	return w.r.Pass("all %d request(s) with %s were refused", w.requests, what)
}

// note records an attempt whose expected answer the drafts leave open.
func (w *wimseTally) note(label, why string, status int, err error) {
	if err != nil {
		w.r.Add("not asserted, %s: %v (%s)", label, err, why)
		return
	}
	w.r.Add("not asserted, %s: HTTP %d (%s)", label, status, why)
}

// wimseTrustDomain is the authority of a Workload Identifier.
func wimseTrustDomain(id string) (scheme, domain, path string, ok bool) {
	u, err := url.Parse(id)
	if err != nil || u.Scheme == "" || u.Host == "" || strings.Trim(u.Path, "/") == "" {
		return "", "", "", false
	}
	return u.Scheme, u.Host, u.EscapedPath(), true
}
