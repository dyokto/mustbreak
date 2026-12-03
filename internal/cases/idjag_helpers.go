package cases

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/kanywst/mustbreak/internal/check"
	"github.com/kanywst/mustbreak/internal/listen"
	"github.com/kanywst/mustbreak/internal/oauth"
	"github.com/kanywst/mustbreak/internal/profile"
)

const (
	idjagGrant = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	idjagTyp   = "oauth-id-jag+jwt"
	// idjagOtherAS is an authorization server the ID-JAG was not meant for.
	idjagOtherAS = "https://other-as.mustbreak.invalid"
)

// idjagSigners keeps one generated IdP key per run, so every case signs
// with the key the AS already fetched.
var idjagSigners sync.Map // *check.Target -> *oauth.Signer

// idjagEnv is what the ID-JAG cases need: mustbreak as the IdP, the client
// and the token endpoint.
type idjagEnv struct {
	signer   *oauth.Signer
	issuer   string
	audience string
	client   *profile.Client
	token    string
	cfg      *profile.IDJAG
}

// idjagSetup checks the profile and the AS metadata. A non-nil result means
// the case should return it.
func idjagSetup(ctx context.Context, t *check.Target, r *check.Recorder) (*idjagEnv, *check.Result) {
	stop := func(res check.Result) (*idjagEnv, *check.Result) { return nil, &res }
	cfg, c := t.P.IDJAG, t.P.ConfidentialClient
	if cfg == nil {
		return stop(r.Skip("the profile has no idjag section"))
	}
	if c == nil {
		return stop(r.Skip("ID-JAG needs a confidential_client in the profile"))
	}
	m, err := t.Metadata(ctx)
	if err != nil {
		return stop(r.Error("metadata: %v", err))
	}
	if !m.Has("grant_types_supported", idjagGrant) {
		return stop(r.Skip("grant_types_supported does not list %s", idjagGrant))
	}
	env := &idjagEnv{client: c, token: m.String("token_endpoint"), cfg: cfg, issuer: cfg.Issuer, audience: cfg.Audience}
	if env.audience == "" {
		env.audience = m.String("issuer")
	}
	if cfg.Key != "" {
		s, err := oauth.LoadSigner(cfg.Key, cfg.KeyID)
		if err != nil {
			return stop(r.Error("idjag.key: %v", err))
		}
		env.signer = s
	} else {
		if t.Listener == nil {
			return stop(r.Error("no idjag.key and no listener to serve a generated key from"))
		}
		v, _ := idjagSigners.LoadOrStore(t, oauth.NewSigner())
		env.signer = v.(*oauth.Signer)
		t.Listener.Handle("/jwks", func(w http.ResponseWriter, _ *http.Request) {
			listen.JSON(w, 200, env.signer.JWKS())
		})
	}
	if env.issuer == "" {
		env.issuer = t.PublicURL
	}
	return env, nil
}

// claims is a valid ID-JAG (ID-JAG -06 §3.1) that expires in five minutes.
func (e *idjagEnv) claims(now time.Time) map[string]any {
	sub := e.cfg.Subject
	if sub == "" {
		sub = "mb-alice"
	}
	c := map[string]any{
		"iss": e.issuer, "sub": sub, "aud": e.audience, "client_id": e.client.ID,
		"jti": oauth.Random(12), "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
	if e.cfg.Resource != "" {
		c["resource"] = e.cfg.Resource
	}
	if e.cfg.Scope != "" {
		c["scope"] = e.cfg.Scope
	}
	return c
}

func (e *idjagEnv) sign(claims map[string]any) (string, error) {
	return e.signer.Sign(idjagTyp, claims)
}

// exchange presents an ID-JAG at the token endpoint.
func (e *idjagEnv) exchange(ctx context.Context, t *check.Target, assertion string) (oauth.TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", idjagGrant)
	form.Set("assertion", assertion)
	return oauth.Token(ctx, t.HTTP, e.token, check.Auth(e.client), form)
}

// control shows a valid ID-JAG is exchanged; without it a refusal below
// says nothing.
func (e *idjagEnv) control(ctx context.Context, t *check.Target, r *check.Recorder) *check.Result {
	a, err := e.sign(e.claims(t.Time()))
	if err != nil {
		res := r.Error("signing: %v", err)
		return &res
	}
	tr, err := e.exchange(ctx, t, a)
	if err != nil {
		res := r.Error("token request: %v", err)
		return &res
	}
	r.Add("control, valid ID-JAG: %s", tr)
	if !tr.OK() {
		res := r.Error("a valid ID-JAG was not exchanged (%s); check the idjag section and that the AS trusts the issuer %s", tr, e.issuer)
		return &res
	}
	return nil
}
