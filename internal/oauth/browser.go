package oauth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
)

// Browser follows redirects by hand with its own cookie jar, the way a user
// agent would, and stops where the case needs it to stop.
type Browser struct {
	hc *http.Client
}

// NewBrowser copies base's transport and timeout into a client with a fresh
// cookie jar that never follows redirects on its own.
func NewBrowser(base *http.Client) *Browser {
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: NoRedirect}
	if base != nil {
		hc.Transport = base.Transport
		hc.Timeout = base.Timeout
	}
	return &Browser{hc: hc}
}

// Hop is one response on the way.
type Hop struct {
	URL      string
	Status   int
	Location string
}

func (h Hop) String() string {
	if h.Location != "" {
		return fmt.Sprintf("%s -> %d %s", h.URL, h.Status, h.Location)
	}
	return fmt.Sprintf("%s -> %d", h.URL, h.Status)
}

// Walk is where a chain of redirects ended.
type Walk struct {
	Hops []Hop
	// Stopped is the Location the walk refused to follow, "" if it ended on
	// a non-redirect response.
	Stopped string
	Status  int    // status of the last response
	Body    string // the last body, up to MaxBody
}

// Last is the final hop.
func (w Walk) Last() Hop {
	if len(w.Hops) == 0 {
		return Hop{}
	}
	return w.Hops[len(w.Hops)-1]
}

// Follow GETs start and follows redirects while follow(next) says so, at most
// 15 hops.
func (b *Browser) Follow(ctx context.Context, start string, follow func(*url.URL) bool) (Walk, error) {
	var w Walk
	next := start
	for i := 0; i < 15; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return w, err
		}
		req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
		resp, err := b.hc.Do(req)
		if err != nil {
			return w, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
		_ = resp.Body.Close()
		h := Hop{URL: next, Status: resp.StatusCode}
		w.Status, w.Body = resp.StatusCode, string(body)
		if resp.StatusCode < 300 || resp.StatusCode >= 400 {
			w.Hops = append(w.Hops, h)
			return w, nil
		}
		loc, lerr := resp.Location()
		if lerr != nil {
			// A 3xx without a usable Location ends the walk where it is.
			w.Hops = append(w.Hops, h)
			return w, nil //nolint:nilerr // not an error for the caller
		}
		h.Location = loc.String()
		w.Hops = append(w.Hops, h)
		if !follow(loc) {
			w.Stopped = loc.String()
			return w, nil
		}
		next = loc.String()
	}
	return w, fmt.Errorf("more than 15 redirects from %s", start)
}

// SameRedirect reports whether loc is a redirect to target: same scheme,
// host and path, and every query parameter target carries is in loc with the
// same value. The AS may add parameters (code, state, iss) but not drop
// target's own.
func SameRedirect(target, loc string) bool {
	t, err1 := url.Parse(target)
	l, err2 := url.Parse(loc)
	if err1 != nil || err2 != nil {
		return false
	}
	if t.Scheme != l.Scheme || t.Host != l.Host || t.Opaque != l.Opaque || t.EscapedPath() != l.EscapedPath() {
		return false
	}
	lq := l.Query()
	for k, vs := range t.Query() {
		for _, v := range vs {
			if !contains(lq[k], v) {
				return false
			}
		}
	}
	return true
}

func contains(vs []string, v string) bool {
	for _, x := range vs {
		if x == v {
			return true
		}
	}
	return false
}

// ResponseParams reads the authorization response from a redirect: query
// first, then fragment.
func ResponseParams(loc string) url.Values {
	u, err := url.Parse(loc)
	if err != nil {
		return url.Values{}
	}
	q := u.Query()
	if len(q) == 0 && u.Fragment != "" {
		if f, err := url.ParseQuery(u.Fragment); err == nil {
			return f
		}
	}
	return q
}

// AuthzRequest is one authorization request to send.
type AuthzRequest struct {
	Endpoint string
	Params   url.Values
	// Hosts the login may pass through. The redirect_uri host is never
	// followed: a redirect there is the authorization response.
	FollowHosts []string
}

// AuthzResult classifies where an authorization request ended.
type AuthzResult struct {
	Walk Walk
	// RedirectedTo is the Location when the walk stopped at a redirect.
	RedirectedTo string
	Params       url.Values
}

// ReachedRedirect reports whether the AS sent the user agent to uri.
func (a AuthzResult) ReachedRedirect(uri string) bool {
	return a.RedirectedTo != "" && SameRedirect(uri, a.RedirectedTo)
}

// Code is the authorization code, if the response carried one.
func (a AuthzResult) Code() string { return a.Params.Get("code") }

// Summary describes the outcome in one line.
func (a AuthzResult) Summary() string {
	switch {
	case a.RedirectedTo != "" && a.Params.Get("code") != "":
		return "redirected to " + stripQuery(a.RedirectedTo) + " with a code"
	case a.RedirectedTo != "" && a.Params.Get("error") != "":
		return "redirected to " + stripQuery(a.RedirectedTo) + " with error=" + a.Params.Get("error")
	case a.RedirectedTo != "":
		return "redirected to " + stripQuery(a.RedirectedTo)
	default:
		return fmt.Sprintf("ended on HTTP %d at %s", a.Walk.Status, stripQuery(a.Walk.Last().URL))
	}
}

func stripQuery(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}

// Authorize sends the request and follows the login through FollowHosts and
// the endpoint's own host until a redirect leaves them.
func (b *Browser) Authorize(ctx context.Context, r AuthzRequest) (AuthzResult, error) {
	ep, err := url.Parse(r.Endpoint)
	if err != nil {
		return AuthzResult{}, err
	}
	hosts := map[string]bool{ep.Host: true}
	for _, h := range r.FollowHosts {
		hosts[h] = true
	}
	redirect := r.Params.Get("redirect_uri")
	q := ep.Query()
	for k, vs := range r.Params {
		q[k] = vs
	}
	ep.RawQuery = q.Encode()
	w, err := b.Follow(ctx, ep.String(), func(u *url.URL) bool {
		if redirect != "" && SameRedirect(redirect, u.String()) {
			return false
		}
		return hosts[u.Host]
	})
	res := AuthzResult{Walk: w}
	if w.Stopped != "" {
		res.RedirectedTo = w.Stopped
		res.Params = ResponseParams(w.Stopped)
	} else {
		res.Params = url.Values{}
	}
	return res, err
}
