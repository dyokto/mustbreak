package fixture

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kanywst/mustbreak/internal/listen"
)

// cimdMaxBytes is the size CIMD §10.11 recommends as the most to read.
const cimdMaxBytes = 5 * 1024

// EnableCIMD makes the AS resolve https client_id URLs by fetching their
// Client ID Metadata Document. Hosts in public are treated as public names
// even though, in a test, they resolve to loopback.
func (a *AS) EnableCIMD(public ...string) {
	pub := map[string]bool{}
	for _, h := range public {
		pub[h] = true
	}
	if a.Meta == nil {
		a.Meta = map[string]any{}
	}
	a.Meta["client_id_metadata_document_supported"] = true
	hc := &http.Client{
		Timeout: 5 * time.Second,
		// The listener serves a throwaway certificate.
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // test fixture
	}
	if !a.Vuln.FollowRedirects {
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	a.Lookup = func(id string) *ASClient { return a.fetchCIMD(hc, pub, id) }
}

func (a *AS) fetchCIMD(hc *http.Client, public map[string]bool, id string) *ASClient {
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Path == "" || u.Path == "/" {
		return nil
	}
	if !public[u.Hostname()] && specialUse(u.Hostname()) && !a.Vuln.FetchSpecialUse {
		return nil
	}
	resp, err := hc.Get(id)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var r io.Reader = resp.Body
	if !a.Vuln.NoSizeLimit {
		r = io.LimitReader(resp.Body, cimdMaxBytes+1)
	}
	b, err := io.ReadAll(r)
	if err != nil || (!a.Vuln.NoSizeLimit && len(b) > cimdMaxBytes) {
		return nil
	}
	var doc struct {
		ClientID     string   `json:"client_id"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	if doc.ClientID != id && !a.Vuln.SkipClientIDCheck {
		return nil
	}
	return &ASClient{ID: id, RedirectURIs: doc.RedirectURIs}
}

// specialUse reports whether host is, or resolves to, a loopback, private,
// link-local or unspecified address.
func specialUse(host string) bool {
	ips, err := net.LookupIP(host)
	if err != nil {
		return true
	}
	for _, ip := range ips {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return true
		}
	}
	return false
}

// EnableDCR serves RFC 7591 registration at /register.
func (a *AS) EnableDCR() {
	if a.Meta == nil {
		a.Meta = map[string]any{}
	}
	a.Meta["registration_endpoint"] = a.URL() + "/register"
	a.Mux.HandleFunc("/register", a.register)
}

func (a *AS) register(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		listen.JSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_client_metadata"})
		return
	}
	for _, ru := range req.RedirectURIs {
		if !a.Vuln.AllowHTTPRedirect && !dcrRedirectOK(ru) {
			e := a.Vuln.DCRErrorStr
			if e == "" {
				e = "invalid_redirect_uri"
			}
			listen.JSON(w, http.StatusBadRequest, map[string]any{"error": e})
			return
		}
	}
	id := "dcr-" + strings.ReplaceAll(time.Now().Format("150405.000000000"), ".", "")
	a.mu.Lock()
	a.Clients[id] = &ASClient{ID: id, RedirectURIs: req.RedirectURIs}
	a.mu.Unlock()
	listen.JSON(w, http.StatusCreated, map[string]any{"client_id": id, "redirect_uris": req.RedirectURIs})
}

// dcrRedirectOK applies RFC 7591 §5: https, http on the local machine, or a
// non-HTTP scheme.
func dcrRedirectOK(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		if h == "localhost" {
			return true
		}
		ip := net.ParseIP(h)
		return ip != nil && ip.IsLoopback()
	}
	return true
}
