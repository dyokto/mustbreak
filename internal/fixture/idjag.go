package fixture

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"time"

	"github.com/kanywst/mustbreak/internal/oauth"
)

// IDJAGVuln switches off one refusal each.
type IDJAGVuln struct {
	IgnoreAud        bool   // MB-14: any aud
	AudArrays        bool   // MB-14: an array containing the issuer is enough
	AudErrorStr      string // MB-14: error code for a wrong aud, default invalid_grant
	IgnoreExp        bool   // MB-15
	RejectNearExp    bool   // MB-15: 500 when under 60 seconds are left
	AllowReplay      bool   // MB-16
	ReplayCrashes    bool   // MB-16: 500 on a replay, neither a token nor a refusal
	RejectEverything bool   // control failure
}

// IDJAGConfig is the IdP the TokenAS trusts: its issuer and either a key or
// a JWKS URL to fetch the key from.
type IDJAGConfig struct {
	Issuer  string
	Key     *rsa.PublicKey
	JWKSURL string
	Vuln    IDJAGVuln
}

const skew = 30 * time.Second

func (a *TokenAS) idjagKey() (*rsa.PublicKey, error) {
	if a.IDJAG.Key != nil {
		return a.IDJAG.Key, nil
	}
	if a.IDJAG.JWKSURL == "" {
		return nil, errors.New("no IdP key")
	}
	resp, err := http.Get(a.IDJAG.JWKSURL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var set struct {
		Keys []struct {
			Kty, N, E string
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 == nil && err2 == nil {
			return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
		}
	}
	return nil, errors.New("no RSA key in the IdP JWKS")
}

func (a *TokenAS) idjag(w http.ResponseWriter, clientID, assertion string) {
	v := a.IDJAG.Vuln
	if v.RejectEverything {
		tokenError(w, "invalid_grant")
		return
	}
	key, err := a.idjagKey()
	if err != nil {
		tokenError(w, "invalid_grant")
		return
	}
	j, err := oauth.VerifyRS256(assertion, key)
	if err != nil || j.Header["typ"] != "oauth-id-jag+jwt" || j.Claims["iss"] != a.IDJAG.Issuer || j.Claims["client_id"] != clientID {
		tokenError(w, "invalid_grant")
		return
	}
	if !v.IgnoreAud && !a.audOK(j) {
		e := v.AudErrorStr
		if e == "" {
			e = "invalid_grant"
		}
		tokenError(w, e)
		return
	}
	exp, _ := j.Claims["exp"].(float64)
	left := time.Until(time.Unix(int64(exp), 0))
	if !v.IgnoreExp && left < -skew {
		tokenError(w, "invalid_grant")
		return
	}
	if v.RejectNearExp && left < time.Minute {
		http.Error(w, "token lifetime would be negative", http.StatusInternalServerError)
		return
	}
	jti, _ := j.Claims["jti"].(string)
	a.mu.Lock()
	seen := a.jtis[jti]
	a.jtis[jti] = true
	a.mu.Unlock()
	if seen && v.ReplayCrashes {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if (seen || jti == "") && !v.AllowReplay {
		tokenError(w, "invalid_grant")
		return
	}
	a.issue(w, a.URL())
}

// audOK applies ID-JAG §4.4.1: a string, or an array with exactly one
// element, equal to this AS's issuer.
func (a *TokenAS) audOK(j *oauth.JWT) bool {
	switch v := j.Claims["aud"].(type) {
	case string:
		return v == a.URL()
	case []any:
		if len(v) == 1 || a.IDJAG.Vuln.AudArrays {
			for _, x := range v {
				if x == a.URL() {
					return true
				}
			}
		}
	}
	return false
}
