package cases

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"unicode"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb11 = check.Case{
	ID:    "MB-11",
	Role:  check.RoleAS,
	Title: "redirect_uri that is not an exact match",
	Spec:  "RFC 9700 §2.1, §4.1.3",
	Level: check.MUST,
	Run:   runMB11,
}

// RFC 9700 §2.1 and §4.1.3: exact string matching of redirect_uri, with the
// localhost port of native apps as the only exception. RFC 6749 §4.1.2.1:
// on a mismatch the AS MUST NOT redirect to the given URI. Any redirect to a
// variant, with a code or an error, fails the case, and so does a code sent
// anywhere.
func runMB11(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	c := anyClient(t.P)
	if c == nil || c.RedirectURI == "" {
		return r.Skip("the profile has no client with a redirect_uri")
	}
	_, authz, _, err := endpoints(ctx, t)
	if err != nil {
		return r.Error("metadata: %v", err)
	}
	variants, err := redirectVariants(c.RedirectURI)
	if err != nil {
		return r.Error("redirect_uri %q: %v", c.RedirectURI, err)
	}

	if _, _, res, err := codeFor(ctx, t, authz, c, "S256", nil); err != nil {
		r.Add("control, registered redirect_uri: %s", res.Summary())
		return r.Error("the registered redirect_uri got no code either (%v); check the profile", err)
	}
	r.Add("control, registered redirect_uri: code issued")

	failed, unclear := 0, error(nil)
	for _, v := range variants {
		_, _, res, err := codeFor(ctx, t, authz, c, "S256", func(p url.Values) { p.Set("redirect_uri", v.uri) })
		if err != nil && !errors.Is(err, errNoCode) {
			r.Add("%s (%s): %v", v.name, v.uri, err)
			unclear = err
			continue
		}
		r.Add("%s (%s): %s", v.name, v.uri, res.Summary())
		// A code sent to the registered URI also says the variant matched.
		if res.ReachedRedirect(v.uri) || res.Code() != "" || extends(res.RedirectedTo, v.uri) {
			failed++
		}
	}
	if failed > 0 {
		return r.Fail("the AS accepted %d of %d redirect_uri variants", failed, len(variants))
	}
	if unclear != nil {
		return r.Error("authorization request: %v", unclear)
	}
	return r.Pass("the AS accepted none of the %d redirect_uri variants", len(variants))
}

// extends reports whether loc is uri with parameters after it, also where
// that is no longer valid, such as ?added=1?code=x. A longer path is another
// URI: the registered one, when the variant only lacks its trailing slash.
func extends(loc, uri string) bool {
	rest, ok := strings.CutPrefix(loc, uri)
	return ok && (rest == "" || strings.ContainsAny(rest[:1], "?&#"))
}

type redirectVariant struct{ name, uri string }

// redirectVariants derives near misses of the registered URI: a trailing
// slash added or dropped, the path's letter case flipped, an extra path
// segment, and an added query parameter.
func redirectVariants(registered string) ([]redirectVariant, error) {
	u, err := url.Parse(registered)
	if err != nil {
		return nil, err
	}
	if u.Opaque != "" {
		// com.example.app:callback
		u.Path, u.Opaque, u.OmitHost = u.Opaque, "", true
	}
	with := func(edit func(*url.URL)) string {
		c := *u
		edit(&c)
		return c.String()
	}
	out := []redirectVariant{{"trailing slash", with(func(c *url.URL) {
		if strings.HasSuffix(c.Path, "/") {
			c.Path = strings.TrimSuffix(c.Path, "/")
		} else {
			c.Path += "/"
		}
	})}}
	if flipped := flipCase(u.Path); flipped != u.Path {
		out = append(out, redirectVariant{"letter case", with(func(c *url.URL) { c.Path = flipped })})
	}
	out = append(out,
		redirectVariant{"extra path segment", with(func(c *url.URL) { c.Path = strings.TrimSuffix(c.Path, "/") + "/mustbreak" })},
		redirectVariant{"added query", with(func(c *url.URL) {
			q := c.Query()
			q.Set("mustbreak", "1")
			c.RawQuery = q.Encode()
		})},
	)
	return out, nil
}

func flipCase(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsUpper(r) {
			return unicode.ToLower(r)
		}
		return unicode.ToUpper(r)
	}, s)
}
