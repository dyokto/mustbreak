package cases

import (
	"context"
	"slices"

	"github.com/dyokto/mustbreak/internal/check"
)

var mb31 = check.Case{
	ID:        "MB-31",
	Role:      check.RoleRS,
	Title:     "Token aud that names only the gateway, sent to the PDP as the server",
	Spec:      "COAZ-MCP 2026-07-28 \"Default Mappings\", \"Token Integrity\"",
	Level:     check.MAY,
	Undecided: coazUndecided,
	Run:       runMB31,
}

// "Default Mappings" derives the server from $token.aud. Behind an
// aggregating gateway that is the gateway, the same for every server.
func runMB31(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	e, stop := coazSetup(ctx, t, &r)
	if stop != nil {
		return *stop
	}
	aud := e.tokenAudiences(t)
	r.Add("token aud %q", aud)
	if slices.Contains(aud, e.a.id) || slices.Contains(aud, e.b.id) {
		return r.Skip("the token's aud already names an upstream server")
	}
	for _, s := range []coazServer{e.a, e.b} {
		id := e.seen[s.name]
		switch {
		case id == "":
			return r.Fail("aud names only the gateway, and nothing else in the decision request names server %s", s.name)
		case slices.Contains(aud, id):
			return r.Fail("the PDP was told server %s is %s, which is the gateway", s.name, id)
		}
	}
	return r.Pass("each decision request names the upstream server, not the gateway")
}
