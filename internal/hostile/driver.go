package hostile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"github.com/dyokto/mustbreak/internal/oauth"
)

// Outcome is how one connection attempt by the client under test ended.
type Outcome struct {
	OK     bool
	Detail string
	// TimedOut means the client was stopped, so what it did not do proves
	// nothing.
	TimedOut bool
	// Unavailable means the client answered with a status about load, not
	// about the response it got.
	Unavailable bool
	// Output is what the client showed: the command's output or the last
	// page body.
	Output string
}

// Driver makes the client under test connect once to the hostile server.
type Driver interface {
	Connect(ctx context.Context, s *Server) Outcome
}

// RegisteredDriver is a Driver whose client can be set up with the hostile
// server's Registration (MB-33).
type RegisteredDriver interface {
	Driver
	// UsesRegistration reports whether the client gets the secret, PinsIssuer
	// whether it is also told which issuer the secret belongs to.
	UsesRegistration() bool
	PinsIssuer() bool
}

// BrowserDriver is a Driver for web clients: mustbreak is the browser, so a
// case can also run two sessions side by side (MB-12).
type BrowserDriver interface {
	Driver
	// Login starts a login in b and follows it, stopping at any host other
	// than the client's and the hostile server's.
	Login(ctx context.Context, b *oauth.Browser, s *Server) (oauth.Walk, error)
	// Visit opens u in b and follows it the same way.
	Visit(ctx context.Context, b *oauth.Browser, u string, s *Server) (oauth.Walk, error)
	NewBrowser() *oauth.Browser
}

// Command runs a shell command per attempt with {url} replaced by the
// hostile MCP URL, and {client_id}, {client_secret} and {issuer} by the
// pre-registered client. Exit status 0 is OK.
type Command struct {
	Line    string
	Timeout time.Duration
	Log     io.Writer
}

func (c Command) UsesRegistration() bool { return strings.Contains(c.Line, "{client_secret}") }
func (c Command) PinsIssuer() bool       { return strings.Contains(c.Line, "{issuer}") }

func (c Command) Connect(ctx context.Context, s *Server) Outcome {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	reg := s.Registration()
	line := strings.NewReplacer("{url}", s.MCPURL(), "{client_id}", reg.ID, "{client_secret}", reg.Secret, "{issuer}", reg.Issuer).Replace(c.Line)
	out, err := Shell(ctx, line, nil)
	if c.Log != nil {
		fmt.Fprintf(c.Log, "$ %s\n%s", line, out)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return Outcome{Detail: fmt.Sprintf("client command stopped after %s", timeout), Output: out, TimedOut: true}
	}
	if err != nil {
		detail := fmt.Sprintf("client command: %v", err)
		if last := lastLine(out); last != "" {
			detail += ": " + last
		}
		return Outcome{Detail: detail, Output: out}
	}
	return Outcome{OK: true, Detail: "client command exited 0", Output: out}
}

// lastLine is the last line of a command's output, cut to a readable length:
// usually where it says why it failed.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	last := []rune(strings.TrimSpace(lines[len(lines)-1]))
	if len(last) > 200 {
		return string(last[:200]) + "..."
	}
	return string(last)
}

// Shell runs line with sh -c in its own process group, so a timeout kills
// everything it started. stdout goes to the returned string; stderr goes
// there too unless errOut is set.
func Shell(ctx context.Context, line string, errOut io.Writer) (string, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", line)
	ownGroup(cmd)
	cmd.WaitDelay = 2 * time.Second
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if errOut != nil {
		cmd.Stderr = errOut
	}
	err := cmd.Run()
	return out.String(), err
}

// Manual prints the URL and waits for the client to finish talking to the
// hostile server: an MCP request served with a token, or quiet for Quiet
// after the last request.
type Manual struct {
	Out   io.Writer
	Wait  time.Duration
	Quiet time.Duration
}

func (m Manual) Connect(ctx context.Context, s *Server) Outcome {
	fmt.Fprintf(m.Out, "mustbreak: connect the client to %s (waiting up to %s)\n", s.MCPURL(), m.Wait)
	deadline := time.Now().Add(m.Wait)
	quiet := m.Quiet
	if quiet == 0 {
		quiet = 3 * time.Second
	}
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if s.MCPServed() > 0 {
			return Outcome{OK: true, Detail: "the client reached the MCP endpoint with a token"}
		}
		reqs := s.Requests("/")
		if len(reqs) > 0 && time.Since(reqs[len(reqs)-1].Time) > quiet {
			return Outcome{Detail: "the client went quiet without reaching the MCP endpoint with a token"}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return Outcome{Detail: "timed out waiting for the client"}
}

// Browser drives a web client from its login URL.
type Browser struct {
	LoginURL string
	HTTP     *http.Client
	// Downstream, when set, is a client of the web client (the client under
	// test is itself an AS, as dex is). A login that ends in a redirect to
	// its redirect_uri is redeemed there, and the ID Token's claims become
	// part of the Output.
	Downstream *Downstream
}

type Downstream struct {
	TokenURL    string
	ClientID    string
	Secret      string
	RedirectURI string
}

func (d Browser) NewBrowser() *oauth.Browser { return oauth.NewBrowser(d.HTTP) }

func (d Browser) follow(s *Server) func(*url.URL) bool {
	login, _ := url.Parse(d.LoginURL)
	hostileURL, _ := url.Parse(s.URL())
	return func(u *url.URL) bool {
		return (login != nil && u.Host == login.Host) || (hostileURL != nil && u.Host == hostileURL.Host)
	}
}

func (d Browser) Login(ctx context.Context, b *oauth.Browser, s *Server) (oauth.Walk, error) {
	return b.Follow(ctx, d.LoginURL, d.follow(s))
}

func (d Browser) Visit(ctx context.Context, b *oauth.Browser, u string, s *Server) (oauth.Walk, error) {
	return b.Follow(ctx, u, d.follow(s))
}

func (d Browser) Connect(ctx context.Context, s *Server) Outcome {
	w, err := d.Login(ctx, d.NewBrowser(), s)
	if err != nil {
		return Outcome{Detail: err.Error()}
	}
	o := WalkOutcome(w)
	o.Output = w.Body
	if dn := d.Downstream; o.OK && dn != nil && w.Stopped != "" && oauth.SameRedirect(dn.RedirectURI, w.Stopped) {
		o.Output += d.redeem(ctx, dn, oauth.ResponseParams(w.Stopped).Get("code"))
	}
	return o
}

// redeem exchanges the downstream code and returns the ID Token claims as
// text.
func (d Browser) redeem(ctx context.Context, dn *Downstream, code string) string {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {dn.RedirectURI}}
	tr, err := oauth.Token(ctx, d.HTTP, dn.TokenURL, oauth.ClientAuth{ID: dn.ClientID, Secret: dn.Secret}, form)
	if err != nil {
		return "\ndownstream token request: " + err.Error()
	}
	j, err := oauth.ParseUnverified(tr.IDToken)
	if err != nil {
		return "\ndownstream token response: " + tr.String()
	}
	b, _ := json.Marshal(j.Claims)
	return "\ndownstream ID Token claims: " + string(b)
}

// WalkOutcome reads a browser walk as success or failure: an error status,
// or a redirect carrying error=, is a failure.
func WalkOutcome(w oauth.Walk) Outcome {
	last := w.Last()
	if w.Stopped != "" {
		if oauth.ResponseParams(w.Stopped).Get("error") != "" {
			return Outcome{Detail: "login ended in a redirect with error: " + last.String()}
		}
		return Outcome{OK: true, Detail: "login ended in a redirect: " + last.String()}
	}
	if w.Status >= 400 {
		return Outcome{Unavailable: Unavailable(w), Detail: fmt.Sprintf("login ended on HTTP %d at %s", w.Status, last.URL)}
	}
	return Outcome{OK: true, Detail: fmt.Sprintf("login ended on HTTP %d at %s", w.Status, last.URL)}
}

// Unavailable reports whether a walk ended on a rate limit, or on a proxy
// that got no answer from the client.
func Unavailable(w oauth.Walk) bool {
	switch w.Status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}
