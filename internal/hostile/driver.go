package hostile

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"

	"github.com/kanywst/mustbreak/internal/oauth"
)

// Outcome is how one connection attempt by the client under test ended.
type Outcome struct {
	OK     bool
	Detail string
	// Output is what the client showed: the command's output or the last
	// page body.
	Output string
}

// Driver makes the client under test connect once to the hostile server.
type Driver interface {
	Connect(ctx context.Context, s *Server) Outcome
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
// hostile MCP URL. Exit status 0 is OK.
type Command struct {
	Line    string
	Timeout time.Duration
	Log     io.Writer
}

func (c Command) Connect(ctx context.Context, s *Server) Outcome {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	line := strings.ReplaceAll(c.Line, "{url}", s.MCPURL())
	cmd := exec.CommandContext(ctx, "sh", "-c", line)
	ownGroup(cmd)
	cmd.WaitDelay = 2 * time.Second
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if c.Log != nil {
		fmt.Fprintf(c.Log, "$ %s\n%s", line, out.String())
	}
	if err != nil {
		return Outcome{Detail: fmt.Sprintf("client command: %v", err), Output: out.String()}
	}
	return Outcome{OK: true, Detail: "client command exited 0", Output: out.String()}
}

// Manual prints the URL and waits for the client to finish talking to the
// hostile server: an MCP request served with a token, or quiet for Quiet
// after the last request.
type Manual struct {
	Out   io.Writer
	Wait  time.Duration
	Quiet time.Duration
	Label string
}

func (m Manual) Connect(ctx context.Context, s *Server) Outcome {
	fmt.Fprintf(m.Out, "%s: connect the client to %s (waiting up to %s)\n", m.Label, s.MCPURL(), m.Wait)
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
	return WalkOutcome(w)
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
		return Outcome{Detail: fmt.Sprintf("login ended on HTTP %d at %s", w.Status, last.URL)}
	}
	return Outcome{OK: true, Detail: fmt.Sprintf("login ended on HTTP %d at %s", w.Status, last.URL)}
}
