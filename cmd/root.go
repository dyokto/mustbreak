package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dyokto/mustbreak/internal/cases"
	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/hostile"
	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
	"github.com/dyokto/mustbreak/internal/profile"
	"github.com/dyokto/mustbreak/internal/report"
)

// version is set by the release build with -X, which only works on a variable
// without an initializer that runs. go install has no such flag, so there it
// comes from the module version.
var version string

func init() {
	if version == "" {
		version = moduleVersion()
	}
}

func moduleVersion() string {
	// A build in a checkout has no checksum, and its version is a guess.
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Sum != "" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return "dev"
}

var errThreshold = errors.New("fail-on threshold reached")

type flags struct {
	cases    []string
	profile  string
	json     bool
	failOn   string
	insecure bool
	cacert   string
	cert     string
	key      string
	timeout  time.Duration
	wait     time.Duration
	verbose  bool
	report   string
	role     string

	issuer   string
	resource string
	listen   string
	run      string
	runLimit time.Duration
	loginURL string
	url      string
}

func Execute() int {
	root := NewRootCmd()
	if err := root.Execute(); err != nil {
		if errors.Is(err, errThreshold) {
			return 2
		}
		fmt.Fprintln(os.Stderr, "mustbreak:", err)
		return 1
	}
	return 0
}

func NewRootCmd() *cobra.Command {
	var fl flags
	root := &cobra.Command{
		Use:   "mustbreak",
		Short: "Negative tests for OAuth, MCP authorization, ID-JAG and AuthZEN implementations",
		Long: `mustbreak sends the requests a spec says an implementation must refuse and
checks that it does. Pick the subcommand by the role of the target.

Run it against your own deployment or a local build, not services you do
not own.`,
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	pf := root.PersistentFlags()
	pf.StringSliceVar(&fl.cases, "case", nil, "run only these cases (MB-05,MB-07)")
	pf.StringVar(&fl.profile, "profile", "", "target-specific setup (YAML)")
	pf.BoolVar(&fl.json, "json", false, "print JSON")
	pf.StringVar(&fl.failOn, "fail-on", "", "exit 2 if a case at this level or stronger fails or cannot run, or if none of them ran (must|should|any)")
	pf.StringVar(&fl.report, "report", "", "also write a Markdown report to this file: the request and the answer behind every fail and error")
	pf.BoolVar(&fl.insecure, "insecure", false, "do not verify the target's TLS certificate (local builds only)")
	pf.StringVar(&fl.cacert, "cacert", "", "PEM CA bundle that the target's TLS certificate must chain to, instead of the system roots")
	pf.StringVar(&fl.cert, "cert", "", "PEM client certificate to present to the target (mutual TLS); needs --key")
	pf.StringVar(&fl.key, "key", "", "PEM private key for --cert")
	pf.DurationVar(&fl.timeout, "timeout", 10*time.Second, "time limit per HTTP request")
	pf.DurationVar(&fl.wait, "wait", 0, "how long to wait for the target to act on its own (default 3s, client 60s)")
	pf.BoolVarP(&fl.verbose, "verbose", "v", false, "print the evidence for every case, not only fails and errors")

	list := &cobra.Command{
		Use:     "list",
		Short:   "List every case, its role and spec level",
		Args:    cobra.NoArgs,
		Example: `  mustbreak list --role rs`,
		RunE: func(c *cobra.Command, _ []string) error {
			all, err := listed(fl)
			if err != nil {
				return err
			}
			if fl.json {
				return report.ListJSON(c.OutOrStdout(), all)
			}
			report.List(c.OutOrStdout(), all)
			return nil
		},
	}
	list.Flags().StringVar(&fl.role, "role", "", "list only the cases for this role (as|rs|client|pdp)")

	as := &cobra.Command{
		Use:   "as",
		Short: "Test an authorization server",
		Example: `  mustbreak as --profile mustbreak.yaml
  mustbreak as --profile mustbreak.yaml --case MB-09,MB-11 -v`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return run(c.Context(), c.OutOrStdout(), c.ErrOrStderr(), check.RoleAS, fl)
		},
	}
	as.Flags().StringVar(&fl.issuer, "issuer", "", "issuer identifier of the authorization server")

	rs := &cobra.Command{
		Use:   "rs",
		Short: "Test a resource server (an MCP server or gateway, a WIMSE workload, or any bearer-protected API)",
		Example: `  mustbreak rs --resource http://127.0.0.1:8000/mcp
  mustbreak rs --profile mustbreak.yaml --fail-on must`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return run(c.Context(), c.OutOrStdout(), c.ErrOrStderr(), check.RoleRS, fl)
		},
	}
	rs.Flags().StringVar(&fl.resource, "resource", "", "URL of the protected resource")
	rs.Flags().StringVar(&fl.issuer, "issuer", "", "issuer identifier of its authorization server")

	client := &cobra.Command{
		Use:   "client",
		Short: "Serve a hostile RS / AS / OP and test the client that connects to it",
		Example: `  mustbreak client --run 'my-client connect {url}'
  mustbreak client --profile mustbreak.yaml --login-url http://127.0.0.1:4180/oauth2/start`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return run(c.Context(), c.OutOrStdout(), c.ErrOrStderr(), check.RoleClient, fl)
		},
	}
	client.Flags().StringVar(&fl.listen, "listen", "", "address for the hostile server (default 127.0.0.1:8443)")
	client.Flags().StringVar(&fl.run, "run", "", "command that makes the client connect once; {url} is the hostile MCP URL, {client_id}, {client_secret} and {issuer} a pre-registered client (MB-33)")
	client.Flags().DurationVar(&fl.runLimit, "run-timeout", 30*time.Second, "time limit for one run of the --run command")
	client.Flags().StringVar(&fl.loginURL, "login-url", "", "URL that starts a login at a web client; mustbreak acts as the browser")

	pdp := &cobra.Command{
		Use:     "pdp",
		Short:   "Test an AuthZEN policy decision point",
		Example: `  mustbreak pdp --url http://127.0.0.1:8181 --fail-on must`,
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return run(c.Context(), c.OutOrStdout(), c.ErrOrStderr(), check.RolePDP, fl)
		},
	}
	pdp.Flags().StringVar(&fl.url, "url", "", "base URL of the PDP")

	root.AddCommand(list, as, rs, client, pdp)
	return root
}

func run(ctx context.Context, w, errw io.Writer, role check.Role, fl flags) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var min check.Level
	if fl.failOn != "" {
		l, err := check.ParseFailOn(fl.failOn)
		if err != nil {
			return err
		}
		min = l
	}
	selected, err := cases.Select(role, fl.cases)
	if err != nil {
		return err
	}
	p := &profile.Profile{}
	if fl.profile != "" {
		if p, err = profile.Load(fl.profile); err != nil {
			return err
		}
	}
	if fl.run != "" && fl.loginURL != "" {
		return errors.New("client: --run and --login-url are two ways to drive the client; give one")
	}
	applyFlags(p, fl)
	if err := checkURLs(role, p); err != nil {
		return err
	}
	if fl.report != "" {
		// Before the run, which can take minutes.
		// Not truncated: a run that stops here leaves an older report alone.
		f, err := os.OpenFile(fl.report, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			return fmt.Errorf("--report: %w", err)
		}
		_ = f.Close()
	}

	t, target, cleanup, err := setup(role, p, fl, errw)
	if err != nil {
		return err
	}
	defer cleanup()

	limit := 2 * time.Minute
	if role == check.RoleClient {
		// The longest client case makes six attempts.
		limit = 6*(fl.runLimit+t.Wait) + time.Minute
	}
	var progress func(check.Outcome)
	if !fl.json {
		fmt.Fprintf(w, "mustbreak %s: %s %s\n\n", version, role, target)
		progress = report.Lines(w, fl.verbose)
	}
	outs := check.Run(ctx, selected, t, limit, progress)
	r := report.New(version, role, target, outs)
	if fl.json {
		if err := report.JSON(w, r); err != nil {
			return err
		}
	} else {
		report.Summary(w, r)
	}
	if fl.report != "" {
		if err := os.WriteFile(fl.report, []byte(report.Markdown(r)), 0o600); err != nil {
			return fmt.Errorf("--report: %w", err)
		}
	}
	if fl.failOn != "" {
		failed, unchecked := check.Tripped(outs, min)
		if failed > 0 {
			return errThreshold
		}
		if unchecked > 0 {
			fmt.Fprintf(errw, "mustbreak: %d case(s) at or above %s could not run; --fail-on cannot vouch for them\n", unchecked, min)
			return errThreshold
		}
		if !check.Ran(outs, min) {
			fmt.Fprintf(errw, "mustbreak: every case at or above %s was skipped; --fail-on has nothing to vouch for\n", min)
			return errThreshold
		}
	}
	return nil
}

// listed is the cases list prints: all, or narrowed by --role and --case.
func listed(fl flags) ([]check.Case, error) {
	role := check.Role(fl.role)
	switch role {
	case "":
		if len(fl.cases) > 0 {
			return cases.Find(fl.cases)
		}
		return cases.All(), nil
	case check.RoleAS, check.RoleRS, check.RoleClient, check.RolePDP:
		return cases.Select(role, fl.cases)
	}
	return nil, fmt.Errorf("--role: want as, rs, client or pdp, got %q", fl.role)
}

// checkURLs refuses a target that is no URL, which would otherwise come back
// as the same error from every case.
func checkURLs(role check.Role, p *profile.Profile) error {
	type field struct{ name, value string }
	var fields []field
	switch role {
	case check.RoleAS:
		fields = []field{{"issuer", p.Issuer}, {"public_url", p.PublicURL}, {"private_url", p.PrivateURL}}
	case check.RoleRS:
		fields = []field{{"issuer", p.Issuer}, {"resource", p.Resource}, {"public_url", p.PublicURL}}
		if p.WIMSE != nil {
			fields = append(fields, field{"wimse.url", p.WIMSE.URL})
		}
	case check.RoleClient:
		fields = []field{{"login URL", p.Client.LoginURL}}
	case check.RolePDP:
		fields = []field{{"PDP URL", p.PDP.URL}}
	}
	for _, f := range fields {
		if f.value == "" {
			continue
		}
		u, err := url.Parse(f.value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("%s: %s %q is not an http or https URL", role, f.name, f.value)
		}
	}
	return nil
}

func applyFlags(p *profile.Profile, fl flags) {
	if fl.issuer != "" {
		p.Issuer = fl.issuer
	}
	if fl.resource != "" {
		p.Resource = fl.resource
	}
	if fl.listen != "" {
		p.Listen = fl.listen
	}
	// A flag also replaces the other way to drive the client in the profile.
	if fl.run != "" {
		p.Client.Run, p.Client.LoginURL = fl.run, ""
	}
	if fl.loginURL != "" {
		p.Client.LoginURL, p.Client.Run = fl.loginURL, ""
	}
	if fl.url != "" {
		p.PDP.URL = fl.url
	}
	if fl.wait != 0 {
		p.Client.Wait = fl.wait
	}
}

// clientTLS is the TLS configuration for requests to the target.
func clientTLS(fl flags) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if fl.insecure {
		cfg.InsecureSkipVerify = true //nolint:gosec // opt-in for local builds
	}
	if fl.cacert != "" {
		pemBytes, err := os.ReadFile(fl.cacert)
		if err != nil {
			return nil, fmt.Errorf("--cacert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("--cacert: no certificate in %s", fl.cacert)
		}
		cfg.RootCAs = pool
	}
	if (fl.cert == "") != (fl.key == "") {
		return nil, errors.New("--cert and --key go together")
	}
	if fl.cert != "" {
		pair, err := tls.LoadX509KeyPair(fl.cert, fl.key)
		if err != nil {
			return nil, fmt.Errorf("--cert/--key: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

func setup(role check.Role, p *profile.Profile, fl flags, errw io.Writer) (*check.Target, string, func(), error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tlsConfig, err := clientTLS(fl)
	if err != nil {
		return nil, "", func() {}, err
	}
	tr.TLSClientConfig = tlsConfig
	hc := &http.Client{Transport: tr, Timeout: fl.timeout, CheckRedirect: oauth.NoRedirect}
	t := &check.Target{P: p, HTTP: hc, Wait: 3 * time.Second}
	if fl.wait != 0 {
		t.Wait = fl.wait
	}
	nop := func() {}

	switch role {
	case check.RoleAS, check.RoleRS:
		var target string
		if role == check.RoleAS {
			if p.Issuer == "" {
				return nil, "", nop, errors.New("as: --issuer (or issuer in the profile) is required")
			}
			target = p.Issuer
		} else {
			target = p.Resource
			if target == "" && p.WIMSE != nil {
				target = p.WIMSE.URL
			}
			if target == "" {
				return nil, "", nop, errors.New("rs: --resource (or resource or wimse.url in the profile) is required")
			}
		}
		addr := p.Listen
		if addr == "" {
			addr = "127.0.0.1:0"
		}
		useTLS := !strings.HasPrefix(p.PublicURL, "http://")
		var cert, key string
		if p.TLS != nil {
			cert, key = p.TLS.Cert, p.TLS.Key
		}
		l, err := listen.Start(addr, useTLS, cert, key)
		if err != nil {
			return nil, "", nop, fmt.Errorf("listener: %w", err)
		}
		t.Listener = l
		t.PublicURL = strings.TrimSuffix(p.PublicURL, "/")
		if t.PublicURL == "" {
			t.PublicURL = l.URL()
		}
		t.PrivateURL = strings.TrimSuffix(p.PrivateURL, "/")
		if t.PrivateURL == "" && specialUse(t.PublicURL) {
			t.PrivateURL = t.PublicURL
		}
		return t, target, func() { _ = l.Close() }, nil

	case check.RoleClient:
		addr := p.Listen
		if addr == "" {
			addr = "127.0.0.1:8443"
		}
		var cert, key string
		if p.TLS != nil {
			cert, key = p.TLS.Cert, p.TLS.Key
		}
		l, err := listen.Start(addr, p.TLS != nil, cert, key)
		if err != nil {
			return nil, "", nop, fmt.Errorf("listener: %w", err)
		}
		t.Hostile = hostile.New(l)
		t.Wait = p.Client.Wait
		if t.Wait == 0 {
			t.Wait = 60 * time.Second
			if p.Client.Run != "" || p.Client.LoginURL != "" {
				t.Wait = 3 * time.Second
			}
		}
		switch {
		case p.Client.LoginURL != "":
			b := hostile.Browser{LoginURL: p.Client.LoginURL, HTTP: hc}
			if dn := p.Client.Downstream; dn != nil {
				b.Downstream = &hostile.Downstream{TokenURL: dn.TokenURL, ClientID: dn.ID, Secret: dn.Secret, RedirectURI: dn.RedirectURI}
			}
			t.Driver = b
		case p.Client.Run != "":
			t.Driver = hostile.Command{Line: p.Client.Run, Timeout: fl.runLimit, Log: logWriter(fl.verbose, errw)}
		default:
			t.Driver = hostile.Manual{Out: errw, Wait: t.Wait}
		}
		return t, t.Hostile.MCPURL(), func() { _ = l.Close() }, nil

	case check.RolePDP:
		if p.PDP.URL == "" {
			return nil, "", nop, errors.New("pdp: --url (or pdp.url in the profile) is required")
		}
		return t, p.PDP.URL, nop, nil
	}
	return nil, "", nop, fmt.Errorf("unknown role %q", role)
}

func logWriter(verbose bool, w io.Writer) io.Writer {
	if verbose {
		return w
	}
	return nil
}

// specialUse reports whether u's host is, or resolves to, a special-use
// address (RFC 6890): loopback, private, link-local, unspecified.
func specialUse(u string) bool {
	pu, err := url.Parse(u)
	if err != nil {
		return false
	}
	ips, err := net.LookupIP(pu.Hostname())
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
			return false
		}
	}
	return true
}
