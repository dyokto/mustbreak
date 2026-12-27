// Package listen is mustbreak's own listener. Cases mount handlers on it and
// read back every request and connection it saw, which is how a case knows
// whether a target fetched, followed or forwarded something.
package listen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Request is one request the listener received.
type Request struct {
	Time   time.Time
	Method string
	Path   string
	Query  url.Values
	Header http.Header
	Body   string
	Remote string
}

type Server struct {
	srv *http.Server
	ln  net.Listener
	tls bool

	mu       sync.Mutex
	handlers map[string]http.HandlerFunc
	prefixes map[string]http.HandlerFunc
	reqs     []Request
	conns    []*conn
}

// Start listens on addr. With certFile/keyFile empty and useTLS set, it
// serves a throwaway self-signed certificate.
func Start(addr string, useTLS bool, certFile, keyFile string) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{handlers: map[string]http.HandlerFunc{}, prefixes: map[string]http.HandlerFunc{}}
	ln = &countingListener{Listener: ln, s: s}
	if useTLS {
		var cert tls.Certificate
		if certFile != "" {
			cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		} else {
			cert, err = selfSigned()
		}
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		s.tls = true
	}
	s.ln = ln
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// Addr is the host:port actually bound.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// URL is the listener's own base URL.
func (s *Server) URL() string {
	scheme := "http"
	if s.tls {
		scheme = "https"
	}
	return scheme + "://" + s.Addr()
}

func (s *Server) Close() error { return s.srv.Close() }

// Handle mounts h on an exact path. A path ending in "/" matches everything
// under it.
func (s *Server) Handle(path string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.HasSuffix(path, "/") {
		s.prefixes[path] = h
		return
	}
	s.handlers[path] = h
}

// Reset forgets handlers, requests and connections.
func (s *Server) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers = map[string]http.HandlerFunc{}
	s.prefixes = map[string]http.HandlerFunc{}
	s.reqs = nil
	s.conns = nil
}

// Requests returns the requests whose path starts with prefix.
func (s *Server) Requests(prefix string) []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Request
	for _, r := range s.reqs {
		if strings.HasPrefix(r.Path, prefix) {
			out = append(out, r)
		}
	}
	return out
}

// ForgetConns starts the count of ConnsFor over. Connections already open
// stay out of it.
func (s *Server) ForgetConns() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns = nil
}

// ConnsFor counts the TCP connections accepted since the last Reset or
// ForgetConns that may be about path: they asked for it, or sent something
// that never became a request, as a client that gives up on the certificate
// does. A connection that only asked for other paths, or sent nothing, is not
// counted.
func (s *Server) ConnsFor(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.conns {
		if c.sent && (len(c.paths) == 0 || slices.Contains(c.paths, path)) {
			n++
		}
	}
	return n
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	s.mu.Lock()
	s.reqs = append(s.reqs, Request{
		Time: time.Now(), Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(),
		Header: r.Header.Clone(), Body: string(body), Remote: r.RemoteAddr,
	})
	for _, c := range s.conns {
		if c.RemoteAddr().String() == r.RemoteAddr {
			c.paths = append(c.paths, r.URL.Path)
		}
	}
	h := s.handlers[r.URL.Path]
	if h == nil {
		best := ""
		for p, ph := range s.prefixes {
			if strings.HasPrefix(r.URL.Path, p) && len(p) > len(best) {
				best, h = p, ph
			}
		}
	}
	s.mu.Unlock()
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h(w, r)
}

type countingListener struct {
	net.Listener
	s *Server
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	cc := &conn{Conn: c, s: l.s}
	l.s.mu.Lock()
	l.s.conns = append(l.s.conns, cc)
	l.s.mu.Unlock()
	return cc, nil
}

// conn records what a connection was used for, below TLS.
type conn struct {
	net.Conn
	s     *Server
	sent  bool
	paths []string
}

func (c *conn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.s.mu.Lock()
		c.sent = true
		c.s.mu.Unlock()
	}
	return n, err
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "mustbreak"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost", "host.docker.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// JSON writes v as a JSON response.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = jsonEncode(w, v)
}
