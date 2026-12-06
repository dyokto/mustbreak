// Command tokenas serves the token AS from internal/fixture on a fixed
// address, so the rs e2e runs have an issuer that honours the RFC 8707
// resource parameter: client_credentials for confidential-client / s3cret
// returns an RS256 JWT access token whose aud is the resource asked for.
// It only stands in for an AS; the server under test is the resource server.
// It is a test target, not part of mustbreak.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dyokto/mustbreak/internal/fixture"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8190", "address to serve the AS on")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a := fixture.NewTokenAS()
	defer a.Close()
	backend, err := url.Parse(a.Server.URL)
	if err != nil {
		log.Fatal(err)
	}
	// The fixture listens on a random loopback port; serve it on the fixed
	// address and make its issuer and metadata name that address.
	a.Public = "http://" + *addr

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Handler:           httputil.NewSingleHostReverseProxy(backend),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	log.Printf("token AS on %s", a.Public)
	if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
