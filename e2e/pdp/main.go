// Command pdp serves the AuthZEN PDP from internal/fixture on a fixed
// address, so the quick start has a target for MB-20 that runs offline.
// --fail-open switches off its refusals: it then evaluates a request that is
// missing a required attribute instead of answering 400, and evaluates a
// broken batch item as if it were complete. Its policy allows mb-alice to
// read and nothing else. It is a test target, not part of mustbreak.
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
	addr := flag.String("listen", "127.0.0.1:8181", "address to serve the PDP on")
	failOpen := flag.Bool("fail-open", false, "evaluate requests that are missing a required attribute")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	p := fixture.NewPDP(fixture.PDPVuln{EvaluateIncomplete: *failOpen, BatchItemOpen: *failOpen})
	defer p.Close()
	// The fixture listens on a random loopback port; serve it on the fixed
	// address and make its discovery document name that address.
	p.DiscoveryPDP = "http://" + *addr
	backend, err := url.Parse(p.URL())
	if err != nil {
		log.Fatal(err)
	}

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
	log.Printf("AuthZEN PDP on http://%s (fail-open: %t)", *addr, *failOpen)
	if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
