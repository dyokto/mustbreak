// Command target is a deliberately broken OAuth authorization server for
// the README demo, and nothing else. It is the AS from internal/fixture with
// three refusals switched off: it accepts code_challenge_method=plain,
// redeems a code with any code_verifier, and matches redirect_uri by prefix.
// With --fixed it keeps every refusal. Never run it off loopback.
package main

import (
	"flag"
	"log"
	"net"
	"net/http/httptest"

	"github.com/dyokto/mustbreak/internal/fixture"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:19409", "loopback address to serve on")
	fixed := flag.Bool("fixed", false, "keep every refusal")
	flag.Parse()
	vuln := fixture.ASVuln{AllowPlain: true, SkipVerifierCheck: true, PrefixRedirect: true}
	if *fixed {
		vuln = fixture.ASVuln{}
	}
	as := fixture.NewAS(vuln)
	// The fixture listens on a random port. Move it to a fixed one so every
	// render prints the same URLs.
	as.Server.Close()
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	as.Server = httptest.NewUnstartedServer(as.Mux)
	_ = as.Server.Listener.Close()
	as.Server.Listener = ln
	as.Server.Start()
	log.Printf("demo AS on %s (fixed=%t)", as.URL(), *fixed)
	select {}
}
