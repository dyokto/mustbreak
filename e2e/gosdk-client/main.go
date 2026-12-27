// Command gosdk-client is the MCP client from the go-sdk auth example with
// the browser replaced: it follows the authorization URL itself and hands the
// redirect's code, state and iss back to the SDK. mustbreak runs it once per
// attempt with the hostile MCP URL. With a client ID and secret it uses them
// instead of dynamic registration, bound to the issuer when that is given.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

const redirectURL = "http://localhost:3142/callback"

func fetchCode(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
	hc := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, args.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		return nil, fmt.Errorf("authorization endpoint answered %d without a redirect", resp.StatusCode)
	}
	q := loc.Query()
	return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
}

func main() {
	args := os.Args[1:]
	if len(args) != 1 && len(args) != 3 && len(args) != 4 {
		log.Fatal("usage: gosdk-client <mcp-url> [<client-id> <client-secret> [<issuer>]]")
	}
	cfg := &auth.AuthorizationCodeHandlerConfig{
		RedirectURL:              redirectURL,
		AuthorizationCodeFetcher: fetchCode,
	}
	if len(args) == 1 {
		cfg.DynamicClientRegistrationConfig = &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{
				ClientName:   "mustbreak e2e",
				RedirectURIs: []string{redirectURL},
			},
		}
	} else {
		cfg.PreregisteredClient = &oauthex.ClientCredentials{
			ClientID:         args[1],
			ClientSecretAuth: &oauthex.ClientSecretAuth{ClientSecret: args[2]},
		}
		if len(args) == 4 {
			cfg.PreregisteredClient.Issuer = args[3]
		}
	}
	h, err := auth.NewAuthorizationCodeHandler(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := mcp.NewClient(&mcp.Implementation{Name: "mustbreak-e2e", Version: "0"}, nil)
	s, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: args[0], OAuthHandler: h}, nil)
	if err != nil {
		log.Fatal(errors.Join(errors.New("connect"), err))
	}
	defer s.Close()
	if _, err := s.ListTools(ctx, nil); err != nil {
		log.Fatal(err)
	}
	fmt.Println("connected")
}
