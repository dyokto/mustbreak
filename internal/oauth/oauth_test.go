package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDiscoverRejectsAnotherIssuer(t *testing.T) {
	var issuer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"` + issuer + `","token_endpoint":"https://elsewhere.example/token"}`))
	}))
	defer srv.Close()

	issuer = "https://elsewhere.example"
	if _, err := Discover(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("metadata for another issuer was used")
	}
	issuer = srv.URL
	if _, err := Discover(context.Background(), srv.Client(), srv.URL+"/"); err != nil {
		t.Fatalf("own metadata: %v", err)
	}
}
