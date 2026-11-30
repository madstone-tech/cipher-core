package ckd_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/madstone-tech/cipher-core/internal/adapters/ckd"
)

// TestClientResolveDelegates covers the CKDResolver port on the adapter
// client (the wiring the usecase consumes).
func TestClientResolveDelegates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Unsigned: the resolver marks the global method signature_invalid;
		// the client surfaces that evidence instead of "not found".
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"email":"x@y.z","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","fingerprint":"fp","created_at":1,"key_type":"x25519"}`))
	}))
	defer server.Close()

	client := ckd.NewClientWithBaseURL(server.URL)
	res, err := client.Resolve(context.Background(), "x@y.z")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if res == nil || len(res.Methods) == 0 {
		t.Fatalf("resolve returned no methods")
	}
	// With an unsigned stub the global answer is refused; the client must
	// report an integrity failure, not a silent miss.
	if _, err := client.LookupKey(context.Background(), "x@y.z"); err == nil {
		t.Error("unsigned hosted-directory answer must surface an integrity error")
	}
}

// TestNewClientWithResolver covers the resolver-injection constructor.
func TestNewClientWithResolver(t *testing.T) {
	resolver := ckd.NewResolver(ckd.ResolverOptions{DisableDomain: true, GlobalBaseURL: "https://keys.invalid.example"})
	client := ckd.NewClientWithResolver(resolver)
	if _, err := client.LookupKey(context.Background(), "a@b.c"); err == nil {
		t.Error("lookup against a dead directory must fail")
	}
}
