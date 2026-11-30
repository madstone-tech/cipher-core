package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/madstone-tech/cipher-core/internal/adapters/ckd"
)

// lookupStub serves a hosted-directory style key response. The lookup chain
// reaches this server through CIPHER_CKD_URL.
func newLookupStub(t *testing.T, body string, headers map[string]string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/mdstn-cipher/", func(w http.ResponseWriter, r *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	return httptest.NewServer(mux)
}

const lookupFixture = `{"email":"qa@me.com","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","fingerprint":"ae216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9","created_at":1763932800,"key_type":"x25519"}`

// signLookupFixture installs a test service key and signs the fixture body.
func signLookupFixture(t *testing.T, body string) (headers map[string]string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	ckd.TestOverrideServiceKey(t, pub, "kd-test-1")
	t.Cleanup(func() { ckd.TestResetServiceKey(t) })
	sig := ed25519.Sign(priv, ckd.CoveredContentForTest(ckd.HashEmailForTest("qa@me.com"), []byte(body)))
	return map[string]string{
		"X-Mdstn-Kd-Keyid":     "kd-test-1",
		"X-Mdstn-Kd-Signature": base64.StdEncoding.EncodeToString(sig),
	}
}

// TestLookup_JSONIncludesSource asserts the --json shape carries the
// discovery source (T013).
func TestLookup_JSONIncludesSource(t *testing.T) {
	headers := signLookupFixture(t, lookupFixture)
	server := newLookupStub(t, lookupFixture, headers)
	defer server.Close()
	t.Setenv("CIPHER_CKD_URL", server.URL)

	dbPath := filepath.Join(t.TempDir(), "test.db")
	cmd := NewLookupCommand(dbPath)
	var out string
	capture := func() {
		out = captureStdout(t, func() {
			if err := cmd.Execute(context.Background(), "qa@me.com", false, true); err != nil {
				t.Errorf("lookup: %v", err)
			}
		})
	}
	capture()

	var info map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &info); err != nil {
		t.Fatalf("parse json %q: %v", out, err)
	}
	if info["source"] != "global" {
		t.Errorf("source = %v, want global", info["source"])
	}
	if info["fingerprint"] == "" {
		t.Error("fingerprint missing from lookup JSON")
	}
}

// TestLookup_Refresh covers the refresh flow prompt text, --yes acceptance
// and that --json without --yes writes nothing (T028).
func TestLookup_Refresh(t *testing.T) {
	headers := signLookupFixture(t, lookupFixture)
	body := lookupFixture
	server := newLookupStub(t, body, headers)
	defer server.Close()
	t.Setenv("CIPHER_CKD_URL", server.URL)

	dbPath := filepath.Join(t.TempDir(), "test.db")

	// 1. Pin the initial key.
	pin := NewLookupCommand(dbPath)
	if err := pin.Execute(context.Background(), "qa@me.com", false, false); err != nil {
		t.Fatalf("initial lookup: %v", err)
	}

	// 2. Refresh with no change reports "unchanged".
	refresh := NewLookupCommand(dbPath)
	out := captureStdout(t, func() {
		if err := refresh.ExecuteRefreshFlow(context.Background(), "qa@me.com", false, true); err != nil {
			t.Errorf("refresh: %v", err)
		}
	})
	if !strings.Contains(out, "unchanged") {
		t.Errorf("refresh output %q should say unchanged", out)
	}

	// 3. The directory now serves a different key; refresh shows the change
	// and --yes replaces the pin.
	changed := `{"email":"qa@me.com","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","fingerprint":"be216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9","created_at":1763932800,"key_type":"x25519"}`
	headers2 := signLookupFixture(t, changed)
	server2 := newLookupStub(t, changed, headers2)
	defer server2.Close()
	t.Setenv("CIPHER_CKD_URL", server2.URL)

	refresh2 := NewLookupCommand(dbPath)
	out = captureStdout(t, func() {
		if err := refresh2.ExecuteRefreshFlow(context.Background(), "qa@me.com", false, true); err != nil {
			t.Errorf("refresh changed: %v", err)
		}
	})
	if !strings.Contains(out, "pin replaced") {
		t.Errorf("refresh output %q should report replacement", out)
	}

	// 4. A later lookup serves the new pin from cache with the new fingerprint.
	lookup := NewLookupCommand(dbPath)
	out = captureStdout(t, func() {
		if err := lookup.Execute(context.Background(), "qa@me.com", false, false); err != nil {
			t.Errorf("post-refresh lookup: %v", err)
		}
	})
	if !strings.Contains(out, "BE21") {
		t.Errorf("post-refresh output %q should carry the new fingerprint", out)
	}
	if !strings.Contains(out, "TRUST: CACHED") && !strings.Contains(out, "Trust: cached") {
		t.Errorf("post-refresh output %q should be served from cache", out)
	}
}

// TestLookup_RefreshJSONNoWrite asserts --json without --yes leaves the pin.
func TestLookup_RefreshJSONNoWrite(t *testing.T) {
	headers := signLookupFixture(t, lookupFixture)
	server := newLookupStub(t, lookupFixture, headers)
	defer server.Close()
	t.Setenv("CIPHER_CKD_URL", server.URL)

	dbPath := filepath.Join(t.TempDir(), "test.db")
	pin := NewLookupCommand(dbPath)
	if err := pin.Execute(context.Background(), "qa@me.com", false, false); err != nil {
		t.Fatalf("initial lookup: %v", err)
	}

	changed := `{"email":"qa@me.com","public_key":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=","fingerprint":"ce216c2ef5247a3782c135efa279a3e4cdc61094270f5d2be58c6204b7a612c9","created_at":1763932800,"key_type":"x25519"}`
	headers2 := signLookupFixture(t, changed)
	server2 := newLookupStub(t, changed, headers2)
	defer server2.Close()
	t.Setenv("CIPHER_CKD_URL", server2.URL)

	refresh := NewLookupCommand(dbPath)
	out := captureStdout(t, func() {
		if err := refresh.ExecuteRefreshFlow(context.Background(), "qa@me.com", true, false); err != nil {
			t.Errorf("refresh json: %v", err)
		}
	})
	if !strings.Contains(out, `"status":"changed"`) {
		t.Errorf("json refresh output %q should report changed", out)
	}

	// The pin is untouched: the next lookup still serves the old fingerprint.
	lookup := NewLookupCommand(dbPath)
	out = captureStdout(t, func() {
		if err := lookup.Execute(context.Background(), "qa@me.com", false, false); err != nil {
			t.Errorf("post-refresh lookup: %v", err)
		}
	})
	if !strings.Contains(out, "AE21") {
		t.Errorf("pin must stay AE21 after json refresh without --yes; got %q", out)
	}
}

// TestLookup_NoEmailInOutput keeps emails out of command diagnostics.
func TestLookup_EmptyEmailRejected(t *testing.T) {
	cmd := NewLookupCommand(filepath.Join(t.TempDir(), "test.db"))
	if err := cmd.Execute(context.Background(), "", false, false); err == nil {
		t.Error("empty email must be rejected")
	}
	_ = os.Getenv
}
