package ckd

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/madstone-tech/cipher-core/internal/core/usecases"
)

// The resolver table covers US1 (chain) and US2 (spoof refusal). Test
// servers map fake host names to httptest TLS endpoints; TXT answers come
// from a fake resolver. See fixture_test.go for the shared plumbing.

const (
	itDomain = "acme.com"
	itEmail  = "alice@acme.com"
	itHosted = "keys.mdstn.dev"
)

// txtResolver adapts a map to TXTResolver for table literals.
type txtResolver map[string][]string

func (f txtResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return f[name], nil
}

func keyHandler(email string, seed byte, extra map[string]interface{}) http.HandlerFunc {
	return serveKey(nil, email, seed, extra)
}

// TestResolve is the US1 chain table (quickstart Story 1 rows).
func TestResolveChain(t *testing.T) {
	sig := newSignedServer(t)
	cases := []struct {
		name        string
		txt         txtResolver
		servers     map[string]http.HandlerFunc
		handlers    map[string]http.HandlerFunc
		email       string
		wantSource  usecases.DiscoveryMethod
		wantFP      string
		wantOutcome map[usecases.DiscoveryMethod]string
	}{
		{
			name:       "txt_same_domain_ok",
			txt:        txtResolver{"_mdstn-cipher.acme.com": {"v=ckd1; url=https://keys.acme.com"}},
			servers:    map[string]http.HandlerFunc{"keys.acme.com": serveKey(t, itEmail, 1, nil)},
			wantSource: usecases.MethodTXT,
			wantFP:     fixtureFP(1),
		},
		{
			name:       "subdomain_ok",
			servers:    map[string]http.HandlerFunc{"mdstn-cipher.acme.com": serveKey(t, itEmail, 2, nil)},
			wantSource: usecases.MethodSubdomain,
			wantFP:     fixtureFP(2),
		},
		{
			name:       "apex_ok",
			servers:    map[string]http.HandlerFunc{"acme.com": serveKey(t, itEmail, 3, nil)},
			wantSource: usecases.MethodApex,
			wantFP:     fixtureFP(3),
		},
		{
			name:       "global_fallback_ok",
			handlers:   map[string]http.HandlerFunc{itHosted: sig.serve(itEmail, 4, nil)},
			wantSource: usecases.MethodGlobal,
			wantFP:     fixtureFP(4),
		},
		{
			name:       "non_ascii_skips_domain",
			txt:        txtResolver{"_mdstn-cipher.açmé.com": {"v=ckd1; url=https://keys.açmé.com"}},
			handlers:   map[string]http.HandlerFunc{itHosted: sig.serveFor("bob@açmé.com")("bob@açmé.com", 4, nil)},
			email:      "bob@açmé.com",
			wantSource: usecases.MethodGlobal,
			wantFP:     fixtureFP(4),
			wantOutcome: map[usecases.DiscoveryMethod]string{
				usecases.MethodTXT:       "skipped_non_ascii",
				usecases.MethodSubdomain: "skipped_non_ascii",
				usecases.MethodApex:      "skipped_non_ascii",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newResolveFixture(t, txtFake(tc.txt), itHosted)
			for name, h := range tc.handlers {
				f.addServer(name, h)
			}
			for name, h := range tc.servers {
				f.addServer(name, h)
			}
			r := f.resolver(ResolverOptions{})

			email := tc.email
			if email == "" {
				email = itEmail
			}
			res := resolveOnce(t, r, email)
			if res.Source != tc.wantSource {
				t.Errorf("source = %q, want %q; methods: %s", res.Source, tc.wantSource, methodsString(res))
			}
			fp := ""
			if res.Key != nil {
				fp = res.Key.Fingerprint
			}
			if fp != tc.wantFP {
				t.Errorf("fingerprint = %q, want %q", fp, tc.wantFP)
			}
			for m, want := range tc.wantOutcome {
				got, ok := outcomeOf(res, m)
				if !ok {
					t.Errorf("method %s missing from results: %s", m, methodsString(res))
					continue
				}
				if got != want {
					t.Errorf("method %s outcome = %q, want %q", m, got, want)
				}
			}
		})
	}

	t.Run("all_unreachable_under_4s", func(t *testing.T) {
		f := newResolveFixture(t, nil, itHosted)
		r := f.resolver(ResolverOptions{})
		start := time.Now()
		res := resolveOnce(t, r, itEmail)
		if el := time.Since(start); el > 4*time.Second {
			t.Errorf("Resolve took %s, want < 4s (SC-003)", el)
		}
		if res.Key != nil {
			t.Errorf("unexpected key from dead fixture: %s", methodsString(res))
		}
	})
}

// TestResolveSpoof is the US2 table (quickstart Story 2 rows).
func TestResolveSpoof(t *testing.T) {
	sig := newSignedServer(t)

	cases := []struct {
		name         string
		txt          txtResolver
		servers      map[string]http.HandlerFunc
		handlers     map[string]http.HandlerFunc
		email        string
		wantSource   usecases.DiscoveryMethod
		wantFP       string
		wantOutcome  map[usecases.DiscoveryMethod]string
		wantConflict bool
	}{
		{
			name:        "txt_offdomain_rejected",
			txt:         txtResolver{"_mdstn-cipher.acme.com": {"v=ckd1; url=https://evil.example"}},
			wantSource:  usecases.MethodGlobal,
			wantOutcome: map[usecases.DiscoveryMethod]string{usecases.MethodTXT: "rejected_target"},
		},
		{
			name: "txt_multiple_ignored",
			txt: txtResolver{"_mdstn-cipher.acme.com": {
				"v=ckd1; url=https://keys.acme.com",
				"v=ckd1; url=https://other.acme.com",
			}},
			wantSource:  usecases.MethodGlobal,
			wantOutcome: map[usecases.DiscoveryMethod]string{usecases.MethodTXT: "multiple_records"},
		},
		{
			name:        "txt_unknown_version",
			txt:         txtResolver{"_mdstn-cipher.acme.com": {"v=ckd9; url=https://keys.acme.com"}},
			wantSource:  usecases.MethodGlobal,
			wantOutcome: map[usecases.DiscoveryMethod]string{usecases.MethodTXT: "unknown_version"},
		},
		{
			name:       "txt_to_hosted_unverified_is_global",
			txt:        txtResolver{"_mdstn-cipher.acme.com": {"v=ckd1; url=https://keys.mdstn.dev"}},
			handlers:   map[string]http.HandlerFunc{itHosted: sig.serve(itEmail, 4, nil)},
			wantSource: usecases.MethodGlobal,
			wantFP:     fixtureFP(4),
			wantOutcome: map[usecases.DiscoveryMethod]string{
				usecases.MethodTXT:    "ok",
				usecases.MethodGlobal: "ok",
			},
		},
		{
			name:       "txt_to_hosted_verified_is_domain",
			txt:        txtResolver{"_mdstn-cipher.acme.com": {"v=ckd1; url=https://keys.mdstn.dev"}},
			handlers:   map[string]http.HandlerFunc{itHosted: sig.serve(itEmail, 4, map[string]interface{}{"domain_verified": true})},
			wantSource: usecases.MethodTXT,
			wantFP:     fixtureFP(4),
			wantOutcome: map[usecases.DiscoveryMethod]string{
				usecases.MethodTXT: "ok",
			},
		},
		{
			name:        "redirect_refused",
			handlers:    map[string]http.HandlerFunc{"acme.com": redirectHandler},
			wantSource:  usecases.MethodGlobal,
			wantOutcome: map[usecases.DiscoveryMethod]string{usecases.MethodApex: "redirect_refused"},
		},
		{
			name:        "oversize_body",
			handlers:    map[string]http.HandlerFunc{"acme.com": oversizeHandler},
			wantSource:  usecases.MethodGlobal,
			wantOutcome: map[usecases.DiscoveryMethod]string{usecases.MethodApex: "bad_response"},
		},
		{
			name:        "email_mismatch",
			handlers:    map[string]http.HandlerFunc{"acme.com": serveKey(t, "mallory@acme.com", 3, nil)},
			wantSource:  usecases.MethodGlobal,
			wantOutcome: map[usecases.DiscoveryMethod]string{usecases.MethodApex: "bad_response"},
		},
		{
			name: "conflict_domain_wins",
			txt:  txtResolver{"_mdstn-cipher.acme.com": {"v=ckd1; url=https://keys.acme.com"}},
			handlers: map[string]http.HandlerFunc{
				"keys.acme.com": serveKey(t, itEmail, 1, nil),
				itHosted:        sig.serve(itEmail, 4, nil),
			},
			wantSource:   usecases.MethodTXT,
			wantFP:       fixtureFP(1),
			wantConflict: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newResolveFixture(t, txtFake(tc.txt), itHosted)
			for name, h := range tc.handlers {
				f.addServer(name, h)
			}
			for name, h := range tc.servers {
				f.addServer(name, h)
			}
			// Cases that expect the global fallback need a working hosted
			// directory to answer; add the signed one unless the case serves
			// its own.
			if !servesHost(tc.handlers) && !servesHost(tc.servers) {
				f.addServer(itHosted, sig.serve(itEmail, 4, nil))
			}
			r := f.resolver(ResolverOptions{})

			email := tc.email
			if email == "" {
				email = itEmail
			}
			res := resolveOnce(t, r, email)
			if res.Source != tc.wantSource {
				t.Errorf("source = %q, want %q; methods: %s", res.Source, tc.wantSource, methodsString(res))
			}
			if tc.wantFP != "" {
				if res.Key == nil || res.Key.Fingerprint != tc.wantFP {
					t.Errorf("fingerprint mismatch: %s", methodsString(res))
				}
			}
			for m, want := range tc.wantOutcome {
				got, ok := outcomeOf(res, m)
				if !ok {
					t.Errorf("method %s missing: %s", m, methodsString(res))
					continue
				}
				if got != want {
					t.Errorf("method %s outcome = %q, want %q", m, got, want)
				}
			}
			if (res.Conflict != nil) != tc.wantConflict {
				t.Errorf("conflict = %+v, want present=%v", res.Conflict, tc.wantConflict)
			}
		})
	}
}

// servesHost reports whether any handler is registered for the hosted host.
func servesHost(m map[string]http.HandlerFunc) bool {
	_, ok := m[itHosted]
	return ok
}

func redirectHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", "https://evil.example/.well-known/mdstn-cipher/x")
	w.WriteHeader(http.StatusFound)
}

func oversizeHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(make([]byte, 17*1024))
}

func resolveOnce(t *testing.T, r *Resolver, email string) *usecases.ResolveResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	res, err := r.Resolve(ctx, email)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return res
}

func outcomeOf(res *usecases.ResolveResult, m usecases.DiscoveryMethod) (string, bool) {
	for _, mr := range res.Methods {
		if mr.Method == m {
			return mr.Outcome, true
		}
	}
	return "", false
}

func methodsString(res *usecases.ResolveResult) string {
	parts := make([]string, 0, len(res.Methods))
	for _, mr := range res.Methods {
		parts = append(parts, string(mr.Method)+":"+mr.Outcome)
	}
	return strings.Join(parts, ", ")
}
