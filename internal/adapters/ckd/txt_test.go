package ckd

import (
	"context"
	"strings"
	"testing"
)

// parseTXTPointer turns one TXT record body (all strings joined) into a
// pointer, or an outcome when the record is not usable.

func TestParseTXTPointer(t *testing.T) {
	cases := []struct {
		name     string
		record   string
		wantURL  string
		wantCode string // "" = parsed ok
	}{
		{"valid record", "v=ckd1; url=https://keys.acme.com", "https://keys.acme.com", ""},
		{"path prefix allowed", "v=ckd1; url=https://acme.com/cipher", "https://acme.com/cipher", ""},
		{"multi-string join", "v=ckd1; url=https://keys.acme", "https://keys.acme", ""},
		{"extra keys ignored", "v=ckd1; url=https://keys.acme.com; tone=calm", "https://keys.acme.com", ""},
		{"whitespace trimmed", " v=ckd1 ;  url=https://keys.acme.com ", "https://keys.acme.com", ""},
		{"missing url", "v=ckd1; tone=calm", "", "unknown_version"},
		{"empty record", "", "", "no_record"},
		{"non-https", "v=ckd1; url=http://keys.acme.com", "", "unknown_version"},
		{"userinfo", "v=ckd1; url=https://bob@keys.acme.com", "", "unknown_version"},
		{"query", "v=ckd1; url=https://keys.acme.com/c?x=1", "", "unknown_version"},
		{"fragment", "v=ckd1; url=https://keys.acme.com/c#f", "", "unknown_version"},
		{"wrong version", "v=ckd2; url=https://keys.acme.com", "", "unknown_version"},
		{"no version", "url=https://keys.acme.com", "", "no_record"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, outcome := parseTXTPointer(tc.record)
			if tc.wantCode != "" {
				if outcome != tc.wantCode {
					t.Errorf("outcome = %q, want %q", outcome, tc.wantCode)
				}
				return
			}
			if outcome != "" {
				t.Fatalf("unexpected rejection %q for %q", outcome, tc.record)
			}
			if p.BaseURL != tc.wantURL {
				t.Errorf("BaseURL = %q, want %q", p.BaseURL, tc.wantURL)
			}
			wantHost := tc.wantURL
			if i := strings.Index(wantHost, "//"); i >= 0 {
				wantHost = wantHost[i+2:]
			}
			if i := strings.Index(wantHost, "/"); i >= 0 {
				wantHost = wantHost[:i]
			}
			if got := p.TargetHost; got != wantHost {
				t.Errorf("TargetHost = %q, want %q", got, wantHost)
			}
		})
	}
}

func TestParseTXTPointerMultiStringJoin(t *testing.T) {
	// The TXT record arrives as multiple strings that must be joined before
	// parsing (RFC 7208-style concatenation).
	batch := []string{"v=ckd1; url=ht", "tps://keys.acme.com"}
	p, outcome := parseTXTPointer(strings.Join(batch, ""))
	if outcome != "" {
		t.Fatalf("joined record rejected: %q", outcome)
	}
	if p.BaseURL != "https://keys.acme.com" {
		t.Errorf("BaseURL = %q, want https://keys.acme.com", p.BaseURL)
	}
}

// FuzzParseTXTPointer never panics on any input.
func FuzzParseTXTPointer(f *testing.F) {
	seeds := []string{
		"v=ckd1; url=https://keys.acme.com",
		"v=ckd1",
		"",
		"v=ckd1; url=http://x",
		"v=ckd1; url=https://;url=https://",
		"v=ckd1; url=https://" + strings.Repeat("a", 300),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, record string) {
		p, _ := parseTXTPointer(record)
		if p != nil && p.BaseURL != "" && !strings.HasPrefix(p.BaseURL, "https://") {
			t.Errorf("parsed non-https BaseURL %q from %q", p.BaseURL, record)
		}
	})
}

func TestTargetAllowed(t *testing.T) {
	cases := []struct {
		name        string
		target      string
		emailDomain string
		hostedHost  string
		want        bool
	}{
		{"exact domain", "keys.acme.com", "acme.com", "keys.mdstn.dev", true},
		{"subdomain", "a.b.acme.com", "acme.com", "keys.mdstn.dev", true},
		{"apex itself", "acme.com", "acme.com", "keys.mdstn.dev", true},
		{"label boundary evilacme", "evilacme.com", "acme.com", "keys.mdstn.dev", false},
		{"suffix not boundary", "notacme.com", "acme.com", "keys.mdstn.dev", false},
		{"trailing dot normalizes", "keys.acme.com.", "acme.com", "keys.mdstn.dev", true},
		{"uppercase normalizes", "KEYS.ACME.COM", "acme.com", "keys.mdstn.dev", true},
		{"hosted directory", "keys.mdstn.dev", "acme.com", "keys.mdstn.dev", true},
		{"hosted host from CIPHER_CKD_URL", "keys.staging.example", "acme.com", "keys.staging.example", true},
		{"unrelated host", "evil.example", "acme.com", "keys.mdstn.dev", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := targetAllowed(tc.target, tc.emailDomain, tc.hostedHost)
			if got != tc.want {
				t.Errorf("targetAllowed(%q, %q, %q) = %v, want %v", tc.target, tc.emailDomain, tc.hostedHost, got, tc.want)
			}
		})
	}
}

// txtFake serves fixed TXT answers.
type txtFake map[string][]string

func (f txtFake) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if recs, ok := f[name]; ok {
		return recs, nil
	}
	return nil, nil
}

func TestFetchTXTPointerMultipleRecords(t *testing.T) {
	// Two v=ckd1 records: ignore all (multiple_records).
	r := &Resolver{opts: ResolverOptions{}.defaults()}
	_, outcome, err := r.fetchTXTPointer(context.Background(), txtFake{
		"_mdstn-cipher.acme.com": {
			"v=ckd1; url=https://keys.acme.com",
			"v=ckd1; url=https://other.acme.com",
		},
	}, "acme.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if outcome != outcomeMultipleRecords {
		t.Errorf("outcome = %q, want %q", outcome, outcomeMultipleRecords)
	}
}
