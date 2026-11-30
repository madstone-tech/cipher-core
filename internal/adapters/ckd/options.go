package ckd

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"
)

// ResolverOptions configures the discovery-chain resolver. The zero value is
// production-ready: the pure-Go system resolver for TXT, a no-redirect HTTPS
// client (TLS 1.2+, 2.5 s timeout, 16 KiB body cap), and the pinned hosted
// directory (overridable through CIPHER_CKD_URL).
type ResolverOptions struct {
	// TXT resolves TXT records. nil uses net.Resolver{PreferGo: true}.
	TXT TXTResolver
	// HTTP fetches key documents. nil uses the no-redirect domain client.
	HTTP *http.Client
	// GlobalBaseURL is the hosted directory base. Empty resolves from
	// DefaultMadstoneBaseURL / CIPHER_CKD_URL.
	GlobalBaseURL string
	// DomainTimeout bounds each domain method (default 2.5 s).
	DomainTimeout time.Duration
	// GlobalTimeout bounds the hosted-directory method (default 10 s).
	GlobalTimeout time.Duration
	// DisableDomain skips the TXT, subdomain and apex methods entirely
	// (tests / report mode).
	DisableDomain bool
	// Instances adds connected-instance endpoints (apps only, v0.6.0);
	// empty for CLI, MCP and server consumers.
	Instances []InstanceEndpoint
}

// InstanceEndpoint is one signed-in account's instance. The instance step
// runs first, only for endpoints whose Domains contain the email's domain.
type InstanceEndpoint struct {
	BaseURL string   // https only
	Domains []string // email domains that this account serves
	// Token returns the device access token; it refreshes as needed.
	Token func() (string, error)
}

// TXTResolver reads TXT records (satisfied by *net.Resolver).
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// defaults fills unset options.
func (o ResolverOptions) defaults() ResolverOptions {
	t := o.DomainTimeout
	if t <= 0 {
		t = 2500 * time.Millisecond
	}
	g := o.GlobalTimeout
	if g <= 0 {
		g = 10 * time.Second
	}
	global := o.GlobalBaseURL
	if global == "" {
		global = DefaultMadstoneBaseURL
		if env := os.Getenv("CIPHER_CKD_URL"); env != "" {
			global = env
		}
	}
	return ResolverOptions{
		TXT:           o.TXT,
		HTTP:          o.HTTP,
		GlobalBaseURL: strings.TrimRight(global, "/"),
		DomainTimeout: t,
		GlobalTimeout: g,
		DisableDomain: o.DisableDomain,
		Instances:     o.Instances,
	}
}
