package ckd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/madstone-tech/cipher-core/internal/core/entities"
	"github.com/madstone-tech/cipher-core/internal/core/usecases"
)

// Client implements the CKDClient interface as a thin wrapper over the
// discovery-chain Resolver. The resolver path is authoritative; the legacy
// two-step lookup (domain → hosted directory) was replaced in 069.
type Client struct {
	resolver *Resolver
	cache    usecases.CKDCacheRepository
}

// DefaultMadstoneBaseURL is the production hosted directory. Pin here and in
// docs/ckd-protocol.md; CIPHER_CKD_URL may override it per environment.
const DefaultMadstoneBaseURL = "https://keys.mdstn.dev"

// NewClient creates a new CKD client backed by the discovery resolver. A nil
// cache is accepted: the resolver never caches; callers that pass one keep
// it for the TOFU usecase layer above this adapter.
func NewClient(cache usecases.CKDCacheRepository) *Client {
	return &Client{
		resolver: NewResolver(ResolverOptions{
			GlobalBaseURL: globalBaseURLEnv(),
		}),
		cache: cache,
	}
}

// NewClientWithBaseURL creates a CKD client whose hosted-directory lookups
// go to a custom base URL (testing). A nil cache disables nothing here: the
// adapter never caches.
func NewClientWithBaseURL(baseURL string) *Client {
	return &Client{
		resolver: NewResolver(ResolverOptions{GlobalBaseURL: baseURL}),
	}
}

// NewClientWithResolver builds a client over an existing resolver (wiring
// and tests).
func NewClientWithResolver(resolver *Resolver) *Client {
	return &Client{resolver: resolver}
}

// globalBaseURLEnv resolves the hosted-directory base from the environment.
func globalBaseURLEnv() string {
	if env := os.Getenv("CIPHER_CKD_URL"); env != "" {
		return env
	}
	return DefaultMadstoneBaseURL
}

// Resolve implements the CKDResolver port over the client's chain.
func (c *Client) Resolve(ctx context.Context, email string) (*usecases.ResolveResult, error) {
	return c.resolver.Resolve(ctx, email)
}

// LookupKey looks up a public key via the discovery chain and caches the
// result (TOFU write; the read-side cache belongs to the usecase layer).
// Integrity failures (tampered or unsigned hosted-directory responses,
// unknown service key id) surface instead of collapsing into "not found": a
// failed check is evidence, not absence.
func (c *Client) LookupKey(ctx context.Context, email string) (*usecases.CKDPublicKey, error) {
	result, err := c.resolver.Resolve(ctx, email)
	if err != nil {
		return nil, err
	}
	if result.Key != nil {
		if c.cache != nil {
			c.cacheKey(ctx, email, result.Key)
		}
		return result.Key, nil
	}
	// Record any global-stage integrity failure as evidence, preserving the
	// original verification message (unknown key id, missing headers, …).
	if c.resolver.recordOutcome != nil {
		if orig, ok := c.resolver.recordOutcome[usecases.MethodGlobal]; ok {
			return nil, fmt.Errorf("%w: %s", entities.ErrKDIntegrity, orig.Error())
		}
	}
	return nil, fmt.Errorf("no public key found for %s - ask them to run 'mdstn-cipher keys publish'", email)
}

// LookupKeyFromURL performs a CKD lookup against a specific URL (testing).
// It runs a one-off fetch through the shared domain fetch path.
func (c *Client) LookupKeyFromURL(ctx context.Context, url, email string) (*usecases.CKDPublicKey, error) {
	client := newDomainClient(10 * time.Second)
	key, _, err := fetchDomainKey(ctx, client, strings.TrimSuffix(url, keySuffixOf(url)), email, nil)
	return key, err
}

// keySuffixOf returns the well-known path suffix of a URL ("" for bare base
// URLs); LookupKeyFromURL receives full target URLs in tests, so the fetch
// base is derived by stripping it.
func keySuffixOf(url string) string {
	idx := strings.Index(url, "/.well-known/mdstn-cipher/")
	if idx < 0 {
		return ""
	}
	return url[idx:]
}

// cacheKey stores a key in the local cache.
func (c *Client) cacheKey(ctx context.Context, email string, key *usecases.CKDPublicKey) {
	now := time.Now().Unix()
	entry := &usecases.CKDCacheEntry{
		Email:       email,
		KeyType:     key.KeyType,
		PublicKey:   key.PublicKey,
		Fingerprint: key.Fingerprint,
		FirstSeen:   now,
		LastSeen:    now,
	}

	// Attempt to cache but don't fail the lookup if it doesn't work
	if err := c.cache.Set(ctx, entry); err != nil {
		slog.Warn("failed to cache CKD key", "error", err)
	}
}

// ErrNoKey is returned when no discovery method has an answer.
var ErrNoKey = errors.New("no public key found")
