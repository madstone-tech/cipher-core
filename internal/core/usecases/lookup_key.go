package usecases

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/madstone-tech/cipher-core/internal/core/entities"
)

// LookupKeyRequest contains the email to look up.
type LookupKeyRequest struct {
	Email string
}

// LookupKeyResponse contains the public key resolved from CKD.
type LookupKeyResponse struct {
	PublicKey   []byte
	Fingerprint string
	KeyType     string
	FromCache   bool
	// Source names where the key came from: cache on a cache hit, otherwise
	// the resolver's discovery method.
	Source DiscoveryMethod
	// Conflict is set when a domain answer and the global answer disagree.
	// Cache hits never carry one.
	Conflict *KeyConflict
}

// LookupKey resolves a recipient's public key via the CKD discovery chain,
// using a local TOFU cache. The cache-check → network-resolve → cache-write
// chain is owned entirely by this usecase. A pinned key is never replaced by
// a network answer (FR-005); use Refresh and AcceptRefresh for that.
type LookupKey struct {
	client   CKDClient
	resolver CKDResolver
	cache    CKDCacheRepository
	logger   Logger
}

// NewLookupKey creates a new LookupKey usecase. resolver may be nil (the
// legacy CKDClient path is used on a cache miss); callers that construct it
// with a resolver get the full discovery chain, source reporting and
// conflict surfacing.
func NewLookupKey(client CKDClient, cache CKDCacheRepository, logger Logger) *LookupKey {
	return &LookupKey{
		client: client,
		cache:  cache,
		logger: logger,
	}
}

// NewLookupKeyWithResolver creates a LookupKey usecase that runs the
// discovery chain on a cache miss.
func NewLookupKeyWithResolver(client CKDClient, resolver CKDResolver, cache CKDCacheRepository, logger Logger) *LookupKey {
	return &LookupKey{
		client:   client,
		resolver: resolver,
		cache:    cache,
		logger:   logger,
	}
}

// Execute resolves the public key for the given email address.
// On a cache hit it updates LastSeen and returns FromCache: true with
// Source: cache.
// On a cache miss it resolves through the discovery chain, pins the key in
// the cache with its source, and returns Source and any Conflict.
func (uc *LookupKey) Execute(ctx context.Context, req *LookupKeyRequest) (*LookupKeyResponse, error) {
	if req.Email == "" {
		return nil, fmt.Errorf("lookup key: email must not be empty")
	}

	// Cache hit? A pinned key is authoritative (TOFU): it is never replaced
	// by a network answer.
	cached, err := uc.cache.Get(ctx, req.Email, "")
	if err == nil && cached != nil {
		// Update last-seen timestamp
		cached.LastSeen = time.Now().Unix()
		if setErr := uc.cache.Set(ctx, cached); setErr != nil {
			uc.logger.Warn("lookup key: failed to update cache last-seen", map[string]interface{}{
				"error": setErr.Error(),
			})
		}
		uc.logger.Debug("lookup key: cache hit", nil)
		keyType := cached.KeyType
		if keyType == "" {
			keyType = DefaultCKDKeyType
		}
		source := cached.Source
		if source == "" {
			source = MethodCache
		}
		return &LookupKeyResponse{
			PublicKey:   cached.PublicKey,
			Fingerprint: cached.Fingerprint,
			KeyType:     keyType,
			FromCache:   true,
			Source:      source,
		}, nil
	}

	// Cache miss — resolve through the discovery chain when a resolver is
	// wired, otherwise the legacy client path.
	if uc.resolver != nil {
		return uc.resolveAndPin(ctx, req)
	}

	uc.logger.Debug("lookup key: cache miss, fetching from network", nil)
	ckdKey, err := uc.client.LookupKey(ctx, req.Email)
	if err != nil {
		uc.logger.Error("lookup key: CKD network fetch failed", map[string]interface{}{
			"error": err.Error(),
		})
		return nil, fmt.Errorf("lookup key: %w", err)
	}

	return &LookupKeyResponse{
		PublicKey:   ckdKey.PublicKey,
		Fingerprint: ckdKey.Fingerprint,
		KeyType:     ckdKey.KeyType,
		FromCache:   false,
		Source:      uc.pinAndSource(ctx, req.Email, ckdKey, MethodGlobal, nil),
	}, nil
}

// resolveAndPin runs the resolver chain, pins the key and builds the
// response with source and conflict.
func (uc *LookupKey) resolveAndPin(ctx context.Context, req *LookupKeyRequest) (*LookupKeyResponse, error) {
	result, err := uc.resolver.Resolve(ctx, req.Email)
	if err != nil {
		uc.logger.Error("lookup key: discovery resolve failed", map[string]interface{}{
			"error": err.Error(),
		})
		return nil, fmt.Errorf("lookup key: %w", err)
	}

	if result.Source == "" || result.Key == nil {
		// Any recorded per-method integrity failure surfaces instead of
		// collapsing into "not found": a failed check is evidence (FR-005).
		for _, m := range result.Methods {
			if m.Outcome == "signature_invalid" {
				return nil, fmt.Errorf("%w: %s method answer failed integrity", entities.ErrKDIntegrity, m.Method)
			}
		}
		return nil, fmt.Errorf("no public key found — ask the recipient to run 'mdstn-cipher keys publish'")
	}

	uc.pinAndSource(ctx, req.Email, result.Key, result.Source, result.Conflict)

	outcome := make(map[string]interface{}, len(result.Methods))
	for _, m := range result.Methods {
		outcome[string(m.Method)] = m.Outcome
	}
	uc.logger.Info("lookup key: resolved", outcome)

	return &LookupKeyResponse{
		PublicKey:   result.Key.PublicKey,
		Fingerprint: result.Key.Fingerprint,
		KeyType:     result.Key.KeyType,
		FromCache:   false,
		Source:      result.Source,
		Conflict:    result.Conflict,
	}, nil
}

// pinAndSource writes the cache pin (best effort) and returns the display
// source. A cache write failure never fails the lookup.
func (uc *LookupKey) pinAndSource(ctx context.Context, email string, key *CKDPublicKey, source DiscoveryMethod, conflict *KeyConflict) DiscoveryMethod {
	keyType := key.KeyType
	if keyType == "" {
		keyType = DefaultCKDKeyType
	}
	entry := &CKDCacheEntry{
		Email:       email,
		KeyType:     keyType,
		PublicKey:   key.PublicKey,
		Fingerprint: key.Fingerprint,
		FirstSeen:   time.Now().Unix(),
		LastSeen:    time.Now().Unix(),
		Source:      source,
	}
	if setErr := uc.cache.Set(ctx, entry); setErr != nil {
		uc.logger.Warn("lookup key: failed to write to cache", map[string]interface{}{
			"error": setErr.Error(),
		})
		// Non-fatal: still return the resolved key
	}
	_ = conflict // carried by the response; the pin stores only the source
	return source
}

// ErrRefreshNotChanged is returned by AcceptRefresh when the RefreshResult
// does not carry a changed key.
var ErrRefreshNotChanged = errors.New("refresh result carries no changed key")

// RefreshResult reports what an explicit refresh found, without applying it.
type RefreshResult struct {
	Email          string
	Status         string // "unchanged" | "changed" | "not_found"
	OldFingerprint string
	NewFingerprint string // empty when not_found
	PublicKey      []byte // the new key; set when Status == "changed"
	KeyType        string // from the answer; DefaultCKDKeyType when empty
	Source         DiscoveryMethod
	Conflict       *KeyConflict
}

// Refresh runs the discovery chain and ignores the cache. It writes nothing
// on "changed"; "unchanged" updates LastSeen only. The existing pin is never
// removed because a source has no answer.
func (uc *LookupKey) Refresh(ctx context.Context, req *LookupKeyRequest) (*RefreshResult, error) {
	if req.Email == "" {
		return nil, fmt.Errorf("refresh: email must not be empty")
	}
	if uc.resolver == nil {
		return nil, fmt.Errorf("refresh: no discovery resolver wired")
	}

	cached, err := uc.cache.Get(ctx, req.Email, "")
	if err != nil || cached == nil {
		return nil, fmt.Errorf("refresh: no pinned key for this email — run the lookup first")
	}
	keyType := cached.KeyType
	if keyType == "" {
		keyType = DefaultCKDKeyType
	}
	oldFP := cached.Fingerprint

	result, err := uc.resolver.Resolve(ctx, req.Email)
	if err != nil {
		uc.logger.Error("refresh: discovery resolve failed", map[string]interface{}{
			"error": err.Error(),
		})
		return nil, fmt.Errorf("refresh: %w", err)
	}

	rr := &RefreshResult{
		Email:          req.Email,
		OldFingerprint: oldFP,
		Source:         result.Source,
		Conflict:       result.Conflict,
	}
	if result.Source == "" || result.Key == nil {
		rr.Status = "not_found"
		rr.Source = ""
		return rr, nil
	}
	newFP := result.Key.Fingerprint
	rr.NewFingerprint = newFP
	if newFP == oldFP {
		// Same key: touch LastSeen so staleness tracking stays true.
		cached.LastSeen = time.Now().Unix()
		if setErr := uc.cache.Set(ctx, cached); setErr != nil {
			uc.logger.Warn("refresh: failed to update cache last-seen", map[string]interface{}{
				"error": setErr.Error(),
			})
		}
		rr.Status = "unchanged"
		rr.Source = result.Source
		return rr, nil
	}
	rr.Status = "changed"
	newType := result.Key.KeyType
	if newType == "" {
		newType = DefaultCKDKeyType
	}
	rr.PublicKey = result.Key.PublicKey
	rr.KeyType = newType
	rr.Source = result.Source
	return rr, nil
}

// AcceptRefresh replaces the pinned key with the key in result. It refuses a
// result whose status is not "changed". The usecase keeps no state between
// Refresh and AcceptRefresh: the result carries everything needed.
func (uc *LookupKey) AcceptRefresh(ctx context.Context, result *RefreshResult) error {
	if result == nil {
		return fmt.Errorf("accept refresh: result must not be nil")
	}
	if result.Status != "changed" {
		return fmt.Errorf("accept refresh: %w", ErrRefreshNotChanged)
	}

	existing, err := uc.cache.Get(ctx, result.Email, result.KeyType)
	if err != nil || existing == nil {
		return fmt.Errorf("accept refresh: no pinned key for %s (type %s)", result.Email, result.KeyType)
	}

	now := time.Now().Unix()
	entry := &CKDCacheEntry{
		Email:       result.Email,
		KeyType:     result.KeyType,
		PublicKey:   result.PublicKey,
		Fingerprint: result.NewFingerprint,
		FirstSeen:   existing.FirstSeen,
		LastSeen:    now,
		Source:      result.Source,
	}
	if setErr := uc.cache.Set(ctx, entry); setErr != nil {
		return fmt.Errorf("accept refresh: failed to write the new pin: %w", setErr)
	}
	uc.logger.Info("refresh: pinned key replaced", map[string]interface{}{
		"method": string(result.Source),
	})
	return nil
}
