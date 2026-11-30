package usecases

import (
	"context"
	"testing"
)

// resolveFake returns a fixed result per email.
type resolveFake struct {
	result *ResolveResult
	err    error
	email  string
}

func (f resolveFake) Resolve(ctx context.Context, email string) (*ResolveResult, error) {
	return f.result, f.err
}

func pinEntry(fp string) *CKDCacheEntry {
	return &CKDCacheEntry{
		Email:       "alice@example.com",
		KeyType:     DefaultCKDKeyType,
		PublicKey:   []byte{1, 2, 3},
		Fingerprint: fp,
		FirstSeen:   100,
		LastSeen:    100,
	}
}

func domainResult(domainFP, globalFP string) *ResolveResult {
	return &ResolveResult{
		Key: &CKDPublicKey{
			Email:       "alice@example.com",
			PublicKey:   []byte{1, 2, 3},
			Fingerprint: domainFP,
			KeyType:     DefaultCKDKeyType,
		},
		Source: MethodTXT,
		Conflict: &KeyConflict{
			DomainMethod:      MethodTXT,
			DomainFingerprint: domainFP,
			GlobalFingerprint: globalFP,
		},
		Methods: []MethodResult{
			{Method: MethodTXT, Outcome: "ok"},
			{Method: MethodGlobal, Outcome: "ok"},
		},
	}
}

// TestLookupKey_PinNeverReplacedByNetwork (R14): a pinned key A survives a
// resolver that answers B.
func TestLookupKey_PinNeverReplacedByNetwork(t *testing.T) {
	cache := &fakeCache{entry: pinEntry("A")}
	res := resolveFake{result: domainResult("B", "B")}
	logger := &recordingLogger{t: t}
	uc := NewLookupKeyWithResolver(fakeClient{}, res, cache, logger)

	resp, err := uc.Execute(context.Background(), &LookupKeyRequest{Email: "alice@example.com"})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if resp.Fingerprint != "A" {
		t.Errorf("pinned fingerprint = %q, want A (the pin must stand)", resp.Fingerprint)
	}
	if !resp.FromCache {
		t.Error("a pinned lookup must report FromCache")
	}
}

// TestLookupKey_ConflictSurfaced: the conflict rides the response on a miss.
func TestLookupKey_ConflictSurfaced(t *testing.T) {
	cache := &fakeCache{getErr: errNotFound{}}
	res := resolveFake{result: domainResult("D", "G")}
	logger := &recordingLogger{t: t}
	uc := NewLookupKeyWithResolver(fakeClient{}, res, cache, logger)

	resp, err := uc.Execute(context.Background(), &LookupKeyRequest{Email: "alice@example.com"})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if resp.Conflict == nil {
		t.Fatal("conflict must ride the response")
	}
	if resp.Conflict.DomainFingerprint != "D" || resp.Conflict.GlobalFingerprint != "G" {
		t.Errorf("conflict = %+v, want D/G", resp.Conflict)
	}
	if resp.Source != MethodTXT {
		t.Errorf("source = %q, want txt (domain wins)", resp.Source)
	}
	if len(cache.sets) != 1 {
		t.Fatalf("cache writes = %d, want 1", len(cache.sets))
	}
	if string(cache.sets[0].Source) != string(MethodTXT) {
		t.Errorf("pin source = %q, want txt", cache.sets[0].Source)
	}
}

// TestLookupKey_RefreshShowsChange (R14): changed reports both fingerprints
// and writes nothing; unchanged updates LastSeen only.
func TestLookupKey_RefreshShowsChange(t *testing.T) {
	// changed
	cache := &fakeCache{entry: pinEntry("A")}
	res := resolveFake{result: domainResult("B", "B")}
	uc := NewLookupKeyWithResolver(fakeClient{}, res, cache, &recordingLogger{t: t})

	rr, err := uc.Refresh(context.Background(), &LookupKeyRequest{Email: "alice@example.com"})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if rr.Status != "changed" {
		t.Errorf("status = %q, want changed", rr.Status)
	}
	if rr.OldFingerprint != "A" || rr.NewFingerprint != "B" {
		t.Errorf("fingerprints = %q→%q, want A→B", rr.OldFingerprint, rr.NewFingerprint)
	}
	if len(cache.sets) != 0 {
		t.Errorf("changed refresh must write nothing; got %d writes", len(cache.sets))
	}

	// unchanged
	cache2 := &fakeCache{entry: pinEntry("A")}
	res2 := resolveFake{result: domainResult("A", "A")}
	uc2 := NewLookupKeyWithResolver(fakeClient{}, res2, cache2, &recordingLogger{t: t})
	rr2, err := uc2.Refresh(context.Background(), &LookupKeyRequest{Email: "alice@example.com"})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if rr2.Status != "unchanged" {
		t.Errorf("status = %q, want unchanged", rr2.Status)
	}
	if rr2.NewFingerprint != "A" {
		t.Errorf("unchanged must keep fingerprint A, got %q", rr2.NewFingerprint)
	}
}

// TestLookupKey_AcceptRefreshKeepsKeyType (R14): the pin is written with the
// answer's key type; a result that is not changed is refused.
func TestLookupKey_AcceptRefreshKeepsKeyType(t *testing.T) {
	cache := &fakeCache{entry: pinEntry("A")}
	res := resolveFake{result: domainResult("B", "B")}
	res.result.Key.KeyType = "x25519"
	uc := NewLookupKeyWithResolver(fakeClient{}, res, cache, &recordingLogger{t: t})

	rr, err := uc.Refresh(context.Background(), &LookupKeyRequest{Email: "alice@example.com"})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if err := uc.AcceptRefresh(context.Background(), rr); err != nil {
		t.Fatalf("accept refresh: %v", err)
	}
	if len(cache.sets) != 1 {
		t.Fatalf("accept must write once; got %d", len(cache.sets))
	}
	got := cache.sets[0]
	if got.KeyType != "x25519" {
		t.Errorf("accepted pin key type = %q, want x25519", got.KeyType)
	}
	if got.Fingerprint != "B" {
		t.Errorf("accepted pin fingerprint = %q, want B", got.Fingerprint)
	}
	if got.FirstSeen != 100 {
		t.Errorf("accepted pin must keep FirstSeen 100, got %d", got.FirstSeen)
	}

	// Refuse unchanged
	if err := uc.AcceptRefresh(context.Background(), &RefreshResult{Status: "unchanged"}); err == nil {
		t.Error("accept of an unchanged result must fail")
	}
}
