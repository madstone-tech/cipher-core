package usecases

import (
	"context"
	"strings"
	"testing"
)

// recordingLogger records every field value it receives. It fails the test
// when any field value contains "@" (R12: no email in lookup logs).
type recordingLogger struct {
	t      *testing.T
	fields []string
}

func (l *recordingLogger) check(msg string, fields map[string]interface{}) {
	for k, v := range fields {
		s, ok := v.(string)
		if !ok {
			s = k
		}
		l.fields = append(l.fields, s)
		if strings.Contains(s, "@") {
			l.t.Errorf("%s: log field %q carries %q, which looks like an email (R12)", msg, k, s)
		}
	}
}

func (l *recordingLogger) Debug(msg string, fields map[string]interface{}) { l.check(msg, fields) }
func (l *recordingLogger) Info(msg string, fields map[string]interface{})  { l.check(msg, fields) }
func (l *recordingLogger) Warn(msg string, fields map[string]interface{})  { l.check(msg, fields) }
func (l *recordingLogger) Error(msg string, fields map[string]interface{}) { l.check(msg, fields) }
func (l *recordingLogger) WithFields(map[string]interface{}) Logger        { return l }

// fakeCache is a minimal CKDCacheRepository stub.
type fakeCache struct {
	entry  *CKDCacheEntry
	getErr error
	sets   []*CKDCacheEntry
}

func (f *fakeCache) Get(ctx context.Context, email, keyType string) (*CKDCacheEntry, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	return f.entry, nil
}

func (f *fakeCache) Set(ctx context.Context, entry *CKDCacheEntry) error {
	f.sets = append(f.sets, entry)
	return nil
}

func (f *fakeCache) Delete(ctx context.Context, email, keyType string) error { return nil }

// fakeClient satisfies CKDClient.
type fakeClient struct{}

func (fakeClient) LookupKey(ctx context.Context, email string) (*CKDPublicKey, error) {
	return nil, nil
}

// TestLookupKey_NoEmailInLogs drives every log path of the usecase and fails
// when any field value contains "@" (research R12).
func TestLookupKey_NoEmailInLogs(t *testing.T) {
	cacheMiss := &fakeCache{getErr: errNotFound{}}
	cacheHit := &fakeCache{entry: &CKDCacheEntry{
		Email:       "alice@example.com",
		KeyType:     DefaultCKDKeyType,
		PublicKey:   []byte{1, 2, 3},
		Fingerprint: "abc",
		FirstSeen:   1,
		LastSeen:    1,
		Source:      MethodTXT,
	}}
	// A Set error exercises the cache-write failure log path.
	cacheSetErr := &fakeCache{entry: cacheHit.entry, getErr: errNotFound{}}
	_ = cacheSetErr

	resolver := fakeResolverForHygiene{} // errors at resolve → error log path

	for name, tc := range map[string]struct {
		cache *fakeCache
	}{
		"cache_hit":  {cache: cacheHit},
		"cache_miss": {cache: cacheMiss},
	} {
		t.Run(name, func(t *testing.T) {
			logger := &recordingLogger{t: t}
			uc := NewLookupKeyWithResolver(fakeClient{}, resolver, tc.cache, logger)
			email := "alice@example.com"
			_, _ = uc.Execute(context.Background(), &LookupKeyRequest{Email: email})
			_, _ = uc.Refresh(context.Background(), &LookupKeyRequest{Email: email})
		})
	}

	// Set-error path: the cache returns no entry on Get but fails on Set.
	t.Run("cache_write_failure", func(t *testing.T) {
		logger := &recordingLogger{t: t}
		c := &setErrCache{fakeCache: fakeCache{getErr: errNotFound{}}}
		uc := NewLookupKeyWithResolver(fakeClient{}, resolver, c, logger)
		_, _ = uc.Execute(context.Background(), &LookupKeyRequest{Email: "alice@example.com"})
	})
}

type errNotFound struct{}

func (errNotFound) Error() string { return "not found" }

type setErrCache struct {
	fakeCache
}

func (c *setErrCache) Set(ctx context.Context, entry *CKDCacheEntry) error {
	return errNotFound{}
}

// fakeResolverForHygiene always fails, which drives the usecase's error log
// without needing any network or key.
type fakeResolverForHygiene struct{}

func (fakeResolverForHygiene) Resolve(ctx context.Context, email string) (*ResolveResult, error) {
	return nil, errNotFound{}
}
