package ckd

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/madstone-tech/cipher-core/internal/core/usecases"
)

// fmtErrInvalidEmail rejects an address without a usable domain.
var errInvalidEmail = errors.New("resolve: the address has no email domain")

// Resolver runs the discovery chain (research R1): the domain methods (TXT
// pointer, discovery subdomain, apex) and the hosted-directory method start
// together; a domain answer wins in the order TXT → subdomain → apex; the
// global answer is the fallback and also completes conflict detection (D3).
// It owns no cache.
type Resolver struct {
	opts ResolverOptions

	// recordOutcome keeps the original error text of a failed verification
	// for the global stage. Keyed by method; currently used for global only.
	recordOutcome map[usecases.DiscoveryMethod]error
}

// NewResolver builds a Resolver from options.
func NewResolver(opts ResolverOptions) *Resolver {
	return &Resolver{opts: opts.defaults()}
}

// systemTXTResolver returns the pure-Go system DNS resolver for TXT records.
func systemTXTResolver() TXTResolver {
	r := net.Resolver{PreferGo: true}
	return &r
}

// Resolve runs the chain for one email.
func (r *Resolver) Resolve(ctx context.Context, email string) (*usecases.ResolveResult, error) {
	email = normalizeEmail(email)
	domain := extractDomain(email)
	if domain == "" {
		return nil, errInvalidEmail
	}

	r.recordOutcome = nil

	o := r.opts
	if o.HTTP == nil {
		o.HTTP = newDomainClient(o.DomainTimeout)
	}
	if o.TXT == nil {
		o.TXT = systemTXTResolver()
	}

	var globalRun *methodRun
	var wg sync.WaitGroup

	hosted := hostedHost(o.GlobalBaseURL)

	// Domain stage: TXT, subdomain, apex together (when enabled and ASCII).
	domainEnabled := !o.DisableDomain && isASCIIDomain(domain)
	var asciiOutcome string
	if !o.DisableDomain && !isASCIIDomain(domain) {
		asciiOutcome = outcomeSkippedNonASCII
	}

	var domainRuns []*methodRun
	if domainEnabled {
		// Each goroutine writes exactly one slot of a pre-sized slice; the
		// positions also define the TXT → subdomain → apex priority.
		domainRuns = []*methodRun{nil, nil, nil}
		wg.Add(3)
		go func() {
			defer wg.Done()
			domainRuns[0] = r.runTXTMethod(ctx, o, email, domain, hosted)
		}()
		go func() {
			defer wg.Done()
			domainRuns[1] = r.runHostMethod(ctx, o, usecases.MethodSubdomain, "https://mdstn-cipher."+domain, email)
		}()
		go func() {
			defer wg.Done()
			domainRuns[2] = r.runHostMethod(ctx, o, usecases.MethodApex, "https://"+domain, email)
		}()
	}
	// Global stage runs concurrently with the domain stage (R1).
	wg.Add(1)
	go func() { defer wg.Done(); globalRun = r.runGlobalMethod(ctx, o, email) }()
	wg.Wait()

	result := &usecases.ResolveResult{Methods: []usecases.MethodResult{}}
	if asciiOutcome != "" {
		// Non-ASCII domain: record one skipped result per domain method.
		for _, m := range []usecases.DiscoveryMethod{usecases.MethodTXT, usecases.MethodSubdomain, usecases.MethodApex} {
			result.Methods = append(result.Methods, usecases.MethodResult{
				Method:  m,
				Outcome: asciiOutcome,
			})
		}
	}

	var domainKey *usecases.CKDPublicKey
	var domainMethod usecases.DiscoveryMethod
	var domainVerified bool
	for _, run := range domainRuns {
		if run == nil {
			continue
		}
		result.Methods = append(result.Methods, run.result)
		if domainKey == nil && run.key != nil {
			domainKey = run.key
			domainMethod = run.Method
			domainVerified = run.key.DomainVerified
		}
	}
	if globalRun != nil {
		result.Methods = append(result.Methods, globalRun.result)
	}

	if domainKey != nil && globalRun.key != nil && globalRun.key.Fingerprint != domainKey.Fingerprint &&
		// A TXT pointer to the hosted directory that answered verified is
		// the same trust path as the global method: no self-conflict.
		(domainMethod != usecases.MethodTXT || !domainVerified) {
		result.Conflict = &usecases.KeyConflict{
			DomainMethod:      domainMethod,
			DomainFingerprint: domainKey.Fingerprint,
			GlobalFingerprint: globalRun.key.Fingerprint,
		}
	}

	switch {
	case domainKey != nil:
		result.Key = domainKey
		result.Source = domainMethod
	case globalRun != nil && globalRun.key != nil:
		result.Key = globalRun.key
		result.Source = usecases.MethodGlobal
	}
	return result, nil
}

// methodRun is one method's in-flight state.
type methodRun struct {
	Method usecases.DiscoveryMethod
	Target string
	key    *usecases.CKDPublicKey
	result usecases.MethodResult
}

// finish assembles the MethodResult.
func (run *methodRun) finish(outcome string, start time.Time, domainVerified bool) usecases.MethodResult {
	run.result = usecases.MethodResult{
		Method:         run.Method,
		Target:         run.Target,
		Outcome:        outcome,
		Duration:       time.Since(start),
		DomainVerified: domainVerified,
	}
	return run.result
}

// runTXTMethod fetches the TXT pointer and follows it only when the target
// passes the D1 rule (research R3).
func (r *Resolver) runTXTMethod(ctx context.Context, o ResolverOptions, email, domain, hosted string) *methodRun {
	run := &methodRun{Method: usecases.MethodTXT}
	start := time.Now()
	run.Target = txtPrefix + domain

	ptr, outcome, err := r.fetchTXTPointer(ctx, o.TXT, domain)
	if err != nil || outcome != "" {
		run.finish(outcomeIfEmpty(outcome, outcomeBadResponse), start, false)
		return run
	}

	if !targetAllowed(ptr.TargetHost, domain, hosted) {
		run.Target = ptr.TargetHost
		run.finish(outcomeRejectedTarget, start, false)
		return run
	}

	run.Target = discoveryKeyURL(ptr.BaseURL, email)
	isHosted := normalizeDomain(ptr.TargetHost) == hosted
	var sig *signatureCheck
	if isHosted {
		// A pointer to the hosted directory inherits the signature
		// verification of the global method (contract dns-discovery.md 1b).
		sig = &signatureCheck{emailHash: hashEmail(email)}
	}
	ctxMethod, cancel := context.WithTimeout(ctx, o.DomainTimeout)
	defer cancel()
	key, outcome, err := fetchDomainKey(ctxMethod, o.HTTP, ptr.BaseURL, email, sig)
	if err != nil {
		run.finish(outcomeIfEmpty(outcome, outcomeBadResponse), start, false)
		return run
	}
	verified := key.DomainVerified
	if isHosted && !verified {
		key = nil // not domain-authoritative; the global stage reports it
	}
	run.key = key
	run.finish(outcomeOK, start, verified)
	return run
}

// runHostMethod queries one on-domain host directly (subdomain or apex).
func (r *Resolver) runHostMethod(ctx context.Context, o ResolverOptions, method usecases.DiscoveryMethod, base, email string) *methodRun {
	run := &methodRun{Method: method, Target: discoveryKeyURL(base, email)}
	start := time.Now()
	ctxMethod, cancel := context.WithTimeout(ctx, o.DomainTimeout)
	defer cancel()
	key, outcome, err := fetchDomainKey(ctxMethod, o.HTTP, base, email, nil)
	if err != nil {
		run.finish(outcomeIfEmpty(outcome, outcomeBadResponse), start, false)
		return run
	}
	run.key = key
	run.finish(outcomeOK, start, false)
	return run
}

// runGlobalMethod fetches from the hosted directory with signature
// verification (FR-005).
func (r *Resolver) runGlobalMethod(ctx context.Context, o ResolverOptions, email string) *methodRun {
	run := &methodRun{Method: usecases.MethodGlobal}
	start := time.Now()
	run.Target = discoveryKeyURL(o.GlobalBaseURL, email)
	ctxMethod, cancel := context.WithTimeout(ctx, o.GlobalTimeout)
	defer cancel()
	sig := &signatureCheck{emailHash: hashEmail(email)}
	key, outcome, err := fetchDomainKey(ctxMethod, o.HTTP, o.GlobalBaseURL, email, sig)
	if err != nil {
		if outcome == "signature_invalid" {
			if r.recordOutcome == nil {
				r.recordOutcome = map[usecases.DiscoveryMethod]error{}
			}
			r.recordOutcome[usecases.MethodGlobal] = err
		}
		run.finish(outcomeIfEmpty(outcome, outcomeBadResponse), start, false)
		return run
	}
	run.key = key
	run.finish(outcomeOK, start, key.DomainVerified)
	return run
}

// fetchTXTPointer reads the domain's `_mdstn-cipher` TXT records and parses
// the single pointer. Outcomes: no_record, multiple_records,
// unknown_version, or "" when a usable pointer was found.
func (r *Resolver) fetchTXTPointer(ctx context.Context, txt TXTResolver, domain string) (*TXTPointer, string, error) {
	records, err := txt.LookupTXT(ctx, txtPrefix+domain)
	if err != nil {
		// A DNS failure counts as "no record": the method has no pointer,
		// and the remaining methods still run.
		return nil, outcomeNoRecord, nil
	}

	matching := 0
	var ptr *TXTPointer
	var lastOutcome string
	for _, rec := range records {
		p, outcome := parseTXTPointer(rec)
		if outcome == outcomeNoRecord {
			continue // not a ckd1 record at all
		}
		if outcome != "" {
			lastOutcome = outcome
			continue
		}
		matching++
		if matching == 1 {
			ptr = p
		}
	}
	switch {
	case matching == 0 && lastOutcome == outcomeUnknownVersion:
		return nil, outcomeUnknownVersion, nil
	case matching == 0:
		return nil, outcomeNoRecord, nil
	case matching > 1:
		return nil, outcomeMultipleRecords, nil
	}
	return ptr, "", nil
}

// hostedHost extracts and normalizes the host of a base URL.
func hostedHost(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// normalizeEmail lowercases and trims an address.
func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// outcomeIfEmpty keeps an explicit outcome or falls back.
func outcomeIfEmpty(outcome, fallback string) string {
	if outcome == "" {
		return fallback
	}
	return outcome
}

// extractDomain extracts the domain of an email address.
func extractDomain(email string) string {
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return parts[1]
}
