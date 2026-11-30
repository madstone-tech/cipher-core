package ckd

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/madstone-tech/cipher-core/internal/core/entities"
	"github.com/madstone-tech/cipher-core/internal/core/usecases"
)

// Domain-method limits (research R5, contracts/dns-discovery.md).
const (
	maxKeyBodyBytes = 16 * 1024
)

// Fetch outcomes that mirror the data-model enum for the HTTP stage.
const (
	outcomeNotFound       = "not_found"
	outcomeBadResponse    = "bad_response"
	outcomeRedirectRefuse = "redirect_refused"
	outcomeTLSError       = "tls_error"
	outcomeTimeout        = "timeout"
	outcomeOK             = "ok"
)

// newDomainClient builds the no-redirect HTTPS client for the domain
// methods: redirects are refused (http.ErrUseLastResponse), TLS 1.2 is the
// minimum, and the caller's context bounds each attempt.
func newDomainClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// isASCIIDomain reports whether the domain is pure ASCII LDH (letters,
// digits, hyphens, dots). Punycode labels (xn--) count; any other byte does
// not (R4: no IDNA in the stdlib, so non-ASCII domains skip the domain
// methods).
func isASCIIDomain(domain string) bool {
	d := normalizeDomain(domain)
	if d == "" {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" {
			return false
		}
		for _, c := range label {
			isLDH := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !isLDH {
				return false
			}
		}
	}
	return true
}

// discoveryKeyURL builds the well-known lookup URL for an email at a base.
func discoveryKeyURL(base, email string) string {
	return base + "/.well-known/mdstn-cipher/" + hashEmail(email)
}

// fetchDomainKey retrieves and validates one key document. The returned
// outcome string is always set; the error is non-nil only for outcome ==
// outcomeOK carry-through callers (signature verification failure reports
// outcome signature_invalid; entities.ErrKDIntegrity wraps it).
func fetchDomainKey(ctx context.Context, client *http.Client, baseURL, email string, sig *signatureCheck) (*usecases.CKDPublicKey, string, error) {
	target := discoveryKeyURL(baseURL, email)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, outcomeBadResponse, err
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
			isTimeoutNet(err) {
			return nil, outcomeTimeout, err
		}
		if isTLSError(err) {
			return nil, outcomeTLSError, err
		}
		return nil, outcomeBadResponse, err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only close, best-effort

	// Redirects are never followed: a 3xx is a refusal, not an answer (D1).
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, outcomeRedirectRefuse, fmt.Errorf("redirect refused: HTTP %d at %s", resp.StatusCode, redactTarget(target))
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, outcomeNotFound, fmt.Errorf("key not found")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, outcomeBadResponse, fmt.Errorf("unexpected HTTP %d at %s", resp.StatusCode, redactTarget(target))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeyBodyBytes+1))
	if err != nil {
		return nil, outcomeBadResponse, err
	}
	if len(body) > maxKeyBodyBytes {
		return nil, outcomeBadResponse, fmt.Errorf("response exceeds %d bytes at %s", maxKeyBodyBytes, redactTarget(target))
	}

	// Integrity gate for the hosted directory: verify before decode.
	if sig != nil {
		if err := verifyKDResponse(sig.emailHash, body, resp.Header.Get(HeaderSignature), resp.Header.Get(HeaderKeyID)); err != nil {
			return nil, "signature_invalid", err
		}
	}

	var result struct {
		Email          string `json:"email"`
		PublicKey      string `json:"public_key"`
		Fingerprint    string `json:"fingerprint"`
		CreatedAt      int64  `json:"created_at"`
		KeyType        string `json:"key_type"`
		DomainVerified *bool  `json:"domain_verified"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, outcomeBadResponse, fmt.Errorf("invalid CKD response: %w", err)
	}

	// The response must speak about the requested email (case-insensitive).
	if !strings.EqualFold(result.Email, email) {
		return nil, outcomeBadResponse, fmt.Errorf("response email %q does not match the request", result.Email)
	}

	keyType := result.KeyType
	if keyType == "" {
		keyType = usecases.DefaultCKDKeyType
	}
	if keyType != usecases.DefaultCKDKeyType {
		return nil, "signature_invalid", fmt.Errorf("%w: response declares unsupported key type %q (supported: %q)", entities.ErrKDIntegrity, keyType, usecases.DefaultCKDKeyType)
	}

	pubKey, err := base64.StdEncoding.DecodeString(result.PublicKey)
	if err != nil {
		return nil, outcomeBadResponse, fmt.Errorf("invalid base64 public key: %w", err)
	}

	key := &usecases.CKDPublicKey{
		Email:       email,
		PublicKey:   pubKey,
		Fingerprint: result.Fingerprint,
		CreatedAt:   result.CreatedAt,
		KeyType:     keyType,
	}
	if result.DomainVerified != nil {
		key.DomainVerified = *result.DomainVerified
	}
	return key, outcomeOK, nil
}

// redactTarget keeps a target URL log-safe: scheme + host + path shape, no
// query or userinfo. The URL carries the email hash, never the email.
func redactTarget(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return "<unparsed>"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// isTimeoutNet reports transport-level timeouts (the http.Client Timeout
// surfaces as net.Error with Timeout() == true).
func isTimeoutNet(err error) bool {
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) {
		return ne.Timeout()
	}
	return false
}

// isTLSError probes the error chain for a tls-related failure, including
// x509 certificate errors.
func isTLSError(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		msg := err.Error()
		if strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:") ||
			strings.Contains(msg, "certificate") {
			return true
		}
	}
	return false
}
