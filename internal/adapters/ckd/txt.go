package ckd

import (
	"net/url"
	"strings"
)

// TXTPointer is a parsed `_mdstn-cipher` TXT record.
type TXTPointer struct {
	Version    string
	BaseURL    string // https only, no userinfo/query/fragment
	TargetHost string // lowercase host of BaseURL, trailing dot removed
}

// TXT record outcomes that are not transports errors. Values match the
// data-model outcome enum.
const (
	outcomeNoRecord        = "no_record"
	outcomeMultipleRecords = "multiple_records"
	outcomeUnknownVersion  = "unknown_version"
	outcomeRejectedTarget  = "rejected_target"
	outcomeSkippedNonASCII = "skipped_non_ascii"
)

const txtPrefix = "_mdstn-cipher."

// joinTXTStrings joins the character strings of one TXT record.
func joinTXTStrings(parts ...string) string {
	return strings.Join(parts, "")
}

// parseTXTStrings parses one multi-string TXT record.
func parseTXTStrings(parts []string) (*TXTPointer, string) {
	return parseTXTPointer(joinTXTStrings(parts...))
}

// parseTXTPointer parses one record body. Outcomes:
//   - "" when a usable ckd1 pointer was parsed;
//   - no_record when the body is empty or carries no v= key at all (the
//     record is not an announcement of any version);
//   - unknown_version for a version tag that is not ckd1.

func parseTXTPointer(record string) (*TXTPointer, string) {
	fields := parseFields(record)
	version, hasVersion := fields["v"]
	if !hasVersion {
		return nil, outcomeNoRecord
	}
	if version != "ckd1" {
		return nil, outcomeUnknownVersion
	}
	rawURL, ok := fields["url"]
	if !ok || rawURL == "" {
		// A ckd1 record without a usable url cannot be followed.
		return nil, outcomeUnknownVersion
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return nil, outcomeUnknownVersion
	}
	host := strings.ToLower(u.Hostname())
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return nil, outcomeUnknownVersion
	}
	return &TXTPointer{
		Version:    version,
		BaseURL:    strings.TrimRight(rawURL, "/"),
		TargetHost: host,
	}, ""
}

// parseFields splits "k1=v1;k2=v2" with trimmed pieces. Later keys win; the
// format ignores unknown keys (R2).
func parseFields(record string) map[string]string {
	out := map[string]string{}
	for _, piece := range strings.Split(record, ";") {
		piece = strings.TrimSpace(piece)
		if piece == "" {
			continue
		}
		key, value, found := strings.Cut(piece, "=")
		if !found {
			continue
		}
		out[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return out
}

// targetAllowed implements the D1 rule (R3): the target host of a TXT
// pointer must be the email domain, a subdomain of it, or the configured
// hosted-directory host.
func targetAllowed(targetHost, emailDomain, hostedHost string) bool {
	targetHost = normalizeDomain(targetHost)
	emailDomain = normalizeDomain(emailDomain)
	hostedHost = normalizeDomain(hostedHost)
	if targetHost == "" || emailDomain == "" {
		return false
	}
	if targetHost == emailDomain || strings.HasSuffix(targetHost, "."+emailDomain) {
		return true
	}
	return hostedHost != "" && targetHost == hostedHost
}

// normalizeDomain lowercases and strips the trailing dot.
func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	return strings.TrimSuffix(d, ".")
}
