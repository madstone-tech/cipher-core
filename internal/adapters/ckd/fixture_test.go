package ckd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// tlsDialer routes fake host names to httptest TLS servers: the fixture's
// transport dials the test server's loopback port instead of DNS, and trusts
// each server's own certificate.
type tlsDialer struct {
	servers map[string]*httptest.Server
	pool    *x509.CertPool
}

func (d *tlsDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	srv, ok := d.servers[host]
	if !ok {
		return nil, fmt.Errorf("fixture: no test server for host %q", host)
	}
	// Dial the server's own loopback listener.
	target := strings.TrimPrefix(srv.URL, "https://")
	conn, err := net.Dial(network, target)
	if err != nil {
		return nil, err
	}
	hostname := host
	cfg := &tls.Config{
		ServerName:         hostname,
		InsecureSkipVerify: true, // we pin the exact servers we dialed
		MinVersion:         tls.VersionTLS12,
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tc, nil
}

// errUseLastResponse mirrors http.ErrUseLastResponse for readable tests.
var errUseLastResponse = http.ErrUseLastResponse

// resolveFixture builds a Resolver against httptest TLS servers.
type resolveFixture struct {
	t       *testing.T
	txt     txtFake
	hosted  string
	servers map[string]*httptest.Server
}

func newResolveFixture(t *testing.T, txt txtFake, hosted string) *resolveFixture {
	return &resolveFixture{t: t, txt: txt, hosted: hosted, servers: map[string]*httptest.Server{}}
}

func (f *resolveFixture) addServer(name string, handler http.HandlerFunc) {
	f.servers[name] = httptest.NewTLSServer(handler)
}

func (f *resolveFixture) addPlain(name string, handler http.HandlerFunc) {
	f.servers[name] = httptest.NewServer(handler)
}

func (f *resolveFixture) resolver(o ResolverOptions) *Resolver {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		RootCAs:            f.rootPool(),
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &tlsDialer{servers: f.servers}
		return d.DialContext(ctx, network, addr)
	}
	o.TXT = f.txt
	o.HTTP = &http.Client{
		Timeout:   2 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	o.GlobalBaseURL = "https://" + f.hosted
	o.DomainTimeout = 1200 * time.Millisecond
	return NewResolver(o)
}

func (f *resolveFixture) rootPool() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, s := range f.servers {
		pool.AddCert(s.Certificate())
	}
	return pool
}

// fixtureKey builds a deterministic base64 public key from a seed byte.
func fixtureKey(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(int(seed) + i)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func fixtureFP(seed byte) string {
	return fmt.Sprintf("fp-%02x", seed)
}

// serveKey writes the well-known CKD response with the fixture key.
func serveKey(t *testing.T, email string, seed byte, extra map[string]interface{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body := map[string]interface{}{
			"email":       email,
			"public_key":  fixtureKey(seed),
			"fingerprint": fixtureFP(seed),
			"created_at":  1700000000,
			"key_type":    "x25519",
		}
		for k, v := range extra {
			body[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Errorf("encode body: %v", err)
		}
	}
}

// signedServer is a hosted-directory test server whose responses carry a
// valid signature under a test-generated key (installed through the
// package's test override hook). Serve with signedServer.serve.
type signedServer struct {
	t     *testing.T
	priv  ed25519.PrivateKey
	keyID string
}

// newSignedServer generates the test keypair and installs it as the pinned
// verification key for the lifetime of the test.
func newSignedServer(t *testing.T) *signedServer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test keypair: %v", err)
	}
	TestOverrideServiceKey(t, pub, "kd-test-1")
	t.Cleanup(func() { TestResetServiceKey(t) })
	return &signedServer{t: t, priv: priv, keyID: "kd-test-1"}
}

// serve returns a handler that serves the fixture key with a valid signature.
func (s *signedServer) serve(email string, seed byte, extra map[string]interface{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		inner := serveKey(s.t, email, seed, extra)
		rec := &captureResponse{ResponseWriter: w, header: http.Header{}}
		inner(rec, r)
		body := rec.buf.Bytes()
		sig := ed25519.Sign(s.priv, kdCoveredContent(hashEmail(email), body))
		for k, vs := range rec.header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
		w.Header().Set(HeaderKeyID, s.keyID)
		w.WriteHeader(rec.code)
		_, _ = w.Write(body)
	}
}

// captureResponse buffers the body so the wrapper can sign after the inner
// handler wrote it. Headers are staged the same way.
type captureResponse struct {
	http.ResponseWriter
	header http.Header
	buf    bytes.Buffer
	code   int
}

func (c *captureResponse) Write(p []byte) (int, error) {
	if c.code == 0 {
		c.code = http.StatusOK
	}
	return c.buf.Write(p)
}

func (c *captureResponse) WriteHeader(code int) {
	c.code = code
}

// Header stages response headers instead of pushing them to the wire.
func (c *captureResponse) Header() http.Header {
	if c.header == nil {
		c.header = http.Header{}
	}
	return c.header
}

// serveFor signs with the hash of the requested email (for lookups whose
// email differs from the fixture default).
func (s *signedServer) serveFor(requestedEmail string) func(email string, seed byte, extra map[string]interface{}) http.HandlerFunc {
	return func(email string, seed byte, extra map[string]interface{}) http.HandlerFunc {
		inner := serveKey(s.t, requestedEmail, seed, extra)
		return func(w http.ResponseWriter, r *http.Request) {
			rec := &captureResponse{ResponseWriter: w, header: http.Header{}}
			inner(rec, r)
			body := rec.buf.Bytes()
			sig := ed25519.Sign(s.priv, kdCoveredContent(hashEmail(requestedEmail), body))
			for k, vs := range rec.header {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.Header().Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
			w.Header().Set(HeaderKeyID, s.keyID)
			w.WriteHeader(rec.code)
			_, _ = w.Write(body)
		}
	}
}
