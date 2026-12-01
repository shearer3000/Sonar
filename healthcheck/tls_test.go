package healthcheck

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTLSFinding(t *testing.T) {
	rsaKey := func(bits int) *rsa.PublicKey {
		return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}
	}
	issuer := pkix.Name{Organization: []string{"Let's Encrypt"}, CommonName: "E6"}
	tests := []struct {
		name    string
		version uint16
		key     any
		want    Status
		detail  string
	}{
		{"modern RSA", tls.VersionTLS13, rsaKey(2048), Pass, "TLS 1.3; RSA 2048; issuer Let's Encrypt E6; HTTP/2.0 (h2)"},
		{"ECDSA P-256", tls.VersionTLS12, &ecdsa.PublicKey{Curve: elliptic.P256()}, Pass, "TLS 1.2; ECDSA P-256;"},
		{"Ed25519", tls.VersionTLS13, ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)), Pass, "Ed25519"},
		{"small RSA key", tls.VersionTLS13, rsaKey(1024), Warn, "RSA 1024 (weak key)"},
		{"weak ECDSA curve", tls.VersionTLS13, &ecdsa.PublicKey{Curve: elliptic.P224()}, Warn, "ECDSA P-224 (weak key)"},
		{"legacy TLS version", tls.VersionTLS11, rsaKey(2048), Warn, "TLS 1.1 (below TLS 1.2)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := &http.Response{Proto: "HTTP/2.0", TLS: &tls.ConnectionState{
				Version:            tt.version,
				NegotiatedProtocol: "h2",
				PeerCertificates:   []*x509.Certificate{{PublicKey: tt.key, Issuer: issuer}},
			}}
			got := tlsFinding(response)
			if got.Name != "TLS" || got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Errorf("got %+v, want %s containing %q", got, tt.want, tt.detail)
			}
		})
	}
}

func TestDescribeIssuer(t *testing.T) {
	tests := []struct {
		issuer pkix.Name
		want   string
	}{
		{pkix.Name{Organization: []string{"Let's Encrypt"}, CommonName: "E6"}, "Let's Encrypt E6"},
		{pkix.Name{Organization: []string{"Sectigo Limited"}, CommonName: "Sectigo Public Server Authentication CA DV R36"}, "Sectigo Public Server Authentication CA DV R36"},
		{pkix.Name{CommonName: "Internal CA"}, "Internal CA"},
		{pkix.Name{Organization: []string{"Acme Co"}}, "Acme Co"},
	}
	for _, tt := range tests {
		if got := describeIssuer(&x509.Certificate{Issuer: tt.issuer}); got != tt.want {
			t.Errorf("describeIssuer(%v) = %q, want %q", tt.issuer, got, tt.want)
		}
	}
}

func TestResponseTimeFinding(t *testing.T) {
	if got := responseTimeFinding(responseTimeThreshold); got.Status != Pass {
		t.Errorf("at threshold: got %+v, want PASS", got)
	}
	if got := responseTimeFinding(responseTimeThreshold + time.Millisecond); got.Status != Notice || !strings.Contains(got.Detail, "over 3s") {
		t.Errorf("over threshold: got %+v, want NOTICE", got)
	}
}

func TestHTTPSErrorExplainsLegacyTLS(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	server.StartTLS()
	t.Cleanup(server.Close)
	_, legacyErr := server.Client().Get(server.URL)

	untrusted := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	untrusted.Config.ErrorLog = log.New(io.Discard, "", 0)
	untrusted.StartTLS()
	t.Cleanup(untrusted.Close)
	_, untrustedErr := http.Get(untrusted.URL)

	tests := []struct {
		name    string
		err     error
		explain bool
	}{
		{"server rejects TLS 1.2+", legacyErr, true},
		{"server selects older version", errors.New("tls: server selected unsupported protocol version 301"), true},
		{"untrusted certificate", untrustedErr, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.err == nil {
				t.Fatal("expected a request error")
			}
			got := httpsError(tt.err)
			if got.Status != Error || got.Err != tt.err || strings.HasPrefix(got.Detail, tlsVersionErrorPrefix) != tt.explain ||
				!strings.HasSuffix(got.Detail, tt.err.Error()) {
				t.Errorf("got %+v, want explanation %t", got, tt.explain)
			}
		})
	}
}
