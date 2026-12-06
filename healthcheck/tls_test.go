package healthcheck

import (
	"context"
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
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLegacyTLSProbe(t *testing.T) {
	for _, tt := range []struct {
		name, host, detail string
		version, cipher    uint16
		want               Status
	}{
		{"TLS 1.0 with insecure cipher", "example.com", "TLS 1.0 accepted", tls.VersionTLS10, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, Warn},
		{"TLS 1.1", "example.com", "TLS 1.1 accepted", tls.VersionTLS11, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, Warn},
		{"modern only", "example.com", "TLS 1.0/1.1 not accepted by Sonar's probe", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, Pass},
		{"certificate hostname mismatch", "wrong.example", "certificate", tls.VersionTLS11, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, Error},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("legacy TLS probe sent an HTTP request")
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{MinVersion: tt.version, MaxVersion: tt.version, CipherSuites: []uint16{tt.cipher}}
			server.StartTLS()
			t.Cleanup(server.Close)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			got := probeLegacyTLS(context.Background(), server.Listener.Addr().String(), tt.host, roots)
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Errorf("got %+v, want %s containing %q", got, tt.want, tt.detail)
			}
		})
	}
}

func TestLegacyTLSProbeNetworkErrors(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	got := probeLegacyTLS(ctx, address, "example.com", nil)
	if got.Status != Error || !errors.Is(got.Err, context.DeadlineExceeded) {
		t.Errorf("stalled handshake: got %+v, want deadline error", got)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	got = probeLegacyTLS(context.Background(), address, "example.com", nil)
	if got.Status != Error || got.Err == nil {
		t.Errorf("closed listener: got %+v, want a connection error", got)
	}
}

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
		{"modern RSA", tls.VersionTLS13, rsaKey(2048), Pass, "TLS 1.3; RSA 2048"},
		{"ECDSA P-256", tls.VersionTLS12, &ecdsa.PublicKey{Curve: elliptic.P256()}, Pass, "TLS 1.2; ECDSA P-256"},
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
			if got.Name != "TLS" || got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) ||
				strings.Contains(got.Detail, "HTTP/") || strings.Contains(got.Detail, "issuer") {
				t.Errorf("got %+v, want %s containing %q", got, tt.want, tt.detail)
			}
		})
	}
}

func TestIssuerFinding(t *testing.T) {
	tests := []struct {
		name   string
		issuer pkix.Name
		want   Status
		detail string
	}{
		{"populated issuer", pkix.Name{Organization: []string{"Let's Encrypt"}, CommonName: "E6"}, Pass, "Let's Encrypt E6"},
		{"empty issuer", pkix.Name{}, Notice, "issuer unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := &http.Response{TLS: &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{{Issuer: tt.issuer}},
			}}
			got := issuerFinding(response)
			if got.Name != "Issuer" || got.Status != tt.want || got.Detail != tt.detail {
				t.Errorf("got %+v, want Issuer %s %q", got, tt.want, tt.detail)
			}
		})
	}
}

func TestHTTPVersionFinding(t *testing.T) {
	for _, tt := range []struct {
		name   string
		http2  bool
		altSvc []string
		want   Status
		detail string
	}{
		{"HTTP/2 without Alt-Svc", true, nil, Pass, "HTTP/2.0 (h2); h3 not advertised"},
		{"HTTP/1.1 only", false, nil, Notice, "HTTP/1.1 only; HTTP/2 not negotiated; h3 not advertised"},
		{"h3 advertised", true, []string{`h3=":443"; ma=86400, h3-29=":443"`}, Pass, "HTTP/2.0 (h2); h3 advertised (:443, ma=86400)"},
		{"h3 on another host and port", true, []string{`h2="alt.example.net:8443"`, `h3="alt.example.net:8443"`}, Pass, "h3 advertised (alt.example.net:8443)"},
		{"h3 on the target host", true, []string{`h3="127.0.0.1:443"`}, Pass, "h3 advertised (:443)"},
		{"h3 does not hide HTTP/1.1", false, []string{`h3=":443"`}, Notice, "HTTP/1.1 only; HTTP/2 not negotiated; h3 advertised (:443)"},
		{"draft only", true, []string{`h3-29=":443"; ma=3600`}, Pass, "h3 draft only (h3-29)"},
		{"clear", true, []string{"clear"}, Pass, "h3 not advertised"},
		{"malformed", true, []string{`h3=":notaport"`}, Pass, "Alt-Svc unparseable"},
		{"malformed max-age", true, []string{`h3=":443"; ma=soon`}, Pass, "Alt-Svc unparseable"},
		{"malformed entry beside h3", true, []string{`bogus, h3=":443"`}, Pass, "h3 advertised (:443)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for _, value := range tt.altSvc {
					w.Header().Add("Alt-Svc", value)
				}
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.EnableHTTP2 = tt.http2
			server.StartTLS()
			t.Cleanup(server.Close)
			response, err := server.Client().Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			got := httpVersionFinding(response)
			if got.Name != "HTTP version" || got.Status != tt.want || !strings.HasSuffix(got.Detail, tt.detail) {
				t.Errorf("got %+v, want %s ending %q", got, tt.want, tt.detail)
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
