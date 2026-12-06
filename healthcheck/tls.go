package healthcheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func checkLegacyTLS(ctx context.Context, host string) Finding {
	return probeLegacyTLS(ctx, net.JoinHostPort(host, "443"), strings.TrimSuffix(host, "."), nil)
}

func probeLegacyTLS(ctx context.Context, address, host string, roots *x509.CertPool) Finding {
	const name = "Legacy TLS"
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return checkError(name, err)
	}
	defer conn.Close()

	config := &tls.Config{
		ServerName: host,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS10,
		MaxVersion: tls.VersionTLS11,
	}
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		for _, version := range suite.SupportedVersions {
			if version == tls.VersionTLS10 || version == tls.VersionTLS11 {
				config.CipherSuites = append(config.CipherSuites, suite.ID)
				break
			}
		}
	}
	legacy := tls.Client(conn, config)
	if err := legacy.HandshakeContext(ctx); err != nil {
		var netErr net.Error
		var certErr *tls.CertificateVerificationError
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) ||
			(errors.As(err, &netErr) && netErr.Timeout()) || errors.As(err, &certErr) {
			return checkError(name, err)
		}
		return Finding{Name: name, Status: Pass, Detail: "TLS 1.0/1.1 not accepted by Sonar's probe"}
	}
	return Finding{Name: name, Status: Warn, Detail: tls.VersionName(legacy.ConnectionState().Version) + " accepted"}
}

const (
	minRSAKeyBits         = 2048
	minECDSACurveBits     = 256
	responseTimeThreshold = 3 * time.Second
	tlsVersionErrorPrefix = "server does not support TLS 1.2 or newer (Sonar requires TLS 1.2+): "
)

func tlsFinding(response *http.Response) Finding {
	finding := Finding{Name: "TLS", Status: Pass}
	state := response.TLS
	parts := []string{tls.VersionName(state.Version)}
	if state.Version < tls.VersionTLS12 {
		finding.Status = Warn
		parts[0] += " (below TLS 1.2)"
	}
	if len(state.PeerCertificates) > 0 {
		key, weak := describePublicKey(state.PeerCertificates[0])
		if weak {
			finding.Status = Warn
			key += " (weak key)"
		}
		parts = append(parts, key)
	}
	finding.Detail = strings.Join(parts, "; ")
	return finding
}

func issuerFinding(response *http.Response) Finding {
	issuer := describeIssuer(response.TLS.PeerCertificates[0])
	if issuer == "" {
		return Finding{Name: "Issuer", Status: Notice, Detail: "issuer unavailable"}
	}
	return Finding{Name: "Issuer", Status: Pass, Detail: issuer}
}

func httpVersionFinding(response *http.Response) Finding {
	finding := Finding{Name: "HTTP version", Status: Pass, Detail: response.Proto}
	if response.TLS != nil && response.TLS.NegotiatedProtocol != "" {
		finding.Detail += " (" + response.TLS.NegotiatedProtocol + ")"
	}
	if response.ProtoMajor != 2 {
		finding.Status = Notice
		finding.Detail = response.Proto + " only; HTTP/2 not negotiated"
	}
	target := ""
	if response.Request != nil && response.Request.URL != nil {
		target = response.Request.URL.Hostname()
	}
	finding.Detail += "; " + describeAltSvc(response.Header.Values("Alt-Svc"), target)
	return finding
}

// describeAltSvc summarises the HTTP/3 advertisement in Alt-Svc header values
// (RFC 7838). It reports only what the server claims; nothing is probed.
func describeAltSvc(values []string, target string) string {
	var drafts []string
	malformed := false
	for _, value := range values {
		for _, entry := range strings.Split(value, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" || strings.EqualFold(entry, "clear") {
				continue
			}
			protocol, host, port, maxAge, ok := parseAltSvcEntry(entry)
			if !ok {
				malformed = true
				continue
			}
			switch {
			case protocol == "h3":
				details := []string{port}
				if host != "" && !strings.EqualFold(host, target) {
					details[0] = host + port
				}
				if maxAge != "" {
					details = append(details, "ma="+maxAge)
				}
				return "h3 advertised (" + strings.Join(details, ", ") + ")"
			case strings.HasPrefix(protocol, "h3-"):
				drafts = append(drafts, protocol)
			}
		}
	}
	switch {
	case len(drafts) > 0:
		return "h3 draft only (" + strings.Join(drafts, ", ") + ")"
	case malformed:
		return "Alt-Svc unparseable"
	default:
		return "h3 not advertised"
	}
}

func parseAltSvcEntry(entry string) (protocol, host, port, maxAge string, ok bool) {
	params := strings.Split(entry, ";")
	protocol, authority, found := strings.Cut(strings.TrimSpace(params[0]), "=")
	if !found || protocol == "" {
		return "", "", "", "", false
	}
	authority = strings.Trim(strings.TrimSpace(authority), `"`)
	colon := strings.LastIndex(authority, ":")
	if colon < 0 {
		return "", "", "", "", false
	}
	host, port = authority[:colon], authority[colon:]
	if n, err := strconv.Atoi(port[1:]); err != nil || n < 1 || n > 65535 {
		return "", "", "", "", false
	}
	for _, param := range params[1:] {
		name, value, _ := strings.Cut(strings.TrimSpace(param), "=")
		if strings.EqualFold(name, "ma") {
			value = strings.Trim(value, `"`)
			if _, err := strconv.ParseUint(value, 10, 64); err != nil {
				return "", "", "", "", false
			}
			maxAge = value
		}
	}
	return protocol, strings.Trim(host, "[]"), port, maxAge, true
}

func describePublicKey(cert *x509.Certificate) (description string, weak bool) {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := key.N.BitLen()
		return fmt.Sprintf("RSA %d", bits), bits < minRSAKeyBits
	case *ecdsa.PublicKey:
		params := key.Curve.Params()
		return "ECDSA " + params.Name, params.BitSize < minECDSACurveBits
	case ed25519.PublicKey:
		return "Ed25519", false
	default:
		return "unrecognised key type " + cert.PublicKeyAlgorithm.String(), true
	}
}

func describeIssuer(cert *x509.Certificate) string {
	org := strings.Join(cert.Issuer.Organization, ", ")
	cn := cert.Issuer.CommonName
	switch {
	// Avoid repetition such as "Sectigo Limited Sectigo Public Server ... CA".
	case org == "" || strings.HasPrefix(cn, strings.Fields(org)[0]):
		return cn
	case cn == "":
		return org
	default:
		return org + " " + cn
	}
}

func responseTimeFinding(elapsed time.Duration) Finding {
	finding := Finding{Name: "Response time", Status: Pass, Detail: elapsed.Round(time.Millisecond).String()}
	if elapsed > responseTimeThreshold {
		finding.Status = Notice
		finding.Detail += fmt.Sprintf(" (over %s)", responseTimeThreshold)
	}
	return finding
}

// isTLSVersionError reports whether a handshake failed because the server
// supports no TLS version Sonar's client offers (TLS 1.2+).
func isTLSVersionError(err error) bool {
	var opErr *net.OpError
	// Over TCP, Go wraps received alerts in net.OpError rather than tls.AlertError.
	if errors.As(err, &opErr) && opErr.Op == "remote error" && opErr.Err != nil &&
		opErr.Err.Error() == "tls: protocol version not supported" {
		return true
	}
	var alert tls.AlertError
	if errors.As(err, &alert) && alert == 70 {
		return true
	}
	// Go has no typed error when the server selects a version the client did not offer.
	return err != nil && strings.Contains(err.Error(), "tls: server selected unsupported protocol version")
}

func httpsError(err error) Finding {
	finding := checkError("HTTPS", err)
	if isTLSVersionError(err) {
		finding.Detail = tlsVersionErrorPrefix + finding.Detail
	}
	return finding
}
