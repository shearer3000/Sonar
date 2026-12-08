package healthcheck

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func setBaselineSecurityHeaders(h http.Header) {
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Content-Security-Policy", "default-src 'self'")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("X-XSS-Protection", "1; mode=block")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "strict-origin")
	h.Set("Permissions-Policy", "sync-xhr=(self)")
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name, mode, dnsError string
		untrusted            bool
		want                 map[string]Status
	}{
		{"healthy", "", "", false, nil},
		{"no HTTP redirect", "no-redirect", "", false, map[string]Status{"HTTP redirect": Error}},
		{"redirect loop", "loop", "", false, map[string]Status{"HTTP redirect": Error}},
		{"redirect limit", "limit", "", false, map[string]Status{"HTTP redirect": Error}},
		{"missing Location", "no-location", "", false, map[string]Status{"HTTP redirect": Error}},
		{"downgrade", "downgrade", "", false, map[string]Status{"HTTP redirect": Error}},
		{"missing CSP", "no-csp", "", false, map[string]Status{"CSP": Notice}},
		{"report-only CSP is a notice", "report-only-csp", "", false, map[string]Status{"CSP": Notice}},
		{"exposed X-Powered-By is a notice", "powered-by", "", false, map[string]Status{"X-Powered-By": Notice}},
		{"other host cannot supply security headers", "cross-host", "", false, map[string]Status{
			"HSTS":                   Error,
			"CSP":                    Notice,
			"X-Frame-Options":        Notice,
			"X-XSS-Protection":       Notice,
			"X-Content-Type-Options": Notice,
			"Referrer-Policy":        Notice,
			"Permissions-Policy":     Notice,
		}},
		{"DNS failure", "", "lookup failed", false, map[string]Status{"Public IPs": Error}},
		{"no addresses", "", "empty", false, map[string]Status{"Public IPs": Error}},
		{"untrusted certificate", "", "", true, map[string]Status{
			"HTTPS":                  Error,
			"HTTP redirect":          Error,
			"HSTS":                   Error,
			"CSP":                    Error,
			"X-Frame-Options":        Error,
			"X-XSS-Protection":       Error,
			"X-Content-Type-Options": Error,
			"Referrer-Policy":        Error,
			"Permissions-Policy":     Error,
			"X-Powered-By":           Error,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host == "rdap.test" {
					_, _ = io.WriteString(w, `{"events":[{"eventAction":"expiration","eventDate":"2099-01-02T03:04:05Z"}]}`)
					return
				}
				if r.TLS == nil {
					switch tt.mode {
					case "no-redirect":
						return
					case "loop":
						http.Redirect(w, r, "/", http.StatusFound)
					case "limit":
						http.Redirect(w, r, r.URL.Path+"x", http.StatusFound)
					case "no-location":
						w.WriteHeader(http.StatusMovedPermanently)
					default:
						http.Redirect(w, r, "https://example.test", http.StatusMovedPermanently)
					}
					return
				}
				if tt.mode != "cross-host" || r.Host != "example.test" {
					setBaselineSecurityHeaders(w.Header())
					switch tt.mode {
					case "report-only-csp":
						w.Header().Del("Content-Security-Policy")
						w.Header().Set("Content-Security-Policy-Report-Only", "default-src 'self'")
					case "no-csp":
						w.Header().Del("Content-Security-Policy")
					case "powered-by":
						w.Header().Set("X-Powered-By", "ASP.NET")
					}
				}
				if tt.mode == "downgrade" {
					http.Redirect(w, r, "http://example.test/insecure", http.StatusFound)
					return
				}
				if tt.mode == "cross-host" && r.Host == "example.test" {
					http.Redirect(w, r, "https://other.test", http.StatusFound)
					return
				}
			}), tt.untrusted)
			lookup := func(_ context.Context, host string) ([]net.IPAddr, error) {
				if host == "www.example.test" {
					return nil, &net.DNSError{IsNotFound: true}
				}
				if tt.dnsError == "empty" {
					return nil, nil
				}
				if tt.dnsError != "" {
					return nil, errors.New(tt.dnsError)
				}
				return []net.IPAddr{{IP: net.ParseIP("2001:db8::1")}, {IP: net.ParseIP("192.0.2.1")}}, nil
			}
			lookupNS := func(_ context.Context, host string) ([]*net.NS, error) {
				if tt.dnsError != "" {
					return nil, errors.New(tt.dnsError)
				}
				return []*net.NS{{Host: "aria.ns.cloudflare.com."}}, nil
			}
			result := check(context.Background(), Target{Host: "example.test"}, Options{DomainExpiry: true}, lookup, lookupNS, missingTXT, noCNAME, client, "https://rdap.test", noLegacyTLS)
			additional := map[string]Status{"Domain expiry": Pass, "SPF": Notice, "DMARC": Notice, "Legacy TLS": Pass}
			if !tt.untrusted {
				additional[wafFindingName] = Notice
			}
			if tt.dnsError == "" {
				additional["Apex/www"] = Notice
			}
			if tt.dnsError != "" || tt.untrusted {
				additional["Domain expiry"] = Notice
			}
			wantFindings := 7 + len(securityHeaderNames) + len(additional)
			if tt.untrusted {
				// Issuer, TLS, HTTP version, Passive Edge/WAF detection, and Response time are omitted when HTTPS fails.
				wantFindings -= 4
			}
			if len(result.Findings) != wantFindings {
				t.Fatalf("missing checks: %+v", result)
			}
			for _, finding := range result.Findings {
				want := Pass
				if status, ok := additional[finding.Name]; ok {
					want = status
					delete(additional, finding.Name)
				}
				if status, ok := tt.want[finding.Name]; ok {
					want = status
				}
				expectErr := want == Error && (tt.dnsError != "" || tt.untrusted)
				if finding.Status != want || (expectErr && finding.Err == nil) {
					t.Errorf("%s: got %+v, want %s", finding.Name, finding, want)
				}
				if finding.Name == "HTTPS" && want == Pass && !strings.Contains(finding.Detail, "expires ") {
					t.Errorf("HTTPS detail missing certificate expiry: %q", finding.Detail)
				}
				if finding.Name == "Issuer" && (finding.Detail == "" || strings.HasPrefix(finding.Detail, "issuer ")) {
					t.Errorf("unexpected Issuer detail: %q", finding.Detail)
				}
				if finding.Name == "TLS" && finding.Detail != "TLS 1.3; RSA 2048" {
					t.Errorf("TLS detail unexpected: %q", finding.Detail)
				}
				if finding.Name == "HTTP version" && finding.Detail != "HTTP/2.0 (h2); h3 not advertised" {
					t.Errorf("unexpected HTTP version detail: %q", finding.Detail)
				}
			}
			if len(additional) != 0 {
				t.Errorf("missing diagnostics: %v", additional)
			}
			wantPassed := true
			for _, status := range tt.want {
				wantPassed = wantPassed && (status == Notice || status == Warn)
			}
			if result.Passed() != wantPassed {
				t.Errorf("incorrect overall result: %+v", result)
			}
			if tt.dnsError == "" && !reflect.DeepEqual(result.Addresses, []string{"192.0.2.1", "2001:db8::1"}) {
				t.Errorf("incorrect public addresses: %v", result.Addresses)
			}
			if result.StartedAt.IsZero() || result.FinishedAt.Before(result.StartedAt) {
				t.Errorf("missing or invalid check times: %+v", result)
			}
		})
	}
}

func TestCertificateExpiry(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	tests := []struct {
		name      string
		lifetime  time.Duration
		remaining time.Duration
		want      Status
		note      string
	}{
		{"long cert well before expiry", 365 * day, 90 * day, Pass, ""},
		{"long cert just outside 30 days", 365 * day, 30*day + time.Minute, Pass, ""},
		{"long cert capped at 30 days", 365 * day, 30 * day, Notice, "renew within 30 days"},
		{"long cert just outside 14 days", 365 * day, 14*day + time.Minute, Notice, "renew within 30 days"},
		{"long cert capped at 14 days", 365 * day, 14 * day, Warn, "renew within 14 days"},
		{"90d cert at 30d renewal trigger", 90 * day, 30 * day, Pass, ""},
		{"90d cert just outside 20% window", 90 * day, 18*day + time.Minute, Pass, ""},
		{"90d cert at 20% notice window", 90 * day, 18 * day, Notice, "renew within 18 days"},
		{"90d cert at 10% warn window", 90 * day, 9 * day, Warn, "renew within 9 days"},
		{"45d cert at 15d renewal trigger", 45 * day, 15 * day, Pass, ""},
		{"45d cert at 20% notice window", 45 * day, 9 * day, Notice, "renew within 9 days"},
		{"45d cert at 10% warn window", 45 * day, 4*day + 12*time.Hour, Warn, "renew within 5 days"},
		{"short-lived cert healthy", 160 * time.Hour, 80 * time.Hour, Pass, ""},
		{"short-lived cert notice", 160 * time.Hour, 32 * time.Hour, Notice, "renew within 32 hours"},
		{"short-lived cert warn", 160 * time.Hour, 16 * time.Hour, Warn, "renew within 16 hours"},
		{"non-positive lifetime falls back to fixed windows", 0, 14 * day, Warn, "renew within 14 days"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			notAfter := now.Add(tt.remaining)
			notBefore := notAfter.Add(-tt.lifetime)
			got := certificateExpiry(notBefore, notAfter, now, "200 OK")
			if got.Status != tt.want || !strings.Contains(got.Detail, "expires ") || !strings.Contains(got.Detail, tt.note) {
				t.Errorf("got %+v, want %s with %q", got, tt.want, tt.note)
			}
		})
	}
}

func TestOverall(t *testing.T) {
	for _, tt := range []struct {
		name     string
		statuses []Status
		want     Overall
	}{
		{"all pass", []Status{Pass, Pass}, AGrade},
		{"pass and skipped", []Status{Pass, Skipped}, AGrade},
		{"info only", []Status{Info}, AGrade},
		{"info with pass and skipped", []Status{Pass, Info, Skipped}, AGrade},
		{"info before notice", []Status{Info, Notice}, BGrade},
		{"info after notice", []Status{Notice, Info}, BGrade},
		{"info before warn", []Status{Info, Warn}, ActionRequired},
		{"info after warn", []Status{Warn, Info}, ActionRequired},
		{"info before error", []Status{Info, Error}, ActionRequired},
		{"info after error", []Status{Error, Info}, ActionRequired},
		{"info with unknown status", []Status{Info, "unknown"}, ActionRequired},
		{"notice", []Status{Pass, Notice}, BGrade},
		{"notice and skipped", []Status{Skipped, Notice}, BGrade},
		{"warn", []Status{Pass, Warn, Notice}, ActionRequired},
		{"warn only", []Status{Pass, Warn}, ActionRequired},
		{"warn and error", []Status{Warn, Error}, ActionRequired},
		{"error", []Status{Notice, Error}, ActionRequired},
		{"no findings", nil, ActionRequired},
	} {
		var result Result
		for _, status := range tt.statuses {
			result.Findings = append(result.Findings, Finding{Name: "check", Status: status})
		}
		if got := result.Overall(); got != tt.want {
			t.Errorf("%s: Overall() = %q, want %q", tt.name, got, tt.want)
		}
		if result.Passed() != (tt.want != ActionRequired) {
			t.Errorf("%s: Passed() = %t for %q", tt.name, result.Passed(), tt.want)
		}
	}
}

func TestCheckDeadline(t *testing.T) {
	client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}), false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	result := check(ctx, Target{Host: "example.test"}, Options{DomainExpiry: true}, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}, nil
	}, func(context.Context, string) ([]*net.NS, error) {
		return nil, context.DeadlineExceeded
	}, missingTXT, noCNAME, client, "https://rdap.test", func(ctx context.Context, _ string) Finding {
		<-ctx.Done()
		return checkError("Legacy TLS", ctx.Err())
	})
	for _, finding := range result.Findings[1:] {
		want := Error
		switch finding.Name {
		case "Domain expiry", "SPF", "DMARC":
			want = Notice
		}
		if finding.Status != want || !errors.Is(finding.Err, context.DeadlineExceeded) {
			t.Errorf("expected explicit deadline with status %s: %+v", want, finding)
		}
	}
}

func missingTXT(context.Context, string) ([]string, error) {
	return nil, &net.DNSError{IsNotFound: true}
}

func noCNAME(_ context.Context, host string) (string, error) {
	return host + ".", nil
}

func noLegacyTLS(context.Context, string) Finding { return Finding{Name: "Legacy TLS", Status: Pass} }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func localClient(t *testing.T, handler http.Handler, untrusted bool) *http.Client {
	t.Helper()
	plain := httptest.NewServer(handler)
	secure := httptest.NewUnstartedServer(handler)
	secure.Config.ErrorLog = log.New(io.Discard, "", 0)
	secure.EnableHTTP2 = true
	secure.StartTLS()
	t.Cleanup(plain.Close)
	t.Cleanup(secure.Close)
	transport := secure.Client().Transport.(*http.Transport).Clone()
	if untrusted {
		transport.TLSClientConfig = nil
	}
	t.Cleanup(transport.CloseIdleConnections)
	plainURL, err := url.Parse(plain.URL)
	if err != nil {
		t.Fatal(err)
	}
	secureURL, err := url.Parse(secure.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: time.Second, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		request := r.Clone(r.Context())
		if strings.EqualFold(r.URL.Scheme, "https") {
			request.URL.Host = secureURL.Host
		} else {
			request.URL.Host = plainURL.Host
		}
		response, err := transport.RoundTrip(request)
		if response != nil {
			response.Request = r
		}
		return response, err
	})}
}

func TestZoneCandidates(t *testing.T) {
	tests := []struct {
		host string
		want []string
	}{
		{"www.terabyte.co.nz", []string{"www.terabyte.co.nz", "terabyte.co.nz"}},
		{"a.b.example.com", []string{"a.b.example.com", "b.example.com", "example.com"}},
		{"example.co.uk", []string{"example.co.uk"}},
		{"localhost", nil},
		{"co.nz", nil},
	}
	for _, tt := range tests {
		if got := zoneCandidates(tt.host); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("zoneCandidates(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
}

func TestLookupDNSAuthorityStatic(t *testing.T) {
	t.Run("walks subdomain to apex and normalises NS", func(t *testing.T) {
		var queried []string
		lookupNS := func(_ context.Context, name string) ([]*net.NS, error) {
			queried = append(queried, name)
			if name == "terabyte.co.nz" {
				return []*net.NS{
					{Host: "NASH.NS.CLOUDFLARE.COM."},
					{Host: "aria.ns.cloudflare.com."},
					{Host: "aria.ns.cloudflare.com"},
				}, nil
			}
			return nil, errors.New("no NS at subdomain")
		}
		got := lookupDNSAuthority(context.Background(), "www.terabyte.co.nz", lookupNS, noCNAME)
		wantNS := []string{"aria.ns.cloudflare.com", "nash.ns.cloudflare.com"}
		if got.Zone != "terabyte.co.nz" || got.Provider != "Cloudflare" || got.Source != "static" || !reflect.DeepEqual(got.Nameservers, wantNS) || got.Err != nil {
			t.Fatalf("unexpected authority: %+v", got)
		}
		if !reflect.DeepEqual(queried, []string{"www.terabyte.co.nz", "terabyte.co.nz"}) {
			t.Errorf("queried %v, want subdomain then apex", queried)
		}
	})

	t.Run("skips CNAME subdomain so followed NS does not misidentify zone", func(t *testing.T) {
		var queriedNS []string
		lookupNS := func(_ context.Context, name string) ([]*net.NS, error) {
			queriedNS = append(queriedNS, name)
			return []*net.NS{{Host: "ns.freeparking.co.nz."}}, nil
		}
		lookupCNAME := func(_ context.Context, name string) (string, error) {
			if name == "www.example.com" {
				return "example.com.", nil
			}
			return name + ".", nil
		}
		got := lookupDNSAuthority(context.Background(), "www.example.com", lookupNS, lookupCNAME)
		if got.Zone != "example.com" || got.Provider != "Umbrellar / Freeparking" {
			t.Fatalf("unexpected authority: %+v", got)
		}
		if !reflect.DeepEqual(queriedNS, []string{"example.com"}) {
			t.Errorf("queriedNS = %v, want [example.com]", queriedNS)
		}
	})

	t.Run("matches AWS Route 53 and mixed providers", func(t *testing.T) {
		lookupNS := func(_ context.Context, _ string) ([]*net.NS, error) {
			return []*net.NS{
				{Host: "ns-123.awsdns-45.co.uk."},
				{Host: "ns1.1stdomains.net.nz."},
			}, nil
		}
		got := lookupDNSAuthority(context.Background(), "example.co.nz", lookupNS, noCNAME)
		if got.Provider != "1st Domains, AWS Route 53" || got.Source != "static" {
			t.Fatalf("got provider=%q source=%q", got.Provider, got.Source)
		}
	})

	t.Run("NS error does not fail overall site check", func(t *testing.T) {
		client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil {
				http.Redirect(w, r, "https://example.test", http.StatusMovedPermanently)
				return
			}
			setBaselineSecurityHeaders(w.Header())
		}), false)
		lookupIP := func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}, nil
		}
		lookupNS := func(context.Context, string) ([]*net.NS, error) {
			return nil, errors.New("NS lookup failed")
		}
		result := check(context.Background(), Target{Host: "example.test"}, Options{}, lookupIP, lookupNS, missingTXT, noCNAME, client, "https://rdap.test", noLegacyTLS)
		if !result.Passed() {
			t.Fatalf("NS lookup error must not fail site: %+v", result)
		}
		if result.DNSAuthority.Err == nil {
			t.Fatalf("expected DNSAuthority.Err to be recorded")
		}
	})
}

func TestLookupDNSAuthorityRDAP(t *testing.T) {
	t.Run("shares the zone lookup between expiry and provider fallback", func(t *testing.T) {
		var requestedPaths []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestedPaths = append(requestedPaths, r.URL.Path)
			if r.URL.Path == "/domain/example.co.nz" {
				w.Header().Set("Content-Type", "application/rdap+json")
				_, _ = io.WriteString(w, `{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Custom DNS Ltd"]]]}],
					"events":[{"eventAction":"registration","eventDate":"2000-01-01T00:00:00Z"},{"eventAction":"expiration","eventDate":"2099-01-02T03:04:05Z"}]}`)
				return
			}
			http.NotFound(w, r)
		}))
		defer server.Close()

		lookupNS := func(_ context.Context, _ string) ([]*net.NS, error) {
			return []*net.NS{{Host: "ns1.customdns.co.nz."}}, nil
		}
		got := lookupDNSAuthority(context.Background(), "example.co.nz", lookupNS, noCNAME)
		expiry := checkRegistration(context.Background(), server.Client(), server.URL, &got)
		if got.Provider != "Custom DNS Ltd" || got.Source != "rdap" {
			t.Fatalf("got %+v, want Custom DNS Ltd via rdap", got)
		}
		if expiry.Status != Pass || !strings.Contains(expiry.Detail, "2099-01-02T03:04:05Z") {
			t.Errorf("unexpected expiry: %+v", expiry)
		}
		if !reflect.DeepEqual(requestedPaths, []string{"/domain/example.co.nz"}) {
			t.Errorf("requested %v", requestedPaths)
		}
	})

	t.Run("skips redacted registrant and falls back to registrar", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = io.WriteString(w, `{"entities":[
				{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","REDACTED FOR PRIVACY"]]]},
				{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar Inc."]]]}
			]}`)
		}))
		defer server.Close()

		lookupNS := func(_ context.Context, _ string) ([]*net.NS, error) {
			return []*net.NS{{Host: "ns1.example.co.nz."}}, nil
		}
		got := lookupDNSAuthority(context.Background(), "example.co.nz", lookupNS, noCNAME)
		expiry := checkRegistration(context.Background(), server.Client(), server.URL, &got)
		if got.Provider != "Example Registrar Inc." || got.Source != "rdap" {
			t.Fatalf("got %+v, want Example Registrar Inc.", got)
		}
		if expiry.Status != Notice || !strings.Contains(expiry.Detail, "registry does not publish expiry") {
			t.Errorf("unexpected expiry: %+v", expiry)
		}
	})

	t.Run("RDAP failure reports advisory without changing authority", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		lookupNS := func(_ context.Context, _ string) ([]*net.NS, error) {
			return []*net.NS{{Host: "ns1.unknown-provider.example."}}, nil
		}
		got := lookupDNSAuthority(context.Background(), "example.test", lookupNS, noCNAME)
		expiry := checkRegistration(context.Background(), server.Client(), server.URL, &got)
		if got.Provider != "" || got.Source != "" || got.Err != nil || len(got.Nameservers) != 1 {
			t.Fatalf("expected unknown provider, got %+v", got)
		}
		if expiry.Status != Notice || expiry.Err == nil || !strings.Contains(expiry.Detail, "500") {
			t.Errorf("unexpected expiry: %+v", expiry)
		}
	})

	t.Run("queries registrable domain even for delegated subdomain zone", func(t *testing.T) {
		var requestedPaths []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestedPaths = append(requestedPaths, r.URL.Path)
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = io.WriteString(w, `{"events":[{"eventAction":"expiration","eventDate":"2099-01-02T03:04:05Z"}]}`)
		}))
		defer server.Close()

		auth := DNSAuthority{Zone: "sub.example.com", Nameservers: []string{"ns1.example.com"}}
		expiry := checkRegistration(context.Background(), server.Client(), server.URL, &auth)
		if expiry.Status != Pass {
			t.Fatalf("unexpected expiry: %+v", expiry)
		}
		if !reflect.DeepEqual(requestedPaths, []string{"/domain/example.com"}) {
			t.Errorf("requested %v, want [/domain/example.com]", requestedPaths)
		}
	})

	t.Run("reports SKIPPED when registry has no RDAP service", func(t *testing.T) {
		var requests int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests++
			w.Header().Set("Content-Type", "application/rdap+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"errorCode":404,"title":"No RDAP service is available for this resource"}`)
		}))
		defer server.Close()

		auth := DNSAuthority{Zone: "example.co.nz", Nameservers: []string{"ns1.example.co.nz"}}
		expiry := checkRegistration(context.Background(), server.Client(), server.URL, &auth)
		want := "expiry lookup not available for .nz domains (no registry RDAP service)"
		if expiry.Status != Skipped || expiry.Err != nil || expiry.Detail != want {
			t.Errorf("got %+v, want status=%s err=nil detail=%q", expiry, Skipped, want)
		}
		if requests != 1 {
			t.Errorf("404 no-RDAP-service must not retry: got %d requests", requests)
		}
	})
}

func TestCheckDomainExpiryOptIn(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled by default", true: "enabled via option"}[enabled], func(t *testing.T) {
			var rdapCalls int
			client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host == "rdap.test" {
					rdapCalls++
					_, _ = io.WriteString(w, `{"events":[{"eventAction":"expiration","eventDate":"2099-01-02T03:04:05Z"}]}`)
					return
				}
				if r.TLS == nil {
					http.Redirect(w, r, "https://example.test", http.StatusMovedPermanently)
					return
				}
				setBaselineSecurityHeaders(w.Header())
			}), false)
			lookupIP := func(_ context.Context, host string) ([]net.IPAddr, error) {
				if host == "www.example.test" {
					return nil, &net.DNSError{IsNotFound: true}
				}
				return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}, nil
			}
			lookupNS := func(context.Context, string) ([]*net.NS, error) {
				return []*net.NS{{Host: "ns1.unknown-provider.example."}}, nil
			}
			result := check(context.Background(), Target{Host: "example.test"}, Options{DomainExpiry: enabled}, lookupIP, lookupNS, missingTXT, noCNAME, client, "https://rdap.test", noLegacyTLS)
			hasFinding := false
			for _, f := range result.Findings {
				if f.Name == "Domain expiry" {
					hasFinding = true
				}
			}
			if enabled && (rdapCalls != 1 || !hasFinding) {
				t.Fatalf("enabled: rdapCalls=%d, hasFinding=%t; want 1, true", rdapCalls, hasFinding)
			}
			if !enabled && (rdapCalls != 0 || hasFinding) {
				t.Fatalf("disabled: rdapCalls=%d, hasFinding=%t; want 0, false", rdapCalls, hasFinding)
			}
		})
	}
}

func TestFetchRDAPRetryBackoff(t *testing.T) {
	t.Run("retries HTTP 429 rate limit with exponential backoff and succeeds", func(t *testing.T) {
		var attempts int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			w.Header().Set("Content-Type", "application/rdap+json")
			if attempts < 3 {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"title":"Error 1015: You are being rate limited"}`)
				return
			}
			_, _ = io.WriteString(w, `{"events":[{"eventAction":"expiration","eventDate":"2099-01-02T03:04:05Z"}]}`)
		}))
		defer server.Close()

		var sleeps []time.Duration
		sleep := func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		}
		auth := DNSAuthority{Zone: "example.com", Nameservers: []string{"ns1.example.com"}}
		got := checkRegistrationWithSleep(context.Background(), server.Client(), server.URL, &auth, sleep)
		if got.Status != Pass || attempts != 3 || len(sleeps) != 2 {
			t.Fatalf("got=%+v, attempts=%d, sleeps=%v", got, attempts, sleeps)
		}
		if sleeps[0] < rdapBaseBackoff || sleeps[0] >= rdapBaseBackoff+rdapMaxJitter {
			t.Errorf("first backoff %v outside [%v, %v)", sleeps[0], rdapBaseBackoff, rdapBaseBackoff+rdapMaxJitter)
		}
		if sleeps[1] < 2*rdapBaseBackoff || sleeps[1] >= 2*rdapBaseBackoff+rdapMaxJitter {
			t.Errorf("second backoff %v outside [%v, %v)", sleeps[1], 2*rdapBaseBackoff, 2*rdapBaseBackoff+rdapMaxJitter)
		}
	})

	t.Run("honours Retry-After capped at max delay on HTTP 503", func(t *testing.T) {
		var attempts int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			if attempts == 1 {
				w.Header().Set("Retry-After", "30")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = io.WriteString(w, `{"events":[{"eventAction":"expiration","eventDate":"2099-01-02T03:04:05Z"}]}`)
		}))
		defer server.Close()

		var sleeps []time.Duration
		sleep := func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		}
		auth := DNSAuthority{Zone: "example.com", Nameservers: []string{"ns1.example.com"}}
		got := checkRegistrationWithSleep(context.Background(), server.Client(), server.URL, &auth, sleep)
		if got.Status != Pass || attempts != 2 || !reflect.DeepEqual(sleeps, []time.Duration{rdapMaxRetryAfter}) {
			t.Fatalf("got=%+v, attempts=%d, sleeps=%v", got, attempts, sleeps)
		}
	})

	t.Run("exhausted retries report NOTICE with rate-limit detail", func(t *testing.T) {
		var attempts int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			w.Header().Set("Content-Type", "application/rdap+json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"title":"Error 1015: You are being rate limited"}`)
		}))
		defer server.Close()

		sleep := func(context.Context, time.Duration) error { return nil }
		auth := DNSAuthority{Zone: "example.com", Nameservers: []string{"ns1.example.com"}}
		got := checkRegistrationWithSleep(context.Background(), server.Client(), server.URL, &auth, sleep)
		if got.Status != Notice || attempts != rdapMaxAttempts || !strings.Contains(got.Detail, "Error 1015: You are being rate limited") {
			t.Fatalf("got=%+v, attempts=%d", got, attempts)
		}
	})

	t.Run("aborts retry wait when context is cancelled", func(t *testing.T) {
		var attempts int
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer server.Close()

		ctx, cancel := context.WithCancel(context.Background())
		sleep := func(ctx context.Context, d time.Duration) error {
			cancel()
			return sleepWithContext(ctx, d)
		}
		auth := DNSAuthority{Zone: "example.com", Nameservers: []string{"ns1.example.com"}}
		got := checkRegistrationWithSleep(ctx, server.Client(), server.URL, &auth, sleep)
		if got.Status != Notice || !errors.Is(got.Err, context.Canceled) || attempts != 1 {
			t.Fatalf("got=%+v, attempts=%d", got, attempts)
		}
	})
}
