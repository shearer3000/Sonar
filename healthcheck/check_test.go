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

func TestHSTS(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   Status
	}{
		{"missing", nil, Fail},
		{"valid", []string{"max-age=31536000; includeSubDomains; preload"}, Pass},
		{"quoted and mixed case", []string{`MAX-AGE="60"; IncludeSubDomains`}, Pass},
		{"quoted extension", []string{`max-age=60; report="a;b"`}, Pass},
		{"large duration", []string{"max-age=999999999999999999999999"}, Pass},
		{"disabled", []string{"max-age=000"}, Fail},
		{"negative", []string{"max-age=-1"}, Fail},
		{"non-numeric", []string{"max-age=1day"}, Fail},
		{"missing duration", []string{"includeSubDomains"}, Fail},
		{"duplicate", []string{"max-age=1; MAX-AGE=2"}, Fail},
		{"multiple headers", []string{"max-age=1", "max-age=2"}, Fail},
		{"valued flag", []string{"max-age=1; includeSubDomains=true"}, Fail},
		{"broken quote", []string{`max-age="60`}, Fail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkHSTS(tt.values); got.Status != tt.want {
				t.Fatalf("got %+v, want %s", got, tt.want)
			}
		})
	}
}

func TestCSP(t *testing.T) {
	tests := []struct {
		name       string
		enforced   []string
		reportOnly []string
		want       Status
	}{
		{"missing", nil, nil, Error},
		{"empty", []string{""}, nil, Error},
		{"whitespace", []string{" \t "}, nil, Error},
		{"report-only present", nil, []string{"default-src 'self'"}, Warn},
		{"report-only empty", nil, []string{"  "}, Error},
		{"enforced present", []string{"default-src 'self'"}, nil, Pass},
		{"enforced takes precedence over report-only", []string{"default-src 'self'"}, []string{"default-src 'none'"}, Pass},
		{"multiple headers", []string{"", "default-src 'self'"}, nil, Pass},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkCSP(tt.enforced, tt.reportOnly); got.Status != tt.want {
				t.Fatalf("got %+v, want %s", got, tt.want)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name, mode, dnsError string
		untrusted            bool
		want                 map[string]Status
	}{
		{"healthy", "", "", false, nil},
		{"no HTTP redirect", "no-redirect", "", false, map[string]Status{"HTTP redirect": Fail}},
		{"redirect loop", "loop", "", false, map[string]Status{"HTTP redirect": Fail}},
		{"redirect limit", "limit", "", false, map[string]Status{"HTTP redirect": Fail}},
		{"missing Location", "no-location", "", false, map[string]Status{"HTTP redirect": Fail}},
		{"downgrade", "downgrade", "", false, map[string]Status{"HTTP redirect": Fail}},
		{"missing CSP", "no-csp", "", false, map[string]Status{"CSP": Error}},
		{"report-only CSP warns", "report-only-csp", "", false, map[string]Status{"CSP": Warn}},
		{"other host cannot supply HSTS or CSP", "cross-host", "", false, map[string]Status{"HSTS": Fail, "CSP": Error}},
		{"DNS failure", "", "lookup failed", false, map[string]Status{"Public IPs": Error}},
		{"no addresses", "", "empty", false, map[string]Status{"Public IPs": Error}},
		{"untrusted certificate", "", "", true, map[string]Status{"HTTPS": Error, "HTTP redirect": Error, "HSTS": Error, "CSP": Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
					w.Header().Set("Strict-Transport-Security", "max-age=60")
					if tt.mode == "report-only-csp" {
						w.Header().Set("Content-Security-Policy-Report-Only", "default-src 'self'")
					} else if tt.mode != "no-csp" {
						w.Header().Set("Content-Security-Policy", "default-src 'self'")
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
			lookup := func(context.Context, string) ([]net.IPAddr, error) {
				if tt.dnsError == "empty" {
					return nil, nil
				}
				if tt.dnsError != "" {
					return nil, errors.New(tt.dnsError)
				}
				return []net.IPAddr{{IP: net.ParseIP("2001:db8::1")}, {IP: net.ParseIP("192.0.2.1")}}, nil
			}
			result := check(context.Background(), Target{Host: "example.test"}, lookup, client)
			if len(result.Findings) != 5 {
				t.Fatalf("missing checks: %+v", result)
			}
			for _, finding := range result.Findings {
				want := Pass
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
			}
			if result.Passed() != (len(tt.want) == 0) {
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

func TestCheckDeadline(t *testing.T) {
	client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}), false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	result := check(ctx, Target{Host: "example.test"}, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}, nil
	}, client)
	for _, finding := range result.Findings[1:] {
		if finding.Status != Error || !errors.Is(finding.Err, context.DeadlineExceeded) {
			t.Errorf("expected explicit deadline error: %+v", finding)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func localClient(t *testing.T, handler http.Handler, untrusted bool) *http.Client {
	t.Helper()
	plain := httptest.NewServer(handler)
	secure := httptest.NewUnstartedServer(handler)
	secure.Config.ErrorLog = log.New(io.Discard, "", 0)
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
		return transport.RoundTrip(request)
	})}
}
