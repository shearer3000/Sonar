package healthcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDomainExpiry(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	for _, tt := range []struct {
		remaining time.Duration
		status    Status
		days      string
	}{
		{30*day + time.Second, Pass, "30d"},
		{30 * day, Notice, "30d"},
		{14*day + time.Second, Notice, "14d"},
		{14 * day, Warn, "14d"},
		{-day, Warn, "-1d"},
	} {
		expires := now.Add(tt.remaining)
		got := domainExpiry(expires, now)
		want := fmt.Sprintf("expires %s (%s)", expires.Format(time.RFC3339), tt.days)
		if got.Status != tt.status || got.Detail != want {
			t.Errorf("%s: got %+v, want %s - %s", tt.remaining, got, tt.status, want)
		}
	}
}

func TestEmailAuthentication(t *testing.T) {
	const zone = "example.test"
	for _, tt := range []struct {
		name               string
		spf, dmarc         []string
		err                error
		wantSPF, wantDMARC Status
	}{
		{"enforcing", []string{"unrelated", "v=spf1 -all"}, []string{"v=DMARC1; p=reject"}, nil, Pass, Pass},
		{"monitoring", []string{"v=spf1 include:mail.example.test ~all"}, []string{"v=DMARC1; p=none"}, nil, Pass, Notice},
		{"missing versions", []string{"v=spf10 -all"}, []string{"v=DMARC10; p=reject"}, nil, Notice, Notice},
		{"NXDOMAIN", nil, nil, &net.DNSError{IsNotFound: true}, Notice, Notice},
		{"duplicate records", []string{"v=spf1 -all", "v=spf1 ~all"}, []string{"v=DMARC1; p=reject", "v=DMARC1; p=none"}, nil, Warn, Warn},
		{"permissive SPF and invalid DMARC", []string{"v=spf1 +all"}, []string{"v=DMARC1; p=unknown"}, nil, Warn, Warn},
		{"ambiguous policy", []string{"v=spf1 a"}, []string{"v=DMARC1; p=none; p=reject"}, nil, Warn, Warn},
		{"DNS failure", nil, nil, &net.DNSError{Err: "server failure", IsTemporary: true}, Error, Error},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lookup := func(_ context.Context, host string) ([]string, error) {
				switch host {
				case zone:
					return tt.spf, tt.err
				case "_dmarc." + zone:
					return tt.dmarc, tt.err
				default:
					t.Fatalf("unexpected TXT lookup: %s", host)
					return nil, nil
				}
			}
			for _, check := range []struct {
				name string
				got  Finding
				want Status
			}{
				{"SPF", checkSPF(context.Background(), lookup, zone, nil), tt.wantSPF},
				{"DMARC", checkDMARC(context.Background(), lookup, zone, nil), tt.wantDMARC},
			} {
				if check.got.Name != check.name || check.got.Status != check.want || (check.want == Error && !errors.Is(check.got.Err, tt.err)) {
					t.Errorf("got %+v, want %s %s", check.got, check.name, check.want)
				}
			}
		})
	}
}

func TestApexWWW(t *testing.T) {
	for _, tt := range []struct {
		target, counterpart, destination string
		untrusted                        bool
		status                           Status
		detail                           string
	}{
		{"example.test", "www.example.test", "example.test", false, Pass, "redirects to example.test"},
		{"WWW.Example.Test.", "example.test", "example.test", false, Pass, "redirects to example.test"},
		{"example.test", "www.example.test", "other.test", false, Info, "redirects to other.test"},
		{"www.example.test", "example.test", "other.test", false, Info, "redirects to other.test"},
		{"example.test", "www.example.test", "", false, Warn, "does not redirect"},
		{"example.test", "www.example.test", "", true, Warn, "certificate"},
		{"blog.example.test", "", "", false, "", ""},
	} {
		t.Run(tt.target+"/"+tt.destination+tt.detail, func(t *testing.T) {
			client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil && tt.destination != "" {
					http.Redirect(w, r, "https://"+tt.destination+"/step", http.StatusMovedPermanently)
				} else if r.URL.Path == "/step" {
					http.Redirect(w, r, "/final", http.StatusFound)
				} else if r.TLS != nil && r.URL.Path == "/" && !tt.untrusted {
					// The separate HTTPS request must not follow redirects.
					http.Redirect(w, r, "http://other.test/not-followed", http.StatusFound)
				}
				if r.URL.Path == "/not-followed" {
					t.Error("direct HTTPS check followed a redirect")
				}
			}), tt.untrusted)
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			lookup := func(_ context.Context, host string) ([]net.IPAddr, error) {
				if host != tt.counterpart {
					t.Fatalf("looked up %q, want %q", host, tt.counterpart)
				}
				return []net.IPAddr{{IP: net.ParseIP("2001:db8::1")}}, nil
			}
			got := checkApexWWW(context.Background(), client, lookup, tt.target, "example.test")
			if got.Status != tt.status || !strings.Contains(got.Detail, tt.detail) || !strings.Contains(got.Detail, tt.counterpart) {
				t.Errorf("got %+v, want %s containing %q and %q", got, tt.status, tt.counterpart, tt.detail)
			}
			if tt.status == Info && (got.Detail != tt.counterpart+" redirects to "+tt.destination || got.Err != nil) {
				t.Errorf("informational redirect must have neutral detail and no error: %+v", got)
			}
		})
	}
}

func TestApexWWWDifferentHostRedirectFailure(t *testing.T) {
	for _, tt := range []struct {
		name        string
		destination string
		detail      string
	}{
		{"loop", "https://other.test/step", "redirect loop"},
		{"downgrade", "http://other.test/insecure", "HTTPS downgrade"},
		{"too many redirects", "", "too many redirects"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil {
					http.Redirect(w, r, "https://other.test/step", http.StatusMovedPermanently)
				} else if r.URL.Path != "/" {
					destination := tt.destination
					if destination == "" {
						destination = r.URL.Path + "/step"
					}
					http.Redirect(w, r, destination, http.StatusFound)
				}
			}), false)
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			lookup := func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP("2001:db8::1")}}, nil
			}
			got := checkApexWWW(context.Background(), client, lookup, "example.test", "example.test")
			if got.Status != Warn || !strings.Contains(got.Detail, tt.detail) {
				t.Errorf("got %+v, want WARN containing %q", got, tt.detail)
			}
		})
	}
}
