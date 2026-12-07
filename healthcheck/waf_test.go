package healthcheck

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
)

func TestWAFFinding(t *testing.T) {
	tests := []struct {
		name       string
		headers    http.Header
		cname      string
		wantStatus Status
		wantDetail string
	}{
		{
			name:       "none detected",
			headers:    http.Header{"Server": {"nginx"}},
			cname:      "example.test.",
			wantStatus: Notice,
			wantDetail: "none detected (origin or unrecognised WAF/edge)",
		},
		{
			name:       "Cloudflare single header",
			headers:    http.Header{"Cf-Ray": {"8abc123-AKL"}},
			wantStatus: Pass,
			wantDetail: "Cloudflare (via CF-Ray; WAF enforcement not verified)",
		},
		{
			name: "Cloudflare multiple headers and CNAME",
			headers: http.Header{
				"Cf-Ray":          {"8abc123-AKL"},
				"Cf-Cache-Status": {"HIT"},
				"Server":          {"cloudflare"},
			},
			cname:      "www.example.test.cdn.cloudflare.net.",
			wantStatus: Pass,
			wantDetail: "Cloudflare (via CF-Ray, CF-Cache-Status, Server, CNAME; WAF enforcement not verified)",
		},
		{
			name: "AWS CloudFront headers and Via",
			headers: http.Header{
				"X-Amz-Cf-Id":       {"abc123=="},
				"X-Amz-Cf-Pop":      {"AKL50-P1"},
				"X-Amzn-Waf-Action": {"allow"},
				"Via":               {"1.1 abc.cloudfront.net (CloudFront)"},
			},
			wantStatus: Pass,
			wantDetail: "AWS CloudFront / WAF (via X-Amz-Cf-Id, X-Amz-Cf-Pop, X-Amzn-Waf-Action, Via; WAF enforcement not verified)",
		},
		{
			name:       "AWS CloudFront CNAME only",
			headers:    http.Header{},
			cname:      "D111111ABCDEF8.CLOUDFRONT.NET.",
			wantStatus: Pass,
			wantDetail: "AWS CloudFront / WAF (via CNAME; WAF enforcement not verified)",
		},
		{
			name: "Azure Front Door headers",
			headers: http.Header{
				"X-Azure-Ref":      {"0abc123"},
				"X-Fd-Healthprobe": {"1"},
				"X-Msedge-Ref":     {"Ref A: 123"},
			},
			wantStatus: Pass,
			wantDetail: "Azure Front Door / Application Gateway (via X-Azure-Ref, X-FD-HealthProbe, X-Msedge-Ref; WAF enforcement not verified)",
		},
		{
			name:       "Azure Front Door CNAME only",
			headers:    http.Header{},
			cname:      "contoso.azurefd.net.",
			wantStatus: Pass,
			wantDetail: "Azure Front Door / Application Gateway (via CNAME; WAF enforcement not verified)",
		},
		{
			name: "multiple vendors matched",
			headers: http.Header{
				"Cf-Ray":      {"8abc123-AKL"},
				"X-Amz-Cf-Id": {"abc123=="},
			},
			wantStatus: Pass,
			wantDetail: "Cloudflare (via CF-Ray), AWS CloudFront / WAF (via X-Amz-Cf-Id); WAF enforcement not verified",
		},
		{
			name:       "empty header value does not match",
			headers:    http.Header{"Cf-Ray": {"   "}},
			wantStatus: Notice,
			wantDetail: "none detected (origin or unrecognised WAF/edge)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := wafFinding(tt.headers, tt.cname)
			if got.Name != wafFindingName || got.Status != tt.wantStatus || got.Detail != tt.wantDetail {
				t.Errorf("wafFinding() = %+v; want status=%s detail=%q", got, tt.wantStatus, tt.wantDetail)
			}
		})
	}
}

func TestCheckPassiveWAFDetection(t *testing.T) {
	lookupIP := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}}, nil
	}
	lookupNS := func(context.Context, string) ([]*net.NS, error) {
		return []*net.NS{{Host: "aria.ns.cloudflare.com."}}, nil
	}

	findWAF := func(result Result) (Finding, bool) {
		for _, f := range result.Findings {
			if f.Name == wafFindingName {
				return f, true
			}
		}
		return Finding{}, false
	}

	t.Run("detects vendor from HTTPS response header even when CNAME lookup fails", func(t *testing.T) {
		client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil {
				http.Redirect(w, r, "https://example.test", http.StatusMovedPermanently)
				return
			}
			setBaselineSecurityHeaders(w.Header())
			w.Header().Set("CF-Ray", "8abc123-AKL")
		}), false)
		cnameErr := func(context.Context, string) (string, error) {
			return "", errors.New("CNAME lookup failed")
		}
		result := check(context.Background(), Target{Host: "example.test"}, Options{}, lookupIP, lookupNS, missingTXT, cnameErr, client, "https://rdap.test", noLegacyTLS)
		got, ok := findWAF(result)
		if !ok {
			t.Fatalf("missing %q finding", wafFindingName)
		}
		if got.Status != Pass || got.Detail != "Cloudflare (via CF-Ray; WAF enforcement not verified)" {
			t.Errorf("got %+v", got)
		}
	})

	t.Run("detects vendor from CNAME alone", func(t *testing.T) {
		client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil {
				http.Redirect(w, r, "https://example.test", http.StatusMovedPermanently)
				return
			}
			setBaselineSecurityHeaders(w.Header())
		}), false)
		cnameCF := func(context.Context, string) (string, error) {
			return "site.azurefd.net.", nil
		}
		result := check(context.Background(), Target{Host: "example.test"}, Options{}, lookupIP, lookupNS, missingTXT, cnameCF, client, "https://rdap.test", noLegacyTLS)
		got, ok := findWAF(result)
		if !ok {
			t.Fatalf("missing %q finding", wafFindingName)
		}
		if got.Status != Pass || got.Detail != "Azure Front Door / Application Gateway (via CNAME; WAF enforcement not verified)" {
			t.Errorf("got %+v", got)
		}
	})

	t.Run("omitted when HTTPS fails", func(t *testing.T) {
		client := localClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), true)
		result := check(context.Background(), Target{Host: "example.test"}, Options{}, lookupIP, lookupNS, missingTXT, noCNAME, client, "https://rdap.test", noLegacyTLS)
		if got, ok := findWAF(result); ok {
			t.Errorf("expected %q to be omitted on HTTPS failure, got %+v", wafFindingName, got)
		}
	})
}
