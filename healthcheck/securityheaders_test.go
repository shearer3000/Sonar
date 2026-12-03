package healthcheck

import (
	"net/http"
	"testing"
)

func TestHSTS(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   Status
	}{
		{"missing", nil, Error},
		{"valid 1 year", []string{"max-age=31536000; includeSubDomains; preload"}, Pass},
		{"quoted and mixed case above threshold", []string{`MAX-AGE="31536000"; IncludeSubDomains`}, Pass},
		{"quoted extension above threshold", []string{`max-age=63072000; report="a;b"`}, Pass},
		{"large duration", []string{"max-age=999999999999999999999999"}, Pass},
		{"short duration", []string{"max-age=60"}, Notice},
		{"just below 1 year", []string{"max-age=31535999"}, Notice},
		{"disabled", []string{"max-age=000"}, Error},
		{"negative", []string{"max-age=-1"}, Notice},
		{"non-numeric", []string{"max-age=1day"}, Notice},
		{"missing duration", []string{"includeSubDomains"}, Notice},
		{"duplicate", []string{"max-age=31536000; MAX-AGE=31536000"}, Notice},
		{"multiple headers", []string{"max-age=31536000", "max-age=31536000"}, Notice},
		{"valued flag", []string{"max-age=31536000; includeSubDomains=true"}, Notice},
		{"broken quote", []string{`max-age="31536000`}, Notice},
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
		{"missing", nil, nil, Notice},
		{"empty", []string{""}, nil, Notice},
		{"whitespace", []string{" \t "}, nil, Notice},
		{"report-only present", nil, []string{"default-src 'self'"}, Notice},
		{"report-only empty", nil, []string{"  "}, Notice},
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

func TestXFrameOptions(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   Status
	}{
		{"missing", nil, Notice},
		{"empty", []string{"   "}, Notice},
		{"SAMEORIGIN", []string{"SAMEORIGIN"}, Pass},
		{"DENY lowercase", []string{"deny"}, Pass},
		{"ALLOW-FROM", []string{"ALLOW-FROM https://example.com"}, Notice},
		{"invalid value", []string{"ALLOWALL"}, Notice},
		{"multiple headers", []string{"SAMEORIGIN", "DENY"}, Notice},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkXFrameOptions(tt.values); got.Status != tt.want {
				t.Fatalf("got %+v, want %s", got, tt.want)
			}
		})
	}
}

func TestXXSSProtection(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   Status
	}{
		{"missing", nil, Notice},
		{"empty", []string{""}, Notice},
		{"1; mode=block", []string{"1; mode=block"}, Pass},
		{"mixed case and spacing", []string{"1;  MODE = BLOCK"}, Pass},
		{"disabled 0", []string{"0"}, Notice},
		{"1 without mode=block", []string{"1"}, Notice},
		{"report mode", []string{"1; report=https://example.com/report"}, Notice},
		{"multiple headers", []string{"1; mode=block", "0"}, Notice},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkXXSSProtection(tt.values); got.Status != tt.want {
				t.Fatalf("got %+v, want %s", got, tt.want)
			}
		})
	}
}

func TestXContentTypeOptions(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   Status
	}{
		{"missing", nil, Notice},
		{"empty", []string{" "}, Notice},
		{"nosniff", []string{"nosniff"}, Pass},
		{"NOSNIFF uppercase", []string{"NOSNIFF"}, Pass},
		{"wrong value", []string{"sniff"}, Notice},
		{"multiple headers", []string{"nosniff", "nosniff"}, Notice},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkXContentTypeOptions(tt.values); got.Status != tt.want {
				t.Fatalf("got %+v, want %s", got, tt.want)
			}
		})
	}
}

func TestReferrerPolicy(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   Status
	}{
		{"missing", nil, Notice},
		{"empty", []string{""}, Notice},
		{"strict-origin", []string{"strict-origin"}, Pass},
		{"strict-origin-when-cross-origin", []string{"strict-origin-when-cross-origin"}, Pass},
		{"no-referrer", []string{"no-referrer"}, Pass},
		{"same-origin", []string{"same-origin"}, Pass},
		{"fallback list ending in strict policy", []string{"no-referrer-when-downgrade, strict-origin"}, Pass},
		{"fallback list ending in weak policy", []string{"strict-origin, unsafe-url"}, Notice},
		{"unsafe-url", []string{"unsafe-url"}, Notice},
		{"origin", []string{"origin"}, Notice},
		{"unrecognised", []string{"bogus-policy"}, Notice},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkReferrerPolicy(tt.values); got.Status != tt.want {
				t.Fatalf("got %+v, want %s", got, tt.want)
			}
		})
	}
}

func TestPermissionsPolicy(t *testing.T) {
	tests := []struct {
		name          string
		values        []string
		featurePolicy []string
		want          Status
	}{
		{"missing", nil, nil, Notice},
		{"empty", []string{" "}, nil, Notice},
		{"deprecated Feature-Policy", nil, []string{"sync-xhr 'self'"}, Notice},
		{"sync-xhr=(self)", []string{"sync-xhr=(self)"}, nil, Pass},
		{"multiple restrictive directives", []string{`geolocation=(), camera=(self "https://example.com")`}, nil, Pass},
		{"wildcard bare", []string{"geolocation=*"}, nil, Notice},
		{"wildcard in list", []string{"geolocation=(*)"}, nil, Notice},
		{"malformed missing equals", []string{"geolocation"}, nil, Notice},
		{"unclosed paren", []string{"sync-xhr=(self"}, nil, Notice},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkPermissionsPolicy(tt.values, tt.featurePolicy); got.Status != tt.want {
				t.Fatalf("got %+v, want %s", got, tt.want)
			}
		})
	}
}

func TestXPoweredBy(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   Status
	}{
		{"absent passes", nil, Pass},
		{"empty passes", []string{"  "}, Pass},
		{"present", []string{"ASP.NET"}, Notice},
		{"multiple values", []string{"ASP.NET", "Express"}, Notice},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := checkXPoweredBy(tt.values); got.Status != tt.want {
				t.Fatalf("got %+v, want %s", got, tt.want)
			}
		})
	}
}

func TestCheckSecurityHeadersAllPass(t *testing.T) {
	headers := http.Header{}
	headers.Set("Strict-Transport-Security", "max-age=31536000")
	headers.Set("Content-Security-Policy", "default-src 'self'")
	headers.Set("X-Frame-Options", "SAMEORIGIN")
	headers.Set("X-XSS-Protection", "1; mode=block")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("Referrer-Policy", "strict-origin")
	headers.Set("Permissions-Policy", "sync-xhr=(self)")

	findings := checkSecurityHeaders(headers)
	if len(findings) != len(securityHeaderNames) {
		t.Fatalf("got %d findings, want %d", len(findings), len(securityHeaderNames))
	}
	for _, f := range findings {
		if f.Status != Pass {
			t.Errorf("%s: got %+v, want PASS", f.Name, f)
		}
	}
}
