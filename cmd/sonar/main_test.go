package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/shearer3000/Sonar/healthcheck"
)

func TestRun(t *testing.T) {
	defaultHosts := []string{
		"www.terabyte.co.nz",
		"www.buddlefindlay.com",
		"www.queenstownairport.co.nz",
	}
	tests := []struct {
		name  string
		args  []string
		fail  bool
		code  int
		hosts []string
	}{
		{"default", nil, false, 0, defaultHosts},
		{"single site", []string{"--site", "example.com"}, false, 0, []string{"example.com"}},
		{"failed check", nil, true, 1, defaultHosts},
		{"URL is not a hostname", []string{"--site", "https://example.com"}, false, 2, nil},
		{"port is not a hostname", []string{"--site", "example.com:443"}, false, 2, nil},
		{"empty hostname", []string{"--site", ""}, false, 2, nil},
		{"unexpected argument", []string{"example.com"}, false, 2, nil},
		{"unknown flag", []string{"--no-such-flag"}, false, 2, nil},
		{"help", []string{"--help"}, false, 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			var called []string
			code := run(context.Background(), tt.args, &out, &diagnostics, func(_ context.Context, target healthcheck.Target) healthcheck.Result {
				called = append(called, target.Host)
				return testResult(target, tt.fail)
			})
			if code != tt.code || !slices.Equal(called, tt.hosts) {
				t.Fatalf("code=%d, hosts=%q; want %d, %q; diagnostics=%s", code, called, tt.code, tt.hosts, &diagnostics)
			}
			if len(tt.hosts) > 0 {
				expected := append([]string{
					"PASS ok  NOTICE advisory  WARN warning  FAIL policy failed  ERROR error or missing",
					"Origin IP",
					"UNKNOWN",
					"HSTS",
					fmt.Sprintf("Finished: %d sites", len(tt.hosts)),
				}, tt.hosts...)
				for _, text := range expected {
					if !strings.Contains(out.String(), text) {
						t.Errorf("output missing %q:\n%s", text, &out)
					}
				}
			}
			if code == 2 && diagnostics.Len() == 0 {
				t.Error("invalid invocation needs an explanation")
			}
			if strings.Contains(out.String(), "\x1b[") {
				t.Error("redirected output must not contain colour escapes")
			}
		})
	}
}

func TestPrintLegendColors(t *testing.T) {
	for _, color := range []bool{false, true} {
		var out bytes.Buffer
		if err := printLegend(&out, color); err != nil {
			t.Fatal(err)
		}
		want := "PASS ok  NOTICE advisory  WARN warning  FAIL policy failed  ERROR error or missing\n\n"
		if color {
			want = "\x1b[32mPASS\x1b[0m ok  \x1b[33mNOTICE\x1b[0m advisory  \x1b[38;5;208mWARN\x1b[0m warning  \x1b[38;5;208mFAIL\x1b[0m policy failed  \x1b[31mERROR\x1b[0m error or missing\n\n"
		}
		if out.String() != want {
			t.Errorf("color=%t: got %q, want %q", color, out.String(), want)
		}
	}
}

func TestPrintResultColors(t *testing.T) {
	result := healthcheck.Result{
		Target: healthcheck.Target{Host: "example.com"},
		Findings: []healthcheck.Finding{
			{Name: "Public IPs", Status: healthcheck.Pass, Detail: "192.0.2.1"},
			{Name: "CSP", Status: healthcheck.Warn, Detail: "report-only header present"},
			{Name: "HSTS", Status: healthcheck.Fail, Detail: "header missing"},
			{Name: "HTTPS", Status: healthcheck.Error, Detail: "connection failed"},
		},
	}
	for _, color := range []bool{false, true} {
		var out bytes.Buffer
		if err := printResult(&out, result, color); err != nil {
			t.Fatal(err)
		}
		want := []string{"PASS - 192.0.2.1", "WARN - report-only header present", "FAIL - header missing", "ERROR - connection failed"}
		if color {
			want = []string{
				"\x1b[32mPASS\x1b[0m - 192.0.2.1",
				"\x1b[38;5;208mWARN\x1b[0m - report-only header present",
				"\x1b[38;5;208mFAIL\x1b[0m - header missing",
				"\x1b[31mERROR\x1b[0m - connection failed",
				"example.com                            \x1b[38;5;208mFAIL\x1b[0m\n",
			}
		} else if strings.Contains(out.String(), "\x1b[") {
			t.Error("plain reports must not contain colour escapes")
		}
		for _, text := range want {
			if !strings.Contains(out.String(), text) {
				t.Errorf("color=%t: missing %q in %q", color, text, out.String())
			}
		}
		if !strings.Contains(out.String(), "UNKNOWN") {
			t.Error("unknown origin must remain visible")
		}
	}
}

func TestPrintResultAlignsLongLabels(t *testing.T) {
		result := healthcheck.Result{
			Target: healthcheck.Target{Host: "example.com"},
			Findings: []healthcheck.Finding{
				{Name: "HSTS", Status: healthcheck.Pass, Detail: "max-age=31536000"},
				{Name: "X-Content-Type-Options", Status: healthcheck.Pass, Detail: "nosniff"},
			},
		}
		var out bytes.Buffer
		if err := printResult(&out, result, false); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"  Origin IP              UNKNOWN\n",
			"  HSTS                   PASS - max-age=31536000\n",
			"  X-Content-Type-Options PASS - nosniff\n",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output missing aligned line %q:\n%s", want, out.String())
			}
		}
}

func TestPrintResultDNSAuthority(t *testing.T) {
	tests := []struct {
		name string
		auth healthcheck.DNSAuthority
		want string
	}{
		{
			name: "known provider and nameservers",
			auth: healthcheck.DNSAuthority{
				Zone:        "terabyte.co.nz",
				Provider:    "Cloudflare",
				Source:      "static",
				Nameservers: []string{"aria.ns.cloudflare.com", "nash.ns.cloudflare.com"},
			},
			want: "  DNS Authority Cloudflare (aria.ns.cloudflare.com, nash.ns.cloudflare.com)\n",
		},
		{
			name: "unknown provider with nameservers",
			auth: healthcheck.DNSAuthority{
				Zone:        "example.test",
				Nameservers: []string{"ns1.example.test", "ns2.example.test"},
			},
			want: "  DNS Authority UNKNOWN (ns1.example.test, ns2.example.test)\n",
		},
		{
			name: "lookup failed or empty",
			auth: healthcheck.DNSAuthority{Err: errors.New("lookup failed")},
			want: "  DNS Authority UNKNOWN\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			result := healthcheck.Result{
				Target:       healthcheck.Target{Host: "example.test"},
				DNSAuthority: tt.auth,
				Findings:     []healthcheck.Finding{{Name: "HSTS", Status: healthcheck.Pass, Detail: "max-age=60"}},
			}
			if err := printResult(&out, result, false); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Errorf("output missing %q:\n%s", tt.want, out.String())
			}
			if !strings.Contains(out.String(), "example.test                           PASS\n") {
				t.Errorf("informational DNSAuthority must not fail site:\n%s", out.String())
			}
		})
	}
}

func TestRunContinuesAfterFailure(t *testing.T) {
	original := defaultTargets
	defaultTargets = []healthcheck.Target{{Host: "bad.test"}, {Host: "good.test", OriginIP: "192.0.2.2"}}
	t.Cleanup(func() { defaultTargets = original })
	var out, diagnostics bytes.Buffer
	code := run(context.Background(), nil, &out, &diagnostics, func(_ context.Context, target healthcheck.Target) healthcheck.Result {
		return testResult(target, target.Host == "bad.test")
	})
	if code != 1 || !strings.Contains(out.String(), "2 sites - 1 passed - 1 failed") ||
		!strings.Contains(out.String(), "192.0.2.2 (configured)") ||
		strings.Index(out.String(), "bad.test") >= strings.Index(out.String(), "good.test") {
		t.Fatalf("code=%d, output:\n%s\ndiagnostics: %s", code, &out, &diagnostics)
	}
}

func TestRunCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var out, diagnostics bytes.Buffer
	code := run(ctx, nil, &out, &diagnostics, func(_ context.Context, target healthcheck.Target) healthcheck.Result {
		cancel()
		return testResult(target, true)
	})
	if code != 2 || !strings.Contains(diagnostics.String(), "Run incomplete") || strings.Contains(out.String(), "Finished:") {
		t.Fatalf("code=%d, output=%s, diagnostics=%s", code, &out, &diagnostics)
	}
}

func TestRunOutputFailure(t *testing.T) {
	var diagnostics bytes.Buffer
	code := run(context.Background(), nil, brokenWriter{}, &diagnostics, func(_ context.Context, target healthcheck.Target) healthcheck.Result {
		return testResult(target, false)
	})
	if code != 2 || !strings.Contains(diagnostics.String(), "Cannot write report") {
		t.Fatalf("code=%d, diagnostics=%s", code, &diagnostics)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("output closed") }

func testResult(target healthcheck.Target, fail bool) healthcheck.Result {
	status := healthcheck.Pass
	if fail {
		status = healthcheck.Fail
	}
	return healthcheck.Result{
		Target:   target,
		Findings: []healthcheck.Finding{{Name: "HSTS", Status: status, Detail: "test policy"}},
	}
}
