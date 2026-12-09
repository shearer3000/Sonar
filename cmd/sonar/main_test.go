package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shearer3000/Sonar/healthcheck"
)

func TestRun(t *testing.T) {
	var defaultHosts []string
	for _, target := range defaultTargets {
		defaultHosts = append(defaultHosts, target.Host)
	}
	tests := []struct {
		name         string
		args         []string
		status       healthcheck.Status
		code         int
		hosts        []string
		domainExpiry bool
	}{
		{"default", nil, healthcheck.Pass, 0, defaultHosts, false},
		{"single site", []string{"--site", "example.com"}, healthcheck.Pass, 0, []string{"example.com"}, false},
		{"domain expiry flag", []string{"--domain-expiry"}, healthcheck.Pass, 0, defaultHosts, true},
		{"single site with domain expiry", []string{"--site", "example.com", "--domain-expiry"}, healthcheck.Pass, 0, []string{"example.com"}, true},
		{"info is neutral", nil, healthcheck.Info, 0, defaultHosts, false},
		{"notice is advisory", nil, healthcheck.Notice, 0, defaultHosts, false},
		{"warning requires action", nil, healthcheck.Warn, 1, defaultHosts, false},
		{"failed check", nil, healthcheck.Error, 1, defaultHosts, false},
		{"URL is not a hostname", []string{"--site", "https://example.com"}, healthcheck.Pass, 2, nil, false},
		{"port is not a hostname", []string{"--site", "example.com:443"}, healthcheck.Pass, 2, nil, false},
		{"empty hostname", []string{"--site", ""}, healthcheck.Pass, 2, nil, false},
		{"unexpected argument", []string{"example.com"}, healthcheck.Pass, 2, nil, false},
		{"unknown flag", []string{"--no-such-flag"}, healthcheck.Pass, 2, nil, false},
		{"help", []string{"--help"}, healthcheck.Pass, 0, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, diagnostics bytes.Buffer
			var called []string
			var gotOpts healthcheck.Options
			code := run(context.Background(), tt.args, &out, &diagnostics, func(_ context.Context, target healthcheck.Target, opts healthcheck.Options) healthcheck.Result {
				called = append(called, target.Host)
				gotOpts = opts
				return testResult(target, tt.status)
			}, "")
			if code != tt.code || !slices.Equal(called, tt.hosts) {
				t.Fatalf("code=%d, hosts=%q; want %d, %q; diagnostics=%s", code, called, tt.code, tt.hosts, &diagnostics)
			}
			if len(tt.hosts) > 0 && gotOpts.DomainExpiry != tt.domainExpiry {
				t.Errorf("DomainExpiry=%t; want %t", gotOpts.DomainExpiry, tt.domainExpiry)
			}
			if len(tt.hosts) > 0 {
				expected := append([]string{
					"Domain:   A Grade all checks passing  B Grade potential investigation needed  ACTION REQUIRED",
					"Findings: PASS ok  SKIPPED not applicable  INFO informational  NOTICE advisory  WARN warning  ERROR failed or unavailable",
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
		want := "Domain:   A Grade all checks passing  B Grade potential investigation needed  ACTION REQUIRED\n" +
			"Findings: PASS ok  SKIPPED not applicable  INFO informational  NOTICE advisory  WARN warning  ERROR failed or unavailable\n\n"
		if color {
			want = "Domain:   \x1b[30;42m A Grade \x1b[0m all checks passing  \x1b[30;43m B Grade \x1b[0m potential investigation needed  \x1b[30;41m ACTION REQUIRED \x1b[0m\n" +
				"Findings: \x1b[32mPASS\x1b[0m ok  \x1b[90mSKIPPED\x1b[0m not applicable  \x1b[37mINFO\x1b[0m informational  \x1b[33mNOTICE\x1b[0m advisory  \x1b[38;5;208mWARN\x1b[0m warning  \x1b[31mERROR\x1b[0m failed or unavailable\n\n"
		}
		if out.String() != want {
			t.Errorf("color=%t: got %q, want %q", color, out.String(), want)
		}
	}
}

func TestPrintSummaryColors(t *testing.T) {
	counts := map[healthcheck.Overall]int{
		healthcheck.AGrade:         2,
		healthcheck.ActionRequired: 1,
	}
	for _, color := range []bool{false, true} {
		var out bytes.Buffer
		if err := printSummary(&out, 3, counts, 1234500*time.Microsecond, color); err != nil {
			t.Fatal(err)
		}
		want := "Finished: 3 sites (1.235s)\n" +
			"  A Grade: 2\n" +
			"  B Grade: 0\n" +
			"  ACTION REQUIRED: 1\n"
		if color {
			want = "Finished: 3 sites (1.235s)\n" +
				"  \x1b[30;42m A Grade \x1b[0m: 2\n" +
				"  \x1b[30;43m B Grade \x1b[0m: 0\n" +
				"  \x1b[30;41m ACTION REQUIRED \x1b[0m: 1\n"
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
			{Name: "HTTP redirect", Status: healthcheck.Error, Detail: "http://example.com (does not redirect to HTTPS)"},
			{Name: "HTTPS", Status: healthcheck.Error, Detail: "connection failed"},
			{Name: "Apex/www", Status: healthcheck.Info, Detail: "example.com redirects to other.test"},
		},
	}
	for _, color := range []bool{false, true} {
		var out bytes.Buffer
		if err := printResult(&out, result, color); err != nil {
			t.Fatal(err)
		}
		want := []string{"PASS - 192.0.2.1", "WARN - report-only header present", "ERROR - http://example.com (does not redirect to HTTPS)", "ERROR - connection failed",
			"INFO - example.com redirects to other.test",
			"example.com                            ACTION REQUIRED\n"}
		if color {
			want = []string{
				"\x1b[32mPASS\x1b[0m - 192.0.2.1",
				"\x1b[38;5;208mWARN\x1b[0m - report-only header present",
				"\x1b[31mERROR\x1b[0m - http://example.com (does not redirect to HTTPS)",
				"\x1b[31mERROR\x1b[0m - connection failed",
				"\x1b[37mINFO\x1b[0m - example.com redirects to other.test",
				"example.com                            \x1b[30;41m ACTION REQUIRED \x1b[0m\n",
			}
		} else if strings.Contains(out.String(), "\x1b[") {
			t.Error("plain reports must not contain colour escapes")
		}
		for _, text := range want {
			if !strings.Contains(out.String(), text) {
				t.Errorf("color=%t: missing %q in %q", color, text, out.String())
			}
		}
		if strings.Contains(out.String(), "Origin IP") {
			t.Error("unconfigured origin must be omitted")
		}
	}
}

func TestPrintResultOrderAndAlignment(t *testing.T) {
	result := healthcheck.Result{
		Target: healthcheck.Target{Host: "example.com", OriginIP: "192.0.2.9"},
		Findings: []healthcheck.Finding{
			{Name: "HSTS", Status: healthcheck.Pass, Detail: "max-age=31536000"},
			{Name: "X-Content-Type-Options", Status: healthcheck.Pass, Detail: "nosniff"},
		},
	}
	var out bytes.Buffer
	if err := printResult(&out, result, false); err != nil {
		t.Fatal(err)
	}
	_, lines, _ := strings.Cut(out.String(), "\n")
	want := "  DNS Authority          UNKNOWN\n" +
		"  HSTS                   PASS - max-age=31536000\n" +
		"  X-Content-Type-Options PASS - nosniff\n" +
		"  Origin IP              192.0.2.9 (configured)\n\n"
	if lines != want {
		t.Errorf("report body = %q; want %q", lines, want)
	}
}

func TestPrintResultChecklistOrder(t *testing.T) {
	want := []string{
		"Domain expiry", "Public IPs", "Response time", "Passive Edge/WAF detection", "HTTP redirect", "HTTPS",
		"Issuer", "TLS", "Legacy TLS", "HTTP version", "HSTS", "CSP", "X-Frame-Options",
		"X-XSS-Protection", "X-Content-Type-Options", "Referrer-Policy",
		"Permissions-Policy", "X-Powered-By", "SPF", "DMARC", "Apex/www",
	}
	findings := []healthcheck.Finding{{Name: "Unlisted B", Status: healthcheck.Pass}}
	for _, name := range slices.Backward(want) {
		findings = append(findings, healthcheck.Finding{Name: name, Status: healthcheck.Pass})
	}
	findings = append(findings, healthcheck.Finding{Name: "Unlisted A", Status: healthcheck.Pass})
	want = append(want, "Unlisted B", "Unlisted A")
	original := slices.Clone(findings)
	result := healthcheck.Result{
		Target:   healthcheck.Target{Host: "example.com", OriginIP: "192.0.2.9"},
		Findings: findings,
	}
	var out bytes.Buffer
	if err := printResult(&out, result, false); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != len(want)+3 ||
		!strings.HasPrefix(lines[1], "  DNS Authority ") ||
		!strings.HasPrefix(lines[len(lines)-1], "  Origin IP ") {
		t.Fatalf("unexpected report layout:\n%s", &out)
	}
	var got []string
	for _, line := range lines[2 : len(lines)-1] {
		label, _, _ := strings.Cut(line, " PASS - ")
		got = append(got, strings.TrimSpace(label))
	}
	if !slices.Equal(got, want) {
		t.Errorf("finding order = %q; want %q", got, want)
	}
	if !slices.Equal(findings, original) {
		t.Error("rendering changed the input order")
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
			if !strings.Contains(out.String(), "example.test                           A Grade\n") {
				t.Errorf("informational DNSAuthority must not fail site:\n%s", out.String())
			}
		})
	}
}

func TestRunContinuesAfterFailure(t *testing.T) {
	original := defaultTargets
	defaultTargets = []healthcheck.Target{{Host: "bad.test"}, {Host: "warn.test"}, {Host: "good.test", OriginIP: "192.0.2.2"}}
	t.Cleanup(func() { defaultTargets = original })
	var out, diagnostics bytes.Buffer
	statuses := map[string]healthcheck.Status{"bad.test": healthcheck.Error, "warn.test": healthcheck.Notice, "good.test": healthcheck.Pass}
	code := run(context.Background(), nil, &out, &diagnostics, func(_ context.Context, target healthcheck.Target, _ healthcheck.Options) healthcheck.Result {
		return testResult(target, statuses[target.Host])
	}, "")
	if code != 1 || !strings.Contains(out.String(), "\n  A Grade: 1\n  B Grade: 1\n  ACTION REQUIRED: 1\n") ||
		!strings.Contains(out.String(), "warn.test                              B Grade\n") ||
		!strings.Contains(out.String(), "192.0.2.2 (configured)") ||
		strings.Index(out.String(), "bad.test") >= strings.Index(out.String(), "good.test") {
		t.Fatalf("code=%d, output:\n%s\ndiagnostics: %s", code, &out, &diagnostics)
	}
}

func TestRunCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var out, diagnostics bytes.Buffer
	code := run(ctx, nil, &out, &diagnostics, func(_ context.Context, target healthcheck.Target, _ healthcheck.Options) healthcheck.Result {
		cancel()
		return testResult(target, healthcheck.Error)
	}, "")
	if code != 2 || !strings.Contains(diagnostics.String(), "Run incomplete") || strings.Contains(out.String(), "Finished:") {
		t.Fatalf("code=%d, output=%s, diagnostics=%s", code, &out, &diagnostics)
	}
}

func TestRunOutputFailure(t *testing.T) {
	var diagnostics bytes.Buffer
	code := run(context.Background(), nil, brokenWriter{}, &diagnostics, func(_ context.Context, target healthcheck.Target, _ healthcheck.Options) healthcheck.Result {
		return testResult(target, healthcheck.Pass)
	}, "")
	if code != 2 || !strings.Contains(diagnostics.String(), "Cannot write report") {
		t.Fatalf("code=%d, diagnostics=%s", code, &diagnostics)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("output closed") }

func TestRunSpinner(t *testing.T) {
	tests := []struct {
		name        string
		frames      string
		wantFrames  string
		cancel      bool
		timeout     bool
		failReport  bool
		failSummary bool
		code        int
		diagnostics string
	}{
		{name: "plain output"},
		{name: "Braille", frames: "⠋⠙⠹", wantFrames: "\r⠋\r⠙\r \r"},
		{name: "ASCII", frames: `|/-\`, wantFrames: "\r|\r/\r \r"},
		{name: "cancelled", frames: `|/-\`, wantFrames: "\r|\r/\r \r", cancel: true, code: 2, diagnostics: "Run incomplete"},
		{name: "timed out", frames: `|/-\`, wantFrames: "\r|\r/\r \r", timeout: true, code: 2, diagnostics: "context deadline exceeded"},
		{name: "report write failed", frames: `|/-\`, wantFrames: "\r|\r/\r \r", failReport: true, code: 2, diagnostics: "Cannot write report"},
		{name: "summary write failed", frames: `|/-\`, wantFrames: "\r|\r/\r \r", failSummary: true, code: 2, diagnostics: "Cannot write summary"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if tt.timeout {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, 250*time.Millisecond)
					defer stop()
				}
				target := healthcheck.Target{Host: "example.com"}
				result := testResult(target, healthcheck.Pass)
				out := progressTestWriter{failReport: tt.failReport, failSummary: tt.failSummary}
				var diagnostics bytes.Buffer
				code := run(ctx, []string{"--site", target.Host}, &out, &diagnostics, func(ctx context.Context, _ healthcheck.Target, _ healthcheck.Options) healthcheck.Result {
					if tt.timeout {
						<-ctx.Done()
					} else {
						time.Sleep(250 * time.Millisecond)
					}
					if tt.cancel {
						cancel()
					}
					return result
				}, tt.frames)

				var want bytes.Buffer
				if err := printLegend(&want, false); err != nil {
					t.Fatal(err)
				}
				want.WriteString(tt.wantFrames)
				if !tt.failReport {
					if err := printResult(&want, result, false); err != nil {
						t.Fatal(err)
					}
				}
				if tt.code == 0 {
					want.WriteString("Finished: 1 sites (250ms)\n  A Grade: 1\n  B Grade: 0\n  ACTION REQUIRED: 0\n")
				}
				if code != tt.code || out.buffer.String() != want.String() {
					t.Errorf("code=%d, stdout=%q; want %d, %q", code, &out.buffer, tt.code, &want)
				}
				if tt.diagnostics == "" && diagnostics.Len() != 0 ||
					tt.diagnostics != "" && !strings.Contains(diagnostics.String(), tt.diagnostics) {
					t.Errorf("stderr=%q; want %q", &diagnostics, tt.diagnostics)
				}
			})
		})
	}
}

func TestTerminalSpinnerFramesOnPipe(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("WT_SESSION", "test")
	if frames := terminalSpinnerFrames(writer); frames != "" {
		t.Errorf("spinner frames on pipe: %q", frames)
	}
}

type progressTestWriter struct {
	buffer      bytes.Buffer
	failReport  bool
	failSummary bool
}

func (w *progressTestWriter) Write(p []byte) (int, error) {
	if w.failReport && bytes.HasPrefix(p, []byte("example.com")) {
		return brokenWriter{}.Write(p)
	}
	if w.failSummary && bytes.HasPrefix(p, []byte("Finished:")) {
		return brokenWriter{}.Write(p)
	}
	return w.buffer.Write(p)
}

func testResult(target healthcheck.Target, status healthcheck.Status) healthcheck.Result {
	return healthcheck.Result{
		Target:   target,
		Findings: []healthcheck.Finding{{Name: "HSTS", Status: status, Detail: "test policy"}},
	}
}
