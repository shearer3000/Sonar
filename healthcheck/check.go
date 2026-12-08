package healthcheck

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

type Status string

const (
	Pass    Status = "PASS"
	Skipped Status = "SKIPPED"
	Info    Status = "INFO"
	Notice  Status = "NOTICE"
	Warn    Status = "WARN"
	Error   Status = "ERROR"
)

const (
	expiryNoticeWindow = 30 * 24 * time.Hour
	expiryWarnWindow   = 14 * 24 * time.Hour
)

type Target struct {
	Host     string `json:"host"`
	OriginIP string `json:"originIP,omitempty"`
}

type Options struct {
	DomainExpiry bool
}

type Finding struct {
	Name   string
	Status Status
	Detail string
	Err    error
}

type Result struct {
	Target                Target
	StartedAt, FinishedAt time.Time
	Addresses             []string
	DNSAuthority          DNSAuthority
	Findings              []Finding
}

// Overall is a site-level grade derived from its findings.
type Overall string

const (
	AGrade         Overall = "A Grade"
	BGrade         Overall = "B Grade"
	ActionRequired Overall = "ACTION REQUIRED"
)

func (r Result) Overall() Overall {
	if len(r.Findings) == 0 {
		return ActionRequired
	}
	overall := AGrade
	for _, finding := range r.Findings {
		switch finding.Status {
		case Pass, Skipped, Info:
		case Notice:
			overall = BGrade
		default:
			return ActionRequired
		}
	}
	return overall
}

// Passed reports whether the site needs no action; NOTICE is advisory.
func (r Result) Passed() bool {
	return r.Overall() != ActionRequired
}

func Check(ctx context.Context, target Target) Result {
	return CheckWithOptions(ctx, target, Options{})
}

func CheckWithOptions(ctx context.Context, target Target, opts Options) Result {
	resolver := net.DefaultResolver
	return check(ctx, target, opts, resolver.LookupIPAddr, resolver.LookupNS, resolver.LookupTXT, resolver.LookupCNAME,
		&http.Client{Timeout: 10 * time.Second}, defaultRDAPBaseURL, checkLegacyTLS)
}

func check(
	ctx context.Context,
	target Target,
	opts Options,
	lookup func(context.Context, string) ([]net.IPAddr, error),
	lookupNS func(context.Context, string) ([]*net.NS, error),
	lookupTXT func(context.Context, string) ([]string, error),
	lookupCNAME func(context.Context, string) (string, error),
	client *http.Client,
	rdapBaseURL string,
	legacyProbe func(context.Context, string) Finding,
) (result Result) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	result = Result{Target: target, StartedAt: time.Now()}
	defer func() { result.FinishedAt = time.Now() }()

	noRedirects := *client
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var diagnostics sync.WaitGroup
	var legacy Finding
	var zoneFindings []Finding
	var cname string
	var cnameLookup sync.WaitGroup
	cnameLookup.Go(func() {
		if targetCNAME, err := lookupCNAME(ctx, target.Host); err == nil {
			cname = targetCNAME
		}
	})
	diagnostics.Go(func() { legacy = legacyProbe(ctx, target.Host) })
	diagnostics.Go(func() {
		auth := lookupDNSAuthority(ctx, target.Host, lookupNS, lookupCNAME)
		zone, zoneErr := auth.Zone, auth.Err
		var expiry, spf, dmarc, apex Finding
		var zoneChecks sync.WaitGroup
		if opts.DomainExpiry {
			zoneChecks.Go(func() { expiry = checkRegistration(ctx, client, rdapBaseURL, &auth) })
		}
		zoneChecks.Go(func() { spf = checkSPF(ctx, lookupTXT, zone, zoneErr) })
		zoneChecks.Go(func() { dmarc = checkDMARC(ctx, lookupTXT, zone, zoneErr) })
		zoneChecks.Go(func() { apex = checkApexWWW(ctx, &noRedirects, lookup, target.Host, zone) })
		zoneChecks.Wait()
		result.DNSAuthority = auth
		if opts.DomainExpiry {
			zoneFindings = append(zoneFindings, expiry)
		}
		zoneFindings = append(zoneFindings, spf, dmarc)
		if apex.Name != "" {
			zoneFindings = append(zoneFindings, apex)
		}
	})

	addresses, err := lookup(ctx, target.Host)
	dns := Finding{Name: "Public IPs", Status: Pass}
	if err != nil {
		dns = checkError("Public IPs", err)
	} else if len(addresses) == 0 {
		dns = checkError("Public IPs", fmt.Errorf("DNS returned no addresses"))
	} else {
		for _, address := range addresses {
			result.Addresses = append(result.Addresses, address.IP.String())
		}
		sort.Strings(result.Addresses)
		dns.Detail = strings.Join(result.Addresses, ", ")
	}

	requested := time.Now()
	response, err := getHeaders(ctx, &noRedirects, "https://"+target.Host)
	elapsed := time.Since(requested)
	https := Finding{Name: "HTTPS", Status: Pass}
	var connection, securityHeaders []Finding
	if err != nil {
		https = httpsError(err)
		securityHeaders = securityHeaderErrors(err)
	} else {
		https.Detail = "certificate valid; " + response.Status
		if response.TLS != nil {
			if len(response.TLS.PeerCertificates) > 0 {
				leaf := response.TLS.PeerCertificates[0]
				https = certificateExpiry(leaf.NotBefore, leaf.NotAfter, time.Now(), response.Status)
				connection = append(connection, issuerFinding(response))
			}
			connection = append(connection, tlsFinding(response), httpVersionFinding(response))
		}
		cnameLookup.Wait()
		connection = append(connection, wafFinding(response.Header, cname), responseTimeFinding(elapsed))
		securityHeaders = checkSecurityHeaders(response.Header)
	}
	cnameLookup.Wait()

	result.Findings = append([]Finding{dns, https}, connection...)
	redirect, _ := checkRedirect(ctx, &noRedirects, target.Host)
	result.Findings = append(result.Findings, redirect)
	result.Findings = append(result.Findings, securityHeaders...)
	diagnostics.Wait()
	result.Findings = append(result.Findings, legacy)
	result.Findings = append(result.Findings, zoneFindings...)
	return result
}

func certificateExpiry(notBefore, notAfter, now time.Time, responseStatus string) Finding {
	remaining := notAfter.Sub(now)
	noticeWindow, warnWindow := certificateExpiryWindows(notAfter.Sub(notBefore))
	finding := Finding{Name: "HTTPS", Status: expiryStatusForWindows(remaining, noticeWindow, warnWindow)}
	note := ""
	switch finding.Status {
	case Warn:
		note = " - renew within " + formatExpiryWindow(warnWindow)
	case Notice:
		note = " - renew within " + formatExpiryWindow(noticeWindow)
	}
	exp := notAfter.UTC()
	finding.Detail = fmt.Sprintf("certificate valid; expires %s (%s%s); %s",
		exp.Format(time.RFC3339), formatRemaining(remaining), note, responseStatus)
	return finding
}

func certificateExpiryWindows(lifetime time.Duration) (notice, warn time.Duration) {
	if lifetime <= 0 {
		return expiryNoticeWindow, expiryWarnWindow
	}
	return min(expiryNoticeWindow, lifetime/5), min(expiryWarnWindow, lifetime/10)
}

func expiryStatus(remaining time.Duration) Status {
	return expiryStatusForWindows(remaining, expiryNoticeWindow, expiryWarnWindow)
}

func expiryStatusForWindows(remaining, noticeWindow, warnWindow time.Duration) Status {
	switch {
	case remaining <= warnWindow:
		return Warn
	case remaining <= noticeWindow:
		return Notice
	default:
		return Pass
	}
}

func formatRemaining(remaining time.Duration) string {
	if remaining > 0 && remaining < 24*time.Hour {
		return fmt.Sprintf("%dh", max(1, int(remaining.Hours())))
	}
	return fmt.Sprintf("%dd", int(remaining.Hours()/24))
}

func formatExpiryWindow(window time.Duration) string {
	if window < 48*time.Hour {
		hours := max(1, int(math.Round(window.Hours())))
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	}
	return fmt.Sprintf("%d days", int(math.Round(window.Hours()/24)))
}

func checkError(name string, err error) Finding {
	return Finding{Name: name, Status: Error, Detail: err.Error(), Err: err}
}

func getHeaders(ctx context.Context, client *http.Client, address string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "Sonar/0.1")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	response.Body.Close()
	return response, nil
}

func checkRedirect(ctx context.Context, client *http.Client, host string) (Finding, *url.URL) {
	finding := Finding{Name: "HTTP redirect", Status: Error}
	address := "http://" + host
	var destination *url.URL
	var chain []string
	seen := make(map[string]bool)
	for redirects := 0; ; redirects++ {
		chain = append(chain, address)
		finding.Detail = strings.Join(chain, " -> ")
		if seen[address] {
			finding.Detail += " (redirect loop)"
			return finding, nil
		}
		if redirects > 10 {
			finding.Detail += " (too many redirects)"
			return finding, nil
		}
		seen[address] = true
		response, err := getHeaders(ctx, client, address)
		if err != nil {
			finding.Status = Error
			finding.Err = err
			finding.Detail += ": " + err.Error()
			return finding, nil
		}
		switch response.StatusCode {
		case 301, 302, 303, 307, 308:
			next, err := response.Location()
			if err != nil {
				finding.Detail += ": invalid or missing redirect Location"
				return finding, nil
			}
			if next.Scheme != "http" && next.Scheme != "https" {
				finding.Detail += ": unsupported redirect scheme " + next.Scheme
				return finding, nil
			}
			if response.Request.URL.Scheme == "https" && next.Scheme == "http" {
				finding.Detail += " -> " + next.String() + " (HTTPS downgrade)"
				return finding, nil
			}
			destination = next
			address = next.String()
		default:
			if destination != nil && destination.Scheme == "https" {
				finding.Status = Pass
				return finding, destination
			} else {
				finding.Detail += " (does not redirect to HTTPS)"
			}
			return finding, nil
		}
	}
}
