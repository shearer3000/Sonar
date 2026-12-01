package healthcheck

import (
	"context"
	"fmt"
	"mime"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

type Status string

const (
	Pass  Status = "PASS"
	Warn  Status = "WARN"
	Fail  Status = "FAIL"
	Error Status = "ERROR"
)

type Target struct {
	Host     string
	OriginIP string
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

func (r Result) Passed() bool {
	if len(r.Findings) == 0 {
		return false
	}
	for _, finding := range r.Findings {
		if finding.Status != Pass {
			return false
		}
	}
	return true
}

func Check(ctx context.Context, target Target) Result {
	return check(ctx, target, net.DefaultResolver.LookupIPAddr, net.DefaultResolver.LookupNS, &http.Client{Timeout: 10 * time.Second}, defaultRDAPBaseURL)
}

func check(
	ctx context.Context,
	target Target,
	lookup func(context.Context, string) ([]net.IPAddr, error),
	lookupNS func(context.Context, string) ([]*net.NS, error),
	client *http.Client,
	rdapBaseURL string,
) (result Result) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	result = Result{Target: target, StartedAt: time.Now()}
	defer func() { result.FinishedAt = time.Now() }()

	authorityCh := make(chan DNSAuthority, 1)
	go func() {
		authorityCh <- lookupDNSAuthority(ctx, target.Host, lookupNS, client, rdapBaseURL)
	}()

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

	noRedirects := *client
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := getHeaders(ctx, &noRedirects, "https://"+target.Host)
	https := Finding{Name: "HTTPS", Status: Pass}
	var hsts, csp Finding
	if err != nil {
		https = checkError("HTTPS", err)
		hsts = checkError("HSTS", fmt.Errorf("HTTPS unavailable: %w", err))
		csp = checkError("CSP", fmt.Errorf("HTTPS unavailable: %w", err))
	} else {
		https.Detail = "certificate valid; " + response.Status
		if response.TLS != nil && len(response.TLS.PeerCertificates) > 0 {
			exp := response.TLS.PeerCertificates[0].NotAfter.UTC()
			days := int(time.Until(exp).Hours() / 24)
			https.Detail = fmt.Sprintf("certificate valid; expires %s (%dd); %s", exp.Format(time.RFC3339), days, response.Status)
		}
		hsts = checkHSTS(response.Header.Values("Strict-Transport-Security"))
		csp = checkCSP(response.Header.Values("Content-Security-Policy"), response.Header.Values("Content-Security-Policy-Report-Only"))
	}

	result.Findings = []Finding{dns, https, checkRedirect(ctx, &noRedirects, target.Host), hsts, csp}
	result.DNSAuthority = <-authorityCh
	return result
}

func checkError(name string, err error) Finding {
	return Finding{Name: name, Status: Error, Detail: err.Error(), Err: err}
}

func getHeaders(ctx context.Context, client *http.Client, address string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "Beacon/0.1")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	response.Body.Close()
	return response, nil
}

func checkRedirect(ctx context.Context, client *http.Client, host string) Finding {
	finding := Finding{Name: "HTTP redirect", Status: Fail}
	address := "http://" + host
	var chain []string
	seen := make(map[string]bool)
	for redirects := 0; ; redirects++ {
		chain = append(chain, address)
		finding.Detail = strings.Join(chain, " -> ")
		if seen[address] {
			finding.Detail += " (redirect loop)"
			return finding
		}
		if redirects > 10 {
			finding.Detail += " (too many redirects)"
			return finding
		}
		seen[address] = true
		response, err := getHeaders(ctx, client, address)
		if err != nil {
			finding.Status = Error
			finding.Err = err
			finding.Detail += ": " + err.Error()
			return finding
		}
		switch response.StatusCode {
		case 301, 302, 303, 307, 308:
			next, err := response.Location()
			if err != nil {
				finding.Detail += ": invalid or missing redirect Location"
				return finding
			}
			if next.Scheme != "http" && next.Scheme != "https" {
				finding.Detail += ": unsupported redirect scheme " + next.Scheme
				return finding
			}
			if response.Request.URL.Scheme == "https" && next.Scheme == "http" {
				finding.Detail += " -> " + next.String() + " (HTTPS downgrade)"
				return finding
			}
			address = next.String()
		default:
			if response.Request.URL.Scheme == "https" {
				finding.Status = Pass
			} else {
				finding.Detail += " (does not redirect to HTTPS)"
			}
			return finding
		}
	}
}

func checkHSTS(values []string) Finding {
	finding := Finding{Name: "HSTS", Status: Fail}
	if len(values) == 0 {
		finding.Detail = "header missing"
		return finding
	}
	if len(values) != 1 {
		finding.Detail = "multiple HSTS headers"
		return finding
	}
	finding.Detail = values[0]
	seen := make(map[string]bool)
	maxAge := ""
	for _, directive := range splitDirectives(values[0]) {
		directive = strings.TrimSpace(directive)
		if directive == "" {
			continue
		}
		name, _, hasValue := strings.Cut(directive, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		parameter := directive
		if !hasValue {
			parameter += "=true"
		}
		_, parameters, err := mime.ParseMediaType("hsts; " + parameter)
		if err != nil || len(parameters) != 1 || seen[name] {
			finding.Detail += " (malformed or duplicate directive)"
			return finding
		}
		seen[name] = true
		switch name {
		case "max-age":
			maxAge = parameters[name]
			if !hasValue || maxAge == "" || strings.IndexFunc(maxAge, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				finding.Detail += " (invalid max-age)"
				return finding
			}
		case "includesubdomains", "preload":
			if hasValue {
				finding.Detail += " (unexpected value for " + name + ")"
				return finding
			}
		}
	}
	if maxAge == "" {
		finding.Detail += " (max-age missing)"
	} else if strings.Trim(maxAge, "0") == "" {
		finding.Detail += " (HSTS disabled)"
	} else {
		finding.Status = Pass
	}
	return finding
}

func checkCSP(enforced, reportOnly []string) Finding {
	for _, value := range enforced {
		if strings.TrimSpace(value) != "" {
			return Finding{Name: "CSP", Status: Pass, Detail: "header present"}
		}
	}
	for _, value := range reportOnly {
		if strings.TrimSpace(value) != "" {
			return Finding{Name: "CSP", Status: Warn, Detail: "report-only header present"}
		}
	}
	return Finding{Name: "CSP", Status: Error, Detail: "header missing"}
}

func splitDirectives(value string) []string {
	var parts []string
	start := 0
	quoted, escaped := false, false
	for i, r := range value {
		if escaped {
			escaped = false
		} else if quoted && r == '\\' {
			escaped = true
		} else if r == '"' {
			quoted = !quoted
		} else if r == ';' && !quoted {
			parts = append(parts, value[start:i])
			start = i + 1
		}
	}
	return append(parts, value[start:])
}
