package healthcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

var errNoRDAPService = errors.New("no RDAP service available")

const (
	defaultRDAPBaseURL = "https://rdap.org"
	rdapTimeout        = 4 * time.Second
	maxRDAPBodyBytes   = 1 << 20
	rdapMaxAttempts    = 3
	rdapBaseBackoff    = time.Second
	rdapMaxJitter      = 250 * time.Millisecond
	rdapMaxRetryAfter  = 5 * time.Second
)

type DNSAuthority struct {
	Zone        string
	Nameservers []string
	Provider    string
	Source      string
	Err         error
}

type providerRule struct {
	suffix   string
	provider string
}

var staticProviderRules = []providerRule{
	// Major global DNS providers
	{"cloudflare.com", "Cloudflare"},
	{"foundationdns.com", "Cloudflare"},
	{"foundationdns.net", "Cloudflare"},
	{"foundationdns.org", "Cloudflare"},
	{"azure-dns.com", "Azure DNS"},
	{"azure-dns.net", "Azure DNS"},
	{"azure-dns.org", "Azure DNS"},
	{"azure-dns.info", "Azure DNS"},
	{"googledomains.com", "Google Cloud DNS"},
	{"google.com", "Google Cloud DNS"},
	{"akam.net", "Akamai Edge DNS"},
	{"akamaiedge.net", "Akamai Edge DNS"},
	{"akamai.net", "Akamai Edge DNS"},
	{"nsone.net", "NS1"},
	{"fastly.net", "Fastly"},
	{"digitalocean.com", "DigitalOcean"},
	{"domaincontrol.com", "GoDaddy"},
	{"registrar-servers.com", "Namecheap"},
	{"namecheaphosting.com", "Namecheap"},
	{"dnsimple.com", "DNSimple"},
	{"dnsimple-edge.net", "DNSimple"},
	{"dnsimple-edge.org", "DNSimple"},
	{"dnsimple-edge.info", "DNSimple"},
	{"dnsimple-edge.io", "DNSimple"},
	{"vercel-dns.com", "Vercel"},
	{"netlify.com", "Netlify"},
	{"linode.com", "Akamai (Linode)"},
	{"rackspace.com", "Rackspace"},
	{"stabletransit.com", "Rackspace"},
	{"dynect.net", "Oracle Dyn"},
	{"ultradns.com", "Vercara UltraDNS"},
	{"ultradns.net", "Vercara UltraDNS"},
	{"ultradns.org", "Vercara UltraDNS"},
	{"ultradns.co.uk", "Vercara UltraDNS"},
	{"ultradns.biz", "Vercara UltraDNS"},
	{"ultradns.info", "Vercara UltraDNS"},
	{"dnsmadeeasy.com", "DNS Made Easy"},
	{"constellix.com", "Constellix"},
	{"constellix.net", "Constellix"},
	{"he.net", "Hurricane Electric"},
	{"hetzner.com", "Hetzner"},
	{"hetzner.de", "Hetzner"},
	{"ovh.net", "OVHcloud"},
	{"squarespacedns.com", "Squarespace"},
	{"wixdns.net", "Wix"},
	{"worldnic.com", "Network Solutions"},
	{"cscdns.net", "CSC Global"},
	{"cscdns.uk", "CSC Global"},
	{"markmonitor.com", "MarkMonitor"},
	{"porkbun.com", "Porkbun"},
	{"gandi.net", "Gandi"},
	{"hover.com", "Hover"},
	{"name-services.com", "Enom"},
	// Common NZ / AU DNS providers
	{"1stdomains.net.nz", "1st Domains"},
	{"metaname.net", "Metaname"},
	{"metaname.nz", "Metaname"},
	{"onlydomains.com", "OnlyDomains"},
	{"crazydomains.com", "Crazy Domains"},
	{"syrahost.com", "Crazy Domains"},
	{"sitehost.co.nz", "SiteHost"},
	{"sitehost.nz", "SiteHost"},
	{"umbrellar.com", "Umbrellar / Freeparking"},
	{"umbrellar.nz", "Umbrellar / Freeparking"},
	{"freeparking.co.nz", "Umbrellar / Freeparking"},
	{"webdrive.co.nz", "Webdrive"},
	{"webdrive.nz", "Webdrive"},
	{"ventraip.net.au", "VentraIP"},
	{"zuver.net.au", "VentraIP"},
	{"synergywholesale.com", "Synergy Wholesale"},
	{"openhost.net.nz", "Openhost"},
	{"discountdomains.co.nz", "Discount Domains"},
	{"domainz.net.nz", "Domainz"},
	{"spark.co.nz", "Spark NZ"},
	{"xtra.co.nz", "Spark NZ"},
	{"2degrees.nz", "2degrees / Vocus"},
	{"vocus.co.nz", "2degrees / Vocus"},
	{"orcon.net.nz", "2degrees / Vocus"},
	{"voyager.nz", "Voyager"},
	{"terabyte.co.nz", "Terabyte"},
}

var multiLabelPublicSuffixes = map[string]bool{
	"co.nz": true, "org.nz": true, "net.nz": true, "govt.nz": true,
	"ac.nz": true, "school.nz": true, "geek.nz": true, "gen.nz": true,
	"kiwi.nz": true, "maori.nz": true, "iwi.nz": true, "cri.nz": true,
	"health.nz": true, "parliament.nz": true,
	"com.au": true, "net.au": true, "org.au": true, "gov.au": true,
	"edu.au": true, "asn.au": true, "id.au": true,
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"me.uk": true, "ltd.uk": true, "plc.uk": true,
	"com.sg": true, "co.jp": true, "ne.jp": true, "or.jp": true,
	"co.za": true, "com.br": true, "co.in": true, "com.hk": true,
	"com.cn": true, "com.tw": true, "com.mx": true,
}

func lookupDNSAuthority(
	ctx context.Context,
	host string,
	lookupNS func(context.Context, string) ([]*net.NS, error),
	lookupCNAME func(context.Context, string) (string, error),
) DNSAuthority {
	normalized := normalizeHost(host)
	if normalized == "" || net.ParseIP(normalized) != nil || lookupNS == nil {
		return DNSAuthority{}
	}

	var auth DNSAuthority
	var lastErr error
	candidates := zoneCandidates(normalized)
	for i, candidate := range candidates {
		// A CNAME cannot coexist with authoritative NS records (RFC 1034); skip
		// non-apex CNAMEs so CNAME-followed NS answers don't misidentify the zone.
		if lookupCNAME != nil && i < len(candidates)-1 {
			cname, err := lookupCNAME(ctx, candidate)
			if err != nil && ctx.Err() != nil {
				lastErr = err
				break
			}
			if err == nil {
				if target := normalizeHost(cname); target != "" && target != candidate {
					continue
				}
			}
		}
		records, err := lookupNS(ctx, candidate)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		ns := normalizeNS(records)
		if len(ns) > 0 {
			auth.Zone = candidate
			auth.Nameservers = ns
			break
		}
	}

	if len(auth.Nameservers) == 0 {
		auth.Err = lastErr
		return auth
	}

	if provider := matchStaticProviders(auth.Nameservers); provider != "" {
		auth.Provider = provider
		auth.Source = "static"
	}

	return auth
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func normalizeNS(records []*net.NS) []string {
	seen := make(map[string]bool, len(records))
	var result []string
	for _, record := range records {
		if record == nil {
			continue
		}
		name := normalizeHost(record.Host)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

// zoneCandidates returns candidate domains from host up to its registrable apex,
// stopping before single-label TLDs and known multi-label public suffixes.
func zoneCandidates(host string) []string {
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return nil
	}
	var candidates []string
	for i := 0; i < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		if isPublicSuffix(candidate) {
			break
		}
		candidates = append(candidates, candidate)
	}
	return candidates
}

func registrableDomain(host string) string {
	candidates := zoneCandidates(normalizeHost(host))
	if len(candidates) == 0 {
		return ""
	}
	return candidates[len(candidates)-1]
}

func isPublicSuffix(domain string) bool {
	if !strings.Contains(domain, ".") {
		return true
	}
	return multiLabelPublicSuffixes[domain]
}

func matchStaticProviders(nameservers []string) string {
	seen := make(map[string]bool)
	var providers []string
	for _, ns := range nameservers {
		provider := matchSingleProvider(ns)
		if provider == "" || seen[provider] {
			continue
		}
		seen[provider] = true
		providers = append(providers, provider)
	}
	sort.Strings(providers)
	return strings.Join(providers, ", ")
}

func matchSingleProvider(ns string) string {
	// AWS Route 53 uses awsdns-NN.{com,net,org,co.uk}.
	if strings.Contains(ns, ".awsdns-") {
		return "AWS Route 53"
	}
	for _, rule := range staticProviderRules {
		if ns == rule.suffix || strings.HasSuffix(ns, "."+rule.suffix) {
			return rule.provider
		}
	}
	return ""
}

type rdapResponse struct {
	Entities []rdapEntity `json:"entities"`
	Events   []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
}

type rdapEntity struct {
	Roles      []string     `json:"roles"`
	VCardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

func checkRegistration(ctx context.Context, client *http.Client, baseURL string, auth *DNSAuthority) Finding {
	return checkRegistrationWithSleep(ctx, client, baseURL, auth, sleepWithContext)
}

func checkRegistrationWithSleep(ctx context.Context, client *http.Client, baseURL string, auth *DNSAuthority, sleep func(context.Context, time.Duration) error) Finding {
	const name = "Domain expiry"
	if auth.Zone == "" {
		return unknownZone(name, auth.Err)
	}

	domain := registrableDomain(auth.Zone)
	if domain == "" {
		domain = auth.Zone
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/domain/" + url.PathEscape(domain)
	payload, err := fetchRDAPWithSleep(ctx, client, endpoint, sleep)
	if err != nil {
		if errors.Is(err, errNoRDAPService) {
			return Finding{
				Name:   name,
				Status: Skipped,
				Detail: fmt.Sprintf("expiry lookup not available for %s domains (no registry RDAP service)", tldLabel(domain)),
			}
		}
		return Finding{Name: name, Status: Notice, Detail: "UNKNOWN (RDAP: " + err.Error() + ")", Err: err}
	}
	if auth.Provider == "" {
		if owner := extractRDAPOwner(payload.Entities); owner != "" {
			auth.Provider = owner
			auth.Source = "rdap"
		}
	}
	for _, event := range payload.Events {
		if !strings.EqualFold(event.Action, "expiration") {
			continue
		}
		expires, err := time.Parse(time.RFC3339, event.Date)
		if err != nil {
			return Finding{Name: name, Status: Notice, Detail: "UNKNOWN (registry returned an invalid expiry date)", Err: err}
		}
		return domainExpiry(expires, time.Now())
	}
	return Finding{Name: name, Status: Notice, Detail: "UNKNOWN (registry does not publish expiry)"}
}

func domainExpiry(expires, now time.Time) Finding {
	remaining := expires.Sub(now)
	return Finding{Name: "Domain expiry", Status: expiryStatus(remaining),
		Detail: fmt.Sprintf("expires %s (%dd)", expires.UTC().Format(time.RFC3339), int(remaining.Hours()/24))}
}

func fetchRDAP(ctx context.Context, client *http.Client, endpoint string) (rdapResponse, error) {
	return fetchRDAPWithSleep(ctx, client, endpoint, sleepWithContext)
}

func fetchRDAPWithSleep(ctx context.Context, client *http.Client, endpoint string, sleep func(context.Context, time.Duration) error) (rdapResponse, error) {
	var payload rdapResponse
	var err error
	for attempt := range rdapMaxAttempts {
		var retryable bool
		var retryAfter time.Duration
		payload, retryable, retryAfter, err = fetchRDAPOnce(ctx, client, endpoint)
		if err == nil || !retryable || attempt == rdapMaxAttempts-1 {
			return payload, err
		}
		delay := retryAfter
		if delay <= 0 {
			delay = rdapBackoff(attempt)
		}
		if sleepErr := sleep(ctx, delay); sleepErr != nil {
			return payload, sleepErr
		}
	}
	return payload, err
}

func fetchRDAPOnce(ctx context.Context, client *http.Client, endpoint string) (rdapResponse, bool, time.Duration, error) {
	var payload rdapResponse
	attemptCtx, cancel := context.WithTimeout(ctx, rdapTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return payload, false, 0, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "Sonar/0.1")
	resp, err := client.Do(req)
	if err != nil {
		return payload, false, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable
		var retryAfter time.Duration
		if retryable {
			retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		}
		var errPayload struct {
			Title string `json:"title"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, maxRDAPBodyBytes)).Decode(&errPayload) == nil {
			if title := strings.TrimSpace(errPayload.Title); title != "" {
				if resp.StatusCode == http.StatusNotFound && strings.Contains(strings.ToLower(title), "no rdap service") {
					return payload, false, 0, fmt.Errorf("%w: %s", errNoRDAPService, title)
				}
				return payload, retryable, retryAfter, fmt.Errorf("%s", title)
			}
		}
		return payload, retryable, retryAfter, fmt.Errorf("HTTP %s", resp.Status)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, maxRDAPBodyBytes)).Decode(&payload)
	return payload, false, 0, err
}

func rdapBackoff(attempt int) time.Duration {
	delay := rdapBaseBackoff << attempt
	if rdapMaxJitter > 0 {
		delay += time.Duration(rand.Int64N(int64(rdapMaxJitter)))
	}
	return delay
}

func parseRetryAfter(header string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(header))
	if err != nil || seconds <= 0 {
		return 0
	}
	delay := time.Duration(seconds) * time.Second
	if delay > rdapMaxRetryAfter {
		return rdapMaxRetryAfter
	}
	return delay
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func tldLabel(domain string) string {
	if i := strings.LastIndex(domain, "."); i >= 0 && i+1 < len(domain) {
		return domain[i:]
	}
	return domain
}

func extractRDAPOwner(entities []rdapEntity) string {
	preferredRoles := []string{"registrant", "registrar", "technical", "administrative"}
	for _, role := range preferredRoles {
		if name := findEntityNameByRole(entities, role); name != "" {
			return name
		}
	}
	return findAnyEntityName(entities)
}

func findEntityNameByRole(entities []rdapEntity, targetRole string) string {
	for _, entity := range entities {
		if hasRole(entity.Roles, targetRole) {
			if name := extractVCardName(entity.VCardArray); name != "" {
				return name
			}
		}
		if name := findEntityNameByRole(entity.Entities, targetRole); name != "" {
			return name
		}
	}
	return ""
}

func findAnyEntityName(entities []rdapEntity) string {
	for _, entity := range entities {
		if name := extractVCardName(entity.VCardArray); name != "" {
			return name
		}
		if name := findAnyEntityName(entity.Entities); name != "" {
			return name
		}
	}
	return ""
}

func hasRole(roles []string, target string) bool {
	for _, r := range roles {
		if strings.EqualFold(r, target) {
			return true
		}
	}
	return false
}

func extractVCardName(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	var fn, org string
	for _, item := range props {
		entry, ok := item.([]any)
		if !ok || len(entry) < 4 {
			continue
		}
		key, ok := entry[0].(string)
		if !ok {
			continue
		}
		val := vcardTextValue(entry[3])
		if val == "" || isRedactedValue(val) {
			continue
		}
		switch strings.ToLower(key) {
		case "fn":
			if fn == "" {
				fn = val
			}
		case "org":
			if org == "" {
				org = val
			}
		}
	}
	if fn != "" {
		return fn
	}
	return org
}

func vcardTextValue(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case []any:
		var parts []string
		for _, p := range val {
			if s, ok := p.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, ", ")
	default:
		return ""
	}
}

func isRedactedValue(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "redacted") ||
		strings.Contains(lower, "data protected") ||
		strings.Contains(lower, "not disclosed") ||
		strings.Contains(lower, "statutorily restricted")
}
