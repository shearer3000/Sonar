package healthcheck

import (
	"fmt"
	"net/http"
	"strings"
)

const wafFindingName = "Passive Edge/WAF detection"

type wafHeaderRule struct {
	name     string
	contains string // empty means any non-empty header value matches
}

type wafProvider struct {
	name          string
	headers       []wafHeaderRule
	cnameSuffixes []string
}

var wafProviders = []wafProvider{
	{
		name: "Cloudflare",
		headers: []wafHeaderRule{
			{name: "CF-Ray"},
			{name: "CF-Cache-Status"},
			{name: "Server", contains: "cloudflare"},
		},
		cnameSuffixes: []string{".cdn.cloudflare.net", ".cloudflare.net"},
	},
	{
		name: "AWS CloudFront / WAF",
		headers: []wafHeaderRule{
			{name: "X-Amz-Cf-Id"},
			{name: "X-Amz-Cf-Pop"},
			{name: "X-Amzn-Waf-Action"},
			{name: "Via", contains: "cloudfront"},
		},
		cnameSuffixes: []string{".cloudfront.net"},
	},
	{
		name: "Azure Front Door / Application Gateway",
		headers: []wafHeaderRule{
			{name: "X-Azure-Ref"},
			{name: "X-FD-HealthProbe"},
			{name: "X-Msedge-Ref"},
		},
		cnameSuffixes: []string{".azurefd.net", ".azureedge.net"},
	},
}

func wafFinding(headers http.Header, cname string) Finding {
	normCNAME := normalizeHost(cname)
	type match struct {
		provider string
		signals  []string
	}
	var matches []match
	for _, provider := range wafProviders {
		var signals []string
		for _, rule := range provider.headers {
			if matchHeaderRule(headers, rule) {
				signals = append(signals, rule.name)
			}
		}
		if normCNAME != "" && matchCNAMESuffix(normCNAME, provider.cnameSuffixes) {
			signals = append(signals, "CNAME")
		}
		if len(signals) > 0 {
			matches = append(matches, match{provider: provider.name, signals: signals})
		}
	}
	if len(matches) == 0 {
		return Finding{
			Name:   wafFindingName,
			Status: Notice,
			Detail: "none detected (origin or unrecognised WAF/edge)",
		}
	}
	if len(matches) == 1 {
		return Finding{
			Name:   wafFindingName,
			Status: Pass,
			Detail: fmt.Sprintf("%s (via %s; WAF enforcement not verified)", matches[0].provider, strings.Join(matches[0].signals, ", ")),
		}
	}
	parts := make([]string, len(matches))
	for i, m := range matches {
		parts[i] = fmt.Sprintf("%s (via %s)", m.provider, strings.Join(m.signals, ", "))
	}
	return Finding{
		Name:   wafFindingName,
		Status: Pass,
		Detail: strings.Join(parts, ", ") + "; WAF enforcement not verified",
	}
}

func matchHeaderRule(headers http.Header, rule wafHeaderRule) bool {
	for _, value := range headers.Values(rule.name) {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if rule.contains == "" || strings.Contains(strings.ToLower(trimmed), rule.contains) {
			return true
		}
	}
	return false
}

func matchCNAMESuffix(host string, suffixes []string) bool {
	for _, suffix := range suffixes {
		if strings.HasSuffix(host, suffix) || host == strings.TrimPrefix(suffix, ".") {
			return true
		}
	}
	return false
}
