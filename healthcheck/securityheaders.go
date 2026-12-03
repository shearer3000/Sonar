package healthcheck

import (
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

const minHSTSMaxAge uint64 = 31536000

var securityHeaderNames = []string{
	"HSTS",
	"CSP",
	"X-Frame-Options",
	"X-XSS-Protection",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
	"X-Powered-By",
}

func checkSecurityHeaders(headers http.Header) []Finding {
	return []Finding{
		checkHSTS(headers.Values("Strict-Transport-Security")),
		checkCSP(headers.Values("Content-Security-Policy"), headers.Values("Content-Security-Policy-Report-Only")),
		checkXFrameOptions(headers.Values("X-Frame-Options")),
		checkXXSSProtection(headers.Values("X-XSS-Protection")),
		checkXContentTypeOptions(headers.Values("X-Content-Type-Options")),
		checkReferrerPolicy(headers.Values("Referrer-Policy")),
		checkPermissionsPolicy(headers.Values("Permissions-Policy"), headers.Values("Feature-Policy")),
		checkXPoweredBy(headers.Values("X-Powered-By")),
	}
}

func securityHeaderErrors(err error) []Finding {
	wrapped := fmt.Errorf("HTTPS unavailable: %w", err)
	findings := make([]Finding, 0, len(securityHeaderNames))
	for _, name := range securityHeaderNames {
		findings = append(findings, checkError(name, wrapped))
	}
	return findings
}

func checkHSTS(values []string) Finding {
	if len(values) == 0 {
		return Finding{Name: "HSTS", Status: Error, Detail: "header missing"}
	}
	finding := Finding{Name: "HSTS", Status: Notice}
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
		return finding
	}
	if strings.Trim(maxAge, "0") == "" {
		finding.Status = Error
		finding.Detail += " (HSTS disabled)"
		return finding
	}
	seconds, err := strconv.ParseUint(maxAge, 10, 64)
	if err == nil && seconds < minHSTSMaxAge {
		finding.Detail += fmt.Sprintf(" (max-age below %d)", minHSTSMaxAge)
		return finding
	}
	finding.Status = Pass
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
			return Finding{Name: "CSP", Status: Notice, Detail: "report-only header present"}
		}
	}
	return Finding{Name: "CSP", Status: Notice, Detail: "header missing"}
}

func checkXFrameOptions(values []string) Finding {
	nonEmpty := trimNonEmpty(values)
	if len(nonEmpty) == 0 {
		return Finding{Name: "X-Frame-Options", Status: Notice, Detail: "header missing"}
	}
	if len(nonEmpty) > 1 {
		return Finding{Name: "X-Frame-Options", Status: Notice, Detail: strings.Join(nonEmpty, ", ") + " (multiple headers)"}
	}
	value := nonEmpty[0]
	switch strings.ToUpper(value) {
	case "DENY", "SAMEORIGIN":
		return Finding{Name: "X-Frame-Options", Status: Pass, Detail: value}
	default:
		return Finding{Name: "X-Frame-Options", Status: Notice, Detail: value + " (expected DENY or SAMEORIGIN)"}
	}
}

func checkXXSSProtection(values []string) Finding {
	nonEmpty := trimNonEmpty(values)
	if len(nonEmpty) == 0 {
		return Finding{Name: "X-XSS-Protection", Status: Notice, Detail: "header missing"}
	}
	if len(nonEmpty) > 1 {
		return Finding{Name: "X-XSS-Protection", Status: Notice, Detail: strings.Join(nonEmpty, ", ") + " (multiple headers)"}
	}
	value := nonEmpty[0]
	if isXSSProtectionBlock(value) {
		return Finding{Name: "X-XSS-Protection", Status: Pass, Detail: value}
	}
	return Finding{Name: "X-XSS-Protection", Status: Notice, Detail: value + " (expected 1; mode=block)"}
}

func isXSSProtectionBlock(value string) bool {
	parts := strings.Split(value, ";")
	if len(parts) != 2 {
		return false
	}
	if strings.TrimSpace(parts[0]) != "1" {
		return false
	}
	key, val, ok := strings.Cut(parts[1], "=")
	if !ok {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(key), "mode") && strings.EqualFold(strings.TrimSpace(val), "block")
}

func checkXContentTypeOptions(values []string) Finding {
	nonEmpty := trimNonEmpty(values)
	if len(nonEmpty) == 0 {
		return Finding{Name: "X-Content-Type-Options", Status: Notice, Detail: "header missing"}
	}
	if len(nonEmpty) > 1 {
		return Finding{Name: "X-Content-Type-Options", Status: Notice, Detail: strings.Join(nonEmpty, ", ") + " (multiple headers)"}
	}
	value := nonEmpty[0]
	if strings.EqualFold(value, "nosniff") {
		return Finding{Name: "X-Content-Type-Options", Status: Pass, Detail: value}
	}
	return Finding{Name: "X-Content-Type-Options", Status: Notice, Detail: value + " (expected nosniff)"}
}

var (
	safeReferrerPolicies = map[string]bool{
		"no-referrer":                     true,
		"same-origin":                     true,
		"strict-origin":                   true,
		"strict-origin-when-cross-origin": true,
	}
	weakReferrerPolicies = map[string]bool{
		"no-referrer-when-downgrade": true,
		"origin":                     true,
		"origin-when-cross-origin":   true,
		"unsafe-url":                 true,
	}
)

func checkReferrerPolicy(values []string) Finding {
	nonEmpty := trimNonEmpty(values)
	if len(nonEmpty) == 0 {
		return Finding{Name: "Referrer-Policy", Status: Notice, Detail: "header missing"}
	}
	raw := strings.Join(nonEmpty, ", ")
	effective := ""
	for _, header := range nonEmpty {
		for _, token := range strings.Split(header, ",") {
			candidate := strings.ToLower(strings.TrimSpace(token))
			if safeReferrerPolicies[candidate] || weakReferrerPolicies[candidate] {
				effective = candidate
			}
		}
	}
	if effective == "" {
		return Finding{Name: "Referrer-Policy", Status: Notice, Detail: raw + " (unrecognised policy)"}
	}
	if safeReferrerPolicies[effective] {
		return Finding{Name: "Referrer-Policy", Status: Pass, Detail: raw}
	}
	return Finding{Name: "Referrer-Policy", Status: Notice, Detail: raw + " (weak policy)"}
}

func checkPermissionsPolicy(values, featurePolicy []string) Finding {
	nonEmpty := trimNonEmpty(values)
	if len(nonEmpty) == 0 {
		if len(trimNonEmpty(featurePolicy)) > 0 {
			return Finding{Name: "Permissions-Policy", Status: Notice, Detail: "deprecated Feature-Policy header present"}
		}
		return Finding{Name: "Permissions-Policy", Status: Notice, Detail: "header missing"}
	}
	raw := strings.Join(nonEmpty, ", ")
	directives, ok := splitPermissionsDirectives(raw)
	if !ok || len(directives) == 0 {
		return Finding{Name: "Permissions-Policy", Status: Notice, Detail: raw + " (malformed directive)"}
	}
	hasWildcard := false
	for _, directive := range directives {
		key, val, hasEq := strings.Cut(directive, "=")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !hasEq || !isValidFeatureKey(key) || val == "" {
			return Finding{Name: "Permissions-Policy", Status: Notice, Detail: raw + " (malformed directive)"}
		}
		if val == "*" {
			hasWildcard = true
			continue
		}
		if strings.HasPrefix(val, "(") && strings.HasSuffix(val, ")") {
			inner := strings.TrimSpace(val[1 : len(val)-1])
			for _, item := range strings.Fields(inner) {
				if item == "*" {
					hasWildcard = true
				}
			}
			continue
		}
		return Finding{Name: "Permissions-Policy", Status: Notice, Detail: raw + " (malformed directive)"}
	}
	if hasWildcard {
		return Finding{Name: "Permissions-Policy", Status: Notice, Detail: raw + " (permissive wildcard)"}
	}
	return Finding{Name: "Permissions-Policy", Status: Pass, Detail: raw}
}

func splitPermissionsDirectives(value string) ([]string, bool) {
	var parts []string
	start := 0
	depth := 0
	quoted, escaped := false, false
	for i, r := range value {
		if escaped {
			escaped = false
			continue
		}
		if quoted {
			if r == '\\' {
				escaped = true
			} else if r == '"' {
				quoted = false
			}
			continue
		}
		switch r {
		case '"':
			quoted = true
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return nil, false
			}
			depth--
		case ',':
			if depth == 0 {
				part := strings.TrimSpace(value[start:i])
				if part != "" {
					parts = append(parts, part)
				}
				start = i + 1
			}
		}
	}
	if quoted || depth != 0 {
		return nil, false
	}
	if tail := strings.TrimSpace(value[start:]); tail != "" {
		parts = append(parts, tail)
	}
	return parts, true
}

func isValidFeatureKey(key string) bool {
	if key == "" {
		return false
	}
	for _, r := range key {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func checkXPoweredBy(values []string) Finding {
	nonEmpty := trimNonEmpty(values)
	if len(nonEmpty) == 0 {
		return Finding{Name: "X-Powered-By", Status: Pass, Detail: "header absent"}
	}
	return Finding{Name: "X-Powered-By", Status: Notice, Detail: strings.Join(nonEmpty, ", ") + " (should be removed)"}
}

func trimNonEmpty(values []string) []string {
	var result []string
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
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
