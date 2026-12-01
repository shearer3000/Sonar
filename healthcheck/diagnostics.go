package healthcheck

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
)

type txtLookup func(context.Context, string) ([]string, error)

func dnsNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func unknownZone(name string, err error) Finding {
	finding := Finding{Name: name, Status: Notice, Detail: "UNKNOWN (DNS authority zone unavailable)", Err: err}
	if err != nil {
		finding.Detail += ": " + err.Error()
	}
	return finding
}

func emailRecord(ctx context.Context, lookup txtLookup, name, host, version, separators string) (string, Finding) {
	records, err := lookup(ctx, host)
	if err != nil && !dnsNotFound(err) {
		return "", checkError(name, err)
	}
	var record string
	for _, value := range records {
		first := strings.TrimSpace(value)
		if end := strings.IndexAny(first, separators); end >= 0 {
			first = first[:end]
		}
		if !strings.EqualFold(strings.TrimSpace(first), version) {
			continue
		}
		if record != "" {
			return "", Finding{Name: name, Status: Warn, Detail: "multiple records at " + host}
		}
		record = value
	}
	if record == "" {
		return "", Finding{Name: name, Status: Notice, Detail: "no record at " + host}
	}
	return record, Finding{Name: name}
}

func checkSPF(ctx context.Context, lookup txtLookup, zone string, zoneErr error) Finding {
	if zone == "" {
		return unknownZone("SPF", zoneErr)
	}
	record, finding := emailRecord(ctx, lookup, "SPF", zone, "v=spf1", " \t")
	if record == "" {
		return finding
	}
	fields := strings.Fields(strings.ToLower(record))
	switch last := fields[len(fields)-1]; last {
	case "-all", "~all":
		finding.Status, finding.Detail = Pass, "policy ends in "+last
	default:
		finding.Status, finding.Detail = Warn, "policy must end in -all or ~all"
	}
	return finding
}

func checkDMARC(ctx context.Context, lookup txtLookup, zone string, zoneErr error) Finding {
	if zone == "" {
		return unknownZone("DMARC", zoneErr)
	}
	record, finding := emailRecord(ctx, lookup, "DMARC", "_dmarc."+zone, "v=DMARC1", ";")
	if record == "" {
		return finding
	}
	policy, found := "", false
	for field := range strings.SplitSeq(record, ";") {
		key, value, ok := strings.Cut(field, "=")
		if !ok || strings.TrimSpace(key) != "p" {
			continue
		}
		if found {
			finding.Status, finding.Detail = Warn, "multiple p= policies"
			return finding
		}
		policy, found = strings.TrimSpace(value), true
	}
	switch policy {
	case "quarantine", "reject":
		finding.Status, finding.Detail = Pass, "p="+policy
	case "none":
		finding.Status, finding.Detail = Notice, "p=none (monitoring only)"
	default:
		finding.Status, finding.Detail = Warn, "missing or invalid p= policy"
	}
	return finding
}

func checkApexWWW(ctx context.Context, client *http.Client, lookup func(context.Context, string) ([]net.IPAddr, error), host, zone string) Finding {
	const name = "Apex/www"
	if zone == "" {
		return Finding{}
	}
	host = normalizeHost(host)
	var counterpart string
	switch host {
	case zone:
		counterpart = "www." + zone
	case "www." + zone:
		counterpart = zone
	default:
		return Finding{}
	}

	addresses, err := lookup(ctx, counterpart)
	finding := Finding{Name: name, Err: err}
	switch {
	case err != nil && !dnsNotFound(err):
		finding.Status, finding.Detail = Error, counterpart+": "+err.Error()
	case len(addresses) == 0:
		finding.Status, finding.Detail = Notice, counterpart+" does not resolve"
	default:
		if _, err := getHeaders(ctx, client, "https://"+counterpart); err != nil {
			finding.Status, finding.Detail, finding.Err = Warn, counterpart+" HTTPS: "+err.Error(), err
			return finding
		}
		redirect, final := checkRedirect(ctx, client, counterpart)
		switch {
		case redirect.Status != Pass:
			finding.Status, finding.Detail, finding.Err = Warn, counterpart+" redirect: "+redirect.Detail, redirect.Err
		case normalizeHost(final.Hostname()) != host && normalizeHost(final.Hostname()) != counterpart:
			finding.Status, finding.Detail = Warn, counterpart+" redirects to unrelated host "+final.Hostname()
		default:
			finding.Status, finding.Detail = Pass, counterpart+" resolves, serves HTTPS and redirects to "+final.Hostname()
		}
	}
	return finding
}
