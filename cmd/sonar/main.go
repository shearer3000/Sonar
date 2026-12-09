package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/shearer3000/Sonar/config"
	"github.com/shearer3000/Sonar/healthcheck"
)

var defaultTargets = config.MustTargets()

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, healthcheck.CheckWithOptions, terminalSpinnerFrames(os.Stdout))
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, errOut io.Writer, check func(context.Context, healthcheck.Target, healthcheck.Options) healthcheck.Result, frames string) int {
	flags := flag.NewFlagSet("sonar", flag.ContinueOnError)
	flags.SetOutput(errOut)
	site := flags.String("site", "", "Check only this hostname")
	domainExpiry := flags.Bool("domain-expiry", false, "Check domain registration expiry via RDAP")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(errOut, "Unexpected arguments; use sonar --site hostname")
		return 2
	}
	targets := defaultTargets
	siteSelected := false
	flags.Visit(func(f *flag.Flag) { siteSelected = siteSelected || f.Name == "site" })
	if siteSelected {
		address, err := url.Parse("https://" + *site)
		if err != nil || *site == "" || address.Host != *site || address.Hostname() != *site ||
			address.User != nil || address.Path != "" || address.RawQuery != "" || address.Fragment != "" {
			fmt.Fprintln(errOut, "--site requires a hostname, not a URL, path, or port")
			return 2
		}
		targets = []healthcheck.Target{{Host: *site}}
	}

	color := false
	if file, ok := out.(*os.File); ok && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		info, err := file.Stat()
		if err != nil {
			fmt.Fprintln(errOut, "Cannot inspect output:", err)
			return 2
		}
		color = info.Mode()&os.ModeCharDevice != 0
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	started := time.Now()
	if err := printLegend(out, color); err != nil {
		fmt.Fprintln(errOut, "Cannot write report:", err)
		return 2
	}
	opts := healthcheck.Options{DomainExpiry: *domainExpiry}
	var results []healthcheck.Result
	counts := map[healthcheck.Overall]int{}
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		stopSpinner := startSpinner(ctx, out, frames)
		result := check(ctx, target, opts)
		if err := stopSpinner(); err != nil {
			fmt.Fprintln(errOut, "Cannot write progress indicator:", err)
			return 2
		}
		results = append(results, result)
		counts[result.Overall()]++
		if err := printResult(out, result, color); err != nil {
			fmt.Fprintln(errOut, "Cannot write report:", err)
			return 2
		}
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(errOut, "Run incomplete: checked %d of %d sites: %v\n", len(results), len(targets), err)
		return 2
	}
	if err := printSummary(out, len(results), counts, time.Since(started), color); err != nil {
		fmt.Fprintln(errOut, "Cannot write summary:", err)
		return 2
	}
	if counts[healthcheck.ActionRequired] > 0 {
		return 1
	}
	return 0
}

func printLegend(out io.Writer, color bool) error {
	_, err := fmt.Fprintf(out, "Domain:   %s all checks passing  %s potential investigation needed  %s\nFindings: %s ok  %s not applicable  %s informational  %s advisory  %s warning  %s failed or unavailable\n\n",
		formatOverall(healthcheck.AGrade, color),
		formatOverall(healthcheck.BGrade, color),
		formatOverall(healthcheck.ActionRequired, color),
		formatStatus(healthcheck.Pass, color),
		formatStatus(healthcheck.Skipped, color),
		formatStatus(healthcheck.Info, color),
		formatStatus(healthcheck.Notice, color),
		formatStatus(healthcheck.Warn, color),
		formatStatus(healthcheck.Error, color),
	)
	return err
}

func printSummary(out io.Writer, total int, counts map[healthcheck.Overall]int, elapsed time.Duration, color bool) error {
	_, err := fmt.Fprintf(out, "Finished: %d sites (%s)\n  %s: %d\n  %s: %d\n  %s: %d\n",
		total, elapsed.Round(time.Millisecond),
		formatOverall(healthcheck.AGrade, color), counts[healthcheck.AGrade],
		formatOverall(healthcheck.BGrade, color), counts[healthcheck.BGrade],
		formatOverall(healthcheck.ActionRequired, color), counts[healthcheck.ActionRequired],
	)
	return err
}

var findingRanks = func() map[string]int {
	// Match the README checklist; DNS Authority and Origin IP are rendered separately.
	names := []string{
		"Domain expiry", "Public IPs", "Response time", "Passive Edge/WAF detection", "HTTP redirect", "HTTPS",
		"Issuer", "TLS", "Legacy TLS", "HTTP version", "HSTS", "CSP", "X-Frame-Options",
		"X-XSS-Protection", "X-Content-Type-Options", "Referrer-Policy",
		"Permissions-Policy", "X-Powered-By", "SPF", "DMARC", "Apex/www",
	}
	ranks := make(map[string]int, len(names))
	for i, name := range names {
		// Unlisted findings have rank zero and follow the checklist.
		ranks[name] = i - len(names)
	}
	return ranks
}()

func printResult(out io.Writer, result healthcheck.Result, color bool) error {
	var text strings.Builder
	fmt.Fprintf(&text, "%-38s %s\n", result.Target.Host, formatOverall(result.Overall(), color))
	labelWidth := 13
	for _, finding := range result.Findings {
		if len(finding.Name) > labelWidth {
			labelWidth = len(finding.Name)
		}
	}
	fmt.Fprintf(&text, "  %-*s %s\n", labelWidth, "DNS Authority", formatDNSAuthority(result.DNSAuthority))
	findings := slices.Clone(result.Findings)
	slices.SortStableFunc(findings, func(a, b healthcheck.Finding) int {
		return cmp.Compare(findingRanks[a.Name], findingRanks[b.Name])
	})
	for _, finding := range findings {
		fmt.Fprintf(&text, "  %-*s %s - %s\n", labelWidth, finding.Name, formatStatus(finding.Status, color), finding.Detail)
	}
	if result.Target.OriginIP != "" {
		fmt.Fprintf(&text, "  %-*s %s (configured)\n", labelWidth, "Origin IP", result.Target.OriginIP)
	}
	_, err := fmt.Fprintln(out, text.String())
	return err
}

func formatDNSAuthority(auth healthcheck.DNSAuthority) string {
	if len(auth.Nameservers) == 0 {
		return "UNKNOWN"
	}
	ns := strings.Join(auth.Nameservers, ", ")
	if auth.Provider != "" {
		return fmt.Sprintf("%s (%s)", auth.Provider, ns)
	}
	return fmt.Sprintf("UNKNOWN (%s)", ns)
}

func formatOverall(overall healthcheck.Overall, color bool) string {
	label := string(overall)
	if !color {
		return label
	}
	background := map[healthcheck.Overall]string{
		healthcheck.AGrade:         "42",
		healthcheck.BGrade:         "43",
		healthcheck.ActionRequired: "41",
	}[overall]
	if background == "" {
		return label
	}
	return highlight(label, background)
}

func formatStatus(status healthcheck.Status, color bool) string {
	if !color {
		return string(status)
	}
	var code string
	switch status {
	case healthcheck.Pass:
		code = "32"
	case healthcheck.Skipped:
		code = "90"
	case healthcheck.Info:
		code = "37"
	case healthcheck.Notice:
		code = "33"
	case healthcheck.Warn:
		code = "38;5;208"
	case healthcheck.Error:
		code = "31"
	default:
		return string(status)
	}
	return "\x1b[" + code + "m" + string(status) + "\x1b[0m"
}

// highlight renders a padded label as black text on the given ANSI background.
func highlight(label, background string) string {
	return "\x1b[30;" + background + "m " + label + " \x1b[0m"
}
