package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/shearer3000/Sonar/healthcheck"
)

var defaultTargets = []healthcheck.Target{
	{Host: "www.terabyte.co.nz"},
	{Host: "www.buddlefindlay.com"},
	{Host: "www.queenstownairport.co.nz"},
	{Host: "www.realnz.com"},
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, healthcheck.Check, terminalSpinnerFrames(os.Stdout))
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, errOut io.Writer, check func(context.Context, healthcheck.Target) healthcheck.Result, frames string) int {
	flags := flag.NewFlagSet("sonar", flag.ContinueOnError)
	flags.SetOutput(errOut)
	site := flags.String("site", "", "Check only this hostname")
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
	var results []healthcheck.Result
	failed := 0
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		stopSpinner := startSpinner(ctx, out, frames)
		result := check(ctx, target)
		if err := stopSpinner(); err != nil {
			fmt.Fprintln(errOut, "Cannot write progress indicator:", err)
			return 2
		}
		results = append(results, result)
		if !result.Passed() {
			failed++
		}
		if err := printResult(out, result, color); err != nil {
			fmt.Fprintln(errOut, "Cannot write report:", err)
			return 2
		}
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(errOut, "Run incomplete: checked %d of %d sites: %v\n", len(results), len(targets), err)
		return 2
	}
	if _, err := fmt.Fprintf(out, "Finished: %d sites - %d passed - %d failed (%s)\n",
		len(results), len(results)-failed, failed, time.Since(started).Round(time.Millisecond)); err != nil {
		fmt.Fprintln(errOut, "Cannot write summary:", err)
		return 2
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func printLegend(out io.Writer, color bool) error {
	_, err := fmt.Fprintf(out, "%s ok  %s advisory  %s warning  %s policy failed  %s error or missing\n\n",
		formatStatus(healthcheck.Pass, color),
		formatStatus(healthcheck.Notice, color),
		formatStatus(healthcheck.Warn, color),
		formatStatus(healthcheck.Fail, color),
		formatStatus(healthcheck.Error, color),
	)
	return err
}

func printResult(out io.Writer, result healthcheck.Result, color bool) error {
	var text strings.Builder
	status := healthcheck.Pass
	if !result.Passed() {
		status = healthcheck.Fail
	}
	fmt.Fprintf(&text, "%-38s %s\n", result.Target.Host, formatStatus(status, color))
	labelWidth := 13
	for _, finding := range result.Findings {
		if len(finding.Name) > labelWidth {
			labelWidth = len(finding.Name)
		}
	}
	origin := "UNKNOWN"
	if result.Target.OriginIP != "" {
		origin = result.Target.OriginIP + " (configured)"
	}
	fmt.Fprintf(&text, "  %-*s %s\n", labelWidth, "Origin IP", origin)
	fmt.Fprintf(&text, "  %-*s %s\n", labelWidth, "DNS Authority", formatDNSAuthority(result.DNSAuthority))
	for _, finding := range result.Findings {
		fmt.Fprintf(&text, "  %-*s %s - %s\n", labelWidth, finding.Name, formatStatus(finding.Status, color), finding.Detail)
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

func formatStatus(status healthcheck.Status, color bool) string {
	if !color {
		return string(status)
	}
	var code string
	switch status {
	case healthcheck.Pass:
		code = "32"
	case healthcheck.Notice:
		code = "33"
	case healthcheck.Warn, healthcheck.Fail:
		code = "38;5;208"
	case healthcheck.Error:
		code = "31"
	default:
		return string(status)
	}
	return "\x1b[" + code + "m" + string(status) + "\x1b[0m"
}
