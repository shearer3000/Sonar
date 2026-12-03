# Sonar

```
        ███▄
   ██▄  █████▄
█▄ ███▄ ██████
█▀ ███▀ ██████
   ██▀  █████▀
        ███▀
```

Internal Go website diagnostics: public IPs, verified HTTPS, TLS details, HSTS,
CSP, and HTTP-to-HTTPS redirects.

## CLI user guide

Run these commands from the repository root with Go installed.

| Command | Purpose |
| --- | --- |
| `go run .\cmd\sonar` | Check all hardwired sites. |
| `go run .\cmd\sonar --site example.com` | Check one hostname instead. |
| `go run .\cmd\sonar --help` | Show available flags. |
| `go build -o sonar.exe .\cmd\sonar` | Build a standalone CLI; run it with `.\sonar.exe`. |
| `go test ./...` | Run the automated tests. |

Results stream site by site. A configured origin address is shown when set;
otherwise the line is omitted. Public addresses may belong to a CDN or proxy. HSTS and HTTP redirects are checked
separately. HTTP requests time out after 10 seconds, sites after 30 seconds, and
the whole run after five minutes. Press Ctrl+C to cancel.

While a site is being checked, supported terminals show a single-cell spinner
that clears before the report. Piped or redirected output never shows it.
`NO_COLOR` does not disable the uncoloured spinner.

Legend (printed at the top of terminal output; redirected output stays plain,
or set `NO_COLOR=1` to disable colour):

Sites: ✅ **ALL CHECKS PASSING** &nbsp;&nbsp; ⚠️ **INVESTIGATE** potential investigation needed &nbsp;&nbsp; ⛔ **ACTION REQUIRED**

Findings: 🟢 **PASS** ok &nbsp;&nbsp; 🟡 **NOTICE** advisory &nbsp;&nbsp; 🟠 **WARN** warning &nbsp;&nbsp; 🟠 **FAIL** policy failed &nbsp;&nbsp; 🔴 **ERROR** error or missing

Each site header shows one overall light
([ADR 0010](docs/adr/0010-overall-status-traffic-light.md)): ✅ when every
finding is `PASS`, ⚠️ when any finding is `NOTICE` or `WARN` (and none is
`FAIL` or `ERROR`), and ⛔ when any finding is `FAIL` or `ERROR`. `NOTICE` and
`WARN` are advisory and do not fail the site.

HTTPS certificates expiring within 30 days report `NOTICE`; within 14 days
they report `WARN`.

The `TLS` row shows the negotiated TLS version, certificate key, issuer, and
HTTP protocol. TLS below 1.2 or a weak key (RSA under 2048 bits, ECDSA weaker
than P-256) reports `WARN`. `Response time` reports `NOTICE` above 3 seconds.
Servers that only support TLS 1.0/1.1 fail HTTPS with an explanatory `ERROR`.

[ADR 0008](docs/adr/0008-additional-low-cost-diagnostics.md) adds these findings:

- `Domain expiry`: RDAP registration expiry, with the same 30- and 14-day
  thresholds as certificates. Unknown expiry is advisory.
- `Legacy TLS`: a separate verified probe warns if it negotiates TLS 1.0 or 1.1.
  A passing probe does not rule out legacy ciphers Go cannot offer.
- `SPF` and `DMARC`: missing records are advisory; duplicate records and weak
  or invalid policies report `WARN`. DMARC monitoring (`p=none`) is advisory.
- `Apex/www`: checks DNS, verified HTTPS, and the HTTP redirect destination of
  the other hostname. A missing counterpart is advisory.

The CLI exits with `0` when every site is ✅ or ⚠️, `1` when any site is ⛔,
or `2` for invalid invocation or an incomplete/failed run. `go run` may
wrap nonzero exit codes; use the built executable when scripting.

See the [design](docs/design.md), accepted ADRs ([0001](docs/adr/0001-initial-cli.md), [0002](docs/adr/0002-csp-check.md)), and
[out-of-scope future plans](docs/future-plans.md).