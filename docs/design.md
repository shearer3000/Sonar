# Sonar design


## Purpose

Sonar is an internal Go website diagnostics tool. Its initial interface is a
command-line application used to check websites day to day. Most logic belongs
in a reusable Go package, independent of the CLI.

Deferred ideas and follow-up work are recorded in [future-plans.md](future-plans.md) and are not currently in scope.

## Initial scope

### Public hosting addresses

- Resolve and display all public DNS A and AAAA addresses for the target.
- Report DNS failures explicitly.
- Label these as public addresses, not necessarily origin server addresses:
  they may belong to a CDN, reverse proxy, or load balancer.

### Origin hosting address

- Represent public-facing and origin addresses separately.
- Allow a known origin address to be supplied in the hardwired target metadata.
  Identify it as configured information, not an independently verified discovery.
- Show the origin line only when an origin is configured; omit it otherwise.
  This is informational and does not make the site fail (see
  [ADR 0011](adr/0011-hide-unknown-origin-ip.md)).
- Do not infer the origin from public DNS or response headers alone.

### DNS authority

- Resolve authoritative `NS` records for the target's zone using standard-library
  DNS lookups, walking up parent labels from subdomains to the zone apex while
  stopping before TLDs and common multi-label public suffixes.
- Identify a human-friendly DNS provider/owner using a built-in static NS suffix
  table, with an owner from the zone's RDAP response as a fallback when
  `--domain-expiry` is enabled (see
  [ADR 0003](adr/0003-dns-authority-lookup.md),
  [ADR 0008](adr/0008-additional-low-cost-diagnostics.md), and
  [ADR 0017](adr/0017-opt-in-domain-expiry.md)).
- Display the provider alongside the resolved nameserver hostnames (or `UNKNOWN`
  when unrecognised or unavailable). This is informational and does not make the
  site fail.

### HTTPS and HSTS

- Request the target over HTTPS with normal certificate and hostname validation.
- Report TLS or connection failures explicitly; never disable certificate
  verification to obtain a passing result.
- Display the leaf certificate's expiry and remaining time. Report `NOTICE`
  (yellow, advisory) at `min(30 days, 20% of lifetime)` or less, and `WARN`
  (orange; marks the site `ACTION REQUIRED`) at `min(14 days, 10% of lifetime)`
  or less (see [ADR 0006](adr/0006-certificate-expiry-warning.md)).
- When HTTPS succeeds, report a separate `Issuer` finding with the leaf
  certificate's issuer (see [ADR 0016](adr/0016-certificate-issuer-finding.md)):
  `PASS` when present, `NOTICE` if both organisation and common name are empty.
- When HTTPS succeeds, report a `TLS` finding with the negotiated TLS version
  and leaf key type and size, and a `Response time` finding (see
  [ADR 0007](adr/0007-tls-connection-diagnostics.md) and
  [ADR 0016](adr/0016-certificate-issuer-finding.md)). TLS versions below 1.2,
  RSA keys under 2048 bits, and ECDSA curves weaker than P-256 are `WARN`. A
  response time over 3 seconds is `NOTICE`.
- When HTTPS succeeds, report an `HTTP version` finding (see
  [ADR 0014](adr/0014-http-version-check.md)): `PASS` when HTTP/2 (`h2`) is
  negotiated, otherwise `NOTICE` (HTTP/1.1 only). Also show whether the
  `Alt-Svc` header advertises HTTP/3 (`h3`). This is what the server claims;
  Sonar does not connect over HTTP/3, and the advertisement never changes the
  status. Results describe the public edge (CDN or proxy), not the origin.
- When HTTPS succeeds, report a `Passive Edge/WAF detection` finding (see
  [ADR 0015](adr/0015-passive-waf-edge-detection.md)) from the same response
  headers and a concurrent DNS `CNAME` lookup: `PASS` when a known edge/WAF
  provider (Cloudflare, AWS CloudFront / WAF, or Azure Front Door /
  Application Gateway) matches, noting that WAF enforcement is not verified;
  `NOTICE` (advisory) when none is detected.
- When the handshake fails because the server does not support TLS 1.2 or
  newer, explain this in the HTTPS `ERROR` detail. Never lower the client's
  minimum TLS version.
- Pass the HSTS check when the target's HTTPS response contains a single valid
  `Strict-Transport-Security` policy with `max-age >= 31536000`.
- Report a missing header or a disabled policy (`max-age=0`) as `ERROR`. Report
  a short `max-age`, multiple headers, or a malformed policy as `NOTICE` (see
  [ADR 0012](adr/0012-security-header-pass-notice-status.md)).
- Display the policy duration and whether `includeSubDomains` and `preload`
  directives are present. These directives are not required for the initial
  passing policy.
- Attribute a policy to the hostname that actually returned it. A redirect to a
  different hostname must not make the original hostname appear to send HSTS.

HSTS and HTTP redirects are separate protections. HSTS tells a browser to use
HTTPS after it has learned the policy over a valid HTTPS connection. It does not
guarantee protection on a first visit unless the hostname is covered by browser
preloading. The presence of the `preload` directive alone does not establish
membership in a browser preload list.

### Security headers

Evaluated in `healthcheck/securityheaders.go` on the same non-redirected HTTPS
response used for HTTPS (see [ADR 0002](adr/0002-csp-check.md),
[ADR 0004](adr/0004-security-headers.md), and
[ADR 0012](adr/0012-security-header-pass-notice-status.md)):

- `PASS` (green): header meets the security baseline (present with a suitable
  value, or absent for `X-Powered-By`).
- `NOTICE` (yellow, advisory): header is missing, or present with an
  insufficient, weak, deprecated, or malformed value (or `X-Powered-By` is
  present). The detail says which.
- `ERROR` (red): only when the HSTS header is missing or disabled
  (`max-age=0`), or when HTTPS is unavailable so headers cannot be evaluated.
- Covered headers: `Strict-Transport-Security` (`max-age >= 31536000`),
  `Content-Security-Policy` (with `Content-Security-Policy-Report-Only`
  warning), `X-Frame-Options` (`DENY` / `SAMEORIGIN`), `X-XSS-Protection`
  (`1; mode=block`), `X-Content-Type-Options` (`nosniff`), `Referrer-Policy`
  (`no-referrer`, `same-origin`, `strict-origin`,
  `strict-origin-when-cross-origin`), `Permissions-Policy` (non-empty
  restrictive directives without wildcard `*`), and `X-Powered-By` (absent).
- Do not parse or validate CSP directives, inspect HTML `<meta>` tags, or follow
  redirects for security headers.

### HTTP-to-HTTPS redirects

- Request the HTTP version of the target and inspect its redirect chain.
- Report whether it reaches HTTPS, the redirect chain, and the final destination.
- Detect redirect loops, excessive redirects, and HTTPS-to-HTTP downgrades.
- Report an HTTP response that does not redirect to HTTPS, a loop, excessive
  redirects, or a downgrade as `ERROR` (see
  [ADR 0013](adr/0013-remove-fail-status.md)).
- Keep this finding separate from the HSTS result.

### Additional diagnostics

[ADR 0008](adr/0008-additional-low-cost-diagnostics.md) adds:

- Domain registration expiry from the zone's RDAP response, gated behind the
  opt-in `--domain-expiry` flag with bounded exponential backoff for RDAP rate
  limits (see [ADR 0017](adr/0017-opt-in-domain-expiry.md)). When the flag is
  not set, no RDAP requests are made and the `Domain expiry` finding is
  omitted. When enabled, it uses fixed 30-day (`NOTICE`) and 14-day (`WARN`)
  thresholds; when a TLD's registry has no RDAP service (such as `.nz`), report
  `SKIPPED` so it does not trigger `B Grade`. Other unavailable or failing
  lookups are `NOTICE`.
- A separate, certificate-verified TLS 1.0/1.1 handshake probe. It sends no
  application data and does not change the normal HTTPS check.
- Zone-level SPF and DMARC TXT checks. Missing records are advisory.
- An apex/`www` counterpart check for DNS, verified HTTPS, and the final
  HTTP-to-HTTPS redirect destination. A successful redirect to a hostname
  outside the apex/`www` pair is `INFO` (white text), with neutral detail
  naming the counterpart and destination. This alone does not lower the site
  grade; genuine HTTPS or redirect failures remain `WARN`.

## CLI experience

### Initial commands

```text
sonar
sonar --site www.terabyte.co.nz
sonar --domain-expiry
```

With no site selector, check all hardwired targets. `--site` checks only the
specified hostname, including a hostname outside the hardwired list, using the
same checks.

### Progressive site reports

The default output is a compact report for each site rather than one wide table.
This accommodates multiple addresses and diagnostic explanations as the target
list grows to approximately 30 sites.

Print a complete site report as that site's checks finish. Checks may use bounded
concurrency, but output from different sites must not interleave.

On a supported terminal, show a temporary single-cell spinner during slow site
checks. Clear it before printing the next report; never animate piped or
redirected output (see [ADR 0009](adr/0009-terminal-progress-spinner.md)).

Illustrative output only; these are not live results:

```text
Domain:   A Grade all checks passing  B Grade potential investigation needed  ACTION REQUIRED
Findings: PASS ok  SKIPPED not applicable  INFO informational  NOTICE advisory  WARN warning  ERROR failed or unavailable

www.example.com                        ACTION REQUIRED
  DNS Authority UNKNOWN
  Public IPs    PASS - 192.0.2.10
  HTTP redirect PASS - redirects to HTTPS
  HTTPS         PASS - certificate valid
  HSTS          ERROR - header missing

www.example.net                        B Grade
  DNS Authority UNKNOWN
  Public IPs    PASS - 203.0.113.30
  HTTP redirect PASS - redirects to HTTPS
  HTTPS         NOTICE - certificate valid; renew within 30 days
  HSTS          PASS - max-age=31536000

www.example.org                        A Grade
  DNS Authority UNKNOWN
  Public IPs    PASS - 198.51.100.20
  HTTP redirect PASS - redirects to HTTPS
  HTTPS         PASS - certificate valid
  HSTS          PASS - max-age=31536000

Finished: 3 sites (1.2s)
  A Grade: 1
  B Grade: 1
  ACTION REQUIRED: 1
```

- Each site header shows an overall grade without emoji icons, separate from
  finding statuses (see [ADR 0010](adr/0010-overall-status-traffic-light.md)
  and [ADR 0013](adr/0013-remove-fail-status.md)):
  `A Grade` (green) when every finding is `PASS`, `SKIPPED`, or `INFO`; `B Grade`
  (yellow) when any finding is `NOTICE` and none is `WARN` or `ERROR`;
  `ACTION REQUIRED` (red) when any finding is `WARN` or `ERROR`, or the site
  produced no findings.
- When colour is enabled, the overall grade renders as black text on a padded
  green, yellow, or red background. Finding statuses keep coloured text
  (`PASS` green, `SKIPPED` grey, `INFO` white, `NOTICE` yellow, `WARN` orange,
  `ERROR` red). Plain output has no padding or escapes.
- Use explicit labels such as `PASS`, `SKIPPED`, `INFO`, `NOTICE`, `WARN`,
  `ERROR`, and `UNKNOWN`; do not rely on colour alone.
- Findings use six statuses: `PASS`, `SKIPPED`, `INFO`, `NOTICE`, `WARN`, and `ERROR`
  (see [ADR 0013](adr/0013-remove-fail-status.md)). `SKIPPED` indicates a check
  is not applicable or unsupported for the target (for example, domain expiry on
  a TLD with no RDAP service) and does not degrade the site grade. `INFO`
  records a neutral observation without implying a baseline pass or a need
  for investigation, and also does not degrade the site grade. `ERROR`
  covers both an observed policy failure and a check that could not execute;
  the finding detail distinguishes them. Both `WARN` and `ERROR` mark the site
  `ACTION REQUIRED`.
- Show actionable explanations beneath each site in the order of the
  [Findings checklist](../readme.md#findings). Omit the origin address when
  not configured. Show a final run summary with the total site count and
  elapsed time on the `Finished:` line, then each overall status before its
  count on a separate line, including zero counts (see the finished-summary
  amendment in [ADR 0010](adr/0010-overall-status-traffic-light.md)).
- Avoid prompts in the default mode so it also works under a scheduler.
- Keep operational diagnostics separate from report output, using stderr where
  appropriate.

The initial CLI is non-interactive. Progressive output does not require a
persistent interactive UI.

### Exit behaviour

- `0`: the run completed and every site is `A Grade` or `B Grade` (`INFO`
  findings are neutral and `NOTICE` findings are advisory).
- `1`: one or more sites are `ACTION REQUIRED` (one or more `WARN` or `ERROR`
  findings, or no findings produced).
- `2`: invalid invocation or a run-level execution failure.

An unconfigured optional origin address does not affect the exit code. One site's
failure must not stop checks for the remaining sites.

A completed run can contain failed checks or errors. Completion means all
planned site checks finished; cancellation or an overall timeout must be
represented as an incomplete run, not a successful one.

## Architecture

```text
Targets -> Checks -> Structured results -> Terminal renderer
```

### Reusable checking package

- Accept explicit targets and a `context.Context`.
- Resolve addresses, execute checks, and return typed, structured results.
- Include target identity, findings, diagnostic details, errors, and check times.
- Represent known origin addresses and their configured source separately from
  observed public addresses.
- Distinguish required health checks from informational findings.
- Support cancellation and bounded network operations.
- Contain no printing, terminal formatting, colour, prompts, or HTML generation.

Batch orchestration should track run start and finish times, completion state,
and per-site results. Progress delivery must allow a CLI to display completed
sites without waiting for the entire batch, while retaining results for a
final run summary. The exact API can be settled during implementation.

### Thin CLI

The CLI owns argument handling, hardwired target selection, execution,
presentation, and process exit codes. A future interface should not need to
invoke the CLI or parse its text output to reuse the checking logic.

PoC layout (keep files together until splitting is useful):

```text
go.mod
healthcheck/
    check.go
cmd/sonar/
    main.go
```

Tests live alongside the relevant Go packages. Prefer the standard library
initially; do not introduce a plugin framework or generic configuration system.

## Validation plan

Use focused Go tests with controlled DNS responses and local HTTP/TLS servers,
rather than depending on a live public site for automated correctness tests.

Cover:

- Multiple public addresses, DNS errors, and an origin line shown only when
  configured.
- Valid, missing, malformed, and disabled HSTS policies.
- Redirect success, missing redirects, loops, downgrades, and cross-host policy
  attribution.
- TLS validation errors, timeouts, and cancellation.
- Continuing after a site failure and producing the correct aggregate exit code.
- Readable, non-interleaved site reports.

Once implemented, run a live smoke check against `www.terabyte.co.nz` separately
from the deterministic test suite.

## Delivery order

1. Define targets and structured check results.
2. Implement public DNS, HTTPS, HSTS, and HTTP redirect checks.
3. Add progressive terminal reports, single-site selection, and exit codes.
4. Validate the initial CLI and document its usage.

## Architecture decision records

Record accepted architectural, platform, and content-model decisions as
individual Markdown files in [adr/](adr/), named `NNNN-short-title.md`. Each ADR
must include date, status, context, decision, and consequences. Supersede earlier
decisions rather than silently rewriting their history.

Technology candidates and RFD proposals remain unapproved until recorded in an
accepted ADR. Describing an option or recommendation in this design document does
not make it an accepted decision.

The initial PoC implementation is approved. Changes beyond this scope require
separate approval.