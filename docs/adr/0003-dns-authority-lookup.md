# 0003: Authoritative DNS nameserver lookup

Date: 2026-12-01

Status: Accepted

The RDAP fallback portion of this decision is superseded by
[ADR 0008](0008-additional-low-cost-diagnostics.md).

## Context

Sonar currently resolves public A/AAAA records and displays configured origin
IPs (see [ADR 0001](0001-initial-cli.md) and [ADR 0002](0002-csp-check.md)),
but does not show which provider or organisation hosts authoritative DNS for a
target domain. Knowing the DNS authority gives operators a quick, human-friendly
reference for where DNS records are managed without leaving the CLI.

## Decision

- Add an informational `DNSAuthority` field to `healthcheck.Result`. Like
  `Origin IP`, DNS authority is informational only: lookup errors, RDAP
  failures, or unrecognised providers never cause `Result.Passed()` to return
  `false` and never cause the CLI to exit `1`.
- Run the lookup by default on every site check with no extra CLI flag. Execute
  it concurrently with the site's HTTPS and HTTP-redirect checks so normal NS
  queries add negligible wall-clock latency.
- Resolve `NS` records using Go's standard library (`net.Resolver.LookupNS`),
  walking up parent labels from the target hostname to find the authoritative
  zone apex while stopping before single-label TLDs and common multi-label
  public suffixes (such as `co.nz`, `org.nz`, `net.nz`, `govt.nz`, `ac.nz`,
  `com.au`, and `co.uk`). Skip non-apex candidates that resolve as a `CNAME`
  (via `net.Resolver.LookupCNAME`), because a `CNAME` cannot be a zone apex
  and resolvers follow it to return the target's `NS` records. Normalise,
  deduplicate, and sort NS hostnames.
- Map resolved NS hostnames to a human-friendly provider/owner name using a
  built-in static suffix table covering major global and NZ/AU DNS providers.
- When NS records are present but not matched by the static table, fall back to
  a bounded HTTPS RDAP JSON lookup (4-second timeout derived from the site
  context) using Go's standard `net/http` and `encoding/json` packages. Query
  the nameserver's registrable domain first to identify the DNS operator, and
  fall back to the target zone when the nameserver is in-bailiwick or yields no
  organisation name. Extract the human-friendly name from RDAP entity vCard
  fields (`fn` / `org`). Any RDAP failure silently falls back to `UNKNOWN`.
- Display `DNS Authority` beneath `Origin IP` in the per-site CLI report in the
  form `<Provider> (<ns1>, <ns2>, ...)`, or `UNKNOWN (<ns1>, ...)` when the
  provider cannot be identified, or `UNKNOWN` when no NS records are resolved.

## Consequences

Operators get an immediate human-friendly reference to domain DNS authority
alongside the raw nameserver hostnames, with zero third-party dependencies and
no impact on pass/fail exit codes. The static table avoids external calls for
common DNS providers, while the bounded RDAP fallback handles lesser-known or
self-hosted nameservers over standard HTTPS without relying on port-43 WHOIS.
Deeper DNS delegation and zone-consistency validation remains deferred in
[future plans](../future-plans.md).
