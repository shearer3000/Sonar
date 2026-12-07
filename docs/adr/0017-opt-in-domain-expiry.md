# 0017: Opt-in `--domain-expiry` flag with RDAP rate-limit backoff

Date: 2026-12-08

Status: Proposed

## Context

[ADR 0008](0008-additional-low-cost-diagnostics.md) added a `Domain expiry`
check backed by `https://rdap.org` and made it run on every site by default,
also reusing the zone RDAP response as the `DNS Authority` provider fallback
when the static NS suffix table has no match (superseding the nameserver RDAP
fallback from [ADR 0003](0003-dns-authority-lookup.md)).

When Sonar is run across many domains in a single invocation, `rdap.org` (and
upstream registries) can rate-limit requests, returning HTTP `429` / Cloudflare
`Error 1015: You are being rate limited`
(`UNKNOWN (RDAP: Error 1015: You are being rate limited)`). This produces
noisy `NOTICE` findings that downgrade otherwise healthy sites to
`⚠️ INVESTIGATE` and adds latency to routine runs where registration expiry is
not needed.

Even when an operator explicitly opts in to checking domain expiry across a
batch of domains, a burst of unthrottled RDAP requests can still hit transient
rate limits unless Sonar backs off and retries within a bounded budget.

## Decision

Move the RDAP-backed `Domain expiry` check behind an opt-in CLI flag
(`--domain-expiry`) and add a basic exponential backoff/retry policy for RDAP
rate-limit responses. This partially supersedes
[ADR 0008](0008-additional-low-cost-diagnostics.md) (section 1) and
[ADR 0003](0003-dns-authority-lookup.md) (RDAP provider fallback).

### 1. Opt-in CLI flag (`--domain-expiry`)

- Add a boolean CLI flag `--domain-expiry` (default `false`) in
  `cmd/sonar/main.go`.
- `--domain-expiry` works with both default multi-site runs
  (`sonar --domain-expiry`) and single-site runs
  (`sonar --site example.com --domain-expiry`).
- Document `--domain-expiry` in the CLI user guide table in `readme.md` and
  annotate `Domain expiry` in the Findings checklist (for example
  `Domain expiry (only with --domain-expiry)`, matching
  `Origin IP (only when specified)`).

### 2. Behaviour when `--domain-expiry` is not set (default)

- Do **not** perform the `Domain expiry` check and make **no** RDAP HTTP
  requests.
- Do **not** emit a `Domain expiry` finding in `healthcheck.Result.Findings`.
  The line is omitted from terminal output and does not affect the site
  traffic light (`Result.Overall()`).
- `DNS Authority` continues to run its standard-library `NS` lookup and static
  NS suffix table matching. When no static rule matches, `DNS Authority`
  reports `UNKNOWN (<ns1>, ...)` without making an RDAP fallback call.

### 3. Behaviour when `--domain-expiry` is set

- Run `checkRegistration` as defined in
  [ADR 0008](0008-additional-low-cost-diagnostics.md), emitting the
  `Domain expiry` finding (`PASS`, `SKIPPED`, `NOTICE`, or `WARN`) and
  populating the `DNS Authority` RDAP provider fallback when the static NS
  table has no match.

### 4. Reusable package API (`healthcheck`)

- Introduce an `Options` struct in `healthcheck` (starting with
  `DomainExpiry bool`) and a `CheckWithOptions(ctx context.Context, target Target, opts Options) Result`
  entry point (keeping `Check(ctx, target)` calling `CheckWithOptions` with
  zero-value `Options{}` so callers get the non-RDAP default without breaking
  existing signatures).

### 5. Basic exponential backoff and retry policy for RDAP

- Apply a bounded retry loop in `fetchRDAP` (`healthcheck/authority.go`) when
  the RDAP endpoint responds with a rate-limit or transient overload status:
  - Retry on HTTP `429 Too Many Requests` (including Cloudflare
    `Error 1015: You are being rate limited`) and HTTP `503 Service Unavailable`.
  - Do **not** retry non-retryable responses such as HTTP `404 Not Found`
    (`errNoRDAPService`), `400`, `403`, or JSON decode errors.
- Keep retries strictly bounded so a single site cannot stall a batch:
  - Up to **3 attempts** total (1 initial request + 2 retries), with each
    attempt still bounded by `rdapTimeout` (4 seconds).
  - Exponential backoff starting at `1s`, doubling per retry (`1s`, `2s`),
    with small jitter to avoid synchronised retries.
  - If the server sends a valid `Retry-After` header (delta seconds), honour
    it up to a hard cap (for example `5s`) instead of the default backoff.
  - Wait using a context-aware timer (`select` on timer and `ctx.Done()`) so
    cancellation or the per-site timeout aborts immediately.
- If all attempts remain rate-limited, return the final error so
  `checkRegistration` reports `NOTICE` (`UNKNOWN (RDAP: ...)`) rather than
  `ERROR` or exit code `1`.

### 6. Out of scope

- Cross-site RDAP response caching or shared rate-limiters across targets.
- Persistent caching of domain registration data.
- Changing the existing 30-day (`NOTICE`) / 14-day (`WARN`) expiry thresholds
  or `.nz` `SKIPPED` handling.

## Consequences

- Default Sonar runs make zero RDAP requests, eliminating
  `RDAP: Error 1015: You are being rate limited` noise during multi-domain
  runs and reducing per-site latency.
- `Domain expiry` output is completely omitted unless `--domain-expiry` is
  passed, keeping reports clean and avoiding spurious `INVESTIGATE` statuses.
- When `--domain-expiry` is enabled, basic exponential backoff absorbs
  transient RDAP rate limits within bounded per-site latency.
- When `--domain-expiry` is omitted, `DNS Authority` relies solely on the
  built-in static NS suffix table; lesser-known providers display as
  `UNKNOWN (<ns1>, ...)`.
- Remains `Proposed` until reviewed and accepted; no code changes are included
  with this ADR.
- Tests (on acceptance):
  - Verify `healthcheck` makes no RDAP requests and omits `Domain expiry` by
    default, and runs RDAP and emits `Domain expiry` when `Options.DomainExpiry`
    is `true`.
  - Verify `fetchRDAP` retries HTTP `429` / `503` with injected backoff (and
    respects `Retry-After` and context cancellation), does not retry HTTP `404`
    (`errNoRDAPService`), and returns `NOTICE` after retries are exhausted.
  - Verify `cmd/sonar` parses `--domain-expiry`, passes it to `healthcheck`,
    and omits the `Domain expiry` line from rendered output when not set.
- Documentation (on acceptance):
  - Add `--domain-expiry` to the CLI user guide and update the Findings
    checklist in `readme.md`.
  - Update the DNS authority and Additional diagnostics sections of
    [design.md](../design.md).
