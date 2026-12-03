# 0004: Dedicated security headers module and expanded header checks

Date: 2026-12-02

Status: Accepted (header statuses superseded by [ADR 0012](0012-security-header-pass-notice-status.md))

## Context

Sonar currently checks `Strict-Transport-Security` (HSTS) and
`Content-Security-Policy` (CSP) inline inside `healthcheck/check.go` (see
[ADR 0001](0001-initial-cli.md) and [ADR 0002](0002-csp-check.md)). As Sonar's
security-header coverage grows beyond HSTS and CSP to cover standard HTTP
hardening headers, keeping all header-evaluation logic in `check.go` makes the
core orchestration file harder to maintain and test.

Moving HTTP security-header evaluation into a dedicated `securityheaders`
module within `healthcheck` separates transport/orchestration concerns from
header policy evaluation and provides a consistent status and colour model
across all checked headers.

## Decision

### Module structure

- Move the existing CSP check (`checkCSP`) and HSTS check (`checkHSTS` and
  `splitDirectives`) out of `healthcheck/check.go` into a new
  `healthcheck/securityheaders.go` file (with dedicated unit tests in
  `healthcheck/securityheaders_test.go`).
- Expose an internal entry point (for example,
  `checkSecurityHeaders(headers http.Header) []Finding` and an error helper when
  the HTTPS request fails) called from `healthcheck/check.go`.
- Evaluate all security headers against the same non-redirected
  `https://<host>` response already fetched for the HTTPS check, requiring no
  additional HTTP requests and no third-party dependencies.
- Keep all security header findings in `healthcheck.Result.Findings` as required
  checks so any non-`PASS` finding causes `Result.Passed()` to return `false`
  and the CLI to exit `1`.

### Status and colour coding

Reuse Sonar's existing `healthcheck.Status` values and terminal colour mapping
in `cmd/sonar/main.go`:

- `PASS` (green): the header meets the security baseline (present with a
  suitable value, or absent for headers that must not be disclosed).
- `WARN` (orange): the header is present, but its value is weak, deprecated,
  incomplete, or otherwise insufficient for security purposes (or a header that
  should be removed is present).
- `ERROR` (red): a required security header is missing, empty, disabled,
  malformed, or could not be evaluated because the HTTPS request failed.

Note: This updates HSTS missing/disabled/malformed reporting from `FAIL`
(orange) in [ADR 0001](0001-initial-cli.md) to `ERROR` (red) so all missing
required security headers use consistent red error reporting, while reserving
`WARN` (orange) for present-but-insufficient values.

### Header rules

Each header is evaluated case-insensitively on header names (via
`http.Header.Values`) and directive tokens where applicable:

| Header | `PASS` (green) | `WARN` (orange) | `ERROR` (red) |
| --- | --- | --- | --- |
| `Strict-Transport-Security` | Single valid header with `max-age >= 31536000` (1 year). Continues to report `includeSubDomains` and `preload` in detail without requiring them. | Single valid header with `0 < max-age < 31536000`. | Header missing, `max-age=0` (disabled), missing/invalid `max-age`, malformed/duplicate directives, or multiple headers. |
| `Content-Security-Policy` | At least one non-empty `Content-Security-Policy` header (unchanged from [ADR 0002](0002-csp-check.md)). | No enforced header, but at least one non-empty `Content-Security-Policy-Report-Only` header. | Neither header is present with content. |
| `X-Frame-Options` | Single header equal to `DENY` or `SAMEORIGIN`. | Present with a weaker, deprecated, or non-standard value (for example `ALLOW-FROM ...`), or multiple conflicting values. | Header missing or empty. |
| `X-XSS-Protection` | Single header matching `1; mode=block` (ignoring surrounding whitespace and case). | Present with any other value (for example `0`, `1` without `mode=block`, or an unrecognised value). | Header missing or empty. |
| `X-Content-Type-Options` | Single header equal to `nosniff`. | Present with any other value or multiple conflicting values. | Header missing or empty. |
| `Referrer-Policy` | Present with a strict policy value: `no-referrer`, `same-origin`, `strict-origin`, or `strict-origin-when-cross-origin`. When multiple comma-separated fallback tokens are supplied, evaluate the last recognised token per the Fetch specification. | Present with a weaker policy (`unsafe-url`, `no-referrer-when-downgrade`, `origin`, `origin-when-cross-origin`, `""`) or an unrecognised value. | Header missing or empty. |
| `Permissions-Policy` | Present with at least one valid, non-empty feature directive (for example `sync-xhr=(self)`, `geolocation=()`) and no overly permissive wildcard `*` grant. | Present with malformed syntax, wildcard `*` grants (for example `feature=(*)`), or only the deprecated `Feature-Policy` header is present. | Header missing or empty (and no `Feature-Policy` header). |
| `X-Powered-By` | Header absent (not disclosing server/runtime technology). | Header present with any value (detail displays the exposed value and advises removal). | Only when the HTTPS request itself fails. |

### Out of scope for this ADR

- Full CSP directive parsing and strength validation (remains deferred in
  [future plans](../future-plans.md)).
- Inspecting HTML `<meta http-equiv>` tags or following redirects for security
  headers.
- Allowing CSP `frame-ancestors` to automatically waive a missing
  `X-Frame-Options` header (each header is evaluated independently against the
  baseline).

### CLI presentation

- Update the finding label padding in `cmd/sonar/main.go` so longer header
  names (such as `X-Content-Type-Options` and `Permissions-Policy`) align
  cleanly in per-site terminal reports without truncation.
- Preserve explicit text labels (`PASS`, `WARN`, `ERROR`) alongside colours so
  output remains readable when `NO_COLOR` is set or stdout is redirected.

## Consequences

- `healthcheck/check.go` stays focused on orchestration, DNS, TLS, and HTTP
  redirect checks, while `healthcheck/securityheaders.go` becomes the single
  home for all HTTP security-header rules and tests.
- Operators get immediate, colour-coded visibility into all standard response
  hardening headers on every site check with zero extra network requests and no
  third-party dependencies.
- Sites that previously passed with only HSTS (`max-age > 0`) and CSP will now
  fail (exit `1`) until they also meet the expanded security-header baseline
  (including `max-age >= 31536000` for HSTS, removal of `X-Powered-By`, and
  suitable values for the additional headers).
- Existing sites that intentionally set `X-XSS-Protection: 0` in favour of a
  modern CSP will receive a `WARN` under this baseline; if that policy changes
  later, it can be adjusted cleanly in `healthcheck/securityheaders.go`.
