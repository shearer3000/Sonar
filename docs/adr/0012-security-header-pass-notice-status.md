# 0012: Security header findings use PASS or NOTICE, except missing or disabled HSTS

Date: 2026-12-04

Status: Proposed

## Context

[ADR 0004](0004-security-headers.md) classifies security header findings as
`PASS` (green), `WARN` (orange), or `ERROR` (red). A missing or empty header is
`ERROR`, so under [ADR 0010](0010-overall-status-traffic-light.md) a single
missing hardening header, such as `X-XSS-Protection` or `Permissions-Policy`,
marks the whole site ⛔ `ACTION REQUIRED` and exits `1`.

Most of these headers are defence-in-depth measures. Their absence is worth
reviewing but rarely needs urgent action. Some are legacy (`X-XSS-Protection`)
or overlap with others (`X-Frame-Options` and CSP `frame-ancestors`). Treating
them as errors makes ⛔ noisy across approximately 30 sites and hides problems
that need action, such as HTTPS failures and certificate problems.

`ERROR` is also used for header findings when the HTTPS request fails. In that
case the headers could not be evaluated at all, which is a different situation
from a header being absent or weak.

HSTS differs from the other headers. It is one of Sonar's core checks. A site
that sends no HSTS header gives browsers no policy requiring HTTPS, and a site
that sends `max-age=0` tells browsers to delete any HSTS policy they already
hold for the host.

## Decision

This ADR applies only to the security header findings produced by
`healthcheck/securityheaders.go`: `HSTS`, `CSP`, `X-Frame-Options`,
`X-XSS-Protection`, `X-Content-Type-Options`, `Referrer-Policy`,
`Permissions-Policy`, and `X-Powered-By`. All other findings keep their current
statuses.

- Security header findings evaluated from an HTTPS response use only `PASS`
  (green) and `NOTICE` (yellow, advisory).
- `PASS` criteria from [ADR 0004](0004-security-headers.md) are unchanged.
- Every header-evaluation case that ADR 0004 classifies as `WARN` or `ERROR`
  becomes `NOTICE`, except a missing or disabled HSTS header. Each finding
  keeps its existing detail text, such as `header missing`, `weak policy`, or
  `should be removed`, so operators can still tell a missing header from a
  weak one.
- There are two exceptions, both `ERROR` (red):
  - A missing `Strict-Transport-Security` header, or a single header whose
    `max-age` is zero (for example `max-age=0` or `max-age=00`), remains
    `ERROR` with its existing `header missing` or `(HSTS disabled)` detail.
    HSTS is one of Sonar's core checks (see [ADR 0001](0001-initial-cli.md)).
    Without it browsers have no policy requiring HTTPS for the host, and
    `max-age=0` actively removes a policy browsers already hold. Other HSTS
    problems, including multiple headers, malformed or duplicate directives,
    invalid or missing `max-age`, and a short `max-age`, become `NOTICE`.
  - When the HTTPS request fails, each security header finding remains `ERROR`
    with its existing `HTTPS unavailable` detail, because the headers could not
    be evaluated. The `HTTPS` finding also remains `ERROR`.

### Header rules

| Header | `PASS` (green) | `NOTICE` (yellow) | `ERROR` (red) |
| --- | --- | --- | --- |
| `Strict-Transport-Security` | Single valid header with `max-age >= 31536000`. | Multiple headers, malformed or duplicate directives, missing or invalid `max-age`, or `0 < max-age < 31536000`. | Header missing, or single header with `max-age=0` (HSTS disabled). |
| `Content-Security-Policy` | At least one non-empty enforced header. | Only `Content-Security-Policy-Report-Only` is present, or neither header has content. | — |
| `X-Frame-Options` | Single header equal to `DENY` or `SAMEORIGIN`. | Header missing or empty, multiple headers, or any other value. | — |
| `X-XSS-Protection` | Single header matching `1; mode=block`. | Header missing or empty, multiple headers, or any other value. | — |
| `X-Content-Type-Options` | Single header equal to `nosniff`. | Header missing or empty, multiple headers, or any other value. | — |
| `Referrer-Policy` | Effective policy is `no-referrer`, `same-origin`, `strict-origin`, or `strict-origin-when-cross-origin`. | Header missing or empty, or a weak or unrecognised policy. | — |
| `Permissions-Policy` | Valid, non-empty directives without a wildcard `*` grant. | Header missing or empty, only `Feature-Policy` present, malformed syntax, or wildcard `*` grants. | — |
| `X-Powered-By` | Header absent. | Header present. | — |

When the HTTPS request fails, every header above is `ERROR` (red) with detail
`HTTPS unavailable: ...`, unchanged from ADR 0004.

### Out of scope

- Changing which headers are checked or their `PASS` criteria.
- The `HTTPS`, `HTTP redirect`, certificate, TLS, DNS, email, and other
  non-header findings.
- The proposed checks in [ADR 0005](0005-extended-security-headers.md). If
  ADR 0005 is accepted later, its header findings should follow this ADR's
  `PASS` / `NOTICE` model unless that ADR records an exception.
- Per-check severity configuration.

## Consequences

- Apart from missing or disabled HSTS, headers evaluated from an HTTPS
  response can make a site ⚠️ `INVESTIGATE` but never ⛔ `ACTION REQUIRED`, and
  never cause exit code `1` on their own. Scheduled runs that relied on exit
  code `1` for other missing headers must inspect the report instead.
- ⛔ is reserved for problems such as HTTPS, redirect, and DNS failures, and
  missing or disabled HSTS. When HTTPS fails, the header findings stay `ERROR`,
  so they are never shown as advisory when they could not be checked.
- `NOTICE` no longer distinguishes a missing header from a weak one by status;
  the finding detail carries that distinction.
- Missing or disabled HSTS (`max-age=0`) still fails the site. Malformed HSTS,
  multiple HSTS headers, and invalid or missing `max-age` become advisory. This
  narrows the HSTS "failed check" rule in [ADR 0001](0001-initial-cli.md) and
  [design.md](../design.md), and the HSTS `ERROR` rule in ADR 0004, to the
  missing and disabled cases.
- This supersedes the security header status and colour rules in
  [ADR 0002](0002-csp-check.md) and ADR 0004, and the security header part of
  the `WARN` consequences in ADR 0010.
- On acceptance, update `healthcheck/securityheaders.go` (leaving
  `securityHeaderErrors` unchanged), its tests, the CLI tests, and the HSTS
  and security header sections and report example in
  [design.md](../design.md).
