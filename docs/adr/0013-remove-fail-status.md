# 0013: Reduce finding statuses to PASS, NOTICE, WARN, and ERROR

Date: 2026-12-04

Status: Accepted

## Context

Findings currently use five statuses: `PASS`, `NOTICE`, `WARN`, `FAIL`, and
`ERROR`. Since [ADR 0010](0010-overall-status-traffic-light.md) and
[ADR 0012](0012-security-header-pass-notice-status.md), the distinctions
between them have narrowed:

- `WARN` and `FAIL` are rendered in the same orange colour and look the same
  in the report apart from the label.
- `FAIL` is produced by only one check: the `HTTP redirect` finding in
  `healthcheck/check.go` (no redirect to HTTPS, redirect loop, too many
  redirects, invalid or missing `Location`, unsupported scheme, and
  HTTPS-to-HTTP downgrade).
- Despite the shared colour, `WARN` is advisory (⚠️ `INVESTIGATE`, exit `0`),
  while `FAIL` is blocking (⛔ `ACTION REQUIRED`, exit `1`). An orange label can
  therefore mean either outcome, which operators must memorise.
- The design's original split, "`FAIL` = observed policy failure, `ERROR` =
  check could not execute", no longer holds. ADR 0012 already reports a missing
  or disabled HSTS header, an observed policy failure, as `ERROR`. The finding
  detail, not the status, distinguishes the two cases.

Five statuses are more than the report needs. Each status should map to a
single colour and a single effect on the site traffic light.

## Decision

Remove `FAIL`. Findings use four statuses, each with one colour and one
traffic-light effect:

| Status | Colour | Meaning | Site light |
| --- | --- | --- | --- |
| `PASS` | green | Meets the baseline | ✅ when every finding is `PASS` or `SKIPPED` |
| `SKIPPED` | grey | Check not applicable or unsupported for the target | ✅ when every other finding is `PASS` |
| `NOTICE` | yellow | Advisory; worth reviewing | ⚠️ `INVESTIGATE` |
| `WARN` | orange | Advisory; higher priority than `NOTICE` | ⚠️ `INVESTIGATE` |
| `ERROR` | red | Required check failed or could not be completed | ⛔ `ACTION REQUIRED` |

- Every `HTTP redirect` case currently reported as `FAIL` becomes `ERROR`,
  with its existing detail text (for example `(does not redirect to HTTPS)`,
  `(redirect loop)`, `(too many redirects)`, or `(HTTPS downgrade)`). Redirect
  request errors are already `ERROR` and are unchanged.
- `WARN` stays advisory. Every finding that currently produces `WARN` keeps
  that status, including the certificate and domain expiry ≤ 14 days, legacy
  TLS, weak keys, SPF/DMARC, and apex/`www` findings.
- Site traffic-light derivation is unchanged apart from removing `FAIL`:
  ⚠️ when any finding is `NOTICE` or `WARN` and none is `ERROR`; ⛔ when any
  finding is `ERROR` or the site produced no findings.
- Exit codes are unchanged: a site with an `HTTP redirect` problem is still ⛔
  and still exits `1`.
- Remove the `Fail` constant from `healthcheck` instead of keeping it as an
  alias, so that no check can emit it.
- The findings legend becomes
  `Findings: PASS ok  NOTICE advisory  WARN warning  ERROR failed or unavailable`.

### Out of scope

- Changing which findings are advisory or blocking.
- Merging `NOTICE` and `WARN`.
- Per-check severity configuration.

## Consequences

- Each status now has one colour and one traffic-light effect: orange is
  always advisory, and red always requires action.
- Site lights, exit codes, and scheduled-run behaviour do not change. The only
  visible output change is the `HTTP redirect` label, which changes from
  `FAIL` (orange) to `ERROR` (red), and the shorter legend.
- `ERROR` now covers both observed policy failures and checks that could not
  run. The finding detail carries that distinction. This supersedes the
  design guidance to "distinguish an observed policy failure from a check that
  could not execute" by status. The design keeps the distinction in the
  detail text.
- Scripts that match `FAIL` in the findings output must match `ERROR` instead.
- Supersedes the `FAIL` references in [ADR 0004](0004-security-headers.md),
  [ADR 0008](0008-additional-low-cost-diagnostics.md), and ADR 0010's
  traffic-light table.
- Implementation: remove `Fail` from `healthcheck/check.go`, and make
  `checkRedirect` default to `Error`. Update `Result.Overall()`, the CLI
  legend and `formatStatus` in `cmd/sonar/main.go`, and the redirect and
  overall-status tests in `healthcheck/check_test.go` and
  `cmd/sonar/main_test.go`. Update the legend, traffic-light rules, labels,
  and redirect wording in [design.md](../design.md) and the legend in
  `readme.md`.
