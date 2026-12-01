# 0006: Certificate expiry warnings

Date: 2026-12-02

Status: Accepted

## Context

The HTTPS check validates the certificate chain and hostname, and its detail
shows the leaf certificate's `NotAfter` date and the days remaining. A
certificate that expires tomorrow still reports `PASS`, so an imminent expiry
is easy to miss. An already-expired certificate fails normal TLS validation and
is reported as `ERROR`.

Certificate-expiry warnings were listed in [future-plans.md](../future-plans.md).

## Decision

Classify the leaf certificate's remaining validity on a successful HTTPS check:

| Remaining validity | Status | Colour | Fails site |
| --- | --- | --- | --- |
| More than 30 days | `PASS` | green | No |
| 30 days or less | `NOTICE` | yellow | No |
| 14 days or less | `WARN` | orange | Yes |
| Expired / invalid | `ERROR` | red | Yes |

- Introduce a new `NOTICE` status, rendered in yellow with its own text label
  so it is not distinguished by colour alone. `NOTICE` is advisory:
  `Result.Passed` treats it like `PASS`, so it does not affect the exit code.
- `WARN` keeps its existing meaning and colour, and continues to fail the site.
- The detail retains the expiry timestamp and days remaining, and adds the
  renewal window reached (for example `(9d - renew within 14 days)`).
- Thresholds are fixed constants in `healthcheck/check.go`; they are not
  configurable in this release.

## Consequences

- Operators get early (30-day) advisory visibility without failing scheduled
  runs, and a failing result once expiry is within 14 days.
- The terminal legend gains a `NOTICE` entry. Other checks may adopt `NOTICE`
  for advisory findings in future, subject to their own decisions.
- Only the leaf certificate is evaluated; intermediate certificate expiry is
  not checked.
