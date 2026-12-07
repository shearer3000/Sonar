# 0006: Certificate expiry warnings

Date: 2026-12-08 (originally 2026-12-02)

Status: Accepted

## Context

The HTTPS check validates the certificate chain and hostname, but an imminent
expiry should be flagged before the certificate actually expires (`ERROR`).
Fixed 30-day / 14-day windows cause false positives on auto-renewing Let's
Encrypt and other ACME certificates, which renew around 1/3 of their lifetime
remaining (30 days on 90-day certs, moving to 64-day and 45-day certs, plus
~6.7-day short-lived certs).

## Decision

Classify the leaf certificate's remaining validity relative to its lifetime
(`L = NotAfter - NotBefore`), capped at the traditional windows for long-lived
certificates:

| Remaining validity | Status | Colour |
| --- | --- | --- |
| Above `NOTICE` window | `PASS` | green |
| `<= min(30 days, 20% of L)` | `NOTICE` | yellow |
| `<= min(14 days, 10% of L)` | `WARN` | orange |
| Expired / invalid | `ERROR` | red |

- Examples: 398d cert → 30d / 14d; 90d cert → 18d / 9d; 64d cert → ~13d / ~6d;
  45d cert → 9d / ~5d; 160h cert → 32h / 16h.
- If `L <= 0`, fall back to 30 days / 14 days.
- The detail retains the expiry timestamp, remaining time, and the renewal
  window reached (for example `(9d - renew within 9 days)`).
- Domain registration expiry ([ADR 0008](0008-additional-low-cost-diagnostics.md))
  keeps fixed 30-day / 14-day thresholds.
- Only the leaf certificate is evaluated; thresholds are fixed in
  `healthcheck/check.go`.

## Consequences

- Healthy auto-renewing ACME sites do not trigger false positives at their 1/3
  renewal window, while commercial 1-year certs keep 30-day / 14-day lead times.
- Thresholds adapt automatically as CA/Browser Forum lifetimes shorten.

