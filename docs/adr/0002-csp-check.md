# 0002: Content-Security-Policy (CSP) presence check

Date: 2026-12-01

Status: Accepted (statuses superseded by [ADR 0012](0012-security-header-pass-notice-status.md))

## Context

Sonar currently checks public DNS addresses, verified HTTPS, HTTP-to-HTTPS
redirects, and HSTS (see [ADR 0001](0001-initial-cli.md)). Adding a basic CSP
presence check extends security-header visibility while keeping the
implementation small and free of third-party dependencies.

## Decision

- Add a required `CSP` finding to `healthcheck.Result`, evaluated on the same
  non-redirected `https://<host>` response used for HTTPS and HSTS.
- Return `PASS` (green) when the response includes at least one non-empty
  `Content-Security-Policy` header.
- Return `WARN` (orange) when no enforced `Content-Security-Policy` header is
  present, but at least one non-empty `Content-Security-Policy-Report-Only`
  header is present.
- Return `ERROR` (red) when neither header is present with content, or when the
  HTTPS request itself fails.
- Do not parse or validate CSP directives, do not inspect HTML `<meta>` tags,
  and do not follow redirects for CSP.

## Consequences

The check requires minimal code, no third-party dependencies, and no extra HTTP
requests. It distinguishes enforced CSP (`PASS`), report-only CSP (`WARN`), and
missing CSP (`ERROR`) without validating policy strength or syntax. Both `WARN`
and `ERROR` prevent a site from passing and cause the CLI to exit `1`.
