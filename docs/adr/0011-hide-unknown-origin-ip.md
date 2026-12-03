# 0011: Show origin IP only when configured

Date: 2026-12-03

Status: Accepted

## Context

[ADR 0001](0001-initial-cli.md) and the design required every site report to
show an `Origin IP` line, displaying `UNKNOWN` when no origin was configured.
Origin addresses can only be supplied in the hardwired target metadata, and no
current target configures one; `--site` cannot supply one either. As a result,
every real report showed `Origin IP UNKNOWN`, which added a line of no
diagnostic value to each site.

## Decision

- Show the `Origin IP` line only when an origin address is configured, labelled
  `(configured)`. Omit the line otherwise.
- Keep `Target.OriginIP` in the `healthcheck` package so that future origin
  connectivity checks (see [future plans](../future-plans.md)) can use it.
- Origin information remains informational and does not affect site status or
  exit codes.

This supersedes the "display `UNKNOWN`" behaviour from ADR 0001 and the
`Origin IP` placement reference in [ADR 0003](0003-dns-authority-lookup.md);
`DNS Authority` follows `Origin IP` when shown, and otherwise follows the site
header.

## Consequences

Reports are shorter and contain no placeholder line. An absent `Origin IP` line
means no origin is configured, not that the origin was checked. Configured
origins are still visible and clearly identified as configured rather than
discovered.
