# 0001: Initial Go CLI proof of concept

Date: 2026-12-01

Status: Accepted (origin display partly superseded by [ADR 0011](0011-hide-unknown-origin-ip.md); HSTS failure rule narrowed by [ADR 0012](0012-security-header-pass-notice-status.md))

## Context

Sonar needs a small internal website diagnostics CLI. The initial specification
has been approved for implementation as a concise proof of concept.

## Decision

- Use Go and its standard library, with reusable checks in `healthcheck` and
  terminal presentation in `cmd/sonar`.
- Start with hardwired targets, including `www.terabyte.co.nz`, and a `--site`
  override. Check DNS addresses, verified HTTPS, HSTS, and HTTP redirects.
- Display complete site reports progressively. Run sites sequentially for now.
- Bound HTTP requests to 10 seconds, each site to 30 seconds, and a CLI run to
  five minutes. Support cancellation.
- Keep known origin addresses explicitly configured; unknown origins are
  informational.
- Leave the capabilities in [future plans](../future-plans.md) out of scope.

## Consequences

The PoC has no third-party dependencies and little UI infrastructure. Other
interfaces can reuse the structured checking results. Sequential execution is
simple but can be slower for a larger target list; concurrency and configurable
timeouts can be considered separately if needed.
