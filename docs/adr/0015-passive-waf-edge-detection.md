# 0015: Passive Edge/WAF detection

Date: 2026-12-04

Status: Accepted

## Context

Operators want the Sonar checklist to indicate whether a domain's public
traffic sits behind a Web Application Firewall (WAF) or managed edge.

There is no standard convention (no RFC, DNS record, or standard HTTP header)
for advertising WAF protection. In practice, external WAF detection uses one of
two approaches:

- **Passive fingerprinting:** inspect normal HTTPS response headers, cookie
  names, and DNS `CNAME` targets against known vendor signatures. This adds no
  attack traffic and triggers no security alerts, but it primarily confirms
  **edge / CDN / proxy presence**, not **WAF enforcement**. Major edge
  providers (such as Cloudflare, AWS CloudFront, Azure Front Door, Akamai, and
  Fastly) emit the same edge headers whether WAF rules are blocking, in
  monitor-only mode, or disabled. Conversely, origin-side or silent WAFs (such
  as ModSecurity or AWS WAF attached to an Application Load Balancer) may emit
  no passive headers at all.
- **Active probing:** send synthetic attack payloads (for example SQL
  injection or XSS strings) and look for `403`/`406`/`429` responses or vendor
  block pages. For a routine internal diagnostics CLI like Sonar, active
  probing has serious downsides: it triggers SOC/SIEM alerts, risks IP
  rate-limiting or temporary bans that disrupt checks on other sites, and still
  misses WAFs in monitor-only mode.

Passive detection aligns with Sonar's existing design: low-cost, standard
library only, non-intrusive, and explicit about what was actually observed (see
[ADR 0003](0003-dns-authority-lookup.md) and
[ADR 0014](0014-http-version-check.md)).

## Decision

Add a `Passive Edge/WAF detection` finding that identifies common WAF and CDN
edge providers from the existing HTTPS response and a standard-library `CNAME`
lookup. It sends no attack payloads and adds no third-party dependencies.

Evaluate this on the same non-redirected HTTPS response used for the HTTPS,
`TLS`, `HTTP version`, and security header checks, paired with a `CNAME` lookup
for the target host. If the HTTPS request fails, omit the
`Passive Edge/WAF detection` finding, because the HTTPS `ERROR` already reports
the failure.

1. **Signals inspected**
   - **HTTPS response headers** from the existing HTTPS response (zero extra
     HTTP requests).
   - **DNS `CNAME` target** from `net.Resolver.LookupCNAME`, run concurrently
     with existing DNS lookups. Lookup errors or the absence of a `CNAME`
     (including apex domains using CNAME flattening) are non-fatal and simply
     contribute no `CNAME` signal.
2. **Built-in static signature table**
   Match case-insensitively against a small, deterministic vendor table
   covering common WAF/edge platforms:
   - **Cloudflare:** headers `CF-Ray`, `CF-Cache-Status`, `Server: cloudflare`;
     CNAME suffixes `.cdn.cloudflare.net`, `.cloudflare.net`.
   - **AWS CloudFront / WAF:** headers `X-Amz-Cf-Id`, `X-Amz-Cf-Pop`,
     `X-Amzn-Waf-Action`, `Via` containing `cloudfront`; CNAME suffix
     `.cloudfront.net`.
   - **Azure Front Door / Application Gateway:** headers `X-Azure-Ref`,
     `X-FD-HealthProbe`, `X-Msedge-Ref`; CNAME suffixes `.azurefd.net`,
     `.azureedge.net`.

   When multiple signals match the same vendor, deduplicate the vendor and list
   the matched signal names succinctly (for example `CF-Ray, Server`).
3. **Finding status and wording** (following
   [ADR 0013](0013-remove-fail-status.md))
   - `PASS` (green): one or more known WAF/edge providers matched. State the
     provider, the matched signal(s), and explicitly note that enforcement is
     not verified:
     `Cloudflare (via CF-Ray, Server; WAF enforcement not verified)`
   - `NOTICE` (yellow, advisory): HTTPS succeeded, but no known WAF/edge
     signature matched:
     `none detected (origin or unrecognised WAF/edge)`
   - Never return `WARN` or `ERROR`. Missing or unrecognised edge signals are
     advisory only and never cause exit code `1`.
4. **Presentation and layout**
   - Report `Passive Edge/WAF detection` right after `Response time` in the
     per-site report, for example:
     - `Passive Edge/WAF detection  PASS - Cloudflare (via CF-Ray; WAF enforcement not verified)`
     - `Passive Edge/WAF detection  NOTICE - none detected (origin or unrecognised WAF/edge)`
   - Implement in `healthcheck/waf.go` with unit tests in
     `healthcheck/waf_test.go`.
5. **Out of scope**
   - Active WAF probing with synthetic attack payloads (including any opt-in
     CLI flag such as `--probe-waf`).
   - Verifying whether WAF rules are enabled or in blocking vs. monitor-only
     mode.
   - IP-range, ASN, or RDAP-based edge attribution (may be considered later if
     header and `CNAME` coverage proves insufficient for flattened apex
     domains).
   - Configured expected-WAF bypass checks in target metadata.

## Consequences

- Operators gain immediate checklist visibility into whether sites sit behind a
  recognised WAF/CDN edge with no attack traffic, no SOC/SIEM alert noise, and
  no new dependencies.
- Sites with no detectable WAF/edge signature move from ✅ to ⚠️ `INVESTIGATE`
  (`NOTICE`). Exit codes do not change, because `NOTICE` is advisory.
- Explicit wording (`WAF enforcement not verified`) prevents false confidence:
  detecting Cloudflare, CloudFront, or Azure Front Door confirms edge routing,
  not that WAF rules are active.
- Origin-side or silent WAFs (such as ModSecurity or AWS WAF on an ALB without
  identifying headers) and unrecognised providers report `NOTICE`.
- Vendor header and CNAME conventions evolve over time, so the static signature
  table will require occasional maintenance.
- Tests (on implementation):
  - Use `httptest` TLS servers returning representative vendor headers
    alongside stubbed `LookupCNAME` functions.
  - Cover header matches, CNAME-only matches, multiple signals for one vendor,
    no match (`NOTICE`), non-fatal `CNAME` lookup errors, and omitting the
    finding when HTTPS fails.
- Documentation (on acceptance): update [design.md](../design.md) and
  `readme.md`.
