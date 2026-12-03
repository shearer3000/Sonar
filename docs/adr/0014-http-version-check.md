# 0014: HTTP protocol version check (HTTP/2 and HTTP/3)

Date: 2026-12-04

Status: Proposed

## Context

[ADR 0007](0007-tls-connection-diagnostics.md) added the negotiated HTTP
protocol to the `TLS` finding detail, for example `HTTP/2.0 (h2)`. It is
informational only and always `PASS`. Operators cannot easily tell which sites
still serve HTTP/1.1 only, and Sonar says nothing about HTTP/3.

Background:

- **HTTP/1.1** sends one request at a time on each TCP connection. Browsers
  open several connections to work around this.
- **HTTP/2** (RFC 9113) multiplexes many requests over one TLS connection and
  compresses headers. Client and server agree to use it during the TLS
  handshake with ALPN (`h2`). All current browsers support it, and it is the
  baseline for modern HTTPS hosting.
- **HTTP/3** (RFC 9114) runs over QUIC (RFC 9000) on **UDP**, usually port
  443. It avoids TCP head-of-line blocking, has a faster connection setup, and
  copes better with lossy and mobile networks. Browsers do not try HTTP/3
  first. They learn about it from one of these:
  - an `Alt-Svc` response header (RFC 7838), for example
    `Alt-Svc: h3=":443"; ma=86400`, which a browser uses for later requests; or
  - a DNS `HTTPS` record (RFC 9460, type 65) with `alpn="h2,h3"`, which lets a
    browser use HTTP/3 on its first visit.
- Most CDNs and reverse proxies (for example Cloudflare, Akamai, Fastly,
  Azure Front Door, and AWS CloudFront) turn on HTTP/2 and HTTP/3 at the edge.
  The protocol Sonar sees is the edge's protocol and says nothing about the
  origin server. This matches how public addresses are labelled in
  [design.md](../design.md).

What Go 1.27, as used by this module, supports:

- The HTTPS check uses `&http.Client{Timeout: 10 * time.Second}` with the
  default transport. This already offers `h2` and `http/1.1` through ALPN, so
  HTTP/2 support shows up in `response.Proto` and
  `response.TLS.NegotiatedProtocol` with no changes.
- `net/http.Protocols` covers only HTTP/1 and HTTP/2. The HTTP/3 code bundled
  with Go (`vendor/golang.org/x/net/http3`) is only a test hook through
  `linkname`. It is not a public client API.
- `net.Resolver` has no lookup for `HTTPS` or `SVCB` records.

Sonar can therefore check HTTP/2 and read HTTP/3 advertisements from the
existing response for free. Actually connecting over HTTP/3 would need a new
dependency and UDP network access.

## Decision

Add a separate `HTTP version` finding that reports the negotiated protocol and
any HTTP/3 advertisement. It sends no extra requests and adds no new
dependencies.

Evaluate this on the same non-redirected HTTPS response used for the HTTPS,
`TLS`, and security header checks. If the HTTPS request fails, omit this
finding, because the HTTPS `ERROR` already reports the failure.

1. **Negotiated protocol** from `response.Proto` and
   `response.TLS.NegotiatedProtocol`:
   - `PASS` (green): HTTP/2 negotiated (`h2`).
   - `NOTICE` (yellow, advisory): HTTP/1.1 only. Detail:
     `HTTP/1.1 only; HTTP/2 not negotiated`.
2. **HTTP/3 advertisement** from the `Alt-Svc` header values:
   - Split each value on commas, then read `protocol-id="[host]:port"` and the
     optional `ma=` (max-age) parameter.
   - Report `h3 advertised` for the first `h3` entry, in the server's
     preference order. Always include the port. Include the host only when
     it differs from the target. Add `ma=` when present. Examples:
     `h3 advertised (:443, ma=86400)` and
     `h3 advertised (alt.example.net:8443)`.
   - Show draft IDs such as `h3-29` as `h3 draft only (h3-29)` when there is
     no final `h3` entry. These are obsolete, and current browsers ignore
     them.
   - Show `Alt-Svc: clear`, a missing header, or a header with no `h3` entry
     as `h3 not advertised`.
   - HTTP/3 is informational and never lowers the status. A missing `h3`
     entry does not cause `NOTICE`, because HTTP/3 is an optimisation and not
     a baseline requirement.
   - Ignore entries that cannot be parsed, for example a missing or invalid
     port or a non-numeric `ma`. If no `h3` or draft entry remains, show
     `Alt-Svc unparseable` in the detail without changing the status. This
     follows the existing rule of not failing sites over informational data.
3. **Presentation**
   - Report a new `HTTP version` finding right after `TLS`, for example:
     - `HTTP version  PASS - HTTP/2.0 (h2); h3 advertised (:443, ma=86400)`
     - `HTTP version  NOTICE - HTTP/1.1 only; HTTP/2 not negotiated; h3 not advertised`
   - Remove the protocol from the `TLS` finding detail so it is not shown
     twice. The `TLS` finding keeps the TLS version, key, and issuer. This
     supersedes the protocol part of
     [ADR 0007](0007-tls-connection-diagnostics.md).
   - Implement this as `httpVersionFinding` in `healthcheck/tls.go`, next to
     the existing connection diagnostics.
4. **Out of scope**
   - Checking that HTTP/3 actually works, through a QUIC connection, an
     HTTP/3 request, or a DNS `HTTPS` record lookup. Each of these needs a new
     dependency or raw UDP access, so they are deferred. See
     [future-plans.md](../future-plans.md).
   - Plain-text HTTP/2 (`h2c`) and HTTP/2 on the HTTP-to-HTTPS redirect hop.
   - Checking the protocol on the apex/`www` counterpart (see
     [ADR 0008](0008-additional-low-cost-diagnostics.md)).
   - Checking the origin's protocol separately from the edge.

## Consequences

- Operators can see which sites serve HTTP/1.1 only, and which sites
  advertise HTTP/3, with no extra network traffic and no new dependencies.
- HTTP/1.1-only sites change from ✅ to ⚠️ `INVESTIGATE` (`NOTICE`). Exit codes
  do not change, because `NOTICE` is advisory.
- The `TLS` finding detail gets shorter, because the protocol moves to the
  `HTTP version` finding. Scripts that read `h2` from the `TLS` line must read
  the `HTTP version` line.
- The results describe the edge, CDN, or proxy, not the origin. A site behind
  a CDN usually passes even if its origin serves HTTP/1.1 only.
- `Alt-Svc` shows only what the server claims. A site can advertise `h3`
  while UDP 443 is blocked or its QUIC listener is broken, and browsers then
  quietly fall back to HTTP/2. Sonar must not word `h3 advertised` as if
  HTTP/3 has been confirmed.
- Tests:
  - Use `httptest` TLS servers with HTTP/2 turned on and off and controlled
    `Alt-Svc` headers. Cover the HTTP/1.1 `NOTICE` case, `h3`, `h3-29` only,
    another port or host, `clear`, multiple values, and malformed values.
  - Turn on HTTP/2 on the `TestCheck` server so healthy sites stay `PASS`.
- Documentation: update the HTTPS section of [design.md](../design.md) and
  the diagnostics summary in `readme.md`.
