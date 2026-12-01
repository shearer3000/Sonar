# 0007: TLS connection diagnostics from the existing HTTPS response

Date: 2026-12-02

Status: Accepted

## Context

The HTTPS check in `healthcheck/check.go` already performs a validated TLS
request to `https://<host>` and retains the `*http.Response`. Beyond certificate
expiry ([ADR 0006](0006-certificate-expiry-warning.md)), Sonar does not report
anything about the negotiated connection, even though `response.TLS`
(`tls.ConnectionState`), `response.Proto`, and the request timing are already
available.

These diagnostics can be added with no extra network requests and no
third-party dependencies.

## Decision

Evaluate the following on the same non-redirected HTTPS response used for the
HTTPS check. If the HTTPS request fails, these findings are omitted, because
the HTTPS `ERROR` already reports the failure.

### 1. Negotiated TLS version

- Display the negotiated version from `response.TLS.Version` (for example
  `TLS 1.3`).
- `PASS` (green): TLS 1.2 or TLS 1.3.
- `WARN` (orange): anything older.
- Go's HTTP client requires TLS 1.2 or newer by default, so a server that only
  supports TLS 1.0 or 1.1 already fails the HTTPS check with `ERROR`. Sonar
  must not lower the client's minimum version to get a result. The `WARN` rule
  is a safeguard rather than an expected outcome. Detecting servers that accept
  legacy versions *in addition to* modern ones is covered separately in
  [ADR 0008](0008-additional-low-cost-diagnostics.md).
- Explain version-related handshake failures in the HTTPS `ERROR` detail.
  Today the raw Go error is shown, for example
  `Get "https://host": remote error: tls: protocol version not supported`.
  When the HTTPS request fails because of a TLS version mismatch, prefix the
  detail with
  `server does not support TLS 1.2 or newer (Sonar requires TLS 1.2+)`
  and keep the original error after it for diagnosis. Detect this when either:
  - the server sends a `protocol_version` alert. Over TCP, Go reports this as a
    `*net.OpError` with `Op` `remote error` and the message
    `tls: protocol version not supported`, not as a `tls.AlertError`. Also
    accept a `tls.AlertError` with value 70 (returned by QUIC connections); or
  - the server selects a version the client did not offer: Go reports
    `tls: server selected unsupported protocol version`. Go has no typed error
    for this case, so match the error text.
- The status stays `ERROR` and the site still fails. Only the explanation
  changes. The exact legacy version the server supports is not known from
  this failed handshake. Identifying it is left to the ADR 0008 probe.

### 2. Leaf certificate strength and issuer

Inspect `response.TLS.PeerCertificates[0]`:

- Display the public key type and size (for example `RSA 2048`,
  `ECDSA P-256`) and the issuer (organisation and common name, for example
  `Let's Encrypt E6`).
- `PASS` (green): RSA keys of 2048 bits or more, ECDSA keys on P-256 or
  stronger curves, or Ed25519 keys.
- `WARN` (orange): RSA keys smaller than 2048 bits, or ECDSA curves weaker than
  P-256.
- Go's certificate verification already rejects SHA-1 signatures, so a
  SHA-1-signed certificate already fails the HTTPS check with `ERROR`. No
  separate signature algorithm rule is needed.
- The issuer is informational. Sonar does not keep an allow-list of expected
  certificate authorities.

### 3. HTTP protocol version

- Display the negotiated application protocol (`response.Proto` and
  `response.TLS.NegotiatedProtocol`), for example `HTTP/2.0 (h2)` or
  `HTTP/1.1`.
- Informational only. Always `PASS`; never fails a site.

### 4. Response time

- Measure the elapsed time of the existing HTTPS request, from dispatch until
  the response headers arrive. This includes DNS, TCP connect, and the TLS
  handshake.
- `PASS` (green): at or under the threshold.
- `NOTICE` (yellow, advisory; does not fail the site): over the threshold.
- Threshold: 3 seconds, set as a fixed constant in `healthcheck/tls.go` and
  not configurable in this release.
- Timing is measured from a single request. It is a coarse health signal, not
  a performance benchmark.

### Presentation

- Add a `TLS` finding that combines the TLS version and certificate rules. Its
  status is the worse of the two results. Example detail:
  `TLS 1.3; ECDSA P-256; issuer Let's Encrypt E6; HTTP/2.0 (h2)`. When the
  issuer's common name already starts with its organisation name, show only
  the common name to avoid repetition.
- Add a separate `Response time` finding, for example `PASS - 412ms`.
- Keep the existing `HTTPS` finding unchanged: certificate validity, expiry,
  and the response status line.
- Implement these rules in `healthcheck/tls.go`.

## Consequences

- Operators can see the protocol, key strength, issuer, and responsiveness of
  each site without additional network traffic.
- In practice, weak TLS versions and SHA-1 certificates already surface as
  HTTPS `ERROR`. These new findings mainly add visibility, plus a failing
  result for undersized keys.
- Response times vary between runs and networks, so the threshold maps to
  `NOTICE` rather than a failing status.
- Tests use `httptest` TLS servers and constructed connection states with
  controlled keys and protocol settings, in line with the validation plan in
  [design.md](../design.md).
