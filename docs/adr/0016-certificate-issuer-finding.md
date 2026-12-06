# 0016: Separate certificate issuer finding

Date: 2026-12-07

Status: Accepted

## Context

[ADR 0007](0007-tls-connection-diagnostics.md) placed the leaf certificate's
issuer inside the `TLS` finding detail alongside the negotiated TLS version,
leaf public key strength, and HTTP protocol version.
[ADR 0014](0014-http-version-check.md) subsequently extracted the HTTP protocol
version into its own `HTTP version` finding, leaving `TLS` with three items
(for example `TLS 1.3; ECDSA P-256; issuer Let's Encrypt E6`).

The certificate issuer is a certificate-identity attribute closely related to
the `HTTPS` certificate check rather than a transport-layer parameter like TLS
version or key strength. Giving it its own finding makes certificate
authorities easier to scan across per-site reports and keeps `TLS` focused on
negotiated protocol and key strength.

No extra network requests or dependencies are needed:
`response.TLS.PeerCertificates[0]` is already available from the existing
HTTPS request.

## Decision

Extract certificate issuer reporting out of the `TLS` finding into a dedicated
`Issuer` finding. This supersedes the issuer presentation part of
[ADR 0007](0007-tls-connection-diagnostics.md).

1. **Evaluation and availability**
   - Inspect `response.TLS.PeerCertificates[0]` on the same non-redirected
     HTTPS response used for `HTTPS`, `TLS`, `HTTP version`,
     `Passive Edge/WAF detection`, and security header checks.
   - If the HTTPS request fails, or `response.TLS` has no peer certificates,
     omit the `Issuer` finding (matching `TLS` and `HTTP version`), because the
     `HTTPS` `ERROR` already reports the failure.
2. **Formatting and status**
   - Reuse the existing `describeIssuer` logic in `healthcheck/tls.go`: combine
     `Issuer.Organization` and `Issuer.CommonName`, omitting the organisation
     prefix when `CommonName` already starts with the organisation's first word
     to avoid repetition (for example `Let's Encrypt E6` or
     `Sectigo Public Server ... CA`).
   - Omit the redundant `issuer ` prefix from the finding detail, since the
     finding name is `Issuer`.
   - `PASS` (green): an issuer organisation or common name is present (for
     example `Issuer  PASS - Let's Encrypt E6`).
   - `NOTICE` (yellow, advisory): both `Organization` and `CommonName` are
     empty on the leaf certificate (detail: `issuer unavailable`).
   - The issuer remains informational. Sonar does not maintain an allow-list of
     certificate authorities and never returns `WARN` or `ERROR` for a valid
     certificate's issuer.
3. **Changes to the `TLS` finding**
   - Remove the `issuer ...` segment from `tlsFinding` in `healthcheck/tls.go`.
     `TLS` reports only the negotiated TLS version and leaf public key type and
     size (for example `TLS 1.3; ECDSA P-256`).
4. **Presentation and checklist position**
   - Position `Issuer` immediately after `HTTPS` and before `TLS` in per-site
     reports, matching the [Findings checklist](../../readme.md#findings) in
     `readme.md`:
     - `HTTPS   PASS - certificate valid; expires ...; 200 OK`
     - `Issuer  PASS - Let's Encrypt E6`
     - `TLS     PASS - TLS 1.3; ECDSA P-256`
   - Update `findingRanks` in `cmd/sonar/main.go` to place `"Issuer"` between
     `"HTTPS"` and `"TLS"`.
   - Implement `issuerFinding(response *http.Response) Finding` in
     `healthcheck/tls.go` alongside `tlsFinding` and `httpVersionFinding`, and
     append it in `healthcheck/check.go` when
     `response.TLS != nil && len(response.TLS.PeerCertificates) > 0`.
5. **Out of scope**
   - Allow-listing or policy validation of specific certificate authorities.
   - Displaying the full intermediate/root certificate chain or subject/SAN
     details.
   - Reporting the issuer for the apex/`www` counterpart check.

## Consequences

- Operators can scan certificate authorities on their own line directly beneath
  the `HTTPS` certificate validity and expiry line.
- The `TLS` finding becomes shorter and focused solely on negotiated TLS
  version and key strength.
- No extra network traffic, no new dependencies, and no change to exit codes or
  overall traffic-light statuses for certificates with a populated issuer.
- Any scripts or tests expecting `issuer ...` inside the `TLS` finding detail
  must read the `Issuer` finding instead.
- Tests (on acceptance):
  - Update `healthcheck/tls_test.go` and `healthcheck/check_test.go` to verify
    that `TLS` no longer includes the issuer, that `Issuer` reports the
    formatted issuer (`PASS`) or `issuer unavailable` (`NOTICE`) when empty,
    and that `Issuer` is omitted when HTTPS fails.
  - Verify in `cmd/sonar/main_test.go` that `Issuer` renders between `HTTPS`
    and `TLS`.
- Documentation (on acceptance): update the HTTPS section of
  [design.md](../design.md). `readme.md` already includes `Issuer` in the
  Findings checklist.
