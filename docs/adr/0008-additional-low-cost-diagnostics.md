# 0008: Additional low-cost diagnostics (domain expiry, legacy TLS, security.txt, email authentication, apex/www consistency)

Date: 2026-12-02

Status: Proposed

## Context

Several common, actionable website problems are not covered by the current
checks or by proposed ADRs [0005](0005-extended-security-headers.md) and
[0007](0007-tls-connection-diagnostics.md):

- a domain registration lapsing;
- a server still accepting obsolete TLS versions;
- no published way to report vulnerabilities;
- a domain that can be spoofed in email;
- the apex or `www` counterpart of a site being broken or inconsistent.

Each needs at most one or two extra network requests or DNS lookups per site.
Each can be implemented with the Go standard library, reusing the existing RDAP
client, DNS authority zone discovery, and redirect-following logic.

## Decision

Add the following checks. They use the existing `PASS` / `NOTICE` / `WARN` /
`FAIL` / `ERROR` statuses, run within the existing per-site context and
timeouts, and each one can be accepted or deferred independently.

### 1. Domain registration expiry (RDAP)

- Query RDAP for the zone found by the DNS authority lookup
  ([ADR 0003](0003-dns-authority-lookup.md)). Read the
  `events[].eventDate` entry whose `eventAction` is `expiration`.
- The current RDAP lookup only runs when the static NS suffix table has no
  match. To get the expiry date, the zone's RDAP record must be fetched on
  every run. Reuse that single response for the provider fallback.
- Use the same thresholds as certificate expiry
  ([ADR 0006](0006-certificate-expiry-warning.md)):
  - `PASS` (green): more than 30 days remaining.
  - `NOTICE` (yellow, advisory): 30 days or less.
  - `WARN` (orange; fails the site): 14 days or less, or already expired.
- Some registries do not publish an expiration event. The lookup can also fail
  or time out. In both cases, report `NOTICE` with an `UNKNOWN` detail, for
  example `NOTICE - UNKNOWN (registry does not publish expiry)`, so the site
  does not fail.
- Display the expiry timestamp and days remaining, as for certificates.

### 2. Legacy TLS acceptance

- Make one additional handshake to `<host>:443` with `crypto/tls`. Set
  `ServerName` to the target hostname, `MinVersion` to `tls.VersionTLS10`, and
  `MaxVersion` to `tls.VersionTLS11`. Keep normal certificate verification.
- To reduce false negatives, offer every cipher suite Go supports for these
  versions, including those returned by `tls.InsecureCipherSuites()`. The
  probe only completes a handshake and sends no application data.
- `PASS` (green): the TCP connection succeeds but the server rejects the
  TLS 1.0/1.1 handshake. The detail should say
  `TLS 1.0/1.1 not accepted by Sonar's probe`, because Go cannot offer every
  legacy cipher suite.
- `WARN` (orange): the handshake succeeds. The detail names the accepted
  version.
- `ERROR` (red): the TCP connection fails, or the probe times out.
- This probe applies only to the hostname being checked. It does not follow
  redirects.

### 3. `security.txt` (RFC 9116)

- Request `https://<host>/.well-known/security.txt`. Follow at most 3
  redirects, and only to other HTTPS URLs. Read no more than 32 KiB of the
  body.
- `PASS` (green): the response is `200`, the content type is `text/plain`, the
  body has at least one `Contact:` field, and it has an `Expires:` field whose
  date is in the future.
- `NOTICE` (yellow, advisory): the file is missing or malformed, a required
  field is missing, or `Expires:` is in the past.
- This check never fails a site: publishing `security.txt` is recommended
  practice, not a requirement.
- Sonar does not validate PGP signatures or the contact addresses themselves.

### 4. Email authentication (SPF and DMARC)

- Look up TXT records with `net.Resolver.LookupTXT` for the zone found by the
  DNS authority lookup and for `_dmarc.<zone>`.
- SPF (the zone record starting with `v=spf1`):
  - `PASS` (green): exactly one record, ending in `-all` or `~all`.
  - `WARN` (orange): the record is missing, there are multiple records (an SPF
    permanent error), or the record ends in `+all` or `?all`, or has no `all`
    mechanism.
- DMARC (the `_dmarc.<zone>` record starting with `v=DMARC1`):
  - `PASS` (green): `p=quarantine` or `p=reject`.
  - `NOTICE` (yellow, advisory): `p=none`, which is monitoring only.
  - `WARN` (orange): the record is missing, or there are multiple records.
- Report SPF and DMARC as separate findings (`SPF` and `DMARC`).
- A DNS lookup failure other than "not found" is reported as `ERROR`.
- Domains that send no email should still publish `v=spf1 -all` and a DMARC
  `p=reject` policy to prevent spoofing. Sonar does not treat them
  differently.
- This extends Sonar beyond website checks into domain email hygiene. Whether
  missing records should fail a site (`WARN`) or only be advisory (`NOTICE`) is
  to be confirmed on acceptance.

### 5. Apex and `www` consistency

- Applies only when the target is a zone apex (for example `example.com`), or
  is `www.` followed by the zone apex. Other subdomains are skipped.
- Determine the counterpart hostname (`www.example.com` and `example.com` map
  to each other), then:
  1. Resolve the counterpart's A and AAAA records.
  2. Request `https://<counterpart>` without following redirects, using normal
     certificate validation.
  3. Run the existing HTTP-to-HTTPS redirect check against the counterpart.
- `PASS` (green): the counterpart resolves, serves valid HTTPS, and its HTTP
  redirect chain ends on HTTPS at either the target or the counterpart.
- `NOTICE` (yellow, advisory): the counterpart does not resolve. This is a
  valid choice, but users who type the other form will not reach the site.
- `WARN` (orange): the counterpart resolves but has a TLS or certificate error,
  does not redirect HTTP to HTTPS, or redirects to an unrelated host.
- Report this as a single `Apex/www` finding. The detail names the counterpart
  and summarises the problem.

## Consequences

- Catches several common, high-impact problems: lapsed domains, legacy TLS,
  spoofable email domains, and a broken apex or `www` counterpart. This costs a
  few extra lookups or requests per site and adds no third-party dependencies.
- Increases per-site network activity: one RDAP request per run (previously
  only when the provider was not in the table), a TLS probe, a `security.txt`
  request, two TXT lookups, and up to three counterpart requests. All of these
  must stay within the existing per-site timeout.
- The legacy TLS probe can miss servers that accept TLS 1.0/1.1 only with
  cipher suites Go does not implement. The `PASS` detail must make this
  limitation clear.
- Domain expiry depends on registry RDAP coverage, and the result is `UNKNOWN`
  where registries do not publish expiry dates.
- The SPF and DMARC checks run once per zone, so sites that share a zone
  repeat the same result.
- Tests should use injected DNS lookups (including `LookupTXT`), `httptest`
  RDAP and HTTPS servers, and local TLS servers configured for legacy
  versions, in line with the validation plan in [design.md](../design.md).
- Remains `Proposed` until reviewed and accepted. This ADR includes no code
  changes.
