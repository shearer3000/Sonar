# 0008: Additional low-cost diagnostics (domain expiry, legacy TLS, email authentication, apex/www consistency)

Date: 2026-12-02 (amended 2026-12-08)

Status: Accepted

The accepted INFO amendment below supersedes the cross-host redirect
classification in section 4.

## Context

Several common, actionable website problems are not covered by the current
checks or by proposed ADRs [0005](0005-extended-security-headers.md) and
[0007](0007-tls-connection-diagnostics.md):

- a domain registration lapsing;
- a server still accepting obsolete TLS versions;
- a domain that can be spoofed in email;
- the apex or `www` counterpart of a site being broken or inconsistent.

Each needs at most one or two extra network requests or DNS lookups per site.
Each can be implemented with the Go standard library, reusing the existing RDAP
client, DNS authority zone discovery, and redirect-following logic.

## Decision

Add the four checks below. They use the existing `PASS` / `NOTICE` / `WARN` /
`FAIL` / `ERROR` statuses and run within the existing per-site context and
timeouts.

### 1. Domain registration expiry (RDAP)

- Query RDAP for the registrable domain of the zone found by the DNS
  authority lookup ([ADR 0003](0003-dns-authority-lookup.md)), so delegated
  subdomains still look up the registered domain. Read the
  `events[].eventDate` entry whose `eventAction` is `expiration`.
- Fetch the zone's RDAP record once per site when a zone is found, even for
  known DNS providers. When the static NS suffix table has no match, reuse
  the owner from that response as the provider fallback; this replaces the
  nameserver-domain RDAP lookup in ADR 0003.
- Use the same thresholds as certificate expiry
  ([ADR 0006](0006-certificate-expiry-warning.md)):
  - `PASS` (green): more than 30 days remaining.
  - `NOTICE` (yellow, advisory): 30 days or less.
  - `WARN` (orange; fails the site): 14 days or less, or already expired.
- When a TLD has no IANA RDAP service (for example `.nz`, whose WHOIS also
  omits expiry dates), `rdap.org` returns HTTP 404 with a "No RDAP service"
  title. Report `SKIPPED` with a clear message naming the TLD (for example
  `SKIPPED - expiry lookup not available for .nz domains (no registry RDAP service)`),
  which does not degrade the site traffic light to `INVESTIGATE`.
- When a registry has RDAP but does not publish an expiration event, or when
  the lookup fails or times out, report `NOTICE` with an `UNKNOWN` detail —
  surfacing the RFC 9083 error `title` when present — so the site does not fail.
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
- `ERROR` (red): the TCP connection fails, the probe times out, or certificate
  verification fails.
- This probe applies only to the hostname being checked. It does not follow
  redirects.

### 3. Email authentication (SPF and DMARC)

- Look up TXT records with `net.Resolver.LookupTXT` for the zone found by the
  DNS authority lookup and for `_dmarc.<zone>`.
- SPF (the zone record starting with `v=spf1`):
  - `PASS` (green): exactly one record, ending in `-all` or `~all`.
  - `NOTICE` (yellow, advisory): the record is missing.
  - `WARN` (orange): there are multiple records (an SPF permanent error), or
    the record does not end in `-all` or `~all`.
- DMARC (the `_dmarc.<zone>` record starting with `v=DMARC1`):
  - `PASS` (green): `p=quarantine` or `p=reject`.
  - `NOTICE` (yellow, advisory): the record is missing, or `p=none`
    (monitoring only).
  - `WARN` (orange): there are multiple records or `p` is missing, invalid,
    or duplicated.
- Report SPF and DMARC as separate findings (`SPF` and `DMARC`).
- A DNS lookup failure other than "not found" is reported as `ERROR`.
  If no authority zone was found, both findings are `NOTICE` with `UNKNOWN`
  details instead.
- Domains that send no email should still publish `v=spf1 -all` and a DMARC
  `p=reject` policy to prevent spoofing. Sonar does not treat them
  differently.

### 4. Apex and `www` consistency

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
- `ERROR` (red): the counterpart DNS lookup failed for a reason other than
  "not found".
- `WARN` (orange): the counterpart resolves but cannot be reached over
  verified HTTPS, does not redirect HTTP to HTTPS, or redirects to an
  unrelated host.
- Report this as a single `Apex/www` finding. The detail names the counterpart
  and summarises the problem.

## Consequences

- Catches several common, high-impact problems: lapsed domains, legacy TLS,
  spoofable email domains, and a broken apex or `www` counterpart. This costs a
  few extra lookups or requests per site and adds no third-party dependencies.
- Increases per-site network activity: one zone RDAP lookup, a TLS probe,
  two TXT lookups, and for apex/`www` targets a counterpart DNS lookup,
  HTTPS request, and bounded redirect check. All stay within the existing
  per-site timeout.
- The legacy TLS probe can miss servers that accept TLS 1.0/1.1 only with
  cipher suites Go does not implement. The `PASS` detail must make this
  limitation clear.
- Domain expiry depends on registry RDAP coverage, and the result is `UNKNOWN`
  where registries do not publish expiry dates.
- The SPF and DMARC checks use the zone name, so separately checked sites
  that share a zone repeat those lookups.
- Tests should use injected DNS lookups (including `LookupTXT`), `httptest`
  RDAP and HTTPS servers, and local TLS servers configured for legacy
  versions, in line with the validation plan in [design.md](../design.md).

## Amendment: informational cross-host apex/www redirects

Date: 2026-12-08

Status: Accepted; supersedes the cross-host destination `WARN` rule in
section 4 above.

### Context

A counterpart can intentionally redirect to a different hostname, for example
`furneaux.co.nz` redirecting to `www.marlboroughtourcompany.co.nz`. A hostname
comparison cannot establish whether the destination is organisationally
unrelated or whether the redirect needs fixing. Reporting this alone as
`WARN` incorrectly marks the site `ACTION REQUIRED`.

### Decision

- Replace only the cross-host destination `WARN` in section 4 with `INFO`
  (white text), as defined by the accepted amendment to
  [ADR 0013](0013-remove-fail-status.md#amendment-add-a-neutral-info-status).
- Emit `INFO` only after the counterpart resolves, its HTTPS request succeeds
  with normal certificate validation, and its HTTP redirect check succeeds,
  ending on HTTPS at neither the target nor its apex/`www` counterpart.
- Use neutral detail text, `<counterpart> redirects to <destination-host>`,
  instead of describing the destination as an "unrelated host". For example:

  ```text
  Apex/www                   INFO - furneaux.co.nz redirects to www.marlboroughtourcompany.co.nz
  ```

- Keep all other classifications unchanged: destinations at the target or
  counterpart remain `PASS`; a counterpart that does not resolve remains
  `NOTICE`; other DNS lookup failures remain `ERROR`; verified HTTPS failures
  and unsuccessful HTTP-to-HTTPS checks remain `WARN`, including loops,
  excessive redirects, and HTTPS-to-HTTP downgrades.
- Keep the existing hostname comparison, requests, validation, and timeouts.
  Do not infer common ownership or add destination allowlists.

### Consequences and validation

- An otherwise healthy site is not downgraded or given exit code `1` solely
  because the counterpart redirects to a different hostname. The destination
  remains visible without claiming it is correct or belongs to the same owner.
- Update the existing apex/`www` tests to verify `INFO` and
  neutral wording for a different destination, in both apex-to-`www` and
  `www`-to-apex target directions. Preserve coverage for same-pair `PASS`,
  DNS failures, certificate failures, and unsuccessful redirects so genuine
  problems cannot be hidden behind `INFO`.
- Update the Additional diagnostics section of [design.md](../design.md)
  to describe the informational redirect classification.
