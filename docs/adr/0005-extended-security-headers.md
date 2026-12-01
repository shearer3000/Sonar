# 0005: Extended security header checks (disclosure, cookies, CORS, cross-origin, and CSP hygiene)

Date: 2026-12-02

Status: Proposed

## Context

[ADR 0004](0004-security-headers.md) extracted HTTP security-header evaluation
into `healthcheck/securityheaders.go` and established baseline checks for HSTS,
CSP presence, `X-Frame-Options`, `X-XSS-Protection`, `X-Content-Type-Options`,
`Referrer-Policy`, `Permissions-Policy`, and `X-Powered-By`.

Several additional high-value HTTP response checks can be evaluated on the same
non-redirected HTTPS response with no extra network requests, alongside
refinements that align existing checks with modern OWASP guidance.

## Decision

Extend `healthcheck/securityheaders.go` using the same `PASS` (green) / `WARN`
(orange) / `ERROR` (red) model established in [ADR 0004](0004-security-headers.md):

### 1. Server and framework disclosure headers

- **`X-AspNet-Version` and `X-AspNetMvc-Version`**:
  - `PASS` (green): both headers are absent.
  - `WARN` (orange): either header is present (detail displays the exposed
    version and advises removal).
- **`Server`**:
  - `PASS` (green): header is absent, or contains only a generic product/CDN
    label without version numbers (for example `cloudflare`).
  - `WARN` (orange): header exposes version information (for example
    `Microsoft-IIS/10.0`, `nginx/1.24.0`, `Apache/2.4.57`).

### 2. Cookie security attributes (`Set-Cookie`)

- Evaluated only when the HTTPS response includes one or more `Set-Cookie`
  headers (if no cookies are set, report `PASS` with detail `no cookies set`,
  or omit as not applicable — to be confirmed on acceptance).
- For each cookie:
  - `PASS` (green): includes `Secure`, `HttpOnly`, and a valid `SameSite`
    (`Lax` or `Strict`, or `None` paired with `Secure`).
  - `WARN` (orange): missing `HttpOnly` or `SameSite`, or `SameSite=None`
    without `Secure`.
  - `ERROR` (red): missing `Secure` on an HTTPS response.

### 3. CORS misconfiguration check

- Evaluated when `Access-Control-Allow-Origin` is present:
  - `PASS` (green): header absent, or present without unsafe credential
    combinations.
  - `ERROR` (red): `Access-Control-Allow-Origin: *` combined with
    `Access-Control-Allow-Credentials: true`.

### 4. Cross-origin isolation policies (optional / advisory)

- **`Cross-Origin-Opener-Policy`**: `PASS` for `same-origin` or
  `same-origin-allow-popups`; `WARN` for weaker or missing values.
- **`Cross-Origin-Resource-Policy`**: `PASS` for `same-origin` or `same-site`;
  `WARN` for `cross-origin` or missing values.
- Leave `Cross-Origin-Embedder-Policy` out of required checks because enabling
  it can break third-party scripts and embeds unless those origins opt in.

### 5. Refinements to existing ADR 0004 checks

- **Lightweight CSP hygiene**: without building a full CSP parser, downgrade an
  enforced `Content-Security-Policy` from `PASS` to `WARN` when `script-src`
  (or `default-src` when `script-src` is absent) contains `'unsafe-inline'`,
  `'unsafe-eval'`, or bare `*`.
- **`X-XSS-Protection` with modern CSP**: allow `X-XSS-Protection: 0` to
  `PASS` when an enforced `Content-Security-Policy` is present, reflecting
  current OWASP guidance for modern browsers that removed legacy XSS auditors.
- **Clickjacking via CSP `frame-ancestors`**: allow an enforced CSP containing
  a restrictive `frame-ancestors` directive (`'none'` or `'self'`) to satisfy
  clickjacking protection even when `X-Frame-Options` is omitted.

## Consequences

- Broadens Sonar's security coverage to catch version disclosure, insecure
  cookies, dangerous CORS combinations, and ineffective CSP policies with zero
  extra HTTP requests and no third-party dependencies.
- Keeps cross-origin and CSP refinements isolated inside
  `healthcheck/securityheaders.go` so individual rules can be accepted or
  deferred independently before implementation.
- Remains `Proposed` until reviewed and accepted; no code changes are included
  with this ADR.
