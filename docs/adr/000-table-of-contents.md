# Architectural Decision Records

| ADR | Title | Status |
| --- | --- | --- |
| 0001 | [Initial Go CLI proof of concept](0001-initial-cli.md) | 🟢 accepted |
| 0002 | [Content-Security-Policy (CSP) presence check](0002-csp-check.md) | 🟢 accepted |
| 0003 | [Authoritative DNS nameserver lookup](0003-dns-authority-lookup.md) | 🟢 accepted |
| 0004 | [Dedicated security headers module and expanded header checks](0004-security-headers.md) | 🟢 accepted |
| 0005 | [Extended security header checks (disclosure, cookies, CORS, cross-origin, and CSP hygiene)](0005-extended-security-headers.md) | 🟡 proposed |
| 0006 | [Certificate expiry warnings](0006-certificate-expiry-warning.md) | 🟢 accepted |
| 0007 | [TLS connection diagnostics from the existing HTTPS response](0007-tls-connection-diagnostics.md) | 🟢 accepted |
| 0008 | [Additional low-cost diagnostics (domain expiry, legacy TLS, email authentication, apex/www consistency)](0008-additional-low-cost-diagnostics.md) | 🟢 accepted |
| 0009 | [Single-cell terminal progress spinner](0009-terminal-progress-spinner.md) | 🟢 accepted |
| 0010 | [Overall site status traffic light](0010-overall-status-traffic-light.md) | 🟢 accepted |
| 0011 | [Show origin IP only when configured](0011-hide-unknown-origin-ip.md) | 🟢 accepted |
| 0012 | [Security header findings use PASS or NOTICE, except missing or disabled HSTS](0012-security-header-pass-notice-status.md) | 🟢 accepted |
| 0013 | [Reduce finding statuses to PASS, SKIPPED, NOTICE, WARN, and ERROR](0013-remove-fail-status.md) | 🟢 accepted |
| 0014 | [HTTP protocol version check (HTTP/2 and HTTP/3)](0014-http-version-check.md) | 🟢 accepted |
| 0015 | [Passive Edge/WAF detection](0015-passive-waf-edge-detection.md) | 🟢 accepted |
| 0016 | [Separate certificate issuer finding](0016-certificate-issuer-finding.md) | 🟢 accepted |
| 0017 | [Opt-in `--domain-expiry` flag with RDAP rate-limit backoff](0017-opt-in-domain-expiry.md) | 🟢 accepted |
