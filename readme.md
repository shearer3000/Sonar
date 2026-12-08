# Sonar

```
        ███▄
   ██▄  █████▄
█▄ ███▄ ██████
█▀ ███▀ ██████
   ██▀  █████▀
        ███▀
```

Internal Go website diagnostics: public IPs, verified HTTPS, TLS details, HTTP
version (HTTP/2 and advertised HTTP/3), HSTS, CSP, and HTTP-to-HTTPS redirects.

Sonar identifies its requests with this HTTP header:

```http
User-Agent: Sonar/0.1
```

## CLI user guide

Run these commands from the repository root with Go installed.

| Command | Purpose |
| --- | --- |
| `go run .\cmd\sonar` | Check all configured sites. |
| `go run .\cmd\sonar --site example.com` | Check one hostname instead. |
| `go run .\cmd\sonar --domain-expiry` | Also check domain registration expiry via RDAP (opt-in). |
| `go run .\cmd\sonar --help` | Show available flags. |

Default sites are listed in [config/targets.json](config/targets.json), embedded
at compile time. Rebuild the CLI after changing the list.

## Legend

printed at the top of terminal output; redirected output stays plain,
or set `NO_COLOR=1` to disable colour

Domain: 
**A Grade** all checks passing &nbsp;&nbsp; 
**B Grade** potential investigation needed &nbsp;&nbsp; 
**ACTION REQUIRED**

Findings: 
**PASS** ok &nbsp; 
**SKIPPED** not applicable &nbsp; 
**INFO** informational &nbsp;
**NOTICE** advisory &nbsp; 
**WARN** warning &nbsp; 
**ERROR** failed or unavailable


## Findings

Checklist comprises of the following:
```
DNS Authority
Domain expiry (only with --domain-expiry)
Public IPs
Response time
Passive Edge/WAF detection
HTTP redirect
HTTPS
Issuer
TLS
Legacy TLS
HTTP version
HSTS
CSP
X-Frame-Options
X-XSS-Protection
X-Content-Type-Options
Referrer-Policy
Permissions-Policy
X-Powered-By
SPF
DMARC
Apex/www
Origin IP (only when specified)
```