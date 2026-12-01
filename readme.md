# Beacon

```
██████████████████████
██                  ██
██  ██████████████  ██
██  ██          ██  ██
██  ██    ██    ██  ██
██  ██   ████   ██  ██
██  ██   ████   ██  ██
██      ██████      ██
        ██████
       ████████
       ████████
```

Internal Go website diagnostics: public IPs, verified HTTPS, HSTS, CSP, and
HTTP-to-HTTPS redirects. No third-party dependencies.

## CLI user guide

Run these commands from the repository root with Go installed.

| Command | Purpose |
| --- | --- |
| `go run .\cmd\beacon` | Check all hardwired sites (initially `www.terabyte.co.nz`). |
| `go run .\cmd\beacon --site example.com` | Check one hostname instead. |
| `go run .\cmd\beacon --help` | Show available flags. |
| `go build -o beacon.exe .\cmd\beacon` | Build a standalone CLI; run it with `.\beacon.exe`. |
| `go test ./...` | Run the automated tests. |

Results stream site by site. Unknown origin addresses are informational; public
addresses may belong to a CDN or proxy. HSTS and HTTP redirects are checked
separately. HTTP requests time out after 10 seconds, sites after 30 seconds, and
the whole run after five minutes. Press Ctrl+C to cancel.

Status legend (printed at the top of terminal output; redirected output stays
plain, or set `NO_COLOR=1` to disable colour):

🟢 **PASS** ok &nbsp;&nbsp; 🟠 **WARN** warning &nbsp;&nbsp; 🟠 **FAIL** policy failed &nbsp;&nbsp; 🔴 **ERROR** error or missing

The CLI exits with `0` when required checks pass, `1` for failed/errored site
checks, or `2` for invalid invocation or an incomplete/failed run. `go run` may
wrap nonzero exit codes; use the built executable when scripting.

See the [design](docs/design.md), accepted ADRs ([0001](docs/adr/0001-initial-cli.md), [0002](docs/adr/0002-csp-check.md)), and
[out-of-scope future plans](docs/future-plans.md).