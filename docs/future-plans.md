# Sonar future plans

Status: Deferred; outside the initial scope.

This document collects ideas and follow-up work, not implementation commitments.
The initial specification is in [design.md](design.md). Items here require
separate approval before implementation. Technology candidates and RFD proposals
remain unapproved until recorded in an accepted ADR.

## Scheduled HTML report

A later command could generate a self-contained static report:

```text
sonar --format html --output report.html
```

An external scheduler, such as cron, would run Sonar and make the output
available to the team. Scheduling and hosting the report would remain external
responsibilities.

The report should provide:

- A summary table with failing sites first.
- Expandable per-site diagnostics.
- Clearly visible run timestamps and completion state.
- Explicit failed checks, check errors, and incomplete-run warnings.

Scheduled-run safeguards:

- Apply per-request and overall run time limits.
- Continue checking other sites when an individual site fails.
- Publish findings even when site health checks fail, while returning the
  appropriate nonzero exit code.
- Render to a temporary file and atomically replace the previous report only
  when the new file is ready, so readers never see a partially written page.
- Surface report-generation and publication failures separately from website
  health failures. Preserve the previous report if replacement cannot complete.
- Make report age obvious so an old successful report cannot be mistaken for
  current results.

A completed run can contain failed checks or errors. Completion means all
planned site checks finished; cancellation or an overall timeout must be
represented as an incomplete run, not a successful one.

No database, result history, or web application is required for this workflow.
This follow-up should include tests for HTML rendering and safe report
replacement.

## Additional diagnostics

- Direct origin connectivity and comparison with public-facing responses,
  preserving the target hostname for TLS validation.
- DNS delegation, glue record, and nameserver consistency checks (beyond the
  informational authoritative NS identification in
  [ADR 0003](adr/0003-dns-authority-lookup.md)).
- CSP directive validation and other HTTP security headers.
- Checking that an advertised HTTP/3 (`h3`) endpoint actually works (see
  [ADR 0014](adr/0014-http-version-check.md)). Options include a QUIC
  connection test using `golang.org/x/net/quic`, an HTTP/3 request using
  `quic-go`, or a DNS `HTTPS` (type 65) record lookup. Each needs a new
  dependency and UDP access. Outbound UDP 443 is often blocked, so a failure
  should be advisory only.

## Configuration

Replace or supplement the hardwired target list with external configuration.
The configuration format and loading behaviour remain undecided.

## Additional interfaces and output

- A persistent interactive CLI for selecting sites, navigating findings, and
  rerunning checks.
- A compact terminal summary table.
- Machine-readable output, such as JSON.
- A web application consuming the reusable checking package directly rather
  than invoking the CLI or parsing its text output.

These interfaces should reuse the same checks and structured results. They do
not require additional renderers or UI infrastructure in the initial release.
