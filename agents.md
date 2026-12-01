# Project guidance

Beacon is an internal Go website diagnostics CLI. Initial checks cover public IPs, HTTPS, HSTS, and HTTP-to-HTTPS redirects,
with progressive per-site terminal reports.

## Required context

Read [docs/design.md](docs/design.md) before planning or implementing changes.
It defines the initial scope; deferred ideas are not currently in scope.

## Architectural decision records

Record accepted architectural, platform, and content-model decisions as individual
numbered Markdown files in [docs/adr](docs/adr/), named `NNNN-short-title.md`.
Include date, status, context, decision, and consequences.

Technology candidates and RFD proposals remain unapproved until recorded in an
accepted ADR.