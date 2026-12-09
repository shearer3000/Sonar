# 0010: Overall site status traffic light

Date: 2026-12-03 (amended 2026-12-09)

Status: Accepted

## Context

Each site report header currently shows `PASS` or `FAIL`, reusing the
finding-level statuses. That collapses three different situations into two:

- A site with only `PASS` findings and a site with advisory `NOTICE`
  findings (for example, certificate expiry within 30 days, slow response,
  or missing SPF/DMARC) both show `PASS`, hiding items worth a look.
- Reusing finding labels for the site header makes it unclear whether
  `PASS` or `FAIL` describes one check or the whole site.

With approximately 30 sites, operators scan the headers to decide where to
spend time. The header should answer "what do I need to do?" rather than
repeat a finding status.

## Decision

Replace the site header status with a distinct overall traffic light. It
uses its own vocabulary and does not reuse `PASS`, `NOTICE`, `WARN`,
`FAIL`, or `ERROR`.

| Light | Label | Meaning | Derived when |
| --- | --- | --- | --- |
| ✅ | `ALL CHECKS PASSING` | No action needed | Every finding is `PASS` |
| ⚠️ | `INVESTIGATE` | Potential investigation needed | At least one finding is `NOTICE` or `WARN`, and none is `FAIL` or `ERROR` |
| ⛔ | `ACTION REQUIRED` | Action required | Any finding is `FAIL` or `ERROR`, or the site produced no findings |

- Derive the overall status in the `healthcheck` package as a typed value
  on `Result` (for example `Result.Overall()`), so it is reusable without
  parsing CLI output. `Result.Passed()` is true for ✅ and ⚠️ sites, so
  `WARN`, like `NOTICE`, no longer fails a site.
- Always print the emoji followed by its text label, for example
  `www.example.com  ⚠️ INVESTIGATE`. Do not rely on the emoji or colour
  alone. Colour, when enabled, follows the light: green, yellow, red.
- Finding-level statuses and their colours are unchanged.
- Add the overall lights to the printed legend, separate from the finding
  legend.
- Report the final summary by light, for example
  `Finished: 3 sites - 1 ✅ - 1 ⚠️ - 1 ⛔ (1.2s)`.
- Exit codes follow the lights: `0` when every site is ✅ or ⚠️, `1` when
  any site is ⛔, and `2` for invocation or run-level failures. ⚠️ sites
  are advisory and never fail a scheduled run.
- Emit the same text for terminals, pipes, and redirected output. Output
  is UTF-8; no ASCII fallback is added.

Finding-level classification is unchanged: checks still emit the same
`PASS`, `NOTICE`, `WARN`, `FAIL`, and `ERROR` values. Per-check severity
configuration is out of scope.

## Consequences

- Operators can distinguish clean sites from sites with advisory findings
  at a glance, and the header vocabulary no longer overlaps finding
  statuses.
- `WARN` findings no longer fail a site or set exit code `1`. This
  supersedes the "`WARN` fails the site" behaviour in
  [ADR 0004](0004-security-headers.md),
  [ADR 0006](0006-certificate-expiry-warning.md),
  [ADR 0007](0007-tls-connection-diagnostics.md), and
  [ADR 0008](0008-additional-low-cost-diagnostics.md). Weak or deprecated
  security headers, `X-Powered-By`, certificates or domains expiring within
  14 days, legacy TLS versions, weak keys, SPF/DMARC policy problems, and
  apex/`www` HTTPS or redirect mismatches now produce ⚠️ and exit `0`.
  Scheduled runs that relied on exit code `1` to alert on these must
  inspect the report instead.
- Scripts that parse the `PASS`/`FAIL` site header or the
  `passed`/`failed` summary text must be updated.
- `⚠️` is `U+26A0` followed by variation selector `U+FE0F`, and emoji
  display width varies between terminals. Header alignment must not depend
  on the emoji's rendered width, so the label follows the emoji with a
  single space.
- Legacy consoles without emoji support may show replacement glyphs; the
  text label keeps the report readable.
- Update [design.md](../design.md) (progressive report
  example, labels, summary, exit behaviour, and the `WARN` "fails the site"
  wording) and the CLI tests. Implementation should verify the derivation
  for each light, including a site with no findings, that a `WARN`-only
  site exits `0`, and the coloured and uncoloured output.

## Amendment: readable finished-summary layout

Date: 2026-12-09

Status: Accepted; supersedes the single-line finished-summary layout above
and in [ADR 0013](0013-remove-fail-status.md).

### Context

The compact finished summary puts counts before their status labels and
combines every status on one line, making the totals harder to scan.

### Decision

- Keep the total site count and elapsed time on the `Finished:` line.
- Put each overall status before its count, with one status/count pair per
  line, in the existing grade order. Include statuses whose count is zero.
- Preserve the labels and grade colours defined in ADR 0013. Apply the same
  multiline layout to coloured and plain output.

```text
Finished: 3 sites (1.2s)
  A Grade: 1
  B Grade: 1
  ACTION REQUIRED: 1
```

### Consequences and validation

- The summary uses more vertical space but makes each status total easier
  to read. Grading, counts, completion semantics, and exit codes are unchanged.
- Scripts parsing the compact summary must accommodate the multiline layout.
- During implementation, update the CLI summary and its existing tests to
  verify label-before-count ordering, separate lines, zero counts, elapsed
  time, and coloured and escape-free plain output.
