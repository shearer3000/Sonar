# 0013: Reduce finding statuses to PASS, SKIPPED, NOTICE, WARN, and ERROR

Date: 2026-12-04 (amended 2026-12-08)

Status: Accepted

The accepted INFO amendment below extends the original five-status decision
to six statuses and supersedes its `A Grade` derivation and finding legend.

## Context

Findings originally used five statuses: `PASS`, `NOTICE`, `WARN`, `FAIL`, and
`ERROR`. Since [ADR 0010](0010-overall-status-traffic-light.md) and
[ADR 0012](0012-security-header-pass-notice-status.md), the distinctions
between them narrowed:

- `WARN` and `FAIL` were rendered in the same orange colour and looked the same
  in the report apart from the label.
- `FAIL` was produced by only one check: the `HTTP redirect` finding in
  `healthcheck/check.go` (no redirect to HTTPS, redirect loop, too many
  redirects, invalid or missing `Location`, unsupported scheme, and
  HTTPS-to-HTTP downgrade).
- Despite the shared colour, `WARN` was advisory (`INVESTIGATE`, exit `0`),
  while `FAIL` was blocking (`ACTION REQUIRED`, exit `1`). An orange label could
  therefore mean either outcome, which operators had to memorise.
- The design's original split, "`FAIL` = observed policy failure, `ERROR` =
  check could not execute", no longer held. ADR 0012 already reported a missing
  or disabled HSTS header, an observed policy failure, as `ERROR`. The finding
  detail, not the status, distinguishes the two cases.

Each status should map to a single colour and a single effect on the overall
domain status.

### 2026-12-08 amendment context

After removing `FAIL` and adding `SKIPPED`, two issues remained with the
overall domain status presentation:

- `NOTICE` (yellow) and `WARN` (orange) both mapped to the same advisory
  overall status, even though `WARN` represents higher-priority problems (such
  as certificates or domains expiring within 14 days, legacy TLS, weak keys,
  SPF/DMARC policy errors, and apex/`www` mismatches) that warrant prompt
  action rather than passive investigation.
- Emoji icons (`✅`, `⚠️`, `⛔`) rendered inconsistently across terminals and
  added visual clutter, and coloured text alone was hard to pick out when
  scanning a long report.

## Decision

Remove `FAIL`. Findings use five statuses (`PASS`, `SKIPPED`, `NOTICE`, `WARN`,
and `ERROR`), and domain-level overall statuses use text labels (`A Grade`,
`B Grade`, and `ACTION REQUIRED`) with no emoji icons. When colour is enabled,
each domain grade renders as black text on a padded background of its colour,
while finding statuses keep their coloured text:

| Status | Colour | Meaning | Domain status |
| --- | --- | --- | --- |
| `PASS` | green | Meets the baseline | `A Grade` (green) when every finding is `PASS` or `SKIPPED` |
| `SKIPPED` | grey | Check not applicable or unsupported for the target | `A Grade` (green) when every other finding is `PASS` |
| `NOTICE` | yellow | Advisory; worth reviewing | `B Grade` (yellow) when no finding is `WARN` or `ERROR` |
| `WARN` | orange | Warning; requires action | `ACTION REQUIRED` (red) |
| `ERROR` | red | Required check failed or could not be completed | `ACTION REQUIRED` (red) |

- Every `HTTP redirect` case previously reported as `FAIL` becomes `ERROR`,
  with its existing detail text (for example `(does not redirect to HTTPS)`,
  `(redirect loop)`, `(too many redirects)`, or `(HTTPS downgrade)`). Redirect
  request errors are already `ERROR` and are unchanged.
- Domain-level overall labels replace ADR 0010's emoji traffic lights with
  text labels on coloured backgrounds:
  - `A Grade` (green): every finding is `PASS` or `SKIPPED`.
  - `B Grade` (yellow): at least one finding is `NOTICE`, and none is `WARN` or
    `ERROR`.
  - `ACTION REQUIRED` (red): at least one finding is `WARN` or `ERROR`, or the
    site produced no findings.
- `WARN` now triggers `ACTION REQUIRED` and sets exit code `1` (alongside
  `ERROR`). Only `NOTICE` remains advisory (`B Grade`, exit `0`).
- Remove emoji icons from the CLI legend, site headers, `Finished:` summary
  (which now prints highlighted text counts such as
  `Finished: 3 sites - 1 A Grade - 1 B Grade - 1 ACTION REQUIRED (1.2s)`), and
  `readme.md`. The README legend is plain text because Markdown previews strip
  inline colour styles.
- Domain grades use ANSI black foreground (`30`) with background `42`
  (green), `43` (yellow), or `41` (red), padded with one space on each side.
  Finding statuses are unchanged coloured text. Plain and redirected output
  are unchanged apart from the labels.
- Remove the `Fail` constant from `healthcheck` instead of keeping it as an
  alias, so that no check can emit it.
- The printed legend becomes:
  - `Domain:   A Grade all checks passing  B Grade potential investigation needed  ACTION REQUIRED`
  - `Findings: PASS ok  SKIPPED not applicable  NOTICE advisory  WARN warning  ERROR failed or unavailable`

### Out of scope

- Merging `NOTICE` and `WARN`.
- Per-check severity configuration.

## Consequences

- Each finding status has one colour and one clear domain-status effect:
  green/grey stay `A Grade`, yellow (`NOTICE`) is advisory (`B Grade`, exit
  `0`), and orange (`WARN`) and red (`ERROR`) require action (`ACTION REQUIRED`,
  exit `1`).
- `WARN` findings (certificates or domains expiring within 14 days, legacy TLS,
  weak keys, SPF/DMARC policy problems, and apex/`www` mismatches) now mark a
  site `ACTION REQUIRED` and cause exit code `1`, restoring alertability for
  scheduled runs.
- Removing emoji icons eliminates terminal width and glyph-rendering
  inconsistencies; redirected/plain output remains readable via the explicit
  text labels (`A Grade`, `B Grade`, `ACTION REQUIRED`).
- `ERROR` covers both observed policy failures and checks that could not run.
  The finding detail carries that distinction. This supersedes the design
  guidance to "distinguish an observed policy failure from a check that could
  not execute" by status. The design keeps the distinction in the detail text.
- Scripts that match `FAIL`, `ALL CHECKS PASSING`, `INVESTIGATE`, or emoji
  icons (`✅`, `⚠️`, `⛔`) in the output must be updated.
- Supersedes the `FAIL` references in [ADR 0004](0004-security-headers.md) and
  [ADR 0008](0008-additional-low-cost-diagnostics.md), and supersedes
  [ADR 0010](0010-overall-status-traffic-light.md)'s emoji icons,
  `ALL CHECKS PASSING`/`INVESTIGATE` labels, and `WARN`-is-advisory rule.
- Implementation: remove `Fail` from `healthcheck/check.go`, make
  `checkRedirect` default to `Error`, and update `Overall` constants (`AGrade`,
  `BGrade`, `ActionRequired`) and `Result.Overall()` so `Pass`/`Skipped` ->
  `A Grade`, `Notice` -> `B Grade`, and `Warn`/`Error` -> `ACTION REQUIRED`.
  Update the CLI legend, `formatOverall`, `formatStatus`, and `Finished:`
  summary in `cmd/sonar/main.go` to remove emoji icons and render domain
  grades as black text on coloured backgrounds. Update tests in `healthcheck/check_test.go` and
  `cmd/sonar/main_test.go`, [design.md](../design.md), and `readme.md`.

## Amendment: add a neutral INFO status

Date: 2026-12-08

Status: Accepted; extends the original decision above with a neutral `INFO`
status.

### Context

The accepted apex/`www` amendment in
[ADR 0008](0008-additional-low-cost-diagnostics.md#amendment-informational-cross-host-apexwww-redirects)
needs a status for an observation that is neither a baseline pass nor a warning
or advisory requiring investigation. A redirect to a different hostname does
not, on its own, establish a problem.

### Decision

- Add the typed `Info Status = "INFO"` constant alongside the existing
  finding statuses. Findings use six statuses: `PASS`, `SKIPPED`,
  `INFO`, `NOTICE`, `WARN`, and `ERROR`. Do not replace or reclassify other
  existing findings.
- `INFO` means an informational observation with no implied action. Render
  the status label in white text (ANSI foreground `37`) when colour is
  enabled, with the normal reset afterwards. Plain, redirected, and
  `NO_COLOR` output uses the literal `INFO` without escape sequences.
- `INFO`, like `PASS` and `SKIPPED`, does not degrade the overall grade:
  - `A Grade`: every finding is `PASS`, `SKIPPED`, or `INFO`.
  - `B Grade`: at least one finding is `NOTICE`, and none is `WARN` or `ERROR`.
  - `ACTION REQUIRED`: any finding is `WARN` or `ERROR`, or no findings were
    produced.
  - Preserve the existing fail-closed handling of unknown status values.
- `Result.Passed()` and exit codes retain their grade-based behaviour:
  `INFO` alone does not fail a site or scheduled run. Existing `NOTICE`,
  `WARN`, and `ERROR` findings still determine the grade and exit code as
  before, regardless of the presence or ordering of `INFO`.
- Add `INFO informational` to the finding legend, between `SKIPPED` and
  `NOTICE`:

  ```text
  Findings: PASS ok  SKIPPED not applicable  INFO informational  NOTICE advisory  WARN warning  ERROR failed or unavailable
  ```

- Keep domain-grade labels, colours, summary counts, and the domain legend
  unchanged. `A Grade` continues to mean no action or investigation is needed;
  neutral informational findings do not assert that a baseline was verified.

### Consequences and validation

- This extends the original five-status model without weakening actual
  warning or error handling. Existing parsers must allow the new `INFO` value.
- Update `Status` and `Result.Overall()` in
  [healthcheck/check.go](../../healthcheck/check.go), the apex/`www` branch in
  [healthcheck/diagnostics.go](../../healthcheck/diagnostics.go), and
  `formatStatus` and `printLegend` in
  [cmd/sonar/main.go](../../cmd/sonar/main.go).
- Extend existing tests to cover `INFO` alone and mixed with `PASS`/`SKIPPED`
  yielding `A Grade`, `INFO` with `NOTICE` yielding `B Grade`, and `INFO` with
  `WARN`/`ERROR` still yielding `ACTION REQUIRED`, in either order. Retain
  no-findings and unknown-status safeguards, and verify exit codes.
- Verify the exact white ANSI status rendering and updated legend, plus
  escape-free plain/redirected/`NO_COLOR` output. Run the focused existing
  healthcheck and CLI tests during implementation.
- Update the status model, grading rules, example legend, colour descriptions,
  and exit behaviour in [design.md](../design.md), and the legend in
  [readme.md](../../readme.md).
