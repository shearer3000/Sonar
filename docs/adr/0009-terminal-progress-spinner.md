# 0009: Single-cell terminal progress spinner

Date: 2026-12-02

Status: Accepted

## Context

Sonar prints each site report when its checks finish. A slow check can leave
the terminal unchanged long enough to make an active run look stuck. The CLI
should indicate that it is still working without adding permanent progress
lines or turning the report into an interactive UI.

## Decision

Add a single, uncoloured spinner on its own temporary line below the existing
output. Cycle through Braille glyphs such as `⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏`,
overwriting the same terminal cell about every 100 ms. Only one frame is
visible at a time. The animation signals activity, not percentage complete.

- Animate only while checking a site. Clear the spinner before printing the
  site's complete report, then resume while checking the next site.
- Stop and clear the spinner before the final summary, cancellation or
  timeout messages, or any early exit after the animation starts. Help and
  argument errors never start it.
- Enable animation only when stdout is a terminal that supports in-place
  updates and `TERM` is not `dumb`. Use ASCII frames (`|`, `/`, `-`, `\`)
  when in-place updates are supported but Braille rendering is uncertain.
  If in-place updates cannot be confirmed, omit the spinner. Redirected and
  piped stdout must retain the existing output byte for byte, with no
  spinner frames or cursor-control bytes. `NO_COLOR` still disables colour
  but does not disable this uncoloured animation.
- Keep the spinner in the CLI renderer. Serialize frame writes, cleanup,
  and report writes so a frame cannot overwrite or split a report. Keep
  checks, site ordering, diagnostics, summaries, and exit codes unchanged.
- Use `golang.org/x/term` to distinguish a terminal from other character
  devices, pipes, and files. Use carriage returns to redraw and clear the
  cell without ANSI escape sequences. Wait for the first tick before
  drawing so quick checks do not flash a spinner.

New progress flags, per-check progress, parallel execution, and a full-screen
terminal UI are out of scope.

## Consequences

- Interactive users get a visible sign that a slow check is still running.
  Redirected reports, logs, and scheduled runs remain unchanged.
- Terminal capability detection and cleanup add CLI complexity. If the
  terminal cannot be confidently animated, the existing static output is
  preferable to stray control characters.
- Implementation should verify identical non-terminal output and exit
  codes, frame and report ordering, and cleanup on completion, cancellation,
  timeout, and report-write failure. Smoke-test Braille rendering and the
  ASCII fallback on Windows Terminal and a Unix-like terminal.
