package main

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/term"
)

func terminalSpinnerFrames(out *os.File) string {
	terminal := os.Getenv("TERM")
	if terminal == "dumb" || !term.IsTerminal(int(out.Fd())) {
		return ""
	}

	const braille = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
	if runtime.GOOS == "windows" {
		if os.Getenv("WT_SESSION") != "" || os.Getenv("TERM_PROGRAM") == "vscode" {
			return braille
		}
	} else if terminal != "linux" {
		for _, key := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
			if locale := os.Getenv(key); locale != "" {
				locale = strings.ToLower(locale)
				if strings.Contains(locale, "utf-8") || strings.Contains(locale, "utf8") {
					return braille
				}
				break
			}
		}
	}
	return `|/-\`
}

func startSpinner(ctx context.Context, out io.Writer, frames string) func() error {
	if frames == "" {
		return func() error { return nil }
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		glyphs := []rune(frames)
		next := 0
		drawn := false
		var err error
	loop:
		for {
			select {
			case <-stop:
				break loop
			case <-ctx.Done():
				break loop
			case <-ticker.C:
				drawn = true
				if _, err = io.WriteString(out, "\r"+string(glyphs[next])); err != nil {
					break loop
				}
				next = (next + 1) % len(glyphs)
			}
		}
		if drawn {
			// Erase the one-cell frame without ANSI support or adding a line.
			_, clearErr := io.WriteString(out, "\r \r")
			err = errors.Join(err, clearErr)
		}
		done <- err
	}()
	return func() error {
		close(stop)
		return <-done
	}
}
