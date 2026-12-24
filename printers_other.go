//go:build !windows && !darwin

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

/*
Other platforms (Linux and friends)
───────────────────────────────────

Not a shipped target — Sally's users are on Windows and macOS. This file exists
so the agent still builds and its tests still run on a Linux CI box, and it uses
CUPS exactly as macOS does, so a developer on Linux gets a working agent for
free rather than a compile error. Labels are the exception: they are not offered
here (labelMediaOS), so Sally prints them through the browser.
*/

const commandTimeout = 60 * time.Second

func isWindows() bool { return false }

func hidden(cmd *exec.Cmd) *exec.Cmd { return cmd }

func listPrintersOS() ([]Printer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, "lpstat", "-e").Output()
	if err != nil {
		return nil, fmt.Errorf("listing printers: %w", err)
	}

	def := ""
	if dout, derr := exec.CommandContext(ctx, "lpstat", "-d").Output(); derr == nil {
		if _, after, found := strings.Cut(string(dout), ":"); found {
			def = strings.TrimSpace(after)
		}
	}

	var list []Printer
	for _, line := range strings.Split(string(out), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		list = append(list, Printer{Name: name, IsDefault: name == def})
	}
	return list, nil
}

// canPrintOS reports whether this machine can spool a PDF. CUPS takes PDF
// natively, so the only question is whether lp is on the box at all.
func canPrintOS(_ *Config) bool {
	_, err := exec.LookPath("lp")
	return err == nil
}

func printPDFOS(_ *Config, job printJob) error {
	// The handler refuses label jobs here first (labelMediaOS); this is the
	// second line, so a label job can never print as an ordinary one.
	if job.opts.isLabel() {
		return errNoLabelMedia
	}
	if out, err := spoolerRun(job.timeout, "lp", lpArgs(job)...); err != nil {
		return fmt.Errorf("lp failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// labelMediaOS is false here. Linux is not a shipped target, and its CUPS
// filters (cups-filters' pdftopdf, not macOS's) have not been checked with
// lpArgs's options on a label printer, so Sally keeps labels in the browser.
func labelMediaOS(_ *Config) bool { return false }

// labelNote says, for the status page, how labels reach the printer here.
func labelNote(_ *Config) string {
	return "Labels print through your browser's print dialog: Sally Desktop prints labels itself only on Windows and macOS."
}

func copiesNote() string {
	return "Copies are passed to CUPS."
}
