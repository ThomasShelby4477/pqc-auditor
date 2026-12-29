package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"time"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const usage = "Usage: pqc-audit scan [options] | pqc-audit version | pqc-audit --version"

func buildVersion() string {
	if version == "dev" {
		// Versioned go install records the module version in Go build info.
		if info, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(info.Main.Version, "v") {
			return strings.TrimPrefix(info.Main.Version, "v")
		}
	}
	return version
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, time.Now())
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, now time.Time) int {
	if len(args) == 1 {
		switch args[0] {
		case "-h", "--help":
			fmt.Fprintln(stdout, usage)
			return 0
		case "version", "--version":
			fmt.Fprintf(stdout, "pqc-audit %s (commit %s, built %s)\n", buildVersion(), commit, date)
			return 0
		}
	}
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	opts, help, err := parseScan(args[1:], stderr)
	if help {
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return scan(ctx, opts, stdout, stderr, now)
}
