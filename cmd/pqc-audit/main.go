package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, time.Now())
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, now time.Time) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, "Usage: pqc-audit scan [options]")
		return 0
	}
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprintln(stderr, "Usage: pqc-audit scan [options]")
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
