package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/ThomasShelby4477/pqc-auditor/internal/policy"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

type options struct {
	path, cbom, sarif, failOn, chromeRoots string
	tls, ssh, asa                          []string
	mosca                                  *contracts.MoscaInput
}

func parseScan(args []string, stderr io.Writer) (options, bool, error) {
	var opts options
	flags := flag.NewFlagSet("pqc-audit scan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.path, "path", "", "artifact file or directory")
	flags.StringVar(&opts.cbom, "cbom", "", "CycloneDX 1.7 report file")
	flags.StringVar(&opts.sarif, "sarif", "", "SARIF 2.1.0 report file")
	flags.StringVar(&opts.failOn, "fail-on", "enforced", "CI threshold: enforced, fail, warn, or none")
	flags.StringVar(&opts.chromeRoots, "chrome-roots", "", "local PEM bundle of designated Chrome trust anchors")
	endpointFlag(flags, &opts.tls, "tls", "TLS endpoint host:port (repeatable)")
	endpointFlag(flags, &opts.ssh, "ssh", "SSH endpoint host:port (repeatable)")
	endpointFlag(flags, &opts.asa, "uidai-asa", "designate a scanned TLS endpoint as ASA host:port (repeatable)")
	var input contracts.MoscaInput
	flags.Float64Var(&input.DataShelfLifeYears, "mosca-x", 0, "data shelf life in years")
	flags.Float64Var(&input.MigrationTimeYears, "mosca-y", 0, "migration time in years")
	flags.Float64Var(&input.QuantumHorizonYears, "mosca-z", 0, "quantum horizon in years")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, true, nil
		}
		return opts, false, err
	}
	if flags.NArg() != 0 {
		return opts, false, fmt.Errorf("scan expects flags only")
	}
	if opts.path == "" && len(opts.tls) == 0 && len(opts.ssh) == 0 {
		return opts, false, fmt.Errorf("scan requires --path, --tls or --ssh")
	}
	switch opts.failOn {
	case "enforced", "fail", "warn", "none":
	default:
		return opts, false, fmt.Errorf("--fail-on expects enforced, fail, warn, or none")
	}
	for _, endpoint := range opts.asa {
		if !slices.Contains(opts.tls, endpoint) {
			return opts, false, fmt.Errorf("--uidai-asa endpoint %q must also be supplied with --tls", endpoint)
		}
	}
	count := 0
	flags.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "mosca-") {
			count++
		}
	})
	switch count {
	case 0:
	case 3:
		if _, err := policy.CalculateMosca(input); err != nil {
			return opts, false, err
		}
		opts.mosca = &input
	default:
		return opts, false, fmt.Errorf("--mosca-x, --mosca-y and --mosca-z must be supplied together")
	}
	if err := validateDestinations(opts); err != nil {
		return opts, false, err
	}
	return opts, false, nil
}

func endpointFlag(flags *flag.FlagSet, list *[]string, name, usage string) {
	flags.Func(name, usage, func(value string) error {
		host, port, err := net.SplitHostPort(value)
		numeric, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || strings.ContainsAny(host, "/@?#\r\n\t ") || portErr != nil || numeric == 0 {
			return fmt.Errorf("expected host:port with port in [1, 65535]")
		}
		if !slices.Contains(*list, value) {
			*list = append(*list, value)
		}
		return nil
	})
}
