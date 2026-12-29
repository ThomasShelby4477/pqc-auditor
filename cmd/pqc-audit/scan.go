package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	pqcauditor "github.com/ThomasShelby4477/pqc-auditor"
	"github.com/ThomasShelby4477/pqc-auditor/internal/correlator"
	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/internal/policy"
	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/artifact"
	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/evidence"
	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/network"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func scan(ctx context.Context, opts options, stdout, stderr io.Writer, now time.Time) int {
	specs := pqcauditor.Specs()
	resolver, err := normalize.New(specs)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	roots, fingerprints, err := loadRoots(opts.chromeRoots)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	engine, err := policy.New(ctx, specs, resolver, policy.Options{
		ASAEndpoints: opts.asa, ChromeRootFingerprints: fingerprints,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	observations, incomplete := collect(ctx, opts, resolver, roots, stderr)
	if err := ctx.Err(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	assets, err := (correlator.Correlator{}).Correlate(observations)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	report, err := engine.EvaluateReport(ctx, assets, opts.mosca)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := writeReports(ctx, opts, specs, assets, report.Findings); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	summarize(stdout, assets, report, now.UTC(), incomplete)
	if incomplete {
		return 2
	}
	if thresholdReached(opts.failOn, report.Findings) {
		return 1
	}
	return 0
}

func collect(ctx context.Context, opts options, resolver *normalize.Resolver, roots []*x509.Certificate, stderr io.Writer) ([]contracts.CryptoObservation, bool) {
	var observations []contracts.CryptoObservation
	incomplete := false
	add := func(records []contracts.CryptoObservation, err error) {
		observations = append(observations, records...)
		if err != nil {
			incomplete = true
			fmt.Fprintln(stderr, err)
		}
	}
	if opts.path != "" {
		add(artifact.New(resolver).ScanPath(ctx, opts.path))
	}
	prober := network.New(resolver, roots...)
	for _, target := range []struct {
		protocol  string
		endpoints []string
	}{{"tls", opts.tls}, {"ssh", opts.ssh}} {
		for _, endpoint := range target.endpoints {
			if ctx.Err() != nil {
				return observations, true
			}
			add(prober.Probe(ctx, contracts.NetworkProbeTarget{Address: endpoint, Protocol: target.protocol}))
		}
	}
	return observations, incomplete
}

func loadRoots(path string) ([]*x509.Certificate, []string, error) {
	if path == "" {
		return nil, nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	const max = 4 << 20
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, nil, fmt.Errorf("--chrome-roots requires a regular PEM file up to 4 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > max {
		return nil, nil, fmt.Errorf("--chrome-roots exceeds 4 MiB")
	}
	var roots []*x509.Certificate
	var fingerprints []string
	for data = bytes.TrimSpace(data); len(data) != 0; data = bytes.TrimSpace(data) {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, nil, fmt.Errorf("--chrome-roots accepts PEM certificate blocks only")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, nil, fmt.Errorf("--chrome-roots contains an invalid PEM certificate block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, nil, fmt.Errorf("--chrome-roots requires valid CA certificates")
		}
		roots = append(roots, cert)
		fingerprints = append(fingerprints, fmt.Sprintf("%x", sha256.Sum256(cert.Raw)))
		data = rest
	}
	if len(roots) == 0 {
		return nil, nil, fmt.Errorf("--chrome-roots has no CA certificates")
	}
	return roots, fingerprints, nil
}

func thresholdReached(threshold string, findings []contracts.PolicyFinding) bool {
	for _, f := range findings {
		switch threshold {
		case "enforced":
			if f.Decision == "FAIL" && (f.EnforcementStatus == contracts.EnforcementBindingDeadline ||
				f.EnforcementStatus == contracts.EnforcementBrowserEnforcement) {
				return true
			}
		case "fail":
			if f.Decision == "FAIL" {
				return true
			}
		case "warn":
			if f.Decision == "FAIL" || f.Decision == "WARN" {
				return true
			}
		}
	}
	return false
}

func summarize(w io.Writer, assets []contracts.CorrelatedAsset, report policy.Report, now time.Time, incomplete bool) {
	status := "Scan complete"
	if incomplete {
		status = "Scan incomplete"
	}
	fmt.Fprintf(w, "%s · %d assets · %d findings\n", status, len(assets), len(report.Findings))
	byRef := make(map[string]contracts.CorrelatedAsset, len(assets))
	for _, a := range assets {
		byRef[a.BOMRef] = a
	}
	for _, class := range []contracts.EnforcementStatus{
		contracts.EnforcementBindingDeadline, contracts.EnforcementBrowserEnforcement,
		contracts.EnforcementRegulatoryAdvisory, contracts.EnforcementInternalBaseline,
	} {
		printed := false
		for _, finding := range report.Findings {
			if finding.EnforcementStatus != class {
				continue
			}
			if !printed {
				fmt.Fprintln(w, class)
				printed = true
			}
			asset := byRef[finding.AssetBOMRef]
			fmt.Fprintf(w, "  %s %s · %s%s%s [%s]\n", finding.Decision, finding.RuleID,
				describeAsset(asset), effectiveStatus(finding, now), describeTargets(asset), asset.State)
		}
	}
	if report.Mosca != nil {
		fmt.Fprintln(w, "Mosca", report.Mosca.FormulaTrace)
	}
	for _, diagnostic := range report.Diagnostics {
		if diagnostic.Endpoint != "" {
			fmt.Fprintf(w, "Coverage %s · %s\n", diagnostic.Endpoint, diagnostic.Message)
		} else {
			fmt.Fprintln(w, "Coverage", diagnostic.Message)
		}
	}
}

func describeAsset(asset contracts.CorrelatedAsset) string {
	for _, o := range asset.Observations {
		if cert := o.Certificate; cert != nil {
			role := "leaf"
			switch {
			case evidence.IsSelfSignedRoot(cert):
				role = "self-signed root"
			case cert.IsCA:
				role = "intermediate/cross-signed CA"
			}
			prefix := cert.FingerprintSHA256[:min(8, len(cert.FingerprintSHA256))]
			return fmt.Sprintf("%s %q (%s, SHA-256 %s)", asset.Canonical.Name, cert.Subject, role, prefix)
		}
	}
	return strings.TrimSpace(asset.Canonical.Name)
}

func describeTargets(asset contracts.CorrelatedAsset) string {
	targets := make(map[string]struct{})
	for _, o := range asset.Observations {
		if endpoint := o.Location.Endpoint; endpoint != "" {
			targets[endpoint] = struct{}{}
		}
		for _, path := range []string{o.Location.FilePath, o.Location.BinaryPath} {
			if path != "" {
				targets[strconv.Quote(path)] = struct{}{}
			}
		}
	}
	if len(targets) == 0 {
		return ""
	}
	return " · " + strings.Join(slices.Sorted(maps.Keys(targets)), ", ")
}

func effectiveStatus(finding contracts.PolicyFinding, now time.Time) string {
	if finding.EffectiveDate == "" {
		return ""
	}
	label := " · effective " + finding.EffectiveDate
	if finding.EnforcementStatus != contracts.EnforcementBindingDeadline && finding.EnforcementStatus != contracts.EnforcementBrowserEnforcement {
		return label
	}
	date, err := time.Parse(time.DateOnly, finding.EffectiveDate)
	if err != nil {
		return label
	}
	today := now.Truncate(24 * time.Hour)
	days := int(date.Sub(today) / (24 * time.Hour))
	switch {
	case days > 0:
		return fmt.Sprintf("%s (%s remaining)", label, dayCount(days))
	case days == 0:
		return label + " (effective today UTC)"
	default:
		return fmt.Sprintf("%s (past due by %s)", label, dayCount(-days))
	}
}

func dayCount(n int) string {
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}
