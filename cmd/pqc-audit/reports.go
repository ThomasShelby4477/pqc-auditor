package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ThomasShelby4477/pqc-auditor/internal/emit"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func validateDestinations(opts options) error {
	type destination struct {
		path, absolute string
		info           os.FileInfo
	}
	var checked []destination
	for i, path := range []string{opts.cbom, opts.sarif, opts.path, opts.chromeRoots} {
		isOutput := i < 2
		if path == "" {
			continue
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		resolved, resolveErr := filepath.EvalSymlinks(abs)
		if resolveErr == nil {
			abs = resolved
		} else if !errors.Is(resolveErr, os.ErrNotExist) {
			return resolveErr
		} else if parent, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
			abs = filepath.Join(parent, filepath.Base(abs))
		}
		info, err := os.Stat(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, previous := range checked {
			if abs == previous.absolute || (info != nil && previous.info != nil && os.SameFile(info, previous.info)) {
				return fmt.Errorf("scan paths %q and %q must differ", previous.path, path)
			}
		}
		if isOutput {
			if info != nil && !info.Mode().IsRegular() {
				return fmt.Errorf("report destination %q must be a regular file", path)
			}
			checked = append(checked, destination{path, abs, info})
		}
	}
	return nil
}

// protectArtifactSources covers output aliases of files found inside a scanned
// directory, including symlinks and hard links.
func protectArtifactSources(path string, assets []contracts.CorrelatedAsset) error {
	destination, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	for _, asset := range assets {
		for _, observation := range asset.Observations {
			source := observation.Location.FilePath
			if observation.Source != contracts.SourceArtifactCert || source == "" || seen[source] {
				continue
			}
			seen[source] = true
			info, err := os.Stat(source)
			if err == nil && os.SameFile(info, destination) {
				return fmt.Errorf("report destination %q refers to scanned artifact %q", path, source)
			}
		}
	}
	return nil
}

type stagedReport struct {
	temp, path string
}

func stageReport(ctx context.Context, path string, write func(io.Writer) error) (stagedReport, error) {
	file, err := os.CreateTemp(filepath.Dir(path), ".pqc-audit-*")
	if err != nil {
		return stagedReport{}, err
	}
	writeErr := write(file)
	if err := errors.Join(writeErr, file.Close(), ctx.Err()); err != nil {
		_ = os.Remove(file.Name())
		return stagedReport{}, err
	}
	return stagedReport{file.Name(), path}, nil
}

func writeReports(ctx context.Context, opts options, specs fs.FS, assets []contracts.CorrelatedAsset, findings []contracts.PolicyFinding) error {
	var staged []stagedReport
	defer func() {
		for _, report := range staged {
			_ = os.Remove(report.temp)
		}
	}()
	write := func(path string, emitter contracts.CBOMEmitter) error {
		if err := protectArtifactSources(path, assets); err != nil {
			return err
		}
		report, err := stageReport(ctx, path, func(w io.Writer) error {
			return emitter.Emit(ctx, assets, findings, contracts.EmitOptions{TargetName: "pqc-audit scan"}, w)
		})
		if err != nil {
			return fmt.Errorf("write report %q: %w", path, err)
		}
		staged = append(staged, report)
		return nil
	}

	if opts.cbom != "" {
		cyclonedx, err := emit.NewCycloneDX17(specs)
		if err != nil {
			return err
		}
		if releaseVersion := buildVersion(); releaseVersion != "dev" {
			cyclonedx.ToolVersion = releaseVersion
		}
		if err := write(opts.cbom, cyclonedx); err != nil {
			return err
		}
	}
	if opts.sarif != "" {
		if err := write(opts.sarif, emit.SARIF{}); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, report := range staged {
		if err := os.Rename(report.temp, report.path); err != nil {
			return err
		}
	}
	return nil
}
