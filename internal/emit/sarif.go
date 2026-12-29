package emit

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

const sarifSchema = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"

type SARIF struct{}

var _ contracts.SARIFEmitter = SARIF{}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	ShortDescription sarifText         `json:"shortDescription"`
	Help             sarifText         `json:"help"`
	Properties       map[string]string `json:"properties"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	RuleIndex  int             `json:"ruleIndex"`
	Kind       string          `json:"kind"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties sarifProperties `json:"properties"`
}

type sarifProperties struct {
	AssetBOMRef       string                      `json:"assetBomRef"`
	AuthorityRef      string                      `json:"authorityRef"`
	Framework         string                      `json:"framework"`
	EnforcementStatus contracts.EnforcementStatus `json:"enforcementStatus"`
	EffectiveDate     string                      `json:"effectiveDate,omitempty"`
	ThreatModel       contracts.ThreatModel       `json:"threatModel"`
	Mosca             *contracts.MoscaResult      `json:"mosca,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine,omitempty"`
}

func (SARIF) Emit(ctx context.Context, assets []contracts.CorrelatedAsset, findings []contracts.PolicyFinding, _ contracts.EmitOptions, w io.Writer) error {
	byRef := make(map[string]contracts.CorrelatedAsset, len(assets))
	for _, a := range assets {
		byRef[a.BOMRef] = a
	}
	ordered := slices.Clone(findings)
	slices.SortFunc(ordered, func(a, b contracts.PolicyFinding) int {
		return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.AssetBOMRef, b.AssetBOMRef), cmp.Compare(a.Decision, b.Decision))
	})

	run := sarifRun{Tool: sarifTool{Driver: sarifDriver{Name: "pqc-audit"}}, Results: make([]sarifResult, 0, len(ordered))}
	indices := make(map[string]int)
	for _, f := range ordered {
		if err := ctx.Err(); err != nil {
			return err
		}
		asset, known := byRef[f.AssetBOMRef]
		if !known || f.RuleID == "" || f.Rationale == "" {
			return fmt.Errorf("invalid SARIF rule, rationale or asset reference for %q", f.RuleID)
		}
		index, exists := indices[f.RuleID]
		if !exists {
			index = len(run.Tool.Driver.Rules)
			indices[f.RuleID] = index
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
				ID: f.RuleID, ShortDescription: sarifText{f.Rationale}, Help: sarifText{f.Remediation},
				Properties: map[string]string{"framework": f.Framework, "authorityRef": f.AuthorityRef},
			})
		}
		level, kind, err := sarifSeverity(f.Decision)
		if err != nil {
			return err
		}
		locations, err := sarifLocations(asset.Observations)
		if err != nil {
			return err
		}
		run.Results = append(run.Results, sarifResult{
			RuleID: f.RuleID, RuleIndex: index, Kind: kind, Level: level, Message: sarifText{f.Rationale},
			Locations:  locations,
			Properties: sarifProperties{f.AssetBOMRef, f.AuthorityRef, f.Framework, f.EnforcementStatus, f.EffectiveDate, f.ThreatModel, f.Mosca},
		})
	}

	data, err := json.MarshalIndent(sarifLog{sarifSchema, "2.1.0", []sarifRun{run}}, "", "  ")
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	data = append(data, '\n')
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func sarifSeverity(decision string) (level, kind string, err error) {
	switch decision {
	case "FAIL":
		return "error", "fail", nil
	case "WARN":
		return "warning", "fail", nil
	case "PASS":
		return "none", "pass", nil
	}
	return "", "", fmt.Errorf("invalid SARIF decision %q", decision)
}

func sarifLocations(observations []contracts.CryptoObservation) ([]sarifLocation, error) {
	type position struct {
		uri        string
		start, end int
	}
	positions := make(map[position]struct{})
	for _, o := range observations {
		loc := o.Location
		path := cmp.Or(loc.FilePath, loc.BinaryPath)
		var uri url.URL
		switch {
		case path != "":
			uri.Path = filepath.ToSlash(path)
			if filepath.IsAbs(path) {
				uri.Scheme = "file"
				if !strings.HasPrefix(uri.Path, "/") {
					uri.Path = "/" + uri.Path
				}
			}
		case loc.Endpoint != "":
			uri.Scheme, uri.Host = "tcp", loc.Endpoint
		default:
			continue
		}
		if loc.StartLine < 0 || loc.EndLine < 0 || loc.EndLine != 0 && (loc.StartLine == 0 || loc.EndLine < loc.StartLine) {
			return nil, errors.New("invalid SARIF evidence line range")
		}
		positions[position{uri.String(), loc.StartLine, loc.EndLine}] = struct{}{}
	}
	var result []sarifLocation
	for _, p := range slices.SortedFunc(maps.Keys(positions), func(a, b position) int {
		return cmp.Or(cmp.Compare(a.uri, b.uri), cmp.Compare(a.start, b.start), cmp.Compare(a.end, b.end))
	}) {
		location := sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: p.uri}}
		if p.start != 0 {
			location.Region = &sarifRegion{p.start, p.end}
		}
		result = append(result, sarifLocation{PhysicalLocation: location})
	}
	return result, nil
}
