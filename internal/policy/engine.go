// Package policy evaluates the pinned mandate rules against typed audit evidence.
package policy

import (
	"cmp"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"go.yaml.in/yaml/v3"

	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

//go:embed rego/*.rego
var packs embed.FS

type Options struct {
	ASAEndpoints           []string
	ChromeRootFingerprints []string
}

type Diagnostic struct {
	Endpoint string
	Message  string
}

type Report struct {
	Findings    []contracts.PolicyFinding
	Diagnostics []Diagnostic
	Mosca       *contracts.MoscaResult
}

type Engine struct {
	query        rego.PreparedEvalQuery
	clauses      map[string]clause
	resolver     *normalize.Resolver
	asaEndpoints map[string]bool
	chromeRoots  map[string]bool
}

type mandate struct {
	Framework     string                      `yaml:"framework"`
	AuthorityRef  string                      `yaml:"authority_ref"`
	EffectiveDate string                      `yaml:"effective_date"`
	Enforcement   contracts.EnforcementStatus `yaml:"enforcement_status"`
	Rules         []rule                      `yaml:"rules"`
}

type rule struct {
	ID             string                `yaml:"id"`
	Decision       string                `yaml:"decision_on_violation"`
	Threat         contracts.ThreatModel `yaml:"threat_model"`
	Condition      string                `yaml:"condition"`
	Remediation    string                `yaml:"remediation"`
	AcceptedGroups []string              `yaml:"accepted_groups"`
}

type clause struct {
	framework, authority, date string
	enforcement                contracts.EnforcementStatus
	rule
}

var _ contracts.PolicyEngine = (*Engine)(nil)

func New(ctx context.Context, specs fs.FS, resolver *normalize.Resolver, opts Options) (*Engine, error) {
	if resolver == nil {
		return nil, fmt.Errorf("policy requires a registry resolver")
	}
	clauses, modules, err := loadPacks(specs)
	if err != nil {
		return nil, err
	}

	// Only deterministic builtins needed by the embedded rules are available.
	caps := ast.CapabilitiesForThisVersion()
	caps.AllowNet = []string{}
	caps.Builtins = slices.DeleteFunc(caps.Builtins, func(b *ast.Builtin) bool {
		switch b.Name {
		case "eq", "equal", "neq", "lt", "gt", "lte", "gte", "internal.member_2":
			return false
		default:
			return true
		}
	})
	args := []func(*rego.Rego){rego.Query("data.pqc"), rego.Capabilities(caps), rego.StrictBuiltinErrors(true)}
	for _, file := range slices.Sorted(maps.Keys(modules)) {
		args = append(args, rego.Module(file, modules[file]))
	}
	query, err := rego.New(args...).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare embedded mandate packs: %w", err)
	}

	e := &Engine{query: query, clauses: clauses, resolver: resolver, asaEndpoints: make(map[string]bool), chromeRoots: make(map[string]bool)}
	for _, endpoint := range opts.ASAEndpoints {
		e.asaEndpoints[endpoint] = true
	}
	for _, fp := range opts.ChromeRootFingerprints {
		e.chromeRoots[strings.ToLower(fp)] = true
	}
	return e, nil
}

func loadPacks(specs fs.FS) (map[string]clause, map[string]string, error) {
	clauses := make(map[string]clause)
	modules := make(map[string]string)
	files, err := fs.ReadDir(packs, "rego")
	if err != nil {
		return nil, nil, err
	}
	mandates, err := fs.Glob(specs, "mandates/*.yaml")
	if err != nil {
		return nil, nil, err
	}
	if len(files) != len(mandates) {
		return nil, nil, fmt.Errorf("embedded policy packs and pinned mandate files do not match")
	}
	for _, file := range files {
		name := strings.TrimSuffix(file.Name(), ".rego")
		body, err := packs.ReadFile("rego/" + file.Name())
		if err != nil {
			return nil, nil, err
		}
		modules[file.Name()] = string(body)
		raw, err := fs.ReadFile(specs, "mandates/"+name+".yaml")
		if err != nil {
			return nil, nil, err
		}
		var m mandate
		if err := yaml.Unmarshal(raw, &m); err != nil {
			return nil, nil, fmt.Errorf("decode mandate %s: %w", name, err)
		}
		if err := addClauses(clauses, m); err != nil {
			return nil, nil, fmt.Errorf("mandate %s: %w", name, err)
		}
	}
	return clauses, modules, nil
}

func addClauses(clauses map[string]clause, m mandate) error {
	if m.Framework == "" || m.AuthorityRef == "" || len(m.Rules) == 0 {
		return fmt.Errorf("framework, authority and rules are required")
	}
	switch m.Enforcement {
	case contracts.EnforcementBindingDeadline, contracts.EnforcementBrowserEnforcement:
		if m.EffectiveDate == "" {
			return fmt.Errorf("enforced framework requires a date")
		}
	case contracts.EnforcementRegulatoryAdvisory, contracts.EnforcementInternalBaseline:
	default:
		return fmt.Errorf("unknown enforcement status %q", m.Enforcement)
	}
	if m.EffectiveDate != "" {
		if _, err := time.Parse(time.DateOnly, m.EffectiveDate); err != nil {
			return err
		}
	}
	for _, r := range m.Rules {
		if _, duplicate := clauses[r.ID]; duplicate || r.ID == "" || r.Condition == "" || r.Remediation == "" {
			return fmt.Errorf("duplicate or incomplete rule %q", r.ID)
		}
		if r.Decision != "WARN" && r.Decision != "FAIL" {
			return fmt.Errorf("invalid violation decision for rule %q", r.ID)
		}
		date := m.EffectiveDate
		if r.ID == "CHROME-2027-P256-LEAF" {
			date = ""
		}
		clauses[r.ID] = clause{m.Framework, m.AuthorityRef, date, m.Enforcement, r}
	}
	return nil
}

// Evaluate evaluates with explicit Mosca inputs, including an explicit zero triple.
func (e *Engine) Evaluate(ctx context.Context, assets []contracts.CorrelatedAsset, input contracts.MoscaInput) ([]contracts.PolicyFinding, error) {
	report, err := e.EvaluateReport(ctx, assets, &input)
	return report.Findings, err
}

// EvaluateReport reports scope gaps separately, without turning them into verdicts.
func (e *Engine) EvaluateReport(ctx context.Context, assets []contracts.CorrelatedAsset, input *contracts.MoscaInput) (Report, error) {
	var report Report
	if input != nil {
		result, err := CalculateMosca(*input)
		if err != nil {
			return report, err
		}
		report.Mosca = &result
	}
	facts, diagnostics := e.project(assets)
	report.Diagnostics = diagnostics
	if input == nil {
		report.Diagnostics = append(report.Diagnostics, Diagnostic{Message: "Mosca unevaluated (supply all three --mosca flags)"})
	}
	groups := e.clauses["UIDAI-2026-TLS-KEX"].AcceptedGroups
	queryInput := map[string]any{"facts": facts, "urgent": report.Mosca != nil && report.Mosca.Urgent, "accepted_uidai_groups": groups}
	results, err := e.query.Eval(ctx, rego.EvalInput(queryInput))
	if err != nil {
		return Report{}, fmt.Errorf("evaluate mandates: %w", err)
	}
	if len(results) != 1 || len(results[0].Expressions) != 1 {
		return Report{}, fmt.Errorf("unexpected embedded policy result")
	}
	raw, err := json.Marshal(results[0].Expressions[0].Value)
	if err != nil {
		return Report{}, err
	}
	var violations map[string]struct {
		Items []struct {
			Rule  string `json:"rule"`
			Asset string `json:"asset"`
		} `json:"violations"`
	}
	if err := json.Unmarshal(raw, &violations); err != nil {
		return Report{}, err
	}
	known := make(map[string]bool, len(assets))
	for _, asset := range assets {
		known[asset.BOMRef] = true
	}
	for _, pack := range violations {
		for _, v := range pack.Items {
			c, exists := e.clauses[v.Rule]
			if !exists || !known[v.Asset] {
				return Report{}, fmt.Errorf("invalid policy clause or asset reference for %q", v.Rule)
			}
			report.Findings = append(report.Findings, contracts.PolicyFinding{
				AssetBOMRef: v.Asset, Framework: c.framework, RuleID: c.ID, Decision: c.Decision,
				ThreatModel: c.Threat, Mosca: report.Mosca, Rationale: c.Condition, Remediation: c.Remediation,
				EnforcementStatus: c.enforcement, EffectiveDate: c.date, AuthorityRef: c.authority,
			})
		}
	}
	slices.SortFunc(report.Findings, func(a, b contracts.PolicyFinding) int {
		return cmp.Or(cmp.Compare(a.Framework, b.Framework), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.AssetBOMRef, b.AssetBOMRef))
	})
	return report, nil
}
