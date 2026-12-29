package contracts

import "context"

type ThreatModel string

const (
	ThreatHNDL ThreatModel = "HNDL" // Harvest Now, Decrypt Later (key exchange / encrypted transit)
	ThreatTNFL ThreatModel = "TNFL" // Trust Now, Forge Later (long-lived certificates / code signing)
	ThreatDNEL ThreatModel = "DNEL" // Deploy Now, Exploit Later (embedded / firmware)
	ThreatNone ThreatModel = "NONE"
)

type MoscaInput struct {
	DataShelfLifeYears  float64 `json:"x_dataShelfLifeYears"`
	MigrationTimeYears  float64 `json:"y_migrationTimeYears"`
	QuantumHorizonYears float64 `json:"z_quantumHorizonYears"`
}

type MoscaResult struct {
	Input        MoscaInput `json:"input"`
	Urgent       bool       `json:"urgent"`       // true when X + Y > Z
	MarginYears  float64    `json:"marginYears"`  // Z - (X + Y)
	FormulaTrace string     `json:"formulaTrace"` // deterministic human-auditable formula trace
}

type EnforcementStatus string

const (
	EnforcementBindingDeadline    EnforcementStatus = "BINDING_DEADLINE"
	EnforcementBrowserEnforcement EnforcementStatus = "BROWSER_ENFORCEMENT"
	EnforcementRegulatoryAdvisory EnforcementStatus = "REGULATORY_ADVISORY"
	EnforcementInternalBaseline   EnforcementStatus = "INTERNAL_BASELINE"
)

type PolicyFinding struct {
	EnforcementStatus EnforcementStatus `json:"enforcementStatus"`
	EffectiveDate     string            `json:"effectiveDate,omitempty"` // YYYY-MM-DD, UTC
	AuthorityRef      string            `json:"authorityRef"`
	AssetBOMRef       string            `json:"assetBomRef"`
	Framework         string            `json:"framework"` // e.g., "RBI-Q-SAFE", "CNSA-2.0", "CHROME-P256-2027"
	RuleID            string            `json:"ruleId"`
	Decision          string            `json:"decision"` // PASS | WARN | FAIL
	ThreatModel       ThreatModel       `json:"threatModel"`
	Mosca             *MoscaResult      `json:"mosca,omitempty"`
	Rationale         string            `json:"rationale"`
	Remediation       string            `json:"remediation"`
}

type Correlator interface {
	Correlate(observations []CryptoObservation) ([]CorrelatedAsset, error)
}

type PolicyEngine interface {
	Evaluate(ctx context.Context, assets []CorrelatedAsset, moscaDefaults MoscaInput) ([]PolicyFinding, error)
}
