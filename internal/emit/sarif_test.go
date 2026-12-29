package emit

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func TestSARIFLocationsAndOptionalMosca(t *testing.T) {
	location := contracts.SourceLocation{FilePath: "src/space name.go", StartLine: 4, EndLine: 6}
	assets := []contracts.CorrelatedAsset{{BOMRef: "asset", Observations: []contracts.CryptoObservation{
		{Location: location}, {Location: location}, {Location: contracts.SourceLocation{Endpoint: "example.test:443"}},
	}}}
	finding := contracts.PolicyFinding{RuleID: "RULE", Decision: "WARN", AssetBOMRef: "asset", Rationale: "Observed evidence"}
	var output bytes.Buffer
	if err := (SARIF{}).Emit(t.Context(), assets, []contracts.PolicyFinding{finding}, contracts.EmitOptions{}, &output); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(output.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	result := log.Runs[0].Results[0]
	if len(result.Locations) != 2 || result.Properties.Mosca != nil || bytes.Contains(output.Bytes(), []byte(`"mosca"`)) {
		t.Fatalf("unexpected SARIF result: %+v", result)
	}
	file := result.Locations[0].PhysicalLocation
	endpoint := result.Locations[1].PhysicalLocation
	if file.ArtifactLocation.URI != "src/space%20name.go" || file.Region == nil || *file.Region != (sarifRegion{4, 6}) ||
		endpoint.ArtifactLocation.URI != "tcp://example.test:443" || endpoint.Region != nil {
		t.Fatalf("invalid SARIF locations: %+v, %+v", file, endpoint)
	}

	assets[0].Observations[0].Location.EndLine = 2
	output.Reset()
	if err := (SARIF{}).Emit(t.Context(), assets, []contracts.PolicyFinding{finding}, contracts.EmitOptions{}, &output); err == nil || output.Len() != 0 {
		t.Fatal("emitted a malformed line region")
	}
}
