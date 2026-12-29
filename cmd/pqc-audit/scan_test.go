package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	pqc "github.com/ThomasShelby4477/pqc-auditor"
	"github.com/ThomasShelby4477/pqc-auditor/internal/emit"
	"github.com/ThomasShelby4477/pqc-auditor/internal/policy"
	"github.com/ThomasShelby4477/pqc-auditor/internal/testfixture"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func TestScanPipeline(t *testing.T) {
	chain := testfixture.NewChain(t, false)
	work := t.TempDir()
	artifacts := filepath.Join(work, "artifacts")
	if err := os.Mkdir(artifacts, 0700); err != nil {
		t.Fatal(err)
	}
	leafPath := filepath.Join(artifacts, "leaf public.pem")
	writeCert(t, leafPath, chain.Leaf)
	rootPath := filepath.Join(work, "chrome-roots.pem")
	writeCert(t, rootPath, chain.Root)
	if err := os.WriteFile(filepath.Join(artifacts, "decoy.json"), []byte(`{"info":"RSA-1024, MD5, ssh-rsa"}`), 0600); err != nil {
		t.Fatal(err)
	}

	protected := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","kid":"fixture-key-id"}`))
	if err := os.WriteFile(filepath.Join(artifacts, "declared.jws"), []byte(protected+".e30.AA"), 0600); err != nil {
		t.Fatal(err)
	}

	tlsEndpoint := testfixture.ServeTLS(t, chain, false, tls.VersionTLS13, tls.X25519)
	sshOffer := "mlkem768x25519-sha256,curve25519-sha256"
	sshEndpoint := testfixture.ServeSSH(t, testfixture.SSHPacket(testfixture.SSHLists(sshOffer)))
	cbomPath, sarifPath := filepath.Join(work, "out.cdx.json"), filepath.Join(work, "out.sarif.json")

	var stdout, stderr bytes.Buffer
	code := run(t.Context(), []string{
		"scan", "--path", artifacts, "--tls", tlsEndpoint, "--uidai-asa", tlsEndpoint, "--ssh", sshEndpoint,
		"--chrome-roots", rootPath, "--cbom", cbomPath, "--sarif", sarifPath,
		"--mosca-x", "7", "--mosca-y", "4", "--mosca-z", "10", "--fail-on", "enforced",
	}, &stdout, &stderr, time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))
	if code != 1 || stderr.Len() != 0 {
		t.Fatalf("scan exit %d\n%s\n%s", code, stdout.String(), stderr.String())
	}
	leafFingerprint := sha256.Sum256(chain.Leaf.Raw)
	for _, line := range []string{
		"BINDING_DEADLINE", "FAIL UIDAI-2026-TLS-KEX", "BROWSER_ENFORCEMENT",
		"FAIL CHROME-2027-P256-CA", "WARN CHROME-2027-P256-LEAF",
		"76 days remaining", "11 > 10 = true",
		fmt.Sprintf("WARN CHROME-2027-P256-LEAF · X.509 %q (leaf, SHA-256 %x) · %q, %s [RUNTIME_CONFIRMED]",
			chain.Leaf.Subject.String(), leafFingerprint[:4], leafPath, tlsEndpoint),
	} {
		if !strings.Contains(stdout.String(), line) {
			t.Errorf("summary missing %q:\n%s", line, stdout.String())
		}
	}

	cbom, sarif := readOutput(t, cbomPath), readOutput(t, sarifPath)
	for _, report := range [][]byte{cbom, sarif} {
		if bytes.Contains(report, []byte("fixture-key-id")) || bytes.Contains(report, []byte(protected)) {
			t.Fatal("report contains raw JOSE data")
		}
	}
	validatePipelineCBOM(t, cbom)
	validatePipelineSARIF(t, sarif, tlsEndpoint)
}

func TestReleaseVersion(t *testing.T) {
	previous := version
	t.Cleanup(func() { version = previous })
	version = "1.0.0"

	for _, arg := range []string{"version", "--version"} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), []string{arg}, &stdout, &stderr, time.Time{}); code != 0 ||
			stdout.String() != "pqc-audit 1.0.0 (commit none, built unknown)\n" || stderr.Len() != 0 {
			t.Fatalf("%s: exit %d, stdout %q, stderr %q", arg, code, &stdout, &stderr)
		}
	}

	dir := t.TempDir()
	source := filepath.Join(dir, "leaf.pem")
	writeCert(t, source, testfixture.NewChain(t, false).Leaf)
	report := filepath.Join(dir, "report.json")
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"scan", "--path", source, "--cbom", report}, &stdout, &stderr, time.Now()); code != 0 {
		t.Fatalf("scan: exit %d, stdout %q, stderr %q", code, &stdout, &stderr)
	}
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Metadata struct {
			Tools struct {
				Components []struct{ Name, Version string }
			}
		}
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	for _, tool := range document.Metadata.Tools.Components {
		if tool.Name == "pqc-audit" && tool.Version == version {
			return
		}
	}
	t.Fatalf("missing release tool metadata: %+v", document.Metadata.Tools.Components)
}

func TestSummarizeFindingTargets(t *testing.T) {
	algorithm := func(ref string, state contracts.VerificationState, endpoint string) contracts.CorrelatedAsset {
		return contracts.CorrelatedAsset{
			BOMRef: ref, Canonical: contracts.CanonicalCrypto{Name: "AES-128-GCM"}, State: state,
			Observations: []contracts.CryptoObservation{{Location: contracts.SourceLocation{Endpoint: endpoint}}},
		}
	}
	cert := func(ref, issuer, fingerprint string, state contracts.VerificationState, locations ...contracts.SourceLocation) contracts.CorrelatedAsset {
		asset := contracts.CorrelatedAsset{
			BOMRef: ref, Canonical: contracts.CanonicalCrypto{Name: "X.509"}, State: state,
		}
		for _, location := range locations {
			asset.Observations = append(asset.Observations, contracts.CryptoObservation{
				Location: location,
				Certificate: &contracts.CertificateEvidence{
					IsCA: true, Subject: "CN=GTS Root R1", Issuer: issuer, FingerprintSHA256: fingerprint,
				},
			})
		}
		return asset
	}
	tls := contracts.SourceLocation{Endpoint: "google.example:443"}
	file := contracts.SourceLocation{FilePath: "certs/trust store.pem"}
	assets := []contracts.CorrelatedAsset{
		algorithm("tls", contracts.StateRuntimeShadow, "cloudflare.example:443"),
		algorithm("ssh", contracts.StateAdvertised, "github.example:22"),
		cert("root", "CN=GTS Root R1", strings.Repeat("a", 64), contracts.StateRuntimeConfirmed, tls, file, tls),
		cert("cross", "CN=GlobalSign Root CA", strings.Repeat("b", 64), contracts.StateRuntimeShadow,
			contracts.SourceLocation{Endpoint: "other.example:443"}, tls),
	}
	var report policy.Report
	for _, asset := range assets {
		report.Findings = append(report.Findings, contracts.PolicyFinding{
			Decision: "WARN", RuleID: "example-rule", AssetBOMRef: asset.BOMRef,
			EnforcementStatus: contracts.EnforcementRegulatoryAdvisory,
		})
	}
	var out bytes.Buffer
	summarize(&out, assets, report, time.Time{}, false)
	var findings []string
	for line := range strings.Lines(out.String()) {
		if text, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "  WARN example-rule · "); ok {
			findings = append(findings, text)
		}
	}
	want := []string{
		"AES-128-GCM · cloudflare.example:443 [RUNTIME_SHADOW]",
		"AES-128-GCM · github.example:22 [ADVERTISED]",
		`X.509 "CN=GTS Root R1" (self-signed root, SHA-256 aaaaaaaa) · "certs/trust store.pem", google.example:443 [RUNTIME_CONFIRMED]`,
		`X.509 "CN=GTS Root R1" (intermediate/cross-signed CA, SHA-256 bbbbbbbb) · google.example:443, other.example:443 [RUNTIME_SHADOW]`,
	}
	if !slices.Equal(findings, want) {
		t.Errorf("finding lines = %q, want %q", findings, want)
	}
}

func validatePipelineCBOM(t *testing.T, raw []byte) {
	t.Helper()
	validator, err := emit.NewCycloneDX17(pqc.Specs())
	if err != nil {
		t.Fatal(err)
	}
	if err := validator.Validate(raw); err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			Ref        string `json:"bom-ref"`
			Name       string
			Properties []struct{ Name, Value string }
		}
		Citations []struct {
			Pointers     []string
			AttributedTo string
		}
		Dependencies []struct {
			Ref                 string
			Provides, DependsOn []string
		}
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}
	var tlsRef, sshRef, leafRef, rootRef, hybridRef, joseRef string
	for _, c := range bom.Components {
		switch c.Name {
		case "TLS":
			tlsRef = c.Ref
		case "SSH":
			sshRef = c.Ref
			for _, p := range c.Properties {
				if p.Name == "pqc-auditor:ssh.offer" && (!strings.Contains(p.Value, `["mlkem768x25519-sha256","curve25519-sha256"]`) ||
					!strings.Contains(p.Value, `"ciphersServerToClient":["aes256-gcm@openssh.com"]`)) {
					t.Errorf("SSH offer order or direction lost: %s", p.Value)
				}
			}
		case "ECDSA-nist/P-256-SHA-256":
			joseRef = c.Ref
		case "X25519MLKEM768":
			hybridRef = c.Ref
		case "X.509":
			for _, p := range c.Properties {
				if p.Name == "pqc-auditor:certificate.isCA" && p.Value == "false" {
					if leafRef != "" {
						t.Fatal("local and peer copies of leaf were not deduplicated")
					}
					leafRef = c.Ref
				}
				if p.Name == "pqc-auditor:certificate.ellipticCurve" && p.Value == "nist/P-256" {
					for _, check := range c.Properties {
						if check.Name == "pqc-auditor:certificate.isCA" && check.Value == "true" {
							rootRef = c.Ref
						}
					}
				}
			}
		}
	}
	for name, ref := range map[string]string{"TLS": tlsRef, "SSH": sshRef, "leaf": leafRef, "root": rootRef, "hybrid": hybridRef, "JOSE": joseRef} {
		if ref == "" {
			t.Fatalf("no %s asset", name)
		}
	}
	rootGraph := false
	for _, d := range bom.Dependencies {
		if d.Ref == hybridRef && len(d.DependsOn) != 2 {
			t.Fatal("hybrid SSH algorithm lost its constituents")
		}
		if slices.Contains(d.DependsOn, tlsRef) {
			rootGraph = true
			if !slices.Contains(d.Provides, sshRef) || !slices.Contains(d.Provides, rootRef) ||
				slices.Contains(d.DependsOn, sshRef) || slices.Contains(d.DependsOn, rootRef) ||
				!slices.Contains(d.DependsOn, leafRef) || slices.Contains(d.DependsOn, hybridRef) ||
				!slices.Contains(d.Provides, joseRef) || slices.Contains(d.DependsOn, joseRef) {
				t.Fatalf("incorrect usage graph: %+v", d)
			}
		}
	}
	if !rootGraph {
		t.Fatal("missing scan dependency graph")
	}
	locations := make(map[string]bool)
	for _, citation := range bom.Citations {
		for _, pointer := range citation.Pointers {
			if !strings.Contains(pointer, "/evidence/occurrences/") {
				continue
			}
			if strings.HasSuffix(citation.AttributedTo, "artifact_cert") {
				locations["artifact"] = true
			}
			if strings.HasSuffix(citation.AttributedTo, "network_tls") {
				locations["tls"] = true
			}
		}
	}
	if !locations["artifact"] || !locations["tls"] {
		t.Fatal("CBOM lost sensor citations")
	}
}

func validatePipelineSARIF(t *testing.T, raw []byte, endpoint string) {
	t.Helper()
	var sarif struct {
		Schema  string `json:"$schema"`
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct{ Rules []struct{ ID string } }
			}
			Results []struct {
				RuleID     string
				RuleIndex  int
				Level      string
				Properties struct {
					EnforcementStatus contracts.EnforcementStatus
					EffectiveDate     string
					AuthorityRef      string
					Mosca             *contracts.MoscaResult
				}
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           json.RawMessage
					}
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &sarif); err != nil {
		t.Fatal(err)
	}
	if sarif.Version != "2.1.0" || sarif.Schema == "" || len(sarif.Runs) != 1 {
		t.Fatal("invalid SARIF log structure")
	}
	log := sarif.Runs[0]
	seen := make(map[string]bool)
	for _, result := range log.Results {
		if result.RuleIndex < 0 || result.RuleIndex >= len(log.Tool.Driver.Rules) ||
			log.Tool.Driver.Rules[result.RuleIndex].ID != result.RuleID || result.Properties.AuthorityRef == "" {
			t.Fatalf("invalid rule references: %+v", result)
		}
		if result.Properties.Mosca == nil || !result.Properties.Mosca.Urgent {
			t.Fatalf("missing evaluated Mosca trace for %s", result.RuleID)
		}
		seen[result.RuleID] = true
		switch result.RuleID {
		case "CHROME-2027-P256-CA":
			if result.Level != "error" || result.Properties.EffectiveDate != "2027-03-15" {
				t.Fatalf("unexpected Chrome CA result: %+v", result)
			}
		case "CHROME-2027-P256-LEAF":
			file, network := false, false
			for _, location := range result.Locations {
				physical := location.PhysicalLocation
				if len(physical.Region) != 0 {
					t.Fatal("invented a region for evidence without line numbers")
				}
				file = file || strings.HasSuffix(physical.ArtifactLocation.URI, "leaf%20public.pem")
				network = network || physical.ArtifactLocation.URI == "tcp://"+endpoint
			}
			if !file || !network || result.Level != "warning" || result.Properties.EffectiveDate != "" {
				t.Fatalf("invalid Chrome leaf result: %+v", result)
			}
		case "CERTIN-2026-WEAK-ASYM":
			t.Fatal("decoy JSON triggered an asymmetric key finding")
		}
	}
	for _, id := range []string{"UIDAI-2026-TLS-KEX", "CHROME-2027-P256-CA", "CHROME-2027-P256-LEAF", "RBI-QSAFE-HNDL-TRANSIT"} {
		if !seen[id] {
			t.Errorf("SARIF missing %s", id)
		}
	}
}

func TestThresholdAndDates(t *testing.T) {
	advisory := contracts.PolicyFinding{Decision: "FAIL", EnforcementStatus: contracts.EnforcementRegulatoryAdvisory}
	browser := contracts.PolicyFinding{Decision: "FAIL", EnforcementStatus: contracts.EnforcementBrowserEnforcement, EffectiveDate: "2027-03-15"}
	leaf := contracts.PolicyFinding{Decision: "WARN", EnforcementStatus: contracts.EnforcementBrowserEnforcement}
	for _, tt := range []struct {
		mode string
		f    contracts.PolicyFinding
		want bool
	}{
		{"enforced", advisory, false}, {"enforced", leaf, false}, {"enforced", browser, true},
		{"fail", advisory, true}, {"fail", leaf, false}, {"warn", leaf, true}, {"none", browser, false},
	} {
		if got := thresholdReached(tt.mode, []contracts.PolicyFinding{tt.f}); got != tt.want {
			t.Errorf("threshold %s with %+v = %t, want %t", tt.mode, tt.f, got, tt.want)
		}
	}
	for _, day := range []struct{ time, want string }{
		{"2027-03-14", "1 day remaining"}, {"2027-03-15", "effective today UTC"}, {"2027-03-16", "past due by 1 day"},
	} {
		now, _ := time.Parse(time.DateOnly, day.time)
		if got := effectiveStatus(browser, now); !strings.Contains(got, day.want) {
			t.Errorf("date status %s: %q", day.time, got)
		}
	}
}

func TestScanOptions(t *testing.T) {
	for _, flags := range [][]string{
		{"--tls", "example:0"}, {"--path", ".", "--mosca-x", "1"}, {"--path", ".", "--fail-on", "maybe"},
		{"--tls", "example:443", "--uidai-asa", "elsewhere:443"}, {"--path", ".", "--cbom", "same.json", "--sarif", "./same.json"},
	} {
		if _, _, err := parseScan(flags, &bytes.Buffer{}); err == nil {
			t.Errorf("accepted invalid flags %v", flags)
		}
	}
	opts, _, err := parseScan([]string{"--path", ".", "--mosca-x", "0", "--mosca-y", "0", "--mosca-z", "0"}, &bytes.Buffer{})
	if err != nil || opts.mosca == nil {
		t.Fatalf("explicit all-zero Mosca must be present: %+v, %v", opts.mosca, err)
	}
}

func writeCert(t *testing.T, path string, cert *x509.Certificate) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
}

func readOutput(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestChromeLeafAndTrustScope(t *testing.T) {
	chain := testfixture.NewChain(t, false)
	roots := filepath.Join(t.TempDir(), "p384-anchor.pem")
	writeCert(t, roots, chain.Intermediate)

	for _, tt := range []struct {
		name, roots, evidence string
	}{
		{"P-256 leaf under P-384 anchor", roots, "WARN CHROME-2027-P256-LEAF"},
		{"private PKI without designated roots", "", "Chrome scope unestablished"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			endpoint := testfixture.ServeTLS(t, chain, false, tls.VersionTLS13, tls.SecP384r1MLKEM1024)
			cbomPath := filepath.Join(t.TempDir(), "hybrid.cdx.json")
			args := []string{"scan", "--tls", endpoint, "--uidai-asa", endpoint, "--fail-on", "enforced", "--cbom", cbomPath}
			if tt.roots != "" {
				args = append(args, "--chrome-roots", tt.roots)
			}
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), args, &stdout, &stderr, time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC))
			if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), tt.evidence) ||
				strings.Contains(stdout.String(), "CHROME-2027-P256-CA") || strings.Contains(stdout.String(), "UIDAI group classification unavailable") ||
				(tt.roots == "" && strings.Contains(stdout.String(), "CHROME-2027-P256-LEAF")) {
				t.Fatalf("unexpected scan exit %d\n%s\n%s", code, stdout.String(), stderr.String())
			}
			output := readOutput(t, cbomPath)
			for _, value := range []string{`"name": "SecP384r1MLKEM1024"`, `"name": "ECDH-nist/P-384"`, `"name": "ML-KEM-1024"`} {
				if !bytes.Contains(output, []byte(value)) {
					t.Errorf("CBOM missing %s", value)
				}
			}
		})
	}
}

func TestReportPreservesScannedArtifact(t *testing.T) {
	chain := testfixture.NewChain(t, false)
	dir := t.TempDir()
	artifact := filepath.Join(dir, "leaf.pem")
	writeCert(t, artifact, chain.Leaf)
	want := readOutput(t, artifact)
	alias := filepath.Join(t.TempDir(), "report.json")
	if err := os.Link(artifact, alias); err != nil {
		t.Fatal(err)
	}
	for _, destination := range []string{artifact, alias} {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"scan", "--path", dir, "--cbom", destination}, &stdout, &stderr, time.Now())
		if code != 2 || !strings.Contains(stderr.String(), "refers to scanned artifact") {
			t.Fatalf("overlapping destination: exit %d, stderr %q", code, stderr.String())
		}
		if got := readOutput(t, destination); !bytes.Equal(got, want) {
			t.Fatal("scan changed the source certificate")
		}
	}
}
