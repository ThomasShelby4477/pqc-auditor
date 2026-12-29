package policy

import (
	"crypto/x509"
	"math"
	"slices"
	"strings"
	"testing"

	pqc "github.com/ThomasShelby4477/pqc-auditor"
	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func TestMandateRules(t *testing.T) {
	resolver, err := normalize.New(pqc.Specs())
	if err != nil {
		t.Fatal(err)
	}
	engine, err := New(t.Context(), pqc.Specs(), resolver, Options{
		ASAEndpoints: []string{"asa.example:443"}, ChromeRootFingerprints: []string{"chrome-anchor"},
	})
	if err != nil {
		t.Fatal(err)
	}
	makeTLS := func(endpoint, version, group string) contracts.CorrelatedAsset {
		return contracts.CorrelatedAsset{BOMRef: "tls", AssetType: contracts.AssetProtocol,
			Observations: []contracts.CryptoObservation{{Source: contracts.SourceNetworkTLS, Location: contracts.SourceLocation{Endpoint: endpoint},
				TLS: &contracts.TLSEvidence{Version: version, KeyExchangeGroup: group, ServerName: "asa.example"}}}}
	}
	makeAlgorithm := func(name string, jose bool) contracts.CorrelatedAsset {
		a, ok := resolver.Resolve(name)
		if !ok {
			t.Fatalf("no registry variant for %s", name)
		}
		record := contracts.CryptoObservation{Source: contracts.SourceArtifactCert, Canonical: a}
		if jose {
			record.JOSE = &contracts.JOSEHeaderEvidence{Format: "JWS", Algorithm: "ES256"}
		}
		return contracts.CorrelatedAsset{BOMRef: "algorithm", AssetType: contracts.AssetAlgorithm, Canonical: a,
			Observations: []contracts.CryptoObservation{record}}
	}
	makeCert := func(bits int, signature string) contracts.CorrelatedAsset {
		return contracts.CorrelatedAsset{BOMRef: "cert", AssetType: contracts.AssetCertificate,
			Observations: []contracts.CryptoObservation{{Source: contracts.SourceArtifactCert,
				Certificate: &contracts.CertificateEvidence{PublicKeyType: "RSA", PublicKeyBits: bits, SignatureAlgorithm: signature}}}}
	}
	makeCA := func(bits int, signature x509.SignatureAlgorithm, issuer string) contracts.CorrelatedAsset {
		asset := makeCert(bits, signature.String())
		cert := asset.Observations[0].Certificate
		cert.IsCA, cert.Subject, cert.Issuer = true, "CN=Legacy Root", issuer
		return asset
	}
	sshOffer := contracts.CorrelatedAsset{BOMRef: "ssh", AssetType: contracts.AssetProtocol, State: contracts.StateAdvertised,
		Observations: []contracts.CryptoObservation{{Source: contracts.SourceNetworkSSH,
			SSH: &contracts.SSHOfferEvidence{KeyExchanges: []string{"curve25519-sha256"}}}}}
	scope := "asa.example:443"
	classical := makeTLS(scope, "1.3", "X25519")
	hybrid := makeTLS(scope, "1.3", "X25519MLKEM768")
	leafUnderP384 := chromeFixture("nist/P-256", "nist/P-384", "chrome-anchor", true)
	publicP256 := chromeFixture("nist/P-384", "nist/P-256", "chrome-anchor", true)
	privateP256 := chromeFixture("nist/P-256", "nist/P-256", "private-self-signed", true)
	unverifiedP256 := chromeFixture("nist/P-256", "nist/P-256", "chrome-anchor", false)
	urgent := &contracts.MoscaInput{DataShelfLifeYears: 7, MigrationTimeYears: 4, QuantumHorizonYears: 10}
	equal := &contracts.MoscaInput{DataShelfLifeYears: 6, MigrationTimeYears: 4, QuantumHorizonYears: 10}

	tests := []struct {
		name, rule, want string
		input            *contracts.MoscaInput
		assets           []contracts.CorrelatedAsset
	}{
		{"UIDAI classical", "UIDAI-2026-TLS-KEX", "FAIL", nil, one(classical)},
		{"UIDAI legacy TLS", "UIDAI-2026-TLS-KEX", "FAIL", nil, one(makeTLS(scope, "1.2", ""))},
		{"UIDAI hybrid", "UIDAI-2026-TLS-KEX", "", nil, one(hybrid)},
		{"UIDAI Go ML-KEM spelling", "UIDAI-2026-TLS-KEX", "", nil, one(makeTLS(scope, "1.3", "MLKEM1024"))},
		{"UIDAI unscoped", "UIDAI-2026-TLS-KEX", "", nil, one(makeTLS("other.example:443", "1.3", "X25519"))},
		{"UIDAI unresolved", "UIDAI-2026-TLS-KEX", "", nil, one(makeTLS(scope, "1.3", ""))},
		{"Chrome P-256 CA", "CHROME-2027-P256-CA", "FAIL", nil, publicP256},
		{"Chrome P-256 leaf under P-384 CA", "CHROME-2027-P256-CA", "", nil, leafUnderP384},
		{"Chrome private CA", "CHROME-2027-P256-CA", "", nil, privateP256},
		{"Chrome unverified CA", "CHROME-2027-P256-CA", "", nil, unverifiedP256},
		{"Chrome P-256 leaf", "CHROME-2027-P256-LEAF", "WARN", nil, leafUnderP384},
		{"Chrome P-384 leaf", "CHROME-2027-P256-LEAF", "", nil, publicP256},
		{"Chrome private leaf", "CHROME-2027-P256-LEAF", "", nil, privateP256},
		{"CERT-In classical transit", "CERTIN-2026-TLS-HYBRID", "WARN", nil, one(classical)},
		{"CERT-In hybrid transit", "CERTIN-2026-TLS-HYBRID", "", nil, one(hybrid)},
		{"CERT-In interim transit", "CERTIN-2026-TLS-HYBRID", "", nil, one(makeTLS(scope, "1.3", "CurveP384"))},
		{"CERT-In weak RSA", "CERTIN-2026-WEAK-ASYM", "FAIL", nil, one(makeCert(1024, "SHA256-RSA"))},
		{"CERT-In weak digest", "CERTIN-2026-WEAK-ASYM", "FAIL", nil, one(makeCert(2048, "SHA1-RSA"))},
		{"CERT-In MD5 digest", "CERTIN-2026-WEAK-ASYM", "FAIL", nil, one(makeCert(2048, "MD5-RSA"))},
		{"CERT-In SHA-1 self-signed RSA-2048 root", "CERTIN-2026-WEAK-ASYM", "", nil, one(makeCA(2048, x509.SHA1WithRSA, "CN=Legacy Root"))},
		{"CERT-In MD5 self-signed RSA-2048 root", "CERTIN-2026-WEAK-ASYM", "", nil, one(makeCA(2048, x509.MD5WithRSA, "CN=Legacy Root"))},
		{"CERT-In SHA-1 self-signed RSA-1024 root", "CERTIN-2026-WEAK-ASYM", "FAIL", nil, one(makeCA(1024, x509.SHA1WithRSA, "CN=Legacy Root"))},
		{"CERT-In SHA-1 cross-signed CA", "CERTIN-2026-WEAK-ASYM", "FAIL", nil, one(makeCA(2048, x509.SHA1WithRSA, "CN=Other Root"))},
		{"CERT-In MD5 intermediate CA", "CERTIN-2026-WEAK-ASYM", "FAIL", nil, one(makeCA(2048, x509.MD5WithRSA, "CN=Other Root"))},
		{"CERT-In healthy RSA", "CERTIN-2026-WEAK-ASYM", "", nil, one(makeCert(2048, "SHA256-RSA"))},
		{"CERT-In RSA header lacks a key length", "CERTIN-2026-WEAK-ASYM", "", nil, one(makeAlgorithm("RSA-PKCS1-1.5-SHA-256", true))},
		{"RBI urgent negotiated KEX", "RBI-QSAFE-HNDL-TRANSIT", "WARN", urgent, one(classical)},
		{"RBI equal window", "RBI-QSAFE-HNDL-TRANSIT", "", equal, one(classical)},
		{"RBI omitted window", "RBI-QSAFE-HNDL-TRANSIT", "", nil, one(classical)},
		{"RBI SSH offer only", "RBI-QSAFE-HNDL-TRANSIT", "", urgent, one(sshOffer)},
		{"RBI hybrid KEX", "RBI-QSAFE-HNDL-TRANSIT", "", urgent, one(hybrid)},
		{"RBI JOSE signature", "RBI-QSAFE-INVENTORY-SIG", "WARN", nil, one(makeAlgorithm("ECDSA-nist/P-256-SHA-256", true))},
		{"RBI certificate signature", "RBI-QSAFE-INVENTORY-SIG", "WARN", nil, one(makeCert(2048, "SHA256-RSA"))},
		{"RBI non-JOSE signature", "RBI-QSAFE-INVENTORY-SIG", "", nil, one(makeAlgorithm("ECDSA-nist/P-256-SHA-256", false))},
		{"CNSA classical signature", "CNSA2-ASYM-QUANTUM-VULN", "WARN", nil, one(makeAlgorithm("Ed25519", false))},
		{"CNSA classical KEX", "CNSA2-ASYM-QUANTUM-VULN", "WARN", nil, one(makeAlgorithm("x25519", false))},
		{"CNSA PQ signature", "CNSA2-ASYM-QUANTUM-VULN", "", nil, one(makeAlgorithm("ML-DSA-87", false))},
		{"CNSA weak cipher", "CNSA2-SYM-WEAK", "FAIL", nil, one(makeAlgorithm("AES-128-GCM", false))},
		{"CNSA 3DES", "CNSA2-SYM-WEAK", "FAIL", nil, one(makeAlgorithm("3DES-CBC", false))},
		{"CNSA RC4-128", "CNSA2-SYM-WEAK", "FAIL", nil, one(makeAlgorithm("RC4-128", false))},
		{"CNSA MD5", "CNSA2-SYM-WEAK", "FAIL", nil, one(makeAlgorithm("MD5", false))},
		{"CNSA SHA-1", "CNSA2-SYM-WEAK", "FAIL", nil, one(makeAlgorithm("SHA-1", false))},
		{"CNSA weak hash", "CNSA2-SYM-WEAK", "FAIL", nil, one(makeAlgorithm("SHA-256", false))},
		{"CNSA accepted cipher", "CNSA2-SYM-WEAK", "", nil, one(makeAlgorithm("AES-256-GCM", false))},
		{"CNSA accepted hash", "CNSA2-SYM-WEAK", "", nil, one(makeAlgorithm("SHA-384", false))},
	}
	covered := make(map[string]map[bool]bool)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report, err := engine.EvaluateReport(t.Context(), tt.assets, tt.input)
			if err != nil {
				t.Fatal(err)
			}
			if tt.name == "UIDAI Go ML-KEM spelling" && slices.ContainsFunc(report.Diagnostics, func(d Diagnostic) bool {
				return strings.Contains(d.Message, "UIDAI group classification unavailable")
			}) {
				t.Fatalf("incorrect ML-KEM coverage diagnostic: %+v", report.Diagnostics)
			}
			var got []contracts.PolicyFinding
			for _, f := range report.Findings {
				if (f.Mosca == nil) != (tt.input == nil) {
					t.Fatalf("unexpected Mosca value %+v", f.Mosca)
				}
				if f.RuleID == tt.rule {
					got = append(got, f)
				}
			}
			if tt.want == "" {
				if len(got) > 0 {
					t.Fatalf("unexpected findings: %+v", got)
				}
			} else {
				if len(got) != 1 || got[0].Decision != tt.want {
					t.Fatalf("want one %s finding, got %+v", tt.want, got)
				}
				f, c := got[0], engine.clauses[tt.rule]
				if f.AuthorityRef != c.authority || f.EnforcementStatus != c.enforcement || f.Framework != c.framework || f.EffectiveDate != c.date {
					t.Fatalf("finding lost mandate metadata: %+v", f)
				}
			}
		})
		if covered[tt.rule] == nil {
			covered[tt.rule] = make(map[bool]bool)
		}
		covered[tt.rule][tt.want != ""] = true
	}
	for id := range engine.clauses {
		if !covered[id][true] || !covered[id][false] {
			t.Errorf("mandate clause %s needs positive and negative cases", id)
		}
	}
}

func one(a contracts.CorrelatedAsset) []contracts.CorrelatedAsset {
	return []contracts.CorrelatedAsset{a}
}

func chromeFixture(leafCurve, rootCurve, rootFingerprint string, verified bool) []contracts.CorrelatedAsset {
	endpoint := "chrome.example:443"
	cert := func(ref, curve, fingerprint string, ca bool) contracts.CorrelatedAsset {
		return contracts.CorrelatedAsset{BOMRef: ref, AssetType: contracts.AssetCertificate,
			Observations: []contracts.CryptoObservation{{ID: ref, Source: contracts.SourceNetworkTLS, Location: contracts.SourceLocation{Endpoint: endpoint},
				Certificate: &contracts.CertificateEvidence{FingerprintSHA256: fingerprint, EllipticCurve: curve, IsCA: ca}}}}
	}
	tls := &contracts.TLSEvidence{ServerName: "chrome.example", Version: "1.3", KeyExchangeGroup: "X25519MLKEM768",
		PeerCertificateIDs: []string{"leaf", "root"}}
	if verified {
		tls.VerifiedChainIDs = [][]string{{"leaf", "root"}}
	}
	handshake := contracts.CorrelatedAsset{BOMRef: "tls", AssetType: contracts.AssetProtocol,
		Observations: []contracts.CryptoObservation{{Source: contracts.SourceNetworkTLS, TLS: tls,
			Location: contracts.SourceLocation{Endpoint: endpoint}}}}
	return []contracts.CorrelatedAsset{cert("leaf", leafCurve, "leaf-fingerprint", false), cert("root", rootCurve, rootFingerprint, true), handshake}
}

func TestMosca(t *testing.T) {
	result, err := CalculateMosca(contracts.MoscaInput{DataShelfLifeYears: 6, MigrationTimeYears: 4, QuantumHorizonYears: 10})
	if err != nil || result.Urgent || result.MarginYears != 0 || !strings.Contains(result.FormulaTrace, "10 > 10 = false") {
		t.Fatalf("Mosca equality: %+v, %v", result, err)
	}
	for _, n := range []float64{-1, math.NaN(), math.Inf(1), math.MaxFloat64} {
		if _, err := CalculateMosca(contracts.MoscaInput{DataShelfLifeYears: n, MigrationTimeYears: n}); err == nil {
			t.Errorf("accepted invalid Mosca input %v", n)
		}
	}
	resolver, err := normalize.New(pqc.Specs())
	if err != nil {
		t.Fatal(err)
	}
	engine, err := New(t.Context(), pqc.Specs(), resolver, Options{})
	if err != nil {
		t.Fatal(err)
	}
	report, err := engine.EvaluateReport(t.Context(), nil, nil)
	if err != nil || report.Mosca != nil || !slices.ContainsFunc(report.Diagnostics, func(d Diagnostic) bool {
		return strings.Contains(d.Message, "unevaluated")
	}) {
		t.Fatalf("unexpected unevaluated report: %+v, %v", report, err)
	}
}
