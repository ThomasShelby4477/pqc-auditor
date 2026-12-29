package emit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

const privateCanary = "TEST_PRIVATE_KEY_MUST_NEVER_APPEAR"

func fixture(t *testing.T) (*CycloneDX17, []contracts.CorrelatedAsset) {
	t.Helper()
	specs := os.DirFS("../../specs")
	emitter, err := NewCycloneDX17(specs)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := normalize.New(specs)
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Date(2026, 3, 12, 15, 31, 9, 12520, time.FixedZone("example", 3600))
	observation := func(source contracts.EvidenceSource, location contracts.SourceLocation) contracts.CryptoObservation {
		return contracts.CryptoObservation{Source: source, ObservedAt: timestamp, Location: location}
	}
	ast := observation(contracts.SourceStaticAST, contracts.SourceLocation{FilePath: "./src/app.go", StartLine: 19, EndLine: 22, Symbol: "app.UseECDSA"})
	runtime := observation(contracts.SourceEBPFUprobe, contracts.SourceLocation{
		FilePath: "./src/app.go", StartLine: 45, Symbol: "EVP_PKEY_derive",
		Endpoint: "[2001:db8::1]:443", BinaryPath: "/opt/My Lib/libcrypto.so", PID: 92,
	})
	network := observation(contracts.SourceNetworkTLS, contracts.SourceLocation{Endpoint: "audit.example:443"})
	artifact := observation(contracts.SourceArtifactCert, contracts.SourceLocation{FilePath: "bundle.pem"})
	algorithm := func(ref, alias string, state contracts.VerificationState, items ...contracts.CryptoObservation) contracts.CorrelatedAsset {
		canonical, ok := resolver.Resolve(alias)
		if !ok {
			t.Fatalf("fixture alias did not resolve: %s", alias)
		}
		return contracts.CorrelatedAsset{BOMRef: ref, AssetType: contracts.AssetAlgorithm, Canonical: canonical, State: state, Observations: items}
	}
	assets := []contracts.CorrelatedAsset{
		algorithm("z-ecdsa", "ECDSA-prime256v1", contracts.StateRuntimeConfirmed, runtime, ast, ast),
		algorithm("b-x25519", "x25519", contracts.StateBundledUnused, artifact),
		algorithm("c-mlkem", "ML-KEM-768", contracts.StateBundledUnused, artifact),
		algorithm("a-hybrid", normalize.HybridX25519MLKEM768, contracts.StateRuntimeShadow, network),
		algorithm("e-aes", "AES-256-GCM", contracts.StateStaticUnverified, ast),
		{
			BOMRef: "k-cert", AssetType: contracts.AssetCertificate, State: contracts.StateBundledUnused,
			Canonical: contracts.CanonicalCrypto{Name: "test certificate"}, Observations: []contracts.CryptoObservation{artifact},
			RelatedAssets: []contracts.AssetLink{{Type: "algorithm", Ref: "z-ecdsa"}, {Type: "publicKey", Ref: "m-04"}},
		},
		{
			BOMRef: "d-tls", AssetType: contracts.AssetProtocol, State: contracts.StateRuntimeShadow,
			Canonical: contracts.CanonicalCrypto{Name: "TLS 1.3"}, Observations: []contracts.CryptoObservation{network},
			RelatedAssets: []contracts.AssetLink{{Type: "algorithm", Ref: "a-hybrid"}},
		},
	}
	assets[1].ParentComponentID = "0-bundle"
	assets[2].ParentComponentID = "0-bundle"
	assets[3].ConstituentRefs = []string{"c-mlkem", "b-x25519"}
	for i, kind := range []string{"private-key", "secret-key", "token", "shared-secret", "public-key", ""} {
		suspect := artifact
		suspect.RawIdentifier = privateCanary
		suspect.Metadata = map[string]any{
			"value": privateCanary, "privateKey": privateCanary, "token": privateCanary,
			"relatedCryptoMaterialProperties": map[string]any{"value": privateCanary},
		}
		assets = append(assets, contracts.CorrelatedAsset{
			BOMRef: fmt.Sprintf("m-%02d", i), AssetType: contracts.AssetRelatedCryptoMaterial, MaterialType: kind,
			State: contracts.StateBundledUnused, Canonical: contracts.CanonicalCrypto{Name: privateCanary, OID: privateCanary},
			Observations: []contracts.CryptoObservation{suspect}, RelatedAssets: []contracts.AssetLink{{Type: "algorithm", Ref: "z-ecdsa"}},
		})
	}
	return emitter, assets
}

func emitFixture(t *testing.T, emitter *CycloneDX17, assets []contracts.CorrelatedAsset) []byte {
	t.Helper()
	var output bytes.Buffer
	opts := contracts.EmitOptions{TargetName: "example audit target", TargetVersion: "1.0.0"}
	if err := emitter.Emit(context.Background(), assets, nil, opts, &output); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestCycloneDX17GeneratedCBOM(t *testing.T) {
	emitter, assets := fixture(t)
	data := emitFixture(t, emitter, assets)
	if err := emitter.Validate(data); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(privateCanary)) {
		t.Fatal("private material appeared in the emitted CBOM")
	}

	var document bom
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if document.SpecVersion != "1.7" || document.Schema != "http://cyclonedx.org/schema/bom-1.7.schema.json" {
		t.Fatal("document does not identify CycloneDX 1.7")
	}
	components := make(map[string]component)
	lastRef := ""
	for _, c := range document.Components {
		if c.Ref <= lastRef {
			t.Fatalf("components are not sorted by BOM reference")
		}
		lastRef = c.Ref
		components[c.Ref] = c
		if strings.HasPrefix(c.Ref, "m-") && (c.Crypto.Material == nil || c.Crypto.OID != "") {
			t.Errorf("material metadata missing or contaminated for %q", c.Ref)
		}
	}
	ecdsa := components["z-ecdsa"].Crypto.Algorithm
	if ecdsa.Curve != "nist/P-256" || ecdsa.Quantum == nil || *ecdsa.Quantum != 0 {
		t.Errorf("ECDSA parameters or explicit quantum level missing: %+v", ecdsa)
	}
	hybrid := components["a-hybrid"].Crypto.Algorithm
	if hybrid.Primitive != "kem" || hybrid.Family != "" || hybrid.Quantum != nil {
		t.Errorf("unexpected hybrid encoding: %+v", hybrid)
	}
	if got := components["k-cert"].Crypto.Certificate.Related; len(got) != 2 || got[1] != (contracts.AssetLink{Type: "publicKey", Ref: "m-04"}) {
		t.Errorf("certificate related assets: %+v", got)
	}
	if got := components["d-tls"].Crypto.Protocol.Related; len(got) != 1 || got[0].Ref != "a-hybrid" {
		t.Errorf("protocol related assets: %+v", got)
	}
	if got := components["m-00"].Crypto.Material; got.Type != "private-key" || len(got.Related) != 1 || got.Related[0].Ref != "z-ecdsa" {
		t.Errorf("private key related assets: %+v", got)
	}
	edges := make(map[string]dependency)
	for _, edge := range document.Dependencies {
		edges[edge.Ref] = edge
	}
	if !slices.Equal(edges["0-bundle"].Provides, []string{"b-x25519", "c-mlkem"}) || len(edges["0-bundle"].DependsOn) != 0 {
		t.Errorf("incorrect bundled-only edges: %+v", edges["0-bundle"])
	}
	if !slices.Equal(edges[targetRef].DependsOn, []string{"a-hybrid", "d-tls", "e-aes", "z-ecdsa"}) ||
		!slices.Contains(edges[targetRef].Provides, "k-cert") {
		t.Errorf("incorrect target evidence edges: %+v", edges[targetRef])
	}
	if !slices.Equal(edges["a-hybrid"].DependsOn, []string{"b-x25519", "c-mlkem"}) {
		t.Errorf("incorrect hybrid constituent edges: %+v", edges["a-hybrid"])
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	assertNoForbiddenFields(t, raw)
	assertCitations(t, raw, document, assets)
}

func assertNoForbiddenFields(t *testing.T, value any) {
	t.Helper()
	switch v := value.(type) {
	case map[string]any:
		for k, child := range v {
			switch k {
			case "curve", "signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef", "cryptoRefArray":
				t.Errorf("deprecated field %q was emitted", k)
			case "relatedCryptoMaterialProperties":
				if _, exists := child.(map[string]any)["value"]; exists {
					t.Error("related crypto material contains a value")
				}
			}
			assertNoForbiddenFields(t, child)
		}
	case []any:
		for _, child := range v {
			assertNoForbiddenFields(t, child)
		}
	}
}

func assertCitations(t *testing.T, raw map[string]any, document bom, assets []contracts.CorrelatedAsset) {
	t.Helper()
	sensors := make(map[string]string)
	for _, tool := range document.Metadata.Tools.Components {
		sensors[tool.Ref] = tool.Name
	}
	if len(sensors) != 4 {
		t.Fatalf("expected all four sensors, got %v", sensors)
	}
	type identity struct {
		ref, sensor, timestamp string
		location               contracts.SourceLocation
	}
	expected := make(map[identity]bool)
	for _, asset := range assets {
		for _, observation := range asset.Observations {
			expected[identity{asset.BOMRef, string(observation.Source), observation.ObservedAt.UTC().Format(time.RFC3339Nano), observation.Location}] = true
		}
	}

	for _, cited := range document.Citations {
		if len(cited.Pointers) != 2 {
			t.Fatalf("fixture citation needs component and occurrence pointers, got %v", cited.Pointers)
		}
		item := pointerValue(t, raw, cited.Pointers[0]).(map[string]any)
		loc := pointerValue(t, raw, cited.Pointers[1]).(map[string]any)
		if !strings.HasPrefix(cited.Pointers[1], cited.Pointers[0]+"/evidence/occurrences/") {
			t.Errorf("occurrence pointer points to a different component: %v", cited.Pointers)
		}
		var location contracts.SourceLocation
		if err := json.Unmarshal([]byte(loc["additionalContext"].(string)), &location); err != nil {
			t.Fatal(err)
		}
		key := identity{item["bom-ref"].(string), sensors[cited.AttributedTo], cited.Timestamp, location}
		if !expected[key] {
			t.Errorf("incorrect or duplicate citation: %+v", key)
		}
		delete(expected, key)
		if location.StartLine != 0 && loc["line"] != float64(location.StartLine) ||
			location.Symbol != "" && loc["symbol"] != location.Symbol {
			t.Errorf("native occurrence line or symbol changed: %v", loc)
		}
		if got := loc["location"]; !slices.Contains([]string{location.FilePath, location.BinaryPath, location.Endpoint}, fmt.Sprint(got)) {
			t.Errorf("native occurrence location changed: %v", loc)
		}
	}
	if len(expected) != 0 {
		t.Errorf("missing %d citations", len(expected))
	}
}

func pointerValue(t *testing.T, root any, pointer string) any {
	t.Helper()
	path, ok := strings.CutPrefix(pointer, "/")
	if !ok {
		t.Fatalf("not an absolute JSON Pointer: %q", pointer)
	}
	for _, token := range strings.Split(path, "/") {
		switch node := root.(type) {
		case map[string]any:
			root, ok = node[token]
			if !ok {
				t.Fatalf("pointer %q: missing property %q", pointer, token)
			}
		case []any:
			i, err := strconv.Atoi(token)
			if err != nil || i < 0 || i >= len(node) {
				t.Fatalf("pointer %q: bad array index %q", pointer, token)
			}
			root = node[i]
		default:
			t.Fatalf("pointer %q does not resolve", pointer)
		}
	}
	return root
}

func TestCycloneDX17Deterministic(t *testing.T) {
	emitter, assets := fixture(t)
	want := emitFixture(t, emitter, assets)
	slices.Reverse(assets)
	for i := range assets {
		slices.Reverse(assets[i].Observations)
		slices.Reverse(assets[i].ConstituentRefs)
		slices.Reverse(assets[i].RelatedAssets)
	}
	if got := emitFixture(t, emitter, assets); !bytes.Equal(got, want) {
		t.Fatal("shuffling assets, observations or refs changed the CBOM")
	}
}

func TestCycloneDX17RejectsInvalidInput(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func([]contracts.CorrelatedAsset)
		want string
	}{
		{"invalid material enum", func(a []contracts.CorrelatedAsset) { a[7].MaterialType = privateCanary }, "/relatedCryptoMaterialProperties/type (enum)"},
		{"unregistered curve", func(a []contracts.CorrelatedAsset) { a[0].Canonical.EllipticCurve = "secp256r1" }, "/ellipticCurve (enum)"},
		{"unregistered family", func(a []contracts.CorrelatedAsset) { a[0].Canonical.AlgorithmFamily = "made-up" }, "/algorithmFamily (enum)"},
		{"algorithm relation", func(a []contracts.CorrelatedAsset) {
			a[0].RelatedAssets = []contracts.AssetLink{{Type: "algorithm", Ref: a[1].BOMRef}}
		}, "constituent dependency"},
		{"composite missing constituent", func(a []contracts.CorrelatedAsset) { a[3].ConstituentRefs = a[3].ConstituentRefs[:1] }, "requires X25519 and ML-KEM-768"},
		{"missing evidence", func(a []contracts.CorrelatedAsset) { a[0].Observations = nil }, "requires sensor evidence"},
		{"missing timestamp", func(a []contracts.CorrelatedAsset) { a[0].Observations[0].ObservedAt = time.Time{} }, "timestamp is required"},
		{"unknown sensor", func(a []contracts.CorrelatedAsset) { a[0].Observations[0].Source = privateCanary }, "invalid observation sensor"},
		{"dangling related ref", func(a []contracts.CorrelatedAsset) { a[5].RelatedAssets[0].Ref = "missing" }, "invalid related cryptographic asset reference"},
		{"duplicate BOM ref", func(a []contracts.CorrelatedAsset) { a[0].BOMRef = a[1].BOMRef }, "duplicate cryptographic asset BOM reference"},
		{"invalid state", func(a []contracts.CorrelatedAsset) { a[0].State = "" }, "invalid crypto verification state"},
	} {
		t.Run(test.name, func(t *testing.T) {
			emitter, assets := fixture(t)
			test.edit(assets)
			var output bytes.Buffer
			err := emitter.Emit(context.Background(), assets, nil, contracts.EmitOptions{TargetName: "test"}, &output)
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), privateCanary) || output.Len() != 0 {
				t.Errorf("expected %q with no data or secret, got %v (%d bytes)", test.want, err, output.Len())
			}
		})
	}
}

func TestCycloneDX17SchemaRejectsInvalidDocuments(t *testing.T) {
	emitter, assets := fixture(t)
	data := emitFixture(t, emitter, assets)
	for _, test := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"wrong version", func(b map[string]any) { b["specVersion"] = "1.6" }},
		{"missing attribution", func(b map[string]any) { delete(firstCitation(b), "attributedTo") }},
		{"both pointer forms", func(b map[string]any) { firstCitation(b)["expressions"] = []string{"$.components[0]"} }},
		{"empty pointers", func(b map[string]any) { firstCitation(b)["pointers"] = []string{} }},
		{"missing timestamp", func(b map[string]any) { delete(firstCitation(b), "timestamp") }},
		{"invalid timestamp", func(b map[string]any) { firstCitation(b)["timestamp"] = "yesterday" }},
		{"unknown citation field", func(b map[string]any) { firstCitation(b)["source"] = "network_tls" }},
		{"duplicate citation", func(b map[string]any) { b["citations"] = append(b["citations"].([]any), firstCitation(b)) }},
		{"bad signature sibling", func(b map[string]any) { b["signature"] = map[string]any{"algorithm": "unknown"} }},
		{"bad SPDX sibling", func(b map[string]any) {
			b["components"].([]any)[0].(map[string]any)["licenses"] = []any{map[string]any{"license": map[string]any{"id": "not-a-license"}}}
		}},
		{"misplaced related assets", func(b map[string]any) {
			c := b["components"].([]any)[1].(map[string]any)
			c["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["relatedCryptographicAssets"] = []any{}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var raw map[string]any
			if err := json.Unmarshal(data, &raw); err != nil {
				t.Fatal(err)
			}
			test.edit(raw)
			invalid, err := json.Marshal(raw)
			if err != nil {
				t.Fatal(err)
			}
			if emitter.Validate(invalid) == nil {
				t.Errorf("schema accepted %s", test.name)
			}
		})
	}
}

func firstCitation(b map[string]any) map[string]any {
	return b["citations"].([]any)[0].(map[string]any)
}
