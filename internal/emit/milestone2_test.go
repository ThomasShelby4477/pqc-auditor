package emit

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/artifact"
	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/network"
	"github.com/ThomasShelby4477/pqc-auditor/internal/testfixture"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func TestMilestone2ObservationsValidateAsCycloneDX17(t *testing.T) {
	specs := os.DirFS("../../specs")
	resolver, err := normalize.New(specs)
	if err != nil {
		t.Fatal(err)
	}
	emitter, err := NewCycloneDX17(specs)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	chain := testfixture.NewChain(t, false)
	rootPath := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain.Root.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	artifactRecords, err := artifact.New(resolver).ScanPath(ctx, rootPath)
	if err != nil {
		t.Fatal(err)
	}
	local := network.New(resolver, chain.Root)
	tlsAddress := testfixture.ServeTLS(t, chain, false, tls.VersionTLS13, tls.X25519MLKEM768)
	tlsRecords, err := local.Probe(ctx, contracts.NetworkProbeTarget{Address: tlsAddress, Protocol: "tls"})
	if err != nil {
		t.Fatal(err)
	}
	sshAddress := testfixture.ServeSSH(t, testfixture.SSHPacket(testfixture.SSHLists(
		"mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
	)))
	sshRecords, err := local.Probe(ctx, contracts.NetworkProbeTarget{Address: sshAddress, Protocol: "ssh"})
	if err != nil {
		t.Fatal(err)
	}
	observations := slices.Concat(artifactRecords, tlsRecords, sshRecords)
	assets := correlateMilestone2Fixture(observations)
	var output bytes.Buffer
	options := contracts.EmitOptions{TargetName: "local service"}
	if err := emitter.Emit(ctx, assets, nil, options, &output); err != nil {
		t.Fatal(err)
	}
	if err := emitter.Validate(output.Bytes()); err != nil {
		t.Fatal(err)
	}
	var document bom
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	byRef := make(map[string]component)
	for _, c := range document.Components {
		byRef[c.Ref] = c
	}
	var tlsComponent, sshComponent, artifactRoot component
	for _, observation := range observations {
		switch {
		case observation.TLS != nil:
			tlsComponent = byRef[observation.ID]
		case observation.SSH != nil:
			sshComponent = byRef[observation.ID]
		case observation.Source == contracts.SourceArtifactCert && observation.Certificate != nil:
			artifactRoot = byRef[observation.ID]
		}
	}
	cert := artifactRoot.Crypto.Certificate
	if cert.Subject != chain.Root.Subject.String() || cert.Issuer != chain.Root.Issuer.String() ||
		cert.NotBefore == "" || cert.NotAfter == "" || !slices.Contains(artifactRoot.Properties, property{
		Name: "pqc-auditor:certificate.ellipticCurve", Value: "nist/P-256",
	}) {
		t.Fatalf("missing certificate metadata: %+v, %+v", cert, artifactRoot.Properties)
	}

	tlsProtocol := tlsComponent.Crypto.Protocol
	if tlsProtocol.Type != "tls" || tlsProtocol.Version != "1.3" || len(tlsProtocol.CipherSuites) != 1 ||
		!slices.Equal(tlsProtocol.CipherSuites[0].TLSGroups, []string{"X25519MLKEM768"}) {
		t.Fatalf("missing negotiated TLS properties: %+v", tlsProtocol)
	}
	var handshake tlsOccurrence
	if err := json.Unmarshal([]byte(tlsComponent.Properties[0].Value), &handshake); err != nil {
		t.Fatal(err)
	}
	if handshake.Endpoint != tlsAddress || len(handshake.PeerChain) != 2 ||
		len(handshake.VerifiedChains) != 1 || len(handshake.VerifiedChains[0]) != 3 {
		t.Fatalf("incorrect chain provenance: %+v", handshake)
	}
	rootRef := handshake.VerifiedChains[0][2]
	if byRef[rootRef].Crypto.Certificate.Subject != chain.Root.Subject.String() ||
		!slices.Contains(tlsProtocol.Related, contracts.AssetLink{Type: "verifiedCertificate", Ref: rootRef}) ||
		!slices.Contains(byRef[handshake.PeerChain[1]].Crypto.Certificate.Related, contracts.AssetLink{Type: "issuerCertificate", Ref: rootRef}) {
		t.Fatalf("missing or inaccurate CBOM chain links: %+v", tlsProtocol.Related)
	}
	sshProtocol := sshComponent.Crypto.Protocol
	var offer sshOccurrence
	if err := json.Unmarshal([]byte(sshComponent.Properties[0].Value), &offer); err != nil {
		t.Fatal(err)
	}
	if sshProtocol.Type != "ssh" || offer.Endpoint != sshAddress ||
		!slices.Contains(offer.KeyExchanges, "sntrup761x25519-sha512") ||
		!slices.Equal(offer.CiphersServerToClient, []string{"aes256-gcm@openssh.com"}) {
		t.Fatalf("missing full advertised SSH evidence: %+v", offer)
	}
	edges := make(map[string]dependency)
	for _, edge := range document.Dependencies {
		edges[edge.Ref] = edge
	}
	owner := edges[targetRef]
	if !slices.Contains(owner.Provides, artifactRoot.Ref) || !slices.Contains(owner.Provides, sshComponent.Ref) ||
		slices.Contains(owner.DependsOn, sshComponent.Ref) || !slices.Contains(owner.DependsOn, tlsComponent.Ref) {
		t.Fatalf("incorrect presence/usage edges: %+v", owner)
	}
	hybrids := 0
	for _, obs := range observations {
		if obs.Canonical.Name == normalize.HybridX25519MLKEM768 {
			hybrids++
			if len(edges[obs.ID].DependsOn) != 2 || !matchesStateEdge(obs, owner) {
				t.Fatalf("hybrid lost its constituent or owner edges: %+v", edges[obs.ID])
			}
		}
	}
	if hybrids != 2 {
		t.Fatalf("want one hybrid each from TLS and SSH, got %d", hybrids)
	}
	for _, source := range []string{"artifact_cert", "network_tls", "network_ssh"} {
		if !slices.ContainsFunc(document.Citations, func(c citation) bool {
			return c.AttributedTo == sensorPrefix+source && len(c.Pointers) != 0
		}) {
			t.Fatalf("missing citation for %s", source)
		}
	}
	for _, forbidden := range []string{`"curve":`, `"signatureAlgorithmRef":`, `"subjectPublicKeyRef":`, `"algorithmRef":`, `"cryptoRefArray":`} {
		if strings.Contains(output.String(), forbidden) {
			t.Fatalf("deprecated output field %s", forbidden)
		}
	}

	slices.Reverse(assets)
	var reversed bytes.Buffer
	if err := emitter.Emit(ctx, assets, nil, options, &reversed); err != nil || !bytes.Equal(output.Bytes(), reversed.Bytes()) {
		t.Fatalf("output changed with input order: %v", err)
	}
}

// The integration fixture supplies CorrelatedAssets at Milestone 1's public
// emitter boundary. Production correlation is a later milestone.
func correlateMilestone2Fixture(observations []contracts.CryptoObservation) []contracts.CorrelatedAsset {
	assets := make([]contracts.CorrelatedAsset, 0, len(observations))
	for _, observation := range observations {
		state := contracts.StateRuntimeShadow
		switch observation.Source {
		case contracts.SourceArtifactCert:
			state = contracts.StateBundledUnused
		case contracts.SourceNetworkSSH:
			state = contracts.StateAdvertised
		}
		asset := contracts.CorrelatedAsset{
			BOMRef: observation.ID, AssetType: observation.AssetType, Canonical: observation.Canonical,
			State: state, Observations: []contracts.CryptoObservation{observation},
		}
		if observation.Canonical.Name == normalize.HybridX25519MLKEM768 {
			for _, candidate := range observations {
				if candidate.Source == observation.Source && candidate.Location == observation.Location &&
					(candidate.RawIdentifier == "x25519" || candidate.RawIdentifier == "ML-KEM-768") {
					asset.ConstituentRefs = append(asset.ConstituentRefs, candidate.ID)
				}
			}
		}
		assets = append(assets, asset)
	}
	return assets
}

func matchesStateEdge(observation contracts.CryptoObservation, owner dependency) bool {
	if observation.Source == contracts.SourceNetworkSSH {
		return slices.Contains(owner.Provides, observation.ID) && !slices.Contains(owner.DependsOn, observation.ID)
	}
	return slices.Contains(owner.DependsOn, observation.ID) && !slices.Contains(owner.Provides, observation.ID)
}
