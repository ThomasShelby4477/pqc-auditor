package correlator

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func TestCertificateIdentityAndState(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cert := func(id, fingerprint string, network, ca bool) contracts.CryptoObservation {
		o := contracts.CryptoObservation{
			ID: id, Source: contracts.SourceArtifactCert, AssetType: contracts.AssetCertificate,
			Canonical: contracts.CanonicalCrypto{Name: "X.509"}, ObservedAt: now,
			Certificate: &contracts.CertificateEvidence{FingerprintSHA256: strings.Repeat(fingerprint, 64), Subject: "CN=Same Name", IsCA: ca},
			Location:    contracts.SourceLocation{FilePath: "chain.pem"},
		}
		if network {
			o.Source = contracts.SourceNetworkTLS
			o.Location = contracts.SourceLocation{Endpoint: "example.test:443"}
		}
		return o
	}
	artifactLeaf := cert("artifact-leaf", "a", false, false)
	peerLeaf := cert("peer-leaf", "A", true, false)
	peerLeaf.Certificate.IssuerCertificateIDs = []string{"root"}
	other := cert("other", "b", false, false)
	root := cert("root", "c", true, true)
	tls := contracts.CryptoObservation{ID: "tls", Source: contracts.SourceNetworkTLS, AssetType: contracts.AssetProtocol,
		ObservedAt: now, Canonical: contracts.CanonicalCrypto{Name: "TLS"}, Location: peerLeaf.Location,
		TLS: &contracts.TLSEvidence{ServerName: "example.test", PeerCertificateIDs: []string{"peer-leaf"}, VerifiedChainIDs: [][]string{{"peer-leaf", "root"}}}}
	virtual := tls
	virtual.ID = "virtual"
	virtual.TLS = &contracts.TLSEvidence{ServerName: "another.test", PeerCertificateIDs: []string{"peer-leaf"}}
	observations := []contracts.CryptoObservation{artifactLeaf, other, peerLeaf, tls, virtual, root, artifactLeaf}
	c := Correlator{}
	assets, err := c.Correlate(observations)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(observations)
	reversed, err := c.Correlate(observations)
	if err != nil || !reflect.DeepEqual(assets, reversed) {
		t.Fatalf("unstable asset graph: %v", err)
	}
	byID := make(map[string]contracts.CorrelatedAsset)
	for _, a := range assets {
		for _, o := range a.Observations {
			byID[o.ID] = a
		}
	}
	merged := byID[artifactLeaf.ID]
	if merged.BOMRef != byID[peerLeaf.ID].BOMRef || merged.State != contracts.StateRuntimeConfirmed || len(merged.Observations) != 2 {
		t.Fatalf("certificate merge lost usage state or citations: %+v", merged)
	}
	if byID[other.ID].BOMRef == merged.BOMRef || byID[other.ID].State != contracts.StateBundledUnused {
		t.Fatal("same-subject certificate inherited usage")
	}
	if byID[root.ID].State != contracts.StateBundledUnused {
		t.Fatal("anchor added during verification became active usage")
	}
	if !slices.Contains(merged.RelatedAssets, contracts.AssetLink{Type: "issuerCertificate", Ref: byID[root.ID].BOMRef}) {
		t.Fatal("missing verified issuer asset link")
	}
	if byID[tls.ID].BOMRef == byID[virtual.ID].BOMRef {
		t.Fatal("collapsed distinct TLS names on one endpoint")
	}

	bad := peerLeaf
	copyCert := *peerLeaf.Certificate
	bad.Certificate = &copyCert
	bad.Certificate.IssuerCertificateIDs = []string{"missing"}
	if _, err := c.Correlate([]contracts.CryptoObservation{bad}); err == nil {
		t.Fatal("accepted a dangling certificate reference")
	}
	bad.Certificate.FingerprintSHA256 = "invalid"
	if _, err := c.Correlate([]contracts.CryptoObservation{bad}); err == nil {
		t.Fatal("accepted an invalid fingerprint")
	}
	bad.Certificate.FingerprintSHA256 = artifactLeaf.Certificate.FingerprintSHA256
	bad.Certificate.IsCA = true
	if _, err := c.Correlate([]contracts.CryptoObservation{artifactLeaf, bad}); err == nil {
		t.Fatal("accepted conflicting metadata for one certificate")
	}
}
