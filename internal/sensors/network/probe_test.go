package network_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/network"
	"github.com/ThomasShelby4477/pqc-auditor/internal/testfixture"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func prober(t *testing.T, roots ...*x509.Certificate) *network.Prober {
	t.Helper()
	resolver, err := normalize.New(os.DirFS("../../../specs"))
	if err != nil {
		t.Fatal(err)
	}
	return network.New(resolver, roots...)
}

func TestTLSLoopback(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0,tlssecpmlkem=0")
	for _, test := range []struct {
		name         string
		version      uint16
		group        tls.CurveID
		canonical    string
		trustRoot    bool
		sendRoot     bool
		rsa1024      bool
		serverName   string
		wantVerified bool
	}{
		{"classical13", tls.VersionTLS13, tls.X25519, "x25519", true, false, false, "", true},
		{"hybrid13", tls.VersionTLS13, tls.X25519MLKEM768, normalize.HybridX25519MLKEM768, true, true, false, "localhost", true},
		{"p256-hybrid13", tls.VersionTLS13, tls.SecP256r1MLKEM768, normalize.HybridP256MLKEM768, true, false, false, "", true},
		{"p384-hybrid13", tls.VersionTLS13, tls.SecP384r1MLKEM1024, normalize.HybridP384MLKEM1024, true, false, false, "", true},
		{"mlkem1024-tls13", tls.VersionTLS13, tls.MLKEM1024, "ML-KEM-1024", true, false, false, "", true},
		{"rsa1024-tls12", tls.VersionTLS12, tls.CurveP256, "ECDH-nist/P-256", false, true, true, "", false},
		{"wrong-sni", tls.VersionTLS13, tls.X25519, "x25519", true, false, false, "another.invalid", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			chain := testfixture.NewChain(t, test.rsa1024)
			var roots []*x509.Certificate
			if test.trustRoot {
				roots = append(roots, chain.Root)
			}
			address := testfixture.ServeTLS(t, chain, test.sendRoot, test.version, test.group)
			result, err := prober(t, roots...).Probe(context.Background(), contracts.NetworkProbeTarget{
				Address: address, Protocol: "tls", ServerName: test.serverName, Timeout: 3 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			var handshake *contracts.TLSEvidence
			certificates := make(map[string]*contracts.CertificateEvidence)
			algorithms := make(map[string]bool)
			for _, observation := range result {
				if observation.Source != contracts.SourceNetworkTLS || observation.Location.Endpoint != address {
					t.Fatalf("invalid TLS provenance: %+v", observation)
				}
				if observation.TLS != nil {
					handshake = observation.TLS
				}
				if observation.Certificate != nil {
					certificates[observation.ID] = observation.Certificate
				}
				if observation.AssetType == contracts.AssetAlgorithm {
					algorithms[observation.Canonical.Name] = true
				}
			}
			version := strings.TrimPrefix(tls.VersionName(test.version), "TLS ")
			if handshake == nil || handshake.Version != version || handshake.KeyExchangeGroup != test.group.String() ||
				!strings.HasPrefix(handshake.CipherSuite, "TLS_") || !algorithms[test.canonical] {
				t.Fatalf("unexpected handshake or normalization: %+v, %v", handshake, algorithms)
			}
			if parts, hybrid := normalize.HybridConstituents(test.canonical); hybrid && (!algorithms[parts[0]] || !algorithms[parts[1]]) {
				t.Fatalf("missing hybrid constituents: %v", algorithms)
			}
			if (len(handshake.PeerCertificateIDs) == 3) != test.sendRoot ||
				(len(handshake.VerifiedChainIDs) != 0) != test.wantVerified {
				t.Fatalf("incorrect peer/verified distinction: %+v", handshake)
			}
			leaf := certificates[handshake.PeerCertificateIDs[0]]
			intermediateID := handshake.PeerCertificateIDs[1]
			if leaf == nil || leaf.IsCA || !slices.Equal(leaf.IssuerCertificateIDs, []string{intermediateID}) {
				t.Fatalf("missing leaf issuer evidence: %+v", leaf)
			}
			if test.rsa1024 && (leaf.PublicKeyType != "RSA" || leaf.PublicKeyBits != 1024) {
				t.Fatalf("missing weak RSA key evidence: %+v", leaf)
			}
			if test.wantVerified || test.sendRoot {
				rootID := ""
				if test.wantVerified {
					path := handshake.VerifiedChainIDs[0]
					if len(path) != 3 || !slices.Equal(path[:2], handshake.PeerCertificateIDs[:2]) {
						t.Fatalf("unexpected verified chain: %v", path)
					}
					rootID = path[2]
				} else {
					rootID = handshake.PeerCertificateIDs[2]
				}
				root := certificates[rootID]
				if root == nil || !root.IsCA || root.EllipticCurve != "nist/P-256" || root.Subject != chain.Root.Subject.String() ||
					!slices.Equal(certificates[intermediateID].IssuerCertificateIDs, []string{rootID}) {
					t.Fatalf("missing P-256 root evidence: %+v", root)
				}
			} else if len(certificates) != 2 {
				t.Fatalf("invented root certificate: %+v", certificates)
			}
			if test.group == tls.X25519MLKEM768 && (!algorithms["x25519"] || !algorithms["ML-KEM-768"]) {
				t.Fatalf("missing hybrid constituents: %v", algorithms)
			}
		})
	}
}

func TestSSHLoopbackOffers(t *testing.T) {
	for _, test := range []struct {
		name string
		kex  string
	}{
		{"classical", "curve25519-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,ext-info-s"},
		{"hybrid", "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,diffie-hellman-group14-sha256"},
	} {
		t.Run(test.name, func(t *testing.T) {
			address := testfixture.ServeSSH(t, testfixture.SSHPacket(testfixture.SSHLists(test.kex)))
			result, err := prober(t).Probe(context.Background(), contracts.NetworkProbeTarget{Address: address, Protocol: "ssh"})
			if err != nil {
				t.Fatal(err)
			}
			offer := result[0].SSH
			if offer == nil || offer.Version != "2.0" || !slices.Equal(offer.KeyExchanges, strings.Split(test.kex, ",")) ||
				!slices.Equal(offer.HostKeyAlgorithms, []string{"ssh-ed25519", "rsa-sha2-256"}) ||
				!slices.Equal(offer.CiphersClientToServer, []string{"chacha20-poly1305@openssh.com", "aes128-ctr"}) ||
				!slices.Equal(offer.CiphersServerToClient, []string{"aes256-gcm@openssh.com"}) {
				t.Fatalf("lost ordered SSH offer: %+v", offer)
			}
			names := make(map[string]bool)
			for _, observation := range result {
				if observation.Source != contracts.SourceNetworkSSH || observation.InvocationHits != 0 {
					t.Fatalf("incorrect SSH provenance: %+v", observation)
				}
				names[observation.Canonical.Name] = true
			}
			if names[normalize.HybridX25519MLKEM768] != (test.name == "hybrid") ||
				names["sntrup761x25519-sha512"] || names["ext-info-s"] || !names["x25519"] || !names["FFDHE-group14"] {
				t.Fatalf("incorrect SSH canonical inventory: %v", names)
			}
		})
	}
}

func TestSSHMalformedOfferProducesNoEvidence(t *testing.T) {
	t.Run("malformed packet", func(t *testing.T) {
		address := testfixture.ServeSSH(t, []byte{0xff, 0xff, 0xff, 0xff, 4})
		result, err := prober(t).Probe(context.Background(), contracts.NetworkProbeTarget{Address: address, Protocol: "ssh"})
		var probeErr *network.ProbeError
		if !errors.As(err, &probeErr) || probeErr.Stage != "ssh" || len(result) != 0 {
			t.Fatalf("malformed packet was not rejected: %v %v", result, err)
		}
	})
	t.Run("malformed mandatory name-list", func(t *testing.T) {
		address := testfixture.ServeSSH(t, testfixture.SSHPacket(testfixture.SSHLists("curve25519-sha256,,mlkem768x25519-sha256")))
		result, err := prober(t).Probe(context.Background(), contracts.NetworkProbeTarget{Address: address, Protocol: "ssh"})
		if err == nil || len(result) != 0 {
			t.Fatalf("malformed offer was not rejected: %v %v", result, err)
		}
	})
}

func TestRejectImplicitTarget(t *testing.T) {
	for _, target := range []contracts.NetworkProbeTarget{
		{}, {Protocol: "ssh", Address: ":22"}, {Protocol: "tls", Address: "localhost"},
		{Protocol: "tls", Address: "127.0.0.1:0"},
	} {
		result, err := prober(t).Probe(context.Background(), target)
		var structured *network.ProbeError
		if !errors.As(err, &structured) || structured.Stage != "configuration" || len(result) != 0 {
			t.Fatalf("implicit target accepted: %+v, %v", target, err)
		}
	}
}
