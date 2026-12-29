package network

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/evidence"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

func (p *Prober) probeTLS(ctx context.Context, conn net.Conn, endpoint, serverName string) ([]contracts.CryptoObservation, error) {
	client := tls.Client(conn, &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
		ServerName: serverName,
		// Cover every PQ group supported by this toolchain even when local
		// GODEBUG settings disable PQ groups in the default profile.
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024,
			tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
		},
		// Complete the handshake to inventory even expired or untrusted peers.
		// VerifiedChainIDs come exclusively from the separate offline check below.
		InsecureSkipVerify: true,
	})
	if err := client.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := client.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("TLS peer presented no certificates")
	}

	capture := evidence.Capture{Source: contracts.SourceNetworkTLS, Location: contracts.SourceLocation{Endpoint: endpoint}, Agility: contracts.AgilityNegotiated, Time: time.Now()}
	version := "1.2"
	if state.Version == tls.VersionTLS13 {
		version = "1.3"
	}
	negotiated := &contracts.TLSEvidence{
		ServerName: serverName, Version: version, CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		PeerCertificateIDs: capture.CertificateIDs(state.PeerCertificates),
	}
	if state.CurveID != 0 {
		negotiated.KeyExchangeGroup = state.CurveID.String()
	}
	certificates := slices.Clone(state.PeerCertificates)
	for _, chain := range p.verifyChain(state.PeerCertificates, serverName, capture.Time) {
		negotiated.VerifiedChainIDs = append(negotiated.VerifiedChainIDs, capture.CertificateIDs(chain))
		certificates = append(certificates, chain...)
	}
	slices.SortFunc(negotiated.VerifiedChainIDs, slices.Compare)
	observation := capture.Observation(contracts.AssetProtocol, "tls", contracts.CanonicalCrypto{Name: "TLS"}, "tls:"+serverName)
	observation.TLS = negotiated
	result := []contracts.CryptoObservation{observation}
	result = append(result, capture.Certificates(p.resolver, certificates)...)
	if group, ok := p.resolver.ResolveGroup(negotiated.KeyExchangeGroup); ok {
		result = capture.WithAlgorithm(result, p.resolver, negotiated.KeyExchangeGroup, group, observation.ID, "group")
	}
	if cipher, ok := p.resolver.ResolveTLSCipher(negotiated.CipherSuite); ok {
		result = capture.WithAlgorithm(result, p.resolver, negotiated.CipherSuite, cipher, observation.ID, "cipher")
	}
	return result, nil
}

func (p *Prober) verifyChain(peer []*x509.Certificate, dnsName string, now time.Time) [][]*x509.Certificate {
	intermediates := x509.NewCertPool()
	for _, cert := range peer[1:] {
		intermediates.AddCert(cert)
	}
	chains, err := peer[0].Verify(x509.VerifyOptions{
		Roots: p.roots, Intermediates: intermediates, DNSName: dnsName, CurrentTime: now,
	})
	if err != nil {
		return nil
	}
	return chains
}
