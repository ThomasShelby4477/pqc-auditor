package network

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"time"

	"pqc-auditor/internal/sensors/evidence"
	"pqc-auditor/pkg/contracts"
)

func (p *Prober) probeTLS(ctx context.Context, conn net.Conn, endpoint, serverName string) ([]contracts.CryptoObservation, error) {
	client := tls.Client(conn, &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
		ServerName: serverName,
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
		Version: version, CipherSuite: tls.CipherSuiteName(state.CipherSuite),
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
	observation := capture.Observation(contracts.AssetProtocol, "tls", contracts.CanonicalCrypto{Name: "TLS"}, "tls:"+version)
	observation.TLS = negotiated
	result := []contracts.CryptoObservation{observation}
	result = append(result, capture.Certificates(p.resolver, certificates)...)
	if group, ok := p.resolver.ResolveGroup(negotiated.KeyExchangeGroup); ok {
		result = capture.WithAlgorithm(result, p.resolver, negotiated.KeyExchangeGroup, group, observation.ID+":group")
	}
	if cipher, ok := p.resolver.ResolveTLSCipher(negotiated.CipherSuite); ok {
		result = capture.WithAlgorithm(result, p.resolver, negotiated.CipherSuite, cipher, observation.ID+":cipher")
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
