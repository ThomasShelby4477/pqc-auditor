package emit

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

type certificateProperties struct {
	Subject   string                `json:"subjectName,omitempty"`
	Issuer    string                `json:"issuerName,omitempty"`
	NotBefore string                `json:"notValidBefore,omitempty"`
	NotAfter  string                `json:"notValidAfter,omitempty"`
	Format    string                `json:"certificateFormat,omitempty"`
	Related   []contracts.AssetLink `json:"relatedCryptographicAssets,omitempty"`
}

type protocolProperties struct {
	Type         string                `json:"type,omitempty"`
	Version      string                `json:"version,omitempty"`
	CipherSuites []cipherSuite         `json:"cipherSuites,omitempty"`
	Related      []contracts.AssetLink `json:"relatedCryptographicAssets,omitempty"`
}

type cipherSuite struct {
	Name      string   `json:"name"`
	TLSGroups []string `json:"tlsGroups,omitempty"`
}

func attachCertificate(c *component, observations []contracts.CryptoObservation, links []contracts.AssetLink, certificateRefs map[string]string) error {
	wire := &certificateProperties{Related: links}
	var first *contracts.CertificateEvidence
	for _, observation := range observations {
		cert := observation.Certificate
		if cert == nil {
			continue
		}
		if first == nil {
			first = cert
		} else if !sameCertificate(first, cert) {
			return errors.New("conflicting metadata for correlated certificate")
		}
		for _, id := range cert.IssuerCertificateIDs {
			ref := certificateRefs[id]
			if ref == "" {
				return errors.New("issuer certificate observation has no asset")
			}
			if ref != c.Ref {
				wire.Related = append(wire.Related, contracts.AssetLink{Type: "issuerCertificate", Ref: ref})
			}
		}
	}
	if first != nil {
		wire.Subject, wire.Issuer = first.Subject, first.Issuer
		wire.Format = "X.509"
		wire.NotBefore, wire.NotAfter = formatCertTime(first.NotBefore), formatCertTime(first.NotAfter)
		addProperty(c, "certificate.derSha256", first.FingerprintSHA256)
		addProperty(c, "certificate.publicKeyType", first.PublicKeyType)
		if first.PublicKeyBits > 0 {
			addProperty(c, "certificate.publicKeyBits", strconv.Itoa(first.PublicKeyBits))
		}
		addProperty(c, "certificate.ellipticCurve", first.EllipticCurve)
		addProperty(c, "certificate.signatureAlgorithm", first.SignatureAlgorithm)
		addProperty(c, "certificate.isCA", strconv.FormatBool(first.IsCA))
	}
	wire.Related = uniqueAssetLinks(wire.Related)
	c.Crypto.Certificate = wire
	return nil
}

func sameCertificate(a, b *contracts.CertificateEvidence) bool {
	return a.FingerprintSHA256 == b.FingerprintSHA256 && a.Subject == b.Subject && a.Issuer == b.Issuer &&
		a.PublicKeyType == b.PublicKeyType && a.PublicKeyBits == b.PublicKeyBits && a.EllipticCurve == b.EllipticCurve &&
		a.SignatureAlgorithm == b.SignatureAlgorithm && a.IsCA == b.IsCA &&
		a.NotBefore.Equal(b.NotBefore) && a.NotAfter.Equal(b.NotAfter)
}

func formatCertTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

type tlsOccurrence struct {
	ServerName     string     `json:"serverName,omitempty"`
	Endpoint       string     `json:"endpoint"`
	Version        string     `json:"version"`
	CipherSuite    string     `json:"cipherSuite"`
	Group          string     `json:"keyExchangeGroup,omitempty"`
	PeerChain      []string   `json:"peerChain"`
	VerifiedChains [][]string `json:"verifiedChains,omitempty"`
}

type sshOccurrence struct {
	Endpoint string `json:"endpoint"`
	contracts.SSHOfferEvidence
}

func attachProtocol(c *component, observations []contracts.CryptoObservation, links []contracts.AssetLink, certificateRefs map[string]string) error {
	wire := &protocolProperties{Related: links}
	versions := make(map[string]struct{})
	groups := make(map[string][]string)
	details := make(map[property]struct{})
	for _, observation := range observations {
		switch {
		case observation.TLS != nil && observation.SSH == nil && (wire.Type == "" || wire.Type == "tls"):
			tls := observation.TLS
			wire.Type = "tls"
			versions[tls.Version] = struct{}{}
			groups[tls.CipherSuite] = append(groups[tls.CipherSuite], tls.KeyExchangeGroup)
			detail := tlsOccurrence{
				Endpoint: observation.Location.Endpoint, ServerName: tls.ServerName, Version: tls.Version,
				CipherSuite: tls.CipherSuite, Group: tls.KeyExchangeGroup,
			}
			var err error
			detail.PeerChain, err = attachChain(wire, tls.PeerCertificateIDs, certificateRefs, "peerCertificate")
			if err != nil {
				return err
			}
			for _, chain := range tls.VerifiedChainIDs {
				refs, err := attachChain(wire, chain, certificateRefs, "verifiedCertificate")
				if err != nil {
					return err
				}
				detail.VerifiedChains = append(detail.VerifiedChains, refs)
			}
			slices.SortFunc(detail.VerifiedChains, slices.Compare)
			raw, err := json.Marshal(detail)
			if err != nil {
				return err
			}
			details[property{Name: "pqc-auditor:tls.handshake", Value: string(raw)}] = struct{}{}
		case observation.SSH != nil && observation.TLS == nil && (wire.Type == "" || wire.Type == "ssh"):
			offer := observation.SSH
			wire.Type = "ssh"
			versions[offer.Version] = struct{}{}
			for _, name := range slices.Concat(offer.CiphersClientToServer, offer.CiphersServerToClient) {
				groups[name] = nil
			}
			raw, err := json.Marshal(sshOccurrence{Endpoint: observation.Location.Endpoint, SSHOfferEvidence: *offer})
			if err != nil {
				return err
			}
			details[property{Name: "pqc-auditor:ssh.offer", Value: string(raw)}] = struct{}{}
		case observation.TLS != nil || observation.SSH != nil:
			return errors.New("conflicting protocol evidence")
		}
	}
	if len(versions) == 1 {
		for version := range versions {
			wire.Version = version
		}
	}
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		values := slices.DeleteFunc(groups[name], func(group string) bool { return group == "" })
		wire.CipherSuites = append(wire.CipherSuites, cipherSuite{Name: name, TLSGroups: sortedUnique(values)})
	}
	wire.Related = uniqueAssetLinks(wire.Related)
	c.Properties = slices.SortedFunc(maps.Keys(details), func(a, b property) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Value, b.Value))
	})
	c.Crypto.Protocol = wire
	return nil
}

func attachChain(wire *protocolProperties, ids []string, certificateRefs map[string]string, role string) ([]string, error) {
	chain := make([]string, len(ids))
	for i, id := range ids {
		ref := certificateRefs[id]
		if ref == "" {
			return nil, errors.New("TLS certificate observation has no asset")
		}
		wire.Related = append(wire.Related, contracts.AssetLink{Type: role, Ref: ref})
		chain[i] = ref
	}
	return chain, nil
}

func uniqueAssetLinks(links []contracts.AssetLink) []contracts.AssetLink {
	slices.SortFunc(links, func(a, b contracts.AssetLink) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Ref, b.Ref))
	})
	return slices.Compact(links)
}

func addProperty(c *component, name, value string) {
	if value != "" {
		c.Properties = append(c.Properties, property{Name: "pqc-auditor:" + name, Value: value})
	}
}
