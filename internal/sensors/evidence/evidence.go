// Package evidence constructs provenance records shared by the Milestone 2 sensors.
package evidence

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/ThomasShelby4477/pqc-auditor/internal/normalize"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

const (
	AlgorithmParent = "algorithmParentObservation"
	AlgorithmRole   = "algorithmEvidenceRole"
)

type Capture struct {
	Source   contracts.EvidenceSource
	Location contracts.SourceLocation
	Agility  contracts.AgilitySignal
	Time     time.Time
}

func (c Capture) Observation(kind contracts.AssetType, raw string, canonical contracts.CanonicalCrypto, identity string) contracts.CryptoObservation {
	// JSON framing distinguishes identical values seen in different locations.
	key, _ := json.Marshal([]any{c.Source, c.Location, kind, identity})
	return contracts.CryptoObservation{
		ID: string(kind) + ":" + digest(key), Source: c.Source, AssetType: kind,
		RawIdentifier: raw, Canonical: canonical, Location: c.Location,
		Agility: c.Agility, Confidence: 1, ObservedAt: c.Time.UTC(),
	}
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (c Capture) certificateID(cert *x509.Certificate) string {
	return c.Observation(contracts.AssetCertificate, "X.509", contracts.CanonicalCrypto{Name: "X.509"}, digest(cert.Raw)).ID
}

// Certificates records distinct certificates and observed issuer relationships.
// A matching DN alone does not establish an issuer relationship.
func (c Capture) Certificates(resolver *normalize.Resolver, certificates []*x509.Certificate) []contracts.CryptoObservation {
	var result []contracts.CryptoObservation
	bySubject := make(map[string][]*x509.Certificate)
	ids := make(map[string]bool)
	var unique []*x509.Certificate
	for _, certificate := range certificates {
		id := c.certificateID(certificate)
		if ids[id] {
			continue
		}
		ids[id] = true
		unique = append(unique, certificate)
		if certificate.IsCA {
			key := string(certificate.RawSubject)
			bySubject[key] = append(bySubject[key], certificate)
		}
	}
	for _, cert := range unique {
		record := c.Observation(contracts.AssetCertificate, "X.509", contracts.CanonicalCrypto{Name: "X.509"}, digest(cert.Raw))
		fields := &contracts.CertificateEvidence{
			FingerprintSHA256: digest(cert.Raw), Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
			PublicKeyType: cert.PublicKeyAlgorithm.String(), SignatureAlgorithm: cert.SignatureAlgorithm.String(),
			NotBefore: cert.NotBefore.UTC(), NotAfter: cert.NotAfter.UTC(), IsCA: cert.IsCA,
		}
		switch public := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			fields.PublicKeyBits = public.N.BitLen()
		case *ecdsa.PublicKey:
			fields.PublicKeyBits = public.Params().BitSize
			fields.EllipticCurve, _ = resolver.ResolveCurve(public.Params().Name)
		case ed25519.PublicKey:
			fields.PublicKeyBits = len(public) * 8
			fields.EllipticCurve, _ = resolver.ResolveCurve("Ed25519")
		case *dsa.PublicKey:
			fields.PublicKeyBits = public.P.BitLen()
		}
		for _, issuer := range bySubject[string(cert.RawIssuer)] {
			if issuer == cert || len(cert.AuthorityKeyId) != 0 && len(issuer.SubjectKeyId) != 0 &&
				!bytes.Equal(cert.AuthorityKeyId, issuer.SubjectKeyId) {
				continue
			}
			if cert.CheckSignatureFrom(issuer) == nil {
				fields.IssuerCertificateIDs = append(fields.IssuerCertificateIDs, c.certificateID(issuer))
			}
		}
		slices.Sort(fields.IssuerCertificateIDs)
		record.Certificate = fields
		result = append(result, record)
		if algorithm, ok := resolver.ResolveX509Signature(fields.SignatureAlgorithm); ok {
			result = append(result, c.algorithm(fields.SignatureAlgorithm, algorithm, record.ID, "signature", "signature"))
		}
	}
	return result
}

func (c Capture) CertificateIDs(chain []*x509.Certificate) []string {
	ids := make([]string, len(chain))
	for i, cert := range chain {
		ids[i] = c.certificateID(cert)
	}
	return ids
}

// IsSelfSignedRoot uses the CA flag and matching, nonempty subject and issuer DNs
// to identify root certificates in the recorded evidence.
func IsSelfSignedRoot(cert *contracts.CertificateEvidence) bool {
	return cert.IsCA && cert.Subject != "" && cert.Subject == cert.Issuer
}

// WithAlgorithm reports an algorithm linked to its observation and any constituents.
func (c Capture) WithAlgorithm(result []contracts.CryptoObservation, resolver *normalize.Resolver, raw string, algorithm contracts.CanonicalCrypto, parent, role string) []contracts.CryptoObservation {
	record := c.algorithm(raw, algorithm, parent, role, role+":"+raw)
	result = append(result, record)
	if names, hybrid := normalize.HybridConstituents(algorithm.Name); hybrid {
		for _, name := range names {
			part, _ := resolver.Resolve(name)
			result = append(result, c.algorithm(name, part, record.ID, "constituent", name))
		}
	}
	return result
}

func (c Capture) algorithm(raw string, canonical contracts.CanonicalCrypto, parent, role, identity string) contracts.CryptoObservation {
	record := c.Observation(contracts.AssetAlgorithm, raw, canonical, parent+":"+identity)
	record.Metadata = map[string]any{AlgorithmParent: parent, AlgorithmRole: role}
	return record
}
