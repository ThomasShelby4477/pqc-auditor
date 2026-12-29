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

	"pqc-auditor/internal/normalize"
	"pqc-auditor/pkg/contracts"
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
			result = append(result, c.Observation(contracts.AssetAlgorithm, fields.SignatureAlgorithm, algorithm, record.ID+":signature"))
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

// WithAlgorithm reports a normalized algorithm and any known hybrid constituents.
func (c Capture) WithAlgorithm(result []contracts.CryptoObservation, resolver *normalize.Resolver, raw string, algorithm contracts.CanonicalCrypto, identity string) []contracts.CryptoObservation {
	result = append(result, c.Observation(contracts.AssetAlgorithm, raw, algorithm, identity))
	if algorithm.Name == normalize.HybridX25519MLKEM768 {
		for _, name := range []string{"x25519", "ML-KEM-768"} {
			part, _ := resolver.Resolve(name)
			result = append(result, c.Observation(contracts.AssetAlgorithm, name, part, identity+":"+name))
		}
	}
	return result
}
