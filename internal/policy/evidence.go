package policy

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/evidence"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

// facts contains only policy inputs. Raw headers, user metadata and observation
// text cannot enter the evaluator.
type fact struct {
	Ref                 string `json:"ref"`
	Version             string `json:"version"`
	Group               string `json:"group"`
	ASA                 bool   `json:"asa"`
	ClassicalKEX        bool   `json:"classical_kex"`
	ChromeRole          string `json:"chrome_role"`
	Curve               string `json:"curve"`
	RSAKeyBits          int    `json:"rsa_bits"`
	CertificateOrJOSE   bool   `json:"certificate_or_jose"`
	SelfSignedRoot      bool   `json:"self_signed_root"`
	ClassicalSignature  bool   `json:"classical_signature"`
	ClassicalAsymmetric bool   `json:"classical_asymmetric"`
	Hash                string `json:"hash"`
	HashBits            int    `json:"hash_bits"`
	SymmetricBits       int    `json:"symmetric_bits"`
}

type certRecord struct {
	observation contracts.CryptoObservation
	ref         string
}

func (e *Engine) project(assets []contracts.CorrelatedAsset) ([]fact, []Diagnostic) {
	facts := make([]fact, 0, len(assets))
	certs := make(map[string]certRecord)
	for _, asset := range assets {
		for _, o := range asset.Observations {
			if asset.AssetType == contracts.AssetCertificate && o.Certificate != nil && o.Source == contracts.SourceNetworkTLS {
				certs[o.ID] = certRecord{o, asset.BOMRef}
			}
		}
	}

	diagnostics := make(map[Diagnostic]struct{})
	accepted := e.clauses["UIDAI-2026-TLS-KEX"].AcceptedGroups
	for _, asset := range assets {
		if asset.AssetType == contracts.AssetAlgorithm {
			facts = append(facts, algorithmFact(asset))
			continue
		}
		for _, o := range asset.Observations {
			if o.Certificate != nil && asset.AssetType == contracts.AssetCertificate {
				facts = append(facts, e.certificateFact(asset.BOMRef, o.Certificate))
			}
			if o.TLS == nil || o.Source != contracts.SourceNetworkTLS || asset.AssetType != contracts.AssetProtocol {
				continue
			}
			endpoint := o.Location.Endpoint
			tls := o.TLS
			group, known := e.resolver.ResolveGroup(tls.KeyExchangeGroup)
			f := fact{Ref: asset.BOMRef, Version: tls.Version, Group: tls.KeyExchangeGroup, ASA: e.asaEndpoints[endpoint]}
			if known && group.AlgorithmFamily == "ML-KEM" {
				f.Group = group.Name
			}
			f.ClassicalKEX = known && quantumVulnerable(group) ||
				tls.Version == "1.2" && strings.HasPrefix(tls.CipherSuite, "TLS_RSA_WITH_")
			facts = append(facts, f)
			if !f.ASA {
				diagnostics[Diagnostic{endpoint, "UIDAI scope unestablished (endpoint is not designated as ASA)"}] = struct{}{}
			}
			if tls.Version == "1.3" && tls.KeyExchangeGroup == "" {
				diagnostics[Diagnostic{endpoint, "TLS negotiated group unavailable"}] = struct{}{}
			} else if f.ASA && tls.Version == "1.3" && !f.ClassicalKEX && !slices.Contains(accepted, f.Group) {
				diagnostics[Diagnostic{endpoint, "UIDAI group classification unavailable"}] = struct{}{}
			}
			chrome := e.chromeFacts(o, certs)
			if len(chrome) == 0 {
				diagnostics[Diagnostic{endpoint, "Chrome scope unestablished (no hostname-verified path to a designated Chrome root)"}] = struct{}{}
			}
			facts = append(facts, chrome...)
		}
	}
	ordered := slices.SortedFunc(maps.Keys(diagnostics), func(a, b Diagnostic) int {
		return cmp.Or(cmp.Compare(a.Endpoint, b.Endpoint), cmp.Compare(a.Message, b.Message))
	})
	return facts, ordered
}

func (e *Engine) chromeFacts(handshake contracts.CryptoObservation, certs map[string]certRecord) []fact {
	tls := handshake.TLS
	if tls.ServerName == "" || len(tls.PeerCertificateIDs) == 0 {
		return nil
	}
	var facts []fact
	for _, chain := range tls.VerifiedChainIDs {
		if len(chain) == 0 || chain[0] != tls.PeerCertificateIDs[0] {
			continue
		}
		root := certs[chain[len(chain)-1]].observation.Certificate
		if root == nil || !e.chromeRoots[strings.ToLower(root.FingerprintSHA256)] {
			continue
		}
		path := make([]fact, 0, len(chain))
		for i, id := range chain {
			record := certs[id]
			cert := record.observation.Certificate
			if cert == nil || record.observation.Location.Endpoint != handshake.Location.Endpoint {
				break
			}
			role := ""
			switch {
			case cert.IsCA:
				role = "ca"
			case i == 0:
				role = "leaf"
			}
			path = append(path, fact{Ref: record.ref, ChromeRole: role, Curve: cert.EllipticCurve})
		}
		if len(path) == len(chain) {
			facts = append(facts, path...)
		}
	}
	return facts
}

func (e *Engine) certificateFact(ref string, cert *contracts.CertificateEvidence) fact {
	f := fact{Ref: ref, CertificateOrJOSE: true, SelfSignedRoot: evidence.IsSelfSignedRoot(cert)}
	if cert.PublicKeyType == "RSA" {
		f.RSAKeyBits = cert.PublicKeyBits
	}
	signature, _ := e.resolver.ResolveX509Signature(cert.SignatureAlgorithm)
	f.ClassicalSignature = signature.Primitive == "signature" && quantumVulnerable(signature)
	switch cert.SignatureAlgorithm {
	case "MD5-RSA":
		f.Hash = "MD5"
		f.ClassicalSignature = true
	case "SHA1-RSA", "DSA-SHA1", "ECDSA-SHA1":
		f.Hash = "SHA-1"
		f.ClassicalSignature = true
	}
	return f
}

func algorithmFact(asset contracts.CorrelatedAsset) fact {
	a := asset.Canonical
	f := fact{Ref: asset.BOMRef}
	for _, o := range asset.Observations {
		role, _ := o.Metadata[evidence.AlgorithmRole].(string)
		// The enclosing hybrid and the certificate are the policy subjects
		// for these relationships.
		if role == "constituent" || role == "signature" {
			return f
		}
		if o.Source == contracts.SourceArtifactCert && o.JOSE != nil {
			f.CertificateOrJOSE = true
		}
	}
	f.ClassicalSignature = a.Primitive == "signature" && quantumVulnerable(a)
	f.ClassicalAsymmetric = (a.Primitive == "key-agree" || a.Primitive == "kem") && quantumVulnerable(a)
	if f.CertificateOrJOSE && (a.Primitive == "signature" || a.Primitive == "pke" || a.Primitive == "key-wrap") {
		for _, hash := range []string{"MD5", "SHA-1"} {
			if strings.HasSuffix(a.Name, "-"+hash) {
				f.Hash = hash
			}
		}
	}

	switch a.Primitive {
	case "hash":
		f.HashBits = hashBits(a.Name)
	case "block-cipher", "stream-cipher", "ae":
		f.SymmetricBits = cipherBits(a)
	}
	return f
}

func quantumVulnerable(a contracts.CanonicalCrypto) bool {
	return a.NISTQuantumSecurityLevel != nil && *a.NISTQuantumSecurityLevel == 0
}

func hashBits(name string) int {
	switch name {
	case "MD5":
		return 128
	case "SHA-1":
		return 160
	case "SHA-224", "SHA-512/224", "SHA3-224":
		return 224
	case "SHA-256", "SHA-512/256", "SHA3-256":
		return 256
	case "SHA-384", "SHA3-384":
		return 384
	case "SHA-512", "SHA3-512":
		return 512
	}
	return 0
}

func cipherBits(a contracts.CanonicalCrypto) int {
	switch a.AlgorithmFamily {
	case "3DES":
		return 168
	case "DES":
		return 56
	case "AES", "RC4":
		bits, _ := strconv.Atoi(a.ParameterSetIdentifier)
		return bits
	}
	return 0
}
