// Package correlator turns sensor observations into a deterministic asset graph.
package correlator

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ThomasShelby4477/pqc-auditor/internal/sensors/evidence"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

type Correlator struct{}

var _ contracts.Correlator = Correlator{}

type record struct {
	observation contracts.CryptoObservation
	wire        string
	ref         string
}

type group struct {
	asset                  contracts.CorrelatedAsset
	seen                   map[string]bool
	certificate            string
	local, runtime, static bool
	advertised             bool
}

func (Correlator) Correlate(observations []contracts.CryptoObservation) ([]contracts.CorrelatedAsset, error) {
	records := make([]record, 0, len(observations))
	for _, o := range observations {
		if o.ID == "" || o.ObservedAt.IsZero() {
			return nil, errors.New("observation ID and timestamp are required")
		}
		o.ObservedAt = o.ObservedAt.UTC()
		if o.Certificate != nil {
			cert := *o.Certificate
			cert.FingerprintSHA256 = strings.ToLower(cert.FingerprintSHA256)
			cert.NotBefore, cert.NotAfter = cert.NotBefore.UTC(), cert.NotAfter.UTC()
			o.Certificate = &cert
		}
		wire, err := json.Marshal(o)
		if err != nil {
			return nil, fmt.Errorf("encode observation %q: %w", o.ID, err)
		}
		records = append(records, record{observation: o, wire: string(wire)})
	}
	slices.SortFunc(records, func(a, b record) int { return cmp.Compare(a.wire, b.wire) })
	byID, err := assignRefs(records)
	if err != nil {
		return nil, err
	}

	peer := make(map[string]bool)
	for _, r := range records {
		if r.observation.Source == contracts.SourceNetworkTLS && r.observation.TLS != nil {
			for _, id := range r.observation.TLS.PeerCertificateIDs {
				peer[id] = true
			}
		}
	}

	groups := make(map[string]*group)
	for _, r := range records {
		g := groups[r.ref]
		o := r.observation
		if g == nil {
			g = &group{
				asset: contracts.CorrelatedAsset{BOMRef: r.ref, AssetType: o.AssetType, Canonical: o.Canonical, Agility: contracts.AgilityUnknown},
				seen:  make(map[string]bool),
			}
			groups[r.ref] = g
		}
		if g.seen[r.wire] {
			continue
		}
		g.seen[r.wire] = true
		if err := g.add(r, peer[o.ID]); err != nil {
			return nil, err
		}
	}

	for _, r := range records {
		if err := link(r, byID, groups); err != nil {
			return nil, err
		}
	}

	assets := make([]contracts.CorrelatedAsset, 0, len(groups))
	for _, ref := range slices.Sorted(maps.Keys(groups)) {
		g := groups[ref]
		g.asset.State = g.state()
		slices.SortFunc(g.asset.RelatedAssets, func(a, b contracts.AssetLink) int {
			return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Ref, b.Ref))
		})
		g.asset.RelatedAssets = slices.Compact(g.asset.RelatedAssets)
		slices.Sort(g.asset.ConstituentRefs)
		g.asset.ConstituentRefs = slices.Compact(g.asset.ConstituentRefs)
		assets = append(assets, g.asset)
	}
	return assets, nil
}

// Parents come before algorithms, and whole algorithms come before constituents.
func assignRefs(records []record) (map[string]string, error) {
	byID := make(map[string]string, len(records))
	for stage := range 3 {
		for i := range records {
			r := &records[i]
			o := r.observation
			role, _ := o.Metadata[evidence.AlgorithmRole].(string)
			parent, _ := o.Metadata[evidence.AlgorithmParent].(string)
			switch {
			case stage == 0 && parent != "", stage == 1 && (parent == "" || role == "constituent"),
				stage == 2 && role != "constituent":
				continue
			}
			if parent != "" && byID[parent] == "" {
				return nil, fmt.Errorf("observation %q references missing algorithm parent", o.ID)
			}
			key, err := identity(o, byID[parent], role)
			if err != nil {
				return nil, err
			}
			r.ref = fmt.Sprintf("crypto:%x", sha256.Sum256(key))
			if previous := byID[o.ID]; previous != "" && previous != r.ref {
				return nil, fmt.Errorf("conflicting identity for observation %q", o.ID)
			}
			byID[o.ID] = r.ref
		}
	}
	return byID, nil
}

func identity(o contracts.CryptoObservation, parent, role string) ([]byte, error) {
	switch {
	case o.AssetType == contracts.AssetCertificate:
		if o.Certificate == nil {
			return nil, fmt.Errorf("certificate %q lacks X.509 evidence", o.ID)
		}
		sum, err := hex.DecodeString(o.Certificate.FingerprintSHA256)
		if err != nil || len(sum) != sha256.Size {
			return nil, fmt.Errorf("certificate %q has invalid DER SHA-256", o.ID)
		}
		return json.Marshal([]any{o.AssetType, o.Certificate.FingerprintSHA256})
	case o.AssetType == contracts.AssetProtocol && o.TLS != nil:
		return json.Marshal([]any{o.AssetType, o.Source, o.Location.Endpoint, o.TLS.ServerName})
	case o.AssetType == contracts.AssetProtocol && o.SSH != nil:
		return json.Marshal([]any{o.AssetType, o.Source, o.Location.Endpoint})
	case parent != "":
		return json.Marshal([]any{o.AssetType, parent, role, o.Canonical})
	case o.JOSE != nil:
		return json.Marshal([]any{o.AssetType, o.Source, o.Location, o.JOSE, o.Canonical})
	default:
		return json.Marshal([]any{o.AssetType, o.Source, o.Location, o.Canonical, o.RawIdentifier})
	}
}

func (g *group) add(r record, peer bool) error {
	o := r.observation
	if o.Certificate != nil {
		cert := *o.Certificate
		cert.IssuerCertificateIDs = nil
		wire, err := json.Marshal(cert)
		if err != nil {
			return err
		}
		if g.certificate != "" && g.certificate != string(wire) {
			return fmt.Errorf("conflicting metadata for certificate %s", cert.FingerprintSHA256)
		}
		g.certificate = string(wire)
	}
	g.asset.Observations = append(g.asset.Observations, o)
	role, _ := o.Metadata[evidence.AlgorithmRole].(string)
	switch o.Source {
	case contracts.SourceArtifactCert:
		g.local = true
	case contracts.SourceStaticAST:
		g.static = true
	case contracts.SourceNetworkTLS:
		g.runtime = g.runtime || o.TLS != nil || (o.Certificate != nil && peer) || role == "group" || role == "cipher"
	case contracts.SourceNetworkSSH:
		g.advertised = true
	case contracts.SourceEBPFUprobe:
		g.runtime = g.runtime || o.InvocationHits > 0
	default:
		return fmt.Errorf("unknown sensor %q", o.Source)
	}
	if g.runtime && o.Source == contracts.SourceNetworkTLS {
		g.asset.Agility = contracts.AgilityNegotiated
	}
	return nil
}

func (g *group) state() contracts.VerificationState {
	switch {
	case g.runtime && (g.local || g.static):
		return contracts.StateRuntimeConfirmed
	case g.runtime:
		return contracts.StateRuntimeShadow
	case g.static:
		return contracts.StateStaticUnverified
	case g.advertised:
		return contracts.StateAdvertised
	default:
		return contracts.StateBundledUnused
	}
}

func link(r record, byID map[string]string, groups map[string]*group) error {
	o := r.observation
	addCerts := func(ids []string, role string) error {
		for _, id := range ids {
			ref := byID[id]
			if ref == "" || groups[ref].asset.AssetType != contracts.AssetCertificate {
				return fmt.Errorf("observation %q references missing certificate %q", o.ID, id)
			}
			if ref != r.ref {
				addLink(groups[r.ref], role, ref)
			}
		}
		return nil
	}
	if o.Certificate != nil {
		if err := addCerts(o.Certificate.IssuerCertificateIDs, "issuerCertificate"); err != nil {
			return err
		}
	}
	if o.TLS != nil {
		if err := addCerts(o.TLS.PeerCertificateIDs, "peerCertificate"); err != nil {
			return err
		}
		for _, chain := range o.TLS.VerifiedChainIDs {
			if err := addCerts(chain, "verifiedCertificate"); err != nil {
				return err
			}
		}
	}
	if parent, ok := o.Metadata[evidence.AlgorithmParent].(string); ok && parent != "" {
		role, _ := o.Metadata[evidence.AlgorithmRole].(string)
		g := groups[byID[parent]]
		if role == "constituent" {
			g.asset.ConstituentRefs = append(g.asset.ConstituentRefs, r.ref)
		} else {
			if role == "cipher" && o.Source == contracts.SourceNetworkSSH {
				role = "advertisedCipher"
			}
			addLink(g, map[string]string{
				"signature": "signatureAlgorithm", "group": "negotiatedGroup", "cipher": "cipher",
				"kex": "advertisedKeyExchange", "hostKey": "advertisedHostKey", "advertisedCipher": "advertisedCipher",
			}[role], r.ref)
		}
	}
	return nil
}

func addLink(g *group, role, ref string) {
	if role != "" {
		g.asset.RelatedAssets = append(g.asset.RelatedAssets, contracts.AssetLink{Type: role, Ref: ref})
	}
}
