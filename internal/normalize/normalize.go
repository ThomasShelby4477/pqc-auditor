// Package normalize resolves exact sensor identifiers against the pinned
// CycloneDX registry. It does not search arbitrary source text for identifiers.
package normalize

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/ThomasShelby4477/pqc-auditor/internal/cdxschema"
	"github.com/ThomasShelby4477/pqc-auditor/pkg/contracts"
)

const HybridX25519MLKEM768 = "X25519MLKEM768"

type Resolver struct {
	algorithms map[string]contracts.CanonicalCrypto
	curves     map[string]string
	curveForms map[string]string
	pkcs1      map[string]contracts.CanonicalCrypto
}

type registryData struct {
	Algorithms []struct {
		Family  string `json:"family"`
		Variant []struct {
			Pattern   string `json:"pattern"`
			Primitive string `json:"primitive"`
		} `json:"variant"`
	} `json:"algorithms"`
	Curves []struct {
		Namespace string `json:"name"`
		Curves    []struct {
			Name    string `json:"name"`
			Form    string `json:"form"`
			Aliases []struct {
				Name string `json:"name"`
			} `json:"aliases"`
		} `json:"curves"`
	} `json:"ellipticCurves"`
}

type registrySchema struct {
	Definitions map[string]struct {
		Enum []string `json:"enum"`
	} `json:"definitions"`
}

// New loads and verifies the pinned registry from the specs directory.
func New(specs fs.FS) (*Resolver, error) {
	validator, err := cdxschema.Load(specs)
	if err != nil {
		return nil, err
	}
	raw, err := fs.ReadFile(specs, "cryptography-defs.json")
	if err != nil {
		return nil, err
	}
	if err := validator.ValidateRegistry(raw); err != nil {
		return nil, fmt.Errorf("cryptography registry: %w", err)
	}
	var data registryData
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, err
	}

	raw, err = fs.ReadFile(specs, "cryptography-defs.schema.json")
	if err != nil {
		return nil, err
	}
	var schema registrySchema
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, err
	}

	resolver := &Resolver{
		algorithms: make(map[string]contracts.CanonicalCrypto),
		curves:     make(map[string]string),
		curveForms: make(map[string]string),
		pkcs1:      make(map[string]contracts.CanonicalCrypto),
	}
	if err := resolver.loadCurves(data, schema.Definitions["ellipticCurvesEnum"].Enum); err != nil {
		return nil, err
	}
	variants := make(map[string]map[string]string)
	for _, algorithm := range data.Algorithms {
		variants[algorithm.Family] = make(map[string]string)
		for _, variant := range algorithm.Variant {
			variants[algorithm.Family][variant.Pattern] = variant.Primitive
		}
	}

	for _, entry := range bindings() {
		if entry.family != "" && !slices.Contains(schema.Definitions["algorithmFamiliesEnum"].Enum, entry.family) {
			return nil, fmt.Errorf("algorithm family %s is absent from the schema enum", entry.family)
		}
		primitive := entry.primitive
		if entry.pattern != "" {
			primitive = variants[entry.family][entry.pattern]
			if primitive == "" {
				return nil, fmt.Errorf("registry variant %s is missing from family %s", entry.pattern, entry.family)
			}
		}
		if entry.curve != "" && resolver.curves[aliasKey(entry.curve)] != entry.curve {
			return nil, fmt.Errorf("registry curve %s is missing", entry.curve)
		}
		asset := contracts.CanonicalCrypto{
			Name: entry.name, AlgorithmFamily: entry.family, Primitive: primitive,
			ParameterSetIdentifier: entry.parameter, EllipticCurve: entry.curve,
			Mode: entry.mode, Padding: entry.padding, NISTQuantumSecurityLevel: entry.quantum,
			ParameterUnresolved: entry.unresolved,
		}
		if entry.name == "RSA-PKCS1-1.5" {
			resolver.pkcs1[primitive] = asset
		}
		for _, alias := range entry.aliases {
			key := aliasKey(alias)
			if _, exists := resolver.algorithms[key]; exists {
				return nil, fmt.Errorf("duplicate algorithm alias %q", alias)
			}
			resolver.algorithms[key] = asset
		}
	}
	return resolver, nil
}

func (r *Resolver) loadCurves(data registryData, allowed []string) error {
	ambiguous := make(map[string]bool)
	nistP256Aliases := make(map[string]string)
	for _, family := range data.Curves {
		for _, curve := range family.Curves {
			name := family.Namespace + "/" + curve.Name
			if !slices.Contains(allowed, name) {
				continue
			}
			r.curveForms[name] = curve.Form
			aliases := []string{name, curve.Name}
			if name == "nist/P-256" {
				nistP256Aliases[aliasKey(curve.Name)] = name
			}
			for _, alias := range curve.Aliases {
				aliases = append(aliases, alias.Name)
				if name == "nist/P-256" {
					nistP256Aliases[aliasKey(alias.Name)] = name
				}
			}
			for _, alias := range aliases {
				key := aliasKey(alias)
				if prior, exists := r.curves[key]; exists && prior != name {
					delete(r.curves, key)
					ambiguous[key] = true
				}
				if !ambiguous[key] {
					r.curves[key] = name
				}
			}
		}
	}
	// The registry lists P-256 aliases in multiple namespaces. For these
	// spellings the auditor deliberately selects the NIST identifier.
	for _, alias := range []string{"p-256", "prime256v1", "secp256r1"} {
		if nistP256Aliases[alias] == "" {
			return fmt.Errorf("registry alias %s is missing from nist/P-256", alias)
		}
		r.curves[alias] = nistP256Aliases[alias]
	}
	for _, name := range []string{"nist/P-256", "other/Curve25519", "other/Ed25519", "other/Ed448"} {
		if r.curves[aliasKey(name)] != name {
			return fmt.Errorf("registry curve %s is missing", name)
		}
	}
	return nil
}

// ResolveCurve returns a namespaced identifier without inferring a primitive.
func (r *Resolver) ResolveCurve(raw string) (string, bool) {
	curve, ok := r.curves[aliasKey(raw)]
	return curve, ok
}

// Resolve accepts an entire identifier. A standalone curve leaves its operation
// unresolved. An ambiguous PKCS#1 alias requires ResolveWithPrimitive.
func (r *Resolver) Resolve(raw string) (contracts.CanonicalCrypto, bool) {
	return r.ResolveWithPrimitive(raw, "")
}

// ResolveWithPrimitive uses a known operation to disambiguate PKCS#1 v1.5.
// An explicit primitive conflicts with any incompatible registry variant.
func (r *Resolver) ResolveWithPrimitive(raw, primitive string) (contracts.CanonicalCrypto, bool) {
	key := aliasKey(raw)
	if asset, ok := r.algorithms[key]; ok {
		if primitive != "" && asset.Primitive != primitive {
			return contracts.CanonicalCrypto{}, false
		}
		return clone(asset), true
	}
	switch key {
	case "rsa-pkcs1", "rsa-pkcs1-1.5", "pkcs1v15", "pkcs1padding", "pkcs#1 v1.5":
		asset, ok := r.pkcs1[primitive]
		return clone(asset), ok
	}
	for _, prefix := range []string{"ecdsa-", "ecdh-"} {
		if suffix, ok := strings.CutPrefix(key, prefix); ok {
			asset := r.algorithms[strings.TrimSuffix(prefix, "-")]
			curve, found := r.ResolveCurve(suffix)
			if !found || r.curveForms[curve] != "Weierstrass" || primitive != "" && primitive != asset.Primitive {
				return contracts.CanonicalCrypto{}, false
			}
			asset.Name += "-" + curve
			asset.EllipticCurve = curve
			asset.ParameterUnresolved = asset.AlgorithmFamily == "ECDSA"
			return clone(asset), true
		}
	}
	if curve, ok := r.ResolveCurve(raw); ok && primitive == "" {
		return contracts.CanonicalCrypto{Name: curve, EllipticCurve: curve, ParameterUnresolved: true}, true
	}
	return contracts.CanonicalCrypto{}, false
}

// IsClassicalAsymmetric identifies registry families that require an explicit
// zero quantum category when emitted.
func IsClassicalAsymmetric(family string) bool {
	switch family {
	case "RSASSA-PKCS1", "RSASSA-PSS", "RSA-X931", "RSAES-PKCS1", "RSAES-OAEP",
		"ECDSA", "ECDH", "DSA", "FFDH", "EdDSA":
		return true
	default:
		return false
	}
}

func clone(asset contracts.CanonicalCrypto) contracts.CanonicalCrypto {
	if asset.NISTQuantumSecurityLevel != nil {
		level := *asset.NISTQuantumSecurityLevel
		asset.NISTQuantumSecurityLevel = &level
	}
	return asset
}

func aliasKey(s string) string {
	s = strings.TrimSpace(s)
	for _, ch := range s {
		if ch > 127 {
			return ""
		}
	}
	return strings.ToLower(s)
}
